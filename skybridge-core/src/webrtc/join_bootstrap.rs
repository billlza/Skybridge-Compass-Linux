//! Ephemeral join material scopes the first handshake; it never grants trust.
use super::signaling::WebRtcSignalingPayload;
use crate::crypto::signature::compute_authoritative_public_key_fingerprint;
use crate::crypto::{
    SignatureAlgorithm,
    suite::{CryptoSuite, CryptoSuiteId},
};
use std::collections::HashMap;

/// Build the local publication once. Unlike a peer capability list, every entry
/// must be supported, unique and backed by the session's own public material.
pub(super) fn local_join_inventory(
    algorithm: SignatureAlgorithm,
    mut keys: Vec<(CryptoSuiteId, Vec<u8>)>,
) -> Result<Vec<crate::p2p::KemPublicKeyInfo>, &'static str> {
    if keys.is_empty() == algorithm.is_pqc() || keys.len() > 16 {
        return Err("local JOIN KEM inventory does not match its authority");
    }
    keys.sort_unstable_by_key(|(suite, _)| suite.wire_id());
    if keys.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err("duplicate local JOIN KEM suite");
    }
    keys.into_iter()
        .map(|(suite, public_key)| {
            if !suite.is_negotiable()
                || !suite.is_pqc()
                || CryptoSuite::from_id(suite).kem.public_key_size() != Some(public_key.len())
            {
                return Err("invalid local JOIN KEM material");
            }
            Ok(crate::p2p::KemPublicKeyInfo {
                suite_wire_id: suite.wire_id(),
                public_key,
            })
        })
        .collect()
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct JoinBootstrap {
    pub algorithm: SignatureAlgorithm,
    pub fingerprint: String,
    pub keys: HashMap<CryptoSuiteId, Vec<u8>>,
    pub receipt_nonce: Option<[u8; 32]>,
}

impl JoinBootstrap {
    pub fn validate(
        payload: Option<&WebRtcSignalingPayload>,
        algorithm: SignatureAlgorithm,
        expected_fingerprint: Option<&str>,
    ) -> Result<Self, &'static str> {
        let payload = payload.ok_or("remote join omitted its handshake bootstrap")?;
        if payload.sdp.is_some()
            || payload.candidate.is_some()
            || payload.sdp_mid.is_some()
            || payload.sdp_m_line_index.is_some()
        {
            return Err("remote join mixes bootstrap and SDP/ICE fields");
        }
        if payload.protocol_signing_algorithm.as_deref() != Some(algorithm.protocol_name()) {
            return Err("join authority differs from the signaling lease algorithm");
        }
        let bytes = payload
            .protocol_public_key_bytes
            .as_deref()
            .ok_or("join authority public key is missing")?;
        if bytes.len() != algorithm.public_key_size() {
            return Err("join authority public key has an invalid length");
        }
        let fingerprint = compute_authoritative_public_key_fingerprint(algorithm, bytes);
        if payload.protocol_public_key_fingerprint.as_deref() != Some(fingerprint.as_str())
            || expected_fingerprint
                .is_some_and(|expected| !expected.eq_ignore_ascii_case(&fingerprint))
        {
            return Err("join authority does not match its claimed or pinned fingerprint");
        }
        if payload
            .platform
            .as_ref()
            .is_some_and(|value| value.len() > 32 || value.chars().any(char::is_control))
            || payload
                .os_version
                .as_ref()
                .is_some_and(|value| value.len() > 64 || value.chars().any(char::is_control))
        {
            return Err("join platform metadata exceeds its bounds");
        }
        let advertised = payload.kem_public_keys.as_deref().unwrap_or(&[]);
        if advertised.len() > 16 {
            return Err("join KEM key count exceeds its bound");
        }
        let mut keys = HashMap::new();
        for advertised in advertised {
            if advertised.public_key.len() > 16 * 1024 {
                return Err("join KEM key exceeds its byte bound");
            }
            let Some(suite) = CryptoSuiteId::from_wire_id(advertised.suite_wire_id)
                .filter(|suite| suite.is_negotiable() && suite.is_pqc())
            else {
                // Capability lists are extensible; unsupported algorithms cannot
                // enter the runtime's admitted map or become a fallback choice.
                continue;
            };
            let definition = CryptoSuite::from_id(suite);
            if definition.kem.public_key_size() != Some(advertised.public_key.len()) {
                return Err("join KEM key has an invalid encoding length");
            }
            if let Some(previous) = keys.insert(suite, advertised.public_key.clone())
                && previous != advertised.public_key
            {
                return Err("join advertises conflicting keys for one KEM suite");
            }
        }
        if algorithm.is_pqc() && keys.is_empty() {
            return Err("PQC join contains no supported KEM key");
        }
        if payload.join_receipt_signature.is_some() {
            return Err("unsolicited join receipt for a peer that did not request one");
        }
        let receipt_nonce = payload
            .join_receipt_nonce
            .as_deref()
            .map(|nonce| {
                if algorithm != SignatureAlgorithm::MlDsa65
                    || keys.is_empty()
                    || keys.len() != advertised.len()
                {
                    return Err("receipt requires a complete, unambiguous PQC KEM inventory");
                }
                nonce
                    .try_into()
                    .map_err(|_| "join receipt nonce must be 32 bytes")
            })
            .transpose()?;
        Ok(Self {
            receipt_nonce,
            algorithm,
            fingerprint,
            keys,
        })
    }
    pub(crate) fn receipt_transcript(
        &self,
        room: &str,
        sender: &str,
        receiver: &str,
    ) -> Result<Vec<u8>, &'static str> {
        use sha2::{Digest, Sha256};
        let nonce = self.receipt_nonce.ok_or("missing join receipt nonce")?;
        let mut out = b"SkyBridge/WebRTC/JoinReceipt/v1\0".to_vec();
        for field in [
            room,
            sender,
            receiver,
            self.algorithm.protocol_name(),
            &self.fingerprint,
        ] {
            let bytes = field.as_bytes();
            let len = u32::try_from(bytes.len()).map_err(|_| "join receipt field is too long")?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(bytes);
        }
        out.extend_from_slice(&nonce);
        let mut keys: Vec<_> = self.keys.iter().collect();
        keys.sort_unstable_by_key(|(suite, _)| suite.wire_id());
        out.extend_from_slice(&(keys.len() as u16).to_be_bytes());
        for (suite, key) in keys {
            out.extend_from_slice(&suite.wire_id().to_be_bytes());
            out.extend_from_slice(&Sha256::digest(key));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn receipt_is_signed_only_after_installing_the_matching_peer_keys() {
        use crate::crypto::signature::verify_with_algorithm;
        use crate::p2p::{CrossNetworkChannel, HandshakePolicy, LocalIdentity};
        let sender = "123e4567-e89b-12d3-a456-426614174000";
        let receiver = "123e4567-e89b-12d3-a456-426614174001";
        let suite = CryptoSuiteId::MlKem768Aes256GcmMlDsa65;
        let algorithm = SignatureAlgorithm::MlDsa65;
        let identity = LocalIdentity::generate(receiver.into(), &[suite]).unwrap();
        let public_key = identity.signing_public_key(algorithm).unwrap().to_vec();
        let source = LocalIdentity::generate(sender.into(), &[suite]).unwrap();
        let join = JoinBootstrap {
            algorithm,
            fingerprint: compute_authoritative_public_key_fingerprint(
                algorithm,
                source.signing_public_key(algorithm).unwrap(),
            ),
            keys: source
                .kem_public_keys()
                .iter()
                .map(|(s, k)| (*s, k.clone()))
                .collect(),
            receipt_nonce: Some([9; 32]),
        };
        let mut channel =
            CrossNetworkChannel::new_responder(identity, HandshakePolicy::strict_pqc()).unwrap();
        channel.set_peer_device_id(Some(sender.into()));
        channel.set_expected_peer_authority(algorithm, join.fingerprint.clone());
        assert!(
            channel
                .sign_join_receipt("room", sender, &join)
                .await
                .is_err()
        );
        channel.set_peer_kem_public_keys(join.keys.clone());
        let signature = channel
            .sign_join_receipt("room", sender, &join)
            .await
            .unwrap();
        let message = join.receipt_transcript("room", sender, receiver).unwrap();
        assert!(
            verify_with_algorithm(algorithm, &message, &signature, &public_key)
                .await
                .unwrap()
        );
        assert!(
            channel
                .sign_join_receipt("room", receiver, &join)
                .await
                .is_err()
        );
    }

    #[test]
    fn receipt_binds_the_room_direction_fresh_nonce_and_every_kem() {
        use sha2::{Digest, Sha256};
        let mut join = JoinBootstrap {
            algorithm: SignatureAlgorithm::MlDsa65,
            fingerprint: "ab".repeat(32),
            keys: HashMap::from([(
                CryptoSuiteId::QPeriaptAbi2PolicyBoundAes256GcmMlDsa65,
                vec![0x97; 1216],
            )]),
            receipt_nonce: Some(std::array::from_fn(|i| i as u8)),
        };
        let a = "123e4567-e89b-12d3-a456-426614174000";
        let b = "123e4567-e89b-12d3-a456-426614174001";
        let bytes = join.receipt_transcript("room-vector", a, b).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            "53915a7c1df929556aa44f9ed264dd5270e7efe2d9e1717b5011f3b32bcb2b28"
        );
        assert_ne!(join.receipt_transcript("other-room", a, b).unwrap(), bytes);
        assert_ne!(join.receipt_transcript("room-vector", b, a).unwrap(), bytes);
        join.keys.values_mut().next().unwrap()[0] ^= 1;
        assert_ne!(join.receipt_transcript("room-vector", a, b).unwrap(), bytes);
        join.receipt_nonce = None;
        assert!(join.receipt_transcript("room-vector", a, b).is_err());
    }
    #[test]
    fn local_join_inventory_is_canonical_and_rejects_incomplete_or_duplicate_keys() {
        let signer = SignatureAlgorithm::MlDsa65;
        let ml = CryptoSuiteId::MlKem768Aes256GcmMlDsa65;
        let q = CryptoSuiteId::QPeriaptAbi2PolicyBoundAes256GcmMlDsa65;
        let ml_key = vec![4; 1184];
        let q_key = vec![5; CryptoSuite::from_id(q).kem.public_key_size().unwrap()];
        let keys =
            local_join_inventory(signer, vec![(ml, ml_key.clone()), (q, q_key.clone())]).unwrap();
        let join = WebRtcSignalingPayload {
            kem_public_keys: Some(keys.clone()),
            ..Default::default()
        };
        let wire = serde_json::to_vec(&join).unwrap();
        let decoded: WebRtcSignalingPayload = serde_json::from_slice(&wire).unwrap();
        assert_eq!(decoded.kem_public_keys.as_deref(), Some(keys.as_slice()));
        assert_eq!(keys[0].suite_wire_id, q.wire_id());
        assert_eq!(keys[0].public_key, q_key);
        assert_eq!(keys[1].suite_wire_id, ml.wire_id());
        assert_eq!(keys[1].public_key, ml_key);
        assert_eq!(
            local_join_inventory(signer, vec![(q, q_key)]).unwrap(),
            keys[..1]
        );
        assert!(local_join_inventory(signer, vec![]).is_err());
        assert!(local_join_inventory(signer, vec![(ml, vec![0; 1183])]).is_err());
        assert!(local_join_inventory(signer, vec![(ml, ml_key.clone()), (ml, ml_key)]).is_err());
        assert!(
            local_join_inventory(SignatureAlgorithm::Ed25519, vec![])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn join_material_is_bound_to_the_exact_authority_and_supported_kem_shape() {
        let algorithm = SignatureAlgorithm::MlDsa65;
        let key = vec![1; algorithm.public_key_size()];
        let fingerprint = compute_authoritative_public_key_fingerprint(algorithm, &key);
        let mut payload = WebRtcSignalingPayload {
            protocol_signing_algorithm: Some(algorithm.protocol_name().into()),
            protocol_public_key_bytes: Some(key),
            protocol_public_key_fingerprint: Some(fingerprint.clone()),
            kem_public_keys: Some(vec![crate::p2p::KemPublicKeyInfo {
                suite_wire_id: CryptoSuiteId::MlKem768Aes256GcmMlDsa65.wire_id(),
                public_key: vec![2; 1184],
            }]),
            ..Default::default()
        };
        assert!(JoinBootstrap::validate(Some(&payload), algorithm, Some(&fingerprint)).is_ok());
        assert!(JoinBootstrap::validate(Some(&payload), algorithm, Some("another-pin")).is_err());
        assert!(
            JoinBootstrap::validate(Some(&payload), SignatureAlgorithm::Ed25519, None).is_err()
        );
        payload.kem_public_keys.as_mut().unwrap()[0]
            .public_key
            .pop();
        assert!(JoinBootstrap::validate(Some(&payload), algorithm, None).is_err());
        payload.protocol_public_key_bytes.as_mut().unwrap()[0] ^= 1;
        assert!(JoinBootstrap::validate(Some(&payload), algorithm, None).is_err());
    }
}
