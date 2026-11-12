//! Ephemeral join material scopes the first handshake; it never grants trust.
use super::signaling::WebRtcSignalingPayload;
use crate::crypto::signature::compute_authoritative_public_key_fingerprint;
use crate::crypto::{
    SignatureAlgorithm,
    suite::{CryptoSuite, CryptoSuiteId},
};
use std::collections::HashMap;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct JoinBootstrap {
    pub algorithm: SignatureAlgorithm,
    pub fingerprint: String,
    pub keys: HashMap<CryptoSuiteId, Vec<u8>>,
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
        Ok(Self {
            algorithm,
            fingerprint,
            keys,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
