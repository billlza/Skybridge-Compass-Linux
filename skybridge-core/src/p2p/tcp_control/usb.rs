//! Outbound USB uses the same authenticated control state machine as LAN.
//! Inventory identifiers are routing hints only. Peer trust must predate attach.
use super::{ControlStream, PreparedTcpControlHandle, TcpControlService};
use crate::crypto::{signature::SignatureAlgorithm, suite::CryptoSuiteId};
use crate::p2p::{
    AppMessage, ConnectionSecurityPolicy, CryptoTier, KemRefreshRequestPayload, P2PError,
    PeerIdentity, TrustStore, enforce_outbound_trust_policy,
};
use skybridge_desktop_usb::{UsbLink, UsbPeer};
use std::{sync::Arc, time::Duration};

/// The device row and paired authority selected in the foreground.
#[derive(Clone)]
pub struct UsbSelection {
    /// Exact sysfs port of the attached device.
    pub location: String,
    /// USB vendor from the same inventory row.
    pub vendor: u16,
    /// Product at the time of confirmation.
    pub product: u16,
    /// Explicit permission to request Android Open Accessory mode.
    pub android: bool,
    /// Existing paired device. Never read from USB descriptors.
    pub peer_id: String,
    /// Previously confirmed ML-DSA-65 authority.
    pub fingerprint: String,
}

fn invalid(message: &str) -> P2PError {
    P2PError::TrustPolicyViolation(message.to_owned())
}

impl UsbSelection {
    fn require_pin(&self, local: &str) -> Result<(), P2PError> {
        if self.peer_id.is_empty()
            || self.peer_id.eq_ignore_ascii_case(local)
            || self.fingerprint.len() != 64
            || !self.fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
            || (self.vendor == 0x05ac) == self.android
        {
            return Err(invalid("Invalid cable, peer or signing authority"));
        }
        if !TrustStore::load()?
            .peer_pinned_fingerprint_for_algorithm(&self.peer_id, SignatureAlgorithm::MlDsa65)
            .is_some_and(|pin| pin.eq_ignore_ascii_case(&self.fingerprint))
        {
            return Err(invalid(
                "USB requires the selected, previously verified ML-DSA-65 peer",
            ));
        }
        Ok(())
    }

    /// Probe an Apple attachment for selection only. The caller must confirm,
    /// then establish a fresh physical binding and an authenticated session.
    pub async fn inspect_apple(location: &str, product: u16) -> Result<(String, String), P2PError> {
        let link = UsbLink::attach(location, 0x05ac, product, false).await?;
        let ad = link.inspect_apple().await?;
        if ad.algorithm != "ML-DSA-65" {
            return Err(invalid(
                "The device does not use this client's paired signing algorithm",
            ));
        }
        let store = TrustStore::load()?;
        let mut matches = store.list_peers().into_iter().filter_map(|peer| {
            let pin = store.peer_pinned_fingerprint_for_algorithm(
                &peer.device_id,
                SignatureAlgorithm::MlDsa65,
            )?;
            Self::matches_saved(&peer.device_id, &pin, &ad).then_some((peer.device_id, pin))
        });
        let found = matches
            .next()
            .ok_or_else(|| invalid("Pair this USB device first"))?;
        if matches.next().is_some() {
            return Err(invalid("Multiple pairings for the signed USB device"));
        }
        Ok(found)
    }
    fn matches_saved(id: &str, pin: &str, ad: &UsbPeer) -> bool {
        let canonical = |id: &str| id.strip_prefix("id:").unwrap_or(id).to_ascii_lowercase();
        ad.algorithm == "ML-DSA-65"
            && canonical(&ad.device) == canonical(id)
            && ad.fingerprint.eq_ignore_ascii_case(pin)
    }

    fn require_advertisement(&self, ad: &UsbPeer) -> Result<(), P2PError> {
        if self.android || !Self::matches_saved(&self.peer_id, &self.fingerprint, ad) {
            return Err(invalid(
                "The signed USB advertisement differs from the selected pairing",
            ));
        }
        Ok(())
    }
}

fn usb_policy(policy: ConnectionSecurityPolicy) -> Result<ConnectionSecurityPolicy, P2PError> {
    let (mut policy, _) = policy
        .for_control_path_signing_algorithm(SignatureAlgorithm::MlDsa65)
        .map_err(|_| invalid("USB MAIN requires an enabled post-quantum authority"))?;
    policy.handshake.require_pqc = true;
    policy.handshake.allow_classic_fallback = false;
    if policy.handshake.minimum_tier == CryptoTier::Classic {
        policy.handshake.minimum_tier = CryptoTier::NativePqc;
    }
    Ok(policy)
}

pub(super) fn require_authority(
    peer: &PeerIdentity,
    target: Option<&str>,
    pin: Option<&str>,
    suite: CryptoSuiteId,
    trusted: bool,
) -> Result<(), P2PError> {
    if !trusted
        || !suite.is_pqc()
        || !suite.is_negotiable()
        || peer.signing_algorithm != SignatureAlgorithm::MlDsa65
        || target != Some(peer.device_id.as_str())
        || !pin.is_some_and(|s| s.eq_ignore_ascii_case(&peer.public_key_fingerprint))
    {
        return Err(invalid(
            "USB MAIN authority or negotiated suite differs from the selected peer",
        ));
    }
    Ok(())
}

impl TcpControlService {
    /// Confirm the selected attachment, perform a fresh signed bootstrap on that
    /// cable and return a dormant MAIN connection for normal lifecycle admission.
    pub async fn prepare_usb(
        &self,
        selected: &UsbSelection,
    ) -> Result<PreparedTcpControlHandle, P2PError> {
        let policy = usb_policy(self.policy_for_new_connection()?)?;
        let local = self.identity.device_id();
        selected.require_pin(local)?;
        let target = selected.peer_id.as_str();
        let pin = selected.fingerprint.as_str();
        enforce_outbound_trust_policy(policy.trust, Some(target), Some(pin))?;
        let link = Arc::new(
            UsbLink::attach(
                &selected.location,
                selected.vendor,
                selected.product,
                selected.android,
            )
            .await?,
        );
        if !selected.android {
            selected.require_advertisement(&link.inspect_apple().await?)?;
        }
        selected.require_pin(local)?;
        let request = KemRefreshRequestPayload::negotiated_usb(
            &self.identity,
            target,
            pin,
            policy,
            link.endpoint_digest(target),
        )
        .map_err(|e| invalid(&e.to_string()))?;
        let outgoing = serde_json::to_vec(&AppMessage::KemRefreshRequest(request.clone()))
            .map_err(|e| P2PError::Protocol(format!("encode USB key refresh: {e}")))?;
        let reply = link.exchange(&outgoing, Duration::from_secs(12)).await?;
        let keys = Self::verify_bootstrap(&request, &reply, target, pin).await?;
        let stream = link.control().await?;
        selected.require_pin(local)?;
        self.prepare_owned_connection(
            ControlStream::Usb { stream, link, keys },
            policy,
            Some(target),
            Some(SignatureAlgorithm::MlDsa65),
            Some(pin),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::signature::compute_authoritative_public_key_fingerprint as fingerprint;
    use crate::discovery::Platform;
    use crate::p2p::{
        ConnectionTrustPolicy, HandshakePolicy, LocalCryptoSuitePolicy, LocalIdentity,
    };
    const ML: CryptoSuiteId = CryptoSuiteId::MlKem768Aes256GcmMlDsa65;
    const Q: CryptoSuiteId = CryptoSuiteId::QPeriaptAbi2PolicyBoundAes256GcmMlDsa65;
    #[test]
    fn cable_policy_rejects_classic_and_preserves_q_only() {
        let initial = ConnectionSecurityPolicy::new(
            HandshakePolicy::default_policy(),
            ConnectionTrustPolicy::default(),
        );
        let policy = usb_policy(initial).unwrap();
        assert!(policy.handshake.require_pqc && !policy.handshake.allow_classic_fallback);
        assert!(!policy.local_crypto_suite_policy.allows_classic());
        assert!(
            usb_policy(ConnectionSecurityPolicy {
                local_crypto_suite_policy: LocalCryptoSuitePolicy::ClassicOnly,
                ..initial
            })
            .is_err()
        );
        let q = usb_policy(ConnectionSecurityPolicy {
            local_crypto_suite_policy: LocalCryptoSuitePolicy::QPeriaptBetaOnly,
            ..initial
        })
        .unwrap();
        assert_eq!(
            q.local_crypto_suite_policy.control_path_suite_allowlist(),
            vec![Q]
        );
    }
    #[test]
    fn signed_cable_bootstrap_binds_endpoint_nonce_and_negotiation_profile() {
        let local = LocalIdentity::generate(uuid::Uuid::new_v4().to_string(), &[ML]).unwrap();
        let remote = uuid::Uuid::new_v4().to_string();
        let digest = "b".repeat(64);
        let create = |q| {
            KemRefreshRequestPayload::pinned_request(
                &local,
                &remote,
                &"c".repeat(64),
                q,
                Some(digest.clone()),
            )
            .unwrap()
        };
        let mut ml = create(false);
        assert_eq!(ml.version, 1);
        assert_eq!(ml.requested_suite_wire_ids, vec![ML.wire_id()]);
        assert_eq!(ml.route_scope, "lan");
        assert_ne!(ml.nonce, create(false).nonce);
        let q = create(true);
        assert_eq!(q.version, 2);
        assert_eq!(q.requested_suite_wire_ids, vec![Q.wire_id()]);
        let hash = ml.canonical_hash_hex().unwrap();
        ml.bonjour_endpoint_digest = Some("d".repeat(64));
        assert_ne!(hash, ml.canonical_hash_hex().unwrap());
    }
    #[test]
    fn cable_id_advertisement_and_authenticated_main_must_all_match() {
        let algorithm = SignatureAlgorithm::MlDsa65;
        let key = vec![17; algorithm.public_key_size()];
        let pin = fingerprint(algorithm, &key);
        let id = uuid::Uuid::new_v4().to_string();
        let selection = UsbSelection {
            location: "1-2".into(),
            vendor: 0x05ac,
            product: 0x12a8,
            android: false,
            peer_id: id.clone(),
            fingerprint: pin.clone(),
        };
        let mut ad = UsbPeer {
            device: format!("id:{id}"),
            fingerprint: pin.clone(),
            algorithm: "ML-DSA-65".into(),
            name: "Tablet".into(),
        };
        selection.require_advertisement(&ad).unwrap();
        ad.fingerprint = "5".repeat(64);
        assert!(selection.require_advertisement(&ad).is_err());
        ad.fingerprint = pin.clone();
        ad.device = uuid::Uuid::new_v4().to_string();
        assert!(selection.require_advertisement(&ad).is_err());
        let peer = PeerIdentity {
            device_id: id.clone(),
            public_key_fingerprint: pin.clone(),
            signing_algorithm: algorithm,
            signing_public_key: key,
            kem_public_key: vec![],
            platform: Platform::Unknown,
            protocol_version: "1".into(),
        };
        let check = |target: &str, fp: &str, suite, trusted| {
            require_authority(&peer, Some(target), Some(fp), suite, trusted)
        };
        check(&id, &pin, ML, true).unwrap();
        assert!(check(&id, &pin, ML, false).is_err());
        assert!(check(&id, &pin, CryptoSuiteId::X25519Aes256GcmEd25519, true).is_err());
        assert!(check(&ad.device, &pin, ML, true).is_err());
        assert!(check(&id, &"0".repeat(64), ML, true).is_err());
        assert!(selection.require_pin(&id).is_err());
    }
}
