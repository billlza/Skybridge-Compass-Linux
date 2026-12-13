use super::*;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::LazyLock;
use tokio::sync::watch;

// Wake idle transports as soon as local authorization can have been removed.
// Register before reading trust so that a concurrent removal cannot be missed.
static RETIREMENTS: LazyLock<watch::Sender<()>> = LazyLock::new(|| watch::channel(()).0);

/// Locally confirmed maintenance on a specific pairing.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TrustAction {
    /// Keep the pinned identity and signed generation floor, discard the KEM cache.
    Repair,
    /// Remove the approval, its known aliases and mutual comparison records.
    Forget,
}

/// One local enrollment. A legacy approval and the absence of approval are distinct.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PairingStamp(Option<Uuid>);

impl std::fmt::Debug for PairingStamp {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PairingStamp(..)")
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(in crate::p2p) struct PairingPin {
    pub(in crate::p2p) id: String,
    pub(in crate::p2p) algorithm: SignatureAlgorithm,
    pub(in crate::p2p) fingerprint: String,
    // Older stores did not assign an instance. Keep their original conversation
    // scope until a deliberate removal, never mint one on a regular refresh.
    pub(in crate::p2p) instance: Option<Uuid>,
}

impl PairingPin {
    fn matches(&self, peer: &TrustedPeer) -> bool {
        peer.verified
            && peer.pairing_instance == self.instance
            && self.id == peer.device_id
            && authoritative_fingerprint_for_algorithm(peer, self.algorithm)
                .is_some_and(|fp| fp.eq_ignore_ascii_case(&self.fingerprint))
    }
    pub(in crate::p2p) fn check(&self, store: &TrustStore) -> Result<(), TrustError> {
        if store
            .data
            .peers
            .get(&self.id)
            .is_some_and(|entry| self.matches(entry))
        {
            Ok(())
        } else {
            Err(TrustError::ApprovalRequired)
        }
    }
}

impl SignedKemRefreshState {
    // Equal generations may be imported again only with exactly the same keys.
    // Canonical length-delimited encoding makes this independent of map order.
    fn key_digest(keys: &HashMap<u16, Vec<u8>>) -> [u8; 32] {
        let mut ordered: Vec<_> = keys.iter().collect();
        ordered.sort_unstable_by_key(|(suite, _)| **suite);
        let mut digest = Sha256::new();
        digest.update(b"skybridge/signed-kem-cache/1");
        for (suite, key) in ordered {
            digest.update(suite.to_be_bytes());
            digest.update((key.len() as u64).to_be_bytes());
            digest.update(key);
        }
        digest.finalize().into()
    }
    pub(super) fn matches_keys(&self, incoming: &HashMap<u16, Vec<u8>>) -> bool {
        match self.cleared_key_digest {
            Some(expected) => {
                self.kem_public_keys.is_empty() && Self::key_digest(incoming) == expected
            }
            None => self.kem_public_keys == *incoming,
        }
    }
}

impl TrustedPeer {
    pub(super) fn stamp(&self) -> Option<PairingStamp> {
        self.verified.then_some(PairingStamp(self.pairing_instance))
    }
    fn repair(&mut self) {
        self.kem_public_keys.clear();
        self.kem_authority_fingerprint = None;
        if let Some(signed) = &mut self.signed_kem_refresh {
            if signed.cleared_key_digest.is_none() {
                signed.cleared_key_digest =
                    Some(SignedKemRefreshState::key_digest(&signed.kem_public_keys));
            }
            signed.kem_public_keys.clear();
        }
    }
}

impl TrustStore {
    pub(in crate::p2p) fn pairing_instance(&self, id: &str) -> Option<Uuid> {
        self.data
            .peers
            .get(id)
            .filter(|p| p.verified)
            .and_then(|p| p.pairing_instance)
    }
    /// Match the reviewed local pairing across asynchronous WebRTC confirmation.
    pub fn pairing_stamp(&self, id: &str) -> Option<PairingStamp> {
        self.data.peers.get(id).and_then(TrustedPeer::stamp)
    }

    /// Notify live sessions to recheck their own enrollment after local removal.
    pub fn retirement_events() -> watch::Receiver<()> {
        RETIREMENTS.subscribe()
    }
    pub(super) fn notify_retirement() {
        RETIREMENTS.send_replace(());
    }
    pub(in crate::p2p) fn pairing_pin(
        &self,
        peer: &PeerIdentity,
    ) -> Result<PairingPin, TrustError> {
        let pin = PairingPin {
            id: peer.device_id.clone(),
            algorithm: peer.signing_algorithm,
            fingerprint: peer.public_key_fingerprint.clone(),
            instance: self.pairing_instance(&peer.device_id),
        };
        pin.check(self)?;
        Ok(pin)
    }

    pub(in crate::p2p) fn maintain_pairing(
        &mut self,
        pin: &PairingPin,
        action: TrustAction,
        require_current: impl FnOnce() -> Result<(), TrustError>,
    ) -> Result<HashSet<String>, TrustError> {
        let mut related = HashSet::new();
        self.try_update_data_with_precommit(
            |data| {
                let selected = data
                    .peers
                    .get(&pin.id)
                    .filter(|p| pin.matches(p))
                    .ok_or(TrustError::ApprovalRequired)?;
                related.insert(pin.id.clone());
                related.extend(selected.current_device_id.iter().cloned());
                related.extend(selected.known_device_ids.iter().cloned());
                // Only authenticated relationships can add an alias. Never match
                // display names, addresses or discovery hints. A conflicting pin
                // requires fresh inspection, not a wider deletion.
                loop {
                    let count = related.len();
                    for (id, peer) in &data.peers {
                        if !peer.verified
                            || !(related.contains(id)
                                || peer
                                    .current_device_id
                                    .as_ref()
                                    .is_some_and(|v| related.contains(v))
                                || peer.known_device_ids.iter().any(|v| related.contains(v)))
                        {
                            continue;
                        }
                        if !authoritative_fingerprint_for_algorithm(peer, pin.algorithm)
                            .is_some_and(|fp| fp.eq_ignore_ascii_case(&pin.fingerprint))
                        {
                            return Err(TrustError::Conflict(
                                "linked device has another signing identity".into(),
                            ));
                        }
                        related.insert(id.clone());
                        related.extend(peer.current_device_id.iter().cloned());
                        related.extend(peer.known_device_ids.iter().cloned());
                    }
                    if related.len() == count {
                        break;
                    }
                }
                for id in &related {
                    match action {
                        TrustAction::Forget => {
                            data.peers.remove(id);
                        }
                        TrustAction::Repair => {
                            if let Some(entry) = data.peers.get_mut(id) {
                                entry.repair();
                            }
                        }
                    }
                }
                Ok(())
            },
            require_current,
        )?;
        if action == TrustAction::Forget {
            Self::notify_retirement();
        }
        Ok(related)
    }
}
