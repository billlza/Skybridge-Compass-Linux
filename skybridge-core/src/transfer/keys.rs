//! Transfer key registry (PQC session keys).

use std::collections::HashMap;
use std::sync::{Arc, Weak};

use parking_lot::RwLock;

use crate::p2p::SessionKeys;

struct TransferKeyEntry {
    connection_id: String,
    generation: uuid::Uuid,
    keys: SessionKeys,
    #[cfg(unix)]
    classic: Option<ClassicBinding>,
}

/// Stores PQC session keys per peer for file transfer encryption.
#[derive(Default)]
pub struct TransferKeyStore {
    inner: RwLock<HashMap<String, TransferKeyEntry>>,
    #[cfg(unix)]
    pub(super) receiver: RwLock<Option<super::classic::ReceiveOptions>>,
}

/// Connection-owned capability for a peer's file-transfer session keys.
///
/// Dropping an older lease never removes a replacement registered by a newer
/// connection to the same peer.
pub(crate) struct TransferKeyLease {
    store: Weak<TransferKeyStore>,
    peer_id: String,
    connection_id: String,
    generation: uuid::Uuid,
}

impl TransferKeyStore {
    /// Create a new key store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register session keys owned by one exact live connection generation.
    pub(crate) fn register_for_connection(
        self: &Arc<Self>,
        peer_id: impl Into<String>,
        connection_id: impl Into<String>,
        keys: SessionKeys,
    ) -> TransferKeyLease {
        let peer_id = peer_id.into();
        let connection_id = connection_id.into();
        let generation = uuid::Uuid::new_v4();
        self.inner.write().insert(
            peer_id.clone(),
            TransferKeyEntry {
                connection_id: connection_id.clone(),
                generation,
                keys,
                #[cfg(unix)]
                classic: None,
            },
        );
        TransferKeyLease {
            store: Arc::downgrade(self),
            peer_id,
            connection_id,
            generation,
        }
    }

    /// Get the file-receive key for a peer.
    pub(crate) fn recv_file_key(&self, peer_id: &str) -> Option<Vec<u8>> {
        self.inner
            .read()
            .get(peer_id)
            .map(|entry| entry.keys.recv_file_key.clone())
    }

    fn remove_exact(
        &self,
        peer_id: &str,
        connection_id: &str,
        generation: uuid::Uuid,
    ) -> Option<TransferKeyEntry> {
        let mut entries = self.inner.write();
        let matches = entries.get(peer_id).is_some_and(|entry| {
            entry.connection_id == connection_id && entry.generation == generation
        });
        if matches {
            entries.remove(peer_id)
        } else {
            None
        }
    }
}

impl Drop for TransferKeyLease {
    fn drop(&mut self) {
        if let Some(store) = self.store.upgrade() {
            store.remove_exact(&self.peer_id, &self.connection_id, self.generation);
        }
    }
}

#[cfg(unix)]
use super::classic::{ClassicTarget, Route, Session, SessionState};

#[cfg(unix)]
struct ClassicBinding {
    route: Route,
    live: tokio::sync::watch::Sender<SessionState>,
}

#[cfg(unix)]
impl TransferKeyLease {
    /// Retire the route before waking admitted workers. Dropping a revoked or
    /// superseded lease never grants the right to suspend an inbound prefix.
    pub(crate) fn transport_interrupted(self) {
        if let Some(store) = self.store.upgrade()
            && let Some(entry) =
                store.remove_exact(&self.peer_id, &self.connection_id, self.generation)
            && let Some(binding) = entry.classic
        {
            binding.live.send_replace(SessionState::Interrupted);
        }
    }

    pub(crate) fn current_tcp_material(
        &self,
        peer: &str,
        connection: &str,
        keys: &SessionKeys,
    ) -> bool {
        self.store.upgrade().is_some_and(|store| {
            store.inner.read().get(peer).is_some_and(|entry| {
                self.generation == entry.generation
                    && entry.connection_id == connection
                    && entry.keys.transcript_hash() == keys.transcript_hash()
            })
        })
    }

    pub(crate) fn bind_classic(&mut self, route: Route) -> std::io::Result<()> {
        let store = self
            .store
            .upgrade()
            .ok_or_else(|| std::io::Error::other("file session owner ended"))?;
        let mut entries = store.inner.write();
        let entry = entries
            .get_mut(&self.peer_id)
            .filter(|entry| {
                self.generation == entry.generation
                    && self.connection_id == entry.connection_id
                    && self.peer_id == route.peer.device_id
                    && entry.keys.transcript_hash == route.transcript
            })
            .ok_or_else(|| std::io::Error::other("stale classic file authority"))?;
        if let Some(bound) = entry.classic.as_ref() {
            if bound.route.same_offer(&route) {
                return Ok(());
            }
            self.generation = uuid::Uuid::new_v4();
            entry.generation = self.generation;
        }
        let (live, _) = tokio::sync::watch::channel(SessionState::Live);
        entry.classic = Some(ClassicBinding { route, live });
        Ok(())
    }
}

#[cfg(unix)]
impl TransferKeyStore {
    /// Available only after Finished, trusted encrypted identity exchange and
    /// consumer activation for this exact session. Revocation removes it.
    pub fn verified_usb_session(
        &self,
        peer: &str,
        connection: &str,
    ) -> Option<(String, crate::crypto::suite::CryptoSuiteId)> {
        let entries = self.inner.read();
        let entry = entries.get(peer)?;
        let route = &entry.classic.as_ref()?.route;
        (entry.connection_id == connection
            && matches!(route.carrier, super::classic::Carrier::Usb(_)))
        .then(|| {
            (
                route.peer.public_key_fingerprint.clone(),
                entry.keys.suite_id,
            )
        })
    }

    /// File endpoints come exclusively from the current, approved pairing exchange.
    pub fn classic_targets(&self) -> Vec<ClassicTarget> {
        let mut result = self
            .inner
            .read()
            .values()
            .filter_map(|entry| {
                let route = &entry.classic.as_ref()?.route;
                route.port.map(|_| route.target(entry.generation))
            })
            .collect::<Vec<_>>();
        result.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        result
    }

    pub(super) fn classic_session(
        &self,
        peer: &str,
        generation: Option<uuid::Uuid>,
        connection: Option<&str>,
    ) -> Option<Session> {
        let entries = self.inner.read();
        let entry = entries.get(peer)?;
        let bound = entry.classic.as_ref()?;
        if generation.is_some_and(|id| id != entry.generation)
            || connection.is_some_and(|id| id != entry.connection_id)
        {
            return None;
        }
        Some(Session {
            route: bound.route.clone(),
            keys: entry.keys.clone(),
            live: bound.live.subscribe(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::suite::CryptoSuiteId;
    use crate::p2p::HandshakeRole;

    fn keys(marker: u8) -> SessionKeys {
        SessionKeys {
            suite_id: CryptoSuiteId::X25519Aes256GcmEd25519,
            send_control_key: vec![marker; 32],
            recv_control_key: vec![marker; 32],
            send_video_key: vec![marker; 32],
            recv_video_key: vec![marker; 32],
            send_file_key: vec![marker; 32],
            recv_file_key: vec![marker; 32],
            epoch: 1,
            role: HandshakeRole::Initiator,
            transcript_hash: vec![marker; 32],
        }
    }

    #[test]
    fn stale_connection_lease_cannot_remove_replacement_keys() {
        let store = Arc::new(TransferKeyStore::new());
        let old = store.register_for_connection("peer", "old", keys(1));
        let current = store.register_for_connection("peer", "current", keys(2));

        drop(old);
        assert_eq!(store.recv_file_key("peer"), Some(vec![2; 32]));

        drop(current);
        assert_eq!(store.recv_file_key("peer"), None);
    }

    #[test]
    fn same_connection_rekey_replaces_file_keys_without_a_removal_gap() {
        let store = Arc::new(TransferKeyStore::new());
        let mut lease = Some(store.register_for_connection("peer", "connection", keys(1)));
        assert!(lease.is_some());
        assert_eq!(store.recv_file_key("peer"), Some(vec![1; 32]));
        lease = Some(store.register_for_connection("peer", "connection", keys(2)));

        assert_eq!(store.recv_file_key("peer"), Some(vec![2; 32]));
        drop(lease);
        assert_eq!(store.recv_file_key("peer"), None);
    }
}
