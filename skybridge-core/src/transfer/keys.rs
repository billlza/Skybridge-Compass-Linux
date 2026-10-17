//! Transfer key registry (PQC session keys).

use std::collections::HashMap;
use std::sync::{Arc, Weak};

use parking_lot::RwLock;

use crate::p2p::SessionKeys;

struct TransferKeyEntry {
    connection_id: String,
    generation: uuid::Uuid,
    keys: SessionKeys,
}

/// Stores PQC session keys per peer for file transfer encryption.
#[derive(Default)]
pub struct TransferKeyStore {
    inner: RwLock<HashMap<String, TransferKeyEntry>>,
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
        Self {
            inner: RwLock::new(HashMap::new()),
        }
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

    fn remove_exact(&self, peer_id: &str, connection_id: &str, generation: uuid::Uuid) {
        let mut entries = self.inner.write();
        let matches = entries.get(peer_id).is_some_and(|entry| {
            entry.connection_id == connection_id && entry.generation == generation
        });
        if matches {
            entries.remove(peer_id);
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
