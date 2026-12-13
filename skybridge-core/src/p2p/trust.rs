//! Trust store for peer identity and KEM public keys.

mod maintenance;
pub(super) use maintenance::PairingPin;
pub use maintenance::{PairingStamp, TrustAction};

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
#[cfg(test)]
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

#[cfg(not(test))]
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use super::persistence_lock::{PersistenceLockError, acquire_exclusive_persistence_lock};
use crate::crypto::signature::SignatureAlgorithm;
use crate::crypto::suite::CryptoSuiteId;
use crate::p2p::admission::{ApprovedPeerTrustTransaction, ValidatedPairingIdentity};
use crate::p2p::types::{P2PError, PeerIdentity};

static TRUST_STORE_PROCESS_LOCK: Mutex<()> = Mutex::new(());
static TRUST_STORE_REVISION: AtomicU64 = AtomicU64::new(1);

/// Trust store errors
#[derive(Debug, Error)]
pub enum TrustError {
    /// Project directory unavailable
    #[error("Trust store directory unavailable")]
    NoProjectDir,
    /// IO error
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    /// Serialization error
    #[error("Serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    /// Trust-store path is not a regular, private application path.
    #[error("Unsafe trust store path {path}: {reason}")]
    UnsafePath {
        /// Canonical trust-store path that failed validation.
        path: PathBuf,
        /// Stable validation class suitable for diagnostics.
        reason: &'static str,
    },
    /// Trust-store access could not be synchronized safely.
    #[error("Trust store synchronization failed: {0}")]
    Synchronization(String),
    /// The caller attempted to persist identity material without a local approval.
    #[error("Peer trust approval is required")]
    ApprovalRequired,
    /// The transcript-bound operator approval expired before durable commit.
    #[error("Peer trust approval expired before commit")]
    ApprovalExpired,
    /// A verified authority cannot be replaced by an unrelated wire payload.
    #[error("Peer trust conflict: {0}")]
    Conflict(String),
    /// The system clock cannot represent the Unix timestamp required by signed refresh expiry.
    #[error("System clock is before the Unix epoch")]
    SystemClockBeforeUnixEpoch,
}

impl From<TrustError> for P2PError {
    fn from(error: TrustError) -> Self {
        Self::TrustStore(error.to_string())
    }
}

impl From<PersistenceLockError> for TrustError {
    fn from(error: PersistenceLockError) -> Self {
        match error {
            PersistenceLockError::Io(error) => Self::Io(error),
            PersistenceLockError::UnsafePath { path, reason } => Self::UnsafePath { path, reason },
            PersistenceLockError::Poisoned(message) => Self::Synchronization(message),
            PersistenceLockError::UnstablePath(path) => {
                Self::Synchronization(format!("lock path remained unstable: {}", path.display()))
            }
            PersistenceLockError::TimedOut(path) => Self::Synchronization(format!(
                "timed out waiting for persistence lock: {}",
                path.display()
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct TrustStoreData {
    peers: HashMap<String, TrustedPeer>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignedKemRefreshState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cleared_key_digest: Option<[u8; 32]>,
    #[serde(default = "legacy_signed_refresh_version")]
    version: u32,
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    os_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    permitted_suite_wire_ids: Option<Vec<u16>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    q_periapt_auth_profile: Option<String>,
    authority_fingerprint: String,
    generation: u64,
    key_id: String,
    #[serde(default)]
    expires_at_unix_millis: i64,
    #[serde(default)]
    kem_public_keys: HashMap<u16, Vec<u8>>,
}

fn legacy_signed_refresh_version() -> u32 {
    super::signed_kem_refresh::SKR1_VERSION
}

/// Cryptographically verified signed refresh material ready for one atomic trust-store import.
pub(crate) struct VerifiedSignedKemRefresh {
    pub(crate) version: u32,
    pub(crate) platform: Option<String>,
    pub(crate) os_version: Option<String>,
    pub(crate) permitted_suite_wire_ids: Option<Vec<u16>>,
    pub(crate) q_periapt_auth_profile: Option<String>,
    pub(crate) trust_store_device_id: String,
    pub(crate) authority_fingerprint: String,
    pub(crate) generation: u64,
    pub(crate) key_id: String,
    pub(crate) expires_at_unix_millis: i64,
    pub(crate) kem_public_keys: HashMap<CryptoSuiteId, Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TrustedPeer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pairing_instance: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mutual_webrtc_fingerprint: Option<String>,
    device_id: String,
    #[serde(default)]
    verified: bool,
    #[serde(default)]
    signing_fingerprint: String,
    #[serde(default)]
    signing_algorithm: Option<SignatureAlgorithm>,
    #[serde(default)]
    protocol_signing_algorithm: Option<SignatureAlgorithm>,
    #[serde(default)]
    protocol_public_key_fingerprint: Option<String>,
    #[serde(default)]
    current_device_id: Option<String>,
    #[serde(default)]
    known_device_ids: Vec<String>,
    #[serde(default)]
    current_path_lifecycle_state: Option<CurrentPathLifecycleState>,
    #[serde(default)]
    kem_public_keys: HashMap<u16, Vec<u8>>,
    #[serde(default)]
    kem_authority_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signed_kem_refresh: Option<SignedKemRefreshState>,
}

fn authoritative_fingerprint_for_algorithm(
    peer: &TrustedPeer,
    algorithm: SignatureAlgorithm,
) -> Option<&str> {
    if peer.current_path_lifecycle_state == Some(CurrentPathLifecycleState::Active)
        && peer.protocol_signing_algorithm == Some(algorithm)
    {
        return peer
            .protocol_public_key_fingerprint
            .as_deref()
            .filter(|fingerprint| !fingerprint.is_empty());
    }
    if peer.signing_algorithm == Some(algorithm) && !peer.signing_fingerprint.is_empty() {
        return Some(peer.signing_fingerprint.as_str());
    }
    None
}

fn active_authority_fingerprint(peer: &TrustedPeer) -> Option<&str> {
    if peer.current_path_lifecycle_state == Some(CurrentPathLifecycleState::Active) {
        peer.protocol_public_key_fingerprint
            .as_deref()
            .filter(|fingerprint| !fingerprint.is_empty())
    } else if !peer.signing_fingerprint.is_empty() {
        Some(peer.signing_fingerprint.as_str())
    } else {
        None
    }
}

fn ensure_approval_is_live(expires_at: Instant) -> Result<(), TrustError> {
    if Instant::now() >= expires_at {
        Err(TrustError::ApprovalExpired)
    } else {
        Ok(())
    }
}

fn current_unix_millis() -> Result<i64, TrustError> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| TrustError::SystemClockBeforeUnixEpoch)?;
    i64::try_from(elapsed.as_millis()).map_err(|_| TrustError::SystemClockBeforeUnixEpoch)
}

fn ensure_signed_refresh_is_live(expires_at_unix_millis: i64) -> Result<(), TrustError> {
    if expires_at_unix_millis <= current_unix_millis()? {
        Err(TrustError::Conflict(
            "signed KEM refresh expired before commit".to_string(),
        ))
    } else {
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CurrentPathLifecycleState {
    Active,
    ReverificationRequired,
    Quarantined,
    Revoked,
}

/// Local trust policy gates enforced by the connection stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ConnectionTrustPolicy {
    /// Reject peers that do not already have a verified trust record.
    pub block_unknown: bool,
    /// Require an exact, locally approved authority pin for the authenticated peer.
    /// Discovery observations never satisfy this policy.
    pub require_verification: bool,
}

/// Trusted peer summary for UI display
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedPeerSummary {
    /// Peer device ID
    pub device_id: String,
    /// Signing key fingerprint (SHA-256 hex)
    pub signing_fingerprint: String,
    /// Signing algorithm
    pub signing_algorithm: Option<SignatureAlgorithm>,
    /// Current-path authoritative fingerprint when available.
    pub protocol_public_key_fingerprint: Option<String>,
}

/// Peer trust store
#[derive(Debug)]
pub struct TrustStore {
    path: PathBuf,
    data: TrustStoreData,
}

#[derive(PartialEq, Eq)]
enum TrustCommit {
    Control,
    MutualWebRtc,
    SigningIdentity,
}

impl TrustStore {
    /// Process-local revision used to invalidate session authorization caches
    /// after any successful trust-store mutation.
    pub fn revision() -> u64 {
        TRUST_STORE_REVISION.load(Ordering::Acquire)
    }
    /// Load trust store from disk (or create empty)
    pub fn load() -> Result<Self, TrustError> {
        let path = Self::store_path()?;
        Self::load_at(path)
    }

    fn write_data_unlocked_with_precommit<F>(&self, precommit: F) -> Result<(), TrustError>
    where
        F: FnOnce() -> Result<(), TrustError>,
    {
        let parent = self.path.parent().ok_or_else(|| TrustError::UnsafePath {
            path: self.path.clone(),
            reason: "trust store path has no parent directory",
        })?;
        Self::ensure_parent_directory(parent)?;
        match fs::symlink_metadata(&self.path) {
            Ok(metadata) => Self::validate_store_file(&self.path, &metadata)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }

        let serialized = serde_json::to_string_pretty(&self.data)?;
        let store_name = self
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| TrustError::UnsafePath {
                path: self.path.clone(),
                reason: "trust store filename is not valid UTF-8",
            })?;
        let tmp_path = parent.join(format!(".{store_name}.{}.tmp", Uuid::new_v4()));

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut temp_file = options.open(&tmp_path)?;
        let transaction = (|| -> Result<(), TrustError> {
            temp_file.write_all(serialized.as_bytes())?;
            temp_file.sync_all()?;
            drop(temp_file);
            precommit()?;
            fs::rename(&tmp_path, &self.path)?;
            File::open(parent)?.sync_all()?;
            Ok(())
        })();

        if let Err(error) = transaction {
            match fs::remove_file(&tmp_path) {
                Ok(()) => {}
                Err(cleanup_error) if cleanup_error.kind() == std::io::ErrorKind::NotFound => {}
                Err(cleanup_error) => {
                    return Err(TrustError::Synchronization(format!(
                        "transaction failed ({error}); temporary file cleanup failed ({cleanup_error})"
                    )));
                }
            }
            return Err(error);
        }
        Ok(())
    }

    /// Atomically commit a peer identity and its complete KEM set after local
    /// transcript-bound approval.
    pub fn commit_approved_peer(
        &mut self,
        transaction: ApprovedPeerTrustTransaction,
    ) -> Result<(), TrustError> {
        self.commit_peer(transaction, TrustCommit::Control, || Ok(()))
    }

    /// Store bilateral WebRTC evidence atomically with its exact signing authority.
    pub fn commit_mutual_webrtc_peer(
        &mut self,
        transaction: ApprovedPeerTrustTransaction,
        proof: super::MutualWebRtcApproval,
    ) -> Result<(), TrustError> {
        if transaction.pairing.transcript_hash != proof.0 {
            return Err(TrustError::Conflict(
                "WebRTC approval transcript changed".into(),
            ));
        }
        self.commit_peer(transaction, TrustCommit::MutualWebRtc, || Ok(()))
    }

    /// Existing TCP or legacy local-only approvals do not prove two-party comparison.
    pub fn remembers_webrtc_authority(&self, peer: &PeerIdentity) -> Result<bool, TrustError> {
        let Some(entry) = self.data.peers.get(&peer.device_id) else {
            return Ok(false);
        };
        if !entry.verified {
            return Ok(false);
        }
        let matches = authoritative_fingerprint_for_algorithm(entry, peer.signing_algorithm)
            .is_some_and(|pin| pin.eq_ignore_ascii_case(&peer.public_key_fingerprint));
        if !matches {
            return Err(TrustError::Conflict(
                "signing identity changed for this device".into(),
            ));
        }
        Ok(entry
            .mutual_webrtc_fingerprint
            .as_deref()
            .is_some_and(|pin| pin.eq_ignore_ascii_case(&peer.public_key_fingerprint)))
    }

    /// Commit a signing pin only, preserving previously authenticated KEM material.
    pub(super) fn commit_protocol_identity(
        &mut self,
        transaction: ApprovedPeerTrustTransaction,
        require_current: impl FnOnce() -> Result<(), P2PError>,
    ) -> Result<(), TrustError> {
        if !transaction.pairing.kem_public_keys.is_empty()
            || transaction.pairing.peer.signing_algorithm != SignatureAlgorithm::MlDsa65
        {
            return Err(TrustError::Conflict(
                "identity binding may only commit a signing pin".into(),
            ));
        }
        self.commit_peer(transaction, TrustCommit::SigningIdentity, || {
            require_current().map_err(|error| TrustError::Conflict(error.to_string()))
        })
    }

    fn commit_peer(
        &mut self,
        transaction: ApprovedPeerTrustTransaction,
        source: TrustCommit,
        require_current: impl FnOnce() -> Result<(), TrustError>,
    ) -> Result<(), TrustError> {
        ensure_approval_is_live(transaction.pairing.expires_at)?;
        let pairing = transaction.pairing;
        let expires_at = pairing.expires_at;
        let peer = pairing.peer;
        let kem_public_keys = pairing.kem_public_keys;
        let reviewed = self.pairing_stamp(&peer.device_id);
        self.try_update_data_with_precommit(
            move |data| {
                if source == TrustCommit::MutualWebRtc
                    && reviewed != data.peers.get(&peer.device_id).and_then(TrustedPeer::stamp)
                {
                    return Err(TrustError::ApprovalExpired);
                }
                if let Some(existing) = data.peers.get(&peer.device_id)
                    && existing.verified
                {
                    let pinned =
                        authoritative_fingerprint_for_algorithm(existing, peer.signing_algorithm);
                    let Some(pinned) = pinned else {
                        return Err(TrustError::Conflict(format!(
                            "authority rotation requires a signed rotation transaction for {}",
                            peer.device_id
                        )));
                    };
                    if !pinned.eq_ignore_ascii_case(&peer.public_key_fingerprint) {
                        return Err(TrustError::Conflict(format!(
                            "approved fingerprint differs for {}",
                            peer.device_id
                        )));
                    }
                    if source == TrustCommit::SigningIdentity {
                        return Ok(());
                    }
                }

                let entry =
                    data.peers
                        .entry(peer.device_id.clone())
                        .or_insert_with(|| TrustedPeer {
                            pairing_instance: None,
                            mutual_webrtc_fingerprint: None,
                            device_id: peer.device_id.clone(),
                            verified: false,
                            signing_fingerprint: String::new(),
                            signing_algorithm: None,
                            protocol_signing_algorithm: None,
                            protocol_public_key_fingerprint: None,
                            current_device_id: Some(peer.device_id.clone()),
                            known_device_ids: vec![peer.device_id.clone()],
                            current_path_lifecycle_state: None,
                            kem_public_keys: HashMap::new(),
                            kem_authority_fingerprint: None,
                            signed_kem_refresh: None,
                        });

                if source == TrustCommit::MutualWebRtc {
                    entry.mutual_webrtc_fingerprint = Some(peer.public_key_fingerprint.clone());
                }
                if !entry.verified {
                    entry.pairing_instance = Some(Uuid::new_v4());
                }
                entry.verified = true;
                entry.current_device_id = Some(peer.device_id.clone());
                if !entry
                    .known_device_ids
                    .iter()
                    .any(|id| id == &peer.device_id)
                {
                    entry.known_device_ids.push(peer.device_id.clone());
                }
                match peer.signing_algorithm {
                    SignatureAlgorithm::MlDsa65 => {
                        entry.protocol_signing_algorithm = Some(peer.signing_algorithm);
                        entry.protocol_public_key_fingerprint =
                            Some(peer.public_key_fingerprint.clone());
                        entry.current_path_lifecycle_state =
                            Some(CurrentPathLifecycleState::Active);
                    }
                    SignatureAlgorithm::Ed25519 | SignatureAlgorithm::P256Ecdsa => {
                        entry.signing_algorithm = Some(peer.signing_algorithm);
                        entry.signing_fingerprint = peer.public_key_fingerprint.clone();
                        if entry.protocol_public_key_fingerprint.is_none() {
                            entry.protocol_signing_algorithm = Some(peer.signing_algorithm);
                            entry.protocol_public_key_fingerprint =
                                Some(peer.public_key_fingerprint.clone());
                            entry.current_path_lifecycle_state =
                                Some(CurrentPathLifecycleState::Active);
                        }
                    }
                }
                let is_active_authority =
                    active_authority_fingerprint(entry).is_some_and(|fingerprint| {
                        fingerprint.eq_ignore_ascii_case(&peer.public_key_fingerprint)
                    });
                if !is_active_authority {
                    return Err(TrustError::Conflict(format!(
                        "KEM keys cannot replace the active authority for {}",
                        peer.device_id
                    )));
                }
                entry.kem_public_keys = kem_public_keys
                    .into_iter()
                    .map(|(suite, key)| (suite.wire_id(), key))
                    .collect();
                entry.kem_authority_fingerprint = Some(peer.public_key_fingerprint.clone());
                Ok(())
            },
            move || {
                require_current()?;
                ensure_approval_is_live(expires_at)
            },
        )
    }

    /// Atomically replace KEM keys learned on a session whose exact signing
    /// authority is already pinned. Unknown peers can never use this path to
    /// upgrade themselves to trusted.
    pub fn refresh_trusted_peer_kem_keys(
        &mut self,
        pairing: &ValidatedPairingIdentity,
    ) -> Result<(), TrustError> {
        ensure_approval_is_live(pairing.expires_at)?;
        let expires_at = pairing.expires_at;
        let peer = pairing.peer.clone();
        let kem_public_keys = pairing.kem_public_keys.clone();
        self.try_update_data_with_precommit(
            move |data| {
                let existing = data
                    .peers
                    .get_mut(&peer.device_id)
                    .ok_or(TrustError::ApprovalRequired)?;
                if !existing.verified {
                    return Err(TrustError::ApprovalRequired);
                }
                let pinned =
                    authoritative_fingerprint_for_algorithm(existing, peer.signing_algorithm);
                if !pinned.is_some_and(|fingerprint| {
                    fingerprint.eq_ignore_ascii_case(&peer.public_key_fingerprint)
                }) {
                    return Err(TrustError::Conflict(format!(
                        "authenticated authority is not pinned for {}",
                        peer.device_id
                    )));
                }
                if !active_authority_fingerprint(existing).is_some_and(|fingerprint| {
                    fingerprint.eq_ignore_ascii_case(&peer.public_key_fingerprint)
                }) {
                    return Err(TrustError::Conflict(format!(
                        "KEM refresh does not belong to the active authority for {}",
                        peer.device_id
                    )));
                }
                existing.kem_public_keys = kem_public_keys
                    .into_iter()
                    .map(|(suite, key)| (suite.wire_id(), key))
                    .collect();
                existing.kem_authority_fingerprint = Some(peer.public_key_fingerprint);
                Ok(())
            },
            move || ensure_approval_is_live(expires_at),
        )
    }

    /// Atomically merge a verified SKR key set under the already pinned
    /// protocol authority. This path cannot create trust or rotate authority.
    pub(crate) fn import_verified_signed_kem_refresh(
        &mut self,
        refresh: VerifiedSignedKemRefresh,
    ) -> Result<(), TrustError> {
        if refresh.generation == 0 || refresh.kem_public_keys.is_empty() {
            return Err(TrustError::Conflict(
                "signed KEM refresh has no generation or key material".to_string(),
            ));
        }
        if !super::signed_kem_refresh::valid_signed_refresh_profile(
            refresh.version,
            refresh.kem_public_keys.keys().map(CryptoSuiteId::wire_id),
            refresh.platform.as_deref(),
            refresh.os_version.as_deref(),
            refresh.permitted_suite_wire_ids.as_deref(),
            refresh.q_periapt_auth_profile.as_deref(),
        ) {
            return Err(TrustError::Conflict(
                "signed KEM refresh profile is invalid".to_string(),
            ));
        }
        if refresh.version == super::signed_kem_refresh::SKR3_VERSION
            && refresh
                .kem_public_keys
                .keys()
                .any(CryptoSuiteId::requires_runtime_admission)
            && !super::signed_kem_refresh::matches_local_q_profile(
                refresh.q_periapt_auth_profile.as_deref(),
            )
        {
            return Err(TrustError::Conflict(
                "negotiated Q key no longer matches the active local policy".to_owned(),
            ));
        }
        for (suite, public_key) in &refresh.kem_public_keys {
            let expected = crate::crypto::suite::CryptoSuite::from_id(*suite)
                .kem
                .public_key_size()
                .ok_or_else(|| {
                    TrustError::Conflict(format!(
                        "signed KEM refresh suite {suite:?} has no key contract"
                    ))
                })?;
            if !suite.is_negotiable() || !suite.is_pqc() || public_key.len() != expected {
                return Err(TrustError::Conflict(format!(
                    "signed KEM refresh contains invalid key material for {suite:?}"
                )));
            }
        }

        ensure_signed_refresh_is_live(refresh.expires_at_unix_millis)?;
        let version = refresh.version;
        let platform = refresh.platform;
        let os_version = refresh.os_version;
        let permitted_suite_wire_ids = refresh.permitted_suite_wire_ids;
        let q_periapt_auth_profile = refresh.q_periapt_auth_profile;
        let refresh_device_id = refresh.trust_store_device_id;
        let authority_fingerprint = refresh.authority_fingerprint;
        let generation = refresh.generation;
        let key_id = refresh.key_id;
        let expires_at_unix_millis = refresh.expires_at_unix_millis;
        let kem_public_keys = refresh
            .kem_public_keys
            .into_iter()
            .map(|(suite, public_key)| (suite.wire_id(), public_key))
            .collect::<HashMap<_, _>>();

        self.try_update_data_with_precommit(
            move |data| {
                let peer = data
                    .peers
                    .get_mut(&refresh_device_id)
                    .ok_or(TrustError::ApprovalRequired)?;
                if !peer.verified {
                    return Err(TrustError::ApprovalRequired);
                }
                let active_authority = active_authority_fingerprint(peer).ok_or_else(|| {
                    TrustError::Conflict(format!(
                        "peer {} has no active protocol authority",
                        refresh_device_id
                    ))
                })?;
                if !active_authority.eq_ignore_ascii_case(&authority_fingerprint) {
                    return Err(TrustError::Conflict(format!(
                        "signed KEM refresh authority is not pinned for {}",
                        refresh_device_id
                    )));
                }

                if let Some(current) = peer.signed_kem_refresh.as_ref() {
                    if !current
                        .authority_fingerprint
                        .eq_ignore_ascii_case(&authority_fingerprint)
                    {
                        return Err(TrustError::Conflict(format!(
                            "signed KEM refresh authority changed for {}",
                            refresh_device_id
                        )));
                    }
                    if generation < current.generation {
                        return Err(TrustError::Conflict(format!(
                            "signed KEM refresh generation rolled back for {}",
                            refresh_device_id
                        )));
                    }
                    if generation == current.generation
                        && (current.version != version
                            || current.platform != platform
                            || current.os_version != os_version
                            || current.permitted_suite_wire_ids != permitted_suite_wire_ids
                            || current.q_periapt_auth_profile != q_periapt_auth_profile
                            || current.key_id != key_id
                            || current.expires_at_unix_millis != expires_at_unix_millis
                            || !current.matches_keys(&kem_public_keys))
                    {
                        return Err(TrustError::Conflict(format!(
                            "signed KEM refresh reused a generation with different material for {}",
                            refresh_device_id
                        )));
                    }
                }

                peer.signed_kem_refresh = Some(SignedKemRefreshState {
                    cleared_key_digest: None,
                    version,
                    platform,
                    os_version,
                    permitted_suite_wire_ids,
                    q_periapt_auth_profile,
                    authority_fingerprint,
                    generation,
                    key_id,
                    expires_at_unix_millis,
                    kem_public_keys,
                });
                Ok(())
            },
            move || ensure_signed_refresh_is_live(expires_at_unix_millis),
        )
    }

    /// Highest imported signed refresh generation still owned by the active authority.
    pub(crate) fn signed_kem_refresh_generation(&self, device_id: &str) -> Option<u64> {
        let peer = self.data.peers.get(device_id)?;
        if !peer.verified {
            return None;
        }
        let active = active_authority_fingerprint(peer)?;
        let refresh = peer.signed_kem_refresh.as_ref()?;
        active
            .eq_ignore_ascii_case(&refresh.authority_fingerprint)
            .then_some(refresh.generation)
    }

    /// List trusted peers for UI display
    pub fn list_peers(&self) -> Vec<TrustedPeerSummary> {
        let mut peers: Vec<TrustedPeerSummary> = self
            .data
            .peers
            .values()
            .filter(|peer| peer.verified)
            .map(|peer| TrustedPeerSummary {
                device_id: peer.device_id.clone(),
                signing_fingerprint: peer.signing_fingerprint.clone(),
                signing_algorithm: peer.signing_algorithm,
                protocol_public_key_fingerprint: peer.protocol_public_key_fingerprint.clone(),
            })
            .collect();
        peers.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        peers
    }

    /// Check whether a device is trusted (present in the trust store).
    pub fn is_trusted(&self, device_id: &str) -> bool {
        self.data
            .peers
            .get(device_id)
            .map(|peer| peer.verified)
            .unwrap_or(false)
    }

    /// Check whether a device has any local record (trusted or observed).
    pub fn has_peer(&self, device_id: &str) -> bool {
        self.data.peers.contains_key(device_id)
    }

    /// Update or insert a peer fingerprint observed from discovery.
    ///
    /// This never upgrades a peer to trusted and never overwrites a verified fingerprint pin.
    pub fn upsert_peer_fingerprint(
        &mut self,
        device_id: &str,
        fingerprint: &str,
    ) -> Result<(), TrustError> {
        if device_id.is_empty() || fingerprint.is_empty() {
            return Ok(());
        }
        self.update_data(|data| {
            let entry = data
                .peers
                .entry(device_id.to_string())
                .or_insert_with(|| TrustedPeer {
                    pairing_instance: None,
                    mutual_webrtc_fingerprint: None,
                    device_id: device_id.to_string(),
                    verified: false,
                    signing_fingerprint: fingerprint.to_string(),
                    signing_algorithm: None,
                    protocol_signing_algorithm: None,
                    protocol_public_key_fingerprint: None,
                    current_device_id: None,
                    known_device_ids: Vec::new(),
                    current_path_lifecycle_state: None,
                    kem_public_keys: HashMap::new(),
                    kem_authority_fingerprint: None,
                    signed_kem_refresh: None,
                });
            if !entry.verified {
                entry.signing_fingerprint = fingerprint.to_string();
            }
        })
    }

    /// Fetch peer KEM public keys by suite
    pub fn peer_kem_keys(&self, device_id: &str) -> HashMap<CryptoSuiteId, Vec<u8>> {
        let mut result = HashMap::new();
        let Some(peer) = self.data.peers.get(device_id) else {
            return result;
        };
        if !peer.verified {
            return result;
        }
        let Some(authoritative_fingerprint) = active_authority_fingerprint(peer) else {
            return result;
        };

        if peer
            .kem_authority_fingerprint
            .as_deref()
            .is_some_and(|fingerprint| fingerprint.eq_ignore_ascii_case(authoritative_fingerprint))
        {
            for (wire_id, key) in &peer.kem_public_keys {
                if let Some(suite) = CryptoSuiteId::from_wire_id(*wire_id) {
                    result.insert(suite, key.clone());
                }
            }
        }

        let Some(refresh) = peer.signed_kem_refresh.as_ref() else {
            return result;
        };
        if refresh.cleared_key_digest.is_some()
            || !refresh
                .authority_fingerprint
                .eq_ignore_ascii_case(authoritative_fingerprint)
        {
            return result;
        }
        let now = match current_unix_millis() {
            Ok(now) => now,
            Err(error) => {
                tracing::error!(%error, "signed KEM refresh ignored because expiry cannot be evaluated");
                return result;
            }
        };
        if refresh.expires_at_unix_millis <= now {
            return result;
        }
        if !super::signed_kem_refresh::valid_signed_refresh_profile(
            refresh.version,
            refresh.kem_public_keys.keys().copied(),
            refresh.platform.as_deref(),
            refresh.os_version.as_deref(),
            refresh.permitted_suite_wire_ids.as_deref(),
            refresh.q_periapt_auth_profile.as_deref(),
        ) {
            return result;
        }
        let mut validated_refresh = HashMap::with_capacity(refresh.kem_public_keys.len());
        for (wire_id, key) in &refresh.kem_public_keys {
            let Some(suite) = CryptoSuiteId::from_wire_id(*wire_id) else {
                return result;
            };
            let Some(expected) = crate::crypto::suite::CryptoSuite::from_id(suite)
                .kem
                .public_key_size()
            else {
                return result;
            };
            if !suite.is_negotiable() || !suite.is_pqc() || key.len() != expected {
                return result;
            }
            if refresh.version == super::signed_kem_refresh::SKR3_VERSION
                && suite.requires_runtime_admission()
                && !super::signed_kem_refresh::matches_local_q_profile(
                    refresh.q_periapt_auth_profile.as_deref(),
                )
            {
                tracing::warn!(
                    "Signed Q key ignored because its local policy binding has expired or changed"
                );
                result.remove(&suite);
                continue;
            }
            validated_refresh.insert(suite, key.clone());
        }
        result.extend(validated_refresh);
        result
    }

    /// Fetch peer signing fingerprint (if available)
    pub fn peer_signing_fingerprint(&self, device_id: &str) -> Option<String> {
        let peer = self.data.peers.get(device_id)?;
        if !peer.verified || peer.signing_fingerprint.is_empty() {
            None
        } else {
            Some(peer.signing_fingerprint.clone())
        }
    }

    /// Fetch the locally pinned fingerprint for a specific protocol signing
    /// algorithm.
    pub fn peer_pinned_fingerprint_for_algorithm(
        &self,
        device_id: &str,
        algorithm: SignatureAlgorithm,
    ) -> Option<String> {
        let peer = self.data.peers.get(device_id)?;
        if !peer.verified {
            return None;
        }

        authoritative_fingerprint_for_algorithm(peer, algorithm).map(str::to_string)
    }

    /// Fetch any locally known signing fingerprint for a peer.
    ///
    /// Unlike `peer_signing_fingerprint`, this also returns observed discovery hints for
    /// unverified peers, which is useful for outbound handshake pinning.
    pub fn peer_fingerprint_hint(&self, device_id: &str) -> Option<String> {
        let peer = self.data.peers.get(device_id)?;
        if peer.signing_fingerprint.is_empty() {
            None
        } else {
            Some(peer.signing_fingerprint.clone())
        }
    }

    /// Fetch the authoritative current-path fingerprint for a peer, if the
    /// peer has an active authority record.
    pub fn peer_current_path_fingerprint(&self, device_id: &str) -> Option<String> {
        let peer = self.data.peers.get(device_id)?;
        if !peer.verified
            || peer.current_path_lifecycle_state != Some(CurrentPathLifecycleState::Active)
        {
            return None;
        }
        peer.protocol_public_key_fingerprint.clone()
    }

    fn approved_fingerprint_matches(&self, device_id: &str, fingerprint: &str) -> bool {
        self.peer_signing_fingerprint(device_id)
            .is_some_and(|approved| approved.eq_ignore_ascii_case(fingerprint))
            || self
                .peer_current_path_fingerprint(device_id)
                .is_some_and(|approved| approved.eq_ignore_ascii_case(fingerprint))
    }

    fn has_approved_authority(&self, device_id: &str) -> bool {
        self.peer_signing_fingerprint(device_id).is_some()
            || self.peer_current_path_fingerprint(device_id).is_some()
    }

    /// Remove a peer from trust store
    pub fn remove_peer(&mut self, device_id: &str) -> Result<(), TrustError> {
        self.update_data(|data| {
            data.peers.remove(device_id);
        })?;
        Self::notify_retirement();
        Ok(())
    }

    /// Remove all peers from trust store
    pub fn clear_all(&mut self) -> Result<(), TrustError> {
        self.update_data(|data| {
            data.peers.clear();
        })?;
        Self::notify_retirement();
        Ok(())
    }

    #[cfg(not(test))]
    fn store_path() -> Result<PathBuf, TrustError> {
        let project =
            ProjectDirs::from("com", "SkyBridge", "Compass").ok_or(TrustError::NoProjectDir)?;
        Ok(project.data_dir().join("p2p_trust.json"))
    }

    #[cfg(test)]
    fn store_path() -> Result<PathBuf, TrustError> {
        static TEST_TRUST_DIRECTORY: OnceLock<tempfile::TempDir> = OnceLock::new();
        let directory = TEST_TRUST_DIRECTORY.get_or_init(|| {
            tempfile::Builder::new()
                .prefix("skybridge-trust-tests-")
                .tempdir()
                .expect("test trust directory")
        });
        Ok(directory.path().join("p2p_trust.json"))
    }

    #[cfg(test)]
    fn store_path_for_tests(base: &std::path::Path) -> PathBuf {
        base.join("p2p_trust.json")
    }

    pub(crate) fn load_at(path: PathBuf) -> Result<Self, TrustError> {
        let parent = path.parent().ok_or_else(|| TrustError::UnsafePath {
            path: path.clone(),
            reason: "trust store path has no parent directory",
        })?;
        Self::ensure_parent_directory(parent)?;

        Self::with_store_lock(&path, || {
            let data = Self::read_data_unlocked(&path)?;
            Ok(Self {
                path: path.clone(),
                data,
            })
        })
    }

    fn update_data<F>(&mut self, update: F) -> Result<(), TrustError>
    where
        F: FnOnce(&mut TrustStoreData),
    {
        let path = self.path.clone();
        Self::with_store_lock(&path, || {
            let mut updated = Self::read_data_unlocked(&path)?;
            update(&mut updated);
            self.persist_updated_data(updated)
        })
    }

    fn try_update_data_with_precommit<F, V>(
        &mut self,
        update: F,
        precommit: V,
    ) -> Result<(), TrustError>
    where
        F: FnOnce(&mut TrustStoreData) -> Result<(), TrustError>,
        V: FnOnce() -> Result<(), TrustError>,
    {
        let path = self.path.clone();
        Self::with_store_lock(&path, || {
            let mut updated = Self::read_data_unlocked(&path)?;
            update(&mut updated)?;
            self.persist_updated_data_with_precommit(updated, precommit)
        })
    }

    fn persist_updated_data(&mut self, updated: TrustStoreData) -> Result<(), TrustError> {
        self.persist_updated_data_with_precommit(updated, || Ok(()))
    }

    fn persist_updated_data_with_precommit<V>(
        &mut self,
        updated: TrustStoreData,
        precommit: V,
    ) -> Result<(), TrustError>
    where
        V: FnOnce() -> Result<(), TrustError>,
    {
        let previous = std::mem::replace(&mut self.data, updated);
        if let Err(write_error) = self.write_data_unlocked_with_precommit(precommit) {
            // A directory sync can fail after rename. Recheck live routes even
            // when the operation must report failure to its caller.
            TRUST_STORE_REVISION.fetch_add(1, Ordering::AcqRel);
            Self::notify_retirement();
            match Self::read_data_unlocked(&self.path) {
                Ok(on_disk) => self.data = on_disk,
                Err(reload_error) => {
                    self.data = previous;
                    return Err(TrustError::Synchronization(format!(
                        "write failed ({write_error}); on-disk state could not be reloaded ({reload_error})"
                    )));
                }
            }
            return Err(write_error);
        }
        TRUST_STORE_REVISION.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn with_store_lock<T, F>(path: &Path, operation: F) -> Result<T, TrustError>
    where
        F: FnOnce() -> Result<T, TrustError>,
    {
        let parent = path.parent().ok_or_else(|| TrustError::UnsafePath {
            path: path.to_path_buf(),
            reason: "trust store path has no parent directory",
        })?;
        Self::ensure_parent_directory(parent)?;
        let _lock = acquire_exclusive_persistence_lock(path, &TRUST_STORE_PROCESS_LOCK)?;
        operation()
    }

    fn read_data_unlocked(path: &Path) -> Result<TrustStoreData, TrustError> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(TrustStoreData::default());
            }
            Err(error) => return Err(error.into()),
        };
        Self::validate_store_file(path, &metadata)?;

        let mut file = File::open(path)?;
        Self::validate_opened_file_identity(path, &metadata, &file.metadata()?)?;
        let mut raw = String::new();
        file.read_to_string(&mut raw)?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub(super) fn ensure_parent_directory(path: &Path) -> Result<(), TrustError> {
        // This root is shared with the identity store, which requires 0700 even
        // when the first operation on a new profile is just a trust lookup.
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(path)?;
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(TrustError::UnsafePath {
                path: path.to_path_buf(),
                reason: "trust store parent must be a real directory",
            });
        }
        Ok(())
    }

    pub(super) fn validate_store_file(
        path: &Path,
        metadata: &fs::Metadata,
    ) -> Result<(), TrustError> {
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(TrustError::UnsafePath {
                path: path.to_path_buf(),
                reason: "trust store must be a regular file",
            });
        }
        #[cfg(unix)]
        if metadata.nlink() != 1 {
            return Err(TrustError::UnsafePath {
                path: path.to_path_buf(),
                reason: "trust store must not be hard-linked",
            });
        }
        Ok(())
    }

    fn validate_opened_file_identity(
        path: &Path,
        expected: &fs::Metadata,
        opened: &fs::Metadata,
    ) -> Result<(), TrustError> {
        #[cfg(unix)]
        if expected.dev() != opened.dev() || expected.ino() != opened.ino() {
            return Err(TrustError::UnsafePath {
                path: path.to_path_buf(),
                reason: "trust store changed while it was being opened",
            });
        }
        #[cfg(not(unix))]
        let _ = (path, expected, opened);
        Ok(())
    }
}

fn enforce_outbound_trust_policy_with_store(
    policy: ConnectionTrustPolicy,
    peer_device_id: Option<&str>,
    expected_peer_fingerprint: Option<&str>,
    store: &TrustStore,
) -> Result<(), P2PError> {
    if !policy.block_unknown && !policy.require_verification {
        return Ok(());
    }

    let peer_device_id = peer_device_id
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let expected_peer_fingerprint = expected_peer_fingerprint
        .map(str::trim)
        .filter(|value| !value.is_empty());

    if policy.block_unknown || policy.require_verification {
        let Some(device_id) = peer_device_id else {
            return Err(P2PError::TrustPolicyViolation(
                "Peer trust policy requires a device ID".to_string(),
            ));
        };
        if !store.is_trusted(device_id) {
            return Err(P2PError::TrustPolicyViolation(format!(
                "Unknown device blocked: {} is not trusted",
                device_id
            )));
        }
    }

    if policy.require_verification {
        let Some(device_id) = peer_device_id else {
            return Err(P2PError::TrustPolicyViolation(
                "Peer trust policy requires a device ID".to_string(),
            ));
        };
        if !store.has_approved_authority(device_id) {
            return Err(P2PError::TrustPolicyViolation(
                "Peer verification required but no locally approved authority is pinned"
                    .to_string(),
            ));
        }
        if let Some(expected) = expected_peer_fingerprint
            && !store.approved_fingerprint_matches(device_id, expected)
        {
            return Err(P2PError::TrustPolicyViolation(
                "Observed peer fingerprint does not match a locally approved authority".to_string(),
            ));
        }
    }

    Ok(())
}

fn enforce_inbound_trust_policy_with_store(
    policy: ConnectionTrustPolicy,
    peer: &PeerIdentity,
    store: &TrustStore,
) -> Result<(), P2PError> {
    if store.has_approved_authority(&peer.device_id) {
        let Some(expected) =
            store.peer_pinned_fingerprint_for_algorithm(&peer.device_id, peer.signing_algorithm)
        else {
            return Err(P2PError::TrustPolicyViolation(format!(
                "No approved {:?} authority is pinned for known peer {}",
                peer.signing_algorithm, peer.device_id
            )));
        };
        if !expected.eq_ignore_ascii_case(&peer.public_key_fingerprint) {
            return Err(P2PError::TrustPolicyViolation(format!(
                "Peer fingerprint mismatch for {}",
                peer.device_id
            )));
        }
        return Ok(());
    }

    if policy.block_unknown || policy.require_verification {
        return Err(P2PError::TrustPolicyViolation(format!(
            "No approved {:?} authority is pinned for {}",
            peer.signing_algorithm, peer.device_id
        )));
    }

    Ok(())
}

fn enforce_outbound_trust_policy_with_loader<F>(
    policy: ConnectionTrustPolicy,
    peer_device_id: Option<&str>,
    expected_peer_fingerprint: Option<&str>,
    load_store: F,
) -> Result<(), P2PError>
where
    F: FnOnce() -> Result<TrustStore, TrustError>,
{
    if !policy.block_unknown && !policy.require_verification {
        return Ok(());
    }
    let store = load_store()?;
    enforce_outbound_trust_policy_with_store(
        policy,
        peer_device_id,
        expected_peer_fingerprint,
        &store,
    )
}

fn enforce_inbound_trust_policy_with_loader<F>(
    policy: ConnectionTrustPolicy,
    peer: &PeerIdentity,
    load_store: F,
) -> Result<(), P2PError>
where
    F: FnOnce() -> Result<TrustStore, TrustError>,
{
    let store = load_store()?;
    enforce_inbound_trust_policy_with_store(policy, peer, &store)
}

/// Enforce local outbound trust policy for a connection attempt.
pub(crate) fn enforce_outbound_trust_policy(
    policy: ConnectionTrustPolicy,
    peer_device_id: Option<&str>,
    expected_peer_fingerprint: Option<&str>,
) -> Result<(), P2PError> {
    enforce_outbound_trust_policy_with_loader(
        policy,
        peer_device_id,
        expected_peer_fingerprint,
        TrustStore::load,
    )
}

/// Enforce local inbound trust policy once a peer declares its device identity.
pub fn enforce_inbound_trust_policy(
    policy: ConnectionTrustPolicy,
    peer: &PeerIdentity,
) -> Result<(), P2PError> {
    enforce_inbound_trust_policy_with_loader(policy, peer, TrustStore::load)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::Platform;
    use crate::p2p::types::PeerIdentity;
    use std::sync::{Arc, Barrier};
    use tempfile::tempdir;

    fn approved_transaction(peer: PeerIdentity) -> ApprovedPeerTrustTransaction {
        approved_transaction_with_keys(peer, HashMap::new())
    }

    fn approved_transaction_with_keys(
        peer: PeerIdentity,
        kem_public_keys: HashMap<CryptoSuiteId, Vec<u8>>,
    ) -> ApprovedPeerTrustTransaction {
        ApprovedPeerTrustTransaction {
            pairing: ValidatedPairingIdentity {
                transcript_hash: vec![0; 32],
                peer,
                kem_public_keys,
                verification_code: "123456".to_string(),
                expires_at: std::time::Instant::now() + crate::p2p::INBOUND_APPROVAL_DEADLINE,
            },
        }
    }

    #[test]
    fn bilateral_memory_survives_reload_only_for_the_same_authority_and_transcript() {
        let dir = tempdir().unwrap();
        let path = TrustStore::store_path_for_tests(dir.path());
        let mut store = TrustStore {
            path: path.clone(),
            data: TrustStoreData::default(),
        };
        let peer = PeerIdentity {
            device_id: "confirmed-peer".into(),
            public_key_fingerprint: "abcd".into(),
            signing_algorithm: SignatureAlgorithm::Ed25519,
            signing_public_key: vec![2; 32],
            kem_public_key: vec![],
            platform: Platform::Linux,
            protocol_version: "1".into(),
        };
        store
            .commit_approved_peer(approved_transaction(peer.clone()))
            .unwrap();
        assert!(!store.remembers_webrtc_authority(&peer).unwrap());
        let mutual = |v: u8| {
            let mut local = crate::p2p::WebRtcSasComparison::new(&[v; 32]).unwrap();
            let mut remote = crate::p2p::WebRtcSasComparison::new(&[v; 32]).unwrap();
            local.local_vote(true).unwrap();
            local.receive(remote.local_vote(true).unwrap()).unwrap();
            local.proof().unwrap()
        };
        assert!(
            store
                .commit_mutual_webrtc_peer(approved_transaction(peer.clone()), mutual(2))
                .is_err()
        );
        assert!(!store.remembers_webrtc_authority(&peer).unwrap());
        store
            .commit_mutual_webrtc_peer(approved_transaction(peer.clone()), mutual(0))
            .unwrap();
        let loaded = TrustStore {
            data: serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap(),
            path,
        };
        assert!(loaded.remembers_webrtc_authority(&peer).unwrap());
        let mut other = peer;
        other.public_key_fingerprint = "dcba".into();
        assert!(loaded.remembers_webrtc_authority(&other).is_err());
    }

    #[test]
    fn test_trust_store_roundtrip() {
        let dir = tempdir().unwrap();
        let path = TrustStore::store_path_for_tests(dir.path());
        let mut store = TrustStore {
            path,
            data: TrustStoreData::default(),
        };

        let peer = PeerIdentity {
            device_id: "peer-1".to_string(),
            public_key_fingerprint: "fp-verified".to_string(),
            signing_algorithm: SignatureAlgorithm::Ed25519,
            signing_public_key: vec![1, 2, 3],
            kem_public_key: Vec::new(),
            platform: Platform::Ubuntu,
            protocol_version: "1".to_string(),
        };
        store
            .commit_approved_peer(approved_transaction_with_keys(
                peer,
                HashMap::from([(CryptoSuiteId::MlKem768Aes256GcmMlDsa65, vec![1, 2, 3])]),
            ))
            .unwrap();

        let loaded = TrustStore::load_at(store.path.clone()).unwrap();
        let keys = loaded.peer_kem_keys("peer-1");
        assert_eq!(
            keys.get(&CryptoSuiteId::MlKem768Aes256GcmMlDsa65),
            Some(&vec![1, 2, 3])
        );
    }

    fn maintenance_peer(id: &str, symbol: char) -> PeerIdentity {
        PeerIdentity {
            device_id: id.into(),
            public_key_fingerprint: symbol.to_string().repeat(64),
            signing_algorithm: SignatureAlgorithm::MlDsa65,
            signing_public_key: vec![1; SignatureAlgorithm::MlDsa65.public_key_size()],
            kem_public_key: Vec::new(),
            platform: Platform::Ubuntu,
            protocol_version: "2".into(),
        }
    }
    #[test]
    fn maintenance_repair_keeps_signed_generation_floor_and_checks_same_generation_keys() {
        let root = tempdir().unwrap();
        let path = TrustStore::store_path_for_tests(root.path());
        let mut trust = TrustStore::load_at(path.clone()).unwrap();
        let peer = maintenance_peer("active", 'a');
        let suite = CryptoSuiteId::MlKem768Aes256GcmMlDsa65;
        let size = crate::crypto::suite::CryptoSuite::from_id(suite)
            .kem
            .public_key_size()
            .unwrap();
        let expires_at_unix_millis = current_unix_millis().unwrap() + 60_000;
        let refresh = |generation, byte| VerifiedSignedKemRefresh {
            version: 1,
            platform: None,
            os_version: None,
            permitted_suite_wire_ids: None,
            q_periapt_auth_profile: None,
            trust_store_device_id: peer.device_id.clone(),
            authority_fingerprint: peer.public_key_fingerprint.clone(),
            generation,
            key_id: "key".into(),
            expires_at_unix_millis,
            kem_public_keys: HashMap::from([(suite, vec![byte; size])]),
        };
        trust
            .commit_mutual_webrtc_peer(
                approved_transaction_with_keys(
                    peer.clone(),
                    HashMap::from([(suite, vec![4; size])]),
                ),
                crate::p2p::MutualWebRtcApproval(vec![0; 32]),
            )
            .unwrap();
        trust
            .import_verified_signed_kem_refresh(refresh(5, 7))
            .unwrap();
        let pin = trust.pairing_pin(&peer).unwrap();
        for _ in 0..2 {
            trust
                .maintain_pairing(&pin, TrustAction::Repair, || Ok(()))
                .unwrap();
            trust = TrustStore::load_at(path.clone()).unwrap();
            assert!(trust.peer_kem_keys("active").is_empty());
            let entry = &trust.data.peers["active"];
            assert!(entry.kem_public_keys.is_empty() && entry.kem_authority_fingerprint.is_none());
            assert!(
                entry
                    .signed_kem_refresh
                    .as_ref()
                    .unwrap()
                    .kem_public_keys
                    .is_empty()
            );
            assert!(trust.remembers_webrtc_authority(&peer).unwrap());
            assert_eq!(trust.signed_kem_refresh_generation("active"), Some(5));
            pin.check(&trust).unwrap();
        }
        for invalid in [
            refresh(4, 7),
            refresh(5, 8),
            VerifiedSignedKemRefresh {
                key_id: "other".into(),
                ..refresh(5, 7)
            },
        ] {
            assert!(matches!(
                trust.import_verified_signed_kem_refresh(invalid),
                Err(TrustError::Conflict(_))
            ));
        }
        trust
            .import_verified_signed_kem_refresh(refresh(5, 7))
            .unwrap();
        assert_eq!(trust.peer_kem_keys("active")[&suite], vec![7; size]);
        trust
            .maintain_pairing(&pin, TrustAction::Repair, || Ok(()))
            .unwrap();
        trust
            .import_verified_signed_kem_refresh(refresh(6, 8))
            .unwrap();
        assert_eq!(trust.peer_kem_keys("active")[&suite], vec![8; size]);
    }

    #[test]
    fn maintenance_forget_rechecks_selection_and_account_before_atomic_removal() {
        let root = tempdir().unwrap();
        let path = TrustStore::store_path_for_tests(root.path());
        let mut trust = TrustStore::load_at(path.clone()).unwrap();
        let peer = maintenance_peer("selected", 'a');
        let other = maintenance_peer("other", 'b');
        for value in [&peer, &other] {
            trust
                .commit_mutual_webrtc_peer(
                    approved_transaction(value.clone()),
                    crate::p2p::MutualWebRtcApproval(vec![0; 32]),
                )
                .unwrap();
        }
        trust
            .update_data(|data| {
                let selected = data.peers.get_mut("selected").unwrap();
                // Pre-upgrade stores have no instance. Reading and refreshing them
                // must preserve the active enrollment until it is forgotten.
                selected.pairing_instance = None;
                selected.known_device_ids.push("alias".into());
                let mut alias = selected.clone();
                alias.device_id = "alias".into();
                data.peers.insert("alias".into(), alias);
            })
            .unwrap();
        let pin = trust.pairing_pin(&peer).unwrap();
        assert!(pin.instance.is_none());
        trust
            .commit_approved_peer(approved_transaction(peer.clone()))
            .unwrap();
        pin.check(&trust).unwrap();
        let untouched = trust.pairing_pin(&other).unwrap();
        let before = fs::read(&path).unwrap();
        let mut observer = TrustStore::load_at(path.clone()).unwrap();
        assert!(matches!(
            trust.maintain_pairing(&pin, TrustAction::Forget, || Err(
                TrustError::ApprovalExpired
            )),
            Err(TrustError::ApprovalExpired)
        ));
        assert_eq!(before, fs::read(&path).unwrap());
        pin.check(&trust).unwrap();
        let wake = TrustStore::retirement_events();
        trust
            .maintain_pairing(&pin, TrustAction::Forget, || Ok(()))
            .unwrap();
        assert!(wake.has_changed().unwrap());
        trust = TrustStore::load_at(path.clone()).unwrap();
        assert!(!trust.has_peer("alias") && !trust.has_peer("selected"));
        assert!(!trust.remembers_webrtc_authority(&peer).unwrap());
        assert!(trust.remembers_webrtc_authority(&other).unwrap());
        untouched.check(&trust).unwrap();
        trust
            .commit_approved_peer(approved_transaction(peer.clone()))
            .unwrap();
        assert!(pin.check(&trust).is_err());
        assert!(matches!(
            observer.commit_mutual_webrtc_peer(
                approved_transaction(peer.clone()),
                crate::p2p::MutualWebRtcApproval(vec![0; 32])
            ),
            Err(TrustError::ApprovalExpired)
        ));
        assert!(trust.pairing_pin(&peer).unwrap().instance.is_some());
        for action in [TrustAction::Repair, TrustAction::Forget] {
            assert!(matches!(
                observer.maintain_pairing(&pin, action, || Ok(())),
                Err(TrustError::ApprovalRequired)
            ));
        }
        let mut reopened = TrustStore::load_at(path.clone()).unwrap();
        let fresh = reopened.pairing_pin(&peer).unwrap();
        reopened
            .update_data(|data| {
                data.peers
                    .get_mut("selected")
                    .unwrap()
                    .known_device_ids
                    .push("other".into())
            })
            .unwrap();
        let before = fs::read(&path).unwrap();
        assert!(matches!(
            reopened.maintain_pairing(&fresh, TrustAction::Forget, || Ok(())),
            Err(TrustError::Conflict(_))
        ));
        assert_eq!(before, fs::read(&path).unwrap());
    }

    #[test]
    fn signed_kem_refresh_merges_atomically_and_rejects_rollback_or_collision() {
        let dir = tempdir().unwrap();
        let path = TrustStore::store_path_for_tests(dir.path());
        let mut store = TrustStore {
            path: path.clone(),
            data: TrustStoreData::default(),
        };
        let authority = "a".repeat(64);
        let peer = PeerIdentity {
            device_id: "signed-refresh-peer".to_string(),
            public_key_fingerprint: authority.clone(),
            signing_algorithm: SignatureAlgorithm::MlDsa65,
            signing_public_key: vec![1; SignatureAlgorithm::MlDsa65.public_key_size()],
            kem_public_key: Vec::new(),
            platform: Platform::Ubuntu,
            protocol_version: "2".to_string(),
        };
        let retained_suite = CryptoSuiteId::MlKem768Aes256GcmMlDsa65;
        let refreshed_suite = CryptoSuiteId::XWingAes256GcmMlDsa65;
        let retained_key = vec![
            0x11;
            crate::crypto::suite::CryptoSuite::from_id(retained_suite)
                .kem
                .public_key_size()
                .unwrap()
        ];
        let refreshed_key = vec![
            0x22;
            crate::crypto::suite::CryptoSuite::from_id(refreshed_suite)
                .kem
                .public_key_size()
                .unwrap()
        ];
        let base_refreshed_key = vec![
            0x10;
            crate::crypto::suite::CryptoSuite::from_id(refreshed_suite)
                .kem
                .public_key_size()
                .unwrap()
        ];
        let expires_at_unix_millis = current_unix_millis().unwrap() + 60_000;
        store
            .commit_approved_peer(approved_transaction_with_keys(
                peer,
                HashMap::from([
                    (retained_suite, retained_key.clone()),
                    (refreshed_suite, base_refreshed_key.clone()),
                ]),
            ))
            .unwrap();

        store
            .import_verified_signed_kem_refresh(VerifiedSignedKemRefresh {
                permitted_suite_wire_ids: None,
                q_periapt_auth_profile: None,
                version: 1,
                platform: None,
                os_version: None,
                trust_store_device_id: "signed-refresh-peer".to_string(),
                authority_fingerprint: authority.clone(),
                generation: 10,
                key_id: "skr1-key-10".to_string(),
                expires_at_unix_millis,
                kem_public_keys: HashMap::from([(refreshed_suite, refreshed_key.clone())]),
            })
            .unwrap();
        let imported = store.peer_kem_keys("signed-refresh-peer");
        assert_eq!(imported.get(&retained_suite), Some(&retained_key));
        assert_eq!(imported.get(&refreshed_suite), Some(&refreshed_key));
        assert_eq!(
            store.signed_kem_refresh_generation("signed-refresh-peer"),
            Some(10)
        );

        store
            .import_verified_signed_kem_refresh(VerifiedSignedKemRefresh {
                permitted_suite_wire_ids: None,
                q_periapt_auth_profile: None,
                version: 1,
                platform: None,
                os_version: None,
                trust_store_device_id: "signed-refresh-peer".to_string(),
                authority_fingerprint: authority.clone(),
                generation: 10,
                key_id: "skr1-key-10".to_string(),
                expires_at_unix_millis,
                kem_public_keys: HashMap::from([(refreshed_suite, refreshed_key.clone())]),
            })
            .expect("an exact replay is idempotent");
        let before_rejections = fs::read(&path).unwrap();

        let mut colliding_key = refreshed_key;
        colliding_key[0] ^= 1;
        assert!(matches!(
            store.import_verified_signed_kem_refresh(VerifiedSignedKemRefresh {
                permitted_suite_wire_ids: None,
                q_periapt_auth_profile: None,
                version: 1,
                platform: None,
                os_version: None,
                trust_store_device_id: "signed-refresh-peer".to_string(),
                authority_fingerprint: authority.clone(),
                generation: 10,
                key_id: "skr1-key-10".to_string(),
                expires_at_unix_millis,
                kem_public_keys: HashMap::from([(refreshed_suite, colliding_key)]),
            }),
            Err(TrustError::Conflict(_))
        ));
        assert!(matches!(
            store.import_verified_signed_kem_refresh(VerifiedSignedKemRefresh {
                permitted_suite_wire_ids: None,
                q_periapt_auth_profile: None,
                version: 1,
                platform: None,
                os_version: None,
                trust_store_device_id: "signed-refresh-peer".to_string(),
                authority_fingerprint: authority.clone(),
                generation: 9,
                key_id: "skr1-key-9".to_string(),
                expires_at_unix_millis,
                kem_public_keys: HashMap::from([(
                    refreshed_suite,
                    vec![
                        0x33;
                        crate::crypto::suite::CryptoSuite::from_id(refreshed_suite)
                            .kem
                            .public_key_size()
                            .unwrap()
                    ],
                )]),
            }),
            Err(TrustError::Conflict(_))
        ));
        assert!(matches!(
            store.import_verified_signed_kem_refresh(VerifiedSignedKemRefresh {
                permitted_suite_wire_ids: None,
                q_periapt_auth_profile: None,
                version: 1,
                platform: None,
                os_version: None,
                trust_store_device_id: "signed-refresh-peer".to_string(),
                authority_fingerprint: "b".repeat(64),
                generation: 11,
                key_id: "skr1-key-11".to_string(),
                expires_at_unix_millis,
                kem_public_keys: HashMap::from([(
                    refreshed_suite,
                    vec![
                        0x44;
                        crate::crypto::suite::CryptoSuite::from_id(refreshed_suite)
                            .kem
                            .public_key_size()
                            .unwrap()
                    ],
                )]),
            }),
            Err(TrustError::Conflict(_))
        ));
        assert!(matches!(
            store.import_verified_signed_kem_refresh(VerifiedSignedKemRefresh {
                permitted_suite_wire_ids: None,
                q_periapt_auth_profile: None,
                version: 1,
                platform: None,
                os_version: None,
                trust_store_device_id: "signed-refresh-peer".to_string(),
                authority_fingerprint: authority,
                generation: 11,
                key_id: "skr1-key-expired".to_string(),
                expires_at_unix_millis: current_unix_millis().unwrap() - 1,
                kem_public_keys: HashMap::from([(
                    refreshed_suite,
                    vec![
                        0x55;
                        crate::crypto::suite::CryptoSuite::from_id(refreshed_suite)
                            .kem
                            .public_key_size()
                            .unwrap()
                    ],
                )]),
            }),
            Err(TrustError::Conflict(_))
        ));

        assert_eq!(fs::read(&path).unwrap(), before_rejections);
        let reloaded = TrustStore::load_at(path).unwrap();
        assert_eq!(
            reloaded.signed_kem_refresh_generation("signed-refresh-peer"),
            Some(10)
        );
        assert_eq!(
            reloaded
                .peer_kem_keys("signed-refresh-peer")
                .get(&refreshed_suite),
            Some(&vec![
                0x22;
                crate::crypto::suite::CryptoSuite::from_id(
                    refreshed_suite
                )
                .kem
                .public_key_size()
                .unwrap()
            ])
        );

        let mut expired_view = reloaded;
        expired_view
            .data
            .peers
            .get_mut("signed-refresh-peer")
            .unwrap()
            .signed_kem_refresh
            .as_mut()
            .unwrap()
            .expires_at_unix_millis = 0;
        assert_eq!(
            expired_view
                .peer_kem_keys("signed-refresh-peer")
                .get(&refreshed_suite),
            Some(&base_refreshed_key)
        );
        assert_eq!(
            expired_view.signed_kem_refresh_generation("signed-refresh-peer"),
            Some(10),
            "expiry must not erase rollback protection"
        );
    }

    #[test]
    fn negotiated_refresh_persists_only_the_authenticated_set_and_rejects_capability_rewrites() {
        let dir = tempdir().unwrap();
        let path = TrustStore::store_path_for_tests(dir.path());
        let mut store = TrustStore {
            path: path.clone(),
            data: TrustStoreData::default(),
        };
        let id = "negotiated-refresh-peer";
        let pin = "9".repeat(64);
        let peer = PeerIdentity {
            device_id: id.to_owned(),
            public_key_fingerprint: pin.clone(),
            signing_algorithm: SignatureAlgorithm::MlDsa65,
            signing_public_key: vec![1; SignatureAlgorithm::MlDsa65.public_key_size()],
            kem_public_key: Vec::new(),
            platform: Platform::Ubuntu,
            protocol_version: "2".to_owned(),
        };
        store
            .commit_approved_peer(approved_transaction_with_keys(peer, HashMap::new()))
            .unwrap();
        let ml = CryptoSuiteId::MlKem768Aes256GcmMlDsa65;
        let material = vec![
            0x32;
            crate::crypto::suite::CryptoSuite::from_id(ml)
                .kem
                .public_key_size()
                .unwrap()
        ];
        let expiry = current_unix_millis().unwrap() + 60_000;
        let receipt = |ids| VerifiedSignedKemRefresh {
            version: 3,
            platform: Some("Ubuntu".to_owned()),
            os_version: Some("24.04".to_owned()),
            permitted_suite_wire_ids: Some(ids),
            q_periapt_auth_profile: None,
            trust_store_device_id: id.to_owned(),
            authority_fingerprint: pin.clone(),
            generation: 45,
            key_id: "negotiated-45".to_owned(),
            expires_at_unix_millis: expiry,
            kem_public_keys: HashMap::from([(ml, material.clone())]),
        };
        store
            .import_verified_signed_kem_refresh(receipt(vec![ml.wire_id()]))
            .unwrap();
        let mut reopened = TrustStore::load_at(path.clone()).unwrap();
        assert_eq!(reopened.peer_kem_keys(id).get(&ml), Some(&material));
        let before = fs::read(&path).unwrap();
        for changed in [vec![], vec![0x0001], vec![0x0001, ml.wire_id()]] {
            assert!(matches!(
                reopened.import_verified_signed_kem_refresh(receipt(changed)),
                Err(TrustError::Conflict(_))
            ));
        }
        assert_eq!(fs::read(path).unwrap(), before);
        assert_eq!(reopened.signed_kem_refresh_generation(id), Some(45));
    }

    #[test]
    fn expired_approval_transaction_cannot_modify_persistent_trust() {
        let dir = tempdir().unwrap();
        let path = TrustStore::store_path_for_tests(dir.path());
        let mut store = TrustStore {
            path,
            data: TrustStoreData::default(),
        };
        let peer = PeerIdentity {
            device_id: "expired-peer".to_string(),
            public_key_fingerprint: "expired-fingerprint".to_string(),
            signing_algorithm: SignatureAlgorithm::Ed25519,
            signing_public_key: vec![1, 2, 3],
            kem_public_key: Vec::new(),
            platform: Platform::Ubuntu,
            protocol_version: "1".to_string(),
        };
        let transaction = ApprovedPeerTrustTransaction {
            pairing: ValidatedPairingIdentity {
                transcript_hash: vec![0; 32],
                peer,
                kem_public_keys: HashMap::new(),
                verification_code: "123456".to_string(),
                expires_at: std::time::Instant::now(),
            },
        };

        assert!(matches!(
            store.commit_approved_peer(transaction),
            Err(TrustError::ApprovalExpired)
        ));
        assert!(!store.has_peer("expired-peer"));
        assert!(!store.path.exists());
    }

    #[test]
    fn precommit_expiry_preserves_existing_store_bytes() {
        let dir = tempdir().unwrap();
        let path = TrustStore::store_path_for_tests(dir.path());
        let mut store = TrustStore {
            path: path.clone(),
            data: TrustStoreData::default(),
        };
        store.write_data_unlocked_with_precommit(|| Ok(())).unwrap();
        let before = fs::read(&path).unwrap();

        store.data.peers.insert(
            "late-peer".to_string(),
            TrustedPeer {
                pairing_instance: None,
                mutual_webrtc_fingerprint: None,
                device_id: "late-peer".to_string(),
                verified: true,
                signing_fingerprint: "late-fingerprint".to_string(),
                signing_algorithm: Some(SignatureAlgorithm::Ed25519),
                protocol_signing_algorithm: None,
                protocol_public_key_fingerprint: None,
                current_device_id: Some("late-peer".to_string()),
                known_device_ids: vec!["late-peer".to_string()],
                current_path_lifecycle_state: None,
                kem_public_keys: HashMap::new(),
                kem_authority_fingerprint: None,
                signed_kem_refresh: None,
            },
        );

        assert!(matches!(
            store.write_data_unlocked_with_precommit(|| Err(TrustError::ApprovalExpired)),
            Err(TrustError::ApprovalExpired)
        ));
        assert_eq!(fs::read(&path).unwrap(), before);
        let temporary_files = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(temporary_files, 0);
    }

    #[test]
    fn expired_pairing_cannot_refresh_trusted_kem_keys() {
        let dir = tempdir().unwrap();
        let path = TrustStore::store_path_for_tests(dir.path());
        let mut store = TrustStore {
            path,
            data: TrustStoreData::default(),
        };
        let peer = PeerIdentity {
            device_id: "refresh-expired-peer".to_string(),
            public_key_fingerprint: "refresh-expired-fingerprint".to_string(),
            signing_algorithm: SignatureAlgorithm::Ed25519,
            signing_public_key: vec![1, 2, 3],
            kem_public_key: Vec::new(),
            platform: Platform::Ubuntu,
            protocol_version: "1".to_string(),
        };
        store
            .commit_approved_peer(approved_transaction(peer.clone()))
            .unwrap();
        let pairing = ValidatedPairingIdentity {
            transcript_hash: vec![0; 32],
            peer,
            kem_public_keys: HashMap::from([(
                CryptoSuiteId::MlKem768Aes256GcmMlDsa65,
                vec![9, 9, 9],
            )]),
            verification_code: "123456".to_string(),
            expires_at: Instant::now(),
        };

        assert!(matches!(
            store.refresh_trusted_peer_kem_keys(&pairing),
            Err(TrustError::ApprovalExpired)
        ));
        assert!(
            store
                .peer_kem_keys("refresh-expired-peer")
                .values()
                .all(Vec::is_empty)
        );
    }

    #[test]
    fn discovery_fingerprint_does_not_mark_peer_as_trusted() {
        let dir = tempdir().unwrap();
        let path = TrustStore::store_path_for_tests(dir.path());
        let mut store = TrustStore {
            path,
            data: TrustStoreData::default(),
        };

        store
            .upsert_peer_fingerprint("peer-1", "fp-observed")
            .unwrap();

        assert!(store.has_peer("peer-1"));
        assert!(!store.is_trusted("peer-1"));
        assert!(store.peer_signing_fingerprint("peer-1").is_none());
        assert_eq!(
            store.peer_fingerprint_hint("peer-1").as_deref(),
            Some("fp-observed")
        );
        assert!(store.list_peers().is_empty());
    }

    #[test]
    fn discovery_cannot_overwrite_verified_fingerprint() {
        let dir = tempdir().unwrap();
        let path = TrustStore::store_path_for_tests(dir.path());
        let mut store = TrustStore {
            path,
            data: TrustStoreData::default(),
        };
        let peer = PeerIdentity {
            device_id: "peer-1".to_string(),
            public_key_fingerprint: "fp-verified".to_string(),
            signing_algorithm: SignatureAlgorithm::Ed25519,
            signing_public_key: vec![1, 2, 3],
            kem_public_key: Vec::new(),
            platform: Platform::Ubuntu,
            protocol_version: "1".to_string(),
        };

        store
            .commit_approved_peer(approved_transaction(peer))
            .unwrap();
        store
            .upsert_peer_fingerprint("peer-1", "fp-spoofed")
            .unwrap();

        assert!(store.is_trusted("peer-1"));
        assert_eq!(
            store.peer_signing_fingerprint("peer-1").as_deref(),
            Some("fp-verified")
        );
    }

    #[test]
    fn approved_peer_commit_cannot_implicitly_rotate_authority_algorithm() {
        let dir = tempdir().unwrap();
        let path = TrustStore::store_path_for_tests(dir.path());
        let mut store = TrustStore {
            path,
            data: TrustStoreData::default(),
        };
        let classic_peer = PeerIdentity {
            device_id: "peer-1".to_string(),
            public_key_fingerprint: "fp-ed25519".to_string(),
            signing_algorithm: SignatureAlgorithm::Ed25519,
            signing_public_key: vec![1, 2, 3],
            kem_public_key: Vec::new(),
            platform: Platform::Ubuntu,
            protocol_version: "1".to_string(),
        };
        store
            .commit_approved_peer(approved_transaction(classic_peer))
            .unwrap();
        let persisted_before_conflict = fs::read(&store.path).unwrap();
        let pqc_peer = PeerIdentity {
            device_id: "peer-1".to_string(),
            public_key_fingerprint: "fp-mldsa".to_string(),
            signing_algorithm: SignatureAlgorithm::MlDsa65,
            signing_public_key: vec![4, 5, 6],
            kem_public_key: Vec::new(),
            platform: Platform::Ubuntu,
            protocol_version: "1".to_string(),
        };
        let error = store
            .commit_approved_peer(approved_transaction(pqc_peer))
            .unwrap_err();
        assert!(matches!(error, TrustError::Conflict(_)));
        assert_eq!(fs::read(&store.path).unwrap(), persisted_before_conflict);

        assert_eq!(
            store
                .peer_pinned_fingerprint_for_algorithm("peer-1", SignatureAlgorithm::Ed25519)
                .as_deref(),
            Some("fp-ed25519")
        );
        assert_eq!(
            store
                .peer_pinned_fingerprint_for_algorithm("peer-1", SignatureAlgorithm::MlDsa65)
                .as_deref(),
            None
        );
    }

    #[test]
    fn active_current_path_is_unique_when_classic_pin_uses_same_algorithm() {
        let dir = tempdir().unwrap();
        let path = TrustStore::store_path_for_tests(dir.path());
        let mut store = TrustStore {
            path,
            data: TrustStoreData::default(),
        };
        store.data.peers.insert(
            "peer-1".to_string(),
            TrustedPeer {
                pairing_instance: None,
                mutual_webrtc_fingerprint: None,
                device_id: "peer-1".to_string(),
                verified: true,
                signing_fingerprint: "fp-classic".to_string(),
                signing_algorithm: Some(SignatureAlgorithm::Ed25519),
                protocol_signing_algorithm: Some(SignatureAlgorithm::Ed25519),
                protocol_public_key_fingerprint: Some("fp-current".to_string()),
                current_device_id: Some("peer-1".to_string()),
                known_device_ids: vec!["peer-1".to_string()],
                current_path_lifecycle_state: Some(CurrentPathLifecycleState::Active),
                kem_public_keys: HashMap::from([(
                    CryptoSuiteId::MlKem768Aes256GcmMlDsa65.wire_id(),
                    vec![1, 2, 3],
                )]),
                kem_authority_fingerprint: Some("fp-current".to_string()),
                signed_kem_refresh: None,
            },
        );
        store.write_data_unlocked_with_precommit(|| Ok(())).unwrap();

        assert_eq!(
            store
                .peer_pinned_fingerprint_for_algorithm("peer-1", SignatureAlgorithm::Ed25519)
                .as_deref(),
            Some("fp-current")
        );
        assert!(!store.peer_kem_keys("peer-1").is_empty());

        let stale_classic = PeerIdentity {
            device_id: "peer-1".to_string(),
            public_key_fingerprint: "fp-classic".to_string(),
            signing_algorithm: SignatureAlgorithm::Ed25519,
            signing_public_key: vec![1, 2, 3],
            kem_public_key: Vec::new(),
            platform: Platform::Ubuntu,
            protocol_version: "1".to_string(),
        };
        let persisted = fs::read(&store.path).unwrap();
        let error = store
            .commit_approved_peer(approved_transaction(stale_classic))
            .unwrap_err();
        assert!(matches!(error, TrustError::Conflict(_)));
        assert_eq!(fs::read(&store.path).unwrap(), persisted);
    }

    #[test]
    fn outbound_trust_policy_requires_known_peer_when_block_unknown() {
        let policy = ConnectionTrustPolicy {
            block_unknown: true,
            require_verification: false,
        };

        let dir = tempdir().unwrap();
        let store = TrustStore {
            path: TrustStore::store_path_for_tests(dir.path()),
            data: TrustStoreData::default(),
        };
        let err = enforce_outbound_trust_policy_with_store(policy, None, None, &store).unwrap_err();
        assert!(matches!(err, P2PError::TrustPolicyViolation(_)));
        assert!(err.to_string().contains("requires a device ID"));
    }

    #[test]
    fn inbound_trust_policy_rejects_pinned_fingerprint_mismatch() {
        let dir = tempdir().unwrap();
        let path = TrustStore::store_path_for_tests(dir.path());
        let mut store = TrustStore {
            path,
            data: TrustStoreData::default(),
        };
        let peer = PeerIdentity {
            device_id: "peer-1".to_string(),
            public_key_fingerprint: "fp-verified".to_string(),
            signing_algorithm: SignatureAlgorithm::Ed25519,
            signing_public_key: vec![1, 2, 3],
            kem_public_key: Vec::new(),
            platform: Platform::Ubuntu,
            protocol_version: "1".to_string(),
        };
        store
            .commit_approved_peer(approved_transaction(peer))
            .unwrap();

        let policy = ConnectionTrustPolicy {
            block_unknown: false,
            require_verification: true,
        };
        let mismatched_peer = PeerIdentity {
            device_id: "peer-1".to_string(),
            public_key_fingerprint: "fp-other".to_string(),
            signing_algorithm: SignatureAlgorithm::Ed25519,
            signing_public_key: vec![4, 5, 6],
            kem_public_key: Vec::new(),
            platform: Platform::Ubuntu,
            protocol_version: "1".to_string(),
        };
        let err =
            enforce_inbound_trust_policy_with_store(policy, &mismatched_peer, &store).unwrap_err();

        assert!(matches!(err, P2PError::TrustPolicyViolation(_)));
        assert!(err.to_string().contains("fingerprint mismatch"));
    }

    #[test]
    fn verification_policy_rejects_an_observed_discovery_hint() {
        let dir = tempdir().unwrap();
        let path = TrustStore::store_path_for_tests(dir.path());
        let mut store = TrustStore {
            path,
            data: TrustStoreData::default(),
        };
        store
            .upsert_peer_fingerprint("peer-observed", "fp-observed")
            .unwrap();
        let policy = ConnectionTrustPolicy {
            block_unknown: false,
            require_verification: true,
        };

        let error = enforce_outbound_trust_policy_with_store(
            policy,
            Some("peer-observed"),
            Some("fp-observed"),
            &store,
        )
        .unwrap_err();

        assert!(matches!(error, P2PError::TrustPolicyViolation(_)));
        assert!(error.to_string().contains("not trusted"));
    }

    #[test]
    fn inbound_verification_accepts_exact_current_path_algorithm_pin() {
        let dir = tempdir().unwrap();
        let path = TrustStore::store_path_for_tests(dir.path());
        let mut store = TrustStore {
            path,
            data: TrustStoreData::default(),
        };
        let peer = PeerIdentity {
            device_id: "peer-pqc".to_string(),
            public_key_fingerprint: "fp-mldsa".to_string(),
            signing_algorithm: SignatureAlgorithm::MlDsa65,
            signing_public_key: vec![7, 8, 9],
            kem_public_key: Vec::new(),
            platform: Platform::Ubuntu,
            protocol_version: "1".to_string(),
        };
        store
            .commit_approved_peer(approved_transaction(peer.clone()))
            .unwrap();
        let policy = ConnectionTrustPolicy {
            block_unknown: true,
            require_verification: true,
        };

        enforce_inbound_trust_policy_with_store(policy, &peer, &store).unwrap();
    }

    #[test]
    fn permissive_policy_still_rejects_known_peer_key_or_algorithm_collision() {
        let dir = tempdir().unwrap();
        let path = TrustStore::store_path_for_tests(dir.path());
        let mut store = TrustStore {
            path,
            data: TrustStoreData::default(),
        };
        let approved = PeerIdentity {
            device_id: "peer-known".to_string(),
            public_key_fingerprint: "fp-ed25519".to_string(),
            signing_algorithm: SignatureAlgorithm::Ed25519,
            signing_public_key: vec![1, 2, 3],
            kem_public_key: Vec::new(),
            platform: Platform::Ubuntu,
            protocol_version: "1".to_string(),
        };
        store
            .commit_approved_peer(approved_transaction(approved.clone()))
            .unwrap();
        let policy = ConnectionTrustPolicy::default();

        let wrong_key = PeerIdentity {
            public_key_fingerprint: "fp-attacker".to_string(),
            ..approved.clone()
        };
        let wrong_key_error =
            enforce_inbound_trust_policy_with_store(policy, &wrong_key, &store).unwrap_err();
        assert!(matches!(wrong_key_error, P2PError::TrustPolicyViolation(_)));

        let wrong_algorithm = PeerIdentity {
            public_key_fingerprint: "fp-mldsa".to_string(),
            signing_algorithm: SignatureAlgorithm::MlDsa65,
            ..approved
        };
        let wrong_algorithm_error =
            enforce_inbound_trust_policy_with_store(policy, &wrong_algorithm, &store).unwrap_err();
        assert!(matches!(
            wrong_algorithm_error,
            P2PError::TrustPolicyViolation(_)
        ));
        assert!(wrong_algorithm_error.to_string().contains("known peer"));
    }

    #[test]
    fn corrupt_store_fails_closed_for_outbound_and_inbound_policy() {
        let dir = tempdir().unwrap();
        let path = TrustStore::store_path_for_tests(dir.path());
        fs::write(&path, b"{not-valid-json").unwrap();
        let policy = ConnectionTrustPolicy {
            block_unknown: false,
            require_verification: true,
        };

        let outbound = enforce_outbound_trust_policy_with_loader(
            policy,
            Some("peer-1"),
            Some("expected-fingerprint"),
            || TrustStore::load_at(path.clone()),
        )
        .unwrap_err();
        assert!(matches!(outbound, P2PError::TrustStore(_)));

        let peer = PeerIdentity {
            device_id: "peer-1".to_string(),
            public_key_fingerprint: "actual-fingerprint".to_string(),
            signing_algorithm: SignatureAlgorithm::Ed25519,
            signing_public_key: vec![1, 2, 3],
            kem_public_key: Vec::new(),
            platform: Platform::Ubuntu,
            protocol_version: "1".to_string(),
        };
        let inbound = enforce_inbound_trust_policy_with_loader(policy, &peer, || {
            TrustStore::load_at(path.clone())
        })
        .unwrap_err();
        assert!(matches!(inbound, P2PError::TrustStore(_)));
    }

    #[test]
    fn unreadable_store_is_not_treated_as_an_empty_store() {
        let dir = tempdir().unwrap();
        let path = TrustStore::store_path_for_tests(dir.path());
        fs::create_dir(&path).unwrap();
        let policy = ConnectionTrustPolicy {
            block_unknown: true,
            require_verification: false,
        };

        let unreadable =
            enforce_outbound_trust_policy_with_loader(policy, Some("peer-1"), None, || {
                TrustStore::load_at(path.clone())
            })
            .unwrap_err();
        assert!(matches!(unreadable, P2PError::TrustStore(_)));

        let missing_path = dir.path().join("missing-trust.json");
        let unknown =
            enforce_outbound_trust_policy_with_loader(policy, Some("peer-1"), None, || {
                TrustStore::load_at(missing_path)
            })
            .unwrap_err();
        assert!(matches!(unknown, P2PError::TrustPolicyViolation(_)));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_store_is_never_treated_as_missing_or_followed() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let path = TrustStore::store_path_for_tests(dir.path());
        let target = dir.path().join("target.json");
        fs::write(&target, b"{\"peers\":{}}").unwrap();
        symlink(&target, &path).unwrap();

        let linked = TrustStore::load_at(path.clone()).unwrap_err();
        assert!(matches!(linked, TrustError::UnsafePath { .. }));

        fs::remove_file(&path).unwrap();
        symlink(dir.path().join("missing.json"), &path).unwrap();
        let dangling = TrustStore::load_at(path).unwrap_err();
        assert!(matches!(dangling, TrustError::UnsafePath { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn stale_legacy_temporary_symlink_cannot_block_or_redirect_a_transaction() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let path = TrustStore::store_path_for_tests(dir.path());
        let victim = dir.path().join("victim.json");
        fs::write(&victim, b"preserve-me").unwrap();
        symlink(&victim, path.with_extension("tmp")).unwrap();
        let mut store = TrustStore::load_at(path.clone()).unwrap();

        store
            .upsert_peer_fingerprint("peer-1", "fingerprint-1")
            .unwrap();

        assert_eq!(fs::read(&victim).unwrap(), b"preserve-me");
        assert!(path.with_extension("tmp").is_symlink());
        assert_eq!(
            TrustStore::load_at(path)
                .unwrap()
                .peer_fingerprint_hint("peer-1")
                .as_deref(),
            Some("fingerprint-1")
        );
        assert!(
            fs::read_dir(dir.path())
                .unwrap()
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .all(|name| !name.starts_with(".p2p_trust.json.") || !name.ends_with(".tmp"))
        );
    }

    #[test]
    fn concurrent_updates_reload_under_lock_and_preserve_every_peer() {
        const WRITERS: usize = 8;

        let dir = tempdir().unwrap();
        let path = TrustStore::store_path_for_tests(dir.path());
        let barrier = Arc::new(Barrier::new(WRITERS));
        let mut writers = Vec::new();

        for index in 0..WRITERS {
            let path = path.clone();
            let barrier = Arc::clone(&barrier);
            writers.push(std::thread::spawn(move || {
                let mut store = TrustStore::load_at(path).unwrap();
                barrier.wait();
                store
                    .upsert_peer_fingerprint(
                        &format!("peer-{index}"),
                        &format!("fingerprint-{index}"),
                    )
                    .unwrap();
            }));
        }
        for writer in writers {
            writer.join().unwrap();
        }

        let store = TrustStore::load_at(path).unwrap();
        for index in 0..WRITERS {
            assert_eq!(
                store
                    .peer_fingerprint_hint(&format!("peer-{index}"))
                    .as_deref(),
                Some(format!("fingerprint-{index}").as_str())
            );
        }
    }
}
