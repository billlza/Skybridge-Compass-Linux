//! Shared identity and resource admission boundaries for inbound P2P work.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::crypto::signature::compute_authoritative_public_key_fingerprint;
use crate::crypto::suite::{CryptoSuite, CryptoSuiteId};
use crate::device_id::validate_local_device_id;

use super::{
    PairingIdentityExchangePayload, PeerIdentity, SessionKeys,
    qperiapt_peer_app_platform_is_eligible,
};

const MAXIMUM_PAIRING_KEM_KEYS: usize = 4;
const MAXIMUM_PAIRING_KEM_KEY_BYTES: usize =
    MAXIMUM_PAIRING_KEM_KEYS * crate::crypto::qperiapt::QPERIAPT_PUBLIC_KEY_SIZE;
const MAXIMUM_PAIRING_AGE: f64 = 120.0;
const MAXIMUM_PAIRING_FUTURE_SKEW: f64 = 30.0;
const SWIFT_REFERENCE_UNIX_SECONDS: f64 = 978_307_200.0;

/// Apple-parity limits for unauthenticated inbound work.
pub(crate) const MAXIMUM_INBOUND_CONNECTIONS: usize = 32;
pub(crate) const MAXIMUM_INBOUND_CONNECTIONS_PER_REMOTE: usize = 4;
/// Process-wide budget for transport bytes retained while an inbound frame is
/// read, decoded, decrypted, and dispatched. TCP and QUIC share this exact
/// semaphore through the application-injected admission controller.
pub(crate) const MAXIMUM_INBOUND_RETAINED_BYTES: usize = 128 * 1024 * 1024;
/// Before exact peer authorization, no transport may allocate a larger frame.
pub(crate) const MAXIMUM_PRE_AUTHENTICATION_FRAME_BYTES: usize = 64 * 1024;
pub(crate) const INBOUND_FIRST_FRAME_DEADLINE: Duration = Duration::from_secs(12);
pub(crate) const INBOUND_HANDSHAKE_DEADLINE: Duration = Duration::from_secs(45);
/// Maximum time an authenticated candidate may wait for local pairing approval.
pub const INBOUND_APPROVAL_DEADLINE: Duration = Duration::from_secs(195);

/// Fail-closed errors raised before a peer may affect persistent trust state.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PairingAdmissionError {
    /// The authenticated peer omitted required identity or key material.
    #[error("authenticated peer identity is incomplete")]
    IncompleteAuthenticatedIdentity,
    /// The pairing payload contains an empty, oversized, or control-bearing device identifier.
    #[error("pairing device ID is invalid")]
    InvalidDeviceId,
    /// The pairing payload names a different device than the authenticated handshake.
    #[error("pairing device ID does not match the authenticated peer")]
    DeviceIdMismatch,
    /// The advertised signing fingerprint does not match the authenticated public key.
    #[error("authenticated signing key fingerprint is invalid")]
    InvalidSigningFingerprint,
    /// Advertised protocol keys are malformed or omit the authenticated key.
    #[error("pairing protocol identity keys do not match the authenticated authority")]
    ProtocolIdentityMismatch,
    /// The pairing timestamp is malformed, stale, or too far in the future.
    #[error("pairing payload timestamp is invalid or stale")]
    InvalidTimestamp,
    /// The payload contains more KEM authorities than the protocol permits.
    #[error("pairing KEM key count exceeds the admission limit")]
    TooManyKemKeys,
    /// The combined KEM authority material exceeds its retained-byte budget.
    #[error("pairing KEM key set exceeds the aggregate byte limit")]
    KemKeyBudgetExceeded,
    /// The payload names a KEM suite that cannot be used for pairing.
    #[error("pairing KEM suite 0x{0:04x} is unknown or unsupported")]
    UnsupportedKemSuite(u16),
    /// A Q-Periapt key came from an absent, ambiguous, or unsupported platform.
    #[error("pairing Q-Periapt KEM key has unsupported or ambiguous platform metadata")]
    UnsupportedQPeriaptPlatform,
    /// The same KEM suite appears more than once in the payload.
    #[error("pairing KEM suite 0x{0:04x} is duplicated")]
    DuplicateKemSuite(u16),
    /// A KEM public key does not have the exact length required by its suite.
    #[error("pairing KEM key for suite 0x{suite:04x} has length {actual}, expected {expected}")]
    InvalidKemKeyLength {
        /// Wire identifier of the affected crypto suite.
        suite: u16,
        /// Public-key length required by the suite.
        expected: usize,
        /// Public-key length supplied by the peer.
        actual: usize,
    },
    /// The operator-supplied SAS is malformed, mismatched, or expired.
    #[error("pairing verification code is invalid")]
    InvalidVerificationCode,
}

/// Identity and KEM material bound to a completed authenticated handshake.
///
/// Fields are intentionally private: a wire payload cannot construct this
/// capability and therefore cannot write directly to the trust store.
pub struct ValidatedPairingIdentity {
    pub(super) transcript_hash: Vec<u8>,
    pub(super) peer: PeerIdentity,
    pub(super) kem_public_keys: HashMap<CryptoSuiteId, Vec<u8>>,
    pub(super) verification_code: String,
    pub(super) expires_at: Instant,
}

impl std::fmt::Debug for ValidatedPairingIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kem_public_keys = self
            .kem_public_keys
            .iter()
            .map(|(suite, key)| (*suite, key.len()))
            .collect::<Vec<_>>();
        formatter
            .debug_struct("ValidatedPairingIdentity")
            .field("peer", &self.peer)
            .field("kem_public_keys", &kem_public_keys)
            .field("verification_code", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl ValidatedPairingIdentity {
    /// Exact authenticated transcript covered by this identity and its six digits.
    pub fn transcript_hash(&self) -> &[u8] {
        &self.transcript_hash
    }

    /// Return the peer identity authenticated by the handshake.
    pub fn peer(&self) -> &PeerIdentity {
        &self.peer
    }

    /// Return validated PQC KEM authorities keyed by negotiated suite.
    pub fn kem_public_keys(&self) -> &HashMap<CryptoSuiteId, Vec<u8>> {
        &self.kem_public_keys
    }

    /// Return the transcript-bound six-digit SAS for operator confirmation.
    pub fn verification_code(&self) -> &str {
        &self.verification_code
    }
}

/// Opaque capability consumed by the single atomic persistent-trust writer.
#[derive(Debug)]
pub struct ApprovedPeerTrustTransaction {
    pub(super) pairing: ValidatedPairingIdentity,
}

/// One-shot operator decision returned to the exact transport session that
/// owns the authenticated pairing transcript.
///
/// The approved capability remains opaque and move-only.  Keeping persistence
/// in the transport owner prevents an approval for a disconnected session from
/// being committed by a detached UI task.
#[derive(Debug)]
pub enum PairingApprovalDecision {
    /// Approve and consume the exact transcript-bound persistence capability.
    Approved(Box<ApprovedPeerTrustTransaction>),
    /// Reject the candidate without modifying persistent trust.
    Denied,
}

/// Single core authority for binding pairing payloads to authenticated state.
pub struct PairingAdmissionCoordinator;

impl PairingAdmissionCoordinator {
    /// Validate and normalize a legacy pairing bundle against the exact
    /// authenticated handshake and session transcript.
    ///
    /// This operation does not grant trust and performs no persistence.
    pub fn bind_authenticated_payload(
        authenticated_peer: &PeerIdentity,
        session_keys: &SessionKeys,
        payload: &PairingIdentityExchangePayload,
    ) -> Result<ValidatedPairingIdentity, PairingAdmissionError> {
        let declared_device_id = payload.device_id.as_str();
        if validate_local_device_id(declared_device_id).is_err() {
            return Err(PairingAdmissionError::InvalidDeviceId);
        }

        let authenticated_device_id = authenticated_peer.device_id.as_str();
        if !authenticated_device_id.is_empty() && authenticated_device_id != declared_device_id {
            return Err(PairingAdmissionError::DeviceIdMismatch);
        }
        if authenticated_peer.signing_public_key.is_empty()
            || authenticated_peer.public_key_fingerprint.trim().is_empty()
        {
            return Err(PairingAdmissionError::IncompleteAuthenticatedIdentity);
        }
        let expected_fingerprint = compute_authoritative_public_key_fingerprint(
            authenticated_peer.signing_algorithm,
            &authenticated_peer.signing_public_key,
        );
        if !expected_fingerprint
            .eq_ignore_ascii_case(authenticated_peer.public_key_fingerprint.trim())
        {
            return Err(PairingAdmissionError::InvalidSigningFingerprint);
        }
        if let Some(protocol_keys) = &payload.protocol_identity_public_keys {
            use crate::crypto::signature::SignatureAlgorithm;
            if protocol_keys.is_empty() || protocol_keys.len() > 2 {
                return Err(PairingAdmissionError::ProtocolIdentityMismatch);
            }
            let mut algorithms = HashSet::new();
            let mut authenticated_key_present = false;
            for key in protocol_keys {
                let algorithm =
                    SignatureAlgorithm::from_protocol_name(&key.protocol_signing_algorithm)
                        .filter(|algorithm| {
                            matches!(
                                algorithm,
                                SignatureAlgorithm::Ed25519 | SignatureAlgorithm::MlDsa65
                            )
                        })
                        .ok_or(PairingAdmissionError::ProtocolIdentityMismatch)?;
                if key.protocol_signing_algorithm != algorithm.protocol_name()
                    || key.public_key.len() != algorithm.public_key_size()
                    || !algorithms.insert(algorithm)
                {
                    return Err(PairingAdmissionError::ProtocolIdentityMismatch);
                }
                if algorithm == authenticated_peer.signing_algorithm {
                    if key.public_key != authenticated_peer.signing_public_key {
                        return Err(PairingAdmissionError::ProtocolIdentityMismatch);
                    }
                    authenticated_key_present = true;
                }
            }
            if !authenticated_key_present {
                return Err(PairingAdmissionError::ProtocolIdentityMismatch);
            }
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| PairingAdmissionError::InvalidTimestamp)?
            .as_secs_f64()
            - SWIFT_REFERENCE_UNIX_SECONDS;
        let sent_at = payload.sent_at.0;
        if !sent_at.is_finite()
            || sent_at < now - MAXIMUM_PAIRING_AGE
            || sent_at > now + MAXIMUM_PAIRING_FUTURE_SKEW
        {
            return Err(PairingAdmissionError::InvalidTimestamp);
        }

        if payload.kem_public_keys.len() > MAXIMUM_PAIRING_KEM_KEYS {
            return Err(PairingAdmissionError::TooManyKemKeys);
        }
        let mut total_bytes = 0usize;
        let mut seen = HashSet::with_capacity(payload.kem_public_keys.len());
        let mut kem_public_keys = HashMap::with_capacity(payload.kem_public_keys.len());
        for key in &payload.kem_public_keys {
            if !seen.insert(key.suite_wire_id) {
                return Err(PairingAdmissionError::DuplicateKemSuite(key.suite_wire_id));
            }
            let suite = CryptoSuiteId::from_wire_id(key.suite_wire_id)
                .filter(|suite| suite.is_pqc() && suite.is_implemented())
                .ok_or(PairingAdmissionError::UnsupportedKemSuite(
                    key.suite_wire_id,
                ))?;
            let algorithm = CryptoSuite::from_id(suite).kem;
            if suite == CryptoSuiteId::QPeriaptAbi2PolicyBoundAes256GcmMlDsa65
                && !qperiapt_peer_app_platform_is_eligible(
                    payload.platform.as_deref(),
                    payload.os_version.as_deref(),
                )
            {
                return Err(PairingAdmissionError::UnsupportedQPeriaptPlatform);
            }
            let expected =
                algorithm
                    .public_key_size()
                    .ok_or(PairingAdmissionError::UnsupportedKemSuite(
                        key.suite_wire_id,
                    ))?;
            if key.public_key.len() != expected {
                return Err(PairingAdmissionError::InvalidKemKeyLength {
                    suite: key.suite_wire_id,
                    expected,
                    actual: key.public_key.len(),
                });
            }
            total_bytes = total_bytes
                .checked_add(key.public_key.len())
                .ok_or(PairingAdmissionError::KemKeyBudgetExceeded)?;
            if total_bytes > MAXIMUM_PAIRING_KEM_KEY_BYTES {
                return Err(PairingAdmissionError::KemKeyBudgetExceeded);
            }
            kem_public_keys.insert(suite, key.public_key.clone());
        }

        let mut peer = authenticated_peer.clone();
        peer.device_id = declared_device_id.to_string();
        peer.public_key_fingerprint = expected_fingerprint;

        Ok(ValidatedPairingIdentity {
            transcript_hash: session_keys.transcript_hash.clone(),
            peer,
            kem_public_keys,
            verification_code: session_keys.pairing_verification_code(),
            expires_at: Instant::now() + INBOUND_APPROVAL_DEADLINE,
        })
    }

    /// Convert an authenticated candidate into a persistent-trust capability
    /// only after the operator confirms the exact transcript-bound SAS.
    pub fn confirm_persistent_trust(
        pairing: ValidatedPairingIdentity,
        confirmed_verification_code: &str,
    ) -> Result<ApprovedPeerTrustTransaction, PairingAdmissionError> {
        let confirmed = confirmed_verification_code.trim();
        if confirmed.len() != 6
            || !confirmed.bytes().all(|byte| byte.is_ascii_digit())
            || confirmed != pairing.verification_code
            || Instant::now() >= pairing.expires_at
        {
            return Err(PairingAdmissionError::InvalidVerificationCode);
        }
        Ok(ApprovedPeerTrustTransaction { pairing })
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub(crate) enum InboundAdmissionError {
    #[error("global inbound connection limit reached")]
    GlobalLimitReached,
    #[error("inbound connection limit reached for remote address")]
    RemoteLimitReached,
    #[error("inbound admission state is unavailable")]
    StateUnavailable,
    #[error("empty {phase} inbound frame")]
    EmptyFrame { phase: InboundFramePhase },
    #[error("{phase} inbound frame length {actual} exceeds the explicit maximum {maximum}")]
    FrameTooLarge {
        phase: InboundFramePhase,
        actual: usize,
        maximum: usize,
    },
    #[error("inbound retained-byte accounting overflow")]
    RetainedByteAccountingOverflow,
    #[error(
        "inbound frame requires {requested} retained bytes, exceeding the global budget {maximum}"
    )]
    RetainedByteRequestTooLarge { requested: usize, maximum: usize },
    #[error("global inbound retained-byte budget is exhausted")]
    RetainedByteBudgetExhausted,
    #[error("global inbound retained-byte budget is unavailable")]
    RetainedByteBudgetUnavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundFramePhase {
    PreAuthentication,
    AuthorizedBusiness,
}

impl std::fmt::Display for InboundFramePhase {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PreAuthentication => formatter.write_str("pre-authentication"),
            Self::AuthorizedBusiness => formatter.write_str("authorized business"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InboundAdmissionStage {
    AwaitingFirstFrame,
    BootstrapCrypto,
    ProtocolIdentityConfirmation,
    InitialHandshake,
    AuthenticatedSession,
}

#[derive(Debug, Default)]
struct InboundAdmissionState {
    total: usize,
    by_remote: HashMap<IpAddr, usize>,
}

/// Shared global/per-remote limiter used before an inbound task is spawned.
#[derive(Debug, Clone)]
pub struct InboundWorkAdmissionController {
    state: Arc<Mutex<InboundAdmissionState>>,
    retained_bytes: Arc<Semaphore>,
    maximum_retained_bytes: usize,
}

impl Default for InboundWorkAdmissionController {
    fn default() -> Self {
        Self::new()
    }
}

impl InboundWorkAdmissionController {
    /// Create a controller with the production connection and retained-byte limits.
    pub fn new() -> Self {
        Self::with_retained_byte_limit(MAXIMUM_INBOUND_RETAINED_BYTES)
    }

    fn with_retained_byte_limit(maximum_retained_bytes: usize) -> Self {
        assert!(maximum_retained_bytes > 0);
        Self {
            state: Arc::new(Mutex::new(InboundAdmissionState::default())),
            retained_bytes: Arc::new(Semaphore::new(maximum_retained_bytes)),
            maximum_retained_bytes,
        }
    }

    /// Validate a wire payload before any body buffer or parser allocation.
    pub(crate) fn validate_inbound_frame(
        &self,
        phase: InboundFramePhase,
        payload_bytes: usize,
        authorized_business_maximum: usize,
    ) -> Result<(), InboundAdmissionError> {
        let maximum = match phase {
            InboundFramePhase::PreAuthentication => {
                MAXIMUM_PRE_AUTHENTICATION_FRAME_BYTES.min(authorized_business_maximum)
            }
            InboundFramePhase::AuthorizedBusiness => authorized_business_maximum,
        };
        if payload_bytes == 0 {
            return Err(InboundAdmissionError::EmptyFrame { phase });
        }
        if payload_bytes > maximum {
            return Err(InboundAdmissionError::FrameTooLarge {
                phase,
                actual: payload_bytes,
                maximum,
            });
        }
        Ok(())
    }

    fn retained_permit_count(&self, bytes: usize) -> Result<u32, InboundAdmissionError> {
        if bytes == 0 {
            return Err(InboundAdmissionError::RetainedByteAccountingOverflow);
        }
        if bytes > self.maximum_retained_bytes {
            return Err(InboundAdmissionError::RetainedByteRequestTooLarge {
                requested: bytes,
                maximum: self.maximum_retained_bytes,
            });
        }
        u32::try_from(bytes).map_err(|_| InboundAdmissionError::RetainedByteAccountingOverflow)
    }

    /// Wait for process-wide retained-byte capacity. The returned RAII lease
    /// releases the exact byte count on every error, cancellation, and drop.
    pub(crate) async fn acquire_retained_bytes(
        &self,
        bytes: usize,
    ) -> Result<InboundRetainedBytesLease, InboundAdmissionError> {
        let permit_count = self.retained_permit_count(bytes)?;
        let permit = Arc::clone(&self.retained_bytes)
            .acquire_many_owned(permit_count)
            .await
            .map_err(|_| InboundAdmissionError::RetainedByteBudgetUnavailable)?;
        Ok(InboundRetainedBytesLease { permit })
    }

    /// Reserve capacity without suspending the caller. This is used for QUIC
    /// datagrams, which are lossy and must not stall the connection supervisor.
    pub(crate) fn try_acquire_retained_bytes(
        &self,
        bytes: usize,
    ) -> Result<InboundRetainedBytesLease, InboundAdmissionError> {
        let permit_count = self.retained_permit_count(bytes)?;
        let permit = Arc::clone(&self.retained_bytes)
            .try_acquire_many_owned(permit_count)
            .map_err(|error| match error {
                tokio::sync::TryAcquireError::NoPermits => {
                    InboundAdmissionError::RetainedByteBudgetExhausted
                }
                tokio::sync::TryAcquireError::Closed => {
                    InboundAdmissionError::RetainedByteBudgetUnavailable
                }
            })?;
        Ok(InboundRetainedBytesLease { permit })
    }

    /// Acquire capacity synchronously so rejected work is never spawned.
    pub(crate) fn try_acquire(
        &self,
        remote: SocketAddr,
    ) -> Result<InboundAdmissionLease, InboundAdmissionError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| InboundAdmissionError::StateUnavailable)?;
        if state.total >= MAXIMUM_INBOUND_CONNECTIONS {
            return Err(InboundAdmissionError::GlobalLimitReached);
        }
        let remote_ip = remote.ip();
        if state.by_remote.get(&remote_ip).copied().unwrap_or(0)
            >= MAXIMUM_INBOUND_CONNECTIONS_PER_REMOTE
        {
            return Err(InboundAdmissionError::RemoteLimitReached);
        }
        state.total += 1;
        *state.by_remote.entry(remote_ip).or_default() += 1;
        drop(state);
        Ok(InboundAdmissionLease {
            state: Arc::clone(&self.state),
            remote_ip,
            stage: InboundAdmissionStage::AwaitingFirstFrame,
            released: false,
        })
    }

    #[cfg(test)]
    fn counts(&self, remote_ip: IpAddr) -> (usize, usize) {
        let state = self.state.lock().expect("admission state");
        (
            state.total,
            state.by_remote.get(&remote_ip).copied().unwrap_or(0),
        )
    }

    #[cfg(test)]
    pub(crate) fn test_with_retained_byte_limit(maximum_retained_bytes: usize) -> Self {
        Self::with_retained_byte_limit(maximum_retained_bytes)
    }

    #[cfg(test)]
    pub(crate) fn available_retained_bytes(&self) -> usize {
        self.retained_bytes.available_permits()
    }
}

/// Exact process-wide retained-byte ownership for one inbound operation.
#[derive(Debug)]
pub(crate) struct InboundRetainedBytesLease {
    permit: OwnedSemaphorePermit,
}

impl InboundRetainedBytesLease {
    pub(crate) fn split(&mut self, bytes: usize) -> Option<Self> {
        self.permit
            .split(bytes)
            .map(|permit| InboundRetainedBytesLease { permit })
    }

    pub(crate) fn merge(&mut self, other: Self) {
        self.permit.merge(other.permit);
    }
}

/// RAII ownership of one inbound work slot.
#[derive(Debug)]
pub(crate) struct InboundAdmissionLease {
    state: Arc<Mutex<InboundAdmissionState>>,
    remote_ip: IpAddr,
    stage: InboundAdmissionStage,
    released: bool,
}

impl InboundAdmissionLease {
    pub(crate) fn stage(&self) -> InboundAdmissionStage {
        self.stage
    }

    pub(crate) fn transition(&mut self, stage: InboundAdmissionStage) {
        self.stage = stage;
    }

    fn release(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        state.total = state.total.saturating_sub(1);
        if let Some(count) = state.by_remote.get_mut(&self.remote_ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                state.by_remote.remove(&self.remote_ip);
            }
        }
    }
}

impl Drop for InboundAdmissionLease {
    fn drop(&mut self) {
        self.release();
    }
}

impl SessionKeys {
    /// Six-digit transcript-bound SAS used by current Apple pairing UI.
    pub fn pairing_verification_code(&self) -> String {
        let mut material = Vec::with_capacity(22 + self.transcript_hash.len());
        material.extend_from_slice(b"SkyBridge-Pairing-SAS|");
        material.extend_from_slice(&self.transcript_hash);
        let digest = Sha256::digest(&material);
        let raw = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
        format!("{:06}", raw % 1_000_000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::signature::SignatureAlgorithm;
    use crate::discovery::Platform;
    use crate::p2p::{HandshakeRole, KemPublicKeyInfo, SwiftDateSeconds};

    const TEST_PEER_DEVICE_ID: &str = "peer-00000000001";

    fn session_keys() -> SessionKeys {
        SessionKeys {
            send_control_key: vec![1; 32],
            recv_control_key: vec![2; 32],
            send_video_key: vec![3; 32],
            recv_video_key: vec![4; 32],
            send_file_key: vec![5; 32],
            recv_file_key: vec![6; 32],
            suite_id: CryptoSuiteId::X25519Aes256GcmEd25519,
            epoch: 1,
            role: HandshakeRole::Responder,
            transcript_hash: vec![7; 32],
        }
    }

    fn authenticated_peer() -> PeerIdentity {
        let signing_public_key = vec![9; SignatureAlgorithm::Ed25519.public_key_size()];
        PeerIdentity {
            device_id: TEST_PEER_DEVICE_ID.to_string(),
            public_key_fingerprint: compute_authoritative_public_key_fingerprint(
                SignatureAlgorithm::Ed25519,
                &signing_public_key,
            ),
            signing_algorithm: SignatureAlgorithm::Ed25519,
            signing_public_key,
            kem_public_key: Vec::new(),
            platform: Platform::Unknown,
            protocol_version: "1".to_string(),
        }
    }

    fn pairing_payload() -> PairingIdentityExchangePayload {
        PairingIdentityExchangePayload {
            file_transfer_port: None,
            capabilities: None,
            account_display_name: None,
            nebula_id: None,
            protocol_identity_public_keys: None,
            device_id: TEST_PEER_DEVICE_ID.to_string(),
            kem_public_keys: vec![KemPublicKeyInfo {
                suite_wire_id: CryptoSuiteId::MlKem768Aes256GcmMlDsa65.wire_id(),
                public_key: vec![8; 1_184],
            }],
            device_name: None,
            model_name: None,
            platform: None,
            os_version: None,
            chip: None,
            remote_video_formats: None,
            sent_at: SwiftDateSeconds::now(),
        }
    }

    #[test]
    fn advertised_protocol_keys_must_include_the_exact_authenticated_authority() {
        let peer = authenticated_peer();
        let keys = session_keys();
        let mut payload = pairing_payload();
        let advertised = super::super::ProtocolIdentityPublicKeyInfo {
            protocol_signing_algorithm: peer.signing_algorithm.protocol_name().into(),
            public_key: peer.signing_public_key.clone(),
        };
        payload.protocol_identity_public_keys = Some(vec![advertised.clone()]);
        assert!(
            PairingAdmissionCoordinator::bind_authenticated_payload(&peer, &keys, &payload).is_ok()
        );
        let mut substituted = advertised.clone();
        substituted.public_key[0] ^= 1;
        let mut wrong_algorithm = advertised.clone();
        wrong_algorithm.protocol_signing_algorithm = "ML-DSA-65".into();
        for invalid in [
            vec![],
            vec![substituted],
            vec![wrong_algorithm],
            vec![advertised.clone(), advertised],
        ] {
            payload.protocol_identity_public_keys = Some(invalid);
            assert_eq!(
                PairingAdmissionCoordinator::bind_authenticated_payload(&peer, &keys, &payload)
                    .unwrap_err(),
                PairingAdmissionError::ProtocolIdentityMismatch
            );
        }
    }

    #[test]
    fn authenticated_pairing_requires_exact_device_and_key_lengths() {
        let peer = authenticated_peer();
        let keys = session_keys();
        let binding = PairingAdmissionCoordinator::bind_authenticated_payload(
            &peer,
            &keys,
            &pairing_payload(),
        )
        .expect("valid binding");
        assert_eq!(binding.peer().device_id, TEST_PEER_DEVICE_ID);
        assert_eq!(binding.kem_public_keys().len(), 1);

        let mut mismatched = pairing_payload();
        mismatched.device_id = "peer-00000000002".to_string();
        assert_eq!(
            PairingAdmissionCoordinator::bind_authenticated_payload(&peer, &keys, &mismatched)
                .unwrap_err(),
            PairingAdmissionError::DeviceIdMismatch
        );

        let mut invalid_key = pairing_payload();
        invalid_key.kem_public_keys[0].public_key.pop();
        assert!(matches!(
            PairingAdmissionCoordinator::bind_authenticated_payload(&peer, &keys, &invalid_key),
            Err(PairingAdmissionError::InvalidKemKeyLength { .. })
        ));
    }

    #[test]
    fn authenticated_pairing_uses_the_canonical_local_device_id_contract() {
        let keys = session_keys();
        let maximum = "a".repeat(crate::device_id::DEVICE_ID_MAXIMUM_BYTES);
        let mut peer = authenticated_peer();
        peer.device_id = maximum.clone();
        let mut payload = pairing_payload();
        payload.device_id = maximum;
        assert!(
            PairingAdmissionCoordinator::bind_authenticated_payload(&peer, &keys, &payload).is_ok()
        );

        for invalid in [
            "a".repeat(crate::device_id::DEVICE_ID_MAXIMUM_BYTES + 1),
            "canonical-device\n".to_string(),
            "canonical device".to_string(),
        ] {
            let mut invalid_payload = pairing_payload();
            invalid_payload.device_id = invalid;
            assert_eq!(
                PairingAdmissionCoordinator::bind_authenticated_payload(
                    &authenticated_peer(),
                    &keys,
                    &invalid_payload,
                )
                .unwrap_err(),
                PairingAdmissionError::InvalidDeviceId
            );
        }
    }

    #[test]
    fn qperiapt_pairing_key_requires_an_exact_admitted_platform() {
        let peer = authenticated_peer();
        let keys = session_keys();
        let mut payload = pairing_payload();
        payload.kem_public_keys = vec![KemPublicKeyInfo {
            suite_wire_id: CryptoSuiteId::QPeriaptAbi2PolicyBoundAes256GcmMlDsa65.wire_id(),
            public_key: vec![8; crate::crypto::qperiapt::QPERIAPT_PUBLIC_KEY_SIZE],
        }];

        for (platform, os_version) in [
            ("Ubuntu", "22.04"),
            ("Ubuntu", "23.10"),
            ("Ubuntu", "24.04"),
            ("Windows", "10.0.22621"),
            ("macOS", "macOS 26.0"),
            ("iOS", "26.1"),
            ("Android", "Android 16 (API 36)"),
        ] {
            payload.platform = Some(platform.to_string());
            payload.os_version = Some(os_version.to_string());
            PairingAdmissionCoordinator::bind_authenticated_payload(&peer, &keys, &payload)
                .unwrap_or_else(|error| panic!("{platform} {os_version}: {error}"));
        }

        for (platform, os_version) in [
            (None, None),
            (Some("Ubuntu"), Some("22.03")),
            (Some("Windows"), Some("10.0.22620")),
            (Some("Windows"), Some("11")),
            (Some("Android"), Some("Android 16 (API 35)")),
            (Some("macOS"), Some("proxy macOS 26.0")),
        ] {
            payload.platform = platform.map(str::to_string);
            payload.os_version = os_version.map(str::to_string);
            assert_eq!(
                PairingAdmissionCoordinator::bind_authenticated_payload(&peer, &keys, &payload)
                    .unwrap_err(),
                PairingAdmissionError::UnsupportedQPeriaptPlatform
            );
        }
    }

    #[test]
    fn persistent_trust_requires_exact_transcript_sas() {
        let rejected_binding = PairingAdmissionCoordinator::bind_authenticated_payload(
            &authenticated_peer(),
            &session_keys(),
            &pairing_payload(),
        )
        .expect("valid binding");
        assert!(
            PairingAdmissionCoordinator::confirm_persistent_trust(rejected_binding, "000000")
                .is_err()
        );

        let binding = PairingAdmissionCoordinator::bind_authenticated_payload(
            &authenticated_peer(),
            &session_keys(),
            &pairing_payload(),
        )
        .expect("valid binding");
        let sas = binding.verification_code().to_string();
        PairingAdmissionCoordinator::confirm_persistent_trust(binding, &sas).expect("matching SAS");
    }

    #[test]
    fn pairing_debug_output_redacts_the_transcript_sas() {
        let binding = PairingAdmissionCoordinator::bind_authenticated_payload(
            &authenticated_peer(),
            &session_keys(),
            &pairing_payload(),
        )
        .expect("valid binding");
        let sas = binding.verification_code().to_string();
        let binding_debug = format!("{binding:?}");
        assert!(binding_debug.contains("[REDACTED]"));
        assert!(!binding_debug.contains(&sas));

        let (decision_tx, _decision_rx) = tokio::sync::oneshot::channel();
        let event = crate::p2p::TcpControlEvent::PairingApprovalRequired {
            peer_addr: Some(SocketAddr::from(([127, 0, 0, 1], 443))),
            connection_id: "debug-redaction".to_string(),
            pairing: binding,
            decision_tx,
        };
        let event_debug = format!("{event:?}");
        assert!(event_debug.contains("[REDACTED]"));
        assert!(!event_debug.contains(&sas));
    }

    #[test]
    fn admission_limits_are_global_and_per_ip_and_drop_releases_exactly_once() {
        let controller = InboundWorkAdmissionController::new();
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        let mut leases = Vec::new();
        for port in 1..=MAXIMUM_INBOUND_CONNECTIONS_PER_REMOTE {
            leases.push(
                controller
                    .try_acquire(SocketAddr::new(ip, port as u16))
                    .unwrap(),
            );
        }
        assert_eq!(
            controller.try_acquire(SocketAddr::new(ip, 99)).unwrap_err(),
            InboundAdmissionError::RemoteLimitReached
        );
        assert_eq!(controller.counts(ip), (4, 4));
        drop(leases.pop());
        assert_eq!(controller.counts(ip), (3, 3));
        controller
            .try_acquire(SocketAddr::new(ip, 100))
            .expect("released capacity is reusable");
    }

    #[test]
    fn admission_global_limit_counts_authenticated_sessions_until_drop() {
        let controller = InboundWorkAdmissionController::new();
        let mut leases = Vec::new();
        for index in 0..MAXIMUM_INBOUND_CONNECTIONS {
            let ip = IpAddr::from([198, 51, 100, (index / 4 + 1) as u8]);
            let mut lease = controller
                .try_acquire(SocketAddr::new(ip, (10_000 + index) as u16))
                .expect("capacity before global limit");
            lease.transition(InboundAdmissionStage::AuthenticatedSession);
            leases.push(lease);
        }

        let rejected_ip = IpAddr::from([203, 0, 113, 1]);
        assert_eq!(
            controller
                .try_acquire(SocketAddr::new(rejected_ip, 443))
                .unwrap_err(),
            InboundAdmissionError::GlobalLimitReached
        );

        drop(leases.pop());
        controller
            .try_acquire(SocketAddr::new(rejected_ip, 443))
            .expect("dropping the exact active lease releases one slot");
    }

    #[test]
    fn tcp_and_quic_retained_bytes_share_one_exact_budget() {
        let controller = Arc::new(InboundWorkAdmissionController::test_with_retained_byte_limit(8));
        let tcp = Arc::clone(&controller)
            .try_acquire_retained_bytes(3)
            .expect("TCP reservation");
        let quic = Arc::clone(&controller)
            .try_acquire_retained_bytes(5)
            .expect("QUIC reservation");
        assert_eq!(controller.available_retained_bytes(), 0);
        assert_eq!(
            controller.try_acquire_retained_bytes(1).unwrap_err(),
            InboundAdmissionError::RetainedByteBudgetExhausted
        );

        drop(tcp);
        assert_eq!(controller.available_retained_bytes(), 3);
        let replacement = controller
            .try_acquire_retained_bytes(3)
            .expect("released TCP capacity is reusable");
        drop(replacement);
        drop(quic);
        assert_eq!(controller.available_retained_bytes(), 8);
    }

    #[test]
    fn frame_limits_are_phase_specific_and_checked_before_budget() {
        let controller = InboundWorkAdmissionController::test_with_retained_byte_limit(1);
        assert_eq!(
            controller
                .validate_inbound_frame(InboundFramePhase::PreAuthentication, 0, 128 * 1024)
                .unwrap_err(),
            InboundAdmissionError::EmptyFrame {
                phase: InboundFramePhase::PreAuthentication,
            }
        );
        controller
            .validate_inbound_frame(
                InboundFramePhase::PreAuthentication,
                MAXIMUM_PRE_AUTHENTICATION_FRAME_BYTES,
                128 * 1024,
            )
            .expect("exact pre-authentication maximum");
        assert!(matches!(
            controller.validate_inbound_frame(
                InboundFramePhase::PreAuthentication,
                MAXIMUM_PRE_AUTHENTICATION_FRAME_BYTES + 1,
                128 * 1024,
            ),
            Err(InboundAdmissionError::FrameTooLarge {
                phase: InboundFramePhase::PreAuthentication,
                ..
            })
        ));
        controller
            .validate_inbound_frame(
                InboundFramePhase::AuthorizedBusiness,
                128 * 1024,
                128 * 1024,
            )
            .expect("exact business maximum");
        assert!(matches!(
            controller.validate_inbound_frame(
                InboundFramePhase::AuthorizedBusiness,
                128 * 1024 + 1,
                128 * 1024,
            ),
            Err(InboundAdmissionError::FrameTooLarge {
                phase: InboundFramePhase::AuthorizedBusiness,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn retained_byte_lease_releases_on_early_error_and_task_abort() {
        let controller = Arc::new(InboundWorkAdmissionController::test_with_retained_byte_limit(8));
        let early_error = async {
            let _lease = controller.acquire_retained_bytes(8).await?;
            Err::<(), InboundAdmissionError>(InboundAdmissionError::StateUnavailable)
        }
        .await;
        assert_eq!(
            early_error.unwrap_err(),
            InboundAdmissionError::StateUnavailable
        );
        assert_eq!(controller.available_retained_bytes(), 8);

        let task_controller = Arc::clone(&controller);
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _lease = task_controller
                .acquire_retained_bytes(8)
                .await
                .expect("task reservation");
            ready_tx.send(()).expect("ready receiver");
            std::future::pending::<()>().await;
        });
        ready_rx.await.expect("task acquired its reservation");
        assert_eq!(controller.available_retained_bytes(), 0);
        task.abort();
        assert!(
            task.await
                .expect_err("task must be cancelled")
                .is_cancelled()
        );
        assert_eq!(controller.available_retained_bytes(), 8);
    }

    #[test]
    fn connection_and_retained_byte_leases_are_independent() {
        let controller = InboundWorkAdmissionController::test_with_retained_byte_limit(8);
        let remote: SocketAddr = "192.0.2.44:443".parse().expect("remote address");
        let connection = controller.try_acquire(remote).expect("connection lease");
        let bytes = controller
            .try_acquire_retained_bytes(8)
            .expect("byte lease");
        drop(connection);
        assert_eq!(controller.counts(remote.ip()), (0, 0));
        assert_eq!(controller.available_retained_bytes(), 0);
        drop(bytes);
        assert_eq!(controller.available_retained_bytes(), 8);
    }
}
