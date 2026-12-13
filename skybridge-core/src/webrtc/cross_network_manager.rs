//! WebRTC cross-network manager (offerer + answerer).
//!
//! Mirrors macOS/iOS behavior:
//! - WebSocket signaling exchanging `WebRtcSignalingEnvelope`
//! - WebRTC DataChannel (binary)
//! - P2P handshake over framed DataChannel bytes (4-byte length prefix)
//! - Application AES-GCM using `SessionKeys` after handshake

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use parking_lot::Mutex as SyncMutex;
use tokio::sync::mpsc;
use tokio::sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tracing::{debug, error};

use crate::crypto::signature::SignatureAlgorithm;
use crate::crypto::suite::CryptoSuiteId;
use crate::p2p::{
    ConnectionSecurityPolicy, ConnectionTrustPolicy, CrossNetworkChannel, CrossNetworkInbound,
    DEFAULT_MAX_FRAME_SIZE, LocalIdentity, P2PError, PairingIdentityExchangePayload, PeerIdentity,
    RekeyRejection, TrustError, TrustStore, ValidatedPairingIdentity, encode_frame,
    enforce_inbound_trust_policy, enforce_outbound_trust_policy,
};
use crate::webrtc::{
    CurrentPathRemoteAuthority, IceCandidate, IceConfig, WebRtcRole, WebRtcSession,
    WebRtcSignalingClient, WebRtcSignalingClientConfig, WebRtcSignalingEnvelope,
    WebRtcSignalingPayload, WebRtcSignalingTask, WebRtcSignalingTransportError,
    WebRtcSignalingType, normalize_device_id, validate_current_path_origin,
    websocket_url_matches_origin,
};

use super::AppSecurePacketType;
use super::join_bootstrap::{JoinBootstrap, local_join_inventory};
use super::screen_channel::ScreenChannelDecoder;
use super::session::{DataChannelLane, TeardownCoordinator};

const MAX_INBOUND_QUEUED_CHUNKS: usize = 128;
const MAX_INBOUND_RETAINED_BYTES: usize = 16 * 1024 * 1024;
const MAX_OUTBOUND_QUEUED_PAYLOADS: usize = 128;
const MAX_OUTBOUND_RETAINED_BYTES: usize = 16 * 1024 * 1024;
// SBWC header/tag plus the outer SBP2 magic and length.
const APP_ENCRYPTION_OVERHEAD_BYTES: usize =
    super::APP_SECURE_HEADER_LEN + super::APP_SECURE_TAG_LEN + 8;
const MAX_OUTBOUND_APP_PAYLOAD_BYTES: usize =
    DEFAULT_MAX_FRAME_SIZE - APP_ENCRYPTION_OVERHEAD_BYTES;
const MAX_REMOTE_SIGNALING_SDP_BYTES: usize = 64 * 1024;
const MAX_REMOTE_SIGNALING_SDP_LINES: usize = 4_096;
const MAX_REMOTE_SIGNALING_SDP_LINE_BYTES: usize = 4 * 1024;
const MAX_REMOTE_SIGNALING_MEDIA_SECTIONS: usize = 16;
const MAX_REMOTE_ICE_CANDIDATE_BYTES: usize = 2 * 1024;
const MAX_REMOTE_ICE_MID_BYTES: usize = 128;
const MAX_REMOTE_ICE_MLINE_INDEX: i32 = 255;
const MAX_REMOTE_ICE_CANDIDATES: usize = 32;
const WEBRTC_MANAGER_TEARDOWN_TIMEOUT: Duration = Duration::from_secs(20);
const WEBRTC_MANAGER_TASK_JOIN_TIMEOUT: Duration = Duration::from_secs(2);
const WEBRTC_REKEY_WATCHDOG_IDLE_POLL: Duration = Duration::from_secs(1);
const MAX_CLEANUP_ERROR_DETAILS: usize = 8;
const MAX_CLEANUP_ERROR_DETAIL_BYTES: usize = 512;

struct BufferedInboundChunk {
    bytes: Vec<u8>,
    lane: DataChannelLane,
    _retained_byte_permit: OwnedSemaphorePermit,
}

struct BufferedOutboundPayload {
    bytes: Vec<u8>,
    packet_type: AppSecurePacketType,
    completion: Option<tokio::sync::oneshot::Sender<Result<(), String>>>,
    _retained_byte_permit: OwnedSemaphorePermit,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RemoteIceCandidateKey {
    candidate: String,
    sdp_mid: Option<String>,
    sdp_mline_index: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ValidatedRemoteSdp {
    sdp: String,
    media_sections: Vec<ValidatedRemoteSdpMediaSection>,
    negotiation_lines: Vec<String>,
    embedded_candidates: Vec<RemoteIceCandidateKey>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ValidatedRemoteSdpMediaSection {
    mid: String,
}

impl ValidatedRemoteSdp {
    fn validate_candidate(&self, candidate: &RemoteIceCandidateKey) -> Result<(), &'static str> {
        let section = self
            .media_sections
            .get(usize::from(candidate.sdp_mline_index))
            .ok_or("remote ICE candidate m-line index is absent from accepted remote SDP")?;
        if let Some(mid) = candidate.sdp_mid.as_deref()
            && mid != section.mid
        {
            return Err("remote ICE candidate sdpMid does not match accepted remote SDP");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InboundSignalingRoute {
    IgnoreLocalEcho,
    Accept,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
enum OutboundAppQueueError {
    #[error("outbound app payload must not be empty")]
    Empty,
    #[error("outbound app payload is {actual} bytes; maximum is {maximum} bytes")]
    Oversize { actual: usize, maximum: usize },
    #[error("outbound app retained-byte budget is exhausted")]
    RetainedByteBudgetExhausted,
    #[error("outbound app retained-byte budget is closed")]
    RetainedByteBudgetClosed,
    #[error("outbound app queue is full")]
    QueueFull,
    #[error("outbound app queue is closed")]
    QueueClosed,
}

#[derive(Clone)]
struct OutboundAppQueue {
    sender: mpsc::Sender<BufferedOutboundPayload>,
    retained_byte_budget: Arc<Semaphore>,
    max_payload_bytes: usize,
}

impl OutboundAppQueue {
    fn new(
        sender: mpsc::Sender<BufferedOutboundPayload>,
        retained_byte_budget: Arc<Semaphore>,
        max_payload_bytes: usize,
    ) -> Self {
        Self {
            sender,
            retained_byte_budget,
            max_payload_bytes,
        }
    }

    fn try_send(
        &self,
        bytes: Vec<u8>,
        packet_type: AppSecurePacketType,
    ) -> Result<(), OutboundAppQueueError> {
        self.enqueue(bytes, packet_type, None)
    }

    fn enqueue(
        &self,
        bytes: Vec<u8>,
        packet_type: AppSecurePacketType,
        completion: Option<tokio::sync::oneshot::Sender<Result<(), String>>>,
    ) -> Result<(), OutboundAppQueueError> {
        if bytes.is_empty() {
            return Err(OutboundAppQueueError::Empty);
        }
        if bytes.len() > self.max_payload_bytes {
            return Err(OutboundAppQueueError::Oversize {
                actual: bytes.len(),
                maximum: self.max_payload_bytes,
            });
        }
        let byte_count =
            u32::try_from(bytes.len()).map_err(|_| OutboundAppQueueError::Oversize {
                actual: bytes.len(),
                maximum: self.max_payload_bytes,
            })?;
        let retained_byte_permit = Arc::clone(&self.retained_byte_budget)
            .try_acquire_many_owned(byte_count)
            .map_err(|err| match err {
                tokio::sync::TryAcquireError::NoPermits => {
                    OutboundAppQueueError::RetainedByteBudgetExhausted
                }
                tokio::sync::TryAcquireError::Closed => {
                    OutboundAppQueueError::RetainedByteBudgetClosed
                }
            })?;
        let payload = BufferedOutboundPayload {
            bytes,
            packet_type,
            completion,
            _retained_byte_permit: retained_byte_permit,
        };
        self.sender.try_send(payload).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => OutboundAppQueueError::QueueFull,
            mpsc::error::TrySendError::Closed(_) => OutboundAppQueueError::QueueClosed,
        })
    }
}

/// Events emitted by the cross-network manager.
#[derive(Clone)]
pub enum CrossNetworkEvent {
    /// The WebRTC data channel is ready for signaling synchronization.
    TransportReady {
        /// Owning signaling session.
        session_id: String,
    },
    /// Signaling resolved an exact remote device authority hint.
    PeerHintResolved {
        /// Owning signaling session.
        session_id: String,
        /// Canonical remote device identifier.
        peer_device_id: String,
        /// Optional exact fingerprint required by local trust policy.
        expected_peer_fingerprint: Option<String>,
    },
    /// The initial authenticated cross-network handshake committed.
    HandshakeEstablished {
        /// Owning signaling session.
        session_id: String,
        /// Authenticated peer device identifier when supplied by the transcript.
        peer_device_id: Option<String>,
    },
    /// A post-bootstrap key epoch committed successfully.
    RekeyCommitted {
        /// Owning signaling session.
        session_id: String,
        /// Authenticated peer device identifier.
        peer_device_id: Option<String>,
        /// Suite selected for the committed epoch.
        suite: CryptoSuiteId,
    },
    /// A rekey request was rejected before changing the committed epoch.
    RekeyRejected {
        /// Owning signaling session.
        session_id: String,
        /// Typed reason the rekey could not begin or commit.
        reason: RekeyRejection,
    },
    /// Authenticated application bytes received from the peer.
    AppPayload {
        /// Owning signaling session.
        session_id: String,
        /// Authenticated logical subsystem; receivers must preserve it when routing.
        packet_type: AppSecurePacketType,
        /// Decrypted application payload.
        data: Vec<u8>,
    },
    /// Non-terminal lifecycle status for observability.
    Status {
        /// Owning signaling session.
        session_id: String,
        /// Human-readable status without credentials.
        message: String,
    },
    /// The authenticated remote peer explicitly left the signaling session.
    PeerLeft {
        /// Owning signaling session.
        session_id: String,
    },
    /// Terminal session failure.
    Failed {
        /// Owning signaling session.
        session_id: String,
        /// Redacted terminal error description.
        error: String,
    },
}

impl std::fmt::Debug for CrossNetworkEvent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TransportReady { .. } => formatter
                .debug_struct("CrossNetworkEvent::TransportReady")
                .finish_non_exhaustive(),
            Self::PeerHintResolved { .. } => formatter
                .debug_struct("CrossNetworkEvent::PeerHintResolved")
                .finish_non_exhaustive(),
            Self::HandshakeEstablished { .. } => formatter
                .debug_struct("CrossNetworkEvent::HandshakeEstablished")
                .finish_non_exhaustive(),
            Self::RekeyCommitted { suite, .. } => formatter
                .debug_struct("CrossNetworkEvent::RekeyCommitted")
                .field("suite", suite)
                .finish_non_exhaustive(),
            Self::RekeyRejected { reason, .. } => formatter
                .debug_struct("CrossNetworkEvent::RekeyRejected")
                .field("reason", reason)
                .finish_non_exhaustive(),
            Self::AppPayload { data, .. } => formatter
                .debug_struct("CrossNetworkEvent::AppPayload")
                .field("payload_bytes", &data.len())
                .finish_non_exhaustive(),
            Self::Status { .. } => formatter
                .debug_struct("CrossNetworkEvent::Status")
                .finish_non_exhaustive(),
            Self::PeerLeft { .. } => formatter
                .debug_struct("CrossNetworkEvent::PeerLeft")
                .finish_non_exhaustive(),
            Self::Failed { .. } => formatter
                .debug_struct("CrossNetworkEvent::Failed")
                .finish_non_exhaustive(),
        }
    }
}

type CrossNetworkCallback = Arc<dyn Fn(CrossNetworkEvent) + Send + Sync>;
type ApplicationDelivery = Box<dyn FnOnce(AppSecurePacketType, Vec<u8>) + Send>;
type ReserveApplicationSlot = Arc<
    dyn Fn(
            String,
            usize,
        ) -> futures::future::BoxFuture<'static, Result<ApplicationDelivery, String>>
        + Send
        + Sync,
>;

// Only the paired application router owns an authenticated heartbeat deadline.
// Headless consumers, negotiation and pending comparison prompts require signaling.
#[derive(Default)]
enum SignalingContinuity {
    #[default]
    Required,
    Monitored {
        transcript: Vec<u8>,
        last_authenticated_rx: AuthenticatedActivity,
    },
    Detached,
}

type AuthenticatedActivity = tokio::sync::watch::Receiver<Option<tokio::time::Instant>>;

fn peer_deadline(
    last: Option<tokio::time::Instant>,
    now: tokio::time::Instant,
) -> Option<tokio::time::Instant> {
    let last = last?;
    if last > now {
        return None;
    }
    let deadline = last.checked_add(crate::p2p::AUTHENTICATED_LIVENESS_TIMEOUT)?;
    (now < deadline).then_some(deadline)
}

impl SignalingContinuity {
    fn detach(
        &mut self,
        current: &[u8],
        now: tokio::time::Instant,
    ) -> Option<AuthenticatedActivity> {
        let Self::Monitored {
            transcript,
            last_authenticated_rx,
        } = self
        else {
            return None;
        };
        if current.is_empty()
            || current != transcript
            || last_authenticated_rx.has_changed().is_err()
        {
            return None;
        }
        peer_deadline(*last_authenticated_rx.borrow(), now)?;
        let monitor = last_authenticated_rx.clone();
        *self = Self::Detached;
        Some(monitor)
    }
}

// After loss of the socket the existing driver also observes the router's
// deadline. Dropping a router or stalling its event loop cannot make an
// unsupervised channel immortal. No observation extends the original clock.
async fn wait_for_liveness_loss(mut monitor: AuthenticatedActivity) -> &'static str {
    loop {
        let last = *monitor.borrow_and_update();
        let Some(deadline) = peer_deadline(last, tokio::time::Instant::now()) else {
            return "authenticated peer heartbeat expired after signaling interruption";
        };
        match tokio::time::timeout_at(deadline, monitor.changed()).await {
            Ok(Ok(())) | Err(_) => continue,
            Ok(Err(_)) => return "paired liveness monitor ended after signaling interruption",
        }
    }
}

/// A running cross-network WebRTC session handle.
pub struct WebRtcCrossNetworkHandle {
    app_send: OutboundAppQueue,
    callback: Option<CrossNetworkCallback>,
    session_id: String,
    session: Arc<WebRtcSession>,
    local_device_id: String,
    local_protocol_fingerprint: String,
    local_join_keys: Vec<crate::p2p::KemPublicKeyInfo>,
    channel: Arc<Mutex<CrossNetworkChannel>>,
    channel_send_lock: Arc<Mutex<()>>,
    rekey_notify: Arc<Notify>,
    closed: Arc<AtomicBool>,
    tasks: SyncMutex<Vec<JoinHandle<()>>>,
    signaling_task: SyncMutex<Option<WebRtcSignalingTask>>,
    continuity: Arc<SyncMutex<SignalingContinuity>>,
    teardown: TeardownCoordinator,
    consumed_media_sessions: SyncMutex<std::collections::HashSet<String>>,
}

/// Cross-network WebRTC manager.
pub struct WebRtcCrossNetworkManager {
    callback: Option<CrossNetworkCallback>,
    reserve_application_slot: Option<ReserveApplicationSlot>,
}

#[derive(Clone)]
/// Complete immutable input used to start one WebRTC cross-network session.
pub struct WebRtcStartParams {
    /// Exact signaling session identifier.
    pub session_id: String,
    /// Canonical local device identifier used for envelope ownership.
    pub local_device_id: String,
    /// Validated WebSocket signaling configuration.
    pub signaling_cfg: WebRtcSignalingClientConfig,
    /// Optional expected control-plane origin for same-origin validation.
    pub signaling_server_origin: Option<String>,
    /// ICE servers and transport configuration.
    pub ice: IceConfig,
    /// Persistent local protocol identity.
    pub identity: LocalIdentity,
    /// Complete wire/local suite and trust policy frozen for this session.
    pub security_policy: ConnectionSecurityPolicy,
    /// Signature algorithm of the single authority bound to this signaling lease.
    ///
    /// The protocol channel is narrowed to suites using this algorithm, so an
    /// authority fingerprint can never be reused across signature families.
    pub control_path_signing_algorithm: SignatureAlgorithm,
    /// Optional exact suite allowlist for the initial initiator MessageA and all session rekeys.
    ///
    /// This constrains only the session and never mutates the persistent identity.
    pub exact_offered_suites: Option<Vec<CryptoSuiteId>>,
    /// Optional authoritative remote device hint.
    pub peer_device_id_hint: Option<String>,
    /// Optional exact remote protocol-key fingerprint.
    pub expected_peer_fingerprint: Option<String>,
    /// Remote authority authenticated by the current signaling lease.
    pub current_path_remote_authority: Option<CurrentPathRemoteAuthority>,
}

impl std::fmt::Debug for WebRtcStartParams {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WebRtcStartParams")
            .field("session_id", &"[REDACTED]")
            .field("local_device_id", &self.local_device_id)
            .field("signaling_cfg", &self.signaling_cfg)
            .field("signaling_server_origin", &self.signaling_server_origin)
            .field("ice", &self.ice)
            .field("identity", &self.identity)
            .field("security_policy", &self.security_policy)
            .field(
                "control_path_signing_algorithm",
                &self.control_path_signing_algorithm,
            )
            .field("exact_offered_suites", &self.exact_offered_suites)
            .field("peer_device_id_hint", &self.peer_device_id_hint)
            .field("expected_peer_fingerprint", &self.expected_peer_fingerprint)
            .field(
                "current_path_remote_authority",
                &self.current_path_remote_authority,
            )
            .finish()
    }
}

struct StartRequest {
    session_id: String,
    local_device_id: String,
    role: WebRtcRole,
    signaling_cfg: WebRtcSignalingClientConfig,
    signaling_server_origin: Option<String>,
    ice: IceConfig,
    identity: LocalIdentity,
    security_policy: ConnectionSecurityPolicy,
    control_path_signing_algorithm: SignatureAlgorithm,
    exact_offered_suites: Option<Vec<CryptoSuiteId>>,
    peer_device_id_hint: Option<String>,
    expected_peer_fingerprint: Option<String>,
    current_path_remote_authority: Option<CurrentPathRemoteAuthority>,
}

fn build_initial_channel(
    role: WebRtcRole,
    identity: LocalIdentity,
    security_policy: ConnectionSecurityPolicy,
    control_path_signing_algorithm: SignatureAlgorithm,
    exact_offered_suites: Option<Vec<CryptoSuiteId>>,
) -> Result<CrossNetworkChannel, anyhow::Error> {
    let (security_policy, control_path_suites) =
        security_policy.for_control_path_signing_algorithm(control_path_signing_algorithm)?;
    let mut channel = match role {
        WebRtcRole::Offerer => CrossNetworkChannel::new_initiator_with_crypto_policy(
            identity,
            security_policy.handshake,
            security_policy.local_crypto_suite_policy,
        ),
        WebRtcRole::Answerer => CrossNetworkChannel::new_responder_with_crypto_policy(
            identity,
            security_policy.handshake,
            security_policy.local_crypto_suite_policy,
        ),
    }?;
    let actual_control_path_suites = channel.locally_allowed_suites();
    if actual_control_path_suites.is_empty() {
        return Err(P2PError::NoCommonSuite.into());
    }
    if actual_control_path_suites
        .iter()
        .any(|suite| !control_path_suites.contains(suite))
    {
        return Err(anyhow::anyhow!(
            "runtime suite selection escaped the authority-bound control-path policy"
        ));
    }
    let suites = exact_offered_suites.unwrap_or_else(|| actual_control_path_suites.clone());
    if suites
        .iter()
        .any(|suite| !actual_control_path_suites.contains(suite))
    {
        return Err(anyhow::anyhow!(
            "exact session suites are outside the frozen control-path policy"
        ));
    }
    channel.set_exact_session_suites(suites)?;
    channel.use_persistent_rekey_authorities();
    Ok(channel)
}

async fn await_join_bootstrap(
    ready: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<(), &'static str> {
    if *ready.borrow() {
        return Ok(());
    }
    tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            ready
                .changed()
                .await
                .map_err(|_| "join bootstrap owner closed")?;
            if *ready.borrow_and_update() {
                return Ok(());
            }
        }
    })
    .await
    .map_err(|_| "remote handshake bootstrap did not arrive before its deadline")?
}

fn validate_current_path_authority_algorithm(
    security_policy: ConnectionSecurityPolicy,
    control_path_signing_algorithm: SignatureAlgorithm,
    authority: Option<&CurrentPathRemoteAuthority>,
) -> Result<SignatureAlgorithm, anyhow::Error> {
    security_policy
        .for_control_path_signing_algorithm(control_path_signing_algorithm)
        .map_err(anyhow::Error::new)?;
    if authority.is_some_and(|authority| {
        authority.protocol_signing_algorithm != control_path_signing_algorithm
    }) {
        return Err(anyhow::anyhow!(
            "remote current-path authority algorithm does not match the local signaling lease"
        ));
    }
    Ok(control_path_signing_algorithm)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedPeerHint {
    peer_device_id: String,
    expected_peer_signing_algorithm: SignatureAlgorithm,
    expected_peer_fingerprint: Option<String>,
}

fn summarize_sdp_candidates(sdp: &str) -> String {
    let mut total = 0usize;
    let mut host = 0usize;
    let mut srflx = 0usize;
    let mut relay = 0usize;
    let mut prflx = 0usize;

    for line in sdp.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("a=candidate:") {
            continue;
        }
        total += 1;
        if trimmed.contains(" typ host") {
            host += 1;
        } else if trimmed.contains(" typ srflx") {
            srflx += 1;
        } else if trimmed.contains(" typ relay") {
            relay += 1;
        } else if trimmed.contains(" typ prflx") {
            prflx += 1;
        }
    }

    format!(
        "candidates total={} host={} srflx={} relay={} prflx={}",
        total, host, srflx, relay, prflx
    )
}

fn validate_and_bind_inbound_signaling_owner(
    envelope: &WebRtcSignalingEnvelope,
    expected_session_id: &str,
    local_device_id: &str,
    remote_owner: &mut Option<String>,
) -> Result<InboundSignalingRoute, &'static str> {
    if envelope.session_id != expected_session_id {
        return Err("signaling envelope session does not match the active session");
    }
    if envelope
        .to
        .as_deref()
        .is_some_and(|recipient| recipient != local_device_id)
    {
        return Err("signaling envelope recipient does not match the local session owner");
    }
    if normalize_device_id(&envelope.from).as_deref() != Some(envelope.from.as_str()) {
        return Err("signaling envelope sender is invalid");
    }
    if envelope.from == local_device_id {
        return Ok(InboundSignalingRoute::IgnoreLocalEcho);
    }
    if let Some(owner) = remote_owner.as_deref() {
        if owner != envelope.from {
            return Err("signaling envelope sender does not match the bound remote owner");
        }
    } else {
        *remote_owner = Some(envelope.from.clone());
    }
    Ok(InboundSignalingRoute::Accept)
}

#[cfg(test)]
fn validate_remote_signaling_sdp(sdp: &str) -> Result<(), &'static str> {
    parse_remote_signaling_sdp(sdp.to_string()).map(|_| ())
}

fn parse_remote_signaling_sdp(sdp: String) -> Result<ValidatedRemoteSdp, &'static str> {
    if sdp.is_empty() {
        return Err("remote SDP is empty");
    }
    if sdp.len() > MAX_REMOTE_SIGNALING_SDP_BYTES {
        return Err("remote SDP exceeds the signaling byte budget");
    }
    if sdp.contains('\0') {
        return Err("remote SDP contains NUL");
    }

    let mut nonempty_lines = 0_usize;
    let mut first_line = None;
    let mut has_origin = false;
    let mut has_session_name = false;
    let mut has_timing = false;
    let mut has_fingerprint = false;
    let mut has_ice_ufrag = false;
    let mut has_ice_pwd = false;
    let mut media_section_count = 0_usize;
    let mut embedded_candidate_count = 0_usize;
    let mut current_mid: Option<String> = None;
    let mut media_sections = Vec::new();
    let mut seen_mids = HashSet::new();
    let mut negotiation_lines = Vec::new();
    let mut embedded_candidates = Vec::new();
    for raw_line in sdp.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.contains('\r') {
            return Err("remote SDP contains a malformed line ending");
        }
        if line.is_empty() {
            continue;
        }
        if line != line.trim_matches([' ', '\t']) {
            return Err("remote SDP line has surrounding whitespace");
        }
        nonempty_lines += 1;
        if nonempty_lines > MAX_REMOTE_SIGNALING_SDP_LINES {
            return Err("remote SDP exceeds the line-count budget");
        }
        if line.len() > MAX_REMOTE_SIGNALING_SDP_LINE_BYTES {
            return Err("remote SDP line exceeds the byte budget");
        }
        let bytes = line.as_bytes();
        if bytes.len() < 2
            || !bytes[0].is_ascii_alphabetic()
            || bytes[1] != b'='
            || line
                .chars()
                .any(|character| character.is_control() || character == '\u{7f}')
        {
            return Err("remote SDP contains a malformed line");
        }
        first_line.get_or_insert(line);
        has_origin |= line.starts_with("o=");
        has_session_name |= line.starts_with("s=");
        has_timing |= line.starts_with("t=");

        // JSEP's current local description can be re-emitted after gathering.
        // Only candidate information may differ without a new negotiation:
        // DTLS identity, ICE generation, media order and all other attributes
        // remain part of the exact comparison, including the origin version.
        if !line.starts_with("a=candidate:") && line != "a=end-of-candidates" {
            negotiation_lines.push(line.to_string());
        }
        if line == "a=end-of-candidates" && media_section_count == 0 {
            return Err("remote SDP has a session-level end-of-candidates");
        }

        if line.starts_with("m=") {
            if media_section_count > 0 {
                let mid = current_mid
                    .take()
                    .ok_or("remote SDP media section is missing a=mid")?;
                media_sections.push(ValidatedRemoteSdpMediaSection { mid });
            }
            media_section_count += 1;
            if media_section_count > MAX_REMOTE_SIGNALING_MEDIA_SECTIONS {
                return Err("remote SDP exceeds the media-section budget");
            }
            validate_remote_sdp_media_line(line)?;
            continue;
        }
        if let Some(value) = line.strip_prefix("a=fingerprint:") {
            validate_remote_sdp_fingerprint(value)?;
            has_fingerprint = true;
        } else if let Some(value) = line.strip_prefix("a=ice-ufrag:") {
            validate_remote_sdp_credential(value, "remote SDP has invalid ICE ufrag")?;
            has_ice_ufrag = true;
        } else if let Some(value) = line.strip_prefix("a=ice-pwd:") {
            validate_remote_sdp_credential(value, "remote SDP has invalid ICE password")?;
            has_ice_pwd = true;
        }
        if let Some(mid) = line.strip_prefix("a=mid:") {
            if media_section_count == 0 {
                return Err("remote SDP has a session-level a=mid");
            }
            validate_remote_ice_mid(mid)?;
            if current_mid.is_some() {
                return Err("remote SDP media section has multiple a=mid lines");
            }
            if !seen_mids.insert(mid.to_string()) {
                return Err("remote SDP has a duplicate a=mid");
            }
            current_mid = Some(mid.to_string());
        }
        if line.starts_with("a=candidate:") {
            if media_section_count == 0 {
                return Err("remote SDP has a session-level ICE candidate");
            }
            embedded_candidate_count += 1;
            if embedded_candidate_count > MAX_REMOTE_ICE_CANDIDATES {
                return Err("remote SDP exceeds the embedded ICE candidate budget");
            }
            let candidate = normalize_remote_ice_candidate(line)?;
            let index = u16::try_from(media_section_count - 1)
                .map_err(|_| "remote SDP media index exceeds the ICE index range")?;
            embedded_candidates.push(RemoteIceCandidateKey {
                candidate,
                sdp_mid: None,
                sdp_mline_index: index,
            });
        }
    }
    if first_line != Some("v=0") {
        return Err("remote SDP must start with v=0");
    }
    if !has_origin || !has_session_name || !has_timing {
        return Err("remote SDP is missing required session lines");
    }
    if media_section_count == 0 {
        return Err("remote SDP has no media sections");
    }
    if !has_fingerprint {
        return Err("remote SDP is missing a DTLS fingerprint");
    }
    if !has_ice_ufrag || !has_ice_pwd {
        return Err("remote SDP is missing ICE credentials");
    }
    let mid = current_mid.ok_or("remote SDP media section is missing a=mid")?;
    media_sections.push(ValidatedRemoteSdpMediaSection { mid });
    for candidate in &mut embedded_candidates {
        candidate.sdp_mid = Some(
            media_sections[usize::from(candidate.sdp_mline_index)]
                .mid
                .clone(),
        );
    }
    Ok(ValidatedRemoteSdp {
        sdp,
        media_sections,
        negotiation_lines,
        embedded_candidates,
    })
}

fn validate_remote_sdp_media_line(line: &str) -> Result<(), &'static str> {
    let fields = line[2..].split_ascii_whitespace().collect::<Vec<_>>();
    if fields.len() < 4 || fields[0].is_empty() || fields[2].is_empty() {
        return Err("remote SDP media line is incomplete");
    }
    let _port = fields[1]
        .parse::<u16>()
        .map_err(|_| "remote SDP media line has an invalid port")?;
    Ok(())
}

fn validate_remote_sdp_fingerprint(value: &str) -> Result<(), &'static str> {
    let mut fields = value.split_ascii_whitespace();
    let algorithm = fields
        .next()
        .ok_or("remote SDP has an invalid DTLS fingerprint")?;
    let fingerprint = fields
        .next()
        .ok_or("remote SDP has an invalid DTLS fingerprint")?;
    if fields.next().is_some()
        || !algorithm
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        || fingerprint.is_empty()
        || fingerprint
            .split(':')
            .any(|part| part.len() != 2 || !part.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return Err("remote SDP has an invalid DTLS fingerprint");
    }
    Ok(())
}

fn validate_remote_sdp_credential(value: &str, error: &'static str) -> Result<(), &'static str> {
    if value.is_empty()
        || value.len() > 256
        || !value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
    {
        return Err(error);
    }
    Ok(())
}

fn validate_remote_ice_mid(mid: &str) -> Result<(), &'static str> {
    if mid.is_empty()
        || mid != mid.trim()
        || mid.len() > MAX_REMOTE_ICE_MID_BYTES
        || !mid.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
    {
        return Err("remote ICE candidate has an invalid sdpMid");
    }
    Ok(())
}

fn normalize_remote_ice_candidate(candidate: &str) -> Result<String, &'static str> {
    if candidate.is_empty()
        || candidate != candidate.trim()
        || candidate.len() > MAX_REMOTE_ICE_CANDIDATE_BYTES
        || candidate.chars().any(char::is_control)
    {
        return Err("remote ICE candidate is malformed or exceeds its byte budget");
    }
    let normalized = candidate.strip_prefix("a=").unwrap_or(candidate);
    let fields = normalized.split_ascii_whitespace().collect::<Vec<_>>();
    let Some(foundation) = fields
        .first()
        .and_then(|field| field.strip_prefix("candidate:"))
    else {
        return Err("remote ICE candidate is malformed or exceeds its byte budget");
    };
    if fields.len() < 8
        || foundation.is_empty()
        || fields[1].parse::<u32>().ok().is_none_or(|value| value == 0)
        || !matches!(fields[2].to_ascii_lowercase().as_str(), "udp" | "tcp")
        || fields[3].parse::<u64>().is_err()
        || fields[4].is_empty()
        || fields[4].len() > 253
        || !fields[4].bytes().all(|byte| (0x21..=0x7e).contains(&byte))
        || fields[5].parse::<u16>().ok().is_none_or(|port| port == 0)
        || !fields[6].eq_ignore_ascii_case("typ")
        || !matches!(
            fields[7].to_ascii_lowercase().as_str(),
            "host" | "srflx" | "prflx" | "relay"
        )
    {
        return Err("remote ICE candidate is malformed or exceeds its byte budget");
    }
    Ok(normalized.to_string())
}

fn validated_remote_sdp_payload(
    payload: Option<WebRtcSignalingPayload>,
) -> Result<ValidatedRemoteSdp, &'static str> {
    let Some(payload) = payload else {
        return Err("remote SDP signaling message has no payload");
    };
    if payload.candidate.is_some()
        || payload.sdp_mid.is_some()
        || payload.sdp_m_line_index.is_some()
    {
        return Err("remote SDP signaling payload contains ICE fields");
    }
    let Some(sdp) = payload.sdp else {
        return Err("remote SDP signaling payload has no SDP");
    };
    parse_remote_signaling_sdp(sdp)
}

enum RemoteSdpTransition {
    Apply(ValidatedRemoteSdp),
    IgnoreExactDuplicate,
    Candidates(ValidatedRemoteSdp),
}

fn validated_remote_sdp_transition(
    role: WebRtcRole,
    message_type: WebRtcSignalingType,
    payload: Option<WebRtcSignalingPayload>,
    accepted: Option<&ValidatedRemoteSdp>,
) -> Result<RemoteSdpTransition, &'static str> {
    let expected_type = match role {
        WebRtcRole::Offerer => WebRtcSignalingType::Answer,
        WebRtcRole::Answerer => WebRtcSignalingType::Offer,
    };
    if message_type != expected_type {
        return Err("remote SDP type does not match the local WebRTC role");
    }
    let validated = validated_remote_sdp_payload(payload)?;
    match accepted {
        Some(existing) if existing == &validated => Ok(RemoteSdpTransition::IgnoreExactDuplicate),
        Some(existing) if existing.negotiation_lines == validated.negotiation_lines => {
            Ok(RemoteSdpTransition::Candidates(validated))
        }
        Some(_) => Err("conflicting remote SDP was received after synchronization"),
        None => Ok(RemoteSdpTransition::Apply(validated)),
    }
}

fn validated_remote_ice_candidate(
    payload: Option<WebRtcSignalingPayload>,
) -> Result<(IceCandidate, RemoteIceCandidateKey), &'static str> {
    let Some(payload) = payload else {
        return Err("remote ICE signaling message has no payload");
    };
    if payload.sdp.is_some() {
        return Err("remote ICE signaling payload contains an SDP description");
    }
    let Some(candidate) = payload.candidate else {
        return Err("remote ICE signaling payload has no candidate");
    };
    let candidate = normalize_remote_ice_candidate(&candidate)?;
    if let Some(mid) = payload.sdp_mid.as_deref()
        && validate_remote_ice_mid(mid).is_err()
    {
        return Err("remote ICE candidate has an invalid sdpMid");
    }
    let Some(mline_index) = payload.sdp_m_line_index else {
        return Err("remote ICE candidate has no sdpMLineIndex");
    };
    if !(0..=MAX_REMOTE_ICE_MLINE_INDEX).contains(&mline_index) {
        return Err("remote ICE candidate has an out-of-range sdpMLineIndex");
    }
    let mline_index = u16::try_from(mline_index)
        .map_err(|_| "remote ICE candidate has an out-of-range sdpMLineIndex")?;
    let key = RemoteIceCandidateKey {
        candidate: candidate.clone(),
        sdp_mid: payload.sdp_mid.clone(),
        sdp_mline_index: mline_index,
    };
    Ok((
        IceCandidate {
            candidate,
            sdp_mid: payload.sdp_mid,
            sdp_mline_index: Some(mline_index),
        },
        key,
    ))
}

fn should_apply_remote_ice_candidate(
    seen: &HashSet<RemoteIceCandidateKey>,
    candidate: &RemoteIceCandidateKey,
) -> Result<bool, &'static str> {
    if seen.contains(candidate) {
        return Ok(false);
    }
    if seen.len() >= MAX_REMOTE_ICE_CANDIDATES {
        return Err("remote ICE candidate count exceeds the session budget");
    }
    Ok(true)
}

fn additional_sdp_candidates(
    description: &ValidatedRemoteSdp,
    seen: &HashSet<RemoteIceCandidateKey>,
) -> Result<Vec<RemoteIceCandidateKey>, &'static str> {
    let mut admitted = seen.clone();
    let mut additions = Vec::new();
    for candidate in &description.embedded_candidates {
        description.validate_candidate(candidate)?;
        if should_apply_remote_ice_candidate(&admitted, candidate)? {
            admitted.insert(candidate.clone());
            additions.push(candidate.clone());
        }
    }
    Ok(additions)
}

async fn apply_gathered_sdp_candidates(
    session: &WebRtcSession,
    description: &ValidatedRemoteSdp,
    seen: &mut HashSet<RemoteIceCandidateKey>,
) -> Result<(), String> {
    // Validate the combined session budget before applying any part of a batch.
    let additions = additional_sdp_candidates(description, seen).map_err(str::to_string)?;
    for key in additions {
        session
            .add_remote_ice_candidate(IceCandidate {
                candidate: key.candidate.clone(),
                sdp_mid: key.sdp_mid.clone(),
                sdp_mline_index: Some(key.sdp_mline_index),
            })
            .await
            .map_err(|error| format!("gathered SDP candidate application failed: {error}"))?;
        seen.insert(key);
    }
    Ok(())
}

async fn apply_pending_remote_ice_candidates(
    session: &WebRtcSession,
    description: &ValidatedRemoteSdp,
    pending: &mut Vec<(IceCandidate, RemoteIceCandidateKey)>,
) -> Result<(), String> {
    for (_, key) in pending.iter() {
        description
            .validate_candidate(key)
            .map_err(str::to_string)?;
    }
    for (candidate, _) in pending.drain(..) {
        session
            .add_remote_ice_candidate(candidate)
            .await
            .map_err(|error| format!("add_remote_ice_candidate failed: {error}"))?;
    }
    Ok(())
}

fn peer_fingerprint_hint(
    device_id: &str,
    signing_algorithm: SignatureAlgorithm,
) -> Result<Option<String>, P2PError> {
    peer_fingerprint_hint_with_loader(device_id, signing_algorithm, TrustStore::load)
}

fn peer_fingerprint_hint_with_loader<F>(
    device_id: &str,
    signing_algorithm: SignatureAlgorithm,
    load_store: F,
) -> Result<Option<String>, P2PError>
where
    F: FnOnce() -> Result<TrustStore, TrustError>,
{
    Ok(load_store()?.peer_pinned_fingerprint_for_algorithm(device_id, signing_algorithm))
}

async fn apply_peer_hint_to_channel(
    channel: &Arc<Mutex<CrossNetworkChannel>>,
    peer_device_id: &str,
    expected_peer_signing_algorithm: SignatureAlgorithm,
    expected_peer_fingerprint: Option<String>,
) -> Result<(), P2PError> {
    let peer_kem_keys = TrustStore::load()?.peer_kem_keys(peer_device_id);
    let mut channel = channel.lock().await;
    channel.set_peer_device_id(Some(peer_device_id.to_string()));
    channel.set_expected_peer_signing_algorithm(expected_peer_signing_algorithm);
    if let Some(fingerprint) = expected_peer_fingerprint {
        channel.set_expected_peer_authority(expected_peer_signing_algorithm, fingerprint);
    }
    if !peer_kem_keys.is_empty() {
        channel.set_peer_kem_public_keys(peer_kem_keys);
    }
    Ok(())
}

async fn maybe_resolve_peer_hint(
    sid: &str,
    local_device_id: &str,
    remote_device_id: &str,
    channel: &Arc<Mutex<CrossNetworkChannel>>,
    resolved_hint: &Arc<Mutex<Option<ResolvedPeerHint>>>,
    callback: &Option<CrossNetworkCallback>,
    expected_peer_signing_algorithm: SignatureAlgorithm,
) -> Result<(), P2PError> {
    let remote_device_id = remote_device_id.trim();
    if remote_device_id.is_empty() || remote_device_id == local_device_id {
        return Ok(());
    }

    {
        let state = resolved_hint.lock().await;
        if let Some(existing) = state.as_ref() {
            return if existing.peer_device_id == remote_device_id {
                // An authority-bound or first-sender binding is immutable for
                // the lifetime of this session, including its fingerprint.
                Ok(())
            } else {
                Err(P2PError::TrustPolicyViolation(
                    "signaling sender changed after remote-owner binding".to_string(),
                ))
            };
        }
    }

    let updated_hint = ResolvedPeerHint {
        peer_device_id: remote_device_id.to_string(),
        expected_peer_signing_algorithm,
        expected_peer_fingerprint: peer_fingerprint_hint(
            remote_device_id,
            expected_peer_signing_algorithm,
        )?,
    };

    {
        let mut state = resolved_hint.lock().await;
        *state = Some(updated_hint.clone());
    }

    apply_peer_hint_to_channel(
        channel,
        remote_device_id,
        updated_hint.expected_peer_signing_algorithm,
        updated_hint.expected_peer_fingerprint.clone(),
    )
    .await?;

    if let Some(cb) = callback {
        cb(CrossNetworkEvent::PeerHintResolved {
            session_id: sid.to_string(),
            peer_device_id: updated_hint.peer_device_id,
            expected_peer_fingerprint: updated_hint.expected_peer_fingerprint,
        });
    }
    Ok(())
}

fn emit_status(
    callback: &Option<CrossNetworkCallback>,
    session_id: &str,
    message: impl Into<String>,
) {
    if let Some(cb) = callback {
        cb(CrossNetworkEvent::Status {
            session_id: session_id.to_string(),
            message: message.into(),
        });
    }
}

fn validated_committed_peer_device_id(
    channel: &CrossNetworkChannel,
    trust_policy: ConnectionTrustPolicy,
) -> Result<Option<String>, P2PError> {
    let peer_identity = channel
        .peer_identity()
        .ok_or_else(|| P2PError::HandshakeFailed {
            reason: "committed handshake keys have no authenticated peer identity".to_string(),
        })?;
    enforce_inbound_trust_policy(trust_policy, peer_identity)?;
    Ok(Some(peer_identity.device_id.trim().to_string()).filter(|device_id| !device_id.is_empty()))
}

#[derive(Clone, Copy)]
enum CommittedKeyKind {
    Bootstrap,
    Rekey(CryptoSuiteId),
}

fn committed_key_event(
    session_id: &str,
    peer_device_id: Option<String>,
    kind: CommittedKeyKind,
) -> CrossNetworkEvent {
    match kind {
        CommittedKeyKind::Bootstrap => CrossNetworkEvent::HandshakeEstablished {
            session_id: session_id.to_string(),
            peer_device_id,
        },
        CommittedKeyKind::Rekey(suite) => CrossNetworkEvent::RekeyCommitted {
            session_id: session_id.to_string(),
            peer_device_id,
            suite,
        },
    }
}

fn emit_session_failure(
    callback: &Option<CrossNetworkCallback>,
    session_id: &str,
    closed: &AtomicBool,
    error: &str,
) -> bool {
    emit_terminal_event(
        callback,
        closed,
        CrossNetworkEvent::Failed {
            session_id: session_id.to_string(),
            error: error.to_string(),
        },
    )
}

fn emit_terminal_event(
    callback: &Option<CrossNetworkCallback>,
    closed: &AtomicBool,
    event: CrossNetworkEvent,
) -> bool {
    if closed.swap(true, Ordering::SeqCst) {
        return false;
    }
    if let Some(cb) = callback {
        cb(event);
    }
    true
}

async fn fail_session_task(
    callback: &Option<CrossNetworkCallback>,
    session_id: &str,
    closed: &AtomicBool,
    session: &Arc<WebRtcSession>,
    failure: &str,
) {
    emit_session_failure(callback, session_id, closed, failure);
    if let Err(close_error) = session.close().await {
        error!(%close_error, failure, "failed to close WebRTC session after fatal error");
    }
}

async fn wait_for_rekey_terminal_error(
    channel: &Arc<Mutex<CrossNetworkChannel>>,
    rekey_notify: &Arc<Notify>,
    closed: &Arc<AtomicBool>,
) -> Option<P2PError> {
    loop {
        if closed.load(Ordering::SeqCst) {
            return None;
        }

        let state_changed = rekey_notify.notified();
        tokio::pin!(state_changed);
        state_changed.as_mut().enable();
        let deadline = channel.lock().await.active_rekey_deadline();

        match deadline {
            Some(deadline) => {
                tokio::select! {
                    _ = &mut state_changed => continue,
                    _ = tokio::time::sleep_until(deadline) => {}
                }
                let mut channel = channel.lock().await;
                if let Err(error) = channel.expire_rekey_if_due() {
                    return Some(error);
                }
            }
            None => {
                tokio::select! {
                    _ = &mut state_changed => continue,
                    _ = tokio::time::sleep(WEBRTC_REKEY_WATCHDOG_IDLE_POLL) => {}
                }
            }
        }
    }
}

async fn cleanup_failed_startup(
    signaling_task: WebRtcSignalingTask,
    tasks: Vec<JoinHandle<()>>,
    session: Option<&Arc<WebRtcSession>>,
) -> Vec<String> {
    for task in &tasks {
        task.abort();
    }

    let deadline = tokio::time::Instant::now() + WEBRTC_MANAGER_TEARDOWN_TIMEOUT;
    let cleanup = async {
        let signaling_cleanup = async move { signaling_task.abort_and_wait().await };
        let manager_cleanup = join_manager_tasks(tasks);
        let session_cleanup = async {
            if let Some(session) = session {
                session.close().await.map_err(|error| error.to_string())
            } else {
                Ok(())
            }
        };
        tokio::join!(signaling_cleanup, manager_cleanup, session_cleanup)
    };

    let Ok((signaling_result, task_errors, session_result)) =
        tokio::time::timeout_at(deadline, cleanup).await
    else {
        return vec![format!(
            "startup cleanup exceeded its shared {}ms deadline",
            WEBRTC_MANAGER_TEARDOWN_TIMEOUT.as_millis()
        )];
    };

    let mut cleanup_errors = Vec::new();
    let mut omitted = 0usize;
    if let Err(error) = signaling_result {
        push_bounded_cleanup_error(
            &mut cleanup_errors,
            &mut omitted,
            format!("signaling cleanup failed: {error}"),
        );
    }
    for error in task_errors {
        push_bounded_cleanup_error(&mut cleanup_errors, &mut omitted, error);
    }
    if let Err(error) = session_result {
        push_bounded_cleanup_error(
            &mut cleanup_errors,
            &mut omitted,
            format!("WebRTC session cleanup failed: {error}"),
        );
    }
    finish_bounded_cleanup_errors(cleanup_errors, omitted)
}

async fn join_manager_tasks(tasks: Vec<JoinHandle<()>>) -> Vec<String> {
    let mut errors = Vec::new();
    let mut omitted = 0usize;
    for task in tasks {
        if let Err(error) = task.await
            && !error.is_cancelled()
        {
            push_bounded_cleanup_error(
                &mut errors,
                &mut omitted,
                format!("WebRTC manager task failed: {error}"),
            );
        }
    }
    finish_bounded_cleanup_errors(errors, omitted)
}

fn push_bounded_cleanup_error(errors: &mut Vec<String>, omitted: &mut usize, mut error: String) {
    if error.len() > MAX_CLEANUP_ERROR_DETAIL_BYTES {
        let mut boundary = MAX_CLEANUP_ERROR_DETAIL_BYTES;
        while !error.is_char_boundary(boundary) {
            boundary -= 1;
        }
        error.truncate(boundary);
        error.push_str("...");
    }
    if errors.len() < MAX_CLEANUP_ERROR_DETAILS {
        errors.push(error);
    } else {
        *omitted = omitted.saturating_add(1);
    }
}

fn finish_bounded_cleanup_errors(mut errors: Vec<String>, mut omitted: usize) -> Vec<String> {
    if omitted == 0 {
        return errors;
    }
    if errors.len() == MAX_CLEANUP_ERROR_DETAILS {
        errors.pop();
        omitted = omitted.saturating_add(1);
    }
    errors.push(format!("{omitted} additional cleanup error(s) omitted"));
    errors
}

fn startup_error(primary: String, cleanup_errors: Vec<String>) -> anyhow::Error {
    if cleanup_errors.is_empty() {
        anyhow::anyhow!(primary)
    } else {
        anyhow::anyhow!("{primary}; {}", cleanup_errors.join("; "))
    }
}

fn fail_session_callback(
    callback: &Option<CrossNetworkCallback>,
    session_id: &str,
    closed: &Arc<AtomicBool>,
    session: &Weak<WebRtcSession>,
    failure: &str,
) {
    if !emit_session_failure(callback, session_id, closed, failure) {
        return;
    }
    let Some(session) = session.upgrade() else {
        return;
    };
    let failure = failure.to_string();
    tokio::spawn(async move {
        if let Err(close_error) = session.close().await {
            error!(%close_error, %failure, "failed to close WebRTC session after callback failure");
        }
    });
}

fn fail_inbound_callback(
    callback: &Option<CrossNetworkCallback>,
    session_id: &str,
    closed: &Arc<AtomicBool>,
    session: &Arc<WebRtcSession>,
    error: &str,
) {
    fail_session_callback(
        callback,
        session_id,
        closed,
        &Arc::downgrade(session),
        error,
    );
}

fn canonical_pqc_rekey_election_device_id(raw: Option<&str>) -> Option<String> {
    let raw = raw?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.to_ascii_lowercase().starts_with("webrtc-") {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Elect exactly one stable device identifier to initiate a post-bootstrap PQC rekey.
pub fn should_initiate_pqc_rekey(
    local_device_id: Option<&str>,
    remote_device_id: Option<&str>,
) -> Option<bool> {
    let local = canonical_pqc_rekey_election_device_id(local_device_id)?;
    let remote = canonical_pqc_rekey_election_device_id(remote_device_id)?;
    if local == remote {
        return None;
    }
    Some(local < remote)
}

impl Default for WebRtcCrossNetworkManager {
    fn default() -> Self {
        Self::new()
    }
}

impl WebRtcCrossNetworkManager {
    /// Create a manager without an event callback.
    pub fn new() -> Self {
        Self {
            callback: None,
            reserve_application_slot: None,
        }
    }

    /// Install the single callback that owns emitted session events.
    pub fn on_event<F>(&mut self, cb: F)
    where
        F: Fn(CrossNetworkEvent) + Send + Sync + 'static,
    {
        self.callback = Some(Arc::new(cb));
    }

    /// Deliver opened application records into a bounded consumer without holding the
    /// channel lock while waiting for space. The reservation belongs to this session
    /// and receives exactly one record after its key epoch has been checked again.
    pub fn on_ordered_application_payload<F, Wait, Deliver>(&mut self, reserve: F)
    where
        F: Fn(String, usize) -> Wait + Send + Sync + 'static,
        Wait: std::future::Future<Output = Result<Deliver, String>> + Send + 'static,
        Deliver: FnOnce(AppSecurePacketType, Vec<u8>) + Send + 'static,
    {
        self.reserve_application_slot = Some(Arc::new(move |room, size| {
            let slot = reserve(room, size);
            Box::pin(async move { Ok(Box::new(slot.await?) as ApplicationDelivery) })
        }));
    }

    /// Start a session in WebRTC offerer role.
    pub async fn start_offerer(
        &self,
        params: WebRtcStartParams,
    ) -> Result<WebRtcCrossNetworkHandle, anyhow::Error> {
        let WebRtcStartParams {
            session_id,
            local_device_id,
            signaling_cfg,
            signaling_server_origin,
            ice,
            identity,
            security_policy,
            control_path_signing_algorithm,
            exact_offered_suites,
            peer_device_id_hint,
            expected_peer_fingerprint,
            current_path_remote_authority,
        } = params;
        self.start(StartRequest {
            session_id,
            local_device_id,
            role: WebRtcRole::Offerer,
            signaling_cfg,
            signaling_server_origin,
            ice,
            identity,
            security_policy,
            control_path_signing_algorithm,
            exact_offered_suites,
            peer_device_id_hint,
            expected_peer_fingerprint,
            current_path_remote_authority,
        })
        .await
    }

    /// Start a session in WebRTC answerer role.
    pub async fn start_answerer(
        &self,
        params: WebRtcStartParams,
    ) -> Result<WebRtcCrossNetworkHandle, anyhow::Error> {
        let WebRtcStartParams {
            session_id,
            local_device_id,
            signaling_cfg,
            signaling_server_origin,
            ice,
            identity,
            security_policy,
            control_path_signing_algorithm,
            exact_offered_suites,
            peer_device_id_hint,
            expected_peer_fingerprint,
            current_path_remote_authority,
        } = params;
        self.start(StartRequest {
            session_id,
            local_device_id,
            role: WebRtcRole::Answerer,
            signaling_cfg,
            signaling_server_origin,
            ice,
            identity,
            security_policy,
            control_path_signing_algorithm,
            exact_offered_suites,
            peer_device_id_hint,
            expected_peer_fingerprint,
            current_path_remote_authority,
        })
        .await
    }

    async fn start(&self, req: StartRequest) -> Result<WebRtcCrossNetworkHandle, anyhow::Error> {
        let StartRequest {
            session_id,
            local_device_id,
            role,
            signaling_cfg,
            signaling_server_origin,
            ice,
            identity,
            security_policy,
            control_path_signing_algorithm,
            exact_offered_suites,
            peer_device_id_hint,
            expected_peer_fingerprint,
            current_path_remote_authority,
        } = req;
        let trust_policy = security_policy.trust;
        let expected_peer_signing_algorithm = validate_current_path_authority_algorithm(
            security_policy,
            control_path_signing_algorithm,
            current_path_remote_authority.as_ref(),
        )?;
        if normalize_device_id(&local_device_id).as_deref() != Some(local_device_id.as_str()) {
            return Err(anyhow::anyhow!("invalid local WebRTC signaling device ID"));
        }
        if let Some(expected_origin) = signaling_server_origin.as_deref() {
            let _ = validate_current_path_origin(expected_origin)
                .map_err(|err| anyhow::anyhow!("{}", err))?;
            if !websocket_url_matches_origin(&signaling_cfg.url, expected_origin)
                .map_err(|err| anyhow::anyhow!("{}", err))?
            {
                return Err(anyhow::anyhow!(
                    "signaling websocket origin does not match validated control-plane origin"
                ));
            }
        }
        let authority_peer_device_id = current_path_remote_authority
            .as_ref()
            .map(|authority| authority.device_id.clone());
        let authority_peer_fingerprint = current_path_remote_authority
            .as_ref()
            .map(|authority| authority.protocol_public_key_fingerprint.clone());
        if let (Some(hint), Some(authority)) = (
            peer_device_id_hint.as_deref(),
            authority_peer_device_id.as_deref(),
        ) && hint != authority
        {
            return Err(anyhow::anyhow!(
                "configured signaling peer does not match current-path authority"
            ));
        }
        if let (Some(hint), Some(authority)) = (
            expected_peer_fingerprint.as_deref(),
            authority_peer_fingerprint.as_deref(),
        ) && hint != authority
        {
            return Err(anyhow::anyhow!(
                "configured signaling fingerprint does not match current-path authority"
            ));
        }
        let peer_device_id_hint = authority_peer_device_id.or(peer_device_id_hint);
        if peer_device_id_hint
            .as_deref()
            .is_some_and(|peer_device_id| {
                normalize_device_id(peer_device_id).as_deref() != Some(peer_device_id)
            })
        {
            return Err(anyhow::anyhow!("invalid remote WebRTC signaling device ID"));
        }
        let expected_peer_fingerprint =
            if let Some(fingerprint) = authority_peer_fingerprint.or(expected_peer_fingerprint) {
                Some(fingerprint)
            } else if let Some(peer_device_id) = peer_device_id_hint.as_deref() {
                peer_fingerprint_hint(peer_device_id, expected_peer_signing_algorithm)?
            } else {
                None
            };
        emit_status(
            &self.callback,
            &session_id,
            format!("WebRTC starting ({:?})", role),
        );

        if role == WebRtcRole::Offerer
            && (peer_device_id_hint.is_some() || expected_peer_fingerprint.is_some())
        {
            enforce_outbound_trust_policy(
                trust_policy,
                peer_device_id_hint.as_deref(),
                expected_peer_fingerprint.as_deref(),
            )?;
        }

        let local_signing_key = identity
            .signing_public_key(control_path_signing_algorithm)
            .ok_or_else(|| anyhow::anyhow!("local signaling authority key is unavailable"))?
            .to_vec();
        let local_protocol_fingerprint =
            crate::crypto::signature::compute_authoritative_public_key_fingerprint(
                control_path_signing_algorithm,
                &local_signing_key,
            );
        // Build and validate the protocol channel before acquiring signaling or WebRTC resources.
        // The exact allowlist is applied once, while the initiator driver is still idle.
        let channel = build_initial_channel(
            role,
            identity,
            security_policy,
            control_path_signing_algorithm,
            exact_offered_suites,
        )?;
        let local_join_keys = local_join_inventory(
            control_path_signing_algorithm,
            channel.advertised_pqc_kem_public_keys(),
        )
        .map_err(anyhow::Error::msg)?;
        let channel = Arc::new(Mutex::new(channel));

        let local_join_payload = WebRtcSignalingPayload {
            protocol_signing_algorithm: Some(control_path_signing_algorithm.protocol_name().into()),
            protocol_public_key_fingerprint: Some(local_protocol_fingerprint.clone()),
            protocol_public_key_bytes: Some(local_signing_key),
            kem_public_keys: Some(local_join_keys.clone()),
            join_receipt_version: (control_path_signing_algorithm == SignatureAlgorithm::MlDsa65)
                .then_some(1),
            platform: Some("Ubuntu".into()),
            os_version: crate::p2p::local_ubuntu_version_id(),
            ..Default::default()
        };
        // Signaling
        let signaling = WebRtcSignalingClient::connect(signaling_cfg, &session_id).await?;
        let (sig_tx, mut sig_rx, sig_task) = signaling.split();

        // WebRTC session
        let session = match WebRtcSession::new(role, ice).await {
            Ok(session) => Arc::new(session),
            Err(error) => {
                let failure = format!("create WebRTC session: {error}");
                let cleanup_errors = cleanup_failed_startup(sig_task, Vec::new(), None).await;
                return Err(startup_error(failure, cleanup_errors));
            }
        };

        if let Some(peer_device_id) = peer_device_id_hint.as_deref() {
            if let Err(error) = apply_peer_hint_to_channel(
                &channel,
                peer_device_id,
                expected_peer_signing_algorithm,
                expected_peer_fingerprint.clone(),
            )
            .await
            {
                let failure = format!("apply WebRTC peer hint: {error}");
                let cleanup_errors =
                    cleanup_failed_startup(sig_task, Vec::new(), Some(&session)).await;
                return Err(startup_error(failure, cleanup_errors));
            }
        } else {
            let mut channel = channel.lock().await;
            channel.set_expected_peer_signing_algorithm(expected_peer_signing_algorithm);
            if let Some(expected_peer_fingerprint) = expected_peer_fingerprint.clone() {
                channel.set_expected_peer_authority(
                    expected_peer_signing_algorithm,
                    expected_peer_fingerprint,
                );
            }
        }

        let resolved_hint = Arc::new(Mutex::new(peer_device_id_hint.as_ref().map(
            |peer_device_id| ResolvedPeerHint {
                peer_device_id: peer_device_id.clone(),
                expected_peer_signing_algorithm,
                expected_peer_fingerprint: expected_peer_fingerprint.clone(),
            },
        )));
        let initial_remote_signaling_owner = peer_device_id_hint.clone();
        let handshake_notify = Arc::new(Notify::new());
        let rekey_notify = Arc::new(Notify::new());
        let channel_send_lock = Arc::new(Mutex::new(()));
        let closed = Arc::new(AtomicBool::new(false));
        let transport_ready = Arc::new(AtomicBool::new(false));
        let continuity = Arc::new(SyncMutex::new(SignalingContinuity::Required));
        let joined_ice_recipient = Arc::new(SyncMutex::new(None::<String>));
        let (join_ready_tx, join_ready_rx) = tokio::sync::watch::channel(false);

        let (initiator_ready_tx, initiator_handshake_task) = if role == WebRtcRole::Offerer {
            let (ready_tx, mut ready_rx) = mpsc::channel::<()>(1);
            let sid = session_id.clone();
            let mgr = self.callback.clone();
            let chan = Arc::clone(&channel);
            let session_sender = Arc::clone(&session);
            let resolved_hint = Arc::clone(&resolved_hint);
            let closed = Arc::clone(&closed);
            let mut join_ready = join_ready_rx.clone();
            let task = tokio::spawn(async move {
                let Some(()) = ready_rx.recv().await else {
                    if !closed.load(Ordering::SeqCst) {
                        fail_session_task(
                            &mgr,
                            &sid,
                            &closed,
                            &session_sender,
                            "WebRTC readiness queue closed before transport readiness",
                        )
                        .await;
                    }
                    return;
                };
                if closed.load(Ordering::SeqCst) {
                    return;
                }

                if let Err(error) = await_join_bootstrap(&mut join_ready).await {
                    fail_session_task(&mgr, &sid, &closed, &session_sender, error).await;
                    return;
                }
                let (peer_device_id, expected_peer_fingerprint) = {
                    let state = resolved_hint.lock().await;
                    (
                        state.as_ref().map(|hint| hint.peer_device_id.clone()),
                        state
                            .as_ref()
                            .and_then(|hint| hint.expected_peer_fingerprint.clone()),
                    )
                };

                if let Err(err) = enforce_outbound_trust_policy(
                    trust_policy,
                    peer_device_id.as_deref(),
                    expected_peer_fingerprint.as_deref(),
                ) {
                    let failure = format!("trust policy: {err}");
                    fail_session_task(&mgr, &sid, &closed, &session_sender, &failure).await;
                    return;
                }

                let msg_a = {
                    let mut ch = chan.lock().await;
                    match ch.start_handshake().await {
                        Ok(message) => message,
                        Err(err) => {
                            let failure = format!("handshake start: {err}");
                            drop(ch);
                            fail_session_task(&mgr, &sid, &closed, &session_sender, &failure).await;
                            return;
                        }
                    }
                };
                let framed = match encode_frame(&msg_a) {
                    Ok(framed) => framed,
                    Err(err) => {
                        let failure = format!("frame messageA: {err}");
                        fail_session_task(&mgr, &sid, &closed, &session_sender, &failure).await;
                        return;
                    }
                };
                if let Err(err) = session_sender.send(framed).await {
                    let failure = format!("send messageA: {err}");
                    fail_session_task(&mgr, &sid, &closed, &session_sender, &failure).await;
                    return;
                }
                emit_status(&mgr, &sid, "Handshake sent: messageA");
            });
            (Some(ready_tx), Some(task))
        } else {
            (None, None)
        };

        {
            let sid = session_id.clone();
            let mgr = self.callback.clone();
            let closed = Arc::clone(&closed);
            let transport_ready_for_callback = Arc::clone(&transport_ready);
            let session_for_failure = Arc::downgrade(&session);
            *session.on_ready.lock().await = Some(Box::new(move || {
                if closed.load(Ordering::SeqCst)
                    || transport_ready_for_callback.swap(true, Ordering::SeqCst)
                {
                    return;
                }
                if let Some(cb) = &mgr {
                    cb(CrossNetworkEvent::TransportReady {
                        session_id: sid.clone(),
                    });
                }
                if let Some(ready_tx) = &initiator_ready_tx
                    && let Err(error) = ready_tx.try_send(())
                {
                    fail_session_callback(
                        &mgr,
                        &sid,
                        &closed,
                        &session_for_failure,
                        &format!("WebRTC readiness queue rejected transport event: {error}"),
                    );
                }
            }));
        }

        let (inbound_tx, mut inbound_rx) =
            mpsc::channel::<BufferedInboundChunk>(MAX_INBOUND_QUEUED_CHUNKS);
        let inbound_byte_budget = Arc::new(Semaphore::new(MAX_INBOUND_RETAINED_BYTES));

        // DataChannel inbound bytes → CrossNetworkChannel.
        //
        // Apple chunks large rekey frames (notably PQC MessageB) into many
        // small DataChannel messages. We must preserve chunk order when feeding
        // the shared length-frame decoder, so callbacks enqueue work onto a
        // single ordered task rather than spawning per chunk.
        {
            let sid = session_id.clone();
            let inbound_tx = inbound_tx.clone();
            let inbound_byte_budget = Arc::clone(&inbound_byte_budget);
            let mgr = self.callback.clone();
            let closed = Arc::clone(&closed);
            let session_for_overflow = Arc::downgrade(&session);
            *session.on_data.lock().await =
                Some(Box::new(move |bytes: Vec<u8>, lane: DataChannelLane| {
                    let Some(session_for_overflow) = session_for_overflow.upgrade() else {
                        emit_session_failure(
                            &mgr,
                            &sid,
                            &closed,
                            "WebRTC session owner was released before inbound data delivery",
                        );
                        return;
                    };
                    let byte_count = match u32::try_from(bytes.len()) {
                        Ok(byte_count) if byte_count > 0 => byte_count,
                        _ => {
                            fail_inbound_callback(
                                &mgr,
                                &sid,
                                &closed,
                                &session_for_overflow,
                                "empty or unrepresentable inbound DataChannel chunk",
                            );
                            return;
                        }
                    };
                    let retained_byte_permit =
                        match Arc::clone(&inbound_byte_budget).try_acquire_many_owned(byte_count) {
                            Ok(permit) => permit,
                            Err(_) => {
                                fail_inbound_callback(
                                    &mgr,
                                    &sid,
                                    &closed,
                                    &session_for_overflow,
                                    "inbound DataChannel byte budget exceeded",
                                );
                                return;
                            }
                        };
                    let buffered = BufferedInboundChunk {
                        bytes,
                        lane,
                        _retained_byte_permit: retained_byte_permit,
                    };
                    if inbound_tx.try_send(buffered).is_err() {
                        fail_inbound_callback(
                            &mgr,
                            &sid,
                            &closed,
                            &session_for_overflow,
                            "inbound DataChannel queue limit exceeded",
                        );
                    }
                }));
        }

        let inbound_task: JoinHandle<()> = {
            let reserve_application_slot = self.reserve_application_slot.clone();
            let chan = Arc::clone(&channel);
            let session_sender = Arc::clone(&session);
            let mgr = self.callback.clone();
            let sid = session_id.clone();
            let handshake_notify = Arc::clone(&handshake_notify);
            let rekey_notify = Arc::clone(&rekey_notify);
            let channel_send_lock = Arc::clone(&channel_send_lock);
            let closed = Arc::clone(&closed);
            let mut join_ready = join_ready_rx;
            tokio::spawn(async move {
                let mut screen_decoder = ScreenChannelDecoder::new();
                let mut expiry = tokio::time::interval(Duration::from_secs(1));
                expiry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    if closed.load(Ordering::SeqCst) {
                        break;
                    }
                    let buffered = tokio::select! {
                        message = inbound_rx.recv() => match message { Some(message) => message, None => break },
                        _ = expiry.tick() => {
                            if let Err(error) = screen_decoder.expire(std::time::Instant::now()) {
                                fail_session_task(&mgr, &sid, &closed, &session_sender, &error.to_string()).await;
                                break;
                            }
                            continue;
                        }
                    };
                    if closed.load(Ordering::SeqCst) {
                        break;
                    }
                    if let Err(error) = await_join_bootstrap(&mut join_ready).await {
                        fail_session_task(&mgr, &sid, &closed, &session_sender, error).await;
                        break;
                    }
                    let mut ch = chan.lock().await;
                    let result = match buffered.lane {
                        DataChannelLane::Control => ch.push_inbound_chunk(&buffered.bytes).await,
                        DataChannelLane::Screen => {
                            if !ch.is_established() {
                                Err(P2PError::SessionNotEstablished)
                            } else {
                                screen_decoder
                                    .push(&buffered.bytes, std::time::Instant::now())
                                    .and_then(|frames| {
                                        let mut events = Vec::new();
                                        for frame in frames {
                                            events.extend(ch.push_inbound_screen_payload(&frame)?);
                                        }
                                        Ok(events)
                                    })
                            }
                        }
                    };
                    match result {
                        Ok(events) => {
                            if ch.rekey_in_progress() {
                                rekey_notify.notify_waiters();
                            }
                            let mut fatal_error = None;
                            for e in events {
                                match e {
                                    CrossNetworkInbound::OutboundFrame(raw) => {
                                        let framed = match encode_frame(&raw) {
                                            Ok(framed) => framed,
                                            Err(err) => {
                                                fatal_error = Some(format!(
                                                    "outbound frame encode failed: {err}"
                                                ));
                                                break;
                                            }
                                        };
                                        let _send_guard = channel_send_lock.lock().await;
                                        if let Err(err) = session_sender.send(framed).await {
                                            fatal_error = Some(format!("send failed: {err}"));
                                            break;
                                        }
                                        emit_status(&mgr, &sid, "Handshake/control frame sent");
                                    }
                                    CrossNetworkInbound::HandshakeEstablished(_) => {
                                        let peer_device_id =
                                            match validated_committed_peer_device_id(
                                                &ch,
                                                trust_policy,
                                            ) {
                                                Ok(peer_device_id) => peer_device_id,
                                                Err(error) => {
                                                    fatal_error = Some(format!(
                                                        "authenticated bootstrap trust policy failed: {error}"
                                                    ));
                                                    break;
                                                }
                                            };
                                        handshake_notify.notify_waiters();
                                        if let Some(cb) = &mgr {
                                            cb(committed_key_event(
                                                &sid,
                                                peer_device_id,
                                                CommittedKeyKind::Bootstrap,
                                            ));
                                        }
                                    }
                                    CrossNetworkInbound::RekeyCommitted(keys) => {
                                        let peer_device_id =
                                            match validated_committed_peer_device_id(
                                                &ch,
                                                trust_policy,
                                            ) {
                                                Ok(peer_device_id) => peer_device_id,
                                                Err(error) => {
                                                    fatal_error = Some(format!(
                                                        "authenticated rekey trust policy failed: {error}"
                                                    ));
                                                    break;
                                                }
                                            };
                                        if let Some(cb) = &mgr {
                                            cb(committed_key_event(
                                                &sid,
                                                peer_device_id,
                                                CommittedKeyKind::Rekey(keys.suite_id),
                                            ));
                                        }
                                        rekey_notify.notify_waiters();
                                    }
                                    CrossNetworkInbound::RekeyRejected(reason) => {
                                        if let Some(cb) = &mgr {
                                            cb(CrossNetworkEvent::RekeyRejected {
                                                session_id: sid.clone(),
                                                reason,
                                            });
                                        }
                                        rekey_notify.notify_waiters();
                                    }
                                    CrossNetworkInbound::TcpAppPayload(_) => {
                                        fatal_error =
                                            Some("TCP payload routed to WebRTC".to_string());
                                        break;
                                    }
                                    CrossNetworkInbound::AppPayload(p) => {
                                        if let Some(reserve) = &reserve_application_slot {
                                            let transcript = ch
                                                .session_keys()
                                                .map(|k| k.transcript_hash.clone());
                                            drop(ch);
                                            let slot = reserve(sid.clone(), p.payload.len()).await;
                                            ch = chan.lock().await;
                                            if closed.load(Ordering::SeqCst) {
                                                return;
                                            }
                                            let current = ch.session_keys().is_some_and(|keys| {
                                                let binding = keys.app_secure_binding();
                                                Some(&keys.transcript_hash) == transcript.as_ref()
                                                    && binding.session_hash == p.session_hash
                                                    && binding.transcript_prefix
                                                        == p.transcript_prefix
                                            });
                                            if !current {
                                                fatal_error = Some("WebRTC application record outlived its authenticated epoch".into());
                                                break;
                                            }
                                            match slot {
                                                Ok(deliver) => deliver(p.packet_type, p.payload),
                                                Err(error) => {
                                                    fatal_error = Some(error);
                                                    break;
                                                }
                                            }
                                        } else if let Some(cb) = &mgr {
                                            cb(CrossNetworkEvent::AppPayload {
                                                session_id: sid.clone(),
                                                packet_type: p.packet_type,
                                                data: p.payload,
                                            });
                                        }
                                    }
                                }
                            }
                            drop(ch);
                            if let Some(error) = fatal_error {
                                rekey_notify.notify_waiters();
                                fail_session_task(&mgr, &sid, &closed, &session_sender, &error)
                                    .await;
                                break;
                            }
                        }
                        Err(err) => {
                            drop(ch);
                            rekey_notify.notify_waiters();
                            fail_session_task(
                                &mgr,
                                &sid,
                                &closed,
                                &session_sender,
                                &format!("inbound failed: {err}"),
                            )
                            .await;
                            break;
                        }
                    }
                }
            })
        };

        // The offerer gathers locally. Its first remote-visible offer follows an admitted JOIN.
        {
            let sid = session_id.clone();
            let from = local_device_id.clone();
            let sig_tx_answer = sig_tx.clone();
            let mgr = self.callback.clone();
            let closed = Arc::clone(&closed);
            let session_for_failure = Arc::downgrade(&session);
            *session.on_local_answer.lock().await = Some(Box::new(move |sdp: String| {
                let env = WebRtcSignalingEnvelope::new(
                    sid.clone(),
                    from.clone(),
                    WebRtcSignalingType::Answer,
                )
                .with_payload(WebRtcSignalingPayload::sdp(sdp));
                if let Err(error) = sig_tx_answer.send(env) {
                    let failure = format!("signaling local-answer submission failed: {error}");
                    fail_session_callback(&mgr, &sid, &closed, &session_for_failure, &failure);
                    return;
                }
                emit_status(&mgr, &sid, "Signaling sent: answer");
            }));
        }
        {
            let sid = session_id.clone();
            let from = local_device_id.clone();
            let joined_ice_recipient = Arc::clone(&joined_ice_recipient);
            let sig_tx_ice = sig_tx.clone();
            let mgr = self.callback.clone();
            let closed = Arc::clone(&closed);
            let session_for_failure = Arc::downgrade(&session);
            *session.on_local_ice_candidate.lock().await = Some(Box::new(move |cand| {
                let recipient = joined_ice_recipient.lock().clone();
                if role == WebRtcRole::Offerer && recipient.is_none() {
                    // This candidate will be in the agent's local SDP snapshot at JOIN.
                    return;
                }
                let mut env = WebRtcSignalingEnvelope::new(
                    sid.clone(),
                    from.clone(),
                    WebRtcSignalingType::IceCandidate,
                )
                .with_payload(WebRtcSignalingPayload::ice_candidate(
                    cand.candidate,
                    cand.sdp_mid,
                    cand.sdp_mline_index.map(|v| v as i32),
                ));
                env.to = recipient;
                if let Err(error) = sig_tx_ice.send(env) {
                    // The receiver owns the interruption decision, including
                    // whether a queued LEAVE or missing approval is terminal.
                    if error == WebRtcSignalingTransportError::Interrupted {
                        debug!("ICE candidate unavailable after signaling interruption");
                        return;
                    }
                    let failure = format!("signaling local-ICE submission failed: {error}");
                    fail_session_callback(&mgr, &sid, &closed, &session_for_failure, &failure);
                    return;
                }
                emit_status(&mgr, &sid, "Signaling sent: iceCandidate");
            }));
        }
        {
            let sid = session_id.clone();
            let mgr = self.callback.clone();
            let closed = Arc::clone(&closed);
            let session_for_failure = Arc::downgrade(&session);
            *session.on_error.lock().await = Some(Box::new(move |error| {
                fail_session_callback(
                    &mgr,
                    &sid,
                    &closed,
                    &session_for_failure,
                    &format!("WebRTC session failed: {error}"),
                );
            }));
        }

        // Start WebRTC offerer (creates DC + emits offer)
        if let Err(error) = session.start().await {
            let failure = format!("start WebRTC session: {error}");
            emit_session_failure(&self.callback, &session_id, &closed, &failure);
            let mut startup_tasks = vec![inbound_task];
            if let Some(task) = initiator_handshake_task {
                startup_tasks.push(task);
            }
            let cleanup_errors =
                cleanup_failed_startup(sig_task, startup_tasks, Some(&session)).await;
            return Err(startup_error(failure, cleanup_errors));
        }

        // Join signaling room (both sides).
        let join_env = WebRtcSignalingEnvelope::new(
            session_id.clone(),
            local_device_id.clone(),
            WebRtcSignalingType::Join,
        )
        .with_payload(local_join_payload.clone());
        if let Err(error) = sig_tx.send(join_env) {
            let failure = format!("signaling join submission failed: {error}");
            emit_session_failure(&self.callback, &session_id, &closed, &failure);
            let mut startup_tasks = vec![inbound_task];
            if let Some(task) = initiator_handshake_task {
                startup_tasks.push(task);
            }
            let cleanup_errors =
                cleanup_failed_startup(sig_task, startup_tasks, Some(&session)).await;
            return Err(startup_error(failure, cleanup_errors));
        }
        emit_status(&self.callback, &session_id, "Signaling sent: join");
        let join_heartbeat_task = {
            let local_join_payload = local_join_payload.clone();
            let sid = session_id.clone();
            let from = local_device_id.clone();
            let sig_tx_join = sig_tx.clone();
            let closed = Arc::clone(&closed);
            let transport_ready = Arc::clone(&transport_ready);
            let mgr = self.callback.clone();
            let session_for_failure = Arc::downgrade(&session);
            tokio::spawn(async move {
                for _ in 0..30 {
                    if closed.load(Ordering::SeqCst) || transport_ready.load(Ordering::SeqCst) {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    if closed.load(Ordering::SeqCst) || transport_ready.load(Ordering::SeqCst) {
                        break;
                    }
                    let env = WebRtcSignalingEnvelope::new(
                        sid.clone(),
                        from.clone(),
                        WebRtcSignalingType::Join,
                    )
                    .with_payload(local_join_payload.clone());
                    if let Err(error) = sig_tx_join.send(env) {
                        let failure =
                            format!("signaling join-heartbeat submission failed: {error}");
                        fail_session_callback(&mgr, &sid, &closed, &session_for_failure, &failure);
                        break;
                    }
                    emit_status(&mgr, &sid, "Signaling sent: join heartbeat");
                }
            })
        };
        // Signaling driver task: apply inbound envelopes to session
        let signaling_driver_task: JoinHandle<()> = {
            let session = Arc::clone(&session);
            let sid = session_id.clone();
            let local = local_device_id.clone();
            let chan = Arc::clone(&channel);
            let mgr = self.callback.clone();
            let resolved_hint = Arc::clone(&resolved_hint);
            let closed = Arc::clone(&closed);
            let continuity = Arc::clone(&continuity);
            let mut remote_signaling_owner = initial_remote_signaling_owner;
            let mut remote_ice_candidates = HashSet::new();
            let mut pending_remote_ice_candidates = Vec::new();
            let mut accepted_remote_sdp: Option<ValidatedRemoteSdp> = None;
            let mut accepted_join: Option<JoinBootstrap> = None;
            tokio::spawn(async move {
                // For answerer, we may receive offer before DC is ready; that's fine.
                while let Some(inbound) = sig_rx.recv().await {
                    let env = match inbound {
                        Ok(env) => env,
                        Err(error) => {
                            if error == WebRtcSignalingTransportError::Interrupted
                                && !sig_rx.has_pending_envelopes()
                            {
                                let monitor = {
                                    let ch = chan.lock().await;
                                    let mut state = continuity.lock();
                                    if !closed.load(Ordering::SeqCst)
                                        && ch.is_established()
                                        && !ch.rekey_in_progress()
                                        && ch.peer_identity().is_some()
                                    {
                                        ch.session_keys().and_then(|keys| {
                                            state.detach(
                                                keys.transcript_hash(),
                                                tokio::time::Instant::now(),
                                            )
                                        })
                                    } else {
                                        None
                                    }
                                };
                                if let Some(monitor) = monitor {
                                    tracing::warn!(
                                        "Signaling interrupted after pairing. The authenticated heartbeat deadline remains in force."
                                    );
                                    emit_status(
                                        &mgr,
                                        &sid,
                                        "Signaling interrupted. Monitoring the paired data channel.",
                                    );
                                    let reason = wait_for_liveness_loss(monitor).await;
                                    if !closed.load(Ordering::SeqCst) {
                                        fail_session_task(&mgr, &sid, &closed, &session, reason)
                                            .await;
                                    }
                                    return;
                                }
                            }
                            let failure = format!("signaling transport failed: {error}");
                            fail_session_task(&mgr, &sid, &closed, &session, &failure).await;
                            break;
                        }
                    };
                    match validate_and_bind_inbound_signaling_owner(
                        &env,
                        &sid,
                        &local,
                        &mut remote_signaling_owner,
                    ) {
                        Ok(InboundSignalingRoute::Accept) => {}
                        Ok(InboundSignalingRoute::IgnoreLocalEcho) => continue,
                        Err(error) => {
                            fail_session_task(&mgr, &sid, &closed, &session, error).await;
                            break;
                        }
                    }
                    debug!(
                        from = %env.from,
                        msg_type = ?env.msg_type,
                        "received WebRTC signaling envelope"
                    );
                    if let Err(err) = maybe_resolve_peer_hint(
                        &sid,
                        &local,
                        &env.from,
                        &chan,
                        &resolved_hint,
                        &mgr,
                        expected_peer_signing_algorithm,
                    )
                    .await
                    {
                        let failure = format!("trust store: {err}");
                        fail_session_task(&mgr, &sid, &closed, &session, &failure).await;
                        break;
                    }
                    let (peer_device_id, expected_peer_fingerprint) = {
                        let state = resolved_hint.lock().await;
                        (
                            state.as_ref().map(|hint| hint.peer_device_id.clone()),
                            state
                                .as_ref()
                                .and_then(|hint| hint.expected_peer_fingerprint.clone()),
                        )
                    };
                    if let Some(peer_device_id) = peer_device_id.as_deref()
                        && let Err(err) = enforce_outbound_trust_policy(
                            trust_policy,
                            Some(peer_device_id),
                            expected_peer_fingerprint.as_deref(),
                        )
                    {
                        let failure = format!("trust policy: {err}");
                        fail_session_task(&mgr, &sid, &closed, &session, &failure).await;
                        break;
                    }
                    match env.msg_type {
                        WebRtcSignalingType::Offer => {
                            emit_status(
                                &mgr,
                                &sid,
                                format!("Signaling received: offer from {}", env.from),
                            );
                            let validated_sdp = match validated_remote_sdp_transition(
                                role,
                                WebRtcSignalingType::Offer,
                                env.payload,
                                accepted_remote_sdp.as_ref(),
                            ) {
                                Ok(RemoteSdpTransition::Apply(sdp)) => sdp,
                                Ok(RemoteSdpTransition::Candidates(sdp)) => {
                                    if let Err(error) = apply_gathered_sdp_candidates(
                                        session.as_ref(),
                                        &sdp,
                                        &mut remote_ice_candidates,
                                    )
                                    .await
                                    {
                                        fail_session_task(&mgr, &sid, &closed, &session, &error)
                                            .await;
                                        break;
                                    }
                                    emit_status(
                                        &mgr,
                                        &sid,
                                        "Applied gathered remote ICE candidates without renegotiation",
                                    );
                                    continue;
                                }
                                Ok(RemoteSdpTransition::IgnoreExactDuplicate) => {
                                    emit_status(&mgr, &sid, "Ignored exact duplicate remote offer");
                                    continue;
                                }
                                Err(error) => {
                                    fail_session_task(&mgr, &sid, &closed, &session, error).await;
                                    break;
                                }
                            };
                            emit_status(
                                &mgr,
                                &sid,
                                format!(
                                    "Remote offer {}",
                                    summarize_sdp_candidates(&validated_sdp.sdp)
                                ),
                            );
                            if let Err(err) =
                                session.set_remote_offer(validated_sdp.sdp.clone()).await
                            {
                                let failure = format!("set_remote_offer: {err}");
                                fail_session_task(&mgr, &sid, &closed, &session, &failure).await;
                                break;
                            }
                            if closed.load(Ordering::SeqCst) {
                                break;
                            }
                            if let Err(error) = apply_pending_remote_ice_candidates(
                                session.as_ref(),
                                &validated_sdp,
                                &mut pending_remote_ice_candidates,
                            )
                            .await
                            {
                                fail_session_task(&mgr, &sid, &closed, &session, &error).await;
                                break;
                            }
                            match additional_sdp_candidates(&validated_sdp, &remote_ice_candidates)
                            {
                                Ok(embedded) => remote_ice_candidates.extend(embedded),
                                Err(error) => {
                                    fail_session_task(&mgr, &sid, &closed, &session, error).await;
                                    break;
                                }
                            }
                            accepted_remote_sdp = Some(validated_sdp);
                        }
                        WebRtcSignalingType::Answer => {
                            emit_status(
                                &mgr,
                                &sid,
                                format!("Signaling received: answer from {}", env.from),
                            );
                            let validated_sdp = match validated_remote_sdp_transition(
                                role,
                                WebRtcSignalingType::Answer,
                                env.payload,
                                accepted_remote_sdp.as_ref(),
                            ) {
                                Ok(RemoteSdpTransition::Apply(sdp)) => sdp,
                                Ok(RemoteSdpTransition::Candidates(sdp)) => {
                                    if let Err(error) = apply_gathered_sdp_candidates(
                                        session.as_ref(),
                                        &sdp,
                                        &mut remote_ice_candidates,
                                    )
                                    .await
                                    {
                                        fail_session_task(&mgr, &sid, &closed, &session, &error)
                                            .await;
                                        break;
                                    }
                                    emit_status(
                                        &mgr,
                                        &sid,
                                        "Applied gathered remote ICE candidates without renegotiation",
                                    );
                                    continue;
                                }
                                Ok(RemoteSdpTransition::IgnoreExactDuplicate) => {
                                    emit_status(
                                        &mgr,
                                        &sid,
                                        "Ignored exact duplicate remote answer",
                                    );
                                    continue;
                                }
                                Err(error) => {
                                    fail_session_task(&mgr, &sid, &closed, &session, error).await;
                                    break;
                                }
                            };
                            if let Err(err) =
                                session.set_remote_answer(validated_sdp.sdp.clone()).await
                            {
                                let failure = format!("set_remote_answer: {err}");
                                fail_session_task(&mgr, &sid, &closed, &session, &failure).await;
                                break;
                            }
                            if let Err(error) = apply_pending_remote_ice_candidates(
                                session.as_ref(),
                                &validated_sdp,
                                &mut pending_remote_ice_candidates,
                            )
                            .await
                            {
                                fail_session_task(&mgr, &sid, &closed, &session, &error).await;
                                break;
                            }
                            match additional_sdp_candidates(&validated_sdp, &remote_ice_candidates)
                            {
                                Ok(embedded) => remote_ice_candidates.extend(embedded),
                                Err(error) => {
                                    fail_session_task(&mgr, &sid, &closed, &session, error).await;
                                    break;
                                }
                            }
                            accepted_remote_sdp = Some(validated_sdp);
                        }
                        WebRtcSignalingType::IceCandidate => {
                            emit_status(
                                &mgr,
                                &sid,
                                format!("Signaling received: iceCandidate from {}", env.from),
                            );
                            let (candidate, candidate_key) =
                                match validated_remote_ice_candidate(env.payload) {
                                    Ok(candidate) => candidate,
                                    Err(error) => {
                                        fail_session_task(&mgr, &sid, &closed, &session, error)
                                            .await;
                                        break;
                                    }
                                };
                            match should_apply_remote_ice_candidate(
                                &remote_ice_candidates,
                                &candidate_key,
                            ) {
                                Ok(true) => {}
                                Ok(false) => {
                                    debug!("ignored exact duplicate remote ICE candidate");
                                    continue;
                                }
                                Err(error) => {
                                    fail_session_task(&mgr, &sid, &closed, &session, error).await;
                                    break;
                                }
                            }
                            if let Some(description) = accepted_remote_sdp.as_ref() {
                                if let Err(error) = description.validate_candidate(&candidate_key) {
                                    fail_session_task(&mgr, &sid, &closed, &session, error).await;
                                    break;
                                }
                                if let Err(err) = session.add_remote_ice_candidate(candidate).await
                                {
                                    let failure = format!("add_remote_ice_candidate failed: {err}");
                                    fail_session_task(&mgr, &sid, &closed, &session, &failure)
                                        .await;
                                    break;
                                }
                            } else {
                                pending_remote_ice_candidates
                                    .push((candidate, candidate_key.clone()));
                            }
                            remote_ice_candidates.insert(candidate_key);
                        }
                        WebRtcSignalingType::Join => {
                            let bootstrap = match JoinBootstrap::validate(
                                env.payload.as_ref(),
                                expected_peer_signing_algorithm,
                                expected_peer_fingerprint.as_deref(),
                            ) {
                                Ok(value) => value,
                                Err(error) => {
                                    fail_session_task(&mgr, &sid, &closed, &session, error).await;
                                    break;
                                }
                            };
                            if accepted_join
                                .as_ref()
                                .is_some_and(|previous| previous != &bootstrap)
                            {
                                fail_session_task(
                                    &mgr,
                                    &sid,
                                    &closed,
                                    &session,
                                    "join bootstrap changed within the signaling lease",
                                )
                                .await;
                                break;
                            }
                            if accepted_join.is_none() {
                                // This pin is session-local. The handshake must prove
                                // private-key possession; persistent trust still needs SAS.
                                let mut channel = chan.lock().await;
                                channel.set_expected_peer_authority(
                                    bootstrap.algorithm,
                                    bootstrap.fingerprint.clone(),
                                );
                                let admitted = channel.install_current_join(bootstrap.keys.clone());
                                drop(channel);
                                if let Err(error) = admitted {
                                    fail_session_task(
                                        &mgr,
                                        &sid,
                                        &closed,
                                        &session,
                                        &format!("bind current JOIN key inventory: {error}"),
                                    )
                                    .await;
                                    break;
                                }
                                if let Some(hint) = resolved_hint.lock().await.as_mut() {
                                    hint.expected_peer_fingerprint =
                                        Some(bootstrap.fingerprint.clone());
                                }
                                let mut reply = local_join_payload.clone();
                                if bootstrap.receipt_nonce.is_some() {
                                    match chan
                                        .lock()
                                        .await
                                        .sign_join_receipt(&sid, &env.from, &bootstrap)
                                        .await
                                    {
                                        Ok(signature) => {
                                            reply.join_receipt_signature = Some(signature)
                                        }
                                        Err(error) => {
                                            fail_session_task(&mgr, &sid, &closed, &session, error)
                                                .await;
                                            break;
                                        }
                                    }
                                }
                                let mut confirmation = WebRtcSignalingEnvelope::new(
                                    sid.clone(),
                                    local.clone(),
                                    WebRtcSignalingType::Join,
                                )
                                .with_payload(reply);
                                confirmation.to = Some(env.from.clone());
                                if let Err(error) = sig_tx.send(confirmation) {
                                    fail_session_task(
                                        &mgr,
                                        &sid,
                                        &closed,
                                        &session,
                                        &format!("validated JOIN delivery failed: {error}"),
                                    )
                                    .await;
                                    break;
                                }
                                if role == WebRtcRole::Offerer {
                                    // Publish the recipient before reading SDP: every candidate is now either
                                    // embedded by the agent or trickled to this exact, already present peer.
                                    *joined_ice_recipient.lock() = Some(env.from.clone());
                                    let offer = match session.offer_for_joined_peer().await {
                                        Ok(sdp) => sdp,
                                        Err(error) => {
                                            fail_session_task(
                                                &mgr,
                                                &sid,
                                                &closed,
                                                &session,
                                                &error.to_string(),
                                            )
                                            .await;
                                            break;
                                        }
                                    };
                                    let summary = summarize_sdp_candidates(&offer);
                                    let mut outgoing = WebRtcSignalingEnvelope::new(
                                        sid.clone(),
                                        local.clone(),
                                        WebRtcSignalingType::Offer,
                                    )
                                    .with_payload(WebRtcSignalingPayload::sdp(offer));
                                    outgoing.to = Some(env.from.clone());
                                    if let Err(error) = sig_tx.send(outgoing) {
                                        fail_session_task(
                                            &mgr,
                                            &sid,
                                            &closed,
                                            &session,
                                            &format!("offer for joined peer failed: {error}"),
                                        )
                                        .await;
                                        break;
                                    }
                                    tracing::info!(candidates = %summary, "Sent gathered offer to admitted peer");
                                }
                                if bootstrap.receipt_nonce.is_some() {
                                    tracing::info!("Sent signed receipt for validated JOIN");
                                }
                                accepted_join = Some(bootstrap);
                                join_ready_tx.send_replace(true);
                            }
                            emit_status(
                                &mgr,
                                &sid,
                                format!("Signaling received: join from {}", env.from),
                            );
                        }
                        WebRtcSignalingType::Leave => {
                            emit_terminal_event(
                                &mgr,
                                &closed,
                                CrossNetworkEvent::PeerLeft {
                                    session_id: sid.clone(),
                                },
                            );
                            sig_rx.finish_after_peer_leave().await;
                            if let Err(close_error) = session.close().await {
                                error!(%close_error, "failed to close WebRTC session after remote leave");
                            }
                            break;
                        }
                    }
                }
                if !closed.load(Ordering::SeqCst) {
                    fail_session_task(
                        &mgr,
                        &sid,
                        &closed,
                        &session,
                        "signaling receive stream closed before session teardown",
                    )
                    .await;
                }
            })
        };

        // App send task: plaintext -> encrypt -> frame -> DataChannel send
        let (app_tx, mut app_rx) =
            mpsc::channel::<BufferedOutboundPayload>(MAX_OUTBOUND_QUEUED_PAYLOADS);
        let app_send = OutboundAppQueue::new(
            app_tx,
            Arc::new(Semaphore::new(MAX_OUTBOUND_RETAINED_BYTES)),
            MAX_OUTBOUND_APP_PAYLOAD_BYTES,
        );
        let app_sender_task: JoinHandle<()> = {
            let session = Arc::clone(&session);
            let chan = Arc::clone(&channel);
            let sid = session_id.clone();
            let mgr = self.callback.clone();
            let handshake_notify = Arc::clone(&handshake_notify);
            let rekey_notify = Arc::clone(&rekey_notify);
            let channel_send_lock = Arc::clone(&channel_send_lock);
            let closed = Arc::clone(&closed);
            tokio::spawn(async move {
                loop {
                    let Some(payload) = app_rx.recv().await else {
                        break;
                    };
                    if closed.load(Ordering::SeqCst) {
                        break;
                    }
                    if payload
                        .completion
                        .as_ref()
                        .is_some_and(|completion| completion.is_closed())
                    {
                        continue;
                    }
                    // Wait until handshake established.
                    loop {
                        let notified = handshake_notify.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        if chan.lock().await.is_established() {
                            break;
                        }
                        if closed.load(Ordering::SeqCst) {
                            return;
                        }
                        notified.await;
                    }
                    let send_result: Result<(), String> = loop {
                        let rekey_committed = rekey_notify.notified();
                        tokio::pin!(rekey_committed);
                        rekey_committed.as_mut().enable();
                        let mut ch = chan.lock().await;
                        if closed.load(Ordering::SeqCst) {
                            break Err("WebRTC session is closing".into());
                        }
                        match ch.encrypt_app_payload_for(&payload.bytes, payload.packet_type) {
                            Ok(sealed) => {
                                let framed = match encode_frame(&sealed) {
                                    Ok(framed) => framed,
                                    Err(error) => {
                                        break Err(format!("frame app payload: {error}"));
                                    }
                                };
                                let _send_guard = channel_send_lock.lock().await;
                                break session
                                    .send(framed)
                                    .await
                                    .map_err(|error| format!("send app payload: {error}"));
                            }
                            Err(P2PError::RekeyInProgress) => {
                                drop(ch);
                                if closed.load(Ordering::SeqCst) {
                                    return;
                                }
                                rekey_committed.await;
                            }
                            Err(err) => {
                                break Err(format!("encrypt app payload: {err}"));
                            }
                        }
                    };
                    if let Some(completion) = payload.completion {
                        // A cancelled caller no longer owns a completion. The actual
                        // send result still controls session failure below.
                        let _ = completion.send(send_result.clone());
                    }
                    if let Err(error) = send_result {
                        fail_session_task(&mgr, &sid, &closed, &session, &error).await;
                        break;
                    }
                }
            })
        };

        let rekey_watchdog_task: JoinHandle<()> = {
            let channel = Arc::clone(&channel);
            let rekey_notify = Arc::clone(&rekey_notify);
            let closed = Arc::clone(&closed);
            let session = Arc::clone(&session);
            let callback = self.callback.clone();
            let session_id = session_id.clone();
            tokio::spawn(async move {
                let Some(error) =
                    wait_for_rekey_terminal_error(&channel, &rekey_notify, &closed).await
                else {
                    return;
                };
                rekey_notify.notify_waiters();
                fail_session_task(
                    &callback,
                    &session_id,
                    &closed,
                    &session,
                    &format!("cross-network rekey deadline failed: {error}"),
                )
                .await;
            })
        };

        let mut tasks = vec![
            signaling_driver_task,
            inbound_task,
            app_sender_task,
            rekey_watchdog_task,
            join_heartbeat_task,
        ];
        if let Some(task) = initiator_handshake_task {
            tasks.push(task);
        }

        Ok(WebRtcCrossNetworkHandle {
            app_send,
            callback: self.callback.clone(),
            session_id,
            session,
            local_device_id,
            local_protocol_fingerprint,
            local_join_keys,
            channel,
            channel_send_lock,
            rekey_notify,
            closed,
            tasks: SyncMutex::new(tasks),
            signaling_task: SyncMutex::new(Some(sig_task)),
            continuity,
            teardown: TeardownCoordinator::with_timeout(WEBRTC_MANAGER_TEARDOWN_TIMEOUT),
            consumed_media_sessions: SyncMutex::new(std::collections::HashSet::new()),
        })
    }
}

impl WebRtcCrossNetworkHandle {
    /// Bind the application's active liveness monitor after mutual approval.
    /// The receiver observes the same deadline the router enforces on every
    /// payload. The grant is single-use and cannot move to a new key epoch.
    pub fn supervise_paired_liveness(
        &self,
        transcript: &[u8],
        last_authenticated_rx: tokio::sync::watch::Receiver<Option<tokio::time::Instant>>,
    ) -> Result<(), &'static str> {
        let mut state = self.continuity.lock();
        if self.is_closed()
            || transcript.is_empty()
            || !matches!(*state, SignalingContinuity::Required)
        {
            return Err("WebRTC liveness monitor cannot be attached to this session");
        }
        *state = SignalingContinuity::Monitored {
            transcript: transcript.to_vec(),
            last_authenticated_rx,
        };
        Ok(())
    }

    /// Complete after the ordered DataChannel send, rather than queue admission.
    /// This is a local delivery boundary; applications still need a peer receipt.
    pub async fn send_app_payload_and_wait(
        &self,
        data: Vec<u8>,
        packet_type: AppSecurePacketType,
    ) -> anyhow::Result<()> {
        if self.closed.load(Ordering::SeqCst) {
            anyhow::bail!("webrtc session is closed");
        }
        let (completion, result) = tokio::sync::oneshot::channel();
        self.app_send.enqueue(data, packet_type, Some(completion))?;
        match tokio::time::timeout(Duration::from_secs(10), result).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(error))) => Err(anyhow::anyhow!(error)),
            Ok(Err(_)) => anyhow::bail!("WebRTC send owner ended before delivery completed"),
            Err(_) => {
                // A timed-out send may have emitted a prefix. Retire the framed
                // transport before allowing another application operation.
                let cleanup = self.close().await;
                match cleanup {
                    Ok(()) => {
                        anyhow::bail!("WebRTC application send exceeded its delivery deadline")
                    }
                    Err(error) => {
                        anyhow::bail!("WebRTC application send timed out; close failed: {error}")
                    }
                }
            }
        }
    }

    /// Send a plaintext application payload over the encrypted channel.
    ///
    /// This will be AES-GCM encrypted with the negotiated `SessionKeys` and framed
    /// with a 4-byte big-endian length prefix (macOS/iOS compatible).
    pub fn send_app_payload(&self, data: Vec<u8>) -> anyhow::Result<()> {
        self.send_app_payload_for(data, AppSecurePacketType::AppControl)
    }

    /// Queue a payload with its authenticated SBWC subsystem discriminator.
    pub fn send_app_payload_for(
        &self,
        data: Vec<u8>,
        packet_type: AppSecurePacketType,
    ) -> anyhow::Result<()> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(anyhow::anyhow!("webrtc session is closed"));
        }
        if let Err(error) = self.app_send.try_send(data, packet_type) {
            let failure =
                format!("WebRTC app-send queue rejected a payload and closed the session: {error}");
            if emit_session_failure(
                &self.callback,
                &self.session_id,
                self.closed.as_ref(),
                &failure,
            ) {
                let session = Arc::clone(&self.session);
                self.tasks.lock().push(tokio::spawn(async move {
                    if let Err(close_error) = session.close().await {
                        error!(error = %close_error, "WebRTC app-send failure teardown failed");
                    }
                }));
            }
            return Err(anyhow::anyhow!(failure));
        }
        Ok(())
    }

    /// Return the exact peer identity authenticated by the committed handshake.
    pub async fn peer_identity(&self) -> Option<PeerIdentity> {
        self.channel.lock().await.peer_identity().cloned()
    }

    /// Verify an advisory endpoint against this frozen local signaling authority,
    /// the committed peer authority, and the current authenticated key epoch.
    /// This neither grants persistent trust nor changes the active transport.
    pub async fn validate_authenticated_route_binding(
        &self,
        payload: &crate::p2p::AuthenticatedRouteBindingPayload,
    ) -> anyhow::Result<crate::p2p::AuthenticatedRouteKind> {
        if self.is_closed() {
            anyhow::bail!("route binding arrived after the session closed");
        }
        let channel = self.channel.lock().await;
        let keys = channel
            .session_keys()
            .ok_or(P2PError::SessionNotEstablished)?;
        let peer = channel
            .peer_identity()
            .ok_or_else(|| anyhow::anyhow!("route binding requires an authenticated peer"))?;
        payload
            .validate(crate::p2p::RouteBindingContext {
                local_device_id: &self.local_device_id,
                local_fingerprint: &self.local_protocol_fingerprint,
                remote_device_id: &peer.device_id,
                remote_fingerprint: &peer.public_key_fingerprint,
                binding: keys.app_secure_binding(),
                now: crate::p2p::SwiftDateSeconds::now(),
            })
            .map_err(anyhow::Error::msg)
    }

    /// Validate a pairing bundle against the exact identity and transcript of
    /// this session. This does not grant persistent trust.
    pub async fn validate_pairing_identity(
        &self,
        payload: &PairingIdentityExchangePayload,
    ) -> anyhow::Result<ValidatedPairingIdentity> {
        self.channel
            .lock()
            .await
            .validate_pairing_identity(payload)
            .map_err(anyhow::Error::new)
    }

    /// Snapshot the authenticated peer and transcript from the same channel epoch.
    pub async fn current_pairing_owner(&self) -> Option<(PeerIdentity, Vec<u8>)> {
        let channel = self.channel.lock().await;
        Some((
            channel.peer_identity()?.clone(),
            channel.session_keys()?.transcript_hash().to_vec(),
        ))
    }

    /// Authorize completion only in the key epoch that approved the metadata.
    /// A claimed Merkle proof is checked against the actual receive-direction key.
    pub async fn verify_file_completion(
        &self,
        owner_transcript: &[u8],
        transfer_id: &str,
        file_sha256: &[u8; 32],
        proof: Option<&super::FileMerkleProof>,
        received_root: Option<[u8; 32]>,
    ) -> Result<(), &'static str> {
        let channel = self.channel.lock().await;
        let keys = channel
            .session_keys()
            .ok_or("File session is no longer established")?;
        if self.is_closed() || keys.transcript_hash() != owner_transcript {
            return Err("File session changed before completion");
        }
        if let Some(proof) = proof {
            proof.verify(
                keys.app_secure_receive_key(),
                transfer_id,
                received_root,
                file_sha256,
            )?;
        }
        Ok(())
    }

    /// Return the suite of the currently committed key epoch.
    pub async fn negotiated_suite(&self) -> Option<CryptoSuiteId> {
        self.channel
            .lock()
            .await
            .session_keys()
            .map(|keys| keys.suite_id)
    }

    /// Derive a fresh media context from the committed traffic keys. A media ID
    /// is consumed once per control session so restarting a sender cannot reuse
    /// its AES-GCM nonce sequence under the same derived key.
    pub async fn bind_media_keys(
        &self,
        media_session_id: &str,
    ) -> anyhow::Result<(
        crate::media::MediaKeyMaterial,
        Vec<u8>,
        crate::media::MediaEndpointRole,
    )> {
        if self.is_closed() || uuid::Uuid::parse_str(media_session_id).is_err() {
            return Err(anyhow::anyhow!(
                "media requires a fresh UUID and an active authenticated session"
            ));
        }
        let channel = self.channel.lock().await;
        let keys = channel
            .session_keys()
            .ok_or_else(|| anyhow::anyhow!("media requires committed session keys"))?;
        let role = match keys.role {
            crate::p2p::HandshakeRole::Initiator => crate::media::MediaEndpointRole::Initiator,
            crate::p2p::HandshakeRole::Responder => crate::media::MediaEndpointRole::Responder,
        };
        let canonical = uuid::Uuid::parse_str(media_session_id)?.to_string();
        let mut consumed = self.consumed_media_sessions.lock();
        if consumed.len() >= 128 || !consumed.insert(canonical) {
            return Err(anyhow::anyhow!(
                "media session ID was reused or the session limit was reached"
            ));
        }
        // SBMA v2's initial media epoch is zero; a fresh transcript and media UUID
        // bind key changes without confusing the control key's local epoch counter.
        let material = crate::media::MediaKeyMaterial::derive(
            &keys.send_control_key,
            &keys.recv_control_key,
            media_session_id,
            &keys.transcript_hash,
            0,
            role,
        )?;
        Ok((material, keys.transcript_hash.clone(), role))
    }

    /// True only while the exact handshake transcript remains committed.
    pub async fn media_binding_is_current(&self, transcript: &[u8]) -> bool {
        !self.is_closed()
            && self
                .channel
                .lock()
                .await
                .session_keys()
                .is_some_and(|keys| keys.transcript_hash == transcript)
    }

    /// Echo the exact local JOIN even if the channel has since rekeyed.
    pub async fn advertised_pqc_kem_public_keys(&self) -> Vec<crate::p2p::KemPublicKeyInfo> {
        self.local_join_keys.clone()
    }

    /// Return the ordered suite set permitted by this frozen session.
    pub async fn locally_allowed_suites(&self) -> Vec<CryptoSuiteId> {
        self.channel.lock().await.locally_allowed_suites()
    }

    /// Start a strict-PQC rekey when this endpoint owns the election.
    pub async fn start_outbound_pqc_rekey(
        &self,
        peer_device_id: Option<String>,
        peer_kem_public_keys: HashMap<CryptoSuiteId, Vec<u8>>,
    ) -> anyhow::Result<bool> {
        let mut channel = self.channel.lock().await;
        let message_a = channel
            .start_outbound_pqc_rekey(peer_device_id, peer_kem_public_keys)
            .await?;
        let Some(message_a) = message_a else {
            return Ok(false);
        };
        self.rekey_notify.notify_waiters();

        let framed = encode_frame(&message_a)?;
        let _send_guard = self.channel_send_lock.lock().await;
        self.session
            .send(framed)
            .await
            .map_err(|err| anyhow::anyhow!("{}", err))?;
        Ok(true)
    }

    /// Close signaling and transport tasks and await bounded teardown.
    pub async fn close(&self) -> anyhow::Result<()> {
        self.close_inner(false, None).await
    }

    /// Explicit local retirement, directed only to the peer of the committed channel.
    pub async fn leave(&self) -> anyhow::Result<()> {
        self.close_inner(true, None).await
    }

    /// Explicit leave approved for this exact business-session transcript.
    pub async fn leave_paired(&self, transcript: Vec<u8>) -> anyhow::Result<()> {
        self.close_inner(true, Some(transcript)).await
    }

    async fn close_inner(
        &self,
        notify_peer: bool,
        approved_transcript: Option<Vec<u8>>,
    ) -> anyhow::Result<()> {
        self.teardown
            .run(|| {
                let was_open = !self.closed.swap(true, Ordering::SeqCst);
                let channel = Arc::clone(&self.channel);
                let send_lock = Arc::clone(&self.channel_send_lock);
                let local = self.local_device_id.clone();
                let tasks = std::mem::take(&mut *self.tasks.lock());
                let signaling_task = self.signaling_task.lock().take();
                let detached = matches!(*self.continuity.lock(), SignalingContinuity::Detached);
                let session = Arc::clone(&self.session);
                async move {
                    let mut errors = Vec::new();
                    let peer = if notify_peer && was_open {
                        let channel = channel.lock().await;
                        channel
                            .session_keys()
                            .and_then(|_| channel.peer_identity().map(|p| p.device_id.clone()))
                    } else {
                        None
                    };
                    let has_signaling = signaling_task.is_some() && !detached;
                    debug!(
                        target: "skybridge_departure",
                        notify_peer, was_open, authenticated_peer = peer.is_some(),
                        has_signaling, "WebRTC handle retiring"
                    );
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                    let mut control_end = session.control_end_observer().await;
                    let signaling_end = control_end.clone();
                    let authenticated_notice = async {
                        let Some(transcript) = approved_transcript.as_deref().filter(|_| peer.is_some()) else {
                            return Ok(false);
                        };
                        tokio::time::timeout_at(deadline, async {
                            let mut ch = channel.lock().await;
                            let Some(sealed) = ch.encrypt_paired_departure(transcript)? else {
                                return Ok(false);
                            };
                            let framed = encode_frame(&sealed)?;
                            let _writer = send_lock.lock().await;
                            session.send(framed).await?;
                            Ok::<_, anyhow::Error>(true)
                        }).await?
                    };
                    let signaling = async {
                        let Some(task) = signaling_task else { return Ok(()) };
                        if detached {
                            // Join the failed worker, but never report a LEAVE
                            // as sent through a socket already recorded as lost.
                            return task.close().await;
                        }
                        match peer.as_ref() {
                            Some(id) => task.close_with_leave(local.clone(), id.clone(), signaling_end, deadline).await,
                            None => task.close().await,
                        }
                    };
                    let (notice, signaling) = tokio::join!(authenticated_notice, signaling);
                    let sent = matches!(notice, Ok(true));
                    let observed = if sent && let Some(ref mut end) = control_end {
                        matches!(tokio::time::timeout_at(deadline, end.wait_for(|closed| *closed)).await, Ok(Ok(_)))
                    } else { false };
                    if approved_transcript.is_some() {
                        tracing::info!(target: "skybridge_departure", sent, observed, signaling_ok = has_signaling && signaling.is_ok(), "Authenticated WebRTC departure completed");
                    }
                    if let Err(error) = signaling && !observed {
                        if detached && error == WebRtcSignalingTransportError::Interrupted && !notify_peer {
                            debug!("Joined the interrupted signaling worker after paired channel cleanup");
                        } else {
                            errors.push(format!("WebRTC signaling task failed: {error}"));
                        }
                    }
                    if let Err(error) = notice {
                        tracing::warn!(target: "skybridge_departure", "Authenticated departure could not be sent");
                        if !has_signaling || !errors.is_empty() {
                            errors.push(format!("WebRTC departure send failed: {error}"));
                        }
                    }
                    for task in &tasks {
                        task.abort();
                    }
                    let joined_tasks = tokio::time::timeout(
                        WEBRTC_MANAGER_TASK_JOIN_TIMEOUT,
                        join_manager_tasks(tasks),
                    )
                    .await;
                    match joined_tasks {
                        Ok(task_errors) => errors.extend(task_errors),
                        Err(_) => errors.push(
                            "WebRTC manager tasks did not stop within the two second deadline"
                                .to_string(),
                        ),
                    }
                    if let Err(error) = session.close().await {
                        errors.push(error.to_string());
                    }
                    if errors.is_empty() {
                        Ok(())
                    } else {
                        Err(errors.join("; "))
                    }
                }
            })
            .await
            .map_err(anyhow::Error::msg)
    }

    /// Return whether terminal teardown has begun.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
}

impl Drop for WebRtcCrossNetworkHandle {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
        for task in std::mem::take(&mut *self.tasks.lock()) {
            task.abort();
        }
        let signaling_task = self.signaling_task.lock().take();
        let session = Arc::clone(&self.session);
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            error!("WebRTC handle dropped outside a Tokio runtime; explicit close was required");
            return;
        };
        runtime.spawn(async move {
            if let Some(signaling_task) = signaling_task
                && let Err(signaling_error) = signaling_task.abort_and_wait().await
            {
                error!(%signaling_error, "failed to abort WebRTC signaling task from drop fallback");
            }
            if let Err(close_error) = session.close().await {
                error!(%close_error, "failed to close WebRTC session from drop fallback");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::AppSecurePacketType;
    use std::io;
    use std::sync::Arc;

    use tokio::sync::{Semaphore, mpsc};

    use crate::crypto::SignatureAlgorithm;
    use crate::p2p::{
        ConnectionSecurityPolicy, ConnectionTrustPolicy, HandshakePolicy, LocalIdentity, P2PError,
        TrustError,
    };

    use super::{
        BufferedOutboundPayload, CommittedKeyKind, CryptoSuiteId, InboundSignalingRoute,
        MAX_REMOTE_ICE_CANDIDATE_BYTES, MAX_REMOTE_ICE_CANDIDATES, MAX_REMOTE_ICE_MID_BYTES,
        MAX_REMOTE_SIGNALING_SDP_BYTES, MAX_REMOTE_SIGNALING_SDP_LINE_BYTES,
        MAX_REMOTE_SIGNALING_SDP_LINES, OutboundAppQueue, OutboundAppQueueError,
        RemoteIceCandidateKey, RemoteSdpTransition, canonical_pqc_rekey_election_device_id,
        committed_key_event, peer_fingerprint_hint_with_loader, should_apply_remote_ice_candidate,
        should_initiate_pqc_rekey, validate_and_bind_inbound_signaling_owner,
        validate_remote_signaling_sdp, validated_remote_ice_candidate,
        validated_remote_sdp_payload, validated_remote_sdp_transition,
        wait_for_rekey_terminal_error,
    };
    use crate::webrtc::{
        CrossNetworkEvent, IceConfig, SignalingVersionInfo, WebRtcRole,
        WebRtcSignalingClientConfig, WebRtcSignalingEnvelope, WebRtcSignalingPayload,
        WebRtcSignalingType, signaling_websocket_url,
    };

    #[test]
    fn signaling_loss_requires_a_live_router_and_the_same_approved_epoch() {
        use super::SignalingContinuity;
        use crate::p2p::AUTHENTICATED_LIVENESS_TIMEOUT;
        use tokio::time::Instant;
        let now = Instant::now();
        let (owner, rx) = tokio::sync::watch::channel(None);
        let watch = || SignalingContinuity::Monitored {
            transcript: vec![7; 32],
            last_authenticated_rx: rx.clone(),
        };
        assert!(
            SignalingContinuity::Required
                .detach(&[7; 32], now)
                .is_none()
        );
        assert!(watch().detach(&[7; 32], now).is_none());
        owner.send_replace(Some(now));
        assert!(watch().detach(&[8; 32], now).is_none());
        assert!(
            watch()
                .detach(&[7; 32], now + AUTHENTICATED_LIVENESS_TIMEOUT)
                .is_none()
        );
        let mut current = watch();
        assert!(current.detach(&[7; 32], now).is_some());
        assert!(current.detach(&[7; 32], now).is_none());
        drop(owner);
        assert!(watch().detach(&[7; 32], now).is_none());
    }

    fn outbound_queue(
        capacity: usize,
        byte_budget: usize,
        max_payload_bytes: usize,
    ) -> (OutboundAppQueue, mpsc::Receiver<BufferedOutboundPayload>) {
        let (sender, receiver) = mpsc::channel(capacity);
        (
            OutboundAppQueue::new(
                sender,
                Arc::new(Semaphore::new(byte_budget)),
                max_payload_bytes,
            ),
            receiver,
        )
    }

    fn signaling_envelope(from: &str) -> WebRtcSignalingEnvelope {
        WebRtcSignalingEnvelope::new(
            "ABCDEFGH".to_string(),
            from.to_string(),
            WebRtcSignalingType::Join,
        )
    }

    #[test]
    fn manager_keeps_bootstrap_and_rekey_commit_events_distinct() {
        let bootstrap = committed_key_event(
            "session-1",
            Some("peer-1".to_string()),
            CommittedKeyKind::Bootstrap,
        );
        assert!(matches!(
            bootstrap,
            CrossNetworkEvent::HandshakeEstablished { .. }
        ));

        let rekey = committed_key_event(
            "session-1",
            Some("peer-1".to_string()),
            CommittedKeyKind::Rekey(CryptoSuiteId::MlKem768Aes256GcmMlDsa65),
        );
        assert!(matches!(
            rekey,
            CrossNetworkEvent::RekeyCommitted {
                suite: CryptoSuiteId::MlKem768Aes256GcmMlDsa65,
                ..
            }
        ));
    }

    #[test]
    fn cross_network_event_debug_redacts_session_and_application_payload() {
        let event = CrossNetworkEvent::AppPayload {
            session_id: "session-capability-sentinel".to_string(),
            data: b"application-payload-sentinel".to_vec(),
            packet_type: AppSecurePacketType::AppControl,
        };
        let debug = format!("{event:?}");
        assert!(debug.contains("payload_bytes: 28"));
        assert!(!debug.contains("session-capability-sentinel"));
        assert!(!debug.contains("application-payload-sentinel"));
    }

    #[test]
    fn start_params_debug_redacts_nested_session_and_ice_credentials() {
        let version = SignalingVersionInfo::new("1.2.3", "7").unwrap();
        let session_id = "SESSION1";
        let signaling_url =
            signaling_websocket_url("wss://signal.example.test/ws", "/ws", session_id, &version)
                .unwrap();
        let signaling_cfg = WebRtcSignalingClientConfig::new(
            signaling_url,
            session_id,
            "session-token-sentinel",
            version,
        )
        .unwrap();
        let identity = LocalIdentity::generate(
            "debug-device-0001".to_string(),
            &[CryptoSuiteId::X25519Aes256GcmEd25519],
        )
        .unwrap();
        let params = super::WebRtcStartParams {
            session_id: session_id.to_string(),
            local_device_id: identity.device_id().to_string(),
            signaling_cfg,
            signaling_server_origin: Some("https://signal.example.test".to_string()),
            ice: IceConfig {
                stun_url: "stun:private-stun-sentinel.invalid:3478".to_string(),
                turn_urls: vec!["turn:private-turn-sentinel.invalid:3478".to_string()],
                turn_username: "turn-user-sentinel".to_string(),
                turn_password: "turn-password-sentinel".to_string(),
                relay_only: true,
            },
            identity,
            security_policy: ConnectionSecurityPolicy::new(
                HandshakePolicy::default(),
                ConnectionTrustPolicy::default(),
            ),
            control_path_signing_algorithm: SignatureAlgorithm::Ed25519,
            exact_offered_suites: None,
            peer_device_id_hint: None,
            expected_peer_fingerprint: None,
            current_path_remote_authority: None,
        };

        let debug = format!("{params:?}");
        for secret in [
            session_id,
            "session-token-sentinel",
            "private-stun-sentinel.invalid",
            "private-turn-sentinel.invalid",
            "turn-user-sentinel",
            "turn-password-sentinel",
        ] {
            assert!(!debug.contains(secret), "debug output exposed {secret}");
        }
    }

    #[test]
    fn startup_cleanup_error_summary_is_bounded() {
        let mut errors = Vec::new();
        let mut omitted = 0usize;
        for index in 0..20 {
            super::push_bounded_cleanup_error(
                &mut errors,
                &mut omitted,
                format!("cleanup-{index}-{}", "x".repeat(1_024)),
            );
        }
        let errors = super::finish_bounded_cleanup_errors(errors, omitted);
        assert_eq!(errors.len(), super::MAX_CLEANUP_ERROR_DETAILS);
        assert!(errors.last().unwrap().contains("omitted"));
        assert!(
            errors[..errors.len() - 1]
                .iter()
                .all(|error| error.len() <= super::MAX_CLEANUP_ERROR_DETAIL_BYTES + 3)
        );
    }

    #[test]
    fn exact_session_suites_are_frozen_for_both_webrtc_roles() {
        let all_suites = CryptoSuiteId::all();
        let identity =
            LocalIdentity::generate("manager-exact-001".to_string(), all_suites).unwrap();
        let persisted_suites = identity.supported_suites().to_vec();
        let classic = CryptoSuiteId::classic();
        let default_security_policy = || {
            ConnectionSecurityPolicy::new(
                HandshakePolicy::default_policy(),
                ConnectionTrustPolicy::default(),
            )
        };
        let classic_security_policy = || {
            ConnectionSecurityPolicy::with_local_crypto_suite_policy(
                HandshakePolicy {
                    require_pqc: false,
                    allow_classic_fallback: false,
                    minimum_tier: crate::p2p::CryptoTier::Classic,
                    require_secure_enclave_pop: false,
                },
                crate::p2p::LocalCryptoSuitePolicy::ClassicOnly,
                ConnectionTrustPolicy::default(),
            )
        };

        assert!(
            super::build_initial_channel(
                WebRtcRole::Answerer,
                identity.clone(),
                classic_security_policy(),
                SignatureAlgorithm::Ed25519,
                Some(classic.to_vec()),
            )
            .is_ok()
        );
        assert_eq!(identity.supported_suites(), persisted_suites);

        assert!(
            super::build_initial_channel(
                WebRtcRole::Offerer,
                identity.clone(),
                default_security_policy(),
                SignatureAlgorithm::MlDsa65,
                Some(classic.to_vec()),
            )
            .is_err()
        );
        assert!(
            super::build_initial_channel(
                WebRtcRole::Answerer,
                identity.clone(),
                ConnectionSecurityPolicy::new(
                    HandshakePolicy::strict_pqc(),
                    ConnectionTrustPolicy::default(),
                ),
                SignatureAlgorithm::MlDsa65,
                Some(classic.to_vec()),
            )
            .is_err()
        );
        assert!(
            super::build_initial_channel(
                WebRtcRole::Answerer,
                identity.clone(),
                default_security_policy(),
                SignatureAlgorithm::MlDsa65,
                Some(Vec::new()),
            )
            .is_err()
        );
        assert!(
            super::build_initial_channel(
                WebRtcRole::Answerer,
                identity,
                default_security_policy(),
                SignatureAlgorithm::MlDsa65,
                Some(vec![
                    CryptoSuiteId::X25519Aes256GcmEd25519,
                    CryptoSuiteId::X25519Aes256GcmEd25519,
                ]),
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn webrtc_offerer_starts_the_initial_protocol_handshake_like_apple() {
        let identity =
            LocalIdentity::generate("offerer-role-regression".into(), CryptoSuiteId::classic())
                .unwrap();
        let security = ConnectionSecurityPolicy::with_local_crypto_suite_policy(
            HandshakePolicy {
                require_pqc: false,
                allow_classic_fallback: false,
                minimum_tier: crate::p2p::CryptoTier::Classic,
                require_secure_enclave_pop: false,
            },
            crate::p2p::LocalCryptoSuitePolicy::ClassicOnly,
            ConnectionTrustPolicy::default(),
        );
        let mut offerer = super::build_initial_channel(
            WebRtcRole::Offerer,
            identity,
            security,
            SignatureAlgorithm::Ed25519,
            None,
        )
        .unwrap();
        assert!(
            offerer.start_handshake().await.is_ok(),
            "Apple offerer sends MessageA; Linux must use the same role contract"
        );
    }

    #[tokio::test]
    async fn webrtc_initial_channel_uses_frozen_local_policy_for_message_and_kem_bundle() {
        let identity =
            LocalIdentity::generate("webrtc-local-classic".to_string(), CryptoSuiteId::all())
                .unwrap();
        let security_policy = ConnectionSecurityPolicy::with_local_crypto_suite_policy(
            HandshakePolicy {
                require_pqc: false,
                allow_classic_fallback: false,
                minimum_tier: crate::p2p::CryptoTier::Classic,
                require_secure_enclave_pop: false,
            },
            crate::p2p::LocalCryptoSuitePolicy::ClassicOnly,
            ConnectionTrustPolicy::default(),
        );
        let mut channel = super::build_initial_channel(
            WebRtcRole::Offerer,
            identity,
            security_policy,
            SignatureAlgorithm::Ed25519,
            None,
        )
        .unwrap();
        assert!(channel.advertised_pqc_kem_public_keys().is_empty());
        assert_eq!(
            channel.locally_allowed_suites(),
            vec![CryptoSuiteId::X25519Aes256GcmEd25519]
        );
        channel.start_handshake().await.unwrap();
    }

    #[test]
    fn current_path_authority_algorithm_must_match_frozen_control_policy() {
        let authority = crate::webrtc::CurrentPathRemoteAuthority {
            device_id: "authority-peer".to_string(),
            protocol_signing_algorithm: SignatureAlgorithm::Ed25519,
            protocol_public_key_fingerprint: "a".repeat(64),
            device_name: None,
        };
        let preferred = ConnectionSecurityPolicy::new(
            HandshakePolicy::default_policy(),
            ConnectionTrustPolicy::default(),
        );
        assert_eq!(
            super::validate_current_path_authority_algorithm(
                preferred,
                SignatureAlgorithm::Ed25519,
                Some(&authority),
            )
            .unwrap(),
            SignatureAlgorithm::Ed25519
        );
        assert!(
            super::validate_current_path_authority_algorithm(
                preferred,
                SignatureAlgorithm::MlDsa65,
                Some(&authority),
            )
            .is_err()
        );

        let classic = ConnectionSecurityPolicy::with_local_crypto_suite_policy(
            HandshakePolicy {
                require_pqc: false,
                allow_classic_fallback: false,
                minimum_tier: crate::p2p::CryptoTier::Classic,
                require_secure_enclave_pop: false,
            },
            crate::p2p::LocalCryptoSuitePolicy::ClassicOnly,
            ConnectionTrustPolicy::default(),
        );
        assert_eq!(
            super::validate_current_path_authority_algorithm(
                classic,
                SignatureAlgorithm::Ed25519,
                Some(&authority),
            )
            .unwrap(),
            SignatureAlgorithm::Ed25519
        );
        assert!(
            super::validate_current_path_authority_algorithm(
                classic,
                SignatureAlgorithm::MlDsa65,
                None,
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn webrtc_answerer_responder_rejects_cross_algorithm_bootstrap() {
        let local_identity =
            LocalIdentity::generate("webrtc-pqc-responder".to_string(), CryptoSuiteId::all())
                .unwrap();
        let mut responder = super::build_initial_channel(
            WebRtcRole::Answerer,
            local_identity,
            ConnectionSecurityPolicy::new(
                HandshakePolicy::default_policy(),
                ConnectionTrustPolicy::default(),
            ),
            SignatureAlgorithm::MlDsa65,
            None,
        )
        .unwrap();

        let classic_identity = LocalIdentity::generate(
            "webrtc-classic-initiator".to_string(),
            CryptoSuiteId::classic(),
        )
        .unwrap();
        let mut classic_initiator = crate::p2p::CrossNetworkChannel::new_initiator(
            classic_identity,
            HandshakePolicy::default_policy(),
        )
        .unwrap();
        let classic_message_a = classic_initiator.start_handshake().await.unwrap();
        assert!(
            responder
                .push_inbound_chunk(&crate::p2p::encode_frame(&classic_message_a).unwrap())
                .await
                .is_err()
        );
    }

    #[test]
    fn outbound_rejection_emits_exactly_one_terminal_failure() {
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        let callback: Option<super::CrossNetworkCallback> = Some(Arc::new(move |event| {
            captured.lock().expect("event capture lock").push(event);
        }));
        let closed = std::sync::atomic::AtomicBool::new(false);

        assert!(super::emit_session_failure(
            &callback,
            "session-capability-sentinel",
            &closed,
            "outbound queue full"
        ));
        assert!(!super::emit_session_failure(
            &callback,
            "session-capability-sentinel",
            &closed,
            "outbound queue closed"
        ));

        let events = events.lock().expect("event capture lock");
        assert_eq!(events.len(), 1);
        assert!(matches!(
            events.as_slice(),
            [CrossNetworkEvent::Failed { error, .. }] if error == "outbound queue full"
        ));
    }

    #[test]
    fn remote_leave_emits_exactly_one_typed_terminal_event() {
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        let callback: Option<super::CrossNetworkCallback> = Some(Arc::new(move |event| {
            captured.lock().expect("event capture lock").push(event);
        }));
        let closed = std::sync::atomic::AtomicBool::new(false);

        assert!(super::emit_terminal_event(
            &callback,
            &closed,
            CrossNetworkEvent::PeerLeft {
                session_id: "session-capability-sentinel".to_string(),
            },
        ));
        assert!(!super::emit_session_failure(
            &callback,
            "session-capability-sentinel",
            &closed,
            "late signaling failure",
        ));

        let events = events.lock().expect("event capture lock");
        assert!(matches!(
            events.as_slice(),
            [CrossNetworkEvent::PeerLeft { session_id }]
                if session_id == "session-capability-sentinel"
        ));
    }

    #[tokio::test]
    async fn rekey_deadline_owner_expires_silent_peer_without_state_notification() {
        let identity = LocalIdentity::generate(
            "watchdog-local-01".to_string(),
            &[CryptoSuiteId::X25519Aes256GcmEd25519],
        )
        .unwrap();
        let channel = Arc::new(tokio::sync::Mutex::new(
            crate::p2p::CrossNetworkChannel::new_responder(identity, HandshakePolicy::default())
                .expect("test clock must be after the Unix epoch"),
        ));
        channel
            .lock()
            .await
            .set_active_rekey_deadline_for_test(tokio::time::Instant::now());
        let rekey_notify = Arc::new(tokio::sync::Notify::new());
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let error = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            wait_for_rekey_terminal_error(&channel, &rekey_notify, &closed),
        )
        .await
        .expect("watchdog must not wait for another inbound or outbound operation")
        .expect("expired rekey must be terminal");
        assert!(matches!(
            error,
            P2PError::Timeout {
                stage: "cross-network rekey"
            }
        ));
    }

    fn bounded_sdp(target_bytes: usize) -> String {
        let mut sdp = minimal_sdp();
        assert!(target_bytes >= sdp.len());
        while target_bytes - sdp.len() > MAX_REMOTE_SIGNALING_SDP_LINE_BYTES {
            sdp.push_str("a=");
            sdp.push_str(&"x".repeat(MAX_REMOTE_SIGNALING_SDP_LINE_BYTES - 2));
            sdp.push('\n');
        }
        let remaining = target_bytes - sdp.len();
        if remaining == 1 {
            sdp.push('\n');
        } else if remaining >= 2 {
            sdp.push_str("a=");
            sdp.push_str(&"x".repeat(remaining - 2));
        }
        assert_eq!(sdp.len(), target_bytes);
        sdp
    }

    fn minimal_sdp() -> String {
        format!(
            "v=0\no=-\ns=-\nt=0 0\na=fingerprint:sha-256 {}\na=ice-ufrag:u\na=ice-pwd:p\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\na=mid:0\n",
            ["AA"; 32].join(":")
        )
    }

    fn ice_payload(candidate: String) -> WebRtcSignalingPayload {
        WebRtcSignalingPayload::ice_candidate(candidate, Some("0".to_string()), Some(0))
    }

    #[test]
    fn inbound_signaling_route_binds_one_exact_remote_owner() {
        let local = "123e4567-e89b-12d3-a456-426614174000";
        let remote = "123e4567-e89b-12d3-a456-426614174001";
        let other = "123e4567-e89b-12d3-a456-426614174002";
        let mut owner = None;

        let mut first = signaling_envelope(remote);
        first.to = Some(local.to_string());
        assert_eq!(
            validate_and_bind_inbound_signaling_owner(&first, "ABCDEFGH", local, &mut owner),
            Ok(InboundSignalingRoute::Accept)
        );
        assert_eq!(owner.as_deref(), Some(remote));
        assert_eq!(
            validate_and_bind_inbound_signaling_owner(&first, "ABCDEFGH", local, &mut owner),
            Ok(InboundSignalingRoute::Accept)
        );

        let changed_sender = signaling_envelope(other);
        assert!(
            validate_and_bind_inbound_signaling_owner(
                &changed_sender,
                "ABCDEFGH",
                local,
                &mut owner,
            )
            .is_err()
        );
        assert_eq!(owner.as_deref(), Some(remote));
    }

    #[test]
    fn inbound_signaling_route_rejects_wrong_session_recipient_and_sender() {
        let local = "123e4567-e89b-12d3-a456-426614174000";
        let remote = "123e4567-e89b-12d3-a456-426614174001";

        let mut owner = None;
        let mut wrong_session = signaling_envelope(remote);
        wrong_session.session_id = "HGFEDCBA".to_string();
        assert!(
            validate_and_bind_inbound_signaling_owner(
                &wrong_session,
                "ABCDEFGH",
                local,
                &mut owner,
            )
            .is_err()
        );
        assert!(owner.is_none());

        let mut wrong_recipient = signaling_envelope(remote);
        wrong_recipient.to = Some("123e4567-e89b-12d3-a456-426614174099".to_string());
        assert!(
            validate_and_bind_inbound_signaling_owner(
                &wrong_recipient,
                "ABCDEFGH",
                local,
                &mut owner,
            )
            .is_err()
        );
        assert!(owner.is_none());

        let invalid_sender = signaling_envelope("short");
        assert!(
            validate_and_bind_inbound_signaling_owner(
                &invalid_sender,
                "ABCDEFGH",
                local,
                &mut owner,
            )
            .is_err()
        );

        let local_echo = signaling_envelope(local);
        assert_eq!(
            validate_and_bind_inbound_signaling_owner(&local_echo, "ABCDEFGH", local, &mut owner,),
            Ok(InboundSignalingRoute::IgnoreLocalEcho)
        );
        assert!(owner.is_none());
    }

    #[test]
    fn remote_sdp_budget_and_line_boundaries_are_exact() {
        let at_limit = bounded_sdp(MAX_REMOTE_SIGNALING_SDP_BYTES);
        assert!(validate_remote_signaling_sdp(&at_limit).is_ok());

        let mut over_limit = at_limit;
        over_limit.push('x');
        assert!(validate_remote_signaling_sdp(&over_limit).is_err());

        let max_line = format!(
            "{}a={}",
            minimal_sdp(),
            "x".repeat(MAX_REMOTE_SIGNALING_SDP_LINE_BYTES - 2)
        );
        assert!(validate_remote_signaling_sdp(&max_line).is_ok());
        assert!(validate_remote_signaling_sdp(&format!("{max_line}x")).is_err());
        let mut maximum_lines = minimal_sdp();
        maximum_lines.push_str(&"a=\n".repeat(MAX_REMOTE_SIGNALING_SDP_LINES - 9));
        assert!(validate_remote_signaling_sdp(&maximum_lines).is_ok());
        maximum_lines.push_str("a=\n");
        assert!(validate_remote_signaling_sdp(&maximum_lines).is_err());
        assert!(validate_remote_signaling_sdp(&format!("{}malformed", minimal_sdp())).is_err());
        assert!(validate_remote_signaling_sdp(&format!("{}a=x\0y", minimal_sdp())).is_err());
        let mixed_payload = WebRtcSignalingPayload {
            sdp: Some("v=0\no=-\ns=-\nt=0 0".to_string()),
            candidate: Some("candidate:1".to_string()),
            sdp_mid: None,
            sdp_m_line_index: None,
            ..Default::default()
        };
        assert!(validated_remote_sdp_payload(Some(mixed_payload)).is_err());
    }

    #[test]
    fn remote_ice_fields_have_exact_budgets_and_required_mline() {
        let base = "candidate:1 1 udp 2130706431 192.0.2.1 5000 typ host";
        let mut at_limit = base.to_string();
        at_limit.push(' ');
        at_limit.push_str(&"x".repeat(MAX_REMOTE_ICE_CANDIDATE_BYTES - at_limit.len()));
        assert!(validated_remote_ice_candidate(Some(ice_payload(at_limit.clone()))).is_ok());

        at_limit.push('x');
        assert!(validated_remote_ice_candidate(Some(ice_payload(at_limit))).is_err());

        let mut missing_mline = ice_payload(base.to_string());
        missing_mline.sdp_m_line_index = None;
        assert!(validated_remote_ice_candidate(Some(missing_mline)).is_err());

        let mut invalid_mline = ice_payload(base.to_string());
        invalid_mline.sdp_m_line_index = Some(256);
        assert!(validated_remote_ice_candidate(Some(invalid_mline)).is_err());

        let mut oversized_mid = ice_payload(base.to_string());
        oversized_mid.sdp_mid = Some("x".repeat(MAX_REMOTE_ICE_MID_BYTES + 1));
        assert!(validated_remote_ice_candidate(Some(oversized_mid)).is_err());

        let mut boundary = ice_payload(base.to_string());
        boundary.sdp_mid = Some("x".repeat(MAX_REMOTE_ICE_MID_BYTES));
        boundary.sdp_m_line_index = Some(255);
        assert!(validated_remote_ice_candidate(Some(boundary)).is_ok());

        let mut mixed_payload = ice_payload(base.to_string());
        mixed_payload.sdp = Some("v=0".to_string());
        assert!(validated_remote_ice_candidate(Some(mixed_payload)).is_err());
    }

    #[test]
    fn remote_ice_tracker_deduplicates_exactly_before_enforcing_count() {
        let mut seen = std::collections::HashSet::new();
        let mut first = None;
        for index in 0..MAX_REMOTE_ICE_CANDIDATES {
            let key = RemoteIceCandidateKey {
                candidate: format!("candidate:{index} 1 udp 2130706431 192.0.2.1 5000 typ host"),
                sdp_mid: Some("0".to_string()),
                sdp_mline_index: 0,
            };
            assert_eq!(should_apply_remote_ice_candidate(&seen, &key), Ok(true));
            first.get_or_insert_with(|| key.clone());
            seen.insert(key);
        }
        assert_eq!(
            should_apply_remote_ice_candidate(&seen, first.as_ref().unwrap()),
            Ok(false)
        );
        let overflow = RemoteIceCandidateKey {
            candidate: "candidate:overflow 1 udp 2130706431 192.0.2.1 5000 typ host".to_string(),
            sdp_mid: Some("0".to_string()),
            sdp_mline_index: 0,
        };
        assert!(should_apply_remote_ice_candidate(&seen, &overflow).is_err());
    }

    #[test]
    fn remote_sdp_requires_unique_media_mids_dtls_and_ice_credentials() {
        let accepted =
            validated_remote_sdp_payload(Some(WebRtcSignalingPayload::sdp(minimal_sdp()))).unwrap();
        assert_eq!(accepted.media_sections[0].mid, "0");

        for invalid in [
            minimal_sdp().replace("a=fingerprint:sha-256", "a=x-fingerprint:sha-256"),
            minimal_sdp().replace("a=ice-ufrag:u\n", ""),
            minimal_sdp().replace("a=ice-pwd:p\n", ""),
            format!(
                "{}m=application 9 UDP/DTLS/SCTP webrtc-datachannel\na=mid:0\n",
                minimal_sdp()
            ),
        ] {
            assert!(validate_remote_signaling_sdp(&invalid).is_err());
        }
    }

    #[test]
    fn remote_sdp_transition_enforces_role_idempotency_and_conflicts() {
        let offer = WebRtcSignalingPayload::sdp(minimal_sdp());
        let accepted = match validated_remote_sdp_transition(
            WebRtcRole::Answerer,
            WebRtcSignalingType::Offer,
            Some(offer.clone()),
            None,
        )
        .expect("answerer accepts the first offer")
        {
            RemoteSdpTransition::Apply(sdp) => sdp,
            RemoteSdpTransition::IgnoreExactDuplicate | RemoteSdpTransition::Candidates(_) => {
                panic!("first SDP must be applied")
            }
        };
        assert!(matches!(
            validated_remote_sdp_transition(
                WebRtcRole::Answerer,
                WebRtcSignalingType::Offer,
                Some(offer),
                Some(&accepted),
            ),
            Ok(RemoteSdpTransition::IgnoreExactDuplicate)
        ));
        assert!(
            validated_remote_sdp_transition(
                WebRtcRole::Offerer,
                WebRtcSignalingType::Offer,
                Some(WebRtcSignalingPayload::sdp(minimal_sdp())),
                None,
            )
            .is_err()
        );
        assert!(
            validated_remote_sdp_transition(
                WebRtcRole::Answerer,
                WebRtcSignalingType::Answer,
                Some(WebRtcSignalingPayload::sdp(minimal_sdp())),
                None,
            )
            .is_err()
        );

        let conflicting = minimal_sdp().replace("a=mid:0\n", "a=mid:0\na=setup:actpass\n");
        assert!(
            validated_remote_sdp_transition(
                WebRtcRole::Answerer,
                WebRtcSignalingType::Offer,
                Some(WebRtcSignalingPayload::sdp(conflicting)),
                Some(&accepted),
            )
            .is_err()
        );

        assert!(matches!(
            validated_remote_sdp_transition(
                WebRtcRole::Offerer,
                WebRtcSignalingType::Answer,
                Some(WebRtcSignalingPayload::sdp(minimal_sdp())),
                None,
            ),
            Ok(RemoteSdpTransition::Apply(_))
        ));
    }

    #[test]
    fn gathered_sdp_candidates_do_not_restart_an_accepted_description() {
        let initial = minimal_sdp();
        let accepted =
            validated_remote_sdp_payload(Some(WebRtcSignalingPayload::sdp(initial.clone())))
                .unwrap();
        let gathered = format!(
            "{initial}a=candidate:1 1 udp 2130706431 192.0.2.1 5000 typ host\na=end-of-candidates\n"
        );
        assert!(
            validated_remote_sdp_transition(
                WebRtcRole::Offerer,
                WebRtcSignalingType::Answer,
                Some(WebRtcSignalingPayload::sdp(gathered)),
                Some(&accepted),
            )
            .is_ok(),
            "the same answer enriched with gathered ICE candidates must remain usable"
        );
    }

    #[test]
    fn gathered_sdp_cannot_change_identity_generation_or_media() {
        let initial = minimal_sdp();
        let accepted =
            validated_remote_sdp_payload(Some(WebRtcSignalingPayload::sdp(initial.clone())))
                .unwrap();
        for (old, new) in [
            ("o=-", "o=new-origin"),
            ("ice-ufrag:u", "ice-ufrag:v"),
            ("ice-pwd:p", "ice-pwd:q"),
            ("AA:AA", "BB:BB"),
            ("a=mid:0", "a=mid:1"),
            ("webrtc-datachannel", "different-protocol"),
        ] {
            let changed = format!(
                "{}a=candidate:1 1 udp 1 192.0.2.1 5000 typ host\n",
                initial.replace(old, new)
            );
            assert!(
                validated_remote_sdp_transition(
                    WebRtcRole::Offerer,
                    WebRtcSignalingType::Answer,
                    Some(WebRtcSignalingPayload::sdp(changed)),
                    Some(&accepted)
                )
                .is_err(),
                "accepted changed {old}"
            );
        }
    }

    #[test]
    fn gathered_sdp_shares_the_session_candidate_budget_and_deduplicates() {
        let initial = minimal_sdp();
        let gathered = format!(
            "{initial}a=candidate:1 1 udp 1 192.0.2.1 5000 typ host\na=candidate:1 1 udp 1 192.0.2.1 5000 typ host\n"
        );
        let description =
            validated_remote_sdp_payload(Some(WebRtcSignalingPayload::sdp(gathered))).unwrap();
        let mut seen = std::collections::HashSet::new();
        let additions = super::additional_sdp_candidates(&description, &seen).unwrap();
        assert_eq!(additions.len(), 1);
        assert_eq!(additions[0].sdp_mid.as_deref(), Some("0"));
        assert_eq!(additions[0].sdp_mline_index, 0);
        seen.extend(additions);
        assert!(
            super::additional_sdp_candidates(&description, &seen)
                .unwrap()
                .is_empty()
        );
        for index in 1..super::MAX_REMOTE_ICE_CANDIDATES {
            seen.insert(super::RemoteIceCandidateKey {
                candidate: format!("candidate:{index} 1 udp 1 192.0.2.2 5001 typ host"),
                sdp_mid: Some("0".into()),
                sdp_mline_index: 0,
            });
        }
        let extra = validated_remote_sdp_payload(Some(WebRtcSignalingPayload::sdp(format!(
            "{initial}a=candidate:new 1 udp 1 192.0.2.3 5002 typ host\n"
        ))))
        .unwrap();
        assert!(super::additional_sdp_candidates(&extra, &seen).is_err());
    }

    #[test]
    fn remote_ice_is_bound_to_the_accepted_sdp_media_section() {
        let accepted =
            validated_remote_sdp_payload(Some(WebRtcSignalingPayload::sdp(minimal_sdp()))).unwrap();
        let exact = RemoteIceCandidateKey {
            candidate: "candidate:1 1 udp 1 192.0.2.1 5000 typ host".to_string(),
            sdp_mid: Some("0".to_string()),
            sdp_mline_index: 0,
        };
        assert_eq!(accepted.validate_candidate(&exact), Ok(()));

        let wrong_mid = RemoteIceCandidateKey {
            sdp_mid: Some("other".to_string()),
            ..exact.clone()
        };
        assert!(accepted.validate_candidate(&wrong_mid).is_err());
        let wrong_index = RemoteIceCandidateKey {
            sdp_mline_index: 1,
            ..exact
        };
        assert!(accepted.validate_candidate(&wrong_index).is_err());
    }

    #[test]
    fn canonical_pqc_election_device_id_matches_apple_rules() {
        assert_eq!(
            canonical_pqc_rekey_election_device_id(Some("  Device-01  ")).as_deref(),
            Some("device-01")
        );
        assert_eq!(
            canonical_pqc_rekey_election_device_id(Some("webrtc-temp")),
            None
        );
        assert_eq!(canonical_pqc_rekey_election_device_id(Some("   ")), None);
        assert_eq!(canonical_pqc_rekey_election_device_id(None), None);
    }

    #[test]
    fn pqc_rekey_election_prefers_lexicographically_smaller_device_id() {
        assert_eq!(
            should_initiate_pqc_rekey(Some("alpha"), Some("beta")),
            Some(true)
        );
        assert_eq!(
            should_initiate_pqc_rekey(Some("beta"), Some("alpha")),
            Some(false)
        );
        assert_eq!(
            should_initiate_pqc_rekey(Some("webrtc-alpha"), Some("beta")),
            None
        );
        assert_eq!(
            should_initiate_pqc_rekey(Some("alpha"), Some("alpha")),
            None
        );
    }

    #[test]
    fn peer_hint_lookup_propagates_trust_store_failure() {
        let error =
            peer_fingerprint_hint_with_loader("peer-1", SignatureAlgorithm::Ed25519, || {
                Err(TrustError::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "trust store blocked",
                )))
            })
            .expect_err("trust store failure must not become an absent peer hint");

        assert!(
            matches!(error, P2PError::TrustStore(message) if message.contains("trust store blocked"))
        );
    }

    #[test]
    fn outbound_queue_rejects_empty_and_oversized_payloads() {
        let (queue, _receiver) = outbound_queue(2, 16, 8);
        assert_eq!(
            queue.try_send(Vec::new(), AppSecurePacketType::AppControl),
            Err(OutboundAppQueueError::Empty)
        );
        assert_eq!(
            queue.try_send(vec![0; 9], AppSecurePacketType::AppControl),
            Err(OutboundAppQueueError::Oversize {
                actual: 9,
                maximum: 8,
            })
        );
    }

    #[test]
    fn outbound_queue_distinguishes_full_and_closed() {
        let (queue, receiver) = outbound_queue(1, 16, 8);
        queue
            .try_send(vec![1], AppSecurePacketType::AppControl)
            .unwrap();
        assert_eq!(
            queue.try_send(vec![2], AppSecurePacketType::AppControl),
            Err(OutboundAppQueueError::QueueFull)
        );
        drop(receiver);
        assert_eq!(
            queue.try_send(vec![3], AppSecurePacketType::AppControl),
            Err(OutboundAppQueueError::QueueClosed)
        );
    }

    #[test]
    fn outbound_queue_distinguishes_exhausted_and_closed_byte_budget() {
        let (queue, _receiver) = outbound_queue(2, 3, 3);
        queue
            .try_send(vec![1, 2], AppSecurePacketType::AppControl)
            .unwrap();
        assert_eq!(
            queue.try_send(vec![3, 4], AppSecurePacketType::AppControl),
            Err(OutboundAppQueueError::RetainedByteBudgetExhausted)
        );

        let (closed_queue, _receiver) = outbound_queue(1, 3, 3);
        closed_queue.retained_byte_budget.close();
        assert_eq!(
            closed_queue.try_send(vec![1], AppSecurePacketType::AppControl),
            Err(OutboundAppQueueError::RetainedByteBudgetClosed)
        );
    }

    #[tokio::test]
    async fn outbound_byte_budget_is_released_with_dequeued_payload() {
        let (queue, mut receiver) = outbound_queue(2, 2, 2);
        queue
            .try_send(vec![1, 2], AppSecurePacketType::AppControl)
            .unwrap();
        assert_eq!(
            queue.try_send(vec![3], AppSecurePacketType::AppControl),
            Err(OutboundAppQueueError::RetainedByteBudgetExhausted)
        );
        drop(receiver.recv().await.unwrap());
        queue
            .try_send(vec![3], AppSecurePacketType::AppControl)
            .unwrap();
    }
}
