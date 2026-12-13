//! Plain TCP control channel compatible with macOS/iOS "SkyBridge control endpoint".
//!
//! Wire contract (mirrors macOS/iOS Pro release control channel):
//! - 4-byte big-endian length prefix framing (`p2p::framing`)
//! - Pre-handshake: raw handshake frames (`HandshakeMessage` encoding)
//! - Post-handshake: AES-GCM encrypted payloads (`EncryptedData` bytes, empty AAD)
//! - Business payloads: `AppMessage` JSON and/or `BusinessEnvelope` binary.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::Instant;

use rand::RngExt;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tracing::warn;

use crate::crypto::signature::SignatureAlgorithm;
use crate::crypto::suite::{CryptoSuite, CryptoSuiteId};
#[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
use crate::media::playback::{Channel as AudioChannel, PlaybackHost};
use crate::p2p::admission::{InboundAdmissionError, InboundFramePhase, InboundRetainedBytesLease};
use crate::p2p::signed_kem_refresh::{
    diagnostic_failure, make_signed_kem_refresh_response, verify_signed_kem_refresh_response,
};
use crate::p2p::soa::{OutgoingAttempt, PeerSessionArbiter, RegisterDecision, SoaExtension};
use crate::p2p::{
    AppMessage, BusinessEnvelope, BusinessEnvelopeKind, ConnectionSecurityPolicy,
    ConnectionSecurityPolicyPublisher, CrossNetworkChannel, CrossNetworkInbound,
    InboundAdmissionLease, InboundAdmissionStage, InboundWorkAdmissionController, KemPublicKeyInfo,
    LocalIdentity, P2PError, PairingApprovalDecision, PairingIdentityExchangePayload, SessionKeys,
    SwiftDateSeconds, TrustStore, encode_frame_with_limit, enforce_inbound_trust_policy,
    enforce_outbound_trust_policy,
};
use crate::remote::supported_remote_video_formats;
use crate::transfer::{TransferKeyLease, TransferKeyStore};

#[cfg(test)]
use crate::p2p::{ConnectionTrustPolicy, HandshakePolicy};

/// Default maximum application frame size on the control channel (16 MiB).
pub const DEFAULT_MAX_CONTROL_FRAME_SIZE: usize = 16 * 1024 * 1024;
const MAX_TCP_OUTBOUND_QUEUED_PAYLOADS: usize = 64;
const MAX_TCP_PENDING_AUTHORIZATION_PAYLOADS: usize = 64;
const MAX_TCP_OUTBOUND_RETAINED_BYTES: usize = 16 * 1024 * 1024;
// FrameDecoder may retain up to roughly twice its previous high-water mark
// when Vec grows. Four additional frame-sized reservations cover the socket
// frame, decoded payload, EncryptedData ciphertext clone, and AEAD plaintext
// while processing.
const TCP_DECODER_RETAINED_BYTE_MULTIPLIER: usize = 2;
const TCP_TRANSIENT_RETAINED_BYTE_MULTIPLIER: usize = 4;
const TCP_TASK_SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const TCP_OUTBOUND_ACTIVATION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const TCP_REKEY_CONSUMER_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

struct BufferedTcpAppPayload {
    bytes: Vec<u8>,
    _retained_byte_permit: OwnedSemaphorePermit,
}

/// Events emitted by [`TcpControlService`].
pub enum TcpControlEvent {
    /// The listener has bound its authoritative local address.
    Listening {
        /// Actual bound address, including an assigned ephemeral port.
        bind: SocketAddr,
    },
    /// An inbound socket passed policy and resource admission.
    IncomingAccepted {
        /// Remote TCP endpoint.
        peer_addr: Option<SocketAddr>,
        /// Locally generated connection identifier.
        connection_id: String,
    },
    /// An outbound TCP socket connected and its handshake task was created.
    OutgoingConnected {
        /// Remote TCP endpoint.
        peer_addr: Option<SocketAddr>,
        /// Locally generated connection identifier.
        connection_id: String,
    },
    /// The initial authenticated handshake established transport keys.
    HandshakeEstablished {
        /// Remote TCP endpoint.
        peer_addr: Option<SocketAddr>,
        /// Locally generated connection identifier.
        connection_id: String,
        /// Authenticated peer device identifier when the peer supplied one.
        peer_device_id: Option<String>,
        /// Full authenticated signing identity when available.
        peer_identity: Option<crate::p2p::PeerIdentity>,
        /// Negotiated cryptographic suite.
        suite: CryptoSuiteId,
        /// Directional keys for authenticated application consumers.
        session_keys: Box<SessionKeys>,
        /// Whether this process initiated the transport handshake.
        initiated_locally: bool,
        /// Whether an exact persistent authority already authorized the peer.
        persistently_trusted: bool,
    },
    /// A post-handshake PQC rekey committed and awaits consumer activation.
    RekeyCommitted {
        /// Remote TCP endpoint.
        peer_addr: Option<SocketAddr>,
        /// Locally generated connection identifier.
        connection_id: String,
        /// Authenticated peer device identifier when available.
        peer_device_id: Option<String>,
        /// Exact authority that authenticated the new key epoch.
        peer_identity: crate::p2p::PeerIdentity,
        /// Suite selected for the committed epoch.
        suite: CryptoSuiteId,
        /// Directional keys for the committed epoch.
        session_keys: Box<SessionKeys>,
        /// One-shot acknowledgement that downstream consumers installed the new epoch.
        consumer_ready_tx: tokio::sync::oneshot::Sender<Result<(), String>>,
    },
    /// A signed candidate reached the wire. This display cannot authorize trust.
    IdentityBindingCode {
        /// A read-only, transaction-scoped comparison.
        preview: PairingCodePreview,
    },
    /// A signed LAN identity transaction requires an independent comparison.
    /// This can grant a signing pin only and carries no session keys.
    IdentityBindingApprovalRequired {
        /// The exact, verified identity transcript for the six-digit prompt.
        pairing: crate::p2p::ValidatedPairingIdentity,
        /// Only the binding owner may consume the result.
        decision_tx: tokio::sync::oneshot::Sender<PairingApprovalDecision>,
    },
    /// An authenticated but unknown peer requires local SAS approval.
    PairingApprovalRequired {
        /// Remote TCP endpoint.
        peer_addr: Option<SocketAddr>,
        /// Locally generated connection identifier.
        connection_id: String,
        /// Transcript-bound pairing candidate presented to the operator.
        pairing: crate::p2p::ValidatedPairingIdentity,
        /// Exact one-shot decision channel owned by this connection.
        decision_tx: tokio::sync::oneshot::Sender<PairingApprovalDecision>,
    },
    /// The session became authorized after Finished, either by confirmation
    /// or by binding the encrypted identity to an existing signer pin.
    PersistentTrustApproved {
        /// Remote TCP endpoint.
        peer_addr: Option<SocketAddr>,
        /// Locally generated connection identifier.
        connection_id: String,
        /// Authenticated peer device identifier when available.
        peer_device_id: Option<String>,
        /// Full authenticated signing identity when available.
        peer_identity: Option<crate::p2p::PeerIdentity>,
        /// Negotiated cryptographic suite.
        suite: CryptoSuiteId,
        /// Directional keys now authorized for application consumers.
        session_keys: Box<SessionKeys>,
        /// Whether this process initiated the transport handshake.
        initiated_locally: bool,
        /// Whether the peer is now protected by an exact persistent authority.
        persistently_trusted: bool,
    },
    /// One authenticated remote-desktop business frame was received.
    RemoteDesktopFrame {
        /// Remote TCP endpoint.
        peer_addr: Option<SocketAddr>,
        /// Locally generated connection identifier.
        connection_id: String,
        /// Authenticated peer device identifier when available.
        peer_device_id: Option<String>,
        /// Sender-provided monotonic media timestamp in nanoseconds.
        timestamp_ns: u64,
        /// Encoded remote-desktop frame payload.
        payload: Vec<u8>,
    },
    /// The connection task reached an orderly terminal state.
    Disconnected {
        /// Remote TCP endpoint.
        peer_addr: Option<SocketAddr>,
        /// Locally generated connection identifier.
        connection_id: String,
    },
    /// The connection task failed closed.
    Failed {
        /// Remote TCP endpoint.
        peer_addr: Option<SocketAddr>,
        /// Locally generated connection identifier.
        connection_id: String,
        /// Redacted terminal error suitable for application diagnostics.
        error: String,
    },
}

impl std::fmt::Debug for TcpControlEvent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Listening { bind } => formatter
                .debug_struct("TcpControlEvent::Listening")
                .field("bind", bind)
                .finish(),
            Self::IncomingAccepted { peer_addr, .. } => formatter
                .debug_struct("TcpControlEvent::IncomingAccepted")
                .field("peer_addr", peer_addr)
                .finish_non_exhaustive(),
            Self::OutgoingConnected { peer_addr, .. } => formatter
                .debug_struct("TcpControlEvent::OutgoingConnected")
                .field("peer_addr", peer_addr)
                .finish_non_exhaustive(),
            Self::HandshakeEstablished {
                peer_addr,
                suite,
                initiated_locally,
                persistently_trusted,
                ..
            } => formatter
                .debug_struct("TcpControlEvent::HandshakeEstablished")
                .field("peer_addr", peer_addr)
                .field("suite", suite)
                .field("initiated_locally", initiated_locally)
                .field("persistently_trusted", persistently_trusted)
                .finish_non_exhaustive(),
            Self::RekeyCommitted {
                peer_addr, suite, ..
            } => formatter
                .debug_struct("TcpControlEvent::RekeyCommitted")
                .field("peer_addr", peer_addr)
                .field("suite", suite)
                .finish_non_exhaustive(),
            Self::IdentityBindingCode { .. } => formatter
                .debug_struct("TcpControlEvent::IdentityBindingCode")
                .finish_non_exhaustive(),
            Self::IdentityBindingApprovalRequired { .. } => formatter
                .debug_struct("TcpControlEvent::IdentityBindingApprovalRequired")
                .finish_non_exhaustive(),
            Self::PairingApprovalRequired { peer_addr, .. } => formatter
                .debug_struct("TcpControlEvent::PairingApprovalRequired")
                .field("peer_addr", peer_addr)
                .field("pairing", &"[REDACTED]")
                .finish_non_exhaustive(),
            Self::PersistentTrustApproved {
                peer_addr,
                suite,
                initiated_locally,
                persistently_trusted,
                ..
            } => formatter
                .debug_struct("TcpControlEvent::PersistentTrustApproved")
                .field("peer_addr", peer_addr)
                .field("suite", suite)
                .field("initiated_locally", initiated_locally)
                .field("persistently_trusted", persistently_trusted)
                .finish_non_exhaustive(),
            Self::RemoteDesktopFrame {
                peer_addr,
                timestamp_ns,
                payload,
                ..
            } => formatter
                .debug_struct("TcpControlEvent::RemoteDesktopFrame")
                .field("peer_addr", peer_addr)
                .field("timestamp_ns", timestamp_ns)
                .field("payload_bytes", &payload.len())
                .finish_non_exhaustive(),
            Self::Disconnected { peer_addr, .. } => formatter
                .debug_struct("TcpControlEvent::Disconnected")
                .field("peer_addr", peer_addr)
                .finish_non_exhaustive(),
            Self::Failed { peer_addr, .. } => formatter
                .debug_struct("TcpControlEvent::Failed")
                .field("peer_addr", peer_addr)
                .finish_non_exhaustive(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingPairingAuthority {
    device_id: String,
    signing_algorithm: SignatureAlgorithm,
    fingerprint: String,
    kem_public_keys: Vec<(u16, Vec<u8>)>,
}

impl From<&crate::p2p::ValidatedPairingIdentity> for PendingPairingAuthority {
    fn from(pairing: &crate::p2p::ValidatedPairingIdentity) -> Self {
        let mut kem_public_keys = pairing
            .kem_public_keys()
            .iter()
            .map(|(suite, key)| (suite.wire_id(), key.clone()))
            .collect::<Vec<_>>();
        kem_public_keys.sort_unstable_by_key(|(suite, _)| *suite);
        Self {
            device_id: pairing.peer().device_id.clone(),
            signing_algorithm: pairing.peer().signing_algorithm,
            fingerprint: pairing.peer().public_key_fingerprint.clone(),
            kem_public_keys,
        }
    }
}

#[cfg(all(test, target_os = "linux", feature = "audio", feature = "webrtc"))]
mod audio_tests;
mod desktop;
#[cfg(target_os = "linux")]
pub use desktop::{DesktopInvitation, DesktopViewerCommand, SharedDesktop};
pub use desktop::{DesktopNotification, DesktopPacket, PairedDesktop};
mod identity_binding;
pub use identity_binding::PairingCodePreview;
mod lan_direct;
pub use lan_direct::{LanDirectError, LanDirectOption, LanDirectPublication};

type TcpControlCallback = Arc<dyn Fn(TcpControlEvent) + Send + Sync>;

/// Owns the TCP control accept loop and aborts it when the application shuts down.
pub struct TcpControlListenerHandle {
    publication: Option<Arc<LanDirectPublication>>,
    local_addr: SocketAddr,
    task: Option<JoinHandle<()>>,
    shutdown: watch::Sender<bool>,
}

impl TcpControlListenerHandle {
    /// Read-only view of the original listener. It cannot prolong or restart reception.
    pub fn lan_publication(&self) -> Option<Arc<LanDirectPublication>> {
        self.publication.clone()
    }

    /// Actual address bound by the listener. This is authoritative when port zero was requested.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stop accepting new control connections.
    pub fn abort(&self) {
        self.shutdown.send_replace(true);
    }

    /// Stop accepting, cancel every owned inbound connection, and wait for
    /// their tasks to finish.
    pub async fn shutdown(mut self) -> Result<(), P2PError> {
        self.shutdown.send_replace(true);
        if let Some(task) = self.task.as_mut() {
            match tokio::time::timeout(TCP_TASK_SHUTDOWN_TIMEOUT, &mut *task).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) if error.is_cancelled() => {}
                Ok(Err(error)) => {
                    return Err(P2PError::ConnectionFailed(format!(
                        "TCP listener shutdown task failed: {error}"
                    )));
                }
                Err(_) => {
                    task.abort();
                    let abort_result = (&mut *task).await;
                    return match abort_result {
                        Err(error) if error.is_cancelled() => Err(P2PError::ConnectionFailed(
                            "TCP listener ignored shutdown until the deadline".to_string(),
                        )),
                        Ok(()) => Err(P2PError::ConnectionFailed(
                            "TCP listener returned only after forced abort".to_string(),
                        )),
                        Err(error) => Err(P2PError::ConnectionFailed(format!(
                            "TCP listener abort failed: {error}"
                        ))),
                    };
                }
            }
        }
        self.task.take();
        Ok(())
    }
}

impl Drop for TcpControlListenerHandle {
    fn drop(&mut self) {
        self.shutdown.send_replace(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

struct TcpControlConnectionOwner {
    shutdown: watch::Sender<bool>,
    activation: watch::Sender<bool>,
    activated: AtomicBool,
    close_started: AtomicBool,
    close_result: watch::Sender<Option<Result<(), String>>>,
    task: StdMutex<Option<JoinHandle<()>>>,
    finished: Arc<AtomicBool>,
}

struct TcpControlTaskFinished(Arc<AtomicBool>);

impl Drop for TcpControlTaskFinished {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

impl TcpControlConnectionOwner {
    async fn close(&self) -> Result<(), P2PError> {
        self.shutdown.send_replace(true);
        let mut result = self.close_result.subscribe();
        if self
            .close_started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            let task = self
                .task
                .lock()
                .map_err(|_| {
                    P2PError::ConnectionFailed("TCP connection task owner was poisoned".to_string())
                })?
                .take();
            let result_sender = self.close_result.clone();
            tokio::spawn(async move {
                let outcome = match task {
                    Some(mut task) => {
                        match tokio::time::timeout(TCP_TASK_SHUTDOWN_TIMEOUT, &mut task).await {
                            Ok(Ok(())) => Ok(()),
                            Ok(Err(error)) if error.is_cancelled() => Ok(()),
                            Ok(Err(error)) => {
                                Err(format!("TCP connection shutdown task failed: {error}"))
                            }
                            Err(_) => {
                                task.abort();
                                match task.await {
                                    Ok(()) | Err(_) => {
                                        Err("TCP connection ignored shutdown until the deadline"
                                            .to_string())
                                    }
                                }
                            }
                        }
                    }
                    None => Ok(()),
                };
                result_sender.send_replace(Some(outcome));
            });
        }

        loop {
            if let Some(outcome) = result.borrow_and_update().clone() {
                return outcome.map_err(P2PError::ConnectionFailed);
            }
            result.changed().await.map_err(|_| {
                P2PError::ConnectionFailed(
                    "TCP connection shutdown coordinator stopped before completion".to_string(),
                )
            })?;
        }
    }
}

impl Drop for TcpControlConnectionOwner {
    fn drop(&mut self) {
        self.shutdown.send_replace(true);
        let mut task = match self.task.lock() {
            Ok(task) => task,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(task) = task.take() {
            task.abort();
        }
    }
}

/// A prepared outbound TCP control connection that has not started its
/// protocol task yet.
///
/// Call [`Self::activate`] only after the caller has registered the connection
/// in its external ownership and lifecycle state. Dropping this value cancels
/// the prepared connection without emitting protocol events.
pub struct PreparedTcpControlHandle {
    handle: TcpControlHandle,
}

impl PreparedTcpControlHandle {
    /// Locally generated identifier of the prepared connection task.
    pub fn connection_id(&self) -> &str {
        &self.handle.connection_id
    }

    /// Remote endpoint associated with the prepared connection.
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.handle.peer_addr
    }

    /// Clone the exact task owner so a caller can register shutdown ownership
    /// before activating the protocol task.
    pub fn task_handle(&self) -> TcpControlTaskHandle {
        self.handle.task_handle()
    }

    /// Consume the prepared state and start the owned protocol task.
    pub fn activate(self) -> Result<TcpControlHandle, P2PError> {
        self.handle.activate_prepared()?;
        Ok(self.handle)
    }
}

/// Exact lifecycle owner for one TCP control task.
///
/// This handle deliberately exposes shutdown and completion state without an
/// application-payload sender, so callers can register ownership while a
/// [`PreparedTcpControlHandle`] is still dormant.
#[derive(Clone)]
pub struct TcpControlTaskHandle {
    /// Locally generated identifier of the owned connection task.
    pub connection_id: String,
    /// Remote endpoint associated with the connection.
    pub peer_addr: Option<SocketAddr>,
    _app_send: mpsc::Sender<BufferedTcpAppPayload>,
    owner: Arc<TcpControlConnectionOwner>,
}

impl TcpControlTaskHandle {
    /// Close the exact connection task and wait for its terminal callback.
    pub async fn close(&self) -> Result<(), P2PError> {
        self.owner.close().await
    }

    /// Whether the owned connection task has reached its terminal state.
    pub fn is_finished(&self) -> bool {
        self.owner.finished.load(Ordering::Acquire)
    }
}

/// A running TCP control connection handle (post-handshake app payload sender).
#[derive(Clone)]
pub struct TcpControlHandle {
    /// Locally generated identifier of the owned connection task.
    pub connection_id: String,
    /// Remote endpoint associated with the connection.
    pub peer_addr: Option<SocketAddr>,
    app_send: mpsc::Sender<BufferedTcpAppPayload>,
    retained_byte_budget: Arc<Semaphore>,
    max_frame_size: usize,
    owner: Arc<TcpControlConnectionOwner>,
}

impl TcpControlHandle {
    /// Clone the exact lifecycle owner without cloning the payload sender.
    pub fn task_handle(&self) -> TcpControlTaskHandle {
        TcpControlTaskHandle {
            connection_id: self.connection_id.clone(),
            peer_addr: self.peer_addr,
            _app_send: self.app_send.clone(),
            owner: Arc::clone(&self.owner),
        }
    }

    fn activate_prepared(&self) -> Result<(), P2PError> {
        if self.is_finished() {
            return Err(P2PError::ConnectionFailed(
                "TCP connection ended before activation".to_string(),
            ));
        }
        self.owner
            .activated
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .map_err(|_| {
                P2PError::InvalidMessage(
                    "TCP outbound connection was activated more than once".to_string(),
                )
            })?;
        if self.owner.activation.send(true).is_err() {
            self.owner.activated.store(false, Ordering::Release);
            return Err(P2PError::ConnectionFailed(
                "TCP connection task ended before activation".to_string(),
            ));
        }
        Ok(())
    }

    /// Close the exact connection task and wait for its terminal callback.
    pub async fn close(&self) -> Result<(), P2PError> {
        self.task_handle().close().await
    }

    /// Whether the owned connection task has already reached its terminal state.
    pub fn is_finished(&self) -> bool {
        self.task_handle().is_finished()
    }
    /// Send an application plaintext payload (will be encrypted + framed by the connection task).
    pub fn send_app_payload(&self, data: Vec<u8>) -> Result<(), P2PError> {
        if !self.owner.activated.load(Ordering::Acquire) {
            return Err(P2PError::InvalidMessage(
                "TCP connection is not activated".to_string(),
            ));
        }
        validate_tcp_outbound_app_payload(data.len(), self.max_frame_size)?;
        let permits = u32::try_from(data.len()).map_err(|_| {
            P2PError::InvalidMessage("TCP control app payload is too large".to_string())
        })?;
        let permit = Arc::clone(&self.retained_byte_budget)
            .try_acquire_many_owned(permits)
            .map_err(|error| match error {
                tokio::sync::TryAcquireError::Closed => P2PError::ChannelClosed,
                tokio::sync::TryAcquireError::NoPermits => P2PError::ResourceLimit(
                    "TCP control outbound retained-byte budget is exhausted".to_string(),
                ),
            })?;
        let payload = BufferedTcpAppPayload {
            bytes: data,
            _retained_byte_permit: permit,
        };
        self.app_send
            .try_send(payload)
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => {
                    P2PError::ResourceLimit("TCP control outbound queue is full".to_string())
                }
                mpsc::error::TrySendError::Closed(_) => P2PError::ChannelClosed,
            })
    }

    /// Send an `AppMessage` over the encrypted channel.
    pub fn send_app_message(&self, msg: &AppMessage) -> Result<(), P2PError> {
        let data = serde_json::to_vec(msg)
            .map_err(|e| P2PError::Protocol(format!("encode AppMessage: {}", e)))?;
        self.send_app_payload(data)
    }

    /// Send a remote desktop business envelope.
    pub fn send_remote_desktop_frame(
        &self,
        timestamp_ns: u64,
        payload: Vec<u8>,
    ) -> Result<(), P2PError> {
        let business_header_bytes = BusinessEnvelope::remote_desktop_frame(0, Vec::new())
            .encode()
            .len();
        let plaintext_bytes = business_header_bytes
            .checked_add(payload.len())
            .ok_or_else(|| {
                P2PError::InvalidMessage("TCP remote desktop envelope length overflow".to_string())
            })?;
        validate_tcp_outbound_app_payload(plaintext_bytes, self.max_frame_size)?;
        let env = BusinessEnvelope::remote_desktop_frame(timestamp_ns, payload);
        self.send_app_payload(env.encode())
    }
}

fn tcp_encrypted_wire_frame_bytes(plaintext_bytes: usize) -> Result<usize, P2PError> {
    let mut aead_wire_overhead = None;
    for suite in CryptoSuite::all() {
        let overhead = suite
            .aead
            .nonce_size()
            .checked_add(suite.aead.tag_size())
            .ok_or_else(|| P2PError::Protocol("TCP AEAD wire overhead overflow".to_string()))?;
        match aead_wire_overhead {
            Some(expected) if expected != overhead => {
                return Err(P2PError::Protocol(
                    "TCP pre-auth queue cannot determine one exact AEAD wire overhead across supported suites"
                        .to_string(),
                ));
            }
            Some(_) => {}
            None => aead_wire_overhead = Some(overhead),
        }
    }
    let aead_wire_overhead = aead_wire_overhead.ok_or_else(|| {
        P2PError::Protocol("TCP has no supported AEAD suite for wire sizing".to_string())
    })?;
    let traffic_padding_header_bytes = b"SBP2"
        .len()
        .checked_add(std::mem::size_of::<u32>())
        .ok_or_else(|| P2PError::Protocol("TCP SBP2 header length overflow".to_string()))?;
    plaintext_bytes
        .checked_add(aead_wire_overhead)
        .and_then(|bytes| bytes.checked_add(traffic_padding_header_bytes))
        .and_then(|bytes| bytes.checked_add(std::mem::size_of::<u32>()))
        .ok_or_else(|| P2PError::InvalidMessage("TCP wire frame length overflow".to_string()))
}

fn validate_tcp_outbound_app_payload(
    plaintext_bytes: usize,
    max_frame_size: usize,
) -> Result<(), P2PError> {
    if plaintext_bytes == 0 {
        return Err(P2PError::InvalidMessage(
            "TCP control app payload is empty".to_string(),
        ));
    }
    if plaintext_bytes > MAX_TCP_OUTBOUND_RETAINED_BYTES {
        return Err(P2PError::InvalidMessage(
            "TCP control app payload exceeds retained-byte budget".to_string(),
        ));
    }
    let actual_wire_bytes = tcp_encrypted_wire_frame_bytes(plaintext_bytes)?;
    let maximum_wire_bytes = max_frame_size
        .checked_add(std::mem::size_of::<u32>())
        .ok_or_else(|| P2PError::InvalidMessage("TCP wire maximum overflow".to_string()))?;
    if actual_wire_bytes > maximum_wire_bytes {
        return Err(P2PError::InvalidMessage(format!(
            "TCP encrypted wire frame length {actual_wire_bytes} exceeds maximum {maximum_wire_bytes}"
        )));
    }
    Ok(())
}

fn should_poll_tcp_app_queue(authorized: bool, pending_items: usize) -> bool {
    authorized || pending_items < MAX_TCP_PENDING_AUTHORIZATION_PAYLOADS
}

/// TCP control service (listener + outgoing connector).
pub struct TcpControlService {
    #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
    playback: Option<PlaybackHost>,
    identity: LocalIdentity,
    security_policy: ConnectionSecurityPolicyPublisher,
    max_frame_size: usize,
    transfer_keys: Option<Arc<TransferKeyStore>>,
    messages: Option<super::device_text::DeviceMessages>,
    automatic: Option<super::device_text::FollowApproval>,
    inbound_admission: Arc<InboundWorkAdmissionController>,
    callback: Option<TcpControlCallback>,
}

impl TcpControlService {
    /// Construct a service with the supplied handshake policy and default trust admission.
    #[cfg(test)]
    pub(crate) fn new(identity: LocalIdentity, policy: HandshakePolicy) -> Self {
        Self::new_with_policy_publisher(
            identity,
            ConnectionSecurityPolicyPublisher::new(ConnectionSecurityPolicy::new(
                policy,
                ConnectionTrustPolicy::default(),
            )),
        )
    }

    /// Construct a service using the same live security policy as other P2P transports.
    pub fn new_with_policy_publisher(
        identity: LocalIdentity,
        security_policy: ConnectionSecurityPolicyPublisher,
    ) -> Self {
        Self {
            identity,
            security_policy,
            max_frame_size: DEFAULT_MAX_CONTROL_FRAME_SIZE,
            #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
            playback: None,
            transfer_keys: None,
            messages: None,
            automatic: None,
            inbound_admission: Arc::new(InboundWorkAdmissionController::new()),
            callback: None,
        }
    }

    /// Set the authenticated wire-frame limit before starting any connection.
    pub fn set_max_frame_size(&mut self, bytes: usize) -> Result<(), P2PError> {
        if bytes == 0 || bytes > DEFAULT_MAX_CONTROL_FRAME_SIZE {
            return Err(P2PError::InvalidMessage(format!(
                "TCP control frame maximum must be between 1 and {DEFAULT_MAX_CONTROL_FRAME_SIZE} bytes"
            )));
        }
        self.max_frame_size = bytes;
        Ok(())
    }

    /// Bind the application message registry to subsequently created MAIN sessions.
    pub fn set_device_messages(&mut self, messages: super::device_text::DeviceMessages) {
        self.messages = Some(messages);
    }

    /// Install the shared transfer-key store used after exact peer authorization.
    pub fn set_transfer_key_store(&mut self, store: Arc<TransferKeyStore>) {
        self.transfer_keys = Some(store);
    }

    /// Install one explicitly enabled PCM receiver for subsequently created MAIN tasks.
    #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
    pub fn set_playback_host(&mut self, playback: PlaybackHost) {
        self.playback = Some(playback);
    }

    /// Share one inbound work limiter with every listener transport.
    pub fn set_inbound_admission_controller(
        &mut self,
        controller: Arc<InboundWorkAdmissionController>,
    ) {
        self.inbound_admission = controller;
    }

    /// Obtain the owner used to atomically publish policy reloads.
    pub fn policy_publisher(&self) -> ConnectionSecurityPolicyPublisher {
        self.security_policy.clone()
    }

    fn policy_for_new_connection(&self) -> Result<ConnectionSecurityPolicy, P2PError> {
        self.security_policy.policy_for_new_handshake()
    }

    /// Register the synchronous observer for connection lifecycle events.
    pub fn on_event<F>(&mut self, cb: F)
    where
        F: Fn(TcpControlEvent) + Send + Sync + 'static,
    {
        self.callback = Some(Arc::new(cb));
    }

    fn emit(&self, evt: TcpControlEvent) {
        if let Some(cb) = &self.callback {
            cb(evt);
        }
    }

    /// Bind a TCP listener and return an owning handle only after the port is ready.
    pub async fn start_listening_ready(
        &self,
        bind: SocketAddr,
    ) -> Result<TcpControlListenerHandle, P2PError> {
        let listener = TcpListener::bind(bind)
            .await
            .map_err(|e| P2PError::ConnectionFailed(format!("tcp bind failed: {}", e)))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| P2PError::ConnectionFailed(format!("tcp local_addr failed: {}", e)))?;

        self.emit(TcpControlEvent::Listening { bind: local_addr });

        let identity = self.identity.clone();
        let security_policy = self.security_policy.clone();
        let max_frame_size = self.max_frame_size;
        #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
        let playback = self.playback.clone();
        let transfer_keys = self.transfer_keys.clone();
        let messages = self.messages.clone();
        let inbound_admission = Arc::clone(&self.inbound_admission);
        let cb = self.callback.clone();
        let (shutdown, mut shutdown_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            let binding = Arc::new(identity_binding::Responder::new(security_policy.clone()));
            let mut shutdown_channel_open = true;
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let accepted = tokio::select! {
                    biased;
                    changed = shutdown_rx.changed(), if shutdown_channel_open => {
                        match changed {
                            Ok(()) if *shutdown_rx.borrow() => break,
                            Ok(()) => continue,
                            Err(_) => {
                                shutdown_channel_open = false;
                                continue;
                            }
                        }
                    }
                    result = connections.join_next(), if !connections.is_empty() => {
                        if let Some(Err(error)) = result
                            && !error.is_cancelled()
                        {
                            warn!(error = %error, "TCP inbound connection task failed");
                        }
                        continue;
                    }
                    accepted = listener.accept() => accepted,
                };
                let (stream, peer_addr) = match accepted {
                    Ok(value) => value,
                    Err(error) => {
                        warn!(error = %error, "TCP accept failed");
                        break;
                    }
                };
                let connection_id = uuid::Uuid::new_v4().to_string();
                let connection_policy = match security_policy.policy_for_new_handshake() {
                    Ok(policy) => policy,
                    Err(error) => {
                        if let Some(cb) = &cb {
                            cb(TcpControlEvent::Failed {
                                peer_addr: Some(peer_addr),
                                connection_id,
                                error: error.to_string(),
                            });
                        }
                        continue;
                    }
                };
                let admission_lease = match inbound_admission.try_acquire(peer_addr) {
                    Ok(lease) => lease,
                    Err(error) => {
                        if let Some(cb) = &cb {
                            cb(TcpControlEvent::Failed {
                                peer_addr: Some(peer_addr),
                                connection_id,
                                error: error.to_string(),
                            });
                        }
                        continue;
                    }
                };
                if let Some(cb) = &cb {
                    cb(TcpControlEvent::IncomingAccepted {
                        peer_addr: Some(peer_addr),
                        connection_id: connection_id.clone(),
                    });
                }

                let identity = identity.clone();
                let cb = cb.clone();
                #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
                let playback = playback.clone();
                let transfer_keys = transfer_keys.clone();
                let messages = messages.clone();
                let connection_admission = Arc::clone(&inbound_admission);
                let binding = Arc::clone(&binding);
                connections.spawn(async move {
                    let parameters = TcpControlConnectionTaskParams {
                        stream: ControlStream::Network(stream, None),
                        binding: Some(binding),
                        peer_addr: Some(peer_addr),
                        connection_id: connection_id.clone(),
                        role: ConnectionRole::Responder,
                        identity,
                        policy: connection_policy,
                        max_frame_size,
                        #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
                        playback,
                        transfer_keys,
                        messages,
                        automatic: None,
                        callback: cb.clone(),
                        app_rx: None,
                        peer_device_id_hint: None,
                        expected_peer_signing_algorithm_hint: None,
                        expected_peer_fingerprint_hint: None,
                        admission_lease: Some(admission_lease),
                        inbound_admission: connection_admission,
                        shutdown: None,
                    };
                    if let Err(err) = run_tcp_control_connection(parameters).await
                        && let Some(cb) = &cb
                    {
                        cb(TcpControlEvent::Failed {
                            peer_addr: Some(peer_addr),
                            connection_id,
                            error: format!("{}", err),
                        });
                    }
                });
            }
            connections.abort_all();
            while let Some(result) = connections.join_next().await {
                if let Err(error) = result
                    && !error.is_cancelled()
                {
                    warn!(error = %error, "TCP inbound connection shutdown failed");
                }
            }
        });
        let publication = LanDirectPublication::capture(
            self,
            local_addr,
            shutdown.subscribe(),
            task.abort_handle(),
        );
        Ok(TcpControlListenerHandle {
            publication,
            local_addr,
            task: Some(task),
            shutdown,
        })
    }

    /// Connect to a peer over TCP and immediately activate the protocol task.
    pub async fn connect(&self, peer_addr: SocketAddr) -> Result<TcpControlHandle, P2PError> {
        self.prepare_connect(peer_addr).await?.activate()
    }

    /// Connect to a peer over TCP with an optional peer device id hint (from discovery).
    ///
    /// If the peer device id is provided and we already have stored KEM public keys for it,
    /// the initiator will attempt a PQC handshake immediately.
    pub async fn connect_with_peer(
        &self,
        peer_addr: SocketAddr,
        peer_device_id: Option<&str>,
    ) -> Result<TcpControlHandle, P2PError> {
        self.prepare_connect_with_peer(peer_addr, peer_device_id)
            .await
            .and_then(PreparedTcpControlHandle::activate)
    }

    /// Connect to a peer with optional device-id and discovery fingerprint hints.
    pub async fn connect_with_peer_hint(
        &self,
        peer_addr: SocketAddr,
        peer_device_id: Option<&str>,
        expected_peer_fingerprint: Option<&str>,
    ) -> Result<TcpControlHandle, P2PError> {
        self.prepare_connect_with_peer_hint(peer_addr, peer_device_id, expected_peer_fingerprint)
            .await?
            .activate()
    }

    /// Connect with an algorithm-scoped peer authority hint.
    pub async fn connect_with_peer_authority_hint(
        &self,
        peer_addr: SocketAddr,
        peer_device_id: Option<&str>,
        expected_peer_signing_algorithm: SignatureAlgorithm,
        expected_peer_fingerprint: &str,
    ) -> Result<TcpControlHandle, P2PError> {
        self.prepare_connect_with_peer_authority_hint(
            peer_addr,
            peer_device_id,
            expected_peer_signing_algorithm,
            expected_peer_fingerprint,
        )
        .await?
        .activate()
    }

    /// Prepare a peer connection without starting its protocol task.
    pub async fn prepare_connect(
        &self,
        peer_addr: SocketAddr,
    ) -> Result<PreparedTcpControlHandle, P2PError> {
        self.prepare_connect_with_peer(peer_addr, None).await
    }

    /// Prepare a peer connection with an optional discovery device-id hint.
    pub async fn prepare_connect_with_peer(
        &self,
        peer_addr: SocketAddr,
        peer_device_id: Option<&str>,
    ) -> Result<PreparedTcpControlHandle, P2PError> {
        self.prepare_connect_with_peer_hint(peer_addr, peer_device_id, None)
            .await
    }

    /// Prepare a peer connection with exact discovery trust hints.
    ///
    /// No connection event is emitted until the returned prepared handle is
    /// consumed by [`PreparedTcpControlHandle::activate`].
    pub async fn prepare_connect_with_peer_hint(
        &self,
        peer_addr: SocketAddr,
        peer_device_id: Option<&str>,
        expected_peer_fingerprint: Option<&str>,
    ) -> Result<PreparedTcpControlHandle, P2PError> {
        self.prepare_connect_with_dial_retries(
            peer_addr,
            peer_device_id,
            expected_peer_fingerprint,
            0,
        )
        .await
    }

    /// Retry only an unavailable TCP socket at the same advertised address. Trust preflight and the handshake run once.
    pub async fn prepare_connect_with_dial_retries(
        &self,
        peer_addr: SocketAddr,
        peer_device_id: Option<&str>,
        expected_peer_fingerprint: Option<&str>,
        retries: u8,
    ) -> Result<PreparedTcpControlHandle, P2PError> {
        if retries > 3 {
            return Err(P2PError::TransportUnavailable(
                "invalid TCP dial retry limit".into(),
            ));
        }
        self.prepare_connect_with_peer_authority_hint_internal(
            peer_addr,
            peer_device_id,
            None,
            expected_peer_fingerprint,
            retries,
        )
        .await
    }

    /// Prepare a connection with an algorithm-scoped peer authority hint.
    pub async fn prepare_connect_with_peer_authority_hint(
        &self,
        peer_addr: SocketAddr,
        peer_device_id: Option<&str>,
        expected_peer_signing_algorithm: SignatureAlgorithm,
        expected_peer_fingerprint: &str,
    ) -> Result<PreparedTcpControlHandle, P2PError> {
        self.prepare_connect_with_peer_authority_hint_internal(
            peer_addr,
            peer_device_id,
            Some(expected_peer_signing_algorithm),
            Some(expected_peer_fingerprint),
            0,
        )
        .await
    }

    async fn prepare_connect_with_peer_authority_hint_internal(
        &self,
        peer_addr: SocketAddr,
        peer_device_id: Option<&str>,
        expected_peer_signing_algorithm: Option<SignatureAlgorithm>,
        expected_peer_fingerprint: Option<&str>,
        retries: u8,
    ) -> Result<PreparedTcpControlHandle, P2PError> {
        let connection_policy = self.policy_for_new_connection()?;
        let expected_peer_signing_algorithm = expected_peer_signing_algorithm.or_else(|| {
            // An explicit pin always wins. A discovery hint without an
            // algorithm is scoped to the same initial offer as the driver.
            expected_peer_fingerprint.map(|_| self.identity.initial_signer(connection_policy))
        });
        enforce_outbound_trust_policy(
            connection_policy.trust,
            peer_device_id,
            expected_peer_fingerprint,
        )?;

        self.refresh_qperiapt_peer_key_if_required(peer_addr, peer_device_id, connection_policy)
            .await?;

        let stream = dial_with_retry(retries, || connect_tcp_endpoint(peer_addr)).await?;
        self.prepare_owned_connection(
            ControlStream::Network(stream, None),
            connection_policy,
            peer_device_id,
            expected_peer_signing_algorithm,
            expected_peer_fingerprint,
        )
    }

    fn prepare_owned_connection(
        &self,
        stream: ControlStream,
        connection_policy: ConnectionSecurityPolicy,
        peer_device_id: Option<&str>,
        expected_peer_signing_algorithm: Option<SignatureAlgorithm>,
        expected_peer_fingerprint: Option<&str>,
    ) -> Result<PreparedTcpControlHandle, P2PError> {
        let peer_addr = match &stream {
            ControlStream::Network(stream, _) => Some(stream.peer_addr()?),
            #[cfg(unix)]
            ControlStream::Usb { .. } => None,
        };
        let connection_id = uuid::Uuid::new_v4().to_string();

        let (app_tx, app_rx) =
            mpsc::channel::<BufferedTcpAppPayload>(MAX_TCP_OUTBOUND_QUEUED_PAYLOADS);
        let retained_byte_budget = Arc::new(Semaphore::new(MAX_TCP_OUTBOUND_RETAINED_BYTES));

        let identity = self.identity.clone();
        let max_frame_size = self.max_frame_size;
        #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
        let playback = self.playback.clone();
        let transfer_keys = self.transfer_keys.clone();
        let messages = self.messages.clone();
        let automatic = self.automatic.clone();
        let inbound_admission = Arc::clone(&self.inbound_admission);
        let cb = self.callback.clone();
        let peer_device_id = peer_device_id.map(|s| s.to_string());
        let expected_peer_fingerprint = expected_peer_fingerprint.map(|s| s.to_string());
        let connection_id_task = connection_id.clone();
        let (shutdown, shutdown_rx) = watch::channel(false);
        let (activation, mut activation_rx) = watch::channel(false);

        let finished = Arc::new(AtomicBool::new(false));
        let finished_task = Arc::clone(&finished);
        let task = tokio::spawn(async move {
            let _finished = TcpControlTaskFinished(finished_task);
            let mut shutdown_rx = shutdown_rx;
            let activated = tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    changed.is_ok() && !*shutdown_rx.borrow()
                }
                changed = tokio::time::timeout(
                    TCP_OUTBOUND_ACTIVATION_TIMEOUT,
                    activation_rx.changed(),
                ) => {
                    matches!(changed, Ok(Ok(()))) && *activation_rx.borrow()
                }
            };
            if !activated {
                return;
            }
            if let Some(callback) = &cb {
                callback(TcpControlEvent::OutgoingConnected {
                    peer_addr,
                    connection_id: connection_id_task.clone(),
                });
            }
            let connection_id_for_run = connection_id_task.clone();
            let parameters = TcpControlConnectionTaskParams {
                stream,
                binding: None,
                peer_addr,
                connection_id: connection_id_for_run,
                role: ConnectionRole::Initiator,
                identity,
                policy: connection_policy,
                max_frame_size,
                #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
                playback,
                transfer_keys,
                messages,
                automatic,
                callback: cb.clone(),
                app_rx: Some(app_rx),
                peer_device_id_hint: peer_device_id,
                expected_peer_signing_algorithm_hint: expected_peer_signing_algorithm,
                expected_peer_fingerprint_hint: expected_peer_fingerprint,
                admission_lease: None,
                inbound_admission,
                shutdown: Some(shutdown_rx),
            };
            if let Err(err) = run_tcp_control_connection(parameters).await
                && let Some(cb) = &cb
            {
                cb(TcpControlEvent::Failed {
                    peer_addr,
                    connection_id: connection_id_task,
                    error: format!("{}", err),
                });
            }
        });
        let (close_result, _close_result_rx) = watch::channel(None);
        let owner = Arc::new(TcpControlConnectionOwner {
            shutdown,
            activation,
            activated: AtomicBool::new(false),
            close_started: AtomicBool::new(false),
            close_result,
            task: StdMutex::new(Some(task)),
            finished,
        });

        Ok(PreparedTcpControlHandle {
            handle: TcpControlHandle {
                connection_id,
                peer_addr,
                app_send: app_tx,
                retained_byte_budget,
                max_frame_size,
                owner,
            },
        })
    }

    async fn refresh_qperiapt_peer_key_if_required(
        &self,
        peer_addr: SocketAddr,
        peer_device_id: Option<&str>,
        connection_policy: ConnectionSecurityPolicy,
    ) -> Result<(), P2PError> {
        if connection_policy.local_crypto_suite_policy
            != crate::p2p::LocalCryptoSuitePolicy::QPeriaptBetaOnly
        {
            return Ok(());
        }
        let peer_device_id = peer_device_id
            .map(str::trim)
            .filter(|device_id| !device_id.is_empty())
            .ok_or_else(|| {
                P2PError::TrustPolicyViolation(
                    "Q-Periapt connection requires an exact peer device ID for SKR-1".to_string(),
                )
            })?;
        let qperiapt_suite = CryptoSuiteId::QPeriaptAbi2PolicyBoundAes256GcmMlDsa65;
        let trust_store = TrustStore::load()?;
        if trust_store
            .peer_kem_keys(peer_device_id)
            .get(&qperiapt_suite)
            .is_some_and(|key| key.len() == crate::crypto::qperiapt::QPERIAPT_PUBLIC_KEY_SIZE)
        {
            return Ok(());
        }
        let pinned_fingerprint = trust_store
            .peer_pinned_fingerprint_for_algorithm(peer_device_id, SignatureAlgorithm::MlDsa65)
            .ok_or_else(|| {
                P2PError::TrustPolicyViolation(
                    "Q-Periapt SKR-1 requires a previously pinned ML-DSA-65 peer authority"
                        .to_string(),
                )
            })?;
        let request = crate::p2p::KemRefreshRequestPayload::qperiapt(
            &self.identity,
            peer_device_id,
            &pinned_fingerprint,
        )
        .map_err(|error| P2PError::TrustPolicyViolation(error.to_string()))?;
        let request_bytes = serde_json::to_vec(&AppMessage::KemRefreshRequest(request.clone()))
            .map_err(|error| P2PError::Protocol(format!("encode SKR-1 request failed: {error}")))?;

        let stream = connect_tcp_endpoint(peer_addr).await?;
        let (mut reader, mut writer) = stream.into_split();
        send_raw_frame(&mut writer, &request_bytes, self.max_frame_size).await?;
        let response_bytes =
            receive_bootstrap_control_frame(&mut reader, self.max_frame_size).await?;
        Self::verify_bootstrap(
            &request,
            &response_bytes,
            peer_device_id,
            &pinned_fingerprint,
        )
        .await?;
        let trust_store = TrustStore::load()?;
        if trust_store
            .peer_kem_keys(peer_device_id)
            .get(&qperiapt_suite)
            .is_none_or(|key| key.len() != crate::crypto::qperiapt::QPERIAPT_PUBLIC_KEY_SIZE)
        {
            return Err(P2PError::TrustPolicyViolation(
                "SKR-1 completed without an admitted Q-Periapt peer key".to_string(),
            ));
        }
        tracing::info!(
            suite = "0x0012",
            "SKR-1 signed LAN KEM refresh verified and imported"
        );
        Ok(())
    }
    async fn verify_bootstrap(
        request: &crate::p2p::KemRefreshRequestPayload,
        response_bytes: &[u8],
        peer_device_id: &str,
        pinned_fingerprint: &str,
    ) -> Result<std::collections::HashMap<CryptoSuiteId, Vec<u8>>, P2PError> {
        let mut trust_store = TrustStore::load()?;
        let response = serde_json::from_slice::<AppMessage>(response_bytes).map_err(|error| {
            P2PError::InvalidMessage(format!("decode SKR-1 response failed: {error}"))
        })?;
        let signed = match response {
            AppMessage::SignedKemRefresh(payload) => payload,
            AppMessage::KemRefreshFailure(failure) => {
                return Err(P2PError::TrustPolicyViolation(format!(
                    "peer rejected SKR-1 at {} ({})",
                    failure.stage, failure.reason_code
                )));
            }
            _ => {
                return Err(P2PError::InvalidMessage(
                    "SKR-1 exchange returned an unexpected message type".to_string(),
                ));
            }
        };
        let verified = verify_signed_kem_refresh_response(
            request,
            &signed,
            peer_device_id,
            pinned_fingerprint,
            trust_store.signed_kem_refresh_generation(peer_device_id),
        )
        .await
        .map_err(|error| P2PError::TrustPolicyViolation(error.to_string()))?;
        let admitted = verified.kem_public_keys.clone();
        // Atomically check the live authority, generation and expiry on import.
        trust_store.import_verified_signed_kem_refresh(verified)?;
        Ok(admitted)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnectionRole {
    Responder,
    Initiator,
}

enum ControlStream {
    Network(TcpStream, Option<HashMap<CryptoSuiteId, Vec<u8>>>),
    #[cfg(unix)]
    Usb {
        stream: skybridge_desktop_usb::UsbStream,
        link: Arc<skybridge_desktop_usb::UsbLink>,
        keys: std::collections::HashMap<CryptoSuiteId, Vec<u8>>,
    },
}
#[cfg(unix)]
mod usb;
#[cfg(unix)]
pub use usb::UsbSelection;

struct TcpControlConnectionTaskParams {
    #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
    playback: Option<PlaybackHost>,
    stream: ControlStream,
    binding: Option<Arc<identity_binding::Responder>>,
    peer_addr: Option<SocketAddr>,
    connection_id: String,
    role: ConnectionRole,
    identity: LocalIdentity,
    policy: ConnectionSecurityPolicy,
    max_frame_size: usize,
    transfer_keys: Option<Arc<TransferKeyStore>>,
    messages: Option<super::device_text::DeviceMessages>,
    automatic: Option<super::device_text::FollowApproval>,
    callback: Option<TcpControlCallback>,
    app_rx: Option<mpsc::Receiver<BufferedTcpAppPayload>>,
    peer_device_id_hint: Option<String>,
    expected_peer_signing_algorithm_hint: Option<SignatureAlgorithm>,
    expected_peer_fingerprint_hint: Option<String>,
    admission_lease: Option<InboundAdmissionLease>,
    inbound_admission: Arc<InboundWorkAdmissionController>,
    shutdown: Option<watch::Receiver<bool>>,
}

fn build_pairing_identity_exchange(
    identity: &LocalIdentity,
    advertised_pqc_kem_public_keys: Vec<(CryptoSuiteId, Vec<u8>)>,
    file_transfer_port: Option<u16>,
) -> AppMessage {
    let kem_public_keys = advertised_pqc_kem_public_keys
        .into_iter()
        .map(|(suite, public_key)| KemPublicKeyInfo {
            suite_wire_id: suite.wire_id(),
            public_key,
        })
        .collect();

    AppMessage::PairingIdentityExchange(PairingIdentityExchangePayload {
        file_transfer_port,
        capabilities: file_transfer_port.map(|_| {
            vec![
                "file_transfer".into(),
                "classic_resume".into(),
                "classic_approval_v1".into(),
            ]
        }),
        account_display_name: None,
        nebula_id: None,
        protocol_identity_public_keys: Some(identity.advertised_protocol_identity_keys()),
        device_id: identity.device_id.clone(),
        kem_public_keys,
        device_name: None,
        model_name: None,
        platform: Some("Ubuntu".to_string()),
        os_version: super::local_ubuntu_version_id(),
        chip: None,
        remote_video_formats: Some(supported_remote_video_formats()),
        sent_at: SwiftDateSeconds::now(),
    })
}

async fn send_raw_frame(
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    raw: &[u8],
    max_frame_size: usize,
) -> Result<(), P2PError> {
    use tokio::io::AsyncWriteExt;

    let framed = encode_frame_with_limit(raw, max_frame_size)?;
    tokio::time::timeout(
        crate::p2p::INBOUND_FIRST_FRAME_DEADLINE,
        writer.write_all(&framed),
    )
    .await
    .map_err(|_| P2PError::Timeout {
        stage: "TCP control frame write",
    })?
    .map_err(P2PError::Io)
}

async fn dial_with_retry<T, F, Fut>(retries: u8, mut connect: F) -> Result<T, P2PError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, P2PError>>,
{
    let mut attempts = 0_u8;
    loop {
        let outcome = connect().await;
        if !matches!(outcome, Err(P2PError::TransportUnavailable(_))) || attempts >= retries {
            return outcome;
        }
        attempts += 1;
        tracing::warn!(
            attempt = attempts,
            limit = retries,
            "TCP socket unavailable; another dial to the selected endpoint was requested"
        );
        tokio::time::sleep(std::time::Duration::from_millis(150 * u64::from(attempts))).await;
    }
}

async fn connect_tcp_endpoint(peer_addr: SocketAddr) -> Result<TcpStream, P2PError> {
    tokio::time::timeout(
        crate::p2p::INBOUND_FIRST_FRAME_DEADLINE,
        TcpStream::connect(peer_addr),
    )
    .await
    .map_err(|_| P2PError::TransportUnavailable("TCP connection attempt timed out".to_string()))?
    .map_err(|error| match error.kind() {
        std::io::ErrorKind::ConnectionRefused
        | std::io::ErrorKind::TimedOut
        | std::io::ErrorKind::NotConnected
        | std::io::ErrorKind::AddrNotAvailable
        | std::io::ErrorKind::NetworkUnreachable
        | std::io::ErrorKind::HostUnreachable => P2PError::TransportUnavailable(format!(
            "TCP endpoint could not be reached ({})",
            error.kind()
        )),
        _ => P2PError::Io(error),
    })
}

async fn receive_bootstrap_control_frame(
    reader: &mut tokio::net::tcp::OwnedReadHalf,
    max_frame_size: usize,
) -> Result<Vec<u8>, P2PError> {
    receive_bootstrap_until(
        reader,
        max_frame_size,
        crate::p2p::INBOUND_FIRST_FRAME_DEADLINE,
    )
    .await
}

async fn receive_bootstrap_until(
    reader: &mut tokio::net::tcp::OwnedReadHalf,
    max_frame_size: usize,
    wait: std::time::Duration,
) -> Result<Vec<u8>, P2PError> {
    let maximum = max_frame_size.min(crate::p2p::admission::MAXIMUM_PRE_AUTHENTICATION_FRAME_BYTES);
    tokio::time::timeout(wait, async {
        let mut prefix = [0u8; 4];
        reader.read_exact(&mut prefix).await.map_err(|error| {
            P2PError::Protocol(format!("bootstrap response prefix read failed: {error}"))
        })?;
        let length = u32::from_be_bytes(prefix) as usize;
        if length == 0 || length > maximum {
            return Err(P2PError::InvalidMessage(format!(
                "bootstrap response frame length {length} exceeds maximum {maximum}"
            )));
        }
        let mut payload = vec![0u8; length];
        reader.read_exact(&mut payload).await.map_err(|error| {
            P2PError::Protocol(format!("bootstrap response payload read failed: {error}"))
        })?;
        Ok(payload)
    })
    .await
    .map_err(|_| P2PError::Timeout {
        stage: "signed bootstrap response frame",
    })?
}

fn activate_tcp_transfer_keys(
    lease: &mut Option<TransferKeyLease>,
    store: &Option<Arc<TransferKeyStore>>,
    peer_id: &str,
    connection_id: &str,
    keys: &SessionKeys,
) {
    if let Some(store) = store {
        #[cfg(unix)]
        if lease
            .as_ref()
            .is_some_and(|active| active.current_tcp_material(peer_id, connection_id, keys))
        {
            return;
        }
        *lease = Some(store.register_for_connection(
            peer_id.to_string(),
            connection_id.to_string(),
            keys.clone(),
        ));
    }
}

async fn flush_queued_tcp_app_payloads(
    channel: &mut CrossNetworkChannel,
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    queued: &mut Vec<BufferedTcpAppPayload>,
    max_frame_size: usize,
) -> Result<(), P2PError> {
    for plaintext in std::mem::take(queued) {
        let sealed = channel.encrypt_app_payload(&plaintext.bytes)?;
        send_raw_frame(writer, &sealed, max_frame_size).await?;
    }
    Ok(())
}

async fn wait_for_tcp_shutdown(shutdown: &mut Option<watch::Receiver<bool>>) {
    let Some(shutdown) = shutdown.as_mut() else {
        std::future::pending::<()>().await;
        return;
    };
    loop {
        if *shutdown.borrow() {
            return;
        }
        if shutdown.changed().await.is_err() {
            return;
        }
    }
}

async fn await_pairing_decision_until(
    decision: &mut tokio::sync::oneshot::Receiver<PairingApprovalDecision>,
    deadline: tokio::time::Instant,
) -> Result<PairingApprovalDecision, P2PError> {
    if tokio::time::Instant::now() >= deadline {
        return Err(P2PError::Timeout {
            stage: "local TCP peer approval",
        });
    }
    tokio::select! {
        biased;
        _ = tokio::time::sleep_until(deadline) => Err(P2PError::Timeout {
            stage: "local TCP peer approval",
        }),
        decision = decision => {
            let decision = decision.map_err(|_| P2PError::TrustPolicyViolation(
                "local TCP peer approval owner was released".to_string(),
            ))?;
            if tokio::time::Instant::now() >= deadline {
                Err(P2PError::Timeout {
                    stage: "local TCP peer approval",
                })
            } else {
                Ok(decision)
            }
        },
    }
}

fn ensure_pairing_commit_is_live(
    shutdown: &Option<watch::Receiver<bool>>,
    deadline: Option<tokio::time::Instant>,
) -> Result<(), P2PError> {
    if shutdown
        .as_ref()
        .is_some_and(|shutdown| *shutdown.borrow() || shutdown.has_changed().is_err())
    {
        return Err(P2PError::ChannelClosed);
    }
    let deadline = deadline.ok_or_else(|| {
        P2PError::Protocol("local TCP approval has no active deadline".to_string())
    })?;
    if tokio::time::Instant::now() >= deadline {
        return Err(P2PError::Timeout {
            stage: "local TCP peer approval",
        });
    }
    Ok(())
}

fn map_inbound_admission_error(error: InboundAdmissionError) -> P2PError {
    match error {
        InboundAdmissionError::EmptyFrame { .. }
        | InboundAdmissionError::FrameTooLarge { .. }
        | InboundAdmissionError::RetainedByteAccountingOverflow => {
            P2PError::InvalidMessage(error.to_string())
        }
        InboundAdmissionError::GlobalLimitReached
        | InboundAdmissionError::RemoteLimitReached
        | InboundAdmissionError::RetainedByteRequestTooLarge { .. }
        | InboundAdmissionError::RetainedByteBudgetExhausted => {
            P2PError::ResourceLimit(error.to_string())
        }
        InboundAdmissionError::StateUnavailable
        | InboundAdmissionError::RetainedByteBudgetUnavailable => {
            P2PError::ConnectionFailed(error.to_string())
        }
    }
}

#[derive(Debug)]
struct PendingTcpInboundFrame {
    bytes: Vec<u8>,
    filled: usize,
    decoder_growth_bytes: usize,
    retained_bytes: InboundRetainedBytesLease,
}

#[derive(Debug)]
struct TcpInboundFrame {
    bytes: Vec<u8>,
    decoder_growth_bytes: usize,
    retained_bytes: InboundRetainedBytesLease,
}

/// Cancellation-safe length-prefixed reader. Prefix/body progress and the
/// retained-byte lease live in this state rather than in a `select!` future.
#[derive(Debug)]
struct TcpInboundFrameReader {
    prefix: [u8; 4],
    prefix_filled: usize,
    phase: Option<InboundFramePhase>,
    pending: Option<PendingTcpInboundFrame>,
    decoder_reserved_bytes: usize,
    decoder_retained_bytes: Option<InboundRetainedBytesLease>,
}

impl TcpInboundFrameReader {
    fn new() -> Self {
        Self {
            prefix: [0; 4],
            prefix_filled: 0,
            phase: None,
            pending: None,
            decoder_reserved_bytes: 0,
            decoder_retained_bytes: None,
        }
    }

    async fn read_frame<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        phase: InboundFramePhase,
        max_frame_size: usize,
        admission: &InboundWorkAdmissionController,
    ) -> Result<Option<TcpInboundFrame>, P2PError> {
        loop {
            if self.pending.is_none() {
                while self.prefix_filled < self.prefix.len() {
                    let was_empty = self.prefix_filled == 0;
                    let bytes_read = reader.read(&mut self.prefix[self.prefix_filled..]).await?;
                    if bytes_read == 0 {
                        if was_empty {
                            self.phase = None;
                            return Ok(None);
                        }
                        return Err(P2PError::Protocol(
                            "TCP stream ended within a frame prefix".to_string(),
                        ));
                    }
                    if was_empty {
                        self.phase = Some(phase);
                    }
                    self.prefix_filled += bytes_read;
                }

                let frame_phase = self.phase.ok_or_else(|| {
                    P2PError::Protocol("TCP frame phase snapshot is missing".to_string())
                })?;
                let payload_bytes = u32::from_be_bytes(self.prefix) as usize;
                admission
                    .validate_inbound_frame(frame_phase, payload_bytes, max_frame_size)
                    .map_err(map_inbound_admission_error)?;
                let framed_bytes =
                    payload_bytes
                        .checked_add(self.prefix.len())
                        .ok_or_else(|| {
                            P2PError::InvalidMessage(
                                "TCP framed-byte accounting overflow".to_string(),
                            )
                        })?;
                let desired_decoder_bytes = framed_bytes
                    .checked_mul(TCP_DECODER_RETAINED_BYTE_MULTIPLIER)
                    .ok_or_else(|| {
                        P2PError::InvalidMessage(
                            "TCP decoder retained-byte accounting overflow".to_string(),
                        )
                    })?;
                let decoder_growth_bytes =
                    desired_decoder_bytes.saturating_sub(self.decoder_reserved_bytes);
                let transient_bytes = framed_bytes
                    .checked_mul(TCP_TRANSIENT_RETAINED_BYTE_MULTIPLIER)
                    .ok_or_else(|| {
                        P2PError::InvalidMessage(
                            "TCP transient retained-byte accounting overflow".to_string(),
                        )
                    })?;
                let reservation_bytes = decoder_growth_bytes
                    .checked_add(transient_bytes)
                    .ok_or_else(|| {
                        P2PError::InvalidMessage(
                            "TCP total retained-byte accounting overflow".to_string(),
                        )
                    })?;
                let retained_bytes = admission
                    .acquire_retained_bytes(reservation_bytes)
                    .await
                    .map_err(map_inbound_admission_error)?;

                let mut bytes = Vec::new();
                bytes.try_reserve_exact(framed_bytes).map_err(|error| {
                    P2PError::ResourceLimit(format!("TCP frame allocation failed: {error}"))
                })?;
                bytes.resize(framed_bytes, 0);
                bytes[..self.prefix.len()].copy_from_slice(&self.prefix);
                self.pending = Some(PendingTcpInboundFrame {
                    bytes,
                    filled: self.prefix.len(),
                    decoder_growth_bytes,
                    retained_bytes,
                });
            }

            let pending = self.pending.as_mut().ok_or_else(|| {
                P2PError::Protocol("TCP frame reader lost pending state".to_string())
            })?;
            let bytes_read = reader.read(&mut pending.bytes[pending.filled..]).await?;
            if bytes_read == 0 {
                return Err(P2PError::Protocol(
                    "TCP stream ended within a frame payload".to_string(),
                ));
            }
            pending.filled += bytes_read;
            if pending.filled == pending.bytes.len() {
                let pending = self.pending.take().ok_or_else(|| {
                    P2PError::Protocol("TCP frame reader lost completed state".to_string())
                })?;
                self.prefix = [0; 4];
                self.prefix_filled = 0;
                self.phase = None;
                return Ok(Some(TcpInboundFrame {
                    bytes: pending.bytes,
                    decoder_growth_bytes: pending.decoder_growth_bytes,
                    retained_bytes: pending.retained_bytes,
                }));
            }
        }
    }

    fn commit_decoder_growth(&mut self, frame: &mut TcpInboundFrame) -> Result<(), P2PError> {
        if frame.decoder_growth_bytes == 0 {
            return Ok(());
        }
        let decoder_bytes = frame
            .retained_bytes
            .split(frame.decoder_growth_bytes)
            .ok_or_else(|| {
                P2PError::Protocol(
                    "TCP decoder reservation exceeds the frame reservation".to_string(),
                )
            })?;
        self.decoder_reserved_bytes = self
            .decoder_reserved_bytes
            .checked_add(frame.decoder_growth_bytes)
            .ok_or_else(|| P2PError::Protocol("TCP decoder reservation overflow".to_string()))?;
        if let Some(retained_bytes) = self.decoder_retained_bytes.as_mut() {
            retained_bytes.merge(decoder_bytes);
        } else {
            self.decoder_retained_bytes = Some(decoder_bytes);
        }
        Ok(())
    }

    #[cfg(test)]
    fn decoder_permit_lease_count(&self) -> usize {
        usize::from(self.decoder_retained_bytes.is_some())
    }
}

#[derive(Default)]
struct ControlFiles {
    outbound_deadline: Option<tokio::time::Instant>,
    lease: Option<TransferKeyLease>,
    #[cfg(unix)]
    listener: crate::transfer::classic::Listener,
}

impl ControlFiles {
    async fn interrupted(&mut self) {
        #[cfg(unix)]
        self.listener.transport_interrupted(self.lease.take()).await;
    }
}

async fn run_tcp_control_connection(
    parameters: TcpControlConnectionTaskParams,
) -> Result<(), P2PError> {
    let mut files = ControlFiles::default();
    let mut disconnected = None;
    let result = drive_tcp_control_connection(parameters, &mut files, &mut disconnected).await;
    #[cfg(unix)]
    if let Err(P2PError::Io(error)) = &result
        && crate::transfer::classic::connection_lost(error.kind())
    {
        files.interrupted().await;
    }
    drop(files);
    if result.is_ok()
        && let Some(reply) = disconnected
        && reply.send(()).is_err()
    {
        tracing::debug!("Device disconnect completed after its observer left");
    }
    result
}

async fn drive_tcp_control_connection(
    parameters: TcpControlConnectionTaskParams,
    files: &mut ControlFiles,
    disconnected: &mut Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<(), P2PError> {
    let TcpControlConnectionTaskParams {
        #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
        playback,
        stream,
        binding,
        peer_addr,
        connection_id,
        role,
        identity,
        policy,
        max_frame_size,
        transfer_keys,
        messages,
        automatic,
        callback,
        mut app_rx,
        peer_device_id_hint,
        expected_peer_signing_algorithm_hint,
        expected_peer_fingerprint_hint,
        mut admission_lease,
        inbound_admission,
        mut shutdown,
    } = parameters;
    #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
    let mut audio = AudioChannel::new(playback);
    let (disconnect, mut requests) = mpsc::channel(1);
    let mut text_link =
        super::device_text::Link::new(messages.as_ref().map(|messages| messages.mailbox()));
    let handshake_policy = policy.handshake;
    let local_crypto_suite_policy = policy.local_crypto_suite_policy;
    let trust_policy = policy.trust;
    #[cfg(unix)]
    let (stream, route, local_file_address, fresh_keys) = match stream {
        ControlStream::Network(tcp, keys) => {
            let local = tcp.local_addr()?;
            let peer = tcp.peer_addr()?;
            (
                Box::new(tcp) as skybridge_desktop_usb::UsbStream,
                crate::transfer::classic::Carrier::Network(peer),
                Some((local, peer)),
                keys,
            )
        }
        ControlStream::Usb { stream, link, keys } => (
            stream,
            crate::transfer::classic::Carrier::Usb(link),
            None,
            Some(keys),
        ),
    };
    #[cfg(not(unix))]
    let ControlStream::Network(stream, fresh_keys) = stream;
    #[cfg(unix)]
    let mut pending_file_route = None;
    #[cfg(unix)]
    let mut file_port = None;
    #[cfg(not(unix))]
    let file_port = None;
    let (mut reader, mut writer) = tokio::io::split(stream);

    let superseded_notify = Arc::new(Notify::new());
    let mut outgoing_guard: Option<SoaOutgoingGuard> = None;
    let mut established_lease: Option<SoaEstablishedLease> = None;

    let mut channel = match role {
        ConnectionRole::Responder => {
            CrossNetworkChannel::new_responder_with_limit_and_crypto_policy(
                identity.clone(),
                handshake_policy,
                local_crypto_suite_policy,
                max_frame_size,
                crate::p2p::ApplicationTransport::TcpControl,
            )
        }
        ConnectionRole::Initiator => {
            CrossNetworkChannel::new_initiator_with_limit_and_crypto_policy(
                identity.clone(),
                handshake_policy,
                local_crypto_suite_policy,
                max_frame_size,
                crate::p2p::ApplicationTransport::TcpControl,
            )
        }
    }?;
    channel.use_persistent_rekey_authorities();

    // Initiator starts handshake immediately (MessageA).
    if role == ConnectionRole::Initiator {
        if let Some(peer_device_id) = peer_device_id_hint.as_deref() {
            channel.set_peer_device_id(Some(peer_device_id.to_string()));
            let keys = match fresh_keys {
                Some(keys) => {
                    let suite = super::signed_kem_refresh::preferred_refresh_suite(&keys)
                        .ok_or(P2PError::NoCommonSuite)?;
                    channel.set_exact_session_suites(vec![suite])?;
                    keys
                }
                None => TrustStore::load()?.peer_kem_keys(peer_device_id),
            };
            if !keys.is_empty() {
                channel.set_peer_kem_public_keys(keys);
            }
        }
        if let Some(expected_peer_signing_algorithm) = expected_peer_signing_algorithm_hint {
            channel.set_expected_peer_signing_algorithm(expected_peer_signing_algorithm);
            if let Some(expected_peer_fingerprint) = expected_peer_fingerprint_hint.clone() {
                channel.set_expected_peer_authority(
                    expected_peer_signing_algorithm,
                    expected_peer_fingerprint,
                );
            }
        } else {
            channel.set_expected_peer_fingerprint(expected_peer_fingerprint_hint.clone());
        }

        if let Some(peer_device_id) = peer_device_id_hint
            .as_deref()
            .map(str::trim)
            .filter(|id| super::soa::strong_uuid(id).is_some())
        {
            let local_peer_id = super::soa::canonical_peer_id_bytes(&identity.device_id);
            let target_peer_id = super::soa::canonical_peer_id_bytes(peer_device_id);
            let mut attempt_id = [0u8; 16];
            rand::rng().fill(&mut attempt_id);

            let ext = SoaExtension {
                version: super::soa::SOA_VERSION,
                initiator_peer_id: local_peer_id,
                target_peer_id,
                attempt_id,
            };
            channel.set_outbound_extensions_raw(ext.encode_tlv());

            outgoing_guard = Some(SoaOutgoingGuard::register(
                PeerSessionArbiter::shared(),
                ext,
                superseded_notify.clone(),
            )?);
        }

        let msg_a = channel.start_handshake().await?;
        send_raw_frame(&mut writer, &msg_a, max_frame_size).await?;
    }

    let mut established = false;
    let mut authorized = false;
    let mut retirements = TrustStore::retirement_events();
    let mut authorization: Option<super::trust::PairingPin> = None;
    let mut established_session_keys: Option<SessionKeys> = None;
    let mut peer_device_id: Option<String> = None;
    let mut pending_pairing_reply = false;
    let mut queued_app_plaintexts: Vec<BufferedTcpAppPayload> = Vec::new();

    let mut inbound_frame_reader = TcpInboundFrameReader::new();
    let accepted_at = tokio::time::Instant::now();
    let first_frame_deadline = accepted_at + crate::p2p::INBOUND_FIRST_FRAME_DEADLINE;
    let handshake_deadline = accepted_at + crate::p2p::INBOUND_HANDSHAKE_DEADLINE;
    let mut first_frame_received = false;
    let mut approval_deadline = None;
    let mut pending_pairing_authority: Option<PendingPairingAuthority> = None;
    let mut pending_pairing_decision = None;
    let mut last_authenticated_rx = accepted_at;
    let mut heartbeat = tokio::time::interval_at(
        accepted_at + crate::p2p::AUTHENTICATED_HEARTBEAT_INTERVAL,
        crate::p2p::AUTHENTICATED_HEARTBEAT_INTERVAL,
    );
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // An inbound handshake authenticates a signer before its encrypted device ID
    // is known. Notify the UI of the authorization transition on this same owner.
    let notify_trusted = |peer: crate::p2p::PeerIdentity, keys: &SessionKeys| {
        if let Some(cb) = &callback {
            cb(TcpControlEvent::PersistentTrustApproved {
                peer_addr,
                connection_id: connection_id.clone(),
                peer_device_id: Some(peer.device_id.clone()),
                peer_identity: Some(peer),
                suite: keys.suite_id,
                session_keys: Box::new(keys.clone()),
                initiated_locally: role == ConnectionRole::Initiator,
                persistently_trusted: true,
            });
        }
    };

    loop {
        #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
        if channel.rekey_in_progress() {
            audio.invalidate();
        }
        if authorized && !channel.rekey_in_progress() {
            if let (Some(id), Some(signer)) = (peer_device_id.as_deref(), channel.peer_identity()) {
                let pin = authorization
                    .as_ref()
                    .ok_or(P2PError::SessionNotEstablished)?;
                text_link.bind(id, signer, pin.instance, peer_addr.is_some(), &disconnect);
            }
            #[cfg(unix)]
            let file_changed = if let Some(store) = transfer_keys.as_ref() {
                if let (Some(lease), Some(route)) =
                    (files.lease.as_mut(), pending_file_route.take())
                    && let Some(id) = lease.bind_classic(route)?
                {
                    // The handshake always sends our identity before reaching
                    // this branch. Do not let an independent file stream
                    // overtake peer-side identity processing on MAIN.
                    let ping = AppMessage::Ping(crate::p2p::PingPayload { id });
                    let bytes = serde_json::to_vec(&ping).map_err(|error| {
                        P2PError::Protocol(format!("encode file admission ping: {error}"))
                    })?;
                    let sealed = channel.encrypt_app_payload(&bytes)?;
                    send_raw_frame(&mut writer, &sealed, max_frame_size).await?;
                    files.outbound_deadline =
                        Some(tokio::time::Instant::now() + std::time::Duration::from_secs(30));
                }
                #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
                {
                    files.listener.playback = audio.needs_listener();
                }
                if let Some((local, peer)) = local_file_address
                    && files
                        .listener
                        .refresh(store, local, peer, &connection_id)
                        .await?
                {
                    file_port = files.listener.port();
                    true
                } else {
                    false
                }
            } else {
                false
            };
            #[cfg(not(unix))]
            let file_changed = false;
            #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
            let changed = file_changed || audio.changed(files.listener.playback_port());
            #[cfg(not(all(target_os = "linux", feature = "audio", feature = "webrtc")))]
            let changed = file_changed;
            if changed {
                let update = build_pairing_identity_exchange(
                    &identity,
                    channel.advertised_pqc_kem_public_keys(),
                    file_port,
                );
                #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
                let update = {
                    let mut publication = update;
                    audio.decorate(&mut publication, files.listener.playback_port());
                    publication
                };
                let bytes = serde_json::to_vec(&update).map_err(|error| {
                    P2PError::Protocol(format!("encode receiver capabilities: {error}"))
                })?;
                let sealed = channel.encrypt_app_payload(&bytes)?;
                send_raw_frame(&mut writer, &sealed, max_frame_size).await?;
            }
        }
        let current_deadline = if first_frame_received {
            handshake_deadline
        } else {
            first_frame_deadline
        };
        let rekey_deadline = channel.active_rekey_deadline();
        let outbound_deadline = files.outbound_deadline;
        tokio::select! {
            biased;
            _ = wait_for_tcp_shutdown(&mut shutdown) => {
                break;
            }
            Some(reply) = requests.recv() => {
                *disconnected = Some(reply);
                break;
            }
            changed = retirements.changed(), if authorized => {
                changed.map_err(|_| P2PError::ChannelClosed)?;
                authorization.as_ref().ok_or(P2PError::SessionNotEstablished)?
                    .check(&TrustStore::load()?)
                    .map_err(|err| match err {
                        crate::p2p::TrustError::ApprovalRequired => P2PError::TrustPolicyViolation(
                            "the active TCP pairing was removed".to_string(),
                        ),
                        other => other.into(),
                    })?;
            }
            _ = tokio::time::sleep_until(current_deadline), if !established => {
                return Err(P2PError::Timeout {
                    stage: if first_frame_received {
                        "initial TCP control handshake"
                    } else {
                        "first TCP control frame"
                    },
                });
            }
            _ = superseded_notify.notified(), if outgoing_guard.is_some() && !established => {
                return Err(P2PError::HandshakeFailed { reason: "SOA superseded by concurrent attempt".to_string() });
            }
            _ = async {
                match approval_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            }, if established && approval_deadline.is_some() => {
                return Err(P2PError::Timeout {
                    stage: "local TCP peer approval",
                });
            }
            _ = async {
                if let Some(deadline) = outbound_deadline {
                    tokio::time::sleep_until(deadline).await;
                }
            }, if outbound_deadline.is_some() => {
                return Err(P2PError::Timeout { stage: "remote MAIN identity confirmation" });
            }
            _ = tokio::time::sleep_until(last_authenticated_rx + crate::p2p::AUTHENTICATED_LIVENESS_TIMEOUT), if established => {
                files.interrupted().await;
                return Err(P2PError::Timeout {
                    stage: "authenticated TCP peer liveness",
                });
            }
            _ = async {
                match rekey_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            }, if rekey_deadline.is_some() => {
                channel.expire_rekey_if_due()?;
            }
            _ = async {
                if let Some(approval) = &automatic { approval.revoked().await; }
                else { std::future::pending::<()>().await; }
            } => break,
            packet = text_link.next(), if authorized && !channel.rekey_in_progress() => {
                if automatic.as_ref().is_some_and(|a| !a.is_current()) { break; }
                if let Some(payload) = packet {
                    let sealed = channel.encrypt_app_payload(&payload)?;
                    send_raw_frame(&mut writer, &sealed, max_frame_size).await?;
                }
            }
            _ = heartbeat.tick(), if established && !channel.rekey_in_progress() => {
                let heartbeat_message = AppMessage::Heartbeat(crate::p2p::HeartbeatPayload {
                    account_display_name: None,
                    nebula_id: None,
                    sent_at: SwiftDateSeconds::now(),
                    device_id: Some(identity.device_id.clone()),
                    device_name: None,
                    model_name: None,
                    platform: Some("Ubuntu".to_string()),
                    os_version: super::qperiapt::local_ubuntu_version_id(),
                    chip: None,
                    remote_video_formats: Some(supported_remote_video_formats()),
                });
                let bytes = serde_json::to_vec(&heartbeat_message)
                    .map_err(|error| P2PError::Protocol(format!("encode TCP heartbeat: {error}")))?;
                let sealed = channel.encrypt_app_payload(&bytes)?;
                send_raw_frame(&mut writer, &sealed, max_frame_size).await?;
            }
            decision = async {
                match (pending_pairing_decision.as_mut(), approval_deadline) {
                    (Some(receiver), Some(deadline)) => {
                        await_pairing_decision_until(receiver, deadline).await
                    }
                    _ => std::future::pending().await,
                }
            }, if established && approval_deadline.is_some() && pending_pairing_decision.is_some() => {
                let transaction = match decision? {
                    PairingApprovalDecision::Approved(transaction) => *transaction,
                    PairingApprovalDecision::Denied => {
                        return Err(P2PError::TrustPolicyViolation(
                            "local TCP peer approval was denied".to_string(),
                        ));
                    }
                };
                ensure_pairing_commit_is_live(&shutdown, approval_deadline)?;
                let keys = established_session_keys.as_ref().ok_or(P2PError::SessionNotEstablished)?;
                let peer = transaction.pairing.peer().clone();
                if transaction.pairing.transcript_hash() != keys.transcript_hash.as_slice()
                    || pending_pairing_authority.as_ref() != Some(&PendingPairingAuthority::from(&transaction.pairing))
                    || peer_device_id.as_deref() != Some(peer.device_id.as_str())
                    || !channel.peer_identity().is_some_and(|signer|
                        signer.signing_algorithm == peer.signing_algorithm
                            && signer.signing_public_key == peer.signing_public_key
                            && signer.public_key_fingerprint == peer.public_key_fingerprint)
                {
                    return Err(P2PError::TrustPolicyViolation(
                        "approval differs from the active TCP pairing or transcript".to_string(),
                    ));
                }
                let mut trust_store = TrustStore::load()?;
                ensure_pairing_commit_is_live(&shutdown, approval_deadline)?;
                trust_store.commit_approved_peer(transaction)?;
                let exact_pin_matches = trust_store
                    .peer_pinned_fingerprint_for_algorithm(
                        &peer.device_id,
                        peer.signing_algorithm,
                    )
                    .is_some_and(|fingerprint| {
                        fingerprint.eq_ignore_ascii_case(&peer.public_key_fingerprint)
                    });
                if !exact_pin_matches {
                    return Err(P2PError::TrustPolicyViolation(
                        "approved TCP peer did not match the committed authority".to_string(),
                    ));
                }
                authorization = Some(trust_store.pairing_pin(&peer)?);
                authorized = true;
                activate_tcp_transfer_keys(
                    &mut files.lease,
                    &transfer_keys,
                    &peer.device_id,
                    &connection_id,
                    keys,
                );
                flush_queued_tcp_app_payloads(
                    &mut channel,
                    &mut writer,
                    &mut queued_app_plaintexts,
                    max_frame_size,
                )
                .await?;
                approval_deadline = None;
                pending_pairing_authority = None;
                pending_pairing_decision = None;
                if let Some(lease) = admission_lease.as_mut() {
                    lease.transition(InboundAdmissionStage::AuthenticatedSession);
                }
                notify_trusted(peer, keys);
            }
            () = async {
                #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
                audio.wait().await;
                #[cfg(not(all(target_os = "linux", feature = "audio", feature = "webrtc")))]
                std::future::pending::<()>().await;
            }, if authorized && !channel.rekey_in_progress() => {
                #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
                if let Some(write)=audio.take()? {
                    let sealed=channel.encrypt_app_payload(&write.frame)?;
                    send_raw_frame(&mut writer,&sealed,max_frame_size).await?;
                    audio.delivered(write);
                }
            }
            frame = inbound_frame_reader.read_frame(
                &mut reader,
                if authorized {
                    InboundFramePhase::AuthorizedBusiness
                } else {
                    InboundFramePhase::PreAuthentication
                },
                max_frame_size,
                inbound_admission.as_ref(),
            ) => {
                let Some(mut frame) = frame? else {
                    files.interrupted().await;
                    break;
                };
                inbound_frame_reader.commit_decoder_growth(&mut frame)?;
                if role == ConnectionRole::Responder && !first_frame_received {
                    let bootstrap_payload = frame.bytes.get(4..).ok_or_else(|| {
                        P2PError::InvalidMessage(
                            "TCP bootstrap frame is missing its length prefix".to_string(),
                        )
                    })?;
                    if let Some(service)=binding.as_ref()
                        && let Ok(message)=serde_json::from_slice::<identity_binding::Envelope>(bootstrap_payload)
                    {
                        if let Some(lease)=admission_lease.as_mut(){
                            lease.transition(if matches!(message,identity_binding::Envelope::Confirm(_)){
                                InboundAdmissionStage::ProtocolIdentityConfirmation
                            } else {InboundAdmissionStage::BootstrapCrypto});
                        }
                        // Only one message is permitted on each bootstrap socket.
                        // Losing the confirmation connection cancels its decision.
                        let mut extra=[0u8;1];
                        let reply=tokio::select!{
                            biased;
                            result=reader.read(&mut extra)=>{
                                result?;
                                return Err(P2PError::Protocol("identity binding connection closed or sent extra data".to_owned()));
                            }
                            result=service.process(message,&identity,policy,callback.as_ref())=>result?,
                        };
                        let encoded = reply.encode()?;
                        send_raw_frame(&mut writer,&encoded,max_frame_size).await?;
                        service.sent(&reply,callback.as_ref())?;
                        break;
                    }
                    if let Ok(AppMessage::KemRefreshRequest(request)) =
                        serde_json::from_slice::<AppMessage>(bootstrap_payload)
                    {
                        if let Some(lease) = admission_lease.as_mut() {
                            lease.transition(InboundAdmissionStage::BootstrapCrypto);
                        }
                        let response = match make_signed_kem_refresh_response(&request, &identity, policy).await {
                            Ok(payload) => {
                                tracing::info!(
                                    suite_count = payload.kem_public_keys.len(),
                                    version = request.version,
                                    "Signed LAN KEM refresh served"
                                );
                                AppMessage::SignedKemRefresh(payload)
                            }
                            Err(error) => {
                                let failure = diagnostic_failure(&request, &error);
                                tracing::warn!(
                                    reason_code = %failure.reason_code,
                                    version = request.version,
                                    "Signed LAN KEM refresh rejected"
                                );
                                AppMessage::KemRefreshFailure(failure)
                            }
                        };
                        let encoded = serde_json::to_vec(&response).map_err(|error| {
                            P2PError::Protocol(format!(
                                "encode SKR-1 bootstrap response failed: {error}"
                            ))
                        })?;
                        send_raw_frame(&mut writer, &encoded, max_frame_size).await?;
                        break;
                    }
                }
                let events = channel.push_inbound_chunk(&frame.bytes).await?;
                if !events.is_empty() && !first_frame_received {
                    first_frame_received = true;
                    if let Some(lease) = admission_lease.as_mut() {
                        lease.transition(InboundAdmissionStage::InitialHandshake);
                    }
                }
                for evt in events {
                    match evt {
                        CrossNetworkInbound::OutboundFrame(raw) => {
                            send_raw_frame(&mut writer, &raw, max_frame_size).await?;
                        }
                        CrossNetworkInbound::HandshakeEstablished(keys) => {
                            established_session_keys = Some(keys.clone());
                            let peer_identity = channel.peer_identity().cloned().ok_or_else(|| {
                                P2PError::HandshakeFailed {
                                    reason: "handshake completed without an authenticated peer identity".to_string(),
                                }
                            })?;
                            peer_device_id = Some(peer_identity.device_id.clone())
                                .filter(|s| !s.trim().is_empty());
                            enforce_inbound_trust_policy(trust_policy, &peer_identity)?;
                            let trust = TrustStore::load()?;
                            authorization = match trust.pairing_pin(&peer_identity) {
                                Ok(pin) => Some(pin),
                                Err(crate::p2p::TrustError::ApprovalRequired) => None,
                                Err(error) => return Err(error.into()),
                            };
                            let persistently_trusted = authorization.is_some();
                            #[cfg(unix)]
                            if peer_addr.is_none() {
                                usb::require_authority(&peer_identity,peer_device_id_hint.as_deref(), expected_peer_fingerprint_hint.as_deref(),keys.suite_id,persistently_trusted)?;
                            }
                            if automatic.as_ref().is_some_and(|a| !persistently_trusted || !a.matches(&peer_identity)) {
                                return Err(P2PError::TrustPolicyViolation("Background connection no longer matches the approved signer".to_owned()));
                            }
                            established = true;
                            authorized = persistently_trusted;
                            last_authenticated_rx = tokio::time::Instant::now();
                            // Both roles must consume a post-Finished comparison. Only
                            // incoming sockets have an inbound resource lease.
                            approval_deadline = (!persistently_trusted).then(|| {
                                tokio::time::Instant::now() + crate::p2p::INBOUND_APPROVAL_DEADLINE
                            });
                            if let Some(lease) = admission_lease.as_mut() {
                                lease.transition(if persistently_trusted {
                                    InboundAdmissionStage::AuthenticatedSession
                                } else {
                                    InboundAdmissionStage::ProtocolIdentityConfirmation
                                });
                            }

                            if established_lease.is_none()
                                && let Some(pair_key) = channel.soa_pair_key() {
                                    established_lease = Some(
                                        SoaEstablishedLease::claim(pair_key)?
                                    );
                                }
                            outgoing_guard = None;

                            if authorized
                                && let Some(peer_id) = peer_device_id.as_ref()
                            {
                                activate_tcp_transfer_keys(
                                    &mut files.lease,
                                    &transfer_keys,
                                    peer_id,
                                    &connection_id,
                                    &keys,
                                );
                            }

                            if let Some(cb) = &callback {
                                cb(TcpControlEvent::HandshakeEstablished {
                                    peer_addr,
                                    connection_id: connection_id.clone(),
                                    peer_device_id: peer_device_id.clone(),
                                    peer_identity: channel.peer_identity().cloned(),
                                    suite: keys.suite_id,
                                    session_keys: Box::new(keys.clone()),
                                    initiated_locally: role == ConnectionRole::Initiator,
                                    persistently_trusted,
                                });
                            }

                            // Send our bounded PQC KEM identity bundle for bootstrap.
                            let advertised_pqc_kem_public_keys =
                                channel.advertised_pqc_kem_public_keys();
                            if !advertised_pqc_kem_public_keys.is_empty() || transfer_keys.is_some() {
                                let bytes = serde_json::to_vec(&build_pairing_identity_exchange(
                                    &identity,
                                    advertised_pqc_kem_public_keys, file_port,
                                ))
                                    .map_err(|error| P2PError::Protocol(format!("encode pairing identity exchange: {error}")))?;
                                let sealed = channel.encrypt_app_payload(&bytes)?;
                                send_raw_frame(&mut writer, &sealed, max_frame_size).await?;
                            }
                            pending_pairing_reply = true;

                            if authorized {
                                flush_queued_tcp_app_payloads(
                                    &mut channel,
                                    &mut writer,
                                    &mut queued_app_plaintexts,
                                    max_frame_size,
                                )
                                .await?;
                            }
                        }
                        CrossNetworkInbound::RekeyCommitted(keys) => {
                            if !established {
                                return Err(P2PError::HandshakeFailed {
                                    reason: "TCP rekey committed before bootstrap establishment"
                                        .to_string(),
                                });
                            }
                            let rekey_identity = channel.peer_identity().cloned().ok_or_else(|| {
                                P2PError::HandshakeFailed {
                                    reason: "TCP rekey committed without an authenticated peer identity"
                                        .to_string(),
                                }
                            })?;
                            enforce_inbound_trust_policy(trust_policy, &rekey_identity)?;
                            if peer_device_id
                                .as_deref()
                                .is_some_and(|expected| expected != rekey_identity.device_id)
                            {
                                return Err(P2PError::TrustPolicyViolation(
                                    "TCP rekey changed the authenticated peer device id"
                                        .to_string(),
                                ));
                            }
                            let rekey_pin = TrustStore::load()?.pairing_pin(&rekey_identity)?;
                            let rekey_is_persistently_trusted = authorization.as_ref() == Some(&rekey_pin);
                            #[cfg(unix)]
                            if peer_addr.is_none() {
                                usb::require_authority(&rekey_identity,peer_device_id_hint.as_deref(),expected_peer_fingerprint_hint.as_deref(),keys.suite_id,rekey_is_persistently_trusted)?;
                            }
                            if !authorized || !rekey_is_persistently_trusted ||
                                automatic.as_ref().is_some_and(|a|!a.matches(&rekey_identity)) {
                                return Err(P2PError::TrustPolicyViolation(
                                    "TCP rekey authority is not persistently trusted"
                                        .to_string(),
                                ));
                            }

                            #[cfg(unix)]
                            { pending_file_route=None; files.outbound_deadline=None; }
                            #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
                            audio.rekey();
                            established_session_keys = Some(keys.clone());
                            last_authenticated_rx = tokio::time::Instant::now();
                            if let Some(peer_id) = peer_device_id.as_ref() {
                                activate_tcp_transfer_keys(
                                    &mut files.lease,
                                    &transfer_keys,
                                    peer_id,
                                    &connection_id,
                                    &keys,
                                );
                            }
                            if let Some(cb) = &callback {
                                let (consumer_ready_tx, consumer_ready_rx) =
                                    tokio::sync::oneshot::channel();
                                cb(TcpControlEvent::RekeyCommitted {
                                    peer_addr,
                                    connection_id: connection_id.clone(),
                                    peer_device_id: peer_device_id.clone(),
                                    peer_identity: rekey_identity.clone(),
                                    suite: keys.suite_id,
                                    session_keys: Box::new(keys.clone()),
                                    consumer_ready_tx,
                                });
                                match tokio::time::timeout(
                                    TCP_REKEY_CONSUMER_DEADLINE,
                                    consumer_ready_rx,
                                )
                                .await
                                {
                                    Ok(Ok(Ok(()))) => {}
                                    Ok(Ok(Err(reason))) => {
                                        return Err(P2PError::Protocol(format!(
                                            "TCP rekey consumer rejected committed keys: {reason}"
                                        )));
                                    }
                                    Ok(Err(_)) => {
                                        return Err(P2PError::Protocol(
                                            "TCP rekey consumer released its readiness owner"
                                                .to_string(),
                                        ));
                                    }
                                    Err(_) => {
                                        return Err(P2PError::Timeout {
                                            stage: "TCP rekey consumer activation",
                                        });
                                    }
                                }
                            }
                            tracing::info!(
                                connection_id = %connection_id,
                                peer = %rekey_identity.device_id,
                                suite = ?keys.suite_id,
                                "TCP rekey committed after Finished verification"
                            );
                        }
                        CrossNetworkInbound::RekeyRejected(reason) => {
                            tracing::warn!(
                                connection_id = %connection_id,
                                ?reason,
                                "TCP rekey was rejected before transport key activation; preserving committed session"
                            );
                        }
                        CrossNetworkInbound::AppPayload(payload) => {
                            return Err(P2PError::Protocol(format!("WebRTC {:?} payload routed to TCP control", payload.packet_type)));
                        }
                        CrossNetworkInbound::TcpAppPayload(plaintext) => {
                            last_authenticated_rx = tokio::time::Instant::now();
                            // Business envelope first (binary).
                            if let Some(env) = BusinessEnvelope::decode(&plaintext) {
                                    if !authorized {
                                        return Err(P2PError::TrustPolicyViolation(
                                            "TCP business payload arrived before persistent peer authorization"
                                                .to_string(),
                                        ));
                                    }
                                    if env.kind == BusinessEnvelopeKind::AudioStream {
                                        if channel.rekey_in_progress(){
                                            return Err(P2PError::Protocol("audio during MAIN rekey".into()));
                                        }
                                        #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
                                        {
                                            audio.receive(env)?;
                                            continue;
                                        }
                                        #[cfg(not(all(target_os = "linux", feature = "audio", feature = "webrtc")))]
                                        return Err(P2PError::Protocol("audio receiver is unavailable in this build".into()));
                                    }
                                    if let Some(cb) = &callback {
                                        cb(TcpControlEvent::RemoteDesktopFrame {
                                            peer_addr,
                                            connection_id: connection_id.clone(),
                                            peer_device_id: peer_device_id.clone(),
                                            timestamp_ns: env.timestamp_ns,
                                            payload: env.payload,
                                        });
                                    }
                                    continue;
                                }

                            // JSON AppMessage.
                            let msg = match serde_json::from_slice::<AppMessage>(&plaintext) {
                                Ok(message) => message,
                                // Text and its receipt are strict MAIN-only discriminators.
                                // They are intentionally absent from WebRTC bootstrap parsing.
                                Err(_) if authorized && !channel.rekey_in_progress() => {
                                    match text_link.offer(&plaintext) {
                                        Ok(()) => {}
                                        Err(super::device_text::Error::Invalid) => {
                                            return Err(P2PError::InvalidMessage("invalid authenticated TCP application payload".into()));
                                        }
                                        Err(error) => tracing::warn!(?error,"No receipt issued for an unavailable conversation"),
                                    }
                                    continue;
                                }
                                Err(_) => return Err(P2PError::InvalidMessage("unexpected TCP application payload outside an approved epoch".into())),
                            };
                            match msg {
                                    AppMessage::PairingIdentityExchange(payload) => {
                                        let pairing = channel.validate_pairing_identity(&payload)?;
                                        if peer_device_id.as_deref().is_some_and(|id| id != pairing.peer().device_id) {
                                            return Err(P2PError::TrustPolicyViolation(
                                                "the authenticated TCP peer changed its device ID".to_string(),
                                            ));
                                        }
                                        #[cfg(unix)]
                                        if transfer_keys.is_some() {
                                            pending_file_route=Some(crate::transfer::classic::Route::from_pairing(
                                                &identity,&pairing,&payload,route.clone())?);
                                        }
                                        #[cfg(unix)]
                                        if peer_addr.is_none() {
                                            let suite=established_session_keys.as_ref().ok_or_else(||P2PError::Protocol("USB identity preceded Finished".into()))?.suite_id;
                                            usb::require_authority(pairing.peer(),peer_device_id_hint.as_deref(),expected_peer_fingerprint_hint.as_deref(),suite,authorized)?;
                                        }
                                        let device_id = pairing.peer().device_id.clone();
                                        enforce_inbound_trust_policy(
                                            trust_policy,
                                            pairing.peer(),
                                        )?;
                                        peer_device_id = Some(device_id.clone());
                                        channel.set_peer_device_id(Some(device_id.clone()));

                                        #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
                                        {
                                            let local=super::soa::canonical_peer_id_bytes(identity.device_id());
                                            let remote=super::soa::canonical_peer_id_bytes(&device_id);
                                            let exact=local!=remote && channel.soa_pair_key()==Some(super::soa::pair_key(local,remote));
                                            let keys=established_session_keys.as_ref().ok_or(P2PError::SessionNotEstablished)?;
                                            if audio.bind(&identity,keys,&pairing,exact).is_err(){
                                                audio.invalidate();
                                                tracing::warn!("Audio capability withheld for an ineligible pairing identity");
                                            } else {
                                                audio.bind_files(transfer_keys.as_ref().and_then(|store|
                                                    crate::transfer::classic::audio::Endpoint::new(store,&connection_id,&route,payload.capabilities.as_deref().unwrap_or_default())));
                                            }
                                        }
                                        let mut trust_store = TrustStore::load()?;
                                        match trust_store.refresh_trusted_peer_kem_keys(&pairing) {
                                            Ok(()) => {
                                                let newly_authorized = !authorized;
                                                let pin = trust_store.pairing_pin(pairing.peer())?;
                                                if authorized && authorization.as_ref() != Some(&pin) {
                                                    return Err(P2PError::TrustPolicyViolation("Pairing changed during the control session".into()));
                                                }
                                                authorization = Some(pin);
                                                authorized = true;
                                                if let Some(lease) = admission_lease.as_mut() {
                                                    lease.transition(InboundAdmissionStage::AuthenticatedSession);
                                                }
                                                approval_deadline = None;
                                                pending_pairing_authority = None;
                                                pending_pairing_decision = None;
                                                let session_keys = established_session_keys.as_ref()
                                                    .ok_or(P2PError::SessionNotEstablished)?;
                                                activate_tcp_transfer_keys(
                                                    &mut files.lease,
                                                    &transfer_keys,
                                                    &device_id,
                                                    &connection_id,
                                                    session_keys,
                                                );
                                                flush_queued_tcp_app_payloads(
                                                    &mut channel,
                                                    &mut writer,
                                                    &mut queued_app_plaintexts,
                                                    max_frame_size,
                                                )
                                                .await?;
                                                if newly_authorized {
                                                    notify_trusted(pairing.peer().clone(), session_keys);
                                                }
                                            }
                                            Err(crate::p2p::TrustError::ApprovalRequired) if authorized => {
                                                // A live owner lost its pin. Retire its routes instead of
                                                // preserving business access behind a new approval prompt.
                                                return Err(P2PError::TrustPolicyViolation(
                                                    "the active TCP pairing was removed".to_string(),
                                                ));
                                            }
                                            Err(crate::p2p::TrustError::ApprovalRequired) => {
                                                tracing::info!(
                                                    peer = %device_id,
                                                    "authenticated TCP pairing candidate remains untrusted pending local SAS approval"
                                                );
                                                let authority = PendingPairingAuthority::from(&pairing);
                                                if let Some(pending) = pending_pairing_authority.as_ref() {
                                                    if pending != &authority {
                                                        return Err(P2PError::TrustPolicyViolation(
                                                            "TCP pairing authority changed while local approval was pending"
                                                                .to_string(),
                                                        ));
                                                    }
                                                    tracing::debug!(
                                                        peer = %device_id,
                                                        "ignoring an idempotent TCP pairing candidate replay"
                                                    );
                                                } else if let Some(callback) = &callback {
                                                    let (decision_tx, decision_rx) =
                                                        tokio::sync::oneshot::channel();
                                                    pending_pairing_authority = Some(authority);
                                                    pending_pairing_decision = Some(decision_rx);
                                                    callback(TcpControlEvent::PairingApprovalRequired {
                                                        peer_addr,
                                                        connection_id: connection_id.clone(),
                                                        pairing,
                                                        decision_tx,
                                                    });
                                                } else {
                                                    return Err(P2PError::TrustPolicyViolation(
                                                        "local TCP peer approval handler is unavailable"
                                                            .to_string(),
                                                    ));
                                                }
                                            }
                                            Err(error) => return Err(error.into()),
                                        }

                                        // Reply with our bundle once (idempotent on the peer).
                                        let advertised_pqc_kem_public_keys =
                                            channel.advertised_pqc_kem_public_keys();
                                        if pending_pairing_reply
                                            && (!advertised_pqc_kem_public_keys.is_empty() || transfer_keys.is_some())
                                        {
                                            let bytes = serde_json::to_vec(&build_pairing_identity_exchange(
                                                &identity,
                                                advertised_pqc_kem_public_keys, file_port,
                                            ))
                                                .map_err(|error| P2PError::Protocol(format!("encode pairing identity exchange: {error}")))?;
                                            let sealed = channel.encrypt_app_payload(&bytes)?;
                                            send_raw_frame(&mut writer, &sealed, max_frame_size).await?;
                                            pending_pairing_reply = false;
                                        }
                                    }
                                    AppMessage::Ping(p) => {
                                        let pong = AppMessage::Pong(crate::p2p::PongPayload { id: p.id });
                                        let bytes = serde_json::to_vec(&pong)
                                            .map_err(|error| P2PError::Protocol(format!("encode TCP pong: {error}")))?;
                                        let sealed = channel.encrypt_app_payload(&bytes)?;
                                        send_raw_frame(&mut writer, &sealed, max_frame_size).await?;
                                    }
                                    AppMessage::Pong(pong) => {
                                        #[cfg(unix)]
                                        if let Some(deadline) = files.outbound_deadline {
                                            if tokio::time::Instant::now() >= deadline {
                                                return Err(P2PError::Timeout { stage: "remote MAIN identity confirmation" });
                                            }
                                            if files.lease.as_ref().is_some_and(|lease| lease.confirm_classic_pong(pong.id)) {
                                                files.outbound_deadline = None;
                                            }
                                        }
                                    }
                                    AppMessage::Heartbeat(heartbeat) => {
                                        if let Some(claimed_device_id) = heartbeat.device_id
                                            && peer_device_id.as_deref()
                                                != Some(claimed_device_id.as_str())
                                        {
                                            return Err(P2PError::TrustPolicyViolation(
                                                "TCP heartbeat device ID does not match the authenticated peer"
                                                    .to_string(),
                                            ));
                                        }
                                    }
                                    AppMessage::Clipboard(_) => {
                                        if !authorized || channel.rekey_in_progress() {
                                            return Err(P2PError::TrustPolicyViolation("Clipboard outside an authenticated epoch".to_owned()));
                                        }
                                        if let Err(error) = text_link.clipboard(&plaintext) {
                                            tracing::debug!(?error,"Declined direct clipboard update");
                                        }
                                    }
                                    AppMessage::AuthenticatedRouteBinding(_) => {
                                        return Err(P2PError::InvalidMessage(
                                            "current-path route binding is restricted to WebRTC"
                                                .to_string(),
                                        ));
                                    }
                                    AppMessage::KemRefreshRequest(_)
                                    | AppMessage::SignedKemRefresh(_)
                                    | AppMessage::KemRefreshFailure(_) => {
                                        return Err(P2PError::InvalidMessage(
                                            "SKR-1 bootstrap control is not an authenticated business payload"
                                                .to_string(),
                                        ));
                                    }
                                }
                        }
                    }
                }
            }
            msg_opt = async {
                match app_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => None,
                }
            }, if app_rx.is_some()
                && !channel.rekey_in_progress()
                && should_poll_tcp_app_queue(authorized, queued_app_plaintexts.len()) => {
                match msg_opt {
                    Some(msg) => {
                        if !authorized {
                            queued_app_plaintexts.push(msg);
                            continue;
                        }
                        let sealed = channel.encrypt_app_payload(&msg.bytes)?;
                        send_raw_frame(&mut writer, &sealed, max_frame_size).await?;
                    }
                    None => {
                        // Sender dropped; disable branch.
                        app_rx = None;
                    }
                }
            }
        }
    }

    // Release exact SOA ownership before notifying observers that reconnect is
    // allowed. Error and cancellation paths are covered by the same RAII drop.
    drop(established_lease.take());

    if let Some(cb) = &callback {
        cb(TcpControlEvent::Disconnected {
            peer_addr,
            connection_id,
        });
    }
    Ok(())
}

fn soa_established_owners() -> &'static StdMutex<HashMap<[u8; 64], u64>> {
    static OWNERS: OnceLock<StdMutex<HashMap<[u8; 64], u64>>> = OnceLock::new();
    OWNERS.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn next_soa_established_generation() -> Result<u64, P2PError> {
    static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);
    let mut generation = NEXT_GENERATION.load(Ordering::Relaxed);
    loop {
        let next = generation.checked_add(1).ok_or_else(|| {
            P2PError::ResourceLimit("SOA established generation exhausted".to_string())
        })?;
        match NEXT_GENERATION.compare_exchange_weak(
            generation,
            next,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(previous) => return Ok(previous),
            Err(current) => generation = current,
        }
    }
}

struct SoaEstablishedLease {
    pair_key: [u8; 64],
    generation: u64,
}

impl SoaEstablishedLease {
    fn claim(pair_key: [u8; 64]) -> Result<Self, P2PError> {
        let generation = next_soa_established_generation()?;
        let mut owners = soa_established_owners().lock().map_err(|_| {
            P2PError::ConnectionFailed("SOA established ownership is unavailable".to_string())
        })?;
        owners.insert(pair_key, generation);
        PeerSessionArbiter::shared().mark_established(pair_key);
        Ok(Self {
            pair_key,
            generation,
        })
    }
}

impl Drop for SoaEstablishedLease {
    fn drop(&mut self) {
        let Ok(mut owners) = soa_established_owners().lock() else {
            // Fail closed: a poisoned ownership registry must not clear an
            // arbiter entry that could belong to a newer live connection.
            return;
        };
        if owners.get(&self.pair_key).copied() != Some(self.generation) {
            return;
        }
        owners.remove(&self.pair_key);
        PeerSessionArbiter::shared().clear_established(self.pair_key);
    }
}

struct SoaOutgoingGuard {
    arbiter: &'static PeerSessionArbiter,
    pair_key: [u8; 64],
    attempt_id: [u8; 16],
}

impl SoaOutgoingGuard {
    fn register(
        arbiter: &'static PeerSessionArbiter,
        ext: SoaExtension,
        superseded: Arc<Notify>,
    ) -> Result<Self, P2PError> {
        let pair_key = super::soa::pair_key(ext.initiator_peer_id, ext.target_peer_id);
        let attempt_id = ext.attempt_id;
        let decision = arbiter.register_outgoing(OutgoingAttempt {
            pair_key,
            initiator_peer_id: ext.initiator_peer_id,
            attempt_id,
            started_at: Instant::now(),
            on_superseded: Box::new(move |_, _| superseded.notify_one()),
        });
        let reason = match decision {
            RegisterDecision::Accepted => {
                return Ok(Self {
                    arbiter,
                    pair_key,
                    attempt_id,
                });
            }
            RegisterDecision::AlreadyConnected => "SOA: already connected",
            RegisterDecision::AlreadyInProgress => "SOA: already in progress",
        };
        Err(P2PError::HandshakeFailed {
            reason: reason.to_owned(),
        })
    }
}

impl Drop for SoaOutgoingGuard {
    fn drop(&mut self) {
        self.arbiter
            .clear_outgoing(self.pair_key, Some(self.attempt_id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn remote_desktop_event_debug_reports_length_without_frame_content() {
        let event = TcpControlEvent::RemoteDesktopFrame {
            peer_addr: Some("127.0.0.1:51820".parse().expect("peer address")),
            connection_id: "local-connection-sentinel".to_string(),
            peer_device_id: Some("remote-device-sentinel".to_string()),
            timestamp_ns: 7,
            payload: b"tcp-frame-content-sentinel".to_vec(),
        };
        let debug = format!("{event:?}");
        assert!(debug.contains("payload_bytes: 26"));
        for secret in [
            "local-connection-sentinel",
            "remote-device-sentinel",
            "tcp-frame-content-sentinel",
        ] {
            assert!(!debug.contains(secret), "debug output exposed {secret}");
        }
    }

    #[tokio::test]
    async fn pairing_deadline_wins_when_decision_is_simultaneously_ready() {
        let (decision_tx, mut decision_rx) = tokio::sync::oneshot::channel();
        decision_tx
            .send(PairingApprovalDecision::Denied)
            .expect("decision receiver remains live");

        let error = await_pairing_decision_until(&mut decision_rx, tokio::time::Instant::now())
            .await
            .expect_err("an approval ready at its deadline must not commit");
        assert!(matches!(
            error,
            P2PError::Timeout {
                stage: "local TCP peer approval"
            }
        ));
    }

    #[tokio::test]
    async fn connection_owner_drop_aborts_task_even_after_mutex_poisoning() {
        let (shutdown, _) = watch::channel(false);
        let (activation, _) = watch::channel(true);
        let (close_result, _) = watch::channel(None);
        let finished = Arc::new(AtomicBool::new(false));
        let task_finished = Arc::clone(&finished);
        let task = tokio::spawn(async move {
            let _finished = TcpControlTaskFinished(task_finished);
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;

        let owner = Arc::new(TcpControlConnectionOwner {
            shutdown,
            activation,
            activated: AtomicBool::new(true),
            close_started: AtomicBool::new(false),
            close_result,
            task: StdMutex::new(Some(task)),
            finished: Arc::clone(&finished),
        });
        let poison_owner = Arc::clone(&owner);
        assert!(
            std::thread::spawn(move || {
                let _guard = poison_owner.task.lock().expect("initial lock");
                panic!("poison TCP task owner for teardown regression");
            })
            .join()
            .is_err()
        );
        assert!(owner.task.is_poisoned());

        drop(owner);
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while !finished.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("aborted task releases its completion owner");
    }

    #[test]
    fn pairing_commit_rechecks_shutdown_and_absolute_deadline() {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        shutdown_tx
            .send(true)
            .expect("shutdown receiver remains live");
        assert!(matches!(
            ensure_pairing_commit_is_live(
                &Some(shutdown_rx),
                Some(tokio::time::Instant::now() + std::time::Duration::from_secs(1)),
            ),
            Err(P2PError::ChannelClosed)
        ));

        assert!(matches!(
            ensure_pairing_commit_is_live(&None, Some(tokio::time::Instant::now())),
            Err(P2PError::Timeout {
                stage: "local TCP peer approval"
            })
        ));
    }

    fn tcp_policy_test_identity() -> LocalIdentity {
        LocalIdentity::generate(
            "12345678-1234-1234-1234-123456789abc".to_string(),
            CryptoSuiteId::classic(),
        )
        .expect("test identity")
    }

    fn tightened_tcp_policy() -> ConnectionSecurityPolicy {
        ConnectionSecurityPolicy::new(
            HandshakePolicy::strict_pqc(),
            ConnectionTrustPolicy {
                block_unknown: true,
                require_verification: true,
            },
        )
    }

    fn assert_default_tcp_policy(policy: ConnectionSecurityPolicy) {
        assert!(!policy.handshake.require_pqc);
        assert!(policy.handshake.allow_classic_fallback);
        assert_eq!(
            policy.handshake.minimum_tier,
            crate::p2p::CryptoTier::Classic
        );
        assert!(!policy.trust.block_unknown);
        assert!(!policy.trust.require_verification);
    }

    fn assert_tightened_tcp_policy(policy: ConnectionSecurityPolicy) {
        assert!(policy.handshake.require_pqc);
        assert!(!policy.handshake.allow_classic_fallback);
        assert_eq!(
            policy.handshake.minimum_tier,
            crate::p2p::CryptoTier::NativePqc
        );
        assert!(policy.trust.block_unknown);
        assert!(policy.trust.require_verification);
    }

    fn approve_global_test_identity(identity: &LocalIdentity) {
        let signing_algorithm = identity.primary_signing_algorithm();
        let signing_public_key = identity
            .signing_public_key(signing_algorithm)
            .expect("test signing public key")
            .to_vec();
        let peer = crate::p2p::PeerIdentity {
            device_id: identity.device_id().to_string(),
            public_key_fingerprint:
                crate::crypto::signature::compute_authoritative_public_key_fingerprint(
                    signing_algorithm,
                    &signing_public_key,
                ),
            signing_algorithm,
            signing_public_key,
            kem_public_key: Vec::new(),
            platform: crate::discovery::Platform::Ubuntu,
            protocol_version: "2".to_string(),
        };
        TrustStore::load()
            .expect("global test trust store")
            .commit_approved_peer(crate::p2p::ApprovedPeerTrustTransaction {
                pairing: crate::p2p::ValidatedPairingIdentity {
                    transcript_hash: vec![0; 32],
                    peer,
                    kem_public_keys: HashMap::new(),
                    verification_code: "123456".to_string(),
                    expires_at: std::time::Instant::now() + crate::p2p::INBOUND_APPROVAL_DEADLINE,
                },
            })
            .expect("approve global test identity");
    }

    #[tokio::test]
    async fn tcp_bootstrap_endpoint_serves_only_pinned_signed_kem_refresh_requests() {
        let suite = CryptoSuiteId::MlKem768Aes256GcmMlDsa65;
        let requester = LocalIdentity::generate("skr-tcp-requester-0001".to_string(), &[suite])
            .expect("requester identity");
        let responder = LocalIdentity::generate("skr-tcp-responder-0001".to_string(), &[suite])
            .expect("responder identity");
        approve_global_test_identity(&requester);

        let requester_algorithm = requester.primary_signing_algorithm();
        let requester_fingerprint =
            crate::crypto::signature::compute_authoritative_public_key_fingerprint(
                requester_algorithm,
                requester
                    .signing_public_key(requester_algorithm)
                    .expect("requester public key"),
            );
        let responder_algorithm = responder.primary_signing_algorithm();
        let responder_fingerprint =
            crate::crypto::signature::compute_authoritative_public_key_fingerprint(
                responder_algorithm,
                responder
                    .signing_public_key(responder_algorithm)
                    .expect("responder public key"),
            );
        let mut request = crate::p2p::KemRefreshRequestPayload {
            platform: None,
            os_version: None,
            q_periapt_auth_profile: None,
            version: crate::p2p::signed_kem_refresh::SKR1_VERSION,
            requester_device_id: requester.device_id().to_string(),
            target_device_id: responder.device_id().to_string(),
            requester_protocol_identity_fingerprint: Some(requester_fingerprint),
            target_protocol_identity_fingerprint: Some(responder_fingerprint.clone()),
            requested_suite_wire_ids: vec![suite.wire_id()],
            policy_require_pqc: true,
            policy_allow_classic_fallback: false,
            policy_hash_hex: None,
            route_scope: "lan".to_string(),
            bonjour_endpoint_digest: None,
            nonce: vec![0x31; 24],
            sent_at: SwiftDateSeconds::now(),
        };
        request.policy_hash_hex = Some(request.expected_policy_hash_hex());

        let service = TcpControlService::new(responder, HandshakePolicy::default_policy());
        let listener = service
            .start_listening_ready("127.0.0.1:0".parse().expect("listener address"))
            .await
            .expect("SKR-1 listener");
        let stream = connect_tcp_endpoint(listener.local_addr())
            .await
            .expect("SKR-1 connection");
        let (mut reader, mut writer) = stream.into_split();
        let encoded = serde_json::to_vec(&AppMessage::KemRefreshRequest(request.clone()))
            .expect("SKR-1 request encoding");
        send_raw_frame(&mut writer, &encoded, DEFAULT_MAX_CONTROL_FRAME_SIZE)
            .await
            .expect("SKR-1 request write");
        let response = receive_bootstrap_control_frame(&mut reader, DEFAULT_MAX_CONTROL_FRAME_SIZE)
            .await
            .expect("SKR-1 response read");
        let signed =
            match serde_json::from_slice::<AppMessage>(&response).expect("SKR-1 response decode") {
                AppMessage::SignedKemRefresh(signed) => signed,
                other => panic!("expected signed KEM refresh, got {other:?}"),
            };
        let verified = verify_signed_kem_refresh_response(
            &request,
            &signed,
            "responder-trust-record",
            &responder_fingerprint,
            None,
        )
        .await
        .expect("wire response signature and binding");
        assert_eq!(
            verified.kem_public_keys.get(&suite),
            Some(
                &signed
                    .kem_public_keys
                    .iter()
                    .find(|key| key.suite_wire_id == suite.wire_id())
                    .expect("response suite")
                    .public_key
            )
        );

        #[cfg(target_os = "linux")]
        {
            let policy = service.policy_for_new_connection().unwrap();
            let negotiated = crate::p2p::KemRefreshRequestPayload::negotiated_request(
                &requester,
                service.identity.device_id(),
                &responder_fingerprint,
                policy,
                Some("5".repeat(64)),
            )
            .unwrap();
            assert_eq!(negotiated.version, 3);
            assert_eq!(negotiated.requested_suite_wire_ids, [suite.wire_id()]);
            let stream = connect_tcp_endpoint(listener.local_addr()).await.unwrap();
            let (mut read, mut write) = stream.into_split();
            let wire =
                serde_json::to_vec(&AppMessage::KemRefreshRequest(negotiated.clone())).unwrap();
            send_raw_frame(&mut write, &wire, DEFAULT_MAX_CONTROL_FRAME_SIZE)
                .await
                .unwrap();
            let reply = receive_bootstrap_control_frame(&mut read, DEFAULT_MAX_CONTROL_FRAME_SIZE)
                .await
                .unwrap();
            let AppMessage::SignedKemRefresh(signed) = serde_json::from_slice(&reply).unwrap()
            else {
                panic!("expected signed SKR-3 response")
            };
            assert_eq!(
                signed.permitted_suite_wire_ids.as_deref(),
                Some([suite.wire_id()].as_slice())
            );
            let validated = verify_signed_kem_refresh_response(
                &negotiated,
                &signed,
                service.identity.device_id(),
                &responder_fingerprint,
                None,
            )
            .await
            .unwrap();
            assert_eq!(validated.kem_public_keys, verified.kem_public_keys);
            assert_eq!(
                make_signed_kem_refresh_response(&negotiated, &service.identity, policy)
                    .await
                    .unwrap(),
                signed
            );
            let classic = ConnectionSecurityPolicy {
                local_crypto_suite_policy: crate::p2p::LocalCryptoSuitePolicy::ClassicOnly,
                ..policy
            };
            assert!(matches!(
                make_signed_kem_refresh_response(&negotiated, &service.identity, classic).await,
                Err(crate::p2p::signed_kem_refresh::SignedKemRefreshError::RequestReplay)
            ));
            let mut fresh = negotiated;
            fresh.nonce[0] ^= 1;
            let empty = make_signed_kem_refresh_response(&fresh, &service.identity, classic)
                .await
                .unwrap();
            assert!(empty.kem_public_keys.is_empty());
            assert_eq!(empty.permitted_suite_wire_ids, Some(vec![]));
            assert!(matches!(
                verify_signed_kem_refresh_response(
                    &fresh,
                    &empty,
                    service.identity.device_id(),
                    &responder_fingerprint,
                    None
                )
                .await,
                Err(crate::p2p::signed_kem_refresh::SignedKemRefreshError::RequestedKemUnavailable)
            ));
        }

        let mut untrusted_request = request.clone();
        untrusted_request.requester_device_id = "skr-tcp-untrusted-0001".to_string();
        untrusted_request.requester_protocol_identity_fingerprint = Some("c".repeat(64));
        untrusted_request.nonce = vec![0x32; 24];
        untrusted_request.sent_at = SwiftDateSeconds::now();
        let stream = connect_tcp_endpoint(listener.local_addr())
            .await
            .expect("untrusted SKR-1 connection");
        let (mut reader, mut writer) = stream.into_split();
        let encoded = serde_json::to_vec(&AppMessage::KemRefreshRequest(untrusted_request))
            .expect("untrusted SKR-1 request encoding");
        send_raw_frame(&mut writer, &encoded, DEFAULT_MAX_CONTROL_FRAME_SIZE)
            .await
            .expect("untrusted SKR-1 request write");
        let response = receive_bootstrap_control_frame(&mut reader, DEFAULT_MAX_CONTROL_FRAME_SIZE)
            .await
            .expect("untrusted SKR-1 response read");
        match serde_json::from_slice::<AppMessage>(&response)
            .expect("untrusted SKR-1 response decode")
        {
            AppMessage::KemRefreshFailure(failure) => assert_eq!(
                failure.reason_code,
                "requester_protocol_identity_not_pinned"
            ),
            other => panic!("untrusted requester received unexpected response {other:?}"),
        }

        listener.shutdown().await.expect("listener shutdown");
        TrustStore::load()
            .expect("global test trust store")
            .remove_peer(requester.device_id())
            .expect("remove requester test trust");
    }

    #[test]
    fn tcp_policy_snapshot_supports_tightening_invalid_and_recovery() {
        let service = TcpControlService::new(
            tcp_policy_test_identity(),
            HandshakePolicy::default_policy(),
        );
        let publisher = service.policy_publisher();

        let frozen_default = service
            .policy_for_new_connection()
            .expect("default policy snapshot");
        assert_default_tcp_policy(frozen_default);

        publisher.publish_valid(tightened_tcp_policy());
        assert_tightened_tcp_policy(
            service
                .policy_for_new_connection()
                .expect("tightened policy snapshot"),
        );
        assert_default_tcp_policy(frozen_default);

        publisher.publish_invalid();
        assert!(matches!(
            service.policy_for_new_connection(),
            Err(P2PError::TrustPolicyViolation(_))
        ));

        let recovered = ConnectionSecurityPolicy::new(
            HandshakePolicy::default_policy(),
            ConnectionTrustPolicy::default(),
        );
        publisher.publish_valid(recovered);
        assert_default_tcp_policy(
            service
                .policy_for_new_connection()
                .expect("recovered policy snapshot"),
        );
    }

    #[test]
    fn tcp_pairing_bundle_uses_the_frozen_channel_capability_intersection() {
        let identity =
            LocalIdentity::generate("tcp-classic-capability".to_string(), CryptoSuiteId::all())
                .expect("hybrid test identity");
        let wire_policy = HandshakePolicy {
            require_pqc: false,
            allow_classic_fallback: false,
            minimum_tier: crate::p2p::CryptoTier::Classic,
            require_secure_enclave_pop: false,
        };
        let channel = CrossNetworkChannel::new_initiator_with_limit_and_crypto_policy(
            identity.clone(),
            wire_policy,
            crate::p2p::LocalCryptoSuitePolicy::ClassicOnly,
            DEFAULT_MAX_CONTROL_FRAME_SIZE,
            crate::p2p::ApplicationTransport::TcpControl,
        )
        .expect("classic-only channel");
        let advertised = channel.advertised_pqc_kem_public_keys();
        assert!(advertised.is_empty());
        let AppMessage::PairingIdentityExchange(payload) =
            build_pairing_identity_exchange(&identity, advertised, None)
        else {
            panic!("pairing helper must build an identity exchange");
        };
        assert!(payload.kem_public_keys.is_empty());
    }

    #[tokio::test]
    async fn tcp_policy_snapshot_is_coherent_during_concurrent_publication() {
        let service = TcpControlService::new(
            tcp_policy_test_identity(),
            HandshakePolicy::default_policy(),
        );
        let publisher = service.policy_publisher();

        let writer = tokio::spawn(async move {
            for iteration in 0..2_000 {
                if iteration % 2 == 0 {
                    publisher.publish_valid(ConnectionSecurityPolicy::new(
                        HandshakePolicy::default_policy(),
                        ConnectionTrustPolicy::default(),
                    ));
                } else {
                    publisher.publish_valid(tightened_tcp_policy());
                }
                tokio::task::yield_now().await;
            }
        });

        for _ in 0..2_000 {
            let policy = service
                .policy_for_new_connection()
                .expect("writer publishes only valid policy snapshots");
            let is_default = !policy.handshake.require_pqc
                && policy.handshake.allow_classic_fallback
                && !policy.trust.block_unknown
                && !policy.trust.require_verification;
            let is_tightened = policy.handshake.require_pqc
                && !policy.handshake.allow_classic_fallback
                && policy.trust.block_unknown
                && policy.trust.require_verification;
            assert!(
                is_default || is_tightened,
                "a reader must never observe fields from different publications"
            );
            tokio::task::yield_now().await;
        }
        writer.await.expect("policy writer task");
    }

    #[tokio::test]
    async fn invalid_tcp_policy_rejects_new_outbound_before_transport_connect() {
        let service = TcpControlService::new(
            tcp_policy_test_identity(),
            HandshakePolicy::default_policy(),
        );
        service.policy_publisher().publish_invalid();
        let error = match service
            .connect("127.0.0.1:9".parse().expect("outbound address"))
            .await
        {
            Ok(_) => panic!("invalid policy must reject the outbound handshake"),
            Err(error) => error,
        };
        assert!(matches!(error, P2PError::TrustPolicyViolation(_)));
    }

    #[tokio::test]
    async fn prepared_outbound_connection_emits_nothing_until_owner_activation() {
        let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("test listener");
        let peer_addr = listener.local_addr().expect("test listener address");
        let peer_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("prepared socket accepted");
            let mut byte = [0_u8; 1];
            let _ = stream.read(&mut byte).await;
        });

        let mut service = TcpControlService::new(
            tcp_policy_test_identity(),
            HandshakePolicy::default_policy(),
        );
        let (event_tx, mut event_rx) = tokio::sync::mpsc::channel(4);
        service.on_event(move |event| {
            let kind = match event {
                TcpControlEvent::OutgoingConnected { .. } => "outgoing-connected",
                TcpControlEvent::Failed { .. } => "failed",
                TcpControlEvent::Disconnected { .. } => "disconnected",
                _ => "other",
            };
            let _ = event_tx.try_send(kind);
        });

        let prepared = service
            .prepare_connect(peer_addr)
            .await
            .expect("prepare outbound TCP connection");
        let registered_owner = prepared.task_handle();
        assert!(!registered_owner.is_finished());
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), event_rx.recv())
                .await
                .is_err(),
            "a prepared task must not emit protocol events before activation"
        );

        let active = prepared.activate().expect("activate registered TCP owner");
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(1), event_rx.recv())
                .await
                .expect("activation event deadline"),
            Some("outgoing-connected")
        );
        active.close().await.expect("active connection cleanup");
        tokio::time::timeout(std::time::Duration::from_secs(1), peer_task)
            .await
            .expect("peer cleanup deadline")
            .expect("peer task");
    }

    #[tokio::test]
    async fn invalid_tcp_policy_rejects_new_inbound_and_recovers_without_rebind() {
        let mut service = TcpControlService::new(
            tcp_policy_test_identity(),
            HandshakePolicy::default_policy(),
        );
        let publisher = service.policy_publisher();
        publisher.publish_invalid();
        let (failure_tx, failure_rx) = tokio::sync::oneshot::channel();
        let failure_tx = StdMutex::new(Some(failure_tx));
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let accepted_tx = StdMutex::new(Some(accepted_tx));
        service.on_event(move |event| match event {
            TcpControlEvent::Failed { error, .. } => {
                if let Ok(mut sender) = failure_tx.lock()
                    && let Some(sender) = sender.take()
                {
                    drop(sender.send(error));
                }
            }
            TcpControlEvent::IncomingAccepted { .. } => {
                if let Ok(mut sender) = accepted_tx.lock()
                    && let Some(sender) = sender.take()
                {
                    assert!(
                        sender.send(()).is_ok(),
                        "test acceptance receiver must remain available"
                    );
                }
            }
            _ => {}
        });
        let listener = service
            .start_listening_ready("127.0.0.1:0".parse().expect("listener address"))
            .await
            .expect("listener remains available while policy is invalid");
        let _stream = TcpStream::connect(listener.local_addr())
            .await
            .expect("connect to policy-gated listener");
        let error = tokio::time::timeout(std::time::Duration::from_secs(2), failure_rx)
            .await
            .expect("inbound rejection deadline")
            .expect("failure event owner");
        assert!(error.contains("new handshakes are disabled"));

        publisher.publish_valid(ConnectionSecurityPolicy::new(
            HandshakePolicy::default_policy(),
            ConnectionTrustPolicy::default(),
        ));
        assert_default_tcp_policy(
            service
                .policy_for_new_connection()
                .expect("listener policy recovers without rebinding"),
        );
        let _recovered_stream = TcpStream::connect(listener.local_addr())
            .await
            .expect("connect after policy recovery");
        tokio::time::timeout(std::time::Duration::from_secs(2), accepted_rx)
            .await
            .expect("recovered inbound acceptance deadline")
            .expect("acceptance event owner");
        listener.shutdown().await.expect("listener shutdown");
    }

    fn soa_pair_key(seed: u8) -> [u8; 64] {
        [seed; 64]
    }

    fn soa_probe_attempt(pair_key: [u8; 64], seed: u8) -> OutgoingAttempt {
        OutgoingAttempt {
            pair_key,
            initiator_peer_id: [seed; 32],
            attempt_id: [seed; 16],
            started_at: Instant::now(),
            on_superseded: Box::new(|_, _| {}),
        }
    }

    #[tokio::test]
    async fn listener_reports_bound_address_and_rejects_conflicting_bind() {
        let identity = LocalIdentity::generate(
            "12345678-1234-1234-1234-123456789abc".to_string(),
            CryptoSuiteId::classic(),
        )
        .expect("test identity");
        let service = TcpControlService::new(identity.clone(), HandshakePolicy::default());
        let listener = service
            .start_listening_ready("127.0.0.1:0".parse().expect("bind address"))
            .await
            .expect("listener bind");
        let local_addr = listener.local_addr();
        assert_ne!(local_addr.port(), 0);

        let conflicting_service = TcpControlService::new(identity, HandshakePolicy::default());
        let error = match conflicting_service.start_listening_ready(local_addr).await {
            Ok(_) => panic!("a bound port must reject a second listener"),
            Err(error) => error,
        };
        assert!(matches!(error, P2PError::ConnectionFailed(_)));
    }

    #[tokio::test]
    async fn tcp_frame_reader_preserves_partial_progress_and_exact_budget() {
        let controller = InboundWorkAdmissionController::test_with_retained_byte_limit(1_024);
        let payload = b"bounded frame";
        let framed = encode_frame_with_limit(payload, 128).expect("framed payload");
        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer
            .write_all(&framed[..1])
            .await
            .expect("first prefix byte");

        let mut frame_reader = TcpInboundFrameReader::new();
        let cancelled = tokio::time::timeout(
            std::time::Duration::from_millis(20),
            frame_reader.read_frame(
                &mut reader,
                InboundFramePhase::PreAuthentication,
                128,
                &controller,
            ),
        )
        .await;
        assert!(cancelled.is_err(), "partial prefix must remain pending");
        assert_eq!(controller.available_retained_bytes(), 1_024);

        writer
            .write_all(&framed[1..6])
            .await
            .expect("remaining prefix and partial body");
        let cancelled = tokio::time::timeout(
            std::time::Duration::from_millis(20),
            frame_reader.read_frame(
                &mut reader,
                InboundFramePhase::AuthorizedBusiness,
                128,
                &controller,
            ),
        )
        .await;
        assert!(cancelled.is_err(), "partial body must remain pending");
        writer
            .write_all(&framed[6..])
            .await
            .expect("remaining body");

        let mut frame = frame_reader
            .read_frame(
                &mut reader,
                InboundFramePhase::AuthorizedBusiness,
                128,
                &controller,
            )
            .await
            .expect("frame read")
            .expect("complete frame");
        assert_eq!(frame.bytes, framed);
        let framed_bytes = framed.len();
        assert_eq!(
            controller.available_retained_bytes(),
            1_024
                - framed_bytes
                    * (TCP_DECODER_RETAINED_BYTE_MULTIPLIER
                        + TCP_TRANSIENT_RETAINED_BYTE_MULTIPLIER)
        );
        frame_reader
            .commit_decoder_growth(&mut frame)
            .expect("decoder reservation");
        drop(frame);
        assert_eq!(
            controller.available_retained_bytes(),
            1_024 - framed_bytes * TCP_DECODER_RETAINED_BYTE_MULTIPLIER
        );
        drop(frame_reader);
        assert_eq!(controller.available_retained_bytes(), 1_024);
    }

    #[tokio::test]
    async fn tcp_decoder_growth_merges_into_one_retained_byte_lease() {
        let controller = InboundWorkAdmissionController::test_with_retained_byte_limit(8_192);
        let (mut writer, mut reader) = tokio::io::duplex(1_024);
        let mut frame_reader = TcpInboundFrameReader::new();

        for payload_bytes in [8usize, 17, 33, 65] {
            let framed =
                encode_frame_with_limit(&vec![0xA5; payload_bytes], 128).expect("bounded frame");
            writer.write_all(&framed).await.expect("frame write");
            let mut frame = frame_reader
                .read_frame(
                    &mut reader,
                    InboundFramePhase::AuthorizedBusiness,
                    128,
                    &controller,
                )
                .await
                .expect("frame read")
                .expect("complete frame");
            frame_reader
                .commit_decoder_growth(&mut frame)
                .expect("decoder growth commit");
            drop(frame);
            assert_eq!(frame_reader.decoder_permit_lease_count(), 1);
        }

        drop(frame_reader);
        assert_eq!(controller.available_retained_bytes(), 8_192);
    }

    #[tokio::test]
    async fn tcp_frame_phase_is_frozen_at_first_prefix_byte() {
        let controller = InboundWorkAdmissionController::test_with_retained_byte_limit(1);
        let declared = (crate::p2p::admission::MAXIMUM_PRE_AUTHENTICATION_FRAME_BYTES + 1) as u32;
        let prefix = declared.to_be_bytes();
        let (mut writer, mut reader) = tokio::io::duplex(8);
        writer
            .write_all(&prefix[..1])
            .await
            .expect("first prefix byte");
        let mut frame_reader = TcpInboundFrameReader::new();
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(20),
                frame_reader.read_frame(
                    &mut reader,
                    InboundFramePhase::PreAuthentication,
                    DEFAULT_MAX_CONTROL_FRAME_SIZE,
                    &controller,
                ),
            )
            .await
            .is_err()
        );
        writer
            .write_all(&prefix[1..])
            .await
            .expect("remaining prefix");
        let error = frame_reader
            .read_frame(
                &mut reader,
                InboundFramePhase::AuthorizedBusiness,
                DEFAULT_MAX_CONTROL_FRAME_SIZE,
                &controller,
            )
            .await
            .unwrap_err();
        assert!(matches!(error, P2PError::InvalidMessage(_)));
        assert!(error.to_string().contains("pre-authentication"));
        assert_eq!(controller.available_retained_bytes(), 1);
    }

    #[tokio::test]
    async fn tcp_frame_reader_releases_partial_body_on_connection_drop() {
        let controller = InboundWorkAdmissionController::test_with_retained_byte_limit(1_024);
        let payload = b"partial body";
        let framed = encode_frame_with_limit(payload, 128).expect("framed payload");
        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer
            .write_all(&framed[..6])
            .await
            .expect("prefix and partial body");
        drop(writer);

        let mut frame_reader = TcpInboundFrameReader::new();
        let error = frame_reader
            .read_frame(
                &mut reader,
                InboundFramePhase::PreAuthentication,
                128,
                &controller,
            )
            .await
            .unwrap_err();
        assert!(matches!(error, P2PError::Protocol(_)));
        assert!(controller.available_retained_bytes() < 1_024);
        drop(frame_reader);
        assert_eq!(controller.available_retained_bytes(), 1_024);
    }

    #[test]
    fn tcp_outbound_payload_and_pending_authorization_bounds_are_explicit() {
        assert!(matches!(
            validate_tcp_outbound_app_payload(0, DEFAULT_MAX_CONTROL_FRAME_SIZE),
            Err(P2PError::InvalidMessage(_))
        ));
        validate_tcp_outbound_app_payload(1, DEFAULT_MAX_CONTROL_FRAME_SIZE)
            .expect("one byte consumes one permit");
        let empty_wire_bytes =
            tcp_encrypted_wire_frame_bytes(0).expect("fixed encrypted wire overhead");
        let maximum_wire_bytes = DEFAULT_MAX_CONTROL_FRAME_SIZE
            .checked_add(std::mem::size_of::<u32>())
            .expect("wire maximum");
        let maximum_plaintext_bytes = maximum_wire_bytes - empty_wire_bytes;
        validate_tcp_outbound_app_payload(maximum_plaintext_bytes, DEFAULT_MAX_CONTROL_FRAME_SIZE)
            .expect("exact final wire maximum");
        assert_eq!(
            tcp_encrypted_wire_frame_bytes(maximum_plaintext_bytes).unwrap(),
            maximum_wire_bytes
        );
        assert!(matches!(
            validate_tcp_outbound_app_payload(
                maximum_plaintext_bytes + 1,
                DEFAULT_MAX_CONTROL_FRAME_SIZE,
            ),
            Err(P2PError::InvalidMessage(_))
        ));

        let business_header_bytes = BusinessEnvelope::remote_desktop_frame(0, Vec::new())
            .encode()
            .len();
        let maximum_remote_payload = maximum_plaintext_bytes - business_header_bytes;
        validate_tcp_outbound_app_payload(
            business_header_bytes + maximum_remote_payload,
            DEFAULT_MAX_CONTROL_FRAME_SIZE,
        )
        .expect("exact remote desktop wire maximum");
        assert!(matches!(
            validate_tcp_outbound_app_payload(
                business_header_bytes + maximum_remote_payload + 1,
                DEFAULT_MAX_CONTROL_FRAME_SIZE,
            ),
            Err(P2PError::InvalidMessage(_))
        ));
        assert!(!should_poll_tcp_app_queue(
            false,
            MAX_TCP_PENDING_AUTHORIZATION_PAYLOADS
        ));
        assert!(should_poll_tcp_app_queue(
            false,
            MAX_TCP_PENDING_AUTHORIZATION_PAYLOADS - 1
        ));
        assert!(should_poll_tcp_app_queue(
            true,
            MAX_TCP_PENDING_AUTHORIZATION_PAYLOADS
        ));
    }

    #[test]
    fn soa_established_lease_is_generation_bound() {
        let pair_key = soa_pair_key(201);
        let old = SoaEstablishedLease::claim(pair_key).expect("old established owner");
        let new = SoaEstablishedLease::claim(pair_key).expect("new established owner");
        drop(old);

        assert_eq!(
            PeerSessionArbiter::shared().register_outgoing(soa_probe_attempt(pair_key, 202)),
            RegisterDecision::AlreadyConnected
        );
        drop(new);
        let attempt_id = [203; 16];
        assert_eq!(
            PeerSessionArbiter::shared().register_outgoing(OutgoingAttempt {
                attempt_id,
                ..soa_probe_attempt(pair_key, 203)
            }),
            RegisterDecision::Accepted
        );
        PeerSessionArbiter::shared().clear_outgoing(pair_key, Some(attempt_id));
    }

    #[tokio::test]
    async fn soa_established_lease_releases_on_task_abort() {
        let pair_key = soa_pair_key(211);
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _lease = SoaEstablishedLease::claim(pair_key).expect("established owner");
            ready_tx.send(()).expect("ready receiver");
            std::future::pending::<()>().await;
        });
        ready_rx.await.expect("lease acquired");
        task.abort();
        assert!(task.await.expect_err("task cancellation").is_cancelled());

        let attempt_id = [212; 16];
        assert_eq!(
            PeerSessionArbiter::shared().register_outgoing(OutgoingAttempt {
                attempt_id,
                ..soa_probe_attempt(pair_key, 212)
            }),
            RegisterDecision::Accepted
        );
        PeerSessionArbiter::shared().clear_outgoing(pair_key, Some(attempt_id));
    }

    #[test]
    fn soa_established_lease_releases_on_early_error() {
        let pair_key = soa_pair_key(221);
        let result = (|| -> Result<(), P2PError> {
            let _lease = SoaEstablishedLease::claim(pair_key)?;
            Err(P2PError::InvalidMessage("malformed TCP frame".to_string()))
        })();
        assert!(matches!(result, Err(P2PError::InvalidMessage(_))));

        let attempt_id = [222; 16];
        assert_eq!(
            PeerSessionArbiter::shared().register_outgoing(OutgoingAttempt {
                attempt_id,
                ..soa_probe_attempt(pair_key, 222)
            }),
            RegisterDecision::Accepted
        );
        PeerSessionArbiter::shared().clear_outgoing(pair_key, Some(attempt_id));
    }

    #[test]
    fn malformed_peer_kem_is_rejected_before_persistence() {
        use crate::crypto::signature::{
            SignatureAlgorithm, compute_authoritative_public_key_fingerprint,
        };
        use crate::discovery::Platform;
        use crate::p2p::{HandshakeRole, PairingAdmissionCoordinator, PeerIdentity};

        let signing_public_key = vec![1; SignatureAlgorithm::Ed25519.public_key_size()];
        let peer = PeerIdentity {
            device_id: "peer-00000000001".to_string(),
            public_key_fingerprint: compute_authoritative_public_key_fingerprint(
                SignatureAlgorithm::Ed25519,
                &signing_public_key,
            ),
            signing_algorithm: SignatureAlgorithm::Ed25519,
            signing_public_key,
            kem_public_key: Vec::new(),
            platform: Platform::Unknown,
            protocol_version: "1".to_string(),
        };
        let keys = SessionKeys {
            send_control_key: vec![1; 32],
            recv_control_key: vec![2; 32],
            send_video_key: vec![3; 32],
            recv_video_key: vec![4; 32],
            send_file_key: vec![5; 32],
            recv_file_key: vec![6; 32],
            suite_id: CryptoSuiteId::X25519Aes256GcmEd25519,
            epoch: 0,
            role: HandshakeRole::Responder,
            transcript_hash: vec![7; 32],
        };
        let payload = PairingIdentityExchangePayload {
            file_transfer_port: None,
            capabilities: None,
            account_display_name: None,
            nebula_id: None,
            protocol_identity_public_keys: None,
            device_id: "peer-00000000001".to_string(),
            kem_public_keys: vec![KemPublicKeyInfo {
                suite_wire_id: CryptoSuiteId::MlKem768Aes256GcmMlDsa65.wire_id(),
                public_key: vec![1, 2, 3],
            }],
            device_name: None,
            model_name: None,
            platform: None,
            os_version: None,
            chip: None,
            remote_video_formats: None,
            sent_at: SwiftDateSeconds::now(),
        };

        let error = PairingAdmissionCoordinator::bind_authenticated_payload(&peer, &keys, &payload)
            .unwrap_err();
        assert!(error.to_string().contains("length"));
    }
}

#[cfg(test)]
mod dial_preference_tests {
    use super::*;
    #[tokio::test]
    async fn configured_socket_retries_preserve_first_failure_by_default_and_never_retry_policy_errors()
     {
        let mut count = 0;
        let result: Result<(), _> = dial_with_retry(0, || {
            count += 1;
            std::future::ready(Err(P2PError::TransportUnavailable("unreachable".into())))
        })
        .await;
        assert!(result.is_err());
        assert_eq!(count, 1);
        let mut count = 0;
        let result: Result<(), _> = dial_with_retry(2, || {
            count += 1;
            std::future::ready(if count == 1 {
                Err(P2PError::TransportUnavailable("unreachable".into()))
            } else {
                Ok(())
            })
        })
        .await;
        assert!(result.is_ok());
        assert_eq!(count, 2);
        let mut count = 0;
        let result: Result<(), _> = dial_with_retry(3, || {
            count += 1;
            std::future::ready(Err(P2PError::HandshakeFailed {
                reason: "verification".into(),
            }))
        })
        .await;
        assert!(result.is_err());
        assert_eq!(count, 1);
    }
}
