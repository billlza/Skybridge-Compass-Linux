//! P2P Connection
//!
//! Connection management and session handling.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Once;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{Endpoint, RecvStream, SendStream, StreamId};
use rcgen::generate_simple_self_signed;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::AsyncWriteExt;
use tokio::sync::{Mutex as AsyncMutex, Notify, RwLock, Semaphore, mpsc};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, info, warn};

use super::TrustStore;
use super::admission::{
    InboundAdmissionError, InboundFramePhase, MAXIMUM_INBOUND_CONNECTIONS,
    MAXIMUM_INBOUND_RETAINED_BYTES,
};
use super::driver::{HandshakeDriver, LocalIdentity};
use super::messages::{HandshakeMessage, P2PMessage, P2PMessageType};
use super::types::{LogicalChannel, P2PError, PeerIdentity, SessionKeys};
use super::{
    ConnectionSecurityPolicy, ConnectionSecurityPolicyPublisher, InboundAdmissionLease,
    InboundWorkAdmissionController,
};
use crate::crypto::provider::CryptoProvider;
use crate::crypto::signature::compute_authoritative_public_key_fingerprint;
use crate::crypto::suite::CryptoSuite;
use crate::remote::{UltraStreamCodec, UltraStreamSender, UltraStreamSession};
use crate::transfer::{TransferKeyLease, TransferKeyStore};

const QUIC_SERVER_NAME: &str = "skybridge";
const QUIC_CANONICAL_ALPN: &[u8] = b"skybridge-sbq/2";
const QUIC_AEAD_AAD_DOMAIN: &[u8] = b"SkyBridge-SBQ-AEAD-v2";
const QUIC_AEAD_KDF_SALT: &[u8] = b"SkyBridge-SBQ-Envelope-Key-v2";
const QUIC_AEAD_NONCE_PREFIX: &[u8; 8] = b"SBQ2AEAD";
const QUIC_VIDEO_REPLAY_WINDOW_BITS: u32 = u64::BITS;
const MAX_P2P_MESSAGE_SIZE: usize = 8 * 1024 * 1024;
// Accounts the stream/datagram buffer, parsed envelope, AEAD input, and
// decrypted payload while the handler owns them concurrently.
const QUIC_INBOUND_RETAINED_BYTE_MULTIPLIER: usize = 4;
const MAX_P2P_INBOUND_STREAMS: usize = 4;
const MAX_P2P_OUTBOUND_QUEUE_ITEMS: usize = 4;
const QUIC_TRANSPORT_RETAINED_BYTES_PER_CONNECTION: usize =
    MAXIMUM_INBOUND_RETAINED_BYTES / MAXIMUM_INBOUND_CONNECTIONS;
const QUIC_DATAGRAM_RECEIVE_BUFFER_BYTES: usize = 1024 * 1024;
const QUIC_CONNECTION_RECEIVE_WINDOW_BYTES: u32 =
    (QUIC_TRANSPORT_RETAINED_BYTES_PER_CONNECTION - QUIC_DATAGRAM_RECEIVE_BUFFER_BYTES) as u32;
const QUIC_STREAM_RECEIVE_WINDOW_BYTES: u32 = 768 * 1024;
const QUIC_DATAGRAM_SEND_BUFFER_BYTES: usize = 1024 * 1024;
const QUIC_FRAME_PAYLOAD_DEADLINE: Duration = Duration::from_secs(12);
const QUIC_WRITE_DEADLINE: Duration = Duration::from_secs(12);
const QUIC_TASK_SHUTDOWN_DEADLINE: Duration = Duration::from_secs(3);
const QUIC_MANAGER_SHUTDOWN_DEADLINE: Duration = Duration::from_secs(6);
type ConnectionEstablishedCallback = Arc<dyn Fn(String, Option<String>) + Send + Sync>;
type ConnectionClosedCallback = Arc<dyn Fn(String) + Send + Sync>;
type SharedConnectionMap = Arc<RwLock<HashMap<String, Arc<RwLock<P2PConnection>>>>>;
static RUSTLS_PROVIDER_INIT: Once = Once::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuicMessageSource {
    #[cfg(test)]
    Direct,
    Reliable(StreamId),
    Datagram,
}

impl QuicMessageSource {
    fn transport(self) -> QuicTransport {
        match self {
            #[cfg(test)]
            Self::Direct => QuicTransport::Reliable,
            Self::Reliable(_) => QuicTransport::Reliable,
            Self::Datagram => QuicTransport::Datagram,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuicTransport {
    Reliable,
    Datagram,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct QuicMessageRoute {
    channel: LogicalChannel,
    transport: QuicTransport,
}

struct QuicEnvelopeKeys {
    send_control: Vec<u8>,
    recv_control: Vec<u8>,
    send_video: Vec<u8>,
    recv_video: Vec<u8>,
    send_file: Vec<u8>,
    recv_file: Vec<u8>,
}

impl QuicEnvelopeKeys {
    fn derive(session_keys: &SessionKeys) -> Result<Self, P2PError> {
        Ok(Self {
            send_control: derive_quic_envelope_key(
                session_keys.send_key_for_channel(LogicalChannel::Control),
                LogicalChannel::Control,
            )?,
            recv_control: derive_quic_envelope_key(
                session_keys.recv_key_for_channel(LogicalChannel::Control),
                LogicalChannel::Control,
            )?,
            send_video: derive_quic_envelope_key(
                session_keys.send_key_for_channel(LogicalChannel::Video),
                LogicalChannel::Video,
            )?,
            recv_video: derive_quic_envelope_key(
                session_keys.recv_key_for_channel(LogicalChannel::Video),
                LogicalChannel::Video,
            )?,
            send_file: derive_quic_envelope_key(
                session_keys.send_key_for_channel(LogicalChannel::File),
                LogicalChannel::File,
            )?,
            recv_file: derive_quic_envelope_key(
                session_keys.recv_key_for_channel(LogicalChannel::File),
                LogicalChannel::File,
            )?,
        })
    }

    fn send_key(&self, channel: LogicalChannel) -> &[u8] {
        match channel {
            LogicalChannel::Control => &self.send_control,
            LogicalChannel::Video => &self.send_video,
            LogicalChannel::File => &self.send_file,
        }
    }

    fn recv_key(&self, channel: LogicalChannel) -> &[u8] {
        match channel {
            LogicalChannel::Control => &self.recv_control,
            LogicalChannel::Video => &self.recv_video,
            LogicalChannel::File => &self.recv_file,
        }
    }
}

fn derive_quic_envelope_key(base_key: &[u8], channel: LogicalChannel) -> Result<Vec<u8>, P2PError> {
    let mut info = Vec::with_capacity(QUIC_AEAD_AAD_DOMAIN.len() + channel.hkdf_info().len() + 1);
    info.extend_from_slice(QUIC_AEAD_AAD_DOMAIN);
    info.push(0);
    info.extend_from_slice(channel.hkdf_info());
    Ok(crate::crypto::kdf::derive_key(
        base_key,
        Some(QUIC_AEAD_KDF_SALT),
        &info,
        32,
    )?)
}

fn validate_quic_message_route(
    message_type: P2PMessageType,
    channel: u8,
    actual_transport: Option<QuicTransport>,
) -> Result<QuicMessageRoute, P2PError> {
    let expected = match message_type {
        P2PMessageType::VideoFrame => QuicMessageRoute {
            channel: LogicalChannel::Video,
            transport: QuicTransport::Datagram,
        },
        P2PMessageType::FileMetadata | P2PMessageType::FileChunk | P2PMessageType::FileAck => {
            QuicMessageRoute {
                channel: LogicalChannel::File,
                transport: QuicTransport::Reliable,
            }
        }
        P2PMessageType::HandshakeInit
        | P2PMessageType::HandshakeResponse
        | P2PMessageType::HandshakeFinished
        | P2PMessageType::HandshakeError
        | P2PMessageType::PairingQRData
        | P2PMessageType::PairingPakeMessageA
        | P2PMessageType::PairingPakeMessageB
        | P2PMessageType::PairingConfirmation
        | P2PMessageType::Clipboard
        | P2PMessageType::InputEvent
        | P2PMessageType::Ping
        | P2PMessageType::Pong
        | P2PMessageType::Close
        | P2PMessageType::KeepAlive => QuicMessageRoute {
            channel: LogicalChannel::Control,
            transport: QuicTransport::Reliable,
        },
    };

    if channel != expected.channel.channel_id() {
        return Err(P2PError::InvalidMessage(format!(
            "QUIC {:?} message has an invalid logical channel",
            message_type
        )));
    }
    if actual_transport.is_some_and(|actual| actual != expected.transport) {
        return Err(P2PError::Protocol(format!(
            "QUIC {:?} message arrived on an invalid transport",
            message_type
        )));
    }
    Ok(expected)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuicControlOwner {
    #[cfg(test)]
    Direct,
    Stream(StreamId),
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct DatagramReplayWindow {
    highest_sequence: Option<u32>,
    seen: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DatagramDropReason {
    Duplicate,
    Stale,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DatagramReplayDecision {
    Accept,
    Drop(DatagramDropReason),
}

#[derive(Debug, PartialEq, Eq)]
enum AuthenticatedReceive {
    Accepted(Vec<u8>),
    DroppedDatagram(DatagramDropReason),
}

impl AuthenticatedReceive {
    fn require_reliable(self) -> Result<Vec<u8>, P2PError> {
        match self {
            Self::Accepted(payload) => Ok(payload),
            Self::DroppedDatagram(_) => Err(P2PError::Protocol(
                "reliable QUIC message produced a datagram replay disposition".to_string(),
            )),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum IncomingMessageDisposition {
    Accepted,
    DroppedDatagram(DatagramDropReason),
}

impl DatagramReplayWindow {
    fn accept(&mut self, sequence: u32) -> Result<DatagramReplayDecision, P2PError> {
        if sequence == 0 {
            return Err(P2PError::Protocol(
                "authenticated QUIC datagram has sequence zero".to_string(),
            ));
        }

        let Some(highest) = self.highest_sequence else {
            self.highest_sequence = Some(sequence);
            self.seen = 1;
            return Ok(DatagramReplayDecision::Accept);
        };

        if sequence > highest {
            let advance = sequence - highest;
            self.seen = if advance >= QUIC_VIDEO_REPLAY_WINDOW_BITS {
                1
            } else {
                (self.seen << advance) | 1
            };
            self.highest_sequence = Some(sequence);
            return Ok(DatagramReplayDecision::Accept);
        }

        let age = highest - sequence;
        if age >= QUIC_VIDEO_REPLAY_WINDOW_BITS {
            return Ok(DatagramReplayDecision::Drop(DatagramDropReason::Stale));
        }
        let bit = 1u64 << age;
        if self.seen & bit != 0 {
            return Ok(DatagramReplayDecision::Drop(DatagramDropReason::Duplicate));
        }
        self.seen |= bit;
        Ok(DatagramReplayDecision::Accept)
    }
}

fn authenticated_message_aad(message_type: P2PMessageType, channel: u8, sequence: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(QUIC_AEAD_AAD_DOMAIN.len() + 6);
    aad.extend_from_slice(QUIC_AEAD_AAD_DOMAIN);
    aad.push(message_type as u8);
    aad.push(channel);
    aad.extend_from_slice(&sequence.to_be_bytes());
    aad
}

fn authenticated_message_nonce(sequence: u32) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..QUIC_AEAD_NONCE_PREFIX.len()].copy_from_slice(QUIC_AEAD_NONCE_PREFIX);
    nonce[QUIC_AEAD_NONCE_PREFIX.len()..].copy_from_slice(&sequence.to_be_bytes());
    nonce
}

#[derive(Default)]
struct OutboundBatchSequenceState {
    next_to_enqueue: u64,
    cancelled: BTreeSet<u64>,
}

#[derive(Default)]
struct OutboundBatchSequencer {
    state: Mutex<OutboundBatchSequenceState>,
    notify: Notify,
}

impl OutboundBatchSequencer {
    async fn wait_for_turn(self: &Arc<Self>, ticket: u64) -> Result<OutboundBatchTurn, P2PError> {
        loop {
            let notified = self.notify.notified();
            {
                let mut state = self.state.lock();
                Self::advance_cancelled(&mut state);
                if state.next_to_enqueue == ticket {
                    return Ok(OutboundBatchTurn {
                        sequencer: Arc::clone(self),
                        ticket,
                    });
                }
                if state.next_to_enqueue > ticket {
                    return Err(P2PError::Protocol(
                        "prepared outbound batch ticket is already terminal".to_string(),
                    ));
                }
            }
            notified.await;
        }
    }

    fn cancel(&self, ticket: u64) {
        let mut state = self.state.lock();
        if ticket < state.next_to_enqueue {
            return;
        }
        if ticket == state.next_to_enqueue {
            state.next_to_enqueue = state.next_to_enqueue.saturating_add(1);
            Self::advance_cancelled(&mut state);
        } else {
            state.cancelled.insert(ticket);
        }
        drop(state);
        self.notify.notify_waiters();
    }

    fn complete(&self, ticket: u64) {
        let mut state = self.state.lock();
        if state.next_to_enqueue == ticket {
            state.next_to_enqueue = state.next_to_enqueue.saturating_add(1);
            Self::advance_cancelled(&mut state);
        }
        drop(state);
        self.notify.notify_waiters();
    }

    fn advance_cancelled(state: &mut OutboundBatchSequenceState) {
        while state.cancelled.remove(&state.next_to_enqueue) {
            state.next_to_enqueue = state.next_to_enqueue.saturating_add(1);
        }
    }
}

struct OutboundBatchTurn {
    sequencer: Arc<OutboundBatchSequencer>,
    ticket: u64,
}

impl Drop for OutboundBatchTurn {
    fn drop(&mut self) {
        self.sequencer.complete(self.ticket);
    }
}

/// An opaque, ordered batch prepared while holding a connection's short write lock.
pub struct PreparedOutboundBatch {
    tx: mpsc::Sender<P2PMessage>,
    messages: Vec<P2PMessage>,
    sequencer: Arc<OutboundBatchSequencer>,
    ticket: u64,
    resolved: bool,
}

impl PreparedOutboundBatch {
    /// Enqueue the whole batch in allocation order under one bounded deadline.
    pub async fn enqueue(mut self) -> Result<(), P2PError> {
        let turn = self.sequencer.wait_for_turn(self.ticket).await?;
        self.resolved = true;
        let enqueue_result = tokio::time::timeout(QUIC_WRITE_DEADLINE, async {
            for message in self.messages.drain(..) {
                self.tx
                    .send(message)
                    .await
                    .map_err(|_| P2PError::ChannelClosed)?;
            }
            Ok(())
        })
        .await
        .map_err(|_| P2PError::Timeout {
            stage: "enqueueing prepared QUIC message batch",
        })?;
        drop(turn);
        enqueue_result
    }
}

impl Drop for PreparedOutboundBatch {
    fn drop(&mut self) {
        if !self.resolved {
            self.sequencer.cancel(self.ticket);
        }
    }
}

struct OwnedTask {
    handle: JoinHandle<()>,
    completion: Option<OwnedTaskCompletion>,
}

#[derive(Clone)]
enum OwnedTaskCompletion {
    Success,
    Cancelled,
    Failed(String),
}

impl OwnedTask {
    fn new(handle: JoinHandle<()>) -> Self {
        Self {
            handle,
            completion: None,
        }
    }

    fn is_finished(&self) -> bool {
        self.handle.is_finished()
    }

    fn abort(&self) {
        self.handle.abort();
    }

    async fn join(&mut self) -> OwnedTaskCompletion {
        if let Some(completion) = self.completion.as_ref() {
            return completion.clone();
        }
        let completion = match (&mut self.handle).await {
            Ok(()) => OwnedTaskCompletion::Success,
            Err(error) if error.is_cancelled() => OwnedTaskCompletion::Cancelled,
            Err(error) => OwnedTaskCompletion::Failed(error.to_string()),
        };
        self.completion = Some(completion.clone());
        completion
    }
}

impl Drop for OwnedTask {
    fn drop(&mut self) {
        if !self.handle.is_finished() {
            self.handle.abort();
        }
    }
}

#[derive(Default)]
struct ManagerTaskState {
    started: bool,
    accept_task: Option<OwnedTask>,
    outbound_tasks: HashMap<String, OwnedTask>,
}

#[derive(Debug)]
struct SkipServerVerification;

impl ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ED25519,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}

/// P2P connection state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    /// Connection is being established
    Connecting,
    /// Handshake in progress
    Handshaking,
    /// Connection is established
    Connected,
    /// Connection is closing
    Closing,
    /// Connection is closed
    Closed,
}

/// A P2P connection
pub struct P2PConnection {
    /// Connection ID
    id: String,
    /// Connection state
    state: ConnectionState,
    /// Coherent live-policy snapshot frozen before this transport attempt was admitted.
    security_policy: ConnectionSecurityPolicy,
    /// Session keys (after handshake)
    session_keys: Option<SessionKeys>,
    /// Handshake driver (while in progress)
    handshake: Option<HandshakeDriver>,
    /// Serializes every state transition in this connection's handshake lifecycle.
    handshake_gate: Arc<AsyncMutex<()>>,
    /// The one reliable peer stream permitted to carry control-plane messages.
    control_owner: Option<QuicControlOwner>,
    /// UltraStream session (video channel)
    ultrastream: Option<Arc<Mutex<UltraStreamSession>>>,
    /// Peer device ID (if known)
    peer_id: Option<String>,
    /// Exact signing identity authenticated by the current handshake.
    peer_identity: Option<PeerIdentity>,
    /// Transfer key store (optional)
    transfer_keys: Option<Arc<TransferKeyStore>>,
    /// Exact connection generation that currently owns the published file keys.
    transfer_key_lease: Option<TransferKeyLease>,
    /// Crypto provider
    crypto: Option<CryptoProvider>,
    /// SBQ v2 outer-envelope keys, domain-separated from inner payload protocols.
    envelope_keys: Option<QuicEnvelopeKeys>,
    /// Message sender
    tx: mpsc::Sender<P2PMessage>,
    /// Orders prepared batches without holding the connection lock across queue I/O.
    outbound_batch_sequencer: Arc<OutboundBatchSequencer>,
    /// Monotonic batch ticket allocated under the connection write lock.
    next_outbound_batch_ticket: u64,
    /// Sequence counters per channel
    sequence_counters: HashMap<LogicalChannel, u32>,
    /// Last authenticated sequence accepted on each reliable logical channel.
    received_reliable_sequences: HashMap<LogicalChannel, u32>,
    /// Bounded anti-replay state for authenticated video datagrams.
    video_replay_window: DatagramReplayWindow,
    /// True only for connections explicitly initiated by the local user/application.
    initiated_locally: bool,
}

struct QuicReadContext {
    connection_id: String,
    connections: SharedConnectionMap,
    identity: Arc<LocalIdentity>,
    on_connection_established: Option<ConnectionEstablishedCallback>,
    first_frame_seen: Arc<AtomicBool>,
    inbound_admission: Arc<InboundWorkAdmissionController>,
    receive_progress: Arc<Notify>,
    authenticated_activity: Arc<Notify>,
    last_authenticated_rx: Arc<Mutex<Option<tokio::time::Instant>>>,
    handshake_deadline: tokio::time::Instant,
}

#[derive(Clone)]
struct QuicTaskContext {
    connections: SharedConnectionMap,
    identity: Arc<LocalIdentity>,
    security_policy: ConnectionSecurityPolicyPublisher,
    on_connection_established: Option<ConnectionEstablishedCallback>,
    on_connection_closed: Option<ConnectionClosedCallback>,
    inbound_admission: Arc<InboundWorkAdmissionController>,
    shutting_down: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
}

struct QuicAcceptContext {
    task: QuicTaskContext,
    transfer_keys: Option<Arc<TransferKeyStore>>,
}

impl P2PConnection {
    /// Create a new connection
    fn new(
        id: String,
        tx: mpsc::Sender<P2PMessage>,
        security_policy: ConnectionSecurityPolicy,
    ) -> Self {
        Self {
            id,
            state: ConnectionState::Connecting,
            security_policy,
            session_keys: None,
            peer_id: None,
            peer_identity: None,
            transfer_keys: None,
            transfer_key_lease: None,
            ultrastream: None,
            handshake: None,
            handshake_gate: Arc::new(AsyncMutex::new(())),
            control_owner: None,
            crypto: None,
            envelope_keys: None,
            tx,
            outbound_batch_sequencer: Arc::new(OutboundBatchSequencer::default()),
            next_outbound_batch_ticket: 0,
            sequence_counters: HashMap::new(),
            received_reliable_sequences: HashMap::new(),
            video_replay_window: DatagramReplayWindow::default(),
            initiated_locally: false,
        }
    }

    fn frozen_security_policy(&self) -> ConnectionSecurityPolicy {
        self.security_policy
    }

    /// Get connection state
    pub fn state(&self) -> ConnectionState {
        self.state
    }

    /// Check if connection is established
    pub fn is_connected(&self) -> bool {
        self.state == ConnectionState::Connected
    }

    /// Set session keys after handshake
    pub(crate) fn set_session_keys(&mut self, keys: SessionKeys) -> Result<(), P2PError> {
        if self.session_keys.is_some() || self.crypto.is_some() || self.envelope_keys.is_some() {
            return Err(P2PError::Protocol(
                "QUIC session keys are already installed for this connection".to_string(),
            ));
        }
        let crypto = CryptoProvider::new(keys.suite_id);
        let envelope_keys = QuicEnvelopeKeys::derive(&keys)?;
        self.crypto = Some(crypto);
        self.envelope_keys = Some(envelope_keys);
        self.session_keys = Some(keys);
        self.state = ConnectionState::Connected;

        Ok(())
    }

    fn activate_transfer_keys(&mut self) -> Result<(), P2PError> {
        if self.transfer_key_lease.is_some() {
            return Ok(());
        }
        let Some(store) = self.transfer_keys.as_ref().map(Arc::clone) else {
            return Ok(());
        };
        let peer_id = self.peer_id.clone().ok_or_else(|| {
            P2PError::Protocol(
                "cannot publish transfer keys before authenticating the peer identity".to_string(),
            )
        })?;
        let keys = self
            .session_keys
            .clone()
            .ok_or(P2PError::SessionNotEstablished)?;
        self.transfer_key_lease =
            Some(store.register_for_connection(peer_id, self.id.clone(), keys));
        Ok(())
    }

    /// Get session keys if established
    pub fn session_keys(&self) -> Option<&SessionKeys> {
        self.session_keys.as_ref()
    }

    /// Set peer device ID (for transfer key registration).
    pub(crate) fn set_peer_id(&mut self, peer_id: impl Into<String>) {
        self.peer_id = Some(peer_id.into());
    }

    /// Get peer device ID if known.
    pub fn peer_id(&self) -> Option<&str> {
        self.peer_id.as_deref()
    }

    /// Store the exact identity authenticated by the current handshake.
    pub(crate) fn set_peer_identity(&mut self, peer_identity: PeerIdentity) {
        self.peer_id = (!peer_identity.device_id.trim().is_empty())
            .then(|| peer_identity.device_id.clone())
            .or_else(|| self.peer_id.clone());
        self.peer_identity = Some(peer_identity);
    }

    /// Get the exact identity authenticated by the current handshake.
    pub fn peer_identity(&self) -> Option<&PeerIdentity> {
        self.peer_identity.as_ref()
    }

    /// Mark a connection as locally initiated before its protocol handshake starts.
    fn mark_initiated_locally(&mut self) {
        self.initiated_locally = true;
    }

    /// Bind a transfer key store for automatic registration.
    pub(crate) fn set_transfer_key_store(&mut self, store: Arc<TransferKeyStore>) {
        self.transfer_keys = Some(store);
    }

    /// Store a handshake driver (in-progress).
    fn set_handshake_driver(&mut self, driver: HandshakeDriver) {
        self.handshake = Some(driver);
        self.state = ConnectionState::Handshaking;
    }

    /// Take the handshake driver out of the connection.
    fn take_handshake_driver(&mut self) -> Option<HandshakeDriver> {
        self.handshake.take()
    }

    fn handshake_gate(&self) -> Arc<AsyncMutex<()>> {
        Arc::clone(&self.handshake_gate)
    }

    fn validate_incoming_transport(
        &mut self,
        source: QuicMessageSource,
        message: &P2PMessage,
    ) -> Result<(), P2PError> {
        let is_handshake = P2PConnectionManager::is_handshake_type(message.message_type);
        let route = validate_quic_message_route(
            message.message_type,
            message.channel,
            Some(source.transport()),
        )?;

        if is_handshake && message.sequence != 0 {
            return Err(P2PError::InvalidMessage(
                "QUIC handshake message has invalid control framing".to_string(),
            ));
        }

        if source == QuicMessageSource::Datagram && !self.is_connected() {
            return Err(P2PError::SessionNotEstablished);
        }

        match (source, route.channel) {
            #[cfg(test)]
            (QuicMessageSource::Direct, LogicalChannel::Control) => match self.control_owner {
                Some(owner) if owner != QuicControlOwner::Direct => {
                    return Err(P2PError::Protocol(
                        "QUIC control stream owner changed".to_string(),
                    ));
                }
                Some(_) => {}
                None => self.control_owner = Some(QuicControlOwner::Direct),
            },
            (QuicMessageSource::Reliable(stream_id), LogicalChannel::Control) => {
                let proposed = QuicControlOwner::Stream(stream_id);
                match self.control_owner {
                    Some(owner) if owner != proposed => {
                        return Err(P2PError::Protocol(
                            "QUIC control stream owner changed".to_string(),
                        ));
                    }
                    Some(_) => {}
                    None => self.control_owner = Some(proposed),
                }
            }
            #[cfg(test)]
            (QuicMessageSource::Direct, _) => {}
            (QuicMessageSource::Reliable(_), _)
            | (QuicMessageSource::Datagram, LogicalChannel::Video) => {}
            (QuicMessageSource::Datagram, _) => {
                return Err(P2PError::Protocol(
                    "QUIC datagram has an invalid logical channel".to_string(),
                ));
            }
        }

        Ok(())
    }

    fn prepare_outbound_batch(
        &mut self,
        messages: Vec<P2PMessage>,
    ) -> Result<PreparedOutboundBatch, P2PError> {
        if messages.is_empty() {
            return Err(P2PError::InvalidMessage(
                "prepared outbound batch is empty".to_string(),
            ));
        }
        for message in &messages {
            let route = validate_quic_message_route(message.message_type, message.channel, None)?;
            Self::validate_quic_outbound_wire_size(message, route.transport)?;
            let is_handshake = P2PConnectionManager::is_handshake_type(message.message_type);
            if (is_handshake && message.sequence != 0) || (!is_handshake && message.sequence == 0) {
                return Err(P2PError::InvalidMessage(
                    "QUIC message has an invalid sequence class".to_string(),
                ));
            }
        }
        let ticket = self.next_outbound_batch_ticket;
        self.next_outbound_batch_ticket = ticket.checked_add(1).ok_or_else(|| {
            P2PError::ResourceLimit("QUIC outbound batch ticket space is exhausted".to_string())
        })?;
        Ok(PreparedOutboundBatch {
            tx: self.tx.clone(),
            messages,
            sequencer: Arc::clone(&self.outbound_batch_sequencer),
            ticket,
            resolved: false,
        })
    }

    fn validate_quic_outbound_wire_size(
        message: &P2PMessage,
        transport: QuicTransport,
    ) -> Result<(), P2PError> {
        u32::try_from(message.payload.len()).map_err(|_| {
            P2PError::InvalidMessage(
                "QUIC message payload is not representable on wire".to_string(),
            )
        })?;
        Self::validate_quic_outbound_wire_bytes(message.to_bytes().len(), transport)
    }

    fn validate_quic_outbound_wire_bytes(
        encoded_bytes: usize,
        transport: QuicTransport,
    ) -> Result<(), P2PError> {
        let (actual_wire_bytes, maximum_wire_bytes) = match transport {
            QuicTransport::Reliable => (
                encoded_bytes
                    .checked_add(std::mem::size_of::<u32>())
                    .ok_or_else(|| {
                        P2PError::InvalidMessage("QUIC reliable wire length overflow".to_string())
                    })?,
                MAX_P2P_MESSAGE_SIZE
                    .checked_add(std::mem::size_of::<u32>())
                    .ok_or_else(|| {
                        P2PError::Protocol("QUIC reliable wire maximum overflow".to_string())
                    })?,
            ),
            QuicTransport::Datagram => (encoded_bytes, MAX_P2P_MESSAGE_SIZE),
        };
        if actual_wire_bytes > maximum_wire_bytes {
            return Err(P2PError::InvalidMessage(format!(
                "QUIC {transport:?} wire message length {actual_wire_bytes} exceeds maximum {maximum_wire_bytes}"
            )));
        }
        Ok(())
    }

    fn validate_authenticated_plaintext_wire_size(
        message_type: P2PMessageType,
        channel: LogicalChannel,
        plaintext_bytes: usize,
        suite_id: crate::crypto::suite::CryptoSuiteId,
    ) -> Result<(), P2PError> {
        let route = validate_quic_message_route(message_type, channel.channel_id(), None)?;
        let p2p_header_bytes = P2PMessage {
            message_type,
            channel: channel.channel_id(),
            sequence: 1,
            payload: Vec::new(),
        }
        .to_bytes()
        .len();
        let aead = CryptoSuite::from_id(suite_id).aead;
        let encoded_bytes = plaintext_bytes
            .checked_add(aead.nonce_size())
            .and_then(|bytes| bytes.checked_add(aead.tag_size()))
            .and_then(|bytes| bytes.checked_add(p2p_header_bytes))
            .ok_or_else(|| {
                P2PError::InvalidMessage(
                    "authenticated QUIC wire length accounting overflow".to_string(),
                )
            })?;
        Self::validate_quic_outbound_wire_bytes(encoded_bytes, route.transport)
    }

    fn prepare_authenticated_batch(
        &mut self,
        payloads: Vec<(P2PMessageType, LogicalChannel, Vec<u8>)>,
    ) -> Result<PreparedOutboundBatch, P2PError> {
        if !self.is_connected() {
            return Err(P2PError::SessionNotEstablished);
        }
        if payloads.is_empty() {
            return Err(P2PError::InvalidMessage(
                "authenticated outbound batch is empty".to_string(),
            ));
        }
        let envelope_keys = self
            .envelope_keys
            .as_ref()
            .ok_or(P2PError::SessionNotEstablished)?;
        let crypto = self
            .crypto
            .as_ref()
            .ok_or(P2PError::SessionNotEstablished)?;
        let suite_id = self
            .session_keys
            .as_ref()
            .ok_or(P2PError::SessionNotEstablished)?
            .suite_id;
        let mut next_sequences = self.sequence_counters.clone();
        let mut messages = Vec::with_capacity(payloads.len());
        for (message_type, channel, payload) in payloads {
            Self::validate_authenticated_plaintext_wire_size(
                message_type,
                channel,
                payload.len(),
                suite_id,
            )?;
            let sequence = next_sequences.entry(channel).or_insert(0);
            *sequence = sequence.checked_add(1).ok_or_else(|| {
                P2PError::ResourceLimit(format!(
                    "authenticated {:?} channel sequence space is exhausted",
                    channel
                ))
            })?;
            let channel_id = channel.channel_id();
            let aad = authenticated_message_aad(message_type, channel_id, *sequence);
            let nonce = authenticated_message_nonce(*sequence);
            let encrypted = crypto.encrypt_with_nonce(
                envelope_keys.send_key(channel),
                &nonce,
                &payload,
                &aad,
            )?;
            messages.push(P2PMessage {
                message_type,
                channel: channel_id,
                sequence: *sequence,
                payload: encrypted.to_bytes(),
            });
        }
        let batch = self.prepare_outbound_batch(messages)?;
        self.sequence_counters = next_sequences;
        Ok(batch)
    }

    /// Prepare UltraStream packets under the connection lock for later bounded enqueue.
    fn prepare_ultrastream_packets(
        &mut self,
        packets: Vec<Vec<u8>>,
    ) -> Result<PreparedOutboundBatch, P2PError> {
        self.prepare_authenticated_batch(
            packets
                .into_iter()
                .map(|packet| (P2PMessageType::VideoFrame, LogicalChannel::Video, packet))
                .collect(),
        )
    }

    /// Encode and prepare one UltraStream frame for lock-free bounded enqueue.
    pub fn prepare_ultrastream_frame(
        &mut self,
        sender: &mut UltraStreamSender,
        codec: UltraStreamCodec,
        width: u16,
        height: u16,
        timestamp_ms: u32,
        data: &[u8],
    ) -> Result<PreparedOutboundBatch, P2PError> {
        let packets = sender
            .encode_frame(codec, width, height, timestamp_ms, data)
            .map_err(|err| P2PError::Protocol(format!("UltraStream encode: {}", err)))?;
        self.prepare_ultrastream_packets(packets)
    }

    /// Receive and decrypt a message authenticated against its complete envelope.
    pub(crate) fn decrypt_message(&self, message: &P2PMessage) -> Result<Vec<u8>, P2PError> {
        if !self.is_connected() {
            return Err(P2PError::SessionNotEstablished);
        }

        let envelope_keys = self
            .envelope_keys
            .as_ref()
            .ok_or(P2PError::SessionNotEstablished)?;
        let crypto = self
            .crypto
            .as_ref()
            .ok_or(P2PError::SessionNotEstablished)?;

        let channel = LogicalChannel::from_channel_id(message.channel)
            .ok_or_else(|| P2PError::InvalidMessage("Unknown channel".to_string()))?;

        let encrypted = crate::crypto::aead::EncryptedData::from_bytes(
            &message.payload,
            12, // nonce size
        )
        .ok_or_else(|| P2PError::InvalidMessage("Invalid encrypted data".to_string()))?;
        let expected_nonce = authenticated_message_nonce(message.sequence);
        if encrypted.nonce.as_slice() != expected_nonce {
            return Err(P2PError::InvalidMessage(
                "QUIC envelope nonce does not match its authenticated sequence".to_string(),
            ));
        }

        let aad =
            authenticated_message_aad(message.message_type, message.channel, message.sequence);
        crypto
            .decrypt(envelope_keys.recv_key(channel), &encrypted, &aad)
            .map_err(P2PError::from)
    }

    fn decrypt_and_commit_receive_sequence(
        &mut self,
        source: QuicMessageSource,
        message: &P2PMessage,
    ) -> Result<AuthenticatedReceive, P2PError> {
        let route = validate_quic_message_route(
            message.message_type,
            message.channel,
            Some(source.transport()),
        )?;
        let plaintext = self.decrypt_message(message)?;

        match route.transport {
            QuicTransport::Datagram => match self.video_replay_window.accept(message.sequence)? {
                DatagramReplayDecision::Accept => {}
                DatagramReplayDecision::Drop(reason) => {
                    return Ok(AuthenticatedReceive::DroppedDatagram(reason));
                }
            },
            QuicTransport::Reliable => {
                let last_received = self
                    .received_reliable_sequences
                    .get(&route.channel)
                    .copied()
                    .unwrap_or(0);
                let expected = last_received.checked_add(1).ok_or_else(|| {
                    P2PError::ResourceLimit(format!(
                        "authenticated QUIC {:?} sequence space is exhausted",
                        route.channel
                    ))
                })?;
                if message.sequence != expected {
                    return Err(P2PError::Protocol(format!(
                        "authenticated QUIC {:?} sequence mismatch: expected {expected}, received {}",
                        route.channel, message.sequence
                    )));
                }
                self.received_reliable_sequences
                    .insert(route.channel, message.sequence);
            }
        }

        Ok(AuthenticatedReceive::Accepted(plaintext))
    }

    /// Handle an incoming video message (UltraStream payload).
    fn handle_video_message(
        &mut self,
        source: QuicMessageSource,
        message: &P2PMessage,
    ) -> Result<IncomingMessageDisposition, P2PError> {
        if message.message_type != P2PMessageType::VideoFrame {
            return Err(P2PError::InvalidMessage(
                "Expected video frame message".to_string(),
            ));
        }
        let channel = LogicalChannel::from_channel_id(message.channel)
            .ok_or_else(|| P2PError::InvalidMessage("Unknown channel".to_string()))?;
        if channel != LogicalChannel::Video {
            return Err(P2PError::InvalidMessage(
                "Video message on non-video channel".to_string(),
            ));
        }

        let payload = match self.decrypt_and_commit_receive_sequence(source, message)? {
            AuthenticatedReceive::Accepted(payload) => payload,
            AuthenticatedReceive::DroppedDatagram(reason) => {
                return Ok(IncomingMessageDisposition::DroppedDatagram(reason));
            }
        };
        let session = self
            .ultrastream
            .as_ref()
            .ok_or_else(|| P2PError::Protocol("UltraStream session not initialized".to_string()))?;
        let mut guard = session.lock();
        guard
            .handle_packet(&payload)
            .map_err(|err| P2PError::Protocol(format!("UltraStream error: {}", err)))?;
        Ok(IncomingMessageDisposition::Accepted)
    }

    /// Close the connection
    pub async fn close(&mut self) -> Result<(), P2PError> {
        if self.state == ConnectionState::Closed {
            return Ok(());
        }
        let close_batch = match self.prepare_authenticated_batch(vec![(
            P2PMessageType::Close,
            LogicalChannel::Control,
            Vec::new(),
        )]) {
            Ok(batch) => batch,
            Err(error) => {
                self.state = ConnectionState::Closed;
                return Err(error);
            }
        };
        self.state = ConnectionState::Closing;
        let enqueue_result = close_batch.enqueue().await;
        self.state = ConnectionState::Closed;
        enqueue_result
    }
}

/// Connection manager
pub struct P2PConnectionManager {
    /// Local identity
    identity: Arc<LocalIdentity>,
    /// Shared live policy frozen by each new QUIC handshake.
    security_policy: ConnectionSecurityPolicyPublisher,
    /// Active connections
    connections: SharedConnectionMap,
    /// QUIC endpoint (simplified for now)
    local_addr: SocketAddr,
    /// QUIC endpoint for transport
    endpoint: Arc<Endpoint>,
    /// Optional transfer key store for auto-registration
    transfer_keys: Option<Arc<TransferKeyStore>>,
    /// Connection established callback
    on_connection_established: Option<ConnectionEstablishedCallback>,
    /// Connection terminal callback
    on_connection_closed: Option<ConnectionClosedCallback>,
    /// Shared admission gate for inbound QUIC and TCP work.
    inbound_admission: Arc<InboundWorkAdmissionController>,
    /// Owned accept and outbound connection tasks.
    tasks: AsyncMutex<ManagerTaskState>,
    /// One-way manager shutdown state shared with every owned task.
    shutting_down: Arc<AtomicBool>,
    /// Wakes owned tasks so they can close transports and await their children.
    shutdown_notify: Arc<Notify>,
    /// Serializes shutdown so every caller observes fully joined task ownership.
    shutdown_gate: AsyncMutex<()>,
}

impl P2PConnectionManager {
    /// Create a new connection manager
    pub fn new(
        identity: LocalIdentity,
        bind_addr: SocketAddr,
        security_policy: ConnectionSecurityPolicyPublisher,
    ) -> Result<Self, P2PError> {
        let identity = Arc::new(identity);
        let endpoint = Self::build_endpoint(&identity, bind_addr)?;
        let local_addr = endpoint.local_addr().map_err(|error| {
            P2PError::ConnectionFailed(format!("failed to read QUIC local address: {error}"))
        })?;
        Ok(Self {
            identity,
            security_policy,
            connections: Arc::new(RwLock::new(HashMap::new())),
            local_addr,
            endpoint,
            transfer_keys: None,
            on_connection_established: None,
            on_connection_closed: None,
            inbound_admission: Arc::new(InboundWorkAdmissionController::new()),
            tasks: AsyncMutex::new(ManagerTaskState::default()),
            shutting_down: Arc::new(AtomicBool::new(false)),
            shutdown_notify: Arc::new(Notify::new()),
            shutdown_gate: AsyncMutex::new(()),
        })
    }

    /// Set a callback invoked when a connection becomes established.
    pub fn on_connection_established<F>(&mut self, callback: F)
    where
        F: Fn(String, Option<String>) + Send + Sync + 'static,
    {
        self.on_connection_established = Some(Arc::new(callback));
    }

    /// Set a callback invoked exactly once after an owned connection is removed.
    pub fn on_connection_closed<F>(&mut self, callback: F)
    where
        F: Fn(String) + Send + Sync + 'static,
    {
        self.on_connection_closed = Some(Arc::new(callback));
    }

    /// Share one inbound work limiter with every listener transport.
    pub fn set_inbound_admission_controller(
        &mut self,
        controller: Arc<InboundWorkAdmissionController>,
    ) {
        self.inbound_admission = controller;
    }

    fn build_endpoint(
        identity: &Arc<LocalIdentity>,
        bind_addr: SocketAddr,
    ) -> Result<Arc<Endpoint>, P2PError> {
        Self::ensure_rustls_crypto_provider();
        let server_config = Self::build_server_config(identity)?;
        let mut endpoint = Endpoint::server(server_config, bind_addr)
            .map_err(|err| P2PError::ConnectionFailed(format!("QUIC bind failed: {}", err)))?;

        let client_config = Self::build_client_config()?;
        endpoint.set_default_client_config(client_config);
        Ok(Arc::new(endpoint))
    }

    fn ensure_rustls_crypto_provider() {
        RUSTLS_PROVIDER_INIT.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
    }

    fn build_server_config(identity: &LocalIdentity) -> Result<quinn::ServerConfig, P2PError> {
        let subject = format!("{}@skybridge", identity.device_id);
        let rcgen::CertifiedKey { cert, signing_key } = generate_simple_self_signed(vec![subject])
            .map_err(|err| {
                P2PError::Protocol(format!("QUIC certificate generation failed: {}", err))
            })?;
        let cert_der = cert.der().to_vec();
        let key_der = signing_key.serialize_der();
        let cert_chain = vec![CertificateDer::from(cert_der)];
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key_der));

        let mut crypto = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(cert_chain, key)
            .map_err(|err| P2PError::Protocol(format!("QUIC server config failed: {}", err)))?;
        crypto.alpn_protocols = Self::server_alpn_protocols();
        let quic_crypto = QuicServerConfig::try_from(crypto)
            .map_err(|err| P2PError::Protocol(format!("QUIC server config failed: {}", err)))?;
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        server_config.transport = Self::build_quic_transport_config();
        Ok(server_config)
    }

    fn build_client_config() -> Result<quinn::ClientConfig, P2PError> {
        let mut crypto = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
            .with_no_client_auth();
        crypto.alpn_protocols = Self::client_alpn_protocols();

        let quic_crypto = QuicClientConfig::try_from(crypto)
            .map_err(|err| P2PError::Protocol(format!("QUIC client config failed: {}", err)))?;
        let mut config = quinn::ClientConfig::new(Arc::new(quic_crypto));
        config.transport_config(Self::build_quic_transport_config());
        Ok(config)
    }

    fn build_quic_transport_config() -> Arc<quinn::TransportConfig> {
        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(Duration::from_secs(5)));
        transport.max_concurrent_bidi_streams((MAX_P2P_INBOUND_STREAMS as u32).into());
        transport.max_concurrent_uni_streams((MAX_P2P_INBOUND_STREAMS as u32).into());
        transport.stream_receive_window(QUIC_STREAM_RECEIVE_WINDOW_BYTES.into());
        transport.receive_window(QUIC_CONNECTION_RECEIVE_WINDOW_BYTES.into());
        transport.datagram_receive_buffer_size(Some(QUIC_DATAGRAM_RECEIVE_BUFFER_BYTES));
        transport.datagram_send_buffer_size(QUIC_DATAGRAM_SEND_BUFFER_BYTES);
        Arc::new(transport)
    }

    fn client_alpn_protocols() -> Vec<Vec<u8>> {
        vec![QUIC_CANONICAL_ALPN.to_vec()]
    }

    fn server_alpn_protocols() -> Vec<Vec<u8>> {
        vec![QUIC_CANONICAL_ALPN.to_vec()]
    }

    /// Start accepting incoming QUIC connections.
    pub fn start(&self) -> Result<(), P2PError> {
        let runtime = tokio::runtime::Handle::try_current().map_err(|error| {
            P2PError::ConnectionFailed(format!(
                "P2P manager requires an active Tokio runtime: {error}"
            ))
        })?;
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(P2PError::ChannelClosed);
        }
        let mut tasks = self.tasks.try_lock().map_err(|_| {
            P2PError::Protocol("P2P manager lifecycle operation is already in progress".to_string())
        })?;
        if tasks.started {
            return Err(P2PError::Protocol(
                "P2P manager accept loop is already started".to_string(),
            ));
        }
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(P2PError::ChannelClosed);
        }

        let endpoint = Arc::clone(&self.endpoint);
        let connections = Arc::clone(&self.connections);
        let identity = Arc::clone(&self.identity);
        let transfer_keys = self.transfer_keys.clone();
        let on_connection_established = self.on_connection_established.clone();
        let on_connection_closed = self.on_connection_closed.clone();
        let inbound_admission = Arc::clone(&self.inbound_admission);
        let shutting_down = Arc::clone(&self.shutting_down);
        let shutdown_notify = Arc::clone(&self.shutdown_notify);

        let accept_task = runtime.spawn(Self::accept_loop(
            endpoint,
            QuicAcceptContext {
                task: QuicTaskContext {
                    connections,
                    identity,
                    security_policy: self.security_policy.clone(),
                    on_connection_established,
                    on_connection_closed,
                    inbound_admission,
                    shutting_down,
                    shutdown_notify,
                },
                transfer_keys,
            },
        ));
        tasks.accept_task = Some(OwnedTask::new(accept_task));
        tasks.started = true;

        Ok(())
    }

    /// Close the endpoint and await every task owned by this manager.
    pub async fn shutdown(&self) -> Result<(), P2PError> {
        let _shutdown_guard = self.shutdown_gate.lock().await;
        self.shutting_down.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
        self.endpoint.close(0u32.into(), b"manager shutdown");

        let shutdown_deadline = tokio::time::Instant::now() + QUIC_MANAGER_SHUTDOWN_DEADLINE;
        let mut join_error = None::<String>;
        let mut timed_out = false;
        let mut tasks = self.tasks.lock().await;
        if let Some(task) = tasks.accept_task.as_mut() {
            match tokio::time::timeout_at(shutdown_deadline, task.join()).await {
                Ok(OwnedTaskCompletion::Success | OwnedTaskCompletion::Cancelled) => {}
                Ok(OwnedTaskCompletion::Failed(error)) => join_error = Some(error),
                Err(_) => {
                    task.abort();
                    let _ = task.join().await;
                    timed_out = true;
                }
            }
        }
        tasks.accept_task = None;
        let outbound_ids = tasks.outbound_tasks.keys().cloned().collect::<Vec<_>>();
        for connection_id in outbound_ids {
            let Some(task) = tasks.outbound_tasks.get_mut(&connection_id) else {
                continue;
            };
            match tokio::time::timeout_at(shutdown_deadline, task.join()).await {
                Ok(OwnedTaskCompletion::Success | OwnedTaskCompletion::Cancelled) => {}
                Ok(OwnedTaskCompletion::Failed(error)) => {
                    if join_error.is_none() {
                        join_error = Some(error);
                    }
                }
                Err(_) => {
                    task.abort();
                    let _ = task.join().await;
                    timed_out = true;
                }
            }
            tasks.outbound_tasks.remove(&connection_id);
        }
        drop(tasks);

        let endpoint_timed_out =
            tokio::time::timeout(QUIC_TASK_SHUTDOWN_DEADLINE, self.endpoint.wait_idle())
                .await
                .is_err();
        self.connections.write().await.clear();

        if timed_out {
            return Err(P2PError::Timeout {
                stage: "awaiting QUIC manager tasks during shutdown",
            });
        }
        if endpoint_timed_out {
            return Err(P2PError::Timeout {
                stage: "awaiting QUIC endpoint shutdown",
            });
        }
        if let Some(error) = join_error {
            return Err(P2PError::ConnectionFailed(format!(
                "owned QUIC task failed during shutdown: {error}"
            )));
        }
        Ok(())
    }

    async fn wait_for_shutdown(shutting_down: &AtomicBool, shutdown_notify: &Notify) {
        if shutting_down.load(Ordering::Acquire) {
            return;
        }
        let notified = shutdown_notify.notified();
        if shutting_down.load(Ordering::Acquire) {
            return;
        }
        notified.await;
    }

    async fn accept_loop(endpoint: Arc<Endpoint>, context: QuicAcceptContext) {
        let mut inbound_tasks = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = Self::wait_for_shutdown(
                    context.task.shutting_down.as_ref(),
                    context.task.shutdown_notify.as_ref(),
                ) => break,
                completed = inbound_tasks.join_next(), if !inbound_tasks.is_empty() => {
                    if let Some(Err(error)) = completed
                        && !error.is_cancelled()
                    {
                        warn!(error = %error, "owned inbound QUIC task failed");
                    }
                }
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else {
                        break;
                    };
                    let remote = incoming.remote_address();
                    let (connection_policy, admission_lease) = match Self::authorize_and_admit_inbound_attempt(
                        &context.task.security_policy,
                        context.task.inbound_admission.as_ref(),
                        remote,
                    ) {
                        Ok(admission) => admission,
                        Err(error) => {
                            warn!(remote = %remote, error = %error, "QUIC inbound security policy rejected transport attempt");
                            incoming.refuse();
                            continue;
                        }
                    };
                    let connection_id = uuid::Uuid::new_v4().to_string();
                    let task_context = context.task.clone();
                    let transfer_keys = context.transfer_keys.clone();
                    inbound_tasks.spawn(async move {
                        Self::run_incoming_connection(
                            connection_id,
                            remote,
                            incoming,
                            task_context,
                            transfer_keys,
                            admission_lease,
                            connection_policy,
                        )
                        .await;
                    });
                }
            }
        }

        let deadline = tokio::time::Instant::now() + QUIC_TASK_SHUTDOWN_DEADLINE;
        while !inbound_tasks.is_empty() {
            match tokio::time::timeout_at(deadline, inbound_tasks.join_next()).await {
                Ok(Some(Ok(()))) => {}
                Ok(Some(Err(error))) if error.is_cancelled() => {}
                Ok(Some(Err(error))) => {
                    warn!(error = %error, "owned inbound QUIC task failed during shutdown");
                }
                Ok(None) => break,
                Err(_) => {
                    warn!("inbound QUIC tasks exceeded the shutdown deadline");
                    inbound_tasks.abort_all();
                    while inbound_tasks.join_next().await.is_some() {}
                    break;
                }
            }
        }
    }

    fn authorize_and_admit_inbound_attempt(
        security_policy: &ConnectionSecurityPolicyPublisher,
        inbound_admission: &InboundWorkAdmissionController,
        remote: SocketAddr,
    ) -> Result<(ConnectionSecurityPolicy, InboundAdmissionLease), P2PError> {
        let policy = security_policy.policy_for_new_handshake()?;
        let lease = inbound_admission
            .try_acquire(remote)
            .map_err(Self::map_inbound_admission_error)?;
        Ok((policy, lease))
    }

    async fn run_incoming_connection(
        connection_id: String,
        remote: SocketAddr,
        incoming: quinn::Incoming,
        context: QuicTaskContext,
        transfer_keys: Option<Arc<TransferKeyStore>>,
        admission_lease: InboundAdmissionLease,
        connection_policy: ConnectionSecurityPolicy,
    ) {
        let transport = tokio::select! {
            biased;
            _ = Self::wait_for_shutdown(
                context.shutting_down.as_ref(),
                context.shutdown_notify.as_ref(),
            ) => return,
            result = tokio::time::timeout(super::INBOUND_FIRST_FRAME_DEADLINE, incoming) => result,
        };
        let connection = match transport {
            Ok(Ok(connection)) => connection,
            Ok(Err(error)) => {
                warn!(remote = %remote, error = %error, "QUIC accept failed");
                return;
            }
            Err(_) => {
                warn!(remote = %remote, "QUIC transport handshake timed out");
                return;
            }
        };

        let (tx, rx) = mpsc::channel(MAX_P2P_OUTBOUND_QUEUE_ITEMS);
        let mut p2p_connection = P2PConnection::new(connection_id.clone(), tx, connection_policy);
        if let Some(store) = transfer_keys {
            p2p_connection.set_transfer_key_store(store);
        }
        context
            .connections
            .write()
            .await
            .insert(connection_id.clone(), Arc::new(RwLock::new(p2p_connection)));

        Self::run_quic_connection(
            connection_id,
            connection,
            rx,
            context,
            Some(admission_lease),
        )
        .await;
    }

    /// Attach a transfer key store for new connections.
    pub fn set_transfer_key_store(&mut self, store: Arc<TransferKeyStore>) {
        self.transfer_keys = Some(store);
    }

    /// Get local address
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Connect to a peer
    pub async fn connect(&self, addr: SocketAddr) -> Result<String, P2PError> {
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(P2PError::ChannelClosed);
        }
        let connection_policy = self.security_policy.policy_for_new_handshake()?;
        self.reap_finished_outbound_tasks().await?;
        info!("Connecting to peer at {}", addr);
        let connecting = self
            .endpoint
            .connect(addr, QUIC_SERVER_NAME)
            .map_err(|err| P2PError::ConnectionFailed(format!("QUIC connect failed: {}", err)))?;
        let connection = tokio::time::timeout(super::INBOUND_HANDSHAKE_DEADLINE, connecting)
            .await
            .map_err(|_| P2PError::Timeout {
                stage: "outbound QUIC transport handshake",
            })?
            .map_err(|err| P2PError::ConnectionFailed(format!("QUIC handshake failed: {}", err)))?;

        let connection_id = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = mpsc::channel(MAX_P2P_OUTBOUND_QUEUE_ITEMS);

        let mut p2p_connection = P2PConnection::new(connection_id.clone(), tx, connection_policy);
        p2p_connection.mark_initiated_locally();
        if let Some(store) = self.transfer_keys.as_ref() {
            p2p_connection.set_transfer_key_store(Arc::clone(store));
        }

        let connection_arc = Arc::new(RwLock::new(p2p_connection));
        {
            let mut connections = self.connections.write().await;
            connections.insert(connection_id.clone(), Arc::clone(&connection_arc));
        }

        let mut tasks = self.tasks.lock().await;
        if self.shutting_down.load(Ordering::Acquire) {
            connection.close(0u32.into(), b"manager shutdown");
            drop(tasks);
            self.connections.write().await.remove(&connection_id);
            return Err(P2PError::ChannelClosed);
        }
        let task_context = QuicTaskContext {
            connections: Arc::clone(&self.connections),
            identity: Arc::clone(&self.identity),
            security_policy: self.security_policy.clone(),
            on_connection_established: self.on_connection_established.clone(),
            on_connection_closed: self.on_connection_closed.clone(),
            inbound_admission: Arc::clone(&self.inbound_admission),
            shutting_down: Arc::clone(&self.shutting_down),
            shutdown_notify: Arc::clone(&self.shutdown_notify),
        };
        let task_id = connection_id.clone();
        let task = tokio::spawn(async move {
            Self::run_quic_connection(task_id, connection, rx, task_context, None).await;
        });
        tasks
            .outbound_tasks
            .insert(connection_id.clone(), OwnedTask::new(task));

        Ok(connection_id)
    }

    async fn reap_finished_outbound_tasks(&self) -> Result<(), P2PError> {
        let mut tasks = self.tasks.lock().await;
        let completed_ids = tasks
            .outbound_tasks
            .iter()
            .filter_map(|(connection_id, task)| task.is_finished().then_some(connection_id.clone()))
            .collect::<Vec<_>>();
        let mut task_failure = None;
        for connection_id in completed_ids {
            let Some(task) = tasks.outbound_tasks.get_mut(&connection_id) else {
                continue;
            };
            if let OwnedTaskCompletion::Failed(error) = task.join().await
                && task_failure.is_none()
            {
                task_failure = Some(error);
            }
            tasks.outbound_tasks.remove(&connection_id);
        }
        drop(tasks);
        if let Some(error) = task_failure {
            return Err(P2PError::ConnectionFailed(format!(
                "completed outbound QUIC task failed: {error}"
            )));
        }
        Ok(())
    }

    /// Get a connection by ID
    pub async fn get_connection(&self, id: &str) -> Option<Arc<RwLock<P2PConnection>>> {
        let connections = self.connections.read().await;
        connections.get(id).cloned()
    }

    /// Perform handshake on a connection
    #[cfg(test)]
    pub(crate) async fn handshake(&self, connection_id: &str) -> Result<(), P2PError> {
        self.handshake_with_peer_hint(connection_id, None, None)
            .await
    }

    /// Perform handshake with optional peer device ID (enables PQC KEM pre-share)
    #[cfg(test)]
    pub(crate) async fn handshake_with_peer(
        &self,
        connection_id: &str,
        peer_device_id: Option<&str>,
    ) -> Result<(), P2PError> {
        self.handshake_with_peer_hint(connection_id, peer_device_id, None)
            .await
    }

    /// Perform handshake with optional peer device ID and expected fingerprint hints.
    pub async fn handshake_with_peer_hint(
        &self,
        connection_id: &str,
        peer_device_id: Option<&str>,
        expected_peer_fingerprint: Option<&str>,
    ) -> Result<(), P2PError> {
        let connection = self
            .get_connection(connection_id)
            .await
            .ok_or_else(|| P2PError::ConnectionFailed("Connection not found".to_string()))?;
        let handshake_gate = connection.read().await.handshake_gate();
        let _handshake_guard = handshake_gate.lock().await;

        let policy = {
            let mut conn = connection.write().await;
            if conn.state != ConnectionState::Connecting || conn.handshake.is_some() {
                return Err(P2PError::Protocol(
                    "QUIC handshake lifecycle is already claimed".to_string(),
                ));
            }
            if let Some(peer_id) = peer_device_id {
                conn.set_peer_id(peer_id.to_string());
                if let Some(store) = self.transfer_keys.as_ref() {
                    conn.set_transfer_key_store(Arc::clone(store));
                }
            }
            conn.frozen_security_policy()
        };

        let peer_id_hint = peer_device_id.map(|id| id.to_string());

        // Create handshake driver
        let identity = self.identity.as_ref().clone();

        let mut driver = if let Some(peer_id) = peer_device_id {
            let peer_keys = TrustStore::load()?.peer_kem_keys(peer_id);
            if peer_keys.is_empty() {
                HandshakeDriver::new_initiator_with_crypto_policy(
                    identity,
                    policy.handshake,
                    policy.local_crypto_suite_policy,
                )?
            } else {
                HandshakeDriver::new_initiator_with_peer_keys_and_crypto_policy(
                    identity,
                    policy.handshake,
                    policy.local_crypto_suite_policy,
                    peer_keys,
                )?
            }
        } else {
            HandshakeDriver::new_initiator_with_crypto_policy(
                identity,
                policy.handshake,
                policy.local_crypto_suite_policy,
            )?
        };

        driver.set_peer_device_id(peer_id_hint.clone());
        driver.set_expected_peer_fingerprint(expected_peer_fingerprint.map(|s| s.to_string()));

        // Start handshake
        let message_a = driver.start().await?;

        let outgoing = Self::wrap_handshake_message(message_a);
        let outbound_batch = {
            let mut conn = connection.write().await;
            if conn.state != ConnectionState::Connecting || conn.handshake.is_some() {
                return Err(P2PError::Protocol(
                    "QUIC handshake lifecycle changed during initialization".to_string(),
                ));
            }
            conn.set_handshake_driver(driver);
            match conn.prepare_outbound_batch(vec![outgoing]) {
                Ok(batch) => batch,
                Err(error) => {
                    conn.handshake = None;
                    conn.state = ConnectionState::Closed;
                    return Err(error);
                }
            }
        };
        let enqueue_result = outbound_batch.enqueue().await;
        if let Err(error) = enqueue_result {
            let mut conn = connection.write().await;
            conn.handshake = None;
            conn.state = ConnectionState::Closed;
            return Err(error);
        }

        debug!("Handshake started for connection {}", connection_id);

        Ok(())
    }

    /// Handle an incoming P2P message.
    #[cfg(test)]
    pub(crate) async fn handle_incoming_message(
        &self,
        connection_id: &str,
        message: P2PMessage,
    ) -> Result<(), P2PError> {
        Self::handle_incoming_message_with(
            Arc::clone(&self.connections),
            Arc::clone(&self.identity),
            self.on_connection_established.clone(),
            connection_id,
            message,
            QuicMessageSource::Direct,
        )
        .await
        .map(|_| ())
    }

    async fn handle_incoming_message_with(
        connections: SharedConnectionMap,
        identity: Arc<LocalIdentity>,
        on_connection_established: Option<ConnectionEstablishedCallback>,
        connection_id: &str,
        message: P2PMessage,
        source: QuicMessageSource,
    ) -> Result<IncomingMessageDisposition, P2PError> {
        let connection = {
            let map = connections.read().await;
            map.get(connection_id).cloned()
        }
        .ok_or_else(|| P2PError::ConnectionFailed("Connection not found".to_string()))?;

        {
            let mut connection = connection.write().await;
            connection.validate_incoming_transport(source, &message)?;
        }

        match message.message_type {
            P2PMessageType::HandshakeInit
            | P2PMessageType::HandshakeResponse
            | P2PMessageType::HandshakeFinished
            | P2PMessageType::HandshakeError => Self::handle_handshake_message_with(
                identity,
                connection,
                message,
                on_connection_established,
                connection_id,
            )
            .await
            .map(|_| IncomingMessageDisposition::Accepted),
            P2PMessageType::VideoFrame => {
                let mut conn = connection.write().await;
                conn.handle_video_message(source, &message)
            }
            P2PMessageType::Ping => {
                let pong_batch = {
                    let mut conn = connection.write().await;
                    let _ = conn
                        .decrypt_and_commit_receive_sequence(source, &message)?
                        .require_reliable()?;
                    conn.prepare_authenticated_batch(vec![(
                        P2PMessageType::Pong,
                        LogicalChannel::Control,
                        Vec::new(),
                    )])?
                };
                pong_batch.enqueue().await?;
                Ok(IncomingMessageDisposition::Accepted)
            }
            P2PMessageType::Close => {
                let mut conn = connection.write().await;
                let _ = conn
                    .decrypt_and_commit_receive_sequence(source, &message)?
                    .require_reliable()?;
                conn.state = ConnectionState::Closed;
                Err(P2PError::ChannelClosed)
            }
            _ => {
                let mut conn = connection.write().await;
                let _ = conn
                    .decrypt_and_commit_receive_sequence(source, &message)?
                    .require_reliable()?;
                Ok(IncomingMessageDisposition::Accepted)
            }
        }
    }

    async fn handle_handshake_message_with(
        identity: Arc<LocalIdentity>,
        connection: Arc<RwLock<P2PConnection>>,
        message: P2PMessage,
        on_connection_established: Option<ConnectionEstablishedCallback>,
        connection_id: &str,
    ) -> Result<(), P2PError> {
        let handshake_gate = connection.read().await.handshake_gate();
        let _handshake_guard = handshake_gate.lock().await;
        let handshake_message = match HandshakeMessage::from_bytes(&message.payload) {
            Ok(message) => message,
            Err(error) => {
                let mut conn = connection.write().await;
                conn.handshake = None;
                conn.state = ConnectionState::Closed;
                return Err(error);
            }
        };
        if handshake_message.message_type() != message.message_type {
            let mut conn = connection.write().await;
            conn.handshake = None;
            conn.state = ConnectionState::Closed;
            return Err(P2PError::InvalidMessage(
                "QUIC handshake envelope type does not match its payload".to_string(),
            ));
        }
        let is_init = message.message_type == P2PMessageType::HandshakeInit;

        let mut driver = {
            let mut conn = connection.write().await;
            if conn.is_connected() || conn.state == ConnectionState::Closed {
                conn.handshake = None;
                conn.state = ConnectionState::Closed;
                return Err(P2PError::Protocol(
                    "QUIC handshake lifecycle is already terminal".to_string(),
                ));
            }
            if let Some(driver) = conn.take_handshake_driver() {
                driver
            } else if is_init {
                let policy = conn.frozen_security_policy();
                let mut responder = HandshakeDriver::new_responder_with_crypto_policy(
                    identity.as_ref().clone(),
                    policy.handshake,
                    policy.local_crypto_suite_policy,
                )?;
                if let Some(peer_id) = conn.peer_id() {
                    responder.set_peer_device_id(Some(peer_id.to_string()));
                }
                conn.state = ConnectionState::Handshaking;
                responder
            } else {
                conn.state = ConnectionState::Closed;
                return Err(P2PError::Protocol("Handshake not initiated".to_string()));
            }
        };

        let response = match driver.process_message(handshake_message).await {
            Ok(response) => response,
            Err(error) => {
                let mut conn = connection.write().await;
                conn.handshake = None;
                conn.state = ConnectionState::Closed;
                return Err(error);
            }
        };
        let established = driver.state().is_established();
        let session_keys = driver.session_keys().cloned();
        let mut peer_identity = driver.peer_identity().cloned();

        let persistently_trusted = if established {
            let Some(peer) = peer_identity.as_mut() else {
                let mut conn = connection.write().await;
                conn.handshake = None;
                conn.state = ConnectionState::Closed;
                return Err(P2PError::HandshakeFailed {
                    reason: "QUIC handshake established without a peer identity".to_string(),
                });
            };
            let store = match TrustStore::load() {
                Ok(store) => store,
                Err(error) => {
                    let mut conn = connection.write().await;
                    conn.handshake = None;
                    conn.state = ConnectionState::Closed;
                    return Err(error.into());
                }
            };
            Self::bind_quic_peer_to_exact_pin(peer, &store)
        } else {
            false
        };

        if established && !persistently_trusted {
            let mut conn = connection.write().await;
            conn.handshake = None;
            conn.state = ConnectionState::Closed;
            return Err(P2PError::TrustPolicyViolation(
                "SBQ/2 requires an existing exact local trust approval; pair this peer over TCP first"
                    .to_string(),
            ));
        }

        let established_material = if established {
            match (session_keys, peer_identity.clone()) {
                (Some(keys), Some(peer)) => Some((keys, peer)),
                (None, _) => {
                    let mut conn = connection.write().await;
                    conn.handshake = None;
                    conn.state = ConnectionState::Closed;
                    return Err(P2PError::HandshakeFailed {
                        reason: "established QUIC handshake has no session keys".to_string(),
                    });
                }
                (_, None) => {
                    let mut conn = connection.write().await;
                    conn.handshake = None;
                    conn.state = ConnectionState::Closed;
                    return Err(P2PError::HandshakeFailed {
                        reason: "established QUIC handshake has no peer identity".to_string(),
                    });
                }
            }
        } else {
            None
        };

        if let Some(outgoing) = response {
            let outbound_batch = {
                let mut conn = connection.write().await;
                match conn.prepare_outbound_batch(vec![Self::wrap_handshake_message(outgoing)]) {
                    Ok(batch) => batch,
                    Err(error) => {
                        conn.handshake = None;
                        conn.state = ConnectionState::Closed;
                        return Err(error);
                    }
                }
            };
            let enqueue_result = outbound_batch.enqueue().await;
            if let Err(error) = enqueue_result {
                let mut conn = connection.write().await;
                conn.handshake = None;
                conn.state = ConnectionState::Closed;
                return Err(error);
            }
        }

        let mut established_peer: Option<String> = None;
        {
            let mut conn = connection.write().await;
            if let Some((keys, authenticated_peer)) = established_material {
                conn.set_peer_identity(authenticated_peer);
                conn.set_session_keys(keys)?;
                if persistently_trusted {
                    conn.activate_transfer_keys()?;
                }
                established_peer = conn.peer_id().map(str::to_string);
            } else {
                conn.set_handshake_driver(driver);
            }
        }

        if established && let Some(callback) = on_connection_established {
            callback(connection_id.to_string(), established_peer);
        }
        Ok(())
    }

    fn wrap_handshake_message(message: HandshakeMessage) -> P2PMessage {
        P2PMessage {
            message_type: message.message_type(),
            channel: LogicalChannel::Control.channel_id(),
            sequence: 0,
            payload: message.to_bytes(),
        }
    }

    async fn run_quic_connection(
        connection_id: String,
        connection: quinn::Connection,
        rx: mpsc::Receiver<P2PMessage>,
        context: QuicTaskContext,
        admission_lease: Option<InboundAdmissionLease>,
    ) {
        let send_conn = connection.clone();
        let mut send_task = tokio::spawn(Self::send_loop(send_conn, rx));
        let recv_connection = connection.clone();
        let recv_connection_id = connection_id.clone();
        let recv_context = context.clone();
        let mut recv_task = tokio::spawn(async move {
            Self::recv_loop(
                recv_connection_id,
                recv_connection,
                recv_context.connections,
                recv_context.identity,
                recv_context.on_connection_established,
                recv_context.inbound_admission,
                admission_lease,
            )
            .await;
        });

        let mut send_completed = false;
        let mut recv_completed = false;
        tokio::select! {
            biased;
            _ = Self::wait_for_shutdown(
                context.shutting_down.as_ref(),
                context.shutdown_notify.as_ref(),
            ) => {}
            result = &mut send_task => {
                send_completed = true;
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        warn!(connection_id = %connection_id, error = %error, "QUIC send loop failed closed");
                    }
                    Err(error) if error.is_cancelled() => {}
                    Err(error) => {
                        warn!(connection_id = %connection_id, error = %error, "QUIC send task failed");
                    }
                }
            }
            result = &mut recv_task => {
                recv_completed = true;
                if let Err(error) = result
                    && !error.is_cancelled()
                {
                    warn!(connection_id = %connection_id, error = %error, "QUIC receive task failed");
                }
            }
        }

        connection.close(0u32.into(), b"connection task ended");
        if !send_completed {
            send_task.abort();
            if let Err(error) = send_task.await
                && !error.is_cancelled()
            {
                warn!(connection_id = %connection_id, error = %error, "QUIC send task failed during cleanup");
            }
        }
        if !recv_completed {
            match tokio::time::timeout(QUIC_TASK_SHUTDOWN_DEADLINE, &mut recv_task).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) if error.is_cancelled() => {}
                Ok(Err(error)) => {
                    warn!(connection_id = %connection_id, error = %error, "QUIC receive task failed during cleanup");
                }
                Err(_) => {
                    warn!(connection_id = %connection_id, "QUIC receive task exceeded the shutdown deadline");
                    recv_task.abort();
                    let _ = recv_task.await;
                }
            }
        }
        context.connections.write().await.remove(&connection_id);
        if let Some(callback) = context.on_connection_closed {
            callback(connection_id);
        }
    }

    async fn send_loop(
        connection: quinn::Connection,
        mut rx: mpsc::Receiver<P2PMessage>,
    ) -> Result<(), P2PError> {
        let mut stream = tokio::time::timeout(QUIC_WRITE_DEADLINE, connection.open_uni())
            .await
            .map_err(|_| P2PError::Timeout {
                stage: "opening QUIC send stream",
            })?
            .map_err(|err| P2PError::ConnectionFailed(format!("Open stream failed: {}", err)))?;

        while let Some(message) = rx.recv().await {
            let route = validate_quic_message_route(message.message_type, message.channel, None)?;
            let bytes = message.to_bytes();
            match route.transport {
                QuicTransport::Datagram => {
                    connection
                        .send_datagram(Bytes::from(bytes))
                        .map_err(|err| {
                            P2PError::Protocol(format!("QUIC video datagram send failed: {err}"))
                        })?;
                }
                QuicTransport::Reliable => Self::write_framed(&mut stream, &bytes).await?,
            }
        }

        stream
            .finish()
            .map_err(|err| P2PError::Protocol(format!("QUIC stream finish failed: {err}")))?;
        Ok(())
    }

    async fn recv_loop(
        connection_id: String,
        connection: quinn::Connection,
        connections: SharedConnectionMap,
        identity: Arc<LocalIdentity>,
        on_connection_established: Option<ConnectionEstablishedCallback>,
        inbound_admission: Arc<InboundWorkAdmissionController>,
        mut admission_lease: Option<InboundAdmissionLease>,
    ) {
        let first_frame_seen = Arc::new(AtomicBool::new(false));
        let receive_progress = Arc::new(Notify::new());
        let authenticated_activity = Arc::new(Notify::new());
        let last_authenticated_rx = Arc::new(Mutex::new(None::<tokio::time::Instant>));
        let stream_slots = Arc::new(Semaphore::new(MAX_P2P_INBOUND_STREAMS));
        let started_at = tokio::time::Instant::now();
        let mut first_frame_timeout = Box::pin(tokio::time::sleep_until(
            started_at + super::INBOUND_FIRST_FRAME_DEADLINE,
        ));
        let mut handshake_timeout = Box::pin(tokio::time::sleep_until(
            started_at + super::INBOUND_HANDSHAKE_DEADLINE,
        ));
        let mut stream_tasks = tokio::task::JoinSet::new();
        let mut authenticated = false;
        let mut heartbeat = tokio::time::interval_at(
            started_at + super::AUTHENTICATED_HEARTBEAT_INTERVAL,
            super::AUTHENTICATED_HEARTBEAT_INTERVAL,
        );
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            if !authenticated {
                authenticated =
                    Self::connection_is_authenticated(&connections, &connection_id).await;
                if authenticated {
                    *last_authenticated_rx.lock() = Some(tokio::time::Instant::now());
                    if let Some(lease) = admission_lease.as_mut() {
                        lease.transition(super::InboundAdmissionStage::AuthenticatedSession);
                    }
                }
            }
            if first_frame_seen.load(Ordering::Acquire)
                && let Some(lease) = admission_lease.as_mut()
                && lease.stage() == super::InboundAdmissionStage::AwaitingFirstFrame
            {
                lease.transition(super::InboundAdmissionStage::InitialHandshake);
            }

            tokio::select! {
                _ = &mut first_frame_timeout, if !first_frame_seen.load(Ordering::Acquire) => {
                    if first_frame_seen.load(Ordering::Acquire) {
                        continue;
                    }
                    warn!(connection_id = %connection_id, "QUIC first frame timed out");
                    connection.close(0u32.into(), b"first frame timeout");
                    break;
                }
                _ = &mut handshake_timeout, if !authenticated => {
                    if Self::connection_is_authenticated(&connections, &connection_id).await {
                        authenticated = true;
                        *last_authenticated_rx.lock() = Some(tokio::time::Instant::now());
                        if let Some(lease) = admission_lease.as_mut() {
                            lease.transition(super::InboundAdmissionStage::AuthenticatedSession);
                        }
                        continue;
                    }
                    warn!(connection_id = %connection_id, "QUIC initial handshake timed out");
                    connection.close(0u32.into(), b"handshake timeout");
                    break;
                }
                _ = async {
                    let deadline = last_authenticated_rx
                        .lock()
                        .map(|last_rx| last_rx + super::AUTHENTICATED_LIVENESS_TIMEOUT);
                    match deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending::<()>().await,
                    }
                }, if authenticated => {
                    let timed_out = last_authenticated_rx
                        .lock()
                        .is_some_and(|last_rx| {
                            tokio::time::Instant::now()
                                >= last_rx + super::AUTHENTICATED_LIVENESS_TIMEOUT
                        });
                    if timed_out {
                        warn!(connection_id = %connection_id, "authenticated QUIC peer liveness timed out");
                        connection.close(0u32.into(), b"authenticated liveness timeout");
                        break;
                    }
                }
                _ = heartbeat.tick(), if authenticated => {
                    if let Err(error) = Self::send_authenticated_keepalive(
                        &connections,
                        &connection_id,
                    ).await {
                        warn!(connection_id = %connection_id, error = %error, "QUIC heartbeat send failed closed");
                        connection.close(0u32.into(), b"heartbeat send failure");
                        break;
                    }
                }
                completed = stream_tasks.join_next(), if !stream_tasks.is_empty() => {
                    match completed {
                        Some(Ok(Ok(()))) => {}
                        Some(Ok(Err(error))) => {
                            warn!(connection_id = %connection_id, error = %error, "QUIC stream failed closed");
                            connection.close(0u32.into(), b"stream protocol failure");
                            break;
                        }
                        Some(Err(error)) => {
                            warn!(connection_id = %connection_id, error = %error, "QUIC stream task failed");
                            connection.close(0u32.into(), b"stream task failure");
                            break;
                        }
                        None => {}
                    }
                }
                _ = receive_progress.notified(), if !authenticated || !first_frame_seen.load(Ordering::Acquire) => {}
                _ = authenticated_activity.notified(), if authenticated => {}
                uni = connection.accept_uni() => {
                    match uni {
                        Ok(stream) => {
                            let Ok(stream_slot) = Arc::clone(&stream_slots).try_acquire_owned() else {
                                warn!(connection_id = %connection_id, "QUIC inbound stream limit reached");
                                connection.close(0u32.into(), b"stream limit");
                                break;
                            };
                            let connections = Arc::clone(&connections);
                            let identity = Arc::clone(&identity);
                            let id = connection_id.clone();
                            let on_connection_established = on_connection_established.clone();
                            let first_frame_seen = Arc::clone(&first_frame_seen);
                            let inbound_admission = Arc::clone(&inbound_admission);
                            let receive_progress = Arc::clone(&receive_progress);
                            let authenticated_activity = Arc::clone(&authenticated_activity);
                            let last_authenticated_rx = Arc::clone(&last_authenticated_rx);
                            stream_tasks.spawn(async move {
                                let _stream_slot = stream_slot;
                                Self::read_stream(
                                    stream,
                                    QuicReadContext {
                                        connection_id: id,
                                        connections,
                                        identity,
                                        on_connection_established,
                                        first_frame_seen,
                                        inbound_admission,
                                        receive_progress,
                                        authenticated_activity,
                                        last_authenticated_rx,
                                        handshake_deadline: started_at
                                            + super::INBOUND_HANDSHAKE_DEADLINE,
                                    },
                                ).await
                            });
                        }
                        Err(err) => {
                            warn!("QUIC accept_uni failed: {}", err);
                            break;
                        }
                    }
                }
                bi = connection.accept_bi() => {
                    match bi {
                        Ok((_send, recv)) => {
                            let Ok(stream_slot) = Arc::clone(&stream_slots).try_acquire_owned() else {
                                warn!(connection_id = %connection_id, "QUIC inbound stream limit reached");
                                connection.close(0u32.into(), b"stream limit");
                                break;
                            };
                            let connections = Arc::clone(&connections);
                            let identity = Arc::clone(&identity);
                            let id = connection_id.clone();
                            let on_connection_established = on_connection_established.clone();
                            let first_frame_seen = Arc::clone(&first_frame_seen);
                            let inbound_admission = Arc::clone(&inbound_admission);
                            let receive_progress = Arc::clone(&receive_progress);
                            let authenticated_activity = Arc::clone(&authenticated_activity);
                            let last_authenticated_rx = Arc::clone(&last_authenticated_rx);
                            stream_tasks.spawn(async move {
                                let _stream_slot = stream_slot;
                                Self::read_stream(
                                    recv,
                                    QuicReadContext {
                                        connection_id: id,
                                        connections,
                                        identity,
                                        on_connection_established,
                                        first_frame_seen,
                                        inbound_admission,
                                        receive_progress,
                                        authenticated_activity,
                                        last_authenticated_rx,
                                        handshake_deadline: started_at
                                            + super::INBOUND_HANDSHAKE_DEADLINE,
                                    },
                                ).await
                            });
                        }
                        Err(err) => {
                            warn!("QUIC accept_bi failed: {}", err);
                            break;
                        }
                    }
                }
                datagram = connection.read_datagram() => {
                    match datagram {
                        Ok(bytes) => {
                            let phase = Self::inbound_frame_phase(
                                Self::connection_is_authenticated(&connections, &connection_id).await,
                            );
                            if let Err(error) = inbound_admission.validate_inbound_frame(
                                phase,
                                bytes.len(),
                                MAX_P2P_MESSAGE_SIZE,
                            ) {
                                warn!(connection_id = %connection_id, error = %error, "QUIC datagram exceeded its phase-specific frame limit");
                                connection.close(0u32.into(), b"invalid datagram length");
                                break;
                            }
                            let retained_bytes = match Self::quic_retained_bytes(bytes.len()) {
                                Ok(bytes) => bytes,
                                Err(error) => {
                                    warn!(connection_id = %connection_id, error = %error, "QUIC datagram retained-byte accounting failed");
                                    connection.close(0u32.into(), b"datagram accounting failure");
                                    break;
                                }
                            };
                            let retained_permit = match inbound_admission
                                .try_acquire_retained_bytes(retained_bytes)
                            {
                                Ok(permit) => permit,
                                Err(InboundAdmissionError::RetainedByteBudgetExhausted) => {
                                    debug!(connection_id = %connection_id, bytes = bytes.len(), "dropped QUIC datagram under global retained-byte pressure");
                                    continue;
                                }
                                Err(error) => {
                                    let error = Self::map_inbound_admission_error(error);
                                    warn!(connection_id = %connection_id, error = %error, "QUIC datagram retained-byte admission failed");
                                    connection.close(0u32.into(), b"datagram resource failure");
                                    break;
                                }
                            };
                            if let Ok(message) = P2PMessage::from_bytes(&bytes) {
                                let authenticated_activity_message =
                                    Self::is_authenticated_activity_type(message.message_type);
                                first_frame_seen.store(true, Ordering::Release);
                                receive_progress.notify_one();
                                let disposition = match Self::handle_incoming_message_with(
                                    Arc::clone(&connections),
                                    Arc::clone(&identity),
                                    on_connection_established.clone(),
                                    &connection_id,
                                    message,
                                    QuicMessageSource::Datagram,
                                ).await {
                                    Ok(disposition) => disposition,
                                    Err(error) => {
                                        warn!(connection_id = %connection_id, error = %error, "QUIC datagram failed protocol handling");
                                        connection.close(0u32.into(), b"datagram protocol failure");
                                        break;
                                    }
                                };
                                let accepted = match disposition {
                                    IncomingMessageDisposition::Accepted => true,
                                    IncomingMessageDisposition::DroppedDatagram(reason) => {
                                        debug!(connection_id = %connection_id, ?reason, "dropped authenticated QUIC video datagram");
                                        false
                                    }
                                };
                                if accepted && authenticated_activity_message
                                    && Self::connection_is_authenticated(
                                        &connections,
                                        &connection_id,
                                    ).await
                                {
                                    *last_authenticated_rx.lock() =
                                        Some(tokio::time::Instant::now());
                                    authenticated_activity.notify_one();
                                }
                                drop(retained_permit);
                            } else {
                                warn!(connection_id = %connection_id, "invalid QUIC datagram failed closed");
                                connection.close(0u32.into(), b"invalid datagram");
                                break;
                            }
                        }
                        Err(err) => {
                            warn!("QUIC datagram receive failed: {}", err);
                            break;
                        }
                    }
                }
            }
        }
        stream_tasks.abort_all();
        while stream_tasks.join_next().await.is_some() {}
    }

    async fn connection_is_authenticated(
        connections: &SharedConnectionMap,
        connection_id: &str,
    ) -> bool {
        let entry = connections.read().await.get(connection_id).cloned();
        match entry {
            Some(entry) => entry.read().await.is_connected(),
            None => false,
        }
    }

    fn is_handshake_type(message_type: P2PMessageType) -> bool {
        matches!(
            message_type,
            P2PMessageType::HandshakeInit
                | P2PMessageType::HandshakeResponse
                | P2PMessageType::HandshakeFinished
                | P2PMessageType::HandshakeError
        )
    }

    fn inbound_frame_phase(authorized: bool) -> InboundFramePhase {
        if authorized {
            InboundFramePhase::AuthorizedBusiness
        } else {
            InboundFramePhase::PreAuthentication
        }
    }

    fn quic_retained_bytes(payload_bytes: usize) -> Result<usize, P2PError> {
        payload_bytes
            .checked_add(std::mem::size_of::<u32>())
            .and_then(|bytes| bytes.checked_mul(QUIC_INBOUND_RETAINED_BYTE_MULTIPLIER))
            .ok_or_else(|| {
                P2PError::InvalidMessage("QUIC retained-byte accounting overflow".to_string())
            })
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

    fn is_authenticated_activity_type(message_type: P2PMessageType) -> bool {
        !Self::is_handshake_type(message_type) && message_type != P2PMessageType::Close
    }

    fn quic_peer_matches_exact_pin(peer: &PeerIdentity, exact_pin: Option<&str>) -> bool {
        let authoritative_fingerprint = compute_authoritative_public_key_fingerprint(
            peer.signing_algorithm,
            &peer.signing_public_key,
        );
        !peer.device_id.trim().is_empty()
            && !peer.signing_public_key.is_empty()
            && authoritative_fingerprint.eq_ignore_ascii_case(&peer.public_key_fingerprint)
            && exact_pin.is_some_and(|fingerprint| {
                fingerprint.eq_ignore_ascii_case(&authoritative_fingerprint)
            })
    }

    fn bind_quic_peer_to_exact_pin(peer: &mut PeerIdentity, store: &TrustStore) -> bool {
        if !peer.device_id.trim().is_empty() {
            let exact_pin = store
                .peer_pinned_fingerprint_for_algorithm(&peer.device_id, peer.signing_algorithm);
            return Self::quic_peer_matches_exact_pin(peer, exact_pin.as_deref());
        }

        let mut exact_device_ids = store.list_peers().into_iter().filter_map(|candidate| {
            let exact_pin = store.peer_pinned_fingerprint_for_algorithm(
                &candidate.device_id,
                peer.signing_algorithm,
            )?;
            exact_pin
                .eq_ignore_ascii_case(&peer.public_key_fingerprint)
                .then_some(candidate.device_id)
        });
        let Some(device_id) = exact_device_ids.next() else {
            return false;
        };
        if exact_device_ids.next().is_some() {
            return false;
        }
        peer.device_id = device_id;
        let exact_pin =
            store.peer_pinned_fingerprint_for_algorithm(&peer.device_id, peer.signing_algorithm);
        Self::quic_peer_matches_exact_pin(peer, exact_pin.as_deref())
    }

    async fn send_authenticated_keepalive(
        connections: &SharedConnectionMap,
        connection_id: &str,
    ) -> Result<(), P2PError> {
        let connection = connections
            .read()
            .await
            .get(connection_id)
            .cloned()
            .ok_or_else(|| P2PError::ConnectionFailed("Connection not found".to_string()))?;
        let outbound_batch = {
            let mut connection = connection.write().await;
            connection.prepare_authenticated_batch(vec![(
                P2PMessageType::KeepAlive,
                LogicalChannel::Control,
                Vec::new(),
            )])?
        };
        outbound_batch.enqueue().await
    }

    async fn read_stream(mut stream: RecvStream, context: QuicReadContext) -> Result<(), P2PError> {
        let stream_id = stream.id();
        let QuicReadContext {
            connection_id,
            connections,
            identity,
            on_connection_established,
            first_frame_seen,
            inbound_admission,
            receive_progress,
            authenticated_activity,
            last_authenticated_rx,
            handshake_deadline,
        } = context;
        loop {
            // Freeze the authorization class before consuming this frame's
            // prefix. Another stream completing a handshake cannot upgrade a
            // frame that already started under the pre-authentication budget.
            let authorized = Self::connection_is_authenticated(&connections, &connection_id).await;
            let phase = Self::inbound_frame_phase(authorized);
            let frame_deadline = if authorized {
                tokio::time::Instant::now() + QUIC_FRAME_PAYLOAD_DEADLINE
            } else {
                handshake_deadline
            };
            let mut len_buf = [0u8; 4];
            tokio::time::timeout_at(frame_deadline, stream.read_exact(&mut len_buf))
                .await
                .map_err(|_| P2PError::Timeout {
                    stage: if authorized {
                        "authorized QUIC frame prefix"
                    } else {
                        "QUIC stream frame prefix before authorization"
                    },
                })?
                .map_err(|error| P2PError::Protocol(format!("QUIC stream read failed: {error}")))?;
            let len = u32::from_be_bytes(len_buf) as usize;
            inbound_admission
                .validate_inbound_frame(phase, len, MAX_P2P_MESSAGE_SIZE)
                .map_err(Self::map_inbound_admission_error)?;
            let retained_bytes = Self::quic_retained_bytes(len)?;
            let retained_permit = tokio::time::timeout_at(
                frame_deadline,
                inbound_admission.acquire_retained_bytes(retained_bytes),
            )
            .await
            .map_err(|_| P2PError::Timeout {
                stage: if authorized {
                    "authorized QUIC retained-byte admission"
                } else {
                    "QUIC retained-byte admission before authorization"
                },
            })?
            .map_err(Self::map_inbound_admission_error)?;

            let mut buf = Vec::new();
            buf.try_reserve_exact(len).map_err(|error| {
                P2PError::ResourceLimit(format!("QUIC frame allocation failed: {error}"))
            })?;
            buf.resize(len, 0);
            tokio::time::timeout_at(frame_deadline, stream.read_exact(&mut buf))
                .await
                .map_err(|_| P2PError::Timeout {
                    stage: if authorized {
                        "authorized QUIC frame payload"
                    } else {
                        "QUIC frame payload before authorization"
                    },
                })?
                .map_err(|error| P2PError::Protocol(format!("QUIC stream read failed: {error}")))?;

            let message = P2PMessage::from_bytes(&buf)?;
            let authenticated_activity_message =
                Self::is_authenticated_activity_type(message.message_type);
            first_frame_seen.store(true, Ordering::Release);
            receive_progress.notify_one();
            let disposition = Self::handle_incoming_message_with(
                Arc::clone(&connections),
                Arc::clone(&identity),
                on_connection_established.clone(),
                &connection_id,
                message,
                QuicMessageSource::Reliable(stream_id),
            )
            .await?;
            if let IncomingMessageDisposition::DroppedDatagram(reason) = disposition {
                return Err(P2PError::Protocol(format!(
                    "reliable QUIC stream produced a {reason:?} datagram disposition"
                )));
            }
            if authenticated_activity_message
                && Self::connection_is_authenticated(&connections, &connection_id).await
            {
                *last_authenticated_rx.lock() = Some(tokio::time::Instant::now());
                authenticated_activity.notify_one();
            }
            drop(retained_permit);
        }
    }

    async fn write_framed(stream: &mut SendStream, payload: &[u8]) -> Result<(), P2PError> {
        if payload.len() > MAX_P2P_MESSAGE_SIZE {
            return Err(P2PError::InvalidMessage("message too large".to_string()));
        }
        let len = payload.len() as u32;
        tokio::time::timeout(QUIC_WRITE_DEADLINE, async {
            stream
                .write_all(&len.to_be_bytes())
                .await
                .map_err(|err| P2PError::Protocol(format!("QUIC write failed: {err}")))?;
            stream
                .write_all(payload)
                .await
                .map_err(|err| P2PError::Protocol(format!("QUIC write failed: {err}")))?;
            stream
                .flush()
                .await
                .map_err(|err| P2PError::Protocol(format!("QUIC flush failed: {err}")))?;
            Ok(())
        })
        .await
        .map_err(|_| P2PError::Timeout {
            stage: "QUIC framed write",
        })?
    }
}

impl Drop for P2PConnectionManager {
    fn drop(&mut self) {
        self.shutting_down.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
        self.endpoint.close(0u32.into(), b"manager dropped");
        let tasks = self.tasks.get_mut();
        if let Some(task) = tasks.accept_task.as_ref() {
            task.abort();
        }
        for task in tasks.outbound_tasks.values() {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::signature::SignatureAlgorithm;
    use crate::crypto::suite::CryptoSuiteId;
    use crate::discovery::Platform;
    use crate::p2p::{HandshakePolicy, HandshakeRole};

    fn test_identity(device_id: &str) -> LocalIdentity {
        LocalIdentity::generate(
            device_id.to_string(),
            &[CryptoSuiteId::X25519Aes256GcmEd25519],
        )
        .unwrap()
    }

    fn hybrid_test_identity(device_id: &str) -> LocalIdentity {
        LocalIdentity::generate(device_id.to_string(), CryptoSuiteId::all()).unwrap()
    }

    fn test_connection_policy() -> ConnectionSecurityPolicy {
        ConnectionSecurityPolicy::new(
            HandshakePolicy::default_policy(),
            crate::p2p::ConnectionTrustPolicy::default(),
        )
    }

    fn test_security_policy() -> ConnectionSecurityPolicyPublisher {
        ConnectionSecurityPolicyPublisher::new(test_connection_policy())
    }

    async fn insert_unstarted_connection(
        manager: &P2PConnectionManager,
        connection_id: &str,
        connection_policy: ConnectionSecurityPolicy,
    ) -> (Arc<RwLock<P2PConnection>>, mpsc::Receiver<P2PMessage>) {
        let (tx, rx) = mpsc::channel(MAX_P2P_OUTBOUND_QUEUE_ITEMS);
        let connection = Arc::new(RwLock::new(P2PConnection::new(
            connection_id.to_string(),
            tx,
            connection_policy,
        )));
        manager
            .connections
            .write()
            .await
            .insert(connection_id.to_string(), Arc::clone(&connection));
        (connection, rx)
    }

    async fn classic_handshake_init(device_id: &str) -> P2PMessage {
        let mut initiator = HandshakeDriver::new_initiator_with_policy(
            test_identity(device_id),
            HandshakePolicy::default_policy(),
        )
        .unwrap();
        P2PConnectionManager::wrap_handshake_message(initiator.start().await.unwrap())
    }

    fn test_connection() -> P2PConnection {
        let (tx, _rx) = mpsc::channel(MAX_P2P_OUTBOUND_QUEUE_ITEMS);
        P2PConnection::new("test-connection".to_string(), tx, test_connection_policy())
    }

    fn test_session_keys() -> SessionKeys {
        SessionKeys {
            send_control_key: vec![1; 32],
            recv_control_key: vec![1; 32],
            send_video_key: vec![2; 32],
            recv_video_key: vec![2; 32],
            send_file_key: vec![3; 32],
            recv_file_key: vec![3; 32],
            suite_id: CryptoSuiteId::X25519Aes256GcmEd25519,
            epoch: 1,
            role: HandshakeRole::Initiator,
            transcript_hash: vec![4; 32],
        }
    }

    fn peer_identity() -> PeerIdentity {
        let signing_public_key = vec![7; 32];
        PeerIdentity {
            device_id: "trusted-peer".to_string(),
            public_key_fingerprint: compute_authoritative_public_key_fingerprint(
                SignatureAlgorithm::Ed25519,
                &signing_public_key,
            ),
            signing_algorithm: SignatureAlgorithm::Ed25519,
            signing_public_key,
            kem_public_key: Vec::new(),
            platform: Platform::Ubuntu,
            protocol_version: "1".to_string(),
        }
    }

    fn approve_quic_identity(identity: &LocalIdentity) {
        let signing_algorithm = identity.primary_signing_algorithm();
        let signing_public_key = identity
            .signing_public_key(signing_algorithm)
            .expect("signing public key")
            .to_vec();
        let peer = PeerIdentity {
            device_id: identity.device_id.clone(),
            public_key_fingerprint: compute_authoritative_public_key_fingerprint(
                signing_algorithm,
                &signing_public_key,
            ),
            signing_algorithm,
            signing_public_key,
            kem_public_key: Vec::new(),
            platform: Platform::Unknown,
            protocol_version: "1".to_string(),
        };
        let transaction = crate::p2p::ApprovedPeerTrustTransaction {
            pairing: crate::p2p::ValidatedPairingIdentity {
                transcript_hash: vec![0; 32],
                peer,
                kem_public_keys: HashMap::new(),
                verification_code: "123456".to_string(),
                expires_at: std::time::Instant::now() + crate::p2p::INBOUND_APPROVAL_DEADLINE,
            },
        };
        TrustStore::load()
            .expect("test trust store")
            .commit_approved_peer(transaction)
            .expect("approve QUIC peer");
    }

    async fn drive_manager_handshake(
        manager: &P2PConnectionManager,
        connection_id: &str,
        peer_device_id: Option<&str>,
        outbound: &mut mpsc::Receiver<P2PMessage>,
        responder: &mut HandshakeDriver,
    ) -> Result<P2PMessage, P2PError> {
        manager
            .handshake_with_peer(connection_id, peer_device_id)
            .await?;
        let message_a = outbound.recv().await.ok_or(P2PError::ChannelClosed)?;
        let message_b = responder
            .process_message(HandshakeMessage::from_bytes(&message_a.payload)?)
            .await?
            .ok_or_else(|| P2PError::Protocol("responder did not emit MessageB".to_string()))?;
        manager
            .handle_incoming_message(
                connection_id,
                P2PConnectionManager::wrap_handshake_message(message_b),
            )
            .await?;
        let finished = outbound.recv().await.ok_or(P2PError::ChannelClosed)?;
        let responder_finished = responder
            .process_message(HandshakeMessage::from_bytes(&finished.payload)?)
            .await?
            .ok_or_else(|| {
                P2PError::Protocol("responder did not emit final handshake frame".to_string())
            })?;
        let final_frame = P2PConnectionManager::wrap_handshake_message(responder_finished);
        manager
            .handle_incoming_message(connection_id, final_frame.clone())
            .await?;
        Ok(final_frame)
    }

    #[test]
    fn native_quic_alpn_requires_authenticated_envelope_v2() {
        assert_eq!(QUIC_CANONICAL_ALPN, b"skybridge-sbq/2");
        assert_eq!(
            P2PConnectionManager::client_alpn_protocols(),
            vec![b"skybridge-sbq/2".to_vec()]
        );
        assert_eq!(
            P2PConnectionManager::server_alpn_protocols(),
            vec![b"skybridge-sbq/2".to_vec()]
        );
    }

    #[test]
    fn quic_transport_receive_budget_is_explicit_and_covers_pre_authentication() {
        assert_eq!(
            MAXIMUM_INBOUND_RETAINED_BYTES % MAXIMUM_INBOUND_CONNECTIONS,
            0
        );
        assert_eq!(
            QUIC_TRANSPORT_RETAINED_BYTES_PER_CONNECTION,
            4 * 1024 * 1024
        );
        assert_eq!(QUIC_CONNECTION_RECEIVE_WINDOW_BYTES, 3 * 1024 * 1024);
        assert_eq!(QUIC_STREAM_RECEIVE_WINDOW_BYTES, 768 * 1024);
        assert_eq!(QUIC_DATAGRAM_RECEIVE_BUFFER_BYTES, 1024 * 1024);
        assert_eq!(
            QUIC_CONNECTION_RECEIVE_WINDOW_BYTES as usize + QUIC_DATAGRAM_RECEIVE_BUFFER_BYTES,
            QUIC_TRANSPORT_RETAINED_BYTES_PER_CONNECTION
        );
        assert_eq!(
            QUIC_STREAM_RECEIVE_WINDOW_BYTES as usize * MAX_P2P_INBOUND_STREAMS,
            QUIC_CONNECTION_RECEIVE_WINDOW_BYTES as usize
        );
        assert!(
            QUIC_STREAM_RECEIVE_WINDOW_BYTES as usize
                >= crate::p2p::admission::MAXIMUM_PRE_AUTHENTICATION_FRAME_BYTES
        );
        assert_eq!(
            QUIC_TRANSPORT_RETAINED_BYTES_PER_CONNECTION * MAXIMUM_INBOUND_CONNECTIONS,
            MAXIMUM_INBOUND_RETAINED_BYTES
        );
    }

    #[test]
    fn quic_server_and_client_share_the_bounded_transport_configuration() {
        P2PConnectionManager::ensure_rustls_crypto_provider();
        let expected = format!("{:?}", P2PConnectionManager::build_quic_transport_config());
        let identity = test_identity("transport-config-test");
        let server = P2PConnectionManager::build_server_config(&identity)
            .expect("bounded QUIC server configuration");
        assert_eq!(format!("{:?}", server.transport), expected);

        let client =
            P2PConnectionManager::build_client_config().expect("bounded QUIC client configuration");
        assert!(
            format!("{client:?}").contains(&expected),
            "client must use the same bounded transport configuration as the server"
        );
    }

    #[test]
    fn authenticated_liveness_ignores_handshake_frames() {
        for message_type in [
            P2PMessageType::HandshakeInit,
            P2PMessageType::HandshakeResponse,
            P2PMessageType::HandshakeFinished,
            P2PMessageType::HandshakeError,
            P2PMessageType::Close,
        ] {
            assert!(!P2PConnectionManager::is_authenticated_activity_type(
                message_type
            ));
        }
        for message_type in [
            P2PMessageType::KeepAlive,
            P2PMessageType::Ping,
            P2PMessageType::Pong,
            P2PMessageType::FileChunk,
            P2PMessageType::VideoFrame,
        ] {
            assert!(P2PConnectionManager::is_authenticated_activity_type(
                message_type
            ));
        }
    }

    #[test]
    fn sbq2_trusted_only_requires_an_exact_algorithm_scoped_pin_in_both_directions() {
        let peer = peer_identity();
        let mut locally_initiated = test_connection();
        locally_initiated.mark_initiated_locally();
        assert!(locally_initiated.initiated_locally);
        assert!(!P2PConnectionManager::quic_peer_matches_exact_pin(
            &peer, None
        ));
        assert!(!P2PConnectionManager::quic_peer_matches_exact_pin(
            &peer,
            Some("different-key")
        ));
        let exact_pin = peer.public_key_fingerprint.to_uppercase();
        assert!(P2PConnectionManager::quic_peer_matches_exact_pin(
            &peer,
            Some(&exact_pin)
        ));
    }

    #[test]
    fn quic_frame_accounting_and_phase_limits_are_explicit() {
        let controller = InboundWorkAdmissionController::test_with_retained_byte_limit(128);
        controller
            .validate_inbound_frame(InboundFramePhase::PreAuthentication, 64, 96)
            .expect("bounded pre-auth frame");
        assert!(matches!(
            controller.validate_inbound_frame(InboundFramePhase::AuthorizedBusiness, 97, 96),
            Err(InboundAdmissionError::FrameTooLarge {
                phase: InboundFramePhase::AuthorizedBusiness,
                ..
            })
        ));
        assert_eq!(
            P2PConnectionManager::quic_retained_bytes(28).expect("accounted bytes"),
            128
        );
        let permit = controller
            .try_acquire_retained_bytes(128)
            .expect("exact global budget");
        assert_eq!(controller.available_retained_bytes(), 0);
        drop(permit);
        assert_eq!(controller.available_retained_bytes(), 128);
    }

    #[test]
    fn authenticated_quic_batch_rejects_final_wire_oversize_before_enqueue() {
        let mut connection = test_connection();
        connection.set_session_keys(test_session_keys()).unwrap();
        let p2p_header_bytes = P2PMessage {
            message_type: P2PMessageType::FileChunk,
            channel: LogicalChannel::File.channel_id(),
            sequence: 1,
            payload: Vec::new(),
        }
        .to_bytes()
        .len();
        let session_keys = connection.session_keys().expect("session keys");
        let aead = CryptoSuite::from_id(session_keys.suite_id).aead;
        let envelope_overhead = aead.nonce_size() + aead.tag_size();
        let exact_plaintext_bytes = MAX_P2P_MESSAGE_SIZE - p2p_header_bytes - envelope_overhead;

        let exact = connection
            .prepare_authenticated_batch(vec![(
                P2PMessageType::FileChunk,
                LogicalChannel::File,
                vec![7; exact_plaintext_bytes],
            )])
            .expect("exact final reliable wire maximum");
        drop(exact);
        let error = match connection.prepare_authenticated_batch(vec![(
            P2PMessageType::FileChunk,
            LogicalChannel::File,
            vec![7; exact_plaintext_bytes + 1],
        )]) {
            Ok(_) => panic!("oversized final QUIC wire message must be rejected"),
            Err(error) => error,
        };
        assert!(matches!(error, P2PError::InvalidMessage(_)));
        assert!(error.to_string().contains("wire message length"));
    }

    #[tokio::test]
    async fn locally_initiated_unknown_sbq2_peer_is_rejected_before_connected() {
        let manager = P2PConnectionManager::new(
            test_identity("trusted-only-initiator"),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            test_security_policy(),
        )
        .expect("manager");
        let connection_id = "trusted-only-unknown".to_string();
        let (tx, mut rx) = mpsc::channel(MAX_P2P_OUTBOUND_QUEUE_ITEMS);
        let mut connection =
            P2PConnection::new(connection_id.clone(), tx, test_connection_policy());
        connection.mark_initiated_locally();
        let connection = Arc::new(RwLock::new(connection));
        manager
            .connections
            .write()
            .await
            .insert(connection_id.clone(), Arc::clone(&connection));
        let mut responder =
            HandshakeDriver::new_responder(test_identity("trusted-only-unknown-peer"))
                .expect("test clock must be after the Unix epoch");

        let error =
            drive_manager_handshake(&manager, &connection_id, None, &mut rx, &mut responder)
                .await
                .unwrap_err();
        assert!(matches!(error, P2PError::TrustPolicyViolation(_)));
        assert!(error.to_string().contains("pair this peer over TCP first"));
        assert_eq!(connection.read().await.state(), ConnectionState::Closed);
    }

    #[test]
    fn quic_datagrams_are_video_only_and_require_authentication() {
        let mut connection = test_connection();
        let control = P2PMessage::new(
            P2PMessageType::HandshakeInit,
            LogicalChannel::Control.channel_id(),
            vec![1],
        );
        assert!(matches!(
            connection.validate_incoming_transport(QuicMessageSource::Datagram, &control),
            Err(P2PError::Protocol(_))
        ));

        let video = P2PMessage::new(
            P2PMessageType::VideoFrame,
            LogicalChannel::Video.channel_id(),
            vec![1],
        );
        assert!(matches!(
            connection.validate_incoming_transport(QuicMessageSource::Datagram, &video),
            Err(P2PError::SessionNotEstablished)
        ));
        connection.state = ConnectionState::Connected;
        assert!(
            connection
                .validate_incoming_transport(QuicMessageSource::Datagram, &video)
                .is_ok()
        );
        let reliable_owner = StreamId::new(quinn::Side::Client, quinn::Dir::Uni, 0);
        assert!(matches!(
            connection
                .validate_incoming_transport(QuicMessageSource::Reliable(reliable_owner), &video,),
            Err(P2PError::Protocol(_))
        ));
    }

    #[test]
    fn quic_routes_validate_type_channel_and_transport_in_both_directions() {
        let mut connection = test_connection();
        connection.set_session_keys(test_session_keys()).unwrap();

        assert!(matches!(
            connection.prepare_authenticated_batch(vec![(
                P2PMessageType::FileChunk,
                LogicalChannel::Control,
                Vec::new(),
            )]),
            Err(P2PError::InvalidMessage(_))
        ));
        assert!(matches!(
            connection.prepare_authenticated_batch(vec![(
                P2PMessageType::InputEvent,
                LogicalChannel::File,
                Vec::new(),
            )]),
            Err(P2PError::InvalidMessage(_))
        ));

        let file = P2PMessage {
            message_type: P2PMessageType::FileMetadata,
            channel: LogicalChannel::File.channel_id(),
            sequence: 1,
            payload: Vec::new(),
        };
        assert!(matches!(
            connection.validate_incoming_transport(QuicMessageSource::Datagram, &file),
            Err(P2PError::Protocol(_))
        ));

        let control = P2PMessage {
            message_type: P2PMessageType::PairingConfirmation,
            channel: LogicalChannel::Control.channel_id(),
            sequence: 1,
            payload: Vec::new(),
        };
        assert!(matches!(
            connection.validate_incoming_transport(QuicMessageSource::Datagram, &control),
            Err(P2PError::Protocol(_))
        ));
    }

    #[test]
    fn quic_control_stream_owner_is_exact_and_immutable() {
        let mut connection = test_connection();
        let control = P2PMessage::new(
            P2PMessageType::Ping,
            LogicalChannel::Control.channel_id(),
            Vec::new(),
        );
        let owner = StreamId::new(quinn::Side::Client, quinn::Dir::Uni, 0);
        let competing_owner = StreamId::new(quinn::Side::Client, quinn::Dir::Uni, 1);
        let wrong_channel = P2PMessage::new(
            P2PMessageType::Ping,
            LogicalChannel::Video.channel_id(),
            Vec::new(),
        );

        assert!(matches!(
            connection
                .validate_incoming_transport(QuicMessageSource::Reliable(owner), &wrong_channel,),
            Err(P2PError::InvalidMessage(_))
        ));

        assert!(
            connection
                .validate_incoming_transport(QuicMessageSource::Reliable(owner), &control)
                .is_ok()
        );
        assert!(
            connection
                .validate_incoming_transport(QuicMessageSource::Reliable(owner), &control)
                .is_ok()
        );
        assert!(matches!(
            connection.validate_incoming_transport(
                QuicMessageSource::Reliable(competing_owner),
                &control,
            ),
            Err(P2PError::Protocol(_))
        ));
    }

    #[test]
    fn authenticated_envelope_binds_domain_type_channel_and_sequence_without_legacy_fallback() {
        let mut sender = test_connection();
        sender.set_session_keys(test_session_keys()).unwrap();
        let prepared = sender
            .prepare_authenticated_batch(vec![(
                P2PMessageType::Ping,
                LogicalChannel::Control,
                b"bound-envelope".to_vec(),
            )])
            .unwrap();
        let message = prepared.messages[0].clone();
        drop(prepared);
        let encrypted = crate::crypto::aead::EncryptedData::from_bytes(&message.payload, 12)
            .expect("prepared envelope contains a nonce");
        assert_eq!(
            encrypted.nonce,
            authenticated_message_nonce(message.sequence)
        );
        let envelope_keys = sender.envelope_keys.as_ref().unwrap();
        let session_keys = sender.session_keys.as_ref().unwrap();
        assert_ne!(
            envelope_keys.send_key(LogicalChannel::Video),
            session_keys.send_key_for_channel(LogicalChannel::Video)
        );
        assert_ne!(
            envelope_keys.send_key(LogicalChannel::Control),
            envelope_keys.send_key(LogicalChannel::Video)
        );

        let mut receiver = test_connection();
        receiver.set_session_keys(test_session_keys()).unwrap();
        assert_eq!(
            receiver.decrypt_message(&message).unwrap(),
            b"bound-envelope"
        );

        let mut changed_type = message.clone();
        changed_type.message_type = P2PMessageType::Pong;
        assert!(receiver.decrypt_message(&changed_type).is_err());

        let mut changed_channel = message.clone();
        changed_channel.channel = LogicalChannel::File.channel_id();
        assert!(receiver.decrypt_message(&changed_channel).is_err());

        let mut changed_sequence = message.clone();
        changed_sequence.sequence += 1;
        assert!(receiver.decrypt_message(&changed_sequence).is_err());

        let mut changed_nonce = message.clone();
        changed_nonce.payload[0] ^= 0x01;
        assert!(matches!(
            receiver.decrypt_message(&changed_nonce),
            Err(P2PError::InvalidMessage(message))
                if message.contains("nonce does not match")
        ));

        let keys = test_session_keys();
        let legacy_crypto = CryptoProvider::new(keys.suite_id);
        let legacy_ciphertext = legacy_crypto
            .encrypt(
                keys.send_key_for_channel(LogicalChannel::Control),
                b"legacy-channel-only-aad",
                &[LogicalChannel::Control.channel_id()],
            )
            .unwrap();
        let legacy_message = P2PMessage {
            message_type: P2PMessageType::Ping,
            channel: LogicalChannel::Control.channel_id(),
            sequence: 1,
            payload: legacy_ciphertext.to_bytes(),
        };
        assert!(receiver.decrypt_message(&legacy_message).is_err());
    }

    #[test]
    fn session_keys_install_once_prevents_deterministic_nonce_reuse() {
        let mut connection = test_connection();
        connection.set_session_keys(test_session_keys()).unwrap();
        let first = connection
            .prepare_authenticated_batch(vec![(
                P2PMessageType::Ping,
                LogicalChannel::Control,
                Vec::new(),
            )])
            .unwrap();
        let first_message = first.messages[0].clone();
        drop(first);

        assert!(matches!(
            connection.set_session_keys(test_session_keys()),
            Err(P2PError::Protocol(_))
        ));
        let second = connection
            .prepare_authenticated_batch(vec![(
                P2PMessageType::KeepAlive,
                LogicalChannel::Control,
                Vec::new(),
            )])
            .unwrap();
        let second_message = second.messages[0].clone();
        drop(second);

        assert_eq!((first_message.sequence, second_message.sequence), (1, 2));
        let first_encrypted =
            crate::crypto::aead::EncryptedData::from_bytes(&first_message.payload, 12).unwrap();
        let second_encrypted =
            crate::crypto::aead::EncryptedData::from_bytes(&second_message.payload, 12).unwrap();
        assert_ne!(first_encrypted.nonce, second_encrypted.nonce);
    }

    #[test]
    fn reliable_control_requires_the_exact_next_authenticated_sequence() {
        let mut sender = test_connection();
        sender.set_session_keys(test_session_keys()).unwrap();
        let prepared = sender
            .prepare_authenticated_batch(vec![
                (
                    P2PMessageType::Ping,
                    LogicalChannel::Control,
                    b"first".to_vec(),
                ),
                (
                    P2PMessageType::KeepAlive,
                    LogicalChannel::Control,
                    b"second".to_vec(),
                ),
            ])
            .unwrap();
        let messages = prepared.messages.clone();
        drop(prepared);

        let mut receiver = test_connection();
        receiver.set_session_keys(test_session_keys()).unwrap();
        let owner =
            QuicMessageSource::Reliable(StreamId::new(quinn::Side::Client, quinn::Dir::Uni, 0));

        assert!(matches!(
            receiver.decrypt_and_commit_receive_sequence(owner, &messages[1]),
            Err(P2PError::Protocol(_))
        ));
        assert_eq!(
            receiver
                .received_reliable_sequences
                .get(&LogicalChannel::Control),
            None
        );
        assert_eq!(
            receiver
                .decrypt_and_commit_receive_sequence(owner, &messages[0])
                .unwrap(),
            AuthenticatedReceive::Accepted(b"first".to_vec())
        );
        assert_eq!(
            receiver
                .received_reliable_sequences
                .get(&LogicalChannel::Control),
            Some(&1)
        );
        assert_eq!(
            receiver
                .decrypt_and_commit_receive_sequence(owner, &messages[1])
                .unwrap(),
            AuthenticatedReceive::Accepted(b"second".to_vec())
        );
        assert_eq!(
            receiver
                .received_reliable_sequences
                .get(&LogicalChannel::Control),
            Some(&2)
        );
        assert!(matches!(
            receiver.decrypt_and_commit_receive_sequence(owner, &messages[1]),
            Err(P2PError::Protocol(_))
        ));
        assert_eq!(
            receiver
                .received_reliable_sequences
                .get(&LogicalChannel::Control),
            Some(&2)
        );
    }

    #[test]
    fn reliable_file_channel_rejects_gaps_and_replays_independently() {
        let mut sender = test_connection();
        sender.set_session_keys(test_session_keys()).unwrap();
        let prepared = sender
            .prepare_authenticated_batch(vec![
                (
                    P2PMessageType::FileChunk,
                    LogicalChannel::File,
                    b"chunk-one".to_vec(),
                ),
                (
                    P2PMessageType::FileAck,
                    LogicalChannel::File,
                    b"ack-two".to_vec(),
                ),
            ])
            .unwrap();
        let messages = prepared.messages.clone();
        drop(prepared);

        let mut receiver = test_connection();
        receiver.set_session_keys(test_session_keys()).unwrap();
        let owner =
            QuicMessageSource::Reliable(StreamId::new(quinn::Side::Client, quinn::Dir::Uni, 0));

        assert!(matches!(
            receiver.decrypt_and_commit_receive_sequence(owner, &messages[1]),
            Err(P2PError::Protocol(_))
        ));
        assert_eq!(
            receiver
                .decrypt_and_commit_receive_sequence(owner, &messages[0])
                .unwrap(),
            AuthenticatedReceive::Accepted(b"chunk-one".to_vec())
        );
        assert_eq!(
            receiver
                .decrypt_and_commit_receive_sequence(owner, &messages[1])
                .unwrap(),
            AuthenticatedReceive::Accepted(b"ack-two".to_vec())
        );
        assert!(matches!(
            receiver.decrypt_and_commit_receive_sequence(owner, &messages[0]),
            Err(P2PError::Protocol(_))
        ));
        assert_eq!(
            receiver
                .received_reliable_sequences
                .get(&LogicalChannel::File),
            Some(&2)
        );
        assert_eq!(
            receiver
                .received_reliable_sequences
                .get(&LogicalChannel::Control),
            None
        );
    }

    #[test]
    fn video_datagram_replay_window_is_bounded_and_allows_limited_reordering() {
        let mut sender = test_connection();
        sender.set_session_keys(test_session_keys()).unwrap();
        let packets = (1u8..=65).map(|value| vec![value]).collect();
        let prepared = sender.prepare_ultrastream_packets(packets).unwrap();
        let messages = prepared.messages.clone();
        drop(prepared);

        let mut receiver = test_connection();
        receiver.set_session_keys(test_session_keys()).unwrap();
        assert_eq!(
            receiver
                .decrypt_and_commit_receive_sequence(QuicMessageSource::Datagram, &messages[64])
                .unwrap(),
            AuthenticatedReceive::Accepted(vec![65])
        );
        assert_eq!(
            receiver
                .decrypt_and_commit_receive_sequence(QuicMessageSource::Datagram, &messages[1])
                .unwrap(),
            AuthenticatedReceive::Accepted(vec![2])
        );
        assert_eq!(
            receiver
                .decrypt_and_commit_receive_sequence(QuicMessageSource::Datagram, &messages[1])
                .unwrap(),
            AuthenticatedReceive::DroppedDatagram(DatagramDropReason::Duplicate)
        );
        assert_eq!(
            receiver
                .decrypt_and_commit_receive_sequence(QuicMessageSource::Datagram, &messages[0])
                .unwrap(),
            AuthenticatedReceive::DroppedDatagram(DatagramDropReason::Stale)
        );
        assert_eq!(receiver.video_replay_window.highest_sequence, Some(65));
    }

    #[tokio::test]
    async fn close_is_authenticated_bounded_and_propagates_queue_failure() {
        let (tx, mut rx) = mpsc::channel(MAX_P2P_OUTBOUND_QUEUE_ITEMS);
        let mut connection =
            P2PConnection::new("close-success".to_string(), tx, test_connection_policy());
        connection.set_session_keys(test_session_keys()).unwrap();
        connection.close().await.unwrap();
        assert_eq!(connection.state(), ConnectionState::Closed);
        let close = rx.recv().await.unwrap();
        assert_eq!(close.message_type, P2PMessageType::Close);
        assert_eq!(close.channel, LogicalChannel::Control.channel_id());
        assert_eq!(close.sequence, 1);

        let (receiver_tx, _receiver_rx) = mpsc::channel(MAX_P2P_OUTBOUND_QUEUE_ITEMS);
        let mut receiver = P2PConnection::new(
            "close-receiver".to_string(),
            receiver_tx,
            test_connection_policy(),
        );
        receiver.set_session_keys(test_session_keys()).unwrap();
        assert!(receiver.decrypt_message(&close).unwrap().is_empty());

        let (closed_tx, closed_rx) = mpsc::channel(MAX_P2P_OUTBOUND_QUEUE_ITEMS);
        drop(closed_rx);
        let mut failed = P2PConnection::new(
            "close-failure".to_string(),
            closed_tx,
            test_connection_policy(),
        );
        failed.set_session_keys(test_session_keys()).unwrap();
        assert!(matches!(failed.close().await, Err(P2PError::ChannelClosed)));
        assert_eq!(failed.state(), ConnectionState::Closed);
    }

    #[tokio::test]
    async fn prepared_batches_enqueue_in_sequence_order_without_the_connection_lock() {
        let (tx, mut rx) = mpsc::channel(MAX_P2P_OUTBOUND_QUEUE_ITEMS);
        let mut connection =
            P2PConnection::new("prepared-batches".to_string(), tx, test_connection_policy());
        connection.set_session_keys(test_session_keys()).unwrap();
        let first = connection
            .prepare_ultrastream_packets(vec![b"first-a".to_vec(), b"first-b".to_vec()])
            .unwrap();
        let second = connection
            .prepare_ultrastream_packets(vec![b"second".to_vec()])
            .unwrap();

        let second_task = tokio::spawn(second.enqueue());
        tokio::task::yield_now().await;
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        first.enqueue().await.unwrap();
        second_task.await.unwrap().unwrap();

        let first_a = rx.recv().await.unwrap();
        let first_b = rx.recv().await.unwrap();
        let second = rx.recv().await.unwrap();
        assert_eq!(
            (first_a.sequence, first_b.sequence, second.sequence),
            (1, 2, 3)
        );
        assert_eq!(connection.decrypt_message(&first_a).unwrap(), b"first-a");
        assert_eq!(connection.decrypt_message(&first_b).unwrap(), b"first-b");
        assert_eq!(connection.decrypt_message(&second).unwrap(), b"second");

        let cancelled = connection
            .prepare_ultrastream_packets(vec![b"cancelled".to_vec()])
            .unwrap();
        let after_cancel = connection
            .prepare_ultrastream_packets(vec![b"after-cancel".to_vec()])
            .unwrap();
        drop(cancelled);
        after_cancel.enqueue().await.unwrap();
        let after_cancel = rx.recv().await.unwrap();
        assert_eq!(after_cancel.sequence, 5);
        assert_eq!(
            connection.decrypt_message(&after_cancel).unwrap(),
            b"after-cancel"
        );
    }

    #[tokio::test]
    async fn completed_outbound_tasks_are_awaited_and_join_failures_propagate() {
        let manager = P2PConnectionManager::new(
            test_identity("task-reaper-00001"),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            test_security_policy(),
        )
        .unwrap();
        let failed_task = tokio::spawn(async {
            panic!("intentional outbound task failure");
        });
        manager
            .tasks
            .lock()
            .await
            .outbound_tasks
            .insert("failed-task".to_string(), OwnedTask::new(failed_task));
        loop {
            let finished = manager
                .tasks
                .lock()
                .await
                .outbound_tasks
                .get("failed-task")
                .is_some_and(OwnedTask::is_finished);
            if finished {
                break;
            }
            tokio::task::yield_now().await;
        }

        assert!(matches!(
            manager.reap_finished_outbound_tasks().await,
            Err(P2PError::ConnectionFailed(_))
        ));
        assert!(manager.tasks.lock().await.outbound_tasks.is_empty());
    }

    #[tokio::test]
    async fn competing_handshake_starts_claim_one_lifecycle() {
        let manager = P2PConnectionManager::new(
            test_identity("handshake-manager"),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            test_security_policy(),
        )
        .unwrap();
        let connection_id = "concurrent-handshake".to_string();
        let (tx, mut rx) = mpsc::channel(MAX_P2P_OUTBOUND_QUEUE_ITEMS);
        let mut connection =
            P2PConnection::new(connection_id.clone(), tx, test_connection_policy());
        connection.mark_initiated_locally();
        let connection = Arc::new(RwLock::new(connection));
        manager
            .connections
            .write()
            .await
            .insert(connection_id.clone(), Arc::clone(&connection));

        let (first, second) = tokio::join!(
            manager.handshake(&connection_id),
            manager.handshake(&connection_id),
        );
        assert!(matches!(
            (&first, &second),
            (Ok(()), Err(P2PError::Protocol(_))) | (Err(P2PError::Protocol(_)), Ok(()))
        ));
        let outgoing = rx.try_recv().unwrap();
        assert_eq!(outgoing.message_type, P2PMessageType::HandshakeInit);
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        let connection = connection.read().await;
        assert_eq!(connection.state(), ConnectionState::Handshaking);
        assert!(connection.handshake.is_some());
    }

    #[tokio::test]
    async fn inbound_quic_policy_rejects_before_admission_then_recovery_allows_a_new_attempt() {
        let policy = test_security_policy();
        let manager = P2PConnectionManager::new(
            test_identity("policy-responder-identity"),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            policy.clone(),
        )
        .unwrap();

        policy.publish_invalid();
        let error = P2PConnectionManager::authorize_and_admit_inbound_attempt(
            &policy,
            manager.inbound_admission.as_ref(),
            SocketAddr::from(([127, 0, 0, 1], 49_001)),
        )
        .expect_err("invalid policy must reject before acquiring admission");
        assert!(matches!(error, P2PError::TrustPolicyViolation(_)));

        policy.publish_valid(crate::p2p::ConnectionSecurityPolicy::new(
            HandshakePolicy::default_policy(),
            crate::p2p::ConnectionTrustPolicy::default(),
        ));
        let recovered_policy = policy
            .policy_for_new_handshake()
            .expect("recovered policy snapshot");
        let (recovered, mut recovered_rx) =
            insert_unstarted_connection(&manager, "policy-recovered-connection", recovered_policy)
                .await;
        manager
            .handle_incoming_message(
                "policy-recovered-connection",
                classic_handshake_init("policy-recovered-initiator").await,
            )
            .await
            .expect("a new handshake must use the recovered policy");
        assert_eq!(recovered.read().await.state(), ConnectionState::Handshaking);
        assert_eq!(
            recovered_rx.recv().await.unwrap().message_type,
            P2PMessageType::HandshakeResponse
        );
    }

    #[tokio::test]
    async fn strict_inbound_quic_policy_rejects_a_classic_handshake() {
        let policy =
            ConnectionSecurityPolicyPublisher::new(crate::p2p::ConnectionSecurityPolicy::new(
                HandshakePolicy::strict_pqc(),
                crate::p2p::ConnectionTrustPolicy::default(),
            ));
        let responder_identity =
            LocalIdentity::generate("strict-policy-responder".to_string(), CryptoSuiteId::all())
                .unwrap();
        let manager = P2PConnectionManager::new(
            responder_identity,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            policy.clone(),
        )
        .unwrap();
        let frozen_strict_policy = policy
            .policy_for_new_handshake()
            .expect("strict policy snapshot");
        policy.publish_valid(test_connection_policy());
        let (connection, _rx) =
            insert_unstarted_connection(&manager, "strict-policy-connection", frozen_strict_policy)
                .await;

        let error = manager
            .handle_incoming_message(
                "strict-policy-connection",
                classic_handshake_init("strict-policy-classic-initiator").await,
            )
            .await
            .expect_err("strict PQC responder must reject classic MessageA");
        assert!(matches!(
            error,
            P2PError::HandshakeFailed { .. }
                | P2PError::NoCommonSuite
                | P2PError::TrustPolicyViolation(_)
        ));
        assert_eq!(connection.read().await.state(), ConnectionState::Closed);
    }

    #[tokio::test]
    async fn inbound_attempt_keeps_its_frozen_policy_generation() {
        let policy = test_security_policy();
        let manager = P2PConnectionManager::new(
            test_identity("frozen-policy-responder"),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            policy.clone(),
        )
        .unwrap();
        let frozen_permissive_policy = policy
            .policy_for_new_handshake()
            .expect("permissive policy snapshot");
        policy.publish_invalid();

        let (connection, mut rx) = insert_unstarted_connection(
            &manager,
            "frozen-permissive-connection",
            frozen_permissive_policy,
        )
        .await;
        manager
            .handle_incoming_message(
                "frozen-permissive-connection",
                classic_handshake_init("frozen-permissive-initiator").await,
            )
            .await
            .expect("an already admitted attempt keeps its coherent policy snapshot");
        assert_eq!(
            connection.read().await.state(),
            ConnectionState::Handshaking
        );
        assert_eq!(
            rx.recv().await.expect("handshake response").message_type,
            P2PMessageType::HandshakeResponse
        );
    }

    #[tokio::test]
    async fn outbound_attempt_keeps_its_frozen_policy_generation() {
        let strict_policy = ConnectionSecurityPolicy::new(
            HandshakePolicy::strict_pqc(),
            crate::p2p::ConnectionTrustPolicy::default(),
        );
        let policy = ConnectionSecurityPolicyPublisher::new(strict_policy);
        let manager = P2PConnectionManager::new(
            test_identity("frozen-outbound-classic-only"),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            policy.clone(),
        )
        .unwrap();
        policy.publish_valid(test_connection_policy());

        let connection_id = "frozen-strict-outbound".to_string();
        let (tx, mut rx) = mpsc::channel(MAX_P2P_OUTBOUND_QUEUE_ITEMS);
        let mut connection = P2PConnection::new(connection_id.clone(), tx, strict_policy);
        connection.mark_initiated_locally();
        manager
            .connections
            .write()
            .await
            .insert(connection_id.clone(), Arc::new(RwLock::new(connection)));

        let error = manager
            .handshake(&connection_id)
            .await
            .expect_err("a strict attempt must not observe a later permissive policy");
        assert!(matches!(
            error,
            P2PError::NoCommonSuite | P2PError::HandshakeFailed { .. }
        ));
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn quic_initiator_and_responder_enforce_explicit_classic_local_policy() {
        let wire_policy = HandshakePolicy {
            require_pqc: false,
            allow_classic_fallback: false,
            minimum_tier: crate::p2p::CryptoTier::Classic,
            require_secure_enclave_pop: false,
        };
        let classic_policy = ConnectionSecurityPolicy::with_local_crypto_suite_policy(
            wire_policy,
            crate::p2p::LocalCryptoSuitePolicy::ClassicOnly,
            crate::p2p::ConnectionTrustPolicy::default(),
        );
        let local_identity = hybrid_test_identity("quic-explicit-classic-local");
        let manager = P2PConnectionManager::new(
            local_identity.clone(),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            ConnectionSecurityPolicyPublisher::new(classic_policy),
        )
        .unwrap();

        let connection_id = "quic-explicit-classic-outbound";
        let (connection, mut outbound) =
            insert_unstarted_connection(&manager, connection_id, classic_policy).await;
        connection.write().await.mark_initiated_locally();
        manager
            .handshake(connection_id)
            .await
            .expect("classic local policy starts a classic MessageA");
        let outbound_message = outbound.recv().await.expect("QUIC MessageA");
        let HandshakeMessage::MessageA(message_a) =
            HandshakeMessage::from_bytes(&outbound_message.payload).unwrap()
        else {
            panic!("QUIC initiator must emit MessageA");
        };
        assert_eq!(
            message_a.supported_suites,
            vec![CryptoSuiteId::X25519Aes256GcmEd25519.wire_id()]
        );

        let inbound_connection_id = "quic-explicit-classic-inbound";
        let (inbound_connection, _inbound_outbound) =
            insert_unstarted_connection(&manager, inbound_connection_id, classic_policy).await;
        let pqc_peer = hybrid_test_identity("quic-pqc-peer-001");
        let mut pqc_initiator = HandshakeDriver::new_initiator_with_peer_keys_and_crypto_policy(
            pqc_peer,
            HandshakePolicy::strict_pqc(),
            crate::p2p::LocalCryptoSuitePolicy::PqcRequired {
                preference: crate::p2p::PqcSuitePreference::HybridFirst,
            },
            local_identity.kem_public_key_map(),
        )
        .unwrap();
        let pqc_init =
            P2PConnectionManager::wrap_handshake_message(pqc_initiator.start().await.unwrap());
        assert!(
            manager
                .handle_incoming_message(inbound_connection_id, pqc_init)
                .await
                .is_err()
        );
        assert_eq!(
            inbound_connection.read().await.state(),
            ConnectionState::Closed
        );
    }

    #[tokio::test]
    async fn established_callback_and_session_material_are_committed_once() {
        let mut manager = P2PConnectionManager::new(
            test_identity("callback-initiator"),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            test_security_policy(),
        )
        .unwrap();
        let callback_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let callback_count_for_handler = Arc::clone(&callback_count);
        manager.on_connection_established(move |_, _| {
            callback_count_for_handler.fetch_add(1, Ordering::AcqRel);
        });

        let connection_id = "callback-handshake".to_string();
        let (tx, mut rx) = mpsc::channel(MAX_P2P_OUTBOUND_QUEUE_ITEMS);
        let mut connection =
            P2PConnection::new(connection_id.clone(), tx, test_connection_policy());
        connection.mark_initiated_locally();
        let connection = Arc::new(RwLock::new(connection));
        manager
            .connections
            .write()
            .await
            .insert(connection_id.clone(), Arc::clone(&connection));

        let responder_identity = test_identity("callback-responder");
        approve_quic_identity(&responder_identity);
        let mut responder = HandshakeDriver::new_responder(responder_identity)
            .expect("test clock must be after the Unix epoch");
        let final_frame = drive_manager_handshake(
            &manager,
            &connection_id,
            Some("callback-responder"),
            &mut rx,
            &mut responder,
        )
        .await
        .unwrap();

        assert_eq!(callback_count.load(Ordering::Acquire), 1);
        let established = connection.read().await;
        assert!(established.is_connected());
        assert!(established.session_keys().is_some());
        assert!(established.peer_identity().is_some());
        drop(established);

        assert!(matches!(
            manager
                .handle_incoming_message(&connection_id, final_frame)
                .await,
            Err(P2PError::Protocol(_))
        ));
        assert_eq!(callback_count.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn manager_shutdown_awaits_accept_and_connection_tasks() {
        let server = P2PConnectionManager::new(
            test_identity("shutdown-server-01"),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            test_security_policy(),
        )
        .unwrap();
        let mut client = P2PConnectionManager::new(
            test_identity("shutdown-client-01"),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            test_security_policy(),
        )
        .unwrap();
        let closed_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let closed_count_for_callback = Arc::clone(&closed_count);
        client.on_connection_closed(move |_| {
            closed_count_for_callback.fetch_add(1, Ordering::AcqRel);
        });
        assert_ne!(server.local_addr().port(), 0);
        assert_ne!(client.local_addr().port(), 0);
        server.start().unwrap();
        client.start().unwrap();
        assert!(matches!(client.start(), Err(P2PError::Protocol(_))));

        let connection_id = client.connect(server.local_addr()).await.unwrap();
        assert!(
            client
                .tasks
                .lock()
                .await
                .outbound_tasks
                .contains_key(&connection_id)
        );

        tokio::time::timeout(QUIC_MANAGER_SHUTDOWN_DEADLINE, client.shutdown())
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(QUIC_MANAGER_SHUTDOWN_DEADLINE, server.shutdown())
            .await
            .unwrap()
            .unwrap();
        assert!(client.connections.read().await.is_empty());
        assert!(server.connections.read().await.is_empty());
        assert_eq!(closed_count.load(Ordering::Acquire), 1);
        let client_tasks = client.tasks.lock().await;
        assert!(client_tasks.accept_task.is_none());
        assert!(client_tasks.outbound_tasks.is_empty());
        drop(client_tasks);
        client.shutdown().await.unwrap();
        assert_eq!(closed_count.load(Ordering::Acquire), 1);
    }
}
