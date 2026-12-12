//! SBWC application-secure envelope for the WebRTC data channel.
//!
//! Every application payload macOS and iOS send over a WebRTC data channel is
//! wrapped in this envelope, and their receiver has no path that accepts a bare
//! AEAD ciphertext. An implementation that seals payloads any other way cannot
//! exchange a single application message with them.
//!
//! One packet is a 52-byte header, AES-256-GCM ciphertext, and a 16-byte tag:
//!
//! ```text
//! offset  size  field
//!      0     4  magic          0x53_42_57_43 ("SBWC"), big-endian
//!      4     1  version        1
//!      5     1  header length  52
//!      6     1  packet type    see [`AppSecurePacketType`]
//!      7     1  direction      1 = initiator->responder, 2 = responder->initiator
//!      8     8  session id hash     big-endian
//!     16     8  transcript prefix   big-endian
//!     24     4  epoch               big-endian, currently always 0
//!     28     8  counter             big-endian, strictly positive
//!     36     4  payload length      big-endian
//!     40    12  AEAD nonce
//!     52     N  ciphertext
//!   52+N    16  tag
//! ```
//!
//! The whole header is the associated data. Unlike the media codec, the nonce is
//! random per packet rather than derived from a counter, so the counter's only
//! job is replay rejection.
//!
//! The envelope is deliberately independent of the transport: it binds the
//! session identity, the handshake transcript, the direction, and the logical
//! packet type, so a payload cannot be replayed into a different session, a
//! different direction, or a different subsystem.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use rand::RngExt;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use thiserror::Error;

/// Magic prefix identifying a SkyBridge WebRTC application packet.
pub const APP_SECURE_MAGIC: u32 = 0x5342_5743;

/// Envelope version implemented by this build.
pub const APP_SECURE_VERSION: u8 = 1;

/// Fixed header length in bytes.
pub const APP_SECURE_HEADER_LEN: usize = 52;

/// AES-256-GCM tag length in bytes.
pub const APP_SECURE_TAG_LEN: usize = 16;

/// AEAD nonce length in bytes.
pub const APP_SECURE_NONCE_LEN: usize = 12;

/// Key epoch currently carried by every envelope.
pub const APP_SECURE_EPOCH: u32 = 0;

/// Replay window size, in counters, per logical lane.
pub const APP_SECURE_REPLAY_WINDOW: u64 = 1_024;

/// Domain separator for the session identifier commitment.
const SESSION_DOMAIN: &[u8] = b"SkyBridge-WebRTC-App-Session-v1|";

/// Domain separator for the transcript commitment.
const TRANSCRIPT_DOMAIN: &[u8] = b"SkyBridge-WebRTC-App-Transcript-v1|";

/// Domain separator for the deterministic session identifier.
const SESSION_ID_DOMAIN: &[u8] = b"SkyBridge-SessionId-v1|";

/// Logical subsystem a payload belongs to.
///
/// The type is authenticated, so a file-transfer payload can never be replayed
/// into the remote-control router or vice versa.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum AppSecurePacketType {
    /// Session-level application control messages.
    AppControl = 1,
    /// File transfer wire messages.
    FileTransfer = 2,
    /// Remote-control input and clipboard messages.
    RemoteControl = 3,
    /// Remote-desktop video messages.
    RemoteDesktop = 4,
    /// Remote-desktop audio messages.
    RemoteDesktopAudio = 5,
}

impl AppSecurePacketType {
    /// Wire byte for this packet type.
    pub const fn wire_value(self) -> u8 {
        self as u8
    }

    /// Parses the wire byte, rejecting every value outside the shared enum.
    pub const fn from_wire_value(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::AppControl),
            2 => Some(Self::FileTransfer),
            3 => Some(Self::RemoteControl),
            4 => Some(Self::RemoteDesktop),
            5 => Some(Self::RemoteDesktopAudio),
            _ => None,
        }
    }

    /// Every defined packet type.
    pub const fn all() -> [Self; 5] {
        [
            Self::AppControl,
            Self::FileTransfer,
            Self::RemoteControl,
            Self::RemoteDesktop,
            Self::RemoteDesktopAudio,
        ]
    }
}

/// Direction byte carried at header offset 7.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AppSecureDirection {
    /// Traffic flowing from the handshake initiator to the responder.
    InitiatorToResponder = 1,
    /// Traffic flowing from the handshake responder to the initiator.
    ResponderToInitiator = 2,
}

impl AppSecureDirection {
    /// Wire byte for this direction.
    pub const fn wire_value(self) -> u8 {
        self as u8
    }

    /// Parses the wire byte.
    pub const fn from_wire_value(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::InitiatorToResponder),
            2 => Some(Self::ResponderToInitiator),
            _ => None,
        }
    }

    /// The opposite direction.
    pub const fn inverted(self) -> Self {
        match self {
            Self::InitiatorToResponder => Self::ResponderToInitiator,
            Self::ResponderToInitiator => Self::InitiatorToResponder,
        }
    }
}

/// Why a counter was refused by the replay window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayRejection {
    /// The counter has already been accepted in this lane.
    DuplicateCounter,
    /// The counter is older than the window allows.
    CounterOutsideWindow,
}

impl ReplayRejection {
    /// Stable identifier matching the Apple diagnostic vocabulary.
    pub const fn stable_code(self) -> &'static str {
        match self {
            Self::DuplicateCounter => "duplicate-counter",
            Self::CounterOutsideWindow => "counter-outside-window",
        }
    }
}

/// Failures raised while sealing or opening an application envelope.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AppSecureEnvelopeError {
    /// The packet is structurally invalid.
    #[error("malformed WebRTC secure envelope")]
    Malformed,

    /// The packet does not start with [`APP_SECURE_MAGIC`].
    #[error("unsupported WebRTC secure envelope magic={0:#010x}")]
    UnsupportedMagic(u32),

    /// The packet declares a version this build does not implement.
    #[error("unsupported WebRTC secure envelope version={0}")]
    UnsupportedVersion(u8),

    /// The packet declares a packet type outside the shared enum.
    #[error("unsupported WebRTC secure envelope packetType={0}")]
    UnsupportedPacketType(u8),

    /// The packet type is valid but not admitted by this receiver.
    #[error("WebRTC secure envelope packetType mismatch: {actual:?} is not admitted here")]
    PacketTypeMismatch {
        /// Type carried in the header.
        actual: AppSecurePacketType,
    },

    /// The packet travels in a direction this endpoint cannot receive.
    #[error("WebRTC secure envelope direction mismatch expected={expected} actual={actual}")]
    DirectionMismatch {
        /// Direction byte this endpoint expects to receive.
        expected: u8,
        /// Direction byte carried in the header.
        actual: u8,
    },

    /// The packet belongs to a different session.
    #[error(
        "WebRTC secure envelope session mismatch expected={expected:#018x} actual={actual:#018x}"
    )]
    SessionMismatch {
        /// Session hash this endpoint expects.
        expected: u64,
        /// Session hash carried in the header.
        actual: u64,
    },

    /// The packet commits to a different handshake transcript.
    #[error(
        "WebRTC secure envelope transcript mismatch expected={expected:#018x} actual={actual:#018x}"
    )]
    TranscriptMismatch {
        /// Transcript prefix this endpoint expects.
        expected: u64,
        /// Transcript prefix carried in the header.
        actual: u64,
    },

    /// The packet belongs to a different key epoch.
    #[error("WebRTC secure envelope epoch mismatch expected={expected} actual={actual}")]
    EpochMismatch {
        /// Epoch this endpoint expects.
        expected: u32,
        /// Epoch carried in the header.
        actual: u32,
    },

    /// The AEAD tag did not verify.
    #[error(
        "WebRTC secure envelope authentication failed packetType={packet_type:?} counter={counter}"
    )]
    AuthenticationFailed {
        /// Packet type carried in the header.
        packet_type: AppSecurePacketType,
        /// Counter carried in the header.
        counter: u64,
    },

    /// A counter of zero is reserved and never valid.
    #[error("WebRTC secure envelope invalid counter={0}")]
    InvalidCounter(u64),

    /// The sender exhausted its counter space.
    #[error("WebRTC secure envelope counter exhausted")]
    CounterExhausted,

    /// The counter was already seen, or is too old to judge.
    #[error(
        "WebRTC secure envelope replay detected packetType={packet_type:?} counter={counter} highestCounter={highest_counter} reason={}",
        reason.stable_code()
    )]
    ReplayDetected {
        /// Packet type carried in the header.
        packet_type: AppSecurePacketType,
        /// Counter carried in the header.
        counter: u64,
        /// Highest counter accepted in this lane so far.
        highest_counter: u64,
        /// Why the counter was refused.
        reason: ReplayRejection,
    },
}

/// Session binding an endpoint derives once and reuses for every packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppSecureBinding {
    /// Truncated commitment to the session identifier.
    pub session_hash: u64,
    /// Truncated commitment to the handshake transcript.
    pub transcript_prefix: u64,
    /// Direction this endpoint sends in.
    pub send_direction: AppSecureDirection,
}

impl AppSecureBinding {
    /// Derives the binding from the session identifier, transcript, and role.
    pub fn new(
        session_id: &str,
        transcript_hash: &[u8],
        send_direction: AppSecureDirection,
    ) -> Self {
        Self {
            session_hash: session_id_hash(session_id),
            transcript_prefix: transcript_prefix(transcript_hash),
            send_direction,
        }
    }

    /// Direction this endpoint expects to receive in.
    pub const fn receive_direction(&self) -> AppSecureDirection {
        self.send_direction.inverted()
    }

    /// Lowercase hex rendering used in Apple's diagnostics.
    pub fn session_hash_hex(&self) -> String {
        format!("{:016x}", self.session_hash)
    }

    /// Lowercase hex rendering used in Apple's diagnostics.
    pub fn transcript_prefix_hex(&self) -> String {
        format!("{:016x}", self.transcript_prefix)
    }
}

/// A packet that has been opened and authenticated.
#[derive(Clone)]
pub struct OpenedAppPayload {
    /// Logical subsystem the payload belongs to.
    pub packet_type: AppSecurePacketType,
    /// Direction the packet travelled in.
    pub direction: AppSecureDirection,
    /// Session commitment carried in the header.
    pub session_hash: u64,
    /// Transcript commitment carried in the header.
    pub transcript_prefix: u64,
    /// Key epoch carried in the header.
    pub epoch: u32,
    /// Replay counter carried in the header.
    pub counter: u64,
    /// Recovered plaintext.
    pub payload: Vec<u8>,
}

impl std::fmt::Debug for OpenedAppPayload {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OpenedAppPayload")
            .field("packet_type", &self.packet_type)
            .field("counter", &self.counter)
            .field("payload_bytes", &self.payload.len())
            .finish_non_exhaustive()
    }
}

/// Parsed header fields, before authentication.
#[derive(Debug, Clone, Copy)]
struct ParsedHeader {
    packet_type: AppSecurePacketType,
    direction: AppSecureDirection,
    session_hash: u64,
    transcript_prefix: u64,
    epoch: u32,
    counter: u64,
    payload_length: usize,
}

/// Truncated, domain-separated commitment to the session identifier.
pub fn session_id_hash(session_id: &str) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(SESSION_DOMAIN);
    hasher.update(session_id.as_bytes());
    truncate(hasher.finalize().as_slice())
}

/// Truncated, domain-separated commitment to the handshake transcript.
pub fn transcript_prefix(transcript_hash: &[u8]) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(TRANSCRIPT_DOMAIN);
    hasher.update(transcript_hash);
    truncate(hasher.finalize().as_slice())
}

/// Derives the textual session identifier both platforms compute from the
/// handshake transcript when no explicit identifier was negotiated.
///
/// The format is `hs-` followed by the first sixteen digest bytes in lowercase
/// hex, which is what the Apple `SessionKeys` initializer produces.
pub fn deterministic_session_id(transcript_hash: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(SESSION_ID_DOMAIN);
    hasher.update(transcript_hash);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(3 + 32);
    out.push_str("hs-");
    for byte in &digest[..16] {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn truncate(digest: &[u8]) -> u64 {
    u64::from_be_bytes(
        digest[..8]
            .try_into()
            .expect("SHA-256 always yields at least eight bytes"),
    )
}

// The authenticated transport picks a domain once. The magic number on the
// wire never selects a parser or grants access to another transport's lanes.
#[derive(Clone, Copy)]
enum Domain {
    WebRtc,
    Desktop,
}

impl Domain {
    fn magic(self) -> u32 {
        match self {
            Self::WebRtc => APP_SECURE_MAGIC,
            Self::Desktop => 0x5342_5243,
        }
    }

    fn encode(self, kind: AppSecurePacketType) -> Result<u8, AppSecureEnvelopeError> {
        match (self, kind) {
            (Self::WebRtc, kind) => Ok(kind.wire_value()),
            (Self::Desktop, AppSecurePacketType::RemoteControl) => Ok(1),
            (Self::Desktop, AppSecurePacketType::RemoteDesktop) => Ok(2),
            (Self::Desktop, _) => Err(AppSecureEnvelopeError::UnsupportedPacketType(
                kind.wire_value(),
            )),
        }
    }

    fn decode(self, wire: u8) -> Result<AppSecurePacketType, AppSecureEnvelopeError> {
        match (self, wire) {
            (Self::WebRtc, wire) => AppSecurePacketType::from_wire_value(wire),
            (Self::Desktop, 1) => Some(AppSecurePacketType::RemoteControl),
            (Self::Desktop, 2) => Some(AppSecurePacketType::RemoteDesktop),
            (Self::Desktop, _) => None,
        }
        .ok_or(AppSecureEnvelopeError::UnsupportedPacketType(wire))
    }
}

pub(crate) struct DesktopEnvelope {
    binding: AppSecureBinding,
    counter: AppSecureCounter,
    replay: AppSecureReplayWindow,
}

impl DesktopEnvelope {
    pub(crate) fn new(keys: &crate::p2p::SessionKeys) -> Self {
        Self {
            binding: desktop_binding(
                &keys.session_id(),
                keys.transcript_hash(),
                keys.app_secure_binding().send_direction,
            ),
            counter: AppSecureCounter::new(),
            replay: AppSecureReplayWindow::new(),
        }
    }

    pub(crate) fn seal_desktop(
        &mut self,
        bytes: &[u8],
        keys: &crate::p2p::SessionKeys,
        kind: AppSecurePacketType,
    ) -> Result<Vec<u8>, AppSecureEnvelopeError> {
        let mut nonce = [0; APP_SECURE_NONCE_LEN];
        rand::rng().fill(&mut nonce);
        seal_in(
            Domain::Desktop,
            bytes,
            keys.app_secure_send_key(),
            &self.binding,
            kind,
            self.counter.next_counter()?,
            &nonce,
        )
    }

    pub(crate) fn receive(
        &mut self,
        packet: &[u8],
        keys: &crate::p2p::SessionKeys,
    ) -> Result<OpenedAppPayload, AppSecureEnvelopeError> {
        let opened = open_in(
            Domain::Desktop,
            packet,
            keys.app_secure_receive_key(),
            &self.binding,
            &[
                AppSecurePacketType::RemoteControl,
                AppSecurePacketType::RemoteDesktop,
            ],
        )?;
        self.replay.validate_and_record(&opened)?;
        Ok(opened)
    }
}

fn desktop_binding(
    session: &str,
    transcript: &[u8],
    send_direction: AppSecureDirection,
) -> AppSecureBinding {
    let digest = |domain: &[u8], data: &[u8]| {
        let value = Sha256::new()
            .chain_update(domain)
            .chain_update(data)
            .finalize();
        truncate(&value)
    };
    AppSecureBinding {
        session_hash: digest(b"SkyBridge-RemoteControl-Session-v1|", session.as_bytes()),
        transcript_prefix: digest(b"SkyBridge-RemoteControl-Transcript-v1|", transcript),
        send_direction,
    }
}

/// Seals one payload into a complete SBWC envelope.
///
/// `counter` must be strictly positive and must never repeat for a given
/// (packet type, direction, session, transcript, epoch) lane.
pub fn seal(
    plaintext: &[u8],
    send_key: &[u8],
    binding: &AppSecureBinding,
    packet_type: AppSecurePacketType,
    counter: u64,
) -> Result<Vec<u8>, AppSecureEnvelopeError> {
    let mut nonce = [0u8; APP_SECURE_NONCE_LEN];
    rand::rng().fill(&mut nonce);
    seal_with_nonce(plaintext, send_key, binding, packet_type, counter, &nonce)
}

/// Seals with a caller-supplied nonce.
///
/// Exposed for cross-language vector tests only: production callers must use
/// [`seal`], which draws a fresh random nonce for every packet.
pub fn seal_with_nonce(
    plaintext: &[u8],
    send_key: &[u8],
    binding: &AppSecureBinding,
    packet_type: AppSecurePacketType,
    counter: u64,
    nonce: &[u8; APP_SECURE_NONCE_LEN],
) -> Result<Vec<u8>, AppSecureEnvelopeError> {
    seal_in(
        Domain::WebRtc,
        plaintext,
        send_key,
        binding,
        packet_type,
        counter,
        nonce,
    )
}

fn seal_in(
    domain: Domain,
    plaintext: &[u8],
    send_key: &[u8],
    binding: &AppSecureBinding,
    packet_type: AppSecurePacketType,
    counter: u64,
    nonce: &[u8; APP_SECURE_NONCE_LEN],
) -> Result<Vec<u8>, AppSecureEnvelopeError> {
    if counter == 0 {
        return Err(AppSecureEnvelopeError::InvalidCounter(counter));
    }
    let payload_length =
        u32::try_from(plaintext.len()).map_err(|_| AppSecureEnvelopeError::Malformed)?;

    let mut header = [0u8; APP_SECURE_HEADER_LEN];
    header[0..4].copy_from_slice(&domain.magic().to_be_bytes());
    header[4] = APP_SECURE_VERSION;
    header[5] = APP_SECURE_HEADER_LEN as u8;
    header[6] = domain.encode(packet_type)?;
    header[7] = binding.send_direction.wire_value();
    header[8..16].copy_from_slice(&binding.session_hash.to_be_bytes());
    header[16..24].copy_from_slice(&binding.transcript_prefix.to_be_bytes());
    header[24..28].copy_from_slice(&APP_SECURE_EPOCH.to_be_bytes());
    header[28..36].copy_from_slice(&counter.to_be_bytes());
    header[36..40].copy_from_slice(&payload_length.to_be_bytes());
    header[40..52].copy_from_slice(nonce);

    let cipher =
        Aes256Gcm::new_from_slice(send_key).map_err(|_| AppSecureEnvelopeError::Malformed)?;
    let sealed = cipher
        .encrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad: &header,
            },
        )
        .map_err(|_| AppSecureEnvelopeError::AuthenticationFailed {
            packet_type,
            counter,
        })?;

    let mut packet = Vec::with_capacity(APP_SECURE_HEADER_LEN + sealed.len());
    packet.extend_from_slice(&header);
    packet.extend_from_slice(&sealed);
    Ok(packet)
}

/// Returns true when the bytes look like an SBWC envelope.
pub fn looks_like_app_secure_envelope(packet: &[u8]) -> bool {
    packet.len() >= 6 && read_u32(packet, 0) == APP_SECURE_MAGIC && packet[4] == APP_SECURE_VERSION
}

/// Parses and validates the header without authenticating the payload.
fn parse_header(domain: Domain, packet: &[u8]) -> Result<ParsedHeader, AppSecureEnvelopeError> {
    if packet.len() < APP_SECURE_HEADER_LEN + APP_SECURE_TAG_LEN {
        return Err(AppSecureEnvelopeError::Malformed);
    }
    let magic = read_u32(packet, 0);
    if magic != domain.magic() {
        return Err(AppSecureEnvelopeError::UnsupportedMagic(magic));
    }
    if packet[4] != APP_SECURE_VERSION {
        return Err(AppSecureEnvelopeError::UnsupportedVersion(packet[4]));
    }
    if usize::from(packet[5]) != APP_SECURE_HEADER_LEN {
        return Err(AppSecureEnvelopeError::Malformed);
    }
    let packet_type = domain.decode(packet[6])?;
    let direction = AppSecureDirection::from_wire_value(packet[7]).ok_or(
        AppSecureEnvelopeError::DirectionMismatch {
            expected: 0,
            actual: packet[7],
        },
    )?;
    let payload_length = read_u32(packet, 36) as usize;
    if packet.len() != APP_SECURE_HEADER_LEN + payload_length + APP_SECURE_TAG_LEN {
        return Err(AppSecureEnvelopeError::Malformed);
    }

    Ok(ParsedHeader {
        packet_type,
        direction,
        session_hash: read_u64(packet, 8),
        transcript_prefix: read_u64(packet, 16),
        epoch: read_u32(packet, 24),
        counter: read_u64(packet, 28),
        payload_length,
    })
}

/// Authenticates and decrypts one SBWC envelope.
///
/// `allowed` narrows which subsystems this receiver will accept, so a router
/// that only handles remote control cannot be fed a file-transfer payload.
pub fn open(
    packet: &[u8],
    receive_key: &[u8],
    binding: &AppSecureBinding,
    allowed: &[AppSecurePacketType],
) -> Result<OpenedAppPayload, AppSecureEnvelopeError> {
    open_in(Domain::WebRtc, packet, receive_key, binding, allowed)
}

fn open_in(
    domain: Domain,
    packet: &[u8],
    receive_key: &[u8],
    binding: &AppSecureBinding,
    allowed: &[AppSecurePacketType],
) -> Result<OpenedAppPayload, AppSecureEnvelopeError> {
    let header = parse_header(domain, packet)?;
    if !allowed.contains(&header.packet_type) {
        return Err(AppSecureEnvelopeError::PacketTypeMismatch {
            actual: header.packet_type,
        });
    }
    let expected_direction = binding.receive_direction();
    if header.direction != expected_direction {
        return Err(AppSecureEnvelopeError::DirectionMismatch {
            expected: expected_direction.wire_value(),
            actual: header.direction.wire_value(),
        });
    }
    if header.session_hash != binding.session_hash {
        return Err(AppSecureEnvelopeError::SessionMismatch {
            expected: binding.session_hash,
            actual: header.session_hash,
        });
    }
    if header.transcript_prefix != binding.transcript_prefix {
        return Err(AppSecureEnvelopeError::TranscriptMismatch {
            expected: binding.transcript_prefix,
            actual: header.transcript_prefix,
        });
    }
    if header.epoch != APP_SECURE_EPOCH {
        return Err(AppSecureEnvelopeError::EpochMismatch {
            expected: APP_SECURE_EPOCH,
            actual: header.epoch,
        });
    }
    if header.counter == 0 {
        return Err(AppSecureEnvelopeError::InvalidCounter(header.counter));
    }

    let cipher =
        Aes256Gcm::new_from_slice(receive_key).map_err(|_| AppSecureEnvelopeError::Malformed)?;
    let mut nonce = [0u8; APP_SECURE_NONCE_LEN];
    nonce.copy_from_slice(&packet[40..52]);
    let payload = cipher
        .decrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &packet[APP_SECURE_HEADER_LEN..],
                aad: &packet[..APP_SECURE_HEADER_LEN],
            },
        )
        .map_err(|_| AppSecureEnvelopeError::AuthenticationFailed {
            packet_type: header.packet_type,
            counter: header.counter,
        })?;
    debug_assert_eq!(payload.len(), header.payload_length);

    Ok(OpenedAppPayload {
        packet_type: header.packet_type,
        direction: header.direction,
        session_hash: header.session_hash,
        transcript_prefix: header.transcript_prefix,
        epoch: header.epoch,
        counter: header.counter,
        payload,
    })
}

/// Lane key: a replay window is kept per subsystem, direction, and session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ReplayScope {
    packet_type: AppSecurePacketType,
    direction: u8,
    session_hash: u64,
    transcript_prefix: u64,
    epoch: u32,
}

#[derive(Debug, Default)]
struct ReplayLane {
    highest_counter: u64,
    recorded: HashSet<u64>,
}

/// Replay window over application-envelope counters.
///
/// Lanes are independent, so an ordinary burst on one subsystem cannot push a
/// slower subsystem's counters out of its own window.
#[derive(Debug, Default)]
pub struct AppSecureReplayWindow {
    lanes: HashMap<ReplayScope, ReplayLane>,
}

impl AppSecureReplayWindow {
    /// Creates an empty window.
    pub fn new() -> Self {
        Self::default()
    }

    /// Validates and records one opened payload.
    pub fn validate_and_record(
        &mut self,
        opened: &OpenedAppPayload,
    ) -> Result<(), AppSecureEnvelopeError> {
        if opened.counter == 0 {
            return Err(AppSecureEnvelopeError::InvalidCounter(opened.counter));
        }
        let scope = ReplayScope {
            packet_type: opened.packet_type,
            direction: opened.direction.wire_value(),
            session_hash: opened.session_hash,
            transcript_prefix: opened.transcript_prefix,
            epoch: opened.epoch,
        };
        let lane = self.lanes.entry(scope).or_default();
        let highest = lane.highest_counter;

        if opened.counter > highest {
            lane.highest_counter = opened.counter;
            lane.recorded.insert(opened.counter);
            let floor = lane
                .highest_counter
                .saturating_sub(APP_SECURE_REPLAY_WINDOW);
            lane.recorded.retain(|counter| *counter >= floor);
            return Ok(());
        }

        let reason = if highest.saturating_sub(opened.counter) >= APP_SECURE_REPLAY_WINDOW {
            ReplayRejection::CounterOutsideWindow
        } else if lane.recorded.contains(&opened.counter) {
            ReplayRejection::DuplicateCounter
        } else {
            lane.recorded.insert(opened.counter);
            return Ok(());
        };

        Err(AppSecureEnvelopeError::ReplayDetected {
            packet_type: opened.packet_type,
            counter: opened.counter,
            highest_counter: highest,
            reason,
        })
    }

    /// Lanes currently tracked.
    pub fn lane_count(&self) -> usize {
        self.lanes.len()
    }
}

/// Monotonic counter source for one sending endpoint.
///
/// Counters start at 1 because zero is reserved, and the sender refuses to wrap
/// rather than silently reusing a counter the peer would reject as a replay.
#[derive(Debug, Default)]
pub struct AppSecureCounter {
    next: u64,
}

impl AppSecureCounter {
    /// Creates a counter positioned at the first valid value.
    pub fn new() -> Self {
        Self { next: 1 }
    }

    /// Returns the next counter, or an error once the space is exhausted.
    pub fn next_counter(&mut self) -> Result<u64, AppSecureEnvelopeError> {
        if self.next == 0 {
            return Err(AppSecureEnvelopeError::CounterExhausted);
        }
        let counter = self.next;
        self.next = self.next.checked_add(1).unwrap_or(0);
        Ok(counter)
    }
}

fn read_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

fn read_u64(data: &[u8], offset: usize) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&data[offset..offset + 8]);
    u64::from_be_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::{
        APP_SECURE_HEADER_LEN, APP_SECURE_MAGIC, APP_SECURE_REPLAY_WINDOW, APP_SECURE_TAG_LEN,
        APP_SECURE_VERSION, AppSecureBinding, AppSecureCounter, AppSecureDirection,
        AppSecureEnvelopeError, AppSecurePacketType, AppSecureReplayWindow, OpenedAppPayload,
        ReplayRejection, deterministic_session_id, open, seal, seal_with_nonce, session_id_hash,
        transcript_prefix,
    };

    // --- Cross-language golden vectors -------------------------------------
    //
    // Produced by compiling the Apple `WebRTCAppSecureEnvelope` logic
    // (Sources/SkyBridgeCore/RemoteConnection/WebRTC/WebRTCControlChannelCodec.swift)
    // and the `SessionKeys.deterministicSessionId` derivation
    // (Sources/SkyBridgeProtocolCore/P2P/HandshakeCoreTypes.swift) against
    // CryptoKit, with the random nonce replaced by a fixed one so the sealed
    // bytes are reproducible.
    //
    //   transcript hash : 32 bytes of 0x5A
    //   send key        : 00 01 .. 1f
    //   receive key     : 20 21 .. 3f
    //   nonce           : 0b 0c .. 16
    //   role            : initiator

    const TRANSCRIPT: [u8; 32] = [0x5A; 32];
    const NONCE: [u8; 12] = [
        0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
    ];
    const APPLE_SESSION_ID: &str = "hs-f0c2272b9d7f453e898f2d1b7b5307f2";
    const APPLE_SESSION_HASH: u64 = 0x9935_ae83_874e_faa2;
    const APPLE_TRANSCRIPT_PREFIX: u64 = 0xc2f8_a082_75d4_d51c;
    const APPLE_PLAINTEXT: &str = "7b2270696e67223a7b226964223a377d7d";
    const APPLE_PACKET: &str = "53425743013401019935ae83874efaa2c2f8a08275d4d51c000000000000000000000001000000110b0c0d0e0f10111213141516be9ec1e64145caf1f7ef1a8d01fd87e217738afa00533456c58446840c98c34da1";
    const APPLE_REMOTE_CONTROL_PACKET: &str = "53425743013403019935ae83874efaa2c2f8a08275d4d51c00000000000000000000002a000000060b0c0d0e0f10111213141516b7d9dce05b4721f94f840b90bd134737a24223138f6c";

    fn send_key() -> Vec<u8> {
        (0u8..32).collect()
    }

    fn receive_key() -> Vec<u8> {
        (32u8..64).collect()
    }

    fn unhex(value: &str) -> Vec<u8> {
        (0..value.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&value[index..index + 2], 16).expect("hex"))
            .collect()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn initiator_binding() -> AppSecureBinding {
        AppSecureBinding::new(
            APPLE_SESSION_ID,
            &TRANSCRIPT,
            AppSecureDirection::InitiatorToResponder,
        )
    }

    fn responder_binding() -> AppSecureBinding {
        AppSecureBinding::new(
            APPLE_SESSION_ID,
            &TRANSCRIPT,
            AppSecureDirection::ResponderToInitiator,
        )
    }

    #[test]
    fn the_session_id_derivation_matches_apple() {
        assert_eq!(deterministic_session_id(&TRANSCRIPT), APPLE_SESSION_ID);
    }

    #[test]
    fn the_session_and_transcript_commitments_match_apple() {
        assert_eq!(session_id_hash(APPLE_SESSION_ID), APPLE_SESSION_HASH);
        assert_eq!(transcript_prefix(&TRANSCRIPT), APPLE_TRANSCRIPT_PREFIX);
    }

    #[test]
    fn sealing_reproduces_the_apple_envelope_byte_for_byte() {
        let sealed = seal_with_nonce(
            &unhex(APPLE_PLAINTEXT),
            &send_key(),
            &initiator_binding(),
            AppSecurePacketType::AppControl,
            1,
            &NONCE,
        )
        .expect("seal");

        assert_eq!(hex(&sealed), APPLE_PACKET);
        assert_eq!(sealed.len(), 85);
    }

    #[test]
    fn a_non_default_packet_type_and_counter_also_match_apple() {
        let sealed = seal_with_nonce(
            b"remote",
            &send_key(),
            &initiator_binding(),
            AppSecurePacketType::RemoteControl,
            42,
            &NONCE,
        )
        .expect("seal");

        assert_eq!(hex(&sealed), APPLE_REMOTE_CONTROL_PACKET);
    }

    #[test]
    fn opening_the_apple_envelope_recovers_the_payload() {
        // The responder's receive key is the initiator's send key.
        let opened = open(
            &unhex(APPLE_PACKET),
            &send_key(),
            &responder_binding(),
            &AppSecurePacketType::all(),
        )
        .expect("the Apple envelope must open");

        assert_eq!(hex(&opened.payload), APPLE_PLAINTEXT);
        assert_eq!(opened.packet_type, AppSecurePacketType::AppControl);
        assert_eq!(opened.counter, 1);
        assert_eq!(opened.epoch, 0);
        assert_eq!(opened.session_hash, APPLE_SESSION_HASH);
    }

    #[test]
    fn the_apple_header_fields_land_at_the_documented_offsets() {
        let bytes = unhex(APPLE_PACKET);

        assert_eq!(&bytes[0..4], b"SBWC");
        assert_eq!(
            u32::from_be_bytes(bytes[0..4].try_into().expect("four")),
            APP_SECURE_MAGIC
        );
        assert_eq!(bytes[4], APP_SECURE_VERSION);
        assert_eq!(usize::from(bytes[5]), APP_SECURE_HEADER_LEN);
        assert_eq!(bytes[6], AppSecurePacketType::AppControl.wire_value());
        assert_eq!(
            bytes[7],
            AppSecureDirection::InitiatorToResponder.wire_value()
        );
        assert_eq!(
            u64::from_be_bytes(bytes[8..16].try_into().expect("eight")),
            APPLE_SESSION_HASH
        );
        assert_eq!(
            u64::from_be_bytes(bytes[16..24].try_into().expect("eight")),
            APPLE_TRANSCRIPT_PREFIX
        );
        assert_eq!(
            u32::from_be_bytes(bytes[24..28].try_into().expect("four")),
            0,
            "epoch"
        );
        assert_eq!(
            u64::from_be_bytes(bytes[28..36].try_into().expect("eight")),
            1,
            "counter"
        );
        assert_eq!(
            u32::from_be_bytes(bytes[36..40].try_into().expect("four")) as usize,
            unhex(APPLE_PLAINTEXT).len()
        );
        assert_eq!(&bytes[40..52], &NONCE);
        assert_eq!(
            bytes.len(),
            APP_SECURE_HEADER_LEN + unhex(APPLE_PLAINTEXT).len() + APP_SECURE_TAG_LEN
        );
    }

    // --- Behaviour ---------------------------------------------------------

    #[test]
    fn round_trip_with_a_random_nonce_still_opens() {
        let first = seal(
            b"payload",
            &send_key(),
            &initiator_binding(),
            AppSecurePacketType::FileTransfer,
            9,
        )
        .expect("seal");
        let second = seal(
            b"payload",
            &send_key(),
            &initiator_binding(),
            AppSecurePacketType::FileTransfer,
            10,
        )
        .expect("seal");

        // A fresh nonce per packet means identical plaintext never repeats bytes.
        assert_ne!(first[40..52], second[40..52], "nonce must not repeat");

        let opened = open(
            &first,
            &send_key(),
            &responder_binding(),
            &[AppSecurePacketType::FileTransfer],
        )
        .expect("open");
        assert_eq!(opened.payload, b"payload");
    }

    #[test]
    fn both_directions_of_one_session_exchange_payloads() {
        // Each endpoint seals with its own send key and opens with the peer's.
        let from_initiator = seal(
            b"to-responder",
            &send_key(),
            &initiator_binding(),
            AppSecurePacketType::AppControl,
            1,
        )
        .expect("seal");
        let from_responder = seal(
            b"to-initiator",
            &receive_key(),
            &responder_binding(),
            AppSecurePacketType::AppControl,
            1,
        )
        .expect("seal");

        assert_eq!(
            open(
                &from_initiator,
                &send_key(),
                &responder_binding(),
                &AppSecurePacketType::all()
            )
            .expect("responder opens")
            .payload,
            b"to-responder"
        );
        assert_eq!(
            open(
                &from_responder,
                &receive_key(),
                &initiator_binding(),
                &AppSecurePacketType::all()
            )
            .expect("initiator opens")
            .payload,
            b"to-initiator"
        );
    }

    #[test]
    fn opening_with_the_wrong_key_fails_authentication() {
        let packet = seal(
            b"payload",
            &send_key(),
            &initiator_binding(),
            AppSecurePacketType::AppControl,
            1,
        )
        .expect("seal");

        assert!(matches!(
            open(
                &packet,
                &receive_key(),
                &responder_binding(),
                &AppSecurePacketType::all()
            )
            .expect_err("must reject"),
            AppSecureEnvelopeError::AuthenticationFailed { .. }
        ));
    }

    #[test]
    fn a_reflected_envelope_is_rejected_on_direction() {
        let packet = seal(
            b"payload",
            &send_key(),
            &initiator_binding(),
            AppSecurePacketType::AppControl,
            1,
        )
        .expect("seal");

        let error = open(
            &packet,
            &send_key(),
            &initiator_binding(),
            &AppSecurePacketType::all(),
        )
        .expect_err("must reject");
        assert!(matches!(
            error,
            AppSecureEnvelopeError::DirectionMismatch { .. }
        ));
    }

    #[test]
    fn a_payload_cannot_be_replayed_into_another_subsystem() {
        let packet = seal(
            b"file-bytes",
            &send_key(),
            &initiator_binding(),
            AppSecurePacketType::FileTransfer,
            1,
        )
        .expect("seal");

        let error = open(
            &packet,
            &send_key(),
            &responder_binding(),
            &[AppSecurePacketType::RemoteControl],
        )
        .expect_err("must reject");
        assert_eq!(
            error,
            AppSecureEnvelopeError::PacketTypeMismatch {
                actual: AppSecurePacketType::FileTransfer
            }
        );
    }

    #[test]
    fn a_foreign_session_or_transcript_is_rejected() {
        let packet = seal(
            b"payload",
            &send_key(),
            &initiator_binding(),
            AppSecurePacketType::AppControl,
            1,
        )
        .expect("seal");

        let foreign_session = AppSecureBinding::new(
            "hs-other",
            &TRANSCRIPT,
            AppSecureDirection::ResponderToInitiator,
        );
        assert!(matches!(
            open(
                &packet,
                &send_key(),
                &foreign_session,
                &AppSecurePacketType::all()
            )
            .expect_err("must reject"),
            AppSecureEnvelopeError::SessionMismatch { .. }
        ));

        let foreign_transcript = AppSecureBinding::new(
            APPLE_SESSION_ID,
            &[0u8; 32],
            AppSecureDirection::ResponderToInitiator,
        );
        assert!(matches!(
            open(
                &packet,
                &send_key(),
                &foreign_transcript,
                &AppSecurePacketType::all()
            )
            .expect_err("must reject"),
            AppSecureEnvelopeError::TranscriptMismatch { .. }
        ));
    }

    #[test]
    fn a_tampered_header_fails_authentication() {
        let mut packet = seal(
            b"payload",
            &send_key(),
            &initiator_binding(),
            AppSecurePacketType::AppControl,
            1,
        )
        .expect("seal");

        // Flip a bit inside the authenticated nonce field, which is part of the
        // AAD as well as the AEAD input.
        packet[45] ^= 0x01;

        assert!(matches!(
            open(
                &packet,
                &send_key(),
                &responder_binding(),
                &AppSecurePacketType::all()
            )
            .expect_err("must reject"),
            AppSecureEnvelopeError::AuthenticationFailed { .. }
        ));
    }

    #[test]
    fn a_zero_counter_is_refused_on_both_sides() {
        assert_eq!(
            seal(
                b"payload",
                &send_key(),
                &initiator_binding(),
                AppSecurePacketType::AppControl,
                0
            )
            .expect_err("must reject"),
            AppSecureEnvelopeError::InvalidCounter(0)
        );
    }

    #[test]
    fn truncated_and_overlong_envelopes_are_malformed() {
        let packet = seal(
            b"payload",
            &send_key(),
            &initiator_binding(),
            AppSecurePacketType::AppControl,
            1,
        )
        .expect("seal");

        for candidate in [&packet[..packet.len() - 1], &packet[..10]] {
            assert_eq!(
                open(
                    candidate,
                    &send_key(),
                    &responder_binding(),
                    &AppSecurePacketType::all()
                )
                .expect_err("must reject"),
                AppSecureEnvelopeError::Malformed
            );
        }

        let mut padded = packet;
        padded.push(0);
        assert_eq!(
            open(
                &padded,
                &send_key(),
                &responder_binding(),
                &AppSecurePacketType::all()
            )
            .expect_err("must reject"),
            AppSecureEnvelopeError::Malformed
        );
    }

    #[test]
    fn foreign_magic_version_and_packet_type_are_reported_distinctly() {
        let packet = seal(
            b"payload",
            &send_key(),
            &initiator_binding(),
            AppSecurePacketType::AppControl,
            1,
        )
        .expect("seal");

        let mut foreign = packet.clone();
        foreign[0] = 0x53;
        foreign[1] = 0x42;
        foreign[2] = 0x4D;
        foreign[3] = 0x41; // "SBMA": a media datagram on the wrong socket.
        assert!(matches!(
            open(
                &foreign,
                &send_key(),
                &responder_binding(),
                &AppSecurePacketType::all()
            )
            .expect_err("must reject"),
            AppSecureEnvelopeError::UnsupportedMagic(_)
        ));

        let mut wrong_version = packet.clone();
        wrong_version[4] = 2;
        assert_eq!(
            open(
                &wrong_version,
                &send_key(),
                &responder_binding(),
                &AppSecurePacketType::all()
            )
            .expect_err("must reject"),
            AppSecureEnvelopeError::UnsupportedVersion(2)
        );

        let mut wrong_type = packet;
        wrong_type[6] = 9;
        assert_eq!(
            open(
                &wrong_type,
                &send_key(),
                &responder_binding(),
                &AppSecurePacketType::all()
            )
            .expect_err("must reject"),
            AppSecureEnvelopeError::UnsupportedPacketType(9)
        );
    }

    #[test]
    fn envelope_detection_separates_the_two_wire_families() {
        let packet = seal(
            b"payload",
            &send_key(),
            &initiator_binding(),
            AppSecurePacketType::AppControl,
            1,
        )
        .expect("seal");
        assert!(super::looks_like_app_secure_envelope(&packet));
        assert!(!super::looks_like_app_secure_envelope(b"SBMA\x02"));
        assert!(!super::looks_like_app_secure_envelope(b"{"));
        assert!(!super::looks_like_app_secure_envelope(b""));
    }

    // --- Replay window -----------------------------------------------------

    fn opened(packet_type: AppSecurePacketType, counter: u64) -> OpenedAppPayload {
        OpenedAppPayload {
            packet_type,
            direction: AppSecureDirection::InitiatorToResponder,
            session_hash: APPLE_SESSION_HASH,
            transcript_prefix: APPLE_TRANSCRIPT_PREFIX,
            epoch: 0,
            counter,
            payload: Vec::new(),
        }
    }

    #[test]
    fn the_replay_window_accepts_each_counter_once() {
        let mut window = AppSecureReplayWindow::new();
        window
            .validate_and_record(&opened(AppSecurePacketType::AppControl, 1))
            .expect("first");
        assert!(matches!(
            window
                .validate_and_record(&opened(AppSecurePacketType::AppControl, 1))
                .expect_err("replay"),
            AppSecureEnvelopeError::ReplayDetected {
                reason: ReplayRejection::DuplicateCounter,
                ..
            }
        ));
    }

    #[test]
    fn in_window_reordering_is_accepted() {
        let mut window = AppSecureReplayWindow::new();
        window
            .validate_and_record(&opened(AppSecurePacketType::AppControl, 10))
            .expect("ten");
        window
            .validate_and_record(&opened(AppSecurePacketType::AppControl, 8))
            .expect("eight arriving late is still in window");
        assert!(
            window
                .validate_and_record(&opened(AppSecurePacketType::AppControl, 8))
                .is_err()
        );
    }

    #[test]
    fn counters_older_than_the_window_are_refused() {
        let mut window = AppSecureReplayWindow::new();
        window
            .validate_and_record(&opened(
                AppSecurePacketType::AppControl,
                APP_SECURE_REPLAY_WINDOW + 1,
            ))
            .expect("high counter");
        assert!(matches!(
            window
                .validate_and_record(&opened(AppSecurePacketType::AppControl, 1))
                .expect_err("too old"),
            AppSecureEnvelopeError::ReplayDetected {
                reason: ReplayRejection::CounterOutsideWindow,
                ..
            }
        ));
    }

    #[test]
    fn lanes_are_independent_per_subsystem() {
        let mut window = AppSecureReplayWindow::new();
        window
            .validate_and_record(&opened(AppSecurePacketType::AppControl, 1))
            .expect("control");
        // The same counter on a different subsystem is a different lane.
        window
            .validate_and_record(&opened(AppSecurePacketType::FileTransfer, 1))
            .expect("file transfer");
        assert_eq!(window.lane_count(), 2);
    }

    #[test]
    fn a_zero_counter_never_enters_the_window() {
        let mut window = AppSecureReplayWindow::new();
        assert_eq!(
            window
                .validate_and_record(&opened(AppSecurePacketType::AppControl, 0))
                .expect_err("must reject"),
            AppSecureEnvelopeError::InvalidCounter(0)
        );
        assert_eq!(window.lane_count(), 0);
    }

    #[test]
    fn the_sender_counter_starts_at_one_and_never_wraps_silently() {
        let mut counter = AppSecureCounter::new();
        assert_eq!(counter.next_counter().expect("first"), 1);
        assert_eq!(counter.next_counter().expect("second"), 2);

        let mut exhausted = AppSecureCounter { next: u64::MAX };
        assert_eq!(exhausted.next_counter().expect("last"), u64::MAX);
        assert_eq!(
            exhausted.next_counter().expect_err("exhausted"),
            AppSecureEnvelopeError::CounterExhausted
        );
    }
}
