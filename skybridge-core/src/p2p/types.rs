//! P2P Types
//!
//! Core types for P2P connections and handshake protocol.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::crypto::signature::SignatureAlgorithm;
use crate::crypto::suite::CryptoSuiteId;

/// P2P errors
#[derive(Debug, Error)]
pub enum P2PError {
    /// Connection failed
    #[error("Connection failed: {0}")]
    ConnectionFailed(String),

    /// A preferred transport endpoint is temporarily unavailable, so an
    /// explicitly configured alternate transport may be attempted.
    #[error("Transport unavailable: {0}")]
    TransportUnavailable(String),

    /// Handshake failed
    #[error("Handshake failed: {reason}")]
    HandshakeFailed {
        /// Protocol-safe explanation of the failed handshake stage.
        reason: String,
    },

    /// A protocol stage exceeded its explicit deadline.
    #[error("Operation timed out during {stage}")]
    Timeout {
        /// Static name of the bounded operation that expired.
        stage: &'static str,
    },

    /// Protocol error
    #[error("Protocol error: {0}")]
    Protocol(String),

    /// Crypto error
    #[error("Crypto error: {0}")]
    Crypto(#[from] crate::crypto::provider::CryptoError),

    /// IO error
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    /// Signature verification failed
    #[error("Signature verification failed")]
    SignatureVerificationFailed,

    /// No common crypto suite
    #[error("No common crypto suite available")]
    NoCommonSuite,

    /// Invalid message
    #[error("Invalid message: {0}")]
    InvalidMessage(String),

    /// Session not established
    #[error("Session not established")]
    SessionNotEstablished,

    /// Application traffic is paused until an in-band rekey commits.
    #[error("Session rekey is in progress")]
    RekeyInProgress,

    /// Channel closed
    #[error("Channel closed")]
    ChannelClosed,

    /// A bounded queue, connection, stream, or retained-byte budget was exhausted.
    #[error("Resource limit exceeded: {0}")]
    ResourceLimit(String),

    /// The system clock cannot provide a valid Unix-epoch handshake timestamp.
    #[error("System clock is before the Unix epoch")]
    SystemClockBeforeUnixEpoch,

    /// Local trust policy rejected the peer or connection attempt.
    #[error("Trust policy violation: {0}")]
    TrustPolicyViolation(String),

    /// The persistent trust store could not be read or updated safely.
    #[error("Trust store error: {0}")]
    TrustStore(String),
}

/// Role in the handshake protocol
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HandshakeRole {
    /// Initiator (sends MessageA first)
    Initiator,
    /// Responder (waits for MessageA)
    Responder,
}

impl HandshakeRole {
    /// Get the opposite role
    pub fn opposite(&self) -> Self {
        match self {
            Self::Initiator => Self::Responder,
            Self::Responder => Self::Initiator,
        }
    }
}

/// Minimum security tier for handshake policy (macOS-compatible strings)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CryptoTier {
    /// Q-Periapt authenticated policy-bound PQC beta.
    QPeriaptPqc,
    /// Native PQC (iOS 26+/macOS 26+)
    NativePqc,
    /// liboqs PQC
    LiboqsPqc,
    /// Classic-only
    Classic,
}

impl CryptoTier {
    /// Return the canonical Apple-compatible policy string.
    pub fn as_str(&self) -> &'static str {
        match self {
            CryptoTier::QPeriaptPqc => "qperiaptPQC",
            CryptoTier::NativePqc => "nativePQC",
            CryptoTier::LiboqsPqc => "liboqsPQC",
            CryptoTier::Classic => "classic",
        }
    }

    /// Parse a canonical Apple-compatible policy string.
    pub fn parse_wire(value: &str) -> Option<Self> {
        match value {
            "qperiaptPQC" => Some(CryptoTier::QPeriaptPqc),
            "nativePQC" => Some(CryptoTier::NativePqc),
            "liboqsPQC" => Some(CryptoTier::LiboqsPqc),
            "classic" => Some(CryptoTier::Classic),
            _ => None,
        }
    }
}

impl std::str::FromStr for CryptoTier {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        CryptoTier::parse_wire(s).ok_or(())
    }
}

/// Handshake policy (mirrors macOS/iOS policy gates)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakePolicy {
    /// Require PQC (no classic-only negotiation)
    pub require_pqc: bool,
    /// Allow classic-only fallback
    pub allow_classic_fallback: bool,
    /// Minimum acceptable tier
    pub minimum_tier: CryptoTier,
    /// Require Secure Enclave PoP (default false)
    pub require_secure_enclave_pop: bool,
}

impl HandshakePolicy {
    /// Default policy: prefer PQC, allow classic fallback
    pub fn default_policy() -> Self {
        Self {
            require_pqc: false,
            allow_classic_fallback: true,
            minimum_tier: CryptoTier::Classic,
            require_secure_enclave_pop: false,
        }
    }

    /// Strict PQC (no classic fallback)
    pub fn strict_pqc() -> Self {
        Self {
            require_pqc: true,
            allow_classic_fallback: false,
            minimum_tier: CryptoTier::NativePqc,
            require_secure_enclave_pop: false,
        }
    }

    /// Bind the same offer policy to the KEM context and signed MessageA.
    pub(super) fn for_offer(self, suites: &[CryptoSuiteId]) -> Self {
        if suites == [CryptoSuiteId::QPeriaptAbi2PolicyBoundAes256GcmMlDsa65] {
            Self {
                require_pqc: true,
                allow_classic_fallback: false,
                minimum_tier: CryptoTier::QPeriaptPqc,
                ..self
            }
        } else {
            self
        }
    }

    /// Check if a suite is allowed by policy
    pub fn allows_suite(&self, suite: CryptoSuiteId) -> bool {
        if self.require_pqc && !suite.is_pqc() {
            return false;
        }
        match self.minimum_tier {
            CryptoTier::Classic => true,
            CryptoTier::QPeriaptPqc | CryptoTier::NativePqc | CryptoTier::LiboqsPqc => {
                suite.is_pqc()
            }
        }
    }

    /// Deterministic encoding for transcript/signature binding
    pub fn encode_bytes(&self) -> Vec<u8> {
        let mut encoder = crate::p2p::encoding::DeterministicEncoder::new();
        encoder.encode_bool(self.require_pqc);
        encoder.encode_bool(self.allow_classic_fallback);
        encoder.encode_string(self.minimum_tier.as_str());
        encoder.encode_bool(self.require_secure_enclave_pop);
        encoder.finalize()
    }

    /// Decode deterministic policy bytes
    pub fn decode_bytes(bytes: &[u8]) -> Option<Self> {
        let mut decoder = crate::p2p::encoding::DeterministicDecoder::new(bytes);
        let require_pqc = decoder.decode_bool()?;
        let allow_classic_fallback = decoder.decode_bool()?;
        let tier_raw = decoder.decode_string()?;
        let minimum_tier = CryptoTier::parse_wire(&tier_raw)?;
        let require_secure_enclave_pop = if decoder.is_at_end() {
            false
        } else {
            decoder.decode_bool()?
        };
        if !decoder.is_at_end() {
            return None;
        }
        Some(Self {
            require_pqc,
            allow_classic_fallback,
            minimum_tier,
            require_secure_enclave_pop,
        })
    }
}

impl Default for HandshakePolicy {
    fn default() -> Self {
        Self::default_policy()
    }
}

/// Handshake attempt strategy
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HandshakeAttemptStrategy {
    /// PQC/Hybrid only
    PqcOnly,
    /// Classic only
    ClassicOnly,
}

/// Handshake state machine
#[derive(Debug, Clone)]
pub(crate) enum HandshakeState {
    /// Initial state
    Idle,
    /// Sending MessageA (initiator only)
    SendingMessageA,
    /// Waiting for MessageB (initiator only)
    WaitingMessageB,
    /// Processing received MessageB
    ProcessingMessageB,
    /// Processing received MessageA (responder only)
    ProcessingMessageA,
    /// Waiting for FINISHED message
    WaitingFinished { session_keys: SessionKeys },
    /// Handshake completed successfully
    Established { session_keys: SessionKeys },
    /// Handshake failed
    Failed { reason: HandshakeFailureReason },
}

impl HandshakeState {
    /// Check if handshake is complete
    pub fn is_established(&self) -> bool {
        matches!(self, Self::Established { .. })
    }

    /// Check if handshake failed
    pub fn is_failed(&self) -> bool {
        matches!(self, Self::Failed { .. })
    }

    /// Get session keys if established
    pub fn session_keys(&self) -> Option<&SessionKeys> {
        match self {
            Self::Established { session_keys } => Some(session_keys),
            Self::WaitingFinished { session_keys } => Some(session_keys),
            _ => None,
        }
    }
}

/// Handshake failure reasons
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HandshakeFailureReason {
    /// Timeout waiting for response
    Timeout,
    /// Signature verification failed
    SignatureVerificationFailed,
    /// No common crypto suite
    NoCommonSuite,
    /// Invalid message format
    InvalidMessage(String),
    /// Peer identity fingerprint mismatch
    IdentityMismatch { expected: String, actual: String },
    /// Suite negotiation failed
    SuiteNegotiationFailed,
    /// Unknown suite wire id was offered/selected.
    UnknownSuite { wire_id: u16 },
    /// Signature algorithm mismatch with offered suites
    SignatureAlgorithmMismatch,
    /// PQC not available (no suites after filtering)
    PqcUnavailable,
    /// Classic fallback blocked by policy
    ClassicFallbackNotAllowed,
    /// Connection lost
    ConnectionLost,
    /// Rejected by peer
    RejectedByPeer,
    /// Internal error
    InternalError(String),
}

impl std::fmt::Display for HandshakeFailureReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => write!(f, "Timeout"),
            Self::SignatureVerificationFailed => write!(f, "Signature verification failed"),
            Self::NoCommonSuite => write!(f, "No common crypto suite"),
            Self::InvalidMessage(msg) => write!(f, "Invalid message: {}", msg),
            Self::IdentityMismatch { expected, actual } => write!(
                f,
                "Identity mismatch (expected {}, got {})",
                expected, actual
            ),
            Self::SuiteNegotiationFailed => write!(f, "Suite negotiation failed"),
            Self::UnknownSuite { wire_id } => write!(f, "Unknown suite 0x{:04x}", wire_id),
            Self::SignatureAlgorithmMismatch => write!(f, "Signature algorithm mismatch"),
            Self::PqcUnavailable => write!(f, "PQC unavailable"),
            Self::ClassicFallbackNotAllowed => write!(f, "Classic fallback not allowed"),
            Self::ConnectionLost => write!(f, "Connection lost"),
            Self::RejectedByPeer => write!(f, "Rejected by peer"),
            Self::InternalError(msg) => write!(f, "Internal error: {}", msg),
        }
    }
}

/// Derived session keys
#[derive(Clone)]
pub struct SessionKeys {
    /// Send key for control channel (reliable, RPC/commands)
    pub(crate) send_control_key: Vec<u8>,
    /// Receive key for control channel
    pub(crate) recv_control_key: Vec<u8>,
    /// Send key for video channel (unreliable, screen streaming)
    pub(crate) send_video_key: Vec<u8>,
    /// Receive key for video channel
    pub(crate) recv_video_key: Vec<u8>,
    /// Send key for file channel (reliable, file transfer)
    pub(crate) send_file_key: Vec<u8>,
    /// Receive key for file channel
    pub(crate) recv_file_key: Vec<u8>,
    /// The negotiated crypto suite
    pub(crate) suite_id: crate::crypto::suite::CryptoSuiteId,
    /// Epoch for key rotation
    pub(crate) epoch: u64,
    /// Handshake role
    pub(crate) role: HandshakeRole,
    /// Transcript hash (SHA256 of transcriptHashA || transcriptHashB)
    pub(crate) transcript_hash: Vec<u8>,
}

impl std::fmt::Debug for SessionKeys {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SessionKeys")
            .field("send_control_key", &"[REDACTED]")
            .field("recv_control_key", &"[REDACTED]")
            .field("send_video_key", &"[REDACTED]")
            .field("recv_video_key", &"[REDACTED]")
            .field("send_file_key", &"[REDACTED]")
            .field("recv_file_key", &"[REDACTED]")
            .field("suite_id", &self.suite_id)
            .field("epoch", &self.epoch)
            .field("role", &self.role)
            .field("transcript_hash_len", &self.transcript_hash.len())
            .finish()
    }
}

/// Input bundle for deriving session keys.
pub(crate) struct SessionKeyDeriveInput<'a> {
    pub shared_secret: &'a [u8],
    pub transcript_hash_a: &'a [u8],
    pub transcript_hash_b: &'a [u8],
    pub client_nonce: &'a [u8],
    pub server_nonce: &'a [u8],
    pub suite_id: crate::crypto::suite::CryptoSuiteId,
    pub epoch: u64,
    pub role: HandshakeRole,
}

impl SessionKeys {
    /// Negotiated cryptographic suite for this key epoch.
    pub fn suite_id(&self) -> crate::crypto::suite::CryptoSuiteId {
        self.suite_id
    }

    /// Monotonic key-rotation epoch.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Handshake role that determined directional key assignment.
    pub fn role(&self) -> HandshakeRole {
        self.role
    }

    /// Handshake transcript hash these keys are bound to.
    pub fn transcript_hash(&self) -> &[u8] {
        &self.transcript_hash
    }

    /// Textual session identifier derived from the transcript.
    ///
    /// macOS and iOS compute the same value from the same transcript whenever
    /// the handshake did not carry an explicit identifier, so both ends agree
    /// without exchanging it.
    pub fn session_id(&self) -> String {
        crate::webrtc::deterministic_session_id(&self.transcript_hash)
    }

    /// Session binding for the WebRTC application-secure envelope.
    pub fn app_secure_binding(&self) -> crate::webrtc::AppSecureBinding {
        let send_direction = match self.role {
            HandshakeRole::Initiator => crate::webrtc::AppSecureDirection::InitiatorToResponder,
            HandshakeRole::Responder => crate::webrtc::AppSecureDirection::ResponderToInitiator,
        };
        crate::webrtc::AppSecureBinding::new(
            &self.session_id(),
            &self.transcript_hash,
            send_direction,
        )
    }

    /// Key used to seal WebRTC application payloads.
    ///
    /// Apple's `SessionKeys` has one send key and one receive key rather than a
    /// per-channel split; this port derives all three channel keys from the same
    /// pair, so the control key is that key.
    pub fn app_secure_send_key(&self) -> &[u8] {
        &self.send_control_key
    }

    /// Key used to open WebRTC application payloads.
    pub fn app_secure_receive_key(&self) -> &[u8] {
        &self.recv_control_key
    }

    pub(crate) fn derive_from(
        input: SessionKeyDeriveInput<'_>,
    ) -> Result<Self, crate::crypto::provider::CryptoError> {
        let SessionKeyDeriveInput {
            shared_secret,
            transcript_hash_a,
            transcript_hash_b,
            client_nonce,
            server_nonce,
            suite_id,
            epoch,
            role,
        } = input;
        let mut kdf_info = Vec::new();
        kdf_info.extend_from_slice(b"SkyBridge-KDF");
        kdf_info.push(0x01);
        kdf_info.extend_from_slice(&suite_id.wire_id().to_le_bytes());
        let composition_label =
            if suite_id == CryptoSuiteId::QPeriaptAbi2PolicyBoundAes256GcmMlDsa65 {
                b"qperiapt-abi2-policy-bound-v1".as_slice()
            } else if suite_id.is_forward_secure_v2() {
                b"v2-static+ephemeral".as_slice()
            } else {
                b"v1-single".as_slice()
            };
        kdf_info.extend_from_slice(composition_label);
        kdf_info.extend_from_slice(transcript_hash_a);
        kdf_info.extend_from_slice(transcript_hash_b);
        kdf_info.extend_from_slice(client_nonce);
        kdf_info.extend_from_slice(server_nonce);

        let mut salt_input = Vec::new();
        salt_input.extend_from_slice(b"SkyBridge-KDF-Salt-v1|");
        salt_input.extend_from_slice(&kdf_info);
        let salt = Sha256::digest(&salt_input);

        let send_label = match role {
            HandshakeRole::Initiator => b"handshake|initiator_to_responder",
            HandshakeRole::Responder => b"handshake|responder_to_initiator",
        };
        let recv_label = match role {
            HandshakeRole::Initiator => b"handshake|responder_to_initiator",
            HandshakeRole::Responder => b"handshake|initiator_to_responder",
        };

        let send_key = crate::crypto::kdf::derive_key(
            shared_secret,
            Some(salt.as_slice()),
            &[kdf_info.as_slice(), send_label].concat(),
            32,
        )?;
        let recv_key = crate::crypto::kdf::derive_key(
            shared_secret,
            Some(salt.as_slice()),
            &[kdf_info.as_slice(), recv_label].concat(),
            32,
        )?;

        let mut transcript_digest_input = Vec::with_capacity(
            transcript_hash_a
                .len()
                .saturating_add(transcript_hash_b.len()),
        );
        transcript_digest_input.extend_from_slice(transcript_hash_a);
        transcript_digest_input.extend_from_slice(transcript_hash_b);
        let transcript_hash = Sha256::digest(&transcript_digest_input).to_vec();

        Ok(Self {
            send_control_key: send_key.clone(),
            recv_control_key: recv_key.clone(),
            send_video_key: send_key.clone(),
            recv_video_key: recv_key.clone(),
            send_file_key: send_key,
            recv_file_key: recv_key,
            suite_id,
            epoch,
            role,
            transcript_hash,
        })
    }

    /// Get send key for a specific channel
    pub(crate) fn send_key_for_channel(&self, channel: LogicalChannel) -> &[u8] {
        match channel {
            LogicalChannel::Control => &self.send_control_key,
            LogicalChannel::Video => &self.send_video_key,
            LogicalChannel::File => &self.send_file_key,
        }
    }

    /// Get receive key for a specific channel
    pub(crate) fn recv_key_for_channel(&self, channel: LogicalChannel) -> &[u8] {
        match channel {
            LogicalChannel::Control => &self.recv_control_key,
            LogicalChannel::Video => &self.recv_video_key,
            LogicalChannel::File => &self.recv_file_key,
        }
    }
}

/// Logical channels for different types of traffic
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LogicalChannel {
    /// Control channel - reliable, for RPC and commands
    Control,
    /// Video channel - unreliable (QUIC datagram), for screen streaming
    Video,
    /// File channel - reliable, for file transfer
    File,
}

impl LogicalChannel {
    /// HKDF info string for this channel
    pub fn hkdf_info(&self) -> &'static [u8] {
        match self {
            Self::Control => b"control",
            Self::Video => b"video",
            Self::File => b"file",
        }
    }

    /// Channel ID for wire protocol
    pub fn channel_id(&self) -> u8 {
        match self {
            Self::Control => 0x00,
            Self::Video => 0x01,
            Self::File => 0x02,
        }
    }

    /// Parse from channel ID
    pub fn from_channel_id(id: u8) -> Option<Self> {
        match id {
            0x00 => Some(Self::Control),
            0x01 => Some(Self::Video),
            0x02 => Some(Self::File),
            _ => None,
        }
    }
}

/// Key share for handshake
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyShare {
    /// Suite ID this key share is for
    pub suite_id: u16,
    /// Public key data
    pub public_key: Vec<u8>,
}

/// Peer identity information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerIdentity {
    /// Device ID
    pub device_id: String,
    /// Public key fingerprint (SHA-256, hex)
    pub public_key_fingerprint: String,
    /// Signing algorithm used for the handshake
    pub signing_algorithm: SignatureAlgorithm,
    /// Signing public key
    pub signing_public_key: Vec<u8>,
    /// KEM public key
    pub kem_public_key: Vec<u8>,
    /// Platform
    pub platform: crate::discovery::Platform,
    /// Protocol version
    pub protocol_version: String,
}
