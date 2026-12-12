//! Cross-network (WebRTC-style) framed channel.
//!
//! This module mirrors the macOS/iOS approach:
//! - Transport provides a byte stream (e.g. WebRTC DataChannel) delivering arbitrary chunks.
//! - We apply 4-byte big-endian length framing to obtain message frames.
//! - Before handshake completion: handshake bytes are wrapped in SBP1.
//! - After handshake completion: application bytes are AES-GCM encrypted and wrapped in SBP2.
//! - The transport then applies the common 4-byte big-endian length framing.

use crate::crypto::signature::SignatureAlgorithm;
#[cfg(any(feature = "webrtc", test))]
use crate::crypto::suite::CryptoSuite;
use crate::crypto::suite::CryptoSuiteId;
use crate::p2p::driver::{HandshakeDriver, LocalIdentity};
#[cfg(any(feature = "webrtc", test))]
use crate::p2p::framing::DEFAULT_MAX_FRAME_SIZE;
use crate::p2p::framing::FrameDecoder;
use crate::p2p::messages::{HandshakeErrorMessage, HandshakeMessage, IdentityPublicKeys};
use crate::p2p::types::{HandshakePolicy, HandshakeState, P2PError, PeerIdentity, SessionKeys};
use crate::p2p::{
    LocalCryptoSuitePolicy, PairingAdmissionCoordinator, PairingIdentityExchangePayload,
    TrustStore, ValidatedPairingIdentity,
};
use crate::webrtc::{
    AppSecureCounter, AppSecurePacketType, AppSecureReplayWindow, OpenedAppPayload,
    open_app_secure_envelope, seal_app_secure_envelope,
};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use tracing::{info, warn};

const TRAFFIC_PADDING_MAGIC_P2: &[u8; 4] = b"SBP2";
const TRAFFIC_PADDING_HEADER_LEN: usize = 8; // magic + u32(actualLen, big-endian)
const HANDSHAKE_PADDING_MAGIC_P1: &[u8; 4] = b"SBP1";
const HANDSHAKE_PADDING_HEADER_LEN: usize = 8; // magic + u32(actualLen, big-endian)
const APPLE_MAX_MESSAGE_A_LEN: usize = 8192;
const REKEY_DEADLINE: Duration = Duration::from_secs(30);

type RekeyAuthorityResolver = Arc<
    dyn Fn(&str, SignatureAlgorithm) -> Result<Option<String>, P2PError> + Send + Sync + 'static,
>;

fn persistent_rekey_authority(
    device_id: &str,
    algorithm: SignatureAlgorithm,
) -> Result<Option<String>, P2PError> {
    let store = TrustStore::load().map_err(|error| P2PError::TrustStore(error.to_string()))?;
    Ok(store.peer_pinned_fingerprint_for_algorithm(device_id, algorithm))
}

fn deny_unconfigured_rekey_authority(
    _device_id: &str,
    _algorithm: SignatureAlgorithm,
) -> Result<Option<String>, P2PError> {
    Ok(None)
}

fn wrap_padding(payload: &[u8], magic: &[u8; 4], label: &str) -> Result<Vec<u8>, P2PError> {
    let actual_len = u32::try_from(payload.len()).map_err(|_| {
        P2PError::Protocol(format!(
            "{label} payload length {} is not representable on the wire",
            payload.len()
        ))
    })?;
    let output_len = HANDSHAKE_PADDING_HEADER_LEN
        .checked_add(payload.len())
        .ok_or_else(|| P2PError::Protocol(format!("{label} envelope length overflow")))?;

    // The minimum deterministic envelope is wire-compatible with Apple's
    // padded form: receivers use actualLen and permit optional trailing pad
    // bytes. Random bucket padding can be added later without changing the
    // framing contract established here.
    let mut out = Vec::with_capacity(output_len);
    out.extend_from_slice(magic);
    out.extend_from_slice(&actual_len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

fn unwrap_padding_if_needed<'a>(
    data: &'a [u8],
    magic: &[u8; 4],
    header_len: usize,
    label: &str,
) -> Result<&'a [u8], P2PError> {
    if !data.starts_with(magic) {
        return Ok(data);
    }
    if data.len() < header_len {
        return Err(P2PError::InvalidMessage(format!(
            "{label} envelope has a truncated header"
        )));
    }

    let actual_len = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
    let available = data.len() - header_len;
    if actual_len > available {
        return Err(P2PError::InvalidMessage(format!(
            "{label} envelope declares {actual_len} payload bytes but only {available} are available"
        )));
    }
    Ok(&data[header_len..header_len + actual_len])
}

fn wrap_traffic_padding_p2(payload: &[u8]) -> Result<Vec<u8>, P2PError> {
    wrap_padding(payload, TRAFFIC_PADDING_MAGIC_P2, "SBP2")
}

fn unwrap_traffic_padding_p2_if_needed(data: &[u8]) -> Result<&[u8], P2PError> {
    unwrap_padding_if_needed(
        data,
        TRAFFIC_PADDING_MAGIC_P2,
        TRAFFIC_PADDING_HEADER_LEN,
        "SBP2",
    )
}

fn wrap_handshake_padding_p1(payload: &[u8]) -> Result<Vec<u8>, P2PError> {
    wrap_padding(payload, HANDSHAKE_PADDING_MAGIC_P1, "SBP1")
}

fn unwrap_handshake_padding_p1_if_needed(data: &[u8]) -> Result<&[u8], P2PError> {
    unwrap_padding_if_needed(
        data,
        HANDSHAKE_PADDING_MAGIC_P1,
        HANDSHAKE_PADDING_HEADER_LEN,
        "SBP1",
    )
}

fn validate_message_a_length(
    message: &HandshakeMessage,
    encoded_len: usize,
) -> Result<(), P2PError> {
    if matches!(message, HandshakeMessage::MessageA(_)) && encoded_len > APPLE_MAX_MESSAGE_A_LEN {
        return Err(P2PError::HandshakeFailed {
            reason: format!(
                "MessageA is {encoded_len} bytes, exceeding the Apple-compatible {APPLE_MAX_MESSAGE_A_LEN}-byte limit"
            ),
        });
    }
    Ok(())
}

fn queue_handshake_response(
    driver: &mut HandshakeDriver,
    response: HandshakeMessage,
    events: &mut Vec<CrossNetworkInbound>,
) -> Result<(), P2PError> {
    let is_message_b = matches!(&response, HandshakeMessage::MessageB(_));
    let first = encode_outbound_handshake_message(&response)?;
    // Apple and Windows wait for our proof before returning their own on
    // TCP, USB MAIN and WebRTC. Queuing this pair cannot publish keys.
    let finished = if is_message_b {
        Some(encode_outbound_handshake_message(
            &driver.take_responder_finished()?,
        )?)
    } else {
        None
    };
    events.push(CrossNetworkInbound::OutboundFrame(first));
    if let Some(frame) = finished {
        events.push(CrossNetworkInbound::OutboundFrame(frame));
    }
    Ok(())
}

fn encode_outbound_handshake_message(message: &HandshakeMessage) -> Result<Vec<u8>, P2PError> {
    let payload = message.to_bytes();
    validate_message_a_length(message, payload.len())?;
    wrap_handshake_padding_p1(&payload)
}

#[cfg(any(feature = "webrtc", test))]
fn select_outbound_rekey_suite(
    peer_kem_public_keys: &HashMap<CryptoSuiteId, Vec<u8>>,
    ordered_locally_allowed_suites: &[CryptoSuiteId],
) -> Option<(CryptoSuiteId, Vec<u8>)> {
    if let Ok(raw_override) = std::env::var("SKYBRIDGE_SMOKE_PQC_REKEY_SUITE") {
        let normalized = raw_override.trim().to_ascii_lowercase();
        let override_suite = match normalized.as_str() {
            "0x0101" | "0101" | "ml-kem-768" | "mlkem768" => {
                Some(CryptoSuiteId::MlKem768Aes256GcmMlDsa65)
            }
            "0x0102" | "0102" | "ml-kem-768-fs" | "mlkem768fs" | "mlkem768-fs" => {
                Some(CryptoSuiteId::MlKem768FsCompatAes256GcmMlDsa65)
            }
            "0x0001" | "0001" | "x-wing" | "xwing" => Some(CryptoSuiteId::XWingAes256GcmMlDsa65),
            "0x0012" | "0012" | "q-periapt" | "qperiapt" | "q-periapt-abi2" => {
                Some(CryptoSuiteId::QPeriaptAbi2PolicyBoundAes256GcmMlDsa65)
            }
            _ => None,
        };

        if let Some(override_suite) = override_suite
            && ordered_locally_allowed_suites.contains(&override_suite)
            && let Some(key) = peer_kem_public_keys.get(&override_suite)
        {
            return Some((override_suite, key.clone()));
        }
    }

    // Rekey is already running on an established channel, so select one exact
    // suite from the same frozen local preference used by the initial handshake.
    for suite in ordered_locally_allowed_suites {
        if !suite.is_pqc() {
            continue;
        }
        if let Some(key) = peer_kem_public_keys.get(suite) {
            return Some((*suite, key.clone()));
        }
    }

    None
}

fn handshake_message_label(message: &HandshakeMessage) -> &'static str {
    match message {
        HandshakeMessage::MessageA(_) => "messageA",
        HandshakeMessage::MessageB(_) => "messageB",
        HandshakeMessage::Finished(_) => "finished",
        HandshakeMessage::Error(_) => "error",
    }
}

/// Fixed application wire format selected by the owning transport before handshake.
/// No packet or peer-controlled value can switch formats after construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplicationTransport {
    /// Apple TCP control: nonce, AES-GCM ciphertext and tag.
    TcpControl,
    /// WebRTC: transcript-bound SBWC with authenticated subsystem and replay counter.
    WebRtc,
}

/// Output produced by [`CrossNetworkChannel::push_inbound_chunk`].
#[derive(Debug)]
pub enum CrossNetworkInbound {
    /// TCP control payload using the existing Apple TCP AEAD wire contract.
    TcpAppPayload(Vec<u8>),
    /// A decrypted application payload (post-handshake).
    AppPayload(OpenedAppPayload),
    /// Outbound raw bytes that should be sent over the transport.
    ///
    /// - Handshake frames are **not encrypted** (macOS/iOS behavior).
    /// - Application frames are AES-GCM encrypted.
    OutboundFrame(Vec<u8>),
    /// The bootstrap handshake has just been established.
    HandshakeEstablished(SessionKeys),
    /// An in-band rekey has passed Finished verification and replaced the
    /// committed session keys.
    RekeyCommitted(SessionKeys),
    /// A rekey was rejected before tentative transport keys were activated;
    /// the committed session remains usable.
    RekeyRejected(RekeyRejection),
}

/// Non-terminal reason that an optional post-handshake rekey was not started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RekeyRejection {
    /// No exact persistent pin exists for the target signing authority.
    ///
    /// The established epoch remains active because rejection occurs before
    /// tentative rekey keys are installed.
    UnsupportedAuthorityMigration {
        /// Signing algorithm whose authority would require explicit migration approval.
        algorithm: SignatureAlgorithm,
    },
    /// Local cryptographic policy rejected the proposed rekey suite.
    PolicyRejected,
    /// The authenticated peer explicitly rejected the rekey request.
    RejectedByPeer,
}

struct TentativeRekeyTransport {
    keys: SessionKeys,
    crypto: crate::crypto::CryptoProvider,
}

/// A transport-agnostic cross-network channel.
///
/// Feed it raw bytes from a transport (e.g. DataChannel `onData`) and it will:
/// - decode frames
/// - run the handshake state machine
/// - decrypt/encrypt application payloads once the handshake is established
pub struct CrossNetworkChannel {
    application_transport: ApplicationTransport,
    decoder: FrameDecoder,
    driver: HandshakeDriver,
    initial_handshake_initiator: bool,
    exact_session_suites: Option<Vec<CryptoSuiteId>>,
    local_crypto_suite_policy: LocalCryptoSuitePolicy,
    keys: Option<SessionKeys>,
    crypto: Option<crate::crypto::CryptoProvider>,
    app_send_counter: AppSecureCounter,
    app_replay_window: AppSecureReplayWindow,
    local_identity: LocalIdentity,
    peer_device_id: Option<String>,
    expected_peer_fingerprint: Option<String>,
    peer_kem_public_keys: HashMap<CryptoSuiteId, Vec<u8>>,
    rekey_driver: Option<HandshakeDriver>,
    tentative_rekey_transport: Option<TentativeRekeyTransport>,
    rekey_deadline: Option<Instant>,
    rekey_authority_resolver: RekeyAuthorityResolver,
}

impl CrossNetworkChannel {
    /// Create an initiator channel.
    #[cfg(test)]
    pub fn new_initiator(
        identity: LocalIdentity,
        policy: HandshakePolicy,
    ) -> Result<Self, P2PError> {
        Self::new_initiator_with_crypto_policy(
            identity,
            policy,
            LocalCryptoSuitePolicy::from_handshake_policy(policy),
        )
    }

    /// Create an initiator channel with independent wire and local suite policies.
    #[cfg(any(feature = "webrtc", test))]
    pub fn new_initiator_with_crypto_policy(
        identity: LocalIdentity,
        policy: HandshakePolicy,
        local_crypto_suite_policy: LocalCryptoSuitePolicy,
    ) -> Result<Self, P2PError> {
        Self::new_initiator_with_limit_and_crypto_policy(
            identity,
            policy,
            local_crypto_suite_policy,
            DEFAULT_MAX_FRAME_SIZE,
            ApplicationTransport::WebRtc,
        )
    }

    /// Create an initiator channel with a frame limit and explicit local suite policy.
    pub fn new_initiator_with_limit_and_crypto_policy(
        identity: LocalIdentity,
        policy: HandshakePolicy,
        local_crypto_suite_policy: LocalCryptoSuitePolicy,
        max_frame_size: usize,
        application_transport: ApplicationTransport,
    ) -> Result<Self, P2PError> {
        let local_identity = identity.clone();
        Ok(Self {
            application_transport,
            decoder: FrameDecoder::with_limit(max_frame_size),
            driver: HandshakeDriver::new_initiator_with_crypto_policy(
                identity,
                policy,
                local_crypto_suite_policy,
            )?,
            initial_handshake_initiator: true,
            exact_session_suites: None,
            local_crypto_suite_policy,
            keys: None,
            crypto: None,
            app_send_counter: AppSecureCounter::new(),
            app_replay_window: AppSecureReplayWindow::new(),
            local_identity,
            peer_device_id: None,
            expected_peer_fingerprint: None,
            peer_kem_public_keys: HashMap::new(),
            rekey_driver: None,
            tentative_rekey_transport: None,
            rekey_deadline: None,
            rekey_authority_resolver: Arc::new(deny_unconfigured_rekey_authority),
        })
    }

    /// Create a responder channel.
    #[cfg(test)]
    pub fn new_responder(
        identity: LocalIdentity,
        policy: HandshakePolicy,
    ) -> Result<Self, P2PError> {
        Self::new_responder_with_crypto_policy(
            identity,
            policy,
            LocalCryptoSuitePolicy::from_handshake_policy(policy),
        )
    }

    /// Create a responder channel with independent wire and local suite policies.
    #[cfg(any(feature = "webrtc", test))]
    pub fn new_responder_with_crypto_policy(
        identity: LocalIdentity,
        policy: HandshakePolicy,
        local_crypto_suite_policy: LocalCryptoSuitePolicy,
    ) -> Result<Self, P2PError> {
        Self::new_responder_with_limit_and_crypto_policy(
            identity,
            policy,
            local_crypto_suite_policy,
            DEFAULT_MAX_FRAME_SIZE,
            ApplicationTransport::WebRtc,
        )
    }

    /// Create a responder channel with a frame limit and explicit local suite policy.
    pub fn new_responder_with_limit_and_crypto_policy(
        identity: LocalIdentity,
        policy: HandshakePolicy,
        local_crypto_suite_policy: LocalCryptoSuitePolicy,
        max_frame_size: usize,
        application_transport: ApplicationTransport,
    ) -> Result<Self, P2PError> {
        let local_identity = identity.clone();
        Ok(Self {
            application_transport,
            decoder: FrameDecoder::with_limit(max_frame_size),
            driver: HandshakeDriver::new_responder_with_crypto_policy(
                identity,
                policy,
                local_crypto_suite_policy,
            )?,
            initial_handshake_initiator: false,
            exact_session_suites: None,
            local_crypto_suite_policy,
            keys: None,
            crypto: None,
            app_send_counter: AppSecureCounter::new(),
            app_replay_window: AppSecureReplayWindow::new(),
            local_identity,
            peer_device_id: None,
            expected_peer_fingerprint: None,
            peer_kem_public_keys: HashMap::new(),
            rekey_driver: None,
            tentative_rekey_transport: None,
            rekey_deadline: None,
            rekey_authority_resolver: Arc::new(deny_unconfigured_rekey_authority),
        })
    }

    /// Start handshake as initiator and return the first outbound frame (MessageA).
    pub async fn start_handshake(&mut self) -> Result<Vec<u8>, P2PError> {
        let msg = self.driver.start().await?;
        encode_outbound_handshake_message(&msg)
    }

    /// Restrict either handshake role to an exact, non-empty suite allowlist.
    ///
    /// The allowlist applies to the initial MessageA and every later inbound or outbound rekey.
    /// The persistent identity and its key material are not modified. It must be configured before
    /// [`Self::start_handshake`].
    pub fn set_exact_session_suites(&mut self, suites: Vec<CryptoSuiteId>) -> Result<(), P2PError> {
        if self.exact_session_suites.is_some() {
            return Err(P2PError::Protocol(
                "exact session suites are already configured".to_string(),
            ));
        }
        if !matches!(self.driver.state(), HandshakeState::Idle) {
            return Err(P2PError::Protocol(
                "exact session suites can only be configured before the handshake".to_string(),
            ));
        }
        let mut unique = HashSet::with_capacity(suites.len());
        if suites.is_empty()
            || suites.iter().any(|suite| {
                !suite.is_negotiable()
                    || !self.driver.locally_allows_suite(*suite)
                    || !unique.insert(*suite)
            })
        {
            return Err(P2PError::Protocol(
                "exact session suites must be unique, negotiable, permitted locally, and backed by the local identity"
                    .to_string(),
            ));
        }
        self.driver.constrain_session_suites(suites.clone())?;
        if self.initial_handshake_initiator {
            self.driver.set_explicit_offered_suites(suites.clone());
        }
        self.peer_kem_public_keys
            .retain(|suite, _| suites.contains(suite));
        self.driver
            .set_peer_kem_public_keys(self.peer_kem_public_keys.clone());
        self.exact_session_suites = Some(suites);
        Ok(())
    }

    fn session_allows_suite(&self, suite: CryptoSuiteId) -> bool {
        self.driver.locally_allows_suite(suite)
            && self
                .exact_session_suites
                .as_ref()
                .is_none_or(|allowed| allowed.contains(&suite))
    }

    /// Return the ordered suite set permitted by this frozen session.
    #[cfg(feature = "webrtc")]
    pub(crate) fn locally_allowed_suites(&self) -> Vec<CryptoSuiteId> {
        self.driver
            .ordered_locally_allowed_suites()
            .into_iter()
            .filter(|suite| self.session_allows_suite(*suite))
            .collect()
    }

    fn inbound_rekey_respects_session_suites(&self, message: &HandshakeMessage) -> bool {
        let HandshakeMessage::MessageA(message_a) = message else {
            return true;
        };
        !message_a.supported_suites.is_empty()
            && message_a.supported_suites.iter().all(|wire_id| {
                CryptoSuiteId::from_wire_id(*wire_id)
                    .is_some_and(|suite| self.session_allows_suite(suite))
            })
    }

    /// True if the handshake is established.
    #[cfg(any(feature = "webrtc", test))]
    pub fn is_established(&self) -> bool {
        self.driver.state().is_established() && self.keys.is_some()
    }

    /// Current session keys (if established).
    pub fn session_keys(&self) -> Option<&SessionKeys> {
        self.keys.as_ref()
    }

    /// Whether an in-band rekey owns the control channel. Application traffic
    /// must remain backpressured until this becomes false.
    pub fn rekey_in_progress(&self) -> bool {
        self.rekey_driver.is_some() || self.tentative_rekey_transport.is_some()
    }

    pub(crate) fn active_rekey_deadline(&self) -> Option<Instant> {
        self.rekey_deadline
    }

    pub(crate) fn expire_rekey_if_due(&mut self) -> Result<(), P2PError> {
        self.check_rekey_deadline()
    }

    #[cfg(all(test, feature = "webrtc"))]
    pub(crate) fn set_active_rekey_deadline_for_test(&mut self, deadline: Instant) {
        self.rekey_deadline = Some(deadline);
    }

    /// Current peer identity (once available).
    ///
    /// Note: identity becomes available during the handshake and persists after establishment.
    pub fn peer_identity(&self) -> Option<&PeerIdentity> {
        self.driver.peer_identity()
    }

    /// Bind a legacy pairing bundle to this channel's authenticated identity
    /// and transcript without granting or persisting trust.
    pub fn validate_pairing_identity(
        &self,
        payload: &PairingIdentityExchangePayload,
    ) -> Result<ValidatedPairingIdentity, P2PError> {
        let peer = self
            .peer_identity()
            .ok_or_else(|| P2PError::TrustPolicyViolation("peer is not authenticated".into()))?;
        let keys = self.session_keys().ok_or(P2PError::SessionNotEstablished)?;
        PairingAdmissionCoordinator::bind_authenticated_payload(peer, keys, payload)
            .map_err(|error| P2PError::TrustPolicyViolation(error.to_string()))
    }

    /// Provide a peer device id hint (from discovery) for trust store indexing / logging.
    pub fn set_peer_device_id(&mut self, device_id: Option<String>) {
        self.peer_device_id = device_id.clone();
        self.driver.set_peer_device_id(device_id.clone());
        if let Some(driver) = self.rekey_driver.as_mut() {
            driver.set_peer_device_id(device_id);
        }
    }

    /// Provide an expected peer fingerprint for local verification.
    pub fn set_expected_peer_fingerprint(&mut self, fingerprint: Option<String>) {
        self.expected_peer_fingerprint = fingerprint.clone();
        self.driver
            .set_expected_peer_fingerprint(fingerprint.clone());
        if let Some(driver) = self.rekey_driver.as_mut() {
            driver.set_expected_peer_fingerprint(fingerprint);
        }
    }

    /// Restrict peer authentication to one protocol signing algorithm.
    pub fn set_expected_peer_signing_algorithm(&mut self, algorithm: SignatureAlgorithm) {
        self.driver
            .set_expected_peer_signing_algorithm(Some(algorithm));
        if let Some(driver) = self.rekey_driver.as_mut() {
            driver.set_expected_peer_signing_algorithm(Some(algorithm));
        }
    }

    /// Bind an expected peer fingerprint to its exact protocol signing algorithm.
    pub fn set_expected_peer_authority(
        &mut self,
        algorithm: SignatureAlgorithm,
        fingerprint: String,
    ) {
        self.expected_peer_fingerprint = Some(fingerprint.clone());
        self.set_expected_peer_signing_algorithm(algorithm);
        self.driver
            .set_expected_peer_fingerprint(Some(fingerprint.clone()));
        if let Some(driver) = self.rekey_driver.as_mut() {
            driver.set_expected_peer_fingerprint(Some(fingerprint));
        }
    }

    /// Confirm only a JOIN whose authority and KEM inventory are already installed on this channel.
    #[cfg(feature = "webrtc")]
    pub(crate) async fn sign_join_receipt(
        &self,
        room: &str,
        sender: &str,
        join: &crate::webrtc::join_bootstrap::JoinBootstrap,
    ) -> Result<Vec<u8>, &'static str> {
        use crate::crypto::{MlDsa65Provider, SignatureProvider};
        if join.algorithm != SignatureAlgorithm::MlDsa65
            || self.expected_peer_fingerprint.as_deref() != Some(&join.fingerprint)
            || self.peer_device_id.as_deref() != Some(sender)
            || self.peer_kem_public_keys.is_empty()
            || self
                .peer_kem_public_keys
                .iter()
                .any(|(suite, key)| join.keys.get(suite) != Some(key))
        {
            return Err("join receipt differs from the installed peer authority or KEM inventory");
        }
        let key = self
            .local_identity
            .signing_private_key(join.algorithm)
            .ok_or("join receipt signing authority unavailable")?;
        let transcript = join.receipt_transcript(room, sender, self.local_identity.device_id())?;
        MlDsa65Provider::new()
            .sign(&transcript, key)
            .await
            .map_err(|_| "join receipt signing failed")
    }

    /// Bind the initial offer to the exact suite IDs in the current room.
    /// Keep the local JOIN inventory and rekey policy unchanged. In particular,
    /// an ML-KEM-only room cannot be expanded to the distinct FS wire protocol.
    #[cfg(feature = "webrtc")]
    pub(crate) fn install_current_join(
        &mut self,
        mut keys: HashMap<CryptoSuiteId, Vec<u8>>,
    ) -> Result<(), P2PError> {
        if self.initial_handshake_initiator {
            if !matches!(self.driver.state(), HandshakeState::Idle) {
                return Err(P2PError::Protocol("late JOIN key installation".into()));
            }
            if self
                .locally_allowed_suites()
                .iter()
                .any(CryptoSuiteId::is_pqc)
            {
                keys.retain(|suite, _| self.session_allows_suite(*suite));
                let fs = CryptoSuiteId::MlKem768FsCompatAes256GcmMlDsa65;
                let selected = super::signed_kem_refresh::preferred_refresh_suite(&keys)
                    .or_else(|| keys.contains_key(&fs).then_some(fs))
                    .ok_or(P2PError::NoCommonSuite)?;
                self.driver.set_explicit_offered_suites(vec![selected]);
            }
        }
        self.set_peer_kem_public_keys(keys);
        Ok(())
    }

    /// Provide peer KEM public keys to enable PQC handshake.
    ///
    /// Must be called before `start_handshake()` on initiator.
    pub fn set_peer_kem_public_keys(&mut self, mut keys: HashMap<CryptoSuiteId, Vec<u8>>) {
        keys.retain(|suite, _| self.session_allows_suite(*suite));
        self.peer_kem_public_keys = keys.clone();
        self.driver.set_peer_kem_public_keys(keys.clone());
        if let Some(driver) = self.rekey_driver.as_mut() {
            driver.set_peer_kem_public_keys(keys);
        }
    }

    /// Return the exact PQC KEM bundle permitted by this frozen session.
    pub fn advertised_pqc_kem_public_keys(&self) -> Vec<(CryptoSuiteId, Vec<u8>)> {
        self.local_identity
            .kem_public_keys()
            .iter()
            .filter(|(suite, _)| suite.is_pqc() && self.session_allows_suite(*suite))
            .map(|(suite, key)| (*suite, key.clone()))
            .collect()
    }

    /// Provide outbound MessageA extensions TLV bytes (will be container-wrapped on the wire).
    ///
    /// IMPORTANT: Must be set before `start_handshake()` on initiator.
    pub fn set_outbound_extensions_raw(&mut self, extensions_raw: Vec<u8>) {
        self.driver
            .set_outbound_extensions_raw(extensions_raw.clone());
        if let Some(driver) = self.rekey_driver.as_mut() {
            driver.set_outbound_extensions_raw(extensions_raw);
        }
    }

    pub(super) fn use_desktop_arbiter(&mut self) {
        self.driver.use_desktop_arbiter();
    }

    pub fn soa_pair_key(&self) -> Option<[u8; 64]> {
        self.driver.soa_pair_key()
    }

    fn ensure_rekey_responder_driver(
        &mut self,
        expected_peer_signing_algorithm: SignatureAlgorithm,
        expected_peer_fingerprint: String,
    ) -> Result<&mut HandshakeDriver, P2PError> {
        if self.rekey_driver.is_none() {
            let mut driver = HandshakeDriver::new_responder_with_crypto_policy(
                self.local_identity.clone(),
                HandshakePolicy::strict_pqc(),
                self.local_crypto_suite_policy,
            )?;
            driver.disable_soa();
            driver.set_peer_device_id(self.peer_device_id.clone());
            driver.set_expected_peer_signing_algorithm(Some(expected_peer_signing_algorithm));
            driver.set_expected_peer_fingerprint(Some(expected_peer_fingerprint));
            driver.set_peer_kem_public_keys(self.peer_kem_public_keys.clone());
            self.rekey_driver = Some(driver);
            self.rekey_deadline = Some(Instant::now() + REKEY_DEADLINE);
        }
        self.rekey_driver.as_mut().ok_or_else(|| {
            P2PError::Protocol("rekey responder driver was not installed".to_string())
        })
    }

    fn inbound_rekey_authority(
        &self,
        message: &HandshakeMessage,
    ) -> Result<(SignatureAlgorithm, Option<String>), P2PError> {
        let HandshakeMessage::MessageA(message_a) = message else {
            return Err(P2PError::InvalidMessage(
                "rekey authority can only be selected from MessageA".to_string(),
            ));
        };
        let identity =
            IdentityPublicKeys::decode_with_legacy_fallback(&message_a.identity_public_key)?;
        let peer_device_id = self
            .peer_device_id
            .as_deref()
            .map(str::trim)
            .filter(|device_id| !device_id.is_empty());
        let expected_fingerprint = match peer_device_id {
            Some(device_id) => {
                (self.rekey_authority_resolver)(device_id, identity.protocol_algorithm)?
            }
            None => None,
        };
        Ok((identity.protocol_algorithm, expected_fingerprint))
    }

    #[cfg(test)]
    fn set_rekey_authority_resolver(&mut self, resolver: RekeyAuthorityResolver) {
        self.rekey_authority_resolver = resolver;
    }

    pub(crate) fn use_persistent_rekey_authorities(&mut self) {
        self.rekey_authority_resolver = Arc::new(persistent_rekey_authority);
    }

    /// Start an outbound strict-PQC rekey on an already-established channel.
    ///
    /// Returns `Ok(Some(message_a))` when a new rekey handshake should be sent.
    /// Returns `Ok(None)` when the session is already PQC or a rekey is already in progress.
    #[cfg(any(feature = "webrtc", test))]
    pub async fn start_outbound_pqc_rekey(
        &mut self,
        peer_device_id: Option<String>,
        peer_kem_public_keys: HashMap<CryptoSuiteId, Vec<u8>>,
    ) -> Result<Option<Vec<u8>>, P2PError> {
        self.check_rekey_deadline()?;
        if self.keys.is_none() {
            return Err(P2PError::SessionNotEstablished);
        }
        if self
            .keys
            .as_ref()
            .is_some_and(|keys| keys.suite_id.is_pqc())
        {
            return Ok(None);
        }
        if !self.local_crypto_suite_policy.allows_pqc() {
            return Err(P2PError::TrustPolicyViolation(
                "outbound PQC rekey is disabled by the frozen local suite policy".to_string(),
            ));
        }
        if self
            .exact_session_suites
            .as_ref()
            .is_some_and(|allowed| !allowed.iter().any(CryptoSuiteId::is_pqc))
        {
            return Err(P2PError::TrustPolicyViolation(
                "outbound PQC rekey is disabled by the exact session suite allowlist".to_string(),
            ));
        }
        if self.rekey_driver.is_some() || self.tentative_rekey_transport.is_some() {
            return Ok(None);
        }
        let peer_kem_public_keys = peer_kem_public_keys
            .into_iter()
            .filter(|(suite, _)| self.session_allows_suite(*suite))
            .collect::<HashMap<_, _>>();
        if peer_kem_public_keys.is_empty() {
            return Err(P2PError::Protocol(
                "Missing peer KEM public keys for outbound PQC rekey".to_string(),
            ));
        }

        let ordered_locally_allowed_suites = self.driver.ordered_locally_allowed_suites();
        let (selected_suite, selected_key) =
            select_outbound_rekey_suite(&peer_kem_public_keys, &ordered_locally_allowed_suites)
                .ok_or_else(|| {
                    P2PError::Protocol(
                        "Missing compatible peer KEM public key for outbound PQC rekey".to_string(),
                    )
                })?;
        let peer_kem_public_keys = HashMap::from([(selected_suite, selected_key)]);
        let target_signing_algorithm = CryptoSuite::from_id(selected_suite).signature;
        let peer_device_id = peer_device_id
            .map(|device_id| device_id.trim().to_string())
            .filter(|device_id| !device_id.is_empty())
            .ok_or_else(|| {
                P2PError::TrustPolicyViolation(
                    "unsupported authority migration: rekey peer device id is unavailable"
                        .to_string(),
                )
            })?;
        let expected_peer_fingerprint = (self.rekey_authority_resolver)(
            &peer_device_id,
            target_signing_algorithm,
        )?
        .ok_or_else(|| {
            P2PError::TrustPolicyViolation(format!(
                "unsupported authority migration: no exact {target_signing_algorithm:?} authority is pinned for {peer_device_id}"
            ))
        })?;

        self.set_peer_device_id(Some(peer_device_id));
        self.set_peer_kem_public_keys(peer_kem_public_keys.clone());

        let mut driver = HandshakeDriver::new_initiator_with_crypto_policy(
            self.local_identity.clone(),
            HandshakePolicy::strict_pqc(),
            self.local_crypto_suite_policy,
        )?;
        driver.disable_soa();
        driver.set_peer_device_id(self.peer_device_id.clone());
        driver.set_expected_peer_signing_algorithm(Some(target_signing_algorithm));
        driver.set_expected_peer_fingerprint(Some(expected_peer_fingerprint));
        driver.set_explicit_offered_suites(vec![selected_suite]);
        driver.set_peer_kem_public_keys(peer_kem_public_keys);

        let msg = driver.start().await?;
        let msg_bytes = msg.to_bytes();
        validate_message_a_length(&msg, msg_bytes.len())?;
        info!(
            suite = ?selected_suite,
            bytes = msg_bytes.len(),
            "starting outbound PQC rekey"
        );
        let wrapped = wrap_handshake_padding_p1(&msg_bytes)?;
        self.rekey_driver = Some(driver);
        self.rekey_deadline = Some(Instant::now() + REKEY_DEADLINE);
        Ok(Some(wrapped))
    }

    /// Seal Apple's existing peerDisconnecting control message for the paired key epoch.
    #[cfg(feature = "webrtc")]
    pub(crate) fn encrypt_paired_departure(
        &mut self,
        paired_transcript: &[u8],
    ) -> Result<Option<Vec<u8>>, P2PError> {
        if !self.is_established()
            || self.peer_identity().is_none()
            || self.rekey_in_progress()
            || !self.session_keys().is_some_and(|keys| {
                keys.suite_id.is_pqc() && keys.transcript_hash.as_slice() == paired_transcript
            })
        {
            return Ok(None);
        }
        let notice = serde_json::to_vec(&serde_json::json!({
            "peerDisconnecting": {
                "deviceId": self.local_identity.device_id(),
                "sentAt": super::SwiftDateSeconds::now(),
            }
        }))
        .map_err(|error| P2PError::Protocol(error.to_string()))?;
        self.encrypt_app_payload_for(&notice, AppSecurePacketType::AppControl)
            .map(Some)
    }

    /// Encrypt an application payload into a frame payload.
    ///
    /// The output of this function should be wrapped with the 4-byte length framing at the
    /// transport boundary (see `p2p::framing::encode_frame`).
    pub fn encrypt_app_payload(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, P2PError> {
        if self.application_transport == ApplicationTransport::WebRtc {
            return self.encrypt_app_payload_for(plaintext, AppSecurePacketType::AppControl);
        }
        self.check_rekey_deadline()?;
        if self.rekey_in_progress() {
            return Err(P2PError::RekeyInProgress);
        }
        let (keys, crypto) = self.tcp_transport_key_material()?;
        let sealed = crypto.encrypt(&keys.send_control_key, plaintext, &[])?;
        wrap_traffic_padding_p2(&sealed.to_bytes())
    }

    /// Seal bytes for the exact application subsystem authenticated in SBWC.
    pub fn encrypt_app_payload_for(
        &mut self,
        plaintext: &[u8],
        packet_type: AppSecurePacketType,
    ) -> Result<Vec<u8>, P2PError> {
        if self.application_transport != ApplicationTransport::WebRtc {
            return Err(P2PError::Protocol(
                "SBWC subsystem send requires a WebRTC channel".to_string(),
            ));
        }
        self.check_rekey_deadline()?;
        if self.rekey_in_progress() {
            return Err(P2PError::RekeyInProgress);
        }
        let counter = self
            .app_send_counter
            .next_counter()
            .map_err(|error| P2PError::Protocol(error.to_string()))?;
        let keys = self.transport_keys()?;
        let sealed = seal_app_secure_envelope(
            plaintext,
            keys.app_secure_send_key(),
            &keys.app_secure_binding(),
            packet_type,
            counter,
        )
        .map_err(|error| P2PError::Protocol(error.to_string()))?;
        wrap_traffic_padding_p2(&sealed)
    }

    fn decrypt_tcp_app_payload(&self, ciphertext: &[u8]) -> Result<Vec<u8>, P2PError> {
        let (keys, crypto) = self.tcp_transport_key_material()?;
        let encrypted = crate::crypto::aead::EncryptedData::from_bytes(ciphertext, 12)
            .ok_or_else(|| P2PError::InvalidMessage("invalid TCP encrypted payload".to_string()))?;
        crypto
            .decrypt(&keys.recv_control_key, &encrypted, &[])
            .map_err(P2PError::from)
    }

    fn decrypt_app_payload(&mut self, ciphertext: &[u8]) -> Result<OpenedAppPayload, P2PError> {
        self.decrypt_app_payload_for(ciphertext, &AppSecurePacketType::all())
    }

    fn decrypt_app_payload_for(
        &mut self,
        ciphertext: &[u8],
        allowed: &[AppSecurePacketType],
    ) -> Result<OpenedAppPayload, P2PError> {
        let keys = self.transport_keys()?;
        let opened = open_app_secure_envelope(
            ciphertext,
            keys.app_secure_receive_key(),
            &keys.app_secure_binding(),
            allowed,
        )
        .map_err(|error| P2PError::InvalidMessage(error.to_string()))?;
        // Authenticate before recording a counter: forged headers cannot move
        // the replay window. Only the committed transcript owns this window.
        self.app_replay_window
            .validate_and_record(&opened)
            .map_err(|error| P2PError::InvalidMessage(error.to_string()))?;
        Ok(opened)
    }

    fn tcp_transport_key_material(
        &self,
    ) -> Result<(&SessionKeys, &crate::crypto::CryptoProvider), P2PError> {
        if let Some(tentative) = self.tentative_rekey_transport.as_ref() {
            return Ok((&tentative.keys, &tentative.crypto));
        }
        let keys = self.keys.as_ref().ok_or(P2PError::SessionNotEstablished)?;
        let crypto = self
            .crypto
            .as_ref()
            .ok_or_else(|| P2PError::Protocol("TCP crypto provider missing".to_string()))?;
        Ok((keys, crypto))
    }

    fn transport_keys(&self) -> Result<&SessionKeys, P2PError> {
        if let Some(tentative) = self.tentative_rekey_transport.as_ref() {
            return Ok(&tentative.keys);
        }
        self.keys.as_ref().ok_or(P2PError::SessionNotEstablished)
    }

    fn commit_application_keys(&mut self, keys: SessionKeys) {
        // Call only after Finished verification. A fresh authenticated
        // transcript starts a new counter and bounded set of replay lanes.
        self.crypto = Some(crate::crypto::CryptoProvider::new(keys.suite_id));
        self.keys = Some(keys);
        self.app_send_counter = AppSecureCounter::new();
        self.app_replay_window = AppSecureReplayWindow::new();
    }

    fn fail_after_tentative_rekey(&mut self, error: P2PError) -> P2PError {
        self.rekey_driver = None;
        self.tentative_rekey_transport = None;
        self.rekey_deadline = None;
        // Once traffic has switched epochs, falling back to the previous keys
        // would create split-brain key state. Make the channel unusable so a
        // caller cannot accidentally continue after the terminal error.
        self.keys = None;
        self.crypto = None;
        self.app_replay_window = AppSecureReplayWindow::new();
        P2PError::HandshakeFailed {
            reason: format!("rekey failed after tentative transport key activation: {error}"),
        }
    }

    fn terminalize_active_rekey_error(&mut self, error: P2PError) -> P2PError {
        if self.tentative_rekey_transport.is_some() {
            self.fail_after_tentative_rekey(error)
        } else {
            error
        }
    }

    fn check_rekey_deadline(&mut self) -> Result<(), P2PError> {
        let Some(deadline) = self.rekey_deadline else {
            if self.rekey_driver.is_some() || self.tentative_rekey_transport.is_some() {
                return Err(
                    self.terminalize_active_rekey_error(P2PError::HandshakeFailed {
                        reason: "active rekey has no deadline".to_string(),
                    }),
                );
            }
            return Ok(());
        };
        if Instant::now() < deadline {
            return Ok(());
        }

        let error = P2PError::Timeout {
            stage: "cross-network rekey",
        };
        if self.tentative_rekey_transport.is_some() {
            return Err(self.fail_after_tentative_rekey(error));
        }
        self.rekey_driver = None;
        self.rekey_deadline = None;
        Err(error)
    }

    /// Completed ciphertext from the dedicated video channel. It cannot carry a
    /// handshake or change application subsystem, and shares the committed
    /// session's existing replay window with control-channel remote frames.
    #[cfg(feature = "webrtc")]
    pub(crate) fn push_inbound_screen_payload(
        &mut self,
        ciphertext: &[u8],
    ) -> Result<Vec<CrossNetworkInbound>, P2PError> {
        if self.application_transport != ApplicationTransport::WebRtc || !self.is_established() {
            return Err(P2PError::SessionNotEstablished);
        }
        if ciphertext.is_empty() || ciphertext.len() > DEFAULT_MAX_FRAME_SIZE {
            return Err(P2PError::InvalidMessage(
                "dedicated screen payload exceeds frame bounds".into(),
            ));
        }
        self.check_rekey_deadline()?;
        if self.rekey_in_progress() {
            return Err(self.terminalize_active_rekey_error(P2PError::RekeyInProgress));
        }
        let ciphertext = unwrap_traffic_padding_p2_if_needed(ciphertext)?;
        let opened =
            self.decrypt_app_payload_for(ciphertext, &[AppSecurePacketType::RemoteDesktop])?;
        Ok(vec![CrossNetworkInbound::AppPayload(opened)])
    }

    /// Push an inbound transport chunk (may contain partial frames / multiple frames).
    ///
    /// Returns a sequence of events: outbound frames and/or decrypted app payloads.
    pub async fn push_inbound_chunk(
        &mut self,
        chunk: &[u8],
    ) -> Result<Vec<CrossNetworkInbound>, P2PError> {
        self.check_rekey_deadline()?;
        let frames = match self.decoder.push(chunk) {
            Ok(frames) => frames,
            Err(error) => return Err(self.terminalize_active_rekey_error(error)),
        };
        let mut out = Vec::new();

        for frame in frames {
            // Keep compatibility with raw legacy frames and the older Apple
            // nested SBP2(SBP1(handshake)) form, while treating a recognized
            // envelope with an invalid length as a fatal protocol error.
            let frame = match unwrap_traffic_padding_p2_if_needed(&frame) {
                Ok(frame) => frame,
                Err(error) => return Err(self.terminalize_active_rekey_error(error)),
            };
            let frame = match unwrap_handshake_padding_p1_if_needed(frame) {
                Ok(frame) => frame,
                Err(error) => return Err(self.terminalize_active_rekey_error(error)),
            };

            // Established application traffic must use the authenticated SBWC format.
            if self.keys.is_some() {
                let tcp_payload = if self.application_transport == ApplicationTransport::TcpControl
                {
                    self.decrypt_tcp_app_payload(frame).ok()
                } else {
                    None
                };
                if let Some(payload) = tcp_payload {
                    if self.rekey_in_progress() {
                        let error = P2PError::Protocol("TCP application payload received while rekey Finished verification is pending".to_string());
                        return Err(self.terminalize_active_rekey_error(error));
                    }
                    out.push(CrossNetworkInbound::TcpAppPayload(payload));
                    continue;
                }
                if self.application_transport == ApplicationTransport::WebRtc
                    && frame.starts_with(b"SBWC")
                {
                    if self.rekey_in_progress() {
                        let error = P2PError::Protocol(
                            "application payload received while rekey Finished verification is pending"
                                .to_string(),
                        );
                        return Err(self.terminalize_active_rekey_error(error));
                    }
                    let opened = self
                        .decrypt_app_payload(frame)
                        .map_err(|error| self.terminalize_active_rekey_error(error))?;
                    out.push(CrossNetworkInbound::AppPayload(opened));
                    continue;
                }

                // Established sessions may carry an authenticated rekey handshake.
                // A frame that is neither decryptable application data nor a valid
                // handshake packet is a protocol violation and closes the session.
                let hm = match HandshakeMessage::from_bytes(frame) {
                    Ok(message) => message,
                    Err(_) => {
                        let error = P2PError::InvalidMessage(
                            "established frame is neither app data nor rekey handshake".to_string(),
                        );
                        return Err(self.terminalize_active_rekey_error(error));
                    }
                };
                if let Err(error) = validate_message_a_length(&hm, frame.len()) {
                    return Err(self.terminalize_active_rekey_error(error));
                }
                let message_label = handshake_message_label(&hm);
                info!(
                    message = message_label,
                    bytes = frame.len(),
                    rekey = self.rekey_driver.is_some(),
                    "received post-handshake control frame"
                );

                if matches!(hm, HandshakeMessage::MessageA(_)) {
                    if !self.inbound_rekey_respects_session_suites(&hm) {
                        out.push(CrossNetworkInbound::OutboundFrame(
                            encode_outbound_handshake_message(&HandshakeMessage::Error(
                                HandshakeErrorMessage::unsupported_suite(
                                    "rekey suite is outside the frozen local/session allowlist",
                                ),
                            ))?,
                        ));
                        out.push(CrossNetworkInbound::RekeyRejected(
                            RekeyRejection::PolicyRejected,
                        ));
                        continue;
                    }
                    let (algorithm, expected_fingerprint) = self.inbound_rekey_authority(&hm)?;
                    let Some(expected_fingerprint) = expected_fingerprint else {
                        let rejection =
                            HandshakeMessage::Error(HandshakeErrorMessage::unsupported_suite(
                                "authority migration is not pinned on this device",
                            ));
                        out.push(CrossNetworkInbound::OutboundFrame(
                            encode_outbound_handshake_message(&rejection)?,
                        ));
                        out.push(CrossNetworkInbound::RekeyRejected(
                            RekeyRejection::UnsupportedAuthorityMigration { algorithm },
                        ));
                        continue;
                    };
                    self.ensure_rekey_responder_driver(algorithm, expected_fingerprint)?;
                }

                let use_rekey = self.rekey_driver.is_some();
                if !use_rekey {
                    return Err(P2PError::InvalidMessage(
                        "unexpected post-handshake control frame without an active rekey"
                            .to_string(),
                    ));
                }
                let response = self
                    .rekey_driver
                    .as_mut()
                    .ok_or_else(|| {
                        P2PError::Protocol(
                            "active rekey responder driver is unavailable".to_string(),
                        )
                    })?
                    .process_message(hm)
                    .await;

                let response = match response {
                    Ok(response) => response,
                    Err(err) => {
                        // Rekey failed; clear state and continue receiving on old keys.
                        warn!(
                            message = message_label,
                            rekey = use_rekey,
                            error = %err,
                            "post-handshake control frame rejected"
                        );
                        if self.tentative_rekey_transport.is_some() {
                            return Err(self.fail_after_tentative_rekey(err));
                        }
                        self.rekey_driver = None;
                        self.rekey_deadline = None;
                        match message_label {
                            "error" => out.push(CrossNetworkInbound::RekeyRejected(
                                RekeyRejection::RejectedByPeer,
                            )),
                            "messageA" => {
                                out.push(CrossNetworkInbound::OutboundFrame(
                                    encode_outbound_handshake_message(&HandshakeMessage::Error(
                                        HandshakeErrorMessage::unsupported_suite(
                                            "rekey policy rejected the proposed suite",
                                        ),
                                    ))?,
                                ));
                                out.push(CrossNetworkInbound::RekeyRejected(
                                    RekeyRejection::PolicyRejected,
                                ));
                            }
                            _ => {}
                        }
                        continue;
                    }
                };

                if let Some(response) = response {
                    let driver = self.rekey_driver.as_mut().ok_or_else(|| {
                        P2PError::Protocol("missing active rekey response owner".into())
                    })?;
                    if let Err(error) = queue_handshake_response(driver, response, &mut out) {
                        return Err(self.terminalize_active_rekey_error(error));
                    }
                }

                let rekey_failed = self
                    .rekey_driver
                    .as_ref()
                    .is_some_and(|driver| driver.state().is_failed());
                if rekey_failed {
                    if self.tentative_rekey_transport.is_some() {
                        return Err(self.fail_after_tentative_rekey(P2PError::HandshakeFailed {
                            reason: "rekey driver entered a failed state".to_string(),
                        }));
                    }
                    self.rekey_driver = None;
                    self.rekey_deadline = None;
                    out.push(CrossNetworkInbound::RekeyRejected(
                        RekeyRejection::PolicyRejected,
                    ));
                    continue;
                }

                let rekey_established = self
                    .rekey_driver
                    .as_ref()
                    .is_some_and(|driver| driver.state().is_established());
                let rekey_keys = self
                    .rekey_driver
                    .as_ref()
                    .and_then(|driver| driver.session_keys())
                    .cloned();

                if rekey_established {
                    let Some(keys) = rekey_keys else {
                        let error = P2PError::HandshakeFailed {
                            reason: "established rekey did not produce session keys".to_string(),
                        };
                        return Err(self.terminalize_active_rekey_error(error));
                    };
                    if self
                        .keys
                        .as_ref()
                        .is_some_and(|current| current.transcript_hash == keys.transcript_hash)
                    {
                        let error = P2PError::HandshakeFailed {
                            reason: "rekey did not advance the authenticated transcript"
                                .to_string(),
                        };
                        return Err(self.terminalize_active_rekey_error(error));
                    }
                    if let Some(tentative) = self.tentative_rekey_transport.as_ref()
                        && (tentative.keys.transcript_hash != keys.transcript_hash
                            || tentative.keys.suite_id != keys.suite_id)
                    {
                        let error = P2PError::HandshakeFailed {
                            reason: "rekey key material changed before Finished verification"
                                .to_string(),
                        };
                        return Err(self.fail_after_tentative_rekey(error));
                    }

                    let Some(driver) = self.rekey_driver.take() else {
                        let error = P2PError::HandshakeFailed {
                            reason: "established rekey driver disappeared before commit"
                                .to_string(),
                        };
                        return Err(self.terminalize_active_rekey_error(error));
                    };
                    self.commit_application_keys(keys.clone());
                    self.tentative_rekey_transport = None;
                    self.rekey_deadline = None;
                    self.driver = driver;
                    out.push(CrossNetworkInbound::RekeyCommitted(keys));
                } else if let Some(keys) = rekey_keys {
                    match self.tentative_rekey_transport.as_ref() {
                        Some(tentative)
                            if tentative.keys.transcript_hash == keys.transcript_hash
                                && tentative.keys.suite_id == keys.suite_id => {}
                        Some(_) => {
                            return Err(self.fail_after_tentative_rekey(
                                P2PError::HandshakeFailed {
                                    reason: "tentative rekey key material changed before Finished verification"
                                        .to_string(),
                                },
                            ));
                        }
                        None => {
                            // Apple peers switch the traffic epoch as soon as the
                            // rekey driver derives keys. Keep that transport-only
                            // behavior, but do not expose or persist these keys
                            // before Finished verification succeeds.
                            self.tentative_rekey_transport = Some(TentativeRekeyTransport {
                                crypto: crate::crypto::CryptoProvider::new(keys.suite_id),
                                keys,
                            });
                        }
                    }
                }

                continue;
            }

            // Pre-handshake: strict processing (errors are fatal).
            let hm = HandshakeMessage::from_bytes(frame)?;
            validate_message_a_length(&hm, frame.len())?;
            let response = self.driver.process_message(hm).await?;
            if let Some(response) = response {
                queue_handshake_response(&mut self.driver, response, &mut out)?;
            }

            // If handshake just completed, publish keys.
            if self.driver.state().is_established() {
                let keys = self.driver.session_keys().cloned().ok_or_else(|| {
                    P2PError::Protocol(
                        "established handshake did not publish session keys".to_string(),
                    )
                })?;
                let should_update = self
                    .keys
                    .as_ref()
                    .map(|k| k.transcript_hash != keys.transcript_hash)
                    .unwrap_or(true);
                if should_update {
                    self.commit_application_keys(keys.clone());
                    out.push(CrossNetworkInbound::HandshakeEstablished(keys));
                }
            }
        }

        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::suite::CryptoSuiteId;
    use crate::p2p::framing::encode_frame;
    use crate::p2p::types::HandshakePolicy;

    fn make_identity(id: &str) -> LocalIdentity {
        // Keep suites minimal for test speed.
        LocalIdentity::generate(id.to_string(), &[CryptoSuiteId::X25519Aes256GcmEd25519]).unwrap()
    }

    fn make_hybrid_identity(id: &str) -> LocalIdentity {
        LocalIdentity::generate(
            id.to_string(),
            &[
                CryptoSuiteId::X25519Aes256GcmEd25519,
                CryptoSuiteId::MlKem768Aes256GcmMlDsa65,
            ],
        )
        .unwrap()
    }

    fn authoritative_fingerprint(
        identity: &LocalIdentity,
        algorithm: SignatureAlgorithm,
    ) -> String {
        let public_key = identity
            .signing_public_key(algorithm)
            .expect("peer signing public key");
        crate::crypto::signature::compute_authoritative_public_key_fingerprint(
            algorithm, public_key,
        )
    }

    fn pin_rekey_authority(
        channel: &mut CrossNetworkChannel,
        peer_identity: &LocalIdentity,
        algorithm: SignatureAlgorithm,
    ) {
        let peer_device_id = peer_identity.device_id.clone();
        let fingerprint = authoritative_fingerprint(peer_identity, algorithm);
        channel.set_peer_device_id(Some(peer_device_id.clone()));
        channel.set_rekey_authority_resolver(Arc::new(move |device_id, requested_algorithm| {
            Ok(
                (device_id == peer_device_id && requested_algorithm == algorithm)
                    .then(|| fingerprint.clone()),
            )
        }));
    }

    async fn establish_pair(
        initiator_identity: LocalIdentity,
        responder_identity: LocalIdentity,
        policy: HandshakePolicy,
    ) -> (CrossNetworkChannel, CrossNetworkChannel) {
        establish_pair_with_exact_suites(initiator_identity, responder_identity, policy, None).await
    }

    async fn establish_pair_with_exact_suites(
        initiator_identity: LocalIdentity,
        responder_identity: LocalIdentity,
        policy: HandshakePolicy,
        exact_offered_suites: Option<Vec<CryptoSuiteId>>,
    ) -> (CrossNetworkChannel, CrossNetworkChannel) {
        establish_pair_with_local_policy(
            initiator_identity,
            responder_identity,
            policy,
            LocalCryptoSuitePolicy::from_handshake_policy(policy),
            exact_offered_suites,
        )
        .await
    }

    async fn establish_pair_with_local_policy(
        initiator_identity: LocalIdentity,
        responder_identity: LocalIdentity,
        policy: HandshakePolicy,
        local_crypto_suite_policy: LocalCryptoSuitePolicy,
        exact_offered_suites: Option<Vec<CryptoSuiteId>>,
    ) -> (CrossNetworkChannel, CrossNetworkChannel) {
        let initiator_device_id = initiator_identity.device_id.clone();
        let responder_device_id = responder_identity.device_id.clone();
        let mut initiator = CrossNetworkChannel::new_initiator_with_crypto_policy(
            initiator_identity,
            policy,
            local_crypto_suite_policy,
        )
        .expect("test clock must be after the Unix epoch");
        if let Some(suites) = exact_offered_suites {
            initiator
                .set_exact_session_suites(suites)
                .expect("valid exact test suites");
        }
        if policy.require_pqc {
            // A first PQC handshake requires the real KEM public keys from the peer's JOIN.
            initiator.set_peer_kem_public_keys(responder_identity.kem_public_key_map());
        }
        let mut responder = CrossNetworkChannel::new_responder_with_crypto_policy(
            responder_identity,
            policy,
            local_crypto_suite_policy,
        )
        .expect("test clock must be after the Unix epoch");
        initiator.set_peer_device_id(Some(responder_device_id));
        responder.set_peer_device_id(Some(initiator_device_id));
        let message_a = initiator.start_handshake().await.unwrap();
        let mut to_initiator = responder
            .push_inbound_chunk(&encode_frame(&message_a).unwrap())
            .await
            .unwrap()
            .into_iter()
            .filter_map(|event| match event {
                CrossNetworkInbound::OutboundFrame(bytes) => Some(bytes),
                _ => None,
            })
            .collect::<Vec<_>>();

        for _ in 0..10 {
            let Some(frame) = to_initiator.pop() else {
                break;
            };
            let initiator_events = initiator
                .push_inbound_chunk(&encode_frame(&frame).unwrap())
                .await
                .unwrap();
            for event in initiator_events {
                if let CrossNetworkInbound::OutboundFrame(bytes) = event {
                    let responder_events = responder
                        .push_inbound_chunk(&encode_frame(&bytes).unwrap())
                        .await
                        .unwrap();
                    to_initiator.extend(responder_events.into_iter().filter_map(
                        |event| match event {
                            CrossNetworkInbound::OutboundFrame(bytes) => Some(bytes),
                            _ => None,
                        },
                    ));
                }
            }
            if initiator.is_established() && responder.is_established() {
                break;
            }
        }

        assert!(initiator.is_established());
        assert!(responder.is_established());
        (initiator, responder)
    }

    #[tokio::test]
    async fn exact_classic_suites_restrict_a_hybrid_identity_for_one_session_only() {
        let initiator_identity = make_hybrid_identity("exact-classic-init");
        let responder_identity = make_hybrid_identity("exact-classic-resp");
        let persisted_suites = initiator_identity.supported_suites().to_vec();
        assert!(persisted_suites.iter().any(|suite| suite.is_pqc()));

        let (mut initiator, mut responder) = establish_pair_with_exact_suites(
            initiator_identity.clone(),
            responder_identity.clone(),
            HandshakePolicy::default_policy(),
            Some(vec![CryptoSuiteId::X25519Aes256GcmEd25519]),
        )
        .await;

        assert_eq!(
            initiator.session_keys().unwrap().suite_id,
            CryptoSuiteId::X25519Aes256GcmEd25519
        );
        assert_eq!(
            responder.session_keys().unwrap().suite_id,
            CryptoSuiteId::X25519Aes256GcmEd25519
        );
        assert_eq!(initiator_identity.supported_suites(), persisted_suites);
        assert!(initiator_identity.supports_suite(CryptoSuiteId::MlKem768Aes256GcmMlDsa65));

        let committed_before_rekey = initiator.session_keys().unwrap().clone();
        let outbound_error = initiator
            .start_outbound_pqc_rekey(
                Some(responder_identity.device_id.clone()),
                responder_identity.kem_public_key_map(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            outbound_error,
            P2PError::TrustPolicyViolation(message)
                if message.contains("exact session suite allowlist")
        ));
        assert!(!initiator.rekey_in_progress());

        pin_rekey_authority(
            &mut initiator,
            &responder_identity,
            SignatureAlgorithm::MlDsa65,
        );
        let mut pqc_rekey_initiator =
            CrossNetworkChannel::new_initiator(responder_identity, HandshakePolicy::strict_pqc())
                .unwrap();
        pqc_rekey_initiator.set_peer_device_id(Some(initiator_identity.device_id.clone()));
        pqc_rekey_initiator.set_peer_kem_public_keys(initiator_identity.kem_public_key_map());
        let pqc_message_a = pqc_rekey_initiator.start_handshake().await.unwrap();
        let inbound_events = initiator
            .push_inbound_chunk(&encode_frame(&pqc_message_a).unwrap())
            .await
            .unwrap();
        assert!(inbound_events.iter().any(|event| matches!(
            event,
            CrossNetworkInbound::RekeyRejected(RekeyRejection::PolicyRejected)
        )));
        assert!(
            inbound_events
                .iter()
                .any(|event| matches!(event, CrossNetworkInbound::OutboundFrame(_)))
        );
        assert!(!initiator.rekey_in_progress());
        let committed_after_rekey = initiator.session_keys().unwrap();
        assert_eq!(
            committed_after_rekey.suite_id,
            committed_before_rekey.suite_id
        );
        assert_eq!(committed_after_rekey.epoch, committed_before_rekey.epoch);
        assert_eq!(
            committed_after_rekey.transcript_hash,
            committed_before_rekey.transcript_hash
        );
        let sealed = initiator
            .encrypt_app_payload(b"classic session remains usable")
            .unwrap();
        let application_events = responder
            .push_inbound_chunk(&encode_frame(&sealed).unwrap())
            .await
            .unwrap();
        assert!(application_events.into_iter().any(|event| matches!(
            event,
            CrossNetworkInbound::AppPayload(payload)
                if payload.payload == b"classic session remains usable"
        )));
        assert!(
            initiator
                .set_exact_session_suites(vec![CryptoSuiteId::X25519Aes256GcmEd25519,])
                .is_err(),
            "an established session must reject late suite replacement"
        );
    }

    #[cfg(feature = "webrtc")]
    #[tokio::test]
    async fn current_join_freezes_the_exact_wire_offer_without_expanding_key_aliases() {
        let ml = CryptoSuiteId::MlKem768Aes256GcmMlDsa65;
        let fs = CryptoSuiteId::MlKem768FsCompatAes256GcmMlDsa65;
        let alice = LocalIdentity::generate(uuid::Uuid::new_v4().to_string(), &[ml, fs]).unwrap();
        let bob = LocalIdentity::generate(uuid::Uuid::new_v4().to_string(), &[ml, fs]).unwrap();
        let keys = bob.kem_public_key_map();
        let new_channel = || {
            CrossNetworkChannel::new_initiator_with_crypto_policy(
                alice.clone(),
                HandshakePolicy::strict_pqc(),
                LocalCryptoSuitePolicy::from_handshake_policy(HandshakePolicy::strict_pqc()),
            )
            .unwrap()
        };
        for chosen in [ml, fs] {
            let mut channel = new_channel();
            channel.set_peer_device_id(Some(bob.device_id().to_owned()));
            channel.set_exact_session_suites(vec![ml, fs]).unwrap();
            channel
                .install_current_join(HashMap::from([(chosen, keys[&chosen].clone())]))
                .unwrap();
            let frame = channel.start_handshake().await.unwrap();
            let raw = unwrap_handshake_padding_p1_if_needed(&frame).unwrap();
            let HandshakeMessage::MessageA(a) = HandshakeMessage::from_bytes(raw).unwrap() else {
                panic!("missing room offer")
            };
            assert_eq!(a.supported_suites, [chosen.wire_id()]);
            assert_eq!(a.key_shares.len(), 1);
            assert_eq!(a.key_shares[0].suite_id, chosen.wire_id());
            assert!(channel.install_current_join(keys.clone()).is_err());
        }
        let mut strict = new_channel();
        strict.set_exact_session_suites(vec![fs]).unwrap();
        assert!(matches!(
            strict.install_current_join(HashMap::from([(ml, keys[&ml].clone())])),
            Err(P2PError::NoCommonSuite)
        ));
    }

    #[tokio::test]
    #[cfg(feature = "webrtc")]
    async fn paired_departure_is_encrypted_for_only_the_current_pqc_session() {
        let alice = make_hybrid_identity("departure-linux-sender");
        let bob = make_hybrid_identity("departure-mac-receiver");
        let (mut sender, mut receiver) =
            establish_pair(alice.clone(), bob.clone(), HandshakePolicy::strict_pqc()).await;
        let epoch = sender.session_keys().unwrap().transcript_hash.clone();
        let (mut replacement, _) = establish_pair(alice, bob, HandshakePolicy::strict_pqc()).await;
        assert!(
            replacement
                .encrypt_paired_departure(&epoch)
                .unwrap()
                .is_none()
        );
        let ciphertext = sender.encrypt_paired_departure(&epoch).unwrap().unwrap();
        let frame = encode_frame(&ciphertext).unwrap();
        let messages = receiver.push_inbound_chunk(&frame).await.unwrap();
        let [CrossNetworkInbound::AppPayload(opened)] = messages.as_slice() else {
            panic!("expected one authenticated control payload");
        };
        assert_eq!(opened.packet_type, AppSecurePacketType::AppControl);
        let wire: serde_json::Value = serde_json::from_slice(&opened.payload).unwrap();
        assert_eq!(
            wire["peerDisconnecting"]["deviceId"],
            "departure-linux-sender"
        );
        assert!(wire["peerDisconnecting"]["sentAt"].is_number());
        assert!(receiver.push_inbound_chunk(&frame).await.is_err());
        let (mut classic, _) = establish_pair(
            make_identity("classic-leave-source"),
            make_identity("classic-leave-target"),
            HandshakePolicy::default(),
        )
        .await;
        let epoch = classic.session_keys().unwrap().transcript_hash.clone();
        assert!(classic.encrypt_paired_departure(&epoch).unwrap().is_none());
    }

    #[tokio::test]
    async fn explicit_classic_policy_blocks_pqc_capabilities_and_rekeys_without_exact_allowlist() {
        let initiator_identity = make_hybrid_identity("local-classic-init");
        let responder_identity = make_hybrid_identity("local-classic-resp");
        let classic_wire = HandshakePolicy {
            require_pqc: false,
            allow_classic_fallback: false,
            minimum_tier: crate::p2p::CryptoTier::Classic,
            require_secure_enclave_pop: false,
        };
        let (mut initiator, mut responder) = establish_pair_with_local_policy(
            initiator_identity.clone(),
            responder_identity.clone(),
            classic_wire,
            LocalCryptoSuitePolicy::ClassicOnly,
            None,
        )
        .await;

        assert!(initiator.advertised_pqc_kem_public_keys().is_empty());
        assert!(responder.advertised_pqc_kem_public_keys().is_empty());
        assert_eq!(
            initiator.session_keys().unwrap().suite_id,
            CryptoSuiteId::X25519Aes256GcmEd25519
        );

        let outbound_error = initiator
            .start_outbound_pqc_rekey(
                Some(responder_identity.device_id.clone()),
                responder_identity.kem_public_key_map(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            outbound_error,
            P2PError::TrustPolicyViolation(message)
                if message.contains("frozen local suite policy")
        ));
        assert!(!initiator.rekey_in_progress());

        let mut pqc_rekey = CrossNetworkChannel::new_initiator_with_crypto_policy(
            initiator_identity.clone(),
            HandshakePolicy::strict_pqc(),
            LocalCryptoSuitePolicy::PqcRequired {
                preference: crate::p2p::PqcSuitePreference::HybridFirst,
            },
        )
        .unwrap();
        pqc_rekey.set_peer_device_id(Some(responder_identity.device_id.clone()));
        pqc_rekey.set_peer_kem_public_keys(responder_identity.kem_public_key_map());
        let message_a = pqc_rekey.start_handshake().await.unwrap();
        let events = responder
            .push_inbound_chunk(&encode_frame(&message_a).unwrap())
            .await
            .unwrap();
        assert!(events.iter().any(|event| matches!(
            event,
            CrossNetworkInbound::RekeyRejected(RekeyRejection::PolicyRejected)
        )));
        assert!(!responder.rekey_in_progress());
        assert_eq!(
            responder.session_keys().unwrap().suite_id,
            CryptoSuiteId::X25519Aes256GcmEd25519
        );
    }

    #[test]
    fn exact_initial_suites_reject_empty_duplicate_and_unsupported_lists() {
        let identity = make_hybrid_identity("exact-suite-validation");
        let mut channel =
            CrossNetworkChannel::new_initiator(identity, HandshakePolicy::default_policy())
                .unwrap();
        assert!(channel.set_exact_session_suites(Vec::new()).is_err());
        assert!(
            channel
                .set_exact_session_suites(vec![
                    CryptoSuiteId::X25519Aes256GcmEd25519,
                    CryptoSuiteId::X25519Aes256GcmEd25519,
                ])
                .is_err()
        );
        assert!(
            channel
                .set_exact_session_suites(
                    vec![CryptoSuiteId::QPeriaptContextBoundAes256GcmMlDsa65,]
                )
                .is_err()
        );

        let peer_identity = make_hybrid_identity("exact-suite-peer-keys");
        channel.set_peer_kem_public_keys(peer_identity.kem_public_key_map());
        channel
            .set_exact_session_suites(CryptoSuiteId::classic().to_vec())
            .unwrap();
        assert!(
            channel
                .peer_kem_public_keys
                .keys()
                .all(|suite| CryptoSuiteId::classic().contains(suite))
        );
        assert!(
            channel
                .set_exact_session_suites(CryptoSuiteId::classic().to_vec())
                .is_err(),
            "the frozen session allowlist must not be replaced"
        );

        let responder_identity = make_hybrid_identity("exact-suite-responder");
        let mut responder = CrossNetworkChannel::new_responder(
            responder_identity,
            HandshakePolicy::default_policy(),
        )
        .unwrap();
        assert!(
            responder
                .set_exact_session_suites(CryptoSuiteId::classic().to_vec())
                .is_ok()
        );
        assert!(responder.advertised_pqc_kem_public_keys().is_empty());
        assert!(
            responder
                .driver
                .ordered_locally_allowed_suites()
                .iter()
                .all(|suite| CryptoSuiteId::classic().contains(suite))
        );
    }

    #[test]
    fn outbound_rekey_selection_skips_peer_suites_outside_runtime_local_intersection() {
        let peer_keys = HashMap::from([
            (CryptoSuiteId::XWingAes256GcmMlDsa65, vec![1]),
            (CryptoSuiteId::MlKem768Aes256GcmMlDsa65, vec![2]),
        ]);
        let allowed = [
            CryptoSuiteId::MlKem768Aes256GcmMlDsa65,
            CryptoSuiteId::X25519Aes256GcmEd25519,
        ];
        assert_eq!(
            select_outbound_rekey_suite(&peer_keys, &allowed),
            Some((CryptoSuiteId::MlKem768Aes256GcmMlDsa65, vec![2]))
        );
    }

    async fn drive_responder_rekey_to_waiting_finished(
        responder: &mut CrossNetworkChannel,
        rekey_initiator_identity: LocalIdentity,
        rekey_responder_identity: &LocalIdentity,
    ) -> (CrossNetworkChannel, Vec<u8>) {
        pin_rekey_authority(
            responder,
            &rekey_initiator_identity,
            SignatureAlgorithm::MlDsa65,
        );
        let mut rekey_initiator = CrossNetworkChannel::new_initiator(
            rekey_initiator_identity,
            HandshakePolicy::strict_pqc(),
        )
        .expect("test clock must be after the Unix epoch");
        rekey_initiator.set_peer_device_id(Some(rekey_responder_identity.device_id.clone()));
        rekey_initiator.set_expected_peer_fingerprint(Some(authoritative_fingerprint(
            rekey_responder_identity,
            SignatureAlgorithm::MlDsa65,
        )));
        rekey_initiator.set_peer_kem_public_keys(rekey_responder_identity.kem_public_key_map());
        let message_a = rekey_initiator.start_handshake().await.unwrap();
        let responder_events = responder
            .push_inbound_chunk(&encode_frame(&message_a).unwrap())
            .await
            .unwrap();
        let mut message_b = None;
        for event in responder_events {
            match event {
                CrossNetworkInbound::OutboundFrame(bytes) => {
                    let packet = HandshakeMessage::from_bytes(
                        unwrap_handshake_padding_p1_if_needed(&bytes).unwrap(),
                    )
                    .unwrap();
                    match packet {
                        HandshakeMessage::MessageB(_) => {
                            assert!(message_b.replace(bytes).is_none());
                        }
                        HandshakeMessage::Finished(finished) => {
                            assert!(message_b.is_some());
                            assert_eq!(
                                finished.direction,
                                crate::p2p::messages::FinishedDirection::ResponderToInitiator
                            );
                        }
                        _ => panic!("unexpected responder rekey message"),
                    }
                }
                CrossNetworkInbound::HandshakeEstablished(_)
                | CrossNetworkInbound::RekeyCommitted(_) => {
                    panic!("responder published keys before Finished verification")
                }
                CrossNetworkInbound::AppPayload(_) | CrossNetworkInbound::TcpAppPayload(_) => {
                    panic!("rekey MessageA was misclassified as application data")
                }
                CrossNetworkInbound::RekeyRejected(reason) => {
                    panic!("pinned rekey was rejected: {reason:?}")
                }
            }
        }
        assert!(responder.tentative_rekey_transport.is_some());

        let initiator_events = rekey_initiator
            .push_inbound_chunk(&encode_frame(&message_b.expect("rekey MessageB")).unwrap())
            .await
            .unwrap();
        let finished = initiator_events
            .into_iter()
            .find_map(|event| match event {
                CrossNetworkInbound::OutboundFrame(bytes) => Some(bytes),
                _ => None,
            })
            .expect("initiator Finished");
        (rekey_initiator, finished)
    }

    #[test]
    fn sbp_fixed_vectors_and_roundtrips_match_the_wire_contract() {
        let payload = b"abc";
        let expected_p1 = b"SBP1\0\0\0\x03abc";
        let expected_p2 = b"SBP2\0\0\0\x03abc";

        let wrapped_p1 = wrap_handshake_padding_p1(payload).unwrap();
        let wrapped_p2 = wrap_traffic_padding_p2(payload).unwrap();
        assert_eq!(wrapped_p1, expected_p1);
        assert_eq!(wrapped_p2, expected_p2);
        assert_eq!(
            unwrap_handshake_padding_p1_if_needed(&wrapped_p1).unwrap(),
            payload
        );
        assert_eq!(
            unwrap_traffic_padding_p2_if_needed(&wrapped_p2).unwrap(),
            payload
        );

        let mut apple_style_padded = wrapped_p2;
        apple_style_padded.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
        assert_eq!(
            unwrap_traffic_padding_p2_if_needed(&apple_style_padded).unwrap(),
            payload
        );
    }

    #[test]
    fn sbp_unwrap_preserves_unmarked_frames() {
        let raw = b"legacy raw payload";
        assert_eq!(unwrap_handshake_padding_p1_if_needed(raw).unwrap(), raw);
        assert_eq!(unwrap_traffic_padding_p2_if_needed(raw).unwrap(), raw);
    }

    #[test]
    fn sbp_unwrap_rejects_truncated_headers_and_invalid_lengths() {
        for (input, expected_label) in [
            (b"SBP1".as_slice(), "SBP1"),
            (b"SBP2\0\0\0".as_slice(), "SBP2"),
        ] {
            let result = if expected_label == "SBP1" {
                unwrap_handshake_padding_p1_if_needed(input)
            } else {
                unwrap_traffic_padding_p2_if_needed(input)
            };
            assert!(
                matches!(result, Err(P2PError::InvalidMessage(message)) if message.contains(expected_label) && message.contains("truncated"))
            );
        }

        let invalid_p1 = b"SBP1\0\0\0\x04abc";
        let invalid_p2 = b"SBP2\0\0\0\x04abc";
        assert!(matches!(
            unwrap_handshake_padding_p1_if_needed(invalid_p1),
            Err(P2PError::InvalidMessage(message)) if message.contains("only 3 are available")
        ));
        assert!(matches!(
            unwrap_traffic_padding_p2_if_needed(invalid_p2),
            Err(P2PError::InvalidMessage(message)) if message.contains("only 3 are available")
        ));
    }

    #[tokio::test]
    async fn webrtc_responder_sends_server_finished_after_b_without_admitting_application_data() {
        verify_responder_finished_order(ApplicationTransport::WebRtc).await;
    }

    #[tokio::test]
    async fn tcp_and_usb_main_send_server_finished_after_b_before_waiting_for_client_proof() {
        verify_responder_finished_order(ApplicationTransport::TcpControl).await;
    }

    async fn verify_responder_finished_order(transport: ApplicationTransport) {
        let policy = HandshakePolicy::default();
        let mut a = CrossNetworkChannel::new_initiator(
            make_identity("initiator-awaits-server-proof"),
            policy,
        )
        .unwrap();
        let mut b = CrossNetworkChannel::new_responder(
            make_identity("responder-sends-server-proof"),
            policy,
        )
        .unwrap();
        a.application_transport = transport;
        b.application_transport = transport;
        let request = a.start_handshake().await.unwrap();
        let response = b
            .push_inbound_chunk(&encode_frame(&request).unwrap())
            .await
            .unwrap();
        let [
            CrossNetworkInbound::OutboundFrame(message_b),
            CrossNetworkInbound::OutboundFrame(server_finished),
        ] = response.as_slice()
        else {
            panic!("responder must deliver MessageB and Finished in order")
        };
        let decode = |bytes: &[u8]| {
            HandshakeMessage::from_bytes(unwrap_handshake_padding_p1_if_needed(bytes).unwrap())
                .unwrap()
        };
        assert!(matches!(decode(message_b), HandshakeMessage::MessageB(_)));
        assert!(
            matches!(decode(server_finished),HandshakeMessage::Finished(f) if f.direction==crate::p2p::messages::FinishedDirection::ResponderToInitiator)
        );
        assert!(!b.is_established());
        assert!(b.session_keys().is_none());
        let client = a
            .push_inbound_chunk(&encode_frame(message_b).unwrap())
            .await
            .unwrap();
        let [CrossNetworkInbound::OutboundFrame(client_finished)] = client.as_slice() else {
            panic!("expected the client Finished")
        };
        assert!(!a.is_established());
        assert!(
            a.push_inbound_chunk(&encode_frame(server_finished).unwrap())
                .await
                .unwrap()
                .iter()
                .any(|ev| matches!(ev, CrossNetworkInbound::HandshakeEstablished(_)))
        );
        assert!(!b.is_established());
        let terminal = b
            .push_inbound_chunk(&encode_frame(client_finished).unwrap())
            .await
            .unwrap();
        assert!(
            matches!(
                terminal.as_slice(),
                [CrossNetworkInbound::HandshakeEstablished(_)]
            ),
            "no duplicate server Finished after confirmation"
        );
    }

    #[tokio::test]
    async fn cross_network_framing_handshake_and_app_crypto_roundtrip() {
        let policy = HandshakePolicy::default();

        let mut initiator =
            CrossNetworkChannel::new_initiator(make_identity("classic-initiator-01"), policy)
                .expect("test clock must be after the Unix epoch");
        let mut responder =
            CrossNetworkChannel::new_responder(make_identity("classic-responder-01"), policy)
                .expect("test clock must be after the Unix epoch");

        // Start handshake (initiator -> responder)
        let msg_a = initiator.start_handshake().await.unwrap();
        assert!(msg_a.starts_with(HANDSHAKE_PADDING_MAGIC_P1));
        let framed_a = encode_frame(&msg_a).unwrap();
        let out = responder.push_inbound_chunk(&framed_a).await.unwrap();

        // responder should respond with at least one handshake frame
        let mut pending_to_initiator: Vec<Vec<u8>> = out
            .into_iter()
            .filter_map(|e| match e {
                CrossNetworkInbound::OutboundFrame(b) => Some(b),
                _ => None,
            })
            .collect();
        assert!(!pending_to_initiator.is_empty());
        assert!(
            pending_to_initiator
                .iter()
                .all(|frame| frame.starts_with(HANDSHAKE_PADDING_MAGIC_P1))
        );

        // drive handshake until initiator reports established
        let mut established = false;
        for _ in 0..10 {
            if pending_to_initiator.is_empty() {
                break;
            }
            let frame = pending_to_initiator.remove(0);
            let framed = encode_frame(&frame).unwrap();
            let out_i = initiator.push_inbound_chunk(&framed).await.unwrap();
            for e in out_i {
                match e {
                    CrossNetworkInbound::OutboundFrame(b) => {
                        let framed = encode_frame(&b).unwrap();
                        let out_r = responder.push_inbound_chunk(&framed).await.unwrap();
                        for er in out_r {
                            match er {
                                CrossNetworkInbound::OutboundFrame(bb) => {
                                    pending_to_initiator.push(bb);
                                }
                                CrossNetworkInbound::HandshakeEstablished(_) => {
                                    // responder established
                                }
                                _ => {}
                            }
                        }
                    }
                    CrossNetworkInbound::HandshakeEstablished(_) => {
                        established = true;
                    }
                    _ => {}
                }
            }
            if established {
                break;
            }
        }

        assert!(initiator.is_established());
        assert!(responder.is_established());

        // App payload encryption (initiator -> responder)
        let plaintext = b"hello over webrtc-like channel";
        let sealed = initiator.encrypt_app_payload(plaintext).unwrap();
        assert!(sealed.starts_with(TRAFFIC_PADDING_MAGIC_P2));
        let framed = encode_frame(&sealed).unwrap();
        let out_r = responder.push_inbound_chunk(&framed).await.unwrap();
        let mut got = None;
        for e in out_r {
            if let CrossNetworkInbound::AppPayload(p) = e {
                got = Some(p.payload);
            }
        }
        assert_eq!(got.unwrap(), plaintext);
    }

    #[tokio::test]
    async fn cross_network_accepts_rekey_message_a_after_established() {
        let policy = HandshakePolicy::default();
        let init_identity = make_hybrid_identity("hybrid-initiator-01");
        let resp_identity = make_hybrid_identity("hybrid-responder-01");

        let (mut original_initiator, mut responder) =
            establish_pair(init_identity.clone(), resp_identity.clone(), policy).await;
        let old_packet = original_initiator
            .encrypt_app_payload(b"before rekey")
            .unwrap();
        responder
            .push_inbound_chunk(&encode_frame(&old_packet).unwrap())
            .await
            .unwrap();

        let before = responder.session_keys().unwrap().transcript_hash.clone();

        // Simulate macOS strict-PQC bootstrap: peer sends a fresh MessageA on an already established channel.
        pin_rekey_authority(&mut responder, &init_identity, SignatureAlgorithm::MlDsa65);
        let mut rekey_initiator =
            CrossNetworkChannel::new_initiator(init_identity, HandshakePolicy::strict_pqc())
                .expect("test clock must be after the Unix epoch");
        rekey_initiator.set_peer_device_id(Some(resp_identity.device_id.clone()));
        rekey_initiator.set_expected_peer_fingerprint(Some(authoritative_fingerprint(
            &resp_identity,
            SignatureAlgorithm::MlDsa65,
        )));
        rekey_initiator.set_peer_kem_public_keys(resp_identity.kem_public_key_map());
        let msg_a2 = rekey_initiator.start_handshake().await.unwrap();
        let mut pending_to_responder = vec![msg_a2];

        let mut rekey_commit_count = 0;
        for _ in 0..20 {
            if pending_to_responder.is_empty() {
                break;
            }

            // deliver to responder (already established)
            let frame = pending_to_responder.remove(0);
            let framed = encode_frame(&frame).unwrap();
            let out_r = responder.push_inbound_chunk(&framed).await.unwrap();
            if responder.tentative_rekey_transport.is_some() {
                assert_eq!(
                    responder.session_keys().unwrap().transcript_hash.as_slice(),
                    before.as_slice(),
                    "tentative transport keys must not replace committed session keys"
                );
            }

            let mut pending_to_rekey_initiator: Vec<Vec<u8>> = Vec::new();
            for e in out_r {
                match e {
                    CrossNetworkInbound::OutboundFrame(b) => pending_to_rekey_initiator.push(b),
                    CrossNetworkInbound::RekeyCommitted(_) => rekey_commit_count += 1,
                    _ => {}
                }
            }

            // deliver responder replies to rekey initiator
            for frame in pending_to_rekey_initiator {
                let framed = encode_frame(&frame).unwrap();
                let out_i = rekey_initiator.push_inbound_chunk(&framed).await.unwrap();
                for e in out_i {
                    if let CrossNetworkInbound::OutboundFrame(b) = e {
                        pending_to_responder.push(b);
                    }
                }
            }

            if rekey_commit_count == 1 && rekey_initiator.is_established() {
                break;
            }
        }

        assert_eq!(rekey_commit_count, 1);
        assert!(rekey_initiator.is_established());

        let after = responder.session_keys().unwrap().transcript_hash.clone();
        assert_ne!(before, after);

        // Validate that application encryption still works with the newly negotiated keys.
        let plaintext = b"hello after rekey";
        let sealed = rekey_initiator.encrypt_app_payload(plaintext).unwrap();
        let framed = encode_frame(&sealed).unwrap();
        let out_r = responder.push_inbound_chunk(&framed).await.unwrap();
        let mut got = None;
        for e in out_r {
            if let CrossNetworkInbound::AppPayload(p) = e {
                got = Some(p.payload);
            }
        }
        assert_eq!(got.unwrap(), plaintext);
        assert!(
            responder
                .push_inbound_chunk(&encode_frame(&old_packet).unwrap())
                .await
                .is_err(),
            "a packet from the previous transcript must remain inadmissible after replay state resets"
        );
    }

    #[tokio::test]
    async fn invalid_rekey_finished_is_terminal_without_publishing_tentative_keys() {
        let policy = HandshakePolicy::default();
        let initiator_identity = make_hybrid_identity("invalid-finished-initiator");
        let responder_identity = make_hybrid_identity("invalid-finished-responder");
        let (_, mut responder) = establish_pair(
            initiator_identity.clone(),
            responder_identity.clone(),
            policy,
        )
        .await;
        let committed_transcript = responder
            .session_keys()
            .expect("bootstrap keys")
            .transcript_hash
            .clone();

        let (_rekey_initiator, mut finished) = drive_responder_rekey_to_waiting_finished(
            &mut responder,
            initiator_identity,
            &responder_identity,
        )
        .await;
        assert_eq!(
            responder
                .session_keys()
                .expect("committed bootstrap keys")
                .transcript_hash,
            committed_transcript
        );

        let last = finished.last_mut().expect("non-empty Finished frame");
        *last ^= 0x01;
        let error = responder
            .push_inbound_chunk(&encode_frame(&finished).unwrap())
            .await
            .unwrap_err();
        assert!(matches!(error, P2PError::HandshakeFailed { ref reason }
                if reason.contains("rekey failed after tentative transport key activation")
                    && reason.contains("Finished verification failed")));
        assert!(
            responder.session_keys().is_none(),
            "terminal rekey failure must not fall back to bootstrap keys"
        );
        assert!(responder.tentative_rekey_transport.is_none());
        assert!(responder.rekey_driver.is_none());
    }

    #[tokio::test]
    async fn stalled_tentative_rekey_times_out_before_application_send() {
        let policy = HandshakePolicy::default();
        let initiator_identity = make_hybrid_identity("stalled-rekey-initiator");
        let responder_identity = make_hybrid_identity("stalled-rekey-responder");
        let (_, mut responder) = establish_pair(
            initiator_identity.clone(),
            responder_identity.clone(),
            policy,
        )
        .await;
        let (_rekey_initiator, _finished) = drive_responder_rekey_to_waiting_finished(
            &mut responder,
            initiator_identity,
            &responder_identity,
        )
        .await;
        responder.rekey_deadline = Some(Instant::now() - Duration::from_secs(1));

        let error = responder.encrypt_app_payload(b"heartbeat").unwrap_err();
        assert!(matches!(error, P2PError::HandshakeFailed { ref reason }
                if reason.contains("rekey failed after tentative transport key activation")
                    && reason.contains("cross-network rekey")));
        assert!(responder.session_keys().is_none());
        assert!(responder.tentative_rekey_transport.is_none());
        assert!(responder.rekey_driver.is_none());
    }

    #[tokio::test]
    async fn application_traffic_is_not_exposed_before_rekey_finished() {
        let policy = HandshakePolicy::default();
        let initiator_identity = make_hybrid_identity("early-app-initiator");
        let responder_identity = make_hybrid_identity("early-app-responder");
        let (_, mut responder) = establish_pair(
            initiator_identity.clone(),
            responder_identity.clone(),
            policy,
        )
        .await;
        let committed_transcript = responder
            .session_keys()
            .expect("bootstrap keys")
            .transcript_hash
            .clone();
        let (rekey_initiator, _finished) = drive_responder_rekey_to_waiting_finished(
            &mut responder,
            initiator_identity,
            &responder_identity,
        )
        .await;

        assert!(matches!(
            responder.encrypt_app_payload(b"blocked outbound application data"),
            Err(P2PError::RekeyInProgress)
        ));
        assert_eq!(
            responder
                .session_keys()
                .expect("bootstrap keys stay committed")
                .transcript_hash,
            committed_transcript
        );

        let tentative_keys = rekey_initiator
            .driver
            .session_keys()
            .expect("initiator derived tentative keys");
        let sealed = seal_app_secure_envelope(
            b"early inbound application data",
            tentative_keys.app_secure_send_key(),
            &tentative_keys.app_secure_binding(),
            AppSecurePacketType::AppControl,
            1,
        )
        .unwrap();
        let early_payload = wrap_traffic_padding_p2(&sealed).unwrap();
        let error = responder
            .push_inbound_chunk(&encode_frame(&early_payload).unwrap())
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            P2PError::HandshakeFailed { ref reason }
                if reason.contains("application payload received while rekey Finished verification is pending")
        ));
        assert!(responder.session_keys().is_none());
        assert!(responder.tentative_rekey_transport.is_none());
    }

    #[tokio::test]
    async fn inbound_rekey_without_target_authority_pin_is_rejected_before_tentative_state() {
        let policy = HandshakePolicy::default();
        let initiator_identity = make_hybrid_identity("unpinned-inbound-initiator");
        let responder_identity = make_hybrid_identity("unpinned-inbound-responder");
        let (mut bootstrap_initiator, mut responder) = establish_pair(
            initiator_identity.clone(),
            responder_identity.clone(),
            policy,
        )
        .await;
        responder.set_peer_device_id(Some(initiator_identity.device_id.clone()));
        responder.set_rekey_authority_resolver(Arc::new(|_, _| Ok(None)));
        let committed_transcript = responder
            .session_keys()
            .expect("bootstrap keys")
            .transcript_hash
            .clone();

        let mut rekey_initiator =
            CrossNetworkChannel::new_initiator(initiator_identity, HandshakePolicy::strict_pqc())
                .expect("test clock must be after the Unix epoch");
        rekey_initiator.set_peer_device_id(Some(responder_identity.device_id.clone()));
        rekey_initiator.set_peer_kem_public_keys(responder_identity.kem_public_key_map());
        let message_a = rekey_initiator.start_handshake().await.unwrap();
        let events = responder
            .push_inbound_chunk(&encode_frame(&message_a).unwrap())
            .await
            .unwrap();
        assert!(events.iter().any(|event| matches!(
            event,
            CrossNetworkInbound::RekeyRejected(RekeyRejection::UnsupportedAuthorityMigration {
                algorithm: SignatureAlgorithm::MlDsa65
            })
        )));
        assert!(
            events
                .iter()
                .any(|event| matches!(event, CrossNetworkInbound::OutboundFrame(_)))
        );
        assert!(responder.rekey_driver.is_none());
        assert!(responder.tentative_rekey_transport.is_none());
        assert!(responder.rekey_deadline.is_none());
        assert_eq!(
            responder
                .session_keys()
                .expect("bootstrap keys remain committed")
                .transcript_hash,
            committed_transcript
        );

        let sealed = bootstrap_initiator
            .encrypt_app_payload(b"classic session remains usable")
            .unwrap();
        let application_events = responder
            .push_inbound_chunk(&encode_frame(&sealed).unwrap())
            .await
            .unwrap();
        assert!(application_events.into_iter().any(|event| matches!(
            event,
            CrossNetworkInbound::AppPayload(payload)
                if payload.payload == b"classic session remains usable"
        )));
    }

    #[tokio::test]
    async fn established_session_rejects_classic_rekey_without_downgrade() {
        let policy = HandshakePolicy::default();
        let initiator_identity = make_identity("classic-rekey-initiator");
        let responder_identity = make_identity("classic-rekey-responder");
        let (mut bootstrap_initiator, mut responder) =
            establish_pair(initiator_identity.clone(), responder_identity, policy).await;
        pin_rekey_authority(
            &mut responder,
            &initiator_identity,
            SignatureAlgorithm::Ed25519,
        );
        let committed_transcript = responder
            .session_keys()
            .expect("bootstrap keys")
            .transcript_hash
            .clone();

        let mut classic_rekey =
            CrossNetworkChannel::new_initiator(initiator_identity, HandshakePolicy::default())
                .expect("test clock must be after the Unix epoch");
        let message_a = classic_rekey.start_handshake().await.unwrap();
        let events = responder
            .push_inbound_chunk(&encode_frame(&message_a).unwrap())
            .await
            .unwrap();
        assert!(events.iter().any(|event| matches!(
            event,
            CrossNetworkInbound::RekeyRejected(RekeyRejection::PolicyRejected)
        )));
        assert!(
            events
                .iter()
                .any(|event| matches!(event, CrossNetworkInbound::OutboundFrame(_)))
        );
        assert!(responder.rekey_driver.is_none());
        assert!(responder.tentative_rekey_transport.is_none());
        assert!(responder.rekey_deadline.is_none());
        assert_eq!(
            responder
                .session_keys()
                .expect("classic session remains committed")
                .transcript_hash,
            committed_transcript
        );

        let sealed = bootstrap_initiator
            .encrypt_app_payload(b"classic session remains usable")
            .unwrap();
        let application_events = responder
            .push_inbound_chunk(&encode_frame(&sealed).unwrap())
            .await
            .unwrap();
        assert!(application_events.into_iter().any(|event| matches!(
            event,
            CrossNetworkInbound::AppPayload(payload)
                if payload.payload == b"classic session remains usable"
        )));
    }

    #[tokio::test]
    async fn cross_network_can_initiate_outbound_pqc_rekey_after_bootstrap() {
        let policy = HandshakePolicy::default();
        let unique_suffix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let initiator_id = format!("initiator-{unique_suffix}");
        let responder_id = format!("responder-{unique_suffix}");
        let initiator_identity = LocalIdentity::generate(
            initiator_id.clone(),
            &[
                CryptoSuiteId::X25519Aes256GcmEd25519,
                CryptoSuiteId::XWingAes256GcmMlDsa65,
                CryptoSuiteId::MlKem768FsCompatAes256GcmMlDsa65,
                CryptoSuiteId::MlKem768Aes256GcmMlDsa65,
            ],
        )
        .unwrap();
        let responder_identity = LocalIdentity::generate(
            responder_id.clone(),
            &[
                CryptoSuiteId::X25519Aes256GcmEd25519,
                CryptoSuiteId::XWingAes256GcmMlDsa65,
                CryptoSuiteId::MlKem768FsCompatAes256GcmMlDsa65,
                CryptoSuiteId::MlKem768Aes256GcmMlDsa65,
            ],
        )
        .unwrap();

        let mut initiator = CrossNetworkChannel::new_initiator(initiator_identity.clone(), policy)
            .expect("test clock must be after the Unix epoch");
        let mut responder = CrossNetworkChannel::new_responder(responder_identity.clone(), policy)
            .expect("test clock must be after the Unix epoch");

        let msg_a = initiator.start_handshake().await.unwrap();
        let framed_a = encode_frame(&msg_a).unwrap();
        let mut pending_to_initiator: Vec<Vec<u8>> = responder
            .push_inbound_chunk(&framed_a)
            .await
            .unwrap()
            .into_iter()
            .filter_map(|e| match e {
                CrossNetworkInbound::OutboundFrame(b) => Some(b),
                _ => None,
            })
            .collect();

        for _ in 0..10 {
            if pending_to_initiator.is_empty() {
                break;
            }
            let frame = pending_to_initiator.remove(0);
            let framed = encode_frame(&frame).unwrap();
            let out_i = initiator.push_inbound_chunk(&framed).await.unwrap();
            for e in out_i {
                if let CrossNetworkInbound::OutboundFrame(b) = e {
                    let framed = encode_frame(&b).unwrap();
                    let out_r = responder.push_inbound_chunk(&framed).await.unwrap();
                    for er in out_r {
                        if let CrossNetworkInbound::OutboundFrame(bb) = er {
                            pending_to_initiator.push(bb);
                        }
                    }
                }
            }
            if initiator.is_established() && responder.is_established() {
                break;
            }
        }

        assert_eq!(
            initiator.session_keys().unwrap().suite_id,
            CryptoSuiteId::X25519Aes256GcmEd25519
        );
        assert_eq!(
            responder.session_keys().unwrap().suite_id,
            CryptoSuiteId::X25519Aes256GcmEd25519
        );
        let initiator_bootstrap_transcript = initiator
            .session_keys()
            .expect("initiator bootstrap keys")
            .transcript_hash
            .clone();

        pin_rekey_authority(
            &mut initiator,
            &responder_identity,
            SignatureAlgorithm::MlDsa65,
        );
        pin_rekey_authority(
            &mut responder,
            &initiator_identity,
            SignatureAlgorithm::MlDsa65,
        );

        let expected_rekey_suite = select_outbound_rekey_suite(
            &responder_identity.kem_public_key_map(),
            &initiator.driver.ordered_locally_allowed_suites(),
        )
        .map(|(suite, _)| suite)
        .expect("expected exact outbound PQC rekey suite");
        let message_a = initiator
            .start_outbound_pqc_rekey(Some(responder_id), responder_identity.kem_public_key_map())
            .await
            .unwrap()
            .expect("message_a");
        assert!(message_a.starts_with(HANDSHAKE_PADDING_MAGIC_P1));
        let raw_message_a = unwrap_handshake_padding_p1_if_needed(&message_a).unwrap();
        assert!(
            raw_message_a.len() <= APPLE_MAX_MESSAGE_A_LEN,
            "outbound PQC rekey MessageA should fit Apple parser limit"
        );
        match HandshakeMessage::from_bytes(raw_message_a).unwrap() {
            HandshakeMessage::MessageA(msg_a) => {
                assert_eq!(msg_a.supported_suites, vec![expected_rekey_suite.wire_id()]);
                assert_eq!(msg_a.key_shares.len(), 1);
                assert_eq!(msg_a.key_shares[0].suite_id, expected_rekey_suite.wire_id());
            }
            other => panic!("expected MessageA, got {:?}", other),
        }
        responder.set_peer_kem_public_keys(initiator_identity.kem_public_key_map());

        // Ordered data-channel delivery keeps B before the peer Finished.
        let mut pending_to_responder = std::collections::VecDeque::from([message_a]);
        let mut pending_to_initiator = std::collections::VecDeque::new();
        let mut initiator_witnessed_tentative = false;

        for _ in 0..20 {
            while let Some(frame) = pending_to_responder.pop_front() {
                let framed = encode_frame(&frame).unwrap();
                let out_r = responder.push_inbound_chunk(&framed).await.unwrap();
                for event in out_r {
                    if let CrossNetworkInbound::OutboundFrame(bytes) = event {
                        pending_to_initiator.push_back(bytes);
                    }
                }
            }

            while let Some(frame) = pending_to_initiator.pop_front() {
                let framed = encode_frame(&frame).unwrap();
                let out_i = initiator.push_inbound_chunk(&framed).await.unwrap();
                if initiator.tentative_rekey_transport.is_some() {
                    initiator_witnessed_tentative = true;
                    assert_eq!(
                        initiator
                            .session_keys()
                            .expect("bootstrap keys stay committed until peer Finished")
                            .transcript_hash,
                        initiator_bootstrap_transcript
                    );
                }
                for event in out_i {
                    if let CrossNetworkInbound::OutboundFrame(bytes) = event {
                        pending_to_responder.push_back(bytes);
                    }
                }
            }

            if initiator
                .session_keys()
                .is_some_and(|keys| keys.suite_id.is_pqc())
                && responder
                    .session_keys()
                    .is_some_and(|keys| keys.suite_id.is_pqc())
            {
                break;
            }
        }

        assert!(
            initiator_witnessed_tentative,
            "initiator must derive tentative transport keys before peer Finished"
        );
        assert!(initiator.session_keys().unwrap().suite_id.is_pqc());
        assert!(responder.session_keys().unwrap().suite_id.is_pqc());
    }

    #[tokio::test]
    async fn outbound_pqc_rekey_without_target_algorithm_pin_preserves_classic_session() {
        let policy = HandshakePolicy::default();
        let suites = [
            CryptoSuiteId::X25519Aes256GcmEd25519,
            CryptoSuiteId::MlKem768Aes256GcmMlDsa65,
        ];
        let initiator_identity =
            LocalIdentity::generate("unpinned-outbound-initiator".to_string(), &suites).unwrap();
        let responder_identity =
            LocalIdentity::generate("unpinned-outbound-responder".to_string(), &suites).unwrap();
        let (mut initiator, mut responder) =
            establish_pair(initiator_identity, responder_identity.clone(), policy).await;
        initiator.set_rekey_authority_resolver(Arc::new(|_, _| Ok(None)));
        let committed_transcript = initiator
            .session_keys()
            .expect("bootstrap keys")
            .transcript_hash
            .clone();

        let error = initiator
            .start_outbound_pqc_rekey(
                Some(responder_identity.device_id.clone()),
                responder_identity.kem_public_key_map(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            P2PError::TrustPolicyViolation(ref reason)
                if reason.contains("unsupported authority migration")
                    && reason.contains("MlDsa65")
        ));
        assert!(initiator.rekey_driver.is_none());
        assert!(initiator.tentative_rekey_transport.is_none());
        assert!(initiator.rekey_deadline.is_none());
        assert_eq!(
            initiator
                .session_keys()
                .expect("classic keys remain committed")
                .transcript_hash,
            committed_transcript
        );

        let sealed = initiator
            .encrypt_app_payload(b"classic session remains usable")
            .unwrap();
        let events = responder
            .push_inbound_chunk(&encode_frame(&sealed).unwrap())
            .await
            .unwrap();
        assert!(events.into_iter().any(|event| matches!(
            event,
            CrossNetworkInbound::AppPayload(payload)
                if payload.payload == b"classic session remains usable"
        )));
    }

    #[tokio::test]
    async fn cross_network_rejects_oversized_outbound_and_inbound_message_a() {
        let policy = HandshakePolicy::default();
        let oversized_extensions = vec![0xA5; APPLE_MAX_MESSAGE_A_LEN];

        let mut outbound =
            CrossNetworkChannel::new_initiator(make_identity("oversized-outbound"), policy)
                .expect("test clock must be after the Unix epoch");
        outbound.set_outbound_extensions_raw(oversized_extensions.clone());
        assert!(matches!(
            outbound.start_handshake().await,
            Err(P2PError::HandshakeFailed { reason })
                if reason.contains("MessageA") && reason.contains("8192")
        ));

        let mut raw_driver =
            HandshakeDriver::new_initiator_with_policy(make_identity("oversized-inbound"), policy)
                .expect("test clock must be after the Unix epoch");
        raw_driver.disable_soa();
        raw_driver.set_outbound_extensions_raw(oversized_extensions);
        let raw_message_a = raw_driver.start().await.unwrap().to_bytes();
        assert!(raw_message_a.len() > APPLE_MAX_MESSAGE_A_LEN);
        assert!(matches!(
            HandshakeMessage::from_bytes(&raw_message_a).unwrap(),
            HandshakeMessage::MessageA(_)
        ));

        let wrapped = wrap_handshake_padding_p1(&raw_message_a).unwrap();
        let framed = encode_frame(&wrapped).unwrap();
        let mut inbound =
            CrossNetworkChannel::new_responder(make_identity("oversized-responder"), policy)
                .expect("test clock must be after the Unix epoch");
        assert!(matches!(
            inbound.push_inbound_chunk(&framed).await,
            Err(P2PError::HandshakeFailed { reason })
                if reason.contains("MessageA") && reason.contains("8192")
        ));
    }

    #[tokio::test]
    async fn cross_network_rejects_malformed_sbp_envelopes() {
        let policy = HandshakePolicy::default();
        let malformed = [
            b"SBP1".to_vec(),
            b"SBP1\0\0\0\x04abc".to_vec(),
            b"SBP2".to_vec(),
            b"SBP2\0\0\0\x04abc".to_vec(),
        ];

        for (index, envelope) in malformed.into_iter().enumerate() {
            let mut responder = CrossNetworkChannel::new_responder(
                make_identity(&format!("malformed-responder-{index}")),
                policy,
            )
            .expect("test clock must be after the Unix epoch");
            let framed = encode_frame(&envelope).unwrap();
            assert!(matches!(
                responder.push_inbound_chunk(&framed).await,
                Err(P2PError::InvalidMessage(message))
                    if message.contains("SBP1") || message.contains("SBP2")
            ));
        }
    }

    #[tokio::test]
    async fn cross_network_rejects_invalid_framing_after_established() {
        let policy = HandshakePolicy::default();
        let mut initiator =
            CrossNetworkChannel::new_initiator(make_identity("framing-initiator-01"), policy)
                .expect("test clock must be after the Unix epoch");
        let mut responder =
            CrossNetworkChannel::new_responder(make_identity("framing-responder-01"), policy)
                .expect("test clock must be after the Unix epoch");

        let msg_a = initiator.start_handshake().await.unwrap();
        let framed_a = encode_frame(&msg_a).unwrap();
        let mut pending_to_initiator: Vec<Vec<u8>> = responder
            .push_inbound_chunk(&framed_a)
            .await
            .unwrap()
            .into_iter()
            .filter_map(|e| match e {
                CrossNetworkInbound::OutboundFrame(b) => Some(b),
                _ => None,
            })
            .collect();

        for _ in 0..10 {
            if pending_to_initiator.is_empty() {
                break;
            }
            let frame = pending_to_initiator.remove(0);
            let framed = encode_frame(&frame).unwrap();
            let out_i = initiator.push_inbound_chunk(&framed).await.unwrap();
            for e in out_i {
                if let CrossNetworkInbound::OutboundFrame(b) = e {
                    let framed = encode_frame(&b).unwrap();
                    let out_r = responder.push_inbound_chunk(&framed).await.unwrap();
                    for er in out_r {
                        if let CrossNetworkInbound::OutboundFrame(bb) = er {
                            pending_to_initiator.push(bb);
                        }
                    }
                }
            }
            if initiator.is_established() && responder.is_established() {
                break;
            }
        }

        assert!(initiator.is_established());
        assert!(responder.is_established());

        let invalid = [0xD9, 0xB5, 0x05, 0x77, 0x00, 0x11, 0x22, 0x33];
        assert!(matches!(
            responder.push_inbound_chunk(&invalid).await,
            Err(P2PError::InvalidMessage(message)) if message.contains("invalid frame length")
        ));
    }
    #[cfg(feature = "webrtc")]
    #[tokio::test]
    async fn screen_channel_restricts_subsystems_and_shares_authenticated_replay_state() {
        let (mut sender, mut receiver) = establish_pair(
            make_identity("screen-sender-identity"),
            make_identity("screen-receiver-identity"),
            HandshakePolicy::default(),
        )
        .await;
        let file = sender
            .encrypt_app_payload_for(b"not a screen", AppSecurePacketType::FileTransfer)
            .unwrap();
        assert!(receiver.push_inbound_screen_payload(&file).is_err());
        // Rejection on the wrong lane must not poison that lane's authenticated counter.
        let file_events = receiver
            .push_inbound_chunk(&encode_frame(&file).unwrap())
            .await
            .unwrap();
        assert!(
            matches!(file_events.as_slice(), [CrossNetworkInbound::AppPayload(p)] if p.packet_type == AppSecurePacketType::FileTransfer)
        );
        let screen = sender
            .encrypt_app_payload_for(b"screen pixels", AppSecurePacketType::RemoteDesktop)
            .unwrap();
        let events = receiver.push_inbound_screen_payload(&screen).unwrap();
        assert!(
            matches!(events.as_slice(), [CrossNetworkInbound::AppPayload(p)] if p.packet_type == AppSecurePacketType::RemoteDesktop && p.payload == b"screen pixels")
        );
        assert!(
            receiver
                .push_inbound_chunk(&encode_frame(&screen).unwrap())
                .await
                .is_err(),
            "same ciphertext cannot replay across DataChannels"
        );
        let next = sender
            .encrypt_app_payload_for(b"next pixels", AppSecurePacketType::RemoteDesktop)
            .unwrap();
        let mut forged = unwrap_traffic_padding_p2_if_needed(&next).unwrap().to_vec();
        let last = forged.len() - 1;
        forged[last] ^= 1;
        assert!(receiver.push_inbound_screen_payload(&forged).is_err());
        assert!(
            receiver.push_inbound_screen_payload(&next).is_ok(),
            "failed authentication must not advance replay state"
        );
    }

    #[tokio::test]
    async fn live_channel_uses_the_apple_authenticated_app_envelope() {
        let (mut sender, receiver) = establish_pair(
            make_identity("sbwc-sender-identity"),
            make_identity("sbwc-receiver-identity"),
            HandshakePolicy::default(),
        )
        .await;
        let frame = sender.encrypt_app_payload(b"application message").unwrap();
        let packet = unwrap_traffic_padding_p2_if_needed(&frame).unwrap();
        let keys = receiver.session_keys().unwrap();
        let opened = crate::webrtc::open_app_secure_envelope(
            packet,
            keys.app_secure_receive_key(),
            &keys.app_secure_binding(),
            &[crate::webrtc::AppSecurePacketType::AppControl],
        )
        .expect("the live sender must emit Apple's SBWC envelope, not bare AEAD");
        assert_eq!(opened.payload, b"application message");
        assert_eq!(opened.counter, 1);
    }

    #[tokio::test]
    async fn live_channel_authenticates_before_replay_admission_and_preserves_subsystem() {
        let (mut sender, mut receiver) = establish_pair(
            make_identity("sbwc-sender-identity"),
            make_identity("sbwc-receiver-identity"),
            HandshakePolicy::default(),
        )
        .await;
        let wrapped = sender
            .encrypt_app_payload_for(b"file payload", AppSecurePacketType::FileTransfer)
            .unwrap();
        let packet = unwrap_traffic_padding_p2_if_needed(&wrapped).unwrap();
        let mut forged = packet.to_vec();
        forged[28..36].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(
            receiver
                .push_inbound_chunk(&encode_frame(&forged).unwrap())
                .await
                .is_err()
        );
        let framed = encode_frame(&wrapped).unwrap();
        let events = receiver.push_inbound_chunk(&framed).await.unwrap();
        assert!(
            matches!(events.as_slice(), [CrossNetworkInbound::AppPayload(opened)]
            if opened.packet_type == AppSecurePacketType::FileTransfer && opened.counter == 1 && opened.payload == b"file payload")
        );
        assert!(matches!(receiver.push_inbound_chunk(&framed).await,
            Err(P2PError::InvalidMessage(message)) if message.contains("duplicate-counter")));
        let next = sender.encrypt_app_payload(b"control payload").unwrap();
        let events = receiver
            .push_inbound_chunk(&encode_frame(&next).unwrap())
            .await
            .unwrap();
        assert!(
            matches!(events.as_slice(), [CrossNetworkInbound::AppPayload(opened)]
            if opened.packet_type == AppSecurePacketType::AppControl && opened.counter == 2)
        );
    }

    #[tokio::test]
    async fn live_channel_rejects_legacy_bare_aead() {
        use crate::crypto::CryptoProvider;
        let (sender, mut receiver) = establish_pair(
            make_identity("sbwc-sender-identity"),
            make_identity("sbwc-receiver-identity"),
            HandshakePolicy::default(),
        )
        .await;
        let keys = sender.session_keys().unwrap();
        let provider = CryptoProvider::new(keys.suite_id);
        let bare = provider
            .encrypt(keys.app_secure_send_key(), b"legacy payload", &[])
            .unwrap();
        let framed = encode_frame(&bare.to_bytes()).unwrap();
        assert!(receiver.push_inbound_chunk(&framed).await.is_err());
    }
    #[tokio::test]
    async fn tcp_contract_remains_distinct_from_webrtc_sbwc() {
        let (mut sender, mut receiver) = establish_pair(
            make_identity("tcp-sender-identity"),
            make_identity("tcp-receiver-identity"),
            HandshakePolicy::default(),
        )
        .await;
        // The production TCP constructor selects this format before handshake.
        sender.application_transport = ApplicationTransport::TcpControl;
        receiver.application_transport = ApplicationTransport::TcpControl;
        let wire = sender.encrypt_app_payload(b"TCP control").unwrap();
        let packet = unwrap_traffic_padding_p2_if_needed(&wire).unwrap();
        let keys = receiver.session_keys().unwrap();
        let ciphertext = crate::crypto::aead::EncryptedData::from_bytes(packet, 12).unwrap();
        let plaintext = crate::crypto::CryptoProvider::new(keys.suite_id)
            .decrypt(&keys.recv_control_key, &ciphertext, &[])
            .unwrap();
        assert_eq!(plaintext, b"TCP control");
        let events = receiver
            .push_inbound_chunk(&encode_frame(&wire).unwrap())
            .await
            .unwrap();
        assert!(
            matches!(events.as_slice(), [CrossNetworkInbound::TcpAppPayload(bytes)] if bytes == b"TCP control")
        );
        assert!(
            sender
                .encrypt_app_payload_for(b"not TCP", AppSecurePacketType::AppControl)
                .is_err()
        );
    }
}
