//! WebRTC interoperability types and the feature-gated Linux runtime adapter.
//!
//! Wire-compatible signaling and application messages remain independent of
//! the optional transport implementation so non-WebRTC builds stay lightweight.

mod app_secure_envelope;
mod application_payload;
#[cfg(feature = "webrtc")]
mod file_merkle;
mod file_transfer_wire;
#[cfg(feature = "webrtc")]
pub(crate) mod join_bootstrap;
mod remote_wire;
#[cfg(feature = "webrtc")]
mod screen_channel;
mod screen_frame_wire;
mod serde_bytes_flex;
mod signaling;
#[cfg(feature = "webrtc")]
mod signaling_rest;
mod stream_config_wire;

pub use screen_frame_wire::{
    MAX_SCREEN_DIMENSION, MAX_SCREEN_ENCODED_BYTES, MAX_SCREEN_PIXELS, ScreenFrameWireError,
    decode_binary_screen_frame,
};

#[cfg(feature = "webrtc")]
mod cross_network_manager;
#[cfg(feature = "webrtc")]
mod session;
#[cfg(feature = "webrtc")]
mod signaling_ws;
#[cfg(feature = "webrtc")]
mod turn_stream;
#[cfg(feature = "webrtc")]
mod turn_uri;

pub(crate) use app_secure_envelope::DesktopEnvelope;
pub use app_secure_envelope::{
    APP_SECURE_EPOCH, APP_SECURE_HEADER_LEN, APP_SECURE_MAGIC, APP_SECURE_NONCE_LEN,
    APP_SECURE_REPLAY_WINDOW, APP_SECURE_TAG_LEN, APP_SECURE_VERSION, AppSecureBinding,
    AppSecureCounter, AppSecureDirection, AppSecureEnvelopeError, AppSecurePacketType,
    AppSecureReplayWindow, OpenedAppPayload, ReplayRejection, deterministic_session_id,
    looks_like_app_secure_envelope, open as open_app_secure_envelope,
    seal as seal_app_secure_envelope, session_id_hash as app_secure_session_id_hash,
    transcript_prefix as app_secure_transcript_prefix,
};
pub use application_payload::{
    ApplicationPayloadError, DecodedApplicationPayload, decode_application_payload,
};
#[cfg(feature = "webrtc")]
pub use file_merkle::{FileChunkMerkleTree, FileMerkleProof};
pub use file_transfer_wire::{
    CrossNetworkFileTransferMessage, CrossNetworkFileTransferOp, FileReceiptStatus,
    FileResponseExpectation,
};
pub use remote_wire::{
    KeyboardEventTypeWire, KeyboardEventWire, MouseEventTypeWire, MouseEventWire,
    RemoteMessageTypeWire, RemoteMessageWire, ScreenDataWire,
};
pub use signaling::{
    SignalingUserAuthContext, SignalingUserAuthContextError, SignalingVersionInfo,
    SignalingVersionInfoError,
};
#[cfg(feature = "webrtc")]
pub(crate) use signaling::{WebRtcSignalingEnvelope, WebRtcSignalingPayload, WebRtcSignalingType};
#[cfg(feature = "webrtc")]
pub use signaling_rest::{
    CurrentPathRemoteAuthority, HostedInvitation, HostedSession, LookupLease,
    ProtocolIdentityBinding, QrInvitation, RegisterCodeLease, SignalingControlClient,
    SignalingControlError, TurnCredentialResponse,
};
pub use stream_config_wire::{
    AudioDecision, FRAME_PRESENTATION_ACK_VERSION, FramePresentationAckWire,
    MAX_ACCOUNT_DISPLAY_NAME_BYTES, MAX_DEVICE_ID_BYTES, MAX_DEVICE_NAME_BYTES,
    MAX_NEBULA_ID_BYTES, MediaAudioEndpointWire, RemoteControlAccessWire,
    RemoteControlSecurityIdentityWire, SCREEN_CHANNEL_WIRE_FORMAT_SBC2_CHUNKED_V1,
    StreamConfigurationAckWire, StreamConfigurationIngressDecision, StreamConfigurationNegotiator,
    StreamConfigurationOutcome, StreamConfigurationRejection, StreamConfigurationTransactionWire,
    StreamConfigurationWire, stream_configuration_ingress_decision,
};

#[cfg(feature = "webrtc")]
pub use cross_network_manager::{
    CrossNetworkEvent, WebRtcCrossNetworkHandle, WebRtcCrossNetworkManager, WebRtcStartParams,
    should_initiate_pqc_rekey,
};
#[cfg(feature = "webrtc")]
pub use session::IceConfig;
#[cfg(feature = "webrtc")]
pub(crate) use session::{IceCandidate, WebRtcRole, WebRtcSession};
#[cfg(feature = "webrtc")]
pub(crate) use signaling_rest::{
    normalize_device_id, validate_current_path_origin, websocket_url_matches_origin,
};
#[cfg(feature = "webrtc")]
pub(crate) use signaling_ws::{WebRtcSignalingClient, WebRtcSignalingTask};
#[cfg(feature = "webrtc")]
pub use signaling_ws::{
    WebRtcSignalingClientConfig, WebRtcSignalingTransportError, signaling_websocket_url,
};
#[cfg(feature = "webrtc")]
pub use turn_uri::{
    TurnUriSelectionError, preferred_turn_uri_for_webrtc_rs, preferred_turn_uri_with_override,
    turn_urls_with_override,
};

/// Bounded remote clipboard schema and byte budget.
pub use remote_wire::{MAX_CLIPBOARD_BYTES, RemoteClipboardWire, decode_clipboard_base64};

#[cfg(feature = "webrtc")]
pub use signaling_rest::{MediaRelayLease, MediaRelayRole};
