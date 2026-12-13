//! P2P module
//!
//! Provides peer-to-peer connection management, handshake protocol,
//! and secure channel establishment.

mod admission;
mod authenticated_route;
mod business;
mod connection;
mod cross_network;
pub mod device_text;
mod driver;
mod encoding;
mod framing;
mod identity;
mod messages;
mod persistence_lock;
mod qperiapt;
mod security_policy;
mod signed_kem_refresh;
mod soa;
mod tcp_control;
mod trust;
mod types;
mod webrtc_sas;
pub use webrtc_sas::{
    MutualWebRtcApproval, WEBRTC_SAS_CAPABILITY, WebRtcSasComparison, WebRtcSasVote,
};

pub use admission::{
    ApprovedPeerTrustTransaction, INBOUND_APPROVAL_DEADLINE, InboundWorkAdmissionController,
    PairingAdmissionCoordinator, PairingAdmissionError, PairingApprovalDecision,
    ValidatedPairingIdentity,
};
pub(crate) use admission::{
    INBOUND_FIRST_FRAME_DEADLINE, INBOUND_HANDSHAKE_DEADLINE, InboundAdmissionLease,
    InboundAdmissionStage,
};
#[cfg(feature = "webrtc")]
pub(crate) use authenticated_route::RouteBindingContext;
pub use authenticated_route::{AuthenticatedRouteBindingPayload, AuthenticatedRouteKind};
pub use business::{
    AUTHENTICATED_HEARTBEAT_INTERVAL, AUTHENTICATED_LIVENESS_TIMEOUT, AppMessage, ClipboardPayload,
    HeartbeatPayload, KemPublicKeyInfo, KemRefreshFailurePayload, KemRefreshRequestPayload,
    PairingIdentityExchangePayload, PingPayload, PongPayload, ProtocolIdentityPublicKeyInfo,
    SignedKemRefreshPayload, SwiftDateSeconds,
};
pub(crate) use business::{BusinessEnvelope, BusinessEnvelopeKind};
pub use connection::{P2PConnection, P2PConnectionManager};
pub use cross_network::RekeyRejection;
pub(crate) use cross_network::{ApplicationTransport, CrossNetworkChannel, CrossNetworkInbound};
pub(crate) use driver::HandshakeDriver;
pub use driver::LocalIdentity;
pub(crate) use framing::encode_frame_with_limit;
#[cfg(feature = "webrtc")]
pub(crate) use framing::{DEFAULT_MAX_FRAME_SIZE, encode_frame};
pub use identity::{LocalIdentityError, LocalIdentityStore};
pub use qperiapt::{
    QPERIAPT_KEM_CAPABILITY, QPERIAPT_PROVIDER_TYPE, QPeriaptMessageAContext, QPeriaptProductError,
    local_ubuntu_version_id, prepare_qperiapt_production_runtime, qperiapt_capabilities,
    qperiapt_is_enabled_for_local_runtime, qperiapt_is_environment_requested,
    qperiapt_is_requested, qperiapt_local_platform_string, qperiapt_message_a_application_context,
    qperiapt_peer_app_platform_is_eligible, qperiapt_runtime_admitted,
    set_qperiapt_settings_requested, validate_qperiapt_peer_capabilities,
};
pub use security_policy::{
    ConnectionSecurityPolicy, ConnectionSecurityPolicyPublisher, LocalCryptoSuitePolicy,
    PqcSuitePreference,
};
#[cfg(unix)]
pub use tcp_control::UsbSelection;
pub use tcp_control::{
    DEFAULT_MAX_CONTROL_FRAME_SIZE, DesktopNotification, DesktopPacket, LanDirectError,
    LanDirectOption, LanDirectPublication, PairedDesktop, PairingCodePreview,
    PreparedTcpControlHandle, TcpControlEvent, TcpControlHandle, TcpControlListenerHandle,
    TcpControlService, TcpControlTaskHandle,
};
#[cfg(target_os = "linux")]
pub use tcp_control::{DesktopInvitation, DesktopViewerCommand, SharedDesktop};
pub use trust::{
    ConnectionTrustPolicy, PairingStamp, TrustAction, TrustError, TrustStore, TrustedPeerSummary,
    enforce_inbound_trust_policy,
};
pub(crate) use trust::{VerifiedSignedKemRefresh, enforce_outbound_trust_policy};
pub(crate) use types::SessionKeyDeriveInput;
pub use types::{CryptoTier, HandshakePolicy, HandshakeRole, P2PError, PeerIdentity, SessionKeys};

#[cfg(feature = "webrtc")]
pub(crate) use framing::FrameDecoder;
