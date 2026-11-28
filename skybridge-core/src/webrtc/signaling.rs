use std::env::VarError;

#[cfg(feature = "webrtc")]
use serde::{Deserialize, Serialize};

pub(crate) const MAX_SIGNALING_VERSION_BYTES: usize = 64;

/// A complete user-auth authority read atomically from the process
/// environment.
///
/// The token and tenant are intentionally inseparable so credentials from
/// different authorities cannot be combined by fallback logic.
#[derive(Clone, PartialEq, Eq)]
pub struct SignalingUserAuthContext {
    bearer_token: String,
    tenant_id: String,
}

impl std::fmt::Debug for SignalingUserAuthContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SignalingUserAuthContext")
            .field("bearer_token", &"[REDACTED]")
            .field("tenant_id", &"[REDACTED]")
            .finish()
    }
}

impl SignalingUserAuthContext {
    /// Reads the optional token and tenant pair exactly once.
    ///
    /// Both variables missing yields `None`. If either variable is present,
    /// both must be present, Unicode, and non-empty.
    pub fn from_environment() -> Result<Option<Self>, SignalingUserAuthContextError> {
        auth_context_from_env_results(
            std::env::var("SKYBRIDGE_BEARER_TOKEN"),
            std::env::var("SKYBRIDGE_TENANT_ID"),
        )
    }

    /// Consumes the authority and returns its token and tenant.
    pub fn into_parts(self) -> (String, String) {
        (self.bearer_token, self.tenant_id)
    }
}

/// Invalid or incomplete signaling user-auth environment configuration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignalingUserAuthContextError {
    /// Exactly one member of the token/tenant authority pair is missing.
    #[error("SKYBRIDGE_BEARER_TOKEN and SKYBRIDGE_TENANT_ID must be set together")]
    Incomplete,
    /// A configured variable cannot be decoded as Unicode.
    #[error("{variable} is not valid Unicode")]
    EnvironmentNotUnicode {
        /// Name of the invalid environment variable.
        variable: &'static str,
    },
    /// A configured variable is empty after trimming.
    #[error("{variable} is present but empty")]
    Empty {
        /// Name of the empty environment variable.
        variable: &'static str,
    },
}

fn auth_context_from_env_results(
    bearer_token: Result<String, VarError>,
    tenant_id: Result<String, VarError>,
) -> Result<Option<SignalingUserAuthContext>, SignalingUserAuthContextError> {
    let bearer_token = optional_auth_environment("SKYBRIDGE_BEARER_TOKEN", bearer_token)?;
    let tenant_id = optional_auth_environment("SKYBRIDGE_TENANT_ID", tenant_id)?;
    match (bearer_token, tenant_id) {
        (None, None) => Ok(None),
        (Some(bearer_token), Some(tenant_id)) => Ok(Some(SignalingUserAuthContext {
            bearer_token,
            tenant_id,
        })),
        _ => Err(SignalingUserAuthContextError::Incomplete),
    }
}

fn optional_auth_environment(
    variable: &'static str,
    result: Result<String, VarError>,
) -> Result<Option<String>, SignalingUserAuthContextError> {
    match result {
        Ok(value) => {
            let value = value.trim();
            if value.is_empty() {
                return Err(SignalingUserAuthContextError::Empty { variable });
            }
            Ok(Some(value.to_string()))
        }
        Err(VarError::NotPresent) => Ok(None),
        Err(VarError::NotUnicode(_)) => {
            Err(SignalingUserAuthContextError::EnvironmentNotUnicode { variable })
        }
    }
}

/// Validated client and protocol versions shared by signaling HTTP, WebSocket,
/// and URL construction for one process generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalingVersionInfo {
    client_version: String,
    protocol_version: String,
}

impl SignalingVersionInfo {
    /// Validates explicit client and protocol version strings.
    pub fn new(
        client_version: impl Into<String>,
        protocol_version: impl Into<String>,
    ) -> Result<Self, SignalingVersionInfoError> {
        Ok(Self {
            client_version: validate_version_value("client_version", client_version.into())?,
            protocol_version: validate_version_value("protocol_version", protocol_version.into())?,
        })
    }

    /// Reads both optional version overrides exactly once.
    ///
    /// Missing variables use compile-time defaults. Present but empty,
    /// non-Unicode, oversized, or header-unsafe values are rejected.
    pub fn from_environment() -> Result<Self, SignalingVersionInfoError> {
        let client_version = version_from_env_result(
            "SKYBRIDGE_CLIENT_VERSION",
            std::env::var("SKYBRIDGE_CLIENT_VERSION"),
            env!("CARGO_PKG_VERSION"),
        )?;
        let protocol_version = version_from_env_result(
            "SKYBRIDGE_PROTOCOL_VERSION",
            std::env::var("SKYBRIDGE_PROTOCOL_VERSION"),
            crate::PROTOCOL_VERSION,
        )?;
        Self::new(client_version, protocol_version)
    }

    /// Client version sent in control-plane and WebSocket metadata.
    pub fn client_version(&self) -> &str {
        &self.client_version
    }

    /// Protocol version sent in control-plane and WebSocket metadata.
    pub fn protocol_version(&self) -> &str {
        &self.protocol_version
    }
}

/// Invalid signaling version configuration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignalingVersionInfoError {
    /// An environment override exists but cannot be decoded as Unicode.
    #[error("{variable} is not valid Unicode")]
    EnvironmentNotUnicode {
        /// Name of the invalid environment variable.
        variable: &'static str,
    },
    /// A version value is empty after trimming.
    #[error("{field} must not be empty")]
    Empty {
        /// Stable field name; never contains the rejected value.
        field: &'static str,
    },
    /// A version value exceeds its signaling header budget.
    #[error("{field} exceeds {maximum} bytes")]
    TooLong {
        /// Stable field name; never contains the rejected value.
        field: &'static str,
        /// Maximum accepted UTF-8 byte count.
        maximum: usize,
    },
    /// A version contains whitespace, non-ASCII, control, or delimiter bytes.
    #[error("{field} contains an invalid signaling header character")]
    InvalidCharacter {
        /// Stable field name; never contains the rejected value.
        field: &'static str,
    },
}

fn version_from_env_result(
    variable: &'static str,
    result: Result<String, VarError>,
    default: &str,
) -> Result<String, SignalingVersionInfoError> {
    match result {
        Ok(value) => Ok(value),
        Err(VarError::NotPresent) => Ok(default.to_string()),
        Err(VarError::NotUnicode(_)) => {
            Err(SignalingVersionInfoError::EnvironmentNotUnicode { variable })
        }
    }
}

fn validate_version_value(
    field: &'static str,
    value: String,
) -> Result<String, SignalingVersionInfoError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(SignalingVersionInfoError::Empty { field });
    }
    if value.len() > MAX_SIGNALING_VERSION_BYTES {
        return Err(SignalingVersionInfoError::TooLong {
            field,
            maximum: MAX_SIGNALING_VERSION_BYTES,
        });
    }
    if !value
        .bytes()
        .all(|byte| matches!(byte, 0x21..=0x7e) && byte != b',')
    {
        return Err(SignalingVersionInfoError::InvalidCharacter { field });
    }
    Ok(value.to_string())
}

/// WebRTC signaling message type (offer/answer/ice/join/leave).
///
/// Mirrors the macOS/iOS `WebRTCSignalingEnvelope.MessageType`.
#[cfg(feature = "webrtc")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum WebRtcSignalingType {
    Join,
    Offer,
    Answer,
    #[serde(rename = "iceCandidate")]
    IceCandidate,
    Leave,
}

/// Signaling message payload (SDP / ICE candidate).
///
/// Mirrors the macOS/iOS `WebRTCSignalingEnvelope.Payload`.
#[cfg(feature = "webrtc")]
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WebRtcSignalingPayload {
    pub(crate) sdp: Option<String>,
    pub(crate) candidate: Option<String>,
    pub(crate) sdp_mid: Option<String>,
    pub(crate) sdp_m_line_index: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) protocol_signing_algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) protocol_public_key_fingerprint: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "super::serde_bytes_flex::opt_canonical_base64"
    )]
    pub(crate) protocol_public_key_bytes: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) kem_public_keys: Option<Vec<crate::p2p::KemPublicKeyInfo>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) join_receipt_version: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "super::serde_bytes_flex::opt_canonical_base64"
    )]
    pub(crate) join_receipt_nonce: Option<Vec<u8>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "super::serde_bytes_flex::opt_canonical_base64"
    )]
    pub(crate) join_receipt_signature: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) os_version: Option<String>,
}

#[cfg(feature = "webrtc")]
impl std::fmt::Debug for WebRtcSignalingPayload {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WebRtcSignalingPayload")
            .field("sdp_present", &self.sdp.is_some())
            .field("candidate_present", &self.candidate.is_some())
            .field("sdp_mid_present", &self.sdp_mid.is_some())
            .field("sdp_m_line_index", &self.sdp_m_line_index)
            .finish()
    }
}

#[cfg(feature = "webrtc")]
impl WebRtcSignalingPayload {
    pub(crate) fn sdp(sdp: String) -> Self {
        Self {
            sdp: Some(sdp),
            candidate: None,
            sdp_mid: None,
            sdp_m_line_index: None,
            ..Self::default()
        }
    }

    pub(crate) fn ice_candidate(
        candidate: String,
        sdp_mid: Option<String>,
        sdp_m_line_index: Option<i32>,
    ) -> Self {
        Self {
            sdp: None,
            candidate: Some(candidate),
            sdp_mid,
            sdp_m_line_index,
            ..Self::default()
        }
    }
}

/// A signaling envelope sent over WebSocket (or any signaling transport).
///
/// Mirrors the macOS/iOS `WebRTCSignalingEnvelope`:
/// - `sessionId` room
/// - `from` sender device id/fingerprint
/// - optional `to` for directed routing
/// - `type` message type
/// - `payload` optional SDP/candidate fields
/// - `sentAt` epoch seconds
#[cfg(feature = "webrtc")]
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WebRtcSignalingEnvelope {
    pub(crate) session_id: String,
    pub(crate) from: String,
    pub(crate) to: Option<String>,
    #[serde(rename = "type")]
    pub(crate) msg_type: WebRtcSignalingType,
    pub(crate) payload: Option<WebRtcSignalingPayload>,
    pub(crate) auth_token: Option<String>,
    pub(crate) sent_at: f64,
}

#[cfg(feature = "webrtc")]
impl std::fmt::Debug for WebRtcSignalingEnvelope {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WebRtcSignalingEnvelope")
            .field("session_id", &"[REDACTED]")
            .field("from", &self.from)
            .field("to", &self.to)
            .field("msg_type", &self.msg_type)
            .field("payload", &self.payload)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("sent_at", &self.sent_at)
            .finish()
    }
}

#[cfg(feature = "webrtc")]
impl WebRtcSignalingEnvelope {
    pub(crate) fn new(session_id: String, from: String, msg_type: WebRtcSignalingType) -> Self {
        Self {
            session_id,
            from,
            to: None,
            msg_type,
            payload: None,
            auth_token: None,
            sent_at: now_epoch_seconds(),
        }
    }

    pub(crate) fn with_payload(mut self, payload: WebRtcSignalingPayload) -> Self {
        self.payload = Some(payload);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_auth_token(mut self, auth_token: impl Into<String>) -> Self {
        let auth_token = auth_token.into();
        if !auth_token.trim().is_empty() {
            self.auth_token = Some(auth_token);
        }
        self
    }
}

#[cfg(feature = "webrtc")]
pub(crate) fn now_epoch_seconds() -> f64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    now.as_secs_f64()
}

#[cfg(test)]
mod version_tests {
    use super::*;

    #[test]
    fn version_info_rejects_empty_and_header_unsafe_values() {
        assert!(matches!(
            SignalingVersionInfo::new(" ", "1"),
            Err(SignalingVersionInfoError::Empty {
                field: "client_version"
            })
        ));
        assert!(matches!(
            SignalingVersionInfo::new("1,2", "1"),
            Err(SignalingVersionInfoError::InvalidCharacter {
                field: "client_version"
            })
        ));
        assert!(matches!(
            SignalingVersionInfo::new("1", "协议"),
            Err(SignalingVersionInfoError::InvalidCharacter {
                field: "protocol_version"
            })
        ));
    }

    #[test]
    fn auth_environment_requires_one_complete_authority_pair() {
        assert_eq!(
            auth_context_from_env_results(Ok("token-a".to_string()), Err(VarError::NotPresent),),
            Err(SignalingUserAuthContextError::Incomplete)
        );
        assert_eq!(
            auth_context_from_env_results(Err(VarError::NotPresent), Ok("tenant-b".to_string()),),
            Err(SignalingUserAuthContextError::Incomplete)
        );
        assert_eq!(
            auth_context_from_env_results(Err(VarError::NotPresent), Err(VarError::NotPresent),),
            Ok(None)
        );

        let context = auth_context_from_env_results(
            Ok(" token-a ".to_string()),
            Ok(" tenant-a ".to_string()),
        )
        .expect("complete authority must be accepted")
        .expect("complete authority must be present");
        assert_eq!(
            context.into_parts(),
            ("token-a".to_string(), "tenant-a".to_string())
        );
    }

    #[cfg(feature = "webrtc")]
    #[test]
    fn signaling_envelope_debug_redacts_capabilities_and_transport_payloads() {
        let envelope = WebRtcSignalingEnvelope::new(
            "session-capability-secret".to_string(),
            "device-a".to_string(),
            WebRtcSignalingType::Offer,
        )
        .with_payload(WebRtcSignalingPayload::sdp(
            "v=0\na=ice-ufrag:ufrag-sentinel\na=ice-pwd:pwd-sentinel\n".to_string(),
        ))
        .with_auth_token("legacy-auth-secret");

        let output = format!("{envelope:?}");
        for secret in [
            "session-capability-secret",
            "legacy-auth-secret",
            "ufrag-sentinel",
            "pwd-sentinel",
        ] {
            assert!(!output.contains(secret), "debug output exposed {secret}");
        }
        assert!(output.contains("[REDACTED]"));
        assert!(output.contains("sdp_present: true"));

        let candidate = WebRtcSignalingPayload::ice_candidate(
            "candidate:topology-sentinel 1 udp 1 10.0.0.1 1234 typ host".to_string(),
            Some("data".to_string()),
            Some(0),
        );
        let candidate_debug = format!("{candidate:?}");
        assert!(!candidate_debug.contains("topology-sentinel"));
        assert!(!candidate_debug.contains("10.0.0.1"));
        assert!(candidate_debug.contains("candidate_present: true"));
    }

    #[cfg(unix)]
    #[test]
    fn non_unicode_version_environment_is_not_treated_as_missing() {
        use std::os::unix::ffi::OsStringExt;

        let error = version_from_env_result(
            "SKYBRIDGE_CLIENT_VERSION",
            Err(VarError::NotUnicode(std::ffi::OsString::from_vec(vec![
                0xff,
            ]))),
            "default",
        )
        .expect_err("non-Unicode override must fail");

        assert!(matches!(
            error,
            SignalingVersionInfoError::EnvironmentNotUnicode {
                variable: "SKYBRIDGE_CLIENT_VERSION"
            }
        ));
    }
}
