//! Post-handshake business payloads (macOS/iOS compatible).
//!
//! This module provides:
//! - `AppMessage`: JSON (externally-tagged enum) encrypted with `SessionKeys` control key.
//! - `BusinessEnvelope`: binary envelope ("SBE1") for high-rate binary payloads.

use super::AuthenticatedRouteBindingPayload;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};

/// Mature Apple transports send authenticated liveness traffic every two seconds.
pub const AUTHENTICATED_HEARTBEAT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);
/// An authenticated session is terminal after twelve seconds without valid peer traffic.
pub const AUTHENTICATED_LIVENESS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(12);

/// Swift `Date` default JSONEncoder representation (`.deferredToDate`):
/// seconds since 2001-01-01 00:00:00 UTC.
///
/// We use this for cross-platform compatibility with the macOS/iOS Pro release
/// which encodes `Date` fields in `AppMessage` with the default strategy.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
pub struct SwiftDateSeconds(pub f64);

impl SwiftDateSeconds {
    /// Unix epoch seconds for 2001-01-01 00:00:00 UTC.
    const SWIFT_REF_UNIX_SECONDS: f64 = 978_307_200.0;

    /// Returns the current host-clock instant in Swift's reference-date representation.
    pub fn now() -> Self {
        Self::from_system_time(std::time::SystemTime::now())
    }

    /// Convert a decoded reference-date timestamp to Unix seconds.
    pub fn to_unix_seconds(self) -> f64 {
        self.0 + Self::SWIFT_REF_UNIX_SECONDS
    }

    /// Construct an Apple-reference date from canonical Unix milliseconds.
    pub(crate) fn from_unix_millis(milliseconds: i64) -> Self {
        Self(milliseconds as f64 / 1_000.0 - Self::SWIFT_REF_UNIX_SECONDS)
    }

    /// Canonical Unix milliseconds, using the same floor/range rules as Apple.
    pub(crate) fn unix_millis(self) -> Option<i64> {
        let milliseconds = (self.0 + Self::SWIFT_REF_UNIX_SECONDS) * 1_000.0;
        if !milliseconds.is_finite() {
            return None;
        }
        let floored = milliseconds.floor();
        let upper_bound_exclusive = -(i64::MIN as f64);
        if floored < i64::MIN as f64 || floored >= upper_bound_exclusive {
            return None;
        }
        Some(floored as i64)
    }

    fn from_system_time(time: std::time::SystemTime) -> Self {
        let unix = match time.duration_since(std::time::UNIX_EPOCH) {
            Ok(duration) => {
                duration.as_secs() as f64 + (duration.subsec_nanos() as f64 / 1_000_000_000.0)
            }
            Err(error) => {
                let duration = error.duration();
                -(duration.as_secs() as f64 + (duration.subsec_nanos() as f64 / 1_000_000_000.0))
            }
        };
        SwiftDateSeconds(unix - Self::SWIFT_REF_UNIX_SECONDS)
    }
}

impl Serialize for SwiftDateSeconds {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_f64(self.0)
    }
}

impl<'de> Deserialize<'de> for SwiftDateSeconds {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = SwiftDateSeconds;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("Swift Date seconds since 2001-01-01 (number)")
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(SwiftDateSeconds(v))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(SwiftDateSeconds(v as f64))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(SwiftDateSeconds(v as f64))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

pub(super) mod serde_base64 {
    use super::*;

    pub fn serialize<S>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let encoded = BASE64_STANDARD.encode(bytes);
        serializer.serialize_str(&encoded)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        BASE64_STANDARD
            .decode(s.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

/// App-level encrypted message sent over an established P2P session (after handshake).
///
/// Current Apple `AppMessage` encoding is a plain externally-tagged payload:
/// `{"pairingIdentityExchange":{...}}`, `{"ping":{"id":1}}`, etc.
///
/// Some intermediate compatibility builds emitted a `_0` wrapper for single
/// associated values. We continue to accept both on decode, but we serialize to
/// the current Apple release shape to keep macOS/iOS mainline parsing on the
/// fast path.
#[derive(Clone, PartialEq)]
pub enum AppMessage {
    /// Synchronize a textual or binary clipboard representation.
    Clipboard(ClipboardPayload),
    /// Advertise authenticated identity metadata and PQC KEM authorities.
    PairingIdentityExchange(PairingIdentityExchangePayload),
    /// Request signed pre-handshake PQC KEM material using Apple's SKR-1 contract.
    KemRefreshRequest(KemRefreshRequestPayload),
    /// Signed SKR-1 KEM material bound to a previously pinned protocol identity.
    SignedKemRefresh(SignedKemRefreshPayload),
    /// Diagnostic-only SKR-1 rejection; never a trust-bearing response.
    KemRefreshFailure(KemRefreshFailurePayload),
    /// Refresh authenticated liveness and device capability metadata.
    Heartbeat(HeartbeatPayload),
    /// Advertise an endpoint bound to both current-path identities and this session.
    AuthenticatedRouteBinding(AuthenticatedRouteBindingPayload),
    /// Request a liveness response for the supplied identifier.
    Ping(PingPayload),
    /// Respond to a [`Self::Ping`] with the same identifier.
    Pong(PongPayload),
}

impl std::fmt::Debug for AppMessage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Clipboard(payload) => formatter
                .debug_tuple("AppMessage::Clipboard")
                .field(payload)
                .finish(),
            Self::PairingIdentityExchange(_) => formatter
                .debug_struct("AppMessage::PairingIdentityExchange")
                .finish_non_exhaustive(),
            Self::KemRefreshRequest(_) => formatter
                .debug_struct("AppMessage::KemRefreshRequest")
                .finish_non_exhaustive(),
            Self::SignedKemRefresh(_) => formatter
                .debug_struct("AppMessage::SignedKemRefresh")
                .finish_non_exhaustive(),
            Self::KemRefreshFailure(payload) => formatter
                .debug_struct("AppMessage::KemRefreshFailure")
                .field("stage", &payload.stage)
                .field("reason_code", &payload.reason_code)
                .finish_non_exhaustive(),
            Self::Heartbeat(_) => formatter
                .debug_struct("AppMessage::Heartbeat")
                .finish_non_exhaustive(),
            Self::AuthenticatedRouteBinding(payload) => formatter
                .debug_tuple("AppMessage::AuthenticatedRouteBinding")
                .field(payload)
                .finish(),
            Self::Ping(payload) => formatter
                .debug_tuple("AppMessage::Ping")
                .field(payload)
                .finish(),
            Self::Pong(payload) => formatter
                .debug_tuple("AppMessage::Pong")
                .field(payload)
                .finish(),
        }
    }
}

impl AppMessage {
    fn unwrap_swift_associated_value(
        value: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let serde_json::Value::Object(mut object) = value else {
            return Ok(value);
        };
        if !object.contains_key("_0") {
            return Ok(serde_json::Value::Object(object));
        }
        if object.len() != 1 {
            return Err("invalid AppMessage _0 wrapper".to_string());
        }
        object
            .remove("_0")
            .ok_or_else(|| "invalid AppMessage _0 wrapper".to_string())
    }
}

impl Serialize for AppMessage {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeMap;

        let mut map = serializer.serialize_map(Some(1))?;
        match self {
            Self::Clipboard(payload) => {
                map.serialize_entry("clipboard", payload)?;
            }
            Self::PairingIdentityExchange(payload) => {
                map.serialize_entry("pairingIdentityExchange", payload)?;
            }
            Self::KemRefreshRequest(payload) => {
                map.serialize_entry("kemRefreshRequest", payload)?;
            }
            Self::SignedKemRefresh(payload) => {
                map.serialize_entry("signedKEMRefresh", payload)?;
            }
            Self::KemRefreshFailure(payload) => {
                map.serialize_entry("kemRefreshFailure", payload)?;
            }
            Self::Heartbeat(payload) => {
                map.serialize_entry("heartbeat", payload)?;
            }
            Self::AuthenticatedRouteBinding(payload) => {
                map.serialize_entry("authenticatedRouteBinding", payload)?;
            }
            Self::Ping(payload) => {
                map.serialize_entry("ping", payload)?;
            }
            Self::Pong(payload) => {
                map.serialize_entry("pong", payload)?;
            }
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for AppMessage {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        let serde_json::Value::Object(envelope) = value else {
            return Err(serde::de::Error::custom(
                "AppMessage envelope must be an object",
            ));
        };
        if envelope.len() != 1 {
            return Err(serde::de::Error::custom(
                "AppMessage envelope must contain exactly one message tag",
            ));
        }
        let (tag, payload) = envelope
            .into_iter()
            .next()
            .ok_or_else(|| serde::de::Error::custom("AppMessage envelope is empty"))?;
        let payload =
            Self::unwrap_swift_associated_value(payload).map_err(serde::de::Error::custom)?;
        match tag.as_str() {
            "clipboard" => serde_json::from_value(payload)
                .map(Self::Clipboard)
                .map_err(serde::de::Error::custom),
            "pairingIdentityExchange" => serde_json::from_value(payload)
                .map(Self::PairingIdentityExchange)
                .map_err(serde::de::Error::custom),
            "kemRefreshRequest" => serde_json::from_value(payload)
                .map(Self::KemRefreshRequest)
                .map_err(serde::de::Error::custom),
            "signedKEMRefresh" => serde_json::from_value(payload)
                .map(Self::SignedKemRefresh)
                .map_err(serde::de::Error::custom),
            "kemRefreshFailure" => serde_json::from_value(payload)
                .map(Self::KemRefreshFailure)
                .map_err(serde::de::Error::custom),
            "heartbeat" => serde_json::from_value(payload)
                .map(Self::Heartbeat)
                .map_err(serde::de::Error::custom),
            "authenticatedRouteBinding" => serde_json::from_value(payload)
                .map(Self::AuthenticatedRouteBinding)
                .map_err(serde::de::Error::custom),
            "ping" => serde_json::from_value(payload)
                .map(Self::Ping)
                .map_err(serde::de::Error::custom),
            "pong" => serde_json::from_value(payload)
                .map(Self::Pong)
                .map_err(serde::de::Error::custom),
            _ => Err(serde::de::Error::custom("unknown AppMessage tag")),
        }
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
/// Clipboard content carried inside an authenticated application message.
pub struct ClipboardPayload {
    /// MIME type describing the decoded clipboard bytes.
    pub mime_type: String,
    /// Base64-encoded clipboard bytes.
    pub data_base64: String,
    /// Sender timestamp using Apple's reference epoch.
    pub sent_at: SwiftDateSeconds,
}

impl std::fmt::Debug for ClipboardPayload {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ClipboardPayload")
            .field("encoded_bytes", &self.data_base64.len())
            .field("sent_at", &self.sent_at)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// One suite-specific PQC KEM public key advertised by a peer.
pub struct KemPublicKeyInfo {
    /// Stable wire identifier of the crypto suite owning the key.
    pub suite_wire_id: u16,
    #[serde(with = "serde_base64")]
    /// Exact encoded public-key bytes for the selected suite.
    pub public_key: Vec<u8>,
}

/// Public protocol authority advertised in Apple's pairing bundle. Receiving
/// this value never authorizes a key that differs from the active handshake.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolIdentityPublicKeyInfo {
    /// Canonical protocol algorithm label.
    pub protocol_signing_algorithm: String,
    /// Exact encoded public key, serialized as Swift Data.
    #[serde(with = "serde_base64")]
    pub public_key: Vec<u8>,
}

impl std::fmt::Debug for ProtocolIdentityPublicKeyInfo {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProtocolIdentityPublicKeyInfo")
            .field("public_key_bytes", &self.public_key.len())
            .finish_non_exhaustive()
    }
}

/// Minimal identity bundle used to bootstrap PQC handshake:
/// - provides peer KEM identity public keys (suiteWireId -> publicKey)
/// - provides stable deviceId for trust store indexing
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairingIdentityExchangePayload {
    /// Port scoped to this authenticated TCP session, absent for other transports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_transfer_port: Option<u16>,
    /// Authenticated optional capabilities for this handshake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Vec<String>>,
    /// Account display name supplied by the authenticated session, never an email fallback.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_display_name: Option<String>,
    /// Public Nebula account identifier for the peer's consent notice.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nebula_id: Option<String>,
    /// Stable device identifier bound to the authenticated peer identity.
    pub device_id: String,
    /// Suite-indexed KEM authorities available for future PQC handshakes.
    pub kem_public_keys: Vec<KemPublicKeyInfo>,
    /// Current protocol public keys. Absent only in the explicit legacy bundle.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_identity_public_keys: Option<Vec<ProtocolIdentityPublicKeyInfo>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional user-visible device name.
    pub device_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional hardware model name.
    pub model_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional platform identifier.
    pub platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional operating-system version.
    pub os_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional processor or system-on-chip description.
    pub chip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Ordered remote-video formats accepted by the peer.
    pub remote_video_formats: Option<Vec<String>>,
    /// Sender timestamp using Apple's reference epoch.
    pub sent_at: SwiftDateSeconds,
}

/// Apple SKR request for signed, pre-handshake PQC KEM material.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KemRefreshRequestPayload {
    /// Signed refresh version (legacy, Q-only, or negotiated).
    pub version: u32,
    /// Stable requester device identifier.
    pub requester_device_id: String,
    /// Stable target device identifier.
    pub target_device_id: String,
    /// Previously pinned requester protocol-identity fingerprint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requester_protocol_identity_fingerprint: Option<String>,
    /// Previously pinned target protocol-identity fingerprint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_protocol_identity_fingerprint: Option<String>,
    /// PQC suite wire identifiers requested from the target.
    pub requested_suite_wire_ids: Vec<u16>,
    /// Strict-PQC policy bit.
    #[serde(rename = "policyRequirePQC")]
    pub policy_require_pqc: bool,
    /// Classic-fallback policy bit; SKR-1 requires false.
    pub policy_allow_classic_fallback: bool,
    /// Canonical SKR-1 policy hash.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_hash_hex: Option<String>,
    /// Route authority scope; SKR-1 currently permits only `lan`.
    pub route_scope: String,
    /// Optional digest of the discovery endpoints used by the caller.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bonjour_endpoint_digest: Option<String>,
    /// Requester platform bound into the SKR-3 request hash.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// Requester OS version bound into the SKR-3 request hash.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    /// ABI2 policy identity when the requester permits Q-Periapt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub q_periapt_auth_profile: Option<String>,
    /// Request nonce, encoded as Base64 on the JSON wire.
    #[serde(with = "serde_base64")]
    pub nonce: Vec<u8>,
    /// Request creation time using Apple's reference epoch.
    pub sent_at: SwiftDateSeconds,
}

/// Apple SKR signed PQC KEM refresh response.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedKemRefreshPayload {
    /// Signed refresh version (legacy, Q-only, or negotiated).
    pub version: u32,
    /// Stable responder device identifier.
    pub device_id: String,
    /// Known responder identity aliases.
    pub aliases: Vec<String>,
    /// Exact Apple protocol-signing algorithm label.
    pub protocol_signing_algorithm: String,
    /// Protocol identity public key used to verify `signature`.
    #[serde(with = "serde_base64")]
    pub protocol_identity_public_key: Vec<u8>,
    /// Authoritative fingerprint of the protocol identity public key.
    pub protocol_identity_fingerprint: String,
    /// Requested PQC KEM public keys.
    pub kem_public_keys: Vec<KemPublicKeyInfo>,
    /// Stable identifier for this signed key set.
    pub key_id: String,
    /// Monotonic responder generation.
    pub generation: u64,
    /// Response creation time using Apple's reference epoch.
    pub sent_at: SwiftDateSeconds,
    /// Response expiry using Apple's reference epoch.
    pub expires_at: SwiftDateSeconds,
    /// Exact request nonce.
    #[serde(with = "serde_base64")]
    pub request_nonce: Vec<u8>,
    /// Canonical hash of the request that authorized this response.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_hash_hex: Option<String>,
    /// Strict-PQC policy bit.
    #[serde(rename = "policyRequirePQC")]
    pub policy_require_pqc: bool,
    /// Classic-fallback policy bit; SKR-1 requires false.
    pub policy_allow_classic_fallback: bool,
    /// Route authority scope; SKR-1 currently permits only `lan`.
    pub route_scope: String,
    /// Optional digest of the discovery endpoints used by the caller.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bonjour_endpoint_digest: Option<String>,
    /// Platform authenticated by SKR-2; absent in the legacy profile.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// OS version authenticated by SKR-2.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    /// Sorted responder capability set authenticated by SKR-3, possibly empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permitted_suite_wire_ids: Option<Vec<u16>>,
    /// ABI2 policy identity when the responder permits Q-Periapt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub q_periapt_auth_profile: Option<String>,
    /// Protocol-identity signature over the canonical versioned preimage.
    #[serde(with = "serde_base64")]
    pub signature: Vec<u8>,
}

impl std::fmt::Debug for SignedKemRefreshPayload {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SignedKemRefreshPayload")
            .field("version", &self.version)
            .field("kem_key_count", &self.kem_public_keys.len())
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

/// Diagnostic-only SKR-1 failure response.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KemRefreshFailurePayload {
    /// SKR-1 failure payload version.
    pub version: u32,
    /// Requester identifier copied from the rejected request.
    pub requester_device_id: String,
    /// Target identifier copied from the rejected request.
    pub target_device_id: String,
    /// Stable responder stage.
    pub stage: String,
    /// Stable non-secret reason code.
    pub reason_code: String,
    /// Diagnostic reason; callers must never treat it as authority evidence.
    pub reason: String,
    /// Canonical request hash when representable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_hash_hex: Option<String>,
    /// Failure creation time using Apple's reference epoch.
    pub sent_at: SwiftDateSeconds,
}

impl std::fmt::Debug for KemRefreshFailurePayload {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("KemRefreshFailurePayload")
            .field("version", &self.version)
            .field("stage", &self.stage)
            .field("reason_code", &self.reason_code)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Authenticated liveness update with optional current device metadata.
pub struct HeartbeatPayload {
    /// Account display name for the remote consent notice.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_display_name: Option<String>,
    /// Public Nebula account identifier; it is not a credential or trust grant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nebula_id: Option<String>,
    /// Sender timestamp using Apple's reference epoch.
    pub sent_at: SwiftDateSeconds,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Stable sender device identifier when available.
    pub device_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional user-visible device name.
    pub device_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional hardware model name.
    pub model_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional platform identifier.
    pub platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional operating-system version.
    pub os_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Optional processor or system-on-chip description.
    pub chip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Ordered remote-video formats accepted by the sender.
    pub remote_video_formats: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Authenticated liveness request.
pub struct PingPayload {
    /// Correlation identifier that the peer must echo in its pong.
    pub id: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Authenticated liveness response.
pub struct PongPayload {
    /// Correlation identifier copied from the matching ping.
    pub id: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum BusinessEnvelopeKind {
    RemoteDesktopFrame = 1,
    AudioStream = 2,
}

impl BusinessEnvelopeKind {
    fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::RemoteDesktopFrame),
            2 => Some(Self::AudioStream),
            _ => None,
        }
    }
}

/// Encrypted business payload envelope (v1).
///
/// Wire format (matches Swift):
/// - magic: "SBE1" (4)
/// - kind: u8 (1)
/// - timestampNs: u64 big-endian (8)
/// - payload: remaining bytes
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct BusinessEnvelope {
    pub(crate) kind: BusinessEnvelopeKind,
    pub(crate) timestamp_ns: u64,
    pub(crate) payload: Vec<u8>,
}

impl std::fmt::Debug for BusinessEnvelope {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BusinessEnvelope")
            .field("kind", &self.kind)
            .field("timestamp_ns", &self.timestamp_ns)
            .field("payload_bytes", &self.payload.len())
            .finish()
    }
}

impl BusinessEnvelope {
    const MAGIC: [u8; 4] = [0x53, 0x42, 0x45, 0x31]; // "SBE1"
    const HEADER_LEN: usize = 4 + 1 + 8;

    pub(crate) fn remote_desktop_frame(timestamp_ns: u64, payload: Vec<u8>) -> Self {
        Self {
            kind: BusinessEnvelopeKind::RemoteDesktopFrame,
            timestamp_ns,
            payload,
        }
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::HEADER_LEN + self.payload.len());
        out.extend_from_slice(&Self::MAGIC);
        out.push(self.kind as u8);
        out.extend_from_slice(&self.timestamp_ns.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    pub(crate) fn decode(data: &[u8]) -> Option<Self> {
        if data.len() < Self::HEADER_LEN {
            return None;
        }
        if data[0..4] != Self::MAGIC {
            return None;
        }
        let kind = BusinessEnvelopeKind::from_raw(data[4])?;
        let mut ts: u64 = 0;
        for b in &data[5..13] {
            ts = (ts << 8) | (*b as u64);
        }
        let payload = data[13..].to_vec();
        Some(Self {
            kind,
            timestamp_ns: ts,
            payload,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn swift_date_preserves_instants_before_unix_epoch() {
        let one_second_before_unix = std::time::UNIX_EPOCH - std::time::Duration::from_secs(1);
        assert_eq!(
            SwiftDateSeconds::from_system_time(one_second_before_unix),
            SwiftDateSeconds(-978_307_201.0)
        );
    }

    #[test]
    fn app_message_json_shape_matches_swift_external_tag() {
        let msg = AppMessage::Ping(PingPayload { id: 42 });
        let value = serde_json::to_value(&msg).unwrap();
        assert_eq!(value, json!({"ping": {"id": 42}}));
    }

    #[test]
    fn signed_kem_refresh_messages_use_exact_apple_tags_and_base64_fields() {
        let request = AppMessage::KemRefreshRequest(KemRefreshRequestPayload {
            platform: None,
            os_version: None,
            q_periapt_auth_profile: None,
            version: 1,
            requester_device_id: "requester-device-0001".to_string(),
            target_device_id: "target-device-0000001".to_string(),
            requester_protocol_identity_fingerprint: Some("a".repeat(64)),
            target_protocol_identity_fingerprint: Some("b".repeat(64)),
            requested_suite_wire_ids: vec![0x0012],
            policy_require_pqc: true,
            policy_allow_classic_fallback: false,
            policy_hash_hex: Some("c".repeat(64)),
            route_scope: "lan".to_string(),
            bonjour_endpoint_digest: None,
            nonce: vec![1, 2, 3],
            sent_at: SwiftDateSeconds(1.0),
        });
        let request_json = serde_json::to_value(&request).unwrap();
        assert_eq!(request_json["kemRefreshRequest"]["nonce"], "AQID");
        assert_eq!(
            serde_json::from_value::<AppMessage>(request_json).unwrap(),
            request
        );

        let response = AppMessage::SignedKemRefresh(SignedKemRefreshPayload {
            permitted_suite_wire_ids: None,
            q_periapt_auth_profile: None,
            version: 1,
            device_id: "target-device-0000001".to_string(),
            aliases: Vec::new(),
            protocol_signing_algorithm: "MLDSA65".to_string(),
            protocol_identity_public_key: vec![4, 5, 6],
            protocol_identity_fingerprint: "b".repeat(64),
            kem_public_keys: vec![KemPublicKeyInfo {
                suite_wire_id: 0x0012,
                public_key: vec![7, 8, 9],
            }],
            key_id: "skr1-key".to_string(),
            generation: 1,
            sent_at: SwiftDateSeconds(1.0),
            expires_at: SwiftDateSeconds(301.0),
            request_nonce: vec![1, 2, 3],
            request_hash_hex: Some("d".repeat(64)),
            policy_require_pqc: true,
            policy_allow_classic_fallback: false,
            route_scope: "lan".to_string(),
            bonjour_endpoint_digest: None,
            platform: None,
            os_version: None,
            signature: vec![10, 11, 12],
        });
        let response_json = serde_json::to_value(&response).unwrap();
        assert_eq!(
            response_json["signedKEMRefresh"]["protocolIdentityPublicKey"],
            "BAUG"
        );
        assert_eq!(response_json["signedKEMRefresh"]["signature"], "CgsM");
        assert_eq!(
            serde_json::from_value::<AppMessage>(response_json).unwrap(),
            response
        );

        let failure = AppMessage::KemRefreshFailure(KemRefreshFailurePayload {
            version: 1,
            requester_device_id: "requester-device-0001".to_string(),
            target_device_id: "target-device-0000001".to_string(),
            stage: "kem_refresh".to_string(),
            reason_code: "request_replay_detected".to_string(),
            reason: "request_replay_detected".to_string(),
            request_hash_hex: None,
            sent_at: SwiftDateSeconds(1.0),
        });
        let failure_json = serde_json::to_value(&failure).unwrap();
        assert!(failure_json.get("kemRefreshFailure").is_some());
        assert_eq!(
            serde_json::from_value::<AppMessage>(failure_json).unwrap(),
            failure
        );
    }

    #[test]
    fn clipboard_and_business_debug_report_lengths_without_content() {
        let clipboard = AppMessage::Clipboard(ClipboardPayload {
            mime_type: "private-mime-sentinel".to_string(),
            data_base64: "clipboard-content-sentinel".to_string(),
            sent_at: SwiftDateSeconds(1.0),
        });
        let clipboard_debug = format!("{clipboard:?}");
        assert!(clipboard_debug.contains("encoded_bytes: 26"));
        assert!(!clipboard_debug.contains("private-mime-sentinel"));
        assert!(!clipboard_debug.contains("clipboard-content-sentinel"));

        let envelope =
            BusinessEnvelope::remote_desktop_frame(7, b"desktop-frame-content-sentinel".to_vec());
        let envelope_debug = format!("{envelope:?}");
        assert!(envelope_debug.contains("payload_bytes: 30"));
        assert!(!envelope_debug.contains("desktop-frame-content-sentinel"));
    }

    #[test]
    fn pairing_identity_exchange_omits_optional_nil_fields() {
        let msg = AppMessage::PairingIdentityExchange(PairingIdentityExchangePayload {
            file_transfer_port: None,
            capabilities: None,
            account_display_name: None,
            nebula_id: None,
            protocol_identity_public_keys: None,
            device_id: "dev1".to_string(),
            kem_public_keys: vec![KemPublicKeyInfo {
                suite_wire_id: 1,
                public_key: vec![1, 2, 3],
            }],
            device_name: None,
            model_name: None,
            platform: None,
            os_version: None,
            chip: None,
            remote_video_formats: None,
            sent_at: SwiftDateSeconds(0.0),
        });
        let value = serde_json::to_value(&msg).unwrap();
        assert_eq!(
            value,
            json!({
                "pairingIdentityExchange": {
                    "deviceId": "dev1",
                    "kemPublicKeys": [{
                        "suiteWireId": 1,
                        "publicKey": "AQID"
                    }],
                    "sentAt": 0.0
                }
            })
        );
    }

    #[test]
    fn pairing_identity_exchange_serializes_remote_video_formats_when_present() {
        let msg = AppMessage::PairingIdentityExchange(PairingIdentityExchangePayload {
            file_transfer_port: None,
            capabilities: None,
            account_display_name: None,
            nebula_id: None,
            protocol_identity_public_keys: None,
            device_id: "dev1".to_string(),
            kem_public_keys: Vec::new(),
            device_name: None,
            model_name: None,
            platform: None,
            os_version: None,
            chip: None,
            remote_video_formats: Some(vec!["jpeg".to_string(), "h264".to_string()]),
            sent_at: SwiftDateSeconds(0.0),
        });

        let value = serde_json::to_value(&msg).unwrap();
        assert_eq!(
            value,
            json!({
                "pairingIdentityExchange": {
                    "deviceId": "dev1",
                    "kemPublicKeys": [],
                    "remoteVideoFormats": ["jpeg", "h264"],
                    "sentAt": 0.0
                }
            })
        );
    }

    #[test]
    fn app_message_deserializes_swift_associated_value_shape() {
        let value = json!({
            "heartbeat": {
                "_0": {
                    "sentAt": 0.0,
                    "remoteVideoFormats": ["jpeg"]
                }
            }
        });

        let decoded: AppMessage = serde_json::from_value(value).unwrap();
        assert_eq!(
            decoded,
            AppMessage::Heartbeat(HeartbeatPayload {
                account_display_name: None,
                nebula_id: None,
                sent_at: SwiftDateSeconds(0.0),
                device_id: None,
                device_name: None,
                model_name: None,
                platform: None,
                os_version: None,
                chip: None,
                remote_video_formats: Some(vec!["jpeg".to_string()]),
            })
        );
    }

    #[test]
    fn app_message_deserializes_legacy_plain_shape() {
        let value = json!({
            "pairingIdentityExchange": {
                "deviceId": "dev1",
                "kemPublicKeys": [],
                "sentAt": 0.0
            }
        });

        let decoded: AppMessage = serde_json::from_value(value).unwrap();
        assert_eq!(
            decoded,
            AppMessage::PairingIdentityExchange(PairingIdentityExchangePayload {
                file_transfer_port: None,
                capabilities: None,
                account_display_name: None,
                nebula_id: None,
                protocol_identity_public_keys: None,
                device_id: "dev1".to_string(),
                kem_public_keys: Vec::new(),
                device_name: None,
                model_name: None,
                platform: None,
                os_version: None,
                chip: None,
                remote_video_formats: None,
                sent_at: SwiftDateSeconds(0.0),
            })
        );
    }

    #[test]
    fn app_message_rejects_multiple_or_unknown_top_level_tags() {
        let multiple = json!({
            "ping": {"id": 1},
            "pong": {"id": 1}
        });
        assert!(serde_json::from_value::<AppMessage>(multiple).is_err());

        let known_and_unknown = json!({
            "ping": {"id": 1},
            "futureMessage": {}
        });
        assert!(serde_json::from_value::<AppMessage>(known_and_unknown).is_err());

        let unknown = json!({"futureMessage": {}});
        assert!(serde_json::from_value::<AppMessage>(unknown).is_err());
    }

    #[test]
    fn app_message_rejects_ambiguous_swift_wrapper() {
        let ambiguous = json!({
            "ping": {
                "_0": {"id": 1},
                "extra": true
            }
        });
        assert!(serde_json::from_value::<AppMessage>(ambiguous).is_err());
    }

    #[test]
    fn business_envelope_roundtrip() {
        let env = BusinessEnvelope::remote_desktop_frame(123, b"hello".to_vec());
        let encoded = env.encode();
        let decoded = BusinessEnvelope::decode(&encoded).unwrap();
        assert_eq!(decoded, env);
    }
}
