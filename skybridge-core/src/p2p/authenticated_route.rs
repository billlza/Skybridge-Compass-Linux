//! Apple current-path endpoint advertisements. An advertisement is advisory:
//! validating it does not approve pairing, authorize a transfer, or dial a host.

use serde::{Deserialize, Serialize};

use super::SwiftDateSeconds;
#[cfg(any(feature = "webrtc", test))]
use crate::webrtc::AppSecureBinding;

/// Endpoint advertisement encrypted on the authenticated WebRTC control lane.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatedRouteBindingPayload {
    /// Contract version, currently one.
    pub version: u32,
    /// File-transfer or remote-desktop service kind.
    pub kind: String,
    /// Exact DNS-SD service type.
    pub service_type: String,
    /// Resolved DNS-SD instance name.
    pub instance_name: String,
    /// Host advertised by the authenticated peer.
    pub host_name: String,
    /// Advertised TCP port.
    pub port: u16,
    /// Provenance marker required by the current-path contract.
    pub endpoint_provenance: String,
    /// Sender's authenticated device ID.
    pub local_device_id: String,
    /// Intended recipient's device ID.
    pub remote_device_id: String,
    /// Sender's authoritative protocol fingerprint.
    pub route_authority_protocol_public_key_fingerprint: String,
    /// Recipient's authoritative protocol fingerprint.
    pub remote_protocol_public_key_fingerprint: String,
    /// Current SBWC session commitment.
    pub session_hash_hex: String,
    /// Current SBWC transcript commitment.
    pub transcript_prefix_hex: String,
    /// Creation time in Apple's reference epoch.
    pub sent_at: SwiftDateSeconds,
    /// Expiration time in Apple's reference epoch.
    pub expires_at: SwiftDateSeconds,
    /// Sixteen random bytes encoded as Swift Data.
    #[serde(with = "super::business::serde_base64")]
    pub nonce: Vec<u8>,
}

impl std::fmt::Debug for AuthenticatedRouteBindingPayload {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthenticatedRouteBindingPayload")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// Recognized service carried by a verified route advertisement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthenticatedRouteKind {
    /// Encrypted file-transfer endpoint.
    FileTransfer,
    /// Encrypted remote-desktop endpoint.
    RemoteDesktop,
}

#[cfg(any(feature = "webrtc", test))]
pub(crate) struct RouteBindingContext<'a> {
    pub local_device_id: &'a str,
    pub local_fingerprint: &'a str,
    pub remote_device_id: &'a str,
    pub remote_fingerprint: &'a str,
    pub binding: AppSecureBinding,
    pub now: SwiftDateSeconds,
}

#[cfg(any(feature = "webrtc", test))]
impl AuthenticatedRouteBindingPayload {
    pub(crate) fn validate(
        &self,
        context: RouteBindingContext<'_>,
    ) -> Result<AuthenticatedRouteKind, &'static str> {
        if self.version != 1 || self.endpoint_provenance != "resolved-dns-sd-endpoint" {
            return Err("unsupported route binding version or provenance");
        }
        if self.local_device_id != context.remote_device_id
            || self.remote_device_id != context.local_device_id
            || context.local_device_id.is_empty()
            || context.remote_device_id.is_empty()
        {
            return Err("route binding device identity mismatch");
        }
        let canonical_fingerprint = |value: &str| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        };
        if !canonical_fingerprint(context.local_fingerprint)
            || !canonical_fingerprint(context.remote_fingerprint)
            || self.route_authority_protocol_public_key_fingerprint != context.remote_fingerprint
            || self.remote_protocol_public_key_fingerprint != context.local_fingerprint
        {
            return Err("route binding protocol authority mismatch");
        }
        if self.session_hash_hex != context.binding.session_hash_hex()
            || self.transcript_prefix_hex != context.binding.transcript_prefix_hex()
        {
            return Err("route binding session commitment mismatch");
        }
        if !self.sent_at.0.is_finite()
            || !self.expires_at.0.is_finite()
            || !context.now.0.is_finite()
            || self.sent_at > self.expires_at
            || self.expires_at <= context.now
        {
            return Err("route binding expired or has an invalid time window");
        }
        let endpoint_token = |value: &str, max: usize| {
            !value.is_empty()
                && value.len() <= max
                && value.trim() == value
                && !value.chars().any(char::is_control)
                && !value.contains(['/', '\\'])
        };
        if self.port == 0
            || !endpoint_token(&self.host_name, 253)
            || !endpoint_token(&self.instance_name, 1_024)
            || self.nonce.len() != 16
        {
            return Err("route binding endpoint or nonce is invalid");
        }
        match (self.kind.as_str(), self.service_type.as_str()) {
            ("fileTransfer", "_skybridge-xfer._tcp" | "_skybridge-transfer._tcp") => {
                Ok(AuthenticatedRouteKind::FileTransfer)
            }
            ("remoteDesktop", "_skybridge-rd._tcp" | "_skybridge-remote._tcp") => {
                Ok(AuthenticatedRouteKind::RemoteDesktop)
            }
            _ => Err("unsupported route binding kind or service"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::AppMessage;
    use crate::webrtc::{
        AppSecureDirection, AppSecurePacketType, DecodedApplicationPayload,
        decode_application_payload,
    };

    fn fixture() -> AuthenticatedRouteBindingPayload {
        let source: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/apple-authenticated-route-binding.json"
        ))
        .unwrap();
        let bytes = serde_json::to_vec(&source["wire"]).unwrap();
        let DecodedApplicationPayload::Control(AppMessage::AuthenticatedRouteBinding(payload)) =
            decode_application_payload(AppSecurePacketType::AppControl, &bytes).unwrap()
        else {
            panic!("production Apple payload must reach the route-binding handler")
        };
        payload
    }

    fn context<'a>(
        local_fingerprint: &'a str,
        remote_fingerprint: &'a str,
    ) -> RouteBindingContext<'a> {
        RouteBindingContext {
            local_device_id: "local-device",
            local_fingerprint,
            remote_device_id: "remote-device",
            remote_fingerprint,
            binding: AppSecureBinding {
                session_hash: 0x0102030405060708,
                transcript_prefix: 0x1112131415161718,
                send_direction: AppSecureDirection::InitiatorToResponder,
            },
            now: SwiftDateSeconds(800000030.0),
        }
    }

    #[test]
    fn production_apple_route_payload_is_admitted_without_cross_lane_fallback() {
        let payload = fixture();
        let local = "b".repeat(64);
        let remote = "a".repeat(64);
        assert_eq!(
            payload.validate(context(&local, &remote)),
            Ok(AuthenticatedRouteKind::FileTransfer)
        );
        let encoded = serde_json::to_vec(&AppMessage::AuthenticatedRouteBinding(payload)).unwrap();
        for lane in [
            AppSecurePacketType::FileTransfer,
            AppSecurePacketType::RemoteControl,
            AppSecurePacketType::RemoteDesktop,
        ] {
            assert!(decode_application_payload(lane, &encoded).is_err());
        }
    }

    #[test]
    fn route_binding_cannot_rebind_a_peer_recipient_or_key_epoch() {
        let local = "b".repeat(64);
        let remote = "a".repeat(64);
        for mutate in [
            |p: &mut AuthenticatedRouteBindingPayload| p.local_device_id.push('x'),
            |p: &mut AuthenticatedRouteBindingPayload| p.remote_device_id.push('x'),
            |p: &mut AuthenticatedRouteBindingPayload| {
                p.route_authority_protocol_public_key_fingerprint = "c".repeat(64)
            },
            |p: &mut AuthenticatedRouteBindingPayload| {
                p.remote_protocol_public_key_fingerprint = "c".repeat(64)
            },
            |p: &mut AuthenticatedRouteBindingPayload| p.session_hash_hex = "0".repeat(16),
            |p: &mut AuthenticatedRouteBindingPayload| p.transcript_prefix_hex = "0".repeat(16),
            |p: &mut AuthenticatedRouteBindingPayload| p.expires_at = SwiftDateSeconds(800000030.0),
            |p: &mut AuthenticatedRouteBindingPayload| p.sent_at = SwiftDateSeconds(f64::NAN),
            |p: &mut AuthenticatedRouteBindingPayload| p.sent_at = SwiftDateSeconds(800000121.0),
            |p: &mut AuthenticatedRouteBindingPayload| p.port = 0,
            |p: &mut AuthenticatedRouteBindingPayload| p.host_name = "../host".into(),
            |p: &mut AuthenticatedRouteBindingPayload| p.instance_name = "\nsecret".into(),
            |p: &mut AuthenticatedRouteBindingPayload| p.nonce.clear(),
            |p: &mut AuthenticatedRouteBindingPayload| p.service_type = "_ssh._tcp".into(),
            |p: &mut AuthenticatedRouteBindingPayload| p.version = 2,
        ] {
            let mut payload = fixture();
            mutate(&mut payload);
            assert!(payload.validate(context(&local, &remote)).is_err());
        }
    }
}
