//! Version-eight invitations use an admitted control-plane lease. The QR is a
//! rendezvous hint. The redeemed authority must match before the PQ handshake.
use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

const PREFIX: &str = "skybridge://connect/";
const MAX_LINK: usize = 2048;
fn invalid() -> SignalingControlError {
    SignalingControlError::MalformedResponse {
        class: "invalid_qr_invitation",
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// A bounded Apple-compatible server-backed invitation, containing a short-lived bearer token.
pub struct QrInvitation {
    #[serde(rename = "v")]
    version: u8,
    #[serde(rename = "s")]
    session: String,
    #[serde(rename = "q")]
    bootstrap: String,
    #[serde(rename = "r")]
    origin: String,
    #[serde(rename = "d")]
    device: String,
    #[serde(rename = "n")]
    name: String,
    #[serde(rename = "y")]
    platform: String,
    #[serde(rename = "o")]
    os: String,
    #[serde(rename = "a")]
    algorithm: String,
    #[serde(rename = "f")]
    fingerprint: String,
    #[serde(rename = "e")]
    expires_ms: i64,
}
impl QrInvitation {
    /// Decode the canonical link and reject expired, malformed or unsupported invitations.
    pub fn parse(link: &str, now_ms: i64) -> Result<Self, SignalingControlError> {
        if link.len() > MAX_LINK {
            return Err(invalid());
        }
        let body = URL_SAFE_NO_PAD
            .decode(link.strip_prefix(PREFIX).ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
        let value: Self = serde_json::from_slice(&body).map_err(|_| invalid())?;
        value.validate(now_ms)?;
        Ok(value)
    }
    fn validate(&self, now_ms: i64) -> Result<(), SignalingControlError> {
        if self.version != 8
            || self.expires_ms <= now_ms
            || self.expires_ms > now_ms.saturating_add(i64::from(MAX_LEASE_SECONDS) * 1000)
        {
            return Err(invalid());
        }
        validate_wire_value(&self.session, MAX_SESSION_ID_BYTES, "invalid_qr_session")?;
        if !self
            .session
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return Err(invalid());
        }
        validate_wire_value(&self.bootstrap, MAX_SESSION_TOKEN_BYTES, "invalid_qr_token")?;
        validate_wire_value(&self.name, 512, "invalid_qr_name")?;
        validate_wire_value(&self.platform, 32, "invalid_qr_platform")?;
        validate_wire_value(&self.os, 128, "invalid_qr_os")?;
        validate_current_path_origin(&self.origin)?;
        validate_remote_authority_fields(&self.device, &self.algorithm, &self.fingerprint)
    }
    /// Signaling room identifier used to keep duplicate joins single-flight.
    pub fn session_id(&self) -> &str {
        &self.session
    }
    /// Display name asserted by the invitation. The signaling response authenticates its separate protocol identity.
    pub fn name(&self) -> &str {
        &self.name
    }
    fn check_binding(
        &self,
        lease: &LookupLease,
        expected_origin: &str,
    ) -> Result<(), SignalingControlError> {
        if lease.session_id != self.session
            || lease.initiator_device_id != self.device
            || lease.initiator_protocol_signing_algorithm != self.algorithm
            || lease.initiator_protocol_public_key_fingerprint != self.fingerprint
            || validate_current_path_origin(&lease.signaling_server_origin)? != expected_origin
            || validate_current_path_origin(&self.origin)? != expected_origin
        {
            return Err(SignalingControlError::IdentityBindingMismatch);
        }
        Ok(())
    }
}

/// Credentials of one admitted room with its independently scoped invitation.
pub struct HostedSession {
    /// Room assigned by the configured signaling service.
    pub session_id: String,
    /// Initiator credential, never included in the displayed invitation.
    pub initiator_token: String,
    /// Session-scoped authorization to request TURN credentials.
    pub turn_admission_token: String,
    /// Maximum lifetime of the invitation, in seconds.
    pub expires_in: i32,
    /// Validated origin of the current signaling path.
    pub signaling_server_origin: String,
    /// WebSocket path returned by the admission service.
    pub ws_path: String,
    /// Presentation delivered only while this room owns its invitation.
    pub invitation: HostedInvitation,
}
/// Public invitation presented by the host, separate from session credentials.
pub enum HostedInvitation {
    /// Human-entered short code.
    Code(String),
    /// A QR link containing only the responder bootstrap credential.
    Qr(String),
}
impl From<RegisterCodeLease> for HostedSession {
    fn from(r: RegisterCodeLease) -> Self {
        Self {
            session_id: r.session_id,
            initiator_token: r.initiator_token,
            turn_admission_token: r.turn_admission_token,
            expires_in: r.expires_in,
            signaling_server_origin: r.signaling_server_origin,
            ws_path: r.ws_path,
            invitation: HostedInvitation::Code(r.code),
        }
    }
}

impl SignalingControlClient {
    /// Redeem through the configured server, never a server chosen by a scanned image.
    pub async fn redeem_qr(
        &self,
        qr: &QrInvitation,
        binding: &ProtocolIdentityBinding,
        identity: &LocalIdentity,
    ) -> Result<LookupLease, SignalingControlError> {
        qr.validate(time::Timestamp::now().as_milliseconds())?;
        let origin = canonical_origin_for_url(&self.base_url);
        if validate_current_path_origin(&qr.origin)? != origin {
            return Err(SignalingControlError::IdentityBindingMismatch);
        }
        let admission = self.issue_admission_lease(binding, identity).await?;
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Response {
            session_id: String,
            session_token: String,
            turn_admission_token: String,
            expires_in: i32,
            signaling_server_origin: String,
            ws_path: String,
            initiator_device_id: String,
            initiator_protocol_signing_algorithm: String,
            initiator_protocol_public_key_fingerprint: String,
        }
        let body = serde_json::json!({"sessionId":qr.session,"qrBootstrapToken":qr.bootstrap});
        let id = uuid::Uuid::new_v4().to_string();
        let r: Response = self
            .perform_json_request(
                "/api/webrtc/redeem-session",
                reqwest::Method::POST,
                &[],
                Some(&body),
                false,
                &[
                    ("X-SkyBridge-Admission", admission.admission_token.as_str()),
                    ("Idempotency-Key", &id),
                ],
            )
            .await?;
        let lease = LookupLease {
            found: true,
            session_id: r.session_id,
            responder_token: r.session_token,
            turn_admission_token: r.turn_admission_token,
            expires_in: r.expires_in,
            signaling_server_origin: r.signaling_server_origin,
            ws_path: r.ws_path,
            initiator_device_id: r.initiator_device_id,
            initiator_protocol_signing_algorithm: r.initiator_protocol_signing_algorithm,
            initiator_protocol_public_key_fingerprint: r.initiator_protocol_public_key_fingerprint,
            initiator_device_name: Some(qr.name.clone()),
        };
        validate_lookup_lease(&lease)?;
        qr.validate(time::Timestamp::now().as_milliseconds())?;
        qr.check_binding(&lease, &origin)?;
        Ok(lease)
    }
    /// Create a short-lived QR room through the same authenticated admission service as connection codes.
    pub async fn register_qr(
        &self,
        binding: &ProtocolIdentityBinding,
        identity: &LocalIdentity,
        name: &str,
    ) -> Result<HostedSession, SignalingControlError> {
        let admission = self.issue_admission_lease(binding, identity).await?;
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Response {
            session_id: String,
            session_token: String,
            qr_bootstrap_token: String,
            turn_admission_token: String,
            expires_in: i32,
            signaling_server_origin: String,
            ws_path: String,
        }
        let body = serde_json::json!({"ttlSeconds":300});
        let id = uuid::Uuid::new_v4().to_string();
        let r: Response = self
            .perform_json_request(
                "/api/webrtc/register-session",
                reqwest::Method::POST,
                &[],
                Some(&body),
                false,
                &[
                    ("X-SkyBridge-Admission", admission.admission_token.as_str()),
                    ("Idempotency-Key", &id),
                ],
            )
            .await?;
        validate_session_lease_fields(
            &r.session_id,
            &r.session_token,
            &r.turn_admission_token,
            r.expires_in,
            &r.signaling_server_origin,
            &r.ws_path,
        )?;
        if validate_current_path_origin(&r.signaling_server_origin)?
            != canonical_origin_for_url(&self.base_url)
        {
            return Err(SignalingControlError::IdentityBindingMismatch);
        }
        let now = time::Timestamp::now().as_milliseconds();
        let invite = QrInvitation {
            version: 8,
            session: r.session_id.clone(),
            bootstrap: r.qr_bootstrap_token,
            origin: r.signaling_server_origin.clone(),
            device: binding.device_id.clone(),
            name: name.to_owned(),
            platform: "linux".into(),
            os: std::env::consts::OS.into(),
            algorithm: binding.protocol_signing_algorithm.protocol_name().into(),
            fingerprint: binding.protocol_public_key_fingerprint.clone(),
            expires_ms: now + i64::from(r.expires_in.min(300)) * 1000,
        };
        invite.validate(now)?;
        let payload = serde_json::to_vec(&invite).map_err(|_| invalid())?;
        let text = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(payload));
        if text.len() > MAX_LINK {
            return Err(invalid());
        }
        Ok(HostedSession {
            invitation: HostedInvitation::Qr(text),
            session_id: r.session_id,
            initiator_token: r.session_token,
            turn_admission_token: r.turn_admission_token,
            expires_in: r.expires_in.min(300),
            signaling_server_origin: r.signaling_server_origin,
            ws_path: r.ws_path,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn invite() -> QrInvitation {
        QrInvitation {
            version: 8,
            session: "DEMORENDEZVOUS09".into(),
            bootstrap: "public-test-token".into(),
            origin: "https://signal.example.org".into(),
            device: "mac-fixture-device-001".into(),
            name: "Mac".into(),
            platform: "macOS".into(),
            os: "27".into(),
            algorithm: SignatureAlgorithm::MlDsa65.protocol_name().into(),
            fingerprint: "a".repeat(64),
            expires_ms: 300_000,
        }
    }
    #[test]
    fn rejects_short_identity_before_contacting_the_server() {
        let mut qr = invite();
        qr.device = "too-short".into();
        assert!(qr.validate(0).is_err());
    }

    #[test]
    fn scanning_does_not_authorize_another_origin_key_device_or_expired_room() {
        let qr = invite();
        let link = format!(
            "{PREFIX}{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&qr).unwrap())
        );
        assert!(QrInvitation::parse(&link, 0).is_ok());
        assert!(QrInvitation::parse(&link, 300_000).is_err());
        let mut lease = LookupLease {
            found: true,
            session_id: qr.session.clone(),
            responder_token: "test".into(),
            turn_admission_token: "turn".into(),
            expires_in: 90,
            signaling_server_origin: qr.origin.clone(),
            ws_path: "/ws".into(),
            initiator_device_id: qr.device.clone(),
            initiator_protocol_signing_algorithm: qr.algorithm.clone(),
            initiator_protocol_public_key_fingerprint: qr.fingerprint.clone(),
            initiator_device_name: None,
        };
        assert!(qr.check_binding(&lease, &qr.origin).is_ok());
        assert!(
            qr.check_binding(&lease, "https://other.example.org")
                .is_err()
        );
        lease.initiator_protocol_public_key_fingerprint = "b".repeat(64);
        assert!(qr.check_binding(&lease, &qr.origin).is_err());
        lease.initiator_protocol_public_key_fingerprint = qr.fingerprint.clone();
        lease.initiator_device_id = "another-fixture-device".into();
        assert!(qr.check_binding(&lease, &qr.origin).is_err());
    }
}
