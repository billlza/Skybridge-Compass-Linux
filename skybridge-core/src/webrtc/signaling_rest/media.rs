//! Role-bound media admission. Relay credentials always come from the local
//! signaling lease; a peer's advertised relay token is never used as ours.
use super::*;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

/// Local role fixed by the authenticated signaling lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaRelayRole {
    /// Owner who registered the connection code.
    Initiator,
    /// Peer who redeemed that exact code.
    Responder,
}
/// Validated local-role relay endpoint, with redacted debug output.
pub struct MediaRelayLease {
    /// Session bound by both admission and relay responses.
    pub session_id: String,
    /// Local signaling role.
    pub role: MediaRelayRole,
    /// Local relay credential and expiration.
    pub endpoint: crate::webrtc::MediaAudioEndpointWire,
    /// Relay datagram budget.
    pub max_packet_bytes: usize,
}
impl MediaRelayLease {
    /// Information a viewer can advertise to a remote sender. The bind
    /// credential remains with its own signaling role.
    pub fn receiver_hint(&self) -> crate::webrtc::MediaAudioEndpointWire {
        crate::webrtc::MediaAudioEndpointWire {
            host: self.endpoint.host.clone(),
            port: self.endpoint.port,
            relay_token: None,
            expires_at: self.endpoint.expires_at,
        }
    }
}
impl fmt::Debug for MediaRelayLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaRelayLease")
            .field("role", &self.role)
            .field("max_packet_bytes", &self.max_packet_bytes)
            .finish_non_exhaustive()
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Admission {
    session_id: String,
    role: MediaRelayRole,
    media_admission_token: String,
    expires_in: i32,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Lease {
    mode: String,
    session_id: String,
    role: MediaRelayRole,
    endpoint: Endpoint,
    lease_token: String,
    expires_at: i64,
    ttl: i32,
    max_packet_bytes: usize,
}
#[derive(Deserialize)]
struct Endpoint {
    host: String,
    port: u16,
}
fn malformed() -> SignalingControlError {
    SignalingControlError::MalformedResponse {
        class: "invalid_local_media_lease",
    }
}
impl Lease {
    fn validate(
        self,
        session_id: &str,
        role: MediaRelayRole,
        now: f64,
    ) -> Result<MediaRelayLease, SignalingControlError> {
        let expires = if self.expires_at >= 1_000_000_000_000 {
            self.expires_at as f64 / 1000.0
        } else {
            self.expires_at as f64
        };
        let host = self.endpoint.host.trim();
        if self.mode != "skybridge-pqc-media-v1"
            || self.session_id != session_id
            || self.role != role
            || !(1..=MAX_LEASE_SECONDS).contains(&self.ttl)
            || !now.is_finite()
            || expires <= now
            || expires > now + f64::from(self.ttl) + 60.0
            || host.is_empty()
            || host.len() > 253
            || host.chars().any(|c| c.is_control() || c.is_whitespace())
            || self.endpoint.port == 0
            || !valid_credential_value(&self.lease_token, MAX_CREDENTIAL_HEADER_BYTES)
            || self
                .lease_token
                .bytes()
                .any(|byte| !byte.is_ascii_graphic())
            || self.max_packet_bytes < crate::media::MEDIA_PACKET_MAX_LEN
            || self.max_packet_bytes > 65_507
        {
            return Err(malformed());
        }
        // Validate DNS/IP syntax without accepting a URL, userinfo, path or port.
        if host.parse::<std::net::IpAddr>().is_err() && url::Host::parse(host).is_err() {
            return Err(malformed());
        }
        Ok(MediaRelayLease {
            session_id: self.session_id,
            role: self.role,
            endpoint: crate::webrtc::MediaAudioEndpointWire {
                host: host.into(),
                port: self.endpoint.port,
                relay_token: Some(self.lease_token),
                expires_at: Some(expires),
            },
            max_packet_bytes: self.max_packet_bytes,
        })
    }
}
impl SignalingControlClient {
    /// Refresh one local media admission, then obtain its exact role-bound
    /// relay lease using the existing bounded, same-origin HTTP client.
    pub async fn request_local_media_lease(
        &self,
        session_id: &str,
        session_token: &str,
        role: MediaRelayRole,
    ) -> Result<MediaRelayLease, SignalingControlError> {
        if session_id.is_empty()
            || session_id.len() > MAX_SESSION_ID_BYTES
            || session_token.is_empty()
            || session_token.len() > MAX_SESSION_TOKEN_BYTES
        {
            return Err(SignalingControlError::MissingLeaseCredential);
        }
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Body<'a> {
            session_id: &'a str,
            role: MediaRelayRole,
        }
        let admission: Admission = self
            .perform_json_request(
                "/api/media/admission/refresh",
                reqwest::Method::POST,
                &[],
                Some(&Body { session_id, role }),
                false,
                &[("X-SkyBridge-Session", session_token)],
            )
            .await?;
        if admission.session_id != session_id
            || admission.role != role
            // A refreshed admission lasts 120 s on the current service.
            // Redeem immediately. Only the subsequent UDP lease controls media.
            || !(1..=MAX_LEASE_SECONDS).contains(&admission.expires_in)
            || !valid_credential_value(&admission.media_admission_token, MAX_CREDENTIAL_HEADER_BYTES)
            || admission.media_admission_token.bytes().any(|byte| !byte.is_ascii_graphic())
        {
            return Err(malformed());
        }
        let lease: Lease = self
            .perform_json_request(
                "/api/media/lease",
                reqwest::Method::POST,
                &[],
                Some(&serde_json::json!({})),
                false,
                &[(
                    "X-SkyBridge-Media-Admission",
                    &admission.media_admission_token,
                )],
            )
            .await?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| malformed())?
            .as_secs_f64();
        lease.validate(session_id, role, now)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn lease() -> Lease {
        Lease {
            mode: "skybridge-pqc-media-v1".into(),
            session_id: "exact-session".into(),
            role: MediaRelayRole::Initiator,
            endpoint: Endpoint {
                host: "relay.example.com".into(),
                port: 42000,
            },
            lease_token: "local-credential".into(),
            expires_at: 1_800_000_060_000,
            ttl: 60,
            max_packet_bytes: crate::media::MEDIA_PACKET_MAX_LEN,
        }
    }
    #[test]
    fn relay_lease_binds_role_session_expiry_and_datagram_budget() {
        assert!(
            lease()
                .validate("exact-session", MediaRelayRole::Initiator, 1_800_000_000.0)
                .is_ok()
        );
        assert!(
            lease()
                .validate("other-session", MediaRelayRole::Initiator, 1_800_000_000.0)
                .is_err()
        );
        assert!(
            lease()
                .validate("exact-session", MediaRelayRole::Responder, 1_800_000_000.0)
                .is_err()
        );
        assert!(
            lease()
                .validate("exact-session", MediaRelayRole::Initiator, 1_800_000_060.0)
                .is_err()
        );
        let mut unsupported = lease();
        unsupported.mode = "other".into();
        assert!(
            unsupported
                .validate("exact-session", MediaRelayRole::Initiator, 1_800_000_000.0)
                .is_err()
        );
        let mut small = lease();
        small.max_packet_bytes = 32;
        assert!(
            small
                .validate("exact-session", MediaRelayRole::Initiator, 1_800_000_000.0)
                .is_err()
        );
        let mut url = lease();
        url.endpoint.host = "https://relay.example.com".into();
        assert!(
            url.validate("exact-session", MediaRelayRole::Initiator, 1_800_000_000.0)
                .is_err()
        );
        let debug = format!(
            "{:?}",
            lease()
                .validate("exact-session", MediaRelayRole::Initiator, 1_800_000_000.0)
                .unwrap()
        );
        assert!(!debug.contains("local-credential"));
    }
}
