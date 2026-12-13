use std::fmt;
use std::time::Duration;

use base64::Engine;
use reqwest::header::{HeaderName, HeaderValue};
use tracing::{debug, warn};
use url::{Host, Url};

use crate::crypto::provider::CryptoProvider;
use crate::crypto::signature::{SignatureAlgorithm, compute_authoritative_public_key_fingerprint};
use crate::crypto::suite::CryptoSuiteId;
use crate::p2p::LocalIdentity;

use super::SignalingVersionInfo;
use super::signaling::MAX_SIGNALING_VERSION_BYTES;

const CONTROL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const CONTROL_TOTAL_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONTROL_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_AUTHORIZATION_HEADER_BYTES: usize = 4_103;
const MAX_CREDENTIAL_HEADER_BYTES: usize = 4 * 1024;
const MAX_DEVICE_ID_HEADER_BYTES: usize = 128;
const MAX_TENANT_ID_HEADER_BYTES: usize = 512;
const MAX_SESSION_ID_BYTES: usize = 512;
const MAX_SESSION_TOKEN_BYTES: usize = 4 * 1024;
const MAX_CONNECTION_CODE_BYTES: usize = 16;
const MAX_WEBSOCKET_PATH_BYTES: usize = 256;
const MAX_LEASE_SECONDS: i32 = 24 * 60 * 60;
const CONNECTION_CODE_ALPHABET: &str = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const REDACTED: &str = "<redacted>";
mod account_devices;
mod media;
mod qr;
pub use media::{MediaRelayLease, MediaRelayRole};
pub use qr::{HostedInvitation, HostedSession, QrInvitation};

/// Locally asserted current-path identity binding used for signaling control
/// plane requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolIdentityBinding {
    device_id: String,
    protocol_signing_algorithm: SignatureAlgorithm,
    protocol_public_key_bytes: Vec<u8>,
    protocol_public_key_fingerprint: String,
}

impl ProtocolIdentityBinding {
    /// Constructs an immutable binding and computes its authoritative fingerprint.
    pub fn new(
        device_id: impl Into<String>,
        protocol_signing_algorithm: SignatureAlgorithm,
        protocol_public_key: &[u8],
    ) -> Result<Self, SignalingControlError> {
        let device_id =
            normalize_device_id(&device_id.into()).ok_or(SignalingControlError::InvalidDeviceId)?;
        if protocol_public_key.is_empty() {
            return Err(SignalingControlError::InvalidProtocolPublicKey);
        }
        Ok(Self {
            device_id,
            protocol_signing_algorithm,
            protocol_public_key_bytes: protocol_public_key.to_vec(),
            protocol_public_key_fingerprint: compute_authoritative_public_key_fingerprint(
                protocol_signing_algorithm,
                protocol_public_key,
            ),
        })
    }
}

/// Remote authority learned from the control plane for current-path trust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentPathRemoteAuthority {
    /// Canonical device identifier authenticated by the current signaling path.
    pub device_id: String,
    /// Signature algorithm used by the device's protocol authority.
    pub protocol_signing_algorithm: SignatureAlgorithm,
    /// Canonical fingerprint of the protocol signing public key.
    pub protocol_public_key_fingerprint: String,
    /// Optional display name supplied by the authenticated remote device.
    pub device_name: Option<String>,
}

/// Validated initiator lease returned after registering a connection code.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterCodeLease {
    /// Short-lived human-entered connection code.
    pub code: String,
    /// Signaling session identifier bound to this lease.
    pub session_id: String,
    /// Initiator credential used to join the signaling session.
    #[serde(alias = "sessionToken")]
    pub initiator_token: String,
    /// Capability used to request TURN credentials for this session.
    #[serde(default)]
    pub turn_admission_token: String,
    /// Lease lifetime reported by the control plane, in seconds.
    pub expires_in: i32,
    /// Canonical signaling origin to which this lease is bound.
    pub signaling_server_origin: String,
    /// Required server-selected signaling URI path; never inferred from local settings.
    pub ws_path: String,
}

impl fmt::Debug for RegisterCodeLease {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RegisterCodeLease")
            .field("code", &REDACTED)
            .field("session_id", &REDACTED)
            .field("initiator_token", &REDACTED)
            .field("turn_admission_token", &REDACTED)
            .field("expires_in", &self.expires_in)
            .field("signaling_server_origin", &REDACTED)
            .field("ws_path", &REDACTED)
            .finish()
    }
}

/// Validated responder lease returned after redeeming a connection code.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LookupLease {
    /// Whether the control plane found the requested code.
    pub found: bool,
    /// Signaling session identifier bound to this lease.
    pub session_id: String,
    /// Responder credential used to join the signaling session.
    #[serde(alias = "sessionToken")]
    pub responder_token: String,
    /// Capability used to request TURN credentials for this session.
    #[serde(default)]
    pub turn_admission_token: String,
    /// Lease lifetime reported by the control plane, in seconds.
    pub expires_in: i32,
    /// Canonical signaling origin to which this lease is bound.
    pub signaling_server_origin: String,
    /// Required server-selected signaling URI path; never inferred from local settings.
    pub ws_path: String,
    /// Device identifier asserted by the authenticated initiator.
    pub initiator_device_id: String,
    /// Protocol name of the initiator's signature algorithm.
    pub initiator_protocol_signing_algorithm: String,
    /// Canonical initiator protocol-key fingerprint.
    pub initiator_protocol_public_key_fingerprint: String,
    /// Optional display name supplied by the initiator.
    pub initiator_device_name: Option<String>,
}

impl fmt::Debug for LookupLease {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LookupLease")
            .field("found", &self.found)
            .field("session_id", &REDACTED)
            .field("responder_token", &REDACTED)
            .field("turn_admission_token", &REDACTED)
            .field("expires_in", &self.expires_in)
            .field("signaling_server_origin", &REDACTED)
            .field("ws_path", &REDACTED)
            .field("initiator_device_id", &self.initiator_device_id)
            .field(
                "initiator_protocol_signing_algorithm",
                &self.initiator_protocol_signing_algorithm,
            )
            .field(
                "initiator_protocol_public_key_fingerprint",
                &self.initiator_protocol_public_key_fingerprint,
            )
            .field("initiator_device_name", &self.initiator_device_name)
            .finish()
    }
}

impl LookupLease {
    /// Return the validated current-path authority carried by this lease.
    pub fn remote_authority(&self) -> Option<CurrentPathRemoteAuthority> {
        validate_remote_authority_fields(
            &self.initiator_device_id,
            &self.initiator_protocol_signing_algorithm,
            &self.initiator_protocol_public_key_fingerprint,
        )
        .ok()?;
        let protocol_signing_algorithm =
            SignatureAlgorithm::from_protocol_name(&self.initiator_protocol_signing_algorithm)?;
        Some(CurrentPathRemoteAuthority {
            device_id: self.initiator_device_id.clone(),
            protocol_signing_algorithm,
            protocol_public_key_fingerprint: self.initiator_protocol_public_key_fingerprint.clone(),
            device_name: self.initiator_device_name.clone(),
        })
    }
}

/// Short-lived TURN credentials returned by the signaling control plane.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TurnCredentialResponse {
    /// TURN username.
    pub username: String,
    /// TURN password; debug output always redacts this value.
    pub password: String,
    /// Credential lifetime in seconds.
    pub ttl: i32,
    /// Optional absolute expiration time represented as Unix seconds.
    #[serde(default)]
    pub expires_at: Option<i64>,
    /// Ordered TURN server URI candidates.
    #[serde(default)]
    pub uris: Vec<String>,
    /// Optional server-selected relay mode.
    #[serde(default)]
    pub mode: Option<String>,
}

impl fmt::Debug for TurnCredentialResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TurnCredentialResponse")
            .field("username", &REDACTED)
            .field("password", &REDACTED)
            .field("ttl", &self.ttl)
            .field("expires_at", &self.expires_at)
            .field("uris_count", &self.uris.len())
            .field("mode_configured", &self.mode.is_some())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdmissionChallenge {
    pub challenge_id: String,
    pub nonce: String,
    pub tenant_id: String,
    pub user_id: String,
    pub device_id: String,
    pub client_ip_hash: String,
    pub client_version: String,
    pub protocol_version: String,
    pub state: String,
    pub issued_at: i64,
    pub expires_at: i64,
}

impl fmt::Debug for AdmissionChallenge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AdmissionChallenge")
            .field("challenge_id", &REDACTED)
            .field("nonce", &REDACTED)
            .field("tenant_id", &REDACTED)
            .field("user_id", &REDACTED)
            .field("device_id", &REDACTED)
            .field("client_ip_hash", &REDACTED)
            .field("client_version", &self.client_version)
            .field("protocol_version", &self.protocol_version)
            .field("state", &self.state)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl AdmissionChallenge {
    fn signature_payload(&self) -> Vec<u8> {
        [
            "SkyBridge-Admission-Challenge",
            self.challenge_id.as_str(),
            self.nonce.as_str(),
            self.tenant_id.as_str(),
            self.user_id.as_str(),
            self.device_id.as_str(),
            self.client_version.as_str(),
            self.protocol_version.as_str(),
        ]
        .join("\n")
        .into_bytes()
    }
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdmissionLease {
    pub admission_token: String,
    pub state: String,
    pub issued_at: i64,
    pub expires_at: i64,
}

impl fmt::Debug for AdmissionLease {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AdmissionLease")
            .field("admission_token", &REDACTED)
            .field("state", &self.state)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
/// Typed, credential-safe failures from the signaling control plane.
pub enum SignalingControlError {
    /// The configured base URL is not a valid absolute control-plane URL.
    #[error("invalid signaling base URL")]
    InvalidBaseUrl,
    /// A non-loopback control-plane endpoint attempted to use plaintext HTTP.
    #[error("signaling control HTTP is only permitted for literal loopback endpoints")]
    InsecureBaseUrl,
    /// A device identifier failed canonical validation.
    #[error("invalid device ID")]
    InvalidDeviceId,
    /// A protocol-key fingerprint failed canonical validation.
    #[error("invalid protocol fingerprint")]
    InvalidFingerprint,
    /// A protocol signing public key was empty or structurally invalid.
    #[error("invalid protocol signing public key")]
    InvalidProtocolPublicKey,
    /// A lease or request carried a mismatched signaling origin.
    #[error("invalid signaling origin")]
    InvalidOrigin,
    /// The operation requires an authenticated user session.
    #[error("missing authenticated user session")]
    MissingAuthentication,
    /// The operation requires a tenant identifier paired with its bearer token.
    #[error("missing tenant ID")]
    MissingTenantId,
    /// Exactly one member of the bearer-token/tenant authority pair is missing.
    #[error("signaling bearer token and tenant ID must be configured together")]
    IncompleteUserAuthentication,
    /// A credential cannot be represented safely as an HTTP header.
    #[error("invalid signaling credential header")]
    InvalidCredentialHeader,
    /// The hardened HTTP client could not be constructed.
    #[error("failed to build signaling HTTP client")]
    ClientBuildFailed,
    /// Establishing the control-plane connection exceeded its deadline.
    #[error("signaling HTTP connection timed out")]
    ConnectTimedOut,
    /// The complete control-plane transaction exceeded its deadline.
    #[error("signaling HTTP request timed out")]
    RequestTimedOut,
    /// The HTTP transport failed in the indicated redacted error class.
    #[error("signaling HTTP transport failed ({class})")]
    TransportFailed {
        /// Stable transport failure class without a URL or credential.
        class: &'static str,
    },
    /// Reading a response body failed in the indicated redacted error class.
    #[error("signaling response body read failed ({class})")]
    ResponseReadFailed {
        /// Stable response-read failure class.
        class: &'static str,
    },
    /// A response body exceeded the bounded parser budget.
    #[error("signaling response exceeds {maximum} bytes")]
    ResponseTooLarge {
        /// Maximum accepted response bytes.
        maximum: usize,
    },
    /// The server returned a non-success status without exposing its body.
    #[error("signaling server rejected request ({status}, {class})")]
    ServerRejected {
        /// HTTP status code.
        status: u16,
        /// Stable response class that does not contain server-controlled text.
        class: &'static str,
    },
    /// A successful response failed structural or semantic validation.
    #[error("malformed signaling response ({class})")]
    MalformedResponse {
        /// Stable validation failure class.
        class: &'static str,
    },
    /// The local identity lacks the signing key required by admission.
    #[error("local protocol signing key is unavailable")]
    LocalSigningKeyUnavailable,
    /// Signing the admission challenge failed.
    #[error("signaling admission challenge signing failed")]
    AdmissionSigningFailed,
    /// The requested connection code does not identify an active session.
    #[error("connection code was not found")]
    ConnectionCodeNotFound,
    /// A connection code failed exact alphabet or length validation.
    #[error("invalid connection code")]
    InvalidConnectionCode,
    /// A validated lease omitted a credential required by its role.
    #[error("signaling lease omitted a required credential")]
    MissingLeaseCredential,
    /// The asserted signaling binding does not match the signing identity.
    #[error("signaling identity binding does not match the local identity")]
    IdentityBindingMismatch,
}

#[derive(Clone)]
/// Hardened client for authenticated signaling-control transactions.
pub struct SignalingControlClient {
    client: reqwest::Client,
    base_url: Url,
    client_api_key: Option<String>,
    bearer_token: Option<String>,
    tenant_id: Option<String>,
    version_info: SignalingVersionInfo,
    total_timeout: Duration,
}

impl fmt::Debug for SignalingControlClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SignalingControlClient")
            .field("base_origin", &canonical_origin_for_url(&self.base_url))
            .field("client_api_key_configured", &self.client_api_key.is_some())
            .field("bearer_token_configured", &self.bearer_token.is_some())
            .field("tenant_id_configured", &self.tenant_id.is_some())
            .field("client_version", &self.version_info.client_version())
            .field("protocol_version", &self.version_info.protocol_version())
            .field("total_timeout", &self.total_timeout)
            .finish()
    }
}

impl SignalingControlClient {
    #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
    pub(crate) fn same_control_configuration(&self, other: &Self) -> bool {
        self.base_url == other.base_url
            && self.client_api_key == other.client_api_key
            && self.version_info == other.version_info
    }

    /// Build a client with strict URL validation, bounded redirects, and default deadlines.
    pub fn new(
        base_url: impl Into<String>,
        client_api_key: Option<String>,
        version_info: SignalingVersionInfo,
    ) -> Result<Self, SignalingControlError> {
        Self::new_with_timeouts(
            base_url,
            client_api_key,
            version_info,
            CONTROL_CONNECT_TIMEOUT,
            CONTROL_TOTAL_TIMEOUT,
        )
    }

    fn new_with_timeouts(
        base_url: impl Into<String>,
        client_api_key: Option<String>,
        version_info: SignalingVersionInfo,
        connect_timeout: Duration,
        total_timeout: Duration,
    ) -> Result<Self, SignalingControlError> {
        let base_url = validate_base_url(&base_url.into())?;
        let mut builder = reqwest::Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(total_timeout)
            .redirect(reqwest::redirect::Policy::none());
        if url_targets_literal_loopback(&base_url) {
            builder = builder.no_proxy();
        }
        let client = builder
            .build()
            .map_err(|_| SignalingControlError::ClientBuildFailed)?;
        Ok(Self {
            client,
            base_url,
            client_api_key: client_api_key
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
            bearer_token: None,
            tenant_id: None,
            version_info,
            total_timeout,
        })
    }

    /// Installs one complete bearer-token/tenant authority pair.
    pub fn with_user_auth(
        mut self,
        bearer_token: Option<String>,
        tenant_id: Option<String>,
    ) -> Result<Self, SignalingControlError> {
        match (bearer_token, tenant_id) {
            (None, None) => Ok(self),
            (Some(bearer_token), Some(tenant_id)) => {
                let bearer_token = bearer_token.trim();
                let tenant_id = tenant_id.trim();
                if !valid_credential_value(bearer_token, MAX_CREDENTIAL_HEADER_BYTES)
                    || !valid_credential_value(tenant_id, MAX_TENANT_ID_HEADER_BYTES)
                {
                    return Err(SignalingControlError::InvalidCredentialHeader);
                }
                self.bearer_token = Some(bearer_token.to_string());
                self.tenant_id = Some(tenant_id.to_string());
                Ok(self)
            }
            _ => Err(SignalingControlError::IncompleteUserAuthentication),
        }
    }

    async fn request_admission_challenge(
        &self,
        binding: &ProtocolIdentityBinding,
    ) -> Result<AdmissionChallenge, SignalingControlError> {
        self.validate_binding(binding)?;
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct RequestBody<'a> {
            device_id: &'a str,
            protocol_signing_algorithm: &'a str,
            protocol_public_key_fingerprint: &'a str,
            client_version: &'a str,
            protocol_version: &'a str,
        }

        let response = self
            .perform_json_request(
                "/api/webrtc/admission/challenge",
                reqwest::Method::POST,
                &[],
                Some(&RequestBody {
                    device_id: &binding.device_id,
                    protocol_signing_algorithm: binding.protocol_signing_algorithm.protocol_name(),
                    protocol_public_key_fingerprint: &binding.protocol_public_key_fingerprint,
                    client_version: self.version_info.client_version(),
                    protocol_version: self.version_info.protocol_version(),
                }),
                true,
                &[],
            )
            .await?;
        self.validate_admission_challenge(&response, binding)?;
        Ok(response)
    }

    async fn complete_admission(
        &self,
        challenge: &AdmissionChallenge,
        binding: &ProtocolIdentityBinding,
        signature: &[u8],
    ) -> Result<AdmissionLease, SignalingControlError> {
        self.validate_binding(binding)?;
        self.validate_admission_challenge(challenge, binding)?;
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct RequestBody<'a> {
            challenge_id: &'a str,
            signature: &'a str,
            device_id: &'a str,
            protocol_signing_algorithm: &'a str,
            protocol_public_key_fingerprint: &'a str,
            protocol_public_key_bytes: &'a str,
            client_version: &'a str,
            protocol_version: &'a str,
        }

        let signature_b64 = base64::engine::general_purpose::STANDARD.encode(signature);
        let public_key_b64 =
            base64::engine::general_purpose::STANDARD.encode(&binding.protocol_public_key_bytes);

        let response = self
            .perform_json_request(
                "/api/webrtc/admission",
                reqwest::Method::POST,
                &[],
                Some(&RequestBody {
                    challenge_id: &challenge.challenge_id,
                    signature: &signature_b64,
                    device_id: &binding.device_id,
                    protocol_signing_algorithm: binding.protocol_signing_algorithm.protocol_name(),
                    protocol_public_key_fingerprint: &binding.protocol_public_key_fingerprint,
                    protocol_public_key_bytes: &public_key_b64,
                    client_version: &challenge.client_version,
                    protocol_version: &challenge.protocol_version,
                }),
                true,
                &[],
            )
            .await?;
        validate_admission_lease(&response)?;
        Ok(response)
    }

    async fn issue_admission_lease(
        &self,
        binding: &ProtocolIdentityBinding,
        identity: &LocalIdentity,
    ) -> Result<AdmissionLease, SignalingControlError> {
        self.validate_binding_identity(binding, identity)?;
        let challenge = self
            .request_admission_challenge(binding)
            .await
            .map_err(|err| {
                warn!(
                    device_id = %binding.device_id,
                    "signaling admission challenge failed: {}",
                    err
                );
                err
            })?;
        debug!(
            device_id = %binding.device_id,
            challenge_id = %challenge.challenge_id,
            "signaling admission challenge issued"
        );
        let signing_key = identity
            .signing_private_key(binding.protocol_signing_algorithm)
            .ok_or(SignalingControlError::LocalSigningKeyUnavailable)?;
        let crypto = CryptoProvider::new(signaling_suite_for_algorithm(
            binding.protocol_signing_algorithm,
        ));
        let signature = crypto
            .sign(&challenge.signature_payload(), signing_key)
            .await
            .map_err(|_| SignalingControlError::AdmissionSigningFailed)?;
        self.complete_admission(&challenge, binding, &signature)
            .await
            .map_err(|err| {
                warn!(
                    device_id = %binding.device_id,
                    challenge_id = %challenge.challenge_id,
                    "signaling admission completion failed: {}",
                    err
                );
                err
            })
    }

    /// Register an initiator connection code after protocol-identity admission.
    pub async fn register_connection_code(
        &self,
        binding: &ProtocolIdentityBinding,
        identity: &LocalIdentity,
        device_name: &str,
        ttl_seconds: i32,
    ) -> Result<RegisterCodeLease, SignalingControlError> {
        self.validate_binding(binding)?;
        let admission = self.issue_admission_lease(binding, identity).await?;
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct RequestBody<'a> {
            device_name: &'a str,
            ttl_seconds: i32,
        }

        let body = RequestBody {
            device_name: device_name.trim(),
            ttl_seconds: ttl_seconds.max(60),
        };

        let response: RegisterCodeLease = self
            .perform_json_request(
                "/api/webrtc/register-code",
                reqwest::Method::POST,
                &[],
                Some(&body),
                false,
                &[("X-SkyBridge-Admission", admission.admission_token.as_str())],
            )
            .await?;
        validate_register_code_lease(&response)?;
        Ok(response)
    }

    /// Redeem a connection code and return its validated responder lease.
    pub async fn lookup_connection_code(
        &self,
        code: &str,
        binding: &ProtocolIdentityBinding,
        identity: &LocalIdentity,
    ) -> Result<LookupLease, SignalingControlError> {
        let code = normalize_connection_code(code)?;
        self.validate_binding(binding)?;
        let admission = self.issue_admission_lease(binding, identity).await?;
        let path = format!("/api/webrtc/lookup/{code}");
        let response: LookupLease = self
            .perform_json_request(
                &path,
                reqwest::Method::GET,
                &[],
                Option::<&()>::None,
                false,
                &[("X-SkyBridge-Admission", admission.admission_token.as_str())],
            )
            .await?;
        if !response.found {
            return Err(SignalingControlError::ConnectionCodeNotFound);
        }
        validate_lookup_lease(&response)?;
        Ok(response)
    }

    /// Request bounded, validated TURN credentials for an admitted session.
    pub async fn fetch_turn_credentials(
        &self,
        turn_admission_token: Option<&str>,
        device_id: Option<&str>,
    ) -> Result<TurnCredentialResponse, SignalingControlError> {
        let url = self.build_url("/api/turn/credentials", &[])?;
        let mut request = self.client.get(url).header("Accept", "application/json");
        if let Some(api_key) = self.client_api_key.as_deref() {
            request = append_credential_header(request, "X-API-Key", api_key)?;
        }
        if let Some(turn_admission_token) = turn_admission_token
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            request = append_credential_header(
                request,
                "X-SkyBridge-Turn-Admission",
                turn_admission_token,
            )?;
        }
        if let Some(device_id) = device_id.map(str::trim).filter(|value| !value.is_empty()) {
            request = append_credential_header(request, "X-Device-Id", device_id)?;
        }
        let response = self.execute_json_request(request).await?;
        validate_turn_credentials(&response)?;
        Ok(response)
    }

    fn validate_binding(
        &self,
        binding: &ProtocolIdentityBinding,
    ) -> Result<(), SignalingControlError> {
        if normalize_device_id(&binding.device_id).is_none() {
            return Err(SignalingControlError::InvalidDeviceId);
        }
        if binding.protocol_public_key_fingerprint.len() != 64
            || !binding
                .protocol_public_key_fingerprint
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(SignalingControlError::InvalidFingerprint);
        }
        if binding.protocol_public_key_bytes.is_empty() {
            return Err(SignalingControlError::MalformedResponse {
                class: "missing_protocol_public_key",
            });
        }
        let expected_fingerprint = compute_authoritative_public_key_fingerprint(
            binding.protocol_signing_algorithm,
            &binding.protocol_public_key_bytes,
        );
        if binding.protocol_public_key_fingerprint != expected_fingerprint {
            return Err(SignalingControlError::IdentityBindingMismatch);
        }
        Ok(())
    }

    fn validate_binding_identity(
        &self,
        binding: &ProtocolIdentityBinding,
        identity: &LocalIdentity,
    ) -> Result<(), SignalingControlError> {
        self.validate_binding(binding)?;
        let identity_device_id = normalize_device_id(&identity.device_id)
            .ok_or(SignalingControlError::IdentityBindingMismatch)?;
        let identity_public_key = identity
            .signing_public_key(binding.protocol_signing_algorithm)
            .ok_or(SignalingControlError::LocalSigningKeyUnavailable)?;
        if identity_device_id != binding.device_id
            || identity_public_key != binding.protocol_public_key_bytes
        {
            return Err(SignalingControlError::IdentityBindingMismatch);
        }
        Ok(())
    }

    fn validate_admission_challenge(
        &self,
        challenge: &AdmissionChallenge,
        binding: &ProtocolIdentityBinding,
    ) -> Result<(), SignalingControlError> {
        let expected_tenant_id = self
            .tenant_id
            .as_deref()
            .ok_or(SignalingControlError::MissingTenantId)?;
        validate_admission_challenge_response(
            challenge,
            binding,
            expected_tenant_id,
            self.version_info.client_version(),
            self.version_info.protocol_version(),
        )
    }

    fn build_url(
        &self,
        path: &str,
        query: &[(&str, &str)],
    ) -> Result<url::Url, SignalingControlError> {
        let mut base = self.base_url.clone();
        let mut path_buf = base.path().trim_end_matches('/').to_string();
        path_buf.push_str(path);
        base.set_path(&path_buf);
        if !query.is_empty() {
            let mut pairs = base.query_pairs_mut();
            pairs.clear();
            for (name, value) in query {
                pairs.append_pair(name, value);
            }
        }
        Ok(base)
    }

    async fn perform_json_request<
        Request: serde::Serialize,
        Response: serde::de::DeserializeOwned,
    >(
        &self,
        path: &str,
        method: reqwest::Method,
        query: &[(&str, &str)],
        body: Option<&Request>,
        requires_user_auth: bool,
        extra_headers: &[(&str, &str)],
    ) -> Result<Response, SignalingControlError> {
        let url = self.build_url(path, query)?;
        let mut request = self
            .client
            .request(method, url)
            .header("Accept", "application/json");
        if let Some(api_key) = self.client_api_key.as_deref() {
            request = append_credential_header(request, "X-API-Key", api_key)?;
        }
        if let Some(tenant_id) = self.tenant_id.as_deref() {
            request = append_credential_header(request, "X-SkyBridge-Tenant-Id", tenant_id)?;
        } else if requires_user_auth {
            return Err(SignalingControlError::MissingTenantId);
        }
        if requires_user_auth {
            let bearer_token = self
                .bearer_token
                .as_deref()
                .ok_or(SignalingControlError::MissingAuthentication)?;
            request = append_credential_header(
                request,
                "Authorization",
                &format!("Bearer {bearer_token}"),
            )?;
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        for (field, value) in extra_headers {
            request = append_credential_header(request, field, value)?;
        }
        self.execute_json_request(request).await
    }

    async fn execute_json_request<Response: serde::de::DeserializeOwned>(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<Response, SignalingControlError> {
        tokio::time::timeout(self.total_timeout, async {
            let response = request.send().await.map_err(classify_request_error)?;
            decode_json_response(response).await
        })
        .await
        .map_err(|_| SignalingControlError::RequestTimedOut)?
    }
}

fn validate_admission_challenge_response(
    challenge: &AdmissionChallenge,
    binding: &ProtocolIdentityBinding,
    expected_tenant_id: &str,
    expected_client_version: &str,
    expected_protocol_version: &str,
) -> Result<(), SignalingControlError> {
    let challenge_id = uuid::Uuid::parse_str(&challenge.challenge_id).map_err(|_| {
        SignalingControlError::MalformedResponse {
            class: "invalid_challenge_id",
        }
    })?;
    if challenge_id.hyphenated().to_string() != challenge.challenge_id {
        return Err(SignalingControlError::MalformedResponse {
            class: "invalid_challenge_id",
        });
    }
    for (value, maximum, class) in [
        (
            challenge.nonce.as_str(),
            MAX_SESSION_TOKEN_BYTES,
            "invalid_challenge_nonce",
        ),
        (
            challenge.tenant_id.as_str(),
            MAX_TENANT_ID_HEADER_BYTES,
            "invalid_challenge_tenant",
        ),
        (
            challenge.user_id.as_str(),
            MAX_TENANT_ID_HEADER_BYTES,
            "invalid_challenge_user",
        ),
        (
            challenge.device_id.as_str(),
            MAX_DEVICE_ID_HEADER_BYTES,
            "invalid_challenge_device",
        ),
        (
            challenge.client_version.as_str(),
            MAX_SIGNALING_VERSION_BYTES,
            "invalid_challenge_client_version",
        ),
        (
            challenge.protocol_version.as_str(),
            MAX_SIGNALING_VERSION_BYTES,
            "invalid_challenge_protocol_version",
        ),
    ] {
        validate_wire_value(value, maximum, class)
            .map_err(|_| SignalingControlError::MalformedResponse { class })?;
    }
    if challenge.tenant_id != expected_tenant_id
        || challenge.device_id != binding.device_id
        || challenge.client_version != expected_client_version
        || challenge.protocol_version != expected_protocol_version
    {
        return Err(SignalingControlError::MalformedResponse {
            class: "challenge_context_mismatch",
        });
    }
    if challenge.state != "issued" {
        return Err(SignalingControlError::MalformedResponse {
            class: "invalid_challenge_state",
        });
    }
    if challenge.client_ip_hash.len() != 64
        || !challenge
            .client_ip_hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(SignalingControlError::MalformedResponse {
            class: "invalid_challenge_ip_binding",
        });
    }
    if challenge.issued_at <= 0 || challenge.expires_at <= challenge.issued_at {
        return Err(SignalingControlError::MalformedResponse {
            class: "invalid_challenge_expiry",
        });
    }
    Ok(())
}

fn validate_admission_lease(lease: &AdmissionLease) -> Result<(), SignalingControlError> {
    validate_wire_value(
        &lease.admission_token,
        MAX_SESSION_TOKEN_BYTES,
        "invalid_admission_token",
    )?;
    if lease.state != "issued" {
        return Err(SignalingControlError::MalformedResponse {
            class: "invalid_admission_state",
        });
    }
    if lease.issued_at <= 0 || lease.expires_at <= lease.issued_at {
        return Err(SignalingControlError::MalformedResponse {
            class: "invalid_admission_expiry",
        });
    }
    Ok(())
}

fn normalize_connection_code(raw: &str) -> Result<String, SignalingControlError> {
    let normalized = raw.trim().to_ascii_uppercase();
    let supported_length =
        normalized.len() == 6 || (8..=MAX_CONNECTION_CODE_BYTES).contains(&normalized.len());
    if !supported_length
        || !normalized
            .bytes()
            .all(|byte| CONNECTION_CODE_ALPHABET.as_bytes().contains(&byte))
    {
        return Err(SignalingControlError::InvalidConnectionCode);
    }
    Ok(normalized)
}

fn validate_wire_value(
    value: &str,
    maximum: usize,
    class: &'static str,
) -> Result<(), SignalingControlError> {
    if value.trim().is_empty() {
        return Err(SignalingControlError::MissingLeaseCredential);
    }
    if value != value.trim()
        || value.len() > maximum
        || value.contains(',')
        || value.chars().any(char::is_control)
    {
        return Err(SignalingControlError::MalformedResponse { class });
    }
    Ok(())
}

fn validate_lease_expiry(expires_in: i32) -> Result<(), SignalingControlError> {
    if !(1..=MAX_LEASE_SECONDS).contains(&expires_in) {
        return Err(SignalingControlError::MalformedResponse {
            class: "invalid_lease_expiry",
        });
    }
    Ok(())
}

fn validate_session_lease_fields(
    session_id: &str,
    signaling_token: &str,
    turn_admission_token: &str,
    expires_in: i32,
    signaling_server_origin: &str,
    ws_path: &str,
) -> Result<(), SignalingControlError> {
    validate_wire_value(session_id, MAX_SESSION_ID_BYTES, "invalid_session_id")?;
    if !session_id.bytes().all(|byte| matches!(byte, 0x21..=0x7e)) {
        return Err(SignalingControlError::MalformedResponse {
            class: "invalid_session_id",
        });
    }
    validate_wire_value(
        signaling_token,
        MAX_SESSION_TOKEN_BYTES,
        "invalid_signaling_token",
    )?;
    validate_wire_value(
        turn_admission_token,
        MAX_SESSION_TOKEN_BYTES,
        "invalid_turn_admission_token",
    )?;
    validate_lease_expiry(expires_in)?;
    validate_current_path_origin(signaling_server_origin)?;
    validate_current_path_websocket_path(ws_path)?;
    Ok(())
}

fn validate_register_code_lease(lease: &RegisterCodeLease) -> Result<(), SignalingControlError> {
    let normalized_code = normalize_connection_code(&lease.code).map_err(|_| {
        SignalingControlError::MalformedResponse {
            class: "invalid_connection_code",
        }
    })?;
    if normalized_code != lease.code {
        return Err(SignalingControlError::MalformedResponse {
            class: "invalid_connection_code",
        });
    }
    validate_session_lease_fields(
        &lease.session_id,
        &lease.initiator_token,
        &lease.turn_admission_token,
        lease.expires_in,
        &lease.signaling_server_origin,
        &lease.ws_path,
    )
}

fn validate_lookup_lease(lease: &LookupLease) -> Result<(), SignalingControlError> {
    validate_session_lease_fields(
        &lease.session_id,
        &lease.responder_token,
        &lease.turn_admission_token,
        lease.expires_in,
        &lease.signaling_server_origin,
        &lease.ws_path,
    )?;
    validate_remote_authority_fields(
        &lease.initiator_device_id,
        &lease.initiator_protocol_signing_algorithm,
        &lease.initiator_protocol_public_key_fingerprint,
    )?;
    if let Some(device_name) = lease.initiator_device_name.as_deref()
        && (device_name.trim().is_empty()
            || device_name != device_name.trim()
            || device_name.len() > 512
            || device_name.chars().any(char::is_control))
    {
        return Err(SignalingControlError::MalformedResponse {
            class: "invalid_remote_device_name",
        });
    }
    Ok(())
}

fn validate_remote_authority_fields(
    device_id: &str,
    signing_algorithm: &str,
    fingerprint: &str,
) -> Result<(), SignalingControlError> {
    if normalize_device_id(device_id).as_deref() != Some(device_id) {
        return Err(SignalingControlError::MalformedResponse {
            class: "invalid_remote_device_id",
        });
    }
    let Some(algorithm) = SignatureAlgorithm::from_protocol_name(signing_algorithm) else {
        return Err(SignalingControlError::MalformedResponse {
            class: "invalid_remote_signing_algorithm",
        });
    };
    if algorithm.protocol_name() != signing_algorithm {
        return Err(SignalingControlError::MalformedResponse {
            class: "invalid_remote_signing_algorithm",
        });
    }
    if fingerprint.len() != 64
        || !fingerprint
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(SignalingControlError::MalformedResponse {
            class: "invalid_remote_fingerprint",
        });
    }
    Ok(())
}

fn validate_turn_credentials(
    response: &TurnCredentialResponse,
) -> Result<(), SignalingControlError> {
    validate_wire_value(
        &response.username,
        MAX_SESSION_TOKEN_BYTES,
        "invalid_turn_username",
    )?;
    validate_wire_value(
        &response.password,
        MAX_SESSION_TOKEN_BYTES,
        "invalid_turn_password",
    )?;
    validate_lease_expiry(response.ttl)
}

fn append_credential_header(
    request: reqwest::RequestBuilder,
    field: &str,
    value: &str,
) -> Result<reqwest::RequestBuilder, SignalingControlError> {
    let maximum = match field {
        "Authorization" => MAX_AUTHORIZATION_HEADER_BYTES,
        "X-Device-Id" => MAX_DEVICE_ID_HEADER_BYTES,
        "X-SkyBridge-Tenant-Id" => MAX_TENANT_ID_HEADER_BYTES,
        _ => MAX_CREDENTIAL_HEADER_BYTES,
    };
    if !valid_credential_value(value, maximum) {
        return Err(SignalingControlError::InvalidCredentialHeader);
    }
    let field = HeaderName::from_bytes(field.as_bytes())
        .map_err(|_| SignalingControlError::InvalidCredentialHeader)?;
    let value =
        HeaderValue::from_str(value).map_err(|_| SignalingControlError::InvalidCredentialHeader)?;
    Ok(request.header(field, value))
}

fn valid_credential_value(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && !value.contains(',')
        && !value.chars().any(char::is_control)
}

async fn decode_json_response<Response: serde::de::DeserializeOwned>(
    response: reqwest::Response,
) -> Result<Response, SignalingControlError> {
    let status = response.status();
    let body = read_bounded_response(response).await?;
    if !status.is_success() {
        return Err(SignalingControlError::ServerRejected {
            status: status.as_u16(),
            class: account_rejection_class(&body).unwrap_or_else(|| server_rejection_class(status)),
        });
    }
    serde_json::from_slice(&body).map_err(|_| SignalingControlError::MalformedResponse {
        class: "invalid_json",
    })
}

fn account_rejection_class(body: &[u8]) -> Option<&'static str> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    match value.get("error")?.as_str()? {
        "device_not_registered" => Some("device_not_registered"),
        "device_not_active" => Some("device_not_active"),
        "device_revoked" => Some("device_revoked"),
        "device_frozen" => Some("device_frozen"),
        "current_identity_mismatch" => Some("current_identity_mismatch"),
        "target_identity_mismatch" => Some("target_identity_mismatch"),
        "target_device_not_found" => Some("target_device_not_found"),
        "account_removal_cleanup_pending" => Some("account_removal_cleanup_pending"),
        _ => None,
    }
}

async fn read_bounded_response(
    mut response: reqwest::Response,
) -> Result<Vec<u8>, SignalingControlError> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_CONTROL_RESPONSE_BYTES as u64)
    {
        return Err(SignalingControlError::ResponseTooLarge {
            maximum: MAX_CONTROL_RESPONSE_BYTES,
        });
    }

    let mut body = Vec::with_capacity(
        response
            .content_length()
            .unwrap_or_default()
            .min(MAX_CONTROL_RESPONSE_BYTES as u64) as usize,
    );
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(classify_response_read_error)?
    {
        if chunk.len() > MAX_CONTROL_RESPONSE_BYTES - body.len() {
            return Err(SignalingControlError::ResponseTooLarge {
                maximum: MAX_CONTROL_RESPONSE_BYTES,
            });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn classify_request_error(error: reqwest::Error) -> SignalingControlError {
    if error.is_timeout() && error.is_connect() {
        SignalingControlError::ConnectTimedOut
    } else if error.is_timeout() {
        SignalingControlError::RequestTimedOut
    } else {
        SignalingControlError::TransportFailed {
            class: reqwest_error_class(&error),
        }
    }
}

fn classify_response_read_error(error: reqwest::Error) -> SignalingControlError {
    if error.is_timeout() {
        SignalingControlError::RequestTimedOut
    } else {
        SignalingControlError::ResponseReadFailed {
            class: reqwest_error_class(&error),
        }
    }
}

fn reqwest_error_class(error: &reqwest::Error) -> &'static str {
    if error.is_builder() {
        "invalid_request"
    } else if error.is_connect() {
        "connect"
    } else if error.is_redirect() {
        "redirect"
    } else if error.is_body() {
        "body"
    } else if error.is_decode() {
        "decode"
    } else if error.is_request() {
        "request"
    } else {
        "transport"
    }
}

fn server_rejection_class(status: reqwest::StatusCode) -> &'static str {
    match status.as_u16() {
        300..=399 => "redirect",
        401 => "authentication",
        403 => "authorization",
        404 => "not_found",
        409 => "conflict",
        429 => "rate_limited",
        400..=499 => "client",
        500..=599 => "server",
        _ => "unexpected_status",
    }
}

fn signaling_suite_for_algorithm(algorithm: SignatureAlgorithm) -> CryptoSuiteId {
    match algorithm {
        SignatureAlgorithm::Ed25519 => CryptoSuiteId::X25519Aes256GcmEd25519,
        SignatureAlgorithm::MlDsa65 => CryptoSuiteId::MlKem768Aes256GcmMlDsa65,
        SignatureAlgorithm::P256Ecdsa => CryptoSuiteId::X25519Aes256GcmEd25519,
    }
}

fn validate_base_url(raw: &str) -> Result<Url, SignalingControlError> {
    let url = Url::parse(raw.trim()).map_err(|_| SignalingControlError::InvalidBaseUrl)?;
    if url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(SignalingControlError::InvalidBaseUrl);
    }
    match url.scheme() {
        "https" => Ok(url),
        "http" if url_targets_literal_loopback(&url) => Ok(url),
        "http" => Err(SignalingControlError::InsecureBaseUrl),
        _ => Err(SignalingControlError::InvalidBaseUrl),
    }
}

fn url_targets_literal_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

pub(crate) fn normalize_device_id(raw: &str) -> Option<String> {
    let candidate = raw.trim();
    if !(16..=128).contains(&candidate.len()) {
        return None;
    }
    if !candidate
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | ':' | '-'))
    {
        return None;
    }
    Some(candidate.to_string())
}

/// Admits a bounded URI path without allowing an authority, query, fragment, or traversal.
pub(crate) fn validate_current_path_websocket_path(
    raw: &str,
) -> Result<&str, SignalingControlError> {
    let invalid = || SignalingControlError::MalformedResponse {
        class: "invalid_websocket_path",
    };
    let path = raw.trim();
    if !path.starts_with('/')
        || path == "/"
        || path.len() > MAX_WEBSOCKET_PATH_BYTES
        || !path.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'-' | b'.'
                        | b'_'
                        | b'~'
                        | b'!'
                        | b'$'
                        | b'&'
                        | b'\''
                        | b'('
                        | b')'
                        | b'*'
                        | b'+'
                        | b','
                        | b';'
                        | b'='
                        | b':'
                        | b'@'
                        | b'/'
                        | b'%'
                )
        })
        || path
            .split('/')
            .skip(1)
            .any(|segment| matches!(segment, "" | "." | ".."))
    {
        return Err(invalid());
    }
    let bytes = path.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'%' {
            index += 1;
            continue;
        }
        let escape = bytes.get(index + 1..index + 3).ok_or_else(invalid)?;
        let high = char::from(escape[0]).to_digit(16).ok_or_else(invalid)?;
        let low = char::from(escape[1]).to_digit(16).ok_or_else(invalid)?;
        let decoded = (high << 4) | low;
        if matches!(
            decoded,
            0x00..=0x1f | 0x7f | 0x2e | 0x2f | 0x5c | 0x3f | 0x23
        ) {
            return Err(invalid());
        }
        index += 3;
    }
    Ok(path)
}

pub(crate) fn validate_current_path_origin(raw: &str) -> Result<String, SignalingControlError> {
    let url = Url::parse(raw.trim()).map_err(|_| SignalingControlError::InvalidOrigin)?;
    if url.scheme() != "https" && !(url.scheme() == "http" && url_targets_literal_loopback(&url)) {
        return Err(SignalingControlError::InvalidOrigin);
    }
    if url.host_str().is_none() || !url.username().is_empty() || url.password().is_some() {
        return Err(SignalingControlError::InvalidOrigin);
    }
    if !(url.path().is_empty() || url.path() == "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(SignalingControlError::InvalidOrigin);
    }
    Ok(canonical_origin_for_url(&url))
}

fn canonical_origin_for_url(url: &url::Url) -> String {
    url.origin().ascii_serialization()
}

pub(crate) fn websocket_url_matches_origin(
    ws_url: &url::Url,
    expected_origin: &str,
) -> Result<bool, SignalingControlError> {
    let expected = validate_current_path_origin(expected_origin)?;
    if ws_url.host().is_none()
        || !ws_url.username().is_empty()
        || ws_url.password().is_some()
        || ws_url.fragment().is_some()
    {
        return Err(SignalingControlError::InvalidOrigin);
    }
    let mut translated = ws_url.clone();
    let translated_scheme = match translated.scheme() {
        "wss" => "https",
        "ws" => "http",
        "https" => "https",
        "http" => "http",
        _ => return Err(SignalingControlError::InvalidOrigin),
    };
    translated
        .set_scheme(translated_scheme)
        .map_err(|_| SignalingControlError::InvalidOrigin)?;
    Ok(canonical_origin_for_url(&translated) == expected)
}

#[cfg(test)]
mod tests {
    use std::future::Future;

    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::task::JoinHandle;
    use tokio::time::timeout;

    fn test_version_info() -> SignalingVersionInfo {
        SignalingVersionInfo::new("1.2.3", "1").expect("test versions must be valid")
    }

    async fn spawn_http_server<Handler, HandlerFuture>(handler: Handler) -> (String, JoinHandle<()>)
    where
        Handler: FnOnce(TcpStream) -> HandlerFuture + Send + 'static,
        HandlerFuture: Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0_u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut buffer).await.unwrap();
                assert!(read > 0, "client closed before completing HTTP headers");
                request.extend_from_slice(&buffer[..read]);
                assert!(request.len() <= 32 * 1024, "test request headers too large");
            }
            handler(stream).await;
        });
        (origin, task)
    }

    async fn write_http_response(stream: &mut TcpStream, status: &str, body: &[u8]) {
        let headers = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(headers.as_bytes()).await.unwrap();
        stream.write_all(body).await.unwrap();
    }

    #[tokio::test]
    async fn media_admission_and_udp_lease_have_independent_lifetimes_and_roles() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for step in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                let mut scratch = [0_u8; 1024];
                let (headers, body) = loop {
                    let read = stream.read(&mut scratch).await.unwrap();
                    assert!(read > 0 && bytes.len() + read < 16 * 1024);
                    bytes.extend_from_slice(&scratch[..read]);
                    let frame = std::str::from_utf8(&bytes).unwrap();
                    if let Some((head, body)) = frame.split_once("\r\n\r\n") {
                        let lowered = head.to_ascii_lowercase();
                        let length = lowered
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length: "))
                            .unwrap()
                            .parse::<usize>()
                            .unwrap();
                        if body.len() == length {
                            break (
                                lowered,
                                serde_json::from_str::<serde_json::Value>(body).unwrap(),
                            );
                        }
                    }
                };
                assert!(!headers.contains("authorization:"));
                let reply = if step == 0 {
                    assert!(headers.starts_with("post /api/media/admission/refresh "));
                    assert!(headers.contains("x-skybridge-session: local-role"));
                    assert!(!headers.contains("x-skybridge-media-admission:"));
                    assert_eq!(
                        body,
                        serde_json::json!({"sessionId":"paired","role":"responder"})
                    );
                    serde_json::json!({"sessionId":"paired","role":"responder",
                        "mediaAdmissionToken":"private-admission","expiresIn":120})
                } else {
                    assert!(headers.starts_with("post /api/media/lease "));
                    assert!(headers.contains("x-skybridge-media-admission: private-admission"));
                    assert!(!headers.contains("x-skybridge-session:"));
                    assert_eq!(body, serde_json::json!({}));
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs();
                    serde_json::json!({"mode":"skybridge-pqc-media-v1","sessionId":"paired",
                        "role":"responder","endpoint":{"host":"127.0.0.1","port":42000},
                        "leaseToken":"private-udp","ttl":60,"expiresAt":now+60,"maxPacketBytes":1200})
                };
                write_http_response(&mut stream, "200 OK", &serde_json::to_vec(&reply).unwrap())
                    .await;
            }
        });
        let client = SignalingControlClient::new(origin, None, test_version_info()).unwrap();
        let lease = timeout(
            Duration::from_secs(4),
            client.request_local_media_lease("paired", "local-role", MediaRelayRole::Responder),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(lease.session_id, "paired");
        assert_eq!(lease.role, MediaRelayRole::Responder);
        assert_eq!(lease.endpoint.relay_token.as_deref(), Some("private-udp"));
        let hint = serde_json::to_value(lease.receiver_hint()).unwrap();
        assert!(hint.get("relayToken").is_none());
        assert_eq!(hint["port"], 42000);
        assert!(!format!("{:?}", lease.endpoint).contains("private-udp"));
        server.await.unwrap();
    }

    #[test]
    fn current_path_origin_rejects_extra_components() {
        assert!(validate_current_path_origin("https://api.example.com").is_ok());
        assert!(validate_current_path_origin("https://api.example.com/").is_ok());
        assert!(validate_current_path_origin("http://localhost:8080").is_ok());
        assert!(validate_current_path_origin("http://127.9.8.7:8080").is_ok());
        assert_eq!(
            validate_current_path_origin("http://[::1]:8080").unwrap(),
            "http://[::1]:8080"
        );
        assert!(validate_current_path_origin("http://api.example.com").is_err());
        assert!(validate_current_path_origin("https://api.example.com/ws").is_err());
        assert!(validate_current_path_origin("wss://api.example.com").is_err());
    }

    #[test]
    fn connection_code_validation_matches_the_current_apple_contract() {
        for (raw, expected) in [
            ("abc234", "ABC234"),
            (" ABCDEFGH ", "ABCDEFGH"),
            ("ABCDEFGHJKLMNPQR", "ABCDEFGHJKLMNPQR"),
        ] {
            assert_eq!(normalize_connection_code(raw).unwrap(), expected);
        }
        for invalid in [
            "ABCDE",
            "ABCDEFG",
            "ABCDEFGHJKLMNPQRS",
            "ABC/DEF",
            "ABC%2FDEF",
            "ABC.DEF",
            "ABC?DEF",
            "ABC#DEF",
            "ABC1DEF",
            "ABCIJ234",
        ] {
            assert_eq!(
                normalize_connection_code(invalid),
                Err(SignalingControlError::InvalidConnectionCode),
                "unexpectedly accepted {invalid}"
            );
        }
    }

    #[test]
    fn credential_headers_reject_ambiguous_or_oversized_values() {
        let client = reqwest::Client::new();
        for value in ["token,other".to_string(), "a".repeat(4 * 1024 + 1)] {
            assert!(matches!(
                append_credential_header(
                    client.get("https://api.example.com"),
                    "X-SkyBridge-Admission",
                    &value,
                ),
                Err(SignalingControlError::InvalidCredentialHeader)
            ));
        }
        assert!(matches!(
            append_credential_header(
                client.get("https://api.example.com"),
                "X-Device-Id",
                &"a".repeat(MAX_DEVICE_ID_HEADER_BYTES + 1),
            ),
            Err(SignalingControlError::InvalidCredentialHeader)
        ));
    }

    fn valid_lookup_lease() -> LookupLease {
        LookupLease {
            found: true,
            session_id: "Session-aB9".to_string(),
            responder_token: "responder-token".to_string(),
            turn_admission_token: "turn-token".to_string(),
            expires_in: 60,
            signaling_server_origin: "https://api.example.com".to_string(),
            ws_path: "/signal/%41/%20".to_string(),
            initiator_device_id: "123e4567-e89b-12d3-a456-426614174000".to_string(),
            initiator_protocol_signing_algorithm: "Ed25519".to_string(),
            initiator_protocol_public_key_fingerprint: "a".repeat(64),
            initiator_device_name: Some("Remote Mac".to_string()),
        }
    }

    #[test]
    fn lookup_lease_validation_fails_closed_on_malformed_authority_or_credentials() {
        let lease = valid_lookup_lease();
        assert!(validate_lookup_lease(&lease).is_ok());
        assert!(lease.remote_authority().is_some());

        let mut missing_token = lease.clone();
        missing_token.turn_admission_token = "  ".to_string();
        assert_eq!(
            validate_lookup_lease(&missing_token),
            Err(SignalingControlError::MissingLeaseCredential)
        );

        let mut expired = lease.clone();
        expired.expires_in = 0;
        assert_eq!(
            validate_lookup_lease(&expired),
            Err(SignalingControlError::MalformedResponse {
                class: "invalid_lease_expiry",
            })
        );

        let mut noncanonical_algorithm = lease.clone();
        noncanonical_algorithm.initiator_protocol_signing_algorithm = " Ed25519 ".to_string();
        assert!(matches!(
            validate_lookup_lease(&noncanonical_algorithm),
            Err(SignalingControlError::MalformedResponse {
                class: "invalid_remote_signing_algorithm"
            })
        ));
        assert!(noncanonical_algorithm.remote_authority().is_none());

        let mut uppercase_fingerprint = lease;
        uppercase_fingerprint.initiator_protocol_public_key_fingerprint = "A".repeat(64);
        assert!(matches!(
            validate_lookup_lease(&uppercase_fingerprint),
            Err(SignalingControlError::MalformedResponse {
                class: "invalid_remote_fingerprint"
            })
        ));
        assert!(uppercase_fingerprint.remote_authority().is_none());
    }

    fn valid_register_code_lease() -> RegisterCodeLease {
        RegisterCodeLease {
            code: "ABCDEFGH".to_string(),
            session_id: "Session-aB9".to_string(),
            initiator_token: "initiator-token".to_string(),
            turn_admission_token: "turn-token".to_string(),
            expires_in: 60,
            signaling_server_origin: "https://api.example.com".to_string(),
            ws_path: "/signal/%41/%20".to_string(),
        }
    }

    #[test]
    fn connection_codes_are_distinct_from_exact_server_session_ids() {
        let register_code = valid_register_code_lease();
        assert!(validate_register_code_lease(&register_code).is_ok());
        assert_ne!(register_code.code, register_code.session_id);
        let lookup = valid_lookup_lease();
        assert!(validate_lookup_lease(&lookup).is_ok());
        assert_eq!(lookup.session_id, register_code.session_id);
        assert_eq!(lookup.session_id, "Session-aB9");
    }

    #[test]
    fn session_lease_identifiers_are_bounded_exact_header_values() {
        for invalid_id in [
            "".to_string(),
            " Session-aB9 ".to_string(),
            "Session aB9".to_string(),
            "Session\r\nInjected".to_string(),
            "Session,other".to_string(),
            "会话".to_string(),
            "a".repeat(MAX_SESSION_ID_BYTES + 1),
        ] {
            let mut register = valid_register_code_lease();
            register.session_id = invalid_id.clone();
            assert!(validate_register_code_lease(&register).is_err());
            let mut lookup = valid_lookup_lease();
            lookup.session_id = invalid_id;
            assert!(validate_lookup_lease(&lookup).is_err());
        }
        let mut lookup = valid_lookup_lease();
        lookup.session_id = "a".repeat(MAX_SESSION_ID_BYTES);
        assert!(validate_lookup_lease(&lookup).is_ok());
    }

    #[test]
    fn register_and_lookup_responses_require_websocket_path() {
        for missing in [true, false] {
            let mut register = serde_json::to_value(valid_register_code_lease()).unwrap();
            let mut lookup = serde_json::to_value(valid_lookup_lease()).unwrap();
            for response in [&mut register, &mut lookup] {
                if missing {
                    response.as_object_mut().unwrap().remove("wsPath");
                } else {
                    response["wsPath"] = serde_json::Value::Null;
                }
            }
            assert!(serde_json::from_value::<RegisterCodeLease>(register).is_err());
            assert!(serde_json::from_value::<LookupLease>(lookup).is_err());
        }
        for path in ["", " \t\r\n"] {
            let mut register = valid_register_code_lease();
            register.ws_path = path.to_string();
            assert_eq!(
                validate_register_code_lease(&register),
                Err(SignalingControlError::MalformedResponse {
                    class: "invalid_websocket_path",
                })
            );
            let mut lookup = valid_lookup_lease();
            lookup.ws_path = path.to_string();
            assert_eq!(
                validate_lookup_lease(&lookup),
                Err(SignalingControlError::MalformedResponse {
                    class: "invalid_websocket_path",
                })
            );
        }
    }

    #[test]
    fn websocket_paths_reject_authorities_traversal_and_unsafe_escapes() {
        for path in [
            "",
            " ",
            "/",
            "signal",
            "https://other.example/signal",
            "//other.example/signal",
            "/./signal",
            "/../signal",
            "/signal/",
            "/signal//next",
            "/signal?token=value",
            "/signal#fragment",
            "/signal\\next",
            "/signal name",
            "/会话",
            "/%2e",
            "/%2E%2e",
            "/%2f",
            "/%5c",
            "/%3f",
            "/%23",
            "/%00",
            "/%7F",
            "/%",
            "/%2",
            "/%zz",
        ] {
            assert_eq!(
                validate_current_path_websocket_path(path),
                Err(SignalingControlError::MalformedResponse {
                    class: "invalid_websocket_path",
                }),
                "accepted invalid URI path: {path}"
            );
        }
        assert_eq!(
            validate_current_path_websocket_path(" /signal/%41/%20 ").unwrap(),
            "/signal/%41/%20"
        );
        let exact = format!("/{}", "a".repeat(MAX_WEBSOCKET_PATH_BYTES - 1));
        assert!(validate_current_path_websocket_path(&exact).is_ok());
        assert!(validate_current_path_websocket_path(&format!("{exact}a")).is_err());
    }

    #[tokio::test]
    async fn real_lookup_response_preserves_server_session_and_uri_path() {
        let body = serde_json::to_vec(&valid_lookup_lease()).unwrap();
        let (origin, server) = spawn_http_server(move |mut stream| async move {
            write_http_response(&mut stream, "200 OK", &body).await;
        })
        .await;
        let client = SignalingControlClient::new(origin, None, test_version_info()).unwrap();
        let lookup: LookupLease = client
            .perform_json_request(
                "/api/webrtc/lookup/ABCDEFGH",
                reqwest::Method::GET,
                &[],
                Option::<&()>::None,
                false,
                &[],
            )
            .await
            .unwrap();
        validate_lookup_lease(&lookup).unwrap();
        assert_eq!(lookup.session_id, "Session-aB9");
        assert_eq!(lookup.ws_path, "/signal/%41/%20");
        server.await.unwrap();
    }

    #[test]
    fn admission_responses_are_bound_to_the_exact_request_context() {
        let key = [0x11_u8; 32];
        let binding = ProtocolIdentityBinding::new(
            "123e4567-e89b-12d3-a456-426614174000",
            SignatureAlgorithm::Ed25519,
            &key,
        )
        .unwrap();
        let challenge = AdmissionChallenge {
            challenge_id: "123e4567-e89b-12d3-a456-426614174001".to_string(),
            nonce: "opaque-nonce".to_string(),
            tenant_id: "tenant-1".to_string(),
            user_id: "user-1".to_string(),
            device_id: binding.device_id.clone(),
            client_ip_hash: "a".repeat(64),
            client_version: "1.0.0".to_string(),
            protocol_version: "1".to_string(),
            state: "issued".to_string(),
            issued_at: 1_000,
            expires_at: 2_000,
        };
        assert!(
            validate_admission_challenge_response(&challenge, &binding, "tenant-1", "1.0.0", "1",)
                .is_ok()
        );

        let mut mismatched = challenge.clone();
        mismatched.device_id = "123e4567-e89b-12d3-a456-426614174099".to_string();
        assert_eq!(
            validate_admission_challenge_response(&mismatched, &binding, "tenant-1", "1.0.0", "1",),
            Err(SignalingControlError::MalformedResponse {
                class: "challenge_context_mismatch",
            })
        );

        let mut injected = challenge.clone();
        injected.nonce = "nonce\nforged-field".to_string();
        assert_eq!(
            validate_admission_challenge_response(&injected, &binding, "tenant-1", "1.0.0", "1",),
            Err(SignalingControlError::MalformedResponse {
                class: "invalid_challenge_nonce",
            })
        );

        let debug = format!("{challenge:?}");
        for secret in [
            challenge.challenge_id.as_str(),
            challenge.nonce.as_str(),
            challenge.tenant_id.as_str(),
            challenge.user_id.as_str(),
            challenge.device_id.as_str(),
            challenge.client_ip_hash.as_str(),
        ] {
            assert!(!debug.contains(secret));
        }

        let admission = AdmissionLease {
            admission_token: "admission-token".to_string(),
            state: "issued".to_string(),
            issued_at: 1_000,
            expires_at: 2_000,
        };
        assert!(validate_admission_lease(&admission).is_ok());
        let mut expired = admission;
        expired.expires_at = expired.issued_at;
        assert!(matches!(
            validate_admission_lease(&expired),
            Err(SignalingControlError::MalformedResponse {
                class: "invalid_admission_expiry"
            })
        ));
    }

    #[test]
    fn control_client_constructor_is_fallible_and_restricts_plaintext_http() {
        for base_url in [
            "https://api.example.com",
            "http://localhost:8080",
            "http://127.42.0.9:8080",
            "http://[::1]:8080",
        ] {
            assert!(SignalingControlClient::new(base_url, None, test_version_info()).is_ok());
        }

        assert!(matches!(
            SignalingControlClient::new("http://api.example.com", None, test_version_info(),),
            Err(SignalingControlError::InsecureBaseUrl)
        ));
        assert!(matches!(
            SignalingControlClient::new("ftp://127.0.0.1", None, test_version_info()),
            Err(SignalingControlError::InvalidBaseUrl)
        ));
        assert!(matches!(
            SignalingControlClient::new(
                "https://user:secret@api.example.com",
                None,
                test_version_info(),
            ),
            Err(SignalingControlError::InvalidBaseUrl)
        ));
    }

    #[test]
    fn credential_bearing_debug_output_is_redacted() {
        let client = SignalingControlClient::new(
            "https://api.example.com/path-secret",
            Some("api-key-secret".to_string()),
            test_version_info(),
        )
        .unwrap()
        .with_user_auth(
            Some("bearer-token-secret".to_string()),
            Some("tenant-1".to_string()),
        )
        .unwrap();
        let client_debug = format!("{client:?}");
        for secret in ["path-secret", "api-key-secret", "bearer-token-secret"] {
            assert!(!client_debug.contains(secret));
        }
        assert!(client_debug.contains("client_api_key_configured: true"));
        assert!(client_debug.contains("bearer_token_configured: true"));

        assert!(matches!(
            SignalingControlClient::new("https://api.example.com", None, test_version_info(),)
                .unwrap()
                .with_user_auth(Some("token-a".to_string()), None),
            Err(SignalingControlError::IncompleteUserAuthentication)
        ));

        let turn = TurnCredentialResponse {
            username: "turn-user-secret".to_string(),
            password: "turn-password-secret".to_string(),
            ttl: 60,
            expires_at: None,
            uris: vec!["turn:example.com".to_string()],
            mode: None,
        };
        let debug = format!("{turn:?}");
        for secret in ["turn-user-secret", "turn-password-secret"] {
            assert!(!debug.contains(secret));
        }
    }

    #[tokio::test]
    async fn successful_response_at_exact_byte_limit_is_accepted() {
        let mut body = br#"{"username":"u","password":"p","ttl":60}"#.to_vec();
        body.resize(MAX_CONTROL_RESPONSE_BYTES, b' ');
        let (origin, server) = spawn_http_server(move |mut stream| async move {
            write_http_response(&mut stream, "200 OK", &body).await;
        })
        .await;
        let client = SignalingControlClient::new(origin, None, test_version_info()).unwrap();

        let credentials = client.fetch_turn_credentials(None, None).await.unwrap();
        assert_eq!(credentials.username, "u");
        assert_eq!(credentials.password, "p");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn chunked_response_over_byte_limit_is_rejected() {
        let (origin, server) = spawn_http_server(move |mut stream| async move {
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            let body = vec![b'x'; MAX_CONTROL_RESPONSE_BYTES + 1];
            stream
                .write_all(format!("{:X}\r\n", body.len()).as_bytes())
                .await
                .unwrap();
            stream.write_all(&body).await.unwrap();
            stream.write_all(b"\r\n0\r\n\r\n").await.unwrap();
        })
        .await;
        let client = SignalingControlClient::new(origin, None, test_version_info()).unwrap();

        assert_eq!(
            client.fetch_turn_credentials(None, None).await,
            Err(SignalingControlError::ResponseTooLarge {
                maximum: MAX_CONTROL_RESPONSE_BYTES,
            })
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn arbitrary_server_error_body_is_never_exposed() {
        let secret = "token=server-controlled-secret";
        let body = secret.as_bytes().to_vec();
        let (origin, server) = spawn_http_server(move |mut stream| async move {
            write_http_response(&mut stream, "401 Unauthorized", &body).await;
        })
        .await;
        let client = SignalingControlClient::new(origin, None, test_version_info()).unwrap();

        let error = client.fetch_turn_credentials(None, None).await.unwrap_err();
        assert_eq!(
            error,
            SignalingControlError::ServerRejected {
                status: 401,
                class: "authentication",
            }
        );
        assert!(!error.to_string().contains(secret));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn slow_response_body_hits_total_deadline() {
        let (origin, server) = spawn_http_server(move |mut stream| async move {
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{",
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = stream.write_all(b"}").await;
        })
        .await;
        let client = SignalingControlClient::new_with_timeouts(
            origin,
            None,
            test_version_info(),
            Duration::from_secs(1),
            Duration::from_millis(30),
        )
        .unwrap();

        assert_eq!(
            client.fetch_turn_credentials(None, None).await,
            Err(SignalingControlError::RequestTimedOut)
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn redirects_are_not_followed_with_credentials() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_url = format!("http://{}/capture", target.local_addr().unwrap());
        let (origin, server) = spawn_http_server(move |mut stream| async move {
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: {target_url}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        })
        .await;
        let client = SignalingControlClient::new(
            origin,
            Some("api-key-secret".to_string()),
            test_version_info(),
        )
        .unwrap();

        assert_eq!(
            client.fetch_turn_credentials(None, None).await,
            Err(SignalingControlError::ServerRejected {
                status: 302,
                class: "redirect",
            })
        );
        assert!(
            timeout(Duration::from_millis(100), target.accept())
                .await
                .is_err()
        );
        server.await.unwrap();
    }

    #[test]
    fn websocket_origin_validation_accepts_matching_host() {
        let ws_url = url::Url::parse("wss://api.example.com/ws?shard=ABC12345").unwrap();
        assert!(websocket_url_matches_origin(&ws_url, "https://api.example.com").unwrap());
        assert!(!websocket_url_matches_origin(&ws_url, "https://other.example.com").unwrap());
    }

    #[test]
    fn protocol_identity_binding_uses_authoritative_fingerprint() {
        let key = [0x11_u8; 32];
        let binding = ProtocolIdentityBinding::new(
            "123e4567-e89b-12d3-a456-426614174000",
            SignatureAlgorithm::Ed25519,
            &key,
        )
        .unwrap();
        assert_eq!(binding.protocol_public_key_fingerprint.len(), 64);
        assert_eq!(
            ProtocolIdentityBinding::new("invalid", SignatureAlgorithm::Ed25519, &key),
            Err(SignalingControlError::InvalidDeviceId)
        );
    }

    #[test]
    fn protocol_identity_binding_must_match_the_exact_local_identity() {
        let device_id = "123e4567-e89b-12d3-a456-426614174000";
        let identity = LocalIdentity::generate(
            device_id.to_string(),
            &[CryptoSuiteId::X25519Aes256GcmEd25519],
        )
        .unwrap();
        let public_key = identity
            .signing_public_key(SignatureAlgorithm::Ed25519)
            .unwrap();
        let binding =
            ProtocolIdentityBinding::new(device_id, SignatureAlgorithm::Ed25519, public_key)
                .unwrap();
        let client =
            SignalingControlClient::new("https://api.example.com", None, test_version_info())
                .unwrap();
        assert!(
            client
                .validate_binding_identity(&binding, &identity)
                .is_ok()
        );

        let mut wrong_device = binding.clone();
        wrong_device.device_id = "123e4567-e89b-12d3-a456-426614174099".to_string();
        assert_eq!(
            client.validate_binding_identity(&wrong_device, &identity),
            Err(SignalingControlError::IdentityBindingMismatch)
        );

        let other_identity = LocalIdentity::generate(
            device_id.to_string(),
            &[CryptoSuiteId::X25519Aes256GcmEd25519],
        )
        .unwrap();
        let other_binding = ProtocolIdentityBinding::new(
            device_id,
            SignatureAlgorithm::Ed25519,
            other_identity
                .signing_public_key(SignatureAlgorithm::Ed25519)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            client.validate_binding_identity(&other_binding, &identity),
            Err(SignalingControlError::IdentityBindingMismatch)
        );

        let mut wrong_fingerprint = binding;
        wrong_fingerprint.protocol_public_key_fingerprint = "0".repeat(64);
        assert_eq!(
            client.validate_binding_identity(&wrong_fingerprint, &identity),
            Err(SignalingControlError::IdentityBindingMismatch)
        );
    }
}
