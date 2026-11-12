//! Authentication Service
//!
//! Provides authentication methods compatible with macOS/Android implementations.
//! Supports email, phone, and Nebula authentication methods.

use super::credential_entry;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use keyring::Entry;
use rand::RngExt;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::Duration as TokioDuration;
use tracing::{debug, info, warn};

use super::session::{PERSISTED_SESSION_SCHEMA_VERSION, PersistedSession};
use super::{AuthSession, NebulaId, NebulaIdGenerator, SessionToken, UserProfile};

const SESSION_REFRESH_WINDOW: Duration = Duration::minutes(5);
const MAX_AUTH_RESPONSE_BYTES: usize = 256 * 1024;

/// Authentication errors
#[derive(Debug, Error)]
pub enum AuthError {
    /// Invalid credentials
    #[error("Invalid credentials")]
    InvalidCredentials,

    /// Network error
    #[error("Network error: {0}")]
    Network(#[from] reqwest::Error),

    /// Server error
    #[error("Server error: {status} - {message}")]
    Server {
        /// HTTP status returned by the authentication authority.
        status: u16,
        /// Stable local rejection category; never server-controlled response text.
        message: String,
    },

    /// Reading an authentication response body failed.
    #[error("Authentication response body read failed ({class})")]
    ResponseReadFailed {
        /// Stable response-read failure class without transport-controlled details.
        class: &'static str,
    },

    /// An authentication response exceeded the bounded parser budget.
    #[error("Authentication response exceeds {maximum} bytes")]
    ResponseTooLarge {
        /// Maximum accepted response bytes.
        maximum: usize,
    },

    /// Token expired
    #[error("Token expired")]
    TokenExpired,

    /// Token refresh failed
    #[error("Token refresh failed: {0}")]
    RefreshFailed(String),

    /// Keyring error
    #[error("Keyring error: {0}")]
    Keyring(#[from] keyring::Error),

    /// A multi-entry Keyring update failed and could not fully restore its prior state.
    #[error("Keyring update failed ({primary}); rollback also failed ({rollback})")]
    KeyringRollback {
        /// Error produced by the requested keyring mutation.
        primary: String,
        /// Error produced while restoring the prior keyring state.
        rollback: String,
    },

    /// Session not found
    #[error("No active session")]
    NoActiveSession,

    /// Persisted session failed local trust validation and was not loaded.
    #[error("Persisted session rejected: {reason}")]
    PersistedSessionRejected {
        /// Local validation failure that made the stored session unusable.
        reason: String,
    },

    /// The local session was cleared, but the remote logout request failed.
    #[error("Signed out locally, but remote logout failed: {message}")]
    RemoteLogoutNetwork {
        /// Network failure encountered after the local session was cleared.
        message: String,
    },

    /// The local session was cleared, but the remote authority rejected logout.
    #[error("Signed out locally, but remote logout returned HTTP {status}: {message}")]
    RemoteLogoutServer {
        /// HTTP status returned by the remote logout endpoint.
        status: u16,
        /// Stable local rejection category; never server-controlled response text.
        message: String,
    },

    /// Serialization error
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// ID generation error
    #[error("ID generation error: {0}")]
    IdGeneration(#[from] super::NebulaIdError),

    /// Supabase configuration missing
    #[error("Supabase configuration missing (SUPABASE_URL / SUPABASE_ANON_KEY)")]
    SupabaseConfigMissing,

    /// Supabase configuration invalid
    #[error("Supabase configuration invalid: {0}")]
    SupabaseConfigInvalid(String),

    /// The authentication authority returned a successful but contract-invalid response.
    #[error("Authentication response invalid: {0}")]
    InvalidServerResponse(String),

    /// Email verification required
    #[error("Email verification required. Please check your inbox and verify your account.")]
    EmailVerificationRequired,

    /// OAuth flow failed
    #[error("OAuth flow failed: {0}")]
    OAuth(String),
}

/// Authentication endpoint configuration
#[derive(Debug, Clone)]
pub struct AuthEndpoint {
    /// Base URL for authentication API
    pub base_url: String,
    /// Apple Sign-In endpoint
    pub apple: String,
    /// Nebula login endpoint
    pub nebula: String,
    /// Phone login endpoint
    pub phone: String,
    /// Email login endpoint
    pub email: String,
    /// Registration endpoint
    pub register: String,
    /// Token refresh endpoint
    pub refresh: String,
    /// Logout endpoint
    pub logout: String,
}

/// Supabase configuration (shared with macOS/iOS)
#[derive(Clone)]
pub struct SupabaseConfig {
    /// Validated Supabase project origin.
    pub url: String,
    /// Public anonymous API key sent to Supabase authentication endpoints.
    pub anon_key: String,
}

impl std::fmt::Debug for SupabaseConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SupabaseConfig")
            .field("url", &self.url)
            .field("anon_key", &"[REDACTED]")
            .finish()
    }
}

impl SupabaseConfig {
    /// Loads and validates the optional Supabase URL/key pair from the process environment.
    pub fn from_env() -> Result<Option<Self>, AuthError> {
        let url = Self::optional_utf8_env("SUPABASE_URL")?;
        let anon_key = Self::optional_utf8_env("SUPABASE_ANON_KEY")?;
        match (url, anon_key) {
            (None, None) => Ok(None),
            (Some(url), Some(anon_key)) => Self::validated(url, anon_key).map(Some),
            _ => Err(AuthError::SupabaseConfigInvalid(
                "SUPABASE_URL and SUPABASE_ANON_KEY must be set together".to_string(),
            )),
        }
    }

    fn optional_utf8_env(name: &str) -> Result<Option<String>, AuthError> {
        match std::env::var(name) {
            Ok(value) => Ok(Some(value)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => Err(AuthError::SupabaseConfigInvalid(
                format!("{name} must contain valid UTF-8"),
            )),
        }
    }

    /// Built-in default Supabase config for SkyBridge cross-platform auth interoperability.
    ///
    /// This allows Ubuntu builds to work out-of-the-box (aligned with macOS/iOS) while still
    /// permitting overrides via Keyring or environment variables.
    pub fn default_config() -> Result<Self, AuthError> {
        Self::validated(
            "https://hloqytmhjludmuhwyyzb.supabase.co".to_string(),
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Imhsb3F5dG1oamx1ZG11aHd5eXpiIiwicm9sZSI6ImFub24iLCJpYXQiOjE3NTUzNTE3ODUsImV4cCI6MjA3MDkyNzc4NX0.xmDCgBo5IpDlzIerIz7y2jruh34MEYrtcepeK3x_HT0".to_string(),
        )
    }

    fn validated(url: String, anon_key: String) -> Result<Self, AuthError> {
        let mut config = Self {
            url: url.trim().to_string(),
            anon_key: anon_key.trim().to_string(),
        };
        config.url = config.validated_origin()?;
        if config.anon_key.is_empty() {
            return Err(AuthError::SupabaseConfigInvalid(
                "SUPABASE_ANON_KEY is empty".to_string(),
            ));
        }
        if Self::is_placeholder(&config.url, &config.anon_key) {
            return Err(AuthError::SupabaseConfigInvalid(
                "Placeholder Supabase config".to_string(),
            ));
        }
        Ok(config)
    }

    fn is_placeholder(url: &str, anon_key: &str) -> bool {
        let url_lower = url.to_lowercase();
        let key_lower = anon_key.to_lowercase();
        url_lower == "https://your-project.supabase.co" || key_lower == "your-anon-key"
    }

    fn validated_origin(&self) -> Result<String, AuthError> {
        let parsed = reqwest::Url::parse(self.url.trim())
            .map_err(|e| AuthError::SupabaseConfigInvalid(e.to_string()))?;
        if parsed.scheme() != "https" {
            return Err(AuthError::SupabaseConfigInvalid(
                "SUPABASE_URL must use https".to_string(),
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(AuthError::SupabaseConfigInvalid(
                "SUPABASE_URL must not contain credentials".to_string(),
            ));
        }
        if parsed.port().is_some() {
            return Err(AuthError::SupabaseConfigInvalid(
                "SUPABASE_URL must use the default HTTPS port".to_string(),
            ));
        }
        if parsed.path() != "/" || parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(AuthError::SupabaseConfigInvalid(
                "SUPABASE_URL must be an exact origin without a path, query, or fragment"
                    .to_string(),
            ));
        }

        let host = parsed.host_str().ok_or_else(|| {
            AuthError::SupabaseConfigInvalid("SUPABASE_URL host is missing".to_string())
        })?;
        let project_ref = host.strip_suffix(".supabase.co").ok_or_else(|| {
            AuthError::SupabaseConfigInvalid(
                "SUPABASE_URL must be an exact project origin under supabase.co".to_string(),
            )
        })?;
        if project_ref.is_empty()
            || project_ref.contains('.')
            || project_ref.starts_with('-')
            || project_ref.ends_with('-')
            || !project_ref
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(AuthError::SupabaseConfigInvalid(
                "SUPABASE_URL project reference is invalid".to_string(),
            ));
        }

        Ok(parsed.origin().ascii_serialization())
    }

    fn endpoint(&self, path: &str) -> String {
        let base = self.url.trim_end_matches('/');
        let tail = path.trim_start_matches('/');
        format!("{}/{}", base, tail)
    }
}

impl Default for AuthEndpoint {
    fn default() -> Self {
        #[cfg(debug_assertions)]
        let base_url = "http://localhost:8080".to_string();
        #[cfg(not(debug_assertions))]
        let base_url = "https://api.skybridge.com".to_string();

        Self {
            base_url: base_url.clone(),
            apple: format!("{}/auth/apple/exchange", base_url),
            nebula: format!("{}/auth/nebula/login", base_url),
            phone: format!("{}/auth/phone/login", base_url),
            email: format!("{}/auth/email/login", base_url),
            register: format!("{}/auth/register", base_url),
            refresh: format!("{}/auth/refresh", base_url),
            logout: format!("{}/auth/logout", base_url),
        }
    }
}

impl AuthEndpoint {
    /// Create endpoints with custom base URL
    pub fn with_base_url(base_url: &str) -> Self {
        let base_url = base_url.trim_end_matches('/').to_string();
        Self {
            apple: format!("{}/auth/apple/exchange", base_url),
            nebula: format!("{}/auth/nebula/login", base_url),
            phone: format!("{}/auth/phone/login", base_url),
            email: format!("{}/auth/email/login", base_url),
            register: format!("{}/auth/register", base_url),
            refresh: format!("{}/auth/refresh", base_url),
            logout: format!("{}/auth/logout", base_url),
            base_url,
        }
    }
}

/// Login request payloads
#[derive(Serialize)]
#[serde(untagged)]
enum LoginRequest {
    Email { email: String, password: String },
    Phone { phone: String, code: String },
    Nebula { username: String, password: String },
}

/// Registration request
#[derive(Serialize)]
struct RegisterRequest {
    email: Option<String>,
    phone: Option<String>,
    password: String,
    display_name: Option<String>,
}

/// Token refresh request
#[derive(Serialize)]
struct RefreshRequest {
    refresh_token: String,
}

/// Authentication response from server
#[derive(Deserialize)]
struct AuthResponse {
    user_id: String,
    access_token: String,
    refresh_token: Option<String>,
    token_type: String,
    expires_in: i64,
    user: UserResponse,
}

/// User data in auth response
#[derive(Deserialize)]
struct UserResponse {
    display_name: Option<String>,
    email: Option<String>,
    phone: Option<String>,
    avatar_url: Option<String>,
    created_at: DateTime<Utc>,
    last_login: Option<DateTime<Utc>>,
}

/// Supabase auth response (token)
#[derive(Deserialize)]
struct SupabaseAuthResponse {
    access_token: String,
    refresh_token: Option<String>,
    token_type: Option<String>,
    expires_in: i64,
    user: SupabaseUser,
}

/// Supabase user payload
#[derive(Deserialize)]
struct SupabaseUser {
    id: String,
    email: Option<String>,
    phone: Option<String>,
    user_metadata: Option<SupabaseUserMetadata>,
    created_at: Option<DateTime<Utc>>,
    last_sign_in_at: Option<DateTime<Utc>>,
}

/// Supabase user metadata (custom fields)
#[derive(Deserialize)]
struct SupabaseUserMetadata {
    display_name: Option<String>,
    full_name: Option<String>,
    name: Option<String>,
    avatar_url: Option<String>,
    picture: Option<String>,
    nebula_id: Option<String>,
}

#[derive(Deserialize)]
struct SupabaseProfileRow {
    display_name: Option<String>,
    full_name: Option<String>,
    username: Option<String>,
    nebula_id: Option<String>,
    avatar_url: Option<String>,
}

/// Supabase signup response (pending verification)
#[derive(Deserialize)]
struct SupabaseSignUpResponse {
    id: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum SupabaseSignUpOutcome {
    Authenticated(Box<SupabaseAuthResponse>),
    PendingVerification(SupabaseSignUpResponse),
}

/// Keyring service and user names
const KEYRING_SERVICE: &str = "com.skybridge.compass.ubuntu";
const KEYRING_SESSION_USER: &str = "session";
const KEYRING_SUPABASE_URL: &str = "supabase.url";
const KEYRING_SUPABASE_ANON_KEY: &str = "supabase.anonKey";

struct BoundedAuthResponse {
    status: reqwest::StatusCode,
    body: Vec<u8>,
}

async fn read_bounded_auth_response(
    mut response: reqwest::Response,
) -> Result<BoundedAuthResponse, AuthError> {
    let status = response.status();
    if response
        .content_length()
        .is_some_and(|length| length > MAX_AUTH_RESPONSE_BYTES as u64)
    {
        return Err(AuthError::ResponseTooLarge {
            maximum: MAX_AUTH_RESPONSE_BYTES,
        });
    }

    let mut body = Vec::with_capacity(
        response
            .content_length()
            .unwrap_or_default()
            .min(MAX_AUTH_RESPONSE_BYTES as u64) as usize,
    );
    while let Some(chunk) =
        response
            .chunk()
            .await
            .map_err(|error| AuthError::ResponseReadFailed {
                class: auth_response_read_error_class(&error),
            })?
    {
        if chunk.len() > MAX_AUTH_RESPONSE_BYTES - body.len() {
            return Err(AuthError::ResponseTooLarge {
                maximum: MAX_AUTH_RESPONSE_BYTES,
            });
        }
        body.extend_from_slice(&chunk);
    }

    Ok(BoundedAuthResponse { status, body })
}

fn auth_response_read_error_class(error: &reqwest::Error) -> &'static str {
    if error.is_timeout() {
        "timeout"
    } else if error.is_body() {
        "body"
    } else if error.is_decode() {
        "decode"
    } else {
        "transport"
    }
}

fn auth_server_rejection_class(status: reqwest::StatusCode) -> &'static str {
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

fn auth_server_error(status: reqwest::StatusCode) -> AuthError {
    AuthError::Server {
        status: status.as_u16(),
        message: auth_server_rejection_class(status).to_string(),
    }
}

/// Authentication service for managing user sessions
pub struct AuthenticationService {
    client: Client,
    endpoints: AuthEndpoint,
    id_generator: NebulaIdGenerator,
    current_session: Option<AuthSession>,
    supabase_config: Option<SupabaseConfig>,
}

impl AuthenticationService {
    /// Create a new authentication service
    pub fn new() -> Result<Self, AuthError> {
        Self::with_endpoints(AuthEndpoint::default())
    }

    /// Create with custom endpoints
    pub fn with_endpoints(endpoints: AuthEndpoint) -> Result<Self, AuthError> {
        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()?;

        let id_generator = NebulaIdGenerator::auto()?;
        let supabase_config = Self::resolve_supabase_config()?;

        Ok(Self {
            client,
            endpoints,
            id_generator,
            current_session: None,
            supabase_config,
        })
    }

    /// Get current session if available
    pub fn current_session(&self) -> Option<&AuthSession> {
        self.current_session.as_ref()
    }

    /// Check if user is authenticated
    pub fn is_authenticated(&self) -> bool {
        self.current_session
            .as_ref()
            .map(|s| s.is_valid())
            .unwrap_or(false)
    }

    /// Current Supabase configuration (if available)
    pub fn supabase_config(&self) -> Option<&SupabaseConfig> {
        self.supabase_config.as_ref()
    }

    /// Whether Supabase is configured
    pub fn is_supabase_configured(&self) -> bool {
        self.supabase_config.is_some()
    }

    /// Reload Supabase configuration from keyring or environment
    pub fn reload_supabase_config(&mut self) -> Result<(), AuthError> {
        self.supabase_config = Self::resolve_supabase_config()?;
        Ok(())
    }

    fn resolve_supabase_config() -> Result<Option<SupabaseConfig>, AuthError> {
        if let Some(config) = Self::load_supabase_config()? {
            return Ok(Some(config));
        }
        if let Some(config) = SupabaseConfig::from_env()? {
            return Ok(Some(config));
        }
        Ok(Some(SupabaseConfig::default_config()?))
    }

    /// Persist Supabase configuration to keyring
    pub fn store_supabase_config(url: &str, anon_key: &str) -> Result<(), AuthError> {
        let config = SupabaseConfig::validated(url.to_string(), anon_key.to_string())?;

        let url_entry = credential_entry(KEYRING_SERVICE, KEYRING_SUPABASE_URL)?;
        let anon_entry = credential_entry(KEYRING_SERVICE, KEYRING_SUPABASE_ANON_KEY)?;
        let previous_url = Self::load_optional_credential(&url_entry)?;
        let previous_anon_key = Self::load_optional_credential(&anon_entry)?;

        let update_result = url_entry
            .set_password(&config.url)
            .and_then(|()| anon_entry.set_password(&config.anon_key));
        let Err(primary_error) = update_result else {
            return Ok(());
        };

        let mut rollback_errors = Vec::new();
        if let Err(error) = Self::restore_optional_credential(&url_entry, previous_url.as_deref()) {
            rollback_errors.push(format!("URL entry: {error}"));
        }
        if let Err(error) =
            Self::restore_optional_credential(&anon_entry, previous_anon_key.as_deref())
        {
            rollback_errors.push(format!("anonymous-key entry: {error}"));
        }
        if rollback_errors.is_empty() {
            return Err(AuthError::Keyring(primary_error));
        }
        Err(AuthError::KeyringRollback {
            primary: primary_error.to_string(),
            rollback: rollback_errors.join("; "),
        })
    }

    /// Remove Supabase configuration from keyring
    pub fn clear_supabase_config() -> Result<(), AuthError> {
        let url_entry = credential_entry(KEYRING_SERVICE, KEYRING_SUPABASE_URL)?;
        let anon_entry = credential_entry(KEYRING_SERVICE, KEYRING_SUPABASE_ANON_KEY)?;
        let url_result = Self::delete_optional_credential(&url_entry);
        let anon_result = Self::delete_optional_credential(&anon_entry);
        url_result.and(anon_result)
    }

    /// Load Supabase configuration from keyring
    pub fn load_supabase_config() -> Result<Option<SupabaseConfig>, AuthError> {
        let url_entry = credential_entry(KEYRING_SERVICE, KEYRING_SUPABASE_URL)?;
        let anon_entry = credential_entry(KEYRING_SERVICE, KEYRING_SUPABASE_ANON_KEY)?;
        let url = Self::load_optional_credential(&url_entry)?;
        let anon_key = Self::load_optional_credential(&anon_entry)?;
        match (url, anon_key) {
            (None, None) => Ok(None),
            (Some(url), Some(anon_key)) => SupabaseConfig::validated(url, anon_key).map(Some),
            _ => Err(AuthError::SupabaseConfigInvalid(
                "Keyring contains an incomplete Supabase configuration".to_string(),
            )),
        }
    }

    fn load_optional_credential(entry: &Entry) -> Result<Option<String>, AuthError> {
        match entry.get_password() {
            Ok(value) => Ok(Some(value)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(AuthError::Keyring(error)),
        }
    }

    fn delete_optional_credential(entry: &Entry) -> Result<(), AuthError> {
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(error) => Err(AuthError::Keyring(error)),
        }
    }

    fn restore_optional_credential(
        entry: &Entry,
        previous_value: Option<&str>,
    ) -> Result<(), keyring::Error> {
        match previous_value {
            Some(value) => entry.set_password(value),
            None => match entry.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(error) => Err(error),
            },
        }
    }

    /// Authenticate with email and password
    pub async fn login_email(
        &mut self,
        email: &str,
        password: &str,
    ) -> Result<&AuthSession, AuthError> {
        info!("Authenticating with email credentials");

        self.reload_supabase_config()?;
        if self.supabase_config.is_some() {
            return self.supabase_login_email(email, password).await;
        }

        let request = LoginRequest::Email {
            email: email.to_string(),
            password: password.to_string(),
        };

        self.perform_login(&self.endpoints.email.clone(), request)
            .await
    }

    /// Authenticate with phone and verification code
    pub async fn login_phone(
        &mut self,
        phone: &str,
        code: &str,
    ) -> Result<&AuthSession, AuthError> {
        info!("Authenticating with phone credentials");

        self.reload_supabase_config()?;
        if self.supabase_config.is_some() {
            return self.supabase_login_phone(phone, code).await;
        }

        let request = LoginRequest::Phone {
            phone: phone.to_string(),
            code: code.to_string(),
        };

        self.perform_login(&self.endpoints.phone.clone(), request)
            .await
    }

    /// Send phone verification code (Supabase mode only)
    pub async fn send_phone_code(&mut self, phone: &str) -> Result<(), AuthError> {
        self.reload_supabase_config()?;
        if self.supabase_config.is_some() {
            return self.supabase_send_phone_otp(phone).await;
        }
        Err(AuthError::SupabaseConfigMissing)
    }

    /// Authenticate with Nebula credentials (username/password)
    pub async fn login_nebula(
        &mut self,
        username: &str,
        password: &str,
    ) -> Result<&AuthSession, AuthError> {
        info!("Authenticating with Nebula credentials");

        let request = LoginRequest::Nebula {
            username: username.to_string(),
            password: password.to_string(),
        };

        self.perform_login(&self.endpoints.nebula.clone(), request)
            .await
    }

    /// Register a new account
    pub async fn register(
        &mut self,
        email: Option<&str>,
        phone: Option<&str>,
        password: &str,
        display_name: Option<&str>,
    ) -> Result<&AuthSession, AuthError> {
        info!("Registering new account");

        self.reload_supabase_config()?;
        if self.supabase_config.is_some() {
            return self
                .supabase_register(email, phone, password, display_name)
                .await;
        }

        let request = RegisterRequest {
            email: email.map(String::from),
            phone: phone.map(String::from),
            password: password.to_string(),
            display_name: display_name.map(String::from),
        };

        let response = self
            .client
            .post(&self.endpoints.register)
            .json(&request)
            .send()
            .await?;

        self.handle_auth_response(response).await
    }

    /// Authenticate with Apple Sign-In (Supabase OAuth)
    pub async fn login_apple(&mut self) -> Result<&AuthSession, AuthError> {
        self.reload_supabase_config()?;
        if self.supabase_config.is_some() {
            let session = self.supabase_login_apple().await?;
            return self.install_session(session);
        }
        Err(AuthError::SupabaseConfigMissing)
    }

    /// Refresh the current session token
    pub async fn refresh_token(&mut self) -> Result<&AuthSession, AuthError> {
        let session = self
            .current_session
            .as_ref()
            .ok_or(AuthError::NoActiveSession)?;
        let refresh_token = session
            .token
            .refresh_token()
            .ok_or_else(|| AuthError::RefreshFailed("No refresh token".to_string()))?
            .to_string();

        debug!("Refreshing authentication token");

        self.reload_supabase_config()?;
        if self.supabase_config.is_some() {
            return self.supabase_refresh_token(&refresh_token).await;
        }

        let request = RefreshRequest { refresh_token };

        let response = self
            .client
            .post(&self.endpoints.refresh)
            .json(&request)
            .send()
            .await?;

        self.handle_auth_response(response).await
    }

    /// Clear the local session before revoking the corresponding remote session.
    ///
    /// Remote failures are returned as dedicated error variants after local
    /// cleanup has succeeded, so callers can accurately report the outcome.
    pub async fn logout(&mut self) -> Result<(), AuthError> {
        let remote_session = self
            .current_session
            .as_ref()
            .map(|session| (session.authorization_header(), self.supabase_config.clone()));

        self.clear_local_session()?;

        let Some((authorization, supabase_config)) = remote_session else {
            info!("Local authentication state was already clear");
            return Ok(());
        };

        let request = if let Some(config) = supabase_config {
            self.client
                .post(config.endpoint("auth/v1/logout?scope=local"))
                .header("Authorization", authorization)
                .header("apikey", config.anon_key)
        } else {
            self.client
                .post(&self.endpoints.logout)
                .header("Authorization", authorization)
        };
        let response = request
            .send()
            .await
            .map_err(|error| AuthError::RemoteLogoutNetwork {
                message: error.to_string(),
            })?;
        let response = match read_bounded_auth_response(response).await {
            Ok(response) => response,
            Err(AuthError::ResponseReadFailed { class }) => {
                return Err(AuthError::RemoteLogoutNetwork {
                    message: format!("response body read failed ({class})"),
                });
            }
            Err(AuthError::ResponseTooLarge { maximum }) => {
                return Err(AuthError::RemoteLogoutNetwork {
                    message: format!("response exceeds {maximum} bytes"),
                });
            }
            Err(error) => return Err(error),
        };
        let status = response.status;
        if !status.is_success() {
            return Err(AuthError::RemoteLogoutServer {
                status: status.as_u16(),
                message: auth_server_rejection_class(status).to_string(),
            });
        }

        info!("Logged out successfully");
        Ok(())
    }

    /// Clear local session state and remove persisted session from secure storage.
    ///
    /// This is a synchronous helper intended for UI flows where a network call is not required.
    pub fn clear_local_session(&mut self) -> Result<(), AuthError> {
        self.clear_persisted_session()?;
        self.current_session = None;
        Ok(())
    }

    /// Restore a persisted session during application startup.
    ///
    /// Expired or near-expiry sessions are refreshed before they become active.
    /// Explicit authentication rejection clears the persisted token. Transient
    /// network and server failures leave it intact so a later startup can retry.
    pub async fn restore_session(&mut self) -> Result<Option<&AuthSession>, AuthError> {
        let session = match self.read_persisted_session() {
            Ok(Some(session)) => session,
            Ok(None) => {
                self.current_session = None;
                return Ok(None);
            }
            Err(error @ AuthError::PersistedSessionRejected { .. }) => {
                self.clear_persisted_session()?;
                self.current_session = None;
                return Err(error);
            }
            Err(error) => return Err(error),
        };

        let requires_refresh = session.token.expires_within(SESSION_REFRESH_WINDOW);
        self.current_session = Some(session);
        if !requires_refresh {
            return Ok(self.current_session.as_ref());
        }

        if self
            .current_session
            .as_ref()
            .and_then(|session| session.token.refresh_token())
            .is_none()
        {
            self.clear_local_session()?;
            return Err(AuthError::PersistedSessionRejected {
                reason: "expired or near-expiry session has no refresh token".to_string(),
            });
        }

        let refresh_result = self.refresh_token().await.map(|_| ());
        match refresh_result {
            Ok(()) => Ok(self.current_session.as_ref()),
            Err(error) if Self::is_explicit_refresh_rejection(&error) => {
                let reason =
                    format!("refresh was rejected by the authentication authority: {error}");
                self.clear_local_session()?;
                Err(AuthError::PersistedSessionRejected { reason })
            }
            Err(error) => Err(error),
        }
    }

    /// Load a currently valid session from secure storage without network I/O.
    ///
    /// Startup code should prefer [`Self::restore_session`] so near-expiry
    /// tokens are refreshed. This synchronous method never clears an expired
    /// token implicitly.
    pub fn load_persisted_session(&mut self) -> Result<Option<&AuthSession>, AuthError> {
        let Some(session) = self.read_persisted_session()? else {
            self.current_session = None;
            return Ok(None);
        };
        if session.token.is_expired() {
            return Err(AuthError::TokenExpired);
        }
        self.current_session = Some(session);
        Ok(self.current_session.as_ref())
    }

    /// Save current session to secure storage
    pub fn persist_session(&self) -> Result<(), AuthError> {
        let session = self
            .current_session
            .as_ref()
            .ok_or(AuthError::NoActiveSession)?;
        let persisted = PersistedSession::from_session(session, self.session_authority()?);
        let data = serde_json::to_string(&persisted)?;

        let entry = credential_entry(KEYRING_SERVICE, KEYRING_SESSION_USER)?;
        entry.set_password(&data)?;

        debug!("Session persisted to secure storage");
        Ok(())
    }

    fn install_session(&mut self, session: AuthSession) -> Result<&AuthSession, AuthError> {
        self.current_session = Some(session);
        if let Err(error) = self.persist_session() {
            self.current_session = None;
            return Err(error);
        }
        self.current_session
            .as_ref()
            .ok_or(AuthError::NoActiveSession)
    }

    /// Clear persisted session from secure storage
    fn clear_persisted_session(&self) -> Result<(), AuthError> {
        let entry = credential_entry(KEYRING_SERVICE, KEYRING_SESSION_USER)?;
        Self::delete_optional_credential(&entry)
    }

    fn read_persisted_session(&self) -> Result<Option<AuthSession>, AuthError> {
        let entry = credential_entry(KEYRING_SERVICE, KEYRING_SESSION_USER)?;
        let Some(data) = Self::load_optional_credential(&entry)? else {
            return Ok(None);
        };
        let authority = self.session_authority()?;
        Self::decode_persisted_session(&data, &authority).map(Some)
    }

    fn decode_persisted_session(
        data: &str,
        expected_authority: &str,
    ) -> Result<AuthSession, AuthError> {
        let persisted: PersistedSession =
            serde_json::from_str(data).map_err(|error| AuthError::PersistedSessionRejected {
                reason: format!(
                    "secure-session JSON is malformed at line {}, column {}",
                    error.line(),
                    error.column()
                ),
            })?;

        if persisted.authority.trim().is_empty() {
            return Err(AuthError::PersistedSessionRejected {
                reason: "legacy session has no authentication authority binding".to_string(),
            });
        }
        if persisted.schema_version != PERSISTED_SESSION_SCHEMA_VERSION {
            return Err(AuthError::PersistedSessionRejected {
                reason: format!(
                    "unsupported secure-session schema {}; expected {}",
                    persisted.schema_version, PERSISTED_SESSION_SCHEMA_VERSION
                ),
            });
        }
        if persisted.authority != expected_authority {
            return Err(AuthError::PersistedSessionRejected {
                reason: format!(
                    "authentication authority mismatch: stored {}, expected {}",
                    persisted.authority, expected_authority
                ),
            });
        }
        if persisted.user_id.trim().is_empty()
            || persisted.access_token.trim().is_empty()
            || persisted.token_type.trim().is_empty()
            || persisted
                .refresh_token
                .as_ref()
                .is_some_and(|token| token.trim().is_empty())
        {
            return Err(AuthError::PersistedSessionRejected {
                reason: "secure-session identity or token field is empty".to_string(),
            });
        }

        let session_id = NebulaId::parse(&persisted.session_id).map_err(|error| {
            AuthError::PersistedSessionRejected {
                reason: format!("invalid persisted session ID: {error}"),
            }
        })?;
        let nebula_id = persisted
            .nebula_id
            .as_deref()
            .map(NebulaId::parse)
            .transpose()
            .map_err(|error| AuthError::PersistedSessionRejected {
                reason: format!("invalid persisted Nebula ID: {error}"),
            })?;
        let device_id = persisted
            .device_id
            .as_deref()
            .map(NebulaId::parse)
            .transpose()
            .map_err(|error| AuthError::PersistedSessionRejected {
                reason: format!("invalid persisted device ID: {error}"),
            })?;
        let expires_at = Self::decode_timestamp(persisted.expires_at, "expires_at")?;
        let created_at_timestamp =
            persisted
                .created_at
                .ok_or_else(|| AuthError::PersistedSessionRejected {
                    reason: "secure-session profile is missing created_at".to_string(),
                })?;
        let created_at = Self::decode_timestamp(created_at_timestamp, "created_at")?;
        let last_login = persisted
            .last_login
            .map(|timestamp| Self::decode_timestamp(timestamp, "last_login"))
            .transpose()?;

        let mut session = AuthSession::new(
            session_id,
            UserProfile {
                user_id: persisted.user_id,
                nebula_id,
                display_name: persisted.display_name,
                email: persisted.email,
                phone: persisted.phone,
                avatar_url: persisted.avatar_url,
                created_at,
                last_login,
            },
            SessionToken::new(
                persisted.access_token,
                persisted.refresh_token,
                persisted.token_type,
                expires_at,
            ),
        );
        if let Some(device_id) = device_id {
            session = session.with_device(device_id);
        }
        Ok(session)
    }

    fn decode_timestamp(timestamp: i64, field: &str) -> Result<DateTime<Utc>, AuthError> {
        DateTime::from_timestamp(timestamp, 0).ok_or_else(|| AuthError::PersistedSessionRejected {
            reason: format!("persisted {field} timestamp is out of range"),
        })
    }

    fn session_authority(&self) -> Result<String, AuthError> {
        if let Some(config) = &self.supabase_config {
            return config.validated_origin();
        }
        let parsed = reqwest::Url::parse(&self.endpoints.base_url)
            .map_err(|error| AuthError::SupabaseConfigInvalid(error.to_string()))?;
        if !matches!(parsed.scheme(), "http" | "https")
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.host_str().is_none()
        {
            return Err(AuthError::SupabaseConfigInvalid(
                "Authentication endpoint does not have a valid HTTP(S) authority".to_string(),
            ));
        }
        Ok(parsed.origin().ascii_serialization())
    }

    fn is_explicit_refresh_rejection(error: &AuthError) -> bool {
        matches!(
            error,
            AuthError::InvalidCredentials
                | AuthError::TokenExpired
                | AuthError::RefreshFailed(_)
                | AuthError::Server {
                    status: 400 | 401 | 403,
                    ..
                }
        )
    }

    // MARK: - Supabase

    fn require_supabase_config(&self) -> Result<&SupabaseConfig, AuthError> {
        self.supabase_config
            .as_ref()
            .ok_or(AuthError::SupabaseConfigMissing)
    }

    fn normalize_token_type(token_type: Option<&str>) -> String {
        match token_type {
            Some(value) if value.eq_ignore_ascii_case("bearer") => "Bearer".to_string(),
            Some(value) if !value.trim().is_empty() => value.to_string(),
            _ => "Bearer".to_string(),
        }
    }

    fn build_supabase_profile(
        user: &SupabaseUser,
        fallback_email: Option<&str>,
    ) -> Result<UserProfile, AuthError> {
        let metadata = user.user_metadata.as_ref();
        let display_name = metadata
            .and_then(|m| m.display_name.clone())
            .or_else(|| metadata.and_then(|m| m.full_name.clone()))
            .or_else(|| metadata.and_then(|m| m.name.clone()))
            .or_else(|| {
                fallback_email
                    .and_then(|email| email.split('@').next())
                    .map(|name| name.to_string())
            });
        let email = user
            .email
            .clone()
            .or_else(|| fallback_email.map(str::to_string));
        let nebula_id = metadata
            .and_then(|m| m.nebula_id.as_ref())
            .map(|id| NebulaId::parse(id))
            .transpose()?;
        let avatar_url = metadata
            .and_then(|m| m.avatar_url.clone())
            .or_else(|| metadata.and_then(|m| m.picture.clone()));
        let created_at = user.created_at.ok_or_else(|| {
            AuthError::InvalidServerResponse("Supabase user is missing created_at".to_string())
        })?;

        Ok(UserProfile {
            user_id: user.id.clone(),
            nebula_id,
            display_name,
            email,
            phone: user.phone.clone(),
            avatar_url,
            created_at,
            last_login: user.last_sign_in_at,
        })
    }

    fn normalize_avatar_url(&self, base_url: &str, raw: Option<String>) -> Option<String> {
        let raw = raw?.trim().to_string();
        if raw.is_empty() {
            return None;
        }
        if raw.starts_with("http://") || raw.starts_with("https://") {
            return Some(raw);
        }

        let base = base_url.trim_end_matches('/');
        if raw.starts_with('/') {
            return Some(format!("{}{}", base, raw));
        }
        if raw.to_ascii_lowercase().starts_with("storage/")
            || raw.to_ascii_lowercase().starts_with("storage/v1/")
        {
            return Some(format!("{}/{}", base, raw));
        }
        Some(raw)
    }

    fn supabase_public_avatar_url(base_url: &str, user_id: &str) -> String {
        format!(
            "{}/storage/v1/object/public/avatars/{}.jpg",
            base_url.trim_end_matches('/'),
            user_id
        )
    }

    async fn supabase_probe_public_avatar_url(
        &self,
        user_id: &str,
    ) -> Result<Option<String>, AuthError> {
        let config = self.require_supabase_config()?.clone();
        let url = Self::supabase_public_avatar_url(&config.url, user_id);

        match self.client.head(&url).send().await {
            Ok(resp) => {
                let status = resp.status();
                if status.is_success() {
                    return Ok(Some(url));
                }
                if status != reqwest::StatusCode::METHOD_NOT_ALLOWED {
                    debug!("Public avatar probe returned HTTP {}", status.as_u16());
                    return Ok(None);
                }
            }
            Err(err) => {
                debug!("Public avatar probe HEAD failed: {}", err);
            }
        }

        let resp = self
            .client
            .get(&url)
            .header("Range", "bytes=0-0")
            .send()
            .await?;
        let status = resp.status();
        if status.is_success() || status == reqwest::StatusCode::PARTIAL_CONTENT {
            Ok(Some(url))
        } else {
            debug!("Public avatar probe GET returned HTTP {}", status.as_u16());
            Ok(None)
        }
    }

    fn supabase_is_signed_storage_url(url: &str) -> bool {
        url.contains("/storage/v1/object/sign/")
    }

    async fn supabase_create_signed_avatar_url(
        &self,
        user_id: &str,
        access_token: &str,
    ) -> Result<Option<String>, AuthError> {
        let config = self.require_supabase_config()?.clone();
        let endpoint = config.endpoint(&format!("storage/v1/object/sign/avatars/{}.jpg", user_id));

        let response = self
            .client
            .post(endpoint)
            .header("Content-Type", "application/json")
            .header("apikey", &config.anon_key)
            .header("Authorization", format!("Bearer {}", access_token))
            .json(&serde_json::json!({ "expiresIn": 60 * 60 * 24 * 7 }))
            .send()
            .await?;

        let response = read_bounded_auth_response(response).await?;
        let status = response.status;
        if !status.is_success() {
            return Ok(None);
        }

        let value: serde_json::Value = serde_json::from_slice(&response.body)?;
        let signed = value
            .get("signedURL")
            .and_then(|v| v.as_str())
            .or_else(|| value.get("signedUrl").and_then(|v| v.as_str()))
            .or_else(|| value.get("signed_url").and_then(|v| v.as_str()));
        let Some(signed) = signed else {
            return Ok(None);
        };

        Ok(self.normalize_avatar_url(&config.url, Some(signed.to_string())))
    }

    async fn supabase_update_user_metadata(
        &self,
        access_token: &str,
        data: serde_json::Value,
    ) -> Result<(), AuthError> {
        let config = self.require_supabase_config()?.clone();
        let endpoint = config.endpoint("auth/v1/user");
        let response = self
            .client
            .put(endpoint)
            .header("Content-Type", "application/json")
            .header("apikey", &config.anon_key)
            .header("Authorization", format!("Bearer {}", access_token))
            .json(&serde_json::json!({ "data": data }))
            .send()
            .await?;

        let response = read_bounded_auth_response(response).await?;
        let status = response.status;
        if status.is_success() {
            Ok(())
        } else {
            Err(auth_server_error(status))
        }
    }

    async fn supabase_update_user_avatar_url(
        &self,
        access_token: &str,
        avatar_url: &str,
    ) -> Result<(), AuthError> {
        let trimmed = avatar_url.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        self.supabase_update_user_metadata(
            access_token,
            serde_json::json!({ "avatar_url": trimmed }),
        )
        .await
    }

    fn merge_profiles_row_into_user(
        &self,
        config: &SupabaseConfig,
        user: &mut UserProfile,
        row: SupabaseProfileRow,
    ) {
        let display = row
            .display_name
            .or(row.full_name)
            .or(row.username)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(display) = display {
            user.display_name = Some(display);
        }

        if let Some(nid) = row.nebula_id.as_deref()
            && let Ok(parsed) = NebulaId::parse(nid)
        {
            user.nebula_id = Some(parsed);
        }

        user.avatar_url = self
            .normalize_avatar_url(&config.url, row.avatar_url)
            .or_else(|| user.avatar_url.clone());
    }

    async fn supabase_fetch_profiles_row(
        &self,
        user_id: &str,
        access_token: &str,
    ) -> Result<Option<SupabaseProfileRow>, AuthError> {
        let config = self.require_supabase_config()?.clone();
        let endpoint = config.endpoint("rest/v1/profiles");
        let select = "display_name,full_name,username,nebula_id,avatar_url";

        for (index, filter) in [
            format!("id=eq.{}", user_id),
            format!("user_id=eq.{}", user_id),
        ]
        .into_iter()
        .enumerate()
        {
            let url = format!("{endpoint}?{filter}&select={select}&limit=1");
            let resp = self
                .client
                .get(&url)
                .header("apikey", &config.anon_key)
                .header("Authorization", format!("Bearer {}", access_token))
                .send()
                .await?;
            let resp = read_bounded_auth_response(resp).await?;
            let status = resp.status;
            if index == 0
                && matches!(
                    status,
                    reqwest::StatusCode::BAD_REQUEST | reqwest::StatusCode::NOT_FOUND
                )
            {
                continue;
            }
            if !status.is_success() {
                return Err(auth_server_error(status));
            }

            let rows: Vec<SupabaseProfileRow> = serde_json::from_slice(&resp.body)?;
            if let Some(row) = rows.into_iter().next() {
                return Ok(Some(row));
            }
        }

        Ok(None)
    }

    async fn supabase_upsert_profiles_row(
        &self,
        user: &UserProfile,
        access_token: &str,
    ) -> Result<(), AuthError> {
        let config = self.require_supabase_config()?.clone();
        let endpoint = config.endpoint("rest/v1/profiles?on_conflict=id");

        let mut payload = serde_json::json!({
            "id": user.user_id,
            "updated_at": Utc::now().to_rfc3339(),
        });
        if let Some(name) = user
            .display_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            payload["display_name"] = serde_json::Value::String(name.trim().to_string());
        }
        if let Some(nid) = user.nebula_id.as_ref().map(|n| n.formatted.clone()) {
            payload["nebula_id"] = serde_json::Value::String(nid);
        }
        if let Some(avatar) = user
            .avatar_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !Self::supabase_is_signed_storage_url(avatar)
        {
            payload["avatar_url"] = serde_json::Value::String(avatar.to_string());
        }

        let response = self
            .client
            .post(endpoint)
            .header("Content-Type", "application/json")
            .header("apikey", &config.anon_key)
            .header("Prefer", "return=minimal")
            .header("Authorization", format!("Bearer {}", access_token))
            .json(&payload)
            .send()
            .await?;

        let response = read_bounded_auth_response(response).await?;
        let status = response.status;
        if status.is_success() {
            Ok(())
        } else {
            Err(auth_server_error(status))
        }
    }

    fn random_base64_url(bytes: usize) -> String {
        let mut buffer = vec![0u8; bytes];
        rand::rng().fill(buffer.as_mut_slice());
        URL_SAFE_NO_PAD.encode(buffer)
    }

    fn pkce_challenge(verifier: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(verifier.as_bytes());
        let digest = hasher.finalize();
        URL_SAFE_NO_PAD.encode(digest)
    }

    async fn supabase_login_email(
        &mut self,
        email: &str,
        password: &str,
    ) -> Result<&AuthSession, AuthError> {
        let config = self.require_supabase_config()?.clone();
        let endpoint = config.endpoint("auth/v1/token?grant_type=password");
        let response = self
            .client
            .post(endpoint)
            .header("Content-Type", "application/json")
            .header("Authorization", format!("Bearer {}", config.anon_key))
            .header("apikey", &config.anon_key)
            .json(&serde_json::json!({
                "email": email,
                "password": password
            }))
            .send()
            .await?;

        let session = self
            .handle_supabase_auth_response(response, Some(email))
            .await?;
        if let Some(nebula_id) = session.user.nebula_id.as_ref() {
            self.supabase_save_nebula_id(
                &session.user.user_id,
                &nebula_id.formatted,
                session.token.access_token(),
            )
            .await?;
        }
        self.install_session(session)
    }

    async fn supabase_login_phone(
        &mut self,
        phone: &str,
        code: &str,
    ) -> Result<&AuthSession, AuthError> {
        let config = self.require_supabase_config()?.clone();
        let endpoint = config.endpoint("auth/v1/token");
        let response = self
            .client
            .post(endpoint)
            .header("Content-Type", "application/json")
            .header("Authorization", format!("Bearer {}", config.anon_key))
            .header("apikey", &config.anon_key)
            .json(&serde_json::json!({
                "phone": phone,
                "token": code,
                "type": "sms",
                "grant_type": "otp"
            }))
            .send()
            .await?;

        let session = self.handle_supabase_auth_response(response, None).await?;
        if let Some(nebula_id) = session.user.nebula_id.as_ref() {
            self.supabase_save_nebula_id(
                &session.user.user_id,
                &nebula_id.formatted,
                session.token.access_token(),
            )
            .await?;
        }
        self.install_session(session)
    }

    async fn supabase_send_phone_otp(&self, phone: &str) -> Result<(), AuthError> {
        let config = self.require_supabase_config()?.clone();
        let endpoint = config.endpoint("auth/v1/otp");
        let response = self
            .client
            .post(endpoint)
            .header("Content-Type", "application/json")
            .header("Authorization", format!("Bearer {}", config.anon_key))
            .header("apikey", &config.anon_key)
            .json(&serde_json::json!({
                "phone": phone
            }))
            .send()
            .await?;

        let response = read_bounded_auth_response(response).await?;
        let status = response.status;
        if status.is_success() {
            return Ok(());
        }
        Err(auth_server_error(status))
    }

    async fn supabase_register(
        &mut self,
        email: Option<&str>,
        phone: Option<&str>,
        password: &str,
        display_name: Option<&str>,
    ) -> Result<&AuthSession, AuthError> {
        let config = self.require_supabase_config()?.clone();
        let email = email.ok_or_else(|| {
            AuthError::SupabaseConfigInvalid("Supabase registration requires an email".to_string())
        })?;

        if phone.is_some() {
            return Err(AuthError::SupabaseConfigInvalid(
                "Phone registration is not supported in Supabase mode".to_string(),
            ));
        }

        let nebula_id = self.id_generator.generate_user_registration_id()?;
        let display = display_name
            .map(str::to_string)
            .or_else(|| email.split('@').next().map(|s| s.to_string()))
            .unwrap_or_else(|| "User".to_string());

        let endpoint = config.endpoint("auth/v1/signup");
        let response = self
            .client
            .post(endpoint)
            .header("Content-Type", "application/json")
            .header("Authorization", format!("Bearer {}", config.anon_key))
            .header("apikey", &config.anon_key)
            .json(&serde_json::json!({
                "email": email,
                "password": password,
                "data": {
                    "display_name": display,
                    "registration_source": "SkyBridge Compass Ubuntu",
                    "nebula_id": nebula_id.formatted
                }
            }))
            .send()
            .await?;

        let response = read_bounded_auth_response(response).await?;
        let status = response.status;
        if !status.is_success() {
            return Err(auth_server_error(status));
        }

        match serde_json::from_slice::<SupabaseSignUpOutcome>(&response.body)? {
            SupabaseSignUpOutcome::Authenticated(auth_response) => {
                let session = self.build_session_from_supabase(*auth_response, Some(email))?;
                self.supabase_save_nebula_id(
                    &session.user.user_id,
                    &nebula_id.formatted,
                    session.token.access_token(),
                )
                .await?;
                self.install_session(session)
            }
            SupabaseSignUpOutcome::PendingVerification(response)
                if !response.id.trim().is_empty() =>
            {
                Err(AuthError::EmailVerificationRequired)
            }
            SupabaseSignUpOutcome::PendingVerification(_) => Err(AuthError::InvalidServerResponse(
                "Supabase signup response contains an empty user id".to_string(),
            )),
        }
    }

    async fn supabase_login_apple(&mut self) -> Result<AuthSession, AuthError> {
        let config = self.require_supabase_config()?.clone();
        let port = match std::env::var("SUPABASE_OAUTH_REDIRECT_PORT") {
            Ok(value) => Self::parse_oauth_redirect_port(Some(&value))?,
            Err(std::env::VarError::NotPresent) => Self::parse_oauth_redirect_port(None)?,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(AuthError::OAuth(
                    "SUPABASE_OAUTH_REDIRECT_PORT must contain valid UTF-8".to_string(),
                ));
            }
        };
        let listener = TcpListener::bind(("127.0.0.1", port)).await.map_err(|e| {
            AuthError::OAuth(format!("Failed to bind redirect port {}: {}", port, e))
        })?;
        let redirect_uri = format!("http://127.0.0.1:{}/callback", port);

        let code_verifier = Self::random_base64_url(48);
        let code_challenge = Self::pkce_challenge(&code_verifier);
        let state = Self::random_base64_url(16);

        let mut authorize_url = reqwest::Url::parse(&config.endpoint("auth/v1/authorize"))
            .map_err(|e| AuthError::OAuth(e.to_string()))?;
        authorize_url
            .query_pairs_mut()
            .append_pair("provider", "apple")
            .append_pair("redirect_to", &redirect_uri)
            .append_pair("code_challenge", &code_challenge)
            .append_pair("code_challenge_method", "s256")
            .append_pair("state", &state);

        std::process::Command::new("xdg-open")
            .arg(authorize_url.as_str())
            .spawn()
            .map_err(|e| AuthError::OAuth(format!("Failed to open browser: {}", e)))?;

        let auth_code = self.await_oauth_code(listener, &state).await?;
        let token_endpoint = config.endpoint("auth/v1/token?grant_type=pkce");
        let response = self
            .client
            .post(token_endpoint)
            .header("Content-Type", "application/json")
            .header("Authorization", format!("Bearer {}", config.anon_key))
            .header("apikey", &config.anon_key)
            .json(&serde_json::json!({
                "auth_code": auth_code,
                "code": auth_code,
                "code_verifier": code_verifier
            }))
            .send()
            .await?;

        self.handle_supabase_auth_response(response, None).await
    }

    async fn supabase_refresh_token(
        &mut self,
        refresh_token: &str,
    ) -> Result<&AuthSession, AuthError> {
        let config = self.require_supabase_config()?.clone();
        let endpoint = config.endpoint("auth/v1/token?grant_type=refresh_token");
        let response = self
            .client
            .post(endpoint)
            .header("Content-Type", "application/json")
            .header("Authorization", format!("Bearer {}", config.anon_key))
            .header("apikey", &config.anon_key)
            .json(&serde_json::json!({
                "refresh_token": refresh_token
            }))
            .send()
            .await?;

        let session = self.handle_supabase_auth_response(response, None).await?;
        self.install_session(session)
    }

    fn parse_oauth_redirect_port(value: Option<&str>) -> Result<u16, AuthError> {
        let Some(value) = value else {
            return Ok(54321);
        };
        let port = value.trim().parse::<u16>().map_err(|_| {
            AuthError::OAuth(
                "SUPABASE_OAUTH_REDIRECT_PORT must be an integer from 1 through 65535".to_string(),
            )
        })?;
        if port == 0 {
            return Err(AuthError::OAuth(
                "SUPABASE_OAUTH_REDIRECT_PORT must be an integer from 1 through 65535".to_string(),
            ));
        }
        Ok(port)
    }

    async fn handle_supabase_auth_response(
        &mut self,
        response: reqwest::Response,
        fallback_email: Option<&str>,
    ) -> Result<AuthSession, AuthError> {
        let response = read_bounded_auth_response(response).await?;
        let status = response.status;

        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::BAD_REQUEST
        {
            return Err(AuthError::InvalidCredentials);
        }

        if !status.is_success() {
            return Err(auth_server_error(status));
        }

        let auth_response: SupabaseAuthResponse = serde_json::from_slice(&response.body)?;
        let mut session = self.build_session_from_supabase(auth_response, fallback_email)?;

        if let Some(cfg) = self.supabase_config.as_ref() {
            session.user.avatar_url =
                self.normalize_avatar_url(&cfg.url, session.user.avatar_url.take());
        }

        // The profiles row is a cross-device authority mirror, so a read failure
        // must be visible to the caller instead of silently installing stale state.
        if let Some(row) = self
            .supabase_fetch_profiles_row(&session.user.user_id, session.token.access_token())
            .await?
            && let Some(cfg) = self.supabase_config.as_ref()
        {
            self.merge_profiles_row_into_user(cfg, &mut session.user, row);
        }

        // Best-effort: macOS may have uploaded the avatar to Storage but failed to persist
        // `user_metadata.avatar_url`. If so, probe the expected public object and repair metadata.
        let avatar_missing = session
            .user
            .avatar_url
            .as_deref()
            .map(|s| s.trim().is_empty())
            .unwrap_or(true);
        if avatar_missing {
            let public_avatar = match self
                .supabase_probe_public_avatar_url(&session.user.user_id)
                .await
            {
                Ok(url) => url,
                Err(error) => {
                    warn!(%error, "public avatar probe failed");
                    None
                }
            };
            if let Some(url) = public_avatar {
                session.user.avatar_url = Some(url.clone());
                if let Err(error) = self
                    .supabase_update_user_avatar_url(session.token.access_token(), &url)
                    .await
                {
                    warn!(%error, "avatar metadata repair failed");
                }
            } else {
                match self
                    .supabase_create_signed_avatar_url(
                        &session.user.user_id,
                        session.token.access_token(),
                    )
                    .await
                {
                    Ok(Some(signed)) => {
                        // UI fallback for private buckets. Do NOT persist into metadata
                        // because a signed URL expires.
                        session.user.avatar_url = Some(signed);
                    }
                    Ok(None) => {}
                    Err(error) => warn!(%error, "avatar lookup failed"),
                }
            }
        }

        // macOS parity: some flows may only store nebula_id in `rest/v1/users`, not in user_metadata.
        if session.user.nebula_id.is_none()
            && let Some(nid) = self
                .supabase_fetch_users_nebula_id(&session.user.user_id, session.token.access_token())
                .await?
        {
            session.user.nebula_id = Some(NebulaId::parse(&nid)?);
        }

        self.supabase_upsert_profiles_row(&session.user, session.token.access_token())
            .await?;

        Ok(session)
    }

    fn build_session_from_supabase(
        &mut self,
        auth_response: SupabaseAuthResponse,
        fallback_email: Option<&str>,
    ) -> Result<AuthSession, AuthError> {
        let session_id = self.id_generator.generate_session_id()?;
        let expires_at = Utc::now() + Duration::seconds(auth_response.expires_in);
        let token_type = Self::normalize_token_type(auth_response.token_type.as_deref());
        let token = SessionToken::new(
            auth_response.access_token,
            auth_response.refresh_token,
            token_type,
            expires_at,
        );

        let user_profile = Self::build_supabase_profile(&auth_response.user, fallback_email)?;
        Ok(AuthSession::new(session_id, user_profile, token))
    }

    async fn supabase_save_nebula_id(
        &self,
        user_id: &str,
        nebula_id: &str,
        access_token: &str,
    ) -> Result<(), AuthError> {
        let config = self.require_supabase_config()?.clone();
        let endpoint = config.endpoint("rest/v1/users");
        let url = format!("{}?id=eq.{}", endpoint, user_id);
        let response = self
            .client
            .patch(url)
            .header("Content-Type", "application/json")
            .header("apikey", &config.anon_key)
            .header("Prefer", "return=representation")
            .header("Authorization", format!("Bearer {}", access_token))
            .json(&serde_json::json!({
                "nebula_id": nebula_id,
                "updated_at": Utc::now().to_rfc3339(),
            }))
            .send()
            .await?;

        let response = read_bounded_auth_response(response).await?;
        let status = response.status;
        if status.is_success() {
            return Ok(());
        }

        Err(auth_server_error(status))
    }

    async fn supabase_fetch_users_nebula_id(
        &self,
        user_id: &str,
        access_token: &str,
    ) -> Result<Option<String>, AuthError> {
        #[derive(Deserialize)]
        struct UsersRow {
            nebula_id: Option<String>,
        }

        let config = self.require_supabase_config()?.clone();
        let endpoint = config.endpoint("rest/v1/users");
        let url = format!("{}?select=nebula_id&id=eq.{}&limit=1", endpoint, user_id);
        let response = self
            .client
            .get(url)
            .header("apikey", &config.anon_key)
            .header("Authorization", format!("Bearer {}", access_token))
            .send()
            .await?;

        let response = read_bounded_auth_response(response).await?;
        let status = response.status;
        if !status.is_success() {
            return Err(auth_server_error(status));
        }

        let rows = serde_json::from_slice::<Vec<UsersRow>>(&response.body)?;
        Ok(rows.into_iter().next().and_then(|row| row.nebula_id))
    }

    async fn await_oauth_code(
        &self,
        listener: TcpListener,
        expected_state: &str,
    ) -> Result<String, AuthError> {
        let result = tokio::time::timeout(TokioDuration::from_secs(180), listener.accept()).await;
        let (mut stream, _) = result
            .map_err(|_| AuthError::OAuth("OAuth timed out".to_string()))?
            .map_err(|e| AuthError::OAuth(e.to_string()))?;

        let mut buffer = vec![0u8; 4096];
        let n = stream
            .read(&mut buffer)
            .await
            .map_err(|e| AuthError::OAuth(e.to_string()))?;
        let request = String::from_utf8_lossy(&buffer[..n]);
        let line = request
            .lines()
            .next()
            .ok_or_else(|| AuthError::OAuth("OAuth callback request is empty".to_string()))?;
        let path = line.split_whitespace().nth(1).ok_or_else(|| {
            AuthError::OAuth("OAuth callback request target is missing".to_string())
        })?;
        let url = reqwest::Url::parse(&format!("http://localhost{}", path))
            .map_err(|e| AuthError::OAuth(e.to_string()))?;

        let mut code: Option<String> = None;
        let mut state: Option<String> = None;
        for (key, value) in url.query_pairs() {
            match key.as_ref() {
                "code" => code = Some(value.to_string()),
                "state" => state = Some(value.to_string()),
                _ => {}
            }
        }

        let response_body = if state.as_deref() != Some(expected_state) {
            "Invalid state. You can close this window.".to_string()
        } else if code.is_none() {
            "No code returned. You can close this window.".to_string()
        } else {
            "Sign in completed. You can close this window.".to_string()
        };

        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
            response_body.len(),
            response_body
        );
        stream
            .write_all(response.as_bytes())
            .await
            .map_err(|error| {
                AuthError::OAuth(format!("OAuth callback response failed: {error}"))
            })?;

        if state.as_deref() != Some(expected_state) {
            return Err(AuthError::OAuth("State mismatch".to_string()));
        }
        let code = code.ok_or_else(|| AuthError::OAuth("Missing auth code".to_string()))?;
        Ok(code)
    }

    /// Perform login request
    async fn perform_login(
        &mut self,
        endpoint: &str,
        request: LoginRequest,
    ) -> Result<&AuthSession, AuthError> {
        let response = self.client.post(endpoint).json(&request).send().await?;
        self.handle_auth_response(response).await
    }

    /// Handle authentication response
    async fn handle_auth_response(
        &mut self,
        response: reqwest::Response,
    ) -> Result<&AuthSession, AuthError> {
        let response = read_bounded_auth_response(response).await?;
        let status = response.status;

        if status == reqwest::StatusCode::UNAUTHORIZED {
            return Err(AuthError::InvalidCredentials);
        }

        if !status.is_success() {
            return Err(auth_server_error(status));
        }

        let auth_response: AuthResponse = serde_json::from_slice(&response.body)?;

        let session_id = self.id_generator.generate_session_id()?;
        let expires_at = Utc::now() + Duration::seconds(auth_response.expires_in);

        let user_profile = UserProfile {
            user_id: auth_response.user_id,
            nebula_id: None,
            display_name: auth_response.user.display_name,
            email: auth_response.user.email,
            phone: auth_response.user.phone,
            avatar_url: auth_response.user.avatar_url,
            created_at: auth_response.user.created_at,
            last_login: auth_response.user.last_login,
        };

        let token = SessionToken::new(
            auth_response.access_token,
            auth_response.refresh_token,
            auth_response.token_type,
            expires_at,
        );

        let session = AuthSession::new(session_id, user_profile, token);

        info!("Authentication successful");
        self.install_session(session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AUTHORITY: &str = "https://project-ref.supabase.co";

    async fn request_raw_auth_response(
        raw_response: Vec<u8>,
    ) -> (reqwest::Response, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test auth server");
        let address = listener.local_addr().expect("test auth server address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept auth request");
            let mut request = [0_u8; 2048];
            let count = stream.read(&mut request).await.expect("read auth request");
            assert!(count > 0, "auth request must not be empty");
            stream
                .write_all(&raw_response)
                .await
                .expect("write auth response");
        });

        let response = Client::builder()
            // This fixture owns the loopback server. Host/system proxies must
            // not replace its deliberately crafted HTTP response.
            .no_proxy()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .expect("build test auth client")
            .get(format!("http://{address}/auth"))
            .send()
            .await
            .expect("request test auth response");
        assert_eq!(
            response.remote_addr(),
            Some(address),
            "test response must come from the owned loopback server"
        );
        (response, server)
    }

    fn raw_http_response(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
        let mut response =
            format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{headers}\r\n")
                .into_bytes();
        response.extend_from_slice(body);
        response
    }

    fn test_session(expires_at: DateTime<Utc>) -> AuthSession {
        AuthSession::new(
            NebulaId::parse("NEBULA-2026-000000000001").unwrap(),
            UserProfile {
                user_id: "user-123".to_string(),
                nebula_id: Some(NebulaId::parse("NEBULA-2026-000000000002").unwrap()),
                display_name: Some("Linux User".to_string()),
                email: Some("linux@example.com".to_string()),
                phone: Some("+441234567890".to_string()),
                avatar_url: Some("https://cdn.example.com/avatar.png".to_string()),
                created_at: DateTime::from_timestamp(1_700_000_000, 0).unwrap(),
                last_login: DateTime::from_timestamp(1_700_000_100, 0),
            },
            SessionToken::new(
                "access-token".to_string(),
                Some("refresh-token".to_string()),
                "Bearer".to_string(),
                expires_at,
            ),
        )
        .with_device(NebulaId::parse("NEBULA-2026-000000000003").unwrap())
    }

    #[tokio::test]
    async fn bounded_auth_response_accepts_exact_limit_and_valid_json() {
        let mut body = br#"{"ok":true}"#.to_vec();
        body.resize(MAX_AUTH_RESPONSE_BYTES, b' ');
        let (response, server) = request_raw_auth_response(raw_http_response(
            "200 OK",
            &format!("Content-Length: {}\r\n", body.len()),
            &body,
        ))
        .await;

        let response = read_bounded_auth_response(response)
            .await
            .expect("exactly bounded auth response");
        assert_eq!(response.status, reqwest::StatusCode::OK);
        assert_eq!(response.body.len(), MAX_AUTH_RESPONSE_BYTES);
        let value: serde_json::Value =
            serde_json::from_slice(&response.body).expect("valid bounded JSON");
        assert_eq!(value, serde_json::json!({ "ok": true }));
        server.await.expect("join test auth server");
    }

    #[tokio::test]
    async fn bounded_auth_response_rejects_declared_limit_plus_one_before_body_read() {
        let (response, server) = request_raw_auth_response(raw_http_response(
            "200 OK",
            &format!("Content-Length: {}\r\n", MAX_AUTH_RESPONSE_BYTES + 1),
            &[],
        ))
        .await;

        assert!(matches!(
            read_bounded_auth_response(response).await,
            Err(AuthError::ResponseTooLarge {
                maximum: MAX_AUTH_RESPONSE_BYTES
            })
        ));
        server.await.expect("join test auth server");
    }

    #[tokio::test]
    async fn bounded_auth_response_rejects_streaming_overflow_without_content_length() {
        let body = vec![b'x'; MAX_AUTH_RESPONSE_BYTES + 1];
        let (response, server) =
            request_raw_auth_response(raw_http_response("200 OK", "Connection: close\r\n", &body))
                .await;
        assert_eq!(response.content_length(), None);

        assert!(matches!(
            read_bounded_auth_response(response).await,
            Err(AuthError::ResponseTooLarge {
                maximum: MAX_AUTH_RESPONSE_BYTES
            })
        ));
        server.await.expect("join test auth server");
    }

    #[tokio::test]
    async fn bounded_auth_response_does_not_trust_a_false_small_content_length() {
        let body = vec![b'x'; MAX_AUTH_RESPONSE_BYTES + 1];
        let mut raw_response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:X}\r\n",
            body.len()
        )
        .into_bytes();
        raw_response.extend_from_slice(&body);
        raw_response.extend_from_slice(b"\r\n0\r\n\r\n");
        let (response, server) = request_raw_auth_response(raw_response).await;

        assert!(matches!(
            read_bounded_auth_response(response).await,
            Err(AuthError::ResponseTooLarge {
                maximum: MAX_AUTH_RESPONSE_BYTES
            })
        ));
        server.await.expect("join test auth server");
    }

    #[tokio::test]
    async fn arbitrary_auth_server_error_body_is_never_user_visible() {
        const SENTINEL: &str = "token=server-controlled-secret-sentinel";
        let (response, server) = request_raw_auth_response(raw_http_response(
            "503 Service Unavailable",
            &format!("Content-Length: {}\r\n", SENTINEL.len()),
            SENTINEL.as_bytes(),
        ))
        .await;
        let response = read_bounded_auth_response(response)
            .await
            .expect("bounded error response");
        let error = auth_server_error(response.status);

        let debug_text = format!("{error:?}");
        let display_text = error.to_string();
        let ui_fallback_text = error.to_string();
        for visible_text in [&debug_text, &display_text, &ui_fallback_text] {
            assert!(!visible_text.contains(SENTINEL));
            assert!(visible_text.contains("503"));
            assert!(visible_text.contains("server"));
        }
        server.await.expect("join test auth server");
    }

    #[test]
    fn signup_response_distinguishes_authenticated_and_pending_outcomes() {
        let authenticated: SupabaseSignUpOutcome = serde_json::from_str(
            r#"{"access_token":"access","expires_in":3600,"user":{"id":"user-123"}}"#,
        )
        .expect("authenticated signup response must deserialize");
        assert!(matches!(
            authenticated,
            SupabaseSignUpOutcome::Authenticated(response)
                if response.access_token == "access" && response.user.id == "user-123"
        ));

        let pending: SupabaseSignUpOutcome = serde_json::from_str(r#"{"id":"user-123"}"#)
            .expect("pending-verification signup response must deserialize");
        assert!(matches!(
            pending,
            SupabaseSignUpOutcome::PendingVerification(response) if response.id == "user-123"
        ));
    }

    #[test]
    fn supabase_config_debug_output_redacts_the_api_key() {
        let config =
            SupabaseConfig::validated(AUTHORITY.to_string(), "supabase-key-secret-123".to_string())
                .expect("test configuration");

        let debug = format!("{config:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("supabase-key-secret-123"));
    }

    #[test]
    fn supabase_url_is_canonicalized_to_an_exact_https_origin() {
        let config = SupabaseConfig::validated(
            "https://project-ref.supabase.co/".to_string(),
            "anon-key".to_string(),
        )
        .unwrap();

        assert_eq!(config.url, AUTHORITY);
        assert_eq!(
            config.endpoint("auth/v1/logout?scope=local"),
            "https://project-ref.supabase.co/auth/v1/logout?scope=local"
        );
    }

    #[test]
    fn supabase_url_rejects_non_origin_and_lookalike_hosts() {
        for url in [
            "http://project-ref.supabase.co",
            "https://project-ref.supabase.co.evil.example",
            "https://evil-supabase.co",
            "https://supabase.co",
            "https://user@project-ref.supabase.co",
            "https://project-ref.supabase.co:8443",
            "https://project-ref.supabase.co/auth/v1",
            "https://project-ref.supabase.co?redirect=evil",
            "https://project-ref.supabase.co#fragment",
            "https://-project-ref.supabase.co",
            "https://project-ref-.supabase.co",
        ] {
            assert!(
                SupabaseConfig::validated(url.to_string(), "anon-key".to_string()).is_err(),
                "unexpectedly accepted {url}"
            );
        }
    }

    #[test]
    fn malformed_authoritative_nebula_id_is_not_treated_as_missing() {
        let user = SupabaseUser {
            id: "user-123".to_string(),
            email: Some("linux@example.com".to_string()),
            phone: None,
            user_metadata: Some(SupabaseUserMetadata {
                display_name: None,
                full_name: None,
                name: None,
                avatar_url: None,
                picture: None,
                nebula_id: Some("not-a-nebula-id".to_string()),
            }),
            created_at: None,
            last_sign_in_at: None,
        };

        assert!(matches!(
            AuthenticationService::build_supabase_profile(&user, None),
            Err(AuthError::IdGeneration(
                crate::auth::NebulaIdError::InvalidFormat(_)
            ))
        ));
    }

    #[test]
    fn oauth_redirect_port_defaults_only_when_configuration_is_absent() {
        assert_eq!(
            AuthenticationService::parse_oauth_redirect_port(None).unwrap(),
            54321
        );
        assert_eq!(
            AuthenticationService::parse_oauth_redirect_port(Some(" 54322 ")).unwrap(),
            54322
        );
        for invalid in ["", "0", "not-a-port", "65536"] {
            assert!(
                AuthenticationService::parse_oauth_redirect_port(Some(invalid)).is_err(),
                "explicit invalid redirect port must fail: {invalid:?}"
            );
        }
    }

    #[test]
    fn persisted_session_round_trip_preserves_authority_and_profile() {
        let original = test_session(Utc::now() + Duration::hours(1));
        let persisted = PersistedSession::from_session(&original, AUTHORITY.to_string());
        let encoded = serde_json::to_string(&persisted).unwrap();
        let restored = AuthenticationService::decode_persisted_session(&encoded, AUTHORITY)
            .expect("current schema should restore");

        assert_eq!(restored.session_id, original.session_id);
        assert_eq!(restored.user.user_id, original.user.user_id);
        assert_eq!(restored.user.nebula_id, original.user.nebula_id);
        assert_eq!(restored.user.display_name, original.user.display_name);
        assert_eq!(restored.user.email, original.user.email);
        assert_eq!(restored.user.phone, original.user.phone);
        assert_eq!(restored.user.avatar_url, original.user.avatar_url);
        assert_eq!(restored.user.created_at, original.user.created_at);
        assert_eq!(restored.user.last_login, original.user.last_login);
        assert_eq!(restored.device_id, original.device_id);
        assert_eq!(restored.token.access_token(), "access-token");
        assert_eq!(restored.token.refresh_token(), Some("refresh-token"));
    }

    #[test]
    fn legacy_session_without_authority_is_explicitly_rejected() {
        let original = test_session(Utc::now() + Duration::hours(1));
        let persisted = PersistedSession::from_session(&original, AUTHORITY.to_string());
        let mut value = serde_json::to_value(persisted).unwrap();
        let object = value.as_object_mut().unwrap();
        object.remove("schema_version");
        object.remove("authority");
        let encoded = serde_json::to_string(&value).unwrap();

        let error = AuthenticationService::decode_persisted_session(&encoded, AUTHORITY)
            .expect_err("unbound legacy tokens must not restore");
        assert!(matches!(
            error,
            AuthError::PersistedSessionRejected { ref reason }
                if reason.contains("no authentication authority binding")
        ));
    }

    #[test]
    fn persisted_session_from_another_authority_is_rejected() {
        let original = test_session(Utc::now() + Duration::hours(1));
        let persisted = PersistedSession::from_session(
            &original,
            "https://other-project.supabase.co".to_string(),
        );
        let encoded = serde_json::to_string(&persisted).unwrap();

        let error = AuthenticationService::decode_persisted_session(&encoded, AUTHORITY)
            .expect_err("tokens must remain bound to their issuing origin");
        assert!(matches!(
            error,
            AuthError::PersistedSessionRejected { ref reason }
                if reason.contains("authority mismatch")
        ));
    }

    #[test]
    fn malformed_and_invalid_timestamp_sessions_are_rejected() {
        assert!(matches!(
            AuthenticationService::decode_persisted_session("{", AUTHORITY),
            Err(AuthError::PersistedSessionRejected { .. })
        ));

        let original = test_session(Utc::now() + Duration::hours(1));
        let mut persisted = PersistedSession::from_session(&original, AUTHORITY.to_string());
        persisted.created_at = None;
        let encoded = serde_json::to_string(&persisted).unwrap();
        assert!(matches!(
            AuthenticationService::decode_persisted_session(&encoded, AUTHORITY),
            Err(AuthError::PersistedSessionRejected { ref reason })
                if reason.contains("missing created_at")
        ));

        let mut persisted = PersistedSession::from_session(&original, AUTHORITY.to_string());
        persisted.expires_at = i64::MAX;
        let encoded = serde_json::to_string(&persisted).unwrap();
        assert!(matches!(
            AuthenticationService::decode_persisted_session(&encoded, AUTHORITY),
            Err(AuthError::PersistedSessionRejected { ref reason })
                if reason.contains("expires_at")
        ));
    }

    #[test]
    fn startup_refresh_window_includes_expired_and_near_expiry_tokens() {
        let expired = test_session(Utc::now() - Duration::seconds(1));
        let near_expiry = test_session(Utc::now() + Duration::minutes(1));
        let fresh = test_session(Utc::now() + Duration::hours(1));

        assert!(expired.token.expires_within(SESSION_REFRESH_WINDOW));
        assert!(near_expiry.token.expires_within(SESSION_REFRESH_WINDOW));
        assert!(!fresh.token.expires_within(SESSION_REFRESH_WINDOW));
    }

    #[test]
    fn only_explicit_refresh_rejection_is_destructive() {
        assert!(AuthenticationService::is_explicit_refresh_rejection(
            &AuthError::InvalidCredentials
        ));
        assert!(AuthenticationService::is_explicit_refresh_rejection(
            &AuthError::Server {
                status: 401,
                message: "invalid refresh token".to_string(),
            }
        ));
        assert!(!AuthenticationService::is_explicit_refresh_rejection(
            &AuthError::Server {
                status: 503,
                message: "temporary outage".to_string(),
            }
        ));
        assert!(!AuthenticationService::is_explicit_refresh_rejection(
            &AuthError::Keyring(keyring::Error::NoEntry)
        ));
    }
}
