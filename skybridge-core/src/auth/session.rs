//! Authentication Session
//!
//! Session management compatible with macOS/Android implementations.

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use time::{SignedDuration, UtcDateTime};

use super::NebulaId;

/// Current secure-session persistence schema.
///
/// Persisted authentication material is intentionally versioned and bound to an
/// exact authentication authority. Older unbound payloads must not be reused.
pub(crate) const PERSISTED_SESSION_SCHEMA_VERSION: u32 = 1;

/// Session token with expiration
#[derive(Clone)]
pub struct SessionToken {
    /// Access token
    access_token: SecretString,
    /// Refresh token
    refresh_token: Option<SecretString>,
    /// Token type (usually "Bearer")
    pub token_type: String,
    /// Expiration time
    pub expires_at: UtcDateTime,
}

impl SessionToken {
    /// Create a new session token
    pub fn new(
        access_token: String,
        refresh_token: Option<String>,
        token_type: String,
        expires_at: UtcDateTime,
    ) -> Self {
        Self {
            access_token: SecretString::from(access_token),
            refresh_token: refresh_token.map(SecretString::from),
            token_type,
            expires_at,
        }
    }

    /// Get the access token (exposed for API calls)
    pub fn access_token(&self) -> &str {
        self.access_token.expose_secret()
    }

    /// Get the refresh token if available
    pub fn refresh_token(&self) -> Option<&str> {
        self.refresh_token.as_ref().map(|t| t.expose_secret())
    }

    /// Check if the token is expired
    pub fn is_expired(&self) -> bool {
        UtcDateTime::now() >= self.expires_at
    }

    /// Check if the token will expire within the given duration
    pub fn expires_within(&self, duration: SignedDuration) -> bool {
        self.expires_at - UtcDateTime::now() <= duration
    }

    /// Get authorization header value
    pub fn authorization_header(&self) -> String {
        format!("{} {}", self.token_type, self.access_token.expose_secret())
    }
}

impl std::fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionToken")
            .field("token_type", &self.token_type)
            .field("expires_at", &self.expires_at)
            .field("access_token", &"[REDACTED]")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// User profile information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserProfile {
    /// User ID (Supabase UUID or legacy NebulaID string)
    pub user_id: String,
    /// Optional NebulaID stored in Supabase metadata
    pub nebula_id: Option<NebulaId>,
    /// Display name
    pub display_name: Option<String>,
    /// Email address
    pub email: Option<String>,
    /// Phone number
    pub phone: Option<String>,
    /// Avatar URL
    pub avatar_url: Option<String>,
    /// Account creation date
    #[serde(with = "crate::timestamp")]
    pub created_at: UtcDateTime,
    /// Last login date
    #[serde(default, with = "crate::timestamp::option")]
    pub last_login: Option<UtcDateTime>,
}

/// Authenticated session
#[derive(Debug, Clone)]
pub struct AuthSession {
    /// Session ID
    pub session_id: NebulaId,
    /// User profile
    pub user: UserProfile,
    /// Session token
    pub token: SessionToken,
    /// Device ID this session is associated with
    pub device_id: Option<NebulaId>,
    // Captured when the authentication service publishes a verified session.
    // A standalone AuthSession::new has no authority over local account history.
    pub(super) authority: Option<String>,
}

impl AuthSession {
    /// Create a new authenticated session
    pub fn new(session_id: NebulaId, user: UserProfile, token: SessionToken) -> Self {
        Self {
            session_id,
            user,
            token,
            device_id: None,
            authority: None,
        }
    }

    pub(crate) fn authority(&self) -> Option<&str> {
        self.authority.as_deref()
    }

    /// Associate a device with this session
    pub fn with_device(mut self, device_id: NebulaId) -> Self {
        self.device_id = Some(device_id);
        self
    }

    /// Check if the session is still valid
    pub fn is_valid(&self) -> bool {
        !self.token.is_expired()
    }

    /// Get authorization header for API requests
    pub fn authorization_header(&self) -> String {
        self.token.authorization_header()
    }
}

/// Session persistence for secure storage
#[derive(Serialize, Deserialize)]
pub(super) struct PersistedSession {
    /// Persistence schema version. Missing values identify legacy payloads.
    #[serde(default)]
    pub(super) schema_version: u32,
    /// Exact normalized authentication origin that issued the tokens.
    #[serde(default)]
    pub(super) authority: String,
    /// Session ID
    pub(super) session_id: String,
    /// User ID (Supabase UUID or legacy NebulaID string)
    pub(super) user_id: String,
    /// NebulaID stored in profile metadata (if available)
    #[serde(default)]
    pub(super) nebula_id: Option<String>,
    /// Access token (encrypted when stored)
    pub(super) access_token: String,
    /// Refresh token (encrypted when stored)
    pub(super) refresh_token: Option<String>,
    /// Token type
    pub(super) token_type: String,
    /// Expiration timestamp
    pub(super) expires_at: i64,
    /// Device ID
    pub(super) device_id: Option<String>,
    /// Persisted display name.
    #[serde(default)]
    pub(super) display_name: Option<String>,
    /// Persisted email address.
    #[serde(default)]
    pub(super) email: Option<String>,
    /// Persisted phone number.
    #[serde(default)]
    pub(super) phone: Option<String>,
    /// Persisted avatar URL.
    #[serde(default)]
    pub(super) avatar_url: Option<String>,
    /// Account creation timestamp.
    #[serde(default)]
    pub(super) created_at: Option<i64>,
    /// Last successful sign-in timestamp.
    #[serde(default)]
    pub(super) last_login: Option<i64>,
}

impl std::fmt::Debug for PersistedSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PersistedSession")
            .field("schema_version", &self.schema_version)
            .field("authority", &self.authority)
            .field("session_id", &self.session_id)
            .field("user_id", &self.user_id)
            .field("nebula_id", &self.nebula_id)
            .field("access_token", &"[REDACTED]")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("token_type", &self.token_type)
            .field("expires_at", &self.expires_at)
            .field("device_id", &self.device_id)
            .field("has_display_name", &self.display_name.is_some())
            .field("has_email", &self.email.is_some())
            .field("has_phone", &self.phone.is_some())
            .field("has_avatar_url", &self.avatar_url.is_some())
            .field("created_at", &self.created_at)
            .field("last_login", &self.last_login)
            .finish()
    }
}

impl PersistedSession {
    pub(super) fn from_session(session: &AuthSession, authority: String) -> Self {
        Self {
            schema_version: PERSISTED_SESSION_SCHEMA_VERSION,
            authority,
            session_id: session.session_id.formatted.clone(),
            user_id: session.user.user_id.clone(),
            nebula_id: session
                .user
                .nebula_id
                .as_ref()
                .map(|id| id.formatted.clone()),
            access_token: session.token.access_token().to_string(),
            refresh_token: session.token.refresh_token().map(String::from),
            token_type: session.token.token_type.clone(),
            expires_at: session.token.expires_at.unix_timestamp(),
            device_id: session.device_id.as_ref().map(|id| id.formatted.clone()),
            display_name: session.user.display_name.clone(),
            email: session.user.email.clone(),
            phone: session.user.phone.clone(),
            avatar_url: session.user.avatar_url.clone(),
            created_at: Some(session.user.created_at.unix_timestamp()),
            last_login: session.user.last_login.map(|value| value.unix_timestamp()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persisted_session_debug_output_redacts_tokens_and_profile_details() {
        let persisted = PersistedSession {
            schema_version: PERSISTED_SESSION_SCHEMA_VERSION,
            authority: "https://project.example".to_string(),
            session_id: "session-id".to_string(),
            user_id: "user-id".to_string(),
            nebula_id: None,
            access_token: "access-secret-123".to_string(),
            refresh_token: Some("refresh-secret-456".to_string()),
            token_type: "Bearer".to_string(),
            expires_at: 123,
            device_id: None,
            display_name: Some("private-display-name".to_string()),
            email: Some("private@example.com".to_string()),
            phone: Some("+441234567890".to_string()),
            avatar_url: Some("https://private.example/avatar".to_string()),
            created_at: None,
            last_login: None,
        };

        let debug = format!("{persisted:?}");
        assert!(debug.contains("[REDACTED]"));
        for secret in [
            "access-secret-123",
            "refresh-secret-456",
            "private-display-name",
            "private@example.com",
            "+441234567890",
            "https://private.example/avatar",
        ] {
            assert!(!debug.contains(secret));
        }
    }
}
