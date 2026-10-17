//! Shared signaling account-device records; these records do not grant peer pairing.
use base64::Engine;
use serde::{Deserialize, Serialize};

/// Assert the tenant from protected claims of an already authenticated session.
/// The server still verifies the bearer; editable user metadata is never authority.
pub fn account_request_tenant(session: &crate::auth::AuthSession) -> Result<String, &'static str> {
    let token = session.token.access_token();
    if !session.is_valid() || token.len() > 4096 {
        return Err("account_session_unavailable");
    }
    let parts: Vec<_> = token.split('.').collect();
    if parts.len() != 3 {
        return Err("invalid_account_claims");
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| "invalid_account_claims")?;
    let claims: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| "invalid_account_claims")?;
    if claims["sub"].as_str() != Some(session.user.user_id.as_str()) {
        return Err("account_subject_mismatch");
    }
    let metadata = match claims.get("app_metadata") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Object(value)) => Some(value),
        _ => return Err("invalid_account_claims"),
    };
    let mut tenant: Option<&str> = None;
    if let Some(metadata) = metadata {
        for key in ["tenant_id", "tenantId", "org_id", "workspace_id"] {
            let value = match metadata.get(key) {
                None | Some(serde_json::Value::Null) => continue,
                Some(serde_json::Value::String(value)) => value.as_str(),
                _ => return Err("invalid_account_claims"),
            };
            if value.is_empty()
                || value.trim() != value
                || value.len() > 256
                || value.chars().any(char::is_control)
            {
                return Err("invalid_account_claims");
            }
            if tenant.is_some_and(|previous| previous != value) {
                return Err("conflicting_account_claims");
            }
            tenant = Some(value);
        }
    }
    Ok(tenant.unwrap_or(&session.user.user_id).to_string())
}

/// An exact registered signing identity and its display metadata.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AccountDeviceRecord {
    /// Stable device identifier.
    pub device_id: String,
    /// User-selected display name.
    pub device_name: Option<String>,
    /// Authoritative registration state.
    pub status: String,
    /// Protocol signing algorithm tag.
    pub protocol_signing_algorithm: String,
    /// Canonical signing public-key fingerprint.
    pub protocol_public_key_fingerprint: String,
    /// Reported native platform.
    pub platform: Option<String>,
    /// Hardware model, if reported.
    pub device_model: Option<String>,
    /// Operating-system version, if reported.
    pub os_version: Option<String>,
    /// Product version, if reported.
    pub app_version: Option<String>,
    /// Last activity in epoch milliseconds.
    pub last_seen_at: Option<i64>,
    /// Live, exact-identity presence marker.
    pub online: bool,
    /// Exact current caller marker.
    pub is_caller: bool,
}

/// A bounded, authenticated account roster.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AccountDeviceList {
    /// Generation time in epoch milliseconds.
    pub generated_at: i64,
    /// Device which made the authenticated request.
    pub caller_device_id: String,
    /// Whether more than 200 account devices exist.
    pub truncated: bool,
    /// Registered account devices; revoked identities are excluded.
    pub devices: Vec<AccountDeviceRecord>,
}
impl AccountDeviceList {
    /// Reject forged caller flags, duplicate identities and malformed fingerprints.
    pub fn validate(
        &self,
        device_id: &str,
        algorithm: &str,
        fingerprint: &str,
    ) -> Result<(), &'static str> {
        let mut seen = std::collections::HashSet::new();
        if self.generated_at <= 0 || self.caller_device_id != device_id || self.devices.len() > 200
        {
            return Err("invalid_account_roster");
        }
        for row in &self.devices {
            let matches = row.device_id == device_id
                && row.protocol_signing_algorithm == algorithm
                && row.protocol_public_key_fingerprint == fingerprint;
            if row.device_id.is_empty()
                || row.status.is_empty()
                || row.protocol_signing_algorithm.is_empty()
                || row.protocol_public_key_fingerprint.len() != 64
                || !row
                    .protocol_public_key_fingerprint
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                || row.is_caller != matches
                || !seen.insert((
                    &row.device_id,
                    &row.protocol_signing_algorithm,
                    &row.protocol_public_key_fingerprint,
                ))
            {
                return Err("invalid_account_identity");
            }
        }
        Ok(())
    }
}

/// The exact identity selected for removal.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AccountDeviceTarget {
    /// Selected device identifier.
    pub device_id: String,
    /// Selected signing algorithm.
    pub protocol_signing_algorithm: String,
    /// Selected signing fingerprint.
    pub protocol_public_key_fingerprint: String,
}
impl From<&AccountDeviceRecord> for AccountDeviceTarget {
    fn from(row: &AccountDeviceRecord) -> Self {
        Self {
            device_id: row.device_id.clone(),
            protocol_signing_algorithm: row.protocol_signing_algorithm.clone(),
            protocol_public_key_fingerprint: row.protocol_public_key_fingerprint.clone(),
        }
    }
}
