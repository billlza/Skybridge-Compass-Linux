use super::{ProtocolIdentityBinding, SignalingControlClient, SignalingControlError};
use crate::account_devices::{AccountDeviceList, AccountDeviceTarget};
use serde_json::{Value, json};

impl ProtocolIdentityBinding {
    /// Public identity tuple for account lifecycle operations.
    pub fn account_target(&self) -> AccountDeviceTarget {
        AccountDeviceTarget {
            device_id: self.device_id.clone(),
            protocol_signing_algorithm: self.protocol_signing_algorithm.protocol_name().to_string(),
            protocol_public_key_fingerprint: self.protocol_public_key_fingerprint.clone(),
        }
    }
}

impl SignalingControlClient {
    fn account_body(&self, binding: &ProtocolIdentityBinding) -> Value {
        json!({ "deviceId": binding.device_id,
            "protocolSigningAlgorithm": binding.protocol_signing_algorithm.protocol_name(),
            "protocolPublicKeyFingerprint": binding.protocol_public_key_fingerprint,
            "clientVersion": self.version_info.client_version(),
            "protocolVersion": self.version_info.protocol_version() })
    }

    /// Publish bounded native metadata using the existing authenticated HTTP client.
    pub async fn publish_account_presence(
        &self,
        binding: &ProtocolIdentityBinding,
        metadata: Value,
    ) -> Result<(), SignalingControlError> {
        self.validate_binding(binding)?;
        let mut body = self.account_body(binding);
        let Some(fields) = metadata.as_object() else {
            return Err(SignalingControlError::MalformedResponse {
                class: "invalid_presence_metadata",
            });
        };
        for field in [
            "deviceName",
            "platform",
            "deviceModel",
            "osVersion",
            "lanAddresses",
            "capabilities",
        ] {
            if let Some(value) = fields.get(field) {
                body[field] = value.clone();
            }
        }
        let response: Value = self
            .perform_json_request(
                "/api/presence/register",
                reqwest::Method::POST,
                &[],
                Some(&body),
                true,
                &[],
            )
            .await?;
        let reason = response.get("persistReason").and_then(Value::as_str);
        if response.get("online").and_then(Value::as_bool) != Some(true)
            || !response
                .get("ttlMs")
                .and_then(Value::as_u64)
                .is_some_and(|t| (1..=90_000).contains(&t))
            || !response
                .get("expiresAt")
                .and_then(Value::as_i64)
                .is_some_and(|t| t > 0)
            || response.get("persisted").and_then(Value::as_bool) != Some(reason == Some("written"))
        {
            return Err(SignalingControlError::MalformedResponse {
                class: "invalid_account_presence",
            });
        }
        if !matches!(reason, Some("written" | "throttled" | "device_not_active")) {
            return Err(SignalingControlError::ServerRejected {
                status: 503,
                class: "presence_persistence_failed",
            });
        }
        Ok(())
    }

    /// Read and validate the complete caller identity rather than trusting a device ID alone.
    pub async fn list_account_devices(
        &self,
        binding: &ProtocolIdentityBinding,
    ) -> Result<AccountDeviceList, SignalingControlError> {
        self.validate_binding(binding)?;
        let snapshot: AccountDeviceList = self
            .perform_json_request::<Value, _>(
                "/api/devices/list",
                reqwest::Method::GET,
                &[
                    ("deviceId", &binding.device_id),
                    (
                        "protocolSigningAlgorithm",
                        binding.protocol_signing_algorithm.protocol_name(),
                    ),
                    (
                        "protocolPublicKeyFingerprint",
                        &binding.protocol_public_key_fingerprint,
                    ),
                ],
                None,
                true,
                &[
                    (
                        "X-SkyBridge-Client-Version",
                        self.version_info.client_version(),
                    ),
                    (
                        "X-SkyBridge-Protocol-Version",
                        self.version_info.protocol_version(),
                    ),
                ],
            )
            .await?;
        snapshot
            .validate(
                &binding.device_id,
                binding.protocol_signing_algorithm.protocol_name(),
                &binding.protocol_public_key_fingerprint,
            )
            .map_err(|class| SignalingControlError::MalformedResponse { class })?;
        Ok(snapshot)
    }

    /// Register a logged-in identity and verify the returned authority and active state.
    pub async fn register_account_device(
        &self,
        binding: &ProtocolIdentityBinding,
        name: &str,
        subject: &str,
    ) -> Result<(), SignalingControlError> {
        self.validate_binding(binding)?;
        let mut body = self.account_body(binding);
        body["deviceName"] = json!(name);
        let response: Value = self
            .perform_json_request(
                "/api/devices/register-current",
                reqwest::Method::POST,
                &[],
                Some(&body),
                true,
                &[],
            )
            .await?;
        let row = &response["device"];
        if response["registered"].as_bool() != Some(true)
            || row["status"].as_str() != Some("active")
            || row["tenant_id"].as_str() != self.tenant_id.as_deref()
            || row["user_id"].as_str() != Some(subject)
            || row["device_id"].as_str() != Some(binding.device_id.as_str())
            || row["protocol_signing_algorithm"].as_str()
                != Some(binding.protocol_signing_algorithm.protocol_name())
            || row["protocol_public_key_fingerprint"].as_str()
                != Some(binding.protocol_public_key_fingerprint.as_str())
        {
            return Err(SignalingControlError::MalformedResponse {
                class: "unconfirmed_account_registration",
            });
        }
        Ok(())
    }

    /// Remove only the selected signing identity; no optimistic deletion or destructive retry.
    pub async fn remove_account_device(
        &self,
        binding: &ProtocolIdentityBinding,
        target: &AccountDeviceTarget,
    ) -> Result<(), SignalingControlError> {
        self.validate_binding(binding)?;
        let mut body = self.account_body(binding);
        body["target"] = json!(target);
        let response: Value = self
            .perform_json_request(
                "/api/devices/remove",
                reqwest::Method::POST,
                &[],
                Some(&body),
                true,
                &[],
            )
            .await?;
        let row = &response["target"];
        if response["removed"].as_bool() != Some(true)
            || row["status"].as_str() != Some("revoked")
            || row["deviceId"].as_str() != Some(target.device_id.as_str())
            || row["protocolSigningAlgorithm"].as_str()
                != Some(target.protocol_signing_algorithm.as_str())
            || row["protocolPublicKeyFingerprint"].as_str()
                != Some(target.protocol_public_key_fingerprint.as_str())
        {
            return Err(SignalingControlError::MalformedResponse {
                class: "unconfirmed_account_removal",
            });
        }
        Ok(())
    }
}
