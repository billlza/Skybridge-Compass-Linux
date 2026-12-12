//! PIB's four bare envelopes are legal only during pre-handshake admission.
//! Keep the canonical text independent from trust and signature validation.
use super::{Result, invalid};
use crate::p2p::{
    SwiftDateSeconds,
    business::serde_base64,
    signed_kem_refresh::{canonical_line_encoding, sha256_hex},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

fn transaction<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<uuid::Uuid, D::Error> {
    let value = String::deserialize(deserializer)?;
    let parsed = uuid::Uuid::parse_str(&value).map_err(serde::de::Error::custom)?;
    if !parsed.to_string().eq_ignore_ascii_case(&value) {
        return Err(serde::de::Error::custom(
            "expected hyphenated transaction UUID",
        ));
    }
    Ok(parsed)
}

#[derive(Serialize, Deserialize)]
pub(crate) enum Envelope {
    #[serde(rename = "protocolIdentityBindingRequest")]
    Request(Request),
    #[serde(rename = "signedProtocolIdentityBinding")]
    Candidate(Candidate),
    #[serde(rename = "protocolIdentityBindingConfirm")]
    Confirm(Confirm),
    #[serde(rename = "signedProtocolIdentityBindingFinalAck")]
    Ack(Ack),
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Request {
    pub(super) version: u32,
    #[serde(deserialize_with = "transaction")]
    pub(super) transaction_id: uuid::Uuid,
    pub(super) requester_device_id: String,
    pub(super) target_device_id: String,
    pub(super) requested_protocol_signing_algorithms: Vec<String>,
    pub(super) requester_protocol_signing_algorithm: String,
    #[serde(with = "serde_base64")]
    pub(super) requester_protocol_identity_public_key: Vec<u8>,
    pub(super) requester_protocol_identity_fingerprint: String,
    #[serde(with = "serde_base64")]
    pub(super) requester_signature: Vec<u8>,
    #[serde(with = "serde_base64")]
    pub(super) nonce: Vec<u8>,
    pub(super) sent_at: SwiftDateSeconds,
    #[serde(rename = "policyRequirePQC")]
    pub(super) policy_require_pqc: bool,
    pub(super) policy_allow_classic_fallback: bool,
    pub(super) route_scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) bonjour_endpoint_digest: Option<String>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Candidate {
    pub(super) version: u32,
    #[serde(deserialize_with = "transaction")]
    pub(super) transaction_id: uuid::Uuid,
    pub(super) device_id: String,
    pub(super) aliases: Vec<String>,
    pub(super) protocol_signing_algorithm: String,
    #[serde(with = "serde_base64")]
    pub(super) protocol_identity_public_key: Vec<u8>,
    pub(super) protocol_identity_fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) device_name: Option<String>,
    pub(super) sent_at: SwiftDateSeconds,
    pub(super) expires_at: SwiftDateSeconds,
    #[serde(with = "serde_base64")]
    pub(super) request_nonce: Vec<u8>,
    pub(super) request_hash_hex: String,
    #[serde(with = "serde_base64")]
    pub(super) signature: Vec<u8>,
    #[serde(rename = "policyRequirePQC")]
    pub(super) policy_require_pqc: bool,
    pub(super) policy_allow_classic_fallback: bool,
    pub(super) route_scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) bonjour_endpoint_digest: Option<String>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Confirm {
    pub(super) version: u32,
    #[serde(deserialize_with = "transaction")]
    pub(super) transaction_id: uuid::Uuid,
    pub(super) requester_device_id: String,
    pub(super) responder_device_id: String,
    pub(super) requester_protocol_identity_fingerprint: String,
    pub(super) responder_protocol_identity_fingerprint: String,
    #[serde(with = "serde_base64")]
    pub(super) request_nonce: Vec<u8>,
    pub(super) request_hash_hex: String,
    pub(super) candidate_hash_hex: String,
    pub(super) sas_transcript_hash_hex: String,
    #[serde(with = "serde_base64")]
    pub(super) confirmation_nonce: Vec<u8>,
    pub(super) sent_at: SwiftDateSeconds,
    pub(super) expires_at: SwiftDateSeconds,
    #[serde(with = "serde_base64")]
    pub(super) requester_signature: Vec<u8>,
    #[serde(rename = "policyRequirePQC")]
    pub(super) policy_require_pqc: bool,
    pub(super) policy_allow_classic_fallback: bool,
    pub(super) route_scope: String,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Ack {
    pub(super) version: u32,
    #[serde(deserialize_with = "transaction")]
    pub(super) transaction_id: uuid::Uuid,
    pub(super) requester_device_id: String,
    pub(super) responder_device_id: String,
    pub(super) requester_protocol_identity_fingerprint: String,
    pub(super) responder_protocol_identity_fingerprint: String,
    #[serde(with = "serde_base64")]
    pub(super) request_nonce: Vec<u8>,
    pub(super) request_hash_hex: String,
    pub(super) candidate_hash_hex: String,
    pub(super) confirm_hash_hex: String,
    pub(super) sas_transcript_hash_hex: String,
    pub(super) accepted: bool,
    #[serde(with = "serde_base64")]
    pub(super) confirmation_nonce: Vec<u8>,
    pub(super) sent_at: SwiftDateSeconds,
    pub(super) expires_at: SwiftDateSeconds,
    #[serde(with = "serde_base64")]
    pub(super) responder_signature: Vec<u8>,
    #[serde(rename = "policyRequirePQC")]
    pub(super) policy_require_pqc: bool,
    pub(super) policy_allow_classic_fallback: bool,
    pub(super) route_scope: String,
}

fn time(date: SwiftDateSeconds) -> Result<String> {
    date.unix_millis()
        .map(|ms| ms.to_string())
        .ok_or_else(|| invalid("invalid identity binding timestamp"))
}

fn joined(preimage: &[u8], signature: &[u8]) -> String {
    hex::encode(
        Sha256::new()
            .chain_update(preimage)
            .chain_update(signature)
            .finalize(),
    )
}

impl Request {
    pub(super) fn text(&self) -> Result<Vec<u8>> {
        let mut algorithms = self.requested_protocol_signing_algorithms.clone();
        algorithms.sort_unstable();
        Ok(canonical_line_encoding(&[
            ("domain", "SkyBridge-PIB-1-Request".into()),
            ("version", self.version.to_string()),
            ("transactionId", self.transaction_id.to_string()),
            ("requesterDeviceId", self.requester_device_id.clone()),
            ("targetDeviceId", self.target_device_id.clone()),
            ("requestedProtocolSigningAlgorithms", algorithms.join(",")),
            (
                "requesterProtocolSigningAlgorithm",
                self.requester_protocol_signing_algorithm.clone(),
            ),
            (
                "requesterProtocolIdentityPublicKeyHash",
                sha256_hex(&self.requester_protocol_identity_public_key),
            ),
            (
                "requesterProtocolIdentityFingerprint",
                self.requester_protocol_identity_fingerprint
                    .to_ascii_lowercase(),
            ),
            (
                "policyRequirePQC",
                u8::from(self.policy_require_pqc).to_string(),
            ),
            (
                "policyAllowClassicFallback",
                u8::from(self.policy_allow_classic_fallback).to_string(),
            ),
            ("routeScope", self.route_scope.to_ascii_lowercase()),
            (
                "bonjourEndpointDigest",
                self.bonjour_endpoint_digest.clone().unwrap_or_default(),
            ),
            ("nonce", STANDARD.encode(&self.nonce)),
            ("sentAtMs", time(self.sent_at)?),
        ]))
    }
    pub(super) fn hash(&self) -> Result<String> {
        Ok(sha256_hex(&self.text()?))
    }
}

impl Candidate {
    pub(super) fn text(&self) -> Result<Vec<u8>> {
        let mut aliases = self.aliases.clone();
        aliases.sort_unstable();
        Ok(canonical_line_encoding(&[
            (
                "domain",
                "SkyBridge-PIB-1-SignedProtocolIdentityBinding".into(),
            ),
            ("version", self.version.to_string()),
            ("transactionId", self.transaction_id.to_string()),
            ("deviceId", self.device_id.clone()),
            ("aliases", aliases.join(",")),
            (
                "protocolSigningAlgorithm",
                self.protocol_signing_algorithm.clone(),
            ),
            (
                "protocolIdentityPublicKeyHash",
                sha256_hex(&self.protocol_identity_public_key),
            ),
            (
                "protocolIdentityFingerprint",
                self.protocol_identity_fingerprint.to_ascii_lowercase(),
            ),
            ("deviceName", self.device_name.clone().unwrap_or_default()),
            ("sentAtMs", time(self.sent_at)?),
            ("expiresAtMs", time(self.expires_at)?),
            ("requestNonce", STANDARD.encode(&self.request_nonce)),
            ("requestHashHex", self.request_hash_hex.to_ascii_lowercase()),
            (
                "policyRequirePQC",
                u8::from(self.policy_require_pqc).to_string(),
            ),
            (
                "policyAllowClassicFallback",
                u8::from(self.policy_allow_classic_fallback).to_string(),
            ),
            ("routeScope", self.route_scope.to_ascii_lowercase()),
            (
                "bonjourEndpointDigest",
                self.bonjour_endpoint_digest.clone().unwrap_or_default(),
            ),
        ]))
    }
    pub(super) fn hash(&self) -> Result<String> {
        Ok(joined(&self.text()?, &self.signature))
    }
    pub(super) fn sas(&self, request: &Request) -> Result<[u8; 32]> {
        Ok(Sha256::new()
            .chain_update(b"SkyBridge-PIB-1-SAS\n")
            .chain_update(request.text()?)
            .chain_update(&request.requester_signature)
            .chain_update(self.text()?)
            .chain_update(&self.signature)
            .finalize()
            .into())
    }
}

impl Confirm {
    pub(super) fn text(&self) -> Result<Vec<u8>> {
        Ok(canonical_line_encoding(&[
            ("domain", "SkyBridge-PIB-1-V3-Confirm".into()),
            ("version", self.version.to_string()),
            ("transactionId", self.transaction_id.to_string()),
            ("requesterDeviceId", self.requester_device_id.clone()),
            ("responderDeviceId", self.responder_device_id.clone()),
            (
                "requesterProtocolIdentityFingerprint",
                self.requester_protocol_identity_fingerprint
                    .to_ascii_lowercase(),
            ),
            (
                "responderProtocolIdentityFingerprint",
                self.responder_protocol_identity_fingerprint
                    .to_ascii_lowercase(),
            ),
            ("requestNonce", STANDARD.encode(&self.request_nonce)),
            ("requestHashHex", self.request_hash_hex.to_ascii_lowercase()),
            (
                "candidateHashHex",
                self.candidate_hash_hex.to_ascii_lowercase(),
            ),
            (
                "sasTranscriptHashHex",
                self.sas_transcript_hash_hex.to_ascii_lowercase(),
            ),
            (
                "confirmationNonce",
                STANDARD.encode(&self.confirmation_nonce),
            ),
            ("sentAtMs", time(self.sent_at)?),
            ("expiresAtMs", time(self.expires_at)?),
            (
                "policyRequirePQC",
                u8::from(self.policy_require_pqc).to_string(),
            ),
            (
                "policyAllowClassicFallback",
                u8::from(self.policy_allow_classic_fallback).to_string(),
            ),
            ("routeScope", self.route_scope.to_ascii_lowercase()),
        ]))
    }
    pub(super) fn hash(&self) -> Result<String> {
        Ok(joined(&self.text()?, &self.requester_signature))
    }
}

impl Ack {
    pub(super) fn text(&self) -> Result<Vec<u8>> {
        Ok(canonical_line_encoding(&[
            ("domain", "SkyBridge-PIB-1-V3-SignedFinalAck".into()),
            ("version", self.version.to_string()),
            ("transactionId", self.transaction_id.to_string()),
            ("requesterDeviceId", self.requester_device_id.clone()),
            ("responderDeviceId", self.responder_device_id.clone()),
            (
                "requesterProtocolIdentityFingerprint",
                self.requester_protocol_identity_fingerprint
                    .to_ascii_lowercase(),
            ),
            (
                "responderProtocolIdentityFingerprint",
                self.responder_protocol_identity_fingerprint
                    .to_ascii_lowercase(),
            ),
            ("requestNonce", STANDARD.encode(&self.request_nonce)),
            (
                "confirmationNonce",
                STANDARD.encode(&self.confirmation_nonce),
            ),
            ("requestHashHex", self.request_hash_hex.to_ascii_lowercase()),
            (
                "candidateHashHex",
                self.candidate_hash_hex.to_ascii_lowercase(),
            ),
            ("confirmHashHex", self.confirm_hash_hex.to_ascii_lowercase()),
            (
                "sasTranscriptHashHex",
                self.sas_transcript_hash_hex.to_ascii_lowercase(),
            ),
            ("accepted", u8::from(self.accepted).to_string()),
            ("sentAtMs", time(self.sent_at)?),
            ("expiresAtMs", time(self.expires_at)?),
            (
                "policyRequirePQC",
                u8::from(self.policy_require_pqc).to_string(),
            ),
            (
                "policyAllowClassicFallback",
                u8::from(self.policy_allow_classic_fallback).to_string(),
            ),
            ("routeScope", self.route_scope.to_ascii_lowercase()),
        ]))
    }
}
