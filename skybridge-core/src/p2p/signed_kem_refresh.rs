//! Apple-compatible SKR-1, SKR-2 and SKR-3 signed LAN and cable KEM refresh.
//!
//! Q-Periapt is intentionally a no-fallback handshake. An already trusted peer
//! may therefore need its current `0x0012` public key before MessageA can be
//! constructed. SKR-1 uses the existing TCP control endpoint and the peer's
//! previously pinned protocol-signing identity to refresh that public material;
//! it never establishes trust for an unknown peer and never returns private
//! key material.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rand::RngExt;
use sha2::{Digest, Sha256};
use thiserror::Error;

use super::{
    KemPublicKeyInfo, KemRefreshFailurePayload, KemRefreshRequestPayload, LocalIdentity,
    SignedKemRefreshPayload, SwiftDateSeconds, TrustStore, VerifiedSignedKemRefresh,
};
use crate::crypto::CryptoProvider;
use crate::crypto::signature::{
    SignatureAlgorithm, compute_authoritative_public_key_fingerprint, verify_with_algorithm,
};
use crate::crypto::suite::{CryptoSuite, CryptoSuiteId};
use crate::device_id::is_valid_legacy_remote_device_id;

mod negotiation;
/// Pick only an exact suite authenticated by this refresh. Long-lived
/// KEM aliases must never introduce a second MessageA suite.
pub(super) fn preferred_refresh_suite(
    keys: &HashMap<CryptoSuiteId, Vec<u8>>,
) -> Option<CryptoSuiteId> {
    negotiation::ORDER
        .into_iter()
        .filter_map(CryptoSuiteId::from_wire_id)
        .find(|id| keys.contains_key(id))
}

pub(super) use negotiation::matches_local_q_profile;
pub(crate) const SKR3_VERSION: u32 = 3;
pub(crate) const SKR1_VERSION: u32 = 1;
pub(crate) const SKR2_Q_VERSION: u32 = 2;
const SKR1_REQUEST_MAXIMUM_AGE: Duration = Duration::from_secs(120);
const SKR1_REQUEST_MAXIMUM_FUTURE_SKEW: Duration = Duration::from_secs(30);
const SKR1_RESPONSE_VALIDITY: Duration = Duration::from_secs(300);
const SKR1_NONCE_BYTES: usize = 24;
const SKR1_ADMISSION_TTL: Duration = Duration::from_secs(300);
const SKR1_RATE_WINDOW: Duration = Duration::from_secs(60);
const SKR1_RATE_MAXIMUM: usize = 10;
const SKR1_MAXIMUM_ADMISSION_ENTRIES: usize = 10_000;

/// SKR-1 validation and admission failures.
#[derive(Debug, Error)]
pub(crate) enum SignedKemRefreshError {
    #[error("SKR-1 request is invalid: {0}")]
    InvalidRequest(&'static str),
    #[error("SKR-1 requester protocol identity is not pinned")]
    UntrustedRequester,
    #[error("SKR-1 target protocol identity does not match a local authority")]
    TargetAuthorityMismatch,
    #[error("SKR-1 request replay was rejected")]
    RequestReplay,
    #[error("SKR-1 requester exceeded the bounded refresh rate")]
    RequestRateLimited,
    #[error("SKR-1 requested KEM material is unavailable")]
    RequestedKemUnavailable,
    #[error("SKR-1 response is invalid: {0}")]
    InvalidResponse(&'static str),
    #[error("SKR-1 response protocol identity is not the pinned target authority")]
    ResponseAuthorityMismatch,
    #[error("SKR-1 response signature is invalid")]
    InvalidSignature,
    #[error("SKR-1 generation rollback was rejected: current {current}, incoming {incoming}")]
    GenerationRollback { current: u64, incoming: u64 },
    #[error("SKR-1 local clock cannot produce a canonical timestamp")]
    InvalidLocalClock,
    #[error("SKR-1 admission synchronization failed")]
    Synchronization,
    #[error("SKR-1 cryptographic operation failed: {0}")]
    Crypto(String),
    #[error("SKR-1 trust-store operation failed: {0}")]
    Trust(String),
}

pub(super) fn valid_signed_refresh_profile(
    version: u32,
    suites: impl IntoIterator<Item = u16>,
    platform: Option<&str>,
    os_version: Option<&str>,
    permitted: Option<&[u16]>,
    profile: Option<&str>,
) -> bool {
    let suites: Vec<_> = suites.into_iter().collect();
    let q = CryptoSuiteId::QPeriaptAbi2PolicyBoundAes256GcmMlDsa65.wire_id();
    match version {
        SKR3_VERSION => permitted.is_some_and(|ids| {
            negotiation::capabilities(ids, platform, os_version, profile, true)
                && suites.iter().all(|id| ids.contains(id))
        }),
        _ if permitted.is_some() || profile.is_some() => false,
        SKR1_VERSION => !suites.contains(&q) && platform.is_none() && os_version.is_none(),
        SKR2_Q_VERSION => {
            suites == [q] && super::qperiapt_peer_app_platform_is_eligible(platform, os_version)
        }
        _ => false,
    }
}

impl KemRefreshRequestPayload {
    pub(crate) fn qperiapt(
        identity: &LocalIdentity,
        target_device_id: &str,
        target_protocol_identity_fingerprint: &str,
    ) -> Result<Self, SignedKemRefreshError> {
        Self::pinned_request(
            identity,
            target_device_id,
            target_protocol_identity_fingerprint,
            true,
            None,
        )
    }

    pub(crate) fn pinned_request(
        identity: &LocalIdentity,
        target_device_id: &str,
        target_protocol_identity_fingerprint: &str,
        q_only: bool,
        endpoint: Option<String>,
    ) -> Result<Self, SignedKemRefreshError> {
        let algorithm = identity.primary_signing_algorithm();
        if algorithm != SignatureAlgorithm::MlDsa65 {
            return Err(SignedKemRefreshError::InvalidRequest(
                "signed bootstrap requires local ML-DSA-65 authority",
            ));
        }
        let public_key =
            identity
                .signing_public_key(algorithm)
                .ok_or(SignedKemRefreshError::InvalidRequest(
                    "local protocol identity public key is unavailable",
                ))?;
        let requester_fingerprint =
            compute_authoritative_public_key_fingerprint(algorithm, public_key);
        let sent_at_millis = current_unix_millis()?;
        let mut nonce = vec![0u8; SKR1_NONCE_BYTES];
        rand::rng().fill(nonce.as_mut_slice());
        let mut request = Self {
            platform: None,
            os_version: None,
            q_periapt_auth_profile: None,
            version: if q_only { SKR2_Q_VERSION } else { SKR1_VERSION },
            requester_device_id: identity.device_id().to_string(),
            target_device_id: target_device_id.to_string(),
            requester_protocol_identity_fingerprint: Some(requester_fingerprint),
            target_protocol_identity_fingerprint: Some(
                target_protocol_identity_fingerprint.to_string(),
            ),
            requested_suite_wire_ids: vec![if q_only {
                CryptoSuiteId::QPeriaptAbi2PolicyBoundAes256GcmMlDsa65.wire_id()
            } else {
                CryptoSuiteId::MlKem768Aes256GcmMlDsa65.wire_id()
            }],
            policy_require_pqc: true,
            policy_allow_classic_fallback: false,
            policy_hash_hex: None,
            route_scope: "lan".to_string(),
            bonjour_endpoint_digest: endpoint,
            nonce,
            sent_at: SwiftDateSeconds::from_unix_millis(sent_at_millis),
        };
        request.policy_hash_hex = Some(request.expected_policy_hash_hex());
        request.validate(current_unix_millis()?)?;
        Ok(request)
    }

    /// Construct a single negotiated request for a current LAN or USB peer. Never retry
    /// a signed failure as an older version or with a less restrictive policy.
    pub(crate) fn negotiated_request(
        identity: &LocalIdentity,
        target: &str,
        pin: &str,
        policy: super::ConnectionSecurityPolicy,
        endpoint: Option<String>,
    ) -> Result<Self, SignedKemRefreshError> {
        let inventory = negotiation::Inventory::capture(
            identity,
            identity.primary_signing_algorithm(),
            policy,
        )?;
        if inventory.ids.is_empty() {
            return Err(SignedKemRefreshError::RequestedKemUnavailable);
        }
        let mut request = Self::pinned_request(
            identity,
            target,
            pin,
            inventory.ids == [negotiation::Q],
            endpoint,
        )?;
        request.version = SKR3_VERSION;
        request.platform = Some(inventory.platform);
        request.os_version = Some(inventory.version);
        request.q_periapt_auth_profile = inventory.profile;
        request.requested_suite_wire_ids = inventory.ids;
        request.policy_hash_hex = Some(request.expected_policy_hash_hex());
        request.validate(current_unix_millis()?)?;
        Ok(request)
    }

    pub(crate) fn expected_policy_hash_hex(&self) -> String {
        let fields = [
            ("domain", format!("SkyBridge-SKR-{}-Policy", self.version)),
            ("version", self.version.to_string()),
            (
                "policyRequirePQC",
                bool_digit(self.policy_require_pqc).to_string(),
            ),
            (
                "policyAllowClassicFallback",
                bool_digit(self.policy_allow_classic_fallback).to_string(),
            ),
            ("routeScope", self.route_scope.trim().to_ascii_lowercase()),
        ];
        sha256_hex(&canonical_line_encoding(&fields))
    }

    pub(crate) fn canonical_preimage(&self) -> Result<Vec<u8>, SignedKemRefreshError> {
        let sent_at_millis =
            self.sent_at
                .unix_millis()
                .ok_or(SignedKemRefreshError::InvalidRequest(
                    "timestamp is not representable",
                ))?;
        Ok(self.canonical_preimage_at(sent_at_millis))
    }

    fn canonical_preimage_at(&self, sent_at_millis: i64) -> Vec<u8> {
        let mut fields = vec![
            ("domain", format!("SkyBridge-SKR-{}-Request", self.version)),
            ("version", self.version.to_string()),
            (
                "requesterDeviceId",
                normalized_token(&self.requester_device_id).unwrap_or_default(),
            ),
            (
                "targetDeviceId",
                normalized_token(&self.target_device_id).unwrap_or_default(),
            ),
            (
                "requesterProtocolIdentityFingerprint",
                normalized_fingerprint(self.requester_protocol_identity_fingerprint.as_deref())
                    .unwrap_or_default(),
            ),
            (
                "targetProtocolIdentityFingerprint",
                normalized_fingerprint(self.target_protocol_identity_fingerprint.as_deref())
                    .unwrap_or_default(),
            ),
            (
                "requestedSuiteWireIds",
                negotiation::canonical_ids(&self.requested_suite_wire_ids),
            ),
            (
                "policyRequirePQC",
                bool_digit(self.policy_require_pqc).to_string(),
            ),
            (
                "policyAllowClassicFallback",
                bool_digit(self.policy_allow_classic_fallback).to_string(),
            ),
            (
                "policyHashHex",
                normalized_hex(self.policy_hash_hex.as_deref(), Some(64)).unwrap_or_default(),
            ),
            ("routeScope", self.route_scope.trim().to_ascii_lowercase()),
            (
                "bonjourEndpointDigest",
                normalized_token(self.bonjour_endpoint_digest.as_deref().unwrap_or(""))
                    .unwrap_or_default(),
            ),
            ("nonce", BASE64_STANDARD.encode(&self.nonce)),
            ("sentAtMs", sent_at_millis.to_string()),
        ];
        if self.version == SKR3_VERSION {
            fields.extend([
                ("platform", self.platform.clone().unwrap_or_default()),
                ("osVersion", self.os_version.clone().unwrap_or_default()),
                (
                    "qPeriaptAuthProfile",
                    self.q_periapt_auth_profile.clone().unwrap_or_default(),
                ),
            ]);
        }
        canonical_line_encoding(&fields)
    }

    pub(crate) fn canonical_hash_hex(&self) -> Result<String, SignedKemRefreshError> {
        Ok(sha256_hex(&self.canonical_preimage()?))
    }

    pub(crate) fn validate(
        &self,
        now_unix_millis: i64,
    ) -> Result<Vec<CryptoSuiteId>, SignedKemRefreshError> {
        if self.version == SKR3_VERSION {
            if !negotiation::capabilities(
                &self.requested_suite_wire_ids,
                self.platform.as_deref(),
                self.os_version.as_deref(),
                self.q_periapt_auth_profile.as_deref(),
                false,
            ) {
                return Err(SignedKemRefreshError::InvalidRequest(
                    "invalid negotiated capabilities",
                ));
            }
        } else if self.platform.is_some()
            || self.os_version.is_some()
            || self.q_periapt_auth_profile.is_some()
        {
            return Err(SignedKemRefreshError::InvalidRequest(
                "unsigned negotiation metadata",
            ));
        } else if !matches!(self.version, SKR1_VERSION | SKR2_Q_VERSION) {
            return Err(SignedKemRefreshError::InvalidRequest("unsupported version"));
        }
        let requester = normalized_device_id(&self.requester_device_id).ok_or(
            SignedKemRefreshError::InvalidRequest("requester device ID is invalid"),
        )?;
        let target = normalized_device_id(&self.target_device_id).ok_or(
            SignedKemRefreshError::InvalidRequest("target device ID is invalid"),
        )?;
        if requester == target {
            return Err(SignedKemRefreshError::InvalidRequest(
                "requester and target device IDs are identical",
            ));
        }
        if normalized_fingerprint(self.requester_protocol_identity_fingerprint.as_deref()).is_none()
        {
            return Err(SignedKemRefreshError::InvalidRequest(
                "requester protocol identity fingerprint is invalid",
            ));
        }
        if self.target_protocol_identity_fingerprint.is_some()
            && normalized_fingerprint(self.target_protocol_identity_fingerprint.as_deref())
                .is_none()
        {
            return Err(SignedKemRefreshError::InvalidRequest(
                "target protocol identity fingerprint is invalid",
            ));
        }
        if !self.policy_require_pqc || self.policy_allow_classic_fallback {
            return Err(SignedKemRefreshError::InvalidRequest(
                "strict PQC policy is required",
            ));
        }
        if normalized_hex(self.policy_hash_hex.as_deref(), Some(64))
            != Some(self.expected_policy_hash_hex())
        {
            return Err(SignedKemRefreshError::InvalidRequest(
                "policy hash does not match",
            ));
        }
        if !self.route_scope.trim().eq_ignore_ascii_case("lan") {
            return Err(SignedKemRefreshError::InvalidRequest(
                "route scope is not LAN",
            ));
        }
        if !(16..=128).contains(&self.nonce.len()) {
            return Err(SignedKemRefreshError::InvalidRequest(
                "nonce is shorter than 16 bytes",
            ));
        }
        let sent_at = self
            .sent_at
            .unix_millis()
            .ok_or(SignedKemRefreshError::InvalidRequest(
                "timestamp is not representable",
            ))?;
        let maximum_future = duration_millis_i64(SKR1_REQUEST_MAXIMUM_FUTURE_SKEW)?;
        let maximum_age = duration_millis_i64(SKR1_REQUEST_MAXIMUM_AGE)?;
        if sent_at > now_unix_millis.saturating_add(maximum_future) {
            return Err(SignedKemRefreshError::InvalidRequest(
                "timestamp is too far in the future",
            ));
        }
        if now_unix_millis.saturating_sub(sent_at) > maximum_age {
            return Err(SignedKemRefreshError::InvalidRequest("request is expired"));
        }
        if self.requested_suite_wire_ids.is_empty() {
            return Err(SignedKemRefreshError::InvalidRequest(
                "requested suite list is empty",
            ));
        }
        let mut suites = Vec::with_capacity(self.requested_suite_wire_ids.len());
        for wire_id in &self.requested_suite_wire_ids {
            let suite = CryptoSuiteId::from_wire_id(*wire_id).ok_or(
                SignedKemRefreshError::InvalidRequest("requested suite is unknown"),
            )?;
            if !suite.is_negotiable() || !suite.is_pqc() {
                return Err(SignedKemRefreshError::InvalidRequest(
                    "requested suite is legacy, classic, or unavailable",
                ));
            }
            suites.push(suite);
        }
        let q_wire = CryptoSuiteId::QPeriaptAbi2PolicyBoundAes256GcmMlDsa65.wire_id();
        if self
            .requested_suite_wire_ids
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != self.requested_suite_wire_ids.len()
            || (self.version == SKR2_Q_VERSION && self.requested_suite_wire_ids != [q_wire])
            || (self.version == SKR1_VERSION && self.requested_suite_wire_ids.contains(&q_wire))
        {
            return Err(SignedKemRefreshError::InvalidRequest(
                "suite set does not match versioned profile",
            ));
        }
        Ok(suites)
    }
}

impl SignedKemRefreshPayload {
    pub(crate) fn signature_preimage(&self) -> Result<Vec<u8>, SignedKemRefreshError> {
        let sent_at_millis =
            self.sent_at
                .unix_millis()
                .ok_or(SignedKemRefreshError::InvalidResponse(
                    "sentAt is not representable",
                ))?;
        let expires_at_millis =
            self.expires_at
                .unix_millis()
                .ok_or(SignedKemRefreshError::InvalidResponse(
                    "expiresAt is not representable",
                ))?;
        let normalized_keys = normalized_kem_public_keys(&self.kem_public_keys);
        let protocol_key_hash = sha256_hex(&self.protocol_identity_public_key);
        let mut suite_names = normalized_keys
            .iter()
            .map(|key| suite_name(key.suite_wire_id))
            .collect::<Vec<_>>();
        suite_names.sort();
        let suite_names = suite_names.join(",");
        let suite_wire_ids = normalized_keys
            .iter()
            .map(|key| format!("0x{:04X}", key.suite_wire_id))
            .collect::<Vec<_>>()
            .join(",");
        let mut fields = vec![
            (
                "domain",
                format!("SkyBridge-SKR-{}-SignedKEMRefresh", self.version),
            ),
            ("version", self.version.to_string()),
            (
                "deviceId",
                normalized_token(&self.device_id).unwrap_or_default(),
            ),
            ("aliases", normalized_unique_tokens(&self.aliases).join(",")),
            (
                "protocolSigningAlgorithm",
                self.protocol_signing_algorithm.trim().to_string(),
            ),
            ("protocolIdentityPublicKeyHash", protocol_key_hash),
            (
                "protocolIdentityFingerprint",
                normalized_fingerprint(Some(&self.protocol_identity_fingerprint))
                    .unwrap_or_default(),
            ),
            ("suiteNames", suite_names),
            ("suiteWireIds", suite_wire_ids),
            (
                "kemPublicKeyHash",
                kem_public_key_hash_hex(&normalized_keys),
            ),
            ("keyId", normalized_token(&self.key_id).unwrap_or_default()),
            ("generation", self.generation.to_string()),
            ("sentAtMs", sent_at_millis.to_string()),
            ("expiresAtMs", expires_at_millis.to_string()),
            ("requestNonce", BASE64_STANDARD.encode(&self.request_nonce)),
            (
                "requestHashHex",
                normalized_hex(self.request_hash_hex.as_deref(), None).unwrap_or_default(),
            ),
            (
                "policyRequirePQC",
                bool_digit(self.policy_require_pqc).to_string(),
            ),
            (
                "policyAllowClassicFallback",
                bool_digit(self.policy_allow_classic_fallback).to_string(),
            ),
            ("routeScope", self.route_scope.trim().to_ascii_lowercase()),
            (
                "bonjourEndpointDigest",
                normalized_token(self.bonjour_endpoint_digest.as_deref().unwrap_or(""))
                    .unwrap_or_default(),
            ),
        ];
        if matches!(self.version, SKR2_Q_VERSION | SKR3_VERSION) {
            fields.push((
                "platform",
                normalized_token(self.platform.as_deref().unwrap_or("")).unwrap_or_default(),
            ));
            fields.push((
                "osVersion",
                normalized_token(self.os_version.as_deref().unwrap_or("")).unwrap_or_default(),
            ));
        }
        if self.version == SKR3_VERSION {
            let ids = self.permitted_suite_wire_ids.as_deref().ok_or(
                SignedKemRefreshError::InvalidResponse("missing permitted suite list"),
            )?;
            fields.push(("permittedSuiteWireIds", negotiation::canonical_ids(ids)));
            fields.push((
                "qPeriaptAuthProfile",
                self.q_periapt_auth_profile.clone().unwrap_or_default(),
            ));
        }
        Ok(canonical_line_encoding(&fields))
    }
}

pub(crate) async fn make_signed_kem_refresh_response(
    request: &KemRefreshRequestPayload,
    identity: &LocalIdentity,
    policy: super::ConnectionSecurityPolicy,
) -> Result<SignedKemRefreshPayload, SignedKemRefreshError> {
    let now_millis = current_unix_millis()?;
    let requested_suites = request.validate(now_millis)?;
    let request_hash = request.canonical_hash_hex()?;
    let requester_fingerprint =
        normalized_fingerprint(request.requester_protocol_identity_fingerprint.as_deref()).ok_or(
            SignedKemRefreshError::InvalidRequest("requester fingerprint is absent"),
        )?;
    let trust_store = TrustStore::load().map_err(|error| {
        SignedKemRefreshError::Trust(format!("could not load requester pins: {error}"))
    })?;
    if !device_id_candidates(&request.requester_device_id)
        .iter()
        .any(|candidate| {
            trust_store
                .peer_current_path_fingerprint(candidate)
                .or_else(|| trust_store.peer_signing_fingerprint(candidate))
                .is_some_and(|pinned| pinned.eq_ignore_ascii_case(&requester_fingerprint))
        })
    {
        return Err(SignedKemRefreshError::UntrustedRequester);
    }

    let signing_authority = select_local_signing_authority(
        identity,
        request.target_protocol_identity_fingerprint.as_deref(),
    )?;
    if !device_id_candidates(&request.target_device_id)
        .iter()
        .any(|candidate| candidate == identity.device_id())
    {
        return Err(SignedKemRefreshError::InvalidRequest(
            "target device ID does not name this responder",
        ));
    }

    let mut permitted_suite_wire_ids = None;
    let mut q_periapt_auth_profile = None;
    let (platform, os_version, selected) = if request.version == SKR3_VERSION {
        let inventory =
            negotiation::Inventory::capture(identity, signing_authority.algorithm, policy)?;
        let ids = negotiation::intersection(request, &inventory.ids, inventory.profile.as_deref());
        permitted_suite_wire_ids = Some(inventory.ids);
        q_periapt_auth_profile = inventory.profile;
        let selected = requested_suites
            .into_iter()
            .filter(|suite| ids.contains(&suite.wire_id()))
            .collect();
        (Some(inventory.platform), Some(inventory.version), selected)
    } else {
        let (platform, version) = if request.version == SKR2_Q_VERSION {
            if signing_authority.algorithm != SignatureAlgorithm::MlDsa65 {
                return Err(SignedKemRefreshError::TargetAuthorityMismatch);
            }
            let version = super::qperiapt_local_platform_string()
                .map_err(|_| SignedKemRefreshError::RequestedKemUnavailable)?;
            (Some("Ubuntu".to_string()), Some(version))
        } else {
            (None, None)
        };
        let advertised = super::driver::HandshakeDriver::runtime_advertised_crypto_suites();
        let allowed = policy
            .local_crypto_suite_policy
            .control_path_suite_allowlist();
        let selected: Vec<_> = requested_suites
            .into_iter()
            .filter(|suite| {
                advertised.contains(suite)
                    && allowed.contains(suite)
                    && policy.handshake.allows_suite(*suite)
                    && identity.supports_suite(*suite)
            })
            .collect();
        if selected.is_empty() {
            return Err(SignedKemRefreshError::RequestedKemUnavailable);
        }
        (platform, version, selected)
    };
    let mut kem_public_keys = Vec::new();
    for suite in selected {
        let key_share = identity
            .key_share_for_suite(suite)
            .ok_or(SignedKemRefreshError::RequestedKemUnavailable)?;
        kem_public_keys.push(KemPublicKeyInfo {
            suite_wire_id: suite.wire_id(),
            public_key: key_share.public_key,
        });
    }
    let kem_public_keys = normalized_kem_public_keys(&kem_public_keys);
    match admission_gate_begin(
        &request_hash,
        &request.requester_device_id,
        &requester_fingerprint,
    )? {
        AdmissionDecision::Cached(payload) => {
            if payload.protocol_identity_fingerprint != signing_authority.fingerprint
                || payload.kem_public_keys != kem_public_keys
                || payload.platform != platform
                || payload.os_version != os_version
                || payload.permitted_suite_wire_ids != permitted_suite_wire_ids
                || payload.q_periapt_auth_profile != q_periapt_auth_profile
                || payload
                    .expires_at
                    .unix_millis()
                    .is_none_or(|expiry| expiry <= now_millis)
            {
                return Err(SignedKemRefreshError::RequestReplay);
            }
            return Ok(*payload);
        }
        AdmissionDecision::Allowed => {}
    }
    let expires_at_millis = now_millis
        .checked_add(duration_millis_i64(SKR1_RESPONSE_VALIDITY)?)
        .ok_or(SignedKemRefreshError::InvalidLocalClock)?;
    let key_id = signed_kem_refresh_key_id(&signing_authority.fingerprint, &kem_public_keys);
    let aliases = device_id_candidates(identity.device_id())
        .into_iter()
        .filter(|alias| alias != identity.device_id())
        .collect();
    let mut response = SignedKemRefreshPayload {
        version: request.version,
        device_id: identity.device_id().to_string(),
        aliases,
        protocol_signing_algorithm: signing_authority.algorithm.protocol_name().to_string(),
        protocol_identity_public_key: signing_authority.public_key.to_vec(),
        protocol_identity_fingerprint: signing_authority.fingerprint,
        kem_public_keys,
        key_id,
        generation: u64::try_from(now_millis)
            .map_err(|_| SignedKemRefreshError::InvalidLocalClock)?,
        sent_at: SwiftDateSeconds::from_unix_millis(now_millis),
        expires_at: SwiftDateSeconds::from_unix_millis(expires_at_millis),
        request_nonce: request.nonce.clone(),
        request_hash_hex: Some(request_hash.clone()),
        policy_require_pqc: true,
        policy_allow_classic_fallback: false,
        route_scope: "lan".to_string(),
        bonjour_endpoint_digest: request.bonjour_endpoint_digest.clone(),
        platform,
        os_version,
        permitted_suite_wire_ids,
        q_periapt_auth_profile,
        signature: Vec::new(),
    };
    let provider = signing_crypto_provider(signing_authority.algorithm)?;
    response.signature = provider
        .sign(
            &response.signature_preimage()?,
            signing_authority.private_key,
        )
        .await
        .map_err(|error| SignedKemRefreshError::Crypto(error.to_string()))?;
    admission_gate_complete(
        &request_hash,
        &request.requester_device_id,
        &requester_fingerprint,
        response.clone(),
    )?;
    Ok(response)
}

pub(crate) async fn verify_signed_kem_refresh_response(
    request: &KemRefreshRequestPayload,
    response: &SignedKemRefreshPayload,
    trust_store_device_id: &str,
    pinned_protocol_identity_fingerprint: &str,
    minimum_generation: Option<u64>,
) -> Result<VerifiedSignedKemRefresh, SignedKemRefreshError> {
    verify_signed_kem_refresh_response_at(
        request,
        response,
        trust_store_device_id,
        pinned_protocol_identity_fingerprint,
        minimum_generation,
        current_unix_millis()?,
    )
    .await
}

async fn verify_signed_kem_refresh_response_at(
    request: &KemRefreshRequestPayload,
    response: &SignedKemRefreshPayload,
    trust_store_device_id: &str,
    pinned_protocol_identity_fingerprint: &str,
    minimum_generation: Option<u64>,
    now_millis: i64,
) -> Result<VerifiedSignedKemRefresh, SignedKemRefreshError> {
    let requested_suites = request.validate(now_millis)?;
    let requested_wire_ids = requested_suites
        .iter()
        .map(CryptoSuiteId::wire_id)
        .collect::<std::collections::HashSet<_>>();
    if response.version != request.version {
        return Err(SignedKemRefreshError::InvalidResponse(
            "version does not match request",
        ));
    }
    if !response.policy_require_pqc || response.policy_allow_classic_fallback {
        return Err(SignedKemRefreshError::InvalidResponse(
            "strict PQC policy is absent",
        ));
    }
    if !response.route_scope.trim().eq_ignore_ascii_case("lan") {
        return Err(SignedKemRefreshError::InvalidResponse(
            "route scope is not LAN",
        ));
    }
    normalized_device_id(&response.device_id).ok_or(SignedKemRefreshError::InvalidResponse(
        "device ID is invalid",
    ))?;
    let response_device_ids = normalized_unique_tokens(
        &std::iter::once(response.device_id.clone())
            .chain(response.aliases.iter().cloned())
            .collect::<Vec<_>>(),
    );
    let target = normalized_device_id(&request.target_device_id).ok_or(
        SignedKemRefreshError::InvalidRequest("target device ID is invalid"),
    )?;
    if !response_device_ids
        .iter()
        .any(|candidate| candidate == &target)
    {
        return Err(SignedKemRefreshError::InvalidResponse(
            "response device ID does not match the request target",
        ));
    }
    let algorithm =
        SignatureAlgorithm::from_protocol_name(response.protocol_signing_algorithm.trim())
            .filter(|algorithm| *algorithm != SignatureAlgorithm::P256Ecdsa)
            .ok_or(SignedKemRefreshError::InvalidResponse(
                "protocol signing algorithm is unsupported",
            ))?;
    if response.protocol_identity_public_key.len() != algorithm.public_key_size() {
        return Err(SignedKemRefreshError::InvalidResponse(
            "protocol identity public-key length is invalid",
        ));
    }
    let authority_fingerprint = compute_authoritative_public_key_fingerprint(
        algorithm,
        &response.protocol_identity_public_key,
    );
    if normalized_fingerprint(Some(&response.protocol_identity_fingerprint))
        != Some(authority_fingerprint.clone())
    {
        return Err(SignedKemRefreshError::InvalidResponse(
            "protocol identity fingerprint does not match its public key",
        ));
    }
    if !authority_fingerprint.eq_ignore_ascii_case(pinned_protocol_identity_fingerprint)
        || normalized_fingerprint(request.target_protocol_identity_fingerprint.as_deref())
            .is_some_and(|pin| pin != authority_fingerprint)
    {
        return Err(SignedKemRefreshError::ResponseAuthorityMismatch);
    }
    if response.request_nonce != request.nonce {
        return Err(SignedKemRefreshError::InvalidResponse(
            "request nonce does not match",
        ));
    }
    if normalized_hex(response.request_hash_hex.as_deref(), Some(64))
        != Some(request.canonical_hash_hex()?)
    {
        return Err(SignedKemRefreshError::InvalidResponse(
            "request hash does not match",
        ));
    }
    let sent_at = response
        .sent_at
        .unix_millis()
        .ok_or(SignedKemRefreshError::InvalidResponse(
            "sentAt is not representable",
        ))?;
    let expires_at =
        response
            .expires_at
            .unix_millis()
            .ok_or(SignedKemRefreshError::InvalidResponse(
                "expiresAt is not representable",
            ))?;
    if expires_at <= sent_at || expires_at <= now_millis {
        return Err(SignedKemRefreshError::InvalidResponse(
            "response validity window is invalid or expired",
        ));
    }
    if let Some(current) = minimum_generation
        && response.generation < current
    {
        return Err(SignedKemRefreshError::GenerationRollback {
            current,
            incoming: response.generation,
        });
    }
    let key_id = normalized_token(&response.key_id)
        .ok_or(SignedKemRefreshError::InvalidResponse("key ID is invalid"))?;
    if !valid_signed_refresh_profile(
        response.version,
        response.kem_public_keys.iter().map(|key| key.suite_wire_id),
        response.platform.as_deref(),
        response.os_version.as_deref(),
        response.permitted_suite_wire_ids.as_deref(),
        response.q_periapt_auth_profile.as_deref(),
    ) || ((response.version == SKR2_Q_VERSION
        || response
            .permitted_suite_wire_ids
            .as_deref()
            .is_some_and(|ids| ids.contains(&negotiation::Q)))
        && algorithm != SignatureAlgorithm::MlDsa65)
        || normalized_token(response.bonjour_endpoint_digest.as_deref().unwrap_or(""))
            != normalized_token(request.bonjour_endpoint_digest.as_deref().unwrap_or(""))
    {
        return Err(SignedKemRefreshError::InvalidResponse(
            "signed Q profile or endpoint binding is invalid",
        ));
    }
    if matches!(response.version, SKR2_Q_VERSION | SKR3_VERSION)
        && (expires_at > sent_at.saturating_add(300_000)
            || sent_at > now_millis.saturating_add(30_000))
    {
        return Err(SignedKemRefreshError::InvalidResponse(
            "signed validity window exceeds bounds",
        ));
    }
    let normalized_keys = normalized_kem_public_keys(&response.kem_public_keys);
    if normalized_keys.len() != response.kem_public_keys.len() {
        return Err(SignedKemRefreshError::InvalidResponse(
            "duplicate or empty KEM key",
        ));
    }
    if let Some(ids) = response.permitted_suite_wire_ids.as_deref() {
        let mut expected =
            negotiation::intersection(request, ids, response.q_periapt_auth_profile.as_deref());
        expected.sort_unstable();
        if !normalized_keys.iter().map(|k| k.suite_wire_id).eq(expected) {
            return Err(SignedKemRefreshError::InvalidResponse(
                "incomplete negotiated key set",
            ));
        }
    } else if normalized_keys.is_empty() {
        return Err(SignedKemRefreshError::InvalidResponse(
            "KEM key list is empty",
        ));
    }
    let mut kem_public_keys = HashMap::with_capacity(normalized_keys.len());
    for key in normalized_keys {
        if !requested_wire_ids.contains(&key.suite_wire_id) {
            return Err(SignedKemRefreshError::InvalidResponse(
                "response contains an unrequested suite",
            ));
        }
        let suite = CryptoSuiteId::from_wire_id(key.suite_wire_id).ok_or(
            SignedKemRefreshError::InvalidResponse("response suite is unknown"),
        )?;
        let expected = CryptoSuite::from_id(suite).kem.public_key_size().ok_or(
            SignedKemRefreshError::InvalidResponse("response suite has no public-key contract"),
        )?;
        if key.public_key.len() != expected {
            return Err(SignedKemRefreshError::InvalidResponse(
                "KEM public-key length is invalid",
            ));
        }
        kem_public_keys.insert(suite, key.public_key);
    }
    if response.signature.is_empty()
        || !verify_with_algorithm(
            algorithm,
            &response.signature_preimage()?,
            &response.signature,
            &response.protocol_identity_public_key,
        )
        .await
        .map_err(|error| SignedKemRefreshError::Crypto(error.to_string()))?
    {
        return Err(SignedKemRefreshError::InvalidSignature);
    }
    if kem_public_keys.is_empty() {
        // Authenticate a negative answer too. Do not install an empty key set.
        return Err(SignedKemRefreshError::RequestedKemUnavailable);
    }
    Ok(VerifiedSignedKemRefresh {
        version: response.version,
        permitted_suite_wire_ids: response.permitted_suite_wire_ids.clone(),
        q_periapt_auth_profile: response.q_periapt_auth_profile.clone(),
        platform: response.platform.clone(),
        os_version: response.os_version.clone(),
        trust_store_device_id: trust_store_device_id.to_string(),
        authority_fingerprint,
        generation: response.generation,
        key_id,
        expires_at_unix_millis: expires_at,
        kem_public_keys,
    })
}

pub(crate) fn diagnostic_failure(
    request: &KemRefreshRequestPayload,
    error: &SignedKemRefreshError,
) -> KemRefreshFailurePayload {
    let reason_code = match error {
        SignedKemRefreshError::UntrustedRequester => "requester_protocol_identity_not_pinned",
        SignedKemRefreshError::TargetAuthorityMismatch
        | SignedKemRefreshError::ResponseAuthorityMismatch => {
            "pinned_protocol_identity_mismatch_requires_oob"
        }
        SignedKemRefreshError::RequestReplay => "request_replay_detected",
        SignedKemRefreshError::RequestRateLimited => "requester_rate_limited",
        SignedKemRefreshError::RequestedKemUnavailable => "missing_requested_pqc_kem",
        SignedKemRefreshError::InvalidRequest(_) => "invalid_request",
        SignedKemRefreshError::InvalidResponse(_) | SignedKemRefreshError::InvalidSignature => {
            "invalid_response"
        }
        SignedKemRefreshError::GenerationRollback { .. } => "generation_rollback",
        SignedKemRefreshError::InvalidLocalClock => "invalid_timestamp",
        SignedKemRefreshError::Synchronization => "admission_unavailable",
        SignedKemRefreshError::Crypto(_) => "cryptographic_operation_failed",
        SignedKemRefreshError::Trust(_) => "trust_store_unavailable",
    };
    let request_hash_hex = request
        .sent_at
        .unix_millis()
        .map(|sent_at_millis| sha256_hex(&request.canonical_preimage_at(sent_at_millis)));
    KemRefreshFailurePayload {
        version: match request.version {
            SKR2_Q_VERSION | SKR3_VERSION => request.version,
            _ => SKR1_VERSION,
        },
        requester_device_id: request.requester_device_id.clone(),
        target_device_id: request.target_device_id.clone(),
        stage: "kem_refresh".to_string(),
        reason_code: reason_code.to_string(),
        reason: reason_code.to_string(),
        request_hash_hex,
        sent_at: SwiftDateSeconds::now(),
    }
}

struct LocalSigningAuthority<'a> {
    algorithm: SignatureAlgorithm,
    public_key: &'a [u8],
    private_key: &'a [u8],
    fingerprint: String,
}

fn select_local_signing_authority<'a>(
    identity: &'a LocalIdentity,
    requested_fingerprint: Option<&str>,
) -> Result<LocalSigningAuthority<'a>, SignedKemRefreshError> {
    let requested = match requested_fingerprint {
        Some(fingerprint) => Some(
            normalized_fingerprint(Some(fingerprint))
                .ok_or(SignedKemRefreshError::TargetAuthorityMismatch)?,
        ),
        None => None,
    };
    let preferred = identity.primary_signing_algorithm();
    for algorithm in [
        preferred,
        SignatureAlgorithm::MlDsa65,
        SignatureAlgorithm::Ed25519,
    ] {
        let Some(public_key) = identity.signing_public_key(algorithm) else {
            continue;
        };
        let Some(private_key) = identity.signing_private_key(algorithm) else {
            continue;
        };
        let fingerprint = compute_authoritative_public_key_fingerprint(algorithm, public_key);
        if requested
            .as_ref()
            .is_none_or(|requested| requested.eq_ignore_ascii_case(&fingerprint))
        {
            return Ok(LocalSigningAuthority {
                algorithm,
                public_key,
                private_key,
                fingerprint,
            });
        }
    }
    Err(SignedKemRefreshError::TargetAuthorityMismatch)
}

fn signing_crypto_provider(
    algorithm: SignatureAlgorithm,
) -> Result<CryptoProvider, SignedKemRefreshError> {
    let suite = match algorithm {
        SignatureAlgorithm::MlDsa65 => CryptoSuiteId::MlKem768Aes256GcmMlDsa65,
        SignatureAlgorithm::Ed25519 => CryptoSuiteId::X25519Aes256GcmEd25519,
        SignatureAlgorithm::P256Ecdsa => {
            return Err(SignedKemRefreshError::Crypto(
                "P-256 is not a protocol-signing authority".to_string(),
            ));
        }
    };
    Ok(CryptoProvider::new(suite))
}

fn normalized_kem_public_keys(keys: &[KemPublicKeyInfo]) -> Vec<KemPublicKeyInfo> {
    let mut by_suite = BTreeMap::new();
    for key in keys {
        if !key.public_key.is_empty() {
            by_suite.insert(key.suite_wire_id, key.clone());
        }
    }
    by_suite.into_values().collect()
}

fn kem_public_key_hash_hex(keys: &[KemPublicKeyInfo]) -> String {
    let mut material = b"SkyBridge-SKR-1-KEMPublicKeys\n".to_vec();
    for key in normalized_kem_public_keys(keys) {
        material.extend_from_slice(&key.suite_wire_id.to_le_bytes());
        material.extend_from_slice(&(key.public_key.len() as u32).to_le_bytes());
        material.extend_from_slice(&key.public_key);
    }
    sha256_hex(&material)
}

fn signed_kem_refresh_key_id(protocol_fingerprint: &str, keys: &[KemPublicKeyInfo]) -> String {
    let mut material = b"SkyBridge-SKR-1-KeyId\n".to_vec();
    for key in normalized_kem_public_keys(keys) {
        material.extend_from_slice(&key.suite_wire_id.to_le_bytes());
        material.extend_from_slice(&(key.public_key.len() as u32).to_le_bytes());
        material.extend_from_slice(&key.public_key);
    }
    let digest = Sha256::digest(&material);
    format!(
        "skr1-{}-{}",
        &protocol_fingerprint[..protocol_fingerprint.len().min(12)],
        hex::encode(&digest[..8])
    )
}

fn suite_name(wire_id: u16) -> String {
    match CryptoSuiteId::from_wire_id(wire_id) {
        Some(CryptoSuiteId::XWingAes256GcmMlDsa65) => "X-Wing".to_string(),
        Some(CryptoSuiteId::QPeriaptContextBoundAes256GcmMlDsa65) => {
            "Q-Periapt-ContextBound".to_string()
        }
        Some(CryptoSuiteId::QPeriaptAbi2PolicyBoundAes256GcmMlDsa65) => {
            "Q-Periapt-ABI2-PolicyBound".to_string()
        }
        Some(CryptoSuiteId::MlKem768Aes256GcmMlDsa65) => "ML-KEM-768".to_string(),
        Some(CryptoSuiteId::MlKem768FsCompatAes256GcmMlDsa65) => "ML-KEM-768-FS".to_string(),
        Some(CryptoSuiteId::X25519Aes256GcmEd25519) => "X25519".to_string(),
        Some(CryptoSuiteId::P256CompatAes256GcmEd25519) => "P-256".to_string(),
        None => format!("unknown-{wire_id}"),
    }
}

fn normalized_token(raw: &str) -> Option<String> {
    let value = raw.trim();
    if value.contains(['\n', '\r', '=']) {
        None
    } else {
        Some(value.to_string())
    }
}

fn normalized_device_id(raw: &str) -> Option<String> {
    let value = normalized_token(raw)?;
    (is_valid_legacy_remote_device_id(&value) && !is_endpoint_alias(&value)).then_some(value)
}

fn normalized_unique_tokens(raw: &[String]) -> Vec<String> {
    let mut values = raw
        .iter()
        .filter_map(|value| normalized_token(value))
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>();
    values.sort();
    values.dedup();
    values
}

fn normalized_hex(raw: Option<&str>, exact_count: Option<usize>) -> Option<String> {
    let value = raw?.trim().to_ascii_lowercase();
    if value.is_empty()
        || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
        || exact_count.is_some_and(|count| value.len() != count)
    {
        return None;
    }
    Some(value)
}

fn normalized_fingerprint(raw: Option<&str>) -> Option<String> {
    normalized_hex(raw, Some(64))
}

fn device_id_candidates(raw: &str) -> Vec<String> {
    fn append(raw: &str, candidates: &mut Vec<String>) {
        let Some(trimmed) = normalized_device_id(raw) else {
            return;
        };
        let lower = trimmed.to_ascii_lowercase();
        candidates.push(trimmed);
        candidates.push(lower.clone());
        if let Some(without_recent) = lower.strip_prefix("recent:") {
            append(without_recent, candidates);
        }
        if let Some(without_prefix) = lower.strip_prefix("id:") {
            if normalized_device_id(without_prefix).is_some() {
                candidates.push(without_prefix.to_string());
            }
        } else if !lower.starts_with("recent:") && !lower.contains('@') {
            candidates.push(format!("id:{lower}"));
        }
    }

    let mut candidates = Vec::new();
    append(raw, &mut candidates);
    candidates.sort();
    candidates.dedup();
    candidates
}

fn is_endpoint_alias(raw: &str) -> bool {
    let normalized = raw.trim().to_ascii_lowercase();
    if let Some(without_recent) = normalized.strip_prefix("recent:") {
        return is_endpoint_alias(without_recent);
    }
    if normalized.starts_with("host:")
        || normalized.starts_with("peer:")
        || normalized.starts_with("bonjour:")
    {
        return true;
    }
    let address = normalized.strip_prefix("id:").unwrap_or(&normalized);
    let unscoped = address.split_once('%').map_or(address, |(host, _)| host);
    unscoped.parse::<IpAddr>().is_ok()
}

pub(super) fn canonical_line_encoding(fields: &[(&str, String)]) -> Vec<u8> {
    fields
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("\n")
        .into_bytes()
}

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn bool_digit(value: bool) -> char {
    if value { '1' } else { '0' }
}

fn duration_millis_i64(duration: Duration) -> Result<i64, SignedKemRefreshError> {
    i64::try_from(duration.as_millis()).map_err(|_| SignedKemRefreshError::InvalidLocalClock)
}

fn current_unix_millis() -> Result<i64, SignedKemRefreshError> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| SignedKemRefreshError::InvalidLocalClock)?;
    i64::try_from(duration.as_millis()).map_err(|_| SignedKemRefreshError::InvalidLocalClock)
}

enum AdmissionDecision {
    Allowed,
    Cached(Box<SignedKemRefreshPayload>),
}

struct CachedResponse {
    payload: SignedKemRefreshPayload,
    completed_at: Instant,
}

#[derive(Default)]
struct AdmissionGate {
    seen: HashMap<String, Instant>,
    completed: HashMap<String, CachedResponse>,
    requester_windows: HashMap<String, Vec<Instant>>,
}

fn admission_gate() -> &'static Mutex<AdmissionGate> {
    static GATE: OnceLock<Mutex<AdmissionGate>> = OnceLock::new();
    GATE.get_or_init(|| Mutex::new(AdmissionGate::default()))
}

fn admission_gate_begin(
    request_hash: &str,
    requester_device_id: &str,
    requester_fingerprint: &str,
) -> Result<AdmissionDecision, SignedKemRefreshError> {
    let now = Instant::now();
    let mut gate = admission_gate()
        .lock()
        .map_err(|_| SignedKemRefreshError::Synchronization)?;
    gate.prune(now);
    let replay_key = admission_replay_key(request_hash, requester_device_id, requester_fingerprint);
    if gate.seen.contains_key(&replay_key) {
        if let Some(cached) = gate.completed.get(&replay_key) {
            return Ok(AdmissionDecision::Cached(Box::new(cached.payload.clone())));
        }
        return Err(SignedKemRefreshError::RequestReplay);
    }
    let requester_key = format!(
        "{}|{}",
        requester_device_id.trim().to_ascii_lowercase(),
        requester_fingerprint.trim().to_ascii_lowercase()
    );
    let window = gate.requester_windows.entry(requester_key).or_default();
    if window.len() >= SKR1_RATE_MAXIMUM {
        return Err(SignedKemRefreshError::RequestRateLimited);
    }
    window.push(now);
    gate.seen.insert(replay_key, now);
    gate.trim();
    Ok(AdmissionDecision::Allowed)
}

fn admission_gate_complete(
    request_hash: &str,
    requester_device_id: &str,
    requester_fingerprint: &str,
    payload: SignedKemRefreshPayload,
) -> Result<(), SignedKemRefreshError> {
    let now = Instant::now();
    let mut gate = admission_gate()
        .lock()
        .map_err(|_| SignedKemRefreshError::Synchronization)?;
    gate.prune(now);
    let key = admission_replay_key(request_hash, requester_device_id, requester_fingerprint);
    if gate.seen.contains_key(&key) {
        gate.completed.insert(
            key,
            CachedResponse {
                payload,
                completed_at: now,
            },
        );
        gate.trim();
    }
    Ok(())
}

fn admission_replay_key(
    request_hash: &str,
    requester_device_id: &str,
    requester_fingerprint: &str,
) -> String {
    format!(
        "{}|{}|{}",
        requester_device_id.trim().to_ascii_lowercase(),
        requester_fingerprint.trim().to_ascii_lowercase(),
        request_hash.trim().to_ascii_lowercase()
    )
}

impl AdmissionGate {
    fn prune(&mut self, now: Instant) {
        self.seen
            .retain(|_, seen_at| now.saturating_duration_since(*seen_at) <= SKR1_ADMISSION_TTL);
        self.completed.retain(|_, cached| {
            now.saturating_duration_since(cached.completed_at) <= SKR1_ADMISSION_TTL
        });
        self.requester_windows.retain(|_, samples| {
            samples.retain(|sample| now.saturating_duration_since(*sample) <= SKR1_RATE_WINDOW);
            !samples.is_empty()
        });
    }

    fn trim(&mut self) {
        if self.seen.len() <= SKR1_MAXIMUM_ADMISSION_ENTRIES {
            return;
        }
        let overflow = self.seen.len() - SKR1_MAXIMUM_ADMISSION_ENTRIES;
        let mut oldest = self
            .seen
            .iter()
            .map(|(key, instant)| (key.clone(), *instant))
            .collect::<Vec<_>>();
        oldest.sort_by_key(|(_, instant)| *instant);
        for (key, _) in oldest.into_iter().take(overflow) {
            self.seen.remove(&key);
            self.completed.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn golden_nonce() -> Vec<u8> {
        (0u8..24).collect()
    }

    #[derive(serde::Deserialize)]
    struct Vectors {
        vectors: Vec<Vector>,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Vector {
        name: String,
        request: KemRefreshRequestPayload,
        response: SignedKemRefreshPayload,
        request_hash_hex: String,
        response_hash_hex: String,
        selected_suite_wire_id: Option<u16>,
    }
    fn apple_skr3() -> Vectors {
        serde_json::from_str(include_str!("../../tests/fixtures/skr3-golden.json")).unwrap()
    }

    #[tokio::test]
    async fn desktop_skr3_matches_the_six_apple_negotiation_vectors() {
        let cases = apple_skr3();
        assert_eq!(cases.vectors.len(), 6);
        for vector in cases.vectors {
            let (request, response) = (vector.request, vector.response);
            let now = request.sent_at.unix_millis().unwrap();
            request.validate(now).unwrap();
            assert_eq!(
                request.canonical_hash_hex().unwrap(),
                vector.request_hash_hex,
                "{}",
                vector.name
            );
            let preimage = response.signature_preimage().unwrap();
            assert_eq!(
                sha256_hex(&preimage),
                vector.response_hash_hex,
                "{}",
                vector.name
            );
            assert!(
                verify_with_algorithm(
                    SignatureAlgorithm::MlDsa65,
                    &preimage,
                    &response.signature,
                    &response.protocol_identity_public_key
                )
                .await
                .unwrap()
            );
            let result = verify_signed_kem_refresh_response_at(
                &request,
                &response,
                &response.device_id,
                &response.protocol_identity_fingerprint,
                None,
                now,
            )
            .await;
            if let Some(expected) = vector.selected_suite_wire_id {
                let admitted = result.unwrap();
                let best = [0x0012, 0x0001, 0x0101].into_iter().find(|id| {
                    admitted
                        .kem_public_keys
                        .keys()
                        .any(|key| key.wire_id() == *id)
                });
                assert_eq!(best, Some(expected));
                assert_eq!(
                    preferred_refresh_suite(&admitted.kem_public_keys).map(|s| s.wire_id()),
                    Some(expected)
                );
            } else {
                assert!(
                    matches!(result, Err(SignedKemRefreshError::RequestedKemUnavailable)),
                    "{} must authenticate and decline an empty key set",
                    vector.name
                );
            }
        }
    }

    #[tokio::test]
    async fn negotiation_authenticates_denials_and_rejects_incomplete_or_unsorted_keys() {
        let mut vectors = apple_skr3().vectors;
        for vector in &mut vectors {
            let r = &vector.request;
            let reply = &mut vector.response;
            let now = r.sent_at.unix_millis().unwrap();
            let pin = reply.protocol_identity_fingerprint.clone();
            let mut damaged = reply.clone();
            damaged.signature[0] ^= 1;
            assert!(matches!(
                verify_signed_kem_refresh_response_at(
                    r,
                    &damaged,
                    &reply.device_id,
                    &pin,
                    None,
                    now
                )
                .await,
                Err(SignedKemRefreshError::InvalidSignature)
            ));
            if !reply.kem_public_keys.is_empty() {
                let mut partial = reply.clone();
                partial.kem_public_keys.remove(0);
                assert!(matches!(
                    verify_signed_kem_refresh_response_at(
                        r,
                        &partial,
                        &reply.device_id,
                        &pin,
                        None,
                        now
                    )
                    .await,
                    Err(SignedKemRefreshError::InvalidResponse(
                        "incomplete negotiated key set"
                    ))
                ));
            }
            if reply.permitted_suite_wire_ids.as_ref().unwrap().len() > 1 {
                let before = reply.signature_preimage().unwrap();
                reply.permitted_suite_wire_ids.as_mut().unwrap().reverse();
                // Canonical sorting cannot legitimize a malformed wire array.
                assert_eq!(reply.signature_preimage().unwrap(), before);
                assert!(matches!(
                    verify_signed_kem_refresh_response_at(
                        r,
                        reply,
                        &reply.device_id,
                        &pin,
                        None,
                        now
                    )
                    .await,
                    Err(SignedKemRefreshError::InvalidResponse(_))
                ));
            }
        }
    }

    #[tokio::test]
    async fn legacy_versions_reject_unsigned_extensions_and_v3_requires_canonical_metadata() {
        let (mut request, mut response, pin, _) = signed_response_fixture().await;
        let now = request.sent_at.unix_millis().unwrap();
        response.permitted_suite_wire_ids = Some(request.requested_suite_wire_ids.clone());
        assert!(matches!(
            verify_signed_kem_refresh_response_at(
                &request,
                &response,
                &response.device_id,
                &pin,
                None,
                now
            )
            .await,
            Err(SignedKemRefreshError::InvalidResponse(_))
        ));
        request.os_version = Some("24.04".to_owned());
        assert!(request.validate(now).is_err());
        let vector = apple_skr3().vectors.remove(0).request;
        let now = vector.sent_at.unix_millis().unwrap();
        for value in [
            "",
            " 22.04",
            "Ubuntu=24.04",
            "24\n04",
            "24\u{7f}04",
            &"😀".repeat(129),
        ] {
            let mut malformed = vector.clone();
            malformed.os_version = Some(value.into());
            assert!(malformed.validate(now).is_err());
        }
        let profile = vector.q_periapt_auth_profile.as_ref().unwrap();
        for bad in [
            None,
            Some(profile.replace("/7/", "/07/")),
            Some(profile.replace('1', "A")),
            Some(profile.replace("/7/", "/18446744073709551616/")),
        ] {
            let mut malformed = vector.clone();
            malformed.q_periapt_auth_profile = bad;
            assert!(malformed.validate(now).is_err());
        }
        let mut downgraded = vector.clone();
        downgraded.platform = Some("Ubuntu".to_owned());
        downgraded.os_version = Some("20.04".to_owned());
        assert!(downgraded.validate(now).is_err());
        downgraded.requested_suite_wire_ids = vec![0x0101];
        assert!(downgraded.validate(now).is_err());
        downgraded.q_periapt_auth_profile = None;
        assert!(downgraded.validate(now).is_ok());
    }

    #[test]
    fn apple_android_policy_and_request_golden_vectors_match() {
        let request = KemRefreshRequestPayload {
            platform: None,
            os_version: None,
            q_periapt_auth_profile: None,
            version: 1,
            requester_device_id: "id:android-1".to_string(),
            target_device_id: "id:mac-1".to_string(),
            requester_protocol_identity_fingerprint: Some("a".repeat(64)),
            target_protocol_identity_fingerprint: Some("b".repeat(64)),
            requested_suite_wire_ids: vec![0x0101, 0x0001],
            policy_require_pqc: true,
            policy_allow_classic_fallback: false,
            policy_hash_hex: Some(
                "82dc84c640da0ab35b7711b86cfa38215c840b6f437f2d31a30a961ed17aae5e".to_string(),
            ),
            route_scope: "lan".to_string(),
            bonjour_endpoint_digest: Some("c".repeat(64)),
            nonce: golden_nonce(),
            sent_at: SwiftDateSeconds(721_692_800.125),
        };
        assert_eq!(
            request.expected_policy_hash_hex(),
            "82dc84c640da0ab35b7711b86cfa38215c840b6f437f2d31a30a961ed17aae5e"
        );
        assert_eq!(
            request.canonical_hash_hex().expect("request hash"),
            "ef160c364bf085b77e1d14799283550343cf8844767951d819a87d04f8660428"
        );
    }

    #[tokio::test]
    async fn android_skr2_vector_verifies_and_signed_platform_cannot_be_changed() {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Vector {
            request: KemRefreshRequestPayload,
            response: SignedKemRefreshPayload,
            request_hash_hex: String,
            response_hash_hex: String,
        }
        let vector: Vector =
            serde_json::from_str(include_str!("../../tests/fixtures/skr2-golden.json")).unwrap();
        assert_eq!(
            vector.request.canonical_hash_hex().unwrap(),
            vector.request_hash_hex
        );
        let encoded_request = serde_json::to_value(&vector.request).unwrap();
        assert_eq!(encoded_request["policyRequirePQC"], true);
        assert!(encoded_request.get("policyRequirePqc").is_none());
        let encoded_response = serde_json::to_value(&vector.response).unwrap();
        assert_eq!(encoded_response["policyRequirePQC"], true);
        assert!(encoded_response.get("policyRequirePqc").is_none());
        assert_eq!(
            sha256_hex(&vector.response.signature_preimage().unwrap()),
            vector.response_hash_hex
        );
        let verify_original = verify_signed_kem_refresh_response_at(
            &vector.request,
            &vector.response,
            "mac-1",
            &vector.response.protocol_identity_fingerprint,
            None,
            1_700_000_000_000,
        )
        .await;
        assert!(verify_original.is_ok());
        let mut changed = vector.response.clone();
        changed.os_version = Some("macOS 26.6".to_string());
        let tampered = verify_signed_kem_refresh_response_at(
            &vector.request,
            &changed,
            "mac-1",
            &vector.response.protocol_identity_fingerprint,
            None,
            1_700_000_000_000,
        )
        .await;
        assert!(matches!(
            tampered,
            Err(SignedKemRefreshError::InvalidSignature)
        ));
        let mut missing_platform = vector.response.clone();
        missing_platform.os_version = None;
        let mut downgraded = vector.response.clone();
        downgraded.version = 1;
        let mut duplicated = vector.response.clone();
        duplicated
            .kem_public_keys
            .push(duplicated.kem_public_keys[0].clone());
        for response in [missing_platform, downgraded, duplicated] {
            assert!(
                verify_signed_kem_refresh_response_at(
                    &vector.request,
                    &response,
                    "mac-1",
                    &vector.response.protocol_identity_fingerprint,
                    None,
                    1_700_000_000_000
                )
                .await
                .is_err()
            );
        }
    }

    #[test]
    fn apple_android_signed_response_preimage_golden_vector_matches() {
        let response = SignedKemRefreshPayload {
            permitted_suite_wire_ids: None,
            q_periapt_auth_profile: None,
            version: 1,
            device_id: "id:mac-1".to_string(),
            aliases: vec!["id:mac-1".to_string(), "bonjour:mac@local.".to_string()],
            protocol_signing_algorithm: "Ed25519".to_string(),
            protocol_identity_public_key: vec![0x11; 32],
            protocol_identity_fingerprint:
                "6d2b9f7fa7f28ec0553190b584e04b31b946d0767464c9028284bdb721e4d884".to_string(),
            kem_public_keys: vec![
                KemPublicKeyInfo {
                    suite_wire_id: 0x0101,
                    public_key: vec![0x66; 1_184],
                },
                KemPublicKeyInfo {
                    suite_wire_id: 0x0001,
                    public_key: vec![0x55; 1_216],
                },
            ],
            key_id: "skr-key-1".to_string(),
            generation: 1_700_000_000_125,
            sent_at: SwiftDateSeconds(721_692_800.25),
            expires_at: SwiftDateSeconds(721_693_100.25),
            request_nonce: golden_nonce(),
            request_hash_hex: Some(
                "ef160c364bf085b77e1d14799283550343cf8844767951d819a87d04f8660428".to_string(),
            ),
            policy_require_pqc: true,
            policy_allow_classic_fallback: false,
            route_scope: " LAN ".to_string(),
            bonjour_endpoint_digest: Some("c".repeat(64)),
            platform: None,
            os_version: None,
            signature: vec![0x77; 64],
        };
        assert_eq!(
            sha256_hex(&response.signature_preimage().expect("response preimage")),
            "e5cf02c00119fa5bc7d19335a726fed99807de83dc963fad1be144b8d310b99f"
        );
    }

    #[test]
    fn request_validation_rejects_fallback_legacy_and_delimiter_injection() {
        let now = 1_700_000_000_000;
        let mut request = KemRefreshRequestPayload {
            platform: None,
            os_version: None,
            q_periapt_auth_profile: None,
            version: SKR2_Q_VERSION,
            requester_device_id: "requester-device-0001".to_string(),
            target_device_id: "target-device-0000001".to_string(),
            requester_protocol_identity_fingerprint: Some("a".repeat(64)),
            target_protocol_identity_fingerprint: Some("b".repeat(64)),
            requested_suite_wire_ids: vec![0x0012],
            policy_require_pqc: true,
            policy_allow_classic_fallback: false,
            policy_hash_hex: None,
            route_scope: "lan".to_string(),
            bonjour_endpoint_digest: None,
            nonce: vec![0x44; 24],
            sent_at: SwiftDateSeconds::from_unix_millis(now),
        };
        request.policy_hash_hex = Some(request.expected_policy_hash_hex());
        assert!(request.validate(now).is_ok());

        request.policy_allow_classic_fallback = true;
        request.policy_hash_hex = Some(request.expected_policy_hash_hex());
        assert!(request.validate(now).is_err());
        request.policy_allow_classic_fallback = false;
        request.requested_suite_wire_ids = vec![0x0011];
        request.policy_hash_hex = Some(request.expected_policy_hash_hex());
        assert!(request.validate(now).is_err());
        request.requested_suite_wire_ids = vec![0x0012];
        request.requester_device_id = "requester\npolicyAllowClassicFallback=1".to_string();
        assert!(request.validate(now).is_err());
    }

    #[test]
    fn device_identity_candidates_match_apple_stable_aliases_and_reject_endpoints() {
        assert_eq!(
            device_id_candidates("ID:Device-ABC-0001"),
            vec![
                "ID:Device-ABC-0001".to_string(),
                "device-abc-0001".to_string(),
                "id:device-abc-0001".to_string(),
            ]
        );
        assert_eq!(
            device_id_candidates("recent:Device-ABC-0001"),
            vec![
                "device-abc-0001".to_string(),
                "id:device-abc-0001".to_string(),
                "recent:Device-ABC-0001".to_string(),
                "recent:device-abc-0001".to_string(),
            ]
        );
        for endpoint in [
            "host:device.local",
            "peer:10.0.0.7",
            "bonjour:device.local",
            "10.0.0.7",
            "id:10.0.0.7",
            "fe80::1",
            "fe80::1%4",
            "recent:host:device.local",
        ] {
            assert!(
                device_id_candidates(endpoint).is_empty(),
                "accepted endpoint alias {endpoint}"
            );
        }
    }

    async fn signed_response_fixture() -> (
        KemRefreshRequestPayload,
        SignedKemRefreshPayload,
        String,
        Vec<u8>,
    ) {
        let suite = CryptoSuiteId::MlKem768Aes256GcmMlDsa65;
        let identity = LocalIdentity::generate("target-device-0000001".to_string(), &[suite])
            .expect("test identity");
        let algorithm = identity.primary_signing_algorithm();
        let protocol_public_key = identity
            .signing_public_key(algorithm)
            .expect("protocol public key")
            .to_vec();
        let authority_fingerprint =
            compute_authoritative_public_key_fingerprint(algorithm, &protocol_public_key);
        let now = current_unix_millis().expect("current time");
        let mut request = KemRefreshRequestPayload {
            platform: None,
            os_version: None,
            q_periapt_auth_profile: None,
            version: SKR1_VERSION,
            requester_device_id: "requester-device-0001".to_string(),
            target_device_id: identity.device_id().to_string(),
            requester_protocol_identity_fingerprint: Some("a".repeat(64)),
            target_protocol_identity_fingerprint: Some(authority_fingerprint.clone()),
            requested_suite_wire_ids: vec![suite.wire_id()],
            policy_require_pqc: true,
            policy_allow_classic_fallback: false,
            policy_hash_hex: None,
            route_scope: "lan".to_string(),
            bonjour_endpoint_digest: None,
            nonce: vec![0x42; SKR1_NONCE_BYTES],
            sent_at: SwiftDateSeconds::from_unix_millis(now),
        };
        request.policy_hash_hex = Some(request.expected_policy_hash_hex());
        let kem_public_key = identity
            .key_share_for_suite(suite)
            .expect("KEM public key")
            .public_key;
        let kem_public_keys = vec![KemPublicKeyInfo {
            suite_wire_id: suite.wire_id(),
            public_key: kem_public_key.clone(),
        }];
        let mut response = SignedKemRefreshPayload {
            permitted_suite_wire_ids: None,
            q_periapt_auth_profile: None,
            version: SKR1_VERSION,
            device_id: identity.device_id().to_string(),
            aliases: Vec::new(),
            protocol_signing_algorithm: algorithm.protocol_name().to_string(),
            protocol_identity_public_key: protocol_public_key,
            protocol_identity_fingerprint: authority_fingerprint.clone(),
            key_id: signed_kem_refresh_key_id(&authority_fingerprint, &kem_public_keys),
            kem_public_keys,
            generation: u64::try_from(now).expect("positive generation"),
            sent_at: SwiftDateSeconds::from_unix_millis(now),
            expires_at: SwiftDateSeconds::from_unix_millis(now + 300_000),
            request_nonce: request.nonce.clone(),
            request_hash_hex: Some(request.canonical_hash_hex().expect("request hash")),
            policy_require_pqc: true,
            policy_allow_classic_fallback: false,
            route_scope: "lan".to_string(),
            bonjour_endpoint_digest: None,
            platform: None,
            os_version: None,
            signature: Vec::new(),
        };
        response.signature = signing_crypto_provider(algorithm)
            .expect("signature provider")
            .sign(
                &response.signature_preimage().expect("signature preimage"),
                identity
                    .signing_private_key(algorithm)
                    .expect("protocol private key"),
            )
            .await
            .expect("signature");
        (request, response, authority_fingerprint, kem_public_key)
    }

    #[tokio::test]
    async fn signed_response_verification_binds_pin_request_generation_and_key_bytes() {
        let (request, response, authority_fingerprint, kem_public_key) =
            signed_response_fixture().await;
        let verified = verify_signed_kem_refresh_response(
            &request,
            &response,
            "trusted-target-record",
            &authority_fingerprint,
            None,
        )
        .await
        .expect("valid signed refresh");
        assert_eq!(verified.trust_store_device_id, "trusted-target-record");
        assert_eq!(verified.authority_fingerprint, authority_fingerprint);
        assert_eq!(
            verified
                .kem_public_keys
                .get(&CryptoSuiteId::MlKem768Aes256GcmMlDsa65),
            Some(&kem_public_key)
        );

        let mut tampered_key = response.clone();
        tampered_key.kem_public_keys[0].public_key[0] ^= 1;
        assert!(matches!(
            verify_signed_kem_refresh_response(
                &request,
                &tampered_key,
                "trusted-target-record",
                &authority_fingerprint,
                None,
            )
            .await,
            Err(SignedKemRefreshError::InvalidSignature)
        ));

        assert!(matches!(
            verify_signed_kem_refresh_response(
                &request,
                &response,
                "trusted-target-record",
                &"f".repeat(64),
                None,
            )
            .await,
            Err(SignedKemRefreshError::ResponseAuthorityMismatch)
        ));

        let mut wrong_nonce = response.clone();
        wrong_nonce.request_nonce[0] ^= 1;
        assert!(matches!(
            verify_signed_kem_refresh_response(
                &request,
                &wrong_nonce,
                "trusted-target-record",
                &authority_fingerprint,
                None,
            )
            .await,
            Err(SignedKemRefreshError::InvalidResponse(
                "request nonce does not match"
            ))
        ));

        assert!(matches!(
            verify_signed_kem_refresh_response(
                &request,
                &response,
                "trusted-target-record",
                &authority_fingerprint,
                Some(response.generation + 1),
            )
            .await,
            Err(SignedKemRefreshError::GenerationRollback { .. })
        ));
    }
}
