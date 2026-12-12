//! Product admission and handshake binding for Q-Periapt ABI2.
//!
//! The native ABI wrapper lives in `crypto::qperiapt`. This module owns the
//! SkyBridge product policy: the shared Mac production root, Ubuntu platform
//! admission, append-only trusted-state persistence, capability binding, and
//! the canonical MessageA application context.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

use directories::ProjectDirs;
use serde::Deserialize;
use sha2::{Digest as Sha2Digest, Sha256};
use sha3::Sha3_256;
use thiserror::Error;
use uuid::Uuid;

use super::HandshakePolicy;
use super::messages::{CryptoCapabilities, HANDSHAKE_VERSION};
use super::persistence_lock::{PersistenceLockError, acquire_exclusive_persistence_lock};
use crate::crypto::qperiapt::{
    QPERIAPT_MAX_CONTEXT_SIZE, QPeriaptAbi2Provider, QPeriaptRuntimeError, QPeriaptRuntimeSession,
    QPeriaptSignedPolicyMaterial, install_runtime_session, resolve_signed_policy,
};
use crate::crypto::suite::CryptoSuiteId;
use crate::platform::{local_ubuntu_version, parse_canonical_version_major};

/// Exact KEM capability token used by the mature Mac ABI2 implementation.
pub const QPERIAPT_KEM_CAPABILITY: &str = "Q-Periapt-ABI2-PolicyBound";
/// Exact provider type used on the wire by Apple implementations.
pub const QPERIAPT_PROVIDER_TYPE: &str = "Q-Periapt-ContextBound";

const PRODUCTION_ROOT_RECORD: &[u8] =
    include_bytes!("../../resources/qperiapt-production-trust-root.json");
const PRODUCTION_TRUST_ROOT_IDENTIFIER: &str = "skybridge/qperiapt/production-root/v1";
const PRODUCTION_ROOT_PIN_HEX: &str =
    "98cad7b47b290e8559c9d8fc1985266647830ac1d5168f24a28ad74f04ac75db";
const PRODUCTION_POLICY_DIGEST_HEX: &str =
    "eb583259f4fd8c19ae720e0d92bcc13bad1870e337151f2c1afe180a557111c6";
const MAX_TRUSTED_STATE_TRANSITIONS: usize = 64;
const TRUSTED_STATE_SIZE: usize = 36;
// The pinned ABI2 library requires glibc 2.34. Ubuntu 22.04 ships 2.35.
// This is independent of the GTK runtime. Linux does not need an OS 26
// gate because the KEM is supplied by the admitted native runtime.
const MINIMUM_UBUNTU_MAJOR: u32 = 22;
const MAX_SUPPORTED_SUITES: usize = 8;

static SETTINGS_REQUESTED: AtomicBool = AtomicBool::new(false);
static RUNTIME_ADMITTED: AtomicBool = AtomicBool::new(false);
static TRUSTED_STATE_PROCESS_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProductionRootRecord {
    schema_version: u32,
    generator: String,
    algorithm: String,
    trust_root_identifier: String,
    policy_toml: String,
    policy_version: u32,
    policy_digest_sha256_hex: String,
    detached_signature_hex: String,
    verification_key_hex: String,
    verification_key_sha256_pin_hex: String,
    created_at_unix: u64,
}

struct ProductionMaterial {
    policy_toml: Vec<u8>,
    detached_signature: Vec<u8>,
    verification_key: Vec<u8>,
    verification_key_pin: [u8; 32],
}

impl ProductionMaterial {
    fn as_signed_policy(&self) -> QPeriaptSignedPolicyMaterial<'_> {
        QPeriaptSignedPolicyMaterial {
            policy_toml: &self.policy_toml,
            detached_signature: &self.detached_signature,
            verification_key: &self.verification_key,
            verification_key_sha256_pin: &self.verification_key_pin,
            trust_root_identifier: PRODUCTION_TRUST_ROOT_IDENTIFIER,
        }
    }
}

/// Errors in product policy admission or durable trusted-state handling.
#[derive(Debug, Error)]
pub enum QPeriaptProductError {
    /// The local platform is outside the explicit beta admission matrix.
    #[error("Q-Periapt ABI2 requires Ubuntu 22.04 or newer")]
    UnsupportedPlatform,
    /// Embedded production material is malformed or diverged from the Mac root.
    #[error("Q-Periapt production-root material is invalid: {0}")]
    InvalidProductionMaterial(String),
    /// A remote peer did not present the exact admitted ABI2 capability set.
    #[error("Q-Periapt peer capability is invalid: {0}")]
    InvalidPeerCapability(String),
    /// Native runtime or signed-policy admission failed.
    #[error(transparent)]
    Runtime(#[from] QPeriaptRuntimeError),
    /// The trusted-state storage directory is unavailable.
    #[error("Q-Periapt trusted-state directory is unavailable")]
    NoProjectDirectory,
    /// Durable state I/O failed.
    #[error("Q-Periapt trusted-state I/O failed: {0}")]
    Io(#[from] std::io::Error),
    /// A trusted-state path violated the private regular-file contract.
    #[error("unsafe Q-Periapt trusted-state path {path}: {reason}")]
    UnsafePath {
        /// Path that failed validation.
        path: PathBuf,
        /// Stable failure class.
        reason: &'static str,
    },
    /// Trusted-state permissions expose or permit mutation by another account.
    #[error("unsafe Q-Periapt trusted-state permissions for {path}: {mode:o}")]
    UnsafePermissions {
        /// Path with unsafe permissions.
        path: PathBuf,
        /// Observed Unix mode.
        mode: u32,
    },
    /// The append-only transition chain is malformed, cyclic, or over capacity.
    #[error("Q-Periapt trusted-state chain is invalid: {0}")]
    InvalidTrustedState(&'static str),
    /// Another process committed a different transition after resolution.
    #[error("Q-Periapt trusted state changed concurrently")]
    TrustedStateChangedConcurrently,
    /// Cross-process persistence locking failed.
    #[error("Q-Periapt trusted-state synchronization failed: {0}")]
    Synchronization(String),
}

impl From<PersistenceLockError> for QPeriaptProductError {
    fn from(error: PersistenceLockError) -> Self {
        match error {
            PersistenceLockError::Io(error) => Self::Io(error),
            PersistenceLockError::UnsafePath { path, reason } => Self::UnsafePath { path, reason },
            PersistenceLockError::Poisoned(message) => Self::Synchronization(message),
            PersistenceLockError::UnstablePath(path) => {
                Self::Synchronization(format!("lock path remained unstable: {}", path.display()))
            }
            PersistenceLockError::TimedOut(path) => Self::Synchronization(format!(
                "timed out waiting for persistence lock: {}",
                path.display()
            )),
        }
    }
}

/// Update the persisted-settings preference used by discovery and new handshakes.
pub fn set_qperiapt_settings_requested(requested: bool) {
    SETTINGS_REQUESTED.store(requested, Ordering::Release);
}

/// Whether the user explicitly requested the beta suite.
pub fn qperiapt_is_requested() -> bool {
    qperiapt_is_environment_requested() || SETTINGS_REQUESTED.load(Ordering::Acquire)
}

/// Whether deployment environment explicitly forces the beta for this launch.
pub fn qperiapt_is_environment_requested() -> bool {
    if truthy_environment("SB_ENABLE_QPERIAPT") {
        return true;
    }
    if let Ok(preferred) = std::env::var("SKYBRIDGE_PQC_PREFERRED_SUITE") {
        let normalized = preferred.trim().to_ascii_lowercase();
        if matches!(normalized.as_str(), "q-periapt" | "qperiapt") {
            return true;
        }
    }
    false
}

/// Whether a verified runtime session may be offered by this Ubuntu process.
pub fn qperiapt_is_enabled_for_local_runtime() -> bool {
    qperiapt_is_requested() && qperiapt_runtime_admitted()
}

/// True only after platform, signed policy, and native provider admission.
/// The settings picker uses readiness without turning on the beta.
pub fn qperiapt_runtime_admitted() -> bool {
    local_ubuntu_version().is_some_and(|version| ubuntu_version_is_eligible(&version.version_id))
        && RUNTIME_ADMITTED.load(Ordering::Acquire)
}

/// Only a known ineligible Ubuntu version or the loader's actual file-not-found
/// result permits a retained Q key to stay inactive. No policy error qualifies.
pub(super) fn retain_q_key_inactive() -> bool {
    !qperiapt_is_environment_requested()
        && matches!(crate::crypto::qperiapt::runtime_session(), Ok(None))
        && local_ubuntu_version().is_some_and(|platform| {
            !ubuntu_version_is_eligible(&platform.version_id)
                || crate::crypto::qperiapt::optional_library_was_missing()
        })
}

impl QPeriaptProductError {
    /// The owner may open Settings to change a saved requirement. Explicit
    /// launch requests and admission rejections remain fatal for Q mode.
    pub fn permits_settings_recovery(&self) -> bool {
        matches!(self, Self::UnsupportedPlatform)
            || (matches!(
                self,
                Self::Runtime(QPeriaptRuntimeError::NativeLibraryUnavailable(_))
            ) && crate::crypto::qperiapt::optional_library_was_missing())
    }
}

/// Verify the shared production policy, advance the append-only trusted-state
/// chain, run a native KEM probe, and install the immutable process session.
pub fn prepare_qperiapt_production_runtime()
-> Result<Arc<QPeriaptRuntimeSession>, QPeriaptProductError> {
    let platform = local_ubuntu_version().ok_or(QPeriaptProductError::UnsupportedPlatform)?;
    if !ubuntu_version_is_eligible(&platform.version_id) {
        return Err(QPeriaptProductError::UnsupportedPlatform);
    }
    let material = load_production_material()?;
    let store = QPeriaptTrustedStateStore::production(&material.verification_key_pin)?;
    let previous = store.load()?;
    let session = resolve_signed_policy(material.as_signed_policy(), previous.as_ref())?;
    let next = session.trusted_state();
    if !store.compare_and_swap(previous.as_ref(), &next)? {
        return Err(QPeriaptProductError::TrustedStateChangedConcurrently);
    }
    let session = Arc::new(session);
    QPeriaptAbi2Provider::quick_runtime_probe(Arc::clone(&session))?;
    let installed = install_runtime_session((*session).clone())?;
    RUNTIME_ADMITTED.store(true, Ordering::Release);
    Ok(installed)
}

/// Canonical local platform string advertised in Q-Periapt capabilities.
pub fn qperiapt_local_platform_string() -> Result<String, QPeriaptProductError> {
    let platform = local_ubuntu_version().ok_or(QPeriaptProductError::UnsupportedPlatform)?;
    if !ubuntu_version_is_eligible(&platform.version_id) {
        return Err(QPeriaptProductError::UnsupportedPlatform);
    }
    Ok(format!("Ubuntu {}", platform.version_id))
}

/// Local Ubuntu version identifier for pairing metadata, without applying the
/// Q-Periapt minimum-version gate.
pub fn local_ubuntu_version_id() -> Option<String> {
    local_ubuntu_version().map(|platform| platform.version_id)
}

/// Validate pairing/bootstrap platform metadata before a Q-Periapt public key
/// may enter persistent trust state.
pub fn qperiapt_peer_app_platform_is_eligible(
    platform: Option<&str>,
    os_version: Option<&str>,
) -> bool {
    let (Some(platform), Some(os_version)) = (platform, os_version) else {
        return false;
    };
    let Some(family) = PeerPlatformFamily::from_platform(platform) else {
        return false;
    };
    let os_version = os_version.trim();
    let combined = if os_version
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_digit)
    {
        if family == PeerPlatformFamily::Android {
            return false;
        }
        format!("{} {os_version}", family.capability_name())
    } else {
        os_version.to_string()
    };
    eligible_peer_platform_family(&combined) == Some(family)
}

/// Build the exact Q-Periapt capability overlay for one captured session.
pub fn qperiapt_capabilities(
    session: &QPeriaptRuntimeSession,
    platform_version: String,
) -> CryptoCapabilities {
    CryptoCapabilities {
        supported_kem: vec![QPERIAPT_KEM_CAPABILITY.to_string()],
        supported_signature: vec!["ML-DSA-65".to_string()],
        supported_auth_profiles: vec![session.auth_profile().to_string()],
        supported_aead: vec!["AES-256-GCM".to_string()],
        pqc_available: true,
        platform_version,
        provider_type: QPERIAPT_PROVIDER_TYPE.to_string(),
    }
}

/// Require the peer to present the exact ABI2 suite, policy identity, provider
/// type, AEAD/signature capabilities, and an admitted platform version.
///
/// The mature Mac implementation overlays Q-Periapt onto its existing
/// capability arrays. Membership therefore uses exact wire tokens while
/// allowing those authenticated arrays to retain other advertised algorithms.
pub fn validate_qperiapt_peer_capabilities(
    capabilities: &CryptoCapabilities,
    session: &QPeriaptRuntimeSession,
) -> Result<(), QPeriaptProductError> {
    validate_qperiapt_peer_capabilities_for_auth_profile(capabilities, session.auth_profile())
}

fn validate_qperiapt_peer_capabilities_for_auth_profile(
    capabilities: &CryptoCapabilities,
    auth_profile: &str,
) -> Result<(), QPeriaptProductError> {
    if !capabilities.pqc_available
        || !contains_exact_capability(&capabilities.supported_kem, QPERIAPT_KEM_CAPABILITY)
        || !contains_exact_capability(&capabilities.supported_signature, "ML-DSA-65")
        || !contains_exact_capability(&capabilities.supported_auth_profiles, auth_profile)
        || !contains_exact_capability(&capabilities.supported_aead, "AES-256-GCM")
        || capabilities.provider_type != QPERIAPT_PROVIDER_TYPE
        || !peer_platform_is_eligible(&capabilities.platform_version)
    {
        return Err(QPeriaptProductError::InvalidPeerCapability(
            "peer capability is not bound to the admitted ABI2 policy/platform".to_string(),
        ));
    }
    Ok(())
}

/// Inputs to the canonical pre-KEM MessageA application-context encoder.
pub struct QPeriaptMessageAContext<'a> {
    /// Handshake protocol version.
    pub version: u8,
    /// Selected Q-Periapt suite.
    pub suite: CryptoSuiteId,
    /// Initiator nonce.
    pub client_nonce: &'a [u8; 32],
    /// Exact recipient Q-Periapt public key.
    pub recipient_public_key: &'a [u8],
    /// Authenticated handshake policy.
    pub policy: HandshakePolicy,
    /// Canonical offered-suite order.
    pub offered_suites: &'a [CryptoSuiteId],
    /// Capabilities encoded into MessageA.
    pub capabilities: &'a CryptoCapabilities,
    /// Encoded protocol identity public-key set.
    pub identity_public_key: &'a [u8],
    /// Raw extension TLVs.
    pub extensions_raw: &'a [u8],
}

/// Encode the same application context used by the mature Mac implementation.
pub fn qperiapt_message_a_application_context(
    input: QPeriaptMessageAContext<'_>,
) -> Result<Vec<u8>, QPeriaptProductError> {
    const DOMAIN: &[u8] = b"skybridge/qperiapt/abi2/message-a-kem/v1";
    let qperiapt_suite = CryptoSuiteId::QPeriaptAbi2PolicyBoundAes256GcmMlDsa65;
    if input.version != HANDSHAKE_VERSION || input.suite != qperiapt_suite {
        return Err(QPeriaptProductError::InvalidProductionMaterial(
            "application context received an invalid version or suite".to_string(),
        ));
    }
    if input.recipient_public_key.len() != crate::crypto::qperiapt::QPERIAPT_PUBLIC_KEY_SIZE {
        return Err(QPeriaptProductError::InvalidProductionMaterial(
            "application context received an invalid recipient public key".to_string(),
        ));
    }
    let unique_wire_ids = input
        .offered_suites
        .iter()
        .map(CryptoSuiteId::wire_id)
        .collect::<HashSet<_>>();
    if input.offered_suites.is_empty()
        || input.offered_suites.len() > MAX_SUPPORTED_SUITES
        || !input.offered_suites.contains(&qperiapt_suite)
        || unique_wire_ids.len() != input.offered_suites.len()
        || input
            .offered_suites
            .iter()
            .any(|suite| !suite.is_negotiable())
    {
        return Err(QPeriaptProductError::InvalidProductionMaterial(
            "application context received a non-canonical suite offer".to_string(),
        ));
    }

    let mut suites = Vec::with_capacity(input.offered_suites.len() * 2);
    for suite in input.offered_suites {
        suites.extend_from_slice(&suite.wire_id().to_be_bytes());
    }
    let policy = input.policy.encode_bytes();
    let capabilities = input.capabilities.deterministic_encode();
    let mut context = Vec::new();
    append_u32_be_field(DOMAIN, &mut context)?;
    context.push(input.version);
    context.extend_from_slice(&input.suite.wire_id().to_be_bytes());
    append_u32_be_field(input.client_nonce, &mut context)?;
    append_u32_be_field(&policy, &mut context)?;
    append_u32_be_field(&suites, &mut context)?;
    append_u32_be_field(&capabilities, &mut context)?;
    append_u32_be_field(input.identity_public_key, &mut context)?;
    append_u32_be_field(input.extensions_raw, &mut context)?;
    append_u32_be_field(input.recipient_public_key, &mut context)?;
    if context.is_empty() || context.len() > QPERIAPT_MAX_CONTEXT_SIZE {
        return Err(QPeriaptProductError::InvalidProductionMaterial(
            "application context exceeds the ABI limit".to_string(),
        ));
    }
    Ok(context)
}

fn append_u32_be_field(field: &[u8], output: &mut Vec<u8>) -> Result<(), QPeriaptProductError> {
    let length = u32::try_from(field.len()).map_err(|_| {
        QPeriaptProductError::InvalidProductionMaterial(
            "application-context field exceeds u32".to_string(),
        )
    })?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(field);
    Ok(())
}

fn load_production_material() -> Result<ProductionMaterial, QPeriaptProductError> {
    let record: ProductionRootRecord = serde_json::from_slice(PRODUCTION_ROOT_RECORD)
        .map_err(|error| QPeriaptProductError::InvalidProductionMaterial(error.to_string()))?;
    if record.schema_version != 1
        || record.generator != "qperiapt-policy-ceremony 1.0.0"
        || record.algorithm != "ML-DSA-65"
        || record.trust_root_identifier != PRODUCTION_TRUST_ROOT_IDENTIFIER
        || record.policy_version != 1
        || record.policy_digest_sha256_hex != PRODUCTION_POLICY_DIGEST_HEX
        || record.verification_key_sha256_pin_hex != PRODUCTION_ROOT_PIN_HEX
        || record.created_at_unix == 0
    {
        return Err(QPeriaptProductError::InvalidProductionMaterial(
            "record metadata does not match the compiled production root".to_string(),
        ));
    }
    let actual_policy_digest = Sha3_256::digest(record.policy_toml.as_bytes());
    if hex::encode(actual_policy_digest) != PRODUCTION_POLICY_DIGEST_HEX {
        return Err(QPeriaptProductError::InvalidProductionMaterial(
            "exact policy bytes do not match the compiled policy digest".to_string(),
        ));
    }
    let detached_signature =
        decode_hex_field("detached signature", &record.detached_signature_hex)?;
    let verification_key = decode_hex_field("verification key", &record.verification_key_hex)?;
    let verification_key_pin: [u8; 32] = decode_hex_field(
        "verification-key pin",
        &record.verification_key_sha256_pin_hex,
    )?
    .try_into()
    .map_err(|_| {
        QPeriaptProductError::InvalidProductionMaterial(
            "verification-key pin is not 32 bytes".to_string(),
        )
    })?;
    let actual_pin: [u8; 32] = Sha256::digest(&verification_key).into();
    if actual_pin != verification_key_pin {
        return Err(QPeriaptProductError::InvalidProductionMaterial(
            "verification key does not match the independent compiled pin".to_string(),
        ));
    }
    Ok(ProductionMaterial {
        policy_toml: record.policy_toml.into_bytes(),
        detached_signature,
        verification_key,
        verification_key_pin,
    })
}

fn decode_hex_field(label: &str, encoded: &str) -> Result<Vec<u8>, QPeriaptProductError> {
    hex::decode(encoded).map_err(|error| {
        QPeriaptProductError::InvalidProductionMaterial(format!(
            "{label} is not canonical hexadecimal: {error}"
        ))
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeerPlatformFamily {
    Ios,
    Macos,
    Android,
    Ubuntu,
    Windows,
}

impl PeerPlatformFamily {
    fn from_platform(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "ios" | "ipados" => Some(Self::Ios),
            "macos" | "mac os" => Some(Self::Macos),
            "android" => Some(Self::Android),
            "ubuntu" => Some(Self::Ubuntu),
            "windows" => Some(Self::Windows),
            _ => None,
        }
    }

    fn capability_name(self) -> &'static str {
        match self {
            Self::Ios => "iOS",
            Self::Macos => "macOS",
            Self::Android => "Android",
            Self::Ubuntu => "Ubuntu",
            Self::Windows => "Windows",
        }
    }
}

fn peer_platform_is_eligible(value: &str) -> bool {
    eligible_peer_platform_family(value).is_some()
}

fn eligible_peer_platform_family(value: &str) -> Option<PeerPlatformFamily> {
    if value.is_empty() || !value.is_ascii() {
        return None;
    }
    let lower = value.to_ascii_lowercase();
    let mut words = lower
        .split(|character: char| character.is_ascii_whitespace() || character == '\u{000B}')
        .filter(|word| !word.is_empty());
    let first = words.next()?;
    let family = if first == "mac" {
        if words.next()? != "os" {
            return None;
        }
        PeerPlatformFamily::Macos
    } else {
        PeerPlatformFamily::from_platform(first)?
    };
    let version = words.next()?;
    let eligible = match family {
        PeerPlatformFamily::Ios | PeerPlatformFamily::Macos => {
            words.next().is_none()
                && parse_canonical_version_major(version).is_some_and(|major| major >= 26)
        }
        PeerPlatformFamily::Ubuntu => words.next().is_none() && ubuntu_version_is_eligible(version),
        PeerPlatformFamily::Windows => {
            words.next().is_none() && windows_version_is_eligible(version)
        }
        PeerPlatformFamily::Android => {
            let remainder: Vec<_> = words.take(5).collect();
            if remainder.is_empty() || remainder.len() > 4 {
                return None;
            }
            let clause = remainder.join(" ");
            let api_clause = if let Some(parenthesized) = clause
                .strip_prefix('(')
                .and_then(|value| value.strip_suffix(')'))
            {
                parenthesized.trim()
            } else {
                &clause
            };
            parse_canonical_version_major(version).is_some_and(|major| major >= 16)
                && parse_exact_api_clause(api_clause).is_some_and(|api| api >= 36)
        }
    };
    eligible.then_some(family)
}

fn ubuntu_version_is_eligible(value: &str) -> bool {
    let components: Vec<_> = value.splitn(4, '.').collect();
    if !(2..=3).contains(&components.len()) || components[1].len() != 2 {
        return false;
    }
    let Some(major) = platform_component(components[0], 3, false) else {
        return false;
    };
    let Some(month) = platform_component(components[1], 2, true) else {
        return false;
    };
    (1..=12).contains(&month)
        && (major > MINIMUM_UBUNTU_MAJOR || (major == MINIMUM_UBUNTU_MAJOR && month >= 4))
        && (components.len() == 2 || platform_component(components[2], 3, false).is_some())
}

fn windows_version_is_eligible(value: &str) -> bool {
    let components: Vec<_> = value.splitn(4, '.').collect();
    if components.len() != 3 || components[0] != "10" || components[1] != "0" {
        return false;
    }
    platform_component(components[2], 10, false)
        .is_some_and(|build| (22_621..=i32::MAX as u32).contains(&build))
}

fn platform_component(
    value: &str,
    maximum_digits: usize,
    allows_leading_zeroes: bool,
) -> Option<u32> {
    if value.is_empty()
        || value.len() > maximum_digits
        || !value.bytes().all(|byte| byte.is_ascii_digit())
        || (!allows_leading_zeroes && value.len() > 1 && value.starts_with('0'))
    {
        return None;
    }
    value.parse().ok()
}

fn parse_exact_api_clause(value: &str) -> Option<u32> {
    let digits = value.strip_prefix("api")?.trim();
    if digits.is_empty() || digits.len() > 3 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

fn contains_exact_capability(values: &[String], expected: &str) -> bool {
    values.iter().any(|value| value == expected)
}

fn truthy_environment(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_ascii_lowercase())
        .is_some_and(|value| matches!(value.as_str(), "1" | "true" | "yes" | "on"))
}

struct TrustedStateSnapshot {
    state: Option<[u8; TRUSTED_STATE_SIZE]>,
    transition_count: usize,
    visited_digests: HashSet<[u8; 32]>,
}

struct QPeriaptTrustedStateStore {
    root: PathBuf,
}

impl QPeriaptTrustedStateStore {
    fn production(root_fingerprint: &[u8; 32]) -> Result<Self, QPeriaptProductError> {
        let project = ProjectDirs::from("com", "SkyBridge", "Compass")
            .ok_or(QPeriaptProductError::NoProjectDirectory)?;
        let root = project
            .data_dir()
            .join("qperiapt-trusted-state-v1")
            .join(hex::encode(root_fingerprint));
        Ok(Self { root })
    }

    fn load(&self) -> Result<Option<[u8; TRUSTED_STATE_SIZE]>, QPeriaptProductError> {
        self.with_lock(|| Ok(self.snapshot_unlocked()?.state))
    }

    fn compare_and_swap(
        &self,
        expected: Option<&[u8; TRUSTED_STATE_SIZE]>,
        new_state: &[u8; TRUSTED_STATE_SIZE],
    ) -> Result<bool, QPeriaptProductError> {
        self.with_lock(|| {
            let snapshot = self.snapshot_unlocked()?;
            if snapshot.state.as_ref() != expected {
                return Ok(false);
            }
            if snapshot.state.as_ref() == Some(new_state) {
                return Ok(true);
            }
            let new_digest: [u8; 32] = Sha256::digest(new_state).into();
            if snapshot.visited_digests.contains(&new_digest) {
                return Err(QPeriaptProductError::InvalidTrustedState(
                    "transition would create a cycle",
                ));
            }
            if snapshot.transition_count >= MAX_TRUSTED_STATE_TRANSITIONS {
                return Err(QPeriaptProductError::InvalidTrustedState(
                    "transition limit exceeded",
                ));
            }
            let destination = self.transition_path(expected);
            if load_transition(&destination)?.is_some() {
                return Ok(false);
            }
            self.publish_transition(&destination, new_state)?;
            Ok(true)
        })
    }

    fn with_lock<T>(
        &self,
        operation: impl FnOnce() -> Result<T, QPeriaptProductError>,
    ) -> Result<T, QPeriaptProductError> {
        ensure_private_directory(&self.root)?;
        let lock_target = self.root.join("trusted-state");
        let _lock = acquire_exclusive_persistence_lock(&lock_target, &TRUSTED_STATE_PROCESS_LOCK)?;
        operation()
    }

    fn snapshot_unlocked(&self) -> Result<TrustedStateSnapshot, QPeriaptProductError> {
        let mut state = None;
        let mut visited_digests = HashSet::new();
        for transition_count in 0..MAX_TRUSTED_STATE_TRANSITIONS {
            let path = self.transition_path(state.as_ref());
            let Some(next_state) = load_transition(&path)? else {
                return Ok(TrustedStateSnapshot {
                    state,
                    transition_count,
                    visited_digests,
                });
            };
            let digest: [u8; 32] = Sha256::digest(next_state).into();
            if !visited_digests.insert(digest) {
                return Err(QPeriaptProductError::InvalidTrustedState(
                    "transition chain contains a cycle",
                ));
            }
            state = Some(next_state);
        }
        if load_transition(&self.transition_path(state.as_ref()))?.is_some() {
            return Err(QPeriaptProductError::InvalidTrustedState(
                "transition limit exceeded",
            ));
        }
        Ok(TrustedStateSnapshot {
            state,
            transition_count: MAX_TRUSTED_STATE_TRANSITIONS,
            visited_digests,
        })
    }

    fn transition_path(&self, expected: Option<&[u8; TRUSTED_STATE_SIZE]>) -> PathBuf {
        let expected_digest = Sha256::digest(expected.map_or(&[][..], |state| state.as_slice()));
        self.root
            .join(format!("{}.state", hex::encode(expected_digest)))
    }

    fn publish_transition(
        &self,
        destination: &Path,
        state: &[u8; TRUSTED_STATE_SIZE],
    ) -> Result<(), QPeriaptProductError> {
        let temporary = self.root.join(format!(".{}.tmp", Uuid::new_v4()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&temporary)?;
        let transaction = (|| -> Result<(), QPeriaptProductError> {
            file.write_all(state)?;
            file.sync_all()?;
            drop(file);
            if load_transition(destination)?.is_some() {
                return Err(QPeriaptProductError::TrustedStateChangedConcurrently);
            }
            fs::rename(&temporary, destination)?;
            File::open(&self.root)?.sync_all()?;
            Ok(())
        })();
        if let Err(error) = transaction {
            match fs::remove_file(&temporary) {
                Ok(()) => {}
                Err(cleanup) if cleanup.kind() == std::io::ErrorKind::NotFound => {}
                Err(cleanup) => {
                    return Err(QPeriaptProductError::Synchronization(format!(
                        "transition failed ({error}); temporary cleanup failed ({cleanup})"
                    )));
                }
            }
            return Err(error);
        }
        Ok(())
    }
}

fn ensure_private_directory(path: &Path) -> Result<(), QPeriaptProductError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => validate_private_directory(path, &metadata),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            builder.mode(0o700);
            builder.create(path)?;
            let metadata = fs::symlink_metadata(path)?;
            validate_private_directory(path, &metadata)
        }
        Err(error) => Err(error.into()),
    }
}

fn validate_private_directory(
    path: &Path,
    metadata: &fs::Metadata,
) -> Result<(), QPeriaptProductError> {
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(QPeriaptProductError::UnsafePath {
            path: path.to_path_buf(),
            reason: "trusted-state parent must be a real directory",
        });
    }
    #[cfg(unix)]
    {
        let mode = metadata.permissions().mode() & 0o777;
        if mode != 0o700 {
            return Err(QPeriaptProductError::UnsafePermissions {
                path: path.to_path_buf(),
                mode,
            });
        }
        if metadata.uid() != unsafe { libc::geteuid() } {
            return Err(QPeriaptProductError::UnsafePath {
                path: path.to_path_buf(),
                reason: "trusted-state directory is not owned by the current user",
            });
        }
    }
    Ok(())
}

fn load_transition(path: &Path) -> Result<Option<[u8; TRUSTED_STATE_SIZE]>, QPeriaptProductError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(QPeriaptProductError::UnsafePath {
            path: path.to_path_buf(),
            reason: "trusted-state transition must be a regular non-symlink file",
        });
    }
    #[cfg(unix)]
    {
        let mode = metadata.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(QPeriaptProductError::UnsafePermissions {
                path: path.to_path_buf(),
                mode,
            });
        }
        if metadata.nlink() != 1 || metadata.uid() != unsafe { libc::geteuid() } {
            return Err(QPeriaptProductError::UnsafePath {
                path: path.to_path_buf(),
                reason: "trusted-state transition has an unsafe owner or link count",
            });
        }
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW);
    let mut file = options.open(path)?;
    let opened = file.metadata()?;
    #[cfg(unix)]
    if metadata.dev() != opened.dev() || metadata.ino() != opened.ino() {
        return Err(QPeriaptProductError::UnsafePath {
            path: path.to_path_buf(),
            reason: "trusted-state transition changed while it was being opened",
        });
    }
    if opened.len() != TRUSTED_STATE_SIZE as u64 {
        return Err(QPeriaptProductError::InvalidTrustedState(
            "transition length is not 36 bytes",
        ));
    }
    let mut state = [0u8; TRUSTED_STATE_SIZE];
    file.read_exact(&mut state)?;
    let mut trailing = [0u8; 1];
    if file.read(&mut trailing)? != 0 {
        return Err(QPeriaptProductError::InvalidTrustedState(
            "transition contains trailing bytes",
        ));
    }
    Ok(Some(state))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PeerPlatformContract {
        schema_version: u32,
        native_admission_required: bool,
        handshake: Vec<HandshakePlatformCase>,
        app: Vec<AppPlatformCase>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct HandshakePlatformCase {
        version: Option<String>,
        eligible: bool,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AppPlatformCase {
        platform: Option<String>,
        os_version: Option<String>,
        eligible: bool,
    }

    #[test]
    fn peer_platforms_match_cross_platform_contract() {
        let contract: PeerPlatformContract = serde_json::from_str(include_str!(
            "../../tests/fixtures/qperiapt-peer-platform-contract.json"
        ))
        .expect("valid peer-platform contract");
        assert_eq!(contract.schema_version, 1);
        assert!(contract.native_admission_required);
        assert_eq!(contract.handshake.len(), 74);
        assert_eq!(contract.app.len(), 35);
        for case in contract.handshake {
            assert_eq!(
                case.version
                    .as_deref()
                    .is_some_and(peer_platform_is_eligible),
                case.eligible,
                "handshake platform: {:?}",
                case.version
            );
        }
        for case in contract.app {
            assert_eq!(
                qperiapt_peer_app_platform_is_eligible(
                    case.platform.as_deref(),
                    case.os_version.as_deref()
                ),
                case.eligible,
                "app platform: {:?}; version: {:?}",
                case.platform,
                case.os_version
            );
        }
    }

    #[test]
    fn admitted_native_platform_does_not_bypass_authenticated_q_capabilities() {
        let auth_profile = "q-periapt-abi2-policy-v1/exact-reviewed-policy";
        for platform in [
            "Windows 10.0.22621",
            "Ubuntu 22.04",
            "Ubuntu 24.04",
            "iPadOS 27.0.1",
        ] {
            let valid = CryptoCapabilities {
                supported_kem: vec![QPERIAPT_KEM_CAPABILITY.to_string()],
                supported_signature: vec!["ML-DSA-65".to_string()],
                supported_auth_profiles: vec![auth_profile.to_string()],
                supported_aead: vec!["AES-256-GCM".to_string()],
                pqc_available: true,
                platform_version: platform.to_string(),
                provider_type: QPERIAPT_PROVIDER_TYPE.to_string(),
            };
            validate_qperiapt_peer_capabilities_for_auth_profile(&valid, auth_profile)
                .expect("exact authenticated capability");
            let mut wrong_policy = valid.clone();
            wrong_policy.supported_auth_profiles = vec!["another-policy".to_string()];
            let mut wrong_suite = valid.clone();
            wrong_suite.supported_kem = vec!["Q-Periapt-ContextBound".to_string()];
            let mut wrong_signature = valid.clone();
            wrong_signature.supported_signature = vec!["ML-DSA-87".to_string()];
            let mut wrong_aead = valid.clone();
            wrong_aead.supported_aead = vec!["ChaCha20-Poly1305".to_string()];
            let mut wrong_provider = valid.clone();
            wrong_provider.provider_type = "windows-dotnet-pqc".to_string();
            let mut unavailable = valid;
            unavailable.pqc_available = false;
            for invalid in [
                wrong_policy,
                wrong_suite,
                wrong_signature,
                wrong_aead,
                wrong_provider,
                unavailable,
            ] {
                assert!(matches!(
                    validate_qperiapt_peer_capabilities_for_auth_profile(&invalid, auth_profile),
                    Err(QPeriaptProductError::InvalidPeerCapability(_))
                ));
            }
        }
    }
    use crate::p2p::CryptoTier;

    #[test]
    fn embedded_record_is_byte_identical_to_the_admitted_mac_root() {
        let material = load_production_material().expect("production material");
        assert_eq!(material.detached_signature.len(), 3_309);
        assert_eq!(material.verification_key.len(), 1_952);
        assert_eq!(
            hex::encode(material.verification_key_pin),
            PRODUCTION_ROOT_PIN_HEX
        );
    }

    #[test]
    fn application_context_matches_mac_cross_platform_golden_digest() {
        let nonce = [0x11; 32];
        let recipient_public_key = vec![0x22; crate::crypto::qperiapt::QPERIAPT_PUBLIC_KEY_SIZE];
        let capabilities = CryptoCapabilities {
            supported_kem: vec![QPERIAPT_KEM_CAPABILITY.to_string()],
            supported_signature: vec!["ML-DSA-65".to_string()],
            supported_auth_profiles: vec!["q-periapt-abi2-policy-v1/2/test-digest".to_string()],
            supported_aead: vec!["AES-256-GCM".to_string()],
            pqc_available: true,
            platform_version: "macOS 26.0".to_string(),
            provider_type: QPERIAPT_PROVIDER_TYPE.to_string(),
        };
        let identity = vec![0x33; 1_952];
        let suites = [
            CryptoSuiteId::QPeriaptAbi2PolicyBoundAes256GcmMlDsa65,
            CryptoSuiteId::MlKem768Aes256GcmMlDsa65,
        ];
        let context = qperiapt_message_a_application_context(QPeriaptMessageAContext {
            version: HANDSHAKE_VERSION,
            suite: suites[0],
            client_nonce: &nonce,
            recipient_public_key: &recipient_public_key,
            policy: HandshakePolicy {
                require_pqc: true,
                allow_classic_fallback: false,
                minimum_tier: CryptoTier::QPeriaptPqc,
                require_secure_enclave_pop: false,
            },
            offered_suites: &suites,
            capabilities: &capabilities,
            identity_public_key: &identity,
            extensions_raw: &[0x01, 0x02, 0x03],
        })
        .expect("canonical context");
        assert_eq!(
            hex::encode(Sha256::digest(context)),
            "9cdf97efe7d030b4f96cbbbd01f4f7681a3b2991e00159c361105a61948cc14f"
        );
    }

    #[test]
    fn peer_platform_policy_is_explicit_and_fail_closed() {
        for accepted in [
            "macOS 26.0",
            "iOS 26.1",
            "Android 16 API36",
            "Android 16 (API36)",
            "Android 16 (API 36)",
            "Ubuntu 22.04",
            "Ubuntu 23.10",
            "Ubuntu 24.04",
            "Windows 10.0.22621",
        ] {
            assert!(peer_platform_is_eligible(accepted), "{accepted}");
        }
        for rejected in [
            "macOS 25.9",
            "iOS 25",
            "Android 16",
            "Android 15 API36",
            "Android 16 API35",
            "Ubuntu 20.04",
            "Ubuntu 22.03",
            "Windows 10.0.19044",
            "Windows 10.0.22620",
            "Ubuntu 24.04 suffix",
            "Windows 11",
            "linux-1.0.0",
            "",
        ] {
            assert!(!peer_platform_is_eligible(rejected), "{rejected}");
        }
    }

    #[test]
    fn peer_capabilities_accept_the_mac_overlay_and_require_exact_q_identity() {
        let auth_profile = "q-periapt-abi2-policy-v1/root/id/1/digest";
        let mut capabilities = CryptoCapabilities {
            supported_kem: vec![QPERIAPT_KEM_CAPABILITY.to_string()],
            supported_signature: vec!["ML-DSA-65".to_string()],
            supported_auth_profiles: vec![auth_profile.to_string()],
            supported_aead: vec!["AES-256-GCM".to_string()],
            pqc_available: true,
            platform_version: "Ubuntu 24.04".to_string(),
            provider_type: QPERIAPT_PROVIDER_TYPE.to_string(),
        };
        validate_qperiapt_peer_capabilities_for_auth_profile(&capabilities, auth_profile)
            .expect("exact capability identity");

        capabilities.supported_kem = vec!["qperiaptabi2policybound".to_string()];
        assert!(matches!(
            validate_qperiapt_peer_capabilities_for_auth_profile(&capabilities, auth_profile),
            Err(QPeriaptProductError::InvalidPeerCapability(_))
        ));

        capabilities.supported_kem = vec![
            QPERIAPT_KEM_CAPABILITY.to_string(),
            "ML-KEM-768".to_string(),
            "X25519".to_string(),
        ];
        capabilities.supported_signature = vec!["ML-DSA-65".to_string(), "P-256".to_string()];
        capabilities.supported_auth_profiles = vec![
            auth_profile.to_string(),
            "Hybrid-PQC".to_string(),
            "PQC".to_string(),
            "Classic".to_string(),
        ];
        capabilities.supported_aead =
            vec!["AES-256-GCM".to_string(), "ChaCha20-Poly1305".to_string()];
        validate_qperiapt_peer_capabilities_for_auth_profile(&capabilities, auth_profile)
            .expect("Mac capability overlay");

        capabilities.supported_auth_profiles = vec!["qperiapt-policy-alias".to_string()];
        assert!(matches!(
            validate_qperiapt_peer_capabilities_for_auth_profile(&capabilities, auth_profile),
            Err(QPeriaptProductError::InvalidPeerCapability(_))
        ));
    }

    #[test]
    fn append_only_store_is_idempotent_and_rejects_cycles() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let root = directory.path().join("state");
        let store = QPeriaptTrustedStateStore { root };
        let first = [0x11; TRUSTED_STATE_SIZE];
        let second = [0x22; TRUSTED_STATE_SIZE];
        assert_eq!(store.load().expect("empty store"), None);
        assert!(store.compare_and_swap(None, &first).expect("first CAS"));
        assert_eq!(store.load().expect("first state"), Some(first));
        assert!(
            store
                .compare_and_swap(Some(&first), &first)
                .expect("idempotent CAS")
        );
        assert!(
            store
                .compare_and_swap(Some(&first), &second)
                .expect("second CAS")
        );
        assert_eq!(store.load().expect("second state"), Some(second));
        assert!(matches!(
            store.compare_and_swap(Some(&second), &first),
            Err(QPeriaptProductError::InvalidTrustedState(
                "transition would create a cycle"
            ))
        ));
    }
}
