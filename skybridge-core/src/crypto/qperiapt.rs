//! Q-Periapt ABI2 policy-bound runtime.
//!
//! This module is the only Rust boundary around the published Q-Periapt C ABI.
//! It verifies signed policy material before constructing an immutable runtime
//! session, serializes native operations, and exposes the application-context
//! bound KEM through the crate's existing [`super::kem::KemProvider`] contract.

use std::ffi::{CStr, c_char};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

#[cfg(target_os = "linux")]
use std::fs::{File, OpenOptions};
#[cfg(target_os = "linux")]
use std::io::{Read, Seek};
#[cfg(target_os = "linux")]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};

use super::kem::{EncapsulatedKey, KemAlgorithm, KemError, KemProvider};

const Q_PERIAPT_ABI_VERSION: u32 = 2;
const Q_PERIAPT_MAX_SIGNED_POLICY_BYTES: usize = 65_536;
const Q_PERIAPT_MAX_APPLICATION_CONTEXT_BYTES: usize = 65_536;
const Q_PERIAPT_OK: i32 = 0;
const Q_PERIAPT_PROFILE_CONTEXT_BOUND: u8 = 2;
const Q_PERIAPT_POLICY_DECISION_VERSION: u8 = 1;
const Q_PERIAPT_TRUSTED_POLICY_STATE_LEN: usize = 36;
const Q_PERIAPT_POLICY_DECISION_LEN: usize = 40;
const Q_PERIAPT_SUITE_MLKEM768_X25519: u8 = 1;
const Q_PERIAPT_KEY_FORMAT_EXPANDED: u8 = 1;
const Q_PERIAPT_MLKEM768_SK_LEN: usize = 2_400;
const Q_PERIAPT_MLKEM768_PK_LEN: usize = 1_184;
const Q_PERIAPT_MLKEM768_CT_LEN: usize = 1_088;
const Q_PERIAPT_X25519_LEN: usize = 32;
const Q_PERIAPT_SECRET_LEN: usize = 32;

/// Q-Periapt ABI2 public-key length: ML-KEM-768 public key plus X25519 public key.
pub const QPERIAPT_PUBLIC_KEY_SIZE: usize = Q_PERIAPT_MLKEM768_PK_LEN + Q_PERIAPT_X25519_LEN;
/// Q-Periapt ABI2 private-key blob length used by SkyBridge.
pub const QPERIAPT_PRIVATE_KEY_SIZE: usize = Q_PERIAPT_MLKEM768_SK_LEN
    + Q_PERIAPT_X25519_LEN
    + Q_PERIAPT_MLKEM768_PK_LEN
    + Q_PERIAPT_X25519_LEN;
/// Q-Periapt ABI2 ciphertext length: ML-KEM-768 ciphertext plus X25519 share.
pub const QPERIAPT_CIPHERTEXT_SIZE: usize = Q_PERIAPT_MLKEM768_CT_LEN + Q_PERIAPT_X25519_LEN;
/// Q-Periapt ABI2 shared-secret length.
pub const QPERIAPT_SHARED_SECRET_SIZE: usize = Q_PERIAPT_SECRET_LEN;
/// Maximum application-context length accepted by the published ABI.
pub const QPERIAPT_MAX_CONTEXT_SIZE: usize = Q_PERIAPT_MAX_APPLICATION_CONTEXT_BYTES;

const EXPECTED_RUNTIME_VERSION: &str = "0.2.0";
const EXPECTED_FIXED_SUITE_ID: &[u8] = b"ML-KEM-768+X25519";
const POLICY_SIGNATURE_SIZE: usize = 3_309;
const POLICY_VERIFICATION_KEY_SIZE: usize = 1_952;
const QPERIAPT_RUNTIME_PROBE_CONTEXT: &[u8] = b"skybridge/qperiapt/abi2/runtime-probe/v1";

static NATIVE_OPERATION_LOCK: Mutex<()> = Mutex::new(());
static RUNTIME_SESSION_REGISTRY: OnceLock<RwLock<Option<Arc<QPeriaptRuntimeSession>>>> =
    OnceLock::new();
static NATIVE_API: OnceLock<Result<Arc<QPeriaptNativeApi>, LibraryFailure>> = OnceLock::new();

enum LibraryFailure {
    #[cfg(target_os = "linux")]
    Missing(String),
    Rejected(String),
}

// Consult the original loader result. A later file deletion must not turn
// a rejected signature, unsafe path or ABI error into an optional absence.
pub(crate) fn optional_library_was_missing() -> bool {
    #[cfg(target_os = "linux")]
    return matches!(NATIVE_API.get(), Some(Err(LibraryFailure::Missing(_))));
    #[cfg(not(target_os = "linux"))]
    false
}

type AbiVersionFn = unsafe extern "C" fn() -> u32;
type VersionFn = unsafe extern "C" fn() -> *const c_char;
type FixedSuiteIdFn = unsafe extern "C" fn() -> *const c_char;
type FixedSuiteIdLenFn = unsafe extern "C" fn() -> usize;
type StatusNameFn = unsafe extern "C" fn(i32) -> *const c_char;
type DecisionFromSignedPolicyFn = unsafe extern "C" fn(
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
    usize,
    *mut u8,
    usize,
) -> i32;
type GenerateKeypairFn = unsafe extern "C" fn(
    *const u8,
    usize,
    *mut u8,
    usize,
    *mut u8,
    usize,
    *mut u8,
    usize,
    *mut u8,
    usize,
) -> i32;
type EncapsulateFn = unsafe extern "C" fn(
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
    usize,
    *mut u8,
    usize,
    *mut u8,
    usize,
    *mut u8,
    usize,
) -> i32;
type DecapsulateFn = unsafe extern "C" fn(
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
    usize,
    *mut u8,
    usize,
) -> i32;

struct QPeriaptNativeApi {
    abi_version: AbiVersionFn,
    version: VersionFn,
    fixed_suite_id: FixedSuiteIdFn,
    fixed_suite_id_len: FixedSuiteIdLenFn,
    status_name: StatusNameFn,
    decision_from_signed_policy: DecisionFromSignedPolicyFn,
    generate_keypair: GenerateKeypairFn,
    encapsulate: EncapsulateFn,
    decapsulate: DecapsulateFn,
    #[cfg(target_os = "linux")]
    _library: libloading::Library,
    #[cfg(target_os = "linux")]
    _opened_file: File,
}

fn native_api() -> Result<Arc<QPeriaptNativeApi>, QPeriaptRuntimeError> {
    let loaded = NATIVE_API.get_or_init(|| load_native_api().map(Arc::new));
    loaded.as_ref().map(Arc::clone).map_err(|failure| {
        let reason = match failure {
            #[cfg(target_os = "linux")]
            LibraryFailure::Missing(message) => message,
            LibraryFailure::Rejected(message) => message,
        };
        QPeriaptRuntimeError::NativeLibraryUnavailable(reason.clone())
    })
}

#[cfg(not(target_os = "linux"))]
fn load_native_api() -> Result<QPeriaptNativeApi, LibraryFailure> {
    Err(LibraryFailure::Rejected(
        "Q-Periapt ABI2 is available only in the Ubuntu/Linux product runtime".to_string(),
    ))
}

#[cfg(target_os = "linux")]
fn load_native_api() -> Result<QPeriaptNativeApi, LibraryFailure> {
    let path = qperiapt_library_path().map_err(LibraryFailure::Rejected)?;
    let metadata = inspect_optional_library(&path)?;
    load_inspected_api(&path, metadata).map_err(LibraryFailure::Rejected)
}

#[cfg(target_os = "linux")]
fn inspect_optional_library(path: &Path) -> Result<std::fs::Metadata, LibraryFailure> {
    std::fs::symlink_metadata(path).map_err(|error| {
        let message = format!("failed to inspect {}: {error}", path.display());
        if error.kind() == std::io::ErrorKind::NotFound {
            LibraryFailure::Missing(message)
        } else {
            LibraryFailure::Rejected(message)
        }
    })
}

#[cfg(target_os = "linux")]
fn load_inspected_api(
    path: &Path,
    metadata: std::fs::Metadata,
) -> Result<QPeriaptNativeApi, String> {
    let (mut file, metadata) = open_validated_library(path, metadata)?;
    let expected_digest = expected_library_sha256()?;
    let actual_digest = sha256_open_file(&mut file)?;
    if actual_digest != expected_digest {
        return Err(format!(
            "Q-Periapt library digest mismatch for {}: expected {}, got {}",
            path.display(),
            hex::encode(expected_digest),
            hex::encode(actual_digest)
        ));
    }
    let after_hash = file
        .metadata()
        .map_err(|error| format!("failed to re-stat Q-Periapt library: {error}"))?;
    if metadata.dev() != after_hash.dev() || metadata.ino() != after_hash.ino() {
        return Err("Q-Periapt library changed while it was being verified".to_string());
    }
    let descriptor_path = PathBuf::from(format!("/proc/self/fd/{}", metadata_fd(&file)));
    // SAFETY: `descriptor_path` refers to the exact already-opened inode whose
    // bytes were verified above. The file remains owned by `QPeriaptNativeApi`.
    let library = unsafe { libloading::Library::new(&descriptor_path) }
        .map_err(|error| format!("failed to load verified Q-Periapt library: {error}"))?;

    // SAFETY: each symbol name and function type is frozen by ABI2's published
    // `q_periapt.h`; the runtime contract is checked before any policy/KEM call.
    unsafe {
        Ok(QPeriaptNativeApi {
            abi_version: load_symbol(&library, b"q_periapt_abi_version\0")?,
            version: load_symbol(&library, b"q_periapt_version\0")?,
            fixed_suite_id: load_symbol(&library, b"q_periapt_fixed_suite_id\0")?,
            fixed_suite_id_len: load_symbol(&library, b"q_periapt_fixed_suite_id_len\0")?,
            status_name: load_symbol(&library, b"q_periapt_status_name\0")?,
            decision_from_signed_policy: load_symbol(
                &library,
                b"q_periapt_decision_from_signed_policy\0",
            )?,
            generate_keypair: load_symbol(&library, b"q_periapt_generate_keypair\0")?,
            encapsulate: load_symbol(&library, b"q_periapt_encapsulate\0")?,
            decapsulate: load_symbol(&library, b"q_periapt_decapsulate\0")?,
            _library: library,
            _opened_file: file,
        })
    }
}

#[cfg(target_os = "linux")]
unsafe fn load_symbol<T: Copy>(library: &libloading::Library, name: &[u8]) -> Result<T, String> {
    // SAFETY: the caller supplies one ABI2-frozen symbol type and the returned
    // pointer is copied while `library` remains owned by the API object.
    unsafe { library.get::<T>(name) }
        .map(|symbol| *symbol)
        .map_err(|error| {
            format!(
                "missing Q-Periapt ABI2 symbol {}: {error}",
                String::from_utf8_lossy(name).trim_end_matches('\0')
            )
        })
}

#[cfg(target_os = "linux")]
fn qperiapt_library_path() -> Result<PathBuf, String> {
    match std::env::var_os("SKYBRIDGE_QPERIAPT_LIBRARY") {
        Some(raw) => {
            let path = PathBuf::from(raw);
            if path.as_os_str().is_empty() || !path.is_absolute() {
                return Err(
                    "SKYBRIDGE_QPERIAPT_LIBRARY must be a non-empty absolute path".to_string(),
                );
            }
            Ok(path)
        }
        None => {
            let executable = std::env::current_exe()
                .map_err(|error| format!("failed to resolve current executable: {error}"))?;
            let prefix = executable
                .parent()
                .and_then(Path::parent)
                .ok_or_else(|| "current executable has no installation prefix".to_string())?;
            Ok(prefix
                .join("lib/skybridge-compass/qperiapt")
                .join("libq_periapt_ffi.so.2"))
        }
    }
}

#[cfg(target_os = "linux")]
fn open_validated_library(
    path: &Path,
    path_metadata: std::fs::Metadata,
) -> Result<(File, std::fs::Metadata), String> {
    if path_metadata.file_type().is_symlink() || !path_metadata.is_file() {
        return Err(format!(
            "Q-Periapt library must be a regular non-symlink file: {}",
            path.display()
        ));
    }
    if path_metadata.nlink() != 1 {
        return Err("Q-Periapt library must not be hard-linked".to_string());
    }
    if path_metadata.permissions().mode() & 0o022 != 0 {
        return Err("Q-Periapt library must not be group- or world-writable".to_string());
    }
    let effective_uid = unsafe { libc::geteuid() };
    if path_metadata.uid() != 0 && path_metadata.uid() != effective_uid {
        return Err("Q-Periapt library must be owned by root or the current user".to_string());
    }

    let mut options = OpenOptions::new();
    options.read(true).custom_flags(libc::O_NOFOLLOW);
    let file = options
        .open(path)
        .map_err(|error| format!("failed to open {}: {error}", path.display()))?;
    let opened = file
        .metadata()
        .map_err(|error| format!("failed to inspect opened Q-Periapt library: {error}"))?;
    if path_metadata.dev() != opened.dev() || path_metadata.ino() != opened.ino() {
        return Err("Q-Periapt library changed while it was being opened".to_string());
    }
    Ok((file, opened))
}

#[cfg(target_os = "linux")]
fn sha256_open_file(file: &mut File) -> Result<[u8; 32], String> {
    file.rewind()
        .map_err(|error| format!("failed to rewind Q-Periapt library: {error}"))?;
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| format!("failed to hash Q-Periapt library: {error}"))?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    file.rewind()
        .map_err(|error| format!("failed to rewind verified Q-Periapt library: {error}"))?;
    Ok(digest.finalize().into())
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn expected_library_sha256() -> Result<[u8; 32], String> {
    hex::decode("94caeef8b679992bf7933dc7400e28660db0c07822c36faba86868779e13c32e")
        .map_err(|error| format!("invalid compiled Q-Periapt digest: {error}"))?
        .try_into()
        .map_err(|_| "compiled Q-Periapt digest length is not 32".to_string())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn expected_library_sha256() -> Result<[u8; 32], String> {
    hex::decode("234a25bfca17d66fc108124dd23f62c189213408b08ff0a040d8a78e680e13e6")
        .map_err(|error| format!("invalid compiled Q-Periapt digest: {error}"))?
        .try_into()
        .map_err(|_| "compiled Q-Periapt digest length is not 32".to_string())
}

#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "x86_64"))
))]
fn expected_library_sha256() -> Result<[u8; 32], String> {
    Err(format!(
        "Q-Periapt ABI2 has no admitted binary for Linux architecture {}",
        std::env::consts::ARCH
    ))
}

#[cfg(target_os = "linux")]
fn metadata_fd(file: &File) -> std::os::fd::RawFd {
    use std::os::fd::AsRawFd;
    file.as_raw_fd()
}

/// Public signed-policy inputs. The verification-key pin must be provisioned
/// independently from the signed policy record.
pub struct QPeriaptSignedPolicyMaterial<'a> {
    /// Exact TOML bytes covered by the detached signature.
    pub policy_toml: &'a [u8],
    /// Detached ML-DSA-65 signature.
    pub detached_signature: &'a [u8],
    /// ML-DSA-65 verification key.
    pub verification_key: &'a [u8],
    /// Independently pinned SHA-256 digest of `verification_key`.
    pub verification_key_sha256_pin: &'a [u8],
    /// Canonical product trust-root identifier.
    pub trust_root_identifier: &'a str,
}

/// Authenticated, immutable Q-Periapt policy decision installed in one process.
#[derive(Clone, PartialEq, Eq)]
pub struct QPeriaptRuntimeSession {
    decision: [u8; Q_PERIAPT_POLICY_DECISION_LEN],
    policy_version: u32,
    policy_digest: [u8; 32],
    auth_profile: String,
    trust_root_fingerprint: [u8; 32],
    trust_root_identifier_sha256: [u8; 32],
}

impl std::fmt::Debug for QPeriaptRuntimeSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("QPeriaptRuntimeSession")
            .field("policy_version", &self.policy_version)
            .field("policy_digest", &hex::encode(self.policy_digest))
            .field("auth_profile", &self.auth_profile)
            .field(
                "trust_root_fingerprint",
                &hex::encode(self.trust_root_fingerprint),
            )
            .finish_non_exhaustive()
    }
}

impl QPeriaptRuntimeSession {
    /// Monotonic signed-policy version admitted by the native policy engine.
    pub fn policy_version(&self) -> u32 {
        self.policy_version
    }

    /// SHA3-256 identity of the exact signed policy bytes.
    pub fn policy_digest(&self) -> &[u8; 32] {
        &self.policy_digest
    }

    /// Exact capability auth profile bound to the root, registry identifier,
    /// policy version, and policy digest.
    pub fn auth_profile(&self) -> &str {
        &self.auth_profile
    }

    /// SHA-256 fingerprint of the independently pinned verification key.
    pub fn trust_root_fingerprint(&self) -> &[u8; 32] {
        &self.trust_root_fingerprint
    }

    /// Trusted state persisted for the next monotonic policy resolution.
    pub fn trusted_state(&self) -> [u8; Q_PERIAPT_TRUSTED_POLICY_STATE_LEN] {
        let mut state = [0u8; Q_PERIAPT_TRUSTED_POLICY_STATE_LEN];
        state.copy_from_slice(&self.decision[4..]);
        state
    }
}

/// Errors at the Q-Periapt runtime/admission boundary.
#[derive(Debug, Error)]
pub enum QPeriaptRuntimeError {
    /// The admitted Ubuntu native library is absent, unsafe, or has the wrong bytes.
    #[error("Q-Periapt native library unavailable: {0}")]
    NativeLibraryUnavailable(String),
    /// The linked runtime does not match the frozen ABI contract.
    #[error("Q-Periapt runtime contract mismatch: {0}")]
    RuntimeContract(String),
    /// Signed policy input is structurally invalid.
    #[error("Q-Periapt signed policy material is invalid: {0}")]
    InvalidPolicyMaterial(&'static str),
    /// The verification key does not match the independent pin.
    #[error("Q-Periapt verification key does not match its pinned SHA-256 fingerprint")]
    VerificationKeyPinMismatch,
    /// The native signed-policy gate rejected the input.
    #[error("Q-Periapt signed policy rejected: {name} ({status})")]
    PolicyRejected {
        /// Native ABI status code.
        status: i32,
        /// Stable native status name.
        name: String,
    },
    /// The native decision had an invalid shape.
    #[error("Q-Periapt returned a malformed authenticated policy decision")]
    InvalidDecision,
    /// Native execution failed.
    #[error("Q-Periapt {operation} failed: {name} ({status})")]
    NativeOperation {
        /// Operation that failed.
        operation: &'static str,
        /// Native ABI status code.
        status: i32,
        /// Stable native status name or structural failure reason.
        name: String,
    },
    /// A required application context was absent or oversized.
    #[error("Q-Periapt application context is invalid: {0}")]
    InvalidApplicationContext(&'static str),
    /// Runtime-session registry synchronization failed.
    #[error("Q-Periapt runtime-session registry failed: {0}")]
    Registry(&'static str),
    /// A provider captured an unavailable runtime-session state.
    #[error("Q-Periapt runtime session is unavailable: {0}")]
    RuntimeSessionUnavailable(String),
    /// Replacing or rolling back an installed trust root/session was rejected.
    #[error("Q-Periapt runtime-session transition rejected: {0}")]
    RegistryTransition(&'static str),
}

/// Validate the exact linked ABI before trusting any length constant or entry point.
pub fn validate_runtime_contract() -> Result<(), QPeriaptRuntimeError> {
    let api = native_api()?;
    // SAFETY: the function pointer was resolved from the digest-pinned ABI2 library.
    let runtime_abi = unsafe { (api.abi_version)() };
    if runtime_abi != 2 || Q_PERIAPT_ABI_VERSION != 2 {
        return Err(QPeriaptRuntimeError::RuntimeContract(
            "ABI version is not 2".to_string(),
        ));
    }
    if Q_PERIAPT_PROFILE_CONTEXT_BOUND != 2
        || Q_PERIAPT_POLICY_DECISION_VERSION != 1
        || Q_PERIAPT_SUITE_MLKEM768_X25519 != 1
        || Q_PERIAPT_KEY_FORMAT_EXPANDED != 1
        || Q_PERIAPT_POLICY_DECISION_LEN != 40
        || Q_PERIAPT_TRUSTED_POLICY_STATE_LEN != 36
        || Q_PERIAPT_MAX_SIGNED_POLICY_BYTES != 65_536
        || Q_PERIAPT_MAX_APPLICATION_CONTEXT_BYTES != 65_536
        || Q_PERIAPT_MLKEM768_SK_LEN != 2_400
        || Q_PERIAPT_MLKEM768_PK_LEN != 1_184
        || Q_PERIAPT_MLKEM768_CT_LEN != 1_088
        || Q_PERIAPT_X25519_LEN != 32
        || Q_PERIAPT_SECRET_LEN != 32
    {
        return Err(QPeriaptRuntimeError::RuntimeContract(
            "frozen ABI2 constants changed".to_string(),
        ));
    }

    // SAFETY: both metadata functions were resolved from the verified ABI2 library.
    let suite_len = unsafe { (api.fixed_suite_id_len)() };
    // SAFETY: the verified ABI2 function returns a process-lifetime static string.
    let suite_ptr = unsafe { (api.fixed_suite_id)() };
    if suite_ptr.is_null() || suite_len != EXPECTED_FIXED_SUITE_ID.len() {
        return Err(QPeriaptRuntimeError::RuntimeContract(
            "fixed suite metadata is missing".to_string(),
        ));
    }
    // SAFETY: the ABI promises a readable static string with exactly
    // `q_periapt_fixed_suite_id_len()` bytes.
    let suite = unsafe { std::slice::from_raw_parts(suite_ptr.cast::<u8>(), suite_len) };
    if suite != EXPECTED_FIXED_SUITE_ID {
        return Err(QPeriaptRuntimeError::RuntimeContract(
            "fixed suite is not ML-KEM-768+X25519".to_string(),
        ));
    }

    // SAFETY: the verified ABI2 function returns a process-lifetime static string.
    let version_ptr = unsafe { (api.version)() };
    if version_ptr.is_null() {
        return Err(QPeriaptRuntimeError::RuntimeContract(
            "runtime version metadata is missing".to_string(),
        ));
    }
    // SAFETY: the ABI returns a process-lifetime NUL-terminated version string.
    let version = unsafe { CStr::from_ptr(version_ptr) }
        .to_str()
        .map_err(|_| {
            QPeriaptRuntimeError::RuntimeContract("runtime version is not UTF-8".to_string())
        })?;
    validate_runtime_version(version)
}

fn validate_runtime_version(version: &str) -> Result<(), QPeriaptRuntimeError> {
    if version != EXPECTED_RUNTIME_VERSION {
        return Err(QPeriaptRuntimeError::RuntimeContract(format!(
            "expected runtime {EXPECTED_RUNTIME_VERSION}, got {version}"
        )));
    }
    Ok(())
}

/// Resolve an authenticated policy session against the previously trusted state.
pub fn resolve_signed_policy(
    material: QPeriaptSignedPolicyMaterial<'_>,
    previous_trusted_state: Option<&[u8; Q_PERIAPT_TRUSTED_POLICY_STATE_LEN]>,
) -> Result<QPeriaptRuntimeSession, QPeriaptRuntimeError> {
    validate_runtime_contract()?;
    validate_policy_material(&material)?;
    let api = native_api()?;

    let previous = previous_trusted_state.map_or(&[][..], |state| state.as_slice());
    let mut decision = [0u8; Q_PERIAPT_POLICY_DECISION_LEN];
    let _native_guard = NATIVE_OPERATION_LOCK
        .lock()
        .map_err(|_| QPeriaptRuntimeError::Registry("native operation lock is poisoned"))?;
    // SAFETY: every input is a valid immutable slice; `decision` is a distinct,
    // exactly sized writable output as required by the ABI.
    let status = unsafe {
        (api.decision_from_signed_policy)(
            material.policy_toml.as_ptr(),
            material.policy_toml.len(),
            material.detached_signature.as_ptr(),
            material.detached_signature.len(),
            material.verification_key.as_ptr(),
            material.verification_key.len(),
            previous.as_ptr(),
            previous.len(),
            decision.as_mut_ptr(),
            decision.len(),
        )
    };
    if status != Q_PERIAPT_OK {
        decision.zeroize();
        return Err(QPeriaptRuntimeError::PolicyRejected {
            status,
            name: status_name(&api, status),
        });
    }

    if decision[0] != Q_PERIAPT_POLICY_DECISION_VERSION
        || decision[1] != Q_PERIAPT_SUITE_MLKEM768_X25519
        || decision[2] != Q_PERIAPT_PROFILE_CONTEXT_BOUND
        || decision[3] != Q_PERIAPT_KEY_FORMAT_EXPANDED
    {
        decision.zeroize();
        return Err(QPeriaptRuntimeError::InvalidDecision);
    }
    let policy_version = u32::from_be_bytes(
        decision[4..8]
            .try_into()
            .map_err(|_| QPeriaptRuntimeError::InvalidDecision)?,
    );
    if policy_version == 0 {
        decision.zeroize();
        return Err(QPeriaptRuntimeError::InvalidDecision);
    }
    let policy_digest: [u8; 32] = decision[8..]
        .try_into()
        .map_err(|_| QPeriaptRuntimeError::InvalidDecision)?;
    let trust_root_fingerprint: [u8; 32] = material
        .verification_key_sha256_pin
        .try_into()
        .map_err(|_| QPeriaptRuntimeError::InvalidPolicyMaterial("pin length is not 32"))?;
    let trust_root_identifier_sha256: [u8; 32] =
        Sha256::digest(material.trust_root_identifier.as_bytes()).into();
    let auth_profile = format!(
        "q-periapt-abi2-policy-v1/{}/{}/{}/{}",
        hex::encode(trust_root_fingerprint),
        hex::encode(trust_root_identifier_sha256),
        policy_version,
        hex::encode(policy_digest)
    );

    Ok(QPeriaptRuntimeSession {
        decision,
        policy_version,
        policy_digest,
        auth_profile,
        trust_root_fingerprint,
        trust_root_identifier_sha256,
    })
}

/// Install an authenticated session. Reinstall is idempotent; upgrades must be
/// monotonic and remain under the exact same trust root.
pub fn install_runtime_session(
    session: QPeriaptRuntimeSession,
) -> Result<Arc<QPeriaptRuntimeSession>, QPeriaptRuntimeError> {
    let registry = RUNTIME_SESSION_REGISTRY.get_or_init(|| RwLock::new(None));
    let mut installed = registry
        .write()
        .map_err(|_| QPeriaptRuntimeError::Registry("registry write lock is poisoned"))?;
    if let Some(current) = installed.as_ref() {
        if current.trust_root_fingerprint != session.trust_root_fingerprint
            || current.trust_root_identifier_sha256 != session.trust_root_identifier_sha256
        {
            return Err(QPeriaptRuntimeError::RegistryTransition(
                "trust-root replacement requires explicit re-enrollment",
            ));
        }
        if session.policy_version < current.policy_version {
            return Err(QPeriaptRuntimeError::RegistryTransition(
                "policy rollback was rejected",
            ));
        }
        if session.policy_version == current.policy_version
            && session.policy_digest != current.policy_digest
        {
            return Err(QPeriaptRuntimeError::RegistryTransition(
                "policy version was reused with a different digest",
            ));
        }
        if **current == session {
            return Ok(Arc::clone(current));
        }
    }
    let session = Arc::new(session);
    *installed = Some(Arc::clone(&session));
    Ok(session)
}

/// Snapshot the currently installed authenticated runtime session.
pub fn runtime_session() -> Result<Option<Arc<QPeriaptRuntimeSession>>, QPeriaptRuntimeError> {
    let registry = RUNTIME_SESSION_REGISTRY.get_or_init(|| RwLock::new(None));
    registry
        .read()
        .map(|session| session.clone())
        .map_err(|_| QPeriaptRuntimeError::Registry("registry read lock is poisoned"))
}

/// Context-bound KEM provider backed by one frozen authenticated session.
pub struct QPeriaptAbi2Provider {
    session: Option<Arc<QPeriaptRuntimeSession>>,
    unavailable_reason: Option<String>,
}

/// Validate the two stored components without using or activating the Q KEM.
/// This check is only for keeping a dormant key out of a live identity.
/// Activation always requires the native, policy-bound round trip.
pub(crate) fn validate_inactive_components(
    private_key: &[u8],
    public_key: &[u8],
) -> Result<bool, KemError> {
    use super::kem::MlKem768Provider;
    use x25519_dalek::{PublicKey, StaticSecret};

    if private_key.len() != QPERIAPT_PRIVATE_KEY_SIZE
        || public_key.len() != QPERIAPT_PUBLIC_KEY_SIZE
    {
        return Ok(false);
    }
    let (secret, copy) = private_key.split_at(Q_PERIAPT_MLKEM768_SK_LEN + Q_PERIAPT_X25519_LEN);
    if copy != public_key {
        return Ok(false);
    }
    let (pq_secret, x_secret) = secret.split_at(Q_PERIAPT_MLKEM768_SK_LEN);
    let (pq_public, x_public) = public_key.split_at(Q_PERIAPT_MLKEM768_PK_LEN);
    let Ok(scalar) = <[u8; Q_PERIAPT_X25519_LEN]>::try_from(x_secret) else {
        return Ok(false);
    };
    if PublicKey::from(&StaticSecret::from(scalar)).as_bytes() != x_public {
        return Ok(false);
    }
    let kem = MlKem768Provider::new();
    let mut challenge = kem.encapsulate(pq_public)?;
    let expected = Zeroizing::new(std::mem::take(&mut challenge.shared_secret));
    let actual = Zeroizing::new(kem.decapsulate(&challenge.ciphertext, pq_secret)?);
    Ok(bool::from(expected.as_slice().ct_eq(actual.as_slice())))
}

impl QPeriaptAbi2Provider {
    /// Capture the current runtime session. A missing/poisoned registry remains
    /// fail-closed and operations return a typed provider error.
    pub fn from_runtime_registry() -> Self {
        match runtime_session() {
            Ok(Some(session)) => Self::new(session),
            Ok(None) => Self {
                session: None,
                unavailable_reason: Some("no authenticated session is installed".to_string()),
            },
            Err(error) => Self {
                session: None,
                unavailable_reason: Some(error.to_string()),
            },
        }
    }

    /// Bind the provider to an already authenticated session.
    pub fn new(session: Arc<QPeriaptRuntimeSession>) -> Self {
        Self {
            session: Some(session),
            unavailable_reason: None,
        }
    }

    fn require_session(&self) -> Result<&QPeriaptRuntimeSession, QPeriaptRuntimeError> {
        self.session.as_deref().ok_or_else(|| {
            QPeriaptRuntimeError::RuntimeSessionUnavailable(
                self.unavailable_reason
                    .clone()
                    .unwrap_or_else(|| "provider has no captured session state".to_string()),
            )
        })
    }

    fn validate_context(context: &[u8]) -> Result<(), QPeriaptRuntimeError> {
        if context.is_empty() {
            return Err(QPeriaptRuntimeError::InvalidApplicationContext(
                "context is empty",
            ));
        }
        if context.len() > QPERIAPT_MAX_CONTEXT_SIZE {
            return Err(QPeriaptRuntimeError::InvalidApplicationContext(
                "context exceeds the ABI limit",
            ));
        }
        Ok(())
    }

    /// Native ABI/runtime/keygen/KEM probe used before registry admission.
    pub fn quick_runtime_probe(
        session: Arc<QPeriaptRuntimeSession>,
    ) -> Result<(), QPeriaptRuntimeError> {
        let provider = Self::new(session);
        let (mut private_key, public_key) = provider.generate_keypair_native()?;
        let mut encapsulated =
            provider.encapsulate_native(&public_key, QPERIAPT_RUNTIME_PROBE_CONTEXT)?;
        let mut decapsulated = provider.decapsulate_native(
            &encapsulated.ciphertext,
            &private_key,
            QPERIAPT_RUNTIME_PROBE_CONTEXT,
        )?;
        let equal = bool::from(
            encapsulated
                .shared_secret
                .as_slice()
                .ct_eq(decapsulated.as_slice()),
        );
        private_key.zeroize();
        encapsulated.shared_secret.zeroize();
        decapsulated.zeroize();
        if !equal {
            return Err(QPeriaptRuntimeError::NativeOperation {
                operation: "runtime probe",
                status: 0,
                name: "shared secrets differ".to_string(),
            });
        }
        Ok(())
    }

    fn generate_keypair_native(&self) -> Result<(Vec<u8>, Vec<u8>), QPeriaptRuntimeError> {
        let session = self.require_session()?;
        let api = native_api()?;
        let mut sk_pq = Zeroizing::new([0u8; Q_PERIAPT_MLKEM768_SK_LEN]);
        let mut pk_pq = [0u8; Q_PERIAPT_MLKEM768_PK_LEN];
        let mut sk_trad = Zeroizing::new([0u8; Q_PERIAPT_X25519_LEN]);
        let mut pk_trad = [0u8; Q_PERIAPT_X25519_LEN];
        let _native_guard = NATIVE_OPERATION_LOCK
            .lock()
            .map_err(|_| QPeriaptRuntimeError::Registry("native operation lock is poisoned"))?;
        // SAFETY: all buffers are distinct and have the exact ABI lengths.
        let status = unsafe {
            (api.generate_keypair)(
                session.decision.as_ptr(),
                session.decision.len(),
                sk_pq.as_mut_ptr(),
                sk_pq.len(),
                pk_pq.as_mut_ptr(),
                pk_pq.len(),
                sk_trad.as_mut_ptr(),
                sk_trad.len(),
                pk_trad.as_mut_ptr(),
                pk_trad.len(),
            )
        };
        ensure_native_ok(&api, "key generation", status)?;

        let mut private_key = Vec::with_capacity(QPERIAPT_PRIVATE_KEY_SIZE);
        private_key.extend_from_slice(sk_pq.as_slice());
        private_key.extend_from_slice(sk_trad.as_slice());
        private_key.extend_from_slice(&pk_pq);
        private_key.extend_from_slice(&pk_trad);
        let mut public_key = Vec::with_capacity(QPERIAPT_PUBLIC_KEY_SIZE);
        public_key.extend_from_slice(&pk_pq);
        public_key.extend_from_slice(&pk_trad);
        Ok((private_key, public_key))
    }

    fn encapsulate_native(
        &self,
        public_key: &[u8],
        application_context: &[u8],
    ) -> Result<EncapsulatedKey, QPeriaptRuntimeError> {
        let session = self.require_session()?;
        let api = native_api()?;
        Self::validate_context(application_context)?;
        if public_key.len() != QPERIAPT_PUBLIC_KEY_SIZE {
            return Err(QPeriaptRuntimeError::NativeOperation {
                operation: "encapsulation",
                status: -2,
                name: format!(
                    "public key length {}, expected {QPERIAPT_PUBLIC_KEY_SIZE}",
                    public_key.len()
                ),
            });
        }
        let (pk_pq, pk_trad) = public_key.split_at(Q_PERIAPT_MLKEM768_PK_LEN);
        let mut ct_pq = [0u8; Q_PERIAPT_MLKEM768_CT_LEN];
        let mut ct_trad = [0u8; Q_PERIAPT_X25519_LEN];
        let mut shared_secret = Zeroizing::new([0u8; Q_PERIAPT_SECRET_LEN]);
        let _native_guard = NATIVE_OPERATION_LOCK
            .lock()
            .map_err(|_| QPeriaptRuntimeError::Registry("native operation lock is poisoned"))?;
        // SAFETY: all inputs are readable slices and all outputs are distinct,
        // exactly sized writable arrays.
        let status = unsafe {
            (api.encapsulate)(
                session.decision.as_ptr(),
                session.decision.len(),
                pk_pq.as_ptr(),
                pk_pq.len(),
                pk_trad.as_ptr(),
                pk_trad.len(),
                application_context.as_ptr(),
                application_context.len(),
                ct_pq.as_mut_ptr(),
                ct_pq.len(),
                ct_trad.as_mut_ptr(),
                ct_trad.len(),
                shared_secret.as_mut_ptr(),
                shared_secret.len(),
            )
        };
        ensure_native_ok(&api, "encapsulation", status)?;
        let mut ciphertext = Vec::with_capacity(QPERIAPT_CIPHERTEXT_SIZE);
        ciphertext.extend_from_slice(&ct_pq);
        ciphertext.extend_from_slice(&ct_trad);
        Ok(EncapsulatedKey {
            ciphertext,
            shared_secret: shared_secret.as_slice().to_vec(),
        })
    }

    fn decapsulate_native(
        &self,
        ciphertext: &[u8],
        private_key: &[u8],
        application_context: &[u8],
    ) -> Result<Vec<u8>, QPeriaptRuntimeError> {
        let session = self.require_session()?;
        let api = native_api()?;
        Self::validate_context(application_context)?;
        if ciphertext.len() != QPERIAPT_CIPHERTEXT_SIZE {
            return Err(QPeriaptRuntimeError::NativeOperation {
                operation: "decapsulation",
                status: -2,
                name: format!(
                    "ciphertext length {}, expected {QPERIAPT_CIPHERTEXT_SIZE}",
                    ciphertext.len()
                ),
            });
        }
        if private_key.len() != QPERIAPT_PRIVATE_KEY_SIZE {
            return Err(QPeriaptRuntimeError::NativeOperation {
                operation: "decapsulation",
                status: -2,
                name: format!(
                    "private key length {}, expected {QPERIAPT_PRIVATE_KEY_SIZE}",
                    private_key.len()
                ),
            });
        }
        let (sk_pq, remaining) = private_key.split_at(Q_PERIAPT_MLKEM768_SK_LEN);
        let (sk_trad, remaining) = remaining.split_at(Q_PERIAPT_X25519_LEN);
        let (pk_pq, pk_trad) = remaining.split_at(Q_PERIAPT_MLKEM768_PK_LEN);
        let (ct_pq, ct_trad) = ciphertext.split_at(Q_PERIAPT_MLKEM768_CT_LEN);
        let mut shared_secret = Zeroizing::new([0u8; Q_PERIAPT_SECRET_LEN]);
        let _native_guard = NATIVE_OPERATION_LOCK
            .lock()
            .map_err(|_| QPeriaptRuntimeError::Registry("native operation lock is poisoned"))?;
        // SAFETY: every input is an exact readable slice and `shared_secret` is
        // one distinct, exactly sized writable output.
        let status = unsafe {
            (api.decapsulate)(
                session.decision.as_ptr(),
                session.decision.len(),
                sk_pq.as_ptr(),
                sk_pq.len(),
                ct_pq.as_ptr(),
                ct_pq.len(),
                pk_pq.as_ptr(),
                pk_pq.len(),
                sk_trad.as_ptr(),
                sk_trad.len(),
                ct_trad.as_ptr(),
                ct_trad.len(),
                pk_trad.as_ptr(),
                pk_trad.len(),
                application_context.as_ptr(),
                application_context.len(),
                shared_secret.as_mut_ptr(),
                shared_secret.len(),
            )
        };
        ensure_native_ok(&api, "decapsulation", status)?;
        Ok(shared_secret.as_slice().to_vec())
    }
}

#[async_trait::async_trait]
impl KemProvider for QPeriaptAbi2Provider {
    fn algorithm(&self) -> KemAlgorithm {
        KemAlgorithm::QPeriaptAbi2PolicyBound
    }

    fn generate_keypair(&self) -> Result<(Vec<u8>, Vec<u8>), KemError> {
        self.generate_keypair_native().map_err(map_kem_error)
    }

    fn encapsulate(&self, _public_key: &[u8]) -> Result<EncapsulatedKey, KemError> {
        Err(KemError::ApplicationContextRequired(
            "Q-Periapt-ABI2-PolicyBound",
        ))
    }

    fn decapsulate(&self, _ciphertext: &[u8], _private_key: &[u8]) -> Result<Vec<u8>, KemError> {
        Err(KemError::ApplicationContextRequired(
            "Q-Periapt-ABI2-PolicyBound",
        ))
    }

    fn encapsulate_with_context(
        &self,
        public_key: &[u8],
        application_context: &[u8],
    ) -> Result<EncapsulatedKey, KemError> {
        self.encapsulate_native(public_key, application_context)
            .map_err(map_kem_error)
    }

    fn decapsulate_with_context(
        &self,
        ciphertext: &[u8],
        private_key: &[u8],
        application_context: &[u8],
    ) -> Result<Vec<u8>, KemError> {
        self.decapsulate_native(ciphertext, private_key, application_context)
            .map_err(map_kem_error)
    }
}

fn validate_policy_material(
    material: &QPeriaptSignedPolicyMaterial<'_>,
) -> Result<(), QPeriaptRuntimeError> {
    if material.policy_toml.is_empty() {
        return Err(QPeriaptRuntimeError::InvalidPolicyMaterial(
            "policy is empty",
        ));
    }
    if material.policy_toml.len() > Q_PERIAPT_MAX_SIGNED_POLICY_BYTES {
        return Err(QPeriaptRuntimeError::InvalidPolicyMaterial(
            "policy exceeds the ABI limit",
        ));
    }
    if material.detached_signature.len() != POLICY_SIGNATURE_SIZE {
        return Err(QPeriaptRuntimeError::InvalidPolicyMaterial(
            "ML-DSA-65 signature length is not 3309",
        ));
    }
    if material.verification_key.len() != POLICY_VERIFICATION_KEY_SIZE {
        return Err(QPeriaptRuntimeError::InvalidPolicyMaterial(
            "ML-DSA-65 verification-key length is not 1952",
        ));
    }
    if material.verification_key_sha256_pin.len() != 32 {
        return Err(QPeriaptRuntimeError::InvalidPolicyMaterial(
            "verification-key pin length is not 32",
        ));
    }
    if Sha256::digest(material.verification_key).as_slice() != material.verification_key_sha256_pin
    {
        return Err(QPeriaptRuntimeError::VerificationKeyPinMismatch);
    }
    if !is_canonical_trust_root_identifier(material.trust_root_identifier) {
        return Err(QPeriaptRuntimeError::InvalidPolicyMaterial(
            "trust-root identifier is not canonical",
        ));
    }
    Ok(())
}

fn is_canonical_trust_root_identifier(identifier: &str) -> bool {
    if identifier.is_empty() || identifier.len() > 128 || !identifier.is_ascii() {
        return false;
    }
    if !identifier
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'/' | b'_'))
    {
        return false;
    }
    identifier
        .split('/')
        .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

fn ensure_native_ok(
    api: &QPeriaptNativeApi,
    operation: &'static str,
    status: i32,
) -> Result<(), QPeriaptRuntimeError> {
    if status == Q_PERIAPT_OK {
        return Ok(());
    }
    Err(QPeriaptRuntimeError::NativeOperation {
        operation,
        status,
        name: status_name(api, status),
    })
}

fn status_name(api: &QPeriaptNativeApi, status: i32) -> String {
    // SAFETY: the function pointer comes from the verified ABI2 library.
    let name = unsafe { (api.status_name)(status) };
    if name.is_null() {
        return "unknown status".to_string();
    }
    // SAFETY: the ABI returns a process-lifetime NUL-terminated status string.
    unsafe { CStr::from_ptr(name) }
        .to_string_lossy()
        .into_owned()
}

fn map_kem_error(error: QPeriaptRuntimeError) -> KemError {
    KemError::ProviderFailure {
        provider: "Q-Periapt-ABI2-PolicyBound",
        reason: error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn optional_library_absence_excludes_broken_links_and_invalid_paths() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("absent");
        assert!(matches!(
            inspect_optional_library(&missing),
            Err(LibraryFailure::Missing(_))
        ));
        let link = temp.path().join("link");
        symlink(&missing, &link).unwrap();
        let metadata = inspect_optional_library(&link)
            .ok()
            .expect("link entry exists");
        assert!(open_validated_library(&link, metadata).is_err());
        let file = temp.path().join("file");
        std::fs::write(&file, b"not a library").unwrap();
        assert!(matches!(
            inspect_optional_library(&file.join("lib")),
            Err(LibraryFailure::Rejected(_))
        ));
    }

    #[test]
    fn runtime_version_accepts_the_published_release() {
        validate_runtime_version("0.2.0").expect("published Q-Periapt 0.2.0 runtime");
    }

    #[test]
    fn runtime_version_rejects_old_and_nonrelease_versions() {
        for version in [
            "0.1.3",
            "0.1.4",
            "0.1.5",
            "0.2.0-alpha.1",
            "0.2.0+local",
            "",
            "0.2.0\n",
        ] {
            let error = validate_runtime_version(version)
                .expect_err("only the exact published runtime is admitted");
            assert!(matches!(
                error,
                QPeriaptRuntimeError::RuntimeContract(reason)
                    if reason == format!("expected runtime 0.2.0, got {version}")
            ));
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_runtime_is_explicitly_unavailable() {
        assert!(matches!(
            validate_runtime_contract(),
            Err(QPeriaptRuntimeError::NativeLibraryUnavailable(_))
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn installed_linux_runtime_matches_the_frozen_abi2_contract() {
        let path = qperiapt_library_path().expect("canonical runtime path");
        let result = validate_runtime_contract();
        if path.exists() {
            result.expect("installed Q-Periapt runtime must match the published contract");
        } else {
            assert!(matches!(
                result,
                Err(QPeriaptRuntimeError::NativeLibraryUnavailable(_))
            ));
        }
    }

    #[test]
    fn trust_root_identifier_validation_matches_product_contract() {
        assert!(is_canonical_trust_root_identifier(
            "skybridge/qperiapt/production-root/v1"
        ));
        for invalid in [
            "",
            "/root",
            "root/",
            "root//child",
            "root/../child",
            "root key",
        ] {
            assert!(!is_canonical_trust_root_identifier(invalid), "{invalid}");
        }
    }
}
