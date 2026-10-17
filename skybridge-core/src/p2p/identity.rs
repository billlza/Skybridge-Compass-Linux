//! Local identity storage for P2P handshake keys.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use super::driver::{LocalIdentity, PersistedLocalIdentity};
use super::persistence_lock::{PersistenceLockError, acquire_exclusive_persistence_lock};
use crate::crypto::suite::CryptoSuiteId;
use crate::p2p::P2PError;

static IDENTITY_STORE_PROCESS_LOCK: Mutex<()> = Mutex::new(());

/// Errors for local identity persistence.
#[derive(Debug, Error)]
pub enum LocalIdentityError {
    /// Project directory unavailable
    #[error("Identity store directory unavailable")]
    NoProjectDir,
    /// IO error
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    /// Serialization error
    #[error("Serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    /// Identity generation failed
    #[error("Identity generation failed: {0}")]
    Generate(String),
    /// Persisted identity content failed structural validation.
    #[error("Persisted identity is invalid: {0}")]
    InvalidStoredIdentity(String),
    /// Identity path is not a regular, private path.
    #[error("Unsafe identity store path {path}: {reason}")]
    UnsafePath {
        /// Canonical identity path that failed validation.
        path: PathBuf,
        /// Stable validation class suitable for diagnostics.
        reason: &'static str,
    },
    /// Identity path permissions expose private key material.
    #[error("Unsafe identity store permissions for {path}: {mode:o}")]
    UnsafePermissions {
        /// Identity path exposing private key material.
        path: PathBuf,
        /// Observed Unix permission bits.
        mode: u32,
    },
    /// Atomic identity persistence failed and cleanup could not complete.
    #[error("Identity store synchronization failed: {0}")]
    Synchronization(String),
}

impl From<PersistenceLockError> for LocalIdentityError {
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

#[derive(Serialize, Deserialize)]
struct StoredIdentity {
    identity: PersistedLocalIdentity,
}

/// Local identity store (JSON on disk).
#[derive(Debug)]
pub struct LocalIdentityStore;

impl LocalIdentityStore {
    /// Load identity from disk if present.
    pub fn load() -> Result<Option<LocalIdentity>, LocalIdentityError> {
        let path = Self::store_path()?;
        Self::load_at(path)
    }

    fn load_at(path: PathBuf) -> Result<Option<LocalIdentity>, LocalIdentityError> {
        Self::with_identity_lock(&path, || {
            Self::load_at_unlocked_with_saver(path.clone(), Self::save_at_unlocked)
        })
    }

    #[cfg(test)]
    fn load_at_with_saver<F>(
        path: PathBuf,
        save_identity: F,
    ) -> Result<Option<LocalIdentity>, LocalIdentityError>
    where
        F: FnOnce(&LocalIdentity, PathBuf) -> Result<(), LocalIdentityError>,
    {
        Self::with_identity_lock(&path, || {
            Self::load_at_unlocked_with_saver(path.clone(), save_identity)
        })
    }

    fn load_at_unlocked_with_saver<F>(
        path: PathBuf,
        save_identity: F,
    ) -> Result<Option<LocalIdentity>, LocalIdentityError>
    where
        F: FnOnce(&LocalIdentity, PathBuf) -> Result<(), LocalIdentityError>,
    {
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let parent = path
            .parent()
            .ok_or_else(|| LocalIdentityError::UnsafePath {
                path: path.clone(),
                reason: "identity path has no parent directory",
            })?;
        Self::validate_secure_directory(parent)?;
        Self::validate_secure_identity_file(&path, &metadata)?;

        let mut file = File::open(&path)?;
        Self::validate_opened_file_identity(&path, &metadata, &file.metadata()?)?;
        let mut raw = String::new();
        file.read_to_string(&mut raw)?;
        let mut stored: StoredIdentity = serde_json::from_str(&raw)?;
        let normalized_legacy_xwing = stored.identity.normalize_legacy_xwing_order();
        let mut identity = LocalIdentity::try_from(stored.identity)
            .map_err(|error| LocalIdentityError::InvalidStoredIdentity(error.to_string()))?;
        let migrated = normalized_legacy_xwing | identity.ensure_interop_suite_aliases();
        if migrated {
            save_identity(&identity, path)?;
        }
        Ok(Some(identity))
    }

    /// Save identity to disk (atomic).
    pub fn save(identity: &LocalIdentity) -> Result<(), LocalIdentityError> {
        let path = Self::store_path()?;
        Self::save_at(identity, path)
    }

    fn save_at(identity: &LocalIdentity, path: PathBuf) -> Result<(), LocalIdentityError> {
        Self::with_identity_lock(&path, || Self::save_at_unlocked(identity, path.clone()))
    }

    fn save_at_unlocked(identity: &LocalIdentity, path: PathBuf) -> Result<(), LocalIdentityError> {
        let parent = path
            .parent()
            .ok_or_else(|| LocalIdentityError::UnsafePath {
                path: path.clone(),
                reason: "identity path has no parent directory",
            })?;
        Self::ensure_secure_directory(parent)?;
        match fs::symlink_metadata(&path) {
            Ok(metadata) => Self::validate_secure_identity_file(&path, &metadata)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }

        let serialized = serde_json::to_string_pretty(&StoredIdentity {
            identity: PersistedLocalIdentity::from(identity),
        })?;
        let store_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| LocalIdentityError::UnsafePath {
                path: path.clone(),
                reason: "identity store filename is not valid UTF-8",
            })?;
        let tmp_path = parent.join(format!(".{store_name}.{}.tmp", Uuid::new_v4()));

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut temp_file = options.open(&tmp_path)?;
        let transaction = (|| -> Result<(), LocalIdentityError> {
            temp_file.write_all(serialized.as_bytes())?;
            temp_file.sync_all()?;
            drop(temp_file);
            fs::rename(&tmp_path, &path)?;
            File::open(parent)?.sync_all()?;
            Ok(())
        })();

        if let Err(error) = transaction {
            match fs::remove_file(&tmp_path) {
                Ok(()) => {}
                Err(cleanup_error) if cleanup_error.kind() == std::io::ErrorKind::NotFound => {}
                Err(cleanup_error) => {
                    return Err(LocalIdentityError::Synchronization(format!(
                        "transaction failed ({error}); temporary file cleanup failed ({cleanup_error})"
                    )));
                }
            }
            return Err(error);
        }
        Ok(())
    }

    fn with_identity_lock<T, F>(path: &Path, operation: F) -> Result<T, LocalIdentityError>
    where
        F: FnOnce() -> Result<T, LocalIdentityError>,
    {
        let parent = path
            .parent()
            .ok_or_else(|| LocalIdentityError::UnsafePath {
                path: path.to_path_buf(),
                reason: "identity path has no parent directory",
            })?;
        Self::ensure_secure_directory(parent)?;
        let _lock = acquire_exclusive_persistence_lock(path, &IDENTITY_STORE_PROCESS_LOCK)?;
        operation()
    }

    fn ensure_secure_directory(path: &Path) -> Result<(), LocalIdentityError> {
        match fs::symlink_metadata(path) {
            Ok(metadata) => Self::validate_secure_directory_metadata(path, &metadata),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = fs::DirBuilder::new();
                builder.recursive(true);
                #[cfg(unix)]
                builder.mode(0o700);
                builder.create(path)?;
                Self::validate_secure_directory(path)
            }
            Err(error) => Err(error.into()),
        }
    }

    fn validate_secure_directory(path: &Path) -> Result<(), LocalIdentityError> {
        let metadata = fs::symlink_metadata(path)?;
        Self::validate_secure_directory_metadata(path, &metadata)
    }

    fn validate_secure_directory_metadata(
        path: &Path,
        metadata: &fs::Metadata,
    ) -> Result<(), LocalIdentityError> {
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(LocalIdentityError::UnsafePath {
                path: path.to_path_buf(),
                reason: "identity parent must be a real directory",
            });
        }
        #[cfg(unix)]
        {
            let mode = metadata.permissions().mode() & 0o777;
            if mode != 0o700 {
                return Err(LocalIdentityError::UnsafePermissions {
                    path: path.to_path_buf(),
                    mode,
                });
            }
        }
        Ok(())
    }

    fn validate_secure_identity_file(
        path: &Path,
        metadata: &fs::Metadata,
    ) -> Result<(), LocalIdentityError> {
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(LocalIdentityError::UnsafePath {
                path: path.to_path_buf(),
                reason: "identity store must be a regular file",
            });
        }
        #[cfg(unix)]
        {
            let mode = metadata.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(LocalIdentityError::UnsafePermissions {
                    path: path.to_path_buf(),
                    mode,
                });
            }
            if metadata.nlink() != 1 {
                return Err(LocalIdentityError::UnsafePath {
                    path: path.to_path_buf(),
                    reason: "identity store must not be hard-linked",
                });
            }
        }
        Ok(())
    }

    fn validate_opened_file_identity(
        path: &Path,
        expected: &fs::Metadata,
        opened: &fs::Metadata,
    ) -> Result<(), LocalIdentityError> {
        #[cfg(unix)]
        if expected.dev() != opened.dev() || expected.ino() != opened.ino() {
            return Err(LocalIdentityError::UnsafePath {
                path: path.to_path_buf(),
                reason: "identity store changed while it was being opened",
            });
        }
        #[cfg(not(unix))]
        let _ = (path, expected, opened);
        Ok(())
    }

    /// Load identity from disk or generate and persist a new one.
    pub fn load_or_generate(suites: &[CryptoSuiteId]) -> Result<LocalIdentity, LocalIdentityError> {
        let path = Self::store_path()?;
        Self::load_or_generate_at(path, suites)
    }

    fn load_or_generate_at(
        path: PathBuf,
        suites: &[CryptoSuiteId],
    ) -> Result<LocalIdentity, LocalIdentityError> {
        Self::with_identity_lock(&path, || {
            if let Some(mut identity) =
                Self::load_at_unlocked_with_saver(path.clone(), Self::save_at_unlocked)?
            {
                let changed = identity
                    .ensure_requested_suites(suites)
                    .map_err(|error| LocalIdentityError::Generate(error.to_string()))?;
                if changed {
                    Self::save_at_unlocked(&identity, path.clone())?;
                }
                return Ok(identity);
            }

            let device_id = Uuid::new_v4().to_string();
            let identity = LocalIdentity::generate(device_id, suites)
                .map_err(|error| LocalIdentityError::Generate(error.to_string()))?;
            Self::save_at_unlocked(&identity, path.clone())?;
            Ok(identity)
        })
    }

    #[cfg(test)]
    fn load_or_generate_at_with_generator<F>(
        path: PathBuf,
        generate_identity: F,
    ) -> Result<LocalIdentity, LocalIdentityError>
    where
        F: FnOnce() -> Result<LocalIdentity, LocalIdentityError>,
    {
        Self::with_identity_lock(&path, || {
            if let Some(identity) =
                Self::load_at_unlocked_with_saver(path.clone(), Self::save_at_unlocked)?
            {
                return Ok(identity);
            }

            let identity = generate_identity()?;
            Self::save_at_unlocked(&identity, path.clone())?;
            Ok(identity)
        })
    }

    fn store_path() -> Result<PathBuf, LocalIdentityError> {
        let project = ProjectDirs::from("com", "SkyBridge", "Compass")
            .ok_or(LocalIdentityError::NoProjectDir)?;
        Ok(project.data_dir().join("p2p_identity.json"))
    }
}

impl From<P2PError> for LocalIdentityError {
    fn from(err: P2PError) -> Self {
        LocalIdentityError::Generate(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::signature::{
        MlDsa65Provider, SignatureAlgorithm, SignatureProvider,
        compute_authoritative_public_key_fingerprint,
    };
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[cfg(unix)]
    fn write_private_identity_bytes(bytes: &[u8]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let private_dir = dir.path().join("identity");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&private_dir)
            .unwrap();
        let path = private_dir.join("p2p_identity.json");
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        (dir, path)
    }

    #[cfg(unix)]
    fn assert_invalid_identity_bytes_are_preserved(bytes: Vec<u8>) {
        let (_dir, path) = write_private_identity_bytes(&bytes);
        assert!(matches!(
            LocalIdentityStore::load_at(path.clone()),
            Err(LocalIdentityError::InvalidStoredIdentity(_))
        ));
        assert_eq!(fs::read(path).unwrap(), bytes);
    }

    #[cfg(unix)]
    fn legacy_xwing_stored_value(identity: &LocalIdentity) -> serde_json::Value {
        let suite = CryptoSuiteId::XWingAes256GcmMlDsa65;
        let suite_token = serde_json::to_value(suite).unwrap();
        let mut value = serde_json::to_value(StoredIdentity {
            identity: PersistedLocalIdentity::from(identity),
        })
        .unwrap();
        let public_key_values = value["identity"]["kem_public_keys"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find_map(|entry| (entry[0] == suite_token).then(|| entry[1].as_array_mut().unwrap()))
            .expect("persisted X-Wing public key");
        assert_eq!(public_key_values.len(), 1_216);
        public_key_values.rotate_right(32);
        value
    }

    #[tokio::test]
    async fn persisted_ml_dsa_identity_preserves_key_bytes_and_fingerprint() {
        let suite = CryptoSuiteId::MlKem768Aes256GcmMlDsa65;
        let identity = LocalIdentity::generate("legacy-device-001".to_string(), &[suite]).unwrap();
        let private_key = identity
            .signing_private_key(SignatureAlgorithm::MlDsa65)
            .unwrap()
            .to_vec();
        let public_key = identity
            .signing_public_key(SignatureAlgorithm::MlDsa65)
            .unwrap()
            .to_vec();
        let fingerprint =
            compute_authoritative_public_key_fingerprint(SignatureAlgorithm::MlDsa65, &public_key);
        assert_eq!(private_key.len(), 4_032);
        assert_eq!(public_key.len(), 1_952);

        let json = serde_json::to_string(&StoredIdentity {
            identity: PersistedLocalIdentity::from(&identity),
        })
        .unwrap();
        let reloaded: StoredIdentity = serde_json::from_str(&json).unwrap();
        let reloaded_identity = LocalIdentity::try_from(reloaded.identity).unwrap();
        let reloaded_private_key = reloaded_identity
            .signing_private_key(SignatureAlgorithm::MlDsa65)
            .unwrap();
        let reloaded_public_key = reloaded_identity
            .signing_public_key(SignatureAlgorithm::MlDsa65)
            .unwrap();

        assert_eq!(reloaded_private_key, private_key);
        assert_eq!(reloaded_public_key, public_key);
        assert_eq!(
            compute_authoritative_public_key_fingerprint(
                SignatureAlgorithm::MlDsa65,
                reloaded_public_key,
            ),
            fingerprint
        );

        let message = b"persisted identity compatibility";
        let provider = MlDsa65Provider::new();
        let signature = provider.sign(message, reloaded_private_key).await.unwrap();
        assert!(
            provider
                .verify(message, &signature, &public_key)
                .await
                .unwrap()
        );
    }

    #[test]
    fn identity_migration_save_failure_is_propagated() {
        let canonical = CryptoSuiteId::MlKem768Aes256GcmMlDsa65;
        let alias = CryptoSuiteId::MlKem768FsCompatAes256GcmMlDsa65;
        let mut identity =
            LocalIdentity::generate("migration-device".to_string(), &[canonical]).unwrap();
        identity.supported_suites.retain(|suite| *suite != alias);
        identity
            .kem_private_keys
            .retain(|(suite, _)| *suite != alias);
        identity
            .kem_public_keys
            .retain(|(suite, _)| *suite != alias);

        let dir = tempfile::tempdir().unwrap();
        let private_dir = dir.path().join("identity");
        #[cfg(unix)]
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&private_dir)
            .unwrap();
        #[cfg(not(unix))]
        fs::create_dir(&private_dir).unwrap();
        let path = private_dir.join("p2p_identity.json");
        let serialized = serde_json::to_string(&StoredIdentity {
            identity: PersistedLocalIdentity::from(&identity),
        })
        .unwrap();
        fs::write(&path, serialized).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        let error = LocalIdentityStore::load_at_with_saver(path, |_, _| {
            Err(LocalIdentityError::Synchronization(
                "injected migration write failure".to_string(),
            ))
        })
        .unwrap_err();
        assert!(
            matches!(error, LocalIdentityError::Synchronization(_)),
            "unexpected migration error: {error:?}"
        );
    }

    #[test]
    fn exact_generation_reuses_existing_identity_without_calling_generator() {
        let identity = LocalIdentity::generate(
            "existing-identity".to_string(),
            &[CryptoSuiteId::X25519Aes256GcmEd25519],
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity").join("p2p_identity.json");
        LocalIdentityStore::save_at(&identity, path.clone()).unwrap();
        let generator_called = AtomicBool::new(false);

        let loaded = LocalIdentityStore::load_or_generate_at_with_generator(path, || {
            generator_called.store(true, Ordering::SeqCst);
            Err(LocalIdentityError::Generate(
                "generator must not run".to_string(),
            ))
        })
        .unwrap();

        assert!(!generator_called.load(Ordering::SeqCst));
        assert_eq!(loaded.device_id, identity.device_id);
        assert_eq!(
            loaded.signing_private_key(SignatureAlgorithm::Ed25519),
            identity.signing_private_key(SignatureAlgorithm::Ed25519)
        );
        assert_eq!(loaded.kem_private_keys, identity.kem_private_keys);
    }

    #[test]
    fn generation_failure_is_explicit_and_publishes_no_identity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity").join("p2p_identity.json");

        let error = LocalIdentityStore::load_or_generate_at_with_generator(path.clone(), || {
            Err(LocalIdentityError::Generate(
                "injected generation failure".to_string(),
            ))
        })
        .unwrap_err();

        assert!(matches!(error, LocalIdentityError::Generate(_)));
        assert!(!path.exists());
        assert!(
            fs::read_dir(path.parent().unwrap())
                .unwrap()
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .all(|name| !name.starts_with(".p2p_identity.json.") || !name.ends_with(".tmp"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn corrupt_identity_fails_closed_before_generation_and_is_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let private_dir = dir.path().join("identity");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&private_dir)
            .unwrap();
        let path = private_dir.join("p2p_identity.json");
        let corrupt = b"{not-valid-identity-json";
        fs::write(&path, corrupt).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let generator_called = AtomicBool::new(false);

        let error = LocalIdentityStore::load_or_generate_at_with_generator(path.clone(), || {
            generator_called.store(true, Ordering::SeqCst);
            Err(LocalIdentityError::Generate(
                "generator must not run".to_string(),
            ))
        })
        .unwrap_err();

        assert!(matches!(error, LocalIdentityError::Serde(_)));
        assert!(!generator_called.load(Ordering::SeqCst));
        assert_eq!(fs::read(path).unwrap(), corrupt);
    }

    #[cfg(unix)]
    #[test]
    fn structurally_invalid_identity_fails_closed_and_is_preserved() {
        let identity = LocalIdentity::generate(
            "invalid-identity".to_string(),
            &[CryptoSuiteId::X25519Aes256GcmEd25519],
        )
        .unwrap();
        let mut stored = serde_json::to_value(StoredIdentity {
            identity: PersistedLocalIdentity::from(&identity),
        })
        .unwrap();
        stored["identity"]["signing_keys"]["ed25519"]["private_key"] = serde_json::json!([]);
        assert_invalid_identity_bytes_are_preserved(serde_json::to_vec_pretty(&stored).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn same_length_signing_and_kem_corruption_fails_closed_and_is_preserved() {
        let identity = LocalIdentity::generate(
            "corruption-owner-01".to_string(),
            &[CryptoSuiteId::X25519Aes256GcmEd25519],
        )
        .unwrap();

        let mut signing_corruption = serde_json::to_value(StoredIdentity {
            identity: PersistedLocalIdentity::from(&identity),
        })
        .unwrap();
        let signing_byte = signing_corruption["identity"]["signing_keys"]["ed25519"]["private_key"]
            [0]
        .as_u64()
        .unwrap();
        signing_corruption["identity"]["signing_keys"]["ed25519"]["private_key"][0] =
            serde_json::json!(signing_byte ^ 1);
        assert_invalid_identity_bytes_are_preserved(
            serde_json::to_vec_pretty(&signing_corruption).unwrap(),
        );

        let mut kem_corruption = serde_json::to_value(StoredIdentity {
            identity: PersistedLocalIdentity::from(&identity),
        })
        .unwrap();
        // Avoid X25519's clamped bits so this same-length mutation always changes the public key.
        let kem_byte = kem_corruption["identity"]["kem_private_keys"][0][1][1]
            .as_u64()
            .unwrap();
        kem_corruption["identity"]["kem_private_keys"][0][1][1] = serde_json::json!(kem_byte ^ 1);
        assert_invalid_identity_bytes_are_preserved(
            serde_json::to_vec_pretty(&kem_corruption).unwrap(),
        );
    }

    #[cfg(unix)]
    #[test]
    fn invalid_persisted_device_id_fails_closed_and_is_preserved() {
        let identity = LocalIdentity::generate(
            "persisted-id-owner".to_string(),
            &[CryptoSuiteId::X25519Aes256GcmEd25519],
        )
        .unwrap();

        for invalid_device_id in [
            "d".repeat(crate::device_id::LOCAL_DEVICE_ID_MINIMUM_BYTES - 1),
            "d".repeat(crate::device_id::DEVICE_ID_MAXIMUM_BYTES + 1),
            "persisted-id-01\n".to_string(),
            "persisted device id".to_string(),
        ] {
            let mut stored = serde_json::to_value(StoredIdentity {
                identity: PersistedLocalIdentity::from(&identity),
            })
            .unwrap();
            stored["identity"]["device_id"] = serde_json::json!(invalid_device_id);
            assert_invalid_identity_bytes_are_preserved(
                serde_json::to_vec_pretty(&stored).unwrap(),
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn corrupt_legacy_xwing_identity_is_validated_but_never_rewritten() {
        let suite = CryptoSuiteId::XWingAes256GcmMlDsa65;
        let identity =
            LocalIdentity::generate("corrupt-xwing-owner-01".to_string(), &[suite]).unwrap();
        let mut legacy_value = legacy_xwing_stored_value(&identity);
        let suite_token = serde_json::to_value(suite).unwrap();
        let public_key_values = legacy_value["identity"]["kem_public_keys"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find_map(|entry| (entry[0] == suite_token).then(|| entry[1].as_array_mut().unwrap()))
            .expect("persisted legacy X-Wing public key");
        // Legacy order is pk_X || pk_M. Mutate pk_M without changing its length.
        let ml_kem_byte = public_key_values[33].as_u64().unwrap();
        public_key_values[33] = serde_json::json!(ml_kem_byte ^ 1);
        let legacy_bytes = serde_json::to_vec_pretty(&legacy_value).unwrap();

        let mut validation_probe: StoredIdentity = serde_json::from_slice(&legacy_bytes).unwrap();
        assert!(validation_probe.identity.normalize_legacy_xwing_order());
        assert!(LocalIdentity::try_from(validation_probe.identity).is_err());
        assert_invalid_identity_bytes_are_preserved(legacy_bytes);
    }

    #[cfg(unix)]
    #[test]
    fn legacy_xwing_order_is_atomically_migrated_without_rotating_owner_or_keys() {
        let suite = CryptoSuiteId::XWingAes256GcmMlDsa65;
        let identity =
            LocalIdentity::generate("legacy-xwing-owner-01".to_string(), &[suite]).unwrap();
        let expected_device_id = identity.device_id.clone();
        let expected_ed25519_private = identity
            .signing_private_key(SignatureAlgorithm::Ed25519)
            .unwrap()
            .to_vec();
        let expected_ml_dsa_private = identity
            .signing_private_key(SignatureAlgorithm::MlDsa65)
            .unwrap()
            .to_vec();
        let expected_kem_private = identity.kem_private_key(suite).unwrap().to_vec();
        let expected_kem_public = identity
            .kem_public_keys()
            .iter()
            .find_map(|(stored_suite, public_key)| {
                (*stored_suite == suite).then_some(public_key.clone())
            })
            .unwrap();

        let legacy_value = legacy_xwing_stored_value(&identity);
        let legacy_bytes = serde_json::to_vec_pretty(&legacy_value).unwrap();

        let mut legacy_probe: StoredIdentity = serde_json::from_slice(&legacy_bytes).unwrap();
        assert!(legacy_probe.identity.normalize_legacy_xwing_order());

        let (_dir, path) = write_private_identity_bytes(&legacy_bytes);
        let loaded = LocalIdentityStore::load_or_generate_at_with_generator(path.clone(), || {
            panic!("a valid legacy X-Wing identity must not rotate its owner")
        })
        .unwrap();
        assert_eq!(loaded.device_id, expected_device_id);
        assert_eq!(
            loaded.signing_private_key(SignatureAlgorithm::Ed25519),
            Some(expected_ed25519_private.as_slice())
        );
        assert_eq!(
            loaded.signing_private_key(SignatureAlgorithm::MlDsa65),
            Some(expected_ml_dsa_private.as_slice())
        );
        assert_eq!(
            loaded.kem_private_key(suite),
            Some(expected_kem_private.as_slice())
        );
        assert_eq!(
            loaded
                .kem_public_keys()
                .iter()
                .find_map(|(stored_suite, public_key)| {
                    (*stored_suite == suite).then_some(public_key.as_slice())
                }),
            Some(expected_kem_public.as_slice())
        );

        let migrated_bytes = fs::read(&path).unwrap();
        assert_ne!(migrated_bytes, legacy_bytes);
        let mut migrated: StoredIdentity = serde_json::from_slice(&migrated_bytes).unwrap();
        assert!(
            !migrated.identity.normalize_legacy_xwing_order(),
            "the atomically rewritten identity must already use draft-09 pk_M || pk_X order"
        );
        let migrated_identity = LocalIdentity::try_from(migrated.identity).unwrap();
        assert_eq!(migrated_identity.device_id, expected_device_id);
        assert_eq!(
            migrated_identity.kem_private_key(suite),
            Some(expected_kem_private.as_slice())
        );
        assert_eq!(
            migrated_identity
                .kem_public_keys()
                .iter()
                .find_map(|(stored_suite, public_key)| {
                    (*stored_suite == suite).then_some(public_key.as_slice())
                }),
            Some(expected_kem_public.as_slice())
        );
        assert!(
            fs::read_dir(path.parent().unwrap())
                .unwrap()
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .all(|name| !name.starts_with(".p2p_identity.json.") || !name.ends_with(".tmp"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn linked_identity_lock_is_rejected_without_generation_or_target_write() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let private_dir = dir.path().join("identity");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&private_dir)
            .unwrap();
        let path = private_dir.join("p2p_identity.json");
        let victim = private_dir.join("lock-victim");
        fs::write(&victim, b"preserve-lock-target").unwrap();
        symlink(&victim, path.with_extension("lock")).unwrap();
        let generator_called = AtomicBool::new(false);

        let error = LocalIdentityStore::load_or_generate_at_with_generator(path.clone(), || {
            generator_called.store(true, Ordering::SeqCst);
            Err(LocalIdentityError::Generate(
                "generator must not run".to_string(),
            ))
        })
        .unwrap_err();

        assert!(matches!(error, LocalIdentityError::UnsafePath { .. }));
        assert!(!generator_called.load(Ordering::SeqCst));
        assert_eq!(fs::read(victim).unwrap(), b"preserve-lock-target");
        assert!(!path.exists());

        fs::remove_file(path.with_extension("lock")).unwrap();
        let hardlink_target = private_dir.join("hardlink-target");
        fs::write(&hardlink_target, b"preserve-hardlink-target").unwrap();
        fs::hard_link(&hardlink_target, path.with_extension("lock")).unwrap();
        let generator_called = AtomicBool::new(false);
        let error = LocalIdentityStore::load_or_generate_at_with_generator(path.clone(), || {
            generator_called.store(true, Ordering::SeqCst);
            Err(LocalIdentityError::Generate(
                "generator must not run".to_string(),
            ))
        })
        .unwrap_err();
        assert!(matches!(error, LocalIdentityError::UnsafePath { .. }));
        assert!(!generator_called.load(Ordering::SeqCst));
        assert_eq!(
            fs::read(hardlink_target).unwrap(),
            b"preserve-hardlink-target"
        );
        assert!(!path.exists());
    }

    #[test]
    fn migration_completes_inside_generation_transaction_without_rotating_owner() {
        let canonical = CryptoSuiteId::MlKem768Aes256GcmMlDsa65;
        let alias = CryptoSuiteId::MlKem768FsCompatAes256GcmMlDsa65;
        let mut identity =
            LocalIdentity::generate("migration-owner-01".to_string(), &[canonical]).unwrap();
        identity.supported_suites.retain(|suite| *suite != alias);
        identity
            .kem_private_keys
            .retain(|(suite, _)| *suite != alias);
        identity
            .kem_public_keys
            .retain(|(suite, _)| *suite != alias);
        let expected_device_id = identity.device_id.clone();

        let dir = tempfile::tempdir().unwrap();
        let private_dir = dir.path().join("identity");
        #[cfg(unix)]
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&private_dir)
            .unwrap();
        #[cfg(not(unix))]
        fs::create_dir(&private_dir).unwrap();
        let path = private_dir.join("p2p_identity.json");
        fs::write(
            &path,
            serde_json::to_vec(&StoredIdentity {
                identity: PersistedLocalIdentity::from(&identity),
            })
            .unwrap(),
        )
        .unwrap();
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        let migrated = LocalIdentityStore::load_or_generate_at_with_generator(path.clone(), || {
            panic!("migration must reuse the existing owner")
        })
        .unwrap();
        assert_eq!(migrated.device_id, expected_device_id);
        assert!(migrated.supported_suites.contains(&alias));

        let persisted = LocalIdentityStore::load_at(path).unwrap().unwrap();
        assert_eq!(persisted.device_id, expected_device_id);
        assert!(persisted.supported_suites.contains(&alias));
    }

    #[cfg(unix)]
    #[test]
    fn identity_store_creates_private_durable_paths() {
        let identity = LocalIdentity::generate(
            "private-identity".to_string(),
            &[CryptoSuiteId::X25519Aes256GcmEd25519],
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let private_dir = dir.path().join("identity");
        let path = private_dir.join("p2p_identity.json");

        LocalIdentityStore::save_at(&identity, path.clone()).unwrap();

        assert_eq!(
            fs::symlink_metadata(&private_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(LocalIdentityStore::load_at(path).unwrap().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn identity_store_rejects_symlinks_and_unsafe_permissions() {
        use std::os::unix::fs::symlink;

        let identity = LocalIdentity::generate(
            "unsafe-identity-01".to_string(),
            &[CryptoSuiteId::X25519Aes256GcmEd25519],
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let private_dir = dir.path().join("identity");
        let target = private_dir.join("target.json");
        LocalIdentityStore::save_at(&identity, target.clone()).unwrap();

        let linked = private_dir.join("linked.json");
        symlink(&target, &linked).unwrap();
        assert!(matches!(
            LocalIdentityStore::load_at(linked.clone()),
            Err(LocalIdentityError::UnsafePath { .. })
        ));
        assert!(matches!(
            LocalIdentityStore::save_at(&identity, linked),
            Err(LocalIdentityError::UnsafePath { .. })
        ));

        let generated = AtomicBool::new(false);
        let linked = private_dir.join("generation-linked.json");
        symlink(&target, &linked).unwrap();
        assert!(matches!(
            LocalIdentityStore::load_or_generate_at_with_generator(linked, || {
                generated.store(true, Ordering::SeqCst);
                Ok(identity.clone())
            }),
            Err(LocalIdentityError::UnsafePath { .. })
        ));
        assert!(!generated.load(Ordering::SeqCst));

        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            LocalIdentityStore::load_at(target.clone()),
            Err(LocalIdentityError::UnsafePermissions { .. })
        ));
        assert!(matches!(
            LocalIdentityStore::save_at(&identity, target),
            Err(LocalIdentityError::UnsafePermissions { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn stale_legacy_temporary_symlink_cannot_block_or_redirect_identity_save() {
        use std::os::unix::fs::symlink;

        let identity = LocalIdentity::generate(
            "temp-link-identity".to_string(),
            &[CryptoSuiteId::X25519Aes256GcmEd25519],
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let private_dir = dir.path().join("identity");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&private_dir)
            .unwrap();
        let path = private_dir.join("p2p_identity.json");
        let victim = private_dir.join("victim");
        fs::write(&victim, b"do-not-overwrite").unwrap();
        symlink(&victim, path.with_extension("tmp")).unwrap();
        let crash_temp = private_dir.join(".p2p_identity.json.crashed-transaction.tmp");
        fs::write(&crash_temp, b"stale-private-bytes").unwrap();
        fs::set_permissions(&crash_temp, fs::Permissions::from_mode(0o600)).unwrap();

        LocalIdentityStore::save_at(&identity, path.clone()).unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"do-not-overwrite");
        assert_eq!(fs::read(&crash_temp).unwrap(), b"stale-private-bytes");
        assert!(path.with_extension("tmp").is_symlink());
        assert!(LocalIdentityStore::load_at(path).unwrap().is_some());
        assert!(
            fs::read_dir(&private_dir)
                .unwrap()
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| name != ".p2p_identity.json.crashed-transaction.tmp")
                .all(|name| !name.starts_with(".p2p_identity.json.") || !name.ends_with(".tmp"))
        );
    }

    #[test]
    fn identity_generation_is_exact_across_processes() {
        const STORE_ENV: &str = "SKYBRIDGE_TEST_EXACT_IDENTITY_STORE";
        const RESULT_ENV: &str = "SKYBRIDGE_TEST_EXACT_IDENTITY_RESULT";
        const GENERATED_ENV: &str = "SKYBRIDGE_TEST_EXACT_IDENTITY_GENERATED";

        if let (Ok(store_path), Ok(result_path), Ok(generated_path)) = (
            std::env::var(STORE_ENV),
            std::env::var(RESULT_ENV),
            std::env::var(GENERATED_ENV),
        ) {
            let identity = LocalIdentityStore::load_or_generate_at_with_generator(
                PathBuf::from(store_path),
                || {
                    fs::write(&generated_path, b"generator-called")?;
                    std::thread::sleep(std::time::Duration::from_millis(150));
                    LocalIdentity::generate(
                        Uuid::new_v4().to_string(),
                        &[CryptoSuiteId::X25519Aes256GcmEd25519],
                    )
                    .map_err(|error| LocalIdentityError::Generate(error.to_string()))
                },
            )
            .unwrap();
            fs::write(result_path, identity.device_id).unwrap();
            return;
        }

        const PROCESSES: usize = 4;
        let dir = tempfile::tempdir().unwrap();
        let store_path = dir.path().join("identity").join("p2p_identity.json");
        let executable = std::env::current_exe().unwrap();
        let test_name = "p2p::identity::tests::identity_generation_is_exact_across_processes";
        let mut children = Vec::new();

        for index in 0..PROCESSES {
            let result_path = dir.path().join(format!("result-{index}"));
            let generated_path = dir.path().join(format!("generated-{index}"));
            let child = std::process::Command::new(&executable)
                .arg("--exact")
                .arg(test_name)
                .arg("--nocapture")
                .env(STORE_ENV, &store_path)
                .env(RESULT_ENV, &result_path)
                .env(GENERATED_ENV, &generated_path)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            children.push((child, result_path, generated_path));
        }

        let mut device_ids = HashSet::new();
        let mut generator_calls = 0usize;
        for (child, result_path, generated_path) in children {
            let child = child.wait_with_output().unwrap();
            assert!(
                child.status.success(),
                "child failed:\nstdout={}\nstderr={}",
                String::from_utf8_lossy(&child.stdout),
                String::from_utf8_lossy(&child.stderr)
            );
            device_ids.insert(fs::read_to_string(result_path).unwrap());
            if generated_path.exists() {
                generator_calls += 1;
            }
        }

        assert_eq!(device_ids.len(), 1, "all processes must reuse one owner");
        assert_eq!(generator_calls, 1, "only the lock holder may generate");
        let persisted = LocalIdentityStore::load_at(store_path).unwrap().unwrap();
        assert!(device_ids.contains(&persisted.device_id));
    }
}
