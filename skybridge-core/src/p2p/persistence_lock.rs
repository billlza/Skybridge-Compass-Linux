//! Shared cross-process locking for security-sensitive P2P persistence.

use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

use thiserror::Error;

const PERSISTENCE_LOCK_TIMEOUT: Duration = Duration::from_secs(2);
const PERSISTENCE_LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Debug, Error)]
pub(super) enum PersistenceLockError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Unsafe persistence lock path {path}: {reason}")]
    UnsafePath { path: PathBuf, reason: &'static str },
    #[error("In-process persistence lock poisoned: {0}")]
    Poisoned(String),
    #[error("Persistence lock path changed repeatedly while being opened: {0}")]
    UnstablePath(PathBuf),
    #[error("Timed out waiting for the persistence lock protecting {0}")]
    TimedOut(PathBuf),
}

/// Holds the process-local mutex and the operating-system file lock.
///
/// Locks are always acquired in that order and released together on drop.
pub(super) struct ExclusivePersistenceLock {
    _process_guard: MutexGuard<'static, ()>,
    _lock_file: File,
}

pub(super) fn acquire_exclusive_persistence_lock(
    data_path: &Path,
    process_lock: &'static Mutex<()>,
) -> Result<ExclusivePersistenceLock, PersistenceLockError> {
    acquire_exclusive_persistence_lock_until(
        data_path,
        process_lock,
        Instant::now() + PERSISTENCE_LOCK_TIMEOUT,
    )
}

fn acquire_exclusive_persistence_lock_until(
    data_path: &Path,
    process_lock: &'static Mutex<()>,
    deadline: Instant,
) -> Result<ExclusivePersistenceLock, PersistenceLockError> {
    let process_guard = loop {
        match process_lock.try_lock() {
            Ok(guard) => break guard,
            Err(TryLockError::Poisoned(error)) => {
                return Err(PersistenceLockError::Poisoned(error.to_string()));
            }
            Err(TryLockError::WouldBlock) => wait_for_lock_retry(data_path, deadline)?,
        }
    };
    let lock_path = data_path.with_extension("lock");
    let lock_file = open_validated_lock_file(&lock_path)?;
    loop {
        match lock_file.try_lock() {
            Ok(()) => break,
            Err(std::fs::TryLockError::WouldBlock) => {
                wait_for_lock_retry(data_path, deadline)?;
            }
            Err(std::fs::TryLockError::Error(error)) => return Err(error.into()),
        }
    }
    validate_path_matches_open_file(&lock_path, &lock_file)?;
    Ok(ExclusivePersistenceLock {
        _process_guard: process_guard,
        _lock_file: lock_file,
    })
}

fn wait_for_lock_retry(data_path: &Path, deadline: Instant) -> Result<(), PersistenceLockError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(PersistenceLockError::TimedOut(data_path.to_path_buf()));
    }
    thread::sleep(PERSISTENCE_LOCK_RETRY_INTERVAL.min(deadline.duration_since(now)));
    Ok(())
}

fn open_validated_lock_file(lock_path: &Path) -> Result<File, PersistenceLockError> {
    const MAX_PATH_RACE_RETRIES: usize = 8;

    for _ in 0..MAX_PATH_RACE_RETRIES {
        match fs::symlink_metadata(lock_path) {
            Ok(metadata) => {
                validate_regular_lock_file(lock_path, &metadata)?;
                let mut options = OpenOptions::new();
                options.read(true).write(true);
                #[cfg(unix)]
                options.custom_flags(libc::O_NOFOLLOW);
                let file = match options.open(lock_path) {
                    Ok(file) => file,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error.into()),
                };
                validate_opened_file_identity(lock_path, &metadata, &file.metadata()?)?;
                return Ok(file);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut options = OpenOptions::new();
                options.read(true).write(true).create_new(true);
                #[cfg(unix)]
                options.mode(0o600);
                match options.open(lock_path) {
                    Ok(file) => {
                        validate_path_matches_open_file(lock_path, &file)?;
                        return Ok(file);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(error) => return Err(error.into()),
                }
            }
            Err(error) => return Err(error.into()),
        }
    }

    Err(PersistenceLockError::UnstablePath(lock_path.to_path_buf()))
}

fn validate_path_matches_open_file(
    lock_path: &Path,
    file: &File,
) -> Result<(), PersistenceLockError> {
    let path_metadata = fs::symlink_metadata(lock_path)?;
    validate_regular_lock_file(lock_path, &path_metadata)?;
    validate_opened_file_identity(lock_path, &path_metadata, &file.metadata()?)
}

fn validate_regular_lock_file(
    path: &Path,
    metadata: &fs::Metadata,
) -> Result<(), PersistenceLockError> {
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PersistenceLockError::UnsafePath {
            path: path.to_path_buf(),
            reason: "lock must be a regular file",
        });
    }
    #[cfg(unix)]
    {
        if metadata.nlink() != 1 {
            return Err(PersistenceLockError::UnsafePath {
                path: path.to_path_buf(),
                reason: "lock must not be hard-linked",
            });
        }
        if metadata.permissions().mode() & 0o022 != 0 {
            return Err(PersistenceLockError::UnsafePath {
                path: path.to_path_buf(),
                reason: "lock must not be group- or world-writable",
            });
        }
    }
    Ok(())
}

fn validate_opened_file_identity(
    path: &Path,
    expected: &fs::Metadata,
    opened: &fs::Metadata,
) -> Result<(), PersistenceLockError> {
    #[cfg(unix)]
    if expected.dev() != opened.dev() || expected.ino() != opened.ino() {
        return Err(PersistenceLockError::UnsafePath {
            path: path.to_path_buf(),
            reason: "lock changed while it was being opened",
        });
    }
    #[cfg(not(unix))]
    let _ = (path, expected, opened);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_PROCESS_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn persistence_lock_contention_is_bounded_and_recovers() {
        let directory = tempfile::tempdir().expect("test directory");
        let data_path = directory.path().join("store.json");
        let first = acquire_exclusive_persistence_lock_until(
            &data_path,
            &TEST_PROCESS_LOCK,
            Instant::now() + Duration::from_secs(1),
        )
        .expect("first lock");

        let started = Instant::now();
        let error = match acquire_exclusive_persistence_lock_until(
            &data_path,
            &TEST_PROCESS_LOCK,
            started + Duration::from_millis(25),
        ) {
            Ok(_) => panic!("contended lock must time out"),
            Err(error) => error,
        };
        assert!(matches!(error, PersistenceLockError::TimedOut(path) if path == data_path));
        assert!(started.elapsed() < Duration::from_secs(1));

        drop(first);
        acquire_exclusive_persistence_lock_until(
            &data_path,
            &TEST_PROCESS_LOCK,
            Instant::now() + Duration::from_secs(1),
        )
        .expect("lock must be reusable after release");
    }
}
