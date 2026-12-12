//! Private resumable prefixes, scoped to the local/remote signing identities and destination.
//! One temporary record is atomically renamed only after all data has been flushed.

use super::wire::{Error, MAX_FILE, Metadata, Result};
use crate::transfer::AtomicInboundFile;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_HEADER: usize = 65536;
const RETAIN_SECONDS: u64 = 24 * 3600;
const MAX_RECORDS: usize = 32;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Owner {
    pub local: String,
    pub local_fingerprint: String,
    pub peer: String,
    pub peer_fingerprint: String,
    pub destination: PathBuf,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Prefix {
    owner: Owner,
    pub metadata: Metadata,
    pub path: PathBuf,
    pub offset: u64,
    prefix_sha256: [u8; 32],
    saved: u64,
}

fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|_| Error::Invalid("invalid system time"))
}

fn name(owner: &Owner, id: &str) -> Result<String> {
    let bytes =
        serde_json::to_vec(&(owner, id)).map_err(|_| Error::Invalid("invalid checkpoint owner"))?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn validate_local(stat: &fs::Metadata, directory: bool) -> Result<()> {
    // SAFETY: geteuid takes no arguments and only reads this process's effective UID.
    let uid = unsafe { libc::geteuid() };
    if stat.uid() != uid
        || stat.mode() & 0o077 != 0
        || if directory {
            !stat.is_dir()
        } else {
            !stat.is_file() || stat.nlink() != 1
        }
    {
        return Err(Error::Invalid(
            "unsafe resume storage permissions or file type",
        ));
    }
    Ok(())
}

struct CheckpointLock(fs::File);

impl Drop for CheckpointLock {
    fn drop(&mut self) {
        // A child process may still hold an inherited duplicate until exec.
        if let Err(error) = self.0.unlock() {
            tracing::error!(%error,"Failed to release the checkpoint file lock");
        }
    }
}

fn lock(path: &Path) -> Result<CheckpointLock> {
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .mode(0o600)
        .open(path)?;
    validate_local(&file.metadata()?, false)?;
    file.try_lock()
        .map_err(|e| Error::State(format!("checkpoint is unavailable: {e}")))?;
    Ok(CheckpointLock(file))
}

fn open(path: &Path) -> Result<fs::File> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    validate_local(&file.metadata()?, false)?;
    Ok(file)
}

pub(super) struct Lease {
    root: PathBuf,
    path: PathBuf,
    id: String,
    owner: Owner,
    _guard: CheckpointLock,
}

struct Pending(PathBuf);
impl Drop for Pending {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_file(&self.0)
            && e.kind() != io::ErrorKind::NotFound
        {
            tracing::error!(error=%e,"could not remove incomplete classic checkpoint");
        }
    }
}

impl Lease {
    pub fn acquire(root: &Path, owner: Owner, id: &str) -> Result<Self> {
        if !root.is_absolute() || !owner.destination.is_absolute() {
            return Err(Error::Invalid("checkpoint paths must be absolute"));
        }
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(root)?;
        validate_local(&fs::symlink_metadata(root)?, true)?;
        let base = name(&owner, id)?;
        // A bounded set of hashed lock stripes avoids leaking one lock file per transfer.
        let guard = lock(&root.join(format!("{}.lock", &base[..2])))?;
        Ok(Self {
            root: root.to_owned(),
            path: root.join(format!("{base}.resume")),
            id: id.to_owned(),
            owner,
            _guard: guard,
        })
    }

    fn read_record(path: &Path) -> Result<(fs::File, Prefix)> {
        use io::Read;
        let mut file = open(path)?;
        let mut length = [0; 4];
        file.read_exact(&mut length)?;
        let length = u32::from_be_bytes(length) as usize;
        if !(1..=MAX_HEADER).contains(&length) {
            return Err(Error::Invalid("checkpoint header size"));
        }
        let mut payload = vec![0; length];
        file.read_exact(&mut payload)?;
        let prefix: Prefix = serde_json::from_slice(&payload)
            .map_err(|_| Error::Invalid("corrupt checkpoint header"))?;
        let base = name(&prefix.owner, &prefix.metadata.transfer_id)?;
        if path.file_stem().and_then(|s| s.to_str()) != Some(base.as_str())
            || prefix.offset == 0
            || prefix.offset > MAX_FILE
            || prefix.offset + length as u64 + 4 != file.metadata()?.len()
            || prefix.saved > now()?.saturating_add(300)
            || !prefix.path.is_absolute()
            || prefix.owner.peer != prefix.metadata.sender_device_id
        {
            return Err(Error::Invalid("checkpoint contents or ownership mismatch"));
        }
        prefix.metadata.validate()?;
        prefix.metadata.offset(prefix.offset)?;
        Ok((file, prefix))
    }

    pub fn load(&self) -> Result<Option<(tokio::fs::File, Prefix)>> {
        let (file, record) = match Self::read_record(&self.path) {
            Ok(value) => value,
            Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if record.owner != self.owner || record.metadata.transfer_id != self.id {
            return Err(Error::Invalid("foreign checkpoint"));
        }
        if now()?.saturating_sub(record.saved) >= RETAIN_SECONDS {
            self.remove()?;
            return Ok(None);
        }
        Ok(Some((tokio::fs::File::from_std(file), record)))
    }

    pub async fn save(&self, metadata: &Metadata, stage: &mut AtomicInboundFile) -> Result<()> {
        let offset = stage.bytes_written();
        metadata.offset(offset)?;
        let (mut input, prefix_sha256) = stage.checkpoint_reader().await?;
        let record = Prefix {
            owner: self.owner.clone(),
            metadata: metadata.clone(),
            path: stage.final_path().to_owned(),
            offset,
            prefix_sha256,
            saved: now()?,
        };
        let header =
            serde_json::to_vec(&record).map_err(|_| Error::Invalid("checkpoint serialization"))?;
        if header.len() > MAX_HEADER {
            return Err(Error::Invalid("checkpoint header too large"));
        }
        let temporary = self.root.join(format!("{}.pending", uuid::Uuid::new_v4()));
        let mut output = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .await?;
        let _cleanup = Pending(temporary.clone());
        output
            .write_u32(
                u32::try_from(header.len())
                    .map_err(|_| Error::Invalid("checkpoint header too large"))?,
            )
            .await?;
        output.write_all(&header).await?;
        if tokio::io::copy(&mut input, &mut output).await? != offset {
            return Err(Error::Invalid("incomplete checkpoint copy"));
        }
        output.flush().await?;
        output.sync_all().await?;
        drop(output);
        let _index = lock(&self.root.join("index.lock"))?;
        let mut count = 1;
        let mut total = offset;
        for (index, entry) in fs::read_dir(&self.root)?.enumerate() {
            if index >= 512 {
                return Err(Error::Invalid("too many checkpoint entries"));
            }
            let path = entry?.path();
            if path == self.path || path.extension().and_then(|s| s.to_str()) != Some("resume") {
                continue;
            }
            let (_, saved) = Self::read_record(&path)?;
            if now()?.saturating_sub(saved.saved) >= RETAIN_SECONDS {
                let expired = Self::acquire(&self.root, saved.owner, &saved.metadata.transfer_id)?;
                expired.remove()?;
            } else {
                count += 1;
                total += saved.offset;
            }
        }
        if count > MAX_RECORDS || total > MAX_FILE {
            return Err(Error::Invalid("checkpoint quota reached"));
        }
        fs::rename(&temporary, &self.path)?;
        fs::File::open(&self.root)?.sync_all()?;
        Ok(())
    }

    pub fn remove(&self) -> Result<()> {
        fs::remove_file(&self.path)?;
        fs::File::open(&self.root)?.sync_all()?;
        Ok(())
    }
}

impl Prefix {
    pub async fn restore(
        &self,
        mut reader: tokio::fs::File,
        stage: &mut AtomicInboundFile,
        offset: u64,
    ) -> Result<()> {
        self.metadata.offset(offset)?;
        if offset > self.offset {
            return Err(Error::Invalid("checkpoint exceeds retained content"));
        }
        let mut hash = Sha256::new();
        let mut buffer = vec![0; self.metadata.chunk_size];
        let mut cursor = 0;
        while cursor < self.offset {
            let n = (self.offset - cursor).min(buffer.len() as u64) as usize;
            reader.read_exact(&mut buffer[..n]).await?;
            hash.update(&buffer[..n]);
            if cursor < offset {
                stage
                    .write_legacy_chunk(
                        &self.metadata.transfer_id,
                        stage.next_chunk(),
                        self.metadata.total(),
                        &buffer[..n],
                    )
                    .await?;
            }
            cursor += n as u64;
        }
        if stage.bytes_written() != offset
            || <[u8; 32]>::from(hash.finalize()) != self.prefix_sha256
        {
            return Err(Error::Invalid("checkpoint content changed"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod lock_tests {
    use super::*;
    #[test]
    fn checkpoint_owner_excludes_writers_but_releases_before_an_inherited_handle_closes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("index.lock");
        let owner = lock(&path).unwrap();
        let duplicate = owner.0.try_clone().unwrap();
        assert!(matches!(lock(&path), Err(Error::State(_))));
        drop(owner);
        let next = lock(&path).unwrap();
        drop(duplicate);
        assert!(matches!(lock(&path), Err(Error::State(_))));
        drop(next);
        assert!(lock(&path).is_ok());
    }
}
