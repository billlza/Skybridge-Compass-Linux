//! A selected file stays bound to one open descriptor for hashing and sending.

use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use super::{FileMetadata, InboundTransferLimits, validate_transfer_file_name};

#[derive(PartialEq, Eq)]
struct SourceIdentity {
    device: u64,
    inode: u64,
    length: u64,
    modified: (i64, i64),
    changed: (i64, i64),
    links: u64,
}

impl From<&std::fs::Metadata> for SourceIdentity {
    fn from(value: &std::fs::Metadata) -> Self {
        Self {
            device: value.dev(),
            inode: value.ino(),
            length: value.len(),
            modified: (value.mtime(), value.mtime_nsec()),
            changed: (value.ctime(), value.ctime_nsec()),
            links: value.nlink(),
        }
    }
}

/// The only file source used by an outbound transaction. No later operation
/// reopens its path; replacement or modification cannot change the selected bytes.
pub struct PreparedOutgoingFile {
    file: tokio::fs::File,
    identity: SourceIdentity,
    metadata: FileMetadata,
    digest: [u8; 32],
    transmitted_digest: Sha256,
    offset: u64,
}

impl PreparedOutgoingFile {
    fn source_options() -> std::fs::OpenOptions {
        let mut options = std::fs::OpenOptions::new();
        options
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        options
    }

    fn validate_source(stat: &std::fs::Metadata, maximum: u64) -> io::Result<()> {
        if !stat.is_file() || stat.nlink() != 1 || stat.len() > maximum {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "send requires a single-link regular file within the file-size limit",
            ));
        }
        Ok(())
    }

    /// Open a local preview without hashing or starting a transfer. Call on a
    /// blocking worker. Sending always prepares and validates its own descriptor.
    pub fn open_for_preview(path: &Path) -> io::Result<std::fs::File> {
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Choose a local file",
            ));
        }
        let file = Self::source_options().open(path)?;
        Self::validate_source(
            &file.metadata()?,
            InboundTransferLimits::default().max_file_size,
        )?;
        Ok(file)
    }

    /// Open a regular file without following a final symlink, hash it, and rewind
    /// the same descriptor. The caller owns the preparation deadline/cancellation.
    pub async fn open(path: &Path) -> io::Result<Self> {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "file name must be UTF-8")
            })?;
        let limits = InboundTransferLimits::default();
        validate_transfer_file_name(name, limits.max_file_name_bytes)?;
        let mut file = tokio::fs::OpenOptions::from(Self::source_options())
            .open(path)
            .await?;
        let stat = file.metadata().await?;
        Self::validate_source(&stat, limits.max_file_size)?;
        let identity = SourceIdentity::from(&stat);
        let mut hasher = Sha256::new();
        let mut buffer = vec![0; 64 * 1024];
        let mut hashed = 0_u64;
        loop {
            let count = file.read(&mut buffer).await?;
            if count == 0 {
                break;
            }
            hashed += count as u64;
            if hashed > stat.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "selected file grew during preparation",
                ));
            }
            hasher.update(&buffer[..count]);
        }
        if hashed != stat.len() || SourceIdentity::from(&file.metadata().await?) != identity {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "selected file changed during preparation",
            ));
        }
        file.rewind().await?;
        let digest: [u8; 32] = hasher.finalize().into();
        let metadata = FileMetadata {
            name: name.into(),
            size: stat.len(),
            mime_type: mime_guess::from_path(path).first_raw().map(str::to_owned),
            hash: Some(hex::encode(digest)),
            created: stat.created().ok().map(Into::into),
            modified: Some(stat.modified()?.into()),
            is_directory: false,
            relative_path: None,
        };
        Ok(Self {
            file,
            identity,
            metadata,
            digest,
            transmitted_digest: Sha256::new(),
            offset: 0,
        })
    }

    /// Metadata and digest describe the descriptor that preparation actually read.
    pub fn metadata(&self) -> &FileMetadata {
        &self.metadata
    }

    /// Read the next bounded chunk, rejecting truncation and concurrent changes.
    pub async fn read_chunk(&mut self, maximum: usize) -> io::Result<Vec<u8>> {
        if maximum == 0 || maximum > super::CROSS_PLATFORM_MAX_CHUNK_SIZE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid outbound chunk size",
            ));
        }
        self.validate_identity().await?;
        let remaining = self.metadata.size - self.offset;
        let count = usize::try_from(remaining.min(maximum as u64)).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "outbound chunk size overflow")
        })?;
        let mut chunk = vec![0; count];
        self.file.read_exact(&mut chunk).await?;
        self.validate_identity().await?;
        self.offset += count as u64;
        self.transmitted_digest.update(&chunk);
        Ok(chunk)
    }

    async fn validate_identity(&self) -> io::Result<()> {
        if SourceIdentity::from(&self.file.metadata().await?) != self.identity {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "selected file changed during transfer",
            ));
        }
        Ok(())
    }

    /// A completion message is permitted only after the full selected content was
    /// read unchanged. Consuming the source releases its file descriptor.
    pub async fn finish(self) -> io::Result<[u8; 32]> {
        self.validate_identity().await?;
        if self.offset != self.metadata.size
            || <[u8; 32]>::from(self.transmitted_digest.finalize()) != self.digest
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "outbound content does not match the selected file",
            ));
        }
        Ok(self.digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn renamed_path_never_reopens_replacement_contents() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chosen.txt");
        std::fs::write(&path, b"chosen").unwrap();
        let mut selected = PreparedOutgoingFile::open(&path).await.unwrap();
        // Renaming also changes ctime. Rejecting that change is permitted, but
        // the replacement bytes must never be read through the selected owner.
        std::fs::rename(&path, dir.path().join("old.txt")).unwrap();
        std::fs::write(&path, b"secret").unwrap();
        match selected.read_chunk(32).await {
            Ok(bytes) => assert_eq!(bytes, b"chosen"),
            Err(error) => assert_eq!(error.kind(), io::ErrorKind::InvalidData),
        }
    }

    #[tokio::test]
    async fn modification_and_truncation_cannot_get_a_completion_digest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chosen.txt");
        std::fs::write(&path, b"first").unwrap();
        let mut selected = PreparedOutgoingFile::open(&path).await.unwrap();
        assert_eq!(selected.read_chunk(2).await.unwrap(), b"fi");
        std::fs::write(&path, b"x").unwrap();
        assert!(selected.read_chunk(32).await.is_err());
        assert!(selected.finish().await.is_err());
    }

    #[tokio::test]
    async fn exact_bytes_and_empty_file_complete_but_partial_reads_do_not() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chosen.txt");
        for data in [b"".as_slice(), b"unmodified file"] {
            std::fs::write(&path, data).unwrap();
            let mut selected = PreparedOutgoingFile::open(&path).await.unwrap();
            assert_eq!(selected.read_chunk(32).await.unwrap(), data);
            assert_eq!(
                selected.finish().await.unwrap(),
                <[u8; 32]>::from(Sha256::digest(data))
            );
        }
        let selected = PreparedOutgoingFile::open(&path).await.unwrap();
        assert!(selected.finish().await.is_err());
    }

    #[tokio::test]
    async fn symlinks_hardlinks_and_directories_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chosen.txt");
        std::fs::write(&path, b"content").unwrap();
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(&path, &alias).unwrap();
        assert!(PreparedOutgoingFile::open(&alias).await.is_err());
        std::fs::hard_link(&path, dir.path().join("hard")).unwrap();
        assert!(PreparedOutgoingFile::open(&path).await.is_err());
        assert!(PreparedOutgoingFile::open(dir.path()).await.is_err());
    }
}
