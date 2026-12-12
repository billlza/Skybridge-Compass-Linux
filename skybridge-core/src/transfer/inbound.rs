use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use super::CROSS_PLATFORM_MAX_CHUNK_SIZE_BYTES;

const GIB: u64 = 1024 * 1024 * 1024;

/// Resource and protocol limits for an inbound file transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboundTransferLimits {
    /// Maximum encoded metadata frame size accepted from a peer.
    pub max_metadata_bytes: usize,
    /// Maximum declared size of one inbound file.
    pub max_file_size: u64,
    /// Maximum payload bytes accepted in one file chunk.
    pub max_chunk_size: usize,
    /// Maximum number of chunks allowed in one transfer.
    pub max_chunks: u64,
    /// Maximum number of concurrently admitted inbound transfers.
    pub max_concurrent: usize,
    /// Maximum aggregate declared bytes reserved by active transfers.
    pub max_inflight_bytes: u64,
    /// Maximum UTF-8 byte length of a transfer identifier.
    pub max_transfer_id_bytes: usize,
    /// Maximum UTF-8 byte length of a destination file name.
    pub max_file_name_bytes: usize,
}

impl Default for InboundTransferLimits {
    fn default() -> Self {
        Self {
            max_metadata_bytes: 64 * 1024,
            max_file_size: 2 * GIB,
            max_chunk_size: CROSS_PLATFORM_MAX_CHUNK_SIZE_BYTES,
            max_chunks: 65_536,
            max_concurrent: 4,
            max_inflight_bytes: 4 * GIB,
            max_transfer_id_bytes: 36,
            max_file_name_bytes: 255,
        }
    }
}

impl InboundTransferLimits {
    /// Validates that every limit is positive and that one maximum-sized file can be admitted.
    pub fn validate(&self) -> io::Result<()> {
        if self.max_metadata_bytes == 0
            || self.max_file_size == 0
            || self.max_chunk_size == 0
            || self.max_chunks == 0
            || self.max_concurrent == 0
            || self.max_inflight_bytes == 0
            || self.max_transfer_id_bytes == 0
            || self.max_file_name_bytes == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "inbound transfer limits must all be positive",
            ));
        }
        if self.max_inflight_bytes < self.max_file_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "inflight byte quota must admit one maximum-sized file",
            ));
        }
        Ok(())
    }
}

/// Validated immutable metadata for one inbound file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundTransferSpec {
    transfer_id: String,
    file_size: u64,
    chunk_size: usize,
    total_chunks: u64,
    expected_sha256: Option<[u8; 32]>,
}

impl InboundTransferSpec {
    /// Validates untrusted transfer metadata and constructs an immutable inbound specification.
    pub fn new(
        transfer_id: String,
        file_name: &str,
        file_size: u64,
        chunk_size: usize,
        declared_total_chunks: u64,
        expected_sha256: Option<String>,
        limits: InboundTransferLimits,
    ) -> io::Result<Self> {
        limits.validate()?;
        validate_bounded_text("transfer ID", &transfer_id, limits.max_transfer_id_bytes)?;
        validate_transfer_id(&transfer_id)?;
        Self::from_validated_id(
            transfer_id,
            file_name,
            file_size,
            chunk_size,
            declared_total_chunks,
            expected_sha256,
            limits,
        )
    }

    // The classic v2 channel has its own authenticated ID syntax. Its wire ID
    // remains an opaque comparison value and is never used to construct paths.
    #[cfg(unix)]
    pub(super) fn classic(
        transfer_id: String,
        file_name: &str,
        file_size: u64,
        chunk_size: usize,
        expected_sha256: String,
        limits: InboundTransferLimits,
    ) -> io::Result<Self> {
        limits.validate()?;
        super::classic::validate_identifier(&transfer_id)?;
        if chunk_size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty chunk size",
            ));
        }
        Self::from_validated_id(
            transfer_id,
            file_name,
            file_size,
            chunk_size,
            file_size.div_ceil(chunk_size as u64),
            Some(expected_sha256),
            limits,
        )
    }

    fn from_validated_id(
        transfer_id: String,
        file_name: &str,
        file_size: u64,
        chunk_size: usize,
        declared_total_chunks: u64,
        expected_sha256: Option<String>,
        limits: InboundTransferLimits,
    ) -> io::Result<Self> {
        validate_transfer_file_name(file_name, limits.max_file_name_bytes)?;
        if file_size > limits.max_file_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "declared file size exceeds inbound limit",
            ));
        }
        if chunk_size == 0 || chunk_size > limits.max_chunk_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "declared chunk size exceeds inbound limit",
            ));
        }
        let expected_total_chunks = if file_size == 0 {
            0
        } else {
            file_size.div_ceil(chunk_size as u64)
        };
        if declared_total_chunks != expected_total_chunks {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "declared chunk count does not match file size and chunk size",
            ));
        }
        if declared_total_chunks > limits.max_chunks {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "declared transfer requires too many chunks",
            ));
        }
        let expected_sha256 = expected_sha256
            .map(|value| decode_sha256_hex(&value))
            .transpose()?;
        Ok(Self {
            transfer_id,
            file_size,
            chunk_size,
            total_chunks: declared_total_chunks,
            expected_sha256,
        })
    }

    /// Returns the canonical transfer identifier.
    pub fn transfer_id(&self) -> &str {
        &self.transfer_id
    }

    /// Returns the declared file size in bytes.
    pub const fn file_size(&self) -> u64 {
        self.file_size
    }

    /// Returns the validated per-chunk payload size.
    pub const fn chunk_size(&self) -> usize {
        self.chunk_size
    }

    /// Returns the exact number of chunks required by the declared file size.
    pub const fn total_chunks(&self) -> u64 {
        self.total_chunks
    }

    fn expected_chunk_len(&self, chunk_index: u64) -> io::Result<usize> {
        if chunk_index >= self.total_chunks {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk index exceeds declared transfer",
            ));
        }
        let offset = chunk_index
            .checked_mul(self.chunk_size as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "chunk offset overflow"))?;
        let remaining = self.file_size.checked_sub(offset).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "chunk offset exceeds file size")
        })?;
        usize::try_from(remaining.min(self.chunk_size as u64)).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "expected chunk size is not representable",
            )
        })
    }
}

fn validate_bounded_text(label: &str, value: &str, max_bytes: usize) -> io::Result<()> {
    if value.trim().is_empty()
        || value.len() > max_bytes
        || value.chars().any(is_unsafe_visible_char)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid {label}"),
        ));
    }
    Ok(())
}

/// Returns whether a scalar is unsafe in a user-visible transfer identifier.
pub fn is_unsafe_visible_char(value: char) -> bool {
    value.is_control()
        || matches!(
            value,
            '\u{061c}'
                | '\u{200e}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2044}'
                | '\u{2066}'..='\u{2069}'
                | '\u{2215}'
                | '\u{29f5}'
                | '\u{29f8}'..='\u{29f9}'
                | '\u{fe68}'
                | '\u{ff0f}'
                | '\u{ff3c}'
        )
}

/// Validates a file name against the shared Apple-compatible transfer contract.
pub fn validate_transfer_file_name(value: &str, max_bytes: usize) -> io::Result<()> {
    if value.is_empty()
        || value.trim() != value
        || value.len() > max_bytes
        || matches!(value, "." | "..")
        || value.contains(['/', '\\'])
        || value.chars().any(is_unsafe_visible_char)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid file name",
        ));
    }
    Ok(())
}

pub(crate) fn validate_transfer_id(value: &str) -> io::Result<()> {
    let parsed = uuid::Uuid::parse_str(value).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "transfer ID must be a canonical UUID",
        )
    })?;
    if value.len() != 36 || parsed.is_nil() || parsed.hyphenated().to_string() != value {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "transfer ID must be a non-nil canonical UUID",
        ));
    }
    Ok(())
}

pub(crate) fn decode_sha256_hex(value: &str) -> io::Result<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected SHA-256 must be 64 hexadecimal characters",
        ));
    }
    let decoded = hex::decode(value).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "expected SHA-256 is not valid hexadecimal",
        )
    })?;
    decoded.try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "expected SHA-256 must decode to 32 bytes",
        )
    })
}

fn decode_sha256_bytes(value: &[u8]) -> io::Result<[u8; 32]> {
    value.try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "wire SHA-256 must contain exactly 32 bytes",
        )
    })
}

#[derive(Debug, Default)]
struct InboundUsage {
    active: usize,
    reserved_bytes: u64,
}

/// Shared fail-fast admission control for inbound transfers.
#[derive(Debug, Clone)]
pub struct InboundTransferGovernor {
    limits: InboundTransferLimits,
    usage: Arc<Mutex<InboundUsage>>,
}

impl Default for InboundTransferGovernor {
    fn default() -> Self {
        Self::from_validated_limits(InboundTransferLimits::default())
    }
}

impl InboundTransferGovernor {
    /// Creates an admission governor after validating all supplied limits.
    pub fn new(limits: InboundTransferLimits) -> io::Result<Self> {
        limits.validate()?;
        Ok(Self::from_validated_limits(limits))
    }

    fn from_validated_limits(limits: InboundTransferLimits) -> Self {
        Self {
            limits,
            usage: Arc::new(Mutex::new(InboundUsage::default())),
        }
    }

    /// Returns the immutable limits enforced by this governor.
    pub const fn limits(&self) -> InboundTransferLimits {
        self.limits
    }

    pub(super) fn try_reserve(&self, bytes: u64) -> io::Result<InboundReservation> {
        if bytes > self.limits.max_file_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "declared file size exceeds inbound limit",
            ));
        }
        let mut usage = self.usage.lock();
        if usage.active >= self.limits.max_concurrent {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "inbound transfer concurrency limit reached",
            ));
        }
        let reserved_bytes = usage.reserved_bytes.checked_add(bytes).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "inbound byte quota overflow")
        })?;
        if reserved_bytes > self.limits.max_inflight_bytes {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "inbound transfer byte quota reached",
            ));
        }
        usage.active += 1;
        usage.reserved_bytes = reserved_bytes;
        drop(usage);
        Ok(InboundReservation {
            usage: Arc::clone(&self.usage),
            bytes,
        })
    }
}

#[derive(Debug)]
pub(super) struct InboundReservation {
    usage: Arc<Mutex<InboundUsage>>,
    bytes: u64,
}

impl Drop for InboundReservation {
    fn drop(&mut self) {
        let mut usage = self.usage.lock();
        let Some(active) = usage.active.checked_sub(1) else {
            tracing::error!(
                reserved_bytes = usage.reserved_bytes,
                reservation_bytes = self.bytes,
                "inbound reservation count invariant violated during release"
            );
            return;
        };
        let Some(reserved_bytes) = usage.reserved_bytes.checked_sub(self.bytes) else {
            tracing::error!(
                active = usage.active,
                reserved_bytes = usage.reserved_bytes,
                reservation_bytes = self.bytes,
                "inbound reservation byte invariant violated during release"
            );
            return;
        };
        usage.active = active;
        usage.reserved_bytes = reserved_bytes;
    }
}

/// A same-directory, create-new inbound file transaction.
///
/// Dropping an uncommitted transaction closes and removes its partial file.
pub struct AtomicInboundFile {
    spec: InboundTransferSpec,
    final_path: PathBuf,
    temp_path: PathBuf,
    overwrite: bool,
    file: Option<tokio::fs::File>,
    next_chunk: u64,
    bytes_written: u64,
    hasher: Sha256,
    last_chunk: Option<AcceptedChunk>,
    committed: bool,
    _reservation: InboundReservation,
    _sleep: Option<super::SleepLease>,
    scan: Option<super::FileScanLevel>,
}

#[derive(Debug)]
struct AcceptedChunk {
    index: u64,
    data: Vec<u8>,
    sha256: [u8; 32],
}

/// Result of a strictly ordered chunk admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkWriteOutcome {
    /// The next expected chunk was durably appended to the partial file.
    Accepted,
    /// An identical retry of the immediately preceding chunk was accepted idempotently.
    Duplicate,
}

/// Proof returned only after file `sync_all`, an atomic namespace commit, and
/// a parent-directory sync on platforms that support directory handles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedInboundFile {
    final_path: PathBuf,
    file_size: u64,
    sha256: [u8; 32],
}

impl CommittedInboundFile {
    /// Returns the final published destination path.
    pub fn final_path(&self) -> &Path {
        &self.final_path
    }

    /// Returns the number of bytes committed.
    pub const fn file_size(&self) -> u64 {
        self.file_size
    }

    /// Returns the SHA-256 digest computed while receiving the file.
    pub const fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }
}

impl AtomicInboundFile {
    /// Creates a create-new partial file beside the destination and reserves inbound capacity.
    pub async fn create(
        final_path: PathBuf,
        overwrite: bool,
        spec: InboundTransferSpec,
        governor: &InboundTransferGovernor,
    ) -> io::Result<Self> {
        let parent = final_parent(&final_path)?;
        tokio::fs::create_dir_all(&parent).await?;
        let temp_path = parent.join(format!(".skybridge-{}.partial", uuid::Uuid::new_v4()));
        Self::create_at_temp_path(final_path, temp_path, overwrite, spec, governor).await
    }

    /// Prepare a protected partial file and acquire desktop policy before accepting any content.
    pub async fn create_with_policy(
        final_path: PathBuf,
        overwrite: bool,
        spec: InboundTransferSpec,
        governor: &InboundTransferGovernor,
        policy: super::LocalFilePolicy,
    ) -> io::Result<Self> {
        let lease = super::SleepLease::acquire(policy.keep_awake).await?;
        let mut transaction = Self::create(final_path, overwrite, spec, governor).await?;
        transaction._sleep = lease;
        transaction.scan = policy.scan;
        Ok(transaction)
    }

    async fn create_at_temp_path(
        final_path: PathBuf,
        temp_path: PathBuf,
        overwrite: bool,
        spec: InboundTransferSpec,
        governor: &InboundTransferGovernor,
    ) -> io::Result<Self> {
        let destination_parent = final_parent(&final_path)?;
        let temp_parent = final_parent(&temp_path)?;
        if destination_parent != temp_parent {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "partial file must be in the destination directory",
            ));
        }
        let reservation = governor.try_reserve(spec.file_size)?;
        let mut options = tokio::fs::OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let file = options.open(&temp_path).await?;
        Ok(Self {
            spec,
            final_path,
            temp_path,
            overwrite,
            file: Some(file),
            next_chunk: 0,
            bytes_written: 0,
            hasher: Sha256::new(),
            last_chunk: None,
            committed: false,
            _reservation: reservation,
            _sleep: None,
            scan: None,
        })
    }

    /// Checkpoint reads use the held descriptor. A path replacement can never
    /// become the approved prefix or the published file.
    #[cfg(unix)]
    pub(super) async fn checkpoint_reader(&mut self) -> io::Result<(tokio::fs::File, [u8; 32])> {
        use tokio::io::AsyncSeekExt;
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("closed staging file"))?;
        file.flush().await?;
        if file.metadata().await?.len() != self.bytes_written {
            return Err(io::Error::other("staged prefix length changed"));
        }
        let mut reader = file.try_clone().await?;
        reader.rewind().await?;
        Ok((reader, self.hasher.clone().finalize().into()))
    }

    #[cfg(unix)]
    pub(super) async fn verify_disk_content(&mut self) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        use tokio::io::AsyncReadExt;
        let (mut file, expected) = self.checkpoint_reader().await?;
        file.sync_all().await?;
        let mut observed = Sha256::new();
        let mut buffer = vec![0; 131072];
        loop {
            let count = file.read(&mut buffer).await?;
            if count == 0 {
                break;
            }
            observed.update(&buffer[..count]);
        }
        let held = file.metadata().await?;
        let entry = tokio::fs::symlink_metadata(&self.temp_path).await?;
        if !entry.is_file()
            || entry.nlink() != 1
            || (held.dev(), held.ino()) != (entry.dev(), entry.ino())
            || held.len() != self.bytes_written
            || <[u8; 32]>::from(observed.finalize()) != expected
        {
            return Err(io::Error::other(
                "staged file identity or SHA-256 changed before publication",
            ));
        }
        Ok(())
    }

    /// Returns the temporary same-directory path used until commit.
    pub fn temp_path(&self) -> &Path {
        &self.temp_path
    }

    /// Returns the requested final destination path.
    pub fn final_path(&self) -> &Path {
        &self.final_path
    }

    /// Returns the number of payload bytes accepted so far.
    pub const fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    /// Returns the zero-based index expected for the next new chunk.
    pub const fn next_chunk(&self) -> u64 {
        self.next_chunk
    }

    /// Verifies and writes the next chunk, accepting only an identical retry of the last chunk.
    pub async fn write_chunk(
        &mut self,
        transfer_id: &str,
        chunk_index: u64,
        total_chunks: u64,
        data: &[u8],
        expected_chunk_sha256: &[u8],
    ) -> io::Result<ChunkWriteOutcome> {
        let expected_chunk_sha256 = decode_sha256_bytes(expected_chunk_sha256)?;
        self.write_chunk_internal(
            transfer_id,
            chunk_index,
            total_chunks,
            data,
            Some(expected_chunk_sha256),
        )
        .await
    }

    pub(crate) async fn write_legacy_chunk(
        &mut self,
        transfer_id: &str,
        chunk_index: u64,
        total_chunks: u64,
        data: &[u8],
    ) -> io::Result<ChunkWriteOutcome> {
        self.write_chunk_internal(transfer_id, chunk_index, total_chunks, data, None)
            .await
    }

    async fn write_chunk_internal(
        &mut self,
        transfer_id: &str,
        chunk_index: u64,
        total_chunks: u64,
        data: &[u8],
        expected_chunk_sha256: Option<[u8; 32]>,
    ) -> io::Result<ChunkWriteOutcome> {
        if transfer_id != self.spec.transfer_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk transfer ID mismatch",
            ));
        }
        if total_chunks != self.spec.total_chunks {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk count does not match declared file size",
            ));
        }
        let expected_len = self.spec.expected_chunk_len(chunk_index)?;
        if data.len() != expected_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk length does not match declared transfer",
            ));
        }
        let actual_chunk_sha256: [u8; 32] = Sha256::digest(data).into();
        if let Some(expected_chunk_sha256) = expected_chunk_sha256
            && actual_chunk_sha256 != expected_chunk_sha256
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk SHA-256 mismatch",
            ));
        }
        if chunk_index != self.next_chunk {
            if self.next_chunk.checked_sub(1) == Some(chunk_index)
                && let Some(last_chunk) = self.last_chunk.as_ref()
                && last_chunk.index == chunk_index
                && last_chunk.sha256 == actual_chunk_sha256
                && last_chunk.data.as_slice() == data
            {
                return Ok(ChunkWriteOutcome::Duplicate);
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk index is neither next nor an identical retry of the last chunk",
            ));
        }
        let file = self.file.as_mut().ok_or_else(|| {
            io::Error::new(io::ErrorKind::BrokenPipe, "inbound transaction is closed")
        })?;
        file.write_all(data).await?;
        self.hasher.update(data);
        self.bytes_written = self
            .bytes_written
            .checked_add(data.len() as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "byte count overflow"))?;
        self.last_chunk = Some(AcceptedChunk {
            index: chunk_index,
            data: data.to_vec(),
            sha256: actual_chunk_sha256,
        });
        self.next_chunk += 1;
        Ok(ChunkWriteOutcome::Accepted)
    }

    /// Verifies the completed content and atomically publishes it at the destination path.
    pub async fn commit(
        self,
        transfer_id: &str,
        expected_file_sha256: &[u8],
    ) -> io::Result<CommittedInboundFile> {
        self.commit_with_authority(transfer_id, expected_file_sha256, || async { Ok(()) })
            .await
    }

    /// Revalidate external session ownership after any local scan and before publication.
    pub async fn commit_with_authority<F, Fut>(
        self,
        transfer_id: &str,
        expected_file_sha256: &[u8],
        authority: F,
    ) -> io::Result<CommittedInboundFile>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = io::Result<()>>,
    {
        let hash = decode_sha256_bytes(expected_file_sha256)?;
        self.commit_internal(transfer_id, Some(hash), authority)
            .await
    }

    pub(crate) async fn commit_declared(
        self,
        transfer_id: &str,
    ) -> io::Result<CommittedInboundFile> {
        self.commit_internal(transfer_id, None, || async { Ok(()) })
            .await
    }

    async fn commit_internal<F, Fut>(
        mut self,
        transfer_id: &str,
        completion_sha256: Option<[u8; 32]>,
        authority: F,
    ) -> io::Result<CommittedInboundFile>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = io::Result<()>>,
    {
        if transfer_id != self.spec.transfer_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "completion transfer ID mismatch",
            ));
        }
        if self.next_chunk != self.spec.total_chunks || self.bytes_written != self.spec.file_size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "transfer completed before every declared byte was received",
            ));
        }
        let computed_hash: [u8; 32] = self.hasher.clone().finalize().into();
        if let Some(expected_hash) = self.spec.expected_sha256.as_ref()
            && &computed_hash != expected_hash
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "file SHA-256 mismatch",
            ));
        }
        if let Some(completion_sha256) = completion_sha256
            && computed_hash != completion_sha256
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "completion SHA-256 mismatch",
            ));
        }
        let mut file = self.file.take().ok_or_else(|| {
            io::Error::new(io::ErrorKind::BrokenPipe, "inbound transaction is closed")
        })?;
        file.sync_all().await?;
        if let Some(scan) = self.scan {
            scan.inspect(&mut file, self.bytes_written).await?;
        }
        drop(file);
        authority().await?;

        let parent = final_parent(&self.final_path)?;
        if self.overwrite {
            tokio::fs::rename(&self.temp_path, &self.final_path).await?;
        } else {
            tokio::fs::hard_link(&self.temp_path, &self.final_path).await?;
            tokio::fs::remove_file(&self.temp_path).await?;
        }
        // The namespace operation has completed at this point. Mark the
        // transaction committed before the directory sync so Drop never tries
        // to treat the already-published file as an uncommitted partial if the
        // durability barrier itself fails.
        self.committed = true;
        sync_parent_directory(parent).await?;
        Ok(CommittedInboundFile {
            final_path: self.final_path.clone(),
            file_size: self.spec.file_size,
            sha256: computed_hash,
        })
    }

    /// Closes the transaction and removes its uncommitted partial file.
    pub async fn abort(mut self) -> io::Result<()> {
        self.file.take();
        match tokio::fs::remove_file(&self.temp_path).await {
            Ok(()) => {
                self.committed = true;
                Ok(())
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                self.committed = true;
                Ok(())
            }
            Err(err) => Err(err),
        }
    }
}

impl Drop for AtomicInboundFile {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        self.file.take();
        if let Err(err) = std::fs::remove_file(&self.temp_path)
            && err.kind() != io::ErrorKind::NotFound
        {
            tracing::error!(
                path = %self.temp_path.display(),
                error = %err,
                "failed to remove uncommitted inbound partial file"
            );
        }
    }
}

fn final_parent(path: &Path) -> io::Result<PathBuf> {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "destination must include a parent directory",
            )
        })
}

#[cfg(unix)]
async fn sync_parent_directory(parent: PathBuf) -> io::Result<()> {
    tokio::task::spawn_blocking(move || std::fs::File::open(parent)?.sync_all())
        .await
        .map_err(|error| io::Error::other(format!("directory sync task failed: {error}")))?
}

#[cfg(not(unix))]
async fn sync_parent_directory(_parent: PathBuf) -> io::Result<()> {
    // Windows does not expose a portable directory fsync through std. The
    // file contents are still flushed and the namespace update remains atomic.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    fn spec(bytes: &[u8], chunk_size: usize, limits: InboundTransferLimits) -> InboundTransferSpec {
        InboundTransferSpec::new(
            "00000000-0000-0000-0000-000000000001".to_string(),
            "payload.bin",
            bytes.len() as u64,
            chunk_size,
            if bytes.is_empty() {
                0
            } else {
                (bytes.len() as u64).div_ceil(chunk_size as u64)
            },
            Some(hex::encode(Sha256::digest(bytes))),
            limits,
        )
        .unwrap()
    }

    #[test]
    fn limits_reject_oversized_file_and_chunk() {
        let limits = InboundTransferLimits::default();
        assert!(
            InboundTransferSpec::new(
                "00000000-0000-0000-0000-000000000001".to_string(),
                "payload.bin",
                limits.max_file_size + 1,
                1,
                limits.max_file_size + 1,
                None,
                limits,
            )
            .is_err()
        );
        assert!(
            InboundTransferSpec::new(
                "00000000-0000-0000-0000-000000000001".to_string(),
                "payload.bin",
                1,
                limits.max_chunk_size + 1,
                1,
                None,
                limits,
            )
            .is_err()
        );
    }

    #[test]
    fn metadata_requires_canonical_non_nil_uuid_exact_chunk_count_and_safe_name() {
        let limits = InboundTransferLimits::default();
        for transfer_id in [
            "00000000-0000-0000-0000-000000000000",
            "not-a-uuid",
            "00000000000000000000000000000001",
            "ABCDEFAB-CDEF-ABCD-EFAB-CDEFABCDEFAB",
        ] {
            assert!(
                InboundTransferSpec::new(
                    transfer_id.to_string(),
                    "payload.bin",
                    8,
                    4,
                    2,
                    None,
                    limits,
                )
                .is_err()
            );
        }
        for file_name in [
            "../payload.bin",
            " payload.bin",
            "payload.bin ",
            "pay\u{202e}load.bin",
            "pay\u{2044}load.bin",
            "pay\u{ff0f}load.bin",
            "pay\u{ff3c}load.bin",
        ] {
            assert!(
                InboundTransferSpec::new(
                    "00000000-0000-0000-0000-000000000001".to_string(),
                    file_name,
                    8,
                    4,
                    2,
                    None,
                    limits,
                )
                .is_err(),
                "unsafe file name was accepted: {file_name:?}"
            );
        }
        assert!(
            InboundTransferSpec::new(
                "00000000-0000-0000-0000-000000000001".to_string(),
                "payload.bin",
                8,
                4,
                1,
                None,
                limits,
            )
            .is_err()
        );
    }

    #[test]
    fn declared_sha256_requires_exact_lowercase_hex_without_whitespace() {
        let limits = InboundTransferLimits::default();
        for sha256 in [
            "AA".repeat(32),
            format!(" {}", "00".repeat(32)),
            format!("{}\n", "00".repeat(32)),
        ] {
            assert!(
                InboundTransferSpec::new(
                    "00000000-0000-0000-0000-000000000001".to_string(),
                    "payload.bin",
                    8,
                    4,
                    2,
                    Some(sha256),
                    limits,
                )
                .is_err()
            );
        }
        assert!(
            InboundTransferSpec::new(
                "00000000-0000-0000-0000-000000000001".to_string(),
                "payload.bin",
                8,
                4,
                2,
                Some("ab".repeat(32)),
                limits,
            )
            .is_ok()
        );
    }

    #[tokio::test]
    async fn revocation_before_publication_releases_partial_without_delivery() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("received");
        let bytes = b"local policy test";
        let limits = InboundTransferLimits::default();
        let governor = InboundTransferGovernor::new(limits).unwrap();
        let mut txn = AtomicInboundFile::create(
            path.clone(),
            false,
            spec(bytes, bytes.len(), limits),
            &governor,
        )
        .await
        .unwrap();
        let temp = txn.temp_path().to_owned();
        let id = "00000000-0000-0000-0000-000000000001";
        txn.write_chunk(id, 0, 1, bytes, &digest(bytes))
            .await
            .unwrap();
        let rejected = txn
            .commit_with_authority(id, &digest(bytes), || async {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "original owner ended",
                ))
            })
            .await;
        assert_eq!(
            rejected.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(!temp.exists());
        assert!(!path.exists());
    }
    #[tokio::test]
    async fn commits_exact_file_and_removes_partial() {
        let dir = tempfile::tempdir().unwrap();
        let final_path = dir.path().join("payload.bin");
        let bytes = b"abcdefgh";
        let limits = InboundTransferLimits::default();
        let governor = InboundTransferGovernor::new(limits).unwrap();
        let mut transaction =
            AtomicInboundFile::create(final_path.clone(), false, spec(bytes, 4, limits), &governor)
                .await
                .unwrap();
        let temp_path = transaction.temp_path().to_path_buf();
        transaction
            .write_chunk(
                "00000000-0000-0000-0000-000000000001",
                0,
                2,
                &bytes[..4],
                &digest(&bytes[..4]),
            )
            .await
            .unwrap();
        transaction
            .write_chunk(
                "00000000-0000-0000-0000-000000000001",
                1,
                2,
                &bytes[4..],
                &digest(&bytes[4..]),
            )
            .await
            .unwrap();
        transaction
            .commit("00000000-0000-0000-0000-000000000001", &digest(bytes))
            .await
            .unwrap();
        assert_eq!(tokio::fs::read(final_path).await.unwrap(), bytes);
        assert!(!temp_path.exists());
    }

    #[tokio::test]
    async fn out_of_order_chunk_is_rejected_and_drop_cleans_partial() {
        let dir = tempfile::tempdir().unwrap();
        let final_path = dir.path().join("payload.bin");
        let bytes = b"abcdefgh";
        let limits = InboundTransferLimits::default();
        let governor = InboundTransferGovernor::new(limits).unwrap();
        let mut transaction =
            AtomicInboundFile::create(final_path.clone(), false, spec(bytes, 4, limits), &governor)
                .await
                .unwrap();
        let temp_path = transaction.temp_path().to_path_buf();
        assert!(
            transaction
                .write_chunk(
                    "00000000-0000-0000-0000-000000000001",
                    1,
                    2,
                    &bytes[4..],
                    &digest(&bytes[4..]),
                )
                .await
                .is_err()
        );
        drop(transaction);
        assert!(!temp_path.exists());
        assert!(!final_path.exists());
    }

    #[tokio::test]
    async fn identical_last_chunk_retry_is_idempotent_but_conflict_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let final_path = dir.path().join("payload.bin");
        let bytes = b"abcdefgh";
        let limits = InboundTransferLimits::default();
        let governor = InboundTransferGovernor::new(limits).unwrap();
        let mut transaction =
            AtomicInboundFile::create(final_path, false, spec(bytes, 4, limits), &governor)
                .await
                .unwrap();
        assert_eq!(
            transaction
                .write_chunk(
                    "00000000-0000-0000-0000-000000000001",
                    0,
                    2,
                    &bytes[..4],
                    &digest(&bytes[..4]),
                )
                .await
                .unwrap(),
            ChunkWriteOutcome::Accepted
        );
        assert_eq!(
            transaction
                .write_chunk(
                    "00000000-0000-0000-0000-000000000001",
                    0,
                    2,
                    &bytes[..4],
                    &digest(&bytes[..4]),
                )
                .await
                .unwrap(),
            ChunkWriteOutcome::Duplicate
        );
        let conflicting = b"wxyz";
        assert!(
            transaction
                .write_chunk(
                    "00000000-0000-0000-0000-000000000001",
                    0,
                    2,
                    conflicting,
                    &digest(conflicting),
                )
                .await
                .is_err()
        );
        assert_eq!(transaction.bytes_written(), 4);
        assert_eq!(transaction.next_chunk(), 1);
    }

    #[tokio::test]
    async fn chunk_sha256_mismatch_fails_before_write() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = b"abcdefgh";
        let limits = InboundTransferLimits::default();
        let governor = InboundTransferGovernor::new(limits).unwrap();
        let mut transaction = AtomicInboundFile::create(
            dir.path().join("payload.bin"),
            false,
            spec(bytes, bytes.len(), limits),
            &governor,
        )
        .await
        .unwrap();
        assert!(
            transaction
                .write_chunk(
                    "00000000-0000-0000-0000-000000000001",
                    0,
                    1,
                    bytes,
                    &[0; 32],
                )
                .await
                .is_err()
        );
        assert_eq!(transaction.bytes_written(), 0);
    }

    #[tokio::test]
    async fn hash_mismatch_removes_partial_and_preserves_destination() {
        let dir = tempfile::tempdir().unwrap();
        let final_path = dir.path().join("payload.bin");
        let bytes = b"abcdefgh";
        let limits = InboundTransferLimits::default();
        let governor = InboundTransferGovernor::new(limits).unwrap();
        let bad_spec = InboundTransferSpec::new(
            "00000000-0000-0000-0000-000000000001".to_string(),
            "payload.bin",
            bytes.len() as u64,
            bytes.len(),
            1,
            Some("00".repeat(32)),
            limits,
        )
        .unwrap();
        let mut transaction =
            AtomicInboundFile::create(final_path.clone(), false, bad_spec, &governor)
                .await
                .unwrap();
        let temp_path = transaction.temp_path().to_path_buf();
        transaction
            .write_chunk(
                "00000000-0000-0000-0000-000000000001",
                0,
                1,
                bytes,
                &digest(bytes),
            )
            .await
            .unwrap();
        assert!(
            transaction
                .commit("00000000-0000-0000-0000-000000000001", &digest(bytes),)
                .await
                .is_err()
        );
        assert!(!temp_path.exists());
        assert!(!final_path.exists());
    }

    #[tokio::test]
    async fn dropped_transaction_cleans_partial() {
        let dir = tempfile::tempdir().unwrap();
        let final_path = dir.path().join("payload.bin");
        let bytes = b"abcdefgh";
        let limits = InboundTransferLimits::default();
        let governor = InboundTransferGovernor::new(limits).unwrap();
        let transaction =
            AtomicInboundFile::create(final_path.clone(), false, spec(bytes, 4, limits), &governor)
                .await
                .unwrap();
        let temp_path = transaction.temp_path().to_path_buf();
        drop(transaction);
        assert!(!temp_path.exists());
        assert!(!final_path.exists());
    }

    #[tokio::test]
    async fn no_overwrite_commit_failure_preserves_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let final_path = dir.path().join("payload.bin");
        tokio::fs::write(&final_path, b"original").await.unwrap();
        let bytes = b"replacement";
        let limits = InboundTransferLimits::default();
        let governor = InboundTransferGovernor::new(limits).unwrap();
        let mut transaction = AtomicInboundFile::create(
            final_path.clone(),
            false,
            spec(bytes, bytes.len(), limits),
            &governor,
        )
        .await
        .unwrap();
        transaction
            .write_chunk(
                "00000000-0000-0000-0000-000000000001",
                0,
                1,
                bytes,
                &digest(bytes),
            )
            .await
            .unwrap();
        assert!(
            transaction
                .commit("00000000-0000-0000-0000-000000000001", &digest(bytes),)
                .await
                .is_err()
        );
        assert_eq!(tokio::fs::read(final_path).await.unwrap(), b"original");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stale_partial_symlink_is_never_followed() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let final_path = dir.path().join("payload.bin");
        let victim = dir.path().join("victim.bin");
        let temp_path = dir.path().join(".skybridge-stale.partial");
        std::fs::write(&victim, b"do-not-touch").unwrap();
        symlink(&victim, &temp_path).unwrap();
        let bytes = b"replacement";
        let limits = InboundTransferLimits::default();
        let governor = InboundTransferGovernor::new(limits).unwrap();
        let result = AtomicInboundFile::create_at_temp_path(
            final_path,
            temp_path,
            false,
            spec(bytes, bytes.len(), limits),
            &governor,
        )
        .await;
        assert!(result.is_err());
        assert_eq!(std::fs::read(victim).unwrap(), b"do-not-touch");
    }

    #[tokio::test]
    async fn governor_enforces_concurrency_and_releases_on_drop() {
        let limits = InboundTransferLimits {
            max_concurrent: 1,
            max_inflight_bytes: 16,
            max_file_size: 16,
            ..InboundTransferLimits::default()
        };
        let governor = InboundTransferGovernor::new(limits).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let bytes = b"12345678";
        let first = AtomicInboundFile::create(
            dir.path().join("first.bin"),
            false,
            spec(bytes, bytes.len(), limits),
            &governor,
        )
        .await
        .unwrap();
        let second = AtomicInboundFile::create(
            dir.path().join("second.bin"),
            false,
            spec(bytes, bytes.len(), limits),
            &governor,
        )
        .await;
        assert!(matches!(second, Err(err) if err.kind() == io::ErrorKind::WouldBlock));
        drop(first);
        AtomicInboundFile::create(
            dir.path().join("second.bin"),
            false,
            spec(bytes, bytes.len(), limits),
            &governor,
        )
        .await
        .unwrap();
    }
}
