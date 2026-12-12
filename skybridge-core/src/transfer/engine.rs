//! File Transfer Engine
//!
//! Handles file transfer with BLAKE3 verification, persistent resumption,
//! adaptive compression (LZ4/Zstd), and parallel chunk processing.

use blake3::Hasher;
use parking_lot::RwLock as SyncRwLock;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use time::UtcDateTime;
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::RwLock;
use tracing::{info, warn};

use super::types::{
    ChunkInfo, CompressionStrategy, FileMetadata, FileTransfer, TransferConfig, TransferDirection,
    TransferManifest, TransferState,
};
use super::wire::{FileChunkPacketWire, FileTransferMetadataWire, FileTransferWire};
use super::{
    AtomicInboundFile, InboundTransferGovernor, InboundTransferLimits, InboundTransferSpec,
    IncomingTransferCompleted, IncomingTransferPeerEvidence, IncomingTransferPromptConfig,
    IncomingTransferRequest, IncomingTransferSource,
};
use crate::crypto::aead::{AeadProvider, AesGcmProvider, EncryptedData};

type ProgressCallback = Arc<dyn Fn(&FileTransfer) + Send + Sync>;
type CompletionCallback = Arc<dyn Fn(&FileTransfer) + Send + Sync>;
type ChunkVerifiedCallback = Arc<dyn Fn(&str, u64, &str) + Send + Sync>;

async fn reject_wire_transfer<T>(
    wire: &mut FileTransferWire<T>,
    kind: std::io::ErrorKind,
    message: impl Into<String>,
) -> std::io::Error
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let message = message.into();
    match wire.send_transfer_ack_status(0x00).await {
        Ok(()) => std::io::Error::new(kind, message),
        Err(ack_error) => std::io::Error::new(
            kind,
            format!("{message}; failed to send rejection acknowledgment: {ack_error}"),
        ),
    }
}

/// Chunk data with metadata for transfer
#[derive(Clone)]
pub struct ChunkData {
    /// Chunk index
    pub index: u64,
    /// Raw or compressed data
    pub data: Vec<u8>,
    /// BLAKE3 hash of original (uncompressed) data
    pub hash: String,
    /// Whether data is compressed
    pub compressed: bool,
    /// Original size before compression
    pub original_size: usize,
}

impl std::fmt::Debug for ChunkData {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ChunkData")
            .field("index", &self.index)
            .field("data_bytes", &self.data.len())
            .field("compressed", &self.compressed)
            .field("original_size", &self.original_size)
            .finish()
    }
}

/// File transfer engine with enhanced capabilities
pub struct FileTransferEngine {
    /// Configuration
    config: SyncRwLock<TransferConfig>,
    next_outbound_chunk: tokio::sync::Mutex<tokio::time::Instant>,
    /// Active transfers
    transfers: Arc<RwLock<HashMap<String, FileTransfer>>>,
    /// Transfer manifests for resume support
    manifests: Arc<RwLock<HashMap<String, TransferManifest>>>,
    /// Progress callback
    on_progress: Option<ProgressCallback>,
    /// Completion callback
    on_complete: Option<CompletionCallback>,
    /// Chunk verified callback
    on_chunk_verified: Option<ChunkVerifiedCallback>,
    /// Shared inbound admission and byte quota authority.
    inbound_governor: InboundTransferGovernor,
}

impl FileTransferEngine {
    /// Create a new file transfer engine
    pub fn new() -> Self {
        Self::with_config(TransferConfig::default())
    }

    /// Create with custom configuration
    pub fn with_config(config: TransferConfig) -> Self {
        Self::with_governor(config, InboundTransferGovernor::default())
    }

    /// Create with custom transfer configuration and inbound resource limits.
    pub fn with_config_and_inbound_limits(
        config: TransferConfig,
        limits: InboundTransferLimits,
    ) -> Result<Self, std::io::Error> {
        Ok(Self::with_governor(
            config,
            InboundTransferGovernor::new(limits)?,
        ))
    }

    fn with_governor(config: TransferConfig, inbound_governor: InboundTransferGovernor) -> Self {
        Self {
            config: SyncRwLock::new(config),
            next_outbound_chunk: tokio::sync::Mutex::new(tokio::time::Instant::now()),
            transfers: Arc::new(RwLock::new(HashMap::new())),
            manifests: Arc::new(RwLock::new(HashMap::new())),
            on_progress: None,
            on_complete: None,
            on_chunk_verified: None,
            inbound_governor,
        }
    }

    /// Shared inbound admission authority used by all receiver adapters.
    pub fn inbound_governor(&self) -> InboundTransferGovernor {
        self.inbound_governor.clone()
    }

    /// Set progress callback
    pub fn on_progress<F>(&mut self, callback: F)
    where
        F: Fn(&FileTransfer) + Send + Sync + 'static,
    {
        self.on_progress = Some(Arc::new(callback));
    }

    /// Set completion callback
    pub fn on_complete<F>(&mut self, callback: F)
    where
        F: Fn(&FileTransfer) + Send + Sync + 'static,
    {
        self.on_complete = Some(Arc::new(callback));
    }

    /// Set chunk verified callback
    pub fn on_chunk_verified<F>(&mut self, callback: F)
    where
        F: Fn(&str, u64, &str) + Send + Sync + 'static,
    {
        self.on_chunk_verified = Some(Arc::new(callback));
    }

    /// Share a single outgoing payload budget across transports and peers. A cancelled
    /// waiter leaves no future reservation; at most one admitted chunk can burst.
    pub async fn pace_outbound_chunk(&self, bytes: u32) {
        let limit = self.config.read().rate_limit_mib_per_sec;
        if limit == 0 || bytes == 0 {
            return;
        }
        let mut next = self.next_outbound_chunk.lock().await;
        tokio::time::sleep_until(*next).await;
        let rate = u64::from(limit) * 1024 * 1024;
        let nanos = (u64::from(bytes) * 1_000_000_000).div_ceil(rate);
        let interval = std::time::Duration::from_nanos(nanos);
        *next = tokio::time::Instant::now() + interval;
    }

    /// Get transfer configuration
    pub fn config(&self) -> TransferConfig {
        self.config.read().clone()
    }

    /// Update transfer configuration
    pub fn set_config(&self, config: TransferConfig) {
        *self.config.write() = config;
    }

    fn config_snapshot(&self) -> TransferConfig {
        self.config.read().clone()
    }

    /// Get manifest directory
    fn manifest_dir(&self) -> PathBuf {
        let config = self.config_snapshot();
        config.manifest_dir.clone().unwrap_or_else(|| {
            directories::ProjectDirs::from("com", "skybridge", "transfer")
                .map(|d| d.data_dir().to_path_buf())
                .unwrap_or_else(|| PathBuf::from("/tmp/skybridge-transfer"))
        })
    }

    /// Get all transfers
    pub async fn transfers(&self) -> Vec<FileTransfer> {
        let transfers = self.transfers.read().await;
        transfers.values().cloned().collect()
    }

    /// Bounded presentation snapshot: pending/active jobs first, then recent terminal jobs.
    /// Sorting references avoids cloning the entire retained history on each UI refresh.
    pub async fn recent_transfers(&self, limit: usize) -> (Vec<FileTransfer>, usize) {
        let limit = limit.min(256);
        let transfers = self.transfers.read().await;
        let mut selected: Vec<&FileTransfer> = Vec::with_capacity(limit);
        for transfer in transfers.values() {
            let key = |t: &FileTransfer| {
                (
                    t.is_complete(),
                    std::cmp::Reverse(t.completed_at.or(t.started_at)),
                )
            };
            let index = selected.partition_point(|existing| {
                key(existing)
                    .cmp(&key(transfer))
                    .then_with(|| existing.id.cmp(&transfer.id))
                    .is_le()
            });
            if index < limit {
                selected.insert(index, transfer);
                if selected.len() > limit {
                    selected.pop();
                }
            }
        }
        (selected.into_iter().cloned().collect(), transfers.len())
    }

    /// Get transfer by ID
    pub async fn get_transfer(&self, id: &str) -> Option<FileTransfer> {
        let transfers = self.transfers.read().await;
        transfers.get(id).cloned()
    }

    /// Get active transfers
    pub async fn active_transfers(&self) -> Vec<FileTransfer> {
        let transfers = self.transfers.read().await;
        transfers
            .values()
            .filter(|t| t.is_active())
            .cloned()
            .collect()
    }

    /// Compute BLAKE3 hash of data
    pub fn compute_hash(data: &[u8]) -> String {
        let mut hasher = Hasher::new();
        hasher.update(data);
        hasher.finalize().to_hex().to_string()
    }

    /// Compress data based on strategy
    pub fn compress(&self, data: &[u8], latency_ms: Option<u32>) -> (Vec<u8>, bool) {
        let config = self.config_snapshot();
        let strategy = match config.compression {
            CompressionStrategy::None => return (data.to_vec(), false),
            CompressionStrategy::Lz4 => CompressionStrategy::Lz4,
            CompressionStrategy::Zstd => CompressionStrategy::Zstd,
            CompressionStrategy::Adaptive => {
                // Use LZ4 for low-latency (LAN), Zstd for higher latency (WAN)
                if latency_ms.unwrap_or(100) < config.latency_threshold_ms {
                    CompressionStrategy::Lz4
                } else {
                    CompressionStrategy::Zstd
                }
            }
        };

        // Skip compression for small data
        if data.len() < 100 {
            return (data.to_vec(), false);
        }

        match strategy {
            CompressionStrategy::Lz4 => match lz4_flex::compress_prepend_size(data) {
                compressed if compressed.len() < data.len() => (compressed, true),
                _ => (data.to_vec(), false),
            },
            CompressionStrategy::Zstd => match zstd::encode_all(data, config.zstd_level) {
                Ok(compressed) if compressed.len() < data.len() => (compressed, true),
                _ => (data.to_vec(), false),
            },
            _ => (data.to_vec(), false),
        }
    }

    /// Decompress data
    pub fn decompress(&self, data: &[u8], use_lz4: bool) -> Result<Vec<u8>, std::io::Error> {
        if use_lz4 {
            lz4_flex::decompress_size_prepended(data)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        } else {
            zstd::decode_all(data)
        }
    }

    /// Queue a file for sending with manifest
    pub async fn send_file(
        &self,
        path: PathBuf,
        remote_device_id: String,
    ) -> Result<String, std::io::Error> {
        let config = self.config_snapshot();
        let metadata = FileMetadata::from_path(&path)?;
        let id = uuid::Uuid::new_v4().to_string();

        // Create manifest for resume support
        let manifest = TransferManifest::new(
            id.clone(),
            metadata.clone(),
            TransferDirection::Send,
            path.clone(),
            remote_device_id.clone(),
            config.chunk_size,
            config.compression,
        );

        // Save manifest if resume enabled
        if config.resume_enabled {
            let manifest_dir = self.manifest_dir();
            std::fs::create_dir_all(&manifest_dir)?;
            manifest.save(&manifest_dir)?;
        }

        let transfer = FileTransfer::new_send(id.clone(), path, metadata, remote_device_id);

        let mut transfers = self.transfers.write().await;
        let mut manifests = self.manifests.write().await;
        transfers.insert(id.clone(), transfer);
        manifests.insert(id.clone(), manifest);

        info!("Queued file for sending: {}", id);
        Ok(id)
    }

    /// Register a source whose descriptor and metadata were prepared together.
    pub async fn register_prepared_send(
        &self,
        id: String,
        path: PathBuf,
        metadata: FileMetadata,
        remote_device_id: String,
    ) -> Result<(), String> {
        self.register_selected_send(id, path, metadata, remote_device_id, false)
            .await
    }

    pub(super) async fn register_selected_send(
        &self,
        id: String,
        path: PathBuf,
        metadata: FileMetadata,
        remote_device_id: String,
        continuation: bool,
    ) -> Result<(), String> {
        let mut transfers = self.transfers.write().await;
        match transfers.get(&id) {
            Some(file)
                if continuation
                    && file.direction == super::types::TransferDirection::Send
                    && file.state == TransferState::Paused
                    && file.metadata.size == metadata.size
                    && file.metadata.hash == metadata.hash
                    && file.local_path == path
                    && file.remote_device_id == remote_device_id => {}
            Some(_) => return Err("outbound transfer ID is already registered".into()),
            None if continuation => return Err("paused transfer is no longer available".into()),
            None => {}
        }
        // Count active sends under the same lock as registration across all peer sessions.
        let limit = self.config().max_concurrent;
        if transfers
            .values()
            .filter(|t| {
                t.direction == super::types::TransferDirection::Send
                    && t.state == TransferState::InProgress
            })
            .count()
            >= limit
        {
            return Err("maximum concurrent outbound transfers reached".into());
        }
        let mut transfer = FileTransfer::new_send(id.clone(), path, metadata, remote_device_id);
        transfer.progress.total_bytes = transfer.metadata.size;
        transfer.state = TransferState::InProgress;
        transfer.started_at = Some(UtcDateTime::now());
        transfers.insert(id, transfer);
        Ok(())
    }

    /// Bytes written to a classic socket are provisional. Only an authenticated
    /// receipt can mark this transfer complete. A smaller resume ACK can rewind it.
    #[cfg(unix)]
    pub(super) async fn report_classic_bytes(&self, id: &str, bytes: u64) -> Result<(), String> {
        let mut transfers = self.transfers.write().await;
        let file = transfers
            .get_mut(id)
            .ok_or("file is no longer registered")?;
        if file.direction != super::types::TransferDirection::Send
            || file.state != TransferState::InProgress
            || bytes > file.metadata.size
        {
            return Err("invalid active file progress".into());
        }
        file.progress.bytes_transferred = bytes;
        Ok(())
    }

    /// Project peer-confirmed progress. Reaching the byte count alone never marks
    /// a cross-network transfer complete; its full-file receipt is separate.
    pub async fn record_outbound_receipt(
        &self,
        id: &str,
        bytes: u64,
        complete: bool,
    ) -> Result<(), String> {
        let mut transfers = self.transfers.write().await;
        let transfer = transfers
            .get_mut(id)
            .ok_or("outbound transfer is not registered")?;
        if transfer.direction != TransferDirection::Send
            || transfer.state != TransferState::InProgress
            || bytes < transfer.progress.bytes_transferred
            || bytes > transfer.metadata.size
            || (complete && bytes != transfer.metadata.size)
        {
            return Err("outbound receipt does not match the active transfer".into());
        }
        transfer.progress.bytes_transferred = bytes;
        if complete {
            transfer.state = TransferState::Completed;
            transfer.completed_at = Some(UtcDateTime::now());
        }
        Ok(())
    }

    /// Accept an incoming file transfer
    pub async fn accept_receive(
        &self,
        id: String,
        metadata: FileMetadata,
        save_path: PathBuf,
        remote_device_id: String,
    ) -> Result<(), std::io::Error> {
        let config = self.config_snapshot();
        // Create manifest
        let manifest = TransferManifest::new(
            id.clone(),
            metadata.clone(),
            TransferDirection::Receive,
            save_path.clone(),
            remote_device_id.clone(),
            config.chunk_size,
            config.compression,
        );

        // Save manifest if resume enabled
        if config.resume_enabled {
            let manifest_dir = self.manifest_dir();
            std::fs::create_dir_all(&manifest_dir)?;
            manifest.save(&manifest_dir)?;
        }

        // Pre-allocate file
        let file = tokio::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&save_path)
            .await?;
        file.set_len(metadata.size).await?;

        let transfer = FileTransfer::new_receive(id.clone(), save_path, metadata, remote_device_id);

        let mut transfers = self.transfers.write().await;
        let mut manifests = self.manifests.write().await;
        transfers.insert(id.clone(), transfer);
        manifests.insert(id.clone(), manifest);

        info!("Accepted incoming transfer: {}", id);
        Ok(())
    }

    /// Try to resume a transfer from manifest
    pub async fn try_resume(&self, id: &str) -> Result<Option<Vec<u64>>, std::io::Error> {
        let manifest_dir = self.manifest_dir();
        match TransferManifest::load(id, &manifest_dir) {
            Ok(manifest) => {
                let pending = manifest.pending_chunks();

                // Restore manifest to memory
                let mut manifests = self.manifests.write().await;
                manifests.insert(id.to_string(), manifest);

                info!(
                    "Resumed transfer {} with {} pending chunks",
                    id,
                    pending.len()
                );
                Ok(Some(pending))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(std::io::Error::new(
                error.kind(),
                format!("failed to load transfer manifest {id}: {error}"),
            )),
        }
    }

    /// Start a transfer
    pub async fn start_transfer(&self, id: &str) -> Result<(), String> {
        let mut transfers = self.transfers.write().await;
        let transfer = transfers
            .get_mut(id)
            .ok_or_else(|| format!("Transfer not found: {}", id))?;

        if transfer.state != TransferState::Pending && transfer.state != TransferState::Paused {
            return Err(format!(
                "Cannot start transfer in state: {:?}",
                transfer.state
            ));
        }

        transfer.state = TransferState::InProgress;
        transfer.started_at = Some(UtcDateTime::now());
        transfer.progress.total_bytes = transfer.metadata.size;

        info!("Started transfer: {}", id);
        Ok(())
    }

    /// Pause a transfer
    pub async fn pause_transfer(&self, id: &str) -> Result<(), String> {
        let config = self.config_snapshot();
        let mut transfers = self.transfers.write().await;
        let transfer = transfers
            .get_mut(id)
            .ok_or_else(|| format!("Transfer not found: {}", id))?;

        if transfer.state != TransferState::InProgress {
            return Err(format!(
                "Cannot pause transfer in state: {:?}",
                transfer.state
            ));
        }

        transfer.state = TransferState::Paused;
        drop(transfers);

        // Save manifest state
        if config.resume_enabled {
            let manifests = self.manifests.read().await;
            if let Some(manifest) = manifests.get(id) {
                manifest
                    .save(&self.manifest_dir())
                    .map_err(|error| format!("failed to save paused transfer {id}: {error}"))?;
            }
        }

        info!("Paused transfer: {}", id);
        Ok(())
    }

    /// Resume a transfer
    pub async fn resume_transfer(&self, id: &str) -> Result<(), String> {
        self.start_transfer(id).await
    }

    /// Cancel a transfer
    pub async fn cancel_transfer(&self, id: &str) -> Result<(), String> {
        let config = self.config_snapshot();
        let mut transfers = self.transfers.write().await;
        let transfer = transfers
            .get_mut(id)
            .ok_or_else(|| format!("Transfer not found: {}", id))?;

        transfer.state = TransferState::Cancelled;
        transfer.completed_at = Some(UtcDateTime::now());
        drop(transfers);

        // Remove manifest
        if config.resume_enabled {
            TransferManifest::delete(id, &self.manifest_dir()).map_err(|error| {
                format!("failed to delete cancelled transfer manifest {id}: {error}")
            })?;
        }

        // Remove from manifests
        let mut manifests = self.manifests.write().await;
        manifests.remove(id);

        info!("Cancelled transfer: {}", id);
        Ok(())
    }

    /// Read a chunk from file for sending with hash
    pub async fn read_chunk(
        &self,
        id: &str,
        chunk_index: u64,
        latency_ms: Option<u32>,
    ) -> Result<ChunkData, std::io::Error> {
        let config = self.config_snapshot();
        let transfers = self.transfers.read().await;
        let transfer = transfers.get(id).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "Transfer not found")
        })?;

        let offset = chunk_index * config.chunk_size as u64;
        let mut file = File::open(&transfer.local_path).await?;
        file.seek(std::io::SeekFrom::Start(offset)).await?;

        let mut buffer = vec![0u8; config.chunk_size];
        let bytes_read = file.read(&mut buffer).await?;
        buffer.truncate(bytes_read);

        // Compute BLAKE3 hash of original data
        let hash = Self::compute_hash(&buffer);
        let original_size = buffer.len();

        // Compress data
        let (data, compressed) = self.compress(&buffer, latency_ms);

        Ok(ChunkData {
            index: chunk_index,
            data,
            hash,
            compressed,
            original_size,
        })
    }

    /// Write a chunk to file for receiving with verification
    pub async fn write_chunk(
        &self,
        id: &str,
        chunk: &ChunkData,
        use_lz4: bool,
    ) -> Result<bool, std::io::Error> {
        let config = self.config_snapshot();
        let transfers = self.transfers.read().await;
        let transfer = transfers.get(id).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "Transfer not found")
        })?;

        // Decompress if needed
        let data = if chunk.compressed {
            self.decompress(&chunk.data, use_lz4)?
        } else {
            chunk.data.clone()
        };

        // Verify hash if verification is enabled
        if config.verify_chunks {
            let computed_hash = Self::compute_hash(&data);
            if computed_hash != chunk.hash {
                warn!(
                    "Chunk {} hash mismatch: expected {}, got {}",
                    chunk.index, chunk.hash, computed_hash
                );
                return Ok(false);
            }
        }

        let offset = chunk.index * config.chunk_size as u64;

        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .open(&transfer.local_path)
            .await?;

        file.seek(std::io::SeekFrom::Start(offset)).await?;
        file.write_all(&data).await?;
        file.flush().await?;

        // Update manifest
        drop(transfers); // Release read lock
        let mut manifests = self.manifests.write().await;
        if let Some(manifest) = manifests.get_mut(id) {
            let compressed_size = if chunk.compressed {
                Some(chunk.data.len())
            } else {
                None
            };
            manifest.mark_chunk_verified(
                chunk.index,
                chunk.hash.clone(),
                chunk.compressed,
                compressed_size,
            );

            // Save manifest periodically (every 10 chunks or on completion)
            if config.resume_enabled && (chunk.index.is_multiple_of(10) || manifest.is_complete()) {
                manifest.save(&self.manifest_dir()).map_err(|error| {
                    std::io::Error::new(
                        error.kind(),
                        format!("failed to checkpoint transfer {id}: {error}"),
                    )
                })?;
            }
        }

        // Call callback
        if let Some(ref callback) = self.on_chunk_verified {
            callback(id, chunk.index, &chunk.hash);
        }

        Ok(true)
    }

    /// Update transfer progress from manifest
    pub async fn sync_progress(&self, id: &str) -> Result<(), String> {
        let config = self.config_snapshot();
        let manifests = self.manifests.read().await;
        let manifest = manifests
            .get(id)
            .ok_or_else(|| format!("Manifest not found: {}", id))?;

        let bytes_transferred = manifest.bytes_transferred();
        let verified_chunks = manifest.verified_count();

        drop(manifests);

        let mut transfers = self.transfers.write().await;
        let transfer = transfers
            .get_mut(id)
            .ok_or_else(|| format!("Transfer not found: {}", id))?;

        transfer.progress.bytes_transferred = bytes_transferred;
        transfer.progress.current_chunk = verified_chunks;

        // Check if complete
        if bytes_transferred >= transfer.metadata.size {
            transfer.state = TransferState::Completed;
            transfer.completed_at = Some(UtcDateTime::now());

            // Cleanup manifest
            if config.resume_enabled {
                TransferManifest::delete(id, &self.manifest_dir()).map_err(|error| {
                    format!("failed to delete completed transfer manifest {id}: {error}")
                })?;
            }

            if let Some(ref callback) = self.on_complete {
                callback(transfer);
            }
        } else if let Some(ref callback) = self.on_progress {
            callback(transfer);
        }

        Ok(())
    }

    /// Update transfer progress manually
    pub async fn update_progress(
        &self,
        id: &str,
        bytes_transferred: u64,
        speed: u64,
    ) -> Result<(), String> {
        let config = self.config_snapshot();
        let mut transfers = self.transfers.write().await;
        let transfer = transfers
            .get_mut(id)
            .ok_or_else(|| format!("Transfer not found: {}", id))?;

        transfer.progress.bytes_transferred = bytes_transferred;
        transfer.progress.speed = speed;

        let remaining = transfer.metadata.size.saturating_sub(bytes_transferred);
        transfer.progress.eta_seconds = remaining.checked_div(speed);

        // Check if complete
        if bytes_transferred >= transfer.metadata.size {
            transfer.state = TransferState::Completed;
            transfer.completed_at = Some(UtcDateTime::now());

            // Cleanup manifest
            if config.resume_enabled {
                TransferManifest::delete(id, &self.manifest_dir()).map_err(|error| {
                    format!("failed to delete completed transfer manifest {id}: {error}")
                })?;
            }
        }

        Ok(())
    }

    /// Mark transfer as failed
    pub async fn fail_transfer(&self, id: &str, error: String) -> Result<(), String> {
        let config = self.config_snapshot();
        let mut transfers = self.transfers.write().await;
        let transfer = transfers
            .get_mut(id)
            .ok_or_else(|| format!("Transfer not found: {}", id))?;

        transfer.state = TransferState::Failed;
        transfer.error = Some(error);
        transfer.completed_at = Some(UtcDateTime::now());
        drop(transfers);

        // Keep manifest for potential retry
        if config.resume_enabled {
            let manifests = self.manifests.read().await;
            if let Some(manifest) = manifests.get(id) {
                manifest
                    .save(&self.manifest_dir())
                    .map_err(|error| format!("failed to save failed transfer {id}: {error}"))?;
            }
        }

        Ok(())
    }

    /// Get pending chunks for a transfer
    pub async fn pending_chunks(&self, id: &str) -> Result<Vec<u64>, String> {
        let manifests = self.manifests.read().await;
        let manifest = manifests
            .get(id)
            .ok_or_else(|| format!("Manifest not found: {}", id))?;
        Ok(manifest.pending_chunks())
    }

    /// Get chunk info for a transfer
    pub async fn chunk_info(&self, id: &str, chunk_index: u64) -> Result<ChunkInfo, String> {
        let manifests = self.manifests.read().await;
        let manifest = manifests
            .get(id)
            .ok_or_else(|| format!("Manifest not found: {}", id))?;
        manifest
            .chunks
            .get(&chunk_index)
            .cloned()
            .ok_or_else(|| format!("Chunk {} not found", chunk_index))
    }

    /// Compute full file BLAKE3 hash
    pub async fn compute_file_hash(&self, id: &str) -> Result<String, std::io::Error> {
        let transfers = self.transfers.read().await;
        let transfer = transfers.get(id).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "Transfer not found")
        })?;

        let mut file = File::open(&transfer.local_path).await?;
        let mut hasher = Hasher::new();
        let mut buffer = vec![0u8; 64 * 1024]; // 64KB buffer

        loop {
            let bytes_read = file.read(&mut buffer).await?;
            if bytes_read == 0 {
                break;
            }
            hasher.update(&buffer[..bytes_read]);
        }

        let hash = hasher.finalize().to_hex().to_string();

        // Store in manifest
        drop(transfers);
        let mut manifests = self.manifests.write().await;
        if let Some(manifest) = manifests.get_mut(id) {
            manifest.file_hash = Some(hash.clone());
        }

        Ok(hash)
    }

    /// Removes completed transfers older than `max_age` from disk and memory.
    pub async fn cleanup_completed(
        &self,
        max_age: std::time::Duration,
    ) -> Result<(), std::io::Error> {
        let now = UtcDateTime::now();
        let to_remove: Vec<_> = {
            let transfers = self.transfers.read().await;
            transfers
                .iter()
                .filter_map(|(id, transfer)| {
                    if let Some(completed_at) = transfer.completed_at {
                        let age = now - completed_at;
                        if u64::try_from(age.whole_seconds()).is_ok_and(|s| s >= max_age.as_secs())
                        {
                            return Some(id.clone());
                        }
                    }
                    None
                })
                .collect()
        };

        let manifest_dir = self.manifest_dir();
        for id in to_remove {
            let delete_id = id.clone();
            let delete_dir = manifest_dir.clone();
            tokio::task::spawn_blocking(move || TransferManifest::delete(&delete_id, &delete_dir))
                .await
                .map_err(|error| {
                    std::io::Error::other(format!("manifest cleanup task failed: {error}"))
                })??;
            self.transfers.write().await.remove(&id);
            self.manifests.write().await.remove(&id);
        }
        Ok(())
    }

    /// List all resumable transfers from disk
    pub async fn list_resumable(&self) -> Result<Vec<TransferManifest>, std::io::Error> {
        let manifest_dir = self.manifest_dir();
        if !manifest_dir.exists() {
            return Ok(Vec::new());
        }

        let mut manifests = Vec::new();
        let mut dir = tokio::fs::read_dir(&manifest_dir).await?;

        while let Some(entry) = dir.next_entry().await? {
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "json")
                && let Ok(json) = tokio::fs::read_to_string(&path).await
                && let Ok(manifest) = serde_json::from_str::<TransferManifest>(&json)
                && !manifest.is_complete()
            {
                manifests.push(manifest);
            }
        }

        Ok(manifests)
    }

    /// Send a file using the macOS/iOS wire format (unencrypted).
    pub async fn send_file_over_wire<T>(
        &self,
        stream: T,
        path: PathBuf,
    ) -> Result<String, std::io::Error>
    where
        T: AsyncRead + AsyncWrite + Unpin,
    {
        self.send_file_over_wire_with_key(stream, path, None, None)
            .await
    }

    /// Send a file using the macOS/iOS wire format with AES-GCM encryption.
    /// The key should be the PQC-derived session key for the file channel.
    pub async fn send_file_over_wire_encrypted<T>(
        &self,
        stream: T,
        path: PathBuf,
        aead_key: &[u8],
    ) -> Result<String, std::io::Error>
    where
        T: AsyncRead + AsyncWrite + Unpin,
    {
        self.send_file_over_wire_with_key(stream, path, Some(aead_key), None)
            .await
    }

    /// Receive a file using the macOS/iOS wire format (unencrypted).
    pub async fn receive_file_over_wire<T>(
        &self,
        stream: T,
        target_dir: PathBuf,
    ) -> Result<String, std::io::Error>
    where
        T: AsyncRead + AsyncWrite + Unpin,
    {
        self.receive_file_over_wire_with_key_provider(stream, target_dir, |_| None)
            .await
    }

    /// Receive a file using the macOS/iOS wire format with AES-GCM decryption.
    /// The key should be the PQC-derived session key for the file channel.
    pub async fn receive_file_over_wire_encrypted<T>(
        &self,
        stream: T,
        target_dir: PathBuf,
        aead_key: &[u8],
    ) -> Result<String, std::io::Error>
    where
        T: AsyncRead + AsyncWrite + Unpin,
    {
        let key = aead_key.to_vec();
        self.receive_file_over_wire_with_key_provider(stream, target_dir, |_| Some(key.clone()))
            .await
    }

    /// Send a file using the macOS/iOS wire format with PQC session keys.
    pub async fn send_file_over_wire_with_session_keys<T>(
        &self,
        stream: T,
        path: PathBuf,
        keys: &crate::p2p::SessionKeys,
        peer_id: &str,
    ) -> Result<String, std::io::Error>
    where
        T: AsyncRead + AsyncWrite + Unpin,
    {
        self.send_file_over_wire_with_key(stream, path, Some(&keys.send_file_key), Some(peer_id))
            .await
    }

    /// Receive a file using the macOS/iOS wire format with PQC session keys.
    pub async fn receive_file_over_wire_with_session_keys<T>(
        &self,
        stream: T,
        target_dir: PathBuf,
        keys: &crate::p2p::SessionKeys,
    ) -> Result<String, std::io::Error>
    where
        T: AsyncRead + AsyncWrite + Unpin,
    {
        self.receive_file_over_wire_encrypted(stream, target_dir, &keys.recv_file_key)
            .await
    }

    async fn send_file_over_wire_with_key<T>(
        &self,
        stream: T,
        path: PathBuf,
        aead_key: Option<&[u8]>,
        signer_peer_id: Option<&str>,
    ) -> Result<String, std::io::Error>
    where
        T: AsyncRead + AsyncWrite + Unpin,
    {
        let config = self.config_snapshot();
        let _sleep = super::SleepLease::acquire(config.local_policy.keep_awake).await?;
        let metadata = FileMetadata::from_path(&path)?;
        if metadata.is_directory {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "directory transfer not supported",
            ));
        }

        let transfer_id = uuid::Uuid::new_v4().to_string();
        let chunk_size = config.chunk_size;
        let limits = self.inbound_governor.limits();
        let total_chunks = if metadata.size == 0 || chunk_size == 0 {
            0
        } else {
            metadata.size.div_ceil(chunk_size as u64)
        };
        InboundTransferSpec::new(
            transfer_id.clone(),
            &metadata.name,
            metadata.size,
            chunk_size,
            total_chunks,
            None,
            limits,
        )
        .map_err(|err| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("outbound transfer is incompatible with wire limits: {err}"),
            )
        })?;
        let checksum = compute_sha256_hex(&path).await?;

        let mut wire = FileTransferWire::new(stream);
        let file_name = metadata.name.clone();
        let mut meta = FileTransferMetadataWire::new(
            transfer_id.clone(),
            file_name,
            metadata.size as i64,
            checksum,
            chunk_size as i32,
        );
        meta.compression_enabled = false;
        meta.encryption_enabled = aead_key.is_some();
        meta.signer_peer_id = signer_peer_id.map(|s| s.to_string());
        wire.send_metadata(&meta).await?;
        wire.recv_transfer_ack().await?;

        let mut file = File::open(path).await?;
        let total_chunks = u32::try_from(total_chunks).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "outbound chunk count is not representable on the wire",
            )
        })?;

        for idx in 0..total_chunks {
            let mut buf = vec![0u8; chunk_size];
            let read = file.read(&mut buf).await?;
            buf.truncate(read);
            if buf.is_empty() {
                break;
            }

            let payload_len = u32::try_from(read).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "outgoing file chunk exceeds wire range",
                )
            })?;
            self.pace_outbound_chunk(payload_len).await;
            let (data, nonce, tag, is_encrypted) = if let Some(key) = aead_key {
                let enc = encrypt_chunk_with_key(&buf, key)?;
                (enc.ciphertext, Some(enc.nonce), Some(enc.tag), true)
            } else {
                (buf, None, None, false)
            };

            let checksum = FileChunkPacketWire::checksum_hex(&data);
            let packet = FileChunkPacketWire {
                transfer_id: transfer_id.clone(),
                chunk_index: idx,
                total_chunks,
                data,
                checksum,
                is_compressed: false,
                is_encrypted,
                timestamp: UtcDateTime::now(),
                aead_nonce: nonce,
                aead_tag: tag,
            };
            wire.send_chunk_packet(&packet).await?;
            let ack = wire.recv_chunk_ack().await?;
            if ack.transfer_id != transfer_id || ack.chunk_index != idx || ack.status != 0x01 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "chunk ack mismatch",
                ));
            }
        }

        wire.send_transfer_complete(&transfer_id, None).await?;
        wire.recv_final_ack().await?;
        Ok(transfer_id)
    }

    /// Receives a wire transfer, resolving its decryption key from validated metadata.
    pub async fn receive_file_over_wire_with_key_provider<T, F>(
        &self,
        stream: T,
        target_dir: PathBuf,
        key_provider: F,
    ) -> Result<String, std::io::Error>
    where
        T: AsyncRead + AsyncWrite + Unpin,
        F: Fn(&FileTransferMetadataWire) -> Option<Vec<u8>> + Send + Sync,
    {
        self.receive_file_over_wire_with_key_provider_and_prompt(
            stream,
            target_dir,
            key_provider,
            None,
        )
        .await
    }

    /// Receives a wire transfer with metadata-based key resolution and optional user admission.
    pub async fn receive_file_over_wire_with_key_provider_and_prompt<T, F>(
        &self,
        stream: T,
        target_dir: PathBuf,
        key_provider: F,
        incoming_prompt: Option<IncomingTransferPromptConfig>,
    ) -> Result<String, std::io::Error>
    where
        T: AsyncRead + AsyncWrite + Unpin,
        F: Fn(&FileTransferMetadataWire) -> Option<Vec<u8>> + Send + Sync,
    {
        let governor = self.inbound_governor();
        let limits = governor.limits();
        let mut wire = FileTransferWire::new(stream);
        let meta = wire.recv_metadata(limits.max_metadata_bytes).await?;
        if meta.compression_enabled {
            return Err(reject_wire_transfer(
                &mut wire,
                std::io::ErrorKind::Unsupported,
                "compression not supported in wire receiver",
            )
            .await);
        }

        let key = if meta.encryption_enabled {
            key_provider(&meta)
        } else {
            None
        };
        if meta.encryption_enabled && key.is_none() {
            return Err(reject_wire_transfer(
                &mut wire,
                std::io::ErrorKind::PermissionDenied,
                "missing AES-GCM session key",
            )
            .await);
        }

        let file_size = u64::try_from(meta.file_size).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "declared file size must be non-negative",
            )
        })?;
        let declared_chunk_size = usize::try_from(meta.chunk_size).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "declared chunk size must be positive",
            )
        })?;
        if declared_chunk_size == 0 {
            return Err(reject_wire_transfer(
                &mut wire,
                std::io::ErrorKind::InvalidData,
                "declared chunk size must be positive",
            )
            .await);
        }
        let total_chunks = if file_size == 0 {
            0
        } else {
            file_size.div_ceil(declared_chunk_size as u64)
        };
        let spec = InboundTransferSpec::new(
            meta.transfer_id.clone(),
            &meta.file_name,
            file_size,
            declared_chunk_size,
            total_chunks,
            Some(meta.checksum.clone()),
            limits,
        )?;
        let safe_name = meta.file_name.clone();

        let mut selected_path: PathBuf = target_dir.join(&safe_name);
        let mut overwrite = false;
        if let Some(prompt) = incoming_prompt.as_ref() {
            let request = IncomingTransferRequest {
                source: IncomingTransferSource::QuantumWire,
                transfer_id: meta.transfer_id.clone(),
                file_name: safe_name.clone(),
                file_size,
                peer_evidence: IncomingTransferPeerEvidence::claimed(
                    meta.signer_peer_id.clone(),
                    None,
                ),
                target_dir: target_dir.clone(),
            };
            let decision = prompt.request_decision(request).await;
            if !decision.accept {
                wire.send_transfer_ack_status(0x00).await?;
                prompt.publish_completion(IncomingTransferCompleted {
                    source: IncomingTransferSource::QuantumWire,
                    transfer_id: meta.transfer_id.clone(),
                    file_name: safe_name,
                    save_path: None,
                    success: false,
                    received_bytes: 0,
                    error: Some("declined".to_string()),
                    sender_device_id: meta.signer_peer_id.clone(),
                    sender_device_name: None,
                });
                return Ok(meta.transfer_id);
            }
            overwrite = decision.overwrite;
            if let Some(path) = decision.save_path {
                selected_path = path;
            } else {
                return Err(reject_wire_transfer(
                    &mut wire,
                    std::io::ErrorKind::InvalidInput,
                    "missing save path",
                )
                .await);
            }
        }

        let mut transaction = match AtomicInboundFile::create_with_policy(
            selected_path.clone(),
            overwrite,
            spec,
            &governor,
            self.config().local_policy,
        )
        .await
        {
            Ok(transaction) => transaction,
            Err(err) => {
                return Err(reject_wire_transfer(&mut wire, err.kind(), err.to_string()).await);
            }
        };

        wire.send_transfer_ack_status(0x01).await?;

        for expected_index in 0..total_chunks {
            let packet = wire.recv_chunk_packet(declared_chunk_size).await?;
            if packet.transfer_id != meta.transfer_id {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "chunk transfer ID mismatch",
                ));
            }
            if u64::from(packet.chunk_index) != expected_index {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "chunk index is not the next expected index",
                ));
            }
            if u64::from(packet.total_chunks) != total_chunks {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "chunk total does not match metadata",
                ));
            }
            if packet.is_compressed {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "compressed wire chunks are not supported",
                ));
            }
            if packet.is_encrypted != meta.encryption_enabled {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "chunk encryption flag does not match metadata",
                ));
            }
            let checksum = FileChunkPacketWire::checksum_hex(&packet.data);
            if checksum != packet.checksum {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "chunk checksum mismatch",
                ));
            }

            let payload = if packet.is_encrypted {
                let key = key.as_ref().ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::PermissionDenied, "missing AES-GCM key")
                })?;
                let nonce = packet.aead_nonce.as_ref().ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "missing AEAD nonce")
                })?;
                let tag = packet.aead_tag.as_ref().ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "missing AEAD tag")
                })?;
                decrypt_chunk_with_key(&packet.data, nonce, tag, key)?
            } else {
                packet.data
            };

            transaction
                .write_legacy_chunk(&meta.transfer_id, expected_index, total_chunks, &payload)
                .await?;
            wire.send_chunk_ack(&packet.transfer_id, packet.chunk_index, 0x01)
                .await?;
        }

        let complete = wire.recv_transfer_complete(64).await?;
        if complete.transfer_id != meta.transfer_id {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "completion transfer ID mismatch",
            ));
        }
        let committed = transaction.commit_declared(&meta.transfer_id).await?;

        wire.send_final_ack().await?;

        if let Some(prompt) = incoming_prompt.as_ref() {
            prompt.publish_completion(IncomingTransferCompleted {
                source: IncomingTransferSource::QuantumWire,
                transfer_id: meta.transfer_id.clone(),
                file_name: safe_name,
                save_path: Some(committed.final_path().to_path_buf()),
                success: true,
                received_bytes: committed.file_size(),
                error: None,
                sender_device_id: meta.signer_peer_id.clone(),
                sender_device_name: None,
            });
        }

        Ok(meta.transfer_id)
    }
}

impl Default for FileTransferEngine {
    fn default() -> Self {
        Self::new()
    }
}

async fn compute_sha256_hex(path: &std::path::Path) -> Result<String, std::io::Error> {
    use sha2::{Digest, Sha256};
    let mut file = File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buf).await?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

struct EncryptedChunk {
    ciphertext: Vec<u8>,
    nonce: Vec<u8>,
    tag: Vec<u8>,
}

fn encrypt_chunk_with_key(data: &[u8], key: &[u8]) -> Result<EncryptedChunk, std::io::Error> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    let base64 = STANDARD.encode(data);
    let provider = AesGcmProvider::new();
    let encrypted = provider
        .encrypt(key, base64.as_bytes(), &[])
        .map_err(map_aead_error)?;
    let (ciphertext, tag) = split_ciphertext_and_tag(&encrypted.ciphertext)?;
    Ok(EncryptedChunk {
        ciphertext,
        nonce: encrypted.nonce,
        tag,
    })
}

fn decrypt_chunk_with_key(
    data: &[u8],
    nonce: &[u8],
    tag: &[u8],
    key: &[u8],
) -> Result<Vec<u8>, std::io::Error> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    if nonce.len() != 12 || tag.len() != 16 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid AEAD nonce/tag length",
        ));
    }
    let mut combined = Vec::with_capacity(data.len() + tag.len());
    combined.extend_from_slice(data);
    combined.extend_from_slice(tag);
    let encrypted = EncryptedData {
        nonce: nonce.to_vec(),
        ciphertext: combined,
    };
    let provider = AesGcmProvider::new();
    let plaintext = provider
        .decrypt(key, &encrypted, &[])
        .map_err(map_aead_error)?;
    let decoded = STANDARD
        .decode(&plaintext)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    Ok(decoded)
}

fn split_ciphertext_and_tag(data: &[u8]) -> Result<(Vec<u8>, Vec<u8>), std::io::Error> {
    if data.len() < 16 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "ciphertext too short",
        ));
    }
    let split = data.len() - 16;
    Ok((data[..split].to_vec(), data[split..].to_vec()))
}

fn map_aead_error(err: crate::crypto::aead::AeadError) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn concurrent_file_senders_share_one_rate_budget_and_cancelled_waiters_do_not_reserve() {
        let engine = FileTransferEngine::with_config(TransferConfig {
            rate_limit_mib_per_sec: 1,
            ..Default::default()
        });
        engine.pace_outbound_chunk(512 * 1024).await;
        let start = tokio::time::Instant::now();
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(100),
                engine.pace_outbound_chunk(512 * 1024)
            )
            .await
            .is_err()
        );
        engine.pace_outbound_chunk(512 * 1024).await;
        let elapsed = start.elapsed();
        assert!(
            elapsed >= std::time::Duration::from_millis(500)
                && elapsed < std::time::Duration::from_millis(510)
        );
        engine.set_config(TransferConfig {
            rate_limit_mib_per_sec: 0,
            ..Default::default()
        });
        let now = tokio::time::Instant::now();
        engine.pace_outbound_chunk(512 * 1024).await;
        assert_eq!(now.elapsed(), std::time::Duration::ZERO);
    }

    #[tokio::test]
    async fn prepared_sends_share_the_configured_limit_and_release_capacity_on_failure() {
        let engine = FileTransferEngine::with_config(TransferConfig {
            max_concurrent: 1,
            ..Default::default()
        });
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let meta = FileMetadata::from_path(&path).unwrap();
        let (left, right) = tokio::join!(
            engine.register_prepared_send(
                "left".into(),
                path.clone(),
                meta.clone(),
                "peer-a".into()
            ),
            engine.register_prepared_send(
                "right".into(),
                path.clone(),
                meta.clone(),
                "peer-b".into()
            )
        );
        assert_ne!(left.is_ok(), right.is_ok());
        let (accepted, rejected) = if left.is_ok() {
            ("left", right)
        } else {
            ("right", left)
        };
        assert!(rejected.unwrap_err().contains("maximum concurrent"));
        engine
            .fail_transfer(accepted, "cancelled".into())
            .await
            .unwrap();
        engine
            .register_prepared_send("next".into(), path, meta, "peer-a".into())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn bounded_snapshot_prioritizes_active_and_orders_terminal_history() {
        let engine = FileTransferEngine::new();
        let metadata = crate::transfer::FileMetadata {
            name: "example.txt".into(),
            size: 100,
            mime_type: None,
            hash: None,
            created: None,
            modified: None,
            is_directory: false,
            relative_path: None,
        };
        let mut jobs = engine.transfers.write().await;
        for index in 0..300 {
            let mut transfer = FileTransfer::new_send(
                format!("job-{index:03}"),
                "example.txt".into(),
                metadata.clone(),
                "peer".into(),
            );
            transfer.state = crate::transfer::TransferState::Completed;
            transfer.completed_at = Some(UtcDateTime::from_unix_timestamp(index).unwrap());
            jobs.insert(transfer.id.clone(), transfer);
        }
        let active = jobs.get_mut("job-000").unwrap();
        active.state = crate::transfer::TransferState::InProgress;
        active.completed_at = None;
        drop(jobs);
        let (selected, total) = engine.recent_transfers(2).await;
        assert_eq!(total, 300);
        assert_eq!(
            selected.iter().map(|t| t.id.as_str()).collect::<Vec<_>>(),
            ["job-000", "job-299"]
        );
        assert_eq!(engine.recent_transfers(usize::MAX).await.0.len(), 256);
        assert!(engine.recent_transfers(0).await.0.is_empty());
    }
    use tempfile::TempDir;

    #[test]
    fn chunk_data_debug_redacts_content_and_digest() {
        let data_sentinel = b"transfer-chunk-private-content".to_vec();
        let hash_sentinel = "transfer-private-digest".to_string();
        let chunk = ChunkData {
            index: 3,
            data: data_sentinel.clone(),
            hash: hash_sentinel.clone(),
            compressed: true,
            original_size: 99,
        };

        let rendered = format!("{chunk:?}");
        assert!(!rendered.contains(std::str::from_utf8(&data_sentinel).unwrap()));
        assert!(!rendered.contains(&hash_sentinel));
        assert!(rendered.contains("data_bytes: 30"));
    }

    #[tokio::test]
    async fn rejection_ack_failure_is_preserved_in_the_returned_error() {
        let (receiver, sender) = tokio::io::duplex(64);
        drop(sender);
        let mut wire = FileTransferWire::new(receiver);
        let error = reject_wire_transfer(
            &mut wire,
            std::io::ErrorKind::InvalidData,
            "invalid metadata",
        )
        .await;
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        let message = error.to_string();
        assert!(message.contains("invalid metadata"));
        assert!(message.contains("failed to send rejection acknowledgment"));
    }

    #[tokio::test]
    async fn test_chunk_hash_verification() {
        let data = b"Hello, SkyBridge! This is test data for BLAKE3 hashing.";
        let hash = FileTransferEngine::compute_hash(data);

        // BLAKE3 hash should be 64 hex characters
        assert_eq!(hash.len(), 64);

        // Same data should produce same hash
        let hash2 = FileTransferEngine::compute_hash(data);
        assert_eq!(hash, hash2);

        // Different data should produce different hash
        let hash3 = FileTransferEngine::compute_hash(b"Different data");
        assert_ne!(hash, hash3);
    }

    #[tokio::test]
    async fn test_compression_strategies() {
        let engine = FileTransferEngine::with_config(TransferConfig {
            compression: CompressionStrategy::Zstd,
            zstd_level: 3,
            ..Default::default()
        });

        // Compressible data
        let data = "Hello, World! ".repeat(1000);
        let (compressed, is_compressed) = engine.compress(data.as_bytes(), None);

        assert!(is_compressed);
        assert!(compressed.len() < data.len());

        // Verify decompression
        let decompressed = engine.decompress(&compressed, false).unwrap();
        assert_eq!(decompressed, data.as_bytes());
    }

    #[tokio::test]
    async fn test_manifest_persistence() {
        let temp_dir = TempDir::new().unwrap();
        let manifest_path = temp_dir.path();

        let metadata = FileMetadata {
            name: "test.txt".to_string(),
            size: 1024 * 1024 * 10, // 10MB
            mime_type: Some("text/plain".to_string()),
            hash: None,
            created: None,
            modified: None,
            is_directory: false,
            relative_path: None,
        };

        let manifest = TransferManifest::new(
            "test-transfer-id".to_string(),
            metadata,
            TransferDirection::Send,
            PathBuf::from("/tmp/test.txt"),
            "remote-device".to_string(),
            2 * 1024 * 1024, // 2MB chunks
            CompressionStrategy::Adaptive,
        );

        // Should have 5 chunks for 10MB file with 2MB chunk size
        assert_eq!(manifest.total_chunks, 5);
        assert_eq!(manifest.pending_chunks().len(), 5);

        // Save and reload
        manifest.save(manifest_path).unwrap();
        let loaded = TransferManifest::load("test-transfer-id", manifest_path).unwrap();

        assert_eq!(loaded.transfer_id, manifest.transfer_id);
        assert_eq!(loaded.total_chunks, manifest.total_chunks);
        assert_eq!(loaded.chunk_size, manifest.chunk_size);
        assert!(std::fs::read_dir(manifest_path).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp")
        }));

        // Cleanup
        TransferManifest::delete("test-transfer-id", manifest_path).unwrap();
    }

    #[test]
    fn manifest_paths_reject_remote_path_components() {
        let base = std::path::Path::new("/tmp/manifests");
        for invalid in ["", ".", "..", "../escape", "nested/id", "nested\\id"] {
            assert!(TransferManifest::manifest_path(invalid, base).is_err());
        }
        assert_eq!(
            TransferManifest::manifest_path("safe-transfer_1.0", base).unwrap(),
            base.join("safe-transfer_1.0.manifest.json")
        );
    }

    #[tokio::test]
    async fn corrupt_or_unwritable_manifests_fail_explicitly() {
        let temp_dir = TempDir::new().unwrap();
        let manifest_dir = temp_dir.path().join("manifests");
        std::fs::create_dir_all(&manifest_dir).unwrap();
        std::fs::write(
            manifest_dir.join("corrupt.manifest.json"),
            b"not valid json",
        )
        .unwrap();
        let engine = FileTransferEngine::with_config(TransferConfig {
            manifest_dir: Some(manifest_dir.clone()),
            ..TransferConfig::default()
        });
        let corrupt = engine.try_resume("corrupt").await;
        assert!(matches!(
            corrupt,
            Err(error) if error.kind() == std::io::ErrorKind::InvalidData
        ));
        assert!(engine.try_resume("missing").await.unwrap().is_none());

        let source = temp_dir.path().join("source.bin");
        std::fs::write(&source, b"transfer payload").unwrap();
        let id = engine
            .send_file(source, "remote-device".to_string())
            .await
            .unwrap();
        engine.start_transfer(&id).await.unwrap();
        std::fs::remove_dir_all(&manifest_dir).unwrap();
        std::fs::write(&manifest_dir, b"blocks manifest directory").unwrap();

        let error = engine
            .pause_transfer(&id)
            .await
            .expect_err("manifest checkpoint failure must be observable");
        assert!(error.contains("failed to save paused transfer"));
        assert_eq!(
            engine.get_transfer(&id).await.unwrap().state,
            TransferState::Paused
        );
    }

    #[tokio::test]
    async fn test_adaptive_compression() {
        let engine = FileTransferEngine::with_config(TransferConfig {
            compression: CompressionStrategy::Adaptive,
            latency_threshold_ms: 5,
            ..Default::default()
        });

        let data = "Test data for compression ".repeat(100);

        // Low latency (LAN) should use LZ4
        let (_, compressed1) = engine.compress(data.as_bytes(), Some(1));

        // High latency (WAN) should use Zstd
        let (_, compressed2) = engine.compress(data.as_bytes(), Some(100));

        // Both should compress
        assert!(compressed1);
        assert!(compressed2);
    }
}
