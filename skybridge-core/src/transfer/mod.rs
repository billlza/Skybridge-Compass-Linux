//! File Transfer Module
//!
//! Provides file transfer with BLAKE3 verification, persistent resumption,
//! adaptive compression (LZ4/Zstd), and parallel chunk processing.

/// Maximum file-transfer chunk size shared by the Apple-compatible protocols.
pub const CROSS_PLATFORM_MAX_CHUNK_SIZE_BYTES: usize = 512 * 1024;

#[cfg(unix)]
pub mod classic;
mod engine;
mod inbound;
mod incoming;
mod keys;
mod local_policy;
pub use local_policy::{FileScanLevel, LocalFilePolicy, SleepLease};
#[cfg(unix)]
mod outgoing;
mod server;
mod types;
mod wire;

pub use engine::{ChunkData, FileTransferEngine};
pub use inbound::{
    AtomicInboundFile, ChunkWriteOutcome, CommittedInboundFile, InboundTransferGovernor,
    InboundTransferLimits, InboundTransferSpec, is_unsafe_visible_char,
    validate_transfer_file_name,
};
pub use incoming::{
    IncomingTransferCompleted, IncomingTransferDecision, IncomingTransferPeerEvidence,
    IncomingTransferPromptConfig, IncomingTransferPromptRequest, IncomingTransferRequest,
    IncomingTransferSource,
};
pub(crate) use keys::TransferKeyLease;
pub use keys::TransferKeyStore;
#[cfg(unix)]
pub use outgoing::PreparedOutgoingFile;
pub use server::{FileTransferServer, FileTransferServerConfig};
pub use types::{
    ChunkInfo, ChunkStatus, CompressionStrategy, FileMetadata, FileTransfer, TransferConfig,
    TransferDirection, TransferManifest, TransferProgress, TransferState,
};
pub use wire::{
    ChunkAckWire, FileChunkPacketWire, FileTransferMetadataWire, FileTransferWire,
    TransferCompleteWire,
};
