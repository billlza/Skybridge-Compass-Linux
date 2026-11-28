//! File transfer wire protocol (macOS/iOS interop).
//!
//! This mirrors the SkyBridge Compass Pro transfer framing:
//! - Metadata: JSON (ISO-8601 timestamps) with a 8-byte header.
//! - Chunk packets: fixed-size binary header + payload (+ optional AEAD info).
//! - ACK/complete/final-ack control bytes.

use std::future::Future;

use serde::{Deserialize, Serialize};
use time::{UtcDateTime, format_description::well_known::Rfc3339};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::inbound::{decode_sha256_hex, validate_transfer_id};

const METADATA_TYPE: u32 = 0x01;
const TRANSFER_ACK: u8 = 0x01;
const TRANSFER_COMPLETE: u8 = 0x02;
const FINAL_ACK: u8 = 0x03;

const TRANSFER_ID_LEN: usize = 36;
const CHECKSUM_LEN: usize = 64;
const CHUNK_HEADER_LEN: usize = 36 + 4 + 4 + 8 + 64 + 1 + 8;
const DEFAULT_TRANSFER_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(45);

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// JSON metadata announced before file chunks on the Apple-compatible transfer wire.
pub struct FileTransferMetadataWire {
    /// Canonical transfer identifier shared by every message in the transfer.
    pub transfer_id: String,
    /// Sender-provided file name.
    pub file_name: String,
    /// Declared file size in bytes; receivers reject negative values.
    pub file_size: i64,
    /// Lowercase hexadecimal SHA-256 digest of the complete file.
    pub checksum: String,
    /// Optional Merkle root supplied by protocol extensions.
    pub merkle_root: Option<String>,
    /// Hash algorithm identifier, normally `SHA256`.
    pub hash_algorithm: Option<String>,
    /// Whether chunk payloads use transfer-level compression.
    pub compression_enabled: bool,
    /// Whether chunk payloads carry AEAD nonce and tag material.
    pub encryption_enabled: bool,
    /// Declared uncompressed chunk size in bytes.
    pub chunk_size: i32,
    /// RFC 3339 timestamp emitted by the sender.
    pub timestamp: String,
    /// Optional signature over the file metadata or content.
    pub file_signature: Option<String>,
    /// Algorithm identifier corresponding to `file_signature`.
    pub signature_algorithm: Option<String>,
    /// Peer identifier claimed as the signer of `file_signature`.
    pub signer_peer_id: Option<String>,
}

impl std::fmt::Debug for FileTransferMetadataWire {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FileTransferMetadataWire")
            .field("file_size", &self.file_size)
            .field("compression_enabled", &self.compression_enabled)
            .field("encryption_enabled", &self.encryption_enabled)
            .field("chunk_size", &self.chunk_size)
            .field("merkle_root_present", &self.merkle_root.is_some())
            .field("file_signature_present", &self.file_signature.is_some())
            .field("signer_present", &self.signer_peer_id.is_some())
            .finish()
    }
}

impl FileTransferMetadataWire {
    /// Creates baseline SHA-256 metadata with compression and encryption disabled.
    pub fn new(
        transfer_id: String,
        file_name: String,
        file_size: i64,
        checksum: String,
        chunk_size: i32,
    ) -> Self {
        Self {
            transfer_id,
            file_name,
            file_size,
            checksum,
            merkle_root: None,
            hash_algorithm: Some("SHA256".to_string()),
            compression_enabled: false,
            encryption_enabled: false,
            chunk_size,
            timestamp: now_iso8601(),
            file_signature: None,
            signature_algorithm: None,
            signer_peer_id: None,
        }
    }

    /// Parses the sender timestamp as UTC, returning `None` when it is not RFC 3339.
    pub fn parsed_timestamp(&self) -> Option<UtcDateTime> {
        UtcDateTime::parse(&self.timestamp, &Rfc3339).ok()
    }
}

#[derive(Clone)]
/// One binary file-chunk packet and its optional AEAD material.
pub struct FileChunkPacketWire {
    /// Canonical identifier of the containing transfer.
    pub transfer_id: String,
    /// Zero-based chunk index.
    pub chunk_index: u32,
    /// Total number of chunks declared for the transfer.
    pub total_chunks: u32,
    /// Chunk payload bytes as carried on the wire.
    pub data: Vec<u8>,
    /// Lowercase hexadecimal SHA-256 digest of `data`.
    pub checksum: String,
    /// Whether `data` is compressed.
    pub is_compressed: bool,
    /// Whether `data` is AEAD-encrypted.
    pub is_encrypted: bool,
    /// Sender timestamp encoded in the binary chunk header.
    pub timestamp: UtcDateTime,
    /// Twelve-byte AEAD nonce when the chunk is encrypted.
    pub aead_nonce: Option<Vec<u8>>,
    /// Sixteen-byte AEAD authentication tag when the chunk is encrypted.
    pub aead_tag: Option<Vec<u8>>,
}

impl std::fmt::Debug for FileChunkPacketWire {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FileChunkPacketWire")
            .field("chunk_index", &self.chunk_index)
            .field("total_chunks", &self.total_chunks)
            .field("data_bytes", &self.data.len())
            .field("is_compressed", &self.is_compressed)
            .field("is_encrypted", &self.is_encrypted)
            .field("aead_nonce_present", &self.aead_nonce.is_some())
            .field("aead_tag_present", &self.aead_tag.is_some())
            .finish()
    }
}

impl FileChunkPacketWire {
    /// Computes the lowercase hexadecimal SHA-256 digest for a chunk payload.
    pub fn checksum_hex(data: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        let hash = Sha256::digest(data);
        hex::encode(hash)
    }
}

#[derive(Clone)]
/// Receiver acknowledgement for one file chunk.
pub struct ChunkAckWire {
    /// Canonical identifier of the containing transfer.
    pub transfer_id: String,
    /// Zero-based index of the acknowledged chunk.
    pub chunk_index: u32,
    /// Protocol status byte returned by the receiver.
    pub status: u8,
}

impl std::fmt::Debug for ChunkAckWire {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ChunkAckWire")
            .field("chunk_index", &self.chunk_index)
            .field("status", &self.status)
            .finish()
    }
}

#[derive(Clone)]
/// Sender completion marker for a file transfer.
pub struct TransferCompleteWire {
    /// Canonical identifier of the completed transfer.
    pub transfer_id: String,
    /// Optional message-authentication tag carried by protocol extensions.
    pub hmac_tag: Option<Vec<u8>>,
}

impl std::fmt::Debug for TransferCompleteWire {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TransferCompleteWire")
            .field("hmac_tag_present", &self.hmac_tag.is_some())
            .field(
                "hmac_tag_bytes",
                &self.hmac_tag.as_ref().map_or(0, Vec::len),
            )
            .finish()
    }
}

/// Framed Apple-compatible file-transfer protocol over an asynchronous byte stream.
pub struct FileTransferWire<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    stream: DeadlineIo<T>,
}

impl<T> FileTransferWire<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    /// Wraps a byte stream using the default per-message I/O deadline.
    pub fn new(stream: T) -> Self {
        Self {
            stream: DeadlineIo::new(stream, DEFAULT_TRANSFER_IO_TIMEOUT),
        }
    }

    /// Create a transfer wire with an explicit per-message I/O deadline.
    pub fn with_io_timeout(stream: T, io_timeout: std::time::Duration) -> std::io::Result<Self> {
        if io_timeout.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "transfer I/O timeout must be positive",
            ));
        }
        Ok(Self {
            stream: DeadlineIo::new(stream, io_timeout),
        })
    }

    /// Consumes the protocol adapter and returns its underlying byte stream.
    pub fn into_inner(self) -> T {
        self.stream.into_inner()
    }

    /// Serializes and sends one metadata frame.
    pub async fn send_metadata(
        &mut self,
        metadata: &FileTransferMetadataWire,
    ) -> std::io::Result<()> {
        self.stream.begin_operation();
        let mut encoder = serde_json::Serializer::new(Vec::new());
        metadata.serialize(&mut encoder).map_err(map_serde_err)?;
        let metadata_data = encoder.into_inner();

        let mut header = Vec::with_capacity(8);
        header.extend_from_slice(&METADATA_TYPE.to_be_bytes());
        let metadata_len = u32::try_from(metadata_data.len()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "metadata payload length is not representable",
            )
        })?;
        header.extend_from_slice(&metadata_len.to_be_bytes());

        self.stream.write_all(&header).await?;
        self.stream.write_all(&metadata_data).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Receives one metadata frame, rejecting payloads larger than `max_metadata_bytes`.
    pub async fn recv_metadata(
        &mut self,
        max_metadata_bytes: usize,
    ) -> std::io::Result<FileTransferMetadataWire> {
        if max_metadata_bytes == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "metadata limit must be positive",
            ));
        }
        self.stream.begin_operation();
        let mut header = [0u8; 8];
        self.stream.read_exact(&mut header).await?;
        let message_type = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        if message_type != METADATA_TYPE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unexpected metadata message type",
            ));
        }
        let length = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
        if length == 0 || length > max_metadata_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "metadata payload exceeds receiver limit",
            ));
        }
        let mut payload = vec![0u8; length];
        self.stream.read_exact(&mut payload).await?;
        serde_json::from_slice(&payload).map_err(map_serde_err)
    }

    /// Sends the standard acceptance status for announced transfer metadata.
    pub async fn send_transfer_ack(&mut self) -> std::io::Result<()> {
        self.send_transfer_ack_status(TRANSFER_ACK).await
    }

    /// Receives and validates the standard transfer-acceptance status byte.
    pub async fn recv_transfer_ack(&mut self) -> std::io::Result<()> {
        self.stream.begin_operation();
        let mut buf = [0u8; 1];
        self.stream.read_exact(&mut buf).await?;
        if buf[0] != TRANSFER_ACK {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "transfer rejected",
            ));
        }
        Ok(())
    }

    /// Sends an explicit metadata acknowledgement status byte.
    pub async fn send_transfer_ack_status(&mut self, status: u8) -> std::io::Result<()> {
        self.stream.begin_operation();
        self.stream.write_all(&[status]).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Validates and sends one binary chunk packet.
    pub async fn send_chunk_packet(&mut self, packet: &FileChunkPacketWire) -> std::io::Result<()> {
        validate_transfer_id(&packet.transfer_id)?;
        decode_sha256_hex(&packet.checksum)?;
        if FileChunkPacketWire::checksum_hex(&packet.data) != packet.checksum.to_ascii_lowercase() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "chunk checksum does not match payload",
            ));
        }
        if packet.total_chunks == 0 || packet.chunk_index >= packet.total_chunks {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "chunk index is outside the declared transfer",
            ));
        }
        if packet.data.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "chunk payload must not be empty",
            ));
        }
        let data_len = u64::try_from(packet.data.len()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "chunk payload length is not representable",
            )
        })?;
        let encryption_material = match (
            packet.is_encrypted,
            packet.aead_nonce.as_deref(),
            packet.aead_tag.as_deref(),
        ) {
            (true, Some(nonce), Some(tag)) if nonce.len() == 12 && tag.len() == 16 => {
                Some((nonce, tag))
            }
            (true, _, _) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "encrypted chunk requires a 12-byte nonce and 16-byte tag",
                ));
            }
            (false, None, None) => None,
            (false, _, _) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "unencrypted chunk must not include AEAD material",
                ));
            }
        };
        self.stream.begin_operation();

        let mut header = Vec::with_capacity(CHUNK_HEADER_LEN);
        write_fixed_id(&mut header, &packet.transfer_id);
        header.extend_from_slice(&packet.chunk_index.to_be_bytes());
        header.extend_from_slice(&packet.total_chunks.to_be_bytes());
        header.extend_from_slice(&data_len.to_be_bytes());
        write_checksum(&mut header, &packet.checksum);
        let mut flags = 0u8;
        if packet.is_compressed {
            flags |= 0x01;
        }
        if packet.is_encrypted {
            flags |= 0x02;
        }
        header.push(flags);
        let ts = packet.timestamp.unix_timestamp() as f64
            + (packet.timestamp.nanosecond() as f64 / 1_000_000_000.0);
        header.extend_from_slice(&ts.to_le_bytes());

        self.stream.write_all(&header).await?;
        self.stream.write_all(&packet.data).await?;
        if let Some((nonce, tag)) = encryption_material {
            self.stream.write_all(nonce).await?;
            self.stream.write_all(tag).await?;
        }
        self.stream.flush().await?;
        Ok(())
    }

    /// Receives one chunk packet, rejecting payloads larger than `max_data_bytes`.
    pub async fn recv_chunk_packet(
        &mut self,
        max_data_bytes: usize,
    ) -> std::io::Result<FileChunkPacketWire> {
        if max_data_bytes == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "chunk data limit must be positive",
            ));
        }
        self.stream.begin_operation();
        let mut header = vec![0u8; CHUNK_HEADER_LEN];
        self.stream.read_exact(&mut header).await?;
        let mut offset = 0;
        let transfer_id = read_fixed_id(&header[offset..offset + TRANSFER_ID_LEN])?;
        offset += TRANSFER_ID_LEN;
        let chunk_index = u32::from_be_bytes(read_u32(&header, &mut offset));
        let total_chunks = u32::from_be_bytes(read_u32(&header, &mut offset));
        let data_len_wire = u64::from_be_bytes(read_u64(&header, &mut offset));
        if data_len_wire > max_data_bytes as u64 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "chunk payload exceeds negotiated limit",
            ));
        }
        let data_len = usize::try_from(data_len_wire).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "chunk payload length is not representable",
            )
        })?;
        if data_len == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "chunk payload must not be empty",
            ));
        }
        let checksum = read_checksum(&header[offset..offset + CHECKSUM_LEN])?;
        offset += CHECKSUM_LEN;
        let flags = header[offset];
        offset += 1;
        if flags & !0x03 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "chunk flags contain unsupported bits",
            ));
        }
        let is_compressed = (flags & 0x01) != 0;
        let is_encrypted = (flags & 0x02) != 0;

        let ts_f64 = f64::from_le_bytes(read_f64(&header, &mut offset));
        let timestamp = parse_wire_timestamp(ts_f64)?;

        let mut data = vec![0u8; data_len];
        self.stream.read_exact(&mut data).await?;

        let mut aead_nonce = None;
        let mut aead_tag = None;
        if is_encrypted {
            let mut nonce = vec![0u8; 12];
            let mut tag = vec![0u8; 16];
            self.stream.read_exact(&mut nonce).await?;
            self.stream.read_exact(&mut tag).await?;
            aead_nonce = Some(nonce);
            aead_tag = Some(tag);
        }

        Ok(FileChunkPacketWire {
            transfer_id,
            chunk_index,
            total_chunks,
            data,
            checksum,
            is_compressed,
            is_encrypted,
            timestamp,
            aead_nonce,
            aead_tag,
        })
    }

    /// Sends a status acknowledgement for one chunk index.
    pub async fn send_chunk_ack(
        &mut self,
        transfer_id: &str,
        chunk_index: u32,
        status: u8,
    ) -> std::io::Result<()> {
        validate_transfer_id(transfer_id)?;
        self.stream.begin_operation();
        let mut buf = Vec::with_capacity(41);
        write_fixed_id(&mut buf, transfer_id);
        buf.extend_from_slice(&chunk_index.to_be_bytes());
        buf.push(status);
        self.stream.write_all(&buf).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Receives one chunk acknowledgement.
    pub async fn recv_chunk_ack(&mut self) -> std::io::Result<ChunkAckWire> {
        self.stream.begin_operation();
        let mut buf = [0u8; 41];
        self.stream.read_exact(&mut buf).await?;
        let transfer_id = read_fixed_id(&buf[..TRANSFER_ID_LEN])?;
        let chunk_index = u32::from_be_bytes([buf[36], buf[37], buf[38], buf[39]]);
        let status = buf[40];
        Ok(ChunkAckWire {
            transfer_id,
            chunk_index,
            status,
        })
    }

    /// Sends the transfer completion marker and optional authentication tag.
    pub async fn send_transfer_complete(
        &mut self,
        transfer_id: &str,
        hmac_tag: Option<&[u8]>,
    ) -> std::io::Result<()> {
        validate_transfer_id(transfer_id)?;
        self.stream.begin_operation();
        let mut payload = vec![TRANSFER_COMPLETE];
        write_fixed_id(&mut payload, transfer_id);
        let tag_len = u16::try_from(hmac_tag.map(|t| t.len()).unwrap_or(0)).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "completion tag length is not representable",
            )
        })?;
        payload.extend_from_slice(&tag_len.to_be_bytes());
        if let Some(tag) = hmac_tag {
            payload.extend_from_slice(tag);
        }
        self.stream.write_all(&payload).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Receives a completion marker, bounding any attached authentication tag.
    pub async fn recv_transfer_complete(
        &mut self,
        max_tag_bytes: usize,
    ) -> std::io::Result<TransferCompleteWire> {
        self.stream.begin_operation();
        let mut code = [0u8; 1];
        self.stream.read_exact(&mut code).await?;
        if code[0] != TRANSFER_COMPLETE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid transfer complete code",
            ));
        }
        let mut ext = [0u8; 38];
        self.stream.read_exact(&mut ext).await?;
        let transfer_id = read_fixed_id(&ext[..TRANSFER_ID_LEN])?;
        let tag_len = u16::from_be_bytes([ext[36], ext[37]]) as usize;
        if tag_len > max_tag_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "completion tag exceeds receiver limit",
            ));
        }
        let mut tag = vec![0u8; tag_len];
        if tag_len > 0 {
            self.stream.read_exact(&mut tag).await?;
        }
        Ok(TransferCompleteWire {
            transfer_id,
            hmac_tag: if tag_len > 0 { Some(tag) } else { None },
        })
    }

    /// Sends the final acknowledgement after a transfer has been committed.
    pub async fn send_final_ack(&mut self) -> std::io::Result<()> {
        self.stream.begin_operation();
        self.stream.write_all(&[FINAL_ACK]).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Receives and validates the final acknowledgement byte.
    pub async fn recv_final_ack(&mut self) -> std::io::Result<()> {
        self.stream.begin_operation();
        let mut buf = [0u8; 1];
        self.stream.read_exact(&mut buf).await?;
        if buf[0] != FINAL_ACK {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid final ack code",
            ));
        }
        Ok(())
    }
}

struct DeadlineIo<T> {
    inner: T,
    timeout: std::time::Duration,
    deadline: std::pin::Pin<Box<tokio::time::Sleep>>,
}

impl<T> DeadlineIo<T> {
    fn new(inner: T, timeout: std::time::Duration) -> Self {
        Self {
            inner,
            timeout,
            deadline: Box::pin(tokio::time::sleep(std::time::Duration::ZERO)),
        }
    }

    fn begin_operation(&mut self) {
        self.deadline
            .as_mut()
            .reset(tokio::time::Instant::now() + self.timeout);
    }

    fn into_inner(self) -> T {
        self.inner
    }

    fn poll_timeout(
        &mut self,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.deadline.as_mut().poll(context) {
            std::task::Poll::Ready(()) => std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "file transfer I/O deadline exceeded",
            ))),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for DeadlineIo<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match std::pin::Pin::new(&mut self.inner).poll_read(context, buffer) {
            std::task::Poll::Ready(result) => std::task::Poll::Ready(result),
            std::task::Poll::Pending => self.poll_timeout(context),
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for DeadlineIo<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match std::pin::Pin::new(&mut self.inner).poll_write(context, buffer) {
            std::task::Poll::Ready(result) => std::task::Poll::Ready(result),
            std::task::Poll::Pending => match self.poll_timeout(context) {
                std::task::Poll::Ready(Err(error)) => std::task::Poll::Ready(Err(error)),
                std::task::Poll::Ready(Ok(())) | std::task::Poll::Pending => {
                    std::task::Poll::Pending
                }
            },
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match std::pin::Pin::new(&mut self.inner).poll_flush(context) {
            std::task::Poll::Ready(result) => std::task::Poll::Ready(result),
            std::task::Poll::Pending => self.poll_timeout(context),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match std::pin::Pin::new(&mut self.inner).poll_shutdown(context) {
            std::task::Poll::Ready(result) => std::task::Poll::Ready(result),
            std::task::Poll::Pending => self.poll_timeout(context),
        }
    }
}

fn now_iso8601() -> String {
    crate::timestamp::format_seconds(UtcDateTime::now())
}

fn map_serde_err(err: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string())
}

fn write_fixed_id(buf: &mut Vec<u8>, transfer_id: &str) {
    buf.extend_from_slice(transfer_id.as_bytes());
}

fn read_fixed_id(bytes: &[u8]) -> std::io::Result<String> {
    let transfer_id = std::str::from_utf8(bytes).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "transfer ID is not valid UTF-8",
        )
    })?;
    validate_transfer_id(transfer_id)?;
    Ok(transfer_id.to_string())
}

fn write_checksum(buf: &mut Vec<u8>, checksum: &str) {
    let mut bytes = checksum.as_bytes().to_vec();
    bytes.resize(CHECKSUM_LEN, b' ');
    buf.extend_from_slice(&bytes);
}

fn read_checksum(bytes: &[u8]) -> std::io::Result<String> {
    let checksum = std::str::from_utf8(bytes).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "chunk checksum is not valid UTF-8",
        )
    })?;
    decode_sha256_hex(checksum)?;
    Ok(checksum.to_ascii_lowercase())
}

fn read_u32(buf: &[u8], offset: &mut usize) -> [u8; 4] {
    let out = [
        buf[*offset],
        buf[*offset + 1],
        buf[*offset + 2],
        buf[*offset + 3],
    ];
    *offset += 4;
    out
}

fn read_u64(buf: &[u8], offset: &mut usize) -> [u8; 8] {
    let out = [
        buf[*offset],
        buf[*offset + 1],
        buf[*offset + 2],
        buf[*offset + 3],
        buf[*offset + 4],
        buf[*offset + 5],
        buf[*offset + 6],
        buf[*offset + 7],
    ];
    *offset += 8;
    out
}

fn read_f64(buf: &[u8], offset: &mut usize) -> [u8; 8] {
    read_u64(buf, offset)
}

fn parse_wire_timestamp(value: f64) -> std::io::Result<UtcDateTime> {
    if !value.is_finite() || value < 0.0 || value > i64::MAX as f64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "chunk timestamp is outside the supported range",
        ));
    }
    let seconds = value.trunc() as i64;
    let nanos = (value.fract() * 1_000_000_000.0).round() as u32;
    crate::timestamp::from_unix_seconds(seconds)
        .and_then(|instant| instant.replace_nanosecond(nanos).ok())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "chunk timestamp is outside the supported range",
            )
        })
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    const TRANSFER_ID: &str = "00000000-0000-0000-0000-000000000001";

    #[test]
    fn transfer_wire_debug_redacts_identifiers_content_and_authentication_material() {
        let metadata = FileTransferMetadataWire {
            transfer_id: "transfer-id-private".to_string(),
            file_name: "private-file-name.txt".to_string(),
            file_size: 19,
            checksum: "private-file-checksum".to_string(),
            merkle_root: Some("private-merkle-root".to_string()),
            hash_algorithm: Some("SHA256".to_string()),
            compression_enabled: false,
            encryption_enabled: true,
            chunk_size: 19,
            timestamp: "private-timestamp".to_string(),
            file_signature: Some("private-file-signature".to_string()),
            signature_algorithm: Some("private-signature-algorithm".to_string()),
            signer_peer_id: Some("private-signer-peer".to_string()),
        };
        let metadata_debug = format!("{metadata:?}");
        for sentinel in [
            "transfer-id-private",
            "private-file-name.txt",
            "private-file-checksum",
            "private-merkle-root",
            "private-file-signature",
            "private-signer-peer",
        ] {
            assert!(!metadata_debug.contains(sentinel));
        }

        let packet = FileChunkPacketWire {
            transfer_id: "chunk-transfer-id-private".to_string(),
            chunk_index: 1,
            total_chunks: 2,
            data: b"private-chunk-content".to_vec(),
            checksum: "private-chunk-checksum".to_string(),
            is_compressed: false,
            is_encrypted: true,
            timestamp: UtcDateTime::now(),
            aead_nonce: Some(b"private-nonce".to_vec()),
            aead_tag: Some(b"private-auth-tag".to_vec()),
        };
        let packet_debug = format!("{packet:?}");
        for sentinel in [
            "chunk-transfer-id-private",
            "private-chunk-content",
            "private-chunk-checksum",
            "private-nonce",
            "private-auth-tag",
        ] {
            assert!(!packet_debug.contains(sentinel));
        }
        assert!(packet_debug.contains("data_bytes: 21"));

        let ack_debug = format!(
            "{:?}",
            ChunkAckWire {
                transfer_id: "ack-transfer-id-private".to_string(),
                chunk_index: 1,
                status: 0,
            }
        );
        assert!(!ack_debug.contains("ack-transfer-id-private"));

        let complete_debug = format!(
            "{:?}",
            TransferCompleteWire {
                transfer_id: "complete-transfer-id-private".to_string(),
                hmac_tag: Some(b"private-completion-tag".to_vec()),
            }
        );
        assert!(!complete_debug.contains("complete-transfer-id-private"));
        assert!(!complete_debug.contains("private-completion-tag"));
        assert!(complete_debug.contains("hmac_tag_bytes: 22"));
    }

    fn chunk_header(data_len: u64, flags: u8, timestamp: f64) -> Vec<u8> {
        let mut header = Vec::with_capacity(CHUNK_HEADER_LEN);
        write_fixed_id(&mut header, TRANSFER_ID);
        header.extend_from_slice(&0u32.to_be_bytes());
        header.extend_from_slice(&1u32.to_be_bytes());
        header.extend_from_slice(&data_len.to_be_bytes());
        write_checksum(&mut header, &FileChunkPacketWire::checksum_hex(b"x"));
        header.push(flags);
        header.extend_from_slice(&timestamp.to_le_bytes());
        assert_eq!(header.len(), CHUNK_HEADER_LEN);
        header
    }

    #[tokio::test]
    async fn oversized_metadata_is_rejected_before_payload_read() {
        let (mut sender, receiver) = duplex(8);
        let mut header = Vec::with_capacity(8);
        header.extend_from_slice(&METADATA_TYPE.to_be_bytes());
        header.extend_from_slice(&1025u32.to_be_bytes());
        sender.write_all(&header).await.unwrap();
        let result = FileTransferWire::new(receiver).recv_metadata(1024).await;
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn oversized_chunk_is_rejected_before_payload_read() {
        let (mut sender, receiver) = duplex(CHUNK_HEADER_LEN);
        let header = chunk_header(u64::MAX, 0, 1.0);
        sender.write_all(&header).await.unwrap();
        let result = FileTransferWire::new(receiver)
            .recv_chunk_packet(2 * 1024 * 1024)
            .await;
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn zero_chunk_limit_is_rejected_without_reading() {
        let (_sender, receiver) = duplex(1);
        let result = FileTransferWire::new(receiver).recv_chunk_packet(0).await;
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn invalid_timestamp_is_rejected_instead_of_replaced() {
        let (mut sender, receiver) = duplex(CHUNK_HEADER_LEN);
        sender
            .write_all(&chunk_header(1, 0, f64::NAN))
            .await
            .unwrap();
        let result = FileTransferWire::new(receiver).recv_chunk_packet(1).await;
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn oversized_completion_tag_is_rejected_before_tag_read() {
        let (mut sender, receiver) = duplex(39);
        let mut frame = vec![TRANSFER_COMPLETE];
        write_fixed_id(&mut frame, TRANSFER_ID);
        frame.extend_from_slice(&65u16.to_be_bytes());
        sender.write_all(&frame).await.unwrap();
        let result = FileTransferWire::new(receiver)
            .recv_transfer_complete(64)
            .await;
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn malformed_encryption_material_is_rejected_before_any_write() {
        let (sender, mut receiver) = duplex(1024);
        let mut wire = FileTransferWire::new(sender);
        let data = b"payload".to_vec();
        let packet = FileChunkPacketWire {
            transfer_id: TRANSFER_ID.to_string(),
            chunk_index: 0,
            total_chunks: 1,
            checksum: FileChunkPacketWire::checksum_hex(&data),
            data,
            is_compressed: false,
            is_encrypted: true,
            timestamp: UtcDateTime::now(),
            aead_nonce: Some(vec![0; 11]),
            aead_tag: Some(vec![0; 16]),
        };
        assert!(wire.send_chunk_packet(&packet).await.is_err());
        drop(wire);
        let mut observed = Vec::new();
        receiver.read_to_end(&mut observed).await.unwrap();
        assert!(observed.is_empty());
    }

    #[tokio::test]
    async fn valid_chunk_round_trips_with_strict_fields() {
        let (sender, receiver) = duplex(1024);
        let data = b"payload".to_vec();
        let packet = FileChunkPacketWire {
            transfer_id: TRANSFER_ID.to_string(),
            chunk_index: 0,
            total_chunks: 1,
            checksum: FileChunkPacketWire::checksum_hex(&data),
            data: data.clone(),
            is_compressed: false,
            is_encrypted: false,
            timestamp: UtcDateTime::now(),
            aead_nonce: None,
            aead_tag: None,
        };
        let mut writer = FileTransferWire::new(sender);
        writer.send_chunk_packet(&packet).await.unwrap();
        let received = FileTransferWire::new(receiver)
            .recv_chunk_packet(data.len())
            .await
            .unwrap();
        assert_eq!(received.transfer_id, TRANSFER_ID);
        assert_eq!(received.data, data);
        assert_eq!(received.checksum, packet.checksum);
    }

    #[tokio::test]
    async fn stalled_message_is_rejected_at_the_io_deadline() {
        let (_sender, receiver) = duplex(1);
        let mut wire =
            FileTransferWire::with_io_timeout(receiver, std::time::Duration::from_millis(10))
                .unwrap();
        let error = wire.recv_final_ack().await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }
}
