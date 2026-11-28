//! File transfer TCP server for macOS/iOS interoperability.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use flate2::read::ZlibDecoder;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::{error, info, warn};

use super::keys::TransferKeyStore;
use super::{
    AtomicInboundFile, FileTransferEngine, FileTransferMetadataWire, InboundTransferSpec,
    IncomingTransferCompleted, IncomingTransferPeerEvidence, IncomingTransferPromptConfig,
    IncomingTransferRequest, IncomingTransferSource,
};

const MAC_LAN_MAX_MESSAGE_BYTES: usize = 2_000_000;
const INITIAL_FRAME_TIMEOUT: Duration = Duration::from_secs(12);
const MAC_LAN_FRAME_TIMEOUT: Duration = Duration::from_secs(45);

/// File transfer server configuration.
#[derive(Debug, Clone)]
pub struct FileTransferServerConfig {
    /// Socket address to listen on; the unauthenticated compatibility service is loopback-only.
    pub bind_addr: SocketAddr,
    /// Default directory for accepted files.
    pub target_dir: PathBuf,
    /// Mandatory user-decision integration for incoming transfers.
    pub incoming_prompt: Option<IncomingTransferPromptConfig>,
}

impl Default for FileTransferServerConfig {
    fn default() -> Self {
        let default_dir = directories::UserDirs::new()
            .and_then(|dirs| dirs.download_dir().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        Self {
            // This compatibility wire has no transport authentication. Keep it
            // loopback-only until an authenticated session adapter owns it.
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 8080)),
            target_dir: default_dir,
            incoming_prompt: None,
        }
    }
}

/// File transfer server.
pub struct FileTransferServer {
    config: FileTransferServerConfig,
    engine: Arc<FileTransferEngine>,
    key_store: Arc<TransferKeyStore>,
}

impl FileTransferServer {
    /// Create a new file transfer server.
    pub fn new(
        config: FileTransferServerConfig,
        engine: Arc<FileTransferEngine>,
        key_store: Arc<TransferKeyStore>,
    ) -> Self {
        Self {
            config,
            engine,
            key_store,
        }
    }

    /// Start serving incoming file transfers.
    pub async fn serve(&self) -> Result<(), std::io::Error> {
        if !self.config.bind_addr.ip().is_loopback() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "the unauthenticated file compatibility server is restricted to loopback",
            ));
        }
        if self.config.incoming_prompt.is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "incoming transfer prompt is required",
            ));
        }
        let listener = TcpListener::bind(self.config.bind_addr).await?;
        let connection_slots = Arc::new(Semaphore::new(
            self.engine.inbound_governor().limits().max_concurrent,
        ));
        info!(
            "File transfer server listening on {}",
            self.config.bind_addr
        );

        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (stream, addr) = accepted?;
                    let Ok(connection_permit) = Arc::clone(&connection_slots).try_acquire_owned()
                    else {
                        warn!(%addr, "Rejected file transfer connection: admission limit reached");
                        continue;
                    };
                    let engine = Arc::clone(&self.engine);
                    let key_store = Arc::clone(&self.key_store);
                    let target_dir = self.config.target_dir.clone();
                    let incoming_prompt = self.config.incoming_prompt.clone();

                    connections.spawn(async move {
                        let _connection_permit = connection_permit;
                        if let Err(err) = handle_connection(
                            engine,
                            key_store,
                            target_dir,
                            incoming_prompt,
                            stream,
                        )
                        .await
                        {
                            error!("Transfer connection {} failed: {}", addr, err);
                        }
                    });
                }
                completed = connections.join_next(), if !connections.is_empty() => {
                    if let Some(Err(error)) = completed {
                        error!(%error, "File transfer connection task failed");
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransferWireFlavor {
    /// Pro release `_skybridge-transfer._tcp` JSON wire used by `FileTransferManager`.
    MacLanJson,
    /// Ubuntu "quantum" wire (fixed binary chunk headers).
    QuantumWire,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
enum MacLanMessageType {
    Metadata = 1,
    Chunk = 2,
    Complete = 3,
    Receipt = 4,
}

impl MacLanMessageType {
    fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::Metadata),
            2 => Some(Self::Chunk),
            3 => Some(Self::Complete),
            4 => Some(Self::Receipt),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct MacLanFileMetadata {
    transfer_id: String,
    file_name: String,
    file_size: i64,
    file_hash: String,
    chunk_size: i32,
    compression: Option<String>,
    sender_device_id: Option<String>,
    sender_device_name: Option<String>,
    sender_platform: Option<String>,
    sender_os_version: Option<String>,
    sender_model_name: Option<String>,
    sender_chip: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct MacLanFileChunk {
    index: i32,
    #[serde(with = "serde_base64")]
    data: Vec<u8>,
    size: i32,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct MacLanFileTransferReceipt {
    transfer_id: String,
    success: bool,
    received_bytes: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    file_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

mod serde_base64 {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use serde::Deserialize;

    pub fn serialize<S>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let encoded = STANDARD.encode(bytes);
        serializer.serialize_str(&encoded)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        STANDARD
            .decode(s.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

struct PrefixedStream<S> {
    prefix: std::io::Cursor<Vec<u8>>,
    inner: S,
}

impl<S> PrefixedStream<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix: std::io::Cursor::new(prefix),
            inner,
        }
    }
}

impl<S> AsyncRead for PrefixedStream<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if (self.prefix.position() as usize) < self.prefix.get_ref().len() {
            let remaining = self.prefix.get_ref().len() - (self.prefix.position() as usize);
            if remaining == 0 {
                return std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
            }
            let to_copy = remaining.min(buf.remaining());
            let start = self.prefix.position() as usize;
            let end = start + to_copy;
            buf.put_slice(&self.prefix.get_ref()[start..end]);
            self.prefix.set_position(end as u64);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S> AsyncWrite for PrefixedStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn handle_connection(
    engine: Arc<FileTransferEngine>,
    key_store: Arc<TransferKeyStore>,
    target_dir: PathBuf,
    incoming_prompt: Option<IncomingTransferPromptConfig>,
    mut stream: tokio::net::TcpStream,
) -> Result<(), std::io::Error> {
    let limits = engine.inbound_governor().limits();
    let (flavor, prefix) = tokio::time::timeout(
        INITIAL_FRAME_TIMEOUT,
        sniff_wire_flavor(&mut stream, limits.max_metadata_bytes),
    )
    .await
    .map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "initial transfer frame deadline exceeded",
        )
    })??;
    let stream = PrefixedStream::new(prefix, stream);

    match flavor {
        TransferWireFlavor::MacLanJson => {
            handle_mac_lan_json(engine, target_dir, incoming_prompt, stream).await?;
        }
        TransferWireFlavor::QuantumWire => {
            let key_provider = move |meta: &FileTransferMetadataWire| -> Option<Vec<u8>> {
                meta.signer_peer_id
                    .as_ref()
                    .and_then(|peer| key_store.recv_file_key(peer))
            };
            let _ = engine
                .receive_file_over_wire_with_key_provider_and_prompt(
                    stream,
                    target_dir,
                    key_provider,
                    incoming_prompt,
                )
                .await?;
        }
    }
    Ok(())
}

async fn sniff_wire_flavor(
    stream: &mut tokio::net::TcpStream,
    max_metadata_bytes: usize,
) -> Result<(TransferWireFlavor, Vec<u8>), std::io::Error> {
    let mut header = [0u8; 8];
    stream.read_exact(&mut header).await?;
    let raw_type = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    let len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if len == 0 || len > max_metadata_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "initial message too large",
        ));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;

    let mut prefix = Vec::with_capacity(8 + payload.len());
    prefix.extend_from_slice(&header);
    prefix.extend_from_slice(&payload);

    let Some(msg_type) = MacLanMessageType::from_raw(raw_type) else {
        return Ok((TransferWireFlavor::QuantumWire, prefix));
    };
    if msg_type != MacLanMessageType::Metadata {
        return Ok((TransferWireFlavor::QuantumWire, prefix));
    }

    // If the metadata matches the Pro-release JSON schema, handle it as Mac LAN.
    if serde_json::from_slice::<MacLanFileMetadata>(&payload).is_ok() {
        return Ok((TransferWireFlavor::MacLanJson, prefix));
    }

    Ok((TransferWireFlavor::QuantumWire, prefix))
}

async fn handle_mac_lan_json<S>(
    engine: Arc<FileTransferEngine>,
    target_dir: PathBuf,
    incoming_prompt: Option<IncomingTransferPromptConfig>,
    mut stream: S,
) -> Result<(), std::io::Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let limits = engine.inbound_governor().limits();
    let (msg_type, meta_payload) =
        read_mac_lan_frame(&mut stream, limits.max_metadata_bytes).await?;
    if msg_type != MacLanMessageType::Metadata {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "expected metadata",
        ));
    }
    let meta: MacLanFileMetadata = serde_json::from_slice(&meta_payload).map_err(map_serde_err)?;

    let file_size = u64::try_from(meta.file_size).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "fileSize must be non-negative",
        )
    })?;
    let chunk_size = usize::try_from(meta.chunk_size).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "chunkSize must be positive",
        )
    })?;
    if chunk_size == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "chunkSize must be positive",
        ));
    }
    let total_chunks = if file_size == 0 {
        0
    } else {
        file_size.div_ceil(chunk_size as u64)
    };
    let spec = InboundTransferSpec::new(
        meta.transfer_id.clone(),
        &meta.file_name,
        file_size,
        chunk_size,
        total_chunks,
        Some(meta.file_hash.clone()),
        limits,
    )?;
    let file_name = meta.file_name.clone();

    let compression = meta
        .compression
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    if let Some(c) = compression.as_deref()
        && c != "zlib"
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "unsupported compression",
        ));
    }

    let prompt = incoming_prompt.as_ref().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "incoming transfer prompt is required",
        )
    })?;
    let request = IncomingTransferRequest {
        source: IncomingTransferSource::MacLanJson,
        transfer_id: meta.transfer_id.clone(),
        file_name: file_name.clone(),
        file_size,
        peer_evidence: IncomingTransferPeerEvidence::claimed(
            meta.sender_device_id.clone(),
            meta.sender_device_name.clone(),
        ),
        target_dir,
    };
    let decision = prompt.request_decision(request).await;
    if !decision.accept {
        send_mac_lan_receipt(
            &mut stream,
            &meta.transfer_id,
            false,
            0,
            None,
            Some("declined".to_string()),
        )
        .await?;
        prompt.publish_completion(IncomingTransferCompleted {
            source: IncomingTransferSource::MacLanJson,
            transfer_id: meta.transfer_id.clone(),
            file_name,
            save_path: None,
            success: false,
            received_bytes: 0,
            error: Some("declined".to_string()),
            sender_device_id: meta.sender_device_id.clone(),
            sender_device_name: meta.sender_device_name.clone(),
        });
        return Ok(());
    }
    let path = decision.save_path.ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing save path")
    })?;
    let governor = engine.inbound_governor();
    let mut transaction = AtomicInboundFile::create_with_policy(
        path,
        decision.overwrite,
        spec,
        &governor,
        engine.config().local_policy,
    )
    .await?;

    for expected_index in 0..total_chunks {
        let (t, payload) = read_mac_lan_frame(&mut stream, MAC_LAN_MAX_MESSAGE_BYTES).await?;
        if t != MacLanMessageType::Chunk {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "expected chunk",
            ));
        }
        let chunk: MacLanFileChunk = serde_json::from_slice(&payload).map_err(map_serde_err)?;

        if i64::from(chunk.index) != expected_index as i64 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unexpected chunk index",
            ));
        }
        let raw_size = usize::try_from(chunk.size).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "chunk size must be positive",
            )
        })?;

        let data = if compression.is_some() {
            decompress_zlib(&chunk.data, raw_size)?
        } else {
            chunk.data
        };
        if data.len() != raw_size {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "chunk size mismatch",
            ));
        }

        transaction
            .write_legacy_chunk(&meta.transfer_id, expected_index, total_chunks, &data)
            .await?;
    }

    let (t, _) = read_mac_lan_frame(&mut stream, limits.max_metadata_bytes).await?;
    if t != MacLanMessageType::Complete {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "expected complete",
        ));
    }
    let committed = transaction.commit_declared(&meta.transfer_id).await?;
    let computed_hash = hex::encode(committed.sha256());

    send_mac_lan_receipt(
        &mut stream,
        &meta.transfer_id,
        true,
        committed.file_size(),
        Some(computed_hash),
        None,
    )
    .await?;

    prompt.publish_completion(IncomingTransferCompleted {
        source: IncomingTransferSource::MacLanJson,
        transfer_id: meta.transfer_id.clone(),
        file_name,
        save_path: Some(committed.final_path().to_path_buf()),
        success: true,
        received_bytes: committed.file_size(),
        error: None,
        sender_device_id: meta.sender_device_id.clone(),
        sender_device_name: meta.sender_device_name.clone(),
    });

    Ok(())
}

async fn send_mac_lan_receipt<S>(
    stream: &mut S,
    transfer_id: &str,
    success: bool,
    received_bytes: u64,
    file_hash: Option<String>,
    error: Option<String>,
) -> Result<(), std::io::Error>
where
    S: AsyncWrite + Unpin,
{
    let receipt = MacLanFileTransferReceipt {
        transfer_id: transfer_id.to_string(),
        success,
        received_bytes: received_bytes as i64,
        file_hash,
        error,
    };
    let receipt_json = serde_json::to_vec(&receipt).map_err(map_serde_err)?;
    write_mac_lan_frame(stream, MacLanMessageType::Receipt, &receipt_json).await
}

async fn read_mac_lan_frame<S>(
    stream: &mut S,
    max_payload_bytes: usize,
) -> Result<(MacLanMessageType, Vec<u8>), std::io::Error>
where
    S: AsyncRead + Unpin,
{
    read_mac_lan_frame_with_timeout(stream, max_payload_bytes, MAC_LAN_FRAME_TIMEOUT).await
}

async fn read_mac_lan_frame_with_timeout<S>(
    stream: &mut S,
    max_payload_bytes: usize,
    timeout: Duration,
) -> Result<(MacLanMessageType, Vec<u8>), std::io::Error>
where
    S: AsyncRead + Unpin,
{
    tokio::time::timeout(timeout, read_mac_lan_frame_inner(stream, max_payload_bytes))
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "transfer frame receive deadline exceeded",
            )
        })?
}

async fn read_mac_lan_frame_inner<S>(
    stream: &mut S,
    max_payload_bytes: usize,
) -> Result<(MacLanMessageType, Vec<u8>), std::io::Error>
where
    S: AsyncRead + Unpin,
{
    let mut header = [0u8; 8];
    stream.read_exact(&mut header).await?;
    let raw_type = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    let len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
    let msg_type = MacLanMessageType::from_raw(raw_type).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "unknown message type")
    })?;
    if len > max_payload_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "message too large",
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut payload).await?;
    }
    Ok((msg_type, payload))
}

async fn write_mac_lan_frame<S>(
    stream: &mut S,
    msg_type: MacLanMessageType,
    payload: &[u8],
) -> Result<(), std::io::Error>
where
    S: AsyncWrite + Unpin,
{
    let len = payload.len();
    if len > MAC_LAN_MAX_MESSAGE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "payload too large",
        ));
    }
    tokio::time::timeout(MAC_LAN_FRAME_TIMEOUT, async {
        let mut out = BytesMut::with_capacity(8 + len);
        out.extend_from_slice(&(msg_type as u32).to_be_bytes());
        out.extend_from_slice(&(len as u32).to_be_bytes());
        out.extend_from_slice(payload);
        stream.write_all(&out).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "transfer frame send deadline exceeded",
        )
    })?
}

fn decompress_zlib(input: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, std::io::Error> {
    use std::io::Read;
    let mut decoder = ZlibDecoder::new(input);
    let mut out = Vec::new();
    let limit = max_output_bytes.checked_add(1).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "decompressed size limit overflow",
        )
    })?;
    decoder.by_ref().take(limit as u64).read_to_end(&mut out)?;
    if out.len() > max_output_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "decompressed chunk exceeds declared size",
        ));
    }
    Ok(out)
}

fn map_serde_err(err: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string())
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::ZlibEncoder;

    use super::*;

    #[test]
    fn default_server_is_loopback_and_requires_prompt_configuration() {
        let config = FileTransferServerConfig::default();
        assert!(config.bind_addr.ip().is_loopback());
        assert!(config.incoming_prompt.is_none());
    }

    #[test]
    fn zlib_output_cannot_exceed_declared_chunk_size() {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&vec![0x41; 4096]).unwrap();
        let compressed = encoder.finish().unwrap();
        let error = decompress_zlib(&compressed, 128).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn zlib_output_at_declared_size_is_accepted() {
        let expected = vec![0x42; 128];
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&expected).unwrap();
        let compressed = encoder.finish().unwrap();
        assert_eq!(
            decompress_zlib(&compressed, expected.len()).unwrap(),
            expected
        );
    }

    #[tokio::test]
    async fn stalled_frame_is_rejected_at_the_io_deadline() {
        let (_sender, mut receiver) = tokio::io::duplex(8);
        let error = read_mac_lan_frame_with_timeout(
            &mut receiver,
            MAC_LAN_MAX_MESSAGE_BYTES,
            Duration::from_millis(10),
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }
}
