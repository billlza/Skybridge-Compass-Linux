//! The Apple classic file channel. Authenticated transcripts are independent of JSON layout.

use crate::crypto::{AeadProvider, AesGcmProvider, aead::EncryptedData, kdf};
use crate::transfer::{
    CROSS_PLATFORM_MAX_CHUNK_SIZE_BYTES, inbound, is_unsafe_visible_char,
    validate_transfer_file_name,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::hmac;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{io, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

pub(super) const METADATA: u32 = 1;
pub(super) const CHUNK: u32 = 2;
pub(super) const COMPLETE: u32 = 3;
pub(super) const RECEIPT: u32 = 4;
pub(super) const RESUME: u32 = 5;
pub(super) const ACK: u32 = 6;
pub(super) const APPROVAL: u32 = 7;
pub(super) const APPROVAL_PROTOCOL: &str = "metadata-bound-v1";
pub(super) const MAX_FILE: u64 = 2 * 1024 * 1024 * 1024;
pub(super) const FRAME_SECS: u64 = 30;

#[derive(Debug, thiserror::Error)]
pub(super) enum Error {
    #[error("file stream interrupted: {0}")]
    Interrupted(io::Error),
    #[error("file channel error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid classic file message: {0}")]
    Invalid(&'static str),
    #[error("peer declined the transfer: {0}")]
    Declined(String),
    #[error("classic transfer paused after {0} bytes")]
    Paused(u64),
    #[error("file session ended")]
    Revoked,
    #[error("{0}")]
    State(String),
}
pub(super) type Result<T> = std::result::Result<T, Error>;

pub(crate) fn connection_lost(kind: io::ErrorKind) -> bool {
    use io::ErrorKind::*;
    matches!(
        kind,
        ConnectionAborted
            | ConnectionReset
            | UnexpectedEof
            | BrokenPipe
            | TimedOut
            | HostUnreachable
            | NetworkDown
            | NetworkUnreachable
            | NotConnected
    )
}

pub(super) fn network_error(error: io::Error) -> Error {
    if connection_lost(error.kind()) {
        Error::Interrupted(error)
    } else {
        Error::Io(error)
    }
}

fn check_frame(kind: u32, size: usize) -> Result<()> {
    let valid = match kind {
        METADATA | RECEIPT => (1..=65536).contains(&size),
        CHUNK => (1..=1_048_576).contains(&size),
        COMPLETE => size == 0,
        RESUME | ACK | APPROVAL => (1..=2048).contains(&size),
        _ => false,
    };
    if !valid {
        return Err(Error::Invalid("invalid frame type or length"));
    }
    Ok(())
}

pub(super) async fn read(
    stream: &mut (impl AsyncRead + Unpin),
    header_seconds: u64,
) -> Result<(u32, Vec<u8>)> {
    let mut header = [0u8; 8];
    tokio::time::timeout(
        Duration::from_secs(header_seconds),
        stream.read_exact(&mut header),
    )
    .await
    .map_err(|_| network_error(io::ErrorKind::TimedOut.into()))?
    .map_err(network_error)?;
    let [a, b, c, d, e, f, g, h] = header;
    let kind = u32::from_be_bytes([a, b, c, d]);
    let size = u32::from_be_bytes([e, f, g, h]) as usize;
    check_frame(kind, size)?;
    let mut payload = vec![0; size];
    let seconds = match kind {
        METADATA | APPROVAL => 10,
        ACK => 15,
        _ => FRAME_SECS,
    };
    tokio::time::timeout(
        Duration::from_secs(seconds),
        stream.read_exact(&mut payload),
    )
    .await
    .map_err(|_| network_error(io::ErrorKind::TimedOut.into()))?
    .map_err(network_error)?;
    Ok((kind, payload))
}

pub(super) async fn expect<T: DeserializeOwned>(
    stream: &mut (impl AsyncRead + Unpin),
    kind: u32,
    seconds: u64,
) -> Result<T> {
    let (actual, bytes) = read(stream, seconds).await?;
    if actual != kind {
        return Err(Error::Invalid("unexpected file frame"));
    }
    decode(&bytes)
}

pub(super) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|_| Error::Invalid("malformed or ambiguous JSON"))
}

pub(super) async fn write(
    stream: &mut (impl AsyncWrite + Unpin),
    kind: u32,
    message: &impl Serialize,
) -> Result<()> {
    // Serialize immediately after the length prefix. Splitting the prefix
    // into separate writes delayed the end of paced file frames on TCP.
    let mut frame = Vec::with_capacity(128);
    frame.extend_from_slice(&kind.to_be_bytes());
    frame.extend_from_slice(&[0; 4]);
    if kind != COMPLETE {
        serde_json::to_writer(&mut frame, message)
            .map_err(|_| Error::Invalid("file frame encoding failed"))?;
    }
    let size = frame.len() - 8;
    check_frame(kind, size)?;
    let length = u32::try_from(size).map_err(|_| Error::Invalid("oversized frame"))?;
    frame[4..8].copy_from_slice(&length.to_be_bytes());
    tokio::time::timeout(Duration::from_secs(FRAME_SECS), stream.write_all(&frame))
        .await
        .map_err(|_| network_error(io::ErrorKind::TimedOut.into()))?
        .map_err(network_error)
}

pub(super) fn validate_id(id: &str) -> Result<()> {
    if !(1..=128).contains(&id.len())
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(Error::Invalid("invalid file transfer ID"));
    }
    Ok(())
}

fn visible(value: &str, limit: usize) -> Result<()> {
    if value.len() > limit || value.chars().any(is_unsafe_visible_char) {
        return Err(Error::Invalid("unsafe display field"));
    }
    Ok(())
}

pub(super) struct Key(Zeroizing<Vec<u8>>);
impl Key {
    pub(super) fn derive(send: &[u8], receive: &[u8], id: &str) -> Result<Self> {
        validate_id(id)?;
        if send.len() != 32 || receive.len() != 32 {
            return Err(Error::Invalid("session keys"));
        }
        let mut material = Zeroizing::new(Vec::with_capacity(64));
        material.extend_from_slice(send.min(receive));
        material.extend_from_slice(send.max(receive));
        kdf::derive_key(
            &material,
            Some(b"skybridge-classic-file-transfer-v1"),
            id.as_bytes(),
            32,
        )
        .map(|bytes| Self(Zeroizing::new(bytes)))
        .map_err(|_| Error::Invalid("transfer key derivation"))
    }

    fn sign(&self, bytes: &[u8]) -> String {
        STANDARD.encode(hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &self.0), bytes).as_ref())
    }
    fn verify(&self, bytes: &[u8], tag: &str) -> Result<()> {
        let tag = STANDARD
            .decode(tag)
            .map_err(|_| Error::Invalid("malformed authentication code"))?;
        hmac::verify(&hmac::Key::new(hmac::HMAC_SHA256, &self.0), bytes, &tag)
            .map_err(|_| Error::Invalid("file authentication failed"))
    }
}

fn transcript(purpose: u8, version: u32, fields: &[(&str, Option<&str>)]) -> Result<Vec<u8>> {
    if version != 2 {
        return Err(Error::Invalid("file security version"));
    }
    let mut data = b"SkyBridgeClassicTransfer\0".to_vec();
    data.push(purpose);
    data.extend_from_slice(&version.to_be_bytes());
    data.extend_from_slice(
        &u16::try_from(fields.len())
            .map_err(|_| Error::Invalid("field count"))?
            .to_be_bytes(),
    );
    for (name, value) in fields {
        data.extend_from_slice(
            &u16::try_from(name.len())
                .map_err(|_| Error::Invalid("field name"))?
                .to_be_bytes(),
        );
        data.extend_from_slice(name.as_bytes());
        data.push(u8::from(value.is_some()));
        let bytes = value.unwrap_or_default().as_bytes();
        data.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        data.extend_from_slice(bytes);
    }
    Ok(data)
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Metadata {
    pub transfer_id: String,
    pub file_name: String,
    pub file_size: u64,
    pub file_hash: String,
    pub chunk_size: usize,
    pub security_version: u32,
    pub metadata_auth_tag: String,
    pub compression: Option<String>,
    pub sender_device_id: String,
    pub sender_device_name: Option<String>,
    pub sender_platform: Option<String>,
    #[serde(rename = "senderOSVersion")]
    pub sender_os_version: Option<String>,
    pub sender_model_name: Option<String>,
    pub sender_chip: Option<String>,
    pub approval_protocol: Option<String>,
}

impl Metadata {
    fn input(&self) -> Result<Vec<u8>> {
        validate_id(&self.transfer_id)?;
        validate_transfer_file_name(&self.file_name, 255)?;
        inbound::decode_sha256_hex(&self.file_hash)?;
        if self.file_size > MAX_FILE
            || !(65536..=CROSS_PLATFORM_MAX_CHUNK_SIZE_BYTES).contains(&self.chunk_size)
            || !matches!(self.compression.as_deref(), None | Some("zlib"))
            || !matches!(
                self.approval_protocol.as_deref(),
                None | Some(APPROVAL_PROTOCOL)
            )
            || self.sender_device_id.trim().is_empty()
        {
            return Err(Error::Invalid("file metadata"));
        }
        for field in [
            Some(&self.sender_device_id),
            self.sender_device_name.as_ref(),
            self.sender_platform.as_ref(),
            self.sender_os_version.as_ref(),
            self.sender_model_name.as_ref(),
            self.sender_chip.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            visible(field, 256)?;
        }
        let size = self.file_size.to_string();
        let chunk = self.chunk_size.to_string();
        let mut fields: Vec<(&str, Option<&str>)> = vec![
            ("transfer_id", Some(&self.transfer_id)),
            ("file_name", Some(&self.file_name)),
            ("file_size", Some(&size)),
            ("file_hash", Some(&self.file_hash)),
            ("chunk_size", Some(&chunk)),
            ("compression", self.compression.as_deref()),
            ("sender_device_id", Some(&self.sender_device_id)),
            ("sender_device_name", self.sender_device_name.as_deref()),
            ("sender_platform", self.sender_platform.as_deref()),
            ("sender_os_version", self.sender_os_version.as_deref()),
            ("sender_model_name", self.sender_model_name.as_deref()),
            ("sender_chip", self.sender_chip.as_deref()),
        ];
        if let Some(protocol) = self.approval_protocol.as_deref() {
            fields.push(("approval_protocol", Some(protocol)));
        }
        transcript(1, self.security_version, &fields)
    }
    pub fn validate(&self) -> Result<()> {
        self.input().map(|_| ())
    }
    pub fn sign(&mut self, key: &Key) -> Result<()> {
        self.metadata_auth_tag = key.sign(&self.input()?);
        Ok(())
    }
    pub fn verify(&self, key: &Key) -> Result<()> {
        key.verify(&self.input()?, &self.metadata_auth_tag)
    }
    pub fn offset(&self, bytes: u64) -> Result<()> {
        if bytes == 0
            || bytes > self.file_size
            || (bytes != self.file_size && !bytes.is_multiple_of(self.chunk_size as u64))
        {
            return Err(Error::Invalid("checkpoint is not at a file chunk boundary"));
        }
        Ok(())
    }
    pub fn total(&self) -> u64 {
        self.file_size.div_ceil(self.chunk_size as u64)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Receipt {
    transfer_id: String,
    success: bool,
    received_bytes: u64,
    file_hash: Option<String>,
    error: Option<String>,
    security_version: u32,
    auth_tag: String,
}
impl Receipt {
    fn input(&self) -> Result<Vec<u8>> {
        if let Some(error) = &self.error {
            visible(error, 1024)?;
        }
        if let Some(hash) = &self.file_hash {
            inbound::decode_sha256_hex(hash)?;
        }
        transcript(
            2,
            self.security_version,
            &[
                ("transfer_id", Some(&self.transfer_id)),
                ("success", Some(if self.success { "1" } else { "0" })),
                ("received_bytes", Some(&self.received_bytes.to_string())),
                ("file_hash", self.file_hash.as_deref()),
                ("error", self.error.as_deref()),
            ],
        )
    }
    pub fn new(file: &Metadata, bytes: u64, error: Option<&str>, key: &Key) -> Result<Self> {
        let mut value = Self {
            transfer_id: file.transfer_id.clone(),
            success: error.is_none(),
            received_bytes: bytes,
            file_hash: error.is_none().then(|| file.file_hash.clone()),
            error: error.map(str::to_owned),
            security_version: 2,
            auth_tag: String::new(),
        };
        value.auth_tag = key.sign(&value.input()?);
        Ok(value)
    }
    pub fn verify(&self, file: &Metadata, key: &Key) -> Result<()> {
        key.verify(&self.input()?, &self.auth_tag)?;
        if self.transfer_id != file.transfer_id || self.received_bytes > file.file_size {
            return Err(Error::Invalid("receipt does not match the transfer"));
        }
        if !self.success {
            return Err(Error::Declined(
                self.error.clone().unwrap_or_else(|| "file declined".into()),
            ));
        }
        if self.error.is_some()
            || self.received_bytes != file.file_size
            || self.file_hash.as_ref() != Some(&file.file_hash)
        {
            return Err(Error::Invalid("incomplete or mismatched receipt"));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Resume {
    pub transfer_id: String,
    pub sender_device_id: String,
    pub resume_offset: u64,
    security_version: u32,
    auth_tag: String,
}
impl Resume {
    fn input(&self) -> Result<Vec<u8>> {
        validate_id(&self.transfer_id)?;
        visible(&self.sender_device_id, 256)?;
        if self.sender_device_id.trim().is_empty() || !(1..=MAX_FILE).contains(&self.resume_offset)
        {
            return Err(Error::Invalid("resume fields"));
        }
        transcript(
            3,
            self.security_version,
            &[
                ("transfer_id", Some(&self.transfer_id)),
                ("sender_device_id", Some(&self.sender_device_id)),
                ("resume_offset", Some(&self.resume_offset.to_string())),
            ],
        )
    }
    pub fn new(file: &Metadata, offset: u64, key: &Key) -> Result<Self> {
        file.offset(offset)?;
        let mut value = Self {
            transfer_id: file.transfer_id.clone(),
            sender_device_id: file.sender_device_id.clone(),
            resume_offset: offset,
            security_version: 2,
            auth_tag: String::new(),
        };
        value.auth_tag = key.sign(&value.input()?);
        Ok(value)
    }
    pub fn verify(&self, key: &Key) -> Result<()> {
        key.verify(&self.input()?, &self.auth_tag)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Ack {
    transfer_id: String,
    accepted: bool,
    resume_offset: u64,
    error: Option<String>,
    security_version: u32,
    auth_tag: String,
}

impl Ack {
    fn input(&self) -> Result<Vec<u8>> {
        if let Some(reason) = &self.error {
            visible(reason, 1024)?;
        }
        if self.accepted != self.error.is_none() || (!self.accepted && self.resume_offset != 0) {
            return Err(Error::Invalid("resume decision"));
        }
        transcript(
            4,
            self.security_version,
            &[
                ("transfer_id", Some(&self.transfer_id)),
                ("accepted", Some(if self.accepted { "1" } else { "0" })),
                ("resume_offset", Some(&self.resume_offset.to_string())),
                ("error", self.error.as_deref()),
            ],
        )
    }
    pub fn new(id: &str, offset: u64, error: Option<&str>, key: &Key) -> Result<Self> {
        let mut value = Self {
            transfer_id: id.into(),
            accepted: error.is_none(),
            resume_offset: offset,
            error: error.map(str::to_owned),
            security_version: 2,
            auth_tag: String::new(),
        };
        value.auth_tag = key.sign(&value.input()?);
        Ok(value)
    }
    pub fn verify(&self, file: &Metadata, offered: u64, key: &Key) -> Result<u64> {
        key.verify(&self.input()?, &self.auth_tag)?;
        file.offset(offered)?;
        if self.transfer_id != file.transfer_id || self.resume_offset > offered {
            return Err(Error::Invalid("resume acknowledgement mismatch"));
        }
        if let Some(error) = &self.error {
            return Err(Error::Declined(error.clone()));
        }
        file.offset(self.resume_offset)?;
        Ok(self.resume_offset)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Approval {
    transfer_id: String,
    metadata_digest: String,
    accepted: bool,
    reason: Option<String>,
    security_version: u32,
    auth_tag: String,
}
impl Approval {
    fn input(&self) -> Result<Vec<u8>> {
        if self.accepted != self.reason.is_none()
            || !matches!(
                self.reason.as_deref(),
                None | Some("denied" | "unavailable")
            )
        {
            return Err(Error::Invalid("approval decision"));
        }
        transcript(
            5,
            self.security_version,
            &[
                ("transfer_id", Some(&self.transfer_id)),
                ("metadata_digest", Some(&self.metadata_digest)),
                ("accepted", Some(if self.accepted { "1" } else { "0" })),
                ("reason", self.reason.as_deref()),
                ("approval_protocol", Some(APPROVAL_PROTOCOL)),
            ],
        )
    }
    fn digest(file: &Metadata) -> Result<String> {
        if file.approval_protocol.as_deref() != Some(APPROVAL_PROTOCOL) {
            return Err(Error::Invalid("approval was not negotiated"));
        }
        Ok(hex::encode(Sha256::digest(file.input()?)))
    }
    pub fn new(file: &Metadata, reason: Option<&str>, key: &Key) -> Result<Self> {
        let mut value = Self {
            transfer_id: file.transfer_id.clone(),
            metadata_digest: Self::digest(file)?,
            accepted: reason.is_none(),
            reason: reason.map(str::to_owned),
            security_version: 2,
            auth_tag: String::new(),
        };
        value.auth_tag = key.sign(&value.input()?);
        Ok(value)
    }
    pub fn verify(&self, file: &Metadata, key: &Key) -> Result<()> {
        key.verify(&self.input()?, &self.auth_tag)?;
        if self.transfer_id != file.transfer_id || self.metadata_digest != Self::digest(file)? {
            return Err(Error::Invalid("approval does not match metadata"));
        }
        if let Some(reason) = &self.reason {
            return Err(Error::Declined(reason.clone()));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Chunk {
    index: u64,
    data: String,
    size: usize,
    nonce: String,
    authentication_tag: String,
}
impl Chunk {
    pub fn seal(index: u64, data: &[u8], key: &Key) -> Result<Self> {
        let encrypted = AesGcmProvider::new()
            .encrypt(&key.0, data, &[])
            .map_err(|_| Error::Invalid("chunk encryption"))?;
        let (cipher, tag) = encrypted.ciphertext.split_at(data.len());
        Ok(Self {
            index,
            data: STANDARD.encode(cipher),
            size: data.len(),
            nonce: STANDARD.encode(encrypted.nonce),
            authentication_tag: STANDARD.encode(tag),
        })
    }
    pub fn open(&self, file: &Metadata, offset: u64, key: &Key) -> Result<Zeroizing<Vec<u8>>> {
        let expected = (file.file_size - offset).min(file.chunk_size as u64);
        if self.index != offset / (file.chunk_size as u64)
            || self.size as u64 != expected
            || expected == 0
        {
            return Err(Error::Invalid("chunk position or length"));
        }
        let decode = |s: &str| {
            STANDARD
                .decode(s)
                .map_err(|_| Error::Invalid("chunk base64"))
        };
        let mut ciphertext = decode(&self.data)?;
        let nonce = decode(&self.nonce)?;
        let tag = decode(&self.authentication_tag)?;
        if tag.len() != 16 || nonce.len() != 12 || ciphertext.is_empty() {
            return Err(Error::Invalid("chunk parameters"));
        }
        ciphertext.extend_from_slice(&tag);
        let clear = Zeroizing::new(
            AesGcmProvider::new()
                .decrypt(&key.0, &EncryptedData { nonce, ciphertext }, &[])
                .map_err(|_| Error::Invalid("chunk authentication"))?,
        );
        if file.compression.is_some() {
            // NSData COMPRESSION_ZLIB carries raw RFC 1951 bytes. Require exact EOF,
            // an exact output size and no trailing payload, even for compressed input.
            use flate2::{Decompress, FlushDecompress, Status};
            let mut decoder = Decompress::new(false);
            let mut result = Zeroizing::new(vec![0; self.size + 1]);
            let status = decoder
                .decompress(&clear, &mut result, FlushDecompress::Finish)
                .map_err(|_| Error::Invalid("compressed chunk"))?;
            if status != Status::StreamEnd
                || decoder.total_in() != clear.len() as u64
                || decoder.total_out() != expected
            {
                return Err(Error::Invalid("compressed chunk size"));
            }
            result.truncate(self.size);
            return Ok(result);
        }
        if clear.len() != self.size {
            return Err(Error::Invalid("decrypted chunk size"));
        }
        Ok(clear)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_development_swift_approval_and_resume_vectors() -> Result<()> {
        let send: Vec<_> = (0..32).collect();
        let receive: Vec<_> = (32..64).collect();
        for (tx, rx) in [(&send, &receive), (&receive, &send)] {
            assert_eq!(
                hex::encode(&*Key::derive(tx, rx, "t")?.0),
                "011b72f8c4e971e2c79b5759831b96681dd70cd8fdf5507676f9fcd392b3746e"
            );
        }
        let key = Key(Zeroizing::new(vec![42; 32]));
        let mut file = Metadata {
            transfer_id: "continuation-1".into(),
            file_name: "校验.bin".into(),
            file_size: 196731,
            file_hash: "a".repeat(64),
            chunk_size: 65536,
            security_version: 2,
            metadata_auth_tag: String::new(),
            sender_device_id: "id:fixture-device".into(),
            compression: None,
            sender_device_name: None,
            sender_platform: None,
            sender_os_version: None,
            sender_model_name: None,
            sender_chip: None,
            approval_protocol: Some(APPROVAL_PROTOCOL.into()),
        };
        file.sign(&key)?;
        assert_eq!(
            file.metadata_auth_tag,
            "Q94sZHkvGYPvh6nII+i9jAKAORJ1mGGJB83buY/2KuQ="
        );
        let mut resume = Resume::new(&file, 131072, &key)?;
        assert_eq!(
            resume.auth_tag,
            "UbDA0/yRFkquMFbHqpf8qhLmFt08QcS+hXFZUrCpVKw="
        );
        let mut ack = Ack::new(&file.transfer_id, 65536, None, &key)?;
        assert_eq!(ack.auth_tag, "hXMUXenTtVG17vbl2Y5Gj6K3KeJH0YfWL0Jz/7RzLuQ=");
        assert_eq!(ack.verify(&file, 131072, &key)?, 65536);
        let denied = Ack::new(&file.transfer_id, 0, Some("resume_state_unavailable"), &key)?;
        assert_eq!(
            denied.auth_tag,
            "olSHDnlotRBM5j6x1PDtQMaqwXU23BG0ae+1aJ28sIw="
        );
        assert!(matches!(
            denied.verify(&file, 131072, &key),
            Err(Error::Declined(_))
        ));
        for bad in [0, 1, 65537, 196608, 196731, 262144] {
            assert!(
                Ack::new(&file.transfer_id, bad, None, &key)?
                    .verify(&file, 131072, &key)
                    .is_err()
            );
        }
        ack.resume_offset = 131072;
        assert!(ack.verify(&file, 131072, &key).is_err());
        resume.sender_device_id = "other".into();
        assert!(resume.verify(&key).is_err());
        let approval = Approval::new(&file, None, &key)?;
        assert_eq!(
            approval.auth_tag,
            "WIvtL0K6wV3sUDWiqHghDVSUUdvKrdeycygB5kJhXlM="
        );
        approval.verify(&file, &key)?;
        file.approval_protocol = None;
        assert!(file.verify(&key).is_err());
        assert!(approval.verify(&file, &key).is_err());
        Ok(())
    }
}
