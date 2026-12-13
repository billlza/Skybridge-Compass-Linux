use serde::{Deserialize, Serialize};

/// Wire messages for cross-network (WebRTC DataChannel) file transfer.
///
/// This mirrors the macOS/iOS `CrossNetworkFileTransferWire.swift` schema:
/// - JSON codable
/// - `chunkData` is base64 in JSON (`Vec<u8>` with serde)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CrossNetworkFileTransferOp {
    /// Announces file metadata before any chunks.
    Metadata,
    /// Confirms that the receiver accepted metadata.
    MetadataAck,
    /// Carries one indexed file chunk.
    Chunk,
    /// Confirms receipt of one or more chunks.
    ChunkAck,
    /// Announces that the sender finished transmitting.
    Complete,
    /// Confirms verified completion at the receiver.
    CompleteAck,
    /// Cancels an in-progress transfer.
    Cancel,
    /// Reports a terminal transfer failure.
    Error,
}

/// Versioned Apple-compatible file-transfer DataChannel envelope.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CrossNetworkFileTransferMessage {
    /// Wire schema version.
    pub version: i32,
    /// Operation represented by this envelope.
    pub op: CrossNetworkFileTransferOp,
    /// Sender-assigned transfer identifier scoped to the authenticated session.
    pub transfer_id: String,

    // Peer info (optional, used for UI/logging)
    /// Optional authenticated sender device identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_device_id: Option<String>,
    /// Optional sender display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_device_name: Option<String>,

    // Metadata
    /// Leaf file name from metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    /// Declared full file size in bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_size: Option<i64>,
    /// Declared raw bytes per chunk.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chunk_size: Option<i32>,
    /// Declared number of chunks.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_chunks: Option<i32>,
    /// Optional MIME type supplied for presentation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,

    // Chunk
    /// Zero-based chunk index.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chunk_index: Option<i32>,
    #[serde(default)]
    #[serde(with = "super::serde_bytes_flex::opt_canonical_base64")]
    /// Canonical base64-decoded chunk bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chunk_data: Option<Vec<u8>>,
    /// SHA-256 of `chunk_data`, encoded as Swift-compatible base64 in JSON.
    #[serde(default)]
    #[serde(with = "super::serde_bytes_flex::opt_canonical_base64")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chunk_sha256: Option<Vec<u8>>,
    #[serde(default)]
    #[serde(with = "super::serde_bytes_flex::opt_canonical_base64")]
    /// Optional authenticated-encryption nonce for the chunk payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<Vec<u8>>,
    /// Uncompressed/raw size in bytes (used for progress/offset; optional for compatibility).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_size: Option<i32>,
    /// Receiver-reported cumulative raw byte count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub received_bytes: Option<i64>,

    /// Negotiated payload-encryption label.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encryption: Option<String>,

    /// Full-file SHA-256 supplied by the sender on completion.
    #[serde(default)]
    #[serde(with = "super::serde_bytes_flex::opt_canonical_base64")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_sha256: Option<Vec<u8>>,

    #[serde(default)]
    #[serde(with = "super::serde_bytes_flex::opt_canonical_base64")]
    /// Optional Merkle root for chunk-set verification.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merkle_root: Option<Vec<u8>>,
    #[serde(default)]
    #[serde(with = "super::serde_bytes_flex::opt_canonical_base64")]
    /// Signature over the Merkle root.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merkle_root_signature: Option<Vec<u8>>,
    /// Protocol signing algorithm used for the Merkle-root signature.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merkle_root_signature_alg: Option<String>,
    /// Chunk indices requested for retransmission.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missing_chunks: Option<Vec<i32>>,
    /// Optional directory/batch transfer identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_id: Option<String>,
    /// Zero-based entry index within a batch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_index: Option<i32>,
    /// Declared number of entries in a batch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_total: Option<i32>,
    /// Sanitized relative path for directory transfers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relative_path: Option<String>,

    // Error/cancel
    /// Human-readable cancel or error detail.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl std::fmt::Debug for CrossNetworkFileTransferMessage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CrossNetworkFileTransferMessage")
            .field("version", &self.version)
            .field("op", &self.op)
            .field("file_size", &self.file_size)
            .field("chunk_size", &self.chunk_size)
            .field("total_chunks", &self.total_chunks)
            .field("chunk_index", &self.chunk_index)
            .field("chunk_data_bytes", &self.chunk_data.as_ref().map(Vec::len))
            .field(
                "chunk_digest_bytes",
                &self.chunk_sha256.as_ref().map(Vec::len),
            )
            .field("nonce_bytes", &self.nonce.as_ref().map(Vec::len))
            .field("raw_size", &self.raw_size)
            .field("received_bytes", &self.received_bytes)
            .field(
                "file_digest_bytes",
                &self.file_sha256.as_ref().map(Vec::len),
            )
            .field(
                "missing_chunk_count",
                &self.missing_chunks.as_ref().map(Vec::len),
            )
            .field("batch_index", &self.batch_index)
            .field("batch_total", &self.batch_total)
            .finish_non_exhaustive()
    }
}

impl CrossNetworkFileTransferMessage {
    /// Creates an envelope with required identifiers and empty optional fields.
    pub fn new(op: CrossNetworkFileTransferOp, transfer_id: String) -> Self {
        Self {
            version: 1,
            op,
            transfer_id,
            sender_device_id: None,
            sender_device_name: None,
            file_name: None,
            file_size: None,
            chunk_size: None,
            total_chunks: None,
            mime_type: None,
            chunk_index: None,
            chunk_data: None,
            chunk_sha256: None,
            nonce: None,
            raw_size: None,
            received_bytes: None,
            encryption: None,
            file_sha256: None,
            merkle_root: None,
            merkle_root_signature: None,
            merkle_root_signature_alg: None,
            missing_chunks: None,
            batch_id: None,
            batch_index: None,
            batch_total: None,
            relative_path: None,
            message: None,
        }
    }
}

/// The exact peer receipt needed before an outbound transaction can advance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileResponseExpectation {
    /// The receiver accepted the selected file metadata.
    Metadata,
    /// The receiver committed an exact chunk and cumulative byte count.
    Chunk {
        /// Zero-based chunk index.
        index: i32,
        /// Cumulative bytes through this chunk.
        received_bytes: i64,
    },
    /// The receiver committed the complete file and verified its digest.
    Complete {
        /// Exact file size.
        size: i64,
        /// Digest of the selected source contents.
        sha256: [u8; 32],
    },
}

/// Outcome of a structurally valid response for the expected transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileReceiptStatus {
    /// The receiver acknowledged the expected operation and its contents.
    Accepted,
    /// The receiver explicitly refused or cancelled this transfer.
    Rejected,
}

impl FileResponseExpectation {
    /// Validate all response fields before reporting progress or completion.
    /// Remote error text is not included in the returned diagnostic.
    pub fn validate(
        &self,
        transfer_id: &str,
        message: &CrossNetworkFileTransferMessage,
    ) -> Result<(), &'static str> {
        match self.classify(transfer_id, message)? {
            FileReceiptStatus::Accepted => Ok(()),
            FileReceiptStatus::Rejected => Err("peer rejected or cancelled the file transfer"),
        }
    }

    /// Distinguish an authenticated refusal from a missing or malformed receipt.
    pub fn classify(
        &self,
        transfer_id: &str,
        message: &CrossNetworkFileTransferMessage,
    ) -> Result<FileReceiptStatus, &'static str> {
        if message.version != 1 || message.transfer_id != transfer_id {
            return Err("file receipt belongs to a different transaction or wire version");
        }
        if message.sender_device_id.is_some()
            || message.sender_device_name.is_some()
            || message.file_name.is_some()
            || message.file_size.is_some()
            || message.chunk_size.is_some()
            || message.total_chunks.is_some()
            || message.mime_type.is_some()
            || message.chunk_data.is_some()
            || message.chunk_sha256.is_some()
            || message.nonce.is_some()
            || message.raw_size.is_some()
            || message.encryption.is_some()
            || message.merkle_root.is_some()
            || message.merkle_root_signature.is_some()
            || message.merkle_root_signature_alg.is_some()
            || message.missing_chunks.is_some()
            || message.batch_id.is_some()
            || message.batch_index.is_some()
            || message.batch_total.is_some()
            || message.relative_path.is_some()
        {
            return Err("file receipt contains fields outside its operation");
        }
        if matches!(
            message.op,
            CrossNetworkFileTransferOp::Error | CrossNetworkFileTransferOp::Cancel
        ) {
            if message.chunk_index.is_some()
                || message.received_bytes.is_some()
                || message.file_sha256.is_some()
            {
                return Err("file rejection contains fields outside its operation");
            }
            return Ok(FileReceiptStatus::Rejected);
        }
        if message.message.is_some() {
            return Err("successful file receipt contains an error field");
        }
        let valid = match self {
            Self::Metadata => {
                message.op == CrossNetworkFileTransferOp::MetadataAck
                    && message.chunk_index.is_none()
                    && message.received_bytes.is_none()
                    && message.file_sha256.is_none()
            }
            Self::Chunk {
                index,
                received_bytes,
            } => {
                *index >= 0
                    && *received_bytes >= 0
                    && message.op == CrossNetworkFileTransferOp::ChunkAck
                    && message.chunk_index == Some(*index)
                    && message.received_bytes == Some(*received_bytes)
                    && message.file_sha256.is_none()
            }
            Self::Complete { size, sha256 } => {
                *size >= 0
                    && message.op == CrossNetworkFileTransferOp::CompleteAck
                    && message.chunk_index.is_none()
                    && message.received_bytes == Some(*size)
                    && message.file_sha256.as_deref() == Some(sha256.as_slice())
            }
        };
        if valid {
            Ok(FileReceiptStatus::Accepted)
        } else {
            Err("file receipt does not confirm the exact pending operation")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_file_fields_are_omitted_and_present_payloads_round_trip() {
        let mut msg =
            CrossNetworkFileTransferMessage::new(CrossNetworkFileTransferOp::Metadata, "t".into());
        msg.file_name = Some("room.bin".into());
        msg.file_size = Some(7);
        msg.chunk_size = Some(64 * 1024);
        msg.total_chunks = Some(1);
        msg.sender_device_id = Some("sender".into());
        let body = serde_json::to_value(&msg).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "version": 1, "op": "metadata", "transferId": "t",
                "fileName": "room.bin", "fileSize": 7, "chunkSize": 65536,
                "totalChunks": 1, "senderDeviceId": "sender",
            })
        );
        let mut ack =
            CrossNetworkFileTransferMessage::new(CrossNetworkFileTransferOp::ChunkAck, "t".into());
        ack.chunk_index = Some(0);
        ack.received_bytes = Some(7);
        assert_eq!(
            serde_json::to_value(&ack).unwrap(),
            serde_json::json!({
                "version":1,"op":"chunkAck","transferId":"t","chunkIndex":0,"receivedBytes":7
            })
        );
        let old = r#"{"version":1,"op":"chunk","transferId":"t","chunkIndex":0,"chunkData":"AQID","fileSha256":null,"nonce":null}"#;
        let received: CrossNetworkFileTransferMessage = serde_json::from_str(old).unwrap();
        assert_eq!(
            serde_json::to_value(received).unwrap(),
            serde_json::json!({
                "version":1,"op":"chunk","transferId":"t","chunkIndex":0,"chunkData":"AQID"
            })
        );
    }

    #[test]
    fn only_a_bound_explicit_rejection_settles_a_missing_final_receipt() {
        let expected = FileResponseExpectation::Complete {
            size: 7,
            sha256: [0; 32],
        };
        let mut error = CrossNetworkFileTransferMessage::new(
            CrossNetworkFileTransferOp::Error,
            "file-1".into(),
        );
        error.message = Some("declined".into());
        assert_eq!(
            expected.classify("file-1", &error),
            Ok(FileReceiptStatus::Rejected)
        );
        assert!(expected.classify("file-2", &error).is_err());
        error.file_sha256 = Some(vec![0; 32]);
        assert!(expected.classify("file-1", &error).is_err());
    }

    #[test]
    fn sender_requires_exact_receipts_before_advancing_or_completing() {
        let id = "file-receipt-test";
        let mut ack =
            CrossNetworkFileTransferMessage::new(CrossNetworkFileTransferOp::ChunkAck, id.into());
        ack.chunk_index = Some(3);
        ack.received_bytes = Some(4096);
        let expected = FileResponseExpectation::Chunk {
            index: 3,
            received_bytes: 4096,
        };
        assert!(expected.validate(id, &ack).is_ok());
        for index in [2, 4, -1] {
            ack.chunk_index = Some(index);
            assert!(expected.validate(id, &ack).is_err());
        }
        ack.chunk_index = Some(3);
        ack.received_bytes = Some(4097);
        assert!(expected.validate(id, &ack).is_err());
        let expected = FileResponseExpectation::Complete {
            size: 4096,
            sha256: [7; 32],
        };
        assert!(expected.validate(id, &ack).is_err());
        ack = CrossNetworkFileTransferMessage::new(
            CrossNetworkFileTransferOp::CompleteAck,
            id.into(),
        );
        ack.received_bytes = Some(4096);
        ack.file_sha256 = Some(vec![7; 32]);
        assert!(expected.validate(id, &ack).is_ok());
        assert!(expected.validate("other-transfer", &ack).is_err());
        ack.file_sha256 = Some(vec![8; 32]);
        assert!(expected.validate(id, &ack).is_err());
        ack.file_sha256 = Some(vec![7; 32]);
        ack.file_name = Some("unexpected".into());
        assert!(expected.validate(id, &ack).is_err());
    }

    #[test]
    fn chunk_data_serializes_as_base64_string() {
        let mut msg = CrossNetworkFileTransferMessage::new(
            CrossNetworkFileTransferOp::Chunk,
            "t".to_string(),
        );
        msg.chunk_index = Some(1);
        msg.chunk_data = Some(vec![0x01, 0x02, 0x03]);
        msg.chunk_sha256 = Some(vec![0x04; 32]);
        let json = serde_json::to_string(&msg).expect("json");
        assert!(json.contains("\"chunkData\":\"AQID\""));
        assert!(json.contains("\"chunkSha256\":\"BAQE"));
    }

    #[test]
    fn file_transfer_debug_reports_bounded_metadata_without_user_content() {
        let mut message = CrossNetworkFileTransferMessage::new(
            CrossNetworkFileTransferOp::Chunk,
            "transfer-capability-sentinel".to_string(),
        );
        message.sender_device_name = Some("sender-name-sentinel".to_string());
        message.file_name = Some("private-file-name-sentinel".to_string());
        message.relative_path = Some("private/path/sentinel".to_string());
        message.message = Some("remote-error-sentinel".to_string());
        message.chunk_index = Some(7);
        message.chunk_data = Some(b"file-chunk-sentinel".to_vec());
        message.chunk_sha256 = Some(vec![0x5a; 32]);

        let debug = format!("{message:?}");
        assert!(debug.contains("chunk_data_bytes: Some(19)"));
        assert!(debug.contains("chunk_digest_bytes: Some(32)"));
        for secret in [
            "transfer-capability-sentinel",
            "sender-name-sentinel",
            "private-file-name-sentinel",
            "private/path/sentinel",
            "remote-error-sentinel",
            "file-chunk-sentinel",
        ] {
            assert!(!debug.contains(secret), "debug output exposed {secret}");
        }
    }

    #[test]
    fn chunk_data_requires_canonical_base64() {
        let array_json =
            r#"{"version":1,"op":"chunk","transferId":"t","chunkIndex":1,"chunkData":[1,2,3]}"#;
        assert!(serde_json::from_str::<CrossNetworkFileTransferMessage>(array_json).is_err());

        let b64_json =
            r#"{"version":1,"op":"chunk","transferId":"t","chunkIndex":1,"chunkData":"AQID"}"#;
        let msg: CrossNetworkFileTransferMessage =
            serde_json::from_str(b64_json).expect("b64 decode");
        assert_eq!(msg.chunk_data.unwrap(), vec![1, 2, 3]);

        let noncanonical_json =
            r#"{"version":1,"op":"chunk","transferId":"t","chunkIndex":1,"chunkData":"AQID\n"}"#;
        assert!(
            serde_json::from_str::<CrossNetworkFileTransferMessage>(noncanonical_json).is_err()
        );
    }

    #[test]
    fn envelope_rejects_unknown_and_duplicate_fields() {
        let unknown = r#"{"version":1,"op":"cancel","transferId":"t","future":true}"#;
        assert!(serde_json::from_str::<CrossNetworkFileTransferMessage>(unknown).is_err());

        let duplicate = r#"{"version":1,"version":1,"op":"cancel","transferId":"t"}"#;
        assert!(serde_json::from_str::<CrossNetworkFileTransferMessage>(duplicate).is_err());
    }

    #[test]
    fn apple_v1_optional_fields_are_part_of_the_schema() {
        let json = r#"{"version":1,"op":"metadata","transferId":"t","nonce":"AQID","encryption":"aes-gcm-256-v1","merkleRoot":"BAUG","merkleRootSignature":"BwgJ","merkleRootSignatureAlg":"hmac-sha256-session-v1","missingChunks":[1,2],"batchId":"b","batchIndex":0,"batchTotal":1,"relativePath":"dir/file"}"#;
        let decoded: CrossNetworkFileTransferMessage =
            serde_json::from_str(json).expect("Apple v1 schema decode");
        assert_eq!(decoded.nonce, Some(vec![1, 2, 3]));
        assert_eq!(decoded.merkle_root, Some(vec![4, 5, 6]));
        assert_eq!(decoded.missing_chunks, Some(vec![1, 2]));
    }

    #[test]
    fn swift_integrity_fields_roundtrip_as_base64() {
        let mut message = CrossNetworkFileTransferMessage::new(
            CrossNetworkFileTransferOp::Complete,
            "00000000-0000-0000-0000-000000000001".to_string(),
        );
        message.file_sha256 = Some(vec![1; 32]);
        let json = serde_json::to_string(&message).unwrap();
        let decoded: CrossNetworkFileTransferMessage = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.file_sha256.unwrap(), vec![1; 32]);
    }
}
