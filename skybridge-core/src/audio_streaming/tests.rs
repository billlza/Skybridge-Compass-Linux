use super::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

const PCM_FIXTURE: &str = include_str!("fixtures/audio-streaming-v1-vectors.json");
const OPUS_FIXTURE: &str = include_str!("fixtures/audio-opus-v1-vectors.json");

fn bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn message(body: AudioBody) -> AudioMessage {
    AudioMessage {
        stream_id: Uuid::parse_str("00112233-4455-6677-8899-aabbccddeeff").unwrap(),
        body,
    }
}

// Compare typed decoded values to the independent Android/Apple corpus, as well
// as comparing encoded bytes. A mutually incorrect encoder/decoder cannot pass
// solely by round-tripping its own output.
fn fields(body: &AudioBody) -> Value {
    match body {
        AudioBody::FileOffer {
            transfer_id,
            length,
            sha256,
        } => json!({
            "transferId": transfer_id.to_string(), "length": length.to_string(), "sha256Hex": hex(sha256)
        }),
        AudioBody::CaptureOffer(format) | AudioBody::OutputReady(format) => json!({
            "sampleRate": format.sample_rate_hz(), "channels": format.channels(),
            "encoding": format.encoding() as u8, "validBits": format.valid_bits(),
            "waveChannelMask": format.wave_channel_mask()
        }),
        AudioBody::Accept {
            receive_window_bytes,
        } => json!({"receiveWindowBytes": receive_window_bytes}),
        AudioBody::PcmData { byte_offset, bytes } => {
            json!({"byteOffset": byte_offset.to_string(), "dataHex": hex(bytes)})
        }
        AudioBody::Credit { retired_bytes } => json!({"retiredBytes": retired_bytes.to_string()}),
        AudioBody::End {
            total_bytes,
            sha256,
        }
        | AudioBody::ContentVerified {
            total_bytes,
            sha256,
        } => json!({
            "totalBytes": total_bytes.to_string(), "sha256Hex": hex(sha256)
        }),
        AudioBody::PlaybackComplete {
            source_frames,
            trailing_padding_frames,
        } => json!({
            "sourceFrames": source_frames.to_string(), "trailingPaddingFrames": trailing_padding_frames
        }),
        AudioBody::Stop(reason) => json!({"reason": *reason as u16}),
        AudioBody::OpusOffer { source, format } => json!({
            "source": *source as u8, "channels": format.channels(), "bitrate": format.bitrate()
        }),
        AudioBody::OpusConfiguration { pre_skip_frames } => {
            json!({"preSkipFrames": pre_skip_frames})
        }
        AudioBody::OpusData { sequence, bytes } => {
            json!({"sequence": sequence.to_string(), "dataHex": hex(bytes)})
        }
        AudioBody::OpusEnd {
            source_frames,
            packet_count,
            total_encoded_bytes,
            sha256,
        } => json!({
            "sourceFrames": source_frames.to_string(), "packetCount": packet_count.to_string(),
            "totalEncodedBytes": total_encoded_bytes.to_string(), "sha256Hex": hex(sha256)
        }),
        AudioBody::OpusOutputReady => json!({}),
        AudioBody::BluetoothRoute(_)
        | AudioBody::UsbFileRoute { .. }
        | AudioBody::BufferedOpusFileOffer(_) => {
            panic!("extension opcodes are checked separately, not present in the captured corpus")
        }
    }
}

fn check_corpus(text: &str, count: usize) {
    let corpus: Value = serde_json::from_str(text).unwrap();
    assert_eq!(corpus["version"], 1);
    assert_eq!(corpus["maximumMessageBytes"], MAX_MESSAGE_BYTES);
    let id = Uuid::parse_str(corpus["streamId"].as_str().unwrap()).unwrap();
    let vectors = corpus["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), count);
    for vector in vectors {
        let raw = bytes(vector["hex"].as_str().unwrap());
        let decoded = AudioMessage::decode(&raw)
            .unwrap_or_else(|error| panic!("{}: {error}", vector["name"]));
        assert_eq!(decoded.stream_id, id, "{}", vector["name"]);
        assert_eq!(
            u64::from(decoded.body.opcode()),
            vector["opcode"].as_u64().unwrap()
        );
        assert_eq!(
            fields(&decoded.body),
            vector["expected"],
            "{}",
            vector["name"]
        );
        assert_eq!(decoded.encode().unwrap(), raw, "{}", vector["name"]);
    }
}

#[test]
fn original_format_corpus_matches_typed_values_and_exact_bytes() {
    check_corpus(PCM_FIXTURE, 31);
}

#[test]
fn opus_corpus_matches_typed_values_and_exact_bytes() {
    check_corpus(OPUS_FIXTURE, 21);
}

#[test]
fn corpus_matches_recorded_source_digests() {
    let provenance: Value = serde_json::from_str(include_str!("fixtures/provenance.json")).unwrap();
    let records = provenance["fixtures"].as_array().unwrap();
    assert_eq!(records.len(), 2);
    for (record, (name, content)) in records.iter().zip([
        ("audio-streaming-v1-vectors.json", PCM_FIXTURE),
        ("audio-opus-v1-vectors.json", OPUS_FIXTURE),
    ]) {
        assert_eq!(record["file"], name);
        assert_eq!(record["sha256"], hex(&Sha256::digest(content.as_bytes())));
    }
}

#[test]
fn every_truncated_or_appended_capture_fails() {
    for text in [PCM_FIXTURE, OPUS_FIXTURE] {
        let corpus: Value = serde_json::from_str(text).unwrap();
        for vector in corpus["vectors"].as_array().unwrap() {
            let raw = bytes(vector["hex"].as_str().unwrap());
            for length in 0..raw.len() {
                assert!(
                    AudioMessage::decode(&raw[..length]).is_err(),
                    "{} at {length}",
                    vector["name"]
                );
            }
            let mut appended = raw;
            appended.push(0);
            assert_eq!(
                AudioMessage::decode(&appended),
                Err(AudioWireError::Malformed)
            );
        }
    }
}

#[test]
fn invalid_header_version_opcode_identifier_and_length_fail_explicitly() {
    let valid = message(AudioBody::OpusOutputReady).encode().unwrap();
    for (offset, value, error) in [
        (0, 0, AudioWireError::Malformed),
        (4, 2, AudioWireError::UnsupportedVersion(2)),
        (5, 255, AudioWireError::UnknownOpcode(255)),
        (6, 1, AudioWireError::Malformed),
        (7, 1, AudioWireError::Malformed),
        (27, 1, AudioWireError::Malformed),
    ] {
        let mut changed = valid.clone();
        changed[offset] = value;
        assert_eq!(AudioMessage::decode(&changed), Err(error));
    }
    let mut zero_id = valid;
    zero_id[8..24].fill(0);
    assert_eq!(
        AudioMessage::decode(&zero_id),
        Err(AudioWireError::InvalidIdentifier)
    );
    assert_eq!(
        AudioMessage {
            stream_id: Uuid::nil(),
            body: AudioBody::OpusOutputReady
        }
        .encode(),
        Err(AudioWireError::InvalidIdentifier)
    );
}

#[test]
fn formats_preserve_valid_bits_container_and_unknown_channel_layout() {
    let packed = PcmFormat::new(44_100, 2, PcmEncoding::Signed24, 24, Some(3)).unwrap();
    let padded = PcmFormat::new(44_100, 2, PcmEncoding::Signed32, 24, Some(3)).unwrap();
    assert_eq!(
        (packed.bytes_per_frame(), packed.bytes_per_second()),
        (6, 264_600)
    );
    assert_eq!(
        (padded.bytes_per_frame(), padded.bytes_per_second()),
        (8, 352_800)
    );
    assert_ne!(packed, padded);
    let unknown = PcmFormat::new(48_000, 2, PcmEncoding::Float32, 32, None).unwrap();
    let direct = PcmFormat::new(48_000, 2, PcmEncoding::Float32, 32, Some(0)).unwrap();
    assert_ne!(
        message(AudioBody::CaptureOffer(unknown)).encode().unwrap(),
        message(AudioBody::CaptureOffer(direct)).encode().unwrap()
    );
    for (rate, channels, encoding, bits) in [
        (0, 2, PcmEncoding::Signed16, 16),
        (48_000, 0, PcmEncoding::Signed16, 16),
        (48_000, 2, PcmEncoding::Signed24, 0),
        (48_000, 2, PcmEncoding::Signed24, 25),
        (48_000, 2, PcmEncoding::Float32, 24),
        (u32::MAX, 2, PcmEncoding::Signed16, 16),
        (48_000, u16::MAX, PcmEncoding::Signed64, 64),
    ] {
        assert_eq!(
            PcmFormat::new(rate, channels, encoding, bits, None),
            Err(AudioWireError::InvalidFormat)
        );
    }
}

#[test]
fn ranges_and_signed_counter_overflows_cannot_be_encoded() {
    for body in [
        AudioBody::FileOffer {
            transfer_id: Uuid::from_u128(1),
            length: 0,
            sha256: [0; 32],
        },
        AudioBody::FileOffer {
            transfer_id: Uuid::from_u128(1),
            length: MAX_FILE_BYTES + 1,
            sha256: [0; 32],
        },
        AudioBody::Accept {
            receive_window_bytes: MAX_RECEIVE_WINDOW_BYTES + 1,
        },
        AudioBody::PcmData {
            byte_offset: i64::MAX as u64,
            bytes: vec![1],
        },
        AudioBody::PcmData {
            byte_offset: 0,
            bytes: vec![],
        },
        AudioBody::Credit {
            retired_bytes: u64::MAX,
        },
        AudioBody::PlaybackComplete {
            source_frames: i64::MAX as u64,
            trailing_padding_frames: 1,
        },
        AudioBody::OpusConfiguration {
            pre_skip_frames: 3841,
        },
        AudioBody::OpusData {
            sequence: MAX_OPUS_PACKET_COUNT,
            bytes: vec![0; 320],
        },
        AudioBody::OpusData {
            sequence: 0,
            bytes: vec![0; 319],
        },
        AudioBody::OpusEnd {
            source_frames: 960,
            packet_count: 2,
            total_encoded_bytes: 641,
            sha256: [0; 32],
        },
        AudioBody::UsbFileRoute { port: 0 },
    ] {
        assert_eq!(message(body).encode(), Err(AudioWireError::InvalidRange));
    }
}

#[test]
fn carrier_limit_cannot_widen_the_contract() {
    let offer = message(AudioBody::Accept {
        receive_window_bytes: 0,
    });
    let raw = offer.encode().unwrap();
    for limit in [HEADER_BYTES - 1, MAX_MESSAGE_BYTES + 1] {
        assert_eq!(
            offer.encode_with_limit(limit),
            Err(AudioWireError::InvalidRange)
        );
        assert_eq!(
            AudioMessage::decode_with_limit(&raw, limit),
            Err(AudioWireError::InvalidRange)
        );
    }
    assert_eq!(
        offer.encode_with_limit(raw.len() - 1),
        Err(AudioWireError::Oversized)
    );
    assert_eq!(
        AudioMessage::decode_with_limit(&raw, raw.len() - 1),
        Err(AudioWireError::Oversized)
    );
    let max_pcm = message(AudioBody::PcmData {
        byte_offset: 0,
        bytes: vec![0x81; MAX_PCM_PAYLOAD_BYTES],
    });
    assert_eq!(max_pcm.encode().unwrap().len(), MAX_MESSAGE_BYTES);
}

#[test]
fn bluetooth_and_usb_routes_keep_the_exact_publication_and_port() {
    let service = Uuid::from_u128(1);
    let publication = Uuid::from_u128(2);
    for psm in [1, 255] {
        let route = BluetoothRoute::new(service, publication, psm).unwrap();
        assert_eq!(
            (route.service_id(), route.publication_id(), route.psm()),
            (service, publication, psm)
        );
        let original = message(AudioBody::BluetoothRoute(route));
        assert_eq!(
            AudioMessage::decode(&original.encode().unwrap()).unwrap(),
            original
        );
    }
    for psm in [0, 256] {
        assert_eq!(
            BluetoothRoute::new(service, publication, psm),
            Err(AudioWireError::InvalidRange)
        );
    }
    assert_eq!(
        BluetoothRoute::new(Uuid::nil(), publication, 1),
        Err(AudioWireError::InvalidIdentifier)
    );
    let route = message(AudioBody::UsbFileRoute { port: 443 });
    assert_eq!(
        hex(&route.encode().unwrap()),
        "534241550111000000112233445566778899aabbccddeeff0000000401bb0000"
    );
}

#[test]
fn buffered_file_offer_is_not_the_live_capture_policy() {
    let format = OpusFormat::new(2, 192_000).unwrap();
    let buffered = message(AudioBody::BufferedOpusFileOffer(format));
    assert_eq!(
        hex(&buffered.encode().unwrap()),
        "534241550112000000112233445566778899aabbccddeeff00000010010102000000bb8003c000000002ee00"
    );
    assert_eq!(
        buffered.body.opus_parameters(),
        Some((
            OpusSource::OriginalFile,
            format,
            OpusBuffering::BufferedFile
        ))
    );
    assert_eq!(OpusBuffering::BufferedFile.minimum_prefill_frames(), 46_080);
    assert_eq!(OpusBuffering::BufferedFile.capacity_frames(), 61_440);
    assert_eq!(OpusBuffering::Legacy.minimum_prefill_frames(), 9_600);
    assert_eq!(OpusBuffering::Legacy.capacity_frames(), 15_360);
    let mut wrong_source = buffered.encode().unwrap();
    wrong_source[HEADER_BYTES + 1] = OpusSource::SystemCapture as u8;
    assert!(AudioMessage::decode(&wrong_source).is_err());
    assert!(OpusFormat::new(3, 192_000).is_err());
    assert!(OpusFormat::new(2, 64_000).is_err());
}
