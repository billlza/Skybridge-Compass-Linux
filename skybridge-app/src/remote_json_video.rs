use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use crate::decoder_worker::{DecoderCompletion, spawn_decoder_thread};

use skybridge_core::remote::{
    AutoDecoder, UltraStreamCodec, UltraStreamDecodedFrame, UltraStreamDecoder, UltraStreamFrame,
};
use skybridge_core::webrtc::ScreenDataWire;

use skybridge_core::webrtc::{
    MAX_SCREEN_DIMENSION as MAXIMUM_DIMENSION, MAX_SCREEN_ENCODED_BYTES as MAXIMUM_ENCODED_BYTES,
    MAX_SCREEN_PIXELS as MAXIMUM_PIXEL_COUNT,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ValidatedDimensions {
    width: u16,
    height: u16,
    pixel_count: usize,
    bgra_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RemoteJsonVideoError {
    InvalidDimensions {
        width: i64,
        height: i64,
    },
    DimensionLimitExceeded {
        actual: usize,
        maximum: usize,
    },
    PixelBudgetExceeded {
        actual: usize,
        maximum: usize,
    },
    EncodedPayloadTooLarge {
        actual: usize,
        maximum: usize,
    },
    PayloadLengthMismatch {
        format: &'static str,
        expected: usize,
        actual: usize,
    },
    JpegMetadata(String),
    JpegDecode(String),
    UnsupportedJpegPixelFormat(String),
    DecodedDimensionMismatch {
        expected_width: u16,
        expected_height: u16,
        actual_width: u16,
        actual_height: u16,
    },
    DecoderUnavailable {
        codec: &'static str,
        reason: String,
    },
    DecoderProducedEncodedFrame,
    UnsupportedFormat(String),
    CoreDecode(String),
}

impl fmt::Display for RemoteJsonVideoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDimensions { width, height } => {
                write!(formatter, "invalid frame dimensions {width}x{height}")
            }
            Self::DimensionLimitExceeded { actual, maximum } => write!(
                formatter,
                "frame dimension limit exceeded: actual {actual}, maximum {maximum}"
            ),
            Self::PixelBudgetExceeded { actual, maximum } => write!(
                formatter,
                "frame pixel budget exceeded: actual {actual}, maximum {maximum}"
            ),
            Self::EncodedPayloadTooLarge { actual, maximum } => write!(
                formatter,
                "encoded payload too large: actual {actual} bytes, maximum {maximum} bytes"
            ),
            Self::PayloadLengthMismatch {
                format,
                expected,
                actual,
            } => write!(
                formatter,
                "{format} payload length mismatch: expected {expected} bytes, got {actual}"
            ),
            Self::JpegMetadata(message) => write!(formatter, "invalid JPEG metadata: {message}"),
            Self::JpegDecode(message) => write!(formatter, "JPEG decode failed: {message}"),
            Self::UnsupportedJpegPixelFormat(format) => {
                write!(formatter, "unsupported JPEG pixel format: {format}")
            }
            Self::DecodedDimensionMismatch {
                expected_width,
                expected_height,
                actual_width,
                actual_height,
            } => write!(
                formatter,
                "decoded dimensions mismatch: expected {expected_width}x{expected_height}, got {actual_width}x{actual_height}"
            ),
            Self::DecoderUnavailable { codec, reason } => {
                write!(formatter, "{codec} decoder unavailable: {reason}")
            }
            Self::DecoderProducedEncodedFrame => {
                write!(
                    formatter,
                    "decoder returned encoded data instead of BGRA pixels"
                )
            }
            Self::UnsupportedFormat(format) => {
                write!(formatter, "unsupported remote video format: {format}")
            }
            Self::CoreDecode(message) => write!(formatter, "video decode failed: {message}"),
        }
    }
}

impl std::error::Error for RemoteJsonVideoError {}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct DecodedRemoteFrame {
    pub(crate) width: u16,
    pub(crate) height: u16,
    pub(crate) bgra: Vec<u8>,
}

impl fmt::Debug for DecodedRemoteFrame {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DecodedRemoteFrame")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("bgra_bytes", &self.bgra.len())
            .finish()
    }
}

enum RemoteDecoderState {
    Available(AutoDecoder),
    Unavailable(String),
}

pub(crate) struct RemoteJsonVideoState {
    decoder: RemoteDecoderState,
    sync: SyncFrameGate,
}

type DecodeResult = Result<Option<DecodedRemoteFrame>, RemoteJsonVideoError>;

struct DecodeRequest {
    screen: ScreenDataWire,
    response: oneshot::Sender<DecodeResult>,
}

/// Keeps the cached native decoder on one thread while the router remains Send.
pub(crate) struct RemoteJsonVideoWorker {
    requests: Option<mpsc::Sender<DecodeRequest>>,
    cancel: Arc<AtomicBool>,
    completion: DecoderCompletion,
}

impl RemoteJsonVideoWorker {
    pub(crate) fn new(session_id: &str) -> Result<Self, String> {
        Self::spawn_with(session_id, || {
            let mut state = RemoteJsonVideoState::new();
            move |screen: &ScreenDataWire| state.decode_screen_data(screen)
        })
    }

    fn spawn_with<Factory, Decode>(session_id: &str, factory: Factory) -> Result<Self, String>
    where
        Factory: FnOnce() -> Decode + Send + 'static,
        Decode: FnMut(&ScreenDataWire) -> DecodeResult + 'static,
    {
        // The router awaits each response, so only one owned frame may be queued.
        let (requests, mut receiver) = mpsc::channel::<DecodeRequest>(1);
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let completion = spawn_decoder_thread(
            "skybridge-json-decode",
            format!("WebRTC media decoder {session_id}"),
            move || {
                // Decode need not be Send: construct, use, and drop it here.
                let mut decode = factory();
                while let Some(request) = receiver.blocking_recv() {
                    if worker_cancel.load(Ordering::Acquire) {
                        break;
                    }
                    let result = decode(&request.screen);
                    if request.response.send(result).is_err() {
                        // The exact request owner was cancelled or timed out. Its late
                        // result cannot enter the display queue or another session.
                        break;
                    }
                }
            },
        )?;
        Ok(Self {
            requests: Some(requests),
            cancel,
            completion,
        })
    }

    pub(crate) async fn decode_screen_data(
        &mut self,
        screen: ScreenDataWire,
        deadline: Instant,
    ) -> Result<Option<DecodedRemoteFrame>, String> {
        if Instant::now() >= deadline {
            return Err(
                "remote video decode exceeded the authenticated liveness deadline".to_string(),
            );
        }
        let requests = self
            .requests
            .as_ref()
            .ok_or_else(|| "remote video decoder is stopped".to_string())?;
        let (response, result) = oneshot::channel();
        let decode = async {
            requests
                .send(DecodeRequest { screen, response })
                .await
                .map_err(|_| "remote video decoder input is closed".to_string())?;
            result
                .await
                .map_err(|_| "remote video decoder exited without its result".to_string())?
                .map_err(|error| error.to_string())
        };
        match tokio::time::timeout_at(deadline, decode).await {
            Ok(Err(error)) => Err(error),
            Ok(Ok(frame)) if Instant::now() < deadline => Ok(frame),
            Ok(Ok(_)) | Err(_) => {
                self.request_stop();
                Err("remote video decode exceeded the authenticated liveness deadline".to_string())
            }
        }
    }

    pub(crate) fn request_stop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        drop(self.requests.take());
    }

    pub(crate) async fn shutdown(mut self, deadline: Instant) -> Result<(), String> {
        self.request_stop();
        match tokio::time::timeout_at(deadline, &mut self.completion).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err("remote video decoder reaper exited without a result".to_string()),
            Err(_) => Err(
                "remote video decoder exceeded the router teardown deadline; its native reaper remains active"
                    .to_string(),
            ),
        }
    }
}

impl Drop for RemoteJsonVideoWorker {
    fn drop(&mut self) {
        self.request_stop();
    }
}

/// Tracks whether an inter-frame codec has a decodable reference yet.
///
/// A predictive stream cannot be decoded from the middle: feeding a non-sync
/// frame to a fresh decoder yields macroblock garbage rather than an error, so
/// the receiver has to wait for a sync frame instead. Apple stamps `isSyncFrame`
/// on every frame it emits, which is what makes that wait possible.
#[derive(Debug, Default)]
struct SyncFrameGate {
    /// True once the peer has been observed stamping the flag at all.
    peer_reports_sync_frames: bool,
    /// True while no decodable reference has been established.
    awaiting_sync_frame: bool,
    /// Highest sequence number accepted, for drop accounting.
    last_sequence: Option<u64>,
    /// Frames skipped while waiting for a sync frame.
    skipped_frames: u64,
    /// Gaps observed in the sender's sequence numbering.
    dropped_frames: u64,
}

impl SyncFrameGate {
    fn new() -> Self {
        Self {
            awaiting_sync_frame: true,
            ..Self::default()
        }
    }

    /// Records the sequence number and returns how many frames were skipped.
    fn observe_sequence(&mut self, sequence: Option<u64>) {
        let Some(sequence) = sequence else { return };
        if let Some(previous) = self.last_sequence
            && sequence > previous.saturating_add(1)
        {
            self.dropped_frames += sequence - previous - 1;
        }
        if self
            .last_sequence
            .is_none_or(|previous| sequence > previous)
        {
            self.last_sequence = Some(sequence);
        }
    }

    /// Whether this frame must be skipped because no reference exists yet.
    ///
    /// The gate only engages once the peer has proven it stamps the flag. A peer
    /// that never sets it — an older build, or one that only sends still images —
    /// is never blocked, because blocking it would stall the stream forever.
    fn should_skip(&mut self, is_sync_frame: Option<bool>, predictive_codec: bool) -> bool {
        if let Some(is_sync) = is_sync_frame {
            self.peer_reports_sync_frames = true;
            if is_sync {
                self.awaiting_sync_frame = false;
                return false;
            }
        }
        if !predictive_codec {
            self.awaiting_sync_frame = false;
            return false;
        }
        if !self.peer_reports_sync_frames {
            return false;
        }
        if self.awaiting_sync_frame {
            self.skipped_frames += 1;
            return true;
        }
        false
    }

    /// Requires a fresh sync frame after the decoder lost its reference.
    fn require_sync_frame(&mut self) {
        self.awaiting_sync_frame = true;
    }
}

/// Codecs whose frames may depend on an earlier frame.
fn is_predictive_codec(format: &str) -> bool {
    matches!(format, "h264" | "hevc")
}

impl RemoteJsonVideoState {
    pub(crate) fn new() -> Self {
        let decoder = match AutoDecoder::new() {
            Ok(decoder) => RemoteDecoderState::Available(decoder),
            Err(error) => RemoteDecoderState::Unavailable(error.to_string()),
        };
        Self {
            decoder,
            sync: SyncFrameGate::new(),
        }
    }

    /// Frames skipped while waiting for a decodable reference.
    #[cfg(test)]
    fn skipped_frames(&self) -> u64 {
        self.sync.skipped_frames
    }

    /// Gaps observed in the sender's frame sequence.
    #[cfg(test)]
    fn dropped_frames(&self) -> u64 {
        self.sync.dropped_frames
    }

    pub(crate) fn decode_screen_data(
        &mut self,
        screen: &ScreenDataWire,
    ) -> Result<Option<DecodedRemoteFrame>, RemoteJsonVideoError> {
        self.sync.observe_sequence(screen.sequence_number);
        if self.sync.should_skip(
            screen.is_sync_frame,
            is_predictive_codec(&normalized_format(screen)),
        ) {
            return Ok(None);
        }

        let decoded = match &mut self.decoder {
            RemoteDecoderState::Available(decoder) => {
                decode_screen_data_with_decoder(screen, DecoderAccess::Available(decoder))
            }
            RemoteDecoderState::Unavailable(reason) => {
                decode_screen_data_with_decoder::<AutoDecoder>(
                    screen,
                    DecoderAccess::Unavailable(reason),
                )
            }
        };
        if decoded.is_err() {
            // The decoder's reference is no longer trustworthy; resynchronise
            // rather than rendering whatever the next inter-frame produces.
            self.sync.require_sync_frame();
        }
        decoded
    }
}

enum DecoderAccess<'a, D> {
    Available(&'a mut D),
    Unavailable(&'a str),
}

fn normalized_format(screen: &ScreenDataWire) -> String {
    let raw = screen.format.as_deref().unwrap_or("").trim().to_lowercase();
    if raw.is_empty() && looks_like_jpeg(&screen.image_data) {
        "jpeg".to_string()
    } else {
        raw
    }
}

fn validated_dimensions(
    width: i64,
    height: i64,
) -> Result<ValidatedDimensions, RemoteJsonVideoError> {
    if width <= 0 || height <= 0 {
        return Err(RemoteJsonVideoError::InvalidDimensions { width, height });
    }

    let width = usize::try_from(width)
        .map_err(|_| RemoteJsonVideoError::InvalidDimensions { width, height })?;
    let height = usize::try_from(height).map_err(|_| RemoteJsonVideoError::InvalidDimensions {
        width: width as i64,
        height,
    })?;
    let largest_dimension = width.max(height);
    if largest_dimension > MAXIMUM_DIMENSION {
        return Err(RemoteJsonVideoError::DimensionLimitExceeded {
            actual: largest_dimension,
            maximum: MAXIMUM_DIMENSION,
        });
    }

    let pixel_count =
        width
            .checked_mul(height)
            .ok_or(RemoteJsonVideoError::PixelBudgetExceeded {
                actual: usize::MAX,
                maximum: MAXIMUM_PIXEL_COUNT,
            })?;
    if pixel_count > MAXIMUM_PIXEL_COUNT {
        return Err(RemoteJsonVideoError::PixelBudgetExceeded {
            actual: pixel_count,
            maximum: MAXIMUM_PIXEL_COUNT,
        });
    }
    let bgra_len = pixel_count
        .checked_mul(4)
        .ok_or(RemoteJsonVideoError::PixelBudgetExceeded {
            actual: usize::MAX,
            maximum: MAXIMUM_PIXEL_COUNT,
        })?;

    Ok(ValidatedDimensions {
        width: width as u16,
        height: height as u16,
        pixel_count,
        bgra_len,
    })
}

fn validate_encoded_payload_len(byte_count: usize) -> Result<(), RemoteJsonVideoError> {
    if byte_count > MAXIMUM_ENCODED_BYTES {
        return Err(RemoteJsonVideoError::EncodedPayloadTooLarge {
            actual: byte_count,
            maximum: MAXIMUM_ENCODED_BYTES,
        });
    }
    Ok(())
}

fn looks_like_jpeg(bytes: &[u8]) -> bool {
    bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF
}

fn ensure_dimensions_match(
    expected: ValidatedDimensions,
    actual: ValidatedDimensions,
) -> Result<(), RemoteJsonVideoError> {
    if actual.width != expected.width || actual.height != expected.height {
        return Err(RemoteJsonVideoError::DecodedDimensionMismatch {
            expected_width: expected.width,
            expected_height: expected.height,
            actual_width: actual.width,
            actual_height: actual.height,
        });
    }
    Ok(())
}

fn validate_decoded_bgra(
    expected: ValidatedDimensions,
    width: u16,
    height: u16,
    data: &[u8],
) -> Result<(), RemoteJsonVideoError> {
    let actual = validated_dimensions(i64::from(width), i64::from(height))?;
    ensure_dimensions_match(expected, actual)?;
    if data.len() != actual.bgra_len {
        return Err(RemoteJsonVideoError::PayloadLengthMismatch {
            format: "decoded BGRA",
            expected: actual.bgra_len,
            actual: data.len(),
        });
    }
    Ok(())
}

fn decode_jpeg_to_bgra(
    bytes: &[u8],
    expected: ValidatedDimensions,
) -> Result<DecodedRemoteFrame, RemoteJsonVideoError> {
    use jpeg_decoder::{Decoder, PixelFormat};
    use std::io::Cursor;

    validate_encoded_payload_len(bytes.len())?;

    let mut decoder = Decoder::new(Cursor::new(bytes));
    decoder
        .read_info()
        .map_err(|error| RemoteJsonVideoError::JpegMetadata(error.to_string()))?;
    let metadata = decoder
        .info()
        .ok_or_else(|| RemoteJsonVideoError::JpegMetadata("missing image info".to_string()))?;
    let metadata_dimensions =
        validated_dimensions(i64::from(metadata.width), i64::from(metadata.height))?;
    ensure_dimensions_match(expected, metadata_dimensions)?;

    let source_pixel_bytes = match metadata.pixel_format {
        PixelFormat::RGB24 => 3,
        PixelFormat::L8 => 1,
        other => {
            return Err(RemoteJsonVideoError::UnsupportedJpegPixelFormat(format!(
                "{other:?}"
            )));
        }
    };
    let expected_source_len = metadata_dimensions
        .pixel_count
        .checked_mul(source_pixel_bytes)
        .ok_or(RemoteJsonVideoError::PixelBudgetExceeded {
            actual: usize::MAX,
            maximum: MAXIMUM_PIXEL_COUNT,
        })?;

    let pixels = decoder
        .decode()
        .map_err(|error| RemoteJsonVideoError::JpegDecode(error.to_string()))?;
    let decoded_info = decoder.info().ok_or_else(|| {
        RemoteJsonVideoError::JpegDecode("missing decoded image info".to_string())
    })?;
    let decoded_dimensions = validated_dimensions(
        i64::from(decoded_info.width),
        i64::from(decoded_info.height),
    )?;
    ensure_dimensions_match(metadata_dimensions, decoded_dimensions)?;
    ensure_dimensions_match(expected, decoded_dimensions)?;
    if decoded_info.pixel_format != metadata.pixel_format {
        return Err(RemoteJsonVideoError::JpegDecode(
            "pixel format changed after metadata validation".to_string(),
        ));
    }
    if pixels.len() != expected_source_len {
        return Err(RemoteJsonVideoError::PayloadLengthMismatch {
            format: "decoded JPEG",
            expected: expected_source_len,
            actual: pixels.len(),
        });
    }

    let mut bgra = Vec::with_capacity(decoded_dimensions.bgra_len);
    match decoded_info.pixel_format {
        PixelFormat::RGB24 => {
            for chunk in pixels.as_chunks::<3>().0 {
                bgra.extend_from_slice(&[chunk[2], chunk[1], chunk[0], 0xFF]);
            }
        }
        PixelFormat::L8 => {
            for luminance in pixels {
                bgra.extend_from_slice(&[luminance, luminance, luminance, 0xFF]);
            }
        }
        other => {
            return Err(RemoteJsonVideoError::UnsupportedJpegPixelFormat(format!(
                "{other:?}"
            )));
        }
    }
    if bgra.len() != decoded_dimensions.bgra_len {
        return Err(RemoteJsonVideoError::PayloadLengthMismatch {
            format: "decoded BGRA",
            expected: decoded_dimensions.bgra_len,
            actual: bgra.len(),
        });
    }

    Ok(DecodedRemoteFrame {
        width: decoded_dimensions.width,
        height: decoded_dimensions.height,
        bgra,
    })
}

fn decode_screen_data_with_decoder<D: UltraStreamDecoder>(
    screen: &ScreenDataWire,
    decoder: DecoderAccess<'_, D>,
) -> Result<Option<DecodedRemoteFrame>, RemoteJsonVideoError> {
    if screen.image_data.is_empty() {
        return Ok(None);
    }

    let dimensions = validated_dimensions(i64::from(screen.width), i64::from(screen.height))?;
    let format = normalized_format(screen);

    match format.as_str() {
        "jpeg" | "jpg" | "image/jpeg" => {
            decode_jpeg_to_bgra(&screen.image_data, dimensions).map(Some)
        }
        "bgra" => {
            if screen.image_data.len() != dimensions.bgra_len {
                return Err(RemoteJsonVideoError::PayloadLengthMismatch {
                    format: "BGRA",
                    expected: dimensions.bgra_len,
                    actual: screen.image_data.len(),
                });
            }
            Ok(Some(DecodedRemoteFrame {
                width: dimensions.width,
                height: dimensions.height,
                bgra: screen.image_data.clone(),
            }))
        }
        "h264" | "hevc" => {
            validate_encoded_payload_len(screen.image_data.len())?;
            let (codec, codec_name) = if format == "h264" {
                (UltraStreamCodec::H264, "h264")
            } else {
                (UltraStreamCodec::Hevc, "hevc")
            };
            let decoder = match decoder {
                DecoderAccess::Available(decoder) => decoder,
                DecoderAccess::Unavailable(reason) => {
                    return Err(RemoteJsonVideoError::DecoderUnavailable {
                        codec: codec_name,
                        reason: reason.to_string(),
                    });
                }
            };
            let frame = UltraStreamFrame {
                codec,
                frame_id: 0,
                timestamp_ms: 0,
                width: dimensions.width,
                height: dimensions.height,
                data: screen.image_data.clone(),
            };
            match decoder
                .decode(&frame)
                .map_err(|error| RemoteJsonVideoError::CoreDecode(error.to_string()))?
            {
                UltraStreamDecodedFrame::Bgra {
                    width,
                    height,
                    data,
                } => {
                    validate_decoded_bgra(dimensions, width, height, &data)?;
                    Ok(Some(DecodedRemoteFrame {
                        width,
                        height,
                        bgra: data,
                    }))
                }
                UltraStreamDecodedFrame::Encoded(_) => {
                    Err(RemoteJsonVideoError::DecoderProducedEncodedFrame)
                }
            }
        }
        _ => Err(RemoteJsonVideoError::UnsupportedFormat(format)),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;
    use std::thread;
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn apple_binary_frame_reaches_the_native_decoder_worker() {
        use skybridge_core::webrtc::{
            AppSecurePacketType, DecodedApplicationPayload, decode_application_payload,
        };
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../skybridge-core/tests/fixtures/apple-screen-frame-wire.json"
        ))
        .unwrap();
        let wire_hex = vectors["frames"][1]["hex"].as_str().unwrap();
        let bytes: Vec<u8> = wire_hex
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let DecodedApplicationPayload::Screen(screen) =
            decode_application_payload(AppSecurePacketType::RemoteDesktop, &bytes).unwrap()
        else {
            panic!("Apple binary video must enter the video worker");
        };
        let mut worker = RemoteJsonVideoWorker::new("apple-binary-video").unwrap();
        let frame = worker
            .decode_screen_data(screen, Instant::now() + Duration::from_secs(2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!((frame.width, frame.height), (3, 2));
        assert_eq!(frame.bgra, (0_u8..24).collect::<Vec<_>>());
        worker
            .shutdown(Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
    }

    struct LocalDecoderProbe {
        sequence: Rc<Cell<u8>>,
        events: Arc<Mutex<Vec<(&'static str, thread::ThreadId)>>>,
    }

    impl LocalDecoderProbe {
        fn decode(&mut self) -> DecodedRemoteFrame {
            self.events
                .lock()
                .unwrap()
                .push(("decode", thread::current().id()));
            self.sequence.set(self.sequence.get() + 1);
            DecodedRemoteFrame {
                width: 1,
                height: 1,
                bgra: vec![self.sequence.get(); 4],
            }
        }
    }

    impl Drop for LocalDecoderProbe {
        fn drop(&mut self) {
            self.events
                .lock()
                .unwrap()
                .push(("drop", thread::current().id()));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn worker_keeps_non_send_state_and_its_cache_on_one_native_thread() {
        let owner_thread = thread::current().id();
        let events = Arc::new(Mutex::new(Vec::new()));
        let decoder_events = Arc::clone(&events);
        let mut worker = RemoteJsonVideoWorker::spawn_with("affinity-test", move || {
            decoder_events
                .lock()
                .unwrap()
                .push(("create", thread::current().id()));
            let mut decoder = LocalDecoderProbe {
                sequence: Rc::new(Cell::new(0)),
                events: decoder_events,
            };
            move |_screen: &ScreenDataWire| Ok(Some(decoder.decode()))
        })
        .expect("native worker must start");

        tokio::spawn(async move {
            for expected in [1, 2] {
                let frame = worker
                    .decode_screen_data(
                        screen(1, 1, "bgra", vec![1; 4]),
                        Instant::now() + Duration::from_secs(1),
                    )
                    .await
                    .expect("ordered decode")
                    .expect("decoded frame");
                assert_eq!(frame.bgra, vec![expected; 4]);
            }
            worker
                .shutdown(Instant::now() + Duration::from_secs(1))
                .await
                .expect("actual native thread join");
        })
        .await
        .expect("Send router task must complete");

        let events = events.lock().unwrap();
        assert_eq!(
            events.iter().map(|(event, _)| *event).collect::<Vec<_>>(),
            ["create", "decode", "decode", "drop"]
        );
        assert_ne!(events[0].1, owner_thread);
        assert!(
            events
                .iter()
                .all(|(_, thread_id)| *thread_id == events[0].1)
        );
    }

    #[tokio::test]
    async fn worker_uses_the_original_decoder_and_preserves_validation_errors() {
        let mut worker = RemoteJsonVideoWorker::new("real-decoder-test").unwrap();
        let frame = worker
            .decode_screen_data(
                screen(1, 1, "bgra", vec![1, 2, 3, 255]),
                Instant::now() + Duration::from_secs(1),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            frame,
            DecodedRemoteFrame {
                width: 1,
                height: 1,
                bgra: vec![1, 2, 3, 255],
            }
        );
        let error = worker
            .decode_screen_data(
                screen(0, 1, "bgra", vec![1, 2, 3, 255]),
                Instant::now() + Duration::from_secs(1),
            )
            .await
            .expect_err("invalid dimensions remain rejected");
        assert!(error.contains("invalid frame dimensions 0x1"));
        worker
            .shutdown(Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
    }

    struct ReleaseOnDrop(Arc<AtomicBool>);

    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    struct DecoderDropSignal {
        owner: thread::ThreadId,
        dropped: Option<oneshot::Sender<()>>,
    }

    impl DecoderDropSignal {
        fn assert_owner(&self) {
            assert_eq!(self.owner, thread::current().id());
        }
    }

    impl Drop for DecoderDropSignal {
        fn drop(&mut self) {
            self.assert_owner();
            let _ = self.dropped.take().unwrap().send(());
        }
    }

    fn blocked_worker() -> (
        RemoteJsonVideoWorker,
        oneshot::Receiver<()>,
        oneshot::Receiver<()>,
        ReleaseOnDrop,
    ) {
        let release = ReleaseOnDrop(Arc::new(AtomicBool::new(false)));
        let decoder_release = Arc::clone(&release.0);
        let (started_tx, started_rx) = oneshot::channel();
        let (dropped_tx, dropped_rx) = oneshot::channel();
        let worker = RemoteJsonVideoWorker::spawn_with("blocked-test", move || {
            let state = DecoderDropSignal {
                owner: thread::current().id(),
                dropped: Some(dropped_tx),
            };
            let mut started = Some(started_tx);
            move |_screen: &ScreenDataWire| {
                state.assert_owner();
                started.take().unwrap().send(()).expect("request observer");
                while !decoder_release.load(Ordering::Acquire) {
                    thread::sleep(Duration::from_millis(1));
                }
                Ok(Some(DecodedRemoteFrame {
                    width: 1,
                    height: 1,
                    bgra: vec![7; 4],
                }))
            }
        })
        .unwrap();
        (worker, started_rx, dropped_rx, release)
    }

    #[tokio::test]
    async fn cancelled_router_never_delivers_a_late_decoded_frame() {
        let (mut worker, started, dropped, release) = blocked_worker();
        let delivered = Arc::new(AtomicUsize::new(0));
        let router_delivered = Arc::clone(&delivered);
        let router = tokio::spawn(async move {
            let frame = worker
                .decode_screen_data(
                    screen(1, 1, "bgra", vec![1; 4]),
                    Instant::now() + Duration::from_secs(1),
                )
                .await;
            if frame.is_ok_and(|frame| frame.is_some()) {
                router_delivered.fetch_add(1, Ordering::SeqCst);
            }
            worker
                .shutdown(Instant::now() + Duration::from_secs(1))
                .await
        });
        tokio::time::timeout(Duration::from_secs(1), started)
            .await
            .unwrap()
            .unwrap();
        router.abort();
        assert!(
            router
                .await
                .expect_err("router was cancelled")
                .is_cancelled()
        );
        release.0.store(true, Ordering::Release);
        tokio::time::timeout(Duration::from_secs(1), dropped)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(delivered.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn normal_service_and_session_shutdown_preempt_a_late_decoded_frame() {
        for stop_service in [true, false] {
            let (mut worker, started, dropped, release) = blocked_worker();
            let (service_tx, mut service) = tokio::sync::watch::channel(false);
            let (session_tx, mut session) = tokio::sync::watch::channel(false);
            let (cancelled_tx, cancelled_rx) = oneshot::channel();
            let router = tokio::spawn(async move {
                let result = crate::await_stream_send_or_shutdown(
                    &mut service,
                    &mut session,
                    worker.decode_screen_data(
                        screen(1, 1, "bgra", vec![1; 4]),
                        Instant::now() + Duration::from_secs(1),
                    ),
                )
                .await;
                assert!(
                    result.is_none(),
                    "normal shutdown must discard the pending frame"
                );
                worker.request_stop();
                assert!(worker.requests.is_none());
                cancelled_tx.send(()).expect("shutdown observer");
                worker
                    .shutdown(Instant::now() + Duration::from_secs(1))
                    .await
            });
            tokio::time::timeout(Duration::from_secs(1), started)
                .await
                .unwrap()
                .unwrap();
            if stop_service {
                service_tx.send_replace(true);
            } else {
                session_tx.send_replace(true);
            }
            tokio::time::timeout(Duration::from_secs(1), cancelled_rx)
                .await
                .unwrap()
                .unwrap();
            release.0.store(true, Ordering::Release);
            router
                .await
                .unwrap()
                .expect("shutdown must join the released native worker");
            dropped.await.expect("native decoder state was dropped");
        }
    }

    #[tokio::test]
    async fn decode_and_native_cleanup_respect_their_existing_absolute_deadlines() {
        let (mut worker, started, dropped, release) = blocked_worker();
        let error = {
            let decode = worker.decode_screen_data(
                screen(1, 1, "bgra", vec![1; 4]),
                Instant::now() + Duration::from_secs(1),
            );
            tokio::pin!(decode);
            tokio::select! {
                started = started => started.expect("native decoder reached its real barrier"),
                result = &mut decode => panic!("decode ended before its barrier: {result:?}"),
            }
            decode
                .await
                .expect_err("blocked decode must not extend liveness")
        };
        assert!(error.contains("authenticated liveness deadline"));
        assert!(worker.requests.is_none());
        let error = worker
            .shutdown(Instant::now() + Duration::from_millis(20))
            .await
            .expect_err("blocked native decoder remains an observable cleanup failure");
        assert!(error.contains("router teardown deadline"));
        release.0.store(true, Ordering::Release);
        tokio::time::timeout(Duration::from_secs(1), dropped)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn expired_deadline_rejects_the_frame_before_queueing() {
        let decoded = Arc::new(AtomicUsize::new(0));
        let native_decoded = Arc::clone(&decoded);
        let mut worker = RemoteJsonVideoWorker::spawn_with("expired-test", move || {
            move |_screen: &ScreenDataWire| {
                native_decoded.fetch_add(1, Ordering::SeqCst);
                Ok(None)
            }
        })
        .unwrap();
        let error = worker
            .decode_screen_data(screen(1, 1, "bgra", vec![1; 4]), Instant::now())
            .await
            .expect_err("expired admission cannot submit native work");
        assert!(error.contains("authenticated liveness deadline"));
        worker
            .shutdown(Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(decoded.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn decoder_panic_reaches_the_request_and_the_join_result() {
        let mut worker = RemoteJsonVideoWorker::spawn_with("panic-test", || {
            |_screen: &ScreenDataWire| -> DecodeResult { panic!("intentional video decode panic") }
        })
        .unwrap();
        let error = worker
            .decode_screen_data(
                screen(1, 1, "bgra", vec![1; 4]),
                Instant::now() + Duration::from_secs(1),
            )
            .await
            .expect_err("panic cannot manufacture a frame");
        assert!(error.contains("without its result"));
        let error = worker
            .shutdown(Instant::now() + Duration::from_secs(1))
            .await
            .expect_err("real native thread panic must remain visible");
        assert!(error.contains("WebRTC media decoder panic-test panicked"));
    }

    #[test]
    fn decoded_remote_frame_debug_redacts_pixel_bytes() {
        let sentinel = b"decoded-remote-private-pixels".to_vec();
        let frame = DecodedRemoteFrame {
            width: 1,
            height: 1,
            bgra: sentinel.clone(),
        };

        let rendered = format!("{frame:?}");
        assert!(!rendered.contains(std::str::from_utf8(&sentinel).unwrap()));
        assert!(rendered.contains("bgra_bytes: 29"));
    }

    struct FakeDecoder;

    impl UltraStreamDecoder for FakeDecoder {
        fn decode(
            &mut self,
            frame: &UltraStreamFrame,
        ) -> Result<UltraStreamDecodedFrame, skybridge_core::remote::UltraStreamError> {
            Ok(UltraStreamDecodedFrame::Bgra {
                width: frame.width,
                height: frame.height,
                data: vec![0x7F; frame.width as usize * frame.height as usize * 4],
            })
        }
    }

    struct WrongDimensionsDecoder;

    impl UltraStreamDecoder for WrongDimensionsDecoder {
        fn decode(
            &mut self,
            _frame: &UltraStreamFrame,
        ) -> Result<UltraStreamDecodedFrame, skybridge_core::remote::UltraStreamError> {
            Ok(UltraStreamDecodedFrame::Bgra {
                width: 1,
                height: 1,
                data: vec![0; 4],
            })
        }
    }

    struct WrongLengthDecoder;

    impl UltraStreamDecoder for WrongLengthDecoder {
        fn decode(
            &mut self,
            frame: &UltraStreamFrame,
        ) -> Result<UltraStreamDecodedFrame, skybridge_core::remote::UltraStreamError> {
            Ok(UltraStreamDecodedFrame::Bgra {
                width: frame.width,
                height: frame.height,
                data: vec![0; 3],
            })
        }
    }

    fn apple_screen(
        format: &str,
        image_data: Vec<u8>,
        is_sync_frame: Option<bool>,
        sequence_number: Option<u64>,
    ) -> ScreenDataWire {
        ScreenDataWire {
            width: 4,
            height: 2,
            image_data,
            timestamp: 0.0,
            format: Some(format.to_string()),
            is_sync_frame,
            sequence_number,
        }
    }

    #[test]
    fn a_predictive_stream_waits_for_its_first_sync_frame() {
        let mut gate = SyncFrameGate::new();

        // The peer stamps the flag, and the first frames are inter-frames.
        assert!(gate.should_skip(Some(false), true));
        assert!(gate.should_skip(Some(false), true));
        // The sync frame opens the gate, and everything after it flows.
        assert!(!gate.should_skip(Some(true), true));
        assert!(!gate.should_skip(Some(false), true));
        assert_eq!(gate.skipped_frames, 2);
    }

    #[test]
    fn a_peer_that_never_stamps_the_flag_is_never_blocked() {
        let mut gate = SyncFrameGate::new();
        for _ in 0..5 {
            assert!(
                !gate.should_skip(None, true),
                "a silent peer must not be stalled forever"
            );
        }
        assert_eq!(gate.skipped_frames, 0);
    }

    #[test]
    fn still_image_formats_are_never_gated() {
        let mut gate = SyncFrameGate::new();
        assert!(!gate.should_skip(Some(false), false));
        assert_eq!(gate.skipped_frames, 0);
    }

    #[test]
    fn a_lost_reference_resynchronises_on_the_next_sync_frame() {
        let mut gate = SyncFrameGate::new();
        assert!(!gate.should_skip(Some(true), true));
        assert!(!gate.should_skip(Some(false), true));

        gate.require_sync_frame();
        assert!(gate.should_skip(Some(false), true));
        assert!(!gate.should_skip(Some(true), true));
    }

    #[test]
    fn sequence_gaps_are_counted_and_reordering_does_not_rewind() {
        let mut gate = SyncFrameGate::new();
        gate.observe_sequence(Some(10));
        gate.observe_sequence(Some(11));
        assert_eq!(gate.dropped_frames, 0);

        // 12 and 13 never arrived.
        gate.observe_sequence(Some(14));
        assert_eq!(gate.dropped_frames, 2);
        assert_eq!(gate.last_sequence, Some(14));

        // A late arrival must not rewind the high-water mark or count again.
        gate.observe_sequence(Some(12));
        assert_eq!(gate.dropped_frames, 2);
        assert_eq!(gate.last_sequence, Some(14));

        // A peer that sends no sequence numbers contributes nothing.
        gate.observe_sequence(None);
        assert_eq!(gate.dropped_frames, 2);
    }

    #[test]
    fn predictive_codecs_are_recognized_by_name() {
        assert!(is_predictive_codec("h264"));
        assert!(is_predictive_codec("hevc"));
        assert!(!is_predictive_codec("jpeg"));
        assert!(!is_predictive_codec("bgra"));
        assert!(!is_predictive_codec(""));
    }

    #[test]
    fn the_state_skips_inter_frames_before_touching_the_decoder() {
        let mut state = RemoteJsonVideoState::new();
        let inter = apple_screen("h264", vec![0, 0, 0, 1, 0x41], Some(false), Some(1));

        // Skipped frames must not surface as decode errors, even on a host with
        // no H.264 decoder at all.
        assert!(matches!(state.decode_screen_data(&inter), Ok(None)));
        assert_eq!(state.skipped_frames(), 1);
        assert_eq!(state.dropped_frames(), 0);
    }

    #[test]
    fn the_state_counts_sender_gaps_even_while_gated() {
        let mut state = RemoteJsonVideoState::new();
        for sequence in [1u64, 2, 6] {
            let frame = apple_screen("h264", vec![0, 0, 0, 1, 0x41], Some(false), Some(sequence));
            assert!(matches!(state.decode_screen_data(&frame), Ok(None)));
        }
        assert_eq!(state.skipped_frames(), 3);
        assert_eq!(state.dropped_frames(), 3);
    }

    #[test]
    fn still_images_decode_without_a_sync_frame() {
        let mut state = RemoteJsonVideoState::new();
        let jpeg = tiny_grayscale_jpeg();
        let frame = ScreenDataWire {
            width: 1,
            height: 1,
            image_data: jpeg,
            timestamp: 0.0,
            format: Some("jpeg".to_string()),
            is_sync_frame: Some(false),
            sequence_number: Some(1),
        };
        assert!(matches!(state.decode_screen_data(&frame), Ok(Some(_))));
        assert_eq!(state.skipped_frames(), 0);
    }

    fn screen(width: i32, height: i32, format: &str, image_data: Vec<u8>) -> ScreenDataWire {
        ScreenDataWire {
            width,
            height,
            image_data,
            timestamp: 0.0,
            format: Some(format.to_string()),
            is_sync_frame: None,
            sequence_number: None,
        }
    }

    fn tiny_grayscale_jpeg() -> Vec<u8> {
        const JPEG_HEX: &str = concat!(
            "ffd8ffe000104a46494600010100000100010000",
            "ffdb004300ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffc0000b080001000101011100",
            "ffc40014000100000000000000000000000000000003",
            "ffc40014100100000000000000000000000000000000",
            "ffda0008010100003f0037ffd9"
        );
        JPEG_HEX
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let pair = std::str::from_utf8(pair).expect("ASCII hex");
                u8::from_str_radix(pair, 16).expect("valid hex byte")
            })
            .collect()
    }

    #[test]
    fn published_pixel_boundaries_are_exact() {
        let landscape = validated_dimensions(5_120, 2_880).expect("published 5K landscape");
        let portrait = validated_dimensions(2_880, 5_120).expect("published 5K portrait");
        assert_eq!(landscape.bgra_len, MAXIMUM_PIXEL_COUNT * 4);
        assert_eq!(portrait.bgra_len, landscape.bgra_len);

        assert!(matches!(
            validated_dimensions(5_121, 1),
            Err(RemoteJsonVideoError::DimensionLimitExceeded { .. })
        ));
        assert!(matches!(
            validated_dimensions(4_000, 4_000),
            Err(RemoteJsonVideoError::PixelBudgetExceeded { .. })
        ));
        assert!(matches!(
            validated_dimensions(0, 1),
            Err(RemoteJsonVideoError::InvalidDimensions { .. })
        ));
    }

    #[test]
    fn bgra_payload_requires_exact_validated_length() {
        let valid = screen(2, 1, "bgra", vec![1, 2, 3, 4, 5, 6, 7, 8]);
        let frame = decode_screen_data_with_decoder::<FakeDecoder>(
            &valid,
            DecoderAccess::Unavailable("not needed"),
        )
        .expect("decode ok")
        .expect("frame");
        assert_eq!(frame.bgra, valid.image_data);

        let truncated = screen(2, 2, "bgra", vec![0; 15]);
        assert!(matches!(
            decode_screen_data_with_decoder::<FakeDecoder>(
                &truncated,
                DecoderAccess::Unavailable("not needed")
            ),
            Err(RemoteJsonVideoError::PayloadLengthMismatch { .. })
        ));
    }

    #[test]
    fn h264_output_must_match_wire_dimensions_and_bgra_length() {
        let input = screen(4, 2, "h264", vec![0, 0, 0, 1, 0x65]);
        let mut decoder = FakeDecoder;
        let frame = decode_screen_data_with_decoder(&input, DecoderAccess::Available(&mut decoder))
            .expect("decode ok")
            .expect("frame");
        assert_eq!((frame.width, frame.height, frame.bgra.len()), (4, 2, 32));

        let mut wrong_dimensions = WrongDimensionsDecoder;
        assert!(matches!(
            decode_screen_data_with_decoder(
                &input,
                DecoderAccess::Available(&mut wrong_dimensions)
            ),
            Err(RemoteJsonVideoError::DecodedDimensionMismatch { .. })
        ));

        let mut wrong_length = WrongLengthDecoder;
        assert!(matches!(
            decode_screen_data_with_decoder(&input, DecoderAccess::Available(&mut wrong_length)),
            Err(RemoteJsonVideoError::PayloadLengthMismatch { .. })
        ));
    }

    #[test]
    fn h264_reports_decoder_unavailability() {
        let input = screen(4, 2, "h264", vec![0, 0, 0, 1, 0x65]);
        assert!(matches!(
            decode_screen_data_with_decoder::<FakeDecoder>(
                &input,
                DecoderAccess::Unavailable("feature disabled")
            ),
            Err(RemoteJsonVideoError::DecoderUnavailable { codec: "h264", .. })
        ));
    }

    #[test]
    fn jpeg_metadata_is_validated_before_decode_and_must_match_wire() {
        let jpeg = tiny_grayscale_jpeg();
        let valid = screen(1, 1, "jpeg", jpeg.clone());
        let frame = decode_screen_data_with_decoder::<FakeDecoder>(
            &valid,
            DecoderAccess::Unavailable("not needed"),
        )
        .expect("decode ok")
        .expect("frame");
        assert_eq!((frame.width, frame.height, frame.bgra.len()), (1, 1, 4));

        let wire_mismatch = screen(2, 1, "jpeg", jpeg.clone());
        assert!(matches!(
            decode_screen_data_with_decoder::<FakeDecoder>(
                &wire_mismatch,
                DecoderAccess::Unavailable("not needed")
            ),
            Err(RemoteJsonVideoError::DecodedDimensionMismatch { .. })
        ));

        let mut oversized_metadata = jpeg;
        let sof = oversized_metadata
            .windows(2)
            .position(|window| window == [0xff, 0xc0])
            .expect("SOF marker");
        oversized_metadata[sof + 7..sof + 9].copy_from_slice(&5_121u16.to_be_bytes());
        let oversized = screen(1, 1, "jpeg", oversized_metadata);
        assert!(matches!(
            decode_screen_data_with_decoder::<FakeDecoder>(
                &oversized,
                DecoderAccess::Unavailable("not needed")
            ),
            Err(RemoteJsonVideoError::DimensionLimitExceeded { .. })
        ));
    }

    #[test]
    fn encoded_payload_budget_and_unknown_format_fail_closed() {
        assert!(validate_encoded_payload_len(MAXIMUM_ENCODED_BYTES).is_ok());
        assert!(matches!(
            validate_encoded_payload_len(MAXIMUM_ENCODED_BYTES + 1),
            Err(RemoteJsonVideoError::EncodedPayloadTooLarge { .. })
        ));

        let oversized_jpeg = screen(1, 1, "jpeg", vec![0; MAXIMUM_ENCODED_BYTES + 1]);
        assert!(matches!(
            decode_screen_data_with_decoder::<FakeDecoder>(
                &oversized_jpeg,
                DecoderAccess::Unavailable("not needed")
            ),
            Err(RemoteJsonVideoError::EncodedPayloadTooLarge { .. })
        ));

        let unknown = screen(1, 1, "opaque", vec![1, 2, 3, 4]);
        assert!(matches!(
            decode_screen_data_with_decoder::<FakeDecoder>(
                &unknown,
                DecoderAccess::Unavailable("not needed")
            ),
            Err(RemoteJsonVideoError::UnsupportedFormat(format)) if format == "opaque"
        ));

        let jpeg_with_unknown_format = screen(1, 1, "opaque", tiny_grayscale_jpeg());
        assert!(matches!(
            decode_screen_data_with_decoder::<FakeDecoder>(
                &jpeg_with_unknown_format,
                DecoderAccess::Unavailable("not needed")
            ),
            Err(RemoteJsonVideoError::UnsupportedFormat(format)) if format == "opaque"
        ));
    }
}
