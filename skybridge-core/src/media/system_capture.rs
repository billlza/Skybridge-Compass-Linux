//! PipeWire sink-monitor capture. This path never substitutes a microphone.
use super::{AudioDeviceError, AudioProfile};
use crossbeam_queue::ArrayQueue;
use pipewire::{self as pw, properties::properties, spa};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{oneshot, watch};

const FRAME_BYTES: usize = 48_000 * 2 * 2 / 50;
const QUEUED_FRAMES: usize = 5;

#[derive(Clone)]
enum Health {
    Starting,
    Running,
    Failed(String),
    Stopped,
}

/// One explicitly enabled output-monitor stream with bounded PCM storage.
pub struct SystemAudioCapture {
    requested: Arc<AtomicBool>,
    frames: Arc<ArrayQueue<[u8; FRAME_BYTES]>>,
    drops: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    health: watch::Receiver<Health>,
    worker: Option<std::thread::JoinHandle<Result<(), String>>>,
}

impl SystemAudioCapture {
    /// Connect to the default output monitor at the exact negotiated format.
    pub async fn open(profile: AudioProfile) -> Result<Self, AudioDeviceError> {
        if profile.sample_rate != 48_000 || profile.channels != 2 || profile.frame_duration_ms != 20
        {
            return Err(failure("unsupported monitor capture profile"));
        }
        let frames = Arc::new(ArrayQueue::new(QUEUED_FRAMES));
        let drops = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (health_tx, health) = watch::channel(Health::Starting);
        let (ready_tx, ready_rx) = oneshot::channel();
        let requested = Arc::new(AtomicBool::new(false));
        let worker_requested = requested.clone();
        let worker_frames = frames.clone();
        let worker_drops = drops.clone();
        let worker_stop = stop.clone();
        let worker = std::thread::Builder::new()
            .name("skybridge-system-audio".into())
            .spawn(move || {
                let result = capture_loop(
                    worker_frames,
                    worker_requested,
                    worker_drops,
                    worker_stop,
                    ready_tx,
                    &health_tx,
                );
                health_tx.send_replace(match &result {
                    Ok(()) => Health::Stopped,
                    Err(error) => Health::Failed(error.clone()),
                });
                result
            })
            .map_err(|error| failure(&format!("monitor worker could not start: {error}")))?;
        let mut capture = Self {
            requested,
            frames,
            drops,
            stop,
            health,
            worker: Some(worker),
        };
        let ready = tokio::time::timeout(Duration::from_secs(6), ready_rx).await;
        let reason = match ready {
            Ok(Ok(Ok(()))) => return Ok(capture),
            Ok(Ok(Err(reason))) => reason,
            Ok(Err(_)) => match capture.health.borrow().clone() {
                Health::Failed(error) => error,
                _ => "monitor worker ended before becoming ready".into(),
            },
            Err(_) => "default output monitor did not become ready".into(),
        };
        let cleanup = capture.close().await;
        Err(failure(&match cleanup {
            Ok(()) => reason,
            Err(error) => format!("{reason}; capture cleanup failed: {error}"),
        }))
    }

    /// Read captured audio, failing explicitly if the native stream stops.
    pub async fn next_frame(&mut self) -> Result<Vec<u8>, AudioDeviceError> {
        // The media worker starts polling only after the desktop acknowledgement.
        self.requested.store(true, Ordering::Release);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            match self.health.borrow().clone() {
                Health::Failed(error) => return Err(failure(&error)),
                Health::Stopped => return Err(failure("system audio capture has stopped")),
                Health::Starting | Health::Running => {}
            }
            if let Some(frame) = self.frames.pop() {
                return Ok(frame.to_vec());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(failure("system audio capture stopped producing frames"));
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Number of whole capture frames discarded under bounded backpressure.
    pub fn dropped_frames(&self) -> u64 {
        self.drops.load(Ordering::Relaxed)
    }

    /// Request native stop and observe the thread's result before releasing it.
    /// A timeout retains the worker so the owner can explicitly retry cleanup.
    pub async fn close(&mut self) -> Result<(), AudioDeviceError> {
        self.stop.store(true, Ordering::Release);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while self
            .worker
            .as_ref()
            .is_some_and(|worker| !worker.is_finished())
        {
            if tokio::time::Instant::now() >= deadline {
                return Err(failure("system audio capture cleanup timed out"));
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| failure("system audio capture worker panicked"))?
                .map_err(|error| failure(&error))?;
        }
        Ok(())
    }
}

impl Drop for SystemAudioCapture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            if worker.is_finished() {
                match worker.join() {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        tracing::error!(%error, "system audio owner dropped after native failure")
                    }
                    Err(_) => tracing::error!("system audio worker panicked before drop"),
                }
            } else {
                tracing::error!(
                    "system audio owner dropped before explicit native cleanup completed"
                );
            }
        }
    }
}

fn failure(message: &str) -> AudioDeviceError {
    AudioDeviceError::Host {
        operation: "PipeWire output monitor",
        message: message.into(),
    }
}

struct CaptureData {
    requested: Arc<AtomicBool>,
    admitting: bool,
    frames: Arc<ArrayQueue<[u8; FRAME_BYTES]>>,
    drops: Arc<AtomicU64>,
    pending: [u8; FRAME_BYTES],
    used: usize,
    format_ready: Arc<AtomicBool>,
    malformed: Arc<AtomicBool>,
}

fn capture_loop(
    frames: Arc<ArrayQueue<[u8; FRAME_BYTES]>>,
    requested: Arc<AtomicBool>,
    drops: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    ready: oneshot::Sender<Result<(), String>>,
    health: &watch::Sender<Health>,
) -> Result<(), String> {
    pw::init();
    let main_loop = pw::main_loop::MainLoopRc::new(None).map_err(|error| error.to_string())?;
    let context =
        pw::context::ContextRc::new(&main_loop, None).map_err(|error| error.to_string())?;
    let core = context
        .connect_rc(None)
        .map_err(|error| error.to_string())?;
    let stream = pw::stream::StreamBox::new(
        &core,
        "SkyBridge system audio",
        properties! {
            *pw::keys::MEDIA_TYPE => "Audio",
            *pw::keys::MEDIA_CATEGORY => "Capture",
            *pw::keys::MEDIA_ROLE => "Screen",
            *pw::keys::STREAM_CAPTURE_SINK => "true",
            *pw::keys::STREAM_MONITOR => "true",
        },
    )
    .map_err(|error| error.to_string())?;
    let format_ready = Arc::new(AtomicBool::new(false));
    let malformed = Arc::new(AtomicBool::new(false));
    let data = CaptureData {
        requested,
        admitting: false,
        frames,
        drops,
        pending: [0; FRAME_BYTES],
        used: 0,
        format_ready: format_ready.clone(),
        malformed: malformed.clone(),
    };
    let _listener = stream
        .add_local_listener_with_user_data(data)
        .param_changed(|_, data, id, param| {
            if id != spa::param::ParamType::Format.as_raw() {
                return;
            }
            data.format_ready.store(false, Ordering::Release);
            let Some(param) = param else {
                return;
            };
            let mut format = spa::param::audio::AudioInfoRaw::new();
            if format.parse(param).is_err()
                || format.format() != spa::param::audio::AudioFormat::S16LE
                || format.rate() != 48_000
                || format.channels() != 2
            {
                data.malformed.store(true, Ordering::Release);
                return;
            }
            data.format_ready.store(true, Ordering::Release);
        })
        .process(|stream, data| {
            if !data.format_ready.load(Ordering::Acquire) {
                return;
            }
            let Some(mut buffer) = stream.dequeue_buffer() else {
                return;
            };
            if !data.admitting {
                // PipeWire can deliver buffers while we are only checking readiness.
                // Do not retain them. Discard the boundary buffer as well because it
                // may straddle the first read request.
                data.admitting = data.requested.load(Ordering::Acquire);
                return;
            }
            let planes = buffer.datas_mut();
            if planes.len() != 1 {
                data.malformed.store(true, Ordering::Release);
                return;
            }
            let plane = &mut planes[0];
            let offset = plane.chunk().offset() as usize;
            let size = plane.chunk().size() as usize;
            let stride = plane.chunk().stride();
            let Some(bytes) = plane.data() else {
                data.malformed.store(true, Ordering::Release);
                return;
            };
            let Some(end) = offset.checked_add(size).filter(|end| *end <= bytes.len()) else {
                data.malformed.store(true, Ordering::Release);
                return;
            };
            if !size.is_multiple_of(4) || !matches!(stride, 0 | 4) {
                data.malformed.store(true, Ordering::Release);
                return;
            }
            let mut source = &bytes[offset..end];
            while !source.is_empty() {
                let count = source.len().min(FRAME_BYTES - data.used);
                data.pending[data.used..data.used + count].copy_from_slice(&source[..count]);
                data.used += count;
                source = &source[count..];
                if data.used == FRAME_BYTES {
                    if data.frames.push(data.pending).is_err() {
                        data.drops.fetch_add(1, Ordering::Relaxed);
                    }
                    data.used = 0;
                }
            }
        })
        .register()
        .map_err(|error| error.to_string())?;
    let mut format = spa::param::audio::AudioInfoRaw::new();
    format.set_format(spa::param::audio::AudioFormat::S16LE);
    format.set_rate(48_000);
    format.set_channels(2);
    let object = spa::pod::Object {
        type_: spa::utils::SpaTypes::ObjectParamFormat.as_raw(),
        id: spa::param::ParamType::EnumFormat.as_raw(),
        properties: format.into(),
    };
    let parameters = spa::pod::serialize::PodSerializer::serialize(
        std::io::Cursor::new(Vec::new()),
        &spa::pod::Value::Object(object),
    )
    .map_err(|error| format!("audio format encoding failed: {error:?}"))?
    .0
    .into_inner();
    let pod = spa::pod::Pod::from_bytes(&parameters)
        .ok_or("audio format did not form a valid SPA pod")?;
    // Dispatch on this owned loop, with no allocations or blocking operations in
    // the process callback. PipeWire performs any graph-side format conversion.
    stream
        .connect(
            spa::utils::Direction::Input,
            None,
            pw::stream::StreamFlags::AUTOCONNECT | pw::stream::StreamFlags::MAP_BUFFERS,
            &mut [pod],
        )
        .map_err(|error| error.to_string())?;
    let mut ready = Some(ready);
    let deadline = Instant::now() + Duration::from_secs(5);
    let result = loop {
        if stop.load(Ordering::Acquire) {
            break Ok(());
        }
        if main_loop
            .loop_()
            .iterate(pw::loop_::Timeout::Finite(Duration::from_millis(20)))
            < 0
        {
            break Err("PipeWire monitor loop failed".into());
        }
        if malformed.load(Ordering::Acquire) {
            break Err("PipeWire monitor returned an invalid audio format or buffer".into());
        }
        match stream.state() {
            pw::stream::StreamState::Error(error) => break Err(error),
            pw::stream::StreamState::Streaming if format_ready.load(Ordering::Acquire) => {
                if let Some(ready) = ready.take() {
                    health.send_replace(Health::Running);
                    let _ = ready.send(Ok(()));
                }
            }
            pw::stream::StreamState::Unconnected if ready.is_none() => {
                break Err("PipeWire monitor disconnected".into());
            }
            _ => {}
        }
        if ready.is_some() && Instant::now() >= deadline {
            break Err("no active output monitor is available".into());
        }
    };
    if let Some(ready) = ready {
        let _ = ready.send(
            result
                .clone()
                .and_then(|()| Err("monitor start was cancelled".into())),
        );
    }
    let disconnect = stream.disconnect().map_err(|error| error.to_string());
    match (result, disconnect) {
        (Ok(()), result) => result,
        (Err(error), Ok(())) => Err(error),
        (Err(error), Err(cleanup)) => Err(format!("{error}; monitor disconnect failed: {cleanup}")),
    }
}
