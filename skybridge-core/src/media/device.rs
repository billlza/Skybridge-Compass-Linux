//! Capture and playback devices for the realtime audio path.
//!
//! The device layer is deliberately thin: it turns the host audio API into a
//! stream of profile-sized interleaved 16-bit PCM frames and back again, and
//! does nothing else. Everything that matters for interoperability — framing,
//! sealing, sequencing, concealment — lives above it in [`super::session`].
//!
//! On Ubuntu the backend resolves through ALSA, which PipeWire provides on every
//! supported release, so no PipeWire-specific code is required to reach the
//! default input and output. Building on Ubuntu therefore needs `libasound2-dev`.
//!
//! Two rules govern the realtime callbacks:
//!
//! - they never block, so a stalled consumer drops audio instead of glitching
//!   the device thread;
//! - they never resample. A device that cannot run at the negotiated rate is
//!   reported as an explicit error rather than silently producing pitch-shifted
//!   audio that the peer would hear as a fault in the codec.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{SampleFormat, StreamConfig};
use crossbeam_queue::ArrayQueue;
use parking_lot::Mutex;
use thiserror::Error;
use tokio::sync::mpsc;

use super::profile::AudioProfile;

/// Frames buffered between the capture callback and the encoder.
///
/// Two hundred 20 ms frames is four seconds, which absorbs a long scheduler
/// stall while still bounding memory at roughly 750 KiB.
const CAPTURE_QUEUE_FRAMES: usize = 200;

/// Interleaved samples buffered ahead of the playback callback.
const PLAYBACK_QUEUE_FRAMES: usize = 4_800; // 100 ms of stereo at 48 kHz.

/// Failures raised by the device layer.
#[derive(Debug, Error)]
pub enum AudioDeviceError {
    /// The host exposes no default device for this direction.
    #[error("no default audio {direction} device")]
    NoDefaultDevice {
        /// `input` or `output`.
        direction: &'static str,
    },

    /// The device cannot run at the negotiated sample rate.
    #[error(
        "audio {direction} device '{device}' does not support {required} Hz (it offers {available} Hz)"
    )]
    SampleRateUnsupported {
        /// `input` or `output`.
        direction: &'static str,
        /// Device name, for the operator-facing message.
        device: String,
        /// Rate the negotiated profile requires.
        required: u32,
        /// Rate the device reported instead.
        available: u32,
    },

    /// The device reports a sample format this build cannot convert.
    #[error("audio {direction} device '{device}' uses unsupported sample format {format:?}")]
    SampleFormatUnsupported {
        /// `input` or `output`.
        direction: &'static str,
        /// Device name.
        device: String,
        /// Format the device reported.
        format: SampleFormat,
    },

    /// The host audio API failed.
    #[error("audio {operation} failed: {message}")]
    Host {
        /// Operation that failed.
        operation: &'static str,
        /// Host-provided description.
        message: String,
    },
}

impl AudioDeviceError {
    fn host(operation: &'static str) -> impl FnOnce(cpal::Error) -> Self {
        move |error| Self::Host {
            operation,
            message: error.to_string(),
        }
    }
}

/// Human-readable name for a device, falling back when the host has none.
fn describe(device: &cpal::Device, fallback: &str) -> String {
    device
        .description()
        .map(|description| description.name().to_string())
        .unwrap_or_else(|_| fallback.to_string())
}

/// Converts an arbitrary device channel layout to the profile channel count.
///
/// Down-mixing averages, up-mixing duplicates. Both are the conventional
/// choices and neither changes the sample rate.
fn remap_channels(input: &[i16], device_channels: usize, target_channels: usize) -> Vec<i16> {
    if device_channels == target_channels || device_channels == 0 {
        return input.to_vec();
    }
    let frames = input.len() / device_channels;
    let mut out = Vec::with_capacity(frames * target_channels);
    for frame in 0..frames {
        let slice = &input[frame * device_channels..(frame + 1) * device_channels];
        if target_channels == 1 {
            let sum: i32 = slice.iter().map(|sample| i32::from(*sample)).sum();
            out.push((sum / device_channels as i32) as i16);
        } else {
            for channel in 0..target_channels {
                out.push(slice[channel.min(device_channels - 1)]);
            }
        }
    }
    out
}

/// Converts one device sample buffer to interleaved 16-bit samples.
fn to_i16(samples: &[f32]) -> Vec<i16> {
    samples
        .iter()
        .map(|sample| (sample.clamp(-1.0, 1.0) * f32::from(i16::MAX)) as i16)
        .collect()
}

/// Selects a stream configuration at the profile sample rate.
fn resolve_config(
    supported: &cpal::SupportedStreamConfig,
    profile: &AudioProfile,
    direction: &'static str,
    device_name: &str,
) -> Result<(StreamConfig, SampleFormat, usize), AudioDeviceError> {
    let device_rate = supported.sample_rate();
    if device_rate != profile.sample_rate {
        return Err(AudioDeviceError::SampleRateUnsupported {
            direction,
            device: device_name.to_string(),
            required: profile.sample_rate,
            available: device_rate,
        });
    }
    let format = supported.sample_format();
    if !matches!(format, SampleFormat::F32 | SampleFormat::I16) {
        return Err(AudioDeviceError::SampleFormatUnsupported {
            direction,
            device: device_name.to_string(),
            format,
        });
    }
    let device_channels = usize::from(supported.channels());
    let config = StreamConfig {
        channels: supported.channels(),
        sample_rate: supported.sample_rate(),
        buffer_size: cpal::BufferSize::Default,
    };
    Ok((config, format, device_channels))
}

/// Handle keeping a device thread alive for as long as the stream is held.
struct DeviceThread {
    shutdown: Arc<AtomicU64>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for DeviceThread {
    fn drop(&mut self) {
        self.shutdown.store(1, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Microphone or loopback capture, delivering profile-sized PCM frames.
pub struct AudioCaptureStream {
    frames: mpsc::Receiver<Vec<u8>>,
    device_name: String,
    dropped_frames: Arc<AtomicU64>,
    _thread: DeviceThread,
}

impl AudioCaptureStream {
    /// Opens the default input device at the negotiated profile.
    pub fn open_default(profile: AudioProfile) -> Result<Self, AudioDeviceError> {
        let host = cpal::default_host();
        let device = host
            .default_input_device()
            .ok_or(AudioDeviceError::NoDefaultDevice { direction: "input" })?;
        let device_name = describe(&device, "unknown input");
        let supported = device
            .default_input_config()
            .map_err(AudioDeviceError::host("default_input_config"))?;
        let (config, format, device_channels) =
            resolve_config(&supported, &profile, "input", &device_name)?;

        let (sender, frames) = mpsc::channel(CAPTURE_QUEUE_FRAMES);
        let dropped_frames = Arc::new(AtomicU64::new(0));
        let shutdown = Arc::new(AtomicU64::new(0));

        let thread_shutdown = Arc::clone(&shutdown);
        let thread_dropped = Arc::clone(&dropped_frames);
        let frame_bytes = profile.pcm_byte_count();
        let target_channels = usize::from(profile.channels);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), AudioDeviceError>>();

        let handle = std::thread::Builder::new()
            .name("skybridge-audio-capture".to_string())
            .spawn(move || {
                let mut pending: Vec<u8> = Vec::with_capacity(frame_bytes * 4);
                let emit = move |samples: Vec<i16>, pending: &mut Vec<u8>| {
                    let remapped = remap_channels(&samples, device_channels, target_channels);
                    for sample in remapped {
                        pending.extend_from_slice(&sample.to_le_bytes());
                    }
                    while pending.len() >= frame_bytes {
                        let frame: Vec<u8> = pending.drain(..frame_bytes).collect();
                        // The device thread must never block; a full queue means
                        // the encoder has stalled and the oldest audio is stale.
                        if sender.try_send(frame).is_err() {
                            thread_dropped.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                };

                let error_callback = |error: cpal::Error| {
                    tracing::warn!(%error, "audio capture stream error");
                };

                let stream = match format {
                    SampleFormat::F32 => device.build_input_stream::<f32, _, _>(
                        config,
                        move |data, _| emit(to_i16(data), &mut pending),
                        error_callback,
                        None,
                    ),
                    _ => device.build_input_stream::<i16, _, _>(
                        config,
                        move |data: &[i16], _| emit(data.to_vec(), &mut pending),
                        error_callback,
                        None,
                    ),
                };

                let stream = match stream {
                    Ok(stream) => stream,
                    Err(error) => {
                        let _ = ready_tx.send(Err(AudioDeviceError::Host {
                            operation: "build_input_stream",
                            message: error.to_string(),
                        }));
                        return;
                    }
                };
                if let Err(error) = stream.play() {
                    let _ = ready_tx.send(Err(AudioDeviceError::Host {
                        operation: "play_input_stream",
                        message: error.to_string(),
                    }));
                    return;
                }
                let _ = ready_tx.send(Ok(()));

                while thread_shutdown.load(Ordering::Acquire) == 0 {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                drop(stream);
            })
            .map_err(|error| AudioDeviceError::Host {
                operation: "spawn_capture_thread",
                message: error.to_string(),
            })?;

        match ready_rx.recv() {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                shutdown.store(1, Ordering::Release);
                let _ = handle.join();
                return Err(error);
            }
            Err(error) => {
                return Err(AudioDeviceError::Host {
                    operation: "capture_thread_start",
                    message: error.to_string(),
                });
            }
        }

        Ok(Self {
            frames,
            device_name,
            dropped_frames,
            _thread: DeviceThread {
                shutdown,
                handle: Some(handle),
            },
        })
    }

    /// Name of the device audio is being captured from.
    pub fn device_name(&self) -> &str {
        &self.device_name
    }

    /// Frames dropped because the encoder could not keep up.
    pub fn dropped_frames(&self) -> u64 {
        self.dropped_frames.load(Ordering::Relaxed)
    }

    /// Waits for the next captured frame of interleaved little-endian PCM.
    pub async fn next_frame(&mut self) -> Option<Vec<u8>> {
        self.frames.recv().await
    }
}

impl std::fmt::Debug for AudioCaptureStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AudioCaptureStream")
            .field("device_name", &self.device_name)
            .field("dropped_frames", &self.dropped_frames())
            .finish_non_exhaustive()
    }
}

// What has already left the application queue still occupies the output
// device. Keep only the latest callback's predicted end on a monotonic clock.
// The real-time thread neither allocates nor waits for the decoder.
struct OutputClock {
    origin: std::time::Instant,
    end_micros: AtomicU64,
}

impl OutputClock {
    fn new() -> Self {
        Self {
            origin: std::time::Instant::now(),
            end_micros: AtomicU64::new(0),
        }
    }

    fn elapsed(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_micros()).unwrap_or(u64::MAX)
    }

    fn submit(&self, at: u64, device_delay: std::time::Duration, frames: usize) {
        // The endpoint is required to run at 48 kHz. A stale or unsupported
        // device timestamp must not create an unbounded future deadline.
        let delay = device_delay.as_micros().min(100_000) as u64;
        let duration = (frames.min(PLAYBACK_QUEUE_FRAMES) as u64) * 1_000_000 / 48_000;
        self.end_micros.store(
            at.saturating_add(delay).saturating_add(duration),
            Ordering::Release,
        );
    }

    fn remaining(&self, at: u64) -> std::time::Duration {
        std::time::Duration::from_micros(self.end_micros.load(Ordering::Acquire).saturating_sub(at))
    }
}

/// Speaker playback fed with negotiated stereo PCM. The realtime callback only
/// pops fixed-size stereo frames and writes the device buffer; it never allocates.
pub struct AudioPlaybackStream {
    clock: Arc<OutputClock>,
    queue: Arc<ArrayQueue<[i16; 2]>>,
    // Serializes producers only. The native callback is always lock-free.
    submitter: Mutex<()>,
    device_name: String,
    underruns: Arc<AtomicU64>,
    dropped_frames: Arc<AtomicU64>,
    error: Arc<Mutex<Option<String>>>,
    stop: Arc<AtomicU64>,
    worker: Option<std::thread::JoinHandle<Result<(), String>>>,
}

impl AudioPlaybackStream {
    /// Open the actual default output on an owned native thread, with a bounded
    /// readiness wait. An absent or incompatible output is an explicit failure.
    pub async fn open_default(profile: AudioProfile) -> Result<Self, AudioDeviceError> {
        if profile.channels != 2
            || profile.sample_rate != 48_000
            || !(1..=PLAYBACK_QUEUE_FRAMES).contains(&profile.samples_per_channel())
        {
            return Err(playback_error("unsupported playback profile"));
        }
        let queue = Arc::new(ArrayQueue::new(PLAYBACK_QUEUE_FRAMES));
        let underruns = Arc::new(AtomicU64::new(0));
        let dropped_frames = Arc::new(AtomicU64::new(0));
        let error = Arc::new(Mutex::new(None));
        let stop = Arc::new(AtomicU64::new(0));
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let clock = Arc::new(OutputClock::new());
        let thread_clock = clock.clone();
        let thread_queue = queue.clone();
        let thread_underruns = underruns.clone();
        let thread_error = error.clone();
        let thread_stop = stop.clone();
        let worker = std::thread::Builder::new()
            .name("skybridge-audio-playback".into())
            .spawn(move || {
                let result = playback_loop(
                    profile,
                    thread_queue,
                    thread_clock,
                    thread_underruns,
                    thread_error.clone(),
                    thread_stop,
                    ready_tx,
                );
                if let Err(reason) = &result {
                    *thread_error.lock() = Some(reason.clone());
                }
                result
            })
            .map_err(|error| playback_error(&format!("worker start failed: {error}")))?;
        let mut stream = Self {
            queue,
            clock,
            submitter: Mutex::new(()),
            device_name: String::new(),
            underruns,
            dropped_frames,
            error,
            stop,
            worker: Some(worker),
        };
        let reason = match tokio::time::timeout(std::time::Duration::from_secs(5), ready_rx).await {
            Ok(Ok(name)) => {
                stream.device_name = name;
                return Ok(stream);
            }
            Ok(Err(_)) => stream
                .error
                .lock()
                .clone()
                .unwrap_or_else(|| "playback worker ended before readiness".into()),
            Err(_) => "playback device readiness timed out".into(),
        };
        match stream.close().await {
            Ok(()) => Err(playback_error(&reason)),
            Err(cleanup) => Err(playback_error(&format!(
                "{reason}; cleanup failed: {cleanup}"
            ))),
        }
    }

    /// Name of the output that actually opened.
    pub fn device_name(&self) -> &str {
        &self.device_name
    }
    /// Callbacks with insufficient buffered audio.
    pub fn underruns(&self) -> u64 {
        self.underruns.load(Ordering::Relaxed)
    }
    /// Whole stereo frames discarded because the bounded queue was full.
    pub fn dropped_frames(&self) -> u64 {
        self.dropped_frames.load(Ordering::Relaxed)
    }
    /// Time left in the last block submitted to the native output.
    pub(super) fn pending_device_time(&self) -> std::time::Duration {
        self.clock.remaining(self.clock.elapsed())
    }

    /// Interleaved samples waiting for playback.
    pub fn queued_samples(&self) -> usize {
        self.queue.len() * 2
    }
    /// Surface native stream failures even while the network is idle.
    pub fn check_health(&self) -> Result<(), AudioDeviceError> {
        if let Some(error) = self.error.lock().as_ref() {
            return Err(playback_error(error));
        }
        if self
            .worker
            .as_ref()
            .is_none_or(|worker| worker.is_finished())
        {
            return Err(playback_error("playback worker stopped"));
        }
        Ok(())
    }
    /// Number of complete interleaved stereo samples that currently fit.
    pub(crate) fn remaining_samples(&self) -> usize {
        (self.queue.capacity() - self.queue.len()) * 2
    }

    /// A producer either submits a complete block or gets a backpressure
    /// error. The callback can only make more space during this operation.
    pub fn submit(&self, pcm: &[i16]) -> Result<(), AudioDeviceError> {
        self.check_health()?;
        if !pcm.len().is_multiple_of(2) {
            return Err(playback_error("unaligned stereo PCM"));
        }
        let _producer = self.submitter.lock();
        if pcm.len() > self.remaining_samples() {
            self.dropped_frames
                .fetch_add((pcm.len() / 2) as u64, Ordering::Relaxed);
            return Err(playback_error(
                "PCM block exceeds the available output queue",
            ));
        }
        for frame in pcm.as_chunks::<2>().0 {
            self.queue
                .push(*frame)
                .map_err(|_| playback_error("lost reserved PCM capacity"))?;
        }
        Ok(())
    }
    /// Stop and join; on timeout retain the native owner for an explicit retry.
    pub async fn close(&mut self) -> Result<(), AudioDeviceError> {
        self.stop.store(1, Ordering::Release);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while self
            .worker
            .as_ref()
            .is_some_and(|worker| !worker.is_finished())
        {
            if tokio::time::Instant::now() >= deadline {
                return Err(playback_error("cleanup timed out"));
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| playback_error("worker panicked"))?
                .map_err(|error| playback_error(&error))?;
        }
        Ok(())
    }
}

impl Drop for AudioPlaybackStream {
    fn drop(&mut self) {
        self.stop.store(1, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            if worker.is_finished() {
                match worker.join() {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        tracing::error!(%error, "playback owner dropped after native failure")
                    }
                    Err(_) => tracing::error!("playback worker panicked before drop"),
                }
            } else {
                tracing::error!("playback owner dropped before explicit cleanup completed");
            }
        }
    }
}

fn playback_error(message: &str) -> AudioDeviceError {
    AudioDeviceError::Host {
        operation: "playback",
        message: message.into(),
    }
}

fn output_period(
    supported: cpal::SupportedBufferSize,
    profile: &AudioProfile,
) -> Result<cpal::BufferSize, AudioDeviceError> {
    let cpal::SupportedBufferSize::Range { min, max } = supported else {
        return Ok(cpal::BufferSize::Default);
    };
    if min > max || max == 0 || min as usize > PLAYBACK_QUEUE_FRAMES {
        return Err(playback_error("invalid playback period limits"));
    }
    // PipeWire normally rounds the graph period down to a power of two.
    // Use one packet rounded up to keep a full frame of scheduling time
    // when available. The codec still consumes exactly 20 ms per packet.
    let target = profile.samples_per_channel() as u32;
    let period = target
        .checked_next_power_of_two()
        .ok_or_else(|| playback_error("invalid playback block size"))?;
    Ok(cpal::BufferSize::Fixed(period.clamp(min, max)))
}

// CPAL uses two periods for ALSA's initial ring. Reserve at least one
// more complete packet for the first refill. A 1024-frame device needs
// four 960-frame packets; three leave only 832 frames after priming.
fn initial_packets(period: cpal::BufferSize, packet: usize) -> usize {
    let frames = match period {
        cpal::BufferSize::Default => packet,
        cpal::BufferSize::Fixed(size) => (size as usize).min(PLAYBACK_QUEUE_FRAMES),
    };
    (2 * frames + packet)
        .div_ceil(packet)
        .max(3)
        .min(PLAYBACK_QUEUE_FRAMES / packet)
}

fn playback_loop(
    profile: AudioProfile,
    queue: Arc<ArrayQueue<[i16; 2]>>,
    clock: Arc<OutputClock>,
    underruns: Arc<AtomicU64>,
    error: Arc<Mutex<Option<String>>>,
    stop: Arc<AtomicU64>,
    ready: tokio::sync::oneshot::Sender<String>,
) -> Result<(), String> {
    let device = cpal::default_host()
        .default_output_device()
        .ok_or("no default audio output device")?;
    let name = describe(&device, "unknown output");
    let supported = device.default_output_config().map_err(|e| e.to_string())?;
    let (mut config, format, channels) =
        resolve_config(&supported, &profile, "output", &name).map_err(|e| e.to_string())?;
    config.buffer_size =
        output_period(*supported.buffer_size(), &profile).map_err(|e| e.to_string())?;
    if channels == 0 || channels > 32 {
        return Err("unsupported output channel layout".into());
    }
    let callback_error = error.clone();
    let error_callback = move |e: cpal::Error| {
        *callback_error.lock() = Some(e.to_string());
    };
    // Approval prepares hardware without consuming any audio.
    let ready_queue = Arc::clone(&queue);
    let packet = profile.samples_per_channel();
    let initial = initial_packets(config.buffer_size, packet);
    let initial_frames = packet * initial;
    let fill = move |mut output: PlaybackBuffer<'_>, stamp: cpal::OutputStreamTimestamp| {
        let at = clock.elapsed();
        let mut shortage = false;
        for index in 0..output.len() / channels {
            let frame = queue.pop().unwrap_or_else(|| {
                shortage = true;
                [0, 0]
            });
            for channel in 0..channels {
                let sample = if channels == 1 {
                    ((i32::from(frame[0]) + i32::from(frame[1])) / 2) as i16
                } else {
                    frame[channel.min(1)]
                };
                output.set(index * channels + channel, sample);
            }
        }
        clock.submit(
            at,
            stamp.playback.saturating_duration_since(stamp.callback),
            output.len() / channels,
        );
        if shortage {
            underruns.fetch_add(1, Ordering::Relaxed);
        }
    };
    let stream = match format {
        SampleFormat::F32 => device.build_output_stream::<f32, _, _>(
            config,
            move |data, info| fill(PlaybackBuffer::Float(data), info.timestamp()),
            error_callback,
            None,
        ),
        SampleFormat::I16 => device.build_output_stream::<i16, _, _>(
            config,
            move |data, info| fill(PlaybackBuffer::Integer(data), info.timestamp()),
            error_callback,
            None,
        ),
        _ => return Err("unsupported output sample format".into()),
    }
    .map_err(|e| e.to_string())?;
    if ready.send(name).is_err() {
        return Ok(());
    }
    let mut started = false;
    let mut first_packet = None;
    let packet_time = std::time::Duration::from_millis(u64::from(profile.frame_duration_ms));
    let result = loop {
        if let Some(reason) = error.lock().clone() {
            break Err(reason);
        }
        if stop.load(Ordering::Acquire) != 0 {
            break Ok(());
        }
        if !started && !ready_queue.is_empty() {
            // A short notification may be the only packet until the next
            // sound. Do not hold it indefinitely while waiting for pre-roll.
            let since = first_packet.get_or_insert_with(std::time::Instant::now);
            let queued = ready_queue.len();
            let deadline = if queued <= packet { 3 } else { initial as u32 };
            if queued >= initial_frames || since.elapsed() >= packet_time * deadline {
                stream.play().map_err(|e| e.to_string())?;
                started = true;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(if started {
            10
        } else {
            4
        }));
    };
    drop(stream);
    result
}

enum PlaybackBuffer<'a> {
    Float(&'a mut [f32]),
    Integer(&'a mut [i16]),
}
impl PlaybackBuffer<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Float(v) => v.len(),
            Self::Integer(v) => v.len(),
        }
    }
    fn set(&mut self, index: usize, sample: i16) {
        match self {
            Self::Float(v) => v[index] = f32::from(sample) / 32768.0,
            Self::Integer(v) => v[index] = sample,
        }
    }
}

impl std::fmt::Debug for AudioPlaybackStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AudioPlaybackStream")
            .field("device_name", &self.device_name)
            .field("underruns", &self.underruns())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::{remap_channels, to_i16};

    #[tokio::test]
    async fn a_full_device_queue_never_accepts_only_part_of_the_next_packet() {
        use super::*;
        for remaining in [960 - 256, 960 - 480] {
            let stop = Arc::new(AtomicU64::new(0));
            let flag = stop.clone();
            let mut stream = AudioPlaybackStream {
                clock: Arc::new(super::OutputClock::new()),
                queue: Arc::new(ArrayQueue::new(PLAYBACK_QUEUE_FRAMES)),
                submitter: Mutex::new(()),
                device_name: "bounded output".into(),
                underruns: Arc::default(),
                dropped_frames: Arc::default(),
                error: Arc::default(),
                stop,
                worker: Some(std::thread::spawn(move || {
                    while flag.load(Ordering::Acquire) == 0 {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    Ok(())
                })),
            };
            stream
                .submit(&vec![1; 2 * (PLAYBACK_QUEUE_FRAMES - remaining)])
                .unwrap();
            let before = stream.queued_samples();
            let result = stream.submit(&[2; 1920]);
            let after = stream.queued_samples();
            stream.close().await.unwrap();
            assert_eq!(after, before, "a partial block entered playback");
            assert_eq!(stream.dropped_frames(), 960);
            assert!(result.is_err(), "discarded audio was reported as submitted");
        }
    }

    #[test]
    fn playback_period_respects_device_limits_and_covers_an_opus_packet_when_possible() {
        use cpal::{BufferSize, SupportedBufferSize};
        let profile = super::AudioProfile::for_mode(crate::media::AudioMode::LowLatency);
        for (min, max, period) in [(64, 4096, 1024), (64, 480, 480), (2048, 4096, 2048)] {
            let size = SupportedBufferSize::Range { min, max };
            let selected = super::output_period(size, &profile).unwrap();
            assert!(matches!(selected, BufferSize::Fixed(n) if n == period));
        }
        assert!(matches!(
            super::output_period(SupportedBufferSize::Unknown, &profile).unwrap(),
            BufferSize::Default
        ));
        assert!(
            super::output_period(SupportedBufferSize::Range { min: 128, max: 0 }, &profile)
                .is_err()
        );
    }

    #[tokio::test]
    async fn reject_unbufferable_audio_before_opening_the_output_device() {
        let mut profile = super::AudioProfile::for_mode(crate::media::AudioMode::LowLatency);
        let range = cpal::SupportedBufferSize::Range {
            min: 8192,
            max: 16384,
        };
        assert!(super::output_period(range, &profile).is_err());
        for duration in [0, 101] {
            profile.frame_duration_ms = duration;
            let error = super::AudioPlaybackStream::open_default(profile)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("unsupported playback profile"));
        }
    }

    #[test]
    fn only_the_latest_native_block_contributes_to_the_playout_clock() {
        use std::time::Duration;
        let clock = super::OutputClock::new();
        assert!(clock.remaining(0).is_zero());
        clock.submit(663_327, Duration::from_micros(10_000), 1024);
        assert_eq!(clock.remaining(677_792), Duration::from_micros(16_868));
        clock.submit(678_000, Duration::ZERO, 480);
        assert_eq!(clock.remaining(681_000), Duration::from_millis(7));
        assert!(clock.remaining(701_001).is_zero());
        clock.submit(800_000, Duration::MAX, usize::MAX);
        assert_eq!(clock.remaining(800_000), Duration::from_millis(200));
    }

    #[test]
    fn a_double_buffered_output_gets_another_packet_before_its_first_refill() {
        use cpal::BufferSize;
        let packet = 960;
        for (period, packets) in [(256, 3), (512, 3), (1024, 4), (2048, 5)] {
            let queued = super::initial_packets(BufferSize::Fixed(period), packet);
            assert_eq!(queued, packets);
            assert!(queued * packet <= super::PLAYBACK_QUEUE_FRAMES);
            if queued * packet < super::PLAYBACK_QUEUE_FRAMES {
                assert!(queued * packet >= 2 * period as usize + packet);
            }
        }
        assert_eq!(super::initial_packets(BufferSize::Default, packet), 3);
    }

    #[test]
    fn matching_channel_counts_pass_through() {
        let input = vec![1i16, 2, 3, 4];
        assert_eq!(remap_channels(&input, 2, 2), input);
    }

    #[test]
    fn stereo_downmixes_to_mono_by_averaging() {
        // Two stereo frames: (10, 20) and (-4, -6).
        let input = vec![10i16, 20, -4, -6];
        assert_eq!(remap_channels(&input, 2, 1), vec![15i16, -5]);
    }

    #[test]
    fn mono_upmixes_to_stereo_by_duplication() {
        let input = vec![7i16, -7];
        assert_eq!(remap_channels(&input, 1, 2), vec![7i16, 7, -7, -7]);
    }

    #[test]
    fn extra_device_channels_are_dropped_not_scrambled() {
        // A 4-channel device frame down to stereo keeps the first two channels.
        let input = vec![1i16, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(remap_channels(&input, 4, 2), vec![1i16, 2, 5, 6]);
    }

    #[test]
    fn a_zero_channel_layout_is_passed_through_rather_than_dividing_by_zero() {
        let input = vec![1i16, 2];
        assert_eq!(remap_channels(&input, 0, 2), input);
    }

    #[test]
    fn float_samples_convert_and_clamp() {
        let converted = to_i16(&[0.0, 1.0, -1.0, 2.0, -2.0]);
        assert_eq!(converted[0], 0);
        assert_eq!(converted[1], i16::MAX);
        assert_eq!(converted[2], -i16::MAX);
        assert_eq!(converted[3], i16::MAX, "over-range input must clamp");
        assert_eq!(converted[4], -i16::MAX, "under-range input must clamp");
    }
}
