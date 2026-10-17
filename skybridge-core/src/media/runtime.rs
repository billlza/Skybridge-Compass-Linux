//! Async driver joining the audio devices, the codec, and the transport.
//!
//! [`AudioSessionRuntime`] owns exactly two tasks for one session — one that
//! captures, encodes, seals, and sends; one that receives, opens, reorders,
//! decodes, and plays — plus a relay keepalive when the endpoint is relayed.
//! All three stop together, and dropping the handle stops them.
//!
//! The runtime is intentionally the only place that touches wall-clock time and
//! sockets. Every decision that affects the wire is made in [`super::session`],
//! which is fully deterministic and unit-tested.

use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use thiserror::Error;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::device::{AudioCaptureStream, AudioDeviceError, AudioPlaybackStream};
use super::keys::MediaKeyMaterial;
use super::profile::{AudioMode, AudioProfile, MediaTelemetry};
use super::session::{AudioReceiver, AudioSender, AudioSessionConfig, AudioSessionError};
use super::transport::{
    MediaTransportError, RELAY_BINDING_REFRESH_INTERVAL, RelayBindPolicy, UdpMediaTransport,
};

/// Failures raised while starting or running an audio session.
#[derive(Debug, Error)]
pub enum AudioRuntimeError {
    /// A capture or playback device could not be opened.
    #[error(transparent)]
    Device(#[from] AudioDeviceError),

    /// The transport could not be established or bound.
    #[error(transparent)]
    Transport(#[from] MediaTransportError),

    /// The codec or packet pipeline could not be built.
    #[error(transparent)]
    Session(#[from] AudioSessionError),
}

/// Live counters for one running session.
#[derive(Debug, Clone, Default)]
pub struct AudioRuntimeTelemetry {
    /// Sender-side counters.
    pub send: MediaTelemetry,
    /// Receiver-side counters.
    pub receive: MediaTelemetry,
    /// Capture frames dropped because the encoder fell behind.
    pub capture_drops: u64,
    /// Playback callbacks that ran out of decoded audio.
    pub playback_underruns: u64,
}

/// A running audio session.
///
/// Dropping the handle aborts every task it owns, which in turn drops the
/// device streams and the socket. There is no way to leave a session running
/// after its handle is gone.
pub struct AudioSessionRuntime {
    config: AudioSessionConfig,
    profile: AudioProfile,
    telemetry: Arc<Mutex<AudioRuntimeTelemetry>>,
    tasks: Vec<JoinHandle<()>>,
    bitrate_tx: mpsc::Sender<u32>,
    capture_device: String,
    playback_device: String,
}

impl AudioSessionRuntime {
    /// Starts capture, transport, and playback for one session.
    ///
    /// The relay lease, when there is one, is bound before any media is sent, so
    /// the first frames are not silently discarded by the relay.
    pub async fn start(
        config: AudioSessionConfig,
        keys: MediaKeyMaterial,
    ) -> Result<Self, AudioRuntimeError> {
        let profile = config.profile();

        let mut transport = UdpMediaTransport::connect(config.endpoint.clone()).await?;
        transport.start(config.relay_bind_policy).await?;
        let relayed = transport.endpoint().normalized_relay_token().is_some();
        let transport = Arc::new(Mutex::new(transport));

        let mut capture = AudioCaptureStream::open_default(profile)?;
        let playback = AudioPlaybackStream::open_default(profile)?;
        let capture_device = capture.device_name().to_string();
        let playback_device = playback.device_name().to_string();

        let mut sender = AudioSender::new(&config.session_id, config.mode, keys.send)?;
        sender.set_route(capture_device.clone());
        let mut receiver = AudioReceiver::new(&config.session_id, config.mode, keys.receive)?;
        receiver.set_route(playback_device.clone());

        let telemetry = Arc::new(Mutex::new(AudioRuntimeTelemetry::default()));
        let (bitrate_tx, mut bitrate_rx) = mpsc::channel::<u32>(4);
        let mut tasks = Vec::with_capacity(3);

        // Capture -> encode -> seal -> send.
        {
            let telemetry = Arc::clone(&telemetry);
            let transport = Arc::clone(&transport);
            let copies = sender.redundant_copy_count();
            let stagger = sender.redundant_stagger();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        Some(bitrate) = bitrate_rx.recv() => {
                            if let Err(error) = sender.set_bitrate(bitrate) {
                                tracing::warn!(%error, "audio bitrate change rejected");
                            }
                            continue;
                        }
                        frame = capture.next_frame() => {
                            let Some(frame) = frame else { break };
                            let dropped = sender.push_pcm(&frame);
                            let datagrams = match sender.drain_datagrams() {
                                Ok(datagrams) => datagrams,
                                Err(error) => {
                                    tracing::warn!(%error, "audio encode failed");
                                    continue;
                                }
                            };
                            for datagram in datagrams {
                                for copy in 0..copies {
                                    if copy > 0 {
                                        tokio::time::sleep(stagger).await;
                                    }
                                    let send = {
                                        let transport = transport.lock();
                                        transport.socket().try_send(&datagram)
                                    };
                                    if let Err(error) = send {
                                        tracing::debug!(%error, "audio datagram send failed");
                                        break;
                                    }
                                }
                            }
                            let mut telemetry = telemetry.lock();
                            telemetry.send = sender.telemetry().clone();
                            telemetry.capture_drops += dropped;
                            telemetry.capture_drops += capture.dropped_frames();
                        }
                    }
                }
            }));
        }

        // Receive -> open -> reorder -> decode -> play.
        {
            let telemetry = Arc::clone(&telemetry);
            let transport = Arc::clone(&transport);
            let started_at = Instant::now();
            tasks.push(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_millis(
                    u64::from(profile.frame_duration_ms).max(1),
                ));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                let mut buffer = vec![0u8; super::transport::MAX_DATAGRAM_LEN];
                loop {
                    let socket = {
                        let transport = transport.lock();
                        transport.socket()
                    };
                    tokio::select! {
                        received = socket.recv(&mut buffer) => {
                            let Ok(read) = received else { break };
                            let now = started_at.elapsed();
                            let datagram = &buffer[..read];
                            if super::transport::parse_relay_bind_result(datagram).is_some() {
                                continue;
                            }
                            if !super::packet::looks_like_media_packet(datagram) {
                                continue;
                            }
                            if let Err(error) = receiver.accept_datagram(datagram, now) {
                                tracing::debug!(%error, "audio datagram refused");
                            }
                        }
                        _ = ticker.tick() => {}
                    }

                    match receiver.drain_pcm(started_at.elapsed()) {
                        Ok(frames) => {
                            for frame in frames {
                                playback.submit(&frame);
                            }
                        }
                        Err(error) => tracing::warn!(%error, "audio decode failed"),
                    }
                    let mut telemetry = telemetry.lock();
                    telemetry.receive = receiver.telemetry().clone();
                    telemetry.playback_underruns = playback.underruns();
                }
            }));
        }

        // Relay lease keepalive.
        if relayed {
            let transport = Arc::clone(&transport);
            tasks.push(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(RELAY_BINDING_REFRESH_INTERVAL);
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    let refresh = {
                        let transport = transport.lock();
                        transport.endpoint().normalized_relay_token().map(|token| {
                            (
                                transport.socket(),
                                super::transport::relay_bind_frame(token),
                            )
                        })
                    };
                    let Some((socket, frame)) = refresh else {
                        break;
                    };
                    if let Err(error) = socket.send(&frame).await {
                        tracing::warn!(%error, "relay lease refresh failed");
                    }
                }
            }));
        }

        Ok(Self {
            config,
            profile,
            telemetry,
            tasks,
            bitrate_tx,
            capture_device,
            playback_device,
        })
    }

    /// Session configuration this runtime was started with.
    pub fn config(&self) -> &AudioSessionConfig {
        &self.config
    }

    /// Negotiated audio profile.
    pub fn profile(&self) -> &AudioProfile {
        &self.profile
    }

    /// Negotiated audio mode.
    pub fn mode(&self) -> AudioMode {
        self.config.mode
    }

    /// Capture device in use.
    pub fn capture_device(&self) -> &str {
        &self.capture_device
    }

    /// Playback device in use.
    pub fn playback_device(&self) -> &str {
        &self.playback_device
    }

    /// Current counters.
    pub fn telemetry(&self) -> AudioRuntimeTelemetry {
        self.telemetry.lock().clone()
    }

    /// Requests a new encoder bitrate.
    ///
    /// The value is clamped to the profile bounds by the encoder, so a
    /// congestion controller can hand over any target without pre-checking it.
    pub async fn request_bitrate(&self, bits_per_second: u32) -> bool {
        self.bitrate_tx.send(bits_per_second).await.is_ok()
    }

    /// Stops every task, then returns the final counters.
    pub fn stop(mut self) -> AudioRuntimeTelemetry {
        let telemetry = self.telemetry();
        for task in self.tasks.drain(..) {
            task.abort();
        }
        telemetry
    }
}

impl Drop for AudioSessionRuntime {
    fn drop(&mut self) {
        for task in self.tasks.drain(..) {
            task.abort();
        }
    }
}

impl std::fmt::Debug for AudioSessionRuntime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AudioSessionRuntime")
            .field("session_id", &self.config.session_id)
            .field("mode", &self.config.mode)
            .field("capture_device", &self.capture_device)
            .field("playback_device", &self.playback_device)
            .field("tasks", &self.tasks.len())
            .finish_non_exhaustive()
    }
}

/// Relay-only session policy for [`AudioSessionConfig::relay_bind_policy`].
///
/// Exposed so a caller that already knows the lease is fresh can start
/// optimistically instead of paying a round trip.
pub const OPTIMISTIC_RELAY_BIND: RelayBindPolicy = RelayBindPolicy::OptimisticAfterSend;
