//! One explicitly negotiated audio direction, with owned devices and a joined
//! terminal result. System-audio sending never opens the default microphone.
use super::device::{AudioDeviceError, AudioPlaybackStream};
use super::keys::MediaKeyMaterial;
use super::profile::{AudioMode, AudioProfile, MediaTelemetry};
use super::session::{AudioReceiver, AudioSender, AudioSessionConfig, AudioSessionError};
use super::transport::{
    MediaTransportError, RELAY_BINDING_REFRESH_INTERVAL, RelayBindPolicy, UdpMediaTransport,
};
use parking_lot::Mutex;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

/// Direction granted by the stream configuration and local permission decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioFlow {
    /// Capture the default output monitor and send authenticated audio.
    SendSystemAudio,
    /// Receive authenticated audio and play it on the default output.
    ReceivePlayback,
}

/// Observable terminal state; a failed worker is never reported as running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AudioRuntimeState {
    /// Resources are ready; media effects await the exact stream acknowledgement.
    Prepared,
    /// Native resources opened and the transport was bound.
    Running,
    /// The worker and its native resources stopped successfully.
    Stopped,
    /// Runtime or cleanup failure with its diagnostic context.
    Failed(String),
}

/// Start, runtime and cleanup failures.
#[derive(Debug, Error)]
pub enum AudioRuntimeError {
    /// Native capture or playback failure.
    #[error(transparent)]
    Device(#[from] AudioDeviceError),
    /// Socket or relay binding failure.
    #[error(transparent)]
    Transport(#[from] MediaTransportError),
    /// Codec or packet pipeline failure.
    #[error(transparent)]
    Session(#[from] AudioSessionError),
    /// Readiness, ownership, lease or cleanup failure.
    #[error("audio session failed: {0}")]
    Lifecycle(String),
}

/// Counters sampled from the actual device and packet pipeline.
#[derive(Debug, Clone, Default)]
pub struct AudioRuntimeTelemetry {
    /// Packet sender counters.
    pub send: MediaTelemetry,
    /// Authenticated receiver counters.
    pub receive: MediaTelemetry,
    /// Whole frames dropped by capture or the encoder queue.
    pub capture_drops: u64,
    /// Output callbacks without enough decoded PCM.
    pub playback_underruns: u64,
    /// Stereo frames discarded at the bounded playback queue.
    pub playback_drops: u64,
    /// Malformed or unauthenticated network datagrams.
    pub rejected_datagrams: u64,
}

struct BitrateRequest {
    value: u32,
    reply: oneshot::Sender<Result<u32, String>>,
}

/// The session worker owns its native resources and performs cleanup even when
/// the controller is dropped. Normal owners call `stop` and observe its result.
pub struct AudioSessionRuntime {
    config: AudioSessionConfig,
    flow: AudioFlow,
    telemetry: Arc<Mutex<AudioRuntimeTelemetry>>,
    stop: watch::Sender<bool>,
    activation: watch::Sender<bool>,
    state: watch::Receiver<AudioRuntimeState>,
    worker: Option<JoinHandle<Result<(), String>>>,
    bitrate: mpsc::Sender<BitrateRequest>,
}

impl AudioSessionRuntime {
    /// Open only the negotiated direction and bind its transport before readiness.
    pub async fn start(
        config: AudioSessionConfig,
        keys: MediaKeyMaterial,
        flow: AudioFlow,
    ) -> Result<Self, AudioRuntimeError> {
        validate_lease(&config).map_err(AudioRuntimeError::Lifecycle)?;
        let transport = tokio::time::timeout(Duration::from_secs(5), async {
            let mut transport = UdpMediaTransport::connect(config.endpoint.clone()).await?;
            transport.start(config.relay_bind_policy).await?;
            Ok::<_, MediaTransportError>(transport)
        })
        .await
        .map_err(|_| AudioRuntimeError::Lifecycle("transport readiness timed out".into()))??;
        let telemetry = Arc::new(Mutex::new(AudioRuntimeTelemetry::default()));
        let (stop, stopped) = watch::channel(false);
        let (state_tx, state) = watch::channel(AudioRuntimeState::Prepared);
        let (activation, activated) = watch::channel(false);
        let (bitrate, bitrate_rx) = mpsc::channel(4);
        let owned_config = config.clone();
        let owned_telemetry = telemetry.clone();
        let worker = match flow {
            AudioFlow::SendSystemAudio => {
                #[cfg(target_os = "linux")]
                {
                    let mut sender = AudioSender::new(&config.session_id, config.mode, keys.send)?;
                    sender.set_route("PipeWire default output monitor");
                    let mut capture =
                        super::system_capture::SystemAudioCapture::open(config.profile()).await?;
                    tokio::spawn(async move {
                        let result = async {
                            if !await_activation(activated, stopped.clone()).await {
                                return Ok(());
                            }
                            state_tx.send_replace(AudioRuntimeState::Running);
                            run_send(
                                &owned_config,
                                &transport,
                                &mut capture,
                                &mut sender,
                                stopped,
                                bitrate_rx,
                                &owned_telemetry,
                            )
                            .await
                        }
                        .await;
                        let cleanup = capture.close().await.map_err(|e| e.to_string());
                        finish(result, cleanup, state_tx)
                    })
                }
                #[cfg(not(target_os = "linux"))]
                {
                    return Err(AudioRuntimeError::Lifecycle(
                        "system capture requires Linux PipeWire".into(),
                    ));
                }
            }
            AudioFlow::ReceivePlayback => {
                let mut receiver =
                    AudioReceiver::new(&config.session_id, config.mode, keys.receive)?;
                let mut playback = AudioPlaybackStream::open_default(config.profile()).await?;
                receiver.set_route(playback.device_name());
                tokio::spawn(async move {
                    // Receivers have no encoder; dropping its request receiver makes a
                    // bitrate request fail explicitly instead of waiting forever.
                    drop(bitrate_rx);
                    let result = async {
                        if !await_activation(activated, stopped.clone()).await {
                            return Ok(());
                        }
                        state_tx.send_replace(AudioRuntimeState::Running);
                        run_receive(
                            &owned_config,
                            &transport,
                            &mut playback,
                            &mut receiver,
                            stopped,
                            &owned_telemetry,
                        )
                        .await
                    }
                    .await;
                    let cleanup = playback.close().await.map_err(|e| e.to_string());
                    finish(result, cleanup, state_tx)
                })
            }
        };
        Ok(Self {
            config,
            flow,
            telemetry,
            stop,
            activation,
            state,
            worker: Some(worker),
            bitrate,
        })
    }
    /// Enable media only after the matching control transaction was acknowledged.
    pub fn activate(&self) -> Result<(), AudioRuntimeError> {
        if *self.stop.borrow()
            || matches!(
                self.state(),
                AudioRuntimeState::Stopped | AudioRuntimeState::Failed(_)
            )
        {
            return Err(AudioRuntimeError::Lifecycle(
                "audio owner ended before activation".into(),
            ));
        }
        self.activation.send_replace(true);
        Ok(())
    }

    /// Exact immutable configuration for this resource owner.
    pub fn config(&self) -> &AudioSessionConfig {
        &self.config
    }
    /// Canonical codec and buffering profile.
    pub fn profile(&self) -> AudioProfile {
        self.config.profile()
    }
    /// Negotiated latency or fidelity mode.
    pub fn mode(&self) -> AudioMode {
        self.config.mode
    }
    /// Explicitly authorized audio direction.
    pub fn flow(&self) -> AudioFlow {
        self.flow
    }
    /// Snapshot of actual device and transport counters.
    pub fn telemetry(&self) -> AudioRuntimeTelemetry {
        self.telemetry.lock().clone()
    }
    /// Observe termination without polling.
    pub fn subscribe_state(&self) -> watch::Receiver<AudioRuntimeState> {
        self.state.clone()
    }
    /// Current worker state.
    pub fn state(&self) -> AudioRuntimeState {
        self.state.borrow().clone()
    }
    /// Change an active encoder and await its actual application result.
    pub async fn request_bitrate(&self, value: u32) -> Result<u32, AudioRuntimeError> {
        if self.flow != AudioFlow::SendSystemAudio {
            return Err(AudioRuntimeError::Lifecycle(
                "receiver has no encoder".into(),
            ));
        }
        let (reply, result) = oneshot::channel();
        tokio::time::timeout(Duration::from_secs(2), async {
            self.bitrate
                .send(BitrateRequest { value, reply })
                .await
                .map_err(|_| "audio sender stopped".to_string())?;
            result
                .await
                .map_err(|_| "audio sender stopped before bitrate acknowledgement".to_string())?
        })
        .await
        .map_err(|_| AudioRuntimeError::Lifecycle("bitrate acknowledgement timed out".into()))?
        .map_err(AudioRuntimeError::Lifecycle)
    }
    /// Observe native resource cleanup. A timeout keeps the join owner for retry.
    pub async fn stop(&mut self) -> Result<AudioRuntimeTelemetry, AudioRuntimeError> {
        self.stop.send_replace(true);
        if let Some(worker) = self.worker.as_mut() {
            let result = tokio::time::timeout(Duration::from_secs(5), worker)
                .await
                .map_err(|_| AudioRuntimeError::Lifecycle("audio cleanup timed out".into()))?;
            self.worker.take();
            result
                .map_err(|e| AudioRuntimeError::Lifecycle(format!("audio worker failed: {e}")))?
                .map_err(AudioRuntimeError::Lifecycle)?;
        }
        if let AudioRuntimeState::Failed(reason) = self.state() {
            return Err(AudioRuntimeError::Lifecycle(reason));
        }
        Ok(self.telemetry())
    }
}
impl Drop for AudioSessionRuntime {
    fn drop(&mut self) {
        self.stop.send_replace(true);
    }
}
impl std::fmt::Debug for AudioSessionRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AudioSessionRuntime")
            .field("flow", &self.flow)
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}
async fn await_activation(
    mut activated: watch::Receiver<bool>,
    mut stopped: watch::Receiver<bool>,
) -> bool {
    loop {
        if *stopped.borrow() {
            return false;
        }
        if *activated.borrow() {
            return true;
        }
        tokio::select! { biased;
            _ = stopped.changed() => return false,
            changed = activated.changed() => { if changed.is_err() { return false; } }
        }
    }
}

fn finish(
    result: Result<(), String>,
    cleanup: Result<(), String>,
    state: watch::Sender<AudioRuntimeState>,
) -> Result<(), String> {
    let result = match (result, cleanup) {
        (Ok(()), result) | (result, Ok(())) => result,
        (Err(primary), Err(cleanup)) => Err(format!("{primary}; cleanup failed: {cleanup}")),
    };
    state.send_replace(match &result {
        Ok(()) => AudioRuntimeState::Stopped,
        Err(reason) => {
            tracing::error!(%reason, "audio session stopped after failure");
            AudioRuntimeState::Failed(reason.clone())
        }
    });
    result
}
fn validate_lease(config: &AudioSessionConfig) -> Result<(), String> {
    if config.session_id.is_empty()
        || config.session_id.len() > 256
        || config.endpoint.host.trim().is_empty()
        || config.endpoint.port == 0
    {
        return Err("invalid media session or endpoint".into());
    }
    if config.endpoint.relay_token.is_some() && config.endpoint.normalized_relay_token().is_none() {
        return Err("empty relay token".into());
    }
    if let Some(expiry) = config.endpoint.expires_at {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs_f64();
        if !expiry.is_finite() || expiry <= now {
            return Err("media lease expired".into());
        }
    } else if config.endpoint.normalized_relay_token().is_some() {
        return Err("relay lease has no expiry".into());
    }
    Ok(())
}
async fn send_datagram(transport: &UdpMediaTransport, data: &[u8]) -> Result<(), String> {
    tokio::time::timeout(Duration::from_secs(1), transport.send(data))
        .await
        .map_err(|_| "audio datagram send timed out".to_string())?
        .map_err(|e| e.to_string())
}
async fn refresh(transport: &UdpMediaTransport) -> Result<(), String> {
    if let Some(token) = transport.endpoint().normalized_relay_token() {
        send_datagram(transport, &super::transport::relay_bind_frame(token)).await?;
    }
    Ok(())
}
fn relay_control(datagram: &[u8]) -> Result<bool, String> {
    match super::transport::parse_relay_bind_result(datagram) {
        Some(result) => result.map(|()| true).map_err(|e| e.to_string()),
        None => Ok(false),
    }
}
#[cfg(target_os = "linux")]
async fn run_send(
    config: &AudioSessionConfig,
    transport: &UdpMediaTransport,
    capture: &mut super::system_capture::SystemAudioCapture,
    sender: &mut AudioSender,
    mut stopped: watch::Receiver<bool>,
    mut bitrate: mpsc::Receiver<BitrateRequest>,
    telemetry: &Mutex<AudioRuntimeTelemetry>,
) -> Result<(), String> {
    let socket = transport.socket();
    let mut buffer = vec![0; super::transport::MAX_DATAGRAM_LEN];
    let mut ticker = tokio::time::interval(Duration::from_millis(100));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut refreshed = Instant::now();
    let mut last_frame = Instant::now();
    let mut encoder_drops = 0;
    loop {
        if *stopped.borrow() {
            return Ok(());
        }
        tokio::select! {
            biased;
            _ = stopped.changed() => return Ok(()),
            _ = ticker.tick() => {
                validate_lease(config)?;
                if last_frame.elapsed() >= Duration::from_secs(2) { return Err("system capture stopped producing frames".into()); }
                if refreshed.elapsed() >= RELAY_BINDING_REFRESH_INTERVAL { refresh(transport).await?; refreshed = Instant::now(); }
            }
            Some(request) = bitrate.recv() => {
                let result = sender.set_bitrate(request.value).map_err(|e| e.to_string());
                let _ = request.reply.send(result);
            }
            read = socket.recv(&mut buffer) => {
                let read = read.map_err(|e| format!("audio receive failed: {e}"))?;
                relay_control(&buffer[..read])?;
            }
            frame = capture.next_frame() => {
                let frame = frame.map_err(|e| e.to_string())?;
                last_frame = Instant::now();
                encoder_drops += sender.push_pcm(&frame);
                for datagram in sender.drain_datagrams().map_err(|e| e.to_string())? {
                    for copy in 0..sender.redundant_copy_count() {
                        if copy > 0 {
                            tokio::select! { _ = stopped.changed() => return Ok(()),
                                _ = tokio::time::sleep(sender.redundant_stagger()) => {} }
                        }
                        send_datagram(transport, &datagram).await?;
                    }
                }
                let mut counters = telemetry.lock();
                counters.send = sender.telemetry().clone();
                counters.capture_drops = encoder_drops + capture.dropped_frames();
            }
        }
    }
}
async fn run_receive(
    config: &AudioSessionConfig,
    transport: &UdpMediaTransport,
    playback: &mut AudioPlaybackStream,
    receiver: &mut AudioReceiver,
    mut stopped: watch::Receiver<bool>,
    telemetry: &Mutex<AudioRuntimeTelemetry>,
) -> Result<(), String> {
    let socket = transport.socket();
    let mut buffer = vec![0; super::transport::MAX_DATAGRAM_LEN];
    let mut ticker = tokio::time::interval(Duration::from_millis(20));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let start = Instant::now();
    let mut refreshed = Instant::now();
    loop {
        if *stopped.borrow() {
            return Ok(());
        }
        tokio::select! {
            biased;
            _ = stopped.changed() => return Ok(()),
            _ = ticker.tick() => {
                validate_lease(config)?;
                playback.check_health().map_err(|e| e.to_string())?;
                if refreshed.elapsed() >= RELAY_BINDING_REFRESH_INTERVAL { refresh(transport).await?; refreshed = Instant::now(); }
                for frame in receiver.drain_pcm(start.elapsed()).map_err(|e| e.to_string())? {
                    playback.submit(&frame).map_err(|e| e.to_string())?;
                }
                let mut counters = telemetry.lock();
                counters.receive = receiver.telemetry().clone();
                counters.playback_underruns = playback.underruns();
                counters.playback_drops = playback.dropped_frames();
            }
            read = socket.recv(&mut buffer) => {
                let read = read.map_err(|e| format!("audio receive failed: {e}"))?;
                if relay_control(&buffer[..read])? { continue; }
                // Unauthenticated UDP input is rejected without terminating the
                // authenticated control session or advancing its replay window.
                if receiver.accept_datagram(&buffer[..read], start.elapsed()).is_err() {
                    telemetry.lock().rejected_datagrams += 1;
                }
            }
        }
    }
}

/// Explicit opt-in for deployments whose contract allows sending before relay ACK.
pub const OPTIMISTIC_RELAY_BIND: RelayBindPolicy = RelayBindPolicy::OptimisticAfterSend;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::media::{MediaEndpoint, MediaSessionRole};
    #[test]
    fn relay_expiry_is_a_required_runtime_boundary() {
        let mut config = AudioSessionConfig::new(
            "media",
            AudioMode::LowLatency,
            MediaEndpoint::relayed("localhost", 42000, "token"),
            MediaSessionRole::Initiator,
        );
        assert!(validate_lease(&config).is_err());
        config.endpoint.expires_at = Some(1.0);
        assert!(validate_lease(&config).is_err());
        config.endpoint.expires_at = Some(f64::INFINITY);
        assert!(validate_lease(&config).is_err());
        config.endpoint.expires_at = Some(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs_f64()
                + 60.0,
        );
        assert!(validate_lease(&config).is_ok());
    }
    #[test]
    fn terminal_state_preserves_primary_and_cleanup_failures() {
        let (sender, receiver) = watch::channel(AudioRuntimeState::Running);
        let result = finish(
            Err("codec failed".into()),
            Err("device cleanup failed".into()),
            sender,
        );
        assert_eq!(
            result,
            Err("codec failed; cleanup failed: device cleanup failed".into())
        );
        assert!(
            matches!(&*receiver.borrow(), AudioRuntimeState::Failed(reason) if reason.contains("codec failed") && reason.contains("device cleanup failed"))
        );
    }
}

#[cfg(test)]
mod activation_tests {
    use super::*;
    #[tokio::test]
    async fn prepared_resources_cannot_run_before_ack_and_stop_wins_activation() {
        let (activate, activated) = watch::channel(false);
        let (stop, stopped) = watch::channel(false);
        let worker = tokio::spawn(await_activation(activated, stopped));
        tokio::task::yield_now().await;
        assert!(!worker.is_finished());
        activate.send_replace(true);
        assert!(worker.await.unwrap());
        let (_, activated) = watch::channel(true);
        stop.send_replace(true);
        assert!(!await_activation(activated, stop.subscribe()).await);
    }
}
