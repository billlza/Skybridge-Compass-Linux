//! One explicitly negotiated audio direction, with owned devices and a joined
//! terminal result. System-audio sending never opens the default microphone.
#[cfg(feature = "webrtc")]
mod relay;

use super::device::{AudioDeviceError, AudioPlaybackStream};
use super::keys::MediaKeyMaterial;
use super::profile::{AudioMode, AudioProfile, MediaTelemetry};
use super::session::{AudioReceiver, AudioSender, AudioSessionConfig, AudioSessionError};
use super::transport::{
    MediaTransportError, RELAY_BINDING_REFRESH_INTERVAL, RelayBindPolicy, UdpMediaTransport,
};
use parking_lot::Mutex;
use std::net::SocketAddr;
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
    /// Successful additional transmissions of an already sent packet.
    pub redundant_datagrams_sent: u64,
    /// Authenticated receiver counters.
    pub receive: MediaTelemetry,
    /// Fresh authenticated audio received recently, independent of device readiness.
    pub receiving_audio: bool,
    /// New local-role leases confirmed on the original socket since startup.
    pub relay_renewals: u64,
    /// Whole frames dropped by capture or the encoder queue.
    pub capture_drops: u64,
    /// Output callbacks without enough decoded PCM.
    pub playback_underruns: u64,
    /// Stereo frames discarded at the bounded playback queue.
    pub playback_drops: u64,
    /// Malformed or unauthenticated network datagrams.
    pub rejected_datagrams: u64,
}

#[cfg(target_os = "linux")]
impl AudioRuntimeTelemetry {
    fn sample_encoder(&mut self, codec: &MediaTelemetry, drops: u64) {
        let sent = self.send.sent_packets;
        self.send.clone_from(codec);
        self.send.sent_packets = sent;
        self.capture_drops = drops;
    }

    fn record_transmission(&mut self, copy: usize) {
        if copy == 0 {
            self.send.sent_packets += 1;
        } else {
            self.redundant_datagrams_sent += 1;
        }
    }
}

// Native counters start at zero on a newly opened output. Retain completed
// intervals so a focus change cannot erase an underrun or a dropped frame.
#[derive(Default)]
struct CompletedPlayback {
    underruns: u64,
    dropped: u64,
}

impl CompletedPlayback {
    fn sample(&self, totals: &mut AudioRuntimeTelemetry, underruns: u64, dropped: u64) {
        totals.playback_underruns = self.underruns.saturating_add(underruns);
        totals.playback_drops = self.dropped.saturating_add(dropped);
    }

    fn retire(&mut self, totals: &mut AudioRuntimeTelemetry, underruns: u64, dropped: u64) {
        self.sample(totals, underruns, dropped);
        self.underruns = totals.playback_underruns;
        self.dropped = totals.playback_drops;
        totals.receiving_audio = false;
    }
}

struct FocusRequest {
    active: bool,
    reply: oneshot::Sender<Result<(), String>>,
}

impl FocusRequest {
    fn finish(self, result: Result<(), String>) -> Result<(), String> {
        let delivered = self.reply.send(result.clone());
        result?;
        delivered.map_err(|_| "desktop focus request was withdrawn".to_string())
    }
}

struct WorkerControl {
    stopped: watch::Receiver<bool>,
    focus: mpsc::Receiver<FocusRequest>,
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
    permission: Option<watch::Receiver<()>>,
    telemetry: Arc<Mutex<AudioRuntimeTelemetry>>,
    stop: watch::Sender<bool>,
    activation: watch::Sender<bool>,
    state: watch::Receiver<AudioRuntimeState>,
    worker: Option<JoinHandle<Result<(), String>>>,
    bitrate: mpsc::Sender<BitrateRequest>,
    desktop_focus: Option<mpsc::Sender<FocusRequest>>,
}

// A relay specifies both ends of its UDP route. A LAN viewer advertises
// its own bound port; the host's source port is not known until it sends.
enum AudioPath {
    Connected(UdpMediaTransport),
    #[cfg(feature = "webrtc")]
    Relay(Box<relay::Relay>),
    Viewer {
        socket: tokio::net::UdpSocket,
        peer: SocketAddr,
    },
}

impl AudioPath {
    fn check_lease(&self, config: &AudioSessionConfig) -> Result<(), String> {
        #[cfg(feature = "webrtc")]
        if let Self::Relay(relay) = self {
            return relay.check();
        }
        validate_lease(config)
    }

    #[cfg(target_os = "linux")]
    fn destination(&self) -> Result<&UdpMediaTransport, String> {
        match self {
            Self::Connected(transport) => Ok(transport),
            #[cfg(feature = "webrtc")]
            Self::Relay(relay) => Ok(&relay.transport),
            Self::Viewer { .. } => Err("media capture needs a bound destination".into()),
        }
    }

    async fn receive(&self, out: &mut [u8]) -> Result<(usize, SocketAddr), String> {
        match self {
            Self::Connected(transport) => transport.socket().recv_from(out).await,
            Self::Viewer { socket, .. } => socket.recv_from(out).await,
            #[cfg(feature = "webrtc")]
            Self::Relay(relay) => {
                return Ok((relay.read(out).await?, relay.transport.remote_addr()));
            }
        }
        .map_err(|error| format!("audio receive failed: {error}"))
    }

    async fn run(
        &self,
        active: watch::Receiver<bool>,
        counters: &Mutex<AudioRuntimeTelemetry>,
        operation: impl Future<Output = Result<(), String>>,
    ) -> Result<(), String> {
        #[cfg(feature = "webrtc")]
        if let Self::Relay(relay) = self {
            return tokio::select! {
                biased;
                result = relay.serve(active,counters) => result,
                result = operation => result,
            };
        }
        #[cfg(not(feature = "webrtc"))]
        let _ = (active, counters);
        operation.await
    }

    fn accepts(&self, source: SocketAddr) -> bool {
        match self {
            Self::Connected(connected) => connected.remote_addr() == source,
            #[cfg(feature = "webrtc")]
            Self::Relay(relay) => relay.transport.remote_addr() == source,
            Self::Viewer { peer, .. } => same_interface(*peer, source),
        }
    }
}

fn same_interface(peer: SocketAddr, source: SocketAddr) -> bool {
    if peer.ip() != source.ip() {
        return false;
    }
    match (peer, source) {
        (SocketAddr::V6(a), SocketAddr::V6(b)) => a.scope_id() == b.scope_id(),
        (SocketAddr::V4(_), SocketAddr::V4(_)) => true,
        _ => false,
    }
}

fn require_permission(permission: &Option<watch::Receiver<()>>) -> Result<(), AudioRuntimeError> {
    if permission
        .as_ref()
        .is_some_and(|access| !matches!(access.has_changed(), Ok(false)))
    {
        return Err(AudioRuntimeError::Lifecycle(
            "audio permission has expired".into(),
        ));
    }
    Ok(())
}

impl AudioSessionRuntime {
    /// Open only the negotiated direction and bind its transport before readiness.
    pub async fn start(
        config: AudioSessionConfig,
        keys: MediaKeyMaterial,
        flow: AudioFlow,
    ) -> Result<Self, AudioRuntimeError> {
        Self::connect(config, keys, flow, None).await
    }

    /// Bind a media lease to this invitation's revocable local permission.
    /// Re-enabling a setting requires a new invitation and a new subscription.
    pub async fn start_with_permission(
        config: AudioSessionConfig,
        keys: MediaKeyMaterial,
        flow: AudioFlow,
        permission: watch::Receiver<()>,
    ) -> Result<Self, AudioRuntimeError> {
        Self::connect(config, keys, flow, Some(permission)).await
    }

    async fn connect(
        config: AudioSessionConfig,
        keys: MediaKeyMaterial,
        flow: AudioFlow,
        permission: Option<watch::Receiver<()>>,
    ) -> Result<Self, AudioRuntimeError> {
        require_permission(&permission)?;
        validate_lease(&config).map_err(AudioRuntimeError::Lifecycle)?;
        let transport = tokio::time::timeout(Duration::from_secs(5), async {
            let mut transport = UdpMediaTransport::connect(config.endpoint.clone()).await?;
            transport.start(config.relay_bind_policy).await?;
            Ok::<_, MediaTransportError>(transport)
        })
        .await
        .map_err(|_| AudioRuntimeError::Lifecycle("transport readiness timed out".into()))??;
        Self::prepare(
            config,
            keys,
            flow,
            AudioPath::Connected(transport),
            permission,
            false,
        )
        .await
    }

    /// Prepare an acknowledged WebRTC audio route. A lease refresh must
    /// preserve this room and local role without resetting the packet clock.
    #[cfg(feature = "webrtc")]
    pub async fn prepare_room<F, R>(
        config: AudioSessionConfig,
        keys: MediaKeyMaterial,
        flow: AudioFlow,
        permission: watch::Receiver<()>,
        lease: crate::webrtc::MediaRelayLease,
        renew: F,
    ) -> Result<Self, AudioRuntimeError>
    where
        F: Fn() -> R + Send + Sync + 'static,
        R: Future<Output = Result<crate::webrtc::MediaRelayLease, String>> + Send + 'static,
    {
        let permission = Some(permission);
        require_permission(&permission)?;
        validate_lease(&config).map_err(AudioRuntimeError::Lifecycle)?;
        if config.endpoint != (&lease.endpoint).into()
            || config.relay_bind_policy != RelayBindPolicy::RequireAcknowledgement
        {
            return Err(AudioRuntimeError::Lifecycle(
                "media route does not match the local role lease".into(),
            ));
        }
        let relay = tokio::time::timeout(
            Duration::from_secs(5),
            relay::Relay::open(lease, flow, renew),
        )
        .await
        .map_err(|_| AudioRuntimeError::Lifecycle("media route timed out".into()))?
        .map_err(AudioRuntimeError::Lifecycle)?;
        Self::prepare(
            config,
            keys,
            flow,
            AudioPath::Relay(Box::new(relay)),
            permission,
            false,
        )
        .await
    }

    pub(crate) async fn paired_viewer(
        session: String,
        mode: AudioMode,
        keys: MediaKeyMaterial,
        mut local: SocketAddr,
        peer: SocketAddr,
        permission: watch::Receiver<()>,
    ) -> Result<Self, AudioRuntimeError> {
        local.set_port(0);
        let socket = tokio::net::UdpSocket::bind(local).await.map_err(|source| {
            MediaTransportError::Socket {
                operation: "bind desktop audio",
                source,
            }
        })?;
        let bound = socket
            .local_addr()
            .map_err(|source| MediaTransportError::Socket {
                operation: "desktop audio address",
                source,
            })?;
        let config = AudioSessionConfig::new(
            session,
            mode,
            super::MediaEndpoint::direct(bound.ip().to_string(), bound.port()),
            super::MediaSessionRole::Initiator,
        );
        Self::prepare(
            config,
            keys,
            AudioFlow::ReceivePlayback,
            AudioPath::Viewer { socket, peer },
            Some(permission),
            true,
        )
        .await
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn paired_host(
        session: String,
        mode: AudioMode,
        keys: MediaKeyMaterial,
        local: SocketAddr,
        peer: SocketAddr,
        permission: watch::Receiver<()>,
    ) -> Result<Self, AudioRuntimeError> {
        let transport = UdpMediaTransport::paired_sender(local, peer).await?;
        let config = AudioSessionConfig::new(
            session,
            mode,
            transport.endpoint().clone(),
            super::MediaSessionRole::Responder,
        );
        Self::prepare(
            config,
            keys,
            AudioFlow::SendSystemAudio,
            AudioPath::Connected(transport),
            Some(permission),
            true,
        )
        .await
    }

    async fn prepare(
        config: AudioSessionConfig,
        keys: MediaKeyMaterial,
        flow: AudioFlow,
        path: AudioPath,
        permission: Option<watch::Receiver<()>>,
        paired: bool,
    ) -> Result<Self, AudioRuntimeError> {
        require_permission(&permission)?;
        validate_lease(&config).map_err(AudioRuntimeError::Lifecycle)?;
        let telemetry = Arc::new(Mutex::new(AudioRuntimeTelemetry::default()));
        let (stop, stopped) = watch::channel(false);
        let (state_tx, state) = watch::channel(AudioRuntimeState::Prepared);
        let (activation, activated) = watch::channel(false);
        let (bitrate, bitrate_rx) = mpsc::channel(4);
        let (focus_tx, focus) = mpsc::channel(1);
        let approval = permission.clone();
        let owned_config = config.clone();
        let owned_telemetry = telemetry.clone();
        let worker = match flow {
            AudioFlow::SendSystemAudio => {
                #[cfg(target_os = "linux")]
                {
                    path.destination().map_err(AudioRuntimeError::Lifecycle)?;
                    let mut sender = AudioSender::new(&config.session_id, config.mode, keys.send)?;
                    sender.set_route("PipeWire default output monitor");
                    let mut capture =
                        super::system_capture::SystemAudioCapture::open(config.profile()).await?;
                    tokio::spawn(async move {
                        let result = while_permitted(
                            permission,
                            path.run(activated.clone(), &owned_telemetry, async {
                                if !await_activation(activated, stopped.clone()).await {
                                    return Ok(());
                                }
                                state_tx.send_replace(AudioRuntimeState::Running);
                                run_send(
                                    &owned_config,
                                    &path,
                                    &mut capture,
                                    &mut sender,
                                    WorkerControl { stopped, focus },
                                    bitrate_rx,
                                    &owned_telemetry,
                                )
                                .await
                            }),
                        )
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
                    let result = while_permitted(
                        permission,
                        path.run(activated.clone(), &owned_telemetry, async {
                            if !await_activation(activated, stopped.clone()).await {
                                return Ok(());
                            }
                            state_tx.send_replace(AudioRuntimeState::Running);
                            run_receive(
                                &owned_config,
                                &path,
                                &mut playback,
                                &mut receiver,
                                WorkerControl { stopped, focus },
                                &owned_telemetry,
                            )
                            .await
                        }),
                    )
                    .await;
                    let cleanup = playback.close().await.map_err(|e| e.to_string());
                    finish(result, cleanup, state_tx)
                })
            }
        };
        Ok(Self {
            config,
            flow,
            permission: approval,
            telemetry,
            stop,
            activation,
            state,
            worker: Some(worker),
            bitrate,
            desktop_focus: paired.then_some(focus_tx),
        })
    }
    /// Enable media only after the matching control transaction was acknowledged.
    pub fn activate(&self) -> Result<(), AudioRuntimeError> {
        require_permission(&self.permission)?;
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
    /// Stop or reopen the native endpoint of this paired desktop. This is not
    /// a new grant: the original permission, delivery keys, socket and packet
    /// clocks remain authoritative. Other audio flows have no focus channel.
    pub async fn set_desktop_active(&self, active: bool) -> Result<(), AudioRuntimeError> {
        require_permission(&self.permission)?;
        let sender = self.desktop_focus.as_ref().ok_or_else(|| {
            AudioRuntimeError::Lifecycle("only paired desktop audio can change focus".into())
        })?;
        if !*self.activation.borrow() || *self.stop.borrow() {
            return Err(AudioRuntimeError::Lifecycle(
                "desktop audio is not active".into(),
            ));
        }
        let (reply, result) = oneshot::channel();
        sender
            .try_send(FocusRequest { active, reply })
            .map_err(|_| AudioRuntimeError::Lifecycle("desktop audio is busy or closed".into()))?;
        tokio::time::timeout(Duration::from_secs(8), result)
            .await
            .map_err(|_| AudioRuntimeError::Lifecycle("desktop audio focus timed out".into()))?
            .map_err(|_| {
                AudioRuntimeError::Lifecycle("audio owner stopped before focus change".into())
            })?
            .map_err(AudioRuntimeError::Lifecycle)?;
        require_permission(&self.permission)?;
        Ok(())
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
// The UI can revoke an audio grant during a pending approval or while the
// video path is blocked. Do not wait for another frame before stopping audio.
async fn while_permitted(
    permission: Option<watch::Receiver<()>>,
    operation: impl Future<Output = Result<(), String>>,
) -> Result<(), String> {
    let Some(mut permission) = permission else {
        return operation.await;
    };
    tokio::select! { biased;
        _ = permission.changed() => Ok(()),
        result = operation => result,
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
    path: &AudioPath,
    capture: &mut super::system_capture::SystemAudioCapture,
    sender: &mut AudioSender,
    control: WorkerControl,
    mut bitrate: mpsc::Receiver<BitrateRequest>,
    telemetry: &Mutex<AudioRuntimeTelemetry>,
) -> Result<(), String> {
    let WorkerControl {
        mut stopped,
        mut focus,
    } = control;
    let mut active = true;
    let transport = path.destination()?;
    let mut buffer = vec![0; super::transport::MAX_DATAGRAM_LEN];
    let mut ticker = tokio::time::interval(Duration::from_millis(100));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut refreshed = Instant::now();
    let mut last_frame = Instant::now();
    let mut encoder_and_prior_capture_drops = 0u64;
    loop {
        if *stopped.borrow() {
            return Ok(());
        }
        tokio::select! {
            biased;
            _ = stopped.changed() => return Ok(()),
            Some(change) = focus.recv() => {
                let result = async {
                    if active == change.active {
                        return Err("unexpected capture focus transition".to_string());
                    }
                    if active {
                        capture.close().await.map_err(|e|e.to_string())?;
                        encoder_and_prior_capture_drops = encoder_and_prior_capture_drops.saturating_add(capture.dropped_frames());
                        telemetry.lock().capture_drops = encoder_and_prior_capture_drops;
                        sender.retire_capture().map_err(|e|e.to_string())?;
                    } else {
                        *capture = super::system_capture::SystemAudioCapture::open(config.profile())
                            .await.map_err(|e|e.to_string())?;
                        last_frame = Instant::now();
                    }
                    active = change.active;
                    Ok(())
                }.await;
                change.finish(result)?;
            }
            _ = ticker.tick() => {
                path.check_lease(config)?;
                if active && last_frame.elapsed() >= Duration::from_secs(2) { return Err("system capture stopped producing frames".into()); }
                if matches!(path,AudioPath::Connected(_)) && refreshed.elapsed() >= RELAY_BINDING_REFRESH_INTERVAL {
                    refresh(transport).await?;
                    refreshed = Instant::now();
                }
            }
            Some(request) = bitrate.recv() => {
                let result = sender.set_bitrate(request.value).map_err(|e| e.to_string());
                let _ = request.reply.send(result);
            }
            read = path.receive(&mut buffer) => {
                let (read, _) = read?;
                if config.endpoint.normalized_relay_token().is_some() { relay_control(&buffer[..read])?; }
            }
            frame = capture.next_frame(), if active => {
                let frame = frame.map_err(|e| e.to_string())?;
                last_frame = Instant::now();
                encoder_and_prior_capture_drops = encoder_and_prior_capture_drops.saturating_add(sender.push_pcm(&frame));
                let datagrams = sender.drain_datagrams().map_err(|e| e.to_string())?;
                telemetry.lock().sample_encoder(
                    sender.telemetry(), encoder_and_prior_capture_drops.saturating_add(capture.dropped_frames())
                );
                for datagram in datagrams {
                    for copy in 0..sender.redundant_copy_count() {
                        if copy > 0 {
                            tokio::select! { _ = stopped.changed() => return Ok(()),
                                _ = tokio::time::sleep(sender.redundant_stagger()) => {} }
                        }
                        path.check_lease(config)?;
                        send_datagram(transport, &datagram).await?;
                        // Permission may be withdrawn during the stagger. Publish
                        // each completed send before yielding to cancellation.
                        telemetry.lock().record_transmission(copy);
                    }
                }
            }
        }
    }
}
async fn run_receive(
    config: &AudioSessionConfig,
    path: &AudioPath,
    playback: &mut AudioPlaybackStream,
    receiver: &mut AudioReceiver,
    control: WorkerControl,
    telemetry: &Mutex<AudioRuntimeTelemetry>,
) -> Result<(), String> {
    let mut buffer = vec![0; super::transport::MAX_DATAGRAM_LEN + 1];
    let WorkerControl {
        mut stopped,
        mut focus,
    } = control;
    let mut active = true;
    let mut last_audio: Option<Instant> = None;
    let mut completed = CompletedPlayback::default();
    // A full packet between drains can starve a double-buffered output
    // when a packet becomes eligible just after the tick. Poll twice per
    // packet without changing the negotiated jitter or codec clock.
    let mut ticker = tokio::time::interval(
        Duration::from_millis(u64::from(config.profile().frame_duration_ms)) / 2,
    );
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
            Some(change) = focus.recv() => {
                let result = async {
                    if active == change.active {
                        return Err("unexpected playback focus transition".to_string());
                    }
                    if active {
                        playback.close().await.map_err(|e| e.to_string())?;
                        completed.retire(&mut telemetry.lock(), playback.underruns(), playback.dropped_frames());
                    } else {
                        *playback = AudioPlaybackStream::open_default(config.profile()).await.map_err(|e| e.to_string())?;
                        receiver.set_route(playback.device_name());
                    }
                    receiver.retire_playback().map_err(|e| e.to_string())?;
                    telemetry.lock().receiving_audio = false;
                    last_audio = None;
                    active = change.active;
                    Ok(())
                }.await;
                change.finish(result)?;
            }
            _ = ticker.tick() => {
                path.check_lease(config)?;
                if !active { continue; }
                playback.check_health().map_err(|e| e.to_string())?;
                match path {
                    AudioPath::Connected(transport) if refreshed.elapsed() >= RELAY_BINDING_REFRESH_INTERVAL => {
                        refresh(transport).await?;
                        refreshed = Instant::now();
                    }
                    _ => {}
                }
                // A CPAL period and an Opus packet need not align. Drain only
                // complete packets into the remaining native queue capacity.
                let room = playback.remaining_samples();
                let queued = playback.queued_samples();
                let native_tail = playback.pending_device_time();
                for frame in receiver.drain_for_device(start.elapsed(), room, queued, native_tail).map_err(|e| e.to_string())? {
                    playback.submit(&frame).map_err(|e| e.to_string())?;
                }
                let mut counters = telemetry.lock();
                // A quiet Windows loopback device can stop producing samples.
                // Only the control connection and its lease own the session.
                counters.receiving_audio = last_audio.is_some_and(|t| t.elapsed() < Duration::from_secs(6));
                counters.receive = receiver.telemetry().clone();
                completed.sample(&mut counters, playback.underruns(), playback.dropped_frames());
            }
            read = path.receive(&mut buffer) => {
                let (read, source) = read?;
                if !path.accepts(source) || read > super::transport::MAX_DATAGRAM_LEN {
                    telemetry.lock().rejected_datagrams += 1;
                    continue;
                }
                if config.endpoint.normalized_relay_token().is_some() && relay_control(&buffer[..read])? { continue; }
                // Duplicates and unauthenticated traffic cannot signal activity.
                // A capture peer never controls a relay binding.
                use super::session::ReceiveOutcome;
                match receiver.accept_datagram(&buffer[..read], start.elapsed()) {
                    Ok(ReceiveOutcome::Buffered | ReceiveOutcome::EvictedOldest) => {
                        if !matches!(path, AudioPath::Connected(_)) &&
                            super::packet::peek_header(&buffer[..read]).map(|h| super::flags::mode_from_flags(h.flags))
                            .map_err(|e| e.to_string())? != Some(config.mode) {
                            return Err("authenticated desktop audio mode differs from the approved profile".into());
                        }
                        if active { last_audio = Some(Instant::now()); }
                    }
                    Ok(_) => {}
                    Err(_) => telemetry.lock().rejected_datagrams += 1,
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
    #[cfg(target_os = "linux")]
    #[test]
    fn a_stopped_redundant_copy_keeps_the_completed_primary_send() {
        let mut runtime = AudioRuntimeTelemetry::default();
        let mut encoder = MediaTelemetry::new("system output");
        encoder.encoded_packets = 1;
        runtime.sample_encoder(&encoder, 0);
        assert_eq!(runtime.send.sent_packets, 0);
        runtime.record_transmission(0);
        runtime.record_transmission(1);
        encoder.encoded_packets += 1;
        runtime.sample_encoder(&encoder, 1);
        assert_eq!(runtime.send.sent_packets, 1);
        runtime.record_transmission(0);
        assert_eq!(
            runtime.send,
            MediaTelemetry {
                sent_packets: 2,
                ..encoder
            }
        );
        assert_eq!(runtime.redundant_datagrams_sent, 1);
        assert_eq!(runtime.capture_drops, 1);
    }

    #[test]
    fn changing_focus_keeps_device_losses_without_recounting_live_callbacks() {
        let mut history = CompletedPlayback::default();
        let mut totals = AudioRuntimeTelemetry {
            receiving_audio: true,
            ..AudioRuntimeTelemetry::default()
        };
        history.sample(&mut totals, 1, 2);
        history.retire(&mut totals, 2, 3);
        assert!(!totals.receiving_audio);
        history.sample(&mut totals, 0, 0);
        assert_eq!((totals.playback_underruns, totals.playback_drops), (2, 3));
        history.sample(&mut totals, 0, 4);
        history.retire(&mut totals, 1, 5);
        history.sample(&mut totals, 3, 1);
        assert_eq!((totals.playback_underruns, totals.playback_drops), (6, 9));
    }

    #[test]
    fn a_lan_sender_may_choose_its_port_but_not_its_interface() {
        let v4 = "192.0.2.1:30".parse().unwrap();
        assert!(same_interface(v4, "192.0.2.1:30000".parse().unwrap()));
        assert!(!same_interface(v4, "192.0.2.2:30".parse().unwrap()));
        assert!(!same_interface(
            v4,
            "[::ffff:192.0.2.1]:30".parse().unwrap()
        ));
        let v6 = "[fe80::1%5]:123".parse().unwrap();
        assert!(same_interface(v6, "[fe80::1%5]:777".parse().unwrap()));
        assert!(!same_interface(v6, "[fe80::1%6]:777".parse().unwrap()));
    }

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
    async fn a_revoked_invitation_rejects_both_relay_directions_before_binding() {
        use crate::media::{MediaEndpoint, MediaEndpointRole, MediaSessionRole};
        let (close, permit) = watch::channel(());
        close.send_replace(());
        for flow in [AudioFlow::ReceivePlayback, AudioFlow::SendSystemAudio] {
            let config = AudioSessionConfig::new(
                "test",
                AudioMode::HighFidelity,
                MediaEndpoint::relayed("localhost", 42000, "unused"),
                MediaSessionRole::Initiator,
            );
            let keys = MediaKeyMaterial::derive(
                &[3; 32],
                &[4; 32],
                "test",
                &[2; 32],
                0,
                MediaEndpointRole::Initiator,
            )
            .unwrap();
            let outcome =
                AudioSessionRuntime::start_with_permission(config, keys, flow, permit.clone())
                    .await;
            assert!(
                matches!(outcome, Err(AudioRuntimeError::Lifecycle(message)) if message.contains("permission"))
            );
        }
    }

    #[tokio::test]
    async fn audio_revocation_is_terminal_even_when_preferences_are_restored() {
        let (close, permit) = watch::channel(());
        let active = tokio::spawn(while_permitted(
            Some(permit.clone()),
            std::future::pending(),
        ));
        tokio::task::yield_now().await;
        assert!(!active.is_finished());
        close.send_replace(());
        active.await.unwrap().unwrap();
        while_permitted(Some(permit), async {
            panic!("retired permission ran again")
        })
        .await
        .unwrap();
        assert_eq!(
            while_permitted(Some(close.subscribe()), async { Err("current".into()) }).await,
            Err("current".into())
        );
    }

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
