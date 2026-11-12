//! One Linux host worker owns capture, encoding, held input and optional system
//! audio. Its release path runs before the capture/portal resources disappear.
use super::*;
use skybridge_core::remote::{
    CaptureConfig, CaptureRegion, CapturedFrame, DisplayServer, EncoderConfig, KeyEvent,
    KeyEventType, MouseButton, MouseEvent, ScreenCapturer, UnifiedEncoder, UnifiedInputHandler,
};
use skybridge_core::webrtc::{
    ScreenDataWire, StreamConfigurationNegotiator, StreamConfigurationOutcome,
};
use tokio::sync::watch;

enum HostInput {
    Key(KeyboardEventWire),
    Mouse(MouseEventWire),
}
struct InputRequest {
    event: HostInput,
    reply: oneshot::Sender<Result<(), String>>,
}
pub(super) struct Host {
    commands: mpsc::Sender<InputRequest>,
    stop: watch::Sender<bool>,
    activate: watch::Sender<bool>,
    ready: oneshot::Receiver<Result<bool, String>>,
    worker: Option<tokio::task::JoinHandle<Result<(), String>>>,
    staged: StreamConfigurationNegotiator,
    config: StreamConfigurationWire,
    acknowledgement: StreamConfigurationAckWire,
    committed: bool,
}
impl Host {
    fn begin(
        config: StreamConfigurationWire,
        staged: StreamConfigurationNegotiator,
        acknowledgement: StreamConfigurationAckWire,
        handle: Arc<WebRtcCrossNetworkHandle>,
        state: super::super::WebRtcSessionState,
        #[cfg(feature = "audio")] media: MediaAccess,
    ) -> Self {
        let (commands, receiver) = mpsc::channel(64);
        let (stop, stopped) = watch::channel(false);
        let (activate, activated) = watch::channel(false);
        let (ready_tx, ready) = oneshot::channel();
        let owned_config = config.clone();
        let worker = tokio::spawn(async move {
            run_host(
                owned_config,
                handle,
                state,
                WorkerControl {
                    inputs: receiver,
                    stopped,
                    activated,
                    ready: Some(ready_tx),
                },
                #[cfg(feature = "audio")]
                media,
            )
            .await
        });
        Self {
            commands,
            stop,
            activate,
            ready,
            worker: Some(worker),
            staged,
            config,
            acknowledgement,
            committed: false,
        }
    }
    async fn input(&self, event: HostInput) -> Result<(), String> {
        if !self.committed {
            return Err("remote input arrived before stream commit".into());
        }
        let (reply, response) = oneshot::channel();
        self.commands
            .try_send(InputRequest { event, reply })
            .map_err(|_| "host input queue is closed or full")?;
        tokio::time::timeout(Duration::from_secs(2), response)
            .await
            .map_err(|_| "host input application timed out")?
            .map_err(|_| "host input owner stopped before acknowledgement")?
    }
    async fn close(&mut self) -> Result<(), String> {
        self.stop.send_replace(true);
        if let Some(worker) = self.worker.as_mut() {
            let result = tokio::time::timeout(Duration::from_secs(5), worker)
                .await
                .map_err(|_| "host resource cleanup timed out")?;
            self.worker.take();
            result.map_err(|e| format!("host worker failed: {e}"))??;
        }
        Ok(())
    }
}
impl Drop for Host {
    fn drop(&mut self) {
        self.stop.send_replace(true);
    }
}
impl SessionRemote {
    pub async fn receive_configuration(
        &mut self,
        config: StreamConfigurationWire,
        handle: &Arc<WebRtcCrossNetworkHandle>,
        state: &super::super::WebRtcSessionState,
    ) -> Result<(), String> {
        super::super::exact_trusted_webrtc_peer(handle, state).await?;
        if config.is_stop_request() && (self.committed.is_some() || self.pending.is_some()) {
            self.keys.clear();
            self.buttons.clear();
            self.retire();
            #[cfg(feature = "audio")]
            self.close_audio().await?;
            return Ok(());
        }
        if self.committed.is_some() || self.pending.is_some() {
            return Err("a session cannot host and view simultaneously".into());
        }
        #[cfg(feature = "audio")]
        if self.preparing.is_some() {
            return Err("viewer audio preparation is still active".into());
        }
        let settings = state.runtime_settings.require_current()?;
        if !settings.remote_desktop.allow_screen_sharing {
            return Err("local screen sharing is disabled".into());
        }
        if config.clipboard_sync_enabled && !clipboard_allowed(&settings) {
            return Err("local clipboard synchronization is disabled".into());
        }
        if config.audio_redirection_enabled == Some(true)
            && !settings.remote_desktop.audio_redirection
        {
            return Err("local system audio is disabled".into());
        }
        if !config.sent_at.is_finite()
            || config.target_frame_rate > 120
            || config.key_frame_interval < 1
            || config.key_frame_interval > 600
        {
            return Err("invalid stream timing configuration".into());
        }
        let mut staged = self.host_configuration.clone();
        match staged.ingest(config.clone(), now()?, cfg!(feature = "audio")) {
            StreamConfigurationOutcome::Rejected { reason } => Err(reason.to_string()),
            StreamConfigurationOutcome::Duplicate { .. } => {
                if !config.is_stop_request() {
                    let host = self
                        .host
                        .as_ref()
                        .filter(|host| host.committed)
                        .ok_or("duplicate stream has no committed resource owner")?;
                    send(
                        handle,
                        RemoteMessageTypeWire::StreamConfigurationAck,
                        &host.acknowledgement,
                    )
                    .await?;
                }
                Ok(())
            }
            StreamConfigurationOutcome::Accepted {
                mut acknowledgement,
                stop_requested,
                ..
            } => {
                if let Some(host) = self.host.as_ref()
                    && !host.committed
                {
                    if host.config == config {
                        return Ok(());
                    }
                    return Err("another host stream transaction is awaiting approval".into());
                }
                self.close_host().await?;
                if stop_requested {
                    self.host_configuration = staged;
                    self.retire();
                    return Ok(());
                }
                // Namespace confirmation is granted only after local input approval.
                acknowledgement.keyboard_code_namespace = None;
                self.host = Some(Host::begin(
                    config,
                    staged,
                    *acknowledgement,
                    handle.clone(),
                    state.clone(),
                    #[cfg(feature = "audio")]
                    self.media_access.clone(),
                ));
                self.entry.snapshot.lock().status = "对端请求共享屏幕，等待本机批准".into();
                Ok(())
            }
        }
    }
    pub async fn receive_key(&self, event: KeyboardEventWire) -> Result<(), String> {
        self.host
            .as_ref()
            .ok_or("keyboard input has no committed host stream")?
            .input(HostInput::Key(event))
            .await
    }
    pub async fn receive_mouse(&self, event: MouseEventWire) -> Result<(), String> {
        self.host
            .as_ref()
            .ok_or("pointer input has no committed host stream")?
            .input(HostInput::Mouse(event))
            .await
    }
    pub(super) async fn poll_host(
        &mut self,
        handle: &Arc<WebRtcCrossNetworkHandle>,
        state: &super::super::WebRtcSessionState,
    ) -> Result<(), String> {
        let Some(host) = self.host.as_mut() else {
            return Ok(());
        };
        if !host.committed {
            match host.ready.try_recv() {
                Ok(Ok(input)) => {
                    super::super::exact_trusted_webrtc_peer(handle, state).await?;
                    if input {
                        host.acknowledgement.keyboard_code_namespace =
                            host.config.keyboard_code_namespace.clone();
                    }
                    send(
                        handle,
                        RemoteMessageTypeWire::StreamConfigurationAck,
                        &host.acknowledgement,
                    )
                    .await?;
                    host.committed = true;
                    self.host_configuration = host.staged.clone();
                    host.activate.send_replace(true);
                    let mut snapshot = self.entry.snapshot.lock();
                    snapshot.generation = snapshot
                        .generation
                        .checked_add(1)
                        .ok_or("stream generation exhausted")?;
                    snapshot.revision = TrustStore::revision();
                    snapshot.clipboard = host.config.clipboard_sync_enabled;
                    snapshot.status = "正在共享本机屏幕".into();
                }
                Ok(Err(error)) => return Err(error),
                Err(oneshot::error::TryRecvError::Empty) => {}
                Err(oneshot::error::TryRecvError::Closed) => {
                    return Err("host worker ended before readiness".into());
                }
            }
        }
        if host
            .worker
            .as_ref()
            .is_some_and(|worker| worker.is_finished())
        {
            host.close().await?;
            return Err("host stream ended before its stop request".into());
        }
        Ok(())
    }
    pub(super) async fn close_host(&mut self) -> Result<(), String> {
        if let Some(host) = self.host.as_mut() {
            host.close().await?;
        }
        self.host.take();
        let mut snapshot = self.entry.snapshot.lock();
        snapshot.clipboard = false;
        Ok(())
    }
}
struct Resources {
    capturer: ScreenCapturer,
    frames: mpsc::Receiver<CapturedFrame>,
    encoder: UnifiedEncoder,
    input: Option<UnifiedInputHandler>,
    keys: BTreeSet<HidKey>,
    buttons: BTreeSet<u8>,
    geometry: (i32, i32, u32, u32),
    #[cfg(feature = "audio")]
    audio: Option<(skybridge_core::media::AudioSessionRuntime, Vec<u8>)>,
}
impl Resources {
    async fn close(&mut self) -> Result<(), String> {
        let mut errors = Vec::new();
        if let Some(input) = self.input.as_ref() {
            for key in &self.keys {
                if let Err(error) = input
                    .send_key(&KeyEvent::physical(*key, KeyEventType::KeyUp))
                    .await
                {
                    errors.push(format!("key release failed: {error}"));
                }
            }
            for button in &self.buttons {
                if let Err(error) = input
                    .send_mouse(&MouseEvent::button_up(
                        if *button == 1 {
                            MouseButton::Left
                        } else {
                            MouseButton::Right
                        },
                        0,
                        0,
                    ))
                    .await
                {
                    errors.push(format!("button release failed: {error}"));
                }
            }
        }
        self.keys.clear();
        self.buttons.clear();
        #[cfg(feature = "audio")]
        if let Some((audio, _)) = self.audio.as_mut()
            && let Err(error) = audio.stop().await
        {
            errors.push(error.to_string());
        }
        if let Err(error) = self.capturer.stop().await {
            errors.push(format!("capture cleanup failed: {error}"));
        }
        if let Err(error) = self.encoder.shutdown().await {
            errors.push(format!("encoder cleanup failed: {error}"));
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
    async fn input(
        &mut self,
        event: HostInput,
        config: &StreamConfigurationWire,
    ) -> Result<(), String> {
        let input = self.input.as_ref().ok_or("input was not locally granted")?;
        match event {
            HostInput::Key(event) => {
                let key = event
                    .physical_key(config.keyboard_code_namespace.as_deref())
                    .map_err(|e| e.to_string())?;
                let kind = match event.event_type {
                    KeyboardEventTypeWire::KeyDown => KeyEventType::KeyDown,
                    KeyboardEventTypeWire::KeyUp => {
                        if !self.keys.contains(&key) {
                            return Ok(());
                        }
                        KeyEventType::KeyUp
                    }
                };
                input
                    .send_key(&KeyEvent::physical(key, kind))
                    .await
                    .map_err(|e| e.to_string())?;
                if kind == KeyEventType::KeyDown {
                    self.keys.insert(key);
                } else {
                    self.keys.remove(&key);
                }
            }
            HostInput::Mouse(event) => {
                if !event.timestamp.is_finite()
                    || !(0.0..=1.0).contains(&event.x)
                    || !(0.0..=1.0).contains(&event.y)
                {
                    return Err("invalid normalized pointer event".into());
                }
                let (origin_x, origin_y, width, height) = self.geometry;
                let (x, y) = (
                    origin_x + (event.x * f64::from(width.saturating_sub(1))).round() as i32,
                    origin_y + (event.y * f64::from(height.saturating_sub(1))).round() as i32,
                );
                input
                    .send_mouse(&MouseEvent::move_to(x, y))
                    .await
                    .map_err(|e| e.to_string())?;
                let transition = match event.event_type {
                    MouseEventTypeWire::MouseMoved => return Ok(()),
                    MouseEventTypeWire::LeftMouseDown => {
                        MouseEvent::button_down(MouseButton::Left, x, y)
                    }
                    MouseEventTypeWire::LeftMouseUp => {
                        MouseEvent::button_up(MouseButton::Left, x, y)
                    }
                    MouseEventTypeWire::RightMouseDown => {
                        MouseEvent::button_down(MouseButton::Right, x, y)
                    }
                    MouseEventTypeWire::RightMouseUp => {
                        MouseEvent::button_up(MouseButton::Right, x, y)
                    }
                    MouseEventTypeWire::ScrollUp => MouseEvent::scroll(0, -1, x, y),
                    MouseEventTypeWire::ScrollDown => MouseEvent::scroll(0, 1, x, y),
                };
                input
                    .send_mouse(&transition)
                    .await
                    .map_err(|e| e.to_string())?;
                match event.event_type {
                    MouseEventTypeWire::LeftMouseDown => {
                        self.buttons.insert(1);
                    }
                    MouseEventTypeWire::RightMouseDown => {
                        self.buttons.insert(3);
                    }
                    MouseEventTypeWire::LeftMouseUp => {
                        self.buttons.remove(&1);
                    }
                    MouseEventTypeWire::RightMouseUp => {
                        self.buttons.remove(&3);
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }
}
async fn approve(
    config: &StreamConfigurationWire,
    state: &super::super::WebRtcSessionState,
    handle: &Arc<WebRtcCrossNetworkHandle>,
    stopped: &mut watch::Receiver<bool>,
) -> Result<bool, String> {
    let peer = super::super::exact_trusted_webrtc_peer(handle, state).await?;
    let settings = state.runtime_settings.require_current()?;
    let input = settings.remote_desktop.allow_control
        && config.keyboard_code_namespace.as_deref()
            == Some(skybridge_core::remote::keyboard::KEYBOARD_NAMESPACE);
    if !settings.remote_desktop.require_confirmation {
        return Ok(input);
    }
    let id = super::super::new_local_prompt_id();
    let (decision_tx, decision) = oneshot::channel();
    state
        .ui_tx
        .try_send(super::super::UiEvent::ScreenSharingPrompt {
            connection_id: id.clone(),
            sender_device_id: peer.device_id.clone(),
            decision_tx,
        })
        .map_err(|_| "screen permission UI is unavailable")?;
    let result = super::super::await_local_binary_approval(
        decision,
        Some(stopped),
        &state.runtime_settings,
        tokio::time::Instant::now() + super::super::INBOUND_APPROVAL_DEADLINE,
    )
    .await;
    let _ = state
        .ui_tx
        .try_send(super::super::UiEvent::ScreenSharingDismissed { connection_id: id });
    if !result? {
        return Err("local user declined screen sharing".into());
    }
    if input {
        let id = super::super::new_local_prompt_id();
        let (decision_tx, decision) = oneshot::channel();
        state
            .ui_tx
            .try_send(super::super::UiEvent::RemoteControlPrompt {
                prompt_id: id.clone(),
                sender_device_id: Some(peer.device_id),
                sender_device_name: None,
                decision_tx,
            })
            .map_err(|_| "input permission UI is unavailable")?;
        let result = super::super::await_local_binary_approval(
            decision,
            Some(stopped),
            &state.runtime_settings,
            tokio::time::Instant::now() + super::super::INBOUND_APPROVAL_DEADLINE,
        )
        .await;
        let _ = state
            .ui_tx
            .try_send(super::super::UiEvent::RemoteControlDismissed { prompt_id: id });
        return result;
    }
    Ok(false)
}
struct WorkerControl {
    inputs: mpsc::Receiver<InputRequest>,
    stopped: watch::Receiver<bool>,
    activated: watch::Receiver<bool>,
    ready: Option<oneshot::Sender<Result<bool, String>>>,
}
async fn run_host(
    config: StreamConfigurationWire,
    handle: Arc<WebRtcCrossNetworkHandle>,
    state: super::super::WebRtcSessionState,
    mut control: WorkerControl,
    #[cfg(feature = "audio")] media: MediaAccess,
) -> Result<(), String> {
    let preparation = prepare(
        &config,
        &handle,
        &state,
        &mut control.stopped,
        #[cfg(feature = "audio")]
        media,
    )
    .await;
    let (mut resources, first, input_allowed) = match preparation {
        Ok(resources) => resources,
        Err(error) => {
            if let Some(ready) = control.ready.take() {
                let _ = ready.send(Err(error.clone()));
            }
            return Err(error);
        }
    };
    if let Some(ready) = control.ready.take() {
        let _ = ready.send(Ok(input_allowed));
    }
    let result = host_loop(&config, &handle, &state, &mut resources, first, control).await;
    let cleanup = resources.close().await;
    match (result, cleanup) {
        (Ok(()), result) | (result, Ok(())) => result,
        (Err(error), Err(cleanup)) => Err(format!("{error}; {cleanup}")),
    }
}
async fn prepare(
    config: &StreamConfigurationWire,
    handle: &Arc<WebRtcCrossNetworkHandle>,
    state: &super::super::WebRtcSessionState,
    stopped: &mut watch::Receiver<bool>,
    #[cfg(feature = "audio")] media: MediaAccess,
) -> Result<(Resources, CapturedFrame, bool), String> {
    let input_allowed = approve(config, state, handle, stopped).await?;
    let settings = state.runtime_settings.require_current()?;
    if state.closed.load(Ordering::Acquire)
        || *stopped.borrow()
        || !settings.remote_desktop.allow_screen_sharing
    {
        return Err("screen sharing permission was revoked".into());
    }
    if !config
        .supported_video_formats
        .iter()
        .any(|format| format.eq_ignore_ascii_case("h264"))
    {
        return Err("this Linux host requires an H.264-capable viewer".into());
    }
    let mut capturer = ScreenCapturer::new().map_err(|e| e.to_string())?;
    capturer.initialize().await.map_err(|e| e.to_string())?;
    let screens = capturer.get_screens().await.map_err(|e| e.to_string())?;
    let screen = if let Some(id) = config.capture_display_id {
        screens.iter().find(|screen| screen.id == id)
    } else {
        screens
            .iter()
            .find(|screen| screen.is_primary)
            .or_else(|| screens.first())
    }
    .ok_or("requested capture display is unavailable")?;
    if screen.width == 0
        || screen.height == 0
        || screen.width > 8192
        || screen.height > 8192
        || screen.x.checked_add(screen.width as i32).is_none()
        || screen.y.checked_add(screen.height as i32).is_none()
    {
        return Err("invalid capture geometry".into());
    }
    let x11 = capturer.display_server() == DisplayServer::X11;
    let geometry = (
        if x11 { screen.x } else { 0 },
        if x11 { screen.y } else { 0 },
        screen.width,
        screen.height,
    );
    let capture_config = CaptureConfig {
        target_fps: settings
            .remote_desktop
            .framerate
            .min(config.target_frame_rate as u32)
            .max(1),
        screen_id: Some(screen.id),
        region: x11.then_some(CaptureRegion {
            x: screen.x,
            y: screen.y,
            width: screen.width,
            height: screen.height,
        }),
        ..Default::default()
    };
    let frames = match capturer.start(&capture_config).await {
        Ok(frames) => frames,
        Err(error) => {
            let cleanup = capturer.stop().await;
            return Err(format!(
                "capture start failed: {error}; cleanup={cleanup:?}"
            ));
        }
    };
    let encoder_config = EncoderConfig {
        framerate: capture_config.target_fps,
        keyframe_interval: config.key_frame_interval as u32,
        bitrate: settings
            .remote_desktop
            .bitrate_mbps
            .saturating_mul(1_000_000),
        ..Default::default()
    };
    let encoder = match UnifiedEncoder::new(encoder_config) {
        Ok(encoder) => encoder,
        Err(error) => {
            let cleanup = capturer.stop().await;
            return Err(format!(
                "encoder creation failed: {error}; cleanup={cleanup:?}"
            ));
        }
    };
    let mut resources = Resources {
        capturer,
        frames,
        encoder,
        input: None,
        keys: BTreeSet::new(),
        buttons: BTreeSet::new(),
        geometry,
        #[cfg(feature = "audio")]
        audio: None,
    };
    let setup = async {
        let first = tokio::time::timeout(Duration::from_secs(5), resources.frames.recv())
            .await
            .map_err(|_| "first capture frame timed out")?
            .ok_or("capture ended before the first frame")?;
        resources
            .encoder
            .initialize(first.width, first.height)
            .await
            .map_err(|e| e.to_string())?;
        if input_allowed {
            super::super::ensure_input_handler(&mut resources.input).await?;
        }
        #[cfg(feature = "audio")]
        if config.audio_redirection_enabled == Some(true) {
            if !settings.remote_desktop.audio_redirection {
                return Err("system audio permission is disabled".into());
            }
            let lease = tokio::select! { biased;
                _ = stopped.changed() => return Err("system audio setup was cancelled".to_string()),
                lease = media.local_lease() => lease?,
            };
            let media_id = config
                .media_session_id
                .as_deref()
                .ok_or("media session ID is missing")?;
            let (keys, transcript, role) = handle
                .bind_media_keys(media_id)
                .await
                .map_err(|e| e.to_string())?;
            let audio_config = skybridge_core::media::AudioSessionConfig::new(
                media_id,
                config.requested_media_audio_mode(),
                (&lease.endpoint).into(),
                role,
            );
            let audio = skybridge_core::media::AudioSessionRuntime::start(
                audio_config,
                keys,
                skybridge_core::media::AudioFlow::SendSystemAudio,
            )
            .await
            .map_err(|e| e.to_string())?;
            resources.audio = Some((audio, transcript));
        }
        Ok::<_, String>(first)
    }
    .await;
    match setup {
        Ok(first) => Ok((resources, first, input_allowed)),
        Err(error) => match resources.close().await {
            Ok(()) => Err(error),
            Err(cleanup) => Err(format!("{error}; {cleanup}")),
        },
    }
}
async fn host_loop(
    config: &StreamConfigurationWire,
    handle: &Arc<WebRtcCrossNetworkHandle>,
    state: &super::super::WebRtcSessionState,
    resources: &mut Resources,
    first: CapturedFrame,
    mut control: WorkerControl,
) -> Result<(), String> {
    while !*control.activated.borrow() {
        if *control.stopped.borrow() || state.closed.load(Ordering::Acquire) {
            return Ok(());
        }
        tokio::select! { biased; _ = control.stopped.changed() => return Ok(()), changed = control.activated.changed() => { if changed.is_err() { return Ok(()); } } }
    }
    #[cfg(feature = "audio")]
    if let Some((audio, _)) = resources.audio.as_ref() {
        audio.activate().map_err(|e| e.to_string())?;
    }
    let mut pending = Some(first);
    let mut policy = tokio::time::interval(Duration::from_millis(100));
    policy.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        if *control.stopped.borrow() || state.closed.load(Ordering::Acquire) {
            return Ok(());
        }
        tokio::select! { biased;
            _ = control.stopped.changed() => return Ok(()),
            _ = policy.tick() => {
                super::super::exact_trusted_webrtc_peer(handle,state).await?;
                let settings = state.runtime_settings.require_current()?;
                if !settings.remote_desktop.allow_screen_sharing || (resources.input.is_some() && !settings.remote_desktop.allow_control)
                    || (config.clipboard_sync_enabled && !clipboard_allowed(&settings)) { return Err("host permission was revoked".into()); }
                #[cfg(feature="audio")]
                if let Some((audio,transcript)) = resources.audio.as_ref() {
                    if !settings.remote_desktop.audio_redirection || !handle.media_binding_is_current(transcript).await { return Err("host audio authority was revoked or replaced".into()); }
                    if let skybridge_core::media::AudioRuntimeState::Failed(reason) = audio.state() { return Err(reason); }
                }
            }
            Some(request) = control.inputs.recv() => {
                super::super::exact_trusted_webrtc_peer(handle,state).await?;
                if !state.runtime_settings.require_current()?.remote_desktop.allow_control { return Err("input permission was revoked".into()); }
                if request.reply.is_closed() { return Err("input request expired before application".into()); }
                let result = resources.input(request.event, config).await;
                let _ = request.reply.send(result.clone()); result?;
            }
            frame = async { match pending.take() { Some(frame) => Some(frame), None => resources.frames.recv().await } } => {
                let frame = frame.ok_or("capture frame stream ended unexpectedly")?;
                if (frame.width,frame.height) != (resources.geometry.2,resources.geometry.3) { return Err("capture geometry changed; a new stream transaction is required".into()); }
                let encoded = resources.encoder.encode(&frame).await.map_err(|e| e.to_string())?;
                if *control.stopped.borrow() || state.closed.load(Ordering::Acquire) { return Ok(()); }
                let payload = ScreenDataWire { width: encoded.width as i32, height: encoded.height as i32, image_data: encoded.data,
                    timestamp: now()?, format: Some("h264".into()), is_sync_frame: Some(encoded.is_keyframe), sequence_number: Some(frame.frame_number) };
                send(handle, RemoteMessageTypeWire::ScreenData, &payload).await?;
            }
        }
    }
}
