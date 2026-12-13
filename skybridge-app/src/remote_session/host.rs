//! One Linux host worker owns capture, encoding, held input and optional system
//! audio. Its release path runs before the capture/portal resources disappear.
mod delivery;
#[cfg(target_os = "linux")]
mod desktop;
use super::*;
#[cfg(target_os = "linux")]
pub(super) use desktop::DesktopMedia;
use skybridge_core::remote::{
    CaptureConfig, CaptureRegion, CapturedFrame, DisplayServer, EncoderConfig, KeyEvent,
    KeyEventType, MouseButton, MouseEvent, ScreenCapturer, UnifiedEncoder, UnifiedInputHandler,
};
use skybridge_core::webrtc::{
    ScreenDataWire, StreamConfigurationNegotiator, StreamConfigurationOutcome,
};
use tokio::sync::watch;

const DESKTOP_DECISION_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScreenApproval {
    Declined,
    View,
    Control,
}

impl ScreenApproval {
    fn accept(
        self,
        config: &StreamConfigurationWire,
        ack: &mut StreamConfigurationAckWire,
    ) -> Result<bool, String> {
        match self {
            Self::Declined => Err("a declined screen cannot be acknowledged".into()),
            Self::View => {
                ack.keyboard_code_namespace = None;
                ack.control_access = Some(skybridge_core::webrtc::RemoteControlAccessWire {
                    version: 1,
                    revision: 1,
                    role: "observer".into(),
                    lease: None,
                });
                Ok(false)
            }
            Self::Control => {
                if config.keyboard_code_namespace.as_deref()
                    != Some(skybridge_core::remote::keyboard::KEYBOARD_NAMESPACE)
                {
                    return Err("the viewer has not negotiated physical input".into());
                }
                ack.keyboard_code_namespace = config.keyboard_code_namespace.clone();
                Ok(config.clipboard_sync_enabled)
            }
        }
    }
}

enum HostInput {
    Key(KeyboardEventWire),
    Mouse(MouseEventWire),
}
struct InputRequest {
    event: HostInput,
    reply: oneshot::Sender<Result<(), String>>,
}
// Keep the subscription that existed when this invitation arrived. A fast
// disable/re-enable must not restore a pending prompt or a running share.
#[derive(Clone)]
struct Invitation {
    screen: watch::Receiver<()>,
    audio: Option<watch::Receiver<()>>,
}
impl Invitation {
    fn new(settings: &crate::RuntimeSettings, audio: bool) -> Result<Self, String> {
        let screen = settings.webrtc_screen_permission()?;
        let audio = if audio {
            Some(settings.desktop_audio_permission()?.1)
        } else {
            None
        };
        Ok(Self { screen, audio })
    }

    fn current(&self) -> bool {
        matches!(self.screen.has_changed(), Ok(false))
            && self
                .audio
                .as_ref()
                .is_none_or(|audio| matches!(audio.has_changed(), Ok(false)))
    }
}
pub(super) struct Host {
    invitation: Invitation,
    commands: mpsc::Sender<InputRequest>,
    stop: watch::Sender<bool>,
    activate: watch::Sender<bool>,
    ready: oneshot::Receiver<Result<ScreenApproval, String>>,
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
        #[cfg(target_os = "linux")] ticket: host_access::Ticket,
        handle: Arc<WebRtcCrossNetworkHandle>,
        state: super::super::WebRtcSessionState,
        #[cfg(feature = "audio")] media: MediaAccess,
    ) -> Result<Self, String> {
        let invitation = Invitation::new(
            &state.runtime_settings,
            config.audio_redirection_enabled == Some(true),
        )?;
        let worker_invitation = invitation.clone();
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
                #[cfg(target_os = "linux")]
                ticket,
                WorkerControl {
                    invitation: worker_invitation,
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
        Ok(Self {
            invitation,
            commands,
            stop,
            activate,
            ready,
            worker: Some(worker),
            staged,
            config,
            acknowledgement,
            committed: false,
        })
    }
    async fn input(&self, event: HostInput) -> Result<(), String> {
        if !self.committed || !self.invitation.current() {
            return Err("remote input requires a current committed stream".into());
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
        if !config.is_stop_request() && !settings.remote_desktop.allows_webrtc_screen() {
            // Stop only the requested screen. Other room services retain
            // their own authorization and completion rules.
            send_screen_stop(handle).await?;
            self.entry.snapshot.lock().status = session_text(
                "本机已关闭屏幕共享或 UDP 传输",
                "Screen sharing or UDP is off",
                "画面共有または UDP が無効です",
            )
            .into();
            return Ok(());
        }
        if !config.is_stop_request()
            && config.audio_redirection_enabled == Some(true)
            && (!cfg!(feature = "audio") || !settings.remote_desktop.allows_desktop_audio())
        {
            send_screen_stop(handle).await?;
            self.entry.snapshot.lock().status = session_text(
                "本机未允许共享系统声音",
                "System audio sharing is off",
                "システム音声の共有は無効です",
            )
            .into();
            return Ok(());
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
                    && !stop_requested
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
                // This lane has no per-event lease. Its entire media worker,
                // including native cleanup, must have exclusive ownership.
                #[cfg(target_os = "linux")]
                let ticket = match self.registry.hosts.reserve(self.entry.clone(), None) {
                    Ok(ticket) => ticket,
                    Err(reason) => {
                        send_screen_stop(handle).await?;
                        self.entry.snapshot.lock().status = reason;
                        return Ok(());
                    }
                };
                // Namespace confirmation is granted only after local input approval.
                acknowledgement.keyboard_code_namespace = None;
                self.host = Some(Host::begin(
                    config,
                    staged,
                    *acknowledgement,
                    #[cfg(target_os = "linux")]
                    ticket,
                    handle.clone(),
                    state.clone(),
                    #[cfg(feature = "audio")]
                    self.media_access.clone(),
                )?);
                self.entry.snapshot.lock().status = session_text(
                    "对端请求共享屏幕，等待本机批准",
                    "Review the incoming screen request",
                    "画面共有の要求を確認してください",
                )
                .into();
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
        if !host.invitation.current() {
            self.stop(handle).await?;
            self.entry.snapshot.lock().status = session_text(
                "本次共享权限已撤销",
                "Sharing permission was withdrawn",
                "共有の許可が取り消されました",
            )
            .into();
            return Ok(());
        }
        if !host.committed {
            match host.ready.try_recv() {
                Ok(Ok(ScreenApproval::Declined)) => {
                    self.close_host().await?;
                    send_screen_stop(handle).await?;
                    self.entry.snapshot.lock().status = session_text(
                        "本次未共享屏幕",
                        "Screen sharing declined",
                        "画面共有を拒否しました",
                    )
                    .into();
                    return Ok(());
                }
                Ok(Ok(approval)) => {
                    super::super::exact_trusted_webrtc_peer(handle, state).await?;
                    let settings = state.runtime_settings.require_current()?;
                    if !host.invitation.current()
                        || !still_allowed(&settings, &host.config, approval)
                    {
                        self.close_host().await?;
                        send_screen_stop(handle).await?;
                        self.entry.snapshot.lock().status = session_text(
                            "本次共享权限已变更",
                            "Sharing permissions changed",
                            "共有の許可が変更されました",
                        )
                        .into();
                        return Ok(());
                    }
                    let clipboard = approval.accept(&host.config, &mut host.acknowledgement)?;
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
                    snapshot.clipboard = clipboard;
                    snapshot.status = if clipboard {
                        session_text(
                            "正在共享屏幕、控制和剪贴板",
                            "Sharing screen, control and clipboard",
                            "画面、操作、クリップボードを共有中",
                        )
                    } else if approval == ScreenApproval::Control {
                        session_text(
                            "正在共享屏幕并允许控制",
                            "Sharing screen with control",
                            "画面を共有中、操作を許可しています",
                        )
                    } else {
                        session_text(
                            "正在共享屏幕，仅限查看",
                            "Sharing screen for viewing only",
                            "閲覧のみで画面を共有中",
                        )
                    }
                    .into();
                    if host.invitation.audio.is_some() {
                        snapshot.status.push_str(session_text(
                            " · 正在共享系统声音",
                            " · Sharing system audio",
                            " · システム音声を共有中",
                        ));
                    }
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
// Both peers may cap output resolution. Input coordinates remain relative to the full source display.
fn frame_size(
    source: (u32, u32),
    requested: Option<(u32, u32)>,
    local: Option<(u32, u32)>,
) -> Result<(u32, u32), String> {
    let (w, h) = source;
    if !(2..=8192).contains(&w) || !(2..=8192).contains(&h) {
        return Err("unsupported capture size".into());
    }
    let mut bounds = source;
    for limit in [requested, local].into_iter().flatten() {
        bounds.0 = bounds.0.min(limit.0);
        bounds.1 = bounds.1.min(limit.1);
    }
    let size = if bounds.0 * h <= bounds.1 * w {
        (bounds.0, bounds.0 * h / w)
    } else {
        (bounds.1 * w / h, bounds.1)
    };
    let even = (size.0 & !1, size.1 & !1);
    if even.0 == 0 || even.1 == 0 {
        return Err("video bounds cannot represent the selected screen".into());
    }
    Ok(even)
}

fn scale_frame(mut frame: CapturedFrame, size: (u32, u32)) -> Result<CapturedFrame, String> {
    use image::{
        RgbImage, RgbaImage,
        imageops::{FilterType, resize},
    };
    let (w, h) = (frame.width, frame.height);
    if (w, h) == size {
        return Ok(frame);
    }
    let channels = frame.format.bytes_per_pixel();
    if w as usize * h as usize * channels != frame.data.len() {
        return Err("incomplete source frame".into());
    }
    let pixels = std::mem::take(&mut frame.data);
    frame.data = if channels == 4 {
        let image = RgbaImage::from_raw(w, h, pixels).ok_or("invalid four-channel source frame")?;
        resize(&image, size.0, size.1, FilterType::Triangle).into_raw()
    } else {
        let image = RgbImage::from_raw(w, h, pixels).ok_or("invalid three-channel source frame")?;
        resize(&image, size.0, size.1, FilterType::Triangle).into_raw()
    };
    (frame.width, frame.height) = size;
    Ok(frame)
}

// Capture backends number their own samples differently. The desktop
// protocol counts only emitted pictures, starting at one in each stream.
#[derive(Default)]
struct PictureSequence(u64);

impl PictureSequence {
    fn advance(&mut self, sync: bool) -> Result<u64, String> {
        if self.0 == 0 && !sync {
            return Err("desktop did not begin with a complete keyframe".into());
        }
        self.0 = self
            .0
            .checked_add(1)
            .ok_or("desktop frame sequence exhausted")?;
        Ok(self.0)
    }
}

struct Resources {
    pictures: PictureSequence,
    capturer: ScreenCapturer,
    frames: mpsc::Receiver<CapturedFrame>,
    // One encoder and at most one outstanding operation per host. The
    // owned guard also serializes shutdown with a cancelled frame job.
    encoder: Arc<tokio::sync::Mutex<UnifiedEncoder>>,
    framerate: u32,
    encoded_size: (u32, u32),
    input: Option<UnifiedInputHandler>,
    keys: BTreeSet<HidKey>,
    buttons: BTreeSet<u8>,
    geometry: (i32, i32, u32, u32),
    #[cfg(feature = "audio")]
    audio: Option<(skybridge_core::media::AudioSessionRuntime, Vec<u8>)>,
}
impl Resources {
    fn input_released(&self) -> bool {
        self.keys.is_empty() && self.buttons.is_empty()
    }

    // Keep failed transitions for the final shutdown attempt. Never
    // re-send a release which has already succeeded.
    async fn release_held(&mut self) -> Result<(), String> {
        if self.input_released() {
            return Ok(());
        }
        let mut errors = Vec::new();
        if let Some(input) = self.input.as_ref() {
            for key in self.keys.clone() {
                if let Err(error) = input
                    .send_key(&KeyEvent::physical(key, KeyEventType::KeyUp))
                    .await
                {
                    errors.push(format!("key release failed: {error}"));
                } else {
                    self.keys.remove(&key);
                }
            }
            for button in self.buttons.clone() {
                if let Err(error) = input
                    .send_mouse(&MouseEvent::button_up(
                        if button == 1 {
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
                } else {
                    self.buttons.remove(&button);
                }
            }
        } else {
            return Err("held input has no native owner".into());
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
    async fn close(&mut self) -> Result<(), String> {
        let mut errors = Vec::new();
        if let Err(reason) = self.release_held().await {
            errors.push(reason);
        }
        #[cfg(feature = "audio")]
        if let Some((audio, _)) = self.audio.as_mut()
            && let Err(error) = audio.stop().await
        {
            errors.push(error.to_string());
        }
        if let Err(error) = self.capturer.stop().await {
            errors.push(format!("capture cleanup failed: {error}"));
        }
        if let Err(error) = self.encoder.lock().await.shutdown().await {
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
        keyboard_namespace: Option<&str>,
    ) -> Result<(), String> {
        let input = self.input.as_ref().ok_or("input was not locally granted")?;
        match event {
            HostInput::Key(event) => {
                let key = event
                    .physical_key(keyboard_namespace)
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
fn can_control(settings: &crate::AppSettings, config: &StreamConfigurationWire) -> bool {
    settings.remote_desktop.allow_control
        && config.keyboard_code_namespace.as_deref()
            == Some(skybridge_core::remote::keyboard::KEYBOARD_NAMESPACE)
        && (!config.clipboard_sync_enabled || clipboard_allowed(settings))
}

fn still_allowed(
    settings: &crate::AppSettings,
    config: &StreamConfigurationWire,
    decision: ScreenApproval,
) -> bool {
    settings.remote_desktop.allows_webrtc_screen()
        && (decision == ScreenApproval::View
            || (decision == ScreenApproval::Control && can_control(settings, config)))
        && (config.audio_redirection_enabled != Some(true)
            || settings.remote_desktop.allows_desktop_audio())
}

fn requires_confirmation(settings: &crate::AppSettings, config: &StreamConfigurationWire) -> bool {
    settings.remote_desktop.require_confirmation
        || config.audio_redirection_enabled == Some(true)
        || (can_control(settings, config) && config.clipboard_sync_enabled)
}

async fn approve(
    mut display: Option<crate::sharing_display::Review>,
    config: &StreamConfigurationWire,
    state: &super::super::WebRtcSessionState,
    handle: &Arc<WebRtcCrossNetworkHandle>,
    stopped: &mut watch::Receiver<bool>,
) -> Result<ScreenApproval, String> {
    let peer = super::super::exact_trusted_webrtc_peer(handle, state).await?;
    let settings = state.runtime_settings.require_current()?;
    let input = can_control(&settings, config);
    if display.is_none() && !requires_confirmation(&settings, config) {
        return Ok(if input {
            ScreenApproval::Control
        } else {
            ScreenApproval::View
        });
    }
    // All decisions share a single deadline. Screen permission never implies sound.
    let deadline = tokio::time::Instant::now() + DESKTOP_DECISION_TIMEOUT;
    let sound = config.audio_redirection_enabled == Some(true);
    for &system_audio in if sound {
        &[false, true][..]
    } else {
        &[false][..]
    } {
        let id = super::super::new_local_prompt_id();
        let (decision_tx, decision) = oneshot::channel();
        state
            .ui_tx
            .try_send(super::super::UiEvent::ScreenSharingPrompt {
                connection_id: id.clone(),
                display: display.take(),
                system_audio,
                sender_device_id: peer.device_id.clone(),
                decision_tx,
            })
            .map_err(|_| "screen permission UI is unavailable")?;
        let result = super::super::await_local_binary_approval(
            decision,
            Some(&mut *stopped),
            &state.runtime_settings,
            deadline,
        )
        .await;
        let _ = state
            .ui_tx
            .try_send(super::super::UiEvent::ScreenSharingDismissed { connection_id: id });
        if *stopped.borrow() || !result? {
            return Ok(ScreenApproval::Declined);
        }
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
                clipboard: config.clipboard_sync_enabled,
                decision_tx,
            })
            .map_err(|_| "input permission UI is unavailable")?;
        let result = super::super::await_local_binary_approval(
            decision,
            Some(stopped),
            &state.runtime_settings,
            deadline,
        )
        .await;
        let _ = state
            .ui_tx
            .try_send(super::super::UiEvent::RemoteControlDismissed { prompt_id: id });
        if *stopped.borrow() {
            return Ok(ScreenApproval::Declined);
        }
        if result? {
            return Ok(ScreenApproval::Control);
        }
    }
    Ok(ScreenApproval::View)
}
struct WorkerControl {
    invitation: Invitation,
    inputs: mpsc::Receiver<InputRequest>,
    stopped: watch::Receiver<bool>,
    activated: watch::Receiver<bool>,
    ready: Option<oneshot::Sender<Result<ScreenApproval, String>>>,
}
async fn run_host(
    config: StreamConfigurationWire,
    handle: Arc<WebRtcCrossNetworkHandle>,
    state: super::super::WebRtcSessionState,
    #[cfg(target_os = "linux")] mut ticket: host_access::Ticket,
    mut control: WorkerControl,
    #[cfg(feature = "audio")] media: MediaAccess,
) -> Result<(), String> {
    let review = async {
        let (pending, display) = crate::sharing_display::Pending::enumerate().await?;
        let decision = approve(display, &config, &state, &handle, &mut control.stopped).await?;
        Ok::<_, String>((decision, pending))
    }
    .await;
    let (approval, pending) = match review {
        Ok((ScreenApproval::Declined, _)) => {
            if let Some(ready) = control.ready.take() {
                let _ = ready.send(Ok(ScreenApproval::Declined));
            }
            return Ok(());
        }
        Ok(value) => value,
        Err(error) => {
            if let Some(ready) = control.ready.take() {
                let _ = ready.send(Err(error.clone()));
            }
            return Err(error);
        }
    };
    let preparation = prepare(
        &config,
        &handle,
        &state,
        &mut control.stopped,
        (approval, pending),
        #[cfg(feature = "audio")]
        (media, control.invitation.audio.clone()),
    )
    .await;
    let (mut resources, first) = match preparation {
        Ok(resources) => resources,
        Err(error) => {
            if let Some(ready) = control.ready.take() {
                let _ = ready.send(Err(error.clone()));
            }
            return Err(error);
        }
    };
    #[cfg(target_os = "linux")]
    if approval == ScreenApproval::Control {
        ticket.arm_exclusive();
    }
    if let Some(ready) = control.ready.take() {
        let _ = ready.send(Ok(approval));
    }
    let result = host_loop(&config, &handle, &state, &mut resources, first, control).await;
    let cleanup = resources.close().await;
    #[cfg(target_os = "linux")]
    ticket.retire(resources.input_released());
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
    (approval, pending): (ScreenApproval, crate::sharing_display::Pending),
    #[cfg(feature = "audio")] media: (MediaAccess, Option<watch::Receiver<()>>),
) -> Result<(Resources, CapturedFrame), String> {
    super::super::exact_trusted_webrtc_peer(handle, state).await?;
    let input_allowed = approval == ScreenApproval::Control;
    let settings = state.runtime_settings.require_current()?;
    if state.closed.load(Ordering::Acquire)
        || *stopped.borrow()
        || !still_allowed(&settings, config, approval)
    {
        return Err("screen sharing permission was revoked".into());
    }
    let approved = pending.approved()?;
    let (resources, first) = prepare_capture(config, &settings, input_allowed, &approved).await?;
    #[cfg(feature = "audio")]
    let mut resources = resources;
    #[cfg(feature = "audio")]
    let configured = async {
        if config.audio_redirection_enabled == Some(true) {
            let (media, permission) = media;
            let permission = permission.ok_or("no system audio invitation")?;
            if !settings.remote_desktop.allows_desktop_audio()
                || !matches!(permission.has_changed(), Ok(false))
            {
                return Err("system audio permission is disabled".into());
            }
            let lease = tokio::select! { biased;
                _ = stopped.changed() => return Err("system audio setup was cancelled".to_string()),
                lease = media.clone().local_lease() => lease?,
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
            let audio = skybridge_core::media::AudioSessionRuntime::prepare_room(
                audio_config,
                keys,
                skybridge_core::media::AudioFlow::SendSystemAudio,
                permission,
                lease,
                move || media.clone().local_lease(),
            )
            .await
            .map_err(|e| e.to_string())?;
            resources.audio = Some((audio, transcript));
        }
        Ok::<(), String>(())
    }
    .await;
    #[cfg(feature = "audio")]
    if let Err(error) = configured {
        return Err(match resources.close().await {
            Ok(()) => error,
            Err(cleanup) => format!("{error}; {cleanup}"),
        });
    }
    Ok((resources, first))
}

// Both approved carriers use the same capture session, pixel limits, physical
// input owner, video policy and explicit cleanup. Each carrier owns its audio binding.
async fn prepare_capture(
    config: &StreamConfigurationWire,
    settings: &crate::AppSettings,
    input_allowed: bool,
    approved: &crate::sharing_display::Target,
) -> Result<(Resources, CapturedFrame), String> {
    if !config
        .supported_video_formats
        .iter()
        .any(|format| format.eq_ignore_ascii_case("h264"))
    {
        return Err("this Linux host requires an H.264-capable viewer".into());
    }
    let mut capturer = ScreenCapturer::new().map_err(|e| e.to_string())?;
    capturer.initialize().await.map_err(|e| e.to_string())?;
    // On a first Wayland share, enumeration before portal restoration
    // describes an unbound preview. Never turn that into a capture target.
    #[cfg(target_os = "linux")]
    let output = if capturer.display_server() == DisplayServer::Wayland {
        Some(
            tokio::time::timeout(
                Duration::from_secs(15),
                skybridge_core::remote::portal::restore_desktop_output(
                    settings.remote_desktop.show_cursor,
                    input_allowed,
                ),
            )
            .await
            .map_err(|_| "desktop portal restoration timed out")?
            .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };
    let screens = capturer.get_screens().await.map_err(|e| e.to_string())?;
    let screen = approved.resolve(
        capturer.display_server(),
        &screens,
        config.capture_display_id,
    )?;
    #[cfg(target_os = "linux")]
    if let Some(grant) = output
        && (screen.id, screen.width, screen.height)
            != (grant.pipewire_node_id, grant.width, grant.height)
    {
        return Err("the authorized portal output changed before capture".into());
    }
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
    let requested = match (config.width, config.height) {
        (None, None) => None,
        (Some(w), Some(h)) if (2..=8192).contains(&w) && (2..=8192).contains(&h) => {
            Some((w as u32, h as u32))
        }
        _ => return Err("invalid requested video dimensions".into()),
    };
    let encoded_size = frame_size(
        (screen.width, screen.height),
        requested,
        settings.remote_desktop.resolution.size(),
    )?;
    let capture_config = CaptureConfig {
        hardware_accel: settings.developer.media_hardware_acceleration,
        capture_cursor: settings.remote_desktop.show_cursor,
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
    let bitrate = settings
        .remote_desktop
        .video_bitrate_bps(config.video_compression_level)?;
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
        codec: skybridge_core::remote::VideoCodec::H264,
        preset: settings.remote_desktop.preset,
        quality: settings.remote_desktop.quality,
        hardware: if config.enable_hardware_acceleration {
            settings.local_media_encoder()
        } else {
            skybridge_core::remote::HardwareEncoder::Software
        },
        framerate: capture_config.target_fps,
        keyframe_interval: config.key_frame_interval as u32,
        bitrate,
        max_bitrate: if settings.remote_desktop.bandwidth_limit_mbps == 0 {
            EncoderConfig::default().max_bitrate
        } else {
            settings.remote_desktop.bandwidth_limit_mbps * 1_000_000
        },
        rate_control: if settings.remote_desktop.bandwidth_limit_mbps != 0
            || settings.remote_desktop.adaptive_bitrate
        {
            skybridge_core::remote::RateControl::Vbr
        } else {
            EncoderConfig::default().rate_control
        },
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
        pictures: PictureSequence::default(),
        capturer,
        frames,
        encoder: Arc::new(tokio::sync::Mutex::new(encoder)),
        framerate: capture_config.target_fps,
        encoded_size,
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
            .lock()
            .await
            .initialize(encoded_size.0, encoded_size.1)
            .await
            .map_err(|e| e.to_string())?;
        if input_allowed {
            super::super::ensure_input_handler(&mut resources.input).await?;
        }
        Ok::<_, String>(first)
    }
    .await;
    match setup {
        Ok(first) => Ok((resources, first)),
        Err(error) => match resources.close().await {
            Ok(()) => Err(error),
            Err(cleanup) => Err(format!("{error}; {cleanup}")),
        },
    }
}
async fn encode_capture(
    resources: &mut Resources,
    frame: CapturedFrame,
    config: &StreamConfigurationWire,
    video_policy: &skybridge_ui::settings::RemoteDesktopSettings,
    pacing: &mut delivery::FrameDelivery,
) -> Result<Option<ScreenDataWire>, String> {
    if (frame.width, frame.height) != (resources.geometry.2, resources.geometry.3) {
        return Err("capture geometry changed; a new stream transaction is required".into());
    }
    // Drop a not-yet-encoded capture while the budget is occupied. The H.264
    // reference chain and on-wire sequence remain contiguous.
    let at = std::time::Instant::now();
    if (video_policy.bandwidth_limit_mbps != 0 || video_policy.adaptive_bandwidth)
        && at < pacing.next_frame
    {
        return Ok(None);
    }
    let ceiling = video_policy.video_bitrate_bps(config.video_compression_level)?;
    let mut backend = resources.encoder.clone().lock_owned().await;
    let encoder = backend.config();
    let bitrate = pacing.bitrate(at, encoder.bitrate, ceiling, video_policy.adaptive_bitrate);
    let max_bitrate = if video_policy.bandwidth_limit_mbps > 0 {
        video_policy.bandwidth_limit_mbps * 1_000_000
    } else {
        EncoderConfig::default().max_bitrate
    };
    let rate_control = if video_policy.adaptive_bitrate || video_policy.bandwidth_limit_mbps > 0 {
        skybridge_core::remote::RateControl::Vbr
    } else {
        EncoderConfig::default().rate_control
    };
    if bitrate != encoder.bitrate
        || max_bitrate != encoder.max_bitrate
        || rate_control != encoder.rate_control
    {
        let adjusted = EncoderConfig {
            bitrate,
            max_bitrate,
            rate_control,
            ..encoder.clone()
        };
        backend
            .update_config(&adjusted)
            .map_err(|e| e.to_string())?;
    }
    // A saturated capture queue can always be ready. Running scale,
    // color conversion and compression inline would then keep the control
    // executor busy across many frames, including while input is revoked.
    let size = resources.encoded_size;
    let encoded = tokio::task::spawn_blocking(move || {
        let scaled = scale_frame(frame, size)?;
        tokio::runtime::Handle::current()
            .block_on(backend.encode_for_stream(&scaled))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("desktop frame worker stopped: {e}"))??;
    let Some(encoded) = encoded else {
        return Ok(None);
    };
    let payload = ScreenDataWire {
        width: encoded.width as i32,
        height: encoded.height as i32,
        image_data: encoded.data,
        timestamp: now()?,
        format: Some("h264".into()),
        is_sync_frame: Some(encoded.is_keyframe),
        sequence_number: Some(resources.pictures.advance(encoded.is_keyframe)?),
    };
    Ok(Some(payload))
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
        if *control.stopped.borrow()
            || state.closed.load(Ordering::Acquire)
            || !control.invitation.current()
        {
            return Ok(());
        }
        tokio::select! { biased; _ = control.stopped.changed() => return Ok(()), changed = control.activated.changed() => { if changed.is_err() { return Ok(()); } } }
    }
    #[cfg(feature = "audio")]
    if let Some((audio, _)) = resources.audio.as_ref() {
        audio.activate().map_err(|e| e.to_string())?;
    }
    let mut pacing = delivery::FrameDelivery::new(std::time::Instant::now());
    let mut video_policy = state.runtime_settings.require_current()?.remote_desktop;
    let mut pending = Some(first);
    let mut policy = tokio::time::interval(Duration::from_millis(100));
    policy.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        if *control.stopped.borrow()
            || state.closed.load(Ordering::Acquire)
            || !control.invitation.current()
        {
            return Ok(());
        }
        tokio::select! { biased;
            _ = control.stopped.changed() => return Ok(()),
            _ = policy.tick() => {
                super::super::exact_trusted_webrtc_peer(handle,state).await?;
                let settings = state.runtime_settings.require_current()?;
                let role=if resources.input.is_some(){ScreenApproval::Control}else{ScreenApproval::View};
                if !control.invitation.current() { return Ok(()); }
                if !still_allowed(&settings,config,role) { return Err("host permission was revoked".into()); }
                video_policy = settings.remote_desktop;
                #[cfg(feature="audio")]
                if let Some((audio,transcript)) = resources.audio.as_ref() {
                    if !video_policy.allows_desktop_audio() || !handle.media_binding_is_current(transcript).await { return Err("host audio authority was revoked or replaced".into()); }
                    use skybridge_core::media::AudioRuntimeState;
                    match audio.state() {
                        AudioRuntimeState::Running | AudioRuntimeState::Prepared => {}
                        AudioRuntimeState::Stopped if !control.invitation.current() => return Ok(()),
                        AudioRuntimeState::Stopped => return Err("system audio stopped unexpectedly".into()),
                        AudioRuntimeState::Failed(reason) => return Err(reason),
                    }
                }
            }
            Some(request) = control.inputs.recv() => {
                super::super::exact_trusted_webrtc_peer(handle,state).await?;
                if !control.invitation.current() || !still_allowed(&state.runtime_settings.require_current()?, config, ScreenApproval::Control) { return Err("input permission was revoked".into()); }
                if request.reply.is_closed() { return Err("input request expired before application".into()); }
                let result = resources.input(request.event, config.keyboard_code_namespace.as_deref()).await;
                let _ = request.reply.send(result.clone()); result?;
            }
            frame = async { match pending.take() { Some(frame) => Some(frame), None => resources.frames.recv().await } } => {
                let frame = frame.ok_or("capture frame stream ended unexpectedly")?;
                let Some(payload) = encode_capture(resources,frame,config,&video_policy,&mut pacing).await? else{continue;};
                if *control.stopped.borrow() || state.closed.load(Ordering::Acquire) || !control.invitation.current() { return Ok(()); }
                let role=if resources.input.is_some(){ScreenApproval::Control}else{ScreenApproval::View};
                if !state.runtime_settings.inspect_current(|settings| still_allowed(settings,config,role))? {
                    return Err("sharing permission changed during frame preparation".into());
                }
                let sent_at = std::time::Instant::now();
                let bytes = send_counted(handle, RemoteMessageTypeWire::ScreenData, &payload).await?;
                pacing.delivered(sent_at,std::time::Instant::now(),bytes,video_policy.bandwidth_limit_mbps,video_policy.adaptive_bandwidth,resources.framerate);
            }
        }
    }
}

#[cfg(test)]
mod video_size_tests {
    use super::*;

    #[test]
    fn a_refusal_or_view_only_decision_never_commits_input_or_clipboard() {
        let config = StreamConfigurationWire::viewer(30, true, 100.);
        let mut ack = StreamConfigurationAckWire::accepting(
            &config,
            config.stream_configuration_transaction.unwrap(),
            101.,
        );
        ack.keyboard_code_namespace = None;
        assert!(ScreenApproval::Declined.accept(&config, &mut ack).is_err());
        assert!(ack.keyboard_code_namespace.is_none());
        assert!(!ScreenApproval::View.accept(&config, &mut ack).unwrap());
        assert!(!ack.validate_request(&config).unwrap());
        let role = ack.control_access.as_ref().unwrap();
        assert_eq!(role.role, "observer");
        assert!(role.lease.is_none());
        let json = serde_json::to_value(&ack).unwrap();
        assert!(json.get("keyboardCodeNamespace").is_none());
        assert_eq!(json["controlAccess"]["role"], "observer");
    }

    #[test]
    fn screen_and_audio_consent_are_separate_and_never_revive_after_udp_withdrawal() {
        let mut settings = crate::AppSettings::default();
        let mut request = StreamConfigurationWire::viewer(30, false, 100.);
        settings.remote_desktop.require_confirmation = false;
        settings.remote_desktop.allow_screen_sharing = true;
        assert!(!requires_confirmation(&settings, &request));
        request.audio_redirection_enabled = Some(true);
        assert!(requires_confirmation(&settings, &request));
        assert!(!still_allowed(&settings, &request, ScreenApproval::View));
        let live = crate::RuntimeSettings::new(settings.clone());
        assert!(Invitation::new(&live, true).is_err());
        settings.remote_desktop.audio_redirection = true;
        live.publish_valid(settings.clone()).unwrap();
        let video = Invitation::new(&live, false).unwrap();
        assert!(video.current());
        if cfg!(feature = "audio") {
            let sound = Invitation::new(&live, true).unwrap();
            assert!(sound.current());
            settings.remote_desktop.audio_redirection = false;
            live.publish_valid(settings.clone()).unwrap();
            settings.remote_desktop.audio_redirection = true;
            live.publish_valid(settings.clone()).unwrap();
            assert!(!sound.current() && video.current());
        }
        settings.remote_desktop.enable_udp_transport = false;
        live.publish_valid(settings.clone()).unwrap();
        assert!(Invitation::new(&live, false).is_err());
        assert!(!still_allowed(&settings, &request, ScreenApproval::View));
        settings.remote_desktop.enable_udp_transport = true;
        live.publish_valid(settings).unwrap();
        assert!(!video.current());
        assert!(Invitation::new(&live, false).unwrap().current());
    }

    #[test]
    fn controller_needs_the_negotiated_keyboard_and_continuing_local_permission() {
        let mut settings = crate::AppSettings::default();
        settings.remote_desktop.allow_screen_sharing = true;
        settings.remote_desktop.allow_control = true;
        let mut config = StreamConfigurationWire::viewer(30, false, 100.);
        let mut ack = StreamConfigurationAckWire::accepting(
            &config,
            config.stream_configuration_transaction.unwrap(),
            101.,
        );
        assert!(still_allowed(&settings, &config, ScreenApproval::Control));
        assert!(!ScreenApproval::Control.accept(&config, &mut ack).unwrap());
        assert!(ack.validate_request(&config).unwrap());
        settings.remote_desktop.allow_control = false;
        assert!(!still_allowed(&settings, &config, ScreenApproval::Control));
        assert!(still_allowed(&settings, &config, ScreenApproval::View));
        settings.remote_desktop.allow_control = true;
        config.clipboard_sync_enabled = true;
        settings
            .device
            .capabilities
            .retain(|cap| *cap != skybridge_core::discovery::DeviceCapability::Clipboard);
        assert!(!can_control(&settings, &config));
        assert!(still_allowed(&settings, &config, ScreenApproval::View));
        settings
            .device
            .capabilities
            .push(skybridge_core::discovery::DeviceCapability::Clipboard);
        assert!(can_control(&settings, &config));
        assert!(ScreenApproval::Control.accept(&config, &mut ack).unwrap());
        config.keyboard_code_namespace = None;
        assert!(!can_control(&settings, &config));
        assert!(ScreenApproval::Control.accept(&config, &mut ack).is_err());
        settings.remote_desktop.allow_screen_sharing = false;
        assert!(!still_allowed(&settings, &config, ScreenApproval::View));
        assert!(!still_allowed(&settings, &config, ScreenApproval::Declined));
    }

    #[test]
    fn a_new_encoded_stream_starts_with_sync_picture_one_and_never_wraps() {
        let mut sequence = PictureSequence::default();
        assert!(sequence.advance(false).is_err());
        assert_eq!(sequence.advance(true).unwrap(), 1);
        assert_eq!(sequence.advance(false).unwrap(), 2);
        assert_eq!(sequence.advance(true).unwrap(), 3);
        assert_eq!(PictureSequence::default().advance(true).unwrap(), 1);
        let mut full = PictureSequence(u64::MAX);
        assert!(full.advance(true).is_err());
        assert_eq!(full.0, u64::MAX);
    }

    #[test]
    fn output_caps_preserve_the_monitor_aspect_ratio_and_never_upscale() {
        assert_eq!(
            frame_size((3840, 2160), Some((1920, 1080)), Some((2560, 1440))).unwrap(),
            (1920, 1080)
        );
        assert_eq!(
            frame_size((1080, 1920), Some((1920, 1080)), None).unwrap(),
            (606, 1080)
        );
        assert_eq!(
            frame_size((1280, 720), Some((5120, 2880)), None).unwrap(),
            (1280, 720)
        );
        assert!(frame_size((0, 1920), None, None).is_err());
    }
    #[test]
    fn video_scaling_preserves_native_channel_order_and_frame_identity() {
        use skybridge_core::remote::PixelFormat;
        let f = CapturedFrame {
            width: 4,
            height: 4,
            data: [2, 3, 4, 255].repeat(16),
            format: PixelFormat::Bgra8888,
            timestamp: 23,
            frame_number: 9,
            capture_latency_us: 10,
        };
        let out = scale_frame(f.clone(), (2, 2)).unwrap();
        assert_eq!(out.data, [2, 3, 4, 255].repeat(4));
        assert_eq!((out.frame_number, out.timestamp), (9, 23));
        let mut incomplete = f;
        incomplete.data.pop();
        assert!(scale_frame(incomplete, (2, 2)).is_err());
    }
}
