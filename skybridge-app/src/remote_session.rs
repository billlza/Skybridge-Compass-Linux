//! Session-owned remote viewing, clipboard and physical input. GTK objects stay
//! on the main context; authenticated protocol operations stay in the router.
use parking_lot::Mutex;
use skybridge_core::{
    p2p::TrustStore,
    remote::keyboard::HidKey,
    webrtc::{
        AppSecurePacketType, KeyboardEventTypeWire, KeyboardEventWire, MouseEventTypeWire,
        MouseEventWire, RemoteClipboardWire, RemoteMessageTypeWire, RemoteMessageWire,
        StreamConfigurationAckWire, StreamConfigurationWire, WebRtcCrossNetworkHandle,
    },
};
use skybridge_ui::utils::localized_text as session_text;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{mpsc, oneshot};

#[derive(Default, Clone)]
pub(super) struct Snapshot {
    pub status: String,
    pub receiving_audio: Option<bool>,
    pub viewing: bool,
    pub keyboard: bool,
    pub clipboard: bool,
    pub revision: u64,
    pub generation: u64,
}
pub(super) type AudioChoice = (
    skybridge_core::media::AudioMode,
    tokio::sync::watch::Receiver<()>,
);
pub(super) enum Command {
    Start {
        clipboard: bool,
        audio: Option<AudioChoice>,
    },
    Stop,
    Key {
        hardware: u32,
        down: bool,
    },
    Mouse {
        event: MouseEventWire,
        touchpad: bool,
    },
    ReleaseInput,
    Clipboard(RemoteClipboardWire),
}
pub(super) struct Entry {
    pub session: String,
    pub token: uuid::Uuid,
    pub commands: mpsc::Sender<(u64, Command)>,
    pub paired_lan: bool,
    pub local_departure: tokio::sync::watch::Sender<bool>,
    pub snapshot: Mutex<Snapshot>,
    pub closed: Arc<AtomicBool>,
}
type CommandReceiver = mpsc::Receiver<(u64, Command)>;
impl Entry {
    fn new(
        session: &str,
        closed: Arc<AtomicBool>,
        paired_lan: bool,
        status: &str,
    ) -> (Arc<Self>, CommandReceiver) {
        let (commands, receiver) = mpsc::channel(64);
        let entry = Arc::new(Entry {
            session: session.into(),
            token: uuid::Uuid::new_v4(),
            commands,
            paired_lan,
            local_departure: tokio::sync::watch::channel(false).0,
            snapshot: Mutex::new(Snapshot {
                status: status.into(),
                ..Default::default()
            }),
            closed,
        });
        (entry, receiver)
    }

    fn send(&self, command: Command) -> Result<(), String> {
        let generation = self.snapshot.lock().generation;
        self.send_for(generation, command)
    }

    fn send_for(&self, generation: u64, command: Command) -> Result<(), String> {
        if self.closed.load(Ordering::Acquire) {
            return Err(session_text(
                "会话已结束",
                "The session has ended",
                "セッションは終了しました",
            )
            .into());
        }
        if self.paired_lan && matches!(command, Command::Stop) {
            self.local_departure.send_replace(true);
            return Ok(());
        }
        self.commands.try_send((generation, command)).map_err(|_| {
            // A lost release could leave a remote key held. Close the exact
            // session instead of dropping an input transition and continuing.
            self.closed.store(true, Ordering::Release);
            session_text(
                "会话操作队列已满或关闭",
                "The session queue is full or closed",
                "セッションの操作を受け付けられません",
            )
            .into()
        })
    }
    fn clipboard_owner(&self, generation: u64) -> bool {
        let state = self.snapshot.lock();
        !self.closed.load(Ordering::Acquire)
            && state.clipboard
            && state.generation == generation
            && state.revision == TrustStore::revision()
    }
}
struct ClipboardWrite {
    entry: Arc<Entry>,
    generation: u64,
    payload: RemoteClipboardWire,
    reply: oneshot::Sender<Result<(), String>>,
}
pub(super) struct Registry {
    #[cfg(target_os = "linux")]
    hosts: Arc<host_access::HostPool>,
    entries: Mutex<BTreeMap<String, Arc<Entry>>>,
    clipboard: mpsc::Sender<ClipboardWrite>,
    stopped: AtomicBool,
}
impl Registry {
    pub fn new() -> (Arc<Self>, impl std::future::Future<Output = ()> + 'static) {
        let (clipboard, requests) = mpsc::channel(4);
        let registry = Arc::new(Self {
            #[cfg(target_os = "linux")]
            hosts: Arc::default(),
            entries: Mutex::new(BTreeMap::new()),
            clipboard,
            stopped: AtomicBool::new(false),
        });
        let ui = run_clipboard_bridge(registry.clone(), requests);
        (registry, ui)
    }
    pub fn get(&self, session: &str) -> Option<Arc<Entry>> {
        self.entries
            .lock()
            .get(session)
            .filter(|entry| !entry.closed.load(Ordering::Acquire))
            .cloned()
    }
    // A clipboard belongs to one generation of one live session. Re-evaluate
    // exclusivity at the effect, not just on the UI's periodic refresh.
    fn only_clipboard_owner(&self) -> Option<(Arc<Entry>, u64)> {
        if self.stopped.load(Ordering::Acquire) {
            return None;
        }
        let entries = self.entries.lock();
        let mut active = entries.values().filter_map(|entry| {
            let generation = entry.snapshot.lock().generation;
            entry
                .clipboard_owner(generation)
                .then_some((entry, generation))
        });
        let (entry, generation) = active.next()?;
        if active.next().is_some() {
            return None;
        }
        Some((entry.clone(), generation))
    }

    fn owns_clipboard(&self, entry: &Entry, generation: u64) -> bool {
        self.only_clipboard_owner()
            .is_some_and(|(active, current)| active.token == entry.token && current == generation)
    }

    async fn apply_clipboard(
        &self,
        entry: &Arc<Entry>,
        payload: RemoteClipboardWire,
    ) -> Result<(), String> {
        payload.validate().map_err(str::to_string)?;
        let generation = entry.snapshot.lock().generation;
        if !self.owns_clipboard(entry, generation) {
            return Err("clipboard update has no committed owner".into());
        }
        let (reply, response) = oneshot::channel();
        self.clipboard
            .try_send(ClipboardWrite {
                entry: entry.clone(),
                generation,
                payload,
                reply,
            })
            .map_err(|_| "clipboard UI queue is unavailable or full")?;
        tokio::time::timeout(Duration::from_secs(3), response)
            .await
            .map_err(|_| "clipboard application timed out")?
            .map_err(|_| "clipboard UI closed before acknowledgement")?
    }

    fn request_departure(&self, owner: uuid::Uuid) -> bool {
        let entries = self.entries.lock();
        let Some(entry) = entries
            .values()
            .find(|entry| entry.token == owner && !entry.closed.load(Ordering::Acquire))
        else {
            return false;
        };
        entry.local_departure.send_replace(true);
        true
    }

    fn targets(&self) -> Vec<String> {
        self.entries
            .lock()
            .iter()
            .filter(|(_, entry)| !entry.closed.load(Ordering::Acquire))
            .map(|(id, _)| id.clone())
            .collect()
    }
    pub fn register(self: &Arc<Self>, entry: Arc<Entry>) -> Result<Registration, String> {
        let mut entries = self.entries.lock();
        if self.stopped.load(Ordering::Acquire) || entry.closed.load(Ordering::Acquire) {
            return Err("desktop workspace closed".into());
        }
        if entries
            .get(&entry.session)
            .is_some_and(|old| !old.closed.load(Ordering::Acquire))
        {
            return Err("an active desktop already owns this session".into());
        }
        entries.insert(entry.session.clone(), entry.clone());
        Ok(Registration {
            registry: self.clone(),
            entry,
        })
    }
}
pub(super) struct Registration {
    registry: Arc<Registry>,
    entry: Arc<Entry>,
}
impl Drop for Registration {
    fn drop(&mut self) {
        let mut entries = self.registry.entries.lock();
        if entries
            .get(&self.entry.session)
            .is_some_and(|current| current.token == self.entry.token)
        {
            entries.remove(&self.entry.session);
        }
    }
}
pub(super) struct SessionRemote {
    pub entry: Arc<Entry>,
    registry: Arc<Registry>,
    pending: Option<(StreamConfigurationWire, tokio::time::Instant)>,
    committed: Option<StreamConfigurationWire>,
    retired: VecDeque<uuid::Uuid>,
    keys: BTreeMap<u32, HidKey>,
    buttons: BTreeSet<u8>,
    last_pointer: (f64, f64),
    last_source_pointer: Option<(f64, f64)>,
    presentation_closed: Arc<AtomicBool>,
    host: Option<host::Host>,
    host_configuration: skybridge_core::webrtc::StreamConfigurationNegotiator,
    #[cfg(feature = "audio")]
    media_access: MediaAccess,
    #[cfg(feature = "audio")]
    preparing: Option<audio::Preparation>,
    #[cfg(feature = "audio")]
    audio: Option<audio::ActiveAudio>,
}
impl SessionRemote {
    pub fn new(
        session: &str,
        closed: Arc<AtomicBool>,
        registry: Arc<Registry>,
        #[cfg(feature = "audio")] media_access: MediaAccess,
    ) -> (Self, CommandReceiver) {
        let (entry, receiver) = Entry::new(
            session,
            closed,
            false,
            session_text(
                "已连接，可请求远程屏幕",
                "Connected. You can request the remote screen.",
                "接続しました。画面表示を要求できます",
            ),
        );
        (
            Self {
                entry,
                registry,
                pending: None,
                committed: None,
                retired: VecDeque::new(),
                keys: BTreeMap::new(),
                buttons: BTreeSet::new(),
                last_pointer: (0.5, 0.5),
                last_source_pointer: None,
                presentation_closed: Arc::new(AtomicBool::new(true)),
                host: None,
                host_configuration: skybridge_core::webrtc::StreamConfigurationNegotiator::new(),
                #[cfg(feature = "audio")]
                media_access,
                #[cfg(feature = "audio")]
                preparing: None,
                #[cfg(feature = "audio")]
                audio: None,
            },
            receiver,
        )
    }
    pub fn register(&self) -> Result<Registration, String> {
        self.registry.register(self.entry.clone())
    }
    pub fn presentation_owner(&self) -> std::sync::Weak<AtomicBool> {
        Arc::downgrade(&self.presentation_closed)
    }
    pub fn can_present(&self) -> bool {
        self.committed.is_some()
    }
    pub async fn command(
        &mut self,
        (generation, command): (u64, Command),
        handle: &Arc<WebRtcCrossNetworkHandle>,
        state: &super::WebRtcSessionState,
    ) -> Result<(), String> {
        super::exact_trusted_webrtc_peer(handle, state).await?;
        let settings = state.runtime_settings.require_current()?;
        if generation != self.entry.snapshot.lock().generation && !matches!(command, Command::Stop)
        {
            return Ok(()); // The queued input belonged to a retired stream.
        }
        match command {
            Command::Start { clipboard, audio } => {
                if self.host.is_some() {
                    return Err("this session is currently sharing the local screen".into());
                }
                if self.pending.is_some() {
                    return Err("a screen request is already awaiting acknowledgement".into());
                }
                if !settings
                    .device
                    .capabilities
                    .contains(&skybridge_core::discovery::DeviceCapability::RemoteDesktopView)
                {
                    return Err("remote viewing is disabled".into());
                }
                if clipboard && !clipboard_allowed(&settings) {
                    return Err("clipboard synchronization is disabled in settings".into());
                }
                if let Some((_, permission)) = &audio
                    && (!cfg!(feature = "audio")
                        || !settings.remote_desktop.allows_desktop_audio()
                        || !matches!(permission.has_changed(), Ok(false)))
                {
                    return Err(
                        "this session requires audio support and permission for UDP system sound"
                            .into(),
                    );
                }
                if self.committed.is_some() {
                    self.stop(handle).await?;
                }
                #[cfg(feature = "audio")]
                if self.preparing.is_some() {
                    return Err("audio preparation is already in progress".into());
                }
                let config = viewer_configuration(&settings, clipboard)?;
                // This command originates from an explicit local viewer action.
                *state.remote_view_approval.lock().await =
                    super::SessionPermissionApproval::Approved;
                #[cfg(feature = "audio")]
                if let Some(choice) = audio {
                    return self.start_audio_preparation(
                        config,
                        choice,
                        handle.clone(),
                        state.clone(),
                    );
                }
                send(handle, RemoteMessageTypeWire::StreamConfiguration, &config).await?;
                self.entry.snapshot.lock().status = session_text(
                    "等待对端批准并确认屏幕配置",
                    "Waiting for screen approval",
                    "相手の画面共有の承認待ちです",
                )
                .into();
                self.pending = Some((
                    config,
                    tokio::time::Instant::now() + Duration::from_secs(90),
                ));
            }
            Command::Stop => self.stop(handle).await?,
            Command::ReleaseInput => self.release_input(handle).await?,
            Command::Key { hardware, down } => {
                self.require_input()?;
                let key = if down {
                    if let Some(key) = self.keys.get(&hardware) {
                        *key
                    } else {
                        let key = tokio::task::spawn_blocking(move || {
                            skybridge_core::remote::keyboard::from_gdk_hardware_code(hardware)
                        })
                        .await
                        .map_err(|e| format!("keyboard mapping worker failed: {e}"))??;
                        super::exact_trusted_webrtc_peer(handle, state).await?;
                        key
                    }
                } else {
                    let Some(key) = self.keys.get(&hardware) else {
                        return Ok(());
                    };
                    *key
                };
                if state.closed.load(Ordering::Acquire) {
                    return Err("input session ended".into());
                }
                let event = KeyboardEventWire::physical(
                    key,
                    if down {
                        KeyboardEventTypeWire::KeyDown
                    } else {
                        KeyboardEventTypeWire::KeyUp
                    },
                    now()?,
                )
                .map_err(|e| e.to_string())?;
                send(handle, RemoteMessageTypeWire::KeyboardEvent, &event).await?;
                if down {
                    self.keys.insert(hardware, key);
                } else {
                    self.keys.remove(&hardware);
                }
            }
            Command::Mouse {
                mut event,
                touchpad,
            } => {
                self.require_input()?;
                if touchpad && !settings.remote_desktop.trackpad_gestures {
                    return Ok(());
                }
                if !event.x.is_finite()
                    || !event.y.is_finite()
                    || !(0.0..=1.0).contains(&event.x)
                    || !(0.0..=1.0).contains(&event.y)
                {
                    return Err("pointer is outside the displayed remote frame".into());
                }
                let point = (event.x, event.y);
                if event.event_type == MouseEventTypeWire::MouseMoved {
                    (event.x, event.y) = adjusted_pointer(
                        self.last_source_pointer,
                        point,
                        settings.remote_desktop.mouse_sensitivity_tenths,
                    );
                }
                self.last_source_pointer = Some(point);
                self.last_pointer = (event.x, event.y);
                send(handle, RemoteMessageTypeWire::MouseEvent, &event).await?;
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
            Command::Clipboard(payload) => {
                let generation = self.entry.snapshot.lock().generation;
                if !self.registry.owns_clipboard(&self.entry, generation)
                    || !clipboard_allowed(&settings)
                {
                    return Err("clipboard owner is not active".into());
                }
                payload.validate().map_err(str::to_string)?;
                send(handle, RemoteMessageTypeWire::Clipboard, &payload).await?;
            }
        }
        Ok(())
    }
    fn require_input(&self) -> Result<(), String> {
        if !self.entry.snapshot.lock().keyboard || self.committed.is_none() {
            return Err("physical input was not acknowledged for this stream".into());
        }
        Ok(())
    }
    pub fn accept_ack(&mut self, ack: StreamConfigurationAckWire) -> Result<(), String> {
        if !ack.accepted_at.is_finite() {
            return Err("invalid stream acknowledgement time".into());
        }
        if self.retired.contains(&ack.transaction.id) {
            return Ok(());
        }
        let config = match self.pending.as_ref() {
            Some((config, _)) => config,
            None if self
                .committed
                .as_ref()
                .and_then(|c| c.stream_configuration_transaction)
                == Some(ack.transaction) =>
            {
                return Ok(());
            }
            None => return Err("unsolicited stream acknowledgement".into()),
        };
        let keyboard = ack.validate_request(config).map_err(str::to_string)?;
        let clipboard = config.clipboard_sync_enabled && keyboard;
        let (config, _) = self
            .pending
            .take()
            .ok_or("pending stream owner disappeared")?;
        #[cfg(feature = "audio")]
        self.activate_audio()?;
        self.presentation_closed.store(true, Ordering::Release);
        self.presentation_closed = Arc::new(AtomicBool::new(false));
        self.committed = Some(config);
        let mut snapshot = self.entry.snapshot.lock();
        snapshot.generation = snapshot
            .generation
            .checked_add(1)
            .ok_or("stream generation exhausted")?;
        snapshot.revision = TrustStore::revision();
        snapshot.viewing = true;
        snapshot.keyboard = keyboard;
        snapshot.clipboard = clipboard;
        snapshot.status = if keyboard {
            session_text(
                "屏幕配置已确认，点击画面可控制",
                "Click the picture to take control",
                "画面をクリックして操作できます",
            )
        } else {
            session_text(
                "仅查看，对端未授予输入权限",
                "Viewing only. Remote input was not granted.",
                "閲覧のみ。操作は許可されていません",
            )
        }
        .into();
        Ok(())
    }
    pub async fn receive_clipboard(
        &self,
        payload: RemoteClipboardWire,
        state: &super::WebRtcSessionState,
    ) -> Result<(), String> {
        let settings = state.runtime_settings.require_current()?;
        if !clipboard_allowed(&settings) {
            return Err("clipboard synchronization is disabled".into());
        }
        self.registry.apply_clipboard(&self.entry, payload).await
    }
    pub async fn tick(
        &mut self,
        handle: &Arc<WebRtcCrossNetworkHandle>,
        state: &super::WebRtcSessionState,
    ) -> Result<(), String> {
        self.poll_host(handle, state).await?;
        #[cfg(feature = "audio")]
        self.poll_audio(handle, state).await?;
        if self
            .pending
            .as_ref()
            .is_some_and(|(_, deadline)| tokio::time::Instant::now() >= *deadline)
        {
            self.stop(handle).await?;
            self.entry.snapshot.lock().status = session_text(
                "远程屏幕请求超时",
                "Screen request timed out",
                "画面表示の要求がタイムアウトしました",
            )
            .into();
            return Ok(());
        }
        if self.committed.is_some() {
            super::exact_trusted_webrtc_peer(handle, state).await?;
            let settings = state.runtime_settings.require_current()?;
            if !settings
                .device
                .capabilities
                .contains(&skybridge_core::discovery::DeviceCapability::RemoteDesktopView)
                || (self.entry.snapshot.lock().clipboard && !clipboard_allowed(&settings))
            {
                self.stop(handle).await?;
            }
        }
        Ok(())
    }
    async fn release_input(
        &mut self,
        handle: &Arc<WebRtcCrossNetworkHandle>,
    ) -> Result<(), String> {
        for key in self.keys.values() {
            let event = KeyboardEventWire::physical(*key, KeyboardEventTypeWire::KeyUp, now()?)
                .map_err(|e| e.to_string())?;
            send(handle, RemoteMessageTypeWire::KeyboardEvent, &event).await?;
        }
        self.keys.clear();
        for button in &self.buttons {
            let event = MouseEventWire {
                event_type: if *button == 1 {
                    MouseEventTypeWire::LeftMouseUp
                } else {
                    MouseEventTypeWire::RightMouseUp
                },
                x: self.last_pointer.0,
                y: self.last_pointer.1,
                timestamp: now()?,
            };
            send(handle, RemoteMessageTypeWire::MouseEvent, &event).await?;
        }
        self.buttons.clear();
        Ok(())
    }
    async fn stop(&mut self, handle: &Arc<WebRtcCrossNetworkHandle>) -> Result<(), String> {
        self.release_input(handle).await?;
        self.retire();
        self.close_host().await?;
        #[cfg(feature = "audio")]
        self.close_audio().await?;
        send_screen_stop(handle).await
    }
    fn retire(&mut self) {
        self.last_source_pointer = None;
        self.presentation_closed.store(true, Ordering::Release);
        for config in [
            self.pending.take().map(|(config, _)| config),
            self.committed.take(),
        ]
        .into_iter()
        .flatten()
        {
            if let Some(transaction) = config.stream_configuration_transaction {
                if self.retired.len() == 128 {
                    self.retired.pop_front();
                }
                self.retired.push_back(transaction.id);
            }
        }
        let mut snapshot = self.entry.snapshot.lock();
        snapshot.viewing = false;
        snapshot.receiving_audio = None;
        snapshot.keyboard = false;
        snapshot.clipboard = false;
        snapshot.status = session_text(
            "远程屏幕已停止",
            "Remote screen stopped",
            "画面共有は停止しました",
        )
        .into();
    }
    pub fn revoke(&mut self) {
        self.retire();
        #[cfg(feature = "audio")]
        self.cancel_audio_preparation();
    }
    pub async fn close(&mut self) -> Result<(), String> {
        self.revoke();
        let host_result = self.close_host().await;
        #[cfg(feature = "audio")]
        let audio_result = self.close_audio().await;
        host_result?;
        #[cfg(feature = "audio")]
        audio_result?;
        Ok(())
    }
}
async fn send_screen_stop(handle: &WebRtcCrossNetworkHandle) -> Result<(), String> {
    let mut config = StreamConfigurationWire::viewer(1, false, now()?);
    config.target_frame_rate = 0;
    config.screen_frame_transport = Some("stopped".into());
    config.refresh_strategy = Some("stop".into());
    send(handle, RemoteMessageTypeWire::StreamConfiguration, &config).await
}
fn clipboard_allowed(settings: &super::AppSettings) -> bool {
    settings
        .device
        .capabilities
        .contains(&skybridge_core::discovery::DeviceCapability::Clipboard)
        && (settings.deployment.profile != skybridge_ui::settings::DeploymentProfile::CloudTerminal
            || settings.deployment.clipboard_policy
                == skybridge_ui::settings::ClipboardPolicy::Enabled)
}
fn viewer_configuration(
    settings: &super::AppSettings,
    clipboard: bool,
) -> Result<StreamConfigurationWire, String> {
    let mut config =
        StreamConfigurationWire::viewer(settings.remote_desktop.framerate, clipboard, now()?);
    if let Some((width, height)) = settings.remote_desktop.resolution.size() {
        config.width = Some(width as i32);
        config.height = Some(height as i32);
    }
    config.video_compression_level = settings
        .remote_desktop
        .display_compression_percent
        .map(i32::from);
    config.enable_apple_silicon_optimization = settings.remote_desktop.prefer_apple_encoder;
    config.enable_hardware_acceleration = settings.remote_desktop.hardware_encoder
        != skybridge_core::remote::HardwareEncoder::Software;
    Ok(config)
}

fn adjusted_pointer(
    previous: Option<(f64, f64)>,
    point: (f64, f64),
    sensitivity: u8,
) -> (f64, f64) {
    let Some(previous) = previous.filter(|_| sensitivity != 10) else {
        return point;
    };
    let scale = f64::from(sensitivity) / 10.0;
    (
        (previous.0 + (point.0 - previous.0) * scale).clamp(0.0, 1.0),
        (previous.1 + (point.1 - previous.1) * scale).clamp(0.0, 1.0),
    )
}
fn now() -> Result<f64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .map_err(|e| e.to_string())
}
async fn send<T: serde::Serialize>(
    handle: &WebRtcCrossNetworkHandle,
    kind: RemoteMessageTypeWire,
    value: &T,
) -> Result<(), String> {
    send_counted(handle, kind, value).await.map(|_| ())
}

/// Bytes submitted to the authenticated application channel, excluding transport overhead.
async fn send_counted<T: serde::Serialize>(
    handle: &WebRtcCrossNetworkHandle,
    kind: RemoteMessageTypeWire,
    value: &T,
) -> Result<usize, String> {
    let message = RemoteMessageWire {
        msg_type: kind,
        payload: serde_json::to_vec(value).map_err(|e| e.to_string())?,
    };
    let encoded = serde_json::to_vec(&message).map_err(|e| e.to_string())?;
    let byte_count = encoded.len();
    handle
        .send_app_payload_and_wait(
            encoded,
            if kind == RemoteMessageTypeWire::ScreenData {
                AppSecurePacketType::RemoteDesktop
            } else {
                AppSecurePacketType::RemoteControl
            },
        )
        .await
        .map(|()| byte_count)
        .map_err(|e| e.to_string())
}

pub(super) mod lan;
mod ui;
use ui::run_clipboard_bridge;
pub(super) use ui::{install_input, install_ui};

#[cfg(feature = "audio")]
mod audio;
#[cfg(feature = "audio")]
pub(super) use audio::MediaAccess;

mod host;
#[cfg(target_os = "linux")]
mod host_access;

#[cfg(test)]
mod pointer_sensitivity_tests {
    use super::adjusted_pointer;
    #[test]
    fn absolute_input_stays_bounded_and_a_new_view_has_no_previous_device_delta() {
        assert_eq!(adjusted_pointer(None, (0.8, 0.2), 30), (0.8, 0.2));
        assert_eq!(
            adjusted_pointer(Some((0.5, 0.5)), (0.75, 0.25), 10),
            (0.75, 0.25)
        );
        assert_eq!(
            adjusted_pointer(Some((0.5, 0.5)), (0.75, 0.25), 30),
            (1., 0.)
        );
        assert_eq!(
            adjusted_pointer(Some((0.5, 0.5)), (0.75, 0.25), 5),
            (0.625, 0.375)
        );
    }
}
