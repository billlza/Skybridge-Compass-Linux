//! Paired desktops use the dedicated LAN handshake and SBRC control lane.
//! The GTK renderer, input mapping, clipboard bridge and cancellation owner
//! are shared with the existing authenticated desktop workspace.
use super::*;
use crate::{
    AppSettings, ConnectionPhase, ConnectionUpdate, DashboardUiEvent, DashboardUiSender,
    RemoteDesktopBgraFrame, RemoteFrameOwner, RuntimeSettings, StreamingStatus,
    remote_json_video::RemoteJsonVideoWorker,
};
use serde::Serialize;
use skybridge_core::{
    discovery::{DeviceCapability, DiscoveredDevice},
    p2p::{DesktopNotification, DesktopPacket, PairedDesktop, TcpControlService},
    webrtc::{RemoteControlAccessWire, RemoteControlSecurityIdentityWire, ScreenDataWire},
};
use std::net::SocketAddr;
use tokio::{sync::watch, time::Instant};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

mod access;
mod chooser;
mod clicks;
mod focus;
use focus::Held;
mod sound;
use sound::Sound;
#[cfg(target_os = "linux")]
mod sharing;
#[cfg(test)]
mod tests;
use access::{Access, EndReason, PictureOrder, TERMINATION_VERSION};
pub(crate) use chooser::install;
use skybridge_ui::utils::localized_text as tr;

pub(crate) struct Backend {
    pub runtime: Arc<tokio::runtime::Runtime>,
    pub service: Arc<TcpControlService>,
    pub registry: Arc<Registry>,
    pub settings: RuntimeSettings,
    pub dashboard: DashboardUiSender,
    pub frames: mpsc::Sender<RemoteDesktopBgraFrame>,
    pub devices: watch::Receiver<Vec<DiscoveredDevice>>,
    pub local_id: String,
}

struct Selection {
    device: DiscoveredDevice,
    address: SocketAddr,
    identity: RemoteControlSecurityIdentityWire,
    clipboard: bool,
    sound: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ManagedConfiguration<'a> {
    #[serde(flatten)]
    config: &'a StreamConfigurationWire,
    remote_control_access_version: u8,
    session_termination_version: u8,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Message {
    #[serde(flatten)]
    value: RemoteMessageWire,
    #[serde(skip_serializing_if = "Option::is_none")]
    input_control_lease: Option<Uuid>,
}

fn encode<T: Serialize>(
    kind: RemoteMessageTypeWire,
    payload: &T,
    lease: Option<Uuid>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if (kind == RemoteMessageTypeWire::StreamConfiguration) != lease.is_none()
        || lease.is_some_and(|v| v.is_nil())
    {
        return Err("remote input requires the host's exact control grant".into());
    }
    let mut message = Message {
        value: RemoteMessageWire {
            msg_type: kind,
            payload: serde_json::to_vec(payload).map_err(|e| e.to_string())?,
        },
        input_control_lease: lease,
    };
    let data = serde_json::to_vec(&message)
        .map(Zeroizing::new)
        .map_err(|e| e.to_string());
    message.value.payload.zeroize();
    data
}

fn request(
    settings: &AppSettings,
    selection: &Selection,
) -> Result<StreamConfigurationWire, String> {
    if selection.sound && !Sound::available(settings) {
        return Err("this profile cannot request desktop sound".into());
    }
    if selection.identity.oversized_field().is_some() {
        return Err("the local account or device label exceeds the desktop protocol limit".into());
    }
    let mut config = viewer_configuration(settings, selection.clipboard)?;
    // This transport uses Apple physical virtual-key codes and screen pixels.
    // WebRTC's HID namespace and fragment-channel negotiation stay separate.
    config.keyboard_code_namespace = None;
    config.screen_frame_transport = Some("sbrf-v1".into());
    config.screen_data_channel_enabled = None;
    config.screen_channel_wire_format = None;
    config.supported_video_formats = vec!["h264".into()];
    config.native_audio_track_enabled = None;
    config.native_video_track_ready = None;
    config.audio_sample_rate = None;
    config.audio_channel_count = None;
    config.preferred_audio_encoding = None;
    config.media_fallback_policy = None;
    config.remote_control_security_identity = Some(selection.identity.clone());
    Ok(config)
}

struct Viewer {
    owner: Arc<Entry>,
    backend: Arc<Backend>,
    request: StreamConfigurationWire,
    original: StreamConfigurationWire,
    changing: Option<focus::Change>,
    focused: bool,
    waiting_sync: bool,
    access: Access,
    last_notice: u64,
    pictures: PictureOrder,
    end: Option<EndReason>,
    geometry: Option<(u16, u16)>,
    keys: BTreeMap<u32, HidKey>,
    held: Vec<Held>,
    point: (f64, f64),
    pointer: PointerState,
    clicks: clicks::Clicks,
}

impl Backend {
    fn current<T>(
        &self,
        owner: &Entry,
        clipboard: bool,
        inspect: impl FnOnce(&AppSettings) -> T,
    ) -> Result<T, String> {
        self.settings.inspect_current(|settings| {
            if self.registry.stopped.load(Ordering::Acquire)
                || owner.closed.load(Ordering::Acquire)
                || !settings
                    .device
                    .capabilities
                    .contains(&DeviceCapability::RemoteDesktopView)
                || (clipboard && !clipboard_allowed(settings))
            {
                return Err("the local desktop permission or account has changed".into());
            }
            Ok(inspect(settings))
        })?
    }

    fn report(&self, entry: &Entry, phase: ConnectionPhase, message: &str) -> Result<(), String> {
        self.dashboard
            .try_send(DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                connection_id: Some(entry.session.clone()),
                peer_name: Some(entry.session.clone()),
                phase,
                message: message.into(),
                peer_id: None,
                streaming: Some(StreamingStatus {
                    active: phase == ConnectionPhase::Connected,
                    message: Some(message.into()),
                }),
            }))
            .map_err(|_| "desktop status could not reach the workspace".to_string())
    }

    async fn run(
        self: Arc<Self>,
        entry: Arc<Entry>,
        choice: Selection,
        commands: CommandReceiver,
    ) -> Result<(), String> {
        let _registration = self.registry.register(entry.clone())?;
        let mut leave = entry.local_departure.subscribe();
        let mut worker = None;
        let mut end = None;
        let mut sound = Sound::new(&self.settings, choice.sound)?;
        let view = async {
            let mut config = self.current(&entry, choice.clipboard, |settings| {
                request(settings, &choice)
            })??;
            self.report(
                &entry,
                ConnectionPhase::Handshaking,
                tr(
                    "正在核验已配对桌面",
                    "Verifying paired desktop",
                    "ペアリングしたデスクトップを確認中",
                ),
            )?;
            let mut socket = tokio::select! {
                biased;
                stopped=leave.wait_for(|stopped|*stopped)=>return stopped.map(|_|()).map_err(|_|"desktop owner retired".to_string()),
                result=self.service.open_paired_desktop(&choice.device, choice.address)=>result.map_err(|e|e.to_string())?,
            };
            self.current(&entry, choice.clipboard, |_| ())?;
            // Opening the native output is bounded. Keep ownership through
            // startup so a simultaneous close can still join the worker.
            sound.prepare_viewer(&mut socket, &mut config).await?;
            if *leave.borrow() {
                return Ok(());
            }
            socket.require_current().map_err(|e| e.to_string())?;
            self.current(&entry, choice.clipboard, |_| ())?;
            let label = format!(
                "{} · {:?}",
                tr(
                    "正在等待对方同意",
                    "Waiting for desktop approval",
                    "相手の承認待ち"
                ),
                socket.suite()
            );
            entry.snapshot.lock().status = label;
            let mut viewer = Viewer::new(entry.clone(), self.clone(), config);
            let data = encode(
                RemoteMessageTypeWire::StreamConfiguration,
                &ManagedConfiguration {
                    config: &viewer.request,
                    remote_control_access_version: 1,
                    session_termination_version: TERMINATION_VERSION,
                },
                None,
            )?;
            tokio::select! {
                biased;
                stopped=leave.wait_for(|stopped|*stopped)=>return stopped.map(|_|()).map_err(|_|"desktop owner retired".to_string()),
                result=async {
                    socket.send_control(&data).await.map_err(|e|e.to_string())?;
                    viewer.receive(&mut socket, commands, &mut worker, &sound).await
                } => result?,
            }
            end = viewer.end;
            Ok::<(), String>(())
        };
        let result = view.await;
        // Retire presentation, clipboard and input before joining the native
        // decoder. The socket has a single owner and is dropped on every exit.
        entry.closed.store(true, Ordering::Release);
        let audio = sound.close().await;
        let shutdown = match worker {
            Some(decoder) => {
                decoder
                    .shutdown(Instant::now() + Duration::from_secs(3))
                    .await
            }
            None => Ok(()),
        };
        let phase = if result.is_ok() && shutdown.is_ok() && audio.is_ok() {
            ConnectionPhase::Disconnected
        } else {
            ConnectionPhase::Failed
        };
        let status = self.report(
            &entry,
            phase,
            if phase == ConnectionPhase::Disconnected {
                match end {
                    Some(EndReason::UserStopped) => tr(
                        "对方已停止共享",
                        "The host stopped sharing",
                        "相手が共有を停止しました",
                    ),
                    Some(EndReason::PermissionRevoked) => tr(
                        "对方已撤销共享权限",
                        "The host withdrew permission",
                        "相手が共有の許可を取り消しました",
                    ),
                    _ => tr(
                        "已断开桌面连接",
                        "Desktop disconnected",
                        "デスクトップ接続を終了しました",
                    ),
                }
            } else {
                tr(
                    "远程桌面异常中断",
                    "Desktop stopped with an error",
                    "リモートデスクトップが中断しました",
                )
            },
        );
        let failures: Vec<String> = [result, audio, shutdown, status]
            .into_iter()
            .filter_map(Result::err)
            .collect();
        if failures.is_empty() {
            Ok(())
        } else {
            Err(failures.join(" · "))
        }
    }
}

impl Viewer {
    fn new(owner: Arc<Entry>, backend: Arc<Backend>, request: StreamConfigurationWire) -> Self {
        Self {
            owner,
            backend,
            original: request.clone(),
            request,
            changing: None,
            focused: true,
            waiting_sync: false,
            access: Access::default(),
            last_notice: 0,
            pictures: PictureOrder::default(),
            end: None,
            geometry: None,
            keys: BTreeMap::new(),
            held: Vec::new(),
            point: (0.0, 0.0),
            pointer: PointerState::default(),
            clicks: clicks::Clicks::default(),
        }
    }

    fn current(&self) -> Result<(), String> {
        self.backend
            .current(&self.owner, self.request.clipboard_sync_enabled, |_| ())
    }

    fn revalidate(&self, socket: &mut PairedDesktop) -> Result<(), String> {
        socket.require_current().map_err(|e| e.to_string())?;
        self.current()?;
        let mut state = self.owner.snapshot.lock();
        if state.viewing {
            state.revision = socket.trust_revision();
        }
        Ok(())
    }

    async fn receive(
        &mut self,
        socket: &mut PairedDesktop,
        mut commands: CommandReceiver,
        worker: &mut Option<RemoteJsonVideoWorker>,
        sound: &Sound,
    ) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(77);
        let mut first_picture = None;
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _=tick.tick()=>{
                    self.revalidate(socket)?;
                    sound.check()?;
                    self.focus_deadline()?;
                    if self.access.acknowledged() && self.focused {
                        self.owner.snapshot.lock().receiving_audio = sound.receiving();
                    }
                    if !self.access.acknowledged() && Instant::now()>=deadline{
                        return Err("the host did not approve and prepare the desktop in time".into());
                    }
                    if self.focused && self.geometry.is_none() && first_picture.is_some_and(|d|Instant::now()>=d){
                        return Err("the host did not send a decodable desktop frame".into());
                    }
                },
                cmd=commands.recv()=>{
                    let (generation,command)=cmd.ok_or("the desktop command queue closed")?;
                    if let Command::Focus{foreground,reply}=command {
                        if generation != self.owner.snapshot.lock().generation {
                            let _=reply.send(Err("the selected desktop grant changed".into()));
                        } else {
                            self.begin_focus(socket, worker, sound, foreground, reply).await?;
                        }
                    } else if self.focused && generation==self.owner.snapshot.lock().generation {
                        self.command(socket,command).await?;
                    }
                },
                next=socket.receive()=>{
                    let next=next.map_err(|e|e.to_string())?;
                    self.revalidate(socket)?;
                    match next {
                        DesktopPacket::Control{counter,kind,bytes,lease}=>{
                            if !self.notice(socket.trust_revision(),counter,kind,&bytes,lease).await?{return Ok(());}
                            if self.access.acknowledged() && first_picture.is_none(){
                                sound.activate()?;
                                first_picture=Some(Instant::now()+Duration::from_secs(15));
                            }
                        },
                        DesktopPacket::Screen(frame)=>{
                            self.pictures.accept(&self.access,&frame)?;
                            if !self.focused && !self.resume_picture() {
                                continue;
                            }
                            if self.waiting_sync {
                                if frame.is_sync_frame != Some(true) {
                                    return Err("the resumed desktop did not start with a refresh frame".into());
                                }
                                self.waiting_sync=false;
                            }
                            if worker.is_none(){
                                *worker=Some(RemoteJsonVideoWorker::new(&self.owner.token.to_string())?);
                            }
                            let decoder=worker.as_mut().ok_or("no video decoder")?;
                            if let Some(frame)=decoder.decode_screen_data(frame,Instant::now()+Duration::from_secs(3)).await?{
                                self.revalidate(socket)?;
                                let geometry=(frame.width,frame.height);
                                let restoring=self.resume_picture();
                                if restoring {
                                    self.focus_deadline()?;
                                }
                                // Keep decoding under UI backpressure. Do not arm
                                // input or clipboard before the first usable picture.
                                let permit=match self.backend.frames.try_reserve(){
                                    Ok(permit)=>permit,
                                    Err(mpsc::error::TrySendError::Full(_))=>continue,
                                    Err(mpsc::error::TrySendError::Closed(_))=>return Err("desktop renderer closed".into()),
                                };
                                if restoring {
                                    sound.set_active(true).await?;
                                    self.revalidate(socket)?;
                                    self.focused=true;
                                }
                                let first=self.geometry.replace(geometry).is_none();
                                if first {
                                    self.backend.report(&self.owner, ConnectionPhase::Connected,
                                        tr("正在接收远程画面","Receiving remote screen","リモート画面を受信中"))?;
                                    self.publish_access(socket.trust_revision())?;
                                }
                                let generation=self.owner.snapshot.lock().generation;
                                permit.send(RemoteDesktopBgraFrame {
                                    connection_id:self.owner.session.clone(),width:frame.width,
                                    height:frame.height,bgra:frame.bgra,
                                    owner:RemoteFrameOwner::Paired(Arc::downgrade(&self.owner), generation),
                                });
                                if restoring {
                                    self.finish_focus()?;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn publish_access(&self, revision: u64) -> Result<(), String> {
        let mut status = self.owner.snapshot.lock();
        status.generation = status
            .generation
            .checked_add(1)
            .ok_or("input grant counter exhausted")?;
        status.revision = revision;
        status.viewing = self.focused && self.geometry.is_some() && self.access.acknowledged();
        if !status.viewing {
            status.receiving_audio = None;
        }
        status.keyboard = status.viewing && self.access.lease().is_ok();
        status.clipboard = status.keyboard && self.request.clipboard_sync_enabled;
        status.status = if !self.focused {
            if self.changing.is_some() {
                tr(
                    "正在切换主机，输入已暂停",
                    "Switching hosts. Input paused.",
                    "切り替え中は入力を停止します",
                )
            } else {
                tr(
                    "后台连接 · 输入和声音已暂停",
                    "Background · Input and audio paused",
                    "バックグラウンド · 入力と音声を停止中",
                )
            }
        } else if !status.viewing {
            tr(
                "已获同意，正在等待画面",
                "Approved · Waiting for a picture",
                "承認済み · 画面を待っています",
            )
        } else if status.clipboard {
            tr(
                "已获控制权，正在共享新复制的文字和图片",
                "Control granted · Sharing newly copied text and images",
                "操作許可済み · 新しいテキストと画像を共有中",
            )
        } else if status.keyboard {
            tr(
                "已获控制权，点击画面开始操作",
                "Control granted · Click the picture to control",
                "操作許可済み · 画面をクリックして操作",
            )
        } else {
            tr(
                "仅查看，输入和剪贴板已关闭",
                "Viewing only · Input and clipboard are off",
                "閲覧のみ · 入力とクリップボードは無効",
            )
        }
        .into();
        Ok(())
    }

    fn grant_changed(&mut self, revision: u64) -> Result<(), String> {
        self.keys.clear();
        self.held.clear();
        self.pointer.reset();
        self.clicks = clicks::Clicks::default();
        self.publish_access(revision)
    }

    async fn notice(
        &mut self,
        revision: u64,
        counter: u64,
        kind: DesktopNotification,
        bytes: &[u8],
        lease: Option<Uuid>,
    ) -> Result<bool, String> {
        if counter <= self.last_notice {
            return Err("out-of-order desktop host notification".into());
        }
        self.last_notice = counter;
        match kind {
            DesktopNotification::StreamConfigurationAck => {
                if self.changing.is_some() {
                    self.acknowledge_change(bytes)?;
                    self.grant_changed(revision)?;
                } else if self.access.acknowledge(&self.request, bytes)? {
                    self.grant_changed(revision)?;
                }
            }
            DesktopNotification::ControlAccess => {
                if self.access.update(bytes)? {
                    self.grant_changed(revision)?;
                }
            }
            DesktopNotification::StreamConfigurationRejected => {
                #[derive(serde::Deserialize)]
                struct Rejection {
                    transaction: skybridge_core::webrtc::StreamConfigurationTransactionWire,
                }
                let rejection: Rejection =
                    serde_json::from_slice(bytes).map_err(|_| "malformed desktop refusal")?;
                if Some(rejection.transaction) != self.request.stream_configuration_transaction {
                    return Err("an unrelated configuration was refused".into());
                }
                return Err("the host declined or could not prepare this desktop".into());
            }
            DesktopNotification::Clipboard => {
                if !self.owner.snapshot.lock().clipboard {
                    return Ok(true);
                }
                let active = self.access.lease()?;
                // Mac sends a host notification without a lease. It still
                // belongs to the exact current, authenticated grant above.
                if lease.is_some_and(|supplied| supplied != active) {
                    return Ok(true);
                }
                let value: RemoteClipboardWire =
                    serde_json::from_slice(bytes).map_err(|_| "invalid clipboard payload")?;
                self.backend
                    .registry
                    .apply_clipboard(&self.owner, value)
                    .await?;
            }
            DesktopNotification::SessionEnded => {
                let reason = self.access.end(bytes)?;
                if reason == EndReason::CaptureFailed {
                    return Err(tr(
                        "对方无法继续采集画面",
                        "The host could not continue screen capture",
                        "相手が画面のキャプチャを続行できません",
                    )
                    .into());
                }
                self.end = Some(reason);
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn input<T: Serialize>(
        &self,
        socket: &mut PairedDesktop,
        kind: RemoteMessageTypeWire,
        value: &T,
    ) -> Result<(), String> {
        let lease = self.access.lease()?;
        let body = encode(kind, value, Some(lease))?;
        self.current()?;
        socket.send_control(&body).await.map_err(|e| e.to_string())
    }

    async fn key(&self, socket: &mut PairedDesktop, key: HidKey, down: bool) -> Result<(), String> {
        self.input(
            socket,
            RemoteMessageTypeWire::KeyboardEvent,
            &KeyboardEventWire {
                event_type: if down {
                    KeyboardEventTypeWire::KeyDown
                } else {
                    KeyboardEventTypeWire::KeyUp
                },
                key_code: i32::from(key.mac_virtual_key()),
                key_code_namespace: None,
                timestamp: now()?,
            },
        )
        .await
    }

    async fn command(
        &mut self,
        socket: &mut PairedDesktop,
        command: Command,
    ) -> Result<(), String> {
        let prefs = self.backend.current(
            &self.owner,
            self.request.clipboard_sync_enabled,
            |settings| PointerSettings::from(&settings.remote_desktop),
        )?;
        if self.geometry.is_none() || self.access.lease().is_err() {
            return Ok(());
        }
        match command {
            Command::Clipboard(data) => {
                let generation = self.owner.snapshot.lock().generation;
                if !self
                    .backend
                    .registry
                    .owns_clipboard(&self.owner, generation)
                {
                    return Ok(());
                }
                data.validate().map_err(str::to_owned)?;
                if data.data.len() > 4 * 1024 * 1024 {
                    return Err("clipboard item exceeds the LAN size limit".into());
                }
                self.input(socket, RemoteMessageTypeWire::Clipboard, &data)
                    .await?;
            }
            Command::Key { hardware, down } => {
                let key = match self.keys.get(&hardware) {
                    Some(key) => *key,
                    None if !down => return Ok(()),
                    None => tokio::task::spawn_blocking(move || {
                        skybridge_core::remote::keyboard::from_gdk_hardware_code(hardware)
                    })
                    .await
                    .map_err(|e| e.to_string())??,
                };
                self.key(socket, key, down).await?;
                if down {
                    if self.keys.insert(hardware, key).is_none() {
                        self.held.push(Held::Key(hardware));
                    }
                } else {
                    self.keys.remove(&hardware);
                    self.held.retain(|item| *item != Held::Key(hardware));
                }
            }
            Command::Mouse {
                mut event, ticks, ..
            } => {
                let Some((width, height)) = self.geometry else {
                    return Ok(());
                };
                let count = pointer::prepare(
                    &mut self.pointer,
                    prefs,
                    (u32::from(width), u32::from(height)),
                    &mut event,
                    ticks,
                    self.held.contains(&Held::Button(3)),
                )?;
                if count == 0 {
                    return Ok(());
                }
                (event.x, event.y) = desktop_point((event.x, event.y), width, height)?;
                let payload =
                    self.clicks
                        .classify(&event, (width, height), prefs.click_interval_ms);
                for _ in 0..count {
                    self.input(socket, RemoteMessageTypeWire::MouseEvent, &payload)
                        .await?;
                }
                self.point = (event.x, event.y);
                match event.event_type {
                    MouseEventTypeWire::LeftMouseDown => {
                        if !self.held.contains(&Held::Button(1)) {
                            self.held.push(Held::Button(1));
                        }
                    }
                    MouseEventTypeWire::RightMouseDown => {
                        if !self.held.contains(&Held::Button(3)) {
                            self.held.push(Held::Button(3));
                        }
                    }
                    MouseEventTypeWire::LeftMouseUp => {
                        self.held.retain(|item| *item != Held::Button(1));
                    }
                    MouseEventTypeWire::RightMouseUp => {
                        self.held.retain(|item| *item != Held::Button(3));
                    }
                    _ => {}
                }
            }
            Command::ReleaseInput => {
                while let Some(press) = self.held.pop() {
                    let button = match press {
                        Held::Key(hardware) => {
                            let key = self
                                .keys
                                .remove(&hardware)
                                .ok_or("missing held key at focus change")?;
                            self.key(socket, key, false).await?;
                            continue;
                        }
                        Held::Button(value) => value,
                    };
                    let event = MouseEventWire {
                        event_type: if button == 1 {
                            MouseEventTypeWire::LeftMouseUp
                        } else {
                            MouseEventTypeWire::RightMouseUp
                        },
                        x: self.point.0,
                        y: self.point.1,
                        timestamp: now()?,
                    };
                    let size = self
                        .geometry
                        .ok_or("missing desktop geometry for release")?;
                    let payload = self.clicks.classify(&event, size, prefs.click_interval_ms);
                    self.input(socket, RemoteMessageTypeWire::MouseEvent, &payload)
                        .await?;
                }
                self.pointer.reset();
                self.clicks = clicks::Clicks::default();
            }
            Command::Start { .. } | Command::Stop | Command::Focus { .. } => {
                return Err("a LAN desktop requires a fresh viewing request".into());
            }
        }
        Ok(())
    }
}

fn desktop_point((x, y): (f64, f64), width: u16, height: u16) -> Result<(f64, f64), String> {
    if width < 2 || height < 2 || !(0.0..=1.0).contains(&x) || !(0.0..=1.0).contains(&y) {
        return Err("the pointer is outside the desktop picture".into());
    }
    Ok((x * f64::from(width - 1), y * f64::from(height - 1)))
}
