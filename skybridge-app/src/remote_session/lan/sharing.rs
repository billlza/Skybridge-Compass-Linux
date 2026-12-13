//! Share only with a peer the local user picked. Waiting for the connection,
//! confirming this request and running the native media owner are distinct
//! phases. No capture, input or clipboard operation precedes approval.
use super::*;
use crate::remote_session::{
    host::DesktopMedia,
    host_access::{Change, Ticket},
};
use serde::Deserialize;
use skybridge_core::{
    p2p::{
        DesktopInvitation, DesktopViewerCommand, LanDirectOption, LanDirectPublication,
        SharedDesktop,
    },
    webrtc::{
        MAX_SCREEN_DIMENSION, MAX_SCREEN_PIXELS, StreamConfigurationTransactionWire as Transaction,
    },
};

pub(super) struct Invite {
    pub listener: Arc<LanDirectPublication>,
    pub route: LanDirectOption,
    pub name: String,
    pub viewer: DiscoveredDevice,
}

pub(super) struct Prompt {
    pub clipboard: bool,
    pub sound: bool,
    pub allow_input: bool,
    pub display: Option<crate::sharing_display::Review>,
    pub reply: oneshot::Sender<Decision>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Decision {
    Deny,
    View,
    Control,
    ViewWithSound,
    ControlWithSound,
}

impl Decision {
    fn includes_sound(self) -> bool {
        matches!(self, Self::ViewWithSound | Self::ControlWithSound)
    }

    fn control(self) -> bool {
        matches!(self, Self::Control | Self::ControlWithSound)
    }
}

#[derive(Deserialize, PartialEq, Clone)]
#[serde(rename_all = "camelCase")]
struct Request {
    #[serde(flatten)]
    stream: StreamConfigurationWire,
    remote_control_access_version: Option<u8>,
    session_termination_version: Option<u8>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GrantReceipt {
    #[serde(flatten)]
    ack: StreamConfigurationAckWire,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_termination_version: Option<u8>,
}

#[derive(Serialize)]
struct Refusal {
    transaction: Transaction,
    code: &'static str,
    message: &'static str,
}

#[derive(Serialize)]
struct End {
    version: u8,
    transaction: Transaction,
    reason: EndReason,
}

impl Request {
    fn decode(message: DesktopViewerCommand, socket: &SharedDesktop) -> Result<Self, String> {
        if message.kind != RemoteMessageTypeWire::StreamConfiguration || message.lease.is_some() {
            return Err("expected a signed desktop configuration".into());
        }
        let request: Self =
            serde_json::from_slice(&message.bytes).map_err(|_| "invalid desktop configuration")?;
        if let Some(identity) = &request.stream.remote_control_security_identity
            && (identity.oversized_field().is_some()
                || identity
                    .device_id
                    .as_deref()
                    .is_some_and(|id| !socket.is_viewer(id)))
        {
            return Err("the requested desktop identity differs from the verified peer".into());
        }
        Ok(request)
    }

    fn transaction(&self) -> Result<Transaction, String> {
        self.stream
            .stream_configuration_transaction
            .filter(|t| !t.id.is_nil())
            .ok_or("missing desktop transaction".into())
    }

    fn validate(&self) -> Result<(), String> {
        let c = &self.stream;
        self.transaction()?;
        if self.remote_control_access_version != Some(1)
            || !matches!(
                self.session_termination_version,
                None | Some(TERMINATION_VERSION)
            )
            || c.screen_frame_transport.as_deref() != Some("sbrf-v1")
            || c.keyboard_code_namespace.is_some()
            || c.frame_presentation_ack_version.is_some()
            || c.separate_cursor_channel_enabled == Some(true)
            || c.interaction_overlay_channel_enabled == Some(true)
            || c.native_video_track_ready == Some(true)
            || c.capture_display_id.is_some()
            || c.is_stop_request()
            || !c
                .supported_video_formats
                .iter()
                .any(|format| format.eq_ignore_ascii_case("h264"))
            || !(1..=120).contains(&c.target_frame_rate)
            || !(1..=600).contains(&c.key_frame_interval)
            || c.video_compression_level
                .is_some_and(|level| !(0..=100).contains(&level))
            || !c.sent_at.is_finite()
            || c.sent_at <= 0.
        {
            return Err("this desktop requires managed access, a valid transaction and H.264 video on a locally selected display".into());
        }
        if c.native_audio_track_enabled == Some(true)
            || c.compatibility_audio_fallback_enabled == Some(true)
        {
            return Err("unsupported desktop audio path".into());
        }
        if c.audio_redirection_enabled == Some(true) {
            if !cfg!(feature = "audio")
                || c.media_audio_endpoint.is_none()
                || c.audio_transport.as_deref()
                    != Some(skybridge_core::media::AUDIO_TRANSPORT_PQC_V1)
            {
                return Err("system audio requires an authenticated direct audio path".into());
            }
        } else if c.media_audio_endpoint.is_some()
            || !matches!(c.audio_transport.as_deref(), None | Some("disabled"))
        {
            return Err("a silent desktop cannot negotiate an audio destination".into());
        }
        match (c.width, c.height) {
            (None, None) => {}
            (Some(w), Some(h)) if (2..=8192).contains(&w) && (2..=8192).contains(&h) => {}
            _ => return Err("invalid video bounds".into()),
        }
        Ok(())
    }

    fn may_refresh(&self, next: &Self) -> bool {
        if next.stream.stream_refresh_token.is_none()
            || next.stream.stream_refresh_token == self.stream.stream_refresh_token
            || next.stream.stream_configuration_transaction
                == self.stream.stream_configuration_transaction
        {
            return false;
        }
        let mut copy = next.clone();
        copy.stream.stream_configuration_transaction = self.stream.stream_configuration_transaction;
        copy.stream.stream_refresh_token = self.stream.stream_refresh_token;
        copy.stream.sent_at = self.stream.sent_at;
        copy == *self
    }

    fn matches_profile(&self, original: &Self) -> bool {
        let mut current = self.clone();
        current.stream.stream_configuration_transaction =
            original.stream.stream_configuration_transaction;
        current.stream.sent_at = original.stream.sent_at;
        current == *original
    }

    fn background(&self) -> Self {
        let mut result = self.clone();
        result.stream = focus::background(&self.stream);
        result
    }

    // A Mac may first request the small, silent stream while its other host
    // still has focus. Only a matching video budget can then be promoted.
    // No new endpoint, audio, clipboard or control permission is inferred.
    fn promotes_initial_preview(&self, next: &Self) -> bool {
        self.stream.audio_redirection_enabled != Some(true)
            && next.stream.audio_redirection_enabled != Some(true)
            && next.stream.media_audio_endpoint.is_none()
            && next.stream.media_session_id.is_none()
            && next.stream.audio_mode.is_none()
            && next.stream.target_frame_rate >= self.stream.target_frame_rate
            && next.background().matches_profile(self)
            && !next.matches_profile(self)
    }

    fn receipt(&self, lease: Option<Uuid>) -> Result<GrantReceipt, String> {
        let mut ack =
            StreamConfigurationAckWire::accepting(&self.stream, self.transaction()?, now()?);
        let grant = RemoteControlAccessWire {
            version: 1,
            revision: 1,
            lease,
            role: if lease.is_some() {
                "controller"
            } else {
                "observer"
            }
            .into(),
        };
        grant.validate().map_err(str::to_string)?;
        ack.control_access = Some(grant);
        Ok(GrantReceipt {
            ack,
            session_termination_version: self.session_termination_version,
        })
    }

    async fn refuse(
        &self,
        socket: &mut SharedDesktop,
        code: &'static str,
        message: &'static str,
    ) -> Result<(), String> {
        socket
            .notify(
                DesktopNotification::StreamConfigurationRejected,
                &Refusal {
                    transaction: self.transaction()?,
                    code,
                    message,
                },
                None,
            )
            .await
            .map_err(|e| e.to_string())
    }
}

fn require_sharing(settings: &AppSettings, name: &str) -> Result<(), String> {
    if !settings.remote_desktop.allow_screen_sharing
        || !settings.network.enable_mdns
        || if settings.device.name.is_empty() {
            crate::effective_device_name(settings) != name
        } else {
            settings.device.name != name
        }
    {
        return Err(
            "the local screen sharing permission, name or discovery setting changed".into(),
        );
    }
    Ok(())
}

fn can_control(settings: &AppSettings, clipboard: bool) -> bool {
    settings.remote_desktop.allow_control && (!clipboard || clipboard_allowed(settings))
}

fn both(primary: Result<(), String>, cleanup: Result<(), String>) -> Result<(), String> {
    match (primary, cleanup) {
        (Ok(()), result) | (result, Ok(())) => result,
        (Err(first), Err(second)) => Err(format!("{first} · {second}")),
    }
}

struct Sharing {
    backend: Arc<Backend>,
    entry: Arc<Entry>,
    hostname: String,
    approval: Option<oneshot::Sender<Prompt>>,
    stop: watch::Receiver<bool>,
}

impl Sharing {
    fn enabled(&self) -> Result<(), String> {
        if *self.stop.borrow()
            || self.entry.closed.load(Ordering::Acquire)
            || self.backend.registry.stopped.load(Ordering::Acquire)
        {
            return Err("sharing ended on this device".into());
        }
        self.backend
            .settings
            .inspect_current(|settings| require_sharing(settings, &self.hostname))?
    }

    async fn wait_for_viewer(
        &mut self,
        invitation: &mut DesktopInvitation,
    ) -> Result<Option<SharedDesktop>, String> {
        self.entry.snapshot.lock().status = tr(
            "已发出邀请，等待已配对设备请求查看",
            "Waiting for the selected viewer",
            "選択した端末からの要求を待っています",
        )
        .into();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        {
            // The accept future owns the handshake. Do not cancel it on an
            // ordinary settings refresh after it has consumed a socket.
            let accepted = invitation.accept();
            tokio::pin!(accepted);
            loop {
                tokio::select! {
                    biased;
                    _=self.stop.changed()=>return Ok(None),
                    result=&mut accepted=>return result.map(Some).map_err(|e|e.to_string()),
                    _=tick.tick()=>self.enabled()?,
                }
            }
        }
    }

    async fn start(&mut self, invite: Invite, commands: CommandReceiver) -> Result<(), String> {
        self.enabled()?;
        let invitation = self
            .backend
            .service
            .invite_desktop(invite.listener, invite.route, invite.name, &invite.viewer)
            .await
            .map_err(|e| e.to_string())?;
        self.respond(invitation, commands).await
    }

    async fn respond(
        &mut self,
        mut invitation: DesktopInvitation,
        commands: CommandReceiver,
    ) -> Result<(), String> {
        let accepted = self.wait_for_viewer(&mut invitation).await;
        let withdrawn = invitation.close().await.map_err(|e| e.to_string());
        let mut socket = match accepted {
            Ok(Some(socket)) => {
                withdrawn?;
                socket
            }
            Ok(None) => return withdrawn,
            Err(error) => return both(Err(error), withdrawn),
        };
        self.enabled()?;
        socket.require_current().map_err(|e| e.to_string())?;
        // The receive buffer survives cancellation. A settings check must
        // neither consume a partial message twice nor renew its deadline.
        let mut watch = tokio::time::interval(Duration::from_millis(250));
        watch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let expires = Instant::now() + Duration::from_secs(30);
        let first = loop {
            tokio::select! {
                biased;
                _ = self.stop.changed() => return Ok(()),
                _ = tokio::time::sleep_until(expires) => return Err("the viewer did not send a configuration in time".into()),
                _ = watch.tick() => {
                    self.enabled()?;
                    socket.require_current().map_err(|e|e.to_string())?;
                },
                data = socket.receive(false) => break data.map_err(|e|e.to_string())?,
            }
        };
        let request = Request::decode(first, &socket)?;
        let requested_sound = request.stream.audio_redirection_enabled == Some(true);
        let admission = request.validate().and_then(|()| {
            #[cfg(feature = "audio")]
            if requested_sound {
                socket
                    .validate_audio_request(&request.stream)
                    .map_err(|e| e.to_string())?;
            }
            Sound::new(&self.backend.settings, requested_sound)
        });
        let mut sound = match admission {
            Ok(sound) => sound,
            Err(error) => {
                return both(
                Err(error),
                request
                    .refuse(
                        &mut socket,
                        "unsupported-configuration",
                        "Check the selected display, H.264 and both devices’ desktop audio permissions.",
                    )
                    .await,
            );
            }
        };
        let mut ticket = match self
            .backend
            .registry
            .hosts
            .reserve(self.entry.clone(), Some(socket.peer_id()))
        {
            Ok(seat) => seat,
            Err(reason) => {
                return both(
                    Err(reason),
                    request
                        .refuse(&mut socket, "busy", "The requested desktop is occupied.")
                        .await,
                );
            }
        };
        let (pending, display) = crate::sharing_display::Pending::enumerate().await?;
        let (tx, mut rx) = oneshot::channel();
        let clipboard = request.stream.clipboard_sync_enabled;
        let allow_input = self
            .backend
            .settings
            .inspect_current(|s| can_control(s, clipboard))?;
        socket.require_current().map_err(|e| e.to_string())?;
        self.enabled()?;
        self.approval
            .take()
            .ok_or("this invitation has already been used")?
            .send(Prompt {
                clipboard,
                sound: requested_sound,
                allow_input,
                display,
                reply: tx,
            })
            .map_err(|_| "desktop approval window was closed")?;
        let expires = Instant::now() + Duration::from_secs(45);
        let decision = loop {
            tokio::select! {
                biased;
                _ = self.stop.changed() => return Ok(()),
                _ = tokio::time::sleep_until(expires) => return both(
                    Err("desktop approval expired".into()),
                    request.refuse(&mut socket,"approval-timeout","Sharing approval expired.").await,
                ),
                _ = watch.tick() => {
                    self.enabled()?;
                    socket.require_current().map_err(|e|e.to_string())?;
                    if !sound.permitted() {
                        return request.refuse(&mut socket, "permission-revoked", "Audio permission was withdrawn.").await;
                    }
                }
                early = socket.receive(false) => {
                    early.map_err(|e|e.to_string())?;
                    return Err("the viewer sent data before approval".into());
                }
                received = &mut rx => break received.map_err(|_| "approval was interrupted")?,
            }
        };
        if decision == Decision::Deny || decision.includes_sound() != requested_sound {
            return request
                .refuse(
                    &mut socket,
                    "declined",
                    "The local user declined to share this screen.",
                )
                .await;
        }
        self.enabled()?;
        socket.require_current().map_err(|e| e.to_string())?;
        let settings = self.backend.settings.require_current()?;
        sound.check()?;
        let approved = decision.control();
        if approved && (!allow_input || !can_control(&settings, clipboard)) {
            return Err("the requested control permission is no longer available".into());
        }
        // The host selects the display locally. No remote metadata is
        // accepted as the source of an operating system permission.
        // Native permission for a later handoff is prepared only after
        // explicit approval. A second viewer initially receives no lease.
        let display = pending.approved()?;
        let lease = ticket.approve(approved, clipboard)?.then(Uuid::new_v4);
        let grant = request.receipt(lease)?;
        let media = DesktopMedia::open(&request.stream, &settings, approved, &display).await;
        let mut media = match media {
            Ok(media) => media,
            Err(error) => {
                return both(
                    Err(error),
                    request
                        .refuse(
                            &mut socket,
                            "capture-unavailable",
                            "Could not prepare the requested desktop.",
                        )
                        .await,
                );
            }
        };
        let prepare_sound = async {
            self.enabled()?;
            socket.require_current().map_err(|e| e.to_string())?;
            sound.prepare_host(&mut socket, &request.stream).await
        }
        .await;
        if let Err(error) = prepare_sound {
            let result = both(Err(error), sound.close().await);
            let result = both(result, media.close().await);
            ticket.retire(media.input_released());
            return both(
                result,
                request
                    .refuse(
                        &mut socket,
                        "audio-device-unavailable",
                        "Could not prepare the approved system output monitor.",
                    )
                    .await,
            );
        }
        let mut session = Active {
            sharing: self,
            sound: &sound,
            original: request.clone(),
            background: false,
            request,
            grant,
            media: &mut media,
            socket: &mut socket,
            lease,
            previous_lease: None,
            ticket: &mut ticket,
            approved,
            committed: false,
        };
        let exchange = session.exchange(commands).await;
        let committed = session.committed;
        let reason = match exchange.as_ref() {
            Ok(reason) => Some(*reason),
            Err(failure) => failure.1,
        };
        let mut result = exchange.map(|_| ()).map_err(|failure| failure.0);
        let end = if committed && session.request.session_termination_version == Some(1) {
            reason.map(|reason| End {
                version: TERMINATION_VERSION,
                transaction: session.grant.ack.transaction,
                reason,
            })
        } else {
            None
        };
        self.entry.closed.store(true, Ordering::Release);
        result = both(result, sound.close().await);
        result = both(result, media.close().await);
        ticket.retire(media.input_released());
        if let Some(end) = end {
            let notice = tokio::time::timeout(
                Duration::from_secs(2),
                socket.notify(DesktopNotification::SessionEnded, &end, None),
            )
            .await
            .map_err(|_| "desktop stop notice timed out".to_string())
            .and_then(|result| result.map_err(|e| e.to_string()));
            result = both(result, notice);
        }
        result
    }
}

struct Failure(String, Option<EndReason>);
impl From<String> for Failure {
    fn from(error: String) -> Self {
        Self(error, None)
    }
}
impl From<skybridge_core::p2p::P2PError> for Failure {
    fn from(error: skybridge_core::p2p::P2PError) -> Self {
        Self(error.to_string(), None)
    }
}
fn capture_failed(error: String) -> Failure {
    Failure(error, Some(EndReason::CaptureFailed))
}

struct Active<'a> {
    sharing: &'a mut Sharing,
    sound: &'a Sound,
    original: Request,
    background: bool,
    request: Request,
    grant: GrantReceipt,
    media: &'a mut DesktopMedia,
    socket: &'a mut SharedDesktop,
    lease: Option<Uuid>,
    previous_lease: Option<Uuid>,
    ticket: &'a mut Ticket,
    approved: bool,
    committed: bool,
}

impl Active<'_> {
    fn clipboard(&self) -> bool {
        !self.background
            && self.lease.is_some()
            && self.request.stream.clipboard_sync_enabled
            && self.ticket.permits_input()
    }

    fn enabled(&self) -> Result<bool, String> {
        self.sharing.backend.settings.inspect_current(|settings| {
            require_sharing(settings, &self.sharing.hostname).is_ok()
                && self.sound.permitted()
                && (!self.approved
                    || can_control(settings, self.request.stream.clipboard_sync_enabled))
        })
    }

    async fn apply_profile(&mut self, next: Request, focused: bool) -> Result<(), String> {
        if !self.committed || !self.enabled()? || *self.sharing.stop.borrow() {
            return Err("the approved desktop is no longer current".into());
        }
        // A configuration replaces only this observer's media budget. The
        // ticket and the exact role held by this viewer must survive unchanged.
        let mut grant = next.receipt(self.lease)?;
        grant.ack.control_access = self.grant.ack.control_access.clone();
        let settings = self
            .sharing
            .backend
            .settings
            .require_current()?
            .remote_desktop;
        self.socket.require_current().map_err(|e| e.to_string())?;
        self.sharing.entry.snapshot.lock().clipboard = false;
        if !focused {
            self.sound.set_active(false).await?;
        }
        self.media.change_profile(&next.stream, &settings).await?;
        if !self.enabled()? || *self.sharing.stop.borrow() {
            return Err("the desktop permission changed while switching".into());
        }
        let revision = self.socket.require_current().map_err(|e| e.to_string())?;
        self.socket
            .notify(DesktopNotification::StreamConfigurationAck, &grant, None)
            .await
            .map_err(|e| e.to_string())?;
        if focused {
            self.sound.set_active(true).await?;
        }
        self.background = !focused;
        self.grant = grant;
        self.request = next;
        self.publish_profile(revision)
    }

    fn publish_profile(&self, revision: u64) -> Result<(), String> {
        let status = self.description();
        self.ticket
            .update_profile(!self.background, revision, &status)?;
        self.sharing
            .backend
            .report(&self.sharing.entry, ConnectionPhase::Connected, &status)
    }

    async fn receive(&mut self, message: DesktopViewerCommand) -> Result<bool, String> {
        if message.kind == RemoteMessageTypeWire::StreamConfiguration {
            let next = Request::decode(message, self.socket)?;
            if next.stream.is_stop_request() {
                if next.transaction()? == self.request.transaction()? {
                    return Err("the viewer reused a live transaction to stop".into());
                }
                return Ok(false);
            }
            if next == self.request {
                self.socket
                    .notify(
                        DesktopNotification::StreamConfigurationAck,
                        &self.grant,
                        None,
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                return Ok(true);
            }
            if next.transaction()? == self.request.transaction()?
                || next.transaction()? == self.original.transaction()?
            {
                return Err("the viewer reused a desktop configuration transaction".into());
            }
            next.validate()?;
            if !self.request.may_refresh(&next) {
                let focused = if self.background && next.matches_profile(&self.original) {
                    true
                } else if !self.background && next.matches_profile(&self.original.background()) {
                    false
                } else if !self.background && self.request.promotes_initial_preview(&next) {
                    self.original = next.clone();
                    true
                } else {
                    return both(
                        Err("a different screen request requires new approval".into()),
                        next.refuse(
                            self.socket,
                            "new-approval",
                            "Reconnect and request a new screen.",
                        )
                        .await,
                    )
                    .map(|_| false);
                };
                self.apply_profile(next, focused).await?;
                return Ok(true);
            }
            let mut grant = next.receipt(self.lease)?;
            grant.ack.control_access = self.grant.ack.control_access.clone();
            self.media.request_refresh().await;
            self.socket
                .notify(DesktopNotification::StreamConfigurationAck, &grant, None)
                .await
                .map_err(|e| e.to_string())?;
            self.grant = grant;
            self.request = next;
            return Ok(true);
        }
        if self.background {
            return Err("the parked desktop cannot receive input or clipboard changes".into());
        }
        if message.lease.is_some()
            && (message.lease == self.previous_lease
                || (message.lease == self.lease && !self.ticket.permits_input()))
        {
            // The previous owner can have events in flight when it sees
            // the demotion. They cannot become input for the next lease.
            tracing::debug!("discarded a retired desktop input event");
            return Ok(true);
        }
        if !self.committed
            || self.lease.is_none()
            || message.lease != self.lease
            || !self.ticket.permits_input()
        {
            return Err("the viewer does not own the current input grant".into());
        }
        match message.kind {
            RemoteMessageTypeWire::KeyboardEvent => {
                let key =
                    serde_json::from_slice(&message.bytes).map_err(|_| "invalid LAN key event")?;
                self.media.key(key).await?;
            }
            RemoteMessageTypeWire::MouseEvent => self.media.pointer(&message.bytes).await?,
            RemoteMessageTypeWire::Clipboard if self.clipboard() => {
                let paste: RemoteClipboardWire = serde_json::from_slice(&message.bytes)
                    .map_err(|_| "invalid clipboard message")?;
                if paste.data.len() > 4 * 1024 * 1024 || paste.data.is_empty() {
                    return Err("the item is outside the LAN clipboard size limit".into());
                }
                self.sharing
                    .backend
                    .registry
                    .apply_clipboard(&self.sharing.entry, paste)
                    .await?;
            }
            _ => return Err("unapproved desktop operation".into()),
        }
        Ok(true)
    }

    fn description(&self) -> String {
        if self.background {
            return tr(
                "后台共享 · 仅低帧率画面",
                "Background sharing · Low-rate video only",
                "バックグラウンド共有 · 低フレームレートの映像のみ",
            )
            .into();
        }
        let status = if self.lease.is_some() && self.request.stream.clipboard_sync_enabled {
            tr(
                "正在共享屏幕、控制权和剪贴板",
                "Sharing screen, control and clipboard",
                "画面、操作、クリップボードを共有中",
            )
        } else if self.lease.is_some() {
            tr(
                "正在共享屏幕和控制权",
                "Sharing screen and control",
                "画面と操作を共有中",
            )
        } else {
            tr(
                "正在共享屏幕，仅限查看",
                "Sharing screen · View only",
                "画面を共有中 · 閲覧のみ",
            )
        };
        if self.request.stream.audio_redirection_enabled == Some(true) {
            format!(
                "{status} · {}",
                tr("系统声音", "System audio", "システム音声")
            )
        } else {
            status.into()
        }
    }

    fn publish(&mut self, revision: u64) -> Result<(), String> {
        let status = self.description();
        let entry = &self.sharing.entry;
        if self.background {
            self.ticket
                .publish_with_focus(self.lease.is_some(), revision, &status, false)?;
        } else {
            self.ticket
                .publish(self.lease.is_some(), revision, &status)?;
        }
        self.sharing
            .backend
            .report(entry, ConnectionPhase::Connected, &status)
    }

    async fn change(&mut self, change: &Change) -> Result<(), String> {
        if !self.committed
            || !self.approved
            || change.grant == self.lease.is_some()
            || change.withdrawn()
        {
            return Err("unexpected or cancelled desktop handoff".into());
        }
        let next_revision = self
            .grant
            .ack
            .control_access
            .as_ref()
            .ok_or("missing desktop grant")?
            .revision
            .checked_add(1)
            .ok_or("control grant revision exhausted")?;
        if !change.grant {
            self.previous_lease = self.lease.take();
            self.media.release_held().await?;
        }
        self.sharing.enabled()?;
        if !self.enabled()? || change.withdrawn() {
            return Err("desktop role is no longer authorized".into());
        }
        let grant = RemoteControlAccessWire {
            version: 1,
            revision: next_revision,
            lease: change.grant.then(Uuid::new_v4),
            role: if change.grant {
                "controller"
            } else {
                "observer"
            }
            .into(),
        };
        grant.validate().map_err(str::to_string)?;
        self.socket
            .notify(DesktopNotification::ControlAccess, &grant, None)
            .await
            .map_err(|e| e.to_string())?;
        self.sharing.enabled()?;
        let revision = self.socket.require_current().map_err(|e| e.to_string())?;
        if !self.enabled()? || change.withdrawn() {
            return Err("desktop handoff expired during publication".into());
        }
        self.lease = grant.lease;
        self.grant.ack.control_access = Some(grant);
        self.publish(revision)
    }

    async fn exchange(&mut self, mut commands: CommandReceiver) -> Result<EndReason, Failure> {
        let mut policy = tokio::time::interval(Duration::from_millis(200));
        policy.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut video_policy = self
            .sharing
            .backend
            .settings
            .require_current()?
            .remote_desktop;
        let mut deadline = Some(Instant::now() + Duration::from_secs(6));
        let entry = self.sharing.entry.clone();
        loop {
            if *self.sharing.stop.borrow()
                || entry.closed.load(Ordering::Acquire)
                || self
                    .sharing
                    .backend
                    .registry
                    .stopped
                    .load(Ordering::Acquire)
            {
                return Ok(EndReason::UserStopped);
            }
            if !self.enabled()? {
                return Ok(EndReason::PermissionRevoked);
            }
            let clipboard = self.committed && self.clipboard();
            tokio::select! {
                _=self.sharing.stop.changed()=>return Ok(EndReason::UserStopped),
                _=policy.tick()=>{
                    let revision=self.socket.require_current()?;
                    self.sound.check().map_err(capture_failed)?;
                    if self.committed{entry.snapshot.lock().revision=revision;}
                    if deadline.is_some_and(|d|Instant::now()>d){
                        return Err(capture_failed("there was no first video frame".into()));
                    }
                    video_policy=self.sharing.backend.settings.require_current()?.remote_desktop;
                }
                next=self.ticket.incoming.recv(), if self.committed=>{
                    let change=next.ok_or("desktop grant coordinator stopped".to_string())?;
                    let result=self.change(&change).await;
                    let delivered=change.reply.send(result.clone());
                    result?;
                    delivered.map_err(|_|"desktop handoff was withdrawn".to_string())?;
                    // Let the coordinator commit the next phase before serving
                    // a continuously ready stream of capture/input events.
                    tokio::task::yield_now().await;
                }
                command=commands.recv()=>{
                    let (generation,command)=command.ok_or_else(||"the desktop control queue closed".to_string())?;
                    match command {
                        Command::Clipboard(item) if clipboard && self.sharing.backend.registry.owns_clipboard(&entry,generation)=>{
                            item.validate().map_err(str::to_string)?;
                            if item.data.len()>4*1024*1024 || item.data.is_empty(){
                                return Err("the item is outside the LAN clipboard size limit".to_string().into());
                            }
                            if !*self.sharing.stop.borrow() && self.enabled()? && self.ticket.permits_input() {
                                self.socket.notify(DesktopNotification::Clipboard,&item,self.lease).await?;
                            }
                        },
                        Command::Clipboard(_)|Command::ReleaseInput=>{},
                        Command::Stop=>return Ok(EndReason::UserStopped),
                        _=>return Err("a shared screen cannot send viewer input".to_string().into()),
                    }
                }
                event=self.socket.receive(clipboard)=>{
                    let event=event?;
                    if *self.sharing.stop.borrow() || entry.closed.load(Ordering::Acquire) {return Ok(EndReason::UserStopped);}
                    if !self.enabled()?{return Ok(EndReason::PermissionRevoked);}
                    if !self.committed {return Err("unapproved viewer message".to_string().into());}
                    if !self.receive(event).await? {return Ok(EndReason::UserStopped);}
                }
                frame=self.media.frame()=>{
                    let frame=frame.map_err(capture_failed)?;
                    let Some(picture)=self.media.encode(frame,&self.request.stream,&video_policy).await.map_err(capture_failed)? else{continue;};
                    let (w,h)=(picture.width as usize,picture.height as usize);
                    if w>MAX_SCREEN_DIMENSION||h>MAX_SCREEN_DIMENSION||w*h>MAX_SCREEN_PIXELS{
                        return Err(capture_failed("encoded desktop dimensions exceed the LAN bounds".into()));
                    }
                    if *self.sharing.stop.borrow() || entry.closed.load(Ordering::Acquire) {return Ok(EndReason::UserStopped);}
                    if !self.enabled()?{return Ok(EndReason::PermissionRevoked);}
                    if !self.committed {
                        let revision=self.socket.require_current()?;
                        self.socket.notify(DesktopNotification::StreamConfigurationAck,&self.grant,None).await?;
                        self.committed=true;
                        if !self.enabled()?{return Ok(EndReason::PermissionRevoked);}
                        self.socket.require_current()?;
                        self.sound.activate().map_err(capture_failed)?;
                        deadline=None;
                        self.publish(revision)?;
                    }
                    if *self.sharing.stop.borrow() || entry.closed.load(Ordering::Acquire){return Ok(EndReason::UserStopped);}
                    if !self.enabled()?{return Ok(EndReason::PermissionRevoked);}
                    let at=std::time::Instant::now();
                    self.socket.present(&picture).await?;
                    self.media.delivered(at,picture.image_data.len()+36,&video_policy);
                }
            }
        }
    }
}

impl Backend {
    pub(super) async fn share(
        self: Arc<Self>,
        entry: Arc<Entry>,
        invite: Invite,
        approval: oneshot::Sender<Prompt>,
        commands: CommandReceiver,
    ) -> Result<(), String> {
        let _registered = self.registry.register(entry.clone())?;
        let mut sharing = Sharing {
            backend: self.clone(),
            entry: entry.clone(),
            hostname: invite.name.clone(),
            approval: Some(approval),
            stop: entry.local_departure.subscribe(),
        };
        let result = sharing.start(invite, commands).await;
        entry.closed.store(true, Ordering::Release);
        let status = if result.is_ok() {
            self.report(
                &entry,
                ConnectionPhase::Disconnected,
                tr(
                    "已停止共享",
                    "Screen sharing ended",
                    "画面共有を終了しました",
                ),
            )
        } else {
            self.report(
                &entry,
                ConnectionPhase::Failed,
                tr(
                    "屏幕共享中断",
                    "Screen sharing interrupted",
                    "画面共有が中断しました",
                ),
            )
        };
        both(result, status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn managed() -> Request {
        let mut stream = StreamConfigurationWire::viewer(30, false, 1.);
        stream.keyboard_code_namespace = None;
        stream.screen_frame_transport = Some("sbrf-v1".into());
        Request {
            stream,
            remote_control_access_version: Some(1),
            session_termination_version: Some(1),
        }
    }

    #[test]
    fn initial_preview_can_raise_video_only_and_never_claim_a_new_grant() {
        let mut full = managed();
        full.stream.audio_redirection_enabled = Some(false);
        full.stream.audio_transport = Some("disabled".into());
        let mut small = full.background();
        small.stream.stream_configuration_transaction = Some(Transaction::new());
        assert!(small.promotes_initial_preview(&full));
        let mut other = full.clone();
        other.stream.audio_redirection_enabled = Some(true);
        assert!(!small.promotes_initial_preview(&other));
        other = full.clone();
        other.stream.clipboard_sync_enabled = !other.stream.clipboard_sync_enabled;
        assert!(!small.promotes_initial_preview(&other));
        other = full;
        other.remote_control_access_version = None;
        assert!(!small.promotes_initial_preview(&other));
    }

    #[test]
    fn share_requires_supported_managed_media_and_a_fresh_transaction() {
        let initial = managed();
        initial.validate().unwrap();
        let invalid: [fn(&mut Request); 13] = [
            |r| r.remote_control_access_version = None,
            |r| r.session_termination_version = Some(2),
            |r| r.stream.stream_configuration_transaction = None,
            |r| r.stream.stream_configuration_transaction = Some(Transaction { id: Uuid::nil() }),
            |r| r.stream.supported_video_formats = vec!["hevc".into()],
            |r| r.stream.width = Some(8192),
            |r| r.stream.target_frame_rate = 0,
            |r| r.stream.sent_at = f64::NAN,
            |r| r.stream.capture_display_id = Some(15),
            |r| r.stream.audio_redirection_enabled = Some(true),
            |r| r.stream.native_audio_track_enabled = Some(true),
            |r| r.stream.native_video_track_ready = Some(true),
            |r| r.stream.keyboard_code_namespace = Some("usb".into()),
        ];
        for change in invalid {
            let mut other = initial.clone();
            change(&mut other);
            assert!(other.validate().is_err());
        }
    }

    #[test]
    fn view_only_grant_never_confers_control_or_clipboard_permission() {
        let mut request = managed();
        request.stream.clipboard_sync_enabled = true;
        let grant = request.receipt(None).unwrap();
        assert_eq!(grant.ack.transaction, request.transaction().unwrap());
        assert_eq!(grant.session_termination_version, Some(1));
        let access = grant.ack.control_access.unwrap();
        assert_eq!(access.role, "observer");
        assert!(access.lease.is_none());
        let lease = Uuid::new_v4();
        let control = request
            .receipt(Some(lease))
            .unwrap()
            .ack
            .control_access
            .unwrap();
        assert_eq!(control.role, "controller");
        assert_eq!(control.lease, Some(lease));
        assert!(request.receipt(Some(Uuid::nil())).is_err());
        request.session_termination_version = None;
        let legacy = serde_json::to_value(request.receipt(None).unwrap()).unwrap();
        assert!(legacy.get("sessionTerminationVersion").is_none());
    }

    #[test]
    fn refresh_is_not_a_new_screen_or_an_upgrade() {
        let previous = managed();
        let mut next = previous.clone();
        next.stream.stream_refresh_token = Some(2);
        assert!(!previous.may_refresh(&next));
        next.stream.sent_at = 2.;
        next.stream.stream_configuration_transaction = Some(Transaction::new());
        assert!(previous.may_refresh(&next));
        let mut repeated = next.clone();
        repeated.stream.stream_configuration_transaction = Some(Transaction::new());
        assert!(!next.may_refresh(&repeated));
        let mut changed = next.clone();
        changed.stream.clipboard_sync_enabled = true;
        assert!(!previous.may_refresh(&changed));
        changed = next;
        changed.stream.width = Some(1920);
        changed.stream.height = Some(1080);
        assert!(!previous.may_refresh(&changed));
    }

    #[test]
    fn settings_changes_retire_control_or_the_entire_invitation() {
        use skybridge_core::discovery::DeviceCapability;
        let mut s = AppSettings::default();
        s.network.enable_mdns = true;
        s.device.name = "Host".into();
        s.remote_desktop.allow_screen_sharing = true;
        s.remote_desktop.allow_control = true;
        s.device
            .capabilities
            .retain(|item| *item != DeviceCapability::Clipboard);
        require_sharing(&s, "Host").unwrap();
        assert!(can_control(&s, false));
        assert!(!can_control(&s, true));
        s.remote_desktop.allow_control = false;
        assert!(!can_control(&s, false));
        assert!(require_sharing(&s, "Other").is_err());
        s.network.enable_mdns = false;
        assert!(require_sharing(&s, "Host").is_err());
        s.network.enable_mdns = true;
        s.remote_desktop.allow_screen_sharing = false;
        assert!(require_sharing(&s, "Host").is_err());
    }
}
