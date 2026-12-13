use super::*;
use skybridge_core::{
    media::{AudioFlow, AudioRuntimeState, AudioSessionConfig, AudioSessionRuntime},
    webrtc::{MediaRelayRole, SignalingControlClient},
};
use tokio::sync::watch;

#[derive(Clone)]
pub(crate) struct MediaAccess {
    client: Arc<SignalingControlClient>,
    session: String,
    token: Arc<str>,
    role: MediaRelayRole,
}
impl MediaAccess {
    pub(super) async fn local_lease(
        self,
    ) -> Result<skybridge_core::webrtc::MediaRelayLease, String> {
        self.client
            .request_local_media_lease(&self.session, &self.token, self.role)
            .await
            .map_err(|e| e.to_string())
    }

    pub fn new(
        client: Arc<SignalingControlClient>,
        session: String,
        token: String,
        role: MediaRelayRole,
    ) -> Self {
        Self {
            client,
            session,
            token: token.into(),
            role,
        }
    }
}
struct PreparedAudio {
    permission: watch::Receiver<()>,
    config: StreamConfigurationWire,
    runtime: AudioSessionRuntime,
    transcript: Vec<u8>,
}
pub(super) struct ActiveAudio {
    permission: watch::Receiver<()>,
    runtime: AudioSessionRuntime,
    transcript: Vec<u8>,
}
pub(super) struct Preparation {
    cancelled: watch::Sender<bool>,
    worker: tokio::task::JoinHandle<Result<Option<PreparedAudio>, String>>,
}
impl SessionRemote {
    pub(super) fn start_audio_preparation(
        &mut self,
        config: StreamConfigurationWire,
        (mode, permission): AudioChoice,
        handle: Arc<WebRtcCrossNetworkHandle>,
        state: super::super::WebRtcSessionState,
    ) -> Result<(), String> {
        if !matches!(permission.has_changed(), Ok(false)) {
            return Err("desktop audio was disabled after this request".into());
        }
        if self.preparing.is_some() || self.audio.is_some() {
            return Err("an audio resource owner is already active".into());
        }
        let access = self.media_access.clone();
        if access.session != self.entry.session {
            return Err("media admission belongs to another session".into());
        }
        let (cancelled, mut cancellation) = watch::channel(false);
        let mut shutdown = state.shutdown.subscribe();
        let worker = tokio::spawn(async move {
            if state.closed.load(Ordering::Acquire) || *cancellation.borrow() {
                return Ok(None);
            }
            let mut revoked = permission.clone();
            let lease = tokio::select! { biased;
                _ = revoked.changed() => return Err("audio permission changed while requesting a relay".into()),
                _ = cancellation.changed() => return Ok(None),
                _ = shutdown.changed() => return Ok(None),
                lease = access.clone().local_lease() => lease?,
            };
            super::super::exact_trusted_webrtc_peer(&handle, &state).await?;
            let media_id = uuid::Uuid::new_v4().to_string().to_ascii_uppercase();
            let (keys, transcript, role) = handle
                .bind_media_keys(&media_id)
                .await
                .map_err(|e| e.to_string())?;
            let audio_config =
                AudioSessionConfig::new(&media_id, mode, (&lease.endpoint).into(), role);
            // Native start is bounded and owns its cleanup; do not cancel midway
            // through opening a native device and detach its owner.
            let hint = lease.receiver_hint();
            let mut runtime = AudioSessionRuntime::prepare_room(
                audio_config,
                keys,
                AudioFlow::ReceivePlayback,
                permission.clone(),
                lease,
                move || access.clone().local_lease(),
            )
            .await
            .map_err(|e| e.to_string())?;
            let admitted = !state.closed.load(Ordering::Acquire)
                && !*cancellation.borrow()
                && !*shutdown.borrow()
                && handle.media_binding_is_current(&transcript).await
                && matches!(permission.has_changed(), Ok(false));
            if !admitted {
                runtime.stop().await.map_err(|e| e.to_string())?;
                if *cancellation.borrow()
                    || *shutdown.borrow()
                    || state.closed.load(Ordering::Acquire)
                {
                    return Ok(None);
                }
                return Err("the audio permission or handshake changed during preparation".into());
            }
            let mut config = config;
            config.audio_redirection_enabled = Some(true);
            config.audio_transport = Some(skybridge_core::media::AUDIO_TRANSPORT_PQC_V1.into());
            config.audio_mode = Some(mode.wire_name().into());
            config.media_session_id = Some(media_id);
            config.media_audio_endpoint = Some(hint);
            Ok(Some(PreparedAudio {
                permission,
                config,
                runtime,
                transcript,
            }))
        });
        self.preparing = Some(Preparation { cancelled, worker });
        self.entry.snapshot.lock().status = session_text(
            "正在准备音频输出和本机中继租约",
            "Preparing audio output and the local relay",
            "音声出力と中継接続を準備中",
        )
        .into();
        Ok(())
    }
    pub(super) async fn poll_audio(
        &mut self,
        handle: &Arc<WebRtcCrossNetworkHandle>,
        state: &super::super::WebRtcSessionState,
    ) -> Result<(), String> {
        if self
            .preparing
            .as_ref()
            .is_some_and(|preparation| preparation.worker.is_finished())
        {
            let preparation = self
                .preparing
                .take()
                .ok_or("audio preparation owner disappeared")?;
            if let Some(prepared) = preparation
                .worker
                .await
                .map_err(|e| format!("audio preparation worker failed: {e}"))??
            {
                let PreparedAudio {
                    permission,
                    config,
                    runtime,
                    transcript,
                } = prepared;
                self.audio = Some(ActiveAudio {
                    permission: permission.clone(),
                    runtime,
                    transcript,
                });
                if !matches!(permission.has_changed(), Ok(false)) {
                    self.close_audio().await?;
                    self.entry.snapshot.lock().status = session_text(
                        "系统声音权限已撤销",
                        "System audio permission was withdrawn",
                        "システム音声の許可が取り消されました",
                    )
                    .into();
                    return Ok(());
                }
                send(handle, RemoteMessageTypeWire::StreamConfiguration, &config).await?;
                self.pending = Some((
                    config,
                    tokio::time::Instant::now() + Duration::from_secs(90),
                ));
                self.entry.snapshot.lock().status = session_text(
                    "音频输出已准备，等待对端确认",
                    "Audio output ready. Waiting for approval.",
                    "音声出力の準備完了。相手の承認待ちです",
                )
                .into();
            }
        }
        if let Some(audio) = self.audio.as_ref() {
            if !handle.media_binding_is_current(&audio.transcript).await {
                return Err(
                    "audio handshake epoch was replaced; a fresh stream transaction is required"
                        .into(),
                );
            }
            if !state
                .runtime_settings
                .require_current()?
                .remote_desktop
                .allows_desktop_audio()
                || !matches!(audio.permission.has_changed(), Ok(false))
            {
                self.stop(handle).await?;
                self.entry.snapshot.lock().status = session_text(
                    "系统声音权限已撤销，远程屏幕已停止",
                    "Remote screen stopped because audio permission was withdrawn",
                    "音声の許可が取り消されたため画面共有を停止しました",
                )
                .into();
                return Ok(());
            }
            self.entry.snapshot.lock().receiving_audio =
                Some(audio.runtime.telemetry().receiving_audio);
            match audio.runtime.state() {
                AudioRuntimeState::Prepared | AudioRuntimeState::Running => {}
                AudioRuntimeState::Stopped => {
                    return Err("audio worker stopped before stream termination".into());
                }
                AudioRuntimeState::Failed(reason) => return Err(reason),
            }
        }
        Ok(())
    }
    pub(super) fn activate_audio(&self) -> Result<(), String> {
        if let Some(audio) = self.audio.as_ref() {
            audio.runtime.activate().map_err(|e| e.to_string())?;
        }
        Ok(())
    }
    pub(super) fn cancel_audio_preparation(&self) {
        if let Some(preparation) = self.preparing.as_ref() {
            preparation.cancelled.send_replace(true);
        }
    }
    pub(super) async fn close_audio(&mut self) -> Result<(), String> {
        self.cancel_audio_preparation();
        let mut failures = Vec::new();
        if let Some(preparation) = self.preparing.take() {
            match preparation.worker.await {
                Ok(Ok(Some(mut prepared))) => {
                    if let Err(error) = prepared.runtime.stop().await {
                        failures.push(error.to_string());
                    }
                }
                Ok(Ok(None)) => {}
                Ok(Err(error)) => failures.push(error),
                Err(error) => failures.push(format!("audio preparation worker failed: {error}")),
            }
        }
        if let Some(mut audio) = self.audio.take()
            && let Err(error) = audio.runtime.stop().await
        {
            failures.push(error.to_string());
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(failures.join("; "))
        }
    }
}
