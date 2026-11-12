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
        &self,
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
    config: StreamConfigurationWire,
    runtime: AudioSessionRuntime,
    transcript: Vec<u8>,
}
pub(super) struct ActiveAudio {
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
        settings: super::super::AppSettings,
        handle: Arc<WebRtcCrossNetworkHandle>,
        state: super::super::WebRtcSessionState,
    ) -> Result<(), String> {
        if !settings.remote_desktop.audio_redirection {
            return Err("remote audio is disabled in settings".into());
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
            let lease = tokio::select! { biased;
                _ = cancellation.changed() => return Ok(None),
                _ = shutdown.changed() => return Ok(None),
                lease = access.client.request_local_media_lease(&access.session, &access.token, access.role) => lease.map_err(|e| e.to_string())?,
            };
            super::super::exact_trusted_webrtc_peer(&handle, &state).await?;
            let media_id = uuid::Uuid::new_v4().to_string().to_ascii_uppercase();
            let (keys, transcript, role) = handle
                .bind_media_keys(&media_id)
                .await
                .map_err(|e| e.to_string())?;
            let mode = settings.remote_desktop.audio_mode;
            let audio_config =
                AudioSessionConfig::new(&media_id, mode, (&lease.endpoint).into(), role);
            // Native start is bounded and owns its cleanup; do not cancel midway
            // through opening a native device and detach its owner.
            let mut runtime =
                AudioSessionRuntime::start(audio_config, keys, AudioFlow::ReceivePlayback)
                    .await
                    .map_err(|e| e.to_string())?;
            let admitted = !state.closed.load(Ordering::Acquire)
                && !*cancellation.borrow()
                && !*shutdown.borrow()
                && handle.media_binding_is_current(&transcript).await
                && state
                    .runtime_settings
                    .require_current()?
                    .remote_desktop
                    .audio_redirection;
            if !admitted {
                runtime.stop().await.map_err(|e| e.to_string())?;
                return Ok(None);
            }
            let mut config = config;
            config.audio_redirection_enabled = Some(true);
            config.audio_transport = Some(skybridge_core::media::AUDIO_TRANSPORT_PQC_V1.into());
            config.audio_mode = Some(mode.wire_name().into());
            config.media_session_id = Some(media_id);
            config.media_audio_endpoint = Some(lease.endpoint);
            Ok(Some(PreparedAudio {
                config,
                runtime,
                transcript,
            }))
        });
        self.preparing = Some(Preparation { cancelled, worker });
        self.entry.snapshot.lock().status = "正在准备音频输出和本机中继租约".into();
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
                    config,
                    runtime,
                    transcript,
                } = prepared;
                self.audio = Some(ActiveAudio {
                    runtime,
                    transcript,
                });
                send(handle, RemoteMessageTypeWire::StreamConfiguration, &config).await?;
                self.pending = Some((
                    config,
                    tokio::time::Instant::now() + Duration::from_secs(90),
                ));
                self.entry.snapshot.lock().status = "音频输出已准备，等待对端确认".into();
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
                .audio_redirection
            {
                return Err("remote audio permission was revoked".into());
            }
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
