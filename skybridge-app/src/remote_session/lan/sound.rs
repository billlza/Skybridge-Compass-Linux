//! An explicit per-desktop audio choice. A live setting can withdraw this
//! choice, but switching it on cannot upgrade an existing video-only session.
use super::{AppSettings, PairedDesktop, RuntimeSettings, StreamConfigurationWire, watch};
use skybridge_core::media::AudioMode;
#[cfg(feature = "audio")]
use skybridge_core::media::{AudioRuntimeState, AudioSessionRuntime};

pub(super) struct Sound {
    grant: Option<(AudioMode, watch::Receiver<()>)>,
    #[cfg(feature = "audio")]
    runtime: Option<AudioSessionRuntime>,
}

impl Sound {
    pub(super) fn available(settings: &AppSettings) -> bool {
        cfg!(feature = "audio") && settings.remote_desktop.allows_desktop_audio()
    }

    pub(super) fn new(settings: &RuntimeSettings, requested: bool) -> Result<Self, String> {
        Ok(Self {
            grant: if requested {
                Some(settings.desktop_audio_permission()?)
            } else {
                None
            },
            #[cfg(feature = "audio")]
            runtime: None,
        })
    }

    pub(super) fn receiving(&self) -> Option<bool> {
        #[cfg(feature = "audio")]
        if let Some(runtime) = &self.runtime {
            return Some(runtime.telemetry().receiving_audio);
        }
        None
    }

    pub(super) fn permitted(&self) -> bool {
        self.grant
            .as_ref()
            .is_none_or(|(_, permit)| matches!(permit.has_changed(), Ok(false)))
    }

    pub(super) fn check(&self) -> Result<(), String> {
        if !self.permitted() {
            return Err("desktop audio permission was revoked".into());
        }
        #[cfg(feature = "audio")]
        if let Some(runtime) = &self.runtime {
            match runtime.state() {
                AudioRuntimeState::Running | AudioRuntimeState::Prepared => {}
                AudioRuntimeState::Failed(error) => return Err(error),
                AudioRuntimeState::Stopped => {
                    return Err("desktop audio stopped unexpectedly".into());
                }
            }
        }
        Ok(())
    }

    pub(super) async fn prepare_viewer(
        &mut self,
        socket: &mut PairedDesktop,
        config: &mut StreamConfigurationWire,
    ) -> Result<(), String> {
        self.check()?;
        #[cfg(feature = "audio")]
        if let Some((mode, permission)) = &self.grant {
            let runtime = socket
                .prepare_audio_receiver(*mode, permission.clone())
                .await
                .map_err(|e| e.to_string())?;
            let bound = runtime.config();
            config.audio_redirection_enabled = Some(true);
            config.audio_mode = Some(mode.wire_name().into());
            config.audio_transport = Some(skybridge_core::media::AUDIO_TRANSPORT_PQC_V1.into());
            config.media_session_id = Some(bound.session_id.clone());
            config.media_audio_endpoint = Some(skybridge_core::webrtc::MediaAudioEndpointWire {
                host: bound.endpoint.host.clone(),
                port: bound.endpoint.port,
                relay_token: None,
                expires_at: None,
            });
            config.audio_sample_rate = Some(48_000);
            config.audio_channel_count = Some(2);
            config.compatibility_audio_fallback_enabled = Some(false);
            config.media_fallback_policy = Some("fail-fast".into());
            self.runtime = Some(runtime);
        }
        #[cfg(not(feature = "audio"))]
        let _ = (socket, config);
        self.check()
    }

    #[cfg(target_os = "linux")]
    pub(super) async fn prepare_host(
        &mut self,
        socket: &mut skybridge_core::p2p::SharedDesktop,
        request: &StreamConfigurationWire,
    ) -> Result<(), String> {
        self.check()?;
        if (request.audio_redirection_enabled == Some(true)) != self.grant.is_some() {
            return Err("desktop sound request changed during approval".into());
        }
        #[cfg(feature = "audio")]
        if let Some((_, permission)) = &self.grant {
            let runtime = socket
                .prepare_audio_sender(request, permission.clone())
                .await
                .map_err(|e| e.to_string())?;
            self.runtime = Some(runtime);
        }
        #[cfg(not(feature = "audio"))]
        let _ = socket;
        self.check()
    }

    pub(super) fn activate(&self) -> Result<(), String> {
        self.check()?;
        if self.grant.is_none() {
            return Ok(());
        }
        #[cfg(feature = "audio")]
        if let Some(runtime) = &self.runtime {
            return runtime.activate().map_err(|e| e.to_string());
        }
        Err("cannot acknowledge an unprepared audio path".into())
    }

    pub(super) async fn set_active(&self, active: bool) -> Result<(), String> {
        self.check()?;
        if self.grant.is_none() {
            return Ok(());
        }
        #[cfg(feature = "audio")]
        if let Some(runtime) = &self.runtime {
            return runtime
                .set_desktop_active(active)
                .await
                .map_err(|e| e.to_string());
        }
        #[cfg(not(feature = "audio"))]
        let _ = active;
        Err("an approved desktop lost its audio owner".into())
    }

    pub(super) async fn close(&mut self) -> Result<(), String> {
        #[cfg(feature = "audio")]
        if let Some(runtime) = &mut self.runtime {
            runtime.stop().await.map_err(|e| e.to_string())?;
            self.runtime = None;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sound_is_opt_in_and_a_disabled_then_restored_preference_cannot_resume_capture() {
        let mut changes = AppSettings::default();
        let settings = RuntimeSettings::new(changes.clone());
        assert!(Sound::new(&settings, true).is_err());
        let silent = Sound::new(&settings, false).unwrap();
        changes.remote_desktop.audio_redirection = true;
        settings.publish_valid(changes.clone()).unwrap();
        assert!(silent.grant.is_none());
        assert!(silent.activate().is_ok());
        if !cfg!(feature = "audio") {
            assert!(Sound::new(&settings, true).is_err());
            return;
        }
        let prior = Sound::new(&settings, true).unwrap();
        assert!(prior.activate().is_err());
        settings.publish_valid(changes.clone()).unwrap();
        assert!(prior.permitted());
        changes.remote_desktop.audio_redirection = false;
        settings.publish_valid(changes.clone()).unwrap();
        changes.remote_desktop.audio_redirection = true;
        settings.publish_valid(changes.clone()).unwrap();
        assert!(!prior.permitted());
        let udp = Sound::new(&settings, true).unwrap();
        changes.remote_desktop.enable_udp_transport = false;
        settings.publish_valid(changes.clone()).unwrap();
        assert!(!Sound::available(&changes) && Sound::new(&settings, true).is_err());
        changes.remote_desktop.enable_udp_transport = true;
        settings.publish_valid(changes.clone()).unwrap();
        assert!(!udp.permitted());
        let current = Sound::new(&settings, true).unwrap();
        settings
            .publish_invalid(&std::io::Error::other("untrusted"))
            .unwrap();
        assert!(!current.permitted());
        assert!(Sound::new(&settings, true).is_err());
        settings.publish_valid(changes).unwrap();
        assert!(!current.permitted());
        assert!(Sound::new(&settings, true).unwrap().permitted());
    }
}
