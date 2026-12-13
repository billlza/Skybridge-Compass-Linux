//! One authorized transport and one transaction at a time per paired host.
//! A demoted host retains its video sequence and authenticated control grant,
//! while the local input, renderer, audio and clipboard owners are retired.
use super::*;
use skybridge_core::webrtc::StreamConfigurationTransactionWire as Transaction;

pub(super) struct Change {
    previous: Transaction,
    foreground: bool,
    confirmed: bool,
    deadline: Instant,
    reply: oneshot::Sender<Result<(), String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Held {
    Key(u32),
    Button(u8),
}

pub(super) fn background(original: &StreamConfigurationWire) -> StreamConfigurationWire {
    let mut next = original.clone();
    let width = original.width.unwrap_or(1280);
    let height = original.height.unwrap_or(720);
    let scale = 1.0f64
        .min(1280.0 / f64::from(width))
        .min(720.0 / f64::from(height));
    next.width = Some(((f64::from(width) * scale).floor() as i32).max(2));
    next.height = Some(((f64::from(height) * scale).floor() as i32).max(2));
    next.target_frame_rate = original.target_frame_rate.min(2);
    next.adaptive_resolution_enabled = Some(false);
    next.audio_redirection_enabled = Some(false);
    next.audio_transport = Some("disabled".into());
    next.audio_mode = None;
    next.media_session_id = None;
    next.media_audio_endpoint = None;
    next
}

impl Viewer {
    pub(super) fn focus_deadline(&self) -> Result<(), String> {
        if self
            .changing
            .as_ref()
            .is_some_and(|change| change.reply.is_closed() || Instant::now() >= change.deadline)
        {
            return Err("the desktop focus request expired or was withdrawn".into());
        }
        Ok(())
    }

    pub(super) async fn begin_focus(
        &mut self,
        socket: &mut PairedDesktop,
        worker: &mut Option<RemoteJsonVideoWorker>,
        sound: &Sound,
        foreground: bool,
        reply: oneshot::Sender<Result<(), String>>,
    ) -> Result<(), String> {
        if self.changing.is_some()
            || !self.access.acknowledged()
            || self.focused == foreground
            || (!foreground && self.geometry.is_none())
        {
            let _ = reply.send(Err("the selected desktop is not ready to switch".into()));
            return Ok(());
        }
        self.revalidate(socket)?;
        let previous = self
            .request
            .stream_configuration_transaction
            .ok_or("missing live desktop transaction")?;
        let mut request = if foreground {
            self.original.clone()
        } else {
            background(&self.original)
        };
        request.stream_configuration_transaction = Some(Transaction::new());
        request.sent_at = now()?;
        self.changing = Some(Change {
            previous,
            foreground,
            confirmed: false,
            deadline: Instant::now() + Duration::from_secs(30),
            reply,
        });
        // The command queue is FIFO. Accepted events are sent before the final
        // releases. Advancing the generation fences later events from the old UI.
        if !foreground {
            self.command(socket, Command::ReleaseInput).await?;
        }
        self.focused = false;
        self.geometry = None;
        self.publish_access(socket.trust_revision())?;
        if !foreground {
            sound.set_active(false).await?;
            if let Some(decoder) = worker.take() {
                decoder
                    .shutdown(Instant::now() + Duration::from_secs(3))
                    .await?;
            }
        }
        self.focus_deadline()?;
        self.revalidate(socket)?;
        let data = encode(
            RemoteMessageTypeWire::StreamConfiguration,
            &ManagedConfiguration {
                config: &request,
                remote_control_access_version: 1,
                session_termination_version: TERMINATION_VERSION,
            },
            None,
        )?;
        socket
            .send_control(&data)
            .await
            .map_err(|e| e.to_string())?;
        self.request = request;
        Ok(())
    }

    pub(super) fn acknowledge_change(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.focus_deadline()?;
        let change = self
            .changing
            .as_mut()
            .ok_or("unexpected desktop focus acknowledgement")?;
        if change.confirmed {
            return Err("duplicate desktop focus acknowledgement".into());
        }
        self.access.replace(change.previous, &self.request, bytes)?;
        change.confirmed = true;
        if change.foreground {
            self.waiting_sync = true;
        } else {
            self.finish_focus()?;
        }
        Ok(())
    }

    pub(super) fn resume_picture(&self) -> bool {
        self.changing
            .as_ref()
            .is_some_and(|c| c.confirmed && c.foreground)
    }

    pub(super) fn finish_focus(&mut self) -> Result<(), String> {
        self.focus_deadline()?;
        let change = self
            .changing
            .take()
            .ok_or("missing pending focus request")?;
        if !change.confirmed || change.foreground != self.focused {
            return Err("the desktop focus operation did not settle".into());
        }
        change
            .reply
            .send(Ok(()))
            .map_err(|_| "desktop focus cancelled".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn background_caps_preserve_aspect_identity_and_existing_permissions() {
        let mut request = StreamConfigurationWire::viewer(60, true, 1.0);
        request.audio_redirection_enabled = Some(true);
        request.audio_mode = Some("low-latency".into());
        request.media_session_id = Some("chosen".into());
        for (w, h, rate, x, y, fps) in [
            (3840, 2160, 60, 1280, 720, 2),
            (1920, 1200, 30, 1152, 720, 2),
            (720, 1280, 20, 405, 720, 2),
            (576, 320, 1, 576, 320, 1),
        ] {
            request.width = Some(w);
            request.height = Some(h);
            request.target_frame_rate = rate;
            let next = background(&request);
            assert_eq!(
                (next.width, next.height, next.target_frame_rate),
                (Some(x), Some(y), fps)
            );
            assert_eq!(next.adaptive_resolution_enabled, Some(false));
            assert_eq!(next.audio_redirection_enabled, Some(false));
            assert_eq!(next.audio_transport.as_deref(), Some("disabled"));
            assert!(
                next.audio_mode.is_none()
                    && next.media_session_id.is_none()
                    && next.media_audio_endpoint.is_none()
            );
            assert_eq!(
                next.remote_control_security_identity,
                request.remote_control_security_identity
            );
            assert_eq!(next.clipboard_sync_enabled, request.clipboard_sync_enabled);
        }
    }
}
