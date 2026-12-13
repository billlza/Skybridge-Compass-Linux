//! Transport adapter for the same native capture and input owners as WebRTC.
//! Only the LAN wire uses Apple virtual keys and absolute encoded pixels.
use super::*;
use skybridge_core::remote::keyboard::KEYBOARD_NAMESPACE;
use skybridge_ui::settings::RemoteDesktopSettings;

pub(in crate::remote_session) struct DesktopMedia {
    resources: Resources,
    first: Option<CapturedFrame>,
    pacing: delivery::FrameDelivery,
    next_preview: Option<std::time::Instant>,
    wait_for_refresh: bool,
}

impl DesktopMedia {
    pub(in crate::remote_session) async fn open(
        config: &StreamConfigurationWire,
        settings: &crate::AppSettings,
        control: bool,
        approved: &crate::sharing_display::Target,
    ) -> Result<Self, String> {
        if !settings.remote_desktop.allow_screen_sharing
            || (control && !settings.remote_desktop.allow_control)
        {
            return Err("screen control settings no longer authorize sharing".into());
        }
        // The Apple workspace can start in its low-rate tier. Keep the same
        // display binding when it is promoted. The bounded capture queue lets
        // X11 skip pixel reads while an inactive host has a pending sample.
        let mut initial = config.clone();
        if initial.target_frame_rate <= 2 {
            initial.target_frame_rate = settings.remote_desktop.framerate as i32;
        }
        let (mut resources, first) = prepare_capture(&initial, settings, control, approved).await?;
        resources.framerate = resources
            .framerate
            .min(config.target_frame_rate as u32)
            .max(1);
        Ok(Self {
            resources,
            next_preview: None,
            wait_for_refresh: false,
            first: Some(first),
            pacing: delivery::FrameDelivery::new(std::time::Instant::now()),
        })
    }

    pub(in crate::remote_session) async fn frame(&mut self) -> Result<CapturedFrame, String> {
        if let Some(first) = self.first.take() {
            return Ok(first);
        }
        if let Some(deadline) = self.next_preview {
            tokio::time::sleep_until(deadline.into()).await;
            self.next_preview = None;
        }
        self.resources
            .frames
            .recv()
            .await
            .ok_or("screen capture ended".into())
    }

    pub(in crate::remote_session) async fn encode(
        &mut self,
        frame: CapturedFrame,
        config: &StreamConfigurationWire,
        policy: &RemoteDesktopSettings,
    ) -> Result<Option<ScreenDataWire>, String> {
        let next =
            encode_capture(&mut self.resources, frame, config, policy, &mut self.pacing).await?;
        if self.wait_for_refresh
            && let Some(picture) = &next
        {
            if picture.is_sync_frame != Some(true) {
                return Err("a changed desktop stream did not start with a refresh frame".into());
            }
            self.wait_for_refresh = false;
        }
        Ok(next)
    }

    // A focus change is a video renegotiation, not a new capture grant.
    // Retain the approved output, held-input owner and monotonic frame sequence.
    pub(in crate::remote_session) async fn change_profile(
        &mut self,
        config: &StreamConfigurationWire,
        settings: &RemoteDesktopSettings,
    ) -> Result<(), String> {
        let resources = &mut self.resources;
        resources.release_held().await?;
        let (_, _, width, height) = resources.geometry;
        let requested = match (config.width, config.height) {
            (None, None) => None,
            (Some(w), Some(h)) if (2..=8192).contains(&w) && (2..=8192).contains(&h) => {
                Some((w as u32, h as u32))
            }
            _ => return Err("missing paired desktop geometry".into()),
        };
        let size = frame_size((width, height), requested, settings.resolution.size())?;
        let rate = u32::try_from(config.target_frame_rate)
            .map_err(|e| e.to_string())?
            .min(settings.framerate);
        if !(1..=120).contains(&rate) {
            return Err("invalid paired desktop frame rate".into());
        }
        let mut encoder = resources.encoder.lock().await;
        let profile = EncoderConfig {
            framerate: rate,
            ..encoder.config().clone()
        };
        encoder.shutdown().await.map_err(|e| e.to_string())?;
        *encoder = UnifiedEncoder::new(profile).map_err(|e| e.to_string())?;
        encoder
            .initialize(size.0, size.1)
            .await
            .map_err(|e| e.to_string())?;
        encoder.request_keyframe();
        resources.framerate = rate;
        resources.encoded_size = size;
        self.next_preview = None;
        self.wait_for_refresh = true;
        self.pacing = delivery::FrameDelivery::new(std::time::Instant::now());
        // Discard only samples that were already pending at the transition.
        for _ in 0..resources.frames.len() {
            resources.frames.try_recv().map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub(in crate::remote_session) async fn request_refresh(&mut self) {
        self.resources.encoder.lock().await.request_keyframe();
    }

    pub(in crate::remote_session) fn delivered(
        &mut self,
        at: std::time::Instant,
        size: usize,
        policy: &RemoteDesktopSettings,
    ) {
        if self.resources.framerate <= 2 {
            self.next_preview =
                Some(at + Duration::from_secs_f64(1.0 / f64::from(self.resources.framerate)));
        }
        self.pacing.delivered(
            at,
            std::time::Instant::now(),
            size,
            policy.bandwidth_limit_mbps,
            policy.adaptive_bandwidth,
            self.resources.framerate,
        );
    }

    pub(in crate::remote_session) async fn key(
        &mut self,
        event: KeyboardEventWire,
    ) -> Result<(), String> {
        let physical = physical(event)?;
        self.resources
            .input(HostInput::Key(physical), Some(KEYBOARD_NAMESPACE))
            .await
    }

    pub(in crate::remote_session) async fn pointer(&mut self, bytes: &[u8]) -> Result<(), String> {
        let mouse = normalized(bytes, self.resources.encoded_size)?;
        self.resources.input(HostInput::Mouse(mouse), None).await
    }

    pub(in crate::remote_session) async fn release_held(&mut self) -> Result<(), String> {
        self.resources.release_held().await
    }

    pub(in crate::remote_session) fn input_released(&self) -> bool {
        self.resources.input_released()
    }

    pub(in crate::remote_session) async fn close(&mut self) -> Result<(), String> {
        self.resources.close().await
    }
}

fn physical(event: KeyboardEventWire) -> Result<KeyboardEventWire, String> {
    if event.key_code_namespace.is_some() || !event.timestamp.is_finite() || event.timestamp <= 0. {
        return Err("unsupported LAN keyboard format".into());
    }
    let key = u16::try_from(event.key_code)
        .ok()
        .and_then(HidKey::from_mac_virtual_key)
        .ok_or("unmapped Apple physical key")?;
    KeyboardEventWire::physical(key, event.event_type, event.timestamp).map_err(|e| e.to_string())
}

fn normalized(bytes: &[u8], (width, height): (u32, u32)) -> Result<MouseEventWire, String> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Pixels {
        #[serde(rename = "type")]
        kind: MouseEventTypeWire,
        x: f64,
        y: f64,
        timestamp: f64,
        click_count: Option<u8>,
    }
    let value: Pixels = serde_json::from_slice(bytes).map_err(|_| "malformed desktop pointer")?;
    if width < 2
        || height < 2
        || !value.timestamp.is_finite()
        || value.timestamp <= 0.
        || !(0.0..=f64::from(width - 1)).contains(&value.x)
        || !(0.0..=f64::from(height - 1)).contains(&value.y)
        || value.click_count.is_some_and(|n| n > 3)
    {
        return Err("pointer is outside the approved desktop frame".into());
    }
    Ok(MouseEventWire {
        event_type: value.kind,
        x: value.x / f64::from(width - 1),
        y: value.y / f64::from(height - 1),
        timestamp: value.timestamp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_keys_are_translated_once_and_never_become_native_keycodes() {
        let apple = KeyboardEventWire {
            event_type: KeyboardEventTypeWire::KeyDown,
            key_code: 0,
            key_code_namespace: None,
            timestamp: 12.0,
        };
        let mapped = physical(apple.clone()).unwrap();
        assert_eq!(
            mapped
                .physical_key(Some(KEYBOARD_NAMESPACE))
                .unwrap()
                .usage(),
            4
        );
        assert!(physical(mapped).is_err());
        for code in [-1, 65535, i32::MAX] {
            assert!(
                physical(KeyboardEventWire {
                    key_code: code,
                    ..apple.clone()
                })
                .is_err()
            );
        }
    }

    #[test]
    fn lan_pointer_accepts_the_last_encoded_pixel_but_rejects_the_first_outside() {
        let edge = br#"{"type":"leftMouseDown","x":319,"y":191,"timestamp":42,"clickCount":1}"#;
        let event = normalized(edge, (320, 192)).unwrap();
        assert_eq!(event.event_type, MouseEventTypeWire::LeftMouseDown);
        assert_eq!((event.x, event.y), (1., 1.));
        assert!(normalized(edge, (319, 192)).is_err());
        assert!(normalized(edge, (320, 191)).is_err());
        assert!(normalized(edge, (1, 1)).is_err());
        assert!(
            normalized(
                br#"{"type":"mouseMoved","x":-0.1,"y":1,"timestamp":1}"#,
                (320, 192)
            )
            .is_err()
        );
    }
}
