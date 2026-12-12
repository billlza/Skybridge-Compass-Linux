//! Transport adapter for the same native capture and input owners as WebRTC.
//! Only the LAN wire uses Apple virtual keys and absolute encoded pixels.
use super::*;
use skybridge_core::remote::keyboard::KEYBOARD_NAMESPACE;
use skybridge_ui::settings::RemoteDesktopSettings;

pub(in crate::remote_session) struct DesktopMedia {
    resources: Resources,
    first: Option<CapturedFrame>,
    sequence: u64,
    pacing: delivery::FrameDelivery,
}

impl DesktopMedia {
    pub(in crate::remote_session) async fn open(
        config: &StreamConfigurationWire,
        settings: &crate::AppSettings,
        control: bool,
    ) -> Result<Self, String> {
        if !settings.remote_desktop.allow_screen_sharing
            || (control && !settings.remote_desktop.allow_control)
        {
            return Err("screen control settings no longer authorize sharing".into());
        }
        let (resources, first) = prepare_capture(config, settings, control).await?;
        Ok(Self {
            resources,
            first: Some(first),
            sequence: 1,
            pacing: delivery::FrameDelivery::new(std::time::Instant::now()),
        })
    }

    pub(in crate::remote_session) async fn frame(&mut self) -> Result<CapturedFrame, String> {
        if let Some(first) = self.first.take() {
            return Ok(first);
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
        let screen = encode_capture(
            &mut self.resources,
            frame,
            config,
            policy,
            self.sequence,
            &mut self.pacing,
        )
        .await?;
        if let Some(picture) = &screen {
            if self.sequence == 1 && picture.is_sync_frame != Some(true) {
                return Err("desktop did not begin with a complete keyframe".into());
            }
            self.sequence = self
                .sequence
                .checked_add(1)
                .ok_or("desktop frame sequence exhausted")?;
        }
        Ok(screen)
    }

    pub(in crate::remote_session) fn request_refresh(&mut self) {
        self.resources.encoder.request_keyframe();
    }

    pub(in crate::remote_session) fn delivered(
        &mut self,
        at: std::time::Instant,
        size: usize,
        policy: &RemoteDesktopSettings,
    ) {
        self.pacing.delivered(
            at,
            std::time::Instant::now(),
            size,
            policy.bandwidth_limit_mbps,
            policy.adaptive_bandwidth,
            self.resources.encoder.config().framerate,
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
