//! LAN desktop mouse messages carry the Mac click count. The WebRTC
//! mouse payload stays normalized and never gains these optional fields.
use super::{MouseEventTypeWire as Kind, MouseEventWire, Serialize};

#[derive(Serialize)]
pub(super) struct DesktopPointer<'a> {
    #[serde(flatten)]
    event: &'a MouseEventWire,
    #[serde(rename = "clickCount", skip_serializing_if = "Option::is_none")]
    count: Option<u8>,
}

#[derive(Default)]
struct Button {
    last: Option<(f64, f64, f64)>,
    pending: Option<u8>,
}

#[derive(Default)]
pub(super) struct Clicks {
    left: Button,
    right: Button,
    size: Option<(u16, u16)>,
}

impl Clicks {
    pub fn classify<'a>(
        &mut self,
        event: &'a MouseEventWire,
        size: (u16, u16),
        interval: u16,
    ) -> DesktopPointer<'a> {
        if self.size != Some(size) {
            *self = Self {
                size: Some(size),
                ..Default::default()
            };
        }
        let (button, pressed) = match event.event_type {
            Kind::LeftMouseDown => (&mut self.left, true),
            Kind::LeftMouseUp => (&mut self.left, false),
            Kind::RightMouseDown => (&mut self.right, true),
            Kind::RightMouseUp => (&mut self.right, false),
            _ => return DesktopPointer { event, count: None },
        };
        let count = if pressed {
            let double = button.last.is_some_and(|(x, y, t)| {
                event.timestamp > 0.
                    && (0.0..=f64::from(interval) / 1000.0).contains(&(event.timestamp - t))
                    && (event.x - x).hypot(event.y - y) <= 8.
            });
            let count = if double { 2 } else { 1 };
            button.last = Some((event.x, event.y, event.timestamp));
            button.pending = Some(count);
            count
        } else {
            button.pending.take().unwrap_or(1)
        };
        DesktopPointer {
            event,
            count: Some(count),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn down_and_release_pair_by_button_on_one_frame_and_never_change_the_room_wire() {
        let mut clicks = Clicks::default();
        let mut click = |event_type, x, timestamp, width| {
            let event = MouseEventWire {
                event_type,
                x,
                y: 30.,
                timestamp,
            };
            let payload = clicks.classify(&event, (width, 200), 500);
            let wire = serde_json::to_value(&payload).unwrap();
            assert_eq!(wire["x"], event.x);
            assert_eq!(wire["type"], serde_json::to_value(event_type).unwrap());
            assert!(
                serde_json::to_value(&event)
                    .unwrap()
                    .get("clickCount")
                    .is_none()
            );
            wire.get("clickCount").map(|value| value.as_u64().unwrap())
        };
        assert_eq!(click(Kind::LeftMouseDown, 10., 1., 320), Some(1));
        assert_eq!(click(Kind::LeftMouseUp, 10., 1.1, 320), Some(1));
        assert_eq!(click(Kind::RightMouseDown, 10., 1.2, 320), Some(1));
        assert_eq!(click(Kind::MouseMoved, 10., 1.3, 320), None);
        assert_eq!(click(Kind::LeftMouseDown, 18., 1.5, 320), Some(2));
        assert_eq!(click(Kind::RightMouseUp, 10., 1.6, 320), Some(1));
        assert_eq!(click(Kind::LeftMouseUp, 18., 1.7, 320), Some(2));
        assert_eq!(click(Kind::LeftMouseDown, 9., 1.8, 320), Some(1));
        assert_eq!(click(Kind::LeftMouseDown, 9., 1.9, 321), Some(1));
        assert_eq!(click(Kind::LeftMouseDown, 9., 2.401, 321), Some(1));
        assert_eq!(click(Kind::LeftMouseDown, 9., 2.3, 321), Some(1));
    }
}
