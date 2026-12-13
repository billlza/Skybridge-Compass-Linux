use crate::desktop_pointer::{PointerSettings, PointerState};
use skybridge_core::webrtc::{MouseEventTypeWire as Kind, MouseEventWire};

/// Apply policy at the session boundary, after the active input grant has
/// been checked. A disabled right button may still release a held press.
pub(super) fn prepare(
    state: &mut PointerState,
    prefs: PointerSettings,
    frame: (u32, u32),
    event: &mut MouseEventWire,
    ticks: u8,
    right_down: bool,
) -> Result<u8, String> {
    if frame.0 < 2
        || frame.1 < 2
        || !(0.0..=1.0).contains(&event.x)
        || !(0.0..=1.0).contains(&event.y)
        || !event.timestamp.is_finite()
        || event.timestamp <= 0.
    {
        return Err("pointer is outside the displayed remote frame".into());
    }
    if matches!(event.event_type, Kind::RightMouseDown) && !prefs.context_menu
        || matches!(event.event_type, Kind::RightMouseUp) && !right_down
    {
        return Ok(0);
    }
    let mut input = state.frame(prefs, frame);
    let count = match event.event_type {
        Kind::ScrollUp | Kind::ScrollDown => {
            let signed = if event.event_type == Kind::ScrollUp {
                i16::from(ticks)
            } else {
                -i16::from(ticks)
            };
            let steps = input.scroll(signed, false);
            if steps == 0 {
                return Ok(0);
            }
            event.event_type = if steps > 0 {
                Kind::ScrollUp
            } else {
                Kind::ScrollDown
            };
            steps.unsigned_abs() as u8
        }
        _ => 1,
    };
    (event.x, event.y) = input.position((event.x, event.y));
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use skybridge_ui::RemoteDesktopSettings;
    #[test]
    fn permission_changes_do_not_synthesize_a_context_click_or_leave_a_button_down() {
        let mut prefs = PointerSettings::from(&RemoteDesktopSettings::default());
        prefs.context_menu = false;
        let mut state = PointerState::default();
        let mut event = MouseEventWire {
            event_type: Kind::RightMouseDown,
            x: 0.5,
            y: 0.25,
            timestamp: 1.,
        };
        assert_eq!(
            prepare(&mut state, prefs, (320, 192), &mut event, 1, false),
            Ok(0)
        );
        event.event_type = Kind::RightMouseUp;
        assert_eq!(
            prepare(&mut state, prefs, (320, 192), &mut event, 1, false),
            Ok(0)
        );
        assert_eq!(
            prepare(&mut state, prefs, (320, 192), &mut event, 1, true),
            Ok(1)
        );
        event.event_type = Kind::ScrollDown;
        assert_eq!(
            prepare(&mut state, prefs, (320, 192), &mut event, 255, false),
            Ok(8)
        );
        event.x = f64::NAN;
        assert!(prepare(&mut state, prefs, (320, 192), &mut event, 1, false).is_err());
    }
}
