//! Local input preferences shared by the GTK desktop and VNC viewers.
//! Each viewer owns this state. Permission and the target session are
//! checked by the caller before a pointer event can be sent.
use skybridge_ui::RemoteDesktopSettings;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct PointerSettings {
    sensitivity: u8,
    scroll: u8,
    accelerate: bool,
    scrolling: bool,
    pub context_menu: bool,
    #[cfg(feature = "webrtc")]
    pub click_interval_ms: u16,
}

impl From<&RemoteDesktopSettings> for PointerSettings {
    fn from(value: &RemoteDesktopSettings) -> Self {
        Self {
            sensitivity: value.mouse_sensitivity_tenths,
            scroll: value.scroll_sensitivity_tenths,
            accelerate: value.mouse_acceleration,
            scrolling: value.trackpad_gestures,
            context_menu: value.context_menu,
            #[cfg(feature = "webrtc")]
            click_interval_ms: value.double_click_interval_ms,
        }
    }
}

/// A DISCRETE GTK scroll event reports wheel notches. Keep the sign,
/// bound the input before converting and preserve sub-unit sensitivity
/// across consecutive notches on the same axis.
pub(crate) fn notches(delta: f64) -> i16 {
    if delta.is_finite() {
        delta.round().clamp(-80., 80.) as i16
    } else {
        0
    }
}

struct Motion {
    source: (f64, f64),
    output: (f64, f64),
}

#[derive(Default)]
pub(crate) struct PointerState {
    last: Option<Motion>,
    surface: Option<(PointerSettings, (u32, u32))>,
    wheel: [i16; 2],
}

impl PointerState {
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Binding the current geometry also starts a new motion origin after
    /// a size or input preference change.
    pub fn frame(&mut self, settings: PointerSettings, size: (u32, u32)) -> FrameInput<'_> {
        if self.surface != Some((settings, size)) {
            self.reset();
            self.surface = Some((settings, size));
        }
        FrameInput {
            state: self,
            settings,
            size,
        }
    }
}

pub(crate) struct FrameInput<'a> {
    state: &'a mut PointerState,
    settings: PointerSettings,
    size: (u32, u32),
}

impl FrameInput<'_> {
    pub fn position(&mut self, raw: (f64, f64)) -> (f64, f64) {
        let (w, h) = self.size;
        let settings = self.settings;
        let mut adjusted = raw;
        if let Some(Motion {
            source,
            output: previous,
        }) = &self.state.last
        {
            let distance = ((raw.0 - source.0) * f64::from(w.saturating_sub(1)))
                .hypot((raw.1 - source.1) * f64::from(h.saturating_sub(1)));
            let mut gain = f64::from(settings.sensitivity) / 10.;
            if settings.accelerate {
                gain *= (distance / 48.).clamp(1., 2.);
            }
            let axis = |last: f64, old: f64, value: f64| {
                if value == 0. || value == 1. || (gain == 1. && last == old) {
                    value
                } else {
                    (last + (value - old) * gain).clamp(0., 1.)
                }
            };
            adjusted = (
                axis(previous.0, source.0, raw.0),
                axis(previous.1, source.1, raw.1),
            );
        }
        self.state.last = Some(Motion {
            source: raw,
            output: adjusted,
        });
        adjusted
    }

    pub fn scroll(&mut self, ticks: i16, horizontal: bool) -> i16 {
        let settings = self.settings;
        if !settings.scrolling {
            return 0;
        }
        let rest = &mut self.state.wheel[usize::from(horizontal)];
        let total = *rest + ticks.clamp(-80, 80) * i16::from(settings.scroll);
        *rest = total % 10;
        (total / 10).clamp(-8, 8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mapped(scale: u8, accel: bool) -> PointerSettings {
        PointerSettings::from(&RemoteDesktopSettings {
            mouse_sensitivity_tenths: scale,
            mouse_acceleration: accel,
            ..Default::default()
        })
    }

    #[test]
    fn absolute_input_stays_bounded_and_a_new_view_has_no_previous_device_delta() {
        let mut state = PointerState::default();
        for (scale, expected) in [(10, (0.75, 0.25)), (30, (1., 0.)), (5, (0.625, 0.375))] {
            let mut pointer = state.frame(mapped(scale, false), (321, 193));
            assert_eq!(pointer.position((0.5, 0.5)), (0.5, 0.5));
            assert_eq!(pointer.position((0.75, 0.25)), expected);
            assert_eq!(
                pointer.position((0.75, 0.25)),
                expected,
                "a button replayed movement"
            );
        }
        state.reset();
        let mut pointer = state.frame(mapped(30, true), (321, 193));
        assert_eq!(pointer.position((0.8, 0.2)), (0.8, 0.2));
        assert_eq!(pointer.position((0., 1.)), (0., 1.));
    }

    #[test]
    fn acceleration_uses_frame_pixels_and_stops_at_twice_the_gain() {
        let mut state = PointerState::default();
        let mut pointer = state.frame(mapped(10, true), (513, 257));
        assert_eq!(pointer.position((0., 0.5)), (0., 0.5));
        assert_eq!(pointer.position((48. / 512., 0.5)), (48. / 512., 0.5));
        assert_eq!(pointer.position((120. / 512., 0.5)), (156. / 512., 0.5));
        assert_eq!(pointer.position((230. / 512., 0.5)), (376. / 512., 0.5));
        let mut pointer = state.frame(mapped(10, true), (256, 257));
        assert_eq!(pointer.position((0.4, 0.2)), (0.4, 0.2));
    }

    #[test]
    fn wheel_preserves_precision_per_axis_and_forgets_the_last_view() {
        let mut state = PointerState::default();
        let mut settings = mapped(10, true);
        settings.scroll = 1;
        let mut pointer = state.frame(settings, (320, 192));
        assert_eq!(pointer.scroll(5, false), 0);
        assert_eq!(pointer.scroll(-5, true), 0);
        assert_eq!(pointer.scroll(5, false), 1);
        assert_eq!(pointer.scroll(-5, true), -1);
        assert_eq!(pointer.scroll(5, true), 0);
        state.reset();
        let mut pointer = state.frame(settings, (320, 192));
        assert_eq!(pointer.scroll(5, true), 0);
        settings.scroll = 50;
        let mut pointer = state.frame(settings, (320, 192));
        assert_eq!(pointer.scroll(notches(1.), false), 5);
        assert_eq!(pointer.scroll(notches(-10000.), false), -8);
        assert_eq!(pointer.scroll(notches(f64::NAN), false), 0);
        settings.scrolling = false;
        let mut pointer = state.frame(settings, (320, 192));
        assert_eq!(pointer.scroll(1, false), 0);
    }
}
