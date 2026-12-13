//! Display-callback pacing for local scenes. A stalled window never catches up
//! by rendering a burst. The video transport keeps its own clocks.
use crate::PerformanceMode;
use std::{
    cell::Cell,
    time::{Duration, Instant},
};

pub(crate) struct ScenePacer {
    period: Cell<Duration>,
    next: Cell<Instant>,
}

impl ScenePacer {
    pub(crate) fn new(mode: PerformanceMode, now: Instant) -> Self {
        Self {
            period: Cell::new(Self::period(mode)),
            next: Cell::new(now),
        }
    }

    fn period(mode: PerformanceMode) -> Duration {
        Duration::from_micros(1_000_000 / u64::from(mode.frame_target()))
    }

    pub(crate) fn set_mode(&self, mode: PerformanceMode, now: Instant) {
        let period = Self::period(mode);
        if self.period.replace(period) != period {
            self.next.set(now);
        }
    }

    pub(crate) fn due(&self, now: Instant) -> bool {
        let deadline = self.next.get();
        if now < deadline {
            return false;
        }
        let period = self.period.get();
        let target = deadline + period;
        self.next
            .set(if target > now { target } else { now + period });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_choices_limit_the_same_display_clock_independently_of_refresh() {
        let start = Instant::now();
        for (mode, fps) in [
            (PerformanceMode::Extreme, 60),
            (PerformanceMode::Balanced, 30),
            (PerformanceMode::PowerSaving, 15),
        ] {
            for hz in [60, 75, 120, 144] {
                let timer = ScenePacer::new(mode, start);
                let frames = (0..hz * 10)
                    .filter(|tick| timer.due(start + Duration::from_micros(tick * 1_000_000 / hz)))
                    .count();
                assert_eq!(frames, fps * 10);
            }
        }
    }

    #[test]
    fn resuming_drops_missed_ticks_and_an_explicit_mode_change_takes_effect_once() {
        let start = Instant::now();
        let timer = ScenePacer::new(PerformanceMode::Balanced, start);
        assert!(timer.due(start));
        let later = start + Duration::from_secs(3600);
        assert!(timer.due(later));
        assert!(!timer.due(later));
        timer.set_mode(PerformanceMode::Balanced, later);
        assert!(!timer.due(later + Duration::from_millis(20)));
        timer.set_mode(PerformanceMode::PowerSaving, later);
        assert!(timer.due(later));
        assert!(!timer.due(later + Duration::from_millis(60)));
        assert!(timer.due(later + Duration::from_millis(67)));
    }
}
