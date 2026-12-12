//! One observation slot shared with the native file pump. Progress is never
//! queued as a control, grants no credit and is independent of verification.
use super::wire::Stop;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::time::Instant;

// Wire counters are at most i64::MAX. A finished pump cannot publish further
// observations, even while the private file and the MAIN owner are settling.
const FINISHED: u64 = u64::MAX;
#[derive(Default)]
pub(super) struct Observations(AtomicU64);

impl Observations {
    /// Only the output owner writes this slot, after native start and retirement.
    pub fn observe(&self, frames: u64, total: u64) -> Result<(), Stop> {
        if total > i64::MAX as u64 || frames > total || frames < self.0.load(Ordering::Relaxed) {
            return Err(Stop::OutputLost);
        }
        self.0.store(frames, Ordering::Release);
        Ok(())
    }

    pub fn finish(&self) {
        self.0.store(FINISHED, Ordering::Release);
    }

    pub fn finished(&self) -> bool {
        self.0.load(Ordering::Acquire) == FINISHED
    }
}

/// Owned only by the MAIN writer for an already-negotiated original-file offer.
pub(super) struct Reporter {
    next: Instant,
    sent: u64,
}

impl Reporter {
    pub fn new() -> Self {
        Self {
            next: Instant::now(),
            sent: 0,
        }
    }

    pub fn due(&self) -> Instant {
        self.next
    }

    pub fn sample(
        &mut self,
        output: &Observations,
        total: u64,
        now: Instant,
    ) -> Result<Option<u64>, Stop> {
        let frames = output.0.load(Ordering::Acquire);
        if frames == FINISHED || now < self.next {
            return Ok(None);
        }
        if frames < self.sent || frames > total {
            return Err(Stop::OutputLost);
        }
        if frames == self.sent {
            // A ready endpoint may still be priming. Do not spin on an empty
            // timer and do not refresh playback deadlines on duplicate counts.
            self.next = now + Duration::from_millis(100);
            return Ok(None);
        }
        Ok(Some(frames))
    }

    pub fn delivered(&mut self, frames: u64, now: Instant) {
        self.sent = frames;
        self.next = now + Duration::from_secs(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn count_from_successful_delivery_and_discard_pending_on_native_close() {
        let pump = Observations::default();
        let mut reporter = Reporter::new();
        let start = reporter.due();
        assert_eq!(reporter.sample(&pump, 2000, start), Ok(None));
        assert!(reporter.due() > start);
        pump.observe(1, 2000).unwrap();
        assert_eq!(reporter.sample(&pump, 2000, reporter.due()), Ok(Some(1)));
        for n in 2..=1000 {
            pump.observe(n, 2000).unwrap();
        }
        // A busy writer finished much later than its first observation.
        let sent = start + Duration::from_secs(4);
        reporter.delivered(1, sent);
        assert_eq!(
            reporter.sample(&pump, 2000, sent + Duration::from_millis(999)),
            Ok(None)
        );
        assert_eq!(
            reporter.sample(&pump, 2000, sent + Duration::from_secs(1)),
            Ok(Some(1000))
        );
        reporter.delivered(1000, sent + Duration::from_secs(1));
        assert_eq!(reporter.sample(&pump, 2000, reporter.due()), Ok(None));
        pump.observe(2000, 2000).unwrap();
        assert_eq!(reporter.sample(&pump, 2000, reporter.due()), Ok(Some(2000)));
        pump.finish();
        assert_eq!(reporter.sample(&pump, 2000, reporter.due()), Ok(None));
        assert!(pump.observe(2000, 2000).is_err());
    }

    #[test]
    fn source_frames_cannot_regress_exceed_the_verified_extent_or_wrap() {
        let pump = Observations::default();
        pump.observe(128, 256).unwrap();
        assert!(pump.observe(127, 256).is_err());
        assert!(pump.observe(257, 256).is_err());
        assert!(pump.observe(u64::MAX, u64::MAX).is_err());
        let mut reporter = Reporter::new();
        assert!(reporter.sample(&pump, 127, reporter.due()).is_err());
        assert_eq!(reporter.sample(&pump, 256, reporter.due()), Ok(Some(128)));
    }
}
