use std::time::{Duration, Instant};

/// Video-only pacing. Input, consent, file receipts and heartbeats never wait on this budget.
pub(super) struct FrameDelivery {
    pub(super) next_frame: Instant,
    sample_start: Instant,
    write_time: Duration,
    samples: u32,
}

impl FrameDelivery {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            next_frame: now,
            sample_start: now,
            write_time: Duration::ZERO,
            samples: 0,
        }
    }

    pub(super) fn delivered(
        &mut self,
        started: Instant,
        ended: Instant,
        bytes: usize,
        bandwidth_mbps: u32,
        adapt_delivery: bool,
        fps: u32,
    ) {
        let latency = ended.saturating_duration_since(started);
        self.samples = self.samples.saturating_add(1);
        self.write_time = self.write_time.saturating_add(latency);
        let serialization = if bandwidth_mbps == 0 {
            Duration::ZERO
        } else {
            Duration::from_nanos(
                (bytes as u64)
                    .saturating_mul(8_000)
                    .div_ceil(u64::from(bandwidth_mbps)),
            )
        };
        // Do not carry a credit from an idle desktop into the next burst. A slow successful
        // write can also leave a frame interval for the receiver before encoding again.
        self.next_frame = started + serialization;
        if adapt_delivery && latency > Duration::from_micros(1_000_000 / u64::from(fps.max(1))) {
            self.next_frame = self
                .next_frame
                .max(ended + latency.min(Duration::from_millis(250)));
        }
    }

    pub(super) fn bitrate(
        &mut self,
        now: Instant,
        active: u32,
        ceiling: u32,
        adaptive: bool,
    ) -> u32 {
        if !adaptive || active > ceiling {
            self.reset_samples(now);
            return ceiling;
        }
        let window = now.saturating_duration_since(self.sample_start);
        if window < Duration::from_secs(2) || self.samples < 3 {
            return active;
        }
        let busy = self.write_time.as_secs_f64() / window.as_secs_f64();
        self.reset_samples(now);
        if busy > 0.7 {
            active
                .saturating_mul(3)
                .div_ceil(4)
                .max(ceiling.min(250_000))
        } else if busy < 0.25 {
            active.saturating_add((ceiling / 8).max(1)).min(ceiling)
        } else {
            active
        }
    }

    fn reset_samples(&mut self, now: Instant) {
        self.sample_start = now;
        self.write_time = Duration::ZERO;
        self.samples = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accounts_for_encoded_application_bytes_and_optional_transport_pressure() {
        let start = Instant::now();
        let mut clock = FrameDelivery::new(start);
        clock.delivered(
            start,
            start + Duration::from_millis(20),
            125_000,
            1,
            false,
            30,
        );
        assert_eq!(clock.next_frame, start + Duration::from_secs(1));
        clock.delivered(start, start + Duration::from_millis(70), 1, 0, true, 30);
        assert_eq!(clock.next_frame, start + Duration::from_millis(140));
        clock.delivered(start, start + Duration::from_millis(70), 1, 0, false, 30);
        assert_eq!(clock.next_frame, start);
    }
    #[test]
    fn encoder_target_falls_under_sustained_backpressure_then_recovers_under_the_local_cap() {
        let start = Instant::now();
        let mut clock = FrameDelivery::new(start);
        for millis in [0, 680, 1360] {
            let at = start + Duration::from_millis(millis);
            clock.delivered(at, at + Duration::from_millis(620), 100, 0, false, 30);
        }
        let at = start + Duration::from_secs(2);
        let reduced = clock.bitrate(at, 4_000_000, 4_000_000, true);
        assert_eq!(reduced, 3_000_000);
        for millis in [10, 680, 1360] {
            let t = at + Duration::from_millis(millis);
            clock.delivered(t, t + Duration::from_millis(5), 100, 0, false, 30);
        }
        assert_eq!(
            clock.bitrate(at + Duration::from_secs(2), reduced, 4_000_000, true),
            3_500_000
        );
        assert_eq!(
            clock.bitrate(at + Duration::from_secs(4), reduced, 1_000_000, true),
            1_000_000
        );
        assert_eq!(
            clock.bitrate(at + Duration::from_secs(6), 1_000_000, 4_000_000, false),
            4_000_000
        );
    }
}
