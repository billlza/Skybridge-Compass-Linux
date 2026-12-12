//! Per-stream picture measurements. Payload bytes are encoded media bytes,
//! never the size of the expanded BGRA texture or a claimed link speed.
use std::time::{Duration, Instant};

/// One observation window ending at a decoded picture. A missing sample means
/// there have not yet been two distinct frame timestamps on this stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PictureStats {
    pub(super) payload_bytes: u64,
    pub(super) interval_us: u64,
    pub(super) updates: u64,
    /// H.264 decode and pixel conversion only. Not applicable to RFB.
    pub(super) decode_us: u64,
}

impl PictureStats {
    pub fn payload_bytes(self) -> u64 {
        self.payload_bytes
    }

    pub fn mbps(self) -> f64 {
        self.payload_bytes as f64 * 8.0 / self.interval_us as f64
    }

    pub fn frame_ms(self) -> f64 {
        self.interval_us as f64 / (1000.0 * self.updates as f64)
    }

    pub fn decode_ms(self) -> f64 {
        self.decode_us as f64 / (1000.0 * self.updates as f64)
    }
}

#[derive(Default)]
pub(super) struct Meter {
    start: Option<Instant>,
    bytes: u64,
    updates: u64,
    decoding: Duration,
    published: Option<PictureStats>,
}

impl Meter {
    pub(super) fn picture(
        &mut self,
        now: Instant,
        bytes: usize,
        decode: Duration,
    ) -> Option<PictureStats> {
        let Some(start) = self.start else {
            self.start = Some(now);
            return None;
        };
        let elapsed = now.checked_duration_since(start)?;
        // Frame payloads are bounded at admission. Sum only frames received
        // after the initial timestamp, including those coalesced by the UI.
        self.bytes += bytes as u64;
        self.updates += 1;
        self.decoding += decode;
        if elapsed.as_micros() != 0
            && (self.published.is_none() || elapsed >= Duration::from_millis(500))
        {
            self.published = Some(PictureStats {
                interval_us: u64::try_from(elapsed.as_micros()).ok()?,
                payload_bytes: std::mem::take(&mut self.bytes),
                updates: std::mem::take(&mut self.updates),
                decode_us: u64::try_from(std::mem::take(&mut self.decoding).as_micros()).ok()?,
            });
            self.start = Some(now);
        }
        self.published
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_measured_updates_feed_a_session_and_coalesced_pictures_still_count() {
        let t = Instant::now();
        let ms = Duration::from_millis;
        let mut meter = Meter::default();
        assert_eq!(meter.picture(t, 999, ms(90)), None);
        let first = meter.picture(t + ms(40), 5000, ms(3)).unwrap();
        assert_eq!(first.payload_bytes, 5000);
        assert_eq!(
            (first.mbps(), first.frame_ms(), first.decode_ms()),
            (1.0, 40.0, 3.0)
        );
        assert_eq!(meter.picture(t + ms(140), 20000, ms(4)), Some(first));
        assert_eq!(meter.picture(t + ms(330), 25000, ms(3)), Some(first));
        let next = meter.picture(t + ms(640), 30000, ms(2)).unwrap();
        assert_eq!(
            (next.payload_bytes, next.updates, next.interval_us),
            (75000, 3, 600000)
        );
        assert_eq!(
            (next.mbps(), next.frame_ms(), next.decode_ms()),
            (1.0, 200.0, 3.0)
        );
        assert_eq!(Meter::default().picture(t + ms(740), 8200, ms(2)), None);
    }
}
