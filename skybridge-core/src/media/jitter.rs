//! Bounded jitter buffer for realtime media frames.
//!
//! The algorithm matches the Apple `SkyBridgeMediaJitterBuffer`:
//!
//! - frames are held for at least `target_delay` before they are played out;
//! - a gap in the sequence is tolerated for `reorder_grace` before the decoder
//!   is told to conceal it;
//! - nothing is ever held longer than `max_delay`;
//! - the buffer never holds more than `max_delay / packet_duration` frames, so a
//!   sender that floods the socket cannot grow it without bound.
//!
//! Time is supplied by the caller as a monotonic [`Duration`] offset rather than
//! read from the clock inside, which keeps the state machine deterministic under
//! test.

use std::collections::BTreeMap;
use std::time::Duration;

/// One buffered frame and the instant it entered the buffer.
#[derive(Debug, Clone)]
pub struct JitterFrame<P> {
    /// Sender sequence number.
    pub sequence: u64,
    /// Presentation timestamp in codec samples.
    pub timestamp_samples: u64,
    /// Monotonic offset at which the frame was inserted.
    pub inserted_at: Duration,
    /// Frame payload, typically one encoded Opus packet.
    pub payload: P,
}

/// Outcome of inserting a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JitterInsertResult {
    /// The frame was buffered.
    Accepted,
    /// The same sequence is already buffered.
    Duplicate,
    /// The frame arrived after its slot had already been played out.
    DroppedLate,
    /// The frame was buffered and the oldest frame was evicted to make room.
    EvictedOldest,
}

/// Outcome of asking the buffer for the next playable frame.
#[derive(Debug)]
pub enum JitterPop<P> {
    /// A frame is ready for playback.
    Frame(JitterFrame<P>),
    /// The sequence is confirmed lost; the decoder should conceal it.
    Gap {
        /// Sequence number that will never arrive.
        sequence: u64,
    },
    /// Nothing is playable yet.
    Wait,
}

/// Reordering and delay buffer for one media direction.
#[derive(Debug)]
pub struct JitterBuffer<P> {
    target_delay: Duration,
    max_delay: Duration,
    packet_duration: Duration,
    reorder_grace: Duration,
    frames: BTreeMap<u64, JitterFrame<P>>,
    next_expected_sequence: Option<u64>,
    missing_sequence_first_seen_at: Option<Duration>,
}

impl<P> JitterBuffer<P> {
    /// Creates a buffer from millisecond bounds.
    ///
    /// `max_delay_ms` is clamped up to `target_delay_ms`, and `packet_duration_ms`
    /// is clamped up to 1 ms, matching the Apple constructor.
    pub fn new(target_delay_ms: u32, max_delay_ms: u32, packet_duration_ms: u32) -> Self {
        Self::with_reorder_grace(target_delay_ms, max_delay_ms, packet_duration_ms, None)
    }

    /// Creates a buffer with an explicit reorder grace period.
    pub fn with_reorder_grace(
        target_delay_ms: u32,
        max_delay_ms: u32,
        packet_duration_ms: u32,
        reorder_grace_ms: Option<u32>,
    ) -> Self {
        let max_delay_ms = max_delay_ms.max(target_delay_ms);
        let packet_duration_ms = packet_duration_ms.max(1);
        let default_grace_ms = packet_duration_ms
            .saturating_mul(2)
            .max(target_delay_ms)
            .min(max_delay_ms);
        let reorder_grace_ms = reorder_grace_ms
            .unwrap_or(default_grace_ms)
            .min(max_delay_ms);

        Self {
            target_delay: Duration::from_millis(u64::from(target_delay_ms)),
            max_delay: Duration::from_millis(u64::from(max_delay_ms)),
            packet_duration: Duration::from_millis(u64::from(packet_duration_ms)),
            reorder_grace: Duration::from_millis(u64::from(reorder_grace_ms)),
            frames: BTreeMap::new(),
            next_expected_sequence: None,
            missing_sequence_first_seen_at: None,
        }
    }

    /// Frames currently buffered.
    pub fn buffered_frame_count(&self) -> usize {
        self.frames.len()
    }

    /// Configured playout delay.
    pub fn target_delay(&self) -> Duration {
        self.target_delay
    }

    /// Configured maximum playout delay.
    pub fn max_delay(&self) -> Duration {
        self.max_delay
    }

    /// Configured reorder grace period.
    pub fn reorder_grace(&self) -> Duration {
        self.reorder_grace
    }

    /// Buffered milliseconds of media, derived from the packet duration.
    pub fn buffered_millis(&self) -> u64 {
        self.packet_duration.as_millis() as u64 * self.frames.len() as u64
    }

    /// Largest number of frames the buffer will hold.
    fn max_frame_count(&self) -> usize {
        let packet_ms = self.packet_duration.as_millis().max(1);
        ((self.max_delay.as_millis() / packet_ms) as usize).max(1)
    }

    /// Inserts one frame.
    pub fn insert(&mut self, frame: JitterFrame<P>) -> JitterInsertResult {
        if let Some(next_expected) = self.next_expected_sequence
            && frame.sequence < next_expected
        {
            return JitterInsertResult::DroppedLate;
        }
        if self.frames.contains_key(&frame.sequence) {
            return JitterInsertResult::Duplicate;
        }
        self.frames.insert(frame.sequence, frame);

        if self.frames.len() <= self.max_frame_count() {
            return JitterInsertResult::Accepted;
        }
        let Some(oldest_sequence) = self.frames.keys().next().copied() else {
            return JitterInsertResult::Accepted;
        };
        self.frames.remove(&oldest_sequence);
        if self
            .next_expected_sequence
            .is_none_or(|expected| oldest_sequence >= expected)
        {
            self.next_expected_sequence = Some(oldest_sequence + 1);
        }
        JitterInsertResult::EvictedOldest
    }

    /// Returns the next playable frame, a confirmed gap, or a wait signal.
    pub fn pop_ready_or_gap(&mut self, now: Duration) -> JitterPop<P> {
        self.pop_for_playback(now, Duration::ZERO)
    }

    // A ready frame may follow audio already queued on a running device.
    // Only its playback deadline benefits from that lead. A missing sequence
    // still has the entire reorder grace period on the real receive clock.
    pub(super) fn pop_for_playback(&mut self, now: Duration, queued: Duration) -> JitterPop<P> {
        self.pop_for_device(now, queued, Duration::ZERO)
    }

    pub(super) fn pop_for_device(
        &mut self,
        now: Duration,
        queued: Duration,
        committed: Duration,
    ) -> JitterPop<P> {
        // Software frames follow the last block handed to the device. A
        // native clock can account for a second packet of actual output
        // time. Without such a clock the one-packet limit is unchanged.
        let lead = queued
            .min(self.packet_duration)
            .saturating_add(committed)
            .min(self.packet_duration * 2);
        let Some(min_sequence) = self.frames.keys().next().copied() else {
            return JitterPop::Wait;
        };
        let expected = *self.next_expected_sequence.get_or_insert(min_sequence);

        if let Some(frame) = self.frames.get(&expected)
            && now.saturating_sub(frame.inserted_at) >= self.target_delay.saturating_sub(lead)
        {
            self.missing_sequence_first_seen_at = None;
            return match self.pop(expected) {
                Some(frame) => JitterPop::Frame(frame),
                None => JitterPop::Wait,
            };
        }

        if min_sequence > expected {
            let first_seen = *self.missing_sequence_first_seen_at.get_or_insert(now);
            if now.saturating_sub(first_seen) < self.reorder_grace {
                return JitterPop::Wait;
            }
            self.next_expected_sequence = Some(expected + 1);
            self.missing_sequence_first_seen_at = None;
            return JitterPop::Gap { sequence: expected };
        }

        let Some(oldest) = self.frames.get(&min_sequence) else {
            return JitterPop::Wait;
        };
        if now.saturating_sub(oldest.inserted_at) < self.max_delay {
            return JitterPop::Wait;
        }
        self.next_expected_sequence = Some(min_sequence);
        match self.pop(min_sequence) {
            Some(frame) => JitterPop::Frame(frame),
            None => JitterPop::Wait,
        }
    }

    /// Returns the next playable frame, silently skipping confirmed gaps.
    pub fn pop_ready(&mut self, now: Duration) -> Option<JitterFrame<P>> {
        loop {
            match self.pop_ready_or_gap(now) {
                JitterPop::Frame(frame) => return Some(frame),
                JitterPop::Gap { .. } => continue,
                JitterPop::Wait => return None,
            }
        }
    }

    /// Drops every buffered frame and forgets the sequence position.
    pub fn reset(&mut self) {
        self.frames.clear();
        self.next_expected_sequence = None;
        self.missing_sequence_first_seen_at = None;
    }

    fn pop(&mut self, sequence: u64) -> Option<JitterFrame<P>> {
        let frame = self.frames.remove(&sequence)?;
        self.next_expected_sequence = Some(sequence + 1);
        Some(frame)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{JitterBuffer, JitterFrame, JitterInsertResult, JitterPop};

    fn frame(sequence: u64, inserted_at_ms: u64) -> JitterFrame<u64> {
        JitterFrame {
            sequence,
            timestamp_samples: sequence * 960,
            inserted_at: Duration::from_millis(inserted_at_ms),
            payload: sequence,
        }
    }

    fn ms(value: u64) -> Duration {
        Duration::from_millis(value)
    }

    #[test]
    fn frames_are_held_for_the_target_delay() {
        let mut buffer = JitterBuffer::new(40, 100, 20);
        assert_eq!(buffer.insert(frame(1, 0)), JitterInsertResult::Accepted);

        assert!(matches!(buffer.pop_ready_or_gap(ms(39)), JitterPop::Wait));
        match buffer.pop_ready_or_gap(ms(40)) {
            JitterPop::Frame(frame) => assert_eq!(frame.sequence, 1),
            other => panic!("expected a frame, got {other:?}"),
        }
    }

    #[test]
    fn out_of_order_frames_are_reordered() {
        let mut buffer = JitterBuffer::new(40, 200, 20);
        buffer.insert(frame(2, 0));
        buffer.insert(frame(1, 5));

        let first = buffer.pop_ready(ms(60)).expect("first frame");
        let second = buffer.pop_ready(ms(60)).expect("second frame");
        assert_eq!(first.sequence, 1);
        assert_eq!(second.sequence, 2);
    }

    #[test]
    fn a_missing_sequence_is_reported_as_a_gap_after_the_grace_period() {
        let mut buffer = JitterBuffer::with_reorder_grace(40, 200, 20, Some(40));
        buffer.insert(frame(1, 0));
        assert!(matches!(
            buffer.pop_ready_or_gap(ms(40)),
            JitterPop::Frame(_)
        ));

        // Sequence 2 never arrives; 3 does.
        buffer.insert(frame(3, 45));
        assert!(matches!(buffer.pop_ready_or_gap(ms(50)), JitterPop::Wait));
        match buffer.pop_ready_or_gap(ms(95)) {
            JitterPop::Gap { sequence } => assert_eq!(sequence, 2),
            other => panic!("expected a gap, got {other:?}"),
        }
        match buffer.pop_ready_or_gap(ms(95)) {
            JitterPop::Frame(frame) => assert_eq!(frame.sequence, 3),
            other => panic!("expected a frame, got {other:?}"),
        }
    }

    #[test]
    fn playout_lead_is_bounded_and_cannot_advance_reorder_grace() {
        let mut buffer = JitterBuffer::with_reorder_grace(40, 200, 20, Some(40));
        buffer.insert(frame(1, 0));
        assert!(matches!(
            buffer.pop_for_playback(ms(19), ms(80)),
            JitterPop::Wait
        ));
        assert!(matches!(
            buffer.pop_for_playback(ms(20), ms(20)),
            JitterPop::Frame(_)
        ));
        buffer.insert(frame(3, 45));
        assert!(matches!(
            buffer.pop_for_playback(ms(50), ms(20)),
            JitterPop::Wait
        ));
        assert!(matches!(
            buffer.pop_for_playback(ms(89), ms(20)),
            JitterPop::Wait
        ));
        assert!(matches!(
            buffer.pop_for_playback(ms(90), ms(20)),
            JitterPop::Gap { sequence: 2 }
        ));
        assert!(matches!(
            buffer.pop_ready_or_gap(ms(90)),
            JitterPop::Frame(_)
        ));
    }

    #[test]
    fn late_frames_are_dropped_not_played() {
        let mut buffer = JitterBuffer::new(40, 200, 20);
        buffer.insert(frame(5, 0));
        assert!(buffer.pop_ready(ms(40)).is_some());

        assert_eq!(buffer.insert(frame(4, 41)), JitterInsertResult::DroppedLate);
    }

    #[test]
    fn duplicate_sequences_are_rejected() {
        let mut buffer = JitterBuffer::new(40, 200, 20);
        assert_eq!(buffer.insert(frame(1, 0)), JitterInsertResult::Accepted);
        assert_eq!(buffer.insert(frame(1, 1)), JitterInsertResult::Duplicate);
    }

    #[test]
    fn the_buffer_is_bounded_by_max_delay_over_packet_duration() {
        // 100 ms of 20 ms packets is five frames.
        let mut buffer = JitterBuffer::new(40, 100, 20);
        for sequence in 0..5 {
            assert_eq!(
                buffer.insert(frame(sequence, 0)),
                JitterInsertResult::Accepted
            );
        }
        assert_eq!(buffer.buffered_frame_count(), 5);
        assert_eq!(
            buffer.insert(frame(5, 0)),
            JitterInsertResult::EvictedOldest
        );
        assert_eq!(buffer.buffered_frame_count(), 5);

        // The evicted slot must not be replayable.
        assert_eq!(buffer.insert(frame(0, 1)), JitterInsertResult::DroppedLate);
    }

    #[test]
    fn nothing_is_held_longer_than_max_delay() {
        let mut buffer = JitterBuffer::with_reorder_grace(40, 100, 20, Some(1_000));
        // Sequence 0 is missing forever; sequence 1 must still play out.
        buffer.insert(frame(1, 0));
        buffer.next_expected_sequence = Some(0);

        // The requested 1000 ms grace is clamped to max_delay, so the gap is
        // declared 100 ms after the hole was first observed, not 1 s later.
        assert!(matches!(buffer.pop_ready_or_gap(ms(50)), JitterPop::Wait));
        assert!(matches!(buffer.pop_ready_or_gap(ms(101)), JitterPop::Wait));
        match buffer.pop_ready_or_gap(ms(150)) {
            JitterPop::Gap { sequence } => assert_eq!(sequence, 0),
            other => panic!("expected a gap once the grace period elapsed, got {other:?}"),
        }
        match buffer.pop_ready_or_gap(ms(150)) {
            JitterPop::Frame(frame) => assert_eq!(frame.sequence, 1),
            other => panic!("expected the buffered frame, got {other:?}"),
        }
    }

    #[test]
    fn buffered_millis_tracks_packet_duration() {
        let mut buffer = JitterBuffer::new(40, 200, 20);
        buffer.insert(frame(1, 0));
        buffer.insert(frame(2, 0));
        assert_eq!(buffer.buffered_millis(), 40);
    }

    #[test]
    fn reset_clears_position_and_frames() {
        let mut buffer = JitterBuffer::new(40, 200, 20);
        buffer.insert(frame(9, 0));
        assert!(buffer.pop_ready(ms(40)).is_some());
        buffer.reset();

        assert_eq!(buffer.buffered_frame_count(), 0);
        assert_eq!(buffer.insert(frame(1, 0)), JitterInsertResult::Accepted);
    }

    #[test]
    fn max_delay_is_clamped_up_to_target_delay() {
        let buffer: JitterBuffer<u64> = JitterBuffer::new(120, 40, 20);
        assert_eq!(buffer.target_delay(), ms(120));
        assert_eq!(buffer.max_delay(), ms(120));
        assert_eq!(buffer.reorder_grace(), ms(120));
    }
}
