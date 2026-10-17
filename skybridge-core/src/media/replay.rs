//! Sliding replay window for authenticated media sequence numbers.
//!
//! Semantics match the Apple `SkyBridgeMediaReplayWindow`: a sequence is
//! accepted once, sequences that fall more than `window_size` behind the highest
//! accepted sequence are rejected, and everything else is remembered until it
//! slides out of the window.
//!
//! The Apple implementation stores accepted sequences in a set and prunes it.
//! This one uses a fixed bitmap covering the same range, which is behaviourally
//! identical but cannot be pushed into unbounded memory by a hostile sender.

/// Number of sequences tracked behind the highest accepted sequence.
pub const DEFAULT_REPLAY_WINDOW: u64 = 1_024;

/// Bits per bitmap word.
const WORD_BITS: u64 = 64;

/// Fixed sliding window over recently accepted sequence numbers.
#[derive(Debug, Clone)]
pub struct MediaReplayWindow {
    window_size: u64,
    highest_sequence: Option<u64>,
    bitmap: Vec<u64>,
}

impl Default for MediaReplayWindow {
    fn default() -> Self {
        Self::new(DEFAULT_REPLAY_WINDOW)
    }
}

impl MediaReplayWindow {
    /// Creates a window tracking `window_size` sequences; zero is clamped to one.
    pub fn new(window_size: u64) -> Self {
        let window_size = window_size.max(1);
        let words = window_size.div_ceil(WORD_BITS) as usize;
        Self {
            window_size,
            highest_sequence: None,
            bitmap: vec![0u64; words],
        }
    }

    /// Sequences tracked behind the highest accepted sequence.
    pub fn window_size(&self) -> u64 {
        self.window_size
    }

    /// Highest sequence accepted so far, if any.
    pub fn highest_sequence(&self) -> Option<u64> {
        self.highest_sequence
    }

    /// Records `sequence`, returning false when it is a replay or too old.
    pub fn accept(&mut self, sequence: u64) -> bool {
        let Some(highest) = self.highest_sequence else {
            self.highest_sequence = Some(sequence);
            self.set_bit(sequence);
            return true;
        };

        if sequence > highest {
            self.advance(highest, sequence);
            self.highest_sequence = Some(sequence);
            self.set_bit(sequence);
            return true;
        }

        if highest - sequence >= self.window_size {
            return false;
        }
        if self.test_bit(sequence) {
            return false;
        }
        self.set_bit(sequence);
        true
    }

    /// Clears every accepted sequence, used when a rekey resets the counter space.
    pub fn reset(&mut self) {
        self.highest_sequence = None;
        self.bitmap.fill(0);
    }

    /// Shifts the bitmap forward, dropping sequences that left the window.
    fn advance(&mut self, previous_highest: u64, new_highest: u64) {
        let shift = new_highest - previous_highest;
        if shift >= self.window_size {
            self.bitmap.fill(0);
            return;
        }
        // Sequences are addressed modulo the window, so advancing only needs to
        // clear the slots the new range now reuses.
        for sequence in (previous_highest + 1)..=new_highest {
            self.clear_bit(sequence);
        }
    }

    fn slot(&self, sequence: u64) -> (usize, u64) {
        let index = sequence % (self.bitmap.len() as u64 * WORD_BITS);
        ((index / WORD_BITS) as usize, index % WORD_BITS)
    }

    fn set_bit(&mut self, sequence: u64) {
        let (word, bit) = self.slot(sequence);
        self.bitmap[word] |= 1u64 << bit;
    }

    fn clear_bit(&mut self, sequence: u64) {
        let (word, bit) = self.slot(sequence);
        self.bitmap[word] &= !(1u64 << bit);
    }

    fn test_bit(&self, sequence: u64) -> bool {
        let (word, bit) = self.slot(sequence);
        self.bitmap[word] & (1u64 << bit) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::MediaReplayWindow;

    #[test]
    fn first_sequence_is_always_accepted() {
        let mut window = MediaReplayWindow::new(64);
        assert!(window.accept(9_000));
        assert_eq!(window.highest_sequence(), Some(9_000));
    }

    #[test]
    fn duplicates_are_rejected() {
        let mut window = MediaReplayWindow::new(64);
        assert!(window.accept(10));
        assert!(!window.accept(10));
    }

    #[test]
    fn in_window_reordering_is_accepted_once() {
        let mut window = MediaReplayWindow::new(64);
        assert!(window.accept(100));
        assert!(window.accept(98));
        assert!(window.accept(99));
        assert!(!window.accept(98));
        assert!(!window.accept(99));
    }

    #[test]
    fn sequences_older_than_the_window_are_rejected() {
        let mut window = MediaReplayWindow::new(64);
        assert!(window.accept(100));
        // 100 - 36 == 64, exactly the window size, so this is already too old.
        assert!(!window.accept(36));
        assert!(window.accept(37));
    }

    #[test]
    fn a_large_jump_forward_clears_stale_state() {
        let mut window = MediaReplayWindow::new(64);
        assert!(window.accept(10));
        assert!(window.accept(10_000));
        // The old sequence is far outside the window and must not be replayable.
        assert!(!window.accept(10));
        // A slot that aliases the old one modulo the bitmap must still be free.
        assert!(window.accept(9_990));
    }

    #[test]
    fn wrapping_slots_do_not_alias_across_a_full_window_advance() {
        let mut window = MediaReplayWindow::new(128);
        for sequence in 0..128 {
            assert!(
                window.accept(sequence),
                "sequence {sequence} must be accepted"
            );
        }
        for sequence in 128..256 {
            assert!(
                window.accept(sequence),
                "sequence {sequence} must be accepted"
            );
        }
        assert!(!window.accept(200));
    }

    #[test]
    fn reset_clears_the_window() {
        let mut window = MediaReplayWindow::new(64);
        assert!(window.accept(10));
        window.reset();
        assert_eq!(window.highest_sequence(), None);
        assert!(window.accept(10));
    }

    #[test]
    fn zero_window_is_clamped_to_one() {
        let mut window = MediaReplayWindow::new(0);
        assert_eq!(window.window_size(), 1);
        assert!(window.accept(5));
        assert!(!window.accept(5));
        assert!(!window.accept(4));
    }
}
