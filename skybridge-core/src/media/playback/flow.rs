//! One advancing PCM stream. Retirement is driven by the output owner, never
//! by packet arrival or a successful write into the application buffer.
use super::{
    Mode,
    wire::{Format, MAX_PACKET, MAX_WINDOW, Stop},
};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub(super) struct Flow {
    pub format: Format,
    pub prefill: usize,
    samples: Zeroizing<Vec<u8>>,
    digest: Sha256,
    pub received: u64,
    pub submitted: u64,
    pub retired: u64,
    pub verified: bool,
}

impl Flow {
    pub fn new(mode: Mode, format: Format, minimum_frames: usize) -> Result<Self, Stop> {
        format.require_output(mode)?;
        let frame = format.frame_bytes();
        let rate = format.rate as usize;
        if minimum_frames == 0 || minimum_frames > MAX_WINDOW / frame {
            return Err(Stop::UnsupportedOutput);
        }
        let (window, prefill) = match mode {
            Mode::System => {
                let frames = rate.max(minimum_frames);
                let needed = frames
                    .checked_add(rate)
                    .and_then(|n| n.checked_mul(frame))
                    .ok_or(Stop::UnsupportedOutput)?;
                if needed > MAX_WINDOW {
                    return Err(Stop::UnsupportedOutput);
                }
                (needed, frames * frame)
            }
            Mode::Direct => {
                let limit = (MAX_PACKET * 6).min(MAX_WINDOW) / frame;
                if minimum_frames > limit {
                    return Err(Stop::UnsupportedOutput);
                }
                (
                    limit * frame,
                    minimum_frames.max(rate / 10).min(limit) * frame,
                )
            }
        };
        Ok(Self {
            format,
            prefill,
            samples: Zeroizing::new(vec![0; window]),
            digest: Sha256::new(),
            received: 0,
            submitted: 0,
            retired: 0,
            verified: false,
        })
    }
    pub fn window(&self) -> usize {
        self.samples.len()
    }
    pub fn push(&mut self, offset: u64, samples: &[u8]) -> Result<(), Stop> {
        let window = self.window();
        if self.verified
            || offset != self.received
            || samples.len() > MAX_PACKET
            || self.received > i64::MAX as u64 - samples.len() as u64
            || self.received - self.retired + samples.len() as u64 > window as u64
        {
            return Err(Stop::Protocol);
        }
        self.format.require_samples(samples)?;
        let pos = (offset % window as u64) as usize;
        let first = samples.len().min(window - pos);
        self.samples[pos..pos + first].copy_from_slice(&samples[..first]);
        self.samples[..samples.len() - first].copy_from_slice(&samples[first..]);
        self.digest.update(samples);
        self.received += samples.len() as u64;
        Ok(())
    }
    pub fn end(&mut self, total: u64, commitment: [u8; 32]) -> Result<(), Stop> {
        if self.verified {
            return Err(Stop::Protocol);
        }
        if self.received != total || self.digest.clone().finalize()[..] != commitment {
            return Err(Stop::Mismatch);
        }
        self.verified = true;
        Ok(())
    }
    // Private-file bytes have already passed the complete file commitment.
    // The reader revalidates each held block. Never manufacture a capture End
    // or a capture verification acknowledgement for this source.
    pub fn seal_file(&mut self, wave: super::wave::Wave) -> Result<(), Stop> {
        if self.verified || wave.format != self.format || self.received != wave.bytes {
            return Err(Stop::Mismatch);
        }
        self.verified = true;
        Ok(())
    }
    pub fn ready(&self) -> bool {
        self.verified || self.received >= self.prefill as u64
    }
    pub fn available(&self) -> usize {
        (self.received - self.submitted) as usize
    }
    pub fn read_into(&mut self, dst: &mut [u8]) -> Result<(), Stop> {
        let count = dst.len();
        if !self.ready()
            || count == 0
            || count > self.available()
            || !count.is_multiple_of(self.format.frame_bytes())
        {
            return Err(Stop::OutputLost);
        }
        let window = self.window();
        let pos = (self.submitted % window as u64) as usize;
        let first = count.min(window - pos);
        dst[..first].copy_from_slice(&self.samples[pos..pos + first]);
        dst[first..].copy_from_slice(&self.samples[..count - first]);
        self.samples[pos..pos + first].zeroize();
        self.samples[..count - first].zeroize();
        self.submitted += count as u64;
        Ok(())
    }
    pub fn retire(&mut self, bytes: u64) -> Result<(), Stop> {
        if bytes < self.retired
            || bytes > self.submitted
            || !bytes.is_multiple_of(self.format.frame_bytes() as u64)
        {
            return Err(Stop::OutputLost);
        }
        self.retired = bytes;
        Ok(())
    }
    pub fn complete_frames(&self) -> Result<u64, Stop> {
        if !self.verified || self.retired != self.received {
            return Err(Stop::OutputLost);
        }
        Ok(self.retired / self.format.frame_bytes() as u64)
    }
}

#[cfg(test)]
pub(super) fn stereo() -> Format {
    Format {
        rate: 48000,
        channels: 2,
        encoding: super::wire::Encoding::F32,
        valid_bits: 32,
        mask: Some(3),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn window_wrap_credits_and_exact_end_follow_actual_retirement() {
        let format = stereo();
        let mut flow = Flow::new(Mode::System, format, 128).unwrap();
        assert_eq!((flow.window(), flow.prefill), (768000, 384000));
        let mut input = Vec::new();
        for i in 0..(flow.window() * 3 + 8) / 4 {
            input.extend(((i % 113) as f32 / 128.0).to_le_bytes());
        }
        let mut decoded = Vec::<u8>::new();
        while flow.received < input.len() as u64 {
            let start = flow.received as usize;
            let capacity = flow.window() - (flow.received - flow.retired) as usize;
            let n = capacity.min(12248).min(input.len() - start);
            if n > 0 {
                flow.push(start as u64, &input[start..start + n]).unwrap();
            }
            if !flow.ready() {
                assert_eq!(flow.read_into(&mut [0; 8]), Err(Stop::OutputLost));
            }
            if n == 0 || (flow.ready() && flow.available() >= 24576) {
                let mut samples = vec![0; 24576];
                let before = flow.retired;
                flow.read_into(&mut samples).unwrap();
                decoded.extend(samples);
                assert_eq!(flow.retired, before);
                assert_eq!(flow.retire(flow.submitted + 8), Err(Stop::OutputLost));
                flow.retire(flow.submitted).unwrap();
            }
        }
        assert_eq!(flow.end(flow.received, [0; 32]), Err(Stop::Mismatch));
        flow.end(flow.received, Sha256::digest(&input).into())
            .unwrap();
        assert_eq!(flow.push(flow.received, &[0; 8]), Err(Stop::Protocol));
        assert_eq!(flow.complete_frames(), Err(Stop::OutputLost));
        let mut tail = vec![0; flow.available()];
        flow.read_into(&mut tail).unwrap();
        decoded.extend(tail);
        flow.retire(flow.submitted).unwrap();
        assert_eq!(flow.complete_frames(), Ok((input.len() / 8) as u64));
        assert_eq!(decoded, input);
        assert!(flow.samples.iter().all(|&b| b == 0));
    }
    #[test]
    fn bounded_prefill_does_not_create_silence_or_early_credit() {
        assert_eq!(
            Flow::new(Mode::System, stereo(), 49000).unwrap().window(),
            776000
        );
        assert!(matches!(
            Flow::new(
                Mode::System,
                Format {
                    rate: 96000,
                    ..stereo()
                },
                256
            ),
            Err(Stop::UnsupportedOutput)
        ));
        for len in [0, 8, 8008] {
            let mut flow = Flow::new(Mode::System, stereo(), 64).unwrap();
            let input = vec![1; len];
            if len > 0 {
                flow.push(0, &input).unwrap();
            }
            assert!(!flow.ready());
            assert_eq!(flow.retire(8), Err(Stop::OutputLost));
            flow.end(len as u64, Sha256::digest(&input).into()).unwrap();
            assert!(flow.ready());
            if len > 0 {
                let mut read = vec![0; len];
                flow.read_into(&mut read).unwrap();
                assert_eq!(read, input);
                flow.retire(len as u64).unwrap();
            }
            assert_eq!(flow.complete_frames(), Ok(len as u64 / 8));
        }
    }
}
