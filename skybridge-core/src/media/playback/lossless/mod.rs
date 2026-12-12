//! Original-file decoding on the receiver's held, commitment-verified file.
//! Each compressed input must decode to a clean native EOF before device open.
//! A second bounded decode feeds the endpoint and checks the first pass again.
mod alac;
mod flac;
mod native;
#[cfg(test)]
mod tests;

use super::{
    wave,
    wire::{Encoding, Format, Stop},
};
pub(super) use native::Codecs;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use Stop::UnsupportedSource as Invalid;
type Result<T> = std::result::Result<T, Stop>;
const PAGE: usize = 65_536;
const MAX_METADATA: u64 = 64 * 1024 * 1024;
const SECONDS: u64 = 14_400;
type ReadAt<'a> = dyn FnMut(u64, &mut [u8]) -> Result<()> + 'a;

pub(super) struct Input<'a> {
    pub len: u64,
    pub read_at: &'a mut ReadAt<'a>,
    pub live: &'a dyn Fn() -> Result<()>,
}
impl Input<'_> {
    fn check(&self) -> Result<()> {
        (self.live)()
    }
    fn read(&mut self, mut offset: u64, bytes: &mut [u8]) -> Result<()> {
        self.check()?;
        require(offset <= self.len && bytes.len() as u64 <= self.len - offset)?;
        for chunk in bytes.chunks_mut(PAGE) {
            (self.read_at)(offset, chunk)?;
            self.check()?;
            offset += chunk.len() as u64;
        }
        Ok(())
    }
    fn array<const N: usize>(&mut self, offset: u64) -> Result<[u8; N]> {
        let mut b = [0; N];
        self.read(offset, &mut b)?;
        Ok(b)
    }
}
fn require(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(Invalid) }
}

fn format(rate: u32, channels: u16, valid_bits: u8, mask: u32) -> Result<Format> {
    let encoding = match valid_bits {
        4..=8 => Encoding::U8,
        9..=16 => Encoding::S16,
        17..=24 => Encoding::S24,
        25..=32 => Encoding::S32,
        _ => return Err(Invalid),
    };
    let format = Format {
        rate,
        channels,
        encoding,
        valid_bits,
        mask: Some(mask),
    };
    format.validate().map_err(|_| Invalid)?;
    Ok(format)
}

enum Container {
    Wave(wave::Wave),
    Flac(flac::Metadata),
    Alac(alac::Metadata),
}
pub(super) struct Prepared {
    pub format: Format,
    pub frames: u64,
    container: Container,
    witness: Option<[u8; 32]>,
}

impl Prepared {
    pub fn bytes(&self) -> u64 {
        self.frames * self.format.frame_bytes() as u64
    }

    pub fn inspect(input: &mut Input<'_>, codecs: &Codecs) -> Result<Self> {
        let started = std::time::Instant::now();
        let (format, frames, container) = match &input.array::<4>(0)? {
            b"RIFF" => {
                let w = wave::inspect(input.len, |at, buf| {
                    input.read(at, buf)?;
                    if started.elapsed() >= std::time::Duration::from_secs(10) {
                        return Err(Stop::Timeout);
                    }
                    Ok(())
                })?;
                (w.format, w.frames(), Container::Wave(w))
            }
            b"fLaC" => {
                codecs.flac.as_ref().ok_or(Invalid)?;
                let f = flac::inspect(input)?;
                (f.format, f.description.frames, Container::Flac(f))
            }
            _ => {
                codecs.alac.as_ref().ok_or(Invalid)?;
                let a = alac::inspect(input)?;
                (a.format, a.description.frames, Container::Alac(a))
            }
        };
        let mut prepared = Self {
            format,
            frames,
            container,
            witness: None,
        };
        if !matches!(prepared.container, Container::Wave(_)) {
            require(frames > 0 && frames <= u64::from(format.rate) * SECONDS)?;
            let mut decoder = prepared.decoder(codecs, input.len)?;
            let mut hash = Sha256::new();
            let mut count = 0;
            while decoder.advance(input)? {
                let frame = decoder.frame();
                count += frame.len() as u64;
                if count > prepared.bytes() {
                    return Err(Stop::Mismatch);
                }
                hash.update(frame);
            }
            if count != prepared.bytes() {
                return Err(Stop::Mismatch);
            }
            drop(decoder);
            prepared.witness = Some(hash.finalize().into());
        }
        input.check()?;
        Ok(prepared)
    }

    fn decoder<'a>(&'a self, codecs: &'a Codecs, size: u64) -> Result<Decoder<'a>> {
        let (codec, frames) = match &self.container {
            Container::Wave(_) => return Err(Invalid),
            Container::Flac(f) => (
                Codec::Flac(native::FlacDecoder::new(
                    codecs.flac.as_ref().ok_or(Invalid)?,
                    f,
                    size,
                )?),
                f.description.max_block,
            ),
            Container::Alac(a) => (
                Codec::Alac(Box::new(native::AlacDecoder::new(
                    codecs.alac.as_ref().ok_or(Invalid)?,
                    a,
                )?)),
                a.max_frames,
            ),
        };
        let capacity = frames as usize * self.format.frame_bytes();
        require((1..=2_097_120).contains(&capacity))?;
        Ok(Decoder {
            codec,
            buffer: Zeroizing::new(vec![0; capacity]),
            length: 0,
        })
    }

    // Sequential use only. Reject early, extra or changed output before the
    // final block can unblock drain or be acknowledged as playbackComplete.
    pub fn produce(
        &self,
        input: &mut Input<'_>,
        codecs: &Codecs,
        mut send: impl FnMut(Zeroizing<Vec<u8>>) -> Result<()>,
    ) -> Result<()> {
        input.check()?;
        let mut decoder = if matches!(self.container, Container::Wave(_)) {
            None
        } else {
            Some(self.decoder(codecs, input.len)?)
        };
        let mut hash = Sha256::new();
        let mut offset = 0;
        let mut consumed = 0;
        let stride = self.format.frame_bytes();
        let block = PAGE - PAGE % stride;
        while offset < self.bytes() {
            let count = (self.bytes() - offset).min(block as u64) as usize;
            let mut bytes = Zeroizing::new(vec![0; count]);
            if let Some(decoder) = &mut decoder {
                let mut copied = 0;
                while copied < count {
                    if consumed == decoder.length {
                        if !decoder.advance(input)? {
                            return Err(Stop::Mismatch);
                        }
                        consumed = 0;
                    }
                    let n = (decoder.length - consumed).min(count - copied);
                    bytes[copied..copied + n]
                        .copy_from_slice(&decoder.frame()[consumed..consumed + n]);
                    consumed += n;
                    copied += n;
                }
                hash.update(&bytes[..]);
                if offset + count as u64 == self.bytes()
                    && (consumed != decoder.length
                        || decoder.advance(input)?
                        || Some(<[u8; 32]>::from(hash.clone().finalize())) != self.witness)
                {
                    return Err(Stop::Mismatch);
                }
            } else if let Container::Wave(w) = self.container {
                input.read(w.offset + offset, &mut bytes)?;
            } else {
                return Err(Stop::Source);
            }
            self.format.require_samples(&bytes)?;
            input.check()?;
            send(bytes)?;
            offset += count as u64;
        }
        input.check()
    }
}

enum Codec<'a> {
    Flac(native::FlacDecoder<'a>),
    Alac(Box<native::AlacDecoder<'a>>),
}
struct Decoder<'a> {
    codec: Codec<'a>,
    buffer: Zeroizing<Vec<u8>>,
    length: usize,
}
impl Decoder<'_> {
    fn frame(&self) -> &[u8] {
        &self.buffer[..self.length]
    }
    fn advance(&mut self, input: &mut Input<'_>) -> Result<bool> {
        self.length = match &mut self.codec {
            Codec::Flac(f) => f.next(input, &mut self.buffer)?,
            Codec::Alac(a) => a.next(input, &mut self.buffer)?,
        };
        Ok(self.length != 0)
    }
}
