//! RIFF/WAVE declarations over an already authenticated, held reader.
//! Walk the entire container, including chunks after data. Unknown layout,
//! explicit zero and a speaker mask are three different declarations.
use super::wire::{Encoding, Format, Stop};
use Stop::UnsupportedSource as Invalid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Wave {
    pub format: Format,
    pub offset: u64,
    pub bytes: u64,
}
impl Wave {
    pub fn frames(self) -> u64 {
        self.bytes / self.format.frame_bytes() as u64
    }
}

fn le16(bytes: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([bytes[i], bytes[i + 1]])
}
fn le32(bytes: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]])
}

fn format(buf: &[u8; 40], n: u64) -> Result<Format, Stop> {
    if n < 16 {
        return Err(Invalid);
    }
    let channels = le16(buf, 2);
    let rate = le32(buf, 4);
    let width = le16(buf, 14);
    let (tag, bits, mask) = match le16(buf, 0) {
        tag @ (1 | 3) => (u32::from(tag), width, None),
        0xfffe if n >= 40 => {
            let extra = le16(buf, 16);
            if extra < 22
                || u64::from(extra) + 18 > n
                || buf[28..] != [0, 0, 0x10, 0, 0x80, 0, 0, 0xaa, 0, 0x38, 0x9b, 0x71]
            {
                return Err(Invalid);
            }
            (le32(buf, 24), le16(buf, 18), Some(le32(buf, 20)))
        }
        _ => return Err(Invalid),
    };
    let encoding = match (tag, width) {
        (1, 8) => Encoding::U8,
        (1, 16) => Encoding::S16,
        (1, 24) => Encoding::S24,
        (1, 32) => Encoding::S32,
        (1, 64) => Encoding::S64,
        (3, 32) => Encoding::F32,
        (3, 64) => Encoding::F64,
        _ => return Err(Invalid),
    };
    let format = Format {
        channels,
        rate,
        encoding,
        valid_bits: u8::try_from(bits).map_err(|_| Invalid)?,
        mask,
    };
    format.validate().map_err(|_| Invalid)?;
    let stride = le16(buf, 12);
    if usize::from(stride) != format.frame_bytes()
        || rate.checked_mul(u32::from(stride)) != Some(le32(buf, 8))
    {
        return Err(Invalid);
    }
    Ok(format)
}

pub(super) fn inspect(
    len: u64,
    mut read: impl FnMut(u64, &mut [u8]) -> Result<(), Stop>,
) -> Result<Wave, Stop> {
    if len < 12 {
        return Err(Invalid);
    }
    let mut header = [0; 12];
    read(0, &mut header)?;
    if &header[..4] != b"RIFF" || &header[8..] != b"WAVE" || u64::from(le32(&header, 4)) + 8 != len
    {
        return Err(Invalid);
    }
    let mut at = 12;
    let mut declaration = None;
    let mut data = None;
    let mut chunks = 0;
    while at < len {
        if chunks >= 4096 || len - at < 8 {
            return Err(Invalid);
        }
        chunks += 1;
        let mut chunk = [0; 8];
        read(at, &mut chunk)?;
        let n = u64::from(le32(&chunk, 4));
        at += 8;
        let extent = n + (n & 1);
        if extent > len - at {
            return Err(Invalid);
        }
        match &chunk[..4] {
            b"fmt " => {
                if declaration.is_some() || n < 16 {
                    return Err(Invalid);
                }
                let mut buf = [0; 40];
                read(at, &mut buf[..n.min(40) as usize])?;
                declaration = Some(format(&buf, n)?);
            }
            b"data" => {
                if data.replace((at, n)).is_some() {
                    return Err(Invalid);
                }
            }
            b"LIST" => {
                if n < 4 {
                    return Err(Invalid);
                }
                let mut kind = [0; 4];
                read(at, &mut kind)?;
                if &kind == b"wavl" {
                    return Err(Invalid);
                }
            }
            b"slnt" => return Err(Invalid),
            _ => {}
        }
        at += extent;
    }
    let format = declaration.ok_or(Invalid)?;
    let (offset, bytes) = data.ok_or(Invalid)?;
    if !bytes.is_multiple_of(format.frame_bytes() as u64) {
        return Err(Invalid);
    }
    Ok(Wave {
        format,
        offset,
        bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::media::playback::Mode;
    fn sample() -> Vec<u8> {
        // 48kHz, two-channel, packed 24-bit PCM, extensible FL/FR.
        hex::decode(concat!(
            "524946464200000057415645666d742028000000feff020080bb00000065040006001800",
            "16001800030000000100000000001000800000aa00389b716461746106000000010203040506"
        ))
        .unwrap()
    }
    fn parse(bytes: &[u8]) -> Result<Wave, Stop> {
        inspect(bytes.len() as u64, |offset, buf| {
            let start = offset as usize;
            assert!(buf.len() <= 40 && start + buf.len() <= bytes.len());
            buf.copy_from_slice(&bytes[start..start + buf.len()]);
            Ok(())
        })
    }
    #[test]
    fn complete_riff_preserves_format_offset_and_explicit_layout() {
        let mut bytes = sample();
        let wave = parse(&bytes).unwrap();
        assert_eq!((wave.offset, wave.frames(), wave.bytes), (68, 1, 6));
        assert_eq!(
            wave.format,
            Format {
                rate: 48000,
                channels: 2,
                encoding: Encoding::S24,
                valid_bits: 24,
                mask: Some(3)
            }
        );
        bytes[40] = 0;
        assert_eq!(parse(&bytes).unwrap().format.mask, Some(0));
        bytes[20..22].copy_from_slice(&1u16.to_le_bytes());
        let legacy = parse(&bytes).unwrap();
        assert_eq!(legacy.format.mask, None);
        assert_eq!(
            legacy.format.require_output(Mode::Direct),
            Err(Stop::UnsupportedOutput)
        );
        assert_eq!(
            inspect(bytes.len() as u64, |_, _| Err(Stop::Permission)),
            Err(Stop::Permission)
        );
    }
    #[test]
    fn rejects_truncation_impossible_precision_duplicates_and_late_playlist() {
        let bytes = sample();
        for n in 0..bytes.len() {
            assert_eq!(parse(&bytes[..n]), Err(Invalid));
        }
        for (at, value) in [
            (0, 0),
            (4, 70),
            (8, 0),
            (16, 39),
            (22, 0),
            (28, 1),
            (32, 5),
            (34, 16),
            (36, 21),
            (38, 0),
            (38, 25),
            (48, 1),
            (64, 5),
        ] {
            let mut bad = bytes.clone();
            bad[at] = value;
            assert_eq!(parse(&bad), Err(Invalid), "changed byte {at}");
        }
        for suffix in [
            b"data\0\0\0\0".as_slice(),
            b"slnt\0\0\0\0",
            b"LIST\x04\0\0\0wavl",
            b"JUNK\x01\0\0\0x",
            &bytes[12..60],
        ] {
            let mut bad = bytes.clone();
            bad.extend(suffix);
            let size = bad.len() as u32 - 8;
            bad[4..8].copy_from_slice(&size.to_le_bytes());
            assert_eq!(parse(&bad), Err(Invalid));
        }
        let mut many = bytes;
        many.extend(b"JUNK\0\0\0\0".repeat(4095));
        let size = many.len() as u32 - 8;
        many[4..8].copy_from_slice(&size.to_le_bytes());
        assert_eq!(parse(&many), Err(Invalid));
    }
}
