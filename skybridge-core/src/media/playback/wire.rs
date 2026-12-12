//! SBAU v1 inside MAIN. Numeric fields use network order. PCM is copied
//! verbatim in the little-endian representation described by its offer.
use super::Mode;
use uuid::Uuid;
use zeroize::Zeroizing;

pub(super) const MAX_MESSAGE: usize = 12_288;
pub(super) const MAX_PACKET: usize = MAX_MESSAGE - 28 - 8;
pub(super) const MAX_WINDOW: usize = 1_048_576;
const MAX_COUNTER: u64 = i64::MAX as u64;
type Result<T> = std::result::Result<T, Stop>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub(super) enum Stop {
    User = 1,
    Permission,
    Source,
    UnsupportedOutput,
    Overflow,
    OutputLost,
    Protocol,
    Account,
    Replaced,
    Timeout,
    Mismatch,
    UnsupportedSource,
    Declined,
}

impl Stop {
    fn from_wire(code: u16) -> Result<Self> {
        use Stop::*;
        [
            User,
            Permission,
            Source,
            UnsupportedOutput,
            Overflow,
            OutputLost,
            Protocol,
            Account,
            Replaced,
            Timeout,
            Mismatch,
            UnsupportedSource,
            Declined,
        ]
        .get(usize::from(code.checked_sub(1).ok_or(Protocol)?))
        .copied()
        .ok_or(Protocol)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Encoding {
    U8 = 1,
    S16,
    S24,
    S32,
    S64,
    F32,
    F64,
}

impl Encoding {
    fn from_wire(code: u8) -> Result<Self> {
        use Encoding::*;
        [U8, S16, S24, S32, S64, F32, F64]
            .get(usize::from(code.checked_sub(1).ok_or(Stop::Protocol)?))
            .copied()
            .ok_or(Stop::Protocol)
    }
    pub(super) fn bits(self) -> u8 {
        match self {
            Self::U8 => 8,
            Self::S16 => 16,
            Self::S24 => 24,
            Self::S32 | Self::F32 => 32,
            Self::S64 | Self::F64 => 64,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Format {
    pub rate: u32,
    pub channels: u16,
    pub encoding: Encoding,
    pub valid_bits: u8,
    pub mask: Option<u32>,
}

impl Format {
    pub(super) fn frame_bytes(self) -> usize {
        usize::from(self.channels) * usize::from(self.encoding.bits() / 8)
    }
    pub(super) fn require_output(self, mode: Mode) -> Result<()> {
        if !matches!(
            (self.channels, self.mask),
            (1, Some(0 | 4)) | (2, Some(0 | 3))
        ) || self.valid_bits != self.encoding.bits()
            || self.encoding == Encoding::S64
            || (mode == Mode::System && self.encoding != Encoding::F32)
        {
            return Err(Stop::UnsupportedOutput);
        }
        Ok(())
    }
    pub(super) fn require_samples(self, samples: &[u8]) -> Result<()> {
        if samples.is_empty() || !samples.len().is_multiple_of(self.frame_bytes()) {
            return Err(Stop::Protocol);
        }
        let finite = match self.encoding {
            Encoding::F32 => samples
                .as_chunks::<4>()
                .0
                .iter()
                .all(|&v| f32::from_le_bytes(v).is_finite()),
            Encoding::F64 => samples
                .as_chunks::<8>()
                .0
                .iter()
                .all(|&v| f64::from_le_bytes(v).is_finite()),
            _ => true,
        };
        if !finite {
            return Err(Stop::UnsupportedSource);
        }
        Ok(())
    }
    fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 16 || bytes[9..12] != [0; 3] {
            return Err(Stop::Protocol);
        }
        let mask = u32::from_be_bytes(array(&bytes[12..])?);
        let format = Self {
            rate: u32::from_be_bytes(array(&bytes[..4])?),
            channels: u16::from_be_bytes(array(&bytes[4..6])?),
            encoding: Encoding::from_wire(bytes[6])?,
            valid_bits: bytes[7],
            mask: match (bytes[8], mask) {
                (0, 0) => None,
                (1, value) => Some(value),
                _ => return Err(Stop::Protocol),
            },
        };
        format.validate()?;
        Ok(format)
    }
    pub(super) fn validate(self) -> Result<()> {
        let format = self;
        if format.rate == 0
            || format.channels == 0
            || format.valid_bits == 0
            || format.valid_bits > format.encoding.bits()
            || (matches!(format.encoding, Encoding::F32 | Encoding::F64)
                && format.valid_bits != format.encoding.bits())
            || format.frame_bytes() > usize::from(u16::MAX)
            || u64::from(format.rate) * format.frame_bytes() as u64 > u64::from(u32::MAX)
        {
            return Err(Stop::Protocol);
        }
        Ok(())
    }
    fn write(self, bytes: &mut Vec<u8>) {
        bytes.extend(self.rate.to_be_bytes());
        bytes.extend(self.channels.to_be_bytes());
        bytes.extend([
            self.encoding as u8,
            self.valid_bits,
            u8::from(self.mask.is_some()),
            0,
            0,
            0,
        ]);
        bytes.extend(self.mask.unwrap_or(0).to_be_bytes());
    }
}

// No debug dump of samples, transfer IDs or commitments.
#[derive(PartialEq, Eq)]
pub(super) enum Body {
    File(Uuid, u64, [u8; 32]),
    UsbFileRoute(u16),
    FileOutputProgress(u64),
    Offer(Mode, Format),
    Accept(u32),
    Data(u64, Zeroizing<Vec<u8>>),
    Credit(u64),
    End(u64, [u8; 32]),
    Verified(u64, [u8; 32]),
    Ready(Mode, Format),
    Complete(u64, u32),
    Stop(Stop),
}

fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    bytes.try_into().map_err(|_| Stop::Protocol)
}
fn counter(bytes: &[u8]) -> Result<u64> {
    let value = u64::from_be_bytes(array(bytes)?);
    if value > MAX_COUNTER {
        return Err(Stop::Protocol);
    }
    Ok(value)
}
fn id(bytes: &[u8]) -> Result<Uuid> {
    let id = Uuid::from_bytes(array(bytes)?);
    if id.is_nil() {
        return Err(Stop::Protocol);
    }
    Ok(id)
}

pub(super) fn decode(bytes: &[u8]) -> Result<(Uuid, Body)> {
    if !(28..=MAX_MESSAGE).contains(&bytes.len())
        || &bytes[..5] != b"SBAU\x01"
        || bytes[6..8] != [0; 2]
        || u32::from_be_bytes(array(&bytes[24..28])?) as usize != bytes.len() - 28
    {
        return Err(Stop::Protocol);
    }
    let stream = id(&bytes[8..24])?;
    let rest = &bytes[28..];
    let body = match (bytes[5], rest.len()) {
        (1, 56) => {
            let n = counter(&rest[16..24])?;
            if !(1..=16 * 1024 * 1024 * 1024).contains(&n) {
                return Err(Stop::Protocol);
            }
            Body::File(id(&rest[..16])?, n, array(&rest[24..])?)
        }
        (2, 16) => Body::Offer(Mode::Direct, Format::parse(rest)?),
        (17, 4) if rest[2..] == [0, 0] => {
            let port = u16::from_be_bytes(array(&rest[..2])?);
            if port == 0 {
                return Err(Stop::Protocol);
            }
            Body::UsbFileRoute(port)
        }
        (19, 8) => Body::FileOutputProgress(counter(rest)?),
        (20, 16) => Body::Offer(Mode::System, Format::parse(rest)?),
        (3, 4) => {
            let n = u32::from_be_bytes(array(rest)?);
            if n as usize > MAX_WINDOW {
                return Err(Stop::Protocol);
            }
            Body::Accept(n)
        }
        (4, n) if n > 8 && n - 8 <= MAX_PACKET => {
            let offset = counter(&rest[..8])?;
            if offset > MAX_COUNTER - (n - 8) as u64 {
                return Err(Stop::Protocol);
            }
            Body::Data(offset, Zeroizing::new(rest[8..].to_vec()))
        }
        (5, 8) => Body::Credit(counter(rest)?),
        (6, 40) => Body::End(counter(&rest[..8])?, array(&rest[8..])?),
        (7, 40) => Body::Verified(counter(&rest[..8])?, array(&rest[8..])?),
        (8, 16) => Body::Ready(Mode::Direct, Format::parse(rest)?),
        (21, 16) => Body::Ready(Mode::System, Format::parse(rest)?),
        (9, 12) => {
            let frames = counter(&rest[..8])?;
            let padding = u32::from_be_bytes(array(&rest[8..])?);
            if frames > MAX_COUNTER - u64::from(padding) {
                return Err(Stop::Protocol);
            }
            Body::Complete(frames, padding)
        }
        (10, 4) if rest[2..] == [0, 0] => {
            Body::Stop(Stop::from_wire(u16::from_be_bytes(array(&rest[..2])?))?)
        }
        _ => return Err(Stop::Protocol),
    };
    Ok((stream, body))
}

pub(super) fn encode(stream: Uuid, body: &Body) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(84);
    bytes.extend(b"SBAU\x01\x00\x00\x00");
    bytes.extend(stream.as_bytes());
    bytes.extend([0; 4]);
    bytes[5] = match body {
        Body::File(transfer, len, digest) => {
            bytes.extend(transfer.as_bytes());
            bytes.extend(len.to_be_bytes());
            bytes.extend(digest);
            1
        }
        Body::UsbFileRoute(port) => {
            bytes.extend(port.to_be_bytes());
            bytes.extend([0; 2]);
            17
        }
        Body::Offer(mode, format) => {
            format.write(&mut bytes);
            if *mode == Mode::Direct { 2 } else { 20 }
        }
        Body::Accept(window) => {
            bytes.extend(window.to_be_bytes());
            3
        }
        Body::Data(offset, data) => {
            if data.len() > MAX_PACKET {
                return Err(Stop::Protocol);
            }
            bytes.extend(offset.to_be_bytes());
            bytes.extend(data.iter());
            4
        }
        Body::Credit(retired) => {
            bytes.extend(retired.to_be_bytes());
            5
        }
        Body::End(len, digest) | Body::Verified(len, digest) => {
            bytes.extend(len.to_be_bytes());
            bytes.extend(digest);
            if matches!(body, Body::End(..)) { 6 } else { 7 }
        }
        Body::Ready(mode, format) => {
            format.write(&mut bytes);
            if *mode == Mode::Direct { 8 } else { 21 }
        }
        Body::FileOutputProgress(frames) => {
            bytes.extend(frames.to_be_bytes());
            19
        }
        Body::Complete(frames, padding) => {
            bytes.extend(frames.to_be_bytes());
            bytes.extend(padding.to_be_bytes());
            9
        }
        Body::Stop(reason) => {
            bytes.extend((*reason as u16).to_be_bytes());
            bytes.extend([0; 2]);
            10
        }
    };
    let length = (bytes.len() - 28) as u32;
    bytes[24..28].copy_from_slice(&length.to_be_bytes());
    // Validate outgoing controls against the same bounds as incoming records.
    let (decoded, checked) = decode(&bytes)?;
    if decoded != stream || &checked != body {
        return Err(Stop::Protocol);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn file_output_progress_uses_opcode_19_and_the_signed_frame_domain() {
        let mut bytes =
            hex::decode("534241550113000000112233445566778899aabbccddeeff000000080102030405060708")
                .unwrap();
        let (stream, body) = decode(&bytes).unwrap();
        assert!(matches!(body, Body::FileOutputProgress(0x0102030405060708)));
        for n in [0, MAX_COUNTER] {
            let value = Body::FileOutputProgress(n);
            assert!(decode(&encode(stream, &value).unwrap()).unwrap().1 == value);
        }
        assert!(encode(stream, &Body::FileOutputProgress(MAX_COUNTER + 1)).is_err());
        assert_eq!(encode(stream, &body).unwrap(), bytes);
        for n in 0..bytes.len() {
            assert!(decode(&bytes[..n]).is_err());
        }
        for n in [7, 9] {
            let mut malformed = bytes.clone();
            malformed[27] = n;
            malformed.resize(28 + n as usize, 0);
            assert!(decode(&malformed).is_err());
        }
        bytes[28] = 0x80;
        assert!(decode(&bytes).is_err());
    }

    #[test]
    fn usb_file_route_uses_exact_big_endian_port_and_reserved_bits() {
        let bytes = hex::decode("534241550111000000112233445566778899aabbccddeeff00000004abcd0000")
            .unwrap();
        let (stream, body) = decode(&bytes).unwrap();
        assert!(matches!(body, Body::UsbFileRoute(0xabcd)));
        assert!(encode(stream, &Body::UsbFileRoute(0)).is_err());
        assert_eq!(encode(stream, &body).unwrap(), bytes);
        for n in 0..bytes.len() {
            assert!(decode(&bytes[..n]).is_err());
        }
        for tail in [
            &[0u8, 0, 0, 0][..],
            &[1, 0, 1, 0],
            &[1, 0, 0, 1],
            &[1, 0],
            &[1, 0, 0, 0, 0],
        ] {
            let mut invalid = bytes[..27].to_vec();
            invalid.push(tail.len() as u8);
            invalid.extend(tail);
            assert!(decode(&invalid).is_err());
        }
    }
    #[test]
    fn matches_all_apple_vectors_with_exact_length_and_distinct_modes() {
        let document: serde_json::Value =
            serde_json::from_str(include_str!("audio-streaming-v1-vectors.json")).unwrap();
        let fixtures = document["vectors"].as_array().unwrap();
        assert_eq!(fixtures.len(), 31);
        let mut vectors: Vec<_> = fixtures
            .iter()
            .map(|item| hex::decode(item["hex"].as_str().unwrap()).unwrap())
            .collect();
        for code in [20, 21] {
            let mut frame = vectors[1].clone();
            frame[5] = code;
            let (_, body) = decode(&frame).unwrap();
            assert!(matches!(
                (code, body),
                (20, Body::Offer(Mode::System, _)) | (21, Body::Ready(Mode::System, _))
            ));
            vectors.push(frame);
        }
        for bytes in vectors {
            let (id, body) = decode(&bytes).unwrap();
            assert_eq!(id.to_string(), document["streamId"]);
            assert_eq!(encode(id, &body).unwrap(), bytes);
            for n in 0..bytes.len() {
                assert!(decode(&bytes[..n]).is_err());
            }
            let mut extra = bytes.clone();
            extra.push(0);
            assert!(decode(&extra).is_err());
            let mut reserved = bytes;
            reserved[6] = 1;
            assert!(decode(&reserved).is_err());
        }
    }

    #[test]
    fn short_invalid_and_unsupported_descriptors_are_distinct() {
        let bytes=hex::decode("534241550114000000112233445566778899aabbccddeeff000000100000bb80000206200100000000000003").unwrap();
        let (stream, Body::Offer(Mode::System, format)) = decode(&bytes).unwrap() else {
            panic!("wrong mode")
        };
        format.require_output(Mode::System).unwrap();
        assert_eq!(format.frame_bytes(), 8);
        assert_eq!(format.require_samples(&[0; 7]), Err(Stop::Protocol));
        assert_eq!(
            format.require_samples(&[0, 0, 128, 127, 0, 0, 0, 0]),
            Err(Stop::UnsupportedSource)
        );
        for (index, value) in [
            (4, 0),
            (5, 255),
            (34, 0),
            (35, 24),
            (36, 2),
            (37, 1),
            (38, 1),
            (39, 1),
        ] {
            let mut invalid = bytes.clone();
            invalid[index] = value;
            assert!(decode(&invalid).is_err());
        }
        for mask in [None, Some(4), Some(0xffff_ffff)] {
            assert_eq!(
                Format { mask, ..format }.require_output(Mode::System),
                Err(Stop::UnsupportedOutput)
            );
        }
        assert!(encode(stream, &Body::Accept(MAX_WINDOW as u32 + 1)).is_err());
        assert!(encode(stream, &Body::Data(MAX_COUNTER, Zeroizing::new(vec![0; 8]))).is_err());
        assert!(
            encode(
                stream,
                &Body::Data(0, Zeroizing::new(vec![0; MAX_PACKET + 1]))
            )
            .is_err()
        );
        assert!(encode(stream, &Body::File(Uuid::nil(), 1, [0; 32])).is_err());
        assert!(encode(stream, &Body::Complete(MAX_COUNTER, 1)).is_err());
        assert!(encode(Uuid::nil(), &Body::Stop(Stop::Account)).is_err());
    }
}
