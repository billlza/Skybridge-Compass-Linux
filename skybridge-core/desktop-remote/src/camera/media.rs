//! H.264 over RTP in single-NAL and non-interleaved packetization modes.
use super::description::Track;
use crate::{Frame, dimensions, invalid, metrics::Meter};
use openh264::{decoder::Decoder, formats::YUVSource};
use std::{io, time::Instant};

const LIMIT: usize = 8 * 1024 * 1024;
fn bad() -> io::Error {
    invalid("Malformed RTP or H.264 camera data")
}
struct Packet<'a> {
    sequence: u16,
    ssrc: u32,
    time: u32,
    marker: bool,
    payload: &'a [u8],
}
impl<'a> Packet<'a> {
    fn parse(bytes: &'a [u8], payload: u8) -> io::Result<Self> {
        if bytes.len() < 12 || bytes[0] >> 6 != 2 || bytes[1] & 127 != payload {
            return Err(bad());
        }
        let mut pos = 12 + usize::from(bytes[0] & 15) * 4;
        if bytes[0] & 16 != 0 {
            let header = bytes.get(pos..pos + 4).ok_or_else(bad)?;
            pos += 4 + 4 * usize::from(u16::from_be_bytes([header[2], header[3]]));
        }
        let mut end = bytes.len();
        if bytes[0] & 32 != 0 {
            let padding = usize::from(bytes[end - 1]);
            if padding == 0 || padding > end {
                return Err(bad());
            }
            end -= padding;
        }
        if pos >= end {
            return Err(bad());
        }
        Ok(Self {
            sequence: u16::from_be_bytes([bytes[2], bytes[3]]),
            time: u32::from_be_bytes(bytes[4..8].try_into().map_err(|_| bad())?),
            ssrc: u32::from_be_bytes(bytes[8..12].try_into().map_err(|_| bad())?),
            marker: bytes[1] & 128 != 0,
            payload: &bytes[pos..end],
        })
    }
}

#[derive(Default)]
struct Access {
    bytes: Vec<u8>,
    count: usize,
    fragment: Option<Vec<u8>>,
    timestamp: Option<u32>,
    idr: bool,
    slices: bool,
    sequence: Vec<Vec<u8>>,
    pictures: Vec<Vec<u8>>,
}
impl Access {
    fn add(&mut self, nal: &[u8]) -> io::Result<()> {
        if nal.is_empty()
            || nal[0] & 128 != 0
            || self.count >= 512
            || self.bytes.len() + 4 + nal.len() > LIMIT
        {
            return Err(bad());
        }
        let kind = nal[0] & 31;
        match kind {
            1..=5 => {
                self.slices = true;
                self.idr |= kind == 5;
            }
            7 | 8 => {
                if self.slices || nal.len() > 65536 || nal.len() < 2 {
                    return Err(bad());
                }
                let sets = if kind == 7 {
                    &mut self.sequence
                } else {
                    &mut self.pictures
                };
                if sets.len() >= 32 {
                    return Err(bad());
                }
                sets.push(nal.to_vec());
            }
            6 | 9..=12 => {}
            _ => return Err(bad()),
        }
        self.count += 1;
        self.bytes.extend_from_slice(&[0, 0, 0, 1]);
        self.bytes.extend_from_slice(nal);
        Ok(())
    }
    fn push(&mut self, packet: &Packet<'_>, mode: u8) -> io::Result<()> {
        if self
            .timestamp
            .replace(packet.time)
            .is_some_and(|time| time != packet.time)
        {
            return Err(bad());
        }
        let data = packet.payload;
        if data[0] & 128 != 0 {
            return Err(bad());
        }
        match data[0] & 31 {
            1..=23 if self.fragment.is_none() => self.add(data)?,
            24 if mode == 1 && self.fragment.is_none() && data.len() > 3 => {
                let mut rest = &data[1..];
                while !rest.is_empty() {
                    if rest.len() < 2 {
                        return Err(bad());
                    }
                    let length = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
                    self.add(rest.get(2..2 + length).ok_or_else(bad)?)?;
                    rest = &rest[2 + length..];
                }
            }
            28 if mode == 1 && data.len() > 2 => {
                let (start, end) = (data[1] & 128 != 0, data[1] & 64 != 0);
                let kind = data[1] & 31;
                if data[1] & 32 != 0
                    || (start && end)
                    || !(1..=23).contains(&kind)
                    || start == self.fragment.is_some()
                {
                    return Err(bad());
                }
                let header = (data[0] & 0xe0) | kind;
                if start {
                    self.fragment = Some(vec![header]);
                }
                let fragment = self.fragment.as_mut().ok_or_else(bad)?;
                if fragment.first() != Some(&header)
                    || self.bytes.len() + fragment.len() + data.len() + 2 > LIMIT
                {
                    return Err(bad());
                }
                fragment.extend_from_slice(&data[2..]);
                if end {
                    let complete = self.fragment.take().ok_or_else(bad)?;
                    self.add(&complete)?;
                }
            }
            _ => return Err(bad()),
        }
        Ok(())
    }
}

pub(super) struct Media {
    payload: u8,
    mode: u8,
    source: Option<u32>,
    expected: Option<u16>,
    pending: Access,
    sequence: Vec<Vec<u8>>,
    pictures: Vec<Vec<u8>>,
    synchronized: bool,
    decoder: Decoder,
    meter: Meter,
}
impl Media {
    pub fn new(track: &Track) -> io::Result<Self> {
        let (sequence, pictures) = track
            .parameters
            .iter()
            .cloned()
            .partition(|set| set[0] & 31 == 7);
        Ok(Self {
            payload: track.payload,
            mode: track.mode,
            source: None,
            expected: None,
            pending: Access::default(),
            sequence,
            pictures,
            synchronized: false,
            meter: Meter::default(),
            decoder: Decoder::new().map_err(|_| invalid("Camera video decoder unavailable"))?,
        })
    }
    pub fn receive(&mut self, packet: &[u8]) -> io::Result<Option<Frame>> {
        let packet = Packet::parse(packet, self.payload)?;
        if self
            .source
            .replace(packet.ssrc)
            .is_some_and(|ssrc| ssrc != packet.ssrc)
        {
            return Err(invalid("Camera RTP source changed"));
        }
        if self
            .expected
            .replace(packet.sequence.wrapping_add(1))
            .is_some_and(|expected| expected != packet.sequence)
        {
            self.pending = Access::default();
            self.meter = Meter::default();
            self.synchronized = false;
            if packet.payload[0] & 31 == 28 && packet.payload.get(1).is_none_or(|n| n & 128 == 0) {
                return Err(bad());
            }
        }
        self.pending.push(&packet, self.mode)?;
        if !packet.marker {
            return Ok(None);
        }
        let unit = std::mem::take(&mut self.pending);
        if unit.fragment.is_some() || unit.bytes.is_empty() {
            return Err(bad());
        }
        let changed = (!unit.sequence.is_empty() && unit.sequence != self.sequence)
            || (!unit.pictures.is_empty() && unit.pictures != self.pictures);
        if changed {
            self.meter = Meter::default();
            self.synchronized = false;
            // Never pair a replacement SPS with stale PPS data or vice versa.
            if !unit.sequence.is_empty() && !self.sequence.is_empty() {
                self.pictures.clear();
            }
            if !unit.pictures.is_empty() && !self.pictures.is_empty() {
                self.sequence.clear();
            }
        }
        let (has_sps, has_pps) = (!unit.sequence.is_empty(), !unit.pictures.is_empty());
        if has_sps {
            self.sequence = unit.sequence;
        }
        if has_pps {
            self.pictures = unit.pictures;
        }
        if !unit.slices || !self.synchronized && !unit.idr {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        if unit.idr {
            if self.sequence.is_empty() || self.pictures.is_empty() {
                return Ok(None);
            }
            for (present, sets) in [(has_sps, &self.sequence), (has_pps, &self.pictures)] {
                if !present {
                    for set in sets {
                        bytes.extend_from_slice(&[0, 0, 0, 1]);
                        bytes.extend_from_slice(set);
                    }
                }
            }
            self.synchronized = true;
        }
        if bytes.len() + unit.bytes.len() > LIMIT {
            return Err(bad());
        }
        bytes.extend_from_slice(&unit.bytes);
        let submitted = Instant::now();
        let Some(picture) = self
            .decoder
            .decode(&bytes)
            .map_err(|_| invalid("H.264 decoding failed"))?
        else {
            return Ok(None);
        };
        let (width, height) = picture.dimensions();
        let mut pixels = vec![0; dimensions(width, height)?];
        picture.write_rgba8(&mut pixels);
        for pixel in pixels.as_chunks_mut::<4>().0 {
            pixel.swap(0, 2);
        }
        Ok(Some(Frame {
            width: width as u32,
            height: height as u32,
            bgra: pixels,
            // Count the received Annex B access unit, excluding cached parameters replayed locally.
            stats: self
                .meter
                .picture(submitted, unit.bytes.len(), submitted.elapsed()),
        }))
    }
}
