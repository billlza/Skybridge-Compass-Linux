use super::{endpoint::Endpoint, wire::Response};
use crate::invalid;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{collections::BTreeMap, io};

pub(super) struct Track {
    pub control: Endpoint,
    pub play: Endpoint,
    pub payload: u8,
    pub mode: u8,
    pub parameters: Vec<Vec<u8>>,
}
fn malformed() -> io::Error {
    invalid("Invalid camera SDP or unavailable H.264 video track")
}
#[derive(Default)]
struct Section<'a> {
    video: bool,
    formats: Vec<u8>,
    rtp: BTreeMap<u8, &'a str>,
    fmtp: BTreeMap<u8, &'a str>,
    control: Option<&'a str>,
    direction: Option<&'a str>,
    attributes: usize,
}
fn payload(value: &str) -> io::Result<u8> {
    if !value.bytes().all(|v| v.is_ascii_digit()) {
        return Err(malformed());
    }
    value
        .parse::<u8>()
        .ok()
        .filter(|&v| v <= 127)
        .ok_or_else(malformed)
}
impl<'a> Section<'a> {
    fn media(value: &str) -> io::Result<Self> {
        let mut fields = value.split_ascii_whitespace();
        let kind = fields.next().ok_or_else(malformed)?;
        let port = fields
            .next()
            .and_then(|s| s.split('/').next())
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(malformed)?;
        let proto = fields.next().ok_or_else(malformed)?;
        let mut section = Self::default();
        if kind == "video" && port != 0 && matches!(proto, "RTP/AVP" | "RTP/AVP/TCP") {
            section.video = true;
            for v in fields {
                let pt = payload(v)?;
                if section.formats.contains(&pt) {
                    return Err(malformed());
                }
                section.formats.push(pt);
            }
            if section.formats.is_empty() {
                return Err(malformed());
            }
        }
        Ok(section)
    }
    fn attribute(&mut self, value: &'a str) -> io::Result<()> {
        self.attributes += 1;
        if self.attributes > 512 {
            return Err(malformed());
        }
        if let Some(uri) = value.strip_prefix("control:") {
            if uri.is_empty() || self.control.replace(uri).is_some() {
                return Err(malformed());
            }
        } else if matches!(value, "sendonly" | "recvonly" | "sendrecv" | "inactive") {
            if self.direction.replace(value).is_some() {
                return Err(malformed());
            }
        } else if self.video {
            for (prefix, values) in [("rtpmap:", &mut self.rtp), ("fmtp:", &mut self.fmtp)] {
                if let Some(rest) = value.strip_prefix(prefix) {
                    let (id, v) = rest.split_once([' ', '\t']).ok_or_else(malformed)?;
                    let pt = payload(id)?;
                    if v.trim().is_empty()
                        || !self.formats.contains(&pt)
                        || values.insert(pt, v.trim()).is_some()
                    {
                        return Err(malformed());
                    }
                }
            }
        }
        Ok(())
    }
}

fn parameters(fmtp: &str) -> io::Result<(u8, Vec<Vec<u8>>)> {
    let mut fields = BTreeMap::new();
    for item in fmtp.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let (k, v) = item.split_once('=').ok_or_else(malformed)?;
        if fields.insert(k.to_ascii_lowercase(), v.trim()).is_some() {
            return Err(malformed());
        }
    }
    let mode = match fields.get("packetization-mode").copied() {
        None | Some("0") => 0,
        Some("1") => 1,
        _ => return Err(malformed()),
    };
    let mut sets = vec![];
    if let Some(value) = fields.get("sprop-parameter-sets") {
        for raw in value.split(',') {
            let nal = STANDARD.decode(raw.trim()).map_err(|_| malformed())?;
            if sets.len() >= 32
                || nal.len() < 2
                || nal.len() > 65536
                || nal[0] & 0x80 != 0
                || !matches!(nal[0] & 0x1f, 7 | 8)
            {
                return Err(malformed());
            }
            sets.push(nal);
        }
    }
    Ok((mode, sets))
}
impl Track {
    pub fn from_response(origin: &Endpoint, reply: &Response) -> io::Result<Self> {
        if !reply
            .required("content-type")?
            .split(';')
            .next()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("application/sdp"))
        {
            return Err(malformed());
        }
        let base = match reply
            .one("content-base")?
            .or(reply.one("content-location")?)
        {
            Some(raw) => origin.resolve(raw)?,
            None => origin.clone(),
        };
        let sdp = std::str::from_utf8(&reply.body).map_err(|_| malformed())?;
        let mut main = Section::default();
        let mut sections = Vec::new();
        for (idx, line) in sdp.lines().enumerate() {
            if idx >= 2048
                || line.len() > 4096
                || line.len() < 3
                || !line.bytes().all(|b| b == 9 || (32..=126).contains(&b))
                || line.as_bytes()[1] != b'='
            {
                return Err(malformed());
            }
            if let Some(value) = line.strip_prefix("m=") {
                if sections.len() >= 32 {
                    return Err(malformed());
                }
                sections.push(Section::media(value)?);
            } else if let Some(value) = line.strip_prefix("a=") {
                sections.last_mut().unwrap_or(&mut main).attribute(value)?;
            }
        }
        let play = match main.control {
            None | Some("*") => base.clone(),
            Some(url) => base.resolve(url)?,
        };
        for section in sections {
            if !section.video
                || matches!(
                    section.direction.or(main.direction),
                    Some("inactive" | "recvonly")
                )
            {
                continue;
            }
            for payload in section.formats {
                if !section
                    .rtp
                    .get(&payload)
                    .is_some_and(|name| name.eq_ignore_ascii_case("H264/90000"))
                {
                    continue;
                }
                let control = base.resolve(
                    section
                        .control
                        .filter(|s| *s != "*")
                        .ok_or_else(malformed)?,
                )?;
                let (mode, parameters) =
                    parameters(section.fmtp.get(&payload).copied().unwrap_or(""))?;
                return Ok(Self {
                    control,
                    play,
                    payload,
                    mode,
                    parameters,
                });
            }
        }
        Err(malformed())
    }
}
