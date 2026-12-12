//! Native FLAC STREAMINFO and channel metadata. Unknown duration remains
//! representable until admission to the finite-file playback path.
use super::super::wire::Format;
use super::{Input, Invalid, Result, format, require};

#[repr(C)]
pub(super) struct Description {
    pub rate: u32,
    pub channels: u32,
    pub bits: u32,
    pub min_block: u32,
    pub max_block: u32,
    pub min_frame: u32,
    pub max_frame: u32,
    pub frames: u64,
    pub start: u64,
    pub md5: [u8; 16],
}

pub(super) struct Metadata {
    pub description: Description,
    pub format: Format,
    #[cfg(test)]
    pub explicit_mask: bool,
}

fn u24(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]])
}

fn length(cursor: &mut &[u8]) -> Result<usize> {
    let (word, rest) = cursor.split_first_chunk::<4>().ok_or(Invalid)?;
    *cursor = rest;
    Ok(u32::from_le_bytes(*word) as usize)
}

fn text<'a>(cursor: &mut &'a [u8]) -> Result<&'a str> {
    let n = length(cursor)?;
    std::str::from_utf8(cursor.split_off(..n).ok_or(Invalid)?).map_err(|_| Invalid)
}

fn channel_mask(mut bytes: &[u8]) -> Result<Option<u32>> {
    let _vendor = text(&mut bytes)?;
    let count = length(&mut bytes)?;
    require(count <= 4096)?;
    let mut mask = None;
    for _ in 0..count {
        let (name, value) = text(&mut bytes)?.split_once('=').ok_or(Invalid)?;
        require(!name.is_empty() && name.bytes().all(|c| (32..=126).contains(&c)))?;
        if name.eq_ignore_ascii_case("WAVEFORMATEXTENSIBLE_CHANNEL_MASK") {
            let hex = value
                .strip_prefix("0x")
                .or_else(|| value.strip_prefix("0X"))
                .ok_or(Invalid)?;
            require(
                mask.is_none() && !hex.is_empty() && hex.bytes().all(|c| c.is_ascii_hexdigit()),
            )?;
            mask = Some(u32::from_str_radix(hex, 16).map_err(|_| Invalid)?);
        }
    }
    require(bytes.is_empty())?;
    Ok(mask)
}

pub(super) fn inspect(input: &mut Input<'_>) -> Result<Metadata> {
    require(&input.array::<4>(0)? == b"fLaC")?;
    let mut offset = 4_u64;
    let mut info = None;
    let mut comment = false;
    let mut explicit = None;
    let mut blocks = 0;
    loop {
        blocks += 1;
        require(blocks <= 4096 && offset <= super::MAX_METADATA - 4)?;
        let header = input.array::<4>(offset)?;
        let kind = header[0] & 127;
        let len = u64::from(u24(&header[1..]));
        offset += 4;
        require(
            (blocks != 1 || kind == 0)
                && kind != 127
                && len <= super::MAX_METADATA - offset
                && len <= input.len - offset,
        )?;
        match kind {
            0 => {
                require(info.is_none() && len == 34)?;
                info = Some(input.array::<34>(offset)?);
            }
            4 => {
                require(!comment && len <= 1_048_576)?;
                let mut bytes = zeroize::Zeroizing::new(vec![0; len as usize]);
                input.read(offset, &mut bytes)?;
                explicit = channel_mask(&bytes)?;
                comment = true;
            }
            _ => {} // Skip unneeded blocks, including artwork, without fetching them.
        }
        offset += len;
        if header[0] & 128 != 0 {
            break;
        }
    }
    let info = info.ok_or(Invalid)?;
    let rate = u24(&info[10..]) >> 4;
    let channels = u32::from(1 + ((info[12] >> 1) & 7));
    let bits = (((info[12] & 1) << 4) | (info[13] >> 4)) + 1;
    let description = Description {
        rate,
        channels,
        bits: u32::from(bits),
        min_block: u32::from(u16::from_be_bytes([info[0], info[1]])),
        max_block: u32::from(u16::from_be_bytes([info[2], info[3]])),
        min_frame: u24(&info[4..]),
        max_frame: u24(&info[7..]),
        frames: (u64::from(info[13] & 15) << 32)
            | u64::from(u32::from_be_bytes(
                info[14..18].try_into().map_err(|_| Invalid)?,
            )),
        start: offset,
        md5: info[18..].try_into().map_err(|_| Invalid)?,
    };
    require(
        offset < input.len
            && description.min_block >= 16
            && description.max_block >= description.min_block
            && (description.max_frame == 0 || description.min_frame <= description.max_frame),
    )?;
    let defaults = [4, 3, 7, 0x33, 0x37, 0x3f, 0x70f, 0x63f];
    let mask = explicit.unwrap_or(defaults[channels as usize - 1]);
    let format = format(rate, channels as u16, bits, mask)?;
    Ok(Metadata {
        description,
        format,
        #[cfg(test)]
        explicit_mask: explicit.is_some(),
    })
}
