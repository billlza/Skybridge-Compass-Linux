//! Finite, self-contained M4A. Retain the validated table extents and page
//! through them again for each pass. Never read a media packet as metadata.
use super::super::wire::Format;
use super::{Input, Invalid, MAX_METADATA, Result, format, require};

const MAX_PACKETS: u32 = 4_194_304;
const MAX_BYTES: u32 = 2_097_120;

#[derive(Clone, Copy)]
struct Atom {
    kind: [u8; 4],
    start: u64,
    end: u64,
}
impl Atom {
    fn len(self) -> u64 {
        self.end - self.start
    }
}

fn one(list: &[Atom], kind: &[u8; 4]) -> Result<Atom> {
    let mut matches = list.iter().filter(|item| &item.kind == kind);
    let first = *matches.next().ok_or(Invalid)?;
    require(matches.next().is_none())?;
    Ok(first)
}

fn word(bytes: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_be_bytes(
        bytes
            .get(at..at + 4)
            .ok_or(Invalid)?
            .try_into()
            .map_err(|_| Invalid)?,
    ))
}
fn wide(bytes: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from_be_bytes(
        bytes
            .get(at..at + 8)
            .ok_or(Invalid)?
            .try_into()
            .map_err(|_| Invalid)?,
    ))
}

struct Parser<'a, 'b> {
    input: &'a mut Input<'b>,
    boxes: usize,
    budget: u64,
}
impl Parser<'_, '_> {
    fn prefix<const N: usize>(&mut self, item: Atom) -> Result<[u8; N]> {
        require(N as u64 <= item.len())?;
        self.budget = self.budget.checked_sub(N as u64).ok_or(Invalid)?;
        self.input.array(item.start)
    }

    fn children(&mut self, item: Atom, skip: u64) -> Result<Vec<Atom>> {
        require(skip <= item.len())?;
        let mut items = Vec::new();
        let mut span = Atom {
            start: item.start + skip,
            ..item
        };
        while span.len() != 0 {
            self.boxes += 1;
            require(self.boxes <= 4096)?;
            let header = self.prefix::<8>(span)?;
            let (length, offset) = match word(&header, 0)? {
                0 => (span.len(), 8),
                1 => (
                    u64::from_be_bytes(self.prefix::<8>(Atom {
                        start: span.start + 8,
                        ..span
                    })?),
                    16,
                ),
                n => (u64::from(n), 8),
            };
            require(length >= offset && length <= span.len())?;
            items.push(Atom {
                kind: header[4..].try_into().map_err(|_| Invalid)?,
                start: span.start + offset,
                end: span.start + length,
            });
            span.start += length;
        }
        Ok(items)
    }

    fn table(&mut self, item: Atom, stride: u64) -> Result<Table> {
        let head = self.prefix::<8>(item)?;
        let count = word(&head, 4)?;
        require(
            word(&head, 0)? == 0
                && (1..=MAX_PACKETS).contains(&count)
                && item.len() == 8 + u64::from(count) * stride,
        )?;
        Ok(Table {
            start: item.start + 8,
            count,
            stride,
        })
    }
}

#[derive(Clone, Copy)]
struct Table {
    start: u64,
    count: u32,
    stride: u64,
}
impl Table {
    fn page(self) -> Page {
        Page {
            table: self,
            at: 0,
            offset: 0,
            bytes: Vec::new(),
        }
    }
    fn len(self) -> u64 {
        u64::from(self.count) * self.stride
    }
}
struct Page {
    table: Table,
    at: u32,
    offset: usize,
    bytes: Vec<u8>,
}
impl Page {
    fn next(&mut self, input: &mut Input<'_>) -> Result<&[u8]> {
        let stride = self.table.stride as usize;
        require(self.at < self.table.count)?;
        if self.offset == self.bytes.len() {
            let rows = (self.table.count - self.at) as usize;
            self.bytes
                .resize(rows.min(super::PAGE / stride) * stride, 0);
            input.read(
                self.table.start + u64::from(self.at) * self.table.stride,
                &mut self.bytes,
            )?;
            self.offset = 0;
        }
        self.offset += stride;
        self.at += 1;
        Ok(&self.bytes[self.offset - stride..self.offset])
    }
    fn exhausted(&self) -> bool {
        self.at == self.table.count
    }
}

#[repr(C)]
pub(super) struct Description {
    pub configuration: [u8; 24],
    pub frames: u64,
    pub packets: u64,
}
pub(super) struct Metadata {
    pub description: Description,
    pub format: Format,
    pub max_frames: u32,
    pub encoded: u64,
    max_bytes: u32,
    fixed: u32,
    sizes: Option<Table>,
    timing: Table,
    offsets: Table,
    runs: Table,
    data: Vec<Atom>,
}

fn layout(payload: &[u8], channels: u8) -> Result<()> {
    let channels = u32::from(channels);
    require(
        word(payload, 0)? == 0
            && word(payload, 4)? == ((99 + channels) << 16) + channels
            && word(payload, 8)? == 0
            && word(payload, 12)? == 0,
    )
}

pub(super) fn inspect(input: &mut Input<'_>) -> Result<Metadata> {
    require(input.len <= 2 * 1024 * 1024 * 1024)?;
    let file = Atom {
        kind: *b"file",
        start: 0,
        end: input.len,
    };
    let mut p = Parser {
        input,
        boxes: 0,
        budget: MAX_METADATA,
    };
    let top = p.children(file, 0)?;
    require(!top.iter().any(|b| &b.kind == b"moof"))?;
    let ftyp = one(&top, b"ftyp")?;
    require(ftyp.len() >= 8 && ftyp.len().is_multiple_of(4))?;
    let moov = one(&top, b"moov")?;
    require(moov.len() <= MAX_METADATA)?;
    let movie = p.children(moov, 0)?;
    require(!movie.iter().any(|b| &b.kind == b"mvex"))?;
    let track = p.children(one(&movie, b"trak")?, 0)?;
    require(!track.iter().any(|b| &b.kind == b"edts"))?;
    let flags = u32::from_be_bytes(p.prefix(one(&track, b"tkhd")?)?);
    require(flags >> 24 <= 1 && flags & 1 == 1)?;
    let media = p.children(one(&track, b"mdia")?, 0)?;
    let handler = p.prefix::<12>(one(&media, b"hdlr")?)?;
    require(word(&handler, 0)? == 0 && &handler[8..] == b"soun")?;
    let mdhd = one(&media, b"mdhd")?;
    let (rate, duration) = match u32::from_be_bytes(p.prefix(mdhd)?) {
        0 => {
            let d = p.prefix::<24>(mdhd)?;
            (word(&d, 12)?, u64::from(word(&d, 16)?))
        }
        0x01000000 => {
            let d = p.prefix::<36>(mdhd)?;
            (word(&d, 20)?, wide(&d, 24)?)
        }
        _ => return Err(Invalid),
    };
    require(rate > 0 && duration > 0 && duration <= u64::from(rate) * super::SECONDS)?;
    let info = p.children(one(&media, b"minf")?, 0)?;
    let links = p.children(one(&info, b"dinf")?, 0)?;
    let dref = one(&links, b"dref")?;
    require(u64::from_be_bytes(p.prefix(dref)?) == 1)?;
    let urls = p.children(dref, 8)?;
    let url = one(&urls, b"url ")?;
    require(urls.len() == 1 && url.len() == 4 && u32::from_be_bytes(p.prefix(url)?) == 1)?;
    let table = p.children(one(&info, b"stbl")?, 0)?;
    require(!table.iter().any(|b| {
        matches!(
            &b.kind,
            b"ctts" | b"cslg" | b"stz2" | b"senc" | b"saiz" | b"saio" | b"sbgp" | b"sgpd"
        )
    }))?;
    let stsd = one(&table, b"stsd")?;
    require(u64::from_be_bytes(p.prefix(stsd)?) == 1)?;
    let entries = p.children(stsd, 8)?;
    require(entries.len() == 1)?;
    let entry = one(&entries, b"alac")?;
    let audio = p.prefix::<28>(entry)?;
    require(audio[..10] == [0, 0, 0, 0, 0, 0, 0, 1, 0, 0])?;
    let extensions = p.children(entry, 28)?;
    require(!extensions.iter().any(|b| &b.kind == b"sinf"))?;
    let config = one(&extensions, b"alac")?;
    require(matches!(config.len(), 28 | 52))?;
    let cookie = p.prefix::<28>(config)?;
    let bits = cookie[9];
    let channels = cookie[13];
    let max_frames = word(&cookie, 4)?;
    let max_bytes = word(&cookie, 16)?;
    require(
        word(&cookie, 0)? == 0
            && cookie[8] == 0
            && matches!(bits, 16 | 20 | 24 | 32)
            && matches!(channels, 1 | 2)
            && (1..=65536).contains(&max_frames)
            && max_bytes <= MAX_BYTES
            && word(&cookie, 24)? == rate,
    )?;
    let mut channel = extensions.iter().filter(|b| &b.kind == b"chan");
    if config.len() == 52 {
        require(channel.next().is_none())?;
        let extra = p.prefix::<52>(config)?;
        require(word(&extra, 28)? == 24 && &extra[32..36] == b"chan")?;
        layout(&extra[36..], channels)?;
    } else if let Some(b) = channel.next() {
        require(channel.next().is_none() && b.len() == 16)?;
        layout(&p.prefix::<16>(*b)?, channels)?;
    }
    let format = format(
        rate,
        u16::from(channels),
        bits,
        if channels == 1 { 4 } else { 3 },
    )?;
    let timing = p.table(one(&table, b"stts")?, 8)?;
    let stsz = one(&table, b"stsz")?;
    let header = p.prefix::<12>(stsz)?;
    let fixed = word(&header, 4)?;
    let count = word(&header, 8)?;
    require(word(&header, 0)? == 0 && (1..=MAX_PACKETS).contains(&count) && fixed <= MAX_BYTES)?;
    let sizes = (fixed == 0).then_some(Table {
        start: stsz.start + 12,
        count,
        stride: 4,
    });
    let size_bytes = sizes.map_or(0, Table::len);
    require(stsz.len() == 12 + size_bytes)?;
    let mut offsets = table
        .iter()
        .filter(|b| matches!(&b.kind, b"stco" | b"co64"));
    let offset_atom = *offsets.next().ok_or(Invalid)?;
    require(offsets.next().is_none())?;
    let offsets = p.table(
        offset_atom,
        if &offset_atom.kind == b"co64" { 8 } else { 4 },
    )?;
    let runs = p.table(one(&table, b"stsc")?, 12)?;
    require(
        offsets.count <= count
            && runs.count <= offsets.count
            && timing.len() + size_bytes + offsets.len() + runs.len() <= p.budget,
    )?;
    let data: Vec<_> = top
        .into_iter()
        .filter(|b| &b.kind == b"mdat" && b.len() > 0)
        .collect();
    require(!data.is_empty())?;
    let description = Description {
        configuration: cookie[4..].try_into().map_err(|_| Invalid)?,
        frames: duration,
        packets: u64::from(count),
    };
    let mut metadata = Metadata {
        description,
        format,
        max_frames,
        max_bytes,
        fixed,
        sizes,
        timing,
        offsets,
        runs,
        data,
        encoded: 0,
    };
    let mut cursor = Cursor::new(&metadata);
    let mut encoded = 0;
    while let Some(packet) = cursor.next(input)? {
        encoded += u64::from(packet.bytes);
    }
    metadata.encoded = encoded;
    Ok(metadata)
}

pub(super) struct Packet {
    pub index: u64,
    pub first: u64,
    pub frames: u32,
    pub offset: u64,
    pub bytes: u32,
}

pub(super) struct Cursor<'a> {
    meta: &'a Metadata,
    sizes: Option<Page>,
    timing: Page,
    offsets: Page,
    runs: Page,
    next_run: Option<(u32, u32)>,
    packets_per_chunk: u32,
    in_chunk: u32,
    in_timing: u32,
    frames: u32,
    packet: u64,
    frame: u64,
    offset: u64,
}

impl<'a> Cursor<'a> {
    pub(super) fn new(meta: &'a Metadata) -> Self {
        Self {
            meta,
            sizes: meta.sizes.map(Table::page),
            timing: meta.timing.page(),
            offsets: meta.offsets.page(),
            runs: meta.runs.page(),
            next_run: None,
            packets_per_chunk: 0,
            in_chunk: 0,
            in_timing: 0,
            frames: 0,
            packet: 0,
            frame: 0,
            offset: 0,
        }
    }
    fn run(&mut self, input: &mut Input<'_>, previous: u32) -> Result<(u32, u32)> {
        let row = self.runs.next(input)?;
        let first = word(row, 0)?;
        let packets = word(row, 4)?;
        require(
            first > previous
                && first <= self.meta.offsets.count
                && packets > 0
                && u64::from(packets) <= self.meta.description.packets
                && word(row, 8)? == 1,
        )?;
        Ok((first, packets))
    }
    pub(super) fn next(&mut self, input: &mut Input<'_>) -> Result<Option<Packet>> {
        input.check()?;
        let left = self.meta.description.packets - self.packet;
        if left == 0 {
            require(
                self.frame == self.meta.description.frames
                    && self.in_timing == 0
                    && self.in_chunk == 0
                    && self.timing.exhausted()
                    && self.offsets.exhausted()
                    && self.runs.exhausted()
                    && self.next_run.is_none(),
            )?;
            return Ok(None);
        }
        if self.in_timing == 0 {
            let row = self.timing.next(input)?;
            self.in_timing = word(row, 0)?;
            self.frames = word(row, 4)?;
            require(
                self.in_timing > 0
                    && u64::from(self.in_timing) <= left
                    && (1..=self.meta.max_frames).contains(&self.frames),
            )?;
        }
        if self.in_chunk == 0 {
            let chunk = self.offsets.at + 1;
            if chunk == 1 {
                self.next_run = Some(self.run(input, 0)?);
            }
            if let Some((first, packets)) = self.next_run
                && first == chunk
            {
                self.packets_per_chunk = packets;
                self.next_run = if self.runs.exhausted() {
                    None
                } else {
                    Some(self.run(input, first)?)
                };
            }
            self.in_chunk = self.packets_per_chunk;
            require(self.in_chunk > 0 && u64::from(self.in_chunk) <= left)?;
            let row = self.offsets.next(input)?;
            self.offset = if row.len() == 8 {
                wide(row, 0)?
            } else {
                u64::from(word(row, 0)?)
            };
        }
        let bytes = match &mut self.sizes {
            Some(page) => word(page.next(input)?, 0)?,
            None => self.meta.fixed,
        };
        let data = &self.meta.data;
        let after = data.partition_point(|b| b.start <= self.offset);
        require(
            bytes > 0
                && bytes <= MAX_BYTES
                && (self.meta.max_bytes == 0 || bytes <= self.meta.max_bytes)
                && u64::from(self.frames) <= self.meta.description.frames - self.frame
                && after != 0
                && self
                    .offset
                    .checked_add(u64::from(bytes))
                    .is_some_and(|end| end <= data[after - 1].end),
        )?;
        let packet = Packet {
            index: self.packet,
            first: self.frame,
            frames: self.frames,
            offset: self.offset,
            bytes,
        };
        self.packet += 1;
        self.frame += u64::from(self.frames);
        self.offset += u64::from(bytes);
        self.in_timing -= 1;
        self.in_chunk -= 1;
        Ok(Some(packet))
    }
}
