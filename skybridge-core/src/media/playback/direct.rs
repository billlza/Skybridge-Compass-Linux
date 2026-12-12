//! A selected ALSA hardware endpoint. No plug, default, mixer, recovery,
//! resampling or channel-order substitution is allowed for strict capture.
use super::{
    Mode,
    flow::Flow,
    wire::{Encoding, Format, Stop},
};
use alsa::{
    Direction, ValueOr,
    pcm::{Access, Format as AlsaFormat, HwParams, PCM, State},
};
use std::{
    fs,
    os::unix::fs::MetadataExt,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Device {
    card: u32,
    device: u32,
    index_node: u64,
    name: String,
    pub label: String,
}

fn ids(name: &str) -> Option<(u32, u32)> {
    let (card, device) = name
        .strip_prefix("pcmC")?
        .strip_suffix('p')?
        .split_once('D')?;
    let card = card.parse::<u32>().ok()?;
    let device = device.parse::<u32>().ok()?;
    if card > i32::MAX as u32 || name != format!("pcmC{card}D{device}p") {
        return None;
    }
    Some((card, device))
}

impl Device {
    #[cfg(test)]
    pub(super) fn removed() -> Self {
        Self {
            card: u32::MAX,
            device: u32::MAX,
            index_node: 0,
            name: String::new(),
            label: "Removed ALSA endpoint".into(),
        }
    }
    fn current(card: u32, device: u32) -> Result<Self, Stop> {
        let info = fs::metadata(format!("/sys/class/sound/pcmC{card}D{device}p"))
            .map_err(|_| Stop::OutputLost)?;
        let id = fs::read_to_string(format!("/sys/class/sound/card{card}/id"))
            .map_err(|_| Stop::OutputLost)?;
        let id = id.trim();
        if id.is_empty() || id.len() > 128 || id.chars().any(char::is_control) {
            return Err(Stop::OutputLost);
        }
        let name = format!("hw:{card},{device}");
        Ok(Self {
            card,
            device,
            index_node: info.ino(),
            label: format!("{id} · {name}"),
            name,
        })
    }
    pub fn list() -> Result<Vec<Device>, Stop> {
        let entries = match fs::read_dir("/sys/class/sound") {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => return Err(Stop::OutputLost),
        };
        let mut devices = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|_| Stop::OutputLost)?;
            if let Some((card, device)) = entry.file_name().to_str().and_then(ids) {
                devices.push(Self::current(card, device)?);
            }
        }
        devices.sort_by_key(|device| (device.card, device.device));
        Ok(devices)
    }
    fn require(&self) -> Result<(), Stop> {
        if Self::current(self.card, self.device)? != *self {
            return Err(Stop::OutputLost);
        }
        Ok(())
    }
}

fn representation(encoding: Encoding) -> Result<AlsaFormat, Stop> {
    match encoding {
        Encoding::U8 => Ok(AlsaFormat::U8),
        Encoding::S16 => Ok(AlsaFormat::S16LE),
        Encoding::S24 => Ok(AlsaFormat::S243LE),
        Encoding::S32 => Ok(AlsaFormat::S32LE),
        Encoding::F32 => Ok(AlsaFormat::FloatLE),
        Encoding::F64 => Ok(AlsaFormat::Float64LE),
        Encoding::S64 => Err(Stop::UnsupportedOutput),
    }
}

pub(super) struct Output {
    pcm: PCM,
    capacity: usize,
    packet: Zeroizing<Vec<u8>>,
    running: bool,
    draining: bool,
    progress: Instant,
    drained: bool,
    pub minimum: usize,
}
impl Output {
    pub fn open(
        device: &Device,
        format: Format,
        check: &dyn Fn() -> Result<(), Stop>,
    ) -> Result<Self, Stop> {
        format.require_output(Mode::Direct)?;
        let rep = representation(format.encoding)?;
        device.require()?;
        check()?;
        let pcm = PCM::new(&device.name, Direction::Playback, true)
            .map_err(|_| Stop::UnsupportedOutput)?;
        let info = pcm.info().map_err(|_| Stop::OutputLost)?;
        if info.get_card() != device.card as i32 || info.get_device() != device.device {
            return Err(Stop::OutputLost);
        }
        device.require()?;
        check()?;
        let configure = || -> alsa::Result<_> {
            let hw = HwParams::any(&pcm)?;
            hw.set_rate_resample(false)?;
            hw.set_access(Access::RWInterleaved)?;
            hw.set_channels(u32::from(format.channels))?;
            hw.set_format(rep)?;
            hw.set_rate(format.rate, ValueOr::Nearest)?;
            hw.set_period_time_near(10_000, ValueOr::Nearest)?;
            hw.set_buffer_time_near(100_000, ValueOr::Nearest)?;
            pcm.hw_params(&hw)?;
            let actual = pcm.hw_params_current()?;
            let sw = pcm.sw_params_current()?;
            sw.set_start_threshold(sw.get_boundary()?)?;
            sw.set_avail_min(1)?;
            pcm.sw_params(&sw)?;
            Ok((
                actual.get_rate()?,
                actual.get_format()?,
                actual.get_access()?,
                actual.get_channels()?,
                actual.get_rate_resample()?,
                actual.get_period_size()?,
                actual.get_buffer_size()?,
            ))
        };
        let (rate, encoding, access, channels, convert, period, capacity) =
            configure().map_err(|_| Stop::UnsupportedOutput)?;
        if rate != format.rate
            || encoding != rep
            || access != Access::RWInterleaved
            || channels != u32::from(format.channels)
            || convert
            || period <= 0
            || capacity < period
            || capacity > i64::from(rate)
            || capacity as usize > super::wire::MAX_WINDOW / format.frame_bytes()
        {
            return Err(Stop::UnsupportedOutput);
        }
        if format.mask != Some(0) {
            let order = pcm
                .get_chmap()
                .map_err(|_| Stop::UnsupportedOutput)?
                .to_string();
            if !matches!(
                (format.channels, order.as_str()),
                (1, "MONO" | "FC") | (2, "FL FR")
            ) {
                return Err(Stop::UnsupportedOutput);
            }
        }
        check()?;
        pcm.prepare().map_err(|_| Stop::OutputLost)?;
        let capacity = capacity as usize;
        let packet = Zeroizing::new(vec![0; capacity * format.frame_bytes()]);
        Ok(Self {
            pcm,
            capacity,
            packet,
            running: false,
            draining: false,
            progress: Instant::now(),
            drained: false,
            minimum: period as usize,
        })
    }

    pub fn tick(
        &mut self,
        flow: &mut Flow,
        check: &dyn Fn() -> Result<(), Stop>,
    ) -> Result<bool, Stop> {
        check()?;
        if !flow.ready() {
            std::thread::sleep(Duration::from_millis(2));
            return Ok(false);
        }
        if flow.verified && flow.received == 0 {
            return Ok(true);
        }
        if self.running && self.progress.elapsed() > Duration::from_secs(3) {
            return Err(Stop::Timeout);
        }
        if self.draining {
            match self.pcm.state() {
                State::Setup => {
                    flow.retire(flow.submitted)?;
                    self.drained = true;
                    return Ok(true);
                }
                State::Draining => {
                    std::thread::sleep(Duration::from_millis(2));
                    return Ok(false);
                }
                _ => return Err(Stop::OutputLost),
            }
        }
        let (free, delay) = self.pcm.avail_delay().map_err(|_| Stop::OutputLost)?;
        let stride = flow.format.frame_bytes();
        if free < 0
            || free as usize > self.capacity
            || delay < 0
            || delay > i64::from(flow.format.rate)
        {
            return Err(Stop::OutputLost);
        }
        let retired = flow.submitted.saturating_sub(delay as u64 * stride as u64);
        if self.running && retired > flow.retired {
            flow.retire(retired)?;
            self.progress = Instant::now();
        }
        let frames = (free as usize).min(flow.available() / stride);
        if frames > 0 {
            if self.running && self.pcm.state() != State::Running {
                return Err(Stop::OutputLost);
            }
            check()?;
            let packet = &mut self.packet[..frames * stride];
            flow.read_into(packet)?;
            check()?;
            let written = self
                .pcm
                .io_bytes()
                .writei(packet)
                .map_err(|_| Stop::OutputLost)?;
            if written != frames {
                return Err(Stop::OutputLost);
            }
            if !self.running {
                check()?;
                self.pcm.start().map_err(|_| Stop::OutputLost)?;
                self.running = true;
                self.progress = Instant::now();
            }
        } else {
            std::thread::sleep(Duration::from_millis(2));
        }
        if flow.verified && flow.submitted == flow.received {
            check()?;
            match self.pcm.drain() {
                Ok(()) => {
                    flow.retire(flow.submitted)?;
                    self.drained = true;
                    return Ok(true);
                }
                Err(error) if error.errno() == libc::EAGAIN => {
                    self.draining = true;
                    self.progress = Instant::now();
                }
                Err(_) => return Err(Stop::OutputLost),
            }
        }
        Ok(false)
    }
    pub fn close(self) -> Result<(), Stop> {
        if !self.drained {
            self.pcm.drop().map_err(|_| Stop::OutputLost)?;
        }
        drop(self.pcm);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn direct_output_uses_only_exact_hardware_and_interleaved_representations() {
        assert_eq!(ids("pcmC10D2p"), Some((10, 2)));
        for name in [
            "pcmC0D0c",
            "pcmC0D0p/other",
            "pcmC01D2p",
            "hw:0,0",
            "default",
            "dmix",
            "pulse",
        ] {
            assert_eq!(ids(name), None);
        }
        assert_eq!(representation(Encoding::S24), Ok(AlsaFormat::S243LE));
        assert_eq!(representation(Encoding::S32), Ok(AlsaFormat::S32LE));
        assert_eq!(representation(Encoding::S64), Err(Stop::UnsupportedOutput));
    }
}
