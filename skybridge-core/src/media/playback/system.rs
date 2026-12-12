//! The PipeWire client and its data callbacks run on one dedicated output thread.
//! The graph owns mixing. This stream accepts one interleaved Float32 plane only.
use super::{
    Mode,
    flow::Flow,
    graph::{Graph, Sink},
    wire::{Format, Stop},
};
use pipewire::{
    self as pw,
    properties::properties,
    spa,
    stream::{StreamFlags, StreamState},
};
use std::{
    cell::Cell,
    collections::VecDeque,
    rc::Rc,
    time::{Duration, Instant},
};

#[derive(Default)]
struct Callbacks {
    format: Cell<bool>,
    ready: Cell<bool>,
    lost: Cell<bool>,
    drained: Cell<bool>,
}

pub(super) struct Output {
    _listener: pw::stream::StreamListener<Rc<Callbacks>>,
    stream: pw::stream::StreamRc,
    graph: Graph,
    callbacks: Rc<Callbacks>,
    sink: Sink,
    format: Format,
    active: bool,
    draining: bool,
    pending: VecDeque<usize>,
    last_ticks: Option<u64>,
    last_advance: Instant,
}

impl Output {
    pub fn open(
        sink: Sink,
        format: Format,
        check: &dyn Fn() -> Result<(), Stop>,
    ) -> Result<Self, Stop> {
        format.require_output(Mode::System)?;
        check()?;
        let graph = Graph::open()?;
        graph.require(&sink)?;
        check()?;
        let stream = pw::stream::StreamRc::new(
            graph.core.clone(),
            "SkyBridge PCM",
            properties! {
                *pw::keys::MEDIA_TYPE => "Audio",
                *pw::keys::MEDIA_CATEGORY => "Playback",
                *pw::keys::MEDIA_ROLE => "Music",
                *pw::keys::TARGET_OBJECT => sink.serial.to_string(),
                "node.name"=>"SkyBridge.PCM",
                "node.dont-fallback"=>"true",
                "node.dont-reconnect"=>"true",
                "stream.dont-remix"=>"true",
                "resample.disable"=>"true",
                "node.rate"=>format!("1/{}",format.rate),
            },
        )
        .map_err(|_| Stop::UnsupportedOutput)?;
        let mut info = spa::param::audio::AudioInfoRaw::new();
        info.set_format(spa::param::audio::AudioFormat::F32LE);
        info.set_rate(format.rate);
        info.set_channels(u32::from(format.channels));
        let mut order = [0; spa::param::audio::MAX_CHANNELS];
        if format.channels == 1 {
            order[0] = spa::sys::SPA_AUDIO_CHANNEL_MONO;
        } else {
            order[0] = spa::sys::SPA_AUDIO_CHANNEL_FL;
            order[1] = spa::sys::SPA_AUDIO_CHANNEL_FR;
        }
        info.set_position(order);
        let callbacks = Rc::new(Callbacks::default());
        let listener = stream
            .add_local_listener_with_user_data(callbacks.clone())
            .param_changed(move |_, state, id, pod| {
                if id != spa::param::ParamType::Format.as_raw() {
                    return;
                }
                let mut actual = spa::param::audio::AudioInfoRaw::new();
                let exact = pod.is_some_and(|value| actual.parse(value).is_ok())
                    && actual.format() == spa::param::audio::AudioFormat::F32LE
                    && actual.rate() == format.rate
                    && actual.channels() == u32::from(format.channels)
                    && actual.position()[..usize::from(format.channels)]
                        == order[..usize::from(format.channels)];
                if !exact && (state.format.get() || pod.is_some()) {
                    state.lost.set(true);
                }
                state.format.set(exact);
            })
            .state_changed(|_, state, old, new| {
                if matches!(new, StreamState::Error(_) | StreamState::Unconnected)
                    || matches!((old, new), (StreamState::Streaming, StreamState::Paused))
                        && !state.drained.get()
                {
                    state.lost.set(true);
                }
            })
            .process(|_, state| state.ready.set(true))
            .drained(|_, state| state.drained.set(true))
            .register()
            .map_err(|_| Stop::UnsupportedOutput)?;
        let bytes = spa::pod::serialize::PodSerializer::serialize(
            std::io::Cursor::new(Vec::new()),
            &spa::pod::Value::Object(spa::pod::Object {
                type_: spa::utils::SpaTypes::ObjectParamFormat.as_raw(),
                id: spa::param::ParamType::EnumFormat.as_raw(),
                properties: info.into(),
            }),
        )
        .map_err(|_| Stop::UnsupportedOutput)?
        .0
        .into_inner();
        let pod = spa::pod::Pod::from_bytes(&bytes).ok_or(Stop::UnsupportedOutput)?;
        check()?;
        stream
            .connect(
                spa::utils::Direction::Output,
                None,
                StreamFlags::AUTOCONNECT | StreamFlags::MAP_BUFFERS | StreamFlags::DONT_RECONNECT,
                &mut [pod],
            )
            .map_err(|_| Stop::UnsupportedOutput)?;
        let owner = Self {
            _listener: listener,
            stream,
            graph,
            callbacks,
            sink,
            format,
            active: false,
            draining: false,
            pending: VecDeque::with_capacity(64),
            last_ticks: None,
            last_advance: Instant::now(),
        };
        let opened = Instant::now();
        loop {
            check()?;
            owner.graph.tick(5)?;
            if owner.callbacks.lost.get() {
                return Err(Stop::UnsupportedOutput);
            }
            owner.graph.require(&owner.sink)?;
            if owner.stream.state() == StreamState::Streaming
                && owner.callbacks.format.get()
                && owner
                    .graph
                    .linked(owner.stream.node_id(), &owner.sink, format.channels)?
            {
                break;
            }
            if opened.elapsed() >= Duration::from_secs(4) {
                return Err(Stop::Timeout);
            }
        }
        Ok(owner)
    }

    // The stream reports graph frames and queued buffer count. The Rust
    // binding does not set pw_buffer.size, so count the exact source extent
    // supplied in each queued plane. No application timer can grant credit.
    fn observe(&mut self, flow: &mut Flow) -> Result<(), Stop> {
        let position = self.stream.time().map_err(|_| Stop::OutputLost)?;
        let rate = position.rate();
        if rate.num == 0
            || rate.num.checked_mul(self.format.rate) != Some(rate.denom)
            || position.delay() < 0
            || self.last_ticks.is_some_and(|last| position.ticks() < last)
        {
            return Err(Stop::OutputLost);
        }
        if self.last_ticks.is_none_or(|last| position.ticks() > last) {
            self.last_ticks = Some(position.ticks());
            self.last_advance = Instant::now();
        }
        let queued = position.queued_buffers() as usize;
        if queued > self.pending.len() {
            return Err(Stop::OutputLost);
        }
        while self.pending.len() > queued {
            self.pending.pop_front();
        }
        let retained = self.pending.iter().sum::<usize>() as u64;
        let native = position
            .buffered()
            .checked_add(position.delay() as u64)
            .and_then(|frames| frames.checked_mul(self.format.frame_bytes() as u64))
            .ok_or(Stop::OutputLost)?;
        let retired = flow
            .submitted
            .saturating_sub(retained)
            .saturating_sub(native);
        if retired > flow.retired {
            flow.retire(retired)?;
        }
        Ok(())
    }
    pub fn tick(
        &mut self,
        flow: &mut Flow,
        check: &dyn Fn() -> Result<(), Stop>,
    ) -> Result<bool, Stop> {
        check()?;
        self.graph.tick(2)?;
        if self.callbacks.lost.get()
            || !self.callbacks.format.get()
            || !self
                .graph
                .linked(self.stream.node_id(), &self.sink, self.format.channels)?
        {
            return Err(Stop::OutputLost);
        }
        check()?;
        if !self.active {
            if !flow.ready() {
                return Ok(false);
            }
            if flow.verified && flow.received == 0 {
                return Ok(true);
            }
            // On PipeWire inactive links have no negotiated format. Keep the
            // selected links running but submit nothing before the prefill.
            self.callbacks.ready.set(false);
            self.active = true;
            self.last_advance = Instant::now();
            return Ok(false);
        }
        if self.last_advance.elapsed() > Duration::from_secs(3) {
            return Err(Stop::Timeout);
        }
        if self.callbacks.drained.get() {
            if !self.draining || !flow.verified || flow.submitted != flow.received {
                return Err(Stop::OutputLost);
            }
            check()?;
            flow.retire(flow.submitted)?;
            return Ok(true);
        }
        if self.draining || !self.callbacks.ready.replace(false) {
            return Ok(false);
        }
        if flow.submitted > 0 {
            self.observe(flow)?;
        }
        if flow.available() == 0 {
            if flow.verified {
                self.stream.flush(true).map_err(|_| Stop::OutputLost)?;
                self.draining = true;
                self.last_advance = Instant::now();
                return Ok(false);
            }
            return Err(Stop::OutputLost);
        }
        let Some(mut buffer) = self.stream.dequeue_buffer() else {
            return Ok(false);
        };
        let requested = usize::try_from(buffer.requested()).map_err(|_| Stop::OutputLost)?;
        let stride = self.format.frame_bytes();
        let [plane] = buffer.datas_mut() else {
            return Err(Stop::OutputLost);
        };
        if plane.as_raw().chunk.is_null() {
            return Err(Stop::OutputLost);
        }
        *plane.chunk_mut().size_mut() = 0;
        let samples = plane.data().ok_or(Stop::OutputLost)?;
        let capacity = samples.len() / stride;
        let frames = if requested == 0 {
            capacity
        } else {
            requested.min(capacity)
        };
        let n = (frames * stride).min(flow.available());
        if n == 0 || self.pending.len() >= 64 || (!flow.verified && n < frames * stride) {
            return Err(Stop::OutputLost);
        }
        check()?;
        flow.read_into(&mut samples[..n])?;
        check()?;
        let chunk = plane.chunk_mut();
        *chunk.offset_mut() = 0;
        *chunk.stride_mut() = stride as i32;
        *chunk.size_mut() = n as u32;
        drop(buffer);
        self.pending.push_back(n);
        if flow.verified && flow.submitted == flow.received {
            self.stream.flush(true).map_err(|_| Stop::OutputLost)?;
            self.draining = true;
            self.last_advance = Instant::now();
        }
        Ok(false)
    }
    pub fn close(self) -> Result<(), Stop> {
        self.stream.disconnect().map_err(|_| Stop::OutputLost)
    }
}
