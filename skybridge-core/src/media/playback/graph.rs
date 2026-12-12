//! Keep the selected server and sink incarnation. A display name and a
//! default-device lookup are both insufficient after an output change.
use super::wire::Stop;
use pipewire::{self as pw, types::ObjectType};
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    rc::Rc,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Sink {
    pub server: u32,
    pub node: u32,
    pub serial: u64,
    pub name: String,
    pub label: String,
}

#[derive(Default)]
struct Topology {
    server: Option<u32>,
    nodes: HashMap<u32, (u64, String, String)>,
    ports: HashMap<u32, (u32, String)>,
    links: HashMap<u32, (u32, u32, u32, u32)>,
    failed: bool,
}

impl Topology {
    fn add(&mut self, item: &pw::registry::GlobalObject<&pw::spa::utils::dict::DictRef>) {
        let Some(props) = item.props else { return };
        if self.nodes.len() + self.ports.len() + self.links.len() >= 4096 {
            self.failed = true;
            return;
        }
        let id = item.id;
        let number = |field: &str| props.get(field).and_then(|s| s.parse::<u32>().ok());
        match item.type_ {
            ObjectType::Node if props.get("media.class") == Some("Audio/Sink") => {
                if let (Some(serial), Some(name)) = (
                    props
                        .get("object.serial")
                        .and_then(|v| v.parse::<u64>().ok()),
                    props.get("node.name"),
                ) {
                    let label = props.get("node.description").unwrap_or(name);
                    if serial != 0
                        && [name, label].iter().all(|s| {
                            !s.trim().is_empty()
                                && s.len() <= 512
                                && !s.chars().any(char::is_control)
                        })
                    {
                        self.nodes
                            .insert(id, (serial, name.to_owned(), label.to_owned()));
                    }
                }
            }
            ObjectType::Port => {
                if let (Some(node), Some(channel)) = (number("node.id"), props.get("audio.channel"))
                    && channel.len() <= 16
                {
                    self.ports.insert(id, (node, channel.to_owned()));
                }
            }
            ObjectType::Link => {
                if let (Some(out), Some(source), Some(target), Some(input)) = (
                    number("link.output.node"),
                    number("link.output.port"),
                    number("link.input.port"),
                    number("link.input.node"),
                ) {
                    self.links.insert(id, (out, source, target, input));
                }
            }
            _ => {}
        }
    }
    fn remove(&mut self, id: u32) {
        self.nodes.remove(&id);
        self.ports.remove(&id);
        self.links.remove(&id);
    }
    fn contains(&self, sink: &Sink) -> bool {
        !self.failed
            && self.server == Some(sink.server)
            && self
                .nodes
                .get(&sink.node)
                .is_some_and(|(serial, name, _)| *serial == sink.serial && name == &sink.name)
    }
    fn linked(&self, source: u32, sink: &Sink, channels: u16) -> Result<bool, Stop> {
        if !self.contains(sink) {
            return Err(Stop::OutputLost);
        }
        let expected = if channels == 1 { 1 } else { 6 };
        let mut found = 0;
        for &(out, src, dst, input) in self.links.values().filter(|(node, ..)| *node == source) {
            if input != sink.node {
                return Err(Stop::OutputLost);
            }
            let (Some((src_id, a)), Some((dst_id, b))) =
                (self.ports.get(&src), self.ports.get(&dst))
            else {
                return Ok(false);
            };
            let bit = match a.as_str() {
                "MONO" => 1,
                "FL" => 2,
                "FR" => 4,
                _ => return Err(Stop::UnsupportedOutput),
            };
            if out != *src_id
                || input != *dst_id
                || a != b
                || found & bit != 0
                || bit & expected == 0
            {
                return Err(Stop::OutputLost);
            }
            found |= bit;
        }
        Ok(found == expected)
    }
}

pub(super) struct Graph {
    // Rust drops listeners before destroying their registry, core and main loop.
    _events: pw::registry::Listener,
    _health: pw::core::Listener,
    _registry: pw::registry::RegistryRc,
    pub core: pw::core::CoreRc,
    main: pw::main_loop::MainLoopRc,
    topology: Rc<RefCell<Topology>>,
}

impl Graph {
    pub fn open() -> Result<Self, Stop> {
        pw::init();
        let main = pw::main_loop::MainLoopRc::new(None).map_err(|_| Stop::UnsupportedOutput)?;
        let context =
            pw::context::ContextRc::new(&main, None).map_err(|_| Stop::UnsupportedOutput)?;
        let core = context
            .connect_rc(None)
            .map_err(|_| Stop::UnsupportedOutput)?;
        let registry = core
            .get_registry_rc()
            .map_err(|_| Stop::UnsupportedOutput)?;
        let topology = Rc::new(RefCell::new(Topology::default()));
        let added = topology.clone();
        let removed = topology.clone();
        let events = registry
            .add_listener_local()
            .global(move |item| added.borrow_mut().add(item))
            .global_remove(move |id| removed.borrow_mut().remove(id))
            .register();
        let sync = core.sync(0).map_err(|_| Stop::UnsupportedOutput)?;
        let complete = Rc::new(Cell::new(false));
        let server = topology.clone();
        let failed = topology.clone();
        let done = complete.clone();
        let health = core
            .add_listener_local()
            .info(move |info| server.borrow_mut().server = Some(info.cookie()))
            .error(move |_, _, _, _| failed.borrow_mut().failed = true)
            .done(move |id, seq| {
                if id == pw::core::PW_ID_CORE && seq == sync {
                    done.set(true)
                }
            })
            .register();
        let graph = Self {
            _events: events,
            _health: health,
            _registry: registry,
            core,
            main,
            topology,
        };
        let start = Instant::now();
        while !complete.get() {
            if start.elapsed() > Duration::from_secs(2) {
                return Err(Stop::Timeout);
            }
            graph.tick(10)?;
        }
        Ok(graph)
    }
    pub fn outputs(&self) -> Result<Vec<Sink>, Stop> {
        let top = self.topology.borrow();
        let server = top.server.ok_or(Stop::OutputLost)?;
        let mut sinks: Vec<_> = top
            .nodes
            .iter()
            .map(|(node, (serial, name, label))| Sink {
                server,
                node: *node,
                serial: *serial,
                name: name.clone(),
                label: label.clone(),
            })
            .collect();
        sinks.sort_by_key(|item| item.serial);
        Ok(sinks)
    }
    pub fn require(&self, sink: &Sink) -> Result<(), Stop> {
        if !self.topology.borrow().contains(sink) {
            return Err(Stop::OutputLost);
        }
        Ok(())
    }
    pub fn linked(&self, source: u32, sink: &Sink, channels: u16) -> Result<bool, Stop> {
        self.topology.borrow().linked(source, sink, channels)
    }
    pub fn tick(&self, ms: u64) -> Result<(), Stop> {
        if self
            .main
            .loop_()
            .iterate(pw::loop_::Timeout::Finite(Duration::from_millis(ms)))
            < 0
            || self.topology.borrow().failed
        {
            return Err(Stop::OutputLost);
        }
        Ok(())
    }
}
