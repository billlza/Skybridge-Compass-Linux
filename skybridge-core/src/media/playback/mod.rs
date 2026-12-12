//! User-approved playback from an exact authenticated MAIN connection.
//! This is separate from remote-desktop audio and never opens an input device.
mod channel;
mod host;
mod lossless;
mod membership;
mod progress;
#[cfg(test)]
pub(crate) mod tests;
mod worker;
pub(crate) use channel::Channel;
pub use host::{ControlError, Observation, PlaybackHost, Prompt, Status};
mod direct;
mod flow;
mod graph;
mod system;
mod wave;
mod wire;

/// The sender must explicitly select the mode supported by the chosen output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Hardware access with no application mixer or fallback.
    Direct,
    /// An explicit stream on the selected system audio sink.
    System,
}

use flow::Flow;
use wire::{Format, Stop};

#[derive(Clone, Debug, PartialEq, Eq)]
enum Target {
    System(graph::Sink),
    Direct(direct::Device),
}

/// One enumerated device, including the server or hardware incarnation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint(Target);
impl Endpoint {
    /// Receiver mode bound to this endpoint.
    pub fn mode(&self) -> Mode {
        match self.0 {
            Target::System(_) => Mode::System,
            Target::Direct(_) => Mode::Direct,
        }
    }
    /// User-visible local label, never used to reopen or substitute a device.
    pub fn label(&self) -> &str {
        match &self.0 {
            Target::System(sink) => &sink.label,
            Target::Direct(device) => &device.label,
        }
    }
    /// Perform desktop-service I/O on a worker. A missing hardware card and
    /// an unreachable PipeWire server have separate outcomes.
    pub fn enumerate(mode: Mode) -> Result<Vec<Self>, CatalogError> {
        match mode {
            Mode::System => graph::Graph::open()
                .and_then(|graph| graph.outputs())
                .map(|items| {
                    items
                        .into_iter()
                        .map(|sink| Endpoint(Target::System(sink)))
                        .collect()
                })
                .map_err(|_| CatalogError::System),
            Mode::Direct => direct::Device::list()
                .map(|items| {
                    items
                        .into_iter()
                        .map(|device| Endpoint(Target::Direct(device)))
                        .collect()
                })
                .map_err(|_| CatalogError::Hardware),
        }
    }
}

/// Separate hardware and desktop-service errors for the output chooser.
#[derive(Debug, Clone, Copy, thiserror::Error)]
pub enum CatalogError {
    /// The audio server did not return a usable registry snapshot.
    #[error("PipeWire output service unavailable")]
    System,
    /// The current card inventory could not be verified.
    #[error("ALSA playback hardware inventory unavailable")]
    Hardware,
}

enum Output {
    System(system::Output),
    Direct(direct::Output),
}
impl Output {
    fn open(
        target: &Endpoint,
        format: Format,
        check: &dyn Fn() -> Result<(), Stop>,
    ) -> Result<(Self, Flow), Stop> {
        let mode = target.mode();
        let (owner, minimum) = match &target.0 {
            Target::System(sink) => {
                let flow = Flow::new(mode, format, 1)?;
                let player = system::Output::open(sink.clone(), format, check)?;
                return Ok((Self::System(player), flow));
            }
            Target::Direct(device) => {
                let player = direct::Output::open(device, format, check)?;
                let period = player.minimum;
                (Self::Direct(player), period)
            }
        };
        let flow = match Flow::new(mode, format, minimum) {
            Ok(flow) => flow,
            Err(e) => {
                owner.close()?;
                return Err(e);
            }
        };
        Ok((owner, flow))
    }
    fn tick(
        &mut self,
        flow: &mut Flow,
        check: &dyn Fn() -> Result<(), Stop>,
    ) -> Result<bool, Stop> {
        match self {
            Self::System(x) => x.tick(flow, check),
            Self::Direct(x) => x.tick(flow, check),
        }
    }
    fn close(self) -> Result<(), Stop> {
        match self {
            Self::System(x) => x.close(),
            Self::Direct(x) => x.close(),
        }
    }
}
