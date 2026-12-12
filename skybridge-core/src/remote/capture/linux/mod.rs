//! Linux-specific screen capture implementations
//!
//! Provides X11 capture via MIT-SHM and Wayland capture via xdg-desktop-portal.

// A desktop is live. Keep one sample in flight and at most one waiting
// before encoding. Two seconds of raw 4K pixels can exceed a GiB per peer
// and would leave the viewer interacting with an obsolete desktop.
const PENDING_FRAMES: usize = 1;

mod pixel_layout;
mod wayland;
mod x11;

pub use wayland::WaylandCapture;
pub use x11::X11Capture;
