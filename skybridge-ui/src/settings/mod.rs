//! Settings Module
//!
//! Provides settings state management and persistence for SkyBridge Compass.

mod interface;
mod peer_signal;
pub use peer_signal::{PeerSignalPreferences, PeerSignals};
mod portable;
pub use portable::PortablePreferences;
mod monitor;
pub use monitor::{MonitorChart, MonitorSettings, SamplingPrecision};
mod state;
pub use interface::InterfacePreferences;
pub use state::{DesktopHandshakeMode, WebRtcPqcSuite};

pub use state::{
    AppSettings, AppearanceMode, AppearanceSettings, ClipboardPolicy, DeploymentProfile,
    DeveloperSettings, HudCorner, InterfaceLanguage, LogLevel, NetworkSettings, PerformanceMode,
    RemoteDesktopSettings, SecuritySettings, TransferSettings, VideoResolution, WallpaperTheme,
};
