//! Device Discovery Module
//!
//! Provides mDNS-based device discovery using the shared Apple Bonjour contract.
//! Future support planned for Bluetooth LE and Wi-Fi Direct.

mod manager;
mod mdns;
mod types;

pub use manager::{DeviceDiscoveryManager, DiscoveryConfig};
pub use mdns::{MdnsBrowser, SERVICE_TYPE};
pub use types::{DeviceCapability, DiscoveredDevice, Platform};
