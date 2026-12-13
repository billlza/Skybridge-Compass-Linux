//! Device Discovery Module
//!
//! Provides mDNS-based device discovery using the shared Apple Bonjour contract.
//! Future support planned for Bluetooth LE and Wi-Fi Direct.

mod manager;
mod mdns;
mod service_catalog;
mod types;
pub use service_catalog::{CatalogService, ReceiverKind, scan_airplay, scan_catalog, service_type};

pub use manager::{DeviceDiscoveryManager, DiscoveryConfig};
#[cfg(target_os = "linux")]
pub(crate) use mdns::MdnsAdvertiser;
pub use mdns::{MdnsBrowser, SERVICE_TYPE};
pub use types::{AdvertisedSignal, DeviceCapability, DiscoveredDevice, Platform};
