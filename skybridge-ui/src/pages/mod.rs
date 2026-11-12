//! UI Pages

pub mod account_devices;
mod dashboard;
mod devices;
mod login;
mod monitor;
mod remote;
mod settings;
mod settings_editor;
mod transfers;
mod usb;

pub use dashboard::{
    AmbientSnapshot, ConnectionPhase, ConnectionUpdate, DashboardPage, DashboardStats,
    StreamingStatus,
};
pub use devices::DevicesPage;
pub use login::LoginPage;
pub use monitor::{MonitorPage, MonitorSnapshot};
pub use remote::{RemotePage, RemoteSessionSummary, RemoteSnapshot};
pub use settings::{
    SettingsContentModel, SettingsContentParts, SettingsPage, build_settings_content_with_variant,
};
pub use settings_editor::SettingsChange;
pub use transfers::TransfersPage;
pub use usb::{
    UsbContentModel, UsbContentParts, UsbDeviceKind, UsbDeviceSummary, UsbPage,
    build_usb_content_with_variant, default_usb_fixture_rows,
};
