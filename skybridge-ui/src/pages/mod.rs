//! UI Pages

pub mod account_devices;
mod dashboard;
mod devices;
mod discovery_camera;
mod discovery_icons;
mod discovery_qr;
mod lan_share;
mod login;
mod monitor;
mod monitor_history;
mod remote;
mod settings;
mod settings_bluetooth;
mod settings_catalog;
mod settings_editor;
mod settings_permissions;
mod settings_symbols;
mod settings_wifi;
mod transfers;
mod usb;

pub use dashboard::{
    AmbientSnapshot, ConnectionPhase, ConnectionUpdate, DashboardPage, DashboardStats,
    StreamingStatus,
};
pub use devices::DevicesPage;
pub use login::LoginPage;
pub use monitor::{MonitorPage, MonitorSnapshot};
pub use remote::{RemotePage, RemoteSessionSummary};
pub use settings::{
    SettingsContentModel, SettingsContentParts, SettingsPage, build_settings_content_with_variant,
};
pub use settings_editor::SettingsChange;
pub use transfers::{FileSelectionControls, TransfersPage};
pub use usb::{
    UsbContentModel, UsbContentParts, UsbDeviceSummary, UsbFunctionClasses, UsbPage,
    build_usb_content_with_variant, default_usb_fixture_rows,
};
