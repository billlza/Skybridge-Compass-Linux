//! UI Components

mod dashboard;
mod row;
mod settings_panels;
mod shell;
mod surface;
mod usb_inventory;

pub use dashboard::{DashboardScaffoldParts, build_dashboard_scaffold};
pub use row::{
    AccountSummaryRowModel, AccountSummaryRowParts, DeviceRow as DeviceCard, SessionRowModel,
    SettingsRowModel, SettingsToggleRowModel, SettingsToggleRowParts, SettingsValueRowParts,
    TransferRow, UsbRowModel, build_account_summary_row_with_variant, build_session_row,
    build_settings_row, build_settings_row_with_variant, build_settings_toggle_row_with_variant,
    build_settings_value_row_with_variant, build_usb_row, build_usb_row_with_variant,
};
pub use settings_panels::{
    AccountOverviewModel, AccountOverviewPanelParts, build_account_overview_panel_with_variant,
    build_settings_rows_panel_with_variant,
};
pub use shell::{
    NavItemModel, ShellHeader, ShellLayoutMetrics, ShellVariant, SidebarFooterModel, SidebarModel,
    SidebarParts, build_shell_header, build_shell_header_with_variant, build_sidebar,
    capture_brand_badge, dashboard_shell_header, desktop_titlebar, settings_gear,
    shell_layout_metrics,
};
pub use surface::{
    EmptyStateParts, GlassPanelParts, PromptCardParts, build_empty_state, build_glass_panel,
    build_modal_scrim, build_prompt_card,
};
pub use usb_inventory::{UsbInventoryPanelParts, build_usb_inventory_panel_with_variant};
