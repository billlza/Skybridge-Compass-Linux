use gtk4::prelude::*;
use gtk4::{self as gtk};

use super::{ShellVariant, build_empty_state, build_glass_panel};

pub struct UsbInventoryPanelParts {
    pub widget: gtk::Box,
    pub summary_label: gtk::Label,
    pub device_list: gtk::Box,
    pub empty_state: gtk::Box,
}

pub fn build_usb_inventory_panel_with_variant(
    variant: ShellVariant,
    title: &str,
    summary: Option<&str>,
    extra_classes: &[&str],
) -> UsbInventoryPanelParts {
    let panel = build_glass_panel(variant, title, summary, extra_classes);

    let empty_state = build_empty_state(
        variant,
        "usb-symbolic",
        crate::utils::text("No USB devices"),
        crate::utils::text("USB devices attached to this Linux host appear here"),
    );
    if matches!(variant, ShellVariant::Runtime) {
        empty_state.widget.set_size_request(-1, 320);
    }

    let device_list = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(12)
        .visible(false)
        .build();

    panel.content.append(&empty_state.widget);
    panel.content.append(&device_list);

    UsbInventoryPanelParts {
        widget: panel.widget,
        summary_label: panel.summary_label,
        device_list,
        empty_state: empty_state.widget,
    }
}
