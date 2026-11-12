//! USB Management Page and shared page-content builder.

use crate::components::{
    ShellVariant, UsbRowModel, build_shell_header, build_usb_inventory_panel_with_variant,
    build_usb_row_with_variant,
};
use crate::utils;
use gtk4::prelude::*;
use gtk4::{self as gtk};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsbDeviceKind {
    AppleTrusted,
    Android,
    Storage,
    Accessory,
}

#[derive(Debug, Clone)]
pub struct UsbDeviceSummary {
    pub name: String,
    pub subtitle: String,
    pub kind: UsbDeviceKind,
    pub trusted: bool,
    pub route_hint: Option<String>,
}

pub struct UsbContentModel<'a> {
    pub summary: Option<&'a str>,
    pub devices: &'a [UsbRowModel<'a>],
}

pub struct UsbContentParts {
    pub widget: gtk::Box,
    pub panel_summary: gtk::Label,
    pub device_list: gtk::Box,
    pub empty_state: gtk::Box,
}

pub fn build_usb_content_with_variant(
    variant: ShellVariant,
    model: &UsbContentModel<'_>,
) -> UsbContentParts {
    let panel = build_usb_inventory_panel_with_variant(
        variant,
        "USB Inventory",
        model.summary,
        &["usb-surface-panel"],
    );

    panel.empty_state.set_visible(model.devices.is_empty());
    panel.device_list.set_visible(!model.devices.is_empty());
    for row in model.devices {
        panel
            .device_list
            .append(&build_usb_row_with_variant(variant, row));
    }

    UsbContentParts {
        widget: panel.widget,
        panel_summary: panel.summary_label,
        device_list: panel.device_list,
        empty_state: panel.empty_state,
    }
}

pub fn default_usb_fixture_rows() -> [UsbRowModel<'static>; 3] {
    [
        UsbRowModel {
            title: "iPhone 16 Pro",
            subtitle: "USB-C • File transfer + trust sync",
            badge: "Attached",
        },
        UsbRowModel {
            title: "iPad Pro",
            subtitle: "USB 3.2 • Remote desktop relay",
            badge: "Ready",
        },
        UsbRowModel {
            title: "Nebula Secure Key",
            subtitle: "Hardware-backed auth token",
            badge: "Secure",
        },
    ]
}

pub struct UsbPage {
    pub widget: gtk::Box,
    top_status_label: gtk::Label,
    panel_summary: gtk::Label,
    device_list: gtk::Box,
    empty_state: gtk::Box,
}

impl UsbPage {
    pub fn new() -> Self {
        let root = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(0)
            .css_classes(vec!["page-root".to_string()])
            .build();

        let header = build_shell_header("USB", "USB bridge ready", "status-discovering");
        root.append(&header.header);
        let top_status_label = header.status_label.clone();

        let scrolled = gtk::ScrolledWindow::builder()
            .vexpand(true)
            .hscrollbar_policy(gtk::PolicyType::Never)
            .build();

        let fixture_rows = default_usb_fixture_rows();
        let content_parts = build_usb_content_with_variant(
            ShellVariant::Runtime,
            &UsbContentModel {
                summary: Some("Attached device inventory"),
                devices: &fixture_rows,
            },
        );
        scrolled.set_child(Some(&content_parts.widget));
        root.append(&scrolled);

        Self {
            widget: root,
            top_status_label,
            panel_summary: content_parts.panel_summary,
            device_list: content_parts.device_list,
            empty_state: content_parts.empty_state,
        }
    }

    fn create_device_row(device: &UsbDeviceSummary) -> gtk::Box {
        let card = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .css_classes(vec!["device-card-row".to_string()])
            .build();

        let header = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(12)
            .build();

        // Icon
        let icon_name = match device.kind {
            UsbDeviceKind::AppleTrusted => "phone-symbolic",
            UsbDeviceKind::Android => "smartphone-symbolic",
            UsbDeviceKind::Storage => "drive-harddisk-symbolic",
            UsbDeviceKind::Accessory => "audio-headphones-symbolic",
        };
        let icon = gtk::Image::from_icon_name(icon_name);
        icon.set_pixel_size(32);
        icon.add_css_class("dim-label");

        let title_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(4)
            .build();
        let title = gtk::Label::builder()
            .label(&device.name)
            .css_classes(vec!["device-card-title".to_string()])
            .xalign(0.0)
            .build();

        let subtitle_text = match &device.route_hint {
            Some(route) if !route.is_empty() => format!("{} • {}", device.subtitle, route),
            _ => device.subtitle.clone(),
        };
        let subtitle = gtk::Label::builder()
            .label(&subtitle_text)
            .css_classes(vec!["device-card-subtitle".to_string()])
            .xalign(0.0)
            .build();

        title_box.append(&title);
        title_box.append(&subtitle);

        header.append(&icon);
        header.append(&title_box);

        let spacer = gtk::Box::builder().hexpand(true).build();
        header.append(&spacer);

        // MFi Badge equivalent
        if device.kind == UsbDeviceKind::AppleTrusted {
            let badge_box = gtk::Box::builder()
                .orientation(gtk::Orientation::Horizontal)
                .spacing(4)
                .css_classes(vec![
                    "device-card-badge".to_string(),
                    "badge-green".to_string(),
                ])
                .valign(gtk::Align::Center)
                .build();
            let badge_icon = gtk::Image::from_icon_name("emblem-ok-symbolic");
            badge_icon.set_pixel_size(12);
            let badge_lbl = gtk::Label::builder().label("MFi Certified").build();
            badge_box.append(&badge_icon);
            badge_box.append(&badge_lbl);
            header.append(&badge_box);
        }

        card.append(&header);

        // Let's add a fake properties section just to match the visual density of the Swift card
        let props_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(4)
            .build();
        let create_prop = |k: &str, v: &str| -> gtk::Box {
            let row = gtk::Box::builder()
                .orientation(gtk::Orientation::Horizontal)
                .spacing(8)
                .build();
            let lbl_k = gtk::Label::builder()
                .label(k)
                .css_classes(vec!["caption".to_string(), "dim-label".to_string()])
                .width_request(80)
                .xalign(0.0)
                .build();
            let lbl_v = gtk::Label::builder()
                .label(v)
                .css_classes(vec!["caption".to_string()])
                .build();
            row.append(&lbl_k);
            row.append(&lbl_v);
            row
        };
        props_box.append(&create_prop("Device ID:", "USB-8F92A-11"));
        props_box.append(&create_prop("Interface:", "High-Speed USB 3.0"));

        card.append(&props_box);

        card
    }

    pub fn set_last_scan(&self, text: &str) {
        self.top_status_label.set_text(text);
    }

    pub fn update_devices(&self, devices: &[UsbDeviceSummary]) {
        while let Some(child) = self.device_list.first_child() {
            self.device_list.remove(&child);
        }

        for device in devices {
            self.device_list.append(&Self::create_device_row(device));
        }

        if devices.is_empty() {
            self.empty_state.set_visible(true);
            self.device_list.set_visible(false);
            self.panel_summary.set_text(utils::text("Empty"));
            self.top_status_label.set_text("No USB bridge");
        } else {
            self.empty_state.set_visible(false);
            self.device_list.set_visible(true);
            self.panel_summary.set_text("Attached device inventory");
            self.top_status_label.set_text("USB bridge ready");
        }
    }
}

impl Default for UsbPage {
    fn default() -> Self {
        Self::new()
    }
}
