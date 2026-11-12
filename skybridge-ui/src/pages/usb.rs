//! USB Management Page and shared page-content builder.

use crate::components::{
    ShellVariant, UsbRowModel, build_shell_header, build_usb_inventory_panel_with_variant,
    build_usb_row_with_variant,
};
use crate::utils;
use gtk4::prelude::*;
use gtk4::{self as gtk};

/// Kernel-reported inventory; attachment does not establish pairing or certification.
#[derive(Debug, Clone, PartialEq)]
pub struct UsbDeviceSummary {
    pub name: String,
    pub manufacturer: Option<String>,
    pub vendor_id: u16,
    pub product_id: u16,
    pub port: String,
    pub speed_mbps: Option<f64>,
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
        utils::text("USB Inventory"),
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

        let header = build_shell_header(
            "USB Management",
            "Reading USB devices…",
            "status-discovering",
        );
        root.append(&header.header);
        let top_status_label = header.status_label.clone();

        let scrolled = gtk::ScrolledWindow::builder()
            .vexpand(true)
            .hscrollbar_policy(gtk::PolicyType::Never)
            .build();

        let content_parts = build_usb_content_with_variant(
            ShellVariant::Runtime,
            &UsbContentModel {
                summary: Some(utils::text("Reading USB devices…")),
                devices: &[],
            },
        );
        content_parts.widget.set_margin_start(20);
        content_parts.widget.set_margin_end(20);
        content_parts.widget.set_margin_top(20);
        content_parts.widget.set_margin_bottom(24);
        content_parts.widget.set_valign(gtk::Align::Start);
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

        let icon = gtk::Image::from_icon_name("drive-removable-media-symbolic");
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

        let subtitle_text = match &device.manufacturer {
            Some(maker) => format!(
                "{maker} · {:04x}:{:04x}",
                device.vendor_id, device.product_id
            ),
            None => format!("{:04x}:{:04x}", device.vendor_id, device.product_id),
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

        card.append(&header);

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
        props_box.append(&create_prop(utils::text("USB port"), &device.port));
        if let Some(speed) = device.speed_mbps {
            props_box.append(&create_prop(
                utils::text("Link speed"),
                &format!("{speed} Mb/s"),
            ));
        }

        card.append(&props_box);

        card
    }

    pub fn set_unavailable(&self) {
        while let Some(child) = self.device_list.first_child() {
            self.device_list.remove(&child);
        }
        self.device_list.set_visible(false);
        self.empty_state.set_visible(false);
        self.panel_summary
            .set_text(utils::text("USB inventory unavailable"));
        self.top_status_label
            .set_text(utils::text("USB inventory unavailable"));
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
            self.panel_summary.set_text(utils::text("No USB devices"));
            self.top_status_label
                .set_text(utils::text("No USB devices"));
        } else {
            self.empty_state.set_visible(false);
            self.device_list.set_visible(true);
            self.panel_summary
                .set_text(utils::text("Attached device inventory"));
            self.top_status_label.set_text(&format!(
                "{} · {}",
                devices.len(),
                utils::text("Attached devices")
            ));
        }
    }
}

impl Default for UsbPage {
    fn default() -> Self {
        Self::new()
    }
}
