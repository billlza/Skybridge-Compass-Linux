//! USB Management Page and shared page-content builder.

use crate::components::{
    ShellVariant, UsbRowModel, build_shell_header, build_usb_inventory_panel_with_variant,
    build_usb_row_with_variant,
};
use crate::utils;
use gtk4::prelude::*;
use gtk4::{self as gtk};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UsbFunctionClasses {
    pub adb: bool,
    pub imaging: bool,
    pub mass_storage: bool,
}

/// Kernel-reported inventory; attachment does not establish pairing or certification.
#[derive(Debug, Clone, PartialEq)]
pub struct UsbDeviceSummary {
    pub name: String,
    pub manufacturer: Option<String>,
    pub vendor_id: u16,
    pub product_id: u16,
    pub port: String,
    pub speed_mbps: Option<f64>,
    pub functions: Option<UsbFunctionClasses>,
}

impl UsbDeviceSummary {
    /// Offer the cable action only for phones/tablets or a live AOA data interface.
    pub fn supports_connection(&self) -> bool {
        let name = self.name.to_ascii_lowercase();
        if self.vendor_id == 0x05ac {
            return self.product_id >> 8 == 0x12
                || name.contains("iphone")
                || name.contains("ipad");
        }
        if self.vendor_id == 0x18d1 && matches!(self.product_id, 0x2d00 | 0x2d01) {
            return true;
        }
        self.functions.is_some_and(|f| {
            f.adb
                || f.imaging
                    && (matches!(
                        self.vendor_id,
                        0x18d1
                            | 0x04e8
                            | 0x0bb4
                            | 0x22b8
                            | 0x19d2
                            | 0x12d1
                            | 0x0fce
                            | 0x0489
                            | 0x1004
                            | 0x2717
                            | 0x2a45
                    ) || ["android", "galaxy", "pixel"]
                        .iter()
                        .any(|term| name.contains(term)))
        })
    }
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

type ConnectAction = std::rc::Rc<dyn Fn(UsbDeviceSummary)>;
pub struct UsbPage {
    on_connect: std::cell::RefCell<Option<ConnectAction>>,
    pub connection_bar: gtk::Box,
    pub status: gtk::Label,
    pub widget: gtk::Box,
    pub header: gtk::Box,
    pub refresh: gtk::Button,
    last_scan: gtk::Label,
    adb_count: gtk::Label,
    storage_count: gtk::Label,
    total_count: gtk::Label,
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
        let surface = gtk::Box::new(gtk::Orientation::Vertical, 16);
        surface.add_css_class("usb-management-content");
        surface.set_valign(gtk::Align::Start);
        let title_row = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        let title = gtk::Label::builder()
            .label(utils::text("USB Management"))
            .xalign(0.)
            .hexpand(true)
            .build();
        title.add_css_class("title-2");
        let title_column = gtk::Box::new(gtk::Orientation::Vertical, 3);
        title_column.set_hexpand(true);
        title_column.append(&title);
        let last_scan = gtk::Label::builder().xalign(0.).build();
        last_scan.add_css_class("caption");
        title_column.append(&last_scan);
        let refresh = gtk::Button::new();
        let caption = utils::localized_text("刷新", "Refresh", "更新");
        let label = gtk::Box::new(gtk::Orientation::Horizontal, 5);
        label.append(&utils::image_from_icon_name("view-refresh-symbolic"));
        label.append(&gtk::Label::new(Some(caption)));
        refresh.set_child(Some(&label));
        refresh.add_css_class("settings-small-button");
        refresh.update_property(&[gtk::accessible::Property::Label(caption)]);
        refresh.set_tooltip_text(Some(utils::localized_text(
            "刷新 USB 设备",
            "Refresh USB devices",
            "USB デバイスを更新",
        )));
        title_row.append(&title_column);
        crate::desktop::landmark(&refresh, "usb-refresh");
        refresh.set_valign(gtk::Align::Center);
        title_row.append(&refresh);
        surface.append(&title_row);
        let cards = gtk::Box::new(gtk::Orientation::Horizontal, 16);
        cards.set_homogeneous(true);
        cards.add_css_class("usb-metric-strip");
        let card = |caption: &str, icon: &str| {
            let item = gtk::Box::new(gtk::Orientation::Vertical, 6);
            item.add_css_class("usb-stat-card");
            let top = gtk::Box::new(gtk::Orientation::Horizontal, 5);
            let image = gtk::Image::from_icon_name(icon);
            crate::theme::set_icon_size(&image, 17);
            let value = gtk::Label::builder()
                .label("—")
                .hexpand(true)
                .xalign(1.)
                .build();
            value.add_css_class("heading");
            top.append(&image);
            top.append(&value);
            item.append(&top);
            item.append(&gtk::Label::builder().label(caption).xalign(0.).build());
            crate::desktop::landmark(&item, "usb-metric");
            crate::desktop::landmark(&image, "usb-metric-icon");
            cards.append(&item);
            value
        };
        let certification = card(
            utils::localized_text("MFi 认证", "MFi certified", "MFi 認証"),
            "security-high-symbolic",
        );
        certification.set_tooltip_text(Some(utils::localized_text(
            "Linux USB 清单未提供认证信息",
            "Certification is not exposed by the Linux USB inventory",
            "Linux の USB 情報では認証の有無を確認できません",
        )));
        let adb_count = card(
            utils::localized_text("Android 调试接口", "Android debugging", "Android デバッグ"),
            "phone-symbolic",
        );
        let storage_count = card(
            utils::localized_text("存储设备", "Storage devices", "ストレージ"),
            "drive-harddisk-symbolic",
        );
        let total_count = card(
            utils::localized_text("设备总数", "Attached devices", "デバイス総数"),
            "drive-removable-media-symbolic",
        );
        surface.append(&cards);
        let connection_bar = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(10)
            .visible(false)
            .build();
        let status = gtk::Label::builder()
            .wrap(true)
            .hexpand(true)
            .xalign(0.0)
            .selectable(true)
            .build();
        connection_bar.append(&status);
        surface.append(&connection_bar);
        surface.append(&content_parts.widget);
        scrolled.set_child(Some(&surface));
        root.append(&scrolled);

        Self {
            widget: root,
            on_connect: Default::default(),
            connection_bar,
            status,
            header: header.header,
            refresh,
            last_scan,
            adb_count,
            storage_count,
            total_count,
            top_status_label,
            panel_summary: content_parts.panel_summary,
            device_list: content_parts.device_list,
            empty_state: content_parts.empty_state,
        }
    }

    pub fn on_connect(&self, action: impl Fn(UsbDeviceSummary) + 'static) {
        *self.on_connect.borrow_mut() = Some(std::rc::Rc::new(action));
    }

    fn create_device_row(&self, device: &UsbDeviceSummary) -> gtk::Box {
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
        crate::theme::set_icon_size(&icon, 32);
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
        if device.supports_connection()
            && let Some(action) = self.on_connect.borrow().clone()
        {
            let connect = gtk::Button::with_label(utils::localized_text(
                "验证并连接",
                "Verify and connect",
                "確認して接続",
            ));
            connect.set_widget_name("usb-verify-selected");
            let selected = device.clone();
            connect.connect_clicked(move |_| action(selected.clone()));
            header.append(&connect);
        }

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
        for value in [&self.adb_count, &self.storage_count, &self.total_count] {
            value.set_text("—");
        }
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

    /// Record completion of a real sysfs read even when the inventory is unchanged.
    pub fn scan_completed(&self) {
        let stamp = gtk::glib::DateTime::now_local().and_then(|date| date.format("%H:%M:%S"));
        match stamp {
            Ok(time) => self.last_scan.set_text(&format!(
                "{}  {}",
                utils::localized_text("上次扫描", "Last scanned", "最終スキャン"),
                time
            )),
            Err(_) => self.last_scan.set_text(utils::localized_text(
                "扫描时间不可用",
                "Scan time unavailable",
                "スキャン時刻を取得できません",
            )),
        }
    }

    pub fn set_last_scan(&self, text: &str) {
        self.top_status_label.set_text(text);
    }

    pub fn update_devices(&self, devices: &[UsbDeviceSummary]) {
        let count = |matches: fn(UsbFunctionClasses) -> bool| {
            devices
                .iter()
                .try_fold(0usize, |total, device| {
                    Some(total + usize::from(matches(device.functions?)))
                })
                .map_or_else(|| "—".to_owned(), |n| n.to_string())
        };
        self.adb_count.set_text(&count(|v| v.adb));
        self.storage_count.set_text(&count(|v| v.mass_storage));
        self.total_count.set_text(&devices.len().to_string());
        while let Some(child) = self.device_list.first_child() {
            self.device_list.remove(&child);
        }

        for device in devices {
            self.device_list.append(&self.create_device_row(device));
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
