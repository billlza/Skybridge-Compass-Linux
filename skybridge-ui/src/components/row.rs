use gtk4::prelude::*;
use gtk4::{self as gtk};

use skybridge_core::discovery::{DiscoveredDevice, Platform};
use skybridge_core::transfer::{FileTransfer, TransferState};

use super::shell::ShellVariant;
use crate::utils;

pub struct DeviceRow {
    pub widget: gtk::Button,
}

impl DeviceRow {
    fn can_activate(device: &DiscoveredDevice) -> bool {
        device.is_online
            && (device.best_address().is_some() || device.best_quic_address().is_some())
    }

    fn subtitle(device: &DiscoveredDevice, show_details: bool) -> String {
        let state = if !device.is_online {
            "Previously discovered"
        } else if Self::can_activate(device) {
            "Nearby • Identity not verified"
        } else {
            "Service found • No control endpoint"
        };
        let mut subtitle = if show_details {
            format!("{} • {state}", device.platform)
        } else {
            state.to_owned()
        };
        if let Some(signal) = device.advertised_signal {
            let label = utils::localized_text("对端信号", "Peer signal", "相手の信号");
            subtitle.push_str(&format!(" • {label} {:.0}%", signal.percent));
            if let Some(dbm) = signal.rssi_dbm {
                subtitle.push_str(&format!(" ({dbm} dBm)"));
            }
        }
        subtitle
    }

    pub fn new(device: &DiscoveredDevice) -> Self {
        Self::with_details(device, true)
    }

    /// Hide display metadata independently of the discovery and identity status.
    pub fn with_details(device: &DiscoveredDevice, show_details: bool) -> Self {
        Self::with_presentation(device, show_details, true)
    }

    pub fn with_presentation(
        device: &DiscoveredDevice,
        show_details: bool,
        show_icon: bool,
    ) -> Self {
        let root = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(12)
            .hexpand(true)
            .build();

        let icon_name = match device.platform {
            Platform::MacOS => "computer-apple-symbolic",
            Platform::IOS | Platform::IPadOS => "phone-apple-iphone-symbolic",
            Platform::Android => "phone-symbolic",
            Platform::Windows | Platform::Linux | Platform::Ubuntu => "computer-symbolic",
            Platform::Unknown => "network-workgroup-symbolic",
        };
        let icon = utils::image_from_icon_name(icon_name);
        icon.add_css_class("device-row-icon");
        icon.set_visible(show_icon);
        root.append(&icon);

        let copy = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(4)
            .hexpand(true)
            .build();
        let title = gtk::Label::builder()
            .label(&device.name)
            .xalign(0.0)
            .ellipsize(gtk::pango::EllipsizeMode::End)
            .css_classes(vec!["device-row-title".to_string()])
            .build();
        let subtitle = gtk::Label::builder()
            .label(Self::subtitle(device, show_details))
            .xalign(0.0)
            .wrap(true)
            .css_classes(vec!["device-row-subtitle".to_string()])
            .build();
        copy.append(&title);
        copy.append(&subtitle);
        root.append(&copy);

        let suffix = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(8)
            .valign(gtk::Align::Center)
            .build();

        let status = gtk::Label::builder()
            .label(if device.is_online {
                "Online"
            } else {
                "Offline"
            })
            .css_classes(vec!["caption".to_string(), "status-pill".to_string()])
            .build();
        suffix.append(&status);

        let arrow = utils::image_from_icon_name("go-next-symbolic");
        arrow.add_css_class("device-row-arrow");
        suffix.append(&arrow);
        root.append(&suffix);

        let button = gtk::Button::builder()
            .child(&root)
            .sensitive(Self::can_activate(device))
            .has_frame(false)
            .hexpand(true)
            .css_classes(vec![
                "flat".to_string(),
                "device-card".to_string(),
                "row-card".to_string(),
            ])
            .build();

        Self { widget: button }
    }

    pub fn connect_activated<F: Fn() + 'static>(&self, callback: F) {
        self.widget.connect_clicked(move |_| callback());
    }
}

#[cfg(test)]
mod discovery_row_tests {
    use super::*;

    fn peer(platform: Platform) -> DiscoveredDevice {
        DiscoveredDevice::new(
            "peer".to_string(),
            "Device".to_string(),
            String::new(),
            platform,
        )
    }

    #[test]
    fn discovery_presence_never_claims_trust_or_cross_network_readiness() {
        for platform in [
            Platform::MacOS,
            Platform::IOS,
            Platform::IPadOS,
            Platform::Android,
            Platform::Windows,
            Platform::Linux,
        ] {
            let mut device = peer(platform);
            device
                .addresses
                .push("192.0.2.1:7000".parse().expect("TCP endpoint"));
            let subtitle = DeviceRow::subtitle(&device, true);
            assert!(subtitle.starts_with(platform.as_str()));
            assert!(subtitle.contains("Identity not verified"));
            assert!(!subtitle.contains("Trusted"));
            assert!(!subtitle.contains("cross-network ready"));
            assert!(DeviceRow::can_activate(&device));
        }
    }

    #[test]
    fn a_visible_dedicated_service_does_not_enable_a_missing_control_route() {
        let mut device = peer(Platform::MacOS);
        device
            .remote_addresses
            .push("192.0.2.1:7001".parse().expect("remote endpoint"));
        assert!(!DeviceRow::can_activate(&device));
        assert!(DeviceRow::subtitle(&device, true).contains("No control endpoint"));
        device
            .quic_addresses
            .push("192.0.2.1:7002".parse().expect("QUIC endpoint"));
        assert!(DeviceRow::can_activate(&device));
        device.is_online = false;
        assert!(!DeviceRow::can_activate(&device));
        assert!(DeviceRow::subtitle(&device, true).contains("Previously discovered"));
    }
}

pub struct TransferRow {
    pub widget: gtk::Box,
    progress_bar: gtk::ProgressBar,
    status_label: gtk::Label,
}

impl TransferRow {
    pub fn new(transfer: &FileTransfer) -> Self {
        let root = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(8)
            .css_classes(vec!["transfer-row".to_string(), "row-transfer".to_string()])
            .margin_start(12)
            .margin_end(12)
            .margin_top(6)
            .margin_bottom(6)
            .build();

        let header = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(10)
            .build();
        let filename = gtk::Label::builder()
            .label(&transfer.metadata.name)
            .halign(gtk::Align::Start)
            .hexpand(true)
            .ellipsize(gtk::pango::EllipsizeMode::Middle)
            .css_classes(vec!["transfer-filename".to_string()])
            .build();
        header.append(&filename);

        let status_label = gtk::Label::builder()
            .label(Self::trailing_text(transfer))
            .halign(gtk::Align::End)
            .css_classes(vec!["transfer-status".to_string()])
            .build();
        header.append(&status_label);
        root.append(&header);

        let progress_bar = gtk::ProgressBar::builder()
            .fraction(transfer.progress.percentage() / 100.0)
            .show_text(true)
            .text(transfer.progress.format())
            .css_classes(vec![
                "transfer-progress".to_string(),
                Self::progress_css_class(transfer.state).to_string(),
            ])
            .build();
        root.append(&progress_bar);

        Self {
            widget: root,
            progress_bar,
            status_label,
        }
    }

    pub fn update(&self, transfer: &FileTransfer) {
        self.progress_bar
            .set_fraction(transfer.progress.percentage() / 100.0);
        self.progress_bar
            .set_text(Some(&Self::progress_text(transfer)));
        self.status_label.set_text(&Self::trailing_text(transfer));
        self.progress_bar.set_css_classes(&[
            "transfer-progress",
            Self::progress_css_class(transfer.state),
        ]);
    }

    fn progress_text(transfer: &FileTransfer) -> String {
        match transfer.state {
            TransferState::Completed => "Completed".to_string(),
            TransferState::Failed => "Failed".to_string(),
            TransferState::Cancelled => "Cancelled".to_string(),
            _ => transfer.progress.format(),
        }
    }

    fn trailing_text(transfer: &FileTransfer) -> String {
        match transfer.state {
            TransferState::Completed => "Completed".to_string(),
            TransferState::Failed => "Failed".to_string(),
            TransferState::Cancelled => "Cancelled".to_string(),
            TransferState::Paused => "Paused".to_string(),
            TransferState::Pending => "Pending".to_string(),
            TransferState::InProgress => format!(
                "{} / {}",
                Self::format_size(transfer.progress.bytes_transferred),
                Self::format_size(transfer.progress.total_bytes),
            ),
        }
    }

    fn progress_css_class(state: TransferState) -> &'static str {
        match state {
            TransferState::Completed => "transfer-progress-complete",
            TransferState::Failed | TransferState::Cancelled => "transfer-progress-failed",
            _ => "transfer-progress-active",
        }
    }

    fn format_size(bytes: u64) -> String {
        const KB: u64 = 1024;
        const MB: u64 = KB * 1024;
        const GB: u64 = MB * 1024;

        if bytes >= GB {
            format!("{:.0} GB", bytes as f64 / GB as f64)
        } else if bytes >= MB {
            format!("{:.0} MB", bytes as f64 / MB as f64)
        } else if bytes >= KB {
            format!("{:.0} KB", bytes as f64 / KB as f64)
        } else {
            format!("{} B", bytes)
        }
    }
}

#[derive(Debug, Clone)]
pub struct UsbRowModel<'a> {
    pub title: &'a str,
    pub subtitle: &'a str,
    pub badge: &'a str,
}

pub fn build_usb_row(model: &UsbRowModel<'_>) -> gtk::Box {
    build_usb_row_with_variant(ShellVariant::Runtime, model)
}

pub fn build_usb_row_with_variant(variant: ShellVariant, model: &UsbRowModel<'_>) -> gtk::Box {
    let root = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(10)
        .build();
    match variant {
        ShellVariant::Runtime => root.set_css_classes(&["usb-device-row", "row-card"]),
        ShellVariant::Capture => root.set_css_classes(&["baseline-row-card", "baseline-usb-row"]),
    }

    let copy = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(4)
        .hexpand(true)
        .build();
    copy.append(
        &gtk::Label::builder()
            .label(utils::text(model.title))
            .xalign(0.0)
            .css_classes(vec![match variant {
                ShellVariant::Runtime => "device-row-title".to_string(),
                ShellVariant::Capture => "baseline-row-title".to_string(),
            }])
            .build(),
    );
    copy.append(
        &gtk::Label::builder()
            .label(model.subtitle)
            .xalign(0.0)
            .wrap(true)
            .css_classes(vec![match variant {
                ShellVariant::Runtime => "device-row-subtitle".to_string(),
                ShellVariant::Capture => "baseline-row-subtitle".to_string(),
            }])
            .build(),
    );
    root.append(&copy);

    root.append(
        &gtk::Label::builder()
            .label(model.badge)
            .css_classes(vec![match variant {
                ShellVariant::Runtime => "usb-row-badge".to_string(),
                ShellVariant::Capture => "baseline-usb-row-badge".to_string(),
            }])
            .valign(gtk::Align::Center)
            .build(),
    );
    root
}

#[derive(Debug, Clone)]
pub struct SessionRowModel<'a> {
    pub title: &'a str,
    pub subtitle: &'a str,
    pub badge: &'a str,
    pub badge_class: &'a str,
}

pub fn build_session_row(model: &SessionRowModel<'_>) -> gtk::Box {
    let root = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(12)
        .css_classes(vec!["row-card".to_string(), "session-row".to_string()])
        .build();
    let copy = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(4)
        .hexpand(true)
        .build();
    copy.append(
        &gtk::Label::builder()
            .label(utils::text(model.title))
            .xalign(0.0)
            .css_classes(vec!["device-row-title".to_string()])
            .build(),
    );
    copy.append(
        &gtk::Label::builder()
            .label(model.subtitle)
            .xalign(0.0)
            .wrap(true)
            .css_classes(vec!["device-row-subtitle".to_string()])
            .build(),
    );
    root.append(&copy);
    let badge = gtk::Label::builder()
        .label(model.badge)
        .css_classes(vec![
            "caption".to_string(),
            "status-pill".to_string(),
            model.badge_class.to_string(),
        ])
        .build();
    root.append(&badge);
    root
}

#[derive(Debug, Clone)]
pub struct SettingsRowModel<'a> {
    pub title: &'a str,
    pub value: &'a str,
    pub accessory_icon_name: Option<&'a str>,
    pub accessory_tooltip: Option<&'a str>,
}

pub fn build_settings_row(model: &SettingsRowModel<'_>) -> gtk::Box {
    build_settings_row_with_variant(ShellVariant::Runtime, model)
}

pub struct SettingsValueRowParts {
    pub widget: gtk::Box,
    pub title_label: gtk::Label,
    pub value_label: gtk::Label,
    pub accessory_button: Option<gtk::Button>,
}

#[derive(Debug, Clone)]
pub struct SettingsToggleRowModel<'a> {
    pub title: &'a str,
    pub subtitle: &'a str,
    pub active: bool,
}

pub struct SettingsToggleRowParts {
    pub widget: gtk::Box,
    pub title_label: gtk::Label,
    pub subtitle_label: gtk::Label,
    pub switch: gtk::Switch,
}

pub fn build_settings_value_row_with_variant(
    variant: ShellVariant,
    model: &SettingsRowModel<'_>,
) -> SettingsValueRowParts {
    let root = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(8)
        .build();
    match variant {
        ShellVariant::Runtime => root.set_css_classes(&["settings-row-card", "row-card"]),
        ShellVariant::Capture => root.set_css_classes(&["baseline-settings-row"]),
    }
    let title_label = gtk::Label::builder()
        .label(utils::text(model.title))
        .xalign(0.0)
        .hexpand(true)
        .css_classes(vec![
            match variant {
                ShellVariant::Runtime => "settings-row-title".to_string(),
                ShellVariant::Capture => "baseline-settings-title".to_string(),
            },
            if matches!(variant, ShellVariant::Runtime) {
                "device-row-title".to_string()
            } else {
                "baseline-settings-title".to_string()
            },
        ])
        .build();
    root.append(&title_label);

    let value_label = gtk::Label::builder()
        .label(model.value)
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "settings-row-value".to_string(),
            ShellVariant::Capture => "baseline-settings-value".to_string(),
        }])
        .build();
    root.append(&value_label);

    let accessory_button = model.accessory_icon_name.map(|icon_name| {
        let button = gtk::Button::builder()
            .icon_name(utils::resolved_icon_name(icon_name))
            .valign(gtk::Align::Center)
            .css_classes(vec!["flat".to_string()])
            .build();
        if let Some(tooltip) = model.accessory_tooltip {
            button.set_tooltip_text(Some(tooltip));
        }
        root.append(&button);
        button
    });

    SettingsValueRowParts {
        widget: root,
        title_label,
        value_label,
        accessory_button,
    }
}

pub fn build_settings_row_with_variant(
    variant: ShellVariant,
    model: &SettingsRowModel<'_>,
) -> gtk::Box {
    build_settings_value_row_with_variant(variant, model).widget
}

pub fn build_settings_toggle_row_with_variant(
    variant: ShellVariant,
    model: &SettingsToggleRowModel<'_>,
) -> SettingsToggleRowParts {
    let root = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(12)
        .build();
    match variant {
        ShellVariant::Runtime => root.set_css_classes(&["settings-row-card", "row-card"]),
        ShellVariant::Capture => root.set_css_classes(&["baseline-settings-row"]),
    }

    let copy = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(4)
        .hexpand(true)
        .build();
    let title_label = gtk::Label::builder()
        .label(utils::text(model.title))
        .xalign(0.0)
        .css_classes(vec![
            match variant {
                ShellVariant::Runtime => "settings-row-title".to_string(),
                ShellVariant::Capture => "baseline-settings-title".to_string(),
            },
            if matches!(variant, ShellVariant::Runtime) {
                "device-row-title".to_string()
            } else {
                "baseline-settings-title".to_string()
            },
        ])
        .build();
    let subtitle_label = gtk::Label::builder()
        .label(model.subtitle)
        .wrap(true)
        .xalign(0.0)
        .css_classes(vec![
            match variant {
                ShellVariant::Runtime => "settings-account-subtitle".to_string(),
                ShellVariant::Capture => "baseline-account-subtitle".to_string(),
            },
            if matches!(variant, ShellVariant::Runtime) {
                "device-row-subtitle".to_string()
            } else {
                "baseline-account-subtitle".to_string()
            },
        ])
        .build();
    copy.append(&title_label);
    copy.append(&subtitle_label);
    root.append(&copy);

    let switch = gtk::Switch::builder()
        .active(model.active)
        .valign(gtk::Align::Center)
        .build();
    root.append(&switch);

    SettingsToggleRowParts {
        widget: root,
        title_label,
        subtitle_label,
        switch,
    }
}

#[derive(Debug, Clone)]
pub struct AccountSummaryRowModel<'a> {
    pub avatar_text: &'a str,
    pub title: &'a str,
    pub subtitle: &'a str,
    pub action_label: &'a str,
    pub action_destructive: bool,
    pub capture_action_class: &'a str,
}

pub struct AccountSummaryRowParts {
    pub widget: gtk::Box,
    pub avatar_label: gtk::Label,
    pub avatar_picture: gtk::Picture,
    pub title_label: gtk::Label,
    pub subtitle_label: gtk::Label,
    pub action_button: gtk::Button,
}

pub fn build_account_summary_row_with_variant(
    variant: ShellVariant,
    model: &AccountSummaryRowModel<'_>,
) -> AccountSummaryRowParts {
    let root = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(12)
        .build();
    match variant {
        ShellVariant::Runtime => {
            root.set_css_classes(&["settings-summary-row", "row-card", "account-summary-row"])
        }
        ShellVariant::Capture => root.add_css_class("baseline-account-summary-row"),
    }

    let avatar_box = gtk::Box::builder()
        .width_request(38)
        .height_request(38)
        .css_classes(vec!["baseline-account-avatar".to_string()])
        .valign(gtk::Align::Center)
        .build();
    let avatar_label = gtk::Label::builder()
        .label(model.avatar_text)
        .css_classes(vec!["baseline-account-avatar-label".to_string()])
        .build();
    avatar_box.set_overflow(gtk::Overflow::Hidden);
    let avatar_overlay = gtk::Overlay::new();
    avatar_overlay.set_size_request(38, 38);
    avatar_overlay.set_child(Some(&avatar_label));
    let avatar_picture = gtk::Picture::builder()
        .width_request(38)
        .height_request(38)
        .content_fit(gtk::ContentFit::Cover)
        .visible(false)
        .build();
    avatar_overlay.add_overlay(&avatar_picture);
    avatar_box.append(&avatar_overlay);
    root.append(&avatar_box);

    let copy = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(if matches!(variant, ShellVariant::Capture) {
            2
        } else {
            4
        })
        .hexpand(true)
        .build();
    let title_label = gtk::Label::builder()
        .label(utils::text(model.title))
        .xalign(0.0)
        .css_classes(vec![
            match variant {
                ShellVariant::Runtime => "settings-account-title".to_string(),
                ShellVariant::Capture => "baseline-row-title".to_string(),
            },
            if matches!(variant, ShellVariant::Runtime) {
                "device-row-title".to_string()
            } else {
                "baseline-row-title".to_string()
            },
        ])
        .build();
    let subtitle_label = gtk::Label::builder()
        .label(model.subtitle)
        .wrap(true)
        .xalign(0.0)
        .css_classes(vec![
            match variant {
                ShellVariant::Runtime => "settings-account-subtitle".to_string(),
                ShellVariant::Capture => "baseline-row-subtitle".to_string(),
            },
            if matches!(variant, ShellVariant::Runtime) {
                "device-row-subtitle".to_string()
            } else {
                "baseline-row-subtitle".to_string()
            },
        ])
        .build();
    copy.append(&title_label);
    copy.append(&subtitle_label);
    root.append(&copy);

    let action_button = gtk::Button::builder()
        .label(utils::text(model.action_label))
        .valign(gtk::Align::Center)
        .build();
    match variant {
        ShellVariant::Runtime => action_button.set_css_classes(&[if model.action_destructive {
            "destructive-action"
        } else {
            "suggested-action"
        }]),
        ShellVariant::Capture => {
            action_button.set_valign(gtk::Align::Center);
            action_button.set_css_classes(&[model.capture_action_class, "baseline-account-action"])
        }
    }
    root.append(&action_button);

    AccountSummaryRowParts {
        widget: root,
        avatar_label,
        avatar_picture,
        title_label,
        subtitle_label,
        action_button,
    }
}
