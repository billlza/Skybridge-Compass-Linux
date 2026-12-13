//! Devices Page

use gtk4::prelude::*;
use gtk4::{self as gtk};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

use crate::components::{DeviceCard, build_shell_header};
use crate::utils;
use skybridge_core::discovery::DiscoveredDevice;

type DeviceActivatedCallback = Rc<dyn Fn(DiscoveredDevice)>;
type SharedDeviceActivatedCallback = Rc<RefCell<Option<DeviceActivatedCallback>>>;

/// Devices page
pub struct DevicesPage {
    pub account_devices: Rc<crate::pages::account_devices::AccountDevicesPanel>,
    page_stack: gtk::Stack,
    account_tab: gtk::ToggleButton,
    local_title: gtk::Label,
    recent_connections: gtk::Box,
    recent_peers: RefCell<Vec<(String, String)>>,
    qr_tab: gtk::ToggleButton,
    /// Root widget
    pub widget: gtk::Box,
    pub header: gtk::Box,
    tabs: gtk::Box,
    pub qr: Rc<super::discovery_qr::QrPage>,
    lan_actions: [gtk::Button; 2],
    /// Installed only when an authenticated native receiver is available.
    pub audio_action: gtk::Button,
    /// Messages to a paired signing identity, including an offline peer.
    pub messages_action: gtk::Button,
    pub cloud: gtk::Box,
    /// Device list
    device_list: gtk::ListBox,
    devices: Rc<RefCell<Vec<DiscoveredDevice>>>,
    stack: gtk::Stack,
    /// Status label
    status_label: gtk::Label,
    discovery_enabled: Cell<bool>,
    show_details: Cell<bool>,
    hide_offline: Cell<bool>,
    connectable_only: Cell<bool>,
    optimize_memory: Cell<bool>,
    show_icons: Cell<bool>,
    /// Panel summary label
    panel_summary: gtk::Label,
    /// Activated callback
    on_device_activated: SharedDeviceActivatedCallback,
}

fn mode_tab(
    id: &'static str,
    group: Option<&gtk::ToggleButton>,
    stack: &gtk::Stack,
    status: &gtk::Label,
) -> gtk::ToggleButton {
    use crate::utils::localized_text as tr;
    let (title, subtitle) = match id {
        "account" => (
            utils::text("Account devices"),
            tr("同一账号", "Same account", "同じアカウント"),
        ),
        "nearby" => (
            utils::text("Nearby devices"),
            tr("同网络", "Local network", "同じネットワーク"),
        ),
        "qr" => (
            tr("扫码连接", "QR code", "QR接続"),
            tr("扫一扫", "Scan", "スキャン"),
        ),
        "cloud" => ("iCloud", tr("零配置", "Cloud devices", "クラウド端末")),
        _ => (
            tr("智能连接码", "Connection code", "接続コード"),
            tr("短期连接码", "Temporary code", "一時コード"),
        ),
    };
    let button = gtk::ToggleButton::new();
    button.set_group(group);
    button.set_hexpand(true);
    button.set_valign(gtk::Align::Center);
    button.add_css_class("discovery-mode");
    button.add_css_class(id);
    let column = gtk::Box::new(gtk::Orientation::Vertical, 0);
    column.add_css_class("mode-copy");
    let image = super::discovery_icons::glyph(id);
    crate::desktop::landmark(&button, &format!("discovery-{id}"));
    crate::desktop::landmark(&image, &format!("discovery-icon-{id}"));
    let primary = gtk::Label::new(Some(title));
    primary.add_css_class("mode-title");
    let secondary = gtk::Label::new(Some(subtitle));
    secondary.add_css_class("mode-subtitle");
    column.append(&image);
    column.append(&primary);
    column.append(&secondary);
    button.set_child(Some(&column));
    button.update_property(&[gtk::accessible::Property::Label(title)]);
    let stack = stack.downgrade();
    let status = status.downgrade();
    button.connect_toggled(move |b| {
        if b.is_active()
            && let (Some(stack), Some(status)) = (stack.upgrade(), status.upgrade())
        {
            stack.set_visible_child_name(id);
            status.set_text(title);
        }
    });
    button
}

impl DevicesPage {
    /// Create a new devices page
    pub fn new() -> Self {
        let root = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(0)
            .css_classes(vec!["page-root".to_string()])
            .build();

        // Header
        let header = build_shell_header(
            utils::text("Device Discovery"),
            utils::text("No peers discovered"),
            "status-discovering",
        );
        let chip = header.status_label.clone();

        root.append(&header.header);
        let page_stack = gtk::Stack::new();
        page_stack.set_vexpand(true);
        let tabs = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        tabs.add_css_class("discovery-tabs");
        tabs.set_overflow(gtk::Overflow::Hidden);
        tabs.set_homogeneous(true);
        let account_tab = mode_tab("account", None, &page_stack, &chip);
        let nearby_tab = mode_tab("nearby", Some(&account_tab), &page_stack, &chip);
        tabs.append(&account_tab);
        tabs.append(&nearby_tab);
        let qr = super::discovery_qr::QrPage::new();
        let cloud = gtk::Box::new(gtk::Orientation::Vertical, 14);
        cloud.add_css_class("discovery-card");
        let qr_tab = mode_tab("qr", Some(&account_tab), &page_stack, &chip);
        let cloud_tab = mode_tab("cloud", Some(&account_tab), &page_stack, &chip);
        for (id, content, tab) in [("qr", &qr.widget, &qr_tab), ("cloud", &cloud, &cloud_tab)] {
            tabs.append(tab);
            let scroll = gtk::ScrolledWindow::builder()
                .child(content)
                .vexpand(true)
                .hscrollbar_policy(gtk::PolicyType::Never)
                .build();
            page_stack.add_named(&scroll, Some(id));
        }
        root.append(&tabs);
        let account_devices =
            Rc::new(crate::pages::account_devices::AccountDevicesPanel::discovery());
        let account_scroll = gtk::ScrolledWindow::builder()
            .vexpand(true)
            .hscrollbar_policy(gtk::PolicyType::Never)
            .build();
        account_scroll.set_child(Some(&account_devices.widget));
        page_stack.add_named(&account_scroll, Some("account"));

        // Device list
        let scrolled = gtk::ScrolledWindow::builder().vexpand(true).build();
        let content = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(16)
            .margin_start(20)
            .margin_end(20)
            .margin_top(20)
            .margin_bottom(24)
            .build();

        let scan_header = gtk::Box::new(gtk::Orientation::Horizontal, 14);
        scan_header.add_css_class("nearby-scan-header");
        scan_header.append(&super::discovery_icons::glyph("nearby"));
        let caption = gtk::Box::new(gtk::Orientation::Vertical, 4);
        let title = gtk::Label::builder()
            .label(utils::localized_text(
                "近距设备扫描",
                "Nearby device scan",
                "近くのデバイスをスキャン",
            ))
            .xalign(0.)
            .build();
        title.add_css_class("heading");
        let description = gtk::Label::builder()
            .label(utils::localized_text(
                "自动发现同一网络下的设备",
                "Discover devices on this network",
                "同じネットワークの端末を検出",
            ))
            .xalign(0.)
            .build();
        description.add_css_class("caption");
        description.add_css_class("dim-label");
        caption.append(&title);
        caption.append(&description);
        caption.set_hexpand(true);
        scan_header.append(&caption);
        let scan = gtk::Button::with_label(utils::localized_text("扫描", "Scan", "スキャン"));
        scan.set_valign(gtk::Align::Center);
        scan.set_action_name(Some("app.scan-nearby"));
        scan_header.append(&scan);
        content.append(&scan_header);

        let panel = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .css_classes(vec![
                "panel".to_string(),
                "ultra-thin-material".to_string(),
                "feature-panel".to_string(),
                "devices-surface-panel".to_string(),
            ])
            .build();
        let panel_header = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(8)
            .build();
        let panel_title = gtk::Label::builder()
            .label(utils::text("Discovered Devices"))
            .css_classes(vec!["panel-title".to_string()])
            .hexpand(true)
            .xalign(0.0)
            .build();
        let panel_summary = gtk::Label::builder()
            .label(utils::text("Scanning…"))
            .css_classes(vec!["caption".to_string(), "page-status".to_string()])
            .build();
        panel_header.append(&panel_title);
        panel_header.append(&panel_summary);
        let messages_action = gtk::Button::with_label(utils::localized_text(
            "设备消息",
            "Device messages",
            "デバイスメッセージ",
        ));
        messages_action.set_widget_name("paired-device-messages");
        panel_header.append(&messages_action);
        panel.append(&panel_header);

        let list_frame = gtk::Frame::builder()
            .css_classes(vec![
                "panel-content".to_string(),
                "devices-panel-content".to_string(),
            ])
            .build();
        list_frame.set_height_request(316);

        let stack = gtk::Stack::builder().vexpand(true).build();

        let device_list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(vec!["page-list".to_string(), "device-list".to_string()])
            .build();
        let search = gtk::SearchEntry::builder()
            .placeholder_text(utils::text("Search devices..."))
            .hexpand(true)
            .build();
        let query = Rc::new(RefCell::new(String::new()));
        let devices = Rc::new(RefCell::new(Vec::<DiscoveredDevice>::new()));
        let query_for_filter = query.clone();
        let devices_for_filter = devices.clone();
        device_list.set_filter_func(move |row| {
            let query = query_for_filter.borrow();
            usize::try_from(row.index())
                .ok()
                .and_then(|index| {
                    devices_for_filter
                        .borrow()
                        .get(index)
                        .map(|device| matches_device_query(&device.name, &query))
                })
                .unwrap_or(false)
        });
        let filtered_list = device_list.clone();
        search.connect_search_changed(move |entry| {
            *query.borrow_mut() = entry.text().trim().to_lowercase();
            filtered_list.invalidate_filter();
        });
        panel.insert_child_after(&search, Some(&panel_header));
        device_list.set_placeholder(Some(&gtk::Label::new(Some(utils::text(
            "No matching devices",
        )))));
        let empty_icon = utils::resolved_icon_name("system-search-symbolic");
        let empty_state = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .valign(gtk::Align::Center)
            .halign(gtk::Align::Center)
            .vexpand(true)
            .build();
        let empty_icon_widget = gtk::Image::from_icon_name(&empty_icon);
        crate::theme::set_icon_size(&empty_icon_widget, 64);
        empty_icon_widget.add_css_class("dim-label");
        let empty_title = gtk::Label::builder()
            .label(utils::text("No Devices Found"))
            .css_classes(vec!["title-3".to_string()])
            .build();
        let empty_desc = gtk::Label::builder()
            .label(utils::text("Check your network connection"))
            .css_classes(vec!["dim-label".to_string()])
            .build();
        empty_state.append(&empty_icon_widget);
        empty_state.append(&empty_title);
        empty_state.append(&empty_desc);
        stack.add_named(&empty_state, Some("empty"));
        let list_scrolled = gtk::ScrolledWindow::builder()
            .vexpand(true)
            .hscrollbar_policy(gtk::PolicyType::Never)
            .build();
        list_scrolled.set_child(Some(&device_list));
        stack.add_named(&list_scrolled, Some("list"));
        stack.set_visible_child_name("empty");

        list_frame.set_child(Some(&stack));
        panel.append(&list_frame);
        let local_card = gtk::Box::new(gtk::Orientation::Vertical, 8);
        local_card.add_css_class("discovery-local-card");
        let heading = gtk::Label::builder()
            .label(utils::localized_text(
                "我的设备",
                "My device",
                "マイデバイス",
            ))
            .xalign(0.)
            .build();
        heading.add_css_class("heading");
        let identity = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        let symbol = gtk::Image::from_icon_name("computer-symbolic");
        crate::theme::set_icon_size(&symbol, 22);
        let local_title = gtk::Label::builder()
            .xalign(0.)
            .ellipsize(gtk::pango::EllipsizeMode::End)
            .build();
        identity.append(&symbol);
        identity.append(&local_title);
        identity.append(&gtk::Label::new(Some(utils::localized_text(
            "本机",
            "This device",
            "このデバイス",
        ))));
        let lan_actions = ["lan-share-nearby", "lan-share-qr"].map(|key| {
            let button = gtk::Button::with_label(utils::localized_text(
                "连接到本机",
                "Connect to this device",
                "この端末に接続",
            ));
            button.set_sensitive(false);
            button.set_halign(gtk::Align::Start);
            crate::desktop::landmark(&button, key);
            button
        });
        local_title.set_hexpand(true);
        identity.append(&lan_actions[0]);
        qr.widget.append(&lan_actions[1]);
        let audio_action = gtk::Button::with_label(utils::localized_text(
            "音频接收",
            "Audio reception",
            "オーディオ受信",
        ));
        crate::desktop::landmark(&audio_action, "audio-reception");
        audio_action.set_visible(false);
        local_card.append(&heading);
        identity.append(&audio_action);
        local_card.append(&identity);
        content.append(&local_card);
        let recent_connections = gtk::Box::new(gtk::Orientation::Vertical, 8);
        recent_connections.add_css_class("discovery-recent-card");
        recent_connections.set_visible(false);
        content.append(&recent_connections);
        content.append(&panel);
        scrolled.set_child(Some(&content));
        page_stack.add_named(&scrolled, Some("nearby"));
        nearby_tab.set_active(true);
        root.append(&page_stack);

        Self {
            show_details: Cell::new(true),
            hide_offline: Cell::new(false),
            connectable_only: Cell::new(false),
            optimize_memory: Cell::new(false),
            show_icons: Cell::new(true),
            widget: root,
            header: header.header,
            account_devices,
            page_stack,
            account_tab,
            local_title,
            recent_connections,
            recent_peers: RefCell::default(),
            qr_tab,
            tabs,
            qr,
            lan_actions,
            audio_action,
            messages_action,
            cloud,
            device_list,
            devices,
            stack,
            status_label: chip,
            discovery_enabled: Cell::new(true),
            panel_summary,
            on_device_activated: Rc::new(RefCell::new(None)),
        }
    }

    /// Share only the TCP listener already owned by this process.
    pub fn bind_lan_share(
        &self,
        parent: &gtk::Window,
        source: Option<std::sync::Arc<skybridge_core::p2p::LanDirectPublication>>,
        name: impl Fn() -> Option<String> + 'static,
    ) {
        super::lan_share::bind(parent, &self.lan_actions, source, Rc::new(name));
    }

    pub fn add_connection_codes(&self, controls: gtk::Box) {
        controls.add_css_class("feature-panel");
        controls.set_margin_top(16);
        controls.set_margin_start(24);
        controls.set_margin_end(24);
        controls.set_valign(gtk::Align::Start);
        let scroll = gtk::ScrolledWindow::builder()
            .vexpand(true)
            .hscrollbar_policy(gtk::PolicyType::Never)
            .child(&controls)
            .build();
        self.page_stack.add_named(&scroll, Some("code"));
        let tab = mode_tab(
            "code",
            Some(&self.account_tab),
            &self.page_stack,
            &self.status_label,
        );
        self.tabs.append(&tab);
    }
    pub fn set_local_device_name(&self, name: &str) {
        self.local_title.set_text(name);
    }

    /// A read-only history of authenticated connections never becomes a recipient selection.
    pub fn note_connected_peer(&self, id: &str, name: Option<&str>) {
        if id.is_empty() {
            return;
        }
        let mut peers = self.recent_peers.borrow_mut();
        let display = name.filter(|value| !value.is_empty()).unwrap_or(id);
        if peers
            .first()
            .is_some_and(|(peer, label)| peer == id && label == display)
        {
            return;
        }
        peers.retain(|(peer, _)| peer != id);
        peers.insert(0, (id.to_owned(), display.to_owned()));
        peers.truncate(5);
        while let Some(child) = self.recent_connections.first_child() {
            self.recent_connections.remove(&child);
        }
        let title = gtk::Label::builder()
            .label(utils::localized_text(
                "最近连接",
                "Recent connections",
                "最近の接続",
            ))
            .xalign(0.)
            .build();
        title.add_css_class("heading");
        self.recent_connections.append(&title);
        for (_, name) in peers.iter() {
            self.recent_connections.append(
                &gtk::Label::builder()
                    .label(name)
                    .xalign(0.)
                    .ellipsize(gtk::pango::EllipsizeMode::End)
                    .build(),
            );
        }
        self.recent_connections.set_visible(true);
    }

    pub fn show_pairing_options(&self) {
        self.qr_tab.set_active(true);
    }

    pub fn show_account_devices(&self) {
        self.account_tab.set_active(true);
        self.page_stack.set_visible_child_name("account");
    }

    fn set_nearby_status(&self, value: &str) {
        if self.page_stack.visible_child_name().as_deref() == Some("nearby") {
            self.status_label.set_text(value);
        }
    }

    /// Reveal advertised device metadata only when detail rows are enabled.
    pub fn show_device_details(&self, show: bool) {
        if self.show_details.replace(show) != show {
            let devices = self.devices.borrow().clone();
            self.update_devices(&devices);
        }
    }

    pub fn apply_device_presentation(&self, appearance: &crate::settings::AppearanceSettings) {
        let details = self.show_details.replace(appearance.show_device_details);
        let offline = self.hide_offline.replace(appearance.hide_offline_devices);
        let icons = self.show_icons.replace(appearance.show_device_icons);
        let changed_filter = self
            .connectable_only
            .replace(appearance.connectable_devices_only)
            != appearance.connectable_devices_only;
        if changed_filter
            || (details, offline, icons)
                != (
                    appearance.show_device_details,
                    appearance.hide_offline_devices,
                    appearance.show_device_icons,
                )
        {
            let previous = self.devices.borrow().clone();
            self.update_devices(&previous);
        }
    }

    /// Limit rendered rows while preserving the authenticated device registry and selection.
    pub fn set_memory_optimization(&self, enabled: bool) {
        if self.optimize_memory.replace(enabled) != enabled {
            let devices = self.devices.borrow().clone();
            self.update_devices(&devices);
        }
    }

    /// Update device list
    pub fn update_devices(&self, devices: &[DiscoveredDevice]) {
        *self.devices.borrow_mut() = devices.to_vec();
        // Clear existing
        while let Some(child) = self.device_list.first_child() {
            self.device_list.remove(&child);
        }

        let callback = self.on_device_activated.borrow().clone();
        let visible: Vec<_> = devices
            .iter()
            .filter(|peer| !self.hide_offline.get() || peer.is_online)
            .filter(|peer| !self.connectable_only.get() || peer.has_control_endpoint())
            .take(if self.optimize_memory.get() {
                120
            } else {
                usize::MAX
            })
            .collect();
        if visible.is_empty() {
            self.set_nearby_status(utils::text(if self.discovery_enabled.get() {
                "No peers discovered"
            } else {
                "Device discovery is disabled"
            }));
            self.panel_summary.set_text(utils::text("Empty"));
            self.stack.set_visible_child_name("empty");
        } else {
            self.set_nearby_status(utils::text("Nearby peers available"));
            self.panel_summary
                .set_text(&format!("{} {}", visible.len(), utils::text("devices")));
            self.stack.set_visible_child_name("list");

            for device in visible {
                let card = DeviceCard::with_presentation(
                    device,
                    self.show_details.get(),
                    self.show_icons.get(),
                );
                if let Some(cb) = callback.as_ref() {
                    let device_clone = device.clone();
                    let cb = cb.clone();
                    card.connect_activated(move || cb(device_clone.clone()));
                }
                self.device_list.append(&card.widget);
            }
        }
    }

    /// Set a callback to run when a device is activated.
    pub fn set_on_device_activated<F>(&self, callback: F)
    where
        F: Fn(DiscoveredDevice) + 'static,
    {
        *self.on_device_activated.borrow_mut() = Some(Rc::new(callback));
    }

    pub fn set_discovery_enabled(&self, enabled: bool) {
        self.discovery_enabled.set(enabled);
        self.set_nearby_status(utils::text(if enabled {
            "Scanning..."
        } else {
            "Device discovery is disabled"
        }));
    }

    /// Set scanning state
    pub fn set_scanning(&self, scanning: bool) {
        if scanning {
            self.set_nearby_status(utils::text("Scanning..."));
            self.panel_summary.set_text(utils::text("Scanning…"));
            if self.device_list.first_child().is_none() {
                self.stack.set_visible_child_name("empty");
            }
        } else if self.device_list.first_child().is_none() {
            self.set_nearby_status(utils::text(if self.discovery_enabled.get() {
                "No peers discovered"
            } else {
                "Device discovery is disabled"
            }));
            self.panel_summary.set_text(utils::text("Empty"));
        }
    }
}

impl Default for DevicesPage {
    fn default() -> Self {
        Self::new()
    }
}

fn matches_device_query(name: &str, query: &str) -> bool {
    name.to_lowercase().contains(query.trim())
}

#[cfg(test)]
mod tests {
    use super::matches_device_query;
    #[test]
    fn device_search_matches_names_without_changing_identity() {
        assert!(matches_device_query("MacBook Pro", "macbook"));
        assert!(matches_device_query("会议室电脑", "会议室"));
        assert!(matches_device_query("Phone", " "));
        assert!(!matches_device_query("Phone", "macbook"));
    }
}
