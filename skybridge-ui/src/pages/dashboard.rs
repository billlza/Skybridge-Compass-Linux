//! Dashboard Page
//!
//! Main control console with status overview, device discovery, and session management.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use gtk4::prelude::*;
use gtk4::{self as gtk};
use libadwaita as adw;
use libadwaita::prelude::*;

use crate::components::{
    DeviceCard, ShellVariant, build_dashboard_scaffold, dashboard_shell_header,
};
use crate::utils;
use skybridge_core::discovery::DiscoveredDevice;

type DeviceConnectCallback = Rc<dyn Fn(DiscoveredDevice)>;
type SharedDeviceConnectCallback = Rc<RefCell<Option<DeviceConnectCallback>>>;
type WebRtcHostCallback = Rc<dyn Fn(bool)>;
type SharedWebRtcHostCallback = Rc<RefCell<Option<WebRtcHostCallback>>>;
type WebRtcJoinCallback = Rc<dyn Fn(String)>;
type SharedWebRtcJoinCallback = Rc<RefCell<Option<WebRtcJoinCallback>>>;

/// Dashboard statistics
#[derive(Debug, Clone, Default)]
pub struct DashboardStats {
    /// Online devices count
    pub online_devices: u32,
    /// Active sessions count
    pub active_sessions: u32,
    /// Transfer tasks count
    pub transfer_tasks: u32,
    /// System status (0-100)
    pub system_health: Option<u32>,
}

/// Connection phase for UI status indicators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionPhase {
    /// Discovering devices (no active connection).
    Discovering,
    /// Connection in progress.
    Connecting,
    /// Handshake in progress.
    Handshaking,
    /// Connection established.
    Connected,
    /// The peer explicitly ended its session.
    Disconnected,
    /// The connection or its teardown failed.
    Failed,
}

impl ConnectionPhase {
    /// Both terminal outcomes retire the exact owner from the active session list.
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Disconnected | Self::Failed)
    }
}

/// Connection update payload for UI.
#[derive(Debug, Clone)]
pub struct ConnectionUpdate {
    /// Status message to display.
    pub message: String,
    /// Current connection phase.
    pub phase: ConnectionPhase,
    /// Connection ID if available.
    pub connection_id: Option<String>,
    /// Peer device ID if known.
    pub peer_id: Option<String>,
    /// Peer display name if known.
    pub peer_name: Option<String>,
    /// Streaming status (if any).
    pub streaming: Option<StreamingStatus>,
}

#[derive(Debug, Clone)]
pub struct StreamingStatus {
    /// True when streaming is active.
    pub active: bool,
    /// Optional human-readable status.
    pub message: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AmbientSnapshot {
    pub kind: crate::weather::WeatherKind,
    pub wind_kmh: f64,
    pub aqi: Option<u16>,
    pub estimated_aqi: bool,
    pub source: String,
    pub icon_name: &'static str,
    pub location: String,
    pub condition: String,
    pub temperature: String,
    pub humidity: String,
    pub visibility: String,
    pub wind: String,
    pub updated: String,
}

#[derive(Debug, Clone)]
struct SessionInfo {
    name: String,
    peer_id: Option<String>,
    streaming: StreamingStatus,
}

fn apply_session_update(
    sessions: &mut HashMap<String, SessionInfo>,
    update: &ConnectionUpdate,
) -> bool {
    let Some(connection_id) = update.connection_id.as_ref() else {
        return false;
    };

    let mut changed = match update.phase {
        ConnectionPhase::Connected => {
            let name = update
                .peer_name
                .clone()
                .or(update.peer_id.clone())
                .unwrap_or_else(|| connection_id.clone());
            let session = sessions
                .entry(connection_id.clone())
                .or_insert_with(|| SessionInfo {
                    name,
                    peer_id: update.peer_id.clone(),
                    streaming: StreamingStatus {
                        active: false,
                        message: None,
                    },
                });
            if let Some(name) = &update.peer_name {
                session.name = name.clone();
            }
            if let Some(peer_id) = &update.peer_id {
                session.peer_id = Some(peer_id.clone());
            }
            true
        }
        ConnectionPhase::Disconnected | ConnectionPhase::Failed => {
            sessions.remove(connection_id).is_some()
        }
        _ => false,
    };

    if let Some(streaming) = update.streaming.as_ref()
        && let Some(session) = sessions.get_mut(connection_id)
    {
        session.streaming = streaming.clone();
        changed = true;
    }
    changed
}

/// Dashboard page
pub struct DashboardPage {
    pub weather_refresh: gtk::Button,
    pub enable_weather: gtk::Button,
    weather_stack: gtk::Stack,
    weather_enable_status: gtk::Label,
    weather_icon: crate::weather::symbol::CardSymbol,
    pub account_devices: Rc<crate::pages::account_devices::AccountDevicesPanel>,
    /// Root widget
    pub widget: gtk::Box,
    /// Stats state
    stats: Rc<RefCell<DashboardStats>>,
    /// Status cards
    devices_label: gtk::Label,
    sessions_label: gtk::Label,
    transfers_label: gtk::Label,
    status_label: gtk::Label,
    status_icon: gtk::Image,
    /// Device list
    device_list: gtk::ListBox,
    /// Session list
    session_list: gtk::ListBox,
    /// Discovery status
    discovery_status: gtk::Label,
    discovery_enabled: Cell<bool>,
    /// Connection status
    connection_status: gtk::Label,
    /// Connection status dot
    connection_dot: gtk::Label,
    /// Active sessions by connection ID
    active_sessions: Rc<RefCell<HashMap<String, SessionInfo>>>,
    /// Device connect callback
    on_device_connect: SharedDeviceConnectCallback,
    on_webrtc_host: SharedWebRtcHostCallback,
    on_webrtc_join: SharedWebRtcJoinCallback,
    cross_network_code: gtk::Label,
    cross_network_peer: gtk::Label,
    cross_network_status: gtk::Label,
    /// Ambient hero labels (macOS-style overview strip)
    ambient_location: gtk::Label,
    ambient_condition: gtk::Label,
    ambient_temperature: gtk::Label,
    ambient_humidity: gtk::Label,
    ambient_visibility: gtk::Label,
    ambient_aqi: gtk::Label,
    ambient_source: gtk::Label,
    pub shell_bar: gtk::Box,
    network_speed: gtk::Label,
    network_location: gtk::Label,
    network_latency: gtk::Label,
    notifications: gtk::MenuButton,
    pub theme_menu: gtk::MenuButton,
    notification_menu: gtk::gio::Menu,
    notification_rows: RefCell<Vec<(String, String, String)>>,
    notification_badge: gtk::Label,
    ambient_wind: gtk::Label,
    ambient_updated: gtk::Label,
}

impl DashboardPage {
    /// Create a new dashboard page
    pub fn new() -> Self {
        let stats = Rc::new(RefCell::new(DashboardStats {
            online_devices: 0,
            active_sessions: 0,
            transfer_tasks: 0,
            system_health: None,
        }));

        let root = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(0)
            .css_classes(vec!["page-root".to_string(), "dashboard".to_string()])
            .build();

        // Header bar
        let header = dashboard_shell_header(
            utils::localized_text("未连接", "Disconnected", "未接続"),
            "status-disconnected",
        );
        let capsule = |title: &str, help: &str, icon: Option<&str>| {
            let pill = gtk::Box::new(gtk::Orientation::Horizontal, 6);
            pill.set_tooltip_text(Some(help));
            pill.set_valign(gtk::Align::Center);
            pill.add_css_class("dashboard-network-pill");
            let contents = gtk::Box::new(gtk::Orientation::Horizontal, 6);
            contents.set_halign(gtk::Align::Center);
            contents.set_hexpand(true);
            if let Some(name) = icon {
                let symbol = gtk::Image::from_icon_name(name);
                crate::theme::set_icon_size(&symbol, 12);
                symbol.add_css_class("network-symbol");
                contents.append(&symbol);
            }
            let label = gtk::Label::builder()
                .label(title)
                .ellipsize(gtk::pango::EllipsizeMode::End)
                .single_line_mode(true)
                .build();
            label
                .bind_property("visible", &pill, "visible")
                .sync_create()
                .build();
            contents.append(&label);
            pill.append(&contents);
            header.actions_box.prepend(&pill);
            label
        };
        let network_latency = capsule(
            "— ms",
            utils::localized_text(
                "到 SkyBridge 官网的 HTTPS 响应延迟",
                "HTTPS response time to SkyBridge",
                "SkyBridge の HTTPS 応答時間",
            ),
            Some("preferences-system-time-symbolic"),
        );
        let network_speed = capsule(
            "↓ — · ↑ —",
            utils::localized_text(
                "接收与发送速率",
                "Received and transmitted bytes per second",
                "受信と送信の速度",
            ),
            None,
        );
        let network_location = capsule(
            "IP · —",
            utils::localized_text(
                "公网 IP 所在城市",
                "City of the public IP address",
                "パブリック IP の都市",
            ),
            Some("web-browser-symbolic"),
        );
        let notifications = gtk::MenuButton::builder()
            .icon_name("preferences-system-notifications-symbolic")
            .tooltip_text(utils::localized_text("通知", "Notifications", "通知"))
            .build();
        notifications.add_css_class("flat");
        notifications.add_css_class("circular");
        let notification_menu = gtk::gio::Menu::new();
        notification_menu.append(
            Some(utils::localized_text(
                "暂无通知",
                "No notifications",
                "通知はありません",
            )),
            None,
        );
        notifications.set_menu_model(Some(&notification_menu));
        let bell = gtk::Overlay::new();
        bell.set_child(Some(&utils::image_from_icon_name(
            "preferences-system-notifications-symbolic",
        )));
        let notification_badge = gtk::Label::builder()
            .halign(gtk::Align::End)
            .valign(gtk::Align::Start)
            .visible(false)
            .build();
        notification_badge.add_css_class("notification-badge");
        bell.add_overlay(&notification_badge);
        notifications.set_child(Some(&bell));
        header.actions_box.append(&notifications);
        let theme_menu = gtk::MenuButton::builder()
            .icon_name("applications-graphics-symbolic")
            .tooltip_text(utils::localized_text(
                "主题外观",
                "Appearance",
                "テーマと外観",
            ))
            .has_frame(false)
            .build();
        theme_menu.add_css_class("circular");
        header.actions_box.append(&theme_menu);
        let connection_status = header.status_label.clone();
        let conn_dot = header.status_dot.clone();
        root.append(&header.header);

        // Main content
        let scrolled = gtk::ScrolledWindow::builder()
            .vexpand(true)
            .hscrollbar_policy(gtk::PolicyType::Never)
            .build();

        let content = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(0)
            .margin_start(24)
            .margin_end(24)
            .margin_top(24)
            .margin_bottom(24)
            .build();

        let dashboard = build_dashboard_scaffold(ShellVariant::Runtime);

        let (devices_card, devices_label) = Self::create_status_card(
            "computer-symbolic",
            utils::text("Online Devices"),
            "—",
            "card-devices",
        );
        let (sessions_card, sessions_label) = Self::create_status_card(
            "video-display-symbolic",
            utils::text("Active Sessions"),
            "0",
            "card-sessions",
        );
        let (transfers_card, transfers_label) = Self::create_status_card(
            "folder-download-symbolic",
            utils::text("Transfer Tasks"),
            "0",
            "card-transfers",
        );
        let (status_card, status_label, status_icon) = Self::create_system_status_card();

        dashboard.stats_row.append(&devices_card);
        dashboard.stats_row.append(&sessions_card);
        dashboard.stats_row.append(&transfers_card);
        dashboard.stats_row.append(&status_card);

        let (
            ambient_panel,
            ambient_location,
            ambient_condition,
            ambient_temperature,
            ambient_humidity,
            ambient_visibility,
            ambient_aqi,
            ambient_source,
            ambient_wind,
            ambient_updated,
            weather_refresh,
            weather_icon,
        ) = Self::create_ambient_panel();
        let weather_stack = gtk::Stack::new();
        weather_stack.add_named(&ambient_panel, Some("live"));
        let disabled = gtk::Box::new(gtk::Orientation::Horizontal, 16);
        disabled.add_css_class("liquid-glass-card");
        let icon = utils::image_from_icon_name("weather-overcast-symbolic");
        crate::theme::set_icon_size(&icon, 40);
        disabled.append(&icon);
        let copy = gtk::Box::new(gtk::Orientation::Vertical, 8);
        let heading = gtk::Label::builder()
            .xalign(0.)
            .label(utils::localized_text(
                "实时天气未启用",
                "Real-time weather is off",
                "リアルタイム天気はオフです",
            ))
            .build();
        heading.add_css_class("heading");
        copy.append(&heading);
        let weather_enable_status = gtk::Label::builder()
            .wrap(true)
            .xalign(0.)
            .label(utils::localized_text(
                "启用后按需读取位置并显示实时天气效果。",
                "Use your location to show current weather and its effects.",
                "位置情報から現在の天気とエフェクトを表示します。",
            ))
            .build();
        copy.append(&weather_enable_status);
        let enable_weather = gtk::Button::with_label(utils::localized_text(
            "启用实时天气",
            "Enable real-time weather",
            "リアルタイム天気を有効にする",
        ));
        enable_weather.set_halign(gtk::Align::Start);
        copy.append(&enable_weather);
        disabled.append(&copy);
        weather_stack.add_named(&disabled, Some("disabled"));
        weather_stack.set_visible_child_name("disabled");
        dashboard.hero_slot.append(&weather_stack);
        let account_devices =
            Rc::new(crate::pages::account_devices::AccountDevicesPanel::summary());
        {
            let label = devices_label.clone();
            label.set_tooltip_text(Some(utils::text(
                "Online devices in the synchronized account roster",
            )));
            account_devices.connect_online_count(move |count| {
                label.set_text(
                    &count
                        .map(|value| value.to_string())
                        .unwrap_or_else(|| "—".into()),
                );
            });
        }
        dashboard
            .widget
            .insert_child_after(&account_devices.widget, Some(&dashboard.hero_slot));

        let on_device_connect: SharedDeviceConnectCallback = Rc::new(RefCell::new(None));
        let on_webrtc_host: SharedWebRtcHostCallback = Rc::new(RefCell::new(None));
        let on_webrtc_join: SharedWebRtcJoinCallback = Rc::new(RefCell::new(None));

        // Device Discovery Panel
        let (discovery_panel, device_list, discovery_status) = Self::create_discovery_panel();
        dashboard.top_left_slot.append(&discovery_panel);

        // Quick Actions Panel
        let (quick_actions_panel, cross_network_code, cross_network_peer, cross_network_status) =
            Self::create_quick_actions_panel(
                Rc::clone(&on_webrtc_host),
                Rc::clone(&on_webrtc_join),
            );
        dashboard.bottom_left_slot.append(&quick_actions_panel);

        // Remote Sessions Panel
        let (sessions_panel, session_list) = Self::create_sessions_panel();
        dashboard.top_right_slot.append(&sessions_panel);

        let system_info_panel = Self::create_system_info_panel();
        dashboard.bottom_right_slot.append(&system_info_panel);

        content.append(&dashboard.widget);

        scrolled.set_child(Some(&content));
        root.append(&scrolled);

        Self {
            widget: root,
            shell_bar: header.header,
            weather_stack,
            enable_weather,
            weather_enable_status,
            network_speed,
            network_location,
            network_latency,
            notifications,
            theme_menu,
            notification_menu,
            notification_rows: RefCell::new(Vec::new()),
            notification_badge,
            weather_refresh,
            weather_icon,
            account_devices,
            stats,
            devices_label,
            sessions_label,
            transfers_label,
            status_label,
            status_icon,
            device_list,
            session_list,
            discovery_status,
            discovery_enabled: Cell::new(true),
            connection_status,
            connection_dot: conn_dot,
            active_sessions: Rc::new(RefCell::new(HashMap::new())),
            on_device_connect,
            on_webrtc_host,
            on_webrtc_join,
            cross_network_code,
            cross_network_peer,
            cross_network_status,

            ambient_location,
            ambient_condition,
            ambient_temperature,
            ambient_humidity,
            ambient_visibility,
            ambient_aqi,
            ambient_source,
            ambient_wind,
            ambient_updated,
        }
    }

    fn create_ambient_panel() -> (
        gtk::Box,
        gtk::Label,
        gtk::Label,
        gtk::Label,
        gtk::Label,
        gtk::Label,
        gtk::Label,
        gtk::Label,
        gtk::Label,
        gtk::Label,
        gtk::Button,
        crate::weather::symbol::CardSymbol,
    ) {
        let panel = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(20)
            .hexpand(true)
            .css_classes(vec!["liquid-glass-card".to_string()])
            .build();

        // Left side: Icon and Temp
        let left_col = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(8)
            .valign(gtk::Align::Center)
            .width_request(110)
            .build();

        let icon_box = gtk::Box::builder()
            .width_request(80)
            .height_request(80)
            .halign(gtk::Align::Center)
            .css_classes(vec!["liquid-glass-weather-icon-bg".to_string()])
            .build();
        let weather_icon = crate::weather::symbol::CardSymbol::new();
        icon_box.append(&weather_icon.widget);

        let temperature = gtk::Label::builder()
            .label("—")
            .css_classes(vec!["weather-temp".to_string()])
            .build();

        left_col.append(&icon_box);
        left_col.append(&temperature);
        panel.append(&left_col);

        // Right side: Details
        let right_col = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(6)
            .hexpand(true)
            .build();

        let loc_row = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(6)
            .build();
        let loc_icon = gtk::Image::from_icon_name("find-location-symbolic");
        loc_icon.add_css_class("status-good");
        let location = gtk::Label::builder()
            .label(utils::text("Weather"))
            .css_classes(vec!["weather-location".to_string()])
            .build();
        location.set_tooltip_text(Some(utils::text("Approximate network location")));
        let refresh_btn = gtk::Button::builder()
            .icon_name("view-refresh-symbolic")
            .css_classes(vec!["flat".to_string(), "circular".to_string()])
            .halign(gtk::Align::End)
            .hexpand(true)
            .build();
        loc_row.append(&loc_icon);
        loc_row.append(&location);
        crate::desktop::landmark(&refresh_btn, "weather-refresh");
        loc_row.append(&refresh_btn);
        right_col.append(&loc_row);

        let condition = gtk::Label::builder()
            .label(utils::text("Weather not loaded"))
            .css_classes(vec!["weather-condition".to_string()])
            .xalign(0.0)
            .build();
        right_col.append(&condition);

        let divider = gtk::Box::builder()
            .css_classes(vec!["divider-subtle".to_string()])
            .build();
        right_col.append(&divider);

        let metrics_grid = gtk::Grid::builder()
            .column_spacing(10)
            .row_spacing(10)
            .column_homogeneous(true)
            .build();

        let build_metric = |icon_name: &str,
                            label: &str,
                            val: &str,
                            color_class: &str,
                            row: i32,
                            col: i32|
         -> gtk::Label {
            let m_box = gtk::Box::builder()
                .orientation(gtk::Orientation::Horizontal)
                .spacing(6)
                .build();
            let m_icon = utils::image_from_icon_name(icon_name);
            m_icon.add_css_class(color_class);
            let m_vbox = gtk::Box::builder()
                .orientation(gtk::Orientation::Vertical)
                .spacing(2)
                .build();
            let m_lbl = gtk::Label::builder()
                .label(utils::text(label))
                .css_classes(vec!["weather-metric-lbl".to_string()])
                .xalign(0.0)
                .build();
            let m_val = gtk::Label::builder()
                .label(val)
                .css_classes(vec!["weather-metric-val".to_string()])
                .xalign(0.0)
                .build();
            m_vbox.append(&m_lbl);
            m_vbox.append(&m_val);
            m_box.append(&m_icon);
            m_box.append(&m_vbox);
            metrics_grid.attach(&m_box, col, row, 1, 1);
            m_val
        };

        let humidity = build_metric(
            "weather-showers-scattered-symbolic",
            "Humidity",
            "—",
            "status-good",
            0,
            0,
        );
        let wind = build_metric(
            "weather-windy-symbolic",
            "Wind Speed",
            "—",
            "status-excellent",
            0,
            1,
        );
        let visibility = build_metric(
            "view-reveal-symbolic",
            "Visibility",
            "—",
            "status-good",
            1,
            0,
        );
        right_col.append(&metrics_grid);

        let air_quality = build_metric("view-grid-symbolic", "AQI", "—", "weather-aqi", 1, 1);
        let footer_row = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(16)
            .build();
        let source_lbl = gtk::Label::builder()
            .label("")
            .css_classes(vec!["weather-metric-lbl".to_string()])
            .build();
        let updated = gtk::Label::builder()
            .label(utils::text("Approximate network location"))
            .css_classes(vec!["weather-metric-lbl".to_string()])
            .halign(gtk::Align::End)
            .hexpand(true)
            .build();
        footer_row.append(&source_lbl);
        footer_row.append(&updated);
        right_col.append(&footer_row);

        panel.append(&right_col);

        (
            panel,
            location,
            condition,
            temperature,
            humidity,
            visibility,
            air_quality,
            source_lbl,
            wind,
            updated,
            refresh_btn,
            weather_icon,
        )
    }

    fn create_status_card(
        icon_name: &str,
        title: &str,
        value: &str,
        css_class: &str,
    ) -> (gtk::Box, gtk::Label) {
        let card = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(6)
            .css_classes(vec!["card".to_string(), css_class.to_string()])
            .build();

        let icon = utils::image_from_icon_name(icon_name);
        crate::theme::set_icon_size(&icon, 24);
        icon.set_halign(gtk::Align::Start);
        icon.add_css_class("card-icon");
        crate::desktop::landmark(&icon, css_class);
        card.append(&icon);

        let title_label = gtk::Label::builder()
            .label(utils::text(title))
            .xalign(0.0)
            .css_classes(vec!["card-title".to_string(), "dim-label".to_string()])
            .build();
        card.append(&title_label);

        let value_label = gtk::Label::builder()
            .label(value)
            .xalign(0.0)
            .css_classes(vec!["card-value".to_string()])
            .build();
        card.append(&value_label);

        (card, value_label)
    }

    /// Create system status card
    fn create_system_status_card() -> (gtk::Box, gtk::Label, gtk::Image) {
        let card = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(6)
            .css_classes(vec!["card".to_string(), "card-status".to_string()])
            .build();

        let icon = utils::image_from_icon_name("emblem-ok-symbolic");
        crate::theme::set_icon_size(&icon, 24);
        icon.set_halign(gtk::Align::Start);
        icon.add_css_class("status-excellent");
        crate::desktop::landmark(&icon, "card-status");
        card.append(&icon);

        let title_label = gtk::Label::builder()
            .label(utils::text("System Status"))
            .xalign(0.0)
            .css_classes(vec!["card-title".to_string(), "dim-label".to_string()])
            .build();
        card.append(&title_label);

        let value_label = gtk::Label::builder()
            .label("—")
            .xalign(0.0)
            .css_classes(vec![
                "card-value".to_string(),
                "status-excellent".to_string(),
            ])
            .build();
        card.append(&value_label);

        (card, value_label, icon)
    }

    /// Create device discovery panel
    fn create_discovery_panel() -> (gtk::Box, gtk::ListBox, gtk::Label) {
        let panel = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(16)
            .hexpand(true)
            .css_classes(vec!["panel".to_string()])
            .build();

        let header = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(8)
            .build();

        let header_icon = utils::image_from_icon_name("system-search-symbolic");
        let header_title = gtk::Label::builder()
            .label(utils::text("Device Discovery"))
            .css_classes(vec!["panel-title".to_string()])
            .hexpand(true)
            .xalign(0.0)
            .build();
        header.append(&header_icon);
        header.append(&header_title);

        let header_status = gtk::Label::builder()
            .label(utils::text("Scanning…"))
            .css_classes(vec!["caption".to_string(), "page-status".to_string()])
            .build();
        header.append(&header_status);
        panel.append(&header);

        let discover = gtk::Button::with_label(utils::text("View all devices"));
        discover.set_halign(gtk::Align::Start);
        discover.set_action_name(Some("app.navigate"));
        discover.set_action_target_value(Some(&"devices".to_variant()));
        panel.append(&discover);

        let list_frame = gtk::Frame::builder()
            .css_classes(vec![
                "panel-content".to_string(),
                "discovery-panel-content".to_string(),
            ])
            .vexpand(true)
            .build();

        let device_list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(vec!["boxed-list".to_string()])
            .build();

        let empty_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .valign(gtk::Align::Center)
            .halign(gtk::Align::Center)
            .vexpand(true)
            .build();
        let empty_icon = utils::image_from_icon_name("system-search-symbolic");
        crate::theme::set_icon_size(&empty_icon, 64);
        empty_icon.add_css_class("dim-label");
        let empty_label = gtk::Label::builder()
            .label(utils::text("No Devices Found"))
            .css_classes(vec!["title-3".to_string(), "empty-state-title".to_string()])
            .build();
        let empty_subtitle = gtk::Label::builder()
            .label(utils::text("Check your network connection"))
            .css_classes(vec![
                "dim-label".to_string(),
                "empty-state-subtitle".to_string(),
            ])
            .build();
        empty_box.append(&empty_icon);
        empty_box.append(&empty_label);
        empty_box.append(&empty_subtitle);
        device_list.set_placeholder(Some(&empty_box));
        list_frame.set_child(Some(&device_list));
        panel.append(&list_frame);

        let status = gtk::Label::builder()
            .label(utils::text("Scanning…"))
            .css_classes(vec!["caption".to_string(), "page-status".to_string()])
            .xalign(0.0)
            .build();
        header_status
            .bind_property("label", &status, "label")
            .sync_create()
            .build();

        (panel, device_list, status)
    }

    /// Create remote sessions panel
    fn create_sessions_panel() -> (gtk::Box, gtk::ListBox) {
        let panel = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .css_classes(vec![
                "panel".to_string(),
                "dashboard-sessions-panel".to_string(),
            ])
            .build();

        // Panel header
        let header = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(8)
            .build();

        let header_icon = utils::image_from_icon_name("video-display-symbolic");
        let header_title = gtk::Label::builder()
            .label(utils::text("Remote Sessions"))
            .css_classes(vec!["panel-title".to_string()])
            .hexpand(true)
            .xalign(0.0)
            .build();
        header.append(&header_icon);
        header.append(&header_title);

        // New session button
        let new_btn = gtk::Button::builder()
            .icon_name("list-add-symbolic")
            .css_classes(vec![
                "flat".to_string(),
                "circular".to_string(),
                "page-header-action".to_string(),
            ])
            .tooltip_text(utils::text("New Session"))
            .build();
        new_btn.set_action_name(Some("app.navigate"));
        new_btn.set_action_target_value(Some(&"devices".to_variant()));
        header.append(&new_btn);

        panel.append(&header);

        // Session list
        let list_frame = gtk::Frame::builder()
            .css_classes(vec![
                "panel-content".to_string(),
                "remote-sessions-content".to_string(),
            ])
            .vexpand(true)
            .build();

        let session_list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(vec!["boxed-list".to_string()])
            .build();

        // Empty state placeholder
        let empty_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .valign(gtk::Align::Center)
            .halign(gtk::Align::Center)
            .vexpand(true)
            .build();

        let empty_icon = utils::image_from_icon_name("video-display-symbolic");
        crate::theme::set_icon_size(&empty_icon, 64);
        empty_icon.add_css_class("dim-label");
        empty_box.append(&empty_icon);

        let empty_label = gtk::Label::builder()
            .label(utils::text("No Active Sessions"))
            .css_classes(vec!["title-3".to_string(), "empty-state-title".to_string()])
            .build();
        empty_box.append(&empty_label);

        let empty_subtitle = gtk::Label::builder()
            .label("Start a session from Device Discovery")
            .css_classes(vec![
                "dim-label".to_string(),
                "empty-state-subtitle".to_string(),
            ])
            .build();
        empty_box.append(&empty_subtitle);

        session_list.set_placeholder(Some(&empty_box));
        list_frame.set_child(Some(&session_list));
        panel.append(&list_frame);

        (panel, session_list)
    }

    /// Update statistics display
    pub fn update_stats(&self, stats: DashboardStats) {
        self.devices_label
            .set_text(&stats.online_devices.to_string());
        self.sessions_label
            .set_text(&stats.active_sessions.to_string());
        self.transfers_label
            .set_text(&stats.transfer_tasks.to_string());

        // Update system status
        let (status_text, status_class) = match stats.system_health {
            Some(90..=100) => ("Excellent", "status-excellent"),
            Some(70..=89) => ("Good", "status-good"),
            Some(_) => ("Needs Attention", "status-fair"),
            None => ("—", "dim-label"),
        };

        self.status_label.set_text(utils::text(status_text));
        self.status_label
            .set_css_classes(&["card-value", status_class]);
        self.status_icon.set_css_classes(&[status_class]);

        *self.stats.borrow_mut() = stats;
    }

    pub fn update_transfer_count(&self, count: usize) {
        self.transfers_label.set_text(&count.to_string());
    }

    /// Update only the health indicator using measured CPU/memory utilization.
    pub fn update_notifications(&self, mut rows: Vec<(String, String, String)>) {
        rows.sort();
        if *self.notification_rows.borrow() == rows {
            return;
        }
        self.notification_menu.remove_all();
        if rows.is_empty() {
            self.notification_menu.append(
                Some(utils::localized_text(
                    "暂无通知",
                    "No notifications",
                    "通知はありません",
                )),
                None,
            );
        } else {
            for (label, action, id) in &rows {
                let item = gtk::gio::MenuItem::new(Some(label), None);
                item.set_action_and_target_value(Some(action), Some(&id.to_variant()));
                self.notification_menu.append_item(&item);
            }
        }
        self.notification_badge.set_label(&rows.len().to_string());
        self.notification_badge.set_visible(!rows.is_empty());
        self.notifications.set_tooltip_text(Some(&format!(
            "{} · {}",
            utils::localized_text("通知", "Notifications", "通知"),
            rows.len()
        )));
        *self.notification_rows.borrow_mut() = rows;
    }
    pub fn show_weather_panel(&self, enabled: bool) {
        self.weather_stack
            .set_visible_child_name(if enabled { "live" } else { "disabled" });
    }
    pub fn show_weather_enable_error(&self) {
        self.weather_enable_status.set_text(utils::localized_text(
            "无法保存天气设置",
            "Could not save weather preferences",
            "天気設定を保存できませんでした",
        ));
    }
    pub fn apply_top_bar_settings(&self, appearance: &crate::settings::AppearanceSettings) {
        self.network_location
            .set_visible(appearance.top_bar_location);
        self.network_speed
            .set_visible(appearance.show_connection_stats && appearance.top_bar_speed);
        self.network_latency
            .set_visible(appearance.show_connection_stats && appearance.top_bar_latency);
    }

    pub fn show_connection_stats(&self, visible: bool) {
        self.network_speed.set_visible(visible);
        self.network_latency.set_visible(visible);
    }

    pub fn set_network_rates(&self, rates: Option<(f64, f64)>) {
        fn speed(bytes: f64) -> String {
            if bytes >= 1_000_000. {
                format!("{:.1} MB/s", bytes / 1_000_000.)
            } else {
                format!("{:.1} KB/s", bytes / 1000.)
            }
        }
        self.network_speed.set_text(&rates.map_or_else(
            || "↓ — · ↑ —".into(),
            |(down, up)| format!("↓ {} · ↑ {}", speed(down), speed(up)),
        ));
    }
    pub fn set_network_location(&self, city: Option<&str>, proxy: Option<bool>) {
        use crate::utils::localized_text as tr;
        let route = match proxy {
            Some(true) => tr("代理", "Proxy", "プロキシ"),
            Some(false) => tr("直连", "Direct", "直接"),
            None => tr("代理未知", "Proxy unknown", "プロキシ不明"),
        };
        self.network_location.set_text(&format!(
            "IP · {} · {route}",
            city.unwrap_or_else(|| tr("不可用", "Unavailable", "取得不可"))
        ));
        self.network_location.set_tooltip_text(Some(tr(
            "IP 所在城市及到 SkyBridge 服务的系统代理状态",
            "IP city and system proxy route to SkyBridge",
            "IP の都市と SkyBridge へのシステムプロキシ経路",
        )));
    }
    pub fn set_network_latency(&self, ms: Option<u64>) {
        self.network_latency.set_text(&ms.map_or_else(
            || utils::localized_text("延迟不可用", "Latency unavailable", "遅延取得不可").into(),
            |n| format!("{n} ms"),
        ));
    }
    pub fn update_system_load(&self, cpu: Option<f64>, memory: Option<f64>) {
        let health = cpu.zip(memory).map(|(cpu, memory)| {
            if cpu < 50.0 && memory < 70.0 {
                100
            } else if cpu < 80.0 && memory < 85.0 {
                80
            } else {
                50
            }
        });
        let mut stats = self.stats.borrow().clone();
        stats.system_health = health;
        // Other live counters have independent event owners.
        let (text, class) = match health {
            Some(100) => ("Excellent", "status-excellent"),
            Some(80) => ("Good", "status-good"),
            Some(_) => ("Needs Attention", "status-fair"),
            None => ("—", "dim-label"),
        };
        self.status_label.set_text(utils::text(text));
        self.status_label.set_css_classes(&["card-value", class]);
        self.status_icon.set_css_classes(&[class]);
        *self.stats.borrow_mut() = stats;
    }

    /// Clear unavailable weather instead of retaining stale values as current.
    pub fn set_weather_status(&self, status: &str) {
        for label in [
            &self.ambient_temperature,
            &self.ambient_humidity,
            &self.ambient_visibility,
            &self.ambient_aqi,
            &self.ambient_wind,
        ] {
            label.set_text("—");
        }
        self.weather_icon.update(
            crate::weather::WeatherKind::Cloudy,
            crate::weather::WeatherKind::Cloudy.icon(),
        );
        self.ambient_source.set_text("");
        self.ambient_location.set_text(utils::text("Weather"));
        self.ambient_condition.set_text(status);
        self.ambient_updated.set_text("");
    }

    /// Called only after the runtime applies the discovery setting.
    pub fn set_discovery_enabled(&self, enabled: bool) {
        self.discovery_enabled.set(enabled);
        self.discovery_status.set_text(utils::text(if enabled {
            "Scanning..."
        } else {
            "Device discovery is disabled"
        }));
        if self.active_sessions.borrow().is_empty() {
            self.connection_status.set_text(utils::text(if enabled {
                "Searching for nearby devices"
            } else {
                "Disconnected"
            }));
        }
    }

    /// Update device list
    pub fn update_devices(&self, devices: &[DiscoveredDevice]) {
        // Clear existing
        while let Some(child) = self.device_list.first_child() {
            self.device_list.remove(&child);
        }

        // Update count
        let online_count = devices.iter().filter(|d| d.is_online).count() as u32;

        let callback = self.on_device_connect.borrow().clone();
        // Add device rows
        for device in devices.iter().filter(|d| d.is_online) {
            let row = Self::create_device_row(device, callback.as_ref().cloned());
            self.device_list.append(&row);
        }

        // Update status
        if devices.is_empty() {
            self.discovery_status
                .set_text(utils::text(if self.discovery_enabled.get() {
                    "Scanning..."
                } else {
                    "Device discovery is disabled"
                }));
        } else {
            self.discovery_status
                .set_text(&format!("Found {} device(s)", online_count));
        }
    }

    /// Update connection status and session list.
    pub fn update_connection_status(&self, update: ConnectionUpdate) {
        self.connection_status
            .set_text(utils::text(&update.message));
        let refresh_sessions = {
            let mut sessions = self.active_sessions.borrow_mut();
            apply_session_update(&mut sessions, &update)
        };

        if refresh_sessions {
            self.refresh_sessions();
        }
        self.apply_connection_phase(update.phase);
    }

    pub(super) fn connected_peers(&self) -> Vec<(String, String)> {
        self.active_sessions
            .borrow()
            .iter()
            .filter_map(|(session, info)| {
                let peer = info.peer_id.as_ref()?;
                let label = if info.name.is_empty() || &info.name == session {
                    peer
                } else {
                    &info.name
                };
                Some((peer.clone(), label.clone()))
            })
            .collect()
    }

    /// Project only sessions whose existing media owner has activated streaming.
    pub fn remote_sessions(&self) -> Vec<super::RemoteSessionSummary> {
        let sessions = self.active_sessions.borrow();
        let mut result: Vec<_> = sessions
            .iter()
            .filter(|(_, info)| info.streaming.active)
            .map(|(id, info)| super::RemoteSessionSummary {
                connection_id: id.clone(),
                title: info.name.clone(),
                subtitle: info.peer_id.clone().unwrap_or_else(|| id.clone()),
                state: info
                    .streaming
                    .message
                    .clone()
                    .unwrap_or_else(|| utils::text("Session ready").into()),
            })
            .collect();
        result.sort_by(|a, b| a.connection_id.cmp(&b.connection_id));
        result
    }

    pub fn is_stream_active(&self, id: &str) -> bool {
        self.active_sessions
            .borrow()
            .get(id)
            .is_some_and(|info| info.streaming.active)
    }

    /// Both discovery surfaces share the same presentation and route availability.
    fn create_device_row(
        device: &DiscoveredDevice,
        on_connect: Option<Rc<dyn Fn(DiscoveredDevice)>>,
    ) -> gtk::Button {
        let row = DeviceCard::new(device);
        if let Some(callback) = on_connect {
            let device = device.clone();
            row.connect_activated(move || callback(device.clone()));
        }
        row.widget
    }

    /// Set a callback for device connect actions.
    pub fn set_on_device_connect<F>(&self, callback: F)
    where
        F: Fn(DiscoveredDevice) + 'static,
    {
        *self.on_device_connect.borrow_mut() = Some(Rc::new(callback));
    }

    pub fn set_ambient_snapshot(&self, snapshot: &AmbientSnapshot) {
        self.weather_icon.update(snapshot.kind, snapshot.icon_name);
        self.ambient_aqi.set_text(
            &snapshot
                .aqi
                .map_or_else(|| "—".into(), |aqi| aqi.to_string()),
        );
        self.ambient_source.set_text(&snapshot.source);
        self.ambient_location.set_text(&snapshot.location);
        self.ambient_condition
            .set_text(utils::text(&snapshot.condition));
        self.ambient_temperature.set_text(&snapshot.temperature);
        self.ambient_humidity.set_text(&snapshot.humidity);
        self.ambient_visibility.set_text(&snapshot.visibility);
        self.ambient_wind.set_text(&snapshot.wind);
        self.ambient_updated.set_text(&snapshot.updated);
    }

    /// Set connection status
    pub fn set_connection_status(&self, status: &str, connected: bool) {
        self.connection_status.set_text(status);
        let phase = if connected {
            ConnectionPhase::Connected
        } else {
            ConnectionPhase::Discovering
        };
        self.apply_connection_phase(phase);
    }

    /// Set discovery status
    pub fn set_discovery_status(&self, status: &str) {
        self.discovery_status.set_text(status);
    }

    fn apply_connection_phase(&self, phase: ConnectionPhase) {
        if phase == ConnectionPhase::Discovering && self.active_sessions.borrow().is_empty() {
            self.connection_status.set_text(utils::localized_text(
                "未连接",
                "Disconnected",
                "未接続",
            ));
        }
        let (label_class, dot_class) = match phase {
            ConnectionPhase::Connected => ("status-connected", "status-connected"),
            ConnectionPhase::Disconnected if !self.active_sessions.borrow().is_empty() => {
                ("dim-label", "status-connected")
            }
            ConnectionPhase::Disconnected => ("dim-label", "dim-label"),
            ConnectionPhase::Failed => ("status-disconnected", "status-disconnected"),
            ConnectionPhase::Discovering if self.active_sessions.borrow().is_empty() => {
                ("status-disconnected", "status-disconnected")
            }
            ConnectionPhase::Discovering
            | ConnectionPhase::Connecting
            | ConnectionPhase::Handshaking => ("dim-label", "status-discovering"),
        };

        self.connection_status.set_css_classes(&[label_class]);
        self.connection_dot
            .set_css_classes(&["status-indicator", dot_class]);
    }

    fn refresh_sessions(&self) {
        while let Some(child) = self.session_list.first_child() {
            self.session_list.remove(&child);
        }

        let sessions = self.active_sessions.borrow();
        self.sessions_label.set_text(&sessions.len().to_string());

        for (connection_id, info) in sessions.iter() {
            let subtitle = info.peer_id.as_deref().unwrap_or(connection_id);
            let row = Self::create_session_row(&info.name, subtitle, &info.streaming);
            self.session_list.append(&row);
        }
    }

    fn create_session_row(
        title: &str,
        subtitle: &str,
        streaming: &StreamingStatus,
    ) -> adw::ActionRow {
        let row = adw::ActionRow::builder()
            .title(title)
            .subtitle(subtitle)
            .activatable(false)
            .build();

        let status_text = streaming
            .message
            .clone()
            .unwrap_or_else(|| "Streaming".to_string());
        let (label_text, label_class) = if streaming.active {
            (status_text, "status-connected")
        } else {
            ("Connected".to_string(), "dim-label")
        };
        let status = gtk::Label::builder()
            .label(&label_text)
            .css_classes(vec![label_class.to_string(), "caption".to_string()])
            .build();
        row.add_suffix(&status);

        row
    }

    fn create_quick_actions_panel(
        on_webrtc_host: SharedWebRtcHostCallback,
        on_webrtc_join: SharedWebRtcJoinCallback,
    ) -> (gtk::Box, gtk::Label, gtk::Label, gtk::Label) {
        let panel = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(16)
            .css_classes(vec![
                "panel".to_string(),
                "dashboard-quick-actions-panel".to_string(),
            ])
            .build();

        let header = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(8)
            .build();

        let header_icon = utils::image_from_icon_name("view-app-grid-symbolic");
        let header_title = gtk::Label::builder()
            .label(utils::text("Quick Actions"))
            .css_classes(vec!["panel-title".to_string()])
            .hexpand(true)
            .xalign(0.0)
            .build();
        header.append(&header_icon);
        header.append(&header_title);
        panel.append(&header);

        let grid = gtk::Grid::builder()
            .column_spacing(12)
            .row_spacing(12)
            .row_homogeneous(true)
            .column_homogeneous(true)
            .hexpand(true)
            .build();

        let scan_btn = gtk::Button::builder()
            .label(utils::text("Scan Devices"))
            .icon_name("system-search-symbolic")
            .css_classes(vec![
                "quick-action-button".to_string(),
                "action-blue".to_string(),
            ])
            .build();

        let transfer_btn = gtk::Button::builder()
            .label(utils::text("File Transfer"))
            .icon_name("folder-symbolic")
            .css_classes(vec![
                "quick-action-button".to_string(),
                "action-orange".to_string(),
            ])
            .build();

        let monitor_btn = gtk::Button::builder()
            .label(utils::text("System Monitor"))
            .icon_name("utilities-system-monitor-symbolic")
            .css_classes(vec![
                "quick-action-button".to_string(),
                "action-green".to_string(),
            ])
            .build();

        let settings_btn = gtk::Button::builder()
            .label(utils::text("Settings"))
            .icon_name("preferences-system-symbolic")
            .css_classes(vec![
                "quick-action-button".to_string(),
                "action-gray".to_string(),
            ])
            .build();

        scan_btn.set_action_name(Some("app.navigate"));
        scan_btn.set_action_target_value(Some(&"devices".to_variant()));
        grid.attach(&scan_btn, 0, 0, 1, 1);
        transfer_btn.set_action_name(Some("app.navigate"));
        transfer_btn.set_action_target_value(Some(&"transfers".to_variant()));
        grid.attach(&transfer_btn, 1, 0, 1, 1);
        monitor_btn.set_action_name(Some("app.navigate"));
        monitor_btn.set_action_target_value(Some(&"monitoring".to_variant()));
        grid.attach(&monitor_btn, 0, 1, 1, 1);
        settings_btn.set_action_name(Some("app.navigate"));
        settings_btn.set_action_target_value(Some(&"settings".to_variant()));
        grid.attach(&settings_btn, 1, 1, 1, 1);

        panel.append(&grid);

        let separator = gtk::Separator::new(gtk::Orientation::Horizontal);
        panel.append(&separator);
        let (controls, code, peer, status) =
            Self::build_connection_controls(on_webrtc_host, on_webrtc_join);
        panel.append(&controls);
        (panel, code, peer, status)
    }

    pub fn connection_code_controls(&self) -> gtk::Box {
        let (panel, code, peer, status) = Self::build_connection_controls(
            self.on_webrtc_host.clone(),
            self.on_webrtc_join.clone(),
        );
        for (source, target) in [
            (&self.cross_network_code, &code),
            (&self.cross_network_peer, &peer),
            (&self.cross_network_status, &status),
        ] {
            source
                .bind_property("label", target, "label")
                .sync_create()
                .build();
        }
        panel
    }

    fn build_connection_controls(
        on_webrtc_host: SharedWebRtcHostCallback,
        on_webrtc_join: SharedWebRtcJoinCallback,
    ) -> (gtk::Box, gtk::Label, gtk::Label, gtk::Label) {
        let panel = gtk::Box::new(gtk::Orientation::Vertical, 12);
        let cross_network_title = gtk::Label::builder()
            .label(utils::localized_text(
                "连接码",
                "Connection code",
                "接続コード",
            ))
            .xalign(0.0)
            .css_classes(vec!["title-4".to_string()])
            .build();
        panel.append(&cross_network_title);

        let cross_network_code = gtk::Label::builder()
            .label(utils::text("No active connection code"))
            .xalign(0.0)
            .selectable(true)
            .css_classes(vec!["caption".to_string()])
            .build();
        let cross_network_peer = gtk::Label::builder()
            .label(utils::localized_text(
                "等待对端设备",
                "Waiting for the other device",
                "相手のデバイスを待機中",
            ))
            .xalign(0.0)
            .ellipsize(gtk::pango::EllipsizeMode::End)
            .css_classes(vec!["caption".to_string(), "dim-label".to_string()])
            .build();
        let cross_network_status = gtk::Label::builder()
            .label("Idle")
            .xalign(0.0)
            .wrap(true)
            .css_classes(vec!["caption".to_string(), "dim-label".to_string()])
            .build();
        panel.append(&cross_network_code);
        panel.append(&cross_network_status);
        let details = gtk::Expander::builder()
            .label(utils::localized_text(
                "高级详情",
                "Advanced details",
                "詳細",
            ))
            .child(&cross_network_peer)
            .build();
        panel.append(&details);

        let connection_row = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(8)
            .build();
        let host_button = gtk::Button::builder()
            .label(utils::localized_text(
                "生成连接码",
                "Create code",
                "コードを作成",
            ))
            .css_classes(vec!["suggested-action".to_string()])
            .build();
        let join_entry = gtk::Entry::builder()
            .placeholder_text(utils::localized_text(
                "输入对方的连接码",
                "Enter the other device’s connection code",
                "相手の接続コードを入力",
            ))
            .hexpand(true)
            .max_length(10)
            .build();
        let join_button = gtk::Button::builder()
            .label(utils::localized_text("连接", "Connect", "接続"))
            .build();
        join_button.set_sensitive(false);
        let button = join_button.downgrade();
        join_entry.connect_changed(move |entry| {
            if let Some(button) = button.upgrade() {
                button.set_sensitive(!entry.text().trim().is_empty());
            }
        });
        connection_row.append(&host_button);
        connection_row.append(&join_entry);
        connection_row.append(&join_button);
        panel.append(&connection_row);

        {
            let callback = Rc::clone(&on_webrtc_host);
            host_button.connect_clicked(move |_| {
                if let Some(callback) = callback.borrow().as_ref() {
                    callback(false);
                }
            });
        }
        {
            let callback = Rc::clone(&on_webrtc_join);
            let entry = join_entry.clone();
            join_button.connect_clicked(move |_| {
                let code = entry.text().trim().to_string();
                if !code.is_empty()
                    && let Some(callback) = callback.borrow().as_ref()
                {
                    callback(code);
                }
            });
        }
        {
            let callback = Rc::clone(&on_webrtc_join);
            join_entry.connect_activate(move |entry| {
                let code = entry.text().trim().to_string();
                if !code.is_empty()
                    && let Some(callback) = callback.borrow().as_ref()
                {
                    callback(code);
                }
            });
        }

        (
            panel,
            cross_network_code,
            cross_network_peer,
            cross_network_status,
        )
    }

    fn create_system_info_panel() -> gtk::Box {
        let panel = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(16)
            .css_classes(vec![
                "panel".to_string(),
                "dashboard-system-info-panel".to_string(),
            ])
            .build();

        let header = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(8)
            .build();
        let header_icon = utils::image_from_icon_name("cpu-symbolic");
        let header_title = gtk::Label::builder()
            .label("System Performance")
            .css_classes(vec!["panel-title".to_string()])
            .hexpand(true)
            .xalign(0.0)
            .build();
        header.append(&header_icon);
        header.append(&header_title);
        panel.append(&header);

        let content_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .build();

        let arch_row = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(8)
            .build();
        let arch_info = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(4)
            .build();
        let arch_label = gtk::Label::builder()
            .label("Processor Architecture")
            .css_classes(vec!["caption".to_string(), "dim-label".to_string()])
            .xalign(0.0)
            .build();
        let arch_val = gtk::Label::builder()
            .label(std::env::consts::ARCH)
            .css_classes(vec!["title-3".to_string(), "status-excellent".to_string()])
            .xalign(0.0)
            .build();
        arch_info.append(&arch_label);
        arch_info.append(&arch_val);

        let opt_info = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(4)
            .halign(gtk::Align::End)
            .hexpand(true)
            .build();
        let opt_icon = gtk::Image::from_icon_name("weather-storm-symbolic");
        opt_icon.add_css_class("status-warning");
        let opt_label = gtk::Label::builder()
            .label(utils::text("Linux desktop"))
            .css_classes(vec!["caption".to_string(), "status-warning".to_string()])
            .build();
        opt_info.append(&opt_icon);
        opt_info.append(&opt_label);

        arch_row.append(&arch_info);
        arch_row.append(&opt_info);
        content_box.append(&arch_row);

        let cores_row = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(20)
            .build();

        let cores_count = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let p_core = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(4)
            .build();
        let p_core_label = gtk::Label::builder()
            .label("Total Cores")
            .css_classes(vec!["caption".to_string(), "dim-label".to_string()])
            .xalign(0.0)
            .build();
        let p_core_val = gtk::Label::builder()
            .label(cores_count.to_string())
            .css_classes(vec!["title-3".to_string(), "action-blue".to_string()])
            .xalign(0.0)
            .build();
        p_core.append(&p_core_label);
        p_core.append(&p_core_val);
        cores_row.append(&p_core);

        content_box.append(&cores_row);

        let opt_check_row = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(4)
            .build();
        let opt_check_icon = gtk::Image::from_icon_name("emblem-ok-symbolic");
        opt_check_icon.add_css_class("status-excellent");
        let opt_check_label = gtk::Label::builder()
            .label(utils::text("Available logical processors"))
            .css_classes(vec!["caption".to_string(), "dim-label".to_string()])
            .build();
        opt_check_row.append(&opt_check_icon);
        opt_check_row.append(&opt_check_label);
        content_box.append(&opt_check_row);

        panel.append(&content_box);
        panel
    }
}

impl Default for DashboardPage {
    fn default() -> Self {
        Self::new()
    }
}

impl DashboardPage {
    pub fn set_cross_network_code(&self, code: &str) {
        if code.is_empty() {
            self.cross_network_code
                .set_text(utils::text("No active connection code"));
            self.cross_network_peer.set_text("");
            self.cross_network_status
                .set_text(utils::text("Session ended"));
        } else {
            self.cross_network_code
                .set_text(&format!("Connection code: {code}"));
        }
    }
    pub fn set_cross_network_peer_hint(
        &self,
        code: &str,
        peer_id: Option<&str>,
        peer_fingerprint: Option<&str>,
    ) {
        let peer = peer_id.unwrap_or("unresolved peer");
        let fingerprint = peer_fingerprint.unwrap_or("unresolved fingerprint");
        self.cross_network_peer
            .set_text(&format!("{code} · {peer} · {fingerprint}"));
    }
    pub fn set_cross_network_room_status(&self, code: &str, status: &str) {
        self.cross_network_status
            .set_text(&format!("{code}: {status}"));
    }
    pub fn set_on_webrtc_host<F>(&self, callback: F)
    where
        F: Fn(bool) + 'static,
    {
        *self.on_webrtc_host.borrow_mut() = Some(Rc::new(callback));
    }
    pub fn set_on_webrtc_join<F>(&self, callback: F)
    where
        F: Fn(String) + 'static,
    {
        *self.on_webrtc_join.borrow_mut() = Some(Rc::new(callback));
    }
    /// Invoke the same session owner as the dashboard's Host button.
    pub fn trigger_webrtc_host(&self) {
        self.host_invitation(false);
    }
    pub fn host_invitation(&self, qr: bool) {
        if let Some(callback) = self.on_webrtc_host.borrow().as_ref() {
            callback(qr);
        }
    }
    pub fn trigger_webrtc_join(&self, code: impl Into<String>) {
        if let Some(callback) = self.on_webrtc_join.borrow().as_ref() {
            callback(code.into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_connection_update_removes_the_active_session_exactly() {
        let mut sessions = HashMap::new();
        let connection_id = "quic-terminal-owner".to_string();
        assert!(apply_session_update(
            &mut sessions,
            &ConnectionUpdate {
                message: "connected".to_string(),
                phase: ConnectionPhase::Connected,
                connection_id: Some(connection_id.clone()),
                peer_id: Some("peer-id".to_string()),
                peer_name: None,
                streaming: None,
            },
        ));
        assert_eq!(sessions.len(), 1);

        assert!(apply_session_update(
            &mut sessions,
            &ConnectionUpdate {
                message: "closed".to_string(),
                phase: ConnectionPhase::Failed,
                connection_id: Some(connection_id.clone()),
                peer_id: None,
                peer_name: None,
                streaming: None,
            },
        ));
        assert!(sessions.is_empty());
        assert!(!apply_session_update(
            &mut sessions,
            &ConnectionUpdate {
                message: "duplicate close".to_string(),
                phase: ConnectionPhase::Failed,
                connection_id: Some(connection_id),
                peer_id: None,
                peer_name: None,
                streaming: None,
            },
        ));
    }
}
