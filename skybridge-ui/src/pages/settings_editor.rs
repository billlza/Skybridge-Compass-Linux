//! Native controls submit one typed change; the application applies it to its latest state.
use super::settings_symbols::Symbol;
use crate::{
    settings::{AppSettings, AppearanceMode},
    utils::localized_text as tr,
};
use gtk4::{self as gtk, prelude::*};
use libadwaita::{self as adw, prelude::*};
use std::{
    cell::{Cell, RefCell},
    path::PathBuf,
    rc::Rc,
};

#[derive(Clone, Debug)]
pub enum SettingsChange {
    Interface(crate::settings::InterfacePreferences),
    Portable(crate::settings::PortablePreferences),
    Appearance(AppearanceMode),
    Language(crate::settings::InterfaceLanguage),
    Notifications(bool),
    ShowDeviceDetails(bool),
    ShowConnectionStats(bool),
    RealtimeWeather(bool),
    Wallpaper(crate::settings::WallpaperTheme),
    Animations(bool),
    Glass(bool),
    BackgroundImage(PathBuf),
    DeviceName(String),
    AutoConnectPairedDevices(bool),
    StartOnLogin(bool),
    ShowTray(bool),
    MinimizeToTray(bool),
    Mdns(bool),
    WebRtc(bool),
    CompactMode(bool),
    Accent(Option<[u8; 3]>),
    LogLevel(crate::settings::LogLevel),
    PerformanceMode(crate::settings::PerformanceMode),
    TopBarLocation(bool),
    TopBarSpeed(bool),
    TopBarLatency(bool),
    HideOffline(bool),
    DeviceIcons(bool),
    ConnectableOnly(bool),
    OptimizeMemory(bool),
    LiveMetrics(bool),
    MediaHardwareAcceleration(bool),
    ShowHud(bool),
    HudFps(bool),
    HudMemory(bool),
    HudCorner(crate::HudCorner),
    ShowPeerSignal(bool),
    SortPeerSignal(bool),
    MinimumPeerRssi(Option<i16>),
    PeerSignalHistory(u32),
    ShowBluetoothRssi(bool),
    SortBluetoothRssi(bool),
    MinimumBluetoothRssi(Option<i16>),
    ScanAtStart(bool),
    BackgroundScan(bool),
    BluetoothWeight(u32),
    WebRtcLimit(u32),
    DialRetries(u32),
    HiddenWifi(bool),
    AddService(String),
    RemoveService(String),
    AutoAppleTv(bool),
    ShowHomePod(bool),
    ThirdPartyAirplay(bool),
    FastWifi(bool),
    WifiTimeout(u32),
    ScanInterval(u32),
    DiscoveryTimeout(u32),
    PreferIpv6(bool),
    ConnectTimeout(u32),
    Resolution(crate::VideoResolution),
    FullscreenPreview(bool),
    DisplayCompression(u32),
    RemoteBandwidthLimit(u32),
    AdaptiveBitrate(bool),
    AdaptiveBandwidth(bool),
    TrackpadGestures(bool),
    RemoteFileTransfer(bool),
    PointerSensitivity(u32),
    ScrollSensitivity(u32),
    MouseAcceleration(bool),
    ContextMenu(bool),
    DoubleClickInterval(u32),
    PreferAppleEncoder(bool),
    RemotePreset(skybridge_core::remote::EncoderPreset),
    VideoProfile(String),
    TransferChunkKiB(u32),
    TransferNotifications(bool),
    ResumeTransfers(bool),
    ReceiveClassic(bool),
    ClassicRetries(u32),
    KeepTransferHistory(bool),
    KeepAwake(bool),
    ScanFiles(bool),
    ScanLevel(skybridge_core::transfer::FileScanLevel),
    ThrottleAlerts(bool),
    TransferRate(u32),
    HardwareEncoding(bool),
    EncoderQuality(u32),
    CaptureCursor(bool),
    MonitorRealtime(bool),
    MonitorTrends(bool),
    HistoryDays(u32),
    HistoryPoints(u32),
    MonitorChart(crate::settings::MonitorChart),
    ResetMonitoring,
    ResetNetworkPreferences,
    ResetRemotePreferences,
    VerboseLogging(bool),
    NetworkStageLog(bool),
    HandshakeMode(crate::DesktopHandshakeMode),
    WebRtcSuite(Option<crate::WebRtcPqcSuite>),
    MonitorInterval(u32),
    MonitorCpu(bool),
    MonitorMemory(bool),
    MonitorNetwork(bool),
    MonitorTemperature(bool),
    MonitorDisk(bool),
    MonitorFan(bool),
    TemperatureAlerts(bool),
    FanAlerts(bool),
    DiskThreshold(u32),
    FanThreshold(u32),
    MonitorAlerts(bool),
    MonitorSound(bool),
    MonitorNotify(bool),
    SamplingPrecision(crate::settings::SamplingPrecision),
    CpuThreshold(u32),
    MemoryThreshold(u32),
    TemperatureThreshold(u32),
    SaveLocation(PathBuf),
    ParallelTransfers(usize),
    VideoBitrate(u32),
    VideoFramerate(u32),
    KeyFrameInterval(u32),
    LowLatency(bool),
    ClipboardSync(bool),
    AudioRedirection(bool),
    DesktopUdpTransport(bool),
    RemoteAudioMode(skybridge_core::media::AudioMode),
    ScreenSharing(bool),
    RemoteControl(bool),
}
impl SettingsChange {
    /// Change only the selected preference, preserving unrelated concurrent updates.
    pub fn apply(&self, settings: &mut AppSettings) -> Result<(), String> {
        match self {
            Self::SaveLocation(path) if !path.is_absolute() => {
                return Err(tr(
                    "接收文件夹必须是绝对路径",
                    "Receive folder must be an absolute path",
                    "受信先には絶対パスを指定してください",
                )
                .into());
            }
            Self::DeviceName(name) if name.len() > 255 || name.chars().any(char::is_control) => {
                return Err(tr(
                    "设备名称无效",
                    "Invalid device name",
                    "デバイス名が無効です",
                )
                .into());
            }
            _ => {}
        }
        match self {
            Self::AddService(name) => {
                let kind = skybridge_core::discovery::service_type(name)?;
                if settings.network.custom_services.iter().any(|s| {
                    skybridge_core::discovery::service_type(s).as_deref() == Ok(kind.as_str())
                }) {
                    return Err(tr(
                        "服务已存在",
                        "Service type already exists",
                        "サービスが既に存在します",
                    )
                    .into());
                }
                settings.network.custom_services.push(kind);
            }
            Self::RemoveService(name) => {
                let kind = skybridge_core::discovery::service_type(name)?;
                let old = settings.network.custom_services.len();
                settings.network.custom_services.retain(|s| {
                    skybridge_core::discovery::service_type(s).as_deref() != Ok(kind.as_str())
                });
                if old == settings.network.custom_services.len() {
                    return Err("service type is no longer present".into());
                }
            }
            Self::AutoAppleTv(v) => settings.network.discover_apple_tv = *v,
            Self::ShowHomePod(v) => settings.network.show_homepod = *v,
            Self::ThirdPartyAirplay(v) => settings.network.show_third_party_airplay = *v,
            Self::HiddenWifi(value) => settings.network.show_hidden_wifi = *value,
            Self::FastWifi(value) => settings.network.prefer_fast_wifi = *value,
            Self::WifiTimeout(value) => settings.network.wifi_scan_timeout_secs = *value,
            Self::BluetoothWeight(v) => {
                settings.appearance.bluetooth_weight_percent =
                    u8::try_from(*v).map_err(|_| "invalid signal weight")?;
            }
            Self::WebRtcLimit(v) => {
                settings.network.webrtc_session_limit =
                    u8::try_from(*v).map_err(|_| "invalid session limit")?;
            }
            Self::BackgroundScan(v) => settings.network.scan_when_hidden = *v,
            Self::DialRetries(v) => {
                if *v > 3 {
                    return Err("at most three transport retries are supported".into());
                }
                settings.network.dial_retries = *v as u8;
            }
            Self::ScanAtStart(value) => settings.network.scan_at_start = *value,
            Self::ScanInterval(value) => settings.network.scan_interval_secs = *value,
            Self::DiscoveryTimeout(value) => settings.network.discovery_timeout_secs = *value,
            Self::ShowPeerSignal(value) => settings.appearance.peer_signal.show = *value,
            Self::SortPeerSignal(value) => settings.appearance.peer_signal.sort = *value,
            Self::MinimumPeerRssi(value) => settings.appearance.peer_signal.minimum_dbm = *value,
            Self::PeerSignalHistory(value) => {
                settings.appearance.peer_signal.history_percent =
                    u8::try_from(*value).map_err(|_| "invalid signal history weight")?
            }
            Self::ShowBluetoothRssi(value) => settings.appearance.show_bluetooth_rssi = *value,
            Self::SortBluetoothRssi(value) => settings.appearance.sort_bluetooth_by_signal = *value,
            Self::MinimumBluetoothRssi(value) => {
                settings.appearance.minimum_bluetooth_rssi = *value
            }
            Self::OptimizeMemory(v) => settings.monitoring.optimize_memory = *v,
            Self::MediaHardwareAcceleration(value) => {
                settings.developer.media_hardware_acceleration = *value
            }
            Self::LiveMetrics(v) => settings.developer.live_metrics = *v,
            Self::ShowHud(v) => settings.developer.show_hud = *v,
            Self::HudFps(v) => settings.developer.hud_fps = *v,
            Self::HudMemory(v) => settings.developer.hud_memory = *v,
            Self::HudCorner(v) => settings.developer.hud_corner = *v,
            Self::ConnectableOnly(value) => settings.appearance.connectable_devices_only = *value,
            Self::PreferIpv6(value) => settings.network.prefer_ipv6 = *value,
            Self::ConnectTimeout(value) => {
                if !(1..=120).contains(value) {
                    return Err(tr(
                        "连接超时须在 1 至 120 秒之间",
                        "Connection timeout must be 1–120 seconds",
                        "接続タイムアウトは1～120秒です",
                    )
                    .into());
                }
                settings.network.connection_timeout_secs = *value;
            }
            Self::Resolution(value) => settings.remote_desktop.resolution = *value,
            Self::FullscreenPreview(value) => settings.remote_desktop.fullscreen_preview = *value,
            Self::DisplayCompression(value) => {
                settings.remote_desktop.display_compression_percent =
                    Some(u8::try_from(*value).map_err(|_| "invalid display compression")?)
            }
            Self::RemoteBandwidthLimit(value) => {
                settings.remote_desktop.bandwidth_limit_mbps = *value
            }
            Self::AdaptiveBitrate(value) => settings.remote_desktop.adaptive_bitrate = *value,
            Self::AdaptiveBandwidth(value) => settings.remote_desktop.adaptive_bandwidth = *value,
            Self::RemoteFileTransfer(value) => {
                settings.remote_desktop.enable_file_transfer = *value
            }
            Self::TrackpadGestures(value) => settings.remote_desktop.trackpad_gestures = *value,
            Self::MouseAcceleration(value) => settings.remote_desktop.mouse_acceleration = *value,
            Self::ContextMenu(value) => settings.remote_desktop.context_menu = *value,
            Self::ScrollSensitivity(value) => {
                settings.remote_desktop.scroll_sensitivity_tenths =
                    u8::try_from(*value).map_err(|_| "invalid scroll sensitivity")?
            }
            Self::DoubleClickInterval(value) => {
                settings.remote_desktop.double_click_interval_ms =
                    u16::try_from(*value).map_err(|_| "invalid double click interval")?
            }
            Self::PointerSensitivity(value) => {
                settings.remote_desktop.mouse_sensitivity_tenths =
                    u8::try_from(*value).map_err(|_| "invalid pointer sensitivity")?
            }
            Self::PreferAppleEncoder(value) => {
                settings.remote_desktop.prefer_apple_encoder = *value
            }
            Self::VideoProfile(value) => settings.remote_desktop.apply_video_profile(value)?,
            Self::RemotePreset(value) => settings.remote_desktop.preset = *value,
            Self::Portable(prefs) => prefs.apply(settings)?,
            Self::Interface(value) => value.apply(&mut settings.appearance),
            Self::Appearance(v) => settings.appearance.mode = *v,
            Self::Language(v) => settings.appearance.language = *v,
            Self::Notifications(v) => settings.appearance.system_notifications = *v,
            Self::ShowDeviceDetails(v) => settings.appearance.show_device_details = *v,
            Self::ShowConnectionStats(v) => settings.appearance.show_connection_stats = *v,
            Self::RealtimeWeather(v) => settings.appearance.realtime_weather = *v,
            Self::Wallpaper(theme) => settings.appearance.wallpaper = *theme,
            Self::Animations(v) => settings.appearance.animations = *v,
            Self::Glass(v) => settings.appearance.glass = *v,
            Self::BackgroundImage(path) => {
                settings.appearance.background_image = Some(path.clone());
                settings.appearance.wallpaper = crate::settings::WallpaperTheme::Custom;
            }
            Self::DeviceName(v) => settings.device.name = v.clone(),
            Self::AutoConnectPairedDevices(v) => settings.device.auto_connect_paired_devices = *v,
            Self::StartOnLogin(v) => settings.device.start_on_login = *v,
            Self::ShowTray(v) => settings.device.show_tray_icon = *v,
            Self::MinimizeToTray(v) => settings.device.minimize_to_tray = *v,
            Self::Mdns(v) => settings.network.enable_mdns = *v,
            Self::WebRtc(v) => settings.network.enable_webrtc = *v,
            Self::Accent(v) => settings.appearance.accent = *v,
            Self::CompactMode(v) => settings.appearance.compact_mode = *v,
            Self::LogLevel(v) => settings.developer.log_level = *v,
            Self::PerformanceMode(v) => settings.appearance.performance_mode = *v,
            Self::TopBarLocation(v) => settings.appearance.top_bar_location = *v,
            Self::TopBarSpeed(v) => settings.appearance.top_bar_speed = *v,
            Self::TopBarLatency(v) => settings.appearance.top_bar_latency = *v,
            Self::HideOffline(v) => settings.appearance.hide_offline_devices = *v,
            Self::DeviceIcons(v) => settings.appearance.show_device_icons = *v,
            Self::TransferChunkKiB(v) => settings.transfer.set_chunk_size_kib(*v)?,
            Self::KeepAwake(v) => settings.transfer.keep_awake = *v,
            Self::ScanFiles(v) => settings.transfer.scan_files = *v,
            Self::ScanLevel(v) => settings.transfer.scan_level = *v,
            Self::KeepTransferHistory(v) => settings.transfer.keep_history = *v,
            Self::ResumeTransfers(v) => settings.transfer.enable_resume = *v,
            Self::ReceiveClassic(v) => settings.transfer.receive_classic = *v,
            Self::ClassicRetries(v) => {
                settings.transfer.classic_retries = u8::try_from(*v)
                    .ok()
                    .filter(|n| *n <= 10)
                    .ok_or("Invalid retry count")?
            }
            Self::ThrottleAlerts(v) => settings.monitoring.throttle_alerts = *v,
            Self::TransferNotifications(v) => settings.transfer.notify_on_complete = *v,
            Self::TransferRate(v) => settings.transfer.rate_limit_mib_per_sec = *v,
            Self::HardwareEncoding(v) => {
                use skybridge_core::remote::HardwareEncoder;
                if !v {
                    settings.remote_desktop.hardware_encoder = HardwareEncoder::Software;
                } else if settings.remote_desktop.hardware_encoder == HardwareEncoder::Software {
                    settings.remote_desktop.hardware_encoder = HardwareEncoder::Auto;
                }
            }
            Self::EncoderQuality(v) => {
                if !(1..=51).contains(v) {
                    return Err("Invalid encoder quality".into());
                }
                settings.remote_desktop.quality = *v as u8;
            }
            Self::CaptureCursor(v) => settings.remote_desktop.show_cursor = *v,
            Self::MonitorTrends(v) => settings.monitoring.show_trends = *v,
            Self::HistoryDays(v) => settings.monitoring.history_days = *v,
            Self::HistoryPoints(v) => settings.monitoring.max_points = *v,
            Self::MonitorChart(v) => settings.monitoring.chart = *v,
            Self::ResetNetworkPreferences => {
                let n = &mut settings.network;
                let defaults = crate::NetworkSettings::default();
                n.scan_at_start = defaults.scan_at_start;
                n.scan_when_hidden = defaults.scan_when_hidden;
                n.dial_retries = defaults.dial_retries;
                n.webrtc_session_limit = defaults.webrtc_session_limit;
                n.scan_interval_secs = defaults.scan_interval_secs;
                n.show_hidden_wifi = defaults.show_hidden_wifi;
                n.prefer_fast_wifi = defaults.prefer_fast_wifi;
                n.wifi_scan_timeout_secs = defaults.wifi_scan_timeout_secs;
                n.custom_services.clear();
                n.connection_timeout_secs = defaults.connection_timeout_secs;
                n.discovery_timeout_secs = defaults.discovery_timeout_secs;
                n.prefer_ipv6 = defaults.prefer_ipv6;
                n.enable_mdns = defaults.enable_mdns;
            }
            Self::ResetRemotePreferences => {
                let remote = &mut settings.remote_desktop;
                *remote = crate::RemoteDesktopSettings {
                    allow_control: remote.allow_control,
                    allow_screen_sharing: remote.allow_screen_sharing,
                    enable_file_transfer: remote.enable_file_transfer,
                    require_confirmation: remote.require_confirmation,
                    capture_audio: remote.capture_audio,
                    audio_redirection: remote.audio_redirection,
                    enable_udp_transport: remote.enable_udp_transport,
                    audio_mode: remote.audio_mode,
                    ..Default::default()
                };
            }
            Self::HandshakeMode(mode) => {
                if skybridge_core::p2p::qperiapt_is_environment_requested() {
                    return Err(tr(
                        "本次启动由环境指定 Q-Periapt",
                        "This launch requires Q-Periapt",
                        "起動時に Q-Periapt が指定されています",
                    )
                    .to_owned());
                }
                if !mode.available() {
                    return Err(tr(
                        "当前系统或运行库不支持此方式。已保留原设置。",
                        "This mode is unavailable on this system. The previous setting was kept.",
                        "この環境では利用できないため、以前の設定を維持しました。",
                    )
                    .to_owned());
                }
                settings.security.set_desktop_mode(*mode);
            }
            Self::WebRtcSuite(next) => {
                // Check the current settings, not the snapshot used to build
                // the picker. Another change may have locked all transports.
                if !webrtc_override_editable(&settings.security) {
                    return Err(tr(
                        "此握手策略不允许单独更改 WebRTC。",
                        "This handshake policy does not allow a separate WebRTC choice.",
                        "現在の方針では WebRTC の方式を個別に変更できません。",
                    )
                    .to_owned());
                }
                if next.is_some_and(|suite| !webrtc_suite_available(suite)) {
                    return Err(tr(
                        "当前系统或运行库不支持此 WebRTC 方式。已保留原设置。",
                        "This WebRTC suite is unavailable on this system. The previous setting was kept.",
                        "この環境ではこの WebRTC 方式を利用できないため、以前の設定を維持しました。",
                    ).to_owned());
                }
                settings.security.webrtc_suite = *next;
            }
            Self::NetworkStageLog(v) => settings.developer.save_network_stages = *v,
            Self::VerboseLogging(value) => settings.developer.verbose_logging = *value,
            Self::ResetMonitoring => settings.monitoring = Default::default(),
            Self::MonitorRealtime(v) => settings.monitoring.realtime = *v,
            Self::MonitorInterval(v) => settings.monitoring.interval_seconds = *v,
            Self::MonitorCpu(v) => settings.monitoring.show_cpu = *v,
            Self::MonitorMemory(v) => settings.monitoring.show_memory = *v,
            Self::MonitorNetwork(v) => settings.monitoring.show_network = *v,
            Self::MonitorTemperature(v) => settings.monitoring.show_temperature = *v,
            Self::MonitorDisk(v) => settings.monitoring.show_disk = *v,
            Self::MonitorFan(v) => settings.monitoring.show_fan = *v,
            Self::TemperatureAlerts(v) => settings.monitoring.temperature_alerts = *v,
            Self::FanAlerts(v) => settings.monitoring.fan_alerts = *v,
            Self::DiskThreshold(v) => settings.monitoring.disk_threshold = *v,
            Self::FanThreshold(v) => settings.monitoring.fan_threshold = *v,
            Self::MonitorSound(v) => settings.monitoring.sound = *v,
            Self::MonitorNotify(v) => settings.monitoring.notify = *v,
            Self::SamplingPrecision(v) => settings.monitoring.precision = *v,
            Self::MonitorAlerts(v) => settings.monitoring.alerts = *v,
            Self::CpuThreshold(v) => settings.monitoring.cpu_threshold = *v,
            Self::MemoryThreshold(v) => settings.monitoring.memory_threshold = *v,
            Self::TemperatureThreshold(v) => settings.monitoring.temperature_threshold = *v,
            Self::SaveLocation(v) => settings.transfer.save_location = v.clone(),
            Self::ParallelTransfers(v) => settings.transfer.max_concurrent = *v,
            Self::VideoBitrate(v) => settings.remote_desktop.bitrate_mbps = *v,
            Self::VideoFramerate(v) => settings.remote_desktop.framerate = *v,
            Self::KeyFrameInterval(v) => settings.remote_desktop.key_frame_interval = *v,
            Self::LowLatency(v) => settings.remote_desktop.low_latency = *v,
            Self::AudioRedirection(v) => settings.remote_desktop.audio_redirection = *v,
            Self::DesktopUdpTransport(v) => settings.remote_desktop.enable_udp_transport = *v,
            Self::RemoteAudioMode(v) => settings.remote_desktop.audio_mode = *v,
            Self::ScreenSharing(v) => settings.remote_desktop.allow_screen_sharing = *v,
            Self::RemoteControl(v) => settings.remote_desktop.allow_control = *v,
            Self::ClipboardSync(v) => {
                use skybridge_core::discovery::DeviceCapability;
                settings
                    .device
                    .capabilities
                    .retain(|capability| *capability != DeviceCapability::Clipboard);
                if *v {
                    settings
                        .device
                        .capabilities
                        .push(DeviceCapability::Clipboard);
                }
                settings.deployment.clipboard_policy = if *v {
                    crate::settings::ClipboardPolicy::Enabled
                } else {
                    crate::settings::ClipboardPolicy::Disabled
                };
            }
        }
        Ok(())
    }
}
pub type ChangeHandler = Rc<RefCell<Option<Box<dyn Fn(SettingsChange) -> Result<(), String>>>>>;
pub(super) fn submit(handler: &ChangeHandler, status: &gtk::Label, change: SettingsChange) -> bool {
    let restart_required = matches!(change, SettingsChange::HandshakeMode(_));
    let result = match handler.borrow().as_ref() {
        Some(apply) => apply(change),
        None => Err(tr(
            "设置服务尚未就绪",
            "Settings service is not ready",
            "設定サービスを準備中",
        )
        .into()),
    };
    match result {
        Ok(()) => {
            status.remove_css_class("error");
            status.set_text(if restart_required {
                tr(
                    "已保存，请重启应用",
                    "Saved. Restart the app to apply.",
                    "保存しました。アプリを再起動してください。",
                )
            } else {
                tr(
                    "已保存，将用于后续操作",
                    "Saved for subsequent operations",
                    "保存しました",
                )
            });
            true
        }
        Err(error) => {
            status.add_css_class("error");
            status.set_text(&format!(
                "{}: {error}",
                tr("保存失败", "Could not save", "保存に失敗")
            ));
            false
        }
    }
}
pub(super) fn check(
    group: &gtk::Box,
    title: &str,
    value: bool,
    change: fn(bool) -> SettingsChange,
    handler: &ChangeHandler,
    status: &gtk::Label,
) -> gtk::CheckButton {
    let button = gtk::CheckButton::with_label(title);
    crate::desktop::landmark(&button, "preference-toggle");
    button.set_active(value);
    let committed = Cell::new(value);
    let handler = handler.clone();
    let status = status.clone();
    button.connect_toggled(move |button| {
        let next = button.is_active();
        if next == committed.get() {
            return;
        }
        if submit(&handler, &status, change(next)) {
            committed.set(next);
        } else {
            button.set_active(committed.get());
        }
    });
    group.append(&button);
    button
}
fn toggle(
    group: &adw::PreferencesGroup,
    title: &str,
    value: bool,
    change: fn(bool) -> SettingsChange,
    handler: &ChangeHandler,
    status: &gtk::Label,
) -> adw::SwitchRow {
    let row = adw::SwitchRow::builder().title(title).active(value).build();
    let committed = Rc::new(Cell::new(value));
    let reverting = Rc::new(Cell::new(false));
    let handler = handler.clone();
    let status = status.clone();
    row.connect_active_notify(move |row| {
        if reverting.get() {
            return;
        }
        let value = row.is_active();
        // GObject may defer a notify emitted while another notify is running.
        // Ignore the restored committed value as well as synchronous rollback.
        if value == committed.get() {
            return;
        }
        if submit(&handler, &status, change(value)) {
            committed.set(value);
        } else {
            reverting.set(true);
            row.set_active(committed.get());
            reverting.set(false);
        }
    });
    group.add(&row);
    row
}
fn slider(
    group: &adw::PreferencesGroup,
    title: &str,
    range: std::ops::RangeInclusive<u32>,
    initial: u32,
    units: u32,
    save: impl Fn(u32) -> bool + 'static,
) {
    let units = f64::from(units);
    let row = adw::ActionRow::builder().title(title).build();
    let scale = gtk::Scale::with_range(
        gtk::Orientation::Horizontal,
        f64::from(*range.start()) / units,
        f64::from(*range.end()) / units,
        1.0 / units,
    );
    scale.set_value(f64::from(initial) / units);
    scale.set_digits(if units == 1.0 { 0 } else { 1 });
    scale.set_draw_value(true);
    scale.set_value_pos(gtk::PositionType::Right);
    scale.set_hexpand(true);
    scale.set_size_request(135, -1);
    scale.update_property(&[gtk::accessible::Property::Label(title)]);
    let committed = Cell::new(initial);
    scale.connect_value_changed(move |scale| {
        let value = (scale.value() * units).round() as u32;
        if value == committed.get() {
            return;
        }
        if save(value) {
            committed.set(value);
        } else {
            scale.set_value(f64::from(committed.get()) / units);
        }
    });
    row.add_suffix(&scale);
    group.add(&row);
}
fn number(
    group: &adw::PreferencesGroup,
    title: &str,
    value: u32,
    range: std::ops::RangeInclusive<u32>,
    change: fn(u32) -> SettingsChange,
    handler: &ChangeHandler,
    status: &gtk::Label,
) -> gtk::SpinButton {
    let row = adw::ActionRow::builder().title(title).build();
    let spin = gtk::SpinButton::with_range(f64::from(*range.start()), f64::from(*range.end()), 1.0);
    spin.set_value(f64::from(value));
    spin.set_valign(gtk::Align::Center);
    let committed = Rc::new(Cell::new(value));
    let reverting = Rc::new(Cell::new(false));
    let handler = handler.clone();
    let status = status.clone();
    spin.connect_value_changed(move |spin| {
        if reverting.get() {
            return;
        }
        let value = spin.value_as_int() as u32;
        if value == committed.get() {
            return;
        }
        if submit(&handler, &status, change(value)) {
            committed.set(value);
        } else {
            reverting.set(true);
            spin.set_value(f64::from(committed.get()));
            reverting.set(false);
        }
    });
    row.add_suffix(&spin);
    group.add(&row);
    spin
}
fn entry(
    group: &adw::PreferencesGroup,
    title: &str,
    value: &str,
    change: fn(String) -> SettingsChange,
    handler: &ChangeHandler,
    status: &gtk::Label,
) -> (adw::ActionRow, gtk::Entry) {
    let row = adw::ActionRow::builder().title(title).build();
    let (input, save) = entry_controls(title, value, change, handler, status);
    row.add_suffix(&input);
    row.add_suffix(&save);
    group.add(&row);
    (row, input)
}

fn entry_controls(
    title: &str,
    value: &str,
    change: fn(String) -> SettingsChange,
    handler: &ChangeHandler,
    status: &gtk::Label,
) -> (gtk::Entry, gtk::Button) {
    let input = gtk::Entry::builder()
        .text(value)
        .hexpand(true)
        .valign(gtk::Align::Center)
        .build();
    input.update_property(&[gtk::accessible::Property::Label(title)]);
    let save = gtk::Button::with_label(tr("保存", "Save", "保存"));
    save.set_valign(gtk::Align::Center);
    let handler = handler.clone();
    let status = status.clone();
    let value = input.clone();
    save.connect_clicked(move |_| {
        submit(&handler, &status, change(value.text().trim().to_string()));
    });
    (input, save)
}
fn accent_picker(
    group: &gtk::Box,
    accent: Option<[u8; 3]>,
    handler: &ChangeHandler,
    status: &gtk::Label,
) {
    let line = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let title = tr("主题颜色", "Accent color", "テーマカラー");
    let label = gtk::Label::builder()
        .label(title)
        .hexpand(true)
        .xalign(0.)
        .build();
    let name = |color: Option<[u8; 3]>| {
        color.map_or_else(
            || tr("跟随系统", "System", "システム").to_owned(),
            |[r, g, b]| format!("#{r:02X}{g:02X}{b:02X}"),
        )
    };
    let choose = gtk::Button::with_label(&name(accent));
    choose.update_property(&[gtk::accessible::Property::Label(title)]);
    let original = Rc::new(Cell::new(accent));
    let saved = original.clone();
    let commit = handler.clone();
    let result = status.downgrade();
    choose.connect_clicked(move |button| {
        let Some(window) = button.root().and_downcast::<gtk::Window>() else {
            return;
        };
        let saved = saved.clone();
        let commit = commit.clone();
        let result = result.clone();
        let button = button.downgrade();
        let dialog = gtk::ColorDialog::builder()
            .title(title)
            .with_alpha(false)
            .modal(true)
            .build();
        let current = saved.get().map(|[r, g, b]| {
            gtk::gdk::RGBA::new(
                f32::from(r) / 255.,
                f32::from(g) / 255.,
                f32::from(b) / 255.,
                1.,
            )
        });
        gtk::glib::MainContext::default().spawn_local(async move {
            let selected = dialog
                .choose_rgba_future(Some(&window), current.as_ref())
                .await;
            let (Some(button), Some(status)) = (button.upgrade(), result.upgrade()) else {
                return;
            };
            if button.root().is_none() {
                return;
            }
            match selected {
                Ok(color) => {
                    let rgb = [color.red(), color.green(), color.blue()]
                        .map(|v| (v.clamp(0., 1.) * 255.).round() as u8);
                    if submit(&commit, &status, SettingsChange::Accent(Some(rgb))) {
                        saved.set(Some(rgb));
                        button.set_label(&name(Some(rgb)));
                    }
                }
                Err(err)
                    if err.matches(gtk::DialogError::Dismissed)
                        || err.matches(gtk::gio::IOErrorEnum::Cancelled) => {}
                Err(err) => {
                    status.add_css_class("error");
                    status.set_text(&err.to_string());
                }
            }
        });
    });
    let reset = gtk::Button::with_label(tr("还原", "Reset", "元に戻す"));
    reset.update_property(&[gtk::accessible::Property::Label(tr(
        "还原主题颜色",
        "Reset accent color",
        "テーマカラーをリセット",
    ))]);
    let commit = handler.clone();
    let result = status.downgrade();
    let button = choose.downgrade();
    reset.connect_clicked(move |_| {
        if let (Some(button), Some(status)) = (button.upgrade(), result.upgrade())
            && submit(&commit, &status, SettingsChange::Accent(None))
        {
            original.set(None);
            button.set_label(&name(None));
        }
    });
    line.append(&label);
    line.append(&choose);
    line.append(&reset);
    group.append(&line);
}

fn folder_picker(input: &gtk::Entry, handler: &ChangeHandler, status: &gtk::Label) -> gtk::Button {
    let choose = gtk::Button::with_label(tr("选择", "Choose", "選択"));
    choose.add_css_class("settings-small-button");
    choose.update_property(&[gtk::accessible::Property::Label(tr(
        "选择文件夹",
        "Choose folder",
        "フォルダーを選択",
    ))]);
    choose.set_valign(gtk::Align::Center);
    crate::desktop::landmark(&choose, "receive-folder");
    let input = input.downgrade();
    let status = status.downgrade();
    let handler = handler.clone();
    choose.connect_clicked(move |button| {
        let Some(window) = button.root().and_downcast::<gtk::Window>() else {
            return;
        };
        let Some(current) = input.upgrade() else {
            return;
        };
        let dialog = gtk::FileDialog::builder()
            .title(tr(
                "默认接收文件夹",
                "Default receive folder",
                "既定の受信フォルダー",
            ))
            .modal(true)
            .build();
        let path = PathBuf::from(current.text().as_str());
        if path.is_absolute() {
            dialog.set_initial_folder(Some(&gtk::gio::File::for_path(path)));
        }
        let input = input.clone();
        let status = status.clone();
        let handler = handler.clone();
        gtk::glib::MainContext::default().spawn_local(async move {
            let result = dialog.select_folder_future(Some(&window)).await;
            let (Some(input), Some(status)) = (input.upgrade(), status.upgrade()) else {
                return;
            };
            if input.root().is_none() {
                return;
            }
            match result {
                Ok(file) => {
                    if let Some(path) = file.path().filter(|path| path.is_absolute()) {
                        if submit(
                            &handler,
                            &status,
                            SettingsChange::SaveLocation(path.clone()),
                        ) {
                            input.set_text(&path.to_string_lossy());
                        }
                    } else {
                        status.add_css_class("error");
                        status.set_text(tr(
                            "请选择本地文件夹",
                            "Choose a local folder",
                            "ローカルフォルダーを選択してください",
                        ));
                    }
                }
                Err(error)
                    if error.matches(gtk::DialogError::Dismissed)
                        || error.matches(gtk::gio::IOErrorEnum::Cancelled) => {}
                Err(error) => {
                    status.add_css_class("error");
                    status.set_text(&error.to_string());
                }
            }
        });
    });
    choose
}

fn preference_picker<T: Copy + PartialEq + 'static>(
    title: &str,
    value: T,
    choices: Vec<(T, String)>,
    change: fn(T) -> SettingsChange,
    handler: &ChangeHandler,
    status: &gtk::Label,
) -> gtk::DropDown {
    let labels: Vec<_> = choices.iter().map(|(_, label)| label.as_str()).collect();
    let picker = gtk::DropDown::from_strings(&labels);
    picker.add_css_class("preference-picker");
    picker.set_valign(gtk::Align::Center);
    let selected = choices
        .iter()
        .position(|(n, _)| *n == value)
        .map_or(gtk::INVALID_LIST_POSITION, |index| index as u32);
    picker.set_selected(selected);
    picker.update_property(&[gtk::accessible::Property::Label(title)]);
    let committed = Cell::new(selected);
    let handler = handler.clone();
    let status = status.clone();
    picker.connect_selected_notify(move |picker| {
        let next = picker.selected();
        if next == committed.get() {
            return;
        }
        if let Some((value, _)) = choices.get(next as usize) {
            if submit(&handler, &status, change(*value)) {
                committed.set(next);
            } else {
                picker.set_selected(committed.get());
            }
        }
    });
    picker
}

pub(super) fn choice<T: Copy + PartialEq + 'static>(
    group: &gtk::Box,
    title: &str,
    value: T,
    choices: Vec<(T, String)>,
    change: fn(T) -> SettingsChange,
    handler: &ChangeHandler,
    status: &gtk::Label,
) {
    let picker = preference_picker(title, value, choices, change, handler, status);
    let line = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    let label = gtk::Label::builder()
        .label(title)
        .hexpand(true)
        .xalign(0.)
        .build();
    line.append(&label);
    line.append(&picker);
    group.append(&line);
}

fn video_controls(
    parent: &gtk::Box,
    settings: &crate::RemoteDesktopSettings,
    handler: &ChangeHandler,
    status: &gtk::Label,
) {
    use crate::VideoResolution::*;
    use skybridge_core::remote::EncoderPreset;
    let title = gtk::Label::builder()
        .label(tr("视频分辨率", "Video resolution", "映像解像度"))
        .xalign(0.)
        .build();
    title.add_css_class("preference-heading");
    parent.append(&title);
    let cards = [
        (FullHd, "1080p (Full HD)", "1,920 × 1,080"),
        (Qhd, "2K (QHD)", "2,560 × 1,440"),
        (UltraHd, "4K (Ultra HD)", "3,840 × 2,160"),
        (FiveK, "5K (Retina)", "5,120 × 2,880"),
        (
            Native,
            tr("原始分辨率", "Native resolution", "元の解像度"),
            tr(
                "跟随显示器",
                "Use the host display",
                "ディスプレイに合わせる",
            ),
        ),
    ];
    let grid = gtk::Grid::builder()
        .column_homogeneous(true)
        .column_spacing(6)
        .row_spacing(6)
        .build();
    let selected = Rc::new(RefCell::new(Vec::<(
        crate::VideoResolution,
        gtk::glib::WeakRef<gtk::Button>,
    )>::new()));
    for (i, (value, name, dimensions)) in cards.into_iter().enumerate() {
        let button = gtk::Button::new();
        crate::desktop::landmark(&button, &format!("resolution-{i}"));
        button.add_css_class("video-resolution-card");
        if value == settings.resolution {
            button.add_css_class("selected");
        }
        button.update_property(&[gtk::accessible::Property::Label(name)]);
        button.update_state(&[gtk::accessible::State::Pressed(
            if value == settings.resolution {
                gtk::AccessibleTristate::True
            } else {
                gtk::AccessibleTristate::False
            },
        )]);
        let labels = gtk::Box::new(gtk::Orientation::Vertical, 3);
        let name = gtk::Label::builder().label(name).xalign(0.).build();
        labels.append(&name);
        let dimensions = gtk::Label::builder().label(dimensions).xalign(0.).build();
        dimensions.add_css_class("caption");
        labels.append(&dimensions);
        button.set_child(Some(&labels));
        selected.borrow_mut().push((value, button.downgrade()));
        let peers = selected.clone();
        let handler = handler.clone();
        let status = status.clone();
        button.connect_clicked(move |_| {
            if submit(&handler, &status, SettingsChange::Resolution(value)) {
                for (option, weak) in peers.borrow().iter() {
                    if let Some(button) = weak.upgrade() {
                        if *option == value {
                            button.add_css_class("selected");
                        } else {
                            button.remove_css_class("selected");
                        }
                        button.update_state(&[gtk::accessible::State::Pressed(
                            if *option == value {
                                gtk::AccessibleTristate::True
                            } else {
                                gtk::AccessibleTristate::False
                            },
                        )]);
                    }
                }
            }
        });
        grid.attach(&button, (i % 2) as i32, (i / 2) as i32, 1, 1);
    }
    parent.append(&grid);
    let profiles = gtk::FlowBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .max_children_per_line(4)
        .column_spacing(6)
        .row_spacing(4)
        .build();
    for (id, label) in [
        ("balanced", tr("均衡", "Balanced", "バランス")),
        ("performance", tr("高性能", "Performance", "高性能")),
        ("quality", tr("高画质", "High quality", "高画質")),
        ("latency", tr("低延迟", "Low latency", "低遅延")),
    ] {
        let button = gtk::Button::with_label(label);
        button.add_css_class("settings-small-button");
        button.set_action_target_value(Some(&id.to_variant()));
        button.set_action_name(Some("win.apply-video-profile"));
        profiles.insert(&button, -1);
    }
    parent.append(&profiles);
    choice(
        parent,
        tr("编码预设", "Encoder preset", "エンコードプリセット"),
        settings.preset,
        vec![
            (
                EncoderPreset::UltraFast,
                tr("最快", "Fastest", "最速").into(),
            ),
            (EncoderPreset::VeryFast, tr("较快", "Faster", "高速").into()),
            (
                EncoderPreset::Fast,
                tr("平衡", "Balanced", "バランス").into(),
            ),
            (
                EncoderPreset::Medium,
                tr("高画质", "High quality", "高画質").into(),
            ),
            (
                EncoderPreset::Slow,
                tr("最高画质", "Highest quality", "最高画質").into(),
            ),
            (
                EncoderPreset::LowLatency,
                tr("低延迟", "Low latency", "低遅延").into(),
            ),
        ],
        SettingsChange::RemotePreset,
        handler,
        status,
    );
}

fn desktop_handshake_controls(
    parent: &gtk::Box,
    policy: &crate::SecuritySettings,
    handler: &ChangeHandler,
    status: &gtk::Label,
) {
    use crate::DesktopHandshakeMode::*;
    use crate::WebRtcPqcSuite::*;

    let current = policy.desktop_mode();
    let choices = [
        (
            Automatic,
            tr(
                "自动选择后量子套件",
                "Automatic PQC",
                "耐量子方式を自動選択",
            ),
        ),
        (
            Compatible,
            tr(
                "自动选择，允许旧设备",
                "Allow older devices",
                "旧機種との接続を許可",
            ),
        ),
        (Only(QPeriaptAbi2), "Q-Periapt ABI2 (Beta)"),
        (Only(XWing), "X-Wing"),
        (Only(MlKem768), "ML-KEM-768"),
        (
            ClassicOnly,
            tr("仅经典握手", "Classic only", "従来方式のみ"),
        ),
    ];
    let options = choices
        .iter()
        .filter(|(mode, _)| mode.available() || *mode == current)
        .map(|(mode, label)| {
            let text = if mode.available() {
                (*label).to_owned()
            } else {
                format!("{} · {}", label, tr("不可用", "Unavailable", "利用不可"))
            };
            (*mode, text)
        })
        .collect::<Vec<_>>();

    let title = tr(
        "所有连接的握手方式",
        "Handshake for all connections",
        "すべての接続方式",
    );
    let picker = preference_picker(
        title,
        current,
        options,
        SettingsChange::HandshakeMode,
        handler,
        status,
    );
    picker.set_halign(gtk::Align::Start);
    picker.set_sensitive(!skybridge_core::p2p::qperiapt_is_environment_requested());
    let label = gtk::Label::builder()
        .label(title)
        .xalign(0.)
        .wrap(true)
        .build();
    label.set_mnemonic_widget(Some(&picker));
    parent.append(&label);
    parent.append(&picker);
    let explanation = gtk::Label::builder().xalign(0.).wrap(true).max_width_chars(54)
        .label(tr(
            "指定算法后只允许该算法。更改会替换 WebRTC 单独设置，请重启应用。允许旧设备时，仅在双方策略均允许时使用经典握手。",
            "A selected algorithm is mandatory. Changes replace any WebRTC override. Restart the app after changing modes. Older devices can use a classic handshake only if both sides allow it.",
            "指定した方式のみを使用します。変更すると WebRTC の個別指定も置き換わります。変更後はアプリを再起動してください。旧機種との接続でも両方が許可した場合のみ従来方式を使います。",
        )).build();
    explanation.add_css_class("dim-label");
    parent.append(&explanation);

    let extra = gtk::Box::new(gtk::Orientation::Vertical, 6);
    parent.append(&extra);
    if webrtc_override_editable(policy) {
        webrtc_suite_controls(&extra, policy, handler, status);
    }
    // After a committed all-transport change the old WebRTC picker must not
    // remain usable while the signed discovery and key owner are restarting.
    let extra = extra.downgrade();
    let original = picker.selected();
    picker.connect_selected_notify(move |picker| {
        if picker.selected() != original
            && let Some(extra) = extra.upgrade()
        {
            extra.set_visible(false);
        }
    });
}

fn webrtc_override_editable(policy: &crate::SecuritySettings) -> bool {
    use crate::DesktopHandshakeMode::*;
    matches!(policy.desktop_mode(), Automatic | Compatible)
        && !skybridge_core::p2p::qperiapt_is_environment_requested()
}

fn webrtc_suite_available(suite: crate::WebRtcPqcSuite) -> bool {
    // Q admission is owned by the all-transport setting and authenticated
    // runtime. It cannot be requested through a WebRTC-only override.
    suite != crate::WebRtcPqcSuite::QPeriaptAbi2
        && crate::DesktopHandshakeMode::Only(suite).available()
}

fn webrtc_suite_options(
    saved: Option<crate::WebRtcPqcSuite>,
) -> Vec<(Option<crate::WebRtcPqcSuite>, String)> {
    use crate::WebRtcPqcSuite::*;
    let mut options = vec![(
        None,
        tr(
            "遵循全局握手策略",
            "Use the desktop policy",
            "全体の接続方針に従う",
        )
        .to_owned(),
    )];
    for (suite, name) in [(MlKem768, "ML-KEM-768"), (XWing, "X-Wing")] {
        if webrtc_suite_available(suite) {
            options.push((Some(suite), name.to_owned()));
        } else if saved == Some(suite) {
            // Display the exact persisted requirement. The write boundary
            // refuses a new unsupported requirement even from a stale picker.
            let label = tr("不可用", "Unavailable", "利用不可");
            options.push((saved, format!("{name} · {label}")));
        }
    }
    options
}

fn webrtc_suite_controls(
    parent: &gtk::Box,
    policy: &crate::SecuritySettings,
    handler: &ChangeHandler,
    status: &gtk::Label,
) {
    let options = webrtc_suite_options(policy.webrtc_suite);
    if options.len() == 1 {
        // No manual override available and nothing saved to recover.
        return;
    }
    let title = tr("WebRTC 握手方式", "WebRTC handshake", "WebRTC の接続方式");
    let picker = preference_picker(
        title,
        policy.webrtc_suite,
        options,
        SettingsChange::WebRtcSuite,
        handler,
        status,
    );
    picker.set_halign(gtk::Align::Start);
    let label = gtk::Label::builder()
        .label(title)
        .xalign(0.)
        .wrap(true)
        .build();
    label.set_mnemonic_widget(Some(&picker));
    parent.append(&label);
    parent.append(&picker);
}

fn reset_button(parent: &gtk::Box, title: &str, action: &str) {
    let button = gtk::Button::with_label(title);
    button.set_action_name(Some(action));
    button.add_css_class("settings-small-button");
    button.set_halign(gtk::Align::Start);
    parent.append(&button);
}

fn page(stack: &gtk::Stack, id: &str, title: &str) -> gtk::Box {
    let content = gtk::Box::new(gtk::Orientation::Vertical, 20);
    content.add_css_class("settings-section-content");
    let scrolled = gtk::ScrolledWindow::builder()
        .vexpand(true)
        .hscrollbar_policy(gtk::PolicyType::Never)
        .build();
    scrolled.set_child(Some(&content));
    stack.add_titled(&scrolled, Some(id), title);
    content
}
fn group(page: &gtk::Box, title: &str) -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::builder().title(title).build();
    group.add_css_class("settings-native-group");
    page.append(&group);
    group
}

pub(super) fn preference_section(page: &gtk::Box, title: &str, full_width: bool) -> gtk::Box {
    let section = gtk::Box::new(gtk::Orientation::Vertical, 8);
    section.add_css_class("settings-preference-section");
    let label = gtk::Label::builder().label(title).xalign(0.).build();
    label.add_css_class("preference-heading");
    let content = gtk::Box::new(gtk::Orientation::Vertical, 12);
    content.add_css_class("preference-material");
    if !full_width {
        content.set_halign(gtk::Align::Start);
    }
    section.append(&label);
    section.append(&content);
    page.append(&section);
    content
}

pub(super) struct Editor {
    pub widget: gtk::Box,
    pub stack: gtk::Stack,
    pub weather: adw::SwitchRow,
}

pub(super) fn build(
    settings: &AppSettings,
    account: &gtk::Box,
    security: &gtk::Box,
    devices: &gtk::Box,
    handler: &ChangeHandler,
    selected_category: &str,
) -> Editor {
    let root = gtk::Box::new(gtk::Orientation::Vertical, 0);
    root.set_vexpand(true);
    let status = gtk::Label::new(None);
    status.set_wrap(true);
    status.set_xalign(0.0);
    status.set_margin_start(20);
    status.set_margin_end(20);
    let body = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    body.set_vexpand(true);
    let stack = gtk::Stack::builder().hexpand(true).vexpand(true).build();
    root.add_css_class("settings-editor");
    body.add_css_class("settings-body");
    let sidebar = gtk::Box::new(gtk::Orientation::Vertical, 0);
    let nav = gtk::Box::new(gtk::Orientation::Vertical, 0);
    let heading = gtk::Label::builder()
        .label(tr("设置", "Settings", "設定"))
        .xalign(0.)
        .build();
    heading.add_css_class("settings-category-heading");
    sidebar.append(&heading);
    sidebar.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
    let categories = gtk::ScrolledWindow::builder()
        .vexpand(true)
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(&nav)
        .build();
    sidebar.append(&categories);
    crate::desktop::landmark(&sidebar, "category-rail");
    crate::desktop::landmark(&stack, "settings-detail");
    sidebar.add_css_class("settings-categories");
    crate::theme::register_scaled_size(&sidebar, Some(200), None);
    body.append(&sidebar);
    body.append(&gtk::Separator::new(gtk::Orientation::Vertical));
    stack.add_css_class("settings-detail-material");
    body.append(&stack);
    root.append(&body);
    root.append(&status);
    let general = page(&stack, "general", tr("通用", "General", "一般"));
    let account_devices = preference_section(
        &general,
        tr("账号设备", "Account devices", "アカウントデバイス"),
        false,
    );
    let account_button = gtk::Button::new();
    let button_content = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    button_content.append(&super::discovery_icons::account_button_glyph());
    button_content.append(&gtk::Label::new(Some(tr(
        "我的设备",
        "My devices",
        "自分のデバイス",
    ))));
    account_button.set_child(Some(&button_content));
    account_button.set_action_name(Some("app.show-account-devices"));
    account_button.set_halign(gtk::Align::Start);
    crate::desktop::landmark(&account_button, "account-devices");
    account_button.add_css_class("compact-account-button");
    account_devices.append(&account_button);

    let language = preference_section(&general, tr("语言", "Language", "言語"), true);
    let language_options = gtk::StringList::new(&[
        tr("跟随系统", "System", "システム"),
        "简体中文",
        "English",
        "日本語",
    ]);
    use crate::settings::InterfaceLanguage;
    let languages = [
        InterfaceLanguage::System,
        InterfaceLanguage::Chinese,
        InterfaceLanguage::English,
        InterfaceLanguage::Japanese,
    ];
    let language_line = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    let language_title = gtk::Label::builder()
        .label(tr("界面语言", "Interface language", "表示言語"))
        .hexpand(true)
        .xalign(0.)
        .build();
    let language_row = gtk::DropDown::builder()
        .model(&language_options)
        .selected(
            languages
                .iter()
                .position(|value| *value == settings.appearance.language)
                .unwrap_or(0) as u32,
        )
        .build();
    language_row.add_css_class("preference-picker");
    language_row.update_property(&[gtk::accessible::Property::Label(
        language_title.text().as_str(),
    )]);
    language_line.append(&language_title);
    language_line.append(&language_row);
    language.append(&language_line);
    let description = gtk::Label::builder()
        .xalign(0.)
        .wrap(true)
        .label(tr(
            "选择应用的显示语言，重启后生效",
            "Applies when you reopen SkyBridge",
            "SkyBridgeの再起動後に反映",
        ))
        .build();
    description.add_css_class("caption");
    description.add_css_class("dim-label");
    language.append(&description);
    let saved_language = Cell::new(language_row.selected());
    let language_change = handler.clone();
    let feedback = status.clone();
    language_row.connect_selected_notify(move |row| {
        let next = row.selected();
        if next == saved_language.get() {
            return;
        }
        let Some(language) = languages.get(next as usize) else {
            return;
        };
        if submit(
            &language_change,
            &feedback,
            SettingsChange::Language(*language),
        ) {
            saved_language.set(next);
        } else {
            row.set_selected(saved_language.get());
        }
    });
    let appearance = preference_section(
        &general,
        tr("通用偏好", "General preferences", "一般設定"),
        false,
    );
    check(
        &appearance,
        tr(
            "启动时自动扫描设备",
            "Scan for devices on launch",
            "起動時にデバイスをスキャン",
        ),
        settings.network.scan_at_start,
        SettingsChange::ScanAtStart,
        handler,
        &status,
    );
    check(
        &appearance,
        tr(
            "显示系统通知",
            "Show system notifications",
            "システム通知を表示",
        ),
        settings.appearance.system_notifications,
        SettingsChange::Notifications,
        handler,
        &status,
    );
    let options = gtk::StringList::new(&[
        tr("跟随系统", "System", "システム"),
        tr("浅色", "Light", "ライト"),
        tr("深色", "Dark", "ダーク"),
    ]);
    let selected = match settings.appearance.mode {
        AppearanceMode::System => 0,
        AppearanceMode::Light => 1,
        AppearanceMode::Dark => 2,
    };
    let row = adw::ComboRow::builder()
        .title(tr("显示模式", "Appearance mode", "表示モード"))
        .model(&options)
        .selected(selected)
        .build();
    let updating = Rc::new(Cell::new(false));
    let committed = Rc::new(Cell::new(selected));
    let callbacks = handler.clone();
    let feedback = status.clone();
    let guard = updating.clone();
    let saved = committed.clone();
    row.connect_selected_notify(move |row| {
        if guard.get() {
            return;
        }
        let index = row.selected();
        if index == saved.get() {
            return;
        }
        let mode = match index {
            0 => AppearanceMode::System,
            1 => AppearanceMode::Light,
            2 => AppearanceMode::Dark,
            _ => return,
        };
        if submit(&callbacks, &feedback, SettingsChange::Appearance(mode)) {
            saved.set(index);
        } else {
            guard.set(true);
            row.set_selected(saved.get());
            guard.set(false);
        }
    });
    let weak = row.downgrade();
    adw::StyleManager::default().connect_color_scheme_notify(move |style| {
        if let Some(row) = weak.upgrade() {
            let index = match style.color_scheme() {
                adw::ColorScheme::ForceLight => 1,
                adw::ColorScheme::ForceDark => 2,
                _ => 0,
            };
            updating.set(true);
            committed.set(index);
            row.set_selected(index);
            updating.set(false);
        }
    });
    // The palette, advanced picker, and a change of OS theme may also control this value.
    let style = adw::StyleManager::default();
    let dark =
        gtk::CheckButton::with_label(tr("启用深色模式", "Use dark mode", "ダークモードを使用"));
    dark.set_active(style.is_dark());
    let dark_handler = handler.clone();
    let dark_status = status.clone();
    let style_for_button = style.clone();
    dark.connect_toggled(move |button| {
        let requested = button.is_active();
        if requested == style_for_button.is_dark() {
            return;
        }
        let mode = if requested {
            AppearanceMode::Dark
        } else {
            AppearanceMode::Light
        };
        if !submit(
            &dark_handler,
            &dark_status,
            SettingsChange::Appearance(mode),
        ) {
            button.set_active(style_for_button.is_dark());
        }
    });
    let dark_button = dark.downgrade();
    style.connect_dark_notify(move |style| {
        if let Some(button) = dark_button.upgrade() {
            button.set_active(style.is_dark());
        }
    });
    appearance.append(&dark);
    choice(
        &appearance,
        tr("扫描间隔", "Scan interval", "スキャン間隔"),
        settings.network.scan_interval_secs,
        std::iter::once((0, tr("持续", "Continuous", "連続").into()))
            .chain([15, 30, 60, 120, 300].map(|n| (n, format!("{n} s"))))
            .collect(),
        SettingsChange::ScanInterval,
        handler,
        &status,
    );
    let display = preference_section(
        &general,
        tr("界面与显示", "Interface and display", "画面と表示"),
        false,
    );
    check(
        &display,
        tr(
            "显示设备详细信息",
            "Show device details",
            "デバイスの詳細を表示",
        ),
        settings.appearance.show_device_details,
        SettingsChange::ShowDeviceDetails,
        handler,
        &status,
    );
    check(
        &display,
        tr(
            "显示连接统计信息",
            "Show connection statistics",
            "接続統計を表示",
        ),
        settings.appearance.show_connection_stats,
        SettingsChange::ShowConnectionStats,
        handler,
        &status,
    );
    check(
        &display,
        tr("紧凑模式", "Compact mode", "コンパクト表示"),
        settings.appearance.compact_mode,
        SettingsChange::CompactMode,
        handler,
        &status,
    );
    accent_picker(&display, settings.appearance.accent, handler, &status);
    let data = preference_section(
        &general,
        tr("数据管理", "Data management", "データ管理"),
        false,
    );
    for (title, action) in [
        (
            tr(
                "查看天气缓存占用",
                "Weather cache size",
                "天気キャッシュのサイズ",
            ),
            "win.weather-cache-size",
        ),
        (
            tr(
                "清理天气缓存",
                "Clear weather cache",
                "天気キャッシュを消去",
            ),
            "win.clear-weather-cache",
        ),
        (
            tr("导出设置", "Export settings", "設定を書き出す"),
            "win.export-interface",
        ),
        (
            tr("导入设置", "Import settings", "設定を読み込む"),
            "win.import-interface",
        ),
        (
            tr("还原设置", "Reset settings", "設定を元に戻す"),
            "win.reset-interface",
        ),
    ] {
        let button = gtk::Button::with_label(title);
        button.set_action_name(Some(action));
        button.set_halign(gtk::Align::Start);
        data.append(&button);
    }
    let network = page(&stack, "network", tr("网络", "Network", "ネットワーク"));
    super::settings_permissions::wifi_section(&network, &settings.network, handler, &status);
    let g = group(
        &network,
        tr("发现与连接", "Discovery and connections", "検出と接続"),
    );
    let mdns = toggle(
        &g,
        tr(
            "发现同一网络中的设备",
            "Discover devices on this network",
            "同じネットワークで検出",
        ),
        settings.network.enable_mdns,
        SettingsChange::Mdns,
        handler,
        &status,
    );
    toggle(
        &g,
        tr(
            "跨网络连接",
            "Cross-network connections",
            "ネットワーク間接続",
        ),
        settings.network.enable_webrtc,
        SettingsChange::WebRtc,
        handler,
        &status,
    );
    number(
        &g,
        tr(
            "连接超时（秒）",
            "Connection timeout (seconds)",
            "接続タイムアウト（秒）",
        ),
        settings.network.connection_timeout_secs,
        1..=120,
        SettingsChange::ConnectTimeout,
        handler,
        &status,
    );
    number(
        &g,
        tr(
            "发现超时（秒）",
            "Discovery window (seconds)",
            "検出タイムアウト（秒）",
        ),
        settings.network.discovery_timeout_secs,
        1..=120,
        SettingsChange::DiscoveryTimeout,
        handler,
        &status,
    );
    super::settings_catalog::custom(&network, &settings.network, handler, &status);
    number(
        &g,
        tr(
            "初次 TCP 拨号失败后的重试次数",
            "Retry count for an unreachable TCP endpoint",
            "到達できないTCP接続の再試行回数",
        ),
        u32::from(settings.network.dial_retries),
        0..=3,
        SettingsChange::DialRetries,
        handler,
        &status,
    );
    let bar = preference_section(
        &network,
        tr(
            "顶部网络信息",
            "Top bar network information",
            "トップバーのネットワーク情報",
        ),
        true,
    );
    check(
        &bar,
        tr(
            "显示公网 IP 所在城市",
            "Show public IP city",
            "IPの都市を表示",
        ),
        settings.appearance.top_bar_location,
        SettingsChange::TopBarLocation,
        handler,
        &status,
    );
    check(
        &bar,
        tr(
            "显示实时网速",
            "Show real-time network speed",
            "通信速度を表示",
        ),
        settings.appearance.top_bar_speed,
        SettingsChange::TopBarSpeed,
        handler,
        &status,
    );
    check(
        &bar,
        tr(
            "显示网络延迟",
            "Show network latency",
            "ネットワーク遅延を表示",
        ),
        settings.appearance.top_bar_latency,
        SettingsChange::TopBarLatency,
        handler,
        &status,
    );
    let device = page(&stack, "device", tr("设备", "Device", "デバイス"));
    let radio_weight = Rc::new(Cell::new(settings.appearance.bluetooth_weight_percent));
    super::settings_bluetooth::build(
        &device,
        &settings.appearance,
        radio_weight.clone(),
        handler,
        &status,
    );
    super::settings_catalog::airplay(&device, &mdns, &settings.network, handler, &status);
    let filters = preference_section(
        &device,
        tr("设备过滤", "Device filters", "デバイスの絞り込み"),
        true,
    );
    check(
        &filters,
        tr(
            "隐藏离线设备",
            "Hide offline devices",
            "オフラインデバイスを隠す",
        ),
        settings.appearance.hide_offline_devices,
        SettingsChange::HideOffline,
        handler,
        &status,
    );
    check(
        &filters,
        tr(
            "显示设备图标",
            "Show device icons",
            "デバイスアイコンを表示",
        ),
        settings.appearance.show_device_icons,
        SettingsChange::DeviceIcons,
        handler,
        &status,
    );
    check(
        &filters,
        tr(
            "仅显示可连接设备",
            "Show only connectable devices",
            "接続可能なデバイスのみ表示",
        ),
        settings.appearance.connectable_devices_only,
        SettingsChange::ConnectableOnly,
        handler,
        &status,
    );
    let peer_signal = settings.appearance.peer_signal;
    check(
        &filters,
        tr(
            "显示对端上报的信号",
            "Show signal reported by peers",
            "相手が通知した信号を表示",
        ),
        peer_signal.show,
        SettingsChange::ShowPeerSignal,
        handler,
        &status,
    );
    check(
        &filters,
        tr("按对端信号排序", "Sort by peer signal", "相手の電波強度順"),
        peer_signal.sort,
        SettingsChange::SortPeerSignal,
        handler,
        &status,
    );
    let mut thresholds = vec![(
        None,
        tr("所有信号", "All signals", "すべての信号").to_owned(),
    )];
    thresholds.extend((-100..=-30).map(|db| (Some(db), format!("{db} dBm"))));
    choice(
        &filters,
        tr("对端最低 RSSI", "Minimum peer RSSI", "相手の最低RSSI"),
        peer_signal.minimum_dbm,
        thresholds,
        SettingsChange::MinimumPeerRssi,
        handler,
        &status,
    );
    device.append(account);
    let g = group(&device, tr("本机", "This device", "このデバイス"));
    entry(
        &g,
        tr("设备名称", "Device name", "デバイス名"),
        &settings.device.name,
        SettingsChange::DeviceName,
        handler,
        &status,
    );
    toggle(
        &g,
        tr("登录系统时启动", "Start on login", "ログイン時に起動"),
        settings.device.start_on_login,
        SettingsChange::StartOnLogin,
        handler,
        &status,
    );
    toggle(
        &g,
        tr("显示托盘图标", "Show tray icon", "トレイアイコンを表示"),
        settings.device.show_tray_icon,
        SettingsChange::ShowTray,
        handler,
        &status,
    );
    toggle(
        &g,
        tr(
            "关闭窗口时收起到托盘",
            "Minimize to tray on close",
            "閉じるとトレイに格納",
        ),
        settings.device.minimize_to_tray,
        SettingsChange::MinimizeToTray,
        handler,
        &status,
    );
    toggle(
        &g,
        tr(
            "自动连接已在设备消息中允许的设备",
            "Auto-connect devices approved in Device messages",
            "デバイスメッセージで許可した機器に自動接続",
        ),
        settings.device.auto_connect_paired_devices,
        SettingsChange::AutoConnectPairedDevices,
        handler,
        &status,
    );
    device.append(devices);
    let transfer = page(
        &stack,
        "transfers",
        tr("文件传输", "File transfer", "ファイル転送"),
    );
    let configuration = preference_section(
        &transfer,
        tr("传输配置", "Transfer configuration", "転送設定"),
        true,
    );
    let folder_line = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    let folder_title = tr("接收文件夹", "Receive folder", "受信フォルダー");
    let (input, save) = entry_controls(
        folder_title,
        &settings.transfer.save_location.to_string_lossy(),
        |value| SettingsChange::SaveLocation(value.into()),
        handler,
        &status,
    );
    let choose = folder_picker(&input, handler, &status);
    save.add_css_class("settings-small-button");
    input.add_css_class("receive-path");
    folder_line.append(&gtk::Label::new(Some(folder_title)));
    folder_line.append(&input);
    folder_line.append(&save);
    folder_line.append(&choose);
    configuration.append(&folder_line);
    let g = adw::PreferencesGroup::new();
    g.add_css_class("receive-config");
    configuration.append(&g);
    number(
        &g,
        tr("同时传输数量", "Concurrent transfers", "同時転送数"),
        settings.transfer.max_concurrent as u32,
        1..=8,
        |value| SettingsChange::ParallelTransfers(value as usize),
        handler,
        &status,
    );
    let chunk_title = tr("分片大小", "Chunk size", "チャンクサイズ");
    let chunk_row = adw::ActionRow::builder().title(chunk_title).build();
    let size = (settings.transfer.chunk_size_bytes() / 1024) as u32;
    let mut sizes = vec![64, 128, 256, 512];
    if !sizes.contains(&size) {
        sizes.push(size);
        sizes.sort_unstable();
    }
    let picker = preference_picker(
        chunk_title,
        size,
        sizes.into_iter().map(|n| (n, format!("{n} KiB"))).collect(),
        SettingsChange::TransferChunkKiB,
        handler,
        &status,
    );
    chunk_row.add_suffix(&picker);
    g.add(&chunk_row);
    number(
        &g,
        tr(
            "传输速率限制（MiB/s，0 为不限速）",
            "Transfer rate limit (MiB/s; 0 is unlimited)",
            "転送速度制限（MiB/s、0 は無制限）",
        ),
        settings.transfer.rate_limit_mib_per_sec,
        0..=500,
        SettingsChange::TransferRate,
        handler,
        &status,
    );
    let options = preference_section(
        &transfer,
        tr("传输选项", "Transfer options", "転送オプション"),
        false,
    );
    check(
        &options,
        tr(
            "显示传输完成通知",
            "Notify on transfer completion",
            "転送完了を通知",
        ),
        settings.transfer.notify_on_complete,
        SettingsChange::TransferNotifications,
        handler,
        &status,
    );
    check(
        &options,
        tr(
            "为支持的传输保留续传进度",
            "Keep checkpoints for resumable transfers",
            "対応する転送の再開情報を保持",
        ),
        settings.transfer.enable_resume,
        SettingsChange::ResumeTransfers,
        handler,
        &status,
    );
    check(
        &options,
        tr(
            "保留最近 128 条传输历史",
            "Keep the 128 most recent transfer results",
            "最近128件の転送履歴を保存",
        ),
        settings.transfer.keep_history,
        SettingsChange::KeepTransferHistory,
        handler,
        &status,
    );
    check(
        &options,
        tr(
            "传输时保持系统唤醒",
            "Keep this computer awake during transfers",
            "転送中はスリープさせない",
        ),
        settings.transfer.keep_awake,
        SettingsChange::KeepAwake,
        handler,
        &status,
    );
    let safety = preference_section(
        &transfer,
        tr("文件安全", "File security", "ファイルの安全性"),
        true,
    );
    check(
        &safety,
        tr(
            "交付前使用 ClamAV 扫描收件",
            "Scan incoming files with ClamAV before delivery",
            "受け取ったファイルを公開前にClamAVでスキャン",
        ),
        settings.transfer.scan_files,
        SettingsChange::ScanFiles,
        handler,
        &status,
    );
    use skybridge_core::transfer::FileScanLevel;
    choice(
        &safety,
        tr("病毒扫描等级", "Scan level", "スキャンレベル"),
        settings.transfer.scan_level,
        vec![
            (
                FileScanLevel::Standard,
                tr("标准", "Standard", "標準").into(),
            ),
            (FileScanLevel::Strict, tr("严格", "Strict", "厳格").into()),
        ],
        SettingsChange::ScanLevel,
        handler,
        &status,
    );
    let classic = preference_section(
        &transfer,
        tr(
            "已验证的本地连接",
            "Verified local connections",
            "認証済みのローカル接続",
        ),
        false,
    );
    check(
        &classic,
        tr(
            "接收来自已配对设备的文件",
            "Receive files from paired devices",
            "ペアリング済みの端末からファイルを受信",
        ),
        settings.transfer.receive_classic,
        SettingsChange::ReceiveClassic,
        handler,
        &status,
    );
    let retries = adw::PreferencesGroup::new();
    retries.add_css_class("receive-config");
    classic.append(&retries);
    number(
        &retries,
        tr(
            "中断后自动续传次数",
            "Automatic resume attempts",
            "中断後の自動再開回数",
        ),
        u32::from(settings.transfer.classic_retries),
        0..=10,
        SettingsChange::ClassicRetries,
        handler,
        &status,
    );
    let remote = page(
        &stack,
        "remote",
        tr("远程桌面", "Remote desktop", "リモートデスクトップ"),
    );
    let video = preference_section(
        &remote,
        tr(
            "画质与性能",
            "Quality and performance",
            "画質とパフォーマンス",
        ),
        true,
    );
    video_controls(&video, &settings.remote_desktop, handler, &status);
    let advanced_video = gtk::Expander::builder()
        .label(tr("高级选项", "Advanced video options", "詳細設定"))
        .build();
    let advanced_content = gtk::Box::new(gtk::Orientation::Vertical, 12);
    advanced_video.set_child(Some(&advanced_content));
    video.append(&advanced_video);
    let g = group(
        &advanced_content,
        tr("视频质量", "Video quality", "映像品質"),
    );
    number(
        &g,
        tr("帧率（FPS）", "Frame rate (FPS)", "フレームレート（FPS）"),
        settings.remote_desktop.framerate,
        1..=120,
        SettingsChange::VideoFramerate,
        handler,
        &status,
    );
    let key_label = tr(
        "关键帧间隔（帧）",
        "Key frame interval (frames)",
        "キーフレーム間隔（フレーム）",
    );
    let keys = preference_picker(
        key_label,
        settings.remote_desktop.key_frame_interval,
        (30..=240).step_by(30).map(|n| (n, n.to_string())).collect(),
        SettingsChange::KeyFrameInterval,
        handler,
        &status,
    );
    keys.set_widget_name("desktop-key-frame-interval");
    let key_row = adw::ActionRow::builder().title(key_label).build();
    key_row.add_suffix(&keys);
    g.add(&key_row);
    toggle(
        &g,
        tr(
            "请求低延迟视频",
            "Request low-latency video",
            "低遅延映像を要求",
        ),
        settings.remote_desktop.low_latency,
        SettingsChange::LowLatency,
        handler,
        &status,
    );
    number(
        &g,
        tr(
            "目标码率（Mbps）",
            "Target bitrate (Mbps)",
            "目標ビットレート（Mbps）",
        ),
        settings.remote_desktop.bitrate_mbps,
        1..=100,
        SettingsChange::VideoBitrate,
        handler,
        &status,
    );
    toggle(
        &g,
        tr("自适应比特率", "Adaptive bitrate", "適応ビットレート"),
        settings.remote_desktop.adaptive_bitrate,
        SettingsChange::AdaptiveBitrate,
        handler,
        &status,
    );
    let g = group(&remote, tr("显示设置", "Display", "表示設定"));
    let save = handler.clone();
    let message = status.clone();
    slider(
        &g,
        tr(
            "压缩级别（%）",
            "Display compression (%)",
            "表示の圧縮率（%）",
        ),
        1..=100,
        u32::from(
            settings
                .remote_desktop
                .display_compression_percent
                .unwrap_or(50),
        ),
        1,
        move |v| submit(&save, &message, SettingsChange::DisplayCompression(v)),
    );

    toggle(
        &g,
        tr(
            "全屏模式",
            "Open the remote screen in full screen",
            "リモート画面をフルスクリーンで開く",
        ),
        settings.remote_desktop.fullscreen_preview,
        SettingsChange::FullscreenPreview,
        handler,
        &status,
    );
    let g = group(&remote, tr("交互设置", "Interaction", "操作設定"));
    toggle(
        &g,
        tr(
            "滚轮与触控板滚动",
            "Wheel and trackpad scrolling",
            "ホイールとトラックパッドのスクロール",
        ),
        settings.remote_desktop.trackpad_gestures,
        SettingsChange::TrackpadGestures,
        handler,
        &status,
    );
    toggle(
        &g,
        tr(
            "启用文件传输",
            "Enable file transfer",
            "ファイル転送を有効にする",
        ),
        settings.remote_desktop.enable_file_transfer,
        SettingsChange::RemoteFileTransfer,
        handler,
        &status,
    );
    let save = handler.clone();
    let message = status.clone();
    slider(
        &g,
        tr("鼠标灵敏度", "Pointer sensitivity", "ポインター感度"),
        1..=50,
        u32::from(settings.remote_desktop.mouse_sensitivity_tenths),
        10,
        move |v| submit(&save, &message, SettingsChange::PointerSensitivity(v)),
    );
    let save = handler.clone();
    let message = status.clone();
    slider(
        &g,
        tr("滚动灵敏度", "Scroll sensitivity", "スクロールの感度"),
        1..=50,
        u32::from(settings.remote_desktop.scroll_sensitivity_tenths),
        10,
        move |v| submit(&save, &message, SettingsChange::ScrollSensitivity(v)),
    );
    toggle(
        &g,
        tr("鼠标加速", "Mouse acceleration", "マウスの加速"),
        settings.remote_desktop.mouse_acceleration,
        SettingsChange::MouseAcceleration,
        handler,
        &status,
    );
    toggle(
        &g,
        tr(
            "允许右键菜单",
            "Allow right-click menus",
            "右クリックメニューを許可",
        ),
        settings.remote_desktop.context_menu,
        SettingsChange::ContextMenu,
        handler,
        &status,
    );
    let save = handler.clone();
    let message = status.clone();
    slider(
        &g,
        tr(
            "双击间隔（毫秒）",
            "Double-click interval (ms)",
            "ダブルクリックの間隔（ミリ秒）",
        ),
        200..=1000,
        u32::from(settings.remote_desktop.double_click_interval_ms),
        1,
        move |v| submit(&save, &message, SettingsChange::DoubleClickInterval(v)),
    );
    toggle(
        &g,
        tr(
            "允许会话剪贴板同步",
            "Allow session clipboard synchronization",
            "セッションのクリップボード同期を許可",
        ),
        settings
            .device
            .capabilities
            .contains(&skybridge_core::discovery::DeviceCapability::Clipboard),
        SettingsChange::ClipboardSync,
        handler,
        &status,
    );
    toggle(
        &g,
        tr(
            "允许远程系统声音",
            "Allow remote system audio",
            "リモートシステム音声を許可",
        ),
        settings.remote_desktop.audio_redirection,
        SettingsChange::AudioRedirection,
        handler,
        &status,
    );
    let audio_title = tr("系统声音模式", "System audio mode", "システム音声モード");
    let audio_row = adw::ActionRow::builder().title(audio_title).build();
    let audio_picker = preference_picker(
        audio_title,
        settings.remote_desktop.audio_mode,
        vec![
            (
                skybridge_core::media::AudioMode::LowLatency,
                tr("低延迟", "Low latency", "低遅延").into(),
            ),
            (
                skybridge_core::media::AudioMode::HighFidelity,
                tr("高保真", "High fidelity", "高音質").into(),
            ),
        ],
        SettingsChange::RemoteAudioMode,
        handler,
        &status,
    );
    audio_row.add_suffix(&audio_picker);
    g.add(&audio_row);
    toggle(
        &g,
        tr(
            "允许共享本机屏幕（仍需确认）",
            "Allow sharing this screen (confirmation required)",
            "画面共有を許可（確認が必要）",
        ),
        settings.remote_desktop.allow_screen_sharing,
        SettingsChange::ScreenSharing,
        handler,
        &status,
    );
    toggle(
        &g,
        tr(
            "允许对端控制本机（仍需确认）",
            "Allow remote input (confirmation required)",
            "リモート入力を許可（確認が必要）",
        ),
        settings.remote_desktop.allow_control,
        SettingsChange::RemoteControl,
        handler,
        &status,
    );
    let net = group(
        &remote,
        tr("网络优化", "Network optimization", "ネットワーク最適化"),
    );
    toggle(
        &net,
        tr(
            "允许 WebRTC 屏幕共享和远程声音使用 UDP",
            "Allow UDP for WebRTC screen sharing and remote audio",
            "WebRTC 画面共有とリモート音声で UDP を許可",
        ),
        settings.remote_desktop.enable_udp_transport,
        SettingsChange::DesktopUdpTransport,
        handler,
        &status,
    );
    toggle(
        &net,
        tr(
            "启用带宽自适应",
            "Adapt frame delivery to bandwidth",
            "帯域幅に合わせてフレームを送信",
        ),
        settings.remote_desktop.adaptive_bandwidth,
        SettingsChange::AdaptiveBandwidth,
        handler,
        &status,
    );
    number(
        &net,
        tr(
            "视频带宽限制（Mbps，0 为不限）",
            "Video bandwidth limit (Mbps, 0 for unlimited)",
            "映像帯域制限（Mbps、0は無制限）",
        ),
        settings.remote_desktop.bandwidth_limit_mbps,
        0..=1000,
        SettingsChange::RemoteBandwidthLimit,
        handler,
        &status,
    );
    let encoding = preference_section(
        &advanced_content,
        tr("编码器", "Encoder", "エンコーダー"),
        true,
    );
    let quality = u32::from(settings.remote_desktop.quality);
    let mut qualities = vec![
        (18, tr("高画质", "High quality", "高画質").to_owned()),
        (23, tr("平衡", "Balanced", "バランス").to_owned()),
        (30, tr("高压缩", "High compression", "高圧縮").to_owned()),
    ];
    if !qualities.iter().any(|(n, _)| *n == quality) {
        qualities.push((quality, format!("QP {quality}")));
    }
    choice(
        &encoding,
        tr("编码质量", "Encoding quality", "エンコード品質"),
        quality,
        qualities,
        SettingsChange::EncoderQuality,
        handler,
        &status,
    );
    check(
        &encoding,
        tr(
            "自动选择可用的硬件编码器",
            "Use hardware encoding when available",
            "利用可能なハードウェアエンコーダーを使う",
        ),
        settings.remote_desktop.hardware_encoder
            != skybridge_core::remote::HardwareEncoder::Software,
        SettingsChange::HardwareEncoding,
        handler,
        &status,
    );
    check(
        &encoding,
        tr(
            "捕获鼠标指针",
            "Capture the pointer",
            "ポインターを取り込む",
        ),
        settings.remote_desktop.show_cursor,
        SettingsChange::CaptureCursor,
        handler,
        &status,
    );
    check(
        &encoding,
        tr(
            "请求对端使用 Apple Silicon 优化",
            "Request Apple Silicon optimization on the host",
            "接続先で Apple Silicon 最適化を要求",
        ),
        settings.remote_desktop.prefer_apple_encoder,
        SettingsChange::PreferAppleEncoder,
        handler,
        &status,
    );
    reset_button(
        &remote,
        tr(
            "恢复远程桌面默认设置",
            "Reset remote desktop preferences",
            "リモートデスクトップ設定をリセット",
        ),
        "win.reset-remote-preferences",
    );
    let monitoring = page(
        &stack,
        "monitoring",
        tr("系统监控", "System monitor", "システムモニター"),
    );
    build_monitor_settings(&monitoring, &settings.monitoring, handler, &status);
    let open = gtk::Button::with_label(tr(
        "查看实时主机数据",
        "Open live host measurements",
        "リアルタイム測定を開く",
    ));
    open.set_halign(gtk::Align::Start);
    open.set_action_name(Some("app.navigate"));
    open.set_action_target_value(Some(&"monitoring".to_variant()));
    monitoring.append(&open);
    let permissions = page(&stack, "security", tr("权限", "Permissions", "権限"));
    super::settings_permissions::build(&permissions);
    let advanced = page(&stack, "advanced", tr("高级", "Advanced", "詳細"));
    let debug = preference_section(
        &advanced,
        tr("调试选项", "Debug options", "デバッグ設定"),
        false,
    );
    use crate::settings::LogLevel;
    let mut log_levels = vec![
        (LogLevel::Error, "Error".into()),
        (LogLevel::Warn, "Warning".into()),
        (LogLevel::Info, "Info".into()),
        (LogLevel::Debug, "Debug".into()),
    ];
    if settings.developer.log_level == LogLevel::Trace {
        log_levels.push((LogLevel::Trace, "Trace".into()));
    }
    check(
        &debug,
        tr("启用详细日志", "Detailed logging", "詳細ログ"),
        settings.developer.verbose_logging,
        SettingsChange::VerboseLogging,
        handler,
        &status,
    );
    let versions = gtk::Label::builder()
        .xalign(0.)
        .selectable(true)
        .label(format!(
            "SkyBridge {} · GTK {}.{}.{} · {}",
            env!("CARGO_PKG_VERSION"),
            gtk::major_version(),
            gtk::minor_version(),
            gtk::micro_version(),
            std::env::consts::ARCH
        ))
        .build();
    let detail = gtk::CheckButton::with_label(tr(
        "显示调试信息",
        "Show diagnostic information",
        "診断情報を表示",
    ));
    crate::desktop::landmark(&detail, "preference-toggle");
    versions.set_visible(false);
    detail
        .bind_property("active", &versions, "visible")
        .sync_create()
        .build();
    debug.append(&detail);
    debug.append(&versions);
    check(
        &debug,
        tr(
            "保存连接阶段日志",
            "Save connection-stage diagnostics",
            "接続段階のログを保存",
        ),
        settings.developer.save_network_stages,
        SettingsChange::NetworkStageLog,
        handler,
        &status,
    );
    choice(
        &debug,
        tr("日志级别", "Log level", "ログレベル"),
        settings.developer.log_level,
        log_levels,
        SettingsChange::LogLevel,
        handler,
        &status,
    );
    let performance = preference_section(
        &advanced,
        tr("性能优化", "Performance", "パフォーマンス"),
        true,
    );
    use crate::PerformanceMode;
    choice(
        &performance,
        tr(
            "背景性能模式",
            "Background performance",
            "背景のパフォーマンス",
        ),
        settings.appearance.performance_mode,
        [
            (PerformanceMode::Extreme, tr("极致", "High", "高性能")),
            (
                PerformanceMode::Balanced,
                tr("平衡", "Balanced", "バランス"),
            ),
            (
                PerformanceMode::PowerSaving,
                tr("节能", "Power saving", "省電力"),
            ),
        ]
        .map(|(mode, label)| (mode, format!("{label} · {} FPS", mode.frame_target())))
        .into(),
        SettingsChange::PerformanceMode,
        handler,
        &status,
    );
    check(
        &performance,
        tr(
            "启用本机媒体硬件加速",
            "Use hardware acceleration for local capture and encoding",
            "ローカルのキャプチャ・エンコードのハードウェア支援",
        ),
        settings.developer.media_hardware_acceleration,
        SettingsChange::MediaHardwareAcceleration,
        handler,
        &status,
    );
    let weather_group = group(
        &advanced,
        tr("天气效果", "Weather effects", "天気のエフェクト"),
    );
    let weather_row = toggle(
        &weather_group,
        tr(
            "实时天气 API",
            "Real-time weather API",
            "リアルタイム天気 API",
        ),
        settings.appearance.realtime_weather,
        SettingsChange::RealtimeWeather,
        handler,
        &status,
    );
    weather_row.set_subtitle(tr(
        "使用城市级设备定位；无法定位时使用网络近似位置",
        "Use the device's city or its approximate network location",
        "都市レベルの位置またはネットワークの概算位置を使用",
    ));
    let metrics = preference_section(
        &advanced,
        tr("性能监测", "Performance monitor", "パフォーマンス監視"),
        true,
    );
    let developer = &settings.developer;
    check(
        &metrics,
        tr(
            "启用实时性能监控",
            "Sample live performance",
            "リアルタイムの性能監視",
        ),
        developer.live_metrics,
        SettingsChange::LiveMetrics,
        handler,
        &status,
    );
    check(
        &metrics,
        tr("显示 HUD 界面", "Show performance HUD", "HUDを表示"),
        developer.show_hud,
        SettingsChange::ShowHud,
        handler,
        &status,
    );
    check(
        &metrics,
        tr("帧率", "Frame rate", "フレームレート"),
        developer.hud_fps,
        SettingsChange::HudFps,
        handler,
        &status,
    );
    check(
        &metrics,
        tr("内存", "Resident memory", "常駐メモリ"),
        developer.hud_memory,
        SettingsChange::HudMemory,
        handler,
        &status,
    );
    use crate::HudCorner;
    choice(
        &metrics,
        tr("性能 HUD 显示位置", "HUD position", "HUDの位置"),
        developer.hud_corner,
        vec![
            (HudCorner::TopLeft, tr("左上", "Top left", "左上").into()),
            (HudCorner::TopRight, tr("右上", "Top right", "右上").into()),
            (
                HudCorner::BottomLeft,
                tr("左下", "Bottom left", "左下").into(),
            ),
            (
                HudCorner::BottomRight,
                tr("右下", "Bottom right", "右下").into(),
            ),
        ],
        SettingsChange::HudCorner,
        handler,
        &status,
    );
    check(
        &metrics,
        tr(
            "窗口隐藏时继续发现设备",
            "Continue device discovery while hidden",
            "非表示時もデバイスを検出",
        ),
        settings.network.scan_when_hidden,
        SettingsChange::BackgroundScan,
        handler,
        &status,
    );
    check(
        &metrics,
        tr(
            "优化内存使用",
            "Optimize memory usage",
            "メモリー使用を最適化",
        ),
        settings.monitoring.optimize_memory,
        SettingsChange::OptimizeMemory,
        handler,
        &status,
    );
    let limits = group(
        &advanced,
        tr("连接与信号", "Connections and signal", "接続と信号"),
    );
    number(
        &limits,
        tr(
            "最大并发 WebRTC 会话",
            "Maximum concurrent WebRTC sessions",
            "WebRTCの最大同時接続数",
        ),
        u32::from(settings.network.webrtc_session_limit),
        1..=4,
        SettingsChange::WebRtcLimit,
        handler,
        &status,
    );
    number(
        &limits,
        tr(
            "对端信号历史权重（%）",
            "Peer signal history weight (%)",
            "相手の信号履歴の重み（%）",
        ),
        u32::from(peer_signal.history_percent),
        10..=95,
        SettingsChange::PeerSignalHistory,
        handler,
        &status,
    );
    let weight = number(
        &limits,
        tr(
            "蓝牙信号新样本权重（%）",
            "Bluetooth signal weight for new samples (%)",
            "Bluetooth新規サンプルの重み（%）",
        ),
        u32::from(settings.appearance.bluetooth_weight_percent),
        1..=100,
        SettingsChange::BluetoothWeight,
        handler,
        &status,
    );
    weight.connect_value_changed(move |spin| radio_weight.set(spin.value_as_int() as u8));
    let network_options = preference_section(
        &advanced,
        tr("网络配置", "Network configuration", "ネットワーク構成"),
        true,
    );
    check(
        &network_options,
        tr(
            "优先使用 IPv6",
            "Prefer IPv6 when advertised",
            "IPv6 を優先",
        ),
        settings.network.prefer_ipv6,
        SettingsChange::PreferIpv6,
        handler,
        &status,
    );
    reset_button(
        &network_options,
        tr(
            "重置网络设置",
            "Reset network preferences",
            "ネットワーク設定をリセット",
        ),
        "win.reset-network-preferences",
    );
    let admission = preference_section(
        &advanced,
        tr("安全握手", "Secure handshake", "安全なハンドシェイク"),
        true,
    );
    desktop_handshake_controls(&admission, &settings.security, handler, &status);
    let probe_button = gtk::Button::with_label(tr(
        "检查 Q-Periapt 运行时",
        "Check Q-Periapt runtime",
        "Q-Periaptランタイムを確認",
    ));
    probe_button.set_halign(gtk::Align::Start);
    probe_button.add_css_class("settings-small-button");
    probe_button.set_action_name(Some("app.check-pqc-runtime"));
    admission.append(&probe_button);
    advanced.append(security);
    group(&advanced, tr("外观", "Appearance", "外観")).add(&row);
    let sync = gtk::Button::with_label(tr(
        "同步账号资料",
        "Sync account profile",
        "アカウントを同期",
    ));
    sync.set_halign(gtk::Align::Start);
    sync.set_action_name(Some("app.sync-account"));
    advanced.append(&sync);
    let effects = preference_section(
        &advanced,
        tr("界面效果", "Interface effects", "表示効果"),
        true,
    );
    check(
        &effects,
        tr("动态背景", "Animate background", "背景を動かす"),
        settings.appearance.animations,
        SettingsChange::Animations,
        handler,
        &status,
    );
    check(
        &effects,
        tr("玻璃透明效果", "Glass transparency", "ガラスの透明効果"),
        settings.appearance.glass,
        SettingsChange::Glass,
        handler,
        &status,
    );
    let mut first = None;
    for (name, symbol) in [
        ("general", None),
        ("network", Some(Symbol::Network)),
        ("device", Some(Symbol::Device)),
        ("transfers", Some(Symbol::Transfers)),
        ("remote", Some(Symbol::Remote)),
        ("monitoring", Some(Symbol::Monitoring)),
        ("security", Some(Symbol::Security)),
        ("advanced", Some(Symbol::Advanced)),
    ] {
        let child = stack
            .child_by_name(name)
            .expect("registered settings category");
        let title = stack
            .page(&child)
            .title()
            .expect("localized settings title");
        let button = gtk::ToggleButton::new();
        button.set_group(first.as_ref());
        if first.is_none() {
            first = Some(button.clone());
        }
        let label = gtk::Label::builder()
            .label(title.as_str())
            .xalign(0.)
            .build();
        let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        if let Some(symbol) = symbol {
            row.append(&super::settings_symbols::icon(symbol, 16));
        } else {
            row.append(&crate::components::settings_gear(16, false));
        }
        row.append(&label);
        button.set_child(Some(&row));
        button.add_css_class("flat");
        crate::desktop::landmark(&button, &format!("category-{name}"));
        button.add_css_class("settings-category");
        button.update_property(&[gtk::accessible::Property::Label(title.as_str())]);
        let stack = stack.downgrade();
        button.connect_toggled(move |button| {
            if button.is_active()
                && let Some(stack) = stack.upgrade()
            {
                stack.set_visible_child_name(name);
            }
        });
        nav.append(&button);
        if name == selected_category {
            button.set_active(true);
        }
    }
    Editor {
        widget: root,
        stack,
        weather: weather_row,
    }
}

fn build_monitor_settings(
    page: &gtk::Box,
    values: &crate::settings::MonitorSettings,
    handler: &ChangeHandler,
    status: &gtk::Label,
) {
    let config = preference_section(
        page,
        tr("监控配置", "Monitor configuration", "監視設定"),
        true,
    );
    let unit = tr("秒", "s", "秒");
    let intervals = crate::settings::MonitorSettings::INTERVALS
        .into_iter()
        .map(|n| (n, format!("{n} {unit}")))
        .collect();
    choice(
        &config,
        tr("刷新间隔", "Refresh interval", "更新間隔"),
        values.interval_seconds,
        intervals,
        SettingsChange::MonitorInterval,
        handler,
        status,
    );
    check(
        &config,
        tr(
            "启用实时监控",
            "Enable real-time monitoring",
            "リアルタイム監視",
        ),
        values.realtime,
        SettingsChange::MonitorRealtime,
        handler,
        status,
    );
    check(
        &config,
        tr(
            "启用性能警报",
            "Enable performance alerts",
            "パフォーマンス警告",
        ),
        values.alerts,
        SettingsChange::MonitorAlerts,
        handler,
        status,
    );
    check(
        &config,
        tr("显示趋势指示器", "Show trend indicators", "傾向を表示"),
        values.show_trends,
        SettingsChange::MonitorTrends,
        handler,
        status,
    );
    use crate::settings::MonitorChart;
    choice(
        &config,
        tr("图表类型", "Chart type", "グラフの種類"),
        values.chart,
        [
            (MonitorChart::Line, tr("折线图", "Line", "折れ線")),
            (MonitorChart::Bar, tr("柱状图", "Bar", "棒")),
            (MonitorChart::Area, tr("面积图", "Area", "面")),
        ]
        .into_iter()
        .map(|(c, l)| (c, l.to_owned()))
        .collect(),
        SettingsChange::MonitorChart,
        handler,
        status,
    );
    let history = group(
        page,
        tr(
            "本次运行的监控历史",
            "Monitoring history for this run",
            "今回の監視履歴",
        ),
    );
    number(
        &history,
        tr("保留天数", "Retention days", "保持日数"),
        values.history_days,
        1..=365,
        SettingsChange::HistoryDays,
        handler,
        status,
    );
    number(
        &history,
        tr("最大历史点数", "Maximum history points", "履歴の最大件数"),
        values.max_points,
        50..=2000,
        SettingsChange::HistoryPoints,
        handler,
        status,
    );
    let history_tools = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    for (name, title) in [
        (
            "win.export-monitor",
            tr("导出监控数据", "Export measurements", "測定値を書き出す"),
        ),
        (
            "win.clear-monitor",
            tr("清空监控历史", "Clear history", "履歴を消去"),
        ),
        (
            "win.reset-monitor",
            tr("还原监控设置", "Reset monitor settings", "監視設定を初期化"),
        ),
    ] {
        let button = gtk::Button::with_label(title);
        button.set_action_name(Some(name));
        history_tools.append(&button);
    }
    page.append(&history_tools);
    use crate::settings::SamplingPrecision;
    choice(
        &config,
        tr("采样精度", "Sampling precision", "サンプリング精度"),
        values.precision,
        [
            (SamplingPrecision::Low, tr("低", "Low", "低")),
            (SamplingPrecision::Normal, tr("标准", "Normal", "標準")),
            (SamplingPrecision::High, tr("高", "High", "高")),
        ]
        .into_iter()
        .map(|(v, l)| (v, l.to_owned()))
        .collect(),
        SettingsChange::SamplingPrecision,
        handler,
        status,
    );
    check(
        &config,
        tr("启用声音警报", "Sound alerts", "警告音"),
        values.sound,
        SettingsChange::MonitorSound,
        handler,
        status,
    );
    check(
        &config,
        tr(
            "发送系统通知",
            "Send desktop notifications",
            "デスクトップ通知を送る",
        ),
        values.notify,
        SettingsChange::MonitorNotify,
        handler,
        status,
    );
    let display = preference_section(page, tr("显示指标", "Displayed metrics", "表示項目"), true);
    check(
        &display,
        tr("CPU 使用率", "CPU usage", "CPU使用率"),
        values.show_cpu,
        SettingsChange::MonitorCpu,
        handler,
        status,
    );
    check(
        &display,
        tr("内存使用率", "Memory usage", "メモリ使用率"),
        values.show_memory,
        SettingsChange::MonitorMemory,
        handler,
        status,
    );
    check(
        &display,
        tr("网络吞吐量", "Network throughput", "通信量"),
        values.show_network,
        SettingsChange::MonitorNetwork,
        handler,
        status,
    );
    check(
        &display,
        tr("温度", "Temperature", "温度"),
        values.show_temperature,
        SettingsChange::MonitorTemperature,
        handler,
        status,
    );
    check(
        &display,
        tr("磁盘使用率", "Disk usage", "ディスク使用率"),
        values.show_disk,
        SettingsChange::MonitorDisk,
        handler,
        status,
    );
    check(
        &display,
        tr("风扇转速", "Fan speed", "ファン回転数"),
        values.show_fan,
        SettingsChange::MonitorFan,
        handler,
        status,
    );
    let sensors = preference_section(
        page,
        tr("传感器警报", "Sensor alerts", "センサー警告"),
        true,
    );
    check(
        &sensors,
        tr(
            "启用热节流警报",
            "Alert on thermal throttling",
            "サーマルスロットリングの警告",
        ),
        values.throttle_alerts,
        SettingsChange::ThrottleAlerts,
        handler,
        status,
    );
    check(
        &sensors,
        tr(
            "启用温度监控警报",
            "Enable temperature alerts",
            "温度警告を有効にする",
        ),
        values.temperature_alerts,
        SettingsChange::TemperatureAlerts,
        handler,
        status,
    );
    check(
        &sensors,
        tr(
            "启用风扇转速警报",
            "Enable fan speed alerts",
            "ファン回転数警告を有効にする",
        ),
        values.fan_alerts,
        SettingsChange::FanAlerts,
        handler,
        status,
    );
    let limits = group(page, tr("警报阈值", "Alert thresholds", "警告しきい値"));
    number(
        &limits,
        tr("CPU 阈值（%）", "CPU threshold (%)", "CPU しきい値 (%)"),
        values.cpu_threshold,
        50..=95,
        SettingsChange::CpuThreshold,
        handler,
        status,
    );
    number(
        &limits,
        tr(
            "内存阈值（%）",
            "Memory threshold (%)",
            "メモリしきい値 (%)",
        ),
        values.memory_threshold,
        50..=95,
        SettingsChange::MemoryThreshold,
        handler,
        status,
    );
    number(
        &limits,
        tr(
            "温度阈值（°C）",
            "Temperature threshold (°C)",
            "温度しきい値 (°C)",
        ),
        values.temperature_threshold,
        60..=95,
        SettingsChange::TemperatureThreshold,
        handler,
        status,
    );
    number(
        &limits,
        tr(
            "磁盘阈值（%）",
            "Disk threshold (%)",
            "ディスクしきい値 (%)",
        ),
        values.disk_threshold,
        70..=95,
        SettingsChange::DiskThreshold,
        handler,
        status,
    );
    number(
        &limits,
        tr(
            "风扇阈值（RPM）",
            "Fan threshold (RPM)",
            "ファンしきい値 (RPM)",
        ),
        values.fan_threshold,
        2000..=8000,
        SettingsChange::FanThreshold,
        handler,
        status,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verbose_switch_preserves_the_selected_log_level() {
        let mut settings = AppSettings::default();
        SettingsChange::LogLevel(crate::LogLevel::Warn)
            .apply(&mut settings)
            .unwrap();
        SettingsChange::VerboseLogging(true)
            .apply(&mut settings)
            .unwrap();
        assert_eq!(settings.developer.log_level, crate::LogLevel::Warn);
        assert_eq!(
            settings.developer.effective_log_level(),
            crate::LogLevel::Debug
        );
        SettingsChange::VerboseLogging(false)
            .apply(&mut settings)
            .unwrap();
        assert_eq!(
            settings.developer.effective_log_level(),
            crate::LogLevel::Warn
        );
        assert_eq!(settings.developer.log_level, crate::LogLevel::Warn);
    }

    #[test]
    fn appearance_and_logging_survive_reopening_without_changing_stream_preferences() {
        let mut settings = AppSettings::default();
        let video = settings.remote_desktop.framerate;
        assert_eq!(
            settings.appearance.performance_mode,
            crate::PerformanceMode::Balanced
        );
        assert_eq!(
            settings.developer.effective_log_level(),
            crate::LogLevel::Info
        );
        SettingsChange::PerformanceMode(crate::PerformanceMode::PowerSaving)
            .apply(&mut settings)
            .unwrap();
        SettingsChange::VerboseLogging(true)
            .apply(&mut settings)
            .unwrap();
        SettingsChange::LogLevel(crate::LogLevel::Error)
            .apply(&mut settings)
            .unwrap();
        let mut stored = serde_json::to_value(&settings).unwrap();
        let restored: AppSettings = serde_json::from_value(stored.clone()).unwrap();
        assert_eq!(restored.remote_desktop.framerate, video);
        assert_eq!(restored.appearance.performance_mode.frame_target(), 15);
        assert_eq!(restored.developer.log_level, crate::LogLevel::Error);
        assert_eq!(
            restored.developer.effective_log_level(),
            crate::LogLevel::Debug
        );

        stored["appearance"]
            .as_object_mut()
            .unwrap()
            .remove("performance_mode")
            .unwrap();
        stored["developer"]
            .as_object_mut()
            .unwrap()
            .remove("verbose_logging")
            .unwrap();
        let legacy: AppSettings = serde_json::from_value(stored).unwrap();
        assert_eq!(legacy.appearance.performance_mode.frame_target(), 30);
        assert_eq!(
            legacy.developer.effective_log_level(),
            crate::LogLevel::Error
        );
    }

    #[test]
    fn udp_is_independent_of_local_sharing_files_and_the_saved_audio_profile() {
        use skybridge_core::media::AudioMode;
        let mut settings = AppSettings::default();
        let files = settings.allows_webrtc_files();
        for change in [
            SettingsChange::AudioRedirection(true),
            SettingsChange::RemoteAudioMode(AudioMode::HighFidelity),
            SettingsChange::ScreenSharing(true),
        ] {
            change.apply(&mut settings).unwrap();
        }
        assert!(settings.remote_desktop.allows_desktop_audio());
        assert!(settings.remote_desktop.allows_webrtc_screen());
        SettingsChange::DesktopUdpTransport(false)
            .apply(&mut settings)
            .unwrap();
        SettingsChange::ResetRemotePreferences
            .apply(&mut settings)
            .unwrap();
        let saved: crate::RemoteDesktopSettings =
            serde_json::from_value(serde_json::to_value(&settings.remote_desktop).unwrap())
                .unwrap();
        assert!(!saved.allows_webrtc_screen() && !saved.allows_desktop_audio());
        assert!(saved.allow_screen_sharing && saved.audio_redirection);
        assert_eq!(saved.audio_mode, AudioMode::HighFidelity);
        assert_eq!(settings.allows_webrtc_files(), files);
    }

    #[test]
    fn webrtc_choices_keep_a_saved_requirement_visible_without_recommending_an_unavailable_suite() {
        use crate::WebRtcPqcSuite::*;
        let offered = webrtc_suite_options(None);
        assert_eq!(offered[0].0, None);
        assert!(!offered.iter().any(|(v, _)| *v == Some(QPeriaptAbi2)));
        for suite in [MlKem768, XWing] {
            let available = crate::DesktopHandshakeMode::Only(suite).available();
            assert_eq!(offered.iter().any(|(v, _)| *v == Some(suite)), available);
            let saved = webrtc_suite_options(Some(suite));
            let labels = saved
                .iter()
                .filter(|(v, _)| *v == Some(suite))
                .collect::<Vec<_>>();
            assert_eq!(labels.len(), 1);
            assert_eq!(labels[0].1.contains(" · "), !available);

            let mut settings = AppSettings::default();
            settings.security.webrtc_suite = Some(suite);
            settings.validate().unwrap();
            let original = settings.security.exact_webrtc_suites();
            SettingsChange::VideoBitrate(24)
                .apply(&mut settings)
                .unwrap();
            assert_eq!(settings.security.exact_webrtc_suites(), original);
            if !skybridge_core::p2p::qperiapt_is_environment_requested() {
                SettingsChange::WebRtcSuite(None)
                    .apply(&mut settings)
                    .unwrap();
                assert_eq!(settings.security.exact_webrtc_suites(), None);
            }
        }
    }

    #[test]
    fn webrtc_cannot_save_an_unavailable_override_or_change_an_exact_desktop_policy() {
        use crate::{DesktopHandshakeMode::*, WebRtcPqcSuite::*};
        for suite in [MlKem768, XWing, QPeriaptAbi2] {
            let mut settings = AppSettings::default();
            let previous = serde_json::to_value(&settings.security).unwrap();
            let applied = SettingsChange::WebRtcSuite(Some(suite)).apply(&mut settings);
            if suite == QPeriaptAbi2
                || !Only(suite).available()
                || skybridge_core::p2p::qperiapt_is_environment_requested()
            {
                assert!(
                    applied.is_err(),
                    "unavailable WebRTC override was accepted: {suite:?}"
                );
                assert_eq!(serde_json::to_value(&settings.security).unwrap(), previous);
            } else {
                applied.unwrap();
                assert_eq!(
                    settings.security.exact_webrtc_suites(),
                    Some(vec![suite.suite_id()])
                );
                SettingsChange::WebRtcSuite(None)
                    .apply(&mut settings)
                    .unwrap();
                assert_eq!(serde_json::to_value(&settings.security).unwrap(), previous);
            }
            for mode in [ClassicOnly, Only(XWing), Only(MlKem768), Only(QPeriaptAbi2)] {
                settings.security.set_desktop_mode(mode);
                let saved = serde_json::to_value(&settings.security).unwrap();
                assert!(
                    SettingsChange::WebRtcSuite(Some(suite))
                        .apply(&mut settings)
                        .is_err()
                );
                assert_eq!(serde_json::to_value(&settings.security).unwrap(), saved);
            }
        }
    }

    #[test]
    fn a_setting_patch_preserves_unrelated_identity_and_security() {
        let mut settings = AppSettings::default();
        settings.device.name = "Existing name".into();
        let original_path = settings.transfer.save_location.clone();
        assert!(
            SettingsChange::SaveLocation("relative".into())
                .apply(&mut settings)
                .is_err()
        );
        assert_eq!(settings.transfer.save_location, original_path);
        let security = serde_json::to_value(&settings.security).unwrap();
        let network = serde_json::to_value(&settings.network).unwrap();
        SettingsChange::VideoBitrate(24)
            .apply(&mut settings)
            .unwrap();
        assert_eq!(settings.remote_desktop.bitrate_mbps, 24);
        assert_eq!(settings.device.name, "Existing name");
        assert_eq!(serde_json::to_value(&settings.security).unwrap(), security);
        assert_eq!(serde_json::to_value(&settings.network).unwrap(), network);
        SettingsChange::VideoFramerate(0)
            .apply(&mut settings)
            .unwrap();
        assert!(settings.validate().is_err());
    }
}
