//! Native controls submit one typed change; the application applies it to its latest state.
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
    Appearance(AppearanceMode),
    DeviceName(String),
    StartOnLogin(bool),
    ShowTray(bool),
    MinimizeToTray(bool),
    Mdns(bool),
    WebRtc(bool),
    SaveLocation(PathBuf),
    ParallelTransfers(usize),
    VideoBitrate(u32),
    VideoFramerate(u32),
    ClipboardSync(bool),
    AudioRedirection(bool),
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
            Self::Appearance(v) => settings.appearance.mode = *v,
            Self::DeviceName(v) => settings.device.name = v.clone(),
            Self::StartOnLogin(v) => settings.device.start_on_login = *v,
            Self::ShowTray(v) => settings.device.show_tray_icon = *v,
            Self::MinimizeToTray(v) => settings.device.minimize_to_tray = *v,
            Self::Mdns(v) => settings.network.enable_mdns = *v,
            Self::WebRtc(v) => settings.network.enable_webrtc = *v,
            Self::SaveLocation(v) => settings.transfer.save_location = v.clone(),
            Self::ParallelTransfers(v) => settings.transfer.max_concurrent = *v,
            Self::VideoBitrate(v) => settings.remote_desktop.bitrate_mbps = *v,
            Self::VideoFramerate(v) => settings.remote_desktop.framerate = *v,
            Self::AudioRedirection(v) => settings.remote_desktop.audio_redirection = *v,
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
fn submit(handler: &ChangeHandler, status: &gtk::Label, change: SettingsChange) -> bool {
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
            status.set_text(tr(
                "已保存，将用于后续操作",
                "Saved for subsequent operations",
                "保存しました",
            ));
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
fn toggle(
    group: &adw::PreferencesGroup,
    title: &str,
    value: bool,
    change: fn(bool) -> SettingsChange,
    handler: &ChangeHandler,
    status: &gtk::Label,
) {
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
}
fn number(
    group: &adw::PreferencesGroup,
    title: &str,
    value: u32,
    range: std::ops::RangeInclusive<u32>,
    change: fn(u32) -> SettingsChange,
    handler: &ChangeHandler,
    status: &gtk::Label,
) {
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
}
fn entry(
    group: &adw::PreferencesGroup,
    title: &str,
    value: &str,
    change: fn(String) -> SettingsChange,
    handler: &ChangeHandler,
    status: &gtk::Label,
) {
    let row = adw::ActionRow::builder().title(title).build();
    let input = gtk::Entry::builder()
        .text(value)
        .hexpand(true)
        .valign(gtk::Align::Center)
        .build();
    let save = gtk::Button::with_label(tr("保存", "Save", "保存"));
    save.set_valign(gtk::Align::Center);
    let handler = handler.clone();
    let status = status.clone();
    let value = input.clone();
    save.connect_clicked(move |_| {
        submit(&handler, &status, change(value.text().trim().to_string()));
    });
    row.add_suffix(&input);
    row.add_suffix(&save);
    group.add(&row);
}
fn page(stack: &gtk::Stack, id: &str, title: &str) -> gtk::Box {
    let content = gtk::Box::new(gtk::Orientation::Vertical, 20);
    content.set_margin_top(24);
    content.set_margin_bottom(24);
    content.set_margin_start(24);
    content.set_margin_end(24);
    let heading = gtk::Label::new(Some(title));
    heading.add_css_class("title-2");
    heading.set_xalign(0.0);
    content.append(&heading);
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
    page.append(&group);
    group
}

pub(super) fn build(
    settings: &AppSettings,
    account: &gtk::Box,
    security: &gtk::Box,
    devices: &gtk::Box,
    handler: &ChangeHandler,
) -> gtk::Box {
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
    let sidebar = gtk::StackSidebar::new();
    sidebar.set_stack(&stack);
    sidebar.set_width_request(170);
    sidebar.add_css_class("settings-sidebar");
    body.append(&sidebar);
    body.append(&stack);
    root.append(&body);
    root.append(&status);
    let general = page(&stack, "general", tr("通用", "General", "一般"));
    let appearance = group(&general, tr("外观", "Appearance", "外観"));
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
    appearance.add(&row);
    general.append(account);
    let network = page(&stack, "network", tr("网络", "Network", "ネットワーク"));
    let g = group(
        &network,
        tr("发现与连接", "Discovery and connections", "検出と接続"),
    );
    toggle(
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
    let device = page(&stack, "device", tr("设备", "Device", "デバイス"));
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
    device.append(devices);
    let transfer = page(
        &stack,
        "transfers",
        tr("文件传输", "File transfer", "ファイル転送"),
    );
    let g = group(
        &transfer,
        tr("接收与并发", "Receiving and concurrency", "受信と同時転送"),
    );
    entry(
        &g,
        tr("接收文件夹", "Receive folder", "受信フォルダー"),
        &settings.transfer.save_location.to_string_lossy(),
        |value| SettingsChange::SaveLocation(value.into()),
        handler,
        &status,
    );
    number(
        &g,
        tr("同时传输数量", "Concurrent transfers", "同時転送数"),
        settings.transfer.max_concurrent as u32,
        1..=8,
        |value| SettingsChange::ParallelTransfers(value as usize),
        handler,
        &status,
    );
    let remote = page(
        &stack,
        "remote",
        tr("远程桌面", "Remote desktop", "リモートデスクトップ"),
    );
    let g = group(&remote, tr("视频质量", "Video quality", "映像品質"));
    number(
        &g,
        tr("帧率（FPS）", "Frame rate (FPS)", "フレームレート（FPS）"),
        settings.remote_desktop.framerate,
        1..=120,
        SettingsChange::VideoFramerate,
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
    let monitoring = page(
        &stack,
        "monitoring",
        tr("系统监控", "System monitor", "システムモニター"),
    );
    let open = gtk::Button::with_label(tr(
        "查看实时主机数据",
        "Open live host measurements",
        "リアルタイム測定を開く",
    ));
    open.set_halign(gtk::Align::Start);
    open.set_action_name(Some("app.navigate"));
    open.set_action_target_value(Some(&"monitoring".to_variant()));
    monitoring.append(&open);
    let permissions = page(&stack, "security", tr("安全", "Security", "セキュリティ"));
    permissions.append(security);
    let advanced = page(&stack, "advanced", tr("高级", "Advanced", "詳細"));
    let sync = gtk::Button::with_label(tr(
        "同步账号资料",
        "Sync account profile",
        "アカウントを同期",
    ));
    sync.set_halign(gtk::Align::Start);
    sync.set_action_name(Some("app.sync-account"));
    advanced.append(&sync);
    stack.set_visible_child_name("general");
    root
}

#[cfg(test)]
mod tests {
    use super::*;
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
