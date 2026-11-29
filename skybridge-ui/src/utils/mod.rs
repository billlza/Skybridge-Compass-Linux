//! UI Utilities

use std::env;

use gtk4::{self};
use libadwaita as adw;

use crate::settings::{AppearanceMode, InterfaceLanguage};
use std::sync::OnceLock;

static INTERFACE_LANGUAGE: OnceLock<InterfaceLanguage> = OnceLock::new();

/// Initialize before constructing widgets so one running UI uses a consistent language.
pub fn initialize_language(language: InterfaceLanguage) {
    INTERFACE_LANGUAGE.get_or_init(|| language);
}

/// Select account and brand strings using the desktop's language preference order.
pub fn localized_text<'a>(zh: &'a str, en: &'a str, ja: &'a str) -> &'a str {
    match INTERFACE_LANGUAGE.get().copied().unwrap_or_default() {
        InterfaceLanguage::Chinese => return zh,
        InterfaceLanguage::English => return en,
        InterfaceLanguage::Japanese => return ja,
        InterfaceLanguage::System => {}
    }
    for language in gtk4::glib::language_names() {
        if language.starts_with("zh") {
            return zh;
        }
        if language.starts_with("ja") {
            return ja;
        }
        if language.starts_with("en") {
            return en;
        }
    }
    en
}

/// Localized labels shared by the live desktop pages.
pub fn text(source: &str) -> &str {
    let zh = match source {
        "Online devices in the synchronized account roster" => "已同步账号设备列表中的在线设备",
        "Open preview" => "打开画面",
        "Receiving remote screen" => "正在接收远程画面",
        "USB Inventory" => "USB 设备清单",
        "Reading USB devices…" => "正在读取 USB 设备…",
        "USB inventory unavailable" => "USB 设备清单不可用",
        "No USB devices" => "未发现 USB 设备",
        "USB devices attached to this Linux host appear here" => {
            "此处显示连接到这台 Linux 主机的 USB 设备"
        }
        "Attached device inventory" => "主机实际连接的设备",
        "Attached devices" => "已连接设备",
        "USB port" => "USB 端口",
        "Link speed" => "连接速率",
        "Transfer Queue" => "传输队列",
        "No Transfers" => "暂无传输",
        "No tasks" => "暂无任务",
        "Completed and in-progress jobs appear here" => "正在进行及已结束的传输显示在这里",
        "Transfer queue idle" => "传输队列空闲",
        "Transfers active" => "正在传输",
        "Transfer status unavailable" => "传输状态不可用",
        "Recently received files" => "最近接收的文件",
        "No received files in this session" => "本次运行尚未接收文件",
        "Received" => "已接收",
        "Completed" => "已完成",
        "Failed" => "失败",
        "Cancelled" => "已取消",
        "Paused" => "已暂停",
        "Pending" => "等待中",
        "Declined" => "已拒绝",
        "Transfer failed" => "传输失败",
        "Open containing folder" => "打开所在文件夹",
        "Could not open folder" => "无法打开文件夹",
        "No active session" => "无活跃会话",
        "Choose a device" => "选择设备",
        "Primary Session" => "当前会话",
        "Transport" => "传输通道",
        "Latency" => "延迟",
        "Transport details appear when measured." => "建立会话后显示可用的通道信息。",
        "No latency measurement available" => "暂无延迟测量",
        "Trusted peers will surface here once a verified remote session is established." => {
            "连接并批准设备后显示远程会话。"
        }
        "Preview" => "画面预览",
        "Waiting for a remote screen" => "等待远程画面",
        "Choose a device and approve the session to view its screen." => {
            "选择设备并批准会话后查看远程画面。"
        }
        "Choose a device to start a session" => "选择设备以开始会话",
        "Session ready" => "会话已就绪",
        "WebRTC peer left the session" => "对方已结束会话",
        "Session ended" => "会话已结束",
        "Main Console" => "主控制台",
        "Device Discovery" => "设备发现",
        "USB Management" => "USB 管理",
        "File Transfer (Post-Quantum Security)" => {
            return localized_text(
                "文件传输（量子安全）",
                source,
                "ファイル転送（量子耐性セキュリティ）",
            );
        }
        "Remote Desktop (Post-Quantum Security)" => {
            return localized_text(
                "远程桌面（量子安全）",
                source,
                "リモートデスクトップ（量子耐性セキュリティ）",
            );
        }
        "System Monitor" => "系统监控",
        "Settings" => "设置",
        "Next-Gen Cross-Platform Connection Experience" => "下一代跨平台连接体验",
        "Not signed in" => "未登录",
        "Select sign-in method" => "选择登录方式",
        "Email" => "邮箱",
        "Password" => "密码",
        "Sign in with Email" => "邮箱登录",
        "Create Account" => "注册账号",
        "Phone" => "手机号",
        "Phone number (+86...)" => "手机号（含国家区号）",
        "SMS code" => "短信验证码",
        "Send sign-in code" => "发送验证码",
        "Verify Sign In" => "验证并登录",
        "Sign in with Apple" => "通过 Apple 登录",
        "Online Devices" => "在线设备",
        "Active Sessions" => "远程会话",
        "Transfer Tasks" => "传输任务",
        "System Status" => "系统状态",
        "Searching for nearby devices" => "正在发现附近设备",
        "Remote Sessions" => "远程会话",
        "Quick Actions" => "快捷操作",
        "Scan Devices" => "发现设备",
        "File Transfer" => "文件传输",
        "New Session" => "新建会话",
        "View all devices" => "查看全部设备",
        "Account devices" => "账号设备",
        "Nearby devices" => "近距设备",
        "Discovered Devices" => "发现的设备",
        "No peers discovered" => "尚未发现设备",
        "No Devices Found" => "未发现设备",
        "Check your network connection" => "检查设备是否处于同一网络",
        "No Active Sessions" => "无活跃会话",
        "Connect to a device to start a session" => "从设备发现开始新的会话",
        "Scanning…" => "扫描中…",
        "Scanning..." => "扫描中…",
        "Scanning via mDNS..." => "正在发现附近设备",
        "Device discovery is disabled" => "自动发现已关闭",
        "Partly Cloudy" => "局部多云",
        "Cloudy" => "多云",
        "Overcast" => "阴",
        "Clear" => "晴",
        "Sunny" => "晴",
        "Light rain" => "小雨",
        "Empty" => "暂无设备",
        "Populated" => "已有设备",
        "Nearby peers available" => "发现附近设备",
        "Cycle appearance mode" => "切换外观",
        "Cross-Network WebRTC" => "跨网络连接",
        "No active connection code" => "尚未创建连接码",
        "Create Code" => "创建连接码",
        "Join" => "加入连接",
        "Connection Code" => "连接码",
        "Enter connection code" => "输入连接码",
        "Host" => "创建连接",
        "Humidity" => "湿度",
        "Visibility" => "能见度",
        "Wind" => "风速",
        "Loading weather…" => "正在获取天气…",
        "Excellent" => "极佳",
        "Good" => "良好",
        "Needs Attention" => "需注意",
        "System Overview" => "系统概览",
        "Connection status" => "连接状态",
        "Search devices..." => "搜索设备…",
        "No matching devices" => "没有匹配的设备",
        "Connected" => "已连接",
        "Disconnected" => "未连接",
        "Refresh" => "刷新",
        "General" => "通用",
        "Network" => "网络",
        "Device" => "设备",
        "Remote Desktop" => "远程桌面",
        "Security" => "安全",
        "Advanced" => "高级",
        "Transfer Settings" => "传输设置",
        "Device Settings" => "设备设置",
        "Remote Desktop Settings" => "远程桌面设置",
        "Network Settings" => "网络设置",
        "Security Settings" => "安全设置",
        "Apply" => "应用",
        "Save" => "保存",
        "Cancel" => "取消",
        "Send file" => "发送文件",
        "Choose a file to send" => "选择要发送的文件",
        "Connect and approve a device to send files" => "连接并确认设备后即可发送文件",
        "Ready to send" => "可以发送文件",
        "Preparing and sending file" => "正在准备并发送文件",
        "File verified by receiver" => "接收端已校验文件",
        "Reset" => "重置",
        "Light" => "浅色",
        "Dark" => "深色",
        "System" => "跟随系统",
        "Weather" => "天气",
        "Weather not loaded" => "天气尚未加载",
        "Weather unavailable; refresh to retry" => "天气暂时不可用，可刷新重试",
        "Approximate network location" => "按网络估算位置",
        "Observation time" => "观测时间",
        "Wind Speed" => "风速",
        "Memory" => "内存",
        "Bandwidth" => "网络吞吐量",
        "Hottest sensor" => "最高传感器温度",
        "Live Snapshot" => "实时监测",
        "Some measurements unavailable" => "部分监测数据不可用",
        "CPU measurement unavailable" => "CPU 数据不可用",
        "Memory measurement unavailable" => "内存数据不可用",
        "Network measurement unavailable" => "网络数据不可用",
        "Account profile" => "账号资料",
        "Account" => "账号",
        "Sign Out" => "退出登录",
        "Signed In" => "已登录",
        "Sync Status" => "同步状态",
        "Account profile synchronized" => "账号资料已同步",
        "Local preferences" => "本机偏好设置",
        "Post-quantum policy" => "后量子策略",
        "Trusted KEM cache" => "已批准设备密钥缓存",
        "Fallback cooldown" => "协议回退冷却时间",
        "Linux desktop" => "Linux 桌面",
        "Available logical processors" => "可用逻辑处理器",
        "Waiting for measurements" => "等待采样",
        "Live host measurements" => "实时主机数据",
        "Measurements unavailable" => "监测数据不可用",
        "Host measurements" => "主机实测数据",
        "CPU utilization" => "CPU 使用率",
        "Memory utilization" => "内存使用率",
        "Network throughput" => "网络吞吐量",
        "Aggregate network throughput, excluding loopback" => "网络总吞吐量（不含回环接口）",
        "Identity will be verified when connecting" => "连接时验证设备身份",
        "Online" => "在线",
        "Offline" => "离线",
        "devices" => "台设备",
        _ => source,
    };
    localized_text(zh, source, source)
}

/// Common displayed product name; identifiers and protocol names remain stable.
pub fn app_name() -> &'static str {
    localized_text("云桥司南", "SkyBridge Compass", "SkyBridge Compass")
}

fn fallback_icon_names(icon_name: &str) -> &'static [&'static str] {
    match icon_name {
        "com.skybridge.compass.ubuntu" => &["network-workgroup-symbolic", "view-grid-symbolic"],
        "go-home-symbolic" => &["view-grid-symbolic", "network-workgroup-symbolic"],
        "system-search-symbolic" => &["view-grid-symbolic", "computer-symbolic"],
        "applications-graphics-symbolic" => {
            &["preferences-system-symbolic", "emblem-system-symbolic"]
        }
        "computer-apple-symbolic" => &[
            "computer-symbolic",
            "network-workgroup-symbolic",
            "view-grid-symbolic",
        ],
        "computer-symbolic" => &["network-workgroup-symbolic", "view-grid-symbolic"],
        "phone-symbolic" | "phone-apple-iphone-symbolic" => {
            &["network-workgroup-symbolic", "computer-symbolic"]
        }
        "usb-symbolic" => &[
            "drive-harddisk-usb-symbolic",
            "drive-removable-media",
            "folder-symbolic",
        ],
        "utilities-system-monitor-symbolic" => &[
            "utilities-system-monitor",
            "system-run-symbolic",
            "computer-symbolic",
        ],
        "video-display-symbolic" => &[
            "network-wireless-symbolic",
            "network-workgroup-symbolic",
            "view-grid-symbolic",
        ],
        "checkmark.seal-symbolic" => &["emblem-ok-symbolic"],
        "speedometer-symbolic" => &["network-wireless-symbolic", "view-grid-symbolic"],
        "activity-symbolic" => &["face-smile-symbolic", "network-workgroup-symbolic"],
        "cpu-symbolic" => &["emblem-system-symbolic", "view-grid-symbolic"],
        "memory-symbolic" => &["folder-symbolic", "view-grid-symbolic"],
        "preferences-system-symbolic" => &["emblem-system-symbolic", "view-grid-symbolic"],
        "emblem-synchronizing-symbolic" => &["view-refresh-symbolic"],
        "channel-secure-symbolic" => &["emblem-ok-symbolic", "dialog-password-symbolic"],
        _ => &[],
    }
}

/// Resolve an icon name against the current icon theme with sensible fallbacks.
pub fn resolved_icon_name(icon_name: &str) -> String {
    if let Some(display) = gtk4::gdk::Display::default() {
        let theme = gtk4::IconTheme::for_display(&display);
        for candidate in
            std::iter::once(icon_name).chain(fallback_icon_names(icon_name).iter().copied())
        {
            if theme.has_icon(candidate) {
                return candidate.to_string();
            }
        }
    }

    fallback_icon_names(icon_name)
        .first()
        .copied()
        .unwrap_or(icon_name)
        .to_string()
}

/// Create an image from an icon name with theme-aware fallbacks.
pub fn image_from_icon_name(icon_name: &str) -> gtk4::Image {
    gtk4::Image::from_icon_name(&resolved_icon_name(icon_name))
}

/// Create a button from an icon name with theme-aware fallbacks.
pub fn button_from_icon_name(icon_name: &str) -> gtk4::Button {
    gtk4::Button::from_icon_name(&resolved_icon_name(icon_name))
}

/// Create the bundled SkyBridge brand logo image.
pub fn brand_logo_image(pixel_size: i32) -> gtk4::Image {
    let bytes = gtk4::glib::Bytes::from_static(include_bytes!(
        "../../assets/icons/skybridge-app-icon-512.png"
    ));

    match gtk4::gdk::Texture::from_bytes(&bytes) {
        Ok(texture) => {
            let image = gtk4::Image::from_paintable(Some(&texture));
            crate::theme::set_icon_size(&image, pixel_size);
            image
        }
        Err(_) => {
            let image = image_from_icon_name("com.skybridge.compass.ubuntu");
            crate::theme::set_icon_size(&image, pixel_size);
            image
        }
    }
}

pub fn apply_appearance_mode(mode: AppearanceMode) {
    let scheme = match mode {
        AppearanceMode::System => adw::ColorScheme::Default,
        AppearanceMode::Light => adw::ColorScheme::ForceLight,
        AppearanceMode::Dark => adw::ColorScheme::ForceDark,
    };
    adw::StyleManager::default().set_color_scheme(scheme);
}

pub fn appearance_mode_label(mode: AppearanceMode) -> &'static str {
    mode.label()
}

fn env_flag(name: &str) -> Option<bool> {
    match env::var(name).ok()?.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn configure_font_rendering() {
    if !cfg!(target_os = "linux") {
        return;
    }

    let Some(settings) = gtk4::Settings::default() else {
        return;
    };

    settings.set_gtk_xft_antialias(
        env::var("SKYBRIDGE_GTK_XFT_ANTIALIAS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(1),
    );
    settings.set_gtk_xft_hinting(
        env::var("SKYBRIDGE_GTK_XFT_HINTING")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(1),
    );

    let hint_style =
        env::var("SKYBRIDGE_GTK_XFT_HINTSTYLE").unwrap_or_else(|_| "hintslight".to_string());
    settings.set_gtk_xft_hintstyle(Some(&hint_style));

    // macOS text rendering is closer to grayscale AA than LCD subpixel rendering.
    let rgba = env::var("SKYBRIDGE_GTK_XFT_RGBA").unwrap_or_else(|_| "none".to_string());
    settings.set_gtk_xft_rgba(Some(&rgba));

    settings
        .set_gtk_hint_font_metrics(env_flag("SKYBRIDGE_GTK_HINT_FONT_METRICS").unwrap_or(false));

    if let Ok(font_name) = env::var("SKYBRIDGE_GTK_FONT_NAME") {
        let font_name = font_name.trim();
        if !font_name.is_empty() {
            settings.set_gtk_font_name(Some(font_name));
        }
    }
}

/// Keep the system high-contrast preference effective when translucent panels are enabled.
pub fn bind_content_contrast(window: &impl gtk4::prelude::IsA<gtk4::Widget>) {
    use gtk4::prelude::*;
    let widget: &gtk4::Widget = window.as_ref();
    let style = adw::StyleManager::default();
    let set = |widget: &gtk4::Widget, high: bool| {
        if high {
            widget.add_css_class("contrast-panels");
        } else {
            widget.remove_css_class("contrast-panels");
        }
    };
    set(widget, style.is_high_contrast());
    let weak = widget.downgrade();
    let signal = style.connect_high_contrast_notify(move |style| {
        if let Some(widget) = weak.upgrade() {
            set(&widget, style.is_high_contrast());
        }
    });
    let signal = std::cell::Cell::new(Some(signal));
    widget.connect_destroy(move |_| {
        if let Some(signal) = signal.take() {
            style.disconnect(signal);
        }
    });
}

/// The application stylesheet, in 1280x720 reference-space lengths.
///
/// [`crate::theme`] rewrites its `px` lengths for the current window size; the
/// sheet itself is never edited at runtime.
pub const STYLE_CSS: &str = include_str!("style.css");

/// Extracts the family name from a Pango font description such as
/// `"Ubuntu Sans 11"` or `"Noto Sans Bold Italic 10"`.
///
/// Pango's own parser is used rather than string surgery, so a family whose
/// real name ends in a style word is not silently truncated.
fn font_family_from_description(description: &str) -> Option<String> {
    let trimmed = description.trim();
    if trimmed.is_empty() {
        return None;
    }
    let family = gtk4::pango::FontDescription::from_string(trimmed).family()?;
    let family = family.trim().to_string();
    (!family.is_empty()).then_some(family)
}

/// A deliberate override still applies to all runtime controls. With the system setting,
/// only the window declares the family, so code values can retain their monospaced face.
fn font_family_css(desktop: Option<&str>, explicit: Option<&str>) -> String {
    const WINDOW: &str = ".main-window:not(.archive-preview)";
    if let Some(chain) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return format!(
            "{WINDOW}, {WINDOW} label, {WINDOW} button, {WINDOW} entry, {WINDOW} text, {WINDOW} box {{ font-family: {chain}; }}"
        );
    }
    let Some(family) = desktop.and_then(font_family_from_description) else {
        return String::new(); // GTK inherits the desktop family directly.
    };
    let family = family.replace('\\', "\\\\").replace('"', "\\\"");
    format!("{WINDOW} {{ font-family: \"{family}\", sans-serif; }}")
}

/// Initializes CSS styling for the active display.
///
/// Three providers are layered, lowest priority first: the base sheet, the
/// scaled-length overlay, and the runtime font chain.
pub fn init_css() -> Result<(), &'static str> {
    configure_font_rendering();

    let display = gtk4::gdk::Display::default().ok_or("no active GDK display")?;

    let provider = gtk4::CssProvider::new();
    provider.load_from_string(STYLE_CSS);
    gtk4::style_context_add_provider_for_display(
        &display,
        &provider,
        gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
    );

    crate::theme::reload_scaled_css(STYLE_CSS)?;

    let font_provider = gtk4::CssProvider::new();
    let explicit = env::var("SKYBRIDGE_UI_FONT_FAMILY").ok();
    if let Some(settings) = gtk4::Settings::default() {
        let apply = {
            let provider = font_provider.clone();
            move |settings: &gtk4::Settings| {
                let desktop = settings.gtk_font_name();
                provider
                    .load_from_string(&font_family_css(desktop.as_deref(), explicit.as_deref()));
            }
        };
        apply(&settings);
        settings.connect_gtk_font_name_notify(apply);
    } else {
        font_provider.load_from_string(&font_family_css(None, explicit.as_deref()));
    }
    gtk4::style_context_add_provider_for_display(
        &display,
        &font_provider,
        gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION + 2,
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{font_family_css, font_family_from_description};

    #[test]
    fn desktop_font_is_inherited_and_the_explicit_override_stays_scoped() {
        let desktop = font_family_css(Some("Cantarell 11"), None);
        assert!(desktop.contains("font-family: \"Cantarell\", sans-serif"));
        assert!(!desktop.contains(" label"));
        assert!(font_family_css(None, None).is_empty());
        let manual = font_family_css(Some("Cantarell 11"), Some("monospace"));
        assert!(manual.contains("font-family: monospace"));
        assert!(manual.contains(":not(.archive-preview) label"));
    }

    #[test]
    fn a_point_size_is_stripped_from_the_family() {
        assert_eq!(
            font_family_from_description("Ubuntu Sans 11"),
            Some("Ubuntu Sans".to_string())
        );
        assert_eq!(
            font_family_from_description("Cantarell 11"),
            Some("Cantarell".to_string())
        );
    }

    #[test]
    fn style_keywords_are_stripped_from_the_family() {
        assert_eq!(
            font_family_from_description("Inter Semi-Bold 12"),
            Some("Inter".to_string())
        );
        assert_eq!(
            font_family_from_description("Noto Sans Bold Italic 10"),
            Some("Noto Sans".to_string())
        );
        assert_eq!(
            font_family_from_description("Cantarell Italic 11"),
            Some("Cantarell".to_string())
        );
    }

    #[test]
    fn a_bare_family_survives_untouched() {
        assert_eq!(
            font_family_from_description("Ubuntu Sans"),
            Some("Ubuntu Sans".to_string())
        );
    }

    #[test]
    fn empty_descriptions_yield_nothing() {
        assert_eq!(font_family_from_description("   "), None);
        assert_eq!(font_family_from_description(""), None);
    }
}
