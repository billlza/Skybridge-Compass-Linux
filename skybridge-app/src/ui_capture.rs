mod export;

use std::env;
use std::path::PathBuf;
use std::time::Duration;

use gtk4::cairo::{Context, LineCap, LineJoin};
use gtk4::gdk;
use gtk4::gdk::prelude::{PaintableExt, TextureExt};
use gtk4::prelude::*;
use gtk4::{self as gtk, glib};
use libadwaita as adw;

use skybridge_ui::{
    AccountOverviewModel, NavItemModel, SettingsContentModel, SettingsRowModel, ShellVariant,
    SidebarFooterModel, SidebarModel, UsbContentModel, build_dashboard_scaffold, build_modal_scrim,
    build_prompt_card as build_prompt_surface_card, build_settings_content_with_variant,
    build_shell_header_with_variant, build_sidebar as build_shell_sidebar,
    build_usb_content_with_variant, default_usb_fixture_rows, shell_layout_metrics, utils,
};

const CAPTURE_WIDTH: i32 = 1200;
const CAPTURE_HEIGHT: i32 = 800;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CaptureId {
    LoginIdle,
    LoginError,
    DashboardDiscovering,
    DashboardConnectedStreaming,
    DevicesEmpty,
    DevicesPopulated,
    TransfersEmpty,
    TransfersPopulated,
    SettingsDefault,
    SettingsSecurity,
    IncomingTransferPrompt,
    RemoteControlPrompt,
    UsbPage,
    RemotePage,
    MonitorPage,
}

impl CaptureId {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "UI-CAP-001" => Some(Self::LoginIdle),
            "UI-CAP-002" => Some(Self::LoginError),
            "UI-CAP-003" => Some(Self::DashboardDiscovering),
            "UI-CAP-004" => Some(Self::DashboardConnectedStreaming),
            "UI-CAP-005" => Some(Self::DevicesEmpty),
            "UI-CAP-006" => Some(Self::DevicesPopulated),
            "UI-CAP-007" => Some(Self::TransfersEmpty),
            "UI-CAP-008" => Some(Self::TransfersPopulated),
            "UI-CAP-009" => Some(Self::SettingsDefault),
            "UI-CAP-010" => Some(Self::SettingsSecurity),
            "UI-CAP-011" => Some(Self::IncomingTransferPrompt),
            "UI-CAP-012" => Some(Self::RemoteControlPrompt),
            "UI-CAP-013" => Some(Self::UsbPage),
            "UI-CAP-014" => Some(Self::RemotePage),
            "UI-CAP-015" => Some(Self::MonitorPage),
            _ => None,
        }
    }

    fn is_dark(self) -> bool {
        matches!(
            self,
            Self::DashboardConnectedStreaming
                | Self::DevicesPopulated
                | Self::TransfersPopulated
                | Self::SettingsSecurity
                | Self::RemoteControlPrompt
                | Self::RemotePage
        )
    }

    fn is_login(self) -> bool {
        matches!(self, Self::LoginIdle | Self::LoginError)
    }

    fn selected_page(self) -> &'static str {
        match self {
            Self::DashboardDiscovering
            | Self::DashboardConnectedStreaming
            | Self::IncomingTransferPrompt
            | Self::RemoteControlPrompt => "Dashboard",
            Self::DevicesEmpty | Self::DevicesPopulated => "Devices",
            Self::TransfersEmpty | Self::TransfersPopulated => "Transfers",
            Self::SettingsDefault | Self::SettingsSecurity => "Settings",
            Self::UsbPage => "USB",
            Self::RemotePage => "Remote",
            Self::MonitorPage => "Monitor",
            Self::LoginIdle | Self::LoginError => "Login",
        }
    }

    fn page_state(self) -> Option<&'static str> {
        match self {
            Self::DevicesEmpty => Some("Empty"),
            Self::DevicesPopulated => Some("Populated"),
            Self::TransfersEmpty => Some("Empty"),
            Self::TransfersPopulated => Some("In-progress + completed"),
            Self::SettingsDefault => Some("Default"),
            Self::SettingsSecurity => Some("Security section"),
            _ => None,
        }
    }

    fn dialog_delay_ms(self) -> u64 {
        match self {
            Self::IncomingTransferPrompt | Self::RemoteControlPrompt => 1100,
            _ => 700,
        }
    }

    fn header_title(self) -> &'static str {
        match self.selected_page() {
            "Dashboard" => "Main Console",
            "Monitor" => "System Monitor",
            other => other,
        }
    }

    fn header_status(self) -> &'static str {
        match self {
            Self::DashboardDiscovering
            | Self::IncomingTransferPrompt
            | Self::RemoteControlPrompt => "Disconnected",
            Self::DashboardConnectedStreaming => {
                "Connected to MacBook Pro • Streaming 2560×1600 @ 60 fps"
            }
            Self::DevicesEmpty => "No peers discovered",
            Self::DevicesPopulated => "Trusted peers available",
            Self::TransfersEmpty => "Transfer queue idle",
            Self::TransfersPopulated => "Quantum transfer in progress",
            Self::SettingsDefault | Self::SettingsSecurity => "Preferences synchronized",
            Self::UsbPage => "USB bridge ready",
            Self::RemotePage => "Verified active sessions",
            Self::MonitorPage => "Telemetry stable",
            Self::LoginIdle | Self::LoginError => "",
        }
    }

    fn header_dot_class(self) -> &'static str {
        match self {
            Self::DashboardConnectedStreaming => "baseline-status-connected",
            _ => "baseline-status-warning",
        }
    }

    fn prompt(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::IncomingTransferPrompt => Some((
                "Incoming Transfer",
                "MacBook Pro wants to send ProductLaunchDeck.pdf (42 MB).",
            )),
            Self::RemoteControlPrompt => Some((
                "Remote Control Request",
                "iPad Pro wants to control this Mac. Verified fingerprint matches trusted peer.",
            )),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum CaptureIconKind {
    Search,
    Folder,
    Display,
    Gauge,
    CheckCircle,
    Location,
    Processor,
    Memory,
    Network,
    Temperature,
}

fn build_capture_icon(
    kind: CaptureIconKind,
    size: i32,
    color: (f64, f64, f64, f64),
) -> gtk::DrawingArea {
    let icon = gtk::DrawingArea::new();
    icon.set_content_width(size);
    icon.set_content_height(size);
    icon.set_draw_func(move |_, cr, width, height| {
        draw_capture_icon(cr, kind, f64::from(width), f64::from(height), color);
    });
    icon
}

fn draw_capture_icon(
    cr: &Context,
    kind: CaptureIconKind,
    width: f64,
    height: f64,
    color: (f64, f64, f64, f64),
) {
    let size = width.min(height);
    cr.translate((width - size) / 2.0, (height - size) / 2.0);
    let stroke = if size >= 44.0 {
        size * 0.055
    } else {
        (size * 0.09).max(1.35)
    };
    cr.set_source_rgba(color.0, color.1, color.2, color.3);
    cr.set_line_width(stroke);
    cr.set_line_cap(LineCap::Round);
    cr.set_line_join(LineJoin::Round);

    match kind {
        CaptureIconKind::Search => {
            cr.arc(
                size * 0.39,
                size * 0.39,
                size * 0.30,
                0.,
                std::f64::consts::TAU,
            );
            let _ = cr.stroke();
            cr.move_to(size * 0.61, size * 0.61);
            cr.line_to(size * 0.94, size * 0.94);
            let _ = cr.stroke();
        }
        CaptureIconKind::Folder => {
            cr.move_to(size * 0.18, size * 0.38);
            cr.line_to(size * 0.36, size * 0.38);
            cr.line_to(size * 0.43, size * 0.28);
            cr.line_to(size * 0.82, size * 0.28);
            cr.line_to(size * 0.82, size * 0.74);
            cr.line_to(size * 0.18, size * 0.74);
            cr.close_path();
            let _ = cr.stroke();
        }
        CaptureIconKind::Display => {
            draw_round_rect(
                cr,
                size * 0.16,
                size * 0.2,
                size * 0.68,
                size * 0.42,
                size * 0.07,
            );
            let _ = cr.stroke();
            cr.move_to(size * 0.43, size * 0.62);
            cr.line_to(size * 0.57, size * 0.62);
            cr.move_to(size * 0.5, size * 0.62);
            cr.line_to(size * 0.5, size * 0.78);
            cr.move_to(size * 0.34, size * 0.78);
            cr.line_to(size * 0.66, size * 0.78);
            let _ = cr.stroke();
        }
        CaptureIconKind::Gauge => {
            cr.arc(
                size * 0.5,
                size * 0.56,
                size * 0.25,
                std::f64::consts::PI,
                std::f64::consts::TAU,
            );
            let _ = cr.stroke();
            cr.move_to(size * 0.5, size * 0.56);
            cr.line_to(size * 0.67, size * 0.42);
            let _ = cr.stroke();
            cr.arc(
                size * 0.5,
                size * 0.56,
                size * 0.03,
                0.0,
                std::f64::consts::TAU,
            );
            let _ = cr.fill();
        }
        CaptureIconKind::CheckCircle => {
            cr.arc(
                size * 0.5,
                size * 0.5,
                size * 0.46,
                0.,
                std::f64::consts::TAU,
            );
            let _ = cr.fill();
            cr.set_operator(gtk::cairo::Operator::Clear);
            cr.move_to(size * 0.27, size * 0.50);
            cr.line_to(size * 0.43, size * 0.66);
            cr.line_to(size * 0.73, size * 0.34);
            let _ = cr.stroke();
            cr.set_operator(gtk::cairo::Operator::Over);
        }
        CaptureIconKind::Processor => {
            draw_round_rect(
                cr,
                size * 0.17,
                size * 0.17,
                size * 0.66,
                size * 0.66,
                size * 0.10,
            );
            draw_round_rect(
                cr,
                size * 0.33,
                size * 0.33,
                size * 0.34,
                size * 0.34,
                size * 0.04,
            );
            for pin in [0.30, 0.50, 0.70] {
                for (x, y, dx, dy) in [
                    (0.05, pin, 0.12, 0.),
                    (0.83, pin, 0.12, 0.),
                    (pin, 0.05, 0., 0.12),
                    (pin, 0.83, 0., 0.12),
                ] {
                    cr.move_to(x * size, y * size);
                    cr.rel_line_to(dx * size, dy * size);
                }
            }
            let _ = cr.stroke();
        }
        CaptureIconKind::Memory => {
            draw_round_rect(
                cr,
                size * 0.07,
                size * 0.19,
                size * 0.86,
                size * 0.57,
                size * 0.09,
            );
            for pin in [0.23, 0.42, 0.61, 0.80] {
                cr.move_to(pin * size, size * 0.77);
                cr.rel_line_to(0., size * 0.10);
            }
            let _ = cr.stroke();
        }
        CaptureIconKind::Network => {
            cr.arc(
                size * 0.5,
                size * 0.5,
                size * 0.43,
                0.,
                std::f64::consts::TAU,
            );
            cr.move_to(size * 0.07, size * 0.5);
            cr.line_to(size * 0.93, size * 0.5);
            cr.move_to(size * 0.5, size * 0.07);
            cr.curve_to(
                size * 0.20,
                size * 0.32,
                size * 0.20,
                size * 0.67,
                size * 0.5,
                size * 0.93,
            );
            cr.curve_to(
                size * 0.80,
                size * 0.67,
                size * 0.80,
                size * 0.32,
                size * 0.5,
                size * 0.07,
            );
            let _ = cr.stroke();
        }
        CaptureIconKind::Temperature => {
            cr.move_to(size * 0.39, size * 0.64);
            cr.line_to(size * 0.39, size * 0.18);
            cr.arc(
                size * 0.5,
                size * 0.18,
                size * 0.11,
                std::f64::consts::PI,
                std::f64::consts::TAU,
            );
            cr.line_to(size * 0.61, size * 0.64);
            cr.arc(
                size * 0.5,
                size * 0.78,
                size * 0.18,
                -0.9,
                std::f64::consts::PI + 0.9,
            );
            cr.close_path();
            let _ = cr.stroke();
            cr.move_to(size * 0.5, size * 0.45);
            cr.line_to(size * 0.5, size * 0.78);
            let _ = cr.stroke();
        }
        CaptureIconKind::Location => {
            cr.move_to(size * 0.22, size * 0.36);
            cr.line_to(size * 0.76, size * 0.2);
            cr.line_to(size * 0.58, size * 0.74);
            cr.line_to(size * 0.46, size * 0.52);
            cr.line_to(size * 0.22, size * 0.36);
            let _ = cr.stroke();
        }
    }
}

fn draw_round_rect(cr: &Context, x: f64, y: f64, width: f64, height: f64, radius: f64) {
    cr.new_sub_path();
    cr.arc(
        x + width - radius,
        y + radius,
        radius,
        -std::f64::consts::FRAC_PI_2,
        0.0,
    );
    cr.arc(
        x + width - radius,
        y + height - radius,
        radius,
        0.0,
        std::f64::consts::FRAC_PI_2,
    );
    cr.arc(
        x + radius,
        y + height - radius,
        radius,
        std::f64::consts::FRAC_PI_2,
        std::f64::consts::PI,
    );
    cr.arc(
        x + radius,
        y + radius,
        radius,
        std::f64::consts::PI,
        std::f64::consts::PI * 1.5,
    );
    cr.close_path();
}

pub(crate) fn maybe_run_ui_capture(app: &adw::Application) -> bool {
    let Some(capture_id_raw) = env::var("SKYBRIDGE_UI_CAPTURE_ID").ok() else {
        return false;
    };
    eprintln!("ui_capture: requested {}", capture_id_raw);
    let Some(capture_id) = CaptureId::parse(&capture_id_raw) else {
        tracing::error!("Unknown capture id: {}", capture_id_raw);
        app.quit();
        return true;
    };

    let output_path = env::var("SKYBRIDGE_UI_CAPTURE_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(format!(
                "docs/mac-baseline/ui-baseline/screenshots/ubuntu/{}.png",
                capture_id_raw
            ))
        });
    if let Some(parent) = output_path.parent()
        && let Err(err) = std::fs::create_dir_all(parent)
    {
        tracing::error!("Failed to create capture output dir: {}", err);
        app.quit();
        return true;
    }

    let reference_mode =
        env::var("SKYBRIDGE_UI_CAPTURE_REFERENCE_MODE").unwrap_or_else(|_| "render".to_string());
    if reference_mode != "render" {
        tracing::error!(
            "Unsupported UI capture reference mode '{}' for {}; real GTK rendering is required",
            reference_mode,
            capture_id_raw
        );
        std::process::exit(2);
    }

    apply_capture_theme(capture_id);

    let window = gtk::ApplicationWindow::builder()
        .application(app)
        .decorated(false)
        .title(format!("SkyBridge Capture {}", capture_id_raw))
        .default_width(CAPTURE_WIDTH)
        .default_height(CAPTURE_HEIGHT)
        .resizable(false)
        .build();
    window.add_css_class("main-window");
    window.add_css_class("archive-preview");

    let capture_target = build_capture_scene(capture_id);
    capture_target.set_size_request(CAPTURE_WIDTH, CAPTURE_HEIGHT);
    window.set_child(Some(&capture_target));
    window.present();
    eprintln!("ui_capture: window presented for {}", capture_id_raw);

    let hold_guard = app.hold();
    schedule_capture(
        capture_target,
        output_path,
        app.clone(),
        hold_guard,
        capture_id.dialog_delay_ms(),
        0,
    );
    true
}

fn build_capture_scene(capture: CaptureId) -> gtk::Widget {
    if capture.is_login() {
        build_login_scene(capture).upcast()
    } else {
        build_shell_scene(capture).upcast()
    }
}

fn build_login_scene(capture: CaptureId) -> gtk::Box {
    let root = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .hexpand(true)
        .vexpand(true)
        .halign(gtk::Align::Fill)
        .valign(gtk::Align::Fill)
        .css_classes(vec![
            "baseline-login-root".to_string(),
            "baseline-capture-root".to_string(),
        ])
        .build();

    let stack = gtk::Box::new(gtk::Orientation::Vertical, 24);
    stack.set_hexpand(true);
    stack.set_vexpand(true);
    stack.set_halign(gtk::Align::Center);
    stack.set_valign(gtk::Align::Center);
    stack.append(&build_logo_header("Select sign-in method"));
    let card = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(16)
        .width_request(354)
        .css_classes(vec!["baseline-login-card".to_string()])
        .build();

    let segmented_row = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(0)
        .css_classes(vec!["baseline-segmented-row".to_string()])
        .build();
    segmented_row.append(&build_segmented("Email", true));
    segmented_row.append(&build_segmented("Phone", false));
    card.append(&segmented_row);
    card.append(&build_field("Email", None));
    card.append(&build_field("Password", Some("view-reveal-symbolic")));
    card.append(&build_primary_button("Sign in with Email"));

    let create_account = gtk::Label::builder()
        .label("Create Account")
        .halign(gtk::Align::Center)
        .css_classes(vec!["baseline-login-secondary".to_string()])
        .build();
    card.append(&create_account);

    let divider = gtk::Separator::new(gtk::Orientation::Horizontal);
    divider.add_css_class("baseline-login-divider");
    card.append(&divider);
    card.append(&build_primary_button("Sign in with Apple"));

    if capture == CaptureId::LoginError {
        let error = gtk::Label::builder()
            .label("Verification failed. Re-check your Nebula ID or one-time sign-in code.")
            .wrap(true)
            .max_width_chars(42)
            .xalign(0.0)
            .css_classes(vec!["baseline-login-error".to_string()])
            .build();
        card.append(&error);
    }

    stack.append(&card);
    root.append(&stack);
    root
}

fn build_shell_scene(capture: CaptureId) -> gtk::Overlay {
    let metrics = shell_layout_metrics(ShellVariant::Capture);
    let overlay = gtk::Overlay::new();
    overlay.set_hexpand(true);
    overlay.set_vexpand(true);

    let root = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .hexpand(true)
        .vexpand(true)
        .css_classes(vec![
            "baseline-capture-root".to_string(),
            if capture.is_dark() {
                "baseline-dark".to_string()
            } else {
                "baseline-light".to_string()
            },
        ])
        .build();

    let shell_scene = gtk::Overlay::new();
    shell_scene.set_hexpand(true);
    shell_scene.set_vexpand(true);

    let shell_frame = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .margin_start(metrics.outer_frame_margin)
        .margin_end(metrics.outer_frame_margin)
        .margin_top(metrics.outer_frame_margin)
        .margin_bottom(metrics.outer_frame_margin)
        .hexpand(true)
        .vexpand(true)
        .css_classes(vec!["baseline-shell-frame".to_string()])
        .build();
    shell_scene.set_child(Some(&shell_frame));

    let shell_content = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(0)
        .margin_start(metrics.content_inset)
        .margin_end(metrics.content_inset)
        .margin_top(metrics.content_inset)
        .margin_bottom(metrics.content_inset)
        .hexpand(true)
        .vexpand(true)
        .build();
    shell_content.set_halign(gtk::Align::Fill);
    shell_content.set_valign(gtk::Align::Fill);
    shell_scene.add_overlay(&shell_content);

    // SwiftUI's explicit sidebar frame does not expand to a label's natural width.
    let side = gtk::Overlay::new();
    side.set_width_request(metrics.sidebar_width);
    side.set_hexpand(false);
    side.set_vexpand(true);
    side.set_overflow(gtk::Overflow::Hidden);
    side.add_overlay(&build_sidebar(capture));
    shell_content.append(&side);

    let content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(metrics.page_stack_gap)
        .hexpand(true)
        .vexpand(true)
        .build();
    content.append(&build_top_bar(capture));

    let page_content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(0)
        .margin_start(metrics.page_gutter_x)
        .margin_end(metrics.page_gutter_x)
        .margin_bottom(metrics.page_bottom_gutter)
        .hexpand(true)
        .vexpand(false)
        .valign(gtk::Align::Start)
        .css_classes(vec!["baseline-page-content".to_string()])
        .build();
    page_content.append(&build_page_content(capture));
    let viewport = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::External)
        .vscrollbar_policy(gtk::PolicyType::External)
        .propagate_natural_height(false)
        .propagate_natural_width(false)
        .hexpand(true)
        .vexpand(true)
        .child(&page_content)
        .build();
    content.append(&viewport);

    shell_content.append(&content);
    root.append(&shell_scene);
    overlay.set_child(Some(&root));

    if let Some((title, body)) = capture.prompt() {
        let scrim = build_modal_scrim(ShellVariant::Capture);
        scrim.set_can_target(false);
        overlay.add_overlay(&scrim);
        overlay.add_overlay(&build_prompt_card(title, body));
    }

    overlay
}

fn build_logo_header(subtitle: &str) -> gtk::Box {
    let header = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(12)
        .halign(gtk::Align::Center)
        .build();
    header.append(&skybridge_ui::components::capture_brand_badge(72));

    let title = gtk::Label::builder()
        .label("SkyBridge Compass")
        .css_classes(vec!["baseline-login-title".to_string()])
        .build();
    let subtitle = gtk::Label::builder()
        .label(subtitle)
        .css_classes(vec!["baseline-login-subtitle".to_string()])
        .build();
    header.append(&title);
    header.append(&subtitle);
    header
}

fn build_segmented(title: &str, selected: bool) -> gtk::Box {
    let segment = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .hexpand(true)
        .height_request(34)
        .halign(gtk::Align::Fill)
        .valign(gtk::Align::Center)
        .css_classes(vec![
            "baseline-segment".to_string(),
            if selected {
                "selected".to_string()
            } else {
                "unselected".to_string()
            },
        ])
        .build();
    let label = gtk::Label::builder()
        .label(title)
        .hexpand(true)
        .halign(gtk::Align::Center)
        .valign(gtk::Align::Center)
        .css_classes(vec!["baseline-segment-label".to_string()])
        .build();
    segment.append(&label);
    segment
}

fn build_field(placeholder: &str, icon_name: Option<&str>) -> gtk::Box {
    let field = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(8)
        .height_request(34)
        .css_classes(vec!["baseline-field".to_string()])
        .build();
    let label = gtk::Label::builder()
        .label(placeholder)
        .hexpand(true)
        .xalign(0.0)
        .css_classes(vec!["baseline-field-placeholder".to_string()])
        .build();
    field.append(&label);
    if let Some(icon_name) = icon_name {
        let icon = utils::image_from_icon_name(icon_name);
        icon.add_css_class("baseline-field-icon");
        field.append(&icon);
    }
    field
}

fn build_primary_button(title: &str) -> gtk::Box {
    let button = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .height_request(38)
        .halign(gtk::Align::Fill)
        .css_classes(vec!["baseline-primary-button".to_string()])
        .build();
    let label = gtk::Label::builder()
        .label(title)
        .hexpand(true)
        .halign(gtk::Align::Center)
        .valign(gtk::Align::Center)
        .css_classes(vec!["baseline-primary-button-label".to_string()])
        .build();
    button.append(&label);
    button
}

fn build_sidebar(capture: CaptureId) -> gtk::Box {
    let metrics = shell_layout_metrics(ShellVariant::Capture);
    let model = SidebarModel {
        title: "SkyBridge Compass",
        subtitle: "Next-Gen Cross-Platform Connection Experience",
        device_label: "Lza的MacBook Pro • Apple M1 Max".to_string(),
        items: vec![
            NavItemModel {
                id: "dashboard",
                icon_name: "go-home-symbolic",
                label: "Main Console",
                selected: capture.selected_page() == "Dashboard",
            },
            NavItemModel {
                id: "devices",
                icon_name: "system-search-symbolic",
                label: "Device Discovery",
                selected: capture.selected_page() == "Devices",
            },
            NavItemModel {
                id: "usb",
                icon_name: "usb-symbolic",
                label: "USB Management",
                selected: capture.selected_page() == "USB",
            },
            NavItemModel {
                id: "transfers",
                icon_name: "folder-symbolic",
                label: "File Transfer (Quantum Communication)",
                selected: capture.selected_page() == "Transfers",
            },
            NavItemModel {
                id: "remote",
                icon_name: "video-display-symbolic",
                label: "Remote Desktop (Quantum Communication)",
                selected: capture.selected_page() == "Remote",
            },
            NavItemModel {
                id: "monitoring",
                icon_name: "utilities-system-monitor-symbolic",
                label: "System Monitor",
                selected: capture.selected_page() == "Monitor",
            },
            NavItemModel {
                id: "settings",
                icon_name: "preferences-system-symbolic",
                label: "Settings",
                selected: capture.selected_page() == "Settings",
            },
        ],
        footer: SidebarFooterModel {
            avatar_text: "月".to_string(),
            display_name: "月濯星河".to_string(),
            secondary_text: "ID: 9f8f8208…cf62".to_string(),
            show_settings_button: true,
        },
        width_request: metrics.sidebar_width,
    };
    build_shell_sidebar(ShellVariant::Capture, &model).widget
}

fn build_top_bar(capture: CaptureId) -> gtk::Box {
    build_shell_header_with_variant(
        ShellVariant::Capture,
        capture.header_title(),
        capture.header_status(),
        capture.header_dot_class(),
    )
    .header
}

fn build_page_content(capture: CaptureId) -> gtk::Box {
    match capture.selected_page() {
        "Dashboard" => build_dashboard_page(capture),
        "Devices" => build_devices_page(capture),
        "Transfers" => build_transfers_page(capture),
        "Settings" => build_settings_page(capture),
        "USB" => build_usb_page(),
        "Remote" => build_remote_page(),
        "Monitor" => build_monitor_page(),
        _ => build_dashboard_page(capture),
    }
}

fn build_dashboard_page(capture: CaptureId) -> gtk::Box {
    let page = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .build();
    let dashboard = build_dashboard_scaffold(ShellVariant::Capture);

    dashboard.stats_row.append(&build_metric_card(
        "Online Devices",
        if capture == CaptureId::DashboardConnectedStreaming {
            "4"
        } else {
            "2"
        },
        "computer-symbolic",
        "baseline-metric-blue",
        false,
    ));
    dashboard.stats_row.append(&build_metric_card(
        "Active Sessions",
        if capture == CaptureId::DashboardConnectedStreaming {
            "1"
        } else {
            "0"
        },
        "video-display-symbolic",
        "baseline-metric-green",
        false,
    ));
    dashboard.stats_row.append(&build_metric_card(
        "Transfer Tasks",
        if capture == CaptureId::DashboardConnectedStreaming {
            "2"
        } else {
            "0"
        },
        "folder-symbolic",
        "baseline-metric-orange",
        false,
    ));
    dashboard.stats_row.append(&build_metric_card(
        "System Status",
        "Excellent",
        "emblem-ok-symbolic",
        "baseline-metric-green",
        true,
    ));

    let ambient = build_ambient_hero();
    dashboard.hero_slot.append(&ambient);

    let discover_content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(14)
        .build();
    let controls = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(8)
        .build();
    controls.append(
        &gtk::Label::builder()
            .label("Compatibility / More Devices")
            .wrap(true)
            .wrap_mode(gtk::pango::WrapMode::WordChar)
            .max_width_chars(8)
            .xalign(0.0)
            .hexpand(true)
            .css_classes(vec!["baseline-dashboard-controls-label".to_string()])
            .build(),
    );
    controls.append(&build_control_pill("Extended…", 94));
    controls.append(&build_control_pill("Manual Co…", 92));
    controls.append(&build_search_pill("Search", 112));
    discover_content.append(&controls);
    if matches!(
        capture,
        CaptureId::DashboardDiscovering | CaptureId::DashboardConnectedStreaming
    ) {
        for name in ["Lza的MacBook Pro", "iPhone 16 Pro", "Ubuntu Studio"] {
            discover_content.append(&build_dashboard_device_row(name));
        }
    }
    let discover_panel =
        build_glass_panel("Discover Devices", Some("Scanning…"), &discover_content);
    dashboard.top_left_slot.set_spacing(16);
    dashboard.top_left_slot.append(&discover_panel);
    let codes = gtk::Box::new(gtk::Orientation::Horizontal, 14);
    codes.set_homogeneous(true);
    codes.append(&build_compact_card("My Connection Code", "QW9P7Z"));
    codes.append(&build_compact_card("Enter Connection Code", "AB12CD"));
    dashboard
        .top_left_slot
        .append(&build_glass_panel("Cross-Network Connection", None, &codes));

    let remote_panel_content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(0)
        .build();
    let placeholder = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .height_request(310)
        .hexpand(true)
        .halign(gtk::Align::Fill)
        .valign(gtk::Align::Fill)
        .css_classes(vec!["baseline-dashboard-placeholder".to_string()])
        .build();
    let placeholder_icon = build_capture_icon(CaptureIconKind::Search, 54, (1., 1., 1., 0.55));
    placeholder_icon.set_halign(gtk::Align::Center);
    placeholder_icon.set_vexpand(true);
    placeholder_icon.set_valign(gtk::Align::Center);
    placeholder_icon.add_css_class("baseline-dashboard-placeholder-icon");
    placeholder.append(&placeholder_icon);
    remote_panel_content.append(&placeholder);
    let remote_panel = build_glass_panel("Remote Sessions", None, &remote_panel_content);
    remote_panel.add_css_class("baseline-remote-preview-panel");
    dashboard.top_right_slot.set_valign(gtk::Align::Start);
    dashboard.top_right_slot.set_vexpand(false);
    dashboard.top_right_slot.append(&remote_panel);

    dashboard.bottom_left_slot.set_visible(false);
    dashboard.bottom_right_slot.set_visible(false);

    page.append(&dashboard.widget);
    page
}

fn build_devices_page(capture: CaptureId) -> gtk::Box {
    let content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(12)
        .build();
    if capture == CaptureId::DevicesEmpty {
        content.append(&build_empty_placeholder(
            "No Devices Found",
            "Check your network connection",
        ));
    } else {
        for title in ["MacBook Pro", "iPhone 16 Pro", "Ubuntu Studio", "iPad Pro"] {
            content.append(&build_row_card(
                title,
                "Trusted • cross-network ready",
                "Online",
                "baseline-badge-online",
            ));
        }
    }

    let page = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(0)
        .build();
    page.append(&build_glass_panel(
        "Trusted Devices",
        capture.page_state(),
        &content,
    ));
    page
}

fn build_transfers_page(capture: CaptureId) -> gtk::Box {
    let content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(12)
        .build();
    if capture == CaptureId::TransfersEmpty {
        content.append(&build_empty_placeholder(
            "No Transfers",
            "Completed and in-progress jobs appear here",
        ));
    } else {
        content.append(&build_transfer_row(
            "ProductLaunchDeck.pdf",
            0.68,
            "27 / 42 MB",
        ));
        content.append(&build_transfer_row("4K-Demo-Reel.mov", 1.0, "Completed"));
        content.append(&build_transfer_row("ResearchDataset.zip", 0.24, "Syncing"));
    }

    let page = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(0)
        .build();
    page.append(&build_glass_panel(
        "Transfer Queue",
        capture.page_state(),
        &content,
    ));
    page
}

fn build_settings_page(capture: CaptureId) -> gtk::Box {
    // This archived scene describes three trusted peers under a strict PQC policy.
    // The live settings page reads the current account and transport policies.
    let preferences_rows = [
        SettingsRowModel {
            title: "Appearance",
            value: "Adaptive glass",
            accessory_icon_name: None,
            accessory_tooltip: None,
        },
        SettingsRowModel {
            title: "Cross-network transport",
            value: "WebRTC preferred",
            accessory_icon_name: None,
            accessory_tooltip: None,
        },
        SettingsRowModel {
            title: "Clipboard policy",
            value: "Trusted peers only",
            accessory_icon_name: None,
            accessory_tooltip: None,
        },
    ];
    let security_rows = [
        SettingsRowModel {
            title: "Post-quantum policy",
            value: "Require PQC",
            accessory_icon_name: None,
            accessory_tooltip: None,
        },
        SettingsRowModel {
            title: "Trusted KEM cache",
            value: "3 peers",
            accessory_icon_name: None,
            accessory_tooltip: None,
        },
        SettingsRowModel {
            title: "Fallback cooldown",
            value: "Enabled",
            accessory_icon_name: None,
            accessory_tooltip: None,
        },
    ];
    let account = (capture != CaptureId::SettingsSecurity).then_some(AccountOverviewModel {
        avatar_text: "G",
        title: "Not Signed In",
        subtitle: "Sign in from the Login page to sync settings and profile",
        action_label: "Sign In",
        action_destructive: false,
        capture_action_class: "baseline-primary-badge",
        sync_title: "Sync Status",
        sync_value: "Last synced: just now",
        sync_accessory_icon_name: None,
        sync_accessory_tooltip: None,
    });

    build_settings_content_with_variant(
        ShellVariant::Capture,
        &SettingsContentModel {
            summary_state: capture.page_state(),
            preferences_rows: &preferences_rows,
            account,
            security_rows: (capture == CaptureId::SettingsSecurity).then_some(&security_rows[..]),
        },
    )
    .widget
}

fn build_usb_page() -> gtk::Box {
    let rows = default_usb_fixture_rows();
    build_usb_content_with_variant(
        ShellVariant::Capture,
        &UsbContentModel {
            summary: Some("Attached device inventory"),
            devices: &rows,
        },
    )
    .widget
}

fn build_remote_page() -> gtk::Box {
    let page = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(16)
        .build();

    let sessions = gtk::Box::new(gtk::Orientation::Horizontal, 16);
    sessions.set_homogeneous(true);
    for (title, headline) in [
        ("Primary Session", "MacBook Pro"),
        ("Transport", "WebRTC + verified input"),
        ("Latency", "18 ms"),
    ] {
        sessions.append(&build_compact_card(title, headline));
    }
    page.append(&build_glass_panel(
        "Trusted Active Sessions",
        None,
        &sessions,
    ));
    let preview = gtk::Box::new(gtk::Orientation::Vertical, 0);
    preview.set_height_request(360);
    preview.add_css_class("baseline-preview-box");
    let message = gtk::Label::new(Some("Streaming with verified input"));
    message.add_css_class("baseline-preview-title");
    message.set_vexpand(true);
    message.set_valign(gtk::Align::Center);
    preview.append(&message);
    page.append(&build_glass_panel("Preview", None, &preview));
    page
}

fn build_monitor_page() -> gtk::Box {
    let page = gtk::Box::new(gtk::Orientation::Vertical, 16);
    let metrics = gtk::Box::new(gtk::Orientation::Horizontal, 16);
    metrics.add_css_class("baseline-monitor-metrics");
    metrics.set_homogeneous(true);
    for (title, value, symbol, color) in [
        (
            "CPU",
            "42%",
            "emblem-system-symbolic",
            "baseline-metric-orange",
        ),
        ("Memory", "68%", "memory-symbolic", "baseline-metric-blue"),
        (
            "Bandwidth",
            "128 Mb/s",
            "network-workgroup-symbolic",
            "baseline-metric-green",
        ),
        (
            "Thermal",
            "57°C",
            "weather-clear-symbolic",
            "baseline-metric-pink",
        ),
    ] {
        metrics.append(&build_metric_card(title, value, symbol, color, false));
    }
    page.append(&metrics);
    let bars = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(14)
        .build();
    bars.append(&build_monitor_bar(
        "Remote stream FPS stable above 58 fps",
        0.82,
        "baseline-metric-green",
    ));
    bars.append(&build_monitor_bar(
        "No thermal throttling detected",
        0.58,
        "baseline-metric-blue",
    ));
    bars.append(&build_monitor_bar(
        "Transfer queue healthy • zero retries",
        0.74,
        "baseline-metric-orange",
    ));
    page.append(&build_glass_panel(
        "Live Snapshot",
        Some("Active monitoring"),
        &bars,
    ));
    page
}

fn build_prompt_card(title: &str, body: &str) -> gtk::Box {
    let parts = build_prompt_surface_card(ShellVariant::Capture, title, body);
    parts.actions_box.append(&build_preview_badge_with_class(
        "Allow",
        "baseline-prompt-button",
    ));
    parts.widget
}

fn icon_color_for_class(class_name: &str) -> (f64, f64, f64, f64) {
    match class_name {
        "baseline-metric-blue" => (74.0 / 255.0, 148.0 / 255.0, 1.0, 0.95),
        "baseline-metric-green" => (70.0 / 255.0, 214.0 / 255.0, 106.0 / 255.0, 0.95),
        "baseline-metric-orange" => (1.0, 168.0 / 255.0, 69.0 / 255.0, 0.95),
        "baseline-metric-pink" => (1.0, 94.0 / 255.0, 156.0 / 255.0, 0.95),
        _ => (1.0, 1.0, 1.0, 0.95),
    }
}

fn build_metric_card(
    title: &str,
    value: &str,
    icon_name: &str,
    accent_class: &str,
    emphasis: bool,
) -> gtk::Box {
    let card = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(8)
        .hexpand(true)
        .css_classes(vec!["baseline-metric-card".to_string()])
        .build();
    let column = gtk::Box::new(gtk::Orientation::Vertical, 8);
    column.set_halign(gtk::Align::Center);
    column.set_vexpand(true);
    let icon_kind = match icon_name {
        "computer-symbolic" => CaptureIconKind::Display,
        "video-display-symbolic" => CaptureIconKind::Display,
        "folder-symbolic" => CaptureIconKind::Folder,
        "emblem-ok-symbolic" => CaptureIconKind::CheckCircle,
        "emblem-system-symbolic" => CaptureIconKind::Processor,
        "memory-symbolic" => CaptureIconKind::Memory,
        "network-workgroup-symbolic" => CaptureIconKind::Network,
        "weather-clear-symbolic" => CaptureIconKind::Temperature,
        _ => CaptureIconKind::Gauge,
    };
    let icon = build_capture_icon(icon_kind, 20, icon_color_for_class(accent_class));
    icon.set_halign(gtk::Align::Start);
    icon.add_css_class("baseline-metric-icon");
    icon.add_css_class(accent_class);
    column.append(&icon);
    column.append(&gtk::Box::builder().vexpand(true).build());
    column.append(
        &gtk::Label::builder()
            .label(title)
            .xalign(0.0)
            .css_classes(vec!["baseline-card-title".to_string()])
            .build(),
    );
    let value_label = gtk::Label::builder()
        .label(value)
        .xalign(0.0)
        .css_classes(vec![
            "baseline-card-value".to_string(),
            accent_class.to_string(),
            if emphasis {
                "baseline-card-value-emphasis".to_string()
            } else {
                "baseline-card-value-default".to_string()
            },
        ])
        .build();
    column.append(&value_label);
    card.append(&column);
    card
}

fn build_ambient_hero() -> gtk::Box {
    let hero = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(8)
        .height_request(164)
        .css_classes(vec!["baseline-ambient-hero".to_string()])
        .build();

    let left = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(10)
        .build();
    let location_row = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(8)
        .build();
    let icon = build_capture_icon(CaptureIconKind::Location, 12, (1.0, 1.0, 1.0, 0.70));
    icon.add_css_class("baseline-ambient-icon");
    location_row.append(&icon);
    location_row.append(
        &gtk::Label::builder()
            .label("Mong Kok")
            .xalign(0.0)
            .css_classes(vec!["baseline-ambient-location".to_string()])
            .build(),
    );
    left.set_valign(gtk::Align::Center);
    left.append(&location_row);
    left.append(
        &gtk::Label::builder()
            .label("Clear")
            .xalign(0.0)
            .css_classes(vec!["baseline-ambient-condition".to_string()])
            .build(),
    );
    hero.append(&left);
    hero.append(&gtk::Box::builder().hexpand(true).build());

    hero.append(
        &gtk::Label::builder()
            .label("22°")
            .css_classes(vec!["baseline-ambient-temperature".to_string()])
            .build(),
    );

    hero.append(&gtk::Box::builder().hexpand(true).build());
    let metrics = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(24)
        .halign(gtk::Align::End)
        .valign(gtk::Align::Center)
        .build();
    for (title, value) in [
        ("Humidity", "51%"),
        ("Visibility", "24 km"),
        ("Wind", "10 km/h"),
    ] {
        let metric = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(6)
            .build();
        metric.append(
            &gtk::Label::builder()
                .label(title)
                .xalign(0.0)
                .css_classes(vec!["baseline-hero-metric-title".to_string()])
                .build(),
        );
        metric.append(
            &gtk::Label::builder()
                .label(value)
                .xalign(0.0)
                .css_classes(vec!["baseline-hero-metric-value".to_string()])
                .build(),
        );
        metrics.append(&metric);
    }
    hero.append(&metrics);
    hero
}

fn build_glass_panel<W: IsA<gtk::Widget>>(
    title: &str,
    trailing: Option<&str>,
    content: &W,
) -> gtk::Box {
    let panel = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(14)
        .hexpand(true)
        .css_classes(vec!["baseline-glass-panel".to_string()])
        .build();

    let header = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(8)
        .build();
    header.append(
        &gtk::Label::builder()
            .label(title)
            .xalign(0.0)
            .hexpand(true)
            .css_classes(vec!["baseline-panel-title".to_string()])
            .build(),
    );
    if let Some(trailing) = trailing {
        header.append(
            &gtk::Label::builder()
                .label(trailing)
                .css_classes(vec!["baseline-panel-trailing".to_string()])
                .build(),
        );
    }
    panel.append(&header);
    panel.append(content);
    panel
}

fn build_control_pill(title: &str, width: i32) -> gtk::Box {
    let pill = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .width_request(width)
        .height_request(30)
        .css_classes(vec!["baseline-control-pill".to_string()])
        .build();
    pill.append(
        &gtk::Label::builder()
            .label(title)
            .ellipsize(gtk::pango::EllipsizeMode::End)
            .hexpand(true)
            .halign(gtk::Align::Center)
            .css_classes(vec!["baseline-control-pill-label".to_string()])
            .build(),
    );
    pill
}

fn build_search_pill(title: &str, width: i32) -> gtk::Box {
    let pill = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(8)
        .width_request(width)
        .height_request(30)
        .css_classes(vec!["baseline-control-pill".to_string()])
        .build();
    let icon = build_capture_icon(CaptureIconKind::Search, 12, (1.0, 1.0, 1.0, 0.62));
    icon.add_css_class("baseline-control-pill-image");
    pill.append(&icon);
    pill.append(
        &gtk::Label::builder()
            .label(title)
            .css_classes(vec!["baseline-control-pill-label".to_string()])
            .build(),
    );
    pill
}

fn build_dashboard_device_row(title: &str) -> gtk::Box {
    let row = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(12)
        .css_classes(vec!["baseline-dashboard-device-row".to_string()])
        .build();
    let icon = build_capture_icon(CaptureIconKind::Display, 16, (1.0, 1.0, 1.0, 0.92));
    icon.add_css_class("baseline-dashboard-device-icon");
    row.append(&icon);

    let copy = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(2)
        .hexpand(true)
        .build();
    copy.append(
        &gtk::Label::builder()
            .label(title)
            .xalign(0.0)
            .css_classes(vec!["baseline-dashboard-device-title".to_string()])
            .build(),
    );
    copy.append(
        &gtk::Label::builder()
            .label("Unknown IP")
            .xalign(0.0)
            .css_classes(vec!["baseline-dashboard-device-subtitle".to_string()])
            .build(),
    );
    row.append(&copy);

    let dot = gtk::Box::builder()
        .width_request(7)
        .height_request(7)
        .valign(gtk::Align::Center)
        .css_classes(vec!["baseline-dashboard-device-dot".to_string()])
        .build();
    row.append(&dot);
    row
}

fn build_compact_card(title: &str, headline: &str) -> gtk::Box {
    let card = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(10)
        .hexpand(true)
        .css_classes(vec!["baseline-compact-card".to_string()])
        .build();
    card.append(
        &gtk::Label::builder()
            .label(title)
            .wrap(true)
            .xalign(0.0)
            .css_classes(vec!["baseline-compact-title".to_string()])
            .build(),
    );
    card.append(
        &gtk::Label::builder()
            .label(headline)
            .wrap(true)
            .xalign(0.0)
            .css_classes(vec!["baseline-compact-headline".to_string()])
            .build(),
    );
    card.append(
        &gtk::Label::builder()
            .label("Mirrors the Apple smart-code flow.")
            .wrap(true)
            .xalign(0.0)
            .css_classes(vec!["baseline-compact-note".to_string()])
            .build(),
    );
    card
}

fn build_row_card(title: &str, subtitle: &str, badge: &str, badge_class: &str) -> gtk::Box {
    let row = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(12)
        .css_classes(vec!["baseline-row-card".to_string()])
        .build();
    let copy = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(4)
        .hexpand(true)
        .build();
    copy.append(
        &gtk::Label::builder()
            .label(title)
            .xalign(0.0)
            .css_classes(vec!["baseline-row-title".to_string()])
            .build(),
    );
    copy.append(
        &gtk::Label::builder()
            .label(subtitle)
            .xalign(0.0)
            .css_classes(vec!["baseline-row-subtitle".to_string()])
            .build(),
    );
    row.append(&copy);
    row.append(&build_preview_badge_with_class(badge, badge_class));
    row
}

fn build_empty_placeholder(title: &str, subtitle: &str) -> gtk::Box {
    let placeholder = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(14)
        .height_request(320)
        .halign(gtk::Align::Fill)
        .valign(gtk::Align::Fill)
        .css_classes(vec!["baseline-empty-placeholder".to_string()])
        .build();
    let stack = gtk::Box::new(gtk::Orientation::Vertical, 14);
    stack.set_vexpand(true);
    stack.set_valign(gtk::Align::Center);
    placeholder.append(&stack);
    let icon = build_capture_icon(CaptureIconKind::Search, 56, (1., 1., 1., 0.42));
    icon.set_height_request(66);
    icon.set_halign(gtk::Align::Center);
    icon.add_css_class("baseline-empty-icon");
    stack.append(&icon);
    stack.append(
        &gtk::Label::builder()
            .label(title)
            .css_classes(vec!["baseline-empty-title".to_string()])
            .build(),
    );
    stack.append(
        &gtk::Label::builder()
            .label(subtitle)
            .wrap(true)
            .justify(gtk::Justification::Center)
            .css_classes(vec!["baseline-empty-subtitle".to_string()])
            .build(),
    );
    placeholder
}

fn build_transfer_row(title: &str, progress: f64, status: &str) -> gtk::Box {
    let row = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(10)
        .css_classes(vec!["baseline-transfer-row".to_string()])
        .build();

    let header = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(8)
        .build();
    header.append(
        &gtk::Label::builder()
            .label(title)
            .xalign(0.0)
            .hexpand(true)
            .css_classes(vec!["baseline-row-title".to_string()])
            .build(),
    );
    header.append(
        &gtk::Label::builder()
            .label(status)
            .css_classes(vec!["baseline-transfer-status".to_string()])
            .build(),
    );
    row.append(&header);

    let progress_bar = gtk::ProgressBar::builder()
        .fraction(progress.clamp(0.0, 1.0))
        .show_text(false)
        .css_classes(vec!["baseline-transfer-progress".to_string()])
        .build();
    progress_bar.set_height_request(8);
    if progress >= 1.0 {
        progress_bar.add_css_class("baseline-transfer-progress-complete");
    }
    row.append(&progress_bar);
    row
}

fn build_preview_badge_with_class(title: &str, class_name: &str) -> gtk::Box {
    let badge = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .css_classes(vec![class_name.to_string()])
        .build();
    badge.append(
        &gtk::Label::builder()
            .label(title)
            .css_classes(vec!["baseline-preview-badge-label".to_string()])
            .build(),
    );
    badge
}

fn build_monitor_bar(title: &str, value: f64, accent_class: &str) -> gtk::Box {
    let wrapper = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(8)
        .build();
    wrapper.append(
        &gtk::Label::builder()
            .label(title)
            .xalign(0.0)
            .css_classes(vec!["baseline-monitor-title".to_string()])
            .build(),
    );
    let bar = gtk::ProgressBar::builder()
        .fraction(value.clamp(0.0, 1.0))
        .show_text(false)
        .css_classes(vec![
            "baseline-monitor-progress".to_string(),
            accent_class.to_string(),
        ])
        .build();
    wrapper.append(&bar);
    wrapper
}

fn apply_capture_theme(capture: CaptureId) {
    let scheme = if capture.is_dark() {
        adw::ColorScheme::ForceDark
    } else {
        adw::ColorScheme::ForceLight
    };
    adw::StyleManager::default().set_color_scheme(scheme);
}

fn schedule_capture(
    widget: gtk::Widget,
    output_path: PathBuf,
    app: adw::Application,
    hold_guard: gtk::gio::ApplicationHoldGuard,
    delay_ms: u64,
    attempt: u8,
) {
    glib::timeout_add_local_once(Duration::from_millis(delay_ms), move || {
        let _guard = &hold_guard;
        match capture_texture(&widget) {
            Ok((backing, texture)) => {
                eprintln!("ui_capture: render_texture ok -> {}", output_path.display());
                let backing_dir = output_path.with_file_name("backing-2x");
                let write = || -> Result<(), Box<dyn std::error::Error>> {
                    std::fs::create_dir_all(&backing_dir)?;
                    let filename = output_path.file_name().ok_or("missing capture file name")?;
                    backing.save_to_png(backing_dir.join(filename))?;
                    texture.save_to_png(&output_path)?;
                    Ok(())
                };
                if let Err(err) = write() {
                    eprintln!(
                        "Could not save GTK capture {}: {err}",
                        output_path.display()
                    );
                    std::process::exit(1);
                }
                app.quit();
            }
            Err(_) if attempt < 10 => {
                eprintln!(
                    "ui_capture: retry {} for {}",
                    attempt + 1,
                    output_path.display()
                );
                schedule_capture(widget, output_path, app, hold_guard, 200, attempt + 1);
            }
            Err(err) => {
                tracing::error!(
                    "Capture texture never became available for {}: {}",
                    output_path.display(),
                    err
                );
                eprintln!(
                    "ui_capture: capture failed for {}: {}",
                    output_path.display(),
                    err
                );
                std::process::exit(2);
            }
        }
    });
}

fn capture_texture(widget: &gtk::Widget) -> Result<(gdk::Texture, gdk::Texture), String> {
    let (width, height) = (widget.width(), widget.height());
    if (width, height) != (CAPTURE_WIDTH, CAPTURE_HEIGHT) {
        return Err(format!(
            "capture surface is {width}×{height}, expected {CAPTURE_WIDTH}×{CAPTURE_HEIGHT} logical pixels"
        ));
    }

    let native = widget
        .native()
        .ok_or_else(|| "widget has no native surface yet".to_string())?;
    let renderer = native
        .renderer()
        .ok_or_else(|| "native renderer is unavailable".to_string())?;

    let snapshot = gtk::Snapshot::new();
    // The archived Mac export is a 1200×800 logical scene with a 2400×1600
    // backing surface. Keep both genuine GTK outputs for inspection.
    const BACKING_SCALE: f32 = 2.0;
    snapshot.scale(BACKING_SCALE, BACKING_SCALE);
    let paintable = gtk::WidgetPaintable::new(Some(widget));
    paintable.snapshot(&snapshot, f64::from(width), f64::from(height));
    let node = snapshot
        .to_node()
        .ok_or_else(|| "snapshot produced no render node".to_string())?;

    let backing_bounds = gtk::graphene::Rect::new(
        0.0,
        0.0,
        width as f32 * BACKING_SCALE,
        height as f32 * BACKING_SCALE,
    );
    let backing = renderer.render_texture(&node, Some(&backing_bounds));
    let logical = export::logical_texture(&backing, width, height)?;
    Ok((backing, logical))
}
