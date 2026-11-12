use std::collections::HashMap;

use gtk4::cairo::{Context, LineCap, LineJoin};
use gtk4::prelude::*;
use gtk4::{self as gtk};

use crate::utils;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellVariant {
    Runtime,
    Capture,
}

#[derive(Debug, Clone, Copy)]
pub struct ShellLayoutMetrics {
    pub outer_frame_margin: i32,
    pub content_inset: i32,
    pub page_stack_gap: i32,
    pub page_gutter_x: i32,
    pub page_bottom_gutter: i32,
    pub sidebar_width: i32,
    pub topbar_height: i32,
}

/// Shell metrics in the 1280x720 macOS reference frame, before scaling.
const REFERENCE_SHELL_LAYOUT: ShellLayoutMetrics = ShellLayoutMetrics {
    outer_frame_margin: 26,
    content_inset: 34,
    page_stack_gap: 16,
    page_gutter_x: 24,
    page_bottom_gutter: 24,
    sidebar_width: 246,
    topbar_height: 56,
};

/// Scales a reference-space length for the runtime shell only.
///
/// Capture fixtures back the fixed-size screenshot parity gate, so they stay in
/// reference space no matter how large the runtime window is.
fn shell_px(variant: ShellVariant, reference: i32) -> i32 {
    match variant {
        ShellVariant::Runtime => crate::theme::px(reference),
        ShellVariant::Capture => reference,
    }
}

/// Returns the shell layout metrics for the current scale factor.
pub fn shell_layout_metrics(variant: ShellVariant) -> ShellLayoutMetrics {
    let reference = match variant {
        ShellVariant::Runtime => ShellLayoutMetrics {
            outer_frame_margin: 0,
            content_inset: 0,
            sidebar_width: 280,
            topbar_height: 64,
            ..REFERENCE_SHELL_LAYOUT
        },
        ShellVariant::Capture => REFERENCE_SHELL_LAYOUT,
    };
    ShellLayoutMetrics {
        outer_frame_margin: shell_px(variant, reference.outer_frame_margin),
        content_inset: shell_px(variant, reference.content_inset),
        page_stack_gap: shell_px(variant, reference.page_stack_gap),
        page_gutter_x: shell_px(variant, reference.page_gutter_x),
        page_bottom_gutter: shell_px(variant, reference.page_bottom_gutter),
        sidebar_width: shell_px(variant, reference.sidebar_width),
        topbar_height: shell_px(variant, reference.topbar_height),
    }
}

#[derive(Debug, Clone, Copy)]
struct ShellMetrics {
    header_spacing: i32,
    header_height: i32,
    action_spacing: i32,
    nav_gap: i32,
    nav_margin_top: i32,
    nav_margin_bottom: i32,
    footer_spacing: i32,
    footer_avatar: i32,
    brand_copy_width: i32,
    nav_label_width: i32,
    nav_wrap: bool,
}

fn shell_metrics(variant: ShellVariant, sidebar_width: i32) -> ShellMetrics {
    let layout = shell_layout_metrics(variant);
    match variant {
        ShellVariant::Runtime => ShellMetrics {
            header_spacing: crate::theme::px(12),
            header_height: layout.topbar_height,
            action_spacing: crate::theme::px(10),
            nav_gap: crate::theme::px(4),
            nav_margin_top: crate::theme::px(16),
            nav_margin_bottom: crate::theme::px(8),
            footer_spacing: crate::theme::px(12),
            footer_avatar: crate::theme::px(36),
            brand_copy_width: (sidebar_width - crate::theme::px(96)).max(crate::theme::px(160)),
            nav_label_width: (sidebar_width - crate::theme::px(96)).max(crate::theme::px(160)),
            nav_wrap: true,
        },
        ShellVariant::Capture => ShellMetrics {
            header_spacing: 12,
            header_height: layout.topbar_height,
            action_spacing: 10,
            nav_gap: 8,
            nav_margin_top: 16,
            nav_margin_bottom: 8,
            footer_spacing: 10,
            footer_avatar: 34,
            brand_copy_width: (sidebar_width - 120).max(124),
            nav_label_width: (sidebar_width - 116).max(128),
            nav_wrap: true,
        },
    }
}

#[derive(Debug, Clone)]
pub struct NavItemModel<'a> {
    pub id: &'a str,
    pub icon_name: &'a str,
    pub label: &'a str,
    pub selected: bool,
}

#[derive(Debug, Clone)]
pub struct SidebarFooterModel {
    pub avatar_text: String,
    pub display_name: String,
    pub secondary_text: String,
    pub show_settings_button: bool,
}

#[derive(Debug, Clone)]
pub struct SidebarModel<'a> {
    pub title: &'a str,
    pub subtitle: &'a str,
    pub device_label: String,
    pub items: Vec<NavItemModel<'a>>,
    pub footer: SidebarFooterModel,
    pub width_request: i32,
}

pub struct SidebarParts {
    pub avatar_picture: gtk::Picture,
    pub avatar_monogram: gtk::Label,
    pub widget: gtk::Box,
    pub user_name: gtk::Label,
    pub user_id: gtk::Label,
    pub nav_buttons: HashMap<String, gtk::Button>,
    pub settings_button: gtk::Button,
    variant: ShellVariant,
}

impl SidebarParts {
    pub fn set_selected(&self, selected_id: &str) {
        for (id, button) in &self.nav_buttons {
            match self.variant {
                ShellVariant::Runtime => {
                    if id == selected_id {
                        button.add_css_class("selected");
                    } else {
                        button.remove_css_class("selected");
                    }
                }
                ShellVariant::Capture => {
                    if id == selected_id {
                        button.add_css_class("selected");
                        button.remove_css_class("unselected");
                    } else {
                        button.remove_css_class("selected");
                        button.add_css_class("unselected");
                    }
                }
            }
        }
    }
}

pub struct ShellHeader {
    pub header: gtk::Box,
    pub status_label: gtk::Label,
    pub status_dot: gtk::Label,
    pub actions_box: gtk::Box,
}

pub fn build_shell_header(title: &str, status_text: &str, status_class: &str) -> ShellHeader {
    build_shell_header_with_variant(ShellVariant::Runtime, title, status_text, status_class)
}

pub fn build_shell_header_with_variant(
    variant: ShellVariant,
    title: &str,
    status_text: &str,
    status_class: &str,
) -> ShellHeader {
    let metrics = shell_metrics(variant, shell_layout_metrics(variant).sidebar_width);
    let header = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(metrics.header_spacing)
        .hexpand(true)
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "page-header".to_string(),
            ShellVariant::Capture => "baseline-topbar".to_string(),
        }])
        .build();
    header.set_height_request(metrics.header_height);
    if matches!(variant, ShellVariant::Runtime) {
        // Keep the bar proportional when the window is resized after build.
        crate::theme::register_scaled_size(
            &header,
            None,
            Some(REFERENCE_SHELL_LAYOUT.topbar_height),
        );
    }

    if matches!(variant, ShellVariant::Runtime) {
        header.add_css_class("shell-topbar");
    } else {
        header.set_margin_bottom(0);
    }

    match variant {
        ShellVariant::Runtime => {
            let app_icon = utils::brand_logo_image(24);
            app_icon.add_css_class("page-brand-icon");
            header.append(&app_icon);
        }
        ShellVariant::Capture => {
            let badge = gtk::Box::builder()
                .width_request(22)
                .height_request(22)
                .halign(gtk::Align::Center)
                .valign(gtk::Align::Center)
                .css_classes(vec!["baseline-brand-badge".to_string()])
                .build();
            let app_icon = utils::brand_logo_image(12);
            app_icon.add_css_class("baseline-brand-badge-icon");
            badge.append(&app_icon);
            header.append(&badge);
        }
    }

    let title_label = gtk::Label::builder()
        .label(utils::text(title))
        .xalign(0.0)
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "page-title".to_string(),
            ShellVariant::Capture => "baseline-topbar-title".to_string(),
        }])
        .build();
    header.append(&title_label);

    let spacer = gtk::Box::builder().hexpand(true).build();
    header.append(&spacer);

    let actions_box = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(metrics.action_spacing)
        .valign(gtk::Align::Center)
        .build();

    let status_capsule = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(8)
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "page-status-capsule".to_string(),
            ShellVariant::Capture => "baseline-status-chip".to_string(),
        }])
        .build();
    let status_dot = gtk::Label::builder()
        .label("\u{25CF}")
        .css_classes(vec![
            match variant {
                ShellVariant::Runtime => "status-indicator".to_string(),
                ShellVariant::Capture => "baseline-status-dot".to_string(),
            },
            status_class.to_string(),
        ])
        .build();
    let status_label = gtk::Label::builder()
        .label(utils::text(status_text))
        .max_width_chars(if matches!(variant, ShellVariant::Capture) {
            42
        } else {
            52
        })
        .ellipsize(gtk::pango::EllipsizeMode::End)
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "page-status".to_string(),
            ShellVariant::Capture => "baseline-status-chip-label".to_string(),
        }])
        .build();
    status_capsule.append(&status_dot);
    status_capsule.append(&status_label);
    actions_box.append(&status_capsule);

    let theme_button = build_theme_button(variant);
    actions_box.append(&theme_button);

    header.append(&actions_box);

    ShellHeader {
        header,
        status_label,
        status_dot,
        actions_box,
    }
}

pub fn build_sidebar(variant: ShellVariant, model: &SidebarModel<'_>) -> SidebarParts {
    let metrics = shell_metrics(variant, model.width_request);
    let inner_inset = if matches!(variant, ShellVariant::Capture) {
        18
    } else {
        0
    };
    let inner_width = (model.width_request - inner_inset * 2).max(180);
    let widget = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .width_request(model.width_request)
        .build();
    widget.set_size_request(model.width_request, -1);
    if matches!(variant, ShellVariant::Runtime) {
        crate::theme::register_scaled_size(
            &widget,
            Some(crate::theme::unscale(model.width_request)),
            None,
        );
    }
    widget.set_halign(gtk::Align::Start);
    widget.set_hexpand(false);
    widget.set_vexpand(true);
    widget.set_overflow(gtk::Overflow::Hidden);

    let surface = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .width_request(model.width_request)
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "sidebar".to_string(),
            ShellVariant::Capture => "baseline-sidebar".to_string(),
        }])
        .build();
    surface.set_size_request(model.width_request, -1);
    if matches!(variant, ShellVariant::Runtime) {
        crate::theme::register_scaled_size(
            &surface,
            Some(crate::theme::unscale(model.width_request)),
            None,
        );
    }
    surface.set_halign(gtk::Align::Start);
    surface.set_hexpand(false);
    surface.set_vexpand(true);
    widget.append(&surface);

    let content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(0)
        .width_request(inner_width)
        .hexpand(false)
        .vexpand(true)
        .halign(gtk::Align::Start)
        .margin_start(inner_inset)
        .margin_end(inner_inset)
        .margin_top(inner_inset)
        .margin_bottom(inner_inset)
        .build();
    surface.append(&content);

    let header = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(if matches!(variant, ShellVariant::Runtime) {
            10
        } else {
            12
        })
        .width_request(inner_width - 36)
        .halign(gtk::Align::Fill)
        .hexpand(false)
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "sidebar-header".to_string(),
            ShellVariant::Capture => "baseline-sidebar-header".to_string(),
        }])
        .build();

    let header_row = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(12)
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "sidebar-brand-row".to_string(),
            ShellVariant::Capture => "baseline-sidebar-brand-row".to_string(),
        }])
        .build();

    match variant {
        ShellVariant::Runtime => {
            let app_icon = utils::brand_logo_image(44);
            app_icon.add_css_class("sidebar-brand-icon");
            header_row.append(&app_icon);
        }
        ShellVariant::Capture => {
            let badge = gtk::Box::builder()
                .width_request(38)
                .height_request(38)
                .halign(gtk::Align::Center)
                .valign(gtk::Align::Center)
                .css_classes(vec!["baseline-brand-badge".to_string()])
                .build();
            let app_icon = utils::brand_logo_image(21);
            app_icon.add_css_class("baseline-brand-badge-icon");
            badge.append(&app_icon);
            header_row.append(&badge);
        }
    }

    let header_text = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(if matches!(variant, ShellVariant::Runtime) {
            2
        } else {
            3
        })
        .width_request(metrics.brand_copy_width)
        .valign(gtk::Align::Center)
        .halign(gtk::Align::Start)
        .hexpand(false)
        .css_classes(vec!["sidebar-brand-copy".to_string()])
        .build();

    let app_title = gtk::Label::builder()
        .label(model.title)
        .xalign(0.0)
        .ellipsize(gtk::pango::EllipsizeMode::End)
        .max_width_chars(if matches!(variant, ShellVariant::Capture) {
            18
        } else {
            20
        })
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "sidebar-title".to_string(),
            ShellVariant::Capture => "baseline-sidebar-title".to_string(),
        }])
        .build();
    let app_subtitle = gtk::Label::builder()
        .label(model.subtitle)
        .wrap(true)
        .xalign(0.0)
        .max_width_chars(if matches!(variant, ShellVariant::Capture) {
            22
        } else {
            30
        })
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "sidebar-subtitle".to_string(),
            ShellVariant::Capture => "baseline-sidebar-subtitle".to_string(),
        }])
        .build();
    let device_info = gtk::Label::builder()
        .label(&model.device_label)
        .xalign(0.0)
        .ellipsize(gtk::pango::EllipsizeMode::Middle)
        .max_width_chars(if matches!(variant, ShellVariant::Capture) {
            18
        } else {
            22
        })
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "sidebar-device".to_string(),
            ShellVariant::Capture => "baseline-sidebar-device".to_string(),
        }])
        .build();
    if matches!(variant, ShellVariant::Runtime) {
        app_subtitle.add_css_class("dim-label");
        device_info.add_css_class("dim-label");
    }

    header_text.append(&app_title);
    header_text.append(&app_subtitle);
    header_text.append(&device_info);
    header_row.append(&header_text);
    header.append(&header_row);
    content.append(&header);

    let nav_box = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(metrics.nav_gap)
        .margin_top(metrics.nav_margin_top)
        .margin_bottom(metrics.nav_margin_bottom)
        .width_request(inner_width)
        .halign(gtk::Align::Start)
        .hexpand(false)
        .vexpand(true)
        .css_classes(vec!["sidebar-nav".to_string()])
        .build();

    let mut nav_buttons = HashMap::<String, gtk::Button>::new();
    for item in &model.items {
        let button = build_nav_item(variant, item, metrics.nav_label_width, metrics.nav_wrap);
        nav_buttons.insert(item.id.to_string(), button.clone());
        nav_box.append(&button);
    }
    content.append(&nav_box);

    let footer = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(metrics.footer_spacing)
        .width_request(inner_width - 32)
        .halign(gtk::Align::Fill)
        .hexpand(false)
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "user-profile".to_string(),
            ShellVariant::Capture => "baseline-sidebar-footer".to_string(),
        }])
        .build();
    if matches!(variant, ShellVariant::Runtime) {
        footer.add_css_class("sidebar-footer");
    }

    let avatar = gtk::Overlay::builder()
        .width_request(metrics.footer_avatar)
        .height_request(metrics.footer_avatar)
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "user-avatar".to_string(),
            ShellVariant::Capture => "baseline-avatar".to_string(),
        }])
        .valign(gtk::Align::Center)
        .build();
    let avatar_label = gtk::Label::builder()
        .label(&model.footer.avatar_text)
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "user-avatar-label".to_string(),
            ShellVariant::Capture => "baseline-avatar-label".to_string(),
        }])
        .build();
    avatar.set_child(Some(&avatar_label));
    avatar.set_overflow(gtk::Overflow::Hidden);
    let avatar_picture = gtk::Picture::builder()
        .width_request(metrics.footer_avatar)
        .height_request(metrics.footer_avatar)
        .can_shrink(true)
        .visible(false)
        .build();
    avatar_picture.set_content_fit(gtk::ContentFit::Cover);
    avatar.add_overlay(&avatar_picture);
    let avatar_button = gtk::Button::builder()
        .child(&avatar)
        .has_frame(false)
        .tooltip_text(utils::text("Account profile"))
        .build();
    avatar_button.add_css_class("flat");
    avatar_button.add_css_class("sidebar-avatar-button");
    avatar_button.set_action_name(Some("app.navigate"));
    avatar_button.set_action_target_value(Some(&"settings".to_variant()));
    footer.append(&avatar_button);

    let user_info = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(2)
        .width_request((model.width_request - 168).max(80))
        .hexpand(false)
        .valign(gtk::Align::Center)
        .build();

    let user_name = gtk::Label::builder()
        .label(&model.footer.display_name)
        .xalign(0.0)
        .ellipsize(gtk::pango::EllipsizeMode::End)
        .max_width_chars(14)
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "user-name".to_string(),
            ShellVariant::Capture => "baseline-footer-name".to_string(),
        }])
        .build();
    let user_id = gtk::Label::builder()
        .label(&model.footer.secondary_text)
        .xalign(0.0)
        .ellipsize(gtk::pango::EllipsizeMode::Middle)
        .max_width_chars(18)
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "user-id".to_string(),
            ShellVariant::Capture => "baseline-footer-id".to_string(),
        }])
        .build();
    if matches!(variant, ShellVariant::Runtime) {
        user_id.add_css_class("dim-label");
    }

    user_info.append(&user_name);
    user_info.append(&user_id);
    footer.append(&user_info);

    let settings_button = build_icon_button(variant, "preferences-system-symbolic", "Settings");
    if matches!(variant, ShellVariant::Capture) {
        settings_button.remove_css_class("baseline-icon-button");
        settings_button.add_css_class("baseline-footer-button");
    }
    settings_button.set_visible(model.footer.show_settings_button);
    footer.append(&settings_button);
    content.append(&footer);

    SidebarParts {
        avatar_picture,
        avatar_monogram: avatar_label,
        widget,
        user_name,
        user_id,
        nav_buttons,
        settings_button,
        variant,
    }
}

fn build_theme_button(variant: ShellVariant) -> gtk::Button {
    if matches!(variant, ShellVariant::Capture) {
        build_icon_button(
            ShellVariant::Capture,
            "network-wireless-signal-excellent-symbolic",
            "Connection status",
        )
    } else {
        let button = build_icon_button(
            ShellVariant::Runtime,
            "applications-graphics-symbolic",
            "Cycle appearance mode",
        );
        button.set_action_name(Some("app.cycle-appearance"));
        button
    }
}

fn build_icon_button(variant: ShellVariant, icon_name: &str, tooltip: &str) -> gtk::Button {
    let button = gtk::Button::builder()
        .tooltip_text(utils::text(tooltip))
        .has_frame(false)
        .build();
    button.add_css_class("flat");
    if matches!(variant, ShellVariant::Runtime) {
        button.add_css_class("circular");
        button.add_css_class("page-header-action");
        button.set_icon_name(&utils::resolved_icon_name(icon_name));
    } else {
        button.add_css_class("flat");
        button.add_css_class("baseline-icon-button");
        let icon = build_capture_icon(capture_icon_kind(icon_name), 14, (1.0, 1.0, 1.0, 0.82));
        icon.add_css_class("baseline-status-chip-image");
        button.set_child(Some(&icon));
    }
    button
}

fn build_nav_item(
    variant: ShellVariant,
    item: &NavItemModel<'_>,
    label_width: i32,
    wrap: bool,
) -> gtk::Button {
    let content = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(12)
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "nav-content".to_string(),
            ShellVariant::Capture => "baseline-nav-content".to_string(),
        }])
        .build();

    let icon: gtk::Widget = match variant {
        ShellVariant::Runtime => {
            let image = utils::image_from_icon_name(item.icon_name);
            image.set_pixel_size(24);
            image.add_css_class("nav-icon");
            image.upcast()
        }
        ShellVariant::Capture => {
            let image = build_capture_icon(
                capture_icon_kind(item.icon_name),
                16,
                (1.0, 1.0, 1.0, if item.selected { 0.98 } else { 0.78 }),
            );
            image.add_css_class("baseline-nav-icon");
            image.upcast()
        }
    };
    content.append(&icon);

    let label = gtk::Label::builder()
        .label(item.label)
        .xalign(0.0)
        .hexpand(true)
        .width_request(label_width)
        .max_width_chars(if matches!(variant, ShellVariant::Capture) {
            18
        } else {
            28
        })
        .wrap(wrap)
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "nav-label".to_string(),
            ShellVariant::Capture => "baseline-nav-label".to_string(),
        }])
        .build();
    content.append(&label);

    let mut classes = vec!["flat".to_string()];
    match variant {
        ShellVariant::Runtime => {
            classes.push("nav-item".to_string());
            classes.push(format!("nav-{}", item.id));
            if item.selected {
                classes.push("selected".to_string());
            }
        }
        ShellVariant::Capture => {
            classes.push("baseline-nav-item".to_string());
            classes.push(if item.selected {
                "selected".to_string()
            } else {
                "unselected".to_string()
            });
        }
    }

    let button_width = match variant {
        ShellVariant::Runtime => label_width + 52,
        // GTK width_request measures the content box. Capture rows already add 14px x-padding
        // in CSS, so we subtract that padding from the requested visual width.
        ShellVariant::Capture => label_width + 24,
    };

    gtk::Button::builder()
        .child(&content)
        .width_request(button_width)
        .halign(gtk::Align::Fill)
        .hexpand(true)
        .css_classes(classes)
        .has_frame(false)
        .build()
}

#[derive(Debug, Clone, Copy)]
enum CaptureIconKind {
    Home,
    Search,
    Usb,
    Folder,
    Display,
    Gauge,
    Gear,
    Bell,
    Wifi,
}

fn capture_icon_kind(icon_name: &str) -> CaptureIconKind {
    match icon_name {
        "house-fill-symbolic" | "house-fill" | "house.fill" => CaptureIconKind::Home,
        "house-symbolic" | "go-home-symbolic" => CaptureIconKind::Home,
        "magnifyingglass" | "system-search-symbolic" | "edit-find-symbolic" => {
            CaptureIconKind::Search
        }
        "cable-connector-symbolic" | "cable.connector" | "usb-symbolic" => CaptureIconKind::Usb,
        "folder-symbolic" | "folder" | "folder-download-symbolic" => CaptureIconKind::Folder,
        "display-symbolic" | "video-display-symbolic" | "computer-symbolic" => {
            CaptureIconKind::Display
        }
        "speedometer" | "utilities-system-monitor-symbolic" => CaptureIconKind::Gauge,
        "gearshape-fill-symbolic" | "preferences-system-symbolic" | "emblem-system-symbolic" => {
            CaptureIconKind::Gear
        }
        "bell-symbolic" => CaptureIconKind::Bell,
        "wifi" | "network-wireless-signal-excellent-symbolic" => CaptureIconKind::Wifi,
        _ => CaptureIconKind::Gear,
    }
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
    let stroke = (size * 0.09).max(1.3);
    cr.set_source_rgba(color.0, color.1, color.2, color.3);
    cr.set_line_width(stroke);
    cr.set_line_cap(LineCap::Round);
    cr.set_line_join(LineJoin::Round);

    match kind {
        CaptureIconKind::Home => {
            cr.move_to(size * 0.2, size * 0.54);
            cr.line_to(size * 0.5, size * 0.24);
            cr.line_to(size * 0.8, size * 0.54);
            cr.move_to(size * 0.3, size * 0.48);
            cr.line_to(size * 0.3, size * 0.8);
            cr.line_to(size * 0.7, size * 0.8);
            cr.line_to(size * 0.7, size * 0.48);
            let _ = cr.stroke();
        }
        CaptureIconKind::Search => {
            cr.arc(
                size * 0.44,
                size * 0.44,
                size * 0.22,
                0.0,
                std::f64::consts::TAU,
            );
            let _ = cr.stroke();
            cr.move_to(size * 0.58, size * 0.58);
            cr.line_to(size * 0.82, size * 0.82);
            let _ = cr.stroke();
        }
        CaptureIconKind::Usb => {
            cr.move_to(size * 0.5, size * 0.18);
            cr.line_to(size * 0.5, size * 0.76);
            cr.move_to(size * 0.5, size * 0.34);
            cr.line_to(size * 0.32, size * 0.5);
            cr.move_to(size * 0.5, size * 0.5);
            cr.line_to(size * 0.68, size * 0.36);
            let _ = cr.stroke();
            cr.arc(
                size * 0.32,
                size * 0.5,
                size * 0.05,
                0.0,
                std::f64::consts::TAU,
            );
            let _ = cr.fill();
            cr.rectangle(size * 0.64, size * 0.3, size * 0.08, size * 0.08);
            let _ = cr.fill();
            cr.move_to(size * 0.42, size * 0.76);
            cr.line_to(size * 0.58, size * 0.76);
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
                size * 0.24,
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
        CaptureIconKind::Gear => {
            cr.arc(
                size * 0.5,
                size * 0.5,
                size * 0.18,
                0.0,
                std::f64::consts::TAU,
            );
            let _ = cr.stroke();
            for i in 0..8 {
                let angle = (i as f64) * std::f64::consts::TAU / 8.0;
                let (sin, cos) = angle.sin_cos();
                cr.move_to(size * (0.5 + cos * 0.28), size * (0.5 + sin * 0.28));
                cr.line_to(size * (0.5 + cos * 0.4), size * (0.5 + sin * 0.4));
                let _ = cr.stroke();
            }
        }
        CaptureIconKind::Bell => {
            cr.move_to(size * 0.28, size * 0.68);
            cr.line_to(size * 0.72, size * 0.68);
            cr.move_to(size * 0.34, size * 0.68);
            cr.line_to(size * 0.36, size * 0.42);
            cr.arc(
                size * 0.5,
                size * 0.42,
                size * 0.16,
                std::f64::consts::PI,
                0.0,
            );
            cr.line_to(size * 0.66, size * 0.68);
            let _ = cr.stroke();
            cr.arc(
                size * 0.5,
                size * 0.76,
                size * 0.04,
                0.0,
                std::f64::consts::TAU,
            );
            let _ = cr.fill();
        }
        CaptureIconKind::Wifi => {
            for radius in [0.16, 0.28, 0.40] {
                cr.arc(
                    size * 0.5,
                    size * 0.66,
                    size * radius,
                    std::f64::consts::PI * 1.18,
                    std::f64::consts::PI * 1.82,
                );
                let _ = cr.stroke();
            }
            cr.arc(
                size * 0.5,
                size * 0.66,
                size * 0.04,
                0.0,
                std::f64::consts::TAU,
            );
            let _ = cr.fill();
        }
    }
}

fn draw_round_rect(cr: &Context, x: f64, y: f64, w: f64, h: f64, r: f64) {
    cr.new_sub_path();
    cr.arc(x + w - r, y + r, r, -std::f64::consts::FRAC_PI_2, 0.0);
    cr.arc(x + w - r, y + h - r, r, 0.0, std::f64::consts::FRAC_PI_2);
    cr.arc(
        x + r,
        y + h - r,
        r,
        std::f64::consts::FRAC_PI_2,
        std::f64::consts::PI,
    );
    cr.arc(
        x + r,
        y + r,
        r,
        std::f64::consts::PI,
        3.0 * std::f64::consts::FRAC_PI_2,
    );
    cr.close_path();
}
