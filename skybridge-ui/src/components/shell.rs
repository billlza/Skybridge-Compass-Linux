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
            nav_wrap: false,
        },
        ShellVariant::Capture => ShellMetrics {
            header_spacing: 12,
            header_height: layout.topbar_height,
            action_spacing: 10,
            nav_gap: 8,
            nav_margin_top: 18,
            nav_margin_bottom: 8,
            footer_spacing: 10,
            footer_avatar: 34,
            brand_copy_width: (sidebar_width - 86).max(124),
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
    shell_header(variant, title, status_text, status_class, true)
}

pub fn dashboard_shell_header(status_text: &str, status_class: &str) -> ShellHeader {
    shell_header(ShellVariant::Runtime, "", status_text, status_class, false)
}

fn shell_header(
    variant: ShellVariant,
    title: &str,
    status_text: &str,
    status_class: &str,
    show_heading: bool,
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
            if show_heading {
                header.append(&app_icon);
            }
        }
        ShellVariant::Capture => {
            header.append(&capture_brand_badge(22));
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
    if show_heading {
        header.append(&title_label);
    }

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
            ShellVariant::Capture => "baseline-topbar-status".to_string(),
        }])
        .build();
    if matches!(variant, ShellVariant::Capture) {
        status_capsule.add_css_class("baseline-plain-status");
    }
    status_capsule.append(&status_dot);
    status_capsule.append(&status_label);
    actions_box.append(&status_capsule);

    if matches!(variant, ShellVariant::Capture) {
        // The deterministic Mac scene supplies a 120 FPS measurement and a notification icon.
        // Live measurements and notifications come from the dashboard controller.
        let fps = gtk::Label::new(Some("120 FPS"));
        fps.set_valign(gtk::Align::Center);
        fps.add_css_class("baseline-status-chip");
        fps.add_css_class("baseline-status-chip-label");
        actions_box.append(&fps);
        actions_box.append(&build_icon_button(
            variant,
            "bell-symbolic",
            "Notifications",
        ));
        actions_box.append(&build_icon_button(
            variant,
            "network-wireless-signal-excellent-symbolic",
            "Connection status",
        ));
    }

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
    if matches!(variant, ShellVariant::Runtime) {
        widget.set_width_request(-1);
        widget.add_css_class("sidebar-expanded");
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
    if matches!(variant, ShellVariant::Runtime) {
        surface.set_width_request(-1);
        surface.add_css_class("sidebar-expanded");
        surface.set_overflow(gtk::Overflow::Hidden);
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
    if matches!(variant, ShellVariant::Runtime) {
        content.set_width_request(-1);
        content.set_halign(gtk::Align::Fill);
    }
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
            header_row.append(&capture_brand_badge(38));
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
    } else {
        // Keep both lines of the reference host name, including its processor.
        // Constrain the brand column to the space left by badge, gap and insets.
        header_text.set_width_request(-1);
        header_text.set_hexpand(true);
        app_title.set_max_width_chars(-1);
        app_subtitle.set_max_width_chars(26);
        device_info.set_wrap(true);
        device_info.set_wrap_mode(gtk::pango::WrapMode::WordChar);
        device_info.set_ellipsize(gtk::pango::EllipsizeMode::None);
        device_info.set_max_width_chars(24);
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
    if matches!(variant, ShellVariant::Runtime) {
        avatar_button.set_action_name(Some("app.navigate"));
        avatar_button.set_action_target_value(Some(&"settings".to_variant()));
    }
    footer.append(&avatar_button);

    let user_info = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(2)
        .width_request((model.width_request - 168).max(80))
        .hexpand(matches!(variant, ShellVariant::Capture))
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

    if matches!(variant, ShellVariant::Runtime) {
        footer.set_orientation(gtk::Orientation::Vertical);
        footer.set_spacing(3);
        footer.remove(&user_info);
        avatar_button.set_child(gtk::Widget::NONE);
        let profile = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        avatar.set_halign(gtk::Align::Center);
        profile.append(&avatar);
        user_info.set_hexpand(true);
        profile.append(&user_info);
        let chevron = gtk::Image::from_icon_name("go-next-symbolic");
        chevron.add_css_class("dim-label");
        profile.append(&chevron);
        avatar_button.set_child(Some(&profile));
        avatar_button.add_css_class("sidebar-account");
        settings_button.set_halign(gtk::Align::End);
        settings_button.add_css_class("sidebar-quick-actions");
        nav_box.set_width_request(-1);
        nav_box.set_halign(gtk::Align::Fill);
        header.set_width_request(-1);
        footer.set_width_request(-1);
        let toggle = gtk::ToggleButton::builder()
            .icon_name("sidebar-show-symbolic")
            .has_frame(false)
            .halign(gtk::Align::End)
            .build();
        toggle.set_tooltip_text(Some(utils::localized_text(
            "收起侧栏",
            "Collapse sidebar",
            "サイドバーを折りたたむ",
        )));
        toggle.add_css_class("sidebar-toggle");
        let title_row = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        title_row.add_css_class("sidebar-titlebar");
        let window_controls = gtk::WindowControls::new(gtk::PackType::Start);
        // GTK follows the desktop decoration layout and updates this group when it changes.
        title_row.append(&window_controls);
        let title_spacer = gtk::Box::builder().hexpand(true).build();
        window_controls.set_halign(gtk::Align::Start);
        title_row.append(&title_spacer);
        title_row.append(&toggle);
        let handle = gtk::WindowHandle::new();
        handle.set_child(Some(&title_row));
        content.prepend(&handle);
        let labels: Vec<_> = nav_buttons
            .values()
            .filter_map(|button| {
                button.set_width_request(-1);
                button.child().and_then(|row| row.last_child())
            })
            .collect();
        // Weak widget references keep the shell releasable when its window closes.
        let root = widget.downgrade();
        let material = surface.downgrade();
        let settings = settings_button.downgrade();
        toggle.connect_toggled(move |toggle| {
            let compact = toggle.is_active();
            for container in [root.upgrade(), material.upgrade()].into_iter().flatten() {
                if compact {
                    container.remove_css_class("sidebar-expanded");
                    container.add_css_class("sidebar-compact");
                } else {
                    container.remove_css_class("sidebar-compact");
                    container.add_css_class("sidebar-expanded");
                }
            }
            // A desktop may put all three native controls on the left. Give
            // them their own row at the compact width instead of hiding them.
            title_row.set_orientation(if compact {
                gtk::Orientation::Vertical
            } else {
                gtk::Orientation::Horizontal
            });
            title_spacer.set_visible(!compact);
            toggle.set_halign(if compact {
                gtk::Align::Center
            } else {
                gtk::Align::End
            });
            header_text.set_visible(!compact);
            user_info.set_visible(!compact);
            // Keep the avatar and settings reachable at both sidebar widths.
            chevron.set_visible(!compact);
            avatar_button.set_halign(if compact {
                gtk::Align::Center
            } else {
                gtk::Align::Fill
            });
            if let Some(settings) = settings.upgrade() {
                settings.set_halign(if compact {
                    gtk::Align::Center
                } else {
                    gtk::Align::End
                });
            }
            for label in &labels {
                label.set_visible(!compact);
            }
            toggle.set_tooltip_text(Some(if compact {
                utils::localized_text("展开侧栏", "Expand sidebar", "サイドバーを展開")
            } else {
                utils::localized_text("收起侧栏", "Collapse sidebar", "サイドバーを折りたたむ")
            }));
        });
    }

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
            // Use the same outlined shapes as the desktop reference in light and dark appearances.
            let kind = capture_icon_kind(item.icon_name);
            let accent = match item.id {
                "dashboard" => (0.05, 0.52, 0.98),
                "devices" => (0.16, 0.77, 0.35),
                "usb" => (0.37, 0.33, 0.85),
                "transfers" | "monitoring" => (0.95, 0.56, 0.12),
                "remote" => (0.12, 0.69, 0.85),
                _ => (0.54, 0.56, 0.59),
            };
            let image = gtk::DrawingArea::new();
            image.set_halign(gtk::Align::Center);
            image.set_valign(gtk::Align::Center);
            image.set_can_target(false);
            image.add_css_class("nav-icon");
            image.set_draw_func(move |area, cr, width, height| {
                let selected = area
                    .ancestor(gtk::Button::static_type())
                    .is_some_and(|b| b.has_css_class("selected"));
                let (r, g, b) = if selected { (1., 1., 1.) } else { accent };
                // The gear uses its whole view box. Keep its optical size within
                // the same footprint as the other navigation symbols.
                let slot = f64::from(width.min(height));
                let side = match kind {
                    CaptureIconKind::Gear => slot * 0.75,
                    _ => slot,
                };
                cr.translate(
                    (f64::from(width) - side) / 2.,
                    (f64::from(height) - side) / 2.,
                );
                draw_capture_icon(cr, kind, side, side, (r, g, b, 1.));
            });
            image.upcast()
        }
        ShellVariant::Capture => {
            let image = build_capture_icon(
                capture_icon_kind(item.icon_name),
                18,
                (1.0, 1.0, 1.0, if item.selected { 0.98 } else { 0.78 }),
            );
            image.add_css_class("baseline-nav-icon");
            image.upcast()
        }
    };
    if matches!(variant, ShellVariant::Runtime) {
        crate::desktop::landmark(&icon, &format!("nav-icon-{}", item.id));
    }
    content.append(&icon);

    let label = gtk::Label::builder()
        .label(item.label)
        .xalign(0.0)
        .hexpand(true)
        .width_request(if matches!(variant, ShellVariant::Capture) {
            -1
        } else {
            label_width
        })
        .max_width_chars(if matches!(variant, ShellVariant::Capture) {
            18
        } else {
            28
        })
        .wrap(wrap)
        .lines(2)
        .ellipsize(gtk::pango::EllipsizeMode::End)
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
        ShellVariant::Capture => -1,
    };

    let button = gtk::Button::builder()
        .tooltip_text(item.label)
        .child(&content)
        .width_request(button_width)
        .halign(gtk::Align::Fill)
        .hexpand(true)
        .css_classes(classes)
        .has_frame(false)
        .build();
    if matches!(variant, ShellVariant::Runtime) {
        button.update_property(&[gtk::accessible::Property::Label(item.label)]);
        let icon = icon.downgrade();
        button.connect_css_classes_notify(move |_| {
            if let Some(icon) = icon.upgrade() {
                icon.queue_draw();
            }
        });
    }
    button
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

/// Draw the settings glyph at the same logical size in the heading and category list.
pub fn settings_gear(size: i32, accent: bool) -> gtk::DrawingArea {
    let icon = gtk::DrawingArea::new();
    icon.set_halign(gtk::Align::Center);
    icon.set_valign(gtk::Align::Center);
    crate::theme::register_scaled_size(&icon, Some(size), Some(size));
    icon.set_draw_func(move |_, cr, width, height| {
        let color = if accent {
            (0.08, 0.51, 0.95, 1.)
        } else {
            (0.62, 0.65, 0.69, 1.)
        };
        draw_capture_icon(
            cr,
            CaptureIconKind::Gear,
            f64::from(width),
            f64::from(height),
            color,
        );
    });
    icon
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
    cr.translate((width - size) / 2., (height - size) / 2.);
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
            draw_round_rect(
                cr,
                size * 0.42,
                size * 0.12,
                size * 0.16,
                size * 0.12,
                size * 0.025,
            );
            let _ = cr.fill();
            draw_round_rect(
                cr,
                size * 0.36,
                size * 0.28,
                size * 0.28,
                size * 0.37,
                size * 0.055,
            );
            let _ = cr.fill();
            cr.set_line_width((size * 0.055).max(1.));
            cr.move_to(size * 0.5, size * 0.63);
            cr.line_to(size * 0.5, size * 0.85);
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
            cr.set_line_width((size * 0.0625).max(1.));
            cr.arc(
                size * 0.5,
                size * 0.5,
                size * 0.30,
                0.,
                std::f64::consts::TAU,
            );
            let _ = cr.stroke();
            cr.set_line_width((size * 0.045).max(0.8));
            for degrees in [170.0_f64, 220., 270., 320.] {
                let (y, x) = degrees.to_radians().sin_cos();
                cr.move_to(size * (0.5 + 0.19 * x), size * (0.5 + 0.19 * y));
                cr.line_to(size * (0.5 + 0.15 * x), size * (0.5 + 0.15 * y));
            }
            cr.move_to(size * 0.5, size * 0.54);
            cr.line_to(size * 0.65, size * 0.40);
            let _ = cr.stroke();
            cr.arc(
                size * 0.5,
                size * 0.54,
                size * 0.04,
                0.0,
                std::f64::consts::TAU,
            );
            let _ = cr.fill();
        }
        CaptureIconKind::Gear => {
            cr.set_line_width((size * 0.075).max(1.));
            for tooth in 0..8 {
                for (position, radius) in [
                    (-0.5, 0.31),
                    (-0.31, 0.31),
                    (-0.21, 0.42),
                    (0.21, 0.42),
                    (0.31, 0.31),
                ] {
                    let angle = (f64::from(tooth) + position) * std::f64::consts::TAU / 8.;
                    let (y, x) = angle.sin_cos();
                    let (x, y) = (size * (0.5 + x * radius), size * (0.5 + y * radius));
                    if tooth == 0 && position == -0.5 {
                        cr.move_to(x, y);
                    } else {
                        cr.line_to(x, y);
                    }
                }
            }
            cr.close_path();
            let _ = cr.stroke();
            cr.arc(
                size * 0.5,
                size * 0.5,
                size * 0.14,
                0.,
                std::f64::consts::TAU,
            );
            let _ = cr.stroke();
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

/// Keep the native title buttons at their desktop-selected edges. Fullscreen
/// is a separate window action from the window manager's maximize operation.
pub fn desktop_titlebar<W: IsA<gtk::ApplicationWindow>>(
    window: &W,
    page_headers: &impl IsA<gtk::Widget>,
) -> gtk::WindowHandle {
    let window = window.upcast_ref::<gtk::ApplicationWindow>();
    let bar = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    page_headers.set_hexpand(true);
    bar.append(page_headers);
    let full = gtk::Button::builder()
        .has_frame(false)
        .valign(gtk::Align::Center)
        .action_name("win.toggle-fullscreen")
        .build();
    full.add_css_class("window-fullscreen-control");
    let sync = |button: &gtk::Button, fullscreen: bool| {
        let (icon, title) = if fullscreen {
            (
                "view-restore-symbolic",
                utils::localized_text("退出全屏", "Leave fullscreen", "全画面表示を終了"),
            )
        } else {
            (
                "view-fullscreen-symbolic",
                utils::localized_text("进入全屏", "Enter fullscreen", "全画面表示"),
            )
        };
        button.set_icon_name(icon);
        button.set_tooltip_text(Some(title));
        button.update_property(&[gtk::accessible::Property::Label(title)]);
    };
    sync(&full, window.is_fullscreen());
    let button = full.downgrade();
    window.connect_fullscreened_notify(move |w| {
        if let Some(button) = button.upgrade() {
            sync(&button, w.is_fullscreen())
        }
    });
    let action = gtk::gio::SimpleAction::new("toggle-fullscreen", None);
    let weak = window.downgrade();
    action.connect_activate(move |_, _| {
        if let Some(w) = weak.upgrade() {
            if w.is_fullscreen() {
                w.unfullscreen()
            } else {
                w.fullscreen()
            }
        }
    });
    window.add_action(&action);
    if let Some(app) = window.application() {
        app.set_accels_for_action("win.toggle-fullscreen", &["F11"]);
    }
    bar.append(&full);
    bar.append(&gtk::WindowControls::new(gtk::PackType::End));
    let handle = gtk::WindowHandle::new();
    handle.set_child(Some(&bar));
    handle
}

/// The archived scenes use a blue Asia-Pacific globe. The live product uses
/// the application icon; both retain their own intrinsic size at every scale.
pub fn capture_brand_badge(size: i32) -> gtk::DrawingArea {
    use gtk::cairo::LinearGradient;
    let area = gtk::DrawingArea::new();
    area.set_content_width(size);
    area.set_content_height(size);
    area.set_halign(gtk::Align::Center);
    area.set_valign(gtk::Align::Center);
    area.set_draw_func(move |_, cr, w, h| {
        let side = f64::from(w.min(h));
        cr.translate((f64::from(w) - side) / 2., (f64::from(h) - side) / 2.);
        cr.scale(side, side);
        draw_round_rect(cr, 0.01, 0.01, 0.98, 0.98, 0.28);
        let material = LinearGradient::new(0., 0., 1., 1.);
        // Interpolate premultiplied stops: the translucent blue end contributes
        // much less color than the almost opaque white end of the glass.
        for step in 0..=8 {
            let t = f64::from(step) / 8.;
            let white = (1. - t) * 0.94;
            let blue = t * 0.26;
            let alpha = white + blue;
            material.add_color_stop_rgba(
                t,
                (white + 0.02 * blue) / alpha,
                (white + 0.43 * blue) / alpha,
                1.,
                alpha,
            );
        }
        if cr.set_source(&material).is_err() {
            return;
        }
        let _ = cr.fill_preserve();
        cr.set_source_rgba(0.03, 0.43, 1., 0.35);
        cr.set_line_width(1. / side);
        let _ = cr.stroke();
        cr.translate(0.29, 0.29);
        cr.scale(0.42, 0.42);
        cr.arc(0.5, 0.5, 0.49, 0., std::f64::consts::TAU);
        let water = LinearGradient::new(0., 0., 1., 1.);
        water.add_color_stop_rgb(0., 0.58, 0.43, 0.30);
        water.add_color_stop_rgb(0.52, 0.15, 0.48, 0.95);
        water.add_color_stop_rgb(1., 0.09, 0.68, 0.68);
        if cr.set_source(&water).is_err() {
            return;
        }
        let _ = cr.fill_preserve();
        cr.clip();
        cr.set_source_rgba(0.90, 0.96, 1., 0.97);
        // East Asia, the island arc, and Australia in the globe's local space.
        for land in [
            &[
                (0.09, 0.16),
                (0.36, 0.03),
                (0.60, 0.06),
                (0.58, 0.16),
                (0.70, 0.18),
                (0.65, 0.29),
                (0.54, 0.29),
                (0.53, 0.40),
                (0.45, 0.52),
                (0.37, 0.49),
                (0.36, 0.59),
                (0.29, 0.50),
                (0.28, 0.39),
                (0.21, 0.42),
                (0.16, 0.35),
                (0.08, 0.33),
            ][..],
            &[
                (0.72, 0.28),
                (0.75, 0.25),
                (0.73, 0.35),
                (0.65, 0.42),
                (0.66, 0.36),
            ][..],
            &[
                (0.38, 0.58),
                (0.51, 0.63),
                (0.57, 0.59),
                (0.62, 0.63),
                (0.58, 0.68),
                (0.44, 0.67),
            ][..],
            &[
                (0.57, 0.74),
                (0.69, 0.69),
                (0.74, 0.73),
                (0.81, 0.70),
                (0.87, 0.80),
                (0.82, 0.89),
                (0.72, 0.90),
                (0.65, 0.86),
                (0.54, 0.86),
            ][..],
        ] {
            cr.move_to(land[0].0, land[0].1);
            for &(x, y) in &land[1..] {
                cr.line_to(x, y);
            }
            cr.close_path();
            let _ = cr.fill();
        }
    });
    area
}

#[cfg(test)]
mod navigation_symbols_tests {
    use super::*;
    use gtk4::cairo::{Format, ImageSurface};

    #[test]
    fn navigation_symbols_remain_centered_in_rectangular_allocations() {
        fn raster(width: i32, height: i32) -> Vec<Vec<u8>> {
            let mut mask = ImageSurface::create(Format::A8, width, height).unwrap();
            let cr = Context::new(&mask).unwrap();
            draw_capture_icon(
                &cr,
                CaptureIconKind::Home,
                f64::from(width),
                f64::from(height),
                (1., 1., 1., 1.),
            );
            drop(cr);
            let stride = mask.stride() as usize;
            let data = mask.data().unwrap();
            data.chunks(stride)
                .map(|row| row[..width as usize].to_vec())
                .collect()
        }
        let square = raster(18, 18);
        assert!(square.iter().flatten().any(|&pixel| pixel != 0));
        for (width, height) in [(18, 36), (36, 18)] {
            let mut expected = vec![vec![0; width]; height];
            let left = (width - 18) / 2;
            for (y, row) in square.iter().enumerate() {
                expected[(height - 18) / 2 + y][left..left + 18].copy_from_slice(row);
            }
            assert_eq!(raster(width as i32, height as i32), expected);
        }
    }

    #[test]
    fn cable_and_dial_keep_their_shapes_across_navigation_sizes() {
        for side in [16, 28, 44] {
            for (symbol, landmarks) in [
                (
                    "cable.connector",
                    &[(0.5, 0.16), (0.5, 0.45), (0.5, 0.84)][..],
                ),
                ("speedometer", &[(0.5, 0.20), (0.5, 0.80), (0.8, 0.50)][..]),
            ] {
                let mut mask = ImageSurface::create(Format::A8, side, side).unwrap();
                let cr = Context::new(&mask).unwrap();
                let size = f64::from(side);
                draw_capture_icon(&cr, capture_icon_kind(symbol), size, size, (1., 1., 1., 1.));
                drop(cr);
                let stride = mask.stride() as usize;
                let data = mask.data().unwrap();
                for &(x, y) in landmarks {
                    let coverage = data[(size * y) as usize * stride + (size * x) as usize];
                    assert!(
                        coverage > 40,
                        "{symbol} at {side}px lost its contour at ({x}, {y})"
                    );
                }
            }
        }
    }
}
