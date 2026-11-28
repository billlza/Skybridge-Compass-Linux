use gtk4::prelude::*;
use gtk4::{self as gtk};

use crate::components::ShellVariant;
use crate::utils;

pub struct GlassPanelParts {
    pub widget: gtk::Box,
    pub content: gtk::Box,
    pub summary_label: gtk::Label,
}

pub struct PromptCardParts {
    pub widget: gtk::Box,
    pub title_label: gtk::Label,
    pub body_label: gtk::Label,
    pub actions_box: gtk::Box,
}

pub struct EmptyStateParts {
    pub widget: gtk::Box,
    pub title_label: gtk::Label,
    pub subtitle_label: gtk::Label,
}

pub fn build_glass_panel(
    variant: ShellVariant,
    title: &str,
    summary: Option<&str>,
    extra_classes: &[&str],
) -> GlassPanelParts {
    let root = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(if matches!(variant, ShellVariant::Runtime) {
            12
        } else {
            14
        })
        .build();

    root.add_css_class(match variant {
        ShellVariant::Runtime => "panel",
        ShellVariant::Capture => "baseline-glass-panel",
    });
    if matches!(variant, ShellVariant::Runtime) {
        root.add_css_class("surface-panel");
    }
    for class_name in extra_classes {
        root.add_css_class(class_name);
    }

    let header = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(8)
        .build();
    header.add_css_class(match variant {
        ShellVariant::Runtime => "panel-header",
        ShellVariant::Capture => "baseline-panel-header",
    });
    let title_label = gtk::Label::builder()
        .label(crate::utils::text(title))
        .xalign(0.0)
        .hexpand(true)
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "panel-title".to_string(),
            ShellVariant::Capture => "baseline-panel-title".to_string(),
        }])
        .build();
    header.append(&title_label);

    let summary_label = gtk::Label::builder()
        .label(summary.unwrap_or(""))
        .ellipsize(gtk::pango::EllipsizeMode::End)
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "page-status".to_string(),
            ShellVariant::Capture => "baseline-panel-trailing".to_string(),
        }])
        .visible(summary.is_some())
        .build();
    if matches!(variant, ShellVariant::Capture) {
        summary_label.set_single_line_mode(true);
    }
    if matches!(variant, ShellVariant::Runtime) {
        summary_label.add_css_class("caption");
    }
    header.append(&summary_label);
    root.append(&header);

    let content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(12)
        .build();
    content.add_css_class(match variant {
        ShellVariant::Runtime => "panel-body",
        ShellVariant::Capture => "baseline-panel-body",
    });
    root.append(&content);

    GlassPanelParts {
        widget: root,
        content,
        summary_label,
    }
}

pub fn build_prompt_card(variant: ShellVariant, title: &str, body: &str) -> PromptCardParts {
    let root = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(14)
        .width_request(420)
        .halign(gtk::Align::Center)
        .valign(gtk::Align::Center)
        .build();
    root.add_css_class(match variant {
        ShellVariant::Runtime => "prompt-card",
        ShellVariant::Capture => "baseline-prompt-card",
    });

    let title_label = gtk::Label::builder()
        .label(crate::utils::text(title))
        .xalign(0.0)
        .wrap(true)
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "prompt-title".to_string(),
            ShellVariant::Capture => "baseline-prompt-title".to_string(),
        }])
        .build();
    root.append(&title_label);

    let body_label = gtk::Label::builder()
        .label(body)
        .xalign(0.0)
        .wrap(true)
        .wrap_mode(gtk::pango::WrapMode::WordChar)
        .max_width_chars(42)
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "prompt-body".to_string(),
            ShellVariant::Capture => "baseline-prompt-body".to_string(),
        }])
        .build();
    root.append(&body_label);

    let actions_box = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(10)
        .halign(gtk::Align::End)
        .build();
    root.append(&actions_box);

    PromptCardParts {
        widget: root,
        title_label,
        body_label,
        actions_box,
    }
}

pub fn build_modal_scrim(variant: ShellVariant) -> gtk::Box {
    let scrim = gtk::Box::builder()
        .hexpand(true)
        .vexpand(true)
        .halign(gtk::Align::Fill)
        .valign(gtk::Align::Fill)
        .build();
    scrim.add_css_class(match variant {
        ShellVariant::Runtime => "prompt-scrim",
        ShellVariant::Capture => "baseline-prompt-scrim",
    });
    scrim
}

pub fn build_empty_state(
    variant: ShellVariant,
    icon_name: &str,
    title: &str,
    subtitle: &str,
) -> EmptyStateParts {
    let root = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(14)
        .halign(gtk::Align::Center)
        .valign(gtk::Align::Center)
        .build();
    root.add_css_class(match variant {
        ShellVariant::Runtime => "empty-state",
        ShellVariant::Capture => "baseline-empty-placeholder",
    });

    let icon = utils::image_from_icon_name(icon_name);
    crate::theme::set_icon_size(&icon, 40);
    icon.add_css_class(match variant {
        ShellVariant::Runtime => "empty-state-icon",
        ShellVariant::Capture => "baseline-empty-icon",
    });
    root.append(&icon);

    let title_label = gtk::Label::builder()
        .label(crate::utils::text(title))
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "empty-state-title".to_string(),
            ShellVariant::Capture => "baseline-empty-title".to_string(),
        }])
        .build();
    root.append(&title_label);

    let subtitle_label = gtk::Label::builder()
        .label(subtitle)
        .wrap(true)
        .max_width_chars(42)
        .justify(gtk::Justification::Center)
        .css_classes(vec![match variant {
            ShellVariant::Runtime => "empty-state-subtitle".to_string(),
            ShellVariant::Capture => "baseline-empty-subtitle".to_string(),
        }])
        .build();
    root.append(&subtitle_label);

    EmptyStateParts {
        widget: root,
        title_label,
        subtitle_label,
    }
}
