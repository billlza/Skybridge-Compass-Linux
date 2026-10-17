//! UI Utilities

use std::env;

use gtk4::{self};
use libadwaita as adw;

use crate::settings::AppearanceMode;

/// Select account and brand strings using the desktop's language preference order.
pub fn localized_text<'a>(zh: &'a str, en: &'a str, ja: &'a str) -> &'a str {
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
        "usb-symbolic" => &["drive-harddisk-symbolic", "folder-symbolic"],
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
            image.set_pixel_size(pixel_size);
            image
        }
        Err(_) => {
            let image = image_from_icon_name("com.skybridge.compass.ubuntu");
            image.set_pixel_size(pixel_size);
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

/// The application stylesheet, in 1280x720 reference-space lengths.
///
/// [`crate::theme`] rewrites its `px` lengths for the current window size; the
/// sheet itself is never edited at runtime.
pub const STYLE_CSS: &str = include_str!("style.css");

/// Font families preferred ahead of the desktop font, in order.
///
/// These are the macOS text faces. When none of them is installed the chain
/// falls through to the user's own desktop font rather than to an arbitrary
/// generic family, so the app never overrides a deliberate font choice.
const PREFERRED_FONT_FAMILIES: &[&str] = &[
    "SF Pro Text",
    ".SF NS Text",
    ".SF NS",
    "Helvetica Neue",
    "Inter",
];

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

/// Builds the runtime font-family chain.
///
/// `SKYBRIDGE_UI_FONT_FAMILY` replaces the chain outright, which is the escape
/// hatch for a user who wants one specific face and nothing else.
fn font_family_chain() -> String {
    if let Ok(override_chain) = env::var("SKYBRIDGE_UI_FONT_FAMILY") {
        let override_chain = override_chain.trim();
        if !override_chain.is_empty() {
            return override_chain.to_string();
        }
    }

    let mut families: Vec<String> = PREFERRED_FONT_FAMILIES
        .iter()
        .map(|family| format!("\"{family}\""))
        .collect();

    if let Some(settings) = gtk4::Settings::default()
        && let Some(description) = settings.gtk_font_name()
        && let Some(family) = font_family_from_description(&description)
    {
        let quoted = format!("\"{family}\"");
        if !families.contains(&quoted) {
            families.push(quoted);
        }
    }

    families.push("\"Cantarell\"".to_string());
    families.push("sans-serif".to_string());
    families.join(", ")
}

/// Stylesheet fragment applying the runtime font chain to the runtime shell.
///
/// Capture fixtures keep their own fixed chain so the screenshot parity gate is
/// unaffected by whatever font the host happens to have installed.
fn font_family_css() -> String {
    let chain = font_family_chain();
    format!(
        ".main-window,\n\
         .main-window label,\n\
         .main-window button,\n\
         .main-window entry,\n\
         .main-window text,\n\
         .main-window box {{\n    font-family: {chain};\n}}\n"
    )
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
    font_provider.load_from_string(&font_family_css());
    gtk4::style_context_add_provider_for_display(
        &display,
        &font_provider,
        gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION + 2,
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::font_family_from_description;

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
