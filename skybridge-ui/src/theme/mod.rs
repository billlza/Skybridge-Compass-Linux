//! Proportional UI scaling.
//!
//! The macOS app is laid out against a 1280x720 reference frame. Every metric in
//! this port — shell margins, sidebar width, top-bar height, panel radii, row
//! paddings — is expressed in that reference space and multiplied by one scale
//! factor derived from the current window size, so the whole shell grows and
//! shrinks in proportion instead of leaving a fixed-size layout stranded inside
//! a large window.
//!
//! Two things are deliberately excluded from scaling:
//!
//! - **Typography.** Font family stays a preference chain and font size stays
//!   relative, so the desktop font and the accessibility text-scaling factor
//!   keep working. Geometry scales; text does not get overridden.
//! - **Baseline capture fixtures.** Selectors under `.baseline-` back the
//!   fixed-size screenshot parity gate, which is only meaningful at 1:1.
//!
//! Scaling is applied in two places that must agree: [`px`] for Rust-side widget
//! metrics, and [`scale_css_lengths`] for the stylesheet.

use std::cell::RefCell;
use std::sync::atomic::{AtomicU32, Ordering};

use gtk4::prelude::*;
use gtk4::{self as gtk};

/// Reference frame width the macOS layout is designed against.
///
/// Matches `.frame(minWidth: 1280, minHeight: 720)` on the macOS main window.
pub const REFERENCE_WIDTH: i32 = 1280;

/// Reference frame height the macOS layout is designed against.
pub const REFERENCE_HEIGHT: i32 = 720;

/// Smallest scale factor, so a small display stays usable rather than unreadable.
pub const MIN_SCALE: f64 = 0.75;

/// Largest scale factor, so a very wide window does not become cartoonish.
pub const MAX_SCALE: f64 = 2.0;

/// Scale changes below this threshold do not trigger a stylesheet reload.
///
/// A drag-resize emits a continuous stream of sizes; rebuilding the provider on
/// every pixel would dominate the frame budget for no visible benefit.
const RELOAD_EPSILON: f64 = 0.02;

/// Lengths at or above this value are treated as "effectively infinite" and are
/// left alone, which keeps pill radii such as `999px` from being rescaled.
const UNSCALED_LENGTH_FLOOR: f64 = 500.0;

/// Current scale in per-mille, so the value is cheap to compare and store.
static SCALE_PER_MILLE: AtomicU32 = AtomicU32::new(1_000);

thread_local! {
    /// Provider holding the scaled stylesheet for the active display.
    static SCALED_PROVIDER: RefCell<Option<gtk::CssProvider>> = const { RefCell::new(None) };
    /// Scale the provider was last built at.
    static LOADED_SCALE: RefCell<f64> = const { RefCell::new(f64::NAN) };
    /// Widgets whose size request is expressed in reference-space pixels.
    static SCALED_WIDGETS: RefCell<Vec<ScaledWidget>> = const { RefCell::new(Vec::new()) };
}

/// A widget whose size request must follow the scale factor.
///
/// The reference is held weakly: registering a widget must never keep it alive,
/// and a page that has been torn down should simply drop out of the list.
struct ScaledWidget {
    widget: gtk::glib::WeakRef<gtk::Widget>,
    reference_width: Option<i32>,
    reference_height: Option<i32>,
}

impl ScaledWidget {
    /// Applies the current scale, returning false once the widget is gone.
    fn apply(&self) -> bool {
        let Some(widget) = self.widget.upgrade() else {
            return false;
        };
        widget.set_size_request(
            self.reference_width.map_or(-1, px),
            self.reference_height.map_or(-1, px),
        );
        true
    }
}

/// Registers a widget whose size request is in reference-space pixels.
///
/// The request is applied immediately and re-applied on every scale change, so
/// a shell built at one window size stays proportional after a resize. Widgets
/// that are dropped fall out of the registry on the next pass.
pub fn register_scaled_size<W: IsA<gtk::Widget>>(
    widget: &W,
    reference_width: Option<i32>,
    reference_height: Option<i32>,
) {
    let entry = ScaledWidget {
        widget: {
            let reference = gtk::glib::WeakRef::new();
            reference.set(Some(widget.as_ref()));
            reference
        },
        reference_width,
        reference_height,
    };
    entry.apply();
    SCALED_WIDGETS.with(|widgets| widgets.borrow_mut().push(entry));
}

/// Re-applies every registered size request at the current scale.
pub fn reapply_scaled_sizes() {
    SCALED_WIDGETS.with(|widgets| {
        widgets.borrow_mut().retain(ScaledWidget::apply);
    });
}

/// Number of live widgets tracking the scale factor.
pub fn scaled_widget_count() -> usize {
    SCALED_WIDGETS.with(|widgets| widgets.borrow().len())
}

/// Returns the scale factor for a window of the given size.
///
/// The smaller of the two axis ratios wins, so scaling up never forces content
/// off the bottom of a wide-but-short window.
pub fn factor_for(width: i32, height: i32) -> f64 {
    if width <= 0 || height <= 0 {
        return 1.0;
    }
    let horizontal = f64::from(width) / f64::from(REFERENCE_WIDTH);
    let vertical = f64::from(height) / f64::from(REFERENCE_HEIGHT);
    horizontal.min(vertical).clamp(MIN_SCALE, MAX_SCALE)
}

/// Current scale factor.
pub fn current() -> f64 {
    f64::from(SCALE_PER_MILLE.load(Ordering::Relaxed)) / 1_000.0
}

/// Sets the current scale factor, clamped to the supported range.
///
/// Returns true when the change is large enough to be worth restyling.
pub fn set_current(scale: f64) -> bool {
    let clamped = if scale.is_finite() {
        scale.clamp(MIN_SCALE, MAX_SCALE)
    } else {
        1.0
    };
    let previous = current();
    SCALE_PER_MILLE.store((clamped * 1_000.0).round() as u32, Ordering::Relaxed);
    (clamped - previous).abs() >= RELOAD_EPSILON
}

/// Scales one reference-space length to device-independent pixels.
///
/// A positive input never scales to zero: a one-pixel hairline stays visible at
/// every supported factor.
pub fn px(reference: i32) -> i32 {
    if reference == 0 {
        return 0;
    }
    let scaled = (f64::from(reference) * current()).round() as i32;
    if reference > 0 {
        scaled.max(1)
    } else {
        scaled.min(-1)
    }
}

/// Recovers the reference-space length behind an already-scaled value.
///
/// Used when a builder receives a scaled metric but needs to register the
/// reference behind it so later scale changes stay proportional. Rounding makes
/// this approximate by at most one reference pixel, which is below the
/// resolution of any metric in the shell.
pub fn unscale(scaled: i32) -> i32 {
    if scaled == 0 {
        return 0;
    }
    let reference = (f64::from(scaled) / current()).round() as i32;
    if scaled > 0 {
        reference.max(1)
    } else {
        reference.min(-1)
    }
}

/// Scales a reference-space length, preserving a caller-supplied minimum.
pub fn px_at_least(reference: i32, minimum: i32) -> i32 {
    px(reference).max(minimum)
}

/// Rewrites every absolute `px` length in a GTK stylesheet by `scale`.
///
/// Declarations inside `.baseline-` rules are left untouched so the fixed-size
/// screenshot parity fixtures keep rendering at 1:1. Colours, `em` sizes,
/// percentages, and `@define-color` definitions are never numbers followed by
/// `px`, so they are structurally out of reach of this pass.
pub fn scale_css_lengths(css: &str, scale: f64) -> String {
    if !scale.is_finite() || (scale - 1.0).abs() < f64::EPSILON {
        return css.to_string();
    }

    let mut out = String::with_capacity(css.len() + css.len() / 8);
    let mut rest = css;

    loop {
        let Some(open) = rest.find('{') else {
            out.push_str(rest);
            break;
        };
        let selector = &rest[..open];
        out.push_str(selector);
        out.push('{');

        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find('}') else {
            // An unterminated block cannot be reasoned about; emit it verbatim
            // rather than guessing where it was meant to end.
            out.push_str(after_open);
            break;
        };

        let body = &after_open[..close];
        if selector.contains("baseline") {
            out.push_str(body);
        } else {
            out.push_str(&scale_declaration_block(body, scale));
        }
        out.push('}');
        rest = &after_open[close + 1..];
    }
    out
}

/// Scales every `<number>px` token inside one declaration block.
fn scale_declaration_block(body: &str, scale: f64) -> String {
    let bytes = body.as_bytes();
    let mut out = String::with_capacity(body.len() + body.len() / 8);
    let mut index = 0;

    while index < bytes.len() {
        let byte = bytes[index];
        if !byte.is_ascii_digit() {
            out.push(byte as char);
            index += 1;
            continue;
        }
        // A digit that continues an identifier or a hex colour is not a length.
        let attached_to_word = index > 0 && {
            let previous = bytes[index - 1];
            previous.is_ascii_alphabetic() || previous == b'#' || previous == b'_'
        };

        let start = index;
        while index < bytes.len() && (bytes[index].is_ascii_digit() || bytes[index] == b'.') {
            index += 1;
        }
        let number = &body[start..index];
        let suffix = &body[index..];
        let is_px = suffix.starts_with("px")
            && !suffix[2..]
                .chars()
                .next()
                .is_some_and(|next| next.is_ascii_alphanumeric() || next == '-' || next == '_');

        match (attached_to_word, is_px, number.parse::<f64>()) {
            (false, true, Ok(value)) => {
                out.push_str(&format_length(value, scale));
                out.push_str("px");
                index += 2;
            }
            _ => out.push_str(number),
        }
    }
    out
}

/// Scales one length value, keeping hairlines visible and pill radii intact.
fn format_length(value: f64, scale: f64) -> String {
    if value >= UNSCALED_LENGTH_FLOOR || value == 0.0 {
        return trim_number(value);
    }
    let scaled = (value * scale).round().max(1.0);
    trim_number(scaled)
}

fn trim_number(value: f64) -> String {
    if (value - value.round()).abs() < f64::EPSILON {
        format!("{}", value.round() as i64)
    } else {
        format!("{value}")
    }
}

/// Installs, or reloads, the scaled stylesheet for the default display.
///
/// The scaled sheet is registered above the application sheet so its rewritten
/// lengths win, while colours and materials keep coming from the base sheet.
pub fn reload_scaled_css(base_css: &str) -> Result<(), &'static str> {
    let scale = current();
    let already_loaded = LOADED_SCALE.with(|loaded| {
        let loaded = *loaded.borrow();
        loaded.is_finite() && (loaded - scale).abs() < f64::EPSILON
    });
    if already_loaded {
        return Ok(());
    }

    let display = gtk::gdk::Display::default().ok_or("no active GDK display")?;
    let css = scale_css_lengths(base_css, scale);

    SCALED_PROVIDER.with(|slot| {
        let mut slot = slot.borrow_mut();
        let provider = slot.get_or_insert_with(|| {
            let provider = gtk::CssProvider::new();
            gtk::style_context_add_provider_for_display(
                &display,
                &provider,
                gtk::STYLE_PROVIDER_PRIORITY_APPLICATION + 1,
            );
            provider
        });
        provider.load_from_string(&css);
    });
    LOADED_SCALE.with(|loaded| *loaded.borrow_mut() = scale);
    Ok(())
}

/// Tracks a window's size and keeps the scale factor and stylesheet in step.
///
/// A resize that leaves the scale factor within the update threshold does not
/// rebuild the stylesheet or reapply widget sizes.
pub fn track_window<W: IsA<gtk::Window>>(window: &W, base_css: &'static str) {
    let apply = {
        let window = window.clone().upcast::<gtk::Window>();
        move || {
            let width = window.width().max(window.default_width());
            let height = window.height().max(window.default_height());
            if set_current(factor_for(width, height)) {
                let _ = reload_scaled_css(base_css);
                reapply_scaled_sizes();
            }
        }
    };

    let window_ref = window.clone().upcast::<gtk::Window>();
    let on_width = apply.clone();
    window_ref.connect_default_width_notify(move |_| on_width());
    let on_height = apply.clone();
    window_ref.connect_default_height_notify(move |_| on_height());

    // The first allocation is what actually establishes the runtime size, so the
    // initial factor is applied once the window is mapped rather than at build
    // time when the size is still the requested default.
    let on_map = apply.clone();
    window_ref.connect_map(move |_| on_map());

    apply();
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_SCALE, MIN_SCALE, REFERENCE_HEIGHT, REFERENCE_WIDTH, factor_for, px, scale_css_lengths,
        set_current,
    };

    #[test]
    fn the_reference_frame_scales_to_one() {
        assert!((factor_for(REFERENCE_WIDTH, REFERENCE_HEIGHT) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn the_limiting_axis_wins() {
        // Wide but short: height must hold the layout back.
        let factor = factor_for(REFERENCE_WIDTH * 2, REFERENCE_HEIGHT);
        assert!((factor - 1.0).abs() < 1e-9);
        // Tall but narrow: width must hold it back.
        let factor = factor_for(REFERENCE_WIDTH, REFERENCE_HEIGHT * 2);
        assert!((factor - 1.0).abs() < 1e-9);
    }

    #[test]
    fn the_factor_is_clamped_at_both_ends() {
        assert!((factor_for(100, 100) - MIN_SCALE).abs() < 1e-9);
        assert!((factor_for(100_000, 100_000) - MAX_SCALE).abs() < 1e-9);
        assert!((factor_for(0, 0) - 1.0).abs() < 1e-9);
        assert!((factor_for(-5, -5) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn lengths_scale_and_hairlines_survive() {
        set_current(1.5);
        assert_eq!(px(0), 0);
        assert_eq!(px(24), 36);
        assert_eq!(px(-4), -6);

        set_current(MIN_SCALE);
        // 1 * 0.75 rounds to 1, and must never round to 0.
        assert_eq!(px(1), 1);
        assert_eq!(px(-1), -1);
        set_current(1.0);
    }

    #[test]
    fn unscale_recovers_the_reference_length() {
        for factor in [MIN_SCALE, 1.0, 1.25, 1.5, MAX_SCALE] {
            set_current(factor);
            for reference in [1, 4, 16, 26, 56, 246] {
                let recovered = super::unscale(px(reference));
                assert!(
                    (recovered - reference).abs() <= 1,
                    "factor {factor}: {reference} -> {} -> {recovered}",
                    px(reference)
                );
            }
        }
        set_current(1.0);
        assert_eq!(super::unscale(0), 0);
    }

    #[test]
    fn css_lengths_scale_but_colours_do_not() {
        let css = ".panel { padding: 12px; border-radius: 20px; color: rgba(255, 0, 0, 0.5); background: #1a2b3c; }";
        let scaled = scale_css_lengths(css, 2.0);

        assert!(scaled.contains("padding: 24px"), "{scaled}");
        assert!(scaled.contains("border-radius: 40px"), "{scaled}");
        assert!(scaled.contains("rgba(255, 0, 0, 0.5)"), "{scaled}");
        assert!(scaled.contains("#1a2b3c"), "{scaled}");
    }

    #[test]
    fn relative_units_are_left_alone() {
        let css = ".title { font-size: 1.06em; letter-spacing: 0.015em; width: 100%; }";
        assert_eq!(scale_css_lengths(css, 2.0), css);
    }

    #[test]
    fn pill_radii_and_zero_are_not_rescaled() {
        let css = ".chip { border-radius: 999px; margin: 0px; }";
        let scaled = scale_css_lengths(css, 2.0);
        assert!(scaled.contains("border-radius: 999px"), "{scaled}");
        assert!(scaled.contains("margin: 0px"), "{scaled}");
    }

    #[test]
    fn negative_lengths_keep_their_sign() {
        let scaled = scale_css_lengths(".row { margin-top: -4px; }", 2.0);
        assert!(scaled.contains("margin-top: -8px"), "{scaled}");
    }

    #[test]
    fn hairlines_never_disappear_at_the_minimum_factor() {
        let scaled = scale_css_lengths(".panel { border: 1px solid red; }", MIN_SCALE);
        assert!(scaled.contains("border: 1px solid red"), "{scaled}");
    }

    #[test]
    fn baseline_capture_rules_are_never_scaled() {
        let css = concat!(
            ".panel { padding: 12px; }\n",
            ".baseline-login-title { font-size: 32px; padding: 22px; }\n",
            ".baseline-capture-root label { font-size: 14px; }\n",
            ".row { padding: 8px; }\n",
        );
        let scaled = scale_css_lengths(css, 2.0);

        assert!(scaled.contains(".panel { padding: 24px; }"), "{scaled}");
        assert!(scaled.contains(".row { padding: 16px; }"), "{scaled}");
        assert!(
            scaled.contains(".baseline-login-title { font-size: 32px; padding: 22px; }"),
            "{scaled}"
        );
        assert!(
            scaled.contains(".baseline-capture-root label { font-size: 14px; }"),
            "{scaled}"
        );
    }

    #[test]
    fn define_color_declarations_survive_the_rewrite() {
        let css = concat!(
            "@define-color sb-surface alpha(@window_bg_color, 0.96);\n",
            ".panel { padding: 12px; }\n",
        );
        let scaled = scale_css_lengths(css, 1.5);
        assert!(
            scaled.contains("@define-color sb-surface alpha(@window_bg_color, 0.96);"),
            "{scaled}"
        );
        assert!(scaled.contains("padding: 18px"), "{scaled}");
    }

    #[test]
    fn identity_scale_returns_the_sheet_unchanged() {
        let css = include_str!("../utils/style.css");
        assert_eq!(scale_css_lengths(css, 1.0), css);
    }

    #[test]
    fn the_real_stylesheet_survives_a_round_trip() {
        let css = include_str!("../utils/style.css");
        let scaled = scale_css_lengths(css, 1.25);

        // Structure must be preserved exactly: same brace counts, same rule count.
        assert_eq!(
            css.matches('{').count(),
            scaled.matches('{').count(),
            "open brace count changed"
        );
        assert_eq!(
            css.matches('}').count(),
            scaled.matches('}').count(),
            "close brace count changed"
        );
        assert_eq!(
            css.matches("@define-color").count(),
            scaled.matches("@define-color").count()
        );
        // The capture fixtures must come through byte-identical.
        assert!(scaled.contains("font-size: 32px"), "capture title rescaled");
        // And a scaled rule must actually have changed.
        assert!(scaled.contains("border-radius: 20px") || scaled.contains("border-radius: 25px"));
        assert_ne!(css, scaled, "nothing was scaled at all");
    }
}
