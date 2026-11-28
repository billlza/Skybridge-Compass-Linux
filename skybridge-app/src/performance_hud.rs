//! Main-window HUD. Work stops on unmap and the layer never consumes pointer or key input.
use crate::RuntimeSettings;
use gtk4::{self as gtk, glib, prelude::*};
use skybridge_ui::{HudCorner, utils::localized_text as tr};

fn rss_mib(status: &str) -> Option<f64> {
    let line = status.lines().find_map(|s| s.strip_prefix("VmRSS:"))?;
    let mut pieces = line.split_whitespace();
    let kib = pieces.next()?.parse::<u64>().ok()?;
    (pieces.next() == Some("kB") && pieces.next().is_none()).then_some(kib as f64 / 1024.)
}
pub(super) fn install(overlay: &gtk::Overlay, settings: &RuntimeSettings) {
    let panel = gtk::Label::new(None);
    panel.add_css_class("performance-hud");
    panel.set_can_target(false);
    panel.set_focusable(false);
    panel.set_visible(false);
    overlay.add_overlay(&panel);
    let panel = panel.downgrade();
    let overlay = overlay.downgrade();
    let settings = settings.clone();
    glib::timeout_add_seconds_local(1, move || {
        let (Some(panel), Some(overlay)) = (panel.upgrade(), overlay.upgrade()) else {
            return glib::ControlFlow::Break;
        };
        if !overlay.is_mapped() {
            return glib::ControlFlow::Continue;
        }
        let Ok(current) = settings.require_current() else {
            panel.set_visible(false);
            return glib::ControlFlow::Continue;
        };
        let pref = &current.developer;
        if !pref.live_metrics || !pref.show_hud || !(pref.hud_fps || pref.hud_memory) {
            panel.set_visible(false);
            return glib::ControlFlow::Continue;
        }
        let (horizontal, vertical) = match pref.hud_corner {
            HudCorner::TopLeft => (gtk::Align::Start, gtk::Align::Start),
            HudCorner::TopRight => (gtk::Align::End, gtk::Align::Start),
            HudCorner::BottomLeft => (gtk::Align::Start, gtk::Align::End),
            HudCorner::BottomRight => (gtk::Align::End, gtk::Align::End),
        };
        panel.set_halign(horizontal);
        panel.set_valign(vertical);
        let mut values = Vec::new();
        if pref.hud_fps {
            let clock = overlay.frame_clock();
            let fps = clock
                .filter(|c| glib::monotonic_time().saturating_sub(c.frame_time()) < 2_000_000)
                .map(|c| c.fps())
                .filter(|n| n.is_finite() && *n > 0.);
            values.push(fps.map_or_else(
                || tr("帧率 · 空闲", "FPS · idle", "FPS · アイドル").to_owned(),
                |v| format!("{v:.0} FPS"),
            ));
        }
        if pref.hud_memory {
            let rss = std::fs::read_to_string("/proc/self/status")
                .ok()
                .and_then(|s| rss_mib(&s));
            values.push(rss.map_or_else(
                || tr("内存 · 未提供", "Memory · unavailable", "メモリ · 未取得").to_owned(),
                |v| format!("{v:.1} MiB"),
            ));
        }
        let label = values.join("   ");
        if panel.text() != label {
            panel.set_text(&label);
        }
        panel.set_visible(true);
        glib::ControlFlow::Continue
    });
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resident_memory_is_read_in_kernel_units() {
        assert_eq!(rss_mib("State: S\nVmRSS:\t1536 kB\n"), Some(1.5));
        assert_eq!(rss_mib("VmSize: 1024 kB"), None);
        assert_eq!(rss_mib("VmRSS: 3 MB"), None);
    }
}
