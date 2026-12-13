use super::Mode;
use crate::desktop_pointer::{PointerSettings, PointerState, notches};
use glib::translate::IntoGlib;
use gtk4::{self as gtk, gdk, glib, prelude::*};
use skybridge_desktop_remote::{Control, Display, Input, PictureStats};
use skybridge_ui::utils::localized_text as tr;
use std::{
    cell::{Cell, RefCell},
    collections::BTreeSet,
    rc::Rc,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::watch;

pub(super) struct Viewer {
    pub window: gtk::Window,
    pub status: gtk::Label,
    pub stop: watch::Sender<bool>,
    control: RefCell<Option<Control>>,
    mode: Mode,
    screen: gtk::Picture,
    terminal: gtk::TextView,
    frame_size: Cell<(u32, u32)>,
    sample: Cell<Option<(Instant, PictureStats)>>,
    statistics: gtk::ToggleButton,
    readout: gtk::Label,
    sampler: Cell<Option<glib::SourceId>>,
    keys: RefCell<BTreeSet<u32>>,
    mouse: Cell<(u16, u16, u8)>,
    pointer: RefCell<PointerState>,
    settings: super::PointerReader,
    application_cursor: Cell<bool>,
    failure: RefCell<Option<String>>,
}
impl Viewer {
    pub fn new(
        parent: &libadwaita::ApplicationWindow,
        title: &str,
        mode: Mode,
        settings: super::PointerReader,
    ) -> Rc<Self> {
        let window = gtk::Window::builder()
            .title(title)
            .transient_for(parent)
            .destroy_with_parent(true)
            .default_width(if mode == Mode::Rdp { 520 } else { 960 })
            .default_height(if mode == Mode::Rdp { 126 } else { 640 })
            .build();
        let panel = gtk::Box::new(gtk::Orientation::Vertical, 0);
        let bar = gtk::HeaderBar::new();
        let end = gtk::Button::with_label(tr("断开", "Disconnect", "切断"));
        end.set_widget_name("advanced-disconnect");
        let expand = gtk::Button::from_icon_name("view-fullscreen-symbolic");
        expand.set_tooltip_text(Some(tr("切换全屏", "Toggle full screen", "全画面切替")));
        expand.set_visible(mode != Mode::Rdp);
        bar.pack_start(&expand);
        let video = matches!(mode, Mode::Vnc | Mode::Camera);
        let statistics = gtk::ToggleButton::with_label(tr("性能", "Stats", "統計"));
        statistics.set_visible(video);
        statistics.set_sensitive(false);
        statistics.set_focus_on_click(false);
        statistics.set_widget_name("advanced-stats");
        statistics.set_tooltip_text(Some(tr(
            "显示画面性能",
            "Show picture statistics",
            "映像の統計を表示",
        )));
        bar.pack_start(&statistics);
        bar.pack_end(&end);
        window.set_titlebar(Some(&bar));
        let status = gtk::Label::builder()
            .xalign(0.0)
            .wrap(true)
            .margin_top(10)
            .margin_bottom(10)
            .margin_start(16)
            .margin_end(16)
            .label(tr("正在连接…", "Connecting…", "接続中…"))
            .build();
        let screen = gtk::Picture::builder()
            .content_fit(gtk::ContentFit::Contain)
            .can_shrink(true)
            .focusable(mode == Mode::Vnc)
            .hexpand(true)
            .vexpand(true)
            .visible(matches!(mode, Mode::Vnc | Mode::Camera))
            .build();
        screen.set_widget_name("advanced-picture");
        let terminal = gtk::TextView::builder()
            .monospace(true)
            .editable(false)
            .cursor_visible(true)
            .top_margin(10)
            .bottom_margin(10)
            .left_margin(14)
            .right_margin(14)
            .wrap_mode(gtk::WrapMode::None)
            .hexpand(true)
            .vexpand(true)
            .visible(mode == Mode::Ssh)
            .build();
        terminal.set_widget_name("advanced-terminal");
        panel.append(&status);
        let overlay = gtk::Overlay::new();
        overlay.set_visible(video);
        overlay.set_child(Some(&screen));
        let readout = gtk::Label::builder()
            .halign(gtk::Align::End)
            .valign(gtk::Align::Start)
            .margin_top(12)
            .margin_end(12)
            .xalign(0.0)
            .wrap(true)
            .visible(false)
            .can_target(false)
            .build();
        readout.set_widget_name("advanced-stats-readout");
        readout.add_css_class("remote-picture-stats");
        overlay.add_overlay(&readout);
        panel.append(&overlay);
        panel.append(&terminal);
        window.set_child(Some(&panel));
        let (stop, _) = watch::channel(false);
        let viewer = Rc::new(Self {
            window,
            status,
            mode,
            screen,
            terminal,
            stop,
            control: RefCell::default(),
            frame_size: Cell::default(),
            sample: Cell::default(),
            statistics,
            readout,
            sampler: Cell::default(),
            keys: RefCell::default(),
            mouse: Cell::default(),
            pointer: RefCell::default(),
            settings,
            application_cursor: Cell::new(false),
            failure: RefCell::default(),
        });
        let weak = Rc::downgrade(&viewer);
        viewer.window.connect_close_request(move |_| {
            if let Some(view) = weak.upgrade() {
                view.cancel();
            }
            glib::Propagation::Proceed
        });
        let weak = Rc::downgrade(&viewer);
        viewer.statistics.connect_toggled(move |button| {
            let Some(view) = weak.upgrade() else { return };
            view.hide_statistics();
            if !button.is_active() || view.stopping() {
                return;
            }
            view.refresh_statistics();
            view.readout.set_visible(true);
            let weak = Rc::downgrade(&view);
            let source = glib::timeout_add_local(Duration::from_millis(500), move || {
                let Some(view) = weak.upgrade() else {
                    return glib::ControlFlow::Break;
                };
                view.refresh_statistics();
                glib::ControlFlow::Continue
            });
            view.sampler.set(Some(source));
        });
        let target = viewer.window.downgrade();
        end.connect_clicked(move |_| {
            if let Some(window) = target.upgrade() {
                window.close();
            }
        });
        let target = viewer.window.downgrade();
        expand.connect_clicked(move |button| {
            if let Some(window) = target.upgrade() {
                if window.is_fullscreen() {
                    window.unfullscreen();
                    button.set_icon_name("view-fullscreen-symbolic");
                } else {
                    window.fullscreen();
                    button.set_icon_name("view-restore-symbolic");
                }
            }
        });
        viewer
    }
    fn hide_statistics(&self) {
        if let Some(source) = self.sampler.take() {
            source.remove();
        }
        self.readout.set_visible(false);
        self.readout.set_text("");
    }

    pub(super) fn statistics_text(&self) -> Option<String> {
        let (seen, stats) = self.sample.get()?;
        if self.stopping() || seen.elapsed() > Duration::from_secs(3) {
            return None;
        }
        let (width, height) = self.frame_size.get();
        let rate = stats.mbps();
        let bandwidth = if rate >= 0.1 {
            format!("{rate:.2} Mbps")
        } else if rate >= 0.001 {
            format!("{:.2} kbps", rate * 1000.0)
        } else {
            format!("{:.2} bps", rate * 1_000_000.0)
        };
        let mut text = format!(
            "{width} × {height} · {bandwidth}\n{} {:.1} ms",
            tr("帧间隔", "Frame interval", "フレーム間隔"),
            stats.frame_ms()
        );
        if self.mode == Mode::Camera {
            text.push_str(&format!(
                " · {} {:.2} ms",
                tr("解码", "Decode", "デコード"),
                stats.decode_ms()
            ));
        }
        Some(text)
    }

    fn refresh_statistics(&self) {
        let text = self.statistics_text().unwrap_or_else(|| {
            tr(
                "等待新画面…",
                "Waiting for new frames…",
                "次の映像を待っています…",
            )
            .to_string()
        });
        if self.readout.text().as_str() != text {
            self.readout.set_text(&text);
        }
    }

    pub fn cancel(&self) {
        self.stop.send_replace(true);
        self.hide_statistics();
        self.sample.set(None);
        self.statistics.set_sensitive(false);
        if let Some(control) = self.control.borrow().as_ref() {
            control.stop();
        }
    }
    pub fn stopping(&self) -> bool {
        *self.stop.borrow()
    }
    pub fn connect(self: &Rc<Self>, control: Control) {
        self.control.replace(Some(control));
        self.statistics
            .set_sensitive(matches!(self.mode, Mode::Vnc | Mode::Camera));
        self.status.set_text(if self.mode == Mode::Camera {
            tr("摄像头 · 只读", "Camera · View only", "カメラ · 表示のみ")
        } else {
            tr(
                "已连接 · 点击画面输入",
                "Connected · Click the session to type",
                "接続済み · 画面をクリックして入力",
            )
        });
        if self.mode == Mode::Camera {
            return;
        }
        let surface: &gtk::Widget = if self.mode == Mode::Vnc {
            self.screen.upcast_ref()
        } else {
            self.terminal.upcast_ref()
        };
        surface.grab_focus();
        let keyboard = gtk::EventControllerKey::new();
        keyboard.set_propagation_phase(gtk::PropagationPhase::Capture);
        let weak = Rc::downgrade(self);
        keyboard.connect_key_pressed(move |_, key, _, mods| {
            let Some(view) = weak.upgrade() else {
                return glib::Propagation::Proceed;
            };
            if key == gdk::Key::Escape
                && mods.contains(gdk::ModifierType::CONTROL_MASK | gdk::ModifierType::ALT_MASK)
            {
                view.window.close();
                return glib::Propagation::Stop;
            }
            if view.mode == Mode::Vnc {
                let keysym = key.into_glib();
                view.keys.borrow_mut().insert(keysym);
                view.send(Input::Key { down: true, keysym });
            } else if let Some(data) = terminal_key(key, mods, view.application_cursor.get()) {
                view.send(Input::Terminal { data });
            } else {
                return glib::Propagation::Proceed;
            }
            glib::Propagation::Stop
        });
        let weak = Rc::downgrade(self);
        keyboard.connect_key_released(move |_, key, _, _| {
            let keysym = key.into_glib();
            if let Some(view) = weak.upgrade()
                && view.keys.borrow_mut().remove(&keysym)
            {
                view.send(Input::Key {
                    down: false,
                    keysym,
                });
            }
        });
        surface.add_controller(keyboard);
        if self.mode == Mode::Vnc {
            self.enable_pointer();
        } else {
            let weak = Rc::downgrade(self);
            let mut last = (0, 0);
            glib::timeout_add_local(Duration::from_millis(200), move || {
                let Some(view) = weak.upgrade().filter(|v| !v.stopping()) else {
                    return glib::ControlFlow::Break;
                };
                let current = (view.terminal.width(), view.terminal.height());
                if current != last && current.0 > 0 && current.1 > 0 {
                    last = current;
                    let mut iter = view.terminal.buffer().start_iter();
                    let (_, height) = view.terminal.line_yrange(&iter);
                    let width = if iter.forward_char() {
                        view.terminal
                            .iter_location(&view.terminal.buffer().start_iter())
                            .width()
                    } else {
                        0
                    };
                    if height > 0 && width > 0 {
                        view.send(Input::Resize {
                            cols: ((current.0 - 28) / width).clamp(40, 240) as u16,
                            rows: ((current.1 - 20) / height).clamp(10, 100) as u16,
                        });
                    } else {
                        last = (0, 0);
                    }
                }
                glib::ControlFlow::Continue
            });
        }
    }
    pub fn present(&self, display: Arc<Display>) {
        if self.stopping() {
            return;
        }
        match display.as_ref() {
            Display::Picture(frame) => {
                self.frame_size.set((frame.width, frame.height));
                let changed = frame.stats != self.sample.get().map(|(_, v)| v);
                self.sample
                    .set(frame.stats.map(|stats| (Instant::now(), stats)));
                if changed && self.statistics.is_active() {
                    self.refresh_statistics();
                }
                let (width, height) = (frame.width, frame.height);
                let bytes = glib::Bytes::from_owned(Pixels(display));
                let texture = gdk::MemoryTexture::new(
                    width as i32,
                    height as i32,
                    gdk::MemoryFormat::B8g8r8a8,
                    &bytes,
                    width as usize * 4,
                );
                self.screen.set_paintable(Some(&texture));
            }
            Display::Text(t) => {
                self.application_cursor.set(t.application_cursor);
                let buffer = self.terminal.buffer();
                buffer.set_text(&t.lines.join("\n"));
                self.terminal.set_cursor_visible(!t.hide_cursor);
                if let Some(mut line) = buffer.iter_at_line(i32::from(t.row)) {
                    let end = line
                        .chars_in_line()
                        .saturating_sub(i32::from(t.row as usize + 1 < t.lines.len()));
                    line.set_line_offset(i32::from(t.column).min(end).max(0));
                    buffer.place_cursor(&line);
                }
            }
        }
    }
    fn send(&self, command: Input) {
        if self.stopping() {
            return;
        }
        if let Some(control) = self.control.borrow().as_ref()
            && let Err(e) = control.send(command)
        {
            self.failure.replace(Some(e.to_string()));
            self.cancel();
        }
    }
    pub fn failure(&self) -> Option<String> {
        self.failure.take()
    }
    fn pointer_options(&self) -> Option<PointerSettings> {
        match (self.settings)() {
            Ok(value) => Some(value),
            Err(e) => {
                self.failure.replace(Some(e));
                self.cancel();
                None
            }
        }
    }
    fn pointer(&self, x: f64, y: f64, button: Option<(u32, bool)>) {
        let (w, h) = self.frame_size.get();
        if w == 0 || h == 0 {
            return;
        }
        let (a, b) = (
            f64::from(self.screen.width()),
            f64::from(self.screen.height()),
        );
        let (fw, fh) = (f64::from(w), f64::from(h));
        let scale = (a / fw).min(b / fh);
        if scale <= 0.0 {
            return;
        }
        let (fx, fy) = (
            (x - (a - fw * scale) * 0.5) / scale,
            (y - (b - fh * scale) * 0.5) / scale,
        );
        if !fx.is_finite() || !fy.is_finite() {
            return;
        }
        let mut mask = self.mouse.get().2;
        if mask == 0 && (fx < 0.0 || fy < 0.0 || fx >= fw || fy >= fh) {
            self.pointer.borrow_mut().reset();
            return;
        }
        let Some(options) = self.pointer_options() else {
            return;
        };
        if !options.context_menu {
            mask &= !4;
        }
        if let Some((key, down)) = button {
            let bit = match key {
                1 => 1,
                2 => 2,
                3 if !down || options.context_menu => 4,
                _ => return,
            };
            if down {
                mask |= bit;
            } else {
                mask &= !bit;
            }
        }
        let (max_x, max_y) = ((fw - 1.).max(1.), (fh - 1.).max(1.));
        let point = (fx.clamp(0., fw - 1.) / max_x, fy.clamp(0., fh - 1.) / max_y);
        let (x, y) = self
            .pointer
            .borrow_mut()
            .frame(options, (w, h))
            .position(point);
        let (x, y) = ((x * max_x).round() as u16, (y * max_y).round() as u16);
        self.mouse.set((x, y, mask));
        self.send(Input::Pointer { x, y, mask });
    }
    fn release(&self) {
        self.pointer.borrow_mut().reset();
        for keysym in self.keys.take() {
            self.send(Input::Key {
                down: false,
                keysym,
            });
        }
        let (x, y, mask) = self.mouse.get();
        if mask != 0 {
            self.mouse.set((x, y, 0));
            self.send(Input::Pointer { x, y, mask: 0 });
        }
    }
    fn enable_pointer(self: &Rc<Self>) {
        let motion = gtk::EventControllerMotion::new();
        let last = Cell::new(Instant::now());
        let weak = Rc::downgrade(self);
        motion.connect_motion(move |_, x, y| {
            if let Some(view) = weak.upgrade()
                && view.screen.has_focus()
                && last.get().elapsed() >= Duration::from_millis(12)
            {
                last.set(Instant::now());
                view.pointer(x, y, None);
            }
        });
        self.screen.add_controller(motion);
        let click = gtk::GestureClick::new();
        click.set_button(0);
        let weak = Rc::downgrade(self);
        click.connect_pressed(move |g, _, x, y| {
            if let Some(view) = weak.upgrade() {
                view.screen.grab_focus();
                view.pointer(x, y, Some((g.current_button(), true)));
            }
        });
        let weak = Rc::downgrade(self);
        click.connect_released(move |g, _, x, y| {
            if let Some(view) = weak.upgrade() {
                view.pointer(x, y, Some((g.current_button(), false)));
            }
        });
        let weak = Rc::downgrade(self);
        click.connect_cancel(move |_, _| {
            if let Some(view) = weak.upgrade() {
                view.release();
            }
        });
        self.screen.add_controller(click);
        let scroll = gtk::EventControllerScroll::new(
            gtk::EventControllerScrollFlags::BOTH_AXES | gtk::EventControllerScrollFlags::DISCRETE,
        );
        let weak = Rc::downgrade(self);
        scroll.connect_scroll(move |_, dx, dy| {
            if let Some(view) = weak.upgrade().filter(|v| v.screen.has_focus()) {
                let (x, y, mask) = view.mouse.get();
                let Some(options) = view.pointer_options() else {
                    return glib::Propagation::Stop;
                };
                let horizontal = dy == 0.;
                let steps = view
                    .pointer
                    .borrow_mut()
                    .frame(options, view.frame_size.get())
                    .scroll(notches(if horizontal { dx } else { dy }), horizontal);
                let bit = match (horizontal, steps.is_negative()) {
                    (false, true) => 8,
                    (false, false) => 16,
                    (true, true) => 32,
                    (true, false) => 64,
                };
                for _ in 0..steps.unsigned_abs() {
                    view.send(Input::Pointer {
                        x,
                        y,
                        mask: mask | bit,
                    });
                    view.send(Input::Pointer { x, y, mask });
                }
                return glib::Propagation::Stop;
            }
            glib::Propagation::Proceed
        });
        self.screen.add_controller(scroll);
        let focus = gtk::EventControllerFocus::new();
        let weak = Rc::downgrade(self);
        focus.connect_leave(move |_| {
            if let Some(view) = weak.upgrade() {
                view.release();
            }
        });
        self.screen.add_controller(focus);
    }
}

/// GBytes owns the immutable frame until GTK releases the texture.
struct Pixels(Arc<Display>);
impl AsRef<[u8]> for Pixels {
    fn as_ref(&self) -> &[u8] {
        match self.0.as_ref() {
            Display::Picture(frame) => &frame.bgra,
            Display::Text(_) => unreachable!("only picture frames create textures"),
        }
    }
}

fn terminal_key(key: gdk::Key, mods: gdk::ModifierType, application: bool) -> Option<String> {
    use gdk::Key as K;
    let cursor = if application { "\x1bO" } else { "\x1b[" };
    let data = match key {
        K::Return | K::KP_Enter => "\r".into(),
        K::Tab => "\t".into(),
        K::BackSpace => "\x7f".into(),
        K::Escape => "\x1b".into(),
        K::Up => format!("{cursor}A"),
        K::Down => format!("{cursor}B"),
        K::Right => format!("{cursor}C"),
        K::Left => format!("{cursor}D"),
        K::Home => format!("{cursor}H"),
        K::End => format!("{cursor}F"),
        K::Insert => "\x1b[2~".into(),
        K::Delete => "\x1b[3~".into(),
        K::Page_Up => "\x1b[5~".into(),
        K::Page_Down => "\x1b[6~".into(),
        K::F1 => "\x1bOP".into(),
        K::F2 => "\x1bOQ".into(),
        K::F3 => "\x1bOR".into(),
        K::F4 => "\x1bOS".into(),
        K::F5 => "\x1b[15~".into(),
        K::F6 => "\x1b[17~".into(),
        K::F7 => "\x1b[18~".into(),
        K::F8 => "\x1b[19~".into(),
        K::F9 => "\x1b[20~".into(),
        K::F10 => "\x1b[21~".into(),
        K::F11 => "\x1b[23~".into(),
        K::F12 => "\x1b[24~".into(),
        _ => {
            let c = key.to_unicode()?;
            if mods.contains(gdk::ModifierType::CONTROL_MASK) && c.is_ascii_alphabetic() {
                ((c.to_ascii_uppercase() as u8 - 64) as char).to_string()
            } else if mods.contains(gdk::ModifierType::ALT_MASK) {
                format!("\x1b{c}")
            } else {
                c.to_string()
            }
        }
    };
    Some(data)
}
