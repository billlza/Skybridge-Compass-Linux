//! Desktop wallpaper layer underneath the dashboard weather and controls.
use super::cadence::ScenePacer;
use crate::settings::{AppearanceSettings, WallpaperTheme};
use gtk4::{self as gtk, cairo, glib, prelude::*};
use std::{
    cell::{Cell, RefCell},
    f64::consts::TAU,
    path::{Path, PathBuf},
    rc::Rc,
    time::Instant,
};

pub struct Wallpaper {
    pub widget: gtk::Overlay,
    drawing: gtk::DrawingArea,
    image: gtk::Picture,
    state: Rc<State>,
    timer: RefCell<Option<gtk::TickCallbackId>>,
    loaded: RefCell<Option<PathBuf>>,
}
struct State {
    theme: Cell<WallpaperTheme>,
    animated: Cell<bool>,
    pacing: ScenePacer,
    covered: Cell<bool>,
    elapsed: Cell<f64>,
}

pub fn load_image(path: &Path) -> Result<gtk::gdk::Texture, String> {
    let meta = path
        .metadata()
        .map_err(|_| "The background image is unavailable")?;
    if !meta.is_file() || meta.len() > 32 * 1024 * 1024 {
        return Err("Choose an image under 32 MiB".into());
    }
    let (_, w, h) =
        gtk::gdk_pixbuf::Pixbuf::file_info(path).ok_or("Unsupported background image")?;
    if w < 1 || h < 1 || i64::from(w) * i64::from(h) > 16_777_216 {
        return Err("Choose an image of at most 16 megapixels".into());
    }
    gtk::gdk::Texture::from_file(&gtk::gio::File::for_path(path))
        .map_err(|_| "Could not decode the background image".into())
}
fn stars(
    cr: &cairo::Context,
    viewport: (f64, f64),
    t: f64,
    count: usize,
    layer: (f64, f64, f64, f64),
) -> Result<(), cairo::Error> {
    let (w, h) = viewport;
    let (radius, speed, phase, opacity) = layer;
    for i in 0..count {
        let mut state = (i * 100) as u64;
        let mut random = || {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            state as f64 / u64::MAX as f64
        };
        let x = random() * w;
        let y = random() * h;
        let size = radius * (0.45 + random() * 0.85);
        let seed = random() * TAU;
        let glow = (0.55 + 0.45 * (phase * t + seed).sin()) * opacity;
        cr.set_source_rgba(0.76, 0.86, 1., glow);
        cr.arc((x + t * speed * 5.).rem_euclid(w), y, size * 0.5, 0., TAU);
        cr.fill()?;
    }
    Ok(())
}
fn glow(
    cr: &cairo::Context,
    center: (f64, f64),
    radius: f64,
    color: [f64; 3],
    alpha: f64,
) -> Result<(), cairo::Error> {
    let (x, y) = center;
    let g = cairo::RadialGradient::new(x, y, 0., x, y, radius);
    g.add_color_stop_rgba(0., color[0], color[1], color[2], alpha);
    g.add_color_stop_rgba(1., color[0], color[1], color[2], 0.);
    cr.set_source(&g)?;
    cr.arc(x, y, radius, 0., TAU);
    cr.fill()
}
fn draw(
    cr: &cairo::Context,
    w: f64,
    h: f64,
    theme: WallpaperTheme,
    t: f64,
) -> Result<(), cairo::Error> {
    if w <= 0. || h <= 0. {
        return Ok(());
    }
    let gradient = cairo::LinearGradient::new(0., 0., 0., h);
    let colors: &[[f64; 3]] = match theme {
        WallpaperTheme::StarryNight => &[
            [0.01, 0.01, 0.08],
            [0.03, 0.03, 0.15],
            [0.08, 0.06, 0.25],
            [0.12, 0.10, 0.30],
        ],
        WallpaperTheme::DeepSpace => &[
            [0.015, 0.01, 0.045],
            [0.045, 0.02, 0.085],
            [0.105, 0.04, 0.15],
        ],
        WallpaperTheme::Aurora => &[[0.01, 0.04, 0.13], [0.025, 0.11, 0.16], [0.02, 0.10, 0.135]],
        WallpaperTheme::Classic | WallpaperTheme::Custom => {
            &[[0.05, 0.08, 0.15], [0.05, 0.08, 0.15]]
        }
    };
    for (i, c) in colors.iter().enumerate() {
        gradient.add_color_stop_rgb(i as f64 / (colors.len() - 1) as f64, c[0], c[1], c[2]);
    }
    cr.set_source(&gradient)?;
    cr.paint()?;
    match theme {
        WallpaperTheme::StarryNight | WallpaperTheme::DeepSpace => {
            let deep = theme == WallpaperTheme::DeepSpace;
            for (i, (x, y, r, c)) in [
                (0.2, 0.3, 0.4, [0.52, 0.16, 0.72]),
                (0.8, 0.7, 0.5, [0.05, 0.27, 0.75]),
                (0.5, 0.5, 0.3, [0.02, 0.57, 0.70]),
                (0.1, 0.8, 0.4, [0.25, 0.18, 0.65]),
            ]
            .iter()
            .enumerate()
            {
                let p = t * (0.03 + 0.01 * i as f64) + i as f64;
                glow(
                    cr,
                    ((x + 0.045 * p.cos()) * w, (y + 0.045 * p.sin()) * h),
                    w * r,
                    *c,
                    if deep { 0.28 } else { 0.15 },
                )?;
            }
            stars(cr, (w, h), t, 350, (0.8, 0.3, 0.8, 0.6))?;
            stars(cr, (w, h), t, 120, (1.6, 0.7, 1.5, 0.8))?;
            stars(cr, (w, h), t, 40, (2.8, 1.2, 2.5, 1.))?;
        }
        WallpaperTheme::Aurora => {
            for (i, c) in [[0.09, 0.84, 0.55], [0.21, 0.45, 0.97], [0.50, 0.18, 0.79]]
                .iter()
                .enumerate()
            {
                for k in 0..28 {
                    let x = k as f64 / 27.;
                    let y = 0.30 + i as f64 * 0.08 + 0.13 * (x * 4. + t * 0.10 + i as f64).sin();
                    glow(cr, (x * w, y * h), h * 0.20, *c, 0.065)?;
                }
            }
            stars(cr, (w, h), t, 120, (1.2, 0.12, 0.5, 0.65))?;
        }
        WallpaperTheme::Classic => {
            for (i, c) in [
                [0.12, 0.28, 0.7],
                [0.4, 0.1, 0.7],
                [0.1, 0.5, 0.6],
                [0.8, 0.2, 0.5],
            ]
            .iter()
            .enumerate()
            {
                let phase = t * (0.15 + i as f64 * 0.03) + i as f64 * 2.;
                glow(
                    cr,
                    (
                        (0.5 + 0.32 * phase.sin()) * w,
                        (0.5 + 0.30 * (phase * 0.7).cos()) * h,
                    ),
                    w * 0.38,
                    *c,
                    0.4,
                )?;
            }
            cr.set_source_rgba(1., 1., 1., 0.03);
            cr.set_line_width(1.);
            let mut x = 0.;
            while x < w {
                cr.move_to(x, 0.);
                cr.line_to(x, h);
                x += 40.;
            }
            let mut y = 0.;
            while y < h {
                cr.move_to(0., y);
                cr.line_to(w, y);
                y += 40.;
            }
            cr.stroke()?;
        }
        WallpaperTheme::Custom => {}
    }
    Ok(())
}
impl Default for Wallpaper {
    fn default() -> Self {
        Self::new()
    }
}
impl Wallpaper {
    pub fn new() -> Self {
        let widget = gtk::Overlay::builder()
            .hexpand(true)
            .vexpand(true)
            .can_target(false)
            .build();
        let drawing = gtk::DrawingArea::builder()
            .hexpand(true)
            .vexpand(true)
            .build();
        let image = gtk::Picture::builder()
            .can_shrink(true)
            .can_target(false)
            .visible(false)
            .build();
        image.set_content_fit(gtk::ContentFit::Cover);
        widget.set_child(Some(&drawing));
        widget.add_overlay(&image);
        let state = Rc::new(State {
            theme: Cell::new(WallpaperTheme::StarryNight),
            animated: Cell::new(true),
            pacing: ScenePacer::new(crate::PerformanceMode::default(), Instant::now()),
            covered: Cell::new(false),
            elapsed: Cell::new(0.),
        });
        let weak = Rc::downgrade(&state);
        drawing.set_draw_func(move |_, cr, w, h| {
            if let Some(s) = weak.upgrade()
                && let Err(error) = draw(
                    cr,
                    f64::from(w),
                    f64::from(h),
                    s.theme.get(),
                    s.elapsed.get(),
                )
            {
                tracing::error!(%error,"Could not draw desktop wallpaper");
            }
        });
        Self {
            widget,
            drawing,
            image,
            state,
            timer: RefCell::new(None),
            loaded: RefCell::new(None),
        }
    }
    pub fn apply(&self, appearance: &AppearanceSettings) -> Result<(), String> {
        let custom = appearance.wallpaper == WallpaperTheme::Custom;
        if custom {
            let path = appearance
                .background_image
                .as_deref()
                .ok_or("Choose a custom background image")?;
            if self.loaded.borrow().as_deref() != Some(path) {
                self.image.set_paintable(Some(&load_image(path)?));
                *self.loaded.borrow_mut() = Some(path.to_owned());
            }
        } else {
            self.image.set_paintable(gtk::gdk::Paintable::NONE);
            self.loaded.borrow_mut().take();
        }
        self.image.set_visible(custom);
        self.drawing.set_visible(!custom);
        self.state.theme.set(appearance.wallpaper);
        self.state.animated.set(appearance.animations);
        self.state
            .pacing
            .set_mode(appearance.performance_mode, Instant::now());
        self.schedule();
        self.drawing.queue_draw();
        Ok(())
    }
    pub fn set_covered(&self, covered: bool) {
        if self.state.covered.replace(covered) != covered {
            self.schedule();
        }
    }
    fn schedule(&self) {
        if let Some(timer) = self.timer.borrow_mut().take() {
            timer.remove();
        }
        if self.state.covered.get()
            || !self.state.animated.get()
            || self.state.theme.get() == WallpaperTheme::Custom
        {
            return;
        }
        let weak = Rc::downgrade(&self.state);
        let widget = self.drawing.downgrade();
        let previous = Cell::new(Instant::now());
        *self.timer.borrow_mut() = Some(self.drawing.add_tick_callback(move |_, _| {
            let (Some(s), Some(area)) = (weak.upgrade(), widget.upgrade()) else {
                return glib::ControlFlow::Break;
            };
            let now = Instant::now();
            if !s.pacing.due(now) {
                return glib::ControlFlow::Continue;
            }
            let delta = (now - previous.get()).as_secs_f64().min(0.1);
            previous.set(now);
            if area.settings().is_gtk_enable_animations() {
                s.elapsed.set(s.elapsed.get() + delta);
                area.queue_draw();
            }
            glib::ControlFlow::Continue
        }));
    }
}
impl Drop for Wallpaper {
    fn drop(&mut self) {
        if let Some(timer) = self.timer.get_mut().take() {
            timer.remove();
        }
    }
}
