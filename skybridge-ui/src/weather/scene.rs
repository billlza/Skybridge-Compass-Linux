use super::{
    WeatherKind,
    renderer::{Layers, Renderer, Request},
};
use crate::theme::cadence::ScenePacer;
use crate::utils::localized_text as tr;
use gtk4::{self as gtk, gdk, glib, prelude::*};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    rc::Rc,
    sync::mpsc::{self, Receiver, SyncSender},
    time::{Duration, Instant},
};

type Reading = (WeatherKind, f64, Option<u16>);
type FrameResult = Result<(u64, (i32, i32), Layers, Duration), String>;
struct Worker {
    inputs: SyncSender<Request>,
    frames: Receiver<FrameResult>,
    busy: bool,
}
impl Worker {
    fn new() -> Result<Self, String> {
        let (inputs, requests) = mpsc::sync_channel::<Request>(1);
        let (frames, results) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("skybridge-weather".into())
            .spawn(move || {
                let renderer = match Renderer::new() {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = frames.send(Err(e));
                        return;
                    }
                };
                while let Ok(r) = requests.recv() {
                    let started = Instant::now();
                    let frame = renderer
                        .render(&r)
                        .map(|pixels| (r.generation, r.size, pixels, started.elapsed()));
                    let failed = frame.is_err();
                    if frames.send(frame).is_err() || failed {
                        break;
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            inputs,
            frames: results,
            busy: false,
        })
    }
}
struct SceneState {
    reading: Cell<Option<Reading>>,
    animations: Cell<bool>,
    glass_effects: Cell<bool>,
    last_animation: Cell<Option<bool>>,
    generation: Cell<u64>,
    epoch: Cell<Instant>,
    pacing: ScenePacer,
    worker: RefCell<Option<Worker>>,
    failed: Cell<bool>,
    quality: Cell<f32>,
    slow_frames: Cell<u8>,
    last_size: Cell<(i32, i32)>,
    footprints: RefCell<VecDeque<(f32, f32, Instant)>>,
}
pub struct WeatherScene {
    pub widget: gtk::Overlay,
    state: Rc<SceneState>,
    backdrop: crate::theme::wallpaper::Wallpaper,
    picture: gtk::Picture,
    wet_glass: gtk::Picture,
    error: gtk::Label,
    ticks: RefCell<Option<gtk::TickCallbackId>>,
    glass: Vec<glib::WeakRef<gtk::Widget>>,
}
fn glass_widgets(widget: &gtk::Widget, out: &mut Vec<glib::WeakRef<gtk::Widget>>) {
    if [
        "card",
        "liquid-glass-card",
        "page-header",
        "panel",
        "account-devices-panel",
        "settings-native-group",
        "settings-preference-section",
        "settings-categories",
        "discovery-tabs",
        "transfer-tabs",
        "transfer-side-panel",
        "remote-side-panel",
        "monitor-overview",
    ]
    .iter()
    .any(|c| widget.has_css_class(c))
    {
        out.push(widget.downgrade());
        return;
    }
    let mut child = widget.first_child();
    while let Some(node) = child {
        glass_widgets(&node, out);
        child = node.next_sibling();
    }
}
fn regions(list: &[glib::WeakRef<gtk::Widget>], viewport: &gtk::Overlay) -> Vec<[f32; 8]> {
    let w = viewport.width() as f32;
    let h = viewport.height() as f32;
    list.iter()
        .filter_map(glib::WeakRef::upgrade)
        .filter(|x| x.is_mapped())
        .filter_map(|x| x.compute_bounds(viewport))
        .filter(|r| r.x() + r.width() > 0. && r.y() + r.height() > 0. && r.x() < w && r.y() < h)
        .take(12)
        .map(|r| {
            [
                r.x() / w,
                r.y() / h,
                r.width() / w,
                r.height() / h,
                18. / h,
                0.,
                0.,
                0.,
            ]
        })
        .collect()
}
fn shader_values(kind: WeatherKind, aqi: Option<u16>) -> (f32, f32) {
    match kind {
        WeatherKind::Clear => (0., 0.1),
        WeatherKind::Cloudy => (1., 0.65),
        WeatherKind::Rain => (2., 0.68),
        WeatherKind::Snow => (3., 0.4),
        WeatherKind::Fog => (4., 0.5),
        WeatherKind::Haze => (
            5.,
            match aqi {
                None => 0.6,
                Some(0..=49) => 0.2,
                Some(50..=99) => 0.35,
                Some(100..=149) => 0.5,
                Some(150..=199) => 0.65,
                Some(200..=299) => 0.8,
                Some(_) => 1.,
            },
        ),
        WeatherKind::Storm => (6., 0.95),
        WeatherKind::Unknown => (-1., 0.),
    }
}
pub(super) fn frame_parameters(
    reading: Reading,
    points: (i32, i32),
    scale: f32,
    quality: f32,
    time: f32,
    animate: bool,
) -> ((i32, i32), [f32; 7]) {
    let (kind, wind, aqi) = reading;
    let rainy = matches!(kind, WeatherKind::Rain | WeatherKind::Storm);
    let extent = |density: f32| {
        let w = points.0 as f32 * density;
        let h = points.1 as f32 * density;
        let short = if rainy { 900. } else { 600. };
        let long = if rainy { 1950. } else { 1300. };
        let ratio = (short / w.min(h)).min(long / w.max(h)).min(1.)
            * if quality > 0.65 { 1. } else { 0.75 };
        (
            (w * ratio).round().max(1.) as i32,
            (h * ratio).round().max(1.) as i32,
        )
    };
    let (mode, intensity) = shader_values(kind, aqi);
    let reference = if rainy {
        extent(2.).1 as f32
    } else {
        points.1 as f32
    };
    let wind = if kind == WeatherKind::Haze {
        (wind as f32 / 60.).clamp(0., 1.)
    } else {
        0.25
    };
    (
        extent(scale),
        [
            if animate { time } else { 0. },
            mode,
            wind,
            intensity,
            reference,
            quality,
            if animate { 1. } else { 0. },
        ],
    )
}

impl WeatherScene {
    pub fn new(chrome: &impl IsA<gtk::Widget>) -> Self {
        let widget = gtk::Overlay::builder().vexpand(true).hexpand(true).build();
        let picture = gtk::Picture::builder()
            .can_shrink(true)
            .can_target(false)
            .build();
        picture.set_content_fit(gtk::ContentFit::Fill);
        let backdrop = crate::theme::wallpaper::Wallpaper::new();
        widget.set_child(Some(&backdrop.widget));
        widget.add_overlay(&picture);
        widget.add_overlay(chrome);
        let wet_glass = gtk::Picture::builder()
            .can_shrink(true)
            .can_target(false)
            .build();
        wet_glass.set_content_fit(gtk::ContentFit::Fill);
        widget.add_overlay(&wet_glass);
        widget.set_measure_overlay(chrome, true);
        let error = gtk::Label::builder()
            .label(tr(
                "天气动画不可用",
                "Weather animation unavailable",
                "天気アニメーションを表示できません",
            ))
            .halign(gtk::Align::End)
            .valign(gtk::Align::End)
            .can_target(false)
            .visible(false)
            .build();
        widget.add_overlay(&error);
        let state = Rc::new(SceneState {
            reading: Cell::new(None),
            animations: Cell::new(true),
            glass_effects: Cell::new(true),
            last_animation: Cell::new(None),
            generation: Cell::new(0),
            epoch: Cell::new(Instant::now()),
            pacing: ScenePacer::new(crate::PerformanceMode::default(), Instant::now()),
            worker: RefCell::new(None),
            failed: Cell::new(false),
            quality: Cell::new(1.),
            slow_frames: Cell::new(0),
            last_size: Cell::new((0, 0)),
            footprints: RefCell::new(VecDeque::new()),
        });
        let mut glass = Vec::new();
        glass_widgets(chrome.as_ref(), &mut glass);
        let motion = gtk::EventControllerMotion::new();
        motion.set_propagation_phase(gtk::PropagationPhase::Capture);
        let weak = Rc::downgrade(&state);
        motion.connect_motion(move |_, x, y| {
            if let Some(state) = weak.upgrade().filter(|s| s.reading.get().is_some()) {
                let now = Instant::now();
                let mut points = state.footprints.borrow_mut();
                if points
                    .back()
                    .is_some_and(|(_, _, at)| now.duration_since(*at) < Duration::from_millis(80))
                {
                    return;
                }
                if points.len() == 8 {
                    points.pop_front();
                }
                points.push_back((x as f32, y as f32, now));
            }
        });
        widget.add_controller(motion);
        let weak = Rc::downgrade(&state);
        widget.connect_unmap(move |_| {
            if let Some(s) = weak.upgrade() {
                s.worker.borrow_mut().take();
                s.last_size.set((0, 0));
            }
        });
        Self {
            widget,
            state,
            backdrop,
            picture,
            wet_glass,
            error,
            ticks: RefCell::new(None),
            glass,
        }
    }
    fn start_ticks(&self) {
        let weak = Rc::downgrade(&self.state);
        let pic = self.picture.downgrade();
        let glass_picture = self.wet_glass.downgrade();
        let msg = self.error.downgrade();
        let glass = self.glass.clone();
        let id = self.widget.add_tick_callback(move |view, _| {
            let Some(s) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            let Some((kind, wind, aqi)) = s.reading.get() else {
                return glib::ControlFlow::Continue;
            };
            let (Some(pic), Some(msg)) = (pic.upgrade(), msg.upgrade()) else {
                return glib::ControlFlow::Break;
            };
            let now = Instant::now();
            if !s.failed.get() && s.pacing.due(now) {
                let frame = || -> Result<(), String> {
                    let mut worker = s.worker.borrow_mut();
                    if worker.is_none() {
                        *worker = Some(Worker::new()?);
                    }
                    let Some(active) = worker.as_mut() else {
                        return Err("Weather worker is unavailable".into());
                    };
                    match active.frames.try_recv() {
                        Ok(Ok((generation, (width, height), pixels, render_time))) => {
                            active.busy = false;
                            if generation == s.generation.get() {
                                if render_time > Duration::from_millis(100) {
                                    s.slow_frames.set(s.slow_frames.get().saturating_add(1));
                                    if s.slow_frames.get() >= 3 {
                                        s.quality.set(0.45);
                                    }
                                } else {
                                    s.slow_frames.set(0);
                                }
                                let texture = |data: Vec<u8>| {
                                    gdk::MemoryTexture::new(
                                        width,
                                        height,
                                        gdk::MemoryFormat::R8g8b8a8,
                                        &glib::Bytes::from_owned(data),
                                        width as usize * 4,
                                    )
                                };
                                pic.set_paintable(Some(&texture(pixels.background)));
                                if let Some(overlay) = glass_picture.upgrade() {
                                    let wet = pixels.glass.map(texture);
                                    overlay.set_paintable(wet.as_ref());
                                }
                                s.last_size.set((width, height));
                            }
                        }
                        Ok(Err(e)) => return Err(e),
                        Err(mpsc::TryRecvError::Disconnected) => {
                            return Err("Weather render worker stopped".into());
                        }
                        Err(mpsc::TryRecvError::Empty) => {}
                    }
                    let full = (view.width(), view.height());
                    if full.0 < 2 || full.1 < 2 || active.busy {
                        return Ok(());
                    }
                    let animate = s.animations.get() && view.settings().is_gtk_enable_animations();
                    if s.last_animation.replace(Some(animate)) != Some(animate) {
                        s.last_size.set((0, 0));
                    }
                    let elapsed = now.duration_since(s.epoch.get()).as_secs_f32();
                    let (size, params) = frame_parameters(
                        (kind, wind, aqi),
                        full,
                        view.scale_factor() as f32,
                        s.quality.get(),
                        elapsed,
                        animate,
                    );
                    if !animate && s.last_size.get() == size {
                        return Ok(());
                    }
                    let mut points = s.footprints.borrow_mut();
                    points
                        .retain(|(_, _, at)| now.duration_since(*at) < Duration::from_millis(1600));
                    let zones = points
                        .iter()
                        .map(|(x, y, at)| {
                            [
                                *x / full.0 as f32,
                                *y / full.1 as f32,
                                0.12,
                                1. - now.duration_since(*at).as_secs_f32() / 1.6,
                            ]
                        })
                        .collect();
                    let r = Request {
                        generation: s.generation.get(),
                        size,
                        params,
                        glass: if s.glass_effects.get() {
                            regions(&glass, view)
                        } else {
                            Vec::new()
                        },
                        zones,
                    };
                    active.inputs.try_send(r).map_err(|e| e.to_string())?;
                    active.busy = true;
                    Ok(())
                };
                if let Err(reason) = frame() {
                    tracing::warn!(%reason,"Weather renderer unavailable");
                    s.failed.set(true);
                    s.worker.borrow_mut().take();
                    pic.set_paintable(gdk::Paintable::NONE);
                    if let Some(overlay) = glass_picture.upgrade() {
                        overlay.set_paintable(gdk::Paintable::NONE);
                    }
                    msg.set_visible(true);
                }
            }
            glib::ControlFlow::Continue
        });
        *self.ticks.borrow_mut() = Some(id);
    }
    pub fn apply_appearance(
        &self,
        appearance: &crate::settings::AppearanceSettings,
    ) -> Result<(), String> {
        self.state
            .pacing
            .set_mode(appearance.performance_mode, Instant::now());
        let animation_changed =
            self.state.animations.replace(appearance.animations) != appearance.animations;
        let glass_changed = self.state.glass_effects.replace(appearance.glass) != appearance.glass;
        if animation_changed || glass_changed {
            self.state
                .generation
                .set(self.state.generation.get().wrapping_add(1));
            self.state.last_size.set((0, 0));
            self.state.epoch.set(Instant::now());
            self.wet_glass.set_paintable(gdk::Paintable::NONE);
        }
        self.backdrop.apply(appearance)
    }
    pub fn set(&self, reading: Option<Reading>) {
        let next = reading.filter(|(kind, _, _)| *kind != WeatherKind::Unknown);
        self.backdrop.set_covered(matches!(
            next,
            Some((
                WeatherKind::Cloudy | WeatherKind::Rain | WeatherKind::Storm | WeatherKind::Haze,
                _,
                _
            ))
        ));
        if self.state.reading.replace(next) == next {
            return;
        }
        self.state
            .generation
            .set(self.state.generation.get().wrapping_add(1));
        self.state.epoch.set(Instant::now());
        self.state.last_size.set((0, 0));
        self.state.failed.set(false);
        self.state.quality.set(1.);
        self.state.slow_frames.set(0);
        self.state.footprints.borrow_mut().clear();
        self.error.set_visible(false);
        self.picture.set_paintable(gdk::Paintable::NONE);
        self.wet_glass.set_paintable(gdk::Paintable::NONE);
        if next.is_none() {
            if let Some(id) = self.ticks.borrow_mut().take() {
                id.remove();
            }
            self.state.worker.borrow_mut().take();
        } else if self.ticks.borrow().is_none() {
            self.start_ticks();
        }
    }
}
