//! Dashboard symbols drawn in logical points at the current GTK surface scale.
use super::WeatherKind;
use gtk4::{self as gtk, cairo, prelude::*};
use std::{cell::Cell, f64::consts::TAU, rc::Rc};

pub(crate) struct CardSymbol {
    pub widget: gtk::Stack,
    drawing: gtk::DrawingArea,
    themed: gtk::Image,
    kind: Rc<Cell<WeatherKind>>,
}

impl CardSymbol {
    pub fn new() -> Self {
        let widget = gtk::Stack::builder()
            .halign(gtk::Align::Center)
            .valign(gtk::Align::Center)
            .build();
        let drawing = gtk::DrawingArea::builder()
            .content_width(52)
            .content_height(50)
            .build();
        let kind = Rc::new(Cell::new(WeatherKind::Cloudy));
        let current = kind.clone();
        drawing.set_draw_func(move |_, cr, w, h| {
            let scale = (f64::from(w) / 52.0).min(f64::from(h) / 50.0);
            cr.translate(
                (f64::from(w) - 52.0 * scale) * 0.5,
                (f64::from(h) - 50.0 * scale) * 0.5,
            );
            cr.scale(scale, scale);
            if let Err(reason) = draw(current.get(), cr) {
                tracing::warn!(%reason, "Could not draw dashboard weather condition");
            }
        });
        let themed = gtk::Image::new();
        crate::theme::set_icon_size(&themed, 44);
        widget.add_named(&drawing, Some("condition"));
        widget.add_named(&themed, Some("themed"));
        Self {
            widget,
            drawing,
            themed,
            kind,
        }
    }

    pub fn update(&self, kind: WeatherKind, icon: &str) {
        if icon != kind.icon() {
            self.themed.set_icon_name(Some(icon));
            self.widget.set_visible_child(&self.themed);
            return;
        }
        if self.kind.replace(kind) != kind {
            self.drawing.queue_draw();
        }
        self.widget.set_visible_child(&self.drawing);
    }
}

fn cloud(cr: &cairo::Context) {
    cr.move_to(12.0, 32.0);
    cr.curve_to(-1.0, 32.0, -0.5, 14.0, 12.0, 13.0);
    cr.curve_to(16.0, -0.5, 34.0, 0.0, 39.0, 13.0);
    cr.curve_to(54.0, 13.0, 54.0, 32.0, 41.0, 32.0);
    cr.close_path();
}

fn segment(cr: &cairo::Context, x: f64, y: f64, dx: f64, dy: f64) {
    cr.move_to(x, y);
    cr.rel_line_to(dx, dy);
}

fn draw(kind: WeatherKind, cr: &cairo::Context) -> Result<(), cairo::Error> {
    use WeatherKind::*;
    let (r, g, b, opacity) = match kind {
        Clear => (1.0, 0.8, 0.1, 1.0),
        Rain => (0.04, 0.54, 1.0, 1.0),
        Snow => (0.25, 0.79, 0.9, 1.0),
        Storm => (0.68, 0.34, 0.91, 1.0),
        Fog | Haze => (0.68, 0.69, 0.72, 0.7),
        Cloudy | Unknown => (0.68, 0.69, 0.72, 1.0),
    };
    let gradient = cairo::LinearGradient::new(0.0, 0.0, 0.0, 50.0);
    gradient.add_color_stop_rgba(0.0, r, g, b, opacity);
    gradient.add_color_stop_rgba(1.0, r, g, b, opacity * 0.7);
    cr.set_source(&gradient)?;
    cr.set_line_cap(cairo::LineCap::Round);
    cr.set_line_width(3.4);
    match kind {
        Clear => {
            cr.arc(26.0, 25.0, 11.0, 0.0, TAU);
            cr.fill()?;
            for i in 0..8 {
                let (dy, dx) = (f64::from(i) * TAU / 8.0).sin_cos();
                segment(cr, 26.0 + dx * 16.0, 25.0 + dy * 16.0, dx * 5.0, dy * 5.0);
            }
        }
        Unknown => {
            cr.arc(26.0, 25.0, 17.0, 0.0, TAU);
            cr.stroke()?;
            cr.move_to(21.0, 20.0);
            cr.curve_to(21.0, 12.0, 34.0, 13.0, 32.0, 21.0);
            cr.curve_to(31.0, 25.0, 26.0, 25.0, 26.0, 29.0);
            segment(cr, 26.0, 34.0, 0.0, 0.2);
        }
        _ => {
            cloud(cr);
            cr.fill()?;
            match kind {
                Rain => {
                    for (x, y) in [(15.0, 36.0), (24.0, 38.0), (33.0, 36.0), (42.0, 38.0)] {
                        segment(cr, x, y, -4.0, 7.0);
                    }
                }
                Snow => {
                    for (x, y) in [(13.0, 39.0), (26.0, 44.0), (39.0, 39.0)] {
                        cr.new_sub_path();
                        cr.arc(x, y, 2.4, 0.0, TAU);
                        cr.fill()?;
                    }
                }
                Storm => {
                    cr.move_to(28.0, 32.0);
                    cr.line_to(19.0, 42.0);
                    cr.line_to(26.0, 42.0);
                    cr.line_to(23.0, 49.0);
                    cr.line_to(36.0, 36.0);
                    cr.line_to(29.0, 36.0);
                    cr.close_path();
                    cr.fill()?;
                }
                Fog | Haze => {
                    segment(cr, 9.0, 38.0, 34.0, 0.0);
                    segment(cr, 15.0, 45.0, 22.0, 0.0);
                }
                _ => {}
            }
        }
    }
    cr.stroke()
}
