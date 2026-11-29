//! Scalable glyphs used by the five device-discovery modes.
use gtk4::{self as gtk, cairo, prelude::*};
use std::f64::consts::{PI, TAU};

pub(super) fn glyph(mode: &'static str) -> gtk::DrawingArea {
    let (width, height) = match mode {
        "account" => (25, 24),
        "nearby" => (29, 22),
        "cloud" => (26, 23),
        _ => (22, 20),
    };
    make_glyph(mode, width, height, false)
}

pub(super) fn account_button_glyph() -> gtk::DrawingArea {
    make_glyph("account", 16, 15, true)
}

fn make_glyph(mode: &'static str, width: i32, height: i32, monochrome: bool) -> gtk::DrawingArea {
    let area = gtk::DrawingArea::new();
    area.set_halign(gtk::Align::Center);
    area.set_valign(gtk::Align::Center);
    crate::theme::register_scaled_size(&area, Some(width), Some(height));
    area.set_draw_func(move |area, cr, w, h| {
        let (design_width, design_height) = (f64::from(width), f64::from(height));
        let scale = (f64::from(w) / design_width).min(f64::from(h) / design_height);
        cr.translate(
            (f64::from(w) - design_width * scale) / 2.,
            (f64::from(h) - design_height * scale) / 2.,
        );
        cr.scale(scale * design_width / 24., scale * design_height / 22.);
        cr.set_line_cap(cairo::LineCap::Round);
        cr.set_line_join(cairo::LineJoin::Round);
        cr.set_line_width(1.8);
        let (r, g, b) = match mode {
            "account" => (0.20, 0.68, 0.90),
            "nearby" => (0.20, 0.78, 0.35),
            "qr" => (0., 0.48, 1.),
            "cloud" => (0.69, 0.32, 0.87),
            _ => (1., 0.58, 0.0),
        };
        if monochrome {
            let color = area.color();
            cr.set_source_rgba(
                color.red().into(),
                color.green().into(),
                color.blue().into(),
                color.alpha().into(),
            );
        } else {
            cr.set_source_rgb(r, g, b);
        }
        let line = |points: &[(f64, f64)]| {
            cr.move_to(points[0].0, points[0].1);
            for &(x, y) in &points[1..] {
                cr.line_to(x, y);
            }
            let _ = cr.stroke();
        };
        let dot = |x: f64, y: f64, r: f64| {
            cr.arc(x, y, r, 0., TAU);
            let _ = cr.fill();
        };
        match mode {
            "account" => {
                line(&[(5., 5.), (5., 3.), (18., 3.)]);
                line(&[(7., 2.), (16., 2.)]);
                rounded(cr, 2., 6., 20., 14., 3.);
                let _ = cr.fill();
                cr.set_operator(cairo::Operator::Clear);
                dot(12., 10.8, 2.35);
                cr.arc(12., 18., 4.5, PI, TAU);
                let _ = cr.fill();
                cr.set_operator(cairo::Operator::Over);
            }
            "nearby" => {
                rounded(cr, 2., 13., 20., 6., 2.);
                let _ = cr.stroke();
                dot(17., 16., 0.85);
                dot(19.4, 16., 0.7);
                line(&[(6., 13.), (6., 9.)]);
                cr.arc(6., 9., 3.3, -PI * 0.76, -PI * 0.24);
                let _ = cr.stroke();
                cr.arc(6., 9., 6.5, -PI * 0.76, -PI * 0.24);
                let _ = cr.stroke();
                line(&[(18., 12.), (18., 8.)]);
            }
            "qr" => {
                for (x, y, sx, sy) in [
                    (2., 2., 1., 1.),
                    (22., 2., -1., 1.),
                    (2., 20., 1., -1.),
                    (22., 20., -1., -1.),
                ] {
                    line(&[(x + 4. * sx, y), (x, y), (x, y + 4. * sy)]);
                }
                for (x, y) in [(6., 5.), (13., 5.), (6., 12.)] {
                    cr.rectangle(x, y, 4., 4.);
                    let _ = cr.stroke();
                }
                line(&[(13., 12.), (13., 16.), (15., 16.)]);
                line(&[(16., 12.), (18., 12.), (18., 16.)]);
            }
            "cloud" => {
                cr.move_to(5.5, 18.5);
                cr.curve_to(-0.3, 18.5, -0.2, 10., 5.3, 9.4);
                cr.curve_to(6., 3., 14., 1.5, 17.3, 7.5);
                cr.curve_to(23.8, 6.6, 26., 18.5, 18.3, 18.5);
                cr.close_path();
                let _ = cr.fill();
            }
            _ => {
                rounded(cr, 2.75, 1.75, 18.5, 18.5, 4.);
                let _ = cr.fill();
                cr.set_operator(cairo::Operator::Clear);
                for x in [10., 14.5] {
                    line(&[(x + 1., 5.5), (x - 1., 16.5)]);
                }
                for y in [9., 13.] {
                    line(&[(7., y), (17., y)]);
                }
                cr.set_operator(cairo::Operator::Over);
            }
        }
    });
    area
}
fn rounded(cr: &cairo::Context, x: f64, y: f64, w: f64, h: f64, r: f64) {
    cr.new_sub_path();
    for (cx, cy, angle) in [
        (x + w - r, y + r, -PI / 2.),
        (x + w - r, y + h - r, 0.),
        (x + r, y + h - r, PI / 2.),
        (x + r, y + r, PI),
    ] {
        cr.arc(cx, cy, r, angle, angle + PI / 2.);
    }
    cr.close_path();
}
