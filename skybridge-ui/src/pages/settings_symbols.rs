//! Resolution-independent outlines shared by the category list and permission rows.
use gtk4::{self as gtk, cairo, prelude::*};
use std::f64::consts::{FRAC_PI_2, PI, TAU};

#[derive(Clone, Copy)]
pub(super) enum Symbol {
    Network,
    Device,
    Transfers,
    Remote,
    Monitoring,
    Security,
    Advanced,
    WiFi,
    Bluetooth,
    Location,
    Export,
    Import,
    Reset,
}

pub(super) fn icon(kind: Symbol, size: i32) -> gtk::DrawingArea {
    let area = gtk::DrawingArea::new();
    area.set_halign(gtk::Align::Center);
    area.set_valign(gtk::Align::Center);
    crate::theme::register_scaled_size(&area, Some(size), Some(size));
    area.set_draw_func(move |area, cr, w, h| {
        let scale = f64::from(w.min(h)) / 24.;
        cr.translate(
            (f64::from(w) - 24. * scale) / 2.,
            (f64::from(h) - 24. * scale) / 2.,
        );
        cr.scale(scale, scale);
        let ink = area.color();
        cr.set_source_rgba(
            ink.red().into(),
            ink.green().into(),
            ink.blue().into(),
            ink.alpha().into(),
        );
        cr.set_line_cap(cairo::LineCap::Round);
        cr.set_line_join(cairo::LineJoin::Round);
        cr.set_line_width(1.7);
        let stroke = |points: &[(f64, f64)]| {
            cr.move_to(points[0].0, points[0].1);
            for p in &points[1..] {
                cr.line_to(p.0, p.1);
            }
            let _ = cr.stroke();
        };
        let ring = |x: f64, y: f64, r: f64| {
            cr.new_sub_path();
            cr.arc(x, y, r, 0., TAU);
            let _ = cr.stroke();
        };
        let rounded = |x: f64, y: f64, w: f64, h: f64, r: f64| {
            cr.new_sub_path();
            cr.arc(x + w - r, y + r, r, -FRAC_PI_2, 0.);
            cr.arc(x + w - r, y + h - r, r, 0., FRAC_PI_2);
            cr.arc(x + r, y + h - r, r, FRAC_PI_2, PI);
            cr.arc(x + r, y + r, r, PI, PI + FRAC_PI_2);
            cr.close_path();
            let _ = cr.stroke();
        };
        match kind {
            Symbol::Network => {
                ring(12., 12., 9.);
                cr.move_to(12., 3.);
                cr.curve_to(6.5, 7., 6.5, 17., 12., 21.);
                cr.curve_to(17.5, 17., 17.5, 7., 12., 3.);
                let _ = cr.stroke();
                stroke(&[(3.5, 12.), (20.5, 12.)]);
                for y in [7.6, 16.4] {
                    stroke(&[(5., y), (19., y)]);
                }
            }
            Symbol::Device => {
                rounded(3., 3.5, 18., 10., 2.4);
                stroke(&[(6.6, 10.2), (9.3, 10.2)]);
                cr.move_to(12., 13.7);
                cr.line_to(12., 17.);
                let _ = cr.stroke();
                stroke(&[(5., 19.3), (9.4, 19.3)]);
                stroke(&[(14.6, 19.3), (19., 19.3)]);
                ring(12., 19.3, 2.25);
            }
            Symbol::Transfers => {
                stroke(&[
                    (11.6, 18.2),
                    (3.8, 18.2),
                    (3., 17.4),
                    (3., 6.),
                    (4., 5.),
                    (9., 5.),
                    (11., 7.5),
                    (19., 7.5),
                    (20., 8.5),
                    (20., 10.8),
                ]);
                ring(17.7, 16.9, 3.7);
                ring(17.7, 16.9, 1.2);
                for k in 0..8 {
                    let a = TAU * f64::from(k) / 8.;
                    stroke(&[
                        (17.7 + 3.7 * a.cos(), 16.9 + 3.7 * a.sin()),
                        (17.7 + 4.9 * a.cos(), 16.9 + 4.9 * a.sin()),
                    ]);
                }
            }
            Symbol::Remote => {
                rounded(2.6, 3.8, 18.8, 13.2, 2.);
                stroke(&[(12., 17.2), (12., 20.5)]);
                stroke(&[(7.8, 20.7), (16.2, 20.7)]);
            }
            Symbol::Monitoring => {
                stroke(&[(3., 4.), (3., 20.), (21.3, 20.)]);
                stroke(&[(5.8, 15.8), (10., 11.), (13.4, 13.5), (20., 6.8)]);
            }
            Symbol::Security => {
                cr.move_to(12., 2.4);
                cr.curve_to(9.6, 4.3, 6., 5.3, 3.8, 5.4);
                cr.line_to(4.3, 12.7);
                cr.curve_to(4.9, 17., 8.4, 20.4, 12., 21.7);
                cr.curve_to(16.4, 19.8, 19.3, 16.6, 19.8, 12.7);
                cr.line_to(20.2, 5.4);
                cr.curve_to(17.6, 5.1, 14.1, 4.1, 12., 2.4);
                cr.close_path();
                let _ = cr.stroke();
                cr.arc(12., 10.7, 2.1, PI, TAU);
                let _ = cr.stroke();
                rounded(8.8, 10.8, 6.4, 4.8, 1.);
            }
            Symbol::Advanced => {
                for (y, x) in [(5.5, 8.), (12., 16.), (18.5, 10.5)] {
                    stroke(&[(2.8, y), (x - 2., y)]);
                    stroke(&[(x + 2., y), (21.2, y)]);
                    ring(x, y, 1.9);
                }
            }
            Symbol::WiFi => {
                for r in [4.5, 8.5, 12.5] {
                    cr.new_sub_path();
                    cr.arc(12., 19., r, PI * 1.22, PI * 1.78);
                    let _ = cr.stroke();
                }
                cr.arc(12., 18.4, 1.3, 0., TAU);
                let _ = cr.fill();
            }
            Symbol::Bluetooth => {
                stroke(&[
                    (7., 6.8),
                    (16.8, 16.4),
                    (11.2, 21.6),
                    (11.2, 2.4),
                    (16.8, 7.6),
                    (7., 17.2),
                ]);
            }
            Symbol::Export | Symbol::Import => {
                stroke(&[
                    (7.5, 9.),
                    (4.5, 9.),
                    (4.5, 21.),
                    (19.5, 21.),
                    (19.5, 9.),
                    (16.5, 9.),
                ]);
                stroke(&[(12., 2.), (12., 15.)]);
                if matches!(kind, Symbol::Export) {
                    stroke(&[(8.2, 6.), (12., 2.), (15.8, 6.)]);
                } else {
                    stroke(&[(8.2, 11.), (12., 15.), (15.8, 11.)]);
                }
            }
            Symbol::Reset => {
                cr.arc(12., 13., 8., -0.7, PI * 1.45);
                let _ = cr.stroke();
                stroke(&[(10., 2.2), (13.5, 5.0), (10., 8.1)]);
            }
            Symbol::Location => {
                stroke(&[(3., 11.5), (21., 3.), (13.5, 21.), (11.4, 13.), (3., 11.5)]);
            }
        }
    });
    area
}
