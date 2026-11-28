use super::monitor::MonitorSnapshot;
use crate::settings::{MonitorChart, MonitorSettings};
use gtk4::cairo;
use std::{
    collections::VecDeque,
    fmt::Write,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

struct Sample {
    at: Instant,
    epoch_ms: Option<u128>,
    // Percent CPU, memory, disk; network Mb/s; temperature °C; fan RPM.
    metrics: [Option<f64>; 6],
}

#[derive(Default)]
pub(super) struct History {
    samples: VecDeque<Sample>,
}

impl History {
    pub fn push(&mut self, at: Instant, snap: &MonitorSnapshot, prefs: &MonitorSettings) {
        self.samples.push_back(Sample {
            at,
            epoch_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .map(|v| v.as_millis()),
            metrics: [
                snap.cpu_percent,
                snap.memory_percent,
                snap.disk_percent,
                snap.network_mbps,
                snap.thermal_c,
                snap.fan_rpm,
            ],
        });
        self.prune(at, prefs);
    }

    pub fn prune(&mut self, now: Instant, prefs: &MonitorSettings) {
        let budget = if prefs.optimize_memory {
            prefs.max_points.min(120)
        } else {
            prefs.max_points
        };
        while self.samples.len() > budget as usize
            || self.samples.front().is_some_and(|s| {
                now.saturating_duration_since(s.at).as_secs()
                    >= 86_400 * u64::from(prefs.history_days)
            })
        {
            self.samples.pop_front();
        }
    }

    pub fn clear(&mut self) {
        self.samples.clear();
    }

    pub fn csv(&self) -> String {
        let mut text = String::from(
            "utc_unix_ms,cpu_percent,memory_percent,disk_percent,network_mbps,temperature_c,fan_rpm\n",
        );
        for point in &self.samples {
            if let Some(timestamp) = point.epoch_ms {
                let _ = write!(text, "{timestamp}");
            }
            for metric in point.metrics {
                text.push(',');
                if let Some(value) = metric.filter(|v| v.is_finite()) {
                    let _ = write!(text, "{value:.3}");
                }
            }
            text.push('\n');
        }
        text
    }

    pub fn draw(
        &self,
        cr: &cairo::Context,
        width: i32,
        height: i32,
        prefs: &MonitorSettings,
    ) -> Result<(), cairo::Error> {
        if width < 2 || height < 2 || self.samples.is_empty() {
            return Ok(());
        }
        let w = f64::from(width);
        let h = f64::from(height);
        let count = self.samples.len();
        for (metric, visible, red, green, blue) in [
            (0, prefs.show_cpu, 0.22, 0.62, 1.),
            (1, prefs.show_memory, 0.72, 0.45, 0.95),
        ] {
            if !visible {
                continue;
            }
            cr.set_line_width(1.8);
            let mut segment = Vec::new();
            let paint = |points: &[(f64, f64)]| -> Result<(), cairo::Error> {
                let Some(&(x, y)) = points.first() else {
                    return Ok(());
                };
                cr.set_source_rgb(red, green, blue);
                if prefs.chart == MonitorChart::Bar {
                    let bar = (w / count as f64 / 2.).clamp(0.5, 5.);
                    for &(x, y) in points {
                        cr.rectangle((x + metric as f64 * bar).min(w - bar), y, bar, h - y);
                    }
                    return cr.fill();
                }
                cr.move_to(x, y);
                for &(x, y) in &points[1..] {
                    cr.line_to(x, y);
                }
                if points.len() == 1 {
                    cr.arc(x, y, 1.5, 0., std::f64::consts::TAU);
                    return cr.fill();
                }
                if prefs.chart == MonitorChart::Area {
                    cr.set_source_rgba(red, green, blue, 0.22);
                    cr.line_to(points[points.len() - 1].0, h);
                    cr.line_to(x, h);
                    cr.close_path();
                    cr.fill()?;
                    cr.set_source_rgb(red, green, blue);
                    cr.move_to(x, y);
                    for &(x, y) in &points[1..] {
                        cr.line_to(x, y);
                    }
                }
                cr.stroke()
            };
            for (index, sample) in self.samples.iter().enumerate() {
                if let Some(pct) = sample.metrics[metric].filter(|v| v.is_finite()) {
                    let x = (w - 2.) * index as f64 / count.saturating_sub(1).max(1) as f64 + 1.;
                    segment.push((x, (h - 2.) * (1. - pct.clamp(0., 100.) / 100.) + 1.));
                } else {
                    paint(&segment)?;
                    segment.clear();
                }
            }
            paint(&segment)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn memory_saving_limits_history_to_120_even_when_the_requested_point_count_is_higher() {
        let mut h = History::default();
        let mut p = MonitorSettings {
            max_points: 300,
            optimize_memory: false,
            ..Default::default()
        };
        let start = Instant::now();
        let empty = MonitorSnapshot::default();
        for i in 0..160 {
            h.push(start + std::time::Duration::from_secs(i), &empty, &p);
        }
        assert_eq!(h.samples.len(), 160);
        p.optimize_memory = true;
        h.push(start + std::time::Duration::from_secs(160), &empty, &p);
        assert_eq!(h.samples.len(), 120);
        p.max_points = 70;
        h.push(start + std::time::Duration::from_secs(161), &empty, &p);
        assert_eq!(h.samples.len(), 70);
    }
    #[test]
    fn history_bounds_prune_by_age_and_count_and_csv_leaves_missing_sensors_blank() {
        let mut h = History::default();
        let p = MonitorSettings {
            max_points: 50,
            history_days: 1,
            ..Default::default()
        };
        let now = Instant::now();
        let sample = MonitorSnapshot {
            cpu_percent: Some(42.),
            ..Default::default()
        };
        for n in 0..55 {
            h.push(now + std::time::Duration::from_secs(n), &sample, &p);
        }
        assert_eq!(h.csv().lines().count(), 51);
        assert!(h.csv().lines().skip(1).all(|s| s.ends_with(",42.000,,,,,")));
        h.prune(now + std::time::Duration::from_secs(86500), &p);
        assert_eq!(h.csv().lines().count(), 1);
        h.push(now, &sample, &p);
        h.clear();
        assert_eq!(h.csv().lines().count(), 1);
    }
}
