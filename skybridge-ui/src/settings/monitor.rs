use serde::{Deserialize, Serialize};
use std::{io, time::Duration};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MonitorChart {
    #[default]
    Line,
    Bar,
    Area,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SamplingPrecision {
    Low,
    #[default]
    Normal,
    High,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct MonitorSettings {
    pub realtime: bool,
    pub show_trends: bool,
    pub history_days: u32,
    pub max_points: u32,
    pub optimize_memory: bool,
    pub chart: MonitorChart,
    pub interval_seconds: u32,
    pub show_cpu: bool,
    pub show_memory: bool,
    pub show_network: bool,
    pub show_temperature: bool,
    pub show_disk: bool,
    pub show_fan: bool,
    pub temperature_alerts: bool,
    pub throttle_alerts: bool,
    pub fan_alerts: bool,
    pub disk_threshold: u32,
    pub fan_threshold: u32,
    pub alerts: bool,
    pub notify: bool,
    pub sound: bool,
    pub precision: SamplingPrecision,
    pub cpu_threshold: u32,
    pub memory_threshold: u32,
    pub temperature_threshold: u32,
}

impl Default for MonitorSettings {
    fn default() -> Self {
        Self {
            realtime: true,
            show_trends: true,
            history_days: 7,
            max_points: 300,
            optimize_memory: false,
            chart: MonitorChart::Line,
            interval_seconds: 1,
            show_cpu: true,
            show_memory: true,
            show_network: true,
            show_temperature: true,
            show_disk: true,
            show_fan: true,
            temperature_alerts: true,
            throttle_alerts: false,
            fan_alerts: false,
            disk_threshold: 90,
            fan_threshold: 6000,
            alerts: true,
            notify: true,
            sound: false,
            precision: SamplingPrecision::Normal,
            cpu_threshold: 80,
            memory_threshold: 85,
            temperature_threshold: 80,
        }
    }
}

impl MonitorSettings {
    pub const INTERVALS: [u32; 4] = [1, 5, 10, 30];

    pub(super) fn validate(&self) -> io::Result<()> {
        if !(1..=365).contains(&self.history_days)
            || !(50..=2000).contains(&self.max_points)
            || !Self::INTERVALS.contains(&self.interval_seconds)
            || !(50..=95).contains(&self.cpu_threshold)
            || !(50..=95).contains(&self.memory_threshold)
            || !(60..=95).contains(&self.temperature_threshold)
            || !(70..=95).contains(&self.disk_threshold)
            || !(2000..=8000).contains(&self.fan_threshold)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid monitoring interval or alert threshold",
            ));
        }
        Ok(())
    }

    pub fn refresh_due(&self, elapsed: Option<Duration>) -> bool {
        self.realtime
            && elapsed.is_none_or(|elapsed| {
                elapsed
                    >= Duration::from_millis(
                        u64::from(self.interval_seconds)
                            * match self.precision {
                                SamplingPrecision::Low => 2000,
                                SamplingPrecision::Normal => 1000,
                                SamplingPrecision::High => 500,
                            },
                    )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::AppSettings;

    #[test]
    fn monitor_settings_read_existing_files_and_reject_invalid_intervals() {
        let mut old = serde_json::to_value(AppSettings::default()).unwrap();
        old.as_object_mut().unwrap().remove("monitoring");
        old["appearance"]
            .as_object_mut()
            .unwrap()
            .remove("top_bar_location");
        let mut restored: AppSettings = serde_json::from_value(old).unwrap();
        assert_eq!(restored.monitoring, MonitorSettings::default());
        assert!(restored.appearance.top_bar_location);
        restored.monitoring.interval_seconds = 10;
        assert!(
            !restored
                .monitoring
                .refresh_due(Some(Duration::from_secs(9)))
        );
        assert!(
            restored
                .monitoring
                .refresh_due(Some(Duration::from_secs(10)))
        );
        restored.monitoring.realtime = false;
        assert!(!restored.monitoring.refresh_due(None));
        restored.monitoring.interval_seconds = 0;
        assert!(restored.validate().is_err());
    }
}
