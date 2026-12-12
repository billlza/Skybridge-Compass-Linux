//! Present peer-provided link telemetry independently of the trusted device store.
use serde::{Deserialize, Serialize};
use skybridge_core::discovery::DiscoveredDevice;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerSignalPreferences {
    pub show: bool,
    pub sort: bool,
    pub minimum_dbm: Option<i16>,
    pub history_percent: u8,
}

impl Default for PeerSignalPreferences {
    fn default() -> Self {
        Self {
            show: true,
            sort: true,
            minimum_dbm: Some(-80),
            history_percent: 60,
        }
    }
}

/// UI-owned history is discarded when a device disappears, stops advertising a
/// reading, changes signer, or has no fresh sample within two minutes.
#[derive(Default)]
pub struct PeerSignals {
    previous: HashMap<(String, String), (Instant, f64)>,
}

impl PeerSignals {
    pub fn display(
        &mut self,
        devices: &[DiscoveredDevice],
        prefs: PeerSignalPreferences,
    ) -> Vec<DiscoveredDevice> {
        let previous = std::mem::take(&mut self.previous);
        let mut rows = Vec::with_capacity(devices.len());
        let history = f64::from(prefs.history_percent) / 100.0;
        for device in devices {
            let mut row = device.clone();
            if let Some(signal) = row.advertised_signal.as_mut() {
                if !row.public_key_fingerprint.is_empty() {
                    let key = (row.device_id.clone(), row.public_key_fingerprint.clone());
                    if let Some(&(when, percent)) = previous.get(&key)
                        && let Some(age) = row.last_seen.checked_duration_since(when)
                        && age <= Duration::from_secs(120)
                    {
                        // Repainting after another device changed is not a new sample.
                        signal.percent = if age.is_zero() {
                            percent
                        } else {
                            percent * history + signal.percent * (1. - history)
                        };
                    }
                    self.previous.insert(key, (row.last_seen, signal.percent));
                }
                if let (Some(dbm), Some(minimum)) = (signal.rssi_dbm, prefs.minimum_dbm)
                    && dbm < minimum
                {
                    continue;
                }
            }
            rows.push(row);
        }
        if prefs.sort && rows.iter().any(|row| row.advertised_signal.is_some()) {
            rows.sort_by(|a, b| {
                match (a.advertised_signal, b.advertised_signal) {
                    (Some(a), Some(b)) => b.percent.total_cmp(&a.percent),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                }
                .then_with(|| a.name.cmp(&b.name))
            });
        }
        if !prefs.show {
            for row in &mut rows {
                row.advertised_signal = None;
            }
        }
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use skybridge_core::discovery::{AdvertisedSignal, Platform};

    #[test]
    fn signal_history_is_per_identity_never_replayed_on_repaint_and_does_not_filter_absent_readings()
     {
        let mut signals = PeerSignals::default();
        let prefs = PeerSignalPreferences::default();
        let base = |name: &str| {
            DiscoveredDevice::new(name.into(), name.into(), "1".repeat(64), Platform::MacOS)
        };
        let mut row = base("nearby");
        let missing = base("unknown");
        let mut weak = base("weak");
        weak.advertised_signal = Some(AdvertisedSignal {
            percent: 20.,
            rssi_dbm: Some(-86),
        });
        row.advertised_signal = Some(AdvertisedSignal {
            percent: 40.,
            rssi_dbm: None,
        });
        let rows = signals.display(&[missing.clone(), weak.clone(), row.clone()], prefs);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].device_id, "nearby");
        assert_eq!(rows[1].device_id, "unknown");
        row.advertised_signal.as_mut().unwrap().percent = 90.;
        row.last_seen += Duration::from_secs(1);
        for _ in 0..2 {
            let result = signals.display(std::slice::from_ref(&row), prefs);
            assert_eq!(result[0].advertised_signal.unwrap().percent, 60.);
        }
        row.public_key_fingerprint = "2".repeat(64);
        row.last_seen += Duration::from_secs(1);
        let next = signals.display(std::slice::from_ref(&row), prefs);
        assert_eq!(next[0].advertised_signal.unwrap().percent, 90.);
        let all = signals.display(
            &[missing, weak, row],
            PeerSignalPreferences {
                sort: false,
                show: false,
                minimum_dbm: None,
                ..prefs
            },
        );
        assert_eq!(all[0].device_id, "unknown");
        assert_eq!(all.len(), 3);
        assert!(all.iter().all(|row| row.advertised_signal.is_none()));
        signals.display(&[], prefs);
        assert!(signals.previous.is_empty());
    }
}
