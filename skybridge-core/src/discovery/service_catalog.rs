//! Bounded DNS-SD catalogue for display. Its entries carry no SkyBridge identity or connection authority.
use mdns_sd::{DaemonEvent, DaemonStatus, ServiceDaemon, ServiceEvent};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

/// A service name and its optional advertised model, suitable for a local list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogService {
    /// The DNS-SD instance label, with control characters removed.
    pub name: String,
    /// Model text from the DNS-SD TXT record.
    pub model: Option<String>,
}

/// Normalize a DNS-SD registration type in the local domain.
pub fn service_type(input: &str) -> Result<String, String> {
    let input = input.trim();
    let text = input
        .strip_suffix('.')
        .unwrap_or(input)
        .to_ascii_lowercase();
    let parts = text.strip_suffix(".local").unwrap_or(&text);
    let (name, transport) = parts.split_once('.').ok_or("invalid DNS-SD service type")?;
    let name = name
        .strip_prefix('_')
        .ok_or("service names must begin with an underscore")?;
    if !(1..=15).contains(&name.len())
        || !name.bytes().any(|b| b.is_ascii_alphabetic())
        || name.starts_with('-')
        || name.ends_with('-')
        || name.contains("--")
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        || !matches!(transport, "_udp" | "_tcp")
    {
        return Err("invalid DNS-SD service type".into());
    }
    Ok(format!("_{name}.{transport}.local."))
}

/// Receiver labels are display hints. They carry no authority to open a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiverKind {
    /// Advertised Apple TV model or name.
    AppleTv,
    /// Advertised HomePod model or name.
    HomePod,
    /// Other AirPlay or RAOP registration.
    Other,
}
impl CatalogService {
    /// Classify a local advertisement without turning its name into an identity.
    pub fn receiver_kind(&self) -> ReceiverKind {
        let model = self
            .model
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let label = self.name.to_ascii_lowercase();
        if model.starts_with("appletv") {
            ReceiverKind::AppleTv
        } else if model.starts_with("audioaccessory") || model.starts_with("homepod") {
            ReceiverKind::HomePod
        } else if label.contains("apple tv") {
            ReceiverKind::AppleTv
        } else if label.contains("homepod") {
            ReceiverKind::HomePod
        } else {
            ReceiverKind::Other
        }
    }
}

const RECEIVERS: [&str; 4] = [
    "_airplay._tcp.local.",
    "_raop._tcp.local.",
    "_companion-link._tcp.local.",
    "_homekit._tcp.local.",
];

fn label(text: &str) -> String {
    text.chars().filter(|ch|!ch.is_control() && !matches!(ch,'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}'|'\u{200b}'..='\u{200f}'|'\u{061c}'|'\u{feff}'))
        .take(100).collect::<String>().trim().to_owned()
}

fn advertisement(
    kind: &str,
    full: &str,
    model: Option<&str>,
    receivers: bool,
) -> Option<CatalogService> {
    let suffix = format!(".{kind}");
    let (name, actual) = full.split_at_checked(full.len().checked_sub(suffix.len())?)?;
    if !actual.eq_ignore_ascii_case(&suffix) {
        return None;
    }
    let name = if receivers
        && kind == RECEIVERS[1]
        && let Some((prefix, pretty)) = name.split_once('@')
        && prefix.len() == 12
        && prefix.bytes().all(|c| c.is_ascii_hexdigit())
    {
        pretty
    } else {
        name
    };
    let row = CatalogService {
        name: label(name),
        model: model.map(label).filter(|s| !s.is_empty()),
    };
    if row.name.is_empty()
        || (receivers
            && !RECEIVERS[..2].contains(&kind)
            && row.receiver_kind() == ReceiverKind::Other)
    {
        return None;
    }
    Some(row)
}

fn merge_receiver_labels(rows: impl IntoIterator<Item = CatalogService>) -> Vec<CatalogService> {
    let mut labels = BTreeMap::new();
    for row in rows {
        let entry = labels
            .entry(row.name.to_lowercase())
            .or_insert_with(|| row.clone());
        if entry.receiver_kind() == ReceiverKind::Other
            && row.receiver_kind() != ReceiverKind::Other
        {
            *entry = row;
        }
    }
    labels.into_values().collect()
}

/// Browse all four media service registrations using a shared deadline.
pub fn scan_airplay(
    budget: Duration,
    cancelled: &AtomicBool,
) -> Result<Vec<CatalogService>, String> {
    scan(&RECEIVERS, budget, cancelled, true).map(merge_receiver_labels)
}

/// Browse one published service type without opening a connection to any peer.
pub fn scan_catalog(
    kind: &str,
    budget: Duration,
    cancelled: &AtomicBool,
) -> Result<Vec<CatalogService>, String> {
    scan(&[&service_type(kind)?], budget, cancelled, false)
}

fn scan(
    kinds: &[&str],
    budget: Duration,
    cancelled: &AtomicBool,
    receivers: bool,
) -> Result<Vec<CatalogService>, String> {
    if kinds.is_empty() || budget.is_zero() || budget > Duration::from_secs(120) {
        return Err("invalid discovery deadline or service type".into());
    }
    if cancelled.load(Ordering::Acquire) {
        return Err("discovery cancelled".into());
    }
    let daemon = ServiceDaemon::new().map_err(|e| e.to_string())?;
    receive(daemon, kinds, budget, cancelled, receivers)
}

fn receive(
    daemon: ServiceDaemon,
    kinds: &[&str],
    budget: Duration,
    cancelled: &AtomicBool,
    receivers: bool,
) -> Result<Vec<CatalogService>, String> {
    let result = (|| {
        let health = daemon.monitor().map_err(|e| e.to_string())?;
        let check_health = || -> Result<(), String> {
            if cancelled.load(Ordering::Acquire) {
                return Err("discovery cancelled".into());
            }
            for event in health.try_iter() {
                if let DaemonEvent::Error(e) = event {
                    return Err(format!("DNS-SD service browser: {e}"));
                }
            }
            if health.is_disconnected() {
                return Err("DNS-SD monitor disconnected".into());
            }
            Ok(())
        };
        check_health()?;
        let end = Instant::now() + budget;
        let mut streams = Vec::with_capacity(kinds.len());
        for &kind in kinds {
            streams.push((kind, daemon.browse(kind).map_err(|e| e.to_string())?));
        }
        let mut entries = BTreeMap::new();
        while Instant::now() < end {
            for (kind, events) in &streams {
                check_health()?;
                let wait = end
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(50));
                if wait.is_zero() {
                    break;
                }
                let first = match events.recv_timeout(wait) {
                    Ok(e) => e,
                    Err(_) if events.is_disconnected() => {
                        return Err("DNS-SD service browser disconnected".into());
                    }
                    Err(_) => continue,
                };
                for event in std::iter::once(first).chain(events.try_iter().take(127)) {
                    match event {
                        ServiceEvent::ServiceResolved(info) => {
                            let full = info.get_fullname();
                            let model = info
                                .get_property_val_str("model")
                                .filter(|s| !s.trim().is_empty())
                                .or_else(|| info.get_property_val_str("am"));
                            let key = full.to_ascii_lowercase();
                            let Some(row) = advertisement(kind, full, model, receivers) else {
                                entries.remove(&key);
                                continue;
                            };
                            if entries.len() >= 128 && !entries.contains_key(&key) {
                                return Err("discovery result limit reached".into());
                            }
                            entries.insert(key, row);
                        }
                        ServiceEvent::ServiceRemoved(_, name) => {
                            entries.remove(&name.to_ascii_lowercase());
                        }
                        _ => {}
                    }
                }
            }
        }
        check_health()?;
        Ok(entries.into_values().collect())
    })();
    let shutdown = daemon
        .shutdown()
        .map_err(|e| e.to_string())
        .and_then(|reply| match reply.recv_timeout(Duration::from_secs(2)) {
            Ok(DaemonStatus::Shutdown) => Ok(()),
            Ok(_) => Err("DNS-SD browser did not shut down".into()),
            Err(e) => Err(e.to_string()),
        });
    match (result, shutdown) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(e), Ok(())) | (Ok(_), Err(e)) => Err(e),
        (Err(e), Err(close)) => Err(format!("{e}; {close}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn receiver_directory_only_projects_safe_deduplicated_labels() {
        let inputs = [
            (0, "Office", Some("AppleTV14,1")),
            (1, "112233445566@Office", None),
            (1, "334455667788@Study", Some("AudioAccessory5,1")),
            (2, "Dining HomePod", None),
            (3, "Unknown accessory", None),
            (0, "Other\nReceiver\u{202e}", None),
            (3, "Living room Apple TV", None),
        ];
        let labels = merge_receiver_labels(inputs.into_iter().filter_map(|(i, name, model)| {
            let kind = RECEIVERS[i];
            advertisement(kind, &format!("{name}.{kind}"), model, true)
        }));
        assert_eq!(
            labels.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
            [
                "Dining HomePod",
                "Living room Apple TV",
                "Office",
                "OtherReceiver",
                "Study"
            ]
        );
        assert_eq!(
            labels
                .iter()
                .filter(|r| r.receiver_kind() == ReceiverKind::AppleTv)
                .count(),
            2
        );
        assert_eq!(
            labels
                .iter()
                .filter(|r| r.receiver_kind() == ReceiverKind::HomePod)
                .count(),
            2
        );
        assert!(advertisement(RECEIVERS[0], "x._raop._tcp.local.", None, true).is_none());
        assert!(
            advertisement(RECEIVERS[0], "x._airplay._tcp.local.invalid.", None, true).is_none()
        );
        assert!(scan_airplay(Duration::from_secs(1), &AtomicBool::new(true)).is_err());
    }
    #[test]
    fn custom_service_types_are_bounded_local_registrations() {
        assert_eq!(
            service_type(" _AirPlay._TCP ").unwrap(),
            "_airplay._tcp.local."
        );
        for bad in [
            "_x._tcp.example.org",
            "_x._tcp.local.example",
            "*.local",
            "_1._udp",
            "_bad--name._tcp",
            "_too-long-service-name._udp",
            "_a._other",
            "_a._tcp..bad",
        ] {
            assert!(service_type(bad).is_err(), "{bad}");
        }
    }
}
