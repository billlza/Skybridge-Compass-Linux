//! Bounded DNS-SD catalogue for display. Its entries carry no SkyBridge identity or connection authority.
use mdns_sd::{DaemonStatus, ServiceDaemon, ServiceEvent};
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

/// Browse one published service type without opening a connection to any peer.
pub fn scan_catalog(
    kind: &str,
    budget: Duration,
    cancelled: &AtomicBool,
) -> Result<Vec<CatalogService>, String> {
    let kind = service_type(kind)?;
    if budget.is_zero() || budget > Duration::from_secs(120) {
        return Err("invalid discovery deadline".into());
    }
    let daemon = ServiceDaemon::new().map_err(|e| e.to_string())?;
    let result = (|| {
        let events = daemon.browse(&kind).map_err(|e| e.to_string())?;
        let end = Instant::now() + budget;
        let mut entries = BTreeMap::new();
        while !cancelled.load(Ordering::Acquire) && Instant::now() < end {
            let wait =
                (end.saturating_duration_since(Instant::now())).min(Duration::from_millis(100));
            match events.recv_timeout(wait) {
                Ok(ServiceEvent::ServiceResolved(info)) => {
                    let full = info.get_fullname();
                    let suffix = format!(".{kind}");
                    let Some(at) = full.len().checked_sub(suffix.len()) else {
                        continue;
                    };
                    let Some((name, actual)) = full.split_at_checked(at) else {
                        continue;
                    };
                    if !actual.eq_ignore_ascii_case(&suffix) {
                        continue;
                    }
                    let safe = |s: &str| {
                        s.chars()
                            .filter(|ch| !ch.is_control())
                            .take(100)
                            .collect::<String>()
                    };
                    let name = safe(name);
                    if name.is_empty() {
                        continue;
                    }
                    let key = full.to_ascii_lowercase();
                    if entries.len() >= 128 && !entries.contains_key(&key) {
                        return Err("discovery result limit reached".into());
                    }
                    entries.insert(
                        key,
                        CatalogService {
                            name,
                            model: info.get_property_val_str("model").map(safe),
                        },
                    );
                }
                Ok(ServiceEvent::ServiceRemoved(_, name)) => {
                    entries.remove(&name.to_ascii_lowercase());
                }
                Err(_) if events.is_disconnected() => {
                    return Err("DNS-SD service browser disconnected".into());
                }
                _ => {}
            }
        }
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
