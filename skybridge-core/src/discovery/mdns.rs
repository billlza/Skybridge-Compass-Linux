//! mDNS Discovery
//!
//! mDNS/Bonjour service for device discovery.

use mdns_sd::{ResolvedService, ScopedIp, ServiceDaemon, ServiceEvent, ServiceInfo};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tracing::{debug, error, info, warn};

use super::types::{DeviceCapability, DiscoveredDevice, Platform, txt_fields};
use crate::device_id::{is_valid_legacy_remote_device_id, validate_local_device_id};

const BONJOUR_ADVERTISEMENT_VERSION: &str = "2";
const STRONG_OWNER_AUTHENTICATION_TXT_KEY: &str = "hs_soa";
const BONJOUR_MAXIMUM_TXT_WIRE_BYTES: usize = 200;
const BONJOUR_MAXIMUM_ACCEPTED_TXT_WIRE_BYTES: usize = 1_300;
pub(super) const MDNS_OPERATION_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_DISCOVERED_MDNS_DEVICES: usize = 256;
const MAX_MDNS_SERVICES_PER_DEVICE: usize = 8;
const MAX_MDNS_ADDRESSES_PER_SERVICE: usize = 64;
const MAX_MDNS_SERVICE_INDEX_ENTRIES: usize =
    MAX_DISCOVERED_MDNS_DEVICES * MAX_MDNS_SERVICES_PER_DEVICE;

const CANONICAL_BASE_TXT_KEYS: [&str; 4] = [
    txt_fields::VERSION,
    txt_fields::DEVICE_ID,
    txt_fields::PUB_KEY_FP,
    txt_fields::PLATFORM,
];
const CANONICAL_CONTROL_TXT_KEYS: [&str; 5] = [
    txt_fields::VERSION,
    txt_fields::DEVICE_ID,
    txt_fields::PUB_KEY_FP,
    txt_fields::PLATFORM,
    STRONG_OWNER_AUTHENTICATION_TXT_KEY,
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum AdvertisementError {
    UnsupportedVersion(String),
    InvalidVersion2FieldSet,
    InvalidDeviceId,
    InvalidPublicKeyFingerprint,
    InvalidPlatform,
    InvalidStrongOwnerAuthentication,
    InvalidServicePort,
    InvalidServiceName,
    InvalidServiceAddress,
    AddressCapacityExceeded,
    MissingIpv6Scope,
    InvalidTxtField,
    RecordTooLarge { actual: usize, maximum: usize },
}

impl fmt::Display for AdvertisementError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(version) => {
                write!(
                    formatter,
                    "unsupported Bonjour advertisement version {version}"
                )
            }
            Self::InvalidVersion2FieldSet => {
                formatter.write_str("invalid Bonjour version-2 field set")
            }
            Self::InvalidDeviceId => formatter.write_str("invalid Bonjour deviceId"),
            Self::InvalidPublicKeyFingerprint => formatter.write_str("invalid Bonjour pubKeyFP"),
            Self::InvalidPlatform => formatter.write_str("invalid Bonjour platform"),
            Self::InvalidStrongOwnerAuthentication => {
                formatter.write_str("invalid Bonjour hs_soa control claim")
            }
            Self::InvalidServicePort => formatter.write_str("Bonjour SRV port is zero"),
            Self::InvalidServiceName => {
                formatter.write_str("invalid Bonjour service instance name")
            }
            Self::InvalidServiceAddress => formatter.write_str("invalid Bonjour service address"),
            Self::AddressCapacityExceeded => {
                formatter.write_str("Bonjour service exceeds the resolved-address capacity")
            }
            Self::MissingIpv6Scope => {
                formatter.write_str("link-local IPv6 address has no interface scope")
            }
            Self::InvalidTxtField => formatter.write_str("invalid Bonjour TXT key or UTF-8 value"),
            Self::RecordTooLarge { actual, maximum } => write!(
                formatter,
                "Bonjour TXT record is {actual} bytes; maximum is {maximum} bytes"
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdvertisementGeneration {
    Version2,
    Legacy,
}

fn is_valid_public_key_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn canonical_platform_token(platform: Platform) -> Option<&'static str> {
    match platform {
        Platform::MacOS => Some("macos"),
        Platform::IOS => Some("ios"),
        Platform::IPadOS => Some("ipados"),
        Platform::Android => Some("android"),
        Platform::Windows => Some("windows"),
        Platform::Linux | Platform::Ubuntu => Some("linux"),
        Platform::Unknown => None,
    }
}

fn canonical_platform(value: &str) -> Option<Platform> {
    match value {
        "macos" => Some(Platform::MacOS),
        "ios" => Some(Platform::IOS),
        "ipados" => Some(Platform::IPadOS),
        "android" => Some(Platform::Android),
        "windows" => Some(Platform::Windows),
        "linux" => Some(Platform::Linux),
        _ => None,
    }
}

fn txt_wire_size(fields: &HashMap<String, String>) -> usize {
    fields
        .iter()
        .map(|(key, value)| 1 + key.len() + 1 + value.len())
        .sum()
}

fn exact_txt_fields(properties: &mdns_sd::TxtProperties) -> HashMap<String, String> {
    properties
        .iter()
        .map(|property| (property.key().to_string(), property.val_str().to_string()))
        .collect()
}

fn validate_txt_properties(properties: &mdns_sd::TxtProperties) -> Result<(), AdvertisementError> {
    let mut seen = HashSet::new();
    let mut wire_bytes = 0;
    for property in properties.iter() {
        let key = property.key();
        let value = property.val().ok_or(AdvertisementError::InvalidTxtField)?;
        if key.is_empty()
            || key.len() > 63
            || !key
                .bytes()
                .all(|byte| (b'!'..=b'~').contains(&byte) && byte != b'=')
            || value.is_empty()
            || std::str::from_utf8(value).is_err()
            || !seen.insert(key.to_ascii_lowercase())
            || key.len() + 1 + value.len() > 255
        {
            return Err(AdvertisementError::InvalidTxtField);
        }
        wire_bytes += 1 + key.len() + 1 + value.len();
        if wire_bytes > BONJOUR_MAXIMUM_ACCEPTED_TXT_WIRE_BYTES {
            return Err(AdvertisementError::RecordTooLarge {
                actual: wire_bytes,
                maximum: BONJOUR_MAXIMUM_ACCEPTED_TXT_WIRE_BYTES,
            });
        }
    }
    Ok(())
}

fn validate_service_instance_name(name: &str) -> Result<(), AdvertisementError> {
    if name.trim().is_empty() || name.len() > 63 || name.chars().any(char::is_control) {
        Err(AdvertisementError::InvalidServiceName)
    } else {
        Ok(())
    }
}

fn classify_advertisement(
    properties: &mdns_sd::TxtProperties,
) -> Result<AdvertisementGeneration, AdvertisementError> {
    let version_property = properties
        .iter()
        .find(|property| property.key().eq_ignore_ascii_case(txt_fields::VERSION));
    let Some(version_property) = version_property else {
        return Ok(AdvertisementGeneration::Legacy);
    };

    match version_property.val_str() {
        BONJOUR_ADVERTISEMENT_VERSION => Ok(AdvertisementGeneration::Version2),
        "1" | "1.0" | "1.0.0" => Ok(AdvertisementGeneration::Legacy),
        version => Err(AdvertisementError::UnsupportedVersion(version.to_string())),
    }
}

fn get_txt_value(properties: &mdns_sd::TxtProperties, keys: &[&str]) -> Option<String> {
    for &key in keys {
        if let Some(value) = properties.get_property_val_str(key) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Parse optional telemetry only after the advertisement's mandatory fields
/// have passed validation. Preserve the closed v2 field set.
fn advertised_signal(properties: &mdns_sd::TxtProperties) -> Option<super::AdvertisedSignal> {
    fn unique<'a>(
        properties: &'a mdns_sd::TxtProperties,
        keys: &[&str],
    ) -> Result<Option<&'a str>, ()> {
        let mut result: Option<&str> = None;
        for item in properties
            .iter()
            .filter(|p| keys.iter().any(|key| key.eq_ignore_ascii_case(p.key())))
        {
            let value = item.val_str().trim();
            if value.is_empty() {
                continue;
            }
            if result.is_some_and(|seen| !seen.eq_ignore_ascii_case(value)) {
                return Err(());
            }
            result = Some(value);
        }
        Ok(result)
    }
    let raw = unique(properties, &["rssi", "wifiRSSI", "wifi_rssi"]).ok()?;
    let rssi_dbm = raw.and_then(|s| {
        let lower = s.to_ascii_lowercase();
        let n = lower
            .strip_suffix("dbm")
            .unwrap_or(&lower)
            .trim()
            .parse::<f64>()
            .ok()?;
        (-127.0..=-1.0).contains(&n).then(|| n.round() as i16)
    });
    let unit = unique(properties, &["signalUnit", "signal_unit"]).ok()?;
    let explicit = unique(
        properties,
        &[
            "signalStrength",
            "signal_strength",
            "signal",
            "signalPercent",
            "signal_percent",
            "signalFraction",
            "signal_fraction",
        ],
    )
    .ok()?
    .filter(|_| !unit.is_some_and(|u| u.eq_ignore_ascii_case("dbm")))
    .and_then(|s| s.strip_suffix('%').unwrap_or(s).trim().parse::<f64>().ok())
    .filter(|v| (0.0..=100.0).contains(v))
    .map(|v| if v <= 1.0 { v * 100.0 } else { v });
    let percent = explicit
        .or_else(|| rssi_dbm.map(|dbm| f64::from(dbm.clamp(-100, -30) + 100) * 100.0 / 70.0))?;
    Some(super::AdvertisedSignal { percent, rssi_dbm })
}

/// mDNS service types
pub const SERVICE_TYPE: &str = "_skybridge._tcp.local.";
pub const QUIC_SERVICE_TYPE: &str = "_skybridge._udp.local.";
pub const REMOTE_SERVICE_TYPE: &str = "_skybridge-rd._tcp.local.";
pub const TRANSFER_SERVICE_TYPE: &str = "_skybridge-xfer._tcp.local.";
pub const LEGACY_REMOTE_SERVICE_TYPE: &str = "_skybridge-remote._tcp.local.";
pub const LEGACY_TRANSFER_SERVICE_TYPE: &str = "_skybridge-transfer._tcp.local.";

const BROWSE_SERVICE_TYPES: [&str; 6] = [
    SERVICE_TYPE,
    QUIC_SERVICE_TYPE,
    REMOTE_SERVICE_TYPE,
    TRANSFER_SERVICE_TYPE,
    LEGACY_REMOTE_SERVICE_TYPE,
    LEGACY_TRANSFER_SERVICE_TYPE,
];

/// Callback type for device discovery
pub type DeviceDiscoveredCallback = Arc<dyn Fn(&DiscoveredDevice) + Send + Sync>;

/// Callback type for device removal
pub type DeviceRemovedCallback = Arc<dyn Fn(&str) + Send + Sync>;

fn remaining_shutdown_budget(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

fn unregister_fullnames_until<Unregister>(
    fullnames: Vec<String>,
    deadline: Instant,
    mut unregister: Unregister,
) -> (Vec<String>, Vec<String>)
where
    Unregister: FnMut(&str, Duration) -> Result<(), mdns_sd::Error>,
{
    let mut failed_fullnames = Vec::new();
    let mut failures = Vec::new();
    for fullname in fullnames {
        let remaining = remaining_shutdown_budget(deadline);
        if let Err(error) = unregister(&fullname, remaining) {
            failures.push(format!("{fullname}: {error}"));
            failed_fullnames.push(fullname);
        }
    }
    (failed_fullnames, failures)
}

fn shutdown_advertisements_until<Unregister, Shutdown>(
    fullnames: Vec<String>,
    deadline: Instant,
    unregister: Unregister,
    mut shutdown: Shutdown,
) -> Vec<String>
where
    Unregister: FnMut(&str, Duration) -> Result<(), mdns_sd::Error>,
    Shutdown: FnMut(Duration) -> Result<(), mdns_sd::Error>,
{
    let (_, mut failures) = unregister_fullnames_until(fullnames, deadline, unregister);
    let remaining = remaining_shutdown_budget(deadline);
    if let Err(error) = shutdown(remaining) {
        failures.push(format!("daemon: {error}"));
    }
    failures
}

fn spawn_mdns_event_worker<Event, Receive, Handle>(
    cancellation: Arc<AtomicBool>,
    mut receive: Receive,
    mut handle: Handle,
) -> std::io::Result<std::thread::JoinHandle<()>>
where
    Event: Send + 'static,
    Receive: FnMut() -> Result<Event, String> + Send + 'static,
    Handle: FnMut(Event) + Send + 'static,
{
    std::thread::Builder::new()
        .name("sky-mdns-browse".to_string())
        .spawn(move || {
            loop {
                if cancellation.load(Ordering::Acquire) {
                    break;
                }
                match receive() {
                    Ok(event) => {
                        if cancellation.load(Ordering::Acquire) {
                            break;
                        }
                        handle(event);
                    }
                    Err(error) => {
                        if !cancellation.load(Ordering::Acquire) {
                            error!(%error, "mDNS browser receive worker failed");
                        }
                        break;
                    }
                }
            }
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServiceKind {
    Control,
    Quic,
    Remote,
    Transfer,
    Unknown,
}

impl ServiceKind {
    fn from_service_type(service_type: &str) -> Self {
        let normalized = service_type
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let application_type = normalized.strip_suffix(".local").unwrap_or(&normalized);

        match application_type {
            "_skybridge._tcp" => Self::Control,
            "_skybridge._udp" => Self::Quic,
            "_skybridge-rd._tcp" | "_skybridge-remote._tcp" => Self::Remote,
            "_skybridge-xfer._tcp" | "_skybridge-transfer._tcp" => Self::Transfer,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone)]
struct ServiceIndexEntry {
    device: DiscoveredDevice,
    kind: ServiceKind,
}

#[derive(Clone)]
struct LocalDiscoveryIdentity {
    device_id: String,
    public_key_fingerprint: String,
}

impl LocalDiscoveryIdentity {
    fn from_device(device: &DiscoveredDevice) -> Self {
        Self {
            device_id: device.device_id.clone(),
            public_key_fingerprint: device.public_key_fingerprint.clone(),
        }
    }

    fn matches(&self, candidate: &DiscoveredDevice) -> bool {
        // Mirror the shared Apple SelfDeviceIdentityPolicy: names and platform
        // labels are presentation metadata, never evidence that a peer is self.
        self.device_id.eq_ignore_ascii_case(&candidate.device_id)
            || (!self.public_key_fingerprint.is_empty()
                && self
                    .public_key_fingerprint
                    .eq_ignore_ascii_case(&candidate.public_key_fingerprint))
    }
}

enum DeviceChange {
    Updated(Box<DiscoveredDevice>),
    Removed(String),
}

/// mDNS browser
pub struct MdnsBrowser {
    daemon: ServiceDaemon,
    discovered: Arc<RwLock<HashMap<String, DiscoveredDevice>>>,
    service_index_by_fullname: Arc<RwLock<HashMap<String, ServiceIndexEntry>>>,
    local_identity: Arc<parking_lot::RwLock<Option<LocalDiscoveryIdentity>>>,
    on_discovered: Option<DeviceDiscoveredCallback>,
    on_removed: Option<DeviceRemovedCallback>,
    cancellation: Arc<AtomicBool>,
    shutdown_requested: bool,
}

impl MdnsBrowser {
    fn index_service(
        index: &mut HashMap<String, ServiceIndexEntry>,
        fullname: String,
        entry: ServiceIndexEntry,
    ) -> Result<Option<ServiceIndexEntry>, &'static str> {
        let fullname = fullname.to_ascii_lowercase();
        let other_entries = index
            .iter()
            .filter(|(indexed_fullname, _)| indexed_fullname.as_str() != fullname.as_str());
        let mut distinct_devices = HashSet::new();
        let mut entries_for_device = 0usize;
        let mut total_other_entries = 0usize;
        for (_, indexed) in other_entries {
            total_other_entries += 1;
            distinct_devices.insert(indexed.device.device_id.as_str());
            if indexed.device.device_id == entry.device.device_id {
                entries_for_device += 1;
            }
        }
        if total_other_entries >= MAX_MDNS_SERVICE_INDEX_ENTRIES {
            return Err("mDNS service index capacity reached");
        }
        if entries_for_device >= MAX_MDNS_SERVICES_PER_DEVICE {
            return Err("mDNS per-device service capacity reached");
        }
        if !distinct_devices.contains(entry.device.device_id.as_str())
            && distinct_devices.len() >= MAX_DISCOVERED_MDNS_DEVICES
        {
            return Err("mDNS device capacity reached");
        }
        Ok(index.insert(fullname, entry))
    }

    /// Create a new mDNS browser
    pub fn new() -> Result<Self, mdns_sd::Error> {
        let daemon = ServiceDaemon::new()?;

        Ok(Self {
            daemon,
            discovered: Arc::new(RwLock::new(HashMap::new())),
            service_index_by_fullname: Arc::new(RwLock::new(HashMap::new())),
            local_identity: Arc::new(parking_lot::RwLock::new(None)),
            on_discovered: None,
            on_removed: None,
            cancellation: Arc::new(AtomicBool::new(false)),
            shutdown_requested: false,
        })
    }

    pub(super) fn set_local_identity(&self, device: &DiscoveredDevice) {
        *self.local_identity.write() = Some(LocalDiscoveryIdentity::from_device(device));
    }

    /// Set device discovered callback
    pub fn set_on_discovered(&mut self, callback: DeviceDiscoveredCallback) {
        self.on_discovered = Some(callback);
    }

    /// Set device removed callback
    pub fn set_on_removed(&mut self, callback: DeviceRemovedCallback) {
        self.on_removed = Some(callback);
    }

    /// Start browsing for services
    pub fn start_browse(&mut self) -> Result<(), mdns_sd::Error> {
        let mut started_service_types: Vec<&str> = Vec::new();
        for service_type in BROWSE_SERVICE_TYPES {
            let receiver = match self.daemon.browse(service_type) {
                Ok(receiver) => receiver,
                Err(start_error) => {
                    return Err(self.rollback_browse_start(
                        &started_service_types,
                        format!("mDNS browse failed for {service_type}: {start_error}"),
                    ));
                }
            };
            started_service_types.push(service_type);
            let discovered = self.discovered.clone();
            let service_index_by_fullname = self.service_index_by_fullname.clone();
            let local_identity = Arc::clone(&self.local_identity);
            let on_discovered = self.on_discovered.clone();
            let on_removed = self.on_removed.clone();
            let runtime = tokio::runtime::Handle::current();
            let cancellation = Arc::clone(&self.cancellation);
            let dispatch_cancellation = Arc::clone(&self.cancellation);

            if let Err(error) = spawn_mdns_event_worker(
                cancellation,
                move || receiver.recv().map_err(|error| error.to_string()),
                move |event| {
                    let local_identity = local_identity.read().clone();
                    runtime.block_on(Self::handle_event(
                        event,
                        &discovered,
                        &service_index_by_fullname,
                        on_discovered.as_ref(),
                        on_removed.as_ref(),
                        local_identity.as_ref(),
                        Some(&dispatch_cancellation),
                    ));
                },
            ) {
                return Err(self.rollback_browse_start(
                    &started_service_types,
                    format!("failed to spawn mDNS browser worker for {service_type}: {error}"),
                ));
            }
        }

        info!(
            "Started mDNS browsing for {}",
            BROWSE_SERVICE_TYPES.join(", ")
        );
        Ok(())
    }

    fn rollback_browse_start(
        &mut self,
        started_service_types: &[&str],
        start_error: String,
    ) -> mdns_sd::Error {
        self.cancellation.store(true, Ordering::Release);
        let deadline = Instant::now() + MDNS_OPERATION_TIMEOUT;
        let mut rollback_failures = Vec::new();
        for started_service_type in started_service_types.iter().rev() {
            if let Err(error) = self.daemon.stop_browse(started_service_type) {
                rollback_failures.push(error.to_string());
            }
        }
        if let Err(error) = self.shutdown_daemon_until(deadline) {
            rollback_failures.push(error.to_string());
        }
        let rollback_context = if rollback_failures.is_empty() {
            String::new()
        } else {
            format!("; rollback failures: {}", rollback_failures.join(" | "))
        };
        mdns_sd::Error::Msg(format!("{start_error}{rollback_context}"))
    }

    fn shutdown_daemon_until(&mut self, deadline: Instant) -> Result<(), mdns_sd::Error> {
        self.cancellation.store(true, Ordering::Release);
        self.shutdown_requested = true;
        let receiver = self.daemon.shutdown()?;
        match receiver.recv_timeout(remaining_shutdown_budget(deadline)) {
            Ok(mdns_sd::DaemonStatus::Shutdown) => Ok(()),
            Ok(status) => Err(mdns_sd::Error::Msg(format!(
                "mDNS browser returned unexpected shutdown status: {status:?}"
            ))),
            Err(error) => Err(mdns_sd::Error::Msg(format!(
                "mDNS browser shutdown did not complete: {error}"
            ))),
        }
    }

    /// Stop all browse subscriptions and shut down their daemon before `deadline`.
    pub fn stop_until(mut self, deadline: Instant) -> Result<(), mdns_sd::Error> {
        self.cancellation.store(true, Ordering::Release);
        let mut failures = Vec::new();
        for service_type in BROWSE_SERVICE_TYPES {
            if let Err(error) = self.daemon.stop_browse(service_type) {
                failures.push(error.to_string());
            }
        }
        if let Err(error) = self.shutdown_daemon_until(deadline) {
            failures.push(error.to_string());
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(mdns_sd::Error::Msg(format!(
                "failed to stop mDNS browser: {}",
                failures.join(" | ")
            )))
        }
    }

    /// Apply one event and publish its resulting device snapshots in the same order.
    ///
    /// The service-index write guard is also the event serialization boundary.
    /// Browser threads cannot interleave an index change with another event's
    /// projection or callback. Device read locks are released before callbacks.
    async fn handle_event(
        event: ServiceEvent,
        discovered: &Arc<RwLock<HashMap<String, DiscoveredDevice>>>,
        service_index_by_fullname: &Arc<RwLock<HashMap<String, ServiceIndexEntry>>>,
        on_discovered: Option<&DeviceDiscoveredCallback>,
        on_removed: Option<&DeviceRemovedCallback>,
        local_identity: Option<&LocalDiscoveryIdentity>,
        cancellation: Option<&AtomicBool>,
    ) {
        let mut index = service_index_by_fullname.write().await;
        if cancellation.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return;
        }

        let affected = match event {
            ServiceEvent::ServiceResolved(info) => {
                let kind = ServiceKind::from_service_type(&info.ty_domain);
                let fullname = info.get_fullname().to_ascii_lowercase();
                if kind == ServiceKind::Unknown {
                    debug!("Ignoring a non-SkyBridge service");
                    return;
                }

                let parsed = Self::parse_resolved_service(&info, kind);
                let admitted = match parsed {
                    Ok(device) if Self::is_self_advertisement(&device, local_identity) => {
                        debug!("Ignoring the local device's Bonjour advertisement");
                        None
                    }
                    Ok(device) => Some(device),
                    Err(error) => {
                        warn!(%error, "Rejected invalid SkyBridge Bonjour advertisement");
                        None
                    }
                };

                if let Some(device) = admitted {
                    let device_id = device.device_id.clone();
                    match Self::index_service(
                        &mut index,
                        fullname.clone(),
                        ServiceIndexEntry { device, kind },
                    ) {
                        Ok(previous) => {
                            let mut affected = vec![device_id];
                            if let Some(previous) = previous {
                                affected.push(previous.device.device_id);
                            }
                            affected
                        }
                        Err(reason) => {
                            warn!(%reason, "Rejected mDNS service because the discovery cache is full");
                            // A changed record that cannot be admitted must not leave
                            // the previous identity/route of this fullname dialable.
                            index
                                .remove(&fullname)
                                .map(|previous| vec![previous.device.device_id])
                                .unwrap_or_default()
                        }
                    }
                } else {
                    // Invalid or self-classified refreshes withdraw their old
                    // contribution just like a service removal.
                    index
                        .remove(&fullname)
                        .map(|previous| vec![previous.device.device_id])
                        .unwrap_or_default()
                }
            }
            ServiceEvent::ServiceRemoved(service_type, fullname) => {
                let fullname = fullname.to_ascii_lowercase();
                let kind = ServiceKind::from_service_type(&service_type);
                if !index.get(&fullname).is_some_and(|entry| entry.kind == kind) {
                    return;
                }
                index
                    .remove(&fullname)
                    .map(|previous| vec![previous.device.device_id])
                    .unwrap_or_default()
            }
            ServiceEvent::SearchStarted(_) => {
                debug!("mDNS search started");
                return;
            }
            ServiceEvent::SearchStopped(_) => {
                debug!("mDNS search stopped");
                return;
            }
            ServiceEvent::ServiceFound(_, _) => return,
            _ => return,
        };

        Self::reconcile_indexed_devices(
            &index,
            affected,
            discovered,
            on_discovered,
            on_removed,
            cancellation,
        )
        .await;
    }

    fn is_self_advertisement(
        device: &DiscoveredDevice,
        local_identity: Option<&LocalDiscoveryIdentity>,
    ) -> bool {
        local_identity.is_some_and(|local| local.matches(device))
            || device
                .addresses
                .iter()
                .chain(&device.quic_addresses)
                .chain(&device.remote_addresses)
                .chain(&device.transfer_addresses)
                .any(|address| address.ip().is_loopback())
    }

    fn dedupe_addresses(addresses: &mut Vec<SocketAddr>) {
        addresses.sort();
        addresses.dedup();
    }

    fn addresses_for_kind(device: &DiscoveredDevice, kind: ServiceKind) -> &[SocketAddr] {
        match kind {
            ServiceKind::Control | ServiceKind::Unknown => &device.addresses,
            ServiceKind::Quic => &device.quic_addresses,
            ServiceKind::Remote => &device.remote_addresses,
            ServiceKind::Transfer => &device.transfer_addresses,
        }
    }

    fn set_addresses_for_kind(
        device: &mut DiscoveredDevice,
        kind: ServiceKind,
        addresses: Vec<SocketAddr>,
    ) {
        match kind {
            ServiceKind::Control | ServiceKind::Unknown => device.addresses = addresses,
            ServiceKind::Quic => device.quic_addresses = addresses,
            ServiceKind::Remote => device.remote_addresses = addresses,
            ServiceKind::Transfer => device.transfer_addresses = addresses,
        }
    }

    fn indexed_device(
        index: &HashMap<String, ServiceIndexEntry>,
        device_id: &str,
    ) -> Option<DiscoveredDevice> {
        let mut entries: Vec<_> = index
            .iter()
            .filter(|(_, entry)| entry.device.device_id == device_id)
            .collect();
        let fingerprints: HashSet<_> = entries
            .iter()
            .map(|(_, entry)| entry.device.public_key_fingerprint.as_str())
            .filter(|fingerprint| !fingerprint.is_empty())
            .collect();
        if fingerprints.len() > 1 {
            warn!("Quarantined conflicting Bonjour identity claims");
            return None;
        }

        // Projection is deterministic and uses only currently indexed records:
        // v2 before legacy; TCP before QUIC and dedicated services. Arrival order
        // must not replace a control identity with stale dedicated-service data.
        let rank = |entry: &ServiceIndexEntry| {
            let kind = match entry.kind {
                ServiceKind::Control => 0,
                ServiceKind::Quic => 1,
                ServiceKind::Remote => 2,
                ServiceKind::Transfer => 3,
                ServiceKind::Unknown => 4,
            };
            (
                entry.device.protocol_version != BONJOUR_ADVERTISEMENT_VERSION,
                kind,
            )
        };
        entries.sort_by(|(left_name, left), (right_name, right)| {
            rank(left)
                .cmp(&rank(right))
                .then_with(|| left_name.cmp(right_name))
        });
        let mut device = entries.first()?.1.device.clone();
        if device.public_key_fingerprint.is_empty()
            && let Some(fingerprint) = fingerprints.iter().next()
        {
            device.public_key_fingerprint = (*fingerprint).to_string();
        }
        for kind in [
            ServiceKind::Control,
            ServiceKind::Quic,
            ServiceKind::Remote,
            ServiceKind::Transfer,
        ] {
            let mut addresses = entries
                .iter()
                .filter(|(_, entry)| entry.kind == kind)
                .flat_map(|(_, entry)| {
                    Self::addresses_for_kind(&entry.device, kind)
                        .iter()
                        .copied()
                })
                .collect();
            Self::dedupe_addresses(&mut addresses);
            Self::set_addresses_for_kind(&mut device, kind, addresses);
        }
        for (_, entry) in &entries {
            device.last_seen = device.last_seen.max(entry.device.last_seen);
        }
        // Service types are discovery hints, not authorization to perform an
        // operation. Actual capabilities and approval remain handshake-owned.
        if !device.remote_addresses.is_empty()
            && !device
                .capabilities
                .contains(&DeviceCapability::RemoteDesktopView)
        {
            device
                .capabilities
                .push(DeviceCapability::RemoteDesktopView);
        }
        if !device.transfer_addresses.is_empty()
            && !device
                .capabilities
                .contains(&DeviceCapability::FileTransfer)
        {
            device.capabilities.push(DeviceCapability::FileTransfer);
        }
        device.is_online = true;
        Some(device)
    }

    async fn reconcile_indexed_devices(
        index: &HashMap<String, ServiceIndexEntry>,
        mut affected: Vec<String>,
        discovered: &Arc<RwLock<HashMap<String, DiscoveredDevice>>>,
        on_discovered: Option<&DeviceDiscoveredCallback>,
        on_removed: Option<&DeviceRemovedCallback>,
        cancellation: Option<&AtomicBool>,
    ) {
        affected.sort();
        affected.dedup();
        let mut changes = Vec::with_capacity(affected.len());
        {
            let mut devices = discovered.write().await;
            for device_id in affected {
                match Self::indexed_device(index, &device_id) {
                    Some(device) => {
                        devices.insert(device_id, device.clone());
                        changes.push(DeviceChange::Updated(Box::new(device)));
                    }
                    None => {
                        if devices.remove(&device_id).is_some() {
                            changes.push(DeviceChange::Removed(device_id));
                        }
                    }
                }
            }
        }
        for change in changes {
            if cancellation.is_some_and(|flag| flag.load(Ordering::Acquire)) {
                return;
            }
            match change {
                DeviceChange::Updated(device) => {
                    if let Some(callback) = on_discovered {
                        callback(&device);
                    }
                }
                DeviceChange::Removed(device_id) => {
                    if let Some(callback) = on_removed {
                        callback(&device_id);
                    }
                }
            }
        }
    }

    fn parse_common(
        properties: &mdns_sd::TxtProperties,
        addresses: Vec<SocketAddr>,
        service_kind: ServiceKind,
    ) -> Result<DiscoveredDevice, AdvertisementError> {
        validate_txt_properties(properties)?;
        match classify_advertisement(properties)? {
            AdvertisementGeneration::Version2 => {
                Self::parse_version2(properties, addresses, service_kind)
            }
            AdvertisementGeneration::Legacy => Self::parse_legacy(properties, addresses),
        }
    }

    fn parse_version2(
        properties: &mdns_sd::TxtProperties,
        addresses: Vec<SocketAddr>,
        service_kind: ServiceKind,
    ) -> Result<DiscoveredDevice, AdvertisementError> {
        let fields = exact_txt_fields(properties);
        let expected_keys: HashSet<&str> = match service_kind {
            ServiceKind::Control | ServiceKind::Quic => {
                CANONICAL_CONTROL_TXT_KEYS.into_iter().collect()
            }
            ServiceKind::Remote | ServiceKind::Transfer => {
                CANONICAL_BASE_TXT_KEYS.into_iter().collect()
            }
            ServiceKind::Unknown => return Err(AdvertisementError::InvalidVersion2FieldSet),
        };
        let actual_keys: HashSet<&str> = fields.keys().map(String::as_str).collect();
        if actual_keys != expected_keys {
            return Err(AdvertisementError::InvalidVersion2FieldSet);
        }

        let actual_wire_size = txt_wire_size(&fields);
        if actual_wire_size > BONJOUR_MAXIMUM_TXT_WIRE_BYTES {
            return Err(AdvertisementError::RecordTooLarge {
                actual: actual_wire_size,
                maximum: BONJOUR_MAXIMUM_TXT_WIRE_BYTES,
            });
        }

        let device_id = fields
            .get(txt_fields::DEVICE_ID)
            .filter(|value| validate_local_device_id(value).is_ok())
            .cloned()
            .ok_or(AdvertisementError::InvalidDeviceId)?;
        let public_key_fingerprint = fields
            .get(txt_fields::PUB_KEY_FP)
            .filter(|value| is_valid_public_key_fingerprint(value))
            .cloned()
            .ok_or(AdvertisementError::InvalidPublicKeyFingerprint)?;
        let platform = fields
            .get(txt_fields::PLATFORM)
            .and_then(|value| canonical_platform(value))
            .ok_or(AdvertisementError::InvalidPlatform)?;
        if matches!(service_kind, ServiceKind::Control | ServiceKind::Quic)
            && fields
                .get(STRONG_OWNER_AUTHENTICATION_TXT_KEY)
                .map(String::as_str)
                != Some("1")
        {
            return Err(AdvertisementError::InvalidStrongOwnerAuthentication);
        }

        let mut device = DiscoveredDevice::new(
            device_id.clone(),
            device_id.clone(),
            public_key_fingerprint,
            platform,
        );
        device.unique_id = Some(device_id);
        device.supported_suites.clear();
        device.protocol_version = BONJOUR_ADVERTISEMENT_VERSION.to_string();
        device.addresses = addresses;
        Ok(device)
    }

    fn parse_legacy(
        properties: &mdns_sd::TxtProperties,
        addresses: Vec<SocketAddr>,
    ) -> Result<DiscoveredDevice, AdvertisementError> {
        let device_id = get_txt_value(
            properties,
            &[
                txt_fields::DEVICE_ID,
                "id",
                "deviceID",
                "device_id",
                "uuid",
                txt_fields::UNIQUE_ID,
                "unique_id",
            ],
        )
        .filter(|value| is_valid_legacy_remote_device_id(value))
        .ok_or(AdvertisementError::InvalidDeviceId)?;
        let unique_id = get_txt_value(
            properties,
            &[txt_fields::UNIQUE_ID, "uniqueid", "unique_id", "uid"],
        )
        .or_else(|| Some(device_id.clone()));
        let name = get_txt_value(properties, &[txt_fields::NAME, "device", "fn"])
            .unwrap_or_else(|| device_id.clone());
        let pub_key_fp = get_txt_value(
            properties,
            &[
                txt_fields::PUB_KEY_FP,
                "pubKeyFp",
                "pub_key_fp",
                "identityFingerprint",
                "publicKeyFingerprint",
                "fp",
            ],
        )
        .filter(|value| is_valid_public_key_fingerprint(value))
        .unwrap_or_default();
        let platform = get_txt_value(properties, &[txt_fields::PLATFORM, "os"])
            .map(|v| Platform::parse_lossy(&v))
            .unwrap_or(Platform::Unknown);
        let os_version = get_txt_value(
            properties,
            &[txt_fields::OS_VERSION, "osversion", "os_version", "osv"],
        );

        let capabilities = get_txt_value(properties, &[txt_fields::CAPABILITIES, "cap"])
            .map(|v| DiscoveredDevice::parse_capabilities(&v))
            .unwrap_or_default();

        let version = get_txt_value(properties, &[txt_fields::VERSION, "ver"])
            .unwrap_or_else(|| "legacy".to_string());

        let supported_suites = get_txt_value(
            properties,
            &[txt_fields::CRYPTO_SUITES, "cryptosuites", "suites"],
        )
        .map(|v| DiscoveredDevice::parse_crypto_suites(&v))
        .unwrap_or_default();
        let remote_video_formats = get_txt_value(
            properties,
            &[
                txt_fields::REMOTE_VIDEO_FORMATS,
                "remotevideoformats",
                "remote_video_formats",
                "remoteformats",
            ],
        )
        .map(|v| DiscoveredDevice::parse_remote_video_formats(&v))
        .unwrap_or_default();

        let mut device = DiscoveredDevice::new(device_id, name, pub_key_fp.clone(), platform);
        device.unique_id = unique_id;
        device.os_version = os_version;
        device.advertised_signal = advertised_signal(properties);
        device.capabilities = capabilities;
        device.supported_suites = supported_suites;
        device.protocol_version = version;
        device.remote_video_formats = remote_video_formats;
        device.addresses = addresses;
        Ok(device)
    }

    fn service_socket_address(
        address: IpAddr,
        port: u16,
        scope_id: u32,
    ) -> Result<SocketAddr, AdvertisementError> {
        if port == 0 {
            return Err(AdvertisementError::InvalidServicePort);
        }
        if address.is_unspecified() || address.is_multicast() {
            return Err(AdvertisementError::InvalidServiceAddress);
        }
        match address {
            IpAddr::V4(address) => {
                if address.is_broadcast() {
                    return Err(AdvertisementError::InvalidServiceAddress);
                }
                Ok(SocketAddr::from((address, port)))
            }
            IpAddr::V6(address) => {
                if address.is_unicast_link_local() && scope_id == 0 {
                    return Err(AdvertisementError::MissingIpv6Scope);
                }
                Ok(SocketAddr::V6(SocketAddrV6::new(
                    address, port, 0, scope_id,
                )))
            }
        }
    }

    fn service_instance_name(info: &ResolvedService) -> Result<String, AdvertisementError> {
        let suffix = format!(".{}", info.ty_domain);
        let fullname = info.get_fullname();
        let instance_end = fullname
            .len()
            .checked_sub(suffix.len())
            .ok_or(AdvertisementError::InvalidServiceName)?;
        if !fullname
            .get(instance_end..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(&suffix))
        {
            return Err(AdvertisementError::InvalidServiceName);
        }
        let raw = fullname
            .get(..instance_end)
            .ok_or(AdvertisementError::InvalidServiceName)?;
        let mut name = String::with_capacity(raw.len());
        let mut chars = raw.chars();
        while let Some(character) = chars.next() {
            if character == '\\' {
                // mdns-sd escapes literal dots and backslashes in instance names.
                let escaped = chars.next().ok_or(AdvertisementError::InvalidServiceName)?;
                if !matches!(escaped, '.' | '\\') {
                    return Err(AdvertisementError::InvalidServiceName);
                }
                name.push(escaped);
            } else {
                name.push(character);
            }
        }
        validate_service_instance_name(&name)?;
        Ok(name)
    }

    /// Preserve the interface scope supplied by mDNS for IPv6 and keep each
    /// transport's SRV port in its own endpoint collection.
    fn parse_resolved_service(
        info: &ResolvedService,
        service_kind: ServiceKind,
    ) -> Result<DiscoveredDevice, AdvertisementError> {
        if info.get_port() == 0 {
            return Err(AdvertisementError::InvalidServicePort);
        }
        if info.get_addresses().len() > MAX_MDNS_ADDRESSES_PER_SERVICE {
            return Err(AdvertisementError::AddressCapacityExceeded);
        }
        let name = Self::service_instance_name(info)?;
        let mut addresses: Vec<SocketAddr> = info
            .get_addresses()
            .iter()
            .map(|address| match address {
                ScopedIp::V4(v4) => {
                    Self::service_socket_address(IpAddr::V4(*v4.addr()), info.get_port(), 0)
                }
                ScopedIp::V6(v6) => Self::service_socket_address(
                    IpAddr::V6(*v6.addr()),
                    info.get_port(),
                    v6.scope_id().index,
                ),
                _ => Err(AdvertisementError::InvalidServiceAddress),
            })
            .collect::<Result<_, _>>()?;
        Self::dedupe_addresses(&mut addresses);
        let mut device = Self::parse_common(info.get_properties(), Vec::new(), service_kind)?;
        if device.protocol_version == BONJOUR_ADVERTISEMENT_VERSION
            || device.name == device.device_id
        {
            device.name = name;
        }
        Self::set_addresses_for_kind(&mut device, service_kind, addresses);
        Ok(device)
    }

    #[cfg(test)]
    fn parse_service_info(info: &ServiceInfo) -> Result<DiscoveredDevice, AdvertisementError> {
        Self::parse_service_info_with_kind(info, ServiceKind::Control)
    }

    #[cfg(test)]
    fn parse_service_info_with_kind(
        info: &ServiceInfo,
        service_kind: ServiceKind,
    ) -> Result<DiscoveredDevice, AdvertisementError> {
        Self::parse_resolved_service(&info.clone().as_resolved_service(), service_kind)
    }

    /// Get discovered devices
    pub async fn devices(&self) -> Vec<DiscoveredDevice> {
        let devices = self.discovered.read().await;
        devices.values().cloned().collect()
    }

    /// Get online devices only
    pub async fn online_devices(&self) -> Vec<DiscoveredDevice> {
        let devices = self.discovered.read().await;
        devices.values().filter(|d| d.is_online).cloned().collect()
    }

    /// Get device by ID
    pub async fn get_device(&self, device_id: &str) -> Option<DiscoveredDevice> {
        let devices = self.discovered.read().await;
        devices.get(device_id).cloned()
    }
}

impl Drop for MdnsBrowser {
    fn drop(&mut self) {
        self.cancellation.store(true, Ordering::Release);
        if self.shutdown_requested {
            return;
        }
        self.shutdown_requested = true;
        if let Err(error) = self.daemon.shutdown() {
            error!(error = %error, "Failed to request non-blocking mDNS browser shutdown");
        }
    }
}

/// mDNS service advertiser
pub struct MdnsAdvertiser {
    daemon: ServiceDaemon,
    service_fullnames: Vec<String>,
    current_ports: HashMap<String, u16>,
    shutdown_requested: bool,
}

impl MdnsAdvertiser {
    /// Create a new mDNS advertiser
    pub fn new() -> Result<Self, mdns_sd::Error> {
        let daemon = ServiceDaemon::new()?;

        Ok(Self {
            daemon,
            service_fullnames: Vec::new(),
            current_ports: HashMap::new(),
            shutdown_requested: false,
        })
    }

    fn get_hostname() -> Result<String, mdns_sd::Error> {
        let hostname = hostname::get()
            .map_err(|error| {
                mdns_sd::Error::Msg(format!("failed to read the mDNS hostname: {error}"))
            })?
            .into_string()
            .map_err(|_| mdns_sd::Error::Msg("mDNS hostname is not UTF-8".to_string()))?;
        if hostname.is_empty() {
            return Err(mdns_sd::Error::Msg("mDNS hostname is empty".to_string()));
        }
        Ok(hostname)
    }

    fn service_plan(
        port: u16,
        remote_port: Option<u16>,
        transfer_port: Option<u16>,
    ) -> Vec<(String, u16)> {
        let mut services = vec![
            (SERVICE_TYPE.to_string(), port),
            (QUIC_SERVICE_TYPE.to_string(), port),
        ];
        if let Some(remote) = remote_port.filter(|port| *port > 0) {
            services.push((REMOTE_SERVICE_TYPE.to_string(), remote));
        }
        if let Some(transfer) = transfer_port.filter(|port| *port > 0) {
            services.push((TRANSFER_SERVICE_TYPE.to_string(), transfer));
        }
        services
    }

    fn canonical_properties(
        device: &DiscoveredDevice,
        service_type: &str,
    ) -> Result<HashMap<String, String>, mdns_sd::Error> {
        if validate_local_device_id(&device.device_id).is_err() {
            return Err(mdns_sd::Error::Msg(
                AdvertisementError::InvalidDeviceId.to_string(),
            ));
        }
        if !is_valid_public_key_fingerprint(&device.public_key_fingerprint) {
            return Err(mdns_sd::Error::Msg(
                AdvertisementError::InvalidPublicKeyFingerprint.to_string(),
            ));
        }
        let platform = canonical_platform_token(device.platform)
            .ok_or_else(|| mdns_sd::Error::Msg(AdvertisementError::InvalidPlatform.to_string()))?;
        let service_kind = ServiceKind::from_service_type(service_type);
        if service_kind == ServiceKind::Unknown {
            return Err(mdns_sd::Error::Msg(
                AdvertisementError::InvalidVersion2FieldSet.to_string(),
            ));
        }

        let mut properties = HashMap::from([
            (
                txt_fields::VERSION.to_string(),
                BONJOUR_ADVERTISEMENT_VERSION.to_string(),
            ),
            (txt_fields::DEVICE_ID.to_string(), device.device_id.clone()),
            (
                txt_fields::PUB_KEY_FP.to_string(),
                device.public_key_fingerprint.clone(),
            ),
            (txt_fields::PLATFORM.to_string(), platform.to_string()),
        ]);
        if matches!(service_kind, ServiceKind::Control | ServiceKind::Quic) {
            properties.insert(
                STRONG_OWNER_AUTHENTICATION_TXT_KEY.to_string(),
                "1".to_string(),
            );
        }

        let wire_size = txt_wire_size(&properties);
        if wire_size > BONJOUR_MAXIMUM_TXT_WIRE_BYTES {
            return Err(mdns_sd::Error::Msg(
                AdvertisementError::RecordTooLarge {
                    actual: wire_size,
                    maximum: BONJOUR_MAXIMUM_TXT_WIRE_BYTES,
                }
                .to_string(),
            ));
        }
        Ok(properties)
    }

    fn unregister_fullname_with_timeout(
        daemon: &ServiceDaemon,
        fullname: &str,
        timeout: Duration,
    ) -> Result<(), mdns_sd::Error> {
        let receiver = daemon.unregister(fullname)?;
        match receiver.recv_timeout(timeout) {
            Ok(mdns_sd::UnregisterStatus::OK | mdns_sd::UnregisterStatus::NotFound) => Ok(()),
            Err(error) => Err(mdns_sd::Error::Msg(format!(
                "mDNS unregister did not complete for {fullname}: {error}"
            ))),
        }
    }

    fn shutdown_daemon_with_timeout(
        daemon: &ServiceDaemon,
        timeout: Duration,
    ) -> Result<(), mdns_sd::Error> {
        let receiver = daemon.shutdown()?;
        match receiver.recv_timeout(timeout) {
            Ok(mdns_sd::DaemonStatus::Shutdown) => Ok(()),
            Ok(status) => Err(mdns_sd::Error::Msg(format!(
                "mDNS advertiser returned unexpected shutdown status: {status:?}"
            ))),
            Err(error) => Err(mdns_sd::Error::Msg(format!(
                "mDNS advertiser shutdown did not complete: {error}"
            ))),
        }
    }

    fn build_service_info(
        device: &DiscoveredDevice,
        service_type: &str,
        port: u16,
        hostname: &str,
    ) -> Result<ServiceInfo, mdns_sd::Error> {
        if port == 0 {
            return Err(mdns_sd::Error::Msg(format!(
                "cannot advertise unbound service {service_type}"
            )));
        }
        validate_service_instance_name(&device.name)
            .map_err(|error| mdns_sd::Error::Msg(error.to_string()))?;
        let mut properties: Vec<_> = Self::canonical_properties(device, service_type)?
            .into_iter()
            .collect();
        properties.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
        ServiceInfo::new(
            service_type,
            &device.name,
            &format!("{hostname}.local."),
            "",
            port,
            properties.as_slice(),
        )
        .map(ServiceInfo::enable_addr_auto)
    }

    fn register_transaction<Register, Unregister>(
        service_infos: Vec<(String, u16, ServiceInfo)>,
        mut register: Register,
        mut unregister: Unregister,
    ) -> Result<(Vec<String>, HashMap<String, u16>), mdns_sd::Error>
    where
        Register: FnMut(ServiceInfo) -> Result<(), mdns_sd::Error>,
        Unregister: FnMut(&str, Duration) -> Result<(), mdns_sd::Error>,
    {
        let mut registered: Vec<String> = Vec::with_capacity(service_infos.len());
        let mut ports = HashMap::with_capacity(service_infos.len());
        for (service_type, port, service_info) in service_infos {
            let fullname = service_info.get_fullname().to_string();
            if let Err(registration_error) = register(service_info) {
                let rollback_deadline = Instant::now() + MDNS_OPERATION_TIMEOUT;
                let mut rollback_failures = Vec::new();
                for registered_fullname in registered.iter().rev() {
                    if let Err(error) = unregister(
                        registered_fullname,
                        remaining_shutdown_budget(rollback_deadline),
                    ) {
                        rollback_failures.push(error.to_string());
                    }
                }
                let rollback_context = if rollback_failures.is_empty() {
                    String::new()
                } else {
                    format!("; rollback failures: {}", rollback_failures.join(" | "))
                };
                return Err(mdns_sd::Error::Msg(format!(
                    "mDNS registration failed for {fullname}: {registration_error}{rollback_context}"
                )));
            }
            registered.push(fullname);
            ports.insert(service_type, port);
        }
        Ok((registered, ports))
    }

    #[cfg(target_os = "linux")]
    fn desktop_record(
        device: &DiscoveredDevice,
        endpoint: SocketAddr,
        hostname: &str,
    ) -> Result<ServiceInfo, mdns_sd::Error> {
        let ip = endpoint.ip();
        if !ip.is_ipv4()
            || ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_multicast()
            || endpoint.port() == 0
        {
            return Err(mdns_sd::Error::Msg(
                "a desktop invitation requires a bound LAN interface".into(),
            ));
        }
        validate_service_instance_name(&device.name)
            .map_err(|e| mdns_sd::Error::Msg(e.to_string()))?;
        let mut fields: Vec<_> = Self::canonical_properties(device, REMOTE_SERVICE_TYPE)?
            .into_iter()
            .collect();
        fields.sort_by(|a, b| a.0.cmp(&b.0));
        let mut info = ServiceInfo::new(
            REMOTE_SERVICE_TYPE,
            &device.name,
            &format!("{hostname}.local."),
            ip,
            endpoint.port(),
            fields.as_slice(),
        )?;
        // No automatic address discovery. The interface and the only A record
        // both belong to the address the local user selected for this session.
        info.set_interfaces(vec![mdns_sd::IfKind::Addr(ip)]);
        Ok(info)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn advertise_desktop(
        device: &DiscoveredDevice,
        endpoint: SocketAddr,
    ) -> Result<Self, mdns_sd::Error> {
        let info = Self::desktop_record(device, endpoint, &Self::get_hostname()?)?;
        let mut owner = Self::new()?;
        let (names, ports) = Self::register_transaction(
            vec![(REMOTE_SERVICE_TYPE.to_string(), endpoint.port(), info)],
            |service| owner.daemon.register(service),
            |name, timeout| Self::unregister_fullname_with_timeout(&owner.daemon, name, timeout),
        )?;
        owner.service_fullnames = names;
        owner.current_ports = ports;
        Ok(owner)
    }

    /// Start advertising our service
    pub fn advertise(
        &mut self,
        device: &DiscoveredDevice,
        port: u16,
        remote_port: Option<u16>,
        transfer_port: Option<u16>,
    ) -> Result<(), mdns_sd::Error> {
        if port == 0 {
            return Err(mdns_sd::Error::Msg(
                "cannot advertise an unbound control port".to_string(),
            ));
        }
        // Mirror macOS/iOS: advertise both TCP (_skybridge._tcp) and QUIC/UDP (_skybridge._udp)
        // control endpoints on the same port number.
        let services = Self::service_plan(port, remote_port, transfer_port);
        self.advertise_services(device, &services)
    }

    fn advertise_services(
        &mut self,
        device: &DiscoveredDevice,
        services: &[(String, u16)],
    ) -> Result<(), mdns_sd::Error> {
        let hostname = Self::get_hostname()?;

        let mut service_infos = Vec::with_capacity(services.len());
        for (service_type, port) in services {
            let service_info =
                Self::build_service_info(device, service_type.as_str(), *port, &hostname)?;
            service_infos.push((service_type.clone(), *port, service_info));
        }

        let planned_services: Vec<(String, u16, String)> = service_infos
            .iter()
            .map(|(service_type, port, service_info)| {
                (
                    service_type.clone(),
                    *port,
                    service_info.get_fullname().to_string(),
                )
            })
            .collect();

        // Validate and construct the complete replacement before withdrawing the currently
        // advertised records. Once construction succeeds, the remaining I/O is transactional at
        // the manager boundary and can re-apply the prior snapshot on failure.
        if !self.service_fullnames.is_empty() {
            self.stop()?;
        }

        let (registered, current_ports) = Self::register_transaction(
            service_infos,
            |service_info| self.daemon.register(service_info),
            |fullname, timeout| {
                Self::unregister_fullname_with_timeout(&self.daemon, fullname, timeout)
            },
        )?;
        for (service_type, port, fullname) in planned_services {
            info!(
                "Advertising mDNS service: {} ({}) on port {}",
                fullname, service_type, port
            );
        }

        self.service_fullnames = registered;
        self.current_ports = current_ports;

        Ok(())
    }

    /// Re-advertise with updated device info
    pub fn re_advertise(&mut self, device: &DiscoveredDevice) -> Result<(), mdns_sd::Error> {
        if self.current_ports.is_empty() {
            return Err(mdns_sd::Error::Again);
        }
        let services: Vec<(String, u16)> = self
            .current_ports
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        match self.advertise_services(device, &services) {
            Ok(()) => Ok(()),
            Err(error) => {
                // Preserve the service plan so the manager can retry the previous snapshot even
                // when replacement registration failed after the old records were withdrawn.
                self.current_ports = services.into_iter().collect();
                Err(error)
            }
        }
    }

    /// Stop advertising
    pub fn stop(&mut self) -> Result<(), mdns_sd::Error> {
        self.stop_until(Instant::now() + MDNS_OPERATION_TIMEOUT)
    }

    fn stop_until(&mut self, deadline: Instant) -> Result<(), mdns_sd::Error> {
        let fullnames = std::mem::take(&mut self.service_fullnames);
        let (failed_fullnames, failures) =
            unregister_fullnames_until(fullnames, deadline, |fullname, timeout| {
                Self::unregister_fullname_with_timeout(&self.daemon, fullname, timeout)
            });
        self.service_fullnames = failed_fullnames;
        if !failures.is_empty() {
            return Err(mdns_sd::Error::Msg(format!(
                "failed to stop mDNS advertisements: {}",
                failures.join(" | ")
            )));
        }
        self.current_ports.clear();
        info!("Stopped advertising mDNS services");
        Ok(())
    }

    pub(crate) fn shutdown_until(mut self, deadline: Instant) -> Result<(), mdns_sd::Error> {
        self.shutdown_requested = true;
        let fullnames = std::mem::take(&mut self.service_fullnames);
        self.current_ports.clear();
        let failures = shutdown_advertisements_until(
            fullnames,
            deadline,
            |fullname, timeout| {
                Self::unregister_fullname_with_timeout(&self.daemon, fullname, timeout)
            },
            |timeout| Self::shutdown_daemon_with_timeout(&self.daemon, timeout),
        );
        if failures.is_empty() {
            Ok(())
        } else {
            Err(mdns_sd::Error::Msg(format!(
                "failed to shut down mDNS advertiser: {}",
                failures.join(" | ")
            )))
        }
    }
}

impl Drop for MdnsAdvertiser {
    fn drop(&mut self) {
        if self.shutdown_requested {
            return;
        }
        self.shutdown_requested = true;
        if let Err(error) = self.daemon.shutdown() {
            error!(error = %error, "Failed to request non-blocking mDNS advertiser shutdown");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::DeviceCapability;
    use serde_json::Value;
    use std::path::PathBuf;

    const TEST_DEVICE_ID: &str = "12345678-1234-1234-1234-123456789abc";

    fn fingerprint(byte: char) -> String {
        std::iter::repeat_n(byte, 64).collect()
    }

    #[test]
    fn v2_advertises_the_selected_protocol_signer_across_all_service_kinds() {
        use crate::{
            crypto::signature::{SignatureAlgorithm, compute_authoritative_public_key_fingerprint},
            crypto::suite::CryptoSuiteId,
            discovery::DeviceDiscoveryManager,
            p2p::{
                ConnectionSecurityPolicy, ConnectionTrustPolicy, HandshakePolicy,
                LocalCryptoSuitePolicy, LocalIdentity, PqcSuitePreference,
            },
        };
        let identity =
            LocalIdentity::generate(TEST_DEVICE_ID.to_owned(), CryptoSuiteId::all()).unwrap();
        let ml = LocalCryptoSuitePolicy::PqcRequired {
            preference: PqcSuitePreference::MlKemFirst,
        };
        let mut fingerprints = HashSet::new();
        for (suites, algorithm) in [
            (ml, SignatureAlgorithm::MlDsa65),
            (
                LocalCryptoSuitePolicy::QPeriaptBetaOnly,
                SignatureAlgorithm::MlDsa65,
            ),
            (
                LocalCryptoSuitePolicy::ClassicOnly,
                SignatureAlgorithm::Ed25519,
            ),
        ] {
            let policy = ConnectionSecurityPolicy::with_local_crypto_suite_policy(
                HandshakePolicy::default_policy(),
                suites,
                ConnectionTrustPolicy::default(),
            );
            let expected = compute_authoritative_public_key_fingerprint(
                algorithm,
                identity.signing_public_key(algorithm).unwrap(),
            );
            let manager = DeviceDiscoveryManager::new(
                identity.device_id().to_owned(),
                "Device".into(),
                identity.discovery_fingerprint(policy).unwrap(),
            );
            assert_ne!(expected, identity.primary_signing_fingerprint().unwrap());
            for (service, _) in MdnsAdvertiser::service_plan(9527, Some(9530), Some(9531)) {
                let fields =
                    MdnsAdvertiser::canonical_properties(manager.local_device(), &service).unwrap();
                assert_eq!(fields[txt_fields::DEVICE_ID], TEST_DEVICE_ID);
                assert_eq!(fields[txt_fields::PUB_KEY_FP], expected);
            }
            fingerprints.insert(expected);
        }
        assert_eq!(fingerprints.len(), 2);
        let only_classic =
            LocalIdentity::generate(TEST_DEVICE_ID.to_owned(), CryptoSuiteId::classic()).unwrap();
        let strict = ConnectionSecurityPolicy::new(
            HandshakePolicy::strict_pqc(),
            ConnectionTrustPolicy::default(),
        );
        assert!(only_classic.discovery_fingerprint(strict).is_none());
    }

    fn version2_properties(
        device_id: &str,
        public_key_fingerprint: &str,
        platform: &str,
        control: bool,
    ) -> HashMap<String, String> {
        let mut properties = HashMap::from([
            (
                txt_fields::VERSION.to_string(),
                BONJOUR_ADVERTISEMENT_VERSION.to_string(),
            ),
            (txt_fields::DEVICE_ID.to_string(), device_id.to_string()),
            (
                txt_fields::PUB_KEY_FP.to_string(),
                public_key_fingerprint.to_string(),
            ),
            (txt_fields::PLATFORM.to_string(), platform.to_string()),
        ]);
        if control {
            properties.insert(
                STRONG_OWNER_AUTHENTICATION_TXT_KEY.to_string(),
                "1".to_string(),
            );
        }
        properties
    }

    fn protocol_sample_path(file_name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../docs/mac-baseline/protocol-samples")
            .join(file_name)
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AppleDiscoveryFixture {
        schema_version: u8,
        source_revision: String,
        source_contract: String,
        vectors: Vec<AppleDiscoveryVector>,
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AppleDiscoveryVector {
        platform: Platform,
        service_type: String,
        instance_name: String,
        device_id: String,
        public_key_fingerprint: String,
        address: IpAddr,
        port: u16,
        txt_wire_hex: String,
    }

    fn apple_discovery_fixture() -> AppleDiscoveryFixture {
        let path = protocol_sample_path("discovery_v2_contract.json");
        let fixture: AppleDiscoveryFixture =
            serde_json::from_slice(&std::fs::read(path).expect("Apple discovery fixture"))
                .expect("typed Apple discovery fixture");
        assert_eq!(fixture.schema_version, 1);
        assert_eq!(
            fixture.source_revision,
            "fa07a56798fdddaffe0701c113dfee0e8f8a527a"
        );
        assert_eq!(
            fixture.source_contract,
            "Sources/SkyBridgeProtocolCore/Discovery/BonjourInteropProtocolContract.swift"
        );
        assert_eq!(fixture.vectors.len(), 24);
        fixture
    }

    fn resolved_apple_vector(vector: &AppleDiscoveryVector) -> ResolvedService {
        let service = ServiceInfo::new(
            &vector.service_type,
            &vector.instance_name,
            "peer.local.",
            vector.address,
            vector.port,
            Vec::<mdns_sd::TxtProperty>::new(),
        )
        .expect("resolved DNS-SD service");
        let mut resolved = service.as_resolved_service();
        let wire = hex::decode(&vector.txt_wire_hex).expect("Apple TXT bytes");
        resolved.txt_properties = mdns_sd::TxtProperties::from(wire.as_slice());
        resolved
    }

    #[test]
    fn discovery_reader_and_writer_match_compiled_apple_contract_for_every_platform() {
        for vector in apple_discovery_fixture().vectors {
            let kind = ServiceKind::from_service_type(&vector.service_type);
            let device = MdnsBrowser::parse_resolved_service(&resolved_apple_vector(&vector), kind)
                .expect("Apple advertisement accepted");
            assert_eq!(device.device_id, vector.device_id);
            assert_eq!(device.name, vector.instance_name);
            assert_eq!(device.platform, vector.platform);
            assert_eq!(device.public_key_fingerprint, vector.public_key_fingerprint);
            for endpoint_kind in [
                ServiceKind::Control,
                ServiceKind::Quic,
                ServiceKind::Remote,
                ServiceKind::Transfer,
            ] {
                let addresses = MdnsBrowser::addresses_for_kind(&device, endpoint_kind);
                if endpoint_kind == kind {
                    assert_eq!(addresses, &[SocketAddr::new(vector.address, vector.port)]);
                } else {
                    assert!(addresses.is_empty());
                }
            }
            assert!(device.capabilities.is_empty());
            assert!(device.supported_suites.is_empty());
            assert!(device.remote_video_formats.is_empty());

            let advertised = MdnsAdvertiser::build_service_info(
                &device,
                &vector.service_type,
                vector.port,
                "peer",
            )
            .expect("Rust advertisement");
            let mut wire = Vec::new();
            for property in advertised.get_properties().iter() {
                let value = property.val().expect("canonical key=value field");
                let length = property.key().len() + 1 + value.len();
                wire.push(u8::try_from(length).expect("bounded DNS-SD field"));
                wire.extend_from_slice(property.key().as_bytes());
                wire.push(b'=');
                wire.extend_from_slice(value);
            }
            assert_eq!(
                hex::encode(wire),
                vector.txt_wire_hex,
                "{} {}",
                vector.platform,
                vector.service_type
            );
        }
    }

    #[tokio::test]
    async fn all_platform_service_families_share_one_discovery_registry() {
        let events = DiscoveryEvents::default();
        for vector in apple_discovery_fixture().vectors {
            events
                .apply(ServiceEvent::ServiceResolved(Box::new(
                    resolved_apple_vector(&vector),
                )))
                .await;
        }
        let devices = events.devices.read().await;
        assert_eq!(devices.len(), 6);
        let platforms: HashSet<_> = devices.values().map(|device| device.platform).collect();
        assert_eq!(
            platforms,
            HashSet::from([
                Platform::MacOS,
                Platform::IOS,
                Platform::IPadOS,
                Platform::Android,
                Platform::Windows,
                Platform::Linux,
            ])
        );
        for device in devices.values() {
            assert_eq!(device.addresses.len(), 1);
            assert_eq!(device.quic_addresses.len(), 1);
            assert_eq!(device.remote_addresses.len(), 1);
            assert_eq!(device.transfer_addresses.len(), 1);
            assert_ne!(device.addresses[0].port(), device.quic_addresses[0].port());
            assert!(device.is_online);
        }
    }

    #[test]
    fn test_service_type() {
        assert!(SERVICE_TYPE.starts_with("_skybridge."));
        assert!(SERVICE_TYPE.ends_with(".local."));
        assert!(QUIC_SERVICE_TYPE.starts_with("_skybridge."));
        assert!(QUIC_SERVICE_TYPE.ends_with(".local."));
        assert_eq!(REMOTE_SERVICE_TYPE, "_skybridge-rd._tcp.local.");
        assert_eq!(TRANSFER_SERVICE_TYPE, "_skybridge-xfer._tcp.local.");
        assert!(
            [REMOTE_SERVICE_TYPE, TRANSFER_SERVICE_TYPE]
                .into_iter()
                .all(|service_type| service_type.split('.').next().unwrap().len() <= 15)
        );
        assert!(BROWSE_SERVICE_TYPES.contains(&LEGACY_REMOTE_SERVICE_TYPE));
        assert!(BROWSE_SERVICE_TYPES.contains(&LEGACY_TRANSFER_SERVICE_TYPE));
    }

    #[test]
    fn canonical_and_legacy_service_types_normalize_before_routing() {
        for service_type in [REMOTE_SERVICE_TYPE, LEGACY_REMOTE_SERVICE_TYPE] {
            assert_eq!(
                ServiceKind::from_service_type(service_type),
                ServiceKind::Remote
            );
        }
        for service_type in [TRANSFER_SERVICE_TYPE, LEGACY_TRANSFER_SERVICE_TYPE] {
            assert_eq!(
                ServiceKind::from_service_type(service_type),
                ServiceKind::Transfer
            );
        }
        assert_eq!(
            ServiceKind::from_service_type("_SKYBRIDGE-XFER._TCP.LOCAL."),
            ServiceKind::Transfer
        );
        assert_eq!(
            ServiceKind::from_service_type("_skybridge-xfer._tcp.evil.local."),
            ServiceKind::Unknown
        );
    }

    #[test]
    fn advertisement_plan_emits_only_canonical_dedicated_services() {
        let plan = MdnsAdvertiser::service_plan(7000, Some(7001), Some(7002));
        assert!(
            plan.contains(&(REMOTE_SERVICE_TYPE.to_string(), 7001)),
            "remote advertisement must use the canonical service type"
        );
        assert!(
            plan.contains(&(TRANSFER_SERVICE_TYPE.to_string(), 7002)),
            "transfer advertisement must use the canonical service type"
        );
        assert!(
            plan.iter().all(
                |(service_type, _)| service_type != LEGACY_REMOTE_SERVICE_TYPE
                    && service_type != LEGACY_TRANSFER_SERVICE_TYPE
            ),
            "legacy service types are discovery inputs only"
        );
    }

    #[test]
    fn test_get_hostname() {
        let hostname = MdnsAdvertiser::get_hostname().expect("system hostname");
        assert!(!hostname.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn desktop_invitation_publishes_only_the_selected_route() {
        let device = DiscoveredDevice::new(
            TEST_DEVICE_ID.into(),
            "Invitation".into(),
            fingerprint('a'),
            Platform::Linux,
        );
        let make = |address: &str| {
            MdnsAdvertiser::desktop_record(&device, address.parse().unwrap(), "workstation")
        };
        let record = make("192.0.2.54:47131").unwrap();
        assert!(!record.is_addr_auto());
        assert_eq!(record.get_port(), 47131);
        assert_eq!(record.get_type(), REMOTE_SERVICE_TYPE);
        assert_eq!(
            record.get_addresses(),
            &HashSet::from(["192.0.2.54".parse().unwrap()])
        );
        let txt = exact_txt_fields(record.get_properties());
        assert_eq!(txt[txt_fields::PLATFORM], "linux");
        assert_eq!(txt[txt_fields::VERSION], "2");
        assert_eq!(txt.len(), CANONICAL_BASE_TXT_KEYS.len());
        for invalid in [
            "0.0.0.0:90",
            "127.0.0.1:90",
            "224.0.0.251:90",
            "192.0.2.52:0",
            "[::1]:90",
        ] {
            assert!(make(invalid).is_err());
        }
    }

    #[test]
    fn canonical_writer_emits_exact_apple_v2_fields_and_automatic_addresses() {
        let mut device = DiscoveredDevice::new(
            TEST_DEVICE_ID.to_string(),
            "Ubuntu Workstation".to_string(),
            fingerprint('a'),
            Platform::Ubuntu,
        );
        device.unique_id = Some("presentation-only-id".to_string());
        device.capabilities = DeviceCapability::all().to_vec();
        device.os_version = Some("Ubuntu 26.04".to_string());

        let control =
            MdnsAdvertiser::build_service_info(&device, SERVICE_TYPE, 9527, "ubuntu-host")
                .expect("canonical control service");
        let control_fields = exact_txt_fields(control.get_properties());
        assert_eq!(
            control_fields
                .keys()
                .map(String::as_str)
                .collect::<HashSet<_>>(),
            CANONICAL_CONTROL_TXT_KEYS
                .into_iter()
                .collect::<HashSet<_>>()
        );
        assert_eq!(control_fields[txt_fields::VERSION], "2");
        assert_eq!(control_fields[txt_fields::PLATFORM], "linux");
        assert_eq!(control_fields[STRONG_OWNER_AUTHENTICATION_TXT_KEY], "1");
        assert!(!control_fields.contains_key("port"));
        assert!(!control_fields.contains_key(txt_fields::NAME));
        assert!(control.is_addr_auto());

        let dedicated =
            MdnsAdvertiser::build_service_info(&device, TRANSFER_SERVICE_TYPE, 9528, "ubuntu-host")
                .expect("canonical dedicated service");
        let dedicated_fields = exact_txt_fields(dedicated.get_properties());
        assert_eq!(
            dedicated_fields
                .keys()
                .map(String::as_str)
                .collect::<HashSet<_>>(),
            CANONICAL_BASE_TXT_KEYS.into_iter().collect::<HashSet<_>>()
        );
        assert!(!dedicated_fields.contains_key(STRONG_OWNER_AUTHENTICATION_TXT_KEY));
        assert!(dedicated.is_addr_auto());
    }

    #[test]
    fn registration_failure_rolls_back_every_previously_registered_service() {
        let device = DiscoveredDevice::new(
            TEST_DEVICE_ID.to_string(),
            "Ubuntu Workstation".to_string(),
            fingerprint('a'),
            Platform::Ubuntu,
        );
        let control =
            MdnsAdvertiser::build_service_info(&device, SERVICE_TYPE, 9527, "ubuntu-host")
                .expect("control service");
        let control_fullname = control.get_fullname().to_string();
        let transfer =
            MdnsAdvertiser::build_service_info(&device, TRANSFER_SERVICE_TYPE, 9528, "ubuntu-host")
                .expect("transfer service");
        let registration_attempts = std::cell::Cell::new(0usize);
        let rolled_back = std::cell::RefCell::new(Vec::new());

        let result = MdnsAdvertiser::register_transaction(
            vec![
                (SERVICE_TYPE.to_string(), 9527, control),
                (TRANSFER_SERVICE_TYPE.to_string(), 9528, transfer),
            ],
            |_| {
                let next_attempt = registration_attempts.get() + 1;
                registration_attempts.set(next_attempt);
                if next_attempt == 2 {
                    Err(mdns_sd::Error::Msg(
                        "injected registration failure".to_string(),
                    ))
                } else {
                    Ok(())
                }
            },
            |fullname, _timeout| {
                rolled_back.borrow_mut().push(fullname.to_string());
                Ok(())
            },
        );

        let error = result.expect_err("second registration must fail");
        assert!(error.to_string().contains("injected registration failure"));
        assert_eq!(registration_attempts.get(), 2);
        assert_eq!(rolled_back.into_inner(), vec![control_fullname]);
    }

    #[test]
    fn advertiser_shutdown_shares_one_deadline_and_aggregates_every_failure() {
        let budget = Duration::from_millis(80);
        let started = Instant::now();
        let observed_budgets = std::cell::RefCell::new(Vec::new());

        let failures = shutdown_advertisements_until(
            vec![
                "first._skybridge._tcp.local.".to_string(),
                "second._skybridge._udp.local.".to_string(),
                "third._skybridge-rd._tcp.local.".to_string(),
            ],
            started + budget,
            |fullname, remaining| {
                observed_budgets
                    .borrow_mut()
                    .push((fullname.to_string(), remaining));
                std::thread::sleep(remaining);
                Err(mdns_sd::Error::Msg(
                    "injected unregister timeout".to_string(),
                ))
            },
            |remaining| {
                observed_budgets
                    .borrow_mut()
                    .push(("daemon".to_string(), remaining));
                std::thread::sleep(remaining);
                Err(mdns_sd::Error::Msg(
                    "injected daemon shutdown timeout".to_string(),
                ))
            },
        );

        let elapsed = started.elapsed();
        let observed_budgets = observed_budgets.into_inner();
        assert_eq!(failures.len(), 4, "every cleanup failure must be retained");
        assert!(
            failures.iter().any(|failure| failure.contains("first.")),
            "the first unregister failure must retain its service identity"
        );
        assert!(
            failures
                .iter()
                .any(|failure| failure.starts_with("daemon:")),
            "the daemon failure must be reported alongside unregister failures"
        );
        assert_eq!(observed_budgets.len(), 4);
        assert!(observed_budgets[0].1 > Duration::from_millis(40));
        assert!(
            observed_budgets[1..]
                .iter()
                .all(|(_, remaining)| *remaining < Duration::from_millis(10)),
            "later operations must receive only the remainder of the original budget"
        );
        assert!(
            elapsed < budget + Duration::from_millis(100),
            "cleanup elapsed {elapsed:?}, exceeding the single {budget:?} budget"
        );
    }

    #[test]
    fn hung_browser_receiver_does_not_pin_runtime_or_dispatch_after_cancellation() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        let runtime_handle = runtime.handle().clone();
        let cancellation = Arc::new(AtomicBool::new(false));
        let callback_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let callback_count_worker = Arc::clone(&callback_count);
        let (event_sender, event_receiver) = std::sync::mpsc::channel::<()>();
        let (entered_sender, entered_receiver) = std::sync::mpsc::channel::<()>();
        let mut entered_sender = Some(entered_sender);

        let worker = spawn_mdns_event_worker(
            Arc::clone(&cancellation),
            move || {
                if let Some(sender) = entered_sender.take() {
                    sender
                        .send(())
                        .map_err(|error| format!("failed to signal blocked receive: {error}"))?;
                }
                event_receiver
                    .recv()
                    .map_err(|error| format!("synthetic receive failed: {error}"))
            },
            move |()| {
                runtime_handle.block_on(async {});
                callback_count_worker.fetch_add(1, Ordering::AcqRel);
            },
        )
        .expect("synthetic mDNS worker");

        entered_receiver
            .recv_timeout(Duration::from_secs(1))
            .expect("worker must block in the synthetic receiver");
        cancellation.store(true, Ordering::Release);
        let runtime_drop_started = Instant::now();
        drop(runtime);
        assert!(
            runtime_drop_started.elapsed() < Duration::from_millis(250),
            "a hung mDNS receiver must not pin Tokio runtime shutdown"
        );

        event_sender
            .send(())
            .expect("release the synthetic receiver after runtime shutdown");
        worker
            .join()
            .expect("cancelled synthetic mDNS worker must exit cleanly");
        assert_eq!(
            callback_count.load(Ordering::Acquire),
            0,
            "an event received after cancellation must not enter the runtime or callback"
        );
    }

    #[test]
    fn parser_accepts_exact_version2_and_rejects_malformed_version2_without_downgrade() {
        let valid_fingerprint = fingerprint('b');
        let properties = version2_properties(TEST_DEVICE_ID, &valid_fingerprint, "linux", true);
        let info = ServiceInfo::new(
            SERVICE_TYPE,
            "Linux Peer",
            "linux-peer.local.",
            "192.168.1.60",
            9527,
            properties.clone(),
        )
        .expect("version-2 service info");
        let device = MdnsBrowser::parse_service_info(&info).expect("valid version-2 peer");
        assert_eq!(device.device_id, TEST_DEVICE_ID);
        assert_eq!(device.public_key_fingerprint, valid_fingerprint);
        assert_eq!(device.platform, Platform::Linux);
        assert!(device.capabilities.is_empty());
        assert!(device.supported_suites.is_empty());

        let mut extra_field = properties.clone();
        extra_field.insert("name".to_string(), "must be authenticated".to_string());
        let extra_info = ServiceInfo::new(
            SERVICE_TYPE,
            "Linux Peer",
            "linux-peer.local.",
            "192.168.1.60",
            9527,
            extra_field,
        )
        .expect("malformed version-2 service info");
        assert!(matches!(
            MdnsBrowser::parse_service_info(&extra_info),
            Err(AdvertisementError::InvalidVersion2FieldSet)
        ));

        let mut missing_soa = properties.clone();
        missing_soa.remove(STRONG_OWNER_AUTHENTICATION_TXT_KEY);
        let missing_soa_info = ServiceInfo::new(
            SERVICE_TYPE,
            "Linux Peer",
            "linux-peer.local.",
            "192.168.1.60",
            9527,
            missing_soa,
        )
        .expect("missing hs_soa service info");
        assert!(matches!(
            MdnsBrowser::parse_service_info(&missing_soa_info),
            Err(AdvertisementError::InvalidVersion2FieldSet)
        ));

        let mut invalid_soa = properties.clone();
        invalid_soa.insert(
            STRONG_OWNER_AUTHENTICATION_TXT_KEY.to_string(),
            "0".to_string(),
        );
        let invalid_soa_info = ServiceInfo::new(
            SERVICE_TYPE,
            "Linux Peer",
            "linux-peer.local.",
            "192.168.1.60",
            9527,
            invalid_soa,
        )
        .expect("invalid hs_soa service info");
        assert!(matches!(
            MdnsBrowser::parse_service_info(&invalid_soa_info),
            Err(AdvertisementError::InvalidStrongOwnerAuthentication)
        ));

        let mut case_variant_version = properties;
        let version = case_variant_version
            .remove(txt_fields::VERSION)
            .expect("version field");
        case_variant_version.insert("Version".to_string(), version);
        let case_variant_info = ServiceInfo::new(
            SERVICE_TYPE,
            "Linux Peer",
            "linux-peer.local.",
            "192.168.1.60",
            9527,
            case_variant_version,
        )
        .expect("case-variant version service info");
        assert!(matches!(
            MdnsBrowser::parse_service_info(&case_variant_info),
            Err(AdvertisementError::InvalidVersion2FieldSet)
        ));
    }

    #[test]
    fn same_device_id_with_different_version2_fingerprints_is_quarantined() {
        let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
        runtime.block_on(async {
            let discovered: Arc<RwLock<HashMap<String, DiscoveredDevice>>> =
                Arc::new(RwLock::new(HashMap::new()));
            let service_index_by_fullname: Arc<RwLock<HashMap<String, ServiceIndexEntry>>> =
                Arc::new(RwLock::new(HashMap::new()));
            let first = ServiceInfo::new(
                SERVICE_TYPE,
                "Linux Peer One",
                "linux-peer-one.local.",
                "192.168.1.60",
                9527,
                version2_properties(TEST_DEVICE_ID, &fingerprint('e'), "linux", true),
            )
            .expect("first identity claim");
            let second = ServiceInfo::new(
                SERVICE_TYPE,
                "Linux Peer Two",
                "linux-peer-two.local.",
                "192.168.1.61",
                9527,
                version2_properties(TEST_DEVICE_ID, &fingerprint('f'), "linux", true),
            )
            .expect("conflicting identity claim");
            let second_fullname = second.get_fullname().to_string();

            MdnsBrowser::handle_event(
                ServiceEvent::ServiceResolved(Box::new(first.clone().as_resolved_service())),
                &discovered,
                &service_index_by_fullname,
                None,
                None,
                None,
                None,
            )
            .await;
            assert!(discovered.read().await.contains_key(TEST_DEVICE_ID));

            MdnsBrowser::handle_event(
                ServiceEvent::ServiceResolved(Box::new(second.as_resolved_service())),
                &discovered,
                &service_index_by_fullname,
                None,
                None,
                None,
                None,
            )
            .await;
            assert!(
                !discovered.read().await.contains_key(TEST_DEVICE_ID),
                "conflicting identity claims must not leave a connectable candidate"
            );

            MdnsBrowser::handle_event(
                ServiceEvent::ServiceRemoved(SERVICE_TYPE.to_string(), second_fullname),
                &discovered,
                &service_index_by_fullname,
                None,
                None,
                None,
                None,
            )
            .await;
            MdnsBrowser::handle_event(
                ServiceEvent::ServiceResolved(Box::new(first.as_resolved_service())),
                &discovered,
                &service_index_by_fullname,
                None,
                None,
                None,
                None,
            )
            .await;
            assert!(
                discovered.read().await.contains_key(TEST_DEVICE_ID),
                "a fresh resolution may restore a candidate after the conflict disappears"
            );
        });
    }

    #[test]
    fn version2_identity_values_are_strictly_validated() {
        let valid_fingerprint = fingerprint('a');
        let short_id = version2_properties("short-id", &valid_fingerprint, "linux", true);
        let short_id_info = ServiceInfo::new(
            SERVICE_TYPE,
            "Short ID",
            "short-id.local.",
            "192.168.1.62",
            9527,
            short_id,
        )
        .expect("short-id service info");
        assert!(matches!(
            MdnsBrowser::parse_service_info(&short_id_info),
            Err(AdvertisementError::InvalidDeviceId)
        ));

        let uppercase_fingerprint = fingerprint('A');
        let invalid_fingerprint_info = ServiceInfo::new(
            SERVICE_TYPE,
            "Uppercase Fingerprint",
            "uppercase-fingerprint.local.",
            "192.168.1.63",
            9527,
            version2_properties(TEST_DEVICE_ID, &uppercase_fingerprint, "linux", true),
        )
        .expect("uppercase-fingerprint service info");
        assert!(matches!(
            MdnsBrowser::parse_service_info(&invalid_fingerprint_info),
            Err(AdvertisementError::InvalidPublicKeyFingerprint)
        ));

        let ubuntu_platform_info = ServiceInfo::new(
            SERVICE_TYPE,
            "Ubuntu Token",
            "ubuntu-token.local.",
            "192.168.1.64",
            9527,
            version2_properties(TEST_DEVICE_ID, &valid_fingerprint, "ubuntu", true),
        )
        .expect("ubuntu-platform service info");
        assert!(matches!(
            MdnsBrowser::parse_service_info(&ubuntu_platform_info),
            Err(AdvertisementError::InvalidPlatform)
        ));
    }

    #[test]
    fn test_parse_service_info_accepts_pro_release_fields() {
        let mut props = HashMap::new();
        props.insert(txt_fields::DEVICE_ID.to_string(), "dev-1".to_string());
        props.insert(txt_fields::PUB_KEY_FP.to_string(), fingerprint('c'));
        props.insert(txt_fields::UNIQUE_ID.to_string(), "uid-1".to_string());
        props.insert(txt_fields::NAME.to_string(), "Device One".to_string());
        props.insert(txt_fields::PLATFORM.to_string(), "macos".to_string());
        props.insert(txt_fields::OS_VERSION.to_string(), "macOS 26.2".to_string());

        let info = ServiceInfo::new(SERVICE_TYPE, "dev-1", "host.local.", "", 1234, props)
            .expect("service info");
        let device = MdnsBrowser::parse_service_info(&info).expect("parsed device");
        assert_eq!(device.device_id, "dev-1");
        assert_eq!(device.unique_id.as_deref(), Some("uid-1"));
        assert_eq!(device.name, "Device One");
        assert_eq!(device.public_key_fingerprint, fingerprint('c'));
        assert_eq!(device.platform, Platform::MacOS);
        assert_eq!(device.os_version.as_deref(), Some("macOS 26.2"));
    }

    #[test]
    fn test_parse_service_info_accepts_alias_fields() {
        let mut props = HashMap::new();
        props.insert("device_id".to_string(), "dev-2".to_string());
        props.insert("pub_key_fp".to_string(), fingerprint('d'));
        props.insert("unique_id".to_string(), "uid-2".to_string());
        props.insert("fn".to_string(), "Fn Device".to_string());
        props.insert("os".to_string(), "windows".to_string());
        props.insert("os_version".to_string(), "Windows 11".to_string());

        let info = ServiceInfo::new(SERVICE_TYPE, "dev-2", "host.local.", "", 1234, props)
            .expect("service info");
        let device = MdnsBrowser::parse_service_info(&info).expect("parsed device");
        assert_eq!(device.device_id, "dev-2");
        assert_eq!(device.unique_id.as_deref(), Some("uid-2"));
        assert_eq!(device.name, "Fn Device");
        assert_eq!(device.public_key_fingerprint, fingerprint('d'));
        assert_eq!(device.platform, Platform::Windows);
        assert_eq!(device.os_version.as_deref(), Some("Windows 11"));
    }

    #[test]
    fn apple_link_measurements_are_optional_display_metadata() {
        let parse = |fields: &[(&str, &str)]| {
            let mut props = HashMap::from([
                ("deviceId".to_owned(), "measurement-device".to_owned()),
                ("pubKeyFP".to_owned(), fingerprint('b')),
            ]);
            props.extend(fields.iter().map(|(k, v)| (k.to_string(), v.to_string())));
            let info = ServiceInfo::new(
                SERVICE_TYPE,
                "measurement-device",
                "host.local.",
                "",
                1234,
                props,
            )
            .unwrap();
            let device = MdnsBrowser::parse_service_info(&info).unwrap();
            assert_eq!(device.public_key_fingerprint, fingerprint('b'));
            device
                .advertised_signal
                .map(|signal| (signal.percent, signal.rssi_dbm))
        };
        assert_eq!(parse(&[("wifiRSSI", "-65 dBm")]), Some((50., Some(-65))));
        assert_eq!(
            parse(&[("signalStrength", "0.77"), ("signalUnit", "fraction")]),
            Some((77., None))
        );
        assert_eq!(
            parse(&[("signal_percent", "65%"), ("rssi", "-49.5")]),
            Some((65., Some(-50)))
        );
        assert_eq!(
            parse(&[
                ("wifi_rssi", "-100"),
                ("signal", "0.45"),
                ("signal_unit", "dbm")
            ]),
            Some((0., Some(-100)))
        );
        assert_eq!(parse(&[("rssi", "-60"), ("wifiRSSI", "-45")]), None);
        for invalid in ["NaN", "Inf", "-1", "101", "36% of data"] {
            assert_eq!(parse(&[("signal", invalid)]), None);
        }
        assert_eq!(parse(&[]), None);
    }

    #[test]
    fn test_parse_service_info_accepts_remote_video_formats_alias() {
        let mut props = HashMap::new();
        props.insert("device_id".to_string(), "dev-3".to_string());
        props.insert("pub_key_fp".to_string(), "fp-3".to_string());
        props.insert(
            "remote_video_formats".to_string(),
            "jpeg,h264,hevc".to_string(),
        );

        let info = ServiceInfo::new(SERVICE_TYPE, "dev-3", "host.local.", "", 1234, props)
            .expect("service info");
        let device = MdnsBrowser::parse_service_info(&info).expect("parsed device");
        assert_eq!(
            device.remote_video_formats,
            vec!["jpeg".to_string(), "h264".to_string(), "hevc".to_string()]
        );
    }

    #[test]
    fn test_parse_service_info_matches_mac_baseline_alias_sample() {
        let sample_path = protocol_sample_path("discovery_txt_aliases.json");
        let raw = std::fs::read_to_string(&sample_path)
            .unwrap_or_else(|err| panic!("failed to read {}: {}", sample_path.display(), err));
        let parsed: Value = serde_json::from_str(&raw)
            .unwrap_or_else(|err| panic!("failed to parse {}: {}", sample_path.display(), err));
        let canonical = parsed
            .get("canonical")
            .and_then(Value::as_object)
            .expect("canonical sample object");
        let aliases = parsed
            .get("aliases")
            .and_then(Value::as_object)
            .expect("aliases sample object");

        let mut props = HashMap::new();
        for (key, value) in aliases {
            props.insert(key.clone(), value.as_str().unwrap_or_default().to_string());
        }

        let info = ServiceInfo::new(SERVICE_TYPE, "sample-dev", "host.local.", "", 1234, props)
            .expect("service info from baseline aliases");
        let device = MdnsBrowser::parse_service_info(&info).expect("parsed device");

        assert_eq!(
            device.device_id,
            canonical
                .get("deviceId")
                .and_then(Value::as_str)
                .expect("canonical deviceId")
        );
        assert_eq!(
            device.name,
            canonical
                .get("name")
                .and_then(Value::as_str)
                .expect("canonical name")
        );
        assert!(
            device.public_key_fingerprint.is_empty(),
            "malformed legacy fingerprints remain untrusted hints"
        );
        assert_eq!(
            device.unique_id.as_deref(),
            canonical.get("uniqueId").and_then(Value::as_str)
        );
        assert_eq!(
            device.platform,
            Platform::parse_lossy(
                canonical
                    .get("platform")
                    .and_then(Value::as_str)
                    .expect("canonical platform")
            )
        );
        assert_eq!(
            device.os_version.as_deref(),
            canonical.get("osVersion").and_then(Value::as_str)
        );
    }

    #[test]
    fn test_parse_service_info_remote_endpoint_maps_to_remote_addresses() {
        let mut props = HashMap::new();
        props.insert(
            txt_fields::DEVICE_ID.to_string(),
            "dev-remote-1".to_string(),
        );
        props.insert(
            txt_fields::PUB_KEY_FP.to_string(),
            "fp-remote-1".to_string(),
        );
        props.insert(txt_fields::NAME.to_string(), "Remote Device".to_string());
        props.insert(txt_fields::PLATFORM.to_string(), "macos".to_string());

        let info = ServiceInfo::new(
            REMOTE_SERVICE_TYPE,
            "dev-remote-1",
            "host.local.",
            "192.168.1.50",
            5901,
            props,
        )
        .expect("service info");
        let device = MdnsBrowser::parse_service_info_with_kind(&info, ServiceKind::Remote)
            .expect("parsed device");
        assert!(device.addresses.is_empty());
        assert_eq!(device.remote_addresses.len(), 1);
        assert_eq!(
            device.remote_addresses[0].port(),
            5901,
            "remote service port should map to remote endpoint"
        );
    }

    #[test]
    fn canonical_and_legacy_transfer_routes_merge_without_alias_duplicates() {
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        rt.block_on(async {
            let discovered: Arc<RwLock<HashMap<String, DiscoveredDevice>>> =
                Arc::new(RwLock::new(HashMap::new()));
            let service_index_by_fullname: Arc<RwLock<HashMap<String, ServiceIndexEntry>>> =
                Arc::new(RwLock::new(HashMap::new()));
            let mut props = HashMap::new();
            props.insert(
                txt_fields::DEVICE_ID.to_string(),
                "migration-peer".to_string(),
            );
            props.insert(txt_fields::NAME.to_string(), "Migration Peer".to_string());

            let canonical = ServiceInfo::new(
                TRANSFER_SERVICE_TYPE,
                "Migration Peer",
                "host.local.",
                "192.168.1.52",
                7002,
                props.clone(),
            )
            .expect("canonical transfer service");
            let canonical_fullname = canonical.get_fullname().to_string();
            let legacy = ServiceInfo::new(
                LEGACY_TRANSFER_SERVICE_TYPE,
                "Migration Peer",
                "host.local.",
                "192.168.1.52",
                7002,
                props,
            )
            .expect("legacy transfer service");
            let legacy_fullname = legacy.get_fullname().to_string();

            for info in [canonical, legacy] {
                MdnsBrowser::handle_event(
                    ServiceEvent::ServiceResolved(Box::new(info.as_resolved_service())),
                    &discovered,
                    &service_index_by_fullname,
                    None,
                    None,
                    None,
                    None,
                )
                .await;
            }

            {
                let devices = discovered.read().await;
                assert_eq!(devices.len(), 1);
                let device = devices.get("migration-peer").expect("merged peer");
                assert_eq!(device.transfer_addresses.len(), 1);
                assert_eq!(device.transfer_addresses[0].port(), 7002);
            }

            MdnsBrowser::handle_event(
                ServiceEvent::ServiceRemoved(TRANSFER_SERVICE_TYPE.to_string(), canonical_fullname),
                &discovered,
                &service_index_by_fullname,
                None,
                None,
                None,
                None,
            )
            .await;
            {
                let devices = discovered.read().await;
                let device = devices.get("migration-peer").expect("legacy route remains");
                assert!(device.is_online);
                assert_eq!(device.transfer_addresses.len(), 1);
            }

            MdnsBrowser::handle_event(
                ServiceEvent::ServiceRemoved(
                    LEGACY_TRANSFER_SERVICE_TYPE.to_string(),
                    legacy_fullname,
                ),
                &discovered,
                &service_index_by_fullname,
                None,
                None,
                None,
                None,
            )
            .await;
            let devices = discovered.read().await;
            assert!(!devices.contains_key("migration-peer"));
        });
    }

    #[test]
    fn test_service_removed_keeps_device_online_if_other_service_is_still_present() {
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        rt.block_on(async {
            let discovered: Arc<RwLock<HashMap<String, DiscoveredDevice>>> =
                Arc::new(RwLock::new(HashMap::new()));
            let service_index_by_fullname: Arc<RwLock<HashMap<String, ServiceIndexEntry>>> =
                Arc::new(RwLock::new(HashMap::new()));

            let mut props = HashMap::new();
            props.insert(txt_fields::DEVICE_ID.to_string(), "dev-mac-1".to_string());
            props.insert(txt_fields::PUB_KEY_FP.to_string(), "fp-mac-1".to_string());
            props.insert(txt_fields::NAME.to_string(), "My Mac".to_string());
            props.insert(txt_fields::PLATFORM.to_string(), "macos".to_string());

            let control_info = ServiceInfo::new(
                SERVICE_TYPE,
                "My Mac",
                "host.local.",
                "192.168.1.51",
                1234,
                props.clone(),
            )
            .expect("control service info");
            let control_fullname = control_info.get_fullname().to_string();
            MdnsBrowser::handle_event(
                ServiceEvent::ServiceResolved(Box::new(control_info.as_resolved_service())),
                &discovered,
                &service_index_by_fullname,
                None,
                None,
                None,
                None,
            )
            .await;

            let remote_info = ServiceInfo::new(
                REMOTE_SERVICE_TYPE,
                "My Mac",
                "host.local.",
                "192.168.1.51",
                5901,
                props,
            )
            .expect("remote service info");
            let remote_fullname = remote_info.get_fullname().to_string();
            MdnsBrowser::handle_event(
                ServiceEvent::ServiceResolved(Box::new(remote_info.as_resolved_service())),
                &discovered,
                &service_index_by_fullname,
                None,
                None,
                None,
                None,
            )
            .await;

            MdnsBrowser::handle_event(
                ServiceEvent::ServiceRemoved(SERVICE_TYPE.to_string(), control_fullname),
                &discovered,
                &service_index_by_fullname,
                None,
                None,
                None,
                None,
            )
            .await;

            {
                let devices = discovered.read().await;
                let device = devices.get("dev-mac-1").expect("device present");
                assert!(
                    device.is_online,
                    "device should remain online while remote service is still active"
                );
                assert_eq!(
                    device.best_remote_address().map(SocketAddr::port),
                    Some(5901)
                );
            }

            MdnsBrowser::handle_event(
                ServiceEvent::ServiceRemoved(REMOTE_SERVICE_TYPE.to_string(), remote_fullname),
                &discovered,
                &service_index_by_fullname,
                None,
                None,
                None,
                None,
            )
            .await;

            let devices = discovered.read().await;
            assert!(
                !devices.contains_key("dev-mac-1"),
                "device should be evicted after the last indexed service is removed"
            );
        });
    }

    #[test]
    fn test_service_removed_uses_fullname_index_instead_of_instance_name() {
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        rt.block_on(async {
            let discovered: Arc<RwLock<HashMap<String, DiscoveredDevice>>> =
                Arc::new(RwLock::new(HashMap::new()));
            let service_index_by_fullname: Arc<RwLock<HashMap<String, ServiceIndexEntry>>> =
                Arc::new(RwLock::new(HashMap::new()));

            // Simulate a macOS instance name that does NOT equal the stable deviceId.
            let mut props = HashMap::new();
            props.insert(txt_fields::DEVICE_ID.to_string(), "dev-mac-1".to_string());
            props.insert(txt_fields::PUB_KEY_FP.to_string(), "fp-mac-1".to_string());
            props.insert(txt_fields::NAME.to_string(), "My Mac".to_string());
            props.insert(txt_fields::PLATFORM.to_string(), "macos".to_string());

            let info = ServiceInfo::new(SERVICE_TYPE, "My Mac", "host.local.", "", 1234, props)
                .expect("service info");
            let fullname = info.get_fullname().to_string();

            MdnsBrowser::handle_event(
                ServiceEvent::ServiceResolved(Box::new(info.as_resolved_service())),
                &discovered,
                &service_index_by_fullname,
                None,
                None,
                None,
                None,
            )
            .await;

            {
                let devices = discovered.read().await;
                let device = devices.get("dev-mac-1").expect("device inserted");
                assert!(device.is_online);
            }

            MdnsBrowser::handle_event(
                ServiceEvent::ServiceRemoved(SERVICE_TYPE.to_string(), fullname),
                &discovered,
                &service_index_by_fullname,
                None,
                None,
                None,
                None,
            )
            .await;

            let devices = discovered.read().await;
            assert!(!devices.contains_key("dev-mac-1"));
        });
    }

    fn indexed_service(device_id: String) -> ServiceIndexEntry {
        ServiceIndexEntry {
            device: DiscoveredDevice::new(
                device_id,
                "Peer".to_string(),
                fingerprint('a'),
                Platform::Linux,
            ),
            kind: ServiceKind::Control,
        }
    }

    #[test]
    fn service_index_enforces_per_device_capacity_without_blocking_updates() {
        let mut index = HashMap::new();
        for service in 0..MAX_MDNS_SERVICES_PER_DEVICE {
            MdnsBrowser::index_service(
                &mut index,
                format!("service-{service}"),
                indexed_service("bounded-device".to_string()),
            )
            .expect("entry within the per-device limit");
        }
        assert!(
            MdnsBrowser::index_service(
                &mut index,
                "overflow-service".to_string(),
                indexed_service("bounded-device".to_string()),
            )
            .is_err()
        );
        MdnsBrowser::index_service(
            &mut index,
            "service-0".to_string(),
            indexed_service("bounded-device".to_string()),
        )
        .expect("an existing fullname remains refreshable at capacity");
        assert_eq!(index.len(), MAX_MDNS_SERVICES_PER_DEVICE);
    }

    #[test]
    fn service_index_enforces_distinct_device_capacity() {
        let mut index = HashMap::new();
        for device in 0..MAX_DISCOVERED_MDNS_DEVICES {
            MdnsBrowser::index_service(
                &mut index,
                format!("service-{device}"),
                indexed_service(format!("device-{device:04}")),
            )
            .expect("device within the discovery limit");
        }
        assert!(
            MdnsBrowser::index_service(
                &mut index,
                "overflow-service".to_string(),
                indexed_service("overflow-device".to_string()),
            )
            .is_err()
        );
        assert_eq!(index.len(), MAX_DISCOVERED_MDNS_DEVICES);
    }

    #[derive(Default)]
    struct DiscoveryEvents {
        devices: Arc<RwLock<HashMap<String, DiscoveredDevice>>>,
        services: Arc<RwLock<HashMap<String, ServiceIndexEntry>>>,
        updates: Arc<parking_lot::Mutex<Vec<DiscoveredDevice>>>,
        removals: Arc<parking_lot::Mutex<Vec<String>>>,
        local_identity: Option<LocalDiscoveryIdentity>,
        cancellation: Arc<AtomicBool>,
    }

    impl DiscoveryEvents {
        async fn apply(&self, event: ServiceEvent) {
            let updates = Arc::clone(&self.updates);
            let removals = Arc::clone(&self.removals);
            let on_discovered: DeviceDiscoveredCallback =
                Arc::new(move |device| updates.lock().push(device.clone()));
            let on_removed: DeviceRemovedCallback =
                Arc::new(move |device_id| removals.lock().push(device_id.to_string()));
            MdnsBrowser::handle_event(
                event,
                &self.devices,
                &self.services,
                Some(&on_discovered),
                Some(&on_removed),
                self.local_identity.as_ref(),
                Some(&self.cancellation),
            )
            .await;
        }

        async fn resolve(&self, service: &ServiceInfo) {
            self.apply(ServiceEvent::ServiceResolved(Box::new(
                service.clone().as_resolved_service(),
            )))
            .await;
        }

        async fn remove(&self, service_type: &str, fullname: &str) {
            self.apply(ServiceEvent::ServiceRemoved(
                service_type.to_string(),
                fullname.to_string(),
            ))
            .await;
        }
    }

    fn version2_service(service_type: &str, device_id: &str, instance: &str) -> ServiceInfo {
        ServiceInfo::new(
            service_type,
            instance,
            "peer.local.",
            "192.168.1.70",
            7000,
            version2_properties(
                device_id,
                &fingerprint('b'),
                "macos",
                matches!(service_type, SERVICE_TYPE | QUIC_SERVICE_TYPE),
            ),
        )
        .expect("version-2 service")
    }

    #[test]
    fn regression_quic_advertisement_is_not_a_tcp_control_endpoint() {
        let service = version2_service(QUIC_SERVICE_TYPE, TEST_DEVICE_ID, "Mac");
        let kind = ServiceKind::from_service_type(QUIC_SERVICE_TYPE);
        let device = MdnsBrowser::parse_resolved_service(&service.as_resolved_service(), kind)
            .expect("QUIC discovery candidate");
        assert!(
            device.addresses.is_empty(),
            "UDP SRV ports are not TCP routes"
        );
        assert_ne!(kind, ServiceKind::Control);
        assert_eq!(
            device.quic_addresses,
            vec![
                "192.168.1.70:7000"
                    .parse::<SocketAddr>()
                    .expect("QUIC endpoint")
            ]
        );
    }

    #[test]
    fn regression_version2_uses_service_instance_for_untrusted_display_name() {
        let service = version2_service(SERVICE_TYPE, TEST_DEVICE_ID, "Office Mac");
        let device = MdnsBrowser::parse_resolved_service(
            &service.as_resolved_service(),
            ServiceKind::Control,
        )
        .expect("Mac discovery candidate");
        assert_eq!(device.name, "Office Mac");
        assert_eq!(device.device_id, TEST_DEVICE_ID);
        assert!(device.capabilities.is_empty());
    }

    #[tokio::test]
    async fn regression_service_withdrawal_notifies_remaining_routes() {
        let events = DiscoveryEvents::default();
        let control = version2_service(SERVICE_TYPE, TEST_DEVICE_ID, "Mac");
        let remote = version2_service(REMOTE_SERVICE_TYPE, TEST_DEVICE_ID, "Mac");
        events.resolve(&control).await;
        events.resolve(&remote).await;
        events.remove(SERVICE_TYPE, control.get_fullname()).await;

        let updates = events.updates.lock();
        let device = updates.last().expect("remaining route update");
        assert!(
            device.addresses.is_empty(),
            "withdrawn control route reached the UI"
        );
        assert_eq!(device.remote_addresses.len(), 1);
        assert!(events.removals.lock().is_empty());
    }

    #[tokio::test]
    async fn regression_reassigned_fullname_evicts_its_previous_device() {
        let events = DiscoveryEvents::default();
        let old = version2_service(SERVICE_TYPE, TEST_DEVICE_ID, "Reinstalled Mac");
        let replacement_id = "abcdef12-1234-1234-1234-123456789abc";
        let replacement = version2_service(SERVICE_TYPE, replacement_id, "Reinstalled Mac");
        events.resolve(&old).await;
        events.resolve(&replacement).await;

        let devices = events.devices.read().await;
        assert!(
            !devices.contains_key(TEST_DEVICE_ID),
            "old identity must not become a ghost"
        );
        assert!(devices.contains_key(replacement_id));
        assert_eq!(events.removals.lock().as_slice(), &[TEST_DEVICE_ID]);
    }

    #[tokio::test]
    async fn regression_invalid_refresh_withdraws_previously_valid_service() {
        let events = DiscoveryEvents::default();
        let valid = version2_service(SERVICE_TYPE, TEST_DEVICE_ID, "Mac");
        events.resolve(&valid).await;
        let mut properties = version2_properties(TEST_DEVICE_ID, &fingerprint('b'), "macos", true);
        properties.insert("name".to_string(), "forbidden v2 field".to_string());
        let invalid = ServiceInfo::new(
            SERVICE_TYPE,
            "Mac",
            "peer.local.",
            "192.168.1.70",
            7000,
            properties,
        )
        .expect("invalid v2 refresh");
        events.resolve(&invalid).await;
        assert!(!events.devices.read().await.contains_key(TEST_DEVICE_ID));
        assert_eq!(events.removals.lock().as_slice(), &[TEST_DEVICE_ID]);
    }

    #[tokio::test]
    async fn regression_dns_fullname_removal_is_ascii_case_insensitive() {
        let events = DiscoveryEvents::default();
        let service = version2_service(SERVICE_TYPE, TEST_DEVICE_ID, "Office Mac");
        events.resolve(&service).await;
        events
            .remove(SERVICE_TYPE, &service.get_fullname().to_ascii_uppercase())
            .await;
        assert!(events.devices.read().await.is_empty());
        assert!(events.services.read().await.is_empty());
    }

    #[tokio::test]
    async fn regression_conflict_withdrawal_restores_current_surviving_record() {
        let events = DiscoveryEvents::default();
        let valid = version2_service(SERVICE_TYPE, TEST_DEVICE_ID, "Mac");
        let conflict = ServiceInfo::new(
            SERVICE_TYPE,
            "Conflicting Mac",
            "other.local.",
            "192.168.1.71",
            7001,
            version2_properties(TEST_DEVICE_ID, &fingerprint('c'), "macos", true),
        )
        .expect("conflicting claim");
        events.resolve(&valid).await;
        events.resolve(&conflict).await;
        assert!(events.devices.read().await.is_empty());
        events.remove(SERVICE_TYPE, conflict.get_fullname()).await;
        let devices = events.devices.read().await;
        let device = devices
            .get(TEST_DEVICE_ID)
            .expect("surviving record must be visible again");
        assert_eq!(device.public_key_fingerprint, fingerprint('b'));
        assert_eq!(
            device.addresses,
            vec!["192.168.1.70:7000".parse::<SocketAddr>().expect("endpoint")]
        );
    }

    #[test]
    fn ipv6_service_endpoints_preserve_interface_scope_and_validate_routes() {
        let link_local: IpAddr = "fe80::1234".parse().expect("link-local IPv6");
        let first = MdnsBrowser::service_socket_address(link_local, 7000, 4).expect("scoped route");
        let second =
            MdnsBrowser::service_socket_address(link_local, 7000, 7).expect("other interface");
        assert_eq!(
            first,
            "[fe80::1234%4]:7000"
                .parse::<SocketAddr>()
                .expect("first endpoint")
        );
        assert_ne!(first, second, "interfaces are part of a link-local route");
        assert_eq!(
            MdnsBrowser::service_socket_address(link_local, 7000, 0),
            Err(AdvertisementError::MissingIpv6Scope),
        );
        for invalid in [
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.251",
            "::",
            "ff02::fb",
        ] {
            assert_eq!(
                MdnsBrowser::service_socket_address(invalid.parse().expect("IP"), 7000, 4),
                Err(AdvertisementError::InvalidServiceAddress),
            );
        }
        assert_eq!(
            MdnsBrowser::service_socket_address("192.0.2.1".parse().expect("IP"), 0, 0),
            Err(AdvertisementError::InvalidServicePort),
        );
        assert!(
            MdnsBrowser::service_socket_address(
                "2001:db8::1".parse().expect("global IPv6"),
                7000,
                0
            )
            .is_ok()
        );
    }

    #[test]
    fn resolved_address_capacity_is_checked_before_copying_into_the_registry() {
        let mut service =
            version2_service(SERVICE_TYPE, TEST_DEVICE_ID, "Mac").as_resolved_service();
        service.addresses = (1..=MAX_MDNS_ADDRESSES_PER_SERVICE)
            .map(|index| {
                ScopedIp::from(IpAddr::V4(std::net::Ipv4Addr::new(
                    192,
                    0,
                    2,
                    u8::try_from(index).expect("test address"),
                )))
            })
            .collect();
        let parsed = MdnsBrowser::parse_resolved_service(&service, ServiceKind::Control)
            .expect("exact address capacity");
        assert_eq!(parsed.addresses.len(), MAX_MDNS_ADDRESSES_PER_SERVICE);
        service.addresses.insert(ScopedIp::from(
            "192.0.2.254".parse::<IpAddr>().expect("overflow address"),
        ));
        assert!(matches!(
            MdnsBrowser::parse_resolved_service(&service, ServiceKind::Control),
            Err(AdvertisementError::AddressCapacityExceeded),
        ));
    }

    #[test]
    fn service_instance_names_round_trip_without_becoming_identity() {
        for name in [
            "Office Mac",
            "Office.Mac",
            r"Office\Mac",
            r"Office\.Mac",
            "书房 Mac",
        ] {
            let service = version2_service(SERVICE_TYPE, TEST_DEVICE_ID, name);
            let device = MdnsBrowser::parse_service_info(&service).expect("escaped DNS-SD name");
            assert_eq!(device.name, name);
            assert_eq!(device.device_id, TEST_DEVICE_ID);
        }
        let mut local = DiscoveredDevice::new(
            TEST_DEVICE_ID.to_string(),
            "a".repeat(63),
            fingerprint('b'),
            Platform::Linux,
        );
        assert!(MdnsAdvertiser::build_service_info(&local, SERVICE_TYPE, 7000, "host").is_ok());
        for invalid in [
            String::new(),
            "a".repeat(64),
            "名".repeat(22),
            "Peer\nName".to_string(),
        ] {
            local.name = invalid;
            assert!(
                MdnsAdvertiser::build_service_info(&local, SERVICE_TYPE, 7000, "host").is_err()
            );
        }
    }

    #[tokio::test]
    async fn self_filter_uses_stable_identity_not_display_name_or_platform() {
        let events = DiscoveryEvents {
            local_identity: Some(LocalDiscoveryIdentity {
                device_id: TEST_DEVICE_ID.to_string(),
                public_key_fingerprint: fingerprint('b'),
            }),
            ..DiscoveryEvents::default()
        };
        let local = version2_service(
            SERVICE_TYPE,
            &TEST_DEVICE_ID.to_ascii_uppercase(),
            "Office Mac",
        );
        events.resolve(&local).await;
        assert!(events.devices.read().await.is_empty());

        let remote_id = "abcdef12-1234-1234-1234-123456789abc";
        let same_key = version2_service(SERVICE_TYPE, remote_id, "Office Mac");
        events.resolve(&same_key).await;
        assert!(events.devices.read().await.is_empty());

        let remote = ServiceInfo::new(
            SERVICE_TYPE,
            "Office Mac",
            "peer.local.",
            "192.168.1.75",
            7000,
            version2_properties(remote_id, &fingerprint('c'), "macos", true),
        )
        .expect("different device with the same name");
        events.resolve(&remote).await;
        assert_eq!(events.devices.read().await.len(), 1);
        assert!(events.devices.read().await.contains_key(remote_id));

        let loopback = ServiceInfo::new(
            SERVICE_TYPE,
            "Loopback",
            "loopback.local.",
            "127.0.0.2",
            7000,
            version2_properties(
                "fedcba12-1234-1234-1234-123456789abc",
                &fingerprint('d'),
                "linux",
                true,
            ),
        )
        .expect("loopback advertisement");
        events.resolve(&loopback).await;
        assert_eq!(events.devices.read().await.len(), 1);
    }

    #[tokio::test]
    async fn queued_event_cannot_publish_after_browse_cancellation() {
        let events = Arc::new(DiscoveryEvents::default());
        let service = version2_service(SERVICE_TYPE, TEST_DEVICE_ID, "Mac");
        let guard = events.services.write().await;
        let pending_events = Arc::clone(&events);
        let pending = tokio::spawn(async move { pending_events.resolve(&service).await });
        tokio::task::yield_now().await;
        events.cancellation.store(true, Ordering::Release);
        drop(guard);
        pending.await.expect("queued event exits");
        assert!(events.devices.read().await.is_empty());
        assert!(events.services.read().await.is_empty());
        assert!(events.updates.lock().is_empty());
        assert!(events.removals.lock().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_fullname_changes_keep_registry_and_callbacks_consistent() {
        let events = Arc::new(DiscoveryEvents::default());
        let mut workers = tokio::task::JoinSet::new();
        for revision in 0..32 {
            let events = Arc::clone(&events);
            workers.spawn(async move {
                let device_id = format!("12345678-1234-1234-1234-{revision:012}");
                let service = version2_service(SERVICE_TYPE, &device_id, "Same DNS Instance");
                events.resolve(&service).await;
            });
        }
        while let Some(result) = workers.join_next().await {
            result.expect("event worker");
        }
        let services = events.services.read().await;
        let devices = events.devices.read().await;
        assert_eq!(services.len(), 1);
        assert_eq!(devices.len(), 1);
        let current_id = &services
            .values()
            .next()
            .expect("current service")
            .device
            .device_id;
        assert!(devices.contains_key(current_id));
        assert_eq!(
            &events.updates.lock().last().expect("last update").device_id,
            current_id
        );
        assert_eq!(events.removals.lock().len(), 31);
    }

    #[tokio::test]
    async fn service_routes_and_capability_hints_are_rebuilt_after_each_withdrawal() {
        let events = DiscoveryEvents::default();
        let control = version2_service(SERVICE_TYPE, TEST_DEVICE_ID, "Mac");
        let quic = version2_service(QUIC_SERVICE_TYPE, TEST_DEVICE_ID, "Mac");
        let remote = version2_service(REMOTE_SERVICE_TYPE, TEST_DEVICE_ID, "Mac");
        let transfer = version2_service(TRANSFER_SERVICE_TYPE, TEST_DEVICE_ID, "Mac");
        for service in [&transfer, &quic, &remote, &control] {
            events.resolve(service).await;
        }
        {
            let devices = events.devices.read().await;
            let device = devices.get(TEST_DEVICE_ID).expect("combined peer");
            assert_eq!(device.addresses.len(), 1);
            assert_eq!(device.quic_addresses.len(), 1);
            assert!(device.has_capability(DeviceCapability::FileTransfer));
            assert!(device.has_capability(DeviceCapability::RemoteDesktopView));
        }
        events
            .remove(REMOTE_SERVICE_TYPE, remote.get_fullname())
            .await;
        events
            .remove(TRANSFER_SERVICE_TYPE, transfer.get_fullname())
            .await;
        let updates = events.updates.lock();
        let device = updates.last().expect("current peer snapshot");
        assert!(device.remote_addresses.is_empty());
        assert!(device.transfer_addresses.is_empty());
        assert!(device.capabilities.is_empty());
        assert_eq!(device.addresses.len(), 1);
        assert_eq!(device.quic_addresses.len(), 1);
    }

    #[test]
    fn legacy_txt_is_bounded_and_invalid_utf8_or_boolean_fields_are_rejected() {
        let mut properties =
            version2_properties(TEST_DEVICE_ID, &fingerprint('b'), "windows", true);
        properties.remove("version");
        for index in 0..12 {
            properties.insert(format!("extension{index}"), "a".repeat(100));
        }
        let large = ServiceInfo::new(
            SERVICE_TYPE,
            "Windows",
            "peer.local.",
            "192.0.2.1",
            7000,
            properties,
        )
        .expect("large legacy record");
        assert!(matches!(
            MdnsBrowser::parse_service_info(&large),
            Err(AdvertisementError::RecordTooLarge { .. })
        ));

        for property in [
            mdns_sd::TxtProperty::from(("name", [0xff_u8])),
            mdns_sd::TxtProperty::from("booleanFlag"),
        ] {
            let properties = vec![
                mdns_sd::TxtProperty::from(("deviceId", TEST_DEVICE_ID.as_bytes())),
                property,
            ];
            let service = ServiceInfo::new(
                SERVICE_TYPE,
                "Windows",
                "peer.local.",
                "192.0.2.1",
                7000,
                properties,
            )
            .expect("malformed legacy field");
            assert!(matches!(
                MdnsBrowser::parse_service_info(&service),
                Err(AdvertisementError::InvalidTxtField)
            ));
        }
    }

    #[test]
    fn regression_legacy_identity_aliases_match_apple_contract() {
        for device_key in [
            "deviceId",
            "id",
            "deviceID",
            "device_id",
            "uuid",
            "uniqueId",
            "unique_id",
        ] {
            for fingerprint_key in [
                "pubKeyFP",
                "pubKeyFp",
                "pub_key_fp",
                "identityFingerprint",
                "publicKeyFingerprint",
            ] {
                let properties = HashMap::from([
                    (device_key.to_string(), TEST_DEVICE_ID.to_string()),
                    (fingerprint_key.to_string(), fingerprint('b')),
                    ("platform".to_string(), "windows".to_string()),
                ]);
                let service = ServiceInfo::new(
                    SERVICE_TYPE,
                    "Windows",
                    "peer.local.",
                    "192.168.1.72",
                    7000,
                    properties,
                )
                .expect("legacy service");
                let device =
                    MdnsBrowser::parse_service_info(&service).expect("shared identity alias");
                assert_eq!(device.device_id, TEST_DEVICE_ID, "{device_key}");
                assert_eq!(
                    device.public_key_fingerprint,
                    fingerprint('b'),
                    "{fingerprint_key}"
                );
                assert_eq!(device.platform, Platform::Windows);
            }
        }
    }
}
