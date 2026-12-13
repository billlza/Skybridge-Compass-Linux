//! Background MAIN is opt-in for one exact trusted signer. Consume the
//! existing discovery stream, without initiating new scans or opening a viewer.
use super::{AppSettings, DeviceCapability, DiscoveredDevice, RuntimeSettings};
use skybridge_core::p2p::{
    TcpControlHandle, TcpControlService,
    device_text::{DeviceMessages, FollowApproval, Mailbox},
};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{oneshot, watch};

pub(super) fn configure(messages: &DeviceMessages, settings: &AppSettings) {
    let master = settings.device.auto_connect_paired_devices && settings.network.enable_mdns;
    let clipboard = settings
        .device
        .capabilities
        .contains(&DeviceCapability::Clipboard)
        && settings.deployment.clipboard_policy == skybridge_ui::settings::ClipboardPolicy::Enabled;
    messages.set_follow_policy(master, clipboard);
}

fn retry_delay(previous: Duration) -> Duration {
    (previous * 2).clamp(Duration::from_secs(30), Duration::from_secs(300))
}
fn interval(on_ac: bool, conserve: bool, sample: u16) -> Duration {
    let seconds = if conserve {
        90
    } else if on_ac {
        15
    } else {
        45
    };
    Duration::from_millis(seconds * (800 + u64::from(sample) * 400 / u64::from(u16::MAX)))
}

fn next_interval() -> Duration {
    // Unknown hardware uses the battery interval. Never query or modify system
    // power settings through privileged interfaces.
    let conserve = std::fs::read_to_string("/sys/firmware/acpi/platform_profile")
        .is_ok_and(|v| matches!(v.trim(), "low-power" | "quiet"));
    let ac = std::fs::read_dir("/sys/class/power_supply").is_ok_and(|entries| {
        entries.filter_map(Result::ok).any(|item| {
            std::fs::read_to_string(item.path().join("type")).is_ok_and(|s| s.trim() == "Mains")
                && std::fs::read_to_string(item.path().join("online"))
                    .is_ok_and(|s| s.trim() == "1")
        })
    });
    interval(ac, conserve, uuid::Uuid::new_v4().as_u128() as u16)
}

fn unique_route<'a>(
    id: &str,
    fingerprint: &str,
    devices: &'a [DiscoveredDevice],
    ipv6: bool,
) -> Option<&'a DiscoveredDevice> {
    let mut matches = devices.iter().filter(|d| {
        d.is_online
            && d.device_id == id
            && d.last_seen.elapsed() <= Duration::from_secs(120)
            && !d.addresses.is_empty()
    });
    let first = matches.next()?;
    let address = first.control_endpoint(false, ipv6)?;
    if address.port() == 0
        || address.ip().is_unspecified()
        || address.ip().is_multicast()
        || !first
            .public_key_fingerprint
            .eq_ignore_ascii_case(fingerprint)
        || matches.any(|d| {
            !d.public_key_fingerprint.eq_ignore_ascii_case(fingerprint)
                || d.control_endpoint(false, ipv6) != Some(address)
        })
    {
        return None;
    }
    Some(first)
}

struct Running {
    approval: FollowApproval,
    handle: TcpControlHandle,
    started: Instant,
    authenticated: bool,
}

#[derive(Default)]
struct Supervisor {
    running: Vec<Running>,
    deferred: HashMap<String, (Instant, Duration)>,
}

impl Supervisor {
    fn failed(&mut self, fingerprint: &str) {
        let last = self
            .deferred
            .get(fingerprint)
            .map_or(Duration::ZERO, |(_, delay)| *delay);
        self.deferred
            .insert(fingerprint.to_owned(), (Instant::now(), retry_delay(last)));
    }

    async fn observe(&mut self, mailbox: &Mailbox) {
        let mut attempts = std::mem::take(&mut self.running);
        for mut link in attempts.drain(..) {
            let peer = link.approval.peer();
            if !link.approval.is_current() {
                if let Err(error) = link.handle.close().await {
                    tracing::warn!(%error,"Automatic connection shutdown failed");
                }
                continue;
            }
            if !link.handle.is_finished() && mailbox.connected(peer) {
                link.authenticated = true;
                self.deferred.remove(peer.fingerprint());
            }
            if link.handle.is_finished()
                || (!link.authenticated && link.started.elapsed() >= Duration::from_secs(30))
            {
                if let Err(error) = link.handle.close().await {
                    tracing::debug!(%error,"Automatic transport ended");
                }
                self.failed(peer.fingerprint());
                tracing::info!("Automatic MAIN ended; retry delayed");
                continue;
            }
            self.running.push(link);
        }
    }

    async fn reconcile(
        &mut self,
        control: &TcpControlService,
        mailbox: Mailbox,
        settings: &RuntimeSettings,
        devices: &watch::Receiver<Vec<DiscoveredDevice>>,
    ) {
        self.observe(&mailbox).await;
        if !mailbox.is_current() {
            return;
        }
        let source = mailbox.clone();
        let approvals = match tokio::task::spawn_blocking(move || source.automatic_peers()).await {
            Ok(Ok(peers)) => peers,
            Ok(Err(error)) => {
                tracing::warn!(?error, "Could not load background connection permissions");
                return;
            }
            Err(_) => {
                tracing::error!("Background permission worker stopped");
                return;
            }
        };
        self.deferred.retain(|fingerprint, _| {
            approvals
                .iter()
                .any(|a| a.peer().fingerprint() == fingerprint)
        });
        for approval in approvals {
            if self.running.len() >= 8 {
                break;
            }
            let peer = approval.peer();
            if !approval.is_current()
                || mailbox.connected(peer)
                || self
                    .running
                    .iter()
                    .any(|r| r.approval.peer().device_id() == peer.device_id())
                || self
                    .deferred
                    .get(peer.fingerprint())
                    .is_some_and(|(at, delay)| at.elapsed() < *delay)
            {
                continue;
            }
            let Ok((ipv6, timeout)) = settings
                .inspect_current(|s| (s.network.prefer_ipv6, s.network.connection_timeout_secs))
            else {
                return;
            };
            let Some(device) = unique_route(
                peer.device_id(),
                peer.fingerprint(),
                &devices.borrow(),
                ipv6,
            )
            .cloned() else {
                continue;
            };
            let connect = control.connect_automatic(
                &approval,
                &device,
                ipv6,
                Duration::from_secs(timeout.into()),
            );
            match tokio::time::timeout(Duration::from_secs(35), connect).await {
                Ok(Ok(handle)) => self.running.push(Running {
                    approval,
                    handle,
                    started: Instant::now(),
                    authenticated: false,
                }),
                Ok(Err(_)) | Err(_) if approval.is_current() => {
                    self.failed(peer.fingerprint());
                    tracing::info!("Automatic connection unavailable; retry delayed");
                }
                _ => tracing::debug!("Automatic connection cancelled by user or account change"),
            }
        }
    }

    async fn shutdown(self) {
        for task in self.running {
            if let Err(error) = task.handle.close().await {
                tracing::warn!(%error,"Automatic connection did not close cleanly");
            }
        }
    }
}

pub(super) async fn run(
    control: Arc<TcpControlService>,
    messages: DeviceMessages,
    settings: RuntimeSettings,
    devices: watch::Receiver<Vec<DiscoveredDevice>>,
    mut stop: oneshot::Receiver<()>,
) {
    let mut state = Supervisor::default();
    let mut changes = messages.follow_changes();
    let mut prior = messages.mailbox();
    loop {
        if !prior.is_current() {
            state.deferred.clear();
            prior = messages.mailbox();
        }
        tokio::select! {
            _ = &mut stop => break,
            _ = state.reconcile(&control,prior.clone(), &settings,&devices)=>{}
        }
        // Use the most recent discovery snapshot at the scheduled interval.
        // A burst of advertisements must not trigger extra reads of the
        // keyring or power supply. Permission changes wake us immediately.
        let delay = if messages.has_follow_choices() || !state.running.is_empty() {
            match tokio::task::spawn_blocking(next_interval).await {
                Ok(duration) => Some(duration),
                Err(_) => {
                    tracing::error!("Could not determine background connection interval");
                    break;
                }
            }
        } else {
            None
        };
        tokio::select! {
            _ = &mut stop=>break,
            result=changes.changed()=>if result.is_err(){break;},
            _=async {
                match delay {
                    Some(value)=>tokio::time::sleep(value).await,
                    None=>std::future::pending::<()>().await,
                }
            }=>{}
        }
    }
    state.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use skybridge_core::discovery::Platform;

    #[test]
    fn only_recent_exact_tcp_advertisements_can_start_follow() {
        let fp = "a".repeat(64);
        let mut device =
            DiscoveredDevice::new("paired".into(), "Peer".into(), fp.clone(), Platform::Linux);
        let route =
            |entries: &[DiscoveredDevice]| unique_route("paired", &fp, entries, false).is_some();
        device
            .quic_addresses
            .push("127.0.0.1:4321".parse().unwrap());
        assert!(!route(&[device.clone()]));
        device.addresses.push("127.0.0.1:1234".parse().unwrap());
        assert!(route(&[device.clone()]));
        let mut conflict = device.clone();
        conflict.public_key_fingerprint = "b".repeat(64);
        assert!(!route(&[device.clone(), conflict]));
        let mut conflict = device.clone();
        conflict.addresses[0].set_port(5555);
        assert!(!route(&[device.clone(), conflict]));
        device.is_online = false;
        assert!(!route(&[device.clone()]));
        device.is_online = true;
        device.last_seen = Instant::now() - Duration::from_secs(121);
        assert!(!route(&[device]));
    }

    #[test]
    fn automatic_retries_and_reconciliation_have_bounded_power_cost() {
        let mut wait = Duration::ZERO;
        for target in [30, 60, 120, 240, 300, 300] {
            wait = retry_delay(wait);
            assert_eq!(wait.as_secs(), target);
        }
        for (ac, conserve, seconds) in [(true, false, 15), (false, false, 45), (true, true, 90)] {
            assert_eq!(interval(ac, conserve, 0).as_millis(), seconds * 800);
            assert_eq!(interval(ac, conserve, u16::MAX).as_millis(), seconds * 1200);
        }
    }
}
