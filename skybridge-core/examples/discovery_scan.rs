//! Bounded, browse-only observation of the production mDNS implementation.
//! No advertisements, identity persistence, pairing, or connection attempts.

use serde::Serialize;
use skybridge_core::discovery::{MdnsBrowser, Platform};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

#[derive(Serialize)]
struct ObservedDevice {
    device_id: String,
    name: String,
    advertised_platform: Platform,
    tcp_control: Vec<SocketAddr>,
    quic_control: Vec<SocketAddr>,
    remote: Vec<SocketAddr>,
    transfer: Vec<SocketAddr>,
}

#[derive(Serialize)]
struct Observation {
    duration_seconds: u64,
    required_platforms: Vec<Platform>,
    missing_platforms: Vec<Platform>,
    devices: Vec<ObservedDevice>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_writer(std::io::stderr)
        .try_init()
        .map_err(std::io::Error::other)?;
    let mut arguments = std::env::args().skip(1);
    let seconds = arguments
        .next()
        .map(|value| value.parse::<u64>())
        .transpose()?
        .unwrap_or(10);
    if !(1..=60).contains(&seconds) {
        return Err("observation duration must be 1..=60 seconds".into());
    }
    let mut required_platforms = Vec::new();
    if let Some(required) = arguments.next() {
        for token in required.split(',') {
            let platform = Platform::parse_lossy(token);
            if platform == Platform::Unknown {
                return Err(format!("unknown required platform: {token}").into());
            }
            if !required_platforms.contains(&platform) {
                required_platforms.push(platform);
            }
        }
    }
    if arguments.next().is_some() {
        return Err(
            "usage: discovery_scan [seconds] [macos,ios,ipados,android,windows,linux]".into(),
        );
    }

    let mut browser = MdnsBrowser::new()?;
    browser.start_browse()?;
    tokio::time::sleep(Duration::from_secs(seconds)).await;
    let mut devices = browser.devices().await;
    browser.stop_until(Instant::now() + Duration::from_secs(2))?;
    devices.sort_by(|left, right| left.device_id.cmp(&right.device_id));
    let missing_platforms: Vec<_> = required_platforms
        .iter()
        .copied()
        .filter(|platform| !devices.iter().any(|device| device.platform == *platform))
        .collect();
    let missing_required_platforms = !missing_platforms.is_empty();
    let observation = Observation {
        duration_seconds: seconds,
        required_platforms,
        missing_platforms,
        devices: devices
            .into_iter()
            .map(|device| ObservedDevice {
                device_id: device.device_id,
                name: device.name,
                advertised_platform: device.platform,
                tcp_control: device.addresses,
                quic_control: device.quic_addresses,
                remote: device.remote_addresses,
                transfer: device.transfer_addresses,
            })
            .collect(),
    };
    serde_json::to_writer_pretty(std::io::stdout().lock(), &observation)?;
    println!();
    if missing_required_platforms {
        return Err(
            "required platform advertisements were not observed; physical discovery is unverified"
                .into(),
        );
    }
    Ok(())
}
