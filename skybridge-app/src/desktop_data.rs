//! Live desktop data. No account tokens are sent to the weather provider.
use crate::desktop_weather::DesktopNetwork;
use gtk4::{glib, prelude::*};
use skybridge_ui::pages::MonitorSnapshot;
use skybridge_ui::pages::{DashboardPage, MonitorPage, UsbDeviceSummary, UsbPage};
use skybridge_ui::utils::text;
use std::{
    cell::{Cell, RefCell},
    rc::{Rc, Weak},
    sync::Arc,
    time::{Duration, Instant},
};

fn cpu_throttle_paths(cpu_root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let Ok(entries) = cpu_root.read_dir() else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_str()
                .and_then(|s| s.strip_prefix("cpu"))
                .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
        })
        .map(|e| e.path().join("thermal_throttle/core_throttle_count"))
        .filter(|p| p.is_file())
        .collect()
}

/// GIO resolves the system route for the same HTTPS service as the latency probe. Keep only
/// the proxy/direct decision. Proxy URLs may contain credentials and never reach UI or logs.
async fn desktop_proxy_route() -> Option<bool> {
    let resolver = gtk4::gio::ProxyResolver::default();
    if !resolver.is_supported() {
        return None;
    }
    let routes = glib::future_with_timeout(
        Duration::from_secs(3),
        resolver.lookup_future("https://skybridge-compass.vercel.app"),
    )
    .await
    .ok()?
    .ok()?;
    let route = routes.first()?.as_str();
    if route == "direct://" {
        Some(false)
    } else {
        route
            .split_once("://")
            .filter(|(scheme, address)| !scheme.is_empty() && !address.is_empty())
            .map(|_| true)
    }
}

fn sample_throttle(
    paths: &[std::path::PathBuf],
    previous: &mut std::collections::BTreeMap<std::path::PathBuf, u64>,
) -> Option<bool> {
    let mut result = None;
    let current = paths
        .iter()
        .filter_map(|path| {
            let value = std::fs::read_to_string(path)
                .ok()?
                .trim()
                .parse::<u64>()
                .ok()?;
            if let Some(old) = previous.get(path)
                && value >= *old
            {
                result = Some(result.unwrap_or(false) || value > *old);
            }
            Some((path.clone(), value))
        })
        .collect();
    *previous = current;
    result
}

fn root_disk_usage() -> Option<f64> {
    let info = gtk4::gio::File::for_path("/")
        .query_filesystem_info(
            "filesystem::size,filesystem::free",
            None::<&gtk4::gio::Cancellable>,
        )
        .ok()?;
    if !info.has_attribute("filesystem::size") || !info.has_attribute("filesystem::free") {
        return None;
    }
    let total = info.attribute_uint64("filesystem::size");
    let available = info.attribute_uint64("filesystem::free");
    (total > 0 && available <= total).then(|| (total - available) as f64 * 100.0 / total as f64)
}

fn exposed_fan_inputs(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let Ok(sensors) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    sensors
        .filter_map(Result::ok)
        .filter_map(|sensor| std::fs::read_dir(sensor.path()).ok())
        .flatten()
        .filter_map(Result::ok)
        .filter(|entry| {
            entry.file_name().to_str().is_some_and(|name| {
                name.strip_prefix("fan")
                    .and_then(|s| s.strip_suffix("_input"))
                    .is_some_and(|digits| {
                        !digits.is_empty() && digits.bytes().all(|d| d.is_ascii_digit())
                    })
            })
        })
        .map(|entry| entry.path())
        .collect()
}

fn fan_speed(inputs: &[std::path::PathBuf]) -> Option<f64> {
    use std::io::Read;
    inputs
        .iter()
        .filter_map(|path| {
            let mut text = String::new();
            std::fs::File::open(path)
                .ok()?
                .take(32)
                .read_to_string(&mut text)
                .ok()?;
            text.trim().parse::<u32>().ok()
        })
        .max()
        .map(f64::from)
}

fn gpu_busy_inputs(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let Ok(entries) = root.read_dir() else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name();
            let id = name.to_str()?.strip_prefix("card")?;
            if id.is_empty() || !id.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            let path = entry.path().join("device/gpu_busy_percent");
            path.is_file().then_some(path)
        })
        .collect()
}

fn gpu_utilization(inputs: &[std::path::PathBuf]) -> Option<f64> {
    inputs
        .iter()
        .filter_map(|path| {
            let percent = std::fs::read_to_string(path)
                .ok()?
                .trim()
                .parse::<u8>()
                .ok()?;
            (percent <= 100).then_some(percent)
        })
        .max()
        .map(f64::from)
}

struct Measurements {
    system: Result<sysinfo::System, sysinfo::Error>,
    networks: Result<sysinfo::Networks, sysinfo::Error>,
    components: Result<sysinfo::Components, sysinfo::Error>,
    previous: Option<Instant>,
    last_usb_scan: Option<Instant>,
    fan_inputs: Vec<std::path::PathBuf>,
    previous_throttle_counts: std::collections::BTreeMap<std::path::PathBuf, u64>,
    throttle_paths: Vec<std::path::PathBuf>,
    gpu_inputs: Vec<std::path::PathBuf>,
    next_sensor_probe: Instant,
}
impl Measurements {
    fn new() -> Self {
        let system = sysinfo::System::new();
        let networks = sysinfo::Networks::new();
        let components = sysinfo::Components::new();
        for (source, error) in [
            ("system", system.as_ref().err()),
            ("network", networks.as_ref().err()),
            ("temperature", components.as_ref().err()),
        ] {
            if let Some(error) = error {
                tracing::warn!(source,%error,"Measurement source unavailable");
            }
        }
        Self {
            system,
            networks,
            components,
            previous: None,
            last_usb_scan: None,
            fan_inputs: Vec::new(),
            previous_throttle_counts: Default::default(),
            throttle_paths: Vec::new(),
            gpu_inputs: Vec::new(),
            next_sensor_probe: Instant::now(),
        }
    }
    fn sample(&mut self) -> MonitorSnapshot {
        let now = Instant::now();
        let elapsed = self
            .previous
            .replace(now)
            .map(|previous| now.duration_since(previous));
        let (cpu, memory) = match &mut self.system {
            Ok(system) => {
                system.refresh_cpu_usage();
                system.refresh_memory();
                let cpu = elapsed
                    .filter(|d| *d >= sysinfo::MINIMUM_CPU_UPDATE_INTERVAL)
                    .filter(|_| !system.cpus().is_empty())
                    .map(|_| f64::from(system.global_cpu_usage()));
                let memory = (system.total_memory() > 0)
                    .then(|| system.used_memory() as f64 / system.total_memory() as f64 * 100.0);
                (cpu, memory)
            }
            Err(_) => (None, None),
        };
        let network_rates = match &mut self.networks {
            Ok(networks) => {
                networks.refresh(true);
                elapsed
                    .filter(|elapsed| !elapsed.is_zero() && !networks.is_empty())
                    .map(|elapsed| {
                        let (received, transmitted) = networks
                            .iter()
                            .filter(|(name, _)| name.as_os_str() != "lo")
                            .fold((0., 0.), |(rx, tx), (_, data)| {
                                (rx + data.received() as f64, tx + data.transmitted() as f64)
                            });
                        (
                            received / elapsed.as_secs_f64(),
                            transmitted / elapsed.as_secs_f64(),
                        )
                    })
            }
            Err(_) => None,
        };
        let network = network_rates.map(|(rx, tx)| (rx + tx) * 8. / 1_000_000.);
        let temperature = match &mut self.components {
            Ok(components) => {
                components.refresh(true);
                components
                    .iter()
                    .filter_map(|component| component.temperature())
                    .filter(|v| v.is_finite())
                    .reduce(f32::max)
                    .map(f64::from)
            }
            Err(_) => None,
        };
        if now >= self.next_sensor_probe {
            self.gpu_inputs = gpu_busy_inputs(std::path::Path::new("/sys/class/drm"));
            self.fan_inputs = exposed_fan_inputs(std::path::Path::new("/sys/class/hwmon"));
            self.throttle_paths =
                cpu_throttle_paths(std::path::Path::new("/sys/devices/system/cpu"));
            self.next_sensor_probe = now + Duration::from_secs(30);
        }
        MonitorSnapshot {
            disk_percent: root_disk_usage(),
            fan_rpm: fan_speed(&self.fan_inputs),
            cpu_percent: cpu,
            gpu_percent: gpu_utilization(&self.gpu_inputs),
            memory_percent: memory,
            network_mbps: network,
            network_rates,
            thermal_c: temperature,
            thermal_throttled: sample_throttle(
                &self.throttle_paths,
                &mut self.previous_throttle_counts,
            ),
            mode_label: text(
                if self.system.is_err() || self.networks.is_err() || self.components.is_err() {
                    "Some measurements unavailable"
                } else if cpu.is_some() && memory.is_some() {
                    "Live host measurements"
                } else {
                    "Waiting for measurements"
                },
            )
            .into(),
            alerts: vec![
                text(if cpu.is_some() {
                    "CPU utilization"
                } else {
                    "CPU measurement unavailable"
                })
                .into(),
                text(if memory.is_some() {
                    "Memory utilization"
                } else {
                    "Memory measurement unavailable"
                })
                .into(),
                text(if network.is_some() {
                    "Aggregate network throughput, excluding loopback"
                } else {
                    "Network measurement unavailable"
                })
                .into(),
            ],
        }
    }
}

pub(crate) struct Controller {
    runtime: Arc<tokio::runtime::Runtime>,
    dashboard: Weak<DashboardPage>,
    scene: Rc<skybridge_ui::weather::scene::WeatherScene>,
    monitor: Rc<MonitorPage>,
    usb: Rc<UsbPage>,
    last_usb: RefCell<Option<Result<Vec<UsbDeviceSummary>, String>>>,
    usb_refresh_requested: Cell<bool>,
    measurements: RefCell<Option<Measurements>>,
    last_shared_sample: Cell<Option<Instant>>,
    settings: super::RuntimeSettings,
    sample_task: RefCell<Option<tokio::task::AbortHandle>>,
    weather_task: RefCell<Option<tokio::task::AbortHandle>>,
    timer: RefCell<Option<glib::SourceId>>,
    next_weather: Cell<Instant>,
    weather_enabled: Cell<bool>,
    network: Arc<DesktopNetwork>,
    probe_task: RefCell<Option<tokio::task::AbortHandle>>,
    next_probe: Cell<Instant>,
    weather_generation: Cell<u64>,
    has_weather: Cell<bool>,
    last_weather_attempt: Cell<Option<Instant>>,
    stopped: Cell<bool>,
}
impl Controller {
    pub fn new(
        runtime: Arc<tokio::runtime::Runtime>,
        dashboard: &Rc<DashboardPage>,
        monitor: &Rc<MonitorPage>,
        usb: &Rc<UsbPage>,
        scene: Rc<skybridge_ui::weather::scene::WeatherScene>,
        weather_enabled: bool,
        settings: super::RuntimeSettings,
    ) -> Result<Rc<Self>, String> {
        let network = Arc::new(DesktopNetwork::new()?);
        let controller = Rc::new(Self {
            runtime,
            dashboard: Rc::downgrade(dashboard),
            scene,
            monitor: monitor.clone(),
            usb: usb.clone(),
            last_usb: RefCell::new(None),
            usb_refresh_requested: Cell::new(false),
            measurements: RefCell::new(Some(Measurements::new())),
            last_shared_sample: Cell::new(None),
            settings,
            sample_task: RefCell::new(None),
            weather_task: RefCell::new(None),
            timer: RefCell::new(None),
            next_weather: Cell::new(Instant::now()),
            weather_enabled: Cell::new(false),
            network,
            probe_task: RefCell::new(None),
            next_probe: Cell::new(Instant::now()),
            weather_generation: Cell::new(0),
            has_weather: Cell::new(false),
            last_weather_attempt: Cell::new(None),
            stopped: Cell::new(false),
        });
        let weak = Rc::downgrade(&controller);
        let usb_owner = Rc::downgrade(&controller);
        usb.refresh.connect_clicked(move |button| {
            if let Some(owner) = usb_owner.upgrade().filter(|owner| !owner.stopped.get()) {
                button.set_sensitive(false);
                owner.usb_refresh_requested.set(true);
                owner.sample();
            }
        });
        dashboard.weather_refresh.connect_clicked(move |_| {
            if let Some(owner) = weak.upgrade() {
                owner.weather();
            }
        });
        let weak = Rc::downgrade(&controller);
        *controller.timer.borrow_mut() = Some(glib::timeout_add_local(
            Duration::from_millis(500),
            move || {
                let Some(owner) = weak.upgrade() else {
                    return glib::ControlFlow::Break;
                };
                if owner.monitor.sample_due(Instant::now())
                    || owner
                        .last_shared_sample
                        .get()
                        .is_none_or(|t| t.elapsed() >= Duration::from_secs(2))
                {
                    owner.sample();
                }
                owner.probe_network();
                if owner.weather_enabled.get()
                    && owner.weather_task.borrow().is_none()
                    && owner
                        .last_weather_attempt
                        .get()
                        .is_some_and(|last| last.elapsed() >= Duration::from_secs(15))
                    && let Some(page) = owner.dashboard.upgrade()
                {
                    page.weather_refresh.set_sensitive(true);
                }
                if owner.weather_enabled.get() && Instant::now() >= owner.next_weather.get() {
                    owner.weather();
                }
                glib::ControlFlow::Continue
            },
        ));
        controller.sample();
        controller.set_weather_enabled(weather_enabled);
        Ok(controller)
    }
    fn probe_network(self: &Rc<Self>) {
        let now = Instant::now();
        if now < self.next_probe.get()
            || self.probe_task.borrow().is_some()
            || !self
                .dashboard
                .upgrade()
                .is_some_and(|d| d.widget.is_mapped())
        {
            return;
        }
        self.next_probe.set(now + Duration::from_secs(15));
        let network = self.network.clone();
        let task = self.runtime.spawn(async move { network.status().await });
        *self.probe_task.borrow_mut() = Some(task.abort_handle());
        let weak = Rc::downgrade(self);
        glib::MainContext::default().spawn_local(async move {
            let (result, proxy) = futures::join!(task, desktop_proxy_route());
            let Some(owner) = weak.upgrade().filter(|o| !o.stopped.get()) else {
                return;
            };
            owner.probe_task.borrow_mut().take();
            if let Some(page) = owner.dashboard.upgrade() {
                match result {
                    Ok((city, ms)) => {
                        page.set_network_location(city.as_deref(), proxy);
                        page.set_network_latency(ms);
                    }
                    Err(e) => {
                        tracing::error!(error=%e,"Dashboard network probe stopped");
                        page.set_network_location(None, proxy);
                        page.set_network_latency(None);
                    }
                }
            }
        });
    }
    fn sample(self: &Rc<Self>) {
        if self.stopped.get() {
            return;
        }
        let Some(mut state) = self.measurements.borrow_mut().take() else {
            return;
        };
        self.last_shared_sample.set(Some(Instant::now()));
        let manual_usb = self.usb_refresh_requested.replace(false);
        let task = self.runtime.spawn_blocking(move || {
            let snapshot = state.sample();
            let usb = if manual_usb
                || state
                    .last_usb_scan
                    .is_none_or(|at| at.elapsed() >= Duration::from_secs(2))
            {
                state.last_usb_scan = Some(Instant::now());
                Some(
                    crate::usb_inventory::scan(std::path::Path::new("/sys/bus/usb/devices"))
                        .map_err(|error| error.to_string()),
                )
            } else {
                None
            };
            (state, snapshot, usb)
        });
        *self.sample_task.borrow_mut() = Some(task.abort_handle());
        let weak = Rc::downgrade(self);
        glib::MainContext::default().spawn_local(async move {
            let result = task.await;
            let Some(owner) = weak.upgrade().filter(|o| !o.stopped.get()) else {
                return;
            };
            owner.sample_task.borrow_mut().take();
            let snapshot = match result {
                Ok((state, snapshot, usb)) => {
                    if usb.as_ref().is_some_and(Result::is_ok) {
                        owner.usb.scan_completed();
                    }
                    if let Some(usb) = usb
                        && (manual_usb || owner.last_usb.borrow().as_ref() != Some(&usb))
                    {
                        match &usb {
                            Ok(devices) => owner.usb.update_devices(devices),
                            Err(reason) => {
                                tracing::warn!(%reason, "USB inventory unavailable");
                                owner.usb.set_unavailable();
                            }
                        }
                        *owner.last_usb.borrow_mut() = Some(usb);
                        owner.usb.refresh.set_sensitive(true);
                    }
                    *owner.measurements.borrow_mut() = Some(state);
                    snapshot
                }
                Err(_) => {
                    tracing::error!("Desktop measurement worker failed");
                    owner.usb.refresh.set_sensitive(true);
                    owner.usb.set_unavailable();
                    MonitorSnapshot {
                        mode_label: text("Measurements unavailable").into(),
                        ..MonitorSnapshot::default()
                    }
                }
            };
            if owner.monitor.update_snapshot(&snapshot) {
                match owner.settings.require_current() {
                    Ok(settings) => {
                        if settings.monitoring.sound {
                            owner.monitor.widget.display().beep();
                        }
                        if settings.monitoring.notify
                            && let Some(app) = gtk4::gio::Application::default()
                                .and_downcast::<libadwaita::Application>()
                        {
                            let notification =
                                gtk4::gio::Notification::new(skybridge_ui::utils::localized_text(
                                    "性能警报",
                                    "Performance alert",
                                    "パフォーマンス警告",
                                ));
                            notification.set_body(Some(&owner.monitor.alert_message()));
                            super::post_system_notification(
                                &app,
                                &owner.settings,
                                "monitor-threshold",
                                &notification,
                            );
                        }
                    }
                    Err(reason) => tracing::warn!(%reason,"Monitor alert settings unavailable"),
                }
            }
            if let Some(page) = owner.dashboard.upgrade() {
                page.update_system_load(snapshot.cpu_percent, snapshot.memory_percent);
                page.set_network_rates(snapshot.network_rates);
            }
        });
    }
    pub fn set_weather_enabled(self: &Rc<Self>, enabled: bool) {
        let was_enabled = self.weather_enabled.replace(enabled);
        if let Some(page) = self.dashboard.upgrade() {
            page.show_weather_panel(enabled);
        }
        if !enabled {
            self.weather_generation
                .set(self.weather_generation.get().wrapping_add(1));
            if let Some(task) = self.weather_task.borrow_mut().take() {
                task.abort();
            }
            self.has_weather.set(false);
            self.scene.set(None);
            self.last_weather_attempt.set(None);
            if let Some(page) = self.dashboard.upgrade() {
                page.weather_refresh.set_sensitive(false);
                page.set_weather_status(skybridge_ui::utils::localized_text(
                    "实时天气已关闭",
                    "Real-time weather is off",
                    "リアルタイム天気はオフです",
                ));
            }
        } else if !was_enabled {
            self.weather();
        }
    }

    fn weather(self: &Rc<Self>) {
        if self.stopped.get()
            || !self.weather_enabled.get()
            || self.weather_task.borrow().is_some()
            || self
                .last_weather_attempt
                .get()
                .is_some_and(|last| last.elapsed() < Duration::from_secs(15))
        {
            return;
        }
        let now = Instant::now();
        self.last_weather_attempt.set(Some(now));
        self.next_weather.set(now + Duration::from_secs(30 * 60));
        let generation = self.weather_generation.get();
        if let Some(page) = self.dashboard.upgrade() {
            page.weather_refresh.set_sensitive(false);
            if !self.has_weather.get() {
                page.set_weather_status(text("Loading weather…"));
            }
        }
        let network = self.network.clone();
        let (preview, first) = tokio::sync::oneshot::channel();
        let task = self
            .runtime
            .spawn(async move { network.fetch_weather(preview).await });
        *self.weather_task.borrow_mut() = Some(task.abort_handle());
        let weak = Rc::downgrade(self);
        glib::MainContext::default().spawn_local(async move {
            if let Ok(snapshot) = first.await
                && let Some(owner) = weak.upgrade()
                && !owner.stopped.get()
                && owner.weather_enabled.get()
                && owner.weather_generation.get() == generation
                && let Some(page) = owner.dashboard.upgrade()
            {
                owner
                    .scene
                    .set(Some((snapshot.kind, snapshot.wind_kmh, snapshot.aqi)));
                page.set_ambient_snapshot(&snapshot);
                owner.has_weather.set(true);
            }
            let result = task.await;
            let Some(owner) = weak.upgrade().filter(|o| !o.stopped.get()) else {
                return;
            };
            if owner.weather_generation.get() != generation || !owner.weather_enabled.get() {
                return;
            }
            owner.weather_task.borrow_mut().take();
            if let Some(page) = owner.dashboard.upgrade() {
                page.weather_refresh.set_sensitive(
                    owner
                        .last_weather_attempt
                        .get()
                        .is_some_and(|last| last.elapsed() >= Duration::from_secs(15)),
                );
                match result {
                    Ok(Ok(snapshot)) => {
                        owner
                            .scene
                            .set(Some((snapshot.kind, snapshot.wind_kmh, snapshot.aqi)));
                        page.set_ambient_snapshot(&snapshot);
                        owner.has_weather.set(true);
                    }
                    Ok(Err(reason)) => {
                        tracing::warn!(%reason,"Weather unavailable");
                        owner.has_weather.set(false);
                        owner.scene.set(None);
                        page.set_weather_status(text("Weather unavailable; refresh to retry"));
                    }
                    Err(_) => {
                        tracing::error!("Weather task failed");
                        owner.has_weather.set(false);
                        owner.scene.set(None);
                        page.set_weather_status(text("Weather unavailable; refresh to retry"));
                    }
                }
            }
        });
    }
    pub fn stop(&self) {
        if let Some(task) = self.probe_task.borrow_mut().take() {
            task.abort();
        }
        self.stopped.set(true);
        if let Some(timer) = self.timer.borrow_mut().take() {
            timer.remove();
        }
        if let Some(task) = self.weather_task.borrow_mut().take() {
            task.abort();
        }
        if let Some(task) = self.sample_task.borrow_mut().take() {
            task.abort();
        }
    }
}
impl Drop for Controller {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::{exposed_fan_inputs, fan_speed};
    use crate::desktop_weather::{WEATHER_LIMIT, bounded_text, numeric, parse_weather};
    #[test]
    fn gpu_load_requires_a_valid_card_counter_and_preserves_idle_zero() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(
            super::gpu_utilization(&super::gpu_busy_inputs(root.path())),
            None
        );
        for (id, value) in [("card1", "0"), ("card2", "101"), ("card1-HDMI-A-1", "85")] {
            let device = root.path().join(id).join("device");
            std::fs::create_dir_all(&device).unwrap();
            std::fs::write(device.join("gpu_busy_percent"), value).unwrap();
        }
        let counters = super::gpu_busy_inputs(root.path());
        assert_eq!(counters.len(), 2);
        assert_eq!(super::gpu_utilization(&counters), Some(0.0));
        std::fs::write(root.path().join("card2/device/gpu_busy_percent"), "1").unwrap();
        assert_eq!(super::gpu_utilization(&counters), Some(1.0));
    }

    #[test]
    fn fan_readings_keep_zero_distinct_from_missing_or_invalid_sensors() {
        let dir = tempfile::tempdir().unwrap();
        let controller = dir.path().join("hwmon0");
        std::fs::create_dir(&controller).unwrap();
        assert_eq!(fan_speed(&exposed_fan_inputs(dir.path())), None);
        std::fs::write(controller.join("fan1_input"), "0\n").unwrap();
        std::fs::write(controller.join("voltage_input"), "99999").unwrap();
        assert_eq!(fan_speed(&exposed_fan_inputs(dir.path())), Some(0.0));
        std::fs::write(controller.join("fan2_input"), "2200").unwrap();
        assert_eq!(fan_speed(&exposed_fan_inputs(dir.path())), Some(2200.0));
        std::fs::write(controller.join("fan1_input"), "bad").unwrap();
        std::fs::write(controller.join("fan2_input"), "-1").unwrap();
        assert_eq!(fan_speed(&exposed_fan_inputs(dir.path())), None);
    }

    #[test]
    fn weather_requires_real_complete_observations() {
        let sample=br#"{"current_condition":[{"temp_C":"2","weatherCode":"119","humidity":"85","visibility":"10","windspeedKmph":"16","weatherDesc":[{"value":"Cloudy"}],"observation_time":"02:00 AM"}],"nearest_area":[{"areaName":[{"value":"Durham"}]}]}"#;
        let parsed = parse_weather(sample).unwrap();
        assert_eq!(parsed.temperature, "2°");
        assert_eq!(parsed.location, "Durham");
        assert!(parse_weather(b"{}").is_err());
        assert!(parse_weather(b"{\"current_condition\":[],\"nearest_area\":[]}").is_err());
        assert!(numeric("NaN", 0.0, 100.0).is_err());
        assert!(numeric("101", 0.0, 100.0).is_err());
        assert_eq!(numeric("0", 0.0, 100.0), Ok(0.0));
        assert!(bounded_text("bad\ntext").is_err());
        assert!(parse_weather(&vec![b' '; WEATHER_LIMIT + 1]).is_err());
    }
}

#[cfg(test)]
mod throttle_counter_tests {
    use super::*;

    #[test]
    fn thermal_alert_needs_two_readings_from_the_same_sensor() {
        let root =
            std::env::temp_dir().join(format!("skybridge-thermal-readings-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("count");
        let paths = vec![path.clone()];
        let mut previous = Default::default();
        for (value, expected) in [
            ("12", None),
            ("12", Some(false)),
            ("13", Some(true)),
            ("1", None),
            ("bad", None),
            ("1", None),
        ] {
            std::fs::write(&path, value).unwrap();
            assert_eq!(sample_throttle(&paths, &mut previous), expected);
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}
