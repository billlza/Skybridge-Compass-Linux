//! Live desktop data. No account tokens are sent to the weather provider.
use gtk4::{glib, prelude::*};
use serde::Deserialize;
use skybridge_ui::pages::MonitorSnapshot;
use skybridge_ui::pages::{AmbientSnapshot, DashboardPage, MonitorPage, UsbDeviceSummary, UsbPage};
use skybridge_ui::utils::text;
use std::{
    cell::{Cell, RefCell},
    rc::{Rc, Weak},
    sync::Arc,
    time::{Duration, Instant},
};

const WEATHER_LIMIT: usize = 256 * 1024;
#[derive(Deserialize)]
struct WeatherResponse {
    current_condition: Vec<Condition>,
    nearest_area: Vec<Area>,
}
#[derive(Deserialize)]
struct Value {
    value: String,
}
#[derive(Deserialize)]
struct Condition {
    #[serde(rename = "weatherCode")]
    code: String,
    #[serde(rename = "temp_C")]
    temperature: String,
    humidity: String,
    visibility: String,
    #[serde(rename = "windspeedKmph")]
    windspeed_kmph: String,
    #[serde(rename = "weatherDesc")]
    description: Vec<Value>,
    #[serde(rename = "observation_time")]
    observed: String,
}
#[derive(Deserialize)]
struct Area {
    #[serde(rename = "areaName")]
    name: Vec<Value>,
}
fn bounded_text(value: &str) -> Result<&str, &'static str> {
    if value.trim().is_empty() || value.len() > 160 || value.chars().any(char::is_control) {
        Err("Invalid weather text")
    } else {
        Ok(value.trim())
    }
}
fn numeric(value: &str, min: f64, max: f64) -> Result<f64, &'static str> {
    let number = value
        .parse::<f64>()
        .map_err(|_| "Invalid weather measurement")?;
    if number.is_finite() && (min..=max).contains(&number) {
        Ok(number)
    } else {
        Err("Weather measurement outside supported range")
    }
}
fn parse_weather(bytes: &[u8]) -> Result<AmbientSnapshot, &'static str> {
    if bytes.len() > WEATHER_LIMIT {
        return Err("Weather response too large");
    }
    let response: WeatherResponse =
        serde_json::from_slice(bytes).map_err(|_| "Invalid weather response")?;
    let current = response
        .current_condition
        .first()
        .ok_or("Missing weather observation")?;
    let area = response
        .nearest_area
        .first()
        .and_then(|a| a.name.first())
        .ok_or("Missing weather location")?;
    let description = current
        .description
        .first()
        .ok_or("Missing weather condition")?;
    let icon_name = match current.code.as_str() {
        "113" => "weather-clear-symbolic",
        "116" => "weather-few-clouds-symbolic",
        "119" | "122" => "weather-overcast-symbolic",
        "143" | "248" | "260" => "weather-fog-symbolic",
        "200" | "386" | "389" | "392" | "395" => "weather-storm-symbolic",
        "176" | "263" | "266" | "293" | "296" | "299" | "302" | "305" | "308" | "353" | "356"
        | "359" => "weather-showers-symbolic",
        "179" | "182" | "185" | "227" | "230" | "281" | "284" | "311" | "314" | "317" | "320"
        | "323" | "326" | "329" | "332" | "335" | "338" | "350" | "362" | "365" | "368" | "371"
        | "374" | "377" => "weather-snow-symbolic",
        _ => "weather-severe-alert-symbolic",
    };
    Ok(AmbientSnapshot {
        icon_name,
        location: bounded_text(&area.value)?.to_owned(),
        condition: bounded_text(&description.value)?.to_owned(),
        temperature: format!("{:.0}°", numeric(&current.temperature, -100.0, 80.0)?),
        humidity: format!("{:.0}%", numeric(&current.humidity, 0.0, 100.0)?),
        visibility: format!("{} km", numeric(&current.visibility, 0.0, 1000.0)?),
        wind: format!("{} km/h", numeric(&current.windspeed_kmph, 0.0, 500.0)?),
        updated: format!(
            "{} · {}",
            bounded_text(&current.observed)?,
            text("Observation time")
        ),
    })
}
async fn fetch_weather() -> Result<AmbientSnapshot, String> {
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| "Weather client unavailable")?;
    let mut response = client
        .get("https://wttr.in/?format=j1")
        .header(reqwest::header::USER_AGENT, "SkyBridge-Compass/1.0")
        .send()
        .await
        .map_err(|_| "Weather request failed")?;
    if !response.status().is_success() {
        return Err(format!(
            "Weather provider returned HTTP {}",
            response.status().as_u16()
        ));
    }
    if response
        .content_length()
        .is_some_and(|size| size > WEATHER_LIMIT as u64)
    {
        return Err("Weather response too large".into());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "Weather response interrupted")?
    {
        if chunk.len() > WEATHER_LIMIT - body.len() {
            return Err("Weather response too large".into());
        }
        body.extend_from_slice(&chunk);
    }
    parse_weather(&body).map_err(str::to_owned)
}

struct Measurements {
    system: Result<sysinfo::System, sysinfo::Error>,
    networks: Result<sysinfo::Networks, sysinfo::Error>,
    components: Result<sysinfo::Components, sysinfo::Error>,
    previous: Option<Instant>,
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
        let network = match &mut self.networks {
            Ok(networks) => {
                networks.refresh(true);
                elapsed.filter(|_| !networks.is_empty()).map(|elapsed| {
                    networks
                        .iter()
                        .filter(|(name, _)| name.as_os_str() != "lo")
                        .map(|(_, data)| data.received() as f64 + data.transmitted() as f64)
                        .sum::<f64>()
                        * 8.0
                        / elapsed.as_secs_f64()
                        / 1_000_000.0
                })
            }
            Err(_) => None,
        };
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
        MonitorSnapshot {
            cpu_percent: cpu,
            memory_percent: memory,
            network_mbps: network,
            thermal_c: temperature,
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
    monitor: Rc<MonitorPage>,
    usb: Rc<UsbPage>,
    last_usb: RefCell<Option<Result<Vec<UsbDeviceSummary>, String>>>,
    measurements: RefCell<Option<Measurements>>,
    sample_task: RefCell<Option<tokio::task::AbortHandle>>,
    weather_task: RefCell<Option<tokio::task::AbortHandle>>,
    timer: RefCell<Option<glib::SourceId>>,
    next_weather: Cell<Instant>,
    last_weather_attempt: Cell<Option<Instant>>,
    stopped: Cell<bool>,
}
impl Controller {
    pub fn new(
        runtime: Arc<tokio::runtime::Runtime>,
        dashboard: &Rc<DashboardPage>,
        monitor: &Rc<MonitorPage>,
        usb: &Rc<UsbPage>,
    ) -> Rc<Self> {
        let controller = Rc::new(Self {
            runtime,
            dashboard: Rc::downgrade(dashboard),
            monitor: monitor.clone(),
            usb: usb.clone(),
            last_usb: RefCell::new(None),
            measurements: RefCell::new(Some(Measurements::new())),
            sample_task: RefCell::new(None),
            weather_task: RefCell::new(None),
            timer: RefCell::new(None),
            next_weather: Cell::new(Instant::now()),
            last_weather_attempt: Cell::new(None),
            stopped: Cell::new(false),
        });
        let weak = Rc::downgrade(&controller);
        dashboard.weather_refresh.connect_clicked(move |_| {
            if let Some(owner) = weak.upgrade() {
                owner.weather();
            }
        });
        let weak = Rc::downgrade(&controller);
        *controller.timer.borrow_mut() = Some(glib::timeout_add_seconds_local(2, move || {
            let Some(owner) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            owner.sample();
            if owner.weather_task.borrow().is_none()
                && owner
                    .last_weather_attempt
                    .get()
                    .is_some_and(|last| last.elapsed() >= Duration::from_secs(15))
                && let Some(page) = owner.dashboard.upgrade()
            {
                page.weather_refresh.set_sensitive(true);
            }
            if Instant::now() >= owner.next_weather.get() {
                owner.weather();
            }
            glib::ControlFlow::Continue
        }));
        controller.sample();
        controller.weather();
        controller
    }
    fn sample(self: &Rc<Self>) {
        if self.stopped.get() {
            return;
        }
        let Some(mut state) = self.measurements.borrow_mut().take() else {
            return;
        };
        let task = self.runtime.spawn_blocking(move || {
            let snapshot = state.sample();
            let usb = crate::usb_inventory::scan(std::path::Path::new("/sys/bus/usb/devices"))
                .map_err(|error| error.to_string());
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
                    if owner.last_usb.borrow().as_ref() != Some(&usb) {
                        match &usb {
                            Ok(devices) => owner.usb.update_devices(devices),
                            Err(reason) => {
                                tracing::warn!(%reason, "USB inventory unavailable");
                                owner.usb.set_unavailable();
                            }
                        }
                        *owner.last_usb.borrow_mut() = Some(usb);
                    }
                    *owner.measurements.borrow_mut() = Some(state);
                    snapshot
                }
                Err(_) => {
                    tracing::error!("Desktop measurement worker failed");
                    owner.usb.set_unavailable();
                    MonitorSnapshot {
                        mode_label: text("Measurements unavailable").into(),
                        ..MonitorSnapshot::default()
                    }
                }
            };
            owner.monitor.update_snapshot(&snapshot);
            if let Some(page) = owner.dashboard.upgrade() {
                page.update_system_load(snapshot.cpu_percent, snapshot.memory_percent);
            }
        });
    }
    fn weather(self: &Rc<Self>) {
        if self.stopped.get()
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
        self.next_weather.set(now + Duration::from_secs(15 * 60));
        if let Some(page) = self.dashboard.upgrade() {
            page.weather_refresh.set_sensitive(false);
            page.set_weather_status(text("Loading weather…"));
        }
        let task = self.runtime.spawn(fetch_weather());
        *self.weather_task.borrow_mut() = Some(task.abort_handle());
        let weak = Rc::downgrade(self);
        glib::MainContext::default().spawn_local(async move {
            let result = task.await;
            let Some(owner) = weak.upgrade().filter(|o| !o.stopped.get()) else {
                return;
            };
            owner.weather_task.borrow_mut().take();
            if let Some(page) = owner.dashboard.upgrade() {
                page.weather_refresh.set_sensitive(
                    owner
                        .last_weather_attempt
                        .get()
                        .is_some_and(|last| last.elapsed() >= Duration::from_secs(15)),
                );
                match result {
                    Ok(Ok(snapshot)) => page.set_ambient_snapshot(&snapshot),
                    Ok(Err(reason)) => {
                        tracing::warn!(%reason,"Weather unavailable");
                        page.set_weather_status(text("Weather unavailable; refresh to retry"));
                    }
                    Err(_) => {
                        tracing::error!("Weather task failed");
                        page.set_weather_status(text("Weather unavailable; refresh to retry"));
                    }
                }
            }
        });
    }
    pub fn stop(&self) {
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
    use super::*;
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
