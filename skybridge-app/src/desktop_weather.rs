//! Public weather providers used by the macOS dashboard. Requests never carry a SkyBridge identity.
mod air;
mod cache;
pub(crate) use cache::managed_cache_bytes;
mod portal;

pub(super) async fn request_city_access() -> Result<(), &'static str> {
    use skybridge_ui::utils::localized_text as tr;
    portal::city()
        .await
        .map(|_| ())
        .map_err(|reason| match reason {
            portal::Failure::Declined => tr(
                "位置授权被拒绝",
                "Location access was declined",
                "位置情報の利用は拒否されました",
            ),
            portal::Failure::Unavailable => tr(
                "当前桌面未能提供位置，或授权已超时",
                "The desktop could not provide a location or the request timed out",
                "位置情報を利用できないか、要求がタイムアウトしました",
            ),
            portal::Failure::Invalid => tr(
                "系统返回的位置无效",
                "The desktop returned an invalid location",
                "システムからの位置情報が無効です",
            ),
        })
}
use cache::{Provider, Record};
use serde::Deserialize;
use skybridge_ui::{
    pages::AmbientSnapshot,
    utils::{localized_text as tr, text},
    weather::{WeatherKind, pm25_index, visibility_index},
};
use std::time::{Duration, Instant};

pub(super) const WEATHER_LIMIT: usize = 256 * 1024;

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
    visibility: Option<String>,
    #[serde(rename = "windspeedKmph")]
    wind: String,
    #[serde(rename = "weatherDesc")]
    description: Vec<Value>,
    observation_time: String,
    pm2_5: Option<String>,
}
#[derive(Deserialize)]
struct Area {
    #[serde(rename = "areaName")]
    name: Vec<Value>,
}
#[derive(Clone, Deserialize)]
struct Location {
    latitude: f64,
    longitude: f64,
    city: String,
}
#[derive(Deserialize)]
struct Meteo {
    current: MeteoCurrent,
}
#[derive(Deserialize)]
struct MeteoCurrent {
    temperature_2m: f64,
    relative_humidity_2m: f64,
    weather_code: i32,
    wind_speed_10m: f64,
    visibility: Option<f64>,
    time: String,
}

pub(super) fn bounded_text(value: &str) -> Result<&str, &'static str> {
    if value.trim().is_empty() || value.len() > 160 || value.chars().any(char::is_control) {
        Err("Invalid weather text")
    } else {
        Ok(value.trim())
    }
}
fn range(number: f64, min: f64, max: f64) -> Result<f64, &'static str> {
    if number.is_finite() && (min..=max).contains(&number) {
        Ok(number)
    } else {
        Err("Weather measurement outside supported range")
    }
}
pub(super) fn numeric(value: &str, min: f64, max: f64) -> Result<f64, &'static str> {
    range(
        value.parse().map_err(|_| "Invalid weather measurement")?,
        min,
        max,
    )
}
struct Observation<'a> {
    kind: WeatherKind,
    city: &'a str,
    temperature: f64,
    humidity: f64,
    wind: f64,
    visibility: Option<f64>,
    pm25: Option<f64>,
    source: &'static str,
    observed: &'a str,
}
impl Observation<'_> {
    fn snapshot(self) -> Result<AmbientSnapshot, &'static str> {
        let humidity = range(self.humidity, 0., 100.)?;
        let wind = range(self.wind, 0., 600.)?;
        let temp = range(self.temperature, -100., 80.)?;
        let km = self.visibility.map(|v| range(v, 0., 1000.)).transpose()?;
        let measured = self.pm25.and_then(pm25_index);
        let aqi = measured.or_else(|| km.and_then(visibility_index));
        let source = if measured.is_none() && aqi.is_some() {
            format!(
                "{} + AQI ({})",
                self.source,
                tr("能见度估算", "visibility estimate", "視程から推定")
            )
        } else {
            self.source.to_string()
        };
        Ok(AmbientSnapshot {
            kind: self.kind,
            icon_name: self.kind.icon(),
            location: bounded_text(self.city)?.to_string(),
            condition: self.kind.label().to_string(),
            temperature: format!("{temp:.0}°"),
            humidity: format!("{humidity:.0}%"),
            wind: format!("{wind:.0} km/h"),
            wind_kmh: wind,
            visibility: km.map_or_else(|| "—".into(), |v| format!("{v:.0} km")),
            aqi,
            estimated_aqi: measured.is_none() && aqi.is_some(),
            source,
            updated: format!(
                "{} · {}",
                bounded_text(self.observed)?,
                text("Observation time")
            ),
        })
    }
}
pub(super) fn parse_weather(bytes: &[u8]) -> Result<AmbientSnapshot, &'static str> {
    if bytes.len() > WEATHER_LIMIT {
        return Err("Weather response too large");
    }
    let data: WeatherResponse =
        serde_json::from_slice(bytes).map_err(|_| "Invalid weather response")?;
    let c = data
        .current_condition
        .first()
        .ok_or("Missing weather observation")?;
    let city = data
        .nearest_area
        .first()
        .and_then(|a| a.name.first())
        .ok_or("Missing weather location")?;
    let description = c.description.first().ok_or("Missing weather condition")?;
    Observation {
        kind: WeatherKind::reported(c.code.parse().ok(), bounded_text(&description.value)?),
        city: &city.value,
        temperature: numeric(&c.temperature, -100., 80.)?,
        humidity: numeric(&c.humidity, 0., 100.)?,
        wind: numeric(&c.wind, 0., 600.)?,
        visibility: c
            .visibility
            .as_deref()
            .map(|v| numeric(v, 0., 1000.))
            .transpose()?,
        pm25: c.pm2_5.as_deref().and_then(|v| v.parse().ok()),
        source: "wttr.in",
        observed: &c.observation_time,
    }
    .snapshot()
}
fn parse_meteo(bytes: &[u8], city: &str) -> Result<AmbientSnapshot, &'static str> {
    if bytes.len() > WEATHER_LIMIT {
        return Err("Weather response too large");
    }
    let c = serde_json::from_slice::<Meteo>(bytes)
        .map_err(|_| "Invalid Open-Meteo response")?
        .current;
    Observation {
        kind: WeatherKind::reported(Some(c.weather_code), ""),
        city,
        temperature: c.temperature_2m,
        humidity: c.relative_humidity_2m,
        wind: c.wind_speed_10m,
        visibility: c.visibility.map(|v| v / 1000.),
        pm25: None,
        source: "Open-Meteo",
        observed: &c.time,
    }
    .snapshot()
}

enum RequestFailure {
    Network,
    Other(String),
}
impl std::fmt::Display for RequestFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Network => f.write_str("Weather network unavailable"),
            Self::Other(reason) => f.write_str(reason),
        }
    }
}
fn request_failure(e: reqwest::Error) -> RequestFailure {
    if e.is_timeout() || e.is_connect() || e.is_body() {
        RequestFailure::Network
    } else {
        RequestFailure::Other("Weather request failed".into())
    }
}
async fn body(request: reqwest::RequestBuilder) -> Result<Vec<u8>, String> {
    fetch_body(request).await.map_err(|error| error.to_string())
}
async fn fetch_body(request: reqwest::RequestBuilder) -> Result<Vec<u8>, RequestFailure> {
    let mut response = request
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .map_err(request_failure)?;
    if !response.status().is_success() {
        return Err(RequestFailure::Other(format!(
            "Weather provider returned HTTP {}",
            response.status().as_u16()
        )));
    }
    if response
        .content_length()
        .is_some_and(|n| n > WEATHER_LIMIT as u64)
    {
        return Err(RequestFailure::Other("Weather response too large".into()));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(request_failure)? {
        if chunk.len() > WEATHER_LIMIT - bytes.len() {
            return Err(RequestFailure::Other("Weather response too large".into()));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
async fn network_location(client: &reqwest::Client) -> Result<Location, String> {
    // The public-IP city is shared by the toolbar and the optional weather lookup.
    let bytes = body(client.get("https://ipapi.co/json/")).await?;
    let loc: Location =
        serde_json::from_slice(&bytes).map_err(|_| "Weather location unavailable")?;
    range(loc.latitude, -90., 90.)?;
    range(loc.longitude, -180., 180.)?;
    bounded_text(&loc.city)?;
    Ok(loc)
}

/// Location and latency follow the same public endpoints and freshness windows as the Mac toolbar.
enum PortalResult {
    Granted(Instant, Location),
    Unavailable(Instant),
    Declined,
}

pub(super) struct DesktopNetwork {
    client: reqwest::Client,
    desktop_location: tokio::sync::Mutex<Option<PortalResult>>,
    location: tokio::sync::Mutex<Option<(Instant, Result<Location, String>)>>,
}
impl DesktopNetwork {
    pub fn new() -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("SkyBridge-Compass")
            .build()
            .map_err(|_| "Unable to initialize the dashboard HTTPS client")?;
        Ok(Self {
            client,
            desktop_location: tokio::sync::Mutex::new(None),
            location: tokio::sync::Mutex::new(None),
        })
    }
    async fn location(&self) -> Result<Location, String> {
        let mut cache = self.location.lock().await;
        if let Some((_, result)) = cache
            .as_ref()
            .filter(|(at, _)| at.elapsed() < Duration::from_secs(300))
        {
            return result.clone();
        }
        let result = network_location(&self.client).await;
        *cache = Some((Instant::now(), result.clone()));
        result
    }
    async fn weather_location(&self) -> Result<Location, String> {
        let mut last = self.desktop_location.lock().await;
        let ask = match &*last {
            Some(PortalResult::Granted(at, location))
                if at.elapsed() < Duration::from_secs(1800) =>
            {
                return Ok(location.clone());
            }
            Some(PortalResult::Declined) => false,
            Some(PortalResult::Unavailable(at)) => at.elapsed() >= Duration::from_secs(1800),
            _ => true,
        };
        if ask {
            match portal::city().await {
                Ok(location) => {
                    *last = Some(PortalResult::Granted(Instant::now(), location.clone()));
                    return Ok(location);
                }
                Err(portal::Failure::Declined) => *last = Some(PortalResult::Declined),
                Err(failure) => {
                    tracing::debug!(stage=?failure,"System weather location unavailable");
                    *last = Some(PortalResult::Unavailable(Instant::now()));
                }
            }
        }
        drop(last);
        self.location().await
    }
    pub async fn status(&self) -> (Option<String>, Option<u64>) {
        let latency = async {
            let start = Instant::now();
            let result = self
                .client
                .head("https://skybridge-compass.vercel.app")
                .timeout(Duration::from_secs(5))
                .send()
                .await
                .ok()?;
            (200..600)
                .contains(&result.status().as_u16())
                .then(|| (start.elapsed().as_millis() as u64).max(1))
        };
        let (location, millis) = tokio::join!(self.location(), latency);
        (location.ok().map(|l| l.city), millis)
    }
    async fn primary(&self, loc: Option<&Location>) -> Result<(Record, AmbientSnapshot), String> {
        let endpoint = loc.map_or_else(
            || "https://wttr.in/".to_owned(),
            |l| format!("https://wttr.in/{},{}", l.latitude, l.longitude),
        );
        match cache::wttr_cooling() {
            Ok(true) => return Err("wttr.in is cooling down after a network failure".into()),
            Err(reason) => tracing::debug!(%reason,"Weather cooldown could not be read"),
            Ok(false) => {}
        }
        let data = match fetch_body(self.client.get(format!("{endpoint}?format=j1"))).await {
            Ok(bytes) => bytes,
            Err(error) => {
                if matches!(error, RequestFailure::Network)
                    && let Err(io) = cache::mark_wttr_network_failure()
                {
                    tracing::debug!(kind=?io.kind(),"Weather cooldown could not be saved");
                }
                return Err(error.to_string());
            }
        };
        let record = Record::new(Provider::Wttr, data, loc)?;
        let view = record.observation()?;
        Ok((record, view))
    }
    async fn secondary(&self, loc: &Location) -> Result<(Record, AmbientSnapshot), String> {
        let mut url = reqwest::Url::parse("https://api.open-meteo.com/v1/forecast")
            .map_err(|_| "Invalid Open-Meteo endpoint")?;
        url.query_pairs_mut()
            .append_pair("latitude", &loc.latitude.to_string())
            .append_pair("longitude", &loc.longitude.to_string())
            .append_pair(
                "current",
                "temperature_2m,relative_humidity_2m,weather_code,wind_speed_10m,visibility",
            )
            .append_pair("timezone", "auto");
        let data = body(self.client.get(url)).await?;
        let record = Record::new(Provider::OpenMeteo, data, Some(loc))?;
        let view = record.observation()?;
        Ok((record, view))
    }
    pub async fn fetch_weather(
        &self,
        preview: tokio::sync::oneshot::Sender<AmbientSnapshot>,
    ) -> Result<AmbientSnapshot, String> {
        let loc = self.weather_location().await;
        let primary = self.primary(loc.as_ref().ok()).await;
        let live = match primary {
            Ok(pair) => Ok(pair),
            Err(reason) => match &loc {
                Ok(loc) => self
                    .secondary(loc)
                    .await
                    .map_err(|e| format!("wttr.in: {reason}; Open-Meteo: {e}")),
                Err(location_error) => Err(format!("{reason}; {location_error}")),
            },
        };
        match live {
            Ok((mut record, mut snapshot)) => {
                if (snapshot.aqi.is_none() || snapshot.estimated_aqi)
                    && let (Ok(area), Some(sources)) = (&loc, air::Sources::configured())
                {
                    let _ = preview.send(snapshot.clone());
                    if let Some(measurement) = sources.read(&self.client, area).await {
                        measurement.apply(&mut snapshot);
                        record.air = Some(measurement);
                    }
                }
                if let Err(error) = cache::store(&record) {
                    tracing::warn!(kind=?error.kind(),"Could not store weather observation");
                }
                Ok(snapshot)
            }
            Err(reason) => match cache::load(loc.as_ref().ok()) {
                Ok(Some(cached)) => Ok(cached),
                Ok(None) => Err(reason),
                Err(cache_error) => Err(format!("{reason}; {cache_error}")),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn meteo_uses_kilometers_and_marks_estimated_aqi() {
        let sample=br#"{"current":{"temperature_2m":2.0,"relative_humidity_2m":97.0,"weather_code":61,"wind_speed_10m":15.0,"visibility":2000.0,"time":"18:15"}}"#;
        let snapshot = parse_meteo(sample, "Durham").unwrap();
        assert_eq!(snapshot.kind, WeatherKind::Rain);
        assert_eq!(snapshot.visibility, "2 km");
        assert_eq!(snapshot.aqi, Some(200));
        assert!(snapshot.source.starts_with("Open-Meteo + AQI"));
        assert!(parse_meteo(b"{}", "Durham").is_err());
    }
}
