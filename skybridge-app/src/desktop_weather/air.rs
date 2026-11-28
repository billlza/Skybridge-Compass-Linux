//! Optional pollution measurements. Credentials stay in this request, never in cache or diagnostics.
use super::{AmbientSnapshot, Location, body, pm25_index};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(super) enum Reading {
    OpenWeatherMap(u16),
    Waqi(u16),
}
impl Reading {
    pub fn apply(self, observation: &mut AmbientSnapshot) {
        let (index, source) = match self {
            Reading::OpenWeatherMap(v) => (v, "OpenWeatherMap PM2.5"),
            Reading::Waqi(v) => (v, "WAQI"),
        };
        let weather = observation
            .source
            .split(" + ")
            .next()
            .unwrap_or(&observation.source);
        observation.source = format!("{weather} + {source}");
        observation.aqi = Some(index);
        observation.estimated_aqi = false;
    }
}
#[derive(Deserialize)]
struct Pollution {
    list: Vec<Entry>,
}
#[derive(Deserialize)]
struct Entry {
    components: Components,
}
#[derive(Deserialize)]
struct Components {
    pm2_5: f64,
}
#[derive(Deserialize)]
struct Station {
    status: String,
    data: Index,
}
#[derive(Deserialize)]
struct Index {
    aqi: u16,
}
fn pollution(bytes: &[u8]) -> Option<Reading> {
    let report: Pollution = serde_json::from_slice(bytes).ok()?;
    pm25_index(report.list.first()?.components.pm2_5).map(Reading::OpenWeatherMap)
}
fn station(bytes: &[u8]) -> Option<Reading> {
    let report: Station = serde_json::from_slice(bytes).ok()?;
    (report.status == "ok").then_some(Reading::Waqi(report.data.aqi))
}
pub(super) struct Sources {
    open_weather: Option<String>,
    waqi: Option<String>,
}
impl Sources {
    pub fn configured() -> Option<Self> {
        let key = |name| {
            std::env::var(name)
                .ok()
                .filter(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
        };
        let sources = Self {
            open_weather: key("OPENWEATHERMAP_API_KEY"),
            waqi: key("WAQI_API_TOKEN"),
        };
        (sources.open_weather.is_some() || sources.waqi.is_some()).then_some(sources)
    }
    pub async fn read(&self, client: &reqwest::Client, loc: &Location) -> Option<Reading> {
        if let Some(key) = &self.open_weather {
            let mut url =
                reqwest::Url::parse("https://api.openweathermap.org/data/2.5/air_pollution")
                    .expect("static HTTPS endpoint");
            url.query_pairs_mut()
                .append_pair("lat", &loc.latitude.to_string())
                .append_pair("lon", &loc.longitude.to_string())
                .append_pair("appid", key);
            if let Ok(bytes) = body(client.get(url)).await
                && let Some(reading) = pollution(&bytes)
            {
                return Some(reading);
            }
            tracing::debug!("OpenWeatherMap air quality unavailable");
        }
        if let Some(key) = &self.waqi {
            let mut url =
                reqwest::Url::parse("https://api.waqi.info/").expect("static HTTPS endpoint");
            url.set_path(&format!("/feed/geo:{};{}/", loc.latitude, loc.longitude));
            url.query_pairs_mut().append_pair("token", key);
            if let Ok(bytes) = body(client.get(url)).await
                && let Some(reading) = station(&bytes)
            {
                return Some(reading);
            }
            tracing::debug!("WAQI air quality unavailable");
        }
        None
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn provider_values_have_separate_provenance_and_invalid_data_stays_missing() {
        assert!(matches!(
            pollution(br#"{"list":[{"components":{"pm2_5":75.0}}]}"#),
            Some(Reading::OpenWeatherMap(100))
        ));
        assert!(matches!(
            station(br#"{"status":"ok","data":{"aqi":84}}"#),
            Some(Reading::Waqi(84))
        ));
        assert!(station(br#"{"status":"error","data":{"aqi":84}}"#).is_none());
        assert!(pollution(br#"{"list":[{"components":{"pm2_5":-2}}]}"#).is_none());
    }
}
