//! Dashboard conditions and air-quality scale shared with the macOS dashboard.
pub mod scene;
pub(crate) mod symbol;
use crate::utils::localized_text as tr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum WeatherKind {
    Clear,
    Cloudy,
    Rain,
    Snow,
    Fog,
    Haze,
    Storm,
    Unknown,
}

impl WeatherKind {
    pub fn reported(code: Option<i32>, description: &str) -> Self {
        let description = description.to_ascii_lowercase();
        for (words, kind) in [
            (&["haze", "smoke", "mist"][..], Self::Haze),
            (&["fog"][..], Self::Fog),
            (&["thunder", "storm"][..], Self::Storm),
            (&["snow", "sleet", "blizzard", "ice pellet"][..], Self::Snow),
            (&["rain", "drizzle", "shower"][..], Self::Rain),
            (&["cloud", "overcast"][..], Self::Cloudy),
            (&["clear", "sunny", "fair"][..], Self::Clear),
        ] {
            if words.iter().any(|w| description.contains(w)) {
                return kind;
            }
        }
        match code {
            Some(0 | 113) => Self::Clear,
            Some(1..=3 | 116 | 119 | 122) => Self::Cloudy,
            Some(143) => Self::Haze,
            Some(45 | 48 | 248 | 260) => Self::Fog,
            Some(
                51
                | 53
                | 55
                | 56
                | 57
                | 61
                | 63
                | 65
                | 66
                | 67
                | 80..=82
                | 176
                | 263
                | 266
                | 281
                | 284
                | 293
                | 296
                | 299
                | 302
                | 305
                | 308
                | 311
                | 314
                | 353
                | 356
                | 359,
            ) => Self::Rain,
            Some(
                71 | 73 | 75 | 77 | 85 | 86 | 179 | 182 | 185 | 227 | 230 | 317 | 320 | 323 | 326
                | 329 | 332 | 335 | 338 | 350 | 362 | 365 | 368 | 371 | 374 | 377,
            ) => Self::Snow,
            Some(95 | 96 | 99 | 200 | 386 | 389 | 392 | 395) => Self::Storm,
            _ => Self::Unknown,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Clear => tr("晴朗", "Clear", "快晴"),
            Self::Cloudy => tr("多云", "Cloudy", "曇り"),
            Self::Rain => tr("雨天", "Rain", "雨"),
            Self::Snow => tr("雪天", "Snow", "雪"),
            Self::Fog => tr("雾天", "Fog", "霧"),
            Self::Haze => tr("雾霾", "Haze", "煙霧"),
            Self::Storm => tr("暴风雨", "Storm", "雷雨"),
            Self::Unknown => tr("未知", "Unknown", "不明"),
        }
    }
    pub fn icon(self) -> &'static str {
        match self {
            Self::Clear => "weather-clear-symbolic",
            Self::Cloudy => "weather-overcast-symbolic",
            Self::Rain => "weather-showers-symbolic",
            Self::Snow => "weather-snow-symbolic",
            Self::Fog | Self::Haze => "weather-fog-symbolic",
            Self::Storm => "weather-storm-symbolic",
            Self::Unknown => "dialog-question-symbolic",
        }
    }
}

/// Mirrors DashboardAirQuality.index(pm25:) including its open upper boundaries.
pub fn pm25_index(value: f64) -> Option<u16> {
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    for (lo, hi, base, top) in [
        (0., 35., 0., 50.),
        (35., 75., 50., 100.),
        (75., 115., 100., 150.),
        (115., 150., 150., 200.),
        (150., 250., 200., 300.),
        (250., 500., 300., 500.),
    ] {
        if value < hi {
            return Some((base + (value - lo) * (top - base) / (hi - lo)) as u16);
        }
    }
    Some(500)
}

pub fn visibility_index(km: f64) -> Option<u16> {
    if !km.is_finite() || km < 0.0 {
        return None;
    }
    Some(if km >= 10. {
        50
    } else if km >= 7. {
        100
    } else if km >= 4. {
        150
    } else if km >= 2. {
        200
    } else if km >= 1. {
        250
    } else {
        300
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn same_reported_conditions_and_air_quality_boundaries_as_mac() {
        for (code, desc, kind) in [
            (45, "mist", WeatherKind::Haze),
            (143, "fog", WeatherKind::Fog),
            (0, "light drizzle", WeatherKind::Rain),
            (350, "", WeatherKind::Snow),
            (95, "", WeatherKind::Storm),
            (116, "", WeatherKind::Cloudy),
            (113, "", WeatherKind::Clear),
            (999, "", WeatherKind::Unknown),
        ] {
            assert_eq!(WeatherKind::reported(Some(code), desc), kind);
        }
        assert_eq!(WeatherKind::reported(None, ""), WeatherKind::Unknown);
        assert_eq!(pm25_index(-1.), None);
        assert_eq!(pm25_index(75.), Some(100));
        assert_eq!(visibility_index(2.), Some(200));
        assert_eq!(visibility_index(f64::NAN), None);
    }
}
mod renderer;
