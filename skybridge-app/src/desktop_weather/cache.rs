use super::{AmbientSnapshot, Location, bounded_text, parse_meteo, parse_weather, tr};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
const LIMIT: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub(super) enum Provider {
    Wttr,
    OpenMeteo,
}
#[derive(Serialize, Deserialize)]
pub(super) struct Record {
    schema: u8,
    fetched: u64,
    provider: Provider,
    city: Option<String>,
    cell: Option<(i16, i16)>,
    response: String,
    #[serde(default)]
    pub air: Option<super::air::Reading>,
}
fn cell(loc: &Location) -> (i16, i16) {
    (
        (loc.latitude * 10.).round() as i16,
        (loc.longitude * 10.).round() as i16,
    )
}
fn now() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(io::Error::other)
}
impl Record {
    pub fn new(
        provider: Provider,
        data: Vec<u8>,
        location: Option<&Location>,
    ) -> Result<Self, String> {
        let response = String::from_utf8(data).map_err(|_| "Weather response is not UTF-8")?;
        let city = location.and_then(|l| {
            if !l.city.is_empty() {
                Some(l.city.clone())
            } else if matches!(provider, Provider::OpenMeteo) {
                Some(format!("{:.2}°, {:.2}°", l.latitude, l.longitude))
            } else {
                None
            }
        });
        Ok(Self {
            schema: 1,
            fetched: now().map_err(|_| "Invalid system clock")?,
            provider,
            city,
            cell: location.map(cell),
            response,
            air: None,
        })
    }
    pub fn observation(&self) -> Result<AmbientSnapshot, String> {
        if self.schema != 1 {
            return Err("Unsupported weather cache format".into());
        }
        if self.response.len() > super::WEATHER_LIMIT {
            return Err("Weather cache record exceeds the observation limit".into());
        }
        if let Some(city) = &self.city {
            bounded_text(city)?;
        }
        let mut entry = match self.provider {
            Provider::Wttr => parse_weather(self.response.as_bytes())?,
            Provider::OpenMeteo => parse_meteo(
                self.response.as_bytes(),
                self.city.as_deref().ok_or("Missing forecast location")?,
            )?,
        };
        if let Some(city) = self.city.as_ref() {
            entry.location = city.clone();
        }
        if let Some(measurement) = self.air {
            measurement.apply(&mut entry);
        }
        Ok(entry)
    }
    fn cached_at(
        &self,
        location: Option<&Location>,
        clock: u64,
    ) -> Result<Option<AmbientSnapshot>, String> {
        let Some(age) = clock.checked_sub(self.fetched).filter(|s| *s < 1800) else {
            return Ok(None);
        };
        if location.is_some_and(|l| self.cell != Some(cell(l))) {
            return Ok(None);
        }
        let mut snapshot = self.observation()?;
        snapshot.updated = format!("{} · {} min", tr("缓存", "Cached", "キャッシュ"), age / 60);
        Ok(Some(snapshot))
    }
}
fn directory() -> io::Result<PathBuf> {
    directories::ProjectDirs::from("com", "skybridge", "compass")
        .map(|d| d.cache_dir().join("weather"))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "No user cache directory"))
}
/// Inspect or clear only the two cache entries owned by the desktop weather service.
pub(crate) fn managed_cache_bytes(clear: bool) -> io::Result<u64> {
    managed_cache_bytes_at(&directory()?, clear)
}

fn managed_cache_bytes_at(dir: &Path, clear: bool) -> io::Result<u64> {
    use std::os::fd::AsRawFd;
    let initial = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error),
    };
    if !initial.is_dir() || initial.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Weather cache is not a private directory",
        ));
    }
    let directory = File::open(dir)?;
    let held = directory.metadata()?;
    if (held.dev(), held.ino()) != (initial.dev(), initial.ino()) {
        return Err(io::Error::other("Weather cache directory changed"));
    }
    let base = Path::new("/proc/self/fd").join(directory.as_raw_fd().to_string());
    let mut entries = Vec::new();
    let mut bytes = 0u64;
    for name in ["latest.json", "wttr-network-failure.json"] {
        let path = base.join(name);
        let file = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if !file.is_file()
            || file.uid() != held.uid()
            || file.mode() & 0o077 != 0
            || file.len() > LIMIT
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid private weather cache entry",
            ));
        }
        entries.push(path);
        bytes += file.len();
    }
    if clear {
        for path in entries {
            fs::remove_file(path)?;
        }
    }
    Ok(bytes)
}

fn private_bytes(dir: &Path, name: &str) -> Result<Option<Vec<u8>>, String> {
    let p = dir.join(name);
    let meta = match fs::symlink_metadata(&p) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("Weather cache metadata unavailable".into()),
    };
    if !meta.is_file() || meta.mode() & 0o077 != 0 || meta.len() > LIMIT {
        return Err("Weather cache file is invalid".into());
    }
    let mut bytes = Vec::new();
    let file = File::open(&p).map_err(|_| "Weather cache unavailable")?;
    let opened = file
        .metadata()
        .map_err(|_| "Weather cache metadata unavailable")?;
    if opened.dev() != meta.dev()
        || opened.ino() != meta.ino()
        || opened.mode() & 0o077 != 0
        || !opened.is_file()
    {
        return Err("Weather cache changed while opening".into());
    }
    file.take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Weather cache unavailable")?;
    if bytes.len() as u64 > LIMIT {
        return Err("Weather cache grew beyond its size limit".into());
    }
    Ok(Some(bytes))
}
fn load_at(
    dir: &Path,
    location: Option<&Location>,
    clock: u64,
) -> Result<Option<AmbientSnapshot>, String> {
    let Some(bytes) = private_bytes(dir, "latest.json")? else {
        return Ok(None);
    };
    let record: Record =
        serde_json::from_slice(&bytes).map_err(|_| "Invalid weather cache data")?;
    record.cached_at(location, clock)
}
pub(super) fn load(location: Option<&Location>) -> Result<Option<AmbientSnapshot>, String> {
    load_at(
        &directory().map_err(|_| "No user weather cache directory")?,
        location,
        now().map_err(|_| "Invalid system clock")?,
    )
}
fn save_private(dir: &Path, name: &str, record: &impl Serialize) -> io::Result<()> {
    if !dir.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Weather cache directory is not private",
        ));
    }
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(tmp.as_file_mut(), record)?;
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    if tmp.as_file().metadata()?.len() > LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Weather cache too large",
        ));
    }
    tmp.persist(dir.join(name))?;
    Ok(())
}
fn store_at(dir: &Path, record: &Record) -> io::Result<()> {
    save_private(dir, "latest.json", record)
}
const COOLDOWN: u64 = 1800;
fn cooling_at(failed: u64, clock: u64) -> bool {
    clock.checked_sub(failed).is_some_and(|age| age < COOLDOWN)
}
pub(super) fn wttr_cooling() -> Result<bool, String> {
    let dir = directory().map_err(|_| "No user weather cache directory")?;
    let Some(bytes) = private_bytes(&dir, "wttr-network-failure.json")? else {
        return Ok(false);
    };
    let failed: u64 = serde_json::from_slice(&bytes).map_err(|_| "Invalid weather cooldown")?;
    Ok(cooling_at(
        failed,
        now().map_err(|_| "Invalid system clock")?,
    ))
}
pub(super) fn mark_wttr_network_failure() -> io::Result<()> {
    save_private(&directory()?, "wttr-network-failure.json", &now()?)
}
pub(super) fn store(record: &Record) -> io::Result<()> {
    store_at(&directory()?, record)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desktop_weather::WeatherKind;
    #[test]
    fn reporting_and_clearing_weather_cache_preserve_unknown_files_and_reject_links() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let kept = dir.path().join("keep");
        fs::write(&kept, b"untouched").unwrap();
        save_private(dir.path(), "latest.json", &12345).unwrap();
        let size = managed_cache_bytes_at(dir.path(), false).unwrap();
        assert!(size > 0);
        symlink(&kept, dir.path().join("wttr-network-failure.json")).unwrap();
        assert!(managed_cache_bytes_at(dir.path(), true).is_err());
        assert!(dir.path().join("latest.json").is_file());
        fs::remove_file(dir.path().join("wttr-network-failure.json")).unwrap();
        assert_eq!(managed_cache_bytes_at(dir.path(), true).unwrap(), size);
        assert_eq!(managed_cache_bytes_at(dir.path(), false).unwrap(), 0);
        assert_eq!(fs::read(kept).unwrap(), b"untouched");
    }

    #[test]
    fn cooldown_expires_and_a_clock_reset_cannot_disable_the_primary_provider() {
        assert!(cooling_at(1700, 1700));
        assert!(cooling_at(1700, 3499));
        assert!(!cooling_at(1700, 3500));
        assert!(!cooling_at(1700, 1600));
    }
    #[test]
    fn cached_weather_expires_and_never_moves_to_another_city() {
        let dir = tempfile::tempdir().unwrap();
        let area = Location {
            latitude: 54.77,
            longitude: -1.57,
            city: "Durham".into(),
        };
        let mut record=Record::new(Provider::OpenMeteo,br#"{"current":{"temperature_2m":2.0,"relative_humidity_2m":97,"wind_speed_10m":15,"weather_code":61,"visibility":2000,"time":"18:00"}}"#.to_vec(),Some(&area)).unwrap();
        record.fetched = 100;
        let private = dir.path().join("weather");
        store_at(&private, &record).unwrap();
        let found = load_at(&private, Some(&area), 1899).unwrap().unwrap();
        assert_eq!(found.kind, WeatherKind::Rain);
        assert!(load_at(&private, None, 1900).unwrap().is_none());
        assert!(load_at(&private, None, 99).unwrap().is_none());
        let other = Location {
            latitude: 51.5,
            longitude: -0.12,
            city: "London".into(),
        };
        assert!(load_at(&private, Some(&other), 110).unwrap().is_none());
    }
}
