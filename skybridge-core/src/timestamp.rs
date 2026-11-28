//! UTC timestamp strings used in persisted authentication and transfer records.
//! Preserve the original zero, three, six or nine fractional digits on writes.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::{UtcDateTime, format_description::well_known::Rfc3339};

// The original persisted datetime representation admitted these proleptic Gregorian years.
pub(crate) fn in_range(instant: UtcDateTime) -> bool {
    (-262_143..=262_142).contains(&instant.year())
}

pub(crate) fn from_unix_seconds(seconds: i64) -> Option<UtcDateTime> {
    UtcDateTime::from_unix_timestamp(seconds)
        .ok()
        .filter(|instant| in_range(*instant))
}

// Chrono also wrote signed ISO years outside RFC 3339's four-digit range.
// Map a signed year to the same Gregorian cycle while the RFC parser validates
// the rest, including the numeric offset and a possible UTC year boundary.
fn parse_timestamp(input: &str) -> Result<UtcDateTime, &'static str> {
    let invalid = "invalid UTC timestamp";
    let parsed = if let Some(signed) = input.strip_prefix(['-', '+']) {
        let (digits, rest) = signed.split_once('-').ok_or(invalid)?;
        if !(4..=6).contains(&digits.len()) || !digits.bytes().all(|c| c.is_ascii_digit()) {
            return Err(invalid);
        }
        let year = input[..=digits.len()].parse::<i32>().map_err(|_| invalid)?;
        let equivalent = 2000 + year.rem_euclid(400);
        let normalized =
            UtcDateTime::parse(&format!("{equivalent}-{rest}"), &Rfc3339).map_err(|_| invalid)?;
        normalized
            .replace_year(year + normalized.year() - equivalent)
            .map_err(|_| invalid)?
    } else {
        UtcDateTime::parse(input, &Rfc3339).map_err(|_| invalid)?
    };
    in_range(parsed).then_some(parsed).ok_or(invalid)
}

fn seconds(value: UtcDateTime) -> String {
    format!(
        "{}T{:02}:{:02}:{:02}",
        value.date(),
        value.hour(),
        value.minute(),
        value.second()
    )
}

pub(crate) fn format_seconds(value: UtcDateTime) -> String {
    format!("{}Z", seconds(value))
}

fn format_timestamp(value: UtcDateTime) -> String {
    let ns = value.nanosecond();
    let prefix = seconds(value);
    match ns {
        0 => format!("{prefix}Z"),
        _ if ns.is_multiple_of(1_000_000) => format!("{prefix}.{:03}Z", ns / 1_000_000),
        _ if ns.is_multiple_of(1_000) => format!("{prefix}.{:06}Z", ns / 1_000),
        _ => format!("{prefix}.{ns:09}Z"),
    }
}

pub(crate) fn serialize<S: Serializer>(value: &UtcDateTime, ser: S) -> Result<S::Ok, S::Error> {
    ser.serialize_str(&format_timestamp(*value))
}

pub(crate) fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<UtcDateTime, D::Error> {
    parse_timestamp(&String::deserialize(de)?).map_err(serde::de::Error::custom)
}

pub(crate) mod option {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(
        value: &Option<UtcDateTime>,
        ser: S,
    ) -> Result<S::Ok, S::Error> {
        value.map(format_timestamp).serialize(ser)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        de: D,
    ) -> Result<Option<UtcDateTime>, D::Error> {
        Option::<String>::deserialize(de)?
            .map(|s| parse_timestamp(&s))
            .transpose()
            .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use crate::transfer::FileMetadata;

    #[test]
    fn supported_extended_utc_years_round_trip_without_expanding_admission() {
        for date in [
            "-0001-01-01T00:00:00Z",
            "+10000-02-29T00:00:00Z",
            "-262143-01-01T00:00:00Z",
            "+262142-12-31T23:59:59Z",
        ] {
            let value = super::parse_timestamp(date).unwrap();
            assert_eq!(super::format_timestamp(value), date);
        }
        assert!(super::parse_timestamp("+262143-01-01T00:00:00Z").is_err());
        assert!(super::parse_timestamp("-262144-12-31T23:59:59Z").is_err());
    }

    #[test]
    fn read_existing_file_times_and_preserve_utc_fraction_groups() {
        let legacy = serde_json::json!({
            "name": "notes.txt", "size": 0, "is_directory": false,
            "modified": "1970-01-01T01:00:00.120000+01:00"
        });
        let mut file: FileMetadata = serde_json::from_value(legacy).unwrap();
        assert_eq!(file.created, None);
        assert_eq!(file.modified.unwrap().unix_timestamp_nanos(), 120_000_000);
        for (ns, expected) in [
            (0, "1969-12-31T23:59:59Z"),
            (120_000_000, "1969-12-31T23:59:59.120Z"),
            (120_340_000, "1969-12-31T23:59:59.120340Z"),
            (120_000_010, "1969-12-31T23:59:59.120000010Z"),
        ] {
            file.modified = Some(
                time::UtcDateTime::from_unix_timestamp(-1)
                    .unwrap()
                    .replace_nanosecond(ns)
                    .unwrap(),
            );
            let encoded = serde_json::to_value(&file).unwrap();
            assert_eq!(encoded["modified"], expected);
            assert!(encoded["created"].is_null());
            let roundtrip: FileMetadata = serde_json::from_value(encoded).unwrap();
            assert_eq!(roundtrip.modified, file.modified);
        }
    }
}
