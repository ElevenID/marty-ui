//! UTC strings used by service responses and retained JSON.

use serde::{de::Error as _, ser::Error as _, Deserialize, Deserializer, Serializer};
use std::fmt::Write as _;
use time::{format_description::well_known::Rfc3339, OffsetDateTime, UtcOffset};

/// Render a UTC instant using the existing zero, three, six or nine
/// fractional digits.
pub fn format(value: OffsetDateTime) -> Option<String> {
    let nanos = value.nanosecond();
    let digits = if nanos == 0 {
        0
    } else if nanos.is_multiple_of(1_000_000) {
        3
    } else if nanos.is_multiple_of(1_000) {
        6
    } else {
        9
    };
    format_fractional(value, digits, true)
}

fn format_fractional(value: OffsetDateTime, digits: usize, use_z: bool) -> Option<String> {
    let utc = value.checked_to_offset(UtcOffset::UTC)?;
    let year = utc.year();
    if !(0..=9999).contains(&year) {
        return None;
    }
    let mut encoded = format!(
        "{year:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        u8::from(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second(),
    );
    if digits != 0 {
        let fraction = utc.nanosecond() / 10_u32.pow(9 - digits as u32);
        write!(encoded, ".{fraction:0digits$}").unwrap();
    }
    encoded.push_str(if use_z { "Z" } else { "+00:00" });
    Some(encoded)
}

/// Render a service-owned UTC timestamp with no fractional seconds.
pub fn format_seconds(value: OffsetDateTime, use_z: bool) -> String {
    format_fractional(value, 0, use_z).expect("service timestamp must be representable in UTC")
}

/// Render exactly three fractional digits, truncating below milliseconds.
pub fn format_millis(value: OffsetDateTime, use_z: bool) -> String {
    format_fractional(value, 3, use_z).expect("service timestamp must be representable in UTC")
}

/// Render exactly six fractional digits, truncating below microseconds.
pub fn format_micros(value: OffsetDateTime, use_z: bool) -> String {
    format_fractional(value, 6, use_z).expect("service timestamp must be representable in UTC")
}

/// Render a service-owned UTC timestamp for responses that use an explicit
/// offset instead of the UTC designator used by retained JSON.
pub fn format_with_offset(value: OffsetDateTime) -> String {
    let mut encoded = format(value).expect("service timestamp must be representable in UTC");
    encoded.pop();
    encoded.push_str("+00:00");
    encoded
}

pub fn serialize<S: Serializer>(value: &OffsetDateTime, serializer: S) -> Result<S::Ok, S::Error> {
    let encoded = format(*value).ok_or_else(|| S::Error::custom("UTC timestamp out of range"))?;
    serializer.serialize_str(&encoded)
}

/// Construct an instant from Unix seconds and a fractional nanosecond field.
pub fn from_unix_parts(seconds: i64, nanoseconds: u32) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp(seconds)
        .and_then(|instant| instant.replace_nanosecond(nanoseconds))
        .ok()
}

pub fn from_unix_millis(value: i64) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(value) * 1_000_000).ok()
}

pub fn from_unix_micros(value: i64) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(value) * 1_000).ok()
}

/// Whole Unix milliseconds, rounding toward the preceding millisecond.
/// All timestamps in the service wire range (years 0..=9999) fit in i64.
pub fn unix_millis(value: OffsetDateTime) -> i64 {
    i64::try_from(value.unix_timestamp_nanos().div_euclid(1_000_000))
        .expect("service timestamp must fit in Unix milliseconds")
}

/// Whole Unix microseconds, rounding toward the preceding microsecond.
/// All timestamps in the service wire range (years 0..=9999) fit in i64.
pub fn unix_micros(value: OffsetDateTime) -> i64 {
    i64::try_from(value.unix_timestamp_nanos().div_euclid(1_000))
        .expect("service timestamp must fit in Unix microseconds")
}

/// Parse a retained timestamp and normalize it to UTC.
pub fn parse(value: &str) -> Option<OffsetDateTime> {
    if !matches!(value.as_bytes().get(10), Some(b'T' | b't' | b' '))
        || value.as_bytes().get(17..19) == Some(b"60")
    {
        return None;
    }
    let normalized = OffsetDateTime::parse(value, &Rfc3339)
        .ok()?
        .checked_to_offset(UtcOffset::UTC)?;
    (0..=9999)
        .contains(&normalized.year())
        .then_some(normalized)
}

pub fn deserialize<'de, D: Deserializer<'de>>(decoder: D) -> Result<OffsetDateTime, D::Error> {
    let value = String::deserialize(decoder)?;
    parse(&value).ok_or_else(|| D::Error::custom("invalid RFC3339 timestamp"))
}

pub mod option {
    use super::*;
    use serde::Serialize;

    pub fn serialize<S: Serializer>(
        value: &Option<OffsetDateTime>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let encoded = value
            .map(|value| {
                format(value).ok_or_else(|| S::Error::custom("UTC timestamp out of range"))
            })
            .transpose()?;
        encoded.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        decoder: D,
    ) -> Result<Option<OffsetDateTime>, D::Error> {
        Option::<String>::deserialize(decoder)?
            .map(|value| parse(&value).ok_or_else(|| D::Error::custom("invalid RFC3339 timestamp")))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Deserialize, Serialize)]
    struct Record {
        #[serde(with = "super")]
        timestamp: OffsetDateTime,
        #[serde(default, with = "super::option")]
        optional: Option<OffsetDateTime>,
    }

    #[test]
    fn optional_retained_timestamp_accepts_an_offset_and_null() {
        let record: Record = serde_json::from_value(serde_json::json!({
            "timestamp": "2026-11-21T15:00:00Z",
            "optional": "2026-11-21T17:00:00.120+02:00"
        }))
        .unwrap();
        assert_eq!(
            serde_json::to_value(record).unwrap()["optional"],
            "2026-11-21T15:00:00.120Z"
        );
        let record: Record = serde_json::from_value(serde_json::json!({
            "timestamp": "2026-11-21T15:00:00Z",
            "optional": null
        }))
        .unwrap();
        assert_eq!(record.optional, None);
    }

    #[test]
    fn retained_service_timestamps_keep_utc_and_fractional_width() {
        for (input, expected) in [
            ("2026-11-21T17:00:00+02:00", "2026-11-21T15:00:00Z"),
            ("2026-11-21T15:00:00Z", "2026-11-21T15:00:00Z"),
            ("2026-11-21T15:00:00.100Z", "2026-11-21T15:00:00.100Z"),
            ("2026-11-21T15:00:00.123400Z", "2026-11-21T15:00:00.123400Z"),
            (
                "2026-11-21T15:00:00.123456780Z",
                "2026-11-21T15:00:00.123456780Z",
            ),
        ] {
            let parsed: Record =
                serde_json::from_value(serde_json::json!({ "timestamp": input })).unwrap();
            assert_eq!(parsed.timestamp.offset(), UtcOffset::UTC);
            assert_eq!(
                serde_json::to_value(parsed).unwrap(),
                serde_json::json!({ "timestamp": expected, "optional": null })
            );
        }
    }

    #[test]
    fn fixed_precision_keeps_width_offset_and_truncation() {
        let instant = parse("2026-11-21T17:00:00.123456789+02:00").unwrap();
        assert_eq!(format_seconds(instant, true), "2026-11-21T15:00:00Z");
        assert_eq!(
            format_millis(instant, false),
            "2026-11-21T15:00:00.123+00:00"
        );
        assert_eq!(format_micros(instant, true), "2026-11-21T15:00:00.123456Z");
        assert_eq!(
            format_millis(OffsetDateTime::UNIX_EPOCH, true),
            "1970-01-01T00:00:00.000Z"
        );
        assert_eq!(
            format_micros(OffsetDateTime::UNIX_EPOCH, false),
            "1970-01-01T00:00:00.000000+00:00"
        );
    }

    #[test]
    fn unix_subseconds_preserve_pre_epoch_floor_and_checked_range() {
        let before_epoch = OffsetDateTime::from_unix_timestamp_nanos(-1).unwrap();
        assert_eq!(unix_millis(before_epoch), -1);
        assert_eq!(unix_micros(before_epoch), -1);
        for value in [-1_001, -1, 0, 1, 1_001] {
            assert_eq!(unix_millis(from_unix_millis(value).unwrap()), value);
            assert_eq!(unix_micros(from_unix_micros(value).unwrap()), value);
        }
        assert!(from_unix_millis(i64::MAX).is_none());
        assert!(from_unix_micros(i64::MIN).is_none());
        assert!(from_unix_parts(0, 1_000_000_000).is_none());
    }
}
