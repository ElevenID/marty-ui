//! UTC strings used by service responses and retained JSON.

use serde::{de::Error as _, ser::Error as _, Deserialize, Deserializer, Serializer};
use std::fmt::Write as _;
use time::{format_description::well_known::Rfc3339, OffsetDateTime, UtcOffset};

/// Render a UTC instant using the existing zero, three, six or nine
/// fractional digits.
pub fn format(value: OffsetDateTime) -> Option<String> {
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
    let nanos = utc.nanosecond();
    if nanos != 0 {
        if nanos % 1_000_000 == 0 {
            write!(encoded, ".{:03}", nanos / 1_000_000).unwrap();
        } else if nanos % 1_000 == 0 {
            write!(encoded, ".{:06}", nanos / 1_000).unwrap();
        } else {
            write!(encoded, ".{nanos:09}").unwrap();
        }
    }
    encoded.push('Z');
    Some(encoded)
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
}
