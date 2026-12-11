use time::OffsetDateTime;

/// Match Python `datetime.isoformat()` for UTC values sourced from PostgreSQL.
///
/// Python emits no fractional component for whole seconds and exactly six
/// digits whenever microseconds are present, including values aligned to an
/// exact millisecond. Preserve that width in public response bodies.
pub(crate) fn isoformat(value: OffsetDateTime) -> String {
    if value.microsecond() == 0 {
        marty_service_contracts::utc_timestamp::format_seconds(value, false)
    } else {
        marty_service_contracts::utc_timestamp::format_micros(value, false)
    }
}

#[cfg(test)]
mod tests {

    use super::isoformat;

    #[test]
    fn preserves_python_whole_second_and_microsecond_shapes() {
        for (input, expected) in [
            ("2026-08-20T12:34:56+00:00", "2026-08-20T12:34:56+00:00"),
            (
                "2026-08-20T12:34:56.120000+00:00",
                "2026-08-20T12:34:56.120000+00:00",
            ),
            (
                "2026-08-20T12:34:56.000001+00:00",
                "2026-08-20T12:34:56.000001+00:00",
            ),
        ] {
            let value = marty_service_contracts::utc_timestamp::parse(input).expect("timestamp");
            assert_eq!(isoformat(value), expected);
        }
    }
}
