//! Also compiled directly by tools/test_v40_2_utc_instant.py; no Cargo/SDK required.
#[path = "../src/utc_instant.rs"]
mod utc_instant;
use utc_instant::utc_seconds;

#[test]
fn canonical_native_milliseconds_preserve_existing_second_values() {
    assert_eq!(utc_seconds("1970-01-01T00:00:00.000Z").unwrap(), 0);
    assert_eq!(utc_seconds("1970-01-01T00:00:00.999Z").unwrap(), 0);
    assert_eq!(utc_seconds("2000-01-01T00:00:00.000Z").unwrap(), 946684800);
    assert_eq!(utc_seconds("2000-02-29T12:34:56.123Z").unwrap(), 951827696);
    assert_eq!(utc_seconds("9999-12-31T23:59:59.999Z").unwrap(), 253402300799);
}

#[test]
fn calendar_dates_are_validated_before_epoch_arithmetic() {
    for value in [
        "2026-02-29T00:00:00.000Z", "2026-02-31T00:00:00.000Z",
        "1900-02-29T00:00:00.000Z", "2100-02-29T00:00:00.000Z",
        "2026-04-31T00:00:00.000Z", "2026-00-01T00:00:00.000Z",
        "2026-13-01T00:00:00.000Z", "2026-01-00T00:00:00.000Z",
        "2026-01-32T00:00:00.000Z",
    ] { assert_eq!(utc_seconds(value).unwrap_err(), "TIME_UNTRUSTED", "{value}"); }
    assert!(utc_seconds("2000-02-29T00:00:00.000Z").is_ok());
    assert!(utc_seconds("2400-02-29T00:00:00.000Z").is_ok());
}

#[test]
fn exact_utc_delimiters_and_ascii_digits_are_required() {
    for value in [
        "2026/11/19T12:00:00.000Z", "2026-11-19 12:00:00.000Z",
        "2026-11-19t12:00:00.000Z", "2026-11-19T12-00-00.000Z",
        "2026-11-19T12:00:00,000Z", "2026-11-19T12:00:00.000z",
        "+026-11-19T12:00:00.000Z", "２０２６-11-19T12:00:00.000Z",
    ] { assert!(utc_seconds(value).is_err(), "{value}"); }
}

#[test]
fn offsets_missing_or_excess_precision_and_suffixes_are_rejected() {
    for value in [
        "2026-11-19T12:00:00.000+01:00", "2026-11-19T12:00:00.000+00:00",
        "2026-11-19T12:00:00Z", "2026-11-19T12:00:00.00Z",
        "2026-11-19T12:00:00.0000Z", "2026-11-19T12:00:00.000000Z",
        "2026-11-19T12:00:00.000Zsuffix", "2026-11-19T12:00:00.000Z\n",
        "2026-11-19T12:00:00.000", "2026-11-19T12:00:00.00xZ", "",
    ] { assert!(utc_seconds(value).is_err(), "{value}"); }
}

#[test]
fn invalid_clock_and_pre_epoch_dates_fail_closed() {
    for value in [
        "2026-11-19T24:00:00.000Z", "2026-11-19T23:60:00.000Z",
        "2026-11-19T23:59:60.000Z", "1969-12-31T23:59:59.999Z",
        "0000-01-01T00:00:00.000Z",
    ] { assert!(utc_seconds(value).is_err(), "{value}"); }
}

#[test]
fn flooring_is_only_the_existing_seconds_conversion_contract() {
    // This helper must not be used as a millisecond authorization comparison.
    let early = "2026-11-19T12:00:00.001Z";
    let late = "2026-11-19T12:00:00.999Z";
    assert!(early < late);
    assert_eq!(utc_seconds(early).unwrap(), utc_seconds(late).unwrap());
    assert_eq!(utc_seconds("2026-11-19T12:00:01.000Z").unwrap(), utc_seconds(late).unwrap() + 1);
}
