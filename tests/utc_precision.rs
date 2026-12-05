//! Dependency-free production time-boundary tests, also run without Cargo.
#[path = "../src/utc_instant.rs"]
mod utc_instant;
use utc_instant::{utc_millis, utc_window_open};

#[test]
fn native_milliseconds_retain_all_fractional_digits() {
    assert_eq!(utc_millis("1970-01-01T00:00:00.999Z").unwrap(), 999);
    assert_eq!(utc_millis("1970-01-01T00:00:01.000Z").unwrap(), 1000);
    assert_eq!(utc_millis("9999-12-31T23:59:59.999Z").unwrap(), 253402300799999);
    assert!(utc_millis("2026-02-29T00:00:00.999Z").is_err());
    assert!(utc_millis("2026-11-19T00:00:00.9999Z").is_err());
}

#[test]
fn same_second_future_issuance_is_not_authorized() {
    assert!(!utc_window_open("2026-11-19T12:00:00.001Z", "2026-11-19T12:00:00.999Z",
                            "2026-11-19T12:00:05.999Z", 5).unwrap());
    assert!(utc_window_open("2026-11-19T12:00:00.999Z", "2026-11-19T12:00:00.999Z",
                           "2026-11-19T12:00:05.999Z", 5).unwrap());
}

#[test]
fn expiry_is_exclusive_and_one_millisecond_before_is_live() {
    let issued = "2026-11-19T12:00:00.999Z";
    let until = "2026-11-19T12:00:05.999Z";
    assert!(utc_window_open("2026-11-19T12:00:05.998Z", issued, until, 5).unwrap());
    assert!(!utc_window_open(until, issued, until, 5).unwrap());
    assert!(!utc_window_open("2026-11-19T12:00:06.000Z", issued, until, 5).unwrap());
}

#[test]
fn five_second_budget_stays_seconds_but_is_compared_exactly() {
    let issued = "2026-11-19T12:00:00.001Z";
    assert!(utc_window_open(issued, issued, "2026-11-19T12:00:05.001Z", 5).unwrap());
    assert!(!utc_window_open(issued, issued, "2026-11-19T12:00:05.002Z", 5).unwrap());
    assert!(!utc_window_open(issued, issued, "2026-11-19T12:00:05.999Z", 5).unwrap());
    assert!(utc_window_open(issued, issued, "2026-11-19T12:00:06.001Z", 6).unwrap());
    assert!(utc_window_open(issued, issued, "2026-11-19T12:00:05.001Z", u64::MAX).is_err());
}

#[test]
fn waiting_deadline_and_backward_time_remain_distinguishable_within_one_second() {
    let early = utc_millis("2026-11-19T12:00:00.000Z").unwrap();
    let deadline = utc_millis("2026-11-19T12:00:00.999Z").unwrap();
    assert!(early < deadline);
    assert!(utc_millis("2026-11-19T12:00:00.998Z").unwrap() < deadline);
    assert_eq!(utc_millis("2026-11-19T12:00:00.999Z").unwrap(), deadline);
    assert!(utc_millis("2026-11-19T12:00:01.000Z").unwrap() > deadline);
}
