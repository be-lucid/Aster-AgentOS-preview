//! Existing native Instant semantics: precise authorization, unchanged seconds API.
use agentos_kernel::host;
#[path="../src/utc_instant.rs"]
mod utc_instant;
use std::time::{SystemTime,UNIX_EPOCH};

#[test]
fn authorization_formatter_keeps_all_three_milliseconds() {
    for millis in [0,1,123,999,1000,951_782_399_999,1_795_500_000_123,253_402_300_799_999] {
        let stamp=host::utc_from_millis(millis).unwrap();
        assert_eq!(stamp.len(),24);
        assert_eq!(utc_instant::utc_millis(&stamp).unwrap(),millis);
    }
    assert_eq!(host::utc_from_millis(123).unwrap(),"1970-01-01T00:00:00.123Z");
}
#[test]
fn duration_seconds_formatter_is_unchanged() {
    for seconds in [0,1,951_782_399,1_795_500_000] {
        assert_eq!(host::utc_from_millis(seconds*1000).unwrap(),host::utc_from_seconds(seconds));
    }
}
#[test]
fn out_of_native_year_range_cannot_become_an_authorization_clock() {
    assert!(host::utc_from_millis(u64::MAX).is_err());
    assert!(host::utc_from_millis(253_402_300_800_000).is_err());
}
#[test]
fn wall_clock_does_not_discard_the_observed_fraction() {
    let before=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
    let stamp=host::utc_now().unwrap();
    let after=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
    let sampled=utc_instant::utc_millis(&stamp).unwrap();
    assert!(before<=sampled && sampled<=after,"precise sample {sampled} is outside {before}..={after}");
}
