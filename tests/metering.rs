use agentos_kernel::metering::*;
fn apply(
    s: &mut MeterStream,
    record: &str,
    rev: i64,
    amount: i64,
    finality: bool,
    correction: Option<&str>,
) -> Result<(i64, i64), String> {
    let receipt = format!("{record}:{rev}");
    s.observe(&MeterObservation {
        mode: &s.mode.clone(),
        record,
        revision: rev,
        amount,
        finality,
        digest: &format!("{receipt}:{amount}:{finality}"),
        receipt: &receipt,
        correction_of: correction,
    })
}
#[test]
fn internal_meter_roundtrip_preserves_quantities_above_ecmascript_integer_precision() {
    let mut s = MeterStream::new("CUMULATIVE");
    let amount = 9_007_199_254_740_993;
    apply(&mut s, "large", 1, amount, false, None).unwrap();
    let bytes = agentos_kernel::canonical(&serde_json::to_value(&s).unwrap()).unwrap();
    let restored: MeterStream = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(restored.recognized, amount);
    assert_eq!(restored.debited, amount);
    assert_eq!(restored.cumulative.unwrap().amount, amount);
}

#[test]
fn delta_records_deduplicate_independently_and_corrections_do_not_credit_budget() {
    let mut s = MeterStream::new("DELTA");
    assert_eq!(apply(&mut s, "a", 1, 3, false, None).unwrap(), (3, 0));
    assert_eq!(apply(&mut s, "b", 1, 2, false, None).unwrap(), (2, 0));
    assert_eq!(apply(&mut s, "a", 1, 3, false, None).unwrap(), (0, 0));
    assert_eq!(apply(&mut s, "a", 0, 99, false, None).unwrap(), (0, 0));
    assert!(apply(&mut s, "a", 1, 4, false, None).is_err());
    assert!(apply(&mut s, "a", 2, 1, false, None).is_err());
    assert!(apply(&mut s, "a", 2, 1, false, Some("b:1")).is_err());
    assert_eq!(apply(&mut s, "a", 2, 1, true, Some("a:1")).unwrap(), (0, 2));
    assert_eq!((s.recognized, s.debited, s.refunded), (3, 5, 2));
    assert!(apply(&mut s, "c", 1, 2, true, None).is_err());
    assert_eq!(apply(&mut s, "a", 3, 2, true, Some("a:2")).unwrap(), (1, 0));
    assert_eq!((s.recognized, s.debited, s.refunded), (4, 6, 2));
}
#[test]
fn cumulative_mode_is_fixed_and_finality_requires_explicit_corrections() {
    let mut s = MeterStream::new("CUMULATIVE");
    apply(&mut s, "a", 1, 2, false, None).unwrap();
    apply(&mut s, "b", 2, 5, false, None).unwrap();
    assert_eq!(apply(&mut s, "a", 1, 2, false, None).unwrap(), (0, 0));
    assert!(apply(&mut s, "c", 3, 4, false, None).is_err());
    assert_eq!(apply(&mut s, "c", 3, 4, true, Some("b:2")).unwrap(), (0, 1));
    assert!(apply(&mut s, "d", 4, 6, true, None).is_err());
    let mut other = s.clone();
    other.mode = "DELTA".into();
    assert!(
        other
            .observe(&MeterObservation {
                mode: "CUMULATIVE",
                record: "d",
                revision: 4,
                amount: 6,
                finality: true,
                digest: "x",
                receipt: "d:4",
                correction_of: None
            })
            .is_err()
    );
    assert_eq!((s.recognized, s.debited, s.refunded), (4, 5, 1));
}
