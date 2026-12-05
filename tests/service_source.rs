use agentos_kernel::service_source::ServiceSource;
use serde_json::json;

#[test]
fn missing_legacy_invoice_history_is_unknown_not_zero_or_a_fabricated_charge() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("source.db");
    let request = json!({"account":"phase2-scripted","generation":"1","clientCorrelation":"legacy","input":{"task":"fixed-report-v1"},"maximum":"6"});
    let mut source = ServiceSource::open(&path).unwrap();
    source.accept(&request).unwrap();
    drop(source);
    // Model an earlier source row lacking the new immutable invoice history.
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute("DELETE FROM service_usage_events", []).unwrap();
    drop(db);
    let mut source = ServiceSource::open(&path).unwrap();
    let observed = source.query("phase2-scripted", "1", "legacy").unwrap();
    assert_eq!(observed["costKnown"], false);
    assert!(observed["charged"].is_null());
    assert_eq!(observed["costFinal"], false);
    assert_eq!(source.accept(&request).unwrap()["executeAllowed"], false);
}

#[test]
fn source_acceptance_is_durable_before_execution_and_correlation_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("source.db");
    let request = json!({"account":"phase2-scripted","generation":"1","clientCorrelation":"original","input":{"task":"fixed-report-v1"},"maximum":"6"});
    let mut source = ServiceSource::open(&path).unwrap();
    let first = source.accept(&request).unwrap();
    assert_eq!(first["executeAllowed"], true);
    assert_eq!(source.accept(&request).unwrap()["executeAllowed"], false);
    let mut changed = request.clone();
    changed["input"]["task"] = "different".into();
    assert!(source.accept(&changed).is_err());
    drop(source);
    let mut source = ServiceSource::open(&path).unwrap();
    assert_eq!(source.accept(&request).unwrap()["executeAllowed"], false);
    assert_eq!(
        source.query("phase2-scripted", "1", "original").unwrap()["knowledge"],
        "ACCEPTED"
    );
    assert_eq!(source.counts().unwrap()["acceptances"], 1);
}

#[test]
fn cancellation_is_not_termination_and_final_bill_is_bounded_and_identity_bound() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = ServiceSource::open(&dir.path().join("source.db")).unwrap();
    let r = json!({"account":"phase2-scripted","generation":"1","clientCorrelation":"c","input":{"task":"fixed-report-v1"},"maximum":"6"});
    source.accept(&r).unwrap();
    source.cancel("phase2-scripted", "1", "c").unwrap();
    let q = source.query("phase2-scripted", "1", "c").unwrap();
    assert_eq!(q["terminal"], false);
    assert_eq!(q["costFinal"], false);
    assert!(
        source
            .finish(
                "phase2-scripted",
                "1",
                "other",
                &json!({"report":"report","providerRequests":"0","sdkCalls":"1"})
            )
            .is_err()
    );
    let result = json!({"report":"report","providerRequests":"0","sdkCalls":"1"});
    source.finish("phase2-scripted", "1", "c", &result).unwrap();
    source.finish("phase2-scripted", "1", "c", &result).unwrap();
    let q = source.query("phase2-scripted", "1", "c").unwrap();
    assert_eq!(q["charged"], "4");
    assert_eq!(q["maximum"], "6");
    assert_eq!(q["costFinal"], true);
    assert_eq!(
        q["usageHistory"],
        json!([{"revision":"1","charged":"2","finalFlag":false},{"revision":"2","charged":"4","finalFlag":false},{"revision":"3","charged":"4","finalFlag":true}])
    );
    assert_eq!(q["terminal"], true);
    let events = source.events("phase2-scripted", "1", "c", 0).unwrap();
    assert_eq!(events["head"], "4");
    assert_eq!(events["events"][3]["body"]["kind"], "FINALITY");
    assert_eq!(source.counts().unwrap()["executions"], 1);
    assert!(source.query("other", "1", "c").is_err());
}
