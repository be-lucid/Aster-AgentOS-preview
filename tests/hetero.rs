mod support;
use agentos_kernel::*;
use serde_json::{Value, json};
use support::*;
fn hctx(b: &Store, p: &[&str]) -> VerifiedContext {
    let mut c = context(b);
    c.permissions.extend(p.iter().map(|s| s.to_string()));
    c
}

#[test]
fn independent_node_vectors_and_extension_fingerprint_domain() {
    let vectors: Value =
        serde_json::from_str(include_str!("../contracts/hetero/vectors.json")).unwrap();
    for (c, g) in vectors["positive"]
        .as_array()
        .unwrap()
        .iter()
        .zip(vectors["golden"].as_array().unwrap())
    {
        assert!(hetero::validate(c).is_ok());
        assert_eq!(protocol::command_fingerprint(c).unwrap(), g["fingerprint"]);
        let mut changed = c.clone();
        changed["extensionId"] = "other-1".into();
        assert!(protocol::command_fingerprint(&changed).is_err());
    }
    assert!(parse_strict(br#"{"extensionId":"hetero-1","extensionId":"adapt-1"}"#).is_err());
}

#[test]
fn opaque_bounds_count_utf8_bytes_and_calendar_dates_are_real() {
    let vectors: Value =
        serde_json::from_str(include_str!("../contracts/hetero/vectors.json")).unwrap();
    let mut c = vectors["positive"][0].clone();
    c["payload"]["profile"]["supportedCheckpointFormats"] = json!(["界".repeat(200)]);
    assert!(hetero::validate(&c).is_err());
    c = vectors["positive"][0].clone();
    c["deadline"] = "2026-02-31T00:00:00.000Z".into();
    assert!(hetero::validate(&c).is_err());
}

#[test]
fn migration_is_explicit_backed_up_and_never_enables_serving() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap("t", "d").unwrap();
    let mut c = hctx(&b, &["hetero.migrate", "engine.read"]);
    assert_eq!(
        b.hetero_description(&c).unwrap()["supportedCommands"],
        json!([])
    );
    let backup = dir.path().join("before.db");
    assert!(b.enable_hetero(&c, &backup).is_ok());
    assert!(backup.exists());
    assert_eq!(
        b.hetero_description(&c).unwrap()["supportedCommands"]
            .as_array()
            .unwrap()
            .len(),
        11
    );
    assert_eq!(b.domain_snapshot(&c).unwrap()["mode"], "RECOVERY_ONLY");
    c.permissions.clear();
    assert!(b.enable_hetero(&c, &dir.path().join("denied.db")).is_err());
    drop(b);
    assert!(Store::open(&dir.path().join("b.db")).is_ok());
}

#[test]
fn legacy_and_hetero_share_request_id_space() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap("t", "d").unwrap();
    let c = hctx(
        &b,
        &["hetero.migrate", "domain.control", "catalog.engine.write"],
    );
    b.enable_hetero(&c, &dir.path().join("before.db")).unwrap();
    let vectors: Value =
        serde_json::from_str(include_str!("../contracts/hetero/vectors.json")).unwrap();
    let cmd = &vectors["positive"][0];
    let first = b.submit(&canonical(cmd).unwrap(), &c, None).unwrap();
    assert_eq!(first["status"], "REJECTED");
    let old = wire(
        "h1",
        "SetDomainMode",
        json!({"mode":"DRAINING","scopeRefs":[],"reason":"test","evidenceRefs":[]}),
        versions(),
    );
    let second = b.submit(&old, &c, None).unwrap();
    assert_eq!(second["error"]["code"], "IDEMPOTENCY_CONFLICT");
}

fn ext(req: &str, kind: &str, p: Value, v: Value) -> Vec<u8> {
    let mut c: Value = serde_json::from_slice(&wire(req, kind, p, v)).unwrap();
    c["extensionId"] = "hetero-1".into();
    let p = json!({"kind":"COMMAND_PAYLOAD","protocolVersion":"agentos/1","extensionId":"hetero-1","schemaVersion":"1","payloadType":kind,"tenantId":"t","authorityDomain":"d","targetRef":c["targetRef"],"expectedVersions":c["expectedVersions"],"payload":c["payload"]});
    c["payloadDigest"]["hex"] = protocol::hash_bytes(&canonical(&p).unwrap()).into();
    canonical(&c).unwrap()
}
fn fixtures() -> (tempfile::TempDir, Store, VerifiedContext, Value, Value) {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap("t", "d").unwrap();
    let c = hctx(&b, &["hetero.migrate"]);
    b.enable_hetero(&c, &dir.path().join("before.db")).unwrap();
    let vectors: Value =
        serde_json::from_str(include_str!("../contracts/hetero/vectors.json")).unwrap();
    (
        dir,
        b,
        c,
        vectors["positive"][0]["payload"]["profile"].clone(),
        vectors["positive"][1]["payload"]["qualification"].clone(),
    )
}

#[test]
fn qualification_cannot_be_self_asserted_or_registered_in_recovery_mode() {
    let (_dir, mut b, mut c, p, _q) = fixtures();
    c.permissions.insert("catalog.engine.write".into());
    c.source_observations.insert("engine:x".into(),json!({"profile":p,"releaseRef":p["applicationReleaseRef"],"deploymentRevision":"0","available":true}));
    let mut v = versions();
    v["deployment"] = json!({"ref":r("x"),"revision":"0"});
    let cmd = ext(
        "no-new-config",
        "RegisterEngineProfile",
        json!({"profile":p}),
        v,
    );
    assert_eq!(
        b.submit(&cmd, &c, None).unwrap()["error"]["code"],
        "DOMAIN_NOT_SERVING"
    );
}
