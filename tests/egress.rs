use agentos_kernel::{canonical, egress::*, protocol::hash_bytes, source::*};
use serde_json::{Value, json};

fn parameters() -> Value {
    json!({"organizationId":"org","requisitionId":"req","approvedBatchId":"batch","supplierId":"supplier",
    "lineItems":[{"itemId":"item","quantity":"2","unitPriceMinor":"125"}],"totalMinor":"250","currency":"TEST_CNY_FEN","expectedRequisitionRevision":"1"})
}

#[test]
fn independent_source_bills_survive_reply_loss_and_do_not_double_bill_idempotent_effects() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("source.db");
    let p = parameters();
    let key = business_key(&p).unwrap();
    let provider = idempotency_key(&p).unwrap();
    let mut source = SyntheticSource::open(&path).unwrap();
    source.register_approved_fixture(&p).unwrap();
    source.inject_drop_next_reply();
    assert!(source.create(&p, &key, &provider, 1, false).is_err());
    drop(source);
    let mut source = SyntheticSource::open(&path).unwrap();
    assert_eq!(
        source.create(&p, &key, &provider, 1, true).unwrap()["idempotencyHit"],
        true
    );
    source.query_original(&key).unwrap();
    source.query_original("missing-original").unwrap();
    let bills = source.bills(&key).unwrap();
    assert_eq!(bills["bills"].as_array().unwrap().len(), 2);
    let rows = bills["bills"].as_array().unwrap();
    assert_eq!(
        rows.iter().filter(|r| r["dimension"] == "PURCHASE").count(),
        1
    );
    assert_eq!(
        rows.iter().find(|r| r["dimension"] == "PURCHASE").unwrap()["amount"],
        "250"
    );
    assert!(rows.iter().all(|r| r["finality"] == true));
    let missing = source.bills("missing-original").unwrap();
    assert_eq!(missing["bills"][0]["dimension"], "QUERY");
    assert_eq!(missing["bills"][0]["amount"], "1");
}
struct SourceTransport<'a> {
    source: &'a mut SyntheticSource,
    calls: usize,
}
impl Transport for SourceTransport<'_> {
    fn once(&mut self, purpose: &str, m: &Value) -> Result<Value, String> {
        self.calls += 1;
        if purpose == "QUERY" {
            self.source
                .query_original(m["businessKey"].as_str().ok_or("BAD_MAPPING")?)
        } else {
            let p = &m["parameters"];
            self.source
                .create(p, &business_key(p)?, &idempotency_key(p)?, 1, false)
        }
    }
}
struct ExactFixtureAuthority {
    expected: SendGrant,
    now: String,
}
impl Authority for ExactFixtureAuthority {
    fn recheck(&self, g: &SendGrant) -> Result<(), String> {
        if serde_json::to_value(g).unwrap() != serde_json::to_value(&self.expected).unwrap()
            || g.not_after <= self.now
        {
            return Err("DENIED".into());
        }
        Ok(())
    }
}
fn grant(id: &str, purpose: &str, m: &Value) -> SendGrant {
    SendGrant {
        tenant: "t".into(),
        domain: "d".into(),
        attempt_id: id.into(),
        subject_id: "original-action".into(),
        purpose: purpose.into(),
        sender_fence: 1,
        mapped_request_digest: hash_bytes(&canonical(m).unwrap()),
        not_after: "2026-10-30T00:00:00.000Z".into(),
    }
}
fn authority(g: &SendGrant) -> ExactFixtureAuthority {
    ExactFixtureAuthority {
        expected: g.clone(),
        now: "2026-10-29T00:00:00.000Z".into(),
    }
}

#[test]
fn sender_fence_roundtrip_preserves_large_values_and_safe_legacy_fingerprints() {
    let dir = tempfile::tempdir().unwrap();
    let mapping = json!({"businessKey":"original"});
    let mut g = grant("large-fence", "QUERY", &mapping);
    assert_eq!(serde_json::to_value(&g).unwrap()["sender_fence"], 1);
    g.sender_fence = 9_007_199_254_740_993;
    let encoded = canonical(&serde_json::to_value(&g).unwrap()).unwrap();
    let decoded: SendGrant = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(decoded.sender_fence, g.sender_fence);
    assert_eq!(
        serde_json::to_value(&g).unwrap()["sender_fence"],
        "9007199254740993"
    );
    struct NoEffect;
    impl Transport for NoEffect {
        fn once(&mut self, _: &str, _: &Value) -> Result<Value, String> {
            Ok(json!({"knowledge":"NOT_FOUND","businessKey":"original"}))
        }
    }
    let mut d = Egress::open(&dir.path().join("d.db"), g.sender_fence, true).unwrap();
    let first = d
        .dispatch(&g, &mapping, &authority(&g), &mut NoEffect, None)
        .unwrap();
    drop(d);
    let mut d = Egress::open(&dir.path().join("d.db"), g.sender_fence + 1, true).unwrap();
    assert_eq!(
        d.dispatch(
            &decoded,
            &mapping,
            &authority(&decoded),
            &mut NoEffect,
            None
        )
        .unwrap(),
        first
    );
}

#[test]
fn spool_capacity_stops_new_sends_and_oversize_observations_remain_unknown_once() {
    struct FixedTransport {
        calls: usize,
        bytes: usize,
    }
    impl Transport for FixedTransport {
        fn once(&mut self, _: &str, _: &Value) -> Result<Value, String> {
            self.calls += 1;
            Ok(json!({"body":"x".repeat(self.bytes)}))
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("d.db");
    let mut d = Egress::open_with_capacity(&path, 1, true, 512 * 1024).unwrap();
    let mapping = json!({"businessKey":"original"});
    let mut transport = FixedTransport {
        calls: 0,
        bytes: 200 * 1024,
    };
    for attempt in ["one", "two"] {
        let g = grant(attempt, "QUERY", &mapping);
        d.dispatch(&g, &mapping, &authority(&g), &mut transport, None)
            .unwrap();
    }
    let g = grant("three", "QUERY", &mapping);
    assert_eq!(
        d.dispatch(&g, &mapping, &authority(&g), &mut transport, None)
            .unwrap_err(),
        "SPOOL_CAPACITY_EXCEEDED"
    );
    assert_eq!(transport.calls, 2);
    let original = grant("one", "QUERY", &mapping);
    d.dispatch(
        &original,
        &mapping,
        &authority(&original),
        &mut transport,
        None,
    )
    .unwrap();
    assert_eq!(transport.calls, 2);
    drop(d);
    let db = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM send_journal", [], |x| x
            .get::<_, i64>(0))
            .unwrap(),
        2
    );
    drop(db);
    let mut d = Egress::open(&dir.path().join("oversize.db"), 1, true).unwrap();
    transport.bytes = agentos_kernel::protocol::MAX_FRAME + 1;
    let g = grant("oversize", "QUERY", &mapping);
    let first = d
        .dispatch(&g, &mapping, &authority(&g), &mut transport, None)
        .unwrap();
    assert_eq!(first["knowledge"], "POSSIBLE");
    assert_eq!(first["transportError"], "OBSERVATION_EXCEEDS_LIMIT");
    assert!(first.get("rawResponse").is_none());
    assert_eq!(
        d.dispatch(&g, &mapping, &authority(&g), &mut transport, None)
            .unwrap(),
        first
    );
    assert_eq!(transport.calls, 3);
}

#[test]
fn source_reply_loss_duplicate_dispatch_restart_and_original_query() {
    let dir = tempfile::tempdir().unwrap();
    let p = parameters();
    let mut source = SyntheticSource::open(&dir.path().join("source.db")).unwrap();
    source.register_approved_fixture(&p).unwrap();
    source.inject_drop_next_reply();
    let mapping = json!({"parameters":p});
    let g = grant("attempt-original", "EXECUTE", &mapping);
    let dpath = dir.path().join("d.db");
    let mut d = Egress::open(&dpath, 1, true).unwrap();
    let mut transport = SourceTransport {
        source: &mut source,
        calls: 0,
    };
    let lost = d
        .dispatch(&g, &mapping, &authority(&g), &mut transport, None)
        .unwrap();
    assert_eq!(lost["knowledge"], "POSSIBLE");
    assert_eq!(
        d.dispatch(&g, &mapping, &authority(&g), &mut transport, None)
            .unwrap(),
        lost
    );
    assert_eq!(transport.calls, 1);
    drop(d);
    let mut d = Egress::open(&dpath, 2, true).unwrap();
    assert_eq!(
        d.dispatch(&g, &mapping, &authority(&g), &mut transport, None)
            .unwrap(),
        lost
    );
    assert_eq!(transport.calls, 1);
    let query = json!({"businessKey":business_key(&p).unwrap()});
    let mut q = grant("query-attempt", "QUERY", &query);
    q.sender_fence = 2;
    let recovered = d
        .dispatch(&q, &query, &authority(&q), &mut transport, None)
        .unwrap();
    assert_eq!(recovered["rawResponse"]["knowledge"], "CONFIRMED");
    assert_eq!(
        recovered["rawResponse"]["businessKey"],
        business_key(&p).unwrap()
    );
    assert_eq!(
        source.oracle().unwrap(),
        json!({"receivedRequests":1,"uniqueBusinessEffects":1,"queryCalls":1,"idempotencyHits":0})
    );
}

#[test]
fn consumed_opportunity_before_transport_is_never_reused() {
    let dir = tempfile::tempdir().unwrap();
    let p = parameters();
    let mut source = SyntheticSource::open(&dir.path().join("source.db")).unwrap();
    source.register_approved_fixture(&p).unwrap();
    let mapping = json!({"parameters":p});
    let g = grant("attempt", "EXECUTE", &mapping);
    let dpath = dir.path().join("d.db");
    let mut d = Egress::open(&dpath, 1, true).unwrap();
    let mut transport = SourceTransport {
        source: &mut source,
        calls: 0,
    };
    assert!(
        d.dispatch(
            &g,
            &mapping,
            &authority(&g),
            &mut transport,
            Some("after_send_started")
        )
        .is_err()
    );
    drop(d);
    let mut d = Egress::open(&dpath, 2, true).unwrap();
    assert_eq!(
        d.dispatch(&g, &mapping, &authority(&g), &mut transport, None)
            .unwrap()["knowledge"],
        "POSSIBLE"
    );
    assert_eq!(transport.calls, 0);
    assert_eq!(source.oracle().unwrap()["uniqueBusinessEffects"], 0);
}

#[test]
fn source_manual_and_cross_work_conflicts_share_the_same_business_identity() {
    let dir = tempfile::tempdir().unwrap();
    let p = parameters();
    let mut source = SyntheticSource::open(&dir.path().join("source.db")).unwrap();
    source.register_approved_fixture(&p).unwrap();
    let key = business_key(&p).unwrap();
    let idem = idempotency_key(&p).unwrap();
    assert_eq!(
        source.create(&p, &key, &idem, 1, true).unwrap()["knowledge"],
        "CONFIRMED"
    );
    assert_eq!(
        source.create(&p, &key, &idem, 1, false).unwrap()["idempotencyHit"],
        true
    );
    let mut changed = p.clone();
    changed["supplierId"] = "other-supplier".into();
    assert_eq!(business_key(&changed).unwrap(), key);
    assert_eq!(
        source.create(&changed, &key, &idem, 1, false).unwrap()["error"],
        "BUSINESS_CONFLICT"
    );
    assert_eq!(source.oracle().unwrap()["uniqueBusinessEffects"], 1);
}

#[test]
fn not_found_is_not_absence_and_closed_source_rejects_old_sender() {
    let dir = tempfile::tempdir().unwrap();
    let p = parameters();
    let mut source = SyntheticSource::open(&dir.path().join("source.db")).unwrap();
    source.register_approved_fixture(&p).unwrap();
    let key = business_key(&p).unwrap();
    let observed = source.query_original(&key).unwrap();
    assert_eq!(observed["knowledge"], "NOT_FOUND");
    assert!(observed.get("closedAdmissionFence").is_none());
    assert!(!complete_absence_proof(&observed, &key, 1));
    // A late admitted sender can still create after NOT_FOUND.
    assert_eq!(
        source
            .create(&p, &key, &idempotency_key(&p).unwrap(), 1, false)
            .unwrap()["knowledge"],
        "CONFIRMED"
    );
    source.close_admission(2).unwrap();
    let mut other = p.clone();
    other["approvedBatchId"] = "another-independent-fixture".into();
    source.register_approved_fixture(&other).unwrap();
    assert_eq!(
        source
            .create(
                &other,
                &business_key(&other).unwrap(),
                &idempotency_key(&other).unwrap(),
                1,
                false
            )
            .unwrap()["error"],
        "SOURCE_FENCED"
    );
    let other_key = business_key(&other).unwrap();
    let proof = source.query_original(&other_key).unwrap();
    assert_eq!(proof["closedAdmissionFence"], "2");
    assert!(complete_absence_proof(&proof, &other_key, 1));
    assert!(!complete_absence_proof(&proof, &other_key, 2));
    assert!(!complete_absence_proof(&proof, &key, 1));
    let mut bad = proof.clone();
    bad["absenceProof"]["sourceAccount"] = "another-account".into();
    assert!(!complete_absence_proof(&bad, &other_key, 1));
    let mut bad = proof;
    bad["absenceProof"]["visibilityWatermark"] = "999".into();
    assert!(!complete_absence_proof(&bad, &other_key, 1));
}

#[test]
fn wrong_mapping_or_query_grant_used_to_execute_cannot_send() {
    let dir = tempfile::tempdir().unwrap();
    let p = parameters();
    let mut source = SyntheticSource::open(&dir.path().join("source.db")).unwrap();
    let mapping = json!({"businessKey":business_key(&p).unwrap()});
    let g = grant("query", "QUERY", &mapping);
    let mut d = Egress::open(&dir.path().join("d.db"), 1, true).unwrap();
    let mut transport = SourceTransport {
        source: &mut source,
        calls: 0,
    };
    let mut changed = g.clone();
    changed.purpose = "EXECUTE".into();
    assert!(
        d.dispatch(&changed, &mapping, &authority(&g), &mut transport, None)
            .is_err()
    );
    assert!(
        d.dispatch(
            &g,
            &json!({"parameters":p}),
            &authority(&g),
            &mut transport,
            None
        )
        .is_err()
    );
    assert_eq!(transport.calls, 0);
}
