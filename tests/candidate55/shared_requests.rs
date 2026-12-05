use super::*;
use agentos_kernel::{
    egress::Transport,
    protocol::object_id,
    service_source::ServiceSource,
    shared_egress::SharedTransport,
};
use rusqlite::Connection;

#[test]
fn bounded_transport_keys_preserve_short_requests_and_original_bills() {
    for length in [1, 119, 120, 121, 122, 123, 128] {
        let (dir, q, mut source, permit) = shared();
        let attempt = "x".repeat(length);
        let spec = &permit.body.spec;
        let mapping = mapped_request(&permit.body).unwrap();
        let mut grant = SendGrant {
            tenant: spec.identity.tenant.clone(), domain: spec.holder_domain.clone(),
            attempt_id: attempt.clone(), subject_id: "action".into(), purpose: "EXECUTE".into(),
            sender_fence: 1, mapped_request_digest: hash_bytes(&canonical(&mapping).unwrap()),
            not_after: permit.body.not_after.clone(),
        };
        let query = json!({"businessKey":agentos_kernel::source::business_key(&spec.parameters).unwrap(),
            "shared":{"claimId":permit.body.claim_id,"originalAttemptId":attempt}});
        let once = |source: &mut ConditionalSource, grant: &SendGrant, payload: &serde_json::Value| {
            SharedTransport { q: &q, source, grant: grant.clone(), now: NOW.into(),
                drop_reply_after_commit: false }.once(&grant.purpose, payload).unwrap()
        };
        if length == 128 {
            let mut outside = grant.clone();
            outside.attempt_id.push('x');
            assert_eq!(source.accept_for_installation("alpha", &spec.holder_installation, "range-check",
                &permit, &outside, NOW, None).unwrap_err(), "SHARED_SEND_DENIED");
        }
        let completed = once(&mut source, &grant, &mapping);
        assert_eq!(completed["knowledge"], "CONFIRMED");
        assert_eq!(completed["sharedSourceProof"]["body"]["acceptedInvocations"], json!([attempt]));
        let read_attempt = "r".repeat(length);
        grant.attempt_id = read_attempt.clone();
        grant.purpose = "QUERY".into();
        grant.mapped_request_digest = hash_bytes(&canonical(&query).unwrap());
        if length == 128 {
            let mut outside = grant.clone();
            outside.attempt_id.push('r');
            let key = object_id("query", &[&outside.attempt_id]);
            assert_eq!(source.query_paid("alpha", &spec.holder_installation, &key,
                &outside, &query, NOW).unwrap_err(), "SHARED_QUERY_DENIED");
        }
        let paid = once(&mut source, &grant, &query);
        let stored = source.query_bill("alpha", &spec.holder_installation, &read_attempt).unwrap();
        assert_eq!(paid["queryBill"], stored["queryBill"]);
        assert_eq!(paid["queryBill"]["body"]["queryAttemptId"], read_attempt);
        assert_eq!(paid["queryBill"]["body"]["originalInvocationId"], attempt);
        assert_eq!(once(&mut source, &grant, &query), paid);

        let db = Connection::open(dir.path().join("s.db")).unwrap();
        for (op, id) in [("accept", &attempt), ("complete", &attempt), ("query", &read_attempt)] {
            let key = object_id(op, &[id]);
            let short = format!("{op}:{id}");
            assert!(key.len() <= 128);
            if short.len() <= 128 { assert_eq!(key, short); }
            let uses: i64 = db.query_row("SELECT count(*) FROM shared_requests WHERE request_id=?1",
                [&key], |r| r.get(0)).unwrap();
            assert_eq!(uses, 1);
        }
        let originals: (i64, i64, i64) = db.query_row("SELECT (SELECT count(*) FROM shared_effects),
            (SELECT count(*) FROM shared_bills),(SELECT count(*) FROM shared_query_bills)",
            [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
        assert_eq!(originals, (1, 1, 1));
    }
}

#[test]
fn owner_reads_and_closes_only_claims_in_the_authenticated_scope() {
    let (_dir, mut q, mut source, permit) = shared();
    let id = &permit.body.claim_id;
    assert_eq!(q.query_for_owner("alpha", "owner", id, NOW).unwrap(), q.query(id, NOW).unwrap());
    let frozen = source.freeze("admin", "freeze", id, None).unwrap();
    let mut missing = frozen.clone();
    missing.body.claim_id = "missing".into();
    for (domain, owner) in [("alpha", "different-owner"), ("other-domain", "owner")] {
        for claim in [id.as_str(), "missing"] {
            assert_eq!(q.query_for_owner(domain, owner, claim, NOW).unwrap_err(), "SHARED_CLAIM_NOT_VISIBLE");
        }
        for proof in [&frozen, &missing] {
            assert_eq!(q.close_for_owner(domain, owner, "close", proof, NOW).unwrap_err(), "SHARED_CLAIM_NOT_VISIBLE");
        }
    }
    // Existing owner-side proof and replay semantics survive the new lookup.
    assert_eq!(q.close_for_owner("alpha", "owner", "close", &frozen, NOW).unwrap_err(), "EVIDENCE_REQUIRED");
    q.observe("verifier", "observe-frozen", &frozen, NOW, None).unwrap();
    let closed = q.close_for_owner("alpha", "owner", "close", &frozen, NOW).unwrap();
    assert_eq!(closed.body.phase, "RELEASED");
    assert_eq!(q.close_for_owner("alpha", "owner", "close", &frozen, NOW).unwrap(), closed);
}

#[test]
fn owner_scope_preserves_storage_errors() {
    let (dir, mut q, source, permit) = shared();
    let proof = source.proof(&permit.body.claim_id).unwrap();
    let db = Connection::open(dir.path().join("q.db")).unwrap();
    db.execute_batch("ALTER TABLE shared_claims RENAME TO unavailable_claims").unwrap();
    assert!(q.query_for_owner("alpha", "owner", &permit.body.claim_id, NOW).unwrap_err().starts_with("STORAGE_ERROR:"));
    assert!(q.close_for_owner("alpha", "owner", "close", &proof, NOW).unwrap_err().starts_with("STORAGE_ERROR:"));
}

#[test]
fn authenticated_conflict_audit_is_bounded_durable_and_keeps_original_accounting() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("source.db");
    let mut source = ServiceSource::open(&path).unwrap();
    let body = json!({"account":"phase2-scripted","generation":"1","clientCorrelation":"original",
        "input":{"task":"fixed-report-v1"},"maximum":"6"});
    let mut envelope = body.clone();
    let nonce = "c".repeat(64);
    envelope["requestNonce"] = json!(nonce);
    envelope["operation"] = "service.invoke.1".into();
    source.received("invoke", &envelope).unwrap();
    source.accept(&body).unwrap();
    let original = source.query("phase2-scripted", "1", "original").unwrap();
    let db = Connection::open(&path).unwrap();
    // Seed an audit window at the retention boundary without generating receiver traffic.
    db.execute("WITH RECURSIVE slots(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM slots WHERE n<128)
        INSERT INTO source_request_rejections SELECT n,'SOURCE_REQUEST_NONCE_CONFLICT',?1,?1,?2 FROM slots",
        ["0".repeat(64), "1".repeat(64)]).unwrap();
    let mut changed = envelope.clone();
    changed["clientCorrelation"] = "unlogged-private-correlation".into();
    assert_eq!(source.received("invoke", &changed).unwrap_err(), "SOURCE_REQUEST_NONCE_CONFLICT");
    drop(source);
    let source = ServiceSource::open(&path).unwrap();
    let counts = source.counts().unwrap();
    assert_eq!(counts["nonceConflictRequests"], 129);
    assert_eq!(counts["retainedNonceConflictRequests"], 128);
    assert_eq!(counts["boundPostRequests"], 1);
    assert_eq!(counts["invokeRequests"], 1);
    assert_eq!(counts["acceptances"], 1);
    assert_eq!(counts["executions"], 0);
    assert_eq!(source.query("phase2-scripted", "1", "original").unwrap(), original);
    let row: (String, String, String, String) = db.query_row(
        "SELECT reason,nonce_digest,original_envelope_digest,rejected_envelope_digest FROM source_request_rejections WHERE seq=129",
        [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap();
    assert_eq!(row, ("SOURCE_REQUEST_NONCE_CONFLICT".into(), hash_bytes(nonce.as_bytes()),
        hash_bytes(&canonical(&envelope).unwrap()), hash_bytes(&canonical(&changed).unwrap())));
    let oldest: i64 = db.query_row("SELECT min(seq) FROM source_request_rejections", [], |r| r.get(0)).unwrap();
    assert_eq!(oldest, 2);
}
