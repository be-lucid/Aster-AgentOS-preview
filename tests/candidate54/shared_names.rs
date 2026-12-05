use super::*;
use rusqlite::{Connection, params};

const LOCAL: &str = "original-attempt";

fn execute(permit: &SignedFact<ClaimReceipt>) -> SendGrant {
    SendGrant {
        tenant: "t".into(), domain: "alpha".into(), attempt_id: LOCAL.into(),
        subject_id: "action".into(), purpose: "EXECUTE".into(), sender_fence: 1,
        mapped_request_digest: hash_bytes(&canonical(&mapped_request(&permit.body).unwrap()).unwrap()),
        not_after: permit.body.not_after.clone(),
    }
}

fn second_claim() -> SharedClaim {
    let mut spec = claim();
    spec.holder_installation = "b".repeat(32);
    spec.parameters["requisitionId"] = "req-second".into();
    spec.parameters["lineItems"][0]["unitPriceMinor"] = "9".into();
    spec.parameters["totalMinor"] = "9".into();
    spec.identity.stable_business_identity = agentos_kernel::source::business_identity(&spec.parameters).unwrap();
    spec.semantic_digest = hash_bytes(&canonical(&spec.parameters).unwrap());
    spec
}

fn activate_next(q: &mut ClaimAuthority, s: &mut ConditionalSource, request: &str) -> SignedFact<ClaimReceipt> {
    let spec = second_claim();
    s.register_fixture(&spec.identity, &spec.parameters).unwrap();
    let offer = q.acquire("alpha", request, &spec, NOW, None).unwrap();
    assert_eq!(offer, q.acquire("alpha", request, &spec, NOW, None).unwrap());
    let proof = s.install("admin", "second-install", &offer, None).unwrap();
    q.observe("verifier", "second-observe", &proof, NOW, None).unwrap();
    q.permit_for_installation("alpha", &spec.holder_installation, &offer.body.claim_id, NOW).unwrap()
}

#[test]
fn c54_two_installations_share_local_names_without_sharing_requests_effects_or_bills() {
    let (dir, mut q, mut s, first) = shared();
    let second = activate_next(&mut q, &mut s, "acquire");
    let claims = [&first, &second];
    for permit in claims {
        let install = &permit.body.spec.holder_installation;
        let grant = execute(permit);
        assert_eq!(s.accept_for_installation("alpha", install, "accept", permit, &grant, NOW, Some("before_commit")).unwrap_err(), "INJECTED_BEFORE_COMMIT");
        assert_eq!(s.accept_for_installation("alpha", install, "accept", permit, &grant, NOW, Some("after_commit")).unwrap_err(), "INJECTED_AFTER_COMMIT");
        let original = s.accept_for_installation("alpha", install, "accept", permit, &grant, NOW, None).unwrap();
        assert_eq!(original, json!({"invocationId": LOCAL, "knowledge":"ACCEPTED","duplicate":false}));
        assert_eq!(s.proof(&permit.body.claim_id).unwrap().body.accepted_invocations, [LOCAL]);
    }
    assert_eq!(s.complete("executor", "finish", LOCAL, None).unwrap_err(), "AMBIGUOUS_SHARED_INVOCATION");
    assert_eq!(s.query_original(LOCAL).unwrap_err(), "AMBIGUOUS_SHARED_INVOCATION");
    for permit in claims {
        let id = &permit.body.claim_id;
        let owner = &permit.body.spec.holder_installation;
        let before = s.query_original_for_installation("alpha", owner, LOCAL).unwrap();
        assert_eq!(before["knowledge"], "POSSIBLE");
        assert_eq!(before["sourceProof"]["body"]["claimId"], *id);
        assert_eq!(s.complete_for_claim("executor", "finish", id, LOCAL, Some("after_commit")).unwrap_err(), "INJECTED_AFTER_COMMIT");
        let completed = s.complete_for_claim("executor", "finish", id, LOCAL, None).unwrap();
        assert_eq!(completed["totalMinor"], permit.body.spec.parameters["totalMinor"]);
        assert_eq!(s.complete_for_claim("executor", "finish", id, LOCAL, None).unwrap(), completed);
        let charged = paid(&mut s, permit, LOCAL, "read");
        assert_eq!(charged["knowledge"], "CONFIRMED");
        assert_eq!(charged["queryBill"]["body"]["claimId"], *id);
        assert_eq!(s.query_bill("alpha", owner, "read").unwrap(), charged);
    }
    let db = Connection::open(dir.path().join("s.db")).unwrap();
    let counts: (i64,i64,i64,i64) = db.query_row("SELECT (SELECT count(*) FROM shared_effects),
        (SELECT sum(amount) FROM shared_bills),(SELECT count(*) FROM shared_bills),(SELECT count(*) FROM shared_query_bills)",
        [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
    assert_eq!(counts, (2,17,2,2));
    let pin = q.pin();
    drop(s);
    let recovered = ConditionalSource::open(&dir.path().join("s.db"), config("s", 2), pin, false).unwrap();
    for permit in claims {
        let original = recovered.query_original_for_installation("alpha", &permit.body.spec.holder_installation, LOCAL).unwrap();
        assert_eq!(original["sourceProof"]["body"]["claimId"], permit.body.claim_id);
        assert_eq!(original["sourceProof"]["body"]["acceptedInvocations"], json!([LOCAL]));
    }
}

#[test]
fn c54_legacy_text_requests_and_originals_keep_their_owner_and_original_bytes() {
    let (dir, mut q, mut s, first) = shared();
    let spec = &first.body.spec;
    let grant = execute(&first);
    let source_db = Connection::open(dir.path().join("s.db")).unwrap();
    let q_db = Connection::open(dir.path().join("q.db")).unwrap();
    // Original v1 rows used TEXT keys. Populate only the old-format tables.
    let receipt = q.acquire("alpha", "seed", spec, NOW, None).unwrap();
    let claim_fingerprint = hash_bytes(&canonical(&json!({"method":"Q01","spec":spec})).unwrap());
    q_db.execute("INSERT INTO shared_requests VALUES('alpha','old-request',?1,?2)",
        params![claim_fingerprint,canonical(&json!(receipt.body)).unwrap()]).unwrap();
    let body = canonical(&json!({"grant":grant,"permit":first})).unwrap();
    let invocation_digest = hash_bytes(&canonical(&json!({"grant":grant,"claimId":first.body.claim_id,"semanticDigest":spec.semantic_digest})).unwrap());
    source_db.execute("INSERT INTO shared_invocations VALUES(?1,?2,?3,'ACCEPTED',?4)",
        params![LOCAL,first.body.claim_id,invocation_digest,body]).unwrap();
    let saved = json!({"invocationId":LOCAL,"knowledge":"ACCEPTED","duplicate":false});
    let accept_fingerprint = hash_bytes(&canonical(&json!({"method":"ACCEPT","permit":first,"grant":grant})).unwrap());
    source_db.execute("INSERT INTO shared_requests VALUES('alpha','old-request',?1,?2)",
        params![accept_fingerprint,canonical(&saved).unwrap()]).unwrap();
    let second = activate_next(&mut q, &mut s, "old-request");
    assert_eq!(q.acquire("alpha", "old-request", spec, NOW, None).unwrap(), receipt);
    let mut changed = spec.clone();
    changed.action_ref["objectId"] = "different".into();
    assert_eq!(q.acquire("alpha", "old-request", &changed, NOW, None).unwrap_err(), "IDEMPOTENCY_CONFLICT");
    assert_eq!(s.accept_for_installation("alpha", &spec.holder_installation, "old-request", &first, &grant, NOW, None).unwrap(), saved);
    s.accept_for_installation("alpha", &second.body.spec.holder_installation, "old-request", &second, &execute(&second), NOW, None).unwrap();
    for permit in [&first, &second] {
        let reply = s.query_original_for_installation("alpha", &permit.body.spec.holder_installation, LOCAL).unwrap();
        assert_eq!(reply["sourceProof"]["body"]["claimId"], permit.body.claim_id);
    }
    assert_eq!(source_db.query_row("SELECT body FROM shared_invocations WHERE invocation_id=?1",[LOCAL],|r|r.get::<_,Vec<u8>>(0)).unwrap(), body);
}
