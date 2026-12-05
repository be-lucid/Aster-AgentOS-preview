//! Defensive unit regressions: no listeners, endpoint replacement, or load generation.
#[path = "candidate54/shared_names.rs"]
mod scoped_names;
#[path = "candidate55/shared_requests.rs"]
mod c55_requests;
use agentos_kernel::{
    egress::SendGrant,
    federation_messages::hex,
    protocol::{canonical, hash_bytes},
    shared_authority::{ClaimAuthority, ConditionalSource, SharedConfiguration},
    shared_protocol::{ClaimReceipt, SharedClaim, SharedIdentity, SharedPin, SignedFact, mapped_request},
};
use ed25519_dalek::SigningKey;
use serde_json::json;

const NOW: &str = "2026-12-01T00:00:00.000Z";

fn config(issuer: &str, seed: u8) -> SharedConfiguration {
    SharedConfiguration {
        issuer: issuer.into(), tenant: "t".into(), scope: "synthetic-procurement-v1".into(),
        account: "p3-test-account".into(), secret: [seed; 32],
    }
}
fn claim() -> SharedClaim {
    let parameters = json!({"organizationId":"org","requisitionId":"req","approvedBatchId":"batch",
        "supplierId":"supplier","lineItems":[{"itemId":"item","quantity":"1","unitPriceMinor":"8"}],
        "totalMinor":"8","currency":"TEST_CNY_FEN","expectedRequisitionRevision":"1"});
    let reference = |id| json!({"tenantId":"t","authorityDomain":"alpha","objectId":id});
    SharedClaim {
        identity: SharedIdentity {
            tenant: "t".into(), business_scope: "synthetic-procurement-v1".into(),
            source_account: "p3-test-account".into(),
            stable_business_identity: agentos_kernel::source::business_identity(&parameters).unwrap(),
            authorized_occurrence: "batch".into(),
        },
        action_ref: reference("action"), holder_domain: "alpha".into(),
        holder_installation: "a".repeat(32), holder_epoch: 1,
        semantic_digest: hash_bytes(&canonical(&parameters).unwrap()),
        parameters, owner_ref: reference("owner"),
    }
}
fn shared() -> (tempfile::TempDir, ClaimAuthority, ConditionalSource, SignedFact<ClaimReceipt>) {
    let dir = tempfile::tempdir().unwrap();
    let pending = SharedPin {
        issuer: "q".into(), installation_id: "".into(),
        public_key: hex(&SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes()),
    };
    let mut source = ConditionalSource::open(&dir.path().join("s.db"), config("s", 2), pending, true).unwrap();
    let mut q = ClaimAuthority::open(&dir.path().join("q.db"), config("q", 1), source.pin(), true).unwrap();
    source.enroll_q(q.pin()).unwrap();
    let spec = claim();
    source.register_fixture(&spec.identity, &spec.parameters).unwrap();
    let offer = q.acquire("alpha", "acquire", &spec, NOW, None).unwrap();
    let proof = source.install("admin", "install", &offer, None).unwrap();
    q.observe("verifier", "observe", &proof, NOW, None).unwrap();
    let permit = q.permit_for_installation("alpha", &"a".repeat(32), &offer.body.claim_id, NOW).unwrap();
    (dir, q, source, permit)
}
fn accept_original(source: &mut ConditionalSource, permit: &SignedFact<ClaimReceipt>) {
    let grant = SendGrant {
        tenant: "t".into(), domain: "alpha".into(), attempt_id: "original-attempt".into(),
        subject_id: "action".into(), purpose: "EXECUTE".into(), sender_fence: 1,
        mapped_request_digest: hash_bytes(&canonical(&mapped_request(&permit.body).unwrap()).unwrap()),
        not_after: permit.body.not_after.clone(),
    };
    source.accept_for_installation("alpha", &"a".repeat(32), "accept", permit, &grant, NOW, None).unwrap();
}


#[test]fn ordinary_claim_and_permit_hide_missing_and_external_equally(){
 let(_dir,q,_s,permit)=shared();let other="b".repeat(32);
 assert_eq!(q.query_for_installation("alpha",&other,&permit.body.claim_id,NOW).unwrap_err(),q.query_for_installation("alpha",&other,"absent",NOW).unwrap_err());
 assert_eq!(q.permit_for_installation("alpha",&other,&permit.body.claim_id,NOW).unwrap_err(),q.permit_for_installation("alpha",&other,"absent",NOW).unwrap_err());
}
#[test]fn ordinary_original_hides_missing_and_external_equally(){
 let(_dir,_q,mut s,permit)=shared();accept_original(&mut s,&permit);let other="b".repeat(32);
 assert_eq!(s.query_original_for_installation("alpha",&other,"original-attempt"),s.query_original_for_installation("alpha",&other,"absent"));
 assert_eq!(s.query_original_for_installation("alpha",&"a".repeat(32),"original-attempt").unwrap()["knowledge"],"POSSIBLE");
}
#[test]fn ordinary_bill_hides_missing_and_external_equally(){
 let(dir,_q,s,_permit)=shared();let db=rusqlite::Connection::open(dir.path().join("s.db")).unwrap();
 let body=json!({"queryBill":{"body":{"holderDomain":"alpha","holderInstallation":"a".repeat(32)}}});
 db.execute("INSERT INTO shared_query_bills VALUES('query-1','fingerprint',?1)",[canonical(&body).unwrap()]).unwrap();let other="b".repeat(32);
 assert_eq!(s.query_bill("alpha",&other,"query-1"),s.query_bill("alpha",&other,"absent"));
 assert_eq!(s.query_bill("alpha",&"a".repeat(32),"query-1").unwrap(),body);
}
#[test]fn real_storage_errors_remain_internal_errors(){
 let(dir,q,_s,permit)=shared();let db=rusqlite::Connection::open(dir.path().join("q.db")).unwrap();db.execute_batch("PRAGMA foreign_keys=OFF; DROP TABLE shared_claims").unwrap();
 assert!(q.query_for_installation("alpha",&"a".repeat(32),&permit.body.claim_id,NOW).unwrap_err().starts_with("STORAGE_ERROR:"));
 assert!(q.permit_for_installation("alpha",&"a".repeat(32),&permit.body.claim_id,NOW).unwrap_err().starts_with("STORAGE_ERROR:"));
}

#[test]fn legitimate_claim_and_permit_remain_available(){
 let(_dir,q,_s,permit)=shared();let own="a".repeat(32);
 assert_eq!(q.query_for_installation("alpha",&own,&permit.body.claim_id,NOW).unwrap(),q.query(&permit.body.claim_id,NOW).unwrap());
 assert_eq!(q.permit_for_installation("alpha",&own,&permit.body.claim_id,NOW).unwrap(),q.permit(&permit.body.claim_id,NOW).unwrap());
}

#[test]fn empty_installation_and_wrong_domain_do_not_reveal_claims(){
 let(_dir,q,_s,permit)=shared();
 for(domain,installation)in[("alpha","".to_owned()),("beta","a".repeat(32))]{
  assert_eq!(q.query_for_installation(domain,&installation,&permit.body.claim_id,NOW).unwrap_err(),q.query_for_installation(domain,&installation,"absent",NOW).unwrap_err());
  assert_eq!(q.permit_for_installation(domain,&installation,&permit.body.claim_id,NOW).unwrap_err(),q.permit_for_installation(domain,&installation,"absent",NOW).unwrap_err());
 }
}

#[test]fn paid_query_hides_missing_and_external_gates_without_charging(){
 let(dir,_q,mut source,permit)=shared();let other="b".repeat(32);
 let mapping=json!({"businessKey":agentos_kernel::source::business_key(&permit.body.spec.parameters).unwrap(),"shared":{"claimId":permit.body.claim_id,"originalAttemptId":"absent-original"}});
 let mut grant=SendGrant{tenant:"t".into(),domain:"alpha".into(),attempt_id:"query-external".into(),subject_id:"action".into(),purpose:"QUERY".into(),sender_fence:1,mapped_request_digest:hash_bytes(&canonical(&mapping).unwrap()),not_after:permit.body.not_after.clone()};
 let foreign=source.query_paid("alpha",&other,"query:query-external",&grant,&mapping,NOW).unwrap_err();
 let mut missing=mapping.clone();missing["shared"]["claimId"]="absent-gate".into();grant.mapped_request_digest=hash_bytes(&canonical(&missing).unwrap());
 assert_eq!(foreign,source.query_paid("alpha",&other,"query:query-external",&grant,&missing,NOW).unwrap_err());
 let db=rusqlite::Connection::open(dir.path().join("s.db")).unwrap();
 assert_eq!(db.query_row("SELECT count(*) FROM shared_query_bills",[],|row|row.get::<_,i64>(0)).unwrap(),0);
}

#[test]fn source_storage_errors_are_not_normalized_to_invisibility(){
 let(dir,_q,source,_permit)=shared();let db=rusqlite::Connection::open(dir.path().join("s.db")).unwrap();
 db.execute_batch("PRAGMA foreign_keys=OFF; DROP TABLE shared_query_bills; DROP TABLE shared_invocations").unwrap();
 assert!(source.query_bill("alpha",&"a".repeat(32),"absent").unwrap_err().starts_with("STORAGE_ERROR:"));
 assert!(source.query_original_for_installation("alpha",&"a".repeat(32),"absent").unwrap_err().starts_with("STORAGE_ERROR:"));
}

fn paid(source: &mut ConditionalSource, permit: &SignedFact<ClaimReceipt>, original: &str, attempt: &str) -> serde_json::Value {
    let spec = &permit.body.spec;
    let mapping = json!({"businessKey":agentos_kernel::source::business_key(&spec.parameters).unwrap(),
        "shared":{"claimId":permit.body.claim_id,"originalAttemptId":original}});
    let grant = SendGrant {
        tenant: spec.identity.tenant.clone(), domain: spec.holder_domain.clone(), attempt_id: attempt.into(),
        subject_id: spec.action_ref["objectId"].as_str().unwrap().into(), purpose: "QUERY".into(), sender_fence: 1,
        mapped_request_digest: hash_bytes(&canonical(&mapping).unwrap()), not_after: permit.body.not_after.clone(),
    };
    source.query_paid(&grant.domain,&spec.holder_installation,&format!("query:{attempt}"),&grant,&mapping,NOW).unwrap()
}

#[test]
fn c53_paid_originals_and_query_bills_stay_in_the_holders_installation() {
    let (dir, mut q, mut source, first) = shared();
    accept_original(&mut source, &first);
    let mut spec = claim();
    spec.holder_installation = "b".repeat(32);
    spec.parameters["requisitionId"] = "req-second".into();
    spec.identity.stable_business_identity = agentos_kernel::source::business_identity(&spec.parameters).unwrap();
    spec.semantic_digest = hash_bytes(&canonical(&spec.parameters).unwrap());
    source.register_fixture(&spec.identity,&spec.parameters).unwrap();
    let offer=q.acquire("alpha","acquire-second",&spec,NOW,None).unwrap();
    let proof=source.install("admin","install-second",&offer,None).unwrap();
    q.observe("verifier","observe-second",&proof,NOW,None).unwrap();
    let second=q.permit_for_installation("alpha",&spec.holder_installation,&offer.body.claim_id,NOW).unwrap();

    let own = paid(&mut source,&first,"original-attempt","query-1");
    let outside = paid(&mut source,&second,"original-attempt","query-1");
    let absent = paid(&mut source,&second,"never-observed","query-2");
    assert_eq!(own["knowledge"],"POSSIBLE");
    assert_eq!(outside["knowledge"],"NOT_FOUND");
    for k in ["knowledge","completeness","futureReject","sourceProof"] {
        assert_eq!(outside[k],absent[k]);
    }
    for result in [&outside,&absent] {
        assert_eq!(result["queryBill"]["body"]["amount"],"1");
        assert_eq!(result["queryBill"]["body"]["holderInstallation"],spec.holder_installation);
        assert_eq!(result["sourceProof"]["body"]["claimId"],second.body.claim_id);
    }
    assert_eq!(source.query_bill("alpha",&first.body.spec.holder_installation,"query-1").unwrap(),own);
    assert_eq!(source.query_bill("alpha",&spec.holder_installation,"query-1").unwrap(),outside);
    let accepted = SendGrant {
        tenant: "t".into(),domain:"alpha".into(),attempt_id:"current-second-original".into(),
        subject_id:"action".into(),purpose:"EXECUTE".into(),sender_fence:1,
        mapped_request_digest:hash_bytes(&canonical(&mapped_request(&second.body).unwrap()).unwrap()),
        not_after:second.body.not_after.clone(),
    };
    source.accept_for_installation("alpha",&spec.holder_installation,"accept-second",&second,&accepted,NOW,None).unwrap();
    assert_eq!(paid(&mut source,&second,"original-attempt","query-1"),outside);
    let db=rusqlite::Connection::open(dir.path().join("s.db")).unwrap();
    assert_eq!(db.query_row("SELECT count(*) FROM shared_query_bills",[],|r|r.get::<_,i64>(0)).unwrap(),3);
}
