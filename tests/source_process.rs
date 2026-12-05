use agentos_kernel::{canonical, egress::*, protocol::hash_bytes, source::business_key};
use serde_json::json;
#[path = "support/process_source.rs"]
mod process_source;
use process_source::IndependentSource;
struct ExactGrant(SendGrant);
impl Authority for ExactGrant {
    fn recheck(&self, g: &SendGrant) -> Result<(), String> {
        if serde_json::to_value(g).unwrap() != serde_json::to_value(&self.0).unwrap() {
            return Err("DENIED".into());
        }
        Ok(())
    }
}

#[test]
fn independent_source_crash_keeps_effect_and_restart_queries_original_key() {
    let dir = tempfile::tempdir().unwrap();
    let source_path = dir.path().join("independent-source.db");
    let d_path = dir.path().join("d.db");
    let p = json!({"organizationId":"org","requisitionId":"req","approvedBatchId":"batch","supplierId":"supplier",
        "lineItems":[{"itemId":"item","quantity":"1","unitPriceMinor":"250"}],"totalMinor":"250","currency":"TEST_CNY_FEN","expectedRequisitionRevision":"1"});
    let mut source = IndependentSource::start(&source_path);
    source
        .call(json!({"op":"register","parameters":p}))
        .unwrap();
    source.call(json!({"op":"drop-next-reply"})).unwrap();
    let mapping = json!({"parameters":p});
    let grant = SendGrant {
        tenant: "t".into(),
        domain: "d".into(),
        attempt_id: "original-attempt".into(),
        subject_id: "original-action".into(),
        purpose: "EXECUTE".into(),
        sender_fence: 1,
        mapped_request_digest: hash_bytes(&canonical(&mapping).unwrap()),
        not_after: "2026-10-30T00:00:00.000Z".into(),
    };
    let mut d = Egress::open(&d_path, 1, true).unwrap();
    let result = d
        .dispatch(
            &grant,
            &mapping,
            &ExactGrant(grant.clone()),
            &mut source,
            None,
        )
        .unwrap();
    assert_eq!(result["knowledge"], "POSSIBLE");
    assert_eq!(source.child.wait().unwrap().code(), Some(73));
    drop(source);
    drop(d);
    let mut source = IndependentSource::start(&source_path);
    let mut d = Egress::open(&d_path, 2, true).unwrap();
    d.dispatch(
        &grant,
        &mapping,
        &ExactGrant(grant.clone()),
        &mut source,
        None,
    )
    .unwrap();
    let query = json!({"businessKey":business_key(&p).unwrap()});
    let mut q = grant.clone();
    q.attempt_id = "recovery-query".into();
    q.purpose = "QUERY".into();
    q.sender_fence = 2;
    q.mapped_request_digest = hash_bytes(&canonical(&query).unwrap());
    let known = d
        .dispatch(&q, &query, &ExactGrant(q.clone()), &mut source, None)
        .unwrap();
    assert_eq!(known["rawResponse"]["knowledge"], "CONFIRMED");
    let bills = source
        .call(json!({"op":"bills","businessKey":business_key(&p).unwrap()}))
        .unwrap();
    assert_eq!(bills["bills"].as_array().unwrap().len(), 2);
    assert!(
        bills["bills"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["dimension"] == "PURCHASE" && b["amount"] == "250")
    );
    assert_eq!(
        source.call(json!({"op":"oracle"})).unwrap(),
        json!({"receivedRequests":1,"uniqueBusinessEffects":1,"queryCalls":1,"idempotencyHits":0})
    );
}
