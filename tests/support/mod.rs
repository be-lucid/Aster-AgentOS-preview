#![allow(dead_code)]
pub mod process_authority;
pub mod process_egress;
pub mod process_source;
use agentos_kernel::*;
use serde_json::{Value, json};

pub fn r(id: &str) -> Value {
    json!({"tenantId":"t","authorityDomain":"d","objectId":id})
}
pub fn context(b: &Store) -> VerifiedContext {
    let mut ctx = VerifiedContext {
        work_authorizations: Vec::new(),original_effect_authorizations:Vec::new(),original_effect_envelopes:Default::default(),original_financial_authorizations:Vec::new(),original_bill_envelopes:Default::default(),original_correction_envelopes:Default::default(),
        tenant: "t".into(),
        domain: "d".into(),
        principal: "owner".into(),
        logical_client: "operator-console".into(),
        writer_generation: b.generation("t", "d").unwrap(),
        can_read_results: true,
        now: "2026-10-29T00:00:00.000Z".into(),
        permissions: [
            "resource.grant",
            "work.accept",
            "parent.delegate",
            "resource.return",
            "work.close",
        ]
        .map(str::to_owned)
        .into(),
        verified_evidence: ["approval", "narrow"].map(str::to_owned).into(),
        active_principals: ["owner".to_string()].into(),
        accepted_transfers: Default::default(),
        approved_payloads: Default::default(),
        environment_receipts: Default::default(),
        mapped_requests: Default::default(),
        source_observations: Default::default(),
        meter_observations: Default::default(),
        authority_decisions: Default::default(),
        artifact_witnesses: Default::default(),
        run_observations: Default::default(),
        recovery_proofs: Default::default(),
        sender_fence: 1,
        send_not_after: "2026-10-29T00:00:10.000Z".into(),
    };
    // Deterministic test clock advances when a test explicitly moved trusted UTC.
    // This is a fixture clock, not an implementation of an OS time authority.
    if let Some(now) = b.domain_snapshot(&ctx).unwrap()["clockWatermarkUtc"].as_str()
        && now > ctx.now.as_str()
    {
        ctx.now = now.into();
    }
    ctx
}
pub fn with_approval(mut ctx: VerifiedContext, c: &[u8], field: &str) -> VerifiedContext {
    let c: Value = serde_json::from_slice(c).unwrap();
    let mut p = c["payload"].clone();
    let key = p[field]["objectId"].as_str().unwrap().to_owned();
    p.as_object_mut().unwrap().remove(field);
    ctx.approved_payloads
        .insert(key, protocol::hash_bytes(&canonical(&p).unwrap()));
    ctx
}
pub fn contract(amount: &str) -> Value {
    let scope = json!({"allowedRefs":[],"purposes":[]});
    json!({"mode":"DISCOVERY","purpose":"test-work","goal":"bounded test work","nonGoals":[],"ownerRef":r("owner"),
        "dataScope":scope,"toolScope":scope,"modelScope":scope,"delegationScope":{"allowedPrincipals":[r("owner")],"maxDepth":"2","maxChildren":"1"},
        "resourceLimits":[{"dimension":"MODEL","unit":"TEST_UNITS","amount":amount}],"deadline":"2026-10-30T00:00:00.000Z","stopConditions":[],"criteria":[],
        "closeRules":{"requireAcceptedDelivery":false,"allowUnresolvedWithOwner":true},
        "recoveryPolicy":{"ownerRef":r("owner"),"queryContractRef":r("query-contract"),"maxAutomaticQueries":"8","queryReserve":[]},
        "amendmentRules":{"decisionRole":"approver","requireImpactReview":true},
        "adaptiveBounds":{"maxCandidates":"4","maxNoProgressRounds":"2","maxChildDepth":"2","maxChildren":"1"}})
}
pub fn wire(req: &str, kind: &str, payload: Value, versions: Value) -> Vec<u8> {
    let mut v = json!({"protocolVersion":"agentos/1","schemaVersion":"1","requestId":req,"targetRef":r("d"),
        "payloadType":kind,"payload":payload,"expectedVersions":versions,"deadline":"2026-10-30T00:00:00.000Z"});
    let p = json!({"kind":"COMMAND_PAYLOAD","protocolVersion":"agentos/1","schemaVersion":"1","payloadType":kind,
        "tenantId":"t","authorityDomain":"d","targetRef":r("d"),"expectedVersions":v["expectedVersions"],"payload":v["payload"]});
    v["payloadDigest"] = json!({"kind":"COMMAND_PAYLOAD","schemaVersion":"1","algorithm":"SHA-256","hex":protocol::hash_bytes(&canonical(&p).unwrap())});
    canonical(&v).unwrap()
}
pub fn versions() -> Value {
    json!({"domain":{"ref":r("d"),"revision":"0"}})
}
pub fn grant(b: &mut Store, req: &str, id: &str, scope_version: &str) -> Value {
    let mut v = versions();
    v["resourceScope"] = json!({"ref":r("scope"),"revision":scope_version});
    let c = wire(
        req,
        "GrantRootResources",
        json!({"grantId":id,"resourceScopeRef":r("scope"),"beneficiaryRef":r("owner"),
        "resources":[{"dimension":"MODEL","unit":"TEST_UNITS","amount":"50"}],"purpose":"test-work","approvalRef":r("approval"),"expiresAt":"2026-10-30T00:00:00.000Z"}),
        v,
    );
    b.submit(&c, &with_approval(context(b), &c, "approvalRef"), None)
        .unwrap()
}
pub fn accept(b: &mut Store, req: &str, w: &str, g: &str) -> Value {
    let c = wire(
        req,
        "AcceptWork",
        json!({"workId":w,"contract":contract("50"),"rootAllocationRefs":[r(g)],"inputRefs":[]}),
        versions(),
    );
    b.submit(&c, &context(b), None).unwrap()
}
pub fn child(b: &mut Store, req: &str, name: &str, amount: &str, parent_version: &str) -> Value {
    let mut v = versions();
    v["parent"] = json!({"ref":r("w"),"revision":parent_version});
    v["contract"] = json!({"ref":r("contract:w:0"),"revision":"0"});
    let c = wire(
        req,
        "AllocateChild",
        json!({"parentRef":r("w"),"childId":name,"kind":"TASK","contract":contract(amount),
        "resources":[{"dimension":"MODEL","unit":"TEST_UNITS","amount":amount}],"narrowGrantRef":r("narrow")}),
        v,
    );
    b.submit(&c, &with_approval(context(b), &c, "narrowGrantRef"), None)
        .unwrap()
}
