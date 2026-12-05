//! Separate B records for dispatch, Provider result and original billing.
use crate::{
    VerifiedContext as C, actions, authority,
    egress::SendGrant,
    protocol::{canonical, hash_bytes, object_id, utc_seconds},
    work::{budget, id, qty, r, revision, save_budget, sql, text, work},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
type Result<T> = std::result::Result<T, String>;

#[derive(Deserialize)]
#[serde(
    tag = "operation",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Op {
    Reserve {
        slot: Slot,
        manifest_ref: Value,
        policy: String,
        depth: String,
    },
    Read {
        slot: Slot,
    },
    ObserveResult {
        slot: Slot,
        evidence: String,
    },
    ObserveBill {
        slot: Slot,
        evidence: String,
    },
    TakeRisk {
        round: String,
        ordinal: String,
        dispatch: String,
        risk_revision: String,
        predecessor_ref: Value,
        profile_ref: Value,
        manifest_ref: Value,
    },
    ReadRisk { dispatch: String },
    ObserveRiskResult { dispatch: String, evidence: String },
    ObserveRiskBill { dispatch: String, evidence: String },
}
#[derive(Clone, Copy, Serialize, Deserialize)]
enum Slot {
    Candidate,
    DomainReview,
}
impl Slot {
    fn key(self) -> &'static str {
        match self {
            Self::Candidate => "R3-candidate",
            Self::DomainReview => "R5-domain-check",
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Call {
    grant: SendGrant,
    mapping: Value,
    manifest: String,
    original_client: String,
    original_request: String,
    fingerprint: String,
    result: Option<Value>,
    bill: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    risk: Option<RiskService>,
}

const RISK_OPERATION: &str = "service.risk-model.1";

#[derive(Serialize, Deserialize, PartialEq)]
struct RiskService {
    round: String,
    ordinal: String,
    predecessor: String,
    profile: String,
    qualification: String,
    qualification_revision: i64,
    inventory_event: String,
    inventory_version: i64,
}

fn ensure(valid: bool, code: &str) -> Result<()> {
    if valid { Ok(()) } else { Err(code.into()) }
}
fn digest(v: &Value) -> Result<String> {
    Ok(hash_bytes(&canonical(v)?))
}
pub(crate) fn validate(cmd: &Value) -> Result<()> {
    crate::risk_s1::validate_frame(cmd, "inference-s4-1", "InferenceS4", "work")?;
    serde_json::from_value::<Op>(cmd["payload"].clone())
        .map_err(|_| "INVALID_CONTRACT:inference payload")?;
    Ok(())
}
pub(crate) fn original(cmd: &Value) -> bool {
    matches!(
        cmd["payload"]["operation"].as_str(),
        Some("Read" | "ObserveResult" | "ObserveBill" | "ReadRisk" | "ObserveRiskResult" | "ObserveRiskBill")
    )
}
fn load(db: &Connection, c: &C, w: &str, slot: Slot) -> Result<Option<Call>> {
    let value:Option<Vec<u8>>=db.query_row("SELECT body FROM s4_inference_calls WHERE tenant=?1 AND domain=?2 AND work=?3 AND slot=?4",params![c.tenant,c.domain,w,slot.key()],|row|row.get(0)).optional().map_err(sql)?;
    value
        .map(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
        .transpose()
}
fn by_attempt(db: &Connection, c: &C, attempt: &str) -> Result<Option<(String, Call)>> {
    let value:Option<(String,Vec<u8>)>=db.query_row("SELECT work,body FROM s4_inference_calls WHERE tenant=?1 AND domain=?2 AND dispatch=?3",params![c.tenant,c.domain,attempt],|row|Ok((row.get(0)?,row.get(1)?))).optional().map_err(sql)?;
    value
        .map(|(w, b)| Ok((w, serde_json::from_slice(&b).map_err(|e| e.to_string())?)))
        .transpose()
}

fn original_risk(db: &Connection, c: &C, work: &str, dispatch: &str) -> Result<Option<Call>> {
    Ok(by_attempt(db, c, dispatch)?.and_then(|(owner, call)| {
        (owner == work && call.risk.is_some()).then_some(call)
    }))
}

pub(crate) fn risk_owned(db: &Connection, c: &C, work: &str, dispatch: &str) -> Result<bool> {
    Ok(original_risk(db, c, work, dispatch)?.is_some())
}

pub(crate) fn risk_has_pending_charge(db: &Connection, c: &C, work: &str) -> Result<bool> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM s4_inference_calls WHERE tenant=?1 AND domain=?2 AND work=?3
        AND json_type(CAST(body AS TEXT),'$.risk')='object' AND json_type(CAST(body AS TEXT),'$.bill')='null')",
        params![c.tenant,c.domain,work], |row| row.get(0)).map_err(sql)
}

fn current_service(db: &Connection, c: &C, profile: &str) -> Result<(String, i64, String)> {
    let row: Option<(String, i64, Vec<u8>, Vec<u8>)> = db.query_row(
        "SELECT h.qualification_id,h.revision,q.body,p.body FROM engine_profiles p
         JOIN engine_qualification_heads h ON h.tenant_id=p.tenant_id AND h.domain_id=p.domain_id AND h.deployment_id=p.deployment_id
         JOIN engine_qualification_records q USING(tenant_id,domain_id,qualification_id)
         WHERE p.tenant_id=?1 AND p.domain_id=?2 AND p.profile_id=?3 AND h.withdrawn=0
         AND h.scope_id=json_extract(CAST(p.body AS TEXT),'$.capabilityVector.identity.scopeRef.objectId')",
        params![c.tenant,c.domain,profile], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
    ).optional().map_err(sql)?;
    let (id, revision, qualification, profile) = row.ok_or("QUALIFICATION_REQUIRED")?;
    let qualification = crate::parse_strict(&qualification)?;
    let profile = crate::parse_strict(&profile)?;
    let valid_until = text(&qualification, "validUntil")?;
    ensure(profile["executionMode"] == "CONNECTED_SERVICE"
        && profile["engineNamespace"] == "agentscope/service-fixed"
        && qualification["profileRef"] == profile["profileRef"]
        && qualification["status"] == "DEV_BOUNDED"
        && qualification["providerProfileRef"] == r(c, "s4-fixed-provider")
        && qualification["operationContractRefs"].as_array().is_some_and(|v| v.contains(&r(c, RISK_OPERATION)))
        && valid_until > c.now.as_str(), "QUALIFICATION_REQUIRED")?;
    for capability in ["identity", "startDedup", "occurrenceMapping", "egressCoverage", "quotaMetering", "evidenceProvenance", "recoveryQuery"] {
        ensure(qualification["testedCapabilities"].as_array().is_some_and(|v| v.contains(&json!(capability))),
            "QUALIFICATION_REQUIRED")?;
    }
    Ok((id, revision, valid_until.to_owned()))
}

fn retired_predecessor(db: &Connection, c: &C, work: &str, binding: &str) -> Result<()> {
    let observed: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM run_bindings b JOIN runtime_run_heads h USING(tenant_id,domain_id,binding_id)
          JOIN engine_binding_profiles e USING(tenant_id,domain_id,binding_id)
          WHERE b.tenant_id=?1 AND b.domain_id=?2 AND b.work_id=?3 AND b.binding_id=?4
          AND b.admission='RETIRED' AND b.desired_mode='STOP' AND h.slot_state='RELEASED' AND e.mode='HOSTED_ENGINE')
          AND NOT EXISTS(SELECT 1 FROM run_bindings b WHERE b.tenant_id=?1 AND b.domain_id=?2 AND b.work_id=?3
          AND b.admission NOT IN ('RETIRED','REJECTED'))",
        params![c.tenant,c.domain,work,binding], |row| row.get(0),
    ).map_err(sql)?;
    ensure(observed, "PREDECESSOR_NOT_ISOLATED")
}

fn risk_basis_current(db: &Connection, c: &C, work: &str, call: &Call) -> Result<()> {
    let risk = call.risk.as_ref().ok_or("ORIGINAL_POSITION_REQUIRED")?;
    retired_predecessor(db, c, work, &risk.predecessor)?;
    let (qualification, revision, _) = current_service(db, c, &risk.profile)?;
    ensure(qualification == risk.qualification && revision == risk.qualification_revision, "QUALIFICATION_REQUIRED")?;
    body(db, c, work, &call.manifest)?;
    Ok(())
}

pub(crate) fn risk_completion(db: &Connection, c: &C, work: &str, dispatch: &str, evidence: &str) -> Result<bool> {
    let Some(call) = original_risk(db, c, work, dispatch)? else { return Ok(false); };
    ensure(call.result.as_ref().is_some_and(|result| result["resultDigest"] == evidence),
        "ORIGINAL_MODEL_EVIDENCE_REQUIRED")?;
    Ok(true)
}

pub(crate) fn risk_candidate(db: &Connection, c: &C, work: &str, dispatch: &str, candidate: &Value) -> Result<bool> {
    let Some(call) = original_risk(db, c, work, dispatch)? else { return Ok(false); };
    ensure(authority::allowed(db, c)?, "DOMAIN_NOT_SERVING")?;
    risk_basis_current(db, c, work, &call)?;
    ensure(call.result.as_ref().is_some_and(|result| result["result"] == *candidate),
        "ORIGINAL_MODEL_EVIDENCE_MISMATCH")?;
    Ok(true)
}
fn body(db: &Connection, c: &C, w: &str, m: &str) -> Result<Value> {
    let blob:Vec<u8>=db.query_row("SELECT m.body FROM runtime_contexts m JOIN work_items w ON w.tenant_id=m.tenant_id AND w.domain_id=m.domain_id AND w.work_id=m.work_id AND w.contract_revision=m.contract_revision WHERE m.tenant_id=?1 AND m.domain_id=?2 AND m.work_id=?3 AND m.manifest_id=?4",params![c.tenant,c.domain,w,m],|row|row.get(0)).map_err(sql)?;
    let manifest: Value = serde_json::from_slice(&blob).map_err(|e| e.to_string())?;
    crate::context_s3::require_current(db, c, w, &manifest)?;
    ensure(
        text(&manifest, "expiry")? > c.now.as_str(),
        "CONTEXT_EXPIRED",
    )?;
    for entry in manifest["entries"].as_array().ok_or("INVALID_CONTRACT")? {
        crate::runtime_state::available(db, c, w, &entry["artifactRef"], text(entry, "purpose")?)?;
    }
    Ok(manifest)
}

fn execute_risk(db: &Connection, c: &C, cmd: &Value, work: &str, commitment: &str,
    contract: &Value, op: Op) -> Result<Value> {
    let state = |call: &Call| json!({"dispatch":call.grant.attempt_id,
        "resultState":if call.result.is_some(){"CONFIRMED"}else{"UNKNOWN"},
        "resultDigest":call.result.as_ref().map(|v| &v["resultDigest"]),
        "billState":if call.bill.is_some(){"FINAL"}else{"PENDING"},"ownerRef":contract["ownerRef"]});
    match op {
        Op::TakeRisk { round, ordinal, dispatch, risk_revision, predecessor_ref, profile_ref, manifest_ref } => {
            ensure(contract["ownerRef"] == r(c, &c.principal) && c.permissions.contains("engine.dev.bind"), "DENIED")?;
            authority::write_work(db, c, work, "risk.s1")?;
            let predecessor = text(&predecessor_ref, "objectId")?;
            let profile = text(&profile_ref, "objectId")?;
            let manifest_id = text(&manifest_ref, "objectId")?;
            ensure(predecessor_ref == r(c, predecessor) && profile_ref == r(c, profile) && manifest_ref == r(c, manifest_id), "NOT_VISIBLE")?;
            if let Some(call) = original_risk(db, c, work, &dispatch)? {
                let original = call.risk.as_ref().ok_or("ORIGINAL_POSITION_REQUIRED")?;
                ensure(original.round == round && original.ordinal == ordinal && original.predecessor == predecessor
                    && original.profile == profile && call.manifest == manifest_id, "ORIGINAL_POSITION_CONFLICT")?;
                return Ok(json!({"dispatch":dispatch,"duplicate":true,"sendAllowed":false,"ownerRef":contract["ownerRef"]}));
            }
            let (step, step_end) = crate::risk_s1::service_step(db, c, work, &round, &ordinal, &dispatch,
                Some(crate::protocol::quantity(&risk_revision)?))?;
            let prior: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM risk_native_steps WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND dispatch_id=?4)",
                params![c.tenant,c.domain,work,dispatch], |row| row.get(0),
            ).map_err(sql)?;
            ensure(!prior, "RECONCILIATION_REQUIRED")?;
            retired_predecessor(db, c, work, predecessor)?;
            let (qualification, qualification_revision, qualification_end) = current_service(db, c, profile)?;
            ensure(commitment == "ACCEPTED" && authority::allowed(db, c)?
                && crate::runtime_state::hosted_binding::enabled(db, c, work)?
                && crate::context_s3::cleanup(db, c, work)?
                && contract["toolScope"]["allowedRefs"].as_array().is_some_and(|refs| refs.contains(&r(c, RISK_OPERATION)))
                && contract["toolScope"]["purposes"].as_array().is_some_and(|purposes| purposes.contains(&json!("risk-review"))),
                "INFERENCE_POLICY_DENIED")?;
            let projection = body(db, c, work, manifest_id)?;
            let context_digest = digest(&projection)?;
            let epoch = crate::context_s3::epoch(db, c, work)?.to_string();
            let end = authority::business_deadline(db, c, work)?.min(step_end).min(qualification_end)
                .min(c.send_not_after.clone()).min(text(&projection, "expiry")?.to_owned());
            ensure(end > c.now && c.sender_fence == crate::requalification::sender_fence(db, c)?, "DENIED")?;
            let mapping = json!({"providerRequestId":dispatch,"slot":"RiskModel","modelPolicy":"fixed-inference/1",
                "contextDigest":context_digest,"maximum":"2","inventoryEvent":step.event,
                "inventoryVersion":step.inventory_version.to_string(),"quantity":step.quantity.to_string(),
                "executionGuard":{"work":work,"epoch":epoch,"dependencyDigest":context_digest}});
            let grant = SendGrant { tenant:c.tenant.clone(),domain:c.domain.clone(),attempt_id:dispatch.clone(),subject_id:dispatch.clone(),
                purpose:"EXECUTE".into(),sender_fence:c.sender_fence,mapped_request_digest:digest(&mapping)?,not_after:end };
            let call = Call { grant, mapping, manifest:manifest_id.to_owned(), original_client:c.logical_client.clone(),
                original_request:text(cmd,"requestId")?.to_owned(),
                fingerprint:text(&crate::protocol::command_fingerprint(cmd)?,"hex")?.to_owned(), result:None, bill:None,
                risk:Some(RiskService {round,ordinal,predecessor:predecessor.to_owned(),profile:profile.to_owned(),
                    qualification,qualification_revision,inventory_event:step.event,inventory_version:step.inventory_version}) };
            let stored = serde_json::to_value(&call).map_err(|_| "INVALID_CONTRACT")?;
            db.execute("INSERT INTO s4_inference_calls VALUES(?1,?2,?3,?4,?4,?5)",
                params![c.tenant,c.domain,work,dispatch,canonical(&stored)?]).map_err(sql)?;
            actions::enqueue(db, c, &dispatch, "EGRESS", &json!({"kind":"S4_INFERENCE","grant":call.grant,"mapping":call.mapping}))?;
            Ok(json!({"dispatch":dispatch,"mapping":call.mapping,"ownerRef":contract["ownerRef"]}))
        }
        Op::ReadRisk { dispatch } => {
            let call = original_risk(db, c, work, &dispatch)?.ok_or("ORIGINAL_POSITION_REQUIRED")?;
            Ok(state(&call))
        }
        Op::ObserveRiskResult { dispatch, evidence } => {
            ensure(c.permissions.contains("inference.result.observe"), "DENIED")?;
            let mut call = original_risk(db, c, work, &dispatch)?.ok_or("ORIGINAL_POSITION_REQUIRED")?;
            let value = c.source_observations.get(&evidence).ok_or("EVIDENCE_REQUIRED")?;
            ensure(value["providerRequestId"] == dispatch && value["provider"] == "s4-fixed-provider"
                && value["contextDigest"] == call.mapping["contextDigest"], "INVALID_ORIGINAL_RESULT")?;
            match value["state"].as_str() {
                Some("NOT_FOUND" | "UNKNOWN") => return Ok(state(&call)),
                Some("CONFIRMED") => {
                    ensure(value["result"].is_object() && value["resultDigest"] == digest(&value["result"])?
                        && value["result"]["inventoryEvent"] == call.mapping["inventoryEvent"]
                        && value["result"]["inventoryVersion"] == call.mapping["inventoryVersion"], "INVALID_ORIGINAL_RESULT")?;
                    ensure(call.result.as_ref().is_none_or(|old| old == value), "DISPUTED")?;
                    call.result = Some(value.clone());
                }
                _ => return Err("INVALID_ORIGINAL_RESULT".into()),
            }
            save_risk(db, c, work, &call)?;
            Ok(state(&call))
        }
        Op::ObserveRiskBill { dispatch, evidence } => {
            ensure(c.permissions.contains("inference.bill.observe"), "DENIED")?;
            let mut call = original_risk(db, c, work, &dispatch)?.ok_or("ORIGINAL_POSITION_REQUIRED")?;
            let value = c.meter_observations.get(&evidence).ok_or("EVIDENCE_REQUIRED")?;
            ensure(value["providerRequestId"] == dispatch && value["account"] == "s4-fixed-provider"
                && value["billId"] == format!("bill:{dispatch}") && value["final"] == true, "INVALID_ORIGINAL_BILL")?;
            let amount = qty(value, "amount")?;
            ensure(amount <= 2, "INVALID_ORIGINAL_BILL")?;
            if let Some(old) = &call.bill {
                ensure(old == value, "DISPUTED")?;
            } else {
                let allocation = object_id("allocation", &[work, "MODEL", "TEST_UNITS"]);
                let (mut held, _) = budget(db, c, &allocation)?;
                held.apply_charge(amount, 2)?;
                save_budget(db, c, &allocation, &held)?;
                call.bill = Some(value.clone());
                save_risk(db, c, work, &call)?;
            }
            Ok(state(&call))
        }
        _ => Err("INVALID_CONTRACT".into()),
    }
}

fn save_risk(db: &Connection, c: &C, work: &str, call: &Call) -> Result<()> {
    let stored = serde_json::to_value(call).map_err(|_| "INVALID_CONTRACT")?;
    db.execute("UPDATE s4_inference_calls SET body=?5 WHERE tenant=?1 AND domain=?2 AND work=?3 AND dispatch=?4",
        params![c.tenant,c.domain,work,call.grant.attempt_id,canonical(&stored)?]).map_err(sql)?;
    Ok(())
}
pub(crate) fn grant(db: &Connection, c: &C, attempt: &str) -> Result<Option<SendGrant>> {
    let Some((w, call)) = by_attempt(db, c, attempt)? else {
        return Ok(None);
    };
    authority::write_work(db, c, &w, "inference.s4")?;
    Ok(Some(call.grant))
}
pub(crate) fn recheck(db: &Connection, c: &C, g: &SendGrant) -> Result<bool> {
    let Some((w, call)) = by_attempt(db, c, &g.attempt_id)? else {
        return Ok(false);
    };
    authority::write_work(db, c, &w, "inference.s4")?;
    ensure(
        serde_json::to_value(g).map_err(|e| e.to_string())?
            == serde_json::to_value(&call.grant).map_err(|e| e.to_string())?
            && g.sender_fence == c.sender_fence
            && g.not_after > c.now,
        "DENIED",
    )?;
    let mode: String = db
        .query_row(
            "SELECT mode FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
            params![c.tenant, c.domain],
            |row| row.get(0),
        )
        .map_err(sql)?;
    ensure(
        mode == "SERVING" && work(db, c, &w)?.0 == "ACCEPTED",
        "DOMAIN_NOT_SERVING",
    )?;
    ensure(crate::context_s3::cleanup(db, c, &w)?, "CONTEXT_FROZEN")?;
    authority::business_deadline(db, c, &w)?;
    body(db, c, &w, &call.manifest)?;
    if let Some(risk) = &call.risk {
        risk_basis_current(db, c, &w, &call)?;
        let (step, _) = crate::risk_s1::service_step(db, c, &w, &risk.round, &risk.ordinal, &g.attempt_id, None)?;
        ensure(step.event == risk.inventory_event && step.inventory_version == risk.inventory_version,
            "DEPENDENCY_STALE")?;
        ensure(g.sender_fence == crate::requalification::sender_fence(db, c)?, "SENDER_FENCED")?;
    }
    Ok(true)
}

pub(crate) fn view(db: &Connection, c: &C, w: &str, slot: &str) -> Result<Value> {
    authority::write_work(db, c, w, "inference.s4")?;
    let slot = match slot {
        "R3-candidate" => Slot::Candidate,
        "R5-domain-check" => Slot::DomainReview,
        _ => return Err("INVALID_CONTRACT".into()),
    };
    let call = load(db, c, w, slot)?.ok_or("ORIGINAL_POSITION_REQUIRED")?;
    body(db, c, w, &call.manifest)?;
    Ok(
        json!({"resultDigest":call.result.as_ref().map(|v|v["resultDigest"].clone()),"dispatch":call.grant.attempt_id}),
    )
}

pub(crate) fn service_head(db: &Connection, c: &C, w: &str, position: &str) -> Result<Value> {
    crate::runtime_state::current(db, c, "inference.s4")?;
    authority::write_work(db, c, w, "inference.s4")?;
    let (commitment, rev, contract) = work(db, c, w)?;
    let call = match contract["purpose"].as_str() {
        Some("service-inference-s4") => load(db, c, w, match position {
            "Candidate" => Slot::Candidate, "DomainReview" => Slot::DomainReview,
            _ => return Err("INVALID_CONTRACT".into()),
        })?,
        Some("risk-review") => original_risk(db,c,w,position)?,
        _ => return Err("DENIED".into()),
    };
    let Some(call) = call else { return Ok(json!({"workRevision":rev.to_string(),"original":null})); };
    let mode: String = db.query_row("SELECT mode FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
        params![c.tenant,c.domain], |row| row.get(0)).map_err(sql)?;
    let current_context = commitment == "ACCEPTED" && crate::context_s3::cleanup(db,c,w)?
        && body(db,c,w,&call.manifest).is_ok();
    let can_dispatch = c.permissions.contains("egress.dispatch") && mode == "SERVING"
        && commitment == "ACCEPTED" && call.result.is_none() && call.grant.not_after > c.now
        && call.grant.sender_fence == c.sender_fence && authority::allowed(db,c)?
        && current_context;
    let result = call.result.as_ref().filter(|_|current_context).and_then(|value|value.get("result"));
    Ok(json!({"workRevision":rev.to_string(),"original":{
        "dispatch":call.grant.attempt_id,"providerRequestId":call.grant.subject_id,
        "contextDigest":call.mapping["contextDigest"],"ownerRef":contract["ownerRef"],
        "resultState":if call.result.is_some(){"CONFIRMED"}else{"UNKNOWN"},
        "billState":if call.bill.is_some(){"FINAL"}else{"PENDING"}},
        "result":result,"delivery":can_dispatch.then(|| json!({"grant":call.grant,"mapping":call.mapping}))}))
}

pub(crate) fn execute(db: &Connection, cmd: &Value, c: &C) -> Result<Value> {
    let w = id(cmd, "targetRef")?;
    authority::write_work(db, c, w, "inference.s4")?;
    let (commitment, rev, contract) = work(db, c, w)?;
    revision(cmd, "work", w, rev)?;
    let op: Op = serde_json::from_value(cmd["payload"].clone()).map_err(|_| "INVALID_CONTRACT")?;
    if contract["purpose"] == "risk-review" {
        return execute_risk(db, c, cmd, w, &commitment, &contract, op);
    }
    ensure(contract["purpose"] == "service-inference-s4", "DENIED")?;
    if let Op::Reserve {
        slot,
        manifest_ref,
        policy,
        depth,
    } = op
    {
        ensure(
            commitment == "ACCEPTED"
                && depth == "1"
                && policy == "fixed-inference/1"
                && authority::allowed(db, c)?,
            "INFERENCE_POLICY_DENIED",
        )?;
        ensure(crate::context_s3::cleanup(db, c, w)?, "CONTEXT_FROZEN")?;
        let mid = text(&manifest_ref, "objectId")?;
        ensure(manifest_ref == r(c, mid), "DENIED")?;
        let manifest = body(db, c, w, mid)?;
        let context_digest = digest(&manifest)?;
        let epoch = crate::context_s3::epoch(db, c, w)?.to_string();
        let position = object_id(
            "inference-position",
            &[&c.tenant, &c.domain, w, slot.key(), "0"],
        );
        let dispatch = object_id("s4-dispatch", &[&position]);
        let legacy:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM attempt_identities WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3)",params![c.tenant,c.domain,dispatch],|row|row.get(0)).map_err(sql)?;
        ensure(!legacy, "ORIGINAL_POSITION_CONFLICT")?;
        let mapping = json!({"providerRequestId":position,"slot":slot.key(),"modelPolicy":policy,"contextDigest":context_digest,
            "maximum":"2","executionGuard":{"work":w,"epoch":epoch,"dependencyDigest":context_digest}});
        if let Some(old) = load(db, c, w, slot)? {
            ensure(old.mapping == mapping, "ORIGINAL_POSITION_CONFLICT")?;
            return Ok(
                json!({"dispatch":old.grant.attempt_id,"mapping":old.mapping,"duplicate":true,"ownerRef":contract["ownerRef"]}),
            );
        }
        let window = crate::host::utc_from_seconds(utc_seconds(&c.now)? + 10);
        let end = authority::business_deadline(db, c, w)?
            .min(window)
            .min(c.send_not_after.clone())
            .min(text(&manifest, "expiry")?.to_owned());
        ensure(
            end > c.now && c.sender_fence == crate::requalification::sender_fence(db, c)?,
            "DENIED",
        )?;
        let allocation = object_id("allocation", &[w, "MODEL", "TEST_UNITS"]);
        let (mut held, _) = budget(db, c, &allocation)?;
        held.reserve(2)?;
        save_budget(db, c, &allocation, &held)?;
        let g = SendGrant {
            tenant: c.tenant.clone(),
            domain: c.domain.clone(),
            attempt_id: dispatch.clone(),
            subject_id: position,
            purpose: "EXECUTE".into(),
            sender_fence: c.sender_fence,
            mapped_request_digest: digest(&mapping)?,
            not_after: end,
        };
        let record = Call {
            grant: g,
            mapping: mapping.clone(),
            manifest: mid.into(),
            original_client: c.logical_client.clone(),
            original_request: text(cmd, "requestId")?.into(),
            fingerprint: text(&crate::protocol::command_fingerprint(cmd)?, "hex")?.into(),
            result: None,
            bill: None,
            risk: None,
        };
        db.execute(
            "INSERT INTO s4_inference_calls VALUES(?1,?2,?3,?4,?5,?6)",
            params![
                c.tenant,
                c.domain,
                w,
                slot.key(),
                dispatch,
                canonical(&serde_json::to_value(&record).map_err(|e| e.to_string())?)?
            ],
        )
        .map_err(sql)?;
        actions::enqueue(
            db,
            c,
            &dispatch,
            "EGRESS",
            &json!({"kind":"S4_INFERENCE","grant":record.grant,"mapping":mapping}),
        )?;
        return Ok(json!({"dispatch":dispatch,"mapping":mapping,"ownerRef":contract["ownerRef"]}));
    }
    let slot = match &op {
        Op::Read { slot } | Op::ObserveBill { slot, .. } | Op::ObserveResult { slot, .. } => *slot,
        _ => return Err("INVALID_CONTRACT".into()),
    };
    let mut record = load(db, c, w, slot)?.ok_or("ORIGINAL_POSITION_REQUIRED")?;
    match op {
        Op::Read { .. } => {}
        Op::ObserveResult { evidence, .. } => {
            ensure(c.permissions.contains("inference.result.observe"), "DENIED")?;
            let v = c
                .source_observations
                .get(&evidence)
                .ok_or("EVIDENCE_REQUIRED")?;
            ensure(
                v["providerRequestId"] == record.grant.subject_id
                    && v["provider"] == "s4-fixed-provider"
                    && v["contextDigest"] == record.mapping["contextDigest"],
                "INVALID_ORIGINAL_RESULT",
            )?;
            match v["state"].as_str() {
                Some("NOT_FOUND" | "UNKNOWN") => {}
                Some("CONFIRMED") if v["resultDigest"].as_str().is_some_and(|x| x.len() == 64) => {
                    if let Some(body) = v.get("result") {
                        ensure(v["resultDigest"] == digest(body)?, "INVALID_ORIGINAL_RESULT")?;
                    }
                    ensure(
                        record.result.as_ref().is_none_or(|old| old == v),
                        "DISPUTED",
                    )?;
                    record.result = Some(v.clone());
                }
                _ => return Err("INVALID_ORIGINAL_RESULT".into()),
            }
        }
        Op::ObserveBill { evidence, .. } => {
            ensure(c.permissions.contains("inference.bill.observe"), "DENIED")?;
            let v = c
                .meter_observations
                .get(&evidence)
                .ok_or("EVIDENCE_REQUIRED")?;
            ensure(
                v["providerRequestId"] == record.grant.subject_id
                    && v["account"] == "s4-fixed-provider"
                    && v["billId"] == format!("bill:{}", record.grant.subject_id)
                    && v["final"] == true,
                "INVALID_ORIGINAL_BILL",
            )?;
            if let Some(old) = &record.bill {
                ensure(old == v, "DISPUTED")?;
            } else {
                let amount = crate::work::qty(v, "amount")?;
                let allocation = object_id("allocation", &[w, "MODEL", "TEST_UNITS"]);
                let (mut held, _) = budget(db, c, &allocation)?;
                held.apply_charge(amount, 2)?;
                save_budget(db, c, &allocation, &held)?;
                record.bill = Some(v.clone());
            }
        }
        _ => unreachable!(),
    }
    db.execute("UPDATE s4_inference_calls SET body=?5 WHERE tenant=?1 AND domain=?2 AND work=?3 AND slot=?4",params![c.tenant,c.domain,w,slot.key(),canonical(&serde_json::to_value(&record).map_err(|e|e.to_string())?)?]).map_err(sql)?;
    Ok(
        json!({"dispatch":record.grant.attempt_id,"resultState":if record.result.is_some(){"CONFIRMED"}else{"UNKNOWN"},
        "billState":if record.bill.is_some(){"FINAL"}else{"PENDING"},"ownerRef":contract["ownerRef"]}),
    )
}
