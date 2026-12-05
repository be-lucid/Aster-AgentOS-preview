//! Single-domain risk-review/1 development profile, executed by the B writer.
use crate::{
    VerifiedContext, actions, authority,
    host::utc_from_seconds,
    protocol::{canonical, hash_bytes, object_id, utc_seconds},
    work::{budget, id, qty, r, revision, save_budget, sql, text, work},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

type Result<T> = std::result::Result<T, String>;
// The legacy purpose slot accepts an identifier. Profile version is the extension.
pub(crate) const PURPOSE: &str = "risk-review";
pub(crate) const OWNER: &str = "risk-owner";
const COORDINATOR: &str = "risk-coordinator";
const RUNNER: &str = "risk-runner";
const REVIEWER: &str = "risk-reviewer";
const ACCEPTOR: &str = "risk-acceptor";
const SOURCE: &str = "inventory-source";
const SQL: &str = include_str!("../contracts/risk-s1.sql");

#[derive(Deserialize)]
#[serde(
    tag = "operation",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Operation {
    Enroll,
    Inventory {
        event: String,
        version: String,
        quantity: String,
    },
    Take,
    Inspect {
        epoch: String,
    },
    Begin {
        epoch: String,
        round: String,
    },
    Dispatch {
        epoch: String,
        round: String,
        ordinal: String,
        lane: Lane,
        reserved: bool,
    },
    Complete {
        round: String,
        ordinal: String,
        dispatch: String,
        evidence: String,
    },
    Candidate {
        epoch: String,
        round: String,
        report: Report,
    },
    Patch {
        epoch: String,
        round: String,
    },
    Settle {
        epoch: String,
        round: String,
    },
    Wait {
        epoch: String,
        min_version: String,
    },
    Scan,
    WithdrawOutcome { report_digest:String },
    Verify {
        report_digest: String,
        verdict: Verdict,
        evidence: String,
        #[serde(default)]
        resolves_missing_evidence: Option<String>,
    },
    OpenDelivery,
    Claim {
        question: String,
    },
    Decide {
        question: String,
        decision: Decision,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Lane {
    Inventory,
    Model,
    Review,
}

impl Lane {
    fn index(self) -> usize {
        match self {
            Self::Inventory => 0,
            Self::Model => 1,
            Self::Review => 2,
        }
    }
    fn executor(self) -> &'static str {
        match self {
            Self::Inventory => SOURCE,
            Self::Model => RUNNER,
            Self::Review => REVIEWER,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Verdict {
    Pass,
    Fail,
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Decision {
    Accept,
    Reject,
    Dispute,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Report {
    supplier: String,
    sku: String,
    demand: String,
    inventory_version: String,
    inventory_event: String,
    shortfall: String,
    supplier_statement: String,
    uncertainty: String,
    next_owner: String,
}

pub(crate) fn validate_original_model_report(content: &str) -> Result<()> {
    let invalid = |_| "ORIGINAL_MODEL_EVIDENCE_MISMATCH".to_string();
    let value = crate::parse_strict(content.as_bytes()).map_err(invalid)?;
    let report: Report = serde_json::from_value(value).map_err(|_| "ORIGINAL_MODEL_EVIDENCE_MISMATCH")?;
    for v in [&report.inventory_version, &report.demand, &report.shortfall] {
        crate::protocol::quantity(v).map_err(invalid)?;
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct Observation {
    version: i64,
    quantity: i64,
    until: u64,
}

#[derive(Serialize, Deserialize)]
struct Step {
    dispatch: String,
    original_client: String,
    request: String,
    fingerprint: String,
    lane: Lane,
    executor: String,
    evidence: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Round {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    opened_epoch: Option<i64>,
    until: u64,
    steps: BTreeMap<String, Step>,
    report: Option<Report>,
    patched: bool,
    settled: bool,
    progress: Option<i64>,
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
struct Wait {
    min_version: i64,
    until: u64,
    state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resume_round: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Review {
    verdict: Verdict,
    evidence: String,
    until: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    superseded_by: Option<String>,
}

fn missing_inventory_evidence(report_digest: &str) -> Result<String> {
    Ok(hash_bytes(&canonical(&json!([null, report_digest, Verdict::Unknown]))?))
}

#[derive(Serialize, Deserialize)]
struct Question {
    id: String,
    digest: String,
    until: u64,
    claimed: bool,
    decision: Option<Decision>,
}

#[derive(Default, Serialize, Deserialize)]
struct Risk {
    version: i64,
    contract_digest: String,
    execute_until: u64,
    facts: BTreeMap<String, Observation>,
    head: Option<String>,
    conflict: bool,
    epoch: i64,
    holder: String,
    lease_until: u64,
    inspected_epoch: i64,
    rounds: BTreeMap<String, Round>,
    active: Option<String>,
    no_progress: u8,
    progress: BTreeSet<i64>,
    invalid_progress: BTreeSet<i64>,
    settled: Vec<String>,
    general_units: u8,
    reserved_used: [bool; 3],
    calls: [u8; 3],
    wait: Option<Wait>,
    feedback: Vec<Value>,
    stop: Option<String>,
    report: Option<Report>,
    report_digest: Option<String>,
    reviews: BTreeMap<String, Vec<Review>>,
    question: Option<Question>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    correction_review: Option<String>,
}

fn ensure(ok: bool, reason: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(reason.into()) }
}

fn atom(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_:./".contains(&b))
}

fn exact(value: &Value, keys: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|o| o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k)))
}

fn reference(v: &Value) -> bool {
    exact(v, &["tenantId", "authorityDomain", "objectId"])
        && ["tenantId", "authorityDomain", "objectId"]
            .into_iter()
            .all(|k| v[k].as_str().is_some_and(atom))
}

fn operation(cmd: &Value) -> Result<Operation> {
    let mut payload = cmd["payload"].clone();
    if cmd["extensionId"] == crate::skill_trial::EXTENSION {
        ensure(payload["operation"] == "Dispatch" && payload["lane"] == "Inventory",
            "INVALID_CONTRACT:skill dispatch")?;
        let fields = payload.as_object_mut().ok_or("INVALID_CONTRACT:skill dispatch")?;
        for key in ["skillAdoptionRef","skillOutputRef","readCandidateRef"] {
            ensure(fields.remove(key).is_some_and(|value| reference(&value)), "INVALID_CONTRACT:skill dispatch")?;
        }
    }
    serde_json::from_value(payload).map_err(|_| "INVALID_CONTRACT:risk operation".into())
}

pub(crate) fn validate(cmd: &Value) -> Result<()> {
    let extension = if cmd["extensionId"] == crate::skill_trial::EXTENSION {
        crate::skill_trial::EXTENSION
    } else { "risk-s1-1" };
    validate_frame(cmd, extension, "RiskReview", "risk")?;
    operation(cmd).map(|_| ())
}

pub(crate) fn validate_frame(cmd: &Value, extension: &str, kind: &str, slot: &str) -> Result<()> {
    ensure(
        exact(
            cmd,
            &[
                "protocolVersion",
                "schemaVersion",
                "extensionId",
                "requestId",
                "targetRef",
                "expectedVersions",
                "payloadType",
                "payload",
                "deadline",
                "payloadDigest",
            ],
        ) && cmd["protocolVersion"] == "agentos/1"
            && cmd["schemaVersion"] == "1"
            && cmd["extensionId"] == extension && cmd["payloadType"] == kind
            && reference(&cmd["targetRef"])
            && atom(text(cmd, "requestId")?),
        "INVALID_CONTRACT:risk envelope",
    )?;
    let deadline = text(cmd, "deadline")?;
    ensure(
        utc_from_seconds(utc_seconds(deadline)?) == deadline,
        "INVALID_CONTRACT:deadline",
    )?;
    let versions = &cmd["expectedVersions"];
    ensure(
        exact(versions, &["domain", slot])
            && ["domain", slot].into_iter().all(|k| {
                let v = &versions[k];
                exact(v, &["ref", "revision"]) && reference(&v["ref"]) && qty(v, "revision").is_ok()
            }),
        "INVALID_CONTRACT:versions",
    )?;
    Ok(())
}

pub(crate) fn validate_result(result: &Value) -> Result<()> {
    ensure(
        matches!(result["status"].as_str(), Some("COMMITTED" | "REJECTED"))
            && result["requestId"].as_str().is_some(),
        "INTERNAL_RESULT_CONTRACT:risk",
    )
}

pub(crate) fn original_disposition(cmd: &Value, mode: &str) -> bool {
    let payload = &cmd["payload"];
    if payload["operation"] == "Verify" {
        // Verify itself must match the original, still-valid missing-evidence review.
        return mode == "RECOVERY_ONLY" && payload["resolvesMissingEvidence"].is_string();
    }
    matches!(
        cmd["payload"]["operation"].as_str(),
        Some("Inspect" | "Complete" | "Claim" | "Decide" | "Scan" | "WithdrawOutcome")
    )
}

pub(crate) fn install(db: &Connection) -> Result<()> {
    db.execute_batch(SQL).map_err(sql)
}

fn risk_work(db: &Connection, c: &VerifiedContext, w: &str) -> Result<bool> {
    let body: Option<Vec<u8>> = db.query_row("SELECT wc.body FROM work_items wi JOIN work_contracts wc ON wc.tenant_id=wi.tenant_id AND wc.domain_id=wi.domain_id AND wc.work_id=wi.work_id AND wc.revision=wi.contract_revision WHERE wi.tenant_id=?1 AND wi.domain_id=?2 AND wi.work_id=?3",
        params![c.tenant, c.domain, w], |row| row.get(0)).optional().map_err(sql)?;
    let Some(body) = body else {
        return Ok(false);
    };
    let contract: Value =
        serde_json::from_slice(&body).map_err(|e| format!("STORAGE_ERROR:{e}"))?;
    Ok(contract["purpose"] == PURPOSE)
}

pub(crate) fn is_adapter_work(db: &Connection, c: &VerifiedContext, w: &str) -> Result<bool> {
    risk_work(db,c,w)
}

fn load(db: &Connection, c: &VerifiedContext, w: &str) -> Result<Option<Risk>> {
    let body: Option<Vec<u8>> = db
        .query_row(
            "SELECT body FROM risk_s1_work WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",
            params![c.tenant, c.domain, w],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?;
    body.map(|b| serde_json::from_slice(&b).map_err(|e| format!("STORAGE_ERROR:{e}")))
        .transpose()
}

pub(crate) fn wait_scan_head(db: &Connection, c: &VerifiedContext, w: &str) -> Result<Value> {
    let risk = coordinator_state(db, c, w)?;
    let now = utc_seconds(&c.now)?;
    let wait = risk.wait.as_ref();
    let needs_scan = wait_transition(&risk, now).is_some();
    Ok(json!({"riskRevision":risk.version.to_string(),
              "state":wait.map(|wait| &wait.state),"needsScan":needs_scan}))
}

fn coordinator_state(db: &Connection, c: &VerifiedContext, w: &str) -> Result<Risk> {
    crate::runtime_state::current(db, c, "risk.s1")?;
    actor(c, COORDINATOR)?;
    ensure(risk_work(db, c, w)?, "DENIED")?;
    authority::write_work(db, c, w, "risk.s1")?;
    load(db, c, w)?.ok_or_else(|| "RISK_S1_CONTRACT_REQUIRED".into())
}

pub(crate) fn review_head(db: &Connection, c: &VerifiedContext, w: &str) -> Result<Value> {
    crate::runtime_state::current(db, c, "risk.verify")?;
    actor(c, REVIEWER)?;
    ensure(risk_work(db, c, w)?, "DENIED")?;
    authority::write_work(db, c, w, "risk.s1")?;
    let (commitment, _, contract) = work(db, c, w)?;
    let risk = load(db, c, w)?.ok_or("RISK_S1_CONTRACT_REQUIRED")?;
    let now = utc_seconds(&c.now)?;
    let report = risk.report.as_ref().filter(|report| {
        commitment == "ACCEPTED" && now < risk.execute_until
            && risk.question.as_ref().is_none_or(|question| question.decision.is_none())
            && risk.current(now).is_ok_and(|(head, _)| head == report.inventory_event)
    });
    let report_digest = report.and(risk.report_digest.as_deref());
    let reviews = report_digest.and_then(|digest| risk.reviews.get(digest));
    let verification = reviews.and_then(|reviews| reviews.iter().rev()
        .find(|review| review.superseded_by.is_none() && now < review.until));
    let verification_wait = if let (Some(digest), Some(reviews)) = (report_digest, reviews) {
        let expected = missing_inventory_evidence(digest)?;
        reviews.iter().find(|review| review.verdict == Verdict::Unknown && review.evidence == expected
            && review.superseded_by.is_none() && now < review.until).map(|review| json!({
            "state":"WAITING", "evidence":review.evidence, "ownerRef":r(c,REVIEWER),
            "validUntil":utc_from_seconds(review.until.min(risk.execute_until)),
            "reportDigest":digest, "criteriaVersion":"0"
        }))
    } else { None };
    let progress = risk.active.as_ref().and_then(|id| {
        let round = &risk.rounds[id];
        let value = round.report.as_ref()?;
        (commitment == "ACCEPTED" && risk.stop.is_none() && now < risk.execute_until
            && now < round.until && now < risk.lease_until && round.patched
            && risk.current(now).is_ok_and(|(head, _)| head == value.inventory_event))
            .then(|| json!({"round":id,"epoch":risk.epoch.to_string(),"report":value}))
    });
    ensure(risk.contract_digest == hash_bytes(&canonical(&contract)?), "DEPENDENCY_STALE")?;
    Ok(json!({"riskRevision":risk.version.to_string(),"report":report,"reportDigest":report_digest,
        "verification":verification.map(|review| json!({"verdict":review.verdict,"evidence":review.evidence})),
        "ownerRef":contract["ownerRef"],"progressReview":progress,"verificationWait":verification_wait}))
}

pub(crate) fn service_head(db: &Connection, c: &VerifiedContext, w: &str) -> Result<Value> {
    let risk = coordinator_state(db, c, w)?;
    let now = utc_seconds(&c.now)?;
    let (commitment, _, contract) = work(db, c, w)?;
    ensure(risk.contract_digest == hash_bytes(&canonical(&contract)?), "DEPENDENCY_STALE")?;
    let live = commitment == "ACCEPTED" && risk.stop.is_none() && risk.question.is_none();
    let active = risk.active.as_deref().map(|round| (round, &risk.rounds[round]));
    let pending = active.and_then(|(_, round)| round.steps.values().find(|s| s.evidence.is_none()));
    let needs_scan = live && (wait_transition(&risk, now).is_some()
        || active.is_some_and(|(_, round)| now >= round.until)
        || now >= risk.execute_until && risk.report.is_none());
    let advance = if !live || needs_scan || now >= risk.execute_until || pending.is_some() {
        None
    } else if let Some((id, round)) = active {
        if round.patched {
            None
        } else if round.report.is_some() {
            Some(json!({"operation":"Patch","round":id}))
        } else {
            let next_lane = round.steps.values().map(|step| step.lane.index() + 1).max().unwrap_or(0);
            let lane = [Lane::Inventory, Lane::Model, Lane::Review].get(next_lane);
            lane.filter(|_| risk.current(now).is_ok()).map(|lane| json!({
                "operation":"Dispatch","round":id,"ordinal":round.steps.len().to_string(),
                "lane":lane,"reserved":*lane != Lane::Model && !risk.reserved_used[lane.index()]
            }))
        }
    } else if let Some(wait) = risk.wait.as_ref().filter(|wait| wait.state == "READY" && now < wait.until
        && (wait.resume_round.is_some() || risk.report.is_none())) {
        risk.current(now).ok().filter(|(_, fact)| fact.version >= wait.min_version).map(|_| {
            let id = wait.resume_round.clone().unwrap_or_else(|| object_id(
                "r3-recovery", &[w, &wait.until.to_string(), &wait.min_version.to_string()]));
            json!({"operation":"Begin","round":id})
        })
    } else if risk.wait.as_ref().is_none_or(|wait| wait.state == "CONSUMED")
        && risk.feedback.iter().any(|feedback| feedback.get("followUp").is_none()) {
        // R's reference contract requires a fresh inventory basis at revision 2 or later.
        Some(json!({"operation":"Wait","minVersion":"2"}))
    } else {
        None
    };
    let pending_step = active.and_then(|(id, round)| {
        round.steps.iter().find(|(_, step)| step.evidence.is_none()).map(|(ordinal, step)| {
            json!({"round":id,"ordinal":ordinal,"dispatch":step.dispatch,"lane":step.lane})
        })
    });
    let inventory_basis = risk.current(now).ok().map(|(event, fact)| {
        json!({"event":event,"version":fact.version.to_string(),"quantity":fact.quantity.to_string()})
    });
    Ok(json!({"riskRevision":risk.version.to_string(),"wait":risk.wait,"needsScan":needs_scan,
        "leaseEpoch":risk.epoch.to_string(),"ownLease":now<risk.lease_until && c.logical_client==risk.holder,
        "canTake":live && now>=risk.lease_until && now<risk.execute_until,
        "inspected":risk.inspected_epoch==risk.epoch,"advance":advance,
        "activeRound":risk.active,
        "pendingDispatch":pending.map(|step| &step.dispatch),
        "pendingStep":pending_step,"inventoryBasis":inventory_basis}))
}

fn wait_transition(risk: &Risk, now: u64) -> Option<&'static str> {
    let wait = risk.wait.as_ref().filter(|wait| wait.state == "WAITING"
        || wait.state == "READY" && risk.active.is_none()
            && (wait.resume_round.is_some() || risk.report.is_none()))?;
    if now >= wait.until {
        Some("EXPIRED")
    } else if wait.state == "WAITING" && risk
        .current(now)
        .is_ok_and(|(_, fact)| fact.version >= wait.min_version)
    {
        Some("READY")
    } else {
        None
    }
}

pub(crate) fn accepted(db: &Connection, c: &VerifiedContext, w: &str) -> Result<Option<bool>> {
    if !risk_work(db, c, w)? {
        return Ok(None);
    }
    Ok(Some(acceptance_ref(db, c, w)?.is_some()))
}

pub(crate) struct AdapterStep {
    pub(crate) dispatch: String,
    pub(crate) goal_revision: i64,
    pub(crate) event: String,
    pub(crate) inventory_version: i64,
    pub(crate) quantity: i64,
}

pub(crate) fn adapter_step(db: &Connection, c: &VerifiedContext, work_id: &str, round: &str,
    ordinal: &str, kind: &str, fresh: bool) -> Result<AdapterStep> {
    let risk = load(db,c,work_id)?.ok_or("RISK_S1_CONTRACT_REQUIRED")?;
    let value = risk.rounds.get(round).ok_or("NOT_VISIBLE")?;
    let lane=match kind { "READ"=>Lane::Inventory, "MODEL"=>Lane::Model, _=>return Err("INVALID_CONTRACT".into()) };
    let step = value.steps.get(ordinal).filter(|s| s.lane==lane).ok_or("NOT_VISIBLE")?;
    let goal_revision = value.opened_epoch.ok_or("RECONCILIATION_REQUIRED")?;
    let (event, fact) = if fresh {
        let now = utc_seconds(&c.now)?;
        let (commitment,_,contract) = work(db,c,work_id)?;
        ensure(risk.contract_digest==hash_bytes(&canonical(&contract)?),"DEPENDENCY_STALE")?;
        risk.execution(now,&commitment)?;
        risk.active_round(round,now)?;
        ensure(step.evidence.is_none() && now<risk.lease_until && risk.inspected_epoch==risk.epoch
            && c.active_principals.contains(COORDINATOR) && c.active_principals.contains(SOURCE),"RISK_STALE_COORDINATOR")?;
        risk.current(now)?
    } else {
        let head = risk.head.as_deref().ok_or("NOT_VISIBLE")?;
        (head,risk.facts.get(head).ok_or("NOT_VISIBLE")?)
    };
    Ok(AdapterStep { dispatch:step.dispatch.clone(), goal_revision, event:event.to_owned(), inventory_version:fact.version, quantity:fact.quantity })
}

pub(crate) fn skill_basis(db:&Connection,c:&VerifiedContext,w:&str,round:&str,ordinal:&str) -> Result<Value> {
    authority::write_work(db,c,w,"risk.s1")?;
    let risk = load(db,c,w)?.ok_or("RISK_S1_CONTRACT_REQUIRED")?;
    let now = utc_seconds(&c.now)?;
    let (commitment,_,contract) = work(db,c,w)?;
    ensure(risk.contract_digest==hash_bytes(&canonical(&contract)?),"DEPENDENCY_STALE")?;
    risk.execution(now,&commitment)?;
    risk.holder(c,&risk.epoch.to_string(),now)?;
    ensure(risk.inspected_epoch==risk.epoch,"RISK_INSPECT_ORIGINAL_FIRST")?;
    let active = risk.active_round(round,now)?;
    ensure(ordinal=="0" && active.steps.is_empty() && !risk.outstanding() && active.report.is_none(),
        "RISK_ORIGINAL_STEP_PENDING")?;
    let (event,fact) = risk.current(now)?;
    let allocation = object_id("allocation",&[w,"MODEL","TEST_UNITS"]);
    let (funds, revision) = budget(db,c,&allocation)?;
    Ok(json!({"round":round,"ordinal":ordinal,"gapRef":r(c,&object_id("risk-gap",&[w,round])),
        "criteriaRevision":"0","riskRevision":risk.version.to_string(),"allocationRevision":revision.to_string(),
        "budgetAvailable":funds.available().to_string(),"fact":[event,fact.version.to_string(),fact.quantity.to_string()],
        "validUntil":utc_from_seconds(active.until.min(fact.until))}))
}

pub(crate) fn service_step(db: &Connection, c: &VerifiedContext, work_id: &str,
    round: &str, ordinal: &str, dispatch: &str, expected: Option<i64>) -> Result<(AdapterStep, String)> {
    let step = adapter_step(db, c, work_id, round, ordinal, "MODEL", true)?;
    let risk = load(db, c, work_id)?.ok_or("RISK_S1_CONTRACT_REQUIRED")?;
    ensure(step.dispatch == dispatch, "NOT_VISIBLE")?;
    if let Some(expected) = expected {
        ensure(risk.version == expected, "VERSION_CONFLICT")?;
    }
    let deadline = risk.rounds[round].until.min(risk.lease_until).min(risk.facts[&step.event].until);
    Ok((step, utc_from_seconds(deadline)))
}

pub(crate) fn adapter_basis(db: &Connection,c: &VerifiedContext,w: &str) -> Result<Option<Value>> {
    let Some(risk) = load(db,c,w)? else { return Ok(None); };
    Ok(Some(json!({"activeRound":risk.active,"head":risk.head,"wait":risk.wait,
        "feedback":risk.feedback,"rounds":risk.rounds})))
}

pub(crate) fn acceptance_ref(
    db: &Connection,
    c: &VerifiedContext,
    w: &str,
) -> Result<Option<String>> {
    Ok(load(db, c, w)?
        .and_then(|risk| risk.question)
        .filter(|q| q.decision == Some(Decision::Accept))
        .map(|q| q.id))
}

pub(crate) fn guard_legacy(db: &Connection, cmd: &Value, c: &VerifiedContext) -> Result<()> {
    let p = &cmd["payload"];
    let kind = text(cmd, "payloadType")?;
    let allocation_work: String;
    let w = match kind {
        "AcceptPlanPatch" | "RecordAcceptance" | "BindRun" | "CloseWork" => id(p, "workRef")?,
        "AllocateChild" => id(p, "parentRef")?,
        "ReserveAction" => id(&p["spec"], "originWorkRef")?,
        "ReturnAllocation" => {
            let Some(owner) = db.query_row("SELECT work_id FROM allocations WHERE tenant_id=?1 AND domain_id=?2 AND allocation_id=?3",
                params![c.tenant,c.domain,id(p,"allocationRef")?],|row| row.get::<_,String>(0)).optional().map_err(sql)? else { return Ok(()); };
            allocation_work = owner;
            &allocation_work
        }
        _ => return Ok(()),
    };
    if !risk_work(db, c, w)? {
        return Ok(());
    }
    authority::write_work(db, c, w, crate::work::permission(kind).ok_or("DENIED")?)?;
    if kind == "CloseWork" {
        if p["phase"] == "FINALIZE" {
            let settled = match load(db, c, w)? {
                Some(risk) => !risk.outstanding(),
                None => {
                    let basis = p["basisRefs"].as_array().ok_or("INVALID_CONTRACT")?;
                    crate::skill_trial::standing_wait::close_basis(db,c,w,basis)?
                }
            };
            ensure(
                settled && !crate::inference_s4::risk_has_pending_charge(db, c, w)?,
                "RISK_ORIGINAL_STEP_PENDING",
            )?;
        }
        return Ok(());
    }
    if kind == "ReturnAllocation" && work(db, c, w)?.0 == "CLOSED" {
        return Ok(());
    }
    Err("RISK_S1_CONTRACT_REQUIRED".into())
}

impl Risk {
    fn outstanding(&self) -> bool {
        self.rounds
            .values()
            .flat_map(|r| r.steps.values())
            .any(|s| s.evidence.is_none())
    }

    fn current(&self, now: u64) -> Result<(&str, &Observation)> {
        ensure(!self.conflict, "DEPENDENCY_STALE")?;
        let head = self.head.as_deref().ok_or("EVIDENCE_REQUIRED")?;
        let fact = &self.facts[head];
        ensure(now < fact.until, "DEPENDENCY_STALE")?;
        Ok((head, fact))
    }

    fn execution(&self, now: u64, commitment: &str) -> Result<()> {
        ensure(commitment == "ACCEPTED", "DENIED")?;
        ensure(now < self.execute_until, "EXECUTION_EXPIRED")?;
        let review = self.question.as_ref().is_some_and(|q| q.decision == Some(Decision::Accept))
            && self.correction_review.as_ref().is_some_and(|event| self.head.as_ref() == Some(event))
            && self.current(now).is_ok();
        ensure(self.stop.is_none() && (self.question.is_none() || review), "RISK_ROUND_STOPPED")
    }

    fn holder(&self, c: &VerifiedContext, epoch: &str, now: u64) -> Result<()> {
        ensure(
            c.principal == COORDINATOR
                && c.active_principals.contains(COORDINATOR)
                && c.logical_client == self.holder
                && crate::protocol::quantity(epoch)? == self.epoch
                && now < self.lease_until,
            "RISK_STALE_COORDINATOR",
        )
    }

    fn active_round(&self, round: &str, now: u64) -> Result<&Round> {
        ensure(self.active.as_deref() == Some(round), "VERSION_CONFLICT")?;
        let state = &self.rounds[round];
        ensure(now < state.until, "RISK_ROUND_EXPIRED")?;
        Ok(state)
    }

    fn resolve_round(&mut self, round: &str, progress: Option<i64>) {
        let current = self.rounds.get_mut(round).expect("active round");
        current.settled = true;
        current.progress = progress;
        self.settled.push(round.into());
        self.active = None;
        self.recompute_progress();
    }

    fn recompute_progress(&mut self) {
        self.no_progress = self
            .settled
            .iter()
            .rev()
            .take_while(|round| {
                self.rounds[*round]
                    .progress
                    .is_none_or(|v| self.invalid_progress.contains(&v))
            })
            .count() as u8;
        if self.no_progress >= 2 || self.settled.len() >= 4 {
            self.stop = Some(
                if self.no_progress >= 2 {
                    "NO_PROGRESS"
                } else {
                    "ROUND_LIMIT"
                }
                .into(),
            );
        }
    }

    fn reject_stale(&mut self, c: &VerifiedContext, w: &str, round: &str) -> Value {
        self.resolve_round(round, None);
        let feedback = object_id("risk-feedback", &[w, round]);
        self.feedback
            .push(json!({"ref":feedback,"round":round,"reason":"DEPENDENCY_STALE","owner":OWNER}));
        json!({"rejection":"DEPENDENCY_STALE","feedbackRef":r(c,&feedback)})
    }

    fn follow_feedback(&mut self, kind: &str, reference: &str) {
        for feedback in &mut self.feedback {
            if feedback.get("followUp").is_none() {
                feedback["followUp"] = json!({"kind":kind,"ref":reference});
            }
        }
    }

    fn capacity(&mut self, lane: Lane, reserved: bool) -> Result<()> {
        let n = lane.index();
        let max = [3, 3, 2][n];
        let held = u8::from(lane != Lane::Model && !self.reserved_used[n]);
        ensure(
            self.calls[n] < max
                && if reserved {
                    held == 1
                } else {
                    self.general_units < 12 && self.calls[n] < max - held
                },
            "CAPACITY_UNAVAILABLE",
        )?;
        if reserved {
            self.reserved_used[n] = true;
        } else {
            self.general_units += 2;
        }
        self.calls[n] += 1;
        Ok(())
    }

    fn pass(&self, c: &VerifiedContext, now: u64, digest: &str) -> Result<()> {
        let (head, _) = self.current(now)?;
        ensure(
            self.report_digest.as_deref() == Some(digest)
                && self
                    .report
                    .as_ref()
                    .is_some_and(|r| r.inventory_event == head)
                && c.active_principals.contains(REVIEWER),
            "VERIFICATION_UNSATISFIED",
        )?;
        let valid: Vec<_> = self
            .reviews
            .get(digest)
            .into_iter()
            .flatten()
            .filter(|v| now < v.until && v.superseded_by.is_none())
            .collect();
        ensure(
            !valid.is_empty() && valid.iter().all(|v| v.verdict == Verdict::Pass),
            "VERIFICATION_UNSATISFIED",
        )
    }
}

fn actor(c: &VerifiedContext, name: &str) -> Result<()> {
    ensure(
        c.principal == name && c.active_principals.contains(name),
        "DENIED",
    )
}

fn apply_plan(
    db: &Connection,
    c: &VerifiedContext,
    w: &str,
    work_version: i64,
    event: &str,
) -> Result<Value> {
    let plan: i64 = db.query_row("SELECT coalesce(max(revision),0) FROM plan_state WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",
        params![c.tenant,c.domain,w], |row| row.get(0)).map_err(sql)?;
    let v = |id: &str, n: i64| json!({"ref":r(c,id),"revision":n.to_string()});
    actions::execute(
        db,
        &json!({"payloadType":"AcceptPlanPatch","payload":{"workRef":r(c,w),
        "basePlanRevision":plan.to_string(),"steps":[{"stepId":"review-current-inventory",
            "operationContractRef":r(c,"risk-review-1"),"purpose":PURPOSE}],"dependencies":[],"basisRefs":[r(c,event)]},
        "expectedVersions":{"work":v(w,work_version),"contract":v(&object_id("contract",&[w,"0"]),0),
            "plan":v(&object_id("plan",&[w]),plan)}}),
        c,
    )
}

pub(crate) fn execute(
    db: &Connection,
    cmd: &Value,
    c: &VerifiedContext,
    seq: i64,
) -> Result<Value> {
    let w = id(cmd, "targetRef")?;
    ensure(
        risk_work(db, c, w)? && c.active_principals.contains(&c.principal),
        "DENIED",
    )?;
    let (commitment, work_version, contract) = work(db, c, w)?;
    ensure(id(&contract, "ownerRef")? == OWNER, "DENIED")?;
    authority::write_work(db, c, w, "risk.s1")?;
    let op = operation(cmd)?;
    let now = utc_seconds(&c.now)?;
    let contract_digest = hash_bytes(&canonical(&contract)?);
    let allocation = object_id("allocation", &[w, "MODEL", "TEST_UNITS"]);
    let prior = load(db, c, w)?;
    let mut risk = if matches!(op, Operation::Enroll) {
        actor(c, OWNER)?;
        ensure(
            prior.is_none() && commitment == "ACCEPTED",
            "VERSION_CONFLICT",
        )?;
        let accepted_at = if let Some(value) = crate::standing_admission::accepted_at(db, c, w)? {
            value
        } else {
            db.query_row("SELECT json_extract(CAST(body AS TEXT),'$.admittedAt') FROM facts WHERE tenant_id=?1 AND domain_id=?2 AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='AcceptWork' AND json_extract(CAST(body AS TEXT),'$.command.payload.workId')=?3 AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED' ORDER BY commit_seq LIMIT 1",
                params![c.tenant,c.domain,w],|row| row.get(0)).map_err(sql)?
        };
        let execute_until = utc_seconds(&accepted_at)? + 180;
        ensure(
            utc_seconds(text(&contract, "deadline")?)? == execute_until && now < execute_until,
            "INVALID_CONTRACT:risk window",
        )?;
        ensure(
            budget(db, c, &allocation)?.0.available() == 16,
            "CAPACITY_UNAVAILABLE",
        )?;
        Risk {
            contract_digest: contract_digest.clone(),
            execute_until,
            ..Risk::default()
        }
    } else {
        prior.ok_or("RISK_S1_CONTRACT_REQUIRED")?
    };
    revision(cmd, "risk", w, risk.version)?;
    ensure(risk.contract_digest == contract_digest, "VERSION_CONFLICT")?;
    let result = match op {
        Operation::Enroll => json!({"obligation":"VO-R1","criteriaVersion":"0","owner":OWNER}),
        Operation::Inventory {
            event,
            version,
            quantity,
        } => {
            actor(c, SOURCE)?;
            ensure(atom(&event), "INVALID_CONTRACT:event")?;
            let version = crate::protocol::quantity(&version)?;
            let quantity = crate::protocol::quantity(&quantity)?;
            let standing_until=crate::standing_observation::bind_inventory(db,c,w,&event,version,quantity)?;
            if let Some(fact) = risk.facts.get(&event) {
                ensure(
                    fact.version == version && fact.quantity == quantity,
                    "IDEMPOTENCY_CONFLICT",
                )?;
                return Ok(json!({"riskRevision":risk.version.to_string(),"duplicate":true}));
            }
            ensure(risk.facts.len() < 64, "CAPACITY_UNAVAILABLE")?;
            if risk
                .facts
                .values()
                .any(|v| v.version == version && v.quantity != quantity)
            {
                risk.invalid_progress.insert(version);
                risk.recompute_progress();
            }
            let old = risk.head.as_ref().map(|id| &risk.facts[id]);
            if old.is_some_and(|v| v.version == version && v.quantity != quantity) {
                risk.conflict = true;
            }
            if old.is_none_or(|v| v.version < version) {
                if standing_until.is_some()
                    && risk.question.as_ref().is_some_and(|q| q.decision == Some(Decision::Accept))
                    && let Some(report) = &risk.report
                    && risk.facts.get(&report.inventory_event).is_some_and(|v| risk.invalid_progress.contains(&v.version))
                    && crate::standing_observation::corrects_inventory_basis(db,c,w,&event,&report.inventory_event)?
                {
                    risk.correction_review = Some(event.clone());
                }
                risk.head = Some(event.clone());
                risk.conflict = false;
            }
            risk.facts.insert(
                event,
                Observation {
                    version,
                    quantity,
                    until: standing_until.map_or(now+60,|until|until.min(now+60)),
                },
            );
            json!({"inventoryHead":risk.head,"conflict":risk.conflict})
        }
        Operation::Take => {
            actor(c, COORDINATOR)?;
            risk.execution(now, &commitment)?;
            ensure(now >= risk.lease_until, "RISK_COORDINATOR_HELD")?;
            risk.epoch += 1;
            risk.holder = c.logical_client.clone();
            risk.lease_until = now + 15;
            json!({"epoch":risk.epoch.to_string(),"leaseUntil":utc_from_seconds(risk.lease_until)})
        }
        Operation::Inspect { epoch } => {
            risk.holder(c, &epoch, now)?;
            risk.inspected_epoch = risk.epoch;
            json!({"originalRound":risk.active,"originalSteps":risk.rounds,"feedback":risk.feedback,"owner":OWNER})
        }
        Operation::Begin { epoch, round } => {
            risk.execution(now, &commitment)?;
            risk.holder(c, &epoch, now)?;
            ensure(
                risk.inspected_epoch == risk.epoch,
                "RISK_INSPECT_ORIGINAL_FIRST",
            )?;
            ensure(atom(&round), "INVALID_CONTRACT:round")?;
            if risk.rounds.contains_key(&round) {
                return Ok(
                    json!({"riskRevision":risk.version.to_string(),"duplicate":true,"round":round}),
                );
            }
            ensure(
                risk.active.is_none() && risk.wait.as_ref().is_none_or(|w| matches!(w.state.as_str(), "READY" | "CONSUMED")),
                "RISK_ORIGINAL_STEP_PENDING",
            )?;
            if let Some(wait) = risk.wait.as_ref().filter(|w| w.state == "READY") {
                ensure(now < wait.until && risk.current(now).is_ok_and(|(_, fact)| fact.version >= wait.min_version),
                    "DEPENDENCY_STALE")?;
                risk.wait.as_mut().unwrap().state = "CONSUMED".into();
            }
            risk.rounds.insert(
                round.clone(),
                Round {
                    opened_epoch: super::runtime_state::hosted_binding::enabled(db,c,w)?.then_some(risk.epoch),
                    until: (now + 30).min(risk.execute_until),
                    steps: BTreeMap::new(),
                    report: None,
                    patched: false,
                    settled: false,
                    progress: None,
                },
            );
            risk.active = Some(round.clone());
            super::runtime_state::hosted_binding::bind_bootstrap_round(db,c,w,&round,risk.epoch)?;
            json!({"round":round})
        }
        Operation::Dispatch {
            epoch,
            round,
            ordinal,
            lane,
            reserved,
        } => {
            risk.execution(now, &commitment)?;
            risk.holder(c, &epoch, now)?;
            ensure(
                risk.inspected_epoch == risk.epoch,
                "RISK_INSPECT_ORIGINAL_FIRST",
            )?;
            let active = risk.active_round(&round, now)?;
            let position = crate::protocol::quantity(&ordinal)?;
            ensure(
                !active.steps.contains_key(&ordinal),
                "RISK_ORIGINAL_STEP_PENDING",
            )?;
            ensure(
                position == active.steps.len() as i64
                    && !risk.outstanding()
                    && active.report.is_none(),
                "RISK_ORIGINAL_STEP_PENDING",
            )?;
            crate::skill_trial::standing_wait::require_consumed(db,c,w)?;
            let dispatch = object_id("risk-dispatch", &[w, &round, &ordinal]);
            if lane == Lane::Inventory {
                crate::skill_trial::dispatch(db,c,w,cmd,&round,&ordinal,&dispatch)?;
            } else if lane == Lane::Model {
                crate::skill_trial::model_basis(db,c,w,&round,&ordinal)?;
            }
            risk.capacity(lane, reserved)?;
            let (mut held, _) = budget(db, c, &allocation)?;
            held.reserve(2)?;
            save_budget(db, c, &allocation, &held)?;
            risk.rounds.get_mut(&round).unwrap().steps.insert(
                ordinal,
                Step {
                    dispatch: dispatch.clone(),
                    original_client: c.logical_client.clone(),
                    request: text(cmd, "requestId")?.into(),
                    fingerprint: text(&crate::protocol::command_fingerprint(cmd)?, "hex")?.into(),
                    lane,
                    executor: lane.executor().into(),
                    evidence: None,
                },
            );
            json!({"dispatch":dispatch,"status":"ORIGINAL_PENDING","lane":lane,"units":"2"})
        }
        Operation::Complete {
            round,
            ordinal,
            dispatch,
            evidence,
        } => {
            let step = risk
                .rounds
                .get_mut(&round)
                .and_then(|r| r.steps.get_mut(&ordinal))
                .ok_or("DENIED")?;
            actor(c, &step.executor)?;
            ensure(
                step.dispatch == dispatch && atom(&evidence),
                "INVALID_CONTRACT:step",
            )?;
            if let Some(old) = &step.evidence {
                ensure(*old == evidence, "IDEMPOTENCY_CONFLICT")?;
                return Ok(json!({"riskRevision":risk.version.to_string(),"duplicate":true}));
            }
            let service = step.lane == Lane::Model && crate::inference_s4::risk_completion(db, c, w, &dispatch, &evidence)?;
            if !service && matches!(step.lane,Lane::Inventory|Lane::Model) && crate::runtime_state::hosted_binding::enabled(db,c,w)? {
                crate::runtime_state::native_occurrence::guard_risk_complete(db,c,w,&dispatch,&evidence)?;
            }
            if !service {
                let (mut held, _) = budget(db, c, &allocation)?;
                held.apply_charge(2, 2)?;
                save_budget(db, c, &allocation, &held)?;
            }
            step.evidence = Some(evidence);
            json!({"dispatch":dispatch,"status":"ORIGINAL_RESOLVED"})
        }
        Operation::Candidate {
            epoch,
            round,
            report,
        } => {
            actor(c, RUNNER)?;
            risk.execution(now, &commitment)?;
            ensure(
                crate::protocol::quantity(&epoch)? == risk.epoch
                    && now < risk.lease_until
                    && risk.inspected_epoch == risk.epoch
                    && c.active_principals.contains(COORDINATOR),
                "RISK_STALE_COORDINATOR",
            )?;
            let active = risk.active_round(&round, now)?;
            ensure(
                !risk.outstanding() && active.report.is_none(),
                "RISK_ORIGINAL_STEP_PENDING",
            )?;
            if !risk.current(now).is_ok_and(|(head, observation)| {
                head == report.inventory_event
                    && observation.version.to_string() == report.inventory_version
            }) {
                risk.reject_stale(c, w, &round)
            } else {
                if crate::runtime_state::hosted_binding::enabled(db,c,w)? {
                    let model=active.steps.values().find(|step|step.lane==Lane::Model).ok_or("EVIDENCE_REQUIRED")?;
                    let candidate = serde_json::to_value(&report).map_err(|_| "INVALID_CONTRACT")?;
                    if !crate::inference_s4::risk_candidate(db, c, w, &model.dispatch, &candidate)? {
                        if let Err(error) = crate::runtime_state::native_occurrence::guard_risk_candidate(db, c, w, &model.dispatch, &candidate) {
                            if error == "CONTEXT_REVOKED"
                                && crate::prompt_assets::release::revoked_candidate(db, c, w, &model.dispatch, &candidate)?
                            {
                                let rejected = risk.reject_stale(c, w, &round);
                                return persist(db, c, w, seq, risk, rejected, &cmd["payload"]["operation"]);
                            }
                            return Err(error);
                        }
                    }
                }
                let digest = hash_bytes(&canonical(
                    &serde_json::to_value(&report).map_err(|e| e.to_string())?,
                )?);
                risk.rounds.get_mut(&round).unwrap().report = Some(report);
                json!({"reportDigest":digest})
            }
        }
        Operation::Patch { epoch, round } => {
            risk.execution(now, &commitment)?;
            risk.holder(c, &epoch, now)?;
            ensure(
                risk.inspected_epoch == risk.epoch,
                "RISK_INSPECT_ORIGINAL_FIRST",
            )?;
            let active = risk.active_round(&round, now)?;
            let report = active.report.as_ref().ok_or("EVIDENCE_REQUIRED")?;
            if !risk
                .current(now)
                .is_ok_and(|(head, _)| head == report.inventory_event)
            {
                risk.reject_stale(c, w, &round)
            } else if active.patched {
                return Ok(json!({"riskRevision":risk.version.to_string(),"duplicate":true}));
            } else {
                let head = report.inventory_event.clone();
                let plan = apply_plan(db, c, w, work_version, &head)?;
                risk.rounds.get_mut(&round).unwrap().patched = true;
                risk.follow_feedback("PLAN", &round);
                plan
            }
        }
        Operation::Settle { epoch, round } => {
            actor(c, REVIEWER)?;
            risk.execution(now, &commitment)?;
            ensure(
                crate::protocol::quantity(&epoch)? == risk.epoch
                    && now < risk.lease_until
                    && c.active_principals.contains(COORDINATOR),
                "RISK_STALE_COORDINATOR",
            )?;
            if risk.rounds.get(&round).is_some_and(|r| r.settled) {
                return Ok(json!({"riskRevision":risk.version.to_string(),"duplicate":true}));
            }
            let active = risk.active_round(&round, now)?;
            ensure(active.patched, "EVIDENCE_REQUIRED")?;
            let report = active.report.clone().ok_or("EVIDENCE_REQUIRED")?;
            let Ok((head, fact)) = risk.current(now) else {
                let rejected = risk.reject_stale(c, w, &round);
                return persist(db, c, w, seq, risk, rejected, &cmd["payload"]["operation"]);
            };
            if head != report.inventory_event
                || fact.version.to_string() != report.inventory_version
            {
                let rejected = risk.reject_stale(c, w, &round);
                return persist(db, c, w, seq, risk, rejected, &cmd["payload"]["operation"]);
            }
            let scope = crate::standing_admission::work_scope(db, c, w)?;
            let resource = scope.as_ref().map_or(crate::standing_admission::REFERENCE_RESOURCE,
                |scope| scope.resource.as_str());
            let qualified = resource.split_once('/') == Some((report.supplier.as_str(), report.sku.as_str()))
                && report.demand == "15"
                && report.shortfall == (15 - fact.quantity).max(0).to_string()
                && report.supplier_statement == "S1:20"
                && !report.uncertainty.trim().is_empty()
                && report.next_owner == OWNER;
            let version = fact.version;
            let progress = qualified
                && version >= 2
                && !risk.progress.contains(&version)
                && !risk.invalid_progress.contains(&version);
            if progress {
                risk.progress.insert(version);
                risk.report_digest = Some(hash_bytes(&canonical(
                    &serde_json::to_value(&report).map_err(|e| e.to_string())?,
                )?));
                risk.report = Some(report);
            }
            risk.resolve_round(&round, progress.then_some(version));
            json!({"progress":progress,"reportDigest":risk.report_digest})
        }
        Operation::Wait { epoch, min_version } => {
            risk.execution(now, &commitment)?;
            risk.holder(c, &epoch, now)?;
            ensure(
                risk.inspected_epoch == risk.epoch,
                "RISK_INSPECT_ORIGINAL_FIRST",
            )?;
            ensure(
                risk.active.is_none() && !risk.outstanding()
                    && risk.wait.as_ref().is_none_or(|w| w.state == "CONSUMED"),
                "RISK_ORIGINAL_STEP_PENDING",
            )?;
            let min_version = crate::protocol::quantity(&min_version)?;
            risk.wait = Some(Wait {
                min_version,
                until: (now + 20).min(risk.execute_until),
                state: "WAITING".into(),
                resume_round: Some(object_id("r3-recovery", &[w, &risk.version.to_string()])),
            });
            risk.follow_feedback("WAIT", &min_version.to_string());
            json!({"wait":"WAITING","owner":OWNER})
        }
        Operation::Scan => {
            actor(c, COORDINATOR)?;
            let before = (
                risk.wait.as_ref().map(|w| w.state.clone()),
                risk.stop.clone(),
                risk.active.clone(),
            );
            if let Some(state) = wait_transition(&risk, now) {
                let wait = risk.wait.as_mut().unwrap();
                wait.state = state.into();
                if state == "READY" && wait.resume_round.is_none() {
                    wait.resume_round = Some(object_id("r3-recovery", &[w, &risk.version.to_string()]));
                }
                if state == "EXPIRED" {
                    risk.stop = Some("WAIT_EXPIRED".into());
                }
            }
            if risk
                .active
                .as_ref()
                .is_some_and(|r| now >= risk.rounds[r].until)
            {
                if risk.outstanding() {
                    risk.stop = Some("ORIGINAL_UNRESOLVED".into());
                } else {
                    let round = risk.active.clone().unwrap();
                    risk.resolve_round(&round, None);
                }
            }
            if now >= risk.execute_until && risk.report.is_none() {
                risk.stop = Some("EXECUTION_EXPIRED".into());
            }
            if let Some(reason) = risk.stop.clone() {
                risk.follow_feedback("STOP", &reason);
            }
            let result = json!({"wait":risk.wait,"stop":risk.stop,"owner":OWNER,"outstanding":risk.outstanding()});
            if before
                == (
                    risk.wait.as_ref().map(|w| w.state.clone()),
                    risk.stop.clone(),
                    risk.active.clone(),
                )
            {
                return Ok(
                    json!({"wait":risk.wait,"stop":risk.stop,"owner":OWNER,"outstanding":risk.outstanding(),"riskRevision":risk.version.to_string(),"duplicate":true}),
                );
            }
            result
        }
        Operation::WithdrawOutcome { report_digest } => {
            actor(c,OWNER)?;
            ensure(risk.question.as_ref().is_some_and(|q| q.decision==Some(Decision::Accept) && q.digest==report_digest),"EVIDENCE_REQUIRED")?;
            let changed=db.execute("INSERT OR IGNORE INTO s2_outcome_withdrawals VALUES(?1,?2,?3,?4)",params![c.tenant,c.domain,w,report_digest]).map_err(sql)?;
            if changed==0 {return Ok(json!({"riskRevision":risk.version.to_string(),"duplicate":true}));}
            json!({"reportDigest":report_digest,"outcome":"WITHDRAWN"})
        }
        Operation::Verify {
            report_digest,
            verdict,
            evidence,
            resolves_missing_evidence,
        } => {
            actor(c, REVIEWER)?;
            ensure(
                c.permissions.contains("risk.verify") && atom(&evidence),
                "DENIED",
            )?;
            let (head, fact) = risk.current(now)?;
            ensure(
                risk.report_digest.as_deref() == Some(&report_digest)
                    && risk
                        .report
                        .as_ref()
                        .is_some_and(|r| r.inventory_event == head),
                "VERIFICATION_UNSATISFIED",
            )?;
            let until = fact.until;
            let reviews = risk.reviews.entry(report_digest.clone()).or_default();
            let already_adopted = reviews.iter().find(|v| v.evidence == evidence);
            if let Some(old) = already_adopted {
                ensure(old.verdict == verdict, "IDEMPOTENCY_CONFLICT")?;
            }
            let already_adopted = already_adopted.is_some();
            if already_adopted && resolves_missing_evidence.is_none() {
                return Ok(json!({"riskRevision":risk.version.to_string(),"duplicate":true}));
            }
            if let Some(original) = &resolves_missing_evidence {
                ensure(verdict != Verdict::Unknown && *original == missing_inventory_evidence(&report_digest)?,
                       "REVIEW_MISSING_EVIDENCE_REQUIRED")?;
                let pending = reviews.iter_mut().find(|review| review.evidence == *original
                    && review.verdict == Verdict::Unknown && now < review.until)
                    .ok_or("REVIEW_MISSING_EVIDENCE_REQUIRED")?;
                if pending.superseded_by.as_deref() == Some(evidence.as_str()) {
                    return Ok(json!({"riskRevision":risk.version.to_string(),"duplicate":true}));
                }
                ensure(pending.superseded_by.is_none(), "IDEMPOTENCY_CONFLICT")?;
                pending.superseded_by = Some(evidence.clone());
            }
            if !already_adopted {
                ensure(reviews.len() < 16, "CAPACITY_UNAVAILABLE")?;
                reviews.push(Review { verdict, evidence, until, superseded_by: None });
            }
            let mut receipt = json!({"obligation":"VO-R1","reportDigest":report_digest,"criteriaVersion":"0",
                                     "verdict":verdict,"validUntil":utc_from_seconds(until)});
            if let Some(original) = resolves_missing_evidence {
                receipt["resolvedMissingEvidence"] = json!(original);
            }
            receipt
        }
        Operation::OpenDelivery => {
            actor(c, OWNER)?;
            ensure(
                commitment == "ACCEPTED"
                    && now < risk.execute_until
                    && !risk.outstanding()
                    && risk.question.is_none()
                    && risk.active.is_none(),
                "DENIED",
            )?;
            let digest = risk
                .report_digest
                .clone()
                .ok_or("VERIFICATION_UNSATISFIED")?;
            risk.pass(c, now, &digest)?;
            let question = object_id("risk-delivery", &[w, &digest]);
            risk.question = Some(Question {
                id: question.clone(),
                digest,
                until: now + 120,
                claimed: false,
                decision: None,
            });
            json!({"question":question,"decideBefore":utc_from_seconds(now+120)})
        }
        Operation::Claim { question } => {
            actor(c, ACCEPTOR)?;
            ensure(
                matches!(commitment.as_str(), "ACCEPTED" | "CLOSING"),
                "DENIED",
            )?;
            let q = risk
                .question
                .as_mut()
                .filter(|q| q.id == question && q.decision.is_none())
                .ok_or("DENIED")?;
            ensure(now < q.until, "RISK_DECISION_EXPIRED")?;
            if q.claimed {
                return Ok(json!({"riskRevision":risk.version.to_string(),"duplicate":true}));
            }
            q.claimed = true;
            json!({"question":question,"claimed":true})
        }
        Operation::Decide { question, decision } => {
            actor(c, ACCEPTOR)?;
            ensure(
                matches!(commitment.as_str(), "ACCEPTED" | "CLOSING"),
                "DENIED",
            )?;
            let q = risk
                .question
                .as_ref()
                .filter(|q| q.id == question && q.claimed && q.decision.is_none())
                .ok_or("DENIED")?;
            ensure(now < q.until, "RISK_DECISION_EXPIRED")?;
            let digest = q.digest.clone();
            if decision == Decision::Accept {
                risk.pass(c, now, &digest)?;
            }
            risk.question.as_mut().unwrap().decision = Some(decision);
            json!({"question":question,"decision":decision,"reportDigest":digest,"owner":OWNER,
                "acceptanceRef":(decision==Decision::Accept).then(||r(c,&question)),
                "outcome":(decision==Decision::Accept).then(||json!({"report":risk.report,"reportDigest":digest,"verification":"VO-R1","criteriaVersion":"0"}))})
        }
    };
    persist(db, c, w, seq, risk, result, &cmd["payload"]["operation"])
}

fn persist(
    db: &Connection,
    c: &VerifiedContext,
    w: &str,
    seq: i64,
    mut risk: Risk,
    mut result: Value,
    operation: &Value,
) -> Result<Value> {
    risk.version += 1;
    result["riskRevision"] = json!(risk.version.to_string());
    db.execute("INSERT INTO risk_s1_work VALUES(?1,?2,?3,?4) ON CONFLICT(tenant_id,domain_id,work_id) DO UPDATE SET body=excluded.body",
        params![c.tenant,c.domain,w,canonical(&serde_json::to_value(risk).map_err(|e|e.to_string())?)?]).map_err(sql)?;
    db.execute("INSERT INTO outbox(tenant_id,domain_id,message_id,causal_seq,destination,body) VALUES(?1,?2,?3,?4,'RISK_S1',?5)",
        params![c.tenant,c.domain,format!("risk-s1:{seq}"),seq,canonical(&json!({"workRef":r(c,w),"riskRevision":result["riskRevision"],"operation":operation}))?]).map_err(sql)?;
    Ok(result)
}

pub(crate) fn invalidate_inventory(db:&Connection,c:&VerifiedContext,w:&str,stream:&str,
    observation:Option<&str>,change:&str,_seq:i64)->Result<bool> {
    let Some(mut risk)=load(db,c,w)? else {return Ok(false);};
    let mut statement=db.prepare("SELECT event_id FROM standing_risk_inventory WHERE tenant_id=?1 AND domain_id=?2
        AND work_id=?3 AND stream_id=?4 AND (?5 IS NULL OR observation_id=?5)").map_err(sql)?;
    let events=statement.query_map(params![c.tenant,c.domain,w,stream,observation],|row|row.get::<_,String>(0))
        .map_err(sql)?.collect::<rusqlite::Result<BTreeSet<_>>>().map_err(sql)?;
    let changed=risk.head.as_ref().is_some_and(|head|events.contains(head));
    for event in &events {
        if let Some(fact)=risk.facts.get(event) {risk.invalid_progress.insert(fact.version);}
    }
    if changed {risk.conflict=true;}
    risk.recompute_progress();
    risk.version=risk.version.checked_add(1).ok_or("MAINTENANCE_REQUIRED")?;
    db.execute("UPDATE risk_s1_work SET body=?4 WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",
        params![c.tenant,c.domain,w,canonical(&serde_json::to_value(&risk).map_err(|e|e.to_string())?)?]).map_err(sql)?;
    crate::actions::enqueue(db,c,&object_id("standing-r-invalidation",&[change,w]),"RISK_S1",
        &json!({"workRef":r(c,w),"riskRevision":risk.version.to_string(),"operation":"STANDING_INVENTORY_INVALIDATED",
            "changeRef":r(c,change)}))?;
    Ok(changed || risk.report.as_ref().is_some_and(|report|events.contains(&report.inventory_event)))
}

pub(crate) fn consumable(db: &Connection, c: &VerifiedContext, w: &str, digest: &str) -> Result<(Value,String)> {
    let withdrawn:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM s2_outcome_withdrawals WHERE tenant=?1 AND domain=?2 AND work=?3 AND digest=?4)",params![c.tenant,c.domain,w,digest],|row|row.get(0)).map_err(sql)?;
    ensure(!withdrawn,"DEPENDENCY_STALE")?;
    let state = load(db,c,w)?.ok_or("VERIFICATION_UNSATISFIED")?;
    let (_, _, contract) = work(db,c,w)?;
    ensure(state.contract_digest == hash_bytes(&canonical(&contract)?), "DEPENDENCY_STALE")?;
    ensure(state.question.as_ref().is_some_and(|q| q.decision == Some(Decision::Accept) && q.digest == digest), "VERIFICATION_UNSATISFIED")?;
    let now = utc_seconds(&c.now)?;
    state.pass(c,now,digest)?;
    let (_, fact) = state.current(now)?;
    let report = state.report.as_ref().ok_or("VERIFICATION_UNSATISFIED")?;
    let review_end = state.reviews.get(digest).into_iter().flatten().filter(|v| now < v.until && v.verdict == Verdict::Pass)
        .map(|v| v.until).max().ok_or("VERIFICATION_UNSATISFIED")?;
    Ok((json!({"shortfall":report.shortfall,"inventoryVersion":report.inventory_version,"inventoryEvent":report.inventory_event}),
        utc_from_seconds(fact.until.min(review_end))))
}

fn round_allows_inventory_restart(state: &Value, dispatch: &str, now: u64) -> bool {
    let Some(active)=state["active"].as_str() else {return false};
    let round=&state["rounds"][active];
    state["stop"].is_null() && state["report"].is_null() && state["question"].is_null()
        && state["epoch"].as_u64().is_some() && state["epoch"]==state["inspected_epoch"]
        && state["lease_until"].as_u64().is_some_and(|end| now<end)
        && round["until"].as_u64().is_some_and(|end| now<end)
        && round["opened_epoch"]==state["epoch"] && round["settled"]==false
        && round["steps"].as_object().is_some_and(|steps| steps.is_empty())
        && state["rounds"].as_object().is_some_and(|rounds| rounds.iter().any(|(name,old)| {
            name!=active && old["settled"]==true && old["steps"].as_object().is_some_and(|steps| {
                steps.values().all(|step| !step["evidence"].is_null())
                    && steps.values().any(|step| step["dispatch"]==dispatch)
            })
        }))
}

fn inventory_bootstrap_allowed(state:&Value,dispatch:&str)->bool {
    state["active"].is_null() && state["stop"].is_null() && state["report"].is_null() && state["question"].is_null()
        && state["rounds"].as_object().is_some_and(|rounds| rounds.values().any(|old| {
            old["settled"]==true && old["steps"].as_object().is_some_and(|steps| {
                steps.values().all(|s| !s["evidence"].is_null()) && steps.values().any(|s| s["dispatch"]==dispatch)
            })
        }))
}

pub(crate) fn inventory_restart_basis(db: &Connection,c: &VerifiedContext,w: &str,binding: &str) -> Result<Option<Value>> {
    if !is_adapter_work(db,c,w)? {return Ok(None)}
    let Some(risk)=load(db,c,w)? else {return Ok(None)};
    let now=utc_seconds(&c.now)?;
    if risk.current(now).is_err() {return Ok(None)}
    let original:Option<String>=db.query_row("SELECT s.dispatch_id FROM risk_native_steps s JOIN runtime_native_operations n
        USING(tenant_id,domain_id,operation_id) WHERE s.tenant_id=?1 AND s.domain_id=?2 AND s.work_id=?3
        AND n.binding_id=?4 AND n.kind='MODEL' AND n.state='DONE'",params![c.tenant,c.domain,w,binding],|row|row.get(0))
        .optional().map_err(sql)?;
    let Some(original)=original else {return Ok(None)};
    let state=serde_json::to_value(&risk).map_err(|e|e.to_string())?;
    if inventory_bootstrap_allowed(&state,&original) {
        return Ok(Some(json!({"round":"","epoch":"0","originalDispatch":original})));
    }
    if !round_allows_inventory_restart(&state,&original,now) {return Ok(None)}
    Ok(Some(json!({"round":risk.active,"epoch":risk.epoch.to_string(),"originalDispatch":original})))
}

pub(crate) fn inventory_restart_active(db: &Connection,c: &VerifiedContext,w: &str,round: &str,epoch: i64) -> Result<bool> {
    let Some(risk)=load(db,c,w)? else {return Ok(false)};
    let now=utc_seconds(&c.now)?;
    Ok(risk.stop.is_none() && risk.active.as_deref()==Some(round) && risk.epoch==epoch
        && risk.inspected_epoch==risk.epoch && now<risk.lease_until && risk.current(now).is_ok()
        && risk.rounds.get(round).is_some_and(|r| !r.settled && now<r.until && r.opened_epoch==Some(risk.epoch)))
}

#[cfg(test)]
mod controller_restart_tests {
    use super::*;
    fn basis() -> Value { json!({"active":"fresh","stop":null,"report":null,"question":null,
        "epoch":2,"inspected_epoch":2,"lease_until":120,
        "rounds":{"old":{"settled":true,"steps":{"0":{"dispatch":"read-old","evidence":"read"},
            "1":{"dispatch":"model-old","evidence":"model"}}},
            "fresh":{"settled":false,"opened_epoch":2,"until":130,"steps":{}}}}) }
    #[test]
    fn fresh_round_can_return_from_model_to_inventory() {
        assert!(round_allows_inventory_restart(&basis(),"model-old",100));
    }
    #[test]
    fn bootstrap_requires_no_active_round_and_fully_settled_original() {
        let mut v=basis();v["active"]=Value::Null;
        assert!(inventory_bootstrap_allowed(&v,"model-old"));
        assert!(!inventory_bootstrap_allowed(&basis(),"model-old"));
        v["rounds"]["old"]["steps"]["1"]["evidence"]=Value::Null;
        assert!(!inventory_bootstrap_allowed(&v,"model-old"));
    }
    #[test]
    fn unresolved_or_unsettled_original_does_not_allow_restart() {
        let mut v=basis();v["rounds"]["old"]["settled"]=false.into();
        assert!(!round_allows_inventory_restart(&v,"model-old",100));
        let mut v=basis();v["rounds"]["old"]["steps"]["1"]["evidence"]=Value::Null;
        assert!(!round_allows_inventory_restart(&v,"model-old",100));
        let mut v=basis();v["stop"]="ORIGINAL_UNRESOLVED".into();
        assert!(!round_allows_inventory_restart(&v,"model-old",100));
    }
    #[test]
    fn an_existing_step_wrong_epoch_or_expired_round_cannot_restart() {
        let mut v=basis();v["rounds"]["fresh"]["steps"]=json!({"0":{"dispatch":"already","evidence":null}});
        assert!(!round_allows_inventory_restart(&v,"model-old",100));
        let mut v=basis();v["rounds"]["fresh"]["opened_epoch"]=1.into();
        assert!(!round_allows_inventory_restart(&v,"model-old",100));
        assert!(!round_allows_inventory_restart(&basis(),"model-old",130));
        assert!(!round_allows_inventory_restart(&basis(),"wrong-original",100));
    }
}
