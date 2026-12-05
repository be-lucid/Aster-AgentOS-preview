//! B's reference purchase profile. Adopted data cannot act as authorization.
use crate::{
    VerifiedContext as C, authority,
    egress::Cut,
    protocol::{canonical, hash_bytes, object_id, utc_seconds},
    work::{id, r, sql, text, work},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, String>;
const PROFILE: &str = "synthetic-purchase-s2";
const APPROVER: &str = "purchase-approver";
const VERIFIER: &str = "purchase-verifier";
const CERTIFIER: &str = "quote-certifier";
const ACCEPTOR: &str = "purchase-acceptor";

#[derive(Deserialize)]
#[serde(
    tag = "operation",
    deny_unknown_fields,
    rename_all_fields = "camelCase"
)]
enum Op {
    Adopt {
        handoff: String,
        producer_ref: Value,
        report_digest: String,
        scope: String,
    },
    Readmit {
        handoff: String,
        producer_ref: Value,
        report_digest: String,
        scope: String,
        contract_revision: String,
        plan_revision: String,
        quote_revision: String,
    },
    Approve {
        spec_digest: String,
        approval: String,
    },
    VerifyAdoption {
        dependency_digest: String,
    },
    QualifySource {
        proof: String,
    },
    InvalidateSupplement,
    InvalidateVerification {
        dependency_digest: String,
    },
    RecheckDependencyWait { wait_ref: Value },
    Refresh,
    ConfirmCut {
        witness: Value,
    },
    OpenDelivery {
        action_ref: Value,
    },
    Claim {
        question: String,
    },
    Decide {
        question: String,
        decision: Decision,
    },
}

#[derive(Clone, Copy, PartialEq, Deserialize, Serialize)]
enum Decision {
    Accept,
    Reject,
    Dispute,
}

#[derive(Deserialize, Serialize)]
struct Delivery {
    id: String,
    action: String,
    evidence: String,
    until: String,
    claimant: Option<String>,
    decision: Option<Decision>,
}

#[derive(Deserialize, Serialize)]
struct Purchase {
    upstream: String,
    handoff: String,
    report: String,
    projection: Value,
    dependency_digest: String,
    contract_digest: String,
    approval: Option<(String, String, String)>,
    verified: bool,
    qualified: bool,
    supplement: bool,
    cut: Option<Cut>,
    #[serde(default)]
    delivery: Option<Delivery>,
    #[serde(default)]
    cut_confirmed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    amendment_plan: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    readmitted: Option<Readmission>,
}

#[derive(Deserialize, Serialize)]
struct Readmission {
    contract: i64,
    plan: i64,
    epoch: i64,
    quote: String,
}

pub(crate) fn original(cmd: &Value) -> bool {
    matches!(
        cmd["payload"]["operation"].as_str(),
        Some("Claim" | "Decide" | "Refresh" | "ConfirmCut" | "InvalidateVerification" | "RecheckDependencyWait")
    )
}

fn ensure(ok: bool, error: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(error.into()) }
}
fn digest(v: &Value) -> Result<String> {
    Ok(hash_bytes(&canonical(v)?))
}
fn hash(v: &str) -> bool {
    v.len() == 64
        && v.bytes()
            .all(|x| x.is_ascii_hexdigit() && !x.is_ascii_uppercase())
}
fn ident(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 120
        && v.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-._:".contains(&c))
}
fn role(c: &C, who: &str) -> Result<()> {
    ensure(
        c.principal == who && c.active_principals.contains(who),
        "DENIED",
    )
}

pub(crate) fn validate(cmd: &Value) -> Result<()> {
    // Same framing, ref checks, idempotency and digest format as S1.
    crate::risk_s1::validate_frame(cmd, "purchase-s2-1", "PurchaseS2", "work")?;
    serde_json::from_value::<Op>(cmd["payload"].clone())
        .map_err(|_| "INVALID_CONTRACT:S2 payload")?;
    Ok(())
}

pub(crate) fn install(db: &Connection) -> Result<()> {
    db.execute_batch(include_str!("../contracts/s2-purchase.sql")).map_err(sql)?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS purchase_readmission_cuts (
        tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, message_id TEXT NOT NULL,
        sender_fence INTEGER NOT NULL, PRIMARY KEY(tenant_id,domain_id,message_id,sender_fence),
        FOREIGN KEY(tenant_id,domain_id,message_id) REFERENCES consumer_inbox
    ) STRICT;
    CREATE TABLE IF NOT EXISTS purchase_dependency_waits (
        tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, work_id TEXT NOT NULL,
        cut_id TEXT NOT NULL, reference_id TEXT NOT NULL, owner_id TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('WAITING','CONSUMED')), body BLOB NOT NULL,
        PRIMARY KEY(tenant_id,domain_id,reference_id), UNIQUE(tenant_id,domain_id,cut_id),
        FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items
    ) STRICT;
    CREATE TABLE IF NOT EXISTS purchase_dependency_wait_exits (
        tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, reference_id TEXT NOT NULL,
        reason TEXT NOT NULL, recorded_at TEXT NOT NULL,
        PRIMARY KEY(tenant_id,domain_id,reference_id),
        FOREIGN KEY(tenant_id,domain_id,reference_id) REFERENCES purchase_dependency_waits
    ) STRICT;
    CREATE INDEX IF NOT EXISTS purchase_dependency_wait_work
        ON purchase_dependency_waits(tenant_id,domain_id,work_id,state);").map_err(sql)
}

fn load(db: &Connection, c: &C, w: &str) -> Result<Option<Purchase>> {
    let body: Option<Vec<u8>> = db
        .query_row(
            "SELECT body FROM purchase_s2_work WHERE tenant=?1 AND domain=?2 AND work=?3",
            params![c.tenant, c.domain, w],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?;
    body.map(|v| serde_json::from_slice(&v).map_err(|e| e.to_string()))
        .transpose()
}

fn save(db: &Connection, c: &C, w: &str, p: &Purchase) -> Result<()> {
    db.execute("INSERT INTO purchase_s2_work VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(tenant,domain,work) DO UPDATE SET body=excluded.body",
        params![c.tenant,c.domain,w,p.upstream,p.handoff,canonical(&serde_json::to_value(p).map_err(|e| e.to_string())?)?]).map_err(sql)?;
    Ok(())
}

fn freeze(db: &Connection, c: &C, w: &str, p: &mut Purchase) -> Result<()> {
    if p.cut.is_none() {
        let epoch = p.readmitted.as_ref().map_or(1, |basis| basis.epoch + 1).to_string();
        let cut = Cut {
            tenant: c.tenant.clone(),
            domain: c.domain.clone(),
            work: w.into(),
            cut_id: object_id("s2-cut", &[w, &p.handoff, &epoch]),
            epoch,
        };
        crate::actions::enqueue(
            db,
            c,
            &cut.cut_id,
            "S2_CUT",
            &serde_json::to_value(&cut).map_err(|e| e.to_string())?,
        )?;
        p.cut = Some(cut);
        p.cut_confirmed = false;
        save(db, c, w, p)?;
    }
    Ok(())
}

fn freeze_if_adopted(db: &Connection, c: &C, w: &str) -> Result<()> {
    if let Some(mut purchase) = load(db, c, w)? {
        if purchase.amendment_plan.take().is_some() {
            save(db, c, w, &purchase)?;
        }
        freeze(db, c, w, &mut purchase)?;
    }
    Ok(())
}

fn dependency_wait_ref(cut: &str) -> String {
    object_id("purchase-dependency-wait", &[cut])
}

fn dependency_wait_pending(db: &Connection, c: &C, cut: Option<&Cut>) -> Result<bool> {
    let Some(cut) = cut else { return Ok(false); };
    db.query_row("SELECT EXISTS(SELECT 1 FROM purchase_dependency_waits
        LEFT JOIN purchase_dependency_wait_exits USING(tenant_id,domain_id,reference_id)
        WHERE tenant_id=?1 AND domain_id=?2 AND cut_id=?3 AND state='WAITING' AND reason IS NULL)",
        params![c.tenant,c.domain,cut.cut_id], |row| row.get(0)).map_err(sql)
}

fn freeze_dependency(db: &Connection, c: &C, w: &str, p: &mut Purchase, reason: &str) -> Result<()> {
    freeze(db, c, w, p)?;
    let cut = p.cut.as_ref().ok_or("EVIDENCE_REQUIRED")?;
    let (mode, _, contract) = work(db, c, w)?;
    if mode == "CLOSED" {
        return Ok(());
    }
    let (owner, cursor): (String, i64) = db.query_row(
        "SELECT o.owner,d.commit_seq FROM obligations o JOIN domain_state d USING(tenant_id,domain_id)
         WHERE o.tenant_id=?1 AND o.domain_id=?2 AND o.obligation_id=?3",
        params![c.tenant,c.domain,object_id("owner",&[w])], |row| Ok((row.get(0)?,row.get(1)?)),
    ).map_err(sql)?;
    let deadline = text(&contract, "deadline")?;
    let reference = dependency_wait_ref(&cut.cut_id);
    let body = json!({
        "correlationRef":r(c,&cut.cut_id),"ownerRef":r(c,&owner),"deadline":deadline,
        "fromCursor":cursor.to_string(),"contractRevision":contract_revision(db,c,w)?.to_string(),
        "condition":{"kind":"PURCHASE_DEPENDENCY_REVIEW","handoffId":p.handoff,"producerRef":r(c,&p.upstream),
            "reportDigest":p.report,"dependencyDigest":p.dependency_digest,"reason":reason},
        "recheck":{"registeredAt":c.now,"deadline":deadline,
            "triggers":["RECOVERY","CUT_EFFECTIVE","AUTHORIZED_READMISSION","DEADLINE"]}
    });
    db.execute(
        "INSERT INTO purchase_dependency_waits VALUES(?1,?2,?3,?4,?5,?6,'WAITING',?7)
         ON CONFLICT(tenant_id,domain_id,cut_id) DO NOTHING",
        params![c.tenant,c.domain,w,cut.cut_id,reference,owner,canonical(&body)?],
    ).map_err(sql)?;
    if mode == "CLOSING" {
        exit_dependency_wait(db,c,w,"WORK_CLOSING",None)?;
    }
    Ok(())
}

fn exit_dependency_wait(db: &Connection, c: &C, work: &str, reason: &str, reference: Option<&str>) -> Result<()> {
    db.execute("INSERT INTO purchase_dependency_wait_exits
        SELECT tenant_id,domain_id,reference_id,?4,?5 FROM purchase_dependency_waits
        WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND state='WAITING'
        AND (?6 IS NULL OR reference_id=?6) ON CONFLICT DO NOTHING",
        params![c.tenant,c.domain,work,reason,c.now,reference]).map_err(sql)?;
    Ok(())
}

pub(crate) fn dependency_wait_snapshot(db: &Connection, c: &C, reference: &str) -> Result<Option<Value>> {
    let row: Option<(String,String,Vec<u8>)> = db.query_row(
        "SELECT work_id,CASE WHEN reason IS NULL THEN state ELSE 'ESCALATED' END,body
         FROM purchase_dependency_waits LEFT JOIN purchase_dependency_wait_exits USING(tenant_id,domain_id,reference_id)
         WHERE tenant_id=?1 AND domain_id=?2 AND reference_id=?3",
        params![c.tenant,c.domain,reference], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
    ).optional().map_err(sql)?;
    let Some((work,state,body)) = row else { return Ok(None); };
    crate::runtime_state::current(db,c,"purchase.s2")?;
    authority::write_work(db,c,&work,"purchase.s2")?;
    let body = crate::parse_strict(&body)?;
    Ok(Some(json!({"ref":r(c,reference),"generation":"0","conditionVersion":"0","workRef":r(c,&work),
        "deadline":body["deadline"],"state":state,"revision":if state == "WAITING" {"0"} else {"1"}})))
}

pub(crate) fn dependency_wait(db: &Connection, c: &C, w: &str) -> Result<Value> {
    crate::runtime_state::current(db,c,"purchase.s2")?;
    authority::write_work(db,c,w,"purchase.s2")?;
    let Some(p) = load(db,c,w)? else { return Ok(Value::Null); };
    let Some(cut) = p.cut else { return Ok(Value::Null); };
    let row: Option<(String,String,Vec<u8>,Option<String>,Option<String>)> = db.query_row(
        "SELECT state,owner_id,body,reason,recorded_at FROM purchase_dependency_waits
         LEFT JOIN purchase_dependency_wait_exits USING(tenant_id,domain_id,reference_id)
         WHERE tenant_id=?1 AND domain_id=?2 AND cut_id=?3 AND work_id=?4",
        params![c.tenant,c.domain,cut.cut_id,w], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?)),
    ).optional().map_err(sql)?;
    let Some((mut state,owner,body,reason,recorded_at)) = row else { return Ok(Value::Null); };
    let body = crate::parse_strict(&body)?;
    let effective = p.cut_confirmed || reference_cut_ready(db,c,&cut.cut_id)?;
    if reason.is_some() { state = "ESCALATED".into(); }
    let due = state == "WAITING" && crate::protocol::utc_millis(&c.now)?
        >= crate::protocol::utc_millis(text(&body,"deadline")?)?;
    let mut projection = json!({"ref":r(c,&dependency_wait_ref(&cut.cut_id)),"workRef":r(c,w),
        "ownerRef":r(c,&owner),"state":state,"condition":body["condition"],"recheck":body["recheck"],
        "recheckDue":due,"cutState":if effective {"EFFECTIVE"} else {"FROZEN_PENDING"}});
    if let Some(reason) = reason {
        projection["exit"] = json!({"reason":reason,"recordedAt":recorded_at});
    }
    Ok(projection)
}

fn reference_cut_ready(db: &Connection, c: &C, cut: &str) -> Result<bool> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM consumer_inbox i JOIN outbox o
        USING(tenant_id,domain_id,message_id) JOIN reference_purchase_cut_owner e USING(tenant_id,domain_id)
        JOIN purchase_readmission_cuts v USING(tenant_id,domain_id,message_id)
        WHERE i.tenant_id=?1 AND i.domain_id=?2 AND i.message_id=?3 AND o.destination='S2_CUT'
          AND e.logical_client_id=i.consumer_id AND v.sender_fence=?4)",
        params![c.tenant,c.domain,cut,c.sender_fence],|row| row.get(0)).map_err(sql)
}

pub(crate) fn freeze_qualification(db: &Connection, c: &C, w: &str) -> Result<Cut> {
    let mut purchase = load(db, c, w)?.ok_or("S2_ADOPTION_REQUIRED")?;
    freeze(db, c, w, &mut purchase)?;
    purchase.cut.ok_or_else(|| "EVIDENCE_REQUIRED".into())
}

pub(crate) fn frozen(db: &Connection, c: &C, w: &str) -> Result<bool> {
    Ok(load(db, c, w)?.is_some_and(|purchase| purchase.cut.is_some()))
}

pub(crate) fn freeze_domain(db: &Connection, c: &C) -> Result<()> {
    let mut query = db
        .prepare("SELECT work FROM purchase_s2_work WHERE tenant=?1 AND domain=?2 ORDER BY work")
        .map_err(sql)?;
    let works = query
        .query_map(params![c.tenant, c.domain], |row| row.get::<_, String>(0))
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)?;
    for w in works {
        freeze_if_adopted(db, c, &w)?;
    }
    Ok(())
}

// Called only after the legacy handler has authenticated and applied the control,
// within the same transaction and savepoint as that handler.
pub(crate) fn freeze_after_control(db: &Connection, c: &C, cmd: &Value) -> Result<()> {
    let payload = &cmd["payload"];
    match text(cmd, "payloadType")? {
        "CloseWork" if payload["phase"] == "BEGIN" => {
            exit_dependency_wait(db,c,id(payload,"workRef")?,"WORK_CLOSING",None)
        }
        "AmendContract" => {
            let w = id(payload, "workRef")?;
            if let Some(mut p) = load(db, c, w)? {
                if p.cut.is_none() || dependency_wait_pending(db,c,p.cut.as_ref())? {
                    p.amendment_plan = Some(plan_revision(db, c, w)?);
                    freeze(db, c, w, &mut p)?;
                    save(db,c,w,&p)?;
                }
            }
            Ok(())
        }
        "AcceptPlanPatch" if crate::work::qty(payload, "basePlanRevision")? != 0 => {
            let w = id(payload, "workRef")?;
            if let Some(mut p) = load(db, c, w)? {
                freeze(db,c,w,&mut p)?;
            }
            Ok(())
        }
        "SetRunMode" if payload["mode"] != "RUN" => {
            let (w, ..) = crate::actions::binding(db, c, id(payload, "bindingRef")?)?;
            freeze_if_adopted(db, c, &w)
        }
        "AdoptRevocation" | "AdoptGrant" if !authority::allowed(db, c)? => freeze_domain(db, c),
        _ => Ok(()),
    }
}

fn upstream(db: &Connection, c: &C, p: &Purchase) -> Result<String> {
    crate::risk_s1::consumable(db, c, &p.upstream, &p.report).map(|(_, until)| until)
}

fn plan_revision(db: &Connection, c: &C, w: &str) -> Result<i64> {
    db.query_row("SELECT coalesce(max(revision),0) FROM plan_state WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",
        params![c.tenant,c.domain,w], |row| row.get(0)).map_err(sql)
}

fn contract_revision(db: &Connection, c: &C, w: &str) -> Result<i64> {
    db.query_row("SELECT contract_revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",
        params![c.tenant,c.domain,w], |row| row.get(0)).map_err(sql)
}

fn readmit(db: &Connection, c: &C, w: &str, p: &mut Purchase, contract: &Value, op: Op) -> Result<Value> {
    let Op::Readmit {handoff, producer_ref, report_digest, scope, contract_revision: contract_version,
        plan_revision: plan_version, quote_revision: quote} = op else { unreachable!() };
    ensure(contract["ownerRef"] == r(c,&c.principal) && authority::allowed(db,c)?, "DENIED")?;
    let contract_rev = contract_revision(db,c,w)?;
    let plan = plan_revision(db,c,w)?;
    ensure(contract_version == contract_rev.to_string() && plan_version == plan.to_string()
        && c.sender_fence == crate::requalification::sender_fence(db,c)?, "VERSION_CONFLICT")?;
    let old_quote = p.readmitted.as_ref().map_or("1", |basis| basis.quote.as_str());
    ensure(crate::protocol::quantity(&quote)? > crate::protocol::quantity(old_quote)?
        && scope == "inventory-shortfall" && handoff == p.handoff && producer_ref == r(c,&p.upstream)
        && p.report == report_digest, "DEPENDENCY_STALE")?;
    authority::business_deadline(db,c,w)?;
    let cd = digest(contract)?;
    ensure(p.amendment_plan.is_some_and(|old| plan > old) && p.contract_digest != cd, "DEPENDENCY_STALE")?;
    let cut = p.cut.as_ref().ok_or("EVIDENCE_REQUIRED")?;
    ensure(reference_cut_ready(db,c,&cut.cut_id)?, "S2_CUT_NOT_CONFIRMED")?;
    let exposure: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3)
        OR EXISTS(SELECT 1 FROM run_bindings b LEFT JOIN runtime_run_heads h USING(tenant_id,domain_id,binding_id)
            WHERE b.tenant_id=?1 AND b.domain_id=?2 AND b.work_id=?3 AND
              (b.admission IN ('ACTIVE','PREPARING') OR (h.binding_id IS NOT NULL AND h.slot_state<>'RELEASED')))
        OR EXISTS(SELECT 1 FROM runtime_launches l JOIN run_bindings b USING(tenant_id,domain_id,binding_id)
            LEFT JOIN runtime_run_heads h USING(tenant_id,domain_id,binding_id)
            WHERE b.tenant_id=?1 AND b.domain_id=?2 AND b.work_id=?3 AND coalesce(h.slot_state,'')<>'RELEASED')",
        params![c.tenant,c.domain,w],|row| row.get(0)).map_err(sql)?;
    ensure(!exposure, "CONFLICT_HELD")?;
    authority::write_work(db,c,&p.upstream,"risk.outcome.use")?;
    let (projection, _) = crate::risk_s1::consumable(db,c,&p.upstream,&p.report)?;
    let plan_body:Vec<u8>=db.query_row("SELECT body FROM plan_state WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND revision=?4",
        params![c.tenant,c.domain,w,plan],|row|row.get(0)).map_err(sql)?;
    let plan_body=crate::parse_strict(&plan_body)?;
    let inventory=text(&projection,"inventoryEvent")?;
    ensure(plan_body["basisRefs"].as_array().is_some_and(|refs|refs.contains(&r(c,inventory))), "DEPENDENCY_STALE")?;
    let epoch = crate::protocol::quantity(&cut.epoch)?;
    let old_cut = cut.cut_id.clone();
    db.execute("UPDATE purchase_dependency_waits SET state='CONSUMED' WHERE tenant_id=?1 AND domain_id=?2
        AND cut_id=?3 AND work_id=?4 AND state='WAITING'",
        params![c.tenant,c.domain,old_cut,w]).map_err(sql)?;
    p.dependency_digest = digest(&json!({"prior":p.dependency_digest,"contract":cd,"plan":plan_version,
        "quote":quote,"cut":old_cut,"projection":projection}))?;
    p.projection = projection;
    p.contract_digest = cd;
    p.approval = None;
    p.verified = false;
    p.qualified = false;
    p.supplement = true;
    p.cut = None;
    p.cut_confirmed = false;
    p.amendment_plan = None;
    p.readmitted = Some(Readmission {contract:contract_rev,plan,epoch,quote});
    let result = json!({"handoff":handoff,"dependencyDigest":p.dependency_digest,"executionEpoch":epoch.to_string(),"previousCut":old_cut});
    crate::runtime_state::audit(db,c,"PURCHASE_READMITTED",w,&result)?;
    save(db,c,w,p)?;
    Ok(result)
}

pub(crate) fn dependency_changed(db: &Connection, c: &C, upstream_work: &str) -> Result<()> {
    dependency_cuts(db,c,upstream_work).map(|_| ())
}

pub(crate) fn dependency_cuts(db: &Connection, c: &C, upstream_work: &str) -> Result<Vec<String>> {
    let mut query = db
        .prepare("SELECT work FROM purchase_s2_work WHERE tenant=?1 AND domain=?2 AND upstream=?3")
        .map_err(sql)?;
    let works = query
        .query_map(params![c.tenant, c.domain, upstream_work], |row| {
            row.get::<_, String>(0)
        })
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)?;
    let mut cuts=Vec::new();
    for w in works {
        let mut p = load(db, c, &w)?.ok_or("S2_ADOPTION_REQUIRED")?;
        if let Err(reason) = upstream(db, c, &p) {
            if reason.starts_with("STORAGE_ERROR:") {
                return Err(reason);
            }
            p.amendment_plan = None;
            freeze_dependency(db, c, &w, &mut p, "UPSTREAM_BASIS_INVALID")?;
            save(db,c,&w,&p)?;
            if let Some(cut)=p.cut {cuts.push(cut.cut_id);}
        }
    }
    Ok(cuts)
}

pub(crate) fn execute(db: &Connection, cmd: &Value, c: &C) -> Result<Value> {
    let w = id(cmd, "targetRef")?;
    authority::write_work(db, c, w, "purchase.s2")?;
    let (mode, rev, contract) = work(db, c, w)?;
    ensure(contract["purpose"] == PROFILE, "DENIED")?;
    crate::work::revision(cmd, "work", w, rev)?;
    let cd = digest(&contract)?;
    let op: Op = serde_json::from_value(cmd["payload"].clone())
        .map_err(|_| "INVALID_CONTRACT:S2 payload")?;
    let previous = load(db, c, w)?;
    if let Op::Adopt {
        handoff,
        producer_ref,
        report_digest,
        scope,
    } = op
    {
        ensure(
            mode == "ACCEPTED"
                && scope == "inventory-shortfall"
                && ident(&handoff)
                && hash(&report_digest),
            "INVALID_CONTRACT:S2 adoption",
        )?;
        authority::business_deadline(db, c, w)?;
        let source = id(&json!({"ref":producer_ref}), "ref")?.to_owned();
        ensure(source != w, "DEPENDENCY_CYCLE")?;
        authority::write_work(db, c, &source, "risk.outcome.use")?;
        let (projection, _) = crate::risk_s1::consumable(db, c, &source, &report_digest)?;
        if let Some(old) = previous {
            ensure(
                old.handoff == handoff
                    && old.upstream == source
                    && old.report == report_digest
                    && old.contract_digest == cd,
                "IDEMPOTENCY_CONFLICT",
            )?;
            return Ok(
                json!({"handoff":old.handoff,"projection":old.projection,"dependencyDigest":old.dependency_digest,"duplicate":true}),
            );
        }
        let dep = digest(
            &json!({"producer":r(c,&source),"report":report_digest,"consumer":r(c,w),"contract":cd,"scope":scope,"handoff":handoff,"verification":"VO-R1"}),
        )?;
        let record = Purchase {
            upstream: source,
            handoff,
            report: report_digest,
            projection,
            dependency_digest: dep,
            contract_digest: cd,
            approval: None,
            verified: false,
            qualified: false,
            supplement: true,
            cut: None,
            delivery: None,
            cut_confirmed: false,
            amendment_plan: None,
            readmitted: None,
        };
        save(db, c, w, &record)?;
        return Ok(
            json!({"handoff":record.handoff,"projection":record.projection,"dependencyDigest":record.dependency_digest}),
        );
    }
    let mut p = previous.ok_or("S2_ADOPTION_REQUIRED")?;
    if let Op::RecheckDependencyWait { wait_ref } = &op {
        let wait = dependency_wait(db,c,w)?;
        ensure(!wait.is_null() && wait["ref"] == *wait_ref && wait["ownerRef"] == r(c,&c.principal)
               && c.active_principals.contains(&c.principal), "DENIED")?;
        if wait["state"] != "WAITING" { return Ok(wait); }
        ensure(wait["recheckDue"] == true, "DEPENDENCY_WAIT_NOT_DUE")?;
        exit_dependency_wait(db,c,w,"DEADLINE",Some(id(&wait,"ref")?))?;
        return dependency_wait(db,c,w);
    }
    if matches!(op, Op::Readmit { .. }) {
        ensure(mode == "ACCEPTED", "DENIED")?;
        return readmit(db,c,w,&mut p,&contract,op);
    }
    if !matches!(
        op,
        Op::Refresh
            | Op::ConfirmCut { .. }
            | Op::OpenDelivery { .. }
            | Op::Claim { .. }
            | Op::Decide { .. }
            | Op::InvalidateVerification { .. }
    ) {
        ensure(
            mode == "ACCEPTED" && p.contract_digest == cd && p.cut.is_none(),
            "DEPENDENCY_STALE",
        )?;
        authority::business_deadline(db, c, w)?;
    }
    let result = match op {
        Op::Adopt { .. } | Op::Readmit { .. } | Op::RecheckDependencyWait { .. } => unreachable!(),
        Op::Approve {
            spec_digest,
            approval,
        } => {
            role(c, APPROVER)?;
            ensure(
                hash(&spec_digest) && ident(&approval) && p.approval.is_none(),
                "INVALID_CONTRACT:S2 approval",
            )?;
            let end = text(cmd, "deadline")?
                .min(text(&contract, "deadline")?)
                .to_owned();
            p.approval = Some((approval.clone(), spec_digest, end));
            json!({"approval":approval})
        }
        Op::VerifyAdoption { dependency_digest } => {
            role(c, VERIFIER)?;
            ensure(
                dependency_digest == p.dependency_digest && p.projection["shortfall"] == "7",
                "VERIFICATION_UNSATISFIED",
            )?;
            upstream(db, c, &p)?;
            p.verified = true;
            json!({"obligation":"VO-P1","verdict":"Pass","dependencyDigest":dependency_digest})
        }
        Op::QualifySource { proof } => {
            role(c, CERTIFIER)?;
            let qualified = if let Some(basis) = &p.readmitted {
                let expected=digest(&json!({"quote":"Q-01","quoteRevision":basis.quote,"dependencyDigest":p.dependency_digest}))?;
                c.approved_payloads.get(&proof) == Some(&expected)
            } else { c.verified_evidence.contains(&proof) };
            ensure(
                proof == "s2-conditional-quote-fixture-v1" && qualified,
                "SOURCE_CONDITION_REQUIRED",
            )?;
            p.qualified = true;
            json!({"source":"synthetic-account","condition":"QUOTE_COMPARE_AT_COMMIT","proof":proof})
        }
        Op::InvalidateSupplement => {
            p.supplement = false;
            json!({"validity":"B_ADMISSION","cut":null})
        }
        Op::InvalidateVerification { dependency_digest } => {
            role(c, VERIFIER)?;
            ensure(dependency_digest == p.dependency_digest, "VERSION_CONFLICT")?;
            if p.verified || !dependency_wait_pending(db,c,p.cut.as_ref())? {
                p.amendment_plan = None;
            }
            p.verified = false;
            freeze_dependency(db, c, w, &mut p, "VERIFICATION_INVALIDATED")?;
            json!({"obligation":"VO-P1","status":"FROZEN_PENDING","cut":p.cut})
        }
        Op::Refresh => {
            let basis = upstream(db,c,&p);
            if let Err(reason) = &basis {
                if reason.starts_with("STORAGE_ERROR:") { return Err(reason.clone()); }
            }
            if basis.is_err() || !c.active_principals.contains(VERIFIER) {
                freeze_dependency(db,c,w,&mut p,"UPSTREAM_BASIS_INVALID")?;
            } else if p.contract_digest != cd {
                freeze(db, c, w, &mut p)?;
            }
            json!({"cut":p.cut})
        }
        Op::ConfirmCut { witness } => {
            role(c, "purchase-egress")?;
            let cut = p.cut.as_ref().ok_or("EVIDENCE_REQUIRED")?;
            let expected = digest(&serde_json::to_value(cut).map_err(|e| e.to_string())?)?;
            ensure(
                witness
                    == json!({"cutId":cut.cut_id,"cutDigest":expected,"minimumEpoch":cut.epoch,"senderFence":c.sender_fence.to_string()})
                    && c.verified_evidence.contains(&digest(&witness)?),
                "EVIDENCE_REQUIRED",
            )?;
            p.cut_confirmed = true;
            json!({"cutId":cut.cut_id,"status":"EFFECTIVE"})
        }
        Op::OpenDelivery { action_ref } => {
            let a = id(&json!({"ref":action_ref}), "ref")?.to_owned();
            let recovered=crate::reference_bridge::original_disposition_policy::recovered_delivery(db,c,w,&a)?;
            ensure(
                (mode == "ACCEPTED" || (recovered && mode=="CLOSING")) && p.delivery.is_none(),
                "VERSION_CONFLICT",
            )?;
            if !recovered {authority::business_deadline(db, c, w)?;}
            let evidence = delivery_evidence(db, c, w, &a)?;
            let id = object_id("purchase-delivery", &[w, &a, &evidence]);
            let until = crate::host::utc_from_seconds(utc_seconds(&c.now)? + 120);
            p.delivery = Some(Delivery {
                id: id.clone(),
                action: a,
                evidence,
                until: until.clone(),
                claimant: None,
                decision: None,
            });
            json!({"question":id,"decideBefore":until})
        }
        Op::Claim { question } => {
            role(c, ACCEPTOR)?;
            ensure(matches!(mode.as_str(), "ACCEPTED" | "CLOSING"), "DENIED")?;
            let q = p
                .delivery
                .as_mut()
                .filter(|q| q.id == question && q.decision.is_none())
                .ok_or("DENIED")?;
            ensure(c.now < q.until, "DECISION_EXPIRED")?;
            ensure(
                q.claimant
                    .as_ref()
                    .is_none_or(|holder| holder == &c.logical_client),
                "DENIED",
            )?;
            q.claimant = Some(c.logical_client.clone());
            json!({"question":question,"claimed":true})
        }
        Op::Decide { question, decision } => {
            role(c, ACCEPTOR)?;
            ensure(matches!(mode.as_str(), "ACCEPTED" | "CLOSING"), "DENIED")?;
            let q = p
                .delivery
                .as_mut()
                .filter(|q| {
                    q.id == question
                        && q.decision.is_none()
                        && q.claimant.as_ref() == Some(&c.logical_client)
                })
                .ok_or("DENIED")?;
            ensure(c.now < q.until, "DECISION_EXPIRED")?;
            if decision == Decision::Accept {
                ensure(
                    delivery_evidence(db, c, w, &q.action)? == q.evidence,
                    "EVIDENCE_REQUIRED",
                )?;
            }
            q.decision = Some(decision);
            json!({"question":question,"decision":decision,"acceptanceRef":(decision==Decision::Accept).then(||r(c,&question)),"evidenceRef":r(c,&q.evidence)})
        }
    };
    save(db, c, w, &p)?;
    Ok(result)
}

pub(crate) fn profile(db: &Connection, c: &C, w: &str) -> Result<bool> {
    Ok(work(db, c, w)?.2["purpose"] == PROFILE)
}

fn delivery_evidence(db: &Connection, c: &C, w: &str, a: &str) -> Result<String> {
    let (own, _, _, knowledge, _) = crate::recovery::action(db, c, a)?;
    ensure(own == w && knowledge == "CONFIRMED", "EVIDENCE_REQUIRED")?;
    db.query_row("SELECT o.observation_id FROM source_observations o JOIN attempts t ON t.tenant_id=o.tenant_id AND t.domain_id=o.domain_id AND t.attempt_id=json_extract(CAST(o.body AS TEXT),'$.attemptId') WHERE t.tenant_id=?1 AND t.domain_id=?2 AND t.action_id=?3 AND json_extract(CAST(o.body AS TEXT),'$.rawResponse.knowledge')='CONFIRMED' ORDER BY o.rowid LIMIT 1",
        params![c.tenant,c.domain,a],|row|row.get(0)).optional().map_err(sql)?.ok_or("EVIDENCE_REQUIRED".into())
}

pub(crate) fn acceptance(db: &Connection, c: &C, w: &str) -> Result<Option<Option<String>>> {
    if !profile(db, c, w)? {
        return Ok(None);
    }
    Ok(Some(
        load(db, c, w)?
            .and_then(|p| p.delivery)
            .filter(|q| q.decision == Some(Decision::Accept))
            .map(|q| q.id),
    ))
}

pub(crate) fn guard_legacy(db: &Connection, c: &C, cmd: &Value) -> Result<()> {
    let kind = text(cmd, "payloadType")?;
    if !matches!(kind, "CloseWork" | "RecordAcceptance") {
        return Ok(());
    }
    let payload = &cmd["payload"];
    let w = id(payload, "workRef")?;
    if !profile(db, c, w)? {
        return Ok(());
    }
    if kind == "RecordAcceptance" {
        return Err("S2_ORIGINAL_QUESTION_REQUIRED".into());
    }
    authority::write_work(db, c, w, "work.close")?;
    let mut p = load(db, c, w)?.ok_or("S2_ADOPTION_REQUIRED")?;
    if payload["phase"] == "BEGIN" {
        return freeze(db, c, w, &mut p);
    }
    ensure(
        p.cut_confirmed
            && p.delivery
                .as_ref()
                .is_some_and(|q| q.decision == Some(Decision::Accept)),
        "EVIDENCE_REQUIRED",
    )?;
    let running:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND admission<>'RETIRED')",params![c.tenant,c.domain,w],|row|row.get(0)).map_err(sql)?;
    ensure(!running, "EVIDENCE_REQUIRED")
}

pub(crate) fn check_observation(db: &Connection, c: &C, w: &str, response: &Value) -> Result<()> {
    if profile(db, c, w)? && response["knowledge"] == "CONFIRMED" {
        let p = load(db,c,w)?.ok_or("S2_ADOPTION_REQUIRED")?;
        let quote = p.readmitted.as_ref().map_or("1", |basis| basis.quote.as_str());
        ensure(
            response["amount"] == "21"
                && response["quoteRevision"] == quote
                && response["orderId"].as_str().is_some_and(ident),
            "INVALID_SOURCE_RESULT",
        )?;
    }
    Ok(())
}

pub(crate) fn check_bill(
    db: &Connection,
    c: &C,
    w: &str,
    reservation: &str,
    p: &Value,
) -> Result<()> {
    if !profile(db, c, w)? {
        return Ok(());
    }
    let dimension = text(p, "resourceDimension")?;
    let original = match dimension {
        "QUERY" => {
            let original:String=db.query_row("SELECT task_id FROM recovery_query_tasks WHERE tenant_id=?1 AND domain_id=?2 AND task_id=?3",
                params![c.tenant,c.domain,reservation],|r|r.get(0)).map_err(sql)?;
            original
        }
        "PURCHASE" => {
            let mut rows=db.prepare("SELECT action_id,body FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3").map_err(sql)?;
            let data = rows
                .query_map(params![c.tenant, c.domain, w], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
                })
                .map_err(sql)?;
            let mut original = None;
            for row in data {
                let (action, body) = row.map_err(sql)?;
                if object_id("reservation", &[&action, "PURCHASE", "TEST_CNY_FEN"]) == reservation {
                    let spec: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
                    original = Some(format!(
                        "p-{}",
                        crate::source::business_key(&spec["parameters"])?
                    ));
                    break;
                }
            }
            original.ok_or("INVALID_ORIGINAL_BILL")?
        }
        _ => return Err("INVALID_ORIGINAL_BILL".into()),
    };
    let record = format!("bill-{dimension}-{}", digest(&json!(original))?);
    ensure(
        id(p, "meterAuthority")? == "s2-source-meter"
            && id(p, "accountRef")? == "synthetic-account"
            && p["streamId"] == original
            && p["recordId"] == record
            && p["mode"] == "CUMULATIVE",
        "INVALID_ORIGINAL_BILL",
    )
}

pub(crate) fn query_terms(
    db: &Connection,
    c: &C,
    w: &str,
    action: &str,
) -> Result<(i64, Option<String>)> {
    if !profile(db, c, w)? {
        return Ok((1, None));
    }
    let at:String=db.query_row("SELECT json_extract(CAST(body AS TEXT),'$.admittedAt') FROM facts WHERE tenant_id=?1 AND domain_id=?2 AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='AdmitAttempt' AND json_extract(CAST(body AS TEXT),'$.command.payload.actionRef.objectId')=?3 AND json_extract(CAST(body AS TEXT),'$.command.payload.purpose')='EXECUTE' AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED' ORDER BY commit_seq LIMIT 1",params![c.tenant,c.domain,action],|r|r.get(0)).optional().map_err(sql)?.ok_or("EVIDENCE_REQUIRED")?;
    let until = crate::host::utc_from_seconds(utc_seconds(&at)? + 180);
    ensure(c.now < until, "RECOVERY_EXPIRED")?;
    Ok((2, Some(until)))
}

pub(crate) fn query_mapping(
    db: &Connection,
    c: &C,
    w: &str,
    spec: &Value,
    task: &str,
) -> Result<Option<Value>> {
    if !profile(db, c, w)? {
        return Ok(None);
    }
    let key = crate::source::business_key(&spec["parameters"])?;
    Ok(Some(
        json!({"businessKey":key,"requestId":format!("p-{key}"),"queryOccurrence":task}),
    ))
}

fn exact_parameters(p: &Purchase, spec: &Value) -> Result<()> {
    let quote = p.readmitted.as_ref().map_or("1", |basis| basis.quote.as_str());
    let expected = json!({"organizationId":spec["parameters"]["organizationId"], "requisitionId":"REQ-01",
        "approvedBatchId":"LOT-01","supplierId":"SUP-01","lineItems":[{"itemId":"SKU-01","quantity":p.projection["shortfall"],"unitPriceMinor":"3"}],
        "totalMinor":"21","currency":"TEST_CNY_FEN","expectedRequisitionRevision":quote});
    ensure(
        spec["parameters"] == expected
            && spec["parameters"]["organizationId"]
                .as_str()
                .is_some_and(ident),
        "INVALID_CONTRACT:S2 purchase",
    )
}

pub(crate) fn reserve(db: &Connection, c: &C, w: &str, spec: &Value) -> Result<bool> {
    if !profile(db, c, w)? {
        return Ok(false);
    }
    let p = load(db, c, w)?.ok_or("S2_ADOPTION_REQUIRED")?;
    ensure(
        p.contract_digest == digest(&work(db, c, w)?.2)?,
        "DEPENDENCY_STALE",
    )?;
    if let Some(basis) = &p.readmitted {
        ensure(basis.plan == plan_revision(db,c,w)? && basis.contract == contract_revision(db,c,w)?, "DEPENDENCY_STALE")?;
    }
    ensure(
        p.cut.is_none() && p.verified && c.active_principals.contains(VERIFIER),
        "VERIFICATION_UNSATISFIED",
    )?;
    upstream(db, c, &p)?;
    exact_parameters(&p, spec)?;
    let mut spec = spec.clone();
    let refs = spec
        .as_object_mut()
        .unwrap()
        .remove("approvalRefs")
        .ok_or("INVALID_CONTRACT")?;
    let (approval, approved, end) = p.approval.as_ref().ok_or("EVIDENCE_REQUIRED")?;
    ensure(
        c.active_principals.contains(APPROVER)
            && *end > c.now
            && *approved == digest(&spec)?
            && refs == json!([r(c, approval)]),
        "EVIDENCE_REQUIRED",
    )?;
    Ok(true)
}

pub(crate) fn admission(
    db: &Connection,
    c: &C,
    w: &str,
    spec: &Value,
) -> Result<Option<(Value, String)>> {
    execution_basis(db, c, w, spec, true)
}

pub(crate) fn protected_send_basis(
    db: &Connection,
    c: &C,
    w: &str,
    spec: &Value,
) -> Result<Option<(Value, String)>> {
    execution_basis(db, c, w, spec, false)
}

/// Absolute original business ceiling; issuing a short transport lease must
/// not turn now+10 into a replacement Work/approval/fact deadline.
pub(crate) fn first_send_business_basis(db:&Connection,c:&C,w:&str,spec:&Value)->Result<(Value,String)> {
    ensure(reserve(db,c,w,spec)?, "S2_ADOPTION_REQUIRED")?;
    let p=load(db,c,w)?.ok_or("S2_ADOPTION_REQUIRED")?;
    ensure(p.qualified && c.active_principals.contains(CERTIFIER),"SOURCE_CONDITION_REQUIRED")?;
    let until=upstream(db,c,&p)?.min(p.approval.as_ref().ok_or("EVIDENCE_REQUIRED")?.2.clone())
        .min(crate::authority::business_deadline(db,c,w)?);
    ensure(until>c.now,"DEPENDENCY_STALE")?;
    Ok((json!({"work":w,"epoch":p.readmitted.as_ref().map_or(0,|b|b.epoch).to_string(),"dependencyDigest":p.dependency_digest}),until))
}

fn execution_basis(
    db: &Connection,
    c: &C,
    w: &str,
    spec: &Value,
    require_admission_supplement: bool,
) -> Result<Option<(Value, String)>> {
    if !reserve(db, c, w, spec)? {
        return Ok(None);
    }
    let p = load(db, c, w)?.ok_or("S2_ADOPTION_REQUIRED")?;
    ensure(
        p.qualified && c.active_principals.contains(CERTIFIER),
        "SOURCE_CONDITION_REQUIRED",
    )?;
    ensure(!require_admission_supplement || p.supplement, "DEPENDENCY_STALE")?;
    let end = upstream(db, c, &p)?
        .min(p.approval.as_ref().unwrap().2.clone())
        .min(crate::host::utc_from_seconds(utc_seconds(&c.now)? + 10));
    ensure(end > c.now, "DEPENDENCY_STALE")?;
    Ok(Some((
        json!({"work":w,"epoch":p.readmitted.as_ref().map_or(0, |basis| basis.epoch).to_string(),"dependencyDigest":p.dependency_digest}),
        end,
    )))
}

pub(crate) fn recheck(db: &Connection, c: &C, w: &str, spec: &Value) -> Result<()> {
    if profile(db, c, w)? {
        reserve(db, c, w, spec)?;
        let p = load(db, c, w)?.ok_or("S2_ADOPTION_REQUIRED")?;
        ensure(
            p.qualified && c.active_principals.contains(CERTIFIER),
            "SOURCE_CONDITION_REQUIRED",
        )?;
    }
    Ok(())
}

pub(crate) fn handoff_cut(db:&Connection,c:&C,w:&str)->Result<()> {
    if profile(db,c,w)? {
        if let Some(mut state)=load(db,c,w)? { freeze(db,c,w,&mut state)?; }
    }
    Ok(())
}
pub(crate) fn handoff_cut_ready(db:&Connection,c:&C,w:&str)->Result<bool> {
    if !profile(db,c,w)? { return Ok(true); }
    Ok(load(db,c,w)?.is_some_and(|p|p.cut_confirmed))
}
