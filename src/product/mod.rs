//! D5 input ownership and explicit human/evidence/acceptance authority.
pub(crate) mod decisions;
mod evaluation;
mod inputs;
mod views;
pub(crate) mod portfolio;
use crate::{
    VerifiedContext,
    protocol::{canonical, hash_bytes, object_id as oid, typed_digest},
    work::*,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
type Result<T> = std::result::Result<T, String>;
/// Disposition of an existing delivery question is allowed while draining or
/// recovering; new approvals and new questions still require SERVING.
pub(crate) fn original_disposition(
    db: &Connection,
    c: &VerifiedContext,
    cmd: &Value,
) -> Result<bool> {
    let kind = text(cmd, "payloadType")?;
    if !matches!(kind, "ClaimHumanWork" | "HumanDecide" | "RecordAcceptance") {
        return Ok(false);
    }
    let mode: String = db
        .query_row(
            "SELECT mode FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
            params![c.tenant, c.domain],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if !matches!(mode.as_str(), "DRAINING" | "RECOVERY_ONLY") {
        return Ok(false);
    }
    if kind == "RecordAcceptance" {
        let p = &cmd["payload"];
        return db.query_row("SELECT EXISTS(SELECT 1 FROM evaluations e JOIN work_items w USING(tenant_id,domain_id,work_id) WHERE e.tenant_id=?1 AND e.domain_id=?2 AND e.work_id=?3 AND e.evaluation_id=?4 AND e.contract_revision=w.contract_revision AND w.commitment IN('ACCEPTED','CLOSING'))",params![c.tenant,c.domain,id(p,"workRef")?,id(p,"evaluationRef")?],|r|r.get(0)).map_err(sql);
    }
    db.query_row("SELECT EXISTS(SELECT 1 FROM human_work_items h JOIN work_items w USING(tenant_id,domain_id,work_id) WHERE h.tenant_id=?1 AND h.domain_id=?2 AND h.human_work_id=?3 AND h.question_type='ACCEPT_DELIVERY' AND h.contract_revision=w.contract_revision AND h.state IN('OPEN','CLAIMED') AND w.commitment IN('ACCEPTED','CLOSING'))",params![c.tenant,c.domain,id(&cmd["payload"],"humanWorkRef")?],|r|r.get(0)).map_err(sql)
}
pub(crate) fn permission(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "CaptureInput" => "input.capture",
        "RouteInput" => "work.participate",
        "ShareInput" => "input.share",
        "CorrectRoute" => "input.correct",
        "ClaimHumanWork" => "human.claim",
        "HumanDecide" => "human.decide",
        "AppendEvidence" => "evidence.append",
        "EvaluateCriteria" => "criteria.evaluate",
        "RecordAcceptance" => "delivery.accept",
        _ => return None,
    })
}
fn current(db: &Connection, c: &VerifiedContext, permission: &str) -> Result<()> {
    if !c.can_read_results || !c.permissions.contains(permission) {
        return Err("DENIED".into());
    }
    let (generation, mode): (i64, String) = db
        .query_row(
            "SELECT writer_generation,mode FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
            params![c.tenant, c.domain],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(sql)?;
    if generation != c.writer_generation {
        return Err("WRITER_FENCED".into());
    }
    if permission != "workbench.read" && mode != "SERVING" {
        return Err("DOMAIN_NOT_SERVING".into());
    }
    Ok(())
}
pub(crate) fn read_work(
    db: &Connection,
    c: &VerifiedContext,
    w: &str,
) -> Result<(String, i64, Value)> {
    let value = work(db, c, w)?;
    if value.2["ownerRef"] != r(c, &c.principal) && !c.permissions.contains("work.read.all") {
        return Err("DENIED".into());
    }
    Ok(value)
}
fn contract_version(db: &Connection, c: &VerifiedContext, w: &str) -> Result<i64> {
    db.query_row("SELECT contract_revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)
}
pub(crate) fn fresh(db: &Connection, c: &VerifiedContext, a: &Value, purpose: &str) -> Result<()> {
    let aid = id(a, "ref")?;
    let witness = c.artifact_witnesses.get(aid).ok_or("EVIDENCE_REQUIRED")?;
    if witness["artifactRef"] != *a
        || witness["purpose"] != purpose
        || witness["available"] != true
        || a["ref"] != r(c, aid)
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let valid:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM artifacts WHERE tenant_id=?1 AND domain_id=?2 AND artifact_id=?3 AND digest=?4 AND bytes=?5 AND storage_version=?6 AND media_type=?7 AND purpose=?8 AND state='AVAILABLE')",params![c.tenant,c.domain,aid,text(&a["digest"],"hex")?,qty(a,"sizeBytes")?,text(a,"storageVersion")?,text(a,"mediaType")?,purpose],|r|r.get(0)).map_err(sql)?;
    let access:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM artifact_access WHERE tenant_id=?1 AND domain_id=?2 AND artifact_id=?3 AND principal_id=?4 AND purpose=?5)",params![c.tenant,c.domain,aid,c.principal,purpose],|r|r.get(0)).map_err(sql)?;
    if !valid || !access && !c.permissions.contains("artifact.read.all") {
        return Err("DENIED".into());
    }
    Ok(())
}
pub(crate) fn publish(
    db: &mut Connection,
    c: &VerifiedContext,
    a: &Value,
    purpose: &str,
) -> Result<()> {
    current(db, c, "input.publish")?;
    let aid = id(a, "ref")?;
    let witness = c.artifact_witnesses.get(aid).ok_or("EVIDENCE_REQUIRED")?;
    if witness["artifactRef"] != *a
        || witness["available"] != true
        || witness["purpose"] != purpose
        || a["digest"]["kind"] != "ARTIFACT_CONTENT"
        || qty(a, "sizeBytes")? > 1_048_576
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(sql)?;
    tx.execute(
        "INSERT OR IGNORE INTO artifacts VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,'AVAILABLE',0)",
        params![
            c.tenant,
            c.domain,
            aid,
            text(&a["digest"], "hex")?,
            qty(a, "sizeBytes")?,
            text(a, "mediaType")?,
            text(a, "storageVersion")?,
            purpose,
            c.principal
        ],
    )
    .map_err(sql)?;
    tx.execute(
        "INSERT OR IGNORE INTO artifact_access VALUES(?1,?2,?3,?4,?5)",
        params![c.tenant, c.domain, aid, c.principal, purpose],
    )
    .map_err(sql)?;
    if c.permissions.contains("artifact.output.publish") {
        let w = id(witness, "workRef")?;
        let (_, _, contract) = read_work(&tx, c, w)?;
        if contract["purpose"] != purpose {
            return Err("DENIED".into());
        }
        tx.execute(
            "INSERT OR IGNORE INTO artifact_access VALUES(?1,?2,?3,?4,?5)",
            params![c.tenant, c.domain, aid, id(&contract, "ownerRef")?, purpose],
        )
        .map_err(sql)?;
    }
    fresh(&tx, c, a, purpose)?;
    tx.commit().map_err(sql)
}
pub(crate) fn execute(db: &Connection, command: &Value, c: &VerifiedContext) -> Result<Value> {
    match text(command, "payloadType")? {
        "CaptureInput" | "RouteInput" | "ShareInput" | "CorrectRoute" => {
            inputs::execute(db, command, c)
        }
        "ClaimHumanWork" | "HumanDecide" => decisions::execute(db, command, c),
        _ => evaluation::execute(db, command, c),
    }
}
pub(crate) use decisions::action_approval;
pub(crate) use decisions::open;
pub(crate) use evaluation::accepted;
pub(crate) use evaluation::{evaluate as adaptive_evaluate, evidence as adaptive_evidence};
pub(crate) use inputs::adopt;
pub(crate) use views::snapshot;
