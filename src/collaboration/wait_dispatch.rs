use super::*;
use crate::{protocol::{parse_strict, typed_digest}, runtime_state};

const PERMISSION: &str = "wait.dispatch.receive";

pub(super) fn validate(payload: &Value) -> Result<()> {
    let digest = &payload["dispatchDigest"];
    if !reference(&payload["dispatchRef"])
        || !exact(digest, &["kind", "schemaVersion", "algorithm", "hex"])
        || digest["kind"] != "WAIT_DISPATCH" || digest["algorithm"] != "SHA-256"
        || digest["schemaVersion"] != "1" || !text(digest, "hex")?.as_bytes().iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        || text(digest, "hex")?.len() != 64
    {
        return Err("INVALID_CONTRACT:Wait dispatch".into());
    }
    Ok(())
}

pub(super) fn ticket(
    db: &Connection, c: &VerifiedContext, wait: &str, work: &str, body: &Value, version: i64,
) -> Result<Value> {
    let ready = oid("ready", &[wait]);
    let signal: String = db.query_row(
        "SELECT signal_id FROM wait_consumptions WHERE tenant_id=?1 AND domain_id=?2 AND ready_id=?3",
        params![c.tenant, c.domain, ready], |row| row.get(0),
    ).map_err(sql)?;
    let mut value = json!({"dispatchRef":r(c,&ready),"waitRef":r(c,wait),"workRef":r(c,work),
        "signalRef":r(c,&signal),"waitRevision":version.to_string(),"contractRevision":body["contractRevision"],
        "generation":body["generation"],"conditionVersion":body["conditionVersion"],"notAfter":body["deadline"]});
    value["dispatchDigest"] = typed_digest("WAIT_DISPATCH", &value)?;
    Ok(value)
}

pub(super) fn receipt(db: &Connection, c: &VerifiedContext, wait: &str) -> Result<Option<Value>> {
    let bytes: Option<Vec<u8>> = db.query_row(
        "SELECT body FROM collaboration_wait_receipts WHERE tenant_id=?1 AND domain_id=?2 AND ready_id=?3",
        params![c.tenant, c.domain, oid("ready", &[wait])], |row| row.get(0),
    ).optional().map_err(sql)?;
    bytes.as_deref().map(parse_strict).transpose()
}

pub(super) fn receive(db: &Connection, c: &VerifiedContext, cmd: &Value) -> Result<Value> {
    let payload = &cmd["payload"];
    let wait = id(payload, "waitRef")?;
    let (_, _, _, work, deadline, state, body, version) = runtime_state::wait(db, c, wait)?;
    crate::authority::write_work(db, c, &work, PERMISSION)?;
    revision(cmd, "wait", wait, version)?;
    if state != "CONSUMED" {
        return Err("WAIT_NOT_CONSUMED".into());
    }
    let dispatch = ticket(db, c, wait, &work, &body, version)?;
    if payload["dispatchRef"] != dispatch["dispatchRef"] || payload["dispatchDigest"] != dispatch["dispatchDigest"] {
        return Err("WAIT_DISPATCH_MISMATCH".into());
    }
    if let Some(original) = receipt(db, c, wait)? {
        return Ok(original);
    }
    let (mode, current_revision): (String, i64) = db.query_row(
        "SELECT d.mode,w.contract_revision FROM domain_state d JOIN work_items w USING(tenant_id,domain_id)
         WHERE d.tenant_id=?1 AND d.domain_id=?2 AND w.work_id=?3",
        params![c.tenant, c.domain, work], |row| Ok((row.get(0)?,row.get(1)?)),
    ).map_err(sql)?;
    if mode != "SERVING" || !crate::authority::allowed(db, c)? {
        return Err("DOMAIN_EXECUTION_DENIED".into());
    }
    let signal = id(&dispatch, "signalRef")?;
    if work::work(db, c, &work)?.0 != "ACCEPTED" || c.now >= deadline
        || current_revision != qty(&body, "contractRevision")?
        || blocked_wait(db, c, wait)? || !runtime_state::matching(db, c, &body, signal)?
    {
        return Err("WAIT_DISPATCH_STALE".into());
    }
    crate::authority::business_deadline(db, c, &work)?;
    let ready = id(&dispatch, "dispatchRef")?;
    let changed = db.execute(
        "UPDATE ready_items SET state='DONE',revision=revision+1
         WHERE tenant_id=?1 AND domain_id=?2 AND ready_id=?3 AND state='READY'",
        params![c.tenant,c.domain,ready],
    ).map_err(sql)?;
    if changed != 1 {
        return Err("STORAGE_ERROR:Wait dispatch state".into());
    }
    let result = json!({"dispatchRef":dispatch["dispatchRef"],"dispatchDigest":dispatch["dispatchDigest"],
        "receiptRef":r(c,&oid("wait-receipt",&[ready])),"workRef":dispatch["workRef"],"waitRef":dispatch["waitRef"],
        "signalRef":dispatch["signalRef"],"receiverRef":r(c,&c.principal),"receivedAt":c.now});
    // The reference runtime's transactional wake inbox. External effects keep their own Action identity.
    runtime_state::audit(db, c, "WAIT_SUCCESSOR_EXECUTED", ready, &result)?;
    db.execute("INSERT INTO collaboration_wait_receipts VALUES(?1,?2,?3,?4)",
        params![c.tenant,c.domain,ready,canonical(&result)?]).map_err(sql)?;
    Ok(result)
}
