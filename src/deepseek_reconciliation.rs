//! Manual disposition for a DeepSeek completion whose result B did not receive.
use super::{Result, audit, current};
use crate::{
    VerifiedContext,
    protocol::{canonical, hash_bytes, object_id as oid},
    work::{r, sql, text},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub enum Action<'a> {
    Hold(&'a Value, &'a BTreeSet<String>),
    Status,
    Bill(&'a Value, &'a BTreeSet<String>),
}

pub(crate) fn install(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS native_deepseek_holds(
            tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, operation_id TEXT NOT NULL,
            account_id TEXT NOT NULL, completion_id TEXT NOT NULL, hold BLOB NOT NULL,
            PRIMARY KEY(tenant_id,domain_id,operation_id),
            UNIQUE(tenant_id,domain_id,completion_id),
            FOREIGN KEY(tenant_id,domain_id,operation_id) REFERENCES runtime_native_operations,
            FOREIGN KEY(tenant_id,domain_id,operation_id) REFERENCES reservations);
         CREATE TABLE IF NOT EXISTS native_deepseek_bills(
            tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, operation_id TEXT NOT NULL,
            account_id TEXT NOT NULL, bill_id TEXT NOT NULL, receipt BLOB NOT NULL, usage BLOB NOT NULL,
            PRIMARY KEY(tenant_id,domain_id,operation_id),
            UNIQUE(tenant_id,domain_id,account_id,bill_id),
            FOREIGN KEY(tenant_id,domain_id,operation_id) REFERENCES native_deepseek_holds);",
    ).map_err(sql)
}

pub(crate) fn guard_generic_usage(db: &Connection, c: &VerifiedContext, operation: &str) -> Result<()> {
    let held: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM native_deepseek_holds
          WHERE tenant_id=?1 AND domain_id=?2 AND operation_id=?3)",
        params![c.tenant, c.domain, operation], |row| row.get(0),
    ).map_err(sql)?;
    if held { return Err("ORIGINAL_PROVIDER_RECEIPT_REQUIRED".into()); }
    Ok(())
}

pub(crate) fn close_context(db: &Connection, c: &VerifiedContext, payload: &Value) -> Result<VerifiedContext> {
    let mut context = c.clone();
    if payload["phase"] != "FINALIZE" { return Ok(context); }
    let work = crate::work::id(payload, "workRef")?;
    let basis = payload["basisRefs"].as_array().ok_or("INVALID_CONTRACT")?;
    let mut requested: BTreeSet<&str> = basis.iter().filter_map(|item| item["objectId"].as_str())
        .filter(|id| id.starts_with("deepseek-hold:")).collect();
    if requested.is_empty() {
        return Ok(context);
    }
    let mut statement = db.prepare(
        "SELECT h.operation_id,h.hold FROM native_deepseek_holds h
         JOIN runtime_native_operations n USING(tenant_id,domain_id,operation_id)
         JOIN run_bindings b USING(tenant_id,domain_id,binding_id)
         WHERE h.tenant_id=?1 AND h.domain_id=?2 AND b.work_id=?3"
    ).map_err(sql)?;
    let holds = statement.query_map(params![c.tenant,c.domain,work],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))).map_err(sql)?;
    for row in holds {
        let (operation, body) = row.map_err(sql)?;
        let evidence: Value = serde_json::from_slice(&body).map_err(|_| "INVALID_DEEPSEEK_HOLD")?;
        let digest = hash_bytes(&canonical(&json!({"operationRef":r(c,&operation),"evidence":evidence}))?);
        let id = format!("deepseek-hold:{digest}");
        if requested.remove(id.as_str()) {
            context.verified_evidence.insert(id.clone());
            context.approved_payloads.insert(id, hash_bytes(&canonical(payload)?));
        }
    }
    if !requested.is_empty() { return Err("EVIDENCE_REQUIRED".into()); }
    Ok(context)
}

fn hex_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn completion_id(value: &str) -> bool {
    value.len() == 36 && value.bytes().enumerate().all(|(i, b)| {
        if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() }
    }) && value == value.to_ascii_lowercase()
}

fn label(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 &&
        value.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

pub(crate) fn execute(db: &mut Connection, c: &VerifiedContext, operation: &str, action: Action<'_>) -> Result<Value> {
    let permission = match action {
        Action::Hold(..) => "native.deepseek.hold",
        Action::Bill(..) => "native.deepseek.bill",
        Action::Status if c.permissions.contains("native.deepseek.hold") => "native.deepseek.hold",
        Action::Status => "native.deepseek.bill",
    };
    current(db, c, permission)?;
    if !c.active_principals.contains(&c.principal) {
        return Err("DENIED".into());
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(sql)?;
    let identity: Option<(String, String, String, String, String, i64, i64)> = tx.query_row(
        "SELECT b.work_id,n.fingerprint,o.obligation_id,o.owner,w.commitment,r.finality,r.source_revision
         FROM runtime_native_operations n JOIN run_bindings b USING(tenant_id,domain_id,binding_id)
         JOIN reservations r USING(tenant_id,domain_id,reservation_id)
         JOIN allocations a USING(tenant_id,domain_id,allocation_id)
         JOIN work_items w ON w.tenant_id=b.tenant_id AND w.domain_id=b.domain_id AND w.work_id=b.work_id
         JOIN obligations o ON o.tenant_id=b.tenant_id AND o.domain_id=b.domain_id AND o.work_id=b.work_id
         WHERE n.tenant_id=?1 AND n.domain_id=?2 AND n.operation_id=?3
         AND n.state='UNKNOWN' AND n.kind='MODEL' AND n.reservation_id=n.operation_id
         AND json_extract(CAST(n.request_body AS TEXT),'$.modelRef.objectId')='deepseek-flash'
         AND json_extract(CAST(n.request_body AS TEXT),'$.providerProfile') IS NULL
         AND a.work_id=b.work_id AND a.dimension='MODEL' AND a.unit='TEST_UNITS'
         AND r.maximum=1 AND o.obligation_id='owner:'||b.work_id AND o.status<>'RESOLVED'",
        params![c.tenant,c.domain,operation],
        |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?,row.get(6)?)),
    ).optional().map_err(sql)?;
    let (work, fingerprint, obligation, owner, commitment, finality, source_revision) =
        identity.ok_or("NOT_VISIBLE")?;
    if c.principal != owner {
        return Err("NOT_VISIBLE".into());
    }
    let existing: Option<Vec<u8>> = tx.query_row(
        "SELECT hold FROM native_deepseek_holds WHERE tenant_id=?1 AND domain_id=?2 AND operation_id=?3",
        params![c.tenant,c.domain,operation], |row| row.get(0),
    ).optional().map_err(sql)?;
    let mut bill: Option<(Vec<u8>, Vec<u8>)> = tx.query_row(
        "SELECT receipt,usage FROM native_deepseek_bills WHERE tenant_id=?1 AND domain_id=?2 AND operation_id=?3",
        params![c.tenant,c.domain,operation], |row| Ok((row.get(0)?,row.get(1)?)),
    ).optional().map_err(sql)?;
    let hold = if let Action::Hold(evidence, trusted) = action {
        let completion = text(evidence, "completionId")?;
        let account = text(evidence, "accountId")?;
        let response_digest = text(evidence, "responseSha256")?;
        if evidence != &json!({"completionId":completion,"accountId":account,"responseSha256":response_digest,
            "fingerprint":fingerprint,"reservationRef":r(c,operation),"ownerRef":r(c,&owner),
            "obligationRef":r(c,&obligation)})
            || !completion_id(completion) || !label(account) || !hex_digest(response_digest)
        {
            return Err("INVALID_DEEPSEEK_HOLD".into());
        }
        let body = canonical(evidence)?;
        if let Some(previous) = existing {
            if previous != body { return Err("DISPUTED".into()); }
        } else {
            let binding_digest = hash_bytes(&canonical(&json!({
                "operationRef":r(c,operation),"evidence":evidence
            }))?);
            if !trusted.contains(&binding_digest) { return Err("EVIDENCE_REQUIRED".into()); }
            if finality != 0 || source_revision != -1 { return Err("INVALID_DEEPSEEK_HOLD".into()); }
            let inserted = tx.execute(
                "INSERT INTO native_deepseek_holds VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT DO NOTHING",
                params![c.tenant,c.domain,operation,account,completion,body],
            ).map_err(sql)?;
            if inserted != 1 { return Err("DISPUTED".into()); }
            audit(&tx, c, "DEEPSEEK_MANUAL_HOLD", operation, evidence)?;
        }
        evidence.clone()
    } else {
        serde_json::from_slice(&existing.ok_or("NOT_VISIBLE")?).map_err(|_| "INVALID_DEEPSEEK_HOLD")?
    };
    if let Action::Bill(receipt, trusted) = action {
        let bill_id = text(receipt, "billId")?;
        let account = text(&hold, "accountId")?;
        if receipt != &json!({"kind":"FINAL_REQUEST_BILL","provider":"DeepSeek","operationRef":r(c,operation),
            "reservationRef":r(c,operation),"completionId":hold["completionId"],"accountId":account,
            "billId":bill_id,"final":true,"unit":"TEST_UNITS","amount":"1"})
            || !label(bill_id)
        {
            return Err("INVALID_DEEPSEEK_BILL".into());
        }
        let body = canonical(receipt)?;
        if let Some((previous, _)) = &bill {
            if previous != &body { return Err("DISPUTED".into()); }
        } else {
            if !trusted.contains(&hash_bytes(&body)) { return Err("EVIDENCE_REQUIRED".into()); }
            if finality != 0 || source_revision != -1 { return Err("DISPUTED".into()); }
            let used: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM native_deepseek_bills
                 WHERE tenant_id=?1 AND domain_id=?2 AND account_id=?3 AND bill_id=?4)",
                params![c.tenant,c.domain,account,bill_id], |row| row.get(0),
            ).map_err(sql)?;
            if used { return Err("DISPUTED".into()); }
            let record_id = oid("deepseek-bill", &[account, bill_id]);
            let p = json!({"meterAuthority":r(c,"deepseek-reconciliation-meter"),"accountRef":r(c,account),
                "resourceDimension":"MODEL","unit":"TEST_UNITS","billableInvocationRef":r(c,operation),
                "streamId":"deepseek-original-bill","recordId":record_id,"revision":"1","mode":"CUMULATIVE",
                "amount":"1","finalFlag":true,"evidenceRef":r(c,&record_id)});
            let mut meter = c.clone();
            meter.permissions.insert("usage.observe".into());
            meter.verified_evidence.insert(record_id.clone());
            meter.meter_observations.insert(record_id, p.clone());
            let usage = crate::work::execute(&tx, &json!({
                "payloadType":"RecordUsage","requestId":operation,"payload":p
            }), &meter)?;
            let usage_body = canonical(&usage)?;
            tx.execute("INSERT INTO native_deepseek_bills VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![c.tenant,c.domain,operation,account,bill_id,body,usage_body]).map_err(sql)?;
            audit(&tx, c, "DEEPSEEK_ORIGINAL_BILL", operation, receipt)?;
            bill = Some((body, usage_body));
        }
    }
    let usage = bill.as_ref().map(|(_, usage)| serde_json::from_slice::<Value>(usage))
        .transpose().map_err(|_| "INVALID_DEEPSEEK_BILL")?;
    tx.commit().map_err(sql)?;
    Ok(json!({"operationRef":r(c,operation),"workRef":r(c,&work),"workCommitment":commitment,
        "currentOwnerRef":r(c,&owner),"hold":hold,"resultState":"UNKNOWN","sendAllowed":false,
        "closeBasisRef":r(c,&format!("deepseek-hold:{}",hash_bytes(&canonical(
            &json!({"operationRef":r(c,operation),"evidence":hold}))?))),
        "billState":if usage.is_some() {"SETTLED"} else {"HELD"},"usage":usage}))
}
