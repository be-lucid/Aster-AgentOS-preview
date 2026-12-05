//! Optional shared prepayment; native steps remain the original authoritative calls.
use crate::{
    VerifiedContext,
    protocol::{canonical, object_id as oid},
    work::*,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
type Result<T> = std::result::Result<T, String>;

fn counts(db: &Connection, c: &VerifiedContext, g: &str) -> Result<(i64, i64)> {
    db.query_row("SELECT count(*),coalesce(sum(n.state='DONE'),0) FROM native_model_budget_members m JOIN runtime_native_operations n USING(tenant_id,domain_id,operation_id) WHERE m.tenant_id=?1 AND m.domain_id=?2 AND m.group_id=?3",params![c.tenant,c.domain,g],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)
}
pub(crate) fn snapshot(db: &Connection, c: &VerifiedContext, g: &str) -> Result<Value> {
    crate::runtime_state::current(db, c, "native.budget")?;
    let work:String=db.query_row("SELECT work_id FROM native_model_budgets WHERE tenant_id=?1 AND domain_id=?2 AND group_id=?3",params![c.tenant,c.domain,g],|r|r.get(0)).map_err(sql)?;
    crate::authority::write_work(db,c,&work,"native.budget")?;
    let(body,state,reservation):(Vec<u8>,String,String)=db.query_row("SELECT body,state,reservation_id FROM native_model_budgets WHERE tenant_id=?1 AND domain_id=?2 AND group_id=?3",params![c.tenant,c.domain,g],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(sql)?;
    let mut value: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    let (admitted, done) = counts(db, c, g)?;
    let(charged,finality):(i64,bool)=db.query_row("SELECT confirmed,finality FROM reservations WHERE tenant_id=?1 AND domain_id=?2 AND reservation_id=?3",params![c.tenant,c.domain,reservation],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
    let last:Option<Vec<u8>>=db.query_row("SELECT body FROM usage_observations WHERE tenant_id=?1 AND domain_id=?2 AND meter='native-call-meter' AND account='deepseek-dev' AND stream=?3 ORDER BY revision DESC LIMIT 1",params![c.tenant,c.domain,g],|r|r.get(0)).optional().map_err(sql)?;
    value["state"] = json!(state);
    value["admittedCalls"] = json!(admitted.to_string());
    value["knownCalls"] = json!(done.to_string());
    value["charged"] = json!(charged.to_string());
    value["finality"] = json!(finality);
    value["lastUsage"] = last
        .map(|v| serde_json::from_slice(&v).map_err(|e| e.to_string()))
        .transpose()?
        .unwrap_or(Value::Null);
    Ok(value)
}
pub(crate) fn open(
    db: &mut Connection,
    c: &VerifiedContext,
    w: &str,
    g: &str,
    maximum: i64,
) -> Result<Value> {
    crate::runtime_state::current(db, c, "native.budget")?;
    crate::authority::write_work(db, c, w, "native.budget")?;
    crate::authority::business_deadline(db, c, w)?;
    if g.is_empty()
        || g.len() > 128
        || !g.as_bytes()[0].is_ascii_alphanumeric()
        || !g
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
        || !(1..=128).contains(&maximum)
    {
        return Err("INVALID_CONTRACT".into());
    }
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(sql)?;
    let existing:Option<(String,String,i64,Vec<u8>)>=tx.query_row("SELECT work_id,logical_client_id,maximum_calls,body FROM native_model_budgets WHERE tenant_id=?1 AND domain_id=?2 AND group_id=?3",params![c.tenant,c.domain,g],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(sql)?;
    if let Some((work, client, limit, body)) = existing {
        if work != w || client != c.logical_client || limit != maximum {
            return Err("IDEMPOTENCY_CONFLICT".into());
        }
        return serde_json::from_slice(&body).map_err(|e| e.to_string());
    }
    let(mode,watermark):(String,Option<String>)=tx.query_row("SELECT mode,(SELECT watermark_utc FROM clock_observed WHERE tenant_id=?1 AND domain_id=?2) FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",params![c.tenant,c.domain],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
    if mode != "SERVING"
        || watermark.is_some_and(|t| c.now < t)
        || !crate::authority::allowed(&tx, c)?
    {
        return Err("DOMAIN_EXECUTION_DENIED".into());
    }
    crate::federation::admission(&tx, c, w)?;
    let (state, _, contract) = work(&tx, c, w)?;
    if state != "ACCEPTED" || text(&contract, "deadline")? <= c.now.as_str() {
        return Err("DENIED".into());
    }
    let occupied:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM native_model_budgets WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3) OR EXISTS(SELECT 1 FROM runtime_native_operations n JOIN run_bindings b USING(tenant_id,domain_id,binding_id) WHERE n.tenant_id=?1 AND n.domain_id=?2 AND b.work_id=?3 AND n.kind='MODEL')",params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)?;
    if occupied {
        return Err("CONFLICT_HELD".into());
    }
    let allocation = oid("allocation", &[w, "MODEL", "TEST_UNITS"]);
    let reservation = oid("native-model-budget", &[g]);
    let (mut balance, _) = budget(&tx, c, &allocation)?;
    balance.reserve(maximum)?;
    save_budget(&tx, c, &allocation, &balance)?;
    tx.execute(
        "INSERT INTO reservations VALUES(?1,?2,?3,?4,?5,0,-1,0,'',NULL,NULL,NULL,NULL,0)",
        params![c.tenant, c.domain, reservation, allocation, maximum],
    )
    .map_err(sql)?;
    let result = json!({"groupRef":r(c,g),"workRef":r(c,w),"reservationRef":r(c,&reservation),"maximum":maximum.to_string(),"profile":"DEV_CALL_COUNT_NOT_PROVIDER_CURRENCY"});
    tx.execute(
        "INSERT INTO native_model_budgets VALUES(?1,?2,?3,?4,?5,?6,?7,'ACTIVE',?8)",
        params![
            c.tenant,
            c.domain,
            g,
            w,
            c.logical_client,
            reservation,
            maximum,
            canonical(&result)?
        ],
    )
    .map_err(sql)?;
    crate::runtime_state::audit(&tx, c, "NATIVE_MODEL_BUDGET_OPENED", g, &result)?;
    tx.commit().map_err(sql)?;
    Ok(result)
}
pub(crate) fn admission_group(
    db: &Connection,
    c: &VerifiedContext,
    w: &str,
) -> Result<Option<String>> {
    crate::federation::admission(db, c, w)?;
    let value:Option<(String,String,i64)>=db.query_row("SELECT group_id,state,maximum_calls FROM native_model_budgets WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,w],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sql)?;
    if let Some((g, state, maximum)) = value {
        if state != "ACTIVE" {
            return Err("MODEL_BUDGET_FINAL".into());
        }
        if counts(db, c, &g)?.0 >= maximum {
            return Err("QUOTA_EXCEEDED".into());
        }
        return Ok(Some(g));
    }
    Ok(None)
}
pub(crate) fn usage(
    db: &Connection,
    c: &VerifiedContext,
    g: &str,
    count: i64,
    finality: bool,
) -> Result<Value> {
    let(reservation,maximum):(String,i64)=db.query_row("SELECT reservation_id,maximum_calls FROM native_model_budgets WHERE tenant_id=?1 AND domain_id=?2 AND group_id=?3",params![c.tenant,c.domain,g],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
    let record = oid(
        "native-budget-bill",
        &[
            g,
            &if finality {
                "final".to_owned()
            } else {
                count.to_string()
            },
        ],
    );
    let revision = if finality { maximum + 1 } else { count };
    Ok(
        json!({"meterAuthority":r(c,"native-call-meter"),"accountRef":r(c,"deepseek-dev"),"resourceDimension":"MODEL","unit":"TEST_UNITS","billableInvocationRef":r(c,&reservation),"streamId":g,"recordId":record,"revision":revision.to_string(),"mode":"CUMULATIVE","amount":count.to_string(),"finalFlag":finality,"evidenceRef":r(c,&record)}),
    )
}
pub(crate) fn observe_member(db: &Connection, c: &VerifiedContext, op: &str) -> Result<bool> {
    let group:Option<String>=db.query_row("SELECT group_id FROM native_model_budget_members WHERE tenant_id=?1 AND domain_id=?2 AND operation_id=?3",params![c.tenant,c.domain,op],|r|r.get(0)).optional().map_err(sql)?;
    if let Some(g) = group {
        record(db, c, &usage(db, c, &g, counts(db, c, &g)?.1, false)?, op)?;
        return Ok(true);
    }
    Ok(false)
}
fn record(db: &Connection, c: &VerifiedContext, p: &Value, request: &str) -> Result<()> {
    let evidence = id(p, "evidenceRef")?;
    let mut meter = c.clone();
    meter.verified_evidence.insert(evidence.into());
    meter.meter_observations.insert(evidence.into(), p.clone());
    crate::work::execute(
        db,
        &json!({"payloadType":"RecordUsage","payload":p,"requestId":request}),
        &meter,
    )?;
    Ok(())
}
pub(crate) fn validate_usage(db: &Connection, c: &VerifiedContext, p: &Value) -> Result<()> {
    let group:Option<(String,String)>=db.query_row("SELECT group_id,state FROM native_model_budgets WHERE tenant_id=?1 AND domain_id=?2 AND reservation_id=?3",params![c.tenant,c.domain,id(p,"billableInvocationRef")?],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?;
    if let Some((g, state)) = group {
        let (admitted, done) = counts(db, c, &g)?;
        if p["mode"] != "CUMULATIVE"
            || p["streamId"] != g
            || p["meterAuthority"] != r(c, "native-call-meter")
            || p["accountRef"] != r(c, "deepseek-dev")
            || p.get("correctionOf").is_some()
            || qty(p, "amount")? > done
        {
            return Err("INVALID_CONTRACT".into());
        }
        if p["finalFlag"] == true
            && (!matches!(state.as_str(), "FINALIZING" | "FINAL")
                || admitted != done
                || qty(p, "amount")? != done)
        {
            return Err("EVIDENCE_REQUIRED".into());
        }
    }
    Ok(())
}
pub(crate) fn finalize(db: &mut Connection, c: &VerifiedContext, g: &str) -> Result<Value> {
    crate::runtime_state::current(db, c, "native.budget")?;
    if !c.permissions.contains("usage.observe") {
        return Err("DENIED".into());
    }
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(sql)?;
    let(w,state):(String,String)=tx.query_row("SELECT work_id,state FROM native_model_budgets WHERE tenant_id=?1 AND domain_id=?2 AND group_id=?3",params![c.tenant,c.domain,g],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
    crate::authority::write_work(&tx, c, &w, "native.budget")?;
    if state == "FINAL" {
        return snapshot(&tx, c, g);
    }
    let (admitted, done) = counts(&tx, c, g)?;
    let active:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM run_bindings b LEFT JOIN runtime_run_heads h USING(tenant_id,domain_id,binding_id) WHERE b.tenant_id=?1 AND b.domain_id=?2 AND b.work_id=?3 AND (h.slot_state IS NULL OR h.slot_state<>'RELEASED'))",params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)?;
    let waiting:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM waits WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND state IN('WAITING','READY'))",params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)?;
    if admitted != done || active || waiting {
        return Err("EVIDENCE_REQUIRED".into());
    }
    tx.execute("UPDATE native_model_budgets SET state='FINALIZING' WHERE tenant_id=?1 AND domain_id=?2 AND group_id=?3",params![c.tenant,c.domain,g]).map_err(sql)?;
    record(
        &tx,
        c,
        &usage(&tx, c, g, done, true)?,
        &oid("native-budget-final", &[g]),
    )?;
    tx.execute("UPDATE native_model_budgets SET state='FINAL' WHERE tenant_id=?1 AND domain_id=?2 AND group_id=?3",params![c.tenant,c.domain,g]).map_err(sql)?;
    let result = snapshot(&tx, c, g)?;
    crate::runtime_state::audit(&tx, c, "NATIVE_MODEL_BUDGET_FINAL", g, &result)?;
    tx.commit().map_err(sql)?;
    Ok(result)
}
