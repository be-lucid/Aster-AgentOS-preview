//! D4 durable waits, current context references and typed native observations.
//! File availability and OS process identity enter only through verified Host witnesses.
use crate::{
    VerifiedContext,
    protocol::{canonical, hash_bytes, object_id as oid, typed_digest},
    work::*,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
type Result<T> = std::result::Result<T, String>;
#[path = "deepseek_reconciliation.rs"]
pub(crate) mod deepseek_reconciliation;
#[path = "native_occurrence.rs"]
pub(crate) mod native_occurrence;
#[path = "adapter_qualification.rs"]
pub(crate) mod adapter_qualification;
#[path = "hosted_binding.rs"]
pub(crate) mod hosted_binding;
#[path = "standing_model_result.rs"]
pub(crate) mod standing_model_result;
pub(crate) fn current(db: &Connection, c: &VerifiedContext, permission: &str) -> Result<()> {
    if !c.can_read_results || !c.permissions.contains(permission) {
        return Err("DENIED".into());
    }
    let generation: i64 = db
        .query_row(
            "SELECT writer_generation FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
            params![c.tenant, c.domain],
            |x| x.get(0),
        )
        .map_err(sql)?;
    if generation != c.writer_generation {
        return Err("WRITER_FENCED".into());
    }
    Ok(())
}
pub(crate) fn audit(
    db: &Connection,
    c: &VerifiedContext,
    kind: &str,
    reference: &str,
    value: &Value,
) -> Result<()> {
    let body = canonical(
        &json!({"value":value,"principal":c.principal,"writerGeneration":c.writer_generation.to_string(),"observedAt":c.now}),
    )?;
    db.execute("INSERT INTO runtime_events(tenant_id,domain_id,logical_client_id,kind,reference_id,fingerprint,body) VALUES(?1,?2,?3,?4,?5,?6,?7)",params![c.tenant,c.domain,c.logical_client,kind,reference,hash_bytes(&body),body]).map_err(sql)?;
    Ok(())
}
pub(crate) fn serving_binding(db: &Connection, c: &VerifiedContext, b: &str) -> Result<String> {
    crate::reference_bridge::require_execution_binding(db, c, b)?;
    launch_binding(db,c,b)
}

fn launch_binding(db: &Connection, c: &VerifiedContext, b: &str) -> Result<String> {
    crate::hetero::recheck(db, c, b)?;
    let(mode,watermark):(String,Option<String>)=db.query_row("SELECT mode,(SELECT watermark_utc FROM clock_observed WHERE tenant_id=?1 AND domain_id=?2) FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",params![c.tenant,c.domain],|x|Ok((x.get(0)?,x.get(1)?))).map_err(sql)?;
    let narrow=mode=="RECOVERY_ONLY" && crate::reference_bridge::original_disposition_policy::is_target(db,c,b)?;
    if (mode != "SERVING" && !narrow)
        || watermark.is_some_and(|t| c.now < t)
        || !crate::authority::allowed(db, c)?
    {
        return Err("DOMAIN_EXECUTION_DENIED".into());
    }
    let (w, _, a, d, prepare, env, body) = crate::actions::binding(db, c, b)?;
    if !narrow {crate::authority::business_deadline(db, c, &w)?;}
    if text(&body, "environmentNotAfter")? <= c.now.as_str() {
        return Err("EVIDENCE_REQUIRED".into());
    }
    crate::federation::admission(db, c, &w)?;
    let state=work(db,c,&w)?.0;
    if a != "ACTIVE" || d != "RUN" || env.is_none() || (state!="ACCEPTED" && !(narrow && state=="CLOSING")) {
        return Err("DENIED".into());
    }
    let receipt = c
        .environment_receipts
        .get(id(&body, "appliedReceiptRef")?)
        .ok_or("EVIDENCE_REQUIRED")?;
    if receipt.binding_id != b
        || receipt.prepare_dispatch != prepare
        || Some(&receipt.environment_id) != env.as_ref()
        || receipt.not_after <= c.now
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    Ok(w)
}
pub(crate) fn launch_snapshot(
    db: &Connection,
    c: &VerifiedContext,
    dispatch: &str,
) -> Result<Option<Value>> {
    if !c.can_read_results {
        return Err("DENIED".into());
    }
    let row:Option<(String,String,String)>=db.query_row("SELECT state,binding_id,fingerprint FROM runtime_launches WHERE tenant_id=?1 AND domain_id=?2 AND dispatch_id=?3",params![c.tenant,c.domain,dispatch],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?))).optional().map_err(sql)?;
    if let Some((_,binding,_))=&row {
        let (work,_,_,_,_,_,_)=crate::actions::binding(db,c,binding)?;
        if let Err(error)=crate::authority::read_work(db,c,&work) {
            if error=="DENIED" {return Ok(None);}
            return Err(error);
        }
    }
    Ok(row.map(|(state,b,fp)|json!({"state":state,"bindingRef":r(c,&b),"fingerprint":fp,"newStartAllowed":false})))
}
pub(crate) fn claim_launch(
    db: &mut Connection,
    c: &VerifiedContext,
    b: &str,
    dispatch: &str,
    manifest: &str,
    configuration: &Value,
    guard: impl FnOnce(&Connection) -> Result<()>,
) -> Result<Value> {
    current(db, c, "supervisor.start")?;
    let request =
        json!({"binding":b,"dispatch":dispatch,"manifest":manifest,"configuration":configuration});
    let fp = hash_bytes(&canonical(&request)?);
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(sql)?;
    if let Some(prior) = launch_snapshot(&tx, c, dispatch)? {
        if prior["fingerprint"] != fp {
            return Err("IDEMPOTENCY_CONFLICT".into());
        }
        return Ok(prior);
    }
    let w = launch_binding(&tx, c, b)?;
    crate::authority::write_work(&tx, c, &w, "supervisor.start")?;
    let actual:String=tx.query_row("SELECT activation_dispatch FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,b],|x|x.get(0)).map_err(sql)?;
    if actual != dispatch {
        return Err("DENIED".into());
    }
    let body:Vec<u8>=tx.query_row("SELECT m.body FROM runtime_contexts m JOIN work_items w ON w.tenant_id=m.tenant_id AND w.domain_id=m.domain_id AND w.work_id=m.work_id AND w.contract_revision=m.contract_revision WHERE m.tenant_id=?1 AND m.domain_id=?2 AND m.manifest_id=?3 AND m.work_id=?4",params![c.tenant,c.domain,manifest,w],|x|x.get(0)).map_err(sql)?;
    let m: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    crate::context_s3::require_current(&tx,c,&w,&m)?;
    crate::continuation::startup_guard(&tx,c,b,Some(&m))?;
    crate::reference_bridge::check_start_projection(&tx,c,b,&m)?;
    if text(&m, "expiry")? <= c.now.as_str() {
        return Err("EVIDENCE_REQUIRED".into());
    }
    for entry in m["entries"].as_array().ok_or("INVALID_CONTRACT")? {
        available(&tx, c, &w, &entry["artifactRef"], text(entry, "purpose")?)?;
    }
    guard(&tx)?;
    tx.execute(
        "INSERT INTO runtime_launches VALUES(?1,?2,?3,?4,?5,?6,'INTENT',?7)",
        params![
            c.tenant,
            c.domain,
            dispatch,
            b,
            c.logical_client,
            fp,
            canonical(&request)?
        ],
    )
    .map_err(sql)?;
    audit(&tx, c, "START_INTENT", dispatch, &request)?;
    tx.commit().map_err(sql)?;
    Ok(json!({"state":"INTENT","bindingRef":r(c,b),"fingerprint":fp,"newStartAllowed":true}))
}
pub(crate) fn recheck_start(
    db: &Connection,
    c: &VerifiedContext,
    b: &str,
    dispatch: &str,
    guard: impl FnOnce(&Connection) -> Result<()>,
) -> Result<()> {
    current(db, c, "supervisor.start")?;
    let w = launch_binding(db, c, b)?;
    crate::authority::write_work(db, c, &w, "supervisor.start")?;
    let state:Option<String>=db.query_row("SELECT state FROM runtime_launches WHERE tenant_id=?1 AND domain_id=?2 AND dispatch_id=?3 AND binding_id=?4 AND logical_client_id=?5",params![c.tenant,c.domain,dispatch,b,c.logical_client],|x|x.get(0)).optional().map_err(sql)?;
    if state.as_deref() != Some("INTENT") {
        return Err("DENIED".into());
    }
    let request:Vec<u8>=db.query_row("SELECT body FROM runtime_launches WHERE tenant_id=?1 AND domain_id=?2 AND dispatch_id=?3",params![c.tenant,c.domain,dispatch],|x|x.get(0)).map_err(sql)?;
    let request: Value = serde_json::from_slice(&request).map_err(|e| e.to_string())?;
    let manifest = text(&request, "manifest")?;
    let body:Vec<u8>=db.query_row("SELECT m.body FROM runtime_contexts m JOIN work_items w ON w.tenant_id=m.tenant_id AND w.domain_id=m.domain_id AND w.work_id=m.work_id AND w.contract_revision=m.contract_revision WHERE m.tenant_id=?1 AND m.domain_id=?2 AND m.manifest_id=?3",params![c.tenant,c.domain,manifest],|x|x.get(0)).map_err(sql)?;
    let manifest: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    crate::context_s3::require_current(db,c,&w,&manifest)?;
    crate::continuation::startup_guard(db,c,b,Some(&manifest))?;
    crate::reference_bridge::check_start_projection(db,c,b,&manifest)?;
    if text(&manifest, "expiry")? <= c.now.as_str() {
        return Err("EVIDENCE_REQUIRED".into());
    }
    for entry in manifest["entries"].as_array().ok_or("INVALID_CONTRACT")? {
        available(
            db,
            c,
            id(&manifest, "workRef")?,
            &entry["artifactRef"],
            text(entry, "purpose")?,
        )?;
    }
    guard(db)
}
pub(crate) fn run_snapshot(db: &Connection, c: &VerifiedContext, b: &str) -> Result<Value> {
    if !c.can_read_results {
        return Err("DENIED".into());
    }
    let (work, _, _, _, _, _, _) = crate::actions::binding(db,c,b)?;
    crate::authority::read_work(db,c,&work)?;
    let row:Option<(String,String,String,i64)>=db.query_row("SELECT observation,result,slot_state,source_revision FROM runtime_run_heads WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,b],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?))).optional().map_err(sql)?;
    Ok(match row {
        Some((o, r, s, v)) => {
            json!({"observation":o,"result":r,"slotState":s,"sourceRevision":v.to_string()})
        }
        None => {
            json!({"observation":"NOT_STARTED","result":"NONE","slotState":"HELD","sourceRevision":"0"})
        }
    })
}
pub(crate) fn original_native_result(
    db: &Connection,
    c: &VerifiedContext,
    binding: &str,
    dispatch: &str,
    operation: &str,
    fingerprint: &str,
) -> Result<Value> {
    current(db, c, "native.result.read")?;
    if !c.active_principals.contains(&c.principal) {
        return Err("NOT_VISIBLE".into());
    }
    let row: Option<(String, String, String, Vec<u8>, Vec<u8>)> = db.query_row(
        "SELECT b.work_id,n.native_call_id,n.kind,n.request_body,n.result_body
         FROM runtime_native_operations n
         JOIN run_bindings b USING(tenant_id,domain_id,binding_id)
         JOIN runtime_launches l USING(tenant_id,domain_id,binding_id)
         WHERE n.tenant_id=?1 AND n.domain_id=?2 AND n.binding_id=?3
         AND l.dispatch_id=?4 AND n.operation_id=?5 AND n.fingerprint=?6
         AND n.kind IN ('READ','SEARCH','MODEL') AND n.state='DONE' AND n.result_body IS NOT NULL",
        params![c.tenant,c.domain,binding,dispatch,operation,fingerprint],
        |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?)),
    ).optional().map_err(sql)?;
    let (work_id, call, kind, request, result) = row.ok_or("NOT_VISIBLE")?;
    crate::authority::write_work(db, c, &work_id, "native.result.read").map_err(|_| "NOT_VISIBLE")?;
    let request: Value = serde_json::from_slice(&request).map_err(|e| e.to_string())?;
    let result: Value = serde_json::from_slice(&result).map_err(|e| e.to_string())?;
    let (_, _, contract) = work(db, c, &work_id)?;
    let purpose = text(&contract, "purpose")?;
    let artifacts = request["artifacts"].as_array().ok_or("NOT_VISIBLE")?;
    let scope_allows = |scope: &Value, reference: &Value| {
        scope["allowedRefs"].as_array().is_some_and(|refs| refs.contains(reference))
            && scope["purposes"].as_array().is_some_and(|purposes| purposes.contains(&json!(purpose)))
    };
    if !scope_allows(&contract["toolScope"], &r(c, &format!("native.{}.1", kind.to_lowercase())))
        || kind == "MODEL" && !scope_allows(&contract["modelScope"], &request["modelRef"])
    {
        return Err("NOT_VISIBLE".into());
    }
    if kind == "READ" {
        let [artifact] = artifacts.as_slice() else { return Err("NOT_VISIBLE".into()) };
        if artifact["ref"]["objectId"] != request["documentId"] || result["documentId"] != request["documentId"] {
            return Err("NOT_VISIBLE".into());
        }
    }
    // SEARCH and MODEL results may depend on every original input.
    for artifact in artifacts {
        if !scope_allows(&contract["dataScope"], &artifact["ref"]) {
            return Err("NOT_VISIBLE".into());
        }
        available(db, c, &work_id, artifact, purpose).map_err(|_| "NOT_VISIBLE")?;
    }
    Ok(json!({"operationRef":r(c,operation),"bindingRef":r(c,binding),"startDispatchId":dispatch,
        "nativeCallId":call,"fingerprint":fingerprint,"state":"DONE","sendAllowed":false,"result":result}))
}

pub(crate) fn original_model_provider(
    db: &mut Connection, c: &VerifiedContext, operation: &str, receipt: Option<&Value>,
) -> Result<Value> {
    current(db, c, "native.provider.reconcile")?;
    if !c.active_principals.contains(&c.principal) {
        return Err("NOT_VISIBLE".into());
    }
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(sql)?;
    let row: Option<(String, String, Vec<u8>, Option<Vec<u8>>, String)> = tx.query_row(
        "SELECT b.work_id,n.fingerprint,n.request_body,n.result_body,n.state
         FROM runtime_native_operations n JOIN run_bindings b USING(tenant_id,domain_id,binding_id)
         WHERE n.tenant_id=?1 AND n.domain_id=?2 AND n.operation_id=?3 AND n.kind='MODEL'
         AND n.reservation_id=n.operation_id",
        params![c.tenant,c.domain,operation], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))
    ).optional().map_err(sql)?;
    let (w, fingerprint, request, previous, state) = row.ok_or("NOT_VISIBLE")?;
    crate::authority::write_work(&tx, c, &w, "native.provider.reconcile").map_err(|_| "NOT_VISIBLE")?;
    let request: Value = serde_json::from_slice(&request).map_err(|e| e.to_string())?;
    if request["providerProfile"] != "s4-native-dev/1" {
        return Err("NOT_VISIBLE".into());
    }
    let request_id = oid("native-provider", &[&c.tenant, &c.domain, operation]);
    let bill_id = format!("bill:{request_id}");
    if let Some(receipt) = receipt {
        if receipt["providerRequestId"] != request_id {
            return Err("INVALID_ORIGINAL_PROVIDER_RECEIPT".into());
        }
        if receipt.get("billId").is_some() {
            let original = json!({"providerRequestId":request_id,"billId":bill_id,
                "account":"s4-fixed-provider","amount":"1","final":true});
            if *receipt != original {
                return Err("INVALID_ORIGINAL_PROVIDER_RECEIPT".into());
            }
            let p = json!({"meterAuthority":r(c,"s4-native-dev-meter"),"accountRef":r(c,"s4-fixed-provider"),
                "resourceDimension":"MODEL","unit":"TEST_UNITS","billableInvocationRef":r(c,operation),
                "streamId":"native-provider","recordId":bill_id,"revision":"1","mode":"CUMULATIVE",
                "amount":"1","finalFlag":true,"evidenceRef":r(c,&bill_id)});
            let existing: Option<Vec<u8>> = tx.query_row(
                "SELECT body FROM usage_observations WHERE tenant_id=?1 AND domain_id=?2
                 AND meter='s4-native-dev-meter' AND account='s4-fixed-provider'
                 AND stream='native-provider' AND record_id=?3 AND revision=1",
                params![c.tenant,c.domain,bill_id], |row| row.get(0)
            ).optional().map_err(sql)?;
            if let Some(existing) = existing {
                if existing != canonical(&p)? { return Err("DISPUTED".into()); }
            } else {
                let mut meter = c.clone();
                meter.verified_evidence.insert(bill_id.clone());
                meter.meter_observations.insert(bill_id.clone(), p.clone());
                crate::work::execute(&tx, &json!({"payloadType":"RecordUsage","payload":p,"requestId":operation}), &meter)?;
            }
        } else {
            let expected_digest = hash_bytes(&canonical(&json!([request_id, "NativeModel", fingerprint]))?);
            let original = json!({"providerRequestId":request_id,"provider":"s4-fixed-provider",
                "state":"CONFIRMED","contextDigest":fingerprint,"slot":"NativeModel",
                "resultDigest":expected_digest,
                "result":{"content":"original provider result","tool_calls":[]}});
            if *receipt != original {
                return Err("INVALID_ORIGINAL_PROVIDER_RECEIPT".into());
            }
            let result = canonical(&receipt["result"])?;
            if state == "DONE" {
                if previous.as_deref() != Some(result.as_slice()) {
                    return Err("DISPUTED".into());
                }
            } else {
                tx.execute("UPDATE runtime_native_operations SET state='DONE',result_body=?4
                    WHERE tenant_id=?1 AND domain_id=?2 AND operation_id=?3",
                    params![c.tenant,c.domain,operation,result]).map_err(sql)?;
            }
        }
    }
    let status: (String, i64) = tx.query_row(
        "SELECT n.state,r.finality FROM runtime_native_operations n
         JOIN reservations r USING(tenant_id,domain_id,reservation_id)
         WHERE n.tenant_id=?1 AND n.domain_id=?2 AND n.operation_id=?3",
        params![c.tenant,c.domain,operation], |r| Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
    tx.commit().map_err(sql)?;
    Ok(json!({"providerRequestId":request_id,"contextDigest":fingerprint,"billId":bill_id,
        "resultState":status.0,"billFinal":status.1==1,"sendAllowed":false}))
}

pub(crate) fn native_begin(
    db: &mut Connection,
    c: &VerifiedContext,
    b: &str,
    call: &str,
    kind: &str,
    request: &Value,
) -> Result<Value> {
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(sql)?;
    let result = native_admit(&tx, c, b, call, kind, request)?;
    tx.commit().map_err(sql)?;
    Ok(result)
}
pub(crate) fn native_admit(
    db: &Connection,
    c: &VerifiedContext,
    b: &str,
    call: &str,
    kind: &str,
    request: &Value,
) -> Result<Value> {
    native_admit_at(db,c,b,call,kind,request,None)
}

pub(crate) fn native_admit_at(
    db: &Connection, c: &VerifiedContext, b: &str, call: &str, kind: &str,
    request: &Value, occurrence: Option<&str>,
) -> Result<Value> {
    native_admit_with_risk_hold(db,c,b,call,kind,request,occurrence,false)
}

pub(crate) fn native_admit_with_risk_hold(
    db:&Connection,c:&VerifiedContext,b:&str,call:&str,kind:&str,request:&Value,
    occurrence:Option<&str>, risk_hold:bool,
) -> Result<Value> {
    current(db, c, "native.admit")?;
    if request.get("providerProfile").is_some()
        && (kind != "MODEL" || request["providerProfile"] != "s4-native-dev/1"
            || !c.permissions.contains("native.provider.reconcile")
            || !crate::hetero::typed_binding(db,c,b)?) {
        return Err("DENIED".into());
    }
    if !matches!(kind, "READ" | "SEARCH" | "MODEL" | "REPORT")
        || call.is_empty()
        || call.len() > 128
        || canonical(request)?.len() > 131_072
    {
        return Err("INVALID_CONTRACT".into());
    }
    let tx = db;
    let w = serving_binding(tx, c, b)?;
    hosted_binding::guard_request(tx,c,b,kind,request)?;
    crate::authority::write_work(tx, c, &w, "native.admit")?;
    let (_, _, contract) = work(tx, c, &w)?;
    let purpose = text(&contract, "purpose")?;
    let operation_contract = format!("native.{}.1", kind.to_lowercase());
    if let Some(profile) = crate::hetero::recheck(tx, c, b)?
        && (profile["executionMode"] != "HOSTED_ENGINE"
            || !profile["operationContractRefs"]
                .as_array()
                .ok_or("INVALID_CONTRACT")?
                .contains(&r(c, &operation_contract)))
    {
        return Err("CAPABILITY_MISMATCH".into());
    }
    if !contract["toolScope"]["allowedRefs"]
        .as_array()
        .ok_or("INVALID_CONTRACT")?
        .contains(&r(c, &operation_contract))
        || !contract["toolScope"]["purposes"]
            .as_array()
            .ok_or("INVALID_CONTRACT")?
            .contains(&json!(purpose))
    {
        return Err("DENIED".into());
    }
    if kind == "MODEL"
        && (!contract["modelScope"]["allowedRefs"]
            .as_array()
            .ok_or("INVALID_CONTRACT")?
            .contains(&request["modelRef"])
            || !contract["modelScope"]["purposes"]
                .as_array()
                .ok_or("INVALID_CONTRACT")?
                .contains(&json!(purpose))
            || qty(request, "maxOutputTokens")? > 2048)
    {
        return Err("DENIED".into());
    }
    for a in request["artifacts"].as_array().ok_or("INVALID_CONTRACT")? {
        if !contract["dataScope"]["allowedRefs"]
            .as_array()
            .ok_or("INVALID_CONTRACT")?
            .contains(&a["ref"])
        {
            return Err("DENIED".into());
        }
        available(tx, c, &w, a, purpose)?;
    }
    if kind == "MODEL" {
        let mid = id(request, "contextManifestRef")?;
        let body:Vec<u8>=tx.query_row("SELECT m.body FROM runtime_contexts m JOIN work_items w ON w.tenant_id=m.tenant_id AND w.domain_id=m.domain_id AND w.work_id=m.work_id AND w.contract_revision=m.contract_revision WHERE m.tenant_id=?1 AND m.domain_id=?2 AND m.manifest_id=?3 AND m.work_id=?4",params![c.tenant,c.domain,mid,w],|x|x.get(0)).map_err(sql)?;
        let manifest: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
        crate::context_s3::require_current(tx,c,&w,&manifest)?;
        let expected: Vec<Value> = manifest["entries"]
            .as_array()
            .ok_or("INVALID_CONTRACT")?
            .iter()
            .map(|e| e["artifactRef"].clone())
            .collect();
        if text(&manifest, "expiry")? <= c.now.as_str() || request["artifacts"] != json!(expected) {
            return Err("EVIDENCE_REQUIRED".into());
        }
    }
    if occurrence.is_none() {
        if hosted_binding::enabled(tx,c,&w)? || native_occurrence::requires_stable(tx,c,&w)? || adapter_qualification::launch_proof(tx,c,b)?.is_some() {
            return Err("RECONCILIATION_REQUIRED".into());
        }
        crate::context_s3::guard_original_operation(tx,c,&w,b,call)?;
    }
    let op = occurrence.map(str::to_owned).unwrap_or_else(|| oid("native-operation", &[b, call]));
    let fp = hash_bytes(&canonical(
        &json!({"binding":b,"call":call,"kind":kind,"request":request}),
    )?);
    let prior:Option<(String,String,Option<Vec<u8>>)>=tx.query_row("SELECT fingerprint,state,result_body FROM runtime_native_operations WHERE tenant_id=?1 AND domain_id=?2 AND operation_id=?3",params![c.tenant,c.domain,op],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?))).optional().map_err(sql)?;
    if let Some((old, state, result)) = prior {
        if old != fp {
            return Err("IDEMPOTENCY_CONFLICT".into());
        }
        return Ok(
            json!({"operationRef":r(c,&op),"fingerprint":fp,"sendAllowed":false,"state":state,"result":result.map(|v|serde_json::from_slice::<Value>(&v)).transpose().map_err(|e|e.to_string())?}),
        );
    }
    let count:i64=tx.query_row("SELECT count(*) FROM runtime_native_operations n JOIN run_bindings b ON b.tenant_id=n.tenant_id AND b.domain_id=n.domain_id AND b.binding_id=n.binding_id WHERE n.tenant_id=?1 AND n.domain_id=?2 AND b.work_id=?3",params![c.tenant,c.domain,w],|x|x.get(0)).map_err(sql)?;
    if count >= 128 {
        return Err("CAPACITY_EXCEEDED".into());
    }
    // Existing prepayment groups do not authorize a different engine. New
    // typed bindings reserve each call independently; old unknown tails stay held.
    let group = if kind == "MODEL" && !risk_hold && !crate::hetero::typed_binding(tx, c, b)? {
        crate::native_model_budget::admission_group(tx, c, &w)?
    } else {
        None
    };
    let reservation = if kind == "MODEL" && !risk_hold && group.is_none() {
        let allocation = oid("allocation", &[&w, "MODEL", "TEST_UNITS"]);
        let (mut budget, _) = budget(tx, c, &allocation)?;
        budget.reserve(1)?;
        save_budget(tx, c, &allocation, &budget)?;
        tx.execute(
            "INSERT INTO reservations VALUES(?1,?2,?3,?4,1,0,-1,0,'',NULL,NULL,NULL,NULL,0)",
            params![c.tenant, c.domain, op, allocation],
        )
        .map_err(sql)?;
        Some(op.clone())
    } else {
        None
    };
    tx.execute(
        "INSERT INTO runtime_native_operations VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,'STARTED',NULL)",
        params![
            c.tenant,
            c.domain,
            op,
            b,
            call,
            kind,
            fp,
            canonical(request)?,
            reservation
        ],
    )
    .map_err(sql)?;
    if let Some(group) = group {
        tx.execute(
            "INSERT INTO native_model_budget_members VALUES(?1,?2,?3,?4)",
            params![c.tenant, c.domain, group, op],
        )
        .map_err(sql)?;
    }
    audit(
        tx,
        c,
        "NATIVE_OPERATION_STARTED",
        &op,
        &json!({"kind":kind,"request":request}),
    )?;
    Ok(json!({"operationRef":r(c,&op),"fingerprint":fp,"sendAllowed":true,"state":"STARTED"}))
}
pub(crate) fn native_finish(
    db: &mut Connection,
    c: &VerifiedContext,
    op: &str,
    result: &Value,
    known: bool,
) -> Result<Value> {
    current(db, c, "native.observe")?;
    let source = c.source_observations.get(op).ok_or("EVIDENCE_REQUIRED")?;
    if source["purpose"] != "NATIVE_OPERATION"
        || source["operationRef"] != r(c, op)
        || source["result"] != *result
        || source["known"] != known
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    if canonical(result)?.len() > 65_536 {
        return Err("OBSERVATION_EXCEEDS_LIMIT".into());
    }
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(sql)?;
    deepseek_reconciliation::guard_generic_usage(&tx, c, op)?;
    if known { native_occurrence::guard_risk_finish(&tx,c,op,result)?; }
    if known {
        let bound: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM runtime_native_operations
            WHERE tenant_id=?1 AND domain_id=?2 AND operation_id=?3
            AND json_extract(CAST(request_body AS TEXT),'$.providerProfile')='s4-native-dev/1')",
            params![c.tenant,c.domain,op], |row| row.get(0)).map_err(sql)?;
        if bound { return Err("ORIGINAL_PROVIDER_RECEIPT_REQUIRED".into()); }
    }
    let(kind,state,reservation,old,fp):(String,String,Option<String>,Option<Vec<u8>>,String)=tx.query_row("SELECT kind,state,reservation_id,result_body,fingerprint FROM runtime_native_operations WHERE tenant_id=?1 AND domain_id=?2 AND operation_id=?3",params![c.tenant,c.domain,op],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?,x.get(4)?))).map_err(sql)?;
    let w:String=tx.query_row("SELECT b.work_id FROM runtime_native_operations n JOIN run_bindings b USING(tenant_id,domain_id,binding_id) WHERE n.tenant_id=?1 AND n.domain_id=?2 AND n.operation_id=?3",params![c.tenant,c.domain,op],|r|r.get(0)).map_err(sql)?;
    crate::authority::write_work(&tx, c, &w, "native.observe")?;
    if source["fingerprint"] != fp {
        return Err("EVIDENCE_REQUIRED".into());
    }
    if known && state == "UNKNOWN" && standing_model_result::identity(&tx,c,op)?.is_some() {
        return Err("ORIGINAL_MODEL_RECEIPT_REQUIRED".into());
    }
    if state == "DONE" {
        if old.as_deref() != Some(canonical(result)?.as_slice()) {
            return Err("DISPUTED".into());
        }
        return Ok(json!({"operationRef":r(c,op),"state":"DONE"}));
    }
    if !known && state == "UNKNOWN" && old.as_deref() == Some(canonical(result)?.as_slice()) {
        return Ok(json!({"operationRef":r(c,op),"state":"UNKNOWN"}));
    }
    // The DONE observation and its group invoice commit together; failed
    // billing rolls back both, so UNKNOWN cannot become released exposure.
    let state = if known { "DONE" } else { "UNKNOWN" };
    tx.execute("UPDATE runtime_native_operations SET state=?4,result_body=?5 WHERE tenant_id=?1 AND domain_id=?2 AND operation_id=?3",params![c.tenant,c.domain,op,state,canonical(result)?]).map_err(sql)?;
    let risk_hold=kind=="MODEL" && native_occurrence::risk_hold_exists(&tx,c,op)?;
    if known && kind == "MODEL" && !risk_hold && !crate::native_model_budget::observe_member(&tx, c, op)? {
        let evidence = oid("native-bill", &[op]);
        let p = json!({"meterAuthority":r(c,"native-call-meter"),"accountRef":r(c,"deepseek-dev"),"resourceDimension":"MODEL","unit":"TEST_UNITS","billableInvocationRef":r(c,reservation.as_deref().ok_or("INVALID_CONTRACT")?),"streamId":"call","recordId":evidence,"revision":"1","mode":"CUMULATIVE","amount":"1","finalFlag":true,"evidenceRef":r(c,&evidence)});
        let mut meter = c.clone();
        meter.verified_evidence.insert(evidence.clone());
        meter.meter_observations.insert(evidence, p.clone());
        crate::work::execute(
            &tx,
            &json!({"payloadType":"RecordUsage","payload":p,"requestId":op}),
            &meter,
        )?;
    }
    audit(
        &tx,
        c,
        "NATIVE_OPERATION_OBSERVATION",
        op,
        &json!({"known":known,"source":source,"callMeterProfile":"DEV_CALL_COUNT_NOT_PROVIDER_CURRENCY"}),
    )?;
    tx.commit().map_err(sql)?;
    Ok(json!({"operationRef":r(c,op),"state":state}))
}
pub(crate) fn occurrence_map(
    db: &Connection,
    c: &VerifiedContext,
    b: &str,
    map: &str,
) -> Result<Value> {
    current(db, c, "checkpoint.record")?;
    crate::authority::write_work(
        db,
        c,
        &crate::actions::binding(db, c, b)?.0,
        "checkpoint.record",
    )?;
    let rows:Vec<Value>=db.prepare("SELECT operation_id,native_call_id,fingerprint,state FROM runtime_native_operations WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3 ORDER BY operation_id").map_err(sql)?.query_map(params![c.tenant,c.domain,b],|x|Ok(json!({"operationRef":r(c,&x.get::<_,String>(0)?),"nativeCallId":x.get::<_,String>(1)?,"fingerprint":x.get::<_,String>(2)?,"state":x.get::<_,String>(3)?}))).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
    let body = json!({"bindingRef":r(c,b),"entries":rows});
    let digest = hash_bytes(&canonical(&body)?);
    let existing:Option<String>=db.query_row("SELECT digest FROM runtime_occurrence_maps WHERE tenant_id=?1 AND domain_id=?2 AND map_id=?3",params![c.tenant,c.domain,map],|x|x.get(0)).optional().map_err(sql)?;
    if existing.as_ref().is_some_and(|old| old != &digest) {
        return Err("IDEMPOTENCY_CONFLICT".into());
    }
    db.execute(
        "INSERT OR IGNORE INTO runtime_occurrence_maps VALUES(?1,?2,?3,?4,?5,?6)",
        params![c.tenant, c.domain, map, b, digest, canonical(&body)?],
    )
    .map_err(sql)?;
    Ok(json!({"ref":r(c,map),"digest":digest,"body":body}))
}
pub(crate) fn principal(
    db: &Connection,
    c: &VerifiedContext,
    name: &str,
    kind: &str,
) -> Result<()> {
    current(db, c, "identity.register")?;
    if !c.active_principals.contains(name) || !matches!(kind, "HUMAN" | "SERVICE") {
        return Err("DENIED".into());
    }
    db.execute(
        "INSERT OR IGNORE INTO principals VALUES(?1,?2,?3,?4,'ACTIVE',0)",
        params![c.tenant, c.domain, name, kind],
    )
    .map_err(sql)?;
    let actual:(String,String)=db.query_row("SELECT kind,status FROM principals WHERE tenant_id=?1 AND domain_id=?2 AND principal_id=?3",params![c.tenant,c.domain,name],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
    if actual != (kind.to_string(), "ACTIVE".into()) {
        return Err("IDEMPOTENCY_CONFLICT".into());
    }
    Ok(())
}
pub(crate) fn available(
    db: &Connection,
    c: &VerifiedContext,
    w: &str,
    a: &Value,
    purpose: &str,
) -> Result<()> {
    let owner = work(db, c, w)?.2["ownerRef"]["objectId"]
        .as_str()
        .ok_or("INVALID_CONTRACT")?
        .to_owned();
    let reader =
        if c.permissions.contains("artifact.attest") && c.active_principals.contains(&owner) {
            &owner
        } else {
            &c.principal
        };
    available_for_reader(db, c, w, a, purpose, reader)
}

pub(crate) fn available_for_reader(
    db: &Connection, c: &VerifiedContext, w: &str, a: &Value, purpose: &str, reader: &str,
) -> Result<()> {
    let reference = id(a, "ref")?;
    if a["ref"] != r(c, reference) {
        return Err("DENIED".into());
    }
    crate::context_s3::available(db,c,w,reference)?;
    let witness = c.artifact_witnesses.get(reference).ok_or("EVIDENCE_REQUIRED")?;
    if witness["artifactRef"] != *a || witness["workRef"] != r(c, w)
        || witness["purpose"] != purpose || witness["available"] != true
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let ok:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM artifacts a JOIN runtime_artifact_work w ON w.tenant_id=a.tenant_id AND w.domain_id=a.domain_id AND w.artifact_id=a.artifact_id JOIN artifact_access x ON x.tenant_id=a.tenant_id AND x.domain_id=a.domain_id AND x.artifact_id=a.artifact_id WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.artifact_id=?3 AND w.work_id=?4 AND x.principal_id=?5 AND x.purpose=?6 AND a.purpose=?6 AND a.state='AVAILABLE' AND a.digest=?7 AND a.bytes=?8 AND a.storage_version=?9 AND a.media_type=?10)",params![c.tenant,c.domain,reference,w,reader,purpose,text(&a["digest"],"hex")?,qty(a,"sizeBytes")?,text(a,"storageVersion")?,text(a,"mediaType")?],|r|r.get(0)).map_err(sql)?;
    if !ok {
        return Err("DENIED".into());
    }
    Ok(())
}
pub(crate) fn artifact(
    db: &mut Connection,
    c: &VerifiedContext,
    w: &str,
    a: &Value,
    purpose: &str,
) -> Result<()> {
    artifact_with_derivation(db,c,w,a,purpose,None)
}

pub(crate) fn artifact_with_derivation(
    db: &mut Connection, c: &VerifiedContext, w: &str, a: &Value, purpose: &str, sources: Option<&[Value]>,
) -> Result<()> {
    current(db, c, "artifact.publish")?;
    let reference = id(a, "ref")?;
    let witness = c
        .artifact_witnesses
        .get(reference)
        .ok_or("EVIDENCE_REQUIRED")?;
    if a["ref"] != r(c, reference) {
        return Err("DENIED".into());
    }
    if witness["artifactRef"] != *a
        || witness["workRef"] != r(c, w)
        || witness["purpose"] != purpose
        || witness["available"] != true
        || a["digest"]["kind"] != "ARTIFACT_CONTENT"
        || qty(a, "sizeBytes")? > 1_048_576
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let (_, _, contract) = work(db, c, w)?;
    if contract["purpose"] != purpose || !c.active_principals.contains(&c.principal) {
        return Err("DENIED".into());
    }
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(sql)?;
    tx.execute(
        "INSERT OR IGNORE INTO artifacts VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,'AVAILABLE',0)",
        params![
            c.tenant,
            c.domain,
            reference,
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
        "INSERT OR IGNORE INTO runtime_artifact_work VALUES(?1,?2,?3,?4)",
        params![c.tenant, c.domain, reference, w],
    )
    .map_err(sql)?;
    tx.execute(
        "INSERT OR IGNORE INTO artifact_access VALUES(?1,?2,?3,?4,?5)",
        params![c.tenant, c.domain, reference, c.principal, purpose],
    )
    .map_err(sql)?;
    available(&tx, c, w, a, purpose)?;
    if let Some(sources) = sources {
        crate::context_s3::insert_derivation(&tx,c,w,&a["ref"],sources)?;
    }
    tx.commit().map_err(sql)
}
pub(crate) fn context(
    db: &mut Connection,
    c: &VerifiedContext,
    w: &str,
    artifacts: &[Value],
    purpose: &str,
    expiry: &str,
) -> Result<Value> {
    current(db, c, "context.build")?;
    crate::authority::write_work(db, c, w, "context.build")?;
    crate::skill_trial::standing_wait::require_consumed(db,c,w)?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(sql)?;
    if crate::joint_capacity::enabled(&tx, c)?
        && crate::reference_bridge::original_disposition_policy::mode(&tx, c)? != "SERVING"
    {
        return Err("DOMAIN_NOT_SERVING".into());
    }
    let context = build_context(&tx,c,w,artifacts,purpose,expiry,None)?;
    tx.commit().map_err(sql)?;
    Ok(context)
}

pub(crate) fn build_context(
    db: &Connection, c: &VerifiedContext, w: &str, artifacts: &[Value],
    purpose: &str, expiry: &str, reader: Option<&str>,
) -> Result<Value> {
    let (_, _, contract) = work(db, c, w)?;
    let available_for_context = |a: &Value| match reader {
        Some(reader) => available_for_reader(db,c,w,a,purpose,reader),
        None => available(db,c,w,a,purpose),
    };
    if contract["purpose"] != purpose
        || expiry <= c.now.as_str()
        || expiry > text(&contract, "deadline")?
        || artifacts.len() > 32
    {
        return Err("DENIED".into());
    }
    let mut entries = Vec::new();
    for a in artifacts {
        if !contract["dataScope"]["allowedRefs"]
            .as_array()
            .ok_or("INVALID_CONTRACT")?
            .contains(&a["ref"])
            || !contract["dataScope"]["purposes"]
                .as_array()
                .ok_or("INVALID_CONTRACT")?
                .contains(&json!(purpose))
        {
            return Err("DENIED".into());
        }
        available_for_context(a)?;
        let dependencies=crate::context_s3::dependencies(db,c,w,id(a,"ref")?)?;
        for source in &dependencies {
            if !contract["dataScope"]["allowedRefs"].as_array().is_some_and(|items|items.contains(source)) {
                return Err("DENIED".into());
            }
            let source_id=text(source,"objectId")?;
            let witness=c.artifact_witnesses.get(source_id).ok_or("EVIDENCE_REQUIRED")?;
            if witness["artifactRef"]["ref"]!=*source { return Err("EVIDENCE_REQUIRED".into()); }
            available_for_context(&witness["artifactRef"])?;
        }
        entries.push(json!({"source":a["ref"],"version":a["storageVersion"],"artifactRef":a,"readAt":c.now,"purpose":purpose,"accessDecision":{"principal":reader.unwrap_or(&c.principal),"kind":"CURRENT_WORK_SCOPE_AND_ARTIFACT_ACL"},"transformation":"NONE","omissions":[],"conflicts":[],"expiry":expiry,"dependencies":dependencies}));
    }
    let revision:i64=db.query_row("SELECT contract_revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,w],|x|x.get(0)).map_err(sql)?;
    let omitted=contract["dataScope"]["allowedRefs"].as_array().ok_or("INVALID_CONTRACT")?.iter()
        .filter(|reference|!artifacts.iter().any(|a|a["ref"]==**reference))
        .map(|reference|crate::context_s3::omission(db,c,w,reference,purpose)).collect::<Result<Vec<_>>>()?;
    let mut value = json!({"schemaVersion":"1","workRef":r(c,w),"contractRevision":revision.to_string(),"entries":entries,"omissions":omitted,"expiry":expiry});
    let epoch=crate::context_s3::epoch(db,c,w)?;
    if epoch>0 { value["contextEpoch"]=json!(epoch.to_string()); }
    let digest = typed_digest("CONTEXT_MANIFEST", &value)?;
    let mid = oid("context", &[text(&digest, "hex")?]);
    crate::joint_capacity::admit_context(db, c, &mid)?;
    db.execute(
        "INSERT OR IGNORE INTO runtime_contexts VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![
            c.tenant,
            c.domain,
            mid,
            w,
            revision,
            text(&digest, "hex")?,
            canonical(&value)?
        ],
    )
    .map_err(sql)?;
    Ok(json!({"manifestRef":r(c,&mid),"digest":digest,"value":value}))
}
#[allow(clippy::too_many_arguments)]
pub(crate) fn callback(
    db: &Connection,
    c: &VerifiedContext,
    callback: &str,
    binding: &str,
    wait: &str,
    generation: i64,
    condition: i64,
    correlation: &str,
) -> Result<()> {
    current(db, c, "callback.register")?;
    let (w, _, admission, mode, _, _, _) = crate::actions::binding(db, c, binding)?;
    crate::authority::write_work(db, c, &w, "callback.register")?;
    if !matches!(admission.as_str(), "PREPARING" | "ACTIVE")
        || mode != "RUN"
        || generation < 0
        || condition < 0
    {
        return Err("DENIED".into());
    }
    db.execute(
        "INSERT INTO callback_bindings VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![
            c.tenant,
            c.domain,
            callback,
            binding,
            wait,
            generation,
            condition,
            correlation
        ],
    )
    .map_err(sql)?;
    Ok(())
}
pub(crate) type WaitRow = (String, i64, i64, String, String, String, Value, i64);
pub(crate) fn wait(db: &Connection, c: &VerifiedContext, reference: &str) -> Result<WaitRow> {
    let(wid,g,cv,w,deadline,state,body,rev):(String,i64,i64,String,String,String,Vec<u8>,i64)=db.query_row("SELECT w.wait_id,w.generation,w.condition_version,w.work_id,w.deadline,w.state,w.body,h.revision FROM runtime_wait_heads h JOIN waits w ON w.tenant_id=h.tenant_id AND w.domain_id=h.domain_id AND w.wait_id=h.wait_id AND w.generation=h.generation WHERE h.tenant_id=?1 AND h.domain_id=?2 AND h.reference_id=?3",params![c.tenant,c.domain,reference],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?,x.get(4)?,x.get(5)?,x.get(6)?,x.get(7)?))).map_err(sql)?;
    Ok((
        wid,
        g,
        cv,
        w,
        deadline,
        state,
        serde_json::from_slice(&body).map_err(|e| e.to_string())?,
        rev,
    ))
}
pub(crate) fn snapshot(db: &Connection, c: &VerifiedContext, reference: &str) -> Result<Value> {
    if !c.can_read_results {
        return Err("DENIED".into());
    }
    if let Some(wait) = crate::purchase_s2::dependency_wait_snapshot(db,c,reference)? {
        return Ok(wait);
    }
    let (_, g, cv, w, d, state, _, rev) = wait(db, c, reference)?;
    crate::authority::read_work(db,c,&w)?;
    Ok(
        json!({"ref":r(c,reference),"generation":g.to_string(),"conditionVersion":cv.to_string(),"workRef":r(c,&w),"deadline":d,"state":state,"revision":rev.to_string()}),
    )
}
pub(crate) fn matching(
    db: &Connection,
    c: &VerifiedContext,
    p: &Value,
    signal: &str,
) -> Result<bool> {
    if crate::federation_waits::is_condition(p) {
        return crate::federation_waits::matches(db, c, p, signal);
    }
    let result:Option<(String,String,String)>=db.query_row("SELECT s.payload_artifact,a.digest,b.correlation_id FROM signals s JOIN callback_bindings b ON b.tenant_id=s.tenant_id AND b.domain_id=s.domain_id AND b.callback_id=s.callback_id JOIN artifacts a ON a.tenant_id=s.tenant_id AND a.domain_id=s.domain_id AND a.artifact_id=s.payload_artifact WHERE s.tenant_id=?1 AND s.domain_id=?2 AND s.signal_id=?3 AND s.wait_id=?4 AND s.generation=?5 AND s.condition_version=?6 AND s.received_seq>?7 AND a.state='AVAILABLE'",params![c.tenant,c.domain,signal,text(p,"waitId")?,qty(p,"generation")?,qty(p,"conditionVersion")?,qty(p,"fromCursor")?],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?))).optional().map_err(sql)?;
    if let Some((a, _, corr)) = &result
        && p["condition"]["kind"] != "ARTIFACT_AVAILABLE"
    {
        return Ok(p["correlationRef"]["objectId"] == *corr
            && crate::service_waits::matches(db, c, &p["condition"], a)?);
    }
    Ok(result.is_some_and(|(a, d, corr)| {
        p["condition"]["kind"] == "ARTIFACT_AVAILABLE"
            && p["condition"]["subjectRef"]["objectId"] == a
            && p["condition"]["expectedDigest"]["hex"] == d
            && p["correlationRef"]["objectId"] == corr
    }))
}
pub(crate) fn ready(
    db: &Connection,
    c: &VerifiedContext,
    reference: &str,
    w: &str,
    signal: &str,
) -> Result<String> {
    let id = oid("ready", &[reference]);
    db.execute(
        "INSERT OR IGNORE INTO ready_items VALUES(?1,?2,?3,?4,?5,'NORMAL','BLOCKED',0,?6,?7)",
        params![
            c.tenant,
            c.domain,
            id,
            w,
            signal,
            c.now,
            canonical(&json!({"waitRef":r(c,reference),"signalRef":r(c,signal)}))?
        ],
    )
    .map_err(sql)?;
    Ok(id)
}
pub(crate) fn permission(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "RegisterWait" => "wait.register",
        "AppendSignal" => "signal.append",
        "ConsumeWait" => "wait.consume",
        "ExpireWait" => "wait.expire",
        "RecordCheckpoint" => "checkpoint.record",
        "ObserveRun" => "run.observe",
        "ContinueAsNewRun" => "run.bind",
        "ResumeNative" => "run.resume",
        _ => return None,
    })
}
pub(crate) fn execute(db: &Connection, command: &Value, c: &VerifiedContext, registrations: &[crate::reference_bridge::Registration]) -> Result<Value> {
    let p = &command["payload"];
    let kind = text(command, "payloadType")?;
    if kind == "ExpireWait"
        && let Some(expiration) = crate::skill_trial::standing_wait::expire(db,c,command)?
    {
        return Ok(expiration);
    }
    let owning_work = if p.get("workRef").is_some() {
        Some(id(p, "workRef")?.to_owned())
    } else if p.get("bindingRef").is_some() {
        Some(crate::actions::binding(db, c, id(p, "bindingRef")?)?.0)
    } else if p.get("waitRef").is_some() {
        Some(wait(db, c, id(p, "waitRef")?)?.3)
    } else {
        None
    };
    if let Some(w) = owning_work {
        crate::authority::write_work(db, c, &w, permission(kind).ok_or("UNSUPPORTED")?)?;
    }
    match text(command, "payloadType")? {
        "RegisterWait" => {
            let w = id(p, "workRef")?;
            let (mode, v, contract) = work(db, c, w)?;
            revision(command, "work", w, v)?;
            if mode != "ACCEPTED" {
                return Err("UNSUPPORTED".into());
            }
            let federation = crate::federation_waits::is_condition(p);
            let service = !federation && p["condition"]["kind"] != "ARTIFACT_AVAILABLE";
            if federation {
                crate::federation_waits::validate(db, c, w, p)?;
            }
            if service {
                crate::service_waits::validate(db, c, w, &p["condition"])?;
                if p["correlationRef"] != p["condition"]["callRef"] {
                    return Err("SOURCE_IDENTITY_DENIED".into());
                }
            }
            let cursor: i64 = db
                .query_row(
                    "SELECT commit_seq FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
                    params![c.tenant, c.domain],
                    |x| x.get(0),
                )
                .map_err(sql)?;
            let owner:String=db.query_row("SELECT owner FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3",params![c.tenant,c.domain,oid("owner",&[w])],|x|x.get(0)).map_err(sql)?;
            if qty(p, "fromCursor")? > cursor
                || (!service
                    && !federation
                    && p["condition"]["expectedDigest"]["kind"] != "ARTIFACT_CONTENT")
                || id(p, "ownerRef")? != owner
            {
                return Err("INVALID_CONTRACT".into());
            }
            if !c.active_principals.contains(id(p, "ownerRef")?)
                || text(p, "deadline")? <= c.now.as_str()
                || text(p, "deadline")? > text(&contract, "deadline")?
            {
                return Err("DENIED".into());
            }
            let rev:i64=db.query_row("SELECT contract_revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,w],|x|x.get(0)).map_err(sql)?;
            let mut body = p.clone();
            body["contractRevision"] = rev.to_string().into();
            let g = qty(p, "generation")?;
            let cv = qty(p, "conditionVersion")?;
            let wid = text(p, "waitId")?;
            let reference = oid("wait", &[wid, &g.to_string()]);
            let count:i64=db.query_row("SELECT count(*) FROM waits WHERE tenant_id=?1 AND domain_id=?2 AND state IN('WAITING','READY')",params![c.tenant,c.domain],|x|x.get(0)).map_err(sql)?;
            if count >= 128 {
                return Err("CAPACITY_EXCEEDED".into());
            }
            db.execute(
                "INSERT INTO waits VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,'WAITING',?11)",
                params![
                    c.tenant,
                    c.domain,
                    wid,
                    g,
                    cv,
                    w,
                    id(p, "correlationRef")?,
                    qty(p, "fromCursor")?,
                    text(p, "deadline")?,
                    id(p, "ownerRef")?,
                    canonical(&body)?
                ],
            )
            .map_err(sql)?;
            db.execute(
                "INSERT INTO runtime_wait_heads VALUES(?1,?2,?3,?4,?5,0)",
                params![c.tenant, c.domain, reference, wid, g],
            )
            .map_err(sql)?;
            if federation {
                crate::federation_waits::hydrate(db, c, p)?;
            }
            if service {
                crate::service_waits::hydrate(db, c, p)?;
            }
            let signals:Vec<String>=db.prepare("SELECT signal_id FROM signals WHERE tenant_id=?1 AND domain_id=?2 AND wait_id=?3 AND generation=?4 ORDER BY received_seq,signal_id").map_err(sql)?.query_map(params![c.tenant,c.domain,wid,g],|x|x.get(0)).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
            let mut state = "WAITING";
            for s in signals {
                if matching(db, c, p, &s)? {
                    ready(db, c, &reference, w, &s)?;
                    state = "READY";
                    break;
                }
            }
            if state == "READY" {
                db.execute("UPDATE waits SET state='READY' WHERE tenant_id=?1 AND domain_id=?2 AND wait_id=?3 AND generation=?4",params![c.tenant,c.domain,wid,g]).map_err(sql)?;
            }
            Ok(json!({"waitRef":r(c,&reference),"state":state}))
        }
        "AppendSignal" => {
            let sid = text(p, "signalId")?;
            let source = id(p, "sourceBindingRef")?;
            let (w, _, _, _, _, _, _) = crate::actions::binding(db, c, source)?;
            crate::authority::write_work(db, c, &w, "signal.append")?;
            let callback:String=db.query_row("SELECT callback_id FROM callback_bindings WHERE tenant_id=?1 AND domain_id=?2 AND source_binding=?3 AND wait_id=?4 AND generation=?5 AND condition_version=?6",params![c.tenant,c.domain,source,text(p,"waitId")?,qty(p,"generation")?,qty(p,"conditionVersion")?],|x|x.get(0)).map_err(sql)?;
            let aid = id(p, "payloadRef")?;
            let witness = c.artifact_witnesses.get(aid).ok_or("EVIDENCE_REQUIRED")?;
            let (_, _, contract) = work(db, c, &w)?;
            available(
                db,
                c,
                &w,
                &witness["artifactRef"],
                text(&contract, "purpose")?,
            )?;
            let digest = hash_bytes(&canonical(p)?);
            let prior:Option<String>=db.query_row("SELECT digest FROM signals WHERE tenant_id=?1 AND domain_id=?2 AND signal_id=?3",params![c.tenant,c.domain,sid],|x|x.get(0)).optional().map_err(sql)?;
            if let Some(old) = prior {
                if old != digest {
                    return Err("DISPUTED".into());
                }
                return Ok(json!({"signalRef":r(c,sid)}));
            }
            let seq: i64 = db
                .query_row(
                    "SELECT commit_seq+1 FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
                    params![c.tenant, c.domain],
                    |x| x.get(0),
                )
                .map_err(sql)?;
            db.execute(
                "INSERT INTO signals VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                params![
                    c.tenant,
                    c.domain,
                    sid,
                    callback,
                    text(p, "waitId")?,
                    qty(p, "generation")?,
                    qty(p, "conditionVersion")?,
                    seq,
                    digest,
                    aid
                ],
            )
            .map_err(sql)?;
            let reference = oid(
                "wait",
                &[text(p, "waitId")?, &qty(p, "generation")?.to_string()],
            );
            if let Ok((wid, g, _, work, deadline, state, body, _)) = wait(db, c, &reference)
                && state == "WAITING"
                && c.now < deadline
                && matching(db, c, &body, sid)?
            {
                ready(db, c, &reference, &work, sid)?;
                db.execute("UPDATE waits SET state='READY' WHERE tenant_id=?1 AND domain_id=?2 AND wait_id=?3 AND generation=?4",params![c.tenant,c.domain,wid,g]).map_err(sql)?;
                db.execute("UPDATE runtime_wait_heads SET revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND reference_id=?3",params![c.tenant,c.domain,reference]).map_err(sql)?;
            }
            Ok(json!({"signalRef":r(c,sid)}))
        }
        "ConsumeWait" | "ExpireWait" => {
            let reference = id(p, "waitRef")?;
            let (wid, g, cv, w, deadline, state, body, rev) = wait(db, c, reference)?;
            revision(command, "wait", reference, rev)?;
            if !matches!(state.as_str(), "WAITING" | "READY") {
                return Err("VERSION_CONFLICT".into());
            }
            let expires = command["payloadType"] == "ExpireWait";
            if expires {
                if p["observedDeadline"] != deadline || c.now < deadline {
                    return Err("EVIDENCE_REQUIRED".into());
                }
                let owner:String=db.query_row("SELECT owner FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3",params![c.tenant,c.domain,oid("owner",&[&w])],|x|x.get(0)).map_err(sql)?;
                if !c.active_principals.contains(&owner) {
                    return Err("DENIED".into());
                }
                let obligation = oid("timeout", &[reference]);
                db.execute(
                    "INSERT INTO obligations VALUES(?1,?2,?3,?4,?5,'OPEN',0)",
                    params![c.tenant, c.domain, obligation, w, owner],
                )
                .map_err(sql)?;
                db.execute("UPDATE waits SET state='EXPIRED' WHERE tenant_id=?1 AND domain_id=?2 AND wait_id=?3 AND generation=?4",params![c.tenant,c.domain,wid,g]).map_err(sql)?;
                db.execute("UPDATE runtime_wait_heads SET revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND reference_id=?3",params![c.tenant,c.domain,reference]).map_err(sql)?;
                db.execute("UPDATE ready_items SET state='DONE',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2
                   AND ready_id=?3 AND state='BLOCKED'",params![c.tenant,c.domain,oid("ready",&[reference])]).map_err(sql)?;
                return Ok(
                    json!({"timeoutRef":r(c,&oid("wait-timeout",&[reference])),"obligationRef":r(c,&obligation)}),
                );
            }
            if c.now >= deadline || !matching(db, c, &body, id(p, "signalRef")?)? {
                return Err("DENIED".into());
            }
            let current_revision:i64=db.query_row("SELECT contract_revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,w],|x|x.get(0)).map_err(sql)?;
            if qty(&body, "contractRevision")? != current_revision {
                return Err("VERSION_CONFLICT".into());
            }
            let signal = id(p, "signalRef")?;
            if crate::collaboration::blocked_wait(db,c,reference)? {
                return Err("WAIT_DEPENDENCY_PENDING".into());
            }
            let selected:Option<String>=db.query_row("SELECT source_ref FROM ready_items WHERE tenant_id=?1
                AND domain_id=?2 AND ready_id=?3",params![c.tenant,c.domain,oid("ready",&[reference])],|row|row.get(0))
                .optional().map_err(sql)?;
            if selected.as_deref().is_some_and(|chosen| chosen!=signal) {
                return Err("WAIT_SIGNAL_NOT_SELECTED".into());
            }
            let aid:String=db.query_row("SELECT payload_artifact FROM signals WHERE tenant_id=?1 AND domain_id=?2 AND signal_id=?3",params![c.tenant,c.domain,signal],|x|x.get(0)).map_err(sql)?;
            if !crate::federation_waits::is_condition(&body) {
                let witness = c.artifact_witnesses.get(&aid).ok_or("EVIDENCE_REQUIRED")?;
                available(
                    db,
                    c,
                    &w,
                    &witness["artifactRef"],
                    text(&work(db, c, &w)?.2, "purpose")?,
                )?;
            }
            let rid = ready(db, c, reference, &w, signal)?;
            db.execute(
                "INSERT INTO wait_consumptions VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![c.tenant, c.domain, wid, g, cv, signal, rid],
            )
            .map_err(sql)?;
            db.execute("UPDATE waits SET state='CONSUMED' WHERE tenant_id=?1 AND domain_id=?2 AND wait_id=?3 AND generation=?4",params![c.tenant,c.domain,wid,g]).map_err(sql)?;
            db.execute("UPDATE runtime_wait_heads SET revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND reference_id=?3",params![c.tenant,c.domain,reference]).map_err(sql)?;
            db.execute("UPDATE ready_items SET state='READY',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND ready_id=?3",params![c.tenant,c.domain,rid]).map_err(sql)?;
            Ok(
                json!({"consumptionRef":r(c,&oid("consumption",&[reference])),"readyItemRef":r(c,&rid)}),
            )
        }
        "ObserveRun" => {
            let b = id(p, "bindingRef")?;
            let (work_id, _, admission, desired, prepare, _, _) = crate::actions::binding(db, c, b)?;
            let observation = text(p, "observationId")?;
            let witness = c
                .run_observations
                .get(observation)
                .ok_or("EVIDENCE_REQUIRED")?;
            if witness["payload"] != *p {
                return Err("EVIDENCE_REQUIRED".into());
            }
            crate::skill_trial::standing_wait::replacement::guard_observe(db,c,b,witness)?;
            let revision = qty(p, "sourceRevision")?;
            let body = canonical(witness)?;
            let old:Option<Vec<u8>>=db.query_row("SELECT body FROM run_observations WHERE tenant_id=?1 AND domain_id=?2 AND observer_id=?3 AND observation_id=?4",params![c.tenant,c.domain,c.principal,observation],|x|x.get(0)).optional().map_err(sql)?;
            if let Some(old) = old {
                if old != body {
                    return Err("DISPUTED".into());
                }
                return Ok(json!({"observationRef":r(c,observation)}));
            }
            let stopped_purchase = crate::reference_bridge::reconcile_purchase_start(db, c, b, &prepare, p, witness)?;
            let no_native = matches!(text(p, "observation")?, "NOT_STARTED" | "START_UNKNOWN");
            if !no_native {
                let expected = id(witness, "nativeRef")?;
                if id(p, "nativeRef")? != expected {
                    return Err("EVIDENCE_REQUIRED".into());
                }
                let dispatch = text(witness, "startDispatchId")?;
                let original:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM runtime_launches WHERE tenant_id=?1 AND domain_id=?2 AND dispatch_id=?3 AND binding_id=?4)",params![c.tenant,c.domain,dispatch,b],|x|x.get(0)).map_err(sql)?;
                if !original {
                    return Err("EVIDENCE_REQUIRED".into());
                }
                let native_body = canonical(
                    &json!({"processIdentity":witness["processIdentity"],"engineBuild":witness["engineBuild"],"startDispatchId":dispatch,"nativeRef":p["nativeRef"]}),
                )?;
                let typed = crate::hetero::native_identity(db, c, b, witness)?;
                let previous:Option<Vec<u8>>=db.query_row("SELECT body FROM native_invocations WHERE tenant_id=?1 AND domain_id=?2 AND engine_namespace='openjiuwen/python' AND runtime_instance=?3 AND native_id=?4 AND generation=1",params![c.tenant,c.domain,b,expected],|x|x.get(0)).optional().map_err(sql)?;
                if previous.as_ref().is_some_and(|v| *v != native_body) {
                    return Err("DISPUTED".into());
                }
                if !typed {
                    db.execute("INSERT OR IGNORE INTO native_invocations VALUES(?1,?2,'openjiuwen/python',?3,?4,1,?3,?5)",params![c.tenant,c.domain,b,expected,native_body]).map_err(sql)?;
                }
            }
            let old = run_snapshot(db, c, b)?;
            let prior: Option<Vec<u8>> = db.query_row(
                "SELECT body FROM runtime_run_heads WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3 AND source_revision=?4",
                params![c.tenant,c.domain,b,revision], |x|x.get(0)).optional().map_err(sql)?;
            if let Some(prior) = prior {
                let mut prior: Value = serde_json::from_slice(&prior).map_err(|e| e.to_string())?;
                let mut incoming = witness.clone();
                for v in [&mut prior, &mut incoming] {
                    v["payload"]
                        .as_object_mut()
                        .ok_or("INVALID_CONTRACT")?
                        .remove("observationId");
                }
                if prior != incoming {
                    return Err("DISPUTED".into());
                }
            }
            if old["slotState"] == "RELEASED"
                && p["observation"] != "EXITED"
                && p["observation"] != "NOT_STARTED"
            {
                return Err("DENIED".into());
            }
            db.execute(
                "INSERT INTO run_observations VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    c.tenant,
                    c.domain,
                    c.principal,
                    observation,
                    b,
                    revision,
                    if p.get("exitEvidenceRef").is_some() {
                        "EXIT"
                    } else if p.get("result").is_some() {
                        "RESULT"
                    } else {
                        "EXECUTION"
                    },
                    body
                ],
            )
            .map_err(sql)?;
            if revision < qty(&old, "sourceRevision")? {
                return Ok(json!({"observationRef":r(c,observation)}));
            }
            let result = if p.get("result").is_some_and(|v| v != "NONE") {
                p["result"].clone()
            } else {
                old["result"].clone()
            };
            if old["result"] != "NONE" && result != old["result"] {
                return Err("DISPUTED".into());
            }
            let prepared_exit = if witness.get("originalPrepareExit").is_some() {
                crate::first_send_policy::prepared_original_exit(db,c,b,witness)?;
                true
            } else { false };
            let complete = witness["jobZeroActive"] == true
                && witness["cleanupComplete"] == true
                && witness["inflightStartCleared"] == true
                && p.get("exitEvidenceRef").is_some()
                && (p["observation"] == "EXITED"
                    || p["observation"] == "NOT_STARTED"
                        && (desired != "RUN" || stopped_purchase || prepared_exit)
                        && witness["neverStarted"] == true);
            if p["observation"] == "NOT_STARTED"
                && complete
                && admission == "ACTIVE"
                && desired == "RUN"
                && !stopped_purchase && !prepared_exit
            {
                return Err("DENIED".into());
            }
            if complete {
                crate::joint_capacity::release_control::review_witness(db,c,b,false)?;
            }
            let slot = if complete {
                "RELEASED"
            } else if p["observation"] == "EXITED" || p["observation"] == "LOST" {
                "UNKNOWN"
            } else {
                "HELD"
            };
            if complete && p["observation"] == "EXITED" && old["observation"] == "RUNNING"
                && crate::joint_capacity::enabled(db, c)?
            {
                let prior: Vec<u8> = db.query_row("SELECT body FROM runtime_run_heads WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",
                    params![c.tenant,c.domain,b], |row| row.get(0)).map_err(sql)?;
                let prior = crate::parse_strict(&prior)?;
                if ["startDispatchId", "nativeRef", "processIdentity"].iter().any(|field| prior[*field]!=witness[*field]) {
                    return Err("EVIDENCE_REQUIRED".into());
                }
            }
            if complete && p["observation"] == "EXITED" && old["observation"] == "RUNNING"
                && revision > qty(&old, "sourceRevision")? && admission != "RETIRED" && c.writer_generation > 1
                && crate::reference_bridge::original_disposition_policy::mode(db,c)? == "RECOVERY_ONLY"
                && crate::standing_admission::managed_risk_grant(db,c,&work_id,"risk-runner","risk.s1")?.is_some()
            {
                let dispatch = text(witness,"startDispatchId")?;
                let original:Vec<u8> = db.query_row("SELECT body FROM runtime_run_heads
                    WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,b],
                    |row|row.get(0)).map_err(sql)?;
                let original = crate::parse_strict(&original)?;
                if original["startDispatchId"] != dispatch || original["nativeRef"] != witness["nativeRef"]
                    || original["processIdentity"] != witness["processIdentity"] {
                    return Err("EVIDENCE_REQUIRED".into());
                }
                audit(db,c,"STANDING_NATIVE_RECOVERY_EXIT",dispatch,&json!({"bindingRef":r(c,b),"nativeRef":p["nativeRef"]}))?;
            }
            db.execute("INSERT INTO runtime_run_heads VALUES(?1,?2,?3,?4,?5,?6,?7,?8) ON CONFLICT(tenant_id,domain_id,binding_id) DO UPDATE SET source_revision=excluded.source_revision,observation=excluded.observation,result=excluded.result,slot_state=excluded.slot_state,body=excluded.body",params![c.tenant,c.domain,b,revision,text(p,"observation")?,result.as_str().ok_or("INVALID_CONTRACT")?,slot,canonical(witness)?]).map_err(sql)?;
            if complete {
                db.execute("UPDATE run_bindings SET admission='RETIRED',desired_mode='STOP',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3 AND admission<>'RETIRED'",params![c.tenant,c.domain,b]).map_err(sql)?;
            }
            db.execute("UPDATE runtime_launches SET state=?4 WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,b,if complete{"EXITED"}else if p["observation"]=="START_UNKNOWN"{"START_UNKNOWN"}else{"RUNNING"}]).map_err(sql)?;
            if complete {
                crate::joint_capacity::record_terminal(db, c, b, &work_id, observation)?;
            }
            Ok(json!({"observationRef":r(c,observation)}))
        }
        "RecordCheckpoint" => {
            let b = id(p, "bindingRef")?;
            let (w, v, _, _, _, _, _) = crate::actions::binding(db, c, b)?;
            revision(command, "binding", b, v)?;
            let format = text(p, "nativeFormat")?;
            if format != "agentos.continue.v1" {
                return Err("UNSUPPORTED".into());
            }
            let a = &p["checkpointArtifactRef"];
            let (_, _, co) = work(db, c, &w)?;
            available(db, c, &w, a, text(&co, "purpose")?)?;
            let map = id(p, "occurrenceMapRef")?;
            let present:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM runtime_occurrence_maps WHERE tenant_id=?1 AND domain_id=?2 AND map_id=?3 AND binding_id=?4)",params![c.tenant,c.domain,map,b],|x|x.get(0)).map_err(sql)?;
            let engine_build = checkpoint_engine_build(db, c, b)?;
            let cursor: i64 = db
                .query_row(
                    "SELECT commit_seq FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
                    params![c.tenant, c.domain],
                    |x| x.get(0),
                )
                .map_err(sql)?;
            if !present || engine_build != p["engineBuild"] || qty(p, "lastCommitSeq")? > cursor {
                return Err("EVIDENCE_REQUIRED".into());
            }
            let id = oid("checkpoint", &[b, id(a, "ref")?]);
            db.execute(
                "INSERT INTO checkpoints VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    c.tenant,
                    c.domain,
                    id,
                    b,
                    crate::work::id(a, "ref")?,
                    format,
                    text(&p["engineBuild"], "hex")?,
                    qty(p, "lastCommitSeq")?,
                    canonical(&json!({"mapRef":p["occurrenceMapRef"],"artifactRef":a}))?
                ],
            )
            .map_err(sql)?;
            Ok(json!({"checkpointRef":r(c,&id)}))
        }
        "ContinueAsNewRun" => {
            let w = id(p, "workRef")?;
            let old = id(p, "oldRunRef")?;
            if crate::context_s3::epoch(db,c,w)?>0 && !crate::context_s3::cleanup(db,c,w)? {return Err("EVIDENCE_REQUIRED".into());}
            crate::hetero::legacy_continuation_guard(db, c, old, id(p, "deploymentRef")?)?;
            let (ow, _, admission, _, _, _, _) = crate::actions::binding(db, c, old)?;
            if ow != w
                || admission != "RETIRED"
                || run_snapshot(db, c, old)?["slotState"] != "RELEASED"
                || !crate::purchase_s2::handoff_cut_ready(db, c, w)?
            {
                return Err("EVIDENCE_REQUIRED".into());
            }
            let (_, _, co) = work(db, c, w)?;
            for a in p["confirmedArtifactRefs"]
                .as_array()
                .ok_or("INVALID_CONTRACT")?
            {
                available(db, c, w, a, text(&co, "purpose")?)?;
            }
            let mut required:Vec<String>=db.prepare("SELECT obligation_id FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND status NOT IN('RESOLVED','RISK_ACCEPTED')").map_err(sql)?.query_map(params![c.tenant,c.domain,w],|x|x.get(0)).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
            let actions:Vec<(String,String,Vec<u8>)>=db.prepare("SELECT action_id,effect_knowledge,body FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3").map_err(sql)?.query_map(params![c.tenant,c.domain,w],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?))).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
            for (action, knowledge, body) in actions {
                let spec: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
                let mut pending = matches!(knowledge.as_str(), "POSSIBLE" | "PARTIAL" | "DISPUTED");
                for exposure in spec["maxExposure"].as_array().ok_or("INVALID_CONTRACT")? {
                    let reservation = oid(
                        "reservation",
                        &[
                            &action,
                            text(exposure, "dimension")?,
                            text(exposure, "unit")?,
                        ],
                    );
                    let finality:bool=db.query_row("SELECT finality FROM reservations WHERE tenant_id=?1 AND domain_id=?2 AND reservation_id=?3",params![c.tenant,c.domain,reservation],|x|x.get(0)).map_err(sql)?;
                    pending |= !finality;
                }
                if pending {
                    required.push(action);
                }
            }
            let native:Vec<String>=db.prepare("SELECT n.operation_id FROM runtime_native_operations n JOIN run_bindings b ON b.tenant_id=n.tenant_id AND b.domain_id=n.domain_id AND b.binding_id=n.binding_id WHERE n.tenant_id=?1 AND n.domain_id=?2 AND b.work_id=?3 AND n.state<>'DONE'").map_err(sql)?.query_map(params![c.tenant,c.domain,w],|x|x.get(0)).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
            required.extend(native);
            let listed = p["unresolvedRefs"].as_array().ok_or("INVALID_CONTRACT")?;
            if required.iter().any(|id| !listed.contains(&r(c, id))) {
                return Err("EVIDENCE_REQUIRED".into());
            }
            let mut bind = command.clone();
            bind["payloadType"] = "BindRun".into();
            // ContinueAsNewRun's public CAS is the Work aggregate. BindRun also
            // checks the contract; derive it inside this same B transaction.
            let contract_revision:i64=db.query_row("SELECT contract_revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,w],|x|x.get(0)).map_err(sql)?;
            bind["expectedVersions"]["contract"] = json!({"ref":r(c,&oid("contract",&[w,&contract_revision.to_string()])),"revision":contract_revision.to_string()});
            bind["payload"] = json!({"workRef":p["workRef"],"runId":p["newRunId"],"deploymentRef":p["deploymentRef"],"scope":{"allowedRefs":co["dataScope"]["allowedRefs"],"purposes":[co["purpose"]]},"capabilityRequirements":[],"executionIntent":{"kind":"START"},"continuation":{"oldBindingRef":p["oldRunRef"],"confirmedArtifactRefs":p["confirmedArtifactRefs"],"unresolvedRefs":p["unresolvedRefs"]}});
            let result = crate::actions::execute_with_reference(db, &bind, c, registrations)?;
            crate::hetero::legacy_continuation_target(
                db,
                c,
                old,
                id(&result, "bindingRef")?,
                text(command, "requestId")?,
            )?;
            Ok(
                json!({"newBindingRef":result["bindingRef"],"prepareDispatchId":result["prepareDispatchId"]}),
            )
        }
        "ResumeNative" => Err("UNSUPPORTED".into()),
        _ => Err("UNSUPPORTED".into()),
    }
}

/// Checkpoints bind to the original typed native identity, never a guessed
/// legacy namespace. Multiple inconsistent observations keep the Run disputed.
pub(crate) fn checkpoint_engine_build(
    db: &Connection,
    c: &VerifiedContext,
    b: &str,
) -> Result<Value> {
    let typed=crate::hetero::installed(db)? && db.query_row("SELECT EXISTS(SELECT 1 FROM engine_binding_profiles WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3)",params![c.tenant,c.domain,b],|r|r.get::<_,bool>(0)).map_err(sql)?;
    let query = if typed {
        "SELECT n.provenance FROM runtime_native_identity_v2 n JOIN engine_binding_profiles p ON p.tenant_id=n.tenant_id AND p.domain_id=n.domain_id AND p.binding_id=n.binding_id AND p.profile_id=n.profile_id WHERE n.tenant_id=?1 AND n.domain_id=?2 AND n.binding_id=?3"
    } else {
        "SELECT body FROM native_invocations WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3"
    };
    let rows: Vec<Vec<u8>> = db
        .prepare(query)
        .map_err(sql)?
        .query_map(params![c.tenant, c.domain, b], |r| r.get(0))
        .map_err(sql)?
        .collect::<std::result::Result<_, _>>()
        .map_err(sql)?;
    let mut result = None;
    for bytes in rows {
        let v: Value = serde_json::from_slice(&bytes).map_err(|_| "INVALID_CONTRACT")?;
        let build = v.get("engineBuild").ok_or("EVIDENCE_REQUIRED")?;
        if result.as_ref().is_some_and(|old| old != build) {
            return Err("DISPUTED".into());
        }
        result = Some(build.clone());
    }
    result.ok_or("EVIDENCE_REQUIRED".into())
}

// Shared by the original B RPC and the native-step read-only verifier.
pub(crate) fn recheck_start_qualified(connection:&Connection,c:&VerifiedContext,installation:&str,b:&str,dispatch:&str,
    registrations:&[crate::reference_bridge::Registration],adapter_registrations:&[crate::runtime_state::adapter_qualification::Registration])->Result<()> {
crate::runtime_state::recheck_start(connection, c, b, dispatch, |db| {
            crate::runtime_state::hosted_binding::guard(db,c,installation,b,adapter_registrations)?;
            if let Some((key,digest)) = crate::runtime_state::adapter_qualification::launch_proof(db,c,b)? {
                crate::runtime_state::adapter_qualification::check(db,c,installation,b,(&key,&digest),adapter_registrations,None)?;
            }
            crate::reference_bridge::recheck_purchase_launch(db, c, installation, registrations, b, dispatch)
        })
}
