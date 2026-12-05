//! B-owned plan/binding/action admission. Only synthetic environment receipts are currently supported.
use crate::protocol::object_id as oid;
use crate::{
    VerifiedContext,
    protocol::{canonical, hash_bytes, typed_digest},
    source::business_key,
    work::*,
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
type Result<T> = std::result::Result<T, String>;
pub(crate) type BindingSnapshot = (String, i64, String, String, String, Option<String>, Value);

pub fn permission(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "AcceptPlanPatch" => "plan.edit",
        "BindRun" => "run.bind",
        "ConfirmEnvironment" => "environment.confirm",
        "ActivateBinding" => "run.activate",
        "SetRunMode" => "run.control",
        "ReserveAction" => "action.propose",
        _ => return crate::recovery::permission(kind),
    })
}
pub(crate) fn enqueue(
    db: &Connection,
    ctx: &VerifiedContext,
    id: &str,
    destination: &str,
    body: &Value,
) -> Result<()> {
    let seq: i64 = db
        .query_row(
            "SELECT commit_seq+1 FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
            params![ctx.tenant, ctx.domain],
            |x| x.get(0),
        )
        .map_err(sql)?;
    db.execute("INSERT INTO outbox(tenant_id,domain_id,message_id,causal_seq,destination,body) VALUES(?1,?2,?3,?4,?5,?6)",params![ctx.tenant,ctx.domain,id,seq,destination,canonical(body)?]).map_err(sql)?;
    Ok(())
}
pub(crate) fn binding(db: &Connection, ctx: &VerifiedContext, b: &str) -> Result<BindingSnapshot> {
    let (w,v,a,d,p,e,body):(String,i64,String,String,String,Option<String>,Vec<u8>)=db.query_row("SELECT work_id,revision,admission,desired_mode,prepare_dispatch,environment_ref,body FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",
        params![ctx.tenant,ctx.domain,b],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?,x.get(4)?,x.get(5)?,x.get(6)?))).map_err(sql)?;
    Ok((
        w,
        v,
        a,
        d,
        p,
        e,
        serde_json::from_slice(&body).map_err(|e| e.to_string())?,
    ))
}

pub fn execute(db: &Connection, c: &Value, ctx: &VerifiedContext) -> Result<Value> {
    execute_with_reference(db, c, ctx, &[])
}

pub(crate) fn execute_with_reference(
    db: &Connection, c: &Value, ctx: &VerifiedContext,
    registrations: &[crate::reference_bridge::Registration],
) -> Result<Value> {
    execute_admission(db,c,ctx,registrations,false)
}

/// Only the typed first-send route may first-reserve on a proven no-start predecessor.
pub(crate) fn reserve_unissued(db:&Connection,c:&Value,ctx:&VerifiedContext)->Result<Value> {
    if c["payloadType"]!="ReserveAction" {return Err("INVALID_CONTRACT".into());}
    execute_admission(db,c,ctx,&[],true)
}

fn execute_admission(db:&Connection,c:&Value,ctx:&VerifiedContext,registrations:&[crate::reference_bridge::Registration],unissued:bool)->Result<Value> {
    let p = &c["payload"];
    let kind = text(c, "payloadType")?;
    let w = match kind {
        "AcceptPlanPatch" | "BindRun" => Some(id(p, "workRef")?.to_owned()),
        "ConfirmEnvironment" | "ActivateBinding" | "SetRunMode" => {
            Some(binding(db, ctx, id(p, "bindingRef")?)?.0)
        }
        "ReserveAction" => Some(id(&p["spec"], "originWorkRef")?.to_owned()),
        _ => None,
    };
    if let Some(w) = w {
        crate::authority::write_work(db, ctx, &w, permission(kind).ok_or("UNSUPPORTED")?)?;
        if matches!(kind, "ConfirmEnvironment" | "ActivateBinding" | "ReserveAction") {
            crate::skill_trial::standing_wait::require_consumed(db,ctx,&w)?;
        }
        if matches!(kind, "BindRun" | "ActivateBinding" | "ReserveAction")
            && !(c["extensionId"]==crate::reference_bridge::original_disposition_policy::EXTENSION
                && matches!(kind,"BindRun"|"ActivateBinding")) {
            crate::authority::business_deadline(db, ctx, &w)?;
        }
    }
    match text(c, "payloadType")? {
        "AcceptPlanPatch" => {
            let w = id(p, "workRef")?;
            let (mode, v, _) = work(db, ctx, w)?;
            revision(c, "work", w, v)?;
            let contract_revision: i64 = db.query_row("SELECT contract_revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",
                params![ctx.tenant,ctx.domain,w], |row| row.get(0)).map_err(sql)?;
            revision(c, "contract", &oid("contract", &[w, &contract_revision.to_string()]), contract_revision)?;
            if mode != "ACCEPTED" {
                return Err("VERSION_CONFLICT".into());
            }
            let current:i64=db.query_row("SELECT coalesce(max(revision),0) FROM plan_state WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![ctx.tenant,ctx.domain,w],|x|x.get(0)).map_err(sql)?;
            revision(c, "plan", &oid("plan", &[w]), current)?;
            if qty(p, "basePlanRevision")? != current {
                return Err("VERSION_CONFLICT".into());
            }
            let steps = p["steps"].as_array().ok_or("INVALID_CONTRACT")?;
            let mut edges: std::collections::BTreeMap<String, Vec<String>> =
                std::collections::BTreeMap::new();
            for s in steps {
                if edges
                    .insert(text(s, "stepId")?.into(), Vec::new())
                    .is_some()
                {
                    return Err("INVALID_CONTRACT".into());
                }
            }
            for e in p["dependencies"].as_array().ok_or("INVALID_CONTRACT")? {
                let from = text(e, "fromStepId")?;
                let to = text(e, "toStepId")?;
                if !edges.contains_key(to) {
                    return Err("INVALID_CONTRACT".into());
                }
                edges
                    .get_mut(from)
                    .ok_or("INVALID_CONTRACT")?
                    .push(to.into());
            }
            fn walk(
                node: &str,
                edges: &std::collections::BTreeMap<String, Vec<String>>,
                visiting: &mut std::collections::BTreeSet<String>,
                done: &mut std::collections::BTreeSet<String>,
            ) -> bool {
                if done.contains(node) {
                    return true;
                }
                if !visiting.insert(node.into()) {
                    return false;
                }
                if !edges[node].iter().all(|n| walk(n, edges, visiting, done)) {
                    return false;
                }
                visiting.remove(node);
                done.insert(node.into());
                true
            }
            for node in edges.keys() {
                if !walk(
                    node,
                    &edges,
                    &mut Default::default(),
                    &mut Default::default(),
                ) {
                    return Err("INVALID_CONTRACT".into());
                }
            }
            db.execute(
                "INSERT INTO plan_state VALUES(?1,?2,?3,?4,?5)",
                params![ctx.tenant, ctx.domain, w, current + 1, canonical(p)?],
            )
            .map_err(sql)?;
            db.execute("UPDATE work_items SET revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![ctx.tenant,ctx.domain,w]).map_err(sql)?;
            Ok(json!({"planRef":r(ctx,&oid("plan",&[w])),"invalidatedRefs":[]}))
        }
        "BindRun" => {
            let w = id(p, "workRef")?;
            if crate::context_s3::epoch(db,ctx,w)?>0 && !crate::context_s3::cleanup(db,ctx,w)? {return Err("EVIDENCE_REQUIRED".into());}
            let (mode, v, contract) = work(db, ctx, w)?;
            revision(c, "work", w, v)?;
            let contract_revision:i64=db.query_row("SELECT contract_revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![ctx.tenant,ctx.domain,w],|x|x.get(0)).map_err(sql)?;
            revision(
                c,
                "contract",
                &oid("contract", &[w, &contract_revision.to_string()]),
                contract_revision,
            )?;
            if mode != "ACCEPTED" && !(mode=="CLOSING" && c["extensionId"]==crate::reference_bridge::original_disposition_policy::EXTENSION) {
                return Err("VERSION_CONFLICT".into());
            }
            if p["executionIntent"]["kind"] != "START" {
                return Err("UNSUPPORTED".into());
            }
            let active:i64=db.query_row("SELECT count(*) FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2 AND admission<>'RETIRED'",params![ctx.tenant,ctx.domain],|x|x.get(0)).map_err(sql)?;
            if active >= crate::joint_capacity::binding_limit(db, ctx)? {
                return Err("QUOTA_EXCEEDED".into());
            }
            let hold_prepare = crate::skill_trial::standing_wait::hold_prepare(db,ctx,w)?;
            let b = oid("binding", &[text(p, "runId")?, "0"]);
            let dispatch = oid("prepare", &[&b]);
            db.execute(
                "INSERT INTO run_bindings VALUES(?1,?2,?3,?4,0,'PREPARING','RUN',?5,NULL,NULL,?6)",
                params![ctx.tenant, ctx.domain, b, w, dispatch, canonical(p)?],
            )
            .map_err(sql)?;
            crate::hetero::bind(db, ctx, p, &b, &contract)?;
            let connected = crate::hetero::recheck(db, ctx, &b)?
                .is_some_and(|profile| profile["executionMode"] == "CONNECTED_SERVICE");
            crate::reference_bridge::hold_purchase_prepare(db, ctx, c, registrations)?;
            if crate::reference_bridge::prepare_required(db, ctx, &b)? {
                if connected { return Err("COMBINATION_UNSUPPORTED".into()); }
            } else if !hold_prepare {
                enqueue(
                    db,
                    ctx,
                    &dispatch,
                    if connected {
                        "SERVICE_CONNECTOR"
                    } else {
                        "SUPERVISOR"
                    },
                    p,
                )?;
            }
            Ok(json!({"bindingRef":r(ctx,&b),"prepareDispatchId":dispatch}))
        }
        "ConfirmEnvironment" => {
            let b = id(p, "bindingRef")?;
            let engine_profile = crate::hetero::recheck(db, ctx, b)?;
            if engine_profile
                .as_ref()
                .is_some_and(|p| p["executionMode"] != "HOSTED_ENGINE")
            {
                return Err("CAPABILITY_MISMATCH".into());
            }
            let (_, v, admission, desired, prepare, _, mut body) = binding(db, ctx, b)?;
            revision(c, "binding", b, v)?;
            if admission != "PREPARING" || desired != "RUN" {
                return Err("VERSION_CONFLICT".into());
            }
            crate::continuation::startup_guard(db,ctx,b,None)?;
            let receipt = id(p, "appliedReceiptRef")?;
            let witness = ctx
                .environment_receipts
                .get(receipt)
                .ok_or("EVIDENCE_REQUIRED")?;
            if witness.binding_id != b
                || witness.prepare_dispatch != prepare
                || witness.not_after <= ctx.now
                || witness.profile != "DEV_SYNTHETIC"
            {
                return Err("EVIDENCE_REQUIRED".into());
            }
            if engine_profile.is_some() {
                let attestation = ctx
                    .source_observations
                    .get(&format!("environment:{b}"))
                    .ok_or("EVIDENCE_REQUIRED")?;
                crate::hetero::check_confirmation(
                    db,
                    ctx,
                    b,
                    &p["appliedReceiptRef"],
                    attestation,
                )?;
                body["engineConfirmation"] = attestation.clone();
            }
            body["appliedReceiptRef"] = p["appliedReceiptRef"].clone();
            body["environmentNotAfter"] = json!(witness.not_after);
            db.execute("UPDATE run_bindings SET environment_ref=?4,body=?5,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![ctx.tenant,ctx.domain,b,witness.environment_id,canonical(&body)?]).map_err(sql)?;
            Ok(
                json!({"environmentRef":r(ctx,&witness.environment_id),"confirmationRef":r(ctx,&oid("confirmation",&[b]))}),
            )
        }
        "ActivateBinding" => {
            if let Some(result) = crate::service_calls::activate(db, ctx, c)? {
                return Ok(result);
            }
            let b = id(p, "bindingRef")?;
            crate::hetero::recheck(db, ctx, b)?;
            let (_, v, admission, desired, prepare, env, body) = binding(db, ctx, b)?;
            revision(c, "binding", b, v)?;
            if admission != "PREPARING"
                || desired != "RUN"
                || env.is_none()
                || id(p, "confirmationRef")? != oid("confirmation", &[b])
            {
                return Err("EVIDENCE_REQUIRED".into());
            }
            crate::continuation::startup_guard(db,ctx,b,None)?;
            let receipt = id(&body, "appliedReceiptRef")?;
            crate::hetero::check_confirmation(
                db,
                ctx,
                b,
                &body["appliedReceiptRef"],
                &body["engineConfirmation"],
            )?;
            let witness = ctx
                .environment_receipts
                .get(receipt)
                .ok_or("EVIDENCE_REQUIRED")?;
            if witness.binding_id != b
                || witness.prepare_dispatch != prepare
                || witness.not_after <= ctx.now
                || witness.profile != "DEV_SYNTHETIC"
            {
                return Err("EVIDENCE_REQUIRED".into());
            }
            crate::joint_capacity::admit_session(db, ctx)?;
            let dispatch = oid("activate", &[b]);
            db.execute("UPDATE run_bindings SET admission='ACTIVE',activation_dispatch=?4,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![ctx.tenant,ctx.domain,b,dispatch]).map_err(sql)?;
            enqueue(db, ctx, &dispatch, "SUPERVISOR", &body)?;
            Ok(json!({"envelopeRef":r(ctx,&oid("envelope",&[b])),"startDispatchId":dispatch}))
        }
        "SetRunMode" => {
            let b = id(p, "bindingRef")?;
            let (_, v, _, desired, _, _, _) = binding(db, ctx, b)?;
            revision(c, "binding", b, v)?;
            let next = text(p, "mode")?;
            if next == "RUN" || desired == "STOP" {
                return Err("VERSION_CONFLICT".into());
            }
            db.execute("UPDATE run_bindings SET admission='FENCED',desired_mode=?4,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![ctx.tenant,ctx.domain,b,next]).map_err(sql)?;
            let seq: i64 = db
                .query_row(
                    "SELECT commit_seq+1 FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
                    params![ctx.tenant, ctx.domain],
                    |x| x.get(0),
                )
                .map_err(sql)?;
            let dispatch = format!("signal:{seq}");
            enqueue(db, ctx, &dispatch, "SUPERVISOR", p)?;
            Ok(json!({"fence":(v+1).to_string(),"signalDispatchId":dispatch}))
        }
        "ReserveAction" => {
            let spec = &p["spec"];
            let w = id(spec, "originWorkRef")?;
            let (mode, wv, contract) = work(db, ctx, w)?;
            revision(c, "work", w, wv)?;
            let contract_rev: i64 = db.query_row("SELECT contract_revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",
                params![ctx.tenant,ctx.domain,w], |row| row.get(0)).map_err(sql)?;
            revision(c, "contract", &oid("contract", &[w, &contract_rev.to_string()]), contract_rev)?;
            if mode != "ACCEPTED" {
                return Err("VERSION_CONFLICT".into());
            }
            let count:i64=db.query_row("SELECT count(*) FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![ctx.tenant,ctx.domain,w],|x|x.get(0)).map_err(sql)?;
            if count >= 128 {
                return Err("CAPACITY_EXCEEDED".into());
            }
            for (scope, resource) in [
                ("toolScope", &spec["operationContractRef"]),
                ("dataScope", &spec["sourceAccountRef"]),
            ] {
                if !contract[scope]["allowedRefs"]
                    .as_array()
                    .ok_or("INVALID_CONTRACT")?
                    .contains(resource)
                    || !contract[scope]["purposes"]
                        .as_array()
                        .ok_or("INVALID_CONTRACT")?
                        .contains(&contract["purpose"])
                {
                    return Err("DENIED".into());
                }
            }
            let b = id(p, "bindingRef")?;
            let (bw, bv, admission, desired, _, _, _) = binding(db, ctx, b)?;
            if let Some(profile) = crate::hetero::recheck(db, ctx, b)?
                && !profile["operationContractRefs"]
                    .as_array()
                    .ok_or("INVALID_CONTRACT")?
                    .contains(&spec["operationContractRef"])
            {
                return Err("CAPABILITY_MISMATCH".into());
            }
            revision(c, "binding", b, bv)?;
            if bw != w || (!unissued && (admission != "ACTIVE" || desired != "RUN")) {
                return Err("DENIED".into());
            }
            if unissued {crate::first_send_policy::require_unreserved_prepare(db,ctx,w,b)?;}
            crate::reference_bridge::require_execution_binding(db, ctx, b)?;
            if crate::service_calls::is_service(spec) {
                return crate::service_calls::reserve(db, ctx, c);
            }
            if id(spec, "operationContractRef")? != "synthetic.purchase.submit.1" {
                if id(spec, "operationContractRef")?.starts_with("service.") {
                    return Err("SOURCE_CONTRACT_REQUIRED".into());
                }
                return Err("UNSUPPORTED".into());
            }
            if id(spec, "sourceAccountRef")? != "synthetic-account"
                || spec["effectDomain"] != "synthetic-purchase"
                || spec["businessConflictRef"]["effectScope"] != "synthetic-account:PURCHASE_SUBMIT"
            {
                return Err("INVALID_CONTRACT".into());
            }
            let s2_approval = crate::purchase_s2::reserve(db, ctx, w, spec)?;
            let exposures = spec["maxExposure"].as_array().ok_or("INVALID_CONTRACT")?;
            if exposures.len() != 1
                || exposures[0]["dimension"] != "PURCHASE"
                || exposures[0]["unit"] != "TEST_CNY_FEN"
                || if s2_approval { exposures[0]["amount"] != "24" }
                   else { exposures[0]["amount"] != spec["parameters"]["totalMinor"] }
            {
                return Err("INVALID_CONTRACT".into());
            }
            if spec["parametersDigest"] != typed_digest("ACTION_PARAMETERS", &spec["parameters"])? {
                return Err("INVALID_CONTRACT".into());
            }
            let mut approved = spec.clone();
            approved
                .as_object_mut()
                .ok_or("INVALID_CONTRACT")?
                .remove("approvalRefs");
            let approved_hash = hash_bytes(&canonical(&approved)?);
            let mut product_approval = false;
            for reference in spec["approvalRefs"].as_array().ok_or("INVALID_CONTRACT")? {
                product_approval |= crate::product::action_approval(
                    db,
                    ctx,
                    w,
                    text(reference, "objectId")?,
                    &approved,
                )?;
            }
            if !s2_approval && !product_approval
                && !spec["approvalRefs"]
                    .as_array()
                    .ok_or("INVALID_CONTRACT")?
                    .iter()
                    .any(|a| {
                        a["objectId"]
                            .as_str()
                            .is_some_and(|a| ctx.approved_payloads.get(a) == Some(&approved_hash))
                    })
            {
                return Err("EVIDENCE_REQUIRED".into());
            }
            let plan_rev:i64=db.query_row("SELECT coalesce(max(revision),0) FROM plan_state WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![ctx.tenant,ctx.domain,w],|x|x.get(0)).map_err(sql)?;
            revision(c, "plan", &oid("plan", &[w]), plan_rev)?;
            let plan_body:Vec<u8>=db.query_row("SELECT body FROM plan_state WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND revision=?4",params![ctx.tenant,ctx.domain,w,plan_rev],|x|x.get(0)).map_err(sql)?;
            let plan: Value = serde_json::from_slice(&plan_body).map_err(|e| e.to_string())?;
            let step = id(spec, "planStepRef")?;
            if !plan["steps"]
                .as_array()
                .ok_or("INVALID_CONTRACT")?
                .iter()
                .any(|s| {
                    s["stepId"] == step && s["operationContractRef"] == spec["operationContractRef"]
                })
            {
                return Err("INVALID_CONTRACT".into());
            }
            let key = business_key(&spec["parameters"])?;
            let recovered:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM incident_imports WHERE tenant_id=?1 AND source_account='synthetic-account' AND business_key=?2)",params![ctx.tenant,key],|r|r.get(0)).map_err(sql)?;
            if recovered {
                return Err("CONFLICT_HELD".into());
            }
            let identity = crate::source::business_identity(&spec["parameters"])?;
            for k in [
                "organizationId",
                "requisitionId",
                "approvedBatchId",
                "obligationType",
            ] {
                if spec["businessConflictRef"][k] != identity[k] {
                    return Err("INVALID_CONTRACT".into());
                }
            }
            let scope = text(&spec["businessConflictRef"], "effectScope")?;
            let quarantine:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM scope_quarantines WHERE tenant_id=?1 AND domain_id=?2 AND effect_scope=?3)",params![ctx.tenant,ctx.domain,scope],|x|x.get(0)).map_err(sql)?;
            if quarantine {
                return Err("CONFLICT_HELD".into());
            }
            let action = text(p, "actionId")?;
            let body = canonical(spec)?;
            db.execute(
                "INSERT INTO actions VALUES(?1,?2,?3,?4,?5,0,?6,?7,?8,?9,'NO_ATTEMPT')",
                params![
                    ctx.tenant,
                    ctx.domain,
                    action,
                    w,
                    b,
                    step,
                    id(spec, "occurrenceRef")?,
                    hash_bytes(&body),
                    body
                ],
            )
            .map_err(sql)?;
            db.execute(
                "INSERT INTO effect_claims VALUES(?1,?2,?3,?4,?5)",
                params![ctx.tenant, ctx.domain, scope, key, action],
            )
            .map_err(sql)?;
            let mut reservations = Vec::new();
            for exposure in spec["maxExposure"].as_array().ok_or("INVALID_CONTRACT")? {
                let dim = text(exposure, "dimension")?;
                let unit = text(exposure, "unit")?;
                let max = qty(exposure, "amount")?;
                let allocation = oid("allocation", &[w, dim, unit]);
                let (mut b, _) = budget(db, ctx, &allocation)?;
                b.reserve(max)?;
                save_budget(db, ctx, &allocation, &b)?;
                let reservation = oid("reservation", &[action, dim, unit]);
                db.execute(
                    "INSERT INTO reservations VALUES(?1,?2,?3,?4,?5,0,-1,0,'',NULL,NULL,NULL,NULL,0)",
                    params![ctx.tenant, ctx.domain, reservation, allocation, max],
                )
                .map_err(sql)?;
                reservations.push(r(ctx, &reservation));
            }
            if reservations.is_empty() {
                return Err("EVIDENCE_REQUIRED".into());
            }
            let dispatch = oid("prepare-action", &[action]);
            if !unissued {enqueue(db, ctx, &dispatch, "EGRESS", spec)?;}
            db.execute("UPDATE work_items SET revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![ctx.tenant,ctx.domain,w]).map_err(sql)?;
            Ok(
                json!({"actionRef":r(ctx,action),"reservationRefs":reservations,"claimRef":r(ctx,&key)}),
            )
        }
        _ => crate::recovery::execute(db, c, ctx),
    }
}
