use crate::protocol::object_id as oid;
use crate::{
    VerifiedContext,
    actions::{binding, enqueue},
    egress::SendGrant,
    protocol::{canonical, hash_bytes},
    source::business_key,
    work::*,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
type Result<T> = std::result::Result<T, String>;
pub(crate) fn original_admission_mode(db:&Connection,ctx:&VerifiedContext,action:&str)->Result<Option<String>> {
    // The indexed delivery row is only a lookup hint. A missing, retired or
    // mismatched hint cannot erase the immutable original command's mode.
    let message=oid("prepare-action",&[action]);
    let seq:Option<i64>=db.query_row("SELECT causal_seq FROM outbox WHERE tenant_id=?1 AND domain_id=?2 AND message_id=?3",
        params![ctx.tenant,ctx.domain,message],|row|row.get(0)).optional().map_err(sql)?;
    if let Some(seq)=seq {
        let body:Option<Vec<u8>>=db.query_row("SELECT body FROM facts WHERE tenant_id=?1 AND domain_id=?2 AND commit_seq=?3 AND event_index=0",
            params![ctx.tenant,ctx.domain,seq],|row|row.get(0)).optional().map_err(sql)?;
        if let Some(body)=body {
            let fact:Value=serde_json::from_slice(&body).map_err(|_|"INVALID_CONTRACT")?;
            if fact["command"]["payloadType"]=="ReserveAction" && fact["command"]["payload"]["actionId"]==action
                && fact["result"]["status"]=="COMMITTED" {
                return Ok(fact["command"]["payload"]["admissionMode"].as_str().map(str::to_owned));
            }
        }
    }
    let original:Option<Option<String>>=db.query_row(
        "SELECT json_extract(CAST(body AS TEXT),'$.command.payload.admissionMode') FROM facts
         WHERE tenant_id=?1 AND domain_id=?2 AND event_index=0
         AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='ReserveAction'
         AND json_extract(CAST(body AS TEXT),'$.command.payload.actionId')=?3
         AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED'
         ORDER BY commit_seq LIMIT 1",
        params![ctx.tenant,ctx.domain,action],|row|row.get(0)).optional().map_err(sql)?;
    Ok(original.flatten())
}
fn original_work_cas_required(db:&Connection,ctx:&VerifiedContext,action:&str)->Result<bool> {
    Ok(matches!(original_admission_mode(db,ctx,action)?.as_deref(),Some("WORK_CAS"|"PSP_READSET")))
}

fn effect_key(spec: &Value) -> Result<String> {
    if crate::service_calls::is_service(spec) {
        crate::service_calls::key(spec)
    } else {
        business_key(&spec["parameters"])
    }
}

pub fn permission(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "AdmitAttempt" => "attempt.admit",
        "ObserveEffect" => "effect.observe",
        "ObserveOriginalQueryEffect" => "effect.observe.original",
        "BindRecovery" | "QueryOriginal" | "RebindPreparedRecovery" => "recovery.query",
        _ => return crate::incidents::permission(kind),
    })
}
pub(crate) fn action(
    db: &Connection,
    ctx: &VerifiedContext,
    a: &str,
) -> Result<(String, String, i64, String, Value)> {
    let (w,b,v,k,body):(String,String,i64,String,Vec<u8>)=db.query_row("SELECT work_id,binding_id,revision,effect_knowledge,body FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3",
        params![ctx.tenant,ctx.domain,a],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?,x.get(4)?))).map_err(sql)?;
    Ok((
        w,
        b,
        v,
        k,
        serde_json::from_slice(&body).map_err(|e| e.to_string())?,
    ))
}
fn query_binding(
    db: &Connection,
    ctx: &VerifiedContext,
    b: &str,
    a: &str,
) -> Result<(String, String)> {
    let (action,owner,expiry,task,reservation):(String,String,String,String,String)=db.query_row("SELECT r.action_id,r.owner,r.expires_at,q.task_id,q.reservation_id FROM recovery_bindings r JOIN recovery_query_tasks q ON q.tenant_id=r.tenant_id AND q.domain_id=r.domain_id AND q.task_id=r.query_task_id WHERE r.tenant_id=?1 AND r.domain_id=?2 AND r.recovery_id=?3",
        params![ctx.tenant,ctx.domain,b],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?,x.get(4)?))).map_err(sql)?;
    if action != a || expiry <= ctx.now || !ctx.active_principals.contains(&owner) {
        return Err("DENIED".into());
    }
    let fenced:bool=db.query_row("SELECT fenced FROM recovery_bindings WHERE tenant_id=?1 AND domain_id=?2 AND recovery_id=?3",params![ctx.tenant,ctx.domain,b],|r|r.get(0)).map_err(sql)?;
    if fenced {
        return Err("DENIED".into());
    }
    let current_owner:String=db.query_row("SELECT o.owner FROM recovery_bindings r JOIN obligations o ON o.tenant_id=r.tenant_id AND o.domain_id=r.domain_id AND o.obligation_id=r.obligation_id WHERE r.tenant_id=?1 AND r.domain_id=?2 AND r.recovery_id=?3",params![ctx.tenant,ctx.domain,b],|r|r.get(0)).map_err(sql)?;
    if current_owner != owner {
        return Err("DENIED".into());
    }
    Ok((task, reservation))
}

fn utc_ms(db: &Connection, instant: &str) -> Result<i64> {
    db.query_row(
        "SELECT unixepoch(?1)*1000+CAST(substr(?1,21,3) AS INTEGER)",
        [instant],
        |x| x.get(0),
    )
    .map_err(sql)
}
fn query_limit(db: &Connection, ctx: &VerifiedContext, action: &str) -> Result<i64> {
    let (w, _, _, _, _) = self::action(db, ctx, action)?;
    Ok(qty(
        &work(db, ctx, &w)?.2["recoveryPolicy"],
        "maxAutomaticQueries",
    )?
    .min(8))
}
fn query_count(db: &Connection, ctx: &VerifiedContext, action: &str) -> Result<i64> {
    db.query_row("SELECT count(*) FROM recovery_query_tasks q JOIN recovery_bindings r ON r.tenant_id=q.tenant_id AND r.domain_id=q.domain_id AND r.recovery_id=q.recovery_id WHERE r.tenant_id=?1 AND r.domain_id=?2 AND r.action_id=?3",params![ctx.tenant,ctx.domain,action],|x|x.get(0)).map_err(sql)
}
fn action_poll_window(db: &Connection, ctx: &VerifiedContext, action: &str) -> Result<Option<i64>> {
    db.query_row("SELECT max(p.next_poll_ms) FROM recovery_poll_windows p JOIN recovery_bindings r ON r.tenant_id=p.tenant_id AND r.domain_id=p.domain_id AND r.recovery_id=p.recovery_id WHERE r.tenant_id=?1 AND r.domain_id=?2 AND r.action_id=?3",params![ctx.tenant,ctx.domain,action],|x|x.get(0)).map_err(sql)
}

pub(crate) fn finish_query_task(
    db: &Connection,
    ctx: &VerifiedContext,
    a: &str,
    attempt: &str,
    terminal: bool,
) -> Result<()> {
    let transitioned=db.execute("UPDATE recovery_query_tasks SET state=?4 WHERE tenant_id=?1 AND domain_id=?2 AND state<>'TERMINAL' AND task_id=(SELECT task_id FROM query_attempt_tasks WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3)",params![ctx.tenant,ctx.domain,attempt,if terminal{"TERMINAL"}else{"UNKNOWN"}]).map_err(sql)?;
    if terminal && transitioned > 0 {
        let recovery:String=db.query_row("SELECT binding_id FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3",params![ctx.tenant,ctx.domain,attempt],|x|x.get(0)).map_err(sql)?;
        let count = query_count(db, ctx, a)?;
        let seconds = if count <= 5 {
            1_i64 << ((count - 1).max(0) as u32)
        } else {
            30
        };
        let next = utc_ms(db, &ctx.now)?
            .checked_add(seconds * 1000)
            .ok_or("INVALID_CONTRACT")?;
        db.execute("INSERT INTO recovery_poll_windows VALUES(?1,?2,?3,?4) ON CONFLICT(tenant_id,domain_id,recovery_id) DO UPDATE SET next_poll_ms=max(next_poll_ms,excluded.next_poll_ms)",params![ctx.tenant,ctx.domain,recovery,next]).map_err(sql)?;
    }
    Ok(())
}

pub fn execute(db: &Connection, c: &Value, ctx: &VerifiedContext) -> Result<Value> {
    let p = &c["payload"];
    let req = text(c, "requestId")?;
    match text(c, "payloadType")? {
        "AdmitAttempt" => {
            if text(p,"attemptId")?.starts_with("s4-dispatch:") || text(p,"attemptId")?.starts_with("h.s4-dispatch.") {
                return Err("RESERVED_ATTEMPT_NAMESPACE".into());
            }
            let a = id(p, "actionRef")?;
            let (w, original_binding, v, _, spec) = action(db, ctx, a)?;
            revision(c, "action", a, v)?;
            let purpose = text(p, "purpose")?;
            let b = id(p, "bindingRef")?;
            let mapping = ctx
                .mapped_requests
                .get(id(p, "mappedRequestRef")?)
                .ok_or("EVIDENCE_REQUIRED")?;
            let mut query_task = None;
            let mut protected = None;
            let mut expected = if purpose == "EXECUTE" {
                if ctx.sender_fence != crate::requalification::sender_fence(db, ctx)? {
                    return Err("DENIED".into());
                }
                crate::authority::execute_until(db, ctx, &w, b, "attempt.admit")?;
                protected = crate::purchase_s2::admission(db, ctx, &w, &spec)?;
                crate::hetero::recheck(db, ctx, b)?;
                let (bw, bv, admission, mode, _, _, _) = binding(db, ctx, b)?;
                revision(c, "binding", b, bv)?;
                if b != original_binding
                    || bw != w
                    || admission != "ACTIVE"
                    || mode != "RUN"
                    || work(db, ctx, &w)?.0 != "ACCEPTED"
                {
                    return Err("DENIED".into());
                }
                if !p["previousAttemptRefs"]
                    .as_array()
                    .ok_or("INVALID_CONTRACT")?
                    .is_empty()
                    || !p["retryProofRefs"]
                        .as_array()
                        .ok_or("INVALID_CONTRACT")?
                        .is_empty()
                {
                    return Err("UNSUPPORTED".into());
                }
                let scope = text(&spec["businessConflictRef"], "effectScope")?;
                let quarantined:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM scope_quarantines WHERE tenant_id=?1 AND domain_id=?2 AND effect_scope=?3)",params![ctx.tenant,ctx.domain,scope],|x|x.get(0)).map_err(sql)?;
                if quarantined {
                    return Err("CONFLICT_HELD".into());
                }
                if crate::service_calls::is_service(&spec) {
                    crate::service_calls::require_link(db, ctx, a)?;
                    crate::service_calls::mapping(db, ctx, &spec, true)?
                } else if let Some(mapping) =
                    crate::federation_shared::mapping(db, ctx, a, &spec, true)?
                {
                    mapping
                } else {
                    json!({"parameters":spec["parameters"],"businessKey":business_key(&spec["parameters"])?,
                    "providerIdempotencyKey":crate::source::idempotency_key(&spec["parameters"])?,"sourceFence":crate::requalification::sender_fence(db,ctx)?.to_string()})
                }
            } else {
                let owner:String=db.query_row("SELECT owner FROM recovery_bindings WHERE tenant_id=?1 AND domain_id=?2 AND recovery_id=?3",params![ctx.tenant,ctx.domain,b],|r|r.get(0)).map_err(sql)?;
                if owner != ctx.principal {
                    crate::authority::write_work(db, ctx, &w, "attempt.admit")?;
                }
                let bv:i64=db.query_row("SELECT revision FROM recovery_bindings WHERE tenant_id=?1 AND domain_id=?2 AND recovery_id=?3",params![ctx.tenant,ctx.domain,b],|x|x.get(0)).map_err(sql)?;
                revision(c, "binding", b, bv)?;
                let (task, _) = query_binding(db, ctx, b, a)?;
                let changed=db.execute("UPDATE recovery_query_tasks SET state='ADMITTED' WHERE tenant_id=?1 AND domain_id=?2 AND task_id=?3 AND state='PREPARED'",params![ctx.tenant,ctx.domain,task]).map_err(sql)?;
                if changed != 1 {
                    return Err("CONFLICT_HELD".into());
                }
                query_task = Some(task);
                if crate::service_calls::is_service(&spec) {
                    crate::service_calls::mapping(db, ctx, &spec, false)?
                } else if let Some(mapping) =
                    crate::federation_shared::mapping(db, ctx, a, &spec, false)?
                {
                    mapping
                } else {
                    json!({"businessKey":business_key(&spec["parameters"])?})
                }
            };
            if let Some((guard, _)) = &protected {
                expected["executionGuard"] = guard.clone();
                expected["quoteRef"] = json!("Q-01");
            }
            if let Some(task) = query_task.as_ref() {
                if let Some(query_mapping) = crate::purchase_s2::query_mapping(db,ctx,&w,&spec,task)? { expected=query_mapping; }
            }
            if mapping != &expected {
                return Err("INVALID_CONTRACT".into());
            }
            // Consume the original T1 mode only after the existing EXECUTE or
            // original-QUERY authorization. A foreign caller must not learn
            // this mode/version through a new early validation error.
            let work_required=original_work_cas_required(db,ctx,a)?;
            if work_required && c["expectedVersions"].get("work").is_none() {
                return Err("WORK_VERSION_REQUIRED".into());
            }
            // Both comparison and the later update share this savepoint.
            let work_cas = if c["expectedVersions"].get("work").is_some() {
                let actual = work(db, ctx, &w)?.1;
                revision(c, "work", &w, actual)?;
                Some(actual.checked_add(1).ok_or("MAINTENANCE_REQUIRED")?)
            } else { None };
            if ctx.sender_fence <= 0 || ctx.send_not_after <= ctx.now {
                return Err("DENIED".into());
            }
            let mut not_after = ctx
                .send_not_after
                .as_str()
                .min(text(c, "deadline")?)
                .to_string();
            if purpose == "EXECUTE" {
                not_after = not_after.min(crate::authority::execute_until(
                    db,
                    ctx,
                    &w,
                    b,
                    "attempt.admit",
                )?);
            }
            if let Some((_, limit)) = protected { not_after = not_after.min(limit); }
            if purpose == "QUERY" {
                let expires:String=db.query_row("SELECT expires_at FROM recovery_bindings WHERE tenant_id=?1 AND domain_id=?2 AND recovery_id=?3",params![ctx.tenant,ctx.domain,b],|r|r.get(0)).map_err(sql)?;
                not_after=not_after.min(expires);
            }
            if purpose == "QUERY" && expected.get("queryOccurrence").is_some() {
                if let (_,Some(limit)) = crate::purchase_s2::query_terms(db,ctx,&w,a)? { not_after = not_after.min(limit); }
            }
            let grant = SendGrant {
                tenant: ctx.tenant.clone(),
                domain: ctx.domain.clone(),
                attempt_id: text(p, "attemptId")?.into(),
                subject_id: a.into(),
                purpose: purpose.into(),
                sender_fence: ctx.sender_fence,
                mapped_request_digest: hash_bytes(&canonical(mapping)?),
                not_after: not_after.clone(),
            };
            db.execute(
                "INSERT INTO attempt_identities VALUES(?1,?2,?3,'ACTION')",
                params![ctx.tenant, ctx.domain, grant.attempt_id],
            )
            .map_err(sql)?;
            db.execute(
                "INSERT INTO attempts VALUES(?1,?2,?3,?4,?5,?6,0,?7,?8,?9)",
                params![
                    ctx.tenant,
                    ctx.domain,
                    grant.attempt_id,
                    a,
                    purpose,
                    b,
                    grant.mapped_request_digest,
                    canonical(mapping)?,
                    canonical(&serde_json::to_value(&grant).map_err(|e| e.to_string())?)?
                ],
            )
            .map_err(sql)?;
            if purpose == "EXECUTE" && crate::service_calls::is_service(&spec) {
                crate::service_calls::link_attempt(db, ctx, a, &grant.attempt_id)?;
            }
            if let Some(task) = query_task {
                db.execute(
                    "INSERT INTO query_attempt_tasks VALUES(?1,?2,?3,?4)",
                    params![ctx.tenant, ctx.domain, grant.attempt_id, task],
                )
                .map_err(sql)?;
            }
            if purpose == "EXECUTE" {
                db.execute("UPDATE actions SET effect_knowledge='POSSIBLE',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3",params![ctx.tenant,ctx.domain,a]).map_err(sql)?;
            }
            if let Some(next) = work_cas {
                let changed=db.execute("UPDATE work_items SET revision=?4 WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND revision=?5",params![ctx.tenant,ctx.domain,w,next,next-1]).map_err(sql)?;
                if changed!=1 { return Err("VERSION_CONFLICT".into()); }
            }
            enqueue(
                db,
                ctx,
                &oid("send", &[&grant.attempt_id]),
                "EGRESS",
                &serde_json::to_value(grant).map_err(|e| e.to_string())?,
            )?;
            Ok(
                json!({"attemptRef":r(ctx,text(p,"attemptId")?),"sendGrantRef":r(ctx,&oid("send-grant",&[text(p,"attemptId")?])),"notAfter":not_after}),
            )
        }
        "ObserveEffect" => {
            let a = id(p, "actionRef")?;
            let w = action(db, ctx, a)?.0;
            crate::authority::write_work(db, ctx, &w, "effect.observe")?;
            adopt_effect(db,c,ctx,false)
        }
        "ObserveOriginalQueryEffect" => {
            let verified_final_receipt=crate::original_effect::authorize(db,c,ctx)?;
            adopt_effect(db,c,ctx,verified_final_receipt)
        }
        "RebindPreparedRecovery" => crate::prepared_query_rebind::execute(db,c,ctx),
        "BindRecovery" => {
            let a = id(p, "actionRef")?;
            let (w, _, v, _, spec) = action(db, ctx, a)?;
            revision(c, "action", a, v)?;
            let obligation = id(p, "obligationRef")?;
            let (owner,ov,ow,status):(String,i64,String,String)=db.query_row("SELECT owner,revision,work_id,status FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3",params![ctx.tenant,ctx.domain,obligation],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?))).map_err(sql)?;
            revision(c, "obligation", obligation, ov)?;
            if ow != w || ctx.principal != owner || !ctx.active_principals.contains(&owner) {
                return Err("DENIED".into());
            }
            if status == "RESOLVED" { return Err("EVIDENCE_REQUIRED".into()); }
            let work_cas=if c["expectedVersions"].get("work").is_some() {
                let actual=work(db,ctx,&w)?.1;revision(c,"work",&w,actual)?;
                Some(actual.checked_add(1).ok_or("MAINTENANCE_REQUIRED")?)
            }else{None};
            let qp = &p["queryParameters"];
            if qp["sourceAccountRef"] != spec["sourceAccountRef"]
                || qp["businessConflictRef"] != spec["businessConflictRef"]
                || id(p, "queryContractRef")?
                    != if crate::service_calls::is_service(&spec) {
                        "service.query.1"
                    } else {
                        "synthetic.purchase.query.1"
                    }
            {
                return Err("INVALID_CONTRACT".into());
            }
            let env = ctx
                .environment_receipts
                .get(id(p, "environmentQualificationRef")?)
                .ok_or("EVIDENCE_REQUIRED")?;
            if env.not_after <= ctx.now || env.profile != "DEV_SYNTHETIC" {
                return Err("EVIDENCE_REQUIRED".into());
            }
            let allocation = id(p, "resourceAllocationRef")?;
            let (mut b, av) = budget(db, ctx, allocation)?;
            revision(c, "allocation", allocation, av)?;
            let (allocated_work,dimension,unit):(String,String,String)=db.query_row("SELECT work_id,dimension,unit FROM allocations WHERE tenant_id=?1 AND domain_id=?2 AND allocation_id=?3",params![ctx.tenant,ctx.domain,allocation],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?))).map_err(sql)?;
            if unit != "TEST_QUERY_UNITS" || dimension != "QUERY" || allocated_work != w {
                return Err("INVALID_CONTRACT".into());
            }
            if query_count(db, ctx, a)? >= query_limit(db, ctx, a)? {
                return Err("QUOTA_EXCEEDED".into());
            }
            let active:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM recovery_query_tasks q JOIN recovery_bindings r ON r.tenant_id=q.tenant_id AND r.domain_id=q.domain_id AND r.recovery_id=q.recovery_id WHERE r.tenant_id=?1 AND r.domain_id=?2 AND r.action_id=?3 AND q.state<>'TERMINAL')",params![ctx.tenant,ctx.domain,a],|x|x.get(0)).map_err(sql)?;
            if active {
                return Err("CONFLICT_HELD".into());
            }
            if action_poll_window(db, ctx, a)?
                .is_some_and(|next| utc_ms(db, &ctx.now).map_or(true, |now| now < next))
            {
                return Err("RETRY_LATER".into());
            }
            let (fee, window) = crate::purchase_s2::query_terms(db,ctx,&w,a)?;
            b.reserve(fee)?;
            save_budget(db, ctx, allocation, &b)?;
            let recovery = oid("recovery", &[&ctx.logical_client, req]);
            let task = oid("query", &[&ctx.logical_client, req, "0"]);
            let query_request = oid("query-request", &[&ctx.logical_client, req, "0"]);
            db.execute(
                "INSERT INTO reservations VALUES(?1,?2,?3,?4,?5,0,-1,0,'',NULL,NULL,NULL,NULL,0)",
                params![ctx.tenant, ctx.domain, task, allocation, fee],
            )
            .map_err(sql)?;
            db.execute(
                "INSERT INTO recovery_bindings(tenant_id,domain_id,recovery_id,action_id,obligation_id,owner,allocation_id,query_task_id,query_request_id,revision,expires_at,body) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,0,?10,?11)",
                params![
                    ctx.tenant,
                    ctx.domain,
                    recovery,
                    a,
                    obligation,
                    owner,
                    allocation,
                    task,
                    query_request,
                    window.as_ref().map_or(env.not_after.as_str(),|w| w.as_str().min(env.not_after.as_str())),
                    canonical(p)?
                ],
            )
            .map_err(sql)?;
            db.execute(
                "INSERT INTO recovery_query_tasks VALUES(?1,?2,?3,?4,?5,'PREPARED',?3)",
                params![ctx.tenant, ctx.domain, task, recovery, query_request],
            )
            .map_err(sql)?;
            enqueue(db, ctx, &oid("prepare", &[&task]), "EGRESS", p)?;
            if let Some(next)=work_cas {
                let changed=db.execute("UPDATE work_items SET revision=?4 WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND revision=?5",params![ctx.tenant,ctx.domain,w,next,next-1]).map_err(sql)?;
                if changed!=1 {return Err("VERSION_CONFLICT".into());}
            }
            Ok(
                json!({"recoveryBindingRef":r(ctx,&recovery),"queryDispatchId":oid("prepare",&[&task]),"queryTaskId":task,"queryRequestId":query_request}),
            )
        }
        "QueryOriginal" => {
            let recovery = id(p, "recoveryBindingRef")?;
            let bv:i64=db.query_row("SELECT revision FROM recovery_bindings WHERE tenant_id=?1 AND domain_id=?2 AND recovery_id=?3",params![ctx.tenant,ctx.domain,recovery],|x|x.get(0)).map_err(sql)?;
            revision(c, "recoveryBinding", recovery, bv)?;
            let (action,owner):(String,String)=db.query_row("SELECT action_id,owner FROM recovery_bindings WHERE tenant_id=?1 AND domain_id=?2 AND recovery_id=?3",params![ctx.tenant,ctx.domain,recovery],|x|Ok((x.get(0)?,x.get(1)?))).map_err(sql)?;
            if ctx.principal != owner {
                return Err("DENIED".into());
            }
            let (task, _) = query_binding(db, ctx, recovery, &action)?;
            let requested = text(p, "queryRequestId")?;
            let prior:Option<String>=db.query_row("SELECT task_id FROM recovery_query_tasks WHERE tenant_id=?1 AND domain_id=?2 AND recovery_id=?3 AND query_request_id=?4",params![ctx.tenant,ctx.domain,recovery,requested],|x|x.get(0)).optional().map_err(sql)?;
            if let Some(existing) = prior {
                return Ok(json!({"queryTaskRef":r(ctx,&existing)}));
            }
            let state:String=db.query_row("SELECT state FROM recovery_query_tasks WHERE tenant_id=?1 AND domain_id=?2 AND task_id=?3",params![ctx.tenant,ctx.domain,task],|x|x.get(0)).map_err(sql)?;
            if state != "TERMINAL" {
                return Err("CONFLICT_HELD".into());
            }
            let next_poll = action_poll_window(db, ctx, &action)?;
            if next_poll.is_none_or(|next| utc_ms(db, &ctx.now).map_or(true, |now| now < next)) {
                return Err("RETRY_LATER".into());
            }
            if query_count(db, ctx, &action)? >= query_limit(db, ctx, &action)? {
                return Err("QUOTA_EXCEEDED".into());
            }
            let allocation:String=db.query_row("SELECT allocation_id FROM recovery_bindings WHERE tenant_id=?1 AND domain_id=?2 AND recovery_id=?3",params![ctx.tenant,ctx.domain,recovery],|x|x.get(0)).map_err(sql)?;
            let (mut budget, _) = budget(db, ctx, &allocation)?;
            let (work, _, _, _, _) = self::action(db,ctx,&action)?;
            let (fee, _) = crate::purchase_s2::query_terms(db,ctx,&work,&action)?;
            budget.reserve(fee)?;
            save_budget(db, ctx, &allocation, &budget)?;
            let next_task = oid("query", &[recovery, requested]);
            db.execute(
                "INSERT INTO reservations VALUES(?1,?2,?3,?4,?5,0,-1,0,'',NULL,NULL,NULL,NULL,0)",
                params![ctx.tenant, ctx.domain, next_task, allocation, fee],
            )
            .map_err(sql)?;
            db.execute(
                "INSERT INTO recovery_query_tasks VALUES(?1,?2,?3,?4,?5,'PREPARED',?3)",
                params![ctx.tenant, ctx.domain, next_task, recovery, requested],
            )
            .map_err(sql)?;
            db.execute("UPDATE recovery_bindings SET query_task_id=?4,query_request_id=?5,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND recovery_id=?3",params![ctx.tenant,ctx.domain,recovery,next_task,requested]).map_err(sql)?;
            enqueue(db, ctx, &oid("prepare", &[&next_task]), "EGRESS", p)?;
            Ok(json!({"queryTaskRef":r(ctx,&next_task)}))
        }
        _ => crate::incidents::execute(db, c, ctx),
    }
}

pub fn stored_grant(db: &Connection, ctx: &VerifiedContext, attempt: &str) -> Result<SendGrant> {
    if !ctx.can_read_results {
        return Err("DENIED".into());
    }
    let body: Vec<u8> = db
        .query_row(
            "SELECT send_grant FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3 UNION ALL SELECT send_grant FROM incident_query_attempts WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3",
            params![ctx.tenant, ctx.domain, attempt],
            |x| x.get(0),
        )
        .map_err(sql)?;
    serde_json::from_slice(&body).map_err(|e| e.to_string())
}
pub fn recheck(db: &Connection, ctx: &VerifiedContext, g: &SendGrant) -> Result<()> {
    let kind:String=db.query_row("SELECT subject_kind FROM attempt_identities WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3",params![ctx.tenant,ctx.domain,g.attempt_id],|x|x.get(0)).map_err(sql)?;
    if kind == "INCIDENT" {
        return crate::incidents::recheck(db, ctx, g);
    }
    if !ctx.permissions.contains("attempt.admit")
        || ctx.sender_fence != g.sender_fence
        || g.not_after <= ctx.now
    {
        return Err("DENIED".into());
    }
    if canonical(
        &serde_json::to_value(stored_grant(db, ctx, &g.attempt_id)?).map_err(|e| e.to_string())?,
    )? != canonical(&serde_json::to_value(g).map_err(|e| e.to_string())?)?
    {
        return Err("DENIED".into());
    }
    let (w, b, _, _, spec) = action(db, ctx, &g.subject_id)?;
    if g.purpose == "EXECUTE" {
        crate::authority::execute_until(db, ctx, &w, &b, "attempt.admit")?;
        crate::purchase_s2::recheck(db, ctx, &w, &spec)?;
        crate::federation_shared::recheck(db, ctx, &g.subject_id)?;
        crate::federation::admission(db, ctx, &w)?;
        crate::hetero::recheck(db, ctx, &b)?;
        if crate::service_calls::is_service(&spec) {
            crate::service_calls::mapping(db, ctx, &spec, true)?;
        }
        let (_, _, admission, mode, _, _, _) = binding(db, ctx, &b)?;
        let domain_mode: String = db
            .query_row(
                "SELECT mode FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
                params![ctx.tenant, ctx.domain],
                |x| x.get(0),
            )
            .map_err(sql)?;
        let quarantined:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM scope_quarantines WHERE tenant_id=?1 AND domain_id=?2 AND effect_scope=?3)",params![ctx.tenant,ctx.domain,text(&spec["businessConflictRef"],"effectScope")?],|x|x.get(0)).map_err(sql)?;
        if admission != "ACTIVE"
            || mode != "RUN"
            || work(db, ctx, &w)?.0 != "ACCEPTED"
            || domain_mode != "SERVING"
            || quarantined
        {
            return Err("DENIED".into());
        }
    } else {
        let recovery:String=db.query_row("SELECT binding_id FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3",params![ctx.tenant,ctx.domain,g.attempt_id],|x|x.get(0)).map_err(sql)?;
        let owner:String=db.query_row("SELECT owner FROM recovery_bindings WHERE tenant_id=?1 AND domain_id=?2 AND recovery_id=?3",params![ctx.tenant,ctx.domain,recovery],|r|r.get(0)).map_err(sql)?;
        if owner != ctx.principal {
            crate::authority::write_work(db, ctx, &w, "attempt.admit")?;
        }
        let (current_task, _) = query_binding(db, ctx, &recovery, &g.subject_id)?;
        let (task,state):(String,String)=db.query_row("SELECT q.task_id,q.state FROM query_attempt_tasks link JOIN recovery_query_tasks q ON q.tenant_id=link.tenant_id AND q.domain_id=link.domain_id AND q.task_id=link.task_id WHERE link.tenant_id=?1 AND link.domain_id=?2 AND link.attempt_id=?3",params![ctx.tenant,ctx.domain,g.attempt_id],|x|Ok((x.get(0)?,x.get(1)?))).map_err(sql)?;
        if task != current_task || !matches!(state.as_str(), "ADMITTED" | "UNKNOWN") {
            return Err("DENIED".into());
        }
    }
    Ok(())
}

fn adopt_effect(db:&Connection,c:&Value,ctx:&VerifiedContext,verified_final_receipt:bool)->Result<Value> {
    let p=&c["payload"];let a=id(p,"actionRef")?;let w=action(db,ctx,a)?.0;
            let (_, _, _, current, spec) = action(db, ctx, a)?;
            let attempt = id(p, "attemptRef")?;
            let subject:String=db.query_row("SELECT action_id FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3",params![ctx.tenant,ctx.domain,attempt],|x|x.get(0)).map_err(sql)?;
            if subject != a {
                return Err("INVALID_CONTRACT".into());
            }
            let observation_id = id(p, "sourceObservationRef")?;
            let observation = ctx
                .source_observations
                .get(observation_id)
                .ok_or("EVIDENCE_REQUIRED")?;
            let mapped_digest:String=db.query_row("SELECT mapped_digest FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3",params![ctx.tenant,ctx.domain,attempt],|x|x.get(0)).map_err(sql)?;
            if observation["observationId"] != observation_id
                || observation["attemptId"] != attempt
                || observation["subjectId"] != a
                || observation["mappedRequestDigest"] != mapped_digest
            {
                return Err("INVALID_CONTRACT".into());
            }
            let body = canonical(observation)?;
            let digest = hash_bytes(&body);
            let old:Option<String>=db.query_row("SELECT digest FROM source_observations WHERE tenant_id=?1 AND domain_id=?2 AND observation_id=?3",params![ctx.tenant,ctx.domain,observation_id],|x|x.get(0)).optional().map_err(sql)?;
            if old.as_ref().is_some_and(|old| old != &digest) {
                return Err("DISPUTED".into());
            }
            if old.is_some() {
                return Ok(
                    json!({"evidenceRef":r(ctx,observation_id),"effectKnowledge":current,"obligationRefs":[]}),
                );
            }
            let response = &observation["rawResponse"];
            crate::purchase_s2::check_observation(db,ctx,&w,response)?;
            crate::federation_shared::validate_observation(db, ctx, a, response)?;
            let mut next = current.clone();
            if response["knowledge"] == "CONFIRMED" {
                if response["businessKey"] != effect_key(&spec)? {
                    return Err("DENIED".into());
                }
                if response["parametersDigest"] != hash_bytes(&canonical(&spec["parameters"])?)
                    || current == "CONFIRMED_ABSENT"
                {
                    next = "DISPUTED".into();
                } else if current != "DISPUTED" {
                    next = "CONFIRMED".into();
                }
            }
            if response["knowledge"] == "NOT_FOUND" && !crate::service_calls::is_service(&spec) {
                // Strict read of every original grant and typed authorization;
                // expiry, grant closure and supersession do not erase exposure.
                // Errors abort this transaction and preserve UNKNOWN/claims.
                let maximum_old_fence =
                    crate::first_send_absence::maximum_exposure_fence(db, ctx, a)?;
                let shared = crate::federation_shared::scope_for(db, ctx, &spec)?.is_some();
                if (shared && crate::federation_shared::complete_absence(db, ctx, a, response)?)
                    || (!shared
                        && crate::source::complete_absence_proof(
                            response,
                            &business_key(&spec["parameters"])?,
                            maximum_old_fence,
                        ))
                {
                    next = match current.as_str() {
                        "DISPUTED" | "CONFIRMED" | "PARTIAL" => "DISPUTED",
                        _ => "CONFIRMED_ABSENT",
                    }
                    .into();
                }
            }
            // Adopt late uncertainty and reactivate the original owner atomically.
            // Commitment stays closed; money and EXECUTE exposure remain unchanged.
            let mut reopened = Vec::<Value>::new();
            if matches!(next.as_str(), "POSSIBLE" | "PARTIAL" | "DISPUTED") {
                let primary = oid("owner", &[&w]);
                let (owner, status, version): (String, String, i64) = db.query_row(
                    "SELECT owner,status,revision FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3 AND work_id=?4",
                    params![ctx.tenant,ctx.domain,primary,w],
                    |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
                ).map_err(sql)?;
                if status == "RESOLVED" {
                    let revision = version.checked_add(1).ok_or("VERSION_CONFLICT")?;
                    let changed = db.execute(
                        "UPDATE obligations SET status='OPEN',revision=?4 WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3 AND revision=?5 AND status='RESOLVED'",
                        params![ctx.tenant,ctx.domain,primary,revision,version],
                    ).map_err(sql)?;
                    if changed != 1 { return Err("VERSION_CONFLICT".into()); }
                    reopened.push(json!({"kind":"POST_CLOSE_TAIL_REOPENED","obligationRef":r(ctx,&primary),"owner":owner,"observationRef":r(ctx,observation_id),"revision":revision.to_string()}));
                }
            }
            // No effect proof releases monetary/query cost finality or reopens an EXECUTE opportunity.
            if old.is_none() {
                db.execute(
                    "INSERT INTO source_observations VALUES(?1,?2,?3,?4,?5)",
                    params![ctx.tenant, ctx.domain, observation_id, digest, body],
                )
                .map_err(sql)?;
            }
            db.execute("UPDATE actions SET effect_knowledge=?4,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3",params![ctx.tenant,ctx.domain,a,next]).map_err(sql)?;
            let purpose:String=db.query_row("SELECT purpose FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3",params![ctx.tenant,ctx.domain,attempt],|x|x.get(0)).map_err(sql)?;
            if purpose == "QUERY" {
                let terminal = (matches!(
                    response["knowledge"].as_str(),
                    Some("NOT_FOUND" | "CONFIRMED")
                ) && response["businessKey"] == effect_key(&spec)?)
                    || verified_final_receipt
                    || (crate::service_calls::is_service(&spec)
                        && observation["localQueryTransportSettled"] == true);
                finish_query_task(db, ctx, a, attempt, terminal)?;
            }
            Ok(
                json!({"evidenceRef":r(ctx,observation_id),"effectKnowledge":next,"obligationRefs":reopened.iter().map(|item|item["obligationRef"].clone()).collect::<Vec<_>>()}),
            )

}
