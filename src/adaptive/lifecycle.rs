use super::*;

pub(super) fn execute(db: &Connection, cmd: &Value, c: &VerifiedContext) -> Result<Value> {
    let p = &cmd["payload"];
    match text(cmd, "payloadType")? {
        "RecordAdaptiveRound" => round(db, c, p),
        "RequestAdaptiveChange" => request(db, cmd, c),
        "AdvanceAdaptiveChange" => advance(db, c, p),
        _ => Err("UNSUPPORTED".into()),
    }
}
fn round(db: &Connection, c: &VerifiedContext, p: &Value) -> Result<Value> {
    let d = id(p, "decisionRef")?;
    let eid = id(p, "evaluationRef")?;
    let(w,bytes,evaluator,cr,criteria):(String,Vec<u8>,String,i64,i64)=db.query_row("SELECT work_id,body,evaluator_id,contract_revision,criteria_revision FROM evaluations WHERE tenant_id=?1 AND domain_id=?2 AND evaluation_id=?3",params![c.tenant,c.domain,eid],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).map_err(sql)?;
    let value = decision(db, c, &w, d)?;
    if evaluator == c.principal || cr != qty(&value["basis"], "contractRevision")? {
        return Err("SCOPE_DENIED".into());
    }
    let old = decode(bytes)?;
    let current = crate::product::adaptive_evaluate(
        db,
        c,
        &w,
        criteria,
        old["evidenceRefs"].as_array().ok_or("INVALID_CONTRACT")?,
    )?;
    if current != old {
        return Err("STALE_VERSION".into());
    }
    let prior:Option<String>=db.query_row("SELECT evaluation_id FROM adaptive_rounds WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND decision_id=?4",params![c.tenant,c.domain,w,d],|r|r.get(0)).optional().map_err(sql)?;
    if let Some(prior) = prior {
        return if prior == eid {
            Ok(json!({"roundRecorded":true}))
        } else {
            Err("IDEMPOTENCY_CONFLICT".into())
        };
    }
    let before:Option<Vec<u8>>=db.query_row("SELECT gaps FROM adaptive_rounds WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 ORDER BY rowid DESC LIMIT 1",params![c.tenant,c.domain,w],|r|r.get(0)).optional().map_err(sql)?;
    let now = current["gaps"].as_array().ok_or("INVALID_CONTRACT")?;
    let progress = if let Some(before) = before {
        let before = decode(before)?;
        let before = before.as_array().ok_or("INVALID_CONTRACT")?;
        now.len() < before.len() && now.iter().all(|v| before.contains(v))
    } else {
        false
    };
    db.execute(
        "INSERT INTO adaptive_rounds VALUES(?1,?2,?3,?4,?5,?6)",
        params![c.tenant, c.domain, w, d, eid, canonical(&current["gaps"])?],
    )
    .map_err(sql)?;
    db.execute("UPDATE adaptive_counters SET completed_rounds=completed_rounds+1,no_progress_count=CASE WHEN ?4 THEN 0 ELSE no_progress_count+1 END,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,w,progress]).map_err(sql)?;
    Ok(json!({"roundRecorded":true,"effectiveProgress":progress}))
}
fn request(db: &Connection, cmd: &Value, c: &VerifiedContext) -> Result<Value> {
    let p = &cmd["payload"];
    let d = id(p, "decisionRef")?;
    let w:String=db.query_row("SELECT work_id FROM adaptive_decisions WHERE tenant_id=?1 AND domain_id=?2 AND decision_id=?3",params![c.tenant,c.domain,d],|r|r.get(0)).map_err(sql)?;
    let value = decision(db, c, &w, d)?;
    let key = text(p, "changeId")?;
    let dg = hash_bytes(&canonical(p)?);
    let old:Option<(String,String)>=db.query_row("SELECT target_digest,phase FROM adaptive_changes WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND change_id=?4",params![c.tenant,c.domain,w,key],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?;
    if let Some((old, phase)) = old {
        return if old == dg {
            Ok(json!({"changeId":key,"phase":phase}))
        } else {
            Err("IDEMPOTENCY_CONFLICT".into())
        };
    }
    let b = coordinator(db, c, &w, qty(&value, "coordinatorEpoch")?)?;
    if !c.permissions.contains("run.control") {
        return Err("DENIED".into());
    }
    let target = &p["targetManifestRef"];
    let bytes:Vec<u8>=db.query_row("SELECT body FROM runtime_contexts WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND manifest_id=?4",params![c.tenant,c.domain,w,id(target,"ref")?],|r|r.get(0)).map_err(sql)?;
    body(db, c, &w, target, &decode(bytes)?)?;
    if p["targetPolicyVersion"] != "office-adapt-1" {
        return Err("UNSUPPORTED".into());
    }
    db.execute(
        "INSERT INTO adaptive_changes VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,'REQUESTED',NULL)",
        params![
            c.tenant,
            c.domain,
            w,
            key,
            d,
            b,
            dg,
            canonical(target)?,
            text(p, "targetPolicyVersion")?
        ],
    )
    .map_err(sql)?;
    let (_, bv, _, _, _, _, _) = crate::actions::binding(db, c, &b)?;
    let mut control = cmd.clone();
    control["payloadType"] = "SetRunMode".into();
    control["payload"] = json!({"bindingRef":r(c,&b),"mode":"QUIESCE","reason":"ADAPTIVE_CHANGE"});
    control["expectedVersions"]["binding"] = json!({"ref":r(c,&b),"revision":bv.to_string()});
    crate::actions::execute(db, &control, c)?;
    Ok(json!({"changeId":key,"phase":"REQUESTED"}))
}
fn advance(db: &Connection, c: &VerifiedContext, p: &Value) -> Result<Value> {
    let w = id(p, "workRef")?;
    read(db, c, w)?;
    if !c.permissions.contains("run.control") {
        return Err("DENIED".into());
    }
    let key = text(p, "changeId")?;
    let(old,phase,new,manifest):(String,String,Option<String>,Vec<u8>)=db.query_row("SELECT old_binding,phase,new_binding,target_manifest FROM adaptive_changes WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND change_id=?4",params![c.tenant,c.domain,w,key],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).map_err(sql)?;
    let target = text(p, "phase")?;
    if phase == target {
        if p.get("newBindingRef").is_some() && new.as_deref() != Some(id(p, "newBindingRef")?) {
            return Err("IDEMPOTENCY_CONFLICT".into());
        }
        return Ok(json!({"changeId":key,"phase":phase}));
    }
    let permitted = matches!(
        (phase.as_str(), target),
        ("REQUESTED", "QUIESCING")
            | ("QUIESCING", "EXIT_CONFIRMED")
            | ("EXIT_CONFIRMED", "NEW_BOUND")
            | ("NEW_BOUND", "ACTIVE")
            | (
                "REQUESTED" | "QUIESCING" | "EXIT_CONFIRMED" | "NEW_BOUND",
                "BLOCKED"
            )
            | ("BLOCKED", "EXIT_CONFIRMED")
    );
    if !permitted {
        return Err("STALE_VERSION".into());
    }
    let (_, _, admission, _, _, _, _) = crate::actions::binding(db, c, &old)?;
    if matches!(target, "EXIT_CONFIRMED" | "NEW_BOUND" | "ACTIVE") {
        let released:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM runtime_run_heads WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3 AND slot_state='RELEASED' AND observation='EXITED')",params![c.tenant,c.domain,old],|r|r.get(0)).map_err(sql)?;
        if admission != "RETIRED" || !released {
            return Err("EVIDENCE_REQUIRED".into());
        }
    }
    let mut new = new;
    if target == "NEW_BOUND" {
        let nb = id(p, "newBindingRef")?;
        let (bw, _, a, _, _, _, b) = crate::actions::binding(db, c, nb)?;
        if nb == old
            || bw != w
            || a != "PREPARING"
            || b["executionIntent"]["kind"] != "START"
            || b["continuation"]["oldBindingRef"] != r(c, &old)
        {
            return Err("EVIDENCE_REQUIRED".into());
        }
        new = Some(nb.into());
    }
    if target == "ACTIVE" {
        let nb = new.as_deref().ok_or("EVIDENCE_REQUIRED")?;
        let (_, _, a, m, _, _, _) = crate::actions::binding(db, c, nb)?;
        if a != "ACTIVE" || m != "RUN" {
            return Err("EVIDENCE_REQUIRED".into());
        }
        let expected = id(&decode(manifest)?, "ref")?.to_owned();
        let launch:Vec<u8>=db.query_row("SELECT body FROM runtime_launches WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,nb],|r|r.get(0)).map_err(sql)?;
        if decode(launch)?["manifest"] != expected {
            return Err("EVIDENCE_REQUIRED".into());
        }
    }
    db.execute("UPDATE adaptive_changes SET phase=?4,new_binding=?5 WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND change_id=?6",params![c.tenant,c.domain,w,target,new,key]).map_err(sql)?;
    Ok(json!({"changeId":key,"phase":target}))
}
