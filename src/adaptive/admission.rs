use super::*;
use crate::protocol::{command_fingerprint, object_id};

fn basis(db: &Connection, c: &VerifiedContext, w: &str, v: &Value, initial: bool) -> Result<()> {
    let (mode, wr, co) = crate::product::read_work(db, c, w)?;
    let cr:i64=db.query_row("SELECT contract_revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)?;
    let pr:i64=db.query_row("SELECT coalesce(max(revision),0) FROM plan_state WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)?;
    if mode != "ACCEPTED"
        || qty(v, "contractRevision")? != cr
        || initial && (qty(v, "workRevision")? != wr || qty(v, "planRevision")? != pr)
        || text(v, "notAfter")? <= c.now.as_str()
        || text(v, "notAfter")? > text(&co, "deadline")?
    {
        return Err("STALE_VERSION".into());
    }
    let seq: i64 = db
        .query_row(
            "SELECT commit_seq FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
            params![c.tenant, c.domain],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if qty(v, "eventCursor")? > seq {
        return Err("STALE_VERSION".into());
    }
    let a = &v["manifestRef"];
    let bytes:Vec<u8>=db.query_row("SELECT body FROM runtime_contexts WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND manifest_id=?4 AND contract_revision=?5",params![c.tenant,c.domain,w,id(a,"ref")?,cr],|r|r.get(0)).map_err(|_|"EVIDENCE_REQUIRED")?;
    let manifest = decode(bytes)?;
    body(db, c, w, a, &manifest)?;
    if text(&manifest, "expiry")? <= c.now.as_str() {
        return Err("EVIDENCE_REQUIRED".into());
    }
    for entry in manifest["entries"].as_array().ok_or("INVALID_CONTRACT")? {
        crate::product::fresh(db, c, &entry["artifactRef"], text(&co, "purpose")?)?;
    }
    for e in v["dependencyRefs"].as_array().ok_or("INVALID_CONTRACT")? {
        crate::product::adaptive_evidence(db, c, text(e, "objectId")?, w)?;
    }
    Ok(())
}
fn feedbacks(db: &Connection, c: &VerifiedContext, w: &str, d: &Value) -> Result<()> {
    let mut q=db.prepare("SELECT h.source_id,h.event_id,h.source_revision,h.digest,h.status,f.body,f.body_ref FROM adaptive_feedback_heads h JOIN adaptive_feedback f ON f.tenant_id=h.tenant_id AND f.domain_id=h.domain_id AND f.work_id=h.work_id AND f.source_id=h.source_id AND f.event_id=h.event_id AND f.source_revision=h.source_revision AND f.digest=h.digest WHERE h.tenant_id=?1 AND h.domain_id=?2 AND h.work_id=?3").map_err(sql)?;
    let refs = d["feedbackRefs"].as_array().ok_or("INVALID_CONTRACT")?;
    let mut current = Vec::new();
    for row in q
        .query_map(params![c.tenant, c.domain, w], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Vec<u8>>(5)?,
                r.get::<_, Vec<u8>>(6)?,
            ))
        })
        .map_err(sql)?
    {
        let (source, event, rev, digest, status, bytes, artifact) = row.map_err(sql)?;
        if status != "VALID" {
            return Err("EVIDENCE_REQUIRED".into());
        }
        let f = decode(bytes)?;
        if text(&f, "notAfter")? <= c.now.as_str() {
            return Err("EVIDENCE_REQUIRED".into());
        }
        body(db, c, w, &decode(artifact)?, &f)?;
        let reference = r(
            c,
            &object_id(
                "adaptive-feedback",
                &[w, &source, &event, &rev.to_string(), &digest],
            ),
        );
        if !refs.contains(&reference) {
            return Err("STALE_VERSION".into());
        }
        current.push(reference);
    }
    if refs.iter().any(|r| !current.contains(r)) {
        return Err("STALE_VERSION".into());
    }
    Ok(())
}
fn pending_effect(db: &Connection, c: &VerifiedContext, w: &str) -> Result<bool> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND effect_knowledge IN('POSSIBLE','PARTIAL','DISPUTED')) OR EXISTS(SELECT 1 FROM runtime_native_operations n JOIN run_bindings b USING(tenant_id,domain_id,binding_id) WHERE n.tenant_id=?1 AND n.domain_id=?2 AND b.work_id=?3 AND n.state<>'DONE')",params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)
}
pub(super) fn execute(db: &Connection, cmd: &Value, c: &VerifiedContext) -> Result<Value> {
    let p = &cmd["payload"];
    match text(cmd, "payloadType")? {
        "AcquireCoordinator" => {
            let w = id(p, "workRef")?;
            let co = read(db, c, w)?;
            let b = id(p, "bindingRef")?;
            let (bw, bv, a, m, _, _, _) = crate::actions::binding(db, c, b)?;
            if bw != w || a != "ACTIVE" || m != "RUN" || !crate::authority::allowed(db, c)? {
                return Err("STALE_VERSION".into());
            }
            let prior:Option<(i64,String)>=db.query_row("SELECT epoch,binding_id FROM adaptive_coordinators WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,w],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?;
            let expected = qty(p, "expectedEpoch")?;
            if prior.as_ref().map(|r| r.0).unwrap_or(0) != expected {
                return Err("STALE_COORDINATOR".into());
            }
            if let Some((_, old)) = prior {
                let (_, _, oa, om, _, _, _) = crate::actions::binding(db, c, &old)?;
                if oa == "ACTIVE" && om == "RUN" {
                    return Err("STALE_COORDINATOR".into());
                }
            }
            let epoch = expected.checked_add(1).ok_or("LIMIT_EXCEEDED")?;
            db.execute("INSERT INTO adaptive_coordinators VALUES(?1,?2,?3,'office-adapt-1',?4,?5,?6,?7,?8) ON CONFLICT(tenant_id,domain_id,work_id,dimension) DO UPDATE SET epoch=excluded.epoch,binding_id=excluded.binding_id,binding_revision=excluded.binding_revision,principal_id=excluded.principal_id,logical_client_id=excluded.logical_client_id",params![c.tenant,c.domain,w,epoch,b,bv,c.principal,c.logical_client]).map_err(sql)?;
            // A Work deadline is established once; restarts and new Runs never extend it.
            let deadline = crate::host::utc_from_seconds(
                crate::adaptive::rules::seconds(&c.now)?
                    .checked_add(120)
                    .ok_or("LIMIT_EXCEEDED")?,
            );
            let deadline = deadline.as_str().min(text(&co, "deadline")?);
            db.execute("INSERT OR IGNORE INTO adaptive_counters(tenant_id,domain_id,work_id,policy_scope,deadline) VALUES(?1,?2,?3,'office-adapt-1',?4)",params![c.tenant,c.domain,w,deadline]).map_err(sql)?;
            Ok(json!({"epoch":epoch.to_string(),"capability":"RUN_BOUNDARY_ONLY"}))
        }
        "AdoptFeedback" => {
            let f = &p["feedback"];
            let w = id(f, "workRef")?;
            let co = read(db, c, w)?;
            let source = id(f, "sourceRef")?;
            let witness = c
                .source_observations
                .get(text(f, "eventId")?)
                .ok_or("EVIDENCE_REQUIRED")?;
            if source != c.principal
                || !c.permissions.contains("source.attest")
                || witness["purpose"] != "ADAPTIVE_FEEDBACK"
                || witness["feedback"] != *f
            {
                return Err("SCOPE_DENIED".into());
            }
            let received:String=db.query_row("SELECT received_at FROM adaptive_ingress WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND source_id=?4 AND event_id=?5",params![c.tenant,c.domain,w,source,text(f,"eventId")?],|r|r.get(0)).map_err(|_|"EVIDENCE_REQUIRED")?;
            if f["receivedAt"] != received
                || text(f, "observedAt")? > received.as_str()
                || text(f, "notAfter")? <= c.now.as_str()
                || text(f, "notAfter")? > text(&co, "deadline")?
            {
                return Err("STALE_VERSION".into());
            }
            let subject = &f["subjectRef"];
            if *subject != r(c, w)
                && !co["dataScope"]["allowedRefs"]
                    .as_array()
                    .ok_or("INVALID_CONTRACT")?
                    .contains(subject)
            {
                return Err("SCOPE_DENIED".into());
            }
            for e in f["basisRefs"].as_array().ok_or("INVALID_CONTRACT")? {
                crate::product::adaptive_evidence(db, c, text(e, "objectId")?, w)?;
            }
            if p["digest"] != digest("Feedback", f)? {
                return Err("EVIDENCE_REQUIRED".into());
            }
            body(db, c, w, &p["bodyRef"], f)?;
            let event = text(f, "eventId")?;
            let rev = qty(f, "sourceRevision")?;
            let dg = text(p, "digest")?;
            let subject = id(f, "subjectRef")?;
            let prior:Option<(i64,String,String)>=db.query_row("SELECT source_revision,digest,event_id FROM adaptive_feedback_heads WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND source_id=?4 AND subject_id=?5",params![c.tenant,c.domain,w,source,subject],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sql)?;
            let conflict:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM adaptive_feedback WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND source_id=?4 AND event_id=?5 AND source_revision=?6 AND digest<>?7)",params![c.tenant,c.domain,w,source,event,rev,dg],|r|r.get(0)).map_err(sql)?;
            let status = if conflict
                || prior
                    .as_ref()
                    .is_some_and(|(v, d, e)| *v == rev && (d != dg || e != event))
            {
                "DISPUTED"
            } else {
                "VALID"
            };
            let count:i64=db.query_row("SELECT count(*) FROM adaptive_feedback_heads WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)?;
            if prior.is_none() && count >= 128 {
                return Err("LIMIT_EXCEEDED".into());
            }
            db.execute("INSERT OR IGNORE INTO adaptive_feedback VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",params![c.tenant,c.domain,w,source,event,rev,dg,subject,c.now,canonical(f)?,canonical(&p["bodyRef"])?]).map_err(sql)?;
            if prior.as_ref().is_none_or(|(v, _, _)| rev >= *v) {
                db.execute("INSERT INTO adaptive_feedback_heads VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9) ON CONFLICT(tenant_id,domain_id,work_id,source_id,subject_id) DO UPDATE SET source_revision=excluded.source_revision,event_id=excluded.event_id,digest=excluded.digest,status=excluded.status",params![c.tenant,c.domain,w,source,subject,rev,event,dg,status]).map_err(sql)?;
            }
            Ok(
                json!({"feedbackRef":r(c,&object_id("adaptive-feedback",&[w,source,event,&rev.to_string(),dg])),"status":if prior.is_some_and(|(v,_,_)|rev<v){"STALE"}else{status}}),
            )
        }
        "RecordAdaptiveDecision" => {
            let d = &p["decision"];
            let state = &p["state"];
            let w = id(&d["scope"], "workRef")?;
            let key = object_id("adaptive-decision", &[w, text(d, "decisionId")?]);
            if p["digest"] != digest("Decision", d)? {
                return Err("EVIDENCE_REQUIRED".into());
            }
            let old:Option<String>=db.query_row("SELECT admission_digest FROM adaptive_decisions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND decision_id=?4",params![c.tenant,c.domain,w,key],|r|r.get(0)).optional().map_err(sql)?;
            if let Some(old) = old {
                read(db, c, w)?;
                return if old == hash_bytes(&canonical(p)?) {
                    Ok(json!({"decisionRef":r(c,&key)}))
                } else {
                    Err("IDEMPOTENCY_CONFLICT".into())
                };
            }
            let b = coordinator(db, c, w, qty(d, "coordinatorEpoch")?)?;
            let (_, bv, _, _, _, _, _) = crate::actions::binding(db, c, &b)?;
            if d["scope"] != state["scope"]
                || d["basis"] != state["basis"]
                || id(&d["scope"], "runRef")? != b
                || qty(&d["scope"], "bindingRevision")? != bv
                || qty(&d["scope"], "environmentGeneration")? != bv
                || d["policyVersion"] != "office-adapt-1"
            {
                return Err("STALE_VERSION".into());
            }
            basis(db, c, w, &d["basis"], true)?;
            feedbacks(db, c, w, d)?;
            body(db, c, w, &p["bodyRef"], d)?;
            body(db, c, w, &d["stateRef"], state)?;
            for e in state["observed"].as_array().ok_or("INVALID_CONTRACT")? {
                let e = crate::product::adaptive_evidence(db, c, text(e, "objectId")?, w)?;
                if e["type"] == "SELF_ASSESSMENT" {
                    return Err("EVIDENCE_REQUIRED".into());
                }
            }
            crate::product::adaptive_evidence(db, c, id(state, "assessmentRef")?, w)?;
            for h in state["hypotheses"].as_array().ok_or("INVALID_CONTRACT")? {
                for k in ["support", "counter"] {
                    for e in h[k].as_array().ok_or("INVALID_CONTRACT")? {
                        crate::product::adaptive_evidence(db, c, text(e, "objectId")?, w)?;
                    }
                }
            }
            let candidates = d["candidates"].as_array().ok_or("INVALID_CONTRACT")?;
            let co = read(db, c, w)?;
            if candidates.len() > 4
                || candidates.len() as i64 > qty(&co["adaptiveBounds"], "maxCandidates")?
            {
                return Err("LIMIT_EXCEEDED".into());
            }
            let mut ids = std::collections::BTreeSet::new();
            for cand in candidates {
                if !ids.insert(text(cand, "id")?) {
                    return Err("INVALID_CONTRACT".into());
                }
            }
            let chosen = candidates
                .iter()
                .find(|x| x["id"] == d["chosenId"])
                .ok_or("INVALID_CONTRACT")?;
            if chosen.get("excludedReason").is_some()
                || text(chosen, "expiresAt")? <= c.now.as_str()
            {
                return Err("EVIDENCE_REQUIRED".into());
            }
            let mode = text(chosen, "mode")?;
            if text(&d["basis"], "evaluatorVersion")? != "office-rules-1" {
                return Err("UNSUPPORTED".into());
            }
            for e in d["rationaleRefs"].as_array().ok_or("INVALID_CONTRACT")? {
                crate::product::adaptive_evidence(db, c, text(e, "objectId")?, w)?;
            }
            let decision_count:i64=db.query_row("SELECT count(*) FROM adaptive_decisions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)?;
            if decision_count >= 128 {
                return Err("LIMIT_EXCEEDED".into());
            }
            if mode == "STOP" && d["goal"] != "STOP_REQUIRED"
                || matches!(mode, "EXPLORE" | "EXPLOIT") && d["goal"] != "CONTINUE"
            {
                return Err("INVALID_CONTRACT".into());
            }
            if mode == "EXPLORE" {
                let gaps = state["uncertainties"]
                    .as_array()
                    .ok_or("INVALID_CONTRACT")?;
                for gap in chosen["gapRefs"].as_array().ok_or("INVALID_CONTRACT")? {
                    let uncertainty = gaps
                        .iter()
                        .find(|v| v["id"] == gap["objectId"])
                        .ok_or("EVIDENCE_REQUIRED")?;
                    for subject in uncertainty["subjectRefs"]
                        .as_array()
                        .ok_or("INVALID_CONTRACT")?
                    {
                        if !co["dataScope"]["allowedRefs"]
                            .as_array()
                            .ok_or("INVALID_CONTRACT")?
                            .contains(subject)
                        {
                            return Err("SCOPE_DENIED".into());
                        }
                    }
                }
                if p["steps"]
                    .as_array()
                    .ok_or("INVALID_CONTRACT")?
                    .iter()
                    .filter(|s| s["command"]["payloadType"] == "BeginNativeEvidence")
                    .count()
                    != 1
                {
                    return Err("INVALID_CONTRACT".into());
                }
            }
            if matches!(mode, "WAIT" | "ESCALATE") {
                let a = &chosen["proposalRef"];
                let witness = c
                    .artifact_witnesses
                    .get(id(a, "ref")?)
                    .ok_or("EVIDENCE_REQUIRED")?;
                let v = &witness["body"];
                body(db, c, w, a, v)?;
                let exists: bool = if mode == "WAIT" {
                    db.query_row("SELECT EXISTS(SELECT 1 FROM waits w JOIN runtime_wait_heads h USING(tenant_id,domain_id,wait_id,generation) WHERE w.tenant_id=?1 AND w.domain_id=?2 AND w.work_id=?3 AND h.reference_id=?4 AND w.state IN('WAITING','READY') AND w.deadline>?5)",params![c.tenant,c.domain,w,id(v,"waitRef")?,c.now],|r|r.get(0)).map_err(sql)?
                } else {
                    db.query_row("SELECT EXISTS(SELECT 1 FROM human_work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND human_work_id=?4 AND state IN('OPEN','CLAIMED') AND not_after>?5)",params![c.tenant,c.domain,w,id(v,"humanWorkRef")?,c.now],|r|r.get(0)).map_err(sql)?
                };
                if !exists || !p["steps"].as_array().ok_or("INVALID_CONTRACT")?.is_empty() {
                    return Err("EVIDENCE_REQUIRED".into());
                }
            }
            if d["goal"] == "SUFFICIENT_FOR_REVIEW" {
                let evaluation = id(
                    &c.artifact_witnesses
                        .get(id(&chosen["proposalRef"], "ref")?)
                        .ok_or("EVIDENCE_REQUIRED")?["body"],
                    "evaluationRef",
                )?;
                let (ev,evactor,criteria):(Vec<u8>,String,i64)=db.query_row("SELECT body,evaluator_id,criteria_revision FROM evaluations WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND evaluation_id=?4",params![c.tenant,c.domain,w,evaluation],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(sql)?;
                let ev = decode(ev)?;
                let current = crate::product::adaptive_evaluate(
                    db,
                    c,
                    w,
                    criteria,
                    ev["evidenceRefs"].as_array().ok_or("INVALID_CONTRACT")?,
                )?;
                if evactor == c.principal
                    || current["gaps"].as_array().is_none_or(|a| !a.is_empty())
                {
                    return Err("EVIDENCE_REQUIRED".into());
                }
            }
            if matches!(mode, "EXPLORE" | "EXPLOIT") {
                if chosen["resources"].as_array().is_none_or(|a| a.is_empty())
                    || chosen["resources"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|r| qty(r, "amount").unwrap_or(0) <= 0)
                {
                    return Err("LIMIT_EXCEEDED".into());
                }
                for resource in chosen["resources"].as_array().unwrap() {
                    let remaining:i64=db.query_row("SELECT approved-charged-outstanding-child_net FROM allocations WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND dimension=?4 AND unit=?5",params![c.tenant,c.domain,w,text(resource,"dimension")?,text(resource,"unit")?],|r|r.get(0)).map_err(sql)?;
                    if qty(resource, "amount")? > remaining {
                        return Err("LIMIT_EXCEEDED".into());
                    }
                }
                body(db, c, w, &chosen["proposalRef"], &p["steps"])?;
            } else if mode == "STOP"
                && (chosen.get("proposalRef").is_some()
                    || !p["steps"].as_array().ok_or("INVALID_CONTRACT")?.is_empty())
            {
                return Err("SCOPE_DENIED".into());
            }
            let mut seen = Vec::new();
            for step in p["steps"].as_array().ok_or("INVALID_CONTRACT")? {
                let command = &step["command"];
                let k = text(command, "payloadType")?;
                if !matches!(
                    k,
                    "AcceptPlanPatch"
                        | "ReserveAction"
                        | "RegisterWait"
                        | "AppendEvidence"
                        | "BeginNativeEvidence"
                ) {
                    return Err("UNSUPPORTED".into());
                }
                if k == "ReserveAction" && id(&command["payload"]["spec"], "originWorkRef")? != w
                    || k != "ReserveAction"
                        && command["payload"].get("workRef").is_some()
                        && id(&command["payload"], "workRef")? != w
                {
                    return Err("SCOPE_DENIED".into());
                }
                if step["dependsOn"]
                    .as_array()
                    .ok_or("INVALID_CONTRACT")?
                    .iter()
                    .any(|r| !seen.contains(r))
                {
                    return Err("INVALID_CONTRACT".into());
                }
                let sid = text(step, "stepId")?;
                if seen.contains(&r(c, sid)) {
                    return Err("INVALID_CONTRACT".into());
                }
                seen.push(r(c, sid));
                command_fingerprint(command)?;
                let used:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM command_results WHERE tenant_id=?1 AND domain_id=?2 AND logical_client_id=?3 AND request_id=?4)",params![c.tenant,c.domain,c.logical_client,text(command,"requestId")?],|r|r.get(0)).map_err(sql)?;
                if used {
                    return Err("IDEMPOTENCY_CONFLICT".into());
                }
            }
            let (explored,np,deadline):(i64,i64,String)=db.query_row("SELECT explored_count,no_progress_count,deadline FROM adaptive_counters WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,w],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(sql)?;
            if mode == "EXPLORE"
                && (explored >= 3
                    || np >= qty(&co["adaptiveBounds"], "maxNoProgressRounds")?.min(2)
                    || c.now >= deadline
                    || chosen["gapRefs"].as_array().is_none_or(|a| a.is_empty()))
            {
                return Err("LIMIT_EXCEEDED".into());
            }
            if matches!(mode, "EXPLORE" | "EXPLOIT") {
                let unknown:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND effect_knowledge IN('POSSIBLE','PARTIAL','DISPUTED')) OR EXISTS(SELECT 1 FROM runtime_native_operations n JOIN run_bindings b USING(tenant_id,domain_id,binding_id) WHERE n.tenant_id=?1 AND n.domain_id=?2 AND b.work_id=?3 AND n.state<>'DONE')",params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)?;
                if unknown {
                    return Err("ORIGINAL_EFFECT_PENDING".into());
                }
            }
            db.execute(
                "INSERT INTO adaptive_decisions VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                params![
                    c.tenant,
                    c.domain,
                    w,
                    key,
                    qty(d, "coordinatorEpoch")?,
                    b,
                    text(p, "digest")?,
                    canonical(d)?,
                    canonical(state)?,
                    canonical(&p["bodyRef"])?,
                    hash_bytes(&canonical(p)?)
                ],
            )
            .map_err(sql)?;
            for step in p["steps"].as_array().unwrap() {
                let command = &step["command"];
                db.execute(
                    "INSERT INTO adaptive_steps VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                    params![
                        c.tenant,
                        c.domain,
                        w,
                        key,
                        text(step, "stepId")?,
                        c.logical_client,
                        text(command, "requestId")?,
                        text(&command_fingerprint(command)?, "hex")?,
                        canonical(command)?,
                        canonical(&step["dependsOn"])?
                    ],
                )
                .map_err(sql)?;
            }
            Ok(json!({"decisionRef":r(c,&key)}))
        }
        _ => Err("UNSUPPORTED".into()),
    }
}
pub(super) fn pre_step(db: &Connection, c: &VerifiedContext, wrapper: &Value) -> Result<()> {
    if !installed(db)? {
        return Err("UNSUPPORTED".into());
    }
    if !c.permissions.contains("adaptive.coordinate") {
        return Err("DENIED".into());
    }
    let p = &wrapper["payload"];
    let d = id(p, "decisionRef")?;
    let sid = text(p, "stepId")?;
    let(w,client,fp,deps):(String,String,String,Vec<u8>)=db.query_row("SELECT work_id,logical_client_id,fingerprint,dependencies FROM adaptive_steps WHERE tenant_id=?1 AND domain_id=?2 AND decision_id=?3 AND step_id=?4",params![c.tenant,c.domain,d,sid],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).map_err(sql)?;
    let command = &p["command"];
    if client != c.logical_client
        || fp != text(&command_fingerprint(command)?, "hex")?
        || wrapper["requestId"] != command["requestId"]
    {
        return Err("IDEMPOTENCY_CONFLICT".into());
    }
    let prior:Option<String>=db.query_row("SELECT wrapper_fingerprint FROM adaptive_step_results WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND decision_id=?4 AND step_id=?5",params![c.tenant,c.domain,w,d,sid],|r|r.get(0)).optional().map_err(sql)?;
    if let Some(old) = prior {
        read(db, c, &w)?;
        return if old == text(&command_fingerprint(wrapper)?, "hex")? {
            Ok(())
        } else {
            Err("IDEMPOTENCY_CONFLICT".into())
        };
    }
    let d = decision(db, c, &w, d)?;
    coordinator(db, c, &w, qty(&d, "coordinatorEpoch")?)?;
    basis(db, c, &w, &d["basis"], false)?;
    feedbacks(db, c, &w, &d)?;
    let chosen = d["candidates"]
        .as_array()
        .ok_or("INVALID_CONTRACT")?
        .iter()
        .find(|v| v["id"] == d["chosenId"])
        .ok_or("INVALID_CONTRACT")?;
    if matches!(text(chosen, "mode")?, "EXPLORE" | "EXPLOIT") && pending_effect(db, c, &w)? {
        return Err("ORIGINAL_EFFECT_PENDING".into());
    }
    if text(chosen, "expiresAt")? <= c.now.as_str() {
        return Err("STALE_VERSION".into());
    }
    if chosen["mode"] == "EXPLORE" {
        let (np,deadline):(i64,String)=db.query_row("SELECT no_progress_count,deadline FROM adaptive_counters WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,w],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
        let co = read(db, c, &w)?;
        if np >= qty(&co["adaptiveBounds"], "maxNoProgressRounds")?.min(2) || c.now >= deadline {
            return Err("LIMIT_EXCEEDED".into());
        }
    }
    for dep in decode(deps)?.as_array().ok_or("INVALID_CONTRACT")? {
        let complete:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM adaptive_step_results WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND decision_id=?4 AND step_id=?5)",params![c.tenant,c.domain,w,id(p,"decisionRef")?,text(dep,"objectId")?],|r|r.get(0)).map_err(sql)?;
        if !complete {
            return Err("DEPENDENCY_PENDING".into());
        }
    }
    Ok(())
}
pub(super) fn post_step(
    db: &Connection,
    c: &VerifiedContext,
    wrapper: &Value,
    result: &Value,
) -> Result<()> {
    if result["status"] != "COMMITTED" {
        return Ok(());
    }
    let p = &wrapper["payload"];
    let d = id(p, "decisionRef")?;
    let sid = text(p, "stepId")?;
    let w:String=db.query_row("SELECT work_id FROM adaptive_steps WHERE tenant_id=?1 AND domain_id=?2 AND decision_id=?3 AND step_id=?4",params![c.tenant,c.domain,d,sid],|r|r.get(0)).map_err(sql)?;
    let value = decision(db, c, &w, d)?;
    let chosen = value["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == value["chosenId"])
        .unwrap();
    let count:i64=db.query_row("SELECT count(*) FROM adaptive_step_results WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND decision_id=?4",params![c.tenant,c.domain,w,d],|r|r.get(0)).map_err(sql)?;
    if chosen["mode"] == "EXPLORE" && count == 0 {
        let changed=db.execute("UPDATE adaptive_counters SET explored_count=explored_count+1,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND explored_count<3 AND deadline>?4",params![c.tenant,c.domain,w,c.now]).map_err(sql)?;
        if changed != 1 {
            return Err("LIMIT_EXCEEDED".into());
        }
    }
    if p["command"]["payloadType"] == "BeginNativeEvidence" {
        db.execute("INSERT INTO adaptive_native_dispatches(tenant_id,domain_id,work_id,decision_id,step_id,operation_id) VALUES(?1,?2,?3,?4,?5,?6)",params![c.tenant,c.domain,w,d,sid,id(&result["result"],"operationRef")?]).map_err(sql)?;
    }
    db.execute(
        "INSERT INTO adaptive_step_results VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![
            c.tenant,
            c.domain,
            w,
            d,
            sid,
            text(&command_fingerprint(wrapper)?, "hex")?,
            canonical(result)?
        ],
    )
    .map_err(sql)?;
    Ok(())
}
