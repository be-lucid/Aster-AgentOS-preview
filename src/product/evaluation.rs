use super::*;
pub(crate) fn evidence(db: &Connection, c: &VerifiedContext, eid: &str, w: &str) -> Result<Value> {
    let body:Vec<u8>=db.query_row("SELECT e.body FROM evidence e JOIN evidence_subjects s USING(tenant_id,domain_id,evidence_id) WHERE e.tenant_id=?1 AND e.domain_id=?2 AND e.evidence_id=?3 AND ((s.subject_kind='WORK' AND s.subject_id=?4) OR(s.subject_kind='ACTION' AND s.subject_id IN(SELECT action_id FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?4)))",params![c.tenant,c.domain,eid,w],|r|r.get(0)).map_err(sql)?;
    let p: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    fresh(db, c, &p["artifactRef"], text(&p, "purpose")?)?;
    let(rev,fp):(i64,String)=db.query_row("SELECT source_revision,fingerprint FROM product_evidence_heads WHERE tenant_id=?1 AND domain_id=?2 AND source_id=?3 AND artifact_id=?4",params![c.tenant,c.domain,id(&p,"sourceRef")?,id(&p["artifactRef"],"ref")?],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
    if rev != qty(&p, "sourceRevision")? || fp != hash_bytes(&canonical(&p)?) {
        return Err("DISPUTED".into());
    }
    Ok(p)
}
pub(crate) fn evaluate(
    db: &Connection,
    c: &VerifiedContext,
    w: &str,
    criteria: i64,
    refs: &[Value],
) -> Result<Value> {
    let (_, _, contract) = read_work(db, c, w)?;
    let mut results = Vec::new();
    let mut gaps = Vec::new();
    let all = contract["criteria"].as_array().ok_or("INVALID_CONTRACT")?;
    if all.is_empty() {
        return Err("EVIDENCE_REQUIRED".into());
    }
    for criterion in all {
        if qty(criterion, "revision")? != criteria {
            return Err("VERSION_CONFLICT".into());
        }
        let cid = text(criterion, "criterionId")?;
        let mut matched = None;
        if text(&criterion["validWindow"], "notBefore")? <= c.now.as_str()
            && c.now.as_str() < text(&criterion["validWindow"], "notAfter")?
        {
            for reference in refs {
                let Ok(e) = evidence(db, c, text(reference, "objectId")?, w) else {
                    continue;
                };
                if !criterion["witnessTypes"]
                    .as_array()
                    .ok_or("INVALID_CONTRACT")?
                    .contains(&e["type"])
                    || !criterion["allowedSources"]
                        .as_array()
                        .ok_or("INVALID_CONTRACT")?
                        .contains(&e["sourceRef"])
                    || text(&e, "observedAt")? < text(&criterion["validWindow"], "notBefore")?
                    || text(&e, "observedAt")? >= text(&criterion["validWindow"], "notAfter")?
                {
                    continue;
                }
                let target:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM evidence_subjects WHERE tenant_id=?1 AND domain_id=?2 AND evidence_id=?3 AND subject_kind=?4)",params![c.tenant,c.domain,text(reference,"objectId")?,text(criterion,"targetType")?],|r|r.get(0)).map_err(sql)?;
                if !target {
                    continue;
                }
                let rule = &criterion["rule"];
                let valid = match text(rule, "kind")? {
                    "ARTIFACT_AVAILABLE" => {
                        e["type"] == "ARTIFACT"
                            && e["artifactRef"]["mediaType"] == rule["mediaType"]
                            && qty(&e["artifactRef"], "sizeBytes")? <= qty(rule, "maxBytes")?
                    }
                    "SOURCE_EFFECT_MATCH" => {
                        let action:Option<Vec<u8>>=db.query_row("SELECT body FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND effect_knowledge='CONFIRMED' AND action_id IN(SELECT subject_id FROM evidence_subjects WHERE tenant_id=?1 AND domain_id=?2 AND evidence_id=?4 AND subject_kind='ACTION')",params![c.tenant,c.domain,w,text(reference,"objectId")?],|r|r.get(0)).optional().map_err(sql)?;
                        let spec = action
                            .map(|v| serde_json::from_slice::<Value>(&v))
                            .transpose()
                            .map_err(|e| e.to_string())?;
                        e["type"] == "SOURCE_EFFECT"
                            && spec.is_some_and(|s| {
                                s["operationContractRef"] == rule["operationContractRef"]
                                    && s["parametersDigest"] == rule["parametersDigest"]
                            })
                    }
                    "USAGE_FINAL" => {
                        let(total,pending):(i64,i64)=db.query_row("SELECT count(*),coalesce(sum(CASE WHEN r.finality=0 THEN 1 ELSE 0 END),0) FROM reservations r JOIN allocations a USING(tenant_id,domain_id,allocation_id) WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.work_id=?3 AND a.dimension=?4 AND a.unit=?5",params![c.tenant,c.domain,w,text(rule,"dimension")?,text(rule,"unit")?],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
                        e["type"] == "USAGE" && total > 0 && pending == 0
                    }
                    "HUMAN_DECISION" => {
                        let found:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM human_decisions d JOIN human_work_items h USING(tenant_id,domain_id,human_work_id) WHERE h.tenant_id=?1 AND h.domain_id=?2 AND h.work_id=?3 AND h.contract_revision=?4 AND h.question_type=?5 AND d.subject_digest=?6 AND d.decision IN('APPROVE','ACCEPT') AND d.decider=?7)",params![c.tenant,c.domain,w,contract_version(db,c,w)?,text(rule,"questionType")?,text(&rule["subjectDigest"],"hex")?,id(&e,"sourceRef")?],|r|r.get(0)).map_err(sql)?;
                        e["type"] == "HUMAN_DECISION" && found
                    }
                    _ => false,
                };
                if valid {
                    matched = Some(reference.clone());
                    break;
                }
            }
        }
        if matched.is_none() {
            gaps.push(json!(cid));
        }
        results.push(json!({"criterionId":cid,"revision":criteria.to_string(),"status":if matched.is_some(){"SATISFIED"}else{"GAP"},"witnessRef":matched,"rule":criterion["rule"],"scoreIsNotAcceptance":true}));
    }
    Ok(
        json!({"workRef":r(c,w),"contractRevision":contract_version(db,c,w)?.to_string(),"criteriaRevision":criteria.to_string(),"results":results,"gaps":gaps,"evidenceRefs":refs}),
    )
}
pub(crate) fn accepted(db: &Connection, c: &VerifiedContext, w: &str) -> Result<bool> {
    if let Some(accepted) = crate::purchase_s2::acceptance(db,c,w)? { return Ok(accepted.is_some()); }
    if let Some(accepted) = crate::risk_s1::accepted(db, c, w)? {
        return Ok(accepted);
    }
    let cr = contract_version(db, c, w)?;
    let row:Option<(String,Vec<u8>)>=db.query_row("SELECT a.decision,e.body FROM acceptances a JOIN evaluations e ON e.tenant_id=a.tenant_id AND e.domain_id=a.domain_id AND e.evaluation_id=a.evaluation_id WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.work_id=?3 AND a.contract_revision=?4 ORDER BY a.rowid DESC LIMIT 1",params![c.tenant,c.domain,w,cr],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?;
    let Some((decision, body)) = row else {
        return Ok(false);
    };
    if decision != "ACCEPTED" {
        return Ok(false);
    }
    let body: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    let current = evaluate(
        db,
        c,
        w,
        qty(&body, "criteriaRevision")?,
        body["evidenceRefs"].as_array().ok_or("INVALID_CONTRACT")?,
    )?;
    Ok(current["gaps"].as_array().is_some_and(|g| g.is_empty()))
}
pub(crate) fn execute(db: &Connection, cmd: &Value, c: &VerifiedContext) -> Result<Value> {
    let p = &cmd["payload"];
    let name = oid("product", &[&c.logical_client, text(cmd, "requestId")?]);
    match text(cmd, "payloadType")? {
        "AppendEvidence" => {
            let source = id(p, "sourceRef")?;
            if source != c.principal && !c.permissions.contains("source.attest") {
                return Err("DENIED".into());
            }
            let kind = text(p, "type")?;
            if !matches!(kind, "ARTIFACT" | "SELF_ASSESSMENT") {
                let witness = c
                    .source_observations
                    .get(&name)
                    .ok_or("EVIDENCE_REQUIRED")?;
                if !c.permissions.contains("source.attest")
                    || witness["purpose"] != "PRODUCT_EVIDENCE"
                    || witness["payload"] != *p
                {
                    return Err("EVIDENCE_REQUIRED".into());
                }
            }
            if text(p, "observedAt")? > c.now.as_str() {
                return Err("EVIDENCE_REQUIRED".into());
            }
            fresh(db, c, &p["artifactRef"], text(p, "purpose")?)?;
            let subjects = p["subjectRefs"].as_array().ok_or("INVALID_CONTRACT")?;
            if subjects.is_empty() {
                return Err("INVALID_CONTRACT".into());
            }
            let rev = qty(p, "sourceRevision")?;
            let fp = hash_bytes(&canonical(p)?);
            let aid = id(&p["artifactRef"], "ref")?;
            let old:Option<(i64,String)>=db.query_row("SELECT source_revision,fingerprint FROM product_evidence_heads WHERE tenant_id=?1 AND domain_id=?2 AND source_id=?3 AND artifact_id=?4",params![c.tenant,c.domain,source,aid],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?;
            let disputed = old.as_ref().is_some_and(|(r, f)| *r == rev && *f != fp);
            db.execute(
                "INSERT INTO evidence VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                params![
                    c.tenant,
                    c.domain,
                    name,
                    kind,
                    source,
                    rev,
                    aid,
                    text(p, "observedAt")?,
                    text(p, "purpose")?,
                    canonical(p)?
                ],
            )
            .map_err(sql)?;
            for reference in subjects {
                let subject = text(reference, "objectId")?;
                let is_work:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3)",params![c.tenant,c.domain,subject],|r|r.get(0)).map_err(sql)?;
                let (w, subject_kind, wi, ai) = if is_work {
                    (subject.to_string(), "WORK", Some(subject), None)
                } else {
                    let w:String=db.query_row("SELECT work_id FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3",params![c.tenant,c.domain,subject],|r|r.get(0)).map_err(sql)?;
                    (w, "ACTION", None, Some(subject))
                };
                let (_, _, contract) = read_work(db, c, &w)?;
                if contract["purpose"] != p["purpose"] {
                    return Err("DENIED".into());
                }
                db.execute(
                    "INSERT INTO evidence_subjects VALUES(?1,?2,?3,?4,?5,?6,?7,NULL)",
                    params![c.tenant, c.domain, name, subject_kind, subject, wi, ai],
                )
                .map_err(sql)?;
            }
            db.execute("INSERT INTO product_evidence_heads VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(tenant_id,domain_id,source_id,artifact_id) DO UPDATE SET source_revision=excluded.source_revision,fingerprint=excluded.fingerprint WHERE excluded.source_revision>=source_revision",params![c.tenant,c.domain,source,aid,rev,if disputed{"DISPUTED"}else{&fp}]).map_err(sql)?;
            let status = if disputed { "DISPUTED" } else { "VALID" };
            db.execute("INSERT INTO validations VALUES(?1,?2,?3,?3,?4,?5,?6)",params![c.tenant,c.domain,name,c.principal,status,canonical(&json!({"kind":"CURRENT_CONTENT_AND_AUTHENTICATED_SOURCE_ONLY","sourceIsNotQuality":true}))?]).map_err(sql)?;
            Ok(json!({"evidenceRef":r(c,&name),"validation":status}))
        }
        "EvaluateCriteria" => {
            let w = id(p, "workRef")?;
            let (_, wv, _) = read_work(db, c, w)?;
            revision(cmd, "work", w, wv)?;
            let cr = contract_version(db, c, w)?;
            revision(cmd, "contract", &oid("contract", &[w, &cr.to_string()]), cr)?;
            if id(p, "evaluatorRef")? != c.principal || !c.permissions.contains("role.evaluator") {
                return Err("DENIED".into());
            }
            let body = evaluate(
                db,
                c,
                w,
                qty(p, "criteriaRevision")?,
                p["evidenceRefs"].as_array().ok_or("INVALID_CONTRACT")?,
            )?;
            db.execute(
                "INSERT INTO evaluations VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    c.tenant,
                    c.domain,
                    name,
                    w,
                    cr,
                    qty(p, "criteriaRevision")?,
                    c.principal,
                    canonical(&body)?
                ],
            )
            .map_err(sql)?;
            Ok(json!({"evaluationRef":r(c,&name),"gaps":body["gaps"]}))
        }
        "RecordAcceptance" => {
            let w = id(p, "workRef")?;
            let (state, wv, contract) = read_work(db, c, w)?;
            revision(cmd, "work", w, wv)?;
            let cr = contract_version(db, c, w)?;
            revision(cmd, "contract", &oid("contract", &[w, &cr.to_string()]), cr)?;
            if !matches!(state.as_str(), "ACCEPTED" | "CLOSING")
                || !c.permissions.contains("role.acceptor")
                || contract["ownerRef"] == r(c, &c.principal)
            {
                return Err("DENIED".into());
            }
            let eid = id(p, "evaluationRef")?;
            let(body,evaluator):(Vec<u8>,String)=db.query_row("SELECT body,evaluator_id FROM evaluations WHERE tenant_id=?1 AND domain_id=?2 AND evaluation_id=?3 AND work_id=?4 AND contract_revision=?5 AND criteria_revision=?6",params![c.tenant,c.domain,eid,w,cr,qty(p,"criteriaRevision")?],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
            if evaluator == c.principal {
                return Err("DENIED".into());
            }
            let old: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
            let now = evaluate(
                db,
                c,
                w,
                qty(p, "criteriaRevision")?,
                old["evidenceRefs"].as_array().ok_or("INVALID_CONTRACT")?,
            )?;
            for criterion in contract["criteria"].as_array().ok_or("INVALID_CONTRACT")? {
                if !c
                    .permissions
                    .contains(&format!("role.{}", text(criterion, "decisionRole")?))
                {
                    return Err("DENIED".into());
                }
                if criterion["separationRule"] == "DISTINCT_FROM_EXECUTOR" {
                    for reference in old["evidenceRefs"].as_array().ok_or("INVALID_CONTRACT")? {
                        if let Ok(e) = evidence(db, c, text(reference, "objectId")?, w)
                            && e["sourceRef"] == r(c, &c.principal)
                        {
                            return Err("DENIED".into());
                        }
                    }
                }
                if criterion["separationRule"] == "DISTINCT_FROM_APPROVER" {
                    let same:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM human_decisions d JOIN human_work_items h USING(tenant_id,domain_id,human_work_id) WHERE h.tenant_id=?1 AND h.domain_id=?2 AND h.work_id=?3 AND h.question_type='APPROVE_ACTION' AND d.decider=?4 AND d.decision='APPROVE')",params![c.tenant,c.domain,w,c.principal],|r|r.get(0)).map_err(sql)?;
                    if same {
                        return Err("DENIED".into());
                    }
                }
            }
            let expected = if p["decision"] == "ACCEPTED" {
                "ACCEPT"
            } else if p["decision"] == "REJECTED" {
                "REJECT"
            } else {
                "DISPUTE"
            };
            let mut valid = false;
            for reference in p["basisRefs"].as_array().ok_or("INVALID_CONTRACT")? {
                let b:Option<Vec<u8>>=db.query_row("SELECT body FROM human_decisions WHERE tenant_id=?1 AND domain_id=?2 AND decision_id=?3 AND decision=?4 AND decider=?5",params![c.tenant,c.domain,text(reference,"objectId")?,expected,c.principal],|r|r.get(0)).optional().map_err(sql)?;
                if let Some(b) = b {
                    let h: Value = serde_json::from_slice(&b).map_err(|e| e.to_string())?;
                    valid |= h["questionType"] == "ACCEPT_DELIVERY"
                        && h["subject"]
                            == json!({"workRef":r(c,w),"evaluationRef":p["evaluationRef"],"criteriaRevision":p["criteriaRevision"]})
                        && qty(&h, "contractRevision")? == cr;
                }
            }
            if !valid
                || p["decision"] == "ACCEPTED"
                    && !now["gaps"].as_array().ok_or("INVALID_CONTRACT")?.is_empty()
            {
                return Err("EVIDENCE_REQUIRED".into());
            }
            db.execute(
                "INSERT INTO acceptances VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                params![
                    c.tenant,
                    c.domain,
                    name,
                    w,
                    cr,
                    qty(p, "criteriaRevision")?,
                    eid,
                    c.principal,
                    text(p, "decision")?,
                    canonical(&json!({"payload":p,"currentEvaluation":now,"observedAt":c.now}))?
                ],
            )
            .map_err(sql)?;
            let refs:Vec<Value>=db.prepare("SELECT obligation_id FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND status NOT IN('RESOLVED','RISK_ACCEPTED')").map_err(sql)?.query_map(params![c.tenant,c.domain,w],|r|Ok(super::r(c,&r.get::<_,String>(0)?))).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
            Ok(json!({"acceptanceRef":r(c,&name),"unresolvedRefs":refs}))
        }
        _ => Err("UNSUPPORTED".into()),
    }
}
