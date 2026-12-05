use super::*;
pub(crate) fn snapshot(db: &Connection, c: &VerifiedContext) -> Result<Value> {
    current(db, c, "workbench.read")?;
    let works:Vec<Value>=db.prepare("SELECT work_id,owner,commitment,revision,contract_revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND(owner=?3 OR ?4) ORDER BY rowid DESC LIMIT 32").map_err(sql)?.query_map(params![c.tenant,c.domain,c.principal,c.permissions.contains("work.read.all")],|r|Ok(json!({"id":r.get::<_,String>(0)?,"owner":r.get::<_,String>(1)?,"commitment":r.get::<_,String>(2)?,"revision":r.get::<_,i64>(3)?.to_string(),"contractRevision":r.get::<_,i64>(4)?.to_string()}))).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
    let mut result = Vec::new();
    for mut item in works {
        let w = text(&item, "id")?.to_string();
        item["contract"] = work(db, c, &w)?.2;
        item["allocations"]=json!(db.prepare("SELECT allocation_id,dimension,unit,approved,charged,outstanding,child_net FROM allocations WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3").map_err(sql)?.query_map(params![c.tenant,c.domain,w],|r|Ok(json!({"id":r.get::<_,String>(0)?,"dimension":r.get::<_,String>(1)?,"unit":r.get::<_,String>(2)?,"approved":r.get::<_,i64>(3)?.to_string(),"charged":r.get::<_,i64>(4)?.to_string(),"outstanding":r.get::<_,i64>(5)?.to_string(),"childNet":r.get::<_,i64>(6)?.to_string()}))).map_err(sql)?.collect::<std::result::Result<Vec<_>,_>>().map_err(sql)?);
        item["obligations"]=json!(db.prepare("SELECT obligation_id,owner,status,revision FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3").map_err(sql)?.query_map(params![c.tenant,c.domain,w],|r|Ok(json!({"id":r.get::<_,String>(0)?,"owner":r.get::<_,String>(1)?,"status":r.get::<_,String>(2)?,"revision":r.get::<_,i64>(3)?.to_string()}))).map_err(sql)?.collect::<std::result::Result<Vec<_>,_>>().map_err(sql)?);
        for (table, key, primary) in [
            ("evaluations", "evaluations", "evaluation_id"),
            ("acceptances", "acceptances", "acceptance_id"),
            ("actions", "actions", "action_id"),
        ] {
            let mut rows = Vec::new();
            let query = format!(
                "SELECT {primary},body FROM {table} WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 ORDER BY rowid DESC LIMIT 64"
            );
            let bodies: Vec<(String, Vec<u8>)> = db
                .prepare(&query)
                .map_err(sql)?
                .query_map(params![c.tenant, c.domain, w], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .map_err(sql)?
                .collect::<std::result::Result<_, _>>()
                .map_err(sql)?;
            for (id, body) in bodies {
                rows.push(json!({"id":id,"body":serde_json::from_slice::<Value>(&body).map_err(|e|e.to_string())?}));
            }
            item[key] = json!(rows);
        }
        let humans:Vec<Value>=db.prepare("SELECT human_work_id,question_type,state,claim_revision,claimant,not_after,body FROM human_work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 ORDER BY rowid DESC LIMIT 64").map_err(sql)?.query_map(params![c.tenant,c.domain,w],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,i64>(3)?,r.get::<_,Option<String>>(4)?,r.get::<_,String>(5)?,r.get::<_,Vec<u8>>(6)?))).map_err(sql)?.map(|row|{let(id,kind,state,rev,claimant,expiry,body)=row.map_err(sql)?;Ok(json!({"id":id,"questionType":kind,"state":state,"revision":rev.to_string(),"claimant":claimant,"notAfter":expiry,"body":serde_json::from_slice::<Value>(&body).map_err(|e|e.to_string())?}))}).collect::<Result<_>>()?;
        item["humanWork"] = json!(humans);
        item["evidence"]=json!(db.prepare("SELECT e.evidence_id,e.type,e.source_id,e.artifact_id,e.observed_at,e.body FROM evidence e JOIN evidence_subjects s USING(tenant_id,domain_id,evidence_id) WHERE e.tenant_id=?1 AND e.domain_id=?2 AND s.work_id=?3 ORDER BY e.rowid DESC LIMIT 64").map_err(sql)?.query_map(params![c.tenant,c.domain,w],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,Vec<u8>>(5)?))).map_err(sql)?.map(|row|{let(id,kind,source,artifact,at,body)=row.map_err(sql)?;Ok(json!({"id":id,"type":kind,"source":source,"artifact":artifact,"observedAt":at,"body":serde_json::from_slice::<Value>(&body).map_err(|e|e.to_string())?}))}).collect::<Result<Vec<_>>>()?);
        item["inputs"]=json!(db.prepare("SELECT input_id,route_revision,share_id FROM work_inputs WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3").map_err(sql)?.query_map(params![c.tenant,c.domain,w],|r|Ok(json!({"id":r.get::<_,String>(0)?,"routeRevision":r.get::<_,Option<i64>>(1)?.map(|v|v.to_string()),"shareId":r.get::<_,Option<String>>(2)?}))).map_err(sql)?.collect::<std::result::Result<Vec<_>,_>>().map_err(sql)?);
        item["decisions"]=json!(db.prepare("SELECT d.decision_id,d.human_work_id,d.decider,d.decision,d.body FROM human_decisions d JOIN human_work_items h USING(tenant_id,domain_id,human_work_id) WHERE h.tenant_id=?1 AND h.domain_id=?2 AND h.work_id=?3 ORDER BY d.rowid DESC LIMIT 64").map_err(sql)?.query_map(params![c.tenant,c.domain,w],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,Vec<u8>>(4)?))).map_err(sql)?.map(|r|{let(id,human,decider,decision,body)=r.map_err(sql)?;Ok(json!({"id":id,"humanWork":human,"decider":decider,"decision":decision,"body":serde_json::from_slice::<Value>(&body).map_err(|e|e.to_string())?}))}).collect::<Result<Vec<_>>>()?);
        item["runs"]=json!(db.prepare("SELECT b.binding_id,b.revision,b.admission,b.desired_mode,h.observation,h.result,h.slot_state FROM run_bindings b LEFT JOIN runtime_run_heads h USING(tenant_id,domain_id,binding_id) WHERE b.tenant_id=?1 AND b.domain_id=?2 AND b.work_id=?3 ORDER BY b.rowid DESC LIMIT 32").map_err(sql)?.query_map(params![c.tenant,c.domain,w],|r|Ok(json!({"id":r.get::<_,String>(0)?,"revision":r.get::<_,i64>(1)?.to_string(),"admission":r.get::<_,String>(2)?,"desiredMode":r.get::<_,String>(3)?,"observation":r.get::<_,Option<String>>(4)?,"nativeResult":r.get::<_,Option<String>>(5)?,"slotState":r.get::<_,Option<String>>(6)?}))).map_err(sql)?.collect::<std::result::Result<Vec<_>,_>>().map_err(sql)?);
        for action in item["actions"].as_array_mut().ok_or("INVALID_CONTRACT")? {
            let (revision,effect):(i64,String)=db.query_row("SELECT revision,effect_knowledge FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3",params![c.tenant,c.domain,text(action,"id")?],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
            action["revision"] = json!(revision.to_string());
            action["effectKnowledge"] = json!(effect);
        }
        item["currentlyAccepted"] = json!(super::evaluation::accepted(db, c, &w)?);
        if let Some(latest) = item["evaluations"].as_array().and_then(|a| a.first()) {
            let b = &latest["body"];
            item["currentEvaluation"] = super::evaluation::evaluate(
                db,
                c,
                &w,
                qty(b, "criteriaRevision")?,
                b["evidenceRefs"].as_array().ok_or("INVALID_CONTRACT")?,
            )?;
        }
        if crate::adaptive::installed(db)? {
            item["adaptive"] = match crate::adaptive::snapshot(db, c, &w, None) {
                Ok(v) => v,
                Err(_) => {
                    json!({"capability":"UNAVAILABLE","reason":"CURRENT_BODY_OR_ACCESS_REQUIRED"})
                }
            };
        }
        result.push(item);
    }
    let inputs:Vec<Value>=db.prepare("SELECT i.input_id,p.revision,p.state,p.body FROM input_envelopes i JOIN product_inputs p USING(tenant_id,domain_id,input_id) WHERE i.tenant_id=?1 AND i.domain_id=?2 AND(i.source_principal=?3 OR ?4) ORDER BY i.rowid DESC LIMIT 128").map_err(sql)?.query_map(params![c.tenant,c.domain,c.principal,c.permissions.contains("input.read.all")],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?,r.get::<_,String>(2)?,r.get::<_,Vec<u8>>(3)?))).map_err(sql)?.map(|row|{let(id,rev,state,body)=row.map_err(sql)?;Ok(json!({"id":id,"revision":rev.to_string(),"state":state,"body":serde_json::from_slice::<Value>(&body).map_err(|e|e.to_string())?}))}).collect::<Result<_>>()?;
    let installation: String = db
        .query_row(
            "SELECT installation_id FROM authority_installation WHERE installation_key=1",
            [],
            |r| r.get(0),
        )
        .map_err(sql)?;
    Ok(
        json!({"installationId":installation,"principal":c.principal,"logicalClient":c.logical_client,"permissions":c.permissions,"works":result,"inputs":inputs,"source":"B_CURRENT_AUTHORITY","readAt":c.now,"fullySettled":"NOT_INFERRED_FROM_COMMITMENT"}),
    )
}
