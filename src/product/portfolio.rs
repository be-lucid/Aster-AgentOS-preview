//! Current Work portfolio. Every exposed object is checked against its own delegation.
use super::*;
use std::collections::BTreeSet;

fn readable(db:&Connection,c:&VerifiedContext,w:&str) -> Result<bool> {
    let exists:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3)",
        params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)?;
    if !exists { return Ok(false); }
    match crate::authority::write_work(db,c,w,"workbench.read") {
        Ok(())=>Ok(true),
        Err(e) if matches!(e.as_str(),"NOT_VISIBLE"|"DENIED")=>Ok(false),
        Err(e)=>Err(e),
    }
}

fn elapsed(now:u64,start:Option<&str>) -> Result<Option<String>> {
    start.map(|start|Ok(now.saturating_sub(crate::protocol::utc_seconds(start)?).to_string())).transpose()
}

pub(crate) fn snapshot(db:&Connection,c:&VerifiedContext,after:&str,limit:i64) -> Result<Value> {
    current(db,c,"workbench.read")?;
    if !c.active_principals.contains(&c.principal) { return Err("DENIED".into()); }
    if !(1..=32).contains(&limit) { return Err("INVALID_CONTRACT:portfolio limit".into()); }
    let mut keys:BTreeSet<String>=db.prepare("SELECT work_id FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND owner=?3
        AND work_id>?4 ORDER BY work_id LIMIT ?5").map_err(sql)?.query_map(params![c.tenant,c.domain,c.principal,after,limit+1],
        |r|r.get::<_,String>(0)).map_err(sql)?.collect::<rusqlite::Result<_>>().map_err(sql)?;
    for grant in &c.work_authorizations {
        if grant.work_id.as_str()>after && grant.principal==c.principal && grant.permissions.contains("workbench.read") {
            keys.insert(grant.work_id.clone());
        }
    }
    let now=crate::protocol::utc_seconds(&c.now)?;
    let mut items=Vec::new();
    let mut expert_todos=Vec::new();
    let mut next=None;
    for w in keys {
        if !readable(db,c,&w)? { continue; }
        if items.len()==limit as usize {
            next=items.last().and_then(|item:&Value|item["workRef"]["objectId"].as_str()).map(str::to_owned);
            break;
        }
        let (commitment,version,contract)=work(db,c,&w)?;
        let owner=id(&contract,"ownerRef")?;
        let contract_revision: i64=db.query_row("SELECT contract_revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",
            params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)?;
        let accepted:Option<String>=db.query_row("SELECT coalesce((SELECT accepted_at FROM standing_admissions
            WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3),
            (SELECT min(json_extract(CAST(body AS TEXT),'$.admittedAt')) FROM facts
            WHERE tenant_id=?1 AND domain_id=?2 AND event_index=0 AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED'
              AND json_extract(CAST(body AS TEXT),'$.result.result.workRef.objectId')=?3))",
            params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)?;
        let waits:Vec<Value>=db.prepare("SELECT h.reference_id,v.owner_id,v.state,v.deadline FROM runtime_wait_heads h
            JOIN waits v USING(tenant_id,domain_id,wait_id,generation) WHERE v.tenant_id=?1 AND v.domain_id=?2 AND v.work_id=?3
            AND v.state IN('WAITING','READY') AND v.deadline>?4 ORDER BY v.deadline,h.reference_id LIMIT 32").map_err(sql)?
            .query_map(params![c.tenant,c.domain,w,c.now],|r0|Ok(json!({"waitRef":r(c,&r0.get::<_,String>(0)?),
                "ownerRef":r(c,&r0.get::<_,String>(1)?),"state":r0.get::<_,String>(2)?,"deadline":r0.get::<_,String>(3)?})))
            .map_err(sql)?.collect::<rusqlite::Result<_>>().map_err(sql)?;
        let mut dependencies=Vec::new();
        for wait in &waits {
            let id=id(wait,"waitRef")?;
            let producers:Vec<String>=db.prepare("SELECT d.producer_work FROM collaboration_wait_dependencies d
                JOIN work_items w ON w.tenant_id=d.tenant_id AND w.domain_id=d.domain_id AND w.work_id=d.producer_work
                WHERE d.tenant_id=?1 AND d.domain_id=?2 AND d.wait_ref=?3 AND d.consumer_work=?4 AND w.commitment<>'CLOSED'
                ORDER BY d.producer_work").map_err(sql)?.query_map(params![c.tenant,c.domain,id,w],|r|r.get(0)).map_err(sql)?
                .collect::<rusqlite::Result<_>>().map_err(sql)?;
            for producer in producers {
                if readable(db,c,&producer)? {
                    dependencies.push(json!({"waitRef":wait["waitRef"],"producerWorkRef":r(c,&producer),"deadline":wait["deadline"]}));
                }
            }
        }
        let obligations:Vec<Value>=db.prepare("SELECT obligation_id,owner,status FROM obligations WHERE tenant_id=?1 AND domain_id=?2
            AND work_id=?3 AND status IN('OPEN','WAITING','CLAIMED','TRANSFER_PENDING') ORDER BY obligation_id LIMIT 32").map_err(sql)?
            .query_map(params![c.tenant,c.domain,w],|a|Ok(json!({"obligationRef":r(c,&a.get::<_,String>(0)?),
                "ownerRef":r(c,&a.get::<_,String>(1)?),"state":a.get::<_,String>(2)?}))).map_err(sql)?
            .collect::<rusqlite::Result<_>>().map_err(sql)?;
        let questions:Vec<(String,String,String,String,Option<String>,Option<String>,Vec<u8>)>=db.prepare("SELECT h.human_work_id,h.decision_role,h.state,h.not_after,
            s.holder_id,s.lease_until,h.body FROM human_work_items h JOIN collaboration_expert_questions q USING(tenant_id,domain_id,human_work_id)
            LEFT JOIN collaboration_expert_slots s USING(tenant_id,domain_id,human_work_id)
            WHERE h.tenant_id=?1 AND h.domain_id=?2 AND h.work_id=?3 AND h.contract_revision=?4 AND h.not_after>?5
              AND h.state IN('OPEN','CLAIMED') ORDER BY h.not_after,h.human_work_id LIMIT 32").map_err(sql)?
            .query_map(params![c.tenant,c.domain,w,contract_revision,c.now],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))).map_err(sql)?
            .collect::<rusqlite::Result<_>>().map_err(sql)?;
        for (name,role,state,deadline,holder,until,body) in &questions {
            let body=crate::parse_strict(body)?;
            if c.permissions.contains("human.claim") && c.permissions.contains(&format!("role.{role}"))
                && body["requester"]!=r(c,&c.principal) {
                expert_todos.push(json!({"workRef":r(c,&w),"humanWorkRef":r(c,name),"decisionRole":role,"state":state,"deadline":deadline,
                    "heldByCaller":holder.as_deref()==Some(c.principal.as_str()) && until.as_deref().is_some_and(|t|t>c.now.as_str())}));
            }
        }
        let purchase:Option<(String,String,Vec<u8>)>=db.query_row("SELECT a.reference_id,p.upstream,a.body FROM purchase_dependency_waits a
            JOIN purchase_s2_work p ON p.tenant=a.tenant_id AND p.domain=a.domain_id AND p.work=a.work_id
            LEFT JOIN purchase_dependency_wait_exits e USING(tenant_id,domain_id,reference_id)
            WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.work_id=?3 AND a.state='WAITING' AND e.reference_id IS NULL
            ORDER BY a.reference_id LIMIT 1",params![c.tenant,c.domain,w],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sql)?;
        let purchase=purchase.map(|(reference,producer,body)| -> Result<_> {
            let body=crate::parse_strict(&body)?;
            if text(&body,"deadline")?<=c.now.as_str() { return Ok(None); }
            if readable(db,c,&producer)? {
                dependencies.push(json!({"waitRef":r(c,&reference),"producerWorkRef":r(c,&producer),"deadline":body["deadline"]}));
            }
            Ok(Some(reference))
        }).transpose()?.flatten();
        let blocker=if commitment=="CLOSED" { Value::Null }
            else if let Some(reference)=purchase { json!({"kind":"PURCHASE_DEPENDENCY_WAIT","ref":r(c,&reference)}) }
            else if let Some(dependency)=dependencies.first() { json!({"kind":"WORK_DEPENDENCY","ref":dependency["waitRef"]}) }
            else if let Some(wait)=waits.first() { json!({"kind":"WAIT_PENDING","ref":wait["waitRef"]}) }
            else if let Some(question)=questions.first() { json!({"kind":"EXPERT_DECISION","ref":r(c,&question.0)}) }
            else if let Some(obligation)=obligations.iter().find(|entry|matches!(entry["state"].as_str(),Some("WAITING"|"TRANSFER_PENDING"))) {
                json!({"kind":"RESPONSIBILITY_PENDING","ref":obligation["obligationRef"]})
            } else { Value::Null };
        let age=if commitment=="CLOSED" { None } else { elapsed(now,accepted.as_deref())? };
        items.push(json!({"workRef":r(c,&w),"ownerRef":r(c,owner),"purpose":contract["purpose"],"commitment":commitment,
            "revision":version.to_string(),"deadline":contract["deadline"],"acceptedAt":accepted,"backlogAgeSeconds":age,
            "mainBlocker":blocker,"dependencies":dependencies,"obligations":obligations}));
    }
    expert_todos.sort_by(|a,b| a["deadline"].as_str().cmp(&b["deadline"].as_str())
        .then_with(||a["humanWorkRef"]["objectId"].as_str().cmp(&b["humanWorkRef"]["objectId"].as_str())));
    Ok(json!({"works":items,"expertTodos":expert_todos,"nextAfter":next,"readAt":c.now}))
}
