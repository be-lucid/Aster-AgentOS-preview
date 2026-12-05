//! B-owned new-Run handoff. Native sessions and authority are never resumed.
use crate::{
    VerifiedContext,
    protocol::{canonical, hash_bytes, object_id as oid, typed_digest},
    work::*,
};
use rusqlite::{Connection, OptionalExtension, params, types::ValueRef};
use serde_json::{Value, json};
type Result<T> = std::result::Result<T, String>;

fn work_has_continuation_slot(db: &Connection, tenant: &str, domain: &str, work: &str) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS (
            SELECT 1 FROM run_bindings old
            JOIN continuation_heads h ON h.tenant_id=old.tenant_id AND h.domain_id=old.domain_id
                AND h.old_binding_id=old.binding_id
            JOIN continuation_records c ON c.tenant_id=h.tenant_id AND c.domain_id=h.domain_id
                AND c.continuation_id=h.continuation_id
            WHERE old.tenant_id=?1 AND old.domain_id=?2 AND old.work_id=?3 AND c.state='PREPARED'
         ) OR EXISTS (
            SELECT 1 FROM run_bindings target
            JOIN continuation_targets t ON t.tenant_id=target.tenant_id AND t.domain_id=target.domain_id
                AND t.new_binding_id=target.binding_id
            WHERE target.tenant_id=?1 AND target.domain_id=?2 AND target.work_id=?3 AND target.admission<>'RETIRED'
         )",
        params![tenant, domain, work],
        |row| row.get(0),
    )
    .map_err(sql)
}

pub(crate) fn guard_direct_binding(db: &Connection, c: &VerifiedContext, command: &Value) -> Result<()> {
    if !crate::hetero::installed(db)? {
        return Ok(());
    }
    let work = id(&command["payload"], "workRef")?;
    crate::authority::write_work(db, c, work, "run.bind")?;
    if work_has_continuation_slot(db, &c.tenant, &c.domain, work)? {
        return Err("CONTINUATION_REQUIRED".into());
    }
    Ok(())
}

#[cfg(test)]
mod continuation_slot_tests {
    use super::*;

    #[test]
    fn slot_is_reserved_only_for_its_work_until_successor_retires() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("../contracts/resources.sql")).unwrap();
        db.execute_batch(include_str!("../contracts/actions.sql")).unwrap();
        db.execute_batch(include_str!("../contracts/hetero/001.sql")).unwrap();
        db.execute_batch(
            "INSERT INTO work_items VALUES('t','d','w',NULL,'WORK','owner','ACCEPTED',0,0);
             INSERT INTO run_bindings VALUES('t','d','predecessor','w',1,'FENCED','STOP','prepare-old',NULL,NULL,'{}');
             INSERT INTO continuation_records VALUES('t','d','h','digest','predecessor','PREPARED',0,'{}');
             INSERT INTO continuation_heads VALUES('t','d','predecessor','h');",
        ).unwrap();
        assert!(work_has_continuation_slot(&db, "t", "d", "w").unwrap());
        assert!(!work_has_continuation_slot(&db, "t", "d", "other-work").unwrap());
        assert!(!work_has_continuation_slot(&db, "t", "other-domain", "w").unwrap());
        db.execute_batch(
            "UPDATE continuation_records SET state='COMMITTED',revision=1;
             INSERT INTO run_bindings VALUES('t','d','successor','w',0,'PREPARING','RUN','prepare-new',NULL,NULL,'{}');
             INSERT INTO continuation_targets VALUES('t','d','predecessor','successor','h');",
        ).unwrap();
        assert!(work_has_continuation_slot(&db, "t", "d", "w").unwrap());
        db.execute("UPDATE run_bindings SET admission='RETIRED' WHERE binding_id='successor'", []).unwrap();
        assert!(!work_has_continuation_slot(&db, "t", "d", "w").unwrap());
    }
}

fn rows(db: &Connection, c: &VerifiedContext, w: &str, sql_text: &str) -> Result<Value> {
    let mut statement = db.prepare(sql_text).map_err(sql)?;
    let width = statement.column_count();
    let result = statement
        .query_map(params![c.tenant, c.domain, w], |row| {
            let mut values = Vec::new();
            for index in 0..width {
                values.push(match row.get_ref(index)? {
                    ValueRef::Null => Value::Null,
                    ValueRef::Integer(n) => json!(n.to_string()),
                    ValueRef::Text(s) => json!(String::from_utf8_lossy(s)),
                    ValueRef::Blob(b) => json!(hash_bytes(b)),
                    ValueRef::Real(_) => return Err(rusqlite::Error::InvalidQuery),
                });
            }
            Ok(json!(values))
        })
        .map_err(sql)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(sql)?;
    Ok(json!(result))
}
pub(crate) fn basis(db: &Connection, c: &VerifiedContext, w: &str, old: &str) -> Result<Value> {
    crate::runtime_state::current(db, c, "run.continue.prepare")?;
    let (_, v, contract) = work(db, c, w)?;
    if contract["ownerRef"] != r(c, &c.principal) {
        return Err("DENIED".into());
    }
    let (ow, bv, ..) = crate::actions::binding(db, c, old)?;
    if ow != w {
        return Err("DENIED".into());
    }
    let cr:i64=db.query_row("SELECT contract_revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)?;
    let plan:i64=db.query_row("SELECT coalesce(max(revision),0) FROM plan_state WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)?;
    let obligations = rows(
        db,
        c,
        w,
        "SELECT obligation_id,owner,status,revision FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND status NOT IN('RESOLVED','RISK_ACCEPTED') ORDER BY obligation_id",
    )?;
    // Keep even confirmed Actions: their identities and claims remain part of the handoff.
    let actions = rows(
        db,
        c,
        w,
        "SELECT action_id,revision,effect_knowledge,body FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 ORDER BY action_id",
    )?;
    let native = rows(
        db,
        c,
        w,
        "SELECT n.operation_id,n.state,n.request_body,n.result_body FROM runtime_native_operations n JOIN run_bindings b USING(tenant_id,domain_id,binding_id) WHERE n.tenant_id=?1 AND n.domain_id=?2 AND b.work_id=?3 ORDER BY n.operation_id",
    )?;
    let waits = rows(
        db,
        c,
        w,
        "SELECT wait_id,generation,condition_version,state,body FROM waits WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND state IN('WAITING','READY') ORDER BY wait_id,generation",
    )?;
    let purchase_waits = rows(
        db, c, w,
        "SELECT reference_id,state,body FROM purchase_dependency_waits
          LEFT JOIN purchase_dependency_wait_exits USING(tenant_id,domain_id,reference_id)
          WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND state='WAITING' AND reason IS NULL ORDER BY reference_id",
    )?;
    let children = rows(
        db,
        c,
        w,
        "SELECT work_id,revision,commitment FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND parent_id=?3 ORDER BY work_id",
    )?;
    let bills = rows(
        db,
        c,
        w,
        "SELECT r.reservation_id,r.maximum,r.confirmed,r.source_revision,r.finality,r.revision FROM reservations r JOIN allocations a USING(tenant_id,domain_id,allocation_id) WHERE r.tenant_id=?1 AND r.domain_id=?2 AND a.work_id=?3 ORDER BY r.reservation_id",
    )?;
    let allocations = rows(
        db,
        c,
        w,
        "SELECT allocation_id,dimension,unit,approved,charged,outstanding,child_net,overrun,revision FROM allocations WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 ORDER BY allocation_id",
    )?;
    let source = rows(
        db,
        c,
        w,
        "SELECT i.call_id,i.revision,i.state,h.stream_kind,h.revision,h.cursor,h.gap FROM service_invocations i LEFT JOIN service_source_heads h USING(tenant_id,domain_id,call_id) WHERE i.tenant_id=?1 AND i.domain_id=?2 AND i.work_id=?3 ORDER BY i.call_id,h.stream_kind",
    )?;
    let mut refs = std::collections::BTreeSet::new();
    for group in [&obligations, &actions, &children] {
        for row in group.as_array().ok_or("INVALID_CONTRACT")? {
            refs.insert(text_value(&row[0])?.to_string());
        }
    }
    for row in native.as_array().ok_or("INVALID_CONTRACT")? {
        if row[1] != "DONE" {
            refs.insert(text_value(&row[0])?.to_string());
        }
    }
    for row in bills.as_array().ok_or("INVALID_CONTRACT")? {
        if row[4] != "1" {
            refs.insert(text_value(&row[0])?.to_string());
        }
    }
    let mut wait_refs: Vec<Value> = waits
        .as_array()
        .ok_or("INVALID_CONTRACT")?
        .iter()
        .map(|row| {
            r(
                c,
                &oid(
                    "wait",
                    &[row[0].as_str().unwrap_or(""), row[1].as_str().unwrap_or("")],
                ),
            )
        })
        .collect();
    for row in purchase_waits.as_array().ok_or("INVALID_CONTRACT")? {
        wait_refs.push(r(c,row[0].as_str().ok_or("INVALID_CONTRACT")?));
    }
    for reference in &wait_refs {
        refs.insert(id_value(reference)?.to_string());
    }
    let attempts=rows(db,c,w,"SELECT t.attempt_id,t.action_id,t.purpose,t.mapped_digest,t.send_grant FROM attempts t JOIN actions a USING(tenant_id,domain_id,action_id) WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.work_id=?3 ORDER BY t.attempt_id")?;
    let claims=rows(db,c,w,"SELECT f.business_key,f.action_id FROM effect_claims f JOIN actions a USING(tenant_id,domain_id,action_id) WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.work_id=?3 ORDER BY f.business_key")?;
    let observations=rows(db,c,w,"SELECT o.observation_id,o.digest FROM source_observations o JOIN attempts t ON t.tenant_id=o.tenant_id AND t.domain_id=o.domain_id AND t.attempt_id=json_extract(CAST(o.body AS TEXT),'$.attemptId') JOIN actions a ON a.tenant_id=t.tenant_id AND a.domain_id=t.domain_id AND a.action_id=t.action_id WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.work_id=?3 ORDER BY o.observation_id")?;
    let epoch=crate::context_s3::epoch(db,c,w)?.to_string();
    let inference=rows(db,c,w,"SELECT slot,dispatch,body FROM s4_inference_calls WHERE tenant=?1 AND domain=?2 AND work=?3 ORDER BY slot")?;
    let mut facts = json!({"obligations":obligations,"actions":actions,"native":native,"waits":waits,"children":children,"bills":bills,"source":source,"attempts":attempts,"claims":claims,"observations":observations,"contextEpoch":epoch,"inference":inference});
    if purchase_waits.as_array().is_some_and(|rows| !rows.is_empty()) {
        facts["purchaseDependencyWaits"] = purchase_waits;
    }
    if crate::runtime_state::hosted_binding::enabled(db,c,w)? {
        if let Some(risk) = crate::risk_s1::adapter_basis(db,c,w)? {
            facts["risk"] = risk;
        }
    }
    Ok(
        json!({"workRevision":v.to_string(),"contractRevision":cr.to_string(),
            "contractRef":r(c,&oid("contract",&[w,&cr.to_string()])),"planRef":r(c,&oid("plan",&[w])),
            "planRevision":plan.to_string(),"oldBindingRevision":bv.to_string(),"unresolvedRefs":refs.iter().map(|s|r(c,s)).collect::<Vec<_>>(),"unresolvedDigest":typed_digest("CONTINUATION_MANIFEST",&facts)?,"resourceSnapshot":{"allocations":allocations,"bills":bills},"occurrenceMap":native,"waitRefs":wait_refs,"sourceObservationWatermarks":[],"ownerRef":contract["ownerRef"]}),
    )
}
fn text_value(v: &Value) -> Result<&str> {
    v.as_str().ok_or("INVALID_CONTRACT".into())
}
fn id_value(v: &Value) -> Result<&str> {
    text(v, "objectId")
}
fn artifact_body(
    db: &Connection,
    c: &VerifiedContext,
    w: &str,
    a: &Value,
    body: &Value,
) -> Result<()> {
    let (mode, _, co) = work(db, c, w)?;
    if !matches!(mode.as_str(),"ACCEPTED"|"CLOSING") {
        return Err("DENIED".into());
    }
    crate::runtime_state::available(db, c, w, a, text(&co, "purpose")?)?;
    let bytes = canonical(body)?;
    let mut content = b"agentos/1:ARTIFACT_CONTENT:1\0".to_vec();
    content.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    content.extend_from_slice(&bytes);
    if a["digest"]["hex"] != hash_bytes(&content) || qty(a, "sizeBytes")? != bytes.len() as i64 {
        return Err("EVIDENCE_REQUIRED".into());
    }
    Ok(())
}
fn validate(db: &Connection, c: &VerifiedContext, m: &Value) -> Result<Value> {
    let w = id(m, "workRef")?;
    let old = id(m, "oldBindingRef")?;
    let b = basis(db, c, w, old)?;
    for key in [
        "workRevision",
        "contractRevision",
        "planRevision",
        "unresolvedRefs",
        "unresolvedDigest",
        "waitRefs",
        "sourceObservationWatermarks",
        "ownerRef",
    ] {
        if m[key] != b[key] {
            return Err("CONTINUATION_STALE".into());
        }
    }
    let co = work(db, c, w)?.2;
    if text(m, "validUntil")? <= c.now.as_str()
        || (!crate::reference_bridge::original_disposition_policy::is_reason(&m["reason"]) && text(m, "validUntil")? > text(&co, "deadline")?)
        || !c.active_principals.contains(id(m, "ownerRef")?)
    {
        return Err("DENIED".into());
    }
    artifact_body(db, c, w, &m["resourceSnapshotRef"], &b["resourceSnapshot"])?;
    artifact_body(db, c, w, &m["occurrenceMapRef"], &b["occurrenceMap"])?;
    for a in m["confirmedArtifactRefs"]
        .as_array()
        .ok_or("INVALID_CONTRACT")?
    {
        crate::runtime_state::available(db, c, w, a, text(&co, "purpose")?)?;
    }
    // Context artifact must be the bytes of a current B-created manifest.
    let mut found = false;
    let mut statement=db.prepare("SELECT body FROM runtime_contexts WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND contract_revision=?4").map_err(sql)?;
    let contexts = statement
        .query_map(
            params![c.tenant, c.domain, w, qty(&b, "contractRevision")?],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .map_err(sql)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(sql)?;
    for bytes in contexts {
        let context: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if crate::context_s3::require_current(db,c,w,&context).is_ok() && text(&context, "expiry")? > c.now.as_str()
            && artifact_body(db, c, w, &m["targetContextManifestRef"], &context).is_ok()
        {
            if crate::reference_bridge::original_disposition_policy::is_reason(&m["reason"]) && context["entries"]!=json!([]) {
                return Err("ORIGINAL_DISPOSITION_ONLY".into());
            }
            for entry in context["entries"].as_array().ok_or("INVALID_CONTRACT")? {
                crate::runtime_state::available(
                    db,
                    c,
                    w,
                    &entry["artifactRef"],
                    text(entry, "purpose")?,
                )?;
            }
            found = true;
            break;
        }
    }
    if !found {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let profile:Vec<u8>=db.query_row("SELECT body FROM engine_profiles WHERE tenant_id=?1 AND domain_id=?2 AND profile_id=?3 AND deployment_id=?4",params![c.tenant,c.domain,id(m,"targetProfileRef")?,id(m,"targetDeploymentRef")?],|r|r.get(0)).map_err(|_|"QUALIFICATION_REQUIRED")?;
    let profile: Value = serde_json::from_slice(&profile).map_err(|e| e.to_string())?;
    if !matches!(
        profile["executionMode"].as_str(),
        Some("HOSTED_ENGINE" | "CONNECTED_SERVICE")
    ) || profile["capabilityVector"]["identity"]["scopeRef"] != m["targetScope"]
    {
        return Err("CAPABILITY_MISMATCH".into());
    }
    let qbody:Vec<u8>=db.query_row("SELECT q.body FROM engine_qualification_heads h JOIN engine_qualification_records q USING(tenant_id,domain_id,qualification_id) WHERE h.tenant_id=?1 AND h.domain_id=?2 AND h.deployment_id=?3 AND h.scope_id=?4 AND h.withdrawn=0",params![c.tenant,c.domain,id(m,"targetDeploymentRef")?,id(m,"targetScope")?],|r|r.get(0)).map_err(|_|"QUALIFICATION_REQUIRED")?;
    let q: Value = serde_json::from_slice(&qbody).map_err(|e| e.to_string())?;
    if q["profileRef"] != m["targetProfileRef"] || text(&q, "validUntil")? <= c.now.as_str() {
        return Err("QUALIFICATION_REQUIRED".into());
    }
    Ok(b)
}
pub(crate) fn permission(kind: &str) -> Option<&'static str> {
    match kind {
        "PrepareContinuation" => Some("run.continue.prepare"),
        "CommitContinuation" => Some("run.continue.commit"),
        _ => None,
    }
}
pub(crate) fn execute(db: &Connection, cmd: &Value, c: &VerifiedContext, registrations: &[crate::reference_bridge::Registration]) -> Result<Value> {
    let p = &cmd["payload"];
    match text(cmd, "payloadType")? {
        "PrepareContinuation" => {
            let m = &p["manifest"];
            let old = id(m, "oldBindingRef")?;
            let name = id(m, "continuationRef")?;
            let w = id(m, "workRef")?;
            if cmd["extensionId"]!=crate::reference_bridge::original_disposition_policy::EXTENSION
                && (crate::reference_bridge::original_disposition_policy::is_reason(&m["reason"])
                    || crate::reference_bridge::original_disposition_policy::narrow_head(db,c,old)?.is_some()) {
                return Err("ORIGINAL_DISPOSITION_ONLY".into());
            }
            let b = validate(db, c, m)?;
            let bv = qty(&b, "oldBindingRevision")?;
            if m["oldBindingRevision"] != b["oldBindingRevision"] {
                return Err("CONTINUATION_STALE".into());
            }
            revision(cmd, "work", w, qty(&b, "workRevision")?)?;
            revision(
                cmd,
                "contract",
                &oid("contract", &[w, text(&b, "contractRevision")?]),
                qty(&b, "contractRevision")?,
            )?;
            revision(cmd, "plan", &oid("plan", &[w]), qty(&b, "planRevision")?)?;
            revision(cmd, "oldBinding", old, bv)?;
            let previous:Option<(String,i64)>=db.query_row("SELECT h.continuation_id,r.revision FROM continuation_heads h JOIN continuation_records r USING(tenant_id,domain_id,continuation_id) WHERE h.tenant_id=?1 AND h.domain_id=?2 AND h.old_binding_id=?3",params![c.tenant,c.domain,old],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?;
            revision(
                cmd,
                "continuationHead",
                old,
                previous.as_ref().map(|(_, v)| *v).unwrap_or(0),
            )?;
            let committed:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM continuation_targets WHERE tenant_id=?1 AND domain_id=?2 AND old_binding_id=?3)",params![c.tenant,c.domain,old],|r|r.get(0)).map_err(sql)?;
            let count:i64=db.query_row("SELECT count(*) FROM continuation_targets t JOIN run_bindings b ON b.tenant_id=t.tenant_id AND b.domain_id=t.domain_id AND b.binding_id=t.old_binding_id WHERE t.tenant_id=?1 AND t.domain_id=?2 AND b.work_id=?3",params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)?;
            if committed || count >= 8 {
                return Err("CONFLICT_HELD".into());
            }
            if let Some((prior, _)) = previous {
                if !matches!(cmd["extensionId"].as_str(),Some("v40-reference-1"|crate::reference_bridge::original_disposition_policy::EXTENSION)) && crate::reference_continuation::enhanced(db, c, &prior)? {
                    return Err("CONTINUATION_STALE".into());
                }
                db.execute("UPDATE continuation_records SET state='SUPERSEDED',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND continuation_id=?3 AND state='PREPARED'",params![c.tenant,c.domain,prior]).map_err(sql)?;
            }
            if !crate::first_send_policy::continuation_ready(db,c,m)? {
                crate::purchase_s2::handoff_cut(db,c,w)?;
            }
            let digest = typed_digest("CONTINUATION_MANIFEST", m)?;
            db.execute(
                "INSERT INTO continuation_records VALUES(?1,?2,?3,?4,?5,'PREPARED',0,?6)",
                params![
                    c.tenant,
                    c.domain,
                    name,
                    text(&digest, "hex")?,
                    old,
                    canonical(m)?
                ],
            )
            .map_err(sql)?;
            db.execute("INSERT INTO continuation_heads VALUES(?1,?2,?3,?4) ON CONFLICT(tenant_id,domain_id,old_binding_id) DO UPDATE SET continuation_id=excluded.continuation_id",params![c.tenant,c.domain,old,name]).map_err(sql)?;
            db.execute("UPDATE run_bindings SET admission=CASE WHEN admission='RETIRED' THEN 'RETIRED' ELSE 'FENCED' END,desired_mode='STOP',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,old]).map_err(sql)?;
            crate::actions::enqueue(
                db,
                c,
                &oid("continuation-fence", &[name]),
                "SUPERVISOR",
                &json!({"bindingRef":m["oldBindingRef"],"desiredMode":"STOP"}),
            )?;
            Ok(
                json!({"continuationRef":m["continuationRef"],"oldFenceRevision":(bv+1).to_string(),"state":"PREPARED"}),
            )
        }
        "CommitContinuation" => {
            let name = id(p, "continuationRef")?;
            if !matches!(cmd["extensionId"].as_str(),Some("v40-reference-1"|crate::reference_bridge::original_disposition_policy::EXTENSION)) && crate::reference_continuation::enhanced(db, c, name)? {
                return Err("CONTINUATION_STALE".into());
            }
            let (old,state,revision_n,bytes):(String,String,i64,Vec<u8>)=db.query_row("SELECT old_binding_id,state,revision,body FROM continuation_records WHERE tenant_id=?1 AND domain_id=?2 AND continuation_id=?3",params![c.tenant,c.domain,name],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).map_err(sql)?;
            revision(cmd, "continuation", name, revision_n)?;
            let m: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            if state != "PREPARED"
                || p["manifestDigest"] != typed_digest("CONTINUATION_MANIFEST", &m)?
            {
                return Err("CONTINUATION_STALE".into());
            }
            let b = validate(db, c, &m)?;
            let old_revision=qty(&b,"oldBindingRevision")?;
            let frozen=qty(&m,"oldBindingRevision")?+1;
            if old_revision != frozen && !(old_revision==frozen+1 && crate::runtime_state::run_snapshot(db,c,&old)?["slotState"]=="RELEASED") {
                return Err("CONTINUATION_STALE".into());
            }
            let w = id(&m, "workRef")?;
            revision(cmd, "work", w, qty(&b, "workRevision")?)?;
            revision(
                cmd,
                "contract",
                &oid("contract", &[w, text(&b, "contractRevision")?]),
                qty(&b, "contractRevision")?,
            )?;
            revision(cmd, "plan", &oid("plan", &[w]), qty(&b, "planRevision")?)?;
            revision(cmd, "oldBinding", &old, qty(&b, "oldBindingRevision")?)?;
            let (_, _, a, mode, ..) = crate::actions::binding(db, c, &old)?;
            let service:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM engine_binding_profiles WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3 AND mode='CONNECTED_SERVICE')",params![c.tenant,c.domain,old],|r|r.get(0)).map_err(sql)?;
            let remote_pending:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM service_invocations i WHERE i.tenant_id=?1 AND i.domain_id=?2 AND i.work_id=?3 AND (i.state<>'TERMINAL' OR NOT EXISTS(SELECT 1 FROM service_capacity_witnesses cw WHERE cw.tenant_id=i.tenant_id AND cw.domain_id=i.domain_id AND cw.call_id=i.call_id)))",params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)?;
            if !(crate::purchase_s2::handoff_cut_ready(db,c,w)? || crate::first_send_policy::continuation_ready(db,c,&m)?) || a != "RETIRED"
                || mode != "STOP"
                || remote_pending
                || (!service
                    && crate::runtime_state::run_snapshot(db, c, &old)?["slotState"] != "RELEASED")
            {
                return Err("EVIDENCE_REQUIRED".into());
            }
            let mut bind = cmd.clone();
            bind["payloadType"] = json!("BindRun");
            let co = work(db, c, w)?.2;
            bind["payload"] = json!({"workRef":m["workRef"],"runId":p["targetRunId"],"deploymentRef":m["targetDeploymentRef"],"scope":{"allowedRefs":co["dataScope"]["allowedRefs"],"purposes":[co["purpose"]]},"capabilityRequirements":m["requiredCapabilities"],"executionIntent":{"kind":"START"},"continuation":{"manifestRef":m["continuationRef"],"oldBindingRef":m["oldBindingRef"],"unresolvedRefs":m["unresolvedRefs"],"targetContextManifestRef":m["targetContextManifestRef"],"handoffBasis":b["unresolvedDigest"],"handoffWorkRevision":b["workRevision"],"handoffPlanRevision":b["planRevision"],"handoffContractRevision":b["contractRevision"]}});
            if crate::reference_bridge::original_disposition_policy::is_reason(&m["reason"]) {
                bind["payload"]["scope"]["allowedRefs"]=json!([]);
            }
            let result = crate::actions::execute_with_reference(db, &bind, c, registrations)?;
            db.execute(
                "INSERT INTO continuation_targets VALUES(?1,?2,?3,?4,?5)",
                params![c.tenant, c.domain, old, id(&result, "bindingRef")?, name],
            )
            .map_err(sql)?;
            db.execute("UPDATE continuation_records SET state='COMMITTED',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND continuation_id=?3",params![c.tenant,c.domain,name]).map_err(sql)?;
            Ok(
                json!({"newBindingRef":result["bindingRef"],"prepareDispatchId":result["prepareDispatchId"]}),
            )
        }
        _ => Err("UNSUPPORTED".into()),
    }
}

pub(crate) fn startup_guard(db:&Connection,c:&VerifiedContext,b:&str,manifest:Option<&Value>)->Result<()> {
    let (w,_,_,_,_,_,binding)=crate::actions::binding(db,c,b)?;
    let link=&binding["continuation"];
    if link.get("handoffBasis").is_none() {return Ok(());}
    let old=id(link,"oldBindingRef")?;
    let mut internal=c.clone();
    internal.principal=id(&work(db,c,&w)?.2,"ownerRef")?.into();
    internal.permissions.insert("run.continue.prepare".into());
    let current=basis(db,&internal,&w,old)?;
    if current["unresolvedDigest"]!=link["handoffBasis"] || current["workRevision"]!=link["handoffWorkRevision"]
        || current["planRevision"]!=link["handoffPlanRevision"] || current["contractRevision"]!=link["handoffContractRevision"] {
        return Err("CONTINUATION_STALE".into());
    }
    if let Some(m)=manifest {
        let bytes=canonical(m)?;
        let mut digest=b"agentos/1:ARTIFACT_CONTENT:1\0".to_vec();
        digest.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        digest.extend_from_slice(&bytes);
        let expected=&link["targetContextManifestRef"];
        if expected["digest"]["hex"]!=hash_bytes(&digest) || qty(expected,"sizeBytes")?!=bytes.len() as i64 {
            return Err("CONTINUATION_CONTEXT_MISMATCH".into());
        }
    }
    Ok(())
}
