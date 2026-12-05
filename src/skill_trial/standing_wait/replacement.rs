//! Preserve a standing adoption when its READ Binding was authorized but never started.
use super::*;

const SUPERVISOR_EXIT: &str = "STANDING_ASSET_SUPERVISOR_EXIT";
pub(super) const CONTINUED: &str = "STANDING_ASSET_ADOPTION_CONTINUED";

struct UnstartedPrepare {
    dispatch: String,
    environment: Option<String>,
}

fn authorized_unstarted(db: &Connection, c: &Context, binding: &str) -> Result<Option<UnstartedPrepare>> {
    db.query_row(
        "SELECT b.prepare_dispatch,b.environment_ref FROM run_bindings b
         JOIN standing_asset_waits s USING(tenant_id,domain_id,work_id)
         JOIN risk_skill_binding_adoptions a ON a.tenant_id=s.tenant_id AND a.domain_id=s.domain_id
            AND a.work_id=s.work_id AND a.binding_id=s.binding_id
         JOIN runtime_events e ON e.tenant_id=b.tenant_id AND e.domain_id=b.domain_id
            AND e.reference_id=b.prepare_dispatch AND e.kind=?4
         WHERE b.tenant_id=?1 AND b.domain_id=?2 AND b.binding_id=?3
            AND ((b.binding_id=s.binding_id AND b.environment_ref IS NULL) OR EXISTS(SELECT 1 FROM runtime_events l
                WHERE l.tenant_id=b.tenant_id AND l.domain_id=b.domain_id AND l.kind=?5 AND l.reference_id=b.binding_id
                AND json_extract(l.body,'$.value.originalBindingRef.objectId')=a.binding_id
                AND json_extract(l.body,'$.value.skillAdoptionRef.objectId')=json_extract(a.body,'$.skillAdoptionRef.objectId')))
            AND b.activation_dispatch IS NULL
            AND a.dispatch_id IS NULL AND a.operation_id IS NULL
            AND NOT EXISTS(SELECT 1 FROM runtime_launches l WHERE l.tenant_id=b.tenant_id
                AND l.domain_id=b.domain_id AND l.binding_id=b.binding_id)
            AND NOT EXISTS(SELECT 1 FROM runtime_native_operations n WHERE n.tenant_id=b.tenant_id
                AND n.domain_id=b.domain_id AND n.binding_id=b.binding_id)",
        params![c.tenant,c.domain,binding,PREPARE_AUTHORIZED,CONTINUED],
        |row| Ok(UnstartedPrepare { dispatch:row.get(0)?, environment:row.get(1)? }),
    ).optional().map_err(sql)
}

pub(crate) fn confirmed_prepares(db: &Connection, c: &Context) -> Result<Vec<(String, String)>> {
    let mut query = db.prepare("SELECT binding_id FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2
        AND admission<>'RETIRED' AND environment_ref IS NOT NULL AND activation_dispatch IS NULL").map_err(sql)?;
    let bindings = query.query_map(params![c.tenant,c.domain], |row| row.get::<_,String>(0))
        .map_err(sql)?.collect::<rusqlite::Result<Vec<_>>>().map_err(sql)?;
    let mut confirmed = Vec::new();
    for binding in bindings {
        if let Some(prepare) = authorized_unstarted(db,c,&binding)? {
            confirmed.push((binding,prepare.dispatch));
        }
    }
    Ok(confirmed)
}

pub(crate) fn record_exit(db: &Connection, c: &Context, binding: &str, digest: &str,
                         cleanup: Option<&str>) -> Result<()> {
    let Some(prepare) = authorized_unstarted(db,c,binding)? else { return Ok(()); };
    let mut proof = json!({"prepareDispatchId":prepare.dispatch,"exitEvidenceRef":r(c,&format!("supervisor-exit:{digest}"))});
    if let Some(environment) = &prepare.environment {
        let Some(cleanup) = cleanup else { return Ok(()); };
        let (_,_,_,_,_,_,body) = actions::binding(db,c,binding)?;
        let projection = db.query_row(
            "SELECT p.body,json_extract(e.body,'$.value.contextManifestRef.objectId')
             FROM reference_prepare_projections p JOIN runtime_events e
             ON e.tenant_id=p.tenant_id AND e.domain_id=p.domain_id AND e.reference_id=p.binding_id AND e.kind=?4
             WHERE p.tenant_id=?1 AND p.domain_id=?2 AND p.binding_id=?3",
            params![c.tenant,c.domain,binding,CONTINUED],
            |row| Ok((row.get::<_,Vec<u8>>(0)?,row.get::<_,String>(1)?)),
        ).optional().map_err(sql)?;
        let Some((bytes,manifest)) = projection else { return Ok(()); };
        let projected = parse_strict(&bytes)?;
        if projected["request"]["binding"] != binding || projected["request"]["dispatch"] != prepare.dispatch
            || projected["request"]["manifest"] != manifest || projected["environmentRef"] != r(c,environment)
            || projected["request"]["receipt"] != body["appliedReceiptRef"]["objectId"]
            || projected["notAfter"] != body["environmentNotAfter"]
        {
            return Ok(());
        }
        proof["cleanupDigest"] = json!(cleanup);
    }
    runtime_state::audit(db,c,SUPERVISOR_EXIT,binding,&proof)
}

fn verify_exit(db: &Connection, c: &Context, binding: &str, prepare: &UnstartedPrepare, witness: &Value) -> Result<()> {
    let evidence_ref = &witness["payload"]["exitEvidenceRef"];
    let evidence_id = id(&witness["payload"],"exitEvidenceRef").map_err(|_| "EVIDENCE_REQUIRED")?;
    let cleanup: Option<String> = db.query_row(
        "SELECT json_extract(body,'$.value.cleanupDigest') FROM runtime_events
         WHERE tenant_id=?1 AND domain_id=?2 AND reference_id=?3 AND kind=?4
         AND json_extract(body,'$.value.prepareDispatchId')=?5
         AND json_extract(body,'$.value.exitEvidenceRef.objectId')=?6 ORDER BY seq DESC LIMIT 1",
        params![c.tenant,c.domain,binding,SUPERVISOR_EXIT,prepare.dispatch,evidence_id], |row| row.get(0),
    ).optional().map_err(sql)?.ok_or("EVIDENCE_REQUIRED")?;
    if *evidence_ref != r(c,evidence_id) || witness["neverStarted"] != true
        || witness["jobZeroActive"] != true || witness["cleanupComplete"] != true
        || witness["inflightStartCleared"] != true
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    if prepare.environment.is_some() {
        let expected = cleanup.ok_or("EVIDENCE_REQUIRED")?;
        let observed = witness.get("prepareCleanup").ok_or("EVIDENCE_REQUIRED")?;
        if hash_bytes(&canonical(observed)?) != expected {
            return Err("EVIDENCE_REQUIRED".into());
        }
    }
    Ok(())
}

pub(crate) fn guard_observe(db: &Connection, c: &Context, binding: &str, witness: &Value) -> Result<()> {
    if witness["payload"]["observation"] == "NOT_STARTED"
        && let Some(prepare) = authorized_unstarted(db,c,binding)?
    {
        verify_exit(db,c,binding,&prepare,witness)?;
    }
    Ok(())
}

pub(crate) fn commit(db: &Connection, c: &Context, target: &str, mapping: &hosted_binding::Mapping) -> Result<()> {
    let (work,_,_,_,target_prepare,_,body) = actions::binding(db,c,target)?;
    let link = &body["continuation"];
    let old = id(link,"oldBindingRef")?;
    let Some(prepare) = authorized_unstarted(db,c,old)? else { return Ok(()); };
    let (bound,_,admission,desired,_,_,_) = actions::binding(db,c,old)?;
    if work != bound || admission != "RETIRED" || desired != "STOP"
        || mapping.operation() != "native.read.1"
        || hosted_binding::lookup(db,c,old)?.is_none_or(|p| p.mapping != *mapping)
    {
        return Err("RECONCILIATION_REQUIRED".into());
    }
    let bytes: Vec<u8> = db.query_row(
        "SELECT body FROM runtime_run_heads WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3
         AND observation='NOT_STARTED' AND slot_state='RELEASED' AND result='NONE'",
        params![c.tenant,c.domain,old], |row| row.get(0),
    ).optional().map_err(sql)?.ok_or("EVIDENCE_REQUIRED")?;
    verify_exit(db,c,old,&prepare,&parse_strict(&bytes)?)?;
    let adoption = load_adoption(db,c,&work,AdoptionKey::Binding(old))?
        .ok_or("SKILL_ADOPTION_REQUIRED")?.body;
    group::check(db,c,&adoption)?;
    if route(db,c,&adoption)?.0 != old {
        return Err("RECONCILIATION_REQUIRED".into());
    }
    let prior = id(&adoption,"contextManifestRef")?;
    let original = id(&adoption,"bindingRef")?;
    let context_digest = text(&link["targetContextManifestRef"]["digest"],"hex")?;
    let mut query = db.prepare(
        "SELECT m.manifest_id,m.body FROM runtime_contexts m
         JOIN work_items USING(tenant_id,domain_id,work_id,contract_revision)
         WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND m.manifest_id<>?4
         AND NOT EXISTS(SELECT 1 FROM runtime_events l WHERE l.tenant_id=m.tenant_id AND l.domain_id=m.domain_id
            AND l.kind=?5 AND json_extract(l.body,'$.value.originalBindingRef.objectId')=?6
            AND json_extract(l.body,'$.value.contextManifestRef.objectId')=m.manifest_id)",
    ).map_err(sql)?;
    let mut contexts = query.query(params![c.tenant,c.domain,work,prior,CONTINUED,original]).map_err(sql)?;
    while let Some(row) = contexts.next().map_err(sql)? {
        let bytes: Vec<u8> = row.get(1).map_err(sql)?;
        if crate::protocol::artifact_content_digest(&bytes) != context_digest {
            continue;
        }
        let context = parse_strict(&bytes)?;
        crate::context_s3::require_current(db,c,&work,&context)?;
        if !context["entries"].as_array().is_some_and(|entries| entries.iter().any(|e|
            e["artifactRef"]["ref"] == r(c,mapping.endpoint())
            && e["artifactRef"]["digest"]["hex"] == mapping.digest()))
        {
            return Err("SKILL_MAPPING_MISMATCH".into());
        }
        let manifest: String = row.get(0).map_err(sql)?;
        let wait = load(db,c,&work)?.ok_or("ASSET_WAIT_REQUIRED")?;
        runtime_state::audit(db,c,CONTINUED,target,
            &json!({"originalBindingRef":adoption["bindingRef"],"predecessorBindingRef":r(c,old),
                    "contextManifestRef":r(c,&manifest),"skillAdoptionRef":adoption["skillAdoptionRef"]}))?;
        return mark_prepare_pending(db,c,target,&target_prepare,&wait);
    }
    Err("CONTEXT_STALE".into())
}

pub(crate) fn route(db: &Connection, c: &Context, adoption: &Value) -> Result<(String, String)> {
    let original = id(adoption,"bindingRef")?;
    let row: Option<(String, String)> = db.query_row(
        "SELECT e.reference_id,json_extract(e.body,'$.value.contextManifestRef.objectId') FROM runtime_events e
         WHERE e.tenant_id=?1 AND e.domain_id=?2 AND e.kind=?4
         AND json_extract(e.body,'$.value.originalBindingRef.objectId')=?3
         AND json_extract(e.body,'$.value.skillAdoptionRef.objectId')=?5 ORDER BY e.seq DESC LIMIT 1",
        params![c.tenant,c.domain,original,CONTINUED,id(adoption,"skillAdoptionRef")?],
        |row| Ok((row.get(0)?,row.get(1)?)),
    ).optional().map_err(sql)?;
    Ok(row.unwrap_or((original.to_owned(),id(adoption,"contextManifestRef")?.to_owned())))
}
