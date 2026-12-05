//! Work-local material revocation, fenced before any new disclosure.
use crate::{
    VerifiedContext as C, actions, authority,
    protocol::{canonical, hash_bytes, object_id},
    work::{id, r, revision, sql, text, work},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
type Result<T> = std::result::Result<T, String>;

pub(crate) fn install(db: &Connection) -> Result<()> {
    db.execute_batch(include_str!("../contracts/s34.sql"))
        .map_err(sql)?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS s3_material_lineage (
        tenant TEXT NOT NULL,domain TEXT NOT NULL,work TEXT NOT NULL,
        derivative TEXT NOT NULL,source TEXT NOT NULL,
        PRIMARY KEY(tenant,domain,work,derivative,source));").map_err(sql)
}

pub(crate) fn validate(cmd: &Value) -> Result<()> {
    crate::risk_s1::validate_frame(cmd, "context-s3-1", "ContextS3", "work")?;
    let p = cmd["payload"].as_object().ok_or("INVALID_CONTRACT")?;
    match p.get("operation").and_then(Value::as_str) {
        Some("Revoke")
            if p.len() == 2
                && p.get("artifactRef")
                    .and_then(Value::as_object)
                    .is_some_and(|v| {
                        v.len() == 3
                            && ["tenantId", "authorityDomain", "objectId"]
                                .iter()
                                .all(|k| v.get(*k).and_then(Value::as_str).is_some())
                    }) =>
        {
            Ok(())
        }
        Some("Status") if p.len() == 1 => Ok(()),
        Some("ConfirmCut") if p.len() == 2 && p.get("witness").is_some_and(Value::is_object) => {
            Ok(())
        }
        _ => Err("INVALID_CONTRACT:context operation".into()),
    }
}

pub(crate) fn epoch(db: &Connection, c: &C, w: &str) -> Result<i64> {
    Ok(db
        .query_row(
            "SELECT epoch FROM s3_context_epochs WHERE tenant=?1 AND domain=?2 AND work=?3",
            params![c.tenant, c.domain, w],
            |r| r.get(0),
        )
        .optional()
        .map_err(sql)?
        .unwrap_or(0))
}

pub(crate) fn require_current(db: &Connection, c: &C, w: &str, manifest: &Value) -> Result<()> {
    crate::joint_capacity::current_context(db, c, manifest)?;
    let expected = epoch(db, c, w)?.to_string();
    if manifest
        .get("contextEpoch")
        .and_then(Value::as_str)
        .unwrap_or("0")
        != expected
    {
        return Err("CONTEXT_REVOKED".into());
    }
    Ok(())
}

pub(crate) fn available(db: &Connection, c: &C, w: &str, a: &str) -> Result<()> {
    let revoked:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM s3_context_revocations WHERE tenant=?1 AND domain=?2 AND work=?3 AND artifact=?4)",params![c.tenant,c.domain,w,a],|r|r.get(0)).map_err(sql)?;
    if revoked {
        return Err("CONTEXT_REVOKED".into());
    }
    Ok(())
}

pub(crate) fn omission(
    db: &Connection,
    c: &C,
    w: &str,
    reference: &Value,
    purpose: &str,
) -> Result<Value> {
    let a = text(reference, "objectId")?;
    let reason = match available(db, c, w, a) {
        Err(error) if error == "CONTEXT_REVOKED" => "REVOKED",
        Err(error) => return Err(error),
        Ok(()) => match c.artifact_witnesses.get(a) {
            Some(witness)
                if witness["artifactRef"]["ref"] == *reference
                    && witness["workRef"] == r(c, w)
                    && witness["purpose"] == purpose
                    && witness["available"] == true =>
            {
                "NOT_SELECTED_IN_CURRENT_MANIFEST"
            }
            _ => "ORIGINAL_EVIDENCE_MISSING",
        },
    };
    Ok(json!({"source":reference,"reason":reason,"contentIncluded":false}))
}

pub(crate) fn cleanup(db: &Connection, c: &C, w: &str) -> Result<bool> {
    let pending:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM s3_service_cuts WHERE tenant=?1 AND domain=?2 AND work=?3 AND confirmed=0 AND epoch=(SELECT max(epoch) FROM s3_service_cuts WHERE tenant=?1 AND domain=?2 AND work=?3))",params![c.tenant,c.domain,w],|row|row.get(0)).map_err(sql)?;
    if pending {
        return Ok(false);
    }
    let mut stmt=db.prepare("SELECT binding FROM s3_fenced_bindings WHERE tenant=?1 AND domain=?2 AND work=?3 ORDER BY binding").map_err(sql)?;
    let bindings = stmt
        .query_map(params![c.tenant, c.domain, w], |r| r.get::<_, String>(0))
        .map_err(sql)?;
    for b in bindings {
        let b = b.map_err(sql)?;
        if actions::binding(db, c, &b)?.2 != "RETIRED"
            || crate::runtime_state::run_snapshot(db, c, &b)?["slotState"] != "RELEASED"
        {
            return Ok(false);
        }
    }
    crate::purchase_s2::handoff_cut_ready(db, c, w)
}

pub(crate) fn scope(db: &Connection, c: &C, w: &str) -> Result<Value> {
    crate::runtime_state::current(db, c, "context.build")?;
    authority::write_work(db, c, w, "context.build")?;
    let (_, _, contract) = work(db, c, w)?;
    let refs = contract["dataScope"]["allowedRefs"].as_array().ok_or("INVALID_CONTRACT")?;
    let mut materials = Vec::with_capacity(refs.len());
    let mut lineage=serde_json::Map::new();
    for reference in refs {
        let name=text(reference,"objectId")?;
        if !registered(db,c,w,name)? { continue; }
        match available(db, c, w, name) {
            Ok(()) => {
                let sources=dependencies(db,c,w,name)?;
                if sources.iter().all(|src|refs.contains(src)) {
                    materials.push(reference);
                    if !sources.is_empty() { lineage.insert(name.into(),json!(sources)); }
                }
            }
            Err(code) if code == "CONTEXT_REVOKED" => (),
            Err(code) => return Err(code),
        }
    }
    Ok(json!({"materials":materials,"dependencies":lineage,"purpose":contract["purpose"],"deadline":contract["deadline"]}))
}

fn registered(db: &Connection,c: &C,w: &str,name: &str) -> Result<bool> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM runtime_artifact_work WHERE tenant_id=?1 AND domain_id=?2
        AND work_id=?3 AND artifact_id=?4)",params![c.tenant,c.domain,w,name],|row|row.get(0)).map_err(sql)
}

pub(crate) fn dependencies(db: &Connection,c: &C,w: &str, name: &str) -> Result<Vec<Value>> {
    let mut stmt=db.prepare("WITH RECURSIVE ancestry(id) AS (SELECT source FROM s3_material_lineage
         WHERE tenant=?1 AND domain=?2 AND work=?3 AND derivative=?4 UNION SELECT l.source
         FROM s3_material_lineage l JOIN ancestry a ON l.derivative=a.id
         WHERE l.tenant=?1 AND l.domain=?2 AND l.work=?3) SELECT id FROM ancestry ORDER BY id").map_err(sql)?;
    let names=stmt.query_map(params![c.tenant,c.domain,w,name],|row|row.get::<_,String>(0)).map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>().map_err(sql)?;
    Ok(names.iter().map(|id|r(c,id)).collect())
}

pub(crate) fn register_derivation(db: &mut Connection, c: &C, w: &str, derived: &Value, sources: &[Value]) -> Result<()> {
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(sql)?;
    insert_derivation(&tx,c,w,derived,sources)?;
    tx.commit().map_err(sql)
}

pub(crate) fn insert_derivation(db: &Connection, c: &C, w: &str, derived: &Value, sources: &[Value]) -> Result<()> {
    crate::runtime_state::current(db,c,"context.build")?;
    authority::write_work(db,c,w,"context.build")?;
    let (_, _, contract) = work(db,c,w)?;
    let purpose = text(&contract,"purpose")?;
    let allowed = contract["dataScope"]["allowedRefs"].as_array().ok_or("INVALID_CONTRACT")?;
    if sources.is_empty() || sources.len()>32 { return Err("INVALID_CONTRACT".into()); }
    for reference in std::iter::once(derived).chain(sources) {
        let name = text(reference,"objectId")?;
        if reference != &r(c,name) || !allowed.contains(reference) { return Err("DENIED".into()); }
        let descriptor = &c.artifact_witnesses.get(name).ok_or("EVIDENCE_REQUIRED")?["artifactRef"];
        if descriptor["ref"] != *reference { return Err("EVIDENCE_REQUIRED".into()); }
        crate::runtime_state::available(db,c,w,descriptor,purpose)?;
    }
    let name=text(derived,"objectId")?;
    let ids=sources.iter().map(|v|text(v,"objectId")).collect::<Result<std::collections::BTreeSet<_>>>()?;
    if ids.len()!=sources.len() || ids.contains(name) { return Err("INVALID_CONTRACT".into()); }
    let mut stmt=db.prepare("SELECT source FROM s3_material_lineage WHERE tenant=?1 AND domain=?2 AND work=?3 AND derivative=?4").map_err(sql)?;
    let old=stmt.query_map(params![c.tenant,c.domain,w,name], |row|row.get::<_,String>(0)).map_err(sql)?
        .collect::<rusqlite::Result<std::collections::BTreeSet<_>>>().map_err(sql)?;
    drop(stmt);
    if !old.is_empty() {
        if old.iter().map(String::as_str).ne(ids) { return Err("IDEMPOTENCY_CONFLICT".into()); }
        return Ok(());
    }
    let projected:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM runtime_contexts m, json_each(CAST(m.body AS TEXT),'$.entries') e
        WHERE m.tenant_id=?1 AND m.domain_id=?2 AND m.work_id=?3
        AND (json_extract(e.value,'$.artifactRef.ref.objectId')=?4 OR EXISTS(
            SELECT 1 FROM json_each(e.value,'$.dependencies') d WHERE json_extract(d.value,'$.objectId')=?4)))",
        params![c.tenant,c.domain,w,name],|row|row.get(0)).map_err(sql)?;
    if projected { return Err("DERIVATION_ALREADY_PROJECTED".into()); }
    for source in ids {
        let cycle:bool=db.query_row("WITH RECURSIVE ancestry(id) AS (SELECT ?4 UNION SELECT l.source FROM s3_material_lineage l
            JOIN ancestry a ON l.derivative=a.id WHERE l.tenant=?1 AND l.domain=?2 AND l.work=?3)
            SELECT EXISTS(SELECT 1 FROM ancestry WHERE id=?5)",params![c.tenant,c.domain,w,source,name],|row|row.get(0)).map_err(sql)?;
        if cycle { return Err("INVALID_CONTRACT:derivation cycle".into()); }
        db.execute("INSERT INTO s3_material_lineage VALUES(?1,?2,?3,?4,?5)",params![c.tenant,c.domain,w,name,source]).map_err(sql)?;
    }
    Ok(())
}

pub(crate) fn control_head(db: &Connection, c: &C, w: &str) -> Result<Value> {
    crate::runtime_state::current(db, c, "context.revoke")?;
    authority::write_work(db, c, w, "context.revoke")?;
    let (_, rev, contract) = work(db, c, w)?;
    if contract["ownerRef"] != r(c, &c.principal) || !c.active_principals.contains(&c.principal) {
        return Err("DENIED".into());
    }
    let current = epoch(db, c, w)?;
    let mut statement = db.prepare("SELECT b.binding_id,b.prepare_dispatch,b.activation_dispatch
        FROM s3_fenced_bindings f JOIN run_bindings b ON b.tenant_id=f.tenant AND b.domain_id=f.domain
        AND b.binding_id=f.binding WHERE f.tenant=?1 AND f.domain=?2 AND f.work=?3
        AND b.admission<>'RETIRED' ORDER BY b.binding_id LIMIT 32").map_err(sql)?;
    let bindings = statement.query_map(params![c.tenant,c.domain,w], |row| Ok(json!({
        "binding":row.get::<_, String>(0)?,"prepare":row.get::<_, String>(1)?,
        "dispatch":row.get::<_, Option<String>>(2)?
    }))).map_err(sql)?.collect::<rusqlite::Result<Vec<_>>>().map_err(sql)?;
    let cut:Option<Vec<u8>>=db.query_row("SELECT body FROM s3_service_cuts WHERE tenant=?1 AND domain=?2 AND work=?3 AND epoch=?4 AND confirmed=0",
        params![c.tenant,c.domain,w,current], |row| row.get(0)).optional().map_err(sql)?;
    let cut = cut.as_deref().map(crate::parse_strict).transpose()?;
    Ok(json!({"workRevision":rev.to_string(),"contextEpoch":current.to_string(),
        "status":status(db,c,w,current)?,"ownerRef":contract["ownerRef"],"bindings":bindings,"cut":cut}))
}

fn status(db: &Connection, c: &C, w: &str, epoch: i64) -> Result<&'static str> {
    Ok(if epoch == 0 { "CURRENT" } else if cleanup(db,c,w)? { "EFFECTIVE" } else { "FROZEN_PENDING" })
}

pub(crate) fn execute(db: &Connection, cmd: &Value, c: &C) -> Result<Value> {
    let w = id(cmd, "targetRef")?;
    authority::write_work(db, c, w, "context.revoke")?;
    let (_, work_rev, contract) = work(db, c, w)?;
    let p = &cmd["payload"];
    let confirming = p["operation"] == "ConfirmCut";
    if !c.active_principals.contains(&c.principal)
        || (confirming && !c.permissions.contains("context.cut.confirm"))
        || (!confirming && contract["ownerRef"] != r(c, &c.principal))
    {
        return Err("DENIED".into());
    }
    revision(cmd, "work", w, work_rev)?;
    let mut current = epoch(db, c, w)?;
    if confirming {
        let cut:Vec<u8>=db.query_row("SELECT body FROM s3_service_cuts WHERE tenant=?1 AND domain=?2 AND work=?3 AND epoch=?4",params![c.tenant,c.domain,w,current],|row|row.get(0)).map_err(sql)?;
        let cut_id =
            serde_json::from_slice::<Value>(&cut).map_err(|e| e.to_string())?["cutId"].clone();
        let witness = &p["witness"];
        if *witness
            != json!({"cutId":cut_id,"cutDigest":hash_bytes(&cut),"minimumEpoch":current.to_string(),"senderFence":c.sender_fence.to_string()})
            || !c
                .verified_evidence
                .contains(&hash_bytes(&canonical(witness)?))
        {
            return Err("EVIDENCE_REQUIRED".into());
        }
        db.execute("UPDATE s3_service_cuts SET confirmed=1 WHERE tenant=?1 AND domain=?2 AND work=?3 AND epoch=?4",params![c.tenant,c.domain,w,current]).map_err(sql)?;
        crate::joint_capacity::reconcile_contexts(db, c, w)?;
    }
    if text(p, "operation")? == "Revoke" {
        let a = id(p, "artifactRef")?;
        if !registered(db,c,w,a)? || p["artifactRef"] != r(c, a) {
            return Err("DENIED".into());
        }
        current = revoke_materials(db, c, w, &[a.to_owned()])?;
    }
    Ok(json!({"contextEpoch":current.to_string(),"status":status(db,c,w,current)?,"ownerRef":contract["ownerRef"]}))
}

pub(crate) fn revoke_materials(db: &Connection, c: &C, w: &str, materials: &[String]) -> Result<i64> {
    let mut current = epoch(db, c, w)?;
    let next = current.checked_add(1).ok_or("MAINTENANCE_REQUIRED")?;
    let added = db
        .execute(
            "WITH RECURSIVE affected(id) AS (SELECT value FROM json_each(?4) UNION SELECT l.derivative FROM s3_material_lineage l
               JOIN affected a ON l.source=a.id WHERE l.tenant=?1 AND l.domain=?2 AND l.work=?3)
             INSERT OR IGNORE INTO s3_context_revocations SELECT ?1,?2,?3,id,?5 FROM affected",
            params![c.tenant, c.domain, w, canonical(&json!(materials))?, next],
        )
        .map_err(sql)?;
    if added > 0 {
        current = next;
        db.execute("INSERT INTO s3_context_epochs VALUES(?1,?2,?3,?4) ON CONFLICT(tenant,domain,work) DO UPDATE SET epoch=excluded.epoch",params![c.tenant,c.domain,w,current]).map_err(sql)?;
        let mut stmt=db.prepare("SELECT binding_id FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND admission<>'RETIRED' ORDER BY binding_id").map_err(sql)?;
        let bindings = stmt
            .query_map(params![c.tenant, c.domain, w], |row| {
                row.get::<_, String>(0)
            })
            .map_err(sql)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(sql)?;
        for b in bindings {
            db.execute(
                "INSERT OR IGNORE INTO s3_fenced_bindings VALUES(?1,?2,?3,?4,?5)",
                params![c.tenant, c.domain, w, b, current],
            )
            .map_err(sql)?;
            db.execute("UPDATE run_bindings SET admission='FENCED',desired_mode='STOP',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,b]).map_err(sql)?;
            actions::enqueue(
                db,
                c,
                &object_id("context-stop", &[&b, &current.to_string()]),
                "SUPERVISOR",
                &json!({"bindingRef":r(c,&b),"desiredMode":"STOP","contextEpoch":current.to_string()}),
            )?;
        }
        crate::purchase_s2::handoff_cut(db, c, w)?;
        let services:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM s4_inference_calls WHERE tenant=?1 AND domain=?2 AND work=?3)",params![c.tenant,c.domain,w],|row|row.get(0)).map_err(sql)?;
        if services {
            let cut_id = object_id("context-egress-cut", &[w, &current.to_string()]);
            let cut = json!({"cutId":cut_id,"tenant":c.tenant,"domain":c.domain,"work":w,"epoch":current.to_string()});
            db.execute(
                "INSERT INTO s3_service_cuts VALUES(?1,?2,?3,?4,?5,0)",
                params![c.tenant, c.domain, w, current, canonical(&cut)?],
            )
            .map_err(sql)?;
            actions::enqueue(db, c, &cut_id, "S2_CUT", &cut)?;
        }
    }
    Ok(current)
}

pub(crate) fn guard_original_operation(
    db: &Connection,
    c: &C,
    w: &str,
    b: &str,
    call: &str,
) -> Result<()> {
    let (_, _, _, _, _, _, body) = actions::binding(db, c, b)?;
    if body.get("continuation").is_none() {
        return Ok(());
    }
    let previous:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM runtime_native_operations n JOIN run_bindings b USING(tenant_id,domain_id,binding_id) WHERE n.tenant_id=?1 AND n.domain_id=?2 AND b.work_id=?3 AND n.binding_id<>?4 AND n.native_call_id=?5)",params![c.tenant,c.domain,w,b,call],|r|r.get(0)).map_err(sql)?;
    if previous {
        return Err("ORIGINAL_OPERATION_REQUIRED".into());
    }
    Ok(())
}
