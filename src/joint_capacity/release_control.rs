//! Review deadlines and coverage for the original X27 Prompt release controls.
use super::*;
use crate::{canonical, work::r};
use serde_json::json;

pub(crate) fn origins(db: &Connection, c: &Context, version: &str) -> Result<Value> {
    let mut query = db.prepare("SELECT r.work,max(r.epoch) FROM prompt_asset_lineage l
        JOIN s3_context_revocations r ON r.tenant=l.tenant_id AND r.domain=l.domain_id AND r.work=l.origin_work_id
        AND r.artifact=l.material_id WHERE l.tenant_id=?1 AND l.domain_id=?2 AND l.version_id=?3 GROUP BY r.work").map_err(sql)?;
    let epochs = query.query_map(params![c.tenant,c.domain,version], |row|
        Ok((row.get::<_,String>(0)?,row.get::<_,i64>(1)?))).map_err(sql)?
        .collect::<rusqlite::Result<std::collections::BTreeMap<_,_>>>().map_err(sql)?;
    Ok(json!(epochs))
}

pub(crate) fn previous(db: &Connection, c: &Context, control: &str) -> Result<Option<(i64, Value)>> {
    let row = db.query_row("SELECT protected_revision,origins FROM joint_release_controls
        WHERE tenant_id=?1 AND domain_id=?2 AND control_id=?3",params![c.tenant,c.domain,control],
        |row| Ok((row.get(0)?,row.get::<_,Vec<u8>>(1)?))).optional().map_err(sql)?;
    row.map(|(revision,body)| Ok((revision,crate::parse_strict(&body)?))).transpose()
}

pub(crate) fn record(db: &Connection, c: &Context, cut: &str, release: &str, protected: i64,
                     freeze: i64, seq: i64, terms: &Value, roots: &Value, standing: bool) -> Result<()> {
    let two_seconds = crate::host::utc_from_seconds(crate::protocol::utc_seconds(&c.now)? + 2);
    let mut deadline = two_seconds.as_str().min(text(terms,"validUntil")?).to_owned();
    // The domain cap bounds the frozen set. Include every live user of an affected
    // Work's old Context generation, even if it did not adopt the Prompt itself.
    let bindings = "WITH affected(work_id) AS (
        SELECT work_id FROM prompt_release_binding_adoptions
        WHERE tenant_id=?1 AND domain_id=?2 AND release_id=?5 AND release_revision=?3
        UNION SELECT b.work_id FROM standing_prompt_wait_consumptions a
        JOIN run_bindings b USING(tenant_id,domain_id,binding_id)
        WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.release_revision=?3
        UNION SELECT key FROM json_each(?4)
        )
        SELECT b.binding_id FROM run_bindings b JOIN affected a USING(work_id)
        WHERE b.tenant_id=?1 AND b.domain_id=?2 AND b.admission<>'RETIRED'
        ORDER BY b.binding_id";
    let mut query = db.prepare(bindings).map_err(sql)?;
    let roots = canonical(roots)?;
    let held = query.query_map(params![c.tenant,c.domain,protected,roots,release],|row| row.get::<_,String>(0)).map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>().map_err(sql)?;
    let total = i64::try_from(held.len()).map_err(|_|"MAINTENANCE_REQUIRED")?;
    for binding in &held {
        let (work, ..) = crate::actions::binding(db, c, binding)?;
        let (_, _, contract) = crate::work::work(db, c, &work)?;
        if text(&contract,"deadline")? < deadline.as_str() { deadline = text(&contract,"deadline")?.into(); }
    }
    db.execute("INSERT INTO joint_release_controls VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        params![c.tenant,c.domain,cut,release,protected,freeze,seq,
            text(&terms["issuerRef"],"objectId")?,text(&terms["evaluatorRef"],"objectId")?,deadline,roots]).map_err(sql)?;
    // A standing withdrawal can fan out to D after this snapshot is saved.
    // Keep discovery pending even when that original control has just one Worker.
    if total > 1 || (standing && total == 1) {
        db.execute("INSERT INTO joint_release_scans VALUES(?1,?2,?3,0,?4)",
            params![c.tenant,c.domain,cut,total]).map_err(sql)?;
    }
    for binding in held {
        db.execute("INSERT INTO joint_release_bindings VALUES(?1,?2,?3,?4)",
            params![c.tenant,c.domain,cut,binding]).map_err(sql)?;
    }
    Ok(())
}

fn missing(db: &Connection, c: &Context, cut: &str, seq: i64) -> Result<Vec<Value>> {
    let mut query = db.prepare("WITH discovered AS (
        SELECT tenant_id,domain_id,binding_id FROM joint_release_bindings
        WHERE tenant_id=?1 AND domain_id=?2 AND control_id=?3 ORDER BY binding_id
        LIMIT coalesce((SELECT scanned FROM joint_release_scans
            WHERE tenant_id=?1 AND domain_id=?2 AND control_id=?3),-1)
        )
        SELECT 'SUPERVISOR',b.binding_id FROM discovered b
        LEFT JOIN joint_terminal_witnesses w USING(tenant_id,domain_id,binding_id)
        WHERE w.observation_id IS NULL
        UNION ALL SELECT 'DISCOVERY',control_id FROM joint_release_scans
        WHERE tenant_id=?1 AND domain_id=?2 AND control_id=?3 AND scanned<total
        UNION ALL SELECT 'D',o.message_id FROM outbox o
        WHERE o.tenant_id=?1 AND o.domain_id=?2 AND o.causal_seq=?4 AND o.destination='S2_CUT'
        AND NOT EXISTS(SELECT 1 FROM purchase_readmission_cuts d WHERE d.tenant_id=o.tenant_id
            AND d.domain_id=o.domain_id AND d.message_id=o.message_id)",
        ).map_err(sql)?;
    let mut pending = query.query_map(params![c.tenant,c.domain,cut,seq],|row|
        Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?)))
        .map_err(sql)?.collect::<rusqlite::Result<Vec<_>>>().map_err(sql)?;
    pending.sort_unstable();
    Ok(pending.into_iter().map(|(outlet,id)| json!({"outlet":outlet,"ref":r(c,&id)})).collect())
}

pub(crate) fn pending(db: &Connection, c: &Context, release: &str, protected: i64) -> Result<bool> {
    let mut query = db.prepare("SELECT control_id,causal_seq FROM joint_release_controls
        WHERE tenant_id=?1 AND domain_id=?2 AND release_id=?3 AND protected_revision=?4 ORDER BY freeze_revision").map_err(sql)?;
    for row in query.query_map(params![c.tenant,c.domain,release,protected],|row|
        Ok((row.get::<_,String>(0)?,row.get(1)?))).map_err(sql)? {
        let (id,seq) = row.map_err(sql)?;
        if !missing(db,c,&id,seq)?.is_empty() { return Ok(true); }
    }
    Ok(false)
}

pub(crate) fn review(db: &Connection, c: &Context, cut: &str, require_owner: bool) -> Result<Value> {
    let (release, revision, seq, owner, escalation, deadline): (String,i64,i64,String,String,String) = db.query_row(
        "SELECT release_id,freeze_revision,causal_seq,owner_id,escalation_id,review_at FROM joint_release_controls
         WHERE tenant_id=?1 AND domain_id=?2 AND control_id=?3",params![c.tenant,c.domain,cut],
        |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?))).optional().map_err(sql)?.ok_or("NOT_VISIBLE")?;
    if require_owner && owner != c.principal && escalation != c.principal { return Err("NOT_VISIBLE".into()); }
    let outstanding = missing(db,c,cut,seq)?;
    let saved: Option<Vec<u8>> = db.query_row("SELECT body FROM joint_release_escalations WHERE tenant_id=?1 AND domain_id=?2 AND control_id=?3",
        params![c.tenant,c.domain,cut],|row|row.get(0)).optional().map_err(sql)?;
    let mut observation = saved.as_deref().map(crate::parse_strict).transpose()?;
    if observation.is_none() && c.now >= deadline && !outstanding.is_empty() {
        if !crate::authority::allowed_clock(db,c)? { return Err("TIME_UNTRUSTED".into()); }
        let id = object_id("joint-release-escalation", &[cut]);
        let body = json!({"escalationRef":r(c,&id),"controlRef":r(c,cut),"ownerRef":r(c,&owner),
            "escalationRoleRef":r(c,&escalation),"deadline":deadline,"recordedAt":c.now,"missing":outstanding});
        db.execute("INSERT INTO joint_release_escalations VALUES(?1,?2,?3,?4)",
            params![c.tenant,c.domain,cut,canonical(&body)?]).map_err(sql)?;
        crate::actions::enqueue(db,c,&id,"CONTROL",&json!({"event":"JointReleaseWitnessOverdue","result":body}))?;
        observation = Some(body);
    }
    let scan = db.query_row("SELECT scanned,total FROM joint_release_scans
        WHERE tenant_id=?1 AND domain_id=?2 AND control_id=?3",
        params![c.tenant,c.domain,cut],|row|Ok((row.get::<_,i64>(0)?,row.get::<_,i64>(1)?))).optional().map_err(sql)?;
    Ok(json!({"controlRef":r(c,cut),"releaseRef":r(c,&release),"freezeRevision":revision.to_string(),
        "ownerRef":r(c,&owner),"escalationRoleRef":r(c,&escalation),"nextReviewAt":deadline,
        "missing":outstanding,"escalation":observation,
        "scan":scan.map(|(scanned,total)| json!({"scanned":scanned.to_string(),"total":total.to_string()}))}))
}

pub(crate) fn scan(db: &Connection, c: &Context, cut: &str, after: &str) -> Result<Value> {
    let cursor = crate::protocol::quantity(after)?;
    // Review first so an overdue page cannot hide a previously missing obligation.
    review(db,c,cut,true)?;
    if !crate::authority::allowed_clock(db,c)? { return Err("TIME_UNTRUSTED".into()); }
    let (scanned,total): (i64,i64) = db.query_row("SELECT scanned,total FROM joint_release_scans
        WHERE tenant_id=?1 AND domain_id=?2 AND control_id=?3",params![c.tenant,c.domain,cut],
        |row| Ok((row.get(0)?,row.get(1)?))).optional().map_err(sql)?.ok_or("NOT_VISIBLE")?;
    if cursor > scanned { return Err("VERSION_CONFLICT".into()); }
    if cursor < scanned || scanned == total { return review(db,c,cut,true); }
    db.execute("UPDATE joint_release_scans SET scanned=scanned+1 WHERE tenant_id=?1 AND domain_id=?2 AND control_id=?3",
        params![c.tenant,c.domain,cut]).map_err(sql)?;
    if scanned + 1 == total {
        let mut query = db.prepare("SELECT DISTINCT b.work_id FROM joint_release_bindings j
            JOIN run_bindings b USING(tenant_id,domain_id,binding_id)
            WHERE j.tenant_id=?1 AND j.domain_id=?2 AND j.control_id=?3").map_err(sql)?;
        for work in query.query_map(params![c.tenant,c.domain,cut],|row| row.get::<_,String>(0)).map_err(sql)? {
            super::reconcile_contexts(db,c,&work.map_err(sql)?)?;
        }
    }
    review(db,c,cut,true)
}

pub(crate) fn review_witness(db: &Connection, c: &Context, target: &str, d: bool) -> Result<()> {
    if !enabled(db,c)? || !crate::authority::allowed_clock(db,c)? { return Ok(()); }
    let sql_text = if d {
        "SELECT j.control_id FROM joint_release_controls j JOIN outbox o USING(tenant_id,domain_id,causal_seq)
         WHERE j.tenant_id=?1 AND j.domain_id=?2 AND o.message_id=?3 AND o.destination='S2_CUT' AND o.acknowledged=0 AND j.review_at<=?4"
    } else {
        "SELECT j.control_id FROM joint_release_controls j JOIN joint_release_bindings b USING(tenant_id,domain_id,control_id)
         WHERE j.tenant_id=?1 AND j.domain_id=?2 AND b.binding_id=?3 AND j.review_at<=?4"
    };
    let mut query = db.prepare(sql_text).map_err(sql)?;
    for id in query.query_map(params![c.tenant,c.domain,target,c.now],|row| row.get::<_,String>(0)).map_err(sql)? {
        review(db,c,&id.map_err(sql)?,false)?;
    }
    Ok(())
}
