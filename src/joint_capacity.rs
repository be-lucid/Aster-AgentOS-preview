//! Durable capacity for the X27 joint development profile.
use crate::{VerifiedContext as Context, protocol::{object_id, typed_digest}, work::{sql, text}};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;

type Result<T> = std::result::Result<T, String>;
pub(crate) mod release_control;

const ASSETS: i64 = 8;
const RUNTIME: i64 = 16;

pub(crate) fn enabled(db: &Connection, c: &Context) -> Result<bool> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM joint_capacity_policy WHERE tenant_id=?1 AND domain_id=?2)",
        params![c.tenant,c.domain], |row| row.get(0)).map_err(sql)
}

pub(crate) fn binding_limit(db: &Connection, c: &Context) -> Result<i64> {
    Ok(if enabled(db, c)? { RUNTIME } else { 4 })
}

pub(crate) fn admit_asset(db: &Connection, c: &Context) -> Result<()> {
    if !enabled(db, c)? { return Ok(()); }
    // Frozen release heads continue to occupy their slot during rollback.
    let occupied: i64 = db.query_row("SELECT
        (SELECT count(*) FROM prompt_release_heads WHERE tenant_id=?1 AND domain_id=?2) +
        (SELECT count(*) FROM risk_skill_release_heads WHERE tenant_id=?1 AND domain_id=?2) +
        (SELECT count(*) FROM risk_asset_group_release_history WHERE tenant_id=?1 AND domain_id=?2
            AND revision=(SELECT max(revision) FROM risk_asset_group_release_history WHERE tenant_id=?1 AND domain_id=?2)) +
        (SELECT count(*) FROM prompt_evaluation_plans p WHERE p.tenant_id=?1 AND p.domain_id=?2 AND (
            EXISTS(SELECT 1 FROM prompt_trial_adoptions a JOIN run_bindings b USING(tenant_id,domain_id,binding_id)
                WHERE a.tenant_id=p.tenant_id AND a.domain_id=p.domain_id AND a.plan_id=p.plan_id AND b.admission<>'RETIRED')
            OR (json_extract(CAST(p.body AS TEXT),'$.basis.validUntil')>?3 AND NOT EXISTS(
                SELECT 1 FROM prompt_evaluation_results r WHERE r.tenant_id=p.tenant_id AND r.domain_id=p.domain_id AND r.plan_id=p.plan_id)))) +
        (SELECT count(*) FROM risk_skill_work p JOIN work_items w USING(tenant_id,domain_id,work_id)
            WHERE p.tenant_id=?1 AND p.domain_id=?2 AND json_extract(CAST(p.body AS TEXT),'$.version')<>'release'
            AND json_extract(CAST(p.body AS TEXT),'$.assetGroup.releaseRef') IS NULL
            AND ((w.commitment='ACCEPTED' AND json_extract(CAST(p.body AS TEXT),'$.validUntil')>?3)
                OR EXISTS(SELECT 1 FROM run_bindings b WHERE b.tenant_id=p.tenant_id AND b.domain_id=p.domain_id
                    AND b.work_id=p.work_id AND b.admission<>'RETIRED')))",
        params![c.tenant,c.domain,c.now], |row| row.get(0)).map_err(sql)?;
    if occupied >= ASSETS { return Err("CAPACITY_UNAVAILABLE".into()); }
    Ok(())
}

pub(crate) fn admit_context(db: &Connection, c: &Context, manifest: &str) -> Result<()> {
    if !enabled(db, c)? { return Ok(()); }
    let (already_issued, occupied): (bool,i64) = db.query_row("SELECT
        EXISTS(SELECT 1 FROM runtime_contexts WHERE tenant_id=?1 AND domain_id=?2 AND manifest_id=?4),
        (SELECT count(*) FROM runtime_contexts m WHERE m.tenant_id=?1 AND m.domain_id=?2
            AND NOT EXISTS(SELECT 1 FROM joint_context_retirements r WHERE r.tenant_id=m.tenant_id AND r.domain_id=m.domain_id AND r.manifest_id=m.manifest_id)
            AND (json_extract(CAST(m.body AS TEXT),'$.expiry')>?3 OR EXISTS(
                SELECT 1 FROM runtime_launches l WHERE l.tenant_id=m.tenant_id AND l.domain_id=m.domain_id
                    AND json_extract(CAST(l.body AS TEXT),'$.manifest')=m.manifest_id AND l.state<>'EXITED')
                OR EXISTS(SELECT 1 FROM joint_unscanned_contexts s WHERE s.tenant_id=m.tenant_id
                    AND s.domain_id=m.domain_id AND s.manifest_id=m.manifest_id)
                OR EXISTS(SELECT 1 FROM s3_service_cuts s WHERE s.tenant=m.tenant_id AND s.domain=m.domain_id
                    AND s.work=m.work_id AND s.confirmed=0)))",
        params![c.tenant,c.domain,c.now,manifest], |row| Ok((row.get(0)?, row.get(1)?))).map_err(sql)?;
    if !already_issued && occupied >= RUNTIME { return Err("CAPACITY_UNAVAILABLE".into()); }
    Ok(())
}

pub(crate) fn current_context(db: &Connection, c: &Context, manifest: &Value) -> Result<()> {
    if !enabled(db, c)? { return Ok(()); }
    let digest = typed_digest("CONTEXT_MANIFEST", manifest)?;
    let key = object_id("context", &[text(&digest,"hex")?]);
    let retired: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM joint_context_retirements
        WHERE tenant_id=?1 AND domain_id=?2 AND manifest_id=?3)",params![c.tenant,c.domain,key], |row| row.get(0)).map_err(sql)?;
    if retired { return Err("CONTEXT_REVOKED".into()); }
    Ok(())
}

pub(crate) fn admit_session(db: &Connection, c: &Context) -> Result<()> {
    if !enabled(db, c)? { return Ok(()); }
    // Activation reserves the original dispatch before issuing its start outbox.
    let active: i64 = db.query_row("SELECT count(*) FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2
        AND activation_dispatch IS NOT NULL AND admission<>'RETIRED'",
        params![c.tenant,c.domain], |row| row.get(0)).map_err(sql)?;
    if active >= RUNTIME { return Err("CAPACITY_UNAVAILABLE".into()); }
    Ok(())
}

pub(crate) fn record_terminal(db: &Connection, c: &Context, binding: &str, work: &str, observation: &str) -> Result<()> {
    if !enabled(db, c)? { return Ok(()); }
    let launch: Option<(String,String)> = db.query_row("SELECT dispatch_id,json_extract(CAST(body AS TEXT),'$.manifest')
        FROM runtime_launches WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",
        params![c.tenant,c.domain,binding], |row| Ok((row.get(0)?,row.get(1)?))).optional().map_err(sql)?;
    let (dispatch,manifest) = launch.as_ref().map_or((None,None), |(d,m)| (Some(d),Some(m)));
    db.execute("INSERT INTO joint_terminal_witnesses VALUES(?1,?2,?3,?4,?5,?6,?7)
        ON CONFLICT(tenant_id,domain_id,binding_id) DO NOTHING",
        params![c.tenant,c.domain,binding,c.principal,observation,dispatch,manifest]).map_err(sql)?;
    reconcile_contexts(db, c, work)
}

pub(crate) fn reconcile_contexts(db: &Connection, c: &Context, work: &str) -> Result<()> {
    if !enabled(db, c)? || !crate::context_s3::cleanup(db, c, work)? { return Ok(()); }
    // Keep a revoked generation while any of its launches or external cuts is unproven.
    // Witnesses that arrive in either order can complete the same retirement.
    db.execute("INSERT INTO joint_context_retirements
            SELECT m.tenant_id,m.domain_id,m.manifest_id,j.binding_id FROM runtime_contexts m
            JOIN joint_terminal_witnesses j USING(tenant_id,domain_id,manifest_id)
            WHERE m.tenant_id=?1 AND m.domain_id=?2 AND m.work_id=?3
            AND coalesce(json_extract(CAST(m.body AS TEXT),'$.contextEpoch'),'0') <>
                CAST(coalesce((SELECT epoch FROM s3_context_epochs WHERE tenant=?1 AND domain=?2 AND work=?3),0) AS TEXT)
            AND NOT EXISTS(SELECT 1 FROM runtime_launches l WHERE l.tenant_id=?1 AND l.domain_id=?2
                AND json_extract(CAST(l.body AS TEXT),'$.manifest')=m.manifest_id AND l.state<>'EXITED')
            AND NOT EXISTS(SELECT 1 FROM s3_service_cuts WHERE tenant=?1 AND domain=?2 AND work=?3 AND confirmed=0)
            AND NOT EXISTS(SELECT 1 FROM joint_unscanned_contexts s WHERE s.tenant_id=m.tenant_id
                AND s.domain_id=m.domain_id AND s.manifest_id=m.manifest_id)
            ORDER BY j.rowid DESC
            ON CONFLICT(tenant_id,domain_id,manifest_id) DO NOTHING",
            params![c.tenant,c.domain,work]).map_err(sql)?;
    Ok(())
}
