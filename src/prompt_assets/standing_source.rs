//! Join a source-authorized asset material to the exact standing observation it represents.
use super::*;

pub(super) fn current(
    db: &Connection,
    c: &Context,
    issuer: &str,
    observation: &Value,
    descriptor: &Value,
    until: &str,
) -> Result<()> {
    let observation_id = text(observation, "objectId")?;
    if *observation != r(c, observation_id) {
        return Err("DENIED".into());
    }
    let observed: Option<(i64, String)> = db.query_row(
        "SELECT o.on_hand,o.content_digest FROM standing_live_observations o
        JOIN standing_source_streams s USING(tenant_id,domain_id,stream_id)
        WHERE o.tenant_id=?1 AND o.domain_id=?2 AND o.observation_id=?3
        AND s.source_id=?4 AND s.dispute_id IS NULL AND o.kind<>'WITHDRAWAL'
        AND o.effective_at<=?5 AND o.expires_at>?5 AND o.expires_at>=?6",
        params![c.tenant,c.domain,observation_id,issuer,c.now,until],
        |row| Ok((row.get(0)?,row.get(1)?)),
    ).optional().map_err(sql)?;
    let (on_hand, raw_digest) = observed.ok_or("DEPENDENCY_STALE")?;
    let fact = canonical(&json!({"onHand":on_hand.to_string()}))?;
    if hash_bytes(&fact) != raw_digest
        || descriptor["digest"]["hex"] != crate::protocol::artifact_content_digest(&fact)
        || descriptor["sizeBytes"] != fact.len().to_string()
    {
        return Err("DEPENDENCY_STALE".into());
    }
    Ok(())
}

// The caller has just verified the original source and material in this transaction.
pub(super) fn link(db: &Connection, c: &Context, work: &str, material: &str, observation: &Value) -> Result<()> {
    let observation = text(observation, "objectId")?;
    let existing: Option<String> = db.query_row(
        "SELECT observation_id FROM prompt_standing_materials
        WHERE tenant_id=?1 AND domain_id=?2 AND origin_work_id=?3 AND material_id=?4",
        params![c.tenant,c.domain,work,material], |row| row.get(0),
    ).optional().map_err(sql)?;
    if let Some(existing) = existing {
        return if existing == observation { Ok(()) } else { Err("DEPENDENCY_STALE".into()) };
    }
    db.execute(
        "INSERT INTO prompt_standing_materials
        SELECT tenant_id,domain_id,stream_id,observation_id,?4,?5 FROM standing_observations
        WHERE tenant_id=?1 AND domain_id=?2 AND observation_id=?3",
        params![c.tenant,c.domain,observation,work,material],
    ).map_err(sql)?;
    Ok(())
}

pub(crate) fn invalidate(
    db: &Connection,
    c: &Context,
    stream: &str,
    prior: Option<&str>,
    sequence: i64,
) -> Result<()> {
    let mut query = db.prepare(
        "SELECT DISTINCT a.origin_work_id,a.material_id FROM prompt_standing_materials a
        LEFT JOIN s3_context_revocations x ON x.tenant=a.tenant_id AND x.domain=a.domain_id
        AND x.work=a.origin_work_id AND x.artifact=a.material_id
        WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.stream_id=?3
        AND (?4 IS NULL OR a.observation_id=?4) AND x.artifact IS NULL
        ORDER BY a.origin_work_id,a.material_id",
    ).map_err(sql)?;
    let aliases = query.query_map(params![c.tenant,c.domain,stream,prior], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    }).map_err(sql)?.collect::<rusqlite::Result<Vec<_>>>().map_err(sql)?;
    if aliases.is_empty() {
        return Ok(());
    }
    let mut by_work = std::collections::BTreeMap::<String, Vec<String>>::new();
    for (work, material) in aliases {
        by_work.entry(work).or_default().push(material);
    }
    for (work, materials) in &by_work {
        context_s3::revoke_materials(db, c, work, materials)?;
    }
    let origins: Vec<_> = by_work.into_keys().collect();
    super::freeze_sources(db, c, &origins, sequence, true)
}
