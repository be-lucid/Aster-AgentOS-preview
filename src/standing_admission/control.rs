use super::*;

pub(super) struct Control {
    revision: i64,
    closure: String,
    sequence: Option<i64>,
    through: Option<i64>,
    original_through: Option<i64>,
    resume: Option<i64>,
    reason: String,
}

pub(super) fn current(
    db: &Connection,
    c: &VerifiedContext,
    mandate: &str,
) -> Result<Option<Control>> {
    db.query_row("SELECT h.stop_revision,x.closure_id,x.authority_sequence,h.closed_through,x.closed_through,h.resume_at,x.reason
        FROM standing_control_heads h JOIN standing_closures x USING(tenant_id,domain_id,mandate_id,stop_revision)
        WHERE h.tenant_id=?1 AND h.domain_id=?2 AND h.mandate_id=?3",params![c.tenant,c.domain,mandate],
        |row|Ok(Control{revision:row.get(0)?,closure:row.get(1)?,sequence:row.get(2)?,through:row.get(3)?,
            original_through:row.get(4)?,resume:row.get(5)?,reason:row.get(6)?})).optional().map_err(sql)
}

fn utc(value: Option<i64>) -> Option<String> {
    value.map(|slot| utc_from_seconds(slot as u64))
}

impl Control {
    pub(super) fn stopped(&self) -> bool {
        self.resume.is_none()
    }
    pub(super) fn closes(&self, slot: i64) -> bool {
        self.stopped() || self.through.is_some_and(|through| slot <= through)
    }
    pub(super) fn reason(&self) -> &str {
        &self.reason
    }
    pub(super) fn through(&self) -> Option<i64> {
        self.through
    }
    pub(super) fn projection(&self, c: &VerifiedContext) -> Value {
        json!({"stopRevision":self.revision.to_string(),"closureRef":r(c,&self.closure),"reasonCode":self.reason,
               "closedThroughSlot":utc(self.through),"resumeFromSlot":utc(self.resume),
               "originalClosedThroughSlot":utc(self.original_through)})
    }
}

fn latch(
    db: &Connection,
    c: &VerifiedContext,
    mandate: &str,
    cause: &str,
    sequence: Option<i64>,
    scoped: bool,
) -> Result<Control> {
    let previous = current(db, c, mandate)?;
    if let Some(old) = &previous
        && old.stopped()
        && (sequence.is_none() || old.sequence.is_some_and(|seq| Some(seq) >= sequence))
    {
        return Ok(previous.unwrap());
    }
    let revision = previous
        .as_ref()
        .map_or(0, |row| row.revision)
        .checked_add(1)
        .ok_or("MAINTENANCE_REQUIRED")?;
    let closure = object_id("standing-closure", &[mandate, &revision.to_string()]);
    let through = if crate::authority::allowed_clock(db, c)? {
        let now = utc_seconds(&c.now)? as i64;
        let slot = now - now % (SLOT_SECONDS as i64);
        Some(
            previous
                .as_ref()
                .and_then(|row| row.through)
                .map_or(slot, |old| old.max(slot)),
        )
    } else {
        None
    };
    let reason = if sequence.is_some() || scoped {
        "AUTHORITY_REVOKED"
    } else {
        "SLOT_CLOSED"
    };
    db.execute(
        "INSERT INTO standing_closures VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![
            c.tenant, c.domain, mandate, revision, closure, sequence, reason, cause, c.now, through
        ],
    )
    .map_err(sql)?;
    db.execute("INSERT INTO standing_control_heads VALUES(?1,?2,?3,?4,?5,NULL)
        ON CONFLICT(tenant_id,domain_id,mandate_id) DO UPDATE SET stop_revision=excluded.stop_revision,
        closed_through=excluded.closed_through,resume_at=NULL",params![c.tenant,c.domain,mandate,revision,
            through.or(previous.and_then(|row|row.through))]).map_err(sql)?;
    current(db, c, mandate)?.ok_or("STORAGE_ERROR:missing standing control".into())
}

pub(super) fn stop(
    db: &Connection,
    c: &VerifiedContext,
    cmd: &Value,
    a: &Authority<'_>,
) -> Result<Value> {
    let reg = a.registration;
    let payload = &cmd["payload"];
    if !reg.scopes(c).contains(&payload["scope"]) {
        return Err("NOT_VISIBLE".into());
    }
    let version: i64 = db
        .query_row(
            "SELECT head_revision FROM standing_mandates WHERE tenant_id=?1
        AND domain_id=?2 AND mandate_id=?3",
            params![c.tenant, c.domain, reg.mandate],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?
        .ok_or("NOT_VISIBLE")?;
    revision(cmd, "mandate", &reg.mandate, version)?;
    let control = latch(db, c, &reg.mandate, id(payload, "causeRef")?, None,false)?;
    let mut body = control.projection(c);
    body["closedThroughSlot"] = json!(utc(control.original_through));
    body["mandateRef"] = r(c, &reg.mandate);
    body["revision"] = json!(version.to_string());
    body["controlRefs"] = json!([r(c, &control.closure)]);
    Ok(body)
}

pub(super) fn resume(
    db: &Connection,
    c: &VerifiedContext,
    mandate: &str,
    p: &Value,
    start: u64,
) -> Result<Option<Value>> {
    let control = current(db, c, mandate)?;
    if p.get("resumeFromSlot").is_none() {
        if control.is_some_and(|head| head.stopped()) {
            return Err("CONFLICT_HELD".into());
        }
        return Ok(None);
    }
    let control = control.filter(Control::stopped).ok_or("CONFLICT_HELD")?;
    if id(p, "closureRef")? != control.closure || p["resumeFromSlot"] != p["effectiveFromSlot"] {
        return Err("VERSION_CONFLICT".into());
    }
    let slot = start as i64;
    let through = slot - SLOT_SECONDS as i64;
    if control.through.is_some_and(|old| old > through) {
        return Err("CONFLICT_HELD".into());
    }
    let current_allow = authority_head(db, c)?.map(|row| row.0);
    if control
        .sequence
        .is_some_and(|seq| current_allow.is_none_or(|allow| allow <= seq))
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    db.execute(
        "UPDATE standing_control_heads SET closed_through=?4,resume_at=?5 WHERE tenant_id=?1
        AND domain_id=?2 AND mandate_id=?3",
        params![c.tenant, c.domain, mandate, through, slot],
    )
    .map_err(sql)?;
    if let Some(allow) = current_allow {
        db.execute(
            "UPDATE standing_mandates SET authority_floor=?4 WHERE tenant_id=?1 AND domain_id=?2
            AND mandate_id=?3",
            params![c.tenant, c.domain, mandate, allow],
        )
        .map_err(sql)?;
    }
    Ok(Some(
        json!({"closureRef":r(c,&control.closure),"closedThroughSlot":utc(Some(through)),
        "resumeFromSlot":utc(Some(slot)),"stopRevision":control.revision.to_string()}),
    ))
}

pub(super) fn revoke(
    db: &Connection,
    c: &VerifiedContext,
    reference: &str,
    sequence: i64,
) -> Result<()> {
    let mut query = db
        .prepare(
            "SELECT mandate_id FROM standing_mandates WHERE tenant_id=?1 AND domain_id=?2
        AND authority_floor<?3",
        )
        .map_err(sql)?;
    let mandates = query
        .query_map(params![c.tenant, c.domain, sequence], |row| {
            row.get::<_, String>(0)
        })
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)?;
    for mandate in mandates {
        latch(db, c, &mandate, reference, Some(sequence),false)?;
    }
    Ok(())
}

pub(super) fn revoke_scope(db:&Connection,c:&VerifiedContext,mandate:&str,reference:&str) -> Result<Option<Value>> {
    let exists:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM standing_mandates WHERE tenant_id=?1 AND domain_id=?2 AND mandate_id=?3)",
        params![c.tenant,c.domain,mandate],|r|r.get(0)).map_err(sql)?;
    if !exists { return Ok(None); }
    Ok(Some(latch(db,c,mandate,reference,None,true)?.projection(c)))
}
