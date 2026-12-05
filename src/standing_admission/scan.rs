use super::*;

struct Cursor {
    tick: i64,
    source: i64,
    lane: usize,
}

pub(super) fn range_id(mandate: &str, first: i64) -> String {
    object_id("standing-scan-range", &[mandate, &first.to_string()])
}

pub(super) fn range_for(
    db: &Connection,
    c: &VerifiedContext,
    mandate: &str,
    slot: u64,
) -> Result<Option<(i64, String)>> {
    db.query_row("SELECT first_slot,disposition FROM standing_scan_ranges WHERE tenant_id=?1 AND domain_id=?2
        AND mandate_id=?3 AND first_slot<=?4 AND final_slot>=?4 ORDER BY first_slot DESC LIMIT 1",
        params![c.tenant,c.domain,mandate,slot as i64],|row|Ok((row.get(0)?,row.get(1)?))).optional().map_err(sql)
}

fn first_slot(db: &Connection, c: &VerifiedContext, mandate: &str) -> Result<(i64, i64)> {
    db.query_row(
        "SELECT m.head_revision,min(v.effective_slot) FROM standing_mandates m
        JOIN standing_mandate_versions v USING(tenant_id,domain_id,mandate_id)
        WHERE m.tenant_id=?1 AND m.domain_id=?2 AND m.mandate_id=?3 GROUP BY m.head_revision",
        params![c.tenant, c.domain, mandate],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
    .map_err(sql)?
    .ok_or("NOT_VISIBLE".into())
}

fn load(db: &Connection, c: &VerifiedContext, mandate: &str) -> Result<Option<(String, Cursor)>> {
    db.query_row(
        "SELECT source_stream,next_tick,source_position,next_lane FROM standing_scan_heads
        WHERE tenant_id=?1 AND domain_id=?2 AND mandate_id=?3",
        params![c.tenant, c.domain, mandate],
        |row| {
            Ok((
                row.get(0)?,
                Cursor {
                    tick: row.get(1)?,
                    source: row.get(2)?,
                    lane: row.get::<_, u8>(3)? as usize,
                },
            ))
        },
    )
    .optional()
    .map_err(sql)
}

pub(super) fn head(db: &Connection, c: &VerifiedContext, reg: &Registration) -> Result<Value> {
    let mandate = &reg.mandate;
    let (revision, first) = first_slot(db, c, mandate)?;
    let cursor = load(db, c, mandate)?.map_or(
        Cursor {
            tick: first,
            source: 0,
            lane: 0,
        },
        |(_, cursor)| cursor,
    );
    let (missed, closed): (i64, i64) = db
        .query_row(
            "SELECT
        coalesce(sum(CASE WHEN disposition='MISSED' THEN omitted_count END),0),
        coalesce(sum(CASE WHEN disposition='CLOSED' THEN omitted_count END),0)
        FROM standing_scan_ranges WHERE tenant_id=?1 AND domain_id=?2 AND mandate_id=?3",
            params![c.tenant, c.domain, mandate],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(sql)?;
    let mut projection = json!({"mandateRef":r(c,mandate),"mandateRevision":revision.to_string(),
        "nextTick":utc_from_seconds(cursor.tick as u64),"sourcePosition":cursor.source.to_string(),
        "missedSlots":missed.to_string(),"closedSlots":closed.to_string(),
        "control":control::current(db,c,mandate)?.map(|head|head.projection(c))});
    if reg.single_inflight {
        projection["capacityAvailable"] = json!(capacity_available(db,c,reg)?);
    }
    Ok(projection)
}

fn offer(db: &Connection, c: &VerifiedContext, value: &Value) -> Result<()> {
    if value["revision"].is_string() {
        db.execute("INSERT INTO standing_scan_offers VALUES(?1,?2,?3,?4)
            ON CONFLICT(tenant_id,domain_id,candidate_id) DO UPDATE SET offered_at=excluded.offered_at",
            params![c.tenant,c.domain,id(value,"candidateRef")?,c.now]).map_err(sql)?;
    }
    Ok(())
}

fn slot(db: &Connection, c: &VerifiedContext, a: &Authority<'_>, when: i64) -> Result<Value> {
    let rule = rule(db, c, &a.registration.mandate, when as u64)?;
    let value = record_slot(db, c, a, when as u64, &rule)?;
    offer(db, c, &value)?;
    Ok(value)
}

fn tick(
    db: &Connection,
    c: &VerifiedContext,
    a: &Authority<'_>,
    cursor: &mut Cursor,
    now: i64,
) -> Result<Option<Value>> {
    let width = SLOT_SECONDS as i64;
    let at = cursor.tick;
    if at + TICK_SECONDS as i64 > now {
        return Ok(None);
    }
    if at + WINDOW_SECONDS as i64 <= now {
        let last_expired = (now - WINDOW_SECONDS as i64).div_euclid(width) * width;
        let (last, kind) =
            super::scan_range_boundary(db, c, &a.registration.mandate, at, last_expired)?;
        let materialized: i64 = db
            .query_row(
                "SELECT count(*) FROM standing_candidates WHERE tenant_id=?1
            AND domain_id=?2 AND mandate_id=?3 AND slot_start BETWEEN ?4 AND ?5",
                params![c.tenant, c.domain, a.registration.mandate, at, last],
                |row| row.get(0),
            )
            .map_err(sql)?;
        let omitted = (last - at) / width + 1 - materialized;
        db.execute("INSERT INTO standing_scan_ranges VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,'STANDING_SLOT_REVIEW')",
            params![c.tenant,c.domain,a.registration.mandate,at,last,kind,omitted,c.now,a.registration.owner]).map_err(sql)?;
        cursor.tick = last + width;
        return Ok(Some(
            json!({"scanRangeRef":r(c,&range_id(&a.registration.mandate,at)),
            "disposition":kind,"firstSlot":utc_from_seconds(at as u64),"finalSlot":utc_from_seconds(last as u64),
            "omittedCount":omitted.to_string(),"ownerRef":r(c,&a.registration.owner),"escalation":"STANDING_SLOT_REVIEW"}),
        ));
    }
    let value = slot(db, c, a, at)?;
    cursor.tick += width;
    Ok(Some(value))
}

fn event(
    db: &Connection,
    c: &VerifiedContext,
    a: &Authority<'_>,
    scope_value:&Value,
    source_position:&mut i64,
    now: i64,
    first: i64,
) -> Result<Option<Value>> {
    let reg = a.registration;
    let scoped=Scope::parse(scope_value,c)?;
    if !scoped.registered(a.sources) {
        return Ok(None);
    }
    let stream=id(scope_value,"sourceStreamRef")?;
    let deferred: Option<(String,i64)> = db.query_row("SELECT d.observation_id,d.slot_start FROM standing_scan_deferred d
        JOIN standing_observations o USING(tenant_id,domain_id,observation_id)
        WHERE d.tenant_id=?1 AND d.domain_id=?2 AND d.mandate_id=?3 AND d.slot_start<=?4 AND o.stream_id=?5 AND o.effective_at<=?6
        ORDER BY d.slot_start,d.observation_id LIMIT 1",
        params![c.tenant,c.domain,reg.mandate,now,stream,c.now],|row|Ok((row.get(0)?,row.get(1)?))).optional().map_err(sql)?;
    if let Some((observation, when)) = deferred {
        db.execute("DELETE FROM standing_scan_deferred WHERE tenant_id=?1 AND domain_id=?2 AND mandate_id=?3 AND observation_id=?4",
            params![c.tenant,c.domain,reg.mandate,observation]).map_err(sql)?;
        let rule=rule(db,c,&reg.mandate,when as u64)?;
        return if &rule.policy["scope"]==scope_value {
            slot(db,c,a,when).map(Some)
        } else { Ok(Some(json!({"disposition":"NO_EDGE","observationRef":r(c,&observation)}))) };
    }
    let next: Option<(i64,String,Option<String>,String)> = db.query_row(
        "SELECT n.source_seq,n.observation_id,p.observation_id,n.effective_at
        FROM standing_source_streams s JOIN standing_source_ranges w USING(tenant_id,domain_id,stream_id)
        JOIN standing_observations n USING(tenant_id,domain_id,stream_id)
        LEFT JOIN standing_observation_changes ch ON ch.tenant_id=n.tenant_id AND ch.domain_id=n.domain_id
        AND ch.stream_id=n.stream_id AND ch.observation_id=n.observation_id
        LEFT JOIN standing_observations p ON p.tenant_id=n.tenant_id AND p.domain_id=n.domain_id
        AND p.stream_id=n.stream_id AND p.conflicts_with IS NULL
        AND ((ch.observation_id IS NULL AND p.source_seq=n.source_seq-1) OR p.observation_id=ch.anchor_id)
        WHERE s.tenant_id=?1 AND s.domain_id=?2 AND s.stream_id=?3 AND s.source_id=?4 AND s.resource_id=?5
        AND w.first_seq=1 AND w.last_seq=s.seen_through AND s.dispute_id IS NULL
        AND n.source_seq>?6 AND n.source_seq<=w.last_seq AND n.conflicts_with IS NULL ORDER BY n.source_seq LIMIT 1",
        params![c.tenant,c.domain,stream,id(scope_value,"sourceRef")?,reg.resource,*source_position],
        |row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))).optional().map_err(sql)?;
    let Some((position, observation, previous,date)) = next else {
        return Ok(None);
    };
    let at=utc_seconds(&date)?;
    let when=at-at%SLOT_SECONDS;
    if at as i64>now && when as i64>=first {
        *source_position=position;
        db.execute("INSERT INTO standing_scan_deferred VALUES(?1,?2,?3,?4,?5) ON CONFLICT DO NOTHING",
            params![c.tenant,c.domain,reg.mandate,observation,when as i64]).map_err(sql)?;
        return Ok(Some(json!({"disposition":"DEFERRED","sourcePosition":position.to_string(),"observationRef":r(c,&observation)})));
    }
    let selected=if when as i64>=first { Some(rule(db,c,&reg.mandate,when)?) } else { None };
    let when = if let (Some(previous),Some(selected)) = (previous,selected.filter(|r|&r.policy["scope"]==scope_value)) {
        match scoped.event_slot(db, c, &json!([r(c, &previous), r(c, &observation)]),threshold(&selected.policy)?) {
            Ok(when) => Some(when as i64),
            Err(e) if e == "TRIGGER_NOT_ELIGIBLE" => None,
            Err(e) => return Err(e),
        }
    } else {
        None
    };
    *source_position = position;
    let Some(when) = when.filter(|when| *when >= first) else {
        return Ok(Some(
            json!({"disposition":"NO_EDGE","sourcePosition":position.to_string(),"observationRef":r(c,&observation)}),
        ));
    };
    slot(db, c, a, when).map(Some)
}

fn routed_event(db:&Connection,c:&VerifiedContext,a:&Authority<'_>,cursor:&mut Cursor,now:i64,first:i64) -> Result<Option<Value>> {
    let reg=a.registration;
    let primary=reg.scope(c);
    if reg.alternate_sources.is_empty() {
        return event(db,c,a,&primary,&mut cursor.source,now,first);
    }
    let mut routes=Vec::new();
    for scope in reg.scopes(c) {
        let stream=id(&scope,"sourceStreamRef")?;
        let saved:Option<(i64,i64)>=db.query_row("SELECT source_position,turn FROM standing_scan_event_positions
            WHERE tenant_id=?1 AND domain_id=?2 AND mandate_id=?3 AND stream_id=?4",params![c.tenant,c.domain,reg.mandate,stream],
            |r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?;
        let (position,turn)=saved.unwrap_or((if stream==reg.stream {cursor.source} else {0},0));
        routes.push((turn,position,scope));
    }
    routes.sort_by_key(|row|row.0);
    let mut last=routes.last().map_or(0,|row|row.0);
    for (_,mut position,scope) in routes {
        let item=event(db,c,a,&scope,&mut position,now,first)?;
        let stream=id(&scope,"sourceStreamRef")?;
        last=last.checked_add(1).ok_or("MAINTENANCE_REQUIRED")?;
        db.execute("INSERT INTO standing_scan_event_positions VALUES(?1,?2,?3,?4,?5,?6)
            ON CONFLICT(tenant_id,domain_id,mandate_id,stream_id) DO UPDATE SET source_position=excluded.source_position,turn=excluded.turn",
            params![c.tenant,c.domain,reg.mandate,stream,position,last]).map_err(sql)?;
        if stream==reg.stream { cursor.source=position; }
        if item.is_some() { return Ok(item); }
    }
    Ok(None)
}

fn review(db: &Connection, c: &VerifiedContext, a: &Authority<'_>, capacity: bool) -> Result<Option<Value>> {
    let due: Option<i64> = db.query_row("SELECT q.slot_start FROM standing_candidates q LEFT JOIN standing_scan_offers s
        USING(tenant_id,domain_id,candidate_id) WHERE q.tenant_id=?1 AND q.domain_id=?2 AND q.mandate_id=?3
        AND q.state IN('PENDING','WAITING') AND (
            ((s.offered_at IS NULL OR s.offered_at<?4) AND (q.not_after<=?4 OR q.next_review_at IS NULL OR q.next_review_at<=?4))
            OR (?5 AND q.state='WAITING' AND json_extract(CAST(q.body AS TEXT),'$.reasonCode')='CAPACITY_UNAVAILABLE'))
        ORDER BY q.not_after,q.slot_start LIMIT 1",params![c.tenant,c.domain,a.registration.mandate,c.now,capacity],
        |row|row.get(0)).optional().map_err(sql)?;
    due.map(|when| slot(db, c, a, when)).transpose()
}

pub(super) fn execute(
    db: &Connection,
    c: &VerifiedContext,
    cmd: &Value,
    a: &Authority<'_>,
) -> Result<Value> {
    let reg = a.registration;
    let (revision_number, first) = first_slot(db, c, &reg.mandate)?;
    revision(cmd, "mandate", &reg.mandate, revision_number)?;
    let limit = qty(&cmd["payload"], "limit")?;
    if !(1..=16).contains(&limit) {
        return Err("INVALID_CONTRACT:scan limit".into());
    }
    let mut cursor = match load(db, c, &reg.mandate)? {
        Some((stream, cursor)) if stream == reg.stream => cursor,
        Some(_) => return Err("STANDING_SCAN_SOURCE_CHANGED".into()),
        None => Cursor {
            tick: first,
            source: 0,
            lane: 0,
        },
    };
    let now = utc_seconds(&c.now)? as i64;
    let capacity = reg.single_inflight && capacity_available(db, c, reg)?;
    let mut entries = Vec::new();
    let mut idle = 0;
    while entries.len() < (limit as usize) && idle < 3 {
        let item = match cursor.lane {
            0 => tick(db, c, a, &mut cursor, now)?,
            1 => routed_event(db, c, a, &mut cursor, now, first)?,
            _ => review(db, c, a, capacity)?,
        };
        cursor.lane = (cursor.lane + 1) % 3;
        if let Some(item) = item {
            entries.push(item);
            idle = 0;
        } else {
            idle += 1;
        }
    }
    db.execute(
        "INSERT INTO standing_scan_heads VALUES(?1,?2,?3,?4,?5,?6,?7)
        ON CONFLICT(tenant_id,domain_id,mandate_id) DO UPDATE SET next_tick=excluded.next_tick,
        source_position=excluded.source_position,next_lane=excluded.next_lane",
        params![
            c.tenant,
            c.domain,
            reg.mandate,
            cursor.tick,
            reg.stream,
            cursor.source,
            cursor.lane as i64
        ],
    )
    .map_err(sql)?;
    Ok(json!({"head":head(db,c,reg)?,"entries":entries}))
}
