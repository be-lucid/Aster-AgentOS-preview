use super::*;
use crate::{parse_strict, standing_admission::Authority};

pub(super) fn original(
    db: &Connection,
    c: &VerifiedContext,
    stream: &str,
    obs: &str,
) -> Result<Option<Value>> {
    let bytes: Option<Vec<u8>> = db
        .query_row(
            "SELECT body FROM standing_observation_change_receipts
        WHERE tenant_id=?1 AND domain_id=?2 AND stream_id=?3 AND observation_id=?4",
            params![c.tenant, c.domain, stream, obs],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?;
    bytes.as_deref().map(parse_strict).transpose()
}

pub(super) fn save_receipt(
    db: &Connection,
    c: &VerifiedContext,
    stream: &str,
    obs: &str,
    value: &Value,
) -> Result<()> {
    db.execute(
        "INSERT INTO standing_observation_change_receipts VALUES(?1,?2,?3,?4,?5)",
        params![c.tenant, c.domain, stream, obs, canonical(value)?],
    )
    .map_err(sql)?;
    Ok(())
}

pub(super) fn adopt(
    db: &Connection,
    c: &VerifiedContext,
    scope: Scope<'_>,
    p: &Value,
    amount: i64,
    seq: i64,
    authority: Option<&Authority<'_>>,
) -> Result<Value> {
    let lineage = id(p, "lineageRef")?;
    let before = id(p, "supersedesRef")?;
    let kind = text(p, "kind")?;
    let ordinal = qty(p, "sourceSeq")?;
    let version = qty(p, "sourceVersion")?;
    let event = text(p, "eventId")?;
    let digest = text(p, "contentDigest")?;
    let effective = text(p, "effectiveAt")?;
    let expires = text(p, "expiresAt")?;
    let signature = hash_bytes(&canonical(p)?);
    let after = object_id("standing-observation", &[scope.stream, lineage, &signature]);
    if let Some(saved) = original(db, c, scope.stream, &after)? {
        return Ok(saved);
    }
    let state = stream_state(db, c, scope)?.ok_or("NOT_VISIBLE")?;
    let row:Option<(String,String,String,i64,i64,Option<String>)>=db.query_row(
        "SELECT n.lineage_id,n.event_id,n.effective_at,n.source_seq,n.source_version,n.anchor_id
         FROM standing_live_observations n WHERE tenant_id=?1 AND domain_id=?2 AND stream_id=?3 AND observation_id=?4",
        params![c.tenant,c.domain,scope.stream,before],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?)))
        .optional().map_err(sql)?;
    let Some((expected, event_id, old_at, old_position, old_version, mut anchor)) = row else {
        let fork:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM standing_observations o
            LEFT JOIN standing_observation_changes lineage ON lineage.tenant_id=o.tenant_id AND lineage.domain_id=o.domain_id
                AND lineage.stream_id=o.stream_id AND lineage.observation_id=o.observation_id
            JOIN standing_observation_changes child ON child.tenant_id=o.tenant_id AND child.domain_id=o.domain_id
                AND child.stream_id=o.stream_id AND child.predecessor_id=o.observation_id
            WHERE o.tenant_id=?1 AND o.domain_id=?2 AND o.stream_id=?3 AND o.observation_id=?4
                AND coalesce(lineage.lineage_id,o.observation_id)=?5 AND o.event_id=?6
                AND o.source_seq<?7 AND o.source_version<?8)",
            params![c.tenant,c.domain,scope.stream,before,lineage,event,ordinal,version],|row|row.get(0)).map_err(sql)?;
        if fork {
            db.execute("INSERT INTO standing_observations VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
                params![c.tenant,c.domain,scope.stream,after,ordinal,event,version,effective,expires,digest,amount,c.now,seq,
                    id(p,"witnessRef")?,before]).map_err(sql)?;
            db.execute("UPDATE standing_source_streams SET seen_through=max(seen_through,?4),dispute_id=coalesce(dispute_id,?5)
                WHERE tenant_id=?1 AND domain_id=?2 AND stream_id=?3",
                params![c.tenant,c.domain,scope.stream,ordinal,after]).map_err(sql)?;
            let mut result = receipt(c, &after, seq, true);
            result["controlRefs"] = invalidate(db, c, scope, &after, before, true, seq)?;
            save_receipt(db, c, scope.stream, &after, &result)?;
            return Ok(result);
        }
        return Err("DEPENDENCY_STALE".into());
    };
    if expected != lineage || event_id != event || ordinal <= state.seen || version <= old_version {
        return Err("VERSION_CONFLICT".into());
    }
    let newest: i64 = db
        .query_row(
            "SELECT max(source_version) FROM standing_observations
        WHERE tenant_id=?1 AND domain_id=?2 AND stream_id=?3",
            params![c.tenant, c.domain, scope.stream],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if version <= newest {
        return Err("VERSION_CONFLICT".into());
    }
    if before == lineage && old_position > 1 {
        anchor=db.query_row("SELECT observation_id FROM standing_live_observations
            WHERE tenant_id=?1 AND domain_id=?2 AND stream_id=?3 AND source_seq=?4 AND kind<>'WITHDRAWAL'",
            params![c.tenant,c.domain,scope.stream,old_position-1],|row|row.get(0)).optional().map_err(sql)?;
    }
    let resolves = if p.get("resolvesDisputeRef").is_some() {
        let contested = state.dispute.as_deref().ok_or("DEPENDENCY_STALE")?;
        if id(p, "resolvesDisputeRef")? != object_id("standing-dispute", &[contested]) {
            return Err("DEPENDENCY_STALE".into());
        }
        let position:Option<i64>=db.query_row("SELECT d.source_seq FROM standing_observations d
            JOIN standing_observations prior ON prior.tenant_id=d.tenant_id AND prior.domain_id=d.domain_id
                AND prior.stream_id=d.stream_id AND prior.observation_id=d.conflicts_with
            LEFT JOIN standing_observation_changes ch ON ch.tenant_id=prior.tenant_id AND ch.domain_id=prior.domain_id
                AND ch.stream_id=prior.stream_id AND ch.observation_id=prior.observation_id
            WHERE d.tenant_id=?1 AND d.domain_id=?2 AND d.stream_id=?3 AND d.observation_id=?4
                AND coalesce(ch.lineage_id,prior.observation_id)=?5",
            params![c.tenant,c.domain,scope.stream,contested,lineage],|row|row.get(0)).optional().map_err(sql)?;
        Some((contested, position.ok_or("DEPENDENCY_STALE")?))
    } else {
        None
    };
    db.execute("INSERT INTO standing_observations VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,NULL)",
        params![c.tenant,c.domain,scope.stream,after,ordinal,event,version,effective,expires,digest,amount,c.now,seq,
            id(p,"witnessRef")?]).map_err(sql)?;
    db.execute(
        "INSERT INTO standing_observation_changes VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![
            c.tenant,
            c.domain,
            scope.stream,
            after,
            lineage,
            before,
            anchor,
            kind
        ],
    )
    .map_err(sql)?;
    if let Some((contested, position)) = resolves {
        db.execute(
            "INSERT INTO standing_dispute_resolutions VALUES(?1,?2,?3,?4,?5)",
            params![c.tenant, c.domain, scope.stream, contested, after],
        )
        .map_err(sql)?;
        record_position(db, c, scope.stream, position)?;
    }
    record_position(db, c, scope.stream, ordinal)?;
    db.execute("INSERT OR IGNORE INTO standing_consumed_lineages
      SELECT b.tenant_id,b.domain_id,q.mandate_id,?3,b.candidate_id
      FROM standing_admissions b JOIN standing_candidates q USING(tenant_id,domain_id,candidate_id)
      WHERE b.tenant_id=?1 AND b.domain_id=?2
        AND json_extract(CAST(b.body AS TEXT),'$.selectedBranch')='EVENT'
        AND json_extract(CAST(b.body AS TEXT),'$.triggerBasis.facts[1].observationRef.objectId')=?3",
        params![c.tenant,c.domain,lineage]).map_err(sql)?;
    db.execute("UPDATE standing_source_streams AS s SET seen_through=?4,dispute_id=(
        SELECT o.observation_id FROM standing_observations o LEFT JOIN standing_dispute_resolutions x
          ON x.tenant_id=o.tenant_id AND x.domain_id=o.domain_id AND x.stream_id=o.stream_id AND x.dispute_id=o.observation_id
        WHERE o.tenant_id=s.tenant_id AND o.domain_id=s.domain_id AND o.stream_id=s.stream_id
          AND o.conflicts_with IS NOT NULL AND x.resolution_id IS NULL ORDER BY o.adoption_seq LIMIT 1)
        WHERE s.tenant_id=?1 AND s.domain_id=?2 AND s.stream_id=?3",params![c.tenant,c.domain,scope.stream,ordinal]).map_err(sql)?;
    let controls = invalidate(db, c, scope, &after, before, false, seq)?;
    let slot = |timestamp: &str| utc_seconds(timestamp).map(|when| when - when % SLOT_SECONDS);
    let old_slot = slot(&old_at)?;
    if let Some(authority) = authority {
        let new_slot = if kind == "CORRECTION" {
            Some(slot(effective)?)
        } else {
            None
        };
        crate::standing_admission::revise_observed_slots(
            db, c, authority, &after, scope.stream, old_slot, new_slot,
        )?;
    }
    let response = json!({"observationRef":r(c,&after),"adoptionSeq":seq.to_string(),
        "disposition":if kind=="CORRECTION" {"CORRECTED"} else {"WITHDRAWN"},
        "lineageRef":r(c,lineage),"supersedesRef":r(c,before),"controlRefs":controls});
    save_receipt(db, c, scope.stream, &after, &response)?;
    Ok(response)
}

pub(super) fn invalidate(
    db: &Connection,
    c: &VerifiedContext,
    scope: Scope<'_>,
    change: &str,
    prior: &str,
    disputed: bool,
    seq: i64,
) -> Result<Value> {
    let reason = if disputed {
        "SOURCE_DISPUTED"
    } else {
        "STANDING_OBSERVATION_SUPERSEDED"
    };
    db.execute("INSERT OR IGNORE INTO standing_admission_facts
        SELECT a.tenant_id,a.domain_id,a.candidate_id,?3 FROM standing_admissions a
        JOIN json_each(CAST(a.body AS TEXT),'$.triggerBasis.facts') f
        WHERE a.tenant_id=?1 AND a.domain_id=?2 AND json_extract(f.value,'$.observationRef.objectId')=?3",
        params![c.tenant,c.domain,prior]).map_err(sql)?;
    db.execute("INSERT OR IGNORE INTO standing_basis_reviews
        SELECT a.tenant_id,a.domain_id,a.work_id,?4,f.observation_id,o.owner,?5,?6
        FROM standing_admission_facts f JOIN standing_admissions a USING(tenant_id,domain_id,candidate_id)
        JOIN obligations o ON o.tenant_id=a.tenant_id AND o.domain_id=a.domain_id AND o.work_id=a.work_id
        WHERE f.tenant_id=?1 AND f.domain_id=?2 AND f.observation_id=?3 AND o.obligation_id='owner:'||a.work_id",
        params![c.tenant,c.domain,prior,change,reason,c.now]).map_err(sql)?;
    let filter = if disputed { None } else { Some(prior) };
    crate::prompt_assets::standing_source::invalidate(db, c, scope.stream, filter, seq)?;
    let mut query=db.prepare("SELECT DISTINCT i.work_id FROM standing_risk_inventory i
        JOIN work_items w USING(tenant_id,domain_id,work_id)
        WHERE i.tenant_id=?1 AND i.domain_id=?2 AND i.stream_id=?3 AND (?4 IS NULL OR i.observation_id=?4)
        AND (w.commitment<>'CLOSED' OR EXISTS(SELECT 1 FROM purchase_s2_work p JOIN work_items downstream
          ON downstream.tenant_id=p.tenant AND downstream.domain_id=p.domain AND downstream.work_id=p.work
          WHERE p.tenant=i.tenant_id AND p.domain=i.domain_id AND p.upstream=i.work_id AND downstream.commitment<>'CLOSED'))
        ORDER BY i.work_id").map_err(sql)?;
    let works = query
        .query_map(params![c.tenant, c.domain, scope.stream, filter], |row| {
            row.get::<_, String>(0)
        })
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)?;
    let mut controls = BTreeSet::new();
    for work in works {
        if crate::risk_s1::invalidate_inventory(db, c, &work, scope.stream, filter, change, seq)? {
            controls.extend(crate::purchase_s2::dependency_cuts(db, c, &work)?);
        }
    }
    Ok(json!(
        controls.iter().map(|cut| r(c, cut)).collect::<Vec<_>>()
    ))
}

pub(crate) fn corrects_inventory_basis(db:&Connection,c:&VerifiedContext,work:&str,event:&str,previous:&str) -> Result<bool> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM standing_risk_inventory current
        JOIN standing_observation_changes change USING(tenant_id,domain_id,stream_id,observation_id)
        JOIN standing_risk_inventory prior USING(tenant_id,domain_id,work_id,stream_id)
        LEFT JOIN standing_observation_changes earlier ON earlier.tenant_id=prior.tenant_id
          AND earlier.domain_id=prior.domain_id AND earlier.stream_id=prior.stream_id AND earlier.observation_id=prior.observation_id
        WHERE current.tenant_id=?1 AND current.domain_id=?2 AND current.work_id=?3 AND current.event_id=?4 AND prior.event_id=?5
          AND change.kind='CORRECTION' AND change.lineage_id=coalesce(earlier.lineage_id,prior.observation_id))",
        params![c.tenant,c.domain,work,event,previous],|row|row.get(0)).map_err(sql)
}

pub(crate) fn bind_inventory(
    db: &Connection,
    c: &VerifiedContext,
    work: &str,
    event: &str,
    version: i64,
    amount: i64,
) -> Result<Option<u64>> {
    let scope = crate::standing_admission::work_scope(db, c, work)?;
    // R's inventory role consumes facts already adopted from the source locked to this Work.
    let (resource, stream, source) = scope.as_ref().map_or(
        (crate::standing_admission::REFERENCE_RESOURCE, None, c.principal.as_str()),
        |scope| (scope.resource.as_str(), Some(scope.stream.as_str()), scope.source.as_str()),
    );
    if scope.is_some() && !c.active_principals.contains(source) {
        return Err("DEPENDENCY_STALE".into());
    }
    let row:Option<(String,String,String)>=db.query_row("SELECT o.stream_id,o.observation_id,o.expires_at
        FROM standing_live_observations o JOIN standing_source_streams s USING(tenant_id,domain_id,stream_id)
        JOIN standing_source_ranges h USING(tenant_id,domain_id,stream_id)
        WHERE o.tenant_id=?1 AND o.domain_id=?2 AND s.source_id=?3 AND s.resource_id=?8
          AND (?9 IS NULL OR o.stream_id=?9)
          AND (o.observation_id=?4 OR o.event_id=?4) AND o.source_version=?5 AND o.on_hand=?6
          AND h.first_seq=1 AND h.last_seq=s.seen_through AND s.dispute_id IS NULL
          AND o.kind<>'WITHDRAWAL' AND o.effective_at<=?7 AND o.expires_at>?7
          AND NOT EXISTS(SELECT 1 FROM standing_live_observations newer
            WHERE newer.tenant_id=o.tenant_id AND newer.domain_id=o.domain_id AND newer.stream_id=o.stream_id
              AND newer.source_version>o.source_version)
        ORDER BY o.source_seq LIMIT 1",params![c.tenant,c.domain,source,event,version,amount,c.now,resource,stream],
        |row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))).optional().map_err(sql)?;
    let Some((stream, obs, until)) = row else {
        let required = scope.is_some() || db.query_row("SELECT EXISTS(SELECT 1 FROM standing_observations o
            JOIN standing_source_streams s USING(tenant_id,domain_id,stream_id)
            WHERE o.tenant_id=?1 AND o.domain_id=?2 AND s.source_id=?3
            AND s.resource_id=?4 AND (o.event_id=?5 OR o.observation_id=?5))",
            params![c.tenant,c.domain,c.principal,resource,event],|row|row.get(0)).map_err(sql)?;
        return if required {
            Err("DEPENDENCY_STALE".into())
        } else {
            Ok(None)
        };
    };
    db.execute(
        "INSERT INTO standing_risk_inventory VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT DO NOTHING",
        params![c.tenant, c.domain, work, event, stream, obs],
    )
    .map_err(sql)?;
    Ok(Some(utc_seconds(&until)?))
}
