//! The enhanced H08/H09 envelope pins the original ledger without creating a second writer.
use crate::{VerifiedContext, canonical, parse_strict, protocol, work::*};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, String>;

fn ledger(db: &Connection, c: &VerifiedContext, w: &str, watermark: i64) -> Result<Value> {
    let mut result = json!({"ledgerWatermark":watermark.to_string()});
    for (key, query) in [
        (
            "actionRefs",
            "SELECT action_id FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 ORDER BY action_id",
        ),
        (
            "attemptRefs",
            "SELECT t.attempt_id FROM attempts t JOIN actions a USING(tenant_id,domain_id,action_id) WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.work_id=?3 ORDER BY t.attempt_id",
        ),
        (
            "claimRefs",
            "SELECT DISTINCT f.business_key FROM effect_claims f JOIN actions a USING(tenant_id,domain_id,action_id) WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.work_id=?3 ORDER BY f.business_key",
        ),
        (
            "reservationRefs",
            "SELECT r.reservation_id FROM reservations r JOIN allocations a USING(tenant_id,domain_id,allocation_id) WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.work_id=?3 ORDER BY r.reservation_id",
        ),
        (
            "obligationRefs",
            "SELECT obligation_id FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 ORDER BY obligation_id",
        ),
    ] {
        let mut statement = db.prepare(query).map_err(sql)?;
        let refs = statement
            .query_map(params![c.tenant, c.domain, w], |row| {
                row.get::<_, String>(0)
            })
            .map_err(sql)?
            .map(|row| row.map(|name| r(c, &name)))
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(sql)?;
        result[key] = json!(refs);
    }
    let mut statement = db.prepare(
        "SELECT q.logical_client_id,q.request_id FROM command_results q
         JOIN command_inbox i USING(tenant_id,domain_id,logical_client_id,request_id)
         WHERE q.tenant_id=?1 AND q.domain_id=?2 AND q.commit_seq<=?4 AND q.status='COMMITTED'
           AND (json_extract(CAST(i.canonical_body AS TEXT),'$.targetRef.objectId')=?3
             OR json_extract(CAST(i.canonical_body AS TEXT),'$.payload.workRef.objectId')=?3
             OR json_extract(CAST(i.canonical_body AS TEXT),'$.payload.workId')=?3
             OR EXISTS (SELECT 1 FROM actions a WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.work_id=?3
                 AND a.action_id IN (json_extract(CAST(q.result_body AS TEXT),'$.result.actionRef.objectId'),
                                     json_extract(CAST(i.canonical_body AS TEXT),'$.payload.actionRef.objectId')))
             OR EXISTS (SELECT 1 FROM attempts t JOIN actions a USING(tenant_id,domain_id,action_id)
                 WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.work_id=?3
                 AND t.attempt_id=json_extract(CAST(q.result_body AS TEXT),'$.result.attemptRef.objectId')))
         ORDER BY q.logical_client_id,q.request_id",
    ).map_err(sql)?;
    let mut refs = statement
        .query_map(params![c.tenant, c.domain, w, watermark], |row| {
            let client: String = row.get(0)?;
            let request: String = row.get(1)?;
            Ok(r(
                c,
                &protocol::object_id("command-result", &[&client, &request]),
            ))
        })
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)?;
    refs.sort_by(|a, b| a["objectId"].as_str().cmp(&b["objectId"].as_str()));
    result["originalCommandRefs"] = json!(refs);
    if result
        .as_object()
        .unwrap()
        .values()
        .any(|v| v.as_array().is_some_and(|refs| refs.len() > 128))
    {
        return Err("CAPACITY_UNAVAILABLE".into());
    }
    Ok(result)
}

fn watermark(db: &Connection, c: &VerifiedContext) -> Result<i64> {
    db.query_row(
        "SELECT commit_seq FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
        params![c.tenant, c.domain],
        |row| row.get(0),
    )
    .map_err(sql)
}

pub(crate) fn prepare_basis(
    db: &Connection,
    c: &VerifiedContext,
    w: &str,
    old: &str,
) -> Result<Value> {
    crate::authority::write_work(db, c, w, "run.continue.prepare")?;
    let basis = crate::continuation::basis(db, c, w, old)?;
    let context = crate::context_s3::epoch(db, c, w)?;
    Ok(json!({"basis":ledger(db,c,w,watermark(db,c)?)?,
        "control":{"ref":r(c,w),"revision":basis["workRevision"]},
        "context":{"ref":r(c,w),"revision":context.to_string()}}))
}

pub(crate) fn enhanced(db: &Connection, c: &VerifiedContext, name: &str) -> Result<bool> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM reference_continuation_bases WHERE tenant_id=?1 AND domain_id=?2 AND continuation_id=?3)",
        params![c.tenant,c.domain,name],|row| row.get(0)).map_err(sql)
}

pub(crate) fn enhanced_target(db: &Connection, c: &VerifiedContext, binding: &str) -> Result<bool> {
    if !crate::hetero::installed(db)? {
        return Ok(false);
    }
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM continuation_targets t JOIN reference_continuation_bases b
         ON b.tenant_id=t.tenant_id AND b.domain_id=t.domain_id AND b.continuation_id=t.link_id
         WHERE t.tenant_id=?1 AND t.domain_id=?2 AND t.new_binding_id=?3)",
        params![c.tenant, c.domain, binding],
        |row| row.get(0),
    )
    .map_err(sql)
}

pub(crate) fn qualification(db: &Connection, c: &VerifiedContext, m: &Value) -> Result<Value> {
    let (q, version): (String, i64) = db
        .query_row(
            "SELECT qualification_id,revision FROM engine_qualification_heads
         WHERE tenant_id=?1 AND domain_id=?2 AND deployment_id=?3 AND scope_id=?4 AND withdrawn=0",
            params![
                c.tenant,
                c.domain,
                id(m, "targetDeploymentRef")?,
                id(m, "targetScope")?
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sql)?
        .ok_or("QUALIFICATION_REQUIRED")?;
    Ok(json!({"ref":r(c,&q),"revision":version.to_string()}))
}

fn recovery_witnesses(db: &Connection, c: &VerifiedContext, old: &str) -> Result<Vec<Value>> {
    let service: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM engine_binding_profiles
         WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3 AND mode='CONNECTED_SERVICE')",
            params![c.tenant, c.domain, old],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if service {
        return Ok(service_cleanup_witnesses(db, &c.tenant, &c.domain, old)?
            .iter()
            .map(|id| r(c, id))
            .collect());
    }
    let cleanup: Option<Vec<u8>> = db
        .query_row(
            "SELECT body FROM runtime_run_heads WHERE tenant_id=?1 AND domain_id=?2
         AND binding_id=?3 AND slot_state='RELEASED'",
            params![c.tenant, c.domain, old],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?;
    match cleanup {
        Some(bytes) => {
            let witness = parse_strict(&bytes)?;
            let payload = &witness["payload"];
            id(payload, "exitEvidenceRef").map_err(|_| "EVIDENCE_REQUIRED")?;
            Ok(vec![payload["exitEvidenceRef"].clone()])
        }
        None => Ok(vec![]),
    }
}

fn service_cleanup_witnesses(
    db: &Connection,
    tenant: &str,
    domain: &str,
    old: &str,
) -> Result<Vec<String>> {
    let mut statement = db.prepare(
            "SELECT min(cw.witness_id) FROM service_invocations i
             LEFT JOIN service_capacity_witnesses cw ON cw.tenant_id=i.tenant_id
               AND cw.domain_id=i.domain_id AND cw.call_id=i.call_id
               AND i.state='TERMINAL' AND cw.release_generation=i.source_generation
               AND EXISTS(SELECT 1 FROM reservations r
                 JOIN binding_resource_links l USING(tenant_id,domain_id,reservation_id)
                 WHERE r.tenant_id=i.tenant_id AND r.domain_id=i.domain_id
                 AND r.reservation_id=cw.reservation_id AND l.binding_id=i.binding_id AND r.finality=1)
             WHERE i.tenant_id=?1 AND i.domain_id=?2 AND i.binding_id=?3
             GROUP BY i.call_id
             ORDER BY i.call_id"
        ).map_err(sql)?;
    let rows = statement
        .query_map(params![tenant, domain, old], |row| {
            row.get::<_, Option<String>>(0)
        })
        .map_err(sql)?
        .collect::<rusqlite::Result<Option<Vec<_>>>>()
        .map_err(sql)?;
    let Some(mut witnesses) = rows else {
        return Ok(vec![]);
    };
    if witnesses.len() > 32 {
        return Err("CAPACITY_UNAVAILABLE".into());
    }
    witnesses.sort();
    Ok(witnesses)
}

pub(crate) fn commit_basis(db: &Connection, c: &VerifiedContext, name: &str) -> Result<Value> {
    crate::runtime_state::current(db, c, "run.continue.commit")?;
    let bytes:Vec<u8>=db.query_row(
        "SELECT body FROM continuation_records WHERE tenant_id=?1 AND domain_id=?2 AND continuation_id=?3 AND state='PREPARED'",
        params![c.tenant,c.domain,name],|row| row.get(0),
    ).optional().map_err(sql)?.ok_or("DENIED")?;
    let manifest = parse_strict(&bytes)?;
    let w = id(&manifest, "workRef")?;
    let old = id(&manifest, "oldBindingRef")?;
    crate::authority::write_work(db, c, w, "run.continue.commit")?;
    let (bytes,digest):(Vec<u8>,Vec<u8>)=db.query_row(
        "SELECT ledger,basis_digest FROM reference_continuation_bases WHERE tenant_id=?1 AND domain_id=?2 AND continuation_id=?3",
        params![c.tenant,c.domain,name], |row| Ok((row.get(0)?,row.get(1)?)),
    ).optional().map_err(sql)?.ok_or("CONTINUATION_STALE")?;
    let original = parse_strict(&bytes)?;
    if original != ledger(db, c, w, qty(&original, "ledgerWatermark")?)? {
        return Err("CONTINUATION_STALE".into());
    }
    let (_, revision, _) = work(db, c, w)?;
    Ok(
        json!({"workRef":r(c,w),"basisDigest":parse_strict(&digest)?,"ledgerWatermark":original["ledgerWatermark"],
        "recoveryWitnessRefs":recovery_witnesses(db,c,old)?,
        "control":{"ref":r(c,w),"revision":revision.to_string()},
        "context":{"ref":r(c,w),"revision":crate::context_s3::epoch(db,c,w)?.to_string()},
        "qualification":qualification(db,c,&manifest)?}),
    )
}

pub(crate) fn execute(
    db: &Connection,
    c: &VerifiedContext,
    command: &Value,
    entries: &[crate::reference_bridge::Registration],
) -> Result<Value> {
    let p = &command["payload"];
    if command["payloadType"] == "PrepareContinuation" {
        let m = &p["manifest"];
        let w = id(m, "workRef")?;
        let old = id(m, "oldBindingRef")?;
        let mut expected = prepare_basis(db, c, w, old)?;
        if command["targetRef"] != r(c, w) {
            return Err("INVALID_CONTRACT".into());
        }
        let pinned = qty(&p["basis"], "ledgerWatermark")?;
        let current = qty(&expected["basis"], "ledgerWatermark")?;
        // Durable rejections and unrelated commits can advance the domain counter.
        // Require the original Work ledger to agree at both cuts.
        expected["basis"]["ledgerWatermark"] = p["basis"]["ledgerWatermark"].clone();
        if pinned <= 0
            || pinned > current
            || p["basis"] != expected["basis"]
            || (pinned < current && p["basis"] != ledger(db, c, w, pinned)?)
        {
            return Err("CONTINUATION_STALE".into());
        }
        for key in ["control", "context"] {
            if command["expectedVersions"][key] != expected[key] {
                return Err("VERSION_CONFLICT".into());
            }
        }
        let basis_digest = protocol::typed_digest(
            "CONTINUATION_BASIS",
            &json!({
                "manifestDigest":protocol::typed_digest("CONTINUATION_MANIFEST",m)?,
                "expectedVersions":command["expectedVersions"],"ledger":p["basis"]
            }),
        )?;
        let result = crate::continuation::execute(db, command, c, entries)?;
        db.execute(
            "INSERT INTO reference_continuation_bases VALUES(?1,?2,?3,?4,?5)",
            params![
                c.tenant,
                c.domain,
                id(m, "continuationRef")?,
                canonical(&p["basis"])?,
                canonical(&basis_digest)?
            ],
        )
        .map_err(sql)?;
        Ok(result)
    } else {
        let expected = commit_basis(db, c, id(p, "continuationRef")?)?;
        if command["targetRef"] != expected["workRef"] {
            return Err("INVALID_CONTRACT".into());
        }
        if p["basisDigest"] != expected["basisDigest"]
            || p["ledgerWatermark"] != expected["ledgerWatermark"]
        {
            return Err("CONTINUATION_STALE".into());
        }
        for key in ["control", "context", "qualification"] {
            if command["expectedVersions"][key] != expected[key] {
                return Err("VERSION_CONFLICT".into());
            }
        }
        if p["recoveryWitnessRefs"] != expected["recoveryWitnessRefs"] {
            return Err("EVIDENCE_REQUIRED".into());
        }
        crate::continuation::execute(db, command, c, entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connected_h09_uses_only_current_released_witnesses_for_every_original_call() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE service_invocations(tenant_id,domain_id,call_id,binding_id,state,source_generation);
             CREATE TABLE service_capacity_witnesses(tenant_id,domain_id,call_id,witness_id,reservation_id,release_generation);
             CREATE TABLE reservations(tenant_id,domain_id,reservation_id,finality);
             CREATE TABLE binding_resource_links(tenant_id,domain_id,reservation_id,binding_id);
             INSERT INTO service_invocations VALUES
                ('t','d','call-1','old','TERMINAL','2'),('t','d','call-2','old','UNKNOWN','1'),
                ('t','d','unrelated','other','UNKNOWN','1');
             INSERT INTO reservations VALUES ('t','d','r1',1),('t','d','r2',0),('t','d','r3',1);
             INSERT INTO binding_resource_links VALUES
                ('t','d','r1','old'),('t','d','r2','old'),('t','d','r3','other');
             INSERT INTO service_capacity_witnesses VALUES
                ('t','d','call-1','z-current','r1','2'),('t','d','call-1','a-stale','r1','1'),
                ('t','d','call-2','b-unreleased','r2','1'),('t','d','call-2','a-other-binding','r3','1');"
        ).unwrap();
        let witnesses = || service_cleanup_witnesses(&db, "t", "d", "old").unwrap();
        assert!(witnesses().is_empty());
        db.execute(
            "UPDATE service_invocations SET state='TERMINAL' WHERE call_id='call-2'",
            [],
        )
        .unwrap();
        assert!(witnesses().is_empty());
        db.execute(
            "UPDATE reservations SET finality=1 WHERE reservation_id='r2'",
            [],
        )
        .unwrap();
        assert_eq!(witnesses(), ["b-unreleased", "z-current"]);
    }
}
