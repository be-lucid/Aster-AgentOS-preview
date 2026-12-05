//! X07/X08 shared expert leases and scoped Wait dependencies.
use crate::{
    VerifiedContext, canonical,
    protocol::{object_id as oid, utc_seconds},
    standing_observation::{exact, reference},
    work::{self, id, qty, r, revision, sql, text},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::{BTreeSet, VecDeque};
mod wait_dispatch;

pub(crate) const EXTENSION: &str = "v40-collaboration-1";
pub(crate) const REPLACE: &str = "ReplaceWaitDependencies";
pub(crate) const RECEIVE: &str = "ReceiveWaitDispatch";
pub(crate) const RENEW: &str = "RenewHumanWorkLease";
pub(crate) const RECLAIM: &str = "ReclaimHumanWorkLease";
const POOL: &str = "shared-expert";
const GRAPH_LIMIT: usize = 16;
type Result<T> = std::result::Result<T, String>;

pub(crate) fn permission(kind: &str) -> Option<&'static str> {
    Some(match kind {
        REPLACE => "wait.dependency",
        RECEIVE => "wait.dispatch.receive",
        RENEW => "human.renew",
        RECLAIM => "human.reclaim",
        "ClaimHumanWork" => "human.claim",
        "HumanDecide" => "human.decide",
        _ => return None,
    })
}

// Claim and Decide are checked against the original wire schema by Store.
pub(crate) fn validate(command: &Value) -> Result<()> {
    let kind = text(command, "payloadType")?;
    let p = &command["payload"];
    let (object, fields): (&str, &[&str]) = match kind {
        REPLACE => ("wait", &["waitRef", "producerRefs"]),
        RECEIVE => ("wait", &["waitRef", "dispatchRef", "dispatchDigest"]),
        RENEW | RECLAIM => ("humanWork", &["humanWorkRef", "claimRevision"]),
        _ => return Err("INVALID_CONTRACT:collaboration command".into()),
    };
    crate::risk_s1::validate_frame(command, EXTENSION, kind, object)?;
    let key = if matches!(kind, REPLACE | RECEIVE) {
        "waitRef"
    } else {
        "humanWorkRef"
    };
    if !exact(p, fields) || !reference(&p[key]) || p[key] != command["targetRef"] {
        return Err("INVALID_CONTRACT:collaboration payload".into());
    }
    if kind == REPLACE {
        let refs = p["producerRefs"]
            .as_array()
            .ok_or("INVALID_CONTRACT:producerRefs")?;
        if refs.len() > GRAPH_LIMIT || !refs.iter().all(reference) {
            return Err("INVALID_CONTRACT:producerRefs".into());
        }
    } else if kind == RECEIVE {
        wait_dispatch::validate(p)?;
    } else {
        qty(p, "claimRevision")?;
    }
    Ok(())
}

pub(crate) fn original_access(
    db: &Connection,
    c: &VerifiedContext,
    command: &Value,
    request: &str,
) -> Result<()> {
    if !permission(text(command, "payloadType")?).is_some_and(|perm| c.permissions.contains(perm)) {
        return Err("NOT_VISIBLE".into());
    }
    let owns:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM command_results r JOIN facts f USING(tenant_id,domain_id,commit_seq)
        WHERE r.tenant_id=?1 AND r.domain_id=?2 AND r.logical_client_id=?3 AND r.request_id=?4
        AND f.event_index=0 AND f.principal=?5)",params![c.tenant,c.domain,c.logical_client,request,c.principal],
        |row|row.get(0)).map_err(sql)?;
    if !owns {
        return Err("NOT_VISIBLE".into());
    }
    Ok(())
}

pub(crate) fn blocked_wait(db: &Connection, c: &VerifiedContext, wait: &str) -> Result<bool> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM collaboration_wait_dependencies d
        JOIN work_items w ON w.tenant_id=d.tenant_id AND w.domain_id=d.domain_id AND w.work_id=d.producer_work
        WHERE d.tenant_id=?1 AND d.domain_id=?2 AND d.wait_ref=?3 AND w.commitment<>'CLOSED')",
        params![c.tenant,c.domain,wait],|row|row.get(0)).map_err(sql)
}

fn rejection(
    db: &Connection,
    c: &VerifiedContext,
    target: &str,
    work: &str,
    producers: &BTreeSet<&str>,
) -> Result<Option<&'static str>> {
    let mut pending: VecDeque<&str> = producers.iter().copied().collect();
    let mut owned = VecDeque::new();
    let mut seen = BTreeSet::new();
    let mut edges = 0;
    let mut query=db.prepare("SELECT DISTINCT d.producer_work FROM collaboration_wait_dependencies d
        JOIN runtime_wait_heads h ON h.tenant_id=d.tenant_id AND h.domain_id=d.domain_id AND h.reference_id=d.wait_ref
        JOIN waits w ON w.tenant_id=h.tenant_id AND w.domain_id=h.domain_id AND w.wait_id=h.wait_id AND w.generation=h.generation
        JOIN work_items p ON p.tenant_id=d.tenant_id AND p.domain_id=d.domain_id AND p.work_id=d.producer_work
        WHERE d.tenant_id=?1 AND d.domain_id=?2 AND d.consumer_work=?3 AND d.wait_ref<>?4
        AND w.state IN('WAITING','READY') AND p.commitment<>'CLOSED'
        ORDER BY d.producer_work LIMIT ?5").map_err(sql)?;
    while let Some(next) = pending
        .pop_front()
        .map(str::to_owned)
        .or_else(|| owned.pop_front())
    {
        if next == work {
            return Ok(Some("DEPENDENCY_CYCLE"));
        }
        if seen.insert(next.clone()) {
            if seen.len() > GRAPH_LIMIT {
                return Ok(Some("DEPENDENCY_GRAPH_LIMIT"));
            }
            let rows = query
                .query_map(
                    params![c.tenant, c.domain, next, target, (GRAPH_LIMIT + 1) as i64],
                    |row| row.get::<_, String>(0),
                )
                .map_err(sql)?;
            for row in rows {
                edges += 1;
                if edges > GRAPH_LIMIT {
                    return Ok(Some("DEPENDENCY_GRAPH_LIMIT"));
                }
                owned.push_back(row.map_err(sql)?);
            }
        }
    }
    Ok(None)
}

fn replace(db: &Connection, c: &VerifiedContext, cmd: &Value) -> Result<Value> {
    let p = &cmd["payload"];
    let target = id(p, "waitRef")?;
    let (_, _, _, work, deadline, state, body, version) =
        crate::runtime_state::wait(db, c, target)?;
    crate::authority::write_work(db, c, &work, "wait.dependency")?;
    revision(cmd, "wait", target, version)?;
    if !matches!(state.as_str(), "WAITING" | "READY") || c.now >= deadline {
        return Err("VERSION_CONFLICT".into());
    }
    let (_, _, contract) = work::work(db, c, &work)?;
    let owner = body["ownerRef"].clone();
    let mut producers = BTreeSet::new();
    for producer in p["producerRefs"].as_array().ok_or("INVALID_CONTRACT")? {
        let producer = text(producer, "objectId")?;
        if !producers.insert(producer) {
            return Err("INVALID_CONTRACT:duplicate producer".into());
        }
        crate::authority::write_work(db, c, producer, "wait.dependency")?;
        if work::work(db, c, producer)?.0 == "CLOSED" {
            return Err("DEPENDENCY_STALE".into());
        }
    }
    if contract["deadline"].as_str().unwrap_or("") <= c.now.as_str() {
        return Err("DEADLINE_EXCEEDED".into());
    }
    let reason = rejection(db, c, target, &work, &producers)?;
    let attempt = oid(
        "dependency-proposal",
        &[&c.logical_client, text(cmd, "requestId")?],
    );
    let result = json!({"proposalRef":r(c,&attempt),"waitRef":r(c,target),"ownerRef":owner,
        "deadline":deadline,"state":if reason.is_some() {"BLOCKED"} else {"ADOPTED"},"reasonCode":reason,
        "revision":if reason.is_some() {version} else {version+1}.to_string(),"proposedProducerRefs":p["producerRefs"]});
    db.execute(
        "INSERT INTO collaboration_dependency_attempts VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![
            c.tenant,
            c.domain,
            attempt,
            target,
            text(&owner, "objectId")?,
            result["state"].as_str(),
            canonical(&result)?
        ],
    )
    .map_err(sql)?;
    if reason.is_none() {
        db.execute("DELETE FROM collaboration_wait_dependencies WHERE tenant_id=?1 AND domain_id=?2 AND wait_ref=?3",
            params![c.tenant,c.domain,target]).map_err(sql)?;
        for producer in producers {
            db.execute(
                "INSERT INTO collaboration_wait_dependencies VALUES(?1,?2,?3,?4,?5)",
                params![c.tenant, c.domain, target, work, producer],
            )
            .map_err(sql)?;
        }
        db.execute("UPDATE runtime_wait_heads SET revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND reference_id=?3",
            params![c.tenant,c.domain,target]).map_err(sql)?;
    }
    Ok(result)
}

pub(crate) fn wait_recovery(db: &Connection, c: &VerifiedContext, target: &str) -> Result<Value> {
    let (_, _, _, work, deadline, state, body, version) =
        crate::runtime_state::wait(db, c, target)?;
    crate::authority::write_work(db, c, &work, "wait.read")?;
    let successor: Option<(String, String, String)> = db
        .query_row(
            "SELECT ready_id,source_ref,state FROM ready_items
        WHERE tenant_id=?1 AND domain_id=?2 AND ready_id=?3",
            params![c.tenant, c.domain, oid("ready", &[target])],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(sql)?;
    let mut query = db
        .prepare(
            "SELECT producer_work FROM collaboration_wait_dependencies WHERE tenant_id=?1
        AND domain_id=?2 AND wait_ref=?3 ORDER BY producer_work",
        )
        .map_err(sql)?;
    let producers = query
        .query_map(params![c.tenant, c.domain, target], |row| {
            row.get::<_, String>(0)
        })
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)?;
    let mut view = json!({"waitRef":r(c,target),"workRef":r(c,&work),"ownerRef":body["ownerRef"],"condition":body["condition"],
        "deadline":deadline,"revision":version.to_string(),"state":state,
        "pendingDispatch":state=="CONSUMED" && successor.as_ref().is_some_and(|s|s.2=="READY"),
        "consumptionRef":(state=="CONSUMED").then(||r(c,&oid("consumption",&[target]))),
        "successor":successor.map(|(item,signal,state)|json!({"readyItemRef":r(c,&item),"signalRef":r(c,&signal),"state":state})),
        "blockedByDependency":matches!(state.as_str(),"WAITING"|"READY")&&blocked_wait(db,c,target)?,
        "producerRefs":producers.iter().map(|value|r(c,value)).collect::<Vec<_>>() });
    if state == "CONSUMED" {
        view["dispatch"] = wait_dispatch::ticket(db, c, target, &work, &body, version)?;
        view["dispatchReceipt"] = wait_dispatch::receipt(db, c, target)?.unwrap_or(Value::Null);
    }
    Ok(view)
}

pub(crate) fn wait_page(
    db: &Connection,
    c: &VerifiedContext,
    work: &str,
    after: &str,
    limit: i64,
) -> Result<Value> {
    crate::authority::write_work(db, c, work, "wait.read")?;
    if !(1..=16).contains(&limit) {
        return Err("INVALID_CONTRACT:Wait page limit".into());
    }
    let mut query=db.prepare("SELECT h.reference_id FROM runtime_wait_heads h JOIN waits w
        USING(tenant_id,domain_id,wait_id,generation)
        LEFT JOIN wait_consumptions x USING(tenant_id,domain_id,wait_id,generation)
        LEFT JOIN ready_items s ON s.tenant_id=x.tenant_id AND s.domain_id=x.domain_id AND s.ready_id=x.ready_id
        WHERE h.tenant_id=?1 AND h.domain_id=?2 AND w.work_id=?3 AND h.reference_id>?4
        AND (w.state IN('WAITING','READY') OR w.state='CONSUMED' AND s.state='READY')
        ORDER BY h.reference_id LIMIT ?5").map_err(sql)?;
    let keys = query
        .query_map(params![c.tenant, c.domain, work, after, limit], |row| {
            row.get::<_, String>(0)
        })
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)?;
    let entries = keys
        .iter()
        .map(|key| wait_recovery(db, c, key))
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({"workRef":r(c,work),"items":entries,"nextAfter":keys.last()}))
}

pub(crate) fn register_expert(
    db: &Connection,
    c: &VerifiedContext,
    human: &str,
    pool: &Value,
) -> Result<()> {
    if *pool != r(c, POOL) {
        return Err("NOT_VISIBLE".into());
    }
    db.execute(
        "INSERT OR IGNORE INTO collaboration_expert_questions VALUES(?1,?2,?3,?4)",
        params![c.tenant, c.domain, human, POOL],
    )
    .map_err(sql)?;
    Ok(())
}

pub(crate) fn managed_expert(db: &Connection, c: &VerifiedContext, human: &str) -> Result<bool> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM collaboration_expert_questions WHERE tenant_id=?1 AND domain_id=?2
        AND human_work_id=?3)",params![c.tenant,c.domain,human],|row|row.get(0)).map_err(sql)
}

pub(crate) struct Lease {
    pub(crate) generation: i64,
    pub(crate) actor: String,
    pub(crate) until: String,
}

pub(crate) fn expert_lease(
    db: &Connection,
    c: &VerifiedContext,
    human: &str,
) -> Result<Option<Lease>> {
    db.query_row(
        "SELECT claim_revision,holder_id,lease_until FROM collaboration_expert_slots
        WHERE tenant_id=?1 AND domain_id=?2 AND human_work_id=?3",
        params![c.tenant, c.domain, human],
        |row| {
            Ok(Lease {
                generation: row.get(0)?,
                actor: row.get(1)?,
                until: row.get(2)?,
            })
        },
    )
    .optional()
    .map_err(sql)
}

pub(crate) fn lease_deadline(c: &VerifiedContext, not_after: &str) -> Result<String> {
    let now = utc_seconds(&c.now)?;
    let lease = crate::host::utc_from_seconds(now.checked_add(15).ok_or("TIME_UNTRUSTED")?);
    Ok(lease.min(not_after.to_owned()))
}

pub(crate) fn claim_slot(
    db: &Connection,
    c: &VerifiedContext,
    human: &str,
    version: i64,
    until: &str,
) -> Result<()> {
    let applied = db
        .execute(
            "INSERT INTO collaboration_expert_slots VALUES(?1,?2,?3,?4,?5,?6,?7)
        ON CONFLICT DO NOTHING",
            params![c.tenant, c.domain, POOL, human, version, c.principal, until],
        )
        .map_err(sql)?;
    if applied != 1 {
        return Err("EXPERT_CAPACITY_UNAVAILABLE".into());
    }
    Ok(())
}

pub(crate) fn release_slot(
    db: &Connection,
    c: &VerifiedContext,
    human: &str,
    version: i64,
) -> Result<()> {
    let applied = db
        .execute(
            "DELETE FROM collaboration_expert_slots WHERE tenant_id=?1 AND domain_id=?2
        AND human_work_id=?3 AND claim_revision=?4",
            params![c.tenant, c.domain, human, version],
        )
        .map_err(sql)?;
    if applied != 1 {
        return Err("STORAGE_ERROR:expert slot lost".into());
    }
    Ok(())
}

pub(crate) fn execute(db: &Connection, c: &VerifiedContext, cmd: &Value) -> Result<Value> {
    match text(cmd, "payloadType")? {
        REPLACE => replace(db, c, cmd),
        RECEIVE => wait_dispatch::receive(db, c, cmd),
        _ => crate::product::decisions::execute(db, cmd, c),
    }
}
