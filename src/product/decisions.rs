use super::*;
use crate::collaboration as shared;
fn action_subject(db: &Connection, c: &VerifiedContext, w: &str, subject: &Value) -> Result<()> {
    use std::sync::OnceLock;
    static SHAPE: OnceLock<jsonschema::Validator> = OnceLock::new();
    let validator = SHAPE.get_or_init(|| {
        let definitions: Value =
            serde_json::from_str(include_str!("../../contracts/commands.schema.json"))
                .expect("embedded schema");
        let schema = json!({"$defs":definitions["$defs"],"$ref":"#/$defs/ActionSpec"});
        jsonschema::validator_for(&schema).expect("action shape")
    });
    let mut spec = subject.clone();
    spec["approvalRefs"] = json!([]);
    if !validator.is_valid(&spec)
        || subject["parametersDigest"] != typed_digest("ACTION_PARAMETERS", &subject["parameters"])?
    {
        return Err("INVALID_CONTRACT".into());
    }
    let (_, _, contract) = read_work(db, c, w)?;
    if !contract["toolScope"]["allowedRefs"]
        .as_array()
        .ok_or("INVALID_CONTRACT")?
        .contains(&subject["operationContractRef"])
    {
        return Err("DENIED".into());
    }
    let body:Vec<u8>=db.query_row("SELECT m.body FROM runtime_contexts m JOIN work_items w USING(tenant_id,domain_id,work_id,contract_revision) WHERE m.tenant_id=?1 AND m.domain_id=?2 AND m.work_id=?3 AND m.manifest_id=?4",params![c.tenant,c.domain,w,id(subject,"contextManifestRef")?],|r|r.get(0)).map_err(sql)?;
    let manifest: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    if text(&manifest, "expiry")? <= c.now.as_str() {
        return Err("EVIDENCE_REQUIRED".into());
    }
    for entry in manifest["entries"].as_array().ok_or("INVALID_CONTRACT")? {
        fresh(db, c, &entry["artifactRef"], text(entry, "purpose")?)?;
    }
    Ok(())
}
pub(crate) fn open(db: &mut Connection, c: &VerifiedContext, args: &Value) -> Result<Value> {
    current(db, c, "human.open")?;
    let w = id(args, "workRef")?;
    if args.get("expertPoolRef").is_some() {
        crate::authority::write_work(db, c, w, "human.open")?;
        crate::standing_observation::instant(text(args, "notAfter")?)?;
    }
    let (state, _, contract) = read_work(db, c, w)?;
    if state != "ACCEPTED"
        || text(args, "notAfter")? <= c.now.as_str()
        || text(args, "notAfter")? > text(&contract, "deadline")?
    {
        return Err("DENIED".into());
    }
    let kind = text(args, "questionType")?;
    let subject = &args["subject"];
    let role = match kind {
        "RESOLVE_SOURCE_GAP" => {
            if !crate::adaptive::installed(db)?
                || id(subject, "workRef")? != w
                || subject["ownerRef"] != contract["ownerRef"]
                || !c.active_principals.contains(id(subject, "ownerRef")?)
                || text(subject, "reasonCode")?.len() > 64
            {
                return Err("DENIED".into());
            }
            for source in subject["sourceRefs"].as_array().ok_or("INVALID_CONTRACT")? {
                if !contract["dataScope"]["allowedRefs"]
                    .as_array()
                    .ok_or("INVALID_CONTRACT")?
                    .contains(source)
                {
                    return Err("DENIED".into());
                }
            }
            if subject
                .as_object()
                .ok_or("INVALID_CONTRACT")?
                .keys()
                .any(|k| !["workRef", "ownerRef", "sourceRefs", "reasonCode"].contains(&k.as_str()))
            {
                return Err("INVALID_CONTRACT".into());
            }
            "approver"
        }
        "APPROVE_ACTION" => {
            if id(subject, "originWorkRef")? != w || subject.get("approvalRefs").is_some() {
                return Err("INVALID_CONTRACT".into());
            }
            action_subject(db, c, w, subject)?;
            "approver"
        }
        "ACCEPT_DELIVERY" => {
            if id(subject, "workRef")? != w {
                return Err("INVALID_CONTRACT".into());
            }
            let body:Vec<u8>=db.query_row("SELECT body FROM evaluations WHERE tenant_id=?1 AND domain_id=?2 AND evaluation_id=?3 AND work_id=?4 AND contract_revision=?5 AND criteria_revision=?6",params![c.tenant,c.domain,id(subject,"evaluationRef")?,w,contract_version(db,c,w)?,qty(subject,"criteriaRevision")?],|r|r.get(0)).map_err(sql)?;
            let _: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
            "acceptor"
        }
        _ => return Err("UNSUPPORTED".into()),
    };
    let digest = typed_digest(
        if kind == "APPROVE_ACTION" {
            "ACTION_SPEC"
        } else {
            "APPROVAL"
        },
        subject,
    )?;
    let version = contract_version(db, c, w)?;
    let name = oid("human", &[w, kind, text(&digest, "hex")?]);
    let mut body = json!({"subject":subject,"subjectDigest":digest,"requester":contract["ownerRef"],"createdBy":r(c,&c.principal),"contractRevision":version.to_string(),"separationRule":"DISTINCT_FROM_REQUESTER","role":role});
    if let Some(pool) = args.get("expertPoolRef") {
        body["expertPoolRef"] = pool.clone();
    }
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(sql)?;
    let prior:Option<Vec<u8>>=tx.query_row("SELECT body FROM human_work_items WHERE tenant_id=?1 AND domain_id=?2 AND human_work_id=?3",params![c.tenant,c.domain,name],|r|r.get(0)).optional().map_err(sql)?;
    if prior
        .as_ref()
        .is_some_and(|v| *v != canonical(&body).unwrap_or_default())
    {
        return Err("DISPUTED".into());
    }
    tx.execute("INSERT OR IGNORE INTO human_work_items VALUES(?1,?2,?3,?4,?5,?6,?7,?8,NULL,0,?9,'OPEN',?10)",params![c.tenant,c.domain,name,w,version,kind,text(&digest,"hex")?,role,text(args,"notAfter")?,canonical(&body)?]).map_err(sql)?;
    if let Some(pool) = args.get("expertPoolRef") {
        shared::register_expert(&tx, c, &name, pool)?;
    }
    if prior.is_none() {
        tx.execute("INSERT INTO runtime_events(tenant_id,domain_id,logical_client_id,kind,reference_id,fingerprint,body) VALUES(?1,?2,?3,'HUMAN_WORK_OPEN',?4,?5,?6)",params![c.tenant,c.domain,c.logical_client,name,hash_bytes(&canonical(&body)?),canonical(&json!({"value":body,"principal":c.principal,"observedAt":c.now}))?]).map_err(sql)?;
    }
    tx.commit().map_err(sql)?;
    Ok(json!({"humanWorkRef":r(c,&name),"subjectDigest":digest,"questionType":kind}))
}
type HumanRow = (
    String,
    i64,
    String,
    String,
    String,
    Option<String>,
    i64,
    String,
    String,
    Vec<u8>,
);
fn row(db: &Connection, c: &VerifiedContext, name: &str) -> Result<Value> {
    let(w,version,kind,digest,role,claimant,revision,expiry,state,body):HumanRow=db.query_row("SELECT work_id,contract_revision,question_type,subject_digest,decision_role,claimant,claim_revision,not_after,state,body FROM human_work_items WHERE tenant_id=?1 AND domain_id=?2 AND human_work_id=?3",params![c.tenant,c.domain,name],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?))).map_err(sql)?;
    read_work(db, c, &w)?;
    Ok(
        json!({"work":w,"contractRevision":version.to_string(),"kind":kind,"digest":digest,"role":role,"claimant":claimant,"revision":revision.to_string(),"notAfter":expiry,"state":state,"body":serde_json::from_slice::<Value>(&body).map_err(|e|e.to_string())?}),
    )
}
pub(crate) fn execute(db: &Connection, cmd: &Value, c: &VerifiedContext) -> Result<Value> {
    let p = &cmd["payload"];
    let name = id(p, "humanWorkRef")?;
    let h = row(db, c, name)?;
    let w = text(&h, "work")?;
    revision(cmd, "humanWork", name, qty(&h, "revision")?)?;
    let managed = shared::managed_expert(db, c, name)?;
    let collaborative = cmd["extensionId"] == shared::EXTENSION;
    if managed != collaborative {
        return Err(if managed {
            "SHARED_EXPERT_LEASE_REQUIRED"
        } else {
            "EXPERT_POOL_REQUIRED"
        }
        .into());
    }
    let kind = text(cmd, "payloadType")?;
    if kind == shared::RECLAIM {
        return reclaim(db, c, name, &h, p);
    }
    if !c
        .permissions
        .contains(&format!("role.{}", text(&h, "role")?))
        || h["body"]["requester"] == r(c, &c.principal)
        || text(&h, "notAfter")? <= c.now.as_str()
        || qty(&h, "contractRevision")? != contract_version(db, c, w)?
        || !(work(db, c, w)?.0 == "ACCEPTED"
            || h["kind"] == "ACCEPT_DELIVERY" && work(db, c, w)?.0 == "CLOSING")
    {
        return Err("DENIED".into());
    }
    if kind == "ClaimHumanWork" {
        if id(p, "claimantRef")? != c.principal || h["state"] != "OPEN" {
            return Err("DENIED".into());
        }
        let next = qty(&h, "revision")? + 1;
        let until = if managed {
            shared::lease_deadline(c, text(&h, "notAfter")?)?
        } else {
            text(&h, "notAfter")?.to_owned()
        };
        db.execute(
            "INSERT INTO human_claims VALUES(?1,?2,?3,?4,?5,?6)",
            params![c.tenant, c.domain, name, next, c.principal, until],
        )
        .map_err(sql)?;
        if managed {
            shared::claim_slot(db, c, name, next, &until)?;
        }
        db.execute("UPDATE human_work_items SET claimant=?4,claim_revision=?5,state='CLAIMED' WHERE tenant_id=?1 AND domain_id=?2 AND human_work_id=?3",params![c.tenant,c.domain,name,c.principal,next]).map_err(sql)?;
        return Ok(if managed {
            json!({"claimRevision":next.to_string(),"leaseUntil":until})
        } else {
            json!({"claimRevision":next.to_string()})
        });
    }
    if managed {
        let lease = shared::expert_lease(db, c, name)?.ok_or("EXPERT_LEASE_STALE")?;
        if lease.actor != c.principal
            || lease.generation != qty(&h, "revision")?
            || qty(p, "claimRevision")? != lease.generation
            || c.now >= lease.until
        {
            return Err("EXPERT_LEASE_STALE".into());
        }
        if kind == shared::RENEW {
            let next = lease
                .generation
                .checked_add(1)
                .ok_or("MAINTENANCE_REQUIRED")?;
            let until = shared::lease_deadline(c, text(&h, "notAfter")?)?.max(lease.until);
            db.execute(
                "INSERT INTO human_claims VALUES(?1,?2,?3,?4,?5,?6)",
                params![c.tenant, c.domain, name, next, c.principal, until],
            )
            .map_err(sql)?;
            db.execute(
                "UPDATE collaboration_expert_slots SET claim_revision=?4,lease_until=?5
                 WHERE tenant_id=?1 AND domain_id=?2 AND human_work_id=?3",
                params![c.tenant, c.domain, name, next, until],
            )
            .map_err(sql)?;
            db.execute("UPDATE human_work_items SET claim_revision=?4 WHERE tenant_id=?1 AND domain_id=?2 AND human_work_id=?3",
                params![c.tenant,c.domain,name,next]).map_err(sql)?;
            return Ok(json!({"claimRevision":next.to_string(),"leaseUntil":until}));
        }
    }
    let cr = contract_version(db, c, w)?;
    revision(cmd, "contract", &oid("contract", &[w, &cr.to_string()]), cr)?;
    if h["state"] != "CLAIMED"
        || h["claimant"] != c.principal
        || p["claimRevision"] != h["revision"]
        || p["subjectDigest"] != h["body"]["subjectDigest"]
    {
        return Err("VERSION_CONFLICT".into());
    }
    let decision = text(p, "decision")?;
    if !(h["kind"] == "APPROVE_ACTION" && matches!(decision, "APPROVE" | "REJECT" | "DISPUTE")
        || h["kind"] == "RESOLVE_SOURCE_GAP" && matches!(decision, "REJECT" | "DISPUTE")
        || h["kind"] == "ACCEPT_DELIVERY" && matches!(decision, "ACCEPT" | "REJECT" | "DISPUTE"))
    {
        return Err("DENIED".into());
    }
    if h["kind"] == "ACCEPT_DELIVERY" {
        let eid = id(&h["body"]["subject"], "evaluationRef")?;
        let evaluator:String=db.query_row("SELECT evaluator_id FROM evaluations WHERE tenant_id=?1 AND domain_id=?2 AND evaluation_id=?3 AND work_id=?4",params![c.tenant,c.domain,eid,w],|r|r.get(0)).map_err(sql)?;
        if evaluator == c.principal {
            return Err("DENIED".into());
        }
    }
    let id = oid("decision", &[&c.logical_client, text(cmd, "requestId")?]);
    let body = json!({"payload":p,"subject":h["body"]["subject"],"workRef":r(c,w),"contractRevision":h["contractRevision"],"questionType":h["kind"],"decider":r(c,&c.principal),"observedAt":c.now});
    db.execute(
        "INSERT INTO human_decisions VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![
            c.tenant,
            c.domain,
            id,
            name,
            qty(&h, "revision")?,
            c.principal,
            decision,
            text(&h, "digest")?,
            canonical(&body)?
        ],
    )
    .map_err(sql)?;
    db.execute("UPDATE human_work_items SET state='DECIDED',claim_revision=claim_revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND human_work_id=?3",params![c.tenant,c.domain,name]).map_err(sql)?;
    db.execute("INSERT INTO product_human_signals VALUES(?1,?2,?3,?4,?5)",params![c.tenant,c.domain,id,name,canonical(&json!({"humanWorkRef":r(c,name),"decisionRef":r(c,&id),"claimRevision":h["revision"],"subjectDigest":p["subjectDigest"]}))?]).map_err(sql)?;
    if managed {
        shared::release_slot(db, c, name, qty(&h, "revision")?)?;
    }
    Ok(json!({"decisionRef":r(c,&id)}))
}

fn reclaim(
    db: &Connection,
    c: &VerifiedContext,
    name: &str,
    h: &Value,
    p: &Value,
) -> Result<Value> {
    let w = text(h, "work")?;
    crate::authority::write_work(db, c, w, "human.reclaim")?;
    let lease = shared::expert_lease(db, c, name)?.ok_or("EXPERT_LEASE_STALE")?;
    if lease.generation != qty(p, "claimRevision")? || lease.generation != qty(h, "revision")? {
        return Err("EXPERT_LEASE_STALE".into());
    }
    let mode = work(db, c, w)?.0;
    let live = qty(h, "contractRevision")? == contract_version(db, c, w)?
        && (mode == "ACCEPTED" || h["kind"] == "ACCEPT_DELIVERY" && mode == "CLOSING");
    if live && c.now < lease.until {
        return Err("EXPERT_LEASE_ACTIVE".into());
    }
    let reopens = live && c.now.as_str() < text(h, "notAfter")?;
    let owner:String=db.query_row("SELECT owner FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3",
        params![c.tenant,c.domain,oid("owner",&[w])],|row|row.get(0)).map_err(sql)?;
    let next = lease
        .generation
        .checked_add(1)
        .ok_or("MAINTENANCE_REQUIRED")?;
    let reason = if !live {
        "AUTHORITY_ENDED"
    } else if reopens {
        "LEASE_EXPIRED"
    } else {
        "QUESTION_EXPIRED"
    };
    db.execute(
        "INSERT INTO collaboration_expert_exits VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![
            c.tenant,
            c.domain,
            name,
            lease.generation,
            reason,
            owner,
            c.now
        ],
    )
    .map_err(sql)?;
    let state = if reopens { "OPEN" } else { "EXPIRED" };
    db.execute(
        "UPDATE human_work_items SET state=?4,claimant=NULL,claim_revision=?5 WHERE tenant_id=?1
        AND domain_id=?2 AND human_work_id=?3",
        params![c.tenant, c.domain, name, state, next],
    )
    .map_err(sql)?;
    shared::release_slot(db, c, name, lease.generation)?;
    Ok(
        json!({"humanWorkRef":r(c,name),"state":state,"ownerRef":r(c,&owner),"reasonCode":reason,
        "releasedClaimRevision":lease.generation.to_string(),"claimRevision":next.to_string()}),
    )
}

pub(crate) fn lease_view(db: &Connection, c: &VerifiedContext, name: &str) -> Result<Value> {
    let h = row(db, c, name)?;
    if !shared::managed_expert(db, c, name)? {
        return Err("NOT_VISIBLE".into());
    }
    let lease = shared::expert_lease(db, c, name)?;
    let w = text(&h, "work")?;
    let owner:String=db.query_row("SELECT owner FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3",
        params![c.tenant,c.domain,oid("owner",&[w])],|row|row.get(0)).map_err(sql)?;
    Ok(
        json!({"humanWorkRef":r(c,name),"workRef":r(c,w),"ownerRef":r(c,&owner),
        "state":h["state"],"notAfter":h["notAfter"],"claimRevision":h["revision"],
        "lease":lease.map(|lease|json!({"holderRef":r(c,&lease.actor),"leaseUntil":lease.until,
            "claimRevision":lease.generation.to_string(),"expired":c.now>=lease.until}))}),
    )
}
pub(crate) fn action_approval(
    db: &Connection,
    c: &VerifiedContext,
    w: &str,
    reference: &str,
    spec: &Value,
) -> Result<bool> {
    let row:Option<(String,Vec<u8>)>=db.query_row("SELECT decision,body FROM human_decisions WHERE tenant_id=?1 AND domain_id=?2 AND decision_id=?3",params![c.tenant,c.domain,reference],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?;
    let Some((decision, body)) = row else {
        return Ok(false);
    };
    let body: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    if action_subject(db, c, w, spec).is_err() {
        return Ok(false);
    }
    Ok(decision == "APPROVE"
        && body["questionType"] == "APPROVE_ACTION"
        && body["workRef"] == r(c, w)
        && qty(&body, "contractRevision")? == contract_version(db, c, w)?
        && body["subject"] == *spec)
}
