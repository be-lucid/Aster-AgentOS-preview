//! Recovery for missing Actions: no synthetic Action identity or EXECUTE path exists here.
use crate::protocol::object_id as oid;
use crate::{
    VerifiedContext,
    actions::enqueue,
    egress::SendGrant,
    protocol::{canonical, hash_bytes},
    work::*,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
type Result<T> = std::result::Result<T, String>;
const SCOPE: &str = "synthetic-account:PURCHASE_SUBMIT";
pub fn permission(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "OpenRecoveryIncident" => "incident.open",
        "BindIncidentRecovery" => "incident.query",
        "AdmitIncidentQuery" => "incident.admit",
        "ObserveIncident" => "incident.observe",
        "RecordIncidentReconciliation" => "incident.reconcile",
        _ => return None,
    })
}
fn incident(
    db: &Connection,
    ctx: &VerifiedContext,
    id: &str,
) -> Result<(String, i64, String, Value)> {
    let (owner,v,scope,window):(String,i64,String,Vec<u8>)=db.query_row("SELECT owner,revision,source_scope,time_window FROM recovery_incidents WHERE tenant_id=?1 AND domain_id=?2 AND incident_id=?3",params![ctx.tenant,ctx.domain,id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).map_err(sql)?;
    Ok((
        owner,
        v,
        scope,
        serde_json::from_slice(&window).map_err(|e| e.to_string())?,
    ))
}
fn recovery(
    db: &Connection,
    ctx: &VerifiedContext,
    id: &str,
    require_active: bool,
) -> Result<(String, String, String, Value)> {
    let (incident,owner,expiry,body):(String,String,String,Vec<u8>)=db.query_row("SELECT incident_id,owner,expires_at,body FROM incident_recovery_bindings WHERE tenant_id=?1 AND domain_id=?2 AND recovery_id=?3",params![ctx.tenant,ctx.domain,id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).map_err(sql)?;
    if require_active && (expiry <= ctx.now || !ctx.active_principals.contains(&owner)) {
        return Err("DENIED".into());
    }
    Ok((
        incident,
        owner,
        expiry,
        serde_json::from_slice(&body).map_err(|e| e.to_string())?,
    ))
}
pub fn execute(db: &Connection, c: &Value, ctx: &VerifiedContext) -> Result<Value> {
    let p = &c["payload"];
    let request = text(c, "requestId")?;
    match text(c, "payloadType")? {
        "OpenRecoveryIncident" => {
            let owner = id(p, "ownerRef")?;
            if !ctx.active_principals.contains(owner) || p["effectScopes"] != json!([SCOPE]) {
                return Err("INVALID_CONTRACT".into());
            }
            if text(&p["timeWindow"], "notBefore")? > text(&p["timeWindow"], "notAfter")? {
                return Err("INVALID_CONTRACT".into());
            }
            let id = oid("incident", &[&ctx.logical_client, request]);
            db.execute(
                "INSERT INTO recovery_incidents VALUES(?1,?2,?3,?4,0,?5,?6,?7)",
                params![
                    ctx.tenant,
                    ctx.domain,
                    id,
                    owner,
                    SCOPE,
                    canonical(&p["timeWindow"])?,
                    canonical(p)?
                ],
            )
            .map_err(sql)?;
            db.execute(
                "INSERT INTO scope_quarantines VALUES(?1,?2,?3,?4)",
                params![ctx.tenant, ctx.domain, SCOPE, id],
            )
            .map_err(sql)?;
            Ok(json!({"incidentRef":r(ctx,&id),"quarantinedScopes":[SCOPE]}))
        }
        "BindIncidentRecovery" => {
            let inc = id(p, "incidentRef")?;
            let (owner, v, scope, window) = incident(db, ctx, inc)?;
            revision(c, "incident", inc, v)?;
            if ctx.principal != owner
                || !ctx.active_principals.contains(&owner)
                || p["sourceScope"] != scope
                || p["queryParameters"]["sourceScope"] != scope
                || p["queryParameters"]["timeWindow"] != window
                || id(&p["queryParameters"], "sourceAccountRef")? != "synthetic-account"
                || id(p, "queryContractRef")? != "synthetic.purchase.incident-query.1"
            {
                return Err("DENIED".into());
            }
            let env = ctx
                .environment_receipts
                .get(id(p, "environmentQualificationRef")?)
                .ok_or("EVIDENCE_REQUIRED")?;
            if env.profile != "DEV_SYNTHETIC" || env.not_after <= ctx.now {
                return Err("EVIDENCE_REQUIRED".into());
            }
            let allocation = id(p, "allocationRef")?;
            let (mut b, av) = budget(db, ctx, allocation)?;
            revision(c, "allocation", allocation, av)?;
            let (dimension,unit,w):(String,String,String)=db.query_row("SELECT dimension,unit,work_id FROM allocations WHERE tenant_id=?1 AND domain_id=?2 AND allocation_id=?3",params![ctx.tenant,ctx.domain,allocation],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?))).map_err(sql)?;
            if dimension != "QUERY" || unit != "TEST_QUERY_UNITS" {
                return Err("INVALID_CONTRACT".into());
            }
            let budget_owner:String=db.query_row("SELECT owner FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3",params![ctx.tenant,ctx.domain,oid("owner",&[&w])],|x|x.get(0)).map_err(sql)?;
            if budget_owner != owner {
                return Err("DENIED".into());
            }
            b.reserve(1)?;
            save_budget(db, ctx, allocation, &b)?;
            let binding = oid("incident-recovery", &[&ctx.logical_client, request]);
            let task = oid("incident-query", &[&ctx.logical_client, request]);
            db.execute(
                "INSERT INTO reservations VALUES(?1,?2,?3,?4,1,0,-1,0,'',NULL,NULL,NULL,NULL,0)",
                params![ctx.tenant, ctx.domain, task, allocation],
            )
            .map_err(sql)?;
            db.execute(
                "INSERT INTO incident_recovery_bindings VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    ctx.tenant,
                    ctx.domain,
                    binding,
                    inc,
                    owner,
                    allocation,
                    task,
                    env.not_after,
                    canonical(p)?
                ],
            )
            .map_err(sql)?;
            enqueue(db, ctx, &oid("prepare", &[&task]), "EGRESS", p)?;
            Ok(
                json!({"incidentRecoveryBindingRef":r(ctx,&binding),"queryTaskId":task,"queryRequestId":request}),
            )
        }
        "AdmitIncidentQuery" => {
            let b = id(p, "incidentRecoveryBindingRef")?;
            let (inc, _, expiry, body) = recovery(db, ctx, b, true)?;
            revision(c, "recoveryBinding", b, 0)?;
            revision(c, "incident", &inc, 0)?;
            let mapping = ctx
                .mapped_requests
                .get(id(p, "mappedQueryRef")?)
                .ok_or("EVIDENCE_REQUIRED")?;
            let expected = json!({"sourceScope":SCOPE,"sourceAccountRef":body["queryParameters"]["sourceAccountRef"],"timeWindow":body["queryParameters"]["timeWindow"]});
            if mapping != &expected || ctx.sender_fence <= 0 || ctx.send_not_after <= ctx.now {
                return Err("INVALID_CONTRACT".into());
            }
            let grant = SendGrant {
                tenant: ctx.tenant.clone(),
                domain: ctx.domain.clone(),
                attempt_id: text(p, "attemptId")?.into(),
                subject_id: inc.clone(),
                purpose: "QUERY".into(),
                sender_fence: ctx.sender_fence,
                mapped_request_digest: hash_bytes(&canonical(mapping)?),
                not_after: ctx
                    .send_not_after
                    .as_str()
                    .min(&expiry)
                    .min(text(c, "deadline")?)
                    .into(),
            };
            db.execute(
                "INSERT INTO attempt_identities VALUES(?1,?2,?3,'INCIDENT')",
                params![ctx.tenant, ctx.domain, grant.attempt_id],
            )
            .map_err(sql)?;
            db.execute(
                "INSERT INTO incident_query_attempts VALUES(?1,?2,?3,?4,?5,'QUERY',?6,?7,?8)",
                params![
                    ctx.tenant,
                    ctx.domain,
                    grant.attempt_id,
                    inc,
                    b,
                    grant.mapped_request_digest,
                    canonical(mapping)?,
                    canonical(&serde_json::to_value(&grant).map_err(|e| e.to_string())?)?
                ],
            )
            .map_err(sql)?;
            enqueue(
                db,
                ctx,
                &oid("send", &[&grant.attempt_id]),
                "EGRESS",
                &serde_json::to_value(&grant).map_err(|e| e.to_string())?,
            )?;
            Ok(
                json!({"attemptRef":r(ctx,&grant.attempt_id),"sendGrantRef":r(ctx,&oid("send-grant",&[&grant.attempt_id]))}),
            )
        }
        "ObserveIncident" => {
            let b = id(p, "incidentRecoveryBindingRef")?;
            // New sends need live authority. An already admitted original query's
            // verified observation must not disappear when that authority expires.
            let (inc, _, _, _) = recovery(db, ctx, b, false)?;
            let attempt = id(p, "attemptRef")?;
            let (subject,binding,digest):(String,String,String)=db.query_row("SELECT incident_id,recovery_id,mapped_digest FROM incident_query_attempts WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3",params![ctx.tenant,ctx.domain,attempt],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(sql)?;
            let observation_id = id(p, "sourceObservationRef")?;
            let observation = ctx
                .source_observations
                .get(observation_id)
                .ok_or("EVIDENCE_REQUIRED")?;
            if subject != inc
                || binding != b
                || observation["attemptId"] != attempt
                || observation["subjectId"] != inc
                || observation["purpose"] != "QUERY"
                || observation["observationId"] != observation_id
                || observation["mappedRequestDigest"] != digest
            {
                return Err("INVALID_CONTRACT".into());
            }
            let rec = oid("reconciliation", &[&ctx.logical_client, request]);
            let body = json!({"observation":observation,"provenLinks":[],"remainingScopes":[SCOPE],"identityReconstructed":false});
            db.execute(
                "INSERT INTO incident_reconciliations VALUES(?1,?2,?3,?4,?5)",
                params![ctx.tenant, ctx.domain, rec, inc, canonical(&body)?],
            )
            .map_err(sql)?;
            Ok(json!({"reconciliationRef":r(ctx,&rec)}))
        }
        "RecordIncidentReconciliation" => reconcile(db, c, ctx),
        _ => Err("UNSUPPORTED".into()),
    }
}
fn reconcile(db: &Connection, c: &Value, ctx: &VerifiedContext) -> Result<Value> {
    let p = &c["payload"];
    let inc = id(p, "incidentRef")?;
    let (owner, v, scope, window) = incident(db, ctx, inc)?;
    revision(c, "incident", inc, v)?;
    if ctx.principal != owner || !ctx.active_principals.contains(&owner) {
        return Err("DENIED".into());
    }
    let refs = p["sourceWitnessRefs"]
        .as_array()
        .ok_or("INVALID_CONTRACT")?;
    if refs.len() != 1 {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let source = text(&refs[0], "objectId")?;
    let proof = ctx.recovery_proofs.get(source).ok_or("EVIDENCE_REQUIRED")?;
    if !ctx.permissions.contains("incident.prove") {
        return Err("DENIED".into());
    }
    if proof.tenant != ctx.tenant
        || proof.domain != ctx.domain
        || proof.generation != ctx.writer_generation
        || proof.verified_at != ctx.now
        || proof.window != window
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let links = p["provenLinks"].as_array().ok_or("INVALID_CONTRACT")?;
    crate::recovery_proof::require_authority_coverage(db, ctx, proof)?;
    let remaining = &p["remainingScopes"];
    if remaining != &json!([]) && remaining != &json!([scope]) {
        return Err("INVALID_CONTRACT".into());
    }
    let mut selected = std::collections::BTreeSet::new();
    let mut resolved = Vec::new();
    for link in links {
        if link["sourceWitnessRef"] != refs[0] {
            return Err("PROOF_IDENTITY_MISMATCH".into());
        }
        let name = id(link, "originalIdentityRef")?;
        if !selected.insert(name.to_owned()) {
            return Err("PROOF_IDENTITY_MISMATCH".into());
        }
        let entry = proof
            .entries
            .iter()
            .find(|e| {
                e.identity == link["originalIdentityRef"] && e.digest == link["identityDigest"]
            })
            .ok_or("PROOF_IDENTITY_MISMATCH")?;
        let exists:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3)",params![ctx.tenant,ctx.domain,name],|r|r.get(0)).map_err(sql)?;
        if exists {
            return Err("ORIGINAL_ACTION_EXISTS_QUERY_ORIGINAL".into());
        }
        let claimed: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM effect_claims WHERE tenant_id=?1 AND business_key=?2)",
                params![ctx.tenant, entry.key],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if claimed {
            return Err("DISPUTED".into());
        }
        let allocation = oid("allocation", &[&entry.work, "PURCHASE", "TEST_CNY_FEN"]);
        let work_owner: String = db
            .query_row(
                "SELECT owner FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",
                params![ctx.tenant, ctx.domain, entry.work],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if work_owner != owner {
            return Err("DENIED".into());
        }
        let digest = canonical(&entry.digest)?;
        let old:Option<(String,Vec<u8>,String,i64)>=db.query_row("SELECT identity_ref,identity_digest,allocation_id,amount FROM incident_imports WHERE tenant_id=?1 AND source_account='synthetic-account' AND business_key=?2",params![ctx.tenant,entry.key],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(sql)?;
        if let Some(old) = old {
            if old
                != (
                    name.to_owned(),
                    digest.clone(),
                    allocation.clone(),
                    entry.amount,
                )
            {
                return Err("DISPUTED".into());
            }
        } else {
            let (mut budget, _) = budget(db, ctx, &allocation)?;
            budget.apply_charge(entry.amount, 0)?;
            save_budget(db, ctx, &allocation, &budget)?;
            db.execute("INSERT INTO incident_imports VALUES(?1,?2,'synthetic-account',?3,?4,?5,?6,?7,?8,?9)",params![ctx.tenant,ctx.domain,entry.key,inc,name,digest,allocation,entry.amount,canonical(&json!({"identity":entry.identity,"identityDigest":entry.digest,"outcome":entry.outcome,"proofDigest":proof.digest,"sourceEvidence":proof.evidence}))?]).map_err(sql)?;
        }
        resolved.push(json!({"identityRef":entry.identity,"businessKey":entry.key,"outcome":entry.outcome,"amount":entry.amount.to_string()}));
    }
    if remaining == &json!([]) && selected.len() != proof.entries.len() {
        return Err("INCOMPLETE_SOURCE_COVERAGE".into());
    }
    let rec = oid(
        "reconciliation",
        &[&ctx.logical_client, text(c, "requestId")?],
    );
    db.execute("INSERT INTO incident_reconciliations VALUES(?1,?2,?3,?4,?5)",params![ctx.tenant,ctx.domain,rec,inc,canonical(&json!({"provenLinks":links,"remainingScopes":remaining,"proofDigest":proof.digest,"sourceEvidence":proof.evidence,"resolved":resolved,"identityReconstructed":false,"identityLinked":true}))?]).map_err(sql)?;
    if remaining == &json!([]) {
        db.execute("DELETE FROM scope_quarantines WHERE tenant_id=?1 AND domain_id=?2 AND effect_scope=?3 AND incident_id=?4",params![ctx.tenant,ctx.domain,scope,inc]).map_err(sql)?;
    }
    db.execute("UPDATE recovery_incidents SET revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND incident_id=?3",params![ctx.tenant,ctx.domain,inc]).map_err(sql)?;
    Ok(json!({"reconciliationRef":r(ctx,&rec)}))
}
pub fn recheck(db: &Connection, ctx: &VerifiedContext, g: &SendGrant) -> Result<()> {
    if !ctx.permissions.contains("incident.admit")
        || g.purpose != "QUERY"
        || g.sender_fence != ctx.sender_fence
        || g.not_after <= ctx.now
    {
        return Err("DENIED".into());
    }
    let stored = crate::recovery::stored_grant(db, ctx, &g.attempt_id)?;
    if canonical(&serde_json::to_value(&stored).map_err(|e| e.to_string())?)?
        != canonical(&serde_json::to_value(g).map_err(|e| e.to_string())?)?
    {
        return Err("DENIED".into());
    }
    let binding:String=db.query_row("SELECT recovery_id FROM incident_query_attempts WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3",params![ctx.tenant,ctx.domain,g.attempt_id],|x|x.get(0)).map_err(sql)?;
    recovery(db, ctx, &binding, true)?;
    Ok(())
}
