//! Resource commands executed in the host savepoint; all quantities have dimension/unit.
use crate::protocol::object_id as oid;
use crate::{
    Budget, Reservation, VerifiedContext,
    protocol::{canonical, hash_bytes, quantity},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
type Result<T> = std::result::Result<T, String>;
type UsageRow = (
    String,
    i64,
    i64,
    i64,
    bool,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
);
type RootGrantRow = (String, String, i64, String, String, String, String);
pub(crate) fn sql(e: rusqlite::Error) -> String {
    if let rusqlite::Error::SqliteFailure(ref failure, _) = e {
        match failure.extended_code {
            1555 | 2067 => return "CONFLICT_HELD".into(),
            787 | 275 | 1299 => return "INVALID_CONTRACT".into(),
            _ => {}
        }
    }
    format!("STORAGE_ERROR:{e}")
}
pub(crate) fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().ok_or_else(|| format!("INVALID_CONTRACT:{k}"))
}
pub(crate) fn id<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    text(&v[k], "objectId")
}
pub(crate) fn qty(v: &Value, k: &str) -> Result<i64> {
    quantity(text(v, k)?)
}
pub(crate) fn r(ctx: &VerifiedContext, id: &str) -> Value {
    json!({"tenantId":ctx.tenant,"authorityDomain":ctx.domain,"objectId":id})
}
pub(crate) fn revision(c: &Value, key: &str, object: &str, actual: i64) -> Result<()> {
    let v = &c["expectedVersions"][key];
    if v["ref"]["objectId"] != object || qty(v, "revision")? != actual {
        return Err("VERSION_CONFLICT".into());
    }
    Ok(())
}
fn evidence(ctx: &VerifiedContext, reference: &str) -> Result<()> {
    if !ctx.verified_evidence.contains(reference) {
        return Err("EVIDENCE_REQUIRED".into());
    }
    Ok(())
}
fn approved_payload(ctx: &VerifiedContext, p: &Value, key: &str) -> Result<()> {
    let reference = id(p, key)?;
    evidence(ctx, reference)?;
    let mut approved = p.clone();
    approved
        .as_object_mut()
        .ok_or("INVALID_CONTRACT")?
        .remove(key);
    let actual = hash_bytes(&canonical(&approved)?);
    if ctx.approved_payloads.get(reference) != Some(&actual) {
        return Err("EVIDENCE_REQUIRED".into());
    }
    Ok(())
}
pub(crate) fn budget(
    db: &Connection,
    ctx: &VerifiedContext,
    allocation: &str,
) -> Result<(Budget, i64)> {
    db.query_row("SELECT approved,charged,outstanding,child_net,overrun,revision FROM allocations WHERE tenant_id=?1 AND domain_id=?2 AND allocation_id=?3",
        params![ctx.tenant,ctx.domain,allocation],|x|Ok((Budget{approved:x.get(0)?,charged:x.get(1)?,outstanding:x.get(2)?,child_net:x.get(3)?,overrun:x.get(4)?},x.get(5)?))).map_err(sql)
}
pub(crate) fn save_budget(
    db: &Connection,
    ctx: &VerifiedContext,
    allocation: &str,
    b: &Budget,
) -> Result<()> {
    db.execute("UPDATE allocations SET approved=?4,charged=?5,outstanding=?6,child_net=?7,overrun=?8,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND allocation_id=?3",
        params![ctx.tenant,ctx.domain,allocation,b.approved,b.charged,b.outstanding,b.child_net,b.overrun]).map_err(sql)?;
    Ok(())
}
pub(crate) fn work(
    db: &Connection,
    ctx: &VerifiedContext,
    w: &str,
) -> Result<(String, i64, Value)> {
    db.query_row("SELECT w.commitment,w.revision,c.body FROM work_items w JOIN work_contracts c ON c.tenant_id=w.tenant_id AND c.domain_id=w.domain_id AND c.work_id=w.work_id AND c.revision=w.contract_revision WHERE w.tenant_id=?1 AND w.domain_id=?2 AND w.work_id=?3",
        params![ctx.tenant,ctx.domain,w],|row|{let b:Vec<u8>=row.get(2)?; Ok((row.get(0)?,row.get(1)?,b))}).map_err(sql)
        .and_then(|(m,v,b)|Ok((m,v,serde_json::from_slice(&b).map_err(|e|e.to_string())?)))
}
pub(crate) fn work_capacity(db: &Connection, ctx: &VerifiedContext) -> Result<bool> {
    let active: i64 = db.query_row("SELECT count(*) FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND commitment<>'CLOSED'",
        params![ctx.tenant,ctx.domain], |row| row.get(0)).map_err(sql)?;
    Ok(active < 32)
}

pub(crate) fn create_work(
    db: &Connection,
    ctx: &VerifiedContext,
    w: &str,
    parent: Option<&str>,
    kind: &str,
    contract: &Value,
) -> Result<()> {
    if !work_capacity(db, ctx)? {
        return Err("CAPACITY_EXCEEDED".into());
    }
    let owner = id(contract, "ownerRef")?;
    if !ctx.active_principals.contains(owner) {
        return Err("DENIED".into());
    }
    if text(contract, "deadline")? <= ctx.now.as_str() {
        return Err("DEADLINE_EXCEEDED".into());
    }
    db.execute(
        "INSERT INTO work_items VALUES(?1,?2,?3,?4,?5,?6,'ACCEPTED',0,0)",
        params![ctx.tenant, ctx.domain, w, parent, kind, owner],
    )
    .map_err(sql)?;
    let body = canonical(contract)?;
    db.execute(
        "INSERT INTO work_contracts VALUES(?1,?2,?3,0,?4,?5)",
        params![ctx.tenant, ctx.domain, w, hash_bytes(&body), body],
    )
    .map_err(sql)?;
    db.execute(
        "INSERT INTO obligations VALUES(?1,?2,?3,?4,?5,'OPEN',0)",
        params![ctx.tenant, ctx.domain, oid("owner", &[w]), w, owner],
    )
    .map_err(sql)?;
    Ok(())
}

pub(crate) fn accept_root_work(db: &Connection, c: &Value, ctx: &VerifiedContext) -> Result<Value> {
    let p = &c["payload"];
    let w = text(p, "workId")?;
    let contract = &p["contract"];
    // D5 adopts explicit owned inputs in this same Work transaction.
    create_work(db, ctx, w, None, "WORK", contract)?;
    crate::product::adopt(db, c, ctx, w)?;
    let mut allocations = Vec::new();
    for grant_ref in p["rootAllocationRefs"]
        .as_array()
        .ok_or("INVALID_CONTRACT")?
    {
        let grant = text(grant_ref, "objectId")?;
        let rows:Vec<RootGrantRow>=db.prepare("SELECT dimension,unit,amount,beneficiary,expires_at,state,purpose FROM root_grants WHERE tenant_id=?1 AND domain_id=?2 AND grant_id=?3").map_err(sql)?
            .query_map(params![ctx.tenant,ctx.domain,grant],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?,x.get(4)?,x.get(5)?,x.get(6)?))).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
        if rows.is_empty() {
            return Err("INVALID_CONTRACT".into());
        }
        for (dim, unit, amount, beneficiary, expiry, state, purpose) in rows {
            if purpose != text(contract, "purpose")? {
                return Err("DENIED".into());
            }
            if state != "UNBOUND"
                || expiry <= ctx.now
                || beneficiary != id(contract, "ownerRef")?
            {
                return Err("CONFLICT_HELD".into());
            }
            let limits = contract["resourceLimits"]
                .as_array()
                .ok_or("INVALID_CONTRACT")?;
            if !limits.iter().any(|l| {
                l["dimension"] == dim
                    && l["unit"] == unit
                    && l["amount"]
                        .as_str()
                        .and_then(|s| crate::protocol::quantity(s).ok())
                        == Some(amount)
            }) {
                return Err("INVALID_CONTRACT".into());
            }
            let allocation = oid("allocation", &[w, &dim, &unit]);
            db.execute(
                "INSERT INTO allocations VALUES(?1,?2,?3,?4,NULL,?5,?6,?7,0,0,0,0,0)",
                params![ctx.tenant, ctx.domain, allocation, w, dim, unit, amount],
            )
            .map_err(sql)?;
            db.execute(
                "INSERT INTO allocation_grant_origins VALUES(?1,?2,?3,?4,?5,?6)",
                params![ctx.tenant, ctx.domain, allocation, grant, dim, unit],
            )
            .map_err(sql)?;
            allocations.push(r(ctx, &allocation));
        }
        db.execute("UPDATE root_grants SET state='BOUND',bound_work=?4,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND grant_id=?3 AND state='UNBOUND'",params![ctx.tenant,ctx.domain,grant,w]).map_err(sql)?;
    }
    if allocations.is_empty() {
        return Err("EVIDENCE_REQUIRED".into());
    }
    if allocations.len()
        != contract["resourceLimits"]
            .as_array()
            .ok_or("INVALID_CONTRACT")?
            .len()
    {
        return Err("INVALID_CONTRACT".into());
    }
    Ok(
        json!({"workRef":r(ctx,w),"contractRef":r(ctx,&oid("contract",&[w,"0"])),"allocationRefs":allocations}),
    )
}

fn amend_purchase_deadline(db: &Connection, command: &Value, ctx: &VerifiedContext) -> Result<Value> {
    let payload = &command["payload"];
    let work_id = id(payload, "workRef")?;
    crate::authority::write_work(db, ctx, work_id, "work.amend")?;
    let (state, work_revision, mut current) = work(db, ctx, work_id)?;
    if current["purpose"] != "synthetic-purchase-s2" || state != "ACCEPTED" {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    let old: i64 = db.query_row("SELECT contract_revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",
        params![ctx.tenant,ctx.domain,work_id], |row| row.get(0)).map_err(sql)?;
    revision(command, "work", work_id, work_revision)?;
    revision(command, "contract", &oid("contract", &[work_id, &old.to_string()]), old)?;
    let previous = text(&current, "deadline")?.to_owned();
    let deadline = text(&payload["newContract"], "deadline")?;
    crate::requalification::instant(deadline)?;
    current["deadline"] = json!(deadline);
    if &current != &payload["newContract"] || deadline <= ctx.now.as_str() || deadline >= previous.as_str() {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    let impact_basis = hash_bytes(&canonical(&json!({"payload":payload,"versions":command["expectedVersions"]}))?);
    if ctx.approved_payloads.get(&oid("amend-approval", &[work_id])) != Some(&impact_basis) {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let bindings = db.prepare("SELECT binding_id FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3
        AND admission<>'RETIRED' ORDER BY binding_id").map_err(sql)?
        .query_map(params![ctx.tenant,ctx.domain,work_id], |row| row.get::<_,String>(0)).map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>().map_err(sql)?;
    if bindings.iter().any(|binding| !payload["affectedRefs"].as_array().is_some_and(|refs| refs.contains(&r(ctx,binding)))) {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let next = old + 1;
    let bytes = canonical(&current)?;
    db.execute("INSERT INTO work_contracts VALUES(?1,?2,?3,?4,?5,?6)",
        params![ctx.tenant,ctx.domain,work_id,next,hash_bytes(&bytes),bytes]).map_err(sql)?;
    db.execute("UPDATE work_items SET contract_revision=?4,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",
        params![ctx.tenant,ctx.domain,work_id,next]).map_err(sql)?;
    db.execute("UPDATE run_bindings SET admission='FENCED',desired_mode='STOP',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2
        AND work_id=?3 AND admission<>'RETIRED'", params![ctx.tenant,ctx.domain,work_id]).map_err(sql)?;
    for binding in &bindings {
        crate::actions::enqueue(db, ctx, &oid("amend-stop", &[binding, &next.to_string()]), "SUPERVISOR",
            &json!({"bindingRef":r(ctx,binding),"mode":"STOP","reason":"CONTRACT_AMENDED"}))?;
    }
    let impact = oid("contract-impact", &[work_id, &next.to_string()]);
    crate::runtime_state::audit(db, ctx, "CONTRACT_AMENDED", &impact,
        &json!({"workRef":r(ctx,work_id),"oldRevision":old.to_string(),"newRevision":next.to_string(),"basisDigest":impact_basis,
            "fencedBindings":bindings}))?;
    Ok(json!({"contractRef":r(ctx,&oid("contract",&[work_id,&next.to_string()])),"impactRef":r(ctx,&impact)}))
}

pub fn permission(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "GrantRootResources" => "resource.grant",
        "AcceptWork" => "work.accept",
        "AmendContract" => "work.amend",
        "AllocateChild" => "parent.delegate",
        "ReturnAllocation" => "resource.return",
        "RecordUsage" => "usage.observe",
        "CloseWork" => "work.close",
        "TransferObligation" => "obligation.transfer",
        "AdoptGrant" => "grant.adopt",
        "AdoptRevocation" => "revoke.adopt",
        _ => {
            return crate::product::permission(kind)
                .or_else(|| crate::runtime_state::permission(kind))
                .or_else(|| crate::actions::permission(kind));
        }
    })
}

pub fn execute(db: &Connection, c: &Value, ctx: &VerifiedContext) -> Result<Value> {
    execute_with_reference(db, c, ctx, &[])
}

pub(crate) fn execute_with_reference(db: &Connection, c: &Value, ctx: &VerifiedContext, registrations: &[crate::reference_bridge::Registration]) -> Result<Value> {
    let p = &c["payload"];
    let request = text(c, "requestId")?;
    match text(c, "payloadType")? {
        "AmendContract" => amend_purchase_deadline(db, c, ctx),
        "AdoptGrant" | "AdoptRevocation" => crate::authority::execute(db, c, ctx),
        "GrantRootResources" => {
            approved_payload(ctx, p, "approvalRef")?;
            let scope = id(p, "resourceScopeRef")?;
            crate::standing_admission::guard_budget(db, ctx, scope)?;
            let beneficiary = id(p, "beneficiaryRef")?;
            if !ctx.active_principals.contains(beneficiary)
                || text(p, "expiresAt")? <= ctx.now.as_str()
            {
                return Err("DENIED".into());
            }
            let resources = p["resources"].as_array().ok_or("INVALID_CONTRACT")?;
            if resources.is_empty() {
                return Err("INVALID_CONTRACT".into());
            }
            let grant = text(p, "grantId")?;
            for res in resources {
                let (dim, unit, amount) = (
                    text(res, "dimension")?,
                    text(res, "unit")?,
                    qty(res, "amount")?,
                );
                if amount == 0 {
                    return Err("INVALID_CONTRACT".into());
                }
                let (available,version):(i64,i64)=db.query_row("SELECT available,revision FROM resource_scopes WHERE tenant_id=?1 AND domain_id=?2 AND scope_id=?3 AND dimension=?4 AND unit=?5",
                    params![ctx.tenant,ctx.domain,scope,dim,unit],|x|Ok((x.get(0)?,x.get(1)?))).map_err(sql)?;
                revision(c, "resourceScope", scope, version)?;
                if amount > available {
                    return Err("QUOTA_EXCEEDED".into());
                }
                db.execute(
                    "INSERT INTO root_grants VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,'UNBOUND',NULL,0)",
                    params![
                        ctx.tenant,
                        ctx.domain,
                        grant,
                        dim,
                        unit,
                        scope,
                        beneficiary,
                        amount,
                        text(p, "expiresAt")?,
                        text(p, "purpose")?
                    ],
                )
                .map_err(sql)?;
                db.execute("UPDATE resource_scopes SET available=available-?6,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND scope_id=?3 AND dimension=?4 AND unit=?5",
                    params![ctx.tenant,ctx.domain,scope,dim,unit,amount]).map_err(sql)?;
            }
            Ok(json!({"rootAllocationRefs":[r(ctx,grant)]}))
        }
        "AcceptWork" => {
            crate::standing_admission::guard_legacy(db, ctx, p)?;
            accept_root_work(db, c, ctx)
        }
        "AllocateChild" => {
            crate::authority::write_work(db, ctx, id(p, "parentRef")?, "parent.delegate")?;
            crate::authority::business_deadline(db, ctx, id(p, "parentRef")?)?;
            let parent = id(p, "parentRef")?;
            let (mode, v, parent_contract) = work(db, ctx, parent)?;
            revision(c, "parent", parent, v)?;
            revision(c, "contract", &oid("contract", &[parent, "0"]), 0)?;
            if mode != "ACCEPTED" {
                return Err("VERSION_CONFLICT".into());
            }
            let children:i64=db.query_row("SELECT count(*) FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND parent_id=?3",params![ctx.tenant,ctx.domain,parent],|x|x.get(0)).map_err(sql)?;
            let max_children = qty(&parent_contract["delegationScope"], "maxChildren")?
                .min(qty(&parent_contract["adaptiveBounds"], "maxChildren")?)
                .min(8);
            let depth:i64=db.query_row("WITH RECURSIVE ancestors(work_id,parent_id,depth) AS (SELECT work_id,parent_id,0 FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 UNION ALL SELECT w.work_id,w.parent_id,a.depth+1 FROM work_items w JOIN ancestors a ON w.work_id=a.parent_id WHERE w.tenant_id=?1 AND w.domain_id=?2) SELECT max(depth) FROM ancestors",params![ctx.tenant,ctx.domain,parent],|x|x.get(0)).map_err(sql)?;
            if children >= max_children
                || depth
                    >= qty(&parent_contract["delegationScope"], "maxDepth")?
                        .min(qty(&parent_contract["adaptiveBounds"], "maxChildDepth")?)
                        .min(2)
            {
                return Err("QUOTA_EXCEEDED".into());
            }
            approved_payload(ctx, p, "narrowGrantRef")?;
            let contract = &p["contract"];
            if contract["purpose"] != parent_contract["purpose"] {
                return Err("DENIED".into());
            }
            let allowed = &parent_contract["delegationScope"]["allowedPrincipals"]
                .as_array()
                .ok_or("INVALID_CONTRACT")?;
            if !contract["delegationScope"]["allowedPrincipals"]
                .as_array()
                .ok_or("INVALID_CONTRACT")?
                .iter()
                .all(|principal| allowed.contains(principal))
            {
                return Err("DENIED".into());
            }
            for (section, keys) in [
                ("delegationScope", &["maxDepth", "maxChildren"][..]),
                (
                    "adaptiveBounds",
                    &[
                        "maxCandidates",
                        "maxNoProgressRounds",
                        "maxChildDepth",
                        "maxChildren",
                    ][..],
                ),
            ] {
                for key in keys {
                    if qty(&contract[section], key)? > qty(&parent_contract[section], key)? {
                        return Err("DENIED".into());
                    }
                }
            }
            if !parent_contract["delegationScope"]["allowedPrincipals"]
                .as_array()
                .ok_or("INVALID_CONTRACT")?
                .contains(&contract["ownerRef"])
            {
                return Err("DENIED".into());
            }
            for scope in ["dataScope", "toolScope", "modelScope"] {
                for key in ["allowedRefs", "purposes"] {
                    let allowed = parent_contract[scope][key]
                        .as_array()
                        .ok_or("INVALID_CONTRACT")?;
                    if !contract[scope][key]
                        .as_array()
                        .ok_or("INVALID_CONTRACT")?
                        .iter()
                        .all(|x| allowed.contains(x))
                    {
                        return Err("DENIED".into());
                    }
                }
            }
            if text(contract, "deadline")? > text(&parent_contract, "deadline")? {
                return Err("DENIED".into());
            }
            if p["resources"] != contract["resourceLimits"]
                || p["resources"]
                    .as_array()
                    .ok_or("INVALID_CONTRACT")?
                    .is_empty()
            {
                return Err("INVALID_CONTRACT".into());
            }
            let child = text(p, "childId")?;
            create_work(db, ctx, child, Some(parent), text(p, "kind")?, contract)?;
            for res in p["resources"].as_array().ok_or("INVALID_CONTRACT")? {
                let (dim, unit, amount) = (
                    text(res, "dimension")?,
                    text(res, "unit")?,
                    qty(res, "amount")?,
                );
                let parent_allocation = oid("allocation", &[parent, dim, unit]);
                let (mut b, _) = budget(db, ctx, &parent_allocation)?;
                b.allocate(amount)?;
                save_budget(db, ctx, &parent_allocation, &b)?;
                let child_allocation = oid("allocation", &[child, dim, unit]);
                db.execute(
                    "INSERT INTO allocations VALUES(?1,?2,?3,?4,?5,?6,?7,?8,0,0,0,0,0)",
                    params![
                        ctx.tenant,
                        ctx.domain,
                        child_allocation,
                        child,
                        parent_allocation,
                        dim,
                        unit,
                        amount
                    ],
                )
                .map_err(sql)?;
            }
            db.execute("UPDATE work_items SET revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![ctx.tenant,ctx.domain,parent]).map_err(sql)?;
            Ok(
                json!({"childRef":r(ctx,child),"transferRef":r(ctx,&oid("allocate",&[&ctx.logical_client,request]))}),
            )
        }
        "ReturnAllocation" => {
            let a = id(p, "allocationRef")?;
            let w:String=db.query_row("SELECT work_id FROM allocations WHERE tenant_id=?1 AND domain_id=?2 AND allocation_id=?3",params![ctx.tenant,ctx.domain,a],|r|r.get(0)).map_err(sql)?;
            crate::authority::write_work(db, ctx, &w, "resource.return")?;
            crate::skill_trial::standing_wait::guard_return(db,ctx,&w,a)?;
            let amount = qty(p, "amount")?;
            let (mut child, v) = budget(db, ctx, a)?;
            revision(c, "allocation", a, v)?;
            let parent:Option<String>=db.query_row("SELECT parent_id FROM allocations WHERE tenant_id=?1 AND domain_id=?2 AND allocation_id=?3",params![ctx.tenant,ctx.domain,a],|x|x.get(0)).map_err(sql)?;
            if amount <= 0 || amount > child.available() {
                return Err("EVIDENCE_REQUIRED".into());
            }
            for e in p["finalityEvidenceRefs"]
                .as_array()
                .ok_or("INVALID_CONTRACT")?
            {
                evidence(ctx, text(e, "objectId")?)?;
            }
            if let Some(parent) = parent {
                let (mut b, _) = budget(db, ctx, &parent)?;
                if amount > b.child_net {
                    return Err("INVALID_CONTRACT".into());
                }
                b.child_net -= amount;
                save_budget(db, ctx, &parent, &b)?;
            } else {
                let (scope,dim,unit):(String,String,String)=db.query_row("SELECT g.scope_id,g.dimension,g.unit FROM allocation_grant_origins o JOIN root_grants g ON g.tenant_id=o.tenant_id AND g.domain_id=o.domain_id AND g.grant_id=o.grant_id AND g.dimension=o.dimension AND g.unit=o.unit WHERE o.tenant_id=?1 AND o.domain_id=?2 AND o.allocation_id=?3 AND g.state='BOUND'",params![ctx.tenant,ctx.domain,a],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?))).map_err(sql)?;
                let applied=db.execute("UPDATE resource_scopes SET available=available+?6,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND scope_id=?3 AND dimension=?4 AND unit=?5 AND available<=approved-?6",params![ctx.tenant,ctx.domain,scope,dim,unit,amount]).map_err(sql)?;
                if applied != 1 {
                    return Err("EVIDENCE_REQUIRED".into());
                }
            }
            child.approved -= amount;
            save_budget(db, ctx, a, &child)?;
            let return_id = oid("return", &[&ctx.logical_client, request]);
            db.execute(
                "INSERT INTO allocation_returns VALUES(?1,?2,?3,?4,?5)",
                params![ctx.tenant, ctx.domain, return_id, a, amount],
            )
            .map_err(sql)?;
            Ok(json!({"returnRef":r(ctx,&return_id),"remainingAmount":child.approved.to_string()}))
        }
        "RecordUsage" => {
            evidence(ctx, id(p, "evidenceRef")?)?;
            if ctx.meter_observations.get(id(p, "evidenceRef")?) != Some(p) {
                return Err("EVIDENCE_REQUIRED".into());
            }
            crate::native_model_budget::validate_usage(db, ctx, p)?;
            let reservation = id(p, "billableInvocationRef")?;
            let (allocation,maximum,confirmed,source_revision,finality,last_digest,meter,account,stream):
                UsageRow=db.query_row(
                "SELECT allocation_id,maximum,confirmed,source_revision,finality,last_digest,meter,account,stream FROM reservations WHERE tenant_id=?1 AND domain_id=?2 AND reservation_id=?3",
                params![ctx.tenant,ctx.domain,reservation],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?,x.get(4)?,x.get(5)?,x.get(6)?,x.get(7)?,x.get(8)?))).map_err(sql)?;
            let met = id(p, "meterAuthority")?;
            let w:String=db.query_row("SELECT work_id FROM allocations WHERE tenant_id=?1 AND domain_id=?2 AND allocation_id=?3",params![ctx.tenant,ctx.domain,allocation],|r|r.get(0)).map_err(sql)?;
            let original_replay = if ctx.permissions.contains("usage.observe.original") {
                let adoption = crate::original_finance::authorize(db,c,ctx,p,&allocation,&w)?;
                if !crate::purchase_s2::profile(db,ctx,&w)? {return Err("ORIGINAL_FINANCIAL_PROFILE_REQUIRED".into());}
                adoption == crate::original_finance::Adoption::Replay
            } else {
                crate::authority::write_work(db, ctx, &w, "usage.observe")?;
                if crate::original_finance::enrolled(db,ctx,reservation)? {return Err("SIGNED_ORIGINAL_BILL_REQUIRED".into());}
                if c["expectedVersions"].get("obligation").is_some() {
                    let primary=oid("owner",&[&w]);
                    let ov:i64=db.query_row("SELECT revision FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3",params![ctx.tenant,ctx.domain,primary],|r|r.get(0)).map_err(sql)?;
                    revision(c,"obligation",&primary,ov)?;
                }
                false
            };
            crate::purchase_s2::check_bill(db,ctx,&w,reservation,p)?;
            let acc = id(p, "accountRef")?;
            let st = text(p, "streamId")?;
            if meter.as_deref().is_some_and(|x| x != met)
                || account.as_deref().is_some_and(|x| x != acc)
                || stream.as_deref().is_some_and(|x| x != st)
            {
                return Err("INVALID_CONTRACT".into());
            }
            let (dim,unit):(String,String)=db.query_row("SELECT dimension,unit FROM allocations WHERE tenant_id=?1 AND domain_id=?2 AND allocation_id=?3",params![ctx.tenant,ctx.domain,allocation],|x|Ok((x.get(0)?,x.get(1)?))).map_err(sql)?;
            if p["resourceDimension"] != dim || p["unit"] != unit {
                return Err("INVALID_CONTRACT".into());
            }
            let body = canonical(p)?;
            let digest = hash_bytes(&body);
            let rev = qty(p, "revision")?;
            let prior:Option<String>=db.query_row("SELECT fingerprint FROM usage_observations WHERE tenant_id=?1 AND domain_id=?2 AND meter=?3 AND account=?4 AND stream=?5 AND record_id=?6 AND revision=?7",
                params![ctx.tenant,ctx.domain,met,acc,st,text(p,"recordId")?,rev],|x|x.get(0)).optional().map_err(sql)?;
            if prior.as_ref().is_some_and(|x| x != &digest) {
                return Err("DISPUTED".into());
            }
            let mut record = Reservation {
                maximum,
                confirmed,
                revision: source_revision,
                finality,
                last_digest,
            };
            let usage_id = oid(
                "usage",
                &[met, acc, st, text(p, "recordId")?, text(p, "revision")?],
            );
            let mode = text(p, "mode")?;
            let state_body:Option<Vec<u8>>=db.query_row("SELECT body FROM usage_meter_states WHERE tenant_id=?1 AND domain_id=?2 AND reservation_id=?3",params![ctx.tenant,ctx.domain,reservation],|x|x.get(0)).optional().map_err(sql)?;
            let mut state = if let Some(body) = state_body {
                serde_json::from_slice::<crate::metering::MeterStream>(&body)
                    .map_err(|e| e.to_string())?
            } else if record.revision >= 0 {
                // Preserve the original receipt when importing the earlier cumulative-only draft.
                let mut old = None;
                let mut statement=db.prepare("SELECT body FROM facts WHERE tenant_id=?1 AND domain_id=?2 ORDER BY commit_seq DESC").map_err(sql)?;
                let bodies = statement
                    .query_map(params![ctx.tenant, ctx.domain], |x| x.get::<_, Vec<u8>>(0))
                    .map_err(sql)?;
                for body in bodies {
                    let fact: Value =
                        serde_json::from_slice(&body.map_err(sql)?).map_err(|e| e.to_string())?;
                    if fact["command"]["payloadType"] == "RecordUsage"
                        && hash_bytes(&canonical(&fact["command"]["payload"])?)
                            == record.last_digest
                        && fact["result"]["status"] == "COMMITTED"
                    {
                        old = Some(fact);
                        break;
                    }
                }
                let old = old.ok_or("EVIDENCE_REQUIRED")?;
                let old_p = &old["command"]["payload"];
                let old_receipt = id(&old["result"]["result"], "usageRef")?;
                let mut seed = crate::metering::MeterStream::new("CUMULATIVE");
                seed.observe(&crate::metering::MeterObservation {
                    mode: "CUMULATIVE",
                    record: text(old_p, "recordId")?,
                    revision: record.revision,
                    amount: record.confirmed,
                    finality: record.finality,
                    digest: &record.last_digest,
                    receipt: old_receipt,
                    correction_of: None,
                })?;
                seed
            } else {
                crate::metering::MeterStream::new(mode)
            };
            if original_replay {
                // An identical signed head can return the settled receipt only
                // when the reservation, meter and immutable charge agree.
                let meter_matches = state.mode == mode && state.finality == record.finality
                    && state.cumulative.as_ref().is_some_and(|head| {
                        head.revision == rev && head.digest == digest && head.receipt == usage_id
                    });
                if prior.as_deref() != Some(digest.as_str()) || source_revision != rev
                    || record.last_digest != digest || !meter_matches {
                    return Err("ORIGINAL_FINANCIAL_LEDGER_HEAD_REQUIRED".into());
                }
                let charge_exists: bool = db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM usage_charge_entries
                      WHERE tenant_id=?1 AND domain_id=?2 AND reservation_id=?3 AND usage_id=?4 AND body=?5)",
                    params![ctx.tenant, ctx.domain, reservation, usage_id, body],
                    |row| row.get(0),
                ).map_err(sql)?;
                if !charge_exists {
                    return Err("ORIGINAL_FINANCIAL_LEDGER_HEAD_REQUIRED".into());
                }
                let (current, _) = budget(db, ctx, &allocation)?;
                return Ok(json!({"usageRef":r(ctx,&usage_id),"charged":current.charged.to_string(),
                                 "outstandingReserve":current.outstanding.to_string(),"overrun":current.overrun}));
            }
            let before_total = state.recognized;
            let (delta, refund) = state.observe(&crate::metering::MeterObservation {
                mode,
                record: text(p, "recordId")?,
                revision: rev,
                amount: qty(p, "amount")?,
                finality: p["finalFlag"].as_bool().ok_or("INVALID_CONTRACT")?,
                digest: &digest,
                receipt: &usage_id,
                correction_of: p
                    .get("correctionOf")
                    .map(|x| text(x, "objectId"))
                    .transpose()?,
            })?;
            let before_reserve = record.outstanding();
            record.confirmed = record
                .confirmed
                .checked_add(delta)
                .ok_or("INVALID_CONTRACT")?;
            record.finality = state.finality;
            let released = before_reserve - record.outstanding();
            let (mut b, _) = budget(db, ctx, &allocation)?;
            b.apply_charge(delta, released)?;
            save_budget(db, ctx, &allocation, &b)?;
            db.execute("UPDATE reservations SET confirmed=?4,source_revision=?5,finality=?6,last_digest=?7,meter=?8,account=?9,stream=?10,mode=?11,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND reservation_id=?3",
                params![ctx.tenant,ctx.domain,reservation,record.confirmed,record.revision.max(rev),record.finality,digest,met,acc,st,mode]).map_err(sql)?;
            db.execute("INSERT INTO usage_meter_states VALUES(?1,?2,?3,?4) ON CONFLICT(tenant_id,domain_id,reservation_id) DO UPDATE SET body=excluded.body",params![ctx.tenant,ctx.domain,reservation,canonical(&serde_json::to_value(&state).map_err(|e|e.to_string())?)?]).map_err(sql)?;
            db.execute(
                "INSERT OR IGNORE INTO usage_charge_entries VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    ctx.tenant,
                    ctx.domain,
                    usage_id,
                    reservation,
                    delta,
                    refund,
                    before_total,
                    state.recognized,
                    body
                ],
            )
            .map_err(sql)?;
            db.execute(
                "INSERT OR IGNORE INTO usage_observations VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    ctx.tenant,
                    ctx.domain,
                    met,
                    acc,
                    st,
                    text(p, "recordId")?,
                    rev,
                    digest,
                    body
                ],
            )
            .map_err(sql)?;
            Ok(
                json!({"usageRef":r(ctx,&usage_id),"charged":b.charged.to_string(),"outstandingReserve":b.outstanding.to_string(),"overrun":b.overrun}),
            )
        }
        "CloseWork" => crate::closing::execute(db, c, ctx),
        "TransferObligation" => {
            let o = id(p, "obligationRef")?;
            let decision = id(p, "receiverAcceptanceRef")?;
            evidence(ctx, decision)?;
            let acceptance = ctx
                .accepted_transfers
                .get(decision)
                .ok_or("EVIDENCE_REQUIRED")?;
            let receiver = &acceptance.receiver;
            let (v,old_owner):(i64,String)=db.query_row("SELECT revision,owner FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3",params![ctx.tenant,ctx.domain,o],|x|Ok((x.get(0)?,x.get(1)?))).map_err(sql)?;
            if !ctx.active_principals.contains(receiver)
                || acceptance.obligation_id != o
                || acceptance.obligation_revision != v
                || acceptance.not_after <= ctx.now
                || !acceptance.scope_permitted
                || (ctx.principal != old_owner && !ctx.permissions.contains("operations.reassign"))
            {
                return Err("DENIED".into());
            }
            revision(c, "obligation", o, v)?;
            let transfer = oid("transfer", &[&ctx.logical_client, request]);
            db.execute(
                "INSERT INTO obligation_transfers VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    ctx.tenant, ctx.domain, transfer, o, old_owner, receiver, decision, v
                ],
            )
            .map_err(sql)?;
            db.execute("UPDATE obligations SET owner=?4,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3",params![ctx.tenant,ctx.domain,o,receiver]).map_err(sql)?;
            db.execute("UPDATE recovery_bindings SET fenced=1,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3 AND fenced=0",params![ctx.tenant,ctx.domain,o]).map_err(sql)?;
            Ok(json!({"transferRef":r(ctx,&transfer),"newOwnerRef":r(ctx,receiver)}))
        }
        _ if crate::product::permission(text(c, "payloadType")?).is_some() => {
            crate::product::execute(db, c, ctx)
        }
        _ if crate::runtime_state::permission(text(c, "payloadType")?).is_some() => {
            crate::runtime_state::execute(db, c, ctx, registrations)
        }
        _ => crate::actions::execute_with_reference(db, c, ctx, registrations),
    }
}
