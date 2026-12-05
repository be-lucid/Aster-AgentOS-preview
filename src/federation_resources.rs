//! Foreign origins reuse allocations/reservations/usage; there is no second wallet.
use crate::{
    VerifiedContext,
    federation::*,
    federation_messages as msg,
    protocol::{canonical, hash_bytes, object_id as oid},
    work::*,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::BTreeSet;

fn digest(v: &Value) -> Result<String> {
    Ok(hash_bytes(&canonical(v)?))
}
fn role(d: &Value, expected: &str) -> Result<()> {
    if d["role"] != expected {
        return Err("DENIED".into());
    }
    Ok(())
}
fn peer_matches(d: &Value, s: &Value) -> Result<()> {
    if d["peerDomain"] != s["senderDomain"] || d["delegationId"] != s["delegationId"] {
        return Err("PEER_UNQUALIFIED".into());
    }
    Ok(())
}
fn local_contract_refs(v: &Value, c: &VerifiedContext) -> Result<()> {
    match v {
        Value::Object(m) => {
            if m.contains_key("tenantId")
                && m.contains_key("authorityDomain")
                && m.contains_key("objectId")
            {
                local(c, v)?;
            }
            for child in m.values() {
                local_contract_refs(child, c)?;
            }
        }
        Value::Array(a) => {
            for child in a {
                local_contract_refs(child, c)?;
            }
        }
        _ => {}
    }
    Ok(())
}
fn hold_disposition(
    db: &Connection,
    cmd: &Value,
    c: &VerifiedContext,
    key: &str,
    allocation: &Value,
    reserve: i64,
    owner: &str,
) -> Result<()> {
    let a = local(c, allocation)?;
    let (mut b, rev) = budget(db, c, &a)?;
    cas(cmd, c, "dispositionAllocation", &a, rev)?;
    let dim:String=db.query_row("SELECT dimension FROM allocations WHERE tenant_id=?1 AND domain_id=?2 AND allocation_id=?3",params![c.tenant,c.domain,a],|r|r.get(0)).map_err(sql)?;
    if dim != "QUERY" || reserve < 8 || !c.active_principals.contains(owner) {
        return Err("EVIDENCE_REQUIRED".into());
    }
    b.reserve(reserve)?;
    save_budget(db, c, &a, &b)?;
    db.execute(
        "INSERT INTO federation_disposition_holds VALUES(?1,?2,?3,?4,?5,?6)",
        params![c.tenant, c.domain, key, a, reserve, owner],
    )
    .map_err(sql)?;
    Ok(())
}
// Source/peer/Work identity is explicit in both handshake directions.
#[allow(clippy::too_many_arguments)]
fn insert_delegation(
    db: &Connection,
    c: &VerifiedContext,
    key: &str,
    source: &str,
    peer: &str,
    w: &str,
    phase: &str,
    offer: &Value,
    offer_digest: &str,
) -> Result<()> {
    let role = if source == c.domain {
        "SOURCE"
    } else {
        "TARGET"
    };
    db.execute("INSERT INTO delegations(tenant_id,domain_id,delegation_key,source_domain,delegation_id,role,peer_domain,work_id,phase,contract_digest,vector_digest,offer_digest,body) VALUES(?1,?2,?3,?4,?3,?5,?6,?7,?8,?9,?10,?11,?12)",params![c.tenant,c.domain,key,source,role,peer,w,phase,text(offer,"contractDigest")?,text(offer,"vectorDigest")?,offer_digest,canonical(&offer["contract"])?]).map_err(sql)?;
    Ok(())
}
fn command_record(db: &Connection, cmd: &Value, c: &VerifiedContext) -> Result<Value> {
    let key = local(c, &cmd["payload"]["delegationRef"])?;
    record(db, c, &key)
}
fn current_parent(db: &Connection, cmd: &Value, c: &VerifiedContext, d: &Value) -> Result<()> {
    let w = text(d, "workId")?;
    let (state, rev, contract) = work(db, c, w)?;
    cas(cmd, c, "parent", w, rev)?;
    if state!="ACCEPTED" || text(&contract,"deadline")?<=c.now.as_str() || qty(&d["contract"],"parentContractRevision")?!=db.query_row("SELECT contract_revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,w],|r|r.get::<_,i64>(0)).map_err(sql)?{return Err("DELEGATION_NOT_ACTIVE".into());}
    not_stopped(db, c, &c.domain, text(d, "delegationId")?)?;
    Ok(())
}
fn inbox_result(db: &Connection, c: &VerifiedContext, id: &str) -> Result<Option<Value>> {
    let b:Option<Vec<u8>>=db.query_row("SELECT result FROM federation_inbox WHERE tenant_id=?1 AND domain_id=?2 AND message_id=?3 AND state='APPLIED'",params![c.tenant,c.domain,id],|r|r.get(0)).optional().map_err(sql)?.flatten();
    b.map(|b| serde_json::from_slice(&b).map_err(|_| "INVALID_CONTRACT".into()))
        .transpose()
}

pub(crate) fn handshake(db: &Connection, cmd: &Value, c: &VerifiedContext) -> Result<Value> {
    let p = &cmd["payload"];
    let request = text(cmd, "requestId")?;
    match text(cmd, "payloadType")? {
        "OfferDelegation" => {
            approved(c, p)?;
            let contract = &p["contract"];
            let parent = local(c, &contract["parentRef"])?;
            admission(db, c, &parent)?;
            let peer_domain = text(p, "peerDomain")?;
            let peer = peer_cas(db, cmd, c, peer_domain, true)?;
            if peer["revision"] != p["peerRevision"]
                || contract["targetDomain"] != peer_domain
                || peer_domain == c.domain
            {
                return Err("PEER_UNQUALIFIED".into());
            }
            let (phase, pv, parent_contract) = work(db, c, &parent)?;
            cas(cmd, c, "parent", &parent, pv)?;
            let cr:i64=db.query_row("SELECT contract_revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,parent],|r|r.get(0)).map_err(sql)?;
            cas(
                cmd,
                c,
                "contract",
                &oid("contract", &[&parent, &cr.to_string()]),
                cr,
            )?;
            if phase != "ACCEPTED"
                || qty(contract, "parentContractRevision")? != cr
                || text(contract, "notAfter")? <= c.now.as_str()
                || text(contract, "notAfter")? > text(&parent_contract, "deadline")?
            {
                return Err("DELEGATION_NOT_ACTIVE".into());
            }
            let count:i64=db.query_row("SELECT (SELECT count(*) FROM delegations WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND role='SOURCE')+(SELECT count(*) FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND parent_id=?3)",params![c.tenant,c.domain,parent],|r|r.get(0)).map_err(sql)?;
            if count >= qty(&parent_contract["delegationScope"], "maxChildren")? || count >= 4 {
                return Err("QUOTA_EXCEEDED".into());
            }
            let all:i64=db.query_row("SELECT count(*) FROM delegations WHERE tenant_id=?1 AND domain_id=?2 AND role='SOURCE' AND phase NOT IN('CLOSED','CANCELLED')",params![c.tenant,c.domain],|r|r.get(0)).map_err(sql)?;
            if all >= 32 {
                return Err("CAPACITY_EXCEEDED".into());
            }
            if qty(&contract["childContract"]["delegationScope"], "maxChildren")? != 0
                || qty(&contract["childContract"]["delegationScope"], "maxDepth")? > 1
                || text(&contract["childContract"], "deadline")? > text(contract, "notAfter")?
                || contract["childContract"]["ownerRef"]["authorityDomain"] != peer_domain
                || contract["childContract"]["ownerRef"]["tenantId"] != c.tenant
                || contract["childContract"]["ownerRef"]["objectId"] != contract["targetOwnerId"]
            {
                return Err("INVALID_CONTRACT".into());
            }
            // Foreign disclosure requires already available, purpose-bound source artifacts.
            for reference in contract["disclosureRefs"]
                .as_array()
                .ok_or("INVALID_CONTRACT")?
            {
                let id = local(c, reference)?;
                let witness = c.artifact_witnesses.get(&id).ok_or("EVIDENCE_REQUIRED")?;
                if witness["available"] != true
                    || witness["workRef"] != contract["parentRef"]
                    || witness["purpose"] != parent_contract["purpose"]
                {
                    return Err("EVIDENCE_REQUIRED".into());
                }
            }
            let key = oid("delegation", &[&c.domain, text(p, "delegationId")?]);
            let offer = json!({"delegationId":key,"contract":contract,"contractDigest":digest(contract)?,"vectorDigest":digest(&contract["slices"])?});
            // Delegation, all holds, outbox and original command result commit together.
            insert_delegation(
                db,
                c,
                &key,
                &c.domain,
                peer_domain,
                &parent,
                "HELD",
                &offer,
                "",
            )?;
            let obligation = local(c, &contract["businessObligationRef"])?;
            let obligation_work:String=db.query_row("SELECT work_id FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3 AND status='OPEN'",params![c.tenant,c.domain,obligation],|r|r.get(0)).map_err(sql)?;
            if obligation_work != parent {
                return Err("DENIED".into());
            }
            db.execute(
                "INSERT INTO delegation_obligations VALUES(?1,?2,?3,?4)",
                params![c.tenant, c.domain, key, obligation],
            )
            .map_err(sql)?;
            let mut dimensions = BTreeSet::new();
            for (i, slice) in contract["slices"]
                .as_array()
                .ok_or("INVALID_CONTRACT")?
                .iter()
                .enumerate()
            {
                let a = local(c, &slice["allocationRef"])?;
                let dim = text(slice, "dimension")?;
                let unit = text(slice, "unit")?;
                let amount = qty(slice, "amount")?;
                if dim == "PURCHASE" {
                    return Err("SHARED_CLAIM_REQUIRED".into());
                }
                if !dimensions.insert((dim, unit)) {
                    return Err("INVALID_CONTRACT".into());
                }
                let (w,adim,aunit):(String,String,String)=db.query_row("SELECT work_id,dimension,unit FROM allocations WHERE tenant_id=?1 AND domain_id=?2 AND allocation_id=?3",params![c.tenant,c.domain,a],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(sql)?;
                if w != parent || dim != adim || unit != aunit {
                    return Err("DENIED".into());
                }
                let (mut b, rev) = budget(db, c, &a)?;
                cas(
                    cmd,
                    c,
                    &if i == 0 {
                        "allocation".into()
                    } else {
                        format!("allocation{i}")
                    },
                    &a,
                    rev,
                )?;
                b.allocate(amount)?;
                save_budget(db, c, &a, &b)?;
                db.execute(
                    "INSERT INTO delegation_slices VALUES(?1,?2,?3,?4,?5,?6,?7,'HELD',0)",
                    params![c.tenant, c.domain, key, dim, unit, a, amount],
                )
                .map_err(sql)?;
            }
            hold_disposition(
                db,
                cmd,
                c,
                &key,
                &contract["dispositionAllocationRef"],
                qty(contract, "dispositionReserve")?,
                &local(c, &contract["dispositionOwnerRef"])?,
            )?;
            let out = msg::enqueue(
                db,
                c,
                peer_domain,
                &key,
                "OFFER",
                offer,
                request,
                text(contract, "notAfter")?,
            )?;
            let offer_digest:String=db.query_row("SELECT digest FROM federation_outbox WHERE tenant_id=?1 AND domain_id=?2 AND message_id=?3",params![c.tenant,c.domain,out],|r|r.get(0)).map_err(sql)?;
            db.execute("UPDATE delegations SET offer_digest=?4 WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3",params![c.tenant,c.domain,key,offer_digest]).map_err(sql)?;
            db.execute("UPDATE work_items SET revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,parent]).map_err(sql)?;
            Ok(result(c, &key, 0, "HELD", vec![out]))
        }
        "PrepareDelegation" => {
            approved(c, p)?;
            let message_id = text(p, "messageId")?;
            let e = message(db, c, message_id, "OFFER", true)?;
            let s = &e["statement"];
            let source = text(s, "senderDomain")?;
            let peer = peer_cas(db, cmd, c, source, true)?;
            let offer = &s["payload"];
            let key = text(offer, "delegationId")?;
            let contract = &offer["contract"];
            if offer["contractDigest"] != digest(contract)?
                || offer["vectorDigest"] != digest(&contract["slices"])?
                || contract["targetDomain"] != c.domain
                || contract["parentRef"]["tenantId"] != c.tenant
                || contract["parentRef"]["authorityDomain"] != source
                || contract["childContract"]["ownerRef"] != p["ownerRef"]
                || contract["targetOwnerId"] != local(c, &p["ownerRef"])?
            {
                return Err("INVALID_CONTRACT".into());
            }
            local_contract_refs(&contract["childContract"], c)?;
            if let Some(v) = inbox_result(db, c, message_id)? {
                return Ok(v);
            }
            not_stopped(db, c, source, key)?;
            cas(cmd, c, "inbox", message_id, 0)?;
            if text(contract, "notAfter")? <= c.now.as_str()
                || qty(&contract["childContract"]["delegationScope"], "maxChildren")? != 0
            {
                return Err("DELEGATION_NOT_ACTIVE".into());
            }
            let child = oid("foreign-child", &[source, key]);
            create_work(db, c, &child, None, "TASK", &contract["childContract"])?;
            insert_delegation(
                db,
                c,
                key,
                source,
                source,
                &child,
                "PREPARED",
                offer,
                text(&e, "statementDigest")?,
            )?;
            db.execute("INSERT INTO delegated_child_origins VALUES(?1,?2,?3,?4,?5,?6,?5,NULL,'PREPARED',?7)",params![c.tenant,c.domain,child,text(&peer,"stableAuthority")?,key,source,text(contract,"notAfter")?]).map_err(sql)?;
            hold_disposition(
                db,
                cmd,
                c,
                key,
                &p["dispositionAllocationRef"],
                qty(p, "dispositionReserve")?,
                &local(c, &p["ownerRef"])?,
            )?;
            let prepared = json!({"delegationId":key,"offerDigest":e["statementDigest"],"childRef":r(c,&child),"contractDigest":offer["contractDigest"],"vectorDigest":offer["vectorDigest"],"ownerId":p["ownerRef"]["objectId"]});
            let out = msg::enqueue(
                db,
                c,
                source,
                key,
                "PREPARED",
                prepared,
                message_id,
                text(contract, "notAfter")?,
            )?;
            let pd:String=db.query_row("SELECT digest FROM federation_outbox WHERE tenant_id=?1 AND domain_id=?2 AND message_id=?3",params![c.tenant,c.domain,out],|r|r.get(0)).map_err(sql)?;
            db.execute("UPDATE delegations SET prepared_digest=?4 WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3",params![c.tenant,c.domain,key,pd]).map_err(sql)?;
            let v = result(c, key, 0, "PREPARED", vec![out]);
            applied(db, c, message_id, &v)?;
            Ok(v)
        }
        "GrantDelegation" => {
            let d = command_record(db, cmd, c)?;
            role(&d, "SOURCE")?;
            let key = text(&d, "key")?;
            let message_id = text(p, "messageId")?;
            let e = message(db, c, message_id, "PREPARED", true)?;
            let s = &e["statement"];
            let prepared = &s["payload"];
            peer_matches(&d, s)?;
            peer_cas(db, cmd, c, text(&d, "peerDomain")?, true)?;
            if prepared["offerDigest"] != d["offerDigest"]
                || prepared["contractDigest"] != d["contractDigest"]
                || prepared["vectorDigest"] != d["vectorDigest"]
                || prepared["childRef"]["authorityDomain"] != d["peerDomain"]
                || prepared["childRef"]["tenantId"] != c.tenant
                || prepared["ownerId"] != d["contract"]["targetOwnerId"]
            {
                return Err("INVALID_CONTRACT".into());
            }
            if let Some(v) = inbox_result(db, c, message_id)? {
                return Ok(v);
            }
            cas(
                cmd,
                c,
                "delegation",
                key,
                d["revision"].as_i64().ok_or("INVALID_CONTRACT")?,
            )?;
            current_parent(db, cmd, c, &d)?;
            if d["phase"] != "HELD" {
                return Err("DELEGATION_NOT_ACTIVE".into());
            }
            let grant = oid("foreign-grant", &[&c.domain, key]);
            let body = json!({"delegationId":d["delegationId"],"grantId":grant,"offerDigest":d["offerDigest"],"preparedDigest":e["statementDigest"],"childRef":prepared["childRef"],"contractDigest":d["contractDigest"],"vectorDigest":d["vectorDigest"],"slices":d["contract"]["slices"],"notAfter":d["contract"]["notAfter"]});
            db.execute(
                "INSERT INTO federation_grants VALUES(?1,?2,?3,?4,?5,?6)",
                params![
                    c.tenant,
                    c.domain,
                    grant,
                    key,
                    digest(&body)?,
                    canonical(&body)?
                ],
            )
            .map_err(sql)?;
            db.execute("UPDATE delegation_slices SET state='GRANTED',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3 AND state='HELD'",params![c.tenant,c.domain,key]).map_err(sql)?;
            db.execute("UPDATE delegations SET phase='GRANTED',grant_id=?4,prepared_digest=?5,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3",params![c.tenant,c.domain,key,grant,text(&e,"statementDigest")?]).map_err(sql)?;
            let out = msg::enqueue(
                db,
                c,
                text(&d, "peerDomain")?,
                text(&d, "delegationId")?,
                "GRANT",
                body,
                message_id,
                text(&d["contract"], "notAfter")?,
            )?;
            let v = result(
                c,
                key,
                d["revision"].as_i64().unwrap() + 1,
                "GRANTED",
                vec![out],
            );
            applied(db, c, message_id, &v)?;
            Ok(v)
        }
        "ActivateDelegation" => {
            let d = command_record(db, cmd, c)?;
            role(&d, "TARGET")?;
            let key = text(&d, "key")?;
            let message_id = text(p, "messageId")?;
            let e = message(db, c, message_id, "GRANT", false)?;
            let s = &e["statement"];
            let grant = &s["payload"];
            peer_matches(&d, s)?;
            let peer = peer_cas(db, cmd, c, text(&d, "peerDomain")?, false)?;
            let child = text(&d, "workId")?;
            if grant["childRef"] != r(c, child)
                || grant["offerDigest"] != d["offerDigest"]
                || grant["preparedDigest"] != d["preparedDigest"]
                || grant["contractDigest"] != d["contractDigest"]
                || grant["vectorDigest"] != d["vectorDigest"]
                || grant["slices"] != d["contract"]["slices"]
                || grant["notAfter"] != d["contract"]["notAfter"]
            {
                return Err("INVALID_CONTRACT".into());
            }
            if let Some(v) = inbox_result(db, c, message_id)? {
                return Ok(v);
            }
            if d["phase"] == "PREPARED" && text(grant, "notAfter")? <= c.now.as_str() {
                cas(
                    cmd,
                    c,
                    "delegation",
                    key,
                    d["revision"].as_i64().ok_or("INVALID_CONTRACT")?,
                )?;
                let grant_id = text(grant, "grantId")?;
                db.execute(
                    "INSERT INTO federation_grants VALUES(?1,?2,?3,?4,?5,?6)",
                    params![
                        c.tenant,
                        c.domain,
                        grant_id,
                        key,
                        digest(grant)?,
                        canonical(grant)?
                    ],
                )
                .map_err(sql)?;
                db.execute("UPDATE delegated_child_origins SET state='REJECTED',grant_id=?4 WHERE tenant_id=?1 AND domain_id=?2 AND child_id=?3",params![c.tenant,c.domain,child,grant_id]).map_err(sql)?;
                db.execute(
                    "INSERT INTO federation_freezes VALUES(?1,?2,?3,?4,?5,?6)",
                    params![
                        c.tenant,
                        c.domain,
                        key,
                        d["revision"].as_i64().unwrap() + 1,
                        digest(&d)?,
                        canonical(&d)?
                    ],
                )
                .map_err(sql)?;
                db.execute("UPDATE delegations SET phase='FREEZING',grant_id=?4,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3",params![c.tenant,c.domain,key,grant_id]).map_err(sql)?;
                let v = result(
                    c,
                    key,
                    d["revision"].as_i64().unwrap() + 1,
                    "REJECTED_EXPIRED",
                    vec![],
                );
                applied(db, c, message_id, &v)?;
                return Ok(v);
            }
            message(db, c, message_id, "GRANT", true)?;
            if d["phase"] == "ACTIVE" && d["grantId"] == grant["grantId"] {
                let v = result(c, key, d["revision"].as_i64().unwrap(), "ACTIVE", vec![]);
                applied(db, c, message_id, &v)?;
                return Ok(v);
            }
            cas(
                cmd,
                c,
                "delegation",
                key,
                d["revision"].as_i64().ok_or("INVALID_CONTRACT")?,
            )?;
            not_stopped(db, c, text(&d, "sourceDomain")?, text(&d, "delegationId")?)?;
            if d["phase"] != "PREPARED" || text(grant, "notAfter")? <= c.now.as_str() {
                return Err("DELEGATION_NOT_ACTIVE".into());
            }
            let state:String=db.query_row("SELECT state FROM delegated_child_origins WHERE tenant_id=?1 AND domain_id=?2 AND child_id=?3",params![c.tenant,c.domain,child],|r|r.get(0)).map_err(sql)?;
            let (mode, _, contract) = work(db, c, child)?;
            if state != "PREPARED"
                || mode != "ACCEPTED"
                || !c.active_principals.contains(id(&contract, "ownerRef")?)
            {
                return Err("DELEGATION_NOT_ACTIVE".into());
            }
            let grant_id = text(grant, "grantId")?;
            for slice in grant["slices"].as_array().ok_or("INVALID_CONTRACT")? {
                let dim = text(slice, "dimension")?;
                let unit = text(slice, "unit")?;
                if dim == "PURCHASE" {
                    return Err("SHARED_CLAIM_REQUIRED".into());
                }
                let a = oid("allocation", &[child, dim, unit]);
                let amount = qty(slice, "amount")?;
                if amount <= 0 {
                    return Err("INVALID_CONTRACT".into());
                }
                let limit = contract["resourceLimits"]
                    .as_array()
                    .ok_or("INVALID_CONTRACT")?
                    .iter()
                    .find(|r| r["dimension"] == dim && r["unit"] == unit)
                    .ok_or("DENIED")?;
                if qty(limit, "amount")? < amount {
                    return Err("DENIED".into());
                }
                db.execute(
                    "INSERT INTO allocations VALUES(?1,?2,?3,?4,NULL,?5,?6,?7,0,0,0,0,0)",
                    params![c.tenant, c.domain, a, child, dim, unit, amount],
                )
                .map_err(sql)?;
                db.execute("INSERT INTO federation_grant_imports VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",params![c.tenant,c.domain,text(&peer,"stableAuthority")?,grant_id,dim,unit,a,child,text(s,"senderInstallationId")?,qty(s,"authorityEpoch")?,digest(grant)?]).map_err(sql)?;
            }
            db.execute(
                "INSERT INTO federation_grants VALUES(?1,?2,?3,?4,?5,?6)",
                params![
                    c.tenant,
                    c.domain,
                    grant_id,
                    key,
                    digest(grant)?,
                    canonical(grant)?
                ],
            )
            .map_err(sql)?;
            db.execute("UPDATE delegated_child_origins SET state='ACTIVE',grant_id=?4 WHERE tenant_id=?1 AND domain_id=?2 AND child_id=?3",params![c.tenant,c.domain,child,grant_id]).map_err(sql)?;
            db.execute("UPDATE delegations SET phase='ACTIVE',grant_id=?4,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3",params![c.tenant,c.domain,key,grant_id]).map_err(sql)?;
            let out = msg::enqueue(
                db,
                c,
                text(&d, "peerDomain")?,
                text(&d, "delegationId")?,
                "ACTIVATED",
                json!({"delegationId":d["delegationId"],"grantId":grant_id,"childRef":r(c,child),"importDigest":digest(grant)?}),
                message_id,
                text(cmd, "deadline")?,
            )?;
            let v = result(
                c,
                key,
                d["revision"].as_i64().unwrap() + 1,
                "ACTIVE",
                vec![out],
            );
            applied(db, c, message_id, &v)?;
            Ok(v)
        }
        _ => Err("UNSUPPORTED".into()),
    }
}

pub(crate) fn cancel_held(db: &Connection, c: &VerifiedContext, key: &str) -> Result<()> {
    let mut q=db.prepare("SELECT allocation_id,amount FROM delegation_slices WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3 AND state='HELD'").map_err(sql)?;
    let rows: Vec<(String, i64)> = q
        .query_map(params![c.tenant, c.domain, key], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .map_err(sql)?
        .collect::<std::result::Result<_, _>>()
        .map_err(sql)?;
    for (a, amount) in rows {
        let (mut b, _) = budget(db, c, &a)?;
        b.child_net = b
            .child_net
            .checked_sub(amount)
            .filter(|n| *n >= 0)
            .ok_or("INVALID_CONTRACT")?;
        save_budget(db, c, &a, &b)?;
    }
    db.execute("UPDATE delegation_slices SET state='RETURNED',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3 AND state='HELD'",params![c.tenant,c.domain,key]).map_err(sql)?;
    Ok(())
}

pub(crate) fn settle(db: &Connection, cmd: &Value, c: &VerifiedContext) -> Result<Value> {
    let p = &cmd["payload"];
    let d = command_record(db, cmd, c)?;
    let key = text(&d, "key")?;
    let rev = d["revision"].as_i64().ok_or("INVALID_CONTRACT")?;
    match text(cmd, "payloadType")? {
        "FreezeDelegationSlice" => {
            role(&d, "TARGET")?;
            cas(cmd, c, "delegation", key, rev)?;
            if !matches!(text(&d, "phase")?, "ACTIVE" | "FREEZING") {
                return Err("SLICE_NOT_SETTLEABLE".into());
            }
            if d["phase"] == "FREEZING" {
                return Ok(result(c, key, rev, "FREEZING", vec![]));
            }
            fence(db, c, text(&d, "workId")?)?;
            db.execute(
                "INSERT INTO federation_freezes VALUES(?1,?2,?3,?4,?5,?6)",
                params![
                    c.tenant,
                    c.domain,
                    key,
                    rev + 1,
                    digest(&d)?,
                    canonical(&d)?
                ],
            )
            .map_err(sql)?;
            db.execute("UPDATE delegations SET phase='FREEZING',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3",params![c.tenant,c.domain,key]).map_err(sql)?;
            Ok(result(c, key, rev + 1, "FREEZING", vec![]))
        }
        "SealDelegationSettlement" => {
            role(&d, "TARGET")?;
            cas(cmd, c, "delegation", key, rev)?;
            if d["phase"] != "FREEZING" {
                return Err("SLICE_NOT_SETTLEABLE".into());
            }
            let w = text(&d, "workId")?;
            let unknown:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM allocations WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND (outstanding>0 OR child_net>0)) OR EXISTS(SELECT 1 FROM reservations r JOIN allocations a USING(tenant_id,domain_id,allocation_id) WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.work_id=?3 AND r.finality=0) OR EXISTS(SELECT 1 FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND admission<>'RETIRED') OR EXISTS(SELECT 1 FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND effect_knowledge IN('POSSIBLE','PARTIAL','DISPUTED')) OR EXISTS(SELECT 1 FROM runtime_native_operations n JOIN run_bindings b USING(tenant_id,domain_id,binding_id) WHERE n.tenant_id=?1 AND n.domain_id=?2 AND b.work_id=?3 AND n.state<>'DONE')",params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)?;
            if unknown {
                return Err("UNRESOLVED_EXPOSURE".into());
            }
            for e in p["closureEvidenceRefs"]
                .as_array()
                .ok_or("INVALID_CONTRACT")?
            {
                if !c.verified_evidence.contains(&local(c, e)?) {
                    return Err("EVIDENCE_REQUIRED".into());
                }
            }
            let grant:Vec<u8>=db.query_row("SELECT body FROM federation_grants WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3",params![c.tenant,c.domain,key],|r|r.get(0)).map_err(sql)?;
            let grant: Value = serde_json::from_slice(&grant).map_err(|_| "INVALID_CONTRACT")?;
            let mut finals = Vec::new();
            for slice in grant["slices"].as_array().ok_or("INVALID_CONTRACT")? {
                let dim = text(slice, "dimension")?;
                let unit = text(slice, "unit")?;
                let a:Option<String>=db.query_row("SELECT allocation_id FROM federation_grant_imports WHERE tenant_id=?1 AND domain_id=?2 AND child_id=?3 AND dimension=?4 AND unit=?5",params![c.tenant,c.domain,w,dim,unit],|r|r.get(0)).optional().map_err(sql)?;
                let Some(a) = a else {
                    let rejected:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM delegated_child_origins WHERE tenant_id=?1 AND domain_id=?2 AND child_id=?3 AND state='REJECTED')",params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)?;
                    if !rejected {
                        return Err("EVIDENCE_REQUIRED".into());
                    }
                    finals.push(json!({"allocationRef":slice["allocationRef"],"dimension":dim,"unit":unit,"amount":slice["amount"],"charged":"0","unusedReturn":slice["amount"],"overrun":"0","usageRefs":[]}));
                    continue;
                };
                let (mut b, _) = budget(db, c, &a)?;
                let amount = qty(slice, "amount")?;
                let mut usage=db.prepare("SELECT u.usage_id FROM usage_charge_entries u JOIN reservations r USING(tenant_id,domain_id,reservation_id) WHERE u.tenant_id=?1 AND u.domain_id=?2 AND r.allocation_id=?3 ORDER BY u.usage_id").map_err(sql)?;
                let refs: Vec<Value> = usage
                    .query_map(params![c.tenant, c.domain, a], |r| r.get::<_, String>(0))
                    .map_err(sql)?
                    .map(|x| x.map(|i| r(c, &i)))
                    .collect::<std::result::Result<_, _>>()
                    .map_err(sql)?;
                finals.push(json!({"allocationRef":slice["allocationRef"],"dimension":dim,"unit":unit,"amount":amount.to_string(),"charged":b.charged.to_string(),"unusedReturn":(amount-b.charged).max(0).to_string(),"overrun":(b.charged-amount).max(0).to_string(),"usageRefs":refs}));
                b.approved = b.approved.min(b.charged);
                save_budget(db, c, &a, &b)?;
            }
            let freeze:i64=db.query_row("SELECT freeze_revision FROM federation_freezes WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3",params![c.tenant,c.domain,key],|r|r.get(0)).map_err(sql)?;
            let epoch:i64=db.query_row("SELECT authority_epoch FROM federation_local WHERE tenant_id=?1 AND domain_id=?2",params![c.tenant,c.domain],|r|r.get(0)).map_err(sql)?;
            let settlement = oid("settlement", &[text(&d, "grantId")?]);
            let body = json!({"delegationId":d["delegationId"],"grantId":d["grantId"],"settlementId":settlement,"childRef":r(c,w),"contractDigest":d["contractDigest"],"vectorDigest":d["vectorDigest"],"finalVector":finals,"freezeRevision":freeze.to_string(),"closedEpoch":epoch.to_string(),"futureReject":true,"unresolvedRefs":[],"downstreamRefs":[],"closureEvidenceRefs":p["closureEvidenceRefs"],"owners":[d["contract"]["dispositionOwnerRef"],r(c,text(&d["contract"],"targetOwnerId")?)]});
            db.execute(
                "INSERT INTO federation_settlements VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![
                    c.tenant,
                    c.domain,
                    settlement,
                    text(&d, "grantId")?,
                    key,
                    digest(&body)?,
                    canonical(&body)?
                ],
            )
            .map_err(sql)?;
            db.execute("UPDATE delegated_child_origins SET state='CLOSED' WHERE tenant_id=?1 AND domain_id=?2 AND child_id=?3",params![c.tenant,c.domain,w]).map_err(sql)?;
            db.execute("UPDATE delegations SET phase='CLOSED',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3",params![c.tenant,c.domain,key]).map_err(sql)?;
            let out = msg::enqueue(
                db,
                c,
                text(&d, "peerDomain")?,
                text(&d, "delegationId")?,
                "SETTLEMENT",
                body,
                text(cmd, "requestId")?,
                text(cmd, "deadline")?,
            )?;
            Ok(result(c, key, rev + 1, "CLOSED", vec![out]))
        }
        "ApplyDelegationSettlement" => {
            role(&d, "SOURCE")?;
            let message_id = text(p, "messageId")?;
            let e = message(db, c, message_id, "SETTLEMENT", false)?;
            let s = &e["statement"];
            peer_matches(&d, s)?;
            peer_cas(db, cmd, c, text(&d, "peerDomain")?, false)?;
            let settlement = &s["payload"];
            let grant_id = text(&d, "grantId")?;
            let grant:Vec<u8>=db.query_row("SELECT body FROM federation_grants WHERE tenant_id=?1 AND domain_id=?2 AND grant_id=?3",params![c.tenant,c.domain,grant_id],|r|r.get(0)).map_err(sql)?;
            let grant: Value = serde_json::from_slice(&grant).map_err(|_| "INVALID_CONTRACT")?;
            if settlement["grantId"] != grant_id
                || settlement["childRef"] != grant["childRef"]
                || settlement["contractDigest"] != d["contractDigest"]
                || settlement["vectorDigest"] != d["vectorDigest"]
                || settlement["futureReject"] != true
            {
                return Err("INVALID_CONTRACT".into());
            }
            let stable:String=db.query_row("SELECT stable_authority FROM federation_local WHERE tenant_id=?1 AND domain_id=?2",params![c.tenant,c.domain],|r|r.get(0)).map_err(sql)?;
            let previous:Option<String>=db.query_row("SELECT digest FROM federation_settlement_applications WHERE tenant_id=?1 AND domain_id=?2 AND stable_source=?3 AND grant_id=?4",params![c.tenant,c.domain,stable,grant_id],|r|r.get(0)).optional().map_err(sql)?;
            if let Some(old) = previous {
                if old != digest(settlement)? {
                    return Err("FEDERATION_MESSAGE_CONFLICT".into());
                }
                return Ok(result(c, key, rev, "CLOSED", vec![]));
            }
            cas(cmd, c, "delegation", key, rev)?;
            if !matches!(text(&d, "phase")?, "GRANTED" | "ACTIVE" | "STOP_REQUESTED") {
                return Err("SLICE_NOT_SETTLEABLE".into());
            }
            let vector = settlement["finalVector"]
                .as_array()
                .ok_or("INVALID_CONTRACT")?;
            let slices = grant["slices"].as_array().ok_or("INVALID_CONTRACT")?;
            if vector.len() != slices.len() {
                return Err("INVALID_CONTRACT".into());
            }
            let mut entries = Vec::new();
            for slice in slices {
                let matching: Vec<_> = vector
                    .iter()
                    .filter(|v| {
                        v["dimension"] == slice["dimension"]
                            && v["unit"] == slice["unit"]
                            && v["allocationRef"] == slice["allocationRef"]
                    })
                    .collect();
                if matching.len() != 1 {
                    return Err("INVALID_CONTRACT".into());
                }
                let v = matching[0];
                let amount = qty(slice, "amount")?;
                let charged = qty(v, "charged")?;
                if qty(v, "amount")? != amount
                    || qty(v, "unusedReturn")? != (amount - charged).max(0)
                    || qty(v, "overrun")? != (charged - amount).max(0)
                {
                    return Err("INVALID_CONTRACT".into());
                }
                let a = local(c, &slice["allocationRef"])?;
                let (mut b, _) = budget(db, c, &a)?;
                let before = b.clone();
                b.child_net = b
                    .child_net
                    .checked_sub(amount)
                    .filter(|n| *n >= 0)
                    .ok_or("INVALID_CONTRACT")?;
                b.charged = b.charged.checked_add(charged).ok_or("INVALID_CONTRACT")?;
                b.overrun |= b.charged as i128 + b.outstanding as i128 + b.child_net as i128
                    > b.approved as i128;
                save_budget(db, c, &a, &b)?;
                entries.push(json!({"allocationRef":slice["allocationRef"],"before":before,"after":b,"usageRefs":v["usageRefs"],"confirmedReturn":v["unusedReturn"]}));
            }
            db.execute(
                "INSERT INTO federation_settlement_applications VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![
                    c.tenant,
                    c.domain,
                    stable,
                    grant_id,
                    text(settlement, "settlementId")?,
                    digest(settlement)?,
                    canonical(&json!({"settlement":settlement,"entries":entries}))?
                ],
            )
            .map_err(sql)?;
            db.execute("UPDATE delegation_slices SET state='CLOSED',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3",params![c.tenant,c.domain,key]).map_err(sql)?;
            db.execute("UPDATE delegations SET phase='CLOSED',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3",params![c.tenant,c.domain,key]).map_err(sql)?;
            let v = result(c, key, rev + 1, "CLOSED", vec![]);
            applied(db, c, message_id, &v)?;
            Ok(v)
        }
        _ => Err("UNSUPPORTED".into()),
    }
}
pub(crate) fn query(db: &Connection, cmd: &Value, c: &VerifiedContext) -> Result<Value> {
    let d = command_record(db, cmd, c)?;
    let key = text(&d, "key")?;
    cas(
        cmd,
        c,
        "delegation",
        key,
        d["revision"].as_i64().ok_or("INVALID_CONTRACT")?,
    )?;
    let purpose = text(&cmd["payload"], "purpose")?;
    if !matches!(purpose, "STATUS" | "RESULT" | "SETTLEMENT" | "STOP") {
        return Err("INVALID_QUERY_PURPOSE".into());
    }
    msg::peer(db, c, text(&d, "peerDomain")?, false)?;
    let (allocation,remaining,owner):(String,i64,String)=db.query_row("SELECT allocation_id,remaining,owner FROM federation_disposition_holds WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3",params![c.tenant,c.domain,key],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(sql)?;
    if local(c, &cmd["payload"]["queryAllocationRef"])? != allocation
        || !c.active_principals.contains(&owner)
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let (_, rev) = budget(db, c, &allocation)?;
    cas(cmd, c, "allocation", &allocation, rev)?;
    let rows:Vec<Vec<u8>>=db.prepare("SELECT body FROM federation_query_intents WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3").map_err(sql)?.query_map(params![c.tenant,c.domain,key],|r|r.get(0)).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
    if rows.len() >= 8 || remaining < 1 {
        return Err("QUERY_BUDGET_EXHAUSTED".into());
    }
    let mut next = 0;
    for b in &rows {
        let v: Value = serde_json::from_slice(b).map_err(|_| "INVALID_CONTRACT")?;
        next = next.max(
            v["nextNotBeforeMillis"]
                .as_u64()
                .ok_or("INVALID_CONTRACT")?,
        );
    }
    let now = crate::protocol::utc_seconds(&c.now)?
        .checked_mul(1000)
        .and_then(|n| {
            c.now
                .get(20..23)
                .and_then(|s| s.parse::<u64>().ok())
                .and_then(|ms| n.checked_add(ms))
        })
        .ok_or("TIME_UNTRUSTED")?;
    if now < next {
        return Err("QUERY_BACKOFF".into());
    }
    let id = oid(
        "federation-query",
        &[&c.domain, key, text(cmd, "requestId")?],
    );
    let delay = [1, 2, 4, 8, 16, 30, 30, 30][rows.len()];
    let jitter = 90
        + (u8::from_str_radix(&hash_bytes(id.as_bytes())[..2], 16)
            .map_err(|_| "INVALID_CONTRACT")? as u64
            % 21);
    let mut payload = json!({"delegationId":d["delegationId"],"purpose":purpose,"queryId":id});
    if d["grantId"].is_string() {
        payload["grantId"] = d["grantId"].clone();
    }
    let out = msg::enqueue(
        db,
        c,
        text(&d, "peerDomain")?,
        text(&d, "delegationId")?,
        "QUERY",
        payload,
        text(cmd, "requestId")?,
        text(cmd, "deadline")?,
    )?;
    // One unit of the existing hold is assigned to this immutable intent. It is
    // not a final bill: the original allocation remains outstanding until metered.
    db.execute("UPDATE federation_disposition_holds SET remaining=remaining-1 WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3",params![c.tenant,c.domain,key]).map_err(sql)?;
    // Transfer one unit already reserved by the disposition hold into an
    // original metered QUERY reservation. Do not reserve it a second time.
    db.execute("INSERT INTO reservations(tenant_id,domain_id,reservation_id,allocation_id,maximum,confirmed,source_revision,finality,last_digest) VALUES(?1,?2,?3,?4,1,0,-1,0,'')",params![c.tenant,c.domain,id,allocation]).map_err(sql)?;
    let body = json!({"queryId":id,"outboxRef":r(c,&out),"purpose":purpose,"reservedUnits":"1","costFinal":false,"ordinal":rows.len()+1,"nextNotBeforeMillis":now+delay*10*jitter});
    db.execute(
        "INSERT INTO federation_query_intents VALUES(?1,?2,?3,?4,?5)",
        params![c.tenant, c.domain, id, key, canonical(&body)?],
    )
    .map_err(sql)?;
    Ok(result(
        c,
        key,
        d["revision"].as_i64().ok_or("INVALID_CONTRACT")?,
        "ORIGINAL_QUERY_RESERVED",
        vec![out],
    ))
}

pub(crate) fn evidence(db: &Connection, cmd: &Value, c: &VerifiedContext) -> Result<Value> {
    let p = &cmd["payload"];
    let mid = text(p, "messageId")?;
    if let Some(v) = inbox_result(db, c, mid)? {
        return Ok(v);
    }
    let e = message(db, c, mid, "EVIDENCE", false)?;
    let s = &e["statement"];
    let v = &p["evidence"];
    if s["payload"] != *v {
        return Err("FEDERATION_MESSAGE_CONFLICT".into());
    }
    let key = text(s, "delegationId")?;
    let d = record(db, c, key)?;
    role(&d, "SOURCE")?;
    peer_matches(&d, s)?;
    cas(
        cmd,
        c,
        "delegation",
        key,
        d["revision"].as_i64().ok_or("INVALID_CONTRACT")?,
    )?;
    peer_cas(db, cmd, c, text(&d, "peerDomain")?, false)?;
    if v["grantId"] != d["grantId"]
        || v["contractDigest"] != d["contractDigest"]
        || v["childRef"]["authorityDomain"] != d["peerDomain"]
        || v["childRef"]["tenantId"] != c.tenant
    {
        return Err("SOURCE_IDENTITY_DENIED".into());
    }
    let grant:Vec<u8>=db.query_row("SELECT body FROM federation_grants WHERE tenant_id=?1 AND domain_id=?2 AND grant_id=?3",params![c.tenant,c.domain,text(v,"grantId")?],|r|r.get(0)).map_err(sql)?;
    let grant: Value = serde_json::from_slice(&grant).map_err(|_| "INVALID_CONTRACT")?;
    if grant["childRef"] != v["childRef"] {
        return Err("SOURCE_IDENTITY_DENIED".into());
    }
    if v["kind"] == "RESULT" {
        let package = &v["resultPackage"];
        if package["childRef"] != v["childRef"]
            || package["grantId"] != v["grantId"]
            || package["contractDigest"] != v["contractDigest"]
        {
            return Err("SOURCE_IDENTITY_DENIED".into());
        }
    }
    let mut artifacts = vec![&v["artifactRef"]];
    if v["kind"] == "RESULT" {
        artifacts.extend(
            v["resultPackage"]["artifactRefs"]
                .as_array()
                .ok_or("INVALID_CONTRACT")?,
        );
    }
    let mut bytes = 0i64;
    for a in artifacts {
        if a["ref"]["tenantId"] != c.tenant
            || a["ref"]["authorityDomain"] != d["peerDomain"]
            || a["digest"]["kind"] != "ARTIFACT_CONTENT"
        {
            return Err("SOURCE_IDENTITY_DENIED".into());
        }
        // The envelope artifact may also occur in its package; count each once.
        if a != &v["artifactRef"] || bytes == 0 {
            bytes = bytes
                .checked_add(qty(a, "sizeBytes")?)
                .ok_or("FRAME_LIMIT")?;
        }
    }
    if bytes > 1_048_576 {
        return Err("FRAME_LIMIT".into());
    }
    db.execute(
        "INSERT INTO federation_evidence VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![
            c.tenant,
            c.domain,
            mid,
            key,
            text(&d, "peerDomain")?,
            qty(v, "sourceRevision")?,
            digest(v)?,
            canonical(v)?
        ],
    )
    .map_err(sql)?;
    // Peer evidence is a retained report, never a source invoice or owner Acceptance.
    let result = result(
        c,
        key,
        d["revision"].as_i64().ok_or("INVALID_CONTRACT")?,
        "PEER_EVIDENCE_RETAINED",
        vec![],
    );
    applied(db, c, mid, &result)?;
    crate::federation_waits::refresh(db, c)?;
    Ok(result)
}

pub(crate) fn close_disposition(db: &Connection, c: &VerifiedContext, p: &Value) -> Result<Value> {
    let fields = [
        "delegationRef",
        "delegationRevision",
        "allocationRef",
        "allocationRevision",
        "ownerRef",
        "remaining",
        "approvalRef",
    ];
    if p.as_object()
        .ok_or("INVALID_CONTRACT")?
        .keys()
        .any(|k| !fields.contains(&k.as_str()))
    {
        return Err("INVALID_CONTRACT".into());
    }
    if !crate::federation_artifacts::installed(db)? {
        return Err("UNSUPPORTED".into());
    }
    approved(c, p)?;
    let key = local(c, &p["delegationRef"])?;
    let old:Option<(String,Vec<u8>)>=db.query_row("SELECT payload_digest,result FROM federation_disposition_closures WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3",params![c.tenant,c.domain,key],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?;
    if let Some((digest, bytes)) = old {
        if digest != hash_bytes(&canonical(p)?) {
            return Err("IDEMPOTENCY_CONFLICT".into());
        }
        return serde_json::from_slice(&bytes).map_err(|_| "INVALID_CONTRACT".into());
    }
    let d = record(db, c, &key)?;
    let (allocation,remaining,owner):(String,i64,String)=db.query_row("SELECT allocation_id,remaining,owner FROM federation_disposition_holds WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3",params![c.tenant,c.domain,key],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(sql)?;
    if !matches!(text(&d, "phase")?, "CLOSED" | "CANCELLED")
        || local(c, &p["allocationRef"])? != allocation
        || local(c, &p["ownerRef"])? != owner
        || !c.active_principals.contains(&owner)
    {
        return Err("UNRESOLVED_EXPOSURE".into());
    }
    let unknown:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM federation_query_intents q LEFT JOIN reservations r ON r.tenant_id=q.tenant_id AND r.domain_id=q.domain_id AND r.reservation_id=q.query_id WHERE q.tenant_id=?1 AND q.domain_id=?2 AND q.delegation_key=?3 AND coalesce(r.finality,0)=0)",params![c.tenant,c.domain,key],|r|r.get(0)).map_err(sql)?;
    if unknown {
        return Err("UNRESOLVED_EXPOSURE".into());
    }
    let (mut budget, revision) = budget(db, c, &allocation)?;
    if qty(p, "allocationRevision")? != revision
        || qty(p, "delegationRevision")? != d["revision"].as_i64().ok_or("INVALID_CONTRACT")?
        || qty(p, "remaining")? != remaining
    {
        return Err("VERSION_CONFLICT".into());
    }
    budget.outstanding = budget
        .outstanding
        .checked_sub(remaining)
        .filter(|n| *n >= 0)
        .ok_or("UNRESOLVED_EXPOSURE")?;
    save_budget(db, c, &allocation, &budget)?;
    db.execute("UPDATE federation_disposition_holds SET remaining=0 WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3",params![c.tenant,c.domain,key]).map_err(sql)?;
    let result = json!({"delegationRef":r(c,&key),"state":"DISPOSITION_CLOSED","released":remaining.to_string()});
    db.execute(
        "INSERT INTO federation_disposition_closures VALUES(?1,?2,?3,?4,?5)",
        params![
            c.tenant,
            c.domain,
            key,
            hash_bytes(&canonical(p)?),
            canonical(&result)?
        ],
    )
    .map_err(sql)?;
    crate::runtime_state::audit(db, c, "FEDERATION_DISPOSITION_CLOSED", &key, &result)?;
    Ok(result)
}
