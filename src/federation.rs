//! Federation-1 local transitions. Only B writes Work/resource authority.
use crate::{
    VerifiedContext, federation_messages as msg,
    protocol::{canonical, hash_bytes},
    work::*,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::sync::OnceLock;
pub(crate) type Result<T> = std::result::Result<T, String>;

pub(crate) fn installed(db: &Connection) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='federation_schema')",
        [],
        |r| r.get(0),
    )
    .map_err(sql)
}
pub(crate) fn verify_storage(db: &Connection) -> Result<()> {
    if installed(db)? {
        let (v, d): (String, String) = db
            .query_row(
                "SELECT version,ddl_digest FROM federation_schema",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(sql)?;
        if v != "federation-1/001"
            || d != hash_bytes(include_bytes!("../contracts/federation/001.sql"))
        {
            return Err("UNSUPPORTED_STORAGE_VERSION".into());
        }
    }
    Ok(())
}
pub fn protocol_digest() -> String {
    hash_bytes(include_bytes!(
        "../contracts/federation/messages.schema.json"
    ))
}
pub fn validate(v: &Value) -> Result<()> {
    static SCHEMA: OnceLock<jsonschema::Validator> = OnceLock::new();
    SCHEMA
        .get_or_init(|| {
            jsonschema::draft202012::options()
                .should_validate_formats(true)
                .build(
                    &serde_json::from_str(include_str!(
                        "../contracts/federation/commands.schema.json"
                    ))
                    .expect("federation schema"),
                )
                .expect("federation schema")
        })
        .validate(v)
        .map_err(|_| "INVALID_CONTRACT".into())
}
pub(crate) fn validate_result(kind: &str, v: &Value) -> Result<()> {
    static SCHEMA: OnceLock<jsonschema::Validator> = OnceLock::new();
    SCHEMA
        .get_or_init(|| {
            jsonschema::draft202012::options()
                .should_validate_formats(true)
                .build(
                    &serde_json::from_str(include_str!(
                        "../contracts/federation/responses.schema.json"
                    ))
                    .expect("federation response"),
                )
                .expect("federation response")
        })
        .validate(&json!({"commandType":kind,"response":v}))
        .map_err(|e| format!("INTERNAL_RESULT_CONTRACT:{e}"))
}
pub(crate) fn permission(k: &str) -> Option<&'static str> {
    Some(match k {
        "RegisterFederationPeer" => "federation.peer.register",
        "OfferDelegation" => "delegation.offer",
        "PrepareDelegation" => "delegation.prepare",
        "GrantDelegation" => "delegation.grant",
        "ActivateDelegation" => "delegation.activate",
        "RequestDelegationStop" => "delegation.stop",
        "ApplyDelegationStop" => "delegation.stop.apply",
        "RecordDelegationEvidence" => "delegation.evidence",
        "FreezeDelegationSlice" => "delegation.freeze",
        "SealDelegationSettlement" => "delegation.settle.seal",
        "ApplyDelegationSettlement" => "delegation.settle.apply",
        "QueryDelegationOriginal" => "delegation.query",
        "RegisterWait" => "wait.register",
        "ConsumeWait" => "wait.consume",
        "ExpireWait" => "wait.expire",
        _ => return None,
    })
}
pub(crate) fn safe_disposition(k: &str) -> bool {
    matches!(
        k,
        "RegisterFederationPeer"
            | "RequestDelegationStop"
            | "ApplyDelegationStop"
            | "RecordDelegationEvidence"
            | "FreezeDelegationSlice"
            | "SealDelegationSettlement"
            | "ApplyDelegationSettlement"
            | "QueryDelegationOriginal"
    )
}
pub(crate) fn local(c: &VerifiedContext, r: &Value) -> Result<String> {
    if r["tenantId"] != c.tenant || r["authorityDomain"] != c.domain {
        return Err("DENIED".into());
    }
    Ok(text(r, "objectId")?.into())
}
pub(crate) fn approved(c: &VerifiedContext, p: &Value) -> Result<()> {
    let reference = local(c, &p["approvalRef"])?;
    let mut body = p.clone();
    body.as_object_mut()
        .ok_or("INVALID_CONTRACT")?
        .remove("approvalRef");
    if !c.verified_evidence.contains(&reference)
        || c.approved_payloads.get(&reference) != Some(&hash_bytes(&canonical(&body)?))
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    Ok(())
}
pub(crate) fn cas(
    c: &Value,
    ctx: &VerifiedContext,
    key: &str,
    object: &str,
    actual: i64,
) -> Result<()> {
    if local(ctx, &c["expectedVersions"][key]["ref"])? != object {
        return Err("VERSION_CONFLICT".into());
    }
    revision(c, key, object, actual)
}
pub(crate) fn result(
    c: &VerifiedContext,
    object: &str,
    revision: i64,
    state: &str,
    outbox: Vec<String>,
) -> Value {
    json!({"objectRef":r(c,object),"revision":revision.to_string(),"state":state,"outboxRefs":outbox.iter().map(|i|r(c,i)).collect::<Vec<_>>()})
}
// Columns are deliberately ordered with the immutable delegation snapshot query.
type DelegationRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    i64,
    i64,
    String,
    Option<String>,
    Vec<u8>,
);
pub(crate) fn record(db: &Connection, c: &VerifiedContext, key: &str) -> Result<Value> {
    let (source,id,role,peer,work,phase,contract,vector,grant,control,revision,offer,prepared,body):DelegationRow=db.query_row("SELECT source_domain,delegation_id,role,peer_domain,work_id,phase,contract_digest,vector_digest,grant_id,control_revision,revision,offer_digest,prepared_digest,body FROM delegations WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3",params![c.tenant,c.domain,key],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?,r.get(10)?,r.get(11)?,r.get(12)?,r.get(13)?))).optional().map_err(sql)?.ok_or("DELEGATION_NOT_FOUND")?;
    Ok(
        json!({"key":key,"sourceDomain":source,"delegationId":id,"role":role,"peerDomain":peer,"workId":work,"phase":phase,"contractDigest":contract,"vectorDigest":vector,"grantId":grant,"controlRevision":control,"revision":revision,"offerDigest":offer,"preparedDigest":prepared,"contract":serde_json::from_slice::<Value>(&body).map_err(|_|"INVALID_CONTRACT")?}),
    )
}
pub(crate) fn peer_cas(
    db: &Connection,
    cmd: &Value,
    c: &VerifiedContext,
    name: &str,
    new: bool,
) -> Result<Value> {
    let p = msg::peer(db, c, name, new)?;
    cas(cmd, c, "peerHead", name, qty(&p, "revision")?)?;
    Ok(p)
}
pub(crate) fn message(
    db: &Connection,
    c: &VerifiedContext,
    id: &str,
    kind: &str,
    new: bool,
) -> Result<Value> {
    let (body,state):(Vec<u8>,String)=db.query_row("SELECT body,state FROM federation_inbox WHERE tenant_id=?1 AND domain_id=?2 AND message_id=?3",params![c.tenant,c.domain,id],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?.ok_or("EVIDENCE_REQUIRED")?;
    let e: Value = serde_json::from_slice(&body).map_err(|_| "INVALID_CONTRACT")?;
    let s = &e["statement"];
    if s["kind"] != kind
        || !(matches!(state.as_str(), "READY" | "APPLIED")
            || matches!(kind, "STOP" | "STOP_APPLIED") && state == "BUFFERED_GAP")
    {
        return Err(if state == "DISPUTED" {
            "FEDERATION_MESSAGE_CONFLICT"
        } else {
            "MESSAGE_GAP"
        }
        .into());
    }
    if kind == "SETTLEMENT" {
        let disputed:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM federation_stream_heads WHERE tenant_id=?1 AND domain_id=?2 AND peer_domain=?3 AND disputed=1)",params![c.tenant,c.domain,text(s,"senderDomain")?],|r|r.get(0)).map_err(sql)?;
        if disputed {
            return Err("FEDERATION_MESSAGE_CONFLICT".into());
        }
    }
    if new {
        msg::peer(db, c, text(s, "senderDomain")?, true)?;
        let bad:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM federation_stream_heads WHERE tenant_id=?1 AND domain_id=?2 AND peer_domain=?3 AND (disputed=1 OR observed>contiguous))",params![c.tenant,c.domain,text(s,"senderDomain")?],|r|r.get(0)).map_err(sql)?;
        if bad {
            return Err("MESSAGE_GAP".into());
        }
        if text(s, "notAfter")? <= c.now.as_str() || text(s, "issuedAt")? > c.now.as_str() {
            return Err("DEADLINE_EXCEEDED".into());
        }
    }
    Ok(e)
}
pub(crate) fn applied(db: &Connection, c: &VerifiedContext, id: &str, v: &Value) -> Result<()> {
    db.execute("UPDATE federation_inbox SET state='APPLIED',result=?4 WHERE tenant_id=?1 AND domain_id=?2 AND message_id=?3 AND (state IN('READY','APPLIED') OR (state='BUFFERED_GAP' AND kind IN('STOP','STOP_APPLIED')))",params![c.tenant,c.domain,id,canonical(v)?]).map_err(sql)?;
    Ok(())
}
pub(crate) fn not_stopped(
    db: &Connection,
    c: &VerifiedContext,
    source: &str,
    id: &str,
) -> Result<()> {
    let deny:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM federation_tombstones WHERE tenant_id=?1 AND domain_id=?2 AND source_domain=?3 AND delegation_id=?4)",params![c.tenant,c.domain,source,id],|r|r.get(0)).map_err(sql)?;
    if deny {
        return Err("DELEGATION_STOPPED".into());
    }
    Ok(())
}
pub(crate) fn fence(db: &Connection, c: &VerifiedContext, w: &str) -> Result<()> {
    let bindings:Vec<(String,i64)>=db.prepare("SELECT binding_id,revision FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND admission<>'RETIRED' AND desired_mode<>'STOP'").map_err(sql)?.query_map(params![c.tenant,c.domain,w],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
    for (binding, revision) in bindings {
        let id = crate::protocol::object_id("federation-stop", &[&binding, &revision.to_string()]);
        crate::actions::enqueue(
            db,
            c,
            &id,
            "SUPERVISOR",
            &json!({"bindingRef":r(c,&binding),"mode":"STOP"}),
        )?;
    }
    db.execute("UPDATE delegated_child_origins SET state='FROZEN' WHERE tenant_id=?1 AND domain_id=?2 AND child_id=?3 AND state IN('PREPARED','ACTIVE')",params![c.tenant,c.domain,w]).map_err(sql)?;
    db.execute("UPDATE run_bindings SET admission='FENCED',desired_mode='STOP',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND admission<>'RETIRED'",params![c.tenant,c.domain,w]).map_err(sql)?;
    Ok(())
}
pub(crate) fn deny_remote(
    db: &Connection,
    c: &VerifiedContext,
    source: &str,
    p: &Value,
) -> Result<()> {
    let id = text(p, "delegationId")?;
    let rev = qty(p, "controlRevision")?;
    if rev == 0 {
        return Err("INVALID_CONTRACT".into());
    }
    db.execute("INSERT INTO federation_tombstones VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(tenant_id,domain_id,source_domain,delegation_id) DO UPDATE SET control_revision=max(control_revision,excluded.control_revision)",params![c.tenant,c.domain,source,id,rev,text(p,"reason")?]).map_err(sql)?;
    let row:Option<(String,String)>=db.query_row("SELECT delegation_key,work_id FROM delegations WHERE tenant_id=?1 AND domain_id=?2 AND source_domain=?3 AND delegation_id=?4 AND role='TARGET'",params![c.tenant,c.domain,source,id],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?;
    if let Some((key, w)) = row {
        fence(db, c, &w)?;
        db.execute("UPDATE delegations SET control_revision=max(control_revision,?4),revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3",params![c.tenant,c.domain,key,rev]).map_err(sql)?;
    }
    Ok(())
}
/// All new execution paths, including native model calls, must re-read this guard.
pub(crate) fn admission(db: &Connection, c: &VerifiedContext, w: &str) -> Result<()> {
    if !installed(db)? {
        return Ok(());
    }
    let origin:Option<(String,String,String,String)>=db.query_row("SELECT state,source_domain,delegation_id,not_after FROM delegated_child_origins WHERE tenant_id=?1 AND domain_id=?2 AND child_id=?3",params![c.tenant,c.domain,w],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(sql)?;
    if let Some((state, source, id, expiry)) = origin {
        if state != "ACTIVE" || expiry <= c.now {
            return Err("DELEGATION_NOT_ACTIVE".into());
        }
        not_stopped(db, c, &source, &id)?;
        msg::peer(db, c, &source, true)?;
        let gap:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM federation_stream_heads WHERE tenant_id=?1 AND domain_id=?2 AND peer_domain=?3 AND (observed>contiguous OR disputed=1))",params![c.tenant,c.domain,source],|r|r.get(0)).map_err(sql)?;
        if gap {
            return Err("MESSAGE_GAP".into());
        }
    }
    Ok(())
}
pub(crate) fn guard_command(db: &Connection, cmd: &Value, c: &VerifiedContext) -> Result<()> {
    if !installed(db)? {
        return Ok(());
    }
    let p = &cmd["payload"];
    let kind = text(cmd, "payloadType")?;
    if matches!(kind, "ReturnAllocation" | "AllocateChild" | "AmendContract") {
        let w = if kind == "ReturnAllocation" {
            db.query_row("SELECT work_id FROM allocations WHERE tenant_id=?1 AND domain_id=?2 AND allocation_id=?3",params![c.tenant,c.domain,id(p,"allocationRef")?],|r|r.get::<_,String>(0)).optional().map_err(sql)?
        } else {
            p[if kind == "AllocateChild" {
                "parentRef"
            } else {
                "workRef"
            }]["objectId"]
                .as_str()
                .map(str::to_string)
        };
        if let Some(w) = w {
            let foreign:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM delegated_child_origins WHERE tenant_id=?1 AND domain_id=?2 AND child_id=?3)",params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)?;
            if foreign {
                return Err("FEDERATED_ORIGIN_REQUIRES_SETTLEMENT".into());
            }
        }
    }
    let w=match kind {
  "BindRun"|"ContinueAsNewRun"|"ResumeNative"=>Some(local(c,&p["workRef"])?),
  "AllocateChild"=>Some(local(c,&p["parentRef"])?),
  "ReserveAction"=>Some(local(c,&p["spec"]["originWorkRef"])?),
  "ActivateBinding"|"ConfirmEnvironment"=>db.query_row("SELECT work_id FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,id(p,"bindingRef")?],|r|r.get(0)).optional().map_err(sql)?,
  "AdmitAttempt" if p["purpose"]=="EXECUTE"=>db.query_row("SELECT work_id FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3",params![c.tenant,c.domain,id(p,"actionRef")?],|r|r.get(0)).optional().map_err(sql)?,_=>None};
    if let Some(w) = w {
        if kind == "ReserveAction" || kind == "AdmitAttempt" && p["purpose"] == "EXECUTE" {
            let foreign:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM delegated_child_origins WHERE tenant_id=?1 AND domain_id=?2 AND child_id=?3)",params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)?;
            if foreign {
                return Err("SHARED_CLAIM_REQUIRED".into());
            }
        }
        admission(db, c, &w)?;
    }
    Ok(())
}

pub(crate) fn execute(db: &Connection, cmd: &Value, c: &VerifiedContext) -> Result<Value> {
    let p = &cmd["payload"];
    let kind = text(cmd, "payloadType")?;
    match kind {
        "RegisterFederationPeer" => {
            approved(c, p)?;
            let v = &p["peer"];
            let name = text(v, "peerDomain")?;
            if name == c.domain
                || v["protocolDigest"] != protocol_digest()
                || v["qualification"] != "DEV_BOUNDED"
                || qty(v, "retentionDays")? < 30
                || qty(v, "queryWindowDays")? > qty(v, "retentionDays")?
                || qty(v, "maxClockSkewSeconds")? > 5
                || qty(v, "authorityEpoch")? != 1
                || !c.active_principals.contains(&local(c, &v["assessorRef"])?)
                || v["evidenceRefs"]
                    .as_array()
                    .ok_or("INVALID_CONTRACT")?
                    .is_empty()
            {
                return Err("PEER_UNQUALIFIED".into());
            }
            for e in v["evidenceRefs"].as_array().ok_or("INVALID_CONTRACT")? {
                if !c.verified_evidence.contains(&local(c, e)?) {
                    return Err("EVIDENCE_REQUIRED".into());
                }
            }
            let old:Option<i64>=db.query_row("SELECT revision FROM federation_peer_heads WHERE tenant_id=?1 AND domain_id=?2 AND peer_domain=?3",params![c.tenant,c.domain,name],|r|r.get(0)).optional().map_err(sql)?;
            if v["state"] == "FINAL" {
                let unresolved:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM delegations WHERE tenant_id=?1 AND domain_id=?2 AND peer_domain=?3 AND phase NOT IN('CLOSED','CANCELLED')) OR EXISTS(SELECT 1 FROM federation_disposition_holds WHERE tenant_id=?1 AND domain_id=?2 AND remaining>0) OR EXISTS(SELECT 1 FROM federation_query_intents q LEFT JOIN reservations r ON r.tenant_id=q.tenant_id AND r.domain_id=q.domain_id AND r.reservation_id=q.query_id WHERE q.tenant_id=?1 AND q.domain_id=?2 AND coalesce(r.finality,0)=0)",params![c.tenant,c.domain,name],|r|r.get(0)).map_err(sql)?;
                if unresolved {
                    return Err("UNRESOLVED_EXPOSURE".into());
                }
            }
            cas(cmd, c, "peerHead", name, old.unwrap_or(0))?;
            let rev = old
                .unwrap_or(0)
                .checked_add(1)
                .ok_or("MAINTENANCE_REQUIRED")?;
            if qty(v, "revision")? != rev || text(v, "validUntil")? <= c.now.as_str() {
                return Err("PEER_UNQUALIFIED".into());
            }
            if old.is_some() {
                let previous = msg::peer(db, c, name, false)?;
                if previous["stableAuthority"] != v["stableAuthority"]
                    || previous["installationId"] != v["installationId"]
                    || previous["authorityEpoch"] != v["authorityEpoch"]
                {
                    return Err("RECOVERY_PROOF_REQUIRED".into());
                }
            }
            // This first contract is exactly two independent domains, not an open peer mesh.
            let second_peer:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM federation_peer_heads WHERE tenant_id=?1 AND domain_id=?2 AND peer_domain<>?3)",params![c.tenant,c.domain,name],|r|r.get(0)).map_err(sql)?;
            if second_peer {
                return Err("UNSUPPORTED_PEER_TOPOLOGY".into());
            }
            let alias:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM federation_peers WHERE tenant_id=?1 AND domain_id=?2 AND peer_domain<>?3 AND stable_authority=?4) OR EXISTS(SELECT 1 FROM federation_local WHERE tenant_id=?1 AND domain_id=?2 AND stable_authority=?4)",params![c.tenant,c.domain,name,text(v,"stableAuthority")?],|r|r.get(0)).map_err(sql)?;
            if alias {
                return Err("PEER_UNQUALIFIED".into());
            }
            if old.is_some() {
                let previous = msg::peer(db, c, name, false)?;
                for old_key in previous["keys"].as_array().ok_or("INVALID_CONTRACT")? {
                    if !v["keys"]
                        .as_array()
                        .ok_or("INVALID_CONTRACT")?
                        .iter()
                        .any(|k| {
                            k["keyId"] == old_key["keyId"]
                                && k["publicKeyHex"] == old_key["publicKeyHex"]
                                && text(k, "notAfter").ok() >= text(old_key, "notAfter").ok()
                        })
                    {
                        return Err("HISTORICAL_KEY_REQUIRED".into());
                    }
                }
            }
            db.execute(
                "INSERT INTO federation_peers VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    c.tenant,
                    c.domain,
                    name,
                    rev,
                    text(v, "stableAuthority")?,
                    text(v, "installationId")?,
                    qty(v, "authorityEpoch")?,
                    canonical(v)?
                ],
            )
            .map_err(sql)?;
            db.execute("INSERT INTO federation_peer_heads VALUES(?1,?2,?3,?4) ON CONFLICT(tenant_id,domain_id,peer_domain) DO UPDATE SET revision=excluded.revision",params![c.tenant,c.domain,name,rev]).map_err(sql)?;
            Ok(result(c, name, rev, "REGISTERED", vec![]))
        }
        "OfferDelegation" | "PrepareDelegation" | "GrantDelegation" | "ActivateDelegation" => {
            crate::federation_resources::handshake(db, cmd, c)
        }
        "FreezeDelegationSlice" | "SealDelegationSettlement" | "ApplyDelegationSettlement" => {
            crate::federation_resources::settle(db, cmd, c)
        }
        "RequestDelegationStop" => {
            let key = local(c, &p["delegationRef"])?;
            let d = record(db, c, &key)?;
            cas(
                cmd,
                c,
                "delegation",
                &key,
                d["revision"].as_i64().ok_or("INVALID_CONTRACT")?,
            )?;
            if d["role"] != "SOURCE" {
                return Err("DENIED".into());
            }
            if d["phase"] == "CANCELLED" || d["phase"] == "CLOSED" {
                return Ok(result(
                    c,
                    &key,
                    d["revision"].as_i64().unwrap(),
                    text(&d, "phase")?,
                    vec![],
                ));
            }
            let cancelled = d["phase"] == "HELD";
            if cancelled {
                crate::federation_resources::cancel_held(db, c, &key)?;
            }
            let revision = d["controlRevision"]
                .as_i64()
                .ok_or("INVALID_CONTRACT")?
                .checked_add(1)
                .ok_or("MAINTENANCE_REQUIRED")?;
            let stop = json!({"delegationId":d["delegationId"],"controlRevision":revision.to_string(),"reason":p["reason"]});
            deny_remote(db, c, &c.domain, &stop)?;
            let out = msg::enqueue(
                db,
                c,
                text(&d, "peerDomain")?,
                text(&d, "delegationId")?,
                "STOP",
                stop,
                text(cmd, "requestId")?,
                text(cmd, "deadline")?,
            )?;
            let phase = if cancelled {
                "CANCELLED"
            } else {
                "STOP_REQUESTED"
            };
            db.execute("UPDATE delegations SET phase=?4,control_revision=?5,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3",params![c.tenant,c.domain,key,phase,revision]).map_err(sql)?;
            Ok(result(
                c,
                &key,
                d["revision"].as_i64().unwrap() + 1,
                phase,
                vec![out],
            ))
        }
        "ApplyDelegationStop" => {
            let message_id = text(p, "messageId")?;
            let prior:Option<Vec<u8>>=db.query_row("SELECT result FROM federation_inbox WHERE tenant_id=?1 AND domain_id=?2 AND message_id=?3 AND state='APPLIED'",params![c.tenant,c.domain,message_id],|r|r.get(0)).optional().map_err(sql)?.flatten();
            if let Some(bytes) = prior {
                return serde_json::from_slice(&bytes).map_err(|_| "INVALID_CONTRACT".into());
            }
            let e = message(db, c, message_id, "STOP", false)?;
            let s = &e["statement"];
            let sender = text(s, "senderDomain")?;
            let peer = peer_cas(db, cmd, c, sender, false)?;
            let _ = peer;
            cas(cmd, c, "inbox", message_id, 0)?;
            deny_remote(db, c, sender, &s["payload"])?;
            let out = msg::enqueue(
                db,
                c,
                sender,
                text(s, "delegationId")?,
                "STOP_APPLIED",
                json!({"delegationId":s["delegationId"],"controlRevision":s["payload"]["controlRevision"],"admissionBlocked":true,"workersExited":false,"sourceGateFrozen":false,"costFinal":false,"unresolvedRefs":[]}),
                message_id,
                text(cmd, "deadline")?,
            )?;
            let v = result(c, message_id, 0, "ADMISSION_BLOCKED", vec![out]);
            applied(db, c, message_id, &v)?;
            Ok(v)
        }
        "QueryDelegationOriginal" => crate::federation_resources::query(db, cmd, c),
        "RecordDelegationEvidence" => crate::federation_resources::evidence(db, cmd, c),
        "RegisterWait" | "ConsumeWait" | "ExpireWait" => crate::work::execute(db, cmd, c),
        _ => Err("UNSUPPORTED".into()),
    }
}

pub(crate) fn closure_allowed(db: &Connection, c: &VerifiedContext, w: &str) -> Result<()> {
    if !installed(db)? {
        return Ok(());
    }
    let unresolved:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM delegations WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND phase NOT IN('CLOSED','CANCELLED'))",params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)?;
    if unresolved {
        return Err("UNRESOLVED_EXPOSURE".into());
    }
    Ok(())
}
