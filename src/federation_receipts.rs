//! Adoption of authenticated acknowledgements; never evidence of source finality.
use crate::{VerifiedContext, federation::*, protocol::canonical, work::*};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

pub(crate) fn apply(db: &Connection, c: &VerifiedContext, mid: &str) -> Result<Value> {
    let (bytes, state, prior): (Vec<u8>, String, Option<Vec<u8>>) = db.query_row(
        "SELECT body,state,result FROM federation_inbox WHERE tenant_id=?1 AND domain_id=?2 AND message_id=?3",
        params![c.tenant,c.domain,mid], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
    ).optional().map_err(sql)?.ok_or("EVIDENCE_REQUIRED")?;
    let envelope: Value = serde_json::from_slice(&bytes).map_err(|_| "INVALID_CONTRACT")?;
    let s = &envelope["statement"];
    let kind = text(s, "kind")?;
    if !matches!(kind, "ACTIVATED" | "STOP_APPLIED") {
        return Err("INVALID_RECEIPT_KIND".into());
    }
    if state == "APPLIED" {
        return serde_json::from_slice(&prior.ok_or("EVIDENCE_REQUIRED")?)
            .map_err(|_| "INVALID_CONTRACT".into());
    }
    message(db, c, mid, kind, false)?;
    let key = text(s, "delegationId")?;
    let d = record(db, c, key)?;
    if d["role"] != "SOURCE" || d["peerDomain"] != s["senderDomain"] {
        return Err("SOURCE_IDENTITY_DENIED".into());
    }
    let origin:Vec<u8>=db.query_row("SELECT body FROM federation_outbox WHERE tenant_id=?1 AND domain_id=?2 AND message_id=?3 AND peer_domain=?4 AND delegation_id=?5",params![c.tenant,c.domain,text(s,"causationId")?,text(s,"senderDomain")?,key],|r|r.get(0)).optional().map_err(sql)?.ok_or("ORIGINAL_MESSAGE_REQUIRED")?;
    let origin: Value = serde_json::from_slice(&origin).map_err(|_| "INVALID_CONTRACT")?;
    let p = &s["payload"];
    let result = if kind == "ACTIVATED" {
        if origin["kind"] != "GRANT"
            || origin["payload"]["grantId"] != p["grantId"]
            || origin["payload"]["childRef"] != p["childRef"]
            || d["grantId"] != p["grantId"]
            || crate::protocol::hash_bytes(&canonical(&origin["payload"])?)
                != text(p, "importDigest")?
        {
            return Err("SOURCE_IDENTITY_DENIED".into());
        }
        // A delayed ACK must never undo STOP, freeze, settlement, or closure.
        if d["phase"] == "GRANTED" {
            db.execute("UPDATE delegations SET phase='ACTIVE',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND delegation_key=?3",params![c.tenant,c.domain,key]).map_err(sql)?;
        }
        let current = record(db, c, key)?;
        json!({"messageId":mid,"delegationRef":r(c,key),"state":current["phase"],"peerState":"ACTIVE","peerAcknowledgementOnly":true})
    } else {
        if origin["kind"] != "STOP"
            || origin["payload"]["controlRevision"] != p["controlRevision"]
            || p["admissionBlocked"] != true
            || qty(p, "controlRevision")?
                > d["controlRevision"].as_i64().ok_or("INVALID_CONTRACT")?
        {
            return Err("SOURCE_IDENTITY_DENIED".into());
        }
        // Preserve every peer assertion, but distinguish it from independently
        // proven worker exit, source gate and final bill on the receiving B.
        json!({"messageId":mid,"delegationRef":r(c,key),"state":"ADMISSION_BLOCKED","peerReport":p,"workersExited":false,"sourceGateFrozen":false,"costFinal":false})
    };
    applied(db, c, mid, &result)?;
    crate::federation_waits::refresh(db, c)?;
    crate::runtime_state::audit(db, c, "FEDERATION_RECEIPT_ADOPTED", mid, &result)?;
    Ok(result)
}
