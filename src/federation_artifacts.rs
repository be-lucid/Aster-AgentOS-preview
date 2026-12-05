//! Purpose-bound report bodies remain peer reports until independent Acceptance.
use crate::{
    VerifiedContext,
    federation::*,
    federation_messages as msg,
    protocol::{hash_bytes, object_id as oid},
    work::*,
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::collections::BTreeMap;
pub(crate) fn installed(db: &Connection) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='federation_lifecycle_schema')",
        [],
        |r| r.get(0),
    )
    .map_err(sql)
}
pub(crate) fn verify(db: &Connection) -> Result<()> {
    if installed(db)? {
        let digest:String=db.query_row("SELECT ddl_digest FROM federation_lifecycle_schema WHERE version='federation-1/003'",[],|r|r.get(0)).map_err(sql)?;
        if digest != hash_bytes(include_bytes!("../contracts/federation/003.sql")) {
            return Err("UNSUPPORTED_STORAGE_VERSION".into());
        }
    }
    Ok(())
}
fn refs(v: &Value) -> Result<BTreeMap<String, Value>> {
    let mut refs = BTreeMap::new();
    let mut add = |a: &Value| -> Result<()> {
        let id = text(&a["ref"], "objectId")?.to_owned();
        if let Some(old) = refs.insert(id, a.clone())
            && old != *a
        {
            return Err("FEDERATION_MESSAGE_CONFLICT".into());
        }
        Ok(())
    };
    add(&v["artifactRef"])?;
    if v["kind"] == "RESULT" {
        for a in v["resultPackage"]["artifactRefs"]
            .as_array()
            .ok_or("INVALID_CONTRACT")?
        {
            add(a)?;
        }
    }
    if refs
        .values()
        .try_fold(0i64, |n, a| n.checked_add(qty(a, "sizeBytes").ok()?))
        .ok_or("FRAME_LIMIT")?
        > 1_048_576
    {
        return Err("FRAME_LIMIT".into());
    }
    Ok(refs)
}
pub(crate) fn publish(
    db: &Connection,
    c: &VerifiedContext,
    key: &str,
    revision: i64,
    v: &Value,
    bodies: &BTreeMap<String, Vec<u8>>,
) -> Result<Value> {
    if !installed(db)? {
        return Err("UNSUPPORTED".into());
    }
    let d = record(db, c, key)?;
    let w = text(&d, "workId")?;
    if d["role"] != "TARGET"
        || d["revision"].as_i64() != Some(revision)
        || !matches!(text(&d, "phase")?, "ACTIVE" | "FREEZING" | "CLOSED")
    {
        return Err("VERSION_CONFLICT".into());
    }
    let stable: String = db
        .query_row(
            "SELECT stable_authority FROM federation_local WHERE tenant_id=?1 AND domain_id=?2",
            params![c.tenant, c.domain],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if v["delegationId"] != key
        || v["grantId"] != d["grantId"]
        || v["contractDigest"] != d["contractDigest"]
        || v["childRef"] != r(c, w)
        || v["sourceIdentity"] != stable
        || v["kind"] != "RESULT"
    {
        return Err("SOURCE_IDENTITY_DENIED".into());
    }
    let pkg = &v["resultPackage"];
    if pkg["childRef"] != v["childRef"]
        || pkg["grantId"] != d["grantId"]
        || pkg["contractDigest"] != d["contractDigest"]
        || pkg["packageRef"]["tenantId"] != c.tenant
        || pkg["packageRef"]["authorityDomain"] != c.domain
    {
        return Err("SOURCE_IDENTITY_DENIED".into());
    }
    let artifacts = refs(v)?;
    if bodies.len() != artifacts.len() {
        return Err("EVIDENCE_UNAVAILABLE".into());
    }
    for (id, a) in &artifacts {
        let bytes = bodies.get(id).ok_or("EVIDENCE_UNAVAILABLE")?;
        if a["ref"] != r(c, id)
            || a["digest"]["kind"] != "ARTIFACT_CONTENT"
            || a["digest"]["hex"] != crate::protocol::artifact_content_digest(bytes)
            || qty(a, "sizeBytes")? != bytes.len() as i64
        {
            return Err("ARTIFACT_DIGEST_MISMATCH".into());
        }
        crate::runtime_state::available(db, c, w, a, text(&work(db, c, w)?.2, "purpose")?)?;
    }
    let old:Vec<Vec<u8>>=db.prepare("SELECT body FROM federation_outbox WHERE tenant_id=?1 AND domain_id=?2 AND delegation_id=?3 AND kind='EVIDENCE'").map_err(sql)?.query_map(params![c.tenant,c.domain,key],|r|r.get(0)).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
    for body in old {
        let old: Value = serde_json::from_slice(&body).map_err(|_| "INVALID_CONTRACT")?;
        if old["payload"]["kind"] == "RESULT"
            && old["payload"]["sourceIdentity"] == v["sourceIdentity"]
            && old["payload"]["sourceRevision"] == v["sourceRevision"]
        {
            if old["payload"] != *v {
                return Err("FEDERATION_MESSAGE_CONFLICT".into());
            }
            return Ok(json!({"messageId":old["messageId"],"state":"PUBLISHED"}));
        }
    }
    let mid = msg::enqueue(
        db,
        c,
        text(&d, "peerDomain")?,
        key,
        "EVIDENCE",
        v.clone(),
        text(&v["resultPackage"]["packageRef"], "objectId")?,
        text(&d["contract"], "notAfter")?,
    )?;
    msg::spool_room(db, c, false, bodies.values().map(Vec::len).sum())?;
    for (id, a) in artifacts {
        db.execute(
            "INSERT INTO federation_artifact_bodies VALUES(?1,?2,'OUT',?3,?4,?4,?5,?6)",
            params![
                c.tenant,
                c.domain,
                mid,
                id,
                text(&a["digest"], "hex")?,
                bodies[&id]
            ],
        )
        .map_err(sql)?;
    }
    Ok(json!({"messageId":mid,"state":"PUBLISHED"}))
}
pub(crate) fn body(db: &Connection, c: &VerifiedContext, mid: &str, id: &str) -> Result<Vec<u8>> {
    // Export only a report emitted by this authority to its still-readable peer.
    let bytes:Vec<u8>=db.query_row("SELECT body FROM federation_outbox WHERE tenant_id=?1 AND domain_id=?2 AND message_id=?3 AND kind='EVIDENCE'",params![c.tenant,c.domain,mid],|r|r.get(0)).map_err(sql)?;
    let s: Value = serde_json::from_slice(&bytes).map_err(|_| "INVALID_CONTRACT")?;
    msg::peer(db, c, text(&s, "receiverDomain")?, false)?;
    db.query_row("SELECT body FROM federation_artifact_bodies WHERE tenant_id=?1 AND domain_id=?2 AND direction='OUT' AND message_id=?3 AND foreign_artifact=?4",params![c.tenant,c.domain,mid,id],|r|r.get(0)).map_err(sql)
}
pub(crate) fn adopt(
    db: &Connection,
    c: &VerifiedContext,
    mid: &str,
    id: &str,
    bytes: &[u8],
) -> Result<Value> {
    if !installed(db)? {
        return Err("UNSUPPORTED".into());
    }
    let e = message(db, c, mid, "EVIDENCE", false)?;
    let s = &e["statement"];
    let v = &s["payload"];
    let d = record(db, c, text(s, "delegationId")?)?;
    if d["role"] != "SOURCE"
        || d["peerDomain"] != s["senderDomain"]
        || v["grantId"] != d["grantId"]
        || v["contractDigest"] != d["contractDigest"]
    {
        return Err("SOURCE_IDENTITY_DENIED".into());
    }
    let artifacts = refs(v)?;
    let a = artifacts.get(id).ok_or("EVIDENCE_UNAVAILABLE")?;
    if a["ref"]["authorityDomain"] != d["peerDomain"]
        || a["ref"]["tenantId"] != c.tenant
        || qty(a, "sizeBytes")? != bytes.len() as i64
        || a["digest"]["hex"] != crate::protocol::artifact_content_digest(bytes)
    {
        return Err("ARTIFACT_DIGEST_MISMATCH".into());
    }
    let local = oid("peer-body", &[mid, id]);
    let w = text(&d, "workId")?;
    let contract = work(db, c, w)?.2;
    let owner = local_owner(db, c, w)?;
    let retained:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM federation_artifact_bodies WHERE tenant_id=?1 AND domain_id=?2 AND direction='IN' AND message_id=?3 AND foreign_artifact=?4)",params![c.tenant,c.domain,mid,id],|r|r.get(0)).map_err(sql)?;
    if !retained {
        msg::spool_room(db, c, false, bytes.len())?;
    }
    db.execute(
        "INSERT OR IGNORE INTO artifacts VALUES(?1,?2,?3,?4,?5,?6,'1',?7,?8,'AVAILABLE',0)",
        params![
            c.tenant,
            c.domain,
            local,
            crate::protocol::artifact_content_digest(bytes),
            bytes.len() as i64,
            text(a, "mediaType")?,
            text(&contract, "purpose")?,
            owner
        ],
    )
    .map_err(sql)?;
    let exact:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM artifacts WHERE tenant_id=?1 AND domain_id=?2 AND artifact_id=?3 AND digest=?4 AND bytes=?5 AND media_type=?6 AND state='AVAILABLE' AND purpose=?7)",params![c.tenant,c.domain,local,crate::protocol::artifact_content_digest(bytes),bytes.len() as i64,text(a,"mediaType")?,text(&contract,"purpose")?],|r|r.get(0)).map_err(sql)?;
    if !exact {
        return Err("ARTIFACT_IDENTITY_CONFLICT".into());
    }
    db.execute(
        "INSERT OR IGNORE INTO runtime_artifact_work VALUES(?1,?2,?3,?4)",
        params![c.tenant, c.domain, local, w],
    )
    .map_err(sql)?;
    db.execute(
        "INSERT OR IGNORE INTO artifact_access VALUES(?1,?2,?3,?4,?5)",
        params![
            c.tenant,
            c.domain,
            local,
            owner,
            text(&contract, "purpose")?
        ],
    )
    .map_err(sql)?;
    db.execute(
        "INSERT OR IGNORE INTO federation_artifact_bodies VALUES(?1,?2,'IN',?3,?4,?5,?6,?7)",
        params![
            c.tenant,
            c.domain,
            mid,
            id,
            local,
            crate::protocol::artifact_content_digest(bytes),
            bytes
        ],
    )
    .map_err(sql)?;
    crate::federation_waits::refresh(db, c)?;
    Ok(
        json!({"artifactRef":{"ref":r(c,&local),"digest":a["digest"],"sizeBytes":a["sizeBytes"],"mediaType":a["mediaType"],"storageVersion":"1"},"workRef":r(c,w),"purpose":contract["purpose"],"available":true,"provenanceMessageId":mid,"businessAcceptance":false}),
    )
}
fn local_owner(db: &Connection, c: &VerifiedContext, w: &str) -> Result<String> {
    db.query_row(
        "SELECT owner FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3",
        params![c.tenant, c.domain, oid("owner", &[w])],
        |r| r.get(0),
    )
    .map_err(sql)
}
pub(crate) fn complete(db: &Connection, c: &VerifiedContext, mid: &str, v: &Value) -> Result<bool> {
    if !installed(db)? {
        return Ok(false);
    }
    for (id, a) in refs(v)? {
        let ok:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM federation_artifact_bodies b JOIN artifacts a ON a.tenant_id=b.tenant_id AND a.domain_id=b.domain_id AND a.artifact_id=b.local_artifact WHERE b.tenant_id=?1 AND b.domain_id=?2 AND b.direction='IN' AND b.message_id=?3 AND b.foreign_artifact=?4 AND b.digest=?5 AND a.state='AVAILABLE' AND a.digest=b.digest)",params![c.tenant,c.domain,mid,id,text(&a["digest"],"hex")?],|r|r.get(0)).map_err(sql)?;
        if !ok {
            return Ok(false);
        }
    }
    Ok(true)
}
