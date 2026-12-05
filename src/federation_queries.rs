//! Original-query report transfer. Reports never settle source costs or effects.
use crate::{
    VerifiedContext,
    federation::*,
    federation_messages as msg,
    protocol::{artifact_content_digest, canonical},
    work::*,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
pub(crate) fn respond(db: &Connection, c: &VerifiedContext, mid: &str) -> Result<Value> {
    if !crate::federation_artifacts::installed(db)? {
        return Err("UNSUPPORTED".into());
    }
    let e = message(db, c, mid, "QUERY", false)?;
    let s = &e["statement"];
    let key = text(s, "delegationId")?;
    let d = record(db, c, key)?;
    if d["role"] != "TARGET"
        || d["peerDomain"] != s["senderDomain"]
        || d["grantId"].is_null()
        || s["payload"]["grantId"] != d["grantId"]
    {
        return Err("ORIGINAL_GRANT_REQUIRED".into());
    }
    if let Some(body)=db.query_row("SELECT result FROM federation_inbox WHERE tenant_id=?1 AND domain_id=?2 AND message_id=?3 AND state='APPLIED'",params![c.tenant,c.domain,mid],|r|r.get::<_,Vec<u8>>(0)).optional().map_err(sql)? {return serde_json::from_slice(&body).map_err(|_|"INVALID_CONTRACT".into());}
    let mut report = d.clone();
    for k in ["revision", "controlRevision"] {
        report[k] = d[k].as_i64().ok_or("INVALID_CONTRACT")?.to_string().into();
    }
    let body = canonical(
        &json!({"protocol":"agentos-federation-query-report/1","queryId":s["payload"]["queryId"],"originalMessageId":mid,"originalStatementDigest":e["statementDigest"],"purpose":s["payload"]["purpose"],"delegationId":key,"grantId":d["grantId"],"report":report,"costFinal":false,"sourceEffect":"NOT_PROVEN_BY_PEER_REPORT"}),
    )?;
    let artifact = crate::protocol::object_id("query-report", &[mid]);
    let w = text(&d, "workId")?;
    let contract = work(db, c, w)?.2;
    let owner = text(&contract["ownerRef"], "objectId")?;
    db.execute(
        "INSERT INTO artifacts VALUES(?1,?2,?3,?4,?5,'application/json','1',?6,?7,'AVAILABLE',0)",
        params![
            c.tenant,
            c.domain,
            artifact,
            artifact_content_digest(&body),
            body.len() as i64,
            text(&contract, "purpose")?,
            owner
        ],
    )
    .map_err(sql)?;
    let stable: String = db
        .query_row(
            "SELECT stable_authority FROM federation_local WHERE tenant_id=?1 AND domain_id=?2",
            params![c.tenant, c.domain],
            |r| r.get(0),
        )
        .map_err(sql)?;
    let payload = json!({"delegationId":key,"childRef":r(c,w),"grantId":d["grantId"],"contractDigest":d["contractDigest"],"kind":"QUERY","artifactRef":{"ref":r(c,&artifact),"digest":{"kind":"ARTIFACT_CONTENT","schemaVersion":"1","algorithm":"SHA-256","hex":artifact_content_digest(&body)},"sizeBytes":body.len().to_string(),"mediaType":"application/json","storageVersion":"1"},"sourceRevision":d["revision"].as_i64().ok_or("INVALID_CONTRACT")?.to_string(),"sourceIdentity":stable});
    let out = msg::enqueue(
        db,
        c,
        text(s, "senderDomain")?,
        key,
        "EVIDENCE",
        payload,
        mid,
        text(s, "notAfter")?,
    )?;
    msg::spool_room(db, c, false, body.len())?;
    db.execute(
        "INSERT INTO federation_artifact_bodies VALUES(?1,?2,'OUT',?3,?4,?4,?5,?6)",
        params![
            c.tenant,
            c.domain,
            out,
            artifact,
            artifact_content_digest(&body),
            body
        ],
    )
    .map_err(sql)?;
    let result = json!({"messageId":out,"originalQueryId":s["payload"]["queryId"],"state":"ORIGINAL_QUERY_REPORT"});
    applied(db, c, mid, &result)?;
    Ok(result)
}
pub(crate) fn adopt(db: &Connection, c: &VerifiedContext, mid: &str) -> Result<Value> {
    let e = message(db, c, mid, "EVIDENCE", false)?;
    let s = &e["statement"];
    let v = &s["payload"];
    let d = record(db, c, text(s, "delegationId")?)?;
    if d["role"] != "SOURCE"
        || d["peerDomain"] != s["senderDomain"]
        || v["kind"] != "QUERY"
        || v["grantId"] != d["grantId"]
        || !crate::federation_artifacts::complete(db, c, mid, v)?
    {
        return Err("ORIGINAL_QUERY_REPORT_REQUIRED".into());
    }
    let origin:Vec<u8>=db.query_row("SELECT body FROM federation_outbox WHERE tenant_id=?1 AND domain_id=?2 AND message_id=?3 AND kind='QUERY' AND peer_domain=?4 AND delegation_id=?5",params![c.tenant,c.domain,text(s,"causationId")?,text(s,"senderDomain")?,text(s,"delegationId")?],|r|r.get(0)).optional().map_err(sql)?.ok_or("ORIGINAL_MESSAGE_REQUIRED")?;
    let origin: Value = serde_json::from_slice(&origin).map_err(|_| "INVALID_CONTRACT")?;
    let body:Vec<u8>=db.query_row("SELECT body FROM federation_artifact_bodies WHERE tenant_id=?1 AND domain_id=?2 AND direction='IN' AND message_id=?3 AND foreign_artifact=?4",params![c.tenant,c.domain,mid,id(&v["artifactRef"],"ref")?],|r|r.get(0)).map_err(sql)?;
    let report = crate::protocol::parse_strict(&body)?;
    let query = text(&origin["payload"], "queryId")?;
    if report["protocol"] != "agentos-federation-query-report/1"
        || report["queryId"] != query
        || report["originalMessageId"] != s["causationId"]
        || report["purpose"] != origin["payload"]["purpose"]
        || report["originalStatementDigest"] != msg::statement_digest(&origin)?
        || report["delegationId"] != s["delegationId"]
        || report["grantId"] != d["grantId"]
    {
        return Err("SOURCE_IDENTITY_DENIED".into());
    }
    let old:Option<Vec<u8>>=db.query_row("SELECT body FROM federation_query_replies WHERE tenant_id=?1 AND domain_id=?2 AND query_id=?3",params![c.tenant,c.domain,query],|r|r.get(0)).optional().map_err(sql)?;
    if let Some(old) = old {
        if old != body {
            return Err("FEDERATION_MESSAGE_CONFLICT".into());
        }
        return Ok(report);
    }
    db.execute(
        "INSERT INTO federation_query_replies VALUES(?1,?2,?3,?4,?5,?6)",
        params![
            c.tenant,
            c.domain,
            query,
            mid,
            artifact_content_digest(&body),
            body
        ],
    )
    .map_err(sql)?;
    applied(db, c, mid, &report)?;
    Ok(report)
}
