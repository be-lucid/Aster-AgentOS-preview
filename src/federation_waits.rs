//! Original signed receipt notifications, with the existing durable Wait ledger.
use crate::{
    VerifiedContext,
    federation::*,
    protocol::{canonical, hash_bytes, object_id as oid},
    work::*,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;
pub(crate) fn is_condition(p: &Value) -> bool {
    matches!(
        p["condition"]["kind"].as_str(),
        Some("DELEGATION_STATUS" | "DELEGATION_RESULT")
    )
}
pub(crate) fn validate(db: &Connection, c: &VerifiedContext, w: &str, p: &Value) -> Result<()> {
    let q = &p["condition"];
    let key = local(c, &q["delegationRef"])?;
    let d = record(db, c, &key)?;
    let peer = crate::federation_messages::peer(db, c, text(&d, "peerDomain")?, false)?;
    let rev:i64=db.query_row("SELECT contract_revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)?;
    if d["role"] != "SOURCE"
        || d["workId"] != w
        || p["correlationRef"] != q["delegationRef"]
        || q["peerDomain"] != d["peerDomain"]
        || q["senderInstallationId"] != peer["installationId"]
        || q["authorityEpoch"] != peer["authorityEpoch"]
        || qty(q, "contractRevision")? != rev
        || (q.get("grantId").is_some() && q["grantId"] != d["grantId"])
    {
        return Err("SOURCE_IDENTITY_DENIED".into());
    }
    Ok(())
}
fn fact(db: &Connection, c: &VerifiedContext, p: &Value, mid: &str) -> Result<bool> {
    if validate(db, c, &local(c, &p["workRef"])?, p).is_err() {
        return Ok(false);
    }
    let q = &p["condition"];
    let key = local(c, &q["delegationRef"])?;
    let d = record(db, c, &key)?;
    if d["phase"] != "ACTIVE"
        || !q["acceptedStateSet"]
            .as_array()
            .ok_or("INVALID_CONTRACT")?
            .contains(&d["phase"])
        || d["revision"].as_i64().ok_or("INVALID_CONTRACT")? < qty(q, "minimumAppliedRevision")?
    {
        return Ok(false);
    }
    if not_stopped(db, c, &c.domain, &key).is_err() {
        return Ok(false);
    }
    let bytes:Option<Vec<u8>>=db.query_row("SELECT body FROM federation_inbox WHERE tenant_id=?1 AND domain_id=?2 AND message_id=?3 AND delegation_id=?4 AND state='APPLIED'",params![c.tenant,c.domain,mid,key],|r|r.get(0)).optional().map_err(sql)?;
    let Some(bytes) = bytes else { return Ok(false) };
    let e: Value = serde_json::from_slice(&bytes).map_err(|_| "INVALID_CONTRACT")?;
    let s = &e["statement"];
    let bad:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM federation_stream_heads WHERE tenant_id=?1 AND domain_id=?2 AND peer_domain=?3 AND (disputed=1 OR observed>contiguous))",params![c.tenant,c.domain,text(&d,"peerDomain")?],|r|r.get(0)).map_err(sql)?;
    if bad
        || s["senderInstallationId"] != q["senderInstallationId"]
        || s["authorityEpoch"] != q["authorityEpoch"]
    {
        return Ok(false);
    }
    if q["kind"] == "DELEGATION_RESULT" {
        let v = &s["payload"];
        return Ok(s["kind"] == "EVIDENCE"
            && v["kind"] == "RESULT"
            && v["resultPackage"]["resultCriteriaRevision"] == q["resultCriteriaRevision"]
            && v["resultPackage"]["expectedResultContractDigest"]
                == q["expectedResultContractDigest"]
            && crate::federation_artifacts::complete(db, c, mid, v)?);
    }
    Ok(s["kind"] == "ACTIVATED")
}
pub(crate) fn matches(
    db: &Connection,
    c: &VerifiedContext,
    p: &Value,
    signal: &str,
) -> Result<bool> {
    let a:Option<String>=db.query_row("SELECT s.payload_artifact FROM signals s JOIN artifacts a ON a.tenant_id=s.tenant_id AND a.domain_id=s.domain_id AND a.artifact_id=s.payload_artifact WHERE s.tenant_id=?1 AND s.domain_id=?2 AND s.signal_id=?3 AND s.wait_id=?4 AND s.generation=?5 AND s.condition_version=?6 AND s.received_seq>?7 AND a.state='AVAILABLE'",params![c.tenant,c.domain,signal,text(p,"waitId")?,qty(p,"generation")?,qty(p,"conditionVersion")?,qty(p,"fromCursor")?],|r|r.get(0)).optional().map_err(sql)?;
    let Some(a) = a else { return Ok(false) };
    let rows:Vec<String>=db.prepare("SELECT message_id FROM federation_inbox WHERE tenant_id=?1 AND domain_id=?2 AND state='APPLIED'").map_err(sql)?.query_map(params![c.tenant,c.domain],|r|r.get(0)).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
    for mid in rows {
        if a == oid("federation-fact", &[&mid]) {
            return fact(db, c, p, &mid);
        }
    }
    Ok(false)
}
pub(crate) fn hydrate(db: &Connection, c: &VerifiedContext, p: &Value) -> Result<()> {
    let w = local(c, &p["workRef"])?;
    let callback:Option<String>=db.query_row("SELECT cb.callback_id FROM callback_bindings cb JOIN run_bindings b ON b.tenant_id=cb.tenant_id AND b.domain_id=cb.domain_id AND b.binding_id=cb.source_binding WHERE cb.tenant_id=?1 AND cb.domain_id=?2 AND cb.wait_id=?3 AND cb.generation=?4 AND cb.condition_version=?5 AND cb.correlation_id=?6 AND b.work_id=?7 AND b.admission IN('PREPARING','ACTIVE') AND b.desired_mode='RUN'",params![c.tenant,c.domain,text(p,"waitId")?,qty(p,"generation")?,qty(p,"conditionVersion")?,local(c,&p["correlationRef"])?,w],|r|r.get(0)).optional().map_err(sql)?;
    let Some(callback) = callback else {
        return Ok(());
    };
    let rows:Vec<(String,Vec<u8>)>=db.prepare("SELECT message_id,body FROM federation_inbox WHERE tenant_id=?1 AND domain_id=?2 AND delegation_id=?3 AND state='APPLIED' ORDER BY message_id").map_err(sql)?.query_map(params![c.tenant,c.domain,local(c,&p["condition"]["delegationRef"])?],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
    for (mid, bytes) in rows {
        if !fact(db, c, p, &mid)? {
            continue;
        }
        let artifact = oid("federation-fact", &[&mid]);
        let purpose = work(db, c, &w)?.2["purpose"]
            .as_str()
            .ok_or("INVALID_CONTRACT")?
            .to_owned();
        db.execute("INSERT OR IGNORE INTO artifacts VALUES(?1,?2,?3,?4,?5,'application/json','1',?6,?7,'AVAILABLE',0)",params![c.tenant,c.domain,artifact,crate::protocol::artifact_content_digest(&bytes),bytes.len() as i64,purpose,local(c,&p["ownerRef"])?]).map_err(sql)?;
        let signal = oid(
            "federation-signal",
            &[
                text(p, "waitId")?,
                text(p, "generation")?,
                text(p, "conditionVersion")?,
                &mid,
            ],
        );
        let seq: i64 = db
            .query_row(
                "SELECT commit_seq+1 FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
                params![c.tenant, c.domain],
                |r| r.get(0),
            )
            .map_err(sql)?;
        db.execute(
            "INSERT OR IGNORE INTO signals VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                c.tenant,
                c.domain,
                signal,
                callback,
                text(p, "waitId")?,
                qty(p, "generation")?,
                qty(p, "conditionVersion")?,
                seq,
                hash_bytes(&canonical(&p["condition"])?),
                artifact
            ],
        )
        .map_err(sql)?;
    }
    Ok(())
}
pub(crate) fn refresh(db: &Connection, c: &VerifiedContext) -> Result<()> {
    let rows: Vec<Vec<u8>> = db
        .prepare("SELECT body FROM waits WHERE tenant_id=?1 AND domain_id=?2 AND state='WAITING'")
        .map_err(sql)?
        .query_map(params![c.tenant, c.domain], |r| r.get(0))
        .map_err(sql)?
        .collect::<std::result::Result<_, _>>()
        .map_err(sql)?;
    for bytes in rows {
        let p: Value = serde_json::from_slice(&bytes).map_err(|_| "INVALID_CONTRACT")?;
        if !is_condition(&p) {
            continue;
        }
        hydrate(db, c, &p)?;
        let signals:Vec<String>=db.prepare("SELECT signal_id FROM signals WHERE tenant_id=?1 AND domain_id=?2 AND wait_id=?3 AND generation=?4").map_err(sql)?.query_map(params![c.tenant,c.domain,text(&p,"waitId")?,qty(&p,"generation")?],|r|r.get(0)).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
        for signal in signals {
            if text(&p, "deadline")? > c.now.as_str() && matches(db, c, &p, &signal)? {
                let reference = oid("wait", &[text(&p, "waitId")?, text(&p, "generation")?]);
                crate::runtime_state::ready(db, c, &reference, &local(c, &p["workRef"])?, &signal)?;
                db.execute("UPDATE waits SET state='READY' WHERE tenant_id=?1 AND domain_id=?2 AND wait_id=?3 AND generation=?4",params![c.tenant,c.domain,text(&p,"waitId")?,qty(&p,"generation")?]).map_err(sql)?;
                db.execute("UPDATE runtime_wait_heads SET revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND reference_id=?3",params![c.tenant,c.domain,reference]).map_err(sql)?;
                break;
            }
        }
    }
    Ok(())
}
