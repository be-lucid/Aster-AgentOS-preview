//! Service conditions match immutable, authenticated original-call facts only.
use crate::{
    VerifiedContext,
    protocol::{canonical, hash_bytes, object_id as oid},
    work::*,
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
type Result<T> = std::result::Result<T, String>;
pub(crate) fn validate(
    db: &Connection,
    c: &VerifiedContext,
    w: &str,
    condition: &Value,
) -> Result<()> {
    if !matches!(
        text(condition, "kind")?,
        "SERVICE_RESULT" | "SERVICE_STATUS"
    ) {
        return Err("UNSUPPORTED".into());
    }
    let (work,endpoint,g,body):(String,String,String,Vec<u8>)=db.query_row("SELECT work_id,endpoint_id,source_generation,body FROM service_invocations WHERE tenant_id=?1 AND domain_id=?2 AND call_id=?3",params![c.tenant,c.domain,id(condition,"callRef")?],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).map_err(|_|"ORIGINAL_CALL_REQUIRED")?;
    let body: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    if work != w
        || condition["endpointRef"] != r(c, &endpoint)
        || condition["sourceGeneration"] != g
        || condition["expectedInputDigest"] != body["inputDigest"]
        || (condition["kind"] == "SERVICE_RESULT" && condition["resultCriteriaRevision"] != "1")
    {
        return Err("SOURCE_IDENTITY_DENIED".into());
    }
    Ok(())
}
pub(crate) fn matches(
    db: &Connection,
    c: &VerifiedContext,
    condition: &Value,
    artifact: &str,
) -> Result<bool> {
    let state:String=db.query_row("SELECT state FROM service_invocations WHERE tenant_id=?1 AND domain_id=?2 AND call_id=?3",params![c.tenant,c.domain,id(condition,"callRef")?],|r|r.get(0)).map_err(sql)?;
    if state == "DISPUTED" {
        return Ok(false);
    }
    let mut statement=db.prepare("SELECT body FROM service_observations WHERE tenant_id=?1 AND domain_id=?2 AND call_id=?3 ORDER BY source_event_id").map_err(sql)?;
    let records = statement
        .query_map(
            params![c.tenant, c.domain, id(condition, "callRef")?],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .map_err(sql)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(sql)?;
    for bytes in records {
        let v: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        let o = &v["record"];
        let source = &v["sourceBody"];
        if condition.get("minimumSourceRevision").is_some()
            && (o.get("sourceRevision").is_none()
                || qty(o, "sourceRevision")? < qty(condition, "minimumSourceRevision")?)
        {
            continue;
        }
        if o["bodyArtifactRef"]["ref"]["objectId"] != artifact
            || o["assurance"] != "CONTRACT_VERIFIED"
            || o["endpointRef"] != condition["endpointRef"]
            || o["sourceGeneration"] != condition["sourceGeneration"]
        {
            continue;
        }
        if condition["kind"] == "SERVICE_RESULT" {
            if source["terminal"] == true
                && source["result"]["report"].is_string()
                && condition["acceptedTerminalResults"]
                    .as_array()
                    .is_some_and(|a| a.contains(&json!("FINISHED")))
            {
                return Ok(true);
            }
        } else if matches!(
            o["kind"].as_str(),
            Some("STATUS" | "FINALITY" | "RESULT" | "INVOCATION_ID")
        ) && condition["acceptedStatusSet"]
            .as_array()
            .is_some_and(|a| a.contains(&source["knowledge"]))
        {
            return Ok(true);
        }
    }
    Ok(false)
}
pub(crate) fn hydrate(db: &Connection, c: &VerifiedContext, p: &Value) -> Result<()> {
    if p["condition"]["kind"] == "ARTIFACT_AVAILABLE" {
        return Ok(());
    }
    let condition = &p["condition"];
    let call = id(condition, "callRef")?;
    let mut statement=db.prepare("SELECT o.observation_id,o.body FROM service_observations o WHERE o.tenant_id=?1 AND o.domain_id=?2 AND o.call_id=?3 ORDER BY o.source_event_id").map_err(sql)?;
    let records = statement
        .query_map(params![c.tenant, c.domain, call], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })
        .map_err(sql)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(sql)?;
    for (event, bytes) in records {
        let v: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        let Some(aid) = v["record"]["bodyArtifactRef"]["ref"]["objectId"].as_str() else {
            continue;
        };
        if !matches(db, c, condition, aid)? {
            continue;
        }
        let callback:Option<String>=db.query_row("SELECT cb.callback_id FROM callback_bindings cb JOIN service_invocations i ON i.tenant_id=cb.tenant_id AND i.domain_id=cb.domain_id AND i.binding_id=cb.source_binding WHERE cb.tenant_id=?1 AND cb.domain_id=?2 AND cb.wait_id=?3 AND cb.generation=?4 AND cb.condition_version=?5 AND cb.correlation_id=?6 AND i.call_id=?7",params![c.tenant,c.domain,text(p,"waitId")?,qty(p,"generation")?,qty(p,"conditionVersion")?,id(p,"correlationRef")?,call],|r|r.get(0)).optional().map_err(sql)?;
        let Some(callback) = callback else {
            continue;
        };
        let signal = oid(
            "service-signal",
            &[text(p, "waitId")?, text(p, "generation")?, &event],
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
                hash_bytes(&canonical(&v)?),
                aid
            ],
        )
        .map_err(sql)?;
    }
    Ok(())
}
use rusqlite::OptionalExtension;
pub(crate) fn refresh(db: &Connection, c: &VerifiedContext, call: &str) -> Result<()> {
    let mut statement = db
        .prepare("SELECT body FROM waits WHERE tenant_id=?1 AND domain_id=?2 AND state='WAITING'")
        .map_err(sql)?;
    let waits = statement
        .query_map(params![c.tenant, c.domain], |r| r.get::<_, Vec<u8>>(0))
        .map_err(sql)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(sql)?;
    for bytes in waits {
        let p: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if p["condition"]["callRef"] != r(c, call) {
            continue;
        }
        hydrate(db, c, &p)?;
        let mut signals=db.prepare("SELECT signal_id FROM signals WHERE tenant_id=?1 AND domain_id=?2 AND wait_id=?3 AND generation=?4 ORDER BY received_seq").map_err(sql)?;
        let ids = signals
            .query_map(
                params![
                    c.tenant,
                    c.domain,
                    text(&p, "waitId")?,
                    qty(&p, "generation")?
                ],
                |r| r.get::<_, String>(0),
            )
            .map_err(sql)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(sql)?;
        for signal in ids {
            if crate::runtime_state::matching(db, c, &p, &signal)?
                && text(&p, "deadline")? > c.now.as_str()
            {
                let reference = oid("wait", &[text(&p, "waitId")?, text(&p, "generation")?]);
                crate::runtime_state::ready(db, c, &reference, id(&p, "workRef")?, &signal)?;
                db.execute("UPDATE waits SET state='READY' WHERE tenant_id=?1 AND domain_id=?2 AND wait_id=?3 AND generation=?4",params![c.tenant,c.domain,text(&p,"waitId")?,qty(&p,"generation")?]).map_err(sql)?;
                db.execute("UPDATE runtime_wait_heads SET revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND reference_id=?3",params![c.tenant,c.domain,reference]).map_err(sql)?;
                break;
            }
        }
    }
    Ok(())
}
