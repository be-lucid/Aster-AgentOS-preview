//! adapt-1 is an explicitly negotiated extension. B owns admission, never cognition.
use crate::protocol::{canonical, hash_bytes};
use serde_json::Value;
use std::sync::OnceLock;
mod admission;
mod lifecycle;
pub mod rules;
use crate::{VerifiedContext, work::*};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::json;
type Result<T> = std::result::Result<T, String>;

pub(crate) fn installed(db: &Connection) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='adaptive_schema')",
        [],
        |r| r.get(0),
    )
    .map_err(sql)
}
pub(crate) fn permission(kind: &str) -> Option<&'static str> {
    match kind {
        "AdoptFeedback" => Some("adaptive.feedback"),
        "AcquireCoordinator"
        | "RecordAdaptiveDecision"
        | "SubmitAdaptiveStep"
        | "RequestAdaptiveChange"
        | "AdvanceAdaptiveChange" => Some("adaptive.coordinate"),
        "QueryAdaptiveDecision" => Some("adaptive.read"),
        "RecordAdaptiveRound" => Some("adaptive.evaluate"),
        "BeginNativeEvidence" => Some("native.admit"),
        _ => None,
    }
}
fn decode(bytes: Vec<u8>) -> Result<Value> {
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}
fn read(db: &Connection, c: &VerifiedContext, w: &str) -> Result<Value> {
    let (_, _, co) = crate::product::read_work(db, c, w)?;
    Ok(co)
}
fn coordinator(db: &Connection, c: &VerifiedContext, w: &str, epoch: i64) -> Result<String> {
    let (e,b,rev,p,client):(i64,String,i64,String,String)=db.query_row("SELECT epoch,binding_id,binding_revision,principal_id,logical_client_id FROM adaptive_coordinators WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND dimension='office-adapt-1'",params![c.tenant,c.domain,w],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).map_err(|_|"STALE_COORDINATOR")?;
    let (bw, bv, a, m, _, _, _) = crate::actions::binding(db, c, &b)?;
    if e != epoch
        || bw != w
        || bv != rev
        || a != "ACTIVE"
        || m != "RUN"
        || p != c.principal
        || client != c.logical_client
    {
        return Err("STALE_COORDINATOR".into());
    }
    read(db, c, w)?;
    Ok(b)
}
fn body(db: &Connection, c: &VerifiedContext, w: &str, a: &Value, value: &Value) -> Result<()> {
    let co = read(db, c, w)?;
    crate::product::fresh(db, c, a, text(&co, "purpose")?)?;
    let bytes = canonical(value)?;
    let witness = c
        .artifact_witnesses
        .get(id(a, "ref")?)
        .ok_or("EVIDENCE_REQUIRED")?;
    let mut content = b"agentos/1:ARTIFACT_CONTENT:1\0".to_vec();
    content.extend((bytes.len() as u64).to_be_bytes());
    content.extend(&bytes);
    if a["digest"]["kind"] != "ARTIFACT_CONTENT"
        || a["digest"]["hex"] != hash_bytes(&content)
        || qty(a, "sizeBytes")? != bytes.len() as i64
        || witness["workRef"] != r(c, w)
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    Ok(())
}
fn decision(db: &Connection, c: &VerifiedContext, w: &str, d: &str) -> Result<Value> {
    read(db, c, w)?;
    let (bytes,state,artifact):(Vec<u8>,Vec<u8>,Vec<u8>)=db.query_row("SELECT body,state_body,body_ref FROM adaptive_decisions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND decision_id=?4",params![c.tenant,c.domain,w,d],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(sql)?;
    let value = decode(bytes)?;
    body(db, c, w, &decode(artifact)?, &value)?;
    body(db, c, w, &value["stateRef"], &decode(state)?)?;
    let chosen = value["candidates"]
        .as_array()
        .ok_or("INVALID_CONTRACT")?
        .iter()
        .find(|v| v["id"] == value["chosenId"])
        .ok_or("INVALID_CONTRACT")?;
    if matches!(text(chosen, "mode")?, "EXPLORE" | "EXPLOIT") {
        let mut steps = Vec::new();
        let mut q=db.prepare("SELECT step_id,command,dependencies FROM adaptive_steps WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND decision_id=?4 ORDER BY rowid").map_err(sql)?;
        for row in q
            .query_map(params![c.tenant, c.domain, w, d], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            })
            .map_err(sql)?
        {
            let (sid, cmd, deps) = row.map_err(sql)?;
            steps.push(json!({"stepId":sid,"command":decode(cmd)?,"dependsOn":decode(deps)?}));
        }
        body(db, c, w, &chosen["proposalRef"], &json!(steps))?;
    }
    Ok(value)
}
pub(crate) fn execute(db: &Connection, cmd: &Value, c: &VerifiedContext) -> Result<Value> {
    if !installed(db)? {
        return Err("UNSUPPORTED".into());
    }
    match text(cmd, "payloadType")? {
        "BeginNativeEvidence" => {
            let p = &cmd["payload"];
            let w = id(p, "workRef")?;
            read(db, c, w)?;
            if crate::actions::binding(db, c, id(p, "bindingRef")?)?.0 != w {
                return Err("SCOPE_DENIED".into());
            }
            let refs = p["request"]["artifacts"]
                .as_array()
                .ok_or("INVALID_CONTRACT")?;
            if refs.is_empty()
                || p["kind"] == "READ"
                    && (refs.len() != 1 || p["request"]["documentId"] != refs[0]["ref"]["objectId"])
            {
                return Err("SCOPE_DENIED".into());
            }
            let admitted = crate::runtime_state::native_admit(
                db,
                c,
                id(p, "bindingRef")?,
                text(p, "callId")?,
                text(p, "kind")?,
                &p["request"],
            )?;
            Ok(
                json!({"operationRef":admitted["operationRef"],"fingerprint":admitted["fingerprint"],"admission":"RECORDED","transport":"CLAIM_REQUIRED"}),
            )
        }
        "AcquireCoordinator" | "AdoptFeedback" | "RecordAdaptiveDecision" => {
            admission::execute(db, cmd, c)
        }
        "QueryAdaptiveDecision" => {
            let d = id(&cmd["payload"], "decisionRef")?;
            let w:String=db.query_row("SELECT work_id FROM adaptive_decisions WHERE tenant_id=?1 AND domain_id=?2 AND decision_id=?3",params![c.tenant,c.domain,d],|r|r.get(0)).map_err(sql)?;
            snapshot(db, c, &w, Some(d))
        }
        _ => lifecycle::execute(db, cmd, c),
    }
}
pub(crate) fn snapshot(
    db: &Connection,
    c: &VerifiedContext,
    w: &str,
    only: Option<&str>,
) -> Result<Value> {
    read(db, c, w)?;
    if !installed(db)? {
        return Ok(json!({"capability":"UNSUPPORTED"}));
    }
    let mut decisions = Vec::new();
    let mut q=db.prepare("SELECT decision_id,body,body_ref FROM adaptive_decisions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND (?4 IS NULL OR decision_id=?4) ORDER BY rowid DESC LIMIT 64").map_err(sql)?;
    let rows = q
        .query_map(params![c.tenant, c.domain, w, only], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })
        .map_err(sql)?;
    for row in rows {
        let (id, bytes, artifact) = row.map_err(sql)?;
        let value = decode(bytes)?;
        body(db, c, w, &decode(artifact)?, &value)?;
        let mut steps = Vec::new();
        let mut sq=db.prepare("SELECT s.step_id,s.request_id,r.result FROM adaptive_steps s LEFT JOIN adaptive_step_results r USING(tenant_id,domain_id,work_id,decision_id,step_id) WHERE s.tenant_id=?1 AND s.domain_id=?2 AND s.work_id=?3 AND s.decision_id=?4 ORDER BY s.rowid").map_err(sql)?;
        for step in sq
            .query_map(params![c.tenant, c.domain, w, id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                ))
            })
            .map_err(sql)?
        {
            let (sid, req, res) = step.map_err(sql)?;
            steps.push(json!({"stepId":sid,"requestId":req,"result":res.map(decode).transpose()?}));
        }
        decisions.push(json!({"decisionRef":r(c,&id),"decision":value,"steps":steps}));
    }
    let counters:Option<Value>=db.query_row("SELECT explored_count,completed_rounds,no_progress_count,deadline,revision FROM adaptive_counters WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,w],|r|Ok(json!({"explored":r.get::<_,i64>(0)?.to_string(),"rounds":r.get::<_,i64>(1)?.to_string(),"noProgress":r.get::<_,i64>(2)?.to_string(),"deadline":r.get::<_,String>(3)?,"revision":r.get::<_,i64>(4)?.to_string()}))).optional().map_err(sql)?;
    let mut changes = Vec::new();
    let mut q=db.prepare("SELECT change_id,old_binding,target_policy,phase,new_binding FROM adaptive_changes WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 ORDER BY rowid DESC LIMIT 64").map_err(sql)?;
    for row in q.query_map(params![c.tenant,c.domain,w],|r|Ok(json!({"changeId":r.get::<_,String>(0)?,"oldBinding":r.get::<_,String>(1)?,"policy":r.get::<_,String>(2)?,"phase":r.get::<_,String>(3)?,"newBinding":r.get::<_,Option<String>>(4)?}))).map_err(sql)? {changes.push(row.map_err(sql)?);}
    Ok(
        json!({"capability":"RUN_BOUNDARY_ONLY","decisions":decisions,"counters":counters,"changes":changes,"acceptance":"INDEPENDENT_REQUIRED"}),
    )
}
pub(crate) fn pre_step(db: &Connection, c: &VerifiedContext, wrapper: &Value) -> Result<()> {
    admission::pre_step(db, c, wrapper)
}
pub(crate) fn stamp_feedback(
    db: &Connection,
    c: &VerifiedContext,
    w: &str,
    event: &str,
) -> Result<Value> {
    if !installed(db)? {
        return Err("UNSUPPORTED".into());
    }
    read(db, c, w)?;
    let generation: i64 = db
        .query_row(
            "SELECT writer_generation FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
            params![c.tenant, c.domain],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if generation != c.writer_generation || !crate::authority::allowed(db, c)? {
        return Err("WRITER_FENCED".into());
    }
    if event.is_empty() || event.len() > 128 {
        return Err("INVALID_CONTRACT".into());
    }
    db.execute(
        "INSERT OR IGNORE INTO adaptive_ingress VALUES(?1,?2,?3,?4,?5,?6)",
        params![c.tenant, c.domain, w, c.principal, event, c.now],
    )
    .map_err(sql)?;
    let at:String=db.query_row("SELECT received_at FROM adaptive_ingress WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND source_id=?4 AND event_id=?5",params![c.tenant,c.domain,w,c.principal,event],|r|r.get(0)).map_err(sql)?;
    Ok(json!({"receivedAt":at}))
}
pub(crate) fn post_step(
    db: &Connection,
    c: &VerifiedContext,
    wrapper: &Value,
    result: &Value,
) -> Result<()> {
    admission::post_step(db, c, wrapper, result)
}
pub(crate) fn claim_evidence(db: &Connection, c: &VerifiedContext, op: &str) -> Result<Value> {
    if !installed(db)? {
        return Err("UNSUPPORTED".into());
    }
    let (w,d,b,fp,request,kind,claimed):(String,String,String,String,Vec<u8>,String,bool)=db.query_row("SELECT a.work_id,a.decision_id,n.binding_id,n.fingerprint,n.request_body,n.kind,a.claimed FROM adaptive_native_dispatches a JOIN runtime_native_operations n USING(tenant_id,domain_id,operation_id) WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.operation_id=?3",params![c.tenant,c.domain,op],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))).map_err(sql)?;
    read(db, c, &w)?;
    if claimed {
        return Ok(json!({"sendAllowed":false,"operationRef":r(c,op)}));
    }
    let value = decision(db, c, &w, &d)?;
    coordinator(db, c, &w, qty(&value, "coordinatorEpoch")?)?;
    crate::runtime_state::serving_binding(db, c, &b)?;
    let generation: i64 = db
        .query_row(
            "SELECT writer_generation FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
            params![c.tenant, c.domain],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if generation != c.writer_generation {
        return Err("WRITER_FENCED".into());
    }
    if !crate::authority::allowed(db, c)? {
        return Err("DOMAIN_EXECUTION_DENIED".into());
    }
    let mode: String = db
        .query_row(
            "SELECT mode FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
            params![c.tenant, c.domain],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if mode != "SERVING" {
        return Err("DOMAIN_NOT_SERVING".into());
    }
    db.execute("UPDATE adaptive_native_dispatches SET claimed=1 WHERE tenant_id=?1 AND domain_id=?2 AND operation_id=?3 AND claimed=0",params![c.tenant,c.domain,op]).map_err(sql)?;
    Ok(
        json!({"sendAllowed":true,"operationRef":r(c,op),"fingerprint":fp,"bindingRef":r(c,&b),"kind":kind,"request":decode(request)?}),
    )
}

pub fn validate(c: &Value) -> Result<()> {
    static SCHEMA: OnceLock<jsonschema::Validator> = OnceLock::new();
    let validator = SCHEMA.get_or_init(|| {
        let s: Value = serde_json::from_str(include_str!("../contracts/adaptive.schema.json"))
            .expect("generated schema");
        jsonschema::draft202012::options()
            .should_validate_formats(true)
            .build(&s)
            .expect("valid adaptive schema")
    });
    if c["capabilities"] != serde_json::json!(["adapt-1"]) {
        return Err("UNSUPPORTED".into());
    }
    fn bounded(v: &Value) -> bool {
        match v {
            Value::Object(m) => m.iter().all(|(k, v)| {
                (!matches!(k.as_str(), "claim" | "expectedChange")
                    || v.as_str().is_some_and(|s| s.len() <= 2048))
                    && bounded(v)
            }),
            Value::Array(a) => a.iter().all(bounded),
            _ => true,
        }
    }
    if !bounded(c) {
        return Err("LIMIT_EXCEEDED".into());
    }
    validator
        .validate(c)
        .map_err(|e| format!("INVALID_CONTRACT:{e}"))
}
pub fn digest(kind: &str, v: &Value) -> Result<String> {
    if !matches!(kind, "Decision" | "State" | "Feedback") {
        return Err("INVALID_CONTRACT".into());
    }
    let mut bytes = format!("AgentOS/adapt-1/{kind}\n").into_bytes();
    bytes.extend(canonical(v)?);
    if bytes.len() > 256 * 1024 {
        return Err("LIMIT_EXCEEDED".into());
    }
    Ok(hash_bytes(&bytes))
}
pub(crate) fn validate_result(kind: &str, value: &Value) -> Result<()> {
    static SCHEMA: OnceLock<jsonschema::Validator> = OnceLock::new();
    let validator = SCHEMA.get_or_init(|| {
        let schema: Value =
            serde_json::from_str(include_str!("../contracts/adaptive-responses.schema.json"))
                .expect("generated response schema");
        jsonschema::validator_for(&schema).expect("valid response schema")
    });
    validator
        .validate(&json!({"commandType":kind,"response":value}))
        .map_err(|e| format!("INTERNAL_ADAPTIVE_RESULT:{e}"))
}
