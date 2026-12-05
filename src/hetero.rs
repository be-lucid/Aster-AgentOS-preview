//! hetero-1: immutable execution descriptions and current, scoped qualification.
//! Fixed connected-source and new-Run handoff paths retain B as sole writer.
use crate::{
    VerifiedContext,
    protocol::{canonical, typed_digest},
    work::*,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::sync::OnceLock;
type Result<T> = std::result::Result<T, String>;

pub(crate) fn installed(db: &Connection) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='hetero_schema')",
        [],
        |r| r.get(0),
    )
    .map_err(sql)
}
pub(crate) fn snapshot(db: &Connection, c: &VerifiedContext, works: &Value) -> Result<Value> {
    if !installed(db)? {
        return Ok(json!({"available":false}));
    }
    let visible: std::collections::BTreeSet<String> = works
        .as_array()
        .ok_or("INVALID_CONTRACT")?
        .iter()
        .filter_map(|w| w["id"].as_str().map(str::to_string))
        .collect();
    let mut calls = Vec::new();
    let mut continuations = Vec::new();
    let mut engines = Vec::new();
    let mut statement=db.prepare("SELECT work_id,call_id,revision,state,body FROM service_invocations WHERE tenant_id=?1 AND domain_id=?2 ORDER BY call_id LIMIT 512").map_err(sql)?;
    for row in statement
        .query_map(params![c.tenant, c.domain], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Vec<u8>>(4)?,
            ))
        })
        .map_err(sql)?
    {
        let (w, id, rev, state, body) = row.map_err(sql)?;
        if visible.contains(&w) {
            calls.push(json!({"workId":w,"id":id,"revision":rev.to_string(),"state":state,"body":decode(body)?}));
        }
    }
    let mut statement=db.prepare("SELECT b.work_id,r.continuation_id,r.state,r.revision,r.body FROM continuation_records r JOIN run_bindings b ON b.tenant_id=r.tenant_id AND b.domain_id=r.domain_id AND b.binding_id=r.old_binding_id WHERE r.tenant_id=?1 AND r.domain_id=?2 ORDER BY r.continuation_id LIMIT 512").map_err(sql)?;
    for row in statement
        .query_map(params![c.tenant, c.domain], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, Vec<u8>>(4)?,
            ))
        })
        .map_err(sql)?
    {
        let (w, id, state, rev, body) = row.map_err(sql)?;
        if visible.contains(&w) {
            continuations.push(json!({"workId":w,"id":id,"state":state,"revision":rev.to_string(),"manifest":decode(body)?}));
        }
    }
    let mut statement=db.prepare("SELECT b.work_id,b.binding_id,p.body,bp.mode FROM engine_binding_profiles bp JOIN run_bindings b USING(tenant_id,domain_id,binding_id) JOIN engine_profiles p USING(tenant_id,domain_id,profile_id) WHERE bp.tenant_id=?1 AND bp.domain_id=?2 ORDER BY b.binding_id LIMIT 512").map_err(sql)?;
    for row in statement
        .query_map(params![c.tenant, c.domain], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, String>(3)?,
            ))
        })
        .map_err(sql)?
    {
        let (w, b, body, mode) = row.map_err(sql)?;
        if visible.contains(&w) {
            let p = decode(body)?;
            engines.push(json!({"workId":w,"bindingId":b,"engineNamespace":p["engineNamespace"],"profileRef":p["profileRef"],"mode":mode,"limitations":p["limitations"]}));
        }
    }
    Ok(
        json!({"available":true,"extensionId":"hetero-1","engines":engines,"serviceCalls":calls,"continuations":continuations,"source":"B_CURRENT_AUTHORITY","productionCertified":false}),
    )
}
pub(crate) fn verify_storage(db: &Connection) -> Result<()> {
    // A protected ledger has an explicit composite storage contract. Validate
    // its actual schema and guards before Store::open performs any write.
    if crate::psp_storage::verify(db)? {return Ok(());}
    if installed(db)? {
        let (v, d): (String, String) = db
            .query_row("SELECT version,ddl_digest FROM hetero_schema", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .map_err(sql)?;
        if v != "hetero-1/001"
            || d != crate::protocol::hash_bytes(include_bytes!("../contracts/hetero/001.sql"))
        {
            return Err("UNSUPPORTED_STORAGE_VERSION".into());
        }
    }
    Ok(())
}
pub fn validate(v: &Value) -> Result<()> {
    static V: OnceLock<jsonschema::Validator> = OnceLock::new();
    let validator = V.get_or_init(|| {
        jsonschema::draft202012::options()
            .should_validate_formats(true)
            .build(
                &serde_json::from_str(include_str!("../contracts/hetero/commands.schema.json"))
                    .expect("hetero schema JSON"),
            )
            .expect("hetero schema")
    });
    validator
        .validate(v)
        .map_err(|e| format!("INVALID_CONTRACT:{e}"))?;
    fn bounds(v: &Value, field: &str) -> Result<()> {
        match v {
            Value::Object(m) => {
                for (k, v) in m {
                    if let Some(s) = v.as_str() {
                        let max = if k == "origin" {
                            2048
                        } else if k.to_lowercase().contains("cursor") {
                            1024
                        } else if matches!(
                            k.as_str(),
                            "engineNamespace"
                                | "sourceSessionRef"
                                | "clientCorrelationId"
                                | "remoteInvocationId"
                                | "sourceEventId"
                        ) {
                            512
                        } else {
                            4096
                        };
                        if s.len() > max {
                            return Err("INVALID_CONTRACT:UTF8_BOUND".into());
                        }
                        if k.ends_with("Revision") || k.ends_with("Generation") || k == "revision" {
                            crate::protocol::quantity(s)?;
                        }
                    }
                    bounds(v, k)?;
                }
            }
            Value::Array(a) => {
                for v in a {
                    bounds(v, field)?
                }
            }
            Value::String(s) => {
                let max = if field == "origin" {
                    2048
                } else if field.to_lowercase().contains("cursor") {
                    1024
                } else if matches!(field, "repositoryUrl" | "limitations" | "mediaType") {
                    4096
                } else {
                    512
                };
                if s.len() > max {
                    return Err("INVALID_CONTRACT:UTF8_BOUND".into());
                }
            }
            _ => {}
        }
        Ok(())
    }
    bounds(v, "")
}
pub(crate) fn validate_result(kind: &str, v: &Value) -> Result<()> {
    static V: OnceLock<jsonschema::Validator> = OnceLock::new();
    V.get_or_init(|| {
        jsonschema::validator_for(
            &serde_json::from_str(include_str!("../contracts/hetero/responses.schema.json"))
                .expect("hetero result JSON"),
        )
        .expect("hetero result schema")
    })
    .validate(&json!({"commandType":kind,"response":v}))
    .map_err(|e| format!("INTERNAL_RESULT_CONTRACT:{e}"))
}
pub(crate) fn validate_record(kind: &str, value: &Value) -> Result<()> {
    let mut schema: Value =
        serde_json::from_str(include_str!("../contracts/hetero/records.schema.json"))
            .map_err(|e| e.to_string())?;
    schema
        .as_object_mut()
        .ok_or("INVALID_CONTRACT")?
        .remove("oneOf");
    schema["$ref"] = format!("#/$defs/{kind}").into();
    jsonschema::draft202012::options()
        .should_validate_formats(true)
        .build(&schema)
        .map_err(|e| e.to_string())?
        .validate(value)
        .map_err(|e| format!("INVALID_CONTRACT:{e}"))
}
pub(crate) fn permission(kind: &str) -> Option<&'static str> {
    match kind {
        "RegisterEngineProfile" => Some("catalog.engine.write"),
        "RecordQualification" => Some("qualification.record"),
        "WithdrawQualification" => Some("qualification.withdraw"),
        _ => crate::continuation::permission(kind)
            .or_else(|| crate::service_calls::permission(kind))
            .or_else(|| crate::work::permission(kind)),
    }
}
fn decode(bytes: Vec<u8>) -> Result<Value> {
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}
fn profile(db: &Connection, c: &VerifiedContext, p: &str) -> Result<Value> {
    decode(db.query_row("SELECT body FROM engine_profiles WHERE tenant_id=?1 AND domain_id=?2 AND profile_id=?3",params![c.tenant,c.domain,p],|r|r.get(0)).map_err(|_|"QUALIFICATION_REQUIRED")?)
}
pub fn qualification_key(p: &Value, q: &Value) -> Result<Value> {
    typed_digest(
        "QUALIFICATION",
        &json!({"profileDigest":typed_digest("ENGINE_PROFILE",p)?,"deploymentRevision":q["deploymentRevision"],"scopeRef":q["scopeRef"],"operationContractRefs":q["operationContractRefs"],"providerProfileRef":q["providerProfileRef"],"environmentDigest":q["environmentDigest"],"policyDigest":q["policyDigest"],"identityPolicyRevision":q["identityPolicyRevision"],"testedCapabilities":q["testedCapabilities"]}),
    )
}
fn evidence(c: &VerifiedContext, v: &Value) -> Result<()> {
    for r in v.as_array().ok_or("INVALID_CONTRACT")? {
        if !c.verified_evidence.contains(text(r, "objectId")?) {
            return Err("EVIDENCE_REQUIRED".into());
        }
    }
    Ok(())
}
pub(crate) fn execute(db: &Connection, cmd: &Value, c: &VerifiedContext, registrations: &[crate::reference_bridge::Registration]) -> Result<Value> {
    if !installed(db)? {
        return Err("UNSUPPORTED".into());
    }
    let p = &cmd["payload"];
    match text(cmd, "payloadType")? {
        "RegisterEngineProfile" => {
            let p = &p["profile"];
            let dep = id(p, "deploymentRef")?;
            let id = id(p, "profileRef")?;
            // The new registry is authoritative only for identities attested by the catalog role.
            let witness = c
                .source_observations
                .get(&format!("engine:{id}"))
                .ok_or("EVIDENCE_REQUIRED")?;
            if witness["profile"] != *p
                || witness["deploymentRevision"]
                    != cmd["expectedVersions"]["deployment"]["revision"]
                || witness["releaseRef"] != p["applicationReleaseRef"]
                || witness["available"] != true
            {
                return Err("EVIDENCE_REQUIRED".into());
            }
            revision(cmd, "deployment", dep, qty(witness, "deploymentRevision")?)?;
            let digest = typed_digest("ENGINE_PROFILE", p)?;
            let old:Option<String>=db.query_row("SELECT profile_digest FROM engine_profiles WHERE tenant_id=?1 AND domain_id=?2 AND profile_id=?3",params![c.tenant,c.domain,id],|r|r.get(0)).optional().map_err(sql)?;
            if let Some(old) = old {
                if old != text(&digest, "hex")? {
                    return Err("IDEMPOTENCY_CONFLICT".into());
                }
            } else {
                db.execute(
                    "INSERT INTO engine_profiles VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                    params![
                        c.tenant,
                        c.domain,
                        id,
                        text(&digest, "hex")?,
                        dep,
                        text(p, "executionMode")?,
                        canonical(p)?,
                        qty(witness, "deploymentRevision")?
                    ],
                )
                .map_err(sql)?;
            }
            Ok(json!({"profileRef":r(c,id),"digest":digest}))
        }
        "RecordQualification" => {
            let q = &p["qualification"];
            let qid = id(q, "qualificationRef")?;
            let p = profile(db, c, id(q, "profileRef")?)?;
            let dep = id(&p, "deploymentRef")?;
            let scope = id(q, "scopeRef")?;
            let actual:i64=db.query_row("SELECT deployment_revision FROM engine_profiles WHERE tenant_id=?1 AND domain_id=?2 AND profile_id=?3",params![c.tenant,c.domain,id(&p,"profileRef")?],|r|r.get(0)).map_err(sql)?;
            revision(cmd, "deployment", dep, actual)?;
            if qty(q, "deploymentRevision")? != actual {
                return Err("VERSION_CONFLICT".into());
            }
            let (rev, _) = head(db, c, dep, scope)?;
            revision(cmd, "qualificationHead", scope, rev)?;
            if text(q, "validUntil")? <= c.now.as_str()
                || text(q, "assessedAt")? > c.now.as_str()
                || q["status"] == "FAILED"
            {
                return Err("QUALIFICATION_REQUIRED".into());
            }
            if q["status"] == "QUALIFIED_SCOPE" {
                if !c.permissions.contains("qualification.issue.formal") || q["assessorRef"] != r(c, &c.principal) {
                    return Err("UNSUPPORTED".into());
                }
            } else if q["status"] != "DEV_BOUNDED" {
                return Err("UNSUPPORTED".into());
            }
            let attest = c
                .source_observations
                .get(&format!("qualification:{qid}"))
                .ok_or("EVIDENCE_REQUIRED")?;
            if attest["qualification"] != *q
                || attest["assessorRef"] != q["assessorRef"]
                || attest["available"] != true
            {
                return Err("EVIDENCE_REQUIRED".into());
            }
            evidence(c, &q["caseResultRefs"])?;
            if q["key"] != qualification_key(&p, q)? || q["policyDigest"] != p["policyDigest"] {
                return Err("CAPABILITY_MISMATCH".into());
            }
            for cap in q["testedCapabilities"]
                .as_array()
                .ok_or("INVALID_CONTRACT")?
            {
                let cap = &p["capabilityVector"][text_value(cap)?];
                if cap["state"] != "SUPPORTED_WITH_EVIDENCE"
                    || cap["scopeRef"] != q["scopeRef"]
                    || cap["evidenceRefs"].as_array().is_none_or(|a| a.is_empty())
                {
                    return Err("CAPABILITY_MISMATCH".into());
                }
                evidence(c, &cap["evidenceRefs"])?;
            }
            if q["operationContractRefs"] != p["operationContractRefs"] {
                return Err("CAPABILITY_MISMATCH".into());
            }
            db.execute(
                "INSERT INTO engine_qualification_records VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    c.tenant,
                    c.domain,
                    qid,
                    text(&q["key"], "hex")?,
                    id(&p, "profileRef")?,
                    scope,
                    text(q, "validUntil")?,
                    canonical(q)?
                ],
            )
            .map_err(sql)?;
            db.execute("INSERT INTO engine_qualification_heads VALUES(?1,?2,?3,?4,?5,?6,0) ON CONFLICT(tenant_id,domain_id,deployment_id,scope_id) DO UPDATE SET qualification_id=excluded.qualification_id,revision=excluded.revision,withdrawn=0",params![c.tenant,c.domain,dep,scope,qid,rev+1]).map_err(sql)?;
            Ok(
                json!({"qualificationRef":r(c,qid),"key":q["key"],"adoptedRevision":(rev+1).to_string()}),
            )
        }
        "WithdrawQualification" => {
            let qid = id(p, "qualificationRef")?;
            let (dep,scope,rev):(String,String,i64)=db.query_row("SELECT h.deployment_id,h.scope_id,h.revision FROM engine_qualification_heads h WHERE tenant_id=?1 AND domain_id=?2 AND qualification_id=?3",params![c.tenant,c.domain,qid],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(|_|"QUALIFICATION_REQUIRED")?;
            revision(cmd, "qualificationHead", &scope, rev)?;
            if id(p, "affectedScope")? != scope {
                return Err("DENIED".into());
            }
            let bindings:Vec<String>=db.prepare("SELECT e.binding_id FROM engine_binding_profiles e JOIN run_bindings b USING(tenant_id,domain_id,binding_id) WHERE e.tenant_id=?1 AND e.domain_id=?2 AND e.qualification_id=?3 AND b.admission<>'RETIRED' ORDER BY e.binding_id").map_err(sql)?.query_map(params![c.tenant,c.domain,qid],|r|r.get(0)).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
            db.execute("UPDATE engine_qualification_heads SET revision=revision+1,withdrawn=1 WHERE tenant_id=?1 AND domain_id=?2 AND deployment_id=?3 AND scope_id=?4",params![c.tenant,c.domain,dep,scope]).map_err(sql)?;
            for b in &bindings {
                db.execute("UPDATE run_bindings SET admission=CASE WHEN admission='RETIRED' THEN admission ELSE 'FENCED' END,desired_mode=CASE WHEN admission='RETIRED' THEN desired_mode ELSE 'STOP' END,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,b]).map_err(sql)?;
                crate::actions::enqueue(
                    db,
                    c,
                    &crate::protocol::object_id(
                        "qualification-stop",
                        &[qid, b, &(rev + 1).to_string()],
                    ),
                    "SUPERVISOR",
                    &json!({"bindingRef":r(c,b),"mode":"STOP","reason":"QUALIFICATION_WITHDRAWN"}),
                )?;
            }
            Ok(
                json!({"revocationRevision":(rev+1).to_string(),"affectedBindings":bindings.iter().map(|b|r(c,b)).collect::<Vec<_>>()}),
            )
        }
        "RegisterServiceEndpoint"
        | "LinkServiceInvocation"
        | "RecordServiceObservation"
        | "RecordServiceCapacity"
        | "RetireServiceEndpoint"
        | "ConfirmServiceBinding" => crate::service_calls::execute(db, cmd, c),
        "ReserveAction" | "AdmitAttempt" | "ObserveEffect" | "BindRecovery" | "QueryOriginal"
        | "RecordUsage" | "RegisterWait" | "AppendSignal" | "ConsumeWait" | "ExpireWait" => {
            crate::work::execute(db, cmd, c)
        }
        "PrepareContinuation" | "CommitContinuation" => crate::continuation::execute(db, cmd, c, registrations),
        _ => Err("UNSUPPORTED".into()),
    }
}
fn text_value(v: &Value) -> Result<&str> {
    v.as_str().ok_or("INVALID_CONTRACT".into())
}
fn head(db: &Connection, c: &VerifiedContext, dep: &str, scope: &str) -> Result<(i64, bool)> {
    Ok(db.query_row("SELECT revision,withdrawn FROM engine_qualification_heads WHERE tenant_id=?1 AND domain_id=?2 AND deployment_id=?3 AND scope_id=?4",params![c.tenant,c.domain,dep,scope],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?.unwrap_or((0,true)))
}

pub(crate) fn native_identity(
    db: &Connection,
    c: &VerifiedContext,
    b: &str,
    w: &Value,
) -> Result<bool> {
    if !installed(db)? {
        return Ok(false);
    }
    let pid:Option<String>=db.query_row("SELECT profile_id FROM engine_binding_profiles WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,b],|r|r.get(0)).optional().map_err(sql)?;
    let Some(pid) = pid else {
        if w.get("engineNamespace")
            .is_some_and(|v| v != "openjiuwen/python")
        {
            return Err("EVIDENCE_REQUIRED".into());
        }
        return Ok(false);
    };
    // Late original observations retain their historical profile, regardless of current execution authority.
    let p = profile(db, c, &pid)?;
    let namespace = text(&p, "engineNamespace")?;
    let dep = id(&p, "deploymentRef")?;
    if w["engineNamespace"] != namespace
        || w["profileDigest"] != typed_digest("ENGINE_PROFILE", &p)?
        || w["deploymentRef"] != p["deploymentRef"]
        || w["coverageClass"] != "HOSTED_OS"
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let instance = text(w, "runtimeInstance")?;
    let session = text(w, "nativeSession")?;
    let invocation = text(w, "nativeInvocation")?;
    let generation = text(w, "sourceGeneration")?;
    crate::protocol::quantity(generation)?;
    if [instance, session, invocation]
        .iter()
        .any(|s| s.is_empty() || s.len() > 512)
    {
        return Err("INVALID_CONTRACT".into());
    }
    let prior:Option<(String,Vec<u8>)>=db.query_row("SELECT binding_id,provenance FROM runtime_native_identity_v2 WHERE tenant_id=?1 AND domain_id=?2 AND deployment_id=?3 AND engine_namespace=?4 AND runtime_instance=?5 AND native_session=?6 AND native_invocation=?7 AND source_generation=?8",params![c.tenant,c.domain,dep,namespace,instance,session,invocation,generation],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?;
    let provenance = canonical(
        &json!({"nativeRef":w["nativeRef"],"processIdentity":w["processIdentity"],"engineBuild":w["engineBuild"]}),
    )?;
    if let Some((old, body)) = prior {
        if old != b || body != provenance {
            return Err("DISPUTED".into());
        }
        return Ok(true);
    }
    db.execute(
        "INSERT INTO runtime_native_identity_v2 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        params![
            c.tenant, c.domain, dep, namespace, instance, session, invocation, generation, b, pid,
            provenance
        ],
    )
    .map_err(sql)?;
    Ok(true)
}

pub(crate) fn legacy_continuation_guard(
    db: &Connection,
    c: &VerifiedContext,
    old: &str,
    dep: &str,
) -> Result<()> {
    if !installed(db)? {
        return Ok(());
    }
    let blocked:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM continuation_heads WHERE tenant_id=?1 AND domain_id=?2 AND old_binding_id=?3) OR EXISTS(SELECT 1 FROM continuation_targets WHERE tenant_id=?1 AND domain_id=?2 AND old_binding_id=?3) OR EXISTS(SELECT 1 FROM engine_binding_profiles WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3) OR EXISTS(SELECT 1 FROM engine_profiles WHERE tenant_id=?1 AND domain_id=?2 AND deployment_id=?4)",params![c.tenant,c.domain,old,dep],|r|r.get(0)).map_err(sql)?;
    if blocked {
        return Err("CONTINUATION_REQUIRED".into());
    }
    Ok(())
}

pub(crate) fn legacy_continuation_target(
    db: &Connection,
    c: &VerifiedContext,
    old: &str,
    new: &str,
    request: &str,
) -> Result<()> {
    if installed(db)? {
        db.execute(
            "INSERT INTO continuation_targets VALUES(?1,?2,?3,?4,?5)",
            params![
                c.tenant,
                c.domain,
                old,
                new,
                crate::protocol::object_id("legacy-continuation", &[&c.logical_client, request])
            ],
        )
        .map_err(sql)?;
    }
    Ok(())
}

/// All server-required capabilities are checked even if a client submits [].
pub(crate) fn bind(
    db: &Connection,
    c: &VerifiedContext,
    p: &Value,
    b: &str,
    contract: &Value,
) -> Result<()> {
    if !installed(db)? {
        return Ok(());
    }
    let dep = id(p, "deploymentRef")?;
    let mut q=db.prepare("SELECT profile_id FROM engine_profiles WHERE tenant_id=?1 AND domain_id=?2 AND deployment_id=?3").map_err(sql)?;
    let profiles: Vec<String> = q
        .query_map(params![c.tenant, c.domain, dep], |r| r.get(0))
        .map_err(sql)?
        .collect::<std::result::Result<_, _>>()
        .map_err(sql)?;
    if profiles.is_empty() {
        // Only an explicitly attested legacy deployment may retain the old path in migrated domains.
        if c.source_observations
            .get(&format!("legacy-deployment:{dep}"))
            .is_some_and(|v| v["engineNamespace"] == "openjiuwen/python" && v["available"] == true)
        {
            return Ok(());
        }
        return Err("QUALIFICATION_REQUIRED".into());
    }
    if profiles.len() != 1 {
        return Err("CAPABILITY_MISMATCH".into());
    }
    let profile = profile(db, c, &profiles[0])?;
    if profile["executionMode"] != "HOSTED_ENGINE"
        && profile["executionMode"] != "CONNECTED_SERVICE"
    {
        return Err("UNSUPPORTED".into());
    }
    if !matches!(
        (
            text(&profile, "executionMode")?,
            text(&profile, "engineNamespace")?
        ),
        ("HOSTED_ENGINE", "agentscope/python" | "openjiuwen/python")
            | ("CONNECTED_SERVICE", "agentscope/service-fixed")
    ) {
        return Err("CAPABILITY_MISMATCH".into());
    }
    if contract["ownerRef"] != r(c, &c.principal)
        && c.approved_payloads
            .get(&format!("engine-bind:{}", id(p, "workRef")?))
            != Some(&crate::protocol::hash_bytes(&canonical(p)?))
    {
        return Err("DENIED".into());
    }
    for operation in contract["toolScope"]["allowedRefs"]
        .as_array()
        .ok_or("INVALID_CONTRACT")?
    {
        let operation_id = text(operation, "objectId")?;
        let prefix = if profile["executionMode"] == "HOSTED_ENGINE" {
            "native."
        } else {
            "service."
        };
        if !operation_id.starts_with(prefix) {
            continue;
        }
        if !profile["operationContractRefs"]
            .as_array()
            .ok_or("INVALID_CONTRACT")?
            .contains(operation)
        {
            return Err("CAPABILITY_MISMATCH".into());
        }
    }
    for reference in p["scope"]["allowedRefs"]
        .as_array()
        .ok_or("INVALID_CONTRACT")?
    {
        if !contract["dataScope"]["allowedRefs"]
            .as_array()
            .ok_or("INVALID_CONTRACT")?
            .contains(reference)
        {
            return Err("DENIED".into());
        }
    }
    let requirements = [
        "identity",
        "startDedup",
        "observe",
        "cancelGranularity",
        "occurrenceMapping",
        "egressCoverage",
        "quotaMetering",
        "evidenceProvenance",
        "recoveryQuery",
    ];
    let scope = id(&profile["capabilityVector"]["identity"], "scopeRef")?;
    let (qid,rev,withdrawn,body):(String,i64,bool,Vec<u8>)=db.query_row("SELECT h.qualification_id,h.revision,h.withdrawn,q.body FROM engine_qualification_heads h JOIN engine_qualification_records q USING(tenant_id,domain_id,qualification_id) WHERE h.tenant_id=?1 AND h.domain_id=?2 AND h.deployment_id=?3 AND h.scope_id=?4",params![c.tenant,c.domain,dep,scope],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).map_err(|_|"QUALIFICATION_REQUIRED")?;
    let qual = decode(body)?;
    if withdrawn
        || qual["profileRef"] != profile["profileRef"]
        || text(&qual, "validUntil")? <= c.now.as_str()
    {
        return Err("QUALIFICATION_REQUIRED".into());
    }
    if qual["status"] == "DEV_BOUNDED" && !c.permissions.contains("engine.dev.bind") {
        return Err("QUALIFICATION_REQUIRED".into());
    }
    if qual["status"] == "QUALIFIED_SCOPE" {
        let work = id(p, "workRef")?;
        let continuation = id(&p["continuation"], "manifestRef").map_err(|_| "FORMAL_BASIS_REQUIRED")?;
        let prepared: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM hosted_continuation_selections s
             JOIN continuation_records r USING(tenant_id,domain_id,continuation_id)
             JOIN run_bindings b ON b.tenant_id=r.tenant_id AND b.domain_id=r.domain_id AND b.binding_id=r.old_binding_id
             WHERE s.tenant_id=?1 AND s.domain_id=?2 AND s.continuation_id=?3 AND r.state='PREPARED'
             AND b.work_id=?4 AND json_extract(CAST(r.body AS TEXT),'$.targetDeploymentRef.objectId')=?5)",
            params![c.tenant, c.domain, continuation, work, dep], |row| row.get(0),
        ).map_err(sql)?;
        let original_only = crate::reference_bridge::original_disposition_policy::formal_prepared(db,c,continuation,work)?;
        if !original_only && (!prepared || !crate::runtime_state::hosted_binding::enabled(db, c, work)?) {
            return Err("FORMAL_BASIS_REQUIRED".into());
        }
    }
    let mut required: Vec<Value> = requirements.iter().map(|s| json!(s)).collect();
    for v in p["capabilityRequirements"]
        .as_array()
        .ok_or("INVALID_CONTRACT")?
    {
        if !required.contains(v) {
            required.push(v.clone());
        }
    }
    for cap in &required {
        let desc = &profile["capabilityVector"][text_value(cap)?];
        if desc["state"] != "SUPPORTED_WITH_EVIDENCE"
            || desc["scopeRef"] != qual["scopeRef"]
            || !qual["testedCapabilities"]
                .as_array()
                .ok_or("INVALID_CONTRACT")?
                .contains(cap)
        {
            return Err("CAPABILITY_MISMATCH".into());
        }
    }
    db.execute(
        "INSERT INTO engine_binding_profiles VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![
            c.tenant,
            c.domain,
            b,
            profiles[0],
            qid,
            rev,
            canonical(&json!(required))?,
            text(&profile, "executionMode")?
        ],
    )
    .map_err(sql)?;
    Ok(())
}
pub(crate) fn recheck(db: &Connection, c: &VerifiedContext, b: &str) -> Result<Option<Value>> {
    if !installed(db)? {
        return Ok(None);
    }
    let row:Option<(String,String,i64)>=db.query_row("SELECT profile_id,qualification_id,adopted_revision FROM engine_binding_profiles WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,b],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sql)?;
    let Some((pid, qid, adopted)) = row else {
        return Ok(None);
    };
    let p = profile(db, c, &pid)?;
    let q:Value=decode(db.query_row("SELECT body FROM engine_qualification_records WHERE tenant_id=?1 AND domain_id=?2 AND qualification_id=?3",params![c.tenant,c.domain,qid],|r|r.get(0)).map_err(sql)?)?;
    let (current, withdrawn) = head(db, c, id(&p, "deploymentRef")?, id(&q, "scopeRef")?)?;
    if current != adopted || withdrawn || text(&q, "validUntil")? <= c.now.as_str() {
        return Err("QUALIFICATION_REQUIRED".into());
    }
    Ok(Some(p))
}

pub(crate) fn typed_binding(db: &Connection, c: &VerifiedContext, b: &str) -> Result<bool> {
    if !installed(db)? {
        return Ok(false);
    }
    db.query_row("SELECT EXISTS(SELECT 1 FROM engine_binding_profiles WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3)",params![c.tenant,c.domain,b],|r|r.get(0)).map_err(sql)
}

pub(crate) fn valid_until(db: &Connection, c: &VerifiedContext, b: &str) -> Result<Option<String>> {
    if recheck(db, c, b)?.is_none() {
        return Ok(None);
    }
    let body:Vec<u8>=db.query_row("SELECT q.body FROM engine_binding_profiles b JOIN engine_qualification_records q USING(tenant_id,domain_id,qualification_id) WHERE b.tenant_id=?1 AND b.domain_id=?2 AND b.binding_id=?3",params![c.tenant,c.domain,b],|r|r.get(0)).map_err(sql)?;
    Ok(Some(text(&decode(body)?, "validUntil")?.to_owned()))
}

pub(crate) fn check_confirmation(
    db: &Connection,
    c: &VerifiedContext,
    b: &str,
    receipt: &Value,
    attestation: &Value,
) -> Result<()> {
    let Some(p) = recheck(db, c, b)? else {
        return Ok(());
    };
    let q:Value=decode(db.query_row("SELECT q.body FROM engine_binding_profiles b JOIN engine_qualification_records q USING(tenant_id,domain_id,qualification_id) WHERE b.tenant_id=?1 AND b.domain_id=?2 AND b.binding_id=?3",params![c.tenant,c.domain,b],|r|r.get(0)).map_err(sql)?)?;
    if attestation["profileRef"] != p["profileRef"]
        || attestation["receiptRef"] != *receipt
        || attestation["coverageClass"] != "HOSTED_OS"
        || attestation["qualificationKey"] != q["key"]
        || attestation["environmentDigest"] != q["environmentDigest"]
        || attestation["policyDigest"] != q["policyDigest"]
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    Ok(())
}
