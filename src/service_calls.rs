//! B-owned service endpoint/call identities. No network operation occurs here.
use crate::{
    VerifiedContext,
    protocol::{canonical, hash_bytes, object_id as oid, typed_digest},
    work::*,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
type Result<T> = std::result::Result<T, String>;
fn decode(b: Vec<u8>) -> Result<Value> {
    serde_json::from_slice(&b).map_err(|e| e.to_string())
}
pub(crate) fn permission(k: &str) -> Option<&'static str> {
    Some(match k {
        "RegisterServiceEndpoint" => "service.endpoint.write",
        "LinkServiceInvocation" => "service.call.bind",
        "RecordServiceObservation" => "service.observe",
        "RecordServiceCapacity" => "service.capacity.observe",
        "RetireServiceEndpoint" => "service.endpoint.retire",
        "ConfirmServiceBinding" => "run.environment.confirm.service",
        _ => return None,
    })
}
pub(crate) fn endpoint(
    db: &Connection,
    c: &VerifiedContext,
    e: &str,
    rev: i64,
    execute: bool,
) -> Result<Value> {
    let (current,state):(i64,String)=db.query_row("SELECT revision,state FROM service_endpoint_heads WHERE tenant_id=?1 AND domain_id=?2 AND endpoint_id=?3",params![c.tenant,c.domain,e],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|"SOURCE_CONTRACT_REQUIRED")?;
    if execute && (rev != current || state != "REGISTERED") {
        return Err("ENDPOINT_NOT_ACTIVE".into());
    }
    decode(db.query_row("SELECT body FROM service_endpoint_revisions WHERE tenant_id=?1 AND domain_id=?2 AND endpoint_id=?3 AND revision=?4",params![c.tenant,c.domain,e,rev],|r|r.get(0)).map_err(sql)?)
}
pub(crate) fn is_service(spec: &Value) -> bool {
    spec["operationContractRef"]["objectId"]
        .as_str()
        .is_some_and(|s| s.starts_with("service."))
}
pub(crate) fn key(spec: &Value) -> Result<String> {
    Ok(oid(
        "service-effect",
        &[&hash_bytes(&canonical(
            &json!({"account":spec["sourceAccountRef"],"generation":spec["parameters"]["sourceGeneration"],"correlation":spec["parameters"]["clientCorrelationId"],"operation":spec["operationContractRef"]}),
        )?)],
    ))
}
pub(crate) fn validate_spec(db: &Connection, c: &VerifiedContext, s: &Value) -> Result<()> {
    let p = &s["parameters"];
    let e = endpoint(
        db,
        c,
        id(p, "endpointRef")?,
        qty(p, "endpointRevision")?,
        true,
    )?;
    let cancel = s["operationContractRef"] == r(c, "service.cancel.1");
    let maximum = if cancel { "0" } else { "6" };
    let effect_scope = if cancel {
        "phase2-scripted:service.cancel.1"
    } else {
        "phase2-scripted:service.invoke.1"
    };
    if (!cancel && s["operationContractRef"] != r(c, "service.invoke.1"))
        || s["sourceAccountRef"] != e["providerAccountRef"]
        || s["effectDomain"] != "phase2-fixed-service"
        || p["sourceGeneration"] != "1"
        || p["maximumCharge"] != maximum
        || p["sourceSessionRef"] != p["clientCorrelationId"]
        || s["businessConflictRef"]["clientCorrelationId"] != p["clientCorrelationId"]
        || s["businessConflictRef"]["endpointRef"] != p["endpointRef"]
        || s["businessConflictRef"]["effectScope"] != effect_scope
    {
        return Err("SOURCE_CONTRACT_REQUIRED".into());
    }
    let expected = typed_digest("ACTION_PARAMETERS", &json!({"task":"fixed-report-v1"}))?;
    if p["inputDigest"] != expected
        || s["maxExposure"]
            != json!([{"dimension":"SERVICE","unit":"TEST_CREDIT","amount":maximum}])
    {
        return Err("COST_BOUND_UNPROVEN".into());
    }
    if cancel {
        let original:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM service_invocations WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND endpoint_id=?4 AND client_correlation=?5 AND source_generation=?6)",params![c.tenant,c.domain,id(s,"originWorkRef")?,id(p,"endpointRef")?,text(p,"clientCorrelationId")?,text(p,"sourceGeneration")?],|r|r.get(0)).map_err(sql)?;
        if !original {
            return Err("ORIGINAL_CALL_REQUIRED".into());
        }
    }
    let witness = c
        .artifact_witnesses
        .get(id(&p["inputManifestRef"], "ref")?)
        .ok_or("EVIDENCE_REQUIRED")?;
    if witness["artifactRef"] != p["inputManifestRef"]
        || witness["available"] != true
        || witness["workRef"] != s["originWorkRef"]
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    Ok(())
}
pub(crate) fn mapping(
    db: &Connection,
    c: &VerifiedContext,
    s: &Value,
    execute: bool,
) -> Result<Value> {
    let p = &s["parameters"];
    let e = endpoint(
        db,
        c,
        id(p, "endpointRef")?,
        qty(p, "endpointRevision")?,
        execute,
    )?;
    let base = json!({"endpointRef":p["endpointRef"],"endpointRevision":p["endpointRevision"],"origin":e["origin"],"credentialReference":e["credentialReference"],"account":"phase2-scripted","generation":p["sourceGeneration"],"correlation":p["clientCorrelationId"],"businessKey":key(s)?});
    let mut m = base;
    m["parametersDigest"] = hash_bytes(&canonical(p)?).into();
    let cancel = s["operationContractRef"] == r(c, "service.cancel.1");
    m["operation"] = json!(match (execute, cancel) {
        (true, false) => "service.invoke.1",
        (true, true) => "service.cancel.1",
        (false, false) => "service.query.1",
        (false, true) => "service.cancel.query.1",
    });
    if execute && !cancel {
        m["input"] = json!({"task":"fixed-report-v1"});
        m["maximum"] = "6".into();
        m["inputDigest"] = p["inputDigest"].clone();
    }
    Ok(m)
}
pub(crate) fn link_attempt(
    db: &Connection,
    c: &VerifiedContext,
    action: &str,
    attempt: &str,
) -> Result<()> {
    let body: Vec<u8> = db
        .query_row(
            "SELECT body FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3",
            params![c.tenant, c.domain, action],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if decode(body)?["operationContractRef"] == r(c, "service.cancel.1") {
        return Ok(());
    }
    let call:String=db.query_row("SELECT call_id FROM service_invocations WHERE tenant_id=?1 AND domain_id=?2 AND invoke_action_id=?3",params![c.tenant,c.domain,action],|r|r.get(0)).map_err(|_|"SERVICE_LINK_REQUIRED")?;
    db.execute(
        "INSERT INTO service_attempt_links VALUES(?1,?2,?3,?4)",
        params![c.tenant, c.domain, call, attempt],
    )
    .map_err(sql)?;
    Ok(())
}
pub(crate) fn require_link(db: &Connection, c: &VerifiedContext, action: &str) -> Result<()> {
    let body: Vec<u8> = db
        .query_row(
            "SELECT body FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3",
            params![c.tenant, c.domain, action],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if decode(body)?["operationContractRef"] == r(c, "service.cancel.1") {
        let prior:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3 AND purpose='EXECUTE')",params![c.tenant,c.domain,action],|r|r.get(0)).map_err(sql)?;
        if prior {
            return Err("ORIGINAL_ATTEMPT_REQUIRED".into());
        }
        return Ok(());
    }
    let yes:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM service_invocations WHERE tenant_id=?1 AND domain_id=?2 AND invoke_action_id=?3)",params![c.tenant,c.domain,action],|r|r.get(0)).map_err(sql)?;
    if !yes {
        return Err("SERVICE_LINK_REQUIRED".into());
    }
    Ok(())
}
pub(crate) fn reserve(db: &Connection, c: &VerifiedContext, cmd: &Value) -> Result<Value> {
    let p = &cmd["payload"];
    let s = &p["spec"];
    let b = id(p, "bindingRef")?;
    let profile = crate::hetero::recheck(db, c, b)?.ok_or("QUALIFICATION_REQUIRED")?;
    let (_, _, _, _, _, _, binding) = crate::actions::binding(db, c, b)?;
    if profile["executionMode"] != "CONNECTED_SERVICE"
        || binding["serviceEndpointRef"] != s["parameters"]["endpointRef"]
        || binding["serviceEndpointRevision"] != s["parameters"]["endpointRevision"]
        || !profile["operationContractRefs"]
            .as_array()
            .ok_or("INVALID_CONTRACT")?
            .contains(&s["operationContractRef"])
    {
        return Err("CAPABILITY_MISMATCH".into());
    }
    validate_spec(db, c, s)?;
    if s["parametersDigest"] != typed_digest("ACTION_PARAMETERS", &s["parameters"])? {
        return Err("INVALID_CONTRACT".into());
    }
    let mut approved = s.clone();
    approved
        .as_object_mut()
        .ok_or("INVALID_CONTRACT")?
        .remove("approvalRefs");
    let digest = hash_bytes(&canonical(&approved)?);
    if !s["approvalRefs"]
        .as_array()
        .ok_or("INVALID_CONTRACT")?
        .iter()
        .any(|r| {
            r["objectId"]
                .as_str()
                .is_some_and(|id| c.approved_payloads.get(id) == Some(&digest))
        })
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let w = id(s, "originWorkRef")?;
    let action = text(p, "actionId")?;
    let (plan_rev,body):(i64,Vec<u8>)=db.query_row("SELECT revision,body FROM plan_state WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 ORDER BY revision DESC LIMIT 1",params![c.tenant,c.domain,w],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
    revision(cmd, "plan", &oid("plan", &[w]), plan_rev)?;
    let plan = decode(body)?;
    if !plan["steps"]
        .as_array()
        .ok_or("INVALID_CONTRACT")?
        .iter()
        .any(|step| {
            step["stepId"] == s["planStepRef"]["objectId"]
                && step["operationContractRef"] == s["operationContractRef"]
        })
    {
        return Err("INVALID_CONTRACT".into());
    }
    let key = key(s)?;
    let quarantined:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM scope_quarantines WHERE tenant_id=?1 AND domain_id=?2 AND effect_scope=?3)",params![c.tenant,c.domain,text(&s["businessConflictRef"],"effectScope")?],|r|r.get(0)).map_err(sql)?;
    if quarantined {
        return Err("CONFLICT_HELD".into());
    }
    db.execute(
        "INSERT INTO actions VALUES(?1,?2,?3,?4,?5,0,?6,?7,?8,?9,'NO_ATTEMPT')",
        params![
            c.tenant,
            c.domain,
            action,
            w,
            id(p, "bindingRef")?,
            id(s, "planStepRef")?,
            id(s, "occurrenceRef")?,
            hash_bytes(&canonical(s)?),
            canonical(s)?
        ],
    )
    .map_err(sql)?;
    db.execute(
        "INSERT INTO effect_claims VALUES(?1,?2,?3,?4,?5)",
        params![
            c.tenant,
            c.domain,
            text(&s["businessConflictRef"], "effectScope")?,
            key,
            action
        ],
    )
    .map_err(sql)?;
    let allocation = oid("allocation", &[w, "SERVICE", "TEST_CREDIT"]);
    let (mut balance, _) = budget(db, c, &allocation)?;
    let maximum = qty(&s["parameters"], "maximumCharge")?;
    // Fixed cancellation is a separately approved, zero-cost control Action.
    // Keep its identity/reservation without changing the positive-only budget API.
    if maximum > 0 {
        balance.reserve(maximum)?;
        save_budget(db, c, &allocation, &balance)?;
    }
    let reservation = oid("reservation", &[action, "SERVICE", "TEST_CREDIT"]);
    db.execute(
        "INSERT INTO reservations VALUES(?1,?2,?3,?4,?5,0,-1,0,'',NULL,NULL,NULL,NULL,0)",
        params![c.tenant, c.domain, reservation, allocation, maximum],
    )
    .map_err(sql)?;
    if maximum == 0 {
        db.execute("UPDATE reservations SET finality=1 WHERE tenant_id=?1 AND domain_id=?2 AND reservation_id=?3",params![c.tenant,c.domain,reservation]).map_err(sql)?;
    }
    db.execute("UPDATE work_items SET revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,w]).map_err(sql)?;
    crate::actions::enqueue(db, c, &oid("prepare-action", &[action]), "EGRESS", s)?;
    Ok(json!({"actionRef":r(c,action),"reservationRefs":[r(c,&reservation)],"claimRef":r(c,&key)}))
}
pub(crate) fn execute(db: &Connection, cmd: &Value, c: &VerifiedContext) -> Result<Value> {
    let p = &cmd["payload"];
    match text(cmd, "payloadType")? {
        "RegisterServiceEndpoint" => {
            let e = &p["endpoint"];
            let id = id(e, "endpointRef")?;
            let revision_n = qty(e, "revision")?;
            let old:Option<i64>=db.query_row("SELECT revision FROM service_endpoint_heads WHERE tenant_id=?1 AND domain_id=?2 AND endpoint_id=?3",params![c.tenant,c.domain,id],|r|r.get(0)).optional().map_err(sql)?;
            revision(cmd, "endpointHead", id, old.unwrap_or(0))?;
            if revision_n != old.unwrap_or(0) + 1
                || e["state"] != "REGISTERED"
                || e["providerAccountRef"] != r(c, "phase2-scripted")
            {
                return Err("SOURCE_CONTRACT_REQUIRED".into());
            }
            let evidence = c
                .source_observations
                .get(&format!("service-endpoint:{id}"))
                .ok_or("EVIDENCE_REQUIRED")?;
            if evidence["endpoint"] != *e
                || evidence["sourceIdentityEvidenceRef"] != p["sourceIdentityEvidenceRef"]
                || evidence["contract"] != "FIXED_SDK_REPORT_V1_TEST_CREDIT_6_4"
                || evidence["originalCorrelationQuery"] != true
                || evidence["retention"] != "NO_DELETE_IN_FIXED_SOURCE_CONTRACT"
            {
                return Err("SOURCE_CONTRACT_REQUIRED".into());
            }
            let origin = text(e, "origin")?;
            if !origin.starts_with("http://127.0.0.1:")
                || origin[17..].parse::<u16>().is_err()
                || text(e, "availabilityDeadline")? <= c.now.as_str()
            {
                return Err("SOURCE_IDENTITY_DENIED".into());
            }
            let profile:Vec<u8>=db.query_row("SELECT body FROM engine_profiles WHERE tenant_id=?1 AND domain_id=?2 AND profile_id=?3",params![c.tenant,c.domain,crate::work::id(e,"connectorProfileRef")?],|r|r.get(0)).map_err(sql)?;
            if decode(profile)?["executionMode"] != "CONNECTED_SERVICE" {
                return Err("CAPABILITY_MISMATCH".into());
            }
            db.execute(
                "INSERT INTO service_endpoint_revisions VALUES(?1,?2,?3,?4,?5,?6)",
                params![
                    c.tenant,
                    c.domain,
                    id,
                    revision_n,
                    crate::work::id(e, "connectorProfileRef")?,
                    canonical(e)?
                ],
            )
            .map_err(sql)?;
            db.execute("INSERT INTO service_endpoint_heads VALUES(?1,?2,?3,?4,'REGISTERED') ON CONFLICT(tenant_id,domain_id,endpoint_id) DO UPDATE SET revision=excluded.revision,state=excluded.state",params![c.tenant,c.domain,id,revision_n]).map_err(sql)?;
            Ok(json!({"endpointRef":r(c,id),"revision":revision_n.to_string()}))
        }
        "LinkServiceInvocation" => {
            let b = id(p, "bindingRef")?;
            let action = id(p, "invokeActionRef")?;
            let (w, bv, a, mode, _, _, _) = crate::actions::binding(db, c, b)?;
            crate::authority::write_work(db, c, &w, "service.call.bind")?;
            revision(cmd, "binding", b, bv)?;
            let profile = crate::hetero::recheck(db, c, b)?.ok_or("QUALIFICATION_REQUIRED")?;
            if profile["executionMode"] != "CONNECTED_SERVICE" {
                return Err("CAPABILITY_MISMATCH".into());
            }
            if a != "ACTIVE" || mode != "RUN" {
                return Err("DENIED".into());
            }
            let (aw,ab,av,body):(String,String,i64,Vec<u8>)=db.query_row("SELECT work_id,binding_id,revision,body FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3",params![c.tenant,c.domain,action],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).map_err(sql)?;
            revision(cmd, "action", action, av)?;
            if aw != w || ab != b {
                return Err("DENIED".into());
            }
            let spec = decode(body)?;
            let params = &spec["parameters"];
            validate_spec(db, c, &spec)?;
            for field in [
                "endpointRef",
                "endpointRevision",
                "sourceSessionRef",
                "sourceGeneration",
                "clientCorrelationId",
                "inputManifestRef",
                "inputDigest",
            ] {
                if p[field] != params[field] {
                    return Err("INVALID_CONTRACT".into());
                }
            }
            let e = id(p, "endpointRef")?;
            revision(cmd, "endpoint", e, qty(p, "endpointRevision")?)?;
            let dispatch:String=db.query_row("SELECT activation_dispatch FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,b],|r|r.get(0)).map_err(sql)?;
            if p["startDispatchId"] != dispatch {
                return Err("INVALID_CONTRACT".into());
            }
            let count:i64=db.query_row("SELECT count(*) FROM service_invocations WHERE tenant_id=?1 AND domain_id=?2 AND state NOT IN('TERMINAL')",params![c.tenant,c.domain],|r|r.get(0)).map_err(sql)?;
            let owned:i64=db.query_row("SELECT count(*) FROM service_invocations WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND state<>'TERMINAL'",params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)?;
            if count >= 32 || owned >= 4 {
                return Err("CAPACITY_EXCEEDED".into());
            }
            let call = text(p, "callId")?;
            db.execute("INSERT INTO service_invocations VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,0,'NOT_SENT',?12)",params![c.tenant,c.domain,call,w,b,dispatch,action,e,qty(p,"endpointRevision")?,text(p,"clientCorrelationId")?,text(p,"sourceGeneration")?,canonical(p)?]).map_err(sql)?;
            Ok(json!({"callRef":r(c,call),"revision":"0"}))
        }
        "ConfirmServiceBinding" => {
            let b = id(p, "bindingRef")?;
            let (w, bv, a, m, prepare, _, mut body) = crate::actions::binding(db, c, b)?;
            crate::authority::write_work(db, c, &w, "run.environment.confirm.service")?;
            revision(cmd, "binding", b, bv)?;
            let profile = crate::hetero::recheck(db, c, b)?.ok_or("QUALIFICATION_REQUIRED")?;
            if profile["executionMode"] != "CONNECTED_SERVICE" || a != "PREPARING" || m != "RUN" {
                return Err("CAPABILITY_MISMATCH".into());
            }
            let e = endpoint(
                db,
                c,
                id(p, "endpointRef")?,
                qty(p, "endpointRevision")?,
                true,
            )?;
            revision(
                cmd,
                "endpoint",
                id(p, "endpointRef")?,
                qty(p, "endpointRevision")?,
            )?;
            if e["connectorProfileRef"] != profile["profileRef"] {
                return Err("CAPABILITY_MISMATCH".into());
            }
            let (qbody,head_revision):(Vec<u8>,i64)=db.query_row("SELECT q.body,bp.adopted_revision FROM engine_binding_profiles bp JOIN engine_qualification_records q USING(tenant_id,domain_id,qualification_id) WHERE bp.tenant_id=?1 AND bp.domain_id=?2 AND bp.binding_id=?3",params![c.tenant,c.domain,b],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
            let qualification = decode(qbody)?;
            revision(
                cmd,
                "qualificationHead",
                id(&qualification, "scopeRef")?,
                head_revision,
            )?;
            let rid = id(p, "connectorAppliedReceiptRef")?;
            let receipt = c
                .source_observations
                .get(&format!("service-connector:{rid}"))
                .ok_or("EVIDENCE_REQUIRED")?;
            crate::hetero::validate_record("ConnectorAppliedReceipt", receipt)?;
            if receipt["bindingRef"] != r(c, b)
                || receipt["prepareDispatchId"] != prepare
                || receipt["endpointRef"] != p["endpointRef"]
                || receipt["endpointRevision"] != p["endpointRevision"]
                || receipt["qualificationKey"] != qualification["key"]
                || receipt["policyDigest"] != qualification["policyDigest"]
                || receipt["authenticatedServiceRef"] != e["serviceIdentityRef"]
                || text(receipt, "notAfter")? <= c.now.as_str()
            {
                return Err("EVIDENCE_REQUIRED".into());
            }
            let allocation = oid("allocation", &[&w, "SERVICE_CONCURRENCY", "TEST_SLOTS"]);
            let (mut balance, _) = budget(db, c, &allocation)?;
            balance.reserve(1)?;
            save_budget(db, c, &allocation, &balance)?;
            let capacity = oid("service-capacity", &[b]);
            db.execute(
                "INSERT INTO reservations VALUES(?1,?2,?3,?4,1,0,-1,0,'',NULL,NULL,NULL,NULL,0)",
                params![c.tenant, c.domain, capacity, allocation],
            )
            .map_err(sql)?;
            db.execute(
                "INSERT INTO binding_resource_links VALUES(?1,?2,?3,?4)",
                params![c.tenant, c.domain, b, capacity],
            )
            .map_err(sql)?;
            let confirmation = oid("confirmation", &[b]);
            db.execute(
                "INSERT INTO service_binding_confirmations VALUES(?1,?2,?3,?4,?5,?6)",
                params![
                    c.tenant,
                    c.domain,
                    confirmation,
                    b,
                    prepare,
                    canonical(receipt)?
                ],
            )
            .map_err(sql)?;
            body["connectorAppliedReceiptRef"] = p["connectorAppliedReceiptRef"].clone();
            body["environmentNotAfter"] = receipt["notAfter"].clone();
            body["serviceEndpointRef"] = p["endpointRef"].clone();
            body["serviceEndpointRevision"] = p["endpointRevision"].clone();
            db.execute("UPDATE run_bindings SET environment_ref=?4,body=?5,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,b,oid("connector",&[rid]),canonical(&body)?]).map_err(sql)?;
            Ok(json!({"confirmationRef":r(c,&confirmation),"bindingRevision":(bv+1).to_string()}))
        }
        "RecordServiceObservation" => {
            let o = &p["observation"];
            let call = id(o, "callRef")?;
            let (e,er,g,rev,body):(String,i64,String,i64,Vec<u8>)=db.query_row("SELECT endpoint_id,endpoint_revision,source_generation,revision,body FROM service_invocations WHERE tenant_id=?1 AND domain_id=?2 AND call_id=?3",params![c.tenant,c.domain,call],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).map_err(|_|"ORIGINAL_CALL_REQUIRED")?;
            revision(cmd, "call", call, rev)?;
            revision(cmd, "sourceHead", call, rev)?;
            let original = decode(body)?;
            let eid = id(o, "endpointRef")?;
            if eid != e
                || qty(o, "endpointRevision")? != er
                || text(o, "sourceGeneration")? != g
                || o["requestCorrelation"] != original["clientCorrelationId"]
            {
                return Err("SOURCE_IDENTITY_DENIED".into());
            }
            let verified = c
                .source_observations
                .get(id(o, "verifiedSourceRef")?)
                .ok_or("EVIDENCE_REQUIRED")?;
            if verified["observation"] != *o
                || verified["callRef"] != o["callRef"]
                || verified["authenticated"] != true
                || verified["providerAccountRef"]
                    != endpoint(db, c, &e, er, false)?["providerAccountRef"]
            {
                return Err("EVIDENCE_REQUIRED".into());
            }
            let artifact = c
                .artifact_witnesses
                .get(id(&o["bodyArtifactRef"], "ref")?)
                .ok_or("EVIDENCE_REQUIRED")?;
            if artifact["artifactRef"] != o["bodyArtifactRef"] || artifact["available"] != true {
                return Err("EVIDENCE_REQUIRED".into());
            }
            let source = &verified["body"];
            let bytes = canonical(source)?;
            let mut content = b"agentos/1:ARTIFACT_CONTENT:1\0".to_vec();
            content.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            content.extend_from_slice(&bytes);
            let work_id:String=db.query_row("SELECT work_id FROM service_invocations WHERE tenant_id=?1 AND domain_id=?2 AND call_id=?3",params![c.tenant,c.domain,call],|r|r.get(0)).map_err(sql)?;
            if o["bodyDigest"] != typed_digest("SERVICE_OBSERVATION", source)?
                || o["bodyArtifactRef"]["digest"]["hex"] != hash_bytes(&content)
                || qty(&o["bodyArtifactRef"], "sizeBytes")? != bytes.len() as i64
                || artifact["workRef"] != r(c, &work_id)
                || source["account"] != "phase2-scripted"
                || source["generation"] != g
                || source["clientCorrelation"] != original["clientCorrelationId"]
                || verified["terminal"] != source["terminal"]
            {
                return Err("SOURCE_IDENTITY_DENIED".into());
            }
            let digest = hash_bytes(&canonical(o)?);
            let event = text(o, "sourceEventId")?;
            let prior:Option<String>=db.query_row("SELECT digest FROM service_observations WHERE tenant_id=?1 AND domain_id=?2 AND endpoint_id=?3 AND source_generation=?4 AND source_event_id=?5",params![c.tenant,c.domain,e,g,event],|r|r.get(0)).optional().map_err(sql)?;
            if let Some(old) = prior {
                if old == digest {
                    return Ok(
                        json!({"observationRef":o["observationRef"],"mergeStatus":"DUPLICATE","callRevision":rev.to_string()}),
                    );
                }
                crate::runtime_state::audit(db, c, "SERVICE_OBSERVATION_DISPUTED", call, o)?;
                db.execute("UPDATE service_invocations SET state='DISPUTED',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND call_id=?3",params![c.tenant,c.domain,call]).map_err(sql)?;
                return Ok(
                    json!({"observationRef":o["observationRef"],"mergeStatus":"DISPUTED","callRevision":(rev+1).to_string()}),
                );
            }
            let count:i64=db.query_row("SELECT count(*) FROM service_observations WHERE tenant_id=?1 AND domain_id=?2 AND call_id=?3",params![c.tenant,c.domain,call],|r|r.get(0)).map_err(sql)?;
            if count >= 1024 {
                return Err("CAPACITY_EXCEEDED".into());
            }
            if let Some(source_revision) = o.get("sourceRevision") {
                let incoming =
                    crate::protocol::quantity(source_revision.as_str().ok_or("INVALID_CONTRACT")?)?;
                let previous:Option<(String,bool)>=db.query_row("SELECT revision,gap FROM service_source_heads WHERE tenant_id=?1 AND domain_id=?2 AND call_id=?3 AND stream_kind='RELIABLE'",params![c.tenant,c.domain,call],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?;
                let head = previous
                    .as_ref()
                    .map(|(r, _)| crate::protocol::quantity(r))
                    .transpose()?
                    .unwrap_or(0);
                let gap = previous.as_ref().is_some_and(|(_, g)| *g)
                    || incoming > head.saturating_add(1)
                    || o["kind"] == "GAP";
                db.execute("INSERT INTO service_source_heads VALUES(?1,?2,?3,'RELIABLE',?4,?5,?6) ON CONFLICT(tenant_id,domain_id,call_id,stream_kind) DO UPDATE SET revision=excluded.revision,cursor=excluded.cursor,gap=excluded.gap",params![c.tenant,c.domain,call,incoming.max(head).to_string(),o.get("cursor").and_then(Value::as_str),gap]).map_err(sql)?;
            }
            db.execute(
                "INSERT INTO service_observations VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    c.tenant,
                    c.domain,
                    e,
                    g,
                    event,
                    id(o, "observationRef")?,
                    call,
                    digest,
                    canonical(&json!({"record":o,"sourceBody":source}))?
                ],
            )
            .map_err(sql)?;
            let state = if verified["terminal"] == true && o["assurance"] == "CONTRACT_VERIFIED" {
                "TERMINAL"
            } else if o["kind"] == "GAP" {
                "POSSIBLE"
            } else {
                "ACCEPTED"
            };
            db.execute("UPDATE service_invocations SET state=CASE WHEN state IN('DISPUTED','TERMINAL') THEN state ELSE ?4 END,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND call_id=?3",params![c.tenant,c.domain,call,state]).map_err(sql)?;
            crate::service_waits::refresh(db, c, call)?;
            Ok(
                json!({"observationRef":o["observationRef"],"mergeStatus":"ADOPTED","callRevision":(rev+1).to_string()}),
            )
        }
        "RecordServiceCapacity" => {
            let w = &p["witness"];
            let call = id(w, "callRef")?;
            let reservation = id(w, "resourceReservationRef")?;
            let (b,rev,g,state):(String,i64,String,String)=db.query_row("SELECT binding_id,revision,source_generation,state FROM service_invocations WHERE tenant_id=?1 AND domain_id=?2 AND call_id=?3",params![c.tenant,c.domain,call],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).map_err(sql)?;
            revision(cmd, "call", call, rev)?;
            let (allocation,rv,finality,maximum,dim):(String,i64,bool,i64,String)=db.query_row("SELECT r.allocation_id,r.revision,r.finality,r.maximum,a.dimension FROM reservations r JOIN allocations a USING(tenant_id,domain_id,allocation_id) JOIN binding_resource_links l USING(tenant_id,domain_id,reservation_id) WHERE r.tenant_id=?1 AND r.domain_id=?2 AND r.reservation_id=?3 AND l.binding_id=?4",params![c.tenant,c.domain,reservation,b],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).map_err(sql)?;
            revision(cmd, "reservation", reservation, rv)?;
            if dim != "SERVICE_CONCURRENCY"
                || g != text(w, "sourceGeneration")?
                || state != "TERMINAL"
                || w["noFurtherExecution"] != true
                || w["inflightDispatchCleared"] != true
            {
                return Err("EVIDENCE_REQUIRED".into());
            }
            let proof = c
                .source_observations
                .get(id(w, "witnessRef")?)
                .ok_or("EVIDENCE_REQUIRED")?;
            if proof["capacityWitness"] != *w || proof["authenticated"] != true {
                return Err("EVIDENCE_REQUIRED".into());
            }
            let mut terminal_proof = false;
            for evidence in w["sourceEvidenceRefs"]
                .as_array()
                .ok_or("INVALID_CONTRACT")?
            {
                let body:Option<Vec<u8>>=db.query_row("SELECT body FROM service_observations WHERE tenant_id=?1 AND domain_id=?2 AND observation_id=?3 AND call_id=?4",params![c.tenant,c.domain,id_value(evidence)?,call],|r|r.get(0)).optional().map_err(sql)?;
                if let Some(body) = body {
                    let value = decode(body)?;
                    let source = &value["sourceBody"];
                    terminal_proof |= value["record"]["assurance"] == "CONTRACT_VERIFIED"
                        && source["terminal"] == true
                        && source["noFurtherExecution"] == true
                        && source["inflightDispatchCleared"] == true;
                }
            }
            if !terminal_proof {
                return Err("EVIDENCE_REQUIRED".into());
            }
            if !finality {
                let (mut balance, _) = budget(db, c, &allocation)?;
                balance.apply_charge(0, maximum)?;
                save_budget(db, c, &allocation, &balance)?;
                db.execute("UPDATE reservations SET finality=1,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND reservation_id=?3",params![c.tenant,c.domain,reservation]).map_err(sql)?;
            }
            db.execute(
                "INSERT INTO service_capacity_witnesses VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![
                    c.tenant,
                    c.domain,
                    id(w, "witnessRef")?,
                    call,
                    reservation,
                    g,
                    canonical(w)?
                ],
            )
            .map_err(sql)?;
            db.execute("UPDATE run_bindings SET admission='RETIRED',desired_mode='STOP',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,b]).map_err(sql)?;
            Ok(json!({"witnessRef":w["witnessRef"],"capacityState":w["status"]}))
        }
        "RetireServiceEndpoint" => {
            let e = id(p, "endpointRef")?;
            let er = qty(p, "expectedRevision")?;
            let endpoint = endpoint(db, c, e, er, false)?;
            revision(cmd, "endpointHead", e, er)?;
            let retention = &p["retentionManifestRef"];
            let witness = c
                .artifact_witnesses
                .get(id(retention, "ref")?)
                .ok_or("RECOVERY_RETENTION_REQUIRED")?;
            let expected = json!({"endpointRef":p["endpointRef"],"endpointRevision":er.to_string(),"recoveryAdapterRef":endpoint["recoveryAdapterRef"],"retention":"NO_DELETE_IN_FIXED_SOURCE_CONTRACT"});
            let bytes = canonical(&expected)?;
            let mut content = b"agentos/1:ARTIFACT_CONTENT:1\0".to_vec();
            content.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            content.extend_from_slice(&bytes);
            if witness["available"] != true
                || witness["artifactRef"] != *retention
                || retention["digest"]["hex"] != hash_bytes(&content)
                || qty(retention, "sizeBytes")? != bytes.len() as i64
            {
                return Err("RECOVERY_RETENTION_REQUIRED".into());
            }
            let pending:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM service_invocations i WHERE i.tenant_id=?1 AND i.domain_id=?2 AND i.endpoint_id=?3 AND (i.state<>'TERMINAL' OR NOT EXISTS(SELECT 1 FROM service_capacity_witnesses cw WHERE cw.tenant_id=i.tenant_id AND cw.domain_id=i.domain_id AND cw.call_id=i.call_id) OR EXISTS(SELECT 1 FROM reservations r WHERE r.tenant_id=i.tenant_id AND r.domain_id=i.domain_id AND r.reservation_id=i.invoke_action_id||':SERVICE:TEST_CREDIT' AND r.finality=0)))",params![c.tenant,c.domain,e],|r|r.get(0)).map_err(sql)?;
            if p["mode"] == "FINAL" && pending {
                return Err("RECOVERY_RETENTION_REQUIRED".into());
            }
            let state = if p["mode"] == "DRAIN" {
                "DRAINING"
            } else {
                "RETIRED"
            };
            db.execute("UPDATE service_endpoint_heads SET state=?4 WHERE tenant_id=?1 AND domain_id=?2 AND endpoint_id=?3 AND revision=?5",params![c.tenant,c.domain,e,state,er]).map_err(sql)?;
            Ok(json!({"endpointState":state,"recoveryAdapterRef":endpoint["recoveryAdapterRef"]}))
        }
        _ => Err("UNSUPPORTED".into()),
    }
}
fn id_value(v: &Value) -> Result<&str> {
    text(v, "objectId")
}

pub(crate) fn activate(db: &Connection, c: &VerifiedContext, cmd: &Value) -> Result<Option<Value>> {
    let p = &cmd["payload"];
    let b = id(p, "bindingRef")?;
    let Some(profile) = crate::hetero::recheck(db, c, b)? else {
        return Ok(None);
    };
    if profile["executionMode"] != "CONNECTED_SERVICE" {
        return Ok(None);
    }
    let (_, bv, a, m, _, env, body) = crate::actions::binding(db, c, b)?;
    revision(cmd, "binding", b, bv)?;
    if a != "PREPARING"
        || m != "RUN"
        || env.is_none()
        || p["confirmationRef"] != r(c, &oid("confirmation", &[b]))
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let receipt:Vec<u8>=db.query_row("SELECT body FROM service_binding_confirmations WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,b],|r|r.get(0)).map_err(sql)?;
    let receipt = decode(receipt)?;
    if text(&receipt, "notAfter")? <= c.now.as_str() {
        return Err("QUALIFICATION_REQUIRED".into());
    }
    endpoint(
        db,
        c,
        id(&body, "serviceEndpointRef")?,
        qty(&body, "serviceEndpointRevision")?,
        true,
    )?;
    let dispatch = oid("activate", &[b]);
    crate::joint_capacity::admit_session(db, c)?;
    db.execute("UPDATE run_bindings SET admission='ACTIVE',activation_dispatch=?4,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,b,dispatch]).map_err(sql)?;
    crate::actions::enqueue(db, c, &dispatch, "SERVICE_CONNECTOR", &body)?;
    Ok(Some(
        json!({"envelopeRef":r(c,&oid("envelope",&[b])),"startDispatchId":dispatch}),
    ))
}
