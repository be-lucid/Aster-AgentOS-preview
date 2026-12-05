//! Immutable hosted capability snapshots and their current qualification.
use super::{Result, adapter_qualification as proofs, current};
use crate::{VerifiedContext as Context, protocol::{canonical, parse_strict, quantity}, work::{id, r, sql, text}};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Mapping {
    capability: String,
    revision: String,
    operation_contract: String,
    endpoint: String,
    mapping_digest: String,
    proxy_digest: String,
    purpose: String,
    dependency_refs: Vec<String>,
    dependency_digest: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Selection {
    pub(crate) proof_ref: String,
    pub(crate) proof_digest: String,
    pub(crate) mapping: Mapping,
}

impl Mapping {
    pub(crate) fn operation(&self) -> &str { &self.operation_contract }
    pub(crate) fn key(&self) -> (&str, &str) { (&self.capability, &self.revision) }
    pub(crate) fn endpoint(&self) -> &str { &self.endpoint }
    pub(crate) fn digest(&self) -> &str { &self.mapping_digest }

    fn validate(&self) -> Result<()> {
        for value in [&self.capability, &self.endpoint, &self.purpose, &self.operation_contract] {
            if value.is_empty() || value.len() > 128 { return Err("INVALID_CAPABILITY_MAPPING".into()); }
        }
        quantity(&self.revision)?;
        if ![&self.mapping_digest, &self.proxy_digest, &self.dependency_digest].iter().all(|v| proofs::hex_digest(v))
            || self.dependency_refs.is_empty() || self.dependency_refs.len() > 16
            || !self.dependency_refs.windows(2).all(|row| row[0] < row[1])
        { return Err("INVALID_CAPABILITY_MAPPING".into()); }
        Ok(())
    }
}

pub(crate) fn install(db: &Connection) -> Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS hosted_work_bindings (
        tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, work_id TEXT NOT NULL,
        PRIMARY KEY(tenant_id,domain_id,work_id),
        FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items);
      CREATE TABLE IF NOT EXISTS hosted_binding_selections (
        tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, binding_id TEXT NOT NULL, body BLOB NOT NULL,
        PRIMARY KEY(tenant_id,domain_id,binding_id),
        FOREIGN KEY(tenant_id,domain_id,binding_id) REFERENCES run_bindings);
      CREATE TABLE IF NOT EXISTS hosted_continuation_selections (
        tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, continuation_id TEXT NOT NULL, body BLOB NOT NULL,
        PRIMARY KEY(tenant_id,domain_id,continuation_id),
        FOREIGN KEY(tenant_id,domain_id,continuation_id) REFERENCES continuation_records);
      CREATE TABLE IF NOT EXISTS hosted_selection_requests (
        tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, logical_client_id TEXT NOT NULL, request_id TEXT NOT NULL,
        body BLOB NOT NULL, PRIMARY KEY(tenant_id,domain_id,logical_client_id,request_id));
      CREATE TABLE IF NOT EXISTS hosted_inventory_restart_scopes (
        tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,binding_id TEXT NOT NULL,work_id TEXT NOT NULL,
        old_binding_id TEXT NOT NULL,proof_ref TEXT NOT NULL,round_id TEXT NOT NULL,epoch INTEGER NOT NULL,
        PRIMARY KEY(tenant_id,domain_id,binding_id),
        FOREIGN KEY(tenant_id,domain_id,binding_id) REFERENCES run_bindings);
      CREATE TRIGGER IF NOT EXISTS hosted_restart_scope_immutable BEFORE UPDATE ON hosted_inventory_restart_scopes
      BEGIN SELECT RAISE(ABORT,'immutable inventory restart scope'); END;
      CREATE TABLE IF NOT EXISTS hosted_inventory_bootstrap_rounds (
        tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,binding_id TEXT NOT NULL,round_id TEXT NOT NULL,epoch INTEGER NOT NULL,
        PRIMARY KEY(tenant_id,domain_id,binding_id),
        FOREIGN KEY(tenant_id,domain_id,binding_id) REFERENCES run_bindings);
      CREATE TRIGGER IF NOT EXISTS hosted_bootstrap_round_immutable BEFORE UPDATE ON hosted_inventory_bootstrap_rounds
      BEGIN SELECT RAISE(ABORT,'immutable bootstrap round'); END;
      CREATE TRIGGER IF NOT EXISTS hosted_binding_selection_immutable BEFORE UPDATE ON hosted_binding_selections
      BEGIN SELECT RAISE(ABORT,'immutable hosted binding selection'); END;")
        .map_err(sql)
}

pub(crate) fn enabled(db: &Connection, c: &Context, work: &str) -> Result<bool> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM hosted_work_bindings WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3)",
        params![c.tenant,c.domain,work], |row| row.get(0)).map_err(sql)
}

pub(crate) fn enroll(db: &Connection, c: &Context, work: &str) -> Result<Value> {
    current(db, c, "capability.bind")?;
    crate::authority::write_work(db, c, work, "capability.bind")?;
    if enabled(db,c,work)? { return Ok(json!(true)); }
    if crate::work::work(db,c,work)?.0 != "ACCEPTED" || !crate::authority::allowed(db,c)? {
        return Err("DOMAIN_EXECUTION_DENIED".into());
    }
    let has_bindings: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3)",
        params![c.tenant,c.domain,work], |row| row.get(0)).map_err(sql)?;
    if has_bindings { return Err("EXISTING_BINDING_REQUIRES_CONTINUATION".into()); }
    if crate::risk_s1::adapter_basis(db,c,work)?.is_some_and(|basis|basis["rounds"].as_object().is_some_and(|rounds|!rounds.is_empty())) {
        return Err("RECONCILIATION_REQUIRED".into());
    }
    db.execute("INSERT INTO hosted_work_bindings VALUES(?1,?2,?3)",params![c.tenant,c.domain,work]).map_err(sql)?;
    Ok(json!(true))
}

pub(crate) fn lookup(db: &Connection, c: &Context, binding: &str) -> Result<Option<Selection>> {
    lookup_row(db, c, binding, "SELECT body FROM hosted_binding_selections WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3")
}

fn lookup_row(db: &Connection, c: &Context, key: &str, query: &str) -> Result<Option<Selection>> {
    let bytes: Option<Vec<u8>> = db.query_row(query,params![c.tenant,c.domain,key], |row| row.get(0)).optional().map_err(sql)?;
    bytes.map(|body| serde_json::from_slice(&body).map_err(|e| format!("STORAGE_ERROR:{e}"))).transpose()
}

/// Expiry of the hosted selection proof, read only after `guard` verified it.
pub(crate) fn selection_until(db: &Connection, c: &Context, binding: &str,
                              registrations: &[proofs::Registration]) -> Result<Option<String>> {
    match lookup(db,c,binding)? {
        Some(selection) => proofs::statement_until(registrations,&selection.proof_ref,&selection.proof_digest),
        None => Ok(None),
    }
}

pub(crate) fn public_mapping(db: &Connection, c: &Context, binding: &str) -> Result<Option<Value>> {
    lookup(db,c,binding)?.map(|s| serde_json::to_value(s.mapping).map_err(|e| e.to_string())).transpose()
}

fn profile(db: &Connection, c: &Context, deployment: &str, scope: Option<&str>) -> Result<Value> {
    let bytes: Vec<u8> = db.query_row("SELECT p.body FROM engine_profiles p JOIN engine_qualification_heads h
         ON h.tenant_id=p.tenant_id AND h.domain_id=p.domain_id AND h.deployment_id=p.deployment_id
         JOIN engine_qualification_records q ON q.tenant_id=h.tenant_id AND q.domain_id=h.domain_id AND q.qualification_id=h.qualification_id
         WHERE p.tenant_id=?1 AND p.domain_id=?2 AND p.deployment_id=?3 AND h.withdrawn=0
           AND h.scope_id=json_extract(CAST(p.body AS TEXT),'$.capabilityVector.identity.scopeRef.objectId')
           AND json_extract(CAST(q.body AS TEXT),'$.profileRef.objectId')=p.profile_id
           AND (?4 IS NULL OR h.scope_id=?4) AND json_extract(CAST(q.body AS TEXT),'$.validUntil')>?5",
        params![c.tenant,c.domain,deployment,scope,c.now], |row| row.get(0)).optional().map_err(sql)?.ok_or("QUALIFICATION_REQUIRED")?;
    parse_strict(&bytes)
}

pub(crate) fn discover(db: &Connection, c: &Context, work: &str, operation: &str) -> Result<Value> {
    current(db,c,"capability.bind")?;
    crate::authority::write_work(db,c,work,"capability.bind")?;
    let contract = crate::work::work(db,c,work)?.2;
    if !contract["toolScope"]["allowedRefs"].as_array().is_some_and(|v| v.contains(&r(c,operation)))
        || !contract["toolScope"]["purposes"].as_array().is_some_and(|v| v.contains(&contract["purpose"]))
    {
        return Err("CAPABILITY_MAPPING_SCOPE".into());
    }
    let mut statement = db.prepare("SELECT p.body,p.deployment_revision,h.revision,h.withdrawn,q.body
        FROM engine_profiles p LEFT JOIN engine_qualification_heads h
        ON h.tenant_id=p.tenant_id AND h.domain_id=p.domain_id AND h.deployment_id=p.deployment_id
        AND h.scope_id=json_extract(CAST(p.body AS TEXT),'$.capabilityVector.identity.scopeRef.objectId')
        LEFT JOIN engine_qualification_records q ON q.tenant_id=h.tenant_id AND q.domain_id=h.domain_id AND q.qualification_id=h.qualification_id
        WHERE p.tenant_id=?1 AND p.domain_id=?2 AND p.mode='HOSTED_ENGINE'
        AND EXISTS(SELECT 1 FROM json_each(CAST(p.body AS TEXT),'$.operationContractRefs') entry
                   WHERE json_extract(entry.value,'$.objectId')=?3)
        ORDER BY p.profile_id LIMIT 64").map_err(sql)?;
    let mut rows = statement.query(params![c.tenant,c.domain,operation]).map_err(sql)?;
    let mut result = Vec::new();
    while let Some(row) = rows.next().map_err(sql)? {
        let p = parse_strict(&row.get::<_,Vec<u8>>(0).map_err(sql)?)?;
        let head:Option<i64> = row.get(2).map_err(sql)?;
        let withdrawn:Option<bool> = row.get(3).map_err(sql)?;
        let q = row.get::<_,Option<Vec<u8>>>(4).map_err(sql)?.map(|b|parse_strict(&b)).transpose()?;
        let q = q.filter(|q| q["profileRef"] == p["profileRef"]);
        let qualification = q.as_ref().map(|q| json!({
            "ref":q["qualificationRef"], "headRevision":head.map(|n|n.to_string()),
            "validUntil":q["validUntil"], "withdrawn":withdrawn == Some(true),"evidenceRefs":q["caseResultRefs"]
        }));
        result.push(json!({"status":"CANDIDATE","profileRef":p["profileRef"],"deploymentRef":p["deploymentRef"],
            "deploymentRevision":row.get::<_,i64>(1).map_err(sql)?.to_string(),
            "scopeRef":p["capabilityVector"]["identity"]["scopeRef"],"operationContractRef":r(c,operation),
            "qualification":qualification}));
    }
    Ok(json!(result))
}

pub(crate) fn verify_discovery(db: &Connection, c: &Context, installation: &str, args: &Value,
    registrations: &[proofs::Registration]) -> Result<Value> {
    current(db,c,"capability.bind")?;
    let work = text(args,"work")?;
    crate::authority::write_work(db,c,work,"capability.bind")?;
    let deployment = text(args,"deployment")?;
    let scope = text(args,"scope")?;
    let target = profile(db,c,deployment,Some(scope))?;
    let revision:i64 = db.query_row("SELECT deployment_revision FROM engine_profiles WHERE tenant_id=?1
        AND domain_id=?2 AND profile_id=?3",params![c.tenant,c.domain,id(&target,"profileRef")?],
        |row|row.get(0)).map_err(sql)?;
    if target["profileRef"] != r(c,text(args,"profile")?) || quantity(text(args,"deploymentRevision")?)? != revision {
        return Err("VERSION_CONFLICT".into());
    }
    let qualification = &args["qualification"];
    let (qid,head):(String,i64) = db.query_row("SELECT qualification_id,revision FROM engine_qualification_heads
        WHERE tenant_id=?1 AND domain_id=?2 AND deployment_id=?3 AND scope_id=?4 AND withdrawn=0",
        params![c.tenant,c.domain,deployment,scope],|row|Ok((row.get(0)?,row.get(1)?))).map_err(sql)?;
    if qualification["ref"] != r(c,&qid) || quantity(text(qualification,"headRevision")?)? != head {
        return Err("VERSION_CONFLICT".into());
    }
    let old = args["oldBinding"].as_str();
    if let Some(binding)=old {
        if crate::actions::binding(db,c,binding)?.0 != work { return Err("DENIED".into()); }
    }
    let selection:Selection=serde_json::from_value(args["selection"].clone()).map_err(|_|"INVALID_CAPABILITY_MAPPING")?;
    if selection.mapping.operation()!=text(args,"operation")? { return Err("CAPABILITY_MAPPING_SCOPE".into()); }
    verify(db,c,installation,work,old,&target,&selection,registrations)?;
    Ok(json!({"status":"VERIFIED_FOR_SUBMISSION","profileRef":target["profileRef"],"deploymentRevision":revision.to_string()}))
}

fn verify(db: &Connection, c: &Context, installation: &str, work: &str, old: Option<&str>,
          target: &Value, selection: &Selection, registrations: &[proofs::Registration]) -> Result<()> {
    selection.mapping.validate()?;
    let predecessor = match old {
        Some(binding) => {
            let bytes: Vec<u8> = db.query_row("SELECT p.body FROM engine_binding_profiles b JOIN engine_profiles p USING(tenant_id,domain_id,profile_id)
                 WHERE b.tenant_id=?1 AND b.domain_id=?2 AND b.binding_id=?3", params![c.tenant,c.domain,binding], |row| row.get(0)).map_err(sql)?;
            if let Some(previous) = lookup(db,c,binding)? {
                let (old_cap, old_revision) = previous.mapping.key();
                let (new_cap, new_revision) = selection.mapping.key();
                let risk_model_transition = previous.mapping.operation()=="native.read.1"
                    && selection.mapping.operation()=="native.model.1"
                    && crate::risk_s1::is_adapter_work(db,c,work)?;
                let risk_inventory_restart = previous.mapping.operation()=="native.model.1"
                    && selection.mapping.operation()=="native.read.1"
                    && (crate::risk_s1::inventory_restart_basis(db,c,work,binding)?.is_some()
                        || committed_inventory_restart(db,c,work,binding,&selection.proof_ref)?);
                let skill_rollback_transition = previous.mapping.operation()=="native.model.1"
                    && selection.mapping.operation()=="native.read.1"
                    && crate::skill_trial::rollback_mapping_allowed(db,c,work,binding,&selection.mapping)?;
                if (old_cap != new_cap && !risk_model_transition && !risk_inventory_restart && !skill_rollback_transition)
                    || quantity(new_revision)? < quantity(old_revision)?
                    || (new_revision == old_revision && previous.mapping != selection.mapping)
                    || previous.mapping.proxy_digest != selection.mapping.proxy_digest
                { return Err("CAPABILITY_MAPPING_SCOPE".into()); }
            }
            parse_strict(&bytes)?
        }
        None => target.clone(),
    };
    let contract = crate::work::work(db,c,work)?.2;
    let operation = selection.mapping.operation();
    let purpose = text(&contract,"purpose")?;
    if selection.mapping.purpose != purpose
        || !contract["toolScope"]["allowedRefs"].as_array().is_some_and(|refs| refs.contains(&r(c,operation)))
        || !contract["toolScope"]["purposes"].as_array().is_some_and(|refs| refs.contains(&json!(purpose)))
    { return Err("CAPABILITY_MAPPING_SCOPE".into()); }
    if target["executionMode"] != "HOSTED_ENGINE" || predecessor["executionMode"] != "HOSTED_ENGINE" {
        return Err("CAPABILITY_MAPPING_SCOPE".into());
    }
    let statement = proofs::signature(db,c,installation,(&selection.proof_ref,&selection.proof_digest),registrations)?;
    proofs::check_profiles(&statement, purpose, &predecessor, target, Some(operation))?;
    proofs::require_formal_if_qualified_head(db,c,&statement,target)?;
    proofs::check_formal_basis(db,c,&statement,&predecessor,target)?;
    if statement.mapping.as_ref() != Some(&selection.mapping) || !proofs::is_binding_proof(&statement.purpose) {
        return Err("CAPABILITY_MAPPING_UNQUALIFIED".into());
    }
    let mapping = serde_json::to_value(&selection.mapping).map_err(|e|e.to_string())?;
    if statement.operation_evidence_digest != crate::protocol::hash_bytes(&canonical(&mapping)?)
        || statement.direction_evidence_digest != crate::protocol::hash_bytes(&canonical(&json!([predecessor["profileRef"],target["profileRef"],mapping]))?) {
        return Err("CAPABILITY_MAPPING_UNQUALIFIED".into());
    }
    Ok(())
}

pub(crate) fn guard(db: &Connection, c: &Context, installation: &str, binding: &str,
                    registrations: &[proofs::Registration]) -> Result<()> {
    let (work,_,_,_,_,_,body) = crate::actions::binding(db,c,binding)?;
    let Some(selection) = lookup(db,c,binding)? else {
        return if enabled(db,c,&work)? { Err("CAPABILITY_MAPPING_REQUIRED".into()) } else { Ok(()) };
    };
    let target = crate::hetero::recheck(db,c,binding)?.ok_or("ADAPTER_PROFILE_REQUIRED")?;
    verify(db,c,installation,&work,body["continuation"]["oldBindingRef"]["objectId"].as_str(),&target,&selection,registrations)
}

fn committed_inventory_restart(db: &Connection,c: &Context,work: &str,old: &str,proof: &str) -> Result<bool> {
    let scope:Option<(String,String,i64)>=db.query_row("SELECT binding_id,round_id,epoch FROM hosted_inventory_restart_scopes
        WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND old_binding_id=?4 AND proof_ref=?5",
        params![c.tenant,c.domain,work,old,proof],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))).optional().map_err(sql)?;
    match scope {
        Some((binding,round,epoch)) if round.is_empty()=>{
            let pinned:Option<(String,i64)>=db.query_row("SELECT round_id,epoch FROM hosted_inventory_bootstrap_rounds
                WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,binding],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?;
            match pinned {
                Some((r,e))=>crate::risk_s1::inventory_restart_active(db,c,work,&r,e),
                None=>Ok(crate::risk_s1::inventory_restart_basis(db,c,work,old)?.is_some_and(|b|b["round"]=="")),
            }
        },
        Some((_,round,epoch))=>crate::risk_s1::inventory_restart_active(db,c,work,&round,epoch),None=>Ok(false)
    }
}

pub(crate) fn bind_bootstrap_round(db:&Connection,c:&Context,work:&str,round:&str,epoch:i64)->Result<()> {
    db.execute("INSERT OR IGNORE INTO hosted_inventory_bootstrap_rounds
        SELECT s.tenant_id,s.domain_id,s.binding_id,?4,?5 FROM hosted_inventory_restart_scopes s
        JOIN run_bindings b USING(tenant_id,domain_id,binding_id)
        WHERE s.tenant_id=?1 AND s.domain_id=?2 AND s.work_id=?3 AND s.round_id=''
        AND b.admission='ACTIVE' AND b.desired_mode='RUN'",params![c.tenant,c.domain,work,round,epoch]).map_err(sql)?;
    Ok(())
}

pub(crate) fn guard_request(db: &Connection,c: &Context,binding: &str,kind: &str,request: &Value) -> Result<()> {
    let Some(selection)=lookup(db,c,binding)? else { return Ok(()); };
    if kind=="MODEL" && selection.mapping.operation()=="native.model.1"
        && request["modelRef"]==r(c,selection.mapping.endpoint())
        && selection.mapping.digest()==crate::protocol::hash_bytes(&canonical(&request["modelRef"])?) {
        return Ok(());
    }
    if kind!="READ" || selection.mapping.operation()!="native.read.1"
        || request["documentId"]!=selection.mapping.endpoint()
        || request["artifacts"].as_array().is_none_or(|list| list.len()!=1
            || list[0]["ref"]!=r(c,selection.mapping.endpoint())
            || list[0]["digest"]["hex"]!=selection.mapping.digest())
    { return Err("CAPABILITY_MAPPING_SCOPE".into()); }
    Ok(())
}

// Run inside the original command savepoint. Only a committed BindRun or
// H09 publishes a binding selection, and H09 uses the selection fixed at H08.
pub(crate) fn before_command(db: &Connection, c: &Context, installation: &str, cmd: &Value,
    supplied: Option<&Selection>, registrations: &[proofs::Registration]) -> Result<Option<Selection>> {
    let p = &cmd["payload"];
    let selection = match text(cmd,"payloadType")? {
        "BindRun" => {
            let work = id(p,"workRef")?;
            if !enabled(db,c,work)? { return reject_unexpected(supplied); }
            let exists: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM run_bindings b
                WHERE b.tenant_id=?1 AND b.domain_id=?2 AND b.work_id=?3)",params![c.tenant,c.domain,work],|row|row.get(0)).map_err(sql)?;
            if exists { return Err("H08_H09_REQUIRED".into()); }
            let target = profile(db,c,id(p,"deploymentRef")?,None)?;
            let selected = supplied.ok_or("CAPABILITY_MAPPING_REQUIRED")?;
            verify(db,c,installation,work,None,&target,selected,registrations)?;
            selected.clone()
        }
        "PrepareContinuation" => {
            let m = &p["manifest"];
            let work = id(m,"workRef")?;
            if !enabled(db,c,work)? { return reject_unexpected(supplied); }
            if cmd["extensionId"] != "v40-reference-1" { return Err("REFERENCE_QUALIFICATION_REQUIRED".into()); }
            let old = id(m,"oldBindingRef")?;
            let selected = supplied.ok_or("CAPABILITY_MAPPING_REQUIRED")?;
            let target = profile(db,c,id(m,"targetDeploymentRef")?,Some(id(m,"targetScope")?))?;
            verify(db,c,installation,work,Some(old),&target,selected,registrations)?;
            selected.clone()
        }
        "CommitContinuation" => {
            let name = id(p,"continuationRef")?;
            let selected = lookup_row(db,c,name,"SELECT body FROM hosted_continuation_selections WHERE tenant_id=?1 AND domain_id=?2 AND continuation_id=?3")?;
            let Some(selected) = selected else { return reject_unexpected(supplied); };
            if cmd["extensionId"] != "v40-reference-1" || supplied.is_some_and(|other| other!=&selected) {
                return Err("CAPABILITY_MAPPING_SCOPE".into());
            }
            let bytes: Vec<u8> = db.query_row("SELECT body FROM continuation_records WHERE tenant_id=?1 AND domain_id=?2 AND continuation_id=?3",params![c.tenant,c.domain,name],|row|row.get(0)).map_err(sql)?;
            let m = parse_strict(&bytes)?;
            let target = profile(db,c,id(&m,"targetDeploymentRef")?,Some(id(&m,"targetScope")?))?;
            verify(db,c,installation,id(&m,"workRef")?,Some(id(&m,"oldBindingRef")?),&target,&selected,registrations)?;
            selected
        }
        "ConfirmEnvironment" | "ActivateBinding" => {
            reject_unexpected(supplied)?;
            let binding=id(p,"bindingRef")?;
            if lookup(db,c,binding)?.is_some() {
                guard(db,c,installation,binding,registrations)?;
            }
            return Ok(None);
        }
        "ContinueAsNewRun" => {
            if enabled(db,c,id(p,"workRef")?)? { return Err("H08_H09_REQUIRED".into()); }
            return reject_unexpected(supplied);
        }
        _ => return reject_unexpected(supplied),
    };
    Ok(Some(selection))
}

fn reject_unexpected(supplied: Option<&Selection>) -> Result<Option<Selection>> {
    if supplied.is_some() { Err("CAPABILITY_MAPPING_SCOPE".into()) } else { Ok(None) }
}

pub(crate) fn after_command(db: &Connection, c: &Context, cmd: &Value, output: &Value, selection: Option<Selection>,
                            registrations: &[proofs::Registration]) -> Result<Value> {
    if let Some(selection) = selection {
        if cmd["payloadType"]=="CommitContinuation" && selection.mapping.operation()=="native.read.1" {
            let name=id(&cmd["payload"],"continuationRef")?;
            let body:Vec<u8>=db.query_row("SELECT body FROM continuation_records WHERE tenant_id=?1 AND domain_id=?2 AND continuation_id=?3",
                params![c.tenant,c.domain,name],|row|row.get(0)).map_err(sql)?;
            let manifest=parse_strict(&body)?;let old=id(&manifest,"oldBindingRef")?;let work=id(&manifest,"workRef")?;
            if lookup(db,c,old)?.is_some_and(|previous|previous.mapping.operation()=="native.model.1") {
                if let Some(basis)=crate::risk_s1::inventory_restart_basis(db,c,work,old)? {
                    db.execute("INSERT INTO hosted_inventory_restart_scopes VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                        params![c.tenant,c.domain,id(output,"newBindingRef")?,work,old,selection.proof_ref,
                                text(&basis,"round")?,quantity(text(&basis,"epoch")?)?]).map_err(sql)?;
                } else if !crate::skill_trial::rollback_mapping_allowed(db,c,work,old,&selection.mapping)? {
                    return Err("CAPABILITY_MAPPING_SCOPE".into());
                }
            }
        }
        let (query, key) = match text(cmd,"payloadType")? {
            "PrepareContinuation" => ("INSERT INTO hosted_continuation_selections VALUES(?1,?2,?3,?4)",id(output,"continuationRef")?),
            "CommitContinuation" => ("INSERT INTO hosted_binding_selections VALUES(?1,?2,?3,?4)",id(output,"newBindingRef")?),
            "BindRun" => ("INSERT INTO hosted_binding_selections VALUES(?1,?2,?3,?4)",id(output,"bindingRef")?),
            _ => return Err("INVALID_CAPABILITY_MAPPING".into()),
        };
        proofs::record_adoption(db,c,(&selection.proof_ref,&selection.proof_digest),registrations)?;
        db.execute(query,params![c.tenant,c.domain,key,canonical(&serde_json::to_value(&selection).map_err(|e|e.to_string())?)?]).map_err(sql)?;
        if cmd["payloadType"] == "CommitContinuation" {
            crate::skill_trial::standing_wait::replacement::commit(db,c,key,&selection.mapping)?;
        }
    }
    Ok(output.clone())
}
