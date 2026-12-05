//! Signed qualification for a direction and operation profile.
use super::Result;
use crate::{VerifiedContext as Context, protocol::{canonical, hash_bytes}, work::{id, r, sql, text}};
use ed25519_dalek::{Signature, VerifyingKey};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Deserialize, Serialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub(crate) struct Statement {
    kind: String,
    proof_ref: String,
    issuer_ref: String,
    key_id: String,
    pub(crate) purpose: String,
    valid_from: String,
    valid_until: String,
    installation_id: String,
    config_digest: String,
    tenant_id: String,
    authority_domain: String,
    subject: String,
    work_purpose: String,
    predecessor_profile: String,
    target_profile: String,
    predecessor_runtime_digest: String,
    target_runtime_digest: String,
    operation_contracts: Vec<String>,
    pub(crate) operation_evidence_digest: String,
    pub(crate) direction_evidence_digest: String,
    enabled_features: Vec<String>,
    #[serde(default)]
    pub(crate) mapping: Option<super::hosted_binding::Mapping>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    formal: Option<FormalBasis>,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FormalBasis {
    baseline_digest: String,
    v40_1_qualification_digest: String,
    execution_manifest_digest: String,
    assessment_digest: String,
    source_account: String,
    egress: String,
    provider_profile: String,
    predecessor_qualification: String,
    target_qualification: String,
    predecessor_head: i64,
    target_head: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FormalRegistration {
    active: bool,
    trust_scope: FormalBasis,
    evidence_producer: String,
    release_operator: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    statement: Statement,
    signature: String,
}

#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub(crate) struct Registration {
    issuer_ref: String,
    key_id: String,
    public_key_hex: String,
    config_digest: String,
    proof: Value,
    #[serde(default)]
    formal_registration: Option<FormalRegistration>,
}

impl Registration {
    pub(crate) fn formal_issuer(&self) -> Option<&str> {
        self.formal_registration.as_ref().map(|_| self.issuer_ref.as_str())
    }
}

pub(crate) fn is_binding_proof(purpose: &str) -> bool {
    matches!(purpose, "HOSTED_BINDING_DEV" | "FORMAL_DIRECTIONAL_COMBINATION")
}

pub(crate) fn require_formal_if_qualified_head(db: &Connection, c: &Context, statement: &Statement, profile: &Value) -> Result<()> {
    let formal: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM engine_qualification_heads h
        JOIN engine_qualification_records q USING(tenant_id,domain_id,qualification_id)
        WHERE h.tenant_id=?1 AND h.domain_id=?2 AND h.deployment_id=?3 AND h.scope_id=?4 AND h.withdrawn=0
          AND json_extract(CAST(q.body AS TEXT),'$.status')='QUALIFIED_SCOPE')",
        params![c.tenant,c.domain,id(profile,"deploymentRef")?,id(&profile["capabilityVector"]["identity"],"scopeRef")?],
        |row| row.get(0)).map_err(sql)?;
    if formal && statement.formal.is_none() { return Err("FORMAL_BASIS_REQUIRED".into()); }
    Ok(())
}

pub(crate) fn hex_digest(value: &str) -> bool {
    value.len()==64 && value.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
}

pub(crate) fn install(db: &Connection) -> Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS runtime_context_candidates (
        tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, candidate_id TEXT NOT NULL,
        manifest_id TEXT NOT NULL, artifact_id TEXT NOT NULL, body BLOB NOT NULL,
        PRIMARY KEY(tenant_id,domain_id,candidate_id),
        FOREIGN KEY(tenant_id,domain_id,manifest_id) REFERENCES runtime_contexts,
        FOREIGN KEY(tenant_id,domain_id,artifact_id) REFERENCES artifacts);
        CREATE TRIGGER IF NOT EXISTS runtime_context_candidates_no_update BEFORE UPDATE ON runtime_context_candidates
        BEGIN SELECT RAISE(ABORT,'immutable contribution'); END;
        CREATE TRIGGER IF NOT EXISTS runtime_context_candidates_no_delete BEFORE DELETE ON runtime_context_candidates
        BEGIN SELECT RAISE(ABORT,'immutable contribution'); END;
        CREATE TABLE IF NOT EXISTS adapter_formal_receipts (
          tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, proof_ref TEXT NOT NULL, digest TEXT NOT NULL,
          PRIMARY KEY(tenant_id,domain_id,proof_ref));").map_err(sql)
}

fn profile_digest(profile: &Value) -> Result<String> {
    Ok(hash_bytes(&canonical(profile)?))
}

pub(crate) fn authorize_projection(db:&Connection,c:&Context,installation:&str,binding:&str,
    dispatch:&str, registrations:&[Registration]) -> Result<(String, String, Value)> {
    super::current(db,c,"supervisor.start")?;
    let work=super::serving_binding(db,c,binding)?;
    crate::authority::write_work(db,c,&work,"supervisor.start")?;
    let launch:Option<Vec<u8>>=db.query_row(
        "SELECT body FROM runtime_launches WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3
          AND dispatch_id=?4 AND logical_client_id=?5 AND state='RUNNING'",
        params![c.tenant,c.domain,binding,dispatch,c.logical_client], |row|row.get(0),
    ).optional().map_err(sql)?;
    let value:Value=serde_json::from_slice(&launch.ok_or("ADAPTER_LAUNCH_NOT_RUNNING")?)
        .map_err(|_| "INVALID_LAUNCH_RECORD")?;
    super::hosted_binding::guard(db,c,installation,binding,registrations)?;
    let (key,digest)=launch_proof(db,c,binding)?.ok_or("ADAPTER_PROOF_REQUIRED")?;
    check(db,c,installation,binding,(&key,&digest),registrations,None)?;
    let manifest:Vec<u8>=db.query_row(
        "SELECT m.body FROM runtime_contexts m JOIN work_items w USING(tenant_id,domain_id,work_id,contract_revision)
         WHERE m.tenant_id=?1 AND m.domain_id=?2 AND m.manifest_id=?3 AND m.work_id=?4",
        params![c.tenant,c.domain,text(&value,"manifest")?,work],|row|row.get(0),
    ).map_err(sql)?;
    let manifest:Value=serde_json::from_slice(&manifest).map_err(|_| "INVALID_ADAPTER_PROJECTION")?;
    if text(&manifest,"expiry")? <= c.now.as_str() { return Err("EVIDENCE_REQUIRED".into()); }
    crate::context_s3::require_current(db,c,&work,&manifest)?;
    for entry in manifest["entries"].as_array().ok_or("INVALID_ADAPTER_PROJECTION")? {
        super::available(db,c,&work,&entry["artifactRef"],text(entry,"purpose")?)?;
    }
    Ok((work, text(&value,"manifest")?.to_owned(), manifest))
}

pub(crate) fn contribute_candidate(
    db: &Connection, c: &Context, installation: &str, binding: &str, dispatch: &str,
    request: &Value, entry: &Value, registrations: &[Registration],
) -> Result<Value> {
    let (work, manifest_id, manifest) = authorize_projection(db,c,installation,binding,dispatch,registrations)?;
    if request.as_object().map(|fields|fields.len()) != Some(4) {
        return Err("INVALID_CONTRACT".into());
    }
    if request["contextManifestRef"] != r(c,&manifest_id)
        || request["contextEpoch"] != manifest.get("contextEpoch").cloned().unwrap_or(json!("0"))
    {
        return Err("CONTEXT_STALE".into());
    }
    let artifact = id(request,"artifactRef")?;
    if request["artifactRef"] != r(c,artifact) {
        return Err("NOT_VISIBLE".into());
    }
    let witness=c.artifact_witnesses.get(artifact).ok_or("NOT_VISIBLE")?;
    let descriptor=&witness["artifactRef"];
    let (_,_,contract)=crate::work::work(db,c,&work)?;
    let purpose=text(&contract,"purpose")?;
    super::available(db,c,&work,descriptor,purpose)?;
    if descriptor["mediaType"] != "application/json" || descriptor["digest"]["kind"] != "ARTIFACT_CONTENT"
        || descriptor["digest"] != request["artifactDigest"] {
        return Err("INVALID_CONTRACT".into());
    }
    let bytes=canonical(entry)?;
    let mut material=b"agentos/1:ARTIFACT_CONTENT:1\0".to_vec();
    material.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    material.extend_from_slice(&bytes);
    if descriptor["digest"] != json!({"kind":"ARTIFACT_CONTENT","schemaVersion":"1",
        "algorithm":"SHA-256","hex":hash_bytes(&material)}) {
        return Err("INVALID_CONTRACT".into());
    }
    let entry_id=id(entry,"entryRef")?;
    let target=id(entry,"targetRef")?;
    let entries=manifest["entries"].as_array().ok_or("INVALID_ADAPTER_PROJECTION")?;
    let refs_visible=|key:&str| entry[key].as_array().is_some_and(|refs| {
        refs.len() <= 128 && refs.iter().all(|reference| {
            entries.iter().any(|item| item["artifactRef"]["ref"] == *reference)
        })
    });
    if entry.as_object().map(|fields|fields.len()) != Some(8) || entry["entryRef"] != r(c,entry_id)
        || entry["targetRef"] != r(c,target) || target != work || entry["status"] != "CANDIDATE"
        || text(entry,"kind")?.is_empty() || crate::protocol::quantity(text(entry,"targetRevision")?).is_err()
        || !refs_visible("sourceRefs") || !refs_visible("evidenceRefs")
    {
        return Err("INVALID_CONTRACT".into());
    }
    let until=text(entry,"validUntil")?;
    crate::requalification::instant(until)?;
    if until <= c.now.as_str() || until > text(&manifest,"expiry")? {
        return Err("CONTEXT_STALE".into());
    }
    let revision=crate::work::work(db,c,&work)?.1;
    if text(entry,"targetRevision")? != revision.to_string() {
        return Err("VERSION_CONFLICT".into());
    }
    let candidate=format!("context-candidate-{}",hash_bytes(&canonical(&json!([r(c,&work),r(c,&manifest_id),request["artifactRef"]]))?));
    let receipt=json!({"candidateRef":r(c,&candidate),"workRef":r(c,&work),"bindingRef":r(c,binding),
        "startDispatchRef":r(c,dispatch),"artifactRef":request["artifactRef"],"artifactDigest":request["artifactDigest"],
        "contextManifestRef":request["contextManifestRef"],"contextEpoch":request["contextEpoch"],"status":"CANDIDATE_ONLY"});
    let inserted=db.execute("INSERT INTO runtime_context_candidates VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT DO NOTHING",
        params![c.tenant,c.domain,candidate,manifest_id,artifact,canonical(&receipt)?]).map_err(sql)?;
    if inserted == 1 {
        super::audit(db,c,"CONTEXT_CANDIDATE_CONTRIBUTED",&candidate,&receipt)?;
        return Ok(receipt);
    }
    let original:Vec<u8>=db.query_row("SELECT body FROM runtime_context_candidates WHERE tenant_id=?1 AND domain_id=?2 AND candidate_id=?3",
        params![c.tenant,c.domain,candidate],|row|row.get(0)).map_err(sql)?;
    crate::protocol::parse_strict(&original)
}

pub(crate) fn signature(db: &Connection, c: &Context, installation: &str, profile_proof: (&str,&str),
                        registrations: &[Registration]) -> Result<Statement> {
    use crate::federation_messages::unhex;
    let mut signed = None;
    for registration in registrations {
        if registration.proof["statement"]["proofRef"] != profile_proof.0 { continue; }
        if signed.is_some() { return Err("ADAPTER_PROOF_AMBIGUOUS".into()); }
        if hash_bytes(&canonical(&registration.proof)?) != profile_proof.1 {
            return Err("ADAPTER_PROOF_CHANGED".into());
        }
        let proof: Signed = serde_json::from_value(registration.proof.clone()).map_err(|_| "INVALID_ADAPTER_PROOF")?;
        let statement = &proof.statement;
        crate::requalification::instant(&c.now)?;
        if registration.issuer_ref!=statement.issuer_ref || registration.key_id!=statement.key_id
            || registration.config_digest!=statement.config_digest
            || !hex_digest(&statement.config_digest)
            || !hex_digest(&statement.operation_evidence_digest)
            || !hex_digest(&statement.direction_evidence_digest)
            || !statement.enabled_features.is_empty()
            || statement.kind!="COMBINATION_QUALIFIED"
            || !(statement.purpose == "HOSTED_NATIVE_DEV" || is_binding_proof(&statement.purpose))
            || is_binding_proof(&statement.purpose) != statement.mapping.is_some()
            || statement.issuer_ref==statement.subject || statement.installation_id!=installation
            || statement.tenant_id!=c.tenant || statement.authority_domain!=c.domain
            || statement.subject!=c.principal
            || crate::requalification::instant(&statement.valid_from).is_err()
            || crate::requalification::instant(&statement.valid_until).is_err()
            || !(statement.valid_from <= c.now && c.now < statement.valid_until)
        {
            return Err("INVALID_ADAPTER_PROOF".into());
        }
        if statement.purpose == "FORMAL_DIRECTIONAL_COMBINATION" {
            let basis = statement.formal.as_ref().ok_or("FORMAL_BASIS_REQUIRED")?;
            let registered = registration.formal_registration.as_ref().ok_or("FORMAL_ISSUER_REQUIRED")?;
            if !registered.active || registered.trust_scope != *basis
                || statement.issuer_ref == registered.evidence_producer
                || statement.issuer_ref == registered.release_operator
                || !c.active_principals.contains(&statement.issuer_ref)
                || [&basis.baseline_digest, &basis.v40_1_qualification_digest, &basis.execution_manifest_digest,
                    &basis.assessment_digest].iter().any(|digest| !hex_digest(digest))
                || [&basis.source_account, &basis.egress, &basis.provider_profile,
                    &registered.evidence_producer, &registered.release_operator].iter().any(|value| value.is_empty())
            {
                return Err("FORMAL_ISSUER_SCOPE_MISMATCH".into());
            }
            let adopted: Option<String> = db.query_row("SELECT digest FROM adapter_formal_receipts WHERE tenant_id=?1 AND domain_id=?2 AND proof_ref=?3",
                params![c.tenant,c.domain,statement.proof_ref], |row| row.get(0)).optional().map_err(sql)?;
            if adopted.is_some_and(|digest| digest != profile_proof.1) {
                return Err("FORMAL_PROOF_REF_CONFLICT".into());
            }
        } else if statement.formal.is_some() || registration.formal_registration.is_some() {
            return Err("FORMAL_PROOF_SCOPE_MISMATCH".into());
        }
        let mut bytes = b"agentos-v40-combination/2\0".to_vec();
        bytes.extend_from_slice(&canonical(&registration.proof["statement"])?);
        VerifyingKey::from_bytes(&unhex::<32>(&registration.public_key_hex)?)
            .map_err(|_| "INVALID_ADAPTER_PROOF_SIGNATURE")?
            .verify_strict(&bytes,&Signature::from_bytes(&unhex::<64>(&proof.signature)?))
            .map_err(|_| "INVALID_ADAPTER_PROOF_SIGNATURE")?;
        signed=Some(proof.statement);
    }
    signed.ok_or_else(|| "ADAPTER_PROOF_REQUIRED".into())
}

pub(crate) fn check_formal_basis(db: &Connection, c: &Context, statement: &Statement, predecessor: &Value, target: &Value) -> Result<()> {
    let Some(basis) = &statement.formal else { return Ok(()); };
    let watermark: Option<String> = db.query_row("SELECT watermark_utc FROM clock_observed WHERE tenant_id=?1 AND domain_id=?2",
        params![c.tenant,c.domain], |row| row.get(0)).optional().map_err(sql)?;
    if watermark.is_some_and(|instant| c.now < instant) { return Err("TIME_UNTRUSTED".into()); }
    if predecessor["engineNamespace"] != "openjiuwen/python" || target["engineNamespace"] != "agentscope/python" {
        return Err("FORMAL_DIRECTION_SCOPE_MISMATCH".into());
    }
    for (profile, reference, revision) in [(predecessor, &basis.predecessor_qualification, basis.predecessor_head),
                                           (target, &basis.target_qualification, basis.target_head)] {
        let current: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM engine_qualification_heads h
            JOIN engine_qualification_records q USING(tenant_id,domain_id,qualification_id)
            WHERE h.tenant_id=?1 AND h.domain_id=?2 AND h.deployment_id=?3 AND h.scope_id=?4 AND h.qualification_id=?5
            AND h.revision=?6 AND h.withdrawn=0 AND q.profile_id=?7 AND q.valid_until>?8
            AND json_extract(CAST(q.body AS TEXT),'$.status')='QUALIFIED_SCOPE')",
            params![c.tenant,c.domain,id(profile,"deploymentRef")?,id(&profile["capabilityVector"]["identity"],"scopeRef")?,
                reference,revision,id(profile,"profileRef")?,c.now], |row| row.get(0)).map_err(sql)?;
        if !current { return Err("FORMAL_QUALIFICATION_STALE".into()); }
    }
    Ok(())
}

pub(crate) fn record_adoption(db: &Connection, c: &Context, proof: (&str, &str), registrations: &[Registration]) -> Result<()> {
    if !registrations.iter().any(|row| row.formal_registration.is_some() && row.proof["statement"]["proofRef"] == proof.0) {
        return Ok(());
    }
    db.execute("INSERT INTO adapter_formal_receipts VALUES(?1,?2,?3,?4) ON CONFLICT DO NOTHING",
        params![c.tenant,c.domain,proof.0,proof.1]).map_err(sql)?;
    let digest: String = db.query_row("SELECT digest FROM adapter_formal_receipts WHERE tenant_id=?1 AND domain_id=?2 AND proof_ref=?3",
        params![c.tenant,c.domain,proof.0], |row| row.get(0)).map_err(sql)?;
    if digest != proof.1 { return Err("FORMAL_PROOF_REF_CONFLICT".into()); }
    Ok(())
}

pub(crate) fn check(
    db: &Connection, c: &Context, installation: &str, binding: &str, profile_proof: (&str,&str),
    registrations: &[Registration], operation: Option<&str>,
) -> Result<()> {
    let statement = signature(db,c,installation,profile_proof,registrations)?;
    if let Some(selection) = super::hosted_binding::lookup(db,c,binding)? {
        if (selection.proof_ref.as_str(),selection.proof_digest.as_str()) != profile_proof ||
            operation.is_some_and(|o| selection.mapping.operation() != o)
        { return Err("CAPABILITY_MAPPING_SCOPE".into()); }
    } else if statement.mapping.is_some() {
        return Err("CAPABILITY_MAPPING_REQUIRED".into());
    }
    let (work,_,_,_,_,_,body)=crate::actions::binding(db,c,binding)?;
    let (_,_,contract)=crate::work::work(db,c,&work)?;
    let target=crate::hetero::recheck(db,c,binding)?.ok_or("ADAPTER_PROFILE_REQUIRED")?;
    let predecessor=if let Some(old)=body["continuation"]["oldBindingRef"]["objectId"].as_str() {
        let p:Vec<u8>=db.query_row(
            "SELECT p.body FROM engine_binding_profiles b JOIN engine_profiles p USING(tenant_id,domain_id,profile_id)
             WHERE b.tenant_id=?1 AND b.domain_id=?2 AND b.binding_id=?3",
            params![c.tenant,c.domain,old], |row|row.get(0)).optional().map_err(sql)?.ok_or("ADAPTER_PROFILE_REQUIRED")?;
        serde_json::from_slice(&p).map_err(|_| "INVALID_ADAPTER_PROFILE")?
    }else{target.clone()};
    check_profiles(&statement,text(&contract,"purpose")?,&predecessor,&target,operation)?;
    check_formal_basis(db,c,&statement,&predecessor,&target)
}

pub(crate) fn check_profiles(statement: &Statement, purpose: &str, predecessor: &Value,
                             target: &Value, operation: Option<&str>) -> Result<()> {
    if statement.work_purpose!=purpose
        || statement.target_profile!=id(target,"profileRef")?
        || statement.predecessor_profile!=id(predecessor,"profileRef")?
        || statement.target_runtime_digest!=profile_digest(target)?
        || statement.predecessor_runtime_digest!=profile_digest(predecessor)?
        || statement.operation_contracts.is_empty()
        || !statement.operation_contracts.windows(2).all(|v|v[0]<v[1])
        || statement.operation_contracts.iter().any(|name|
            !target["operationContractRefs"].as_array().is_some_and(|refs|
                refs.iter().any(|r|r["objectId"]==*name)))
        || operation.is_some_and(|name|!statement.operation_contracts.iter().any(|item|item==name))
    {
        return Err("ADAPTER_QUALIFICATION_SCOPE".into());
    }
    Ok(())
}

/// Expiry of the registered proof identified by a launch or selection, read
/// only after the same proof has been fully verified by `check`.
pub(crate) fn statement_until(registrations: &[Registration], key: &str, digest: &str) -> Result<Option<String>> {
    let mut found = None;
    for registration in registrations {
        if registration.proof["statement"]["proofRef"] != key { continue; }
        if found.is_some() { return Err("ADAPTER_PROOF_AMBIGUOUS".into()); }
        if hash_bytes(&canonical(&registration.proof)?) != digest { return Err("ADAPTER_PROOF_CHANGED".into()); }
        let until = text(&registration.proof["statement"], "validUntil")?.to_owned();
        crate::requalification::instant(&until)?;
        found = Some(until);
    }
    Ok(found)
}

pub(crate) fn launch_until(db:&Connection,c:&Context,binding:&str,registrations:&[Registration]) -> Result<Option<String>> {
    match launch_proof(db,c,binding)? {
        Some((key,digest)) => statement_until(registrations,&key,&digest),
        None => Ok(None),
    }
}

pub(crate) fn launch_proof(db: &Connection,c: &Context,binding: &str) -> Result<Option<(String,String)>> {
    let body:Option<Vec<u8>>=db.query_row("SELECT body FROM runtime_launches WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",
        params![c.tenant,c.domain,binding],|row|row.get(0)).optional().map_err(sql)?;
    body.map(|b| {
        let value:Value=serde_json::from_slice(&b).map_err(|_| "INVALID_LAUNCH_RECORD")?;
        let conf=&value["configuration"];
        if let Some(key)=conf["adapterProofRef"].as_str() {
            Ok(Some((key.to_owned(),text(conf,"adapterProofDigest")?.to_owned())))
        }else{Ok(None)}
    }).transpose().map(Option::flatten)
}

pub(crate) fn basis(installation: &str, profile: &Value) -> Result<Value> {
    Ok(json!({"installationId":installation,"runtimeDigest":profile_digest(profile)?}))
}

/// Verify development evidence at the current cold generation. This receipt
/// is not an input to launch, mode changes, or production admission.
pub(crate) fn verify_cold(
    db: &Connection, c: &Context, proof: &str, registration: &crate::requalification::ProofRegistration,
) -> Result<Value> {
    use crate::requalification::{basis, component_snapshot, instant, pinned, signed_statement};
    let current = basis(db, c)?;
    let statement = signed_statement(registration)?;
    let fields=["version","proofRef","purpose","scope","issuerRef","subjectRef","candidateConfigDigest",
        "notBefore","notAfter","basis","components","exits"];
    if !statement.as_object().is_some_and(|value|value.len()==fields.len() && fields.iter().all(|key|value.contains_key(*key)))
        || statement["version"] != "v40-adapter-recovery/1" || statement["proofRef"] != proof
        || statement["purpose"] != "HOSTED_ADAPTER_RECOVERY_DEV" || statement["scope"] != "DEV_REGISTERED"
        || statement["issuerRef"] != c.principal || text(&statement,"subjectRef")? == c.principal
        || !hex_digest(text(&statement,"candidateConfigDigest")?)
    { return Err("PROOF_SCOPE_MISMATCH".into()); }
    let not_before=text(&statement,"notBefore")?;
    let not_after=text(&statement,"notAfter")?;
    instant(not_before)?;
    instant(not_after)?;
    if !(not_before <= c.now.as_str() && c.now.as_str() < not_after) { return Err("PROOF_EXPIRED".into()); }
    if current["mode"] != "RECOVERY_ONLY" { return Err("RECOVERY_MODE_REQUIRED".into()); }
    if statement["basis"] != current { return Err("STALE_RECOVERY_BASIS".into()); }
    let components=statement["components"].as_object().ok_or("INVALID_PROOF")?;
    let exits=statement["exits"].as_object().ok_or("INVALID_PROOF")?;
    if components.keys().ne(registration.components.keys()) || exits.keys().ne(registration.exits.keys())
        || components.len()!=2 || exits.len()!=2 {
        return Err("INCOMPLETE_RECOVERY_COVERAGE".into());
    }
    let mut starts=std::collections::BTreeSet::new();
    let mut actors=std::collections::BTreeSet::new();
    for engine in ["openjiuwen/python","agentscope/python"] {
        let component=registration.components.get(engine).ok_or("INCOMPLETE_RECOVERY_COVERAGE")?;
        let file=registration.exits.get(engine).ok_or("INCOMPLETE_RECOVERY_COVERAGE")?;
        if component.kind!="SUPERVISOR" || components[engine]!=component_snapshot(component)? {
            return Err("COMPONENT_CHANGED".into());
        }
        if exits[engine]!=file.sha256 { return Err("PROOF_DIGEST_MISMATCH".into()); }
        let exit=pinned(&file.path,&file.sha256)?;
        let start=text(&exit,"startDispatchId")?;
        let binding=text(&exit,"bindingId")?;
        let receipt=&exit["receipt"];
        let pid=receipt["pid"].as_u64().filter(|pid|*pid>0).ok_or("INVALID_EXIT_RECEIPT")?;
        let creation=text(receipt,"creationTime")?;
        if exit["engine"]!=engine || !starts.insert(start.to_owned()) || !actors.insert((pid,creation.to_owned()))
            || receipt["activeProcesses"]!=0 || receipt["jobZeroActive"]!=true || receipt["cleanupComplete"]!=true
            || receipt["state"]!="EXITED" || receipt["exitCode"]!=86 {
            return Err("INVALID_EXIT_RECEIPT".into());
        }
        let pid=pid.to_string();
        let original:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM runtime_launches l
            JOIN runtime_run_heads r USING(tenant_id,domain_id,binding_id)
            JOIN engine_binding_profiles b USING(tenant_id,domain_id,binding_id)
            JOIN engine_profiles p USING(tenant_id,domain_id,profile_id)
            JOIN run_observations o USING(tenant_id,domain_id,binding_id)
            WHERE l.tenant_id=?1 AND l.domain_id=?2 AND l.dispatch_id=?3 AND l.binding_id=?4
            AND l.state='EXITED' AND r.observation='EXITED' AND r.slot_state='RELEASED'
            AND json_extract(CAST(p.body AS TEXT),'$.engineNamespace')=?5
            AND json_extract(CAST(o.body AS TEXT),'$.payload.observation')='EXITED'
            AND json_extract(CAST(o.body AS TEXT),'$.processIdentity.pid')=?6
            AND json_extract(CAST(o.body AS TEXT),'$.processIdentity.creationTime')=?7
            AND json_extract(CAST(o.body AS TEXT),'$.startDispatchId')=?3)",
            params![c.tenant,c.domain,start,binding,engine,pid,creation],|row|row.get(0)).map_err(sql)?;
        if !original { return Err("ORIGINAL_EXIT_NOT_VISIBLE".into()); }
    }
    Ok(json!({"proofRef":r(c,proof),"state":"VERIFIED","qualificationCeiling":"DEV_REGISTERED",
        "purpose":statement["purpose"],"scope":statement["scope"],"writerGeneration":current["writerGeneration"],
        "mode":current["mode"],"proofDigest":hash_bytes(&canonical(&statement)?)}))
}
