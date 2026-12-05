//! Local development Host authentication. The worker never owns this channel.
//! Tokens authorize server-selected identities; request data cannot select a principal.
use crate::{
    EnvironmentReceipt, Store, VerifiedContext, canonical, parse_strict, protocol::hash_bytes,
};
use crate::{standing_admission, standing_observation as standing};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
type Result<T> = std::result::Result<T, String>;
#[path="host/query_send_policy.rs"]
mod query_send_policy;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    pub tenant: String,
    pub domain: String,
    pub credentials: Vec<Credential>,
    #[serde(default)]
    psp_profile: Option<PspProfile>,
    #[serde(default)]
    psp_verifiers: BTreeMap<String,crate::psp_decision::Registration>,
    #[serde(default)]
    psp_head_publishers: BTreeMap<String,crate::storage::psp_store::HeadPublisher>,
    #[serde(default)]
    pub recovery_sources: BTreeMap<String, crate::recovery_proof::SourceRegistration>,
    #[serde(default)]
    pub qualification_proofs: BTreeMap<String, crate::requalification::ProofRegistration>,
    #[serde(default)]
    pub send_horizon_seconds: u64,
    #[serde(default,deserialize_with="query_send_policy::deserialize_horizon")]
    pub recovery_query_send_horizon_seconds: Option<u64>,
    #[serde(default)]
    reference_qualifications: Vec<crate::reference_bridge::Registration>,
    #[serde(default)]
    adapter_qualifications: Vec<crate::runtime_state::adapter_qualification::Registration>,
    #[serde(default)]
    reference_cut_consumer: Option<String>,
    #[serde(default)]
    first_send_owners: Vec<crate::first_send_policy::Registration>,
    #[serde(default)]
    prompt_evaluation_roles: crate::prompt_assets::EvaluationRoles,
    #[serde(default)]
    skill_trials: BTreeMap<String, Value>,
    #[serde(default)]
    deepseek_bill_digests: BTreeSet<String>,
    #[serde(default)]
    deepseek_hold_digests: BTreeSet<String>,
    #[serde(default)]
    standing_sources: Vec<standing::Registration>,
    #[serde(default)]
    standing_mandates: Vec<standing_admission::Registration>,
    #[serde(default)]
    standing_authority_issuers: BTreeMap<String,standing_admission::c_authority::Issuer>,
    #[serde(default)]
    standing_model_result_sources: BTreeMap<String, crate::runtime_state::standing_model_result::Registration>,
    #[serde(default = "default_sender_fence")]
    pub sender_fence: i64,
}
#[derive(Deserialize,PartialEq)]
enum PspProfile {
    #[serde(rename="LOCAL_DEV_BOUNDED")]
    LocalDevBounded,
}
fn default_sender_fence() -> i64 {
    1
}

#[cfg(test)]
mod egress_clock_tests {
    #[test]
    fn readonly_parent_verifier_never_creates_a_missing_authority() {
        let dir=tempfile::tempdir().unwrap();let db=dir.path().join("missing.db");
        let cfg=dir.path().join("config.json");std::fs::write(&cfg,b"{}").unwrap();
        assert!(super::verify_first_send_readonly(&db,&cfg,&serde_json::json!({})).is_err());
        assert!(!db.exists());
    }
    #[test]
    fn readonly_parent_verifier_does_not_take_writer_or_installation_locks_or_mutate_generation() {
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("b.db");
        let mut writer=crate::Store::open(&path).unwrap();writer.bootstrap("t","d").unwrap();
        let cfg=dir.path().join("config.json");std::fs::write(&cfg,br#"{"tenant":"t","domain":"d","credentials":[]}"#).unwrap();
        let before=writer.generation("t","d").unwrap();
        let error=super::verify_first_send_readonly(&path,&cfg,&serde_json::json!({"grant":{"attempt_id":"unissued"}})).unwrap_err();
        assert_eq!(error,"FIRST_SEND_ORIGINAL_ADMISSION_REQUIRED");
        assert_eq!(writer.generation("t","d").unwrap(),before);
    }
    #[test]
    fn send_horizon_rolls_over_utc_and_rejects_noncanonical_clock() {
        assert_eq!(
            super::send_deadline("2026-12-31T23:59:58.000Z", 10).unwrap(),
            "2027-01-01T00:00:08.000Z"
        );
        assert_eq!(
            super::send_deadline("2000-02-28T23:59:58.000Z", 10).unwrap(),
            "2000-02-29T00:00:08.000Z"
        );
        assert!(super::send_deadline("2026-02-31T00:00:00.000Z", 10).is_err());
        assert!(super::send_deadline("2026-10-29T00:00:00.000Z", 11).is_err());
        assert_eq!(
            super::send_deadline("2026-10-29T00:00:00.000Z", 0).unwrap(),
            "1970-01-01T00:00:00.000Z"
        );
    }
}
fn send_deadline(now: &str, horizon: u64) -> Result<String> {
    if horizon > 10 {
        return Err("INVALID_HOST_CONFIGURATION".into());
    }
    if horizon == 0 {
        return Ok("1970-01-01T00:00:00.000Z".into());
    }
    let seconds = crate::protocol::utc_seconds(now)?;
    if utc_from_seconds(seconds) != now {
        return Err("TIME_UNTRUSTED".into());
    }
    Ok(utc_from_seconds(
        seconds.checked_add(horizon).ok_or("TIME_UNTRUSTED")?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    token_hash: String,
    principal: String,
    logical_client: String,
    audience: String,
    not_after: String,
    permissions: BTreeSet<String>,
    #[serde(default)]
    work_authorizations: Vec<crate::authority::WorkAuthorization>,
    #[serde(default)]
    original_financial_authorizations: Vec<crate::OriginalFinancialAuthorization>,
    #[serde(default)]
    original_effect_authorizations: Vec<crate::OriginalEffectAuthorization>,
    methods: BTreeSet<String>,
    witnesses: BTreeSet<String>,
}
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().ok_or_else(|| "INVALID_HOST_REQUEST".into())
}
fn equal(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes().zip(b.bytes()).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}
pub fn utc_from_seconds(seconds: u64) -> String {
    let days = (seconds / 86400) as i64;
    let z = days + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.000Z",
        seconds % 86400 / 3600,
        seconds % 3600 / 60,
        seconds % 60
    )
}
/// Native authorization Instant, preserving the existing three-digit precision.
/// Duration policies that explicitly use seconds continue to use utc_from_seconds.
pub fn utc_from_millis(millis: u64) -> Result<String> {
    let mut instant=utc_from_seconds(millis/1000);
    if instant.len()!=24 {return Err("TIME_UNTRUSTED".into());}
    instant.replace_range(20..23,&format!("{:03}",millis%1000));
    Ok(instant)
}
pub fn utc_now() -> Result<String> {
    let elapsed=SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|"CLOCK_ERROR")?;
    utc_from_millis(elapsed.as_millis().try_into().map_err(|_|"CLOCK_ERROR")?)
}
fn context(
    b: &Store,
    cfg: &Configuration,
    credential: &Credential,
    now: String,
) -> Result<VerifiedContext> {
    context_with_generation(b.generation(&cfg.tenant,&cfg.domain)?,cfg,credential,now)
}
fn context_with_generation(generation:i64,cfg:&Configuration,credential:&Credential,now:String)->Result<VerifiedContext>{
    query_send_policy::validate(cfg)?;
    if cfg.sender_fence < 1 {
        return Err("INVALID_HOST_CONFIGURATION".into());
    }
    Ok(VerifiedContext {
        tenant: cfg.tenant.clone(),
        domain: cfg.domain.clone(),
        principal: credential.principal.clone(),
        logical_client: credential.logical_client.clone(),
        writer_generation: generation,
        can_read_results: true,
        now: now.clone(),
        permissions: credential.permissions.clone(),
        work_authorizations: credential.work_authorizations.clone(),
        original_financial_authorizations: credential.original_financial_authorizations.clone(),
        original_effect_authorizations: credential.original_effect_authorizations.clone(),
        original_effect_envelopes: BTreeMap::new(),
        original_bill_envelopes: BTreeMap::new(),original_correction_envelopes:Default::default(),
        verified_evidence: BTreeSet::new(),
        active_principals: cfg
            .credentials
            .iter()
            .filter(|x| x.not_after > now && x.audience == "agentos-local-host/1")
            .map(|x| x.principal.clone())
            .collect(),
        accepted_transfers: BTreeMap::new(),
        approved_payloads: BTreeMap::new(),
        environment_receipts: BTreeMap::new(),
        mapped_requests: BTreeMap::new(),
        source_observations: BTreeMap::new(),
        meter_observations: BTreeMap::new(),
        authority_decisions: BTreeMap::new(),
        artifact_witnesses: BTreeMap::new(),
        run_observations: BTreeMap::new(),
        recovery_proofs: BTreeMap::new(),
        sender_fence: cfg.sender_fence,
        send_not_after: send_deadline(&utc_from_seconds(crate::protocol::utc_seconds(&now)?), cfg.send_horizon_seconds)?
            .min(credential.not_after.clone()),
    })
}
fn filter_formal_issuers(cfg:&Configuration,c:&mut VerifiedContext){
    let formal=cfg.reference_qualifications.iter().filter_map(|r|r.formal_disposition.as_ref().map(|f|f.issuer.as_str()));
    for issuer in cfg.adapter_qualifications.iter().filter_map(|r|r.formal_issuer()).chain(formal){
        if !cfg.credentials.iter().any(|v|v.principal==issuer && v.audience=="agentos-local-host/1" && v.not_after>c.now && v.permissions.contains("qualification.issue.formal")){c.active_principals.remove(issuer);}
    }
}
/// Private parent entrypoint in THIS Host executable. Reuses the exact Core
/// policy and executable digest without claiming a second authority writer.
/// No caller-selected principal, permission, witness or clock is accepted.
pub fn verify_first_send_readonly(database:&Path,configuration:&Path,envelope:&Value)->Result<()> {
    use rusqlite::{Connection,OpenFlags,OptionalExtension,params};
    let db=Connection::open_with_flags(database,OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|_|"FIRST_SEND_AUTHORITY_UNAVAILABLE")?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA busy_timeout=0; BEGIN").map_err(|e|e.to_string())?;
    let cfg:Configuration=serde_json::from_value(parse_strict(&std::fs::read(configuration).map_err(|_|"HOST_CONFIGURATION_UNAVAILABLE")?)?).map_err(|_|"INVALID_HOST_CONFIGURATION")?;
    let attempt=text(&envelope["grant"],"attempt_id")?;
    let (principal,client)=crate::first_send_policy::admission_owner(&db,&cfg.tenant,&cfg.domain,attempt)?;
    // BEGIN is deferred: the owner query establishes this read snapshot.
    // Sample afterward so a writer between sampling and that first read cannot
    // make a later snapshot watermark look like a backwards host clock.
    let now=utc_now()?;
    let mut eligible=cfg.credentials.iter().filter(|v|v.principal==principal && v.logical_client==client && v.audience=="agentos-local-host/1" && v.not_after>now && v.methods.contains("submit") && v.permissions.contains("first-send.authorize") && v.permissions.contains("attempt.admit"));
    let credential=eligible.next().ok_or("FIRST_SEND_CURRENT_AUTHORITY_REQUIRED")?;
    if eligible.next().is_some(){return Err("FIRST_SEND_CURRENT_AUTHORITY_REQUIRED".into());}
    let generation=db.query_row("SELECT writer_generation FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",params![cfg.tenant,cfg.domain],|r|r.get(0)).map_err(|e|e.to_string())?;
    let installation:String=db.query_row("SELECT installation_id FROM authority_installation WHERE installation_key=1",[],|r|r.get(0)).map_err(|e|e.to_string())?;
    let mut c=context_with_generation(generation,&cfg,credential,now)?;filter_formal_issuers(&cfg,&mut c);
    crate::first_send_policy::recheck(&db,&c,&installation,envelope,&cfg.first_send_owners,&cfg.reference_qualifications,&cfg.adapter_qualifications)?;
    db.execute_batch("ROLLBACK").map_err(|e|e.to_string())?;Ok(())
}
/// Prepare the local build identity before accepting requests. If the image
/// cannot be read, qualification continues to fail closed through the cache.
pub fn prepare_reference_build_identity() {
    let _ = crate::reference_bridge::executable_digest();
}

pub fn handle(b: &mut Store, path: &Path, request: &Value) -> Result<Value> {
    let now = utc_now()?;
    handle_at(b, path, request, now)
}
pub fn handle_at(b: &mut Store, path: &Path, request: &Value, now: String) -> Result<Value> {
    let keys = request.as_object().ok_or("INVALID_HOST_REQUEST")?;
    if keys
        .keys()
        .any(|k| !["token", "method", "args", "witnesses"].contains(&k.as_str()))
    {
        return Err("INVALID_HOST_REQUEST".into());
    }
    // Reload on every call so revocation and token rotation apply before the next action.
    let protected_method=matches!(request["method"].as_str(),Some("psp-prepare"|"psp-readset"|"psp-submit"|"psp-original"|"psp-publish-head"|"psp-migrate"|"psp-action-basis"|"psp-close-expired-original"|"psp-migrate-resume"|"psp-read-current"|"psp-query-basis"|"psp-query-submit"|"psp-meter-basis"|"psp-meter-submit"));
    let configuration_read=if protected_method {Some(crate::psp_host_config::ConfigurationRead::open(path)?)}else{None};
    let raw=match &configuration_read {Some(read)=>read.bytes().to_vec(),None=>std::fs::read(path).map_err(|_|"HOST_CONFIGURATION_UNAVAILABLE")?};
    let cfg: Configuration =
        serde_json::from_value(parse_strict(&raw)?).map_err(|_| "INVALID_HOST_CONFIGURATION")?;
    let hash = hash_bytes(text(request, "token")?.as_bytes());
    let credential = cfg
        .credentials
        .iter()
        .find(|x| {
            equal(&x.token_hash, &hash) && x.audience == "agentos-local-host/1" && now < x.not_after
        })
        .ok_or("UNAUTHENTICATED")?;
    let method = text(request, "method")?;
    if !credential.methods.contains(method) {
        return Err("DENIED".into());
    }
    let mut c = context(b, &cfg, credential, now)?;
    apply_witnesses(&mut c, credential, request, method)?;
    let a = &request["args"];
    filter_formal_issuers(&cfg,&mut c);
    let mut risk_roles = vec![("risk-reviewer", "risk.verify"), ("risk-coordinator", "plan.edit")];
    let risk_target = if method == "submit" && a["command"]["extensionId"] == "risk-s1-1" {
        a["command"]["targetRef"]["objectId"].as_str().map(str::to_owned)
    } else if method=="hosted-risk-inventory" && a.get("request").is_some() {
        risk_roles.push(("inventory-source", "risk.s1"));
        Some(b.runtime_binding_snapshot(&c,text(a,"binding")?)?["workId"].as_str().ok_or("NOT_VISIBLE")?.to_owned())
    } else {None};
    if let Some(target)=risk_target {
        for (role, extra) in risk_roles {
            let managed = b.standing_managed_risk_actor(&c,&target,role)?;
            let eligible = cfg.credentials.iter().any(|cred| cred.principal == role
                && cred.audience == "agentos-local-host/1" && cred.not_after > c.now
                && cred.permissions.contains("risk.s1") && cred.permissions.contains(extra)
                && (managed || cred.work_authorizations.iter().any(|grant| grant.principal == role
                    && grant.owner == "risk-owner" && grant.work_id == target
                    && grant.contract_revision == 0 && grant.not_after > c.now
                    && grant.permissions.contains("risk.s1"))));
            if !eligible { c.active_principals.remove(role); }
        }
    }
    if method == "submit"
        && a["command"]["payloadType"] == "RecordIncidentReconciliation"
        && c.permissions.contains("incident.prove")
        && let Some(refs) = a["command"]["payload"]["sourceWitnessRefs"].as_array()
    {
        for reference in refs {
            if let Some(key) = reference["objectId"].as_str()
                && let Some(registration) = cfg.recovery_sources.get(key)
                && let Ok(proof) = crate::recovery_proof::verify_registered(registration, &c)
            {
                c.recovery_proofs.insert(key.to_owned(), proof);
            }
        }
    }
    let cut_consumer = cfg.reference_cut_consumer.as_deref().filter(|client| {
        cfg.credentials.iter().filter(|credential| {
            credential.logical_client == *client && credential.audience == "agentos-local-host/1"
                && credential.not_after > c.now
                && ["recheck-send", "reference-purchase-cuts", "reference-ack-purchase-cut"]
                    .iter().all(|method| credential.methods.contains(*method))
                && ["attempt.admit", "egress.dispatch", "outbox.read:S2_CUT", "outbox.ack:S2_CUT"]
                    .iter().all(|permission| credential.permissions.contains(*permission))
        }).count() == 1
    });
    let s = |k| text(a, k);
    let upload_key = |operation: &str, object: &str, revision: &str, artifact: &str| {
        json!([
            hash,
            c.tenant,
            c.domain,
            c.principal,
            c.logical_client,
            c.writer_generation,
            operation,
            object,
            revision,
            artifact
        ])
        .to_string()
    };
    let size = |k| -> Result<usize> {
        usize::try_from(crate::protocol::quantity(s(k)?)?).map_err(|_| "BODY_CHUNK_LIMIT".into())
    };
    let result=match method {
        "psp-read-current" => {
            if !a.as_object().is_some_and(|fields|fields.len()==2 && fields.contains_key("kind") && fields.contains_key("objectId")) {return Err("INVALID_HOST_REQUEST".into());}
            if cfg.psp_profile.as_ref()!=Some(&PspProfile::LocalDevBounded) {return Err("PSP_HOST_PROFILE_REQUIRED".into());}
            b.psp_current_projection(&c,configuration_read.as_ref().ok_or("PSP_HOST_PROFILE_REQUIRED")?,s("kind")?,s("objectId")?)
        }
        "psp-action-basis" => {
            if !a.as_object().is_some_and(|fields|fields.len()==1 && fields.contains_key("action")) {return Err("INVALID_HOST_REQUEST".into());}
            b.psp_action_basis(&c,configuration_read.as_ref().ok_or("PSP_HOST_PROFILE_REQUIRED")?,s("action")?)
        }
        "psp-query-basis" => {
            if !a.as_object().is_some_and(|fields|fields.len()==1 && fields.contains_key("action")) {return Err("INVALID_HOST_REQUEST".into());}
            if cfg.psp_profile.as_ref()!=Some(&PspProfile::LocalDevBounded) {return Err("PSP_HOST_PROFILE_REQUIRED".into());}
            b.psp_query_basis(&c,configuration_read.as_ref().ok_or("PSP_HOST_PROFILE_REQUIRED")?,s("action")?)
        }
        "psp-meter-basis" => {
            if !a.as_object().is_some_and(|fields|fields.len()==1 && fields.contains_key("reservation")) {return Err("INVALID_HOST_REQUEST".into());}
            if cfg.psp_profile.as_ref()!=Some(&PspProfile::LocalDevBounded) {return Err("PSP_HOST_PROFILE_REQUIRED".into());}
            b.psp_meter_basis(&c,configuration_read.as_ref().ok_or("PSP_HOST_PROFILE_REQUIRED")?,s("reservation")?)
        }
        "psp-query-submit" | "psp-meter-submit" => {
            use crate::storage::psp_store::{Assurance,AdmissionScope};
            if !a.as_object().is_some_and(|fields|fields.len()==2 && fields.contains_key("command") && fields.contains_key("expectedCaller")) {return Err("INVALID_HOST_REQUEST".into());}
            if a["expectedCaller"]!=json!({"tenantId":c.tenant,"authorityDomain":c.domain,"logicalClientId":c.logical_client,"subjectRef":c.principal}) {return Err("CALLER_CONTEXT_CHANGED".into());}
            let command=&a["command"];
            let supported=if method=="psp-query-submit" {command["payloadType"]=="BindRecovery" || command["payloadType"]=="AdmitAttempt" && command["payload"]["purpose"]=="QUERY"}else{command["payloadType"]=="RecordUsage"};
            if !command["extensionId"].is_null() || !supported {return Err("PSP_HOST_OPERATION_UNSUPPORTED".into());}
            if cfg.psp_profile.as_ref()!=Some(&PspProfile::LocalDevBounded) {return Err("PSP_HOST_PROFILE_REQUIRED".into());}
            let input=Assurance{envelope:b"",registration:None,lower:&c.now,upper:&c.now,configuration:configuration_read.as_ref(),scope:if method=="psp-query-submit" {AdmissionScope::BoundQuery}else{AdmissionScope::BoundMeter}};
            b.submit_with_reference_assurance(&canonical(command)?,&c,None,&cfg.reference_qualifications,cut_consumer,&cfg.adapter_qualifications,None,&cfg.first_send_owners,None,&cfg.prompt_evaluation_roles,Some(&input))
        }
        "psp-migrate" => {
            if !a.as_object().is_some_and(|fields|fields.is_empty()) {return Err("INVALID_HOST_REQUEST".into());}
            if cfg.psp_profile.as_ref()!=Some(&PspProfile::LocalDevBounded) {return Err("PSP_HOST_PROFILE_REQUIRED".into());}
            b.psp_migrate_configuration(&c,configuration_read.as_ref().ok_or("PSP_HOST_PROFILE_REQUIRED")?)
        }
        "psp-publish-head" => {
            if !a.as_object().is_some_and(|fields|fields.len()==4 && ["authorityRef","expectedHead","head","originalDigest"].iter().all(|key|fields.contains_key(*key))) {
                return Err("INVALID_HOST_REQUEST".into());
            }
            if cfg.psp_profile.as_ref()!=Some(&PspProfile::LocalDevBounded) {return Err("PSP_HOST_PROFILE_REQUIRED".into());}
            let authority=s("authorityRef")?;
            let publisher=cfg.psp_head_publishers.get(authority).ok_or("PSP_HEAD_PUBLISHER_NOT_REGISTERED")?;
            b.psp_publish_authority_head(&c,configuration_read.as_ref().ok_or("PSP_HOST_PROFILE_REQUIRED")?,publisher,
                authority,&a["expectedHead"],&a["head"],s("originalDigest")?)
        }
        "psp-prepare" | "psp-readset" => {
            if !a.as_object().is_some_and(|fields|fields.is_empty()) {return Err("INVALID_HOST_REQUEST".into());}
            let configuration=configuration_read.as_ref().ok_or("PSP_HOST_PROFILE_REQUIRED")?;
            if method=="psp-prepare" {b.psp_prepare_configuration(&c,configuration)}else{b.psp_configuration_basis(&c,configuration)}
        }
        "psp-migrate-resume" => {
            if !a.as_object().is_some_and(|fields|fields.is_empty()) {return Err("INVALID_HOST_REQUEST".into());}
            b.psp_resume_migration_configuration(&c,configuration_read.as_ref().ok_or("PSP_HOST_PROFILE_REQUIRED")?)
        }
        "psp-close-expired-original" => {
            use crate::storage::psp_store::{Assurance,AdmissionScope};
            if !a.as_object().is_some_and(|fields|fields.len()==1 && fields.contains_key("command")) {return Err("INVALID_HOST_REQUEST".into());}
            let input=Assurance{envelope:b"",registration:None,lower:&c.now,upper:&c.now,configuration:configuration_read.as_ref(),scope:AdmissionScope::ExpiredOriginalClose};
            b.submit_with_reference_assurance(&canonical(&a["command"])?,&c,None,&[],None,&[],None,&[],None,&Default::default(),Some(&input))
        }
        "psp-original" => {
            if !a.as_object().is_some_and(|fields|fields.len()==1 && fields.contains_key("request")) {return Err("INVALID_HOST_REQUEST".into());}
            Ok(b.psp_original_record(&c,s("request")?)?.unwrap_or(Value::Null))
        }
        "reference-write-availability" => {
            if !a.as_object().is_some_and(|fields| fields.is_empty()) || !c.permissions.contains("reference.negotiate") {
                return Err("DENIED".into());
            }
            crate::reference_bridge::write_availability()
        }
        "reference-negotiate" | "reference-qualification-basis" => {
            let keys = a.as_object().ok_or("INVALID_HOST_REQUEST")?;
            let fields = if method == "reference-negotiate" { 3 } else { 2 };
            if keys.len() != fields || !keys.contains_key("binding") || !keys.contains_key("operation")
                || (fields == 3 && !keys.contains_key("offer")) {
                return Err("INVALID_HOST_REQUEST".into());
            }
            let binding = s("binding")?;
            let operation = s("operation")?;
            if method == "reference-negotiate" {
                return b.reference_negotiate(
                    &c, &a["offer"], (binding, operation), &cfg.reference_qualifications, cut_consumer,
                );
            }
            let mut matches = cfg.reference_qualifications.iter()
                .filter(|entry| entry.binding == binding && entry.operation == operation);
            let registration = matches.next();
            if matches.next().is_some() { return Err("INVALID_HOST_CONFIGURATION".into()); }
            b.reference_qualification_basis(&c, registration.ok_or("NOT_VISIBLE")?)
        }
        "reference-purchase-cuts" | "reference-ack-purchase-cut" => {
            if cut_consumer != Some(&c.logical_client)
                || !c.permissions.contains("egress.dispatch")
            {
                return Err("DENIED".into());
            }
            let args = a.as_object().ok_or("INVALID_HOST_REQUEST")?;
            if method == "reference-purchase-cuts" && args.is_empty() {
                b.reference_pending_purchase_cuts(&c)
            } else if method == "reference-ack-purchase-cut" && args.len() == 1 && args.contains_key("witness") {
                b.reference_ack_purchase_cut(&c, &a["witness"])
            } else {
                Err("INVALID_HOST_REQUEST".into())
            }
        }
        "reference-pending-purchase-stops" => {
            if !a.as_object().is_some_and(|args| args.is_empty()) { return Err("INVALID_HOST_REQUEST".into()); }
            b.reference_pending_purchase_stops(&c)
        }
        "reference-release-purchase-prepare" => {
            if a.as_object().map(|keys| keys.len()) != Some(2) { return Err("INVALID_HOST_REQUEST".into()); }
            b.reference_release_purchase_prepare(&c, &cfg.reference_qualifications, s("binding")?, s("dispatch")?)
        }
        "reference-record-prepare-projection" => b.reference_record_prepare_projection(&c, a),
        "reference-continuation-prepare-basis" => {
            if a.as_object().map(|keys| keys.len()) != Some(2) { return Err("INVALID_HOST_REQUEST".into()); }
            b.reference_continuation_prepare_basis(&c, s("work")?, s("binding")?)
        }
        "reference-continuation-commit-basis" => {
            if a.as_object().map(|keys| keys.len()) != Some(1) { return Err("INVALID_HOST_REQUEST".into()); }
            b.reference_continuation_commit_basis(&c, s("continuation")?)
        }
        "reference-original-disposition" => {
            if a.as_object().map(|keys| keys.len()) != Some(3) { return Err("INVALID_HOST_REQUEST".into()); }
            b.reference_original_disposition(&c, &cfg.reference_qualifications, s("binding")?, s("dispatch")?, s("attempt")?)
        }
        "original-disposition-basis" => {
            if a.as_object().map(|keys|keys.len())!=Some(3) {return Err("INVALID_HOST_REQUEST".into());}
            b.original_disposition_basis(&c,s("binding")?,s("attempt")?,s("target")?)
        }
        "original-disposition-live-basis" => {
            if a.as_object().map(|keys|keys.len())!=Some(3) {return Err("INVALID_HOST_REQUEST".into());}
            b.original_disposition_live_basis(&c,s("binding")?,s("attempt")?,s("target")?)
        }
        "reference-activation-basis" | "reference-confirmation-basis" => {
            if a.as_object().map(|keys| keys.len()) != Some(1) { return Err("INVALID_HOST_REQUEST".into()); }
            let kind = if method == "reference-confirmation-basis" { "ConfirmEnvironment" } else { "ActivateBinding" };
            b.reference_phase_basis(&c, &cfg.reference_qualifications, s("binding")?, kind)
        }
        "reference-withdraw-purchase" => {
            if a.as_object().map(|keys| keys.len()) != Some(1) {
                return Err("INVALID_HOST_REQUEST".into());
            }
            b.reference_withdraw_purchase(&c, s("attempt")?)
        }
        "reference-original-result" => {
            if a.as_object().map(|keys| keys.len()) != Some(1) || a.get("command").is_none() {
                return Err("INVALID_HOST_REQUEST".into());
            }
            b.reference_original_result(&c, &a["command"])
        }
        "risk-wait-scan-head" => b.risk_wait_scan_head(&c, s("work")?),
        "risk-service-head" => b.risk_service_head(&c, s("work")?),
        "risk-review-head" => b.risk_review_head(&c, s("work")?),
        "recovery-basis" => b.recovery_basis(&c),
        "adapter-recovery-qualification" => {
            if a.as_object().map(|fields|fields.len()) != Some(1) { return Err("INVALID_HOST_REQUEST".into()); }
            let key=s("proof")?;
            b.adapter_recovery_qualification(&c,key,cfg.qualification_proofs.get(key).ok_or("EVIDENCE_REQUIRED")?)
        }
        "recovery-adopt" => {
            let key = s("proofRef")?;
            let registration = cfg
                .qualification_proofs
                .get(key)
                .ok_or("EVIDENCE_REQUIRED")?;
            b.adopt_requalification(&c, key, registration)
        }
        "federation-recovery-adopt" => {
            let key = s("proofRef")?;
            let registration = cfg
                .qualification_proofs
                .get(key)
                .ok_or("EVIDENCE_REQUIRED")?;
            let result = b.adopt_federation_recovery(&c, key, registration)?;
            Ok(
                serde_json::json!({"status":result["status"],"proofId":result["proofId"],"qualificationCeiling":result["qualificationCeiling"],"originalFactsRewritten":false,"messageLinks":result["messageLinks"].as_array().map_or(0,Vec::len),"delegationLinks":result["delegationLinks"].as_array().map_or(0,Vec::len),"effectLinks":result["effectLinks"].as_array().map_or(0,Vec::len),"sharedLinks":result["sharedLinks"].as_array().map_or(0,Vec::len),"gapCount":result["gaps"].as_array().map_or(0,Vec::len)}),
            )
        }
        "shared-scope" => b.register_shared_scope(&c, &a["profile"]),
        "shared-intent" => serde_json::to_value(b.shared_action_intent(&c, s("action")?)?)
            .map_err(|e| e.to_string()),
        "shared-adopt" => b.adopt_shared_claim(
            &c,
            s("action")?,
            &serde_json::from_value(a["receipt"].clone()).map_err(|_| "INVALID_CONTRACT")?,
            &serde_json::from_value(a["sourceProof"].clone()).map_err(|_| "INVALID_CONTRACT")?,
        ),
        "shared-usage" => b.import_shared_usage(
            &c,
            s("action")?,
            &serde_json::from_value(a["sourceProof"].clone()).map_err(|_| "INVALID_CONTRACT")?,
        ),
        "shared-query-usage" => b.import_shared_query_usage(
            &c,
            s("attempt")?,
            &serde_json::from_value(a["bill"].clone()).map_err(|_| "INVALID_CONTRACT")?,
        ),
        "federation-describe" => {
            b.federation_snapshot(&c, a.get("delegation").and_then(Value::as_str))
        }
        "federation-outbox" => b.federation_outbox(&c, s("messageId")?),
        "federation-disposition-close" => b.close_federation_disposition(&c, &a["payload"]),
        "federation-lifecycle-enable" => {
            b.enable_federation_lifecycle(&c, std::path::Path::new(s("backup")?))
        }
        "federation-query-respond" => b.respond_federation_query(&c, s("messageId")?),
        "federation-query-adopt" => b.adopt_federation_query_reply(&c, s("messageId")?),
        "federation-body-export" => {
            let bytes = b.federation_result_body(&c, s("messageId")?, s("artifact")?)?;
            if a.get("offset").is_some() {
                let offset = size("offset")?;
                if offset >= bytes.len() {
                    return Err("BODY_CHUNK_RANGE".into());
                }
                let end = (offset + crate::host_body::CHUNK).min(bytes.len());
                return Ok(
                    json!({"bodyHex":crate::federation_messages::hex(&bytes[offset..end]),"offset":offset.to_string(),"totalBytes":bytes.len().to_string()}),
                );
            }
            if bytes.len() > 65536 {
                return Err("FRAME_LIMIT".into());
            }
            Ok(json!({"bodyHex":crate::federation_messages::hex(&bytes)}))
        }
        "federation-body-adopt" => {
            let key = upload_key("adopt", s("messageId")?, "", s("artifact")?);
            if a.get("offset").is_some() {
                return b.stage_host_body(
                    &c,
                    "federation.gateway",
                    key,
                    size("totalBytes")?,
                    size("offset")?,
                    &decode_body(s("bodyHex")?)?,
                );
            }
            let bytes = if a["stagedBody"] == true {
                b.staged_host_body(&c, "federation.gateway", &key)?
            } else {
                decode_body(s("bodyHex")?)?
            };
            b.adopt_federation_body(&c, s("messageId")?, s("artifact")?, &bytes)
        }
        "federation-result-publish" => {
            if a.get("offset").is_some() {
                let key = upload_key("publish", s("delegation")?, s("revision")?, s("artifact")?);
                return b.stage_host_body(
                    &c,
                    "delegation.publish",
                    key,
                    size("totalBytes")?,
                    size("offset")?,
                    &decode_body(s("bodyHex")?)?,
                );
            }
            let mut bodies = std::collections::BTreeMap::new();
            for (key, body) in a["bodies"].as_object().ok_or("INVALID_HOST_REQUEST")? {
                bodies.insert(
                    key.clone(),
                    if body == &json!({"stagedBody":true}) {
                        b.staged_host_body(
                            &c,
                            "delegation.publish",
                            &upload_key("publish", s("delegation")?, s("revision")?, key),
                        )?
                    } else {
                        decode_body(body.as_str().ok_or("INVALID_HOST_REQUEST")?)?
                    },
                );
            }
            b.publish_federation_result(
                &c,
                s("delegation")?,
                crate::protocol::quantity(s("revision")?)?,
                &a["evidence"],
                &bodies,
            )
        }
        "federation-apply-receipt" => b.apply_federation_receipt(&c, s("messageId")?, None),
        "federation-receive" => b.receive_federation(&c, &canonical(&a["envelope"])?, None),
        "submit" | "psp-submit" => {
            let command = &a["command"];
            if method=="psp-submit" {
                if !a.as_object().is_some_and(|fields|fields.len()==3 && ["command","decision","verifierRef"].iter().all(|key|fields.contains_key(*key))) {
                    return Err("INVALID_HOST_REQUEST".into());
                }
                if !(command["payloadType"]=="ReserveAction" && command["payload"]["admissionMode"]=="PSP_READSET"
                    || command["payloadType"]=="AdmitAttempt" && command["payload"]["purpose"]=="EXECUTE") || !command["extensionId"].is_null() {
                    return Err("PSP_HOST_OPERATION_UNSUPPORTED".into());
                }
            }
            if query_send_policy::is_submission(command) {
                query_send_policy::apply(&mut c,&cfg,credential)?;
            }
            let mut mandate_authority = None;
            if command["extensionId"] == standing::EXTENSION {
                if command["payloadType"] == standing::ADOPT {
                    standing::validate(command)?;
                    standing::Scope::parse(&command["payload"], &c)?
                        .authorize(&cfg.standing_sources, &c, standing::Access::Submit)?;
                    mandate_authority=standing_admission::Registration::for_source(
                        &cfg.standing_mandates,&cfg.standing_sources,&cfg.standing_authority_issuers,&c,&command["payload"])?;
                } else {
                    standing_admission::validate(command)?;
                    let authority = standing_admission::Registration::select(
                        &cfg.standing_mandates, &cfg.standing_sources, &cfg.standing_authority_issuers,&c, &command["targetRef"])?;
                    authority.authorize(&c, text(command,"payloadType")?)
                        .or_else(|_| authority.authorize(&c,"read"))?;
                    mandate_authority = Some(authority);
                }
            }
            let selection = a.get("hostedSelection").map(|v|serde_json::from_value(v.clone())
                .map_err(|_|"INVALID_CAPABILITY_MAPPING")).transpose()?;
            if selection.is_some() && !c.permissions.contains("capability.bind") { return Err("DENIED".into()); }
            if method=="psp-submit" {
                use crate::storage::psp_store::{Assurance,AdmissionScope};
                let registration=if cfg.psp_profile.as_ref()==Some(&PspProfile::LocalDevBounded) {
                    cfg.psp_verifiers.get(s("verifierRef")?).filter(|entry|crate::storage::psp_store::local_development_scope(&entry.coverage_scope))
                }else{None};
                let envelope=canonical(&a["decision"])?;
                // Native context time is selected by Host, never by JSON args.
                // LOCAL_DEV_BOUNDED is not an attestation of a site UTC error bound.
                let input=Assurance{envelope:&envelope,registration,lower:&c.now,upper:&c.now,
                    configuration:configuration_read.as_ref(),scope:AdmissionScope::LocalDevHost};
                b.submit_with_reference_assurance(&canonical(command)?,&c,None,&cfg.reference_qualifications,
                    cut_consumer,&cfg.adapter_qualifications,selection.as_ref(),&cfg.first_send_owners,mandate_authority.as_ref(),&cfg.prompt_evaluation_roles,Some(&input))
            } else {
                b.submit_with_reference(&canonical(command)?, &c, None, &cfg.reference_qualifications,
                    cut_consumer, &cfg.adapter_qualifications, selection.as_ref(), &cfg.first_send_owners, mandate_authority.as_ref(), &cfg.prompt_evaluation_roles)
            }
        }
        "hosted-enroll" => b.hosted_enroll(&c,s("work")?),
        "hosted-discover" => b.hosted_discover(&c,s("work")?,s("operation")?),
        "hosted-verify" => b.hosted_verify(&c,a,&cfg.adapter_qualifications),
        "hosted-installation" => b.hosted_installation(&c),
        "hosted-prepare" => b.hosted_prepare(&c,s("binding")?,s("dispatch")?,&cfg.adapter_qualifications),
        "hosted-mapping" => b.hosted_mapping(&c,s("binding")?,a["active"].as_bool().ok_or("INVALID_HOST_REQUEST")?,&cfg.adapter_qualifications),
        "hosted-risk-inventory" => {
            let fields=a.as_object().ok_or("INVALID_HOST_REQUEST")?;
            if fields.keys().any(|key| !["binding","round","ordinal","dispatch","request","kind"].contains(&key.as_str())) {
                return Err("INVALID_HOST_REQUEST".into());
            }
            b.hosted_risk_inventory(&c,s("binding")?,a,&cfg.adapter_qualifications,&cfg.prompt_evaluation_roles)
        }
        "domain" => b.domain_snapshot(&c),
        "standing-source-head" => {
            if !a.as_object().is_some_and(|fields| fields.len() == 3) {
                return Err("INVALID_HOST_REQUEST".into());
            }
            let scope = standing::Scope::parse(a, &c)?;
            scope.authorize(&cfg.standing_sources, &c, standing::Access::Current)?;
            b.standing_source_head(&c, scope)
        }
        "standing-authority-adopt" => {
            if !standing::exact(a,&["statement","signature"]) { return Err("INVALID_HOST_REQUEST".into()); }
            let authority=standing_admission::Registration::select(&cfg.standing_mandates,&cfg.standing_sources,
                &cfg.standing_authority_issuers,&c,&a["statement"]["mandateRef"])?;
            b.adopt_standing_authority(&c,&authority,a,&cfg.standing_authority_issuers)
        }
        "standing-candidate" | "standing-dispatches" | "standing-scan-head" => {
            let authority = standing_admission::Registration::select(
                &cfg.standing_mandates, &cfg.standing_sources,&cfg.standing_authority_issuers, &c, &a["mandateRef"])?;
            if method == "standing-scan-head" {
                if !standing::exact(a,&["mandateRef"]) { return Err("INVALID_HOST_REQUEST".into()); }
                b.standing_scan_head(&c,&authority)
            } else if method == "standing-candidate" {
                if !standing::exact(a, &["mandateRef","candidateRef"]) || !standing::reference(&a["candidateRef"])
                    || a["candidateRef"]["tenantId"] != c.tenant || a["candidateRef"]["authorityDomain"] != c.domain {
                    return Err("NOT_VISIBLE".into());
                }
                b.standing_candidate(&c,&authority,text(&a["candidateRef"],"objectId")?)
            } else {
                if !standing::exact(a,&["mandateRef","limit"]) && !standing::exact(a,&["mandateRef","limit","afterSequence"]) {
                    return Err("INVALID_HOST_REQUEST".into());
                }
                let after = a.get("afterSequence").map(|v| v.as_str().ok_or("INVALID_HOST_REQUEST")
                    .and_then(|v| crate::protocol::quantity(v).map_err(|_| "INVALID_HOST_REQUEST"))).transpose()?.unwrap_or(0);
                b.standing_dispatches(&c,&authority,after,crate::protocol::quantity(s("limit")?)?)
            }
        }
        "principal" => {
            b.register_runtime_principal(&c, s("name")?, s("kind")?)?;
            Ok(json!(true))
        }
        "artifact" => {
            if let Some(sources) = a.get("derivedFrom") {
                let sources=sources.as_array().ok_or("INVALID_HOST_REQUEST")?;
                b.publish_context_derivative(&c,s("work")?,&a["artifact"],s("purpose")?,sources)?;
            } else {
                b.register_runtime_artifact(&c, s("work")?, &a["artifact"], s("purpose")?)?;
            }
            Ok(json!(true))
        }
        "inference-view" => b.inference_projection(&c,s("work")?,s("slot")?),
        "inference-head" => b.inference_service_head(&c, s("work")?, s("position")?),
        "context-scope" => b.context_scope(&c, s("work")?),
        "context-control-head" => b.context_control_head(&c, s("work")?),
        "context-register-derivation" => {
            let sources=a["sources"].as_array().ok_or("INVALID_HOST_REQUEST")?;
            b.register_context_derivation(&c,s("work")?,&a["derivative"],sources)?;
            Ok(json!(true))
        }
        "context" => b.build_runtime_context(
            &c,
            s("work")?,
            a["artifacts"].as_array().ok_or("INVALID_HOST_REQUEST")?,
            s("purpose")?,
            s("expiry")?,
        ),
        "binding" => b.runtime_binding_snapshot(&c, s("binding")?),
        "adapter-proof-basis" => {
            if a.as_object().map(|fields| fields.len()) != Some(1) { return Err("INVALID_HOST_REQUEST".into()); }
            b.adapter_proof_basis(&c,s("binding")?)
        }
        "adapter-project" => {
            if a.as_object().map(|fields| fields.len()) != Some(2) { return Err("INVALID_HOST_REQUEST".into()); }
            b.authorize_adapter_projection(&c,s("binding")?,s("dispatch")?,&cfg.adapter_qualifications)?;
            Ok(json!(true))
        }
        "adapter-contribute-candidate" => {
            if a.as_object().map(|fields| fields.len()) != Some(4) { return Err("INVALID_HOST_REQUEST".into()); }
            b.adapter_contribute(&c,s("binding")?,s("dispatch")?,&a["request"],&a["entry"],&cfg.adapter_qualifications)
        }
        "adapter-original-disposition" => {
            if a.as_object().map(|fields| fields.len()) != Some(3) { return Err("INVALID_HOST_REQUEST".into()); }
            b.adapter_original_disposition(&c,&cfg.reference_qualifications,s("binding")?,s("dispatch")?,s("attempt")?)
        }
        "run" => b.runtime_run_snapshot(&c, s("binding")?),
        "claim" => b.claim_runtime_start_with_reference(
            &c,
            s("binding")?,
            s("dispatch")?,
            s("manifest")?,
            &a["configuration"],
            &cfg.reference_qualifications,
            &cfg.adapter_qualifications,
        ),
        "recheck" => {
            b.recheck_runtime_start_with_reference(&c, s("binding")?, s("dispatch")?, &cfg.reference_qualifications,&cfg.adapter_qualifications)?;
            Ok(json!(true))
        }
        "launch" => Ok(b
            .runtime_launch_snapshot(&c, s("dispatch")?)?
            .unwrap_or(Value::Null)),
        "model-budget-open" => b.open_model_budget(
            &c,
            s("work")?,
            s("group")?,
            crate::protocol::quantity(s("maximum")?)?,
        ),
        "model-budget" => b.model_budget_snapshot(&c, s("group")?),
        "model-budget-finalize" => b.finalize_model_budget(&c, s("group")?),
        "native-provider-status" => b.original_model_provider(&c, s("operation")?, None),
        "native-deepseek-hold" | "native-deepseek-status" | "native-deepseek-bill" => {
            use crate::runtime_state::deepseek_reconciliation::Action;
            let operation = s("operation")?;
            let action = match method {
                "native-deepseek-hold" if a.as_object().is_some_and(|fields| fields.len() == 2) =>
                    Action::Hold(a.get("evidence").ok_or("INVALID_HOST_REQUEST")?, &cfg.deepseek_hold_digests),
                "native-deepseek-status" if a.as_object().is_some_and(|fields| fields.len() == 1) =>
                    Action::Status,
                "native-deepseek-bill" if a.as_object().is_some_and(|fields| fields.len() == 2) =>
                    Action::Bill(a.get("receipt").ok_or("INVALID_HOST_REQUEST")?, &cfg.deepseek_bill_digests),
                _ => return Err("INVALID_HOST_REQUEST".into()),
            };
            b.deepseek_reconciliation(&c, operation, action)
        }
        "native-provider-observe" => {
            let operation = s("operation")?;
            let receipt = c.source_observations.get(operation).ok_or("EVIDENCE_REQUIRED")?;
            b.original_model_provider(&c, operation, Some(receipt))
        }
        "native-standing-model-result" => {
            if !standing::exact(a,&["operation","receipt"]) { return Err("INVALID_HOST_REQUEST".into()); }
            b.adopt_standing_model_result(&c,s("operation")?,&a["receipt"],&cfg.standing_model_result_sources)
        }
        "native-original-result" => {
            if a.as_object().map(|fields| fields.len()) != Some(4) {
                return Err("INVALID_HOST_REQUEST".into());
            }
            b.original_native_result(&c, s("binding")?, s("dispatch")?, s("operation")?, s("fingerprint")?)
        }
        "occurrence-preallocate" | "occurrence-propose" | "occurrence-reconcile" | "occurrence-original" => {
            let keys = a.as_object().ok_or("INVALID_HOST_REQUEST")?;
            let (required,optional): (&[&str],&[&str]) = match method {
                "occurrence-preallocate" => (&["binding","step","kind","approval","goalRevision","request","expectedOccurrenceHeadRevision"],&["admission"]),
                "occurrence-propose" => (&["binding","step","kind","proposal","goalRevision","request"],&["expectedOccurrenceHeadRevision","originalOccurrenceRef"]),
                "occurrence-reconcile" => (&["binding","step"],&["cursor","expectedOccurrenceHeadRevision"]),
                _ => (&["binding","occurrence"],&[]),
            };
            if required.iter().any(|k| !keys.contains_key(*k))
                || keys.keys().any(|k| !required.contains(&k.as_str()) && !optional.contains(&k.as_str()))
            {
                return Err("INVALID_HOST_REQUEST".into());
            }
            b.native_occurrence(&c,s("binding")?,method,a,&cfg.adapter_qualifications)
        }
        "begin" => {
            b.begin_native_operation(&c, s("binding")?, s("call")?, s("kind")?, &a["request"])
        }
        "finish" => b.finish_native_operation(
            &c,
            s("operation")?,
            &a["result"],
            a["known"].as_bool().ok_or("INVALID_HOST_REQUEST")?,
        ),
        "map" => b.register_runtime_occurrence_map(&c, s("binding")?, s("map")?),
        "wait" => b.wait_snapshot(&c, s("wait")?),
        "wait-recovery" => b.wait_recovery(&c,s("wait")?),
        "wait-recovery-page" => b.wait_recovery_page(&c,s("work")?,a["after"].as_str().unwrap_or(""),
            crate::protocol::quantity(s("limit")?)?),
        "purchase-dependency-wait" => b.purchase_dependency_wait(&c, s("work")?),
        "callback" => {
            b.register_runtime_callback(
                &c,
                s("callback")?,
                s("binding")?,
                s("wait")?,
                s("generation")?
                    .parse()
                    .map_err(|_| "INVALID_HOST_REQUEST")?,
                s("condition")?
                    .parse()
                    .map_err(|_| "INVALID_HOST_REQUEST")?,
                s("correlation")?,
            )?;
            Ok(json!(true))
        }
        "allocation" => b.allocation_snapshot(&c, s("allocation")?),
        "action" => {
            if !c.permissions.contains("attempt.admit") {
                return Err("DENIED".into());
            }
            b.action_snapshot(&c, s("action")?)
        }
        "send-grant" => {
            if !c.permissions.contains("egress.dispatch")
                || !c.permissions.contains("attempt.admit")
            {
                return Err("DENIED".into());
            }
            serde_json::to_value(b.send_grant(&c, s("attempt")?)?).map_err(|e| e.to_string())
        }
        "first-send-basis" => b.first_send_basis(&c,&cfg.first_send_owners,a),
        "first-send-grant" => b.first_send_grant(&c,s("attempt")?),
        "query-first-send-grant" => b.query_first_send_grant(&c,s("attempt")?),
        "recheck-first-send" => {
            if !c.permissions.contains("egress.dispatch") || !c.permissions.contains("attempt.admit") {return Err("DENIED".into());}
            if a["authorization"]["kind"]=="UNCONSUMED_QUERY_FIRST_SEND" {
                let attempt=a["authorization"]["grant"]["attempt_id"].as_str().ok_or("INVALID_HOST_REQUEST")?;
                let principal=b.query_first_send_owner(&c,attempt)?;
                let mut candidates=cfg.credentials.iter().filter(|v|v.principal==principal && v.logical_client==principal
                    && v.audience=="agentos-local-host/1" && v.not_after>c.now && v.methods.contains("submit")
                    && v.permissions.contains("query-first-send.authorize") && v.permissions.contains("attempt.admit"));
                let credential=candidates.next().ok_or("QUERY_FIRST_SEND_CURRENT_AUTHORITY_REQUIRED")?;
                if candidates.next().is_some(){return Err("QUERY_FIRST_SEND_CURRENT_AUTHORITY_REQUIRED".into());}
                let mut owner=context(b,&cfg,credential,c.now.clone())?;owner.active_principals=c.active_principals.clone();
                // The original B lookup above requires purpose QUERY and its
                // real owner; an envelope's claimed purpose cannot select it.
                query_send_policy::apply(&mut owner,&cfg,credential)?;
                b.recheck_query_first_send(&owner,&a["authorization"])?;
                return Ok(json!(true));
            }
            let (principal,client)=b.first_send_original_owner(&c,&a["authorization"])?;
            let mut candidates=cfg.credentials.iter().filter(|v|v.principal==principal && v.logical_client==client
                && v.audience=="agentos-local-host/1" && v.not_after>c.now && v.methods.contains("submit")
                && v.permissions.contains("first-send.authorize") && v.permissions.contains("attempt.admit"));
            let credential=candidates.next().ok_or("FIRST_SEND_CURRENT_AUTHORITY_REQUIRED")?;
            if candidates.next().is_some(){return Err("FIRST_SEND_CURRENT_AUTHORITY_REQUIRED".into());}
            let mut owner=context(b,&cfg,credential,c.now.clone())?;
            owner.active_principals=c.active_principals.clone();
            b.recheck_first_send(&owner,&a["authorization"],&cfg.first_send_owners,&cfg.reference_qualifications,&cfg.adapter_qualifications)?;
            Ok(json!(true))
        }
        "recheck-send" => {
            if !c.permissions.contains("egress.dispatch")
                || !c.permissions.contains("attempt.admit")
            {
                return Err("DENIED".into());
            }
            let grant =
                serde_json::from_value(a["grant"].clone()).map_err(|_| "INVALID_HOST_REQUEST")?;
            b.recheck_send_with_reference(&c, &grant, &cfg.reference_qualifications, cut_consumer, |principal, client| {
                let mut candidates = cfg.credentials.iter().filter(|credential| {
                    credential.principal == principal && credential.logical_client == client
                        && credential.audience == "agentos-local-host/1" && credential.not_after > c.now
                        && credential.methods.contains("submit") && credential.permissions.contains("attempt.admit")
                        && credential.permissions.contains("reference.negotiate")
                });
                let original = candidates.next().ok_or("COMBINATION_UNSUPPORTED")?;
                if candidates.next().is_some() { return Err("COMBINATION_UNSUPPORTED".into()); }
                context(b, &cfg, original, c.now.clone())
            })?;
            Ok(json!(true))
        }
        "workbench" => b.workbench_snapshot(&c),
        "workbench-portfolio" => {
            if !standing::exact(a,&["limit"]) && !standing::exact(a,&["limit","after"]) {
                return Err("INVALID_HOST_REQUEST".into());
            }
            let after=a.get("after").map(|v|v.as_str().ok_or("INVALID_HOST_REQUEST")).transpose()?.unwrap_or("");
            b.workbench_portfolio(&c,after,crate::protocol::quantity(s("limit")?)?)
        }
        "hetero-describe" => b.hetero_description(&c),
        "continuation-basis" => b.continuation_basis(&c, s("work")?, s("binding")?),
        "adaptive-state" => b.adaptive_snapshot(&c, s("work")?),
        "adaptive-feedback-stamp" => b.stamp_adaptive_feedback(&c, s("work")?, s("event")?),
        "adaptive-claim" => b.claim_adaptive_evidence(&c, s("operation")?),
        "adaptive-enable" | "hetero-enable" | "shared-enable" => {
            let path = Path::new(s("backup")?);

            if method == "shared-enable" {
                b.enable_shared_authority(&c, path)
            } else if method == "hetero-enable" {
                b.enable_hetero(&c, path)
            } else {
                b.enable_adaptive(&c, path)
            }
        }
        "resource-scope" => b.workbench_resource_scope_dimension(
            &c,
            s("scope")?,
            if a.get("dimension").is_some() {
                s("dimension")?
            } else {
                "MODEL"
            },
            if a.get("unit").is_some() {
                s("unit")?
            } else {
                "TEST_UNITS"
            },
        ),
        "product-publish" => {
            b.publish_product_artifact(&c, &a["artifact"], s("purpose")?)?;
            Ok(json!(true))
        }
        "human-open" => b.open_human_work(&c, a),
        "human-lease" => b.expert_lease(&c,s("humanWork")?),
        "skill-trial-enroll" => b.skill_trial_enroll(&c,s("work")?,&cfg.skill_trials),
        "skill-recommend" => b.skill_trial_decide(&c,a,false),
        "skill-adopt" => b.skill_trial_decide(&c,a,true),
        "skill-read-original" => b.skill_trial_original(&c,a),
        "skill-release-head" => b.skill_release_head(&c),
        "standing-asset-wait" => b.standing_asset_wait(&c,s("work")?),
        "asset-group-release-head" => b.asset_group_read(&c,None),
        "asset-group-model-original" => b.asset_group_read(&c,Some(a)),
        "asset-candidate" => b.prompt_asset_candidate(&c, a),
        "asset-trial-evidence" => b.prompt_trial_evidence(&c, a),
        "joint-release-review" => b.joint_release_review(&c,s("control")?,
            a.get("scanAfter").map(|_|s("scanAfter")).transpose()?),
        "asset-release-head" => b.prompt_release_read(&c, None),
        "asset-release-original" => b.prompt_release_read(&c, Some(a)),
        "request" => {
            let record = b.workbench_command_record(&c, s("request")?)?.unwrap_or(Value::Null);
            if record["command"]["extensionId"] == standing::EXTENSION {
                if record["command"]["payloadType"] == standing::ADOPT {
                    standing::Scope::parse(&record["command"]["payload"], &c)?
                        .authorize(&cfg.standing_sources, &c, standing::Access::Original)?;
                } else {
                    standing_admission::Registration::select(&cfg.standing_mandates,&cfg.standing_sources,
                        &cfg.standing_authority_issuers,&c,&record["command"]["targetRef"])?.authorize(&c,"read")?;
                }
            }
            Ok(record)
        }
        "backup" => {
            let path = std::path::PathBuf::from(s("path")?);

            b.snapshot_for_recovery(&c, &path)?;
            Ok(json!(true))
        }
        _ => Err("UNSUPPORTED_HOST_METHOD".into()),
    };
    // Keep the actual deny-write/delete handle alive through the B return.
    drop(configuration_read);
    result
}

fn decode_body(s: &str) -> Result<Vec<u8>> {
    if s.len() > 131072 || !s.len().is_multiple_of(2) || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("FRAME_LIMIT".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "INVALID_HOST_REQUEST".into()))
        .collect()
}

#[path="start_guard.rs"] mod start_guard;
pub use start_guard::verify_start_guard_readonly;

fn apply_witnesses(c:&mut VerifiedContext,credential:&Credential,request:&Value,method:&str)->Result<()> {
    if let Some(w) = request.get("witnesses") {
        for (kind, items) in w.as_object().ok_or("INVALID_HOST_REQUEST")? {
            if !credential.witnesses.contains(kind) {
                return Err("WITNESS_ROLE_DENIED".into());
            }
            let entries = items.as_object().ok_or("INVALID_HOST_REQUEST")?;
            for (key, value) in entries {
                match kind.as_str() {
                    "service-attestations" => {
                        if !c.permissions.contains("service.attest")
                            || !["service-endpoint:", "service-connector:"]
                                .iter()
                                .any(|prefix| key.starts_with(prefix))
                        {
                            return Err("WITNESS_ROLE_DENIED".into());
                        }
                        c.source_observations.insert(key.clone(), value.clone());
                    }
                    "engine-attestations" => {
                        if !c.permissions.contains("engine.attest") {
                            return Err("WITNESS_ROLE_DENIED".into());
                        }
                        if !key.starts_with("engine:")
                            && !key.starts_with("environment:")
                            && !key.starts_with("legacy-deployment:")
                        {
                            return Err("INVALID_HOST_REQUEST".into());
                        }
                        c.source_observations.insert(key.clone(), value.clone());
                    }
                    "qualification-attestations" => {
                        if !c.permissions.contains("qualification.attest")
                            || !key.starts_with("qualification:")
                        {
                            return Err("WITNESS_ROLE_DENIED".into());
                        }
                        if value["assessorRef"]["objectId"] != c.principal {
                            return Err("WITNESS_ROLE_DENIED".into());
                        }
                        c.source_observations.insert(key.clone(), value.clone());
                        if let Some(refs) = value["qualification"]["caseResultRefs"].as_array() {
                            for r in refs {
                                c.verified_evidence.insert(text(r, "objectId")?.into());
                            }
                        }
                        if let Some(refs) = value["capabilityEvidenceRefs"].as_array() {
                            for r in refs {
                                c.verified_evidence.insert(text(r, "objectId")?.into());
                            }
                        }
                    }
                    "artifacts" => {
                        c.artifact_witnesses.insert(key.clone(), value.clone());
                    }
                    "runs" => {
                        c.run_observations.insert(key.clone(), value.clone());
                    }
                    "source" => {
                        if [
                            "engine:",
                            "qualification:",
                            "environment:",
                            "legacy-deployment:",
                            "service-endpoint:",
                            "service-connector:",
                            standing::WITNESS,
                        ]
                        .iter()
                        .any(|p| key.starts_with(p))
                        {
                            return Err("WITNESS_ROLE_DENIED".into());
                        }
                        c.source_observations.insert(key.clone(), value.clone());
                    }
                    "standing-observations" => {
                        if method != "submit"
                            || request["args"]["command"]["extensionId"] != standing::EXTENSION
                            || request["args"]["command"]["payloadType"] != standing::ADOPT
                            || !c.permissions.contains("standing.observe")
                        {
                            return Err("WITNESS_ROLE_DENIED".into());
                        }
                        c.source_observations.insert(format!("{}{key}", standing::WITNESS), value.clone());
                    }
                    "approvals" => {
                        c.approved_payloads.insert(
                            key.clone(),
                            value.as_str().ok_or("INVALID_HOST_REQUEST")?.into(),
                        );
                        c.verified_evidence.insert(key.clone());
                    }
                    "accepted-transfers" => {
                        if !c.permissions.contains("obligation.transfer") {
                            return Err("WITNESS_ROLE_DENIED".into());
                        }
                        let receipt: crate::storage::TransferAcceptance =
                            serde_json::from_value(value.clone())
                                .map_err(|_| "INVALID_CONTRACT")?;
                        crate::requalification::instant(&receipt.not_after)?;
                        c.accepted_transfers.insert(key.clone(), receipt);
                        c.verified_evidence.insert(key.clone());
                    }
                    "environment" => {
                        c.environment_receipts.insert(
                            key.clone(),
                            EnvironmentReceipt {
                                binding_id: text(value, "bindingId")?.into(),
                                prepare_dispatch: text(value, "prepareDispatchId")?.into(),
                                environment_id: text(value, "environmentId")?.into(),
                                profile: text(value, "profile")?.into(),
                                not_after: text(value, "notAfter")?.into(),
                            },
                        );
                    }
                    "mappings" => {
                        if !c.permissions.contains("attempt.admit") {
                            return Err("WITNESS_ROLE_DENIED".into());
                        }
                        c.mapped_requests.insert(key.clone(), value.clone());
                    }
                    "original-effects" => {
                        if !c.permissions.contains("effect.observe") || !c.permissions.contains("effect.observe.original") {return Err("WITNESS_ROLE_DENIED".into());}
                        c.original_effect_envelopes.insert(key.clone(),value.clone());
                    }
                    "original-bills" => {
                        if !c.permissions.contains("usage.observe.original") || !c.permissions.contains("usage.observe") {
                            return Err("WITNESS_ROLE_DENIED".into());
                        }
                        c.original_bill_envelopes.insert(key.clone(),value.clone());
                    }
                    "original-corrections" => {
                        if !c.permissions.contains("usage.observe.original") || !c.permissions.contains("usage.observe") {return Err("WITNESS_ROLE_DENIED".into());}
                        c.original_correction_envelopes.insert(key.clone(),value.clone());
                    }
                    "meters" => {
                        if !c.permissions.contains("usage.observe") {
                            return Err("WITNESS_ROLE_DENIED".into());
                        }
                        c.meter_observations.insert(key.clone(), value.clone());
                        c.verified_evidence.insert(key.clone());
                    }
                    _ => return Err("UNSUPPORTED_WITNESS".into()),
                }
            }
        }
    }
    Ok(())
}
