//! Private V40 bridge. The offer selects requirements; it supplies no evidence.
use crate::{VerifiedContext, canonical, parse_strict, protocol, work};
use ed25519_dalek::{Signature, VerifyingKey};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeSet, sync::OnceLock};

type Result<T> = std::result::Result<T, String>;
const VERSION: &str = "v40-reference-1";
const POLICY: &str = include_str!("../contracts/v40-reference/qualification-profile.json");
const COMMAND: &str = include_str!("../contracts/v40-reference/commands.schema.json");
const MESSAGES: &str = include_str!("../contracts/v40-reference/messages.schema.json");
const FRAME_LIMIT: usize = 64 * 1024;
pub(crate) const PURCHASE: &str = "PURCHASE_EXECUTE";
const ORIGINAL_QUERY: &str = "PURCHASE_ORIGINAL_QUERY";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Registration {
    pub manifest_path: String,
    pub manifest_sha256: String,
    pub issuer_public_key_hex: String,
    pub binding: String,
    pub operation: String,
    pub egress_ref: Option<String>,
    pub source_account_ref: Option<String>,
    pub provider_contract_ref: Option<String>,
    #[serde(default)]
    pub formal_disposition: Option<original_disposition_policy::FormalRegistration>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Proof {
    kind: String,
    qualification_ref: String,
    basis: Value,
    valid_from: String,
    valid_until: String,
    guarantees: Vec<Guarantee>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Guarantee {
    name: String,
    state: String,
    evidence_refs: Vec<String>,
    phases: BTreeSet<String>,
}

fn schemas() -> &'static (jsonschema::Validator, jsonschema::Validator) {
    static SCHEMAS: OnceLock<(jsonschema::Validator, jsonschema::Validator)> = OnceLock::new();
    SCHEMAS.get_or_init(|| {
        let registry = jsonschema::Registry::new()
            .add(
                "urn:agentos:phase1:commands:1",
                serde_json::from_str::<Value>(include_str!("../contracts/commands.schema.json"))
                    .unwrap(),
            )
            .unwrap()
            .add(
                "urn:agentos:adapt-1:commands",
                serde_json::from_str::<Value>(include_str!("../contracts/adaptive.schema.json"))
                    .unwrap(),
            )
            .unwrap()
            .add(
                "urn:agentos:hetero-1:commands",
                serde_json::from_str::<Value>(include_str!(
                    "../contracts/hetero/commands.schema.json"
                ))
                .unwrap(),
            )
            .unwrap()
            .add(
                "urn:agentos:v40-reference:commands:1",
                serde_json::from_str::<Value>(COMMAND).unwrap(),
            )
            .unwrap()
            .add(
                "urn:agentos:v40-reference:messages:1",
                serde_json::from_str::<Value>(MESSAGES).unwrap(),
            )
            .unwrap()
            .add(
                "urn:agentos:v40-reference:enhanced-operations:1",
                serde_json::from_str::<Value>(include_str!(
                    "../contracts/v40-reference/enhanced-operations.schema.json"
                ))
                .unwrap(),
            )
            .unwrap()
            .prepare()
            .expect("embedded V40 schemas");
        let validator = |reference| {
            jsonschema::draft202012::options()
                .should_validate_formats(true)
                .with_registry(&registry)
                .build(&json!({"$ref":reference}))
                .expect("embedded V40 schema reference")
        };
        (
            validator("urn:agentos:v40-reference:messages:1#/$defs/NegotiationRequest"),
            validator("urn:agentos:v40-reference:commands:1"),
        )
    })
}

fn policy() -> &'static Value {
    static PROFILE: OnceLock<Value> = OnceLock::new();
    PROFILE.get_or_init(|| serde_json::from_str(POLICY).expect("embedded V40 profile"))
}

fn sorted_strings(value: &Value) -> bool {
    value.as_array().is_some_and(|items| {
        items
            .windows(2)
            .all(|pair| pair[0].as_str() < pair[1].as_str())
    })
}

fn scope(c: &VerifiedContext, reference: &Value) -> bool {
    reference["tenantId"] == c.tenant && reference["authorityDomain"] == c.domain
}

pub(crate) fn executable_digest() -> Result<&'static str> {
    static DIGEST: OnceLock<Result<String>> = OnceLock::new();
    DIGEST
        .get_or_init(|| {
            let executable = std::env::current_exe().map_err(|_| "BUILD_UNAVAILABLE")?;
            let bytes = std::fs::read(executable).map_err(|_| "BUILD_UNAVAILABLE")?;
            Ok(protocol::hash_bytes(&bytes))
        })
        .as_ref()
        .map(String::as_str)
        .map_err(Clone::clone)
}

pub(crate) fn basis(
    db: &Connection,
    c: &VerifiedContext,
    installation: &str,
    registration: &Registration,
) -> Result<Value> {
    crate::runtime_state::current(db, c, "reference.negotiate")?;
    let (work, binding_revision, admission, desired, _, environment, body) =
        crate::actions::binding(db, c, &registration.binding).map_err(|_| "NOT_VISIBLE")?;
    crate::authority::write_work(db, c, &work, "reference.negotiate").map_err(|_| "NOT_VISIBLE")?;
    let (commitment, work_revision, contract) = work::work(db, c, &work)?;
    crate::hetero::recheck(db, c, &registration.binding)?;
    let (mode, revision): (String, i64) = db
        .query_row(
            "SELECT mode,revision FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
            params![c.tenant, c.domain],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(work::sql)?;
    let fence = if original_disposition_policy::is_target(db,c,&registration.binding)? {
        c.sender_fence
    } else {crate::requalification::sender_fence(db, c)?};
    if fence != c.sender_fence {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    clock_current(db, c)?;
    let mut result = json!({
        "profileRef":policy()["profileRef"],"contractVersion":VERSION,
        "policyDigest":protocol::hash_bytes(POLICY.as_bytes()),"buildDigest":executable_digest()?,
        "installationId":installation,"principalRef":work::r(c,&c.principal),"logicalClientRef":work::r(c,&c.logical_client),
        "bindingRef":work::r(c,&registration.binding),"bindingRevision":binding_revision.to_string(),
        "bindingDigest":protocol::hash_bytes(&canonical(&body)?),"admission":admission,"desiredMode":desired,
        "environmentRef":environment,"contextEpoch":crate::context_s3::epoch(db,c,&work)?.to_string(),
        "environmentNotAfter":body["environmentNotAfter"],
        "workRef":work::r(c,&work),"workRevision":work_revision.to_string(),"commitment":commitment,
        "workContractDigest":protocol::hash_bytes(&canonical(&contract)?),"operation":registration.operation,
        "domainMode":mode,"domainRevision":revision.to_string(),
        "writerEpoch":c.writer_generation.to_string(),"senderFence":fence.to_string(),
        "egressRef":registration.egress_ref,"sourceAccountRef":registration.source_account_ref,
        "providerContractRef":registration.provider_contract_ref,"enabledFeatures":[]
    });
    if registration.operation == ORIGINAL_QUERY
        && prepare_required(db, c, &registration.binding)?
        && crate::purchase_s2::frozen(db, c, &work)?
    {
        let digest = committed_handoff_digest(db, c, &registration.binding, &work, &body)?
            .ok_or("COMBINATION_UNSUPPORTED")?;
        let account = registration
            .source_account_ref
            .as_deref()
            .ok_or("COMBINATION_UNSUPPORTED")?;
        let originals = original_purchase_attempts(db, c, &work, account)?;
        result["originalDisposition"] =
            json!({"continuationManifestDigest":digest,"attempts":originals});
    }
    Ok(result)
}

fn original_purchase_attempts(
    db: &Connection,
    c: &VerifiedContext,
    work_id: &str,
    account: &str,
) -> Result<Vec<Value>> {
    let mut statement = db
        .prepare(
            "SELECT a.action_id,t.attempt_id,t.mapped_digest FROM attempts t
         JOIN actions a USING(tenant_id,domain_id,action_id)
         WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.work_id=?3 AND t.purpose='EXECUTE'
         AND json_extract(CAST(a.body AS TEXT),'$.sourceAccountRef.objectId')=?4
         ORDER BY a.action_id,t.attempt_id",
        )
        .map_err(work::sql)?;
    let attempts = statement.query_map(params![c.tenant,c.domain,work_id,account], |row| {
        let action: String = row.get(0)?;
        let attempt: String = row.get(1)?;
        let digest: String = row.get(2)?;
        Ok(json!({"actionRef":work::r(c,&action),"attemptRef":work::r(c,&attempt),"mappedDigest":digest}))
    }).map_err(work::sql)?.collect::<rusqlite::Result<Vec<_>>>().map_err(work::sql)?;
    if attempts.is_empty() {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    Ok(attempts)
}

fn clock_current(db: &Connection, c: &VerifiedContext) -> Result<()> {
    crate::requalification::instant(&c.now)?;
    let watermark: Option<String> = db
        .query_row(
            "SELECT watermark_utc FROM clock_observed WHERE tenant_id=?1 AND domain_id=?2",
            params![c.tenant, c.domain],
            |row| row.get(0),
        )
        .optional()
        .map_err(work::sql)?;
    if watermark.is_some_and(|instant| c.now < instant) {
        return Err("TIME_UNTRUSTED".into());
    }
    Ok(())
}

fn proof(registration: &Registration) -> Result<Proof> {
    let value =
        crate::requalification::pinned(&registration.manifest_path, &registration.manifest_sha256)?;
    if value.as_object().map(|obj| obj.len()) != Some(2) {
        return Err("INVALID_PROOF".into());
    }
    let mut bytes = b"agentos-v40-combination/1\0".to_vec();
    bytes.extend_from_slice(&canonical(&value["statement"])?);
    use crate::federation_messages::unhex;
    VerifyingKey::from_bytes(&unhex::<32>(&registration.issuer_public_key_hex)?)
        .map_err(|_| "INVALID_PROOF_SIGNATURE")?
        .verify_strict(
            &bytes,
            &Signature::from_bytes(&unhex::<64>(work::text(&value, "signature")?)?),
        )
        .map_err(|_| "INVALID_PROOF_SIGNATURE")?;
    serde_json::from_value(value["statement"].clone()).map_err(|_| "INVALID_PROOF".into())
}

pub(crate) fn negotiate(
    db: &Connection,
    c: &VerifiedContext,
    installation: &str,
    offer: &Value,
    (binding, operation): (&str, &str),
    registrations: &[Registration],
    consumer: Option<&str>,
) -> Result<Value> {
    let refusal = || json!({"reasonCode":"COMBINATION_UNSUPPORTED"});
    crate::runtime_state::current(db, c, "reference.negotiate")?;
    if canonical(offer)?.len() > FRAME_LIMIT
        || !schemas().0.is_valid(offer)
        || ![
            "supportedContracts",
            "requiredGuarantees",
            "optionalFeatures",
        ]
        .iter()
        .all(|name| sorted_strings(&offer[name]))
    {
        return Err("INVALID_CONTRACT".into());
    }
    if !offer["supportedContracts"]
        .as_array()
        .unwrap()
        .contains(&json!(VERSION))
    {
        return Ok(refusal());
    }
    let visible = crate::actions::binding(db, c, binding).is_ok_and(|(work, ..)| {
        crate::authority::write_work(db, c, &work, "reference.negotiate").is_ok()
    });
    if !visible {
        return Ok(json!({"reasonCode":"NOT_VISIBLE"}));
    }
    let mut matches = registrations
        .iter()
        .filter(|entry| entry.binding == binding && entry.operation == operation);
    let Some(registration) = matches.next() else {
        return Ok(refusal());
    };
    if matches.next().is_some() {
        return Err("INVALID_HOST_CONFIGURATION".into());
    }
    if operation == PURCHASE {
        let Some(consumer) = consumer else {
            return Ok(refusal());
        };
        if registration.egress_ref.as_deref() != Some(consumer)
            || !cut_owner_matches(db, c, consumer)?
        {
            return Ok(refusal());
        }
    }
    match qualified(
        db,
        c,
        installation,
        registration,
        offer["requiredGuarantees"].as_array().unwrap(),
    ) {
        Ok((proof, actual)) => Ok(json!({
            "bindingRef":actual["bindingRef"],"contractVersion":VERSION,
            "qualificationRef":work::r(c,&proof.qualification_ref),"enabledFeatures":[]
        })),
        Err(error) if error == "NOT_VISIBLE" => Ok(json!({"reasonCode":"NOT_VISIBLE"})),
        Err(_) => Ok(refusal()),
    }
}

fn qualified(
    db: &Connection,
    c: &VerifiedContext,
    installation: &str,
    registration: &Registration,
    extra: &[Value],
) -> Result<(Proof, Value)> {
    let refusal = || Err("COMBINATION_UNSUPPORTED".into());
    let operation = &policy()["operations"][&registration.operation];
    let Some(modes) = operation["modes"].as_array() else {
        return refusal();
    };
    let actual = basis(db, c, installation, registration)?;
    if registration.operation == PURCHASE
        && crate::purchase_s2::frozen(db, c, work::id(&actual, "workRef")?)?
    {
        return refusal();
    }
    if !modes.contains(&actual["domainMode"]) {
        return refusal();
    }
    if actual["environmentNotAfter"]
        .as_str()
        .is_some_and(|expiry| expiry <= c.now.as_str())
    {
        return refusal();
    }
    if matches!(
        registration.operation.as_str(),
        "RISK_REVIEW" | "PURCHASE_EXECUTE" | "SERVICE_INFERENCE"
    ) && (actual["commitment"] != "ACCEPTED"
        || actual["desiredMode"] != "RUN"
        || !matches!(actual["admission"].as_str(), Some("PREPARING" | "ACTIVE")))
    {
        return refusal();
    }
    let endpoint_present = |name: &Value| {
        match name.as_str() {
            Some("egress_ref") => registration.egress_ref.as_deref(),
            Some("source_account_ref") => registration.source_account_ref.as_deref(),
            Some("provider_contract_ref") => registration.provider_contract_ref.as_deref(),
            _ => None,
        }
        .is_some_and(|reference| !reference.is_empty())
    };
    if !operation["requiredEndpoints"]
        .as_array()
        .unwrap()
        .iter()
        .all(endpoint_present)
    {
        return refusal();
    }
    let Ok(proof) = proof(registration) else {
        return refusal();
    };
    if proof.kind != "COMBINATION_QUALIFIED"
        || proof.basis != actual
        || crate::requalification::instant(&proof.valid_from).is_err()
        || crate::requalification::instant(&proof.valid_until).is_err()
        || !(proof.valid_from <= c.now && c.now < proof.valid_until)
        || !valid_id(&proof.qualification_ref)
    {
        return refusal();
    }
    let mut names = BTreeSet::new();
    if !proof
        .guarantees
        .iter()
        .all(|entry| names.insert(&entry.name))
    {
        return refusal();
    }
    let required = operation["requiredGuarantees"]
        .as_array()
        .unwrap()
        .iter()
        .chain(extra);
    if !required.into_iter().all(|name| {
        proof.guarantees.iter().any(|entry| {
            name.as_str() == Some(&entry.name)
                && entry.state == "SUPPORTED"
                && !entry.evidence_refs.is_empty()
                && entry.evidence_refs.iter().all(|e| valid_id(e))
                && ["PREPARE", "ACTIVATE", "CONSUME"]
                    .iter()
                    .all(|phase| entry.phases.contains(*phase))
        })
    }) {
        return refusal();
    }
    Ok((proof, actual))
}

fn valid_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}

pub(crate) fn install(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS reference_purchase_attempts (
           tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, attempt_id TEXT NOT NULL,
           work_id TEXT NOT NULL, principal TEXT NOT NULL, logical_client TEXT NOT NULL,
           manifest_sha256 TEXT NOT NULL, guard_digest TEXT NOT NULL,
           PRIMARY KEY (tenant_id, domain_id, attempt_id)
         ) STRICT;
         CREATE INDEX IF NOT EXISTS reference_purchase_work
         ON reference_purchase_attempts (tenant_id, domain_id, work_id);
         CREATE TABLE IF NOT EXISTS reference_purchase_cut_owner (
           tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, logical_client_id TEXT NOT NULL,
           PRIMARY KEY (tenant_id, domain_id)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS reference_purchase_preparations (
           tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, binding_id TEXT NOT NULL,
           work_id TEXT NOT NULL, identity BLOB NOT NULL, confirmation_manifest TEXT NOT NULL,
           activation_manifest TEXT,
           PRIMARY KEY (tenant_id, domain_id, binding_id)
         ) STRICT;
         CREATE INDEX IF NOT EXISTS reference_purchase_prepared_work
         ON reference_purchase_preparations (tenant_id, domain_id, work_id);
         CREATE TABLE IF NOT EXISTS reference_prepare_projections (
           tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, binding_id TEXT NOT NULL,
           body BLOB NOT NULL, PRIMARY KEY (tenant_id, domain_id, binding_id)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS reference_purchase_prepare_dispatches (
           tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, binding_id TEXT NOT NULL,
           work_id TEXT NOT NULL, dispatch_id TEXT NOT NULL, manifest_sha256 TEXT,
           causal_seq INTEGER NOT NULL, body BLOB NOT NULL,
           PRIMARY KEY (tenant_id, domain_id, binding_id)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS reference_purchase_launches (
           tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, dispatch_id TEXT NOT NULL,
           binding_id TEXT NOT NULL, manifest_sha256 TEXT NOT NULL,
           PRIMARY KEY (tenant_id, domain_id, dispatch_id)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS reference_original_disposition_runs (
           tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, binding_id TEXT NOT NULL,
           PRIMARY KEY (tenant_id, domain_id, binding_id)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS reference_purchase_start_denials (
           tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, dispatch_id TEXT NOT NULL,
           binding_id TEXT NOT NULL, terminal_digest TEXT,
           PRIMARY KEY (tenant_id, domain_id, dispatch_id)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS reference_continuation_bases (
           tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, continuation_id TEXT NOT NULL,
           ledger BLOB NOT NULL, basis_digest BLOB NOT NULL,
           PRIMARY KEY (tenant_id, domain_id, continuation_id)
         ) STRICT;
         CREATE TABLE IF NOT EXISTS reference_purchase_withdrawals (
           tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, work_id TEXT NOT NULL,
           manifest_sha256 TEXT NOT NULL, cut_id TEXT NOT NULL,
           PRIMARY KEY (tenant_id, domain_id, work_id, manifest_sha256)
         ) STRICT;",
    )
    .map_err(work::sql)
}

pub(crate) fn cut_sender(db: &Connection, c: &VerifiedContext, permission: &str) -> Result<()> {
    crate::runtime_state::current(db, c, permission)?;
    if c.sender_fence != crate::requalification::sender_fence(db, c)? {
        return Err("SENDER_FENCED".into());
    }
    if !cut_owner_matches(db, c, &c.logical_client)? {
        return Err("REFERENCE_COVERAGE_UNPROVEN".into());
    }
    Ok(())
}

fn cut_owner_matches(db: &Connection, c: &VerifiedContext, consumer: &str) -> Result<bool> {
    let pinned: Option<String> = db.query_row(
        "SELECT logical_client_id FROM reference_purchase_cut_owner WHERE tenant_id=?1 AND domain_id=?2",
        params![c.tenant, c.domain], |row| row.get(0),
    ).optional().map_err(work::sql)?;
    if let Some(pinned) = pinned {
        return Ok(pinned == consumer);
    }
    // Previous grants did not persist their covered receiver. Do not guess
    // its identity from a configuration that may already have changed.
    let historical: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM reference_purchase_attempts WHERE tenant_id=?1 AND domain_id=?2)",
        params![c.tenant, c.domain], |row| row.get(0),
    ).map_err(work::sql)?;
    Ok(!historical)
}

fn require_cut_coverage(
    db: &Connection,
    c: &VerifiedContext,
    entry: &Registration,
    consumer: Option<&str>,
) -> Result<()> {
    if let Some(consumer) = consumer
        && entry.egress_ref.as_deref() == Some(consumer)
        && cut_owner_matches(db, c, consumer)?
    {
        return Ok(());
    }
    Err("REFERENCE_COVERAGE_UNPROVEN".into())
}

pub(crate) fn cut_ack_basis(
    db: &Connection,
    c: &VerifiedContext,
    witness: &Value,
) -> Result<(String, String)> {
    cut_sender(db, c, "outbox.ack:S2_CUT")?;
    let id = work::text(witness, "cutId")?;
    if !valid_id(id)
        || witness.as_object().map(|fields| fields.len()) != Some(4)
        || witness["senderFence"] != c.sender_fence.to_string()
    {
        return Err("INVALID_CUT_WITNESS".into());
    }
    let body: Vec<u8> = db.query_row(
        "SELECT body FROM outbox WHERE tenant_id=?1 AND domain_id=?2 AND message_id=?3 AND destination='S2_CUT'",
        params![c.tenant, c.domain, id], |row| row.get(0),
    ).optional().map_err(work::sql)?.ok_or("NOT_VISIBLE")?;
    let cut: crate::egress::Cut = serde_json::from_slice(&body).map_err(|_| "INVALID_CUT")?;
    let digest = protocol::hash_bytes(&body);
    if witness["cutDigest"] != digest
        || protocol::quantity(work::text(witness, "minimumEpoch")?)?
            < protocol::quantity(&cut.epoch)?
    {
        return Err("INVALID_CUT_WITNESS".into());
    }
    Ok((id.into(), digest))
}

fn withdrawal(
    db: &Connection,
    c: &VerifiedContext,
    work: &str,
    manifest: &str,
) -> Result<Option<String>> {
    db.query_row(
        "SELECT cut_id FROM reference_purchase_withdrawals
         WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND manifest_sha256=?4",
        params![c.tenant, c.domain, work, manifest],
        |row| row.get(0),
    )
    .optional()
    .map_err(work::sql)
}

/// Called in the B writer transaction. The attempt selects an already-pinned proof.
pub(crate) fn withdraw_purchase(
    db: &Connection,
    c: &VerifiedContext,
    attempt: &str,
) -> Result<Value> {
    const PERMISSION: &str = "reference.qualification.withdraw";
    crate::runtime_state::current(db, c, PERMISSION)?;
    if !valid_id(attempt) {
        return Err("INVALID_CONTRACT".into());
    }
    let (work, manifest): (String, String) = db
        .query_row(
            "SELECT work_id,manifest_sha256 FROM reference_purchase_attempts
         WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3",
            params![c.tenant, c.domain, attempt],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(work::sql)?
        .ok_or("NOT_VISIBLE")?;
    crate::authority::write_work(db, c, &work, PERMISSION).map_err(|_| "NOT_VISIBLE")?;
    clock_current(db, c)?;
    let receipt = |cut: &str| {
        json!({
            "state":"WITHDRAWN","workRef":work::r(c,&work),"cutRef":work::r(c,cut)
        })
    };
    if let Some(cut) = withdrawal(db, c, &work, &manifest)? {
        return Ok(receipt(&cut));
    }
    let cut = crate::purchase_s2::freeze_qualification(db, c, &work)?;
    let result = receipt(&cut.cut_id);
    db.execute(
        "INSERT INTO reference_purchase_withdrawals VALUES (?1,?2,?3,?4,?5)",
        params![c.tenant, c.domain, work, manifest, cut.cut_id],
    )
    .map_err(work::sql)?;
    let seq: i64 = db.query_row(
        "UPDATE domain_state SET commit_seq=commit_seq+1 WHERE tenant_id=?1 AND domain_id=?2 RETURNING commit_seq",
        params![c.tenant, c.domain], |row| row.get(0),
    ).map_err(work::sql)?;
    let fact = json!({
        "eventType":"ReferencePurchaseQualificationWithdrawn","attemptRef":work::r(c,attempt),
        "manifestSha256":manifest,"result":result,"admittedAt":c.now,
        "logicalClientRef":work::r(c,&c.logical_client),"writerGeneration":c.writer_generation.to_string()
    });
    db.execute(
        "INSERT INTO facts VALUES(?1,?2,?3,0,?4,?5,?6)",
        params![
            c.tenant,
            c.domain,
            seq,
            format!("reference-withdrawal:{seq}"),
            c.principal,
            canonical(&fact)?
        ],
    )
    .map_err(work::sql)?;
    db.execute(
        "INSERT INTO clock_observed VALUES(?1,?2,?3) ON CONFLICT(tenant_id,domain_id)
         DO UPDATE SET watermark_utc=max(watermark_utc,excluded.watermark_utc)",
        params![c.tenant, c.domain, c.now],
    )
    .map_err(work::sql)?;
    Ok(result)
}

const REFERENCE_WRITES: [&str; 5] = [
    "AdmitAttempt",
    "ConfirmEnvironment",
    "ActivateBinding",
    "PrepareContinuation",
    "CommitContinuation",
];

pub(crate) fn write_availability() -> Result<Value> {
    let schema = parse_strict(COMMAND.as_bytes())?;
    let names = schema["properties"]["payloadType"]["enum"]
        .as_array()
        .ok_or("INVALID_CONTRACT")?;
    let mut operations = serde_json::Map::new();
    for name in names {
        let name = name.as_str().ok_or("INVALID_CONTRACT")?;
        let state = if name == "QueryOriginalResult" {
            "READ_ONLY"
        } else if REFERENCE_WRITES.contains(&name) {
            "CONDITIONAL"
        } else {
            "COMBINATION_UNSUPPORTED"
        };
        operations.insert(name.into(), json!(state));
    }
    Ok(json!({"contractVersion":VERSION,"operations":operations}))
}

pub(crate) fn validate_write(command: &Value, size: usize) -> Result<()> {
    if size > FRAME_LIMIT
        || command["payloadType"] == "QueryOriginalResult"
        || !schemas().1.is_valid(command)
    {
        return Err("INVALID_CONTRACT".into());
    }
    if !command["payloadType"]
        .as_str()
        .is_some_and(|name| REFERENCE_WRITES.contains(&name))
    {
        protocol::command_fingerprint(command)?;
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    Ok(())
}

pub(crate) fn owns_result(db: &Connection, c: &VerifiedContext, request: &str) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS (SELECT 1 FROM command_results r
         JOIN facts f ON f.tenant_id=r.tenant_id AND f.domain_id=r.domain_id AND f.commit_seq=r.commit_seq AND f.event_index=0
         WHERE r.tenant_id=?1 AND r.domain_id=?2 AND r.logical_client_id=?3 AND r.request_id=?4 AND f.principal=?5)",
        params![c.tenant, c.domain, c.logical_client, request, c.principal],
        |row| row.get(0),
    ).map_err(work::sql)
}

fn registration<'a>(entries: &'a [Registration], binding: &str) -> Result<&'a Registration> {
    operation_registration(entries, binding, PURCHASE)
}

fn operation_registration<'a>(
    entries: &'a [Registration],
    binding: &str,
    operation: &str,
) -> Result<&'a Registration> {
    let mut entries = entries
        .iter()
        .filter(|entry| entry.operation == operation && entry.binding == binding);
    let entry = entries.next().ok_or("COMBINATION_UNSUPPORTED")?;
    if entries.next().is_some() {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    Ok(entry)
}

fn original_disposition_run(db: &Connection, c: &VerifiedContext, binding: &str) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM reference_original_disposition_runs
         WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3)",
        params![c.tenant, c.domain, binding],
        |row| row.get(0),
    )
    .map_err(work::sql)
}

pub(crate) fn require_execution_binding(
    db: &Connection,
    c: &VerifiedContext,
    binding: &str,
) -> Result<()> {
    if original_disposition_run(db, c, binding)? || original_disposition_policy::is_target(db,c,binding)? {
        return Err("ORIGINAL_DISPOSITION_ONLY".into());
    }
    Ok(())
}

fn qualified_launch<'a>(
    db: &Connection,
    c: &VerifiedContext,
    installation: &str,
    entries: &'a [Registration],
    binding: &str,
    original_only: bool,
) -> Result<(&'a Registration, Proof)> {
    let operation = if original_only {
        ORIGINAL_QUERY
    } else {
        PURCHASE
    };
    let entry = operation_registration(entries, binding, operation)?;
    let (proof, actual) = qualified(db, c, installation, entry, &[])?;
    if original_only && actual.get("originalDisposition").is_none() {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    Ok((entry, proof))
}

fn requires_reference(
    db: &Connection,
    c: &VerifiedContext,
    entries: &[Registration],
    work: &str,
    binding: &str,
) -> Result<bool> {
    if entries
        .iter()
        .any(|entry| entry.operation == PURCHASE && entry.binding == binding)
    {
        return Ok(true);
    }
    db.query_row(
        "SELECT EXISTS (SELECT 1 FROM reference_purchase_attempts
         WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3
         UNION ALL SELECT 1 FROM reference_purchase_preparations
         WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3
         UNION ALL SELECT 1 FROM reference_purchase_prepare_dispatches
         WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3)",
        params![c.tenant, c.domain, work],
        |row| row.get(0),
    )
    .map_err(work::sql)
}

fn prepare_manifest(
    db: &Connection,
    c: &VerifiedContext,
    binding: &str,
) -> Result<Option<Option<String>>> {
    db.query_row(
        "SELECT manifest_sha256 FROM reference_purchase_prepare_dispatches
         WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",
        params![c.tenant, c.domain, binding],
        |row| row.get(0),
    )
    .optional()
    .map_err(work::sql)
}

pub(crate) fn prepare_required(
    db: &Connection,
    c: &VerifiedContext,
    binding: &str,
) -> Result<bool> {
    Ok(prepare_manifest(db, c, binding)?.is_some())
}

pub(crate) fn hold_purchase_prepare(
    db: &Connection,
    c: &VerifiedContext,
    command: &Value,
    entries: &[Registration],
) -> Result<()> {
    if command["payloadType"] != "BindRun" {
        return Ok(());
    }
    let payload = &command["payload"];
    let work = work::id(payload, "workRef")?;
    let binding = protocol::object_id("binding", &[work::text(payload, "runId")?, "0"]);
    let dispatch = protocol::object_id("prepare", &[&binding]);
    if !requires_reference(db, c, entries, work, &binding)? {
        return Ok(());
    }
    if !crate::purchase_s2::profile(db, c, work)? {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    db.execute(
        "INSERT INTO reference_purchase_prepare_dispatches
         SELECT ?1,?2,?3,?4,?5,NULL,commit_seq+1,?6 FROM domain_state
         WHERE tenant_id=?1 AND domain_id=?2",
        params![
            c.tenant,
            c.domain,
            binding,
            work,
            dispatch,
            canonical(payload)?
        ],
    )
    .map_err(work::sql)?;
    Ok(())
}

pub(crate) fn release_purchase_prepare(
    db: &Connection,
    c: &VerifiedContext,
    installation: &str,
    entries: &[Registration],
    binding: &str,
    requested_dispatch: &str,
) -> Result<Value> {
    crate::runtime_state::current(db, c, "environment.confirm")?;
    let (work, _, admission, mode, dispatch, environment, _) =
        crate::actions::binding(db, c, binding).map_err(|_| "NOT_VISIBLE")?;
    crate::authority::write_work(db, c, &work, "environment.confirm").map_err(|_| "NOT_VISIBLE")?;
    if dispatch != requested_dispatch
        || admission != "PREPARING"
        || mode != "RUN"
        || environment.is_some()
    {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    let stored = prepare_manifest(db, c, binding)?.ok_or("REFERENCE_QUALIFICATION_REQUIRED")?;
    crate::continuation::startup_guard(db, c, binding, None)?;
    let original_only = crate::purchase_s2::frozen(db, c, &work)?;
    let (entry, _) = qualified_launch(db, c, installation, entries, binding, original_only)?;
    if original_disposition_policy::guard_target(db,c,installation,binding,entries)?.is_none() {
        crate::authority::business_deadline(db, c, &work)?;
    }
    if !crate::authority::allowed(db, c)? {
        return Err("DOMAIN_EXECUTION_DENIED".into());
    }
    if let Some(stored) = stored {
        if stored != entry.manifest_sha256 {
            return Err("COMBINATION_UNSUPPORTED".into());
        }
    } else {
        let moved = db
            .execute(
                "INSERT INTO outbox(tenant_id,domain_id,message_id,causal_seq,destination,body)
                 SELECT tenant_id,domain_id,dispatch_id,causal_seq,'SUPERVISOR',body
                 FROM reference_purchase_prepare_dispatches WHERE tenant_id=?1 AND domain_id=?2
                 AND binding_id=?3 AND dispatch_id=?4 AND manifest_sha256 IS NULL",
                params![c.tenant, c.domain, binding, dispatch],
            )
            .map_err(work::sql)?;
        if moved != 1 {
            return Err("EVIDENCE_REQUIRED".into());
        }
        if original_only {
            db.execute(
                "INSERT INTO reference_original_disposition_runs VALUES(?1,?2,?3)",
                params![c.tenant, c.domain, binding],
            )
            .map_err(work::sql)?;
        }
        db.execute(
            "UPDATE reference_purchase_prepare_dispatches SET manifest_sha256=?4
             WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",
            params![c.tenant, c.domain, binding, entry.manifest_sha256],
        )
        .map_err(work::sql)?;
    }
    Ok(json!({"prepareDispatchId":dispatch,"bindingRef":work::r(c,binding)}))
}

fn prepare_projection(
    db: &Connection,
    c: &VerifiedContext,
    binding: &str,
) -> Result<Option<Vec<u8>>> {
    db.query_row(
        "SELECT body FROM reference_prepare_projections
         WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",
        params![c.tenant, c.domain, binding],
        |row| row.get(0),
    )
    .optional()
    .map_err(work::sql)
}

fn require_projected_manifest(
    db: &Connection,
    c: &VerifiedContext,
    binding: &str,
    work: &str,
    request: &Value,
) -> Result<()> {
    let context: Vec<u8> = db
        .query_row(
            "SELECT m.body FROM runtime_contexts m JOIN work_items w
           ON w.tenant_id=m.tenant_id AND w.domain_id=m.domain_id AND w.work_id=m.work_id
          AND w.contract_revision=m.contract_revision
         WHERE m.tenant_id=?1 AND m.domain_id=?2 AND m.work_id=?3 AND m.manifest_id=?4",
            params![c.tenant, c.domain, work, work::text(request, "manifest")?],
            |row| row.get(0),
        )
        .optional()
        .map_err(work::sql)?
        .ok_or("EVIDENCE_REQUIRED")?;
    let context = parse_strict(&context)?;
    if request["digest"] != protocol::typed_digest("CONTEXT_MANIFEST", &context)?
        || work::text(&context, "expiry")? <= c.now.as_str()
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    crate::context_s3::require_current(db, c, work, &context)?;
    crate::continuation::startup_guard(db, c, binding, Some(&context))
}

fn committed_handoff_digest(
    db: &Connection,
    c: &VerifiedContext,
    binding: &str,
    work: &str,
    body: &Value,
) -> Result<Option<Value>> {
    let link = &body["continuation"];
    if link.get("handoffBasis").is_none() {
        return Ok(None);
    }
    let stored: Option<(String, Vec<u8>)> = db.query_row(
        "SELECT r.manifest_digest,r.body FROM continuation_targets t JOIN continuation_records r
           ON r.tenant_id=t.tenant_id AND r.domain_id=t.domain_id AND r.continuation_id=t.link_id
          AND r.old_binding_id=t.old_binding_id
         WHERE t.tenant_id=?1 AND t.domain_id=?2 AND t.new_binding_id=?3
           AND t.old_binding_id=?4 AND t.link_id=?5 AND r.state='COMMITTED'",
        params![c.tenant,c.domain,binding,work::id(link,"oldBindingRef")?,work::id(link,"manifestRef")?],
        |row| Ok((row.get(0)?,row.get(1)?)),
    ).optional().map_err(work::sql)?;
    let (expected, bytes) = stored.ok_or("CONTINUATION_STALE")?;
    let manifest = parse_strict(&bytes)?;
    let digest = protocol::typed_digest("CONTINUATION_MANIFEST", &manifest)?;
    if digest["hex"] != expected
        || manifest["workRef"] != work::r(c, work)
        || manifest["targetContextManifestRef"] != link["targetContextManifestRef"]
        || work::text(&manifest, "validUntil")? <= c.now.as_str()
    {
        return Err("CONTINUATION_STALE".into());
    }
    Ok(Some(digest))
}

pub(crate) fn record_prepare_projection(
    db: &Connection,
    c: &VerifiedContext,
    request: &Value,
) -> Result<Value> {
    crate::runtime_state::current(db, c, "reference.prepare.attest")?;
    if request.as_object().map(|fields| fields.len()) != Some(5) {
        return Err("INVALID_CONTRACT".into());
    }
    let binding = work::text(request, "binding")?;
    let dispatch = work::text(request, "dispatch")?;
    let receipt_id = work::text(request, "receipt")?;
    work::text(request, "manifest")?;
    let (work, _, admission, desired, original, environment, binding_body) =
        crate::actions::binding(db, c, binding).map_err(|_| "NOT_VISIBLE")?;
    crate::authority::write_work(db, c, &work, "environment.confirm").map_err(|_| "NOT_VISIBLE")?;
    if original != dispatch {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let receipt = c
        .environment_receipts
        .get(receipt_id)
        .ok_or("EVIDENCE_REQUIRED")?;
    if receipt.binding_id != binding
        || receipt.prepare_dispatch != dispatch
        || receipt.profile != "DEV_SYNTHETIC"
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let body = json!({
        "request":request,"environmentRef":work::r(c,&receipt.environment_id),"notAfter":receipt.not_after,
        "principalRef":work::r(c,&c.principal),"logicalClientRef":work::r(c,&c.logical_client)
    });
    let bytes = canonical(&body)?;
    let witness = protocol::object_id("prepare-projection", &[dispatch]);
    let result = json!({"witnessRef":work::r(c,&witness),"prepareDispatchRef":work::r(c,dispatch)});
    if let Some(previous) = prepare_projection(db, c, binding)? {
        return if previous == bytes {
            Ok(result)
        } else {
            Err("IDEMPOTENCY_CONFLICT".into())
        };
    }
    if admission != "PREPARING"
        || desired != "RUN"
        || environment.is_some()
        || receipt.not_after <= c.now
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    match prepare_manifest(db, c, binding)? {
        Some(Some(_)) => {}
        None if !requires_reference(db, c, &[], &work, binding)?
            && committed_handoff_digest(db, c, binding, &work, &binding_body)?.is_some()
            && crate::hetero::recheck(db, c, binding)?
                .is_some_and(|p| p["executionMode"] == "HOSTED_ENGINE") =>
        {
            let queued: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM outbox WHERE tenant_id=?1 AND domain_id=?2 AND message_id=?3 AND destination='SUPERVISOR')",
                params![c.tenant,c.domain,dispatch], |row| row.get(0),
            ).map_err(work::sql)?;
            if !queued {
                return Err("EVIDENCE_REQUIRED".into());
            }
        }
        _ => return Err("EVIDENCE_REQUIRED".into()),
    }
    clock_current(db, c)?;
    require_projected_manifest(db, c, binding, &work, request)?;
    db.execute(
        "INSERT INTO reference_prepare_projections VALUES (?1,?2,?3,?4)",
        params![c.tenant, c.domain, binding, bytes],
    )
    .map_err(work::sql)?;
    Ok(result)
}

pub(crate) fn check_start_projection(
    db: &Connection,
    c: &VerifiedContext,
    binding: &str,
    manifest: &Value,
) -> Result<()> {
    if let Some(stored) = prepare_projection(db, c, binding)? {
        if parse_strict(&stored)?["request"]["digest"]
            != protocol::typed_digest("CONTEXT_MANIFEST", manifest)?
        {
            return Err("CONTEXT_REVOKED".into());
        }
        let (work, _, _, _, _, _, body) = crate::actions::binding(db, c, binding)?;
        committed_handoff_digest(db, c, binding, &work, &body)?;
    }
    Ok(())
}

pub(crate) fn phase_basis(
    db: &Connection,
    c: &VerifiedContext,
    installation: &str,
    entries: &[Registration],
    binding: &str,
    kind: &str,
) -> Result<Value> {
    let confirming = kind == "ConfirmEnvironment";
    let permission = crate::actions::permission(kind).ok_or("DENIED")?;
    crate::runtime_state::current(db, c, permission)?;
    let (work, binding_revision, admission, desired, dispatch, environment, body) =
        crate::actions::binding(db, c, binding).map_err(|_| "DENIED")?;
    crate::authority::write_work(db, c, &work, permission)?;
    let handoff = committed_handoff_digest(db, c, binding, &work, &body)?;
    let protected = requires_reference(db, c, entries, &work, binding)?;
    if handoff.is_none() && (confirming || !protected) {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    let (mode, domain_revision): (String, i64) = db
        .query_row(
            "SELECT mode,revision FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
            params![c.tenant, c.domain],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(work::sql)?;
    let (commitment, work_revision, _) = work::work(db, c, &work)?;
    let narrow=original_disposition_policy::guard_target(db,c,installation,binding,entries)?.is_some();
    if (!narrow && mode != "SERVING") || (!narrow && commitment != "ACCEPTED") || admission != "PREPARING" || desired != "RUN"
    {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    let projected = prepare_projection(db, c, binding)?.ok_or("EVIDENCE_REQUIRED")?;
    let projected = parse_strict(&projected)?;
    let projected_environment = work::id(&projected, "environmentRef")?;
    if work::text(&projected, "notAfter")? <= c.now.as_str()
        || projected["request"]["dispatch"] != dispatch
        || if confirming {
            environment.is_some()
        } else {
            environment.as_deref() != Some(projected_environment)
                || projected["request"]["receipt"] != body["appliedReceiptRef"]["objectId"]
                || projected["notAfter"] != body["environmentNotAfter"]
        }
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    require_projected_manifest(db, c, binding, &work, &projected["request"])?;
    let (qualification, qualification_revision) = if protected {
        let (entry, proof) = qualified_launch(
            db,
            c,
            installation,
            entries,
            binding,
            original_disposition_run(db, c, binding)?,
        )?;
        if !confirming {
            let previous = preparation(db, c, binding)?.ok_or("EVIDENCE_REQUIRED")?;
            previous.require_current(entry, &proof)?;
            if previous.activation_manifest.is_some() {
                return Err("EVIDENCE_REQUIRED".into());
            }
        }
        (
            protocol::object_id("reference-qualification", &[&entry.manifest_sha256]),
            0,
        )
    } else {
        if !crate::hetero::recheck(db, c, binding)?
            .is_some_and(|p| p["executionMode"] == "HOSTED_ENGINE")
        {
            return Err("COMBINATION_UNSUPPORTED".into());
        }
        db.query_row(
            "SELECT qualification_id,adopted_revision FROM engine_binding_profiles
             WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",
            params![c.tenant, c.domain, binding],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(work::sql)?
    };
    let version =
        |id: &str, revision: i64| json!({"ref":work::r(c,id),"revision":revision.to_string()});
    let epoch = crate::context_s3::epoch(db, c, &work)?;
    let mut result = json!({
        "targetRef":work::r(c,&work),
        "payload":{
            "bindingRef":work::r(c,binding),"prepareDispatchRef":work::r(c,&dispatch),
            "environmentEpoch":"0","contextEpoch":epoch.to_string()
        },
        "expectedVersions":{
            "domain":version(&c.domain,domain_revision),
            "binding":version(binding,binding_revision),
            "control":version(&work,work_revision),
            "context":version(work::text(&projected["request"],"manifest")?,epoch),
            "environment":version(projected_environment,0)
        }
    });
    if confirming {
        result["payload"]["manifestDigest"] = handoff.ok_or("EVIDENCE_REQUIRED")?;
        result["payload"]["contextProjectionWitnessRef"] =
            work::r(c, &protocol::object_id("prepare-projection", &[&dispatch]));
        result["payload"]["appliedReceiptRef"] =
            work::r(c, work::text(&projected["request"], "receipt")?);
    } else {
        result["payload"]["confirmationRef"] =
            work::r(c, &protocol::object_id("confirmation", &[binding]));
        result["expectedVersions"]["qualification"] =
            version(&qualification, qualification_revision);
    }
    Ok(result)
}

pub(crate) fn execute_phase(
    db: &Connection,
    c: &VerifiedContext,
    command: &Value,
    installation: &str,
    entries: &[Registration],
) -> Result<Value> {
    let binding = work::id(&command["payload"], "bindingRef")?;
    let expected = phase_basis(
        db,
        c,
        installation,
        entries,
        binding,
        work::text(command, "payloadType")?,
    )?;
    if command["targetRef"] != expected["targetRef"] {
        return Err("INVALID_CONTRACT".into());
    }
    if command["expectedVersions"] != expected["expectedVersions"]
        || command["payload"] != expected["payload"]
    {
        return Err("VERSION_CONFLICT".into());
    }
    guard_purchase_phase(db, c, command, installation, entries)?;
    crate::actions::execute_with_reference(db, command, c, entries)
}

struct Preparation {
    identity: Vec<u8>,
    activation_manifest: Option<String>,
}

fn preparation(db: &Connection, c: &VerifiedContext, binding: &str) -> Result<Option<Preparation>> {
    db.query_row(
        "SELECT identity,activation_manifest FROM reference_purchase_preparations
         WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",
        params![c.tenant, c.domain, binding],
        |row| {
            Ok(Preparation {
                identity: row.get(0)?,
                activation_manifest: row.get(1)?,
            })
        },
    )
    .optional()
    .map_err(work::sql)
}

fn proof_identity(entry: &Registration, proof: &Proof) -> Result<Vec<u8>> {
    let mut identity = json!({
        "issuer":entry.issuer_public_key_hex,"qualificationRef":proof.qualification_ref,
        "egressRef":entry.egress_ref,"sourceAccountRef":entry.source_account_ref,
        "contextEpoch":proof.basis["contextEpoch"]
    });
    if entry.operation == ORIGINAL_QUERY {
        identity["originalDisposition"] = proof.basis["originalDisposition"].clone();
    }
    canonical(&identity)
}

impl Preparation {
    fn require_current(&self, entry: &Registration, proof: &Proof) -> Result<()> {
        if self.identity == proof_identity(entry, proof)? {
            return Ok(());
        }
        let confirmed = parse_strict(&self.identity).map_err(|_| "EVIDENCE_REQUIRED")?;
        let epoch = confirmed["contextEpoch"]
            .as_str()
            .ok_or("EVIDENCE_REQUIRED")?;
        if proof.basis["contextEpoch"] != epoch {
            return Err("CONTEXT_REVOKED".into());
        }
        Err("COMBINATION_UNSUPPORTED".into())
    }
}

/// B records each phase with the legacy environment transition in the same savepoint.
pub(crate) fn guard_purchase_phase(
    db: &Connection,
    c: &VerifiedContext,
    command: &Value,
    installation: &str,
    entries: &[Registration],
) -> Result<()> {
    let kind = work::text(command, "payloadType")?;
    let confirming = match kind {
        "ConfirmEnvironment" => true,
        "ActivateBinding" => false,
        _ => return Ok(()),
    };
    let binding = work::id(&command["payload"], "bindingRef")?;
    let work: String = db.query_row(
        "SELECT work_id FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",
        params![c.tenant, c.domain, binding],
        |row| row.get(0),
    ).optional().map_err(work::sql)?.ok_or("DENIED")?;
    let permission = crate::actions::permission(kind).ok_or("DENIED")?;
    crate::authority::write_work(db, c, &work, permission)?;
    let narrow=original_disposition_policy::guard_target(db,c,installation,binding,entries)?.is_some();
    if narrow != (command["extensionId"]==original_disposition_policy::EXTENSION) {
        return Err("ORIGINAL_DISPOSITION_ONLY".into());
    }
    if command["extensionId"] != VERSION && !narrow
        && crate::reference_continuation::enhanced_target(db, c, binding)?
    {
        return Err("REFERENCE_CONTINUATION_REQUIRED".into());
    }
    let (_, _, _, _, _, environment, body) = crate::actions::binding(db, c, binding)?;
    if let Some(stored) = prepare_projection(db, c, binding)? {
        let stored = parse_strict(&stored)?;
        let payload = if confirming {
            &command["payload"]
        } else {
            &body
        };
        let receipt_id = work::id(payload, "appliedReceiptRef")?;
        let receipt = c
            .environment_receipts
            .get(receipt_id)
            .ok_or("EVIDENCE_REQUIRED")?;
        if stored["request"]["receipt"] != receipt_id
            || stored["environmentRef"] != work::r(c, &receipt.environment_id)
            || stored["notAfter"] != receipt.not_after
        {
            return Err("EVIDENCE_REQUIRED".into());
        }
        require_projected_manifest(db, c, binding, &work, &stored["request"])?;
        committed_handoff_digest(db, c, binding, &work, &body)?;
    }
    if !requires_reference(db, c, entries, &work, binding)? {
        return Ok(());
    }
    if !crate::purchase_s2::profile(db, c, &work)? {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    let (entry, proof) = qualified_launch(
        db,
        c,
        installation,
        entries,
        binding,
        original_disposition_run(db, c, binding)?,
    )?;
    let prior = preparation(db, c, binding)?;
    if confirming {
        if let Some(original) = prepare_manifest(db, c, binding)?
            && original.as_deref() != Some(&entry.manifest_sha256)
        {
            return Err("COMBINATION_UNSUPPORTED".into());
        }
        if prior.is_some() || environment.is_some() {
            return Err("VERSION_CONFLICT".into());
        }
        db.execute(
            "INSERT INTO reference_purchase_preparations VALUES(?1,?2,?3,?4,?5,?6,NULL)",
            params![
                c.tenant,
                c.domain,
                binding,
                work,
                proof_identity(entry, &proof)?,
                entry.manifest_sha256
            ],
        )
        .map_err(work::sql)?;
    } else {
        let prior = prior.ok_or("REFERENCE_QUALIFICATION_REQUIRED")?;
        if prior.activation_manifest.is_some() {
            return Err("COMBINATION_UNSUPPORTED".into());
        }
        prior.require_current(entry, &proof)?;
        let receipt = c
            .environment_receipts
            .get(work::id(&body, "appliedReceiptRef")?)
            .ok_or("EVIDENCE_REQUIRED")?;
        if environment.as_deref() != Some(&receipt.environment_id)
            || body["environmentNotAfter"] != receipt.not_after
        {
            return Err("EVIDENCE_REQUIRED".into());
        }
        db.execute(
            "UPDATE reference_purchase_preparations SET activation_manifest=?4
             WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",
            params![c.tenant, c.domain, binding, entry.manifest_sha256],
        )
        .map_err(work::sql)?;
    }
    Ok(())
}

fn check_activated(
    db: &Connection,
    c: &VerifiedContext,
    binding: &str,
    entry: &Registration,
    proof: &Proof,
) -> Result<()> {
    if let Some(prepared) = preparation(db, c, binding)? {
        if prepared.activation_manifest.is_none() {
            return Err("COMBINATION_UNSUPPORTED".into());
        }
        prepared.require_current(entry, proof)?;
    }
    Ok(())
}

pub(crate) fn guard_purchase_launch(
    db: &Connection,
    c: &VerifiedContext,
    installation: &str,
    entries: &[Registration],
    binding: &str,
    dispatch: &str,
    claiming: bool,
) -> Result<()> {
    original_disposition_policy::guard_target(db,c,installation,binding,entries)?;
    let (work, _, admission, _, _, environment, body) = crate::actions::binding(db, c, binding)?;
    if !requires_reference(db, c, entries, &work, binding)? {
        return Ok(());
    }
    let (entry, proof) = qualified_launch(
        db,
        c,
        installation,
        entries,
        binding,
        original_disposition_run(db, c, binding)?,
    )?;
    let prepared = preparation(db, c, binding)?.ok_or("REFERENCE_QUALIFICATION_REQUIRED")?;
    if admission != "ACTIVE" || prepared.activation_manifest.is_none() {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    // A launch with an old, unbound confirmation must use the existing
    // qualification-denial path so the original dispatch can be stopped.
    prepared.require_current(entry, &proof).map_err(|reason| {
        if reason == "EVIDENCE_REQUIRED" {
            "REFERENCE_QUALIFICATION_REQUIRED".into()
        } else {
            reason
        }
    })?;
    let receipt = c
        .environment_receipts
        .get(work::id(&body, "appliedReceiptRef")?)
        .ok_or("EVIDENCE_REQUIRED")?;
    if environment.as_deref() != Some(&receipt.environment_id)
        || body["environmentNotAfter"] != receipt.not_after
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    if claiming {
        db.execute(
            "INSERT INTO reference_purchase_launches VALUES(?1,?2,?3,?4,?5)",
            params![c.tenant, c.domain, dispatch, binding, entry.manifest_sha256],
        )
        .map_err(work::sql)?;
    } else {
        let original: Option<String> = db
            .query_row(
                "SELECT manifest_sha256 FROM reference_purchase_launches
             WHERE tenant_id=?1 AND domain_id=?2 AND dispatch_id=?3 AND binding_id=?4",
                params![c.tenant, c.domain, dispatch, binding],
                |row| row.get(0),
            )
            .optional()
            .map_err(work::sql)?;
        if original.as_deref() != Some(&entry.manifest_sha256) {
            return Err("COMBINATION_UNSUPPORTED".into());
        }
    }
    Ok(())
}

/// Expiry of the purchase qualification that governed this launch, read only
/// after `recheck_purchase_launch` accepted the same proof.
pub(crate) fn purchase_until(db:&Connection,c:&VerifiedContext,installation:&str,entries:&[Registration],
    binding:&str,dispatch:&str) -> Result<Option<String>> {
    let (work,_,_,_,_,_,_)=crate::actions::binding(db,c,binding)?;
    if !requires_reference(db,c,entries,&work,binding)? { return Ok(None); }
    let (_,proof)=qualified_launch(db,c,installation,entries,binding,original_disposition_run(db,c,binding)?)?;
    Ok(Some(proof.valid_until))
}

pub(crate) fn recheck_purchase_launch(
    db: &Connection,
    c: &VerifiedContext,
    installation: &str,
    entries: &[Registration],
    binding: &str,
    dispatch: &str,
) -> Result<()> {
    let denied: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM reference_purchase_start_denials
         WHERE tenant_id=?1 AND domain_id=?2 AND dispatch_id=?3 AND binding_id=?4)",
            params![c.tenant, c.domain, dispatch, binding],
            |row| row.get(0),
        )
        .map_err(work::sql)?;
    if denied {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    let result = guard_purchase_launch(db, c, installation, entries, binding, dispatch, false);
    if matches!(
        result.as_ref().err().map(String::as_str),
        Some("COMBINATION_UNSUPPORTED" | "REFERENCE_QUALIFICATION_REQUIRED")
    ) {
        record_purchase_start_denial(db, c, binding, dispatch)?;
    }
    result
}

pub(crate) fn original_disposition(
    db: &Connection,
    c: &VerifiedContext,
    installation: &str,
    entries: &[Registration],
    binding: &str,
    dispatch: &str,
    attempt: &str,
) -> Result<Value> {
    crate::runtime_state::current(db, c, "supervisor.start")?;
    let owned: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM runtime_launches l
         JOIN reference_original_disposition_runs r USING(tenant_id,domain_id,binding_id)
         WHERE l.tenant_id=?1 AND l.domain_id=?2 AND l.binding_id=?3 AND l.dispatch_id=?4
         AND l.logical_client_id=?5 AND l.state IN ('INTENT','RUNNING'))",
            params![c.tenant, c.domain, binding, dispatch, c.logical_client],
            |row| row.get(0),
        )
        .map_err(work::sql)?;
    if !owned {
        return Err("NOT_VISIBLE".into());
    }
    if let Some(proof)=original_disposition_policy::guard_target(db,c,installation,binding,entries)? {
        if proof["basis"]["scope"]["executeAttemptRef"]!=work::r(c,attempt) {return Err("NOT_VISIBLE".into());}
    }
    guard_purchase_launch(db, c, installation, entries, binding, dispatch, false)?;
    let (_, proof) = qualified_launch(db, c, installation, entries, binding, true)?;
    let original = proof.basis["originalDisposition"]["attempts"]
        .as_array()
        .ok_or("EVIDENCE_REQUIRED")?
        .iter()
        .find(|original| original["attemptRef"] == work::r(c, attempt))
        .ok_or("NOT_VISIBLE")?;
    Ok(json!({"actionRef":original["actionRef"],"attemptRef":original["attemptRef"]}))
}

pub(crate) fn record_purchase_start_denial(
    db: &Connection,
    c: &VerifiedContext,
    binding: &str,
    dispatch: &str,
) -> Result<bool> {
    db.execute(
        "INSERT OR IGNORE INTO reference_purchase_start_denials
         SELECT l.tenant_id,l.domain_id,l.dispatch_id,l.binding_id,NULL
         FROM reference_purchase_launches p JOIN runtime_launches l USING(tenant_id,domain_id,dispatch_id,binding_id)
         WHERE l.tenant_id=?1 AND l.domain_id=?2 AND l.dispatch_id=?3 AND l.binding_id=?4
         AND l.logical_client_id=?5 AND l.state='INTENT'",
        params![c.tenant, c.domain, dispatch, binding, c.logical_client],
    ).map_err(work::sql)?;
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM reference_purchase_start_denials d
         JOIN runtime_launches l USING(tenant_id,domain_id,dispatch_id,binding_id)
         WHERE l.tenant_id=?1 AND l.domain_id=?2 AND l.dispatch_id=?3 AND l.binding_id=?4
         AND l.logical_client_id=?5 AND l.state='INTENT')",
        params![c.tenant, c.domain, dispatch, binding, c.logical_client],
        |row| row.get(0),
    )
    .map_err(work::sql)
}

pub(crate) fn reconcile_purchase_start(
    db: &Connection,
    c: &VerifiedContext,
    binding: &str,
    prepare: &str,
    payload: &Value,
    witness: &Value,
) -> Result<bool> {
    let denial: Option<(String, String, Option<String>)> = db.query_row(
        "SELECT d.dispatch_id,l.logical_client_id,d.terminal_digest FROM reference_purchase_start_denials d
         JOIN runtime_launches l USING(tenant_id,domain_id,dispatch_id,binding_id)
         WHERE d.tenant_id=?1 AND d.domain_id=?2 AND d.binding_id=?3",
        params![c.tenant, c.domain, binding], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
    ).optional().map_err(work::sql)?;
    let Some((dispatch, client, prior)) = denial else {
        return if witness.get("purchaseStop").is_some() {
            Err("EVIDENCE_REQUIRED".into())
        } else {
            Ok(false)
        };
    };
    if client != c.logical_client || witness["startDispatchId"] != dispatch {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let stop = &witness["purchaseStop"];
    let receipt = &stop["receipt"];
    let pid = receipt["pid"].as_u64().ok_or("EVIDENCE_REQUIRED")?;
    let creation = work::text(receipt, "creationTime")?;
    let before_create = stop["stage"] == "BEFORE_CREATE";
    let outcome_matches = if before_create {
        payload["observation"] == "NOT_STARTED"
            && payload.get("nativeRef").is_none()
            && receipt["state"] == "STOPPED_BEFORE_START"
            && pid == 0
            && creation == "0"
            && witness["neverStarted"] == true
    } else {
        stop["stage"] == "BEFORE_RESUME"
            && payload["observation"] == "EXITED"
            && receipt["state"] == "EXITED"
            && pid > 0
            && protocol::quantity(creation)? > 0
            && witness["processIdentity"] == json!({"pid":pid.to_string(),"creationTime":creation})
            && witness["neverStarted"] == false
    };
    let digest = protocol::hash_bytes(&canonical(stop)?);
    let expected = work::r(c, &format!("purchase-launch-exit-{digest}"));
    if !outcome_matches
        || stop["prepareDispatchId"] != prepare
        || payload["exitEvidenceRef"] != expected
        || payload.get("result").is_some()
        || receipt["jobZeroActive"] != true
        || receipt["cleanupComplete"] != true
        || receipt["activeProcesses"] != 0
        || witness["jobZeroActive"] != true
        || witness["cleanupComplete"] != true
        || witness["inflightStartCleared"] != true
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    if prior.as_deref().is_some_and(|value| value != digest) {
        return Err("DISPUTED".into());
    }
    if prior.is_none() {
        let current: Option<i64> = db.query_row(
            "SELECT source_revision FROM runtime_run_heads WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",
            params![c.tenant, c.domain, binding], |row| row.get(0),
        ).optional().map_err(work::sql)?;
        if work::qty(payload, "sourceRevision")? <= current.unwrap_or(0) {
            return Err("VERSION_CONFLICT".into());
        }
    }
    db.execute(
        "UPDATE reference_purchase_start_denials SET terminal_digest=?4
         WHERE tenant_id=?1 AND domain_id=?2 AND dispatch_id=?3 AND terminal_digest IS NULL",
        params![c.tenant, c.domain, dispatch, digest],
    )
    .map_err(work::sql)?;
    Ok(true)
}

pub(crate) fn pending_purchase_stops(db: &Connection, c: &VerifiedContext) -> Result<Value> {
    crate::runtime_state::current(db, c, "run.observe")?;
    let mut query = db
        .prepare(
            "SELECT d.dispatch_id,d.binding_id,b.prepare_dispatch,b.work_id
         FROM reference_purchase_start_denials d
         JOIN runtime_launches l USING(tenant_id,domain_id,dispatch_id,binding_id)
         JOIN run_bindings b USING(tenant_id,domain_id,binding_id)
         WHERE d.tenant_id=?1 AND d.domain_id=?2 AND l.logical_client_id=?3
         AND d.terminal_digest IS NULL ORDER BY d.dispatch_id",
        )
        .map_err(work::sql)?;
    let rows = query
        .query_map(params![c.tenant, c.domain, c.logical_client], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })
        .map_err(work::sql)?;
    let mut pending = Vec::new();
    for row in rows {
        let (dispatch, binding, prepare, work) = row.map_err(work::sql)?;
        if crate::authority::write_work(db, c, &work, "run.observe").is_ok() {
            pending.push(json!({"dispatch":dispatch,"binding":binding,"prepare":prepare}));
            if pending.len() == 16 {
                break;
            }
        }
    }
    Ok(json!(pending))
}

pub(crate) fn guard_legacy(
    db: &Connection,
    c: &VerifiedContext,
    command: &Value,
    entries: &[Registration],
) -> Result<()> {
    if command["payloadType"] == "AdmitAttempt" && command["payload"]["purpose"] == "EXECUTE" {
        let (work, binding, ..) =
            authorize_purchase_action(db, c, work::id(&command["payload"], "actionRef")?)?;
        if requires_reference(db, c, entries, &work, &binding)? {
            return Err("REFERENCE_QUALIFICATION_REQUIRED".into());
        }
    }
    Ok(())
}

fn authorize_purchase_action(
    db: &Connection,
    c: &VerifiedContext,
    action: &str,
) -> Result<(String, String)> {
    let (work, binding): (String, String) = db.query_row(
        "SELECT work_id,binding_id FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3",
        params![c.tenant, c.domain, action],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional().map_err(work::sql)?.ok_or("DENIED")?;
    crate::authority::write_work(db, c, &work, "attempt.admit")?;
    Ok((work, binding))
}

pub(crate) fn execute_purchase(
    db: &Connection,
    c: &VerifiedContext,
    command: &Value,
    installation: &str,
    entries: &[Registration],
    consumer: Option<&str>,
) -> Result<Value> {
    let p = &command["payload"];
    let action = work::id(p, "actionRef")?;
    let (work, binding) = authorize_purchase_action(db, c, action)?;
    let (_, _, _, _, spec) = crate::recovery::action(db, c, action)?;
    if p["bindingRef"] != work::r(c, &binding)
        || p.get("occurrenceRef")
            .is_some_and(|occurrence| occurrence != &spec["occurrenceRef"])
    {
        return Err("INVALID_CONTRACT".into());
    }
    let entry = registration(entries, &binding)?;
    require_cut_coverage(db, c, entry, consumer)?;
    let (proof, basis) = qualified(db, c, installation, entry, &[])?;
    check_activated(db, c, &binding, entry, &proof)?;
    let (guard, _) =
        crate::purchase_s2::admission(db, c, &work, &spec)?.ok_or("COMBINATION_UNSUPPORTED")?;
    let account = entry
        .source_account_ref
        .as_deref()
        .ok_or("COMBINATION_UNSUPPORTED")?;
    if spec["sourceAccountRef"] != work::r(c, account)
        || p["executionEpoch"] != guard["epoch"]
        || p["contextEpoch"] != basis["contextEpoch"]
        || p["dependencySetDigest"]["hex"] != guard["dependencyDigest"]
    {
        return Err("DEPENDENCY_STALE".into());
    }
    let mut bounded = c.clone();
    bounded.send_not_after = bounded.send_not_after.min(proof.valid_until);
    let result = work::execute(db, command, &bounded)?;
    db.execute(
        "INSERT OR IGNORE INTO reference_purchase_cut_owner VALUES (?1,?2,?3)",
        params![
            c.tenant,
            c.domain,
            consumer.ok_or("REFERENCE_COVERAGE_UNPROVEN")?
        ],
    )
    .map_err(work::sql)?;
    db.execute(
        "INSERT INTO reference_purchase_attempts VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        params![
            c.tenant,
            c.domain,
            work::text(p, "attemptId")?,
            work,
            c.principal,
            c.logical_client,
            entry.manifest_sha256,
            protocol::hash_bytes(&canonical(&guard)?)
        ],
    )
    .map_err(work::sql)?;
    Ok(result)
}

pub(crate) fn recheck_purchase(
    db: &Connection,
    c: &VerifiedContext,
    grant: &crate::egress::SendGrant,
    installation: &str,
    entries: &[Registration],
    consumer: Option<&str>,
    original: impl FnOnce(&str, &str) -> Result<VerifiedContext>,
) -> Result<()> {
    if grant.purpose != "EXECUTE" {
        return Ok(());
    }
    let action: bool = db.query_row(
        "SELECT EXISTS (SELECT 1 FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3)",
        params![c.tenant, c.domain, grant.attempt_id], |row| row.get(0),
    ).map_err(work::sql)?;
    if !action {
        return Ok(());
    }
    let (work, binding, _, _, spec) = crate::recovery::action(db, c, &grant.subject_id)?;
    let record: Option<(String, String, String, String)> = db.query_row(
        "SELECT principal,logical_client,manifest_sha256,guard_digest FROM reference_purchase_attempts
         WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3 AND work_id=?4",
        params![c.tenant, c.domain, grant.attempt_id, work],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    ).optional().map_err(work::sql)?;
    let Some((principal, client, manifest, guard_digest)) = record else {
        return if requires_reference(db, c, entries, &work, &binding)? {
            Err("REFERENCE_QUALIFICATION_REQUIRED".into())
        } else {
            Ok(())
        };
    };
    let entry = registration(entries, &binding)?;
    if entry.manifest_sha256 != manifest || entry.egress_ref.as_deref() != Some(&c.logical_client) {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    require_cut_coverage(db, c, entry, consumer)?;
    let author = original(&principal, &client)?;
    let (proof, _) = qualified(db, &author, installation, entry, &[])?;
    check_activated(db, &author, &binding, entry, &proof)?;
    let authority_end =
        crate::authority::execute_until(db, &author, &work, &binding, "attempt.admit")?;
    let (guard, dependency_end) = crate::purchase_s2::protected_send_basis(db, &author, &work, &spec)?
        .ok_or("COMBINATION_UNSUPPORTED")?;
    if grant.not_after > proof.valid_until
        || grant.not_after > authority_end
        || grant.not_after > dependency_end
        || grant.not_after > author.send_not_after
        || protocol::hash_bytes(&canonical(&guard)?) != guard_digest
    {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    Ok(())
}

pub(crate) fn original(db: &Connection, c: &VerifiedContext, command: &Value) -> Result<Value> {
    crate::runtime_state::current(db, c, "reference.result.read")?;
    if canonical(command)?.len() > FRAME_LIMIT
        || !schemas().1.is_valid(command)
        || command["payloadType"] != "QueryOriginalResult"
    {
        return Err("INVALID_CONTRACT".into());
    }
    protocol::command_fingerprint(command)?;
    let request = work::text(command, "requestId")?;
    let p = &command["payload"];
    let invisible = || json!({"requestId":request,"reasonCode":"NOT_VISIBLE"});
    if !scope(c, &command["targetRef"])
        || !scope(c, &p["originalTargetRef"])
        || command
            .get("correlationRef")
            .is_some_and(|reference| !scope(c, reference))
        || p["originalClientRef"] != work::r(c, &c.logical_client)
    {
        return Ok(invisible());
    }
    if work::text(command, "deadline")? <= c.now.as_str() {
        return Err("DEADLINE_EXCEEDED".into());
    }
    let original = work::text(p, "originalRequestId")?;
    let row: Option<(Vec<u8>, String, bool)> = db.query_row(
        "SELECT i.canonical_body,r.status,r.retired FROM command_inbox i
         JOIN command_results r USING (tenant_id,domain_id,logical_client_id,request_id)
         JOIN facts f ON f.tenant_id=r.tenant_id AND f.domain_id=r.domain_id AND f.commit_seq=r.commit_seq AND f.event_index=0
         WHERE r.tenant_id=?1 AND r.domain_id=?2 AND r.logical_client_id=?3 AND r.request_id=?4 AND f.principal=?5",
        params![c.tenant,c.domain,c.logical_client,original,c.principal],
        |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
    ).optional().map_err(work::sql)?;
    let Some((body, state, retired)) = row else {
        return Ok(invisible());
    };
    if parse_strict(&body)?["targetRef"] != p["originalTargetRef"] {
        return Ok(invisible());
    }
    let reference = protocol::object_id("command-result", &[&c.logical_client, original]);
    let mut result = json!({"requestId":request,"state":state,"resultRef":work::r(c,&reference)});
    if retired {
        result["state"] = json!("REJECTED");
        result["reasonCode"] = json!("RESULT_RETIRED");
    }
    Ok(result)
}
#[path = "original_disposition.rs"]
pub(crate) mod original_disposition_policy;
