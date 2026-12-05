//! DEV fixed-source proof verifier. Registrations are private Host configuration,
//! never command data. The opaque result cannot be deserialized from a witness.
use crate::{
    VerifiedContext, canonical, parse_strict,
    protocol::{hash_bytes, quantity, typed_digest},
};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::OnceLock,
};
type Result<T> = std::result::Result<T, String>;
const SCOPE: &str = "synthetic-account:PURCHASE_SUBMIT";
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceRegistration {
    pub source_database: String,
    pub manifest_path: String,
    pub manifest_sha256: String,
    pub exit_receipts: Vec<PinnedFile>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedFile {
    pub path: String,
    pub sha256: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Manifest {
    version: String,
    tenant_id: String,
    authority_domain: String,
    source_account: String,
    effect_scope: String,
    time_window: Value,
    senders: Vec<Sender>,
    entries: Vec<Entry>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Sender {
    pid: String,
    instance_nonce: String,
    source_fence: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Entry {
    original_identity_ref: Value,
    action_spec: Value,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Exit {
    version: String,
    pid: String,
    instance_nonce: String,
    wait_completed: bool,
    profile: String,
}
#[derive(Clone)]
pub struct VerifiedRecoveryProof {
    pub(crate) tenant: String,
    pub(crate) domain: String,
    pub(crate) generation: i64,
    pub(crate) verified_at: String,
    pub(crate) window: Value,
    pub(crate) entries: Vec<ProvenEntry>,
    pub(crate) digest: String,
    pub(crate) evidence: Value,
}
#[derive(Clone)]
pub(crate) struct ProvenEntry {
    pub identity: Value,
    pub digest: Value,
    pub work: String,
    pub key: String,
    pub amount: i64,
    pub outcome: &'static str,
}

/// Source/exit verification alone cannot authorize B to adopt a negative fact.
/// Reconcile must call this in its current B transaction before any imports or
/// quarantine release. The registered manifest cannot choose B's read set.
pub(crate) fn require_authority_coverage(
    db: &Connection,
    c: &VerifiedContext,
    proof: &VerifiedRecoveryProof,
) -> Result<()> {
    if proof.tenant != c.tenant || proof.domain != c.domain
        || proof.generation != c.writer_generation || proof.verified_at != c.now
        || !c.permissions.contains("incident.prove")
    { return Err("EVIDENCE_REQUIRED".into()); }
    authority_coverage(db, &c.tenant, &c.domain, &proof.evidence)
}

fn authority_coverage(db:&Connection,tenant:&str,domain:&str,evidence:&Value)->Result<()> {
    crate::first_send_absence::typed_schema(db)?;
    let closed=quantity(evidence["sourceFence"].as_str().ok_or("EVIDENCE_REQUIRED")?)?;
    if evidence["sourceGateClosed"]!=true || closed<=0 { return Err("OLD_SENDER_NOT_FENCED".into()); }
    let senders:Vec<Sender>=serde_json::from_value(evidence["manifest"]["senders"].clone()).map_err(|_|"EVIDENCE_REQUIRED")?;
    let declared=senders.iter().map(|s|quantity(&s.source_fence)).collect::<Result<BTreeSet<_>>>()?;
    if declared.is_empty() || declared.iter().any(|f|*f<=0 || *f>=closed) { return Err("OLD_SENDER_NOT_FENCED".into()); }
    // A missing Action must not cause its original EXECUTE to disappear from
    // the scope join. Keep quarantine rather than invent an Action or sender.
    let orphan:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM attempts p WHERE p.tenant_id=?1 AND p.domain_id=?2 AND p.purpose='EXECUTE' AND NOT EXISTS(SELECT 1 FROM actions a WHERE a.tenant_id=p.tenant_id AND a.domain_id=p.domain_id AND a.action_id=p.action_id))",rusqlite::params![tenant,domain],|r|r.get(0)).map_err(|e|e.to_string())?;
    if orphan { return Err("EVIDENCE_REQUIRED".into()); }
    let mut statement=db.prepare("SELECT action_id,body FROM actions WHERE tenant_id=?1 AND domain_id=?2").map_err(|e|e.to_string())?;
    let actions=statement.query_map(rusqlite::params![tenant,domain],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Vec<u8>>(1)?))).map_err(|e|e.to_string())?;
    for action in actions {
        let (action,raw)=action.map_err(|e|e.to_string())?;
        let spec=parse_strict(&raw).map_err(|_|"EVIDENCE_REQUIRED")?;
        if spec["sourceAccountRef"]["objectId"]!="synthetic-account" || spec["businessConflictRef"]["effectScope"]!=SCOPE { continue; }
        let (fences,typed)=crate::first_send_absence::exposure_fences(db,tenant,domain,&action)?;
        if fences.iter().any(|f|*f>=closed || !declared.contains(f)) { return Err("INCOMPLETE_SENDER_COVERAGE".into()); }
        // The draft typed ledger binds the old closed owner identity. It does
        // not yet anchor the newly authorized D PID/creation-time/nonce. A
        // manifest PID matching an old owner is not that missing provenance.
        // Retain quarantine until a B-anchored actual sender chain exists.
        if typed { return Err("FIRST_SEND_INCIDENT_SENDER_PROVENANCE_REQUIRED".into()); }
    }
    Ok(())
}

#[cfg(test)]
#[path = "recovery_proof_coverage_tests.rs"]
mod coverage_tests;
fn read_pinned(path: &str, expected: &str) -> Result<Value> {
    let p = Path::new(path);
    if p.metadata().map_err(|_| "EVIDENCE_REQUIRED")?.len() > crate::protocol::MAX_FRAME as u64 {
        return Err("PROOF_CAPACITY".into());
    }
    let bytes = std::fs::read(p).map_err(|_| "EVIDENCE_REQUIRED")?;
    if hash_bytes(&bytes) != expected {
        return Err("PROOF_DIGEST_MISMATCH".into());
    }
    parse_strict(&bytes)
}
fn reference(v: &Value, c: &VerifiedContext) -> Result<String> {
    let o = v.as_object().ok_or("INVALID_PROOF")?;
    if o.len() != 3 || v["tenantId"] != c.tenant || v["authorityDomain"] != c.domain {
        return Err("PROOF_SCOPE_MISMATCH".into());
    }
    v["objectId"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .map(str::to_owned)
        .ok_or("INVALID_PROOF".into())
}
fn check_references(v: &Value, c: &VerifiedContext) -> Result<()> {
    match v {
        Value::Object(o) => {
            if o.contains_key("objectId") {
                reference(v, c)?;
            }
            for value in o.values() {
                check_references(value, c)?;
            }
        }
        Value::Array(a) => {
            for value in a {
                check_references(value, c)?;
            }
        }
        _ => {}
    }
    Ok(())
}
fn spec_validator() -> &'static jsonschema::Validator {
    static SCHEMA: OnceLock<jsonschema::Validator> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        let mut schema: Value =
            serde_json::from_str(include_str!("../contracts/commands.schema.json"))
                .expect("schema");
        schema.as_object_mut().unwrap().remove("oneOf");
        schema["$ref"] = json!("#/$defs/ActionSpec");
        jsonschema::validator_for(&schema).expect("ActionSpec schema")
    })
}
fn source_schema(db: &Connection) -> Result<BTreeMap<String, String>> {
    db.prepare("SELECT name,sql FROM sqlite_master WHERE type IN('table','trigger') AND name NOT LIKE 'sqlite_%' AND sql IS NOT NULL ORDER BY name").map_err(|_|"UNQUALIFIED_SOURCE_SCHEMA")?.query_map([],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|"UNQUALIFIED_SOURCE_SCHEMA")?.collect::<std::result::Result<_,_>>().map_err(|_|"UNQUALIFIED_SOURCE_SCHEMA".into())
}
pub fn verify_registered(
    reg: &SourceRegistration,
    c: &VerifiedContext,
) -> Result<VerifiedRecoveryProof> {
    if !c.permissions.contains("incident.prove") {
        return Err("DENIED".into());
    }
    let raw = read_pinned(&reg.manifest_path, &reg.manifest_sha256)?;
    let manifest_body = raw.clone();
    let m: Manifest = serde_json::from_value(raw).map_err(|_| "INVALID_PROOF")?;
    if m.version != "incident-proof-1"
        || m.tenant_id != c.tenant
        || m.authority_domain != c.domain
        || m.source_account != "synthetic-account"
        || m.effect_scope != SCOPE
    {
        return Err("PROOF_SCOPE_MISMATCH".into());
    }
    if m.time_window.as_object().map(|o| o.len()) != Some(2)
        || !m.time_window["notBefore"].is_string()
        || !m.time_window["notAfter"].is_string()
        || m.time_window["notBefore"].as_str().unwrap() > c.now.as_str()
        || m.time_window["notAfter"].as_str().unwrap() <= c.now.as_str()
    {
        return Err("PROOF_EXPIRED".into());
    }
    if m.entries.is_empty()
        || m.entries.len() > 128
        || m.senders.is_empty()
        || m.senders.len() > 128
        || reg.exit_receipts.len() != m.senders.len()
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let mut expected = BTreeSet::new();
    let mut max_fence = 0;
    for sender in &m.senders {
        if quantity(&sender.pid)? <= 0
            || sender.instance_nonce.len() != 64
            || !sender.instance_nonce.bytes().all(|b| b.is_ascii_hexdigit())
            || !expected.insert((sender.pid.clone(), sender.instance_nonce.clone()))
        {
            return Err("INVALID_PROOF".into());
        }
        let source_fence = quantity(&sender.source_fence)?;
        if source_fence <= 0 {
            return Err("INVALID_PROOF".into());
        }
        max_fence = max_fence.max(source_fence);
    }
    let mut exits = BTreeSet::new();
    let mut exit_bodies = Vec::new();
    for file in &reg.exit_receipts {
        let body = read_pinned(&file.path, &file.sha256)?;
        let e: Exit = serde_json::from_value(body.clone()).map_err(|_| "INVALID_PROOF")?;
        exit_bodies.push(body);
        if e.version != "owned-egress-exit-1"
            || !e.wait_completed
            || e.profile != "FIXED_EGRESS_NO_CHILDREN"
            || !exits.insert((e.pid, e.instance_nonce))
        {
            return Err("OLD_SENDER_NOT_FENCED".into());
        }
    }
    if exits != expected {
        return Err("OLD_SENDER_NOT_FENCED".into());
    }
    let path = std::fs::canonicalize(&reg.source_database).map_err(|_| "EVIDENCE_REQUIRED")?;
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|_| "SOURCE_PROOF_UNAVAILABLE")?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN")
        .map_err(|_| "SOURCE_PROOF_UNAVAILABLE")?;
    static SOURCE_SCHEMA: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    let expected = SOURCE_SCHEMA.get_or_init(|| {
        let db = Connection::open_in_memory().expect("schema memory");
        db.execute_batch(include_str!("../contracts/source.sql"))
            .expect("source DDL");
        source_schema(&db).expect("source schema")
    });
    if &source_schema(&db)? != expected {
        return Err("UNQUALIFIED_SOURCE_SCHEMA".into());
    }
    let integrity: String = db
        .query_row("PRAGMA quick_check", [], |r| r.get(0))
        .map_err(|_| "SOURCE_PROOF_UNAVAILABLE")?;
    let (fence, closed): (i64, bool) = db
        .query_row("SELECT fence,closed FROM gate WHERE id=1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .map_err(|_| "SOURCE_PROOF_UNAVAILABLE")?;
    if integrity != "ok" || !closed || max_fence <= 0 || fence <= max_fence {
        return Err("SOURCE_NOT_FENCED".into());
    }
    let orders: BTreeMap<String, (String, i64)> = db
        .prepare("SELECT business_key,parameters_digest,total_minor FROM orders LIMIT 129")
        .map_err(|_| "SOURCE_PROOF_UNAVAILABLE")?
        .query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))))
        .map_err(|_| "SOURCE_PROOF_UNAVAILABLE")?
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| "SOURCE_PROOF_UNAVAILABLE")?;
    let requests: BTreeSet<String> = db
        .prepare("SELECT DISTINCT business_key FROM requests LIMIT 129")
        .map_err(|_| "SOURCE_PROOF_UNAVAILABLE")?
        .query_map([], |r| r.get(0))
        .map_err(|_| "SOURCE_PROOF_UNAVAILABLE")?
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| "SOURCE_PROOF_UNAVAILABLE")?;
    let bill_rows:Vec<(String,(i64,bool,String))>=db.prepare("SELECT business_key,amount,finality,unit FROM bills WHERE dimension='PURCHASE' LIMIT 129").map_err(|_|"SOURCE_PROOF_UNAVAILABLE")?.query_map([],|r|Ok((r.get(0)?,(r.get(1)?,r.get(2)?,r.get(3)?)))).map_err(|_|"SOURCE_PROOF_UNAVAILABLE")?.collect::<std::result::Result<_,_>>().map_err(|_|"SOURCE_PROOF_UNAVAILABLE")?;
    let bill_count = bill_rows.len();
    let bills: BTreeMap<_, _> = bill_rows.into_iter().collect();
    if orders.len() > 128
        || requests.len() > 128
        || bills.len() > 128
        || bills.len() != bill_count
        || orders.keys().ne(bills.keys())
    {
        return Err("INCOMPLETE_SOURCE_COVERAGE".into());
    }
    let mut keys = BTreeSet::new();
    let mut identities = BTreeSet::new();
    let mut entries = Vec::new();
    for entry in m.entries {
        let identity = reference(&entry.original_identity_ref, c)?;
        let s = entry.action_spec;
        if !spec_validator().is_valid(&s) {
            return Err("INVALID_PROOF".into());
        }
        check_references(&s, c)?;
        crate::source::validate_purchase_totals(&s["parameters"])?;
        if s["operationContractRef"]["objectId"] != "synthetic.purchase.submit.1"
            || s["sourceAccountRef"]["objectId"] != "synthetic-account"
            || s["businessConflictRef"]["effectScope"] != SCOPE
            || s["effectDomain"] != "synthetic-purchase"
            || s["parameters"]["currency"] != "TEST_CNY_FEN"
            || s["maxExposure"]
                != json!([{"dimension":"PURCHASE","unit":"TEST_CNY_FEN","amount":s["parameters"]["totalMinor"]}])
            || s["parametersDigest"] != typed_digest("ACTION_PARAMETERS", &s["parameters"])?
        {
            return Err("PROOF_IDENTITY_MISMATCH".into());
        }
        let business = crate::source::business_identity(&s["parameters"])?;
        for k in [
            "organizationId",
            "requisitionId",
            "approvedBatchId",
            "obligationType",
        ] {
            if business[k] != s["businessConflictRef"][k] {
                return Err("PROOF_IDENTITY_MISMATCH".into());
            }
        }
        let key = crate::source::business_key(&s["parameters"])?;
        if !keys.insert(key.clone()) || !identities.insert(identity) {
            return Err("PROOF_IDENTITY_MISMATCH".into());
        }
        let amount = if let Some((digest, total)) = orders.get(&key) {
            if digest != &hash_bytes(&canonical(&s["parameters"])?)
                || *total
                    != quantity(
                        s["parameters"]["totalMinor"]
                            .as_str()
                            .ok_or("INVALID_PROOF")?,
                    )?
                || bills.get(&key) != Some(&(*total, true, "TEST_CNY_FEN".into()))
            {
                return Err("PROOF_IDENTITY_MISMATCH".into());
            }
            *total
        } else {
            0
        };
        let outcome = if orders.contains_key(&key) {
            "CONFIRMED_EFFECT"
        } else {
            "CONFIRMED_ABSENT"
        };
        entries.push(ProvenEntry {
            identity: entry.original_identity_ref,
            digest: typed_digest("ACTION_SPEC", &s)?,
            work: reference(&s["originWorkRef"], c)?,
            key,
            amount,
            outcome,
        });
    }
    if !requests.is_subset(&keys) || !orders.keys().all(|k| keys.contains(k)) {
        return Err("INCOMPLETE_SOURCE_COVERAGE".into());
    }
    let evidence = json!({"manifestSha256":reg.manifest_sha256,"manifest":manifest_body,"senderExitReceipts":exit_bodies,"exitReceiptSha256":reg.exit_receipts.iter().map(|f|f.sha256.clone()).collect::<Vec<_>>(),"sourceFence":fence.to_string(),"sourceGateClosed":true,"orders":orders,"purchaseBills":bills,"requestKeys":requests,"profile":"FIXED_SYNTHETIC_SOURCE_CLOSED"});
    Ok(VerifiedRecoveryProof {
        tenant: c.tenant.clone(),
        domain: c.domain.clone(),
        generation: c.writer_generation,
        verified_at: c.now.clone(),
        window: m.time_window,
        entries,
        digest: hash_bytes(&canonical(&evidence)?),
        evidence,
    })
}
