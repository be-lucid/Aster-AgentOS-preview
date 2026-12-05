//! Registered, C-signed local recovery qualification. No command can self-attest.
//! Ledger snapshots describe facts; adopting a proof never settles those facts.
use crate::{
    VerifiedContext, canonical, parse_strict,
    protocol::hash_bytes,
    work::{qty, sql, text},
};
use ed25519_dalek::{Signature, VerifyingKey};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params, types::ValueRef};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
type Result<T> = std::result::Result<T, String>;
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentRegistration {
    pub kind: String,
    pub database: String,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProofRegistration {
    pub manifest_path: String,
    pub manifest_sha256: String,
    pub issuer_public_key_hex: String,
    pub components: BTreeMap<String, ComponentRegistration>,
    pub exits: BTreeMap<String, crate::recovery_proof::PinnedFile>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    statement: Statement,
    signature: String,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Statement {
    version: String,
    purpose: String,
    basis: Value,
    scope: String,
    not_before: String,
    not_after: String,
    new_sender_fence: String,
    components: BTreeMap<String, Value>,
    exits: BTreeMap<String, String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Exit {
    version: String,
    role: String,
    installation_id: String,
    writer_generation: String,
    pid: String,
    instance_nonce: String,
    wait_completed: bool,
    profile: String,
    #[serde(default)]
    binding_ids: BTreeSet<String>,
}
pub(crate) fn pinned(path: &str, digest: &str) -> Result<Value> {
    let p = Path::new(path);
    if p.metadata().map_err(|_| "EVIDENCE_REQUIRED")?.len() > crate::protocol::MAX_FRAME as u64 {
        return Err("PROOF_CAPACITY".into());
    }
    let raw = std::fs::read(p).map_err(|_| "EVIDENCE_REQUIRED")?;
    if hash_bytes(&raw) != digest {
        return Err("PROOF_DIGEST_MISMATCH".into());
    }
    parse_strict(&raw)
}
pub(crate) fn instant(t: &str) -> Result<()> {
    let schema: Value = serde_json::from_str(include_str!("../contracts/commands.schema.json"))
        .map_err(|_| "INVALID_PROOF")?;
    let v = jsonschema::draft202012::options()
        .should_validate_formats(true)
        .build(&schema["$defs"]["Instant"])
        .map_err(|_| "INVALID_PROOF")?;
    if !v.is_valid(&json!(t)) {
        return Err("INVALID_PROOF_TIME".into());
    }
    Ok(())
}
pub(crate) fn signed_statement(reg: &ProofRegistration) -> Result<Value> {
    let raw = pinned(&reg.manifest_path, &reg.manifest_sha256)?;
    let fields = raw.as_object().ok_or("INVALID_PROOF")?;
    if fields.len() != 2 || !fields.contains_key("statement") || !fields.contains_key("signature") {
        return Err("INVALID_PROOF".into());
    }
    let digest = hash_bytes(&canonical(&raw["statement"])?);
    let mut bytes = b"agentos-recovery/1\0".to_vec();
    bytes.extend(crate::federation_messages::unhex::<32>(&digest)?);
    VerifyingKey::from_bytes(&crate::federation_messages::unhex::<32>(
        &reg.issuer_public_key_hex,
    )?)
    .map_err(|_| "INVALID_PROOF_SIGNATURE")?
    .verify_strict(
        &bytes,
        &Signature::from_bytes(&crate::federation_messages::unhex::<64>(text(
            &raw,
            "signature",
        )?)?),
    )
    .map_err(|_| "INVALID_PROOF_SIGNATURE")?;
    Ok(raw["statement"].clone())
}
// These fixed ASCII field names are declared in canonical key order. All cell
// values are strings or null, so compact JSON is byte-identical to JCS here.
#[derive(Serialize)]
#[serde(untagged)]
enum LedgerCell<'a> {
    Null,
    Integer { integer: String },
    Text { text: &'a str },
    Blob {
        #[serde(rename = "blobSha256")]
        blob_sha256: String,
        bytes: String,
    },
}

/// Deterministic logical contents, including schema and BLOB digests, within one
/// SQLite read transaction. Physical WAL bytes are not a logical snapshot.
pub(crate) fn snapshot(db: &Connection) -> Result<Value> {
    let mut q=db.prepare("SELECT name,sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'requalification_%' AND name NOT LIKE 'federation_recovery_%' ORDER BY name").map_err(sql)?;
    let names: Vec<(String, String)> = q
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(sql)?
        .collect::<std::result::Result<_, _>>()
        .map_err(sql)?;
    let mut tables = BTreeMap::new();
    for (name, ddl) in names {
        let identifier = name.replace('"', "\"\"");
        // C already excludes its own proof rows. Their mutations still advance
        // the PSP read-set counter; including that value would make C adoption
        // invalidate the very basis used to enter Serving. Keep its exact schema,
        // cardinality and identity, and validate every counter guard, while the
        // PSP admission read set continues to compare the full live revision.
        let mutation_counter = name == "psp_ledger_revision";
        if mutation_counter { crate::psp_ledger_stamp::snapshot(db)?; }
        let projection = if mutation_counter { "id" } else { "*" };
        let mut query = db
            .prepare(&format!("SELECT {projection} FROM \"{identifier}\" LIMIT 65537"))
            .map_err(sql)?;
        let cols = query.column_count();
        let mut cursor = query.query([]).map_err(sql)?;
        let mut rows = Vec::new();
        while let Some(row) = cursor.next().map_err(sql)? {
            if rows.len() >= 65536 {
                return Err("PROOF_CAPACITY".into());
            }
            let mut cells = Vec::with_capacity(cols);
            for i in 0..cols {
                cells.push(match row.get_ref(i).map_err(sql)? {
                    ValueRef::Null => LedgerCell::Null,
                    ValueRef::Integer(n) => LedgerCell::Integer { integer: n.to_string() },
                    ValueRef::Text(s) => LedgerCell::Text {
                        text: std::str::from_utf8(s).map_err(|_| "INVALID_LEDGER_TEXT")?,
                    },
                    ValueRef::Blob(b) => LedgerCell::Blob {
                        blob_sha256: hash_bytes(b),
                        bytes: b.len().to_string(),
                    },
                    ValueRef::Real(_) => return Err("UNSUPPORTED_LEDGER_TYPE".into()),
                });
            }
            rows.push(serde_json::to_string(&cells).map_err(|error| error.to_string())?);
        }
        rows.sort_unstable();
        let contents = serde_json::to_vec(&rows).map_err(|error| error.to_string())?;
        tables.insert(name,json!({"rows":rows.len().to_string(),"schemaSha256":hash_bytes(ddl.as_bytes()),"contentsSha256":hash_bytes(&contents)}));
    }
    let source_id: String = db
        .query_row("SELECT sqlite_source_id()", [], |r| r.get(0))
        .map_err(sql)?;
    Ok(
        json!({"sqliteSourceId":source_id,"tables":tables,"digest":hash_bytes(&canonical(&json!(tables))?)}),
    )
}
pub fn component_snapshot(reg: &ComponentRegistration) -> Result<Value> {
    let (snapshot, _) = snapshot_with_prepares(reg, &[], &[])?;
    Ok(snapshot)
}

#[derive(Default)]
struct SupervisorEvidence {
    undelivered: BTreeSet<String>,
    cleanups: BTreeMap<String, Option<String>>,
}

fn prepared_cleanup(db: &Connection, dispatch: &str) -> Result<Option<Option<String>>> {
    let (started,stopped): (bool,bool) = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM starts WHERE prepare_dispatch=?1),
                EXISTS(SELECT 1 FROM signals WHERE dispatch_id=?1)",
        [dispatch], |row| Ok((row.get(0)?,row.get(1)?)),
    ).map_err(sql)?;
    let saved: Option<(String,String,Option<String>)> = db.query_row(
        "SELECT fingerprint,state,receipt FROM dispatches WHERE dispatch_id=?1",
        [dispatch], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
    ).optional().map_err(sql)?;
    if saved.is_none() && !started && !stopped {
        return Ok(None);
    }
    let Some((fingerprint,state,Some(raw))) = saved else { return Ok(Some(None)); };
    if started || !stopped || state != "STOPPED_BEFORE_START"
        || crate::federation_messages::unhex::<32>(&fingerprint).is_err()
    {
        return Ok(Some(None));
    }
    let receipt = parse_strict(raw.as_bytes())?;
    if receipt["state"] != "STOPPED_BEFORE_START" || receipt["pid"] != 0 || receipt["creationTime"] != "0"
        || receipt["jobZeroActive"] != true || receipt["cleanupComplete"] != true || receipt["activeProcesses"] != 0
    {
        return Ok(Some(None));
    }
    let evidence = json!({"prepareDispatchId":dispatch,"fingerprint":fingerprint,"receipt":receipt});
    Ok(Some(Some(hash_bytes(&canonical(&evidence)?))))
}

fn snapshot_with_prepares(
    reg: &ComponentRegistration,
    prepares: &[(String, String)],
    confirmed: &[(String, String)],
) -> Result<(Value, SupervisorEvidence)> {
    if !matches!(
        reg.kind.as_str(),
        "D" | "SOURCE" | "PEER" | "SHARED_Q" | "SHARED_SOURCE" | "SUPERVISOR"
    ) {
        return Err("UNSUPPORTED_RECOVERY_ADAPTER".into());
    }
    let db = Connection::open_with_flags(&reg.database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|_| "COMPONENT_UNAVAILABLE")?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN")
        .map_err(sql)?;
    let ok: String = db
        .query_row("PRAGMA quick_check", [], |r| r.get(0))
        .map_err(sql)?;
    if ok != "ok" {
        return Err("COMPONENT_CORRUPT".into());
    }
    let shape = snapshot(&db)?;
    let required = match reg.kind.as_str() {
        "D" => "send_journal",
        "SOURCE" => "gate",
        "PEER" => "federation_local",
        "SHARED_Q" => "shared_claims",
        "SHARED_SOURCE" => "shared_gates",
        _ => "dispatches",
    };
    if shape["tables"].get(required).is_none() {
        return Err("RECOVERY_ADAPTER_MISMATCH".into());
    }
    let mut result = json!({"kind":reg.kind,"ledger":shape});
    if reg.kind == "SOURCE" {
        let (fence, closed): (i64, bool) = db
            .query_row("SELECT fence,closed FROM gate WHERE id=1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .map_err(sql)?;
        result["gate"] = json!({"fence":fence.to_string(),"closed":closed});
    }
    if reg.kind == "PEER" {
        let rows:Vec<Value>=db.prepare("SELECT tenant_id,domain_id,stable_authority,installation_id,authority_epoch FROM federation_local ORDER BY tenant_id,domain_id").map_err(sql)?.query_map([],|r|Ok(json!({"tenant":r.get::<_,String>(0)?,"domain":r.get::<_,String>(1)?,"stableAuthority":r.get::<_,String>(2)?,"installationId":r.get::<_,String>(3)?,"epoch":r.get::<_,i64>(4)?.to_string()}))).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
        result["identities"] = json!(rows);
    }
    let mut evidence = SupervisorEvidence::default();
    if reg.kind == "SUPERVISOR" && !(prepares.is_empty() && confirmed.is_empty())
        && result["ledger"]["tables"].get("starts").is_some()
        && result["ledger"]["tables"].get("signals").is_some()
    {
        // Use the same read transaction as the signed component snapshot.
        let mut seen = db.prepare(
            "SELECT EXISTS(SELECT 1 FROM dispatches WHERE dispatch_id=?1)
                OR EXISTS(SELECT 1 FROM starts WHERE prepare_dispatch=?1)
                OR EXISTS(SELECT 1 FROM signals WHERE dispatch_id=?1)",
        ).map_err(sql)?;
        for (binding, dispatch) in prepares {
            if !seen.query_row([dispatch], |row| row.get::<_, bool>(0)).map_err(sql)? {
                evidence.undelivered.insert(binding.clone());
            }
        }
        for (binding,dispatch) in confirmed {
            if let Some(cleanup) = prepared_cleanup(&db,dispatch)? {
                evidence.cleanups.insert(binding.clone(),cleanup);
            }
        }
    }
    Ok((result, evidence))
}
fn current(db: &Connection, c: &VerifiedContext) -> Result<()> {
    crate::runtime_state::current(db, c, "recovery.qualify")?;
    if !crate::authority::allowed_clock(db, c)? {
        return Err("TIME_UNTRUSTED".into());
    }
    Ok(())
}
pub(crate) fn basis(db: &Connection, c: &VerifiedContext) -> Result<Value> {
    current(db, c)?;
    crate::storage::verify_connection(db)?;
    let (generation,revision,seq,mode):(i64,i64,i64,String)=db.query_row("SELECT writer_generation,revision,commit_seq,mode FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",params![c.tenant,c.domain],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).map_err(sql)?;
    let installation: String = db
        .query_row(
            "SELECT installation_id FROM authority_installation WHERE installation_key=1",
            [],
            |r| r.get(0),
        )
        .map_err(sql)?;
    // The Host prepares this identity from its actual image before serving.
    // Its process-local cache must never be reused across writer processes.
    let build = crate::reference_bridge::executable_digest()
        .map_err(|_| "BUILD_IDENTITY_UNAVAILABLE")?;
    Ok(
        json!({"tenant":c.tenant,"domain":c.domain,"installationId":installation,"writerGeneration":generation.to_string(),"domainRevision":revision.to_string(),"commitSeq":seq.to_string(),"mode":mode,"configuredSenderFence":c.sender_fence.to_string(),"buildSha256":build,"ledger":snapshot(db)?}),
    )
}
fn verify(
    db: &Connection,
    c: &VerifiedContext,
    key: &str,
    reg: &ProofRegistration,
) -> Result<(Value, String, ServingProof)> {
    current(db, c)?;
    if reg.components.len() > 16 || reg.exits.len() > 128 {
        return Err("PROOF_CAPACITY".into());
    }
    let raw = pinned(&reg.manifest_path, &reg.manifest_sha256)?;
    let env: Envelope = serde_json::from_value(raw.clone()).map_err(|_| "INVALID_PROOF")?;
    let body = &raw["statement"];
    let digest = hash_bytes(&canonical(body)?);
    let mut bytes = b"agentos-recovery/1\0".to_vec();
    bytes.extend(crate::federation_messages::unhex::<32>(&digest)?);
    VerifyingKey::from_bytes(&crate::federation_messages::unhex::<32>(
        &reg.issuer_public_key_hex,
    )?)
    .map_err(|_| "INVALID_PROOF_SIGNATURE")?
    .verify_strict(
        &bytes,
        &Signature::from_bytes(&crate::federation_messages::unhex::<64>(&env.signature)?),
    )
    .map_err(|_| "INVALID_PROOF_SIGNATURE")?;
    let s = env.statement;
    instant(&s.not_before)?;
    instant(&s.not_after)?;
    if s.version != "requalification-1" || s.purpose != "SERVING" || s.scope != "DEV_REGISTERED" {
        return Err("PROOF_SCOPE_MISMATCH".into());
    }
    if s.not_before > c.now || s.not_after <= c.now {
        return Err("PROOF_EXPIRED".into());
    }
    if s.basis != basis(db, c)? {
        return Err("STALE_RECOVERY_BASIS".into());
    }
    if s.basis["mode"] != "RECOVERY_ONLY" {
        return Err("RECOVERY_MODE_REQUIRED".into());
    }
    let generation = qty(&s.basis, "writerGeneration")?;
    let next = crate::protocol::quantity(&s.new_sender_fence)?;
    if generation < 2 || next < 2 {
        return Err("OLD_SENDER_NOT_FENCED".into());
    }
    let old:Vec<Vec<u8>>=db.prepare("SELECT statement FROM requalification_proofs WHERE tenant_id=?1 AND domain_id=?2 AND consumed=1").map_err(sql)?.query_map(params![c.tenant,c.domain],|r|r.get(0)).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
    let mut highest = 1;
    for body in old {
        highest = highest.max(qty(&parse_strict(&body)?, "newSenderFence")?);
    }
    if next <= highest || c.sender_fence != next {
        return Err("OLD_SENDER_NOT_FENCED".into());
    }
    if s.components.keys().ne(reg.components.keys()) || s.exits.keys().ne(reg.exits.keys()) {
        return Err("INCOMPLETE_RECOVERY_COVERAGE".into());
    }
    let mut kinds = BTreeSet::new();
    let prepares = crate::skill_trial::standing_wait::recoverable_prepares(db, c)?;
    let confirmed = crate::skill_trial::standing_wait::replacement::confirmed_prepares(db,c)?;
    let mut undelivered: Option<BTreeSet<String>> = None;
    let mut supervisor_cleanups = BTreeMap::new();
    for (key, component) in &reg.components {
        let (actual, evidence) = snapshot_with_prepares(component, &prepares, &confirmed)?;
        if s.components.get(key) != Some(&actual) {
            return Err("COMPONENT_CHANGED".into());
        }
        kinds.insert(component.kind.as_str());
        if component.kind == "SUPERVISOR" {
            match &mut undelivered {
                Some(all) => all.retain(|binding| evidence.undelivered.contains(binding)),
                None => undelivered = Some(evidence.undelivered),
            }
            for (binding,cleanup) in evidence.cleanups {
                supervisor_cleanups.entry(binding).and_modify(|saved| {
                    if *saved != cleanup { *saved = None; }
                }).or_insert(cleanup);
            }
        }
        if component.kind == "SOURCE" && qty(&actual["gate"], "fence")? < next {
            return Err("SOURCE_NOT_FENCED".into());
        }
    }
    if !kinds.contains("D") || !kinds.contains("SOURCE") {
        return Err("INCOMPLETE_RECOVERY_COVERAGE".into());
    }
    let mut roles = BTreeSet::new();
    let mut exited_bindings = BTreeSet::new();
    let mut supervisor_exits = BTreeMap::new();
    let mut identities = BTreeSet::new();
    for (key, file) in &reg.exits {
        if s.exits.get(key) != Some(&file.sha256) {
            return Err("PROOF_DIGEST_MISMATCH".into());
        }
        let e: Exit = serde_json::from_value(pinned(&file.path, &file.sha256)?)
            .map_err(|_| "INVALID_EXIT_RECEIPT")?;
        if e.version != "recovery-actor-exit-1"
            || !e.wait_completed
            || e.profile != "OWNED_PROCESS_TREE"
            || e.installation_id != s.basis["installationId"]
            || crate::protocol::quantity(&e.writer_generation)? != generation - 1
            || crate::protocol::quantity(&e.pid)? <= 0
            || crate::federation_messages::unhex::<32>(&e.instance_nonce).is_err()
            || !identities.insert((e.pid, e.instance_nonce))
        {
            return Err("OLD_ACTOR_NOT_FENCED".into());
        }
        if e.role == "SUPERVISOR" {
            for binding in e.binding_ids {
                exited_bindings.insert(binding.clone());
                supervisor_exits.entry(binding).or_insert_with(||file.sha256.clone());
            }
        }
        roles.insert(e.role);
    }
    if !roles.contains("WRITER") || !roles.contains("D") {
        return Err("OLD_ACTOR_NOT_FENCED".into());
    }
    let required:BTreeSet<String>=db.prepare("SELECT binding_id FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2 AND admission<>'RETIRED'").map_err(sql)?.query_map(params![c.tenant,c.domain],|r|r.get(0)).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
    let preserve: BTreeSet<String> = undelivered.unwrap_or_default()
        .difference(&exited_bindings).cloned().collect();
    if required.difference(&preserve).next().is_some()
        && (!roles.contains("SUPERVISOR") || !kinds.contains("SUPERVISOR"))
    {
        return Err("OLD_ACTOR_NOT_FENCED".into());
    }
    if !required.difference(&preserve).eq(exited_bindings.iter()) {
        return Err("INCOMPLETE_ACTOR_COVERAGE".into());
    }
    if crate::federation::installed(db)? && (!roles.contains("SIGNER") || !kinds.contains("PEER")) {
        return Err("FEDERATION_RECOVERY_REQUIRED".into());
    }
    if crate::federation::installed(db)?
        && !crate::federation_recovery::complete_for(db, c, &s.basis)?
    {
        return Err("FEDERATION_RECOVERY_REQUIRED".into());
    }
    Ok((body.clone(), digest, ServingProof { key:key.to_owned(), preserve, supervisor_exits, supervisor_cleanups }))
}
pub(crate) fn adopt(
    db: &mut Connection,
    c: &VerifiedContext,
    key: &str,
    reg: &ProofRegistration,
) -> Result<Value> {
    if key.is_empty() || key.len() > 128 {
        return Err("INVALID_PROOF".into());
    }
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(sql)?;
    current(&tx, c)?;
    let prior:Option<(String,Vec<u8>,i64)>=tx.query_row("SELECT digest,statement,writer_generation FROM requalification_proofs WHERE tenant_id=?1 AND domain_id=?2 AND proof_id=?3",params![c.tenant,c.domain,key],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sql)?;
    if let Some((old, body, generation)) = prior {
        let raw = pinned(&reg.manifest_path, &reg.manifest_sha256)?;
        if old != hash_bytes(&canonical(&raw["statement"])?) || generation != c.writer_generation {
            return Err("PROOF_IDENTITY_CONFLICT".into());
        }
        return Ok(
            json!({"proofRef":crate::work::r(c,key),"digest":old,"statement":parse_strict(&body)?,"state":"ALREADY_ADOPTED"}),
        );
    }
    let (body, digest, _) = verify(&tx, c, key, reg)?;
    tx.execute(
        "INSERT INTO requalification_proofs VALUES(?1,?2,?3,?4,?5,?6,?7,?8,0)",
        params![
            c.tenant,
            c.domain,
            key,
            c.writer_generation,
            text(&body, "notAfter")?,
            digest,
            canonical(&serde_json::to_value(reg).map_err(|_| "INVALID_PROOF")?)?,
            canonical(&body)?
        ],
    )
    .map_err(sql)?;
    tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
    Ok(
        json!({"proofRef":crate::work::r(c,key),"digest":digest,"state":"ADOPTED","qualificationCeiling":"DEV_REGISTERED"}),
    )
}
pub(crate) struct ServingProof {
    key: String,
    preserve: BTreeSet<String>,
    supervisor_exits: BTreeMap<String, String>,
    supervisor_cleanups: BTreeMap<String, Option<String>>,
}

pub(crate) fn check_mode(db: &Connection, c: &VerifiedContext, command: &Value) -> Result<ServingProof> {
    current(db, c)?;
    let refs = command["payload"]["evidenceRefs"]
        .as_array()
        .ok_or("EVIDENCE_REQUIRED")?;
    if refs.len() != 1 {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let key = text(&refs[0], "objectId")?;
    let row:Option<(Vec<u8>,String,i64,bool)>=db.query_row("SELECT registration,digest,writer_generation,consumed FROM requalification_proofs WHERE tenant_id=?1 AND domain_id=?2 AND proof_id=?3",params![c.tenant,c.domain,key],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(sql)?;
    let (reg, digest, generation, used) = row.ok_or("EVIDENCE_REQUIRED")?;
    if used || generation != c.writer_generation {
        return Err("STALE_RECOVERY_PROOF".into());
    }
    let reg: ProofRegistration = serde_json::from_slice(&reg).map_err(|_| "INVALID_PROOF")?;
    let (_, actual, proof) = verify(db, c, key, &reg)?;
    if actual != digest {
        return Err("PROOF_DIGEST_MISMATCH".into());
    }
    Ok(proof)
}
pub(crate) fn consume(db: &Connection, c: &VerifiedContext, proof: &ServingProof) -> Result<()> {
    let key = &proof.key;
    db.execute("UPDATE requalification_proofs SET consumed=1 WHERE tenant_id=?1 AND domain_id=?2 AND proof_id=?3 AND consumed=0",params![c.tenant,c.domain,key]).map_err(sql)?;
    let rows:Vec<(String,i64)>=db.prepare("SELECT binding_id,revision FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2 AND admission<>'RETIRED'").map_err(sql)?.query_map(params![c.tenant,c.domain],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
    for (b, revision) in rows.into_iter().filter(|(binding, _)| !proof.preserve.contains(binding)) {
        if let Some(digest) = proof.supervisor_exits.get(&b) {
            let cleanup = proof.supervisor_cleanups.get(&b).and_then(|value| value.as_deref());
            crate::skill_trial::standing_wait::replacement::record_exit(db,c,&b,digest,cleanup)?;
        }
        db.execute("UPDATE run_bindings SET admission='FENCED',desired_mode='STOP',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,b]).map_err(sql)?;
        crate::actions::enqueue(
            db,
            c,
            &crate::protocol::object_id("requal-stop", &[key, &b]),
            "SUPERVISOR",
            &json!({"bindingRef":crate::work::r(c,&b),"mode":"STOP","fence":(revision+1).to_string(),"reason":"RECOVERY_REQUALIFIED_OLD_BINDING_FENCED"}),
        )?;
    }
    Ok(())
}
pub(crate) fn serving_valid(db: &Connection, c: &VerifiedContext) -> Result<bool> {
    if crate::federation_recovery::retired(db, c)? {
        return Ok(false);
    }
    if c.writer_generation == 1 {
        return Ok(true);
    }
    let mode: String = db
        .query_row(
            "SELECT mode FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
            params![c.tenant, c.domain],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if mode != "SERVING" {
        return Ok(true);
    }
    db.query_row("SELECT EXISTS(SELECT 1 FROM requalification_proofs WHERE tenant_id=?1 AND domain_id=?2 AND writer_generation=?3 AND consumed=1 AND not_after>?4)",params![c.tenant,c.domain,c.writer_generation,c.now],|r|r.get(0)).map_err(sql)
}
pub(crate) fn sender_fence(db: &Connection, c: &VerifiedContext) -> Result<i64> {
    let body:Option<Vec<u8>>=db.query_row("SELECT statement FROM requalification_proofs WHERE tenant_id=?1 AND domain_id=?2 AND writer_generation=?3 AND consumed=1 ORDER BY rowid DESC LIMIT 1",params![c.tenant,c.domain,c.writer_generation],|r|r.get(0)).optional().map_err(sql)?;
    body.map(|b| qty(&parse_strict(&b)?, "newSenderFence"))
        .unwrap_or(Ok(1))
}
pub(crate) fn valid_until(db: &Connection, c: &VerifiedContext) -> Result<Option<String>> {
    db.query_row("SELECT not_after FROM requalification_proofs WHERE tenant_id=?1 AND domain_id=?2 AND writer_generation=?3 AND consumed=1 ORDER BY rowid DESC LIMIT 1", params![c.tenant,c.domain,c.writer_generation], |r| r.get(0)).optional().map_err(sql)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_matches_legacy_row_encoding() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE sample(i INTEGER, s TEXT, b BLOB, n TEXT)").unwrap();
        let escaped = (0..=31).map(|code| char::from_u32(code).unwrap()).collect::<String>();
        let rows = [
            (i64::MIN, format!("{escaped}\"\\/\u{2028}\u{2029}库存😀"), vec![0, 255]),
            (0, String::new(), Vec::new()),
            (i64::MAX, "é".to_owned(), vec![7]),
        ];
        let mut legacy = Vec::new();
        for (number, text, blob) in &rows {
            db.execute("INSERT INTO sample VALUES(?1,?2,?3,NULL)", params![number, text, blob]).unwrap();
            let cells = json!([
                {"integer": number.to_string()},
                {"text": text},
                {"blobSha256": hash_bytes(blob), "bytes": blob.len().to_string()},
                null,
            ]);
            legacy.push(String::from_utf8(canonical(&cells).unwrap()).unwrap());
        }
        legacy.sort();
        let expected = hash_bytes(&canonical(&json!(legacy)).unwrap());
        assert_eq!(snapshot(&db).unwrap()["tables"]["sample"]["contentsSha256"], expected);
    }
}
