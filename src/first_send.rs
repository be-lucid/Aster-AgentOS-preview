//! DRAFT, not installed or routed: validate an owner's negative witness and
//! append typed first-consumption authorizations inside B's command transaction.
//! No Host route uses this yet; no second EXECUTE is created.
//! CORE_LINEAGE_COMPONENT_NOT_ROUTE_AUTHORITY.
#[path = "first_send_lineage.rs"]
pub(crate) mod lineage;
use crate::egress::SendGrant;
use crate::protocol::{canonical, hash_bytes};
use ed25519_dalek::{Signature, VerifyingKey};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

type Result<T> = std::result::Result<T, String>;
const PREFIX: &[u8] = b"agentos-first-send-owner/1\0";
const BAD_PROOF: &str = "FIRST_SEND_OWNER_PROOF_REQUIRED";

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ActorIdentity {
    pub pid: String,
    pub creation_time: String,
    pub instance_nonce: String,
    pub database_file_identity: String,
}

/// All fields must be constructed from B's original/current read set and the
/// registered owner/checkpoint. Never deserialize this from a command payload
/// and call it "expected". The future Host route must perform those reads.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ExpectedScope {
    pub tenant: String,
    pub domain: String,
    pub installation_id: String,
    pub work_id: String,
    pub action_id: String,
    pub root_attempt_id: String,
    pub old_attempt_id: String,
    pub old_binding_id: String,
    pub original_binding_id: String,
    pub continuation_id: String,
    pub target_run_id: String,
    pub claim_id: String,
    pub reservation_ids: Vec<String>,
    pub source_account: String,
    pub business_key: String,
    pub spec_digest: String,
    pub old_mapping_digest: String,
    pub old_grant_digest: String,
    pub read_set_digest: String,
    pub current_recovery_proof_digest: String,
    pub writer_generation: String,
    pub old_sender_fence: String,
    pub sender_fence: String,
    pub context_epoch: String,
    pub dependency_digest: String,
    pub business_not_after: String,
    pub request_nonce: String,
    pub checkpoint_digest: String,
    pub checkpoint_owner_head: String,
    pub authorization_head_revision: String,
    pub owner_origin: Value,
    pub actors: BTreeMap<String, ActorIdentity>,
    pub birth_ids: BTreeMap<String,String>,
    pub not_created: BTreeSet<String>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Entry {
    sequence: String,
    previous_sha256: String,
    kind: String,
    body: Value,
    sha256: String,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Journal {
    origin: Value,
    entries: Vec<Entry>,
    head_sha256: String,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Statement {
    version: String,
    purpose: String,
    scope: ExpectedScope,
    not_before: String,
    not_after: String,
    owner_alive_with_creation_handles: bool,
    journal: Journal,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    statement: Statement,
    signature: String,
}
pub(crate) struct ValidatedProof {
    scope: ExpectedScope,
    envelope: Value,
    digest: String,
    validated_at: String,
}
/// B-built only, not Deserialize. Caller checks actual Work/current-C/H08/H09,
/// target ACTIVE/RUN, owned SDK start and current combination qualification.
/// Its semantic read digest excludes these helper tables; head is checked by CAS.
pub(crate) struct AuthorizationReadSet {
    pub ticket_id:String,pub now:String,pub grant_not_after:String,pub current_read_set_digest:String,
    pub execution_binding_id:String,pub current_recovery_proof_digest:String,pub target_qualification_digest:String,
    pub sdk_start_witness_digest:String,pub expected_head_revision:i64,
}
impl ValidatedProof {
    pub(crate) fn scope(&self) -> &ExpectedScope { &self.scope }
    pub(crate) fn digest(&self) -> &str { &self.digest }
}
fn hash(value: &Value) -> Result<String> { Ok(hash_bytes(&canonical(value)?)) }
fn quantity(value: &str) -> Result<u64> {
    if value.is_empty() || value.len() > 19 || !value.bytes().all(|v| v.is_ascii_digit())
        || value.len() > 1 && value.starts_with('0') { return Err(BAD_PROOF.into()); }
    value.parse().map_err(|_| BAD_PROOF.into())
}
fn entry_digest(entry: &Entry) -> Result<String> {
    hash(&json!({"sequence":entry.sequence,"previousSha256":entry.previous_sha256,"kind":entry.kind,"body":entry.body}))
}
fn validate_scope(scope: &ExpectedScope) -> Result<()> {
    for value in [&scope.tenant,&scope.domain,&scope.installation_id,&scope.work_id,&scope.action_id,
        &scope.root_attempt_id,&scope.old_attempt_id,&scope.old_binding_id,&scope.original_binding_id,&scope.continuation_id,
        &scope.target_run_id,&scope.claim_id,&scope.source_account,&scope.business_key] {
        if value.is_empty() || value.len() > 256 { return Err(BAD_PROOF.into()); }
    }
    for digest in [&scope.spec_digest,&scope.old_mapping_digest,&scope.old_grant_digest,&scope.read_set_digest,
        &scope.current_recovery_proof_digest,&scope.dependency_digest,&scope.request_nonce,
        &scope.checkpoint_digest,&scope.checkpoint_owner_head] {
        crate::federation_messages::unhex::<32>(digest).map_err(|_| BAD_PROOF)?;
    }
    if quantity(&scope.writer_generation)? < 2 || quantity(&scope.sender_fence)? <= quantity(&scope.old_sender_fence)?
        || quantity(&scope.old_sender_fence)? == 0 || scope.reservation_ids.is_empty()
        || scope.reservation_ids.len() > 16 || scope.root_attempt_id!=scope.old_attempt_id
        || scope.actors.keys().chain(scope.not_created.iter()).map(String::as_str).collect::<BTreeSet<_>>() != BTreeSet::from(["PURCHASE_D","PURCHASE_SOURCE"])
        || scope.actors.keys().any(|r|scope.not_created.contains(r))
        || scope.birth_ids.keys().map(String::as_str).collect::<BTreeSet<_>>() != BTreeSet::from(["PURCHASE_D","PURCHASE_SOURCE"])
        || scope.birth_ids.values().any(|id|id.is_empty() || id.len()>256)
        || scope.owner_origin["version"] != "purchase-parent-owner/1"
        || scope.owner_origin["installationId"] != scope.installation_id
        || scope.owner_origin["tenant"] != scope.tenant || scope.owner_origin["domain"] != scope.domain
        || scope.owner_origin["ledgerId"].as_str().is_none_or(str::is_empty)
        || scope.owner_origin["ownerId"].as_str().is_none_or(str::is_empty) { return Err(BAD_PROOF.into()); }
    quantity(&scope.context_epoch)?;
    if quantity(&scope.authorization_head_revision)?>1024{return Err("FIRST_SEND_PROOF_CAPACITY".into());}
    for key in ["pid","creationTime"] {
        if quantity(scope.owner_origin["ownerProcess"][key].as_str().ok_or(BAD_PROOF)?)? == 0 { return Err(BAD_PROOF.into()); }
    }
    crate::requalification::instant(&scope.business_not_after).map_err(|_| BAD_PROOF)?;
    for actor in scope.actors.values() {
        if quantity(&actor.pid)? == 0 || quantity(&actor.creation_time)? == 0 || actor.database_file_identity.is_empty() { return Err(BAD_PROOF.into()); }
        crate::federation_messages::unhex::<32>(&actor.instance_nonce).map_err(|_| BAD_PROOF)?;
    }
    Ok(())
}

/// A registered native owner signs prefix || SHA256(canonical(statement)).
/// Native ownership/creation handles, continuous FULL journal appends and file
/// identities are issuer prerequisites, not facts inferred by this function.
pub(crate) fn validate_owner_proof(value: &Value, expected: &ExpectedScope, issuer: &str, now: &str) -> Result<ValidatedProof> {
    if canonical(value)?.len() > 64 * 1024 { return Err("FIRST_SEND_PROOF_CAPACITY".into()); }
    validate_scope(expected)?;
    let envelope: Envelope = serde_json::from_value(value.clone()).map_err(|_| BAD_PROOF)?;
    let statement=&envelope.statement;
    if statement.scope != *expected || statement.version != "first-send-owner-proof/1"
        || statement.purpose != "UNFORWARDED_EXECUTE" || !statement.owner_alive_with_creation_handles { return Err(BAD_PROOF.into()); }
    for time in [now,statement.not_before.as_str(),statement.not_after.as_str()] { crate::requalification::instant(time).map_err(|_| BAD_PROOF)?; }
    if statement.not_before.as_str() > now || now >= statement.not_after.as_str()
        || statement.not_after > expected.business_not_after { return Err("FIRST_SEND_PROOF_EXPIRED".into()); }
    let statement_hash=hash(&value["statement"])?;
    let mut message=PREFIX.to_vec();message.extend(crate::federation_messages::unhex::<32>(&statement_hash)?);
    VerifyingKey::from_bytes(&crate::federation_messages::unhex::<32>(issuer)?).map_err(|_| BAD_PROOF)?
        .verify_strict(&message,&Signature::from_bytes(&crate::federation_messages::unhex::<64>(&envelope.signature)?)).map_err(|_| "FIRST_SEND_OWNER_SIGNATURE")?;
    let journal=&statement.journal;
    if journal.origin != expected.owner_origin || journal.entries.len() > 256 { return Err("FIRST_SEND_OWNER_HISTORY_REQUIRED".into()); }
    let mut previous=hash(&journal.origin)?;let mut checkpoint_seen=previous==expected.checkpoint_owner_head;
    let mut born=BTreeMap::new();let mut bound=BTreeSet::new();let mut created=BTreeSet::new();let mut done=BTreeSet::new();let mut frozen=false;
    for (index,entry) in journal.entries.iter().enumerate() {
        if quantity(&entry.sequence)? != index as u64+1 || entry.previous_sha256 != previous || entry.sha256 != entry_digest(entry)? { return Err("FIRST_SEND_OWNER_HISTORY_REQUIRED".into()); }
        previous=entry.sha256.clone();checkpoint_seen|=previous==expected.checkpoint_owner_head;
        if entry.kind=="D_PRECHECK" {
            let b=&entry.body;let frame=&b["frame"];
            if b["actionId"]!=expected.action_id || b["attemptId"]!=expected.old_attempt_id
                || b["role"]!="PURCHASE_D" || b["channel"]!="PURCHASE_D" || b["method"]!="precheck"
                || b["birthId"]!=expected.birth_ids["PURCHASE_D"] || !created.contains("PURCHASE_D") || done.contains("PURCHASE_D")
                || !frame.as_object().is_some_and(|v|v.len()==2 && v.contains_key("grant") && v.contains_key("mapping"))
                || b["frameSha256"]!=hash(frame)? || hash(&frame["grant"])?!=expected.old_grant_digest
                || hash(&frame["mapping"])?!=expected.old_mapping_digest {return Err("FIRST_SEND_OWNER_HISTORY_REQUIRED".into());}
            continue;
        }
        if entry.kind=="PIPE_FORWARD" {
            // Every D frame is conservatively capable of consuming a grant.
            // Source has only two safe pre-send control methods in this profile.
            let action=entry.body["actionId"].as_str().filter(|s|!s.is_empty()).ok_or(BAD_PROOF)?;
            if action!=expected.action_id {continue;}
            if entry.body["channel"] != "PURCHASE_SOURCE"
                || !matches!(entry.body["method"].as_str(),Some("counts"|"advanceSenderFence")) { return Err("FIRST_SEND_POSSIBLY_FORWARDED".into()); }
            continue;
        }
        if matches!(entry.kind.as_str(),"CHECKPOINT"|"PROOF_ISSUED") { continue; }
        if entry.kind=="FROZEN" {
            if entry.body["actionId"]==expected.action_id && entry.body["attemptId"]==expected.old_attempt_id
                && entry.body["grantSha256"]==expected.old_grant_digest && entry.body["checkpointDigest"]==expected.checkpoint_digest {
                // A complete history can contain an earlier freeze of the
                // same still-unconsumed grant. Only the selected birth pair's
                // actual terminal prefix proves this scope's negative witness.
                if done.len()==2 && bound.len()==2 {frozen=true;}
            } continue;
        }
        if !matches!(entry.kind.as_str(),"BIRTH_INTENT"|"CREATED"|"EXITED"|"NOT_CREATED"|"GRANT_BOUND") { return Err("FIRST_SEND_OWNER_HISTORY_REQUIRED".into()); }
        if entry.body["actionId"] != expected.action_id || entry.body["attemptId"] != expected.old_attempt_id { continue; }
        let role=entry.body["role"].as_str().ok_or(BAD_PROOF)?;
        if expected.birth_ids.get(role).map(String::as_str)!=entry.body["birthId"].as_str() {continue;}
        match entry.kind.as_str() {
            "BIRTH_INTENT" => {
                crate::federation_messages::unhex::<32>(entry.body["grantSha256"].as_str().ok_or(BAD_PROOF)?)?;
                if born.insert(role.to_owned(),entry.sha256.clone()).is_some() {return Err(BAD_PROOF.into());}
                if entry.body["grantSha256"]==expected.old_grant_digest {bound.insert(role.to_owned());}
            },
            "CREATED"|"EXITED"|"GRANT_BOUND" => {
                let actor=expected.actors.get(role).ok_or(BAD_PROOF)?;
                let actual:ActorIdentity=serde_json::from_value(entry.body["identity"].clone()).map_err(|_| BAD_PROOF)?;
                if !born.contains_key(role) || actual!=*actor {return Err(BAD_PROOF.into());}
                if entry.kind=="CREATED" {if !created.insert(role.to_owned()) || done.contains(role) {return Err(BAD_PROOF.into());}}
                else if entry.kind=="EXITED" {if !created.contains(role) || entry.body["waitCompleted"]!=true || !done.insert(role.to_owned()) {return Err(BAD_PROOF.into());}}
                else if !created.contains(role) || entry.body["grantSha256"]!=expected.old_grant_digest || entry.body["authorizationRef"]!=expected.old_grant_digest {return Err(BAD_PROOF.into());}
                else {bound.insert(role.to_owned());}
            },
            "NOT_CREATED" => {
                if !expected.not_created.contains(role) || entry.body["neverCreated"]!=true || entry.body.get("identity").is_some()
                    || born.get(role).map(String::as_str)!=entry.body["creationIntentSha256"].as_str() || !done.insert(role.to_owned()) {return Err(BAD_PROOF.into());}
            },
            _ => unreachable!(),
        }
    }
    if previous!=journal.head_sha256 || !checkpoint_seen || done.len()!=2 || !frozen { return Err("FIRST_SEND_OWNER_HISTORY_REQUIRED".into()); }
    Ok(ValidatedProof { scope:expected.clone(),envelope:value.clone(),digest:hash(value)?,validated_at:now.into() })
}

const SCHEMA:&str=r#"
CREATE TABLE IF NOT EXISTS first_send_ticket_requalifications(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,ticket_id TEXT NOT NULL,revision INTEGER NOT NULL,previous_digest TEXT NOT NULL,body BLOB NOT NULL,PRIMARY KEY(tenant_id,domain_id,ticket_id,revision),FOREIGN KEY(tenant_id,domain_id,ticket_id) REFERENCES first_send_tickets);
CREATE TRIGGER IF NOT EXISTS fs_requal_update BEFORE UPDATE ON first_send_ticket_requalifications BEGIN SELECT RAISE(ABORT,'immutable requalification'); END;
CREATE TRIGGER IF NOT EXISTS fs_requal_delete BEFORE DELETE ON first_send_ticket_requalifications BEGIN SELECT RAISE(ABORT,'immutable requalification'); END;
CREATE TABLE IF NOT EXISTS first_send_tickets(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,ticket_id TEXT NOT NULL,action_id TEXT NOT NULL,root_attempt_id TEXT NOT NULL,old_attempt_id TEXT NOT NULL,closed_grant_digest TEXT NOT NULL,continuation_id TEXT NOT NULL,body BLOB NOT NULL,PRIMARY KEY(tenant_id,domain_id,ticket_id),UNIQUE(tenant_id,domain_id,old_attempt_id,closed_grant_digest),FOREIGN KEY(tenant_id,domain_id,root_attempt_id) REFERENCES attempts,FOREIGN KEY(tenant_id,domain_id,old_attempt_id) REFERENCES attempts,FOREIGN KEY(tenant_id,domain_id,action_id) REFERENCES actions);
CREATE TABLE IF NOT EXISTS first_send_closed_grants(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,attempt_id TEXT NOT NULL,closed_grant_digest TEXT NOT NULL,ticket_id TEXT NOT NULL,PRIMARY KEY(tenant_id,domain_id,attempt_id,closed_grant_digest),FOREIGN KEY(tenant_id,domain_id,ticket_id) REFERENCES first_send_tickets);
CREATE TABLE IF NOT EXISTS first_send_authorizations(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,attempt_id TEXT NOT NULL,authorization_ref TEXT NOT NULL,action_id TEXT NOT NULL,ticket_id TEXT NOT NULL,sender_fence INTEGER NOT NULL CHECK(sender_fence>0),not_after TEXT NOT NULL,body BLOB NOT NULL,PRIMARY KEY(tenant_id,domain_id,authorization_ref),UNIQUE(tenant_id,domain_id,attempt_id,authorization_ref),FOREIGN KEY(tenant_id,domain_id,ticket_id) REFERENCES first_send_tickets,FOREIGN KEY(tenant_id,domain_id,attempt_id) REFERENCES attempts,FOREIGN KEY(tenant_id,domain_id,action_id) REFERENCES actions);
CREATE TABLE IF NOT EXISTS first_send_authorization_heads(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,attempt_id TEXT NOT NULL,revision INTEGER NOT NULL CHECK(revision>0),authorization_ref TEXT NOT NULL,PRIMARY KEY(tenant_id,domain_id,attempt_id,revision),FOREIGN KEY(tenant_id,domain_id,attempt_id,authorization_ref) REFERENCES first_send_authorizations(tenant_id,domain_id,attempt_id,authorization_ref));
CREATE TRIGGER IF NOT EXISTS fs_ticket_update BEFORE UPDATE ON first_send_tickets BEGIN SELECT RAISE(ABORT,'immutable ticket'); END;
CREATE TRIGGER IF NOT EXISTS fs_ticket_delete BEFORE DELETE ON first_send_tickets BEGIN SELECT RAISE(ABORT,'immutable ticket'); END;
CREATE TRIGGER IF NOT EXISTS fs_closed_update BEFORE UPDATE ON first_send_closed_grants BEGIN SELECT RAISE(ABORT,'immutable grant closure'); END;
CREATE TRIGGER IF NOT EXISTS fs_closed_delete BEFORE DELETE ON first_send_closed_grants BEGIN SELECT RAISE(ABORT,'immutable grant closure'); END;
CREATE TRIGGER IF NOT EXISTS fs_authorization_update BEFORE UPDATE ON first_send_authorizations BEGIN SELECT RAISE(ABORT,'immutable authorization'); END;
CREATE TRIGGER IF NOT EXISTS fs_authorization_delete BEFORE DELETE ON first_send_authorizations BEGIN SELECT RAISE(ABORT,'immutable authorization'); END;
CREATE TRIGGER IF NOT EXISTS fs_head_update BEFORE UPDATE ON first_send_authorization_heads BEGIN SELECT RAISE(ABORT,'immutable head history'); END;
CREATE TRIGGER IF NOT EXISTS fs_head_delete BEFORE DELETE ON first_send_authorization_heads BEGIN SELECT RAISE(ABORT,'immutable head history'); END;
"#;
pub(crate) fn install(db:&Connection)->Result<()> {db.execute_batch(SCHEMA).map_err(|e|e.to_string())?;lineage::install_anchors(db)}
fn transaction(db:&Connection)->Result<()> {if db.is_autocommit(){Err("FIRST_SEND_TRANSACTION_REQUIRED".into())}else{Ok(())}}
fn head(db:&Connection,t:&str,d:&str,a:&str)->Result<Option<(i64,String)>> {db.query_row("SELECT revision,authorization_ref FROM first_send_authorization_heads WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3 ORDER BY revision DESC LIMIT 1",params![t,d,a],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(|e|e.to_string())}
/// Atomicity is not authority: the future route must first build trusted B reads.
/// This marker closes precisely old_grant_digest, never the original attempt.
pub(crate) fn insert_ticket(db:&Connection,ticket_id:&str,proof:&ValidatedProof)->Result<Value> {
    transaction(db)?;if ticket_id.is_empty() || ticket_id.len()>256{return Err("INVALID_CONTRACT".into());}
    let s=&proof.scope;let body=json!({"version":"first-send-ticket/1","ticketId":ticket_id,"scope":s,"ownerProof":proof.envelope,"ownerProofSha256":proof.digest});let bytes=canonical(&body)?;
    let existing:Option<(String,Vec<u8>)>=db.query_row("SELECT ticket_id,body FROM first_send_tickets WHERE tenant_id=?1 AND domain_id=?2 AND (ticket_id=?3 OR (old_attempt_id=?4 AND closed_grant_digest=?5))",params![s.tenant,s.domain,ticket_id,s.old_attempt_id,s.old_grant_digest],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(|e|e.to_string())?;
    if let Some((id,old))=existing {return if id==ticket_id && old==bytes{Ok(body)}else{Err("FIRST_SEND_CONFLICT_HELD".into())};}
    let current=head(db,&s.tenant,&s.domain,&s.root_attempt_id)?;
    if current.as_ref().map_or(0,|v|v.0) as u64!=quantity(&s.authorization_head_revision)? || current.as_ref().is_some_and(|v|v.1!=s.old_grant_digest){return Err("FIRST_SEND_HEAD_CHANGED".into());}
    db.execute("INSERT INTO first_send_tickets VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",params![s.tenant,s.domain,ticket_id,s.action_id,s.root_attempt_id,s.old_attempt_id,s.old_grant_digest,s.continuation_id,bytes]).map_err(|e|e.to_string())?;
    db.execute("INSERT INTO first_send_closed_grants VALUES(?1,?2,?3,?4,?5)",params![s.tenant,s.domain,s.old_attempt_id,s.old_grant_digest,ticket_id]).map_err(|e|e.to_string())?;Ok(body)
}
pub(crate) fn is_closed_grant(db:&Connection,g:&SendGrant)->Result<bool> {let digest=hash(&serde_json::to_value(g).map_err(|e|e.to_string())?)?;db.query_row("SELECT EXISTS(SELECT 1 FROM first_send_closed_grants WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3 AND closed_grant_digest=?4)",params![g.tenant,g.domain,g.attempt_id,digest],|r|r.get(0)).map_err(|e|e.to_string())}

pub(crate) fn ticket_history(db:&Connection,t:&str,d:&str,id:&str)->Result<Vec<Value>> {
    let raw:Vec<u8>=db.query_row("SELECT body FROM first_send_tickets WHERE tenant_id=?1 AND domain_id=?2 AND ticket_id=?3",params![t,d,id],|r|r.get(0)).map_err(|_|"FIRST_SEND_TICKET_REQUIRED")?;
    let mut result=vec![crate::parse_strict(&raw)?];
    let mut query=db.prepare("SELECT revision,previous_digest,body FROM first_send_ticket_requalifications WHERE tenant_id=?1 AND domain_id=?2 AND ticket_id=?3 ORDER BY revision").map_err(|e|e.to_string())?;
    let rows=query.query_map(params![t,d,id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,Vec<u8>>(2)?))).map_err(|e|e.to_string())?;
    for row in rows {let (revision,previous,body)=row.map_err(|e|e.to_string())?;if revision!=result.len() as i64 || revision>1024 || previous!=hash(result.last().unwrap())?{return Err("FIRST_SEND_REQUALIFICATION_HISTORY".into());}result.push(crate::parse_strict(&body)?);}
    Ok(result)
}
pub(crate) fn effective_ticket(db:&Connection,t:&str,d:&str,id:&str)->Result<Value> {Ok(ticket_history(db,t,d,id)?.pop().unwrap())}
/// Called only after B has rebuilt current scope and verified the live owner's
/// complete negative witness. This helper grants no transport opportunity.
pub(crate) fn requalify_ticket(db:&Connection,id:&str,previous_digest:&str,p:&ValidatedProof)->Result<Value> {
    transaction(db)?;let s=p.scope();let history=ticket_history(db,&s.tenant,&s.domain,id)?;let old=history.last().unwrap();
    if hash(old)?!=previous_digest{return Err("FIRST_SEND_REQUALIFICATION_CHANGED".into());}
    let prior:ExpectedScope=serde_json::from_value(old["scope"].clone()).map_err(|_|BAD_PROOF)?;
    let mut stable=serde_json::to_value(s).map_err(|_|BAD_PROOF)?;let mut original=serde_json::to_value(&prior).map_err(|_|BAD_PROOF)?;
    for key in ["writerGeneration","senderFence","currentRecoveryProofDigest","readSetDigest","authorizationHeadRevision","oldGrantDigest","oldSenderFence","oldBindingId","continuationId","targetRunId","actors","birthIds","notCreated"] {stable.as_object_mut().unwrap().remove(key);original.as_object_mut().unwrap().remove(key);}
    if stable!=original || quantity(&s.writer_generation)?<=quantity(&prior.writer_generation)? || quantity(&s.sender_fence)?<=quantity(&prior.sender_fence)?
      || s.business_not_after<=p.validated_at || head(db,&s.tenant,&s.domain,&s.root_attempt_id)?.as_ref().map_or(0,|v|v.0) as u64!=quantity(&s.authorization_head_revision)? {return Err("FIRST_SEND_REQUALIFICATION_SCOPE".into());}
    let body=json!({"version":"first-send-ticket/1","ticketId":id,"scope":s,"ownerProof":p.envelope,"ownerProofSha256":p.digest});
    db.execute("INSERT INTO first_send_ticket_requalifications VALUES(?1,?2,?3,?4,?5,?6)",params![s.tenant,s.domain,id,history.len() as i64,previous_digest,canonical(&body)?]).map_err(|e|e.to_string())?;
    db.execute("INSERT OR IGNORE INTO first_send_closed_grants VALUES(?1,?2,?3,?4,?5)",params![s.tenant,s.domain,s.root_attempt_id,s.old_grant_digest,id]).map_err(|e|e.to_string())?;Ok(body)
}
/// Caller has already revalidated real target/start/qualification and original
/// business reads. Neither an open transaction nor client fields establish them.
pub(crate) fn issue_authorization(db:&Connection,p:&ValidatedProof,original:&SendGrant,previous:&SendGrant,r:&AuthorizationReadSet)->Result<Value> {
    transaction(db)?;let s=&p.scope;
    for value in [&r.current_read_set_digest,&r.current_recovery_proof_digest,&r.target_qualification_digest,&r.sdk_start_witness_digest]{crate::federation_messages::unhex::<32>(value)?;}
    crate::requalification::instant(&r.now)?;crate::requalification::instant(&r.grant_not_after)?;
    if p.validated_at!=r.now || r.current_recovery_proof_digest!=s.current_recovery_proof_digest || r.execution_binding_id.is_empty() || r.execution_binding_id==s.old_binding_id || r.execution_binding_id==s.original_binding_id
        || r.grant_not_after<=r.now || r.grant_not_after>s.business_not_after || r.grant_not_after.as_str()>p.envelope["statement"]["notAfter"].as_str().ok_or(BAD_PROOF)? || r.expected_head_revision<0 || r.expected_head_revision>=1024 || r.expected_head_revision as u64!=quantity(&s.authorization_head_revision)?{return Err("FIRST_SEND_CURRENT_READ_SET_REQUIRED".into());}
    for g in [original,previous] {if g.tenant!=s.tenant || g.domain!=s.domain || g.attempt_id!=s.root_attempt_id || g.subject_id!=s.action_id || g.purpose!="EXECUTE" || g.mapped_request_digest!=s.old_mapping_digest{return Err("FIRST_SEND_ORIGINAL_SCOPE".into());}}
    if previous.sender_fence as u64!=quantity(&s.old_sender_fence)? || hash(&serde_json::to_value(previous).map_err(|e|e.to_string())?)?!=s.old_grant_digest || !is_closed_grant(db,previous)?{return Err("FIRST_SEND_OLD_GRANT_NOT_CLOSED".into());}
    if effective_ticket(db,&s.tenant,&s.domain,&r.ticket_id)?["scope"]!=serde_json::to_value(s).map_err(|e|e.to_string())?{return Err("FIRST_SEND_TICKET_SCOPE".into());}
    let mut grant=original.clone();grant.sender_fence=quantity(&s.sender_fence)?.try_into().map_err(|_|BAD_PROOF)?;grant.not_after=r.grant_not_after.clone();let grant=serde_json::to_value(grant).map_err(|e|e.to_string())?;let id=hash(&grant)?;
    let reference=|id:&str|json!({"tenantId":s.tenant,"authorityDomain":s.domain,"objectId":id});
    let mut body=json!({"kind":"UNCONSUMED_FIRST_SEND","authorizationRef":id,"grant":grant,"originalBindingRef":reference(&s.original_binding_id),"executionBindingRef":reference(&r.execution_binding_id),"takeoverRef":reference(&r.ticket_id),"currentRecoveryProofDigest":r.current_recovery_proof_digest,"targetQualificationDigest":r.target_qualification_digest,"sdkStartWitnessDigest":r.sdk_start_witness_digest,"currentReadSetDigest":r.current_read_set_digest,"scope":s,"headRevision":(r.expected_head_revision+1).to_string()});body["authorizationDigest"]=json!(hash(&body)?);let bytes=canonical(&body)?;
    let old:Option<Vec<u8>>=db.query_row("SELECT body FROM first_send_authorizations WHERE tenant_id=?1 AND domain_id=?2 AND authorization_ref=?3",params![s.tenant,s.domain,id],|q|q.get(0)).optional().map_err(|e|e.to_string())?;
    if let Some(old)=old {return if old==bytes{Ok(body)}else{Err("IDEMPOTENCY_CONFLICT".into())};}
    if head(db,&s.tenant,&s.domain,&s.root_attempt_id)?.as_ref().map_or(0,|v|v.0)!=r.expected_head_revision{return Err("FIRST_SEND_HEAD_CHANGED".into());}
    db.execute("INSERT INTO first_send_authorizations VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",params![s.tenant,s.domain,s.root_attempt_id,id,s.action_id,r.ticket_id,quantity(&s.sender_fence)? as i64,r.grant_not_after,bytes]).map_err(|e|e.to_string())?;
    let changed=db.execute("INSERT INTO first_send_authorization_heads SELECT ?1,?2,?3,?4,?5 WHERE coalesce((SELECT max(revision) FROM first_send_authorization_heads WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3),0)=?6",params![s.tenant,s.domain,s.root_attempt_id,r.expected_head_revision+1,id,r.expected_head_revision]).map_err(|e|e.to_string())?;if changed!=1{return Err("FIRST_SEND_HEAD_CHANGED".into());}Ok(body)
}
/// Read-only: no clock, new horizon, token generation or writes.
pub(crate) fn current_authorization(db:&Connection,t:&str,d:&str,a:&str)->Result<Option<Value>> {let raw:Option<Vec<u8>>=db.query_row("SELECT a.body FROM first_send_authorizations a JOIN first_send_authorization_heads h USING(tenant_id,domain_id,attempt_id,authorization_ref) WHERE h.tenant_id=?1 AND h.domain_id=?2 AND h.attempt_id=?3 ORDER BY h.revision DESC LIMIT 1",params![t,d,a],|r|r.get(0)).optional().map_err(|e|e.to_string())?;raw.map(|v|serde_json::from_slice(&v).map_err(|e|e.to_string())).transpose()}
/// Exact typed identity/head/fence match only, NOT the full B permission check.
pub(crate) fn matches_current_grant(db:&Connection,envelope:&Value,recovery_digest:&str,read_digest:&str,sender:i64,now:&str)->Result<bool> {
    let Ok(grant)=serde_json::from_value::<SendGrant>(envelope["grant"].clone()) else{return Ok(false);};
    Ok(grant.sender_fence==sender && grant.not_after.as_str()>now && envelope["currentRecoveryProofDigest"]==recovery_digest && envelope["currentReadSetDigest"]==read_digest
        && envelope["authorizationRef"]==hash(&envelope["grant"])? && !is_closed_grant(db,&grant)? && current_authorization(db,&grant.tenant,&grant.domain,&grant.attempt_id)?.as_ref()==Some(envelope))
}
/// Includes every authorization, expired/closed/superseded, plus original EXECs.
pub(crate) fn maximum_transport_fence(db:&Connection,t:&str,d:&str,action:&str)->Result<i64> {
    let mut maximum:i64=db.query_row("SELECT coalesce(max(sender_fence),0) FROM first_send_authorizations WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3",params![t,d,action],|r|r.get(0)).map_err(|e|e.to_string())?;
    let mut q=db.prepare("SELECT mapped_body,send_grant FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3 AND purpose='EXECUTE'").map_err(|e|e.to_string())?;
    for row in q.query_map(params![t,d,action],|r|Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,Vec<u8>>(1)?))).map_err(|e|e.to_string())?{let (mapping,grant)=row.map_err(|e|e.to_string())?;let mapping:Value=serde_json::from_slice(&mapping).map_err(|e|e.to_string())?;let grant:SendGrant=serde_json::from_slice(&grant).map_err(|e|e.to_string())?;maximum=maximum.max(crate::work::qty(&mapping,"sourceFence")?).max(grant.sender_fence);}Ok(maximum)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer,SigningKey};
    fn original_spec()->Value {json!({"sourceAccountRef":{"objectId":"account"},"businessConflictRef":{"effectScope":"account:PURCHASE_SUBMIT"},"maxExposure":[{"dimension":"PURCHASE","unit":"TEST_CNY_FEN","amount":"24"}]})}
    fn original_mapping()->Value {json!({"parameters":{"original":"unchanged"},"businessKey":"business","sourceFence":"3"})}
    /// B-shaped parent rows must exist before exercising the real FK-enabled
    /// ticket/auth schema. These are storage fixtures, not SDK/C qualification.
    fn original_database(s:&ExpectedScope)->Connection {
        let db=Connection::open_in_memory().unwrap();db.execute_batch(r#"
PRAGMA foreign_keys=ON;
CREATE TABLE work_items(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,work_id TEXT NOT NULL,PRIMARY KEY(tenant_id,domain_id,work_id));
CREATE TABLE run_bindings(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,binding_id TEXT NOT NULL,work_id TEXT NOT NULL,PRIMARY KEY(tenant_id,domain_id,binding_id),FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items);
CREATE TABLE actions(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,action_id TEXT NOT NULL,work_id TEXT NOT NULL,binding_id TEXT NOT NULL,spec_digest TEXT NOT NULL,body BLOB NOT NULL,PRIMARY KEY(tenant_id,domain_id,action_id),FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items,FOREIGN KEY(tenant_id,domain_id,binding_id) REFERENCES run_bindings);
CREATE TABLE attempts(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,attempt_id TEXT NOT NULL,action_id TEXT NOT NULL,purpose TEXT NOT NULL CHECK(purpose IN('EXECUTE','QUERY')),binding_id TEXT NOT NULL,mapped_digest TEXT NOT NULL,mapped_body BLOB NOT NULL,send_grant BLOB NOT NULL,PRIMARY KEY(tenant_id,domain_id,attempt_id),FOREIGN KEY(tenant_id,domain_id,action_id) REFERENCES actions,FOREIGN KEY(tenant_id,domain_id,binding_id) REFERENCES run_bindings);
CREATE UNIQUE INDEX one_initial_execute ON attempts(tenant_id,domain_id,action_id) WHERE purpose='EXECUTE';
CREATE TABLE effect_claims(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,effect_scope TEXT NOT NULL,business_key TEXT NOT NULL,action_id TEXT NOT NULL,PRIMARY KEY(tenant_id,domain_id,effect_scope,business_key),FOREIGN KEY(tenant_id,domain_id,action_id) REFERENCES actions);
CREATE TABLE allocations(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,allocation_id TEXT NOT NULL,work_id TEXT NOT NULL,PRIMARY KEY(tenant_id,domain_id,allocation_id),FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items);
CREATE TABLE reservations(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,reservation_id TEXT NOT NULL,allocation_id TEXT NOT NULL,maximum INTEGER NOT NULL,PRIMARY KEY(tenant_id,domain_id,reservation_id),FOREIGN KEY(tenant_id,domain_id,allocation_id) REFERENCES allocations);
"#).unwrap();
        db.execute("INSERT INTO work_items VALUES(?1,?2,?3)",params![s.tenant,s.domain,s.work_id]).unwrap();
        for binding in [s.original_binding_id.as_str(),"new-binding"] {db.execute("INSERT INTO run_bindings VALUES(?1,?2,?3,?4)",params![s.tenant,s.domain,binding,s.work_id]).unwrap();}
        db.execute("INSERT INTO actions VALUES(?1,?2,?3,?4,?5,?6,?7)",params![s.tenant,s.domain,s.action_id,s.work_id,s.original_binding_id,s.spec_digest,canonical(&original_spec()).unwrap()]).unwrap();
        db.execute("INSERT INTO attempts VALUES(?1,?2,?3,?4,'EXECUTE',?5,?6,?7,?8)",params![s.tenant,s.domain,s.root_attempt_id,s.action_id,s.original_binding_id,s.old_mapping_digest,canonical(&original_mapping()).unwrap(),canonical(&serde_json::to_value(grant(s)).unwrap()).unwrap()]).unwrap();
        db.execute("INSERT INTO effect_claims VALUES(?1,?2,'account:PURCHASE_SUBMIT',?3,?4)",params![s.tenant,s.domain,s.business_key,s.action_id]).unwrap();
        let allocation=crate::protocol::object_id("allocation",&[&s.work_id,"PURCHASE","TEST_CNY_FEN"]);
        db.execute("INSERT INTO allocations VALUES(?1,?2,?3,?4)",params![s.tenant,s.domain,allocation,s.work_id]).unwrap();
        db.execute("INSERT INTO reservations VALUES(?1,?2,?3,?4,24)",params![s.tenant,s.domain,s.reservation_ids[0],allocation]).unwrap();
        install(&db).unwrap();assert!(db.query_row("PRAGMA foreign_keys",[],|r|r.get::<_,bool>(0)).unwrap());db
    }
    fn actor(pid:&str)->ActorIdentity { ActorIdentity {pid:pid.into(),creation_time:"123456789".into(),instance_nonce:"a".repeat(64),database_file_identity:format!("volume:file-{pid}")} }
    fn scope()->ExpectedScope {
        let mut value=json!({});
        for (key,text) in [("tenant","t"),("domain","d"),("installationId","install"),("workId","p"),("actionId","action"),("rootAttemptId","old"),("oldAttemptId","old"),("oldBindingId","old-binding"),("originalBindingId","old-binding"),("continuationId","h08"),("targetRunId","new-run"),("claimId","claim"),("sourceAccount","account"),("businessKey","business"),("writerGeneration","4"),("oldSenderFence","3"),("senderFence","4"),("contextEpoch","0"),("authorizationHeadRevision","0"),("businessNotAfter","2030-01-01T00:02:00.000Z")] { value[key]=json!(text); }
        for key in ["specDigest","oldMappingDigest","oldGrantDigest","readSetDigest","currentRecoveryProofDigest","dependencyDigest","requestNonce","checkpointDigest","checkpointOwnerHead"] {value[key]=json!("b".repeat(64));}
        value["reservationIds"]=json!(["reserve"]);value["ownerOrigin"]=json!({"version":"purchase-parent-owner/1","ledgerId":"stable","ownerId":"owner","installationId":"install","tenant":"t","domain":"d","ownerProcess":{"pid":"100","creationTime":"123456700"}});
        value["actors"]=json!({"PURCHASE_D":actor("101"),"PURCHASE_SOURCE":actor("102")});value["birthIds"]=json!({"PURCHASE_D":"d-g3","PURCHASE_SOURCE":"s-g3"});value["notCreated"]=json!([]);
        let mut scope:ExpectedScope=serde_json::from_value(value).unwrap();scope.spec_digest=hash(&original_spec()).unwrap();scope.old_mapping_digest=hash(&original_mapping()).unwrap();scope.claim_id=scope.business_key.clone();scope.reservation_ids=vec![crate::protocol::object_id("reservation",&[&scope.action_id,"PURCHASE","TEST_CNY_FEN"])];scope.old_grant_digest=hash(&serde_json::to_value(grant(&scope)).unwrap()).unwrap();scope
    }
    fn grant(s:&ExpectedScope)->SendGrant {SendGrant {tenant:s.tenant.clone(),domain:s.domain.clone(),attempt_id:s.root_attempt_id.clone(),subject_id:s.action_id.clone(),purpose:"EXECUTE".into(),sender_fence:3,mapped_request_digest:s.old_mapping_digest.clone(),not_after:"2030-01-01T00:00:05.000Z".into()}}
    fn reads()->AuthorizationReadSet {AuthorizationReadSet {ticket_id:"ticket".into(),now:"2030-01-01T00:00:10.000Z".into(),grant_not_after:"2030-01-01T00:00:30.000Z".into(),current_read_set_digest:"c".repeat(64),execution_binding_id:"new-binding".into(),current_recovery_proof_digest:"b".repeat(64),target_qualification_digest:"d".repeat(64),sdk_start_witness_digest:"e".repeat(64),expected_head_revision:0}}
    #[test]
    fn precheck_is_non_consuming_but_ack_or_changed_frame_is_not() {
        let (scope,mut st,key,issuer)=fixture();
        let old=st.journal.entries.clone();st.journal.entries.clear();st.journal.head_sha256=hash(&st.journal.origin).unwrap();
        let frame=json!({"grant":grant(&scope),"mapping":original_mapping()});
        let body=json!({"actionId":scope.action_id,"attemptId":scope.old_attempt_id,"role":"PURCHASE_D","birthId":scope.birth_ids["PURCHASE_D"],"channel":"PURCHASE_D","method":"precheck","frame":frame,"frameSha256":hash(&frame).unwrap()});
        for e in old {if e.kind=="EXITED" && e.body["role"]=="PURCHASE_D" {push(&mut st.journal,"D_PRECHECK",body.clone());}push(&mut st.journal,&e.kind,e.body);}
        assert!(validate_owner_proof(&signed(&st,&key),&scope,&issuer,&reads().now).is_ok());
        let mut changed=st.clone();let entries=changed.journal.entries.clone();changed.journal.entries.clear();changed.journal.head_sha256=hash(&changed.journal.origin).unwrap();
        for e in entries {let mut value=e.body;if e.kind=="D_PRECHECK" {value["frame"]["mapping"]["businessKey"]=json!("changed");value["frameSha256"]=json!(hash(&value["frame"]).unwrap());}push(&mut changed.journal,&e.kind,value);}
        assert!(validate_owner_proof(&signed(&changed,&key),&scope,&issuer,&reads().now).is_err());
        push(&mut st.journal,"PIPE_FORWARD",json!({"actionId":scope.action_id,"channel":"PURCHASE_D","method":"dispatch"}));
        assert!(validate_owner_proof(&signed(&st,&key),&scope,&issuer,&reads().now).is_err());
    }
    fn push(journal:&mut Journal,kind:&str,body:Value) {
        let mut entry=Entry {sequence:(journal.entries.len()+1).to_string(),previous_sha256:journal.head_sha256.clone(),kind:kind.into(),body,sha256:String::new()};entry.sha256=entry_digest(&entry).unwrap();journal.head_sha256=entry.sha256.clone();journal.entries.push(entry);
    }
    fn signed(statement:&Statement,key:&SigningKey)->Value {
        let body=serde_json::to_value(statement).unwrap();let mut message=PREFIX.to_vec();message.extend(crate::federation_messages::unhex::<32>(&hash(&body).unwrap()).unwrap());
        json!({"statement":body,"signature":key.sign(&message).to_bytes().iter().map(|b|format!("{b:02x}")).collect::<String>()})
    }
    fn fixture()->(ExpectedScope,Statement,SigningKey,String) {
        let mut scope=scope();let mut journal=Journal {origin:scope.owner_origin.clone(),entries:vec![],head_sha256:hash(&scope.owner_origin).unwrap()};
        for (role,identity) in &scope.actors {
            push(&mut journal,"BIRTH_INTENT",json!({"role":role,"birthId":scope.birth_ids[role],"actionId":"action","attemptId":"old","grantSha256":scope.old_grant_digest}));
            push(&mut journal,"CREATED",json!({"role":role,"birthId":scope.birth_ids[role],"actionId":"action","attemptId":"old","identity":identity}));
        }
        scope.checkpoint_owner_head=journal.head_sha256.clone();
        for (role,identity) in &scope.actors {push(&mut journal,"EXITED",json!({"role":role,"birthId":scope.birth_ids[role],"actionId":"action","attemptId":"old","identity":identity,"waitCompleted":true}));}
        push(&mut journal,"FROZEN",json!({"actionId":"action","attemptId":"old","grantSha256":scope.old_grant_digest,"checkpointDigest":scope.checkpoint_digest}));
        let statement=Statement {version:"first-send-owner-proof/1".into(),purpose:"UNFORWARDED_EXECUTE".into(),scope:scope.clone(),not_before:"2030-01-01T00:00:00.000Z".into(),not_after:"2030-01-01T00:01:00.000Z".into(),owner_alive_with_creation_handles:true,journal};
        let key=SigningKey::from_bytes(&[7;32]);let issuer=key.verifying_key().to_bytes().iter().map(|b|format!("{b:02x}")).collect();(scope,statement,key,issuer)
    }
    #[test] fn complete_live_owner_history_with_exact_exits_can_prepare_only() {
        let (scope,statement,key,issuer)=fixture();let proof=validate_owner_proof(&signed(&statement,&key),&scope,&issuer,"2030-01-01T00:00:10.000Z").unwrap();assert_eq!(proof.scope().old_attempt_id,"old");
        let db=original_database(&scope);assert!(insert_ticket(&db,"ticket",&proof).is_err());db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let original=grant(&scope);let first=insert_ticket(&db,"ticket",&proof).unwrap();assert_eq!(insert_ticket(&db,"ticket",&proof).unwrap(),first);assert!(is_closed_grant(&db,&original).unwrap());assert!(insert_ticket(&db,"competing",&proof).is_err());
        assert!(db.execute("UPDATE first_send_tickets SET body=x'00'",[]).is_err());db.execute_batch("ROLLBACK").unwrap();assert!(!is_closed_grant(&db,&original).unwrap());
    }
    #[test] fn prepared_ticket_requalification_is_append_only_cas_and_preserves_business_window() {
        let (s,st,key,issuer)=fixture();let now="2030-01-01T00:00:10.000Z";
        let p=validate_owner_proof(&signed(&st,&key),&s,&issuer,now).unwrap();
        let db=original_database(&s);db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let original=insert_ticket(&db,"ticket",&p).unwrap();let digest=hash(&original).unwrap();
        let mut next=s.clone();next.writer_generation="5".into();next.sender_fence="5".into();next.current_recovery_proof_digest="f".repeat(64);
        let mut statement=st.clone();statement.scope=next.clone();
        let proof=validate_owner_proof(&signed(&statement,&key),&next,&issuer,now).unwrap();
        let revised=requalify_ticket(&db,"ticket",&digest,&proof).unwrap();
        assert_eq!(effective_ticket(&db,"t","d","ticket").unwrap(),revised);
        assert_eq!(db.query_row("SELECT body FROM first_send_tickets",[],|r|r.get::<_,Vec<u8>>(0)).unwrap(),canonical(&original).unwrap());
        assert!(requalify_ticket(&db,"ticket",&digest,&proof).is_err());
        let mut changed=next;changed.business_not_after="2030-01-01T00:03:00.000Z".into();statement.scope=changed.clone();
        let proof=validate_owner_proof(&signed(&statement,&key),&changed,&issuer,now).unwrap();
        assert!(requalify_ticket(&db,"ticket",&hash(&revised).unwrap(),&proof).is_err());
        assert!(db.execute("DELETE FROM first_send_ticket_requalifications",[]).is_err());
    }
    #[test] fn later_birth_pair_can_refreeze_the_same_grant_without_erasing_the_earlier_prefix() {
        let (mut s,mut st,key,issuer)=fixture();
        for role in ["PURCHASE_D","PURCHASE_SOURCE"] {
            s.birth_ids.insert(role.into(),format!("{role}-next"));let identity=actor(if role=="PURCHASE_D"{"201"}else{"202"});s.actors.insert(role.into(),identity.clone());
            push(&mut st.journal,"BIRTH_INTENT",json!({"actionId":"action","attemptId":"old","role":role,"birthId":s.birth_ids[role],"grantSha256":s.old_grant_digest}));
            push(&mut st.journal,"CREATED",json!({"actionId":"action","attemptId":"old","role":role,"birthId":s.birth_ids[role],"identity":identity}));
            push(&mut st.journal,"EXITED",json!({"actionId":"action","attemptId":"old","role":role,"birthId":s.birth_ids[role],"identity":identity,"waitCompleted":true}));
        }
        st.scope=s.clone();assert!(validate_owner_proof(&signed(&st,&key),&s,&issuer,&reads().now).is_err());
        push(&mut st.journal,"FROZEN",json!({"actionId":"action","attemptId":"old","grantSha256":s.old_grant_digest,"checkpointDigest":s.checkpoint_digest}));
        assert!(validate_owner_proof(&signed(&st,&key),&s,&issuer,&reads().now).is_ok());
    }
    #[test] fn any_possible_business_forward_is_not_proof_of_nonconsumption() {
        for (channel,method) in [("PURCHASE_D","dispatch"),("PURCHASE_SOURCE","execute"),("PURCHASE_SOURCE","query")] {
            let (scope,mut statement,key,issuer)=fixture();push(&mut statement.journal,"PIPE_FORWARD",json!({"actionId":"action","channel":channel,"method":method}));
            assert!(matches!(validate_owner_proof(&signed(&statement,&key),&scope,&issuer,"2030-01-01T00:00:10.000Z"),Err(e) if e=="FIRST_SEND_POSSIBLY_FORWARDED"));
        }
    }
    #[test] fn lost_recreated_or_tampered_owner_history_and_wrong_scope_are_rejected() {
        for variant in 0..4 {
            let (scope,mut statement,key,issuer)=fixture();match variant {0=>statement.journal.origin["ledgerId"]=json!("replacement"),1=>statement.journal.entries.clear(),2=>statement.journal.entries[0].body["actionId"]=json!("other"),_=>statement.scope.sender_fence="5".into()};
            assert!(validate_owner_proof(&signed(&statement,&key),&scope,&issuer,"2030-01-01T00:00:10.000Z").is_err());
        }
    }
    #[test] fn expired_wrong_signer_or_no_longer_live_owner_cannot_issue_a_ticket() {
        let (scope,mut statement,key,issuer)=fixture();assert!(validate_owner_proof(&signed(&statement,&key),&scope,&issuer,"2030-01-01T00:01:00.000Z").is_err());
        assert!(validate_owner_proof(&signed(&statement,&SigningKey::from_bytes(&[8;32])),&scope,&issuer,"2030-01-01T00:00:10.000Z").is_err());
        statement.owner_alive_with_creation_handles=false;assert!(validate_owner_proof(&signed(&statement,&key),&scope,&issuer,"2030-01-01T00:00:10.000Z").is_err());
    }
    #[test] fn typed_authorization_reuses_original_grant_and_exact_replay_without_renewal() {
        let (scope,statement,key,issuer)=fixture();let p=validate_owner_proof(&signed(&statement,&key),&scope,&issuer,&reads().now).unwrap();let db=original_database(&scope);db.execute_batch("BEGIN IMMEDIATE").unwrap();insert_ticket(&db,"ticket",&p).unwrap();let old=grant(&scope);let original=canonical(&serde_json::to_value(&old).unwrap()).unwrap();let r=reads();let a=issue_authorization(&db,&p,&old,&old,&r).unwrap();assert_eq!(issue_authorization(&db,&p,&old,&old,&r).unwrap(),a);assert_eq!(current_authorization(&db,"t","d","old").unwrap(),Some(a.clone()));assert_eq!(canonical(&serde_json::to_value(&old).unwrap()).unwrap(),original);
        assert!(matches_current_grant(&db,&a,&r.current_recovery_proof_digest,&r.current_read_set_digest,4,&r.now).unwrap());assert!(!matches_current_grant(&db,&serde_json::to_value(&old).unwrap(),&r.current_recovery_proof_digest,&r.current_read_set_digest,4,&r.now).unwrap());assert!(!matches_current_grant(&db,&a,&r.current_recovery_proof_digest,&r.current_read_set_digest,4,"2030-01-01T00:00:30.000Z").unwrap());
        let mut changed=reads();changed.execution_binding_id="another".into();assert!(matches!(issue_authorization(&db,&p,&old,&old,&changed),Err(e) if e=="IDEMPOTENCY_CONFLICT"));
    }
    #[test] fn maximum_fence_never_omits_expired_or_nonhead_authorizations() {
        let (s,statement,key,issuer)=fixture();let p=validate_owner_proof(&signed(&statement,&key),&s,&issuer,&reads().now).unwrap();let db=original_database(&s);db.execute_batch("BEGIN IMMEDIATE").unwrap();insert_ticket(&db,"ticket",&p).unwrap();issue_authorization(&db,&p,&grant(&s),&grant(&s),&reads()).unwrap();db.execute("INSERT INTO first_send_authorizations VALUES('t','d','old','historical','action','ticket',7,'2000-01-01T00:00:00.000Z',x'7b7d')",[]).unwrap();assert_eq!(maximum_transport_fence(&db,"t","d","action").unwrap(),7);
    }
    #[test] fn full_history_may_include_unrelated_births_and_safe_source_controls() {
        let (s,mut statement,key,issuer)=fixture();push(&mut statement.journal,"CREATED",json!({"actionId":"action","attemptId":"old","role":"PURCHASE_SOURCE","birthId":"future-generation","identity":actor("999")}));push(&mut statement.journal,"PIPE_FORWARD",json!({"actionId":"action","channel":"PURCHASE_SOURCE","method":"counts"}));assert!(validate_owner_proof(&signed(&statement,&key),&s,&issuer,&reads().now).is_ok());
    }
    #[test] fn a_never_created_source_needs_its_explicit_birth_resolution() {
        let (mut s,mut statement,key,issuer)=fixture();s.actors.remove("PURCHASE_SOURCE");s.not_created.insert("PURCHASE_SOURCE".into());let entries=statement.journal.entries.clone();let mut journal=Journal {origin:s.owner_origin.clone(),entries:vec![],head_sha256:hash(&s.owner_origin).unwrap()};
        for e in entries {if e.kind=="FROZEN"{continue;}if e.body["role"]=="PURCHASE_SOURCE"{if e.kind!="BIRTH_INTENT"{continue;}push(&mut journal,&e.kind,e.body);let birth=journal.head_sha256.clone();push(&mut journal,"NOT_CREATED",json!({"actionId":"action","attemptId":"old","role":"PURCHASE_SOURCE","birthId":"s-g3","neverCreated":true,"creationIntentSha256":birth}));s.checkpoint_owner_head=journal.head_sha256.clone();}else{push(&mut journal,&e.kind,e.body);}}
        push(&mut journal,"FROZEN",json!({"actionId":"action","attemptId":"old","grantSha256":s.old_grant_digest,"checkpointDigest":s.checkpoint_digest}));statement.scope=s.clone();statement.journal=journal;assert!(validate_owner_proof(&signed(&statement,&key),&s,&issuer,&reads().now).is_ok());let entry=statement.journal.entries.iter_mut().find(|e|e.kind=="NOT_CREATED").unwrap();entry.body["neverCreated"]=json!(false);assert!(validate_owner_proof(&signed(&statement,&key),&s,&issuer,&reads().now).is_err());
    }
}
