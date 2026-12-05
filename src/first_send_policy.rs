//! B authority for a fixed-installation, unconsumed original EXEC opportunity.
//! External fields identify evidence; they never supply the expected B scope.
use crate::{VerifiedContext as C, first_send::{self, ExpectedScope, ActorIdentity, AuthorizationReadSet},
    protocol::{canonical,hash_bytes,object_id},work::{id,text,qty,r,sql}};
use rusqlite::{Connection,OptionalExtension,params,OpenFlags};
use serde::Deserialize;
use serde_json::{Value,json};
use std::collections::{BTreeMap,BTreeSet};
type Result<T> = std::result::Result<T,String>;
#[path="first_send_unissued.rs"]
mod unissued;
/// Trusted original no-start OS evidence retires an activity, not its Work.
pub(crate) fn prepared_original_exit(db:&Connection,c:&C,binding:&str,witness:&Value)->Result<()> {
    let raw:Vec<u8>=db.query_row("SELECT body FROM reference_prepare_projections WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,binding],|row|row.get(0)).optional().map_err(sql)?.ok_or("FIRST_SEND_ORIGINAL_PREPARATION_EXIT_REQUIRED")?;
    let projection=crate::parse_strict(&raw)?;
    if projection["request"]["binding"]!=binding || projection["request"]["dispatch"]!=witness["prepareDispatchId"]
        || projection["principalRef"]!=r(c,&c.principal) || projection["logicalClientRef"]!=r(c,&c.logical_client) {
        return Err("FIRST_SEND_ORIGINAL_PREPARATION_EXIT_REQUIRED".into());
    }
    unissued::prepared_exit(db,c,binding,witness)
}
pub(crate) fn require_unreserved_prepare(db:&Connection,c:&C,work:&str,binding:&str)->Result<()> {
    if unissued::retired_original(db,c,work,binding)?!="PREPARATION_NEVER_STARTED" {return Err("FIRST_SEND_ORIGINAL_PREPARATION_EXIT_REQUIRED".into());}
    let raw:Vec<u8>=db.query_row("SELECT body FROM runtime_run_heads WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,binding],|r|r.get(0)).map_err(sql)?;
    prepared_original_exit(db,c,binding,&crate::parse_strict(&raw)?)
}
pub(crate) const EXTENSION:&str="v40-first-send-1";
#[derive(Clone,Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct Registration {
    pub attempt_id:String, pub continuation_id:String,pub target_run_id:String,
    pub target_profile:String,pub owner_public_key:String,pub d_database:String,pub source_database:String,
}
/// Both live egress and the read-only parent resolve the same committed B identity.
pub(crate) fn admission_owner(db:&Connection,tenant:&str,domain:&str,attempt:&str)->Result<(String,String)> {
    db.query_row("SELECT f.principal,i.logical_client_id FROM facts f JOIN command_inbox i ON i.tenant_id=f.tenant_id AND i.domain_id=f.domain_id AND i.commit_seq=f.commit_seq WHERE f.tenant_id=?1 AND f.domain_id=?2 AND ((json_extract(CAST(f.body AS TEXT),'$.command.payloadType')='AdmitAttempt' AND json_extract(CAST(f.body AS TEXT),'$.command.payload.attemptId')=?3 AND json_extract(CAST(f.body AS TEXT),'$.command.payload.purpose')='EXECUTE') OR (json_extract(CAST(f.body AS TEXT),'$.command.payloadType')='FirstSend' AND json_extract(CAST(f.body AS TEXT),'$.command.payload.operation')='AdmitUnissued' AND json_extract(CAST(f.body AS TEXT),'$.command.payload.attemptRef.objectId')=?3 AND EXISTS(SELECT 1 FROM first_send_unissued_admissions a WHERE a.tenant_id=f.tenant_id AND a.domain_id=f.domain_id AND a.attempt_id=?3 AND a.action_id=json_extract(CAST(f.body AS TEXT),'$.command.payload.actionRef.objectId')))) AND json_extract(CAST(f.body AS TEXT),'$.result.status')='COMMITTED' ORDER BY f.commit_seq LIMIT 1",params![tenant,domain,attempt],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?.ok_or("FIRST_SEND_ORIGINAL_ADMISSION_REQUIRED".into())
}
fn hash(v:&Value)->Result<String>{Ok(hash_bytes(&canonical(v)?))}
fn transaction(db:&Connection)->Result<()>{if db.is_autocommit(){Err("FIRST_SEND_TRANSACTION_REQUIRED".into())}else{Ok(())}}
pub(crate) fn install(db:&Connection)->Result<()> {
    first_send::install(db)?;
    unissued::install(db)?;
    crate::query_first_send::install(db)?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS first_send_owner_checkpoints(
      tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,attempt_id TEXT NOT NULL,body BLOB NOT NULL,
      PRIMARY KEY(tenant_id,domain_id,attempt_id),
      FOREIGN KEY(tenant_id,domain_id,attempt_id) REFERENCES attempts);
      CREATE TRIGGER IF NOT EXISTS fs_owner_no_update BEFORE UPDATE ON first_send_owner_checkpoints BEGIN SELECT RAISE(ABORT,'immutable owner checkpoint'); END;
      CREATE TRIGGER IF NOT EXISTS fs_owner_no_delete BEFORE DELETE ON first_send_owner_checkpoints BEGIN SELECT RAISE(ABORT,'immutable owner checkpoint'); END;").map_err(sql)
      ?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS first_send_policy_anchors(
      tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,ticket_id TEXT NOT NULL,body BLOB NOT NULL,
      PRIMARY KEY(tenant_id,domain_id,ticket_id),
      FOREIGN KEY(tenant_id,domain_id,ticket_id) REFERENCES first_send_tickets);
      CREATE TRIGGER IF NOT EXISTS fs_policy_no_update BEFORE UPDATE ON first_send_policy_anchors BEGIN SELECT RAISE(ABORT,'immutable first-send business'); END;
      CREATE TRIGGER IF NOT EXISTS fs_policy_no_delete BEFORE DELETE ON first_send_policy_anchors BEGIN SELECT RAISE(ABORT,'immutable first-send business'); END;").map_err(sql)
}
pub(crate) fn validate(c:&Value)->Result<()> {
    let mut shape=c.clone();
    // Reuse the frozen framing checks, then validate this extension's own body.
    shape["expectedVersions"]=json!({"domain":c["expectedVersions"]["domain"],"work":c["expectedVersions"]["work"]});
    crate::risk_s1::validate_frame(&shape,EXTENSION,"FirstSend","work")?;
    let p=c["payload"].as_object().ok_or("INVALID_CONTRACT")?;
    let allowed:&[&str]=match text(&c["payload"],"operation")? {
        "RegisterOwner"=>&["operation","attemptRef","ownerCheckpoint"],
        "AdmitUnissued"=>&["operation","attemptRef","actionRef","basisDigest"],
        "ReserveUnissued"=>&["operation","attemptRef","actionRef","bindingRef","spec","basisDigest"],
        "Prepare"=>&["operation","attemptRef","ticketId","ownerProof","basisDigest"],
        "Requalify"=>&["operation","attemptRef","ticketId","previousTicketDigest","ownerProof","basisDigest"],
        "Authorize"=>&["operation","attemptRef","ticketRef","targetBindingRef","basisDigest"],
        "QueryAuthorize"=>&["operation","attemptRef"],
        "QueryReauthorize"=>&["operation","attemptRef","previousAuthorizationRef"],
        _=>return Err("INVALID_CONTRACT".into()),
    };
    if p.len()!=allowed.len() || p.keys().any(|k|!allowed.contains(&k.as_str())){return Err("INVALID_CONTRACT".into());}
    id(&c["payload"],"attemptRef")?;
    if c["payload"]["operation"]=="ReserveUnissued" {
        unissued::validate_spec(&c["payload"]["spec"])?;
        for field in ["actionRef","attemptRef","bindingRef"] {
            let value=id(&c["payload"],field)?;
            if value.len()>128 || !value.bytes().next().is_some_and(|b|b.is_ascii_alphanumeric())
                || !value.bytes().all(|b|b.is_ascii_alphanumeric() || b"._:-".contains(&b)) {return Err("INVALID_CONTRACT:original identity".into());}
        }
    }
    fn refs(v:&Value)->bool {
      match v {
        Value::Object(m)=>{
          if m.contains_key("objectId") && (m.len()!=3 || ["tenantId","authorityDomain","objectId"].iter().any(|k|!m.get(*k).is_some_and(|v|v.as_str().is_some_and(|v|!v.is_empty())))){return false;}
          m.values().all(refs)
        },Value::Array(a)=>a.iter().all(refs),_=>true
      }
    }
    if !refs(c){return Err("INVALID_CONTRACT:first-send ref".into());}
    Ok(())
}
fn entry<'a>(entries:&'a [Registration],attempt:&str)->Result<&'a Registration>{
    let mut found=entries.iter().filter(|e|e.attempt_id==attempt);
    let e=found.next().ok_or("FIRST_SEND_OWNER_NOT_REGISTERED")?;
    if found.next().is_some(){return Err("INVALID_HOST_CONFIGURATION".into());}Ok(e)
}
struct Original {work:String,binding:String,action:String,spec:Value,mapping:Value,grant:Value,
    work_revision:i64,contract_revision:i64,plan_revision:i64,action_revision:i64,attempt_revision:i64,contract:Value}
fn business_snapshot(db:&Connection,c:&C,o:&Original)->Result<Value>{
    let purchase:Vec<u8>=db.query_row("SELECT body FROM purchase_s2_work WHERE tenant=?1 AND domain=?2 AND work=?3",params![c.tenant,c.domain,o.work],|r|r.get(0)).optional().map_err(sql)?.ok_or("FIRST_SEND_PURCHASE_REQUIRED")?;
    let plan:Vec<u8>=db.query_row("SELECT body FROM plan_state WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND revision=?4",params![c.tenant,c.domain,o.work,o.plan_revision],|r|r.get(0)).map_err(sql)?;
    Ok(json!({"version":"first-send-policy-anchor/1","tenant":c.tenant,"domain":c.domain,"work":o.work,"action":o.action,
        "attempt":text(&o.grant,"attempt_id")?,"originalBinding":o.binding,"workRevision":o.work_revision.to_string(),
        "contractRevision":o.contract_revision.to_string(),"contractDigest":hash(&o.contract)?,
        "planRevision":o.plan_revision.to_string(),"planDigest":hash_bytes(&plan),"purchaseDigest":hash_bytes(&purchase),
        "contextEpoch":crate::context_s3::epoch(db,c,&o.work)?.to_string()}))
}
fn record_business_anchor(db:&Connection,c:&C,ticket:&str,o:&Original)->Result<()>{
    transaction(db)?;let body=canonical(&json!({"ticket":ticket,"business":business_snapshot(db,c,o)?}))?;
    let prior:Option<Vec<u8>>=db.query_row("SELECT body FROM first_send_policy_anchors WHERE tenant_id=?1 AND domain_id=?2 AND ticket_id=?3",params![c.tenant,c.domain,ticket],|r|r.get(0)).optional().map_err(sql)?;
    if prior.as_ref().is_some_and(|v|v!=&body){return Err("FIRST_SEND_BUSINESS_CHANGED".into());}
    db.execute("INSERT OR IGNORE INTO first_send_policy_anchors VALUES(?1,?2,?3,?4)",params![c.tenant,c.domain,ticket,body]).map_err(sql)?;Ok(())
}
fn check_business_anchor(db:&Connection,c:&C,ticket:&str,o:&Original)->Result<()>{
    transaction(db)?;
    let body:Vec<u8>=db.query_row("SELECT body FROM first_send_policy_anchors WHERE tenant_id=?1 AND domain_id=?2 AND ticket_id=?3",params![c.tenant,c.domain,ticket],|r|r.get(0)).optional().map_err(sql)?.ok_or("FIRST_SEND_BUSINESS_ANCHOR_REQUIRED")?;
    if body!=canonical(&json!({"ticket":ticket,"business":business_snapshot(db,c,o)?}))?{return Err("FIRST_SEND_BUSINESS_CHANGED".into());}Ok(())
}
fn original(db:&Connection,c:&C,attempt:&str)->Result<Original>{
    let row:(String,String,String,Vec<u8>,Vec<u8>,Vec<u8>,i64,i64,String)=db.query_row(
      "SELECT a.work_id,a.binding_id,a.action_id,a.body,t.mapped_body,t.send_grant,a.revision,t.revision,a.effect_knowledge
       FROM attempts t JOIN actions a USING(tenant_id,domain_id,action_id)
       WHERE t.tenant_id=?1 AND t.domain_id=?2 AND t.attempt_id=?3 AND t.purpose='EXECUTE' AND t.binding_id=a.binding_id",
      params![c.tenant,c.domain,attempt],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?))).map_err(sql)?;
    if !matches!(row.8.as_str(),"POSSIBLE"|"NO_ATTEMPT"){return Err("FIRST_SEND_ORIGINAL_RESULT_REQUIRED".into());}
    let (state,work_revision,contract)=crate::work::work(db,c,&row.0)?;
    if state!="ACCEPTED" || contract["ownerRef"]!=r(c,&c.principal){return Err("DENIED".into());}
    let contract_revision=db.query_row("SELECT contract_revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,row.0],|r|r.get(0)).map_err(sql)?;
    let plan_revision=db.query_row("SELECT coalesce(max(revision),0) FROM plan_state WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,row.0],|r|r.get(0)).map_err(sql)?;
    Ok(Original{work:row.0,binding:row.1,action:row.2,spec:crate::parse_strict(&row.3)?,mapping:crate::parse_strict(&row.4)?,grant:crate::parse_strict(&row.5)?,work_revision,contract_revision,plan_revision,action_revision:row.6,attempt_revision:row.7,contract})
}
fn current(db:&Connection,c:&C,o:&Original)->Result<(Value,String,String)> {
    transaction(db)?;
    let (generation,mode):(i64,String)=db.query_row("SELECT writer_generation,mode FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",params![c.tenant,c.domain],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
    if !c.can_read_results || !c.permissions.contains("first-send.authorize") || !c.permissions.contains("attempt.admit")
      || generation!=c.writer_generation || generation<2 || mode!="SERVING" || !crate::authority::allowed(db,c)?
      || !c.active_principals.contains(&c.principal){return Err("FIRST_SEND_CURRENT_AUTHORITY_REQUIRED".into());}
    crate::authority::write_work(db,c,&o.work,"attempt.admit")?;
    crate::federation_shared::recheck(db,c,&o.action)?;
    crate::federation::admission(db,c,&o.work)?;
    for exposure in o.spec["maxExposure"].as_array().ok_or("FIRST_SEND_ORIGINAL_SCOPE")? {
        let reservation=object_id("reservation",&[&o.action,text(exposure,"dimension")?,text(exposure,"unit")?]);
        let (confirmed,finality,outstanding,maximum):(i64,bool,i64,i64)=db.query_row(
          "SELECT r.confirmed,r.finality,a.outstanding,r.maximum FROM reservations r JOIN allocations a USING(tenant_id,domain_id,allocation_id) WHERE r.tenant_id=?1 AND r.domain_id=?2 AND r.reservation_id=?3 AND a.work_id=?4",
          params![c.tenant,c.domain,reservation,o.work],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).map_err(sql)?;
        if confirmed!=0 || finality || maximum!=qty(exposure,"amount")? || outstanding<maximum{return Err("FIRST_SEND_ORIGINAL_RESERVATION_REQUIRED".into());}
    }
    let (purchase,until)=crate::purchase_s2::first_send_business_basis(db,c,&o.work,&o.spec)?;
    let admitted:Option<(String,String,String)>=db.query_row("SELECT json_extract(CAST(body AS TEXT),'$.command.payload.contextEpoch'),json_extract(CAST(body AS TEXT),'$.command.payload.executionEpoch'),json_extract(CAST(body AS TEXT),'$.command.payload.dependencySetDigest.hex') FROM facts WHERE tenant_id=?1 AND domain_id=?2 AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='AdmitAttempt' AND json_extract(CAST(body AS TEXT),'$.command.payload.attemptId')=?3 AND json_extract(CAST(body AS TEXT),'$.command.payload.purpose')='EXECUTE' AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED' ORDER BY commit_seq LIMIT 1",params![c.tenant,c.domain,text(&o.grant,"attempt_id")?],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sql)?;
    let admitted=match admitted {Some(value)=>value,None=>unissued::original_context(db,c,o)?};
    if admitted.0!=crate::context_s3::epoch(db,c,&o.work)?.to_string() || purchase["epoch"]!=admitted.1 || purchase["dependencyDigest"]!=admitted.2 {
        return Err("FIRST_SEND_ORIGINAL_CONTEXT_CHANGED".into());
    }
    let until=until.min(crate::authority::business_deadline(db,c,&o.work)?);
    let proof:String=db.query_row("SELECT digest FROM requalification_proofs WHERE tenant_id=?1 AND domain_id=?2 AND writer_generation=?3 AND consumed=1 AND not_after>?4 ORDER BY rowid DESC LIMIT 1",params![c.tenant,c.domain,c.writer_generation,c.now],|r|r.get(0)).optional().map_err(sql)?.ok_or("FIRST_SEND_CURRENT_PROOF_REQUIRED")?;
    let quarantined:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM scope_quarantines WHERE tenant_id=?1 AND domain_id=?2 AND effect_scope=?3)",params![c.tenant,c.domain,text(&o.spec["businessConflictRef"],"effectScope")?],|r|r.get(0)).map_err(sql)?;
    if quarantined{return Err("FIRST_SEND_SCOPE_QUARANTINED".into());}
    Ok((purchase,until,proof))
}
fn owner(db:&Connection,c:&C,attempt:&str)->Result<Value>{
    let body:Vec<u8>=db.query_row("SELECT body FROM first_send_owner_checkpoints WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3",params![c.tenant,c.domain,attempt],|r|r.get(0)).optional().map_err(sql)?.ok_or("FIRST_SEND_OWNER_CHECKPOINT_REQUIRED")?;
    crate::parse_strict(&body)
}
fn verify_registration(value:&Value,e:&Registration,installation:&str,c:&C)->Result<()> {
    use ed25519_dalek::{Signature,VerifyingKey};use crate::federation_messages::unhex;
    let statement=&value["statement"];
    if !value.as_object().is_some_and(|m|m.len()==2 && m.contains_key("statement") && m.contains_key("signature"))
      || !statement.as_object().is_some_and(|m|m.len()==6 && ["version","attemptRef","installationId","origin","checkpointDigest","ownerHead"].iter().all(|k|m.contains_key(*k)))
      || statement["version"]!="first-send-owner-checkpoint/1"
      || statement["attemptRef"]!=r(c,&e.attempt_id) || statement["installationId"]!=installation
      || statement["origin"]["installationId"]!=installation || statement["origin"]["tenant"]!=c.tenant
      || statement["origin"]["domain"]!=c.domain || statement["origin"]["version"]!="purchase-parent-owner/1" {
        return Err("FIRST_SEND_OWNER_CHECKPOINT_REQUIRED".into());
    }
    for k in ["checkpointDigest","ownerHead"]{unhex::<32>(text(statement,k)?)?;}
    let mut bytes=b"agentos-first-send-checkpoint/1\0".to_vec();bytes.extend(unhex::<32>(&hash(statement)?)?);
    VerifyingKey::from_bytes(&unhex::<32>(&e.owner_public_key)?).map_err(|_|"FIRST_SEND_OWNER_SIGNATURE")?
      .verify_strict(&bytes,&Signature::from_bytes(&unhex::<64>(text(value,"signature")?)?)).map_err(|_|"FIRST_SEND_OWNER_SIGNATURE".to_owned())
}
fn versions(db:&Connection,c:&C,o:&Original,head:i64,target:Option<&str>)->Result<Value>{
    let domain:i64=db.query_row("SELECT revision FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",params![c.tenant,c.domain],|r|r.get(0)).map_err(sql)?;
    let old=crate::actions::binding(db,c,&o.binding)?.1;
    let version=|object:&str,n:i64|json!({"ref":r(c,object),"revision":n.to_string()});
    let mut v=json!({"domain":version(&c.domain,domain),"work":version(&o.work,o.work_revision),
      "contract":version(&object_id("contract",&[&o.work,&o.contract_revision.to_string()]),o.contract_revision),
      "plan":version(&object_id("plan",&[&o.work]),o.plan_revision),"action":version(&o.action,o.action_revision),
      "attempt":version(&o.grant["attempt_id"].as_str().ok_or("FIRST_SEND_ORIGINAL_SCOPE")?,o.attempt_revision),
      "oldBinding":version(&o.binding,old),"context":version(&o.work,crate::context_s3::epoch(db,c,&o.work)?),
      "lineage":version(&format!("first-send:{}",text(&o.grant,"attempt_id")?),head)});
    if let Some(target)=target {v["targetBinding"]=version(target,crate::actions::binding(db,c,target)?.1);}
    Ok(v)
}
fn head(db:&Connection,c:&C,attempt:&str)->Result<i64>{
    Ok(first_send::lineage::current_authorization(db,&c.tenant,&c.domain,attempt)?.map_or(0,|v|v["headRevision"].as_str().and_then(|v|v.parse().ok()).unwrap_or(-1)))
}
fn ledger_digest(db:&Connection,c:&C,o:&Original,purchase:&Value,proof:&str,versions:&Value)->Result<String>{
    let original=json!({"spec":o.spec,"mapping":o.mapping,"grant":o.grant,"contract":o.contract,
      "versions":versions,"purchase":purchase,"recoveryProofDigest":proof,"writerGeneration":c.writer_generation.to_string(),"senderFence":c.sender_fence.to_string()});
    // Includes full persistent resource and original effect identity history.
    let mut rows=Vec::new();
    for query in [
      "SELECT body FROM purchase_s2_work WHERE tenant=?1 AND domain=?2 AND work=?3",
      "SELECT body FROM plan_state WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 ORDER BY revision",
    ] {let mut s=db.prepare(query).map_err(sql)?;rows.push(s.query_map(params![c.tenant,c.domain,o.work],|r|r.get::<_,Vec<u8>>(0)).map_err(sql)?.collect::<std::result::Result<Vec<_>,_>>().map_err(sql)?.into_iter().map(|v|hash_bytes(&v)).collect::<Vec<_>>());}
    let mut resources=Vec::new();
    for query in [
      "SELECT allocation_id,dimension,unit,approved,charged,outstanding,child_net,overrun,revision FROM allocations WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 ORDER BY allocation_id",
      "SELECT r.reservation_id,r.allocation_id,r.maximum,r.confirmed,r.source_revision,r.finality,r.last_digest,r.meter,r.account,r.stream,r.mode,r.revision FROM reservations r JOIN allocations a USING(tenant_id,domain_id,allocation_id) WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.work_id=?3 ORDER BY r.reservation_id",
      "SELECT u.usage_id,u.reservation_id,u.debit,u.refund,u.before_total,u.after_total,u.body FROM usage_charge_entries u JOIN reservations r USING(tenant_id,domain_id,reservation_id) JOIN allocations a USING(tenant_id,domain_id,allocation_id) WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.work_id=?3 ORDER BY u.usage_id",
      "SELECT e.effect_scope,e.business_key,e.action_id FROM effect_claims e JOIN actions a USING(tenant_id,domain_id,action_id) WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.work_id=?3 ORDER BY e.effect_scope,e.business_key",
    ] {
      let mut s=db.prepare(query).map_err(sql)?;let count=s.column_count();
      let values=s.query_map(params![c.tenant,c.domain,o.work],|row|{
        use rusqlite::types::ValueRef;
        (0..count).map(|i|Ok(match row.get_ref(i)? {
          ValueRef::Null=>Value::Null,ValueRef::Integer(n)=>json!({"integer":n.to_string()}),
          ValueRef::Text(v)=>json!({"text":String::from_utf8_lossy(v)}),ValueRef::Blob(v)=>json!({"blobSha256":hash_bytes(v)}),
          ValueRef::Real(_)=>return Err(rusqlite::Error::InvalidQuery),
        })).collect::<rusqlite::Result<Vec<_>>>()
      }).map_err(sql)?.collect::<rusqlite::Result<Vec<_>>>().map_err(sql)?;
      resources.push(values);
    }
    hash(&json!({"original":original,"rows":rows,"resources":resources}))
}
fn started_ticket_predecessor(db:&Connection,c:&C,o:&Original,scope:&Value)->Result<Option<String>> {
    if scope["workId"]!=o.work || scope["originalBindingId"]!=o.binding || scope["actionId"]!=o.action {return Err("FIRST_SEND_TICKET_ORIGINAL_CHANGED".into());}
    let generation=crate::work::qty(scope,"writerGeneration")?;
    if generation>c.writer_generation {return Err("FIRST_SEND_TICKET_GENERATION".into());}
    if generation==c.writer_generation {return Ok(None);}
    let binding=object_id("binding",&[text(scope,"targetRunId")?,"0"]);
    let head:Option<Vec<u8>>=db.query_row("SELECT h.body FROM runtime_run_heads h JOIN run_bindings b USING(tenant_id,domain_id,binding_id) WHERE b.tenant_id=?1 AND b.domain_id=?2 AND b.binding_id=?3 AND b.work_id=?4",params![c.tenant,c.domain,binding,o.work],|r|r.get(0)).optional().map_err(sql)?;
    if let Some(raw)=head {
        let body=crate::parse_strict(&raw)?;let identity=&body["processIdentity"];
        if identity["pid"].as_str().and_then(|v|v.parse::<u64>().ok()).is_some_and(|v|v>0)
          && identity["creationTime"].as_str().and_then(|v|v.parse::<u64>().ok()).is_some_and(|v|v>0) {return Ok(Some(binding));}
    }
    Ok(None)
}
pub(crate) fn basis(db:&Connection,c:&C,installation:&str,entries:&[Registration],attempt:&str,journal:&Value,ticket:&str,target:Option<&str>)->Result<Value>{
    transaction(db)?;let e=entry(entries,attempt)?;let o=original(db,c,attempt)?;let (purchase,until,proof)=current(db,c,&o)?;
    let previous=first_send::lineage::current_authorization(db,&c.tenant,&c.domain,attempt)?;
    let head=head(db,c,attempt)?;let v=versions(db,c,&o,head,target)?;
    let read=ledger_digest(db,c,&o,&purchase,&proof,&v)?;
    let checkpoint=owner(db,c,attempt)?;verify_registration(&checkpoint,e,installation,c)?;
    if journal["origin"]!=checkpoint["statement"]["origin"]{return Err("FIRST_SEND_OWNER_HISTORY_REQUIRED".into());}
    let mut actors=BTreeMap::<String,ActorIdentity>::new();let mut births=BTreeMap::new();let mut not_created=BTreeSet::new();
    for value in journal["entries"].as_array().ok_or("FIRST_SEND_OWNER_HISTORY_REQUIRED")? {
      let b=&value["body"];if b["actionId"]!=o.action{continue;}
      let role=b["role"].as_str().unwrap_or("").to_owned();
      match value["kind"].as_str(){
        Some("BIRTH_INTENT")=>{births.insert(role.clone(),text(b,"birthId")?.to_owned());actors.remove(&role);not_created.remove(&role);},
        Some("CREATED")=>{actors.insert(role,serde_json::from_value(b["identity"].clone()).map_err(|_|"FIRST_SEND_OWNER_HISTORY_REQUIRED")?);},
        Some("NOT_CREATED")=>{not_created.insert(role);},_=>{}
      }
    }
    let grant=previous.as_ref().map_or(&o.grant,|v|&v["grant"]);
    let exists:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM first_send_tickets WHERE tenant_id=?1 AND domain_id=?2 AND ticket_id=?3)",params![c.tenant,c.domain,ticket],|r|r.get(0)).map_err(sql)?;
    let prior=if exists {Some(first_send::effective_ticket(db,&c.tenant,&c.domain,ticket)?)}else{None};
    let scope=prior.as_ref().map(|v|&v["scope"]);
    let same=scope.is_some_and(|s|s["writerGeneration"]==c.writer_generation.to_string());
    let started=if let Some(s)=scope {started_ticket_predecessor(db,c,&o,s)?}else{None};
    let old_binding=if same {text(scope.unwrap(),"oldBindingId")?.to_owned()}else{started.unwrap_or_else(||previous.as_ref().map_or(o.binding.clone(),|v|v["executionBindingRef"]["objectId"].as_str().unwrap_or("").to_owned()))};
    let rotated=old_binding!=o.binding || previous.is_some();
    let continuation=if same {text(scope.unwrap(),"continuationId")?.to_owned()}else if rotated {format!("{}-g{}",e.continuation_id,c.writer_generation)}else{e.continuation_id.clone()};
    let run=if same {text(scope.unwrap(),"targetRunId")?.to_owned()}else if rotated {format!("{}-g{}",e.target_run_id,c.writer_generation)}else{e.target_run_id.clone()};
    let reservations=o.spec["maxExposure"].as_array().ok_or("FIRST_SEND_ORIGINAL_SCOPE")?.iter().map(|x|Ok(object_id("reservation",&[&o.action,text(x,"dimension")?,text(x,"unit")?]))).collect::<Result<Vec<_>>>()?;
    let scope=ExpectedScope{tenant:c.tenant.clone(),domain:c.domain.clone(),installation_id:installation.into(),work_id:o.work.clone(),action_id:o.action.clone(),
      root_attempt_id:attempt.into(),old_attempt_id:attempt.into(),old_binding_id:old_binding.into(),original_binding_id:o.binding.clone(),
      continuation_id:continuation,target_run_id:run,claim_id:text(&o.mapping,"businessKey")?.into(),reservation_ids:reservations,
      source_account:id(&o.spec,"sourceAccountRef")?.into(),business_key:text(&o.mapping,"businessKey")?.into(),spec_digest:hash(&o.spec)?,old_mapping_digest:hash(&o.mapping)?,old_grant_digest:hash(grant)?,
      read_set_digest:read.clone(),current_recovery_proof_digest:proof,writer_generation:c.writer_generation.to_string(),old_sender_fence:serde_json::from_value::<crate::egress::SendGrant>(grant.clone()).map_err(|_|"FIRST_SEND_ORIGINAL_SCOPE")?.sender_fence.to_string(),sender_fence:c.sender_fence.to_string(),
      context_epoch:crate::context_s3::epoch(db,c,&o.work)?.to_string(),dependency_digest:text(&purchase,"dependencyDigest")?.into(),
      business_not_after:until,request_nonce:hash(&json!({"ticket":ticket,"attempt":attempt,"installation":installation}))?,checkpoint_digest:text(&checkpoint["statement"],"checkpointDigest")?.into(),
      checkpoint_owner_head:text(&checkpoint["statement"],"ownerHead")?.into(),authorization_head_revision:head.to_string(),owner_origin:journal["origin"].clone(),actors,birth_ids:births,not_created};
    Ok(json!({"scope":scope,"expectedVersions":v,"basisDigest":read}))
}

pub(crate) fn execute(db:&Connection,c:&C,installation:&str,command:&Value,entries:&[Registration],reference:&[crate::reference_bridge::Registration],adapter:&[crate::runtime_state::adapter_qualification::Registration])->Result<Value>{
    if command["payload"]["operation"]=="ReserveUnissued" {return unissued::reserve_execute(db,c,command,entries);}
    if command["payload"]["operation"]=="AdmitUnissued" {return unissued::execute(db,c,command,entries);}
    if matches!(command["payload"]["operation"].as_str(),Some("QueryAuthorize"|"QueryReauthorize")) {
        let attempt=id(&command["payload"],"attemptRef")?;
        let work:String=db.query_row("SELECT a.work_id FROM attempts t JOIN actions a USING(tenant_id,domain_id,action_id) WHERE t.tenant_id=?1 AND t.domain_id=?2 AND t.attempt_id=?3 AND t.purpose='QUERY'",params![c.tenant,c.domain,attempt],|r|r.get(0)).map_err(sql)?;
        if command["targetRef"]!=r(c,&work){return Err("DENIED".into());}
        let expected=command["expectedVersions"].as_object().ok_or("INVALID_CONTRACT")?;
        if expected.len()!=2 || !expected.contains_key("domain") || !expected.contains_key("work"){return Err("INVALID_CONTRACT".into());}
        let revision=crate::work::work(db,c,&work)?.1;
        if command["expectedVersions"]["work"]!=json!({"ref":r(c,&work),"revision":revision.to_string()}){return Err("VERSION_CONFLICT".into());}
        return if command["payload"]["operation"]=="QueryReauthorize" {
            crate::query_first_send::reauthorize(db,c,attempt,text(&command["payload"],"previousAuthorizationRef")?)
        } else {crate::query_first_send::authorize(db,c,attempt)};
    }
    transaction(db)?;let p=&command["payload"];let attempt=id(p,"attemptRef")?;let e=entry(entries,attempt)?;let o=original(db,c,attempt)?;
    if command["targetRef"]!=r(c,&o.work){return Err("DENIED".into());}
    if p["operation"]=="RegisterOwner" {
      register_authority(db,c,&o)?;
      verify_registration(&p["ownerCheckpoint"],e,installation,c)?;
      if command["expectedVersions"]!=versions(db,c,&o,head(db,c,attempt)?,None)?{return Err("VERSION_CONFLICT".into());}
      let bytes=canonical(&p["ownerCheckpoint"])?;
      let prior:Option<Vec<u8>>=db.query_row("SELECT body FROM first_send_owner_checkpoints WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3",params![c.tenant,c.domain,attempt],|r|r.get(0)).optional().map_err(sql)?;
      if prior.as_ref().is_some_and(|v|v!=&bytes){return Err("FIRST_SEND_OWNER_CHANGED".into());}
      db.execute("INSERT OR IGNORE INTO first_send_owner_checkpoints VALUES(?1,?2,?3,?4)",params![c.tenant,c.domain,attempt,bytes]).map_err(sql)?;
      return Ok(json!({"ownerCheckpointSha256":hash(&p["ownerCheckpoint"])?}));
    }
    current(db,c,&o)?;
    if p["operation"]=="Prepare" || p["operation"]=="Requalify" {
      let ticket=text(p,"ticketId")?;let proof=&p["ownerProof"];
      let b=basis(db,c,installation,entries,attempt,&proof["statement"]["journal"],ticket,None)?;
      if p["basisDigest"]!=b["basisDigest"] || command["expectedVersions"]!=b["expectedVersions"]{return Err("FIRST_SEND_READ_SET_CHANGED".into());}
      let scope:ExpectedScope=serde_json::from_value(b["scope"].clone()).map_err(|_|"FIRST_SEND_CURRENT_READ_SET_REQUIRED")?;
      let validated=first_send::validate_owner_proof(proof,&scope,&e.owner_public_key,&c.now)?;
      current_components(db,c,e,None)?;
      // A Source-empty result is deliberately not an input to this decision.
      let old=Connection::open_with_flags(&e.d_database,OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|_|"FIRST_SEND_ORIGINAL_D_REQUIRED")?;
      let count:i64=old.query_row("SELECT count(*) FROM send_journal WHERE tenant=?1 AND domain=?2 AND attempt_id=?3",params![c.tenant,c.domain,attempt],|r|r.get(0)).map_err(|_|"FIRST_SEND_ORIGINAL_D_REQUIRED")?;
      if count!=0{return Err("FIRST_SEND_POSSIBLY_CONSUMED".into());}
      let prior:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM first_send_tickets WHERE tenant_id=?1 AND domain_id=?2 AND ticket_id=?3)",params![c.tenant,c.domain,ticket],|r|r.get(0)).map_err(sql)?;
      if prior {check_business_anchor(db,c,ticket,&o)?;}
      let result=if p["operation"]=="Requalify" {
        if !prior{return Err("FIRST_SEND_TICKET_REQUIRED".into());}
        first_send::requalify_ticket(db,ticket,text(p,"previousTicketDigest")?,&validated)?
      }else{first_send::lineage::prepare_ticket(db,ticket,&validated)?};
      record_business_anchor(db,c,ticket,&o)?;return Ok(result);
    }
    authorize(db,c,installation,p,command,entries,reference,adapter)
}

fn confirmed_environment_context(db:&Connection,c:&C,binding:&str)->Result<C>{
    transaction(db)?;
    let (_,_,admission,mode,prepare,environment,body)=crate::actions::binding(db,c,binding)?;
    let environment=environment.ok_or("FIRST_SEND_CONFIRMED_ENVIRONMENT_REQUIRED")?;
    let receipt=id(&body,"appliedReceiptRef")?;let until=text(&body,"environmentNotAfter")?;
    if admission!="ACTIVE" || mode!="RUN" || until<=c.now.as_str() || body["appliedReceiptRef"]!=r(c,receipt) {
        return Err("FIRST_SEND_CONFIRMED_ENVIRONMENT_REQUIRED".into());
    }
    let confirmed:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM facts WHERE tenant_id=?1 AND domain_id=?2 AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='ConfirmEnvironment' AND json_extract(CAST(body AS TEXT),'$.command.payload.bindingRef.objectId')=?3 AND json_extract(CAST(body AS TEXT),'$.command.payload.appliedReceiptRef.objectId')=?4 AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED' AND json_extract(CAST(body AS TEXT),'$.result.result.environmentRef.objectId')=?5)",params![c.tenant,c.domain,binding,receipt,environment],|row|row.get(0)).map_err(sql)?;
    if !confirmed{return Err("FIRST_SEND_CONFIRMED_ENVIRONMENT_REQUIRED".into());}
    // ConfirmEnvironment already verified this exact receipt/engine attestation
    // and persisted its scope in this B binding. Caller witnesses cannot replace
    // it during a read-only parent/D recheck, or grant a new confirmation.
    let mut derived=c.clone();derived.environment_receipts.clear();
    derived.environment_receipts.insert(receipt.into(),crate::EnvironmentReceipt{binding_id:binding.into(),prepare_dispatch:prepare,environment_id:environment,profile:"DEV_SYNTHETIC".into(),not_after:until.into()});
    Ok(derived)
}
fn target(db:&Connection,c:&C,installation:&str,e:&Registration,scope:&ExpectedScope,ticket:&str,binding:&str,reference:&[crate::reference_bridge::Registration],adapter:&[crate::runtime_state::adapter_qualification::Registration])->Result<(String,String,String)>{
    let rotated=scope.authorization_head_revision!="0" || scope.old_binding_id!=scope.original_binding_id;
    let expected_run=if !rotated {e.target_run_id.clone()}else{format!("{}-g{}",e.target_run_id,scope.writer_generation)};
    let expected_continuation=if !rotated {e.continuation_id.clone()}else{format!("{}-g{}",e.continuation_id,scope.writer_generation)};
    if scope.target_run_id!=expected_run || scope.continuation_id!=expected_continuation || binding!=object_id("binding",&[&scope.target_run_id,"0"]){return Err("FIRST_SEND_TARGET_RUN_MISMATCH".into());}
    let (w,_,admission,mode,_,_,_)=crate::actions::binding(db,c,binding)?;
    let (_,_,old_admission,old_mode,..)=crate::actions::binding(db,c,&scope.old_binding_id)?;
    if w!=scope.work_id || admission!="ACTIVE" || mode!="RUN" || old_admission!="RETIRED" || old_mode!="STOP"
      || crate::runtime_state::run_snapshot(db,c,&scope.old_binding_id)?["slotState"]!="RELEASED"{return Err("FIRST_SEND_SUCCESSOR_NOT_RUNNING".into());}
    crate::reference_bridge::require_execution_binding(db,c,binding)?;
    let manifest:Vec<u8>=db.query_row("SELECT cr.body FROM continuation_records cr JOIN continuation_targets t USING(tenant_id,domain_id,old_binding_id) JOIN continuation_heads h USING(tenant_id,domain_id,old_binding_id,continuation_id) WHERE cr.tenant_id=?1 AND cr.domain_id=?2 AND cr.continuation_id=?3 AND t.link_id=cr.continuation_id AND t.new_binding_id=?4 AND cr.state='COMMITTED'",params![c.tenant,c.domain,scope.continuation_id,binding],|r|r.get(0)).map_err(|_|"FIRST_SEND_CONTINUATION_REQUIRED")?;
    let m=crate::parse_strict(&manifest)?;
    if m["reason"]!="WORK_CONTINUATION" || m["workRef"]!=r(c,&w) || m["oldBindingRef"]!=r(c,&scope.old_binding_id)
      || m["targetProfileRef"]!=r(c,&e.target_profile) || !m["dependencyRefs"].as_array().is_some_and(|v|v.contains(&r(c,ticket))) {return Err("FIRST_SEND_CONTINUATION_REQUIRED".into());}
    let profile=crate::hetero::recheck(db,c,binding)?.ok_or("FIRST_SEND_TARGET_QUALIFICATION_REQUIRED")?;
    if profile["profileRef"]!=r(c,&e.target_profile) || profile["executionMode"]!="HOSTED_ENGINE"
        || !profile["operationContractRefs"].as_array().is_some_and(|v|v.contains(&r(c,"synthetic.purchase.submit.1"))) {return Err("FIRST_SEND_TARGET_EXECUTION_SCOPE_REQUIRED".into());}
    let (qualification,adopted):(Vec<u8>,i64)=db.query_row("SELECT q.body,b.adopted_revision FROM engine_binding_profiles b JOIN engine_qualification_records q USING(tenant_id,domain_id,qualification_id) WHERE b.tenant_id=?1 AND b.domain_id=?2 AND b.binding_id=?3",params![c.tenant,c.domain,binding],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
    let until=crate::authority::execute_until(db,c,&w,binding,"attempt.admit")?;
    let (dispatch,witness):(String,Vec<u8>)=db.query_row("SELECT l.dispatch_id,h.body FROM runtime_launches l JOIN runtime_run_heads h USING(tenant_id,domain_id,binding_id) WHERE l.tenant_id=?1 AND l.domain_id=?2 AND l.binding_id=?3 AND l.state='RUNNING' AND h.observation='RUNNING' AND h.slot_state='HELD'",params![c.tenant,c.domain,binding],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|"FIRST_SEND_SDK_START_REQUIRED")?;
    let witness=crate::parse_strict(&witness)?;
    if witness["startDispatchId"]!=dispatch || witness["processIdentity"]["pid"].is_null() || witness["processIdentity"]["creationTime"].is_null(){return Err("FIRST_SEND_SDK_START_REQUIRED".into());}
    crate::runtime_state::hosted_binding::guard(db,c,installation,binding,adapter)?;
    let environment=confirmed_environment_context(db,c,binding)?;
    crate::reference_bridge::guard_purchase_launch(db,&environment,installation,reference,binding,&dispatch,false)?;
    Ok((hash(&json!({"profile":profile,"qualification":crate::parse_strict(&qualification)?,"adoptedRevision":adopted.to_string()}))?,hash(&witness)?,until))
}
fn authorize(db:&Connection,c:&C,installation:&str,p:&Value,command:&Value,entries:&[Registration],reference:&[crate::reference_bridge::Registration],adapter:&[crate::runtime_state::adapter_qualification::Registration])->Result<Value>{
    let attempt=id(p,"attemptRef")?;let ticket=id(p,"ticketRef")?;let binding=id(p,"targetBindingRef")?;let e=entry(entries,attempt)?;
    let ticket_body=first_send::effective_ticket(db,&c.tenant,&c.domain,ticket)?;let stored:ExpectedScope=serde_json::from_value(ticket_body["scope"].clone()).map_err(|_|"FIRST_SEND_TICKET_SCOPE")?;
    current_components(db,c,e,None)?;
    check_business_anchor(db,c,ticket,&original(db,c,attempt)?)?;
    let b=basis(db,c,installation,entries,attempt,&ticket_body["ownerProof"]["statement"]["journal"],ticket,Some(binding))?;
    if command["expectedVersions"]!=b["expectedVersions"] || p["basisDigest"]!=b["basisDigest"]{return Err("FIRST_SEND_READ_SET_CHANGED".into());}
    let mut expected:ExpectedScope=serde_json::from_value(b["scope"].clone()).map_err(|_|"FIRST_SEND_TICKET_SCOPE")?;
    // Immutable Prepare captures its original read hash and absolute bound.
    // All current business predicates and identities were independently rebuilt.
    expected.read_set_digest=stored.read_set_digest.clone();expected.business_not_after=stored.business_not_after.clone();
    if expected!=stored{return Err("FIRST_SEND_TICKET_SCOPE_CHANGED".into());}
    let validated=first_send::validate_owner_proof(&ticket_body["ownerProof"],&expected,&e.owner_public_key,&c.now)?;
    let (qualification,start,until)=target(db,c,installation,e,&expected,ticket,binding,reference,adapter)?;
    let (_,business,proof)=current(db,c,&original(db,c,attempt)?)?;
    let until=until.min(business).min(c.send_not_after.clone()).min(expected.business_not_after.clone());
    let read=AuthorizationReadSet{ticket_id:ticket.into(),now:c.now.clone(),grant_not_after:until,current_read_set_digest:text(&b,"basisDigest")?.into(),execution_binding_id:binding.into(),current_recovery_proof_digest:proof,target_qualification_digest:qualification,sdk_start_witness_digest:start,expected_head_revision:qty(&serde_json::to_value(expected).map_err(|_|"FIRST_SEND_TICKET_SCOPE")?,"authorizationHeadRevision")?};
    first_send::lineage::record_authorization(db,&validated,&read)
}

pub(crate) fn recheck(db:&Connection,c:&C,installation:&str,envelope:&Value,entries:&[Registration],reference:&[crate::reference_bridge::Registration],adapter:&[crate::runtime_state::adapter_qualification::Registration])->Result<()> {
    transaction(db)?;let grant:crate::egress::SendGrant=serde_json::from_value(envelope["grant"].clone()).map_err(|_|"DENIED")?;
    let o=original(db,c,&grant.attempt_id)?;let (purchase,business,proof)=current(db,c,&o)?;let e=entry(entries,&grant.attempt_id)?;
    current_components(db,c,e,Some(envelope))?;
    if grant.tenant!=c.tenant || grant.domain!=c.domain || grant.purpose!="EXECUTE"{return Err("DENIED".into());}
    let scope:ExpectedScope=serde_json::from_value(envelope["scope"].clone()).map_err(|_|"DENIED")?;
    check_business_anchor(db,c,id(envelope,"takeoverRef")?,&o)?;
    let v=versions(db,c,&o,scope.authorization_head_revision.parse().map_err(|_|"DENIED")?,Some(id(envelope,"executionBindingRef")?))?;
    let read=ledger_digest(db,c,&o,&purchase,&proof,&v)?;
    if !first_send::matches_current_grant(db,envelope,&proof,&read,c.sender_fence,&c.now)?
      || first_send::lineage::current_authorization(db,&c.tenant,&c.domain,&grant.attempt_id)?.as_ref()!=Some(envelope){return Err("FIRST_SEND_CURRENT_AUTHORIZATION_REQUIRED".into());}
    let (qualification,start,until)=target(db,c,installation,e,&scope,id(envelope,"takeoverRef")?,id(envelope,"executionBindingRef")?,reference,adapter)?;
    if grant.not_after>business.min(until).min(c.send_not_after.clone()).min(scope.business_not_after.clone())
       || envelope["targetQualificationDigest"]!=qualification || envelope["sdkStartWitnessDigest"]!=start{return Err("FIRST_SEND_SUCCESSOR_CHANGED".into());}Ok(())
}

/// Ticket-bound exception for an unchanged P, never for ADR008/query recovery.
pub(crate) fn continuation_ready(db:&Connection,c:&C,m:&Value)->Result<bool>{
    if m["reason"]!="WORK_CONTINUATION" {return Ok(false);}
    for reference in m["dependencyRefs"].as_array().ok_or("INVALID_CONTRACT")? {
      let Some(ticket)=reference["objectId"].as_str() else{continue;};
      let raw:Option<Vec<u8>>=db.query_row("SELECT body FROM first_send_tickets WHERE tenant_id=?1 AND domain_id=?2 AND ticket_id=?3",params![c.tenant,c.domain,ticket],|r|r.get(0)).optional().map_err(sql)?;
      let Some(_raw)=raw else{continue;};let body=first_send::effective_ticket(db,&c.tenant,&c.domain,ticket)?;
      let s:ExpectedScope=serde_json::from_value(body["scope"].clone()).map_err(|_|"FIRST_SEND_TICKET_SCOPE")?;
      if m["continuationRef"]!=r(c,&s.continuation_id) || m["oldBindingRef"]!=r(c,&s.old_binding_id)
        || m["workRef"]!=r(c,&s.work_id) || s.writer_generation!=c.writer_generation.to_string()
        || s.sender_fence!=c.sender_fence.to_string() || s.business_not_after<=c.now{return Err("FIRST_SEND_TICKET_SCOPE_CHANGED".into());}
      let o=original(db,c,&s.root_attempt_id)?;let (purchase,_,proof)=current(db,c,&o)?;
      check_business_anchor(db,c,ticket,&o)?;
      if s.current_recovery_proof_digest!=proof || s.context_epoch!=crate::context_s3::epoch(db,c,&o.work)?.to_string()
        || s.dependency_digest!=text(&purchase,"dependencyDigest")?{return Err("FIRST_SEND_TICKET_SCOPE_CHANGED".into());}
      crate::first_send_absence::maximum_exposure_fence(db,c,&s.action_id)?;
      return Ok(true);
    }Ok(false)
}

pub(crate) fn read_basis(db:&Connection,c:&C,installation:&str,entries:&[Registration],a:&Value)->Result<Value>{
    if a["operation"]=="ReserveUnissued" {return unissued::reserve_basis(db,c,entries,text(a,"attempt")?,text(a,"action")?,text(a,"binding")?,&a["spec"]);}
    if a["operation"]=="AdmitUnissued" {return unissued::basis(db,c,entries,text(a,"attempt")?,text(a,"action")?);}
    let attempt=text(a,"attempt")?;entry(entries,attempt)?;let o=original(db,c,attempt)?;
    if a["operation"]=="RegisterOwner" {register_authority(db,c,&o)?;return Ok(json!({"expectedVersions":versions(db,c,&o,head(db,c,attempt)?,None)?}));}
    current(db,c,&o)?;
    let ticket=text(a,"ticket")?;
    if a["operation"]=="Authorize" {
      let body=first_send::effective_ticket(db,&c.tenant,&c.domain,ticket)?;
      return basis(db,c,installation,entries,attempt,&body["ownerProof"]["statement"]["journal"],ticket,Some(text(a,"binding")?));
    }
    if a["operation"]!="Prepare" && a["operation"]!="Requalify"{return Err("INVALID_HOST_REQUEST".into());}
    let mut b=basis(db,c,installation,entries,attempt,&a["journal"],ticket,None)?;
    if a["operation"]=="Requalify" {b["previousTicketDigest"]=json!(hash(&first_send::effective_ticket(db,&c.tenant,&c.domain,ticket)?)?);}
    Ok(b)
}

fn register_authority(db:&Connection,c:&C,o:&Original)->Result<()> {
    if !c.can_read_results || !c.permissions.contains("first-send.authorize") || !c.active_principals.contains(&c.principal)
       || !crate::authority::allowed(db,c)?{return Err("FIRST_SEND_CURRENT_AUTHORITY_REQUIRED".into());}
    let (generation,mode):(i64,String)=db.query_row("SELECT writer_generation,mode FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",params![c.tenant,c.domain],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
    if generation!=c.writer_generation || mode!="SERVING" {return Err("FIRST_SEND_CURRENT_AUTHORITY_REQUIRED".into());}
    crate::authority::write_work(db,c,&o.work,"attempt.admit")?;
    crate::purchase_s2::first_send_business_basis(db,c,&o.work,&o.spec)?;Ok(())
}

fn current_components(db:&Connection,c:&C,e:&Registration,consumption:Option<&Value>)->Result<()> {
    let (registration,statement):(Vec<u8>,Vec<u8>)=db.query_row("SELECT registration,statement FROM requalification_proofs WHERE tenant_id=?1 AND domain_id=?2 AND writer_generation=?3 AND consumed=1 AND not_after>?4 ORDER BY rowid DESC LIMIT 1",params![c.tenant,c.domain,c.writer_generation,c.now],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?.ok_or("FIRST_SEND_CURRENT_COMPONENTS_REQUIRED")?;
    let registration=crate::parse_strict(&registration)?;let statement=crate::parse_strict(&statement)?;
    for (role,kind,path) in [("PURCHASE_D","D",&e.d_database),("PURCHASE_SOURCE","SOURCE",&e.source_database)] {
        let declared=&registration["components"][role];
        let actual_path=std::fs::canonicalize(path).map_err(|_|"FIRST_SEND_CURRENT_COMPONENTS_REQUIRED")?;
        let registered_path=std::fs::canonicalize(text(declared,"database")?).map_err(|_|"FIRST_SEND_CURRENT_COMPONENTS_REQUIRED")?;
        if declared["kind"]!=kind || actual_path!=registered_path{return Err("FIRST_SEND_CURRENT_COMPONENTS_REQUIRED".into());}
        let mut actual=crate::requalification::component_snapshot(&crate::requalification::ComponentRegistration{kind:kind.into(),database:path.clone()})?;
        if kind=="D" && statement["components"][role]!=actual {
            if let Some(envelope)=consumption {actual=exact_d_increment(path,&statement["components"][role],envelope)?;}
        }
        if statement["components"][role]!=actual || (kind=="SOURCE" && (actual["gate"]["fence"]!=c.sender_fence.to_string() || actual["gate"]["closed"]!=false)) {
            return Err("FIRST_SEND_CURRENT_COMPONENTS_CHANGED".into());
        }
    }Ok(())
}

/// The fixed original D may advance by precisely this token's sole SEND_STARTED
/// and immutable consumption row. Every other table/schema stays in the signed
/// current-C snapshot; a result/spool, unrelated send or other drift is denied.
fn exact_d_increment(path:&str,expected:&Value,envelope:&Value)->Result<Value>{
    let d=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(sql)?;
    d.execute_batch("PRAGMA query_only=ON; BEGIN").map_err(sql)?;
    let grant:crate::egress::SendGrant=serde_json::from_value(envelope["grant"].clone()).map_err(|_|"FIRST_SEND_INVALID_AUTHORIZATION")?;
    let row:(String,String,Vec<u8>)=d.query_row("SELECT j.fingerprint,j.state,f.body FROM send_journal j JOIN first_send_consumption f USING(tenant,domain,attempt_id) WHERE j.tenant=?1 AND j.domain=?2 AND j.attempt_id=?3 AND f.authorization_ref=?4 AND f.authorization_digest=?5",params![grant.tenant,grant.domain,grant.attempt_id,text(envelope,"authorizationRef")?,text(envelope,"authorizationDigest")?],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(|_|"FIRST_SEND_CURRENT_D_CONSUMPTION_REQUIRED")?;
    if row.0!=hash(&envelope["grant"])? || row.1!="SEND_STARTED" || row.2!=canonical(envelope)?{return Err("FIRST_SEND_CURRENT_D_CONSUMPTION_REQUIRED".into());}
    let mut actual=json!({"kind":"D","ledger":crate::requalification::snapshot(&d)?});
    for table in ["send_journal","first_send_consumption"] {
        if expected["ledger"]["tables"][table]["rows"]!="0" || actual["ledger"]["tables"][table]["rows"]!="1"
          || expected["ledger"]["tables"][table]["schemaSha256"]!=actual["ledger"]["tables"][table]["schemaSha256"]{return Err("FIRST_SEND_CURRENT_COMPONENTS_CHANGED".into());}
        actual["ledger"]["tables"][table]=expected["ledger"]["tables"][table].clone();
    }
    actual["ledger"]["digest"]=json!(hash(&actual["ledger"]["tables"])?);
    if actual!=*expected{return Err("FIRST_SEND_CURRENT_COMPONENTS_CHANGED".into());}Ok(actual)
}

#[cfg(test)]
#[path="first_send_policy_tests.rs"]
mod tests;
#[cfg(test)]
#[path="first_send_policy_anchor_tests.rs"]
mod anchor_tests;
