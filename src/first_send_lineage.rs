//! CORE_LINEAGE_COMPONENT_NOT_ROUTE_AUTHORITY. No Host/schema route is added.
//!
//! This child of first_send reuses its single append-only authorization/head
//! history. Anchors bind real B original bytes/claim/reservations, never a new
//! Action or EXEC attempt. Calling record is not current-C/SDK authorization:
//! the future B route must first construct expected scope from B, validate the
//! frozen full owner journal/real exits, current proof, H08/H09 target, actual
//! SDK start, qualification and original absolute business window in one read
//! set. No Source-empty-order inference exists here.
//!
//! Root integration order: (1) install these anchors/FKs, (2) anchor+close exact
//! old grant in Prepare's B transaction, (3) purpose-bound WORK_CONTINUATION
//! H08/H09 with old Binding still STOP, (4) actual qualified SDK start, (5) B
//! policy recheck then record, (6) explicit typed D envelope/Source sender fence,
//! (7) recovery/incident absence uses maximum_exposure_fence across ALL history.
//! Ordinary send-grant/recheck must not gain a fallback through this component.
//! Getter never renews. Host currently rejects the unregistered typed routes.
use super::{AuthorizationReadSet, ExpectedScope, Result, ValidatedProof};
use crate::egress::SendGrant;
use crate::protocol::{canonical, hash_bytes, object_id};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::BTreeSet;

const ORIGINAL: &str = "FIRST_SEND_ORIGINAL_LEDGER_CHANGED";
const HISTORY: &str = "FIRST_SEND_LINEAGE_UNPROVEN";
const ANCHORS: &str = r#"
CREATE TABLE IF NOT EXISTS first_send_original_anchors(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,attempt_id TEXT NOT NULL,action_id TEXT NOT NULL,
 original_binding_id TEXT NOT NULL,effect_scope TEXT NOT NULL,business_key TEXT NOT NULL,body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,attempt_id),
 FOREIGN KEY(tenant_id,domain_id,attempt_id) REFERENCES attempts,
 FOREIGN KEY(tenant_id,domain_id,action_id) REFERENCES actions,
 FOREIGN KEY(tenant_id,domain_id,original_binding_id) REFERENCES run_bindings,
 FOREIGN KEY(tenant_id,domain_id,effect_scope,business_key) REFERENCES effect_claims);
CREATE TABLE IF NOT EXISTS first_send_reservation_anchors(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,attempt_id TEXT NOT NULL,reservation_id TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,attempt_id,reservation_id),
 FOREIGN KEY(tenant_id,domain_id,attempt_id) REFERENCES first_send_original_anchors,
 FOREIGN KEY(tenant_id,domain_id,reservation_id) REFERENCES reservations);
CREATE TRIGGER IF NOT EXISTS fs_original_no_update BEFORE UPDATE ON first_send_original_anchors BEGIN SELECT RAISE(ABORT,'immutable original'); END;
CREATE TRIGGER IF NOT EXISTS fs_original_no_delete BEFORE DELETE ON first_send_original_anchors BEGIN SELECT RAISE(ABORT,'immutable original'); END;
CREATE TRIGGER IF NOT EXISTS fs_reservation_no_update BEFORE UPDATE ON first_send_reservation_anchors BEGIN SELECT RAISE(ABORT,'immutable reservation identity'); END;
CREATE TRIGGER IF NOT EXISTS fs_reservation_no_delete BEFORE DELETE ON first_send_reservation_anchors BEGIN SELECT RAISE(ABORT,'immutable reservation identity'); END;
"#;
fn sql(error: rusqlite::Error) -> String { error.to_string() }
fn hash(value:&Value)->Result<String>{Ok(hash_bytes(&canonical(value)?))}
fn text<'a>(value:&'a Value,key:&str)->Result<&'a str>{value[key].as_str().ok_or_else(||HISTORY.into())}
fn grant(value:&Value)->Result<SendGrant>{serde_json::from_value(value.clone()).map_err(|_|HISTORY.into())}
fn parse(raw:&[u8])->Result<Value>{crate::parse_strict(raw).map_err(|_|HISTORY.into())}
fn transaction(db:&Connection)->Result<()> {if db.is_autocommit(){Err("FIRST_SEND_TRANSACTION_REQUIRED".into())}else{Ok(())}}
pub(super) fn install_anchors(db:&Connection)->Result<()> {
    // CREATE IF NOT EXISTS cannot retrofit old draft foreign keys. Require an
    // explicit migration instead of silently treating such a DB as upgraded.
    for (table,required) in [("first_send_tickets",vec!["attempts","actions"]),("first_send_authorizations",vec!["attempts","actions","first_send_tickets"])] {
        let mut query=db.prepare(&format!("PRAGMA foreign_key_list({table})")).map_err(sql)?;
        let present=query.query_map([],|r|r.get::<_,String>(2)).map_err(sql)?.collect::<std::result::Result<BTreeSet<_>,_>>().map_err(sql)?;
        if required.iter().any(|name|!present.contains(*name)){return Err("FIRST_SEND_SCHEMA_MIGRATION_REQUIRED".into());}
    }
    db.execute_batch(ANCHORS).map_err(sql)
}

struct Original {body:Value, grant:SendGrant, mapping_fence:i64}
fn original(db:&Connection,t:&str,d:&str,attempt:&str)->Result<Original> {
    let row:(String,String,String,Vec<u8>,String,String,String,Vec<u8>,Vec<u8>)=db.query_row(
        "SELECT a.work_id,a.binding_id,a.spec_digest,a.body,p.action_id,p.binding_id,p.mapped_digest,p.mapped_body,p.send_grant FROM attempts p JOIN actions a USING(tenant_id,domain_id,action_id) WHERE p.tenant_id=?1 AND p.domain_id=?2 AND p.attempt_id=?3 AND p.purpose='EXECUTE'",
        params![t,d,attempt],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?))).map_err(|_|ORIGINAL)?;
    let spec=parse(&row.3)?;let mapping=parse(&row.7)?;let original=grant(&parse(&row.8)?)?;
    let account=text(&spec["sourceAccountRef"],"objectId")?;
    let effect=text(&spec["businessConflictRef"],"effectScope")?;
    let business=text(&mapping,"businessKey")?;
    let mapping_fence=crate::work::qty(&mapping,"sourceFence").map_err(|_|ORIGINAL)?;
    if row.1!=row.5 || row.2!=hash(&spec)? || row.6!=hash(&mapping)? || original.tenant!=t || original.domain!=d
        || original.attempt_id!=attempt || original.subject_id!=row.4 || original.purpose!="EXECUTE"
        || original.mapped_request_digest!=row.6 || original.sender_fence<=0 || mapping_fence<=0 {return Err(ORIGINAL.into());}
    let claim:Option<String>=db.query_row("SELECT action_id FROM effect_claims WHERE tenant_id=?1 AND domain_id=?2 AND effect_scope=?3 AND business_key=?4",params![t,d,effect,business],|r|r.get(0)).optional().map_err(sql)?;
    if claim.as_deref()!=Some(row.4.as_str()){return Err(ORIGINAL.into());}
    let mut reservations=Vec::new();
    for exposure in spec["maxExposure"].as_array().ok_or(ORIGINAL)? {
        let id=object_id("reservation",&[&row.4,text(exposure,"dimension")?,text(exposure,"unit")?]);
        let allocation=object_id("allocation",&[&row.0,text(exposure,"dimension")?,text(exposure,"unit")?]);
        let maximum=crate::work::qty(exposure,"amount").map_err(|_|ORIGINAL)?;
        let actual:Option<(String,i64)>=db.query_row("SELECT allocation_id,maximum FROM reservations WHERE tenant_id=?1 AND domain_id=?2 AND reservation_id=?3",params![t,d,id],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?;
        if actual!=Some((allocation,maximum)){return Err(ORIGINAL.into());}reservations.push(id);
    }
    reservations.sort();if reservations.is_empty() || reservations.windows(2).any(|v|v[0]==v[1]){return Err(ORIGINAL.into());}
    let body=json!({"version":"first-send-original/1","tenant":t,"domain":d,"attemptId":attempt,"actionId":row.4,
        "workId":row.0,"originalBindingId":row.1,"specDigest":row.2,"mappingDigest":row.6,"grantDigest":hash(&serde_json::to_value(&original).map_err(|_|ORIGINAL)?)?,
        "sourceAccount":account,"effectScope":effect,"businessKey":business,"reservationIds":reservations,
        "actionBytesSha256":hash_bytes(&row.3),"mappingBytesSha256":hash_bytes(&row.7),"grantBytesSha256":hash_bytes(&row.8)});
    Ok(Original{body,grant:original,mapping_fence})
}
fn matches_scope(value:&Original,s:&ExpectedScope)->Result<()> {
    let body=&value.body;let mut reservations=s.reservation_ids.clone();reservations.sort();
    if s.root_attempt_id!=s.old_attempt_id || body["tenant"]!=s.tenant || body["domain"]!=s.domain
        || body["attemptId"]!=s.root_attempt_id || body["actionId"]!=s.action_id || body["workId"]!=s.work_id
        || body["originalBindingId"]!=s.original_binding_id || body["specDigest"]!=s.spec_digest
        || body["mappingDigest"]!=s.old_mapping_digest || body["sourceAccount"]!=s.source_account
        || body["businessKey"]!=s.business_key || s.claim_id!=s.business_key || body["reservationIds"]!=json!(reservations) {return Err(ORIGINAL.into());}Ok(())
}
fn checked_anchor(db:&Connection,value:&Original)->Result<()> {
    let body=&value.body;
    let row:Option<(String,String,String,String,Vec<u8>)>=db.query_row("SELECT action_id,original_binding_id,effect_scope,business_key,body FROM first_send_original_anchors WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3",params![text(body,"tenant")?,text(body,"domain")?,text(body,"attemptId")?],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional().map_err(sql)?;
    let row=row.ok_or(ORIGINAL)?;
    if row.0!=text(body,"actionId")? || row.1!=text(body,"originalBindingId")? || row.2!=text(body,"effectScope")? || row.3!=text(body,"businessKey")? || row.4!=canonical(body)?{return Err(ORIGINAL.into());}
    let mut query=db.prepare("SELECT reservation_id FROM first_send_reservation_anchors WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3 ORDER BY reservation_id").map_err(sql)?;
    let reservations=query.query_map(params![text(body,"tenant")?,text(body,"domain")?,text(body,"attemptId")?],|r|r.get::<_,String>(0)).map_err(sql)?.collect::<std::result::Result<Vec<_>,_>>().map_err(sql)?;
    if json!(reservations)!=body["reservationIds"]{return Err(ORIGINAL.into());}Ok(())
}
/// No send is issued. This freezes only B original identities/bytes; the caller
/// must have derived scope from B and already checked the actual owner proof.
pub(crate) fn anchor_original(db:&Connection,p:&ValidatedProof)->Result<()> {
    transaction(db)?;
    let enforced:bool=db.query_row("PRAGMA foreign_keys",[],|r|r.get(0)).map_err(sql)?;
    if !enforced{return Err("FIRST_SEND_FOREIGN_KEYS_REQUIRED".into());}
    let s=p.scope();let original=original(db,&s.tenant,&s.domain,&s.root_attempt_id)?;matches_scope(&original,s)?;
    let body=&original.body;let bytes=canonical(body)?;
    let before:Option<Vec<u8>>=db.query_row("SELECT body FROM first_send_original_anchors WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3",params![s.tenant,s.domain,s.root_attempt_id],|r|r.get(0)).optional().map_err(sql)?;
    if before.as_deref().is_some_and(|value|value!=bytes.as_slice()){return Err(ORIGINAL.into());}
    db.execute("INSERT OR IGNORE INTO first_send_original_anchors VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",params![s.tenant,s.domain,s.root_attempt_id,s.action_id,s.original_binding_id,text(body,"effectScope")?,s.business_key,bytes]).map_err(sql)?;
    for id in &s.reservation_ids {db.execute("INSERT OR IGNORE INTO first_send_reservation_anchors VALUES(?1,?2,?3,?4)",params![s.tenant,s.domain,s.root_attempt_id,id]).map_err(sql)?;}
    checked_anchor(db,&original)
}

/// Prepare storage only AFTER the real B policy gate. Closes exactly the
/// predecessor grant, atomically with original-byte anchors, never an attempt.
pub(crate) fn prepare_ticket(db:&Connection,id:&str,p:&ValidatedProof)->Result<Value> {
    transaction(db)?;db.execute_batch("SAVEPOINT first_send_lineage_ticket").map_err(sql)?;
    let result:Result<Value>=(|| {
        anchor_original(db,p)?;let s=p.scope();let original=original(db,&s.tenant,&s.domain,&s.root_attempt_id)?;
        let prior=history(db,&s.tenant,&s.domain,&s.root_attempt_id)?;
        let index=super::quantity(&s.authorization_head_revision)? as usize;
        if index>prior.len(){return Err("FIRST_SEND_HEAD_CHANGED".into());}
        let (previous,binding)=if index==0 {(original.grant,text(&original.body,"originalBindingId")?.to_owned())}else{(grant(&prior[index-1].1["grant"])?,text(&prior[index-1].1["executionBindingRef"],"objectId")?.to_owned())};
        if s.old_grant_digest!=hash(&serde_json::to_value(&previous).map_err(|_|HISTORY)?)? || s.old_binding_id!=binding || super::quantity(&s.old_sender_fence)?!=previous.sender_fence as u64{return Err(ORIGINAL.into());}
        super::insert_ticket(db,id,p)
    })();
    match result {Ok(value)=>{db.execute_batch("RELEASE first_send_lineage_ticket").map_err(sql)?;Ok(value)},Err(error)=>{db.execute_batch("ROLLBACK TO first_send_lineage_ticket; RELEASE first_send_lineage_ticket").map_err(sql)?;Err(error)}}
}

/// Storage helper AFTER the real B current-read-set policy gate. Savepoint
/// rollback prevents an error from leaving an unlinked partial authorization
/// even if an internal caller catches the error before its outer B rollback.
pub(crate) fn record_authorization(db:&Connection,p:&ValidatedProof,r:&AuthorizationReadSet)->Result<Value> {
    transaction(db)?;db.execute_batch("SAVEPOINT first_send_lineage_record").map_err(sql)?;
    let result:Result<Value>=(|| {
        anchor_original(db,p)?;let s=p.scope();let original=original(db,&s.tenant,&s.domain,&s.root_attempt_id)?;
        // Validate every prior record before selecting the predecessor.
        let prior=history(db,&s.tenant,&s.domain,&s.root_attempt_id)?;
        if r.expected_head_revision<0 || r.expected_head_revision as usize>prior.len(){return Err("FIRST_SEND_HEAD_CHANGED".into());}
        // Exact replay selects the predecessor of that original request, not
        // today's latest head. issue_authorization compares full bytes before CAS.
        let previous=if r.expected_head_revision==0 {original.grant.clone()}else{grant(&prior[r.expected_head_revision as usize-1].1["grant"])?};
        let body=super::issue_authorization(db,p,&original.grant,&previous,r)?;
        history(db,&s.tenant,&s.domain,&s.root_attempt_id)?;Ok(body)
    })();
    match result {Ok(value)=>{db.execute_batch("RELEASE first_send_lineage_record").map_err(sql)?;Ok(value)},Err(error)=>{db.execute_batch("ROLLBACK TO first_send_lineage_record; RELEASE first_send_lineage_record").map_err(sql)?;Err(error)}}
}

/// A grant predecessor and a physical SDK predecessor can differ when the
/// prior SDK died before Authorize. Only the immediately preceding immutable
/// ticket scope, its committed H09 link and B's actual released OS exit prove
/// that exception. It creates no new grant or absence fence.
pub(crate) fn predecessor_binding(db:&Connection,ticket:&str,s:&ExpectedScope,grant_binding:&str)->Result<()> {
    if s.old_binding_id==grant_binding {return Ok(());}
    let scopes=super::ticket_history(db,&s.tenant,&s.domain,ticket)?;
    let index=scopes.iter().position(|v|v["scope"]==serde_json::to_value(s).unwrap()).ok_or(HISTORY)?;
    if index==0 {return Err(HISTORY.into());}
    let prior:ExpectedScope=serde_json::from_value(scopes[index-1]["scope"].clone()).map_err(|_|HISTORY)?;
    if prior.root_attempt_id!=s.root_attempt_id || prior.action_id!=s.action_id || prior.work_id!=s.work_id
        || prior.original_binding_id!=s.original_binding_id || prior.old_grant_digest!=s.old_grant_digest
        || prior.authorization_head_revision!=s.authorization_head_revision
        || super::quantity(&prior.writer_generation)? >= super::quantity(&s.writer_generation)?
        || object_id("binding",&[&prior.target_run_id,"0"])!=s.old_binding_id {return Err(HISTORY.into());}
    let row:Option<(String,String,String,String,Vec<u8>,Vec<u8>)>=db.query_row(
        "SELECT b.admission,b.desired_mode,h.observation,h.slot_state,h.body,k.body FROM run_bindings b JOIN runtime_run_heads h USING(tenant_id,domain_id,binding_id) JOIN continuation_targets l ON l.tenant_id=b.tenant_id AND l.domain_id=b.domain_id AND l.new_binding_id=b.binding_id JOIN continuation_records k ON k.tenant_id=l.tenant_id AND k.domain_id=l.domain_id AND k.continuation_id=l.link_id WHERE b.tenant_id=?1 AND b.domain_id=?2 AND b.binding_id=?3 AND b.work_id=?4 AND l.old_binding_id=?5 AND k.old_binding_id=l.old_binding_id AND k.continuation_id=?6 AND k.state='COMMITTED'",
        params![s.tenant,s.domain,s.old_binding_id,s.work_id,prior.old_binding_id,prior.continuation_id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).optional().map_err(sql)?;
    let (admission,mode,observation,slot,raw,manifest)=row.ok_or(HISTORY)?;
    let body=parse(&raw)?;let manifest=parse(&manifest)?;
    let reference=|id:&str|json!({"tenantId":s.tenant,"authorityDomain":s.domain,"objectId":id});
    if admission!="RETIRED" || mode!="STOP" || observation!="EXITED" || slot!="RELEASED"
        || body["cleanupComplete"]!=true || body["jobZeroActive"]!=true || body["inflightStartCleared"]!=true
        || super::quantity(text(&body["processIdentity"],"pid")?)?==0 || super::quantity(text(&body["processIdentity"],"creationTime")?)?==0
        || manifest["reason"]!="WORK_CONTINUATION" || manifest["workRef"]!=reference(&s.work_id)
        || !manifest["dependencyRefs"].as_array().is_some_and(|v|v.contains(&reference(ticket))) {return Err(HISTORY.into());}
    Ok(())
}

fn history(db:&Connection,t:&str,d:&str,attempt:&str)->Result<Vec<(i64,Value)>> {
    let original=original(db,t,d,attempt)?;
    let mut statement=db.prepare("SELECT a.authorization_ref,a.action_id,a.ticket_id,a.sender_fence,a.not_after,a.body,h.revision FROM first_send_authorizations a LEFT JOIN first_send_authorization_heads h USING(tenant_id,domain_id,attempt_id,authorization_ref) WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.attempt_id=?3 ORDER BY h.revision").map_err(sql)?;
    let rows=statement.query_map(params![t,d,attempt],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,i64>(3)?,r.get::<_,String>(4)?,r.get::<_,Vec<u8>>(5)?,r.get::<_,Option<i64>>(6)?))).map_err(sql)?.collect::<std::result::Result<Vec<_>,_>>().map_err(sql)?;
    if rows.len()>1024{return Err(HISTORY.into());}
    if !rows.is_empty(){checked_anchor(db,&original)?;}
    let mut previous=original.grant.clone();let mut previous_binding=text(&original.body,"originalBindingId")?.to_owned();let mut output=Vec::new();let mut refs=BTreeSet::new();
    for (index,(id,action,ticket,fence,not_after,raw,revision)) in rows.into_iter().enumerate() {
        let revision=revision.ok_or(HISTORY)?;let body=parse(&raw)?;let grant=grant(&body["grant"])?;
        let scope:ExpectedScope=serde_json::from_value(body["scope"].clone()).map_err(|_|HISTORY)?;super::validate_scope(&scope)?;matches_scope(&original,&scope)?;
        let fields=BTreeSet::from(["kind","authorizationRef","grant","originalBindingRef","executionBindingRef","takeoverRef","currentRecoveryProofDigest","targetQualificationDigest","sdkStartWitnessDigest","currentReadSetDigest","scope","headRevision","authorizationDigest"]);
        if body.as_object().map(|v|v.keys().map(String::as_str).collect::<BTreeSet<_>>())!=Some(fields){return Err(HISTORY.into());}
        let previous_ref=hash(&serde_json::to_value(&previous).map_err(|_|HISTORY)?)?;
        let reference=|name:&str|json!({"tenantId":t,"authorityDomain":d,"objectId":name});
        if revision!=index as i64+1 || revision>1024 || !refs.insert(id.clone()) || body["kind"]!="UNCONSUMED_FIRST_SEND"
            || body["authorizationRef"]!=id || id!=hash(&body["grant"])? || action!=scope.action_id || action!=grant.subject_id
            || grant.tenant!=t || grant.domain!=d || grant.attempt_id!=attempt || grant.purpose!="EXECUTE"
            || grant.mapped_request_digest!=original.grant.mapped_request_digest || grant.sender_fence!=fence || grant.not_after!=not_after
            || fence<=previous.sender_fence || scope.old_grant_digest!=previous_ref
            || super::quantity(&scope.old_sender_fence)?!=previous.sender_fence as u64 || super::quantity(&scope.sender_fence)?!=fence as u64
            || super::quantity(&scope.authorization_head_revision)?!=index as u64 || body["headRevision"]!=revision.to_string()
            || body["originalBindingRef"]!=reference(&scope.original_binding_id) || body["takeoverRef"]!=reference(&ticket)
            || body["executionBindingRef"]==body["originalBindingRef"] || body["currentRecoveryProofDigest"]!=scope.current_recovery_proof_digest {return Err(HISTORY.into());}
        crate::requalification::instant(&not_after).map_err(|_|HISTORY)?;
        if not_after>scope.business_not_after{return Err(HISTORY.into());}
        for key in ["currentRecoveryProofDigest","targetQualificationDigest","sdkStartWitnessDigest","currentReadSetDigest"] {crate::federation_messages::unhex::<32>(text(&body,key)?).map_err(|_|HISTORY)?;}
        let mut signed=body.clone();let digest=signed.as_object_mut().ok_or(HISTORY)?.remove("authorizationDigest").ok_or(HISTORY)?;
        if digest!=hash(&signed)?{return Err(HISTORY.into());}
        let stored=super::ticket_history(db,t,d,&ticket)?.into_iter().find(|v|v["scope"]==body["scope"]).ok_or(HISTORY)?;
        predecessor_binding(db,&ticket,&scope,&previous_binding)?;
        let marker:String=db.query_row("SELECT ticket_id FROM first_send_closed_grants WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3 AND closed_grant_digest=?4",params![t,d,attempt,previous_ref],|r|r.get(0)).map_err(|_|HISTORY)?;
        if marker!=ticket || stored["version"]!="first-send-ticket/1" || stored["ticketId"]!=ticket
            || stored["scope"]!=body["scope"] || stored["ownerProofSha256"]!=hash(&stored["ownerProof"])? || stored["ownerProof"]["statement"]["scope"]!=body["scope"] || !super::is_closed_grant(db,&previous)? {return Err(HISTORY.into());}
        let execution=text(&body["executionBindingRef"],"objectId")?;
        if body["executionBindingRef"]!=reference(execution){return Err(HISTORY.into());}
        let target:Option<String>=db.query_row("SELECT work_id FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![t,d,execution],|r|r.get(0)).optional().map_err(sql)?;
        if target.as_deref()!=Some(scope.work_id.as_str()){return Err(HISTORY.into());}
        previous=grant;previous_binding=execution.into();output.push((revision,body));
    }
    let heads:i64=db.query_row("SELECT count(*) FROM first_send_authorization_heads WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3",params![t,d,attempt],|r|r.get(0)).map_err(sql)?;
    if heads!=output.len() as i64{return Err(HISTORY.into());}Ok(output)
}
/// Strict current read; no TTL refresh, status filtering or write.
pub(crate) fn current_authorization(db:&Connection,t:&str,d:&str,attempt:&str)->Result<Option<Value>> {transaction(db)?;Ok(history(db,t,d,attempt)?.pop().map(|(_,value)|value))}
/// Expired, closed and superseded permissions remain exposure. Corrupt/unlinked
/// history returns UNKNOWN-as-error, never a smaller fence or Source-zero proof.
pub(crate) fn maximum_exposure_fence(db:&Connection,t:&str,d:&str,action:&str)->Result<i64> {
    transaction(db)?;
    let mut query=db.prepare("SELECT attempt_id FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3 AND purpose='EXECUTE'").map_err(sql)?;
    let attempts=query.query_map(params![t,d,action],|r|r.get::<_,String>(0)).map_err(sql)?.collect::<std::result::Result<Vec<_>,_>>().map_err(sql)?;
    let mut maximum=0;let mut seen=BTreeSet::new();
    for attempt in attempts {let original=original(db,t,d,&attempt)?;maximum=maximum.max(original.mapping_fence).max(original.grant.sender_fence);for (_,body) in history(db,t,d,&attempt)?{seen.insert(text(&body,"authorizationRef")?.to_owned());maximum=maximum.max(grant(&body["grant"])?.sender_fence);}}
    let count:i64=db.query_row("SELECT count(*) FROM first_send_authorizations WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3",params![t,d,action],|r|r.get(0)).map_err(sql)?;
    if count!=seen.len() as i64{return Err(HISTORY.into());}Ok(maximum)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture()->(Connection,ValidatedProof,AuthorizationReadSet) {
        let db=Connection::open_in_memory().unwrap();db.execute_batch(r#"
PRAGMA foreign_keys=ON;
CREATE TABLE actions(tenant_id,domain_id,action_id,work_id,binding_id,spec_digest,body,PRIMARY KEY(tenant_id,domain_id,action_id));
CREATE TABLE attempts(tenant_id,domain_id,attempt_id,action_id,purpose,binding_id,mapped_digest,mapped_body,send_grant,PRIMARY KEY(tenant_id,domain_id,attempt_id));
CREATE UNIQUE INDEX one_initial_execute ON attempts(tenant_id,domain_id,action_id) WHERE purpose='EXECUTE';
CREATE TABLE run_bindings(tenant_id,domain_id,binding_id,work_id,PRIMARY KEY(tenant_id,domain_id,binding_id));
CREATE TABLE effect_claims(tenant_id,domain_id,effect_scope,business_key,action_id,PRIMARY KEY(tenant_id,domain_id,effect_scope,business_key));
CREATE TABLE reservations(tenant_id,domain_id,reservation_id,allocation_id,maximum,PRIMARY KEY(tenant_id,domain_id,reservation_id));
INSERT INTO run_bindings VALUES('t','d','old-binding','p'),('t','d','new-binding','p'),('t','d','newer-binding','p');
INSERT INTO effect_claims VALUES('t','d','account:PURCHASE_SUBMIT','business','action');
"#).unwrap();super::super::install(&db).unwrap();
        let spec=json!({"sourceAccountRef":{"objectId":"account"},"businessConflictRef":{"effectScope":"account:PURCHASE_SUBMIT"},"maxExposure":[{"dimension":"PURCHASE","unit":"TEST_CNY_FEN","amount":"24"}]});
        let mapping=json!({"businessKey":"business","sourceFence":"3","parameters":{"original":"unchanged"}});
        let original=SendGrant{tenant:"t".into(),domain:"d".into(),attempt_id:"old".into(),subject_id:"action".into(),purpose:"EXECUTE".into(),sender_fence:3,mapped_request_digest:hash(&mapping).unwrap(),not_after:"2030-01-01T00:00:05.000Z".into()};
        let reserve=object_id("reservation",&["action","PURCHASE","TEST_CNY_FEN"]);let allocation=object_id("allocation",&["p","PURCHASE","TEST_CNY_FEN"]);
        db.execute("INSERT INTO reservations VALUES('t','d',?1,?2,24)",params![reserve,allocation]).unwrap();
        db.execute("INSERT INTO actions VALUES('t','d','action','p','old-binding',?1,?2)",params![hash(&spec).unwrap(),canonical(&spec).unwrap()]).unwrap();
        db.execute("INSERT INTO attempts VALUES('t','d','old','action','EXECUTE','old-binding',?1,?2,?3)",params![hash(&mapping).unwrap(),canonical(&mapping).unwrap(),canonical(&serde_json::to_value(&original).unwrap()).unwrap()]).unwrap();
        let identity=json!({"pid":"101","creationTime":"123456789","instanceNonce":"a".repeat(64),"databaseFileIdentity":"volume:file"});
        let mut scope=json!({"tenant":"t","domain":"d","installationId":"install","workId":"p","actionId":"action","rootAttemptId":"old","oldAttemptId":"old","oldBindingId":"old-binding","originalBindingId":"old-binding","continuationId":"h08","targetRunId":"new-run","claimId":"business","reservationIds":[reserve],"sourceAccount":"account","businessKey":"business","specDigest":hash(&spec).unwrap(),"oldMappingDigest":hash(&mapping).unwrap(),"oldGrantDigest":hash(&serde_json::to_value(&original).unwrap()).unwrap(),"writerGeneration":"4","oldSenderFence":"3","senderFence":"4","contextEpoch":"0","businessNotAfter":"2030-01-01T00:02:00.000Z","authorizationHeadRevision":"0","ownerOrigin":{"version":"purchase-parent-owner/1","ledgerId":"ledger","ownerId":"owner","installationId":"install","tenant":"t","domain":"d","ownerProcess":{"pid":"100","creationTime":"123456700"}},"actors":{"PURCHASE_D":identity,"PURCHASE_SOURCE":identity},"birthIds":{"PURCHASE_D":"birth-d","PURCHASE_SOURCE":"birth-s"},"notCreated":[]});
        for key in ["readSetDigest","currentRecoveryProofDigest","dependencyDigest","requestNonce","checkpointDigest","checkpointOwnerHead"]{scope[key]=json!("b".repeat(64));}
        let scope:ExpectedScope=serde_json::from_value(scope).unwrap();let now="2030-01-01T00:00:10.000Z";
        // Private storage fixture only. Actual callers can obtain this opaque
        // type only through the parent signed complete-owner-proof validator.
        let envelope=json!({"statement":{"scope":scope,"notAfter":"2030-01-01T00:01:00.000Z"},"signature":"COMPONENT_ONLY"});
        let proof=ValidatedProof{scope:scope.clone(),digest:hash(&envelope).unwrap(),envelope,validated_at:now.into()};
        let reads=AuthorizationReadSet{ticket_id:"ticket".into(),now:now.into(),grant_not_after:"2030-01-01T00:00:30.000Z".into(),current_read_set_digest:"c".repeat(64),execution_binding_id:"new-binding".into(),current_recovery_proof_digest:"b".repeat(64),target_qualification_digest:"d".repeat(64),sdk_start_witness_digest:"e".repeat(64),expected_head_revision:0};
        (db,proof,reads)
    }
    fn begin(db:&Connection){db.execute_batch("BEGIN IMMEDIATE").unwrap();}
    #[test] fn unissued_sdk_predecessor_requires_prior_ticket_committed_link_and_real_exit() {
        for change in ["none","no-link","prepared","wrong-work","no-identity","held","live","wrong-ticket"] {
            let (db,p,r)=fixture();begin(&db);install_ticket(&db,&p,&r);
            db.execute_batch("ALTER TABLE run_bindings ADD COLUMN admission; ALTER TABLE run_bindings ADD COLUMN desired_mode; CREATE TABLE runtime_run_heads(tenant_id,domain_id,binding_id,observation,slot_state,body); CREATE TABLE continuation_records(tenant_id,domain_id,continuation_id,old_binding_id,state,body); CREATE TABLE continuation_targets(tenant_id,domain_id,old_binding_id,new_binding_id,link_id);").unwrap();
            // SQL reader fixture, not an accepted public continuation or OS exit.
            db.execute("INSERT INTO run_bindings VALUES('t','d','new-run:0','p','RETIRED','STOP')",[]).unwrap();
            let exit=json!({"processIdentity":{"pid":"101","creationTime":"123"},"cleanupComplete":true,"jobZeroActive":true,"inflightStartCleared":true});
            db.execute("INSERT INTO runtime_run_heads VALUES('t','d','new-run:0','EXITED','RELEASED',?1)",params![canonical(&exit).unwrap()]).unwrap();
            let manifest=json!({"reason":"WORK_CONTINUATION","workRef":{"tenantId":"t","authorityDomain":"d","objectId":"p"},"dependencyRefs":[{"tenantId":"t","authorityDomain":"d","objectId":"ticket"}]});
            db.execute("INSERT INTO continuation_records VALUES('t','d','h08','old-binding','COMMITTED',?1)",params![canonical(&manifest).unwrap()]).unwrap();
            db.execute("INSERT INTO continuation_targets VALUES('t','d','old-binding','new-run:0','h08')",[]).unwrap();
            let old=super::super::effective_ticket(&db,"t","d","ticket").unwrap();let mut q=ValidatedProof{scope:p.scope.clone(),digest:p.digest.clone(),envelope:p.envelope.clone(),validated_at:p.validated_at.clone()};
            q.scope.old_binding_id="new-run:0".into();q.scope.writer_generation="5".into();q.scope.sender_fence="5".into();q.scope.continuation_id="next-h08".into();q.scope.target_run_id="next-run".into();q.envelope["statement"]["scope"]=serde_json::to_value(&q.scope).unwrap();q.digest=hash(&q.envelope).unwrap();
            super::super::requalify_ticket(&db,"ticket",&hash(&old).unwrap(),&q).unwrap();
            match change {
                "no-link"=>{db.execute("DELETE FROM continuation_targets",[]).unwrap();},
                "prepared"=>{db.execute("UPDATE continuation_records SET state='PREPARED'",[]).unwrap();},
                "wrong-work"=>{db.execute("UPDATE run_bindings SET work_id='foreign' WHERE binding_id='new-run:0'",[]).unwrap();},
                "no-identity"=>{db.execute("UPDATE runtime_run_heads SET body=?1",params![canonical(&json!({})).unwrap()]).unwrap();},
                "held"=>{db.execute("UPDATE runtime_run_heads SET slot_state='HELD'",[]).unwrap();},
                "live"=>{db.execute("UPDATE run_bindings SET admission='ACTIVE' WHERE binding_id='new-run:0'",[]).unwrap();},
                "wrong-ticket"=>{db.execute("UPDATE continuation_records SET body=?1",params![canonical(&json!({"reason":"WORK_CONTINUATION","workRef":manifest["workRef"],"dependencyRefs":[]})).unwrap()]).unwrap();},_=>{}
            }
            assert_eq!(predecessor_binding(&db,"ticket",&q.scope,"old-binding").is_ok(),change=="none","{change}");
            assert!(predecessor_binding(&db,"ticket",&p.scope,"forged").is_err());
        }
    }
    fn install_ticket(db:&Connection,p:&ValidatedProof,r:&AuthorizationReadSet){prepare_ticket(db,&r.ticket_id,p).unwrap();}
    fn next(p:&ValidatedProof,first:&Value)->ValidatedProof {
        let mut scope=p.scope.clone();scope.old_binding_id="new-binding".into();scope.old_sender_fence="4".into();scope.sender_fence="7".into();scope.authorization_head_revision="1".into();scope.old_grant_digest=first["authorizationRef"].as_str().unwrap().into();scope.continuation_id="h08-second".into();scope.target_run_id="newer-run".into();
        let envelope=json!({"statement":{"scope":scope,"notAfter":"2030-01-01T00:01:00.000Z"},"signature":"COMPONENT_ONLY"});ValidatedProof{scope,digest:hash(&envelope).unwrap(),envelope,validated_at:p.validated_at.clone()}
    }
    #[test] fn real_b_originals_and_reservations_are_immutable_with_exact_idempotent_head() {
        let (db,p,r)=fixture();assert!(anchor_original(&db,&p).is_err());begin(&db);let before=original(&db,"t","d","old").unwrap().body;
        install_ticket(&db,&p,&r);let first=record_authorization(&db,&p,&r).unwrap();assert_eq!(record_authorization(&db,&p,&r).unwrap(),first);
        assert_eq!(current_authorization(&db,"t","d","old").unwrap(),Some(first));assert_eq!(original(&db,"t","d","old").unwrap().body,before);
        assert_eq!(db.query_row("SELECT count(*) FROM attempts",[],|r|r.get::<_,i64>(0)).unwrap(),1);assert_eq!(db.query_row("SELECT count(*) FROM actions",[],|r|r.get::<_,i64>(0)).unwrap(),1);
        assert!(db.execute("UPDATE first_send_original_anchors SET body=x'00'",[]).is_err());assert!(db.execute("DELETE FROM first_send_reservation_anchors",[]).is_err());
    }
    #[test] fn same_grant_identity_changed_binding_or_competitor_cannot_replace_head() {
        let (db,p,mut r)=fixture();begin(&db);install_ticket(&db,&p,&r);let first=record_authorization(&db,&p,&r).unwrap();r.execution_binding_id="newer-binding".into();assert!(record_authorization(&db,&p,&r).is_err());assert_eq!(current_authorization(&db,"t","d","old").unwrap(),Some(first));assert!(prepare_ticket(&db,"competing",&p).is_err());
    }
    #[test] fn one_ticket_keeps_both_authorizations_readable_after_requalification() {
        let (db,p,r)=fixture();begin(&db);install_ticket(&db,&p,&r);let first=record_authorization(&db,&p,&r).unwrap();
        let mut second=next(&p,&first);second.scope.writer_generation="5".into();second.envelope["statement"]["scope"]=serde_json::to_value(&second.scope).unwrap();second.digest=hash(&second.envelope).unwrap();
        let old=super::super::effective_ticket(&db,"t","d","ticket").unwrap();
        super::super::requalify_ticket(&db,"ticket",&hash(&old).unwrap(),&second).unwrap();
        assert_eq!(current_authorization(&db,"t","d","old").unwrap(),Some(first));
        assert_eq!(crate::first_send_absence::exposure_fences(&db,"t","d","action").unwrap().0.into_iter().max(),Some(4));
        let r2=AuthorizationReadSet{execution_binding_id:"newer-binding".into(),expected_head_revision:1,..r};let last=record_authorization(&db,&second,&r2).unwrap();
        assert_eq!(current_authorization(&db,"t","d","old").unwrap(),Some(last));
        assert_eq!(crate::first_send_absence::exposure_fences(&db,"t","d","action").unwrap().0.into_iter().max(),Some(7));
        db.execute("INSERT INTO first_send_closed_grants VALUES('t','d','old','unlinked','ticket')",[]).unwrap();
        assert!(crate::first_send_absence::exposure_fences(&db,"t","d","action").is_err());
    }
    #[test] fn all_history_includes_closed_expired_and_superseded_transport_fences() {
        let (db,p,r)=fixture();begin(&db);install_ticket(&db,&p,&r);let first=record_authorization(&db,&p,&r).unwrap();let second=next(&p,&first);
        let r2=AuthorizationReadSet{ticket_id:"second".into(),execution_binding_id:"newer-binding".into(),expected_head_revision:1,grant_not_after:"2030-01-01T00:00:20.000Z".into(),..r};install_ticket(&db,&second,&r2);let last=record_authorization(&db,&second,&r2).unwrap();
        assert!(last["grant"]["not_after"].as_str().unwrap()<"2030-01-01T00:01:30.000Z");assert_eq!(maximum_exposure_fence(&db,"t","d","action").unwrap(),7);
        let mut third=next(&second,&last);third.scope.old_binding_id="newer-binding".into();third.scope.old_sender_fence="7".into();third.scope.sender_fence="8".into();third.scope.authorization_head_revision="2".into();third.scope.old_grant_digest=last["authorizationRef"].as_str().unwrap().into();third.envelope["statement"]["scope"]=serde_json::to_value(&third.scope).unwrap();third.digest=hash(&third.envelope).unwrap();
        prepare_ticket(&db,"close-last-only",&third).unwrap();assert_eq!(maximum_exposure_fence(&db,"t","d","action").unwrap(),7);assert_eq!(current_authorization(&db,"t","d","old").unwrap(),Some(last));
    }
    #[test] fn wrong_original_mapping_claim_or_reservation_cannot_anchor() {
        for change in 0..3 {let (db,p,_)=fixture();begin(&db);match change {0=>{db.execute("UPDATE attempts SET mapped_body=x'7b7d'",[]).unwrap();},1=>{db.execute("UPDATE effect_claims SET action_id='another'",[]).unwrap();},_=>{db.execute("UPDATE reservations SET maximum=23",[]).unwrap();}}
            assert!(anchor_original(&db,&p).is_err());assert_eq!(db.query_row("SELECT count(*) FROM first_send_original_anchors",[],|r|r.get::<_,i64>(0)).unwrap(),0);}
    }
    #[test] fn corruption_unlinked_authorization_and_missing_head_do_not_reduce_absence_fence() {
        let (db,p,r)=fixture();begin(&db);install_ticket(&db,&p,&r);record_authorization(&db,&p,&r).unwrap();
        db.execute("INSERT INTO first_send_authorizations VALUES('t','d','old','unlinked','action','ticket',900,'2000-01-01T00:00:00.000Z',x'7b7d')",[]).unwrap();assert!(maximum_exposure_fence(&db,"t","d","action").is_err());assert!(current_authorization(&db,"t","d","old").is_err());
    }
    #[test] fn real_foreign_keys_refuse_fabricated_original_or_reservation() {
        let (db,p,r)=fixture();begin(&db);install_ticket(&db,&p,&r);
        assert!(db.execute("INSERT INTO first_send_authorizations VALUES('t','d','invented','fake','action','ticket',9,'2030-01-01T00:01:00.000Z',x'7b7d')",[]).is_err());
        assert!(db.execute("INSERT INTO first_send_reservation_anchors VALUES('t','d','old','invented')",[]).is_err());
        assert!(db.execute("INSERT INTO attempts SELECT tenant_id,domain_id,'second-exec',action_id,purpose,binding_id,mapped_digest,mapped_body,send_grant FROM attempts",[]).is_err());
    }
    #[test] fn failed_issue_rolls_back_partial_record_and_does_not_renew_original_window() {
        let (db,p,mut r)=fixture();begin(&db);install_ticket(&db,&p,&r);r.grant_not_after="2030-01-01T00:03:00.000Z".into();assert!(record_authorization(&db,&p,&r).is_err());assert!(current_authorization(&db,"t","d","old").unwrap().is_none());assert_eq!(maximum_exposure_fence(&db,"t","d","action").unwrap(),3);
    }
    #[test] fn old_draft_schema_needs_explicit_migration_and_projection_needs_snapshot() {
        let db=Connection::open_in_memory().unwrap();db.execute_batch("CREATE TABLE first_send_tickets(tenant_id,domain_id,ticket_id,action_id,root_attempt_id,old_attempt_id,closed_grant_digest,continuation_id,body,PRIMARY KEY(tenant_id,domain_id,ticket_id))").unwrap();
        assert!(matches!(super::super::install(&db),Err(error) if error=="FIRST_SEND_SCHEMA_MIGRATION_REQUIRED"));
        let (db,_,_)=fixture();assert!(maximum_exposure_fence(&db,"t","d","action").is_err());assert!(current_authorization(&db,"t","d","old").is_err());
    }
}
