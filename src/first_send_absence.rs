//! Absence is bounded by all B-authorized sends, including expired grants.
//! Missing provenance is an error, so the command transaction retains UNKNOWN
//! and the original claim/reservation. This module never sends or releases.
use crate::{VerifiedContext, egress::SendGrant, protocol::{canonical, hash_bytes}};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::BTreeSet;

type Result<T> = std::result::Result<T, String>;
const UNPROVEN: &str = "FIRST_SEND_LINEAGE_UNPROVEN";
const TABLES: [(&str, &[&str]); 7] = [
    ("first_send_tickets", &["attempts", "actions"]),
    ("first_send_ticket_requalifications", &["first_send_tickets"]),
    ("first_send_closed_grants", &["first_send_tickets"]),
    ("first_send_authorizations", &["attempts", "actions", "first_send_tickets"]),
    ("first_send_authorization_heads", &["first_send_authorizations"]),
    ("first_send_original_anchors", &["attempts", "actions", "run_bindings", "effect_claims"]),
    ("first_send_reservation_anchors", &["first_send_original_anchors", "reservations"]),
];
fn sql(error: rusqlite::Error) -> String { error.to_string() }

/// Zero typed tables means an old DB. Partial schema, missing foreign keys or
/// an orphan in any typed table cannot downgrade authorization history to maps.
pub(crate) fn typed_schema(db: &Connection) -> Result<bool> {
    if db.is_autocommit() { return Err("FIRST_SEND_TRANSACTION_REQUIRED".into()); }
    let mut present=0;
    for (table,_) in TABLES {
        let exists:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name=?1 AND type='table')",[table],|r|r.get(0)).map_err(sql)?;
        present+=usize::from(exists);
        let other:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name=?1 AND type!='table')",[table],|r|r.get(0)).map_err(sql)?;
        if other { return Err(UNPROVEN.into()); }
    }
    if present==0 { return Ok(false); }
    if present!=TABLES.len() { return Err("FIRST_SEND_SCHEMA_MIGRATION_REQUIRED".into()); }
    for (table,required) in TABLES {
        let mut statement=db.prepare(&format!("PRAGMA foreign_key_list({table})")).map_err(sql)?;
        let parents=statement.query_map([],|r|r.get::<_,String>(2)).map_err(sql)?.collect::<std::result::Result<BTreeSet<_>,_>>().map_err(sql)?;
        if required.iter().any(|name|!parents.contains(*name)) { return Err("FIRST_SEND_SCHEMA_MIGRATION_REQUIRED".into()); }
        let mut statement=db.prepare(&format!("PRAGMA foreign_key_check({table})")).map_err(sql)?;
        if statement.query([]).map_err(sql)?.next().map_err(sql)?.is_some() { return Err(UNPROVEN.into()); }
    }
    // FKs establish existence, not that independent Action/attempt headers
    // describe the same original EXECUTE. Check those joins without filtering
    // by the caller's Action, so a moved header cannot hide an orphan grant.
    for query in [
        "SELECT EXISTS(SELECT 1 FROM first_send_tickets k JOIN attempts p ON p.tenant_id=k.tenant_id AND p.domain_id=k.domain_id AND p.attempt_id=k.old_attempt_id WHERE p.action_id!=k.action_id OR p.purpose!='EXECUTE' OR k.root_attempt_id!=k.old_attempt_id)",
        "SELECT EXISTS(SELECT 1 FROM first_send_authorizations a JOIN attempts p USING(tenant_id,domain_id,attempt_id) JOIN first_send_tickets k USING(tenant_id,domain_id,ticket_id) WHERE a.action_id!=p.action_id OR p.purpose!='EXECUTE' OR a.action_id!=k.action_id OR a.attempt_id!=k.old_attempt_id)",
        "SELECT EXISTS(SELECT 1 FROM first_send_closed_grants g JOIN first_send_tickets k USING(tenant_id,domain_id,ticket_id) WHERE g.attempt_id!=k.old_attempt_id OR (g.closed_grant_digest!=k.closed_grant_digest AND NOT EXISTS(SELECT 1 FROM first_send_ticket_requalifications q WHERE q.tenant_id=g.tenant_id AND q.domain_id=g.domain_id AND q.ticket_id=g.ticket_id AND json_extract(CAST(q.body AS TEXT),'$.scope.oldGrantDigest')=g.closed_grant_digest AND json_extract(CAST(q.body AS TEXT),'$.scope.rootAttemptId')=g.attempt_id)))",
        "SELECT EXISTS(SELECT 1 FROM first_send_original_anchors a JOIN attempts p USING(tenant_id,domain_id,attempt_id) WHERE a.action_id!=p.action_id OR p.purpose!='EXECUTE')",
    ] {
        if db.query_row(query,[],|r|r.get::<_,bool>(0)).map_err(sql)? { return Err(UNPROVEN.into()); }
    }
    Ok(true)
}

fn has_lineage(db:&Connection,t:&str,d:&str,action:&str)->Result<bool> {
    // Direct Action headers and every attempt-linked component are both read.
    // A wrong Action header must not hide a higher grant on the real attempt.
    for query in [
        "SELECT EXISTS(SELECT 1 FROM first_send_tickets WHERE tenant_id=?1 AND domain_id=?2 AND (action_id=?3 OR root_attempt_id IN(SELECT attempt_id FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3) OR old_attempt_id IN(SELECT attempt_id FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3)))",
        "SELECT EXISTS(SELECT 1 FROM first_send_authorizations WHERE tenant_id=?1 AND domain_id=?2 AND (action_id=?3 OR attempt_id IN(SELECT attempt_id FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3)))",
        "SELECT EXISTS(SELECT 1 FROM first_send_original_anchors WHERE tenant_id=?1 AND domain_id=?2 AND (action_id=?3 OR attempt_id IN(SELECT attempt_id FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3)))",
        "SELECT EXISTS(SELECT 1 FROM first_send_closed_grants WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id IN(SELECT attempt_id FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3))",
        "SELECT EXISTS(SELECT 1 FROM first_send_authorization_heads WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id IN(SELECT attempt_id FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3))",
        "SELECT EXISTS(SELECT 1 FROM first_send_reservation_anchors WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id IN(SELECT attempt_id FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3))",
    ] {
        if db.query_row(query,params![t,d,action],|r|r.get::<_,bool>(0)).map_err(sql)? { return Ok(true); }
    }
    Ok(false)
}

fn digest(value:&Value)->Result<String> { Ok(hash_bytes(&canonical(value)?)) }
fn field<'a>(value:&'a Value,key:&str)->Result<&'a str> { value[key].as_str().ok_or_else(||UNPROVEN.into()) }

/// The strict lineage getter validates issued authorizations. Also validate
/// prepared-but-not-issued tickets and anchors: their absence from history is
/// not permission to ignore damaged/missing closure records.
fn validate_components(db:&Connection,t:&str,d:&str,action:&str)->Result<()> {
    let mut query=db.prepare("SELECT a.work_id,a.binding_id,a.spec_digest,a.body,p.attempt_id,p.mapped_digest,p.mapped_body,p.send_grant FROM attempts p JOIN actions a USING(tenant_id,domain_id,action_id) WHERE p.tenant_id=?1 AND p.domain_id=?2 AND p.action_id=?3 AND p.purpose='EXECUTE'").map_err(sql)?;
    let originals=query.query_map(params![t,d,action],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,Vec<u8>>(3)?,r.get::<_,String>(4)?,r.get::<_,String>(5)?,r.get::<_,Vec<u8>>(6)?,r.get::<_,Vec<u8>>(7)?))).map_err(sql)?.collect::<std::result::Result<Vec<_>,_>>().map_err(sql)?;
    let mut attempts=BTreeSet::new();
    for (work,binding,spec_digest,spec_bytes,attempt,mapping_digest,mapping_bytes,grant_bytes) in originals {
        attempts.insert(attempt.clone());
        let spec=crate::parse_strict(&spec_bytes).map_err(|_|UNPROVEN)?;
        let mapping=crate::parse_strict(&mapping_bytes).map_err(|_|UNPROVEN)?;
        let original:SendGrant=serde_json::from_value(crate::parse_strict(&grant_bytes).map_err(|_|UNPROVEN)?).map_err(|_|UNPROVEN)?;
        let source=field(&spec["sourceAccountRef"],"objectId")?;
        let effect=field(&spec["businessConflictRef"],"effectScope")?;
        let business=field(&mapping,"businessKey")?;
        let mut reservations=Vec::new();
        for exposure in spec["maxExposure"].as_array().ok_or(UNPROVEN)? {
            reservations.push(crate::protocol::object_id("reservation",&[action,field(exposure,"dimension")?,field(exposure,"unit")?]));
        }
        reservations.sort();
        let expected=json!({"version":"first-send-original/1","tenant":t,"domain":d,"attemptId":attempt,"actionId":action,"workId":work,"originalBindingId":binding,"specDigest":spec_digest,"mappingDigest":mapping_digest,"grantDigest":digest(&serde_json::to_value(&original).map_err(|_|UNPROVEN)?)?,"sourceAccount":source,"effectScope":effect,"businessKey":business,"reservationIds":reservations,"actionBytesSha256":hash_bytes(&spec_bytes),"mappingBytesSha256":hash_bytes(&mapping_bytes),"grantBytesSha256":hash_bytes(&grant_bytes)});
        let anchor:Option<(String,String,String,String,Vec<u8>)>=db.query_row("SELECT action_id,original_binding_id,effect_scope,business_key,body FROM first_send_original_anchors WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3",params![t,d,attempt],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional().map_err(sql)?;
        let (anchor_action,anchor_binding,anchor_effect,anchor_business,body)=anchor.ok_or(UNPROVEN)?;
        if anchor_action!=action || anchor_binding!=binding || anchor_effect!=effect || anchor_business!=business || body!=canonical(&expected)? { return Err(UNPROVEN.into()); }
        let mut query=db.prepare("SELECT reservation_id FROM first_send_reservation_anchors WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3 ORDER BY reservation_id").map_err(sql)?;
        let actual=query.query_map(params![t,d,attempt],|r|r.get::<_,String>(0)).map_err(sql)?.collect::<std::result::Result<Vec<_>,_>>().map_err(sql)?;
        if actual!=reservations { return Err(UNPROVEN.into()); }
        let mut query=db.prepare("SELECT ticket_id,action_id,root_attempt_id,old_attempt_id,closed_grant_digest,continuation_id,body FROM first_send_tickets WHERE tenant_id=?1 AND domain_id=?2 AND (old_attempt_id=?3 OR root_attempt_id=?3)").map_err(sql)?;
        let tickets=query.query_map(params![t,d,attempt],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,String>(5)?,r.get::<_,Vec<u8>>(6)?))).map_err(sql)?.collect::<std::result::Result<Vec<_>,_>>().map_err(sql)?;
        if tickets.is_empty() { return Err(UNPROVEN.into()); }
        for (id,ticket_action,root,old,closed,continuation,raw) in tickets {
            let history=crate::first_send::ticket_history(db,t,d,&id)?;
            if history.first()!=Some(&crate::parse_strict(&raw).map_err(|_|UNPROVEN)?){return Err(UNPROVEN.into());}
            for (index,body) in history.into_iter().enumerate() {
            let scope:crate::first_send::ExpectedScope=serde_json::from_value(body["scope"].clone()).map_err(|_|UNPROVEN)?;
            let closed=if index==0 {closed.clone()}else{scope.old_grant_digest.clone()};
            let continuation=if index==0 {continuation.clone()}else{scope.continuation_id.clone()};
            let mut scope_reservations=scope.reservation_ids.clone();scope_reservations.sort();
            let revision=crate::protocol::quantity(&scope.authorization_head_revision)?;
            let (previous,previous_binding)=if revision==0 {(serde_json::to_value(&original).map_err(|_|UNPROVEN)?,binding.clone())}else {
                let raw:Vec<u8>=db.query_row("SELECT a.body FROM first_send_authorizations a JOIN first_send_authorization_heads h USING(tenant_id,domain_id,attempt_id,authorization_ref) WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.attempt_id=?3 AND h.revision=?4",params![t,d,attempt,revision],|r|r.get(0)).map_err(|_|UNPROVEN)?;
                let previous=crate::parse_strict(&raw).map_err(|_|UNPROVEN)?;
                (previous["grant"].clone(),field(&previous["executionBindingRef"],"objectId")?.to_owned())
            };
            let previous:SendGrant=serde_json::from_value(previous).map_err(|_|UNPROVEN)?;
            crate::first_send::lineage::predecessor_binding(db,&id,&scope,&previous_binding)?;
            let marker:Option<String>=db.query_row("SELECT ticket_id FROM first_send_closed_grants WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3 AND closed_grant_digest=?4",params![t,d,attempt,closed],|r|r.get(0)).optional().map_err(sql)?;
            if ticket_action!=action || root!=attempt || old!=attempt || body["version"]!="first-send-ticket/1" || body["ticketId"]!=id
                || scope.tenant!=t || scope.domain!=d || scope.action_id!=action || scope.root_attempt_id!=attempt || scope.old_attempt_id!=attempt
                || scope.work_id!=work || scope.original_binding_id!=binding || scope.source_account!=source || scope.business_key!=business
                || scope.claim_id!=business || scope.spec_digest!=spec_digest || scope.old_mapping_digest!=mapping_digest || scope_reservations!=reservations
                || scope.continuation_id!=continuation || scope.old_grant_digest!=closed
                || crate::protocol::quantity(&scope.old_sender_fence)?!=previous.sender_fence || crate::protocol::quantity(&scope.sender_fence)?<=previous.sender_fence
                || closed!=digest(&serde_json::to_value(&previous).map_err(|_|UNPROVEN)?)? || marker.as_deref()!=Some(id.as_str())
                || body["ownerProofSha256"]!=digest(&body["ownerProof"])? || body["ownerProof"]["statement"]["scope"]!=body["scope"] { return Err(UNPROVEN.into()); }
            }
        }
    }
    if attempts.is_empty() { return Err(UNPROVEN.into()); }
    Ok(())
}

/// Returns each authorization fence, not only the maximum, for incident sender
/// coverage. The bool means this Action has typed lineage (not merely tables).
pub(crate) fn exposure_fences(db:&Connection,t:&str,d:&str,action:&str)->Result<(BTreeSet<i64>,bool)> {
    let typed=typed_schema(db)? && has_lineage(db,t,d,action)?;
    let strict_max=if typed {Some(crate::first_send::lineage::maximum_exposure_fence(db,t,d,action)?)}else{None};
    if typed { validate_components(db,t,d,action)?; }
    let mut fences=BTreeSet::new();
    let mut statement=db.prepare("SELECT attempt_id,mapped_digest,mapped_body,send_grant FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3 AND purpose='EXECUTE'").map_err(sql)?;
    let rows=statement.query_map(params![t,d,action],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,Vec<u8>>(2)?,r.get::<_,Vec<u8>>(3)?))).map_err(sql)?;
    for row in rows {
        let (attempt,digest,mapping,raw_grant)=row.map_err(sql)?;
        let mapping:Value=crate::parse_strict(&mapping).map_err(|_|UNPROVEN)?;
        let grant:SendGrant=serde_json::from_value(crate::parse_strict(&raw_grant).map_err(|_|UNPROVEN)?).map_err(|_|UNPROVEN)?;
        let fence=crate::work::qty(&mapping,"sourceFence").map_err(|_|UNPROVEN)?;
        if fence<=0 || grant.sender_fence<=0 || grant.tenant!=t || grant.domain!=d || grant.subject_id!=action
            || grant.attempt_id!=attempt || grant.purpose!="EXECUTE" || grant.mapped_request_digest!=digest
            || hash_bytes(&canonical(&mapping)?)!=digest { return Err(UNPROVEN.into()); }
        fences.insert(fence);fences.insert(grant.sender_fence);
    }
    if typed {
        let mut statement=db.prepare("SELECT sender_fence FROM first_send_authorizations WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3").map_err(sql)?;
        for fence in statement.query_map(params![t,d,action],|r|r.get::<_,i64>(0)).map_err(sql)? { fences.insert(fence.map_err(sql)?); }
        if fences.iter().next_back().copied().unwrap_or(0)!=strict_max.unwrap_or(0) { return Err(UNPROVEN.into()); }
    }
    Ok((fences,typed))
}
fn maximum_for_action(db:&Connection,t:&str,d:&str,action:&str)->Result<i64> {
    Ok(exposure_fences(db,t,d,action)?.0.iter().next_back().copied().unwrap_or(0))
}
pub(crate) fn maximum_exposure_fence(db:&Connection,c:&VerifiedContext,action:&str)->Result<i64> {
    maximum_for_action(db,&c.tenant,&c.domain,action)
}

#[cfg(test)]
#[path = "first_send_absence_tests.rs"]
mod tests;
