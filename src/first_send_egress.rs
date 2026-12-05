//! D checks typed identity, never grants B's current permission by local hashing.
use super::{Result, SendGrant};
use crate::protocol::{canonical, hash_bytes};
use rusqlite::Connection;
use serde_json::Value;

const INVALID: &str = "FIRST_SEND_INVALID_AUTHORIZATION";

pub(super) fn install(db: &Connection) -> Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS first_send_consumption(
        tenant TEXT NOT NULL,domain TEXT NOT NULL,attempt_id TEXT NOT NULL,
        authorization_ref TEXT NOT NULL,authorization_digest TEXT NOT NULL,body BLOB NOT NULL,
        PRIMARY KEY(tenant,domain,attempt_id),
        FOREIGN KEY(tenant,domain,attempt_id) REFERENCES send_journal);
        CREATE TRIGGER IF NOT EXISTS first_send_consumption_no_update BEFORE UPDATE ON first_send_consumption
        BEGIN SELECT RAISE(ABORT,'immutable first send identity'); END;
        CREATE TRIGGER IF NOT EXISTS first_send_consumption_no_delete BEFORE DELETE ON first_send_consumption
        BEGIN SELECT RAISE(ABORT,'immutable first send identity'); END;")
        .map_err(|e|e.to_string())
}

fn quantity(value: &Value) -> Result<i64> {
    crate::protocol::quantity(value.as_str().ok_or(INVALID)?).map_err(|_|INVALID.into())
}
fn digest(value: &Value) -> Result<&str> {
    let s=value.as_str().ok_or(INVALID)?;
    if s.len()!=64 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(INVALID.into());
    }
    Ok(s)
}
fn reference(value: &Value, tenant: &str, domain: &str) -> Result<String> {
    let object=value.as_object().ok_or(INVALID)?;
    let id=value["objectId"].as_str().ok_or(INVALID)?;
    if object.len()!=3 || value["tenantId"]!=tenant || value["authorityDomain"]!=domain
        || id.is_empty() || id.len()>256 {return Err(INVALID.into());}
    Ok(id.into())
}

/// Full envelope is preserved for B's typed recheck. This validator intentionally
/// does not interpret an owner signature, qualification or current B read set.
pub(super) fn validate(envelope: &Value, mapping: &Value) -> Result<SendGrant> {
    if envelope["kind"]=="UNCONSUMED_QUERY_FIRST_SEND" {return validate_query(envelope,mapping);}
    if canonical(envelope)?.len()>crate::protocol::MAX_FRAME {return Err("FRAME_LIMIT".into());}
    let fields=["kind","authorizationRef","grant","originalBindingRef","executionBindingRef","takeoverRef",
        "currentRecoveryProofDigest","targetQualificationDigest","sdkStartWitnessDigest","currentReadSetDigest",
        "scope","headRevision","authorizationDigest"];
    let object=envelope.as_object().ok_or(INVALID)?;
    if object.len()!=fields.len() || fields.iter().any(|key|!object.contains_key(*key))
        || envelope["kind"]!="UNCONSUMED_FIRST_SEND" {return Err(INVALID.into());}
    let mut body=envelope.clone();body.as_object_mut().ok_or(INVALID)?.remove("authorizationDigest");
    if digest(&envelope["authorizationDigest"])?!=hash_bytes(&canonical(&body)?)
        || digest(&envelope["authorizationRef"])?!=hash_bytes(&canonical(&envelope["grant"])?) {return Err(INVALID.into());}
    let grant:SendGrant=serde_json::from_value(envelope["grant"].clone()).map_err(|_|INVALID)?;
    // Typed B output uses the existing compatible serializer; do not change
    // safe integer fence encoding and therefore existing grant fingerprints.
    if serde_json::to_value(&grant).map_err(|_|INVALID)?!=envelope["grant"] || grant.purpose!="EXECUTE"
        || grant.sender_fence<=0 || [&grant.tenant,&grant.domain,&grant.attempt_id,&grant.subject_id].iter().any(|v|v.is_empty() || v.len()>256)
        || grant.mapped_request_digest!=hash_bytes(&canonical(mapping)?) {return Err(INVALID.into());}
    for key in ["currentRecoveryProofDigest","targetQualificationDigest","sdkStartWitnessDigest","currentReadSetDigest"] {
        digest(&envelope[key])?;
    }
    let scope=&envelope["scope"];
    let original=reference(&envelope["originalBindingRef"],&grant.tenant,&grant.domain)?;
    let execution=reference(&envelope["executionBindingRef"],&grant.tenant,&grant.domain)?;
    reference(&envelope["takeoverRef"],&grant.tenant,&grant.domain)?;
    let sender=quantity(&scope["senderFence"])?;let old_sender=quantity(&scope["oldSenderFence"])?;
    let mapping_sender=quantity(&mapping["sourceFence"])?;
    let head=quantity(&envelope["headRevision"])?;let old_head=quantity(&scope["authorizationHeadRevision"])?;
    if sender!=grant.sender_fence || old_sender<=0 || old_sender>=sender || mapping_sender<=0 || mapping_sender>old_sender
        || head<=0 || head>1024 || old_head.checked_add(1)!=Some(head)
        || scope["tenant"]!=grant.tenant || scope["domain"]!=grant.domain
        || scope["rootAttemptId"]!=grant.attempt_id || scope["oldAttemptId"]!=grant.attempt_id
        || scope["actionId"]!=grant.subject_id || scope["oldMappingDigest"]!=grant.mapped_request_digest
        || scope["originalBindingId"]!=original || original==execution
        || scope["currentRecoveryProofDigest"]!=envelope["currentRecoveryProofDigest"]
        || scope["businessKey"].as_str().is_none_or(str::is_empty) || scope["businessKey"]!=mapping["businessKey"] {
        return Err(INVALID.into());
    }
    let business_end=scope["businessNotAfter"].as_str().ok_or(INVALID)?;
    crate::protocol::utc_seconds(business_end).map_err(|_|INVALID)?;
    crate::protocol::utc_seconds(&grant.not_after).map_err(|_|INVALID)?;
    if grant.not_after.as_str()>business_end {return Err(INVALID.into());}
    Ok(grant)
}

fn validate_query(envelope:&Value,mapping:&Value)->Result<SendGrant>{
    let fields=["kind","authorizationRef","authorizationDigest","grant","originalBindingRef","currentRecoveryProofDigest","scope","headRevision"];
    let object=envelope.as_object().ok_or(INVALID)?;
    let successor=envelope["headRevision"]=="2";
    if object.len()!=fields.len()+if successor {2}else{0} || fields.iter().any(|key|!object.contains_key(*key)){return Err(INVALID.into());}
    if successor {digest(&envelope["previousAuthorizationRef"])?;digest(&envelope["previousAuthorizationDigest"])?;}
    let mut unsigned=envelope.clone();unsigned.as_object_mut().ok_or(INVALID)?.remove("authorizationDigest");
    if digest(&envelope["authorizationDigest"])?!=hash_bytes(&canonical(&unsigned)?) || digest(&envelope["authorizationRef"])?!=hash_bytes(&canonical(&envelope["grant"])?) {return Err(INVALID.into());}
    let grant:SendGrant=serde_json::from_value(envelope["grant"].clone()).map_err(|_|INVALID)?;
    if serde_json::to_value(&grant).map_err(|_|INVALID)?!=envelope["grant"] || grant.purpose!="QUERY"
      || grant.sender_fence<=0 || grant.mapped_request_digest!=hash_bytes(&canonical(mapping)?) {return Err(INVALID.into());}
    reference(&envelope["originalBindingRef"],&grant.tenant,&grant.domain)?;
    digest(&envelope["currentRecoveryProofDigest"])?;
    let s=&envelope["scope"];digest(&s["originalGrantDigest"])?;
    if s["tenant"]!=grant.tenant || s["domain"]!=grant.domain || quantity(&s["senderFence"])?!=grant.sender_fence
      || quantity(&s["oldSenderFence"])?<=0 || quantity(&s["oldSenderFence"])?>=grant.sender_fence
      || quantity(&s["writerGeneration"])?<2 || s["queryTask"]!=mapping["queryOccurrence"]
      || mapping["queryOccurrence"].as_str().is_none_or(str::is_empty) || mapping["businessKey"].as_str().is_none_or(str::is_empty)
        || mapping["requestId"].as_str().is_none_or(str::is_empty) || !matches!(envelope["headRevision"].as_str(),Some("1"|"2")) {return Err(INVALID.into());}
    crate::protocol::utc_seconds(&grant.not_after).map_err(|_|INVALID)?;
    Ok(grant)
}

pub(super) fn check_deadline(grant:&SendGrant,now:&str)->Result<()> {
    crate::protocol::utc_seconds(now)?;
    if now>=grant.not_after.as_str(){return Err("SEND_GRANT_EXPIRED".into());}Ok(())
}
