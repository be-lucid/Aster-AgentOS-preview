//! Shared scope adoption on the original B Action/Attempt ledger.
use crate::{
    VerifiedContext,
    protocol::{canonical, hash_bytes},
    shared_protocol::*,
    work::*,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SharedScope {
    pub scope_id: String,
    pub effect_scope: String,
    pub business_scope: String,
    pub source_account: String,
    pub q: SharedPin,
    pub source: SharedPin,
    pub qualification: String,
}
pub(crate) fn installed(db: &Connection) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='federation_shared_schema')",
        [],
        |r| r.get(0),
    )
    .map_err(sql)
}
pub(crate) fn verify_storage(db: &Connection) -> Result<()> {
    if installed(db)? {
        let d: String = db
            .query_row(
                "SELECT ddl_digest FROM federation_shared_schema WHERE version='federation-1/002'",
                [],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if d != hash_bytes(include_bytes!("../contracts/federation/002.sql")) {
            return Err("UNSUPPORTED_STORAGE_VERSION".into());
        }
    }
    Ok(())
}
fn decode<T: serde::de::DeserializeOwned>(bytes: Vec<u8>) -> Result<T> {
    serde_json::from_slice(&bytes).map_err(|_| "INVALID_CONTRACT".into())
}
pub(crate) fn scope_for(
    db: &Connection,
    c: &VerifiedContext,
    spec: &Value,
) -> Result<Option<SharedScope>> {
    if !installed(db)? {
        return Ok(None);
    }
    let body:Option<Vec<u8>>=db.query_row("SELECT body FROM federation_shared_scopes WHERE tenant_id=?1 AND domain_id=?2 AND effect_scope=?3",params![c.tenant,c.domain,text(&spec["businessConflictRef"],"effectScope")?],|r|r.get(0)).optional().map_err(sql)?;
    body.map(decode).transpose()
}
pub(crate) fn register(db: &Connection, c: &VerifiedContext, v: &Value) -> Result<Value> {
    if !installed(db)? {
        return Err("UNSUPPORTED".into());
    }
    let profile: SharedScope = serde_json::from_value(v.clone()).map_err(|_| "INVALID_CONTRACT")?;
    if profile.qualification != "DEV_BOUNDED"
        || profile.effect_scope != "synthetic-account:PURCHASE_SUBMIT"
        || profile.q.installation_id == profile.source.installation_id
        || profile.q.public_key == profile.source.public_key
    {
        return Err("SHARED_SCOPE_DENIED".into());
    }
    if !c.verified_evidence.contains("shared-scope")
        || c.approved_payloads.get("shared-scope") != Some(&hash_bytes(&canonical(v)?))
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let old:Option<String>=db.query_row("SELECT digest FROM federation_shared_scopes WHERE tenant_id=?1 AND domain_id=?2 AND scope_id=?3",params![c.tenant,c.domain,profile.scope_id],|r|r.get(0)).optional().map_err(sql)?;
    let digest = hash_bytes(&canonical(v)?);
    if let Some(old) = old {
        if old != digest {
            return Err("IDEMPOTENCY_CONFLICT".into());
        }
        return Ok(json!({"scopeId":profile.scope_id,"state":"REGISTERED"}));
    }
    let existing: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM actions WHERE tenant_id=?1 AND domain_id=?2)",
            params![c.tenant, c.domain],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if existing {
        return Err("SCOPE_REQUIRES_FRESH_ACTION_BOUNDARY".into());
    }
    db.execute(
        "INSERT INTO federation_shared_scopes VALUES(?1,?2,?3,?4,?5,?6)",
        params![
            c.tenant,
            c.domain,
            profile.scope_id,
            profile.effect_scope,
            digest,
            canonical(v)?
        ],
    )
    .map_err(sql)?;
    Ok(json!({"scopeId":profile.scope_id,"state":"REGISTERED"}))
}
pub(crate) fn intent(db: &Connection, c: &VerifiedContext, action_id: &str) -> Result<SharedClaim> {
    let (w, _, _, _, spec) = crate::recovery::action(db, c, action_id)?;
    let scope = scope_for(db, c, &spec)?.ok_or("SHARED_SCOPE_REQUIRED")?;
    let (state, _, contract) = work(db, c, &w)?;
    if state != "ACCEPTED" || text(&contract, "deadline")? <= c.now.as_str() {
        return Err("DOMAIN_EXECUTION_DENIED".into());
    }
    let installation: String = db
        .query_row(
            "SELECT installation_id FROM authority_installation WHERE installation_key=1",
            [],
            |r| r.get(0),
        )
        .map_err(sql)?;
    let result = SharedClaim {
        identity: SharedIdentity {
            tenant: c.tenant.clone(),
            business_scope: scope.business_scope,
            source_account: scope.source_account,
            stable_business_identity: crate::source::business_identity(&spec["parameters"])?,
            authorized_occurrence: text(&spec["parameters"], "approvedBatchId")?.into(),
        },
        action_ref: r(c, action_id),
        holder_domain: c.domain.clone(),
        holder_installation: installation,
        holder_epoch: 1,
        parameters: spec["parameters"].clone(),
        semantic_digest: hash_bytes(&canonical(&spec["parameters"])?),
        owner_ref: contract["ownerRef"].clone(),
    };
    result.validate()?;
    Ok(result)
}
pub(crate) fn adopt(
    db: &Connection,
    c: &VerifiedContext,
    action_id: &str,
    receipt: &SignedFact<ClaimReceipt>,
    source: &SignedFact<GateProof>,
) -> Result<Value> {
    let expected = intent(db, c, action_id)?;
    let (_, _, _, _, spec) = crate::recovery::action(db, c, action_id)?;
    let scope = scope_for(db, c, &spec)?.ok_or("SHARED_SCOPE_REQUIRED")?;
    scope.q.verify("SHARED_CLAIM_FACT", receipt)?;
    scope.source.verify("SOURCE_GATE_PROOF", source)?;
    let claim = &receipt.body;
    let p = &source.body;
    if claim.spec != expected
        || claim.phase != "ACTIVE"
        || claim.source_proof_digest.as_deref() != Some(&source.digest)
        || claim.source_generation != scope.source.installation_id
        || claim.business_key != claim.spec.identity.key()?
        || p.claim_id != claim.claim_id
        || p.business_key != claim.business_key
        || p.action_ref != expected.action_ref
        || p.fence != claim.fence
        || p.semantic_digest != expected.semantic_digest
        || p.source_generation != claim.source_generation
        || p.gate_state != "ACTIVE"
        || p.source_admission != "SERVING"
        || p.future_reject
    {
        return Err("SHARED_PROOF_MISMATCH".into());
    }
    let old:Option<Vec<u8>>=db.query_row("SELECT body FROM federation_shared_claims WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3",params![c.tenant,c.domain,action_id],|r|r.get(0)).optional().map_err(sql)?;
    if let Some(old) = old {
        let old: SignedFact<ClaimReceipt> = decode(old)?;
        if mapped_request(&old.body)? != mapped_request(claim)? {
            return Err("IDEMPOTENCY_CONFLICT".into());
        }
    } else {
        db.execute(
            "INSERT INTO federation_shared_claims VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                c.tenant,
                c.domain,
                action_id,
                scope.scope_id,
                claim.claim_id,
                claim.fence,
                receipt.digest,
                canonical(&serde_json::to_value(receipt).map_err(|_| "INVALID_CONTRACT")?)?
            ],
        )
        .map_err(sql)?;
    }
    Ok(
        json!({"actionRef":r(c,action_id),"claimId":claim.claim_id,"fence":claim.fence.to_string(),"state":"ACTIVE"}),
    )
}
fn adopted(db: &Connection, c: &VerifiedContext, action: &str) -> Result<ClaimReceipt> {
    let bytes:Vec<u8>=db.query_row("SELECT body FROM federation_shared_claims WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3",params![c.tenant,c.domain,action],|r|r.get(0)).optional().map_err(sql)?.ok_or("SHARED_CLAIM_REQUIRED")?;
    let fact: SignedFact<ClaimReceipt> = decode(bytes)?;
    Ok(fact.body)
}
pub(crate) fn recheck(db: &Connection, c: &VerifiedContext, action: &str) -> Result<()> {
    let (_, _, _, _, spec) = crate::recovery::action(db, c, action)?;
    let Some(scope) = scope_for(db, c, &spec)? else {
        return Ok(());
    };
    let claim = adopted(db, c, action)?;
    let v = c
        .source_observations
        .get(&format!("shared-permit:{action}"))
        .ok_or("SHARED_FRESH_PERMIT_REQUIRED")?;
    let fact: SignedFact<ClaimReceipt> =
        serde_json::from_value(v.clone()).map_err(|_| "INVALID_CONTRACT")?;
    scope.q.verify("SHARED_SEND_PERMIT", &fact)?;
    let p = &fact.body;
    let time_valid = crate::protocol::utc_window_open(
        &c.now, &p.issued_at, &p.not_after, 5,
    )?;
    if p.phase != "ACTIVE"
        || p.claim_id != claim.claim_id
        || mapped_request(p)? != mapped_request(&claim)?
        || p.source_generation != scope.source.installation_id
        || !time_valid
    {
        return Err("SHARED_SEND_DENIED".into());
    }
    Ok(())
}
pub(crate) fn mapping(
    db: &Connection,
    c: &VerifiedContext,
    action: &str,
    spec: &Value,
    execute: bool,
) -> Result<Option<Value>> {
    if scope_for(db, c, spec)?.is_none() {
        return Ok(None);
    }
    let claim = adopted(db, c, action)?;
    if execute {
        recheck(db, c, action)?;
        Ok(Some(mapped_request(&claim)?))
    } else {
        let attempt:Option<String>=db.query_row("SELECT attempt_id FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3 AND purpose='EXECUTE'",params![c.tenant,c.domain,action],|r|r.get(0)).optional().map_err(sql)?;
        Ok(Some(
            json!({"businessKey":crate::source::business_key(&spec["parameters"])?,"shared":{"claimId":claim.claim_id,"originalAttemptId":attempt.ok_or("ORIGINAL_ATTEMPT_REQUIRED")?}}),
        ))
    }
}
pub(crate) fn source_proof(
    db: &Connection,
    c: &VerifiedContext,
    action: &str,
    p: &SignedFact<GateProof>,
) -> Result<()> {
    let (_, _, _, _, spec) = crate::recovery::action(db, c, action)?;
    let scope = scope_for(db, c, &spec)?.ok_or("SHARED_SCOPE_REQUIRED")?;
    scope.source.verify("SOURCE_GATE_PROOF", p)?;
    let claim = adopted(db, c, action)?;
    if p.body.claim_id != claim.claim_id
        || p.body.action_ref != r(c, action)
        || p.body.business_key != claim.business_key
        || p.body.semantic_digest != claim.spec.semantic_digest
        || p.body.fence != claim.fence
        || p.body.source_generation != scope.source.installation_id
    {
        return Err("SHARED_PROOF_MISMATCH".into());
    }
    let original:Option<String>=db.query_row("SELECT attempt_id FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3 AND purpose='EXECUTE'",params![c.tenant,c.domain,action],|r|r.get(0)).optional().map_err(sql)?;
    if !p.body.accepted_invocations.is_empty()
        && !p
            .body
            .accepted_invocations
            .iter()
            .all(|id| Some(id) == original.as_ref())
    {
        return Err("ORIGINAL_INVOCATION_MISMATCH".into());
    }
    Ok(())
}
pub(crate) fn validate_observation(
    db: &Connection,
    c: &VerifiedContext,
    action: &str,
    response: &Value,
) -> Result<()> {
    let (_, _, _, _, spec) = crate::recovery::action(db, c, action)?;
    if scope_for(db, c, &spec)?.is_none() {
        return Ok(());
    }
    if response["knowledge"] == "CONFIRMED" || response["knowledge"] == "NOT_FOUND" {
        let p: SignedFact<GateProof> =
            serde_json::from_value(response["sharedSourceProof"].clone())
                .map_err(|_| "SHARED_SOURCE_PROOF_REQUIRED")?;
        source_proof(db, c, action, &p)?;
        if response["knowledge"] == "CONFIRMED" && p.body.effect_ids.is_empty() {
            return Err("SHARED_PROOF_MISMATCH".into());
        }
    }
    Ok(())
}
pub(crate) fn complete_absence(
    db: &Connection,
    c: &VerifiedContext,
    action: &str,
    response: &Value,
) -> Result<bool> {
    let (_, _, _, _, spec) = crate::recovery::action(db, c, action)?;
    if scope_for(db, c, &spec)?.is_none() {
        return Ok(false);
    }
    let p: SignedFact<GateProof> = serde_json::from_value(response["sharedSourceProof"].clone())
        .map_err(|_| "SHARED_SOURCE_PROOF_REQUIRED")?;
    source_proof(db, c, action, &p)?;
    Ok(p.body.future_reject
        && p.body.gate_state == "FROZEN"
        && p.body.pending_invocations.is_empty()
        && p.body.effect_ids.is_empty()
        && p.body.cost_final)
}

/// Verify an independent source bill and translate it into the existing local
/// reservation stream. Peer reports never enter this path.
pub(crate) fn import_usage(
    db: &Connection,
    c: &VerifiedContext,
    action: &str,
    p: &SignedFact<GateProof>,
) -> Result<Value> {
    source_proof(db, c, action, p)?;
    let old:Option<Vec<u8>>=db.query_row("SELECT result FROM federation_shared_observations WHERE tenant_id=?1 AND domain_id=?2 AND proof_digest=?3 AND action_id=?4",params![c.tenant,c.domain,p.digest,action],|r|r.get(0)).optional().map_err(sql)?;
    if let Some(bytes) = old {
        return decode(bytes);
    }
    let claim = adopted(db, c, action)?;
    let reservation =
        crate::protocol::object_id("reservation", &[action, "PURCHASE", "TEST_CNY_FEN"]);
    let evidence = crate::protocol::object_id("shared-source-proof", &[&p.digest]);
    let payload = json!({"meterAuthority":r(c,&format!("shared-source:{}",p.issuer)),"accountRef":r(c,&claim.spec.identity.source_account),"resourceDimension":"PURCHASE","unit":"TEST_CNY_FEN","billableInvocationRef":r(c,&reservation),"streamId":format!("source-invoice:{}",p.body.claim_id),"recordId":"original-invoice","revision":p.body.revision.to_string(),"mode":"CUMULATIVE","amount":p.body.final_charge.to_string(),"finalFlag":p.body.cost_final,"evidenceRef":r(c,&evidence)});
    let mut verified = c.clone();
    verified.verified_evidence.insert(evidence.clone());
    verified
        .meter_observations
        .insert(evidence, payload.clone());
    let result = crate::work::execute(
        db,
        &json!({"payloadType":"RecordUsage","requestId":format!("shared-invoice:{}",p.digest),"payload":payload}),
        &verified,
    )?;
    db.execute(
        "INSERT INTO federation_shared_observations VALUES(?1,?2,?3,?4,?5)",
        params![c.tenant, c.domain, p.digest, action, canonical(&result)?],
    )
    .map_err(sql)?;
    crate::runtime_state::audit(
        db,
        c,
        "SHARED_ORIGINAL_SOURCE_USAGE",
        action,
        &json!({"sourceProof":p,"result":result}),
    )?;
    Ok(result)
}

pub(crate) fn import_query_usage(
    db: &Connection,
    ctx: &VerifiedContext,
    attempt: &str,
    bill: &SignedFact<QueryBill>,
) -> Result<Value> {
    let (action, mapping_digest, bytes, reservation): (String, String, Vec<u8>, String) = db
        .query_row("SELECT a.action_id,a.mapped_digest,a.mapped_body,q.reservation_id FROM attempts a JOIN query_attempt_tasks t USING(tenant_id,domain_id,attempt_id) JOIN recovery_query_tasks q USING(tenant_id,domain_id,task_id) WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.attempt_id=?3 AND a.purpose='QUERY'",params![ctx.tenant,ctx.domain,attempt],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))
        .optional().map_err(sql)?.ok_or("ORIGINAL_QUERY_ATTEMPT_REQUIRED")?;
    let (work, _, _, _, spec) = crate::recovery::action(db, ctx, &action)?;
    crate::authority::write_work(db, ctx, &work, "usage.observe")?;
    let scope = scope_for(db, ctx, &spec)?.ok_or("SHARED_SCOPE_REQUIRED")?;
    scope.source.verify("SOURCE_QUERY_BILL", bill)?;
    let claim = adopted(db, ctx, &action)?;
    let mapping = crate::parse_strict(&bytes)?;
    let fact = &bill.body;
    if fact.query_attempt_id != attempt
        || fact.original_invocation_id != mapping["shared"]["originalAttemptId"]
        || fact.claim_id != claim.claim_id
        || fact.claim_id != mapping["shared"]["claimId"]
        || fact.action_ref != claim.spec.action_ref
        || fact.holder_domain != ctx.domain
        || fact.holder_installation != claim.spec.holder_installation
        || fact.source_account != scope.source_account
        || fact.mapping_digest != mapping_digest
        || fact.amount != "1"
        || fact.unit != "TEST_QUERY_UNITS"
        || !fact.final_flag
    {
        return Err("SHARED_QUERY_BILL_MISMATCH".into());
    }
    let old:Option<Vec<u8>>=db.query_row("SELECT result FROM federation_shared_observations WHERE tenant_id=?1 AND domain_id=?2 AND proof_digest=?3 AND action_id=?4",params![ctx.tenant,ctx.domain,bill.digest,action],|r|r.get(0)).optional().map_err(sql)?;
    if let Some(bytes) = old {
        return decode(bytes);
    }
    let evidence = crate::protocol::object_id("shared-query-bill", &[&bill.digest]);
    let payload = json!({"meterAuthority":r(ctx,&format!("shared-source:{}",bill.issuer)),"accountRef":r(ctx,&fact.source_account),"resourceDimension":"QUERY","unit":fact.unit,"billableInvocationRef":r(ctx,&reservation),"streamId":crate::protocol::object_id("source-query",&[attempt]),"recordId":"original-query-invoice","revision":"1","mode":"CUMULATIVE","amount":fact.amount,"finalFlag":true,"evidenceRef":r(ctx,&evidence)});
    let mut verified = ctx.clone();
    verified.verified_evidence.insert(evidence.clone());
    verified
        .meter_observations
        .insert(evidence, payload.clone());
    let result = crate::work::execute(
        db,
        &json!({"payloadType":"RecordUsage","requestId":crate::protocol::object_id("shared-query-invoice",&[attempt]),"payload":payload}),
        &verified,
    )?;
    crate::recovery::finish_query_task(db, ctx, &action, attempt, true)?;
    db.execute(
        "INSERT INTO federation_shared_observations VALUES(?1,?2,?3,?4,?5)",
        params![
            ctx.tenant,
            ctx.domain,
            bill.digest,
            action,
            canonical(&result)?
        ],
    )
    .map_err(sql)?;
    crate::runtime_state::audit(
        db,
        ctx,
        "SHARED_ORIGINAL_QUERY_USAGE",
        attempt,
        &json!({"queryBill":bill,"result":result}),
    )?;
    Ok(result)
}
