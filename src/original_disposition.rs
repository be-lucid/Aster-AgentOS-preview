//! Purpose-bound authorization for the r4 original purchase continuation.
use crate::{VerifiedContext as Context, protocol::{canonical, hash_bytes}, requalification,
    work::{id, r, sql, text, work}};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use super::{Registration, Result};

pub(crate) const EXTENSION: &str = "v40-original-disposition-1";
pub(crate) const REASON: &str = "ORIGINAL_PURCHASE_DISPOSITION";
pub(crate) const LIVE_REASON: &str = "ORIGINAL_PURCHASE_DISPOSITION_LIVE_SDK_EXIT";
pub(crate) const LIVE: &str = "ORIGINAL_DISPOSITION_LIVE_SDK_EXIT";
pub(crate) fn is_reason(v:&Value)->bool {v==REASON || v==LIVE_REASON}
#[path="live_sdk_exit.rs"]
mod live_sdk_exit;
const H08: &str = "ORIGINAL_DISPOSITION_H08";
const COLD: &str = "ORIGINAL_DISPOSITION_RECOVERY";

#[derive(Deserialize)]
#[serde(rename_all="camelCase", deny_unknown_fields)]
pub(crate) struct FormalRegistration {
    pub(crate) issuer: String,
    evidence_producer: String,
    release_operator: String,
    config_digest: String,
    baseline_digest: String,
    v401_qualification_digest: String,
    execution_manifest_digest: String,
    assessment_digest: String,
    direction_proof_digest: String,
    predecessor_profile: String,
    predecessor_qualification: String,
    predecessor_head: i64,
    target_qualification: String,
    target_head: i64,
}

pub(crate) fn install(db:&Connection)->Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS original_disposition_continuations(
        tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,continuation_id TEXT NOT NULL,
        old_binding_id TEXT NOT NULL,initial_basis BLOB NOT NULL,
        PRIMARY KEY(tenant_id,domain_id,continuation_id),
        FOREIGN KEY(tenant_id,domain_id,continuation_id) REFERENCES continuation_records);
        CREATE TABLE IF NOT EXISTS original_disposition_recovery_targets(
        tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,binding_id TEXT NOT NULL,
        basis BLOB NOT NULL,proof_digest TEXT NOT NULL,
        PRIMARY KEY(tenant_id,domain_id,binding_id),
        FOREIGN KEY(tenant_id,domain_id,binding_id) REFERENCES run_bindings);").map_err(sql)
}

pub(crate) fn mode(db:&Connection,c:&Context)->Result<String> {
    db.query_row("SELECT mode FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
        params![c.tenant,c.domain],|row|row.get(0)).map_err(sql)
}

pub(crate) fn is_target(db:&Connection,c:&Context,binding:&str)->Result<bool> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM original_disposition_recovery_targets WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3)",
        params![c.tenant,c.domain,binding],|row|row.get(0)).map_err(sql)
}

pub(crate) fn narrow_head(db:&Connection,c:&Context,old:&str)->Result<Option<Vec<u8>>> {
    db.query_row("SELECT o.initial_basis FROM continuation_heads h JOIN original_disposition_continuations o
        USING(tenant_id,domain_id,continuation_id) WHERE h.tenant_id=?1 AND h.domain_id=?2 AND h.old_binding_id=?3",
        params![c.tenant,c.domain,old],|row|row.get(0)).optional().map_err(sql)
}

pub(crate) fn recovered_delivery(db:&Connection,c:&Context,work:&str,action:&str)->Result<bool> {
    if mode(db,c)?!="RECOVERY_ONLY" {return Ok(false);}
    db.query_row("SELECT EXISTS(SELECT 1 FROM original_disposition_recovery_targets t
        JOIN run_bindings b USING(tenant_id,domain_id,binding_id)
        WHERE t.tenant_id=?1 AND t.domain_id=?2 AND b.work_id=?3
        AND json_extract(CAST(t.basis AS TEXT),'$.basis.scope.actionRef.objectId')=?4
        AND json_extract(CAST(t.basis AS TEXT),'$.basis.scope.ownerRef.objectId')=?5
        AND json_extract(CAST(t.basis AS TEXT),'$.basis.writerGeneration')=?6
        AND json_extract(CAST(t.basis AS TEXT),'$.basis.senderFence')=?7
        AND json_extract(CAST(t.basis AS TEXT),'$.notAfter')>?8)",
        params![c.tenant,c.domain,work,action,c.principal,c.writer_generation.to_string(),c.sender_fence.to_string(),c.now],|row|row.get(0)).map_err(sql)
}

fn predecessor(db:&Connection,c:&Context,old:&str)->Result<Option<(Value,String)>> {
    let row:Option<(Vec<u8>,String)>=db.query_row("SELECT basis,proof_digest FROM original_disposition_recovery_targets WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",
        params![c.tenant,c.domain,old],|row|Ok((row.get(0)?,row.get(1)?))).optional().map_err(sql)?;
    row.map(|(raw,digest)|Ok((crate::parse_strict(&raw)?,digest))).transpose()
}

fn new_target_ready(db:&Connection,c:&Context,old:&str)->Result<()> {
    if let Some((parent,_))=predecessor(db,c,old)? {
        let attempt=id(&parent["basis"]["scope"],"executeAttemptRef")?;
        let query:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM attempts q JOIN attempts e USING(tenant_id,domain_id,action_id)
            WHERE e.tenant_id=?1 AND e.domain_id=?2 AND e.attempt_id=?3 AND e.purpose='EXECUTE' AND q.purpose='QUERY')",
            params![c.tenant,c.domain,attempt],|row|row.get(0)).map_err(sql)?;
        if query {return Err("ORIGINAL_QUERY_ALREADY_ADMITTED".into());}
    }
    Ok(())
}

fn fenced_scope(db:&Connection,c:&Context,old:&str,attempt:&str,target:&str)->Result<Value> {
    fenced_scope_kind(db,c,old,attempt,target,false)
}
fn fenced_scope_kind(db:&Connection,c:&Context,old:&str,attempt:&str,target:&str,live:bool)->Result<Value> {
    if !crate::authority::allowed_clock(db,c)? || !c.active_principals.contains(&c.principal) {
        return Err("NOT_VISIBLE".into());
    }
    let (work_id,_,admission,desired,_,_,_)=crate::actions::binding(db,c,old)?;
    let parent=predecessor(db,c,old)?;
    let root=if let Some((proof,_))=&parent {
        let scope=&proof["basis"]["scope"];
        let root=id(scope,if scope.get("rootBindingRef").is_some(){"rootBindingRef"}else{"predecessorBindingRef"})?;
        let linked:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM continuation_targets t JOIN continuation_records r
            ON r.tenant_id=t.tenant_id AND r.domain_id=t.domain_id AND r.continuation_id=t.link_id
            WHERE t.tenant_id=?1 AND t.domain_id=?2 AND t.new_binding_id=?3 AND t.old_binding_id=?4 AND r.old_binding_id=t.old_binding_id AND r.state='COMMITTED')",
            params![c.tenant,c.domain,old,id(scope,"predecessorBindingRef")?],|row|row.get(0)).map_err(sql)?;
        let exited:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM runtime_run_heads WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3 AND observation='EXITED' AND result='FAILED' AND slot_state='RELEASED')",
            params![c.tenant,c.domain,old],|row|row.get(0)).map_err(sql)?;
        let current:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM requalification_proofs WHERE tenant_id=?1 AND domain_id=?2 AND writer_generation=?3 AND consumed=1 AND not_after>?4 AND CAST(json_extract(CAST(statement AS TEXT),'$.newSenderFence') AS TEXT)=?5)",
            params![c.tenant,c.domain,c.writer_generation,c.now,c.sender_fence.to_string()],|row|row.get(0)).map_err(sql)?;
        if admission!="RETIRED" || desired!="STOP" || !linked || !exited || !current
            || if live {c.writer_generation!=crate::work::qty(&proof["basis"],"writerGeneration")?
                || c.sender_fence!=crate::work::qty(&proof["basis"],"senderFence")? || mode(db,c)?!="RECOVERY_ONLY"}
              else {c.writer_generation<=crate::work::qty(&proof["basis"],"writerGeneration")?
                || c.sender_fence<crate::work::qty(&proof["basis"],"senderFence")?}
            || scope["executeAttemptRef"]!=r(c,attempt) || text(proof,"notAfter")?<=c.now.as_str() {
            return Err("ORIGINAL_DISPOSITION_PREDECESSOR_REQUIRED".into());
        }
        root
    } else {if live {return Err("LIVE_SDK_PREDECESSOR_REQUIRED".into());}old};
    let (state,_,contract)=work(db,c,&work_id)?;
    if !matches!(state.as_str(),"ACCEPTED"|"CLOSING") || contract["ownerRef"]!=r(c,&c.principal)
        || !crate::purchase_s2::profile(db,c,&work_id)? { return Err("NOT_VISIBLE".into()); }
    let owner_obligation=crate::protocol::object_id("owner",&[&work_id]);
    let (action,mapped,action_body,obligation,allocation):(String,String,Vec<u8>,String,String)=db.query_row(
        "SELECT a.action_id,t.mapped_digest,a.body,o.obligation_id,b.allocation_id
         FROM attempts t JOIN actions a USING(tenant_id,domain_id,action_id)
         JOIN obligations o USING(tenant_id,domain_id,work_id) JOIN allocations b USING(tenant_id,domain_id,work_id)
         WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.work_id=?3 AND t.binding_id=?4 AND t.attempt_id=?5 AND t.purpose='EXECUTE'
           AND o.owner=?6 AND o.obligation_id=?7 AND o.status NOT IN('RESOLVED','RISK_ACCEPTED') AND b.dimension='QUERY' AND b.unit='TEST_QUERY_UNITS'",
        params![c.tenant,c.domain,work_id,root,attempt,c.principal,owner_obligation], |row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?)))
        .optional().map_err(sql)?.ok_or("NOT_VISIBLE")?;
    let profile:Vec<u8>=db.query_row("SELECT body FROM engine_profiles WHERE tenant_id=?1 AND domain_id=?2 AND profile_id=?3",
        params![c.tenant,c.domain,target],|row|row.get(0)).optional().map_err(sql)?.ok_or("QUALIFICATION_REQUIRED")?;
    let profile=crate::parse_strict(&profile)?;
    if profile["executionMode"]!="HOSTED_ENGINE" || profile["engineNamespace"]!="agentscope/python"
        || !profile["operationContractRefs"].as_array().is_some_and(|refs|refs.contains(&r(c,"synthetic.purchase.query.1"))) {
        return Err("QUALIFICATION_REQUIRED".into());
    }
    let mut result=json!({"workRef":r(c,&work_id),"predecessorBindingRef":r(c,old),"targetProfileRef":r(c,target),
        "targetProfileDigest":hash_bytes(&canonical(&profile)?),"actionRef":r(c,&action),"executeAttemptRef":r(c,attempt),
        "sourceAccountRef":crate::parse_strict(&action_body)?["sourceAccountRef"],"mappedRequestDigest":mapped,
        "obligationRef":r(c,&obligation),"ownerRef":r(c,&c.principal),"recoveryBudgetRef":r(c,&allocation)});
    if let Some((proof,digest))=&parent {
        let prior=&proof["basis"]["scope"];
        for key in ["workRef","actionRef","executeAttemptRef","sourceAccountRef","mappedRequestDigest","obligationRef","ownerRef","recoveryBudgetRef"] {
            if result[key]!=prior[key] {return Err("ORIGINAL_DISPOSITION_ROOT_SCOPE".into());}
        }
        result["rootBindingRef"]=r(c,root);
        result["predecessorProofDigest"]=json!(digest);
    }
    if live {
        let declaration=live_sdk_exit::declaration(db,c,old,target)?;
        result["successorBindingRef"]=r(c,&format!("{}:0",text(&declaration,"targetRunId")?));
    }
    Ok(result)
}

pub(crate) fn basis(db:&Connection,c:&Context,installation:&str,old:&str,attempt:&str,target:&str)->Result<Value> {
    new_target_ready(db,c,old)?;
    proof_basis(db,c,installation,old,attempt,target)
}
pub(crate) fn live_basis(db:&Connection,c:&Context,installation:&str,old:&str,attempt:&str,target:&str)->Result<Value> {
    new_target_ready(db,c,old)?;
    proof_basis_kind(db,c,installation,old,attempt,target,true)
}

fn proof_basis(db:&Connection,c:&Context,installation:&str,old:&str,attempt:&str,target:&str)->Result<Value> {
    proof_basis_kind(db,c,installation,old,attempt,target,false)
}
fn proof_basis_kind(db:&Connection,c:&Context,installation:&str,old:&str,attempt:&str,target:&str,live:bool)->Result<Value> {
    let scope=if live {fenced_scope_kind(db,c,old,attempt,target,true)?}else{fenced_scope(db,c,old,attempt,target)?};
    Ok(json!({"scope":scope,"installationId":installation,"writerGeneration":c.writer_generation.to_string(),
        "senderFence":c.sender_fence.to_string(),"mode":mode(db,c)?}))
}

fn registration<'a>(entries:&'a [Registration],old:&str,purpose:&str)->Result<&'a Registration> {
    super::operation_registration(entries,old,purpose).map_err(|_|"ORIGINAL_DISPOSITION_PROOF_REQUIRED".into())
}

fn signed(entry:&Registration)->Result<Value> {
    if entry.formal_disposition.is_some() {
        use ed25519_dalek::{Signature, VerifyingKey};
        use crate::federation_messages::unhex;
        let envelope=requalification::pinned(&entry.manifest_path,&entry.manifest_sha256)?;
        if !envelope.as_object().is_some_and(|m|m.len()==2 && m.contains_key("statement") && m.contains_key("signature")) {
            return Err("INVALID_PROOF".into());
        }
        let mut input=b"agentos-v40-combination/2\0".to_vec();
        input.extend(canonical(&envelope["statement"])?);
        VerifyingKey::from_bytes(&unhex::<32>(&entry.issuer_public_key_hex)?).map_err(|_|"INVALID_PROOF_SIGNATURE")?
            .verify_strict(&input,&Signature::from_bytes(&unhex::<64>(text(&envelope,"signature")?)?))
            .map_err(|_|"INVALID_PROOF_SIGNATURE")?;
        return Ok(envelope["statement"].clone());
    }
    requalification::signed_statement(&requalification::ProofRegistration {manifest_path:entry.manifest_path.clone(),
        manifest_sha256:entry.manifest_sha256.clone(),issuer_public_key_hex:entry.issuer_public_key_hex.clone(),
        components:Default::default(),exits:Default::default()})
}

fn formal_check(db:&Connection,c:&Context,entry:&Registration,statement:&Value,subject:&Value)->Result<()> {
    let formal=entry.formal_disposition.as_ref().ok_or("FORMAL_ISSUER_REQUIRED")?;
    let pins=json!({"configDigest":formal.config_digest,"baselineDigest":formal.baseline_digest,
        "v401QualificationDigest":formal.v401_qualification_digest,"executionManifestDigest":formal.execution_manifest_digest,
        "assessmentDigest":formal.assessment_digest,"directionProofDigest":formal.direction_proof_digest,
        "predecessorProfile":formal.predecessor_profile,"predecessorQualification":formal.predecessor_qualification,
        "predecessorHead":formal.predecessor_head,"targetQualification":formal.target_qualification,"targetHead":formal.target_head,
        "egress":entry.egress_ref,"sourceAccount":entry.source_account_ref,"providerProfile":entry.provider_contract_ref});
    if statement["formal"]!=pins || statement["issuerRef"]!=r(c,&formal.issuer)
        || [&formal.evidence_producer,&formal.release_operator].iter().any(|role| role.is_empty() || *role==&formal.issuer)
        || entry.egress_ref.as_deref().is_none_or(str::is_empty) || entry.provider_contract_ref.as_deref().is_none_or(str::is_empty)
        || [&formal.config_digest,&formal.baseline_digest,&formal.v401_qualification_digest,&formal.execution_manifest_digest,
            &formal.assessment_digest,&formal.direction_proof_digest].iter()
            .any(|digest| !crate::runtime_state::adapter_qualification::hex_digest(digest)) {
        return Err("FORMAL_ISSUER_SCOPE_MISMATCH".into());
    }
    let launch_profile: Option<String>=db.query_row("SELECT profile_id FROM engine_binding_profiles
        WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,entry.binding],|row|row.get(0)).optional().map_err(sql)?;
    if launch_profile.as_deref()!=Some(formal.predecessor_profile.as_str()) { return Err("FORMAL_DIRECTION_SCOPE_MISMATCH".into()); }
    let target=id(subject,"targetProfileRef")?;
    for (profile, engine, qualification, revision) in [(formal.predecessor_profile.as_str(),"openjiuwen/python",&formal.predecessor_qualification,formal.predecessor_head),
        (target,"agentscope/python",&formal.target_qualification,formal.target_head)] {
        let current:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM engine_profiles p JOIN engine_qualification_heads h
            ON h.tenant_id=p.tenant_id AND h.domain_id=p.domain_id AND h.deployment_id=p.deployment_id
            JOIN engine_qualification_records q USING(tenant_id,domain_id,qualification_id)
            WHERE p.tenant_id=?1 AND p.domain_id=?2 AND p.profile_id=?3 AND q.profile_id=p.profile_id
            AND h.scope_id=json_extract(CAST(p.body AS TEXT),'$.capabilityVector.identity.scopeRef.objectId')
            AND json_extract(CAST(p.body AS TEXT),'$.engineNamespace')=?4 AND h.qualification_id=?5
            AND h.revision=?6 AND h.withdrawn=0 AND q.valid_until>?7
            AND json_extract(CAST(q.body AS TEXT),'$.status')='QUALIFIED_SCOPE')",
            params![c.tenant,c.domain,profile,engine,qualification,revision,c.now],|row|row.get(0)).map_err(sql)?;
        if !current { return Err("FORMAL_QUALIFICATION_STALE".into()); }
    }
    Ok(())
}

fn verify_statement(db:&Connection,c:&Context,installation:&str,entry:&Registration,purpose:&str)->Result<Value> {
    let statement=signed(entry)?;
    let subject=&statement["basis"]["scope"];
    let actual=proof_basis_kind(db,c,installation,&entry.binding,id(subject,"executeAttemptRef")?,id(subject,"targetProfileRef")?,purpose==LIVE)?;
    let issuer=id(&statement,"issuerRef")?;
    let proof=id(&statement,"proofRef")?;
    if statement["purpose"]!=purpose || statement["basis"]!=actual
        || statement["issuerRef"]!=r(c,issuer) || issuer==c.principal || !c.active_principals.contains(issuer)
        || statement["proofRef"]!=r(c,proof) || statement["kind"]!="COMBINATION_QUALIFIED"
        || statement["enabledFeatures"]!=json!([]) || statement["guarantees"]!=json!(["contextFence","managedCut","originalResult","workContinuation"])
        || entry.source_account_ref.as_deref()!=Some(id(subject,"sourceAccountRef")?) {
        return Err("ORIGINAL_DISPOSITION_PROOF_SCOPE".into());
    }
    if entry.formal_disposition.is_some() {
        if statement["scope"]!="FORMAL_DIRECTIONAL_COMBINATION" || statement["version"]!="v40-original-disposition-proof/2" {
            return Err("ORIGINAL_DISPOSITION_PROOF_SCOPE".into());
        }
        let not_before=text(&statement,"notBefore")?;
        requalification::instant(not_before)?;
        if not_before>c.now.as_str(){return Err("PROOF_NOT_YET_VALID".into());}
        formal_check(db,c,entry,&statement,subject)?;
        let adopted:Option<String>=db.query_row("SELECT digest FROM adapter_formal_receipts
            WHERE tenant_id=?1 AND domain_id=?2 AND proof_ref=?3",params![c.tenant,c.domain,proof],|row|row.get(0)).optional().map_err(sql)?;
        if adopted.is_some_and(|digest|digest!=entry.manifest_sha256){return Err("FORMAL_PROOF_REF_CONFLICT".into());}
    } else if statement["scope"]!="DEV_REGISTERED" || statement["version"]!="v40-original-disposition-proof/1" || statement.get("formal").is_some() {
        return Err("ORIGINAL_DISPOSITION_PROOF_SCOPE".into());
    }
    let not_after=text(&statement,"notAfter")?;
    requalification::instant(not_after)?;
    if not_after<=c.now.as_str(){return Err("PROOF_EXPIRED".into());}
    if let Some((parent,_))=predecessor(db,c,&entry.binding)? {
        if not_after>text(&parent,"notAfter")? {return Err("ORIGINAL_DISPOSITION_HORIZON_EXTENDED".into());}
    }
    if purpose==LIVE {live_sdk_exit::registration(db,c,entry,&statement)?;live_sdk_exit::check(db,c,&statement,false)?;}
    Ok(statement)
}

pub(crate) fn check_prepare(db:&Connection,c:&Context,installation:&str,command:&Value,entries:&[Registration])->Result<Option<Value>> {
    let manifest=&command["payload"]["manifest"];
    let old=id(manifest,"oldBindingRef")?;
    let previous=narrow_head(db,c,old)?;
    if command["extensionId"]!=EXTENSION {
        if previous.is_some() || is_reason(&manifest["reason"]) { return Err("ORIGINAL_DISPOSITION_ONLY".into()); }
        return Ok(None);
    }
    if !is_reason(&manifest["reason"]) {return Err("INVALID_CONTRACT".into());}
    let purpose=if manifest["reason"]==LIVE_REASON {
        if mode(db,c)?!="RECOVERY_ONLY" {return Err("RECOVERY_MODE_REQUIRED".into());}LIVE
    } else {match mode(db,c)?.as_str(){ "SERVING"=>H08,"RECOVERY_ONLY"=>COLD,_=>return Err("DOMAIN_NOT_SERVING".into()) }};
    let chain=is_target(db,c,old)?;
    if chain && purpose!=COLD && purpose!=LIVE {return Err("RECOVERY_MODE_REQUIRED".into());}
    new_target_ready(db,c,old)?;
    let entry=registration(entries,old,purpose)?;
    let proof=verify_statement(db,c,installation,entry,purpose)?;
    let scope=&proof["basis"]["scope"];
    if manifest["workRef"]!=scope["workRef"] || manifest["targetProfileRef"]!=scope["targetProfileRef"]
        || !manifest["dependencyRefs"].as_array().is_some_and(|refs|refs.contains(&proof["proofRef"]))
        || text(manifest,"validUntil")?>text(&proof,"notAfter")?
        || manifest["confirmedArtifactRefs"]!=json!([]) {
        return Err("ORIGINAL_DISPOSITION_PROOF_SCOPE".into());
    }
    if let Some(previous)=previous {
        if crate::parse_strict(&previous)?!=stored_basis(&proof) {return Err("ORIGINAL_DISPOSITION_PROOF_SCOPE".into());}
    }
    if purpose==COLD {
        let prepared:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM continuation_heads h JOIN continuation_records cr
            USING(tenant_id,domain_id,continuation_id) WHERE h.tenant_id=?1 AND h.domain_id=?2
              AND h.old_binding_id=?3 AND cr.state='PREPARED')",params![c.tenant,c.domain,old],|row|row.get(0)).map_err(sql)?;
        if !prepared && !chain {return Err("ORIGINAL_DISPOSITION_PROOF_REQUIRED".into());}
        check_initial_cold_cut(db,c,&proof,manifest)?;
    }
    if purpose==LIVE {live_sdk_exit::check(db,c,&proof,true)?;}
    Ok(Some(proof))
}

fn stored_basis(proof:&Value)->Value {
    if proof["scope"]=="FORMAL_DIRECTIONAL_COMBINATION" {
        json!({"scope":proof["basis"]["scope"],"issuer":proof["issuerRef"],"formal":proof["formal"]})
    } else { proof["basis"]["scope"].clone() }
}

pub(crate) fn record_prepare(db:&Connection,c:&Context,command:&Value,proof:&Value,entries:&[Registration])->Result<()> {
    let m=&command["payload"]["manifest"];
    if proof["scope"]=="FORMAL_DIRECTIONAL_COMBINATION" {
        let entry=registration(entries,id(m,"oldBindingRef")?,text(proof,"purpose")?)?;
        db.execute("INSERT INTO adapter_formal_receipts VALUES(?1,?2,?3,?4) ON CONFLICT DO NOTHING",
            params![c.tenant,c.domain,id(proof,"proofRef")?,entry.manifest_sha256]).map_err(sql)?;
    }
    db.execute("INSERT INTO original_disposition_continuations VALUES(?1,?2,?3,?4,?5)",
        params![c.tenant,c.domain,id(m,"continuationRef")?,id(m,"oldBindingRef")?,canonical(&stored_basis(proof))?]).map_err(sql)?;
    Ok(())
}

pub(crate) fn formal_prepared(db:&Connection,c:&Context,continuation:&str,work:&str)->Result<bool> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM original_disposition_continuations n
        JOIN continuation_records r USING(tenant_id,domain_id,continuation_id)
        JOIN run_bindings b ON b.tenant_id=r.tenant_id AND b.domain_id=r.domain_id AND b.binding_id=r.old_binding_id
        WHERE n.tenant_id=?1 AND n.domain_id=?2 AND n.continuation_id=?3 AND b.work_id=?4 AND r.state='PREPARED'
        AND json_type(CAST(n.initial_basis AS TEXT),'$.formal')='object')",
        params![c.tenant,c.domain,continuation,work],|row|row.get(0)).map_err(sql)
}

fn check_initial_cold_cut(db:&Connection,c:&Context,proof:&Value,manifest:&Value)->Result<()> {
    let old=id(manifest,"oldBindingRef")?;
    let w=id(manifest,"workRef")?;
    if c.writer_generation<2 || c.sender_fence<2 || !crate::purchase_s2::handoff_cut_ready(db,c,w)?
        || crate::runtime_state::run_snapshot(db,c,old)?["slotState"]!="RELEASED" {return Err("EVIDENCE_REQUIRED".into());}
    let witness=&proof["recovery"];
    let b_ledger=requalification::snapshot(db)?;
    // The assessor snapshots the cold ledgers before the refreshed H08.
    // Verify the independent cut while the three external components are quiesced.
    for table in ["actions","attempts","effect_claims","allocations","reservations","obligations","run_observations","runtime_launches","continuation_heads","continuation_records"] {
        if witness["authorityTables"][table]!=b_ledger["tables"][table] {
            return Err("STALE_RECOVERY_BASIS".into());
        }
    }
    for key in ["d","source","supervisor"] {
        let item=&witness[key];
        let kind=match key {"d"=>"D","source"=>"SOURCE",_=>"SUPERVISOR"};
        let actual=requalification::component_snapshot(&requalification::ComponentRegistration{
            kind:kind.into(),database:text(item,"database")?.into()})?;
        if item["snapshot"]!=actual {return Err("COMPONENT_CHANGED".into());}
        if key=="source" && actual["gate"]["fence"]!=c.sender_fence.to_string() {return Err("OLD_SENDER_NOT_FENCED".into());}
    }
    if !witness["oldWriterExited"].as_bool().unwrap_or(false) || !witness["oldSenderExited"].as_bool().unwrap_or(false)
        || crate::work::qty(&witness["supervisor"]["snapshot"]["ledger"]["tables"]["starts"],"rows")?<1 {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let raw=&witness["exit"];
    let exit=requalification::pinned(text(raw,"path")?,text(raw,"sha256")?)?;
    if exit["jobZeroActive"]!=true || exit["cleanupComplete"]!=true || exit["activeProcesses"]!=0
        || exit["pid"].as_u64().is_none_or(|pid|pid==0) {return Err("EVIDENCE_REQUIRED".into());}
    let recorded:Vec<u8>=db.query_row("SELECT body FROM runtime_run_heads WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3 AND observation='EXITED'",
        params![c.tenant,c.domain,old],|row|row.get(0)).map_err(sql)?;
    let recorded=crate::parse_strict(&recorded)?;
    if recorded["processIdentity"]["pid"]!=exit["pid"].as_u64().unwrap().to_string()
        || recorded["processIdentity"]["creationTime"]!=exit["creationTime"] {
        return Err("INVALID_EXIT_RECEIPT".into());
    }
    Ok(())
}

pub(crate) fn check_commit(db:&Connection,c:&Context,installation:&str,command:&Value,entries:&[Registration])->Result<Option<(Value,String)>> {
    let name=id(&command["payload"],"continuationRef")?;
    let row:Option<(String,Vec<u8>,Vec<u8>)>=db.query_row("SELECT o.old_binding_id,o.initial_basis,a.body FROM original_disposition_continuations o
        JOIN continuation_records a USING(tenant_id,domain_id,continuation_id)
        WHERE o.tenant_id=?1 AND o.domain_id=?2 AND o.continuation_id=?3",
        params![c.tenant,c.domain,name],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))).optional().map_err(sql)?;
    match (command["extensionId"]==EXTENSION,row) {
        (false,None)=>Ok(None),
        (true,Some((old,basis,manifest)))=>{
            if mode(db,c)?!="RECOVERY_ONLY" {return Err("RECOVERY_MODE_REQUIRED".into());}
            new_target_ready(db,c,&old)?;
            let manifest=crate::parse_strict(&manifest)?;
            let purpose=if manifest["reason"]==LIVE_REASON {LIVE}else{COLD};
            let entry=registration(entries,&old,purpose)?;
            let proof=verify_statement(db,c,installation,entry,purpose)?;
            if purpose==LIVE && proof["basis"]["scope"]["successorBindingRef"]!=r(c,&format!("{}:0",text(&command["payload"],"targetRunId")?)) {return Err("LIVE_SDK_TARGET_REQUIRED".into());}
            if stored_basis(&proof)!=crate::parse_strict(&basis)? || !manifest["dependencyRefs"].as_array().is_some_and(|refs|refs.contains(&proof["proofRef"])) {
                return Err("ORIGINAL_DISPOSITION_PROOF_SCOPE".into());
            }
            Ok(Some((proof,entry.manifest_sha256.clone())))
        }
        _=>Err("ORIGINAL_DISPOSITION_ONLY".into()),
    }
}

pub(crate) fn record_target(db:&Connection,c:&Context,binding:&str,proof:&Value,digest:&str)->Result<()> {
    db.execute("INSERT INTO original_disposition_recovery_targets VALUES(?1,?2,?3,?4,?5)",
        params![c.tenant,c.domain,binding,canonical(proof)?,digest]).map_err(sql)?;
    Ok(())
}

pub(crate) fn guard_target(db:&Connection,c:&Context,installation:&str,binding:&str,entries:&[Registration])->Result<Option<Value>> {
    let row:Option<(Vec<u8>,String)>=db.query_row("SELECT basis,proof_digest FROM original_disposition_recovery_targets WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",
        params![c.tenant,c.domain,binding],|row|Ok((row.get(0)?,row.get(1)?))).optional().map_err(sql)?;
    let Some((body,digest))=row else {return Ok(None)};
    let prior=crate::parse_strict(&body)?;
    let old=id(&prior["basis"]["scope"],"predecessorBindingRef")?;
    let purpose=if prior["purpose"]==LIVE {LIVE}else{COLD};
    let entry=registration(entries,old,purpose)?;
    if mode(db,c)?!="RECOVERY_ONLY" || entry.manifest_sha256!=digest
        || verify_statement(db,c,installation,entry,purpose)?!=prior {return Err("STALE_RECOVERY_BASIS".into());}
    Ok(Some(prior))
}

#[cfg(test)]
#[path="../tests/as_successor_r16.rs"]
mod as_successor_r16;

#[cfg(test)]
#[path="../tests/as_successor_r17.rs"]
mod as_successor_r17;

#[cfg(test)]
#[path="../tests/as_successor_r18.rs"]
mod as_successor_r18;
