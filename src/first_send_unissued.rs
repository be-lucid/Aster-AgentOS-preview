//! Register the original, never-admitted EXEC identity without transport rights.
//! Its ordinary grant is expired at creation. Actual first consumption still
//! requires the existing owner proof, higher-fence C and qualified SDK target.
use super::*;

pub(super) fn validate_spec(spec:&Value)->Result<()> {
    static SCHEMA:std::sync::OnceLock<jsonschema::Validator>=std::sync::OnceLock::new();
    let schema=SCHEMA.get_or_init(||{
        let mut schema:Value=serde_json::from_str(include_str!("../contracts/commands.schema.json")).expect("installed command schema");
        schema["$ref"]=json!("#/$defs/ActionSpec");schema.as_object_mut().unwrap().remove("oneOf");
        jsonschema::draft202012::options().should_validate_formats(true).build(&schema).expect("installed ActionSpec schema")
    });
    if !schema.is_valid(spec) {return Err("INVALID_CONTRACT:original ActionSpec".into());}Ok(())
}

pub(super) fn reserve_basis(db:&Connection,c:&C,entries:&[Registration],attempt:&str,action:&str,binding:&str,spec:&Value)->Result<Value> {
    transaction(db)?;entry(entries,attempt)?;validate_spec(spec)?;
    if !c.can_read_results || !c.permissions.contains("first-send.authorize") || !c.permissions.contains("attempt.admit")
        || !c.permissions.contains("action.propose") || !c.active_principals.contains(&c.principal) || !crate::authority::allowed(db,c)? {return Err("FIRST_SEND_CURRENT_AUTHORITY_REQUIRED".into());}
    let (generation,mode):(i64,String)=db.query_row("SELECT writer_generation,mode FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",params![c.tenant,c.domain],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
    if generation<2 || generation!=c.writer_generation || mode!="SERVING" {return Err("FIRST_SEND_CURRENT_AUTHORITY_REQUIRED".into());}
    let proof:String=db.query_row("SELECT digest FROM requalification_proofs WHERE tenant_id=?1 AND domain_id=?2 AND writer_generation=?3 AND consumed=1 AND not_after>?4 ORDER BY rowid DESC LIMIT 1",params![c.tenant,c.domain,generation,c.now],|r|r.get(0)).optional().map_err(sql)?.ok_or("FIRST_SEND_CURRENT_PROOF_REQUIRED")?;
    let work=id(spec,"originWorkRef")?;crate::authority::write_work(db,c,work,"action.propose")?;
    let (state,revision,contract)=crate::work::work(db,c,work)?;
    if state!="ACCEPTED" || contract["ownerRef"]!=r(c,&c.principal) || !crate::purchase_s2::profile(db,c,work)? || spec["originWorkRef"]!=r(c,work)
        || spec["operationContractRef"]!=r(c,"synthetic.purchase.submit.1") {return Err("DENIED".into());}
    if db.query_row("SELECT EXISTS(SELECT 1 FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND (work_id=?3 OR action_id=?4)) OR EXISTS(SELECT 1 FROM attempt_identities WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?5)",params![c.tenant,c.domain,work,action,attempt],|r|r.get::<_,bool>(0)).map_err(sql)? {return Err("FIRST_SEND_ORIGINAL_ACTION_EXISTS".into());}
    crate::authority::business_deadline(db,c,work)?;
    if retired_original(db,c,work,binding)?!="PREPARATION_NEVER_STARTED" {return Err("FIRST_SEND_ORIGINAL_PREPARATION_EXIT_REQUIRED".into());}
    require_unreserved_prepare(db,c,work,binding)?;
    let (_,binding_revision,..)=crate::actions::binding(db,c,binding)?;
    let contract_revision:i64=db.query_row("SELECT contract_revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,work],|r|r.get(0)).map_err(sql)?;
    let plan:i64=db.query_row("SELECT coalesce(max(revision),0) FROM plan_state WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,work],|r|r.get(0)).map_err(sql)?;
    let domain:i64=db.query_row("SELECT revision FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",params![c.tenant,c.domain],|r|r.get(0)).map_err(sql)?;
    let v=|name:&str,n:i64|json!({"ref":r(c,name),"revision":n.to_string()});
    let body=json!({"version":"unissued-original-reservation/1","work":work,"binding":binding,"action":action,"attempt":attempt,"spec":spec,"contractDigest":hash(&contract)?,"currentProofDigest":proof,"nonConsuming":true,
        "expectedVersions":{"domain":v(&c.domain,domain),"work":v(work,revision),"contract":v(&object_id("contract",&[work,&contract_revision.to_string()]),contract_revision),"plan":v(&object_id("plan",&[work]),plan),"binding":v(binding,binding_revision)}});
    Ok(json!({"basisDigest":hash(&body)?,"body":body,"expectedVersions":body["expectedVersions"]}))
}

pub(super) fn reserve_execute(db:&Connection,c:&C,command:&Value,entries:&[Registration])->Result<Value> {
    let p=&command["payload"];let attempt=id(p,"attemptRef")?;let action=id(p,"actionRef")?;let binding=id(p,"bindingRef")?;
    if p["attemptRef"]!=r(c,attempt) || p["actionRef"]!=r(c,action) || p["bindingRef"]!=r(c,binding) {return Err("DENIED".into());}
    let basis=reserve_basis(db,c,entries,attempt,action,binding,&p["spec"])?;
    if command["targetRef"]!=r(c,text(&basis["body"],"work")?) || command["expectedVersions"]!=basis["expectedVersions"] || p["basisDigest"]!=basis["basisDigest"] {return Err("FIRST_SEND_READ_SET_CHANGED".into());}
    let reserve=json!({"payloadType":"ReserveAction","payload":{"actionId":action,"bindingRef":r(c,binding),"spec":p["spec"]},"expectedVersions":basis["expectedVersions"]});
    let mut result=crate::actions::reserve_unissued(db,&reserve,c)?;
    result["nonConsuming"]=json!(true);result["ordinarySendAllowed"]=json!(false);result["attemptCreated"]=json!(false);Ok(result)
}

pub(super) fn install(db:&Connection)->Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS first_send_unissued_admissions(
      tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,attempt_id TEXT NOT NULL,action_id TEXT NOT NULL,body BLOB NOT NULL,
      PRIMARY KEY(tenant_id,domain_id,attempt_id),FOREIGN KEY(tenant_id,domain_id,attempt_id) REFERENCES attempts,
      FOREIGN KEY(tenant_id,domain_id,action_id) REFERENCES actions);
      CREATE TRIGGER IF NOT EXISTS fs_unissued_no_update BEFORE UPDATE ON first_send_unissued_admissions BEGIN SELECT RAISE(ABORT,'immutable unissued admission'); END;
      CREATE TRIGGER IF NOT EXISTS fs_unissued_no_delete BEFORE DELETE ON first_send_unissued_admissions BEGIN SELECT RAISE(ABORT,'immutable unissued admission'); END;") .map_err(sql)
}

pub(super) fn retired_original(db:&Connection,c:&C,work:&str,binding:&str)->Result<&'static str> {
    let (bw,_,admission,desired,..)=crate::actions::binding(db,c,binding)?;
    let head=crate::runtime_state::run_snapshot(db,c,binding)?;
    if bw!=work || admission!="RETIRED" || desired!="STOP" || head["slotState"]!="RELEASED" {return Err("FIRST_SEND_ORIGINAL_SDK_EXIT_REQUIRED".into());}
    if head["observation"]=="EXITED" && head["result"]=="FAILED" {return Ok("SDK_FAILED");}
    if head["observation"]!="NOT_STARTED" || head["result"]!="NONE" {return Err("FIRST_SEND_ORIGINAL_SDK_EXIT_REQUIRED".into());}
    let raw:Vec<u8>=db.query_row("SELECT body FROM runtime_run_heads WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3 AND source_revision>0",params![c.tenant,c.domain,binding],|r|r.get(0)).map_err(sql)?;
    prepared_exit(db,c,binding,&crate::parse_strict(&raw)?)?;
    Ok("PREPARATION_NEVER_STARTED")
}

pub(super) fn prepared_exit(db:&Connection,c:&C,binding:&str,w:&Value)->Result<()> {
    let (_,_,_,_,prepare,..)=crate::actions::binding(db,c,binding)?;
    let receipt=&w["originalPrepareExit"];let backend=&w["originalPrepareBackend"];
    let nonce=backend["instanceNonce"].as_str().unwrap_or("");
    if w["payload"]["bindingRef"]!=r(c,binding) || w["payload"]["observation"]!="NOT_STARTED" || w["payload"]["exitEvidenceRef"].is_null()
        || w["prepareDispatchId"]!=prepare || ["jobZeroActive","cleanupComplete","inflightStartCleared","neverStarted"].iter().any(|k|w[*k]!=true)
        || receipt["state"]!="STOPPED_BEFORE_START" || receipt["pid"]!=0 || receipt["creationTime"]!="0" || receipt["activeProcesses"]!=0
        || receipt["jobZeroActive"]!=true || receipt["cleanupComplete"]!=true || receipt["probe"]["authorityError"]!=5
        || receipt["probe"]["isAppContainer"]!=1 || receipt["probe"]["credentialInherited"]!=false
        || backend["dispatch"]!=prepare || backend["pid"].as_u64().unwrap_or(0)==0 || backend["waitCompleted"]!=true || backend["receipt"]!=*receipt
        || nonce.len()!=64 || !nonce.bytes().all(|b|b.is_ascii_hexdigit())
        || db.query_row("SELECT EXISTS(SELECT 1 FROM runtime_launches WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3)",params![c.tenant,c.domain,binding],|r|r.get::<_,bool>(0)).map_err(sql)? {
        return Err("FIRST_SEND_ORIGINAL_PREPARATION_EXIT_REQUIRED".into());
    }
    Ok(())
}

pub(super) fn basis(db:&Connection,c:&C,entries:&[Registration],attempt:&str,action:&str)->Result<Value> {
    transaction(db)?;entry(entries,attempt)?;
    if !c.can_read_results || !c.permissions.contains("first-send.authorize") || !c.permissions.contains("attempt.admit")
        || !c.active_principals.contains(&c.principal) || !crate::authority::allowed(db,c)? {return Err("FIRST_SEND_CURRENT_AUTHORITY_REQUIRED".into());}
    let (generation,mode):(i64,String)=db.query_row("SELECT writer_generation,mode FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",params![c.tenant,c.domain],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
    if generation<2 || generation!=c.writer_generation || mode!="SERVING" {return Err("FIRST_SEND_CURRENT_AUTHORITY_REQUIRED".into());}
    let proof:String=db.query_row("SELECT digest FROM requalification_proofs WHERE tenant_id=?1 AND domain_id=?2 AND writer_generation=?3 AND consumed=1 AND not_after>?4 ORDER BY rowid DESC LIMIT 1",params![c.tenant,c.domain,generation,c.now],|r|r.get(0)).optional().map_err(sql)?.ok_or("FIRST_SEND_CURRENT_PROOF_REQUIRED")?;
    let (work,binding,revision,knowledge,spec)=crate::recovery::action(db,c,action)?;
    crate::authority::write_work(db,c,&work,"attempt.admit")?;
    if knowledge!="NO_ATTEMPT" || db.query_row("SELECT EXISTS(SELECT 1 FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3)",params![c.tenant,c.domain,action],|r|r.get::<_,bool>(0)).map_err(sql)?
        || db.query_row("SELECT EXISTS(SELECT 1 FROM attempt_identities WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3)",params![c.tenant,c.domain,attempt],|r|r.get::<_,bool>(0)).map_err(sql)? {return Err("FIRST_SEND_ORIGINAL_ALREADY_ADMITTED".into());}
    let (state,work_revision,contract)=crate::work::work(db,c,&work)?;
    if state!="ACCEPTED" || contract["ownerRef"]!=r(c,&c.principal) || spec["operationContractRef"]!=r(c,"synthetic.purchase.submit.1") {return Err("DENIED".into());}
    let (_,bv,..)=crate::actions::binding(db,c,&binding)?;
    let original_disposition=retired_original(db,c,&work,&binding)?;
    let (guard,until)=crate::purchase_s2::first_send_business_basis(db,c,&work,&spec)?;
    crate::federation_shared::recheck(db,c,action)?;crate::federation::admission(db,c,&work)?;
    let quarantined:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM scope_quarantines WHERE tenant_id=?1 AND domain_id=?2 AND effect_scope=?3)",params![c.tenant,c.domain,text(&spec["businessConflictRef"],"effectScope")?],|r|r.get(0)).map_err(sql)?;
    if quarantined {return Err("FIRST_SEND_SCOPE_QUARANTINED".into());}
    for exposure in spec["maxExposure"].as_array().ok_or("FIRST_SEND_ORIGINAL_SCOPE")? {
        let reservation=object_id("reservation",&[action,text(exposure,"dimension")?,text(exposure,"unit")?]);
        let (maximum,confirmed,finality,outstanding):(i64,i64,bool,i64)=db.query_row("SELECT r.maximum,r.confirmed,r.finality,a.outstanding FROM reservations r JOIN allocations a USING(tenant_id,domain_id,allocation_id) WHERE r.tenant_id=?1 AND r.domain_id=?2 AND r.reservation_id=?3 AND a.work_id=?4",params![c.tenant,c.domain,reservation,work],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).map_err(sql)?;
        if maximum!=qty(exposure,"amount")? || confirmed!=0 || finality || outstanding<maximum {return Err("FIRST_SEND_ORIGINAL_RESERVATION_REQUIRED".into());}
    }
    let business=crate::source::business_key(&spec["parameters"])?;
    let mapping=json!({"parameters":spec["parameters"],"businessKey":business,"providerIdempotencyKey":crate::source::idempotency_key(&spec["parameters"])? ,"sourceFence":c.sender_fence.to_string(),"quoteRef":"Q-01","executionGuard":guard});
    let contract_revision:i64=db.query_row("SELECT contract_revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,work],|r|r.get(0)).map_err(sql)?;
    let domain_revision:i64=db.query_row("SELECT revision FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",params![c.tenant,c.domain],|r|r.get(0)).map_err(sql)?;
    let v=|name:&str,n:i64|json!({"ref":r(c,name),"revision":n.to_string()});
    let context=json!({"contextEpoch":crate::context_s3::epoch(db,c,&work)?.to_string(),"executionEpoch":mapping["executionGuard"]["epoch"],"dependencyDigest":mapping["executionGuard"]["dependencyDigest"]});
    let body=json!({"version":"unissued-original-admission/1","work":work,"action":action,"attempt":attempt,"binding":binding,"mapping":mapping,"context":context,"currentProofDigest":proof,"businessNotAfter":until,"nonConsuming":true,"originalDisposition":original_disposition,
      "expectedVersions":{"domain":v(&c.domain,domain_revision),"work":v(&work,work_revision),"contract":v(&object_id("contract",&[&work,&contract_revision.to_string()]),contract_revision),"action":v(action,revision),"binding":v(&binding,bv)}});
    Ok(json!({"basisDigest":hash(&body)?,"body":body,"expectedVersions":body["expectedVersions"]}))
}

pub(super) fn execute(db:&Connection,c:&C,command:&Value,entries:&[Registration])->Result<Value> {
    let p=&command["payload"];let attempt=id(p,"attemptRef")?;let action=id(p,"actionRef")?;
    let b=basis(db,c,entries,attempt,action)?;let mut body=b["body"].clone();
    if command["targetRef"]!=r(c,text(&body,"work")?) || command["expectedVersions"]!=b["expectedVersions"] || p["basisDigest"]!=b["basisDigest"] {return Err("FIRST_SEND_READ_SET_CHANGED".into());}
    let mapping=body["mapping"].clone();let grant=crate::egress::SendGrant{tenant:c.tenant.clone(),domain:c.domain.clone(),attempt_id:attempt.into(),subject_id:action.into(),purpose:"EXECUTE".into(),sender_fence:c.sender_fence,mapped_request_digest:hash(&mapping)?,not_after:c.now.clone()};
    db.execute("INSERT INTO attempt_identities VALUES(?1,?2,?3,'ACTION')",params![c.tenant,c.domain,attempt]).map_err(sql)?;
    db.execute("INSERT INTO attempts VALUES(?1,?2,?3,?4,'EXECUTE',?5,0,?6,?7,?8)",params![c.tenant,c.domain,attempt,action,text(&body,"binding")?,grant.mapped_request_digest,canonical(&mapping)?,canonical(&serde_json::to_value(&grant).map_err(|e|e.to_string())?)?]).map_err(sql)?;
    db.execute("UPDATE actions SET effect_knowledge='POSSIBLE',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3",params![c.tenant,c.domain,action]).map_err(sql)?;
    body["originalGrantDigest"]=json!(hash(&serde_json::to_value(&grant).map_err(|e|e.to_string())?)?);
    db.execute("INSERT INTO first_send_unissued_admissions VALUES(?1,?2,?3,?4,?5)",params![c.tenant,c.domain,attempt,action,canonical(&body)?]).map_err(sql)?;
    Ok(json!({"attemptRef":r(c,attempt),"mapping":mapping,"nonConsuming":true,"ordinarySendAllowed":false,"businessNotAfter":body["businessNotAfter"]}))
}

pub(super) fn original_context(db:&Connection,c:&C,o:&Original)->Result<(String,String,String)> {
    let raw:Vec<u8>=db.query_row("SELECT body FROM first_send_unissued_admissions WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3 AND action_id=?4",params![c.tenant,c.domain,text(&o.grant,"attempt_id")?,o.action],|r|r.get(0)).optional().map_err(sql)?.ok_or("FIRST_SEND_ORIGINAL_ADMISSION_REQUIRED")?;
    let value=crate::parse_strict(&raw)?;
    if value["version"]!="unissued-original-admission/1" || value["work"]!=o.work || value["binding"]!=o.binding || value["mapping"]!=o.mapping || value["originalGrantDigest"]!=hash(&o.grant)? || value["nonConsuming"]!=true {return Err("FIRST_SEND_ORIGINAL_ADMISSION_REQUIRED".into());}
    let context=&value["context"];Ok((text(context,"contextEpoch")?.into(),text(context,"executionEpoch")?.into(),text(context,"dependencyDigest")?.into()))
}
