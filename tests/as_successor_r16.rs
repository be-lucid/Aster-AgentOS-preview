//! Independent r16 native policy reader tests. Included only in a fresh test
//! build copy of original_disposition.rs; product source is not edited.
//! SQLite rows / current C / pid labels below are synthetic. No actual OS exit,
//! signed proof issuance, public H08/H09 acceptance, or SDK qualification claim.
use super::*;

const ROOT: &str = "p-run:0";
const AS0: &str = "p-as-disposition:0";
const TARGET: &str = "p-agentscope-original";
const NOW: &str = "2026-11-21T00:00:20.000Z";
const UNTIL: &str = "2026-11-21T00:01:30.000Z";

fn context() -> Context {
    Context {
        tenant:"t".into(),domain:"d".into(),principal:"purchase-owner".into(),
        logical_client:"purchase-owner".into(),writer_generation:5,sender_fence:5,
        now:NOW.into(),send_not_after:UNTIL.into(),can_read_results:true,
        permissions:["run.continue.prepare".into()].into(),
        active_principals:["purchase-owner".into(),"independent-assessor".into()].into(),
        work_authorizations:vec![],original_effect_authorizations:Vec::new(),original_effect_envelopes:Default::default(),original_financial_authorizations:Vec::new(),original_bill_envelopes:Default::default(),original_correction_envelopes:Default::default(),verified_evidence:Default::default(),
        accepted_transfers:Default::default(),approved_payloads:Default::default(),
        environment_receipts:Default::default(),mapped_requests:Default::default(),
        source_observations:Default::default(),meter_observations:Default::default(),
        authority_decisions:Default::default(),artifact_witnesses:Default::default(),
        run_observations:Default::default(),recovery_proofs:Default::default(),
    }
}

fn fixture() -> (Connection,Context,Value) {
    let db=Connection::open_in_memory().unwrap();
    db.execute_batch(r#"
CREATE TABLE clock_observed(tenant_id,domain_id,watermark_utc);
CREATE TABLE domain_state(tenant_id,domain_id,mode,writer_generation,sender_fence,revision);
CREATE TABLE work_items(tenant_id,domain_id,work_id,commitment,revision,contract_revision,owner);
CREATE TABLE work_contracts(tenant_id,domain_id,work_id,revision,body);
CREATE TABLE run_bindings(tenant_id,domain_id,binding_id,work_id,revision,admission,desired_mode,prepare_dispatch,environment_ref,body,PRIMARY KEY(tenant_id,domain_id,binding_id));
CREATE TABLE actions(tenant_id,domain_id,action_id,work_id,binding_id,effect_knowledge,body);
CREATE TABLE attempts(tenant_id,domain_id,attempt_id,action_id,binding_id,purpose,mapped_digest,mapped_body,send_grant);
CREATE TABLE obligations(tenant_id,domain_id,work_id,obligation_id,owner,status,revision,body);
CREATE TABLE allocations(tenant_id,domain_id,work_id,allocation_id,dimension,unit,approved,charged,outstanding,revision);
CREATE TABLE reservations(tenant_id,domain_id,reservation_id,allocation_id,maximum,confirmed,finality);
CREATE TABLE engine_profiles(tenant_id,domain_id,profile_id,body);
CREATE TABLE runtime_run_heads(tenant_id,domain_id,binding_id,observation,result,slot_state,body);
CREATE TABLE runtime_launches(tenant_id,domain_id,binding_id,state,process_identity,body);
CREATE TABLE requalification_proofs(tenant_id,domain_id,proof_id,writer_generation,not_after,consumed,statement);
CREATE TABLE facts(tenant_id,domain_id,commit_seq,body);
CREATE TABLE continuation_targets(tenant_id,domain_id,old_binding_id,new_binding_id,link_id,PRIMARY KEY(tenant_id,domain_id,old_binding_id));
CREATE TABLE continuation_records(tenant_id,domain_id,continuation_id,old_binding_id,state,revision,body,PRIMARY KEY(tenant_id,domain_id,continuation_id));
CREATE TABLE continuation_heads(tenant_id,domain_id,old_binding_id,continuation_id);
INSERT INTO domain_state VALUES('t','d','RECOVERY_ONLY',5,5,10);
INSERT INTO work_items VALUES('t','d','p','ACCEPTED',2,0,'purchase-owner');
INSERT INTO obligations VALUES('t','d','p','owner:p','purchase-owner','OPEN',0,'{}');
INSERT INTO allocations VALUES('t','d','p','p:QUERY:TEST_QUERY_UNITS','QUERY','TEST_QUERY_UNITS',4,0,0,0);
INSERT INTO allocations VALUES('t','d','p','p:PURCHASE:TEST_CNY_FEN','PURCHASE','TEST_CNY_FEN',24,0,24,0);
INSERT INTO reservations VALUES('t','d','p-action:PURCHASE:TEST_CNY_FEN','p:PURCHASE:TEST_CNY_FEN',24,0,0);
INSERT INTO continuation_targets VALUES('t','d','p-run:0','p-as-disposition:0','as-first');
INSERT INTO continuation_records VALUES('t','d','as-first','p-run:0','COMMITTED',1,'{}');
INSERT INTO continuation_heads VALUES('t','d','p-run:0','as-first');
"#).unwrap();
    install(&db).unwrap();
    let c=context();
    let contract=json!({"ownerRef":r(&c,"purchase-owner"),"purpose":"synthetic-purchase-s2","deadline":"2026-11-21T00:02:00.000Z"});
    db.execute("INSERT INTO work_contracts VALUES('t','d','p',0,?1)",params![canonical(&contract).unwrap()]).unwrap();
    for binding in [ROOT,AS0] {
        db.execute("INSERT INTO run_bindings VALUES('t','d',?1,'p',6,'RETIRED','STOP',?2,NULL,?3)",params![binding,format!("prepare:{binding}"),canonical(&json!({})).unwrap()]).unwrap();
    }
    let mapping=json!({"businessKey":"original-business","parameters":{"totalMinor":"21"},"sourceFence":"2","quoteRef":"Q-01"});
    db.execute("INSERT INTO actions VALUES('t','d','p-action','p','p-run:0','POSSIBLE',?1)",params![canonical(&json!({"sourceAccountRef":r(&c,"synthetic-account")})).unwrap()]).unwrap();
    db.execute("INSERT INTO attempts VALUES('t','d','p-execute','p-action','p-run:0','EXECUTE',?1,?2,?3)",params![hash_bytes(&canonical(&mapping).unwrap()),canonical(&mapping).unwrap(),canonical(&json!({"sender_fence":2})).unwrap()]).unwrap();
    db.execute("INSERT INTO engine_profiles VALUES('t','d',?1,?2)",params![TARGET,canonical(&json!({"executionMode":"HOSTED_ENGINE","engineNamespace":"agentscope/python","operationContractRefs":[r(&c,"synthetic.purchase.query.1")]})).unwrap()]).unwrap();
    let exit=json!({"processIdentity":{"pid":"205","creationTime":"123456789"},"jobZeroActive":true,"cleanupComplete":true,"inflightStartCleared":true});
    db.execute("INSERT INTO runtime_run_heads VALUES('t','d',?1,'EXITED','FAILED','RELEASED',?2)",params![AS0,canonical(&exit).unwrap()]).unwrap();
    db.execute("INSERT INTO requalification_proofs VALUES('t','d','current-c5',5,?1,1,?2)",params![UNTIL,canonical(&json!({"newWriterGeneration":"5","newSenderFence":"5"})).unwrap()]).unwrap();
    db.execute("INSERT INTO facts VALUES('t','d',1,?1)",params![canonical(&json!({"admittedAt":"2026-11-21T00:00:00.000Z","command":{"payloadType":"AdmitAttempt","payload":{"actionRef":r(&c,"p-action"),"purpose":"EXECUTE"}},"result":{"status":"COMMITTED"}})).unwrap()]).unwrap();
    let initial=basis(&db,&c,"original-install",ROOT,"p-execute",TARGET).unwrap();
    let parent=json!({"basis":{"scope":initial["scope"],"installationId":"original-install","writerGeneration":"4","senderFence":"4","mode":"RECOVERY_ONLY"},"notAfter":UNTIL});
    record_target(&db,&c,AS0,&parent,&"a".repeat(64)).unwrap();
    (db,c,parent)
}

#[test]
fn first_hop_control_keeps_original_execute_on_original_binding() {
    let (db,c,_)=fixture();let result=basis(&db,&c,"original-install",ROOT,"p-execute",TARGET).unwrap();
    assert_eq!(result["scope"]["predecessorBindingRef"],r(&c,ROOT));
    assert!(result["scope"].get("rootBindingRef").is_none());
}

#[test]
fn failed_as_predecessor_can_form_current_second_hop_scope_without_rebinding_execute() {
    let (db,c,_)=fixture();
    let result=basis(&db,&c,"original-install",AS0,"p-execute",TARGET)
        .expect("r16 requires root EXEC mapping and retired first-AS predecessor to be separate identities");
    assert_eq!(result["scope"]["predecessorBindingRef"],r(&c,AS0));
    assert_eq!(result["scope"]["rootBindingRef"],r(&c,ROOT));
    assert_eq!(result["scope"]["predecessorProofDigest"],"a".repeat(64));
    assert_eq!(result["scope"]["executeAttemptRef"],r(&c,"p-execute"));
    assert_eq!(result["writerGeneration"],"5");assert_eq!(result["senderFence"],"5");
    let retained:String=db.query_row("SELECT binding_id FROM attempts WHERE purpose='EXECUTE'",[],|r|r.get(0)).unwrap();
    assert_eq!(retained,ROOT,"original EXEC must never move to an AS Binding");
    let query_count:i64=db.query_row("SELECT count(*) FROM attempts WHERE purpose='QUERY'",[],|r|r.get(0)).unwrap();
    assert_eq!(query_count,0,"scope read grants no QUERY");
}

#[test]
fn original_query_blocks_new_scope_but_does_not_invalidate_already_granted_target_proof() {
    let (db,c,_)=fixture();let before=basis(&db,&c,"original-install",AS0,"p-execute",TARGET).unwrap();
    db.execute("INSERT INTO attempts SELECT tenant_id,domain_id,'p-original-query',action_id,'query-binding','QUERY',mapped_digest,mapped_body,send_grant FROM attempts",[]).unwrap();
    assert!(basis(&db,&c,"original-install",AS0,"p-execute",TARGET).is_err(),"admitted QUERY may not obtain a new target proof");
    assert_eq!(proof_basis(&db,&c,"original-install",AS0,"p-execute",TARGET).unwrap(),before,
        "an existing AS2 proof must remain verifiable after its original Host QUERY");
}

#[test]
fn successor_requires_strictly_new_generation_and_nonregressing_sender_fence() {
    let mut improperly_accepted=Vec::new();
    for change in ["same-parent-generation","parent-sender-fence-ahead"] {
        let (db,c,mut parent)=fixture();
        assert!(basis(&db,&c,"original-install",AS0,"p-execute",TARGET).is_ok(),"positive control must be a valid C5-after-C4 hop");
        match change {
            "same-parent-generation"=>parent["basis"]["writerGeneration"]=json!("5"),
            "parent-sender-fence-ahead"=>parent["basis"]["senderFence"]=json!("6"),
            _=>unreachable!()
        }
        db.execute("UPDATE original_disposition_recovery_targets SET basis=?1",params![canonical(&parent).unwrap()]).unwrap();
        if basis(&db,&c,"original-install",AS0,"p-execute",TARGET).is_ok(){improperly_accepted.push(change);}
    }
    assert!(improperly_accepted.is_empty(),"new current consumed C cannot authorize these unchanged-identity parent histories: {improperly_accepted:?}");
}

#[test]
fn second_hop_reader_rejects_revive_stale_c_wrong_root_query_attempt_and_expiry() {
    for change in ["revive","held","finished","wrong-root","wrong-action","wrong-attempt","no-current-c","stale-c","fence-c","expired-parent","query-already-admitted","no-parent-link"] {
        let (db,c,mut parent)=fixture();
        match change {
            "revive"=>{db.execute("UPDATE run_bindings SET admission='ACTIVE',desired_mode='RUN' WHERE binding_id=?1",[AS0]).unwrap();},
            "held"=>{db.execute("UPDATE runtime_run_heads SET slot_state='HELD'",[]).unwrap();},
            "finished"=>{db.execute("UPDATE runtime_run_heads SET result='FINISHED'",[]).unwrap();},
            "wrong-root"=>{parent["basis"]["scope"]["rootBindingRef"]=r(&c,"foreign-root:0");},
            "wrong-action"=>{parent["basis"]["scope"]["actionRef"]=r(&c,"foreign-action");},
            "wrong-attempt"=>{parent["basis"]["scope"]["executeAttemptRef"]=r(&c,"foreign-execute");},
            "no-current-c"=>{db.execute("DELETE FROM requalification_proofs",[]).unwrap();},
            "stale-c"=>{db.execute("UPDATE requalification_proofs SET writer_generation=4",[]).unwrap();},
            "fence-c"=>{db.execute("UPDATE requalification_proofs SET statement=?1",params![canonical(&json!({"newSenderFence":"4"})).unwrap()]).unwrap();},
            "expired-parent"=>{parent["notAfter"]=json!("2026-11-21T00:00:19.000Z");},
            "query-already-admitted"=>{db.execute("INSERT INTO attempts SELECT tenant_id,domain_id,'p-original-query',action_id,'query-binding','QUERY',mapped_digest,mapped_body,send_grant FROM attempts",[]).unwrap();},
            "no-parent-link"=>{db.execute("DELETE FROM continuation_targets",[]).unwrap();},_=>unreachable!()
        }
        db.execute("UPDATE original_disposition_recovery_targets SET basis=?1",params![canonical(&parent).unwrap()]).unwrap();
        assert!(basis(&db,&c,"original-install",AS0,"p-execute",TARGET).is_err(),"{change} must not issue second-AS scope");
    }
}
