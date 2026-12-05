//! Independent r17 finite-fourth-AS native policy reader tests. Included only in a fresh test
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

const AS1:&str="p-as-disposition-2:0";

fn third_fixture()->(Connection,Context,Value) {
    let (db,mut c,_)=fixture();
    let second=basis(&db,&c,"original-install",AS0,"p-execute",TARGET).unwrap();
    let second=json!({"basis":second,"notAfter":UNTIL});
    db.execute("INSERT INTO run_bindings VALUES('t','d',?1,'p',6,'RETIRED','STOP',?2,NULL,?3)",params![AS1,format!("prepare:{AS1}"),canonical(&json!({})).unwrap()]).unwrap();
    let exit=json!({"processIdentity":{"pid":"206","creationTime":"123456790"},"jobZeroActive":true,"cleanupComplete":true,"inflightStartCleared":true});
    db.execute("INSERT INTO runtime_run_heads VALUES('t','d',?1,'EXITED','FAILED','RELEASED',?2)",params![AS1,canonical(&exit).unwrap()]).unwrap();
    db.execute("INSERT INTO continuation_records VALUES('t','d','as-second',?1,'COMMITTED',1,'{}')",[AS0]).unwrap();
    db.execute("INSERT INTO continuation_targets VALUES('t','d',?1,?2,'as-second')",params![AS0,AS1]).unwrap();
    record_target(&db,&c,AS1,&second,&"b".repeat(64)).unwrap();
    c.writer_generation=6;c.sender_fence=6;
    db.execute("UPDATE domain_state SET writer_generation=6,sender_fence=6",[]).unwrap();
    db.execute("INSERT INTO requalification_proofs VALUES('t','d','current-c6',6,?1,1,?2)",params![UNTIL,canonical(&json!({"newWriterGeneration":"6","newSenderFence":"6"})).unwrap()]).unwrap();
    (db,c,second)
}

const AS2:&str="p-as-disposition-3:0";

fn fourth_fixture()->(Connection,Context,Value) {
    let (db,mut c,_)=third_fixture();
    let third=json!({"basis":basis(&db,&c,"original-install",AS1,"p-execute",TARGET).unwrap(),"notAfter":UNTIL});
    db.execute("INSERT INTO run_bindings VALUES('t','d',?1,'p',6,'RETIRED','STOP',?2,NULL,?3)",params![AS2,format!("prepare:{AS2}"),canonical(&json!({})).unwrap()]).unwrap();
    let exit=json!({"processIdentity":{"pid":"207","creationTime":"123456791"},"jobZeroActive":true,"cleanupComplete":true,"inflightStartCleared":true});
    db.execute("INSERT INTO runtime_run_heads VALUES('t','d',?1,'EXITED','FAILED','RELEASED',?2)",params![AS2,canonical(&exit).unwrap()]).unwrap();
    db.execute("INSERT INTO continuation_records VALUES('t','d','as-third',?1,'COMMITTED',1,'{}')",[AS1]).unwrap();
    db.execute("INSERT INTO continuation_targets VALUES('t','d',?1,?2,'as-third')",params![AS1,AS2]).unwrap();
    record_target(&db,&c,AS2,&third,&"c".repeat(64)).unwrap();
    c.writer_generation=7;c.sender_fence=7;
    db.execute("UPDATE domain_state SET writer_generation=7,sender_fence=7",[]).unwrap();
    db.execute("INSERT INTO requalification_proofs VALUES('t','d','current-c7',7,?1,1,?2)",params![UNTIL,canonical(&json!({"newWriterGeneration":"7","newSenderFence":"7"})).unwrap()]).unwrap();
    (db,c,third)
}

#[test]
fn fourth_as_scope_keeps_root_execute_exact_parent_and_original_resource_bounds() {
    let (db,c,parent)=fourth_fixture();let scope=basis(&db,&c,"original-install",AS2,"p-execute",TARGET).unwrap();
    assert_eq!(scope["writerGeneration"],"7");assert_eq!(scope["senderFence"],"7");
    assert_eq!(scope["scope"]["rootBindingRef"],r(&c,ROOT));assert_eq!(scope["scope"]["predecessorBindingRef"],r(&c,AS2));
    assert_eq!(scope["scope"]["predecessorProofDigest"],"c".repeat(64));assert_eq!(parent["notAfter"],UNTIL);
    assert_eq!(db.query_row("SELECT binding_id FROM attempts WHERE purpose='EXECUTE'",[],|r|r.get::<_,String>(0)).unwrap(),ROOT);
    assert_eq!(db.query_row("SELECT count(*) FROM attempts",[],|r|r.get::<_,i64>(0)).unwrap(),1);
    assert_eq!(db.query_row("SELECT approved FROM allocations WHERE dimension='QUERY'",[],|r|r.get::<_,i64>(0)).unwrap(),4);
    assert_eq!(db.query_row("SELECT maximum FROM reservations",[],|r|r.get::<_,i64>(0)).unwrap(),24);
    // A synthetic current C7 is not a fourth automatic restart permission.
    // RestartBudget/real entry authorization remain independent outer gates.
}

#[test]
fn admitted_query_blocks_fourth_as_even_before_consumption_and_preserves_original_attempts() {
    let (db,c,_)=fourth_fixture();
    db.execute("INSERT INTO attempts SELECT tenant_id,domain_id,'p-original-query',action_id,'original-query-binding','QUERY',mapped_digest,mapped_body,send_grant FROM attempts",[]).unwrap();
    assert_eq!(basis(&db,&c,"original-install",AS2,"p-execute",TARGET).unwrap_err(),"ORIGINAL_QUERY_ALREADY_ADMITTED");
    assert_eq!(db.query_row("SELECT count(*) FROM attempts WHERE purpose='QUERY'",[],|r|r.get::<_,i64>(0)).unwrap(),1);
    assert_eq!(db.query_row("SELECT binding_id FROM attempts WHERE purpose='EXECUTE'",[],|r|r.get::<_,String>(0)).unwrap(),ROOT);
}

#[test]
fn fourth_as_rejects_revive_unreleased_stale_c_same_generation_and_expired_parent() {
    for changed in ["revive","held","stale-c","same-generation","expired-parent","foreign-root"] {
        let (db,mut c,mut parent)=fourth_fixture();
        assert!(basis(&db,&c,"original-install",AS2,"p-execute",TARGET).is_ok());
        match changed {
            "revive"=>{db.execute("UPDATE run_bindings SET admission='ACTIVE',desired_mode='RUN' WHERE binding_id=?1",[AS2]).unwrap();},
            "held"=>{db.execute("UPDATE runtime_run_heads SET slot_state='HELD' WHERE binding_id=?1",[AS2]).unwrap();},
            "stale-c"=>{db.execute("DELETE FROM requalification_proofs WHERE writer_generation=7",[]).unwrap();},
            "same-generation"=>{c.writer_generation=6;c.sender_fence=6;},
            "expired-parent"=>{parent["notAfter"]=json!("2026-11-21T00:00:19.000Z");},
            "foreign-root"=>{parent["basis"]["scope"]["rootBindingRef"]=r(&c,"foreign-root:0");},_=>unreachable!()
        }
        db.execute("UPDATE original_disposition_recovery_targets SET basis=?1 WHERE binding_id=?2",params![canonical(&parent).unwrap(),AS2]).unwrap();
        assert!(basis(&db,&c,"original-install",AS2,"p-execute",TARGET).is_err(),"{changed}");
    }
}

