//! Real Store/schema denial tests. SQL fixtures do not claim an SDK start,
//! qualification, owner-handle witness, or successful first-send route.
use super::*;
use crate::{Store, egress::SendGrant};
use rusqlite::params;
use tempfile::TempDir;

const NOW: &str = "2026-11-19T01:00:00.000Z";
const END: &str = "2026-11-19T02:00:00.000Z";

fn unreserved_spec(c:&C)->Value {
    let mut spec:Value=serde_json::from_str(include_str!("../fixtures/services-unreserved-spec.json")).unwrap();
    spec["originWorkRef"]=r(c,"w");spec
}

#[test]
fn reserve_unissued_has_closed_payload_and_original_action_spec() {
    let c=context();let mut p=command(&c,"RegisterOwner");
    p["payload"]=json!({"operation":"ReserveUnissued","attemptRef":r(&c,"attempt"),"actionRef":r(&c,"planned"),"bindingRef":r(&c,"old"),"spec":unreserved_spec(&c),"basisDigest":"a".repeat(64)});
    assert!(validate(&p).is_ok());
    for variant in 0..4 {
        let mut changed=p.clone();
        if variant==0 {changed["payload"]["sendAllowed"]=json!(true);}
        else if variant==1 {changed["payload"]["spec"]["extra"]=json!(true);}
        else if variant==2 {changed["payload"]["spec"].as_object_mut().unwrap().remove("parameters");}
        else {changed["payload"]["actionRef"]["objectId"]=json!("wrong identity");}
        assert!(validate(&changed).is_err());
    }
}

#[test]
fn first_reservation_basis_requires_current_c_no_action_and_verified_original_prepare() {
    for variant in 0..9 {
        let (_dir,_store,db,mut c)=fixture_with_purpose(Some("synthetic-purchase-s2"));c.permissions.insert("action.propose".into());recovery_proof(&db,END);
        if variant!=1 {
            db.execute("DELETE FROM attempts",[]).unwrap();db.execute("DELETE FROM actions",[]).unwrap();
        }
        let receipt=json!({"state":"STOPPED_BEFORE_START","pid":0,"creationTime":"0","activeProcesses":0,"jobZeroActive":true,"cleanupComplete":true,"probe":{"authorityError":5,"isAppContainer":1,"credentialInherited":false}});
        let witness=json!({"payload":{"bindingRef":r(&c,"old"),"observation":"NOT_STARTED","exitEvidenceRef":r(&c,"exit")},"prepareDispatchId":"prepare-old","jobZeroActive":true,"cleanupComplete":true,"inflightStartCleared":true,"neverStarted":true,"originalPrepareExit":receipt,"originalPrepareBackend":{"dispatch":"prepare-old","pid":301,"instanceNonce":"a".repeat(64),"waitCompleted":true,"receipt":receipt}});
        db.execute("UPDATE runtime_run_heads SET observation='NOT_STARTED',result='NONE',body=?1 WHERE binding_id='old'",params![canonical(&witness).unwrap()]).unwrap();
        if variant!=8 {
            let projection=json!({"request":{"binding":"old","dispatch":"prepare-old"},"principalRef":r(&c,"owner"),"logicalClientRef":r(&c,"owner-client")});
            db.execute("INSERT INTO reference_prepare_projections VALUES('t','d','old',?1)",params![canonical(&projection).unwrap()]).unwrap();
        }
        match variant {
            2=>{c.permissions.remove("action.propose");},3=>c.writer_generation=3,
            4=>{db.execute("UPDATE runtime_run_heads SET result='FAILED',observation='EXITED' WHERE binding_id='old'",[]).unwrap();},
            5=>{db.execute("INSERT INTO runtime_launches VALUES('t','d','claim','old','owner-client',?1,'START_UNKNOWN',x'7b7d')",params!["a".repeat(64)]).unwrap();},
            6=>{c.permissions.remove("first-send.authorize");},7=>{c.active_principals.clear();},_=>{}
        }
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let before=db.query_row("SELECT count(*) FROM actions",[],|r|r.get::<_,i64>(0)).unwrap();
        let result=unissued::reserve_basis(&db,&c,&[registration()],"attempt","planned","old",&unreserved_spec(&c));
        if variant==0 {assert_eq!(result.unwrap()["body"]["nonConsuming"],true);}else{assert!(result.is_err(),"variant {variant}");}
        assert_eq!(db.query_row("SELECT count(*) FROM actions",[],|r|r.get::<_,i64>(0)).unwrap(),before);
        assert_eq!(db.query_row("SELECT count(*) FROM outbox",[],|r|r.get::<_,i64>(0)).unwrap(),0);
        db.execute_batch("ROLLBACK").unwrap();
    }
}

#[test]
fn prepared_observation_retires_activity_without_set_run_mode_or_business_cut() {
    for variant in 0..4 {
        let (_dir,_store,db,mut c)=fixture();c.permissions.insert("run.observe".into());
        db.execute("UPDATE run_bindings SET admission='ACTIVE',desired_mode='RUN' WHERE binding_id='old'",[]).unwrap();
        db.execute("DELETE FROM runtime_run_heads WHERE binding_id='old'",[]).unwrap();
        let receipt=json!({"state":"STOPPED_BEFORE_START","pid":0,"creationTime":"0","activeProcesses":0,"jobZeroActive":true,"cleanupComplete":true,"probe":{"authorityError":5,"isAppContainer":1,"credentialInherited":false}});
        let payload=json!({"bindingRef":r(&c,"old"),"observationId":"original-prepare-exit","observation":"NOT_STARTED","sourceRevision":"1","exitEvidenceRef":r(&c,"exit")});
        let mut witness=json!({"payload":payload,"prepareDispatchId":"prepare-old","jobZeroActive":true,"cleanupComplete":true,"inflightStartCleared":true,"neverStarted":true,
            "originalPrepareExit":receipt,"originalPrepareBackend":{"dispatch":"prepare-old","pid":301,"instanceNonce":"a".repeat(64),"waitCompleted":true,"receipt":receipt}});
        if variant==0 {witness["originalPrepareExit"]["pid"]=json!(42);}
        if variant!=2 {
            let projection=json!({"request":{"binding":"old","dispatch":"prepare-old"},"principalRef":r(&c,"owner"),"logicalClientRef":r(&c,if variant==3 {"foreign"}else{"owner-client"})});
            db.execute("INSERT INTO reference_prepare_projections VALUES('t','d','old',?1)",params![canonical(&projection).unwrap()]).unwrap();
        }
        c.run_observations.insert("original-prepare-exit".into(),witness);
        let command=json!({"payloadType":"ObserveRun","payload":payload});
        let result=crate::runtime_state::execute(&db,&command,&c,&[]);
        let head=crate::runtime_state::run_snapshot(&db,&c,"old").unwrap();
        if variant==1 {
            result.unwrap();assert_eq!(head["slotState"],"RELEASED");assert_eq!(head["observation"],"NOT_STARTED");assert_eq!(head["result"],"NONE");
            let (_,_,admission,desired,..)=crate::actions::binding(&db,&c,"old").unwrap();assert_eq!((admission.as_str(),desired.as_str()),("RETIRED","STOP"));
        } else {assert!(result.is_err());assert_eq!(head["slotState"],"HELD");}
        assert_eq!(db.query_row("SELECT count(*) FROM runtime_launches WHERE binding_id='old'",[],|r|r.get::<_,i64>(0)).unwrap(),0);
        assert_eq!(db.query_row("SELECT commitment FROM work_items WHERE work_id='w'",[],|r|r.get::<_,String>(0)).unwrap(),"ACCEPTED");
        assert_eq!(db.query_row("SELECT count(*) FROM outbox WHERE destination='S2_CUT'",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    }
}

#[test]
fn prepared_original_requires_real_no_start_cleanup_and_rejects_any_b_launch() {
    for change in 0..10 {
        let (_dir,_store,db,c)=fixture();
        let receipt=json!({"state":"STOPPED_BEFORE_START","pid":0,"creationTime":"0","activeProcesses":0,"jobZeroActive":true,"cleanupComplete":true,
            "probe":{"authorityError":5,"isAppContainer":1,"credentialInherited":false}});
        let mut witness=json!({"payload":{"bindingRef":r(&c,"old"),"observation":"NOT_STARTED","sourceRevision":"1","exitEvidenceRef":r(&c,"exit")},
            "prepareDispatchId":"prepare-old","jobZeroActive":true,"cleanupComplete":true,"inflightStartCleared":true,"neverStarted":true,
            "originalPrepareExit":receipt,"originalPrepareBackend":{"dispatch":"prepare-old","pid":301,"instanceNonce":"a".repeat(64),"waitCompleted":true,"receipt":receipt}});
        match change {
            1=>witness["neverStarted"]=json!(false),2=>witness["prepareDispatchId"]=json!("other"),
            3=>witness["originalPrepareExit"]["cleanupComplete"]=json!(false),4=>witness["originalPrepareExit"]["pid"]=json!(42),
            5=>witness["originalPrepareExit"]["probe"]["authorityError"]=json!(0),6=>witness["originalPrepareBackend"]["dispatch"]=json!("other"),
            7=>witness["originalPrepareBackend"]["waitCompleted"]=json!(false),8=>{db.execute("INSERT INTO runtime_launches VALUES('t','d','claim','old','owner-client',?1,'INTENT',x'7b7d')",params!["a".repeat(64)]).unwrap();},
            9=>witness["originalPrepareBackend"]["pid"]=json!(0),_=>{}
        }
        db.execute("UPDATE runtime_run_heads SET observation='NOT_STARTED',result='NONE',slot_state='RELEASED',body=?1 WHERE binding_id='old'",params![canonical(&witness).unwrap()]).unwrap();
        let result=unissued::retired_original(&db,&c,"w","old");
        if change==0 {assert_eq!(result.unwrap(),"PREPARATION_NEVER_STARTED");} else {assert!(result.is_err(),"variant {change}");}
    }
}

#[test]
fn original_identity_lookup_shares_committed_unissued_fact_and_record_only() {
    for variant in 0..5 {
        let (_dir,store,db,c)=fixture();
        let fact=json!({"command":{"payloadType":"FirstSend","payload":{"operation":"AdmitUnissued","attemptRef":r(&c,"attempt"),"actionRef":r(&c,if variant==2 {"wrong-action"}else{"action"})}},"result":{"status":if variant==3 {"REJECTED"}else{"COMMITTED"}}});
        db.execute("INSERT INTO command_inbox VALUES('t','d','owner-client','unissued',?1,x'7b7d','RECEIVED','FINAL',1)",params!["a".repeat(64)]).unwrap();
        db.execute("INSERT INTO facts VALUES('t','d',1,0,'event','owner',?1)",params![canonical(&fact).unwrap()]).unwrap();
        if variant!=1 {db.execute("INSERT INTO first_send_unissued_admissions VALUES('t','d','attempt','action',x'7b7d')",[]).unwrap();}
        let direct=admission_owner(&db,if variant==4 {"foreign"}else{"t"},"d","attempt");
        let live=store.first_send_original_owner(&c,&json!({"grant":{"attempt_id":"attempt"}}));
        if variant==0 {assert_eq!(direct.unwrap(),("owner".into(),"owner-client".into()));assert_eq!(live.unwrap(),("owner".into(),"owner-client".into()));}
        else {assert!(direct.is_err());if variant!=4 {assert!(live.is_err());}}
    }
}

#[test]
fn unissued_original_admission_has_a_closed_non_consuming_contract() {
    let c=context();let mut packet=command(&c,"RegisterOwner");
    packet["payload"]=json!({"operation":"AdmitUnissued","attemptRef":r(&c,"attempt"),"actionRef":r(&c,"action"),"basisDigest":"a".repeat(64)});
    assert!(validate(&packet).is_ok());
    packet["payload"]["sendAllowed"]=json!(true);assert!(validate(&packet).is_err());
}

#[test]
fn unissued_registration_denies_old_epoch_missing_authority_and_existing_admission_without_mutation() {
    for variant in 0..4 {
        let (_dir,_store,db,mut c)=fixture();recovery_proof(&db,END);
        match variant {0=>c.writer_generation=3,1=>{c.permissions.remove("first-send.authorize");},2=>{c.active_principals.clear();},_=>{}}
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let error=unissued::basis(&db,&c,&[registration()],"attempt","action").unwrap_err();
        assert_eq!(error,if variant==3 {"FIRST_SEND_ORIGINAL_ALREADY_ADMITTED"}else{"FIRST_SEND_CURRENT_AUTHORITY_REQUIRED"});
        assert_eq!(db.query_row("SELECT count(*) FROM first_send_unissued_admissions",[],|r|r.get::<_,i64>(0)).unwrap(),0);
        assert_eq!(db.query_row("SELECT count(*) FROM attempts",[],|r|r.get::<_,i64>(0)).unwrap(),1);
        no_authorization(&db);db.execute_batch("ROLLBACK").unwrap();
    }
}

fn context() -> C {
    C {
        tenant:"t".into(),domain:"d".into(),principal:"owner".into(),logical_client:"owner-client".into(),
        writer_generation:4,can_read_results:true,now:NOW.into(),
        permissions:["first-send.authorize".into(),"attempt.admit".into(),"egress.dispatch".into()].into(),
        active_principals:["owner".into()].into(),work_authorizations:Default::default(),original_effect_authorizations:Vec::new(),original_effect_envelopes:Default::default(),original_financial_authorizations:Vec::new(),original_bill_envelopes:Default::default(),original_correction_envelopes:Default::default(),
        verified_evidence:Default::default(),accepted_transfers:Default::default(),approved_payloads:Default::default(),
        environment_receipts:Default::default(),mapped_requests:Default::default(),source_observations:Default::default(),
        meter_observations:Default::default(),authority_decisions:Default::default(),artifact_witnesses:Default::default(),
        run_observations:Default::default(),recovery_proofs:Default::default(),sender_fence:4,
        send_not_after:"2026-11-19T01:00:10.000Z".into(),
    }
}

fn fixture() -> (TempDir,Store,Connection,C) {
    fixture_with_purpose(None)
}
fn fixture_with_purpose(purpose:Option<&str>) -> (TempDir,Store,Connection,C) {
    let directory=tempfile::tempdir().unwrap();let path=directory.path().join("b.db");
    let mut store=Store::open(&path).unwrap();store.bootstrap("t","d").unwrap();
    // All tables are installed by the real Store and the real additive hetero
    // migration; no reduced stand-in schema is used in these tests.
    let db=Connection::open(&path).unwrap();db.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
    if !crate::hetero::installed(&db).unwrap() {
        db.execute_batch(include_str!("../contracts/hetero/001.sql")).unwrap();
    }
    db.execute("UPDATE domain_state SET writer_generation=4,mode='SERVING' WHERE tenant_id='t' AND domain_id='d'",[]).unwrap();
    let c=context();
    let mut contract=json!({"ownerRef":r(&c,"owner"),"deadline":END});
    if let Some(purpose)=purpose {contract["purpose"]=json!(purpose);}
    db.execute("INSERT INTO work_items VALUES('t','d','w',NULL,'WORK','owner','ACCEPTED',0,0)",[]).unwrap();
    db.execute("INSERT INTO work_contracts VALUES('t','d','w',0,?1,?2)",params![hash(&contract).unwrap(),canonical(&contract).unwrap()]).unwrap();
    db.execute("INSERT INTO run_bindings VALUES('t','d','old', 'w',0,'RETIRED','STOP','prepare-old',NULL,NULL,?1)",params![canonical(&json!({})).unwrap()]).unwrap();
    let binding=object_id("binding",&["new-run","0"]);
    db.execute("INSERT INTO run_bindings VALUES('t','d',?1,'w',0,'ACTIVE','RUN','prepare-new',NULL,NULL,?2)",params![binding,canonical(&json!({})).unwrap()]).unwrap();
    db.execute("INSERT INTO runtime_run_heads VALUES('t','d','old',1,'EXITED','NONE','RELEASED',?1)",params![canonical(&json!({})).unwrap()]).unwrap();
    let spec=json!({"sourceAccountRef":r(&c,"account"),"businessConflictRef":{"effectScope":"scope"},"maxExposure":[]});
    let mapping=json!({"businessKey":"business","sourceFence":"3"});let grant=grant(&mapping);
    db.execute("INSERT INTO actions VALUES('t','d','action','w','old',0,'step','occurrence',?1,?2,'POSSIBLE')",params![hash(&spec).unwrap(),canonical(&spec).unwrap()]).unwrap();
    db.execute("INSERT INTO attempts VALUES('t','d','attempt','action','EXECUTE','old',0,?1,?2,?3)",params![hash(&mapping).unwrap(),canonical(&mapping).unwrap(),canonical(&serde_json::to_value(grant).unwrap()).unwrap()]).unwrap();
    (directory,store,db,c)
}
fn grant(mapping:&Value)->SendGrant {
    SendGrant{tenant:"t".into(),domain:"d".into(),attempt_id:"attempt".into(),subject_id:"action".into(),purpose:"EXECUTE".into(),
        sender_fence:3,mapped_request_digest:hash(mapping).unwrap(),not_after:END.into()}
}
fn registration()->Registration {
    Registration{attempt_id:"attempt".into(),continuation_id:"h08".into(),target_run_id:"new-run".into(),
        target_profile:"profile".into(),owner_public_key:"1".repeat(64),d_database:"unused-by-denial-test".into(),source_database:"unused-source-by-denial-test".into()}
}
fn command(c:&C,operation:&str)->Value {
    let v=|id|json!({"ref":r(c,id),"revision":"0"});
    json!({"protocolVersion":"agentos/1","schemaVersion":"1","extensionId":EXTENSION,"requestId":"request",
        "payloadType":"FirstSend","targetRef":r(c,"w"),"expectedVersions":{"domain":v("d"),"work":v("w")},
        "payload":{"operation":operation,"attemptRef":r(c,"attempt"),"ownerCheckpoint":{}},"deadline":END,
        "payloadDigest":{"kind":"COMMAND_PAYLOAD","schemaVersion":"1","algorithm":"SHA-256","hex":"0".repeat(64)}})
}
fn no_authorization(db:&Connection) {
    for table in ["first_send_authorizations","first_send_authorization_heads"] {
        assert_eq!(db.query_row(&format!("SELECT count(*) FROM {table}"),[],|r|r.get::<_,i64>(0)).unwrap(),0, "{table}");
    }
}
fn scope()->ExpectedScope {
    let mut value=json!({});
    for (key,value_text) in [("tenant","t"),("domain","d"),("installationId","install"),("workId","w"),("actionId","action"),
        ("rootAttemptId","attempt"),("oldAttemptId","attempt"),("oldBindingId","old"),("originalBindingId","old"),
        ("continuationId","h08"),("targetRunId","new-run"),("claimId","business"),("sourceAccount","account"),
        ("businessKey","business"),("writerGeneration","4"),("oldSenderFence","3"),("senderFence","4"),
        ("contextEpoch","0"),("authorizationHeadRevision","0"),("businessNotAfter",END)] {value[key]=json!(value_text);}
    for key in ["specDigest","oldMappingDigest","oldGrantDigest","readSetDigest","currentRecoveryProofDigest","dependencyDigest","requestNonce","checkpointDigest","checkpointOwnerHead"] {
        value[key]=json!("a".repeat(64));
    }
    value["reservationIds"]=json!(["reservation"]);value["actors"]=json!({});
    value["ownerOrigin"]=json!({});value["birthIds"]=json!({});value["notCreated"]=json!([]);
    serde_json::from_value(value).unwrap()
}

fn fingerprint_packet(command:&mut Value) {
    let target=&command["targetRef"];
    let payload=json!({"kind":"COMMAND_PAYLOAD","protocolVersion":command["protocolVersion"],"schemaVersion":command["schemaVersion"],
      "payloadType":command["payloadType"],"tenantId":target["tenantId"],"authorityDomain":target["authorityDomain"],"targetRef":target,
      "expectedVersions":command["expectedVersions"],"payload":command["payload"],"extensionId":command["extensionId"]});
    command["payloadDigest"]=json!({"kind":"COMMAND_PAYLOAD","schemaVersion":"1","algorithm":"SHA-256","hex":hash_bytes(&canonical(&payload).unwrap())});
}
#[test] fn typed_route_rejection_uses_original_durable_inbox_facts_and_exact_replay_after_lost_ack() {
    let (_dir,mut store,db,c)=fixture();let mut packet=command(&c,"RegisterOwner");fingerprint_packet(&mut packet);
    let original=canonical(&packet).unwrap();
    assert_eq!(store.submit(&original,&c,Some("before_commit")).unwrap_err(),"INJECTED_BEFORE_COMMIT");
    assert_eq!(db.query_row("SELECT count(*) FROM command_inbox",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    assert_eq!(store.submit(&original,&c,Some("after_commit")).unwrap_err(),"INJECTED_AFTER_COMMIT");
    let receipt=store.submit(&original,&c,None).unwrap();
    assert_eq!(receipt["status"],"REJECTED");assert_eq!(receipt["error"]["code"],"FIRST_SEND_OWNER_NOT_REGISTERED");
    assert_eq!(store.submit(&original,&c,None).unwrap(),receipt);
    let mut changed=packet.clone();changed["payload"]["ownerCheckpoint"]=json!({"changed":true});fingerprint_packet(&mut changed);
    assert_eq!(store.submit(&canonical(&changed).unwrap(),&c,None).unwrap()["error"]["code"],"IDEMPOTENCY_CONFLICT");
    for table in ["command_inbox","command_results","facts"]{
      assert_eq!(db.query_row(&format!("SELECT count(*) FROM {table}"),[],|r|r.get::<_,i64>(0)).unwrap(),1);
    }
    let stored:Vec<u8>=db.query_row("SELECT canonical_body FROM command_inbox",[],|r|r.get(0)).unwrap();assert_eq!(stored,original);
    no_authorization(&db);
}

#[test] fn frame_and_payload_unknown_fields_and_unregistered_operation_are_rejected() {
    let c=context();let valid=command(&c,"RegisterOwner");assert!(validate(&valid).is_ok());
    let mut payload=valid.clone();payload["payload"]["allowWithoutProof"]=json!(true);assert!(validate(&payload).is_err());
    let mut frame=valid.clone();frame["grant"]=json!({});assert!(validate(&frame).is_err());
    let mut operation=valid.clone();operation["payload"]["operation"]=json!("OrdinaryFallback");assert!(validate(&operation).is_err());
    let mut deadline=valid;deadline["deadline"]=json!("2026-02-31T00:00:00.000Z");assert!(validate(&deadline).is_err());
}
#[test] fn owner_registration_is_closed_and_duplicate_registrations_fail() {
    let e=registration();let mut value=serde_json::to_value(json!({"attemptId":e.attempt_id,"continuationId":e.continuation_id,
        "targetRunId":e.target_run_id,"targetProfile":e.target_profile,"ownerPublicKey":e.owner_public_key,"dDatabase":e.d_database})).unwrap();
    value["permitUnsigned"]=json!(true);assert!(serde_json::from_value::<Registration>(value).is_err());
    assert_eq!(entry(&[],"attempt").err().unwrap(),"FIRST_SEND_OWNER_NOT_REGISTERED");
    assert_eq!(entry(&[registration(),registration()],"attempt").err().unwrap(),"INVALID_HOST_CONFIGURATION");
}
#[test] fn real_store_unregistered_owner_cannot_prepare_or_authorize() {
    let (_dir,_store,db,c)=fixture();db.execute_batch("BEGIN IMMEDIATE").unwrap();
    for operation in ["RegisterOwner","Prepare","Authorize"] {
        let result=execute(&db,&c,"install",&command(&c,operation),&[],&[],&[]);
        assert_eq!(result.unwrap_err(),"FIRST_SEND_OWNER_NOT_REGISTERED");
    }
    no_authorization(&db);db.execute_batch("ROLLBACK").unwrap();
}
#[test] fn missing_owner_checkpoint_is_not_inferred_from_empty_journal_or_source() {
    let (_dir,_store,db,c)=fixture();assert_eq!(owner(&db,&c,"attempt").unwrap_err(),"FIRST_SEND_OWNER_CHECKPOINT_REQUIRED");no_authorization(&db);
}
#[test] fn closed_original_grant_remains_denied_on_ordinary_store_recheck() {
    let (_dir,store,db,c)=fixture();let g=grant(&json!({"businessKey":"business","sourceFence":"3"}));let digest=hash(&serde_json::to_value(&g).unwrap()).unwrap();
    db.execute("INSERT INTO first_send_tickets VALUES('t','d','ticket','action','attempt','attempt',?1,'h08',x'7b7d')",params![digest]).unwrap();
    db.execute("INSERT INTO first_send_closed_grants VALUES('t','d','attempt',?1,'ticket')",params![digest]).unwrap();
    assert_eq!(store.recheck_send(&c,&g).unwrap_err(),"FIRST_SEND_OLD_GRANT_CLOSED");no_authorization(&db);
}
fn recovery_proof(db:&Connection,until:&str) {
    db.execute("INSERT INTO requalification_proofs VALUES('t','d','recovery',4,?1,?2,x'7b7d',x'7b7d',1)",params![until,"a".repeat(64)]).unwrap();
}
#[test] fn current_c_deny_cannot_be_bypassed_by_local_owner_permission() {
    let (_dir,_store,db,c)=fixture();recovery_proof(&db,END);
    db.execute("INSERT INTO authority_sources VALUES('t','d','issuer',1,'DEV_SYNTHETIC')",[]).unwrap();
    db.execute("INSERT INTO adopted_decisions VALUES('t','d','issuer','deny',1,'DENY',?1,?2,x'7b7d')",params![END,"b".repeat(64)]).unwrap();
    db.execute("INSERT INTO revocation_watermarks VALUES('t','d','issuer',1,1,0,0)",[]).unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();let o=original(&db,&c,"attempt").unwrap();
    assert_eq!(current(&db,&c,&o).unwrap_err(),"FIRST_SEND_CURRENT_AUTHORITY_REQUIRED");no_authorization(&db);db.execute_batch("ROLLBACK").unwrap();
}
#[test] fn expired_current_requalification_and_clock_rollback_are_denied_before_authorization() {
    for rollback in [false,true] {
        let (_dir,_store,db,c)=fixture();recovery_proof(&db,if rollback {END}else{NOW});
        if rollback {db.execute("INSERT INTO clock_observed VALUES('t','d',?1)",params!["2026-11-19T01:00:01.000Z"]).unwrap();}
        db.execute_batch("BEGIN IMMEDIATE").unwrap();let o=original(&db,&c,"attempt").unwrap();
        assert_eq!(current(&db,&c,&o).unwrap_err(),"FIRST_SEND_CURRENT_AUTHORITY_REQUIRED");no_authorization(&db);db.execute_batch("ROLLBACK").unwrap();
    }
}
#[test] fn changed_work_owner_closed_work_or_confirmed_effect_deny_original_opportunity() {
    for query in ["UPDATE work_items SET commitment='CLOSING'", "UPDATE actions SET effect_knowledge='CONFIRMED'", "INSERT INTO work_contracts SELECT tenant_id,domain_id,work_id,1,digest,x'7b7d' FROM work_contracts WHERE revision=0; UPDATE work_items SET contract_revision=1"] {
        let (_dir,_store,db,c)=fixture();db.execute_batch(query).unwrap();assert!(original(&db,&c,"attempt").is_err());no_authorization(&db);
    }
}
#[test] fn registered_target_run_is_checked_before_any_sdk_or_qualification_evidence() {
    let (_dir,_store,db,c)=fixture();let e=registration();
    assert_eq!(target(&db,&c,"install",&e,&scope(),"ticket","another-run:0",&[],&[]).unwrap_err(),"FIRST_SEND_TARGET_RUN_MISMATCH");no_authorization(&db);
}
#[test] fn real_continuation_manifest_wrong_reason_or_wrong_ticket_never_reaches_sdk_claim() {
    for wrong_reason in [true,false] {
        let (_dir,_store,db,c)=fixture();let e=registration();let binding=object_id("binding",&["new-run","0"]);
        let m=json!({"reason":if wrong_reason {"ORIGINAL_DISPOSITION"}else{"WORK_CONTINUATION"},"workRef":r(&c,"w"),
            "oldBindingRef":r(&c,"old"),"targetProfileRef":r(&c,"profile"),"dependencyRefs":[r(&c,if wrong_reason {"ticket"}else{"wrong-ticket"})]});
        db.execute("INSERT INTO continuation_records VALUES('t','d','h08',?1,'old','COMMITTED',1,?2)",params![hash(&m).unwrap(),canonical(&m).unwrap()]).unwrap();
        db.execute("INSERT INTO continuation_heads VALUES('t','d','old','h08')",[]).unwrap();
        db.execute("INSERT INTO continuation_targets VALUES('t','d','old',?1,'h08')",params![binding]).unwrap();
        assert_eq!(target(&db,&c,"install",&e,&scope(),"ticket",&binding,&[],&[]).unwrap_err(),"FIRST_SEND_CONTINUATION_REQUIRED");no_authorization(&db);
    }
}
#[test] fn expired_ticket_cannot_supply_the_continuation_exception() {
    let (_dir,_store,db,c)=fixture();let mut s=scope();s.business_not_after=NOW.into();let body=json!({"scope":s});
    db.execute("INSERT INTO first_send_tickets VALUES('t','d','ticket','action','attempt','attempt',?1,'h08',?2)",params!["a".repeat(64),canonical(&body).unwrap()]).unwrap();
    let m=json!({"reason":"WORK_CONTINUATION","continuationRef":r(&c,"h08"),"oldBindingRef":r(&c,"old"),"workRef":r(&c,"w"),"dependencyRefs":[r(&c,"ticket")]});
    assert_eq!(continuation_ready(&db,&c,&m).unwrap_err(),"FIRST_SEND_TICKET_SCOPE_CHANGED");no_authorization(&db);
}
