//! Ticket business-anchor component tests on the real Store schema.
//! Changes below are explicit SQL fault injection, NOT reproductions of lawful
//! AmendContract/AcceptPlanPatch bypasses: the real command path freezes P.
//! No native/SDK launch or successful first-send authorization is claimed.
use super::*;
use crate::Store;
use tempfile::TempDir;

const NOW:&str="2026-11-19T01:00:00.000Z";
const END:&str="2026-11-19T02:00:00.000Z";

fn fixture()->(TempDir,Store,Connection,C) {
    let dir=tempfile::tempdir().unwrap();let path=dir.path().join("b.db");
    let mut store=Store::open(&path).unwrap();store.bootstrap("t","d").unwrap();
    let db=Connection::open(&path).unwrap();db.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    let c=C{tenant:"t".into(),domain:"d".into(),principal:"owner".into(),logical_client:"owner-client".into(),writer_generation:4,
        can_read_results:true,now:NOW.into(),permissions:Default::default(),active_principals:["owner".into()].into(),
        work_authorizations:Default::default(),original_effect_authorizations:Vec::new(),original_effect_envelopes:Default::default(),original_financial_authorizations:Vec::new(),original_bill_envelopes:Default::default(),original_correction_envelopes:Default::default(),verified_evidence:Default::default(),accepted_transfers:Default::default(),
        approved_payloads:Default::default(),environment_receipts:Default::default(),mapped_requests:Default::default(),
        source_observations:Default::default(),meter_observations:Default::default(),authority_decisions:Default::default(),
        artifact_witnesses:Default::default(),run_observations:Default::default(),recovery_proofs:Default::default(),
        sender_fence:4,send_not_after:"2026-11-19T01:00:10.000Z".into()};
    let contract=json!({"ownerRef":r(&c,"owner"),"deadline":END,"purpose":"synthetic-purchase-s2"});
    db.execute("INSERT INTO work_items VALUES('t','d','w',NULL,'WORK','owner','ACCEPTED',3,0)",[]).unwrap();
    db.execute("INSERT INTO work_contracts VALUES('t','d','w',0,?1,?2)",params![hash(&contract).unwrap(),canonical(&contract).unwrap()]).unwrap();
    db.execute("INSERT INTO plan_state VALUES('t','d','w',1,?1)",params![canonical(&json!({"steps":[{"stepId":"purchase-step"}],"dependencies":[]})).unwrap()]).unwrap();
    db.execute("INSERT INTO run_bindings VALUES('t','d','old','w',0,'ACTIVE','RUN','prepare-old',NULL,NULL,?1)",params![canonical(&json!({})).unwrap()]).unwrap();
    let spec=json!({"sourceAccountRef":r(&c,"account"),"businessConflictRef":{"effectScope":"scope"},"maxExposure":[]});
    let mapping=json!({"businessKey":"business","sourceFence":"3"});
    let grant=json!({"tenant":"t","domain":"d","attempt_id":"attempt","subject_id":"action","purpose":"EXECUTE",
        "sender_fence":3,"mapped_request_digest":hash(&mapping).unwrap(),"not_after":END});
    db.execute("INSERT INTO actions VALUES('t','d','action','w','old',0,'purchase-step','occurrence',?1,?2,'POSSIBLE')",params![hash(&spec).unwrap(),canonical(&spec).unwrap()]).unwrap();
    db.execute("INSERT INTO attempts VALUES('t','d','attempt','action','EXECUTE','old',0,?1,?2,?3)",params![hash(&mapping).unwrap(),canonical(&mapping).unwrap(),canonical(&grant).unwrap()]).unwrap();
    let purchase=json!({"upstream":"risk","handoff":"r5-p1","report":"a".repeat(64),"projection":{},
        "dependency_digest":"b".repeat(64),"contract_digest":hash(&contract).unwrap(),"approval":["approval","c".repeat(64),END],
        "verified":true,"qualified":true,"supplement":true,"cut":null,"cut_confirmed":false,"readmitted":null});
    db.execute("INSERT INTO purchase_s2_work VALUES('t','d','w','risk','r5-p1',?1)",params![canonical(&purchase).unwrap()]).unwrap();
    // An inert ticket row allows testing anchor persistence/FKs. Its fake body
    // is never passed to owner-proof, continuation or authorization acceptance.
    db.execute("INSERT INTO first_send_tickets VALUES('t','d','ticket','action','attempt','attempt',?1,'h08',x'7b7d')",params![hash(&grant).unwrap()]).unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    (dir,store,db,c)
}
fn o(db:&Connection,c:&C)->Original{original(db,c,"attempt").unwrap()}

#[test] fn requalification_follows_an_exited_started_sdk_even_before_authorization() {
    let (_dir,_store,db,c)=fixture();let original=o(&db,&c);
    let prior=json!({"writerGeneration":"3","workId":"w","originalBindingId":"old","actionId":"action","targetRunId":"sdk","oldBindingId":"old","continuationId":"link"});
    db.execute("INSERT INTO run_bindings VALUES('t','d','sdk:0','w',0,'RETIRED','STOP','prepare-sdk',NULL,NULL,?1)",params![canonical(&json!({})).unwrap()]).unwrap();
    let exited=json!({"processIdentity":{"pid":"42","creationTime":"123"}});
    db.execute("INSERT INTO runtime_run_heads VALUES('t','d','sdk:0',2,'EXITED','FAILED','RELEASED',?1)",params![canonical(&exited).unwrap()]).unwrap();
    assert_eq!(started_ticket_predecessor(&db,&c,&original,&prior).unwrap(),Some("sdk:0".into()));
    let mut same=prior.clone();same["writerGeneration"]=json!("4");
    assert!(started_ticket_predecessor(&db,&c,&original,&same).unwrap().is_none());
    db.execute_batch("ROLLBACK").unwrap();
}
#[test] fn prepared_or_foreign_sdk_never_becomes_a_started_predecessor() {
    let (_dir,_store,db,c)=fixture();let original=o(&db,&c);
    let prior=json!({"writerGeneration":"3","workId":"w","originalBindingId":"old","actionId":"action","targetRunId":"sdk"});
    db.execute("INSERT INTO run_bindings VALUES('t','d','sdk:0','w',0,'FENCED','STOP','prepare-sdk',NULL,NULL,?1)",params![canonical(&json!({})).unwrap()]).unwrap();
    db.execute("INSERT INTO runtime_run_heads VALUES('t','d','sdk:0',1,'PREPARED','PENDING','HELD',?1)",params![canonical(&json!({"neverStarted":true})).unwrap()]).unwrap();
    assert!(started_ticket_predecessor(&db,&c,&original,&prior).unwrap().is_none());
    let mut foreign=prior.clone();foreign["workId"]=json!("other");
    assert!(started_ticket_predecessor(&db,&c,&original,&foreign).is_err());
    db.execute_batch("ROLLBACK").unwrap();
}

#[test] fn missing_business_anchor_is_denied_and_never_backfilled_by_read_check() {
    let (_dir,_store,db,c)=fixture();let before=o(&db,&c);
    assert!(check_business_anchor(&db,&c,"ticket",&before).is_err());
    assert_eq!(db.query_row("SELECT count(*) FROM first_send_policy_anchors",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    db.execute_batch("ROLLBACK").unwrap();
}
#[test] fn recorded_anchor_is_exact_idempotent_and_has_immutable_sql_identity() {
    let (_dir,_store,db,c)=fixture();let before=o(&db,&c);
    record_business_anchor(&db,&c,"ticket",&before).unwrap();
    record_business_anchor(&db,&c,"ticket",&before).unwrap();
    check_business_anchor(&db,&c,"ticket",&before).unwrap();
    assert_eq!(db.query_row("SELECT count(*) FROM first_send_policy_anchors",[],|r|r.get::<_,i64>(0)).unwrap(),1);
    assert!(db.execute("UPDATE first_send_policy_anchors SET body=x'7b7d'",[]).is_err());
    assert!(db.execute("DELETE FROM first_send_policy_anchors",[]).is_err());
    assert!(check_business_anchor(&db,&c,"another-ticket",&before).is_err());
    assert!(record_business_anchor(&db,&c,"nonexistent-ticket",&before).is_err());
    db.execute_batch("ROLLBACK").unwrap();
}
#[test] fn plan_append_after_anchor_is_fault_injection_and_cannot_replace_original_snapshot() {
    let (_dir,_store,db,c)=fixture();let before=o(&db,&c);let snapshot=business_snapshot(&db,&c,&before).unwrap();
    record_business_anchor(&db,&c,"ticket",&before).unwrap();
    // Deliberately bypasses freeze_after_control, to test this additional guard.
    db.execute("INSERT INTO plan_state VALUES('t','d','w',2,?1)",params![canonical(&json!({"steps":[],"dependencies":[]})).unwrap()]).unwrap();
    let changed=o(&db,&c);assert_ne!(business_snapshot(&db,&c,&changed).unwrap(),snapshot);
    assert!(check_business_anchor(&db,&c,"ticket",&changed).is_err());
    assert!(record_business_anchor(&db,&c,"ticket",&changed).is_err());
    db.execute_batch("ROLLBACK").unwrap();
}
#[test] fn contract_revision_and_digest_changes_are_not_absorbed_by_scope_normalization() {
    let (_dir,_store,db,c)=fixture();let before=o(&db,&c);record_business_anchor(&db,&c,"ticket",&before).unwrap();
    let contract=json!({"ownerRef":r(&c,"owner"),"deadline":"2026-11-19T03:00:00.000Z","purpose":"synthetic-purchase-s2"});
    db.execute("INSERT INTO work_contracts VALUES('t','d','w',1,?1,?2)",params![hash(&contract).unwrap(),canonical(&contract).unwrap()]).unwrap();
    db.execute("UPDATE work_items SET contract_revision=1,revision=revision+1 WHERE work_id='w'",[]).unwrap();
    let changed=o(&db,&c);assert!(check_business_anchor(&db,&c,"ticket",&changed).is_err());
    assert!(record_business_anchor(&db,&c,"ticket",&changed).is_err());
    db.execute_batch("ROLLBACK").unwrap();
}
#[test] fn approval_and_same_epoch_purchase_body_changes_invalidate_business_anchor() {
    for change in ["approval","verified","qualified","supplement","report"] {
        let (_dir,_store,db,c)=fixture();let before=o(&db,&c);record_business_anchor(&db,&c,"ticket",&before).unwrap();
        let raw:Vec<u8>=db.query_row("SELECT body FROM purchase_s2_work",[],|r|r.get(0)).unwrap();
        let mut value=crate::parse_strict(&raw).unwrap();
        if change=="approval"{value["approval"][0]=json!("replacement-approval");}
        else if change=="report"{value["report"]=json!("d".repeat(64));}
        else{value[change]=json!(false);}
        db.execute("UPDATE purchase_s2_work SET body=?1",params![canonical(&value).unwrap()]).unwrap();
        assert!(check_business_anchor(&db,&c,"ticket",&o(&db,&c)).is_err(),"{change}");
        db.execute_batch("ROLLBACK").unwrap();
    }
}
#[test] fn legal_binding_lifecycle_does_not_pollute_business_snapshot() {
    let (_dir,_store,db,c)=fixture();let before=o(&db,&c);let snapshot=business_snapshot(&db,&c,&before).unwrap();
    record_business_anchor(&db,&c,"ticket",&before).unwrap();
    // Models only the binding rows altered by the permitted H08/H09 lifecycle.
    // It is not a claim that a continuation, exit or SDK start was accepted.
    db.execute("UPDATE run_bindings SET admission='RETIRED',desired_mode='STOP',revision=revision+1 WHERE binding_id='old'",[]).unwrap();
    db.execute("INSERT INTO run_bindings VALUES('t','d','new-run:0','w',0,'PREPARING','RUN','prepare-new',NULL,NULL,?1)",params![canonical(&json!({"executionIntent":{"kind":"START"}})).unwrap()]).unwrap();
    db.execute("UPDATE run_bindings SET admission='ACTIVE',revision=revision+2 WHERE binding_id='new-run:0'",[]).unwrap();
    let after=o(&db,&c);assert_eq!(business_snapshot(&db,&c,&after).unwrap(),snapshot);
    check_business_anchor(&db,&c,"ticket",&after).unwrap();
    db.execute_batch("ROLLBACK").unwrap();
}
#[test] fn prepare_business_anchor_and_ticket_rollback_together() {
    let (_dir,_store,db,c)=fixture();record_business_anchor(&db,&c,"ticket",&o(&db,&c)).unwrap();
    db.execute_batch("ROLLBACK").unwrap();
    assert_eq!(db.query_row("SELECT count(*) FROM first_send_policy_anchors",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    // The inert fixture ticket predates BEGIN; compare an explicit savepoint
    // batch below to verify a newly inserted ticket+anchor roll back together.
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    db.execute("INSERT INTO first_send_tickets SELECT tenant_id,domain_id,'batch-ticket',action_id,root_attempt_id,old_attempt_id,?1,continuation_id,body FROM first_send_tickets WHERE ticket_id='ticket'",params!["e".repeat(64)]).unwrap();
    record_business_anchor(&db,&c,"batch-ticket",&o(&db,&c)).unwrap();
    db.execute_batch("ROLLBACK").unwrap();
    assert_eq!(db.query_row("SELECT count(*) FROM first_send_tickets WHERE ticket_id='batch-ticket'",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    assert_eq!(db.query_row("SELECT count(*) FROM first_send_policy_anchors",[],|r|r.get::<_,i64>(0)).unwrap(),0);
}

#[test] fn context_epoch_change_cannot_be_absorbed_into_the_prepared_business_scope() {
    let (_dir,_store,db,c)=fixture();record_business_anchor(&db,&c,"ticket",&o(&db,&c)).unwrap();
    db.execute("INSERT INTO s3_context_epochs VALUES('t','d','w',1)",[]).unwrap();
    assert_eq!(check_business_anchor(&db,&c,"ticket",&o(&db,&c)).unwrap_err(),"FIRST_SEND_BUSINESS_CHANGED");
    db.execute_batch("ROLLBACK").unwrap();
}
#[test] fn current_component_check_uses_exact_p_databases_roles_and_all_original_rows() {
    for change in ["none","r-role-substitution","wrong-database","stale-d-ledger","source-fence","source-closed"] {
        let (dir,_store,db,c)=fixture();let dpath=dir.path().join("d.db");let spath=dir.path().join("source.db");
        let d=Connection::open(&dpath).unwrap();d.execute_batch("CREATE TABLE send_journal(attempt_id PRIMARY KEY,state)").unwrap();
        let source=Connection::open(&spath).unwrap();source.execute_batch("CREATE TABLE gate(id PRIMARY KEY,fence,closed);INSERT INTO gate VALUES(1,4,0)").unwrap();
        let mut registration=Registration{attempt_id:"attempt".into(),continuation_id:"h08".into(),target_run_id:"new-run".into(),target_profile:"profile".into(),owner_public_key:"a".repeat(64),d_database:dpath.to_str().unwrap().into(),source_database:spath.to_str().unwrap().into()};
        let mut components=json!({});let mut snapshots=json!({});
        for (role,kind,path) in [("PURCHASE_D","D",&registration.d_database),("PURCHASE_SOURCE","SOURCE",&registration.source_database)] {
            components[role]=json!({"kind":kind,"database":path});
            snapshots[role]=crate::requalification::component_snapshot(&crate::requalification::ComponentRegistration{kind:kind.into(),database:path.clone()}).unwrap();
        }
        if change=="r-role-substitution"{components["D"]=components["PURCHASE_D"].clone();components.as_object_mut().unwrap().remove("PURCHASE_D");}
        // Inert SQL C row is only a reader fixture, not an adopted signature.
        db.execute("INSERT INTO requalification_proofs VALUES('t','d','proof',4,?1,?2,?3,?4,1)",params![END,"b".repeat(64),canonical(&json!({"components":components})).unwrap(),canonical(&json!({"components":snapshots})).unwrap()]).unwrap();
        if change=="wrong-database"{registration.d_database=registration.source_database.clone();}
        if change=="stale-d-ledger"{d.execute("INSERT INTO send_journal VALUES('original','SEND_STARTED')",[]).unwrap();}
        if change=="source-fence"{source.execute("UPDATE gate SET fence=5",[]).unwrap();}
        if change=="source-closed"{source.execute("UPDATE gate SET closed=1",[]).unwrap();}
        assert_eq!(current_components(&db,&c,&registration,None).is_ok(),change=="none","{change}");
        assert_eq!(db.query_row("SELECT count(*) FROM first_send_authorizations",[],|r|r.get::<_,i64>(0)).unwrap(),0);
        db.execute_batch("ROLLBACK").unwrap();
    }
}

#[test] fn post_consumption_recheck_allows_only_the_exact_own_d_increment() {
    for change in ["none","extra-send","other-table","wrong-envelope"] {
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("d.db");let d=Connection::open(&path).unwrap();
        d.execute_batch(include_str!("../contracts/egress.sql")).unwrap();
        d.execute_batch("CREATE TABLE first_send_consumption(tenant,domain,attempt_id,authorization_ref,authorization_digest,body); CREATE TABLE unrelated(value)").unwrap();
        let expected=crate::requalification::component_snapshot(&crate::requalification::ComponentRegistration{kind:"D".into(),database:path.to_str().unwrap().into()}).unwrap();
        let g=json!({"tenant":"t","domain":"d","attempt_id":"a","subject_id":"action","purpose":"EXECUTE","sender_fence":4,"mapped_request_digest":"a".repeat(64),"not_after":END});
        let token=json!({"grant":g,"authorizationRef":hash(&g).unwrap(),"authorizationDigest":"b".repeat(64)});
        d.execute("INSERT INTO send_journal VALUES('t','d','a',?1,'SEND_STARTED')",params![hash(&g).unwrap()]).unwrap();
        d.execute("INSERT INTO first_send_consumption VALUES('t','d','a',?1,?2,?3)",params![token["authorizationRef"].as_str().unwrap(),token["authorizationDigest"].as_str().unwrap(),canonical(&if change=="wrong-envelope"{json!({})}else{token.clone()}).unwrap()]).unwrap();
        if change=="extra-send" {d.execute("INSERT INTO send_journal VALUES('t','d','other','x','SEND_STARTED')",[]).unwrap();}
        if change=="other-table" {d.execute("INSERT INTO unrelated VALUES('drift')",[]).unwrap();}
        assert_eq!(exact_d_increment(path.to_str().unwrap(),&expected,&token).is_ok(),change=="none","{change}");
    }
}

#[test] fn readonly_launch_environment_requires_b_confirmed_origin_not_caller_witness() {
    let (_dir,_store,db,mut c)=fixture();
    let body=json!({"appliedReceiptRef":r(&c,"receipt"),"environmentNotAfter":END});
    db.execute("UPDATE run_bindings SET environment_ref='actual-environment',body=?1 WHERE binding_id='old'",params![canonical(&body).unwrap()]).unwrap();
    c.environment_receipts.insert("receipt".into(),crate::EnvironmentReceipt{binding_id:"old".into(),prepare_dispatch:"prepare-old".into(),environment_id:"caller-value".into(),profile:"DEV_SYNTHETIC".into(),not_after:END.into()});
    assert!(confirmed_environment_context(&db,&c,"old").is_err());
    // Inert SQL fact tests the provenance reader only, not a qualified launch.
    let fact=json!({"command":{"payloadType":"ConfirmEnvironment","payload":{"bindingRef":r(&c,"old"),"appliedReceiptRef":r(&c,"receipt")}},"result":{"status":"COMMITTED","result":{"environmentRef":r(&c,"actual-environment")}}});
    db.execute("INSERT INTO facts VALUES('t','d',1,0,'environment-origin','owner',?1)",params![canonical(&fact).unwrap()]).unwrap();
    let derived=confirmed_environment_context(&db,&c,"old").unwrap();
    assert_eq!(derived.environment_receipts.len(),1);
    assert_eq!(derived.environment_receipts["receipt"].environment_id,"actual-environment");
    assert_eq!(c.environment_receipts["receipt"].environment_id,"caller-value");
    db.execute("UPDATE run_bindings SET environment_ref='spliced-environment' WHERE binding_id='old'",[]).unwrap();
    assert!(confirmed_environment_context(&db,&c,"old").is_err());db.execute_batch("ROLLBACK").unwrap();
}

#[test] fn readonly_launch_environment_expiry_and_lifecycle_are_not_relaxed() {
    let (_dir,_store,db,c)=fixture();
    for (admission,mode,end) in [("FENCED","RUN",END),("ACTIVE","STOP",END),("ACTIVE","RUN",NOW)] {
        let body=json!({"appliedReceiptRef":r(&c,"receipt"),"environmentNotAfter":end});
        db.execute("UPDATE run_bindings SET environment_ref='actual-environment',admission=?1,desired_mode=?2,body=?3 WHERE binding_id='old'",params![admission,mode,canonical(&body).unwrap()]).unwrap();
        assert!(confirmed_environment_context(&db,&c,"old").is_err());
    }
    db.execute_batch("ROLLBACK").unwrap();
}
