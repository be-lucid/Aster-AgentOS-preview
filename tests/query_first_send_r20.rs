//! Independent QUERY-first-consumption contract tests. Real B/D SQLite and
//! signed C envelope; consumed-C adoption / OS wait labels are synthetic.
//! Include as a child of query_first_send. No SDK/Source absence authority.
use super::*;
use crate::{VerifiedContext,egress::{Authority,Egress,SendGrant,Transport},protocol::{canonical,hash_bytes}};
use ed25519_dalek::{Signer,SigningKey};
use rusqlite::{Connection,params};
use serde_json::{Value,json};
use std::cell::Cell;

const NOW:&str="2030-01-01T00:00:20.000Z";
const OLD_END:&str="2030-01-01T00:00:30.000Z";
const END:&str="2030-01-01T00:02:00.000Z";
fn r(id:&str)->Value{json!({"tenantId":"t","authorityDomain":"d","objectId":id})}
fn hex(raw:&[u8])->String{raw.iter().map(|b|format!("{b:02x}")).collect()}
fn context()->VerifiedContext {
    VerifiedContext{tenant:"t".into(),domain:"d".into(),principal:"purchase-owner".into(),logical_client:"purchase-owner".into(),writer_generation:6,sender_fence:6,now:NOW.into(),send_not_after:OLD_END.into(),can_read_results:true,
        permissions:["query-first-send.authorize","first-send.authorize","recovery.query","attempt.admit","egress.dispatch"].into_iter().map(str::to_owned).collect(),active_principals:["purchase-owner".into(),"purchase-egress".into()].into(),work_authorizations:vec![],original_effect_authorizations:Vec::new(),original_effect_envelopes:Default::default(),original_financial_authorizations:Vec::new(),original_bill_envelopes:Default::default(),original_correction_envelopes:Default::default(),verified_evidence:Default::default(),accepted_transfers:Default::default(),approved_payloads:Default::default(),environment_receipts:Default::default(),mapped_requests:Default::default(),source_observations:Default::default(),meter_observations:Default::default(),authority_decisions:Default::default(),artifact_witnesses:Default::default(),run_observations:Default::default(),recovery_proofs:Default::default()}
}
struct Fixture{_dir:tempfile::TempDir,db:Connection,c:VerifiedContext,d:std::path::PathBuf,mapping:Value,old:Value,registration:Value,statement:Value}
fn fixture()->Fixture {
    let dir=tempfile::tempdir().unwrap();let d=dir.path().join("d.db");drop(Egress::open(&d,6,true).unwrap());
    // A nonempty signed D ledger: the original EXEC was consumed, this QUERY
    // was not. A global empty-table test would be insufficient here.
    {let conn=Connection::open(&d).unwrap();conn.execute("INSERT INTO send_journal VALUES('t','d','p-execute','original-execute-fingerprint','SEND_STARTED')",[]).unwrap();}
    let db=Connection::open_in_memory().unwrap();db.execute_batch(r#"
CREATE TABLE authority_installation(installation_key INTEGER PRIMARY KEY,installation_id TEXT);
INSERT INTO authority_installation VALUES(1,'original-install');
CREATE TABLE domain_state(tenant_id,domain_id,writer_generation,mode,revision,commit_seq);
INSERT INTO domain_state VALUES('t','d',6,'SERVING',10,100);
CREATE TABLE clock_observed(tenant_id,domain_id,watermark_utc);
CREATE TABLE authority_sources(tenant_id,domain_id);
CREATE TABLE federation_recovery_retirements(tenant_id,domain_id);
CREATE TABLE incident_query_attempts(tenant_id,domain_id,attempt_id,send_grant);
CREATE TABLE work_items(tenant_id,domain_id,work_id,owner,commitment,revision,contract_revision);
INSERT INTO work_items VALUES('t','d','p','purchase-owner','ACCEPTED',2,0);
CREATE TABLE work_contracts(tenant_id,domain_id,work_id,revision,body);
CREATE TABLE actions(tenant_id,domain_id,action_id,work_id,binding_id,revision,effect_knowledge,body);
CREATE TABLE attempts(tenant_id,domain_id,attempt_id,action_id,binding_id,purpose,mapped_digest,mapped_body,send_grant,PRIMARY KEY(tenant_id,domain_id,attempt_id));
CREATE TABLE obligations(tenant_id,domain_id,obligation_id,work_id,owner,status,revision,body);
INSERT INTO obligations VALUES('t','d','owner:p','p','purchase-owner','OPEN',0,'{}');
CREATE TABLE allocations(tenant_id,domain_id,allocation_id,work_id,dimension,unit,approved,charged,outstanding,revision);
INSERT INTO allocations VALUES('t','d','p:QUERY:TEST_QUERY_UNITS','p','QUERY','TEST_QUERY_UNITS',4,0,2,1);
CREATE TABLE reservations(tenant_id,domain_id,reservation_id,allocation_id,maximum,confirmed,finality,revision);
INSERT INTO reservations VALUES('t','d','original-query-task','p:QUERY:TEST_QUERY_UNITS',2,0,0,0);
CREATE TABLE recovery_bindings(tenant_id,domain_id,recovery_id,action_id,obligation_id,owner,allocation_id,query_task_id,query_request_id,revision,expires_at,body,fenced);
CREATE TABLE recovery_query_tasks(tenant_id,domain_id,task_id,recovery_id,query_request_id,state,reservation_id);
INSERT INTO recovery_query_tasks VALUES('t','d','original-query-task','original-recovery','original-query-request','ADMITTED','original-query-task');
CREATE TABLE query_attempt_tasks(tenant_id,domain_id,attempt_id,task_id);
INSERT INTO query_attempt_tasks VALUES('t','d','p-original-query','original-query-task');
CREATE TABLE facts(tenant_id,domain_id,principal,commit_seq,body);
CREATE TABLE requalification_proofs(tenant_id,domain_id,proof_id,writer_generation,not_after,digest,registration,statement,consumed);
"#).unwrap();
    // Use the owning Store contract, not a hand-written identity schema.
    let incidents=include_str!("../contracts/incidents.sql");
    let start=incidents.find("CREATE TABLE IF NOT EXISTS attempt_identities(").unwrap();
    let length=incidents[start..].find(';').unwrap()+1;
    db.execute_batch(&incidents[start..start+length]).unwrap();
    db.execute("INSERT INTO attempt_identities VALUES('t','d','p-original-query','ACTION')",[]).unwrap();
    install(&db).unwrap();
    let c=context();let mapping=json!({"businessKey":"original-business","requestId":"p-original-business","queryOccurrence":"original-query-task"});
    let old=json!({"tenant":"t","domain":"d","attempt_id":"p-original-query","subject_id":"p-action","purpose":"QUERY","sender_fence":5,"mapped_request_digest":hash_bytes(&canonical(&mapping).unwrap()),"not_after":OLD_END});
    let contract=json!({"ownerRef":r("purchase-owner"),"purpose":"synthetic-purchase-s2","deadline":END,"recoveryPolicy":{"ownerRef":r("purchase-owner"),"queryContractRef":r("synthetic.purchase.query.1"),"maxAutomaticQueries":"2"}});
    db.execute("INSERT INTO work_contracts VALUES('t','d','p',0,?1)",params![canonical(&contract).unwrap()]).unwrap();
    db.execute("INSERT INTO actions VALUES('t','d','p-action','p','p-run:0',3,'POSSIBLE',?1)",params![canonical(&json!({"sourceAccountRef":r("synthetic-account"),"parameters":{"totalMinor":"21"},"businessConflictRef":{"effectScope":"synthetic-account:PURCHASE_SUBMIT"}})).unwrap()]).unwrap();
    db.execute("INSERT INTO attempts VALUES('t','d','p-original-query','p-action','original-recovery','QUERY',?1,?2,?3)",params![old["mapped_request_digest"].as_str().unwrap(),canonical(&mapping).unwrap(),canonical(&old).unwrap()]).unwrap();
    db.execute("INSERT INTO recovery_bindings VALUES('t','d','original-recovery','p-action','owner:p','purchase-owner','p:QUERY:TEST_QUERY_UNITS','original-query-task','original-query-request',0,?1,?2,0)",params![END,canonical(&json!({"queryContractRef":r("synthetic.purchase.query.1")})).unwrap()]).unwrap();
    let bind=json!({"admittedAt":"2030-01-01T00:00:00.000Z","command":{"payloadType":"BindRecovery","payload":{"actionRef":r("p-action"),"obligationRef":r("owner:p")}},"result":{"status":"COMMITTED","result":{"recoveryBindingRef":r("original-recovery"),"queryTaskId":"original-query-task"}}});
    let admit=json!({"admittedAt":"2030-01-01T00:00:10.000Z","command":{"payloadType":"AdmitAttempt","payload":{"actionRef":r("p-action"),"attemptId":"p-original-query","purpose":"QUERY","bindingRef":r("original-recovery")}},"result":{"status":"COMMITTED","result":{"attemptRef":r("p-original-query")}}});
    for (seq,value) in [(1,bind),(2,admit)]{db.execute("INSERT INTO facts VALUES('t','d','purchase-owner',?1,?2)",params![seq,canonical(&value).unwrap()]).unwrap();}
    let exit=json!({"version":"recovery-actor-exit-1","role":"D","installationId":"original-install","writerGeneration":"5","pid":"101","instanceNonce":"a".repeat(64),"waitCompleted":true,"profile":"OWNED_PROCESS_TREE"});
    let path=dir.path().join("old-purchase-d-exit.json");std::fs::write(&path,canonical(&exit).unwrap()).unwrap();
    let component=crate::requalification::component_snapshot(&crate::requalification::ComponentRegistration{kind:"D".into(),database:d.to_string_lossy().into()}).unwrap();
    let statement=json!({"version":"requalification-1","purpose":"SERVING","scope":"DEV_REGISTERED","basis":{"tenant":"t","domain":"d","installationId":"original-install","writerGeneration":"6","configuredSenderFence":"6","mode":"RECOVERY_ONLY"},"notBefore":"2030-01-01T00:00:19.000Z","notAfter":END,"newSenderFence":"6","components":{"PURCHASE_D":component},"exits":{"PURCHASE_D":hash_bytes(&canonical(&exit).unwrap())}});
    let key=SigningKey::from_bytes(&[9;32]);let mut message=b"agentos-recovery/1\0".to_vec();message.extend(crate::federation_messages::unhex::<32>(&hash_bytes(&canonical(&statement).unwrap())).unwrap());
    let envelope=json!({"statement":statement,"signature":hex(&key.sign(&message).to_bytes())});let manifest=dir.path().join("current-c.json");std::fs::write(&manifest,canonical(&envelope).unwrap()).unwrap();
    let registration=json!({"manifest_path":manifest,"manifest_sha256":hash_bytes(&canonical(&envelope).unwrap()),"issuer_public_key_hex":hex(&key.verifying_key().to_bytes()),"components":{"PURCHASE_D":{"kind":"D","database":d}},"exits":{"PURCHASE_D":{"path":path,"sha256":hash_bytes(&canonical(&exit).unwrap())}}});
    db.execute("INSERT INTO requalification_proofs VALUES('t','d','current-c6',6,?1,?2,?3,?4,1)",params![END,hash_bytes(&canonical(&statement).unwrap()),canonical(&registration).unwrap(),canonical(&statement).unwrap()]).unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();Fixture{_dir:dir,db,c,d,mapping,old,registration,statement}
}

#[test]
fn query_authorization_changes_only_sender_fence_and_never_rewrites_bind_admit_reserve_or_deadline(){
    let f=fixture();let original=canonical(&f.old).unwrap();let auth=authorize(&f.db,&f.c,"p-original-query").expect("missing B authorization for original unconsumed QUERY");
    assert_eq!(auth["kind"],"UNCONSUMED_QUERY_FIRST_SEND");let mut expected=f.old.clone();expected["sender_fence"]=json!(6);assert_eq!(auth["grant"],expected);assert_eq!(auth["grant"]["not_after"],OLD_END);
    assert_eq!(auth["originalBindingRef"],r("original-recovery"));assert_eq!(auth["scope"]["queryTask"],"original-query-task");assert_eq!(auth["scope"]["originalGrantDigest"],hash_bytes(&original));
    assert_eq!(stored(&f.db,&f.c,"p-original-query").unwrap(),auth,"lost reply must fetch the same immutable authorization");
    assert!(authorize(&f.db,&f.c,"p-original-query").is_err(),"a second authorize must not issue another capability");
    assert_eq!(f.db.query_row("SELECT send_grant FROM attempts WHERE attempt_id='p-original-query'",[],|r|r.get::<_,Vec<u8>>(0)).unwrap(),original);
    assert_eq!(f.db.query_row("SELECT maximum,confirmed,finality FROM reservations",[],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?))).unwrap(),(2,0,0));
    assert_eq!(f.db.query_row("SELECT count(*) FROM recovery_query_tasks",[],|r|r.get::<_,i64>(0)).unwrap(),1);
    let tables=f.db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'query_first_send%'").unwrap().query_map([],|r|r.get::<_,String>(0)).unwrap().collect::<std::result::Result<Vec<_>,_>>().unwrap();assert!(tables.len()>=2);
    for table in ["query_first_send_authorizations","query_first_send_authorization_heads"]{assert!(f.db.execute(&format!("UPDATE {table} SET tenant_id=tenant_id"),[]).is_err(),"{table} must be append-only");}
}

#[test]
fn existing_send_drift_actor_exit_current_c_deadline_and_original_identity_all_refuse_new_authorization(){
    for changed in ["sent","spooled","component-drift","exit-drift","no-c","old-c","expired","mapping","owner","reservation","task","execute-purpose","identity-kind"] {
        let mut f=fixture();match changed {
            "sent"=>{let d=Connection::open(&f.d).unwrap();d.execute("INSERT INTO send_journal VALUES('t','d','p-original-query','already-consumed','SEND_STARTED')",[]).unwrap();},
            "spooled"=>{let d=Connection::open(&f.d).unwrap();d.execute("INSERT INTO observation_spool VALUES('t','d','p-execute','o',x'7b7d')",[]).unwrap();},
            "component-drift"=>{let d=Connection::open(&f.d).unwrap();d.execute("INSERT INTO send_journal VALUES('t','d','unrelated-query','changed','SEND_STARTED')",[]).unwrap();},
            "exit-drift"=>{std::fs::write(f.registration["exits"]["PURCHASE_D"]["path"].as_str().unwrap(),b"{}").unwrap();},
            "no-c"=>{f.db.execute("DELETE FROM requalification_proofs",[]).unwrap();},
            "old-c"=>{f.db.execute("UPDATE requalification_proofs SET writer_generation=5",[]).unwrap();},
            "expired"=>f.c.now=OLD_END.into(),
            "mapping"=>{f.db.execute("UPDATE attempts SET mapped_digest='foreign'",[]).unwrap();},
            "owner"=>{f.db.execute("UPDATE work_items SET owner='foreign'",[]).unwrap();},
            "reservation"=>{f.db.execute("UPDATE reservations SET confirmed=1",[]).unwrap();},
            "task"=>{f.db.execute("UPDATE query_attempt_tasks SET task_id='foreign'",[]).unwrap();},
            "identity-kind"=>{f.db.execute("UPDATE attempt_identities SET subject_kind='INCIDENT'",[]).unwrap();},
            "execute-purpose"=>{f.db.execute("UPDATE attempts SET purpose='EXECUTE'",[]).unwrap();},_=>unreachable!()
        }assert!(authorize(&f.db,&f.c,"p-original-query").is_err(),"{changed}");
    }
}

#[test]
fn typed_query_d_consumes_same_attempt_once_and_never_uses_ordinary_authority(){
    let f=fixture();let auth=authorize(&f.db,&f.c,"p-original-query").unwrap();
    struct Check<'a>{db:&'a Connection,c:&'a VerifiedContext,n:Cell<usize>}
    impl Authority for Check<'_>{fn recheck(&self,_:&SendGrant)->std::result::Result<(),String>{Err("ORDINARY_QUERY_GRANT_CLOSED".into())}fn recheck_first_send(&self,e:&Value)->std::result::Result<(),String>{self.n.set(self.n.get()+1);recheck(self.db,self.c,e)}}
    struct Sent(usize);impl Transport for Sent{fn once(&mut self,_:&str,_:&Value)->std::result::Result<Value,String>{Err("ORDINARY_TRANSPORT_DENIED".into())}fn once_first_send(&mut self,p:&str,_:&Value,_:&Value)->std::result::Result<Value,String>{assert_eq!(p,"QUERY");self.0+=1;Ok(json!({"knowledge":"CONFIRMED"}))}}
    let a=Check{db:&f.db,c:&f.c,n:Cell::new(0)};let mut t=Sent(0);let mut d=Egress::open(&f.d,6,true).unwrap();
    let first=d.dispatch_first_send_with_clock(&auth,&f.mapping,&a,&mut t,None,&||Ok(NOW.into())).unwrap();assert_eq!(d.dispatch_first_send_with_clock(&auth,&f.mapping,&a,&mut t,None,&||Ok(NOW.into())).unwrap(),first);assert_eq!(t.0,1);assert_eq!(a.n.get(),1);
    let raw=Connection::open(&f.d).unwrap();assert_eq!(raw.query_row("SELECT count(*) FROM send_journal WHERE attempt_id='p-original-query'",[],|r|r.get::<_,i64>(0)).unwrap(),1);
    assert_eq!(raw.query_row("SELECT body FROM first_send_consumption WHERE attempt_id='p-original-query'",[],|r|r.get::<_,Vec<u8>>(0)).unwrap(),canonical(&auth).unwrap());
}

#[test]
fn query_authorization_command_requires_exact_current_work_version() {
    for mismatch in ["revision","reference","extra"] {
        let f=fixture();let mut command=json!({"targetRef":r("p"),"payload":{"operation":"QueryAuthorize","attemptRef":r("p-original-query")},"expectedVersions":{"domain":{"ref":r("d"),"revision":"10"},"work":{"ref":r("p"),"revision":"2"}}});
        match mismatch {"revision"=>command["expectedVersions"]["work"]["revision"]=json!("1"),"reference"=>command["expectedVersions"]["work"]["ref"]=r("foreign"),_=>command["expectedVersions"]["extra"]=json!({"ref":r("foreign"),"revision":"0"})}
        assert!(crate::first_send_policy::execute(&f.db,&f.c,"original-install",&command,&[],&[],&[]).is_err(),"{mismatch} must reject stale/unrelated QUERY read set");
        assert_eq!(f.db.query_row("SELECT count(*) FROM query_first_send_authorizations",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    }
    let f=fixture();let command=json!({"targetRef":r("p"),"payload":{"operation":"QueryAuthorize","attemptRef":r("p-original-query")},"expectedVersions":{"domain":{"ref":r("d"),"revision":"10"},"work":{"ref":r("p"),"revision":"2"}}});
    assert!(crate::first_send_policy::execute(&f.db,&f.c,"original-install",&command,&[],&[],&[]).is_ok());
}
#[path="r21_query_recold.rs"]
mod query_recold_r21;
