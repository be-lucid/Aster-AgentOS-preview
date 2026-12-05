//! r21 independent component reproduction: real Core/D and signed C bytes.
//! The inherited minimal B fixture projects owning column names; consumed-C
//! adoption and OS wait statements remain synthetic, never SDK acceptance.
//! Include as a CHILD of the r20 fixture module, not as a production module.
use super::*;

fn original_ten_second_fixture() -> Fixture {
    let mut f=fixture();f.c.permissions.insert("query-first-send.reauthorize".into());
    // Model a fresh QUERY admitted at :20 with its ORIGINAL :30 ceiling.
    // This is preparation of an isolated component fixture, not an old-case edit.
    let raw:Vec<u8>=f.db.query_row("SELECT body FROM facts WHERE commit_seq=2",[],|r|r.get(0)).unwrap();
    let mut fact:Value=serde_json::from_slice(&raw).unwrap();fact["admittedAt"]=json!(NOW);
    f.db.execute("UPDATE facts SET body=?1 WHERE commit_seq=2",params![canonical(&fact).unwrap()]).unwrap();
    // Remove the unused r20 fixture-only column; the owning obligations table
    // has only tenant/domain/id/work/owner/status/revision.
    f.db.execute_batch("ALTER TABLE obligations DROP COLUMN body; ALTER TABLE attempts ADD COLUMN revision INTEGER DEFAULT 0;").unwrap();
    f
}

fn advance_to_fresh_c7(f:&mut Fixture) {
    f.c.writer_generation=7;f.c.sender_fence=7;f.c.now="2030-01-01T00:00:22.000Z".into();
    f.db.execute("UPDATE domain_state SET writer_generation=7,mode='SERVING',revision=11",[]).unwrap();
    let exited=json!({"version":"recovery-actor-exit-1","role":"D","installationId":"original-install","writerGeneration":"6","pid":"102","instanceNonce":"b".repeat(64),"waitCompleted":true,"profile":"OWNED_PROCESS_TREE"});
    let exit_path=f._dir.path().join("c7-old-d-exit.json");std::fs::write(&exit_path,canonical(&exited).unwrap()).unwrap();
    // A fresh actor may open the same D database; sign its exact current data.
    drop(Egress::open(&f.d,7,true).unwrap());
    let component=crate::requalification::component_snapshot(&crate::requalification::ComponentRegistration{kind:"D".into(),database:f.d.to_string_lossy().into()}).unwrap();
    let mut statement=f.statement.clone();
    statement["basis"]["writerGeneration"]=json!("7");statement["basis"]["configuredSenderFence"]=json!("7");
    statement["newSenderFence"]=json!("7");statement["notBefore"]=json!("2030-01-01T00:00:21.000Z");
    statement["components"]["PURCHASE_D"]=component;statement["exits"]["PURCHASE_D"]=json!(hash_bytes(&canonical(&exited).unwrap()));
    let key=SigningKey::from_bytes(&[9;32]);let digest=hash_bytes(&canonical(&statement).unwrap());
    let mut message=b"agentos-recovery/1\0".to_vec();message.extend(crate::federation_messages::unhex::<32>(&digest).unwrap());
    let envelope=json!({"statement":statement,"signature":hex(&key.sign(&message).to_bytes())});
    let manifest=f._dir.path().join("current-c7.json");std::fs::write(&manifest,canonical(&envelope).unwrap()).unwrap();
    let registration=json!({"manifest_path":manifest,"manifest_sha256":hash_bytes(&canonical(&envelope).unwrap()),"issuer_public_key_hex":hex(&key.verifying_key().to_bytes()),"components":{"PURCHASE_D":{"kind":"D","database":f.d}},"exits":{"PURCHASE_D":{"path":exit_path,"sha256":hash_bytes(&canonical(&exited).unwrap())}}});
    f.db.execute("INSERT INTO requalification_proofs VALUES('t','d','current-c7',7,?1,?2,?3,?4,1)",params![END,digest,canonical(&registration).unwrap(),canonical(&statement).unwrap()]).unwrap();
}

fn archived_envelope(db:&Connection,reference:&str,wanted:&Value)->bool {
    let tables=db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'query_first_send%'").unwrap().query_map([],|r|r.get::<_,String>(0)).unwrap().collect::<std::result::Result<Vec<_>,_>>().unwrap();
    tables.into_iter().any(|name| {
        let columns=db.prepare(&format!("PRAGMA table_info({name})")).unwrap().query_map([],|r|r.get::<_,String>(1)).unwrap().collect::<std::result::Result<Vec<_>,_>>().unwrap();
        if !columns.iter().any(|v|v=="authorization_ref") || !columns.iter().any(|v|v=="body"){return false;}
        let mut stmt=db.prepare(&format!("SELECT body FROM {name} WHERE authorization_ref=?1")).unwrap();
        let found=stmt.query_map(params![reference],|r|r.get::<_,Vec<u8>>(0)).unwrap().any(|raw|raw.ok().and_then(|raw|serde_json::from_slice::<Value>(&raw).ok()).is_some_and(|v|&v==wanted));found
    })
}

fn reauthorize_in_current_scope(f:&Fixture,parent:&Value)->std::result::Result<Value,String> {
    let command=json!({"targetRef":r("p"),"payload":{"operation":"QueryReauthorize","attemptRef":r("p-original-query"),"previousAuthorizationRef":parent["authorizationRef"]},"expectedVersions":{"domain":{"ref":r("d"),"revision":"11"},"work":{"ref":r("p"),"revision":"2"}}});
    crate::first_send_policy::execute(&f.db,&f.c,"original-install",&command,&[],&[],&[])
}

#[test]
fn r21_query_recold_new_c_appends_head_and_old_grant_becomes_unusable_without_new_deadline() {
    let mut f=original_ten_second_fixture();let first=authorize(&f.db,&f.c,"p-original-query").unwrap();
    advance_to_fresh_c7(&mut f);
    let next=reauthorize_in_current_scope(&f,&first).expect("fresh C7 signed D absence must permit a NEW HEAD of the SAME still-unconsumed QUERY");
    assert_eq!(next["headRevision"],"2");assert_eq!(next["grant"]["sender_fence"],7);
    assert_eq!(next["grant"]["not_after"],OLD_END);assert_eq!(next["scope"]["queryTask"],first["scope"]["queryTask"]);
    assert_eq!(next["originalBindingRef"],first["originalBindingRef"]);assert_eq!(next["scope"]["originalGrantDigest"],first["scope"]["originalGrantDigest"]);
    assert_ne!(next["currentRecoveryProofDigest"],first["currentRecoveryProofDigest"]);
    assert!(archived_envelope(&f.db,first["authorizationRef"].as_str().unwrap(),&first),"previous immutable authorization must remain evidence");
    assert_eq!(stored(&f.db,&f.c,"p-original-query").unwrap(),next);
    assert!(recheck(&f.db,&f.c,&first).is_err(),"old head may not consume in a new writer");
    assert!(recheck(&f.db,&f.c,&next).is_ok());
    assert!(authorize(&f.db,&f.c,"p-original-query").is_err(),"same C must not append another capability");
    assert!(reauthorize_in_current_scope(&f,&first).is_err(),"finite cap2 must not append a third capability");
    assert_eq!(serde_json::from_slice::<Value>(&f.db.query_row("SELECT send_grant FROM attempts WHERE attempt_id='p-original-query'",[],|r|r.get::<_,Vec<u8>>(0)).unwrap()).unwrap(),f.old);
    assert_eq!(f.db.query_row("SELECT count(*) FROM query_attempt_tasks",[],|r|r.get::<_,i64>(0)).unwrap(),1);
    assert_eq!(f.db.query_row("SELECT maximum,confirmed,finality FROM reservations",[],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?))).unwrap(),(2,0,0));
    let tables=f.db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'query_first_send%'").unwrap().query_map([],|r|r.get::<_,String>(0)).unwrap().collect::<std::result::Result<Vec<_>,_>>().unwrap();
    for table in tables {
        if f.db.query_row(&format!("SELECT count(*) FROM {table}"),[],|r|r.get::<_,i64>(0)).unwrap()==0{continue;}
        assert!(f.db.execute(&format!("UPDATE {table} SET tenant_id=tenant_id"),[]).is_err(),"populated {table} must remain append-only");
        assert!(f.db.execute(&format!("DELETE FROM {table}"),[]).is_err(),"populated {table} must retain its original rows");
    }
}

#[test]
fn r21_query_recold_spent_or_expired_original_never_gets_another_head() {
    for changed in ["consumed","spooled","expired","revoked-owner","wrong-current-c","revoked-new-cap"] {
        let mut f=original_ten_second_fixture();let first=authorize(&f.db,&f.c,"p-original-query").unwrap();
        if changed=="consumed"{Connection::open(&f.d).unwrap().execute("INSERT INTO send_journal VALUES('t','d','p-original-query',?1,'SEND_STARTED')",params![first["authorizationRef"].as_str().unwrap()]).unwrap();}
        if changed=="spooled"{let d=Connection::open(&f.d).unwrap();d.execute("INSERT INTO send_journal VALUES('t','d','p-original-query',?1,'SEND_STARTED')",params![first["authorizationRef"].as_str().unwrap()]).unwrap();d.execute("INSERT INTO observation_spool VALUES('t','d','p-original-query','original-query-observation',x'7b7d')",[]).unwrap();}
        advance_to_fresh_c7(&mut f);
        match changed {
            "expired"=>f.c.now=OLD_END.into(),
            "revoked-owner"=>{f.db.execute("UPDATE work_items SET owner='foreign'",[]).unwrap();},
            "wrong-current-c"=>{f.db.execute("UPDATE requalification_proofs SET consumed=0 WHERE writer_generation=7",[]).unwrap();},_=>{}
        }
        if changed=="revoked-new-cap"{f.c.permissions.remove("query-first-send.reauthorize");}
        assert!(reauthorize_in_current_scope(&f,&first).is_err(),"{changed}");
        assert_eq!(stored(&f.db,&f.c,"p-original-query").unwrap(),first,"rejection must retain the original head");
        assert!(archived_envelope(&f.db,first["authorizationRef"].as_str().unwrap(),&first));
    }
}

#[test]
fn r21_query_recold_d_rejects_old_head_and_consumes_new_head_exactly_once() {
    let mut f=original_ten_second_fixture();let first=authorize(&f.db,&f.c,"p-original-query").unwrap();
    advance_to_fresh_c7(&mut f);let next=reauthorize_in_current_scope(&f,&first).expect("new current-C head needed");
    struct Check<'a>{db:&'a Connection,c:&'a VerifiedContext}
    impl Authority for Check<'_>{fn recheck(&self,_:&SendGrant)->std::result::Result<(),String>{Err("ORDINARY_DENIED".into())}fn recheck_first_send(&self,a:&Value)->std::result::Result<(),String>{recheck(self.db,self.c,a)}}
    struct Sent(usize);impl Transport for Sent{fn once(&mut self,_:&str,_:&Value)->std::result::Result<Value,String>{Err("ORDINARY_DENIED".into())}fn once_first_send(&mut self,p:&str,_:&Value,_:&Value)->std::result::Result<Value,String>{assert_eq!(p,"QUERY");self.0+=1;Ok(json!({"knowledge":"CONFIRMED"}))}}
    let a=Check{db:&f.db,c:&f.c};let mut d=Egress::open(&f.d,7,true).unwrap();let mut sent=Sent(0);
    assert!(d.dispatch_first_send_with_clock(&first,&f.mapping,&a,&mut sent,None,&||Ok(f.c.now.clone())).is_err());assert_eq!(sent.0,0);
    let observed=d.dispatch_first_send_with_clock(&next,&f.mapping,&a,&mut sent,None,&||Ok(f.c.now.clone())).unwrap();
    assert_eq!(d.dispatch_first_send_with_clock(&next,&f.mapping,&a,&mut sent,None,&||Ok(f.c.now.clone())).unwrap(),observed);
    assert!(d.dispatch_first_send_with_clock(&first,&f.mapping,&a,&mut sent,None,&||Ok(f.c.now.clone())).is_err());assert_eq!(sent.0,1);
    let db=Connection::open(&f.d).unwrap();assert_eq!(db.query_row("SELECT count(*) FROM send_journal WHERE attempt_id='p-original-query'",[],|r|r.get::<_,i64>(0)).unwrap(),1);
    assert_eq!(db.query_row("SELECT body FROM first_send_consumption WHERE attempt_id='p-original-query'",[],|r|r.get::<_,Vec<u8>>(0)).unwrap(),canonical(&next).unwrap());
}

#[path="query_window_native_controls.rs"] mod query_window_typed_15s;
