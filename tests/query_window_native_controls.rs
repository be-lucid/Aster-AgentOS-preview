//! Child of r21_query_recold: original real Core/D fixture, signed local C.
//! No SDK, Source, process death or OS certification is inferred.
use super::*;
const FIFTEEN_END:&str="2030-01-01T00:00:35.000Z";
fn original_fifteen_second_fixture()->Fixture {
    let mut f=original_ten_second_fixture();
    f.old["not_after"]=json!(FIFTEEN_END);f.c.send_not_after=FIFTEEN_END.into();
    f.db.execute("UPDATE attempts SET send_grant=?1 WHERE attempt_id='p-original-query'",params![canonical(&f.old).unwrap()]).unwrap();
    f
}
#[test]
fn query_window_15_head1_and_successor_retain_original_expiry_beyond_ten_seconds() {
    let mut f=original_fifteen_second_fixture();
    f.c.now="2030-01-01T00:00:31.000Z".into();
    let first=authorize(&f.db,&f.c,"p-original-query").expect("valid original QUERY at +11s must not inherit legacy ten-second ceiling");
    assert_eq!(first["grant"]["not_after"],FIFTEEN_END);assert_eq!(first["headRevision"],"1");
    advance_to_fresh_c7(&mut f);f.c.now="2030-01-01T00:00:32.000Z".into();
    // A later/current Host horizon is not authority to replace the old expiry.
    f.c.send_not_after="2030-01-01T00:00:47.000Z".into();
    let next=reauthorize_in_current_scope(&f,&first).unwrap();
    assert_eq!(next["headRevision"],"2");assert_eq!(next["grant"]["not_after"],FIFTEEN_END);
    assert_eq!(next["scope"]["originalGrantDigest"],first["scope"]["originalGrantDigest"]);
    assert_eq!(next["scope"]["queryTask"],first["scope"]["queryTask"]);
    assert_eq!(next["originalBindingRef"],first["originalBindingRef"]);
    assert!(archived_envelope(&f.db,first["authorizationRef"].as_str().unwrap(),&first));
    assert!(recheck(&f.db,&f.c,&first).is_err());assert!(recheck(&f.db,&f.c,&next).is_ok());
    assert_eq!(serde_json::from_slice::<Value>(&f.db.query_row("SELECT send_grant FROM attempts WHERE attempt_id='p-original-query'",[],|r|r.get::<_,Vec<u8>>(0)).unwrap()).unwrap(),f.old);
    assert_eq!(f.db.query_row("SELECT maximum,confirmed,finality FROM reservations",[],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?))).unwrap(),(2,0,0));
    assert_eq!(f.db.query_row("SELECT count(*) FROM query_attempt_tasks",[],|r|r.get::<_,i64>(0)).unwrap(),1);
}
#[test]
fn query_window_15_exact_expiry_blocks_both_new_heads_and_typed_d_without_send() {
    let mut f=original_fifteen_second_fixture();let first=authorize(&f.db,&f.c,"p-original-query").unwrap();
    advance_to_fresh_c7(&mut f);let next=reauthorize_in_current_scope(&f,&first).unwrap();
    f.c.now=FIFTEEN_END.into();f.c.send_not_after="2030-01-01T00:00:50.000Z".into();
    assert!(recheck(&f.db,&f.c,&next).is_err());assert!(reauthorize_in_current_scope(&f,&first).is_err());
    struct Check<'a>{db:&'a Connection,c:&'a VerifiedContext}
    impl Authority for Check<'_>{fn recheck(&self,_:&SendGrant)->std::result::Result<(),String>{Err("ORDINARY_DENIED".into())}fn recheck_first_send(&self,e:&Value)->std::result::Result<(),String>{recheck(self.db,self.c,e)}}
    struct Sent(usize);impl Transport for Sent{fn once(&mut self,_:&str,_:&Value)->std::result::Result<Value,String>{panic!("ordinary path must not run")}
        fn once_first_send(&mut self,_:&str,_:&Value,_:&Value)->std::result::Result<Value,String>{self.0+=1;Ok(json!({}))}}
    let mut d=Egress::open(&f.d,7,true).unwrap();let a=Check{db:&f.db,c:&f.c};let mut sent=Sent(0);
    assert!(d.dispatch_first_send_with_clock(&next,&f.mapping,&a,&mut sent,None,&||Ok(FIFTEEN_END.into())).is_err());assert_eq!(sent.0,0);
    assert_eq!(Connection::open(&f.d).unwrap().query_row("SELECT count(*) FROM send_journal WHERE attempt_id='p-original-query'",[],|r|r.get::<_,i64>(0)).unwrap(),0);
}
#[test]
fn query_window_15_typed_d_consumes_current_same_attempt_once_at_14_999s() {
    let mut f=original_fifteen_second_fixture();let first=authorize(&f.db,&f.c,"p-original-query").unwrap();
    advance_to_fresh_c7(&mut f);let next=reauthorize_in_current_scope(&f,&first).unwrap();
    f.c.now="2030-01-01T00:00:34.999Z".into();
    struct Check<'a>{db:&'a Connection,c:&'a VerifiedContext}
    impl Authority for Check<'_>{fn recheck(&self,_:&SendGrant)->std::result::Result<(),String>{Err("ORDINARY_DENIED".into())}fn recheck_first_send(&self,e:&Value)->std::result::Result<(),String>{recheck(self.db,self.c,e)}}
    struct Sent(usize);impl Transport for Sent{fn once(&mut self,_:&str,_:&Value)->std::result::Result<Value,String>{panic!("ordinary path must not run")}
        fn once_first_send(&mut self,p:&str,_:&Value,_:&Value)->std::result::Result<Value,String>{assert_eq!(p,"QUERY");self.0+=1;Ok(json!({"knowledge":"CONFIRMED"}))}}
    let mut d=Egress::open(&f.d,7,true).unwrap();let a=Check{db:&f.db,c:&f.c};let mut sent=Sent(0);
    assert!(d.dispatch_first_send_with_clock(&first,&f.mapping,&a,&mut sent,None,&||Ok(f.c.now.clone())).is_err());
    let observed=d.dispatch_first_send_with_clock(&next,&f.mapping,&a,&mut sent,None,&||Ok(f.c.now.clone())).unwrap();
    assert_eq!(d.dispatch_first_send_with_clock(&next,&f.mapping,&a,&mut sent,None,&||Ok(f.c.now.clone())).unwrap(),observed);assert_eq!(sent.0,1);
    let raw=Connection::open(&f.d).unwrap();
    assert_eq!(raw.query_row("SELECT body FROM first_send_consumption WHERE attempt_id='p-original-query'",[],|r|r.get::<_,Vec<u8>>(0)).unwrap(),canonical(&next).unwrap());
}
#[test]
fn query_window_15_never_promotes_execute_incident_or_changed_original_identity() {
    for changed in ["execute","incident","mapping","owner","binding-expired","context-too-short","no-permission"] {
        let mut f=original_fifteen_second_fixture();
        match changed {
            "execute"=>{f.db.execute("UPDATE attempts SET purpose='EXECUTE'",[]).unwrap();},
            "incident"=>{f.db.execute("UPDATE attempt_identities SET subject_kind='INCIDENT'",[]).unwrap();},
            "mapping"=>{f.db.execute("UPDATE attempts SET mapped_digest='forged'",[]).unwrap();},
            "owner"=>{f.db.execute("UPDATE work_items SET owner='foreign'",[]).unwrap();},
            "binding-expired"=>{f.db.execute("UPDATE recovery_bindings SET expires_at=?1",[NOW]).unwrap();},
            "context-too-short"=>f.c.send_not_after=OLD_END.into(),
            "no-permission"=>{f.c.permissions.remove("query-first-send.authorize");},_=>unreachable!()
        }
        assert!(authorize(&f.db,&f.c,"p-original-query").is_err(),"{changed}");
        assert_eq!(f.db.query_row("SELECT count(*) FROM query_first_send_authorizations",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    }
}
#[test]
fn query_window_legacy_original_ten_second_grant_cannot_be_extended_by_new_context() {
    let mut f=original_ten_second_fixture();f.c.send_not_after=FIFTEEN_END.into();
    let first=authorize(&f.db,&f.c,"p-original-query").unwrap();assert_eq!(first["grant"]["not_after"],OLD_END);
    advance_to_fresh_c7(&mut f);let next=reauthorize_in_current_scope(&f,&first).unwrap();
    assert_eq!(next["grant"]["not_after"],OLD_END);
    f.c.now=OLD_END.into();assert!(recheck(&f.db,&f.c,&next).is_err());
    assert_eq!(f.db.query_row("SELECT send_grant FROM attempts WHERE attempt_id='p-original-query'",[],|r|r.get::<_,Vec<u8>>(0)).unwrap(),canonical(&f.old).unwrap());
}
