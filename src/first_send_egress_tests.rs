//! First five written before the typed implementation; later cases extend it.
//! Native execution belongs to the parent's serial integration check.
use super::*;
use std::cell::Cell;

const NOW: &str = "2026-11-19T01:00:00.000Z";
fn envelope(mapping: &Value) -> Value {
    let grant = json!({"tenant":"t","domain":"d","attempt_id":"original-attempt","subject_id":"action",
        "purpose":"EXECUTE","sender_fence":4,"mapped_request_digest":hash_bytes(&canonical(mapping).unwrap()),
        "not_after":"2026-11-19T01:01:00.000Z"});
    let reference = |id| json!({"tenantId":"t","authorityDomain":"d","objectId":id});
    let mut value = json!({"kind":"UNCONSUMED_FIRST_SEND","authorizationRef":hash_bytes(&canonical(&grant).unwrap()),"grant":grant,
        "originalBindingRef":reference("old"),"executionBindingRef":reference("new"),"takeoverRef":reference("takeover"),
        "currentRecoveryProofDigest":"1".repeat(64),"targetQualificationDigest":"2".repeat(64),
        "sdkStartWitnessDigest":"3".repeat(64),"currentReadSetDigest":"4".repeat(64),"headRevision":"1",
        "scope":{"tenant":"t","domain":"d","rootAttemptId":"original-attempt","oldAttemptId":"original-attempt",
            "actionId":"action","oldMappingDigest":hash_bytes(&canonical(mapping).unwrap()),"originalBindingId":"old",
            "oldSenderFence":"3","senderFence":"4","authorizationHeadRevision":"0","businessKey":"business",
            "currentRecoveryProofDigest":"1".repeat(64),"businessNotAfter":"2026-11-19T02:00:00.000Z"}});
    value["authorizationDigest"] = json!(hash_bytes(&canonical(&value).unwrap())); value
}
fn mapping() -> Value {json!({"sourceFence":"3","businessKey":"business","providerIdempotencyKey":"unchanged","parameters":{"quantity":"1"}})}
struct Allowed { typed:Cell<usize>, ordinary:Cell<usize> }
impl Authority for Allowed {
    fn recheck(&self,_:&SendGrant)->Result<()> {self.ordinary.set(self.ordinary.get()+1);Err("ORDINARY_DENIED".into())}
    fn recheck_first_send(&self,_:&Value)->Result<()> {self.typed.set(self.typed.get()+1);Ok(())}
}
struct Sent { count:usize, envelope:Value, mapping:Value }
impl Transport for Sent {
    fn once(&mut self,_:&str,_:&Value)->Result<Value>{Err("ORDINARY_TRANSPORT_DENIED".into())}
    fn once_first_send(&mut self,_:&str,mapping:&Value,envelope:&Value)->Result<Value>{
        self.count+=1;self.envelope=envelope.clone();self.mapping=mapping.clone();Ok(json!({"receipt":"original"}))
    }
}
fn authority()->Allowed{Allowed{typed:Cell::new(0),ordinary:Cell::new(0)}}
fn transport()->Sent{Sent{count:0,envelope:Value::Null,mapping:Value::Null}}
fn send(d:&mut Egress,e:&Value,m:&Value,a:&dyn Authority,t:&mut dyn Transport,fault:Option<&str>)->Result<Value>{
    d.dispatch_first_send_with_clock(e,m,a,t,fault,&||Ok(NOW.into()))
}
#[test] fn typed_original_attempt_uses_actual_fence_without_rewriting_mapping_and_replays_once(){
    let dir=tempfile::tempdir().unwrap();let mut d=Egress::open(&dir.path().join("d.db"),4,true).unwrap();
    let m=mapping();let e=envelope(&m);let a=authority();let mut t=transport();
    let first=send(&mut d,&e,&m,&a,&mut t,None).unwrap();
    assert_eq!(send(&mut d,&e,&m,&a,&mut t,None).unwrap(),first);
    assert_eq!(t.count,1);assert_eq!(t.mapping,m);assert_eq!(t.envelope,e);assert_eq!(a.typed.get(),1);assert_eq!(a.ordinary.get(),0);
    assert_eq!(d.db.query_row("SELECT count(*) FROM send_journal WHERE attempt_id='original-attempt'",[],|r|r.get::<_,i64>(0)).unwrap(),1);
}
#[test] fn ordinary_authority_cannot_implicitly_allow_typed_send(){
    struct Ordinary;impl Authority for Ordinary{fn recheck(&self,_:&SendGrant)->Result<()>{Ok(())}}
    let dir=tempfile::tempdir().unwrap();let mut d=Egress::open(&dir.path().join("d.db"),4,true).unwrap();let m=mapping();let mut t=transport();
    assert_eq!(send(&mut d,&envelope(&m),&m,&Ordinary,&mut t,None).unwrap_err(),"FIRST_SEND_AUTHORITY_REQUIRED");assert_eq!(t.count,0);
}
#[test] fn consumed_first_send_returns_possible_and_cannot_be_reauthorized_or_resent(){
    let dir=tempfile::tempdir().unwrap();let path=dir.path().join("d.db");let m=mapping();let e=envelope(&m);let a=authority();let mut t=transport();
    {let mut d=Egress::open(&path,4,true).unwrap();assert_eq!(send(&mut d,&e,&m,&a,&mut t,Some("after_send_started")).unwrap_err(),"INJECTED_AFTER_SEND_STARTED");}
    let mut d=Egress::open(&path,4,true).unwrap();assert_eq!(send(&mut d,&e,&m,&a,&mut t,None).unwrap()["knowledge"],"POSSIBLE");assert_eq!(t.count,0);
    let mut changed=e.clone();changed["sdkStartWitnessDigest"]=json!("5".repeat(64));changed.as_object_mut().unwrap().remove("authorizationDigest");changed["authorizationDigest"]=json!(hash_bytes(&canonical(&changed).unwrap()));
    assert_eq!(send(&mut d,&changed,&m,&a,&mut t,None).unwrap_err(),"FIRST_SEND_IDENTITY_CONFLICT");assert_eq!(t.count,0);
}
#[test] fn wrong_fence_expired_or_mutated_envelope_never_consumes(){
    let dir=tempfile::tempdir().unwrap();let mut d=Egress::open(&dir.path().join("d.db"),5,true).unwrap();let m=mapping();let a=authority();let mut t=transport();
    assert_eq!(send(&mut d,&envelope(&m),&m,&a,&mut t,None).unwrap_err(),"SENDER_FENCED");
    let mut broken=envelope(&m);broken["grant"]["purpose"]=json!("QUERY");assert!(send(&mut d,&broken,&m,&a,&mut t,None).is_err());
    assert_eq!(d.db.query_row("SELECT count(*) FROM send_journal",[],|r|r.get::<_,i64>(0)).unwrap(),0);assert_eq!(t.count,0);
}
#[test] fn ordinary_send_grant_stays_closed_and_cannot_trigger_typed_recheck(){
    let m=mapping();let e=envelope(&m);assert!(serde_json::from_value::<SendGrant>(e.clone()).is_err());
    let dir=tempfile::tempdir().unwrap();let mut d=Egress::open(&dir.path().join("d.db"),4,true).unwrap();let a=authority();let mut t=transport();let g=serde_json::from_value(e["grant"].clone()).unwrap();
    assert_eq!(d.dispatch_with_clock(&g,&m,&a,&mut t,None,&||Ok(NOW.into())).unwrap_err(),"ORDINARY_DENIED");assert_eq!(a.typed.get(),0);assert_eq!(t.count,0);
}
#[test] fn existing_ordinary_send_started_is_never_overwritten_by_a_typed_token(){
    let dir=tempfile::tempdir().unwrap();let mut d=Egress::open(&dir.path().join("d.db"),4,true).unwrap();let m=mapping();let e=envelope(&m);let a=authority();let mut t=transport();
    d.db.execute("INSERT INTO send_journal VALUES('t','d','original-attempt',?1,'SEND_STARTED')",params![e["authorizationRef"].as_str().unwrap()]).unwrap();
    assert_eq!(send(&mut d,&e,&m,&a,&mut t,None).unwrap_err(),"FIRST_SEND_IDENTITY_CONFLICT");
    assert_eq!(d.db.query_row("SELECT count(*) FROM first_send_consumption",[],|r|r.get::<_,i64>(0)).unwrap(),0);assert_eq!(t.count,0);
}
#[test] fn expired_authorization_cannot_consume_even_when_b_recheck_allows(){
    let dir=tempfile::tempdir().unwrap();let mut d=Egress::open(&dir.path().join("d.db"),4,true).unwrap();let m=mapping();let a=authority();let mut t=transport();
    let mut e=envelope(&m);e["grant"]["not_after"]=json!(NOW);resign(&mut e);
    assert_eq!(send(&mut d,&e,&m,&a,&mut t,None).unwrap_err(),"SEND_GRANT_EXPIRED");
    assert_eq!(d.db.query_row("SELECT count(*) FROM send_journal",[],|r|r.get::<_,i64>(0)).unwrap(),0);assert_eq!(t.count,0);
}
fn resign(e:&mut Value){
    e["authorizationRef"]=json!(hash_bytes(&canonical(&e["grant"]).unwrap()));
    e.as_object_mut().unwrap().remove("authorizationDigest");e["authorizationDigest"]=json!(hash_bytes(&canonical(e).unwrap()));
}
#[test] fn self_consistent_hashes_do_not_make_spliced_scope_refs_or_heads_valid(){
    let m=mapping();let original=envelope(&m);
    let changes=[("attempt",json!("different")),("scopeFence",json!("5")),("head",json!("2")),("binding",json!("wrong")),("extra",json!(true))];
    for (kind,value) in changes {
        let dir=tempfile::tempdir().unwrap();let mut d=Egress::open(&dir.path().join("d.db"),4,true).unwrap();let mut e=original.clone();
        match kind {"attempt"=>e["scope"]["rootAttemptId"]=value,"scopeFence"=>e["scope"]["senderFence"]=value,
            "head"=>e["headRevision"]=value,"binding"=>e["originalBindingRef"]["objectId"]=value,_=>e["extra"]=value};
        resign(&mut e);let a=authority();let mut t=transport();assert!(send(&mut d,&e,&m,&a,&mut t,None).is_err(),"{kind}");
        assert_eq!(a.typed.get(),0);assert_eq!(t.count,0);
    }
}
#[test] fn current_b_denial_is_checked_before_send_started(){
    struct Revoked;impl Authority for Revoked{
        fn recheck(&self,_:&SendGrant)->Result<()>{Ok(())}
        fn recheck_first_send(&self,_:&Value)->Result<()>{Err("CURRENT_B_REVOKED".into())}
    }
    let dir=tempfile::tempdir().unwrap();let mut d=Egress::open(&dir.path().join("d.db"),4,true).unwrap();let m=mapping();let mut t=transport();
    assert_eq!(send(&mut d,&envelope(&m),&m,&Revoked,&mut t,None).unwrap_err(),"CURRENT_B_REVOKED");
    assert_eq!(d.db.query_row("SELECT count(*) FROM send_journal",[],|r|r.get::<_,i64>(0)).unwrap(),0);assert_eq!(t.count,0);
}
#[test] fn before_consume_cut_still_fences_original_mapping(){
    struct CutAtConsume;impl Authority for CutAtConsume{
        fn recheck(&self,_:&SendGrant)->Result<()>{Err("NO_ORDINARY".into())}
        fn recheck_first_send(&self,_:&Value)->Result<()>{Ok(())}
        fn control_at(&self,boundary:&str,install:&mut dyn FnMut(&Cut)->Result<Value>)->Result<()>{
            if boundary=="beforeConsume"{install(&Cut{tenant:"t".into(),domain:"d".into(),work:"w".into(),cut_id:"c".into(),epoch:"2".into()})?;}Ok(())
        }
    }
    let dir=tempfile::tempdir().unwrap();let mut d=Egress::open(&dir.path().join("d.db"),4,true).unwrap();let mut m=mapping();m["executionGuard"]=json!({"work":"w","epoch":"1","dependencyDigest":"a".repeat(64)});let mut t=transport();
    assert_eq!(send(&mut d,&envelope(&m),&m,&CutAtConsume,&mut t,None).unwrap_err(),"EXECUTION_BARRIER");
    assert_eq!(d.db.query_row("SELECT count(*) FROM send_journal",[],|r|r.get::<_,i64>(0)).unwrap(),0);assert_eq!(t.count,0);
}
#[test] fn transport_must_explicitly_implement_typed_call_without_ordinary_fallback(){
    struct OrdinaryTransport{count:usize}impl Transport for OrdinaryTransport{fn once(&mut self,_:&str,_:&Value)->Result<Value>{self.count+=1;Ok(json!({}))}}
    let dir=tempfile::tempdir().unwrap();let mut d=Egress::open(&dir.path().join("d.db"),4,true).unwrap();let m=mapping();let a=authority();let mut t=OrdinaryTransport{count:0};
    let observation=send(&mut d,&envelope(&m),&m,&a,&mut t,None).unwrap();assert_eq!(observation["knowledge"],"POSSIBLE");
    assert_eq!(observation["transportError"],"FIRST_SEND_TRANSPORT_REQUIRED");assert_eq!(t.count,0);
}
