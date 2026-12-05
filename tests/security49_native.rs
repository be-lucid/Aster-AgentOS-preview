//! Security regressions exercise public storage reads and the real shared-host binary.
mod support;
use agentos_kernel::{Store, authority::WorkAuthorization, egress::SendGrant,
    protocol::{canonical,hash_bytes}, shared_authority::*, shared_protocol::*};
use serde_json::{Value,json};
use std::{io::{BufRead,BufReader,Read,Write},net::TcpStream,process::{Child,Command,Stdio},time::{Duration,Instant}};
use support::*;

fn storage() -> (tempfile::TempDir,Store) {
    let dir=tempfile::tempdir().unwrap();
    let mut b=Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap_development("t","d","scope","MODEL","TEST_UNITS",100).unwrap();
    assert_eq!(grant(&mut b,"grant","g","0")["status"],"COMMITTED");
    assert_eq!(accept(&mut b,"accept","w","g")["status"],"COMMITTED");
    let mut owner=context(&b);owner.permissions.insert("run.bind".into());
    let v=json!({"domain":{"ref":r("d"),"revision":"0"},"work":{"ref":r("w"),"revision":"0"},"contract":{"ref":r("contract:w:0"),"revision":"0"}});
    let body=json!({"workRef":r("w"),"runId":"run","deploymentRef":r("synthetic-deployment"),"scope":{"allowedRefs":[],"purposes":[]},"capabilityRequirements":[],"executionIntent":{"kind":"START"}});
    assert_eq!(b.submit(&wire("bind","BindRun",body,v),&owner,None).unwrap()["status"],"COMMITTED");
    (dir,b)
}
#[test]
fn same_domain_stranger_cannot_read_work_binding_or_allocation() {
    let (_dir,b)=storage();let mut stranger=context(&b);stranger.principal="stranger".into();
    stranger.permissions=["work.read".into()].into();
    assert!(b.runtime_binding_snapshot(&stranger,"run:0").is_err(),"same-domain identity exposed another owner's binding");
    assert!(b.allocation_snapshot(&stranger,"w:MODEL:TEST_UNITS").is_err(),"same-domain identity exposed another owner's allocation");
    assert!(b.obligation_snapshot(&stranger,"owner:w").is_err(),"same-domain identity exposed another owner's obligation");
}
#[test]
fn work_read_delegation_is_work_revision_permission_and_time_bound() {
    let (_dir,b)=storage();let mut reader=context(&b);reader.principal="reader".into();reader.permissions=["work.read".into()].into();
    reader.work_authorizations.push(WorkAuthorization{principal:"reader".into(),owner:"owner".into(),work_id:"w".into(),contract_revision:0,permissions:["work.read".into()].into(),not_after:"2026-10-29T00:01:00.000Z".into()});
    assert!(b.runtime_binding_snapshot(&reader,"run:0").is_ok());
    assert!(b.allocation_snapshot(&reader,"w:MODEL:TEST_UNITS").is_ok());
    assert!(b.obligation_snapshot(&reader,"owner:w").is_ok());
    for fault in ["expired","revision","work","owner","permission","inactive-owner"] {
        let mut bad=reader.clone();let g=&mut bad.work_authorizations[0];
        match fault {"expired"=>g.not_after=bad.now.clone(),"revision"=>g.contract_revision=1,"work"=>g.work_id="other-work".into(),"owner"=>g.owner="impostor".into(),"permission"=>g.permissions.clear(),_=>bad.active_principals.clear()};
        assert!(b.runtime_binding_snapshot(&bad,"run:0").is_err(),"invalid delegation accepted: {fault}");
        assert!(b.allocation_snapshot(&bad,"w:MODEL:TEST_UNITS").is_err(),"invalid allocation delegation accepted: {fault}");
        assert!(b.obligation_snapshot(&bad,"owner:w").is_err(),"invalid obligation delegation accepted: {fault}");
    }
}
#[test]
fn explicit_full_domain_read_is_distinct_from_ordinary_read() {
    let (_dir,b)=storage();let mut auditor=context(&b);auditor.principal="auditor".into();auditor.permissions=["work.read.all".into()].into();
    assert!(b.runtime_binding_snapshot(&auditor,"run:0").is_ok());
    assert!(b.allocation_snapshot(&auditor,"w:MODEL:TEST_UNITS").is_ok());
    auditor.can_read_results=false;
    assert!(b.runtime_binding_snapshot(&auditor,"run:0").is_err());
    assert!(b.allocation_snapshot(&auditor,"w:MODEL:TEST_UNITS").is_err());
}

fn cfg(issuer:&str,seed:u8)->SharedConfiguration {SharedConfiguration{issuer:issuer.into(),tenant:"t".into(),scope:"synthetic-procurement-v1".into(),account:"p3-test-account".into(),secret:[seed;32]}}
fn claim_spec()->SharedClaim {
    let p=json!({"organizationId":"org","requisitionId":"req","approvedBatchId":"batch","supplierId":"supplier","lineItems":[{"itemId":"item","quantity":"1","unitPriceMinor":"8"}],"totalMinor":"8","currency":"TEST_CNY_FEN","expectedRequisitionRevision":"1"});
    SharedClaim{identity:SharedIdentity{tenant:"t".into(),business_scope:"synthetic-procurement-v1".into(),source_account:"p3-test-account".into(),stable_business_identity:agentos_kernel::source::business_identity(&p).unwrap(),authorized_occurrence:"batch".into()},action_ref:json!({"tenantId":"t","authorityDomain":"alpha","objectId":"action"}),holder_domain:"alpha".into(),holder_installation:"a".repeat(32),holder_epoch:1,parameters:p.clone(),semantic_digest:hash_bytes(&canonical(&p).unwrap()),owner_ref:json!({"tenantId":"t","authorityDomain":"alpha","objectId":"owner"})}
}
fn live_fixture(dir:&std::path::Path)->(ClaimAuthority,ConditionalSource,SignedFact<ClaimReceipt>) {
    let now=agentos_kernel::host::utc_now().unwrap();
    let pin=SharedPin{issuer:"q".into(),installation_id:"".into(),public_key:agentos_kernel::federation_messages::hex(&ed25519_dalek::SigningKey::from_bytes(&[1;32]).verifying_key().to_bytes())};
    let mut s=ConditionalSource::open(&dir.join("s.db"),cfg("s",2),pin,true).unwrap();
    let mut q=ClaimAuthority::open(&dir.join("q.db"),cfg("q",1),s.pin(),true).unwrap();s.enroll_q(q.pin()).unwrap();
    s.register_fixture(&claim_spec().identity,&claim_spec().parameters).unwrap();
    let offer=q.acquire("alpha","acquire",&claim_spec(),&now,None).unwrap();
    let proof=s.install("admin","install",&offer,None).unwrap();q.observe("verifier","observe",&proof,&now,None).unwrap();
    let permit=q.permit(&offer.body.claim_id,&now).unwrap();(q,s,permit)
}
fn fixture(dir:&std::path::Path)->(SharedPin,SharedPin,SignedFact<ClaimReceipt>) {
    let (q,s,p)=live_fixture(dir);(q.pin(),s.pin(),p)
}
fn config(path:&std::path::Path,role:&str,counterpart:&SharedPin){
    let credentials=[("legitimate","a".repeat(32)),("stranger","b".repeat(32))].map(|(token,installation)|json!({"tokenHash":hash_bytes(token.as_bytes()),"principal":token,"role":"DOMAIN_GATEWAY","domain":"alpha","installationId":installation}));
    std::fs::write(path,canonical(&json!({"issuer":if role=="Q"{"q"}else{"s"},"tenant":"t","scope":"synthetic-procurement-v1","account":"p3-test-account","secretHex":if role=="Q"{"01".repeat(32)}else{"02".repeat(32)},"role":role,"counterpart":counterpart,"credentials":credentials})).unwrap()).unwrap();
}
struct Host(Child);
impl Drop for Host{fn drop(&mut self){let _=self.0.kill();let _=self.0.wait();}}
fn host(db:&std::path::Path,config:&std::path::Path,http:bool)->Host {
    let mut command=Command::new(env!("CARGO_BIN_EXE_shared-host"));command.arg(db).arg(config).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());if http{command.arg("--listen-loopback=0");}Host(command.spawn().unwrap())
}
fn rpc(host:&mut Host,token:&str,method:&str,args:Value)->Value {
    let data=canonical(&json!({"token":token,"method":method,"args":args})).unwrap();let input=host.0.stdin.as_mut().unwrap();input.write_all(&data).unwrap();input.write_all(b"\n").unwrap();input.flush().unwrap();
    let mut line=String::new();BufReader::new(host.0.stdout.as_mut().unwrap()).read_line(&mut line).unwrap();serde_json::from_str(&line).unwrap()
}
#[test]
fn q_permit_rejects_another_installation_in_the_same_domain() {
    let dir=tempfile::tempdir().unwrap();let (q,_s,permit)=live_fixture(dir.path());let now=agentos_kernel::host::utc_now().unwrap();
    assert!(q.permit_for_installation("alpha",&"b".repeat(32),&permit.body.claim_id,&now).is_err());
    assert!(q.permit_for_installation("alpha",&"a".repeat(32),&permit.body.claim_id,&now).is_ok());
}
#[test]
fn source_accept_rejects_another_installation_without_consuming_the_original_opportunity(){
    let dir=tempfile::tempdir().unwrap();let (_q,mut s,permit)=live_fixture(dir.path());let now=agentos_kernel::host::utc_now().unwrap();
    let grant=SendGrant{tenant:"t".into(),domain:"alpha".into(),attempt_id:"original-attempt".into(),subject_id:"action".into(),purpose:"EXECUTE".into(),sender_fence:1,mapped_request_digest:hash_bytes(&canonical(&mapped_request(&permit.body).unwrap()).unwrap()),not_after:permit.body.not_after.clone()};
    assert!(s.accept_for_installation("alpha",&"b".repeat(32),"stolen",&permit,&grant,&now,None).is_err());
    let good=s.accept_for_installation("alpha",&"a".repeat(32),"original",&permit,&grant,&now,None).unwrap();
    assert_eq!(good["duplicate"],false);
}
#[test]
fn unauthenticated_slow_connection_does_not_block_a_complete_request(){
    let dir=tempfile::tempdir().unwrap();let (_q,s,_)=fixture(dir.path());let path=dir.path().join("q.json");config(&path,"Q",&s);let mut h=host(&dir.path().join("q.db"),&path,true);
    let mut ready=String::new();BufReader::new(h.0.stdout.as_mut().unwrap()).read_line(&mut ready).unwrap();let value:Value=serde_json::from_str(&ready).unwrap();let port=value["port"].as_u64().unwrap() as u16;
    let mut slow=TcpStream::connect(("127.0.0.1",port)).unwrap();slow.write_all(b"P").unwrap();
    let mut complete=TcpStream::connect(("127.0.0.1",port)).unwrap();complete.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let body=br#"{"credentialId":"unknown","clientNonce":"invalid"}"#;write!(complete,"POST /challenge HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",body.len()).unwrap();complete.write_all(body).unwrap();
    let start=Instant::now();let mut response=Vec::new();let result=complete.read_to_end(&mut response);assert!(result.is_ok(),"one slow unauthenticated socket blocked a complete request: {result:?}");assert!(start.elapsed()<Duration::from_secs(2));assert!(response.is_empty(),"an unknown credential must be closed before RPC dispatch");
}
#[test]
fn unauthenticated_trickle_header_has_an_absolute_deadline(){
    let dir=tempfile::tempdir().unwrap();let (_q,s,_)=fixture(dir.path());let path=dir.path().join("q.json");config(&path,"Q",&s);let mut h=host(&dir.path().join("q.db"),&path,true);
    let mut ready=String::new();BufReader::new(h.0.stdout.as_mut().unwrap()).read_line(&mut ready).unwrap();let value:Value=serde_json::from_str(&ready).unwrap();let port=value["port"].as_u64().unwrap() as u16;
    let mut slow=TcpStream::connect(("127.0.0.1",port)).unwrap();slow.set_read_timeout(Some(Duration::from_millis(6500))).unwrap();slow.write_all(b"P").unwrap();
    let mut writer=slow.try_clone().unwrap();let trickle=std::thread::spawn(move||{for _ in 0..80{std::thread::sleep(Duration::from_millis(100));if writer.write_all(b" ").is_err(){break;}}});
    let start=Instant::now();let mut b=[0];let read=slow.read(&mut b);drop(slow);let _=trickle.join();
    assert!(matches!(read,Ok(0)),"repeated partial reads extended the request deadline: {read:?}");assert!(start.elapsed()<Duration::from_millis(7000));
}
