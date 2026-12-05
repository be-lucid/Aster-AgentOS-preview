use agentos_kernel::{egress::{Authority,Egress,SendGrant},protocol::{canonical,hash_bytes},service_http::FixedHttp};
use serde_json::{Value,json};
use ed25519_dalek::{Signer,SigningKey};
use std::{io::{Read,Write},net::TcpListener,sync::{Arc,atomic::{AtomicUsize,Ordering}}};
struct Allowed;
impl Authority for Allowed {fn recheck(&self,_:&SendGrant)->Result<(),String>{Ok(())}}
fn source(requests:usize)->(String,String,Arc<AtomicUsize>,std::thread::JoinHandle<()>) {
 let listener=TcpListener::bind("127.0.0.1:0").unwrap();let origin=format!("http://{}",listener.local_addr().unwrap());let key=SigningKey::from_bytes(&[72;32]);
 let public=agentos_kernel::federation_messages::hex(&key.verifying_key().to_bytes());let count=Arc::new(AtomicUsize::new(0));let copied=count.clone();
 let thread=std::thread::spawn(move||for _ in 0..requests {
  let(mut socket,_)=listener.accept().unwrap();socket.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();let mut bytes=Vec::new();let mut byte=[0];
  while !bytes.ends_with(b"\r\n\r\n"){socket.read_exact(&mut byte).unwrap();bytes.push(byte[0]);}
  let headers=String::from_utf8(bytes).unwrap();let size=headers.lines().find_map(|l|l.strip_prefix("Content-Length: ")).unwrap().parse::<usize>().unwrap();let mut body=vec![0;size];socket.read_exact(&mut body).unwrap();let request:Value=serde_json::from_slice(&body).unwrap();copied.fetch_add(1,Ordering::SeqCst);
  let mut receipt=json!({"source":{"account":"phase2-scripted","generation":"1","clientCorrelation":"original","knowledge":"NOT_FOUND"},"requestNonce":request["requestNonce"],"operation":request["operation"]});let mut signed=b"agentos-fixed-service-receipt/3\0".to_vec();signed.extend(canonical(&receipt).unwrap());receipt["signature"]=agentos_kernel::federation_messages::hex(&key.sign(&signed).to_bytes()).into();let raw=canonical(&receipt).unwrap();write!(socket,"HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",raw.len()).unwrap();socket.write_all(&raw).unwrap();
 });(origin,public,count,thread)
}
fn mapping(origin:&str)->Value{json!({"origin":origin,"credentialReference":{"objectId":"cred"},"operation":"service.query.1","account":"phase2-scripted","generation":"1","correlation":"original","businessKey":"business","parametersDigest":"parameters"})}
fn grant(attempt:&str,m:&Value)->SendGrant{SendGrant{tenant:"t".into(),domain:"d".into(),attempt_id:attempt.into(),subject_id:"original-action".into(),purpose:"QUERY".into(),sender_fence:1,mapped_request_digest:hash_bytes(&canonical(m).unwrap()),not_after:"2099-01-01T00:00:00Z".into()}}
#[test]fn cold_replay_rejects_modified_projection_without_sending(){
 let dir=tempfile::tempdir().unwrap();let path=dir.path().join("d.db");let(origin,key,count,thread)=source(1);let m=mapping(&origin);let g=grant("query-1",&m);let mut http=FixedHttp::new_pinned(origin,"cred".into(),"a".repeat(64),key).unwrap();
 let mut d=Egress::open(&path,1,true).unwrap();let mut observation=d.dispatch(&g,&m,&Allowed,&mut http,None).unwrap();drop(d);thread.join().unwrap();
 observation["rawResponse"]["service"]["knowledge"]="CONFIRMED".into();let db=rusqlite::Connection::open(&path).unwrap();db.execute_batch("DROP TRIGGER spool_no_update").unwrap();db.execute("UPDATE observation_spool SET body=?1",[canonical(&observation).unwrap()]).unwrap();drop(db);
 let mut d=Egress::open(&path,2,true).unwrap();assert!(d.dispatch(&g,&m,&Allowed,&mut http,None).is_err(),"cold replay trusted changed projection");assert_eq!(count.load(Ordering::SeqCst),1);
}
#[test]fn cold_replay_rejects_another_querys_valid_receipt(){
 let dir=tempfile::tempdir().unwrap();let path=dir.path().join("d.db");let(origin,key,count,thread)=source(2);let m=mapping(&origin);let first=grant("query-1",&m);let second=grant("query-2",&m);let mut http=FixedHttp::new_pinned(origin,"cred".into(),"a".repeat(64),key).unwrap();
 let mut d=Egress::open(&path,1,true).unwrap();let a=d.dispatch(&first,&m,&Allowed,&mut http,None).unwrap();let mut b=d.dispatch(&second,&m,&Allowed,&mut http,None).unwrap();drop(d);thread.join().unwrap();
 b["rawResponse"]=a["rawResponse"].clone();let db=rusqlite::Connection::open(&path).unwrap();db.execute_batch("DROP TRIGGER spool_no_update").unwrap();db.execute("UPDATE observation_spool SET body=?1 WHERE attempt_id='query-2'",[canonical(&b).unwrap()]).unwrap();drop(db);
 let mut d=Egress::open(&path,2,true).unwrap();assert!(d.dispatch(&second,&m,&Allowed,&mut http,None).is_err(),"another attempt's valid signature was accepted");assert_eq!(count.load(Ordering::SeqCst),2);
}
#[test]fn legitimate_cold_replay_uses_original_evidence_without_network(){
 let dir=tempfile::tempdir().unwrap();let path=dir.path().join("d.db");let(origin,key,count,thread)=source(1);let m=mapping(&origin);let g=grant("query-1",&m);let mut http=FixedHttp::new_pinned(origin,"cred".into(),"a".repeat(64),key).unwrap();let mut d=Egress::open(&path,1,true).unwrap();let original=d.dispatch(&g,&m,&Allowed,&mut http,None).unwrap();drop(d);thread.join().unwrap();let mut d=Egress::open(&path,2,true).unwrap();assert_eq!(d.dispatch(&g,&m,&Allowed,&mut http,None).unwrap(),original);assert_eq!(count.load(Ordering::SeqCst),1);
}

#[test]fn legacy_receipt_without_original_send_material_is_not_reauthorized(){
 let dir=tempfile::tempdir().unwrap();let path=dir.path().join("d.db");let(origin,key,count,thread)=source(1);let m=mapping(&origin);let g=grant("query-1",&m);let mut http=FixedHttp::new_pinned(origin,"cred".into(),"a".repeat(64),key).unwrap();let mut d=Egress::open(&path,1,true).unwrap();d.dispatch(&g,&m,&Allowed,&mut http,None).unwrap();drop(d);thread.join().unwrap();
 let db=rusqlite::Connection::open(&path).unwrap();db.execute_batch("DROP TRIGGER request_bindings_no_delete;DELETE FROM send_request_bindings;").unwrap();let before:Vec<u8>=db.query_row("SELECT body FROM observation_spool",[],|r|r.get(0)).unwrap();drop(db);
 let mut d=Egress::open(&path,2,true).unwrap();assert!(d.dispatch(&g,&m,&Allowed,&mut http,None).is_err());drop(d);let db=rusqlite::Connection::open(&path).unwrap();let after:Vec<u8>=db.query_row("SELECT body FROM observation_spool",[],|r|r.get(0)).unwrap();assert_eq!(before,after);assert_eq!(count.load(Ordering::SeqCst),1);
}
