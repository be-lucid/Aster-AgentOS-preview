//! Actual Host bridge over a complete owned Store. No SDK/Source/process run.
//! The typed QUERY mapping and consumed-C rows are explicit test setup, not
//! claims that a real S2/OS recovery occurred. All authorizations use handle_at.
use super::*;
use ed25519_dalek::{Signer,SigningKey};
use rusqlite::{Connection,params};
fn bridge_c(dir:&std::path::Path,generation:i64) {
    let d=dir.join("bridge-d.db");drop(egress::Egress::open(&d,generation,true).unwrap());
    let db=Connection::open(dir.join("b.db")).unwrap();
    let installation:String=db.query_row("SELECT installation_id FROM authority_installation WHERE installation_key=1",[],|r|r.get(0)).unwrap();
    db.execute("UPDATE domain_state SET writer_generation=?1,mode='SERVING' WHERE tenant_id='t' AND domain_id='d'",[generation]).unwrap();
    let exit=json!({"version":"recovery-actor-exit-1","role":"D","installationId":installation,"writerGeneration":(generation-1).to_string(),"pid":"fixture-only","instanceNonce":"f".repeat(64),"waitCompleted":true,"profile":"OWNED_PROCESS_TREE"});
    let ep=dir.join(format!("bridge-exit-{generation}.json"));std::fs::write(&ep,canonical(&exit).unwrap()).unwrap();
    let component=requalification::component_snapshot(&requalification::ComponentRegistration{kind:"D".into(),database:d.to_string_lossy().into()}).unwrap();
    let statement=json!({"version":"requalification-1","purpose":"SERVING","scope":"DEV_REGISTERED","basis":{"tenant":"t","domain":"d","installationId":installation,"writerGeneration":generation.to_string(),"configuredSenderFence":generation.to_string(),"mode":"RECOVERY_ONLY"},"notBefore":QW_NOW,"notAfter":"2026-10-30T00:00:00.000Z","newSenderFence":generation.to_string(),"components":{"PURCHASE_D":component},"exits":{"PURCHASE_D":protocol::hash_bytes(&canonical(&exit).unwrap())}});
    let key=SigningKey::from_bytes(&[29;32]);let digest=protocol::hash_bytes(&canonical(&statement).unwrap());
    let mut msg=b"agentos-recovery/1\0".to_vec();msg.extend((0..64).step_by(2).map(|i|u8::from_str_radix(&digest[i..i+2],16).unwrap()));
    let hex=|v:&[u8]|v.iter().map(|b|format!("{b:02x}")).collect::<String>();
    let envelope=json!({"statement":statement,"signature":hex(&key.sign(&msg).to_bytes())});
    let manifest=dir.join(format!("bridge-c-{generation}.json"));std::fs::write(&manifest,canonical(&envelope).unwrap()).unwrap();
    let registration=json!({"manifest_path":manifest,"manifest_sha256":protocol::hash_bytes(&canonical(&envelope).unwrap()),"issuer_public_key_hex":hex(&key.verifying_key().to_bytes()),"components":{"PURCHASE_D":{"kind":"D","database":d}},"exits":{"PURCHASE_D":{"path":ep,"sha256":protocol::hash_bytes(&canonical(&exit).unwrap())}}});
    db.execute("INSERT INTO requalification_proofs VALUES('t','d',?1,?2,'2026-10-30T00:00:00.000Z',?3,?4,?5,1)",params![format!("bridge-{generation}"),generation,digest,canonical(&registration).unwrap(),canonical(&statement).unwrap()]).unwrap();
}
fn bridge_seed()->(tempfile::TempDir,Store,Value,std::path::PathBuf) {
    let (dir,mut b,binding,mapping)=query_seed();
    let mut cfg=host_config(10,Some(json!(17)),"2026-10-30T00:00:00.000Z");
    cfg["credentials"][0]["logical_client"]=json!("owner");
    cfg["credentials"][0]["permissions"]=json!(["attempt.admit","egress.dispatch","recovery.query","query-first-send.authorize","query-first-send.reauthorize"]);
    cfg["credentials"][0]["methods"]=json!(["submit","domain","send-grant","recheck-first-send","query-first-send-grant"]);
    let path=write_config(dir.path(),&cfg);
    let cmd=query_command(&b,&binding,"2026-10-30T00:00:00.000Z");admitted(host::handle_at(&mut b,&path,&packet(cmd,mapping.clone()),QW_NOW.into()));
    // Deliberate owned SQL fixture preparation: enrich the generic mapping to
    // the typed original QUERY shape while preserving same original identities.
    // This isolates the Host bridge without constructing a live S2/SDK flow.
    let db=Connection::open(dir.path().join("b.db")).unwrap();
    let task:String=db.query_row("SELECT task_id FROM query_attempt_tasks WHERE attempt_id='qw-query'",[],|r|r.get(0)).unwrap();
    let mut typed=mapping;typed["requestId"]=json!("p-owned-bridge");typed["queryOccurrence"]=json!(task);
    let mut grant=serde_json::to_value(b.send_grant(&ctx(&b),"qw-query").unwrap()).unwrap();
    grant["mapped_request_digest"]=json!(protocol::hash_bytes(&canonical(&typed).unwrap()));
    db.execute("UPDATE attempts SET mapped_digest=?1,mapped_body=?2,send_grant=?3 WHERE attempt_id='qw-query'",params![grant["mapped_request_digest"].as_str().unwrap(),canonical(&typed).unwrap(),canonical(&grant).unwrap()]).unwrap();
    drop(db);bridge_c(dir.path(),6);cfg["sender_fence"]=json!(6);write_config(dir.path(),&cfg);
    (dir,b,cfg,path)
}
fn bridge_command(dir:&std::path::Path,operation:&str,parent:Option<&Value>,id:&str)->Value {
    let db=Connection::open(dir.join("b.db")).unwrap();
    let revision:i64=db.query_row("SELECT revision FROM domain_state WHERE tenant_id='t' AND domain_id='d'",[],|r|r.get(0)).unwrap();
    let work:i64=db.query_row("SELECT revision FROM work_items WHERE work_id='w'",[],|r|r.get(0)).unwrap();
    let versions=json!({"domain":{"ref":r("d"),"revision":revision.to_string()},"work":{"ref":r("w"),"revision":work.to_string()}});
    let mut payload=json!({"operation":operation,"attemptRef":r("qw-query")});
    if let Some(prior)=parent {payload["previousAuthorizationRef"]=prior["authorizationRef"].clone();}
    let mut c:Value=serde_json::from_slice(&wire(id,"FirstSend",payload,versions)).unwrap();
    c["extensionId"]=json!("v40-first-send-1");c["targetRef"]=r("w");
    let body=json!({"kind":"COMMAND_PAYLOAD","protocolVersion":c["protocolVersion"],"schemaVersion":c["schemaVersion"],"extensionId":c["extensionId"],"targetRef":c["targetRef"],"payloadType":c["payloadType"],"payload":c["payload"],"expectedVersions":c["expectedVersions"],"tenantId":"t","authorityDomain":"d"});
    c["payloadDigest"]["hex"]=json!(protocol::hash_bytes(&canonical(&body).unwrap()));c
}
fn bridge_submit(b:&mut Store,path:&std::path::Path,command:Value,now:&str)->Value {
    let req=json!({"token":"qw-owned","method":"submit","args":{"command":command}});
    admitted(host::handle_at(b,path,&req,now.into()))["result"].clone()
}
fn bridge_recheck(b:&mut Store,path:&std::path::Path,envelope:&Value,now:&str)->std::result::Result<Value,String> {
    host::handle_at(b,path,&json!({"token":"qw-owned","method":"recheck-first-send","args":{"authorization":envelope}}),now.into())
}
#[test]
fn query_window_bridge_real_host_authorize_owner_recheck_and_successor_keep_17s() {
    let (dir,mut b,mut cfg,path)=bridge_seed();
    let cmd=bridge_command(dir.path(),"QueryAuthorize",None,"qw-host-head1");
    let first=bridge_submit(&mut b,&path,cmd,QW_NOW);
    assert_eq!(first["grant"]["not_after"],QW_17);assert_eq!(first["headRevision"],"1");
    // At t=0, legacy owner context ends at :10 < original :17. This succeeds
    // only if Host projects the rebuilt owner context, not merely outer c.
    assert_eq!(bridge_recheck(&mut b,&path,&first,QW_NOW).unwrap(),json!(true));
    bridge_c(dir.path(),7);cfg["sender_fence"]=json!(7);write_config(dir.path(),&cfg);
    let cmd=bridge_command(dir.path(),"QueryReauthorize",Some(&first),"qw-host-head2");
    let next=bridge_submit(&mut b,&path,cmd,"2026-10-29T00:00:02.000Z");
    assert_eq!(next["headRevision"],"2");assert_eq!(next["grant"]["not_after"],QW_17);
    assert_eq!(next["scope"]["originalGrantDigest"],first["scope"]["originalGrantDigest"]);
    assert!(bridge_recheck(&mut b,&path,&first,"2026-10-29T00:00:02.000Z").is_err());
    assert_eq!(bridge_recheck(&mut b,&path,&next,"2026-10-29T00:00:02.000Z").unwrap(),json!(true));
    assert!(bridge_recheck(&mut b,&path,&next,QW_17).is_err());
}
#[test]
fn query_window_bridge_typed_kind_or_purpose_forgery_never_promotes_execute() {
    let (dir,mut b,_cfg,path)=bridge_seed();
    let cmd=bridge_command(dir.path(),"QueryAuthorize",None,"qw-host-head1");
    let first=bridge_submit(&mut b,&path,cmd,QW_NOW);
    for changed in ["execute-id","execute-purpose","foreign-kind"] {
        let mut forged=first.clone();match changed {
            "execute-id"=>forged["grant"]["attempt_id"]=json!("qw-execute"),
            "execute-purpose"=>forged["grant"]["purpose"]=json!("EXECUTE"),
            _=>forged["kind"]=json!("EXECUTE_FIRST_SEND")
        }
        assert!(bridge_recheck(&mut b,&path,&forged,QW_NOW).is_err(),"{changed}");
    }
    assert_eq!(b.send_grant(&ctx(&b),"qw-execute").unwrap().not_after,QW_10);
}
