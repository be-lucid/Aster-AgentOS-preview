// v2: raw invalid JSON goes through Host; original v1 fixture failure retained.
//! Isolated child of tests/actions.rs; real Store + Host auth, no Source/SDK.
//! Existing fixture setup is shared; every horizon test gets a fresh owned DB.
use super::*;
use agentos_kernel::host;

const QW_NOW: &str = "2026-10-29T00:00:00.000Z";
const QW_10: &str = "2026-10-29T00:00:10.000Z";
const QW_17: &str = "2026-10-29T00:00:17.000Z";
fn host_config(base:u64, query:Option<serde_json::Value>, until:&str)->Value {
    let mut cfg=json!({"tenant":"t","domain":"d","send_horizon_seconds":base,
        "credentials":[{"token_hash":protocol::hash_bytes(b"qw-owned"),"principal":"owner",
        "logical_client":"operator-console","audience":"agentos-local-host/1","not_after":until,
        "permissions":["attempt.admit","egress.dispatch","recovery.query"],
        "methods":["domain","submit","send-grant","recheck-send"],"witnesses":["mappings"]}]});
    if let Some(q)=query {cfg["recovery_query_send_horizon_seconds"]=q;}
    cfg
}
fn write_config(dir:&std::path::Path,cfg:&Value)->std::path::PathBuf {
    let p=dir.join("query-window-host.json");std::fs::write(&p,serde_json::to_vec(cfg).unwrap()).unwrap();p
}
fn packet(command:Value,mapping:Value)->Value {
    json!({"token":"qw-owned","method":"submit","args":{"command":command},"witnesses":{"mappings":{"mapping":mapping}}})
}
fn admitted(result:std::result::Result<Value,String>)->Value {
    let r=result.expect("authenticated Host must accept the bounded QUERY configuration");
    assert_eq!(r["status"],"COMMITTED","{r}");r
}
fn query_seed()->(tempfile::TempDir,Store,String,Value) {
    let (dir,mut b)=fresh();
    assert_eq!(bind(&mut b)["status"],"COMMITTED");
    assert_eq!(confirm(&mut b)["status"],"COMMITTED");
    assert_eq!(activate(&mut b)["status"],"COMMITTED");
    let s=spec();assert_eq!(reserve(&mut b,"qw-reserve","a","1","2",s.clone())["status"],"COMMITTED");
    let p=&s["parameters"];
    let mapping=json!({"parameters":p,"businessKey":source::business_key(p).unwrap(),"providerIdempotencyKey":source::idempotency_key(p).unwrap(),"sourceFence":"1"});
    assert_eq!(admit(&mut b,"qw-original-execute","qw-execute","EXECUTE","run:0",("2","0"),mapping.clone())["status"],"COMMITTED");
    let g=b.send_grant(&ctx(&b),"qw-execute").unwrap();
    // Valid retained UNKNOWN observation; no Source or transport is started.
    let observation=json!({"observationId":"qw-unknown","attemptId":"qw-execute","subjectId":"a",
        "mappedRequestDigest":g.mapped_request_digest,"knowledge":"POSSIBLE","rawResponse":{"knowledge":"UNKNOWN"}});
    assert_eq!(observe(&mut b,"qw-observe","qw-execute",observation)["status"],"COMMITTED");
    let mut v=versions();v["action"]=json!({"ref":r("a"),"revision":b.action_snapshot(&ctx(&b),"a").unwrap()["revision"]});
    v["obligation"]=json!({"ref":r("owner:w"),"revision":"0"});
    v["allocation"]=json!({"ref":r("w:QUERY:TEST_QUERY_UNITS"),"revision":"0"});
    let bound=b.submit(&wire("qw-bind","BindRecovery",json!({"actionRef":r("a"),"obligationRef":r("owner:w"),"queryContractRef":r("synthetic.purchase.query.1"),
        "queryParameters":{"sourceAccountRef":s["sourceAccountRef"],"businessConflictRef":s["businessConflictRef"]},"resourceAllocationRef":r("w:QUERY:TEST_QUERY_UNITS"),"environmentQualificationRef":r("receipt")}),v),&ctx(&b),None).unwrap();
    assert_eq!(bound["status"],"COMMITTED","{bound}");
    let binding=bound["result"]["recoveryBindingRef"]["objectId"].as_str().unwrap().to_owned();
    (dir,b,binding,json!({"businessKey":source::business_key(p).unwrap()}))
}
fn query_command(b:&Store,binding:&str,deadline:&str)->Value {
    let mut v=versions();v["action"]=json!({"ref":r("a"),"revision":b.action_snapshot(&ctx(b),"a").unwrap()["revision"]});
    v["binding"]=json!({"ref":r(binding),"revision":"0"});
    let mut cmd:Value=serde_json::from_slice(&wire("qw-query-admit","AdmitAttempt",json!({"actionRef":r("a"),"attemptId":"qw-query","purpose":"QUERY","mappedRequestRef":r("mapping"),"bindingRef":r(binding),"previousAttemptRefs":[],"retryProofRefs":[]}),v)).unwrap();
    cmd["deadline"]=json!(deadline);cmd
}

#[test]
fn query_window_configuration_accepts_0_10_17_and_legacy_omission() {
    for q in [None,Some(json!(0)),Some(json!(10)),Some(json!(17))] {
        let (dir,mut b)=fresh();let path=write_config(dir.path(),&host_config(10,q.clone(),"2026-10-30T00:00:00.000Z"));
        let request=json!({"token":"qw-owned","method":"domain","args":{}});
        assert!(host::handle_at(&mut b,&path,&request,QW_NOW.into()).is_ok(),"query config {q:?}");
    }
}
#[test]
fn query_window_invalid_config_and_execute_horizon_11_remain_rejected() {
    for q in [json!(-1),json!(18),json!(1.5),json!("17"),json!(null)] {
        let (dir,mut b)=fresh();let path=write_config(dir.path(),&host_config(10,Some(q.clone()),"2026-10-30T00:00:00.000Z"));
        let result=host::handle_at(&mut b,&path,&json!({"token":"qw-owned","method":"domain","args":{}}),QW_NOW.into());
        if q.is_f64() {assert!(result.is_err(),"fractional raw JSON must reach Host and be rejected: {result:?}");}
        else {assert_eq!(result.unwrap_err(),"INVALID_HOST_CONFIGURATION","{q}");}
    }
    let (dir,mut b)=fresh();let path=write_config(dir.path(),&host_config(11,Some(json!(17)),"2026-10-30T00:00:00.000Z"));
    assert_eq!(host::handle_at(&mut b,&path,&json!({"token":"qw-owned","method":"domain","args":{}}),QW_NOW.into()).unwrap_err(),"INVALID_HOST_CONFIGURATION");
}
#[test]
fn query_window_original_query_grants_are_exact_legacy_10_or_explicit_17() {
    for (query,expected) in [(None,QW_10),(Some(json!(10)),QW_10),(Some(json!(17)),QW_17)] {
        let (dir,mut b,binding,mapping)=query_seed();
        let path=write_config(dir.path(),&host_config(10,query,"2026-10-30T00:00:00.000Z"));
        let cmd=query_command(&b,&binding,"2026-10-30T00:00:00.000Z");
        let result=admitted(host::handle_at(&mut b,&path,&packet(cmd,mapping),QW_NOW.into()));
        assert_eq!(result["result"]["notAfter"],expected);
        let g=b.send_grant(&ctx(&b),"qw-query").unwrap();assert_eq!(g.not_after,expected);assert_eq!(g.purpose,"QUERY");
        assert_eq!(b.send_grant(&ctx(&b),"qw-execute").unwrap().not_after,QW_10,"original EXECUTE bytes must not be extended");
    }
}
#[test]
fn query_window_zero_query_or_zero_base_never_adds_a_query_capability() {
    for (base,query) in [(10,0),(0,17)] {
        let (dir,mut b,binding,mapping)=query_seed();let path=write_config(dir.path(),&host_config(base,Some(json!(query)),"2026-10-30T00:00:00.000Z"));
        let cmd=query_command(&b,&binding,"2026-10-30T00:00:00.000Z");
        let outcome=host::handle_at(&mut b,&path,&packet(cmd,mapping),QW_NOW.into());
        if base==0 {assert_eq!(outcome.unwrap_err(),"INVALID_HOST_CONFIGURATION");continue;}
        let result=outcome.unwrap();
        assert_ne!(result["status"],"COMMITTED","base={base} query={query}: {result}");
        assert!(b.send_grant(&ctx(&b),"qw-query").is_err());
    }
}
#[test]
fn query_window_earlier_original_binding_expiry_clips_new_grant() {
    let (dir,mut b,binding,mapping)=query_seed();
    let until="2026-10-29T00:00:05.000Z";
    {let sql=rusqlite::Connection::open(dir.path().join("b.db")).unwrap();
        sql.execute("UPDATE recovery_bindings SET expires_at=?1 WHERE recovery_id=?2",rusqlite::params![until,&binding]).unwrap();}
    let path=write_config(dir.path(),&host_config(10,Some(json!(17)),"2026-10-30T00:00:00.000Z"));
    let cmd=query_command(&b,&binding,"2026-10-30T00:00:00.000Z");
    let result=admitted(host::handle_at(&mut b,&path,&packet(cmd,mapping),QW_NOW.into()));
    assert_eq!(result["result"]["notAfter"],until);
    assert_eq!(b.send_grant(&ctx(&b),"qw-query").unwrap().not_after,until);
}
#[test]
fn query_window_credential_and_command_earlier_deadlines_still_clip_grant() {
    for (credential,command,expected) in [("2026-10-29T00:00:07.000Z","2026-10-30T00:00:00.000Z","2026-10-29T00:00:07.000Z"),
        ("2026-10-30T00:00:00.000Z","2026-10-29T00:00:06.000Z","2026-10-29T00:00:06.000Z")] {
        let (dir,mut b,binding,mapping)=query_seed();let path=write_config(dir.path(),&host_config(10,Some(json!(17)),credential));
        let cmd=query_command(&b,&binding,command);let result=admitted(host::handle_at(&mut b,&path,&packet(cmd,mapping),QW_NOW.into()));
        assert_eq!(result["result"]["notAfter"],expected);
    }
}
#[test]
fn query_window_execute_admission_stays_10_and_forged_query_purpose_is_rejected() {
    for forged in [false,true] {
        let (dir,mut b)=fresh();bind(&mut b);confirm(&mut b);activate(&mut b);let s=spec();reserve(&mut b,"qw-reserve","a","1","2",s.clone());
        let p=&s["parameters"];let mapping=json!({"parameters":p,"businessKey":source::business_key(p).unwrap(),"providerIdempotencyKey":source::idempotency_key(p).unwrap(),"sourceFence":"1"});
        let mut v=versions();v["action"]=json!({"ref":r("a"),"revision":"0"});v["binding"]=json!({"ref":r("run:0"),"revision":"2"});
        let cmd:Value=serde_json::from_slice(&wire("qw-exec-host","AdmitAttempt",json!({"actionRef":r("a"),"attemptId":"qw-host-execute","purpose":if forged{"QUERY"}else{"EXECUTE"},"mappedRequestRef":r("mapping"),"bindingRef":r("run:0"),"previousAttemptRefs":[],"retryProofRefs":[]}),v)).unwrap();
        let path=write_config(dir.path(),&host_config(10,Some(json!(17)),"2026-10-30T00:00:00.000Z"));
        let outcome=host::handle_at(&mut b,&path,&packet(cmd,mapping),QW_NOW.into());
        if forged {if let Ok(result)=outcome {assert_ne!(result["status"],"COMMITTED");}assert!(b.send_grant(&ctx(&b),"qw-host-execute").is_err());}
        else {let result=outcome.unwrap();assert_eq!(result["status"],"COMMITTED","{result}");assert_eq!(b.send_grant(&ctx(&b),"qw-host-execute").unwrap().not_after,QW_10);}
    }
}
#[test]
fn query_window_exact_17s_expiry_and_earlier_recovery_binding_block_real_recheck() {
    for (at,early_binding) in [("2026-10-29T00:00:16.999Z",false),(QW_17,false),("2026-10-29T00:00:05.000Z",true)] {
        let (dir,mut b,binding,mapping)=query_seed();let path=write_config(dir.path(),&host_config(10,Some(json!(17)),"2026-10-30T00:00:00.000Z"));
        let cmd=query_command(&b,&binding,"2026-10-30T00:00:00.000Z");admitted(host::handle_at(&mut b,&path,&packet(cmd,mapping),QW_NOW.into()));
        if early_binding {
            // Owned fixture only. The binding was valid during original admit,
            // then its original fixed expiry precedes this attempted send.
            let sql=rusqlite::Connection::open(dir.path().join("b.db")).unwrap();
            sql.execute("UPDATE recovery_bindings SET expires_at='2026-10-29T00:00:05.000Z' WHERE recovery_id=?1",[&binding]).unwrap();
        }
        let grant=b.send_grant(&ctx(&b),"qw-query").unwrap();
        let req=json!({"token":"qw-owned","method":"recheck-send","args":{"grant":grant}});
        let result=host::handle_at(&mut b,&path,&req,at.into());
        if at=="2026-10-29T00:00:16.999Z" {assert!(result.is_ok(),"{result:?}");} else {assert!(result.is_err(),"exact expiry / binding expiry must deny: {result:?}");}
    }
}
#[test]
fn query_window_fractional_trusted_admit_preserves_floor_and_exact_credential_clip() {
    for (credential,expected) in [("2026-10-30T00:00:00.000Z",QW_17),
        ("2026-10-29T00:00:07.123Z","2026-10-29T00:00:07.123Z")] {
        let (dir,mut b,binding,mapping)=query_seed();
        let path=write_config(dir.path(),&host_config(10,Some(json!(17)),credential));
        let cmd=query_command(&b,&binding,"2026-10-30T00:00:00.000Z");
        let result=admitted(host::handle_at(&mut b,&path,&packet(cmd,mapping),"2026-10-29T00:00:00.999Z".into()));
        assert_eq!(result["result"]["notAfter"],expected);
        assert_eq!(b.send_grant(&ctx(&b),"qw-query").unwrap().not_after,expected);
    }
}

#[path="query_window17_host_bridge_controls.rs"] mod host_bridge;
