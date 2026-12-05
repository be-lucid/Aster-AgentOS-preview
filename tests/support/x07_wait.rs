use super::*;
use std::{
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

const START: &str = "2026-10-29T00:00:00.000Z";
const DEADLINE: &str = "2026-10-29T00:01:00.000Z";

fn config(dir: &Path) -> std::path::PathBuf {
    let file = dir.join("x07-host.json");
    let expiry = host::utc_from_seconds(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 300,
    );
    std::fs::write(&file,canonical(&json!({"tenant":"t","domain":"d","credentials":[{"token_hash":protocol::hash_bytes(b"owner"),
        "principal":"owner","logical_client":"operator-console","audience":"agentos-local-host/1","not_after":expiry,
        "permissions":["wait.read","wait.dependency","wait.consume","wait.expire","signal.append","wait.register"],
        "methods":["submit","request","wait-recovery","wait-recovery-page","domain"],"witnesses":["artifacts"]}]})).unwrap()).unwrap();
    file
}

fn native(db: &Path, cfg: &Path, calls: Vec<Value>) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_kernel-host"))
        .arg(db)
        .arg(cfg)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut receipts = Vec::new();
    for packet in calls {
        writeln!(input, "{packet}").unwrap();
        input.flush().unwrap();
        let mut line = String::new();
        assert!(output.read_line(&mut line).unwrap() > 0);
        let value: Value = serde_json::from_str(&line).unwrap();
        assert!(value.get("ok").is_some(), "{value}");
        receipts.push(value["ok"].clone());
    }
    drop(input);
    assert!(child.wait().unwrap().success());
    receipts
}

fn committed(value: Value) -> Value {
    assert_eq!(value["status"], "COMMITTED", "{value}");
    value["result"].clone()
}

fn wait(b: &mut Store, c: &VerifiedContext, work: &str, name: &str) -> Value {
    committed(b.submit(&wire(&format!("open-{name}"),"RegisterWait",json!({
        "workRef":r(work),"waitId":name,"generation":"0","conditionVersion":"1",
        "condition":{"kind":"ARTIFACT_AVAILABLE","subjectRef":r("document"),"expectedDigest":artifact()["digest"]},
        "correlationRef":r("correlation"),"fromCursor":"0","deadline":DEADLINE,"ownerRef":r("owner")
    }),json!({"domain":{"ref":r("d"),"revision":"0"},"work":{"ref":r(work),"revision":"0"}})),c,None).unwrap())["waitRef"].clone()
}

#[test]
fn x07_native_cold_recovery_retains_one_successor_and_expiry_wins_at_equal_time() {
    let (dir, mut b, mut c) = prepared();
    publish(&mut b, &mut c);
    let mut versions = versions();
    versions["work"] = json!({"ref":r("w"),"revision":"0"});
    versions["contract"] = json!({"ref":r("contract:w:0"),"revision":"0"});
    let bound=committed(b.submit(&wire("bind-x07","BindRun",json!({"workRef":r("w"),"runId":"x07",
        "deploymentRef":r("synthetic-deployment"),"scope":{"allowedRefs":[],"purposes":[]},"capabilityRequirements":[],
        "executionIntent":{"kind":"START"}}),versions),&c,None).unwrap());
    let binding = bound["bindingRef"]["objectId"].as_str().unwrap();
    for name in ["main", "equals", "expire-first", "cold-ready"] {
        b.register_runtime_callback(
            &c,
            &format!("callback-{name}"),
            binding,
            name,
            0,
            1,
            "correlation",
        )
        .unwrap();
    }
    let cfg = config(dir.path());
    let rpc = |b: &mut Store, bytes: &[u8], now: &str| {
        let command: Value = serde_json::from_slice(bytes).unwrap();
        host::handle_at(
            b,
            &cfg,
            &json!({"token":"owner","method":"submit","args":{"command":command},
            "witnesses":{"artifacts":{"document":c.artifact_witnesses["document"]}}}),
            now.into(),
        )
        .unwrap()
    };
    let signal = |name: &str, signal: &str, request: &str| {
        wire(
            request,
            "AppendSignal",
            json!({"signalId":signal,"sourceBindingRef":r(binding),"waitId":name,"generation":"0",
            "conditionVersion":"1","payloadRef":r("document")}),
            support::versions(),
        )
    };
    let first = signal("main", "selected", "first-signal");
    let before = rpc(&mut b, &first, START);
    assert_eq!(rpc(&mut b, &first, START), before);
    let first_wait = wait(&mut b, &c, "w", "main");
    let other = signal("main", "later", "other-signal");
    committed(rpc(&mut b, &other, START));
    let for_wait = |value: &Value| json!({"domain":{"ref":r("d"),"revision":"0"},"wait":{"ref":value,"revision":"0"}});
    let wrong = wire(
        "wrong-selected",
        "ConsumeWait",
        json!({"waitRef":first_wait,"signalRef":r("later")}),
        for_wait(&first_wait),
    );
    assert_eq!(
        rpc(&mut b, &wrong, START)["error"]["code"],
        "WAIT_SIGNAL_NOT_SELECTED"
    );
    let take = wire(
        "consume-selected",
        "ConsumeWait",
        json!({"waitRef":first_wait,"signalRef":r("selected")}),
        for_wait(&first_wait),
    );
    let consumed = rpc(&mut b, &take, START);
    committed(consumed.clone());
    assert_eq!(rpc(&mut b, &take, START), consumed);
    committed(rpc(
        &mut b,
        &signal("equals", "equal-signal", "deadline-signal"),
        START,
    ));
    let equal = wait(&mut b, &c, "w", "equals");
    committed(rpc(
        &mut b,
        &signal("expire-first", "expire-first-signal", "expire-first-observation"),
        START,
    ));
    let expire_first = wait(&mut b, &c, "w", "expire-first");
    committed(rpc(
        &mut b,
        &signal("cold-ready", "cold-signal", "cold-observation"),
        START,
    ));
    let cold_ready = wait(&mut b, &c, "w", "cold-ready");
    let cold_waiting = wait(&mut b, &c, "w", "cold-waiting");
    let expired = wire(
        "equal-expiry",
        "ExpireWait",
        json!({"waitRef":equal,"observedDeadline":DEADLINE}),
        for_wait(&equal),
    );
    let at_equal = wire(
        "equal-consume",
        "ConsumeWait",
        json!({"waitRef":equal,"signalRef":r("equal-signal")}),
        for_wait(&equal),
    );
    assert_eq!(rpc(&mut b, &at_equal, DEADLINE)["error"]["code"], "DENIED");
    committed(rpc(&mut b, &expired, DEADLINE));
    let expire = wire(
        "expire-first-at-deadline",
        "ExpireWait",
        json!({"waitRef":expire_first,"observedDeadline":DEADLINE}),
        for_wait(&expire_first),
    );
    let late = wire(
        "expire-first-late-consume",
        "ConsumeWait",
        json!({"waitRef":expire_first,"signalRef":r("expire-first-signal")}),
        for_wait(&expire_first),
    );
    committed(rpc(&mut b, &expire, DEADLINE));
    assert_eq!(rpc(&mut b, &late, DEADLINE)["error"]["code"], "VERSION_CONFLICT");
    let conn = rusqlite::Connection::open(dir.path().join("b.db")).unwrap();
    assert_eq!(
        conn.query_row("SELECT count(*) FROM wait_consumptions", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    drop(conn);
    drop(b);
    let frame = |method, args| json!({"token":"owner","method":method,"args":args});
    let original_command: Value = serde_json::from_slice(&take).unwrap();
    let domain = native(
        &dir.path().join("b.db"),
        &cfg,
        vec![
            frame("domain", json!({})),
            frame("request", json!({"request":"consume-selected"})),
            frame("submit", json!({"command":original_command})),
            frame("wait-recovery-page", json!({"work":"w","limit":"8"})),
            frame("wait-recovery", json!({"wait":equal["objectId"]})),
        ],
    );
    assert_eq!(domain[0]["mode"], "RECOVERY_ONLY");
    assert_eq!(domain[1]["result"], consumed);
    assert_eq!(domain[2], consumed);
    let items = domain[3]["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    let item = |key: &Value| items.iter().find(|entry| entry["waitRef"] == *key).unwrap();
    assert_eq!(item(&first_wait)["pendingDispatch"], true);
    assert_eq!(item(&first_wait)["successor"]["signalRef"], r("selected"));
    assert_eq!(item(&cold_ready)["state"], "READY");
    assert_eq!(item(&cold_ready)["successor"]["signalRef"], r("cold-signal"));
    assert_eq!(item(&cold_waiting)["state"], "WAITING");
    assert_eq!(domain[4]["state"], "EXPIRED");
    assert_eq!(domain[4]["ownerRef"], r("owner"));
}

pub(super) fn collaboration(
    req: &str,
    kind: &str,
    target: &Value,
    payload: Value,
    versions: Value,
) -> Value {
    let body = json!({"kind":"COMMAND_PAYLOAD","protocolVersion":"agentos/1","schemaVersion":"1",
        "extensionId":"v40-collaboration-1","payloadType":kind,"tenantId":"t","authorityDomain":"d",
        "targetRef":target,"expectedVersions":versions,"payload":payload});
    json!({"protocolVersion":"agentos/1","schemaVersion":"1","extensionId":"v40-collaboration-1",
        "requestId":req,"payloadType":kind,"targetRef":target,"expectedVersions":versions,"payload":payload,
        "deadline":"2026-10-30T00:00:00.000Z","payloadDigest":{"kind":"COMMAND_PAYLOAD","schemaVersion":"1",
        "algorithm":"SHA-256","hex":protocol::hash_bytes(&canonical(&body).unwrap())}})
}

#[test]
fn workbench_portfolio_checks_each_endpoint_and_delegation_expiry() {
    let (dir, mut b, mut c)=prepared();
    c.permissions.insert("wait.dependency".into());
    let grant=wire("portfolio-grant","GrantRootResources",json!({"grantId":"producer-grant","resourceScopeRef":r("scope"),
        "beneficiaryRef":r("owner"),"resources":[{"dimension":"MODEL","unit":"TEST_UNITS","amount":"1"}],
        "purpose":"test-work","approvalRef":r("approval"),"expiresAt":"2026-10-30T00:00:00.000Z"}),
        json!({"domain":{"ref":r("d"),"revision":"0"},"resourceScope":{"ref":r("scope"),"revision":"1"}}));
    committed(b.submit(&grant,&with_approval(c.clone(),&grant,"approvalRef"),None).unwrap());
    committed(b.submit(&wire("portfolio-accept","AcceptWork",json!({"workId":"producer","contract":contract("1"),
        "rootAllocationRefs":[r("producer-grant")],"inputRefs":[]}),versions()),&c,None).unwrap());
    let wait=wait(&mut b,&c,"w","portfolio-wait");
    let dep=collaboration("portfolio-dependency","ReplaceWaitDependencies",&wait,json!({"waitRef":wait,"producerRefs":[r("producer")]}),
        json!({"domain":{"ref":r("d"),"revision":"0"},"wait":{"ref":wait,"revision":"0"}}));
    assert_eq!(committed(b.submit(&serde_json::to_vec(&dep).unwrap(),&c,None).unwrap())["state"],"ADOPTED");
    let cfg=dir.path().join("portfolio-host.json");
    let grant=|work:&str,expiry:&str|json!({"principal":"reviewer","owner":"owner","work_id":work,"contract_revision":0,
        "permissions":["workbench.read"],"not_after":expiry});
    let roles=["owner","reviewer","outsider"].map(|who|json!({"token_hash":protocol::hash_bytes(who.as_bytes()),"principal":who,
        "logical_client":who,"audience":"agentos-local-host/1","not_after":"2026-10-30T00:00:00.000Z",
        "permissions":["workbench.read"],"methods":["workbench-portfolio"],"witnesses":[],
        "work_authorizations":if who=="reviewer" {json!([grant("w",DEADLINE),grant("producer","2026-10-29T00:00:10.000Z")])}
        else { json!([]) }}));
    std::fs::write(&cfg,canonical(&json!({"tenant":"t","domain":"d","credentials":roles})).unwrap()).unwrap();
    let read=|b:&mut Store,who:&str,now:&str,args:Value|host::handle_at(b,&cfg,
        &json!({"token":who,"method":"workbench-portfolio","args":args}),now.into()).unwrap();
    let first=read(&mut b,"reviewer","2026-10-29T00:00:05.000Z",json!({"limit":"1"}));
    assert_eq!(first["nextAfter"],"producer");
    let item=read(&mut b,"reviewer","2026-10-29T00:00:05.000Z",json!({"limit":"1","after":"producer"}));
    assert_eq!(item["works"][0]["mainBlocker"]["kind"],"WORK_DEPENDENCY");
    assert_eq!(item["works"][0]["dependencies"][0]["producerWorkRef"],r("producer"));
    assert_eq!(item["works"][0]["backlogAgeSeconds"],"5");
    let expired=read(&mut b,"reviewer","2026-10-29T00:00:10.000Z",json!({"limit":"8"}));
    assert_eq!(expired["works"].as_array().unwrap().len(),1);
    assert_eq!(expired["works"][0]["dependencies"],json!([]));
    assert_eq!(expired["works"][0]["mainBlocker"]["kind"],"WAIT_PENDING");
    assert_eq!(read(&mut b,"outsider",START,json!({"limit":"8"}))["works"],json!([]));
    let expiry=host::utc_from_seconds(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()+300);
    let mut actual:Value=serde_json::from_slice(&std::fs::read(&cfg).unwrap()).unwrap();
    for row in actual["credentials"].as_array_mut().unwrap() { row["not_after"]=json!(expiry); }
    actual["credentials"][1]["work_authorizations"]=json!([grant("w",&expiry)]);
    std::fs::write(&cfg,canonical(&actual).unwrap()).unwrap();
    drop(b);
    let views=native(&dir.path().join("b.db"),&cfg,vec![json!({"token":"reviewer","method":"workbench-portfolio","args":{"limit":"8"}})]);
    assert_eq!(views[0]["works"].as_array().unwrap().len(),1);
    assert_eq!(views[0]["works"][0]["workRef"],r("w"));
    assert_eq!(views[0]["works"][0]["acceptedAt"],item["works"][0]["acceptedAt"]);
}

#[test]
fn x07_replacement_checks_post_replace_graph_and_preserves_original_wait_on_both_rejections() {
    let (dir, mut b, mut c) = prepared();
    c.permissions.insert("wait.dependency".into());
    let mut keys = Vec::new();
    for index in 0..19 {
        let w = format!("producer-{index}");
        let g = format!("grant-{index}");
        let grant = wire(
            &g,
            "GrantRootResources",
            json!({"grantId":g,"resourceScopeRef":r("scope"),
            "beneficiaryRef":r("owner"),"resources":[{"dimension":"MODEL","unit":"TEST_UNITS","amount":"1"}],
            "purpose":"test-work","approvalRef":r("approval"),"expiresAt":"2026-10-30T00:00:00.000Z"}),
            json!({"domain":{"ref":r("d"),"revision":"0"},"resourceScope":{"ref":r("scope"),"revision":(index+1).to_string()}}),
        );
        committed(
            b.submit(
                &grant,
                &with_approval(c.clone(), &grant, "approvalRef"),
                None,
            )
            .unwrap(),
        );
        committed(b.submit(&wire(&w,"AcceptWork",json!({"workId":w,"contract":contract("1"),"rootAllocationRefs":[r(&g)],"inputRefs":[]}),versions()),&c,None).unwrap());
        keys.push(wait(&mut b, &c, &w, &w));
    }
    let original = wait(&mut b, &c, "w", "replace-atomic");
    let cfg = config(dir.path());
    let rpc = |b: &mut Store, method: &str, args: Value| {
        host::handle_at(
            b,
            &cfg,
            &json!({
        "token":"owner","method":method,"args":args}),
            START.into(),
        )
        .unwrap()
    };
    let replace = |b: &mut Store, req: &str, key: &Value, rev: i64, parents: Vec<Value>| {
        let versions = json!({"domain":{"ref":r("d"),"revision":"0"},"wait":{"ref":key,"revision":rev.to_string()}});
        let command = collaboration(
            req,
            "ReplaceWaitDependencies",
            key,
            json!({"waitRef":key,"producerRefs":parents}),
            versions,
        );
        committed(rpc(b, "submit", json!({"command":command})))
    };
    assert_eq!(
        replace(
            &mut b,
            "initial-dependent",
            &original,
            0,
            vec![r("producer-18")]
        )["state"],
        "ADOPTED"
    );
    assert_eq!(
        replace(&mut b, "opposite", &keys[0], 0, vec![r("w")])["state"],
        "ADOPTED"
    );
    let original_args = json!({"wait":original["objectId"]});
    let before = rpc(&mut b, "wait-recovery", original_args.clone());
    let cycle = replace(
        &mut b,
        "cycle",
        &original,
        1,
        vec![r("producer-0"), r("producer-17")],
    );
    assert_eq!(cycle["reasonCode"], "DEPENDENCY_CYCLE");
    assert_eq!(cycle["ownerRef"], r("owner"));
    assert_eq!(rpc(&mut b, "wait-recovery", original_args.clone()), before);
    for i in 1..18 {
        assert_eq!(
            replace(
                &mut b,
                &format!("chain-{i}"),
                &keys[i],
                0,
                vec![r(&format!("producer-{}", i + 1))]
            )["state"],
            "ADOPTED"
        );
    }
    let overflow = replace(&mut b, "overflow", &original, 1, vec![r("producer-1")]);
    assert_eq!(overflow["reasonCode"], "DEPENDENCY_GRAPH_LIMIT");
    assert_eq!(rpc(&mut b, "wait-recovery", original_args.clone()), before);
    assert_eq!(
        replace(
            &mut b,
            "no-cycle",
            &original,
            1,
            vec![r("producer-17"), r("producer-18")]
        )["state"],
        "ADOPTED"
    );
    let after = rpc(&mut b, "wait-recovery", original_args.clone());
    assert_eq!(after["condition"], before["condition"]);
    assert_eq!(
        after["producerRefs"],
        json!([r("producer-17"), r("producer-18")])
    );
    drop(b);
    let cold = native(
        &dir.path().join("b.db"),
        &cfg,
        vec![json!({"token":"owner","method":"wait-recovery","args":original_args})],
    );
    assert_eq!(cold[0], after);
}
