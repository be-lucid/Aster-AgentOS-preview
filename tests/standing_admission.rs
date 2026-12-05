mod support;

use agentos_kernel::{
    AuthorityDecision, AuthorityEffect, Store, canonical, host, protocol::hash_bytes,
};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{Arc, Barrier, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use support::{contract, r, versions, wire, with_approval};

const START: u64 = 1_793_232_000;
const MANDATE: &str = "supplier-risk-monitor";
const OWNER: &str = "risk-owner";
const SOURCE: &str = "inventory-source";
const STREAM: &str = "inventory-main";
const RESOURCE: &str = "SUP-01/SKU-01";
const BUDGET: &str = "standing-budget";

fn time(offset: u64) -> String {
    host::utc_from_seconds(START + offset)
}

fn scope() -> Value {
    json!({"sourceRef":r(SOURCE),"sourceStreamRef":r(STREAM),"resourceRef":r(RESOURCE)})
}

fn extension(
    request: &str,
    kind: &str,
    target: &str,
    domain: &str,
    compare: (&str, &str, &str),
    payload: Value,
) -> Value {
    let (key, object, version) = compare;
    let expected = json!({"domain":{"ref":r("d"),"revision":domain},
                          (key):{"ref":r(object),"revision":version}});
    let mut command = json!({"protocolVersion":"agentos/1","schemaVersion":"1","extensionId":"v40-standing-1",
        "requestId":request,"payloadType":kind,"targetRef":r(target),"expectedVersions":expected,
        "payload":payload,"deadline":time(600),"payloadDigest":{"kind":"COMMAND_PAYLOAD",
           "schemaVersion":"1","algorithm":"SHA-256"}});
    refresh_digest(&mut command);
    command
}

fn publish(request: &str, revision: &str, start: u64) -> Value {
    extension(
        request,
        "PublishStandingMandate",
        MANDATE,
        "0",
        ("mandate", MANDATE, revision),
        json!({"mandateRef":r(MANDATE),"templateRef":r("risk-review/1"),
         "triggerMode":"EVENT_OR_TICK","triggerRuleRef":r("inventory-threshold-15/1"),
         "effectiveFromSlot":time(start),"admissionGrantRef":r("standing-delegation"),
         "ownerRef":r(OWNER),"scope":scope(),"budgetRef":r(BUDGET),
         "validFrom":time(0),"validUntil":time(500),"stopPolicy":"COMPLETE_INDEPENDENT_WORK"}),
    )
}

struct Case {
    store: Store,
    cfg: PathBuf,
    db: PathBuf,
    _dir: tempfile::TempDir,
}

fn configure(path: &Path) {
    let roles = [
        ("publisher", vec!["standing.publish", "standing.stop", "standing.read"]),
        (
            "services",
            vec![
                "standing.trigger",
                "standing.admit",
                "standing.read",
                "standing.dispatch",
            ],
        ),
        (
            "manual",
            vec!["standing.trigger", "standing.admit", "standing.read"],
        ),
        (
            "outsider",
            vec![
                "standing.publish",
                "standing.trigger",
                "standing.admit",
                "standing.read",
            ],
        ),
        (SOURCE, vec!["standing.observe", "standing.read"]),
        (OWNER, vec!["standing.read", "risk.s1", "work.accept"]),
        ("legacy", vec!["work.accept"]),
    ]
    .map(|(role, permissions)| {
        json!({"token_hash":hash_bytes(role.as_bytes()),
        "principal":role,"logical_client":role,"audience":"agentos-local-host/1",
        "not_after":time(900),"permissions":permissions,
        "methods":["submit","request","standing-candidate","standing-dispatches","standing-scan-head","standing-source-head","domain"],
        "witnesses":if role == SOURCE { json!(["standing-observations"]) } else { json!([]) }})
    });
    std::fs::write(path, canonical(&json!({"tenant":"t","domain":"d","credentials":roles,
       "standing_sources":[{"source":SOURCE,"stream":STREAM,"resource":RESOURCE,"readers":[]}],
       "standing_mandates":[{"mandate":MANDATE,"publisher":"publisher","owner":OWNER,
          "source":SOURCE,"stream":STREAM,"resource":RESOURCE,"budget":BUDGET,
          "grant":"standing-delegation","admission_principals":["services","manual"],"not_after":time(700)}]
    })).unwrap()).unwrap();
}

impl Case {
    fn new(budget: i64) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("b.db");
        let cfg = dir.path().join("creds.json");
        let mut store = Store::open(&db).unwrap();
        store
            .bootstrap_development("t", "d", "scope", "MODEL", "TEST_UNITS", 160)
            .unwrap();
        store
            .install_development_scope("t", "d", BUDGET, "MODEL", "TEST_UNITS", budget)
            .unwrap();
        configure(&cfg);
        Self {
            store,
            cfg,
            db,
            _dir: dir,
        }
    }
    fn reopen(self) -> Self {
        let Self {
            store,
            cfg,
            db,
            _dir,
        } = self;
        drop(store);
        let store = Store::open(&db).unwrap();
        Self {
            store,
            cfg,
            db,
            _dir,
        }
    }
    fn rpc(
        &mut self,
        role: &str,
        method: &str,
        args: Value,
        witness: Value,
        now: u64,
    ) -> Result<Value, String> {
        host::handle_at(
            &mut self.store,
            &self.cfg,
            &json!({"token":role,"method":method,
            "args":args,"witnesses":witness}),
            time(now),
        )
    }
    fn submit(&mut self, role: &str, command: &Value, now: u64) -> Value {
        self.rpc(role, "submit", json!({"command":command}), json!({}), now)
            .unwrap()
    }
    fn observe(
        &mut self,
        sequence: u64,
        version: u64,
        value: &str,
        effective: u64,
        now: u64,
    ) -> Value {
        let fact = json!({"onHand":value});
        let mut payload = scope();
        payload.as_object_mut().unwrap().extend(json!({
             "sourceSeq":sequence.to_string(),"sourceVersion":version.to_string(),"eventId":format!("inv-{sequence}"),
             "effectiveAt":time(effective),"expiresAt":time(400),
             "contentDigest":hash_bytes(&canonical(&fact).unwrap()),"witnessRef":r("inventory-witness")
        }).as_object().unwrap().clone());
        let command = extension(
            &format!("obs-{sequence}"),
            "AdoptStandingObservation",
            STREAM,
            "0",
            ("sourceStream", STREAM, "0"),
            payload,
        );
        let result = self
            .rpc(
                SOURCE,
                "submit",
                json!({"command":command}),
                json!({"standing-observations":{"inventory-witness":fact}}),
                now,
            )
            .unwrap();
        assert_eq!(result["status"], "COMMITTED", "{result}");
        result["result"]["observationRef"].clone()
    }
    fn number(&self, query: &str) -> i64 {
        Connection::open(&self.db)
            .unwrap()
            .query_row(query, [], |row| row.get(0))
            .unwrap()
    }
}

fn tick(request: &str, slot: u64, version: &str) -> Value {
    extension(
        request,
        "RecordTriggerCandidate",
        MANDATE,
        "0",
        ("mandate", MANDATE, version),
        json!({"mandateRef":r(MANDATE),"branch":"TICK","resourceRef":r(RESOURCE),
            "slotStartUtc":time(slot),"observationRefs":[]}),
    )
}

fn event(request: &str, before: Value, after: Value, version: &str) -> Value {
    extension(
        request,
        "RecordTriggerCandidate",
        MANDATE,
        "0",
        ("mandate", MANDATE, version),
        json!({"mandateRef":r(MANDATE),"branch":"EVENT","observationRefs":[before,after]}),
    )
}

fn admit(request: &str, candidate: &Value) -> Value {
    let id = candidate["candidateRef"]["objectId"].as_str().unwrap();
    let revision = candidate["revision"].as_str().unwrap();
    extension(
        request,
        "AdmitTriggeredWork",
        MANDATE,
        "0",
        ("candidate", id, revision),
        json!({"candidateRef":candidate["candidateRef"]}),
    )
}

fn committed(reply: Value) -> Value {
    assert_eq!(reply["status"], "COMMITTED", "{reply}");
    reply["result"].clone()
}

#[test]
fn signed_mandate_control_keeps_another_resource_serving_and_requires_explicit_resume() {
    use ed25519_dalek::{Signer,SigningKey};
    let mut case=Case::new(64);
    case.store.install_development_scope("t","d","other-budget","MODEL","TEST_UNITS",64).unwrap();
    let signer=SigningKey::from_bytes(&[61;32]);
    let db=Connection::open(&case.db).unwrap();
    let installation:String=db.query_row("SELECT installation_id FROM authority_installation",[],|r|r.get(0)).unwrap();
    drop(db);
    let mut cfg:Value=serde_json::from_slice(&std::fs::read(&case.cfg).unwrap()).unwrap();
    cfg["standing_authority_issuers"]=json!({"fixture-c":{"public_key_hex":signer.verifying_key().to_bytes().iter().map(|b|format!("{b:02x}")).collect::<String>(),
        "trust_revision":"1"}});
    cfg["standing_mandates"][0]["authority_issuer"]=json!("fixture-c");
    cfg["standing_mandates"].as_array_mut().unwrap().push(json!({"mandate":"other","publisher":"publisher","owner":OWNER,
        "source":SOURCE,"stream":"other-stream","resource":"SUP-01/SKU-02","budget":"other-budget","grant":"other-grant",
        "admission_principals":["services"],"not_after":time(700),"authority_issuer":"fixture-c"}));
    cfg["standing_sources"].as_array_mut().unwrap().push(json!({"source":SOURCE,"stream":"other-stream","resource":"SUP-01/SKU-02","readers":[]}));
    let relay=&mut cfg["credentials"][0];
    relay["permissions"].as_array_mut().unwrap().push(json!("standing.authority.adopt"));
    relay["methods"].as_array_mut().unwrap().push(json!("standing-authority-adopt"));
    std::fs::write(&case.cfg,canonical(&cfg).unwrap()).unwrap();
    let packet=|other:bool, seq:u64, effect:&str, purpose:&str| {
        let (mandate,resource,grant)=if other { ("other","SUP-01/SKU-02","other-grant") }
            else { (MANDATE,RESOURCE,"standing-delegation") };
        let body=json!({"version":"standing-authority-1","issuerId":"fixture-c","trustRevision":"1",
            "audience":format!("agentos/1:kernel:{installation}"),"decisionId":format!("{mandate}-decision-{seq}"),
            "sequence":seq.to_string(),"effect":effect,"notAfter":time(600),"mandateRef":r(mandate),"resourceRef":r(resource),
            "purpose":purpose,"publisherRef":r("publisher"),"grantRef":r(grant),
            "admissionPrincipals":if effect=="ALLOW"{json!(["services"])}else{json!([])}});
        let message=[b"agentos-standing-authority/1\0".as_slice(),&canonical(&body).unwrap()].concat();
        json!({"statement":body,"signature":signer.sign(&message).to_bytes().iter().map(|b|format!("{b:02x}")).collect::<String>()})
    };
    let adopt=|case:&mut Case,p:Value,now|case.rpc("publisher","standing-authority-adopt",p,json!({}),now);
    assert_eq!(case.submit("publisher",&publish("unguarded","0",0),0)["error"]["code"],"AUTHORIZATION_UNAVAILABLE");
    assert_eq!(adopt(&mut case,packet(false,1,"ALLOW","purchase"),0).unwrap_err(),"EVIDENCE_REQUIRED");
    adopt(&mut case,packet(false,1,"ALLOW","risk-review"),0).unwrap();
    adopt(&mut case,packet(true,1,"ALLOW","risk-review"),0).unwrap();
    committed(case.submit("publisher",&publish("primary","0",0),0));
    let scope2=json!({"sourceRef":r(SOURCE),"sourceStreamRef":r("other-stream"),"resourceRef":r("SUP-01/SKU-02")});
    let mut other=publish("other","0",0);
    other["targetRef"]=r("other"); other["expectedVersions"]["mandate"]["ref"]=r("other");
    other["payload"]["mandateRef"]=r("other"); other["payload"]["scope"]=scope2.clone();
    other["payload"]["budgetRef"]=r("other-budget"); other["payload"]["admissionGrantRef"]=r("other-grant");
    refresh_digest(&mut other);
    committed(case.submit("publisher",&other,0));
    case.observe(1,1,"8",1,1);
    alternate_sample(&mut case,SOURCE,"other-stream",&scope2,1,"8",1);
    let pending=committed(case.submit("services",&tick("old-slot",0,"1"),15));
    assert_eq!(case.submit("manual",&admit("no-manual-delegation",&pending),15)["error"]["code"],"NOT_VISIBLE");
    assert_eq!(adopt(&mut case,packet(false,3,"ALLOW","risk-review"),16).unwrap()["gap"],true);
    let wait=committed(case.submit("services",&admit("gap-holds",&pending),16));
    assert_eq!(wait["reasonCode"],"AUTHORIZATION_UNAVAILABLE");
    let deny=packet(false,2,"DENY","risk-review");
    let revoked=adopt(&mut case,deny.clone(),17).unwrap();
    assert_eq!(revoked["control"]["closedThroughSlot"],time(0));
    assert_eq!(committed(case.submit("services",&admit("revoked",&wait),17))["state"],"REJECTED");
    let mut other_tick=tick("other-slot",0,"1");
    other_tick["targetRef"]=r("other"); other_tick["expectedVersions"]["mandate"]["ref"]=r("other");
    other_tick["payload"]["mandateRef"]=r("other"); other_tick["payload"]["resourceRef"]=r("SUP-01/SKU-02");
    refresh_digest(&mut other_tick);
    let other_candidate=committed(case.submit("services",&other_tick,17));
    let mut other_admit=admit("other-admit",&other_candidate);
    other_admit["targetRef"]=r("other"); refresh_digest(&mut other_admit);
    assert_eq!(committed(case.submit("services",&other_admit,17))["authorityDecisionRef"],r("other-decision-1"));
    assert_eq!(case.submit("publisher",&publish("cannot-resume","1",30),17)["error"]["code"],"CONFLICT_HELD");
    committed(case.submit("publisher",&resume_command("resume-scoped",revoked["control"]["closureRef"].clone(),30),17));
    let future=committed(case.submit("services",&tick("future-slot",30,"2"),45));
    assert_eq!(committed(case.submit("services",&admit("future-admit",&future),45))["authorityDecisionRef"],r(&format!("{MANDATE}-decision-3")));
    let mut case=case.reopen();
    assert_eq!(adopt(&mut case,deny.clone(),46).unwrap(),revoked);
    let expiry=host::utc_from_seconds(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()+300);
    for row in cfg["credentials"].as_array_mut().unwrap() { row["not_after"]=json!(expiry); }
    std::fs::write(&case.cfg,canonical(&cfg).unwrap()).unwrap();
    let Case {store,cfg,db,_dir}=case;
    drop(store);
    let mut host=HostProcess::start(&db,&cfg,false);
    host.send("publisher","standing-authority-adopt",deny,json!({}));
    assert_eq!(host.receive(),revoked);
    host.send("services","standing-scan-head",json!({"mandateRef":r("other")}),json!({}));
    assert!(host.receive()["control"].is_null());
    host.close();
}

fn alternate_sample(case:&mut Case, actor:&str, stream:&str, scoped:&Value, seq:u64, quantity:&str, at:u64) -> Value {
    let fact=json!({"onHand":quantity});
    let mut payload=scoped.clone();
    payload.as_object_mut().unwrap().extend(json!({"sourceSeq":seq.to_string(),"sourceVersion":seq.to_string(),
        "eventId":format!("{stream}-{seq}"),"effectiveAt":time(at),"expiresAt":time(500),
        "contentDigest":hash_bytes(&canonical(&fact).unwrap()),"witnessRef":r("stock")}).as_object().unwrap().clone());
    let cmd=extension(&format!("{stream}-{seq}"),"AdoptStandingObservation",stream,"0",("sourceStream",stream,"0"),payload);
    committed(case.rpc(actor,"submit",json!({"command":cmd}),json!({"standing-observations":{"stock":fact}}),at).unwrap())["observationRef"].clone()
}

#[test]
fn a_future_slot_locks_its_new_source_and_threshold_without_changing_an_open_slot() {
    let mut case=Case::new(64);
    let mut cfg:Value=serde_json::from_slice(&std::fs::read(&case.cfg).unwrap()).unwrap();
    let mut backup=cfg["credentials"].as_array().unwrap().iter().find(|row|row["principal"]==SOURCE).unwrap().clone();
    backup["token_hash"]=json!(hash_bytes(b"backup")); backup["principal"]=json!("backup"); backup["logical_client"]=json!("backup");
    cfg["credentials"].as_array_mut().unwrap().push(backup);
    cfg["standing_sources"].as_array_mut().unwrap().push(json!({"source":"backup","stream":"backup-stream","resource":RESOURCE,"readers":[]}));
    cfg["standing_mandates"][0]["alternate_sources"]=json!([{"source":"backup","stream":"backup-stream"}]);
    std::fs::write(&case.cfg,canonical(&cfg).unwrap()).unwrap();
    committed(case.submit("publisher",&publish("original-publication","0",0),0));
    let before=case.observe(1,1,"20",1,1); let after=case.observe(2,2,"12",5,5);
    let scoped=json!({"sourceRef":r("backup"),"sourceStreamRef":r("backup-stream"),"resourceRef":r(RESOURCE)});
    let mut future=publish("publish-backup","1",30);
    future["payload"]["scope"]=scoped.clone(); future["payload"]["triggerRuleRef"]=r("inventory-threshold-10/1");
    refresh_digest(&mut future);
    committed(case.submit("publisher",&future,6));
    let old=committed(case.submit("services",&event("old-threshold",before,after.clone(),"1"),6));
    let old=committed(case.submit("services",&admit("old-admit",&old),6));
    assert_eq!(old["selectedBranch"],"EVENT");
    let alt1=alternate_sample(&mut case,"backup","backup-stream",&scoped,1,"20",31);
    let alt2=alternate_sample(&mut case,"backup","backup-stream",&scoped,2,"12",32);
    assert_eq!(case.submit("services",&event("under-15-only",alt1,alt2,"2"),32)["error"]["code"],"TRIGGER_NOT_ELIGIBLE");
    let inv=alternate_sample(&mut case,"backup","backup-stream",&scoped,3,"8",33);
    let scan=extension("both-sources","ScanStandingMandate",MANDATE,"0",("mandate",MANDATE,"2"),
        json!({"mandateRef":r(MANDATE),"limit":"16"}));
    let head=committed(case.submit("services",&scan,33));
    let next=head["entries"].as_array().unwrap().iter().find(|row|row["slotStartUtc"]==time(30) && row["state"]=="PENDING").unwrap().clone();
    let new=committed(case.submit("services",&admit("backup-admit",&next),33));
    assert_eq!(new["triggerBasis"]["facts"][1]["observationRef"],inv);
    assert_ne!(old["triggerRuleDigest"],new["triggerRuleDigest"]);
    assert_eq!(case.number("SELECT count(*) FROM standing_admissions"),2);

    let old_work = old["workRef"]["objectId"].as_str().unwrap();
    let new_work = new["workRef"]["objectId"].as_str().unwrap();
    let inventory = cfg["credentials"].as_array_mut().unwrap().iter_mut()
        .find(|row| row["principal"] == SOURCE).unwrap();
    inventory["permissions"].as_array_mut().unwrap().push(json!("risk.s1"));
    inventory["work_authorizations"] = json!([old_work, new_work].map(|work| json!({
        "principal":SOURCE,"owner":OWNER,"work_id":work,"contract_revision":0,
        "permissions":["risk.s1"],"not_after":time(700)
    })));
    std::fs::write(&case.cfg, canonical(&cfg).unwrap()).unwrap();

    let risk = |request, work, revision, payload| {
        let mut cmd = extension(request, "RiskReview", work, "0", ("risk",work,revision), payload);
        cmd["extensionId"] = json!("risk-s1-1");
        refresh_digest(&mut cmd);
        cmd
    };
    for (request, work) in [("enroll-old", old_work), ("enroll-new", new_work)] {
        committed(case.submit(OWNER, &risk(request, work, "0", json!({"operation":"Enroll"})), 34));
    }
    let original = json!({"operation":"Inventory","event":after["objectId"],"version":"2","quantity":"12"});
    let replacement = json!({"operation":"Inventory","event":inv["objectId"],"version":"3","quantity":"8"});
    for (request, work, inventory) in [("old-cannot-read-new", old_work, replacement.clone()),
                                        ("new-cannot-read-old", new_work, original.clone())] {
        let rejected = case.submit(SOURCE, &risk(request, work, "1", inventory), 34);
        assert_eq!(rejected["error"]["code"], "DEPENDENCY_STALE", "{rejected}");
    }
    committed(case.submit(SOURCE, &risk("old-reads-original", old_work, "1", original), 34));
    committed(case.submit(SOURCE, &risk("new-reads-replacement", new_work, "1", replacement), 34));
}

#[test]
fn managed_template_is_explicit_and_preserves_the_original_work_scope() {
    let mut case = Case::new(32);
    let mut publication = publish("managed-disabled", "0", 0);
    publication["payload"]["templateRef"] = r("risk-review-managed/1");
    refresh_digest(&mut publication);
    assert_eq!(case.submit("publisher", &publication, 0)["status"], "REJECTED");

    let mut cfg: Value = serde_json::from_slice(&std::fs::read(&case.cfg).unwrap()).unwrap();
    cfg["standing_mandates"][0]["managed_execution"] = json!(true);
    cfg["credentials"].as_array_mut().unwrap().push(json!({
        "token_hash":hash_bytes(b"coordinator"),"principal":"risk-coordinator","logical_client":"coordinator",
        "audience":"agentos-local-host/1","not_after":time(700),"permissions":["risk.s1","plan.edit"],
        "methods":["submit"],"witnesses":[]
    }));
    std::fs::write(&case.cfg, canonical(&cfg).unwrap()).unwrap();
    publication["requestId"] = json!("managed-enabled");
    committed(case.submit("publisher", &publication, 0));
    case.observe(1, 1, "8", 1, 1);
    let candidate = committed(case.submit("services", &tick("ready", 0, "1"), 15));
    let accepted = committed(case.submit("services", &admit("admit-managed", &candidate), 15));
    let db = Connection::open(&case.db).unwrap();
    let body: Vec<u8> = db.query_row("SELECT body FROM work_contracts WHERE work_id=?1",
        [accepted["workRef"]["objectId"].as_str().unwrap()], |row| row.get(0)).unwrap();
    let actual: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(actual["dataScope"]["allowedRefs"], json!([r(RESOURCE)]));
    assert_eq!(actual["toolScope"]["allowedRefs"], json!([r("native.model.1")]));
    assert_eq!(actual["modelScope"]["allowedRefs"], json!([r("deepseek-flash")]));
    assert_eq!(actual["ownerRef"], r(OWNER));
    let work = accepted["workRef"]["objectId"].as_str().unwrap();
    let command = |name, revision, operation| {
        let mut cmd = extension(name,"RiskReview",work,"0",("risk",work,revision),json!({"operation":operation}));
        cmd["extensionId"] = json!("risk-s1-1");
        refresh_digest(&mut cmd);
        cmd
    };
    committed(case.submit(OWNER,&command("owner-enroll","0","Enroll"),16));
    let lease = committed(case.submit("coordinator",&command("coordinator-take","1","Take"),16));
    assert_eq!(lease["epoch"], "1");
}

#[test]
fn tick_first_event_later_concurrent_admission_and_cold_readback() {
    let mut case = Case::new(64);
    assert!(
        case.rpc(
            "outsider",
            "submit",
            json!({"command":publish("bad","0",0)}),
            json!({}),
            0
        )
        .is_err()
    );
    assert_eq!(
        committed(case.submit("publisher", &publish("publish", "0", 0), 0))["revision"],
        "1"
    );
    let i1 = case.observe(1, 1, "20", 1, 1);
    let cycle = committed(case.submit("services", &tick("cycle", 0, "1"), 15));
    assert_eq!(cycle["selectedBranch"], "TICK");
    let i2 = case.observe(2, 2, "8", 16, 16);
    let edge = committed(case.submit("manual", &event("event", i1, i2, "1"), 16));
    assert_eq!(cycle["candidateRef"], edge["candidateRef"]);
    assert_eq!(edge["selectedBranch"], "EVENT");

    let auto = admit("admit-auto", &edge);
    let human = admit("admit-manual", &edge);
    let case = Arc::new(Mutex::new(case));
    let barrier = Arc::new(Barrier::new(2));
    let results = std::thread::scope(|threads| {
        let threads: Vec<_> = [("services", &auto), ("manual", &human)]
            .into_iter()
            .map(|(actor, cmd)| {
                let case = case.clone();
                let barrier = barrier.clone();
                threads.spawn(move || {
                    barrier.wait();
                    case.lock().unwrap().submit(actor, cmd, 16)
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect::<Vec<_>>()
    });
    let a = committed(results[0].clone());
    let b = committed(results[1].clone());
    assert_eq!(a, b);
    assert_eq!(a["selectedBranch"], "EVENT");
    let mut case = Arc::into_inner(case).unwrap().into_inner().unwrap();
    assert_eq!(case.number("SELECT count(*) FROM standing_admissions"), 1);
    assert_eq!(case.number("SELECT count(*) FROM work_items"), 1);
    assert_eq!(case.number("SELECT count(*) FROM obligations"), 1);
    assert_eq!(case.number("SELECT sum(approved) FROM allocations"), 16);
    assert_eq!(
        case.number("SELECT available FROM resource_scopes WHERE scope_id='standing-budget'"),
        48
    );
    assert_eq!(
        case.number("SELECT count(*) FROM outbox WHERE destination='STANDING'"),
        1
    );
    assert_eq!(
        case.rpc(
            "services",
            "standing-dispatches",
            json!({"mandateRef":r(MANDATE),"limit":"16"}),
            json!({}),
            16
        )
        .unwrap()["messages"][0]["body"]["workRef"],
        a["workRef"]
    );
    let work = a["workRef"]["objectId"].as_str().unwrap();
    let enroll = extension(
        "enroll",
        "RiskReview",
        work,
        "0",
        ("risk", work, "0"),
        json!({"operation":"Enroll"}),
    );
    let mut enroll = enroll;
    enroll["extensionId"] = json!("risk-s1-1");
    refresh_digest(&mut enroll);
    assert_eq!(
        committed(case.submit(OWNER, &enroll, 17))["obligation"],
        "VO-R1"
    );

    let mut case = case.reopen();
    assert_eq!(
        case.rpc("services", "domain", json!({}), json!({}), 18)
            .unwrap()["mode"],
        "RECOVERY_ONLY"
    );
    assert_eq!(case.submit("services", &auto, 18), results[0]);
    assert_eq!(case.submit("manual", &human, 18), results[1]);
    let args = json!({"mandateRef":r(MANDATE),"candidateRef":edge["candidateRef"]});
    assert_eq!(
        case.rpc("manual", "standing-candidate", args.clone(), json!({}), 18)
            .unwrap()["admission"],
        a
    );
    assert!(
        case.rpc("outsider", "standing-candidate", args, json!({}), 18)
            .is_err()
    );
}

#[test]
fn old_accept_work_is_guarded_by_reference_route_and_replays_prior_results() {
    let mut case = Case::new(64);
    let mut c = support::context(&case.store);
    c.now = time(0);
    c.active_principals.insert(OWNER.into());
    let mut expected = versions();
    expected["resourceScope"] = json!({"ref":r("scope"),"revision":"0"});
    for (index, grant, purpose) in [
        (0, "old-risk", "risk-review"),
        (1, "blocked-risk", "risk-review"),
        (2, "ordinary", "test-work"),
    ] {
        expected["resourceScope"]["revision"] = json!(index.to_string());
        let request = wire(
            grant,
            "GrantRootResources",
            json!({"grantId":grant,"resourceScopeRef":r("scope"),
            "beneficiaryRef":r(OWNER),"resources":[{"dimension":"MODEL","unit":"TEST_UNITS","amount":"16"}],
            "purpose":purpose,"approvalRef":r("approval"),"expiresAt":"2026-10-30T00:00:00.000Z"}),
            expected.clone(),
        );
        committed(
            case.store
                .submit(
                    &request,
                    &with_approval(c.clone(), &request, "approvalRef"),
                    None,
                )
                .unwrap(),
        );
    }
    let old_accept = |request, work, purpose, grant| {
        let mut work_contract = contract("16");
        work_contract["ownerRef"] = r(OWNER);
        work_contract["purpose"] = json!(purpose);
        serde_json::from_slice::<Value>(&wire(
            request,
            "AcceptWork",
            json!({"workId":work,
            "contract":work_contract,"rootAllocationRefs":[r(grant)],"inputRefs":[]}),
            versions(),
        ))
        .unwrap()
    };
    let old = old_accept("old-accept", "old-work", "risk-review", "old-risk");
    let historical = case.submit("legacy", &old, 0);
    committed(historical.clone());
    committed(case.submit("publisher", &publish("publish", "0", 0), 0));
    assert_eq!(case.submit("legacy", &old, 0), historical);
    for (actor, req) in [("legacy", "renamed-1"), (OWNER, "renamed-2")] {
        let new = old_accept(req, req, "risk-review", "blocked-risk");
        assert_eq!(
            case.submit(actor, &new, 0)["error"]["code"],
            "STANDING_ADMISSION_REQUIRED"
        );
    }
    let normal = old_accept("unrelated", "other-work", "test-work", "ordinary");
    committed(case.submit("legacy", &normal, 0));
    assert_eq!(case.number("SELECT count(*) FROM work_items"), 2);
    assert_eq!(
        case.number(
            "SELECT amount FROM root_grants WHERE grant_id='blocked-risk' AND state='UNBOUND'"
        ),
        16
    );
    let mut case = case.reopen();
    assert_eq!(case.submit("legacy", &old, 1), historical);
}

#[test]
fn failed_final_write_rolls_back_work_budget_and_receipt_then_exact_retry_survives_restart() {
    let mut case = Case::new(32);
    committed(case.submit("publisher", &publish("publish", "0", 0), 0));
    case.observe(1, 1, "20", 1, 1);
    let candidate = committed(case.submit("services", &tick("tick", 0, "1"), 15));
    let request = admit("fault-admission", &candidate);
    let db = Connection::open(&case.db).unwrap();
    db.execute_batch(
        "CREATE TRIGGER fail_final_transition BEFORE UPDATE ON standing_candidates
        WHEN NEW.state='ADMITTED' BEGIN SELECT RAISE(ABORT,'test admission cut'); END;",
    )
    .unwrap();
    let failed = case
        .rpc(
            "services",
            "submit",
            json!({"command":request}),
            json!({}),
            15,
        )
        .unwrap_err();
    assert!(
        failed.starts_with("STORAGE_ERROR:") && failed.contains("test admission cut"),
        "{failed}"
    );
    for table in [
        "work_items",
        "work_contracts",
        "allocations",
        "allocation_grant_origins",
        "root_grants",
        "obligations",
        "standing_admissions",
        "outbox",
    ] {
        assert_eq!(
            case.number(&format!("SELECT count(*) FROM {table}")),
            0,
            "{table}"
        );
    }
    assert_eq!(
        case.number("SELECT available FROM resource_scopes WHERE scope_id='standing-budget'"),
        32
    );
    assert_eq!(
        case.number("SELECT count(*) FROM command_results WHERE request_id='fault-admission'"),
        0
    );
    let args = json!({"mandateRef":r(MANDATE),"candidateRef":candidate["candidateRef"]});
    let old = case
        .rpc(
            "services",
            "standing-candidate",
            args.clone(),
            json!({}),
            15,
        )
        .unwrap();
    assert_eq!(old["state"], "PENDING");
    assert_eq!(old["revision"], candidate["revision"]);
    db.execute_batch("DROP TRIGGER fail_final_transition;")
        .unwrap();
    drop(db);

    // Discard the transport result and use only the original command identity after cold open.
    let lost = case.rpc(
        "services",
        "submit",
        json!({"command":request}),
        json!({}),
        15,
    );
    assert!(lost.is_ok());
    drop(lost);
    let mut case = case.reopen();
    let original = case
        .rpc(
            "services",
            "request",
            json!({"request":"fault-admission"}),
            json!({}),
            16,
        )
        .unwrap();
    let recovered = case.submit("services", &request, 16);
    assert_eq!(original["result"], recovered);
    let receipt = committed(recovered);
    assert_eq!(receipt["state"], "ADMITTED");
    assert_eq!(
        case.rpc("manual", "standing-candidate", args, json!({}), 16)
            .unwrap()["admission"],
        receipt
    );
    assert_eq!(case.number("SELECT count(*) FROM standing_admissions"), 1);
    assert_eq!(
        case.number("SELECT available FROM resource_scopes WHERE scope_id='standing-budget'"),
        16
    );
    assert_eq!(
        case.number("SELECT count(*) FROM outbox WHERE destination='STANDING'"),
        1
    );
}

#[test]
fn gap_heals_on_original_slot_and_capacity_wait_expires_at_the_original_deadline() {
    let mut case = Case::new(16);
    committed(case.submit("publisher", &publish("publish", "0", 0), 0));
    assert_eq!(
        case.submit("services", &tick("future", 30, "1"), 1)["error"]["code"],
        "SLOT_NOT_OPEN"
    );
    case.observe(1, 1, "20", 1, 1);
    let early = committed(case.submit("services", &tick("early", 0, "1"), 14));
    assert_eq!(early["reasonCode"], "TICK_NOT_DUE");
    let low = case.observe(3, 3, "8", 16, 16);
    let held = committed(case.submit("services", &admit("gap", &early), 16));
    assert_eq!(held["reasonCode"], "SOURCE_GAP");
    assert_eq!(held["candidateRef"], early["candidateRef"]);
    assert_eq!(case.number("SELECT count(*) FROM standing_admissions"), 0);
    case.observe(2, 2, "20", 12, 17);
    let accepted = committed(case.submit("manual", &admit("after-gap", &held), 17));
    assert_eq!(accepted["selectedBranch"], "EVENT");
    let next_low = case.observe(4, 4, "7", 31, 31);
    let no_edge = case.submit("services", &event("still-low", low, next_low, "1"), 31);
    assert_eq!(no_edge["error"]["code"], "TRIGGER_NOT_ELIGIBLE");
    let next = committed(case.submit("services", &tick("next-tick", 30, "1"), 45));
    assert_ne!(next["candidateRef"], early["candidateRef"]);
    assert_eq!(next["selectedBranch"], "TICK");
    let full = committed(case.submit("services", &admit("capacity", &next), 45));
    assert_eq!(full["reasonCode"], "CAPACITY_UNAVAILABLE");
    assert_eq!(full["ownerRef"], r(OWNER));
    assert_eq!(full["notAfter"], time(120));
    let seen_again = committed(case.submit("manual", &tick("capacity-duplicate", 30, "1"), 46));
    assert_eq!(seen_again, full);
    let expired = committed(case.submit("services", &admit("equal-expiry", &full), 120));
    assert_eq!(expired["state"], "EXPIRED");
    assert_eq!(expired["candidateRef"], full["candidateRef"]);
    assert_eq!(case.number("SELECT count(*) FROM standing_admissions"), 1);
    assert_eq!(
        case.number("SELECT available FROM resource_scopes WHERE scope_id='standing-budget'"),
        0
    );
}

#[test]
fn single_resource_slot_waits_for_full_return_and_reoffers_in_the_same_second() {
    let mut case = Case::new(64);
    let mut cfg: Value = serde_json::from_slice(&std::fs::read(&case.cfg).unwrap()).unwrap();
    cfg["standing_mandates"][0]["single_inflight"] = json!(true);
    let owner = cfg["credentials"].as_array_mut().unwrap().iter_mut()
        .find(|row| row["principal"] == OWNER).unwrap();
    owner["permissions"].as_array_mut().unwrap().push(json!("resource.return"));
    std::fs::write(&case.cfg, canonical(&cfg).unwrap()).unwrap();

    committed(case.submit("publisher", &publish("publish", "0", 0), 0));
    case.observe(1, 1, "8", 1, 1);
    let first = committed(case.submit("services", &tick("first-tick", 0, "1"), 15));
    let active = committed(case.submit("services", &admit("first-work", &first), 15));
    let next = committed(case.submit("services", &tick("next-tick", 30, "1"), 45));
    let waiting = committed(case.submit("services", &admit("wait-for-resource", &next), 45));
    assert_eq!(waiting["reasonCode"], "CAPACITY_UNAVAILABLE");
    let scan = |request| extension(request, "ScanStandingMandate", MANDATE, "0",
        ("mandate", MANDATE, "1"), json!({"mandateRef":r(MANDATE),"limit":"16"}));
    let before = committed(case.submit("services", &scan("before-close"), 45));
    assert_eq!(before["head"]["capacityAvailable"], false);

    // The full Host matrix closes through R5 and CloseWork. Here isolate the allocation boundary.
    let work = active["workRef"]["objectId"].as_str().unwrap();
    Connection::open(&case.db).unwrap().execute(
        "UPDATE work_items SET commitment='CLOSED' WHERE work_id=?1", [work],
    ).unwrap();
    let allocation = active["allocationRef"]["objectId"].as_str().unwrap();
    let return_quota = |request, revision, amount| {
        serde_json::from_slice::<Value>(&wire(request, "ReturnAllocation",
            json!({"allocationRef":r(allocation),"amount":amount,"finalityEvidenceRefs":[]}),
            json!({"domain":{"ref":r("d"),"revision":"0"},"allocation":{"ref":r(allocation),"revision":revision}}))).unwrap()
    };
    committed(case.submit(OWNER, &return_quota("partial-return", "0", "8"), 45));
    let held = committed(case.submit("manual", &admit("still-held", &waiting), 45));
    assert_eq!(held["reasonCode"], "CAPACITY_UNAVAILABLE");
    committed(case.submit(OWNER, &return_quota("final-return", "1", "8"), 45));
    let woke = committed(case.submit("services", &scan("after-return"), 45));
    assert_eq!(woke["head"]["capacityAvailable"], true);
    let pending = woke["entries"].as_array().unwrap().iter()
        .find(|entry| entry["candidateRef"] == waiting["candidateRef"]).unwrap();
    assert_eq!(pending["state"], "PENDING");
    assert_eq!(committed(case.submit("services", &admit("new-work", pending), 45))["state"], "ADMITTED");
    assert_eq!(case.number("SELECT count(*) FROM standing_admissions"), 2);
}

#[test]
fn later_publication_is_future_only_and_open_slots_keep_their_locked_rule() {
    let mut case = Case::new(64);
    committed(case.submit("publisher", &publish("publish", "0", 0), 0));
    case.observe(1, 1, "20", 1, 1);
    let first = committed(case.submit("services", &tick("first", 0, "1"), 15));
    let past = case.submit("publisher", &publish("retroactive", "1", 0), 15);
    assert_eq!(past["error"]["code"], "CONFLICT_HELD");
    assert_eq!(
        committed(case.submit("publisher", &publish("future-revision", "1", 30), 15))["revision"],
        "2"
    );
    let reread = committed(case.submit("manual", &tick("old-slot", 0, "1"), 16));
    assert_eq!(reread["candidateRef"], first["candidateRef"]);
    assert_eq!(reread["revision"], first["revision"]);
    let old = committed(case.submit("services", &admit("old-slot-admit", &reread), 16));
    assert_eq!(old["slotRuleRevision"], "1");
    assert_eq!(old["adoptedMandateRevision"], "2");
    let stale = case.submit("manual", &tick("stale-rule", 30, "1"), 45);
    assert_eq!(stale["error"]["code"], "VERSION_CONFLICT");
    let current = committed(case.submit("manual", &tick("new-slot", 30, "2"), 45));
    assert_eq!(current["slotRuleRevision"], "2");
    let accepted = committed(case.submit("manual", &admit("new-slot-admit", &current), 45));
    assert_ne!(old["workRef"], accepted["workRef"]);
    assert_eq!(case.number("SELECT count(*) FROM standing_admissions"), 2);
    assert_eq!(
        case.number("SELECT available FROM resource_scopes WHERE scope_id='standing-budget'"),
        32
    );
}

#[test]
fn newly_configured_admitter_is_only_authorized_for_its_published_slot_revision() {
    let mut case = Case::new(32);
    committed(case.submit("publisher", &publish("publish", "0", 0), 0));
    case.observe(1, 1, "20", 1, 1);
    let first = committed(case.submit("services", &tick("first", 0, "1"), 15));
    let mut config: Value = serde_json::from_slice(&std::fs::read(&case.cfg).unwrap()).unwrap();
    config["standing_mandates"][0]["admission_principals"]
        .as_array_mut()
        .unwrap()
        .push(json!("outsider"));
    std::fs::write(&case.cfg, canonical(&config).unwrap()).unwrap();
    assert_eq!(
        case.submit("outsider", &admit("new-grant-old-slot", &first), 16)["error"]["code"],
        "NOT_VISIBLE"
    );
    committed(case.submit("publisher", &publish("rev-two", "1", 30), 16));
    let old = case.submit("outsider", &tick("old-rule", 0, "1"), 17);
    assert_eq!(old["error"]["code"], "NOT_VISIBLE");
    let new = committed(case.submit("outsider", &tick("new-rule", 30, "2"), 45));
    assert_eq!(
        committed(case.submit("outsider", &admit("new-authorized", &new), 45))["state"],
        "ADMITTED"
    );
    assert_eq!(case.number("SELECT count(*) FROM standing_admissions"), 1);
}

#[test]
fn multiple_edges_select_earliest_and_late_tick_preserves_original_admission() {
    let mut case = Case::new(32);
    committed(case.submit("publisher", &publish("publish", "0", 0), 0));
    let first_high = case.observe(1, 1, "20", 1, 1);
    let first_low = case.observe(2, 2, "8", 5, 5);
    let high = case.observe(3, 3, "21", 7, 7);
    let low = case.observe(4, 4, "7", 9, 9);
    let edge = committed(case.submit("manual", &event("later-edge", high, low, "1"), 9));
    assert_eq!(edge["basis"]["facts"][0]["observationRef"], first_high);
    assert_eq!(edge["basis"]["facts"][1]["observationRef"], first_low);
    let admitted = committed(case.submit("services", &admit("event-first", &edge), 9));
    let late = committed(case.submit("manual", &tick("late-tick", 0, "1"), 15));
    assert_eq!(late["candidateRef"], edge["candidateRef"]);
    assert_eq!(late["state"], "ADMITTED");
    assert_eq!(
        committed(case.submit("manual", &admit("again", &late), 15)),
        admitted
    );
    assert_eq!(case.number("SELECT count(*) FROM standing_admissions"), 1);
    assert_eq!(
        case.number("SELECT available FROM resource_scopes WHERE scope_id='standing-budget'"),
        16
    );
}

#[test]
fn adopted_domain_revocation_stops_pending_slots_and_new_allow_cannot_reopen_them() {
    let mut case = Case::new(32);
    case.store
        .install_development_authority_source("t", "d", "standing-c")
        .unwrap();
    let install = case.store.storage_identity().unwrap()["authorityInstallationId"]
        .as_str()
        .unwrap()
        .to_owned();
    let adopt = |case: &mut Case, seq, at, effect| {
        let reference = format!("decision-{seq}");
        let mut ctx = support::context(&case.store);
        ctx.now = time(at);
        ctx.permissions
            .extend(["grant.adopt".into(), "revoke.adopt".into()]);
        ctx.verified_evidence.insert(reference.clone());
        let (op, field) = if effect == AuthorityEffect::Deny {
            ("AdoptRevocation", "signedRevocationRef")
        } else {
            ("AdoptGrant", "signedDecisionRef")
        };
        ctx.authority_decisions.insert(
            reference.clone(),
            AuthorityDecision {
                issuer_id: "standing-c".into(),
                decision_id: reference.clone(),
                tenant_id: "t".into(),
                authority_domain: "d".into(),
                audience: format!("agentos/1:kernel:{install}"),
                sequence: seq,
                trust_revision: 1,
                effect,
                scope: "DOMAIN_EXECUTION".into(),
                not_after: time(500),
                profile: "DEV_SYNTHETIC".into(),
            },
        );
        let command = wire(&reference, op, json!({(field):r(&reference)}), versions());
        committed(case.store.submit(&command, &ctx, None).unwrap());
    };
    adopt(&mut case, 1, 0, AuthorityEffect::Allow);
    committed(case.submit("publisher", &publish("publish", "0", 0), 0));
    case.observe(1, 1, "20", 1, 1);
    let candidate = committed(case.submit("services", &tick("cycle", 0, "1"), 15));
    adopt(&mut case, 2, 16, AuthorityEffect::Deny);
    adopt(&mut case, 3, 17, AuthorityEffect::Allow);
    let revision = case.submit("publisher", &publish("try-reopen", "1", 30), 17);
    assert_eq!(revision["error"]["code"], "CONFLICT_HELD");
    let blocked = committed(case.submit("manual", &admit("revoked", &candidate), 17));
    assert_eq!(blocked["state"], "REJECTED");
    assert_eq!(blocked["reasonCode"], "AUTHORITY_REVOKED");
    assert_eq!(case.number("SELECT count(*) FROM standing_admissions"), 0);
    assert_eq!(
        case.number("SELECT available FROM resource_scopes WHERE scope_id='standing-budget'"),
        32
    );
    let read = case
        .rpc(
            "publisher",
            "standing-scan-head",
            json!({"mandateRef":r(MANDATE)}),
            json!({}),
            18,
        )
        .unwrap();
    let restore = resume_command(
        "restore-after-revoke",
        read["control"]["closureRef"].clone(),
        60,
    );
    committed(case.submit("publisher", &restore, 18));
    let late = committed(case.submit("services", &tick("late-revoked", 30, "1"), 45));
    assert_eq!(late["state"], "REJECTED");
    let fresh = committed(case.submit("services", &tick("after-regrant", 60, "2"), 75));
    assert_eq!(
        committed(case.submit("services", &admit("fresh-after-regrant", &fresh), 75))["state"],
        "ADMITTED"
    );
}

struct HostProcess {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl HostProcess {
    fn start(db: &Path, cfg: &Path, initialize: bool) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_kernel-host"));
        command
            .arg(db)
            .arg(cfg)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        if initialize {
            command.arg("--initialize-dev");
        }
        let mut child = command.spawn().unwrap();
        let input = child.stdin.take().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            input,
            output,
        }
    }
    fn send(&mut self, role: &str, method: &str, args: Value, witnesses: Value) {
        writeln!(
            self.input,
            "{}",
            json!({"token":role,"method":method,"args":args,"witnesses":witnesses})
        )
        .unwrap();
        self.input.flush().unwrap();
    }
    fn receive(&mut self) -> Value {
        let mut line = String::new();
        assert!(
            self.output.read_line(&mut line).unwrap() > 0,
            "Host exited before replying"
        );
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert!(reply.get("ok").is_some(), "{reply}");
        reply["ok"].clone()
    }
    fn close(self) {
        let Self {
            mut child,
            input,
            output: _,
        } = self;
        drop(input);
        assert!(child.wait().unwrap().success());
    }
}

fn refresh_digest(command: &mut Value) {
    let body = json!({"kind":"COMMAND_PAYLOAD","protocolVersion":command["protocolVersion"],
        "schemaVersion":command["schemaVersion"],"extensionId":command["extensionId"],
        "payloadType":command["payloadType"],"tenantId":"t","authorityDomain":"d",
        "targetRef":command["targetRef"],"expectedVersions":command["expectedVersions"],
        "payload":command["payload"]});
    command["payloadDigest"]["hex"] = json!(hash_bytes(&canonical(&body).unwrap()));
}

fn scan_command(request: &str, domain: &str, head: &str, limit: u8) -> Value {
    extension(
        request,
        "ScanStandingMandate",
        MANDATE,
        domain,
        ("mandate", MANDATE, head),
        json!({"mandateRef":r(MANDATE),"limit":limit.to_string()}),
    )
}

fn stop_command(request: &str, domain: &str) -> Value {
    extension(
        request,
        "StopStandingMandate",
        MANDATE,
        domain,
        ("mandate", MANDATE, "1"),
        json!({"mandateRef":r(MANDATE),"scope":scope(),"causeRef":r("requested-stop")}),
    )
}

fn correction(event_id: &str, line: Value, old: Value, effective_at: &str) -> (Value, Value) {
    let fact = json!({"onHand":"8"});
    let mut payload = scope();
    payload.as_object_mut().unwrap().extend(json!({"sourceSeq":"3","sourceVersion":"3","eventId":event_id,
        "effectiveAt":effective_at,"expiresAt":time(400),"contentDigest":hash_bytes(&canonical(&fact).unwrap()),
        "witnessRef":r("source-correction"),"kind":"CORRECTION","lineageRef":line,"supersedesRef":old})
        .as_object().unwrap().clone());
    (
        extension(
            "correct",
            "AdoptStandingObservation",
            STREAM,
            "0",
            ("sourceStream", STREAM, "0"),
            payload,
        ),
        json!({"standing-observations":{"source-correction":fact}}),
    )
}

#[test]
fn pending_and_consumed_edges_have_different_cross_slot_correction_results() {
    for consumed in [false, true] {
        let mut case = Case::new(64);
        committed(case.submit("publisher", &publish("publish", "0", 0), 0));
        let high = case.observe(1, 1, "20", 1, 1);
        let low = case.observe(2, 2, "8", 5, 5);
        let edge = committed(case.submit(
            "services",
            &event("first-edge", high.clone(), low.clone(), "1"),
            5,
        ));
        if consumed {
            committed(case.submit("services", &admit("first-admit", &edge), 5));
        }
        let (change, witness) = correction("inv-2", low.clone(), low.clone(), &time(31));
        let changed = case
            .rpc(SOURCE, "submit", json!({"command":change}), witness, 10)
            .unwrap();
        let change_result = committed(changed.clone());
        assert_eq!(change_result["disposition"], "CORRECTED");
        let old = case
            .rpc(
                "services",
                "standing-candidate",
                json!({"mandateRef":r(MANDATE),"candidateRef":edge["candidateRef"]}),
                json!({}),
                10,
            )
            .unwrap();
        assert_eq!(old["state"], if consumed { "ADMITTED" } else { "WAITING" });
        let moved_edge = event(
            "moved-edge",
            high,
            change_result["observationRef"].clone(),
            "1",
        );
        let target = committed(case.submit("services", &moved_edge, 31));
        if consumed {
            assert_eq!(target["reasonCode"], "TICK_NOT_DUE");
            let early = committed(case.submit("services", &admit("attempt-repeat", &target), 31));
            assert_eq!(early["state"], "WAITING");
            assert_eq!(case.number("SELECT count(*) FROM standing_admissions"), 1);
            assert_eq!(
                case.number("SELECT count(*) FROM standing_basis_reviews"),
                1
            );
            let cycle = committed(case.submit("services", &tick("independent-tick", 30, "1"), 45));
            assert_eq!(
                committed(case.submit("services", &admit("tick-admit", &cycle), 45))["selectedBranch"],
                "TICK"
            );
        } else {
            assert_eq!(target["selectedBranch"], "EVENT");
            assert_eq!(
                committed(case.submit("services", &admit("target-admit", &target), 31))["selectedBranch"],
                "EVENT"
            );
        }
        let mut case = case.reopen();
        assert_eq!(
            case.rpc(SOURCE, "submit", json!({"command":change}), json!({}), 46)
                .unwrap(),
            changed
        );
        assert_eq!(
            case.number("SELECT count(*) FROM standing_consumed_lineages"),
            1
        );
        assert_eq!(
            case.number("SELECT count(*) FROM standing_admissions"),
            if consumed { 2 } else { 1 }
        );
    }
}

#[test]
fn authenticated_correction_fork_is_committed_and_exact_resolution_updates_current_head() {
    let mut case = Case::new(32);
    committed(case.submit("publisher", &publish("publish", "0", 0), 0));
    case.observe(1, 1, "20", 1, 1);
    let low = case.observe(2, 2, "8", 5, 5);
    let (change, witness) = correction("inv-2", low.clone(), low.clone(), &time(6));
    let accepted = committed(
        case.rpc(
            SOURCE,
            "submit",
            json!({"command":change}),
            witness.clone(),
            6,
        )
        .unwrap(),
    );
    let (mut fork, _) = correction("inv-2", low.clone(), low.clone(), &time(7));
    fork["requestId"] = json!("fork");
    refresh_digest(&mut fork);
    let original = case
        .rpc(
            SOURCE,
            "submit",
            json!({"command":fork}),
            witness.clone(),
            7,
        )
        .unwrap();
    let dispute = committed(original.clone());
    assert_eq!(dispute["disposition"], "DISPUTED");
    assert_eq!(
        case.rpc(SOURCE, "standing-source-head", scope(), json!({}), 7)
            .unwrap()["eligibility"],
        "DISPUTED"
    );
    let (mut resolve, _) = correction("inv-2", low, accepted["observationRef"].clone(), &time(8));
    resolve["requestId"] = json!("resolve");
    resolve["payload"]["sourceSeq"] = json!("4");
    resolve["payload"]["sourceVersion"] = json!("4");
    resolve["payload"]["resolvesDisputeRef"] = dispute["disputeRef"].clone();
    refresh_digest(&mut resolve);
    let resolution = committed(
        case.rpc(SOURCE, "submit", json!({"command":resolve}), witness, 8)
            .unwrap(),
    );
    assert_eq!(
        case.rpc(SOURCE, "submit", json!({"command":fork}), json!({}), 8)
            .unwrap(),
        original
    );
    let head = case
        .rpc(SOURCE, "standing-source-head", scope(), json!({}), 8)
        .unwrap();
    assert_eq!(head["eligibility"], "CURRENT");
    assert_eq!(
        head["current"]["observationRef"],
        resolution["observationRef"]
    );
}

fn resume_command(request: &str, closure: Value, start: u64) -> Value {
    let mut command = publish(request, "1", start);
    command["payload"]["closureRef"] = closure;
    command["payload"]["resumeFromSlot"] = json!(time(start));
    refresh_digest(&mut command);
    command
}

#[test]
fn stop_then_future_resume_rejects_materialized_and_late_closed_slots() {
    let mut case = Case::new(64);
    committed(case.submit("publisher", &publish("first", "0", 0), 0));
    case.observe(1, 1, "20", 1, 1);
    let old = committed(case.submit("services", &tick("pending-old", 0, "1"), 15));
    let stop = stop_command("stop", "0");
    let stop_receipt = case.submit("publisher", &stop, 16);
    let closure = committed(stop_receipt.clone());
    assert_eq!(closure["closedThroughSlot"], time(0));
    assert_eq!(
        case.submit("publisher", &publish("publish-cannot-resume", "1", 60), 31)["error"]["code"],
        "CONFLICT_HELD"
    );
    let future = resume_command("resume", closure["closureRef"].clone(), 90);
    let resumed = committed(case.submit("publisher", &future, 61));
    assert_eq!(resumed["resumeFromSlot"], time(90));
    assert_eq!(resumed["closedThroughSlot"], time(60));
    let old = committed(case.submit("manual", &admit("attempt-old", &old), 61));
    assert_eq!(old["state"], "REJECTED");
    let late = committed(case.submit("services", &tick("unmaterialized-old", 60, "1"), 76));
    assert_eq!(late["state"], "REJECTED");
    assert_eq!(
        case.submit("services", &tick("not-yet-open", 90, "2"), 89)["error"]["code"],
        "SLOT_NOT_OPEN"
    );
    let newer = committed(case.submit("services", &tick("first-resumed", 90, "2"), 105));
    assert_eq!(
        committed(case.submit("services", &admit("post-resume", &newer), 105))["state"],
        "ADMITTED"
    );
    assert_eq!(case.number("SELECT count(*) FROM standing_admissions"), 1);
    let mut case = case.reopen();
    assert_eq!(case.submit("publisher", &stop, 106), stop_receipt);
    let head = case
        .rpc(
            "services",
            "standing-scan-head",
            json!({"mandateRef":r(MANDATE)}),
            json!({}),
            106,
        )
        .unwrap();
    assert_eq!(head["control"]["closedThroughSlot"], time(60));
    assert_eq!(head["control"]["originalClosedThroughSlot"], time(0));
}

#[test]
fn native_cold_scan_compacts_long_outage_and_keeps_cursor_on_replay() {
    let Case {
        mut store,
        cfg,
        db,
        _dir,
    } = Case::new(32);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let initial = now - now % 30 - 600;
    let utc = host::utc_from_seconds;
    let mut config: Value = serde_json::from_slice(&std::fs::read(&cfg).unwrap()).unwrap();
    for row in config["credentials"].as_array_mut().unwrap() {
        row["not_after"] = json!(utc(now + 600));
    }
    config["standing_mandates"][0]["not_after"] = json!(utc(now + 600));
    std::fs::write(&cfg, canonical(&config).unwrap()).unwrap();
    let retime = |mut cmd: Value| {
        cmd["deadline"] = json!(utc(now + 180));
        refresh_digest(&mut cmd);
        cmd
    };
    let mut first = publish("native-old-mandate", "0", 0);
    first["payload"]["validFrom"] = json!(utc(initial));
    first["payload"]["effectiveFromSlot"] = json!(utc(initial));
    first["payload"]["validUntil"] = json!(utc(now + 500));
    committed(
        host::handle_at(
            &mut store,
            &cfg,
            &json!({"token":"publisher","method":"submit",
        "args":{"command":retime(first)}}),
            utc(initial),
        )
        .unwrap(),
    );
    let warm = retime(scan_command("before-outage", "0", "1", 1));
    let warm = committed(
        host::handle_at(
            &mut store,
            &cfg,
            &json!({"token":"services","method":"submit",
        "args":{"command":warm}}),
            utc(initial + 15),
        )
        .unwrap(),
    );
    assert_eq!(warm["head"]["nextTick"], utc(initial + 30));
    drop(store);

    let mut process = HostProcess::start(&db, &cfg, false);
    process.send("services", "domain", json!({}), json!({}));
    let domain = process.receive();
    assert_eq!(domain["mode"], "RECOVERY_ONLY");
    let revision = domain["revision"].as_str().unwrap();
    let page = retime(scan_command("cold-scan", revision, "1", 16));
    process.send("services", "submit", json!({"command":page}), json!({}));
    let result = process.receive();
    let scan = committed(result.clone());
    let skipped = scan["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["disposition"] == "MISSED")
        .unwrap();
    assert_eq!(skipped["firstSlot"], utc(initial + 30));
    assert!(
        scan["head"]["missedSlots"]
            .as_str()
            .unwrap()
            .parse::<i64>()
            .unwrap()
            >= 17
    );
    assert!(
        scan["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["state"] == "EXPIRED" && row["slotStartUtc"] == utc(initial))
    );
    process.send("services", "submit", json!({"command":page}), json!({}));
    assert_eq!(process.receive(), result);
    process.send(
        "services",
        "standing-scan-head",
        json!({"mandateRef":r(MANDATE)}),
        json!({}),
    );
    assert_eq!(process.receive(), scan["head"]);
    let stop = retime(stop_command("cold-stop", revision));
    process.send("publisher", "submit", json!({"command":stop}), json!({}));
    let original_stop = process.receive();
    assert!(committed(original_stop.clone())["closureRef"].is_object());
    process.close();
    let mut reopened = HostProcess::start(&db, &cfg, false);
    reopened.send("publisher", "submit", json!({"command":stop}), json!({}));
    assert_eq!(reopened.receive(), original_stop);
    reopened.close();
    let sqlite = Connection::open(&db).unwrap();
    assert_eq!(
        sqlite
            .query_row(
                "SELECT count(*) FROM standing_scan_ranges WHERE disposition='MISSED'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert_eq!(
        sqlite
            .query_row("SELECT count(*) FROM work_items", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn native_host_serializes_two_queued_admissions_and_replays_after_process_restart() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("host.db");
    let cfg = dir.path().join("creds.json");
    configure(&cfg);
    let wall = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let expires = host::utc_from_seconds(wall() + 600);
    let mut config: Value = serde_json::from_slice(&std::fs::read(&cfg).unwrap()).unwrap();
    for entry in config["credentials"].as_array_mut().unwrap() {
        entry["not_after"] = json!(expires);
    }
    config["standing_mandates"][0]["budget"] = json!("scope");
    config["standing_mandates"][0]["not_after"] = json!(expires);
    std::fs::write(&cfg, canonical(&config).unwrap()).unwrap();
    let mut process = HostProcess::start(&db, &cfg, true);
    process.send("services", "domain", json!({}), json!({}));
    assert_eq!(process.receive()["mode"], "SERVING");
    let remaining = 30 - wall() % 30;
    if remaining <= 3 {
        std::thread::sleep(Duration::from_secs(remaining));
    }
    let now = wall();
    let slot = host::utc_from_seconds(now - now % 30);
    let effective = host::utc_from_seconds(now);
    let retime = |mut command: Value| {
        command["deadline"] = json!(expires);
        refresh_digest(&mut command);
        command
    };
    let mut publish = publish("native-publish", "0", 0);
    publish["payload"]["budgetRef"] = r("scope");
    publish["payload"]["effectiveFromSlot"] = json!(slot);
    publish["payload"]["validFrom"] = json!(slot);
    publish["payload"]["validUntil"] = json!(expires);
    process.send(
        "publisher",
        "submit",
        json!({"command":retime(publish)}),
        json!({}),
    );
    committed(process.receive());

    let mut evidence = Vec::new();
    for (seq, amount) in [("1", "20"), ("2", "8")] {
        let fact = json!({"onHand":amount});
        let mut payload = scope();
        payload.as_object_mut().unwrap().extend(json!({
            "sourceSeq":seq,"sourceVersion":seq,"eventId":format!("native-{seq}"),
            "effectiveAt":effective,"expiresAt":expires,"contentDigest":hash_bytes(&canonical(&fact).unwrap()),
            "witnessRef":r("native-witness"),
        }).as_object().unwrap().clone());
        let command = extension(
            &format!("native-observation-{seq}"),
            "AdoptStandingObservation",
            STREAM,
            "0",
            ("sourceStream", STREAM, "0"),
            payload,
        );
        process.send(
            SOURCE,
            "submit",
            json!({"command":retime(command)}),
            json!({"standing-observations":{"native-witness":fact}}),
        );
        evidence.push(committed(process.receive())["observationRef"].clone());
    }
    let first_event = event("native-edge", evidence[0].clone(), evidence[1].clone(), "1");
    process.send(
        "services",
        "submit",
        json!({"command":retime(first_event)}),
        json!({}),
    );
    let candidate = committed(process.receive());
    let auto = retime(admit("native-auto", &candidate));
    let manual = retime(admit("native-manual", &candidate));
    process.send("services", "submit", json!({"command":auto}), json!({}));
    process.send("manual", "submit", json!({"command":manual}), json!({}));
    let original = process.receive();
    assert_eq!(committed(original.clone()), committed(process.receive()));
    let target_slot = now - now % 30 + 30;
    let target_time = host::utc_from_seconds(target_slot + 1);
    let (mut moved, witness) = correction(
        "native-2",
        evidence[1].clone(),
        evidence[1].clone(),
        &target_time,
    );
    moved["payload"]["expiresAt"] = json!(expires);
    let moved = retime(moved);
    process.send(SOURCE, "submit", json!({"command":moved}), witness);
    let original_change = process.receive();
    let changed = committed(original_change.clone());
    assert_eq!(changed["disposition"], "CORRECTED");
    let delay = (target_slot + 1).saturating_sub(wall());
    std::thread::sleep(Duration::from_secs(delay));
    let moved_edge = event(
        "moved-native-edge",
        evidence[0].clone(),
        changed["observationRef"].clone(),
        "1",
    );
    process.send(
        "services",
        "submit",
        json!({"command":retime(moved_edge)}),
        json!({}),
    );
    let after = committed(process.receive());
    assert_eq!(after["slotStartUtc"], host::utc_from_seconds(target_slot));
    assert_ne!(after["selectedBranch"], "EVENT");
    if after["state"] == "WAITING" {
        let retry = retime(admit("moved-native-attempt", &after));
        process.send("manual", "submit", json!({"command":retry}), json!({}));
        assert_eq!(committed(process.receive())["reasonCode"], "TICK_NOT_DUE");
    }
    let stop = retime(stop_command("native-stop-original", "0"));
    process.send("publisher", "submit", json!({"command":stop}), json!({}));
    let stopped = process.receive();
    let closure = committed(stopped.clone());
    let future = host::utc_from_seconds((wall() / 30 + 2) * 30);
    let mut resume = resume_command("native-resume", closure["closureRef"].clone(), 60);
    resume["payload"]["budgetRef"] = r("scope");
    resume["payload"]["resumeFromSlot"] = json!(future);
    resume["payload"]["effectiveFromSlot"] = json!(future);
    resume["payload"]["validFrom"] = json!(slot);
    resume["payload"]["validUntil"] = json!(expires);
    process.send(
        "publisher",
        "submit",
        json!({"command":retime(resume)}),
        json!({}),
    );
    assert_eq!(committed(process.receive())["resumeFromSlot"], future);
    let closed = retime(admit("no-old-slot-reopen", &after));
    process.send("services", "submit", json!({"command":closed}), json!({}));
    assert_eq!(committed(process.receive())["state"], "REJECTED");
    process.close();

    let mut cold = HostProcess::start(&db, &cfg, false);
    cold.send("services", "domain", json!({}), json!({}));
    assert_eq!(cold.receive()["mode"], "RECOVERY_ONLY");
    cold.send("services", "submit", json!({"command":auto}), json!({}));
    assert_eq!(cold.receive(), original);
    cold.send(SOURCE, "submit", json!({"command":moved}), json!({}));
    assert_eq!(cold.receive(), original_change);
    cold.send("publisher", "submit", json!({"command":stop}), json!({}));
    assert_eq!(cold.receive(), stopped);
    cold.send(
        "manual",
        "standing-candidate",
        json!({"mandateRef":r(MANDATE),
        "candidateRef":candidate["candidateRef"]}),
        json!({}),
    );
    assert_eq!(cold.receive()["admission"], original["result"]);
    cold.close();
    let sqlite = Connection::open(db).unwrap();
    let count = |query| {
        sqlite
            .query_row(query, [], |row| row.get::<_, i64>(0))
            .unwrap()
    };
    assert_eq!(count("SELECT count(*) FROM work_items"), 1);
    assert_eq!(count("SELECT sum(approved) FROM allocations"), 16);
    assert_eq!(
        count("SELECT count(*) FROM outbox WHERE destination='STANDING'"),
        1
    );
}
