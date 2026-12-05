mod support;
use agentos_kernel::{Store, canonical, host, protocol};
use serde_json::{Value, json};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use support::{context, contract, r, versions, wire, with_approval};

const OWNER: &str = "risk-owner";
const COORD: &str = "risk-coordinator";
const BACKUP: &str = "coordinator-backup";
const RUNNER: &str = "risk-runner";
const SOURCE: &str = "inventory-source";
const REVIEW: &str = "risk-reviewer";
const ACCEPT: &str = "risk-acceptor";
const START: u64 = 1_794_268_800; // 2026-11-10T00:00:00Z

fn time(s: u64) -> String {
    host::utc_from_seconds(START + s)
}

fn risk_owner_read_context(store: &Store) -> agentos_kernel::VerifiedContext {
    let mut reader=context(store);reader.principal=OWNER.into();reader
}

struct Case {
    store: Option<Store>,
    _temp: tempfile::TempDir,
    database: PathBuf,
    credentials: PathBuf,
    revision: Value,
    seq: usize,
    now: u64,
}

impl Case {
    fn new() -> Self { Self::new_profile(false) }
    fn new_profile(hetero:bool) -> Self { Self::new_configured(hetero, None) }
    fn new_configured(hetero: bool, issuer: Option<&str>) -> Self { Self::new_with_scopes(hetero, issuer, false) }
    fn new_with_scopes(hetero: bool, issuer: Option<&str>, two_purchases: bool) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let database = temp.path().join("b.db");
        let credentials = temp.path().join("credentials.json");
        let mut b = Store::open(&database).unwrap();
        if hetero { b.bootstrap_hetero_development("t","d",&temp.path().join("empty.db")).unwrap(); }
        else { b.bootstrap_development("t", "d", "scope", "MODEL", "TEST_UNITS", 32).unwrap(); }
        b.install_development_scope("t", "d", "purchase-scope", "PURCHASE", "TEST_CNY_FEN", 24).unwrap();
        if !hetero { b.install_development_scope("t", "d", "query-scope", "QUERY", "TEST_QUERY_UNITS", 4).unwrap(); }
        if let Some(issuer) = issuer {
            b.install_development_authority_source("t", "d", issuer).unwrap();
        }
        if two_purchases {
            b.install_development_scope("t","d","p2-purchase-scope","PURCHASE","TEST_CNY_FEN",24).unwrap();
            b.install_development_scope("t","d","p2-query-scope","QUERY","TEST_QUERY_UNITS",4).unwrap();
        }
        let roles = [OWNER, COORD, RUNNER, SOURCE, REVIEW, ACCEPT, "outsider"];
        let mut c = context(&b);
        c.principal = OWNER.into();
        c.active_principals = roles.into_iter().map(str::to_owned).collect();
        c.now = time(0);
        let mut v = versions();
        v["resourceScope"] = json!({"ref":r("scope"),"revision":"0"});
        let grant = wire(
            "root",
            "GrantRootResources",
            json!({"grantId":"g","resourceScopeRef":r("scope"),
            "beneficiaryRef":r(OWNER),"resources":[{"dimension":"MODEL","unit":"TEST_UNITS","amount":"16"}],
            "purpose":"risk-review","approvalRef":r("approval"),"expiresAt":time(300)}),
            v,
        );
        // Legacy helper uses a fixed historical command deadline. Re-sign for T0.
        let grant = retime(&grant, time(400));
        let a = b
            .submit(
                &grant,
                &with_approval(c.clone(), &grant, "approvalRef"),
                None,
            )
            .unwrap();
        assert_eq!(a["status"], "COMMITTED", "{a}");
        let mut co = contract("16");
        co["ownerRef"] = r(OWNER);
        co["purpose"] = json!("risk-review");
        co["deadline"] = json!(time(180));
        co["delegationScope"]["allowedPrincipals"] = json!([r(OWNER)]);
        co["recoveryPolicy"]["ownerRef"] = r(OWNER);
        co["closeRules"]["requireAcceptedDelivery"] = json!(true);
        let accept = retime(
            &wire(
                "work",
                "AcceptWork",
                json!({"workId":"risk","contract":co,
            "rootAllocationRefs":[r("g")],"inputRefs":[]}),
                versions(),
            ),
            time(400),
        );
        let a = b.submit(&accept, &c, None).unwrap();
        assert_eq!(a["status"], "COMMITTED", "{a}");
        let entries: Vec<_> = roles.into_iter().chain([BACKUP]).map(|role| {
            let principal = if role == BACKUP { COORD } else { role };
            let grants = if role == OWNER || role == "outsider" { vec![] } else {
                vec![json!({"principal":principal,"owner":OWNER,"work_id":"risk","contract_revision":0,
                           "permissions":["risk.s1","plan.edit"],"not_after":time(400)})]
            };
            json!({"token_hash":protocol::hash_bytes(role.as_bytes()),"principal":principal,"logical_client":role,
                "audience":"agentos-local-host/1","not_after":time(400),
                "permissions":["risk.s1","plan.edit","risk.verify","delivery.accept","work.close"],
                "methods":["submit","request"],"witnesses":[],"work_authorizations":grants})
        }).collect();
        std::fs::write(
            &credentials,
            canonical(&json!({"tenant":"t","domain":"d","credentials":entries})).unwrap(),
        )
        .unwrap();
        let mut case = Self {
            store: Some(b),
            _temp: temp,
            database,
            credentials,
            revision: json!("0"),
            seq: 0,
            now: 0,
        };
        case.ok(OWNER, json!({"operation":"Enroll"}));
        case
    }

    fn command(&mut self, p: Value) -> Value {
        self.seq += 1;
        let domain = self.store.as_ref().unwrap();
        let domain = domain.domain_snapshot(&context(domain)).unwrap()["revision"].clone();
        let versions = json!({"domain":{"ref":r("d"),"revision":domain},"risk":{"ref":r("risk"),"revision":self.revision}});
        let body = json!({"kind":"COMMAND_PAYLOAD","protocolVersion":"agentos/1","schemaVersion":"1",
            "extensionId":"risk-s1-1","payloadType":"RiskReview","tenantId":"t","authorityDomain":"d",
            "targetRef":r("risk"),"expectedVersions":versions,"payload":p});
        json!({"protocolVersion":"agentos/1","schemaVersion":"1","extensionId":"risk-s1-1",
            "requestId":format!("r{}",self.seq),"payloadType":"RiskReview","targetRef":r("risk"),
            "expectedVersions":versions,"payload":p,"deadline":time(395),"payloadDigest":{"kind":"COMMAND_PAYLOAD",
            "schemaVersion":"1","algorithm":"SHA-256","hex":protocol::hash_bytes(&canonical(&body).unwrap())}})
    }

    fn rpc(&mut self, role: &str, method: &str, args: Value) -> Value {
        host::handle_at(
            self.store.as_mut().unwrap(),
            &self.credentials,
            &json!({"token":role,"method":method,"args":args}),
            time(self.now),
        )
        .unwrap()
    }

    fn submit(&mut self, role: &str, command: &Value) -> Value {
        let response = self.rpc(role, "submit", json!({"command":command}));
        if let Some(v) = response["result"].get("riskRevision") {
            self.revision = v.clone();
        }
        response
    }

    fn call(&mut self, role: &str, payload: Value) -> Value {
        let command = self.command(payload);
        self.submit(role, &command)
    }

    fn ok(&mut self, role: &str, payload: Value) -> Value {
        let got = self.call(role, payload);
        assert_eq!(got["status"], "COMMITTED", "{got}");
        got["result"].clone()
    }

    fn reject(&mut self, role: &str, payload: Value, code: &str) -> Value {
        let got = self.call(role, payload);
        assert_eq!(got["error"]["code"], code, "{got}");
        got
    }

    fn inventory(&mut self, event: &str, version: &str, quantity: &str) -> Value {
        self.ok(
            SOURCE,
            json!({"operation":"Inventory","event":event,"version":version,"quantity":quantity}),
        )
    }

    fn fixture(&self, operation: &str, input: Value) -> Value {
        let mut child = Command::new(std::env::var_os("RISK_S1_PYTHON").unwrap())
            .args(["-I", "-B"])
            .arg(std::env::var_os("RISK_S1_FIXTURE").unwrap())
            .arg(operation)
            .arg(self.database.with_file_name("inventory.db"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&canonical(&input).unwrap())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        serde_json::from_str(stdout.lines().last().unwrap()).unwrap()
    }

    fn take(&mut self) -> Value {
        self.ok(COORD, json!({"operation":"Take"}))["epoch"].clone()
    }
    fn inspect(&mut self, epoch: &Value) -> Value {
        self.ok(COORD, json!({"operation":"Inspect","epoch":epoch}))
    }

    fn begin(&mut self, epoch: &Value, round: &str) {
        self.ok(
            COORD,
            json!({"operation":"Begin","epoch":epoch,"round":round}),
        );
    }

    fn candidate(&mut self, epoch: &Value, round: &str, version: &str) -> Value {
        self.call(
            RUNNER,
            json!({"operation":"Candidate","epoch":epoch,"round":round,"report":report(version)}),
        )
    }

    fn patch_settle(&mut self, epoch: &Value, round: &str) -> Value {
        self.ok(
            COORD,
            json!({"operation":"Patch","epoch":epoch,"round":round}),
        );
        self.ok(
            REVIEW,
            json!({"operation":"Settle","epoch":epoch,"round":round}),
        )
    }

    fn dispatch(
        &mut self,
        epoch: &Value,
        round: &str,
        ordinal: &str,
        lane: &str,
        reserved: bool,
    ) -> Value {
        self.ok(
            COORD,
            json!({"operation":"Dispatch","epoch":epoch,"round":round,"ordinal":ordinal,
            "lane":lane,"reserved":reserved}),
        )["dispatch"]
            .clone()
    }

    fn complete(&mut self, who: &str, round: &str, ordinal: &str, dispatch: &Value) -> Value {
        self.ok(
            who,
            json!({"operation":"Complete","round":round,"ordinal":ordinal,
            "dispatch":dispatch,"evidence":format!("original-{round}-{ordinal}")}),
        )
    }

    fn reopen(&mut self) {
        drop(self.store.take());
        self.store = Some(Store::open(&self.database).unwrap());
        let b = self.store.as_ref().unwrap();
        assert_eq!(
            b.domain_snapshot(&context(b)).unwrap()["mode"],
            "RECOVERY_ONLY"
        );
    }

    fn retain(&mut self, label: &str) {
        let Some(root) = std::env::var_os("RISK_S1_EVIDENCE_DIR") else {
            return;
        };
        drop(self.store.take());
        let dir = PathBuf::from(root).join(label);
        std::fs::create_dir(&dir).unwrap();
        for name in ["b.db", "inventory.db"] {
            let path = self.database.with_file_name(name);
            if path.exists() {
                std::fs::copy(&path, dir.join(name)).unwrap();
            }
        }
    }

    fn close(&mut self, version: &str, phase: &str, basis: Value) -> Value {
        let b = self.store.as_ref().unwrap();
        let mut v = versions();
        v["domain"]["revision"] = b.domain_snapshot(&context(b)).unwrap()["revision"].clone();
        v["work"] = json!({"ref":r("risk"),"revision":version});
        let bytes = retime(
            &wire(
                &format!("close-{phase}"),
                "CloseWork",
                json!({"workRef":r("risk"),
            "phase":phase,"basisRefs":basis,"unresolvedDispositionRefs":[]}),
                v,
            ),
            time(395),
        );
        self.submit(OWNER, &serde_json::from_slice(&bytes).unwrap())
    }

    fn ready(&mut self, at: u64) -> Value {
        self.now = at;
        self.inventory("I2", "2", "8");
        let epoch = self.take();
        self.inspect(&epoch);
        self.begin(&epoch, "ready");
        assert_eq!(self.candidate(&epoch, "ready", "2")["status"], "COMMITTED");
        let result = self.patch_settle(&epoch, "ready");
        assert_eq!(result["progress"], true);
        result["reportDigest"].clone()
    }

    fn verify(&mut self, digest: &Value, verdict: &str, evidence: &str) -> Value {
        self.ok(REVIEW,json!({"operation":"Verify","reportDigest":digest,"verdict":verdict,"evidence":evidence}))
    }

    fn question(&mut self, digest: &Value) -> Value {
        self.verify(digest, "Pass", "review-pass");
        let q = self.ok(OWNER, json!({"operation":"OpenDelivery"}))["question"].clone();
        self.ok(ACCEPT, json!({"operation":"Claim","question":q}));
        q
    }
}

fn retime(bytes: &[u8], deadline: String) -> Vec<u8> {
    let mut cmd: Value = serde_json::from_slice(bytes).unwrap();
    cmd["deadline"] = json!(deadline);
    canonical(&cmd).unwrap()
}

fn report(version: &str) -> Value {
    json!({"supplier":"SUP-01","sku":"SKU-01","demand":"15","inventoryVersion":version,
        "inventoryEvent":format!("I{version}"),"shortfall":if version=="2"{"7"}else{"0"},
        "supplierStatement":"S1:20","uncertainty":"Supplier claim conflicts with trusted inventory; lead time unverified.","nextOwner":OWNER})
}

#[test]
fn r1_r2_r3_r5_adopts_current_inventory_and_independent_acceptance() {
    let mut s = Case::new();
    let i1 = s.fixture("inventory", json!({"version":"1"}));
    s.inventory("I1", "1", i1["quantity"].as_str().unwrap());
    let epoch = s.take();
    s.inspect(&epoch);
    s.begin(&epoch, "draft");
    let d = s.dispatch(&epoch, "draft", "0", "Model", false);
    let draft = s.fixture("candidate", i1);
    s.complete(RUNNER, "draft", "0", &d);
    assert_eq!(
        s.call(
            RUNNER,
            json!({"operation":"Candidate","epoch":epoch,"round":"draft","report":draft})
        )["status"],
        "COMMITTED"
    );
    s.now = 2;
    let i2 = s.fixture("inventory", json!({"version":"2"}));
    s.inventory("I2", "2", i2["quantity"].as_str().unwrap());
    assert_eq!(s.inventory("I2", "2", "8")["duplicate"], true);
    let cmd = s.command(json!({"operation":"Patch","epoch":epoch,"round":"draft"}));
    let stale = s.submit(COORD, &cmd);
    assert_eq!(stale["error"]["code"], "DEPENDENCY_STALE");
    assert_eq!(s.submit(COORD, &cmd), stale);
    assert!(stale["result"]["feedbackRef"]["objectId"].is_string());
    s.now = 15;
    let current = s.take();
    s.reject(
        COORD,
        json!({"operation":"Begin","epoch":epoch,"round":"late"}),
        "RISK_STALE_COORDINATOR",
    );
    s.reject(
        COORD,
        json!({"operation":"Begin","epoch":current,"round":"fix"}),
        "RISK_INSPECT_ORIGINAL_FIRST",
    );
    assert_eq!(s.inspect(&current)["feedback"].as_array().unwrap().len(), 1);
    s.begin(&current, "fix");
    let d = s.dispatch(&current, "fix", "0", "Inventory", true);
    let current_fact = s.fixture("inventory", json!({"version":"2","dispatch":d}));
    s.complete(SOURCE, "fix", "0", &d);
    let d = s.dispatch(&current, "fix", "1", "Model", false);
    let fixed = s.fixture("candidate", current_fact);
    s.complete(RUNNER, "fix", "1", &d);
    let d = s.dispatch(&current, "fix", "2", "Review", true);
    let review = s.fixture("review", fixed.clone());
    assert_eq!(review["verdict"], "Pass");
    s.ok(
        REVIEW,
        json!({"operation":"Complete","round":"fix","ordinal":"2",
            "dispatch":d,"evidence":review["evidence"]}),
    );
    let c = s.call(
        RUNNER,
        json!({"operation":"Candidate","epoch":current,"round":"fix","report":fixed}),
    );
    assert_eq!(c["status"], "COMMITTED");
    let settled = s.patch_settle(&current, "fix");
    assert_eq!(settled["progress"], true);
    let digest = &settled["reportDigest"];
    s.reject(
        OWNER,
        json!({"operation":"OpenDelivery"}),
        "VERIFICATION_UNSATISFIED",
    );
    s.reject(
        RUNNER,
        json!({"operation":"Verify","reportDigest":digest,"verdict":"Pass","evidence":"self"}),
        "DENIED",
    );
    assert_eq!(review["reportDigest"], *digest);
    s.verify(digest, "Pass", review["evidence"].as_str().unwrap());
    let q = s.ok(OWNER, json!({"operation":"OpenDelivery"}))["question"].clone();
    s.ok(ACCEPT, json!({"operation":"Claim","question":q}));
    s.reject(
        OWNER,
        json!({"operation":"Decide","question":q,"decision":"Accept"}),
        "DENIED",
    );
    let accepted = s.ok(
        ACCEPT,
        json!({"operation":"Decide","question":q,"decision":"Accept"}),
    );
    assert_eq!(accepted["outcome"]["report"]["shortfall"], "7");
    assert_eq!(accepted["outcome"]["reportDigest"], *digest);
    let b = s.store.as_ref().unwrap();
    let budget = b
        .allocation_snapshot(&risk_owner_read_context(b), "risk:MODEL:TEST_UNITS")
        .unwrap();
    assert_eq!(budget["charged"], "8");
    assert_eq!(budget["outstanding"], "0");
    let basis = json!([accepted["acceptanceRef"]]);
    assert_eq!(
        s.close("1", "BEGIN", json!([]))["result"]["commitment"],
        "CLOSING"
    );
    assert_eq!(
        s.close("2", "FINALIZE", basis)["result"]["commitment"],
        "CLOSED"
    );
    println!("S1_ACCEPTED {}", accepted);
    s.retain("r-ready");
}

#[test]
fn original_dispatch_survives_lost_ack_takeover_and_cold_reopen() {
    let mut s = Case::new();
    let first = s.take();
    s.inspect(&first);
    s.begin(&first, "original");
    let cmd=s.command(json!({"operation":"Dispatch","epoch":first,"round":"original","ordinal":"0","lane":"Inventory","reserved":true}));
    let sent = s.submit(COORD, &cmd); // caller drops the acknowledgement
    assert_eq!(sent["status"], "COMMITTED");
    s.fixture(
        "inventory",
        json!({"version":"2","dispatch":sent["result"]["dispatch"]}),
    );
    s.now = 15;
    let next = s.ok(BACKUP, json!({"operation":"Take"}))["epoch"].clone();
    s.reject(
        COORD,
        json!({"operation":"Inspect","epoch":next}),
        "RISK_STALE_COORDINATOR",
    );
    s.reject(BACKUP,json!({"operation":"Dispatch","epoch":next,"round":"original","ordinal":"1","lane":"Model","reserved":false}),"RISK_INSPECT_ORIGINAL_FIRST");
    let inspected = s.ok(BACKUP, json!({"operation":"Inspect","epoch":next}));
    let original = &inspected["originalSteps"]["original"]["steps"]["0"];
    let d = &original["dispatch"];
    assert_eq!(*d, sent["result"]["dispatch"]);
    assert_eq!(original["original_client"], COORD);
    assert_eq!(original["request"], cmd["requestId"]);
    s.reject(BACKUP,json!({"operation":"Dispatch","epoch":next,"round":"original","ordinal":"0","lane":"Review","reserved":true}),"RISK_ORIGINAL_STEP_PENDING");
    s.reopen();
    let read = s.rpc(COORD, "request", json!({"request":cmd["requestId"]}));
    assert_eq!(read["result"], sent);
    assert_eq!(read["fingerprint"], original["fingerprint"]);
    let source = s.fixture("read-original", json!({"dispatch":d}));
    assert_eq!(source, json!({"original":["I2",2,8],"readOccurrences":1}));
    assert_eq!(
        s.rpc("outsider", "request", json!({"request":cmd["requestId"]})),
        Value::Null
    );
    assert_eq!(
        s.complete(SOURCE, "original", "0", d)["status"],
        "ORIGINAL_RESOLVED"
    );
    assert_eq!(s.complete(SOURCE, "original", "0", d)["duplicate"], true);
    s.reject(
        COORD,
        json!({"operation":"Begin","epoch":next,"round":"replacement"}),
        "DOMAIN_NOT_SERVING",
    );
    s.retain("original-dispatch");
}

#[test]
fn reserve_lanes_survive_six_general_calls_and_duplicates() {
    let mut s = Case::new();
    let epoch = s.take();
    s.inspect(&epoch);
    s.begin(&epoch, "budget");
    s.begin(&epoch, "budget");
    for (i, (who, lane)) in [
        (SOURCE, "Inventory"),
        (SOURCE, "Inventory"),
        (RUNNER, "Model"),
        (RUNNER, "Model"),
        (RUNNER, "Model"),
        (REVIEW, "Review"),
    ]
    .into_iter()
    .enumerate()
    {
        let ordinal = i.to_string();
        let d = s.dispatch(&epoch, "budget", &ordinal, lane, false);
        s.complete(who, "budget", &ordinal, &d);
    }
    s.reject(COORD,json!({"operation":"Dispatch","epoch":epoch,"round":"budget","ordinal":"6","lane":"Inventory","reserved":false}),"CAPACITY_UNAVAILABLE");
    let d = s.dispatch(&epoch, "budget", "6", "Inventory", true);
    s.complete(SOURCE, "budget", "6", &d);
    let d = s.dispatch(&epoch, "budget", "7", "Review", true);
    s.complete(REVIEW, "budget", "7", &d);
    s.reject(COORD,json!({"operation":"Dispatch","epoch":epoch,"round":"budget","ordinal":"8","lane":"Review","reserved":true}),"CAPACITY_UNAVAILABLE");
    let b = s.store.as_ref().unwrap();
    let budget = b
        .allocation_snapshot(&risk_owner_read_context(b), "risk:MODEL:TEST_UNITS")
        .unwrap();
    assert_eq!(budget["charged"], "16");
    assert_eq!(budget["outstanding"], "0");
    s.retain("reserved-budget");
}

#[test]
fn original_question_window_survives_execution_deadline_and_equal_expiry_fails() {
    for at in [180, 270] {
        let mut s = Case::new();
        let digest = s.ready(150);
        let q = s.question(&digest);
        s.reopen();
        s.now = at;
        if at == 180 {
            assert_eq!(
                s.ok(
                    ACCEPT,
                    json!({"operation":"Decide","question":q,"decision":"Accept"})
                )["decision"],
                "Accept"
            );
        } else {
            s.reject(
                ACCEPT,
                json!({"operation":"Decide","question":q,"decision":"Accept"}),
                "RISK_DECISION_EXPIRED",
            );
        }
    }
}

#[test]
fn conflicting_verdicts_and_unavailable_current_reviewer_fail_closed() {
    let mut s = Case::new();
    let digest = s.ready(5);
    let q = s.question(&digest);
    s.verify(&digest, "Unknown", "review-unknown");
    s.reject(
        ACCEPT,
        json!({"operation":"Decide","question":q,"decision":"Accept"}),
        "VERIFICATION_UNSATISFIED",
    );
    s.verify(&digest, "Fail", "review-fail");
    s.reject(
        ACCEPT,
        json!({"operation":"Decide","question":q,"decision":"Accept"}),
        "VERIFICATION_UNSATISFIED",
    );
    let mut s = Case::new();
    let digest = s.ready(5);
    let q = s.question(&digest);
    let mut config: Value =
        serde_json::from_slice(&std::fs::read(&s.credentials).unwrap()).unwrap();
    config["credentials"]
        .as_array_mut()
        .unwrap()
        .retain(|row| row["principal"] != REVIEW);
    std::fs::write(&s.credentials, canonical(&config).unwrap()).unwrap();
    s.reject(
        ACCEPT,
        json!({"operation":"Decide","question":q,"decision":"Accept"}),
        "VERIFICATION_UNSATISFIED",
    );
}

#[test]
fn durable_wait_reads_early_signals_or_stops_with_owner() {
    for available in [true, false] {
        let mut s = Case::new();
        let epoch = s.take();
        s.inspect(&epoch);
        if available {
            s.inventory("I2", "2", "8");
        }
        s.ok(
            COORD,
            json!({"operation":"Wait","epoch":epoch,"minVersion":"2"}),
        );
        s.reopen();
        s.now = if available { 1 } else { 20 };
        let scan = s.ok(COORD, json!({"operation":"Scan"}));
        assert_eq!(
            scan["wait"]["state"],
            if available { "READY" } else { "EXPIRED" }
        );
        assert_eq!(scan["owner"], OWNER);
        assert_eq!(
            s.ok(COORD, json!({"operation":"Scan"}))["wait"],
            scan["wait"]
        );
    }
}

#[test]
fn same_progress_never_refreshes_rounds_and_counterevidence_recomputes_history() {
    let mut s = Case::new();
    let digest = s.ready(1);
    let epoch = json!("1");
    s.begin(&epoch, "repeat");
    assert_eq!(s.candidate(&epoch, "repeat", "2")["status"], "COMMITTED");
    assert_eq!(s.patch_settle(&epoch, "repeat")["progress"], false);
    assert_eq!(
        s.ok(
            REVIEW,
            json!({"operation":"Settle","epoch":epoch,"round":"repeat"})
        )["duplicate"],
        true
    );
    s.inventory("I2-counterevidence", "2", "9");
    assert_eq!(
        s.ok(COORD, json!({"operation":"Scan"}))["stop"],
        "NO_PROGRESS"
    );
    s.reject(
        COORD,
        json!({"operation":"Begin","epoch":epoch,"round":"new-id"}),
        "RISK_ROUND_STOPPED",
    );
    s.reject(
        REVIEW,
        json!({"operation":"Verify","reportDigest":digest,"verdict":"Pass","evidence":"old"}),
        "DEPENDENCY_STALE",
    );
    s.retain("counterevidence");
}

#[path = "support/s2_link.rs"]
mod s2_link;

#[path="support/s5_risk_cuts.rs"]
mod s5_risk_cuts;
#[path="support/rplus_managed.rs"]
mod rplus_managed;

include!("support/review_repairs.rs");

include!("support/reference_risk_executor.rs");
