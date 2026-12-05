use super::*;
use std::{
    io::{BufRead, BufReader},
    process::{Child, ChildStdout},
};

struct Coordinator {
    child: Child,
    output: BufReader<ChildStdout>,
    client: &'static str,
}

impl Coordinator {
    fn open(client: &'static str) -> Self {
        let mut child = Command::new(std::env::var_os("RISK_S1_PYTHON").unwrap())
            .args(["-I", "-B"])
            .arg(std::env::var_os("RISK_S1_FIXTURE").unwrap())
            .args(["coordinator", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut process = Self {
            child,
            output,
            client,
        };
        assert_eq!(process.receive()["ready"], process.child.id());
        process
    }

    fn send(&mut self, message: &Value) {
        let input = self.child.stdin.as_mut().unwrap();
        writeln!(input, "{message}").unwrap();
        input.flush().unwrap();
    }

    fn receive(&mut self) -> Value {
        let mut line = String::new();
        assert_ne!(self.output.read_line(&mut line).unwrap(), 0);
        serde_json::from_str(&line).unwrap()
    }

    fn submit(&mut self, case: &mut Case, command: &Value, deliver: bool) -> Value {
        self.send(command);
        let proposed = self.receive();
        assert_eq!(proposed["submit"], *command);
        let receipt = case.submit(self.client, &proposed["submit"]);
        if deliver {
            self.send(&receipt);
            assert_eq!(self.receive()["receipt"], receipt);
        }
        receipt
    }

    fn ok(&mut self, case: &mut Case, payload: Value) -> Value {
        let command = case.command(payload);
        let receipt = self.submit(case, &command, true);
        assert_eq!(receipt["status"], "COMMITTED", "{receipt}");
        receipt["result"].clone()
    }

    fn cut(&mut self) -> Value {
        let pid = self.child.id();
        self.child.kill().unwrap();
        let status = self.child.wait().unwrap();
        assert!(!status.success());
        json!({"pid":pid,"waitCompleted":true,"client":self.client})
    }
}

impl Drop for Coordinator {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn position(epoch: &Value, round: &str, lane: &str) -> Value {
    json!({"operation":"Dispatch","epoch":epoch,"round":round,"ordinal":"0","lane":lane,
           "reserved":lane=="Inventory"})
}

fn runtime(case: &Case, method: &str, input: Value) -> Value {
    let mut process = Command::new(std::env::var_os("RISK_S1_PYTHON").unwrap())
        .args(["-I", "-B"])
        .arg(std::env::var_os("RISK_S1_SOLVE_FIXTURE").unwrap())
        .arg(method)
        .arg(case.database.with_file_name("solve.db"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    process
        .stdin
        .take()
        .unwrap()
        .write_all(&canonical(&input).unwrap())
        .unwrap();
    let output = process.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    serde_json::from_str(stdout.lines().last().unwrap()).unwrap()
}

#[test]
fn wait_signal_survives_coordinator_exit_and_wakes_only_once() {
    let mut case = Case::new();
    let mut old = Coordinator::open(COORD);
    let epoch = old.ok(&mut case, json!({"operation":"Take"}))["epoch"].clone();
    old.ok(&mut case, json!({"operation":"Inspect","epoch":epoch}));
    let original = old.ok(
        &mut case,
        json!({"operation":"Wait","epoch":epoch,"minVersion":"2"}),
    );
    assert_eq!(original["wait"], "WAITING");
    let fact = case.fixture("inventory", json!({"version":"2"}));
    case.inventory("I2", "2", fact["quantity"].as_str().unwrap());
    assert_eq!(case.inventory("I2", "2", "8")["duplicate"], true);
    let exit = old.cut();
    case.now = 15;
    let mut successor = Coordinator::open(BACKUP);
    let current = successor.ok(&mut case, json!({"operation":"Take"}))["epoch"].clone();
    assert_ne!(current, epoch);
    successor.ok(&mut case, json!({"operation":"Inspect","epoch":current}));
    let ready = successor.ok(&mut case, json!({"operation":"Scan"}));
    assert_eq!(ready["wait"]["state"], "READY");
    assert_eq!(ready["owner"], OWNER);
    let repeat = successor.ok(&mut case, json!({"operation":"Scan"}));
    assert_eq!(repeat["duplicate"], true);
    assert_eq!(repeat["riskRevision"], ready["riskRevision"]);
    let mut late = Coordinator::open(COORD);
    let stale = case.command(json!({"operation":"Begin","epoch":epoch,"round":"late"}));
    assert_eq!(
        late.submit(&mut case, &stale, true)["error"]["code"],
        "RISK_STALE_COORDINATOR"
    );
    let next = successor.ok(
        &mut case,
        json!({"operation":"Begin","epoch":current,"round":"after-wait"}),
    );
    assert_eq!(next["round"], "after-wait");
    println!(
        "V40_X07_WAIT {}",
        json!({"oldExit":exit,"successorPid":successor.child.id(),
        "epoch":current,"ready":ready,"duplicate":repeat,"next":next})
    );
    case.retain("x07-wait-process");
}

#[test]
fn concurrent_round_settlements_and_coordinator_change_do_not_count_progress_twice() {
    let mut case = Case::new();
    let b = case.store.as_mut().unwrap();
    let mut owner = context(b);
    owner.principal = OWNER.into();
    owner.logical_client = OWNER.into();
    owner.now = time(0);
    owner.active_principals.insert(OWNER.into());
    owner.permissions.extend(
        [
            "run.bind",
            "run.control",
            "run.observe",
            "run.continue.prepare",
        ]
        .map(str::to_owned),
    );
    let mut v = versions();
    v["work"] = json!({"ref":r("risk"),"revision":"0"});
    v["contract"] = json!({"ref":r("contract:risk:0"),"revision":"0"});
    let attempted_binding = b.submit(&retime(&wire("risk-bind", "BindRun", json!({
        "workRef":r("risk"),"runId":"risk-original","deploymentRef":r("synthetic-deployment"),
        "scope":{"allowedRefs":[],"purposes":[]},"capabilityRequirements":[],"executionIntent":{"kind":"START"}
    }), v), time(180)), &owner, None).unwrap();
    assert_eq!(
        attempted_binding["error"]["code"], "RISK_S1_CONTRACT_REQUIRED",
        "{attempted_binding}"
    );
    let fact = case.fixture("inventory", json!({"version":"2"}));
    case.inventory("I2", "2", fact["quantity"].as_str().unwrap());
    let epoch = case.take();
    case.inspect(&epoch);
    case.begin(&epoch, "race");
    let dispatch = case.dispatch(&epoch, "race", "0", "Inventory", true);
    case.fixture("inventory", json!({"version":"2","dispatch":dispatch}));
    case.complete(SOURCE, "race", "0", &dispatch);
    assert_eq!(case.candidate(&epoch, "race", "2")["status"], "COMMITTED");
    case.ok(
        COORD,
        json!({"operation":"Patch","epoch":epoch,"round":"race"}),
    );
    let operation = json!({"operation":"Settle","epoch":epoch,"round":"race"});
    let mut first = Coordinator::open(REVIEW);
    let mut second = Coordinator::open(REVIEW);
    let a = case.command(operation.clone());
    let b = case.command(operation.clone());
    first.send(&a);
    second.send(&b);
    assert_eq!(first.receive()["submit"], a);
    assert_eq!(second.receive()["submit"], b);
    let accepted = case.submit(REVIEW, &a);
    first.send(&accepted);
    assert_eq!(first.receive()["receipt"], accepted);
    let raced = case.submit(REVIEW, &b);
    second.send(&raced);
    assert_eq!(second.receive()["receipt"], raced);
    assert_eq!(accepted["result"]["progress"], true);
    assert_eq!(raced["error"]["code"], "VERSION_CONFLICT");
    let retry = second.ok(&mut case, operation.clone());
    assert_eq!(retry["duplicate"], true);
    case.now = 15;
    let replacement = case.ok(BACKUP, json!({"operation":"Take"}))["epoch"].clone();
    let stale = case.command(operation);
    assert_eq!(
        first.submit(&mut case, &stale, true)["error"]["code"],
        "RISK_STALE_COORDINATOR"
    );
    case.ok(BACKUP, json!({"operation":"Inspect","epoch":replacement}));
    case.ok(
        BACKUP,
        json!({"operation":"Begin","epoch":replacement,"round":"same-evidence"}),
    );
    assert_eq!(
        case.candidate(&replacement, "same-evidence", "2")["status"],
        "COMMITTED"
    );
    case.ok(
        BACKUP,
        json!({"operation":"Patch","epoch":replacement,"round":"same-evidence"}),
    );
    let outcome = second.ok(
        &mut case,
        json!({"operation":"Settle","epoch":replacement,"round":"same-evidence"}),
    );
    assert_eq!(outcome["progress"], false);
    let b = case.store.as_ref().unwrap();
    let allocation = b
        .allocation_snapshot(&risk_owner_read_context(b), "risk:MODEL:TEST_UNITS")
        .unwrap();
    assert_eq!(allocation["charged"], "2");
    println!(
        "V40_X17_SETTLEMENT {}",
        json!({"concurrentOutstanding":2,"staleCas":raced["error"]["code"],
        "firstProgress":accepted["result"]["progress"],"replayedRound":retry["duplicate"],
        "nextRoundSameEvidence":outcome["progress"],"allocation":allocation,
        "legacyBindRejection":attempted_binding["error"]["code"]})
    );
    case.retain("x17-concurrent-settlement");
}

#[test]
fn risk_coordinator_process_takeover_preserves_original_round_position_and_cost() {
    for boundary in [
        "durable-rejection",
        "before-dispatch",
        "dispatch-reply-lost",
        "patch-reply-lost",
    ] {
        let mut case = Case::new();
        let mut old = Coordinator::open(COORD);
        let epoch = old.ok(&mut case, json!({"operation":"Take"}))["epoch"].clone();
        old.ok(&mut case, json!({"operation":"Inspect","epoch":epoch}));
        let initial_fact = if boundary == "durable-rejection" {
            "1"
        } else {
            "2"
        };
        let fact = case.fixture("inventory", json!({"version":initial_fact}));
        case.inventory(
            fact["event"].as_str().unwrap(),
            initial_fact,
            fact["quantity"].as_str().unwrap(),
        );
        old.ok(
            &mut case,
            json!({"operation":"Begin","epoch":epoch,"round":"original"}),
        );
        let mut lost = None;
        let mut dispatch = None;
        match boundary {
            "durable-rejection" | "patch-reply-lost" => {
                assert_eq!(
                    case.candidate(&epoch, "original", initial_fact)["status"],
                    "COMMITTED"
                );
                if boundary == "durable-rejection" {
                    let fact = case.fixture("inventory", json!({"version":"2"}));
                    case.inventory("I2", "2", fact["quantity"].as_str().unwrap());
                }
                let command =
                    case.command(json!({"operation":"Patch","epoch":epoch,"round":"original"}));
                let receipt = old.submit(&mut case, &command, false);
                if boundary == "durable-rejection" {
                    assert_eq!(receipt["error"]["code"], "DEPENDENCY_STALE");
                } else {
                    assert_eq!(receipt["status"], "COMMITTED");
                }
                lost = Some((command, receipt));
            }
            "dispatch-reply-lost" => {
                let command = case.command(position(&epoch, "original", "Model"));
                let receipt = old.submit(&mut case, &command, false);
                assert_eq!(receipt["status"], "COMMITTED");
                let original = receipt["result"]["dispatch"].clone();
                runtime(&case, "solve", json!({"dispatch":original,"fact":fact}));
                dispatch = Some(original);
                lost = Some((command, receipt));
            }
            "before-dispatch" => {}
            _ => unreachable!(),
        }
        let exit = old.cut();
        let mut successor = Coordinator::open(BACKUP);
        case.now = 15;
        let current = successor.ok(&mut case, json!({"operation":"Take"}))["epoch"].clone();
        assert_ne!(current, epoch);
        let mut late = Coordinator::open(COORD);
        let stale = case.command(position(&epoch, "original", "Model"));
        assert_eq!(
            late.submit(&mut case, &stale, true)["error"]["code"],
            "RISK_STALE_COORDINATOR"
        );
        if let Some((command, receipt)) = &lost {
            let head = case.revision.clone();
            assert_eq!(late.submit(&mut case, command, true), *receipt);
            case.revision = head;
        }
        let round = if boundary == "durable-rejection" {
            "follow-up"
        } else {
            "original"
        };
        let uninspected = case.command(position(&current, round, "Inventory"));
        assert_eq!(
            successor.submit(&mut case, &uninspected, true)["error"]["code"],
            "RISK_INSPECT_ORIGINAL_FIRST"
        );
        let state = successor.ok(&mut case, json!({"operation":"Inspect","epoch":current}));
        if boundary == "durable-rejection" {
            assert_eq!(state["feedback"].as_array().unwrap().len(), 1);
            successor.ok(
                &mut case,
                json!({"operation":"Begin","epoch":current,"round":round}),
            );
        }
        if boundary == "patch-reply-lost" {
            assert_eq!(state["originalSteps"][round]["patched"], true);
            let replay = successor.ok(
                &mut case,
                json!({"operation":"Patch","epoch":current,"round":round}),
            );
            assert_eq!(replay["duplicate"], true);
        } else {
            if let Some(original) = dispatch {
                assert_eq!(
                    state["originalSteps"][round]["steps"]["0"]["dispatch"],
                    original
                );
                let replacement = case.command(position(&current, round, "Inventory"));
                assert_eq!(
                    successor.submit(&mut case, &replacement, true)["error"]["code"],
                    "RISK_ORIGINAL_STEP_PENDING"
                );
                let recovered = runtime(&case, "read-original", json!({"dispatch":original}));
                assert_eq!(recovered["solves"], 1);
                assert_eq!(recovered["fee"], "2");
                let complete = json!({"operation":"Complete","round":round,"ordinal":"0","dispatch":original,
                                      "evidence":recovered["reportDigest"]});
                assert_eq!(
                    case.ok(RUNNER, complete.clone())["status"],
                    "ORIGINAL_RESOLVED"
                );
                assert_eq!(case.ok(RUNNER, complete)["duplicate"], true);
                assert_eq!(
                    case.call(
                        RUNNER,
                        json!({"operation":"Candidate","epoch":current,"round":round,
                    "report":recovered["report"]})
                    )["status"],
                    "COMMITTED"
                );
            } else {
                assert!(
                    state["originalSteps"]["original"]["steps"]
                        .as_object()
                        .unwrap()
                        .is_empty()
                );
                let original =
                    successor.ok(&mut case, position(&current, round, "Inventory"))["dispatch"]
                        .clone();
                case.fixture("inventory", json!({"version":"2","dispatch":original}));
                let recovered = case.fixture("read-original", json!({"dispatch":original}));
                assert_eq!(
                    recovered,
                    json!({"original":["I2",2,8],"readOccurrences":1})
                );
                case.complete(SOURCE, round, "0", &original);
                assert_eq!(
                    case.complete(SOURCE, round, "0", &original)["duplicate"],
                    true
                );
                assert_eq!(case.candidate(&current, round, "2")["status"], "COMMITTED");
            }
            successor.ok(
                &mut case,
                json!({"operation":"Patch","epoch":current,"round":round}),
            );
        }
        assert_eq!(
            case.ok(
                REVIEW,
                json!({"operation":"Settle","epoch":current,"round":round})
            )["progress"],
            true
        );
        let b = case.store.as_ref().unwrap();
        let allocation = b
            .allocation_snapshot(&risk_owner_read_context(b), "risk:MODEL:TEST_UNITS")
            .unwrap();
        assert_eq!(
            allocation["charged"],
            if boundary == "patch-reply-lost" {
                "0"
            } else {
                "2"
            }
        );
        assert_eq!(allocation["outstanding"], "0");
        println!(
            "V40_X16_TAKEOVER {}",
            json!({"checkpoint":boundary,"oldExit":exit,
            "successorPid":successor.child.id(),"round":round,"epoch":current,"allocation":allocation})
        );
        case.retain(&format!("x16-{boundary}"));
        if boundary == "dispatch-reply-lost" {
            let root = PathBuf::from(std::env::var_os("V40_S5_EVIDENCE").unwrap());
            std::fs::copy(
                case.database.with_file_name("solve.db"),
                root.join("x16-dispatch-reply-lost/solve.db"),
            )
            .unwrap();
        }
    }
}
