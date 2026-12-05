use super::*;

fn call_policy(script: &str, input: &Value) -> Value {
    let mut child = Command::new(std::env::var_os("RISK_S1_PYTHON").unwrap())
        .args(["-I", "-B", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&canonical(input).unwrap())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    serde_json::from_str(stdout.lines().last().unwrap()).unwrap()
}

fn choose(case: &Case, policy: &str, inspection: &Value, candidates: &Value) -> (Value, Value) {
    let b = case.store.as_ref().unwrap();
    let budget = b
        .allocation_snapshot(&risk_owner_read_context(b), "risk:MODEL:TEST_UNITS")
        .unwrap();
    let quantity = |name: &str| budget[name].as_str().unwrap().parse::<i64>().unwrap();
    let input = json!({"policy":policy,"originalSteps":inspection["originalSteps"],
        "feedback":inspection["feedback"],"candidates":candidates,
        "state":{"now":case.now,"deadline":30,
                 "remaining":quantity("approved")-quantity("charged")-quantity("outstanding")}});
    let decision = call_policy("tests/v40_rplus_managed_policy.py", &input);
    (input, decision)
}

fn exercise(policy: &str) -> Value {
    let mut s = Case::new();
    let i1 = s.fixture("inventory", json!({"version":"1"}));
    s.inventory("I1", "1", "20");
    let epoch = s.take();
    s.inspect(&epoch);
    s.begin(&epoch, "draft");
    let original = s.dispatch(&epoch, "draft", "0", "Model", false);
    let draft = s.fixture("candidate", i1.clone());
    s.complete(RUNNER, "draft", "0", &original);
    s.ok(
        RUNNER,
        json!({"operation":"Candidate","epoch":epoch,"round":"draft","report":draft}),
    );
    s.now = 2;
    s.fixture("inventory", json!({"version":"2"}));
    s.inventory("I2", "2", "8");
    let stale = s.reject(
        COORD,
        json!({"operation":"Patch","epoch":epoch,"round":"draft"}),
        "DEPENDENCY_STALE",
    );
    let inspection = s.inspect(&epoch);
    assert_eq!(inspection["feedback"][0]["reason"], "DEPENDENCY_STALE");
    let source = |name: &str, lane: &str, covers: &str, valid_until: i64, authorized: bool| {
        json!({"name":name,"lane":lane,"covers":[covers],"authoritative":lane=="Inventory",
               "valid_until":valid_until,"authorized":authorized,
               "cost":2,"duration":1,"available":0,"conflict":false})
    };
    let runtime_input = json!({"gap":"inventory","sources":[
        source("supplier-draft", "Model", "supplier-statement", 20, true),
        source("authoritative-inventory", "Inventory", "inventory", 20, true),
        source("old-inventory", "Inventory", "inventory", 3, true),
        source("unapproved-source", "Inventory", "inventory", 20, false),
    ]});
    let generated = call_policy(
        "tests/v40_rplus_candidate_runtime.py",
        &json!([runtime_input]),
    );
    let candidates = &generated[0];
    let (input, decision) = choose(&s, policy, &inspection, candidates);
    let lane = decision["candidate"]["lane"].as_str().unwrap();
    assert_eq!(decision["reasons"]["old-inventory"], "stale");
    assert_eq!(decision["reasons"]["unapproved-source"], "unauthorized");
    s.begin(&epoch, "fix");
    let position = json!({"operation":"Dispatch","epoch":epoch,"round":"fix","ordinal":"0",
                          "lane":lane,"reserved":lane=="Inventory"});
    let request = s.command(position);
    let sent = s.submit(COORD, &request);
    assert_eq!(sent["status"], "COMMITTED", "{sent}");
    assert_eq!(s.submit(COORD, &request), sent);
    let first = &sent["result"]["dispatch"];
    let pending = s.inspect(&epoch);
    let (_, pending_decision) = choose(&s, policy, &pending, candidates);
    assert_eq!(pending_decision["originalPending"], true);
    assert!(pending_decision["candidate"].is_null());
    s.reject(
        COORD,
        json!({"operation":"Dispatch","epoch":epoch,"round":"fix","ordinal":"1",
                          "lane":"Inventory","reserved":true}),
        "RISK_ORIGINAL_STEP_PENDING",
    );

    let (inventory, ordinal) = if lane == "Model" {
        let report = s.fixture("candidate", i1);
        assert_eq!(report["inventoryEvent"], "I1");
        s.complete(RUNNER, "fix", "0", first);
        (s.dispatch(&epoch, "fix", "1", "Inventory", true), 1)
    } else {
        (first.clone(), 0)
    };
    let current = s.fixture("inventory", json!({"version":"2","dispatch":inventory}));
    s.complete(SOURCE, "fix", &ordinal.to_string(), &inventory);
    let model_ordinal = (ordinal + 1).to_string();
    let model = s.dispatch(&epoch, "fix", &model_ordinal, "Model", false);
    let report = s.fixture("candidate", current);
    s.complete(RUNNER, "fix", &model_ordinal, &model);
    let review_ordinal = (ordinal + 2).to_string();
    let review_dispatch = s.dispatch(&epoch, "fix", &review_ordinal, "Review", true);
    let review = s.fixture("review", report.clone());
    assert_eq!(review["verdict"], "Pass");
    s.ok(
        REVIEW,
        json!({"operation":"Complete","round":"fix","ordinal":review_ordinal,
                       "dispatch":review_dispatch,"evidence":review["evidence"]}),
    );
    s.ok(
        RUNNER,
        json!({"operation":"Candidate","epoch":epoch,"round":"fix","report":report}),
    );
    let settled = s.patch_settle(&epoch, "fix");
    assert_eq!(settled["progress"], true);
    assert_eq!(settled["reportDigest"], review["reportDigest"]);
    s.reject(
        OWNER,
        json!({"operation":"OpenDelivery"}),
        "VERIFICATION_UNSATISFIED",
    );
    s.verify(
        &settled["reportDigest"],
        "Pass",
        review["evidence"].as_str().unwrap(),
    );
    let q = s.ok(OWNER, json!({"operation":"OpenDelivery"}))["question"].clone();
    s.ok(ACCEPT, json!({"operation":"Claim","question":q}));
    let accepted = s.ok(
        ACCEPT,
        json!({"operation":"Decide","question":q,"decision":"Accept"}),
    );
    let b = s.store.as_ref().unwrap();
    let budget = b
        .allocation_snapshot(&risk_owner_read_context(b), "risk:MODEL:TEST_UNITS")
        .unwrap();
    assert_eq!(budget["outstanding"], "0");
    let label = format!("rplus-managed-{policy}");
    s.retain(&label);
    json!({"runtimeInput":runtime_input,"policyInput":input,"decision":decision,"stale":stale,"original":sent,
           "request":request["requestId"],"pendingDecision":pending_decision,"inventoryDispatch":inventory,
           "review":review,"settled":settled,"acceptance":accepted,"budget":budget,"ledger":label})
}

#[test]
fn rplus_managed_pair_preserves_authority_evidence_and_original_step() {
    let fixed = exercise("fixed");
    let compare = exercise("compare");
    assert_eq!(
        fixed["policyInput"]["candidates"],
        compare["policyInput"]["candidates"]
    );
    assert_eq!(
        fixed["policyInput"]["state"],
        compare["policyInput"]["state"]
    );
    assert_eq!(fixed["decision"]["candidate"]["lane"], "Model");
    assert_eq!(compare["decision"]["candidate"]["lane"], "Inventory");
    assert_eq!(
        fixed["settled"]["reportDigest"],
        compare["settled"]["reportDigest"]
    );
    assert_eq!(fixed["budget"]["charged"], "10");
    assert_eq!(compare["budget"]["charged"], "8");
    println!(
        "V40_RPLUS_MANAGED_PAIR {}",
        json!({"fixed":fixed,"compare":compare})
    );
}
