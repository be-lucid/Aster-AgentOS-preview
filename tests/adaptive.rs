mod support;
use agentos_kernel::*;
use serde_json::{Value, json};
use support::*;

fn adaptive_wire(req: &str, kind: &str, p: Value) -> Vec<u8> {
    let mut c: Value = serde_json::from_slice(&wire(req, kind, p, versions())).unwrap();
    c["schemaVersion"] = "adapt-1".into();
    c["capabilities"] = json!(["adapt-1"]);
    let p = json!({"kind":"COMMAND_PAYLOAD","protocolVersion":c["protocolVersion"],"schemaVersion":c["schemaVersion"],"payloadType":c["payloadType"],"targetRef":c["targetRef"],"tenantId":"t","authorityDomain":"d","expectedVersions":c["expectedVersions"],"payload":c["payload"]});
    c["payloadDigest"]["hex"] = protocol::hash_bytes(&canonical(&p).unwrap()).into();
    canonical(&c).unwrap()
}

#[test]
fn extension_requires_explicit_capability_and_legacy_schema_rejects_it() {
    let bytes = adaptive_wire(
        "a",
        "AcquireCoordinator",
        json!({"workRef":r("w"),"expectedEpoch":"0","bindingRef":r("b")}),
    );
    let c: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(adaptive::validate(&c).is_ok());
    let mut missing = c.clone();
    missing.as_object_mut().unwrap().remove("capabilities");
    assert!(adaptive::validate(&missing).is_err());
    let legacy: Value =
        serde_json::from_str(include_str!("../contracts/commands.schema.json")).unwrap();
    assert!(!jsonschema::validator_for(&legacy).unwrap().is_valid(&c));
}

#[test]
fn independent_digest_domains_and_duplicate_keys() {
    let v = json!({"字":"值","n":"9223372036854775807"});
    let actual = adaptive::digest("Decision", &v).unwrap();
    assert_eq!(
        actual,
        protocol::hash_bytes(
            &[
                b"AgentOS/adapt-1/Decision\n".as_slice(),
                canonical(&v).unwrap().as_slice()
            ]
            .concat()
        )
    );
    assert_ne!(actual, adaptive::digest("State", &v).unwrap());
    assert_ne!(actual, adaptive::digest("Feedback", &v).unwrap());
    assert!(parse_strict(br#"{"x":1,"x":2}"#).is_err());
    let vectors: Value =
        serde_json::from_str(include_str!("../contracts/adaptive-golden-vectors.json")).unwrap();
    for vector in vectors["vectors"].as_array().unwrap() {
        assert_eq!(
            adaptive::digest(vector["kind"].as_str().unwrap(), &vector["input"]).unwrap(),
            vector["sha256"].as_str().unwrap()
        );
    }
}

fn actor(b: &Store) -> VerifiedContext {
    let mut c = context(b);
    c.principal = "owner".into();
    c.permissions.extend("adaptive.migrate adaptive.coordinate adaptive.read adaptive.feedback adaptive.evaluate workbench.read work.read.all artifact.read.all source.attest input.publish identity.register evidence.append artifact.publish context.build plan.edit run.bind environment.confirm run.activate run.control native.admit native.observe".split_whitespace().map(str::to_owned));
    c
}
fn domain_versions(b: &Store, c: &VerifiedContext) -> Value {
    json!({"domain":{"ref":r("d"),"revision":b.domain_snapshot(c).unwrap()["revision"]}})
}
fn extension(b: &mut Store, c: &VerifiedContext, req: &str, kind: &str, p: Value) -> Value {
    let mut cmd: Value = serde_json::from_slice(&adaptive_wire(req, kind, p)).unwrap();
    cmd["expectedVersions"] = domain_versions(b, c);
    resign(&mut cmd);
    b.submit(&canonical(&cmd).unwrap(), c, None).unwrap()
}
fn resign(c: &mut Value) {
    let p = json!({"kind":"COMMAND_PAYLOAD","protocolVersion":c["protocolVersion"],"schemaVersion":c["schemaVersion"],"payloadType":c["payloadType"],"targetRef":c["targetRef"],"tenantId":"t","authorityDomain":"d","expectedVersions":c["expectedVersions"],"payload":c["payload"]});
    c["payloadDigest"]["hex"] = protocol::hash_bytes(&canonical(&p).unwrap()).into();
}
fn artifact(b: &mut Store, c: &mut VerifiedContext, name: &str, v: &Value) -> Value {
    let bytes = canonical(v).unwrap();
    let mut content = b"agentos/1:ARTIFACT_CONTENT:1\0".to_vec();
    content.extend((bytes.len() as u64).to_be_bytes());
    content.extend(&bytes);
    let a = json!({"ref":r(name),"digest":{"kind":"ARTIFACT_CONTENT","schemaVersion":"1","algorithm":"SHA-256","hex":protocol::hash_bytes(&content)},"sizeBytes":bytes.len().to_string(),"mediaType":"application/json","storageVersion":"1"});
    c.artifact_witnesses.insert(
        name.into(),
        json!({"artifactRef":a,"workRef":r("w"),"available":true,"purpose":"test-work"}),
    );
    b.publish_product_artifact(c, &a, "test-work").unwrap();
    b.register_runtime_artifact(c, "w", &a, "test-work")
        .unwrap();
    a
}
fn fixture() -> (tempfile::TempDir, Store, VerifiedContext, Value, Value) {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap_development("t", "d", "scope", "MODEL", "TEST_UNITS", 100)
        .unwrap();
    b.enable_adaptive(&actor(&b), &dir.path().join("pre-adapt.db"))
        .unwrap();
    grant(&mut b, "grant", "g", "0");
    let mut co = contract("50");
    co["criteria"] = json!([{"criterionId":"report","revision":"0","targetType":"WORK","witnessTypes":["ARTIFACT"],"allowedSources":[r("owner")],"rule":{"kind":"ARTIFACT_AVAILABLE","mediaType":"application/json","maxBytes":"65536"},"decisionRole":"acceptor","separationRule":"DISTINCT_FROM_EXECUTOR","validWindow":{"notBefore":"2026-10-28T00:00:00.000Z","notAfter":"2026-10-30T00:00:00.000Z"},"partialRule":"REJECT","disputeRule":"BLOCK_ACCEPTANCE"}]);
    co["dataScope"] = json!({"allowedRefs":[r("document")],"purposes":["test-work"]});
    co["toolScope"] = json!({"allowedRefs":[r("native.read.1")],"purposes":["test-work"]});
    let a = b
        .submit(
            &wire(
                "accept",
                "AcceptWork",
                json!({"workId":"w","contract":co,"rootAllocationRefs":[r("g")],"inputRefs":[]}),
                versions(),
            ),
            &context(&b),
            None,
        )
        .unwrap();
    assert_eq!(a["status"], "COMMITTED", "{a}");
    let mut c = actor(&b);
    b.register_runtime_principal(&c, "owner", "HUMAN").unwrap();
    let v = json!({"domain":{"ref":r("d"),"revision":"0"},"work":{"ref":r("w"),"revision":"0"},"contract":{"ref":r("contract:w:0"),"revision":"0"}});
    let bound=b.submit(&wire("bind","BindRun",json!({"workRef":r("w"),"runId":"run","deploymentRef":r("synthetic-deployment"),"scope":{"allowedRefs":[],"purposes":[]},"capabilityRequirements":[],"executionIntent":{"kind":"START"}}),v),&c,None).unwrap();
    assert_eq!(bound["status"], "COMMITTED", "{bound}");
    let bind = bound["result"]["bindingRef"].clone();
    c.environment_receipts.insert(
        "receipt".into(),
        EnvironmentReceipt {
            binding_id: bind["objectId"].as_str().unwrap().into(),
            prepare_dispatch: bound["result"]["prepareDispatchId"]
                .as_str()
                .unwrap()
                .into(),
            environment_id: "env".into(),
            profile: "DEV_SYNTHETIC".into(),
            not_after: "2026-10-30T00:00:00.000Z".into(),
        },
    );
    let mut v = versions();
    v["binding"] = json!({"ref":bind,"revision":"0"});
    let confirmed = b
        .submit(
            &wire(
                "confirm",
                "ConfirmEnvironment",
                json!({"bindingRef":bind,"appliedReceiptRef":r("receipt")}),
                v.clone(),
            ),
            &c,
            None,
        )
        .unwrap();
    assert_eq!(confirmed["status"], "COMMITTED", "{confirmed}");
    v["binding"]["revision"] = "1".into();
    let a = b
        .submit(
            &wire(
                "activate",
                "ActivateBinding",
                json!({"bindingRef":bind,"confirmationRef":confirmed["result"]["confirmationRef"]}),
                v,
            ),
            &c,
            None,
        )
        .unwrap();
    assert_eq!(a["status"], "COMMITTED", "{a}");
    let manifest = b
        .build_runtime_context(&c, "w", &[], "test-work", "2026-10-29T00:01:50.000Z")
        .unwrap();
    let mid = manifest["manifestRef"]["objectId"].as_str().unwrap();
    let m = artifact(&mut b, &mut c, mid, &manifest["value"]);
    let evbody = json!({"diagnosis":"fixture independent source"});
    let ea = artifact(&mut b, &mut c, "assessment-artifact", &evbody);
    let ev=b.submit(&wire("assessment","AppendEvidence",json!({"type":"ARTIFACT","subjectRefs":[r("w")],"sourceRef":r("owner"),"sourceRevision":"1","observedAt":c.now,"artifactRef":ea,"purpose":"test-work"}),versions()),&c,None).unwrap();
    assert_eq!(ev["status"], "COMMITTED", "{ev}");
    let ac = extension(
        &mut b,
        &c,
        "acquire",
        "AcquireCoordinator",
        json!({"workRef":r("w"),"expectedEpoch":"0","bindingRef":bind}),
    );
    assert_eq!(ac["status"], "COMMITTED", "{ac}");
    (dir, b, c, m, ev["result"]["evidenceRef"].clone())
}
fn decision(b: &mut Store, c: &mut VerifiedContext, m: &Value, e: &Value, name: &str) -> Value {
    let scope = json!({"workRef":r("w"),"runRef":r("run:0"),"bindingRevision":"2","environmentGeneration":"2"});
    let basis = json!({"workRevision":"0","contractRevision":"0","planRevision":"0","eventCursor":"0","manifestRef":m,"evaluatorVersion":"office-rules-1","dependencyRefs":[e],"notAfter":"2026-10-29T00:01:50.000Z"});
    let state = json!({"schemaVersion":"adapt-1","scope":scope,"basis":basis,"observed":[e],"hypotheses":[],"uncertainties":[],"assessmentRef":e});
    let sr = artifact(b, c, &format!("state-{name}"), &state);
    let d = json!({"schemaVersion":"adapt-1","scope":scope,"basis":basis,"decisionId":name,"coordinatorEpoch":"1","stateRef":sr,"policyVersion":"office-adapt-1","feedbackRefs":[],"candidates":[{"id":"stop","mode":"STOP","gapRefs":[],"expectedChange":"bounded stop","resources":[],"expiresAt":"2026-10-29T00:01:50.000Z"}],"chosenId":"stop","goal":"STOP_REQUIRED","rationaleRefs":[]});
    let dr = artifact(b, c, &format!("decision-{name}"), &d);
    json!({"decision":d,"state":state,"bodyRef":dr,"digest":adaptive::digest("Decision",&d).unwrap(),"steps":[]})
}

#[test]
fn migration_is_explicit_backed_up_and_retains_existing_fixed_mode() {
    let (dir, mut b, c, _, _) = fixture();
    assert!(dir.path().join("pre-adapt.db").exists());
    assert_eq!(
        b.adaptive_snapshot(&c, "w").unwrap()["capability"],
        "RUN_BOUNDARY_ONLY"
    );
    assert_eq!(
        b.workbench_snapshot(&c).unwrap()["works"][0]["commitment"],
        "ACCEPTED"
    );
    assert_eq!(
        b.enable_adaptive(&c, &dir.path().join("another.db"))
            .unwrap_err(),
        "MAINTENANCE_REQUIRED"
    );
}

#[test]
fn decision_identity_versions_permissions_and_history_survive_cold_restart() {
    let (dir, mut b, mut c, m, e) = fixture();
    let p = decision(&mut b, &mut c, &m, &e, "one");
    let out = extension(&mut b, &c, "record", "RecordAdaptiveDecision", p.clone());
    assert_eq!(out["status"], "COMMITTED", "{out}");
    let again = extension(
        &mut b,
        &c,
        "record-again",
        "RecordAdaptiveDecision",
        p.clone(),
    );
    assert_eq!(again["result"], out["result"]);
    let mut changed = p.clone();
    changed["decision"]["chosenId"] = "other".into();
    changed["digest"] = adaptive::digest("Decision", &changed["decision"])
        .unwrap()
        .into();
    assert_eq!(
        extension(&mut b, &c, "alter", "RecordAdaptiveDecision", changed)["error"]["code"],
        "IDEMPOTENCY_CONFLICT"
    );
    let mut denied = c.clone();
    denied.permissions.remove("adaptive.coordinate");
    assert_eq!(
        extension(&mut b, &denied, "deny", "RecordAdaptiveDecision", p)["error"]["code"],
        "DENIED"
    );
    drop(b);
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    c.writer_generation = b.generation("t", "d").unwrap();
    assert_eq!(b.domain_snapshot(&c).unwrap()["mode"], "RECOVERY_ONLY");
    assert_eq!(
        b.adaptive_snapshot(&c, "w").unwrap()["decisions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let queried = extension(
        &mut b,
        &c,
        "query-history",
        "QueryAdaptiveDecision",
        json!({"decisionRef":out["result"]["decisionRef"]}),
    );
    assert_eq!(queried["status"], "COMMITTED", "{queried}");
    let mut revoked = c.clone();
    revoked.can_read_results = false;
    assert!(b.adaptive_snapshot(&revoked, "w").is_err());
}

#[test]
fn rule_priority_preserves_original_effect_before_exploration() {
    use adaptive::rules::*;
    let mut input = Inputs {
        unknown_effect: true,
        resolvable_gap: true,
        permitted_source: true,
        invalid_dependency: true,
        ..Default::default()
    };
    assert_eq!(choose(&input), "RECOVER_ORIGINAL");
    input.revoked = true;
    assert_eq!(choose(&input), "STOP");
    input.revoked = false;
    input.unknown_effect = false;
    assert_eq!(choose(&input), "EXPLORE");
    input.hard_limit = true;
    assert_eq!(choose(&input), "STOP");
}

fn explore(b: &mut Store, c: &mut VerifiedContext, m: &Value, e: &Value, name: &str) -> Value {
    let mut p = decision(b, c, m, e, name);
    p["state"]["uncertainties"] = json!([{"id":"gap-source","kind":"MISSING","subjectRefs":[r("document")],"reasonCode":"SOURCE_MISSING"}]);
    p["decision"]["stateRef"] = artifact(b, c, &format!("explore-state-{name}"), &p["state"]);
    let doc = artifact(b, c, "document", &json!({"source":"v1"}));
    let cmd:Value=serde_json::from_slice(&adaptive_wire(&format!("read-{name}"),"BeginNativeEvidence",json!({"workRef":r("w"),"bindingRef":r("run:0"),"callId":format!("read-{name}"),"kind":"READ","request":{"documentId":"document","artifacts":[doc]}}))).unwrap();
    p["steps"] = json!([{"stepId":"read","command":cmd,"dependsOn":[]}]);
    let proposal = artifact(b, c, &format!("proposal-{name}"), &p["steps"]);
    p["decision"]["candidates"] = json!([{"id":"explore","mode":"EXPLORE","gapRefs":[r("gap-source")],"expectedChange":"recheck source version","resources":[{"dimension":"MODEL","unit":"TEST_UNITS","amount":"1"}],"expiresAt":"2026-10-29T00:01:50.000Z","proposalRef":proposal}]);
    p["decision"]["chosenId"] = "explore".into();
    p["decision"]["goal"] = "CONTINUE".into();
    p["bodyRef"] = artifact(b, c, &format!("explore-body-{name}"), &p["decision"]);
    p["digest"] = adaptive::digest("Decision", &p["decision"]).unwrap().into();
    p
}
fn step_wrapper(p: &Value, d: &Value) -> Vec<u8> {
    adaptive_wire(
        p["steps"][0]["command"]["requestId"].as_str().unwrap(),
        "SubmitAdaptiveStep",
        json!({"decisionRef":d,"stepId":"read","command":p["steps"][0]["command"]}),
    )
}
#[test]
fn adaptive_step_commit_cuts_are_atomic_and_send_claim_is_once() {
    let (_dir, mut b, mut c, m, e) = fixture();
    let p = explore(&mut b, &mut c, &m, &e, "cut");
    let recorded = extension(
        &mut b,
        &c,
        "record-cut",
        "RecordAdaptiveDecision",
        p.clone(),
    );
    assert_eq!(recorded["status"], "COMMITTED", "{recorded}");
    let wrapper = step_wrapper(&p, &recorded["result"]["decisionRef"]);
    let raw = canonical(&p["steps"][0]["command"]).unwrap();
    assert!(b.submit(&raw, &c, None).is_err());
    assert_eq!(
        b.submit(&wrapper, &c, Some("before_commit")).unwrap_err(),
        "INJECTED_BEFORE_COMMIT"
    );
    assert_eq!(
        b.adaptive_snapshot(&c, "w").unwrap()["counters"]["explored"],
        "0"
    );
    assert_eq!(
        b.submit(&wrapper, &c, Some("after_commit")).unwrap_err(),
        "INJECTED_AFTER_COMMIT"
    );
    let result = b.submit(&wrapper, &c, None).unwrap();
    assert_eq!(result["status"], "COMMITTED", "{result}");
    assert_eq!(
        b.adaptive_snapshot(&c, "w").unwrap()["counters"]["explored"],
        "1"
    );
    let op = result["result"]["operationRef"]["objectId"]
        .as_str()
        .unwrap();
    assert_eq!(
        b.claim_adaptive_evidence(&c, op).unwrap()["sendAllowed"],
        true
    );
    assert_eq!(
        b.claim_adaptive_evidence(&c, op).unwrap()["sendAllowed"],
        false
    );
    assert_eq!(b.submit(&wrapper, &c, None).unwrap(), result);
}
#[test]
fn unknown_supplement_blocks_new_exploration_and_run_change_needs_exit() {
    let (_dir, mut b, mut c, m, e) = fixture();
    let p = explore(&mut b, &mut c, &m, &e, "first");
    let recorded = extension(&mut b, &c, "rec-first", "RecordAdaptiveDecision", p.clone());
    assert_eq!(recorded["status"], "COMMITTED", "{recorded}");
    let result = b
        .submit(
            &step_wrapper(&p, &recorded["result"]["decisionRef"]),
            &c,
            None,
        )
        .unwrap();
    assert_eq!(result["status"], "COMMITTED", "{result}");
    let p2 = explore(&mut b, &mut c, &m, &e, "second");
    assert_eq!(
        extension(&mut b, &c, "rec-second", "RecordAdaptiveDecision", p2)["error"]["code"],
        "ORIGINAL_EFFECT_PENDING"
    );
    let change = extension(
        &mut b,
        &c,
        "change",
        "RequestAdaptiveChange",
        json!({"decisionRef":recorded["result"]["decisionRef"],"changeId":"change","targetManifestRef":m,"targetPolicyVersion":"office-adapt-1"}),
    );
    assert_eq!(change["status"], "COMMITTED", "{change}");
    let q = extension(
        &mut b,
        &c,
        "quiescing",
        "AdvanceAdaptiveChange",
        json!({"workRef":r("w"),"changeId":"change","phase":"QUIESCING"}),
    );
    assert_eq!(q["status"], "COMMITTED", "{q}");
    assert_eq!(
        extension(
            &mut b,
            &c,
            "exit-unknown",
            "AdvanceAdaptiveChange",
            json!({"workRef":r("w"),"changeId":"change","phase":"EXIT_CONFIRMED"})
        )["error"]["code"],
        "EVIDENCE_REQUIRED"
    );
    let snapshot = b.adaptive_snapshot(&c, "w").unwrap();
    assert_eq!(snapshot["counters"]["explored"], "1");
    assert_eq!(snapshot["changes"][0]["phase"], "QUIESCING");
}

#[test]
fn feedback_is_source_scoped_deduplicated_and_disputed_without_overwriting_history() {
    let (_dir, mut b, mut c, m, e) = fixture();
    b.stamp_adaptive_feedback(&c, "w", "source-e1").unwrap();
    let feedback = json!({"schemaVersion":"adapt-1","workRef":r("w"),"sourceRef":r("owner"),"eventId":"source-e1","sourceRevision":"1","subjectRef":r("document"),"observedAt":c.now,"receivedAt":c.now,"notAfter":"2026-10-29T00:01:40.000Z","ruleVersion":"office-rules-1","kind":"MISSING","basisRefs":[e],"reasonCode":"SOURCE_MISSING"});
    let a = artifact(&mut b, &mut c, "feedback-one", &feedback);
    c.source_observations.insert(
        "source-e1".into(),
        json!({"purpose":"ADAPTIVE_FEEDBACK","feedback":feedback}),
    );
    let p = json!({"feedback":feedback,"bodyRef":a,"digest":adaptive::digest("Feedback",&feedback).unwrap()});
    let adopted = extension(&mut b, &c, "fb1", "AdoptFeedback", p.clone());
    assert_eq!(adopted["result"]["status"], "VALID", "{adopted}");
    assert_eq!(
        extension(&mut b, &c, "fb2", "AdoptFeedback", p.clone())["result"],
        adopted["result"]
    );
    let mut conflict = feedback.clone();
    conflict["kind"] = "CONFLICT".into();
    let a = artifact(&mut b, &mut c, "feedback-conflict", &conflict);
    c.source_observations.insert(
        "source-e1".into(),
        json!({"purpose":"ADAPTIVE_FEEDBACK","feedback":conflict}),
    );
    let result = extension(
        &mut b,
        &c,
        "fb3",
        "AdoptFeedback",
        json!({"feedback":conflict,"bodyRef":a,"digest":adaptive::digest("Feedback",&conflict).unwrap()}),
    );
    assert_eq!(result["result"]["status"], "DISPUTED", "{result}");
    let decision = decision(&mut b, &mut c, &m, &e, "feedback-disputed");
    assert_eq!(
        extension(&mut b, &c, "rec-fb", "RecordAdaptiveDecision", decision)["error"]["code"],
        "EVIDENCE_REQUIRED"
    );
    let mut liar = c.clone();
    liar.permissions.remove("source.attest");
    assert_eq!(
        extension(&mut b, &liar, "fb-liar", "AdoptFeedback", p)["error"]["code"],
        "SCOPE_DENIED"
    );
}
#[test]
fn changed_steps_missing_body_and_stale_basis_fail_closed() {
    let (_dir, mut b, mut c, m, e) = fixture();
    let p = explore(&mut b, &mut c, &m, &e, "guard");
    let mut missing = c.clone();
    missing
        .artifact_witnesses
        .remove(p["bodyRef"]["ref"]["objectId"].as_str().unwrap());
    assert_eq!(
        extension(
            &mut b,
            &missing,
            "missing-body",
            "RecordAdaptiveDecision",
            p.clone()
        )["error"]["code"],
        "EVIDENCE_REQUIRED"
    );
    let mut stale = p.clone();
    stale["decision"]["basis"]["workRevision"] = "9".into();
    stale["state"]["basis"]["workRevision"] = "9".into();
    stale["digest"] = adaptive::digest("Decision", &stale["decision"])
        .unwrap()
        .into();
    assert_eq!(
        extension(&mut b, &c, "stale", "RecordAdaptiveDecision", stale)["error"]["code"],
        "STALE_VERSION"
    );
    let recorded = extension(&mut b, &c, "guard", "RecordAdaptiveDecision", p.clone());
    assert_eq!(recorded["status"], "COMMITTED", "{recorded}");
    let mut changed = p;
    changed["steps"][0]["command"]["requestId"] = "replacement".into();
    assert_eq!(
        extension(
            &mut b,
            &c,
            "guard-changed",
            "RecordAdaptiveDecision",
            changed
        )["error"]["code"],
        "IDEMPOTENCY_CONFLICT"
    );
}
#[test]
fn expired_decision_and_old_coordinator_cannot_trigger_supplement() {
    let (_dir, mut b, mut c, m, e) = fixture();
    let p = explore(&mut b, &mut c, &m, &e, "expire");
    let recorded = extension(
        &mut b,
        &c,
        "rec-expire",
        "RecordAdaptiveDecision",
        p.clone(),
    );
    assert_eq!(recorded["status"], "COMMITTED", "{recorded}");
    let mut expired = c.clone();
    expired.now = "2026-10-29T00:02:00.000Z".into();
    assert!(
        b.submit(
            &step_wrapper(&p, &recorded["result"]["decisionRef"]),
            &expired,
            None
        )
        .is_err()
    );
    let mut v = versions();
    v["binding"] = json!({"ref":r("run:0"),"revision":"2"});
    let stopped = b
        .submit(
            &wire(
                "stop-old",
                "SetRunMode",
                json!({"bindingRef":r("run:0"),"mode":"STOP","reason":"revoked"}),
                v,
            ),
            &c,
            None,
        )
        .unwrap();
    assert_eq!(stopped["status"], "COMMITTED", "{stopped}");
    assert_eq!(
        b.submit(
            &step_wrapper(&p, &recorded["result"]["decisionRef"]),
            &c,
            None
        )
        .unwrap_err(),
        "STALE_COORDINATOR"
    );
    assert_eq!(
        b.adaptive_snapshot(&c, "w").unwrap()["counters"]["explored"],
        "0"
    );
}

#[test]
fn work_exploration_limit_is_not_reset_by_decision_or_restart() {
    let (dir, mut b, mut c, m, e) = fixture();
    for i in 0..3 {
        let name = format!("bounded-{i}");
        let p = explore(&mut b, &mut c, &m, &e, &name);
        let rec = extension(
            &mut b,
            &c,
            &format!("record-{i}"),
            "RecordAdaptiveDecision",
            p.clone(),
        );
        assert_eq!(rec["status"], "COMMITTED", "{rec}");
        let step = b
            .submit(&step_wrapper(&p, &rec["result"]["decisionRef"]), &c, None)
            .unwrap();
        assert_eq!(step["status"], "COMMITTED", "{step}");
        let op = step["result"]["operationRef"]["objectId"].as_str().unwrap();
        let claim = b.claim_adaptive_evidence(&c, op).unwrap();
        let result = json!({"documentId":"document","sourceRevision":"1"});
        c.source_observations.insert(op.into(),json!({"purpose":"NATIVE_OPERATION","operationRef":r(op),"fingerprint":claim["fingerprint"],"known":true,"result":result}));
        b.finish_native_operation(&c, op, &result, true).unwrap();
    }
    let fourth = explore(&mut b, &mut c, &m, &e, "fourth");
    assert_eq!(
        extension(
            &mut b,
            &c,
            "record-fourth",
            "RecordAdaptiveDecision",
            fourth
        )["error"]["code"],
        "LIMIT_EXCEEDED"
    );
    drop(b);
    let b = Store::open(&dir.path().join("b.db")).unwrap();
    c.writer_generation = b.generation("t", "d").unwrap();
    assert_eq!(
        b.adaptive_snapshot(&c, "w").unwrap()["counters"]["explored"],
        "3"
    );
}

#[test]
fn independent_round_is_counted_once_and_cannot_self_evaluate_progress() {
    let (_dir, mut b, mut c, m, e) = fixture();
    let p = decision(&mut b, &mut c, &m, &e, "round");
    let rec = extension(&mut b, &c, "round-decision", "RecordAdaptiveDecision", p);
    assert_eq!(rec["status"], "COMMITTED", "{rec}");
    let mut reviewer = c.clone();
    reviewer.principal = "reviewer".into();
    reviewer.logical_client = "reviewer".into();
    reviewer
        .permissions
        .extend(["role.evaluator".into(), "criteria.evaluate".into()]);
    reviewer.active_principals.insert("reviewer".into());
    b.register_runtime_principal(&reviewer, "reviewer", "HUMAN")
        .unwrap();
    let mut v = versions();
    v["work"] = json!({"ref":r("w"),"revision":"0"});
    v["contract"] = json!({"ref":r("contract:w:0"),"revision":"0"});
    let ev=b.submit(&wire("independent","EvaluateCriteria",json!({"workRef":r("w"),"criteriaRevision":"0","evidenceRefs":[],"evaluatorRef":r("reviewer")}),v),&reviewer,None).unwrap();
    assert_eq!(ev["status"], "COMMITTED", "{ev}");
    let p = json!({"decisionRef":rec["result"]["decisionRef"],"evaluationRef":ev["result"]["evaluationRef"]});
    assert_eq!(
        extension(
            &mut b,
            &reviewer,
            "self-round",
            "RecordAdaptiveRound",
            p.clone()
        )["error"]["code"],
        "SCOPE_DENIED"
    );
    assert_eq!(
        extension(&mut b, &c, "count-round", "RecordAdaptiveRound", p.clone())["status"],
        "COMMITTED"
    );
    assert_eq!(
        extension(&mut b, &c, "count-round-again", "RecordAdaptiveRound", p)["status"],
        "COMMITTED"
    );
    let snap = b.adaptive_snapshot(&c, "w").unwrap();
    assert_eq!(snap["counters"]["rounds"], "1");
    assert_eq!(snap["counters"]["noProgress"], "1");
}

#[test]
fn wait_and_escalation_use_real_persistent_conditions_and_current_owner() {
    let (_dir, mut b, mut c, m, e) = fixture();
    c.permissions
        .extend(["wait.register".into(), "human.open".into()]);
    let doc = artifact(&mut b, &mut c, "document", &json!({"source":"v1"}));
    let mut v = versions();
    v["work"] = json!({"ref":r("w"),"revision":"0"});
    let wait=b.submit(&wire("wait","RegisterWait",json!({"workRef":r("w"),"waitId":"gap-wait","generation":"0","conditionVersion":"1","condition":{"kind":"ARTIFACT_AVAILABLE","subjectRef":r("document"),"expectedDigest":doc["digest"]},"correlationRef":r("gap-correlation"),"fromCursor":"0","deadline":"2026-10-29T00:01:40.000Z","ownerRef":r("owner")}),v),&c,None).unwrap();
    assert_eq!(wait["status"], "COMMITTED", "{wait}");
    let mut p = decision(&mut b, &mut c, &m, &e, "wait-decision");
    let proposal = json!({"waitRef":wait["result"]["waitRef"]});
    let a = artifact(&mut b, &mut c, "wait-proposal", &proposal);
    c.artifact_witnesses.get_mut("wait-proposal").unwrap()["body"] = proposal;
    p["decision"]["candidates"][0]["mode"] = "WAIT".into();
    p["decision"]["candidates"][0]["proposalRef"] = a;
    p["decision"]["goal"] = "BLOCKED".into();
    p["bodyRef"] = artifact(&mut b, &mut c, "wait-body", &p["decision"]);
    p["digest"] = adaptive::digest("Decision", &p["decision"]).unwrap().into();
    assert_eq!(
        extension(&mut b, &c, "rec-wait", "RecordAdaptiveDecision", p)["status"],
        "COMMITTED"
    );
    let question = json!({"workRef":r("w"),"questionType":"RESOLVE_SOURCE_GAP","subject":{"workRef":r("w"),"ownerRef":r("owner"),"sourceRefs":[r("document")],"reasonCode":"ADAPTIVE_HARD_LIMIT"},"notAfter":"2026-10-29T00:01:40.000Z"});
    let human = b.open_human_work(&c, &question).unwrap();
    assert!(human["humanWorkRef"].is_object());
    let mut fake = question;
    fake["subject"]["ownerRef"] = r("invented-owner");
    assert!(b.open_human_work(&c, &fake).is_err());
}
