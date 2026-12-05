mod support;
use agentos_kernel::*;
use serde_json::{Value, json};
use support::*;
fn prepared() -> (tempfile::TempDir, Store, VerifiedContext) { prepared_with_hetero(false) }
fn prepared_with_hetero(hetero:bool) -> (tempfile::TempDir, Store, VerifiedContext) {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    if hetero { b.bootstrap_hetero_development("t","d",&dir.path().join("empty.db")).unwrap(); }
    else { b.bootstrap_development("t", "d", "scope", "MODEL", "TEST_UNITS", 100).unwrap(); }
    grant(&mut b, "grant", "g", "0");
    let mut co = contract("50");
    co["dataScope"] = json!({"allowedRefs":[r("document")],"purposes":["test-work"]});
    co["toolScope"] = json!({"allowedRefs":[r("native.read.1"),r("native.search.1"),r("native.model.1"),r("native.report.1")],"purposes":["test-work"]});
    co["modelScope"] = json!({"allowedRefs":[r("deepseek-flash")],"purposes":["test-work"]});
    assert_eq!(
        b.submit(
            &wire(
                "accept",
                "AcceptWork",
                json!({"workId":"w","contract":co,"rootAllocationRefs":[r("g")],"inputRefs":[]}),
                versions()
            ),
            &context(&b),
            None
        )
        .unwrap()["status"],
        "COMMITTED"
    );
    let mut c = context(&b);
    c.principal = "owner".into();
    c.permissions.extend("identity.register artifact.publish callback.register context.build wait.register signal.append wait.consume wait.expire run.bind".split_whitespace().map(str::to_owned));
    b.register_runtime_principal(&c, "owner", "HUMAN").unwrap();
    (dir, b, c)
}
fn active(b: &mut Store, c: &mut VerifiedContext) -> (String, String, Value) {
    publish(b, c);
    c.permissions.extend("environment.confirm run.activate run.observe supervisor.start native.admit native.observe usage.observe checkpoint.record".split_whitespace().map(str::to_owned));
    let mut v = versions();
    v["work"] = json!({"ref":r("w"),"revision":"0"});
    v["contract"] = json!({"ref":r("contract:w:0"),"revision":"0"});
    let bound=b.submit(&wire("bind","BindRun",json!({"workRef":r("w"),"runId":"run","deploymentRef":r("synthetic-deployment"),"scope":{"allowedRefs":[],"purposes":[]},"capabilityRequirements":[],"executionIntent":{"kind":"START"}}),v),c,None).unwrap();
    assert_eq!(bound["status"], "COMMITTED", "{bound}");
    let binding = bound["result"]["bindingRef"]["objectId"]
        .as_str()
        .unwrap()
        .to_string();
    let prepare = bound["result"]["prepareDispatchId"]
        .as_str()
        .unwrap()
        .to_string();
    c.environment_receipts.insert(
        "receipt".into(),
        EnvironmentReceipt {
            binding_id: binding.clone(),
            prepare_dispatch: prepare,
            environment_id: "env".into(),
            profile: "DEV_SYNTHETIC".into(),
            not_after: "2026-10-30T00:00:00.000Z".into(),
        },
    );
    let mut v = versions();
    v["binding"] = json!({"ref":r(&binding),"revision":"0"});
    let confirmed = b
        .submit(
            &wire(
                "confirm",
                "ConfirmEnvironment",
                json!({"bindingRef":r(&binding),"appliedReceiptRef":r("receipt")}),
                v.clone(),
            ),
            c,
            None,
        )
        .unwrap();
    assert_eq!(confirmed["status"], "COMMITTED", "{confirmed}");
    v["binding"]["revision"] = "1".into();
    let activated=b.submit(&wire("activate","ActivateBinding",json!({"bindingRef":r(&binding),"confirmationRef":confirmed["result"]["confirmationRef"]}),v),c,None).unwrap();
    assert_eq!(activated["status"], "COMMITTED", "{activated}");
    let dispatch = activated["result"]["startDispatchId"]
        .as_str()
        .unwrap()
        .to_string();
    let manifest = b
        .build_runtime_context(
            c,
            "w",
            &[artifact()],
            "test-work",
            "2026-10-29T00:00:30.000Z",
        )
        .unwrap();
    let mid = manifest["manifestRef"]["objectId"].as_str().unwrap();
    assert_eq!(
        b.claim_runtime_start(c, &binding, &dispatch, mid, &json!({}))
            .unwrap()["newStartAllowed"],
        true
    );
    assert_eq!(
        b.claim_runtime_start(c, &binding, &dispatch, mid, &json!({}))
            .unwrap()["newStartAllowed"],
        false
    );
    (binding, dispatch, manifest)
}
fn observe(
    b: &mut Store,
    c: &mut VerifiedContext,
    binding: &str,
    dispatch: &str,
    seq: u32,
    state: &str,
    complete: bool,
) -> Value {
    let name = format!("observation-{seq}-{state}");
    let mut p = json!({"bindingRef":r(binding),"nativeRef":r("native-process"),"observationId":name,"sourceRevision":seq.to_string(),"observation":state});
    if complete {
        p["exitEvidenceRef"] = r("os-exit");
    }
    c.run_observations.insert(name.clone(),json!({"payload":p,"nativeRef":r("native-process"),"startDispatchId":dispatch,"processIdentity":{"pid":"10","creationTime":"20"},"engineBuild":{"kind":"APPLICATION_RELEASE","schemaVersion":"1","algorithm":"SHA-256","hex":"b".repeat(64)},"jobZeroActive":complete,"cleanupComplete":complete,"inflightStartCleared":complete}));
    b.submit(&wire(&name, "ObserveRun", p, versions()), c, None)
        .unwrap()
}
#[test]
fn native_revision_equivocation_cannot_release_a_slot() {
    let (_dir, mut b, mut c) = prepared();
    let (binding, dispatch, _) = active(&mut b, &mut c);
    let first = observe(&mut b, &mut c, &binding, &dispatch, 1, "RUNNING", false);
    assert_eq!(first["status"], "COMMITTED", "{first}");
    let conflict = observe(&mut b, &mut c, &binding, &dispatch, 1, "EXITED", true);
    assert_eq!(conflict["error"]["code"], "DISPUTED", "{conflict}");
    assert_eq!(
        b.runtime_run_snapshot(&c, &binding).unwrap()["slotState"],
        "HELD"
    );
    let exited = observe(&mut b, &mut c, &binding, &dispatch, 2, "EXITED", true);
    assert_eq!(exited["status"], "COMMITTED", "{exited}");
    assert_eq!(
        b.runtime_run_snapshot(&c, &binding).unwrap()["slotState"],
        "RELEASED"
    );
    assert_ne!(
        observe(&mut b, &mut c, &binding, &dispatch, 3, "RUNNING", false)["status"],
        "COMMITTED"
    );
    assert!(b.recheck_runtime_start(&c, &binding, &dispatch).is_err());
}
#[test]
fn native_model_unknown_retains_reservation_and_original_occurrence() {
    let (_dir, mut b, mut c) = prepared();
    let (binding, _dispatch, manifest) = active(&mut b, &mut c);
    let request = json!({"modelRef":r("deepseek-flash"),"maxOutputTokens":"128","contextManifestRef":manifest["manifestRef"],"artifacts":[artifact()],"messages":[]});
    let begin = b
        .begin_native_operation(&c, &binding, "call-1", "MODEL", &request)
        .unwrap();
    assert_eq!(begin["sendAllowed"], true);
    let op = begin["operationRef"]["objectId"].as_str().unwrap();
    let unknown = json!({"state":"UNKNOWN"});
    c.source_observations.insert(op.into(),json!({"purpose":"NATIVE_OPERATION","operationRef":r(op),"fingerprint":begin["fingerprint"],"known":false,"result":unknown}));
    b.finish_native_operation(&c, op, &unknown, false).unwrap();
    let prior = b
        .begin_native_operation(&c, &binding, "call-1", "MODEL", &request)
        .unwrap();
    assert_eq!(prior["sendAllowed"], false);
    assert_eq!(prior["state"], "UNKNOWN");
    assert_eq!(
        b.allocation_snapshot(&c, "w:MODEL:TEST_UNITS").unwrap()["outstanding"],
        "1"
    );
    let known = json!({"originalResponseId":"source-1"});
    c.source_observations.insert(op.into(),json!({"purpose":"NATIVE_OPERATION","operationRef":r(op),"fingerprint":begin["fingerprint"],"known":true,"result":known}));
    b.finish_native_operation(&c, op, &known, true).unwrap();
    assert_eq!(
        b.allocation_snapshot(&c, "w:MODEL:TEST_UNITS").unwrap()["outstanding"],
        "0"
    );
    assert_eq!(
        b.allocation_snapshot(&c, "w:MODEL:TEST_UNITS").unwrap()["charged"],
        "1"
    );
    let mut changed = request.clone();
    changed["maxOutputTokens"] = "129".into();
    assert!(
        b.begin_native_operation(&c, &binding, "call-1", "MODEL", &changed)
            .is_err()
    );
    c.now = "2026-10-29T00:00:31.000Z".into();
    assert!(b.recheck_runtime_start(&c, &binding, &_dispatch).is_err());
    assert!(
        b.begin_native_operation(&c, &binding, "call-2", "MODEL", &request)
            .is_err()
    );
}

#[test]
fn model_budget_reserves_once_and_cumulative_replays_preserve_tail_until_exit() {
    let (_dir, mut b, mut c) = prepared();
    c.permissions.insert("native.budget".into());
    let opened = b.open_model_budget(&c, "w", "group", 8).unwrap();
    assert_eq!(b.open_model_budget(&c, "w", "group", 8).unwrap(), opened);
    assert!(b.open_model_budget(&c, "w", "other", 8).is_err());
    assert!(b.open_model_budget(&c, "w", "group", 9).is_err());
    let (binding, dispatch, manifest) = active(&mut b, &mut c);
    for i in 1..=5 {
        let request = json!({"modelRef":r("deepseek-flash"),"maxOutputTokens":"128","contextManifestRef":manifest["manifestRef"],"artifacts":[artifact()],"messages":[]});
        let begin = b
            .begin_native_operation(&c, &binding, &format!("call-{i}"), "MODEL", &request)
            .unwrap();
        let op = begin["operationRef"]["objectId"].as_str().unwrap();
        let value = json!({"answer":i});
        c.source_observations.insert(op.into(),json!({"purpose":"NATIVE_OPERATION","operationRef":r(op),"fingerprint":begin["fingerprint"],"known":true,"result":value}));
        b.finish_native_operation(&c, op, &value, true).unwrap();
        b.finish_native_operation(&c, op, &value, true).unwrap();
        let budget = b.allocation_snapshot(&c, "w:MODEL:TEST_UNITS").unwrap();
        assert_eq!(budget["charged"], i.to_string());
        assert_eq!(budget["outstanding"], (8 - i).to_string());
        let mut usage = b.model_budget_snapshot(&c, "group").unwrap()["lastUsage"].clone();
        // Re-observe both the same invoice and an earlier amount from its
        // original cumulative stream; neither releases the unknown tail.
        let evidence = usage["evidenceRef"]["objectId"]
            .as_str()
            .unwrap()
            .to_string();
        c.verified_evidence.insert(evidence.clone());
        c.meter_observations.insert(evidence, usage.clone());
        assert_eq!(
            b.submit(
                &wire(
                    &format!("duplicate-{i}"),
                    "RecordUsage",
                    usage.clone(),
                    versions()
                ),
                &c,
                None
            )
            .unwrap()["status"],
            "COMMITTED"
        );
        usage["finalFlag"] = json!(true);
        let evidence = "forged-final";
        usage["evidenceRef"] = r(evidence);
        c.verified_evidence.insert(evidence.into());
        c.meter_observations.insert(evidence.into(), usage.clone());
        assert_eq!(
            b.submit(
                &wire(&format!("bad-final-{i}"), "RecordUsage", usage, versions()),
                &c,
                None
            )
            .unwrap()["status"],
            "REJECTED"
        );
    }
    assert!(b.finalize_model_budget(&c, "group").is_err());
    assert_eq!(
        observe(&mut b, &mut c, &binding, &dispatch, 1, "EXITED", true)["status"],
        "COMMITTED"
    );
    let finalized = b.finalize_model_budget(&c, "group").unwrap();
    assert_eq!(finalized["charged"], "5");
    assert_eq!(b.finalize_model_budget(&c, "group").unwrap(), finalized);
    let budget = b.allocation_snapshot(&c, "w:MODEL:TEST_UNITS").unwrap();
    assert_eq!(budget["charged"], "5");
    assert_eq!(budget["outstanding"], "0");
}

#[test]
fn model_budget_unknown_survives_cold_and_only_original_known_finish_can_settle() {
    let (dir, mut b, mut c) = prepared();
    c.permissions.insert("native.budget".into());
    b.open_model_budget(&c, "w", "group", 8).unwrap();
    let (binding, dispatch, manifest) = active(&mut b, &mut c);
    let request = json!({"modelRef":r("deepseek-flash"),"maxOutputTokens":"128","contextManifestRef":manifest["manifestRef"],"artifacts":[artifact()],"messages":[]});
    let begin = b
        .begin_native_operation(&c, &binding, "unknown-call", "MODEL", &request)
        .unwrap();
    let op = begin["operationRef"]["objectId"]
        .as_str()
        .unwrap()
        .to_owned();
    let value = json!({"state":"UNKNOWN"});
    c.source_observations.insert(op.clone(),json!({"purpose":"NATIVE_OPERATION","operationRef":r(&op),"fingerprint":begin["fingerprint"],"known":false,"result":value}));
    b.finish_native_operation(&c, &op, &value, false).unwrap();
    observe(&mut b, &mut c, &binding, &dispatch, 1, "EXITED", true);
    assert!(b.finalize_model_budget(&c, "group").is_err());
    drop(b);
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    c.writer_generation = context(&b).writer_generation;
    assert_eq!(
        b.allocation_snapshot(&c, "w:MODEL:TEST_UNITS").unwrap()["outstanding"],
        "8"
    );
    assert!(b.finalize_model_budget(&c, "group").is_err());
    let value = json!({"originalResponse":"known-without-resend"});
    c.source_observations.insert(op.clone(),json!({"purpose":"NATIVE_OPERATION","operationRef":r(&op),"fingerprint":begin["fingerprint"],"known":true,"result":value}));
    b.finish_native_operation(&c, &op, &value, true).unwrap();
    b.finalize_model_budget(&c, "group").unwrap();
    assert_eq!(
        b.allocation_snapshot(&c, "w:MODEL:TEST_UNITS").unwrap()["charged"],
        "1"
    );
    assert_eq!(
        b.allocation_snapshot(&c, "w:MODEL:TEST_UNITS").unwrap()["outstanding"],
        "0"
    );
}

#[test]
fn model_budget_quota_and_unknown_cannot_be_cleared_by_unproven_partial_invoice() {
    let (_dir, mut b, mut c) = prepared();
    c.permissions.insert("native.budget".into());
    b.open_model_budget(&c, "w", "group", 2).unwrap();
    let (binding, _dispatch, manifest) = active(&mut b, &mut c);
    let request = json!({"modelRef":r("deepseek-flash"),"maxOutputTokens":"128","contextManifestRef":manifest["manifestRef"],"artifacts":[artifact()],"messages":[]});
    for i in 1..=2 {
        let known = i == 1;
        let value = json!({"source":i,"known":known});
        let begin = b
            .begin_native_operation(&c, &binding, &format!("call-{i}"), "MODEL", &request)
            .unwrap();
        let op = begin["operationRef"]["objectId"].as_str().unwrap();
        c.source_observations.insert(op.into(),json!({"purpose":"NATIVE_OPERATION","operationRef":r(op),"fingerprint":begin["fingerprint"],"known":known,"result":value}));
        b.finish_native_operation(&c, op, &value, known).unwrap();
    }
    assert!(
        b.begin_native_operation(&c, &binding, "call-3", "MODEL", &request)
            .is_err()
    );
    assert_eq!(
        b.begin_native_operation(&c, &binding, "call-2", "MODEL", &request)
            .unwrap()["sendAllowed"],
        false
    );
    let before = b.allocation_snapshot(&c, "w:MODEL:TEST_UNITS").unwrap();
    let mut bad = b.model_budget_snapshot(&c, "group").unwrap()["lastUsage"].clone();
    bad["amount"] = json!("2");
    bad["revision"] = json!("2");
    bad["recordId"] = json!("unproven-partial");
    bad["evidenceRef"] = r("unproven-partial");
    c.verified_evidence.insert("unproven-partial".into());
    c.meter_observations
        .insert("unproven-partial".into(), bad.clone());
    assert_eq!(
        b.submit(
            &wire("bad-partial", "RecordUsage", bad, versions()),
            &c,
            None
        )
        .unwrap()["status"],
        "REJECTED"
    );
    assert_eq!(
        b.allocation_snapshot(&c, "w:MODEL:TEST_UNITS").unwrap(),
        before
    );
}

#[test]
fn model_budget_requires_authority_and_strict_identity_and_capacity() {
    let (_dir, mut b, mut c) = prepared();
    assert!(b.open_model_budget(&c, "w", "group", 8).is_err());
    c.permissions.insert("native.budget".into());
    for (id, maximum) in [
        ("", 8),
        ("bad\0id", 8),
        ("-bad", 8),
        ("group", 0),
        ("group", 129),
    ] {
        assert!(
            b.open_model_budget(&c, "w", id, maximum).is_err(),
            "{id:?}/{maximum}"
        );
    }
    let budget = b.allocation_snapshot(&c, "w:MODEL:TEST_UNITS").unwrap();
    assert_eq!(budget["outstanding"], "0");
}

#[test]
fn model_budget_cannot_finalize_while_its_work_has_a_durable_wait() {
    let (_dir, mut b, mut c) = prepared();
    c.permissions.insert("native.budget".into());
    b.open_model_budget(&c, "w", "group", 8).unwrap();
    let (binding, dispatch, _) = active(&mut b, &mut c);
    let mut v = versions();
    v["work"] = json!({"ref":r("w"),"revision":"0"});
    let p = json!({"workRef":r("w"),"waitId":"pending","generation":"0","conditionVersion":"1","condition":{"kind":"ARTIFACT_AVAILABLE","subjectRef":r("document"),"expectedDigest":artifact()["digest"]},"correlationRef":r("corr"),"fromCursor":"0","deadline":"2026-10-29T00:00:25.000Z","ownerRef":r("owner")});
    assert_eq!(
        b.submit(&wire("pending-wait", "RegisterWait", p, v), &c, None)
            .unwrap()["status"],
        "COMMITTED"
    );
    observe(&mut b, &mut c, &binding, &dispatch, 1, "EXITED", true);
    assert!(b.finalize_model_budget(&c, "group").is_err());
    assert_eq!(
        b.allocation_snapshot(&c, "w:MODEL:TEST_UNITS").unwrap()["outstanding"],
        "8"
    );
}
#[test]
fn native_exit_without_independent_cleanup_keeps_slot_unknown() {
    let (_dir, mut b, mut c) = prepared();
    let (binding, dispatch, _) = active(&mut b, &mut c);
    assert_eq!(
        observe(&mut b, &mut c, &binding, &dispatch, 1, "EXITED", false)["status"],
        "COMMITTED"
    );
    assert_eq!(
        b.runtime_run_snapshot(&c, &binding).unwrap()["slotState"],
        "UNKNOWN"
    );
    assert_eq!(
        observe(&mut b, &mut c, &binding, &dispatch, 2, "EXITED", true)["status"],
        "COMMITTED"
    );
    assert_eq!(
        b.runtime_run_snapshot(&c, &binding).unwrap()["slotState"],
        "RELEASED"
    );
}
#[test]
fn continuation_preserves_unresolved_occurrence_budget_and_requires_old_exit() {
    let (_dir, mut b, mut c) = prepared();
    let (binding, dispatch, manifest) = active(&mut b, &mut c);
    let request = json!({"modelRef":r("deepseek-flash"),"maxOutputTokens":"128","contextManifestRef":manifest["manifestRef"],"artifacts":[artifact()]});
    let operation = b
        .begin_native_operation(&c, &binding, "unanswered-model", "MODEL", &request)
        .unwrap();
    let mut p = json!({"workRef":r("w"),"oldRunRef":r(&binding),"newRunId":"new-run","confirmedArtifactRefs":[artifact()],"unresolvedRefs":[r("owner:w")],"deploymentRef":r("synthetic-deployment")});
    let mut v = versions();
    v["work"] = json!({"ref":r("w"),"revision":"0"});
    assert_eq!(
        b.submit(
            &wire("premature", "ContinueAsNewRun", p.clone(), v.clone()),
            &c,
            None
        )
        .unwrap()["error"]["code"],
        "EVIDENCE_REQUIRED"
    );
    assert_eq!(
        observe(&mut b, &mut c, &binding, &dispatch, 1, "EXITED", true)["status"],
        "COMMITTED"
    );
    assert_eq!(
        b.submit(
            &wire("missing-original", "ContinueAsNewRun", p.clone(), v.clone()),
            &c,
            None
        )
        .unwrap()["error"]["code"],
        "EVIDENCE_REQUIRED"
    );
    p["unresolvedRefs"]
        .as_array_mut()
        .unwrap()
        .push(operation["operationRef"].clone());
    let continued = b
        .submit(&wire("continue", "ContinueAsNewRun", p, v), &c, None)
        .unwrap();
    assert_eq!(continued["status"], "COMMITTED", "{continued}");
    let new = continued["result"]["newBindingRef"]["objectId"]
        .as_str()
        .unwrap();
    let snapshot = b.runtime_binding_snapshot(&c, new).unwrap();
    assert_eq!(snapshot["admission"], "PREPARING");
    assert_eq!(
        snapshot["body"]["continuation"]["oldBindingRef"],
        r(&binding)
    );
    assert_eq!(
        b.allocation_snapshot(&c, "w:MODEL:TEST_UNITS").unwrap()["outstanding"],
        "1"
    );
    assert_eq!(
        b.allocation_snapshot(&c, "w:MODEL:TEST_UNITS").unwrap()["charged"],
        "0"
    );
}
fn artifact() -> Value {
    json!({"ref":r("document"),"digest":{"kind":"ARTIFACT_CONTENT","schemaVersion":"1","algorithm":"SHA-256","hex":"a".repeat(64)},"sizeBytes":"12","mediaType":"text/plain","storageVersion":"v1"})
}
fn publish(b: &mut Store, c: &mut VerifiedContext) {
    let a = artifact();
    c.artifact_witnesses.insert(
        "document".into(),
        json!({"artifactRef":a,"workRef":r("w"),"purpose":"test-work","available":true}),
    );
    b.register_runtime_artifact(c, "w", &a, "test-work")
        .unwrap();
}
#[test]
fn durable_early_signal_is_consumed_once_and_cannot_resume_a_new_generation() {
    let (dir, mut b, mut c) = prepared();
    publish(&mut b, &mut c);
    let mut v = versions();
    v["work"] = json!({"ref":r("w"),"revision":"0"});
    v["contract"] = json!({"ref":r("contract:w:0"),"revision":"0"});
    let bound=b.submit(&wire("bind","BindRun",json!({"workRef":r("w"),"runId":"run","deploymentRef":r("synthetic-deployment"),"scope":{"allowedRefs":[],"purposes":[]},"capabilityRequirements":[],"executionIntent":{"kind":"START"}}),v.clone()),&c,None).unwrap();
    let binding = bound["result"]["bindingRef"]["objectId"].as_str().unwrap();
    b.register_runtime_callback(&c, "callback", binding, "missing", 0, 1, "correlation")
        .unwrap();
    let early=b.submit(&wire("early","AppendSignal",json!({"signalId":"signal-1","sourceBindingRef":r(binding),"waitId":"missing","generation":"0","conditionVersion":"1","payloadRef":r("document")}),versions()),&c,None).unwrap();
    assert_eq!(early["status"], "COMMITTED", "{early}");
    v["work"]["revision"] = "0".into();
    v.as_object_mut().unwrap().remove("contract");
    let p = json!({"workRef":r("w"),"waitId":"missing","generation":"0","conditionVersion":"1","condition":{"kind":"ARTIFACT_AVAILABLE","subjectRef":r("document"),"expectedDigest":artifact()["digest"]},"correlationRef":r("correlation"),"fromCursor":"0","deadline":"2026-10-29T00:01:00.000Z","ownerRef":r("owner")});
    let registered = b
        .submit(
            &wire("register", "RegisterWait", p.clone(), v.clone()),
            &c,
            None,
        )
        .unwrap();
    assert_eq!(registered["result"]["state"], "READY", "{registered}");
    let wait = registered["result"]["waitRef"].clone();
    drop(b);
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    c.writer_generation = b.generation("t", "d").unwrap();
    let mut v = versions();
    v["domain"]["revision"] = b.domain_snapshot(&c).unwrap()["revision"].clone();
    v["wait"] = json!({"ref":wait,"revision":"0"});
    let consume = wire(
        "consume",
        "ConsumeWait",
        json!({"waitRef":wait,"signalRef":early["result"]["signalRef"]}),
        v.clone(),
    );
    let result = b.submit(&consume, &c, None).unwrap();
    assert_eq!(result["status"], "COMMITTED", "{result}");
    assert_eq!(b.submit(&consume, &c, None).unwrap(), result);
    assert_eq!(
        b.wait_snapshot(&c, wait["objectId"].as_str().unwrap())
            .unwrap()["state"],
        "CONSUMED"
    );
    assert_eq!(
        b.submit(
            &wire(
                "expire-after-consume",
                "ExpireWait",
                json!({"waitRef":wait,"observedDeadline":"2026-10-29T00:01:00.000Z"}),
                v
            ),
            &c,
            None
        )
        .unwrap()["status"],
        "REJECTED"
    );
}
#[test]
fn context_manifest_requires_current_purpose_body_and_work_scope() {
    let (_dir, mut b, mut c) = prepared();
    publish(&mut b, &mut c);
    let m = b
        .build_runtime_context(
            &c,
            "w",
            &[artifact()],
            "test-work",
            "2026-10-29T00:00:30.000Z",
        )
        .unwrap();
    assert_eq!(m["value"]["entries"][0]["version"], "v1");
    assert!(
        b.build_runtime_context(
            &c,
            "w",
            &[artifact()],
            "other-purpose",
            "2026-10-29T00:00:30.000Z"
        )
        .is_err()
    );
    c.artifact_witnesses.get_mut("document").unwrap()["available"] = false.into();
    assert!(
        b.build_runtime_context(
            &c,
            "w",
            &[artifact()],
            "test-work",
            "2026-10-29T00:00:30.000Z"
        )
        .is_err()
    );
}

#[path="support/s34_runtime.rs"]
mod s34_runtime;

#[path="support/x07_wait.rs"]
mod x07_wait;

#[test]
fn invisible_launch_and_absent_launch_have_the_same_read_response() {
    let (_dir,mut b,mut owner)=prepared();
    let (_,dispatch,_)=active(&mut b,&mut owner);
    assert!(b.runtime_launch_snapshot(&owner,&dispatch).unwrap().is_some());
    let mut other=owner.clone();other.principal="unrelated-reader".into();
    assert_eq!(b.runtime_launch_snapshot(&other,&dispatch).unwrap(),b.runtime_launch_snapshot(&other,"absent-dispatch").unwrap());
}
