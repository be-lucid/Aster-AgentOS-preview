use super::*;
use agentos_kernel::egress::{Authority, SendGrant, Transport};
use std::{
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};

fn extension(
    b: &mut Store,
    c: &VerifiedContext,
    kind: &str,
    ext: &str,
    work: &str,
    request: &str,
    payload: Value,
) -> Value {
    let versions = json!({"domain":{"ref":r("d"),"revision":b.domain_snapshot(c).unwrap()["revision"]},"work":{"ref":r(work),"revision":"0"}});
    let mut command = json!({"protocolVersion":"agentos/1","extensionId":ext,"schemaVersion":"1","payloadType":kind,"targetRef":r(work),
        "requestId":request,"expectedVersions":versions,"payload":payload,"deadline":"2026-10-29T00:02:00.000Z"});
    let mut body = command.clone();
    let map = body.as_object_mut().unwrap();
    map.remove("requestId");
    map.remove("deadline");
    map.extend(
        json!({"kind":"COMMAND_PAYLOAD","tenantId":"t","authorityDomain":"d"})
            .as_object()
            .unwrap()
            .clone(),
    );
    command["payloadDigest"] = json!({"kind":"COMMAND_PAYLOAD","schemaVersion":"1","algorithm":"SHA-256","hex":protocol::hash_bytes(&canonical(&body).unwrap())});
    b.submit(&canonical(&command).unwrap(), c, None).unwrap()
}
fn ok(v: Value) -> Value {
    assert_eq!(v["status"], "COMMITTED", "{v}");
    v["result"].clone()
}

fn hetero_wire(request: &str, kind: &str, payload: Value, versions: Value) -> Vec<u8> {
    let mut command = json!({"protocolVersion":"agentos/1","extensionId":"hetero-1","schemaVersion":"1","payloadType":kind,"targetRef":r("d"),
        "requestId":request,"expectedVersions":versions,"payload":payload,"deadline":"2026-10-29T00:02:00.000Z"});
    let mut body = command.clone();
    let map = body.as_object_mut().unwrap();
    map.remove("requestId");
    map.remove("deadline");
    map.extend(
        json!({"kind":"COMMAND_PAYLOAD","tenantId":"t","authorityDomain":"d"})
            .as_object()
            .unwrap()
            .clone(),
    );
    command["payloadDigest"] = json!({"kind":"COMMAND_PAYLOAD","schemaVersion":"1","algorithm":"SHA-256","hex":protocol::hash_bytes(&canonical(&body).unwrap())});
    canonical(&command).unwrap()
}

fn setup_target(b: &mut Store, c: &mut VerifiedContext) -> (Value, Value) {
    c.permissions.extend("catalog.engine.write qualification.record engine.dev.bind run.continue.prepare run.continue.commit".split_whitespace().map(str::to_owned));
    let vectors: Value =
        serde_json::from_str(include_str!("../../contracts/hetero/vectors.json")).unwrap();
    let mut p = vectors["positive"][0]["payload"]["profile"].clone();
    p["engineNamespace"] = json!("openjiuwen/python");
    p["operationContractRefs"] = json!([
        r("native.read.1"),
        r("native.search.1"),
        r("native.model.1"),
        r("native.report.1")
    ]);
    for v in p["capabilityVector"].as_object_mut().unwrap().values_mut() {
        v["evidenceRefs"] = json!([r("x")]);
    }
    c.verified_evidence.insert("x".into());
    c.source_observations.insert("engine:x".into(),json!({"profile":p,"deploymentRevision":"0","releaseRef":p["applicationReleaseRef"],"available":true}));
    let mut v = versions();
    v["deployment"] = json!({"ref":p["deploymentRef"],"revision":"0"});
    ok(b.submit(
        &hetero_wire(
            "s3-engine",
            "RegisterEngineProfile",
            json!({"profile":p}),
            v.clone(),
        ),
        c,
        None,
    )
    .unwrap());
    let mut q = vectors["positive"][1]["payload"]["qualification"].clone();
    q["operationContractRefs"] = p["operationContractRefs"].clone();
    q["status"] = json!("DEV_BOUNDED");
    q["assessedAt"] = json!("2026-10-29T00:00:00.000Z");
    q["validUntil"] = json!("2026-10-30T00:00:00.000Z");
    q["testedCapabilities"] = json!([
        "identity",
        "startDedup",
        "observe",
        "cancelGranularity",
        "occurrenceMapping",
        "egressCoverage",
        "quotaMetering",
        "evidenceProvenance",
        "recoveryQuery"
    ]);
    q["key"] = agentos_kernel::hetero::qualification_key(&p, &q).unwrap();
    c.source_observations.insert(
        "qualification:x".into(),
        json!({"qualification":q,"assessorRef":q["assessorRef"],"available":true}),
    );
    v["qualificationHead"] = json!({"ref":q["scopeRef"],"revision":"0"});
    ok(b.submit(
        &hetero_wire(
            "s3-qualification",
            "RecordQualification",
            json!({"qualification":q}),
            v,
        ),
        c,
        None,
    )
    .unwrap());
    (p, q)
}

fn publish_manifest_part(
    b: &mut Store,
    c: &mut VerifiedContext,
    name: &str,
    value: &Value,
) -> Value {
    let bytes = canonical(value).unwrap();
    let mut typed = b"agentos/1:ARTIFACT_CONTENT:1\0".to_vec();
    typed.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    typed.extend_from_slice(&bytes);
    let descriptor = json!({"ref":r(name),"digest":{"kind":"ARTIFACT_CONTENT","schemaVersion":"1","algorithm":"SHA-256","hex":protocol::hash_bytes(&typed)},
        "sizeBytes":bytes.len().to_string(),"mediaType":"application/json","storageVersion":"1"});
    c.artifact_witnesses.insert(
        name.into(),
        json!({"artifactRef":descriptor,"workRef":r("w"),"purpose":"test-work","available":true}),
    );
    b.register_runtime_artifact(c, "w", &descriptor, "test-work")
        .unwrap();
    descriptor
}

fn handoff_versions(b: &Store, c: &VerifiedContext, old: &str) -> (Value, Value) {
    let basis = b.continuation_basis(c, "w", old).unwrap();
    let mut v = versions();
    v["work"] = json!({"ref":r("w"),"revision":basis["workRevision"]});
    v["contract"] = json!({"ref":r("contract:w:0"),"revision":basis["contractRevision"]});
    v["plan"] = json!({"ref":r("plan:w"),"revision":basis["planRevision"]});
    v["oldBinding"] = json!({"ref":r(old),"revision":basis["oldBindingRevision"]});
    (basis, v)
}

fn prepare_h08(
    b: &mut Store,
    c: &mut VerifiedContext,
    old: &str,
    context: &Value,
    profile: &Value,
    name: &str,
) -> Value {
    let (basis, mut v) = handoff_versions(b, c, old);
    v["continuationHead"] = json!({"ref":r(old),"revision":"0"});
    let resource =
        publish_manifest_part(b, c, &format!("{name}-budget"), &basis["resourceSnapshot"]);
    let occurrences =
        publish_manifest_part(b, c, &format!("{name}-operations"), &basis["occurrenceMap"]);
    let ctx = publish_manifest_part(b, c, &format!("{name}-context"), &context["value"]);
    let mut manifest = json!({"continuationRef":r(name),"workRef":r("w"),"oldBindingRef":r(old),"targetDeploymentRef":profile["deploymentRef"],
        "targetProfileRef":profile["profileRef"],"requiredCapabilities":[],"targetScope":profile["capabilityVector"]["identity"]["scopeRef"],
        "targetContextManifestRef":ctx,"confirmedArtifactRefs":[artifact()],"dependencyRefs":[],"occurrenceMapRef":occurrences,"resourceSnapshotRef":resource,
        "reason":"S3_DEV_NEW_RUN","validUntil":"2026-10-29T00:02:00.000Z"});
    for key in [
        "workRevision",
        "contractRevision",
        "planRevision",
        "oldBindingRevision",
        "unresolvedRefs",
        "unresolvedDigest",
        "waitRefs",
        "sourceObservationWatermarks",
        "ownerRef",
    ] {
        manifest[key] = basis[key].clone();
    }
    let wire = hetero_wire(
        &format!("{name}-h08"),
        "PrepareContinuation",
        json!({"manifest":manifest}),
        v,
    );
    let receipt = b.submit(&wire, c, None).unwrap();
    ok(receipt.clone());
    assert_eq!(b.submit(&wire, c, None).unwrap(), receipt);
    manifest
}

fn h09(
    b: &Store,
    c: &VerifiedContext,
    old: &str,
    manifest: &Value,
    request: &str,
    run: &str,
) -> Vec<u8> {
    let (_, mut v) = handoff_versions(b, c, old);
    v["continuation"] = json!({"ref":manifest["continuationRef"],"revision":"0"});
    hetero_wire(
        request,
        "CommitContinuation",
        json!({"continuationRef":manifest["continuationRef"],"manifestDigest":protocol::typed_digest("CONTINUATION_MANIFEST",manifest).unwrap(),
        "targetRunId":run,"recoveryWitnessRefs":[r("old-cleanup-complete")]}),
        v,
    )
}

#[test]
fn s3_h08_h09_stale_basis_refresh_and_single_target() {
    let (dir, mut b, mut c) = prepared_with_hetero(true);
    c.source_observations.insert(
        "legacy-deployment:synthetic-deployment".into(),
        json!({"engineNamespace":"openjiuwen/python","available":true}),
    );
    let (old, start, context) = active(&mut b, &mut c);
    let (p, q) = setup_target(&mut b, &mut c);
    let original = b
        .begin_native_operation(
            &c,
            &old,
            "original-handoff-read",
            "READ",
            &json!({"documentId":"document","artifacts":[artifact()]}),
        )
        .unwrap();
    let manifest = prepare_h08(&mut b, &mut c, &old, &context, &p, "handoff-old");
    let early = h09(&b, &c, &old, &manifest, "early-h09", "too-early");
    assert_eq!(
        b.submit(&early, &c, None).unwrap()["error"]["code"],
        "EVIDENCE_REQUIRED"
    );
    assert_eq!(
        observe(&mut b, &mut c, &old, &start, 1, "EXITED", true)["status"],
        "COMMITTED"
    );
    let op = original["operationRef"]["objectId"].as_str().unwrap();
    let value = json!({"failure":"reply lost"});
    c.source_observations.insert(op.into(),json!({"purpose":"NATIVE_OPERATION","operationRef":r(op),"fingerprint":original["fingerprint"],"result":value,"known":false}));
    b.finish_native_operation(&c, op, &value, false).unwrap();
    let stale = h09(&b, &c, &old, &manifest, "stale-h09", "stale-run");
    assert_eq!(
        b.submit(&stale, &c, None).unwrap()["error"]["code"],
        "CONTINUATION_STALE"
    );
    let fresh = prepare_h08(&mut b, &mut c, &old, &context, &p, "handoff-current");
    let wire = h09(&b, &c, &old, &fresh, "current-h09", "s3-h09-target");
    let receipt = b.submit(&wire, &c, None).unwrap();
    let target = ok(receipt.clone());
    assert_eq!(b.submit(&wire, &c, None).unwrap(), receipt);
    let competitor = h09(&b, &c, &old, &fresh, "competitor-h09", "s3-other");
    assert_eq!(
        b.submit(&competitor, &c, None).unwrap()["status"],
        "REJECTED"
    );
    let mut versions = versions();
    versions["work"] = json!({"ref":r("w"),"revision":"0"});
    let legacy = wire_legacy(&old, versions, &original["operationRef"]);
    assert_eq!(
        b.submit(&legacy, &c, None).unwrap()["error"]["code"],
        "CONTINUATION_REQUIRED"
    );
    let target_id = target["newBindingRef"]["objectId"].as_str().unwrap();
    let rid = "typed-target-receipt";
    c.environment_receipts.insert(
        rid.into(),
        EnvironmentReceipt {
            binding_id: target_id.into(),
            prepare_dispatch: target["prepareDispatchId"].as_str().unwrap().into(),
            environment_id: "typed-target-env".into(),
            profile: "DEV_SYNTHETIC".into(),
            not_after: "2026-10-30T00:00:00.000Z".into(),
        },
    );
    c.source_observations.insert(format!("environment:{target_id}"),json!({"profileRef":p["profileRef"],"receiptRef":r(rid),"coverageClass":"HOSTED_OS","qualificationKey":q["key"],
        "environmentDigest":q["environmentDigest"],"policyDigest":q["policyDigest"]}));
    let mut v = super::versions();
    v["binding"] = json!({"ref":r(target_id),"revision":"0"});
    let confirmed = ok(b
        .submit(
            &super::wire(
                "s3-h09-confirm",
                "ConfirmEnvironment",
                json!({"bindingRef":r(target_id),"appliedReceiptRef":r(rid)}),
                v.clone(),
            ),
            &c,
            None,
        )
        .unwrap());
    v["binding"]["revision"] = json!("1");
    let activation = ok(b
        .submit(
            &super::wire(
                "s3-h09-activate",
                "ActivateBinding",
                json!({"bindingRef":r(target_id),"confirmationRef":confirmed["confirmationRef"]}),
                v,
            ),
            &c,
            None,
        )
        .unwrap());
    let start_id = activation["startDispatchId"].as_str().unwrap();
    let alternate = b
        .build_runtime_context(&c, "w", &[], "test-work", "2026-10-29T00:00:30.000Z")
        .unwrap();
    assert_eq!(
        b.claim_runtime_start(
            &c,
            target_id,
            start_id,
            alternate["manifestRef"]["objectId"].as_str().unwrap(),
            &json!({})
        )
        .unwrap_err(),
        "CONTINUATION_CONTEXT_MISMATCH"
    );
    let mid = context["manifestRef"]["objectId"].as_str().unwrap();
    assert_eq!(
        b.claim_runtime_start(&c, target_id, start_id, mid, &json!({}))
            .unwrap()["newStartAllowed"],
        true
    );
    assert_eq!(
        b.claim_runtime_start(&c, target_id, start_id, mid, &json!({}))
            .unwrap()["newStartAllowed"],
        false
    );
    drop(b);
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    c.writer_generation = b.generation("t", "d").unwrap();
    assert_eq!(b.submit(&wire, &c, None).unwrap(), receipt);
    println!(
        "S3_HANDOFF {}",
        json!({"original":op,"target":target,"start":activation,"coldMode":b.domain_snapshot(&c).unwrap()["mode"]})
    );
    drop(b);
    std::fs::copy(dir.path().join("b.db"), area("s3-handoff").join("b.db")).unwrap();
}

fn wire_legacy(old: &str, versions: Value, op: &Value) -> Vec<u8> {
    wire(
        "legacy-competitor",
        "ContinueAsNewRun",
        json!({"workRef":r("w"),"oldRunRef":r(old),"newRunId":"legacy-target","confirmedArtifactRefs":[artifact()],
        "unresolvedRefs":[r("owner:w"),op],"deploymentRef":r("synthetic-deployment")}),
        versions,
    )
}
fn area(name: &str) -> PathBuf {
    let a = PathBuf::from(std::env::var_os("V40_S34_EVIDENCE").unwrap()).join(name);
    std::fs::create_dir(&a).unwrap();
    a
}

#[test]
fn s3_revocation_fences_live_binding_and_keeps_original_tail() {
    let (dir, mut b, mut c) = prepared();
    let (binding, start, manifest) = active(&mut b, &mut c);
    c.permissions.insert("context.revoke".into());
    let model = json!({"modelRef":r("deepseek-flash"),"maxOutputTokens":"128","contextManifestRef":manifest["manifestRef"],"artifacts":[artifact()]});
    let original = b
        .begin_native_operation(&c, &binding, "stable-model", "MODEL", &model)
        .unwrap();
    let mut outsider = c.clone();
    outsider.principal = "other".into();
    let revoke = json!({"operation":"Revoke","artifactRef":r("document")});
    assert_eq!(
        extension(
            &mut b,
            &outsider,
            "ContextS3",
            "context-s3-1",
            "w",
            "forged",
            revoke.clone()
        )["error"]["code"],
        "DENIED"
    );
    let first = ok(extension(
        &mut b,
        &c,
        "ContextS3",
        "context-s3-1",
        "w",
        "revoke",
        revoke,
    ));
    assert_eq!(first["status"], "FROZEN_PENDING");
    assert_eq!(
        b.runtime_binding_snapshot(&c, &binding).unwrap()["admission"],
        "FENCED"
    );
    assert!(b.recheck_runtime_start(&c, &binding, &start).is_err());
    assert!(
        b.begin_native_operation(&c, &binding, "another", "MODEL", &model)
            .is_err()
    );
    assert_eq!(
        b.build_runtime_context(
            &c,
            "w",
            &[artifact()],
            "test-work",
            "2026-10-29T00:00:31.000Z"
        )
        .unwrap_err(),
        "CONTEXT_REVOKED"
    );
    assert_eq!(
        observe(&mut b, &mut c, &binding, &start, 1, "EXITED", false)["status"],
        "COMMITTED"
    );
    assert_eq!(
        ok(extension(
            &mut b,
            &c,
            "ContextS3",
            "context-s3-1",
            "w",
            "partial",
            json!({"operation":"Status"})
        ))["status"],
        "FROZEN_PENDING"
    );
    assert_eq!(
        observe(&mut b, &mut c, &binding, &start, 2, "EXITED", true)["status"],
        "COMMITTED"
    );
    let effective = ok(extension(
        &mut b,
        &c,
        "ContextS3",
        "context-s3-1",
        "w",
        "effective",
        json!({"operation":"Status"}),
    ));
    assert_eq!(effective["status"], "EFFECTIVE");
    let rebuilt = b
        .build_runtime_context(&c, "w", &[], "test-work", "2026-10-29T00:00:31.000Z")
        .unwrap();
    assert_eq!(rebuilt["value"]["contextEpoch"], "1");
    assert_eq!(rebuilt["value"]["entries"], json!([]));
    assert_eq!(rebuilt["value"]["omissions"][0]["contentIncluded"], false);
    assert_eq!(rebuilt["value"]["omissions"][0]["reason"], "REVOKED");
    let mut v = versions();
    v["work"] = json!({"ref":r("w"),"revision":"0"});
    let result=ok(b.submit(&wire("s3-new","ContinueAsNewRun",json!({"workRef":r("w"),"oldRunRef":r(&binding),"newRunId":"s3-target",
        "confirmedArtifactRefs":[],"unresolvedRefs":[r("owner:w"),original["operationRef"]],"deploymentRef":r("synthetic-deployment")}),v),&c,None).unwrap());
    let target = result["newBindingRef"]["objectId"].as_str().unwrap();
    c.environment_receipts.insert(
        "new-receipt".into(),
        EnvironmentReceipt {
            binding_id: target.into(),
            prepare_dispatch: result["prepareDispatchId"].as_str().unwrap().into(),
            environment_id: "clean-env".into(),
            profile: "DEV_SYNTHETIC".into(),
            not_after: "2026-10-30T00:00:00.000Z".into(),
        },
    );
    let mut v = versions();
    v["binding"] = json!({"ref":r(target),"revision":"0"});
    let confirmed = ok(b
        .submit(
            &wire(
                "s3-confirm",
                "ConfirmEnvironment",
                json!({"bindingRef":r(target),"appliedReceiptRef":r("new-receipt")}),
                v.clone(),
            ),
            &c,
            None,
        )
        .unwrap());
    v["binding"]["revision"] = json!("1");
    let launched = ok(b
        .submit(
            &wire(
                "s3-activate",
                "ActivateBinding",
                json!({"bindingRef":r(target),"confirmationRef":confirmed["confirmationRef"]}),
                v,
            ),
            &c,
            None,
        )
        .unwrap());
    let dispatch = launched["startDispatchId"].as_str().unwrap();
    assert!(
        b.claim_runtime_start(
            &c,
            target,
            dispatch,
            manifest["manifestRef"]["objectId"].as_str().unwrap(),
            &json!({})
        )
        .is_err()
    );
    let mid = rebuilt["manifestRef"]["objectId"].as_str().unwrap();
    assert_eq!(
        b.claim_runtime_start(&c, target, dispatch, mid, &json!({}))
            .unwrap()["newStartAllowed"],
        true
    );
    assert_eq!(
        b.claim_runtime_start(&c, target, dispatch, mid, &json!({}))
            .unwrap()["newStartAllowed"],
        false
    );
    let request = json!({"modelRef":r("deepseek-flash"),"maxOutputTokens":"128","contextManifestRef":rebuilt["manifestRef"],"artifacts":[]});
    assert_eq!(
        b.begin_native_operation(&c, target, "stable-model", "MODEL", &request)
            .unwrap_err(),
        "ORIGINAL_OPERATION_REQUIRED"
    );
    let budget = b.allocation_snapshot(&c, "w:MODEL:TEST_UNITS").unwrap();
    assert_eq!(budget["outstanding"], "1");
    println!(
        "S3_CONTEXT {}",
        json!({"effective":effective,"old":binding,"new":target,"start":dispatch,"original":original["operationRef"],"budget":budget,"rebuilt":rebuilt})
    );
    drop(b);
    std::fs::copy(dir.path().join("b.db"), area("s3-context").join("b.db")).unwrap();
}

struct Provider {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    lose: bool,
}
fn python() -> PathBuf {
    PathBuf::from(std::env::var_os("V40_S2_PYTHON").unwrap())
}
fn fixture() -> PathBuf {
    PathBuf::from(std::env::var_os("V40_S34_ROOT").unwrap()).join("tools/v40_s34_provider.py")
}
impl Provider {
    fn open(path: &Path, lose: bool) -> Self {
        let mut child = Command::new(python())
            .args(["-I", "-B"])
            .arg(fixture())
            .arg("provider")
            .arg(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        Self {
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
            lose,
        }
    }
    fn call(&mut self, v: Value) -> Result<Value, String> {
        writeln!(self.input, "{v}")
            .and_then(|()| self.input.flush())
            .map_err(|e| e.to_string())?;
        let mut line = String::new();
        if self
            .output
            .read_line(&mut line)
            .map_err(|e| e.to_string())?
            == 0
        {
            return Err("PROVIDER_REPLY_LOST".into());
        }
        serde_json::from_str(&line).map_err(|e| e.to_string())
    }
}
impl Drop for Provider {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Transport for Provider {
    fn once(&mut self, _: &str, m: &Value) -> Result<Value, String> {
        self.call(json!({"method":"invoke","mapping":m,"loseReply":self.lose}))
    }
}
struct B<'a>(&'a Store, &'a VerifiedContext);
impl Authority for B<'_> {
    fn recheck(&self, g: &SendGrant) -> Result<(), String> {
        self.0.recheck_send(self.1, g)
    }
}

#[test]
fn s4_original_position_survives_provider_reply_loss_and_separate_billing() {
    let area = area("s4-inference");
    let path = area.join("b.db");
    let mut b = Store::open(&path).unwrap();
    b.bootstrap_development("t", "d", "scope", "MODEL", "TEST_UNITS", 100)
        .unwrap();
    let mut c = context(&b);
    c.permissions.extend(
        [
            "context.build",
            "inference.s4",
            "inference.result.observe",
            "inference.bill.observe",
            "artifact.publish",
            "identity.register",
            "context.revoke",
            "context.cut.confirm",
            "outbox.read:S2_CUT",
        ]
        .map(str::to_owned),
    );
    b.register_runtime_principal(&c, "owner", "HUMAN").unwrap();
    let mut v = versions();
    v["resourceScope"] = json!({"ref":r("scope"),"revision":"0"});
    let grant = wire(
        "s4-root",
        "GrantRootResources",
        json!({"grantId":"s4-root","resourceScopeRef":r("scope"),"beneficiaryRef":r("owner"),
        "resources":[{"dimension":"MODEL","unit":"TEST_UNITS","amount":"4"}],"purpose":"service-inference-s4","approvalRef":r("approval"),"expiresAt":"2026-10-30T00:00:00.000Z"}),
        v,
    );
    ok(b.submit(
        &grant,
        &with_approval(c.clone(), &grant, "approvalRef"),
        None,
    )
    .unwrap());
    let mut contract = contract("4");
    contract["purpose"] = json!("service-inference-s4");
    contract["dataScope"] =
        json!({"allowedRefs":[r("document")],"purposes":["service-inference-s4"]});
    ok(b.submit(&wire("s4-work","AcceptWork",json!({"workId":"w","contract":contract,"rootAllocationRefs":[r("s4-root")],"inputRefs":[]}),versions()),&c,None).unwrap());
    let missing = b
        .build_runtime_context(
            &c,
            "w",
            &[],
            "service-inference-s4",
            "2026-10-29T00:00:30.000Z",
        )
        .unwrap();
    assert_eq!(
        missing["value"]["omissions"][0]["reason"],
        "ORIGINAL_EVIDENCE_MISSING"
    );
    let mut fabricated = artifact();
    fabricated["ref"] = r("remembered-summary");
    assert_eq!(
        b.build_runtime_context(
            &c,
            "w",
            &[fabricated],
            "service-inference-s4",
            "2026-10-29T00:00:30.000Z"
        )
        .unwrap_err(),
        "DENIED"
    );
    c.artifact_witnesses.insert("document".into(),json!({"artifactRef":artifact(),"workRef":r("w"),"purpose":"service-inference-s4","available":true}));
    b.register_runtime_artifact(&c, "w", &artifact(), "service-inference-s4")
        .unwrap();
    let context = b
        .build_runtime_context(
            &c,
            "w",
            &[artifact()],
            "service-inference-s4",
            "2026-10-29T00:00:30.000Z",
        )
        .unwrap();
    let send = |b: &mut Store, c: &VerifiedContext, id: &str, p| {
        extension(b, c, "InferenceS4", "inference-s4-1", "w", id, p)
    };
    let request = json!({"operation":"Reserve","slot":"Candidate","manifestRef":context["manifestRef"],"policy":"fixed-inference/1","depth":"1"});
    let mut invalid = request.clone();
    invalid["depth"] = json!("2");
    assert_eq!(
        send(&mut b, &c, "recursive", invalid)["error"]["code"],
        "INFERENCE_POLICY_DENIED"
    );
    let admitted = ok(send(&mut b, &c, "original", request.clone()));
    let mut other = c.clone();
    other.logical_client = "takeover".into();
    assert_eq!(
        ok(send(&mut b, &other, "competing", request.clone()))["dispatch"],
        admitted["dispatch"]
    );
    let changed = b
        .build_runtime_context(
            &c,
            "w",
            &[artifact()],
            "service-inference-s4",
            "2026-10-29T00:00:31.000Z",
        )
        .unwrap();
    let mut changed_request = request.clone();
    changed_request["manifestRef"] = changed["manifestRef"].clone();
    assert_eq!(
        send(&mut b, &other, "replacement-input", changed_request)["error"]["code"],
        "ORIGINAL_POSITION_CONFLICT"
    );
    let mut provider = Provider::open(&area.join("provider.db"), false);
    let journal = area.join("d.db");
    let mut d = support::process_egress::IndependentD::fresh(&journal);
    let mut review = request;
    review["slot"] = json!("DomainReview");
    let second = ok(send(&mut b, &c, "separate-review", review));
    assert_ne!(second["dispatch"], admitted["dispatch"]);
    let second_grant = b
        .send_grant(&c, second["dispatch"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        d.dispatch_at(
            &second_grant,
            &second["mapping"],
            &B(&b, &c),
            &mut provider,
            None,
            Some(&c.now)
        )
        .unwrap()["rawResponse"]["state"],
        "CONFIRMED"
    );
    provider.lose = true;
    let g = b
        .send_grant(&c, admitted["dispatch"].as_str().unwrap())
        .unwrap();
    let map = &admitted["mapping"];
    let lost = d
        .dispatch_at(&g, map, &B(&b, &c), &mut provider, None, Some(&c.now))
        .unwrap();
    assert_eq!(lost["knowledge"], "POSSIBLE");
    assert_eq!(provider.child.wait().unwrap().code(), Some(73));
    drop(provider);
    let mut provider = Provider::open(&area.join("provider.db"), false);
    let mut d = d.restart(&journal, 2);
    assert_eq!(
        d.dispatch_at(&g, map, &B(&b, &c), &mut provider, None, Some(&c.now))
            .unwrap(),
        lost
    );
    assert_eq!(d.transports, 0);
    let request_id = &map["providerRequestId"];
    let pending=provider.call(json!({"method":"query","request":request_id,"contextDigest":map["contextDigest"],"hide":true})).unwrap();
    c.source_observations.insert("not-found".into(), pending);
    let unknown = ok(send(
        &mut b,
        &c,
        "not-found",
        json!({"operation":"ObserveResult","slot":"Candidate","evidence":"not-found"}),
    ));
    assert_eq!(unknown["resultState"], "UNKNOWN");
    assert_eq!(unknown["billState"], "PENDING");
    assert!(
        Command::new(python())
            .args(["-I", "-B"])
            .arg(fixture())
            .arg("diagnostics")
            .arg(&area)
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    let result = provider
        .call(json!({"method":"query","request":request_id,"contextDigest":map["contextDigest"]}))
        .unwrap();
    c.source_observations.insert("confirmed".into(), result);
    let observed = ok(send(
        &mut b,
        &c,
        "confirmed",
        json!({"operation":"ObserveResult","slot":"Candidate","evidence":"confirmed"}),
    ));
    assert_eq!(observed["resultState"], "CONFIRMED");
    assert_eq!(observed["billState"], "PENDING");
    assert_eq!(
        b.allocation_snapshot(&c, "w:MODEL:TEST_UNITS").unwrap()["outstanding"],
        "4"
    );
    let bill = provider
        .call(json!({"method":"bill","request":request_id}))
        .unwrap();
    c.meter_observations.insert("bill".into(), bill);
    for id in ["bill-first", "bill-duplicate"] {
        assert_eq!(
            ok(send(
                &mut b,
                &c,
                id,
                json!({"operation":"ObserveBill","slot":"Candidate","evidence":"bill"})
            ))["billState"],
            "FINAL"
        );
    }
    assert!(b.inference_projection(&c, "w", "R3-candidate").unwrap()["resultDigest"].is_string());
    let revoke = ok(extension(
        &mut b,
        &c,
        "ContextS3",
        "context-s3-1",
        "w",
        "s4-revoke",
        json!({"operation":"Revoke","artifactRef":r("document")}),
    ));
    assert_eq!(revoke["status"], "FROZEN_PENDING");
    assert_eq!(
        b.inference_projection(&c, "w", "R3-candidate").unwrap_err(),
        "CONTEXT_REVOKED"
    );
    let cut =
        serde_json::from_value(b.pending_outbox(&c, "S2_CUT", 10).unwrap()[0]["body"].clone())
            .unwrap();
    let witness = d.install_cut(&cut).unwrap();
    c.sender_fence = 2;
    c.verified_evidence
        .insert(protocol::hash_bytes(&canonical(&witness).unwrap()));
    assert_eq!(
        ok(extension(
            &mut b,
            &c,
            "ContextS3",
            "context-s3-1",
            "w",
            "s4-cut",
            json!({"operation":"ConfirmCut","witness":witness})
        ))["status"],
        "EFFECTIVE"
    );
    let late = provider
        .call(json!({"method":"bill","request":second["mapping"]["providerRequestId"]}))
        .unwrap();
    c.meter_observations.insert("late".into(), late);
    let bill_only = ok(send(
        &mut b,
        &c,
        "bill-only",
        json!({"operation":"ObserveBill","slot":"DomainReview","evidence":"late"}),
    ));
    assert_eq!(bill_only["billState"], "FINAL");
    assert_eq!(bill_only["resultState"], "UNKNOWN");
    let final_budget = b.allocation_snapshot(&c, "w:MODEL:TEST_UNITS").unwrap();
    assert_eq!(final_budget["charged"], "4");
    assert_eq!(final_budget["outstanding"], "0");
    let counts = provider.call(json!({"method":"counts"})).unwrap();
    assert_eq!(counts, json!({"executions":2,"bills":2}));
    println!(
        "S4_INFERENCE {}",
        json!({"unknown":unknown,"observed":observed,"billOnly":bill_only,"separate":second["dispatch"],"provider":counts,"budget":final_budget})
    );
}
