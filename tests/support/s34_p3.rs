//! Links S2's original lost Source reply to H08/H09 before issuing the original QUERY.
use super::*;
use support::process_egress::IndependentD;

fn submit(
    b: &mut Store,
    c: &VerifiedContext,
    request: &str,
    kind: &str,
    payload: Value,
    versions: Value,
) -> Value {
    let mut command = json!({"protocolVersion":"agentos/1","extensionId":"hetero-1","schemaVersion":"1","payloadType":kind,"targetRef":r("d"),
        "requestId":request,"expectedVersions":versions,"payload":payload,"deadline":time(110)});
    let mut body = command.clone();
    let fields = body.as_object_mut().unwrap();
    fields.remove("deadline");
    fields.remove("requestId");
    fields.extend(
        json!({"kind":"COMMAND_PAYLOAD","tenantId":"t","authorityDomain":"d"})
            .as_object()
            .unwrap()
            .clone(),
    );
    command["payloadDigest"] = json!({"kind":"COMMAND_PAYLOAD","schemaVersion":"1","algorithm":"SHA-256","hex":protocol::hash_bytes(&canonical(&body).unwrap())});
    b.submit(&canonical(&command).unwrap(), c, None).unwrap()
}

fn artifact(b: &mut Store, c: &mut VerifiedContext, name: &str, value: &Value) -> Value {
    let bytes = canonical(value).unwrap();
    let mut data = b"agentos/1:ARTIFACT_CONTENT:1\0".to_vec();
    data.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    data.extend_from_slice(&bytes);
    let a = json!({"ref":r(name),"digest":{"kind":"ARTIFACT_CONTENT","schemaVersion":"1","algorithm":"SHA-256","hex":protocol::hash_bytes(&data)},
        "sizeBytes":bytes.len().to_string(),"mediaType":"application/json","storageVersion":"1"});
    c.artifact_witnesses.insert(name.into(),json!({"artifactRef":a,"workRef":r("p"),"purpose":"synthetic-purchase-s2","available":true}));
    b.register_runtime_artifact(c, "p", &a, "synthetic-purchase-s2")
        .unwrap();
    a
}

fn current(b: &Store, c: &VerifiedContext) -> (Value, Value) {
    let basis = b.continuation_basis(c, "p", "p-run:0").unwrap();
    let mut v = versions();
    for (slot, reference, key) in [
        ("work", "p", "workRevision"),
        ("contract", "contract:p:0", "contractRevision"),
        ("plan", "plan:p", "planRevision"),
        ("oldBinding", "p-run:0", "oldBindingRevision"),
    ] {
        refs(slot, reference, basis[key].as_str().unwrap(), &mut v);
    }
    (basis, v)
}

pub(super) fn resume(s: &mut Case, c: &mut VerifiedContext, d: &mut IndependentD, protected: Option<&str>) -> Option<super::s5_cut::OriginalDispositionProbe> {
    c.permissions.extend("catalog.engine.write qualification.record engine.dev.bind run.continue.prepare run.continue.commit artifact.publish context.build identity.register supervisor.start".split_whitespace().map(str::to_owned));
    let vectors: Value =
        serde_json::from_str(include_str!("../../contracts/hetero/vectors.json")).unwrap();
    let mut p = vectors["positive"][0]["payload"]["profile"].clone();
    p["engineNamespace"] = json!("openjiuwen/python");
    p["operationContractRefs"] = json!([r("synthetic.purchase.submit.1")]);
    for capability in p["capabilityVector"].as_object_mut().unwrap().values_mut() {
        capability["evidenceRefs"] = json!([r("x")]);
    }
    c.source_observations.insert("engine:x".into(),json!({"profile":p,"deploymentRevision":"0","releaseRef":p["applicationReleaseRef"],"available":true}));
    c.verified_evidence.insert("x".into());
    let mut v = versions();
    v["deployment"] = json!({"ref":p["deploymentRef"],"revision":"0"});
    let b = s.store.as_mut().unwrap();
    ok(submit(
        b,
        c,
        "p3-engine",
        "RegisterEngineProfile",
        json!({"profile":p}),
        v.clone(),
    ));
    let mut q = vectors["positive"][1]["payload"]["qualification"].clone();
    q["status"] = json!("DEV_BOUNDED");
    q["assessedAt"] = json!(time(0));
    q["validUntil"] = json!(time(120));
    q["operationContractRefs"] = p["operationContractRefs"].clone();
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
    ok(submit(
        b,
        c,
        "p3-qualification",
        "RecordQualification",
        json!({"qualification":q}),
        v,
    ));
    b.register_runtime_principal(c, P_OWNER, "HUMAN").unwrap();
    let projection = b
        .build_runtime_context(c, "p", &[], "synthetic-purchase-s2", &time(100))
        .unwrap();
    let (basis, mut v) = current(b, c);
    refs("continuationHead", "p-run:0", "0", &mut v);
    let resources = artifact(b, c, "p3-resource", &basis["resourceSnapshot"]);
    let occurrence = artifact(b, c, "p3-occurrences", &basis["occurrenceMap"]);
    let context = artifact(b, c, "p3-context", &projection["value"]);
    let mut manifest = json!({"continuationRef":r("p3-handoff"),"workRef":r("p"),"oldBindingRef":r("p-run:0"),"targetDeploymentRef":p["deploymentRef"],
        "targetProfileRef":p["profileRef"],"requiredCapabilities":[],"targetScope":q["scopeRef"],"targetContextManifestRef":context,
        "confirmedArtifactRefs":[],"dependencyRefs":[],"occurrenceMapRef":occurrence,"resourceSnapshotRef":resources,"reason":"P3_ORIGINAL_QUERY","validUntil":time(100)});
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
    if protected == Some("legacy") {
        c.permissions.insert("run.control".into());
        let mut v = versions();
        refs("binding", "p-run:0", basis["oldBindingRevision"].as_str().unwrap(), &mut v);
        ok(legacy(s, c, "SetRunMode", json!({
            "bindingRef":r("p-run:0"),"mode":"STOP","reason":"protect legacy continuation"
        }), v));
    } else {
        ok(submit(b, c, "p3-h08", "PrepareContinuation", json!({"manifest":manifest}), v));
    }
    let b = s.store.as_mut().unwrap();
    let commit = json!({"continuationRef":r("p3-handoff"),"manifestDigest":protocol::typed_digest("CONTINUATION_MANIFEST",&manifest).unwrap(),"targetRunId":"p-handoff","recoveryWitnessRefs":[r("p3-cleanup")]});
    let cut: Cut =
        serde_json::from_value(b.pending_outbox(c, "S2_CUT", 10).unwrap()[0]["body"].clone())
            .unwrap();
    let mut egress = cv(s, P_EGRESS);
    egress.sender_fence = 2;
    let witness = d.install_cut(&cut).unwrap();
    egress
        .verified_evidence
        .insert(protocol::hash_bytes(&canonical(&witness).unwrap()));
    let confirmation = json!({"operation":"ConfirmCut","witness":witness});
    if protected == Some("original-query") {
        let area = PathBuf::from(std::env::var_os("V40_S2_EVIDENCE").unwrap()).join("s5-protected-original-query");
        let mut other = IndependentD::fresh(&area.join("d-wrong-fence.db"));
        let witness = other.install_cut(&cut).unwrap();
        assert_ne!(witness["senderFence"], confirmation["witness"]["senderFence"]);
        let mut credential = egress.clone();
        credential.verified_evidence.insert(protocol::hash_bytes(&canonical(&witness).unwrap()));
        denied(s2(s, &credential, "2", json!({"operation":"ConfirmCut","witness":witness})),
               "EVIDENCE_REQUIRED");
        println!("V40_X11_X18_WRONG_D_WITNESS {}", witness);
    } else if protected != Some("legacy") {
        ok(s2(s, &egress, "2", confirmation.clone()));
    }
    let stop = json!({"bindingRef":r("p-run:0"),"observationId":"p3-never-started","sourceRevision":"1","observation":"NOT_STARTED","exitEvidenceRef":r("p3-cleanup")});
    c.run_observations.insert("p3-never-started".into(),json!({"payload":stop,"neverStarted":true,"jobZeroActive":true,"cleanupComplete":true,"inflightStartCleared":true}));
    ok(legacy(s, c, "ObserveRun", stop, versions()));
    if protected == Some("original-query") {
        let b = s.store.as_mut().unwrap();
        let (_, mut pending_versions) = current(b, c);
        refs("continuation", "p3-handoff", "0", &mut pending_versions);
        let pending = submit(b, c, "p3-h09-before-cut-adoption", "CommitContinuation", commit.clone(), pending_versions.clone());
        denied(pending.clone(), "EVIDENCE_REQUIRED");
        ok(s2(s, &egress, "2", confirmation.clone()));
        let b = s.store.as_mut().unwrap();
        let replay = submit(b, c, "p3-h09-before-cut-adoption", "CommitContinuation", commit.clone(), pending_versions);
        assert_eq!(replay, pending);
        println!("V40_X11_X18_CUT_ADOPTION {}", json!({"before":pending,"replayedAfter":replay,"adopted":confirmation["witness"]}));
    }
    let b = s.store.as_mut().unwrap();
    let (_, mut v) = current(b, c);
    refs("continuation", "p3-handoff", "0", &mut v);
    if protected.is_some() {
        // Model an existing reference-protected predecessor. H09 has no new signed qualification yet.
        rusqlite::Connection::open(&s.database).unwrap().execute(
            "INSERT INTO reference_purchase_preparations VALUES('t','d','p-run:0','p',?1,'fixture','fixture')",
            [b"historical-reference-preparation"],
        ).unwrap();
    }
    let target = if protected == Some("legacy") {
        let (_, mut v) = current(b, c);
        v.as_object_mut().unwrap().retain(|key,_| key == "domain" || key == "work");
        let payload = json!({
            "workRef":r("p"),"oldRunRef":r("p-run:0"),"newRunId":"p-handoff",
            "deploymentRef":r("synthetic-deployment"),"confirmedArtifactRefs":[],
            "unresolvedRefs":manifest["unresolvedRefs"]
        });
        let premature = retime(&wire("p3-legacy-before-cut", "ContinueAsNewRun", payload.clone(), v.clone()), time(110));
        denied(b.submit(&premature, c, None).unwrap(), "EVIDENCE_REQUIRED");
        ok(s2(s, &egress, "2", confirmation));
        let b = s.store.as_mut().unwrap();
        let bytes = retime(&wire("p3-legacy", "ContinueAsNewRun", payload, v), time(110));
        assert_eq!(b.submit(&bytes, c, Some("after_commit")).unwrap_err(), "INJECTED_AFTER_COMMIT");
        ok(b.submit(&bytes, c, None).unwrap())
    } else {
        let target = ok(submit(b, c, "p3-h09", "CommitContinuation", commit.clone(), v.clone()));
        if protected.is_some() {
            assert_eq!(ok(submit(b, c, "p3-h09", "CommitContinuation", commit, v)), target);
        }
        target
    };
    if let Some(entry) = protected {
        let dispatch = target["prepareDispatchId"].as_str().unwrap();
        let db = rusqlite::Connection::open_with_flags(&s.database, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let held: (String, String, Option<String>) = db.query_row(
            "SELECT binding_id,dispatch_id,manifest_sha256 FROM reference_purchase_prepare_dispatches
             WHERE work_id='p' AND binding_id='p-handoff:0'", [],
            |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
        ).unwrap();
        assert_eq!(held, ("p-handoff:0".into(), dispatch.into(), None));
        let released: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM outbox WHERE tenant_id='t' AND domain_id='d' AND message_id=?1)",
            [dispatch], |row| row.get(0),
        ).unwrap();
        assert!(!released);
        println!("V40_PROTECTED_HANDOFF {}", json!({"entry":entry,"prepareDispatchId":dispatch,"held":true,"sameReceipt":true}));
        if entry == "original-query" {
            drop(db);
            return super::s5_cut::claim_protected_original_query(s, &projection, &p, &q);
        }
        return None;
    }
    let id = target["newBindingRef"]["objectId"].as_str().unwrap();
    c.environment_receipts.insert(
        "p3-env".into(),
        EnvironmentReceipt {
            binding_id: id.into(),
            prepare_dispatch: target["prepareDispatchId"].as_str().unwrap().into(),
            environment_id: "p3-env".into(),
            profile: "DEV_SYNTHETIC".into(),
            not_after: time(100),
        },
    );
    c.source_observations.insert(format!("environment:{id}"),json!({"profileRef":p["profileRef"],"receiptRef":r("p3-env"),"coverageClass":"HOSTED_OS",
        "qualificationKey":q["key"],"environmentDigest":q["environmentDigest"],"policyDigest":q["policyDigest"]}));
    let mut v = versions();
    refs("binding", id, "0", &mut v);
    let confirm = ok(legacy(
        s,
        c,
        "ConfirmEnvironment",
        json!({"bindingRef":r(id),"appliedReceiptRef":r("p3-env")}),
        v.clone(),
    ));
    refs("binding", id, "1", &mut v);
    let start = ok(legacy(
        s,
        c,
        "ActivateBinding",
        json!({"bindingRef":r(id),"confirmationRef":confirm["confirmationRef"]}),
        v,
    ));
    let dispatch = start["startDispatchId"].as_str().unwrap();
    let mid = projection["manifestRef"]["objectId"].as_str().unwrap();
    let b = s.store.as_mut().unwrap();
    assert_eq!(
        b.claim_runtime_start(c, id, dispatch, mid, &json!({}))
            .unwrap()["newStartAllowed"],
        true
    );
    assert_eq!(
        b.claim_runtime_start(c, id, dispatch, mid, &json!({}))
            .unwrap()["newStartAllowed"],
        false
    );
    None
}
