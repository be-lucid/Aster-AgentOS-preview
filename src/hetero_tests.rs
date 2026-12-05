//! Synthetic fixtures test B transactions; they do not qualify an actual engine.
use super::*;
fn r(id: &str) -> Value {
    json!({"tenantId":"t","authorityDomain":"d","objectId":id})
}
fn context(b: &Store) -> VerifiedContext {
    VerifiedContext {
        work_authorizations: Vec::new(),original_effect_authorizations:Vec::new(),original_effect_envelopes:Default::default(),original_financial_authorizations:Vec::new(),original_bill_envelopes:Default::default(),original_correction_envelopes:Default::default(),tenant:"t".into(),domain:"d".into(),principal:"assessor".into(),logical_client:"catalog".into(),writer_generation:b.generation("t","d").unwrap(),can_read_results:true,
        permissions:"hetero.migrate catalog.engine.write qualification.record qualification.withdraw run.bind engine.dev.bind".split_whitespace().map(str::to_owned).collect(),now:"2026-11-02T00:00:00.000Z".into(),
        verified_evidence:["x".to_string()].into(),active_principals:Default::default(),accepted_transfers:Default::default(),approved_payloads:Default::default(),environment_receipts:Default::default(),mapped_requests:Default::default(),source_observations:Default::default(),meter_observations:Default::default(),authority_decisions:Default::default(),artifact_witnesses:Default::default(),run_observations:Default::default(),recovery_proofs:Default::default(),sender_fence:1,send_not_after:"2026-11-02T00:00:10.000Z".into()}
}
fn wire(req: &str, kind: &str, p: Value, cas: Value) -> Vec<u8> {
    let mut c = json!({"protocolVersion":"agentos/1","extensionId":"hetero-1","schemaVersion":"1","requestId":req,"payloadType":kind,"targetRef":r("d"),"expectedVersions":cas,"payload":p,"deadline":"2026-11-03T00:00:00.000Z"});
    let p = json!({"kind":"COMMAND_PAYLOAD","protocolVersion":"agentos/1","extensionId":"hetero-1","schemaVersion":"1","payloadType":kind,"tenantId":"t","authorityDomain":"d","targetRef":r("d"),"expectedVersions":c["expectedVersions"],"payload":c["payload"]});
    c["payloadDigest"] = json!({"kind":"COMMAND_PAYLOAD","schemaVersion":"1","algorithm":"SHA-256","hex":crate::protocol::hash_bytes(&canonical(&p).unwrap())});
    canonical(&c).unwrap()
}
fn versions() -> Value {
    json!({"domain":{"ref":r("d"),"revision":"0"},"deployment":{"ref":r("x"),"revision":"0"}})
}
fn setup() -> (tempfile::TempDir, Store, VerifiedContext, Value, Value) {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap("t", "d").unwrap();
    let mut c = context(&b);
    b.enable_hetero(&c, &dir.path().join("before.db")).unwrap();
    // Test-only setup on B's own connection. Host has no serving override.
    b.connection
        .execute("UPDATE domain_state SET mode='SERVING'", [])
        .unwrap();
    let vectors: Value =
        serde_json::from_str(include_str!("../contracts/hetero/vectors.json")).unwrap();
    let mut p = vectors["positive"][0]["payload"]["profile"].clone();
    p["engineNamespace"] = "agentscope/python".into();
    for cap in p["capabilityVector"].as_object_mut().unwrap().values_mut() {
        cap["evidenceRefs"] = json!([r("x")]);
    }
    c.source_observations.insert("engine:x".into(),json!({"profile":p,"releaseRef":p["applicationReleaseRef"],"deploymentRevision":"0","available":true}));
    let result = b
        .submit(
            &wire(
                "profile",
                "RegisterEngineProfile",
                json!({"profile":p}),
                versions(),
            ),
            &c,
            None,
        )
        .unwrap();
    assert_eq!(result["status"], "COMMITTED", "{result}");
    let mut q = vectors["positive"][1]["payload"]["qualification"].clone();
    q["status"] = "DEV_BOUNDED".into();
    q["assessedAt"] = "2026-11-01T00:00:00.000Z".into();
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
    q["key"] = crate::hetero::qualification_key(&p, &q).unwrap();
    (dir, b, c, p, q)
}
fn adopt(b: &mut Store, c: &mut VerifiedContext, q: &Value) -> Value {
    c.source_observations.insert(
        "qualification:x".into(),
        json!({"qualification":q,"assessorRef":q["assessorRef"],"available":true}),
    );
    let mut v = versions();
    v["qualificationHead"] = json!({"ref":r("x"),"revision":"0"});
    let result = b
        .submit(
            &wire("qual", "RecordQualification", json!({"qualification":q}), v),
            c,
            None,
        )
        .unwrap();
    assert_eq!(result["status"], "COMMITTED", "{result}");
    result
}
#[test]
fn qualification_requires_exact_attestation_and_current_cas() {
    let (_dir, mut b, mut c, p, q) = setup();
    let mut v = versions();
    v["qualificationHead"] = json!({"ref":r("x"),"revision":"0"});
    assert_eq!(
        b.submit(
            &wire(
                "no-attest",
                "RecordQualification",
                json!({"qualification":q}),
                v.clone()
            ),
            &c,
            None
        )
        .unwrap()["error"]["code"],
        "EVIDENCE_REQUIRED"
    );
    assert_eq!(adopt(&mut b, &mut c, &q)["status"], "COMMITTED");
    assert_eq!(
        b.submit(
            &wire(
                "stale",
                "RecordQualification",
                json!({"qualification":q}),
                v
            ),
            &c,
            None
        )
        .unwrap()["error"]["code"],
        "VERSION_CONFLICT"
    );
    let mut changed = q.clone();
    changed["environmentDigest"]["hex"] = "f".repeat(64).into();
    assert_ne!(
        crate::hetero::qualification_key(&p, &changed).unwrap(),
        q["key"]
    );
}
#[test]
fn empty_requirements_cannot_bypass_qualification_and_withdrawal_fences_binding() {
    let (_dir, mut b, mut c, p, q) = setup();
    assert_eq!(adopt(&mut b, &mut c, &q)["status"], "COMMITTED");
    b.connection
        .execute(
            "INSERT INTO work_items VALUES('t','d','w',NULL,'TASK','owner','ACCEPTED',0,0)",
            [],
        )
        .unwrap();
    b.connection.execute("INSERT INTO run_bindings VALUES('t','d','run:0','w',0,'PREPARING','RUN','prep',NULL,NULL,?1)",[canonical(&json!({})).unwrap()]).unwrap();
    let payload = json!({"workRef":r("w"),"deploymentRef":p["deploymentRef"],"capabilityRequirements":[],"scope":{"allowedRefs":[],"purposes":[]}});
    let co = json!({"ownerRef":r("assessor"),"toolScope":{"allowedRefs":[r("x")]},"dataScope":{"allowedRefs":[]}});
    crate::hetero::bind(&b.connection, &c, &payload, "run:0", &co).unwrap();
    assert!(
        crate::hetero::recheck(&b.connection, &c, "run:0")
            .unwrap()
            .is_some()
    );
    let v = json!({"domain":{"ref":r("d"),"revision":"0"},"qualificationHead":{"ref":r("x"),"revision":"1"}});
    let result=b.submit(&wire("withdraw","WithdrawQualification",json!({"qualificationRef":r("x"),"reason":"TEST","affectedScope":r("x"),"critical":true}),v),&c,None).unwrap();
    assert_eq!(result["status"], "COMMITTED", "{result}");
    assert_eq!(result["result"]["affectedBindings"], json!([r("run:0")]));
    assert!(crate::hetero::recheck(&b.connection, &c, "run:0").is_err());
    let mode: String = b
        .connection
        .query_row(
            "SELECT admission FROM run_bindings WHERE binding_id='run:0'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(mode, "FENCED");
    c.now = "2026-11-04T00:00:00.000Z".into();
    assert!(crate::hetero::recheck(&b.connection, &c, "run:0").is_err());
}
#[test]
fn profile_immutable_and_cross_tenant_foreign_keys_enforced() {
    let (_dir, b, _c, _p, _q) = setup();
    assert!(
        b.connection
            .execute("UPDATE engine_profiles SET body=X'00'", [])
            .is_err()
    );
    assert!(
        b.connection
            .execute("DELETE FROM engine_profiles", [])
            .is_err()
    );
    assert!(b.connection.execute("INSERT INTO engine_qualification_records VALUES('other','d','q','key','x','x','2026',X'00')",[]).is_err());
}

#[test]
fn empty_tested_capabilities_and_production_status_cannot_grant_execution() {
    let (_dir, mut b, mut c, p, mut q) = setup();
    q["testedCapabilities"] = json!([]);
    q["key"] = crate::hetero::qualification_key(&p, &q).unwrap();
    adopt(&mut b, &mut c, &q);
    let payload = json!({"workRef":r("w"),"deploymentRef":p["deploymentRef"],"capabilityRequirements":[],"scope":{"allowedRefs":[]}});
    let co = json!({"ownerRef":r("assessor"),"toolScope":{"allowedRefs":[r("x")]},"dataScope":{"allowedRefs":[]}});
    assert_eq!(
        crate::hetero::bind(&b.connection, &c, &payload, "missing-binding", &co).unwrap_err(),
        "CAPABILITY_MISMATCH"
    );
    q["status"] = "QUALIFIED_SCOPE".into();
    q["qualificationRef"] = r("production");
    c.source_observations.insert(
        "qualification:production".into(),
        json!({"qualification":q,"assessorRef":q["assessorRef"],"available":true}),
    );
    let mut v = versions();
    v["qualificationHead"] = json!({"ref":r("x"),"revision":"1"});
    assert_eq!(
        b.submit(
            &wire(
                "no-production",
                "RecordQualification",
                json!({"qualification":q}),
                v
            ),
            &c,
            None
        )
        .unwrap()["error"]["code"],
        "UNSUPPORTED"
    );
}

#[test]
fn native_identity_preserves_namespace_session_and_generation_without_reassignment() {
    let (_dir, mut b, mut c, p, q) = setup();
    adopt(&mut b, &mut c, &q);
    b.connection
        .execute(
            "INSERT INTO work_items VALUES('t','d','w',NULL,'TASK','owner','ACCEPTED',0,0)",
            [],
        )
        .unwrap();
    for name in ["b1", "b2"] {
        b.connection.execute("INSERT INTO run_bindings VALUES('t','d',?1,'w',0,'PREPARING','RUN',?2,NULL,NULL,?3)",params![name,format!("prep-{name}"),canonical(&json!({})).unwrap()]).unwrap();
        b.connection.execute("INSERT INTO engine_binding_profiles VALUES('t','d',?1,'x','x',1,?2,'HOSTED_ENGINE')",params![name,canonical(&json!([])).unwrap()]).unwrap();
    }
    let mut witness = json!({"engineNamespace":"agentscope/python","profileDigest":crate::protocol::typed_digest("ENGINE_PROFILE",&p).unwrap(),"deploymentRef":p["deploymentRef"],"coverageClass":"HOSTED_OS","runtimeInstance":"instance","nativeSession":"session","nativeInvocation":"same-opaque-ID","sourceGeneration":"1","nativeRef":r("native"),"processIdentity":{"pid":"1","creationTime":"1"},"engineBuild":p["adapterBuild"]});
    let mut confirmation = json!({"profileRef":p["profileRef"],"receiptRef":r("receipt"),"coverageClass":"HOSTED_OS","qualificationKey":q["key"],"environmentDigest":q["environmentDigest"],"policyDigest":q["policyDigest"]});
    assert!(
        crate::hetero::check_confirmation(&b.connection, &c, "b1", &r("receipt"), &confirmation)
            .is_ok()
    );
    confirmation["coverageClass"] = "LOCAL_CONNECTOR_ONLY".into();
    assert!(
        crate::hetero::check_confirmation(&b.connection, &c, "b1", &r("receipt"), &confirmation)
            .is_err()
    );
    confirmation["coverageClass"] = "HOSTED_OS".into();
    confirmation["qualificationKey"]["hex"] = "f".repeat(64).into();
    assert!(
        crate::hetero::check_confirmation(&b.connection, &c, "b1", &r("receipt"), &confirmation)
            .is_err()
    );
    assert!(crate::hetero::native_identity(&b.connection, &c, "b1", &witness).unwrap());
    assert_eq!(
        crate::runtime_state::checkpoint_engine_build(&b.connection, &c, "b1").unwrap(),
        witness["engineBuild"]
    );
    assert_eq!(
        crate::runtime_state::checkpoint_engine_build(&b.connection, &c, "b2").unwrap_err(),
        "EVIDENCE_REQUIRED"
    );
    assert!(crate::hetero::native_identity(&b.connection, &c, "b1", &witness).unwrap());
    assert_eq!(
        crate::hetero::native_identity(&b.connection, &c, "b2", &witness).unwrap_err(),
        "DISPUTED"
    );
    witness["nativeSession"] = "other-session".into();
    assert!(crate::hetero::native_identity(&b.connection, &c, "b2", &witness).unwrap());
    witness["engineNamespace"] = "fake/namespace".into();
    assert!(crate::hetero::native_identity(&b.connection, &c, "b2", &witness).is_err());
    witness["engineNamespace"] = "agentscope/python".into();
    witness["sourceGeneration"] = "9223372036854775808".into();
    assert!(crate::hetero::native_identity(&b.connection, &c, "b2", &witness).is_err());
}
