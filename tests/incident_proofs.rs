mod support;
use agentos_kernel::{
    protocol::{hash_bytes, typed_digest},
    recovery_proof::{SourceRegistration, verify_registered},
    *,
};
use serde_json::{Value, json};
use support::*;

fn spec() -> Value {
    let p = json!({"organizationId":"org","requisitionId":"req","approvedBatchId":"batch","supplierId":"supplier","lineItems":[{"itemId":"item","quantity":"1","unitPriceMinor":"8"}],"totalMinor":"8","currency":"TEST_CNY_FEN","expectedRequisitionRevision":"1"});
    json!({"originWorkRef":r("w"),"planStepRef":r("step"),"occurrenceRef":r("occurrence"),"operationContractRef":r("synthetic.purchase.submit.1"),"parameters":p,"parametersDigest":typed_digest("ACTION_PARAMETERS",&p).unwrap(),"effectDomain":"synthetic-purchase","sourceAccountRef":r("synthetic-account"),"businessConflictRef":{"effectScope":"synthetic-account:PURCHASE_SUBMIT","organizationId":"org","requisitionId":"req","approvedBatchId":"batch","obligationType":"PURCHASE_SUBMIT"},"approvalRefs":[r("approval")],"maxExposure":[{"dimension":"PURCHASE","unit":"TEST_CNY_FEN","amount":"8"}],"contextManifestRef":r("context")})
}
fn hash_file(p: &std::path::Path) -> String {
    hash_bytes(&std::fs::read(p).unwrap())
}
fn absent_spec() -> Value {
    let mut s = spec();
    s["parameters"]["requisitionId"] = json!("absent-req");
    s["businessConflictRef"]["requisitionId"] = json!("absent-req");
    s["occurrenceRef"] = r("absent-occurrence");
    s["parametersDigest"] = typed_digest("ACTION_PARAMETERS", &s["parameters"]).unwrap();
    s
}
fn links_all() -> Value {
    let mut a = links().as_array().unwrap().clone();
    a.push(json!({"sourceWitnessRef":r("registered-proof"),"originalIdentityRef":r("lost-absent"),"identityDigest":typed_digest("ACTION_SPEC",&absent_spec()).unwrap()}));
    json!(a)
}
fn setup() -> (tempfile::TempDir, Store, SourceRegistration, Value) {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap_development("t", "d", "scope", "PURCHASE", "TEST_CNY_FEN", 100)
        .unwrap();
    let mut gv = versions();
    gv["resourceScope"] = json!({"ref":r("scope"),"revision":"0"});
    let grant = wire(
        "grant",
        "GrantRootResources",
        json!({"grantId":"g","resourceScopeRef":r("scope"),"beneficiaryRef":r("owner"),"resources":[{"dimension":"PURCHASE","unit":"TEST_CNY_FEN","amount":"50"}],"purpose":"test-work","approvalRef":r("approval"),"expiresAt":"2026-10-30T00:00:00.000Z"}),
        gv,
    );
    assert_eq!(
        b.submit(
            &grant,
            &with_approval(context(&b), &grant, "approvalRef"),
            None
        )
        .unwrap()["status"],
        "COMMITTED"
    );
    let mut co = contract("50");
    co["resourceLimits"] = json!([{"dimension":"PURCHASE","unit":"TEST_CNY_FEN","amount":"50"}]);
    co["dataScope"] = json!({"allowedRefs":[r("synthetic-account")],"purposes":["test-work"]});
    co["toolScope"] =
        json!({"allowedRefs":[r("synthetic.purchase.submit.1")],"purposes":["test-work"]});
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
    let mut d = support::process_egress::IndependentD::fresh(&dir.path().join("d.db"));
    let sender = d.identity();
    let exit_path = dir.path().join("sender-exit.json");
    let source_path = dir.path().join("source.db");
    let s = spec();
    let manifest_path = dir.path().join("manifest.json");
    let window =
        json!({"notBefore":"2026-10-29T00:00:00.000Z","notAfter":"2026-10-30T00:00:00.000Z"});
    let manifest = json!({"version":"incident-proof-1","tenantId":"t","authorityDomain":"d","sourceAccount":"synthetic-account","effectScope":"synthetic-account:PURCHASE_SUBMIT","timeWindow":window,"senders":[{"pid":sender["pid"],"instanceNonce":sender["instanceNonce"],"sourceFence":"1"}],"entries":[{"originalIdentityRef":r("lost-action"),"actionSpec":s},{"originalIdentityRef":r("lost-absent"),"actionSpec":absent_spec()}]});
    std::fs::write(&manifest_path, canonical(&manifest).unwrap()).unwrap();
    let manifest_hash = hash_file(&manifest_path);
    let mut source = support::process_source::IndependentSource::start(&source_path);
    source
        .call(json!({"op":"register","parameters":s["parameters"]}))
        .unwrap();
    source
        .call(json!({"op":"create","parameters":s["parameters"],"sourceFence":"1","manual":false}))
        .unwrap();
    source
        .call(json!({"op":"close-admission","fence":"2"}))
        .unwrap();
    let exit = d.stop_with_receipt();
    std::fs::write(&exit_path, canonical(&exit).unwrap()).unwrap();
    drop(source);
    let registration:SourceRegistration=serde_json::from_value(json!({"sourceDatabase":source_path,"manifestPath":manifest_path,"manifestSha256":manifest_hash,"exitReceipts":[{"path":exit_path,"sha256":hash_file(&exit_path)}]})).unwrap();
    let mut c = context(&b);
    c.permissions.insert("incident.open".into());
    let opened=b.submit(&wire("incident","OpenRecoveryIncident",json!({"effectScopes":["synthetic-account:PURCHASE_SUBMIT"],"timeWindow":window,"missingEvidenceRefs":[],"manifestRefs":[r("registered-manifest")],"ownerRef":r("owner")}),versions()),&c,None).unwrap();
    assert_eq!(opened["status"], "COMMITTED");
    (
        dir,
        b,
        registration,
        opened["result"]["incidentRef"].clone(),
    )
}
fn actor(b: &Store) -> VerifiedContext {
    let mut c = context(b);
    c.principal = "owner".into();
    c.permissions
        .extend(["incident.reconcile".into(), "incident.prove".into()]);
    c
}
fn command(inc: &Value, req: &str, revision: &str, links: Value, remaining: Value) -> Vec<u8> {
    let mut v = versions();
    v["incident"] = json!({"ref":inc,"revision":revision});
    wire(
        req,
        "RecordIncidentReconciliation",
        json!({"incidentRef":inc,"sourceWitnessRefs":[r("registered-proof")],"provenLinks":links,"remainingScopes":remaining}),
        v,
    )
}
fn links() -> Value {
    json!([{"sourceWitnessRef":r("registered-proof"),"originalIdentityRef":r("lost-action"),"identityDigest":typed_digest("ACTION_SPEC",&spec()).unwrap()}])
}

#[test]
fn verified_links_charge_once_keep_action_missing_and_release_only_the_incident() {
    let (_dir, mut b, registration, inc) = setup();
    let mut c = actor(&b);
    c.recovery_proofs.insert(
        "registered-proof".into(),
        verify_registered(&registration, &c).unwrap(),
    );
    let partial = command(
        &inc,
        "partial",
        "0",
        links(),
        json!(["synthetic-account:PURCHASE_SUBMIT"]),
    );
    assert_eq!(b.submit(&partial, &c, None).unwrap()["status"], "COMMITTED");
    assert_eq!(b.recovery_counts(&c).unwrap()["quarantines"], 1);
    assert_eq!(
        b.allocation_snapshot(&c, "w:PURCHASE:TEST_CNY_FEN")
            .unwrap()["charged"],
        "8"
    );
    let full = command(&inc, "complete", "1", links_all(), json!([]));
    let saved = b.submit(&full, &c, None).unwrap();
    assert_eq!(saved["status"], "COMMITTED", "{saved}");
    assert_eq!(b.submit(&full, &c, None).unwrap(), saved);
    assert_eq!(b.recovery_counts(&c).unwrap()["actions"], 0);
    assert_eq!(b.recovery_counts(&c).unwrap()["quarantines"], 0);
    assert_eq!(
        b.allocation_snapshot(&c, "w:PURCHASE:TEST_CNY_FEN")
            .unwrap()["charged"],
        "8"
    );
    assert_eq!(
        b.submit(
            &command(&inc, "repeat-other-id", "2", links_all(), json!([])),
            &c,
            None
        )
        .unwrap()["status"],
        "COMMITTED"
    );
    assert_eq!(
        b.allocation_snapshot(&c, "w:PURCHASE:TEST_CNY_FEN")
            .unwrap()["charged"],
        "8"
    );
    println!(
        "RECOVERY_PROOF_TRACE {}",
        json!({"case":"partial-full-dedup","charged":"8","actions":0,"quarantines":0,"effect":"CONFIRMED_EFFECT","absent":"CONFIRMED_ABSENT","identityLinked":true,"identityReconstructed":false})
    );
}
#[test]
fn ordinary_source_witness_cannot_forge_a_recovery_proof() {
    let (_dir, mut b, _registration, inc) = setup();
    let mut c = actor(&b);
    c.source_observations.insert(
        "registered-proof".into(),
        json!({"verified":true,"allSendersExited":true}),
    );
    let r = b
        .submit(&command(&inc, "forged", "0", links(), json!([])), &c, None)
        .unwrap();
    assert_eq!(r["error"]["code"], "EVIDENCE_REQUIRED");
    assert_eq!(b.recovery_counts(&c).unwrap()["quarantines"], 1);
}
fn reversion(b: &Store, bytes: &[u8]) -> Vec<u8> {
    let v = parse_strict(bytes).unwrap();
    let mut versions = v["expectedVersions"].clone();
    versions["domain"]["revision"] = b.domain_snapshot(&context(b)).unwrap()["revision"].clone();
    wire(
        v["requestId"].as_str().unwrap(),
        v["payloadType"].as_str().unwrap(),
        v["payload"].clone(),
        versions,
    )
}
#[test]
fn recovery_import_is_atomic_on_reply_loss_and_cold_reopen() {
    let (dir, mut b, reg, inc) = setup();
    let mut c = actor(&b);
    c.recovery_proofs.insert(
        "registered-proof".into(),
        verify_registered(&reg, &c).unwrap(),
    );
    let command = command(&inc, "atomic", "0", links_all(), json!([]));
    assert!(b.submit(&command, &c, Some("before_commit")).is_err());
    assert_eq!(b.recovery_counts(&c).unwrap()["quarantines"], 1);
    assert_eq!(
        b.allocation_snapshot(&c, "w:PURCHASE:TEST_CNY_FEN")
            .unwrap()["charged"],
        "0"
    );
    assert!(b.submit(&command, &c, Some("after_commit")).is_err());
    let saved = b.submit(&command, &c, None).unwrap();
    assert_eq!(saved["status"], "COMMITTED");
    let old_proof = c.recovery_proofs["registered-proof"].clone();
    drop(b);
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    let mut c = actor(&b);
    assert_eq!(b.domain_snapshot(&c).unwrap()["mode"], "RECOVERY_ONLY");
    assert_eq!(b.submit(&command, &c, None).unwrap(), saved);
    c.recovery_proofs
        .insert("registered-proof".into(), old_proof);
    let old = reversion(
        &b,
        &self::command(&inc, "old-proof", "1", links_all(), json!([])),
    );
    assert_eq!(
        b.submit(&old, &c, None).unwrap()["error"]["code"],
        "EVIDENCE_REQUIRED"
    );
    c.recovery_proofs.insert(
        "registered-proof".into(),
        verify_registered(&reg, &c).unwrap(),
    );
    let fresh = reversion(
        &b,
        &self::command(&inc, "fresh-proof", "1", links_all(), json!([])),
    );
    assert_eq!(b.submit(&fresh, &c, None).unwrap()["status"], "COMMITTED");
    assert_eq!(
        b.allocation_snapshot(&c, "w:PURCHASE:TEST_CNY_FEN")
            .unwrap()["charged"],
        "8"
    );
    println!(
        "RECOVERY_PROOF_TRACE {}",
        json!({"case":"commit-loss-cold","beforeCommitCharged":"0","afterCommitCharged":"8","coldMode":"RECOVERY_ONLY","originalReplayed":true,"oldProofDenied":true})
    );
}
#[test]
fn incomplete_selection_and_wrong_link_roll_back_import_and_quarantine() {
    let (_dir, mut b, reg, inc) = setup();
    let mut c = actor(&b);
    c.recovery_proofs.insert(
        "registered-proof".into(),
        verify_registered(&reg, &c).unwrap(),
    );
    let r = b
        .submit(
            &command(&inc, "incomplete", "0", links(), json!([])),
            &c,
            None,
        )
        .unwrap();
    assert_eq!(r["error"]["code"], "INCOMPLETE_SOURCE_COVERAGE");
    assert_eq!(
        b.allocation_snapshot(&c, "w:PURCHASE:TEST_CNY_FEN")
            .unwrap()["charged"],
        "0"
    );
    let mut bad = links_all();
    bad[1]["identityDigest"] = typed_digest("ACTION_SPEC", &spec()).unwrap();
    assert_eq!(
        b.submit(&command(&inc, "bad-link", "0", bad, json!([])), &c, None)
            .unwrap()["error"]["code"],
        "PROOF_IDENTITY_MISMATCH"
    );
    assert_eq!(b.recovery_counts(&c).unwrap()["quarantines"], 1);
    assert_eq!(
        b.allocation_snapshot(&c, "w:PURCHASE:TEST_CNY_FEN")
            .unwrap()["charged"],
        "0"
    );
}
#[test]
fn pinned_manifest_receipt_and_full_source_coverage_reject_mutations() {
    let (_dir, b, reg, _inc) = setup();
    let c = actor(&b);
    let original = std::fs::read(&reg.manifest_path).unwrap();
    let m = parse_strict(&original).unwrap();
    let mut checked = 0;
    for kind in [
        "foreign-domain",
        "missing-identity",
        "bad-parameters",
        "duplicate-identity",
        "unknown-field",
    ] {
        let mut bad = m.clone();
        match kind {
            "foreign-domain" => bad["authorityDomain"] = json!("other"),
            "missing-identity" => bad["entries"] = json!([]),
            "bad-parameters" => {
                bad["entries"][0]["actionSpec"]["parameters"]["totalMinor"] = json!("9")
            }
            "duplicate-identity" => bad["entries"][1] = bad["entries"][0].clone(),
            _ => bad["unexpected"] = json!(true),
        }
        std::fs::write(&reg.manifest_path, canonical(&bad).unwrap()).unwrap();
        let mut altered = reg.clone();
        altered.manifest_sha256 = hash_file(std::path::Path::new(&reg.manifest_path));
        assert!(verify_registered(&altered, &c).is_err(), "{kind}");
        checked += 1;
    }
    std::fs::write(&reg.manifest_path, &original).unwrap();
    let mut bad = reg.clone();
    bad.manifest_sha256 = "0".repeat(64);
    assert!(verify_registered(&bad, &c).is_err());
    checked += 1;
    let exit = &reg.exit_receipts[0];
    let bytes = std::fs::read(&exit.path).unwrap();
    let mut bad = parse_strict(&bytes).unwrap();
    bad["waitCompleted"] = json!(false);
    std::fs::write(&exit.path, canonical(&bad).unwrap()).unwrap();
    let mut altered = reg.clone();
    altered.exit_receipts[0].sha256 = hash_file(std::path::Path::new(&exit.path));
    assert!(verify_registered(&altered, &c).is_err());
    checked += 1;
    std::fs::write(&exit.path, bytes).unwrap();
    let sql = rusqlite::Connection::open(&reg.source_database).unwrap();
    sql.execute("UPDATE gate SET closed=0 WHERE id=1", [])
        .unwrap();
    assert!(verify_registered(&reg, &c).is_err());
    checked += 1;
    sql.execute("UPDATE gate SET closed=1,fence=1 WHERE id=1", [])
        .unwrap();
    assert!(verify_registered(&reg, &c).is_err());
    checked += 1;
    sql.execute("UPDATE gate SET fence=2 WHERE id=1", [])
        .unwrap();
    drop(sql);
    let mut source = support::process_source::IndependentSource::start(std::path::Path::new(
        &reg.source_database,
    ));
    let mut p = spec()["parameters"].clone();
    p["requisitionId"] = json!("unknown-request");
    let _ = source.call(json!({"op":"create","parameters":p,"sourceFence":"1","manual":true}));
    drop(source);
    assert!(verify_registered(&reg, &c).is_err());
    checked += 1;
    println!(
        "RECOVERY_PROOF_TRACE {}",
        json!({"case":"proof-mutations","denials":checked,"scopeStillClosed":true})
    );
}
#[test]
fn live_sender_cannot_reuse_a_previous_instance_exit_receipt() {
    let (dir, b, reg, _) = setup();
    let c = actor(&b);
    let mut live = support::process_egress::IndependentD::fresh(&dir.path().join("live-d.db"));
    let id = live.identity();
    let mut m = parse_strict(&std::fs::read(&reg.manifest_path).unwrap()).unwrap();
    m["senders"][0]["pid"] = id["pid"].clone();
    m["senders"][0]["instanceNonce"] = id["instanceNonce"].clone();
    std::fs::write(&reg.manifest_path, canonical(&m).unwrap()).unwrap();
    let mut changed = reg.clone();
    changed.manifest_sha256 = hash_file(std::path::Path::new(&reg.manifest_path));
    assert!(live.is_alive());
    assert!(verify_registered(&changed, &c).is_err());
    println!(
        "RECOVERY_PROOF_TRACE {}",
        json!({"case":"live-sender","priorExitRejected":true})
    );
}
#[test]
fn host_requires_private_registration_and_current_prover_permission() {
    let (dir, mut b, reg, inc) = setup();
    let cfg = dir.path().join("host.json");
    let credential = |token: &str, prove: bool| json!({"token_hash":hash_bytes(token.as_bytes()),"principal":"owner","logical_client":"host-recovery","audience":"agentos-local-host/1","not_after":"2026-10-30T00:00:00.000Z","permissions":if prove{json!(["incident.reconcile","incident.prove"])}else{json!(["incident.reconcile"])},"methods":["submit"],"witnesses":["source"]});
    std::fs::write(&cfg,canonical(&json!({"tenant":"t","domain":"d","credentials":[credential("prover",true),credential("plain",false)],"recovery_sources":{"registered-proof":reg}})).unwrap()).unwrap();
    let plain = json!({"token":"plain","method":"submit","args":{"command":parse_strict(&command(&inc,"host-fake","0",links_all(),json!([]))).unwrap()},"witnesses":{"source":{"registered-proof":{"verified":true}}}});
    let denied = host::handle_at(&mut b, &cfg, &plain, "2026-10-29T00:00:00.000Z".into()).unwrap();
    assert_eq!(denied["error"]["code"], "EVIDENCE_REQUIRED");
    let request = json!({"token":"prover","method":"submit","args":{"command":parse_strict(&command(&inc,"host-real","0",links_all(),json!([]))).unwrap()}});
    let result =
        host::handle_at(&mut b, &cfg, &request, "2026-10-29T00:00:00.000Z".into()).unwrap();
    assert_eq!(result["status"], "COMMITTED", "{result}");
    assert_eq!(
        b.allocation_snapshot(&actor(&b), "w:PURCHASE:TEST_CNY_FEN")
            .unwrap()["charged"],
        "8"
    );
    println!(
        "RECOVERY_PROOF_TRACE {}",
        json!({"case":"host-boundary","plainDenied":true,"registeredProverCommitted":true,"charged":"8"})
    );
}
#[test]
fn recovered_claim_blocks_a_replacement_action_in_a_new_work() {
    let (_dir, mut b, reg, inc) = setup();
    let mut c = actor(&b);
    c.recovery_proofs.insert(
        "registered-proof".into(),
        verify_registered(&reg, &c).unwrap(),
    );
    assert_eq!(
        b.submit(
            &command(&inc, "full", "0", links_all(), json!([])),
            &c,
            None
        )
        .unwrap()["status"],
        "COMMITTED"
    );
    let mut gv = versions();
    gv["resourceScope"] = json!({"ref":r("scope"),"revision":"1"});
    let g = wire(
        "g2",
        "GrantRootResources",
        json!({"grantId":"g2","resourceScopeRef":r("scope"),"beneficiaryRef":r("owner"),"resources":[{"dimension":"PURCHASE","unit":"TEST_CNY_FEN","amount":"50"}],"purpose":"test-work","approvalRef":r("approval"),"expiresAt":"2026-10-30T00:00:00.000Z"}),
        gv,
    );
    assert_eq!(
        b.submit(&g, &with_approval(context(&b), &g, "approvalRef"), None)
            .unwrap()["status"],
        "COMMITTED"
    );
    let mut co = contract("50");
    co["resourceLimits"] = json!([{"dimension":"PURCHASE","unit":"TEST_CNY_FEN","amount":"50"}]);
    co["toolScope"] =
        json!({"allowedRefs":[r("synthetic.purchase.submit.1")],"purposes":["test-work"]});
    co["dataScope"] = json!({"allowedRefs":[r("synthetic-account")],"purposes":["test-work"]});
    assert_eq!(
        b.submit(
            &wire(
                "w2",
                "AcceptWork",
                json!({"workId":"w2","contract":co,"rootAllocationRefs":[r("g2")],"inputRefs":[]}),
                versions()
            ),
            &context(&b),
            None
        )
        .unwrap()["status"],
        "COMMITTED"
    );
    c.permissions.extend(
        [
            "plan.edit",
            "run.bind",
            "environment.confirm",
            "run.activate",
            "action.propose",
        ]
        .map(str::to_owned),
    );
    let mut v = versions();
    v["work"] = json!({"ref":r("w2"),"revision":"0"});
    v["contract"] = json!({"ref":r("contract:w2:0"),"revision":"0"});
    v["plan"] = json!({"ref":r("plan:w2"),"revision":"0"});
    assert_eq!(b.submit(&wire("plan2","AcceptPlanPatch",json!({"workRef":r("w2"),"basePlanRevision":"0","steps":[{"stepId":"step","operationContractRef":r("synthetic.purchase.submit.1"),"purpose":"test-work"}],"dependencies":[],"basisRefs":[]}),v.clone()),&c,None).unwrap()["status"],"COMMITTED");
    v["work"]["revision"] = json!("1");
    v.as_object_mut().unwrap().remove("plan");
    assert_eq!(b.submit(&wire("bind2","BindRun",json!({"workRef":r("w2"),"runId":"replacement-run","deploymentRef":r("synthetic-deployment"),"scope":{"allowedRefs":[],"purposes":[]},"capabilityRequirements":[],"executionIntent":{"kind":"START"}}),v.clone()),&c,None).unwrap()["status"],"COMMITTED");
    c.environment_receipts.insert(
        "receipt".into(),
        EnvironmentReceipt {
            binding_id: "replacement-run:0".into(),
            prepare_dispatch: "prepare:replacement-run:0".into(),
            environment_id: "synthetic-env".into(),
            profile: "DEV_SYNTHETIC".into(),
            not_after: "2026-10-30T00:00:00.000Z".into(),
        },
    );
    let mut bv = versions();
    bv["binding"] = json!({"ref":r("replacement-run:0"),"revision":"0"});
    let confirmed = b
        .submit(
            &wire(
                "confirm2",
                "ConfirmEnvironment",
                json!({"bindingRef":r("replacement-run:0"),"appliedReceiptRef":r("receipt")}),
                bv.clone(),
            ),
            &c,
            None,
        )
        .unwrap();
    assert_eq!(confirmed["status"], "COMMITTED");
    bv["binding"]["revision"] = json!("1");
    assert_eq!(b.submit(&wire("activate2","ActivateBinding",json!({"bindingRef":r("replacement-run:0"),"confirmationRef":confirmed["result"]["confirmationRef"]}),bv),&c,None).unwrap()["status"],"COMMITTED");
    v["binding"] = json!({"ref":r("replacement-run:0"),"revision":"2"});
    v["plan"] = json!({"ref":r("plan:w2"),"revision":"1"});
    for (i, mut s) in [spec(), absent_spec()].into_iter().enumerate() {
        s["originWorkRef"] = r("w2");
        let mut approved = s.clone();
        approved.as_object_mut().unwrap().remove("approvalRefs");
        c.approved_payloads.insert(
            "approval".into(),
            hash_bytes(&canonical(&approved).unwrap()),
        );
        let result=b.submit(&wire(&format!("replacement-{i}"),"ReserveAction",json!({"actionId":format!("replacement-{i}"),"bindingRef":r("replacement-run:0"),"spec":s}),v.clone()),&c,None).unwrap();
        assert_eq!(result["error"]["code"], "CONFLICT_HELD", "{result}");
    }
    assert_eq!(b.recovery_counts(&c).unwrap()["actions"], 0);
    println!(
        "RECOVERY_PROOF_TRACE {}",
        json!({"case":"replacement-work","confirmedReplacementDenied":true,"absentReplacementDenied":true,"actions":0})
    );
}
