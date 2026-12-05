mod support;
use agentos_kernel::*;
use serde_json::{Value, json};
use support::*;

#[cfg(test)]
mod psp_work_cas {
    use super::*;
    fn setup() -> (tempfile::TempDir, Store, VerifiedContext) {
        let (directory,mut b)=fresh();bind(&mut b);confirm(&mut b);activate(&mut b);
        let s=spec();assert_eq!(reserve(&mut b,"cas-reserve","a","1","2",s.clone())["status"],"COMMITTED");
        let p=&s["parameters"];
        let mut c=ctx(&b);
        c.mapped_requests.insert("mapping".into(),json!({"parameters":p,"businessKey":source::business_key(p).unwrap(),"providerIdempotencyKey":source::idempotency_key(p).unwrap(),"sourceFence":"1"}));
        (directory,b,c)
    }
    fn command(request:&str,work:&str,revision:&str) -> Vec<u8> {
        let mut versions=versions();
        versions["action"]=json!({"ref":r("a"),"revision":"0"});
        versions["binding"]=json!({"ref":r("run:0"),"revision":"2"});
        versions["work"]=json!({"ref":r(work),"revision":revision});
        wire(request,"AdmitAttempt",json!({"actionRef":r("a"),"attemptId":"cas-attempt","purpose":"EXECUTE","mappedRequestRef":r("mapping"),"bindingRef":r("run:0"),"previousAttemptRefs":[],"retryProofRefs":[]}),versions)
    }
    fn state(directory:&tempfile::TempDir) -> (i64,i64,i64) {
        let db=rusqlite::Connection::open_with_flags(directory.path().join("b.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        (db.query_row("SELECT revision FROM work_items WHERE work_id='w'",[],|r|r.get(0)).unwrap(),
         db.query_row("SELECT count(*) FROM attempts",[],|r|r.get(0)).unwrap(),
         db.query_row("SELECT count(*) FROM outbox WHERE destination='EGRESS' AND json_extract(CAST(body AS TEXT),'$.attempt_id')='cas-attempt'",[],|r|r.get(0)).unwrap())
    }
    #[test]
    fn commit_and_original_replay_advance_work_once() {
        let (directory,mut b,mut c)=setup();assert_eq!(state(&directory),(2,0,0));
        let command=command("cas-admit","w","2");let first=b.submit(&command,&c,None).unwrap();
        assert_eq!(first["status"],"COMMITTED","{first}");assert_eq!(state(&directory),(3,1,1));
        assert_eq!(first["resultingVersions"]["version.work:w"]["revision"],"3");
        c.now="2026-11-28T00:00:00.000Z".into();
        assert_eq!(b.submit(&command,&c,None).unwrap(),first);assert_eq!(state(&directory),(3,1,1));
    }
    #[test]
    fn stale_work_or_other_work_never_creates_attempt_or_send() {
        for (work,revision) in [("w","1"),("other-work","2")] {
            let (directory,mut b,c)=setup();let before=state(&directory);
            let result=b.submit(&command("cas-stale",work,revision),&c,None).unwrap();
            assert_eq!(result["error"]["code"],"VERSION_CONFLICT","{result}");assert_eq!(state(&directory),before);
        }
    }
    #[test]
    fn before_commit_rolls_back_work_attempt_and_outbox() {
        let (directory,mut b,c)=setup();let before=state(&directory);let command=command("cas-before","w","2");
        assert_eq!(b.submit(&command,&c,Some("before_commit")).unwrap_err(),"INJECTED_BEFORE_COMMIT");
        assert_eq!(state(&directory),before);
        assert_eq!(b.submit(&command,&c,None).unwrap()["status"],"COMMITTED");assert_eq!(state(&directory),(3,1,1));
    }
    #[test]
    fn after_commit_lost_reply_replays_one_original_work_change() {
        let (directory,mut b,c)=setup();let command=command("cas-after","w","2");
        assert_eq!(b.submit(&command,&c,Some("after_commit")).unwrap_err(),"INJECTED_AFTER_COMMIT");
        assert_eq!(state(&directory),(3,1,1));
        assert_eq!(b.submit(&command,&c,None).unwrap()["status"],"COMMITTED");assert_eq!(state(&directory),(3,1,1));
    }
    #[test]
    fn old_native_caller_without_work_version_keeps_its_original_semantics() {
        let (directory,mut b,c)=setup();
        let parsed:Value=serde_json::from_slice(&command("cas-legacy","w","2")).unwrap();
        let mut versions=parsed["expectedVersions"].clone();versions.as_object_mut().unwrap().remove("work");
        let bytes=wire("cas-legacy","AdmitAttempt",parsed["payload"].clone(),versions);
        assert_eq!(b.submit(&bytes,&c,None).unwrap()["status"],"COMMITTED");assert_eq!(state(&directory),(2,1,1));
    }
    #[test]
    fn invalid_mapping_never_advances_work_or_enqueues_a_send() {
        let (directory,mut b,mut c)=setup();let before=state(&directory);
        c.mapped_requests.insert("mapping".into(),json!({"businessKey":"DIFFERENT"}));
        let result=b.submit(&command("cas-bad-map","w","2"),&c,None).unwrap();
        assert_eq!(result["error"]["code"],"INVALID_CONTRACT");assert_eq!(state(&directory),before);
    }
    fn marked_setup() -> (tempfile::TempDir,Store,VerifiedContext,Vec<u8>) {
        mode_setup(true)
    }
    fn mode_setup(mode:bool) -> (tempfile::TempDir,Store,VerifiedContext,Vec<u8>) {
        let (directory,mut b)=fresh();bind(&mut b);confirm(&mut b);activate(&mut b);
        let s=spec();let mut versions=work_versions("1");
        versions["binding"]=json!({"ref":r("run:0"),"revision":"2"});
        versions["plan"]=json!({"ref":r("plan:w"),"revision":"1"});
        let mut payload=json!({"actionId":"a","bindingRef":r("run:0"),"spec":s});
        if mode {payload["admissionMode"]="WORK_CAS".into();}
        let raw=wire("mode-reserve","ReserveAction",payload,versions);
        let mut parsed:Value=serde_json::from_slice(&raw).unwrap();
        if !mode {parsed["correlationRef"]=r("psp-work-cas.1");}
        let marked=canonical(&parsed).unwrap();
        let mut c=ctx(&b);let mut approved=s.clone();approved.as_object_mut().unwrap().remove("approvalRefs");
        c.approved_payloads.insert("action-approval".into(),protocol::hash_bytes(&canonical(&approved).unwrap()));
        let result=b.submit(&marked,&c,None).unwrap();assert_eq!(result["status"],"COMMITTED","{result}");
        let p=&s["parameters"];
        c.mapped_requests.insert("mapping".into(),json!({"parameters":p,"businessKey":source::business_key(p).unwrap(),"providerIdempotencyKey":source::idempotency_key(p).unwrap(),"sourceFence":"1"}));
        (directory,b,c,marked)
    }
    fn without_work(raw:&[u8]) -> Vec<u8> {
        let parsed:Value=serde_json::from_slice(raw).unwrap();let mut versions=parsed["expectedVersions"].clone();
        versions.as_object_mut().unwrap().remove("work");
        wire(parsed["requestId"].as_str().unwrap(),"AdmitAttempt",parsed["payload"].clone(),versions)
    }
    #[test]
    fn original_mode_cannot_be_bypassed_by_omitting_work_version() {
        let (directory,mut b,c,_)=marked_setup();let before=state(&directory);
        let result=b.submit(&without_work(&command("mode-missing","w","2")),&c,None).unwrap();
        assert_eq!(result["error"]["code"],"WORK_VERSION_REQUIRED","{result}");assert_eq!(state(&directory),before);
    }
    #[test]
    fn original_mode_commits_and_replays_one_work_change() {
        let (directory,mut b,c,_)=marked_setup();let raw=command("mode-cas","w","2");
        let first=b.submit(&raw,&c,None).unwrap();assert_eq!(first["status"],"COMMITTED","{first}");
        assert_eq!(state(&directory),(3,1,1));assert_eq!(b.submit(&raw,&c,None).unwrap(),first);assert_eq!(state(&directory),(3,1,1));
    }
    #[test]
    fn later_command_marker_does_not_change_original_legacy_mode() {
        let (directory,mut b,c)=setup();let raw=without_work(&command("mode-later","w","2"));
        let mut parsed:Value=serde_json::from_slice(&raw).unwrap();parsed["correlationRef"]=r("psp-work-cas.1");
        assert_eq!(b.submit(&canonical(&parsed).unwrap(),&c,None).unwrap()["status"],"COMMITTED");assert_eq!(state(&directory),(2,1,1));
    }
    #[test]
    fn original_reserve_replay_cannot_remove_admission_mode() {
        let (directory,mut b,c,marked)=marked_setup();let before=state(&directory);
        let parsed:Value=serde_json::from_slice(&marked).unwrap();let mut payload=parsed["payload"].clone();
        payload.as_object_mut().unwrap().remove("admissionMode");
        let changed=wire("mode-reserve","ReserveAction",payload,parsed["expectedVersions"].clone());
        let result=b.submit(&changed,&c,None).unwrap();
        assert_eq!(result["error"]["code"],"IDEMPOTENCY_CONFLICT","{result}");assert_eq!(state(&directory),before);
    }
    #[test]
    fn rejected_mode_request_cannot_change_existing_legacy_action_mode() {
        let (directory,mut b,c)=setup();let before=state(&directory);
        let mut versions=work_versions("2");versions["binding"]=json!({"ref":r("run:0"),"revision":"2"});
        versions["plan"]=json!({"ref":r("plan:w"),"revision":"1"});
        let raw=wire("mode-rejected","ReserveAction",json!({"actionId":"a","bindingRef":r("run:0"),"spec":spec(),"admissionMode":"WORK_CAS"}),versions);
        let denied=b.submit(&raw,&c,None).unwrap();
        assert_eq!(denied["error"]["code"],"EVIDENCE_REQUIRED","{denied}");assert_eq!(state(&directory),before);
        assert_eq!(b.submit(&without_work(&command("mode-still-legacy","w","2")),&c,None).unwrap()["status"],"COMMITTED");
        assert_eq!(state(&directory),(2,1,1));
    }
    #[test]
    fn retained_delivery_hint_cannot_be_deleted_or_repointed() {
        for lost in [true,false] {
            let (directory,mut b,c,_)=marked_setup();
            let db=rusqlite::Connection::open(directory.path().join("b.db")).unwrap();
            let changed=if lost {db.execute("DELETE FROM outbox WHERE destination='EGRESS'",[])}
            else {db.execute("UPDATE outbox SET causal_seq=1 WHERE destination='EGRESS'",[])};
            assert!(changed.is_err(),"original delivery message must remain immutable");
            let before=state(&directory);drop(db);
            let denied=b.submit(&without_work(&command("mode-lost-hint","w","2")),&c,None).unwrap();
            assert_eq!(denied["error"]["code"],"WORK_VERSION_REQUIRED","{denied}");assert_eq!(state(&directory),before);
        }
    }
    #[test]
    fn marked_action_does_not_expose_mode_or_work_version_to_foreign_writer() {
        for include_work in [true,false] {
            let (directory,mut b,mut c,_)=marked_setup();let before=state(&directory);c.principal="other".into();
            let raw=command("mode-foreign","w","1");let raw=if include_work {raw}else{without_work(&raw)};
            let denied=b.submit(&raw,&c,None).unwrap();
            assert_eq!(denied["error"]["code"],"DENIED","{denied}");assert_eq!(state(&directory),before);
        }
    }
    #[test]
    fn original_opaque_correlation_remains_legacy_without_explicit_mode() {
        let (directory,mut b,c,_)=mode_setup(false);
        assert_eq!(b.submit(&without_work(&command("mode-trace-only","w","2")),&c,None).unwrap()["status"],"COMMITTED");
        assert_eq!(state(&directory),(2,1,1));
    }
}

#[test]
fn cold_recovery_only_admits_original_query_but_never_execute() {
    let (directory, mut b) = fresh();
    bind(&mut b);
    confirm(&mut b);
    activate(&mut b);
    let spec = spec();
    let parameters = &spec["parameters"];
    reserve(&mut b, "cold-reserve", "a", "1", "2", spec.clone());
    let mapping = json!({"parameters":parameters,"businessKey":source::business_key(parameters).unwrap(),"providerIdempotencyKey":source::idempotency_key(parameters).unwrap(),"sourceFence":"1"});
    assert_eq!(
        admit(
            &mut b,
            "cold-admit",
            "cold-execute",
            "EXECUTE",
            "run:0",
            ("2", "0"),
            mapping.clone()
        )["status"],
        "COMMITTED"
    );
    let grant = b.send_grant(&ctx(&b), "cold-execute").unwrap();
    let mut source = source::SyntheticSource::open(&directory.path().join("source.db")).unwrap();
    source.register_approved_fixture(parameters).unwrap();
    source.inject_drop_next_reply();
    let mut d = egress::Egress::open(&directory.path().join("d.db"), 1, true).unwrap();
    let lost = d
        .dispatch(
            &grant,
            &mapping,
            &BAuthority {
                store: &b,
                context: ctx(&b),
            },
            &mut ActualSource(&mut source),
            None,
        )
        .unwrap();
    observe(&mut b, "cold-lost", "cold-execute", lost);
    drop(b);
    let mut b = Store::open(&directory.path().join("b.db")).unwrap();
    let mut owner = ctx(&b);
    owner.principal = "owner".into();
    assert_eq!(b.domain_snapshot(&owner).unwrap()["mode"], "RECOVERY_ONLY");
    let mut v = versions();
    v["domain"]["revision"] = b.domain_snapshot(&owner).unwrap()["revision"].clone();
    v["action"] = json!({"ref":r("a"),"revision":"2"});
    v["obligation"] = json!({"ref":r("owner:w"),"revision":"0"});
    v["allocation"] = json!({"ref":r("w:QUERY:TEST_QUERY_UNITS"),"revision":"0"});
    let recovery=b.submit(&wire("cold-recovery","BindRecovery",json!({"actionRef":r("a"),"obligationRef":r("owner:w"),"queryContractRef":r("synthetic.purchase.query.1"),"queryParameters":{"sourceAccountRef":spec["sourceAccountRef"],"businessConflictRef":spec["businessConflictRef"]},"resourceAllocationRef":r("w:QUERY:TEST_QUERY_UNITS"),"environmentQualificationRef":r("receipt")}),v),&owner,None).unwrap();
    assert_eq!(recovery["status"], "COMMITTED", "{recovery}");
    let binding = recovery["result"]["recoveryBindingRef"]["objectId"]
        .as_str()
        .unwrap();
    let cold_admit = |b: &mut Store,
                      request: &str,
                      attempt: &str,
                      purpose: &str,
                      binding: &str,
                      version: &str,
                      mapping: Value| {
        let mut c = ctx(b);
        c.mapped_requests.insert("cold-map".into(), mapping);
        let mut v = versions();
        v["domain"]["revision"] = b.domain_snapshot(&c).unwrap()["revision"].clone();
        v["action"] =
            json!({"ref":r("a"),"revision":b.action_snapshot(&c,"a").unwrap()["revision"]});
        v["binding"] = json!({"ref":r(binding),"revision":version});
        b.submit(&wire(request,"AdmitAttempt",json!({"actionRef":r("a"),"attemptId":attempt,"purpose":purpose,"mappedRequestRef":r("cold-map"),"bindingRef":r(binding),"previousAttemptRefs":[],"retryProofRefs":[]}),v),&c,None).unwrap()
    };
    let query = cold_admit(
        &mut b,
        "cold-query-admit",
        "cold-query",
        "QUERY",
        binding,
        "0",
        json!({"businessKey":source::business_key(parameters).unwrap()}),
    );
    assert_eq!(query["status"], "COMMITTED", "{query}");
    let version = b.runtime_binding_snapshot(&ctx(&b), "run:0").unwrap()["revision"]
        .as_str()
        .unwrap()
        .to_owned();
    let denied = cold_admit(
        &mut b,
        "cold-denied-execute",
        "never-execute",
        "EXECUTE",
        "run:0",
        &version,
        mapping,
    );
    assert_eq!(denied["error"]["code"], "DOMAIN_NOT_SERVING");
    assert_eq!(source.oracle().unwrap()["receivedRequests"], 1);
    assert_eq!(source.oracle().unwrap()["uniqueBusinessEffects"], 1);
    assert_eq!(source.oracle().unwrap()["queryCalls"], 0);
    assert_eq!(
        b.allocation_snapshot(&ctx(&b), "w:PURCHASE:TEST_CNY_FEN")
            .unwrap()["outstanding"],
        "8"
    );
    assert_eq!(
        b.allocation_snapshot(&ctx(&b), "w:QUERY:TEST_QUERY_UNITS")
            .unwrap()["outstanding"],
        "1"
    );
}

fn ctx(b: &Store) -> VerifiedContext {
    let mut c = context(b);
    c.permissions.extend(
        [
            "plan.edit",
            "run.bind",
            "environment.confirm",
            "run.activate",
            "run.control",
            "action.propose",
            "attempt.admit",
            "effect.observe",
            "recovery.query",
            "usage.observe",
        ]
        .map(str::to_owned),
    );
    c.environment_receipts.insert(
        "receipt".into(),
        EnvironmentReceipt {
            binding_id: "run:0".into(),
            prepare_dispatch: "prepare:run:0".into(),
            environment_id: "synthetic-env".into(),
            profile: "DEV_SYNTHETIC".into(),
            not_after: "2026-10-30T00:00:00.000Z".into(),
        },
    );
    c
}
fn call(b: &mut Store, req: &str, kind: &str, p: Value, v: Value) -> Value {
    b.submit(&wire(req, kind, p, v), &ctx(b), None).unwrap()
}
fn work_versions(work_revision: &str) -> Value {
    let mut v = versions();
    v["work"] = json!({"ref":r("w"),"revision":work_revision});
    v["contract"] = json!({"ref":r("contract:w:0"),"revision":"0"});
    v
}
fn binding_versions(revision: &str) -> Value {
    let mut v = versions();
    v["binding"] = json!({"ref":r("run:0"),"revision":revision});
    v
}
fn plan(b: &mut Store) -> Value {
    let mut v = work_versions("0");
    v["plan"] = json!({"ref":r("plan:w"),"revision":"0"});
    call(
        b,
        "plan",
        "AcceptPlanPatch",
        json!({"workRef":r("w"),"basePlanRevision":"0","steps":[{"stepId":"purchase-step","operationContractRef":r("synthetic.purchase.submit.1"),"purpose":"purchase"}],"dependencies":[],"basisRefs":[]}),
        v,
    )
}
fn bind(b: &mut Store) -> Value {
    call(
        b,
        "bind",
        "BindRun",
        json!({"workRef":r("w"),"runId":"run","deploymentRef":r("synthetic-deployment"),"scope":{"allowedRefs":[],"purposes":[]},"capabilityRequirements":[],"executionIntent":{"kind":"START"}}),
        work_versions("1"),
    )
}
fn confirm(b: &mut Store) -> Value {
    call(
        b,
        "confirm",
        "ConfirmEnvironment",
        json!({"bindingRef":r("run:0"),"appliedReceiptRef":r("receipt")}),
        binding_versions("0"),
    )
}
fn activate(b: &mut Store) -> Value {
    call(
        b,
        "activate",
        "ActivateBinding",
        json!({"bindingRef":r("run:0"),"confirmationRef":r("confirmation:run:0")}),
        binding_versions("1"),
    )
}
fn spec() -> Value {
    let parameters = json!({"organizationId":"org","requisitionId":"req","approvedBatchId":"batch","supplierId":"supplier",
        "lineItems":[{"itemId":"item","quantity":"1","unitPriceMinor":"8"}],"totalMinor":"8","currency":"TEST_CNY_FEN","expectedRequisitionRevision":"1"});
    json!({"originWorkRef":r("w"),"planStepRef":r("purchase-step"),"occurrenceRef":r("occurrence-1"),"operationContractRef":r("synthetic.purchase.submit.1"),
        "parameters":parameters,"parametersDigest":protocol::typed_digest("ACTION_PARAMETERS",&parameters).unwrap(),"effectDomain":"synthetic-purchase",
        "sourceAccountRef":r("synthetic-account"),"businessConflictRef":{"effectScope":"synthetic-account:PURCHASE_SUBMIT","organizationId":"org","requisitionId":"req","approvedBatchId":"batch","obligationType":"PURCHASE_SUBMIT"},
        "approvalRefs":[r("action-approval")],"maxExposure":[{"dimension":"PURCHASE","unit":"TEST_CNY_FEN","amount":"8"}],"contextManifestRef":r("context")})
}
fn reserve(
    b: &mut Store,
    req: &str,
    action: &str,
    work_revision: &str,
    binding_revision: &str,
    spec: Value,
) -> Value {
    let mut v = work_versions(work_revision);
    v["binding"] = json!({"ref":r("run:0"),"revision":binding_revision});
    v["plan"] = json!({"ref":r("plan:w"),"revision":"1"});
    let mut context = ctx(b);
    let mut approved = spec.clone();
    approved.as_object_mut().unwrap().remove("approvalRefs");
    context.approved_payloads.insert(
        "action-approval".into(),
        protocol::hash_bytes(&canonical(&approved).unwrap()),
    );
    let c = wire(
        req,
        "ReserveAction",
        json!({"actionId":action,"bindingRef":r("run:0"),"spec":spec}),
        v,
    );
    b.submit(&c, &context, None).unwrap()
}
fn fresh() -> (tempfile::TempDir, Store) {
    fresh_with_tools(true)
}
fn fresh_with_tools(allow: bool) -> (tempfile::TempDir, Store) {
    fresh_with_query_limit(allow, "8")
}
fn fresh_with_query_limit(allow: bool, limit: &str) -> (tempfile::TempDir, Store) {
    fresh_with_budget(allow, limit, "50", 100)
}
fn fresh_with_budget(
    allow: bool,
    limit: &str,
    amount: &str,
    approved: i64,
) -> (tempfile::TempDir, Store) {
    fresh_with_issuer(allow, limit, amount, approved, false)
}
fn fresh_with_issuer(
    allow: bool,
    limit: &str,
    amount: &str,
    approved: i64,
    enroll: bool,
) -> (tempfile::TempDir, Store) {
    fresh_with_shared(allow, limit, amount, approved, enroll, false)
}
fn fresh_with_shared(
    allow: bool,
    limit: &str,
    amount: &str,
    approved: i64,
    enroll: bool,
    shared: bool,
) -> (tempfile::TempDir, Store) {
    fresh_with_deadline(
        allow,
        limit,
        amount,
        approved,
        enroll,
        shared,
        "2026-10-30T00:00:00.000Z",
    )
}
fn fresh_with_deadline(
    allow: bool,
    limit: &str,
    amount: &str,
    approved: i64,
    enroll: bool,
    shared: bool,
    deadline: &str,
) -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap_development("t", "d", "scope", "PURCHASE", "TEST_CNY_FEN", approved)
        .unwrap();
    if shared {
        let mut c = ctx(&b);
        c.permissions.insert("shared.migrate".into());
        b.enable_shared_authority(&c, &dir.path().join("pre-shared.db"))
            .unwrap();
    }
    b.install_development_scope("t", "d", "query-scope", "QUERY", "TEST_QUERY_UNITS", 10)
        .unwrap();
    if enroll {
        b.install_development_authority_source("t", "d", "dev-c")
            .unwrap();
    }
    let mut qv = versions();
    qv["resourceScope"] = json!({"ref":r("query-scope"),"revision":"0"});
    let qc = wire(
        "query-grant",
        "GrantRootResources",
        json!({"grantId":"query-grant","resourceScopeRef":r("query-scope"),"beneficiaryRef":r("owner"),
        "resources":[{"dimension":"QUERY","unit":"TEST_QUERY_UNITS","amount":"10"}],"purpose":"synthetic-purchase-analysis","approvalRef":r("approval"),"expiresAt":"2026-10-30T00:00:00.000Z"}),
        qv,
    );
    assert_eq!(
        b.submit(&qc, &with_approval(context(&b), &qc, "approvalRef"), None)
            .unwrap()["status"],
        "COMMITTED"
    );
    let mut v = versions();
    v["resourceScope"] = json!({"ref":r("scope"),"revision":"0"});
    let c = wire(
        "grant",
        "GrantRootResources",
        json!({"grantId":"g","resourceScopeRef":r("scope"),"beneficiaryRef":r("owner"),
        "resources":[{"dimension":"PURCHASE","unit":"TEST_CNY_FEN","amount":amount}],"purpose":"synthetic-purchase-analysis","approvalRef":r("approval"),"expiresAt":"2026-10-30T00:00:00.000Z"}),
        v,
    );
    assert_eq!(
        b.submit(&c, &with_approval(context(&b), &c, "approvalRef"), None)
            .unwrap()["status"],
        "COMMITTED"
    );
    let mut co = contract(amount);
    co["purpose"] = "synthetic-purchase-analysis".into();
    co["deadline"] = deadline.into();
    if allow {
        co["toolScope"] = json!({"allowedRefs":[r("synthetic.purchase.submit.1")],"purposes":["synthetic-purchase-analysis"]});
        co["dataScope"] = json!({"allowedRefs":[r("synthetic-account")],"purposes":["synthetic-purchase-analysis"]});
    }
    co["recoveryPolicy"]["queryContractRef"] = r("synthetic.purchase.query.1");
    co["recoveryPolicy"]["maxAutomaticQueries"] = limit.into();
    co["resourceLimits"] = json!([{"dimension":"PURCHASE","unit":"TEST_CNY_FEN","amount":amount},{"dimension":"QUERY","unit":"TEST_QUERY_UNITS","amount":"10"}]);
    assert_eq!(
        call(
            &mut b,
            "accept",
            "AcceptWork",
            json!({"workId":"w","contract":co,"rootAllocationRefs":[r("g"),r("query-grant")],"inputRefs":[]}),
            versions()
        )["status"],
        "COMMITTED"
    );
    assert_eq!(plan(&mut b)["status"], "COMMITTED");
    (dir, b)
}

#[test]
fn adopted_revocation_dominates_stale_context_and_old_allow_without_erasing_exposure() {
    let (_dir, mut b) = fresh_with_issuer(true, "8", "50", 100, true);
    let denied = call(
        &mut b,
        "bind-before-authority",
        "BindRun",
        json!({"workRef":r("w"),"runId":"run","deploymentRef":r("synthetic-deployment"),"scope":{"allowedRefs":[],"purposes":[]},"capabilityRequirements":[],"executionIntent":{"kind":"START"}}),
        work_versions("1"),
    );
    assert_eq!(denied["error"]["code"], "DOMAIN_EXECUTION_DENIED");
    let allow = authority_decision(&b, "allow-1", 1, AuthorityEffect::Allow);
    assert_eq!(
        adopt_authority(&mut b, "adopt-allow", allow.clone())["result"]["watermark"],
        "1"
    );
    assert_eq!(bind(&mut b)["status"], "COMMITTED");
    confirm(&mut b);
    activate(&mut b);
    let s = spec();
    reserve(&mut b, "reserve", "a", "1", "2", s.clone());
    let p = &s["parameters"];
    let mapping = json!({"parameters":p,"businessKey":source::business_key(p).unwrap(),"providerIdempotencyKey":source::idempotency_key(p).unwrap(),"sourceFence":"1"});
    let admitted = admit(
        &mut b,
        "admit",
        "attempt",
        "EXECUTE",
        "run:0",
        ("2", "0"),
        mapping,
    );
    assert_eq!(admitted["status"], "COMMITTED");
    let grant = b.send_grant(&ctx(&b), "attempt").unwrap();
    assert!(b.recheck_send(&ctx(&b), &grant).is_ok());
    let deny = authority_decision(&b, "deny-2", 2, AuthorityEffect::Deny);
    let result = adopt_authority(&mut b, "adopt-deny", deny);
    assert_eq!(result["status"], "COMMITTED", "{result}");
    assert_eq!(result["result"]["affectedRefs"], json!([r("run:0")]));
    assert_eq!(
        b.recheck_send(&ctx(&b), &grant).unwrap_err(),
        "DOMAIN_EXECUTION_DENIED"
    );
    assert_eq!(
        adopt_authority(&mut b, "late-old-allow", allow)["result"]["watermark"],
        "2"
    );
    let state = b.execution_authority_snapshot(&ctx(&b)).unwrap();
    assert_eq!(state["contiguousVersion"], "2");
    assert_eq!(state["executeAllowed"], false);
    assert_eq!(state["gap"], false);
    assert_eq!(
        b.action_snapshot(&ctx(&b), "a").unwrap()["effectKnowledge"],
        "POSSIBLE"
    );
    assert_eq!(
        b.allocation_snapshot(&ctx(&b), "w:PURCHASE:TEST_CNY_FEN")
            .unwrap()["outstanding"],
        "8"
    );
    // Current result-reading rights survive EXECUTE revocation, including the original admitted result.
    let c = wire(
        "admit",
        "AdmitAttempt",
        json!({"actionRef":r("a"),"attemptId":"attempt","purpose":"EXECUTE","mappedRequestRef":r("mapping"),"bindingRef":r("run:0"),"previousAttemptRefs":[],"retryProofRefs":[]}),
        {
            let mut v = versions();
            v["action"] = json!({"ref":r("a"),"revision":"0"});
            v["binding"] = json!({"ref":r("run:0"),"revision":"2"});
            v
        },
    );
    assert_eq!(b.submit(&c, &ctx(&b), None).unwrap(), admitted);
}

#[test]
fn authority_gap_cannot_be_overridden_by_a_late_allow_and_new_allow_does_not_revive_old_binding() {
    let (_dir, mut b) = fresh_with_issuer(true, "8", "50", 100, true);
    let allow = authority_decision(&b, "allow-1", 1, AuthorityEffect::Allow);
    adopt_authority(&mut b, "allow", allow);
    bind(&mut b);
    confirm(&mut b);
    activate(&mut b);
    let deny = authority_decision(&b, "deny-3", 3, AuthorityEffect::Deny);
    assert_eq!(
        adopt_authority(&mut b, "gap", deny)["result"]["watermark"],
        "1"
    );
    let state = b.execution_authority_snapshot(&ctx(&b)).unwrap();
    assert_eq!(state["gap"], true);
    assert_eq!(state["executeAllowed"], false);
    let late = authority_decision(&b, "allow-2", 2, AuthorityEffect::Allow);
    assert_eq!(
        adopt_authority(&mut b, "fill-gap", late)["result"]["watermark"],
        "3"
    );
    let state = b.execution_authority_snapshot(&ctx(&b)).unwrap();
    assert_eq!(state["gap"], false);
    assert_eq!(state["executeAllowed"], false);
    let mut bad = authority_decision(&b, "wrong-audience", 4, AuthorityEffect::Allow);
    bad.audience = "another-installation".into();
    assert_eq!(
        adopt_authority(&mut b, "wrong-audience", bad)["error"]["code"],
        "DENIED"
    );
    let new = authority_decision(&b, "allow-4", 4, AuthorityEffect::Allow);
    assert_eq!(
        adopt_authority(&mut b, "new-allow", new)["result"]["watermark"],
        "4"
    );
    assert_eq!(
        b.execution_authority_snapshot(&ctx(&b)).unwrap()["executeAllowed"],
        true
    );
    assert_eq!(
        call(
            &mut b,
            "old-activate",
            "ActivateBinding",
            json!({"bindingRef":r("run:0"),"confirmationRef":r("confirmation:run:0")}),
            binding_versions("3")
        )["error"]["code"],
        "EVIDENCE_REQUIRED"
    );
    assert_eq!(
        call(
            &mut b,
            "fresh-bind",
            "BindRun",
            json!({"workRef":r("w"),"runId":"fresh-run","deploymentRef":r("synthetic-deployment"),"scope":{"allowedRefs":[],"purposes":[]},"capabilityRequirements":[],"executionIntent":{"kind":"START"}}),
            work_versions("1")
        )["status"],
        "COMMITTED"
    );
    let mut conflict = authority_decision(&b, "conflict-4", 4, AuthorityEffect::Allow);
    conflict.not_after = "2026-10-29T00:00:09.000Z".into();
    assert_eq!(
        adopt_authority(&mut b, "same-sequence-other-body", conflict)["error"]["code"],
        "DISPUTED"
    );
}

#[test]
fn expired_historical_allow_is_adopted_as_fact_and_cannot_hide_a_revocation_gap() {
    let (_dir, mut b) = fresh_with_issuer(true, "8", "50", 100, true);
    let allow = authority_decision(&b, "allow-1", 1, AuthorityEffect::Allow);
    adopt_authority(&mut b, "allow", allow);
    bind(&mut b);
    confirm(&mut b);
    activate(&mut b);
    let mut future = ctx(&b);
    future.now = "2026-10-29T00:00:05.000Z".into();
    let mut v = versions();
    v["allocation"] = json!({"ref":r("w:QUERY:TEST_QUERY_UNITS"),"revision":"0"});
    assert_eq!(b.submit(&wire("advance-clock","ReturnAllocation",json!({"allocationRef":r("w:QUERY:TEST_QUERY_UNITS"),"amount":"1","finalityEvidenceRefs":[]}),v),&future,None).unwrap()["status"],"COMMITTED");
    assert_eq!(
        b.execution_authority_snapshot(&ctx(&b)).unwrap()["executeAllowed"],
        true
    );
    let mut historical = authority_decision(&b, "expired-3", 3, AuthorityEffect::Allow);
    historical.not_after = "2026-10-29T00:00:02.000Z".into();
    let result = adopt_authority(&mut b, "historical-expired", historical);
    assert_eq!(result["status"], "COMMITTED", "{result}");
    let state = b.execution_authority_snapshot(&ctx(&b)).unwrap();
    assert_eq!(state["gap"], true);
    assert_eq!(state["executeAllowed"], false);
    let deny = authority_decision(&b, "deny-2", 2, AuthorityEffect::Deny);
    adopt_authority(&mut b, "fill-revocation-gap", deny);
    let state = b.execution_authority_snapshot(&ctx(&b)).unwrap();
    assert_eq!(state["contiguousVersion"], "3");
    assert_eq!(state["gap"], false);
    assert_eq!(state["executeAllowed"], false);
}

#[test]
fn expired_adopted_allow_is_not_extended_by_replaying_it() {
    let (_dir, mut b) = fresh_with_issuer(true, "8", "50", 100, true);
    let allow = authority_decision(&b, "allow-1", 1, AuthorityEffect::Allow);
    adopt_authority(&mut b, "allow", allow.clone());
    let mut expired = ctx(&b);
    expired.now = "2026-10-29T00:00:11.000Z".into();
    let c = wire(
        "expired-bind",
        "BindRun",
        json!({"workRef":r("w"),"runId":"run","deploymentRef":r("synthetic-deployment"),"scope":{"allowedRefs":[],"purposes":[]},"capabilityRequirements":[],"executionIntent":{"kind":"START"}}),
        work_versions("1"),
    );
    assert_eq!(
        b.submit(&c, &expired, None).unwrap()["error"]["code"],
        "DOMAIN_EXECUTION_DENIED"
    );
    assert_eq!(
        adopt_authority(&mut b, "replay-expired", allow)["result"]["watermark"],
        "1"
    );
    assert_eq!(
        b.execution_authority_snapshot(&ctx(&b)).unwrap()["executeAllowed"],
        false
    );
}

fn authority_decision(
    b: &Store,
    id: &str,
    sequence: i64,
    effect: AuthorityEffect,
) -> AuthorityDecision {
    AuthorityDecision {
        issuer_id: "dev-c".into(),
        decision_id: id.into(),
        tenant_id: "t".into(),
        authority_domain: "d".into(),
        audience: format!(
            "agentos/1:kernel:{}",
            b.storage_identity().unwrap()["authorityInstallationId"]
                .as_str()
                .unwrap()
        ),
        sequence,
        trust_revision: 1,
        effect,
        scope: "DOMAIN_EXECUTION".into(),
        not_after: "2026-10-29T00:00:10.000Z".into(),
        profile: "DEV_SYNTHETIC".into(),
    }
}
fn adopt_authority(b: &mut Store, request: &str, decision: AuthorityDecision) -> Value {
    let mut caller = ctx(b);
    caller
        .permissions
        .extend(["grant.adopt".into(), "revoke.adopt".into()]);
    let id = decision.decision_id.clone();
    let revoking = decision.effect == AuthorityEffect::Deny;
    caller.verified_evidence.insert(id.clone());
    caller.authority_decisions.insert(id.clone(), decision);
    let payload = if revoking {
        json!({"signedRevocationRef":r(&id)})
    } else {
        json!({"signedDecisionRef":r(&id)})
    };
    b.submit(
        &wire(
            request,
            if revoking {
                "AdoptRevocation"
            } else {
                "AdoptGrant"
            },
            payload,
            versions(),
        ),
        &caller,
        None,
    )
    .unwrap()
}

#[test]
fn trusted_clock_rollback_blocks_new_execution_but_keeps_original_reads_and_late_usage() {
    let (dir, mut b) = fresh();
    bind(&mut b);
    confirm(&mut b);
    activate(&mut b);
    let s = spec();
    reserve(&mut b, "reserve", "a", "1", "2", s.clone());
    let mut future = ctx(&b);
    future.now = "2026-10-29T00:00:01.000Z".into();
    let mut rv = versions();
    rv["allocation"] = json!({"ref":r("w:QUERY:TEST_QUERY_UNITS"),"revision":"0"});
    assert_eq!(b.submit(&wire("advance-clock","ReturnAllocation",json!({"allocationRef":r("w:QUERY:TEST_QUERY_UNITS"),"amount":"1","finalityEvidenceRefs":[]}),rv),&future,None).unwrap()["status"],"COMMITTED");
    let p = &s["parameters"];
    let mapping = json!({"parameters":p,"businessKey":source::business_key(p).unwrap(),"providerIdempotencyKey":source::idempotency_key(p).unwrap(),"sourceFence":"1"});
    let mut stale = ctx(&b);
    stale.now = "2026-10-29T00:00:00.000Z".into();
    stale
        .mapped_requests
        .insert("mapping".into(), mapping.clone());
    let mut v = versions();
    v["action"] = json!({"ref":r("a"),"revision":"0"});
    v["binding"] = json!({"ref":r("run:0"),"revision":"2"});
    let payload = json!({"actionRef":r("a"),"attemptId":"attempt","purpose":"EXECUTE","mappedRequestRef":r("mapping"),"bindingRef":r("run:0"),"previousAttemptRefs":[],"retryProofRefs":[]});
    let rejected = wire("rollback-clock", "AdmitAttempt", payload.clone(), v.clone());
    assert_eq!(
        b.submit(&rejected, &stale, None).unwrap()["error"]["code"],
        "TIME_UNTRUSTED"
    );
    future = ctx(&b);
    future.mapped_requests.insert("mapping".into(), mapping);
    let fresh_command = wire("fresh-clock", "AdmitAttempt", payload, v);
    let committed = b.submit(&fresh_command, &future, None).unwrap();
    assert_eq!(committed["status"], "COMMITTED", "{committed}");
    let grant = b.send_grant(&future, "attempt").unwrap();
    assert_eq!(
        b.recheck_send(&stale, &grant).unwrap_err(),
        "TIME_UNTRUSTED"
    );
    assert!(b.recheck_send(&future, &grant).is_ok());
    assert_eq!(b.submit(&fresh_command, &stale, None).unwrap(), committed);
    stale.now = "invalid-clock".into();
    assert_eq!(b.submit(&fresh_command, &stale, None).unwrap(), committed);
    stale.now = "2026-10-29T00:00:00.000Z".into();
    stale.permissions.insert("usage.observe".into());
    stale.verified_evidence.insert("late-bill".into());
    let usage = json!({"meterAuthority":r("source-meter"),"accountRef":r("synthetic-account"),"resourceDimension":"PURCHASE","unit":"TEST_CNY_FEN","billableInvocationRef":r("a:PURCHASE:TEST_CNY_FEN"),"streamId":"invoice","recordId":"bill","revision":"1","mode":"CUMULATIVE","amount":"8","finalFlag":true,"evidenceRef":r("late-bill")});
    stale
        .meter_observations
        .insert("late-bill".into(), usage.clone());
    assert_eq!(
        b.submit(
            &wire("late-bill", "RecordUsage", usage, versions()),
            &stale,
            None
        )
        .unwrap()["result"]["charged"],
        "8"
    );
    assert_eq!(
        b.domain_snapshot(&future).unwrap()["clockWatermarkUtc"],
        "2026-10-29T00:00:01.000Z"
    );
    drop(b);
    let b = Store::open(&dir.path().join("b.db")).unwrap();
    assert_eq!(
        b.domain_snapshot(&ctx(&b)).unwrap()["clockWatermarkUtc"],
        "2026-10-29T00:00:01.000Z"
    );
}

#[test]
fn action_capacity_keeps_all_original_claims_and_money_held() {
    let (_dir, mut b) = fresh_with_budget(true, "8", "2000", 3000);
    bind(&mut b);
    confirm(&mut b);
    activate(&mut b);
    for index in 0..129 {
        let mut s = spec();
        let requisition = format!("req-{index}");
        s["parameters"]["requisitionId"] = requisition.clone().into();
        s["businessConflictRef"]["requisitionId"] = requisition.into();
        s["occurrenceRef"] = r(&format!("occ-{index}"));
        s["parametersDigest"] =
            protocol::typed_digest("ACTION_PARAMETERS", &s["parameters"]).unwrap();
        let result = reserve(
            &mut b,
            &format!("reserve-{index}"),
            &format!("a{index}"),
            &(index + 1).to_string(),
            "2",
            s,
        );
        if index < 128 {
            assert_eq!(result["status"], "COMMITTED", "{result}");
        } else {
            assert_eq!(result["error"]["code"], "CAPACITY_EXCEEDED", "{result}");
        }
    }
    assert_eq!(
        b.allocation_snapshot(&ctx(&b), "w:PURCHASE:TEST_CNY_FEN")
            .unwrap()["outstanding"],
        "1024"
    );
    assert!(b.action_snapshot(&ctx(&b), "a128").is_err());
    assert_eq!(
        b.action_snapshot(&ctx(&b), "a0").unwrap()["effectKnowledge"],
        "NO_ATTEMPT"
    );
}

#[test]
fn commitment_close_fences_runs_and_requires_live_owners_for_cost_and_exit_unknowns() {
    let (dir, mut b) = fresh();
    bind(&mut b);
    confirm(&mut b);
    activate(&mut b);
    assert_eq!(
        reserve(&mut b, "reserve", "a", "1", "2", spec())["status"],
        "COMMITTED"
    );
    let parameters = spec()["parameters"].clone();
    let execute = json!({"parameters":parameters,"businessKey":source::business_key(&parameters).unwrap(),"providerIdempotencyKey":source::idempotency_key(&parameters).unwrap(),"sourceFence":"1"});
    assert_eq!(
        admit(
            &mut b,
            "admit-before-close",
            "original",
            "EXECUTE",
            "run:0",
            ("2", "0"),
            execute
        )["status"],
        "COMMITTED"
    );
    let mut v = versions();
    v["work"] = json!({"ref":r("w"),"revision":"2"});
    assert_eq!(
        call(
            &mut b,
            "begin-close",
            "CloseWork",
            json!({"workRef":r("w"),"phase":"BEGIN","basisRefs":[],"unresolvedDispositionRefs":[]}),
            v.clone()
        )["status"],
        "COMMITTED"
    );
    v["work"]["revision"] = "3".into();
    let payload = json!({"workRef":r("w"),"phase":"FINALIZE","basisRefs":[r("close-approval")],"unresolvedDispositionRefs":[r("owner:w")]});
    let mut closer = ctx(&b);
    closer.verified_evidence.insert("close-approval".into());
    closer.approved_payloads.insert(
        "close-approval".into(),
        protocol::hash_bytes(&canonical(&payload).unwrap()),
    );
    closer.active_principals.clear();
    assert_eq!(
        b.submit(
            &wire("inactive-owner", "CloseWork", payload.clone(), v.clone()),
            &closer,
            None
        )
        .unwrap()["error"]["code"],
        "EVIDENCE_REQUIRED"
    );
    closer.active_principals.insert("owner".into());
    let result = b
        .submit(
            &wire("close-with-owner", "CloseWork", payload, v),
            &closer,
            None,
        )
        .unwrap();
    assert_eq!(result["result"]["commitment"], "CLOSED", "{result}");
    assert_eq!(
        b.allocation_snapshot(&closer, "w:PURCHASE:TEST_CNY_FEN")
            .unwrap()["outstanding"],
        "8"
    );
    assert_eq!(
        b.obligation_snapshot(&closer, "owner:w").unwrap()["status"],
        "OPEN"
    );
    assert_eq!(
        reserve(&mut b, "closed-new-action", "new", "4", "3", spec())["error"]["code"],
        "VERSION_CONFLICT"
    );
    let mut owner = ctx(&b);
    owner.principal = "owner".into();
    let mut rv = versions();
    rv["action"] = json!({"ref":r("a"),"revision":"1"});
    rv["obligation"] = json!({"ref":r("owner:w"),"revision":"0"});
    rv["allocation"] = json!({"ref":r("w:QUERY:TEST_QUERY_UNITS"),"revision":"0"});
    let s = spec();
    let recovery=b.submit(&wire("recover-closed","BindRecovery",json!({"actionRef":r("a"),"obligationRef":r("owner:w"),"queryContractRef":r("synthetic.purchase.query.1"),"queryParameters":{"sourceAccountRef":s["sourceAccountRef"],"businessConflictRef":s["businessConflictRef"]},"resourceAllocationRef":r("w:QUERY:TEST_QUERY_UNITS"),"environmentQualificationRef":r("receipt")}),rv),&owner,None).unwrap();
    assert_eq!(recovery["status"], "COMMITTED", "{recovery}");
    let rid = recovery["result"]["recoveryBindingRef"]["objectId"]
        .as_str()
        .unwrap();
    let query = json!({"businessKey":source::business_key(&parameters).unwrap()});
    assert_eq!(
        admit(
            &mut b,
            "closed-query",
            "closed-query",
            "QUERY",
            rid,
            ("0", "1"),
            query.clone()
        )["status"],
        "COMMITTED"
    );
    let mut source = source::SyntheticSource::open(&dir.path().join("source.db")).unwrap();
    source.register_approved_fixture(&parameters).unwrap();
    let mut d = egress::Egress::open(&dir.path().join("d.db"), 1, true).unwrap();
    let grant = b.send_grant(&ctx(&b), "closed-query").unwrap();
    let observed = d
        .dispatch(
            &grant,
            &query,
            &BAuthority {
                store: &b,
                context: ctx(&b),
            },
            &mut ActualSource(&mut source),
            None,
        )
        .unwrap();
    assert_eq!(
        observe(&mut b, "closed-query-result", "closed-query", observed)["result"]["effectKnowledge"],
        "POSSIBLE"
    );
    assert_eq!(
        source.oracle().unwrap(),
        json!({"receivedRequests":0,"uniqueBusinessEffects":0,"queryCalls":1,"idempotencyHits":0})
    );
    let mut meter = observation_after_close(&b);
    let final_bill = json!({"meterAuthority":r("source-meter"),"accountRef":r("synthetic-account"),"resourceDimension":"PURCHASE","unit":"TEST_CNY_FEN","billableInvocationRef":r("a:PURCHASE:TEST_CNY_FEN"),"streamId":"invoice","recordId":"bill","revision":"1","mode":"CUMULATIVE","amount":"5","finalFlag":true,"evidenceRef":r("bill")});
    assert_eq!(
        b.submit(
            &wire(
                "self-reported-bill",
                "RecordUsage",
                final_bill.clone(),
                versions()
            ),
            &meter,
            None
        )
        .unwrap()["error"]["code"],
        "EVIDENCE_REQUIRED"
    );
    meter
        .meter_observations
        .insert("bill".into(), final_bill.clone());
    assert_eq!(
        b.submit(
            &wire("closed-bill", "RecordUsage", final_bill, versions()),
            &meter,
            None
        )
        .unwrap()["result"]["charged"],
        "5"
    );
}
fn observation_after_close(b: &Store) -> VerifiedContext {
    let mut meter = ctx(b);
    meter.verified_evidence.insert("bill".into());
    meter
}

#[test]
fn delta_usage_and_refund_are_durable_without_reopening_spendable_resources() {
    let (dir, mut b) = fresh();
    bind(&mut b);
    confirm(&mut b);
    activate(&mut b);
    assert_eq!(
        reserve(&mut b, "reserve", "a", "1", "2", spec())["status"],
        "COMMITTED"
    );
    let mut meter = ctx(&b);
    meter.verified_evidence.insert("bill".into());
    let observation = |record: &str,
                       revision: &str,
                       amount: &str,
                       finality: bool,
                       correction: Option<Value>| {
        let mut p = json!({"meterAuthority":r("source-meter"),"accountRef":r("synthetic-account"),"resourceDimension":"PURCHASE","unit":"TEST_CNY_FEN","billableInvocationRef":r("a:PURCHASE:TEST_CNY_FEN"),"streamId":"invoice","recordId":record,"revision":revision,"mode":"DELTA","amount":amount,"finalFlag":finality,"evidenceRef":r("bill")});
        if let Some(c) = correction {
            p["correctionOf"] = c;
        }
        p
    };
    let p = observation("line1", "1", "3", false, None);
    meter.meter_observations.insert("bill".into(), p.clone());
    let mut forged = p.clone();
    forged["amount"] = "1".into();
    assert_eq!(
        b.submit(
            &wire("forged-bill", "RecordUsage", forged, versions()),
            &meter,
            None
        )
        .unwrap()["error"]["code"],
        "EVIDENCE_REQUIRED"
    );
    let c = wire("line1", "RecordUsage", p.clone(), versions());
    let original = b.submit(&c, &meter, None).unwrap();
    assert_eq!(original["status"], "COMMITTED", "{original}");
    assert_eq!(
        b.submit(
            &wire("duplicate-record", "RecordUsage", p, versions()),
            &meter,
            None
        )
        .unwrap()["result"]["charged"],
        "3"
    );
    let p = observation("line2", "1", "2", false, None);
    meter.meter_observations.insert("bill".into(), p.clone());
    assert_eq!(
        b.submit(&wire("line2", "RecordUsage", p, versions()), &meter, None)
            .unwrap()["result"]["charged"],
        "5"
    );
    let c = wire(
        "refund",
        "RecordUsage",
        observation(
            "line1",
            "2",
            "1",
            true,
            Some(original["result"]["usageRef"].clone()),
        ),
        versions(),
    );
    let command: Value = serde_json::from_slice(&c).unwrap();
    meter
        .meter_observations
        .insert("bill".into(), command["payload"].clone());
    assert_eq!(
        b.submit(&c, &meter, Some("before_commit")).unwrap_err(),
        "INJECTED_BEFORE_COMMIT"
    );
    assert_eq!(
        b.usage_snapshot(&meter, "a:PURCHASE:TEST_CNY_FEN").unwrap()["refunded"],
        "0"
    );
    assert_eq!(
        b.submit(&c, &meter, Some("after_commit")).unwrap_err(),
        "INJECTED_AFTER_COMMIT"
    );
    let result = b.submit(&c, &meter, None).unwrap();
    assert_eq!(result["status"], "COMMITTED");
    let budget = b
        .allocation_snapshot(&meter, "w:PURCHASE:TEST_CNY_FEN")
        .unwrap();
    assert_eq!(budget["charged"], "5");
    assert_eq!(budget["outstanding"], "0");
    assert_eq!(
        budget["approved"].as_str().unwrap().parse::<i64>().unwrap()
            - budget["charged"].as_str().unwrap().parse::<i64>().unwrap()
            - budget["outstanding"]
                .as_str()
                .unwrap()
                .parse::<i64>()
                .unwrap()
            - budget["childNet"].as_str().unwrap().parse::<i64>().unwrap(),
        45
    );
    let expected = b.usage_snapshot(&meter, "a:PURCHASE:TEST_CNY_FEN").unwrap();
    assert_eq!(expected["recognized"], "3");
    assert_eq!(expected["refunded"], "2");
    assert_eq!(expected["debited"], "5");
    let mut mixed = observation("line3", "1", "3", true, None);
    mixed["mode"] = "CUMULATIVE".into();
    meter
        .meter_observations
        .insert("bill".into(), mixed.clone());
    assert_eq!(
        b.submit(
            &wire("mixed", "RecordUsage", mixed, versions()),
            &meter,
            None
        )
        .unwrap()["error"]["code"],
        "INVALID_CONTRACT"
    );
    drop(b);
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    assert_eq!(
        b.usage_snapshot(&ctx(&b), "a:PURCHASE:TEST_CNY_FEN")
            .unwrap(),
        expected
    );
    assert_eq!(b.submit(&c, &ctx(&b), None).unwrap(), result);
}

#[test]
fn exact_action_approval_cannot_expand_the_work_tool_scope() {
    let (_dir, mut b) = fresh_with_tools(false);
    bind(&mut b);
    confirm(&mut b);
    activate(&mut b);
    let result = reserve(&mut b, "outside-contract", "a", "1", "2", spec());
    assert_eq!(result["error"]["code"], "DENIED");
    assert_eq!(
        b.allocation_snapshot(&ctx(&b), "w:PURCHASE:TEST_CNY_FEN")
            .unwrap()["outstanding"],
        "0"
    );
}

#[test]
fn reserve_needs_effective_synthetic_environment_and_keeps_claim_after_stop() {
    let (_dir, mut b) = fresh();
    assert_eq!(bind(&mut b)["status"], "COMMITTED");
    assert_eq!(
        reserve(&mut b, "early", "a", "1", "0", spec())["error"]["code"],
        "DENIED"
    );
    confirm(&mut b);
    activate(&mut b);
    assert_eq!(
        reserve(&mut b, "reserve", "a", "1", "2", spec())["status"],
        "COMMITTED"
    );
    assert_eq!(
        b.allocation_snapshot(&ctx(&b), "w:PURCHASE:TEST_CNY_FEN")
            .unwrap()["outstanding"],
        "8"
    );
    let stopped = call(
        &mut b,
        "stop",
        "SetRunMode",
        json!({"bindingRef":r("run:0"),"mode":"STOP","reason":"test"}),
        binding_versions("2"),
    );
    assert_eq!(stopped["status"], "COMMITTED");
    assert_eq!(
        reserve(&mut b, "late", "new-a", "2", "3", spec())["error"]["code"],
        "DENIED"
    );
    assert_eq!(
        b.allocation_snapshot(&ctx(&b), "w:PURCHASE:TEST_CNY_FEN")
            .unwrap()["outstanding"],
        "8"
    );
}

#[test]
fn source_obligation_cannot_be_reserved_by_a_new_occurrence() {
    let (_dir, mut b) = fresh();
    bind(&mut b);
    confirm(&mut b);
    activate(&mut b);
    assert_eq!(
        reserve(&mut b, "reserve", "a", "1", "2", spec())["status"],
        "COMMITTED"
    );
    let mut other = spec();
    other["occurrenceRef"] = r("occurrence-2");
    assert_eq!(
        reserve(&mut b, "reserve-again", "another-a", "2", "2", other)["error"]["code"],
        "CONFLICT_HELD"
    );
    assert_eq!(
        b.allocation_snapshot(&ctx(&b), "w:PURCHASE:TEST_CNY_FEN")
            .unwrap()["outstanding"],
        "8"
    );
}

#[test]
fn stop_before_confirm_and_activate_never_creates_activation_dispatch() {
    let (_dir, mut b) = fresh();
    bind(&mut b);
    let before = b.outbox_count().unwrap();
    call(
        &mut b,
        "stop",
        "SetRunMode",
        json!({"bindingRef":r("run:0"),"mode":"STOP","reason":"cancel before start"}),
        binding_versions("0"),
    );
    let result = call(
        &mut b,
        "confirm-after-stop",
        "ConfirmEnvironment",
        json!({"bindingRef":r("run:0"),"appliedReceiptRef":r("receipt")}),
        binding_versions("1"),
    );
    assert_eq!(result["error"]["code"], "VERSION_CONFLICT");
    assert_eq!(b.outbox_count().unwrap(), before + 1);
}

struct BAuthority<'a> {
    store: &'a Store,
    context: VerifiedContext,
}
impl egress::Authority for BAuthority<'_> {
    fn recheck(&self, g: &egress::SendGrant) -> Result<(), String> {
        self.store.recheck_send(&self.context, g)
    }
}
struct ActualSource<'a>(&'a mut source::SyntheticSource);
impl egress::Transport for ActualSource<'_> {
    fn once(&mut self, purpose: &str, m: &Value) -> Result<Value, String> {
        if purpose == "QUERY" {
            if let Some(key) = m["businessKey"].as_str() {
                self.0.query_original(key)
            } else {
                self.0
                    .query_scope(m["sourceScope"].as_str().ok_or("MISSING_SCOPE")?)
            }
        } else {
            self.0.create(
                &m["parameters"],
                m["businessKey"].as_str().ok_or("MISSING_KEY")?,
                m["providerIdempotencyKey"].as_str().ok_or("MISSING_KEY")?,
                m["sourceFence"]
                    .as_str()
                    .ok_or("MISSING_FENCE")?
                    .parse::<i64>()
                    .map_err(|e| e.to_string())?,
                false,
            )
        }
    }
}
fn admit(
    b: &mut Store,
    request: &str,
    attempt: &str,
    purpose: &str,
    binding: &str,
    revisions: (&str, &str),
    mapping: Value,
) -> Value {
    let (binding_revision, action_revision) = revisions;
    let mut context = ctx(b);
    context.mapped_requests.insert("mapping".into(), mapping);
    let mut v = versions();
    v["action"] = json!({"ref":r("a"),"revision":action_revision});
    v["binding"] = json!({"ref":r(binding),"revision":binding_revision});
    let c = wire(
        request,
        "AdmitAttempt",
        json!({"actionRef":r("a"),"attemptId":attempt,"purpose":purpose,"mappedRequestRef":r("mapping"),"bindingRef":r(binding),"previousAttemptRefs":[],"retryProofRefs":[]}),
        v,
    );
    b.submit(&c, &context, None).unwrap()
}
fn observe(b: &mut Store, request: &str, attempt: &str, observation: Value) -> Value {
    let mut context = ctx(b);
    let observation_id = observation["observationId"].as_str().unwrap().to_string();
    context
        .source_observations
        .insert(observation_id.clone(), observation);
    b.submit(
        &wire(
            request,
            "ObserveEffect",
            json!({"actionRef":r("a"),"attemptRef":r(attempt),"sourceObservationRef":r(&observation_id)}),
            versions(),
        ),
        &context,
        None,
    )
    .unwrap()
}

#[test]
fn source_closed_absence_proof_does_not_release_cost_without_its_own_final_meter() {
    let (dir, mut b) = fresh();
    bind(&mut b);
    confirm(&mut b);
    activate(&mut b);
    let s = spec();
    let p = &s["parameters"];
    reserve(&mut b, "reserve", "a", "1", "2", s.clone());
    let mapping = json!({"parameters":p,"businessKey":source::business_key(p).unwrap(),"providerIdempotencyKey":source::idempotency_key(p).unwrap(),"sourceFence":"1"});
    admit(
        &mut b,
        "admit",
        "original",
        "EXECUTE",
        "run:0",
        ("2", "0"),
        mapping.clone(),
    );
    let original = b.send_grant(&ctx(&b), "original").unwrap();
    let mut source = source::SyntheticSource::open(&dir.path().join("source.db")).unwrap();
    source.register_approved_fixture(p).unwrap();
    let mut d = egress::Egress::open(&dir.path().join("d.db"), 1, true).unwrap();
    assert_eq!(
        d.dispatch(
            &original,
            &mapping,
            &BAuthority {
                store: &b,
                context: ctx(&b)
            },
            &mut ActualSource(&mut source),
            Some("after_send_started")
        )
        .unwrap_err(),
        "INJECTED_AFTER_SEND_STARTED"
    );
    let unknown = d
        .dispatch(
            &original,
            &mapping,
            &BAuthority {
                store: &b,
                context: ctx(&b),
            },
            &mut ActualSource(&mut source),
            None,
        )
        .unwrap();
    assert_eq!(
        observe(&mut b, "unknown", "original", unknown)["result"]["effectKnowledge"],
        "POSSIBLE"
    );
    call(
        &mut b,
        "stop",
        "SetRunMode",
        json!({"bindingRef":r("run:0"),"mode":"STOP","reason":"uncertain original"}),
        binding_versions("2"),
    );
    let mut v = versions();
    v["action"] = json!({"ref":r("a"),"revision":"2"});
    v["obligation"] = json!({"ref":r("owner:w"),"revision":"0"});
    v["allocation"] = json!({"ref":r("w:QUERY:TEST_QUERY_UNITS"),"revision":"0"});
    let mut owner = ctx(&b);
    owner.principal = "owner".into();
    let recovery=b.submit(&wire("recover","BindRecovery",json!({"actionRef":r("a"),"obligationRef":r("owner:w"),"queryContractRef":r("synthetic.purchase.query.1"),"queryParameters":{"sourceAccountRef":s["sourceAccountRef"],"businessConflictRef":s["businessConflictRef"]},"resourceAllocationRef":r("w:QUERY:TEST_QUERY_UNITS"),"environmentQualificationRef":r("receipt")}),v),&owner,None).unwrap();
    assert_eq!(recovery["status"], "COMMITTED", "{recovery}");
    let recovery_ref = recovery["result"]["recoveryBindingRef"].clone();
    let rid = recovery_ref["objectId"].as_str().unwrap();
    let query = json!({"businessKey":source::business_key(p).unwrap()});
    admit(
        &mut b,
        "query1",
        "q1",
        "QUERY",
        rid,
        ("0", "2"),
        query.clone(),
    );
    let q1 = b.send_grant(&ctx(&b), "q1").unwrap();
    let unknown = d
        .dispatch(
            &q1,
            &query,
            &BAuthority {
                store: &b,
                context: ctx(&b),
            },
            &mut ActualSource(&mut source),
            None,
        )
        .unwrap();
    assert_eq!(
        observe(&mut b, "not-found", "q1", unknown)["result"]["effectKnowledge"],
        "POSSIBLE"
    );
    source.close_admission(2).unwrap();
    // Actual late D/manual entry is fenced by the source, independently of B/D state.
    assert_eq!(
        source
            .create(
                p,
                &source::business_key(p).unwrap(),
                &source::idempotency_key(p).unwrap(),
                1,
                true
            )
            .unwrap()["error"],
        "SOURCE_FENCED"
    );
    owner = ctx(&b);
    owner.principal = "owner".into();
    owner.now = "2026-10-29T00:00:01.000Z".into();
    let mut pv = versions();
    pv["recoveryBinding"] = json!({"ref":recovery_ref,"revision":"0"});
    assert_eq!(
        b.submit(
            &wire(
                "next",
                "QueryOriginal",
                json!({"recoveryBindingRef":recovery_ref,"queryRequestId":"closed-source-query"}),
                pv
            ),
            &owner,
            None
        )
        .unwrap()["status"],
        "COMMITTED"
    );
    assert_eq!(
        admit(
            &mut b,
            "query2",
            "q2",
            "QUERY",
            rid,
            ("1", "3"),
            query.clone()
        )["status"],
        "COMMITTED"
    );
    let q2 = b.send_grant(&ctx(&b), "q2").unwrap();
    let absent = d
        .dispatch(
            &q2,
            &query,
            &BAuthority {
                store: &b,
                context: ctx(&b),
            },
            &mut ActualSource(&mut source),
            None,
        )
        .unwrap();
    assert_eq!(
        absent["rawResponse"]["absenceProof"]["closedAdmissionFence"],
        "2"
    );
    assert_eq!(
        observe(&mut b, "absent", "q2", absent)["result"]["effectKnowledge"],
        "CONFIRMED_ABSENT"
    );
    assert_eq!(
        b.allocation_snapshot(&ctx(&b), "w:PURCHASE:TEST_CNY_FEN")
            .unwrap()["outstanding"],
        "8"
    );
    assert_eq!(
        b.allocation_snapshot(&ctx(&b), "w:QUERY:TEST_QUERY_UNITS")
            .unwrap()["outstanding"],
        "2"
    );
    let bill = json!({"meterAuthority":r("source-meter"),"accountRef":r("synthetic-account"),"resourceDimension":"PURCHASE","unit":"TEST_CNY_FEN","billableInvocationRef":r("a:PURCHASE:TEST_CNY_FEN"),"streamId":"invoice","recordId":"zero-final","revision":"1","mode":"CUMULATIVE","amount":"0","finalFlag":true,"evidenceRef":r("zero-bill")});
    let mut meter = ctx(&b);
    meter.verified_evidence.insert("zero-bill".into());
    meter
        .meter_observations
        .insert("zero-bill".into(), bill.clone());
    assert_eq!(
        b.submit(
            &wire("zero-bill", "RecordUsage", bill, versions()),
            &meter,
            None
        )
        .unwrap()["result"]["outstandingReserve"],
        "0"
    );
    assert_eq!(
        source.oracle().unwrap(),
        json!({"receivedRequests":1,"uniqueBusinessEffects":0,"queryCalls":2,"idempotencyHits":0})
    );
    assert!(b.recheck_send(&ctx(&b), &original).is_err());
}

#[test]
fn paid_polling_requires_terminal_task_backoff_budget_and_exact_original_query_identity() {
    let (dir, mut b) = fresh_with_query_limit(true, "2");
    bind(&mut b);
    confirm(&mut b);
    activate(&mut b);
    let s = spec();
    let p = &s["parameters"];
    reserve(&mut b, "reserve", "a", "1", "2", s.clone());
    let mapping = json!({"parameters":p,"businessKey":source::business_key(p).unwrap(),"providerIdempotencyKey":source::idempotency_key(p).unwrap(),"sourceFence":"1"});
    admit(
        &mut b,
        "exec-admit",
        "original",
        "EXECUTE",
        "run:0",
        ("2", "0"),
        mapping,
    );
    call(
        &mut b,
        "stop",
        "SetRunMode",
        json!({"bindingRef":r("run:0"),"mode":"STOP","reason":"freeze uncertain original"}),
        binding_versions("2"),
    );
    let mut owner = ctx(&b);
    owner.principal = "owner".into();
    let mut v = versions();
    v["action"] = json!({"ref":r("a"),"revision":"1"});
    v["obligation"] = json!({"ref":r("owner:w"),"revision":"0"});
    v["allocation"] = json!({"ref":r("w:QUERY:TEST_QUERY_UNITS"),"revision":"0"});
    let recovery=b.submit(&wire("recover","BindRecovery",json!({"actionRef":r("a"),"obligationRef":r("owner:w"),"queryContractRef":r("synthetic.purchase.query.1"),"queryParameters":{"sourceAccountRef":s["sourceAccountRef"],"businessConflictRef":s["businessConflictRef"]},"resourceAllocationRef":r("w:QUERY:TEST_QUERY_UNITS"),"environmentQualificationRef":r("receipt")}),v),&owner,None).unwrap();
    assert_eq!(recovery["status"], "COMMITTED", "{recovery}");
    let recovery_ref = recovery["result"]["recoveryBindingRef"].clone();
    let rid = recovery_ref["objectId"].as_str().unwrap();
    let mut pv = versions();
    pv["recoveryBinding"] = json!({"ref":recovery_ref,"revision":"0"});
    let poll = json!({"recoveryBindingRef":recovery_ref,"queryRequestId":"next-poll"});
    assert_eq!(
        b.submit(
            &wire("concurrent-poll", "QueryOriginal", poll.clone(), pv.clone()),
            &owner,
            None
        )
        .unwrap()["error"]["code"],
        "CONFLICT_HELD"
    );
    let initial = json!({"recoveryBindingRef":recovery_ref,"queryRequestId":recovery["result"]["queryRequestId"]});
    assert_eq!(
        b.submit(
            &wire("wake-initial", "QueryOriginal", initial, pv.clone()),
            &owner,
            None
        )
        .unwrap()["result"]["queryTaskRef"]["objectId"],
        recovery["result"]["queryTaskId"]
    );
    let query = json!({"businessKey":source::business_key(p).unwrap()});
    assert_eq!(
        admit(
            &mut b,
            "query1",
            "q1",
            "QUERY",
            rid,
            ("0", "1"),
            query.clone()
        )["status"],
        "COMMITTED"
    );
    let mut source = source::SyntheticSource::open(&dir.path().join("source.db")).unwrap();
    source.register_approved_fixture(p).unwrap();
    let mut d = egress::Egress::open(&dir.path().join("d.db"), 1, true).unwrap();
    let q1 = b.send_grant(&ctx(&b), "q1").unwrap();
    let first = d
        .dispatch(
            &q1,
            &query,
            &BAuthority {
                store: &b,
                context: ctx(&b),
            },
            &mut ActualSource(&mut source),
            None,
        )
        .unwrap();
    assert_eq!(first["rawResponse"]["knowledge"], "NOT_FOUND");
    assert_eq!(
        observe(&mut b, "not-found", "q1", first.clone())["result"]["effectKnowledge"],
        "POSSIBLE"
    );
    assert_eq!(
        b.submit(
            &wire("too-early", "QueryOriginal", poll.clone(), pv.clone()),
            &owner,
            None
        )
        .unwrap()["error"]["code"],
        "RETRY_LATER"
    );
    owner.now = "2026-10-29T00:00:01.000Z".into();
    let second = b
        .submit(
            &wire("new-poll", "QueryOriginal", poll.clone(), pv.clone()),
            &owner,
            None,
        )
        .unwrap();
    assert_eq!(second["status"], "COMMITTED", "{second}");
    pv["recoveryBinding"]["revision"] = "1".into();
    assert_eq!(
        b.submit(
            &wire("same-query-id", "QueryOriginal", poll, pv.clone()),
            &owner,
            None
        )
        .unwrap()["result"],
        second["result"]
    );
    // Re-observing q1 must not mark the newly prepared q2 terminal.
    assert_eq!(
        observe(&mut b, "late-q1", "q1", first)["result"]["effectKnowledge"],
        "POSSIBLE"
    );
    assert_eq!(
        admit(
            &mut b,
            "query2",
            "q2",
            "QUERY",
            rid,
            ("1", "2"),
            query.clone()
        )["status"],
        "COMMITTED"
    );
    assert!(!b.recheck_send(&ctx(&b), &q1).is_ok());
    let q2 = b.send_grant(&ctx(&b), "q2").unwrap();
    assert!(b.recheck_send(&ctx(&b), &q2).is_ok());
    source
        .create(
            p,
            &source::business_key(p).unwrap(),
            &source::idempotency_key(p).unwrap(),
            1,
            true,
        )
        .unwrap();
    let found = d
        .dispatch(
            &q2,
            &query,
            &BAuthority {
                store: &b,
                context: ctx(&b),
            },
            &mut ActualSource(&mut source),
            None,
        )
        .unwrap();
    assert_eq!(
        observe(&mut b, "found", "q2", found)["result"]["effectKnowledge"],
        "CONFIRMED"
    );
    owner.now = "2026-10-29T00:00:03.000Z".into();
    assert_eq!(
        b.submit(
            &wire(
                "exceeds-limit",
                "QueryOriginal",
                json!({"recoveryBindingRef":recovery_ref,"queryRequestId":"third-poll"}),
                pv
            ),
            &owner,
            None
        )
        .unwrap()["error"]["code"],
        "QUOTA_EXCEEDED"
    );
    assert_eq!(
        source.oracle().unwrap(),
        json!({"receivedRequests":1,"uniqueBusinessEffects":1,"queryCalls":2,"idempotencyHits":0})
    );
    assert_eq!(
        b.allocation_snapshot(&ctx(&b), "w:QUERY:TEST_QUERY_UNITS")
            .unwrap()["outstanding"],
        "2"
    );
}

#[test]
fn real_b_d_and_independent_source_process_recover_after_source_death_and_d_restart() {
    let (dir, mut b) = fresh();
    bind(&mut b);
    confirm(&mut b);
    activate(&mut b);
    let s = spec();
    let p = &s["parameters"];
    reserve(&mut b, "reserve", "a", "1", "2", s.clone());
    let mapping = json!({"parameters":p,"businessKey":source::business_key(p).unwrap(),"providerIdempotencyKey":source::idempotency_key(p).unwrap(),"sourceFence":"1"});
    assert_eq!(
        admit(
            &mut b,
            "admit",
            "attempt",
            "EXECUTE",
            "run:0",
            ("2", "0"),
            mapping.clone()
        )["status"],
        "COMMITTED"
    );
    let grant = b.send_grant(&ctx(&b), "attempt").unwrap();
    let source_path = dir.path().join("separate-source.db");
    let d_path = dir.path().join("d.db");
    let mut source = process_source::IndependentSource::start(&source_path);
    source
        .call(json!({"op":"register","parameters":p}))
        .unwrap();
    source.call(json!({"op":"drop-next-reply"})).unwrap();
    let mut d = process_egress::IndependentD::fresh(&d_path);
    let lost = d
        .dispatch(
            &grant,
            &mapping,
            &BAuthority {
                store: &b,
                context: ctx(&b),
            },
            &mut source,
            None,
        )
        .unwrap();
    assert_eq!(source.child.wait().unwrap().code(), Some(73));
    assert_eq!(
        observe(&mut b, "lost", "attempt", lost.clone())["result"]["effectKnowledge"],
        "POSSIBLE"
    );
    assert_eq!(
        call(
            &mut b,
            "stop",
            "SetRunMode",
            json!({"bindingRef":r("run:0"),"mode":"STOP","reason":"source reply lost"}),
            binding_versions("2")
        )["status"],
        "COMMITTED"
    );
    drop(source);
    let mut source = process_source::IndependentSource::start(&source_path);
    let mut d = d.restart(&d_path, 2);
    emit_recovery_trace("STOPPED_UNKNOWN", &mut source, &b, "POSSIBLE", &grant, None);
    assert_eq!(
        d.dispatch(
            &grant,
            &mapping,
            &BAuthority {
                store: &b,
                context: ctx(&b)
            },
            &mut source,
            None
        )
        .unwrap(),
        lost
    );
    assert_eq!(
        d.transports, 0,
        "actual restarted D must not call transport for original attempt"
    );
    emit_recovery_trace("REPLAYED", &mut source, &b, "POSSIBLE", &grant, None);
    let mut v = versions();
    v["action"] = json!({"ref":r("a"),"revision":"2"});
    v["obligation"] = json!({"ref":r("owner:w"),"revision":"0"});
    v["allocation"] = json!({"ref":r("w:QUERY:TEST_QUERY_UNITS"),"revision":"0"});
    let mut owner = ctx(&b);
    owner.principal = "owner".into();
    owner.sender_fence = 2;
    let recovery=b.submit(&wire("recover","BindRecovery",json!({"actionRef":r("a"),"obligationRef":r("owner:w"),"queryContractRef":r("synthetic.purchase.query.1"),"queryParameters":{"sourceAccountRef":s["sourceAccountRef"],"businessConflictRef":s["businessConflictRef"]},"resourceAllocationRef":r("w:QUERY:TEST_QUERY_UNITS"),"environmentQualificationRef":r("receipt")}),v),&owner,None).unwrap();
    assert_eq!(recovery["status"], "COMMITTED", "{recovery}");
    let recovery_id = recovery["result"]["recoveryBindingRef"]["objectId"]
        .as_str()
        .unwrap();
    let query = json!({"businessKey":source::business_key(p).unwrap()});
    let mut query_context = ctx(&b);
    query_context.sender_fence = 2;
    query_context
        .mapped_requests
        .insert("mapping".into(), query.clone());
    let mut v = versions();
    v["action"] = json!({"ref":r("a"),"revision":"2"});
    v["binding"] = json!({"ref":r(recovery_id),"revision":"0"});
    assert_eq!(b.submit(&wire("query-admit","AdmitAttempt",json!({"actionRef":r("a"),"attemptId":"query-attempt","purpose":"QUERY","mappedRequestRef":r("mapping"),"bindingRef":r(recovery_id),"previousAttemptRefs":[],"retryProofRefs":[]}),v),&query_context,None).unwrap()["status"],"COMMITTED");
    let q = b.send_grant(&query_context, "query-attempt").unwrap();
    emit_recovery_trace(
        "QUERY_ADMITTED",
        &mut source,
        &b,
        "POSSIBLE",
        &grant,
        Some(&q),
    );
    let observation = d
        .dispatch(
            &q,
            &query,
            &BAuthority {
                store: &b,
                context: query_context,
            },
            &mut source,
            None,
        )
        .unwrap();
    let confirmed = observe(&mut b, "confirmed", "query-attempt", observation);
    assert_eq!(confirmed["result"]["effectKnowledge"], "CONFIRMED");
    emit_recovery_trace(
        "CONFIRMED",
        &mut source,
        &b,
        confirmed["result"]["effectKnowledge"].as_str().unwrap(),
        &grant,
        Some(&q),
    );
    assert_eq!(
        source.call(json!({"op":"oracle"})).unwrap(),
        json!({"receivedRequests":1,"uniqueBusinessEffects":1,"queryCalls":1,"idempotencyHits":0})
    );
    assert_eq!(
        b.allocation_snapshot(&ctx(&b), "w:PURCHASE:TEST_CNY_FEN")
            .unwrap()["outstanding"],
        "8"
    );
    assert_eq!(
        b.allocation_snapshot(&ctx(&b), "w:QUERY:TEST_QUERY_UNITS")
            .unwrap()["outstanding"],
        "1"
    );
    let source_bills = source
        .call(json!({"op":"bills","businessKey":source::business_key(p).unwrap()}))
        .unwrap();
    for bill in source_bills["bills"].as_array().unwrap() {
        let dimension = bill["dimension"].as_str().unwrap();
        let reservation = if dimension == "PURCHASE" {
            "a:PURCHASE:TEST_CNY_FEN"
        } else {
            recovery["result"]["queryTaskId"].as_str().unwrap()
        };
        let evidence = bill["billId"].as_str().unwrap();
        let payload = json!({"meterAuthority":r("source-meter"),"accountRef":r("synthetic-account"),"resourceDimension":dimension,"unit":bill["unit"],"billableInvocationRef":r(reservation),"streamId":bill["billableInvocation"],"recordId":bill["billId"],"revision":bill["sourceRevision"],"mode":"CUMULATIVE","amount":bill["amount"],"finalFlag":bill["finality"],"evidenceRef":r(evidence)});
        let mut meter = ctx(&b);
        meter.verified_evidence.insert(evidence.into());
        meter
            .meter_observations
            .insert(evidence.into(), payload.clone());
        let usage = b
            .submit(
                &wire(
                    &format!("source-bill-{dimension}"),
                    "RecordUsage",
                    payload,
                    versions(),
                ),
                &meter,
                None,
            )
            .unwrap();
        assert_eq!(usage["status"], "COMMITTED", "{usage}");
    }
    emit_recovery_trace(
        "COST_SETTLED",
        &mut source,
        &b,
        "CONFIRMED",
        &grant,
        Some(&q),
    );
}

fn emit_recovery_trace(
    phase: &str,
    source: &mut process_source::IndependentSource,
    b: &Store,
    effect: &str,
    original: &egress::SendGrant,
    query: Option<&egress::SendGrant>,
) {
    let action = b.action_snapshot(&ctx(b), &original.subject_id).unwrap();
    assert_eq!(action["effectKnowledge"], effect);
    println!(
        "AGENTOS_TRACE {}",
        json!({"scenario":"source-death-original-recovery","phase":phase,"effectKnowledge":action["effectKnowledge"],"action":action,"source":source.call(json!({"op":"oracle"})).unwrap(),"sourceBills":source.call(json!({"op":"bills","businessKey":source::business_key(&spec()["parameters"]).unwrap()})).unwrap(),"purchase":b.allocation_snapshot(&ctx(b),"w:PURCHASE:TEST_CNY_FEN").unwrap(),"queryBudget":b.allocation_snapshot(&ctx(b),"w:QUERY:TEST_QUERY_UNITS").unwrap(),"originalGrant":original,"queryGrant":query,"newOriginalSendDenied":b.recheck_send(&ctx(b),original).is_err(),"dRestartScope":"independent D process kill/wait/restart; source separate process exit73/restart; B recheck via stdio fault-harness courier"})
    );
}

#[test]
fn real_b_grants_d_recovers_original_action_and_separates_effect_from_cost() {
    let (dir, mut b) = fresh_with_deadline(
        true,
        "8",
        "50",
        100,
        false,
        false,
        "2026-10-29T00:00:01.000Z",
    );
    bind(&mut b);
    confirm(&mut b);
    activate(&mut b);
    let spec = spec();
    let parameters = &spec["parameters"];
    reserve(&mut b, "reserve", "a", "1", "2", spec.clone());
    let mapping = json!({"parameters":parameters,"businessKey":source::business_key(parameters).unwrap(),
        "providerIdempotencyKey":source::idempotency_key(parameters).unwrap(),"sourceFence":"1"});
    assert_eq!(
        admit(
            &mut b,
            "admit",
            "attempt",
            "EXECUTE",
            "run:0",
            ("2", "0"),
            mapping.clone()
        )["status"],
        "COMMITTED"
    );
    let grant = b.send_grant(&ctx(&b), "attempt").unwrap();
    let mut source = source::SyntheticSource::open(&dir.path().join("source.db")).unwrap();
    source.register_approved_fixture(parameters).unwrap();
    source.inject_drop_next_reply();
    let mut d = egress::Egress::open(&dir.path().join("d.db"), 1, true).unwrap();
    let lost = d
        .dispatch(
            &grant,
            &mapping,
            &BAuthority {
                store: &b,
                context: ctx(&b),
            },
            &mut ActualSource(&mut source),
            None,
        )
        .unwrap();
    assert_eq!(
        observe(&mut b, "lost-observation", "attempt", lost.clone())["result"]["effectKnowledge"],
        "POSSIBLE"
    );
    call(
        &mut b,
        "stop",
        "SetRunMode",
        json!({"bindingRef":r("run:0"),"mode":"STOP","reason":"original run stopped"}),
        binding_versions("2"),
    );
    assert!(b.recheck_send(&ctx(&b), &grant).is_err());
    assert_eq!(
        d.dispatch(
            &grant,
            &mapping,
            &BAuthority {
                store: &b,
                context: ctx(&b)
            },
            &mut ActualSource(&mut source),
            None
        )
        .unwrap(),
        lost
    );
    let mut v = versions();
    v["action"] = json!({"ref":r("a"),"revision":"2"});
    v["obligation"] = json!({"ref":r("owner:w"),"revision":"0"});
    v["allocation"] = json!({"ref":r("w:QUERY:TEST_QUERY_UNITS"),"revision":"0"});
    let mut owner = ctx(&b);
    owner.principal = "owner".into();
    owner.now = "2026-10-29T00:00:01.000Z".into();
    let recovery=b.submit(&wire("recover","BindRecovery",json!({"actionRef":r("a"),"obligationRef":r("owner:w"),"queryContractRef":r("synthetic.purchase.query.1"),
        "queryParameters":{"sourceAccountRef":spec["sourceAccountRef"],"businessConflictRef":spec["businessConflictRef"]},
        "resourceAllocationRef":r("w:QUERY:TEST_QUERY_UNITS"),"environmentQualificationRef":r("receipt")}),v),&owner,None).unwrap();
    assert_eq!(recovery["status"], "COMMITTED", "{recovery}");
    let recovery_id = recovery["result"]["recoveryBindingRef"]["objectId"]
        .as_str()
        .unwrap();
    let query = json!({"businessKey":source::business_key(parameters).unwrap()});
    assert_eq!(
        admit(
            &mut b,
            "admit-query",
            "query-attempt",
            "QUERY",
            recovery_id,
            ("0", "2"),
            query.clone()
        )["status"],
        "COMMITTED"
    );
    let q = b.send_grant(&ctx(&b), "query-attempt").unwrap();
    let observed = d
        .dispatch(
            &q,
            &query,
            &BAuthority {
                store: &b,
                context: ctx(&b),
            },
            &mut ActualSource(&mut source),
            None,
        )
        .unwrap();
    assert_eq!(
        observe(&mut b, "source-confirmed", "query-attempt", observed)["result"]["effectKnowledge"],
        "CONFIRMED"
    );
    assert_eq!(source.oracle().unwrap()["receivedRequests"], 1);
    assert_eq!(source.oracle().unwrap()["uniqueBusinessEffects"], 1);
    assert_eq!(
        b.allocation_snapshot(&ctx(&b), "w:PURCHASE:TEST_CNY_FEN")
            .unwrap()["outstanding"],
        "8"
    );
    assert_eq!(
        b.allocation_snapshot(&ctx(&b), "w:QUERY:TEST_QUERY_UNITS")
            .unwrap()["outstanding"],
        "1"
    );
    let mut meter = ctx(&b);
    meter.verified_evidence.insert("final-bill".into());
    let usage = json!({"meterAuthority":r("synthetic-source-meter"),"accountRef":r("synthetic-account"),"resourceDimension":"PURCHASE","unit":"TEST_CNY_FEN",
        "billableInvocationRef":r("a:PURCHASE:TEST_CNY_FEN"),"streamId":"invoice","recordId":"invoice-1","revision":"1","mode":"CUMULATIVE","amount":"8","finalFlag":true,"evidenceRef":r("final-bill")});
    meter
        .meter_observations
        .insert("final-bill".into(), usage.clone());
    assert_eq!(
        b.submit(
            &wire("final-usage", "RecordUsage", usage, versions()),
            &meter,
            None
        )
        .unwrap()["status"],
        "COMMITTED"
    );
    let budget = b
        .allocation_snapshot(&ctx(&b), "w:PURCHASE:TEST_CNY_FEN")
        .unwrap();
    assert_eq!(budget["charged"], "8");
    assert_eq!(budget["outstanding"], "0");
    // Query fee remains independently pending until its own final meter observation.
    assert_eq!(
        b.allocation_snapshot(&ctx(&b), "w:QUERY:TEST_QUERY_UNITS")
            .unwrap()["outstanding"],
        "1"
    );
    // Keep an admitted, unsent second QUERY active so handoff assertions cannot
    // pass merely because the first QUERY was already terminal.
    owner.now = "2026-10-29T00:00:02.000Z".into();
    let mut polling_versions = versions();
    polling_versions["recoveryBinding"] = json!({"ref":r(recovery_id),"revision":"0"});
    assert_eq!(
        b.submit(
            &wire(
                "second-poll",
                "QueryOriginal",
                json!({"recoveryBindingRef":r(recovery_id),"queryRequestId":"second-poll"}),
                polling_versions
            ),
            &owner,
            None
        )
        .unwrap()["status"],
        "COMMITTED"
    );
    assert_eq!(
        admit(
            &mut b,
            "second-query-admit",
            "active-query",
            "QUERY",
            recovery_id,
            ("1", "3"),
            query.clone()
        )["status"],
        "COMMITTED"
    );
    let q = b.send_grant(&ctx(&b), "active-query").unwrap();
    assert!(
        b.recheck_send(&ctx(&b), &q).is_ok(),
        "pre-handoff QUERY must actually hold send authority"
    );
    // A real, consistent pre-handoff snapshot is downgraded to the earlier draft shape.
    // Reopening must fence old query bindings without deleting their held query fee.
    let upgrade_snapshot = dir.path().join("pre-fence-draft.db");
    let mut backup_operator = ctx(&b);
    backup_operator
        .permissions
        .insert("operations.backup".into());
    b.snapshot_for_recovery(&backup_operator, &upgrade_snapshot)
        .unwrap();
    let old = rusqlite::Connection::open(&upgrade_snapshot).unwrap();
    old.execute_batch("ALTER TABLE recovery_bindings DROP COLUMN fenced")
        .unwrap();
    drop(old);
    assert_eq!(
        Store::open(&upgrade_snapshot).err().unwrap(),
        "AUTHORITY_INSTALLATION_ALREADY_ACTIVE"
    );
    let mut transfer = ctx(&b);
    transfer.principal = "owner".into();
    transfer.permissions.insert("obligation.transfer".into());
    transfer.active_principals.insert("new-owner".into());
    transfer.verified_evidence.insert("accepted-handoff".into());
    transfer.accepted_transfers.insert(
        "accepted-handoff".into(),
        TransferAcceptance {
            receiver: "new-owner".into(),
            obligation_id: "owner:w".into(),
            obligation_revision: 0,
            not_after: "2026-10-30T00:00:00.000Z".into(),
            scope_permitted: true,
        },
    );
    let mut tv = versions();
    tv["obligation"] = json!({"ref":r("owner:w"),"revision":"0"});
    assert_eq!(
        b.submit(
            &wire(
                "handoff",
                "TransferObligation",
                json!({"obligationRef":r("owner:w"),"receiverAcceptanceRef":r("accepted-handoff")}),
                tv
            ),
            &transfer,
            None
        )
        .unwrap()["status"],
        "COMMITTED"
    );
    let mut current = ctx(&b);
    current.active_principals.insert("new-owner".into());
    assert!(
        b.recheck_send(&current, &q).is_err(),
        "old recovery binding must lose new-send authority after responsibility handoff"
    );
    transfer.principal = "new-owner".into();
    transfer.verified_evidence.insert("accepted-return".into());
    transfer.accepted_transfers.insert(
        "accepted-return".into(),
        TransferAcceptance {
            receiver: "owner".into(),
            obligation_id: "owner:w".into(),
            obligation_revision: 1,
            not_after: "2026-10-30T00:00:00.000Z".into(),
            scope_permitted: true,
        },
    );
    let mut rv = versions();
    rv["obligation"] = json!({"ref":r("owner:w"),"revision":"1"});
    assert_eq!(
        b.submit(
            &wire(
                "handoff-back",
                "TransferObligation",
                json!({"obligationRef":r("owner:w"),"receiverAcceptanceRef":r("accepted-return")}),
                rv
            ),
            &transfer,
            None
        )
        .unwrap()["status"],
        "COMMITTED"
    );
    assert!(
        b.recheck_send(&current, &q).is_err(),
        "returning responsibility must not reactivate an old recovery binding"
    );
    drop(b);
    let migrated = Store::open(&upgrade_snapshot).unwrap();
    assert!(migrated.recheck_send(&ctx(&migrated), &q).is_err());
    assert_eq!(
        migrated
            .allocation_snapshot(&ctx(&migrated), "w:QUERY:TEST_QUERY_UNITS")
            .unwrap()["outstanding"],
        "2"
    );
    drop(migrated);
}

#[test]
fn old_b_snapshot_with_missing_action_uses_incident_query_without_fabricating_action() {
    let (dir, mut b) = fresh();
    let snapshot = dir.path().join("old-b-snapshot.db");
    let mut operator = ctx(&b);
    operator.permissions.insert("operations.backup".into());
    b.snapshot_for_recovery(&operator, &snapshot).unwrap();
    bind(&mut b);
    confirm(&mut b);
    activate(&mut b);
    let s = spec();
    let p = &s["parameters"];
    reserve(&mut b, "reserve", "a", "1", "2", s.clone());
    let mapping = json!({"parameters":p,"businessKey":source::business_key(p).unwrap(),"providerIdempotencyKey":source::idempotency_key(p).unwrap(),"sourceFence":"1"});
    admit(
        &mut b,
        "admit",
        "old-attempt",
        "EXECUTE",
        "run:0",
        ("2", "0"),
        mapping.clone(),
    );
    let grant = b.send_grant(&ctx(&b), "old-attempt").unwrap();
    let mut source = source::SyntheticSource::open(&dir.path().join("source.db")).unwrap();
    source.register_approved_fixture(p).unwrap();
    source.inject_drop_next_reply();
    let mut d = egress::Egress::open(&dir.path().join("old-d.db"), 1, true).unwrap();
    let lost = d
        .dispatch(
            &grant,
            &mapping,
            &BAuthority {
                store: &b,
                context: ctx(&b),
            },
            &mut ActualSource(&mut source),
            None,
        )
        .unwrap();
    assert_eq!(lost["knowledge"], "POSSIBLE");
    drop(d);
    drop(b);
    let mut b = Store::open(&snapshot).unwrap();
    let mut operator = ctx(&b);
    operator.permissions.extend(
        [
            "incident.open",
            "incident.query",
            "incident.admit",
            "incident.observe",
        ]
        .map(str::to_owned),
    );
    let mut v = versions();
    v["domain"]["revision"] = b.domain_snapshot(&operator).unwrap()["revision"].clone();
    assert_eq!(
        b.domain_snapshot(&operator).unwrap()["mode"],
        "RECOVERY_ONLY"
    );
    assert_eq!(b.recovery_counts(&operator).unwrap()["actions"], 0);
    let scope = "synthetic-account:PURCHASE_SUBMIT";
    let window =
        json!({"notBefore":"2026-10-29T00:00:00.000Z","notAfter":"2026-10-30T00:00:00.000Z"});
    let opened=b.submit(&wire("open-incident","OpenRecoveryIncident",json!({"effectScopes":[scope],"timeWindow":window,"missingEvidenceRefs":[r("lost-d-journal")],"manifestRefs":[],"ownerRef":r("owner")}),v.clone()),&operator,None).unwrap();
    assert_eq!(opened["status"], "COMMITTED", "{opened}");
    let inc = opened["result"]["incidentRef"].clone();
    let mut owner = operator.clone();
    owner.principal = "owner".into();
    owner
        .environment_receipts
        .get_mut("receipt")
        .unwrap()
        .not_after = "2026-10-29T00:00:05.000Z".into();
    let mut bv = v.clone();
    bv["incident"] = json!({"ref":inc,"revision":"0"});
    bv["allocation"] = json!({"ref":r("w:QUERY:TEST_QUERY_UNITS"),"revision":"0"});
    let query_parameters =
        json!({"sourceAccountRef":r("synthetic-account"),"sourceScope":scope,"timeWindow":window});
    let bound=b.submit(&wire("bind-incident","BindIncidentRecovery",json!({"incidentRef":inc,"sourceScope":scope,"queryContractRef":r("synthetic.purchase.incident-query.1"),"queryParameters":query_parameters,
        "allocationRef":r("w:QUERY:TEST_QUERY_UNITS"),"environmentQualificationRef":r("receipt")}),bv),&owner,None).unwrap();
    assert_eq!(bound["status"], "COMMITTED", "{bound}");
    let binding = bound["result"]["incidentRecoveryBindingRef"].clone();
    let query =
        json!({"sourceScope":scope,"sourceAccountRef":r("synthetic-account"),"timeWindow":window});
    operator
        .mapped_requests
        .insert("incident-mapping".into(), query.clone());
    let mut av = v.clone();
    av["incident"] = json!({"ref":inc,"revision":"0"});
    av["recoveryBinding"] = json!({"ref":binding,"revision":"0"});
    let admitted=b.submit(&wire("admit-incident","AdmitIncidentQuery",json!({"incidentRecoveryBindingRef":binding,"attemptId":"incident-query-attempt","mappedQueryRef":r("incident-mapping")}),av),&operator,None).unwrap();
    assert_eq!(admitted["status"], "COMMITTED", "{admitted}");
    let g = b.send_grant(&operator, "incident-query-attempt").unwrap();
    assert_eq!(g.purpose, "QUERY");
    assert_eq!(g.subject_id, inc["objectId"]);
    let mut forbidden = g.clone();
    forbidden.purpose = "EXECUTE".into();
    assert!(b.recheck_send(&operator, &forbidden).is_err());
    let mut d =
        egress::Egress::open(&dir.path().join("new-d-without-journal.db"), 1, true).unwrap();
    let observation = d
        .dispatch(
            &g,
            &query,
            &BAuthority {
                store: &b,
                context: operator.clone(),
            },
            &mut ActualSource(&mut source),
            None,
        )
        .unwrap();
    assert_eq!(
        observation["rawResponse"]["orders"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
    let observation_id = observation["observationId"].as_str().unwrap().to_string();
    operator
        .source_observations
        .insert(observation_id.clone(), observation);
    operator.now = "2026-10-29T00:00:06.000Z".into();
    operator.active_principals.remove("owner");
    assert!(b.recheck_send(&operator, &g).is_err());
    let observed=b.submit(&wire("observe-incident","ObserveIncident",json!({"incidentRecoveryBindingRef":binding,"attemptRef":r("incident-query-attempt"),"sourceObservationRef":r(&observation_id)}),v),&operator,None).unwrap();
    assert_eq!(
        observed["status"], "COMMITTED",
        "trusted late observation must survive retired/expired execution authority: {observed}"
    );
    assert_eq!(
        b.recovery_counts(&operator).unwrap(),
        json!({"actions":0,"incidents":1,"reconciliations":1,"quarantines":1})
    );
    assert_eq!(source.oracle().unwrap()["uniqueBusinessEffects"], 1);
    assert_eq!(source.oracle().unwrap()["receivedRequests"], 1);
}

#[test]
fn incident_query_budget_requires_query_dimension_and_current_live_responsibility() {
    for (dimension, incident_owner, active, expected) in [
        ("OTHER", "owner", true, "INVALID_CONTRACT"),
        ("QUERY", "owner", false, "DENIED"),
        ("QUERY", "other-owner", true, "DENIED"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut b = Store::open(&dir.path().join("b.db")).unwrap();
        b.bootstrap_development("t", "d", "scope", dimension, "TEST_QUERY_UNITS", 10)
            .unwrap();
        let resource = json!({"dimension":dimension,"unit":"TEST_QUERY_UNITS","amount":"10"});
        let mut v = versions();
        v["resourceScope"] = json!({"ref":r("scope"),"revision":"0"});
        let c = wire(
            "grant-query",
            "GrantRootResources",
            json!({"grantId":"g","resourceScopeRef":r("scope"),"beneficiaryRef":r("owner"),"resources":[resource],"purpose":"test-work","approvalRef":r("approval"),"expiresAt":"2026-10-30T00:00:00.000Z"}),
            v,
        );
        assert_eq!(
            b.submit(&c, &with_approval(context(&b), &c, "approvalRef"), None)
                .unwrap()["status"],
            "COMMITTED"
        );
        let mut co = contract("10");
        co["resourceLimits"] = json!([resource]);
        assert_eq!(
            call(
                &mut b,
                "accept-query",
                "AcceptWork",
                json!({"workId":"w","contract":co,"rootAllocationRefs":[r("g")],"inputRefs":[]}),
                versions()
            )["status"],
            "COMMITTED"
        );
        let mut owner = ctx(&b);
        owner.principal = incident_owner.into();
        owner.active_principals.insert(incident_owner.into());
        owner
            .permissions
            .extend(["incident.open".into(), "incident.query".into()]);
        let scope = "synthetic-account:PURCHASE_SUBMIT";
        let window =
            json!({"notBefore":"2026-10-29T00:00:00.000Z","notAfter":"2026-10-30T00:00:00.000Z"});
        let opened=b.submit(&wire("open","OpenRecoveryIncident",json!({"effectScopes":[scope],"timeWindow":window,"missingEvidenceRefs":[],"manifestRefs":[],"ownerRef":r(incident_owner)}),versions()),&owner,None).unwrap();
        assert_eq!(opened["status"], "COMMITTED");
        if !active {
            owner.active_principals.remove(incident_owner);
        }
        let inc = &opened["result"]["incidentRef"];
        let allocation = protocol::object_id("allocation", &["w", dimension, "TEST_QUERY_UNITS"]);
        let mut v = versions();
        v["incident"] = json!({"ref":inc,"revision":"0"});
        v["allocation"] = json!({"ref":r(&allocation),"revision":"0"});
        let bound=b.submit(&wire("bind","BindIncidentRecovery",json!({"incidentRef":inc,"sourceScope":scope,"queryContractRef":r("synthetic.purchase.incident-query.1"),"queryParameters":{"sourceAccountRef":r("synthetic-account"),"sourceScope":scope,"timeWindow":window},"allocationRef":r(&allocation),"environmentQualificationRef":r("receipt")}),v),&owner,None).unwrap();
        assert_eq!(bound["error"]["code"], expected, "{bound}");
        assert_eq!(
            b.allocation_snapshot(&ctx(&b), &allocation).unwrap()["outstanding"],
            "0"
        );
    }
}

#[test]
fn d6_combined_rollback_corrupt_journal_live_sender_and_independent_source() {
    for manifest_kind in ["complete", "missing-link", "missing-manifest"] {
        let (dir, mut b) = fresh();
        let snapshot = dir.path().join("before-actions.db");
        let mut operator = ctx(&b);
        operator.permissions.insert("operations.backup".into());
        b.snapshot_for_recovery(&operator, &snapshot).unwrap();
        bind(&mut b);
        confirm(&mut b);
        activate(&mut b);
        let first = spec();
        assert_eq!(
            reserve(&mut b, "reserve-a", "a", "1", "2", first.clone())["status"],
            "COMMITTED"
        );
        let mut second = spec();
        second["parameters"]["requisitionId"] = json!("delayed-req");
        second["businessConflictRef"]["requisitionId"] = json!("delayed-req");
        second["occurrenceRef"] = r("occurrence-2");
        second["parametersDigest"] =
            protocol::typed_digest("ACTION_PARAMETERS", &second["parameters"]).unwrap();
        assert_eq!(
            reserve(
                &mut b,
                "reserve-delayed",
                "delayed",
                "2",
                "2",
                second.clone()
            )["status"],
            "COMMITTED"
        );
        let mapping = |s: &Value| json!({"parameters":s["parameters"],"businessKey":source::business_key(&s["parameters"]).unwrap(),"providerIdempotencyKey":source::idempotency_key(&s["parameters"]).unwrap(),"sourceFence":"1"});
        let m1 = mapping(&first);
        let m2 = mapping(&second);
        assert_eq!(
            admit(
                &mut b,
                "admit-first",
                "first-attempt",
                "EXECUTE",
                "run:0",
                ("2", "0"),
                m1.clone()
            )["status"],
            "COMMITTED"
        );
        let original = b.send_grant(&ctx(&b), "first-attempt").unwrap();
        let mut c = ctx(&b);
        c.mapped_requests.insert("mapping".into(), m2.clone());
        let mut v = binding_versions("2");
        v["action"] = json!({"ref":r("delayed"),"revision":"0"});
        assert_eq!(b.submit(&wire("admit-delayed","AdmitAttempt",json!({"actionRef":r("delayed"),"attemptId":"delayed-attempt","purpose":"EXECUTE","mappedRequestRef":r("mapping"),"bindingRef":r("run:0"),"previousAttemptRefs":[],"retryProofRefs":[]}),v),&c,None).unwrap()["status"],"COMMITTED");
        let delayed = b.send_grant(&c, "delayed-attempt").unwrap();
        let mut source =
            process_source::IndependentSource::start(&dir.path().join("independent-source.db"));
        for s in [&first, &second] {
            source
                .call(json!({"op":"register","parameters":s["parameters"]}))
                .unwrap();
        }
        let d_path = dir.path().join("live-d.db");
        let mut old_d = process_egress::IndependentD::fresh(&d_path);
        assert!(
            old_d
                .dispatch(
                    &original,
                    &m1,
                    &BAuthority {
                        store: &b,
                        context: ctx(&b)
                    },
                    &mut source,
                    Some("before_spool")
                )
                .is_err()
        );
        let held = old_d
            .hold_transport(
                &delayed,
                &m2,
                &BAuthority {
                    store: &b,
                    context: ctx(&b),
                },
            )
            .unwrap();
        assert!(old_d.is_alive());
        let journal_copy = dir.path().join("journal-before-corruption.db");
        rusqlite::Connection::open(&d_path)
            .unwrap()
            .execute("VACUUM INTO ?1", [journal_copy.to_str().unwrap()])
            .unwrap();
        let damaged = dir.path().join("damaged-d.db");
        std::fs::copy(&journal_copy, &damaged).unwrap();
        std::fs::write(
            &damaged,
            b"D6 deliberate invalid SQLite header; original journal preserved",
        )
        .unwrap();
        let manifest = dir.path().join("independent-recovery-manifest.json");
        if manifest_kind != "missing-manifest" {
            let sender = old_d.identity();
            let entries = if manifest_kind == "complete" {
                json!([{"originalIdentityRef":r("a"),"actionSpec":first},{"originalIdentityRef":r("delayed"),"actionSpec":second}])
            } else {
                json!([{"originalIdentityRef":r("a"),"actionSpec":first}])
            };
            std::fs::write(&manifest,canonical(&json!({"version":"incident-proof-1","tenantId":"t","authorityDomain":"d","sourceAccount":"synthetic-account","effectScope":"synthetic-account:PURCHASE_SUBMIT","timeWindow":{"notBefore":"2026-10-29T00:00:00.000Z","notAfter":"2026-10-30T00:00:00.000Z"},"senders":[{"pid":sender["pid"],"instanceNonce":sender["instanceNonce"],"sourceFence":"1"}],"entries":entries})).unwrap()).unwrap();
        }
        let pinned_manifest = if manifest.exists() {
            protocol::hash_bytes(&std::fs::read(&manifest).unwrap())
        } else {
            String::new()
        };
        drop(b);
        let b_exit =
            process_authority::kill_loaded_authority(&dir.path().join("b.db"), dir.path(), 2);
        assert!(old_d.is_alive());
        assert!(source.child.try_wait().unwrap().is_none());
        assert!(b_exit["waitCompleted"].as_bool().unwrap());
        let mut b = Store::open(&snapshot).unwrap();
        let mut operator = ctx(&b);
        operator.permissions.extend(
            [
                "incident.open",
                "incident.query",
                "incident.admit",
                "incident.observe",
                "incident.reconcile",
            ]
            .map(str::to_owned),
        );
        assert_eq!(
            b.domain_snapshot(&operator).unwrap()["mode"],
            "RECOVERY_ONLY"
        );
        assert_eq!(b.recovery_counts(&operator).unwrap()["actions"], 0);
        assert!(b.recheck_send(&operator, &delayed).is_err());
        assert!(egress::Egress::open(&damaged, 2, false).is_err());
        source
            .call(json!({"op":"close-admission","fence":"2"}))
            .unwrap();
        let late = old_d.release_transport(&held, &mut source).unwrap();
        assert_eq!(late["rawResponse"]["error"], "SOURCE_FENCED");
        assert_eq!(
            source.call(json!({"op":"oracle"})).unwrap()["uniqueBusinessEffects"],
            1
        );
        let (mut d, old_exit) =
            old_d.restart_with_receipt(&dir.path().join("recovery-query-only.db"), 2);
        assert!(egress::Egress::open(&damaged, 2, true).is_err());
        let mut v = versions();
        v["domain"]["revision"] = b.domain_snapshot(&operator).unwrap()["revision"].clone();
        let scope = "synthetic-account:PURCHASE_SUBMIT";
        let window =
            json!({"notBefore":"2026-10-29T00:00:00.000Z","notAfter":"2026-10-30T00:00:00.000Z"});
        let opened=b.submit(&wire("incident","OpenRecoveryIncident",json!({"effectScopes":[scope],"timeWindow":window,"missingEvidenceRefs":[r("corrupted-journal")],"manifestRefs":if manifest.exists(){json!([r("external-manifest")])}else{json!([])},"ownerRef":r("owner")}),v.clone()),&operator,None).unwrap();
        assert_eq!(opened["status"], "COMMITTED", "{opened}");
        let inc = opened["result"]["incidentRef"].clone();
        let mut owner = operator.clone();
        owner.principal = "owner".into();
        owner.sender_fence = 2;
        let mut bv = v.clone();
        bv["incident"] = json!({"ref":inc,"revision":"0"});
        bv["allocation"] = json!({"ref":r("w:QUERY:TEST_QUERY_UNITS"),"revision":"0"});
        let bound=b.submit(&wire("incident-bind","BindIncidentRecovery",json!({"incidentRef":inc,"sourceScope":scope,"queryContractRef":r("synthetic.purchase.incident-query.1"),"queryParameters":{"sourceAccountRef":r("synthetic-account"),"sourceScope":scope,"timeWindow":window},"allocationRef":r("w:QUERY:TEST_QUERY_UNITS"),"environmentQualificationRef":r("receipt")}),bv),&owner,None).unwrap();
        assert_eq!(bound["status"], "COMMITTED", "{bound}");
        let binding = bound["result"]["incidentRecoveryBindingRef"].clone();
        let query = json!({"sourceScope":scope,"sourceAccountRef":r("synthetic-account"),"timeWindow":window});
        owner
            .mapped_requests
            .insert("incident-mapping".into(), query.clone());
        let mut av = v.clone();
        av["incident"] = json!({"ref":inc,"revision":"0"});
        av["recoveryBinding"] = json!({"ref":binding,"revision":"0"});
        let admitted=b.submit(&wire("incident-admit","AdmitIncidentQuery",json!({"incidentRecoveryBindingRef":binding,"attemptId":"incident-query","mappedQueryRef":r("incident-mapping")}),av),&owner,None).unwrap();
        assert_eq!(admitted["status"], "COMMITTED", "{admitted}");
        let grant = b.send_grant(&owner, "incident-query").unwrap();
        assert_eq!(grant.purpose, "QUERY");
        let observation = d
            .dispatch(
                &grant,
                &query,
                &BAuthority {
                    store: &b,
                    context: owner.clone(),
                },
                &mut source,
                None,
            )
            .unwrap();
        assert_eq!(
            observation["rawResponse"]["orders"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let observation_id = observation["observationId"].as_str().unwrap().to_string();
        owner
            .source_observations
            .insert(observation_id.clone(), observation);
        assert_eq!(b.submit(&wire("incident-observe","ObserveIncident",json!({"incidentRecoveryBindingRef":binding,"attemptRef":r("incident-query"),"sourceObservationRef":r(&observation_id)}),v.clone()),&owner,None).unwrap()["status"],"COMMITTED");
        let mut release_versions = v.clone();
        release_versions["incident"] = json!({"ref":inc,"revision":"0"});
        let release=b.submit(&wire("unproven-release","RecordIncidentReconciliation",json!({"incidentRef":inc,"sourceWitnessRefs":[r(&observation_id)],"provenLinks":[],"remainingScopes":[]}),release_versions),&owner,None).unwrap();
        assert_eq!(release["error"]["code"], "EVIDENCE_REQUIRED");
        let counts = b.recovery_counts(&operator).unwrap();
        assert_eq!(
            counts,
            json!({"actions":0,"incidents":1,"reconciliations":1,"quarantines":1})
        );
        let mut new_versions = v.clone();
        new_versions["work"] = json!({"ref":r("w"),"revision":"1"});
        new_versions["contract"] = json!({"ref":r("contract:w:0"),"revision":"0"});
        let new_write=b.submit(&wire("new-execution-after-rollback","BindRun",json!({"workRef":r("w"),"runId":"new-run","deploymentRef":r("synthetic-deployment"),"scope":{"allowedRefs":[],"purposes":[]},"capabilityRequirements":[],"executionIntent":{"kind":"START"}}),new_versions),&operator,None).unwrap();
        assert_eq!(new_write["status"], "REJECTED");
        let source_bills=source.call(json!({"op":"bills","businessKey":source::business_key(&first["parameters"]).unwrap()})).unwrap();
        let oracle = source.call(json!({"op":"oracle"})).unwrap();
        assert_eq!(
            oracle,
            json!({"receivedRequests":2,"uniqueBusinessEffects":1,"queryCalls":1,"idempotencyHits":0})
        );
        println!(
            "D6_COMBINED_TRACE {}",
            json!({"manifest":manifest_kind,"bMode":"RECOVERY_ONLY","counts":counts,"source":oracle,"sourcePid":source.child.id(),"sourceBills":source_bills,"newWrite":new_write["status"],"lateTransport":late,"oldSenderHeldAtTransport":true,"damagedJournalRejected":true,"queryPurpose":grant.purpose,"release":"EVIDENCE_REQUIRED","identityReconstructed":false,"remainingScopes":[scope],"modelTransitions":["T1-reserve","T2-admit","T3-consume-opportunity","source-commit-lost-reply","B-old-snapshot","D-journal-loss","independently-fence-old-sender","open-incident-without-action","query-incident-scope"]})
        );
        let exit_path = dir.path().join("old-sender-exit.json");
        std::fs::write(&exit_path, canonical(&old_exit).unwrap()).unwrap();
        let registration = crate::recovery_registration(
            &dir.path().join("independent-source.db"),
            &manifest,
            &pinned_manifest,
            &exit_path,
        );
        owner.permissions.insert("incident.prove".into());
        let proof = agentos_kernel::recovery_proof::verify_registered(&registration, &owner);
        if manifest_kind == "complete" {
            owner
                .recovery_proofs
                .insert("registered-proof".into(), proof.unwrap());
            let mut pv = v.clone();
            pv["incident"] = json!({"ref":inc,"revision":"0"});
            let links = json!([{"sourceWitnessRef":r("registered-proof"),"originalIdentityRef":r("a"),"identityDigest":protocol::typed_digest("ACTION_SPEC",&first).unwrap()},{"sourceWitnessRef":r("registered-proof"),"originalIdentityRef":r("delayed"),"identityDigest":protocol::typed_digest("ACTION_SPEC",&second).unwrap()}]);
            let command = wire(
                "verified-complete-reconciliation",
                "RecordIncidentReconciliation",
                json!({"incidentRef":inc,"sourceWitnessRefs":[r("registered-proof")],"provenLinks":links,"remainingScopes":[]}),
                pv,
            );
            let committed = b.submit(&command, &owner, None).unwrap();
            assert_eq!(committed["status"], "COMMITTED", "{committed}");
            assert_eq!(b.submit(&command, &owner, None).unwrap(), committed);
            let counts = b.recovery_counts(&operator).unwrap();
            assert_eq!(counts["actions"], 0);
            assert_eq!(counts["quarantines"], 0);
            let purchase = b
                .allocation_snapshot(&operator, "w:PURCHASE:TEST_CNY_FEN")
                .unwrap();
            assert_eq!(purchase["charged"], "8");
            let query = b
                .allocation_snapshot(&operator, "w:QUERY:TEST_QUERY_UNITS")
                .unwrap();
            assert_eq!(query["outstanding"], "1");
            assert_eq!(
                b.domain_snapshot(&operator).unwrap()["mode"],
                "RECOVERY_ONLY"
            );
            println!(
                "RECOVERY_PROOF_TRACE {}",
                json!({"case":"A59-complete-combined","mode":"RECOVERY_ONLY","actions":0,"quarantines":0,"purchaseCharged":"8","queryOutstanding":"1","source":source.call(json!({"op":"oracle"})).unwrap(),"originalReplayed":true})
            );
        } else {
            assert!(proof.is_err());
            println!(
                "RECOVERY_PROOF_TRACE {}",
                json!({"case":manifest_kind,"quarantines":b.recovery_counts(&operator).unwrap()["quarantines"],"proofDenied":true})
            );
        }
    }
}

fn recovery_registration(
    source: &std::path::Path,
    manifest: &std::path::Path,
    digest: &str,
    exit: &std::path::Path,
) -> agentos_kernel::recovery_proof::SourceRegistration {
    serde_json::from_value(json!({"sourceDatabase":source,"manifestPath":manifest,"manifestSha256":digest,"exitReceipts":[{"path":exit,"sha256":protocol::hash_bytes(&std::fs::read(exit).unwrap())}]})).unwrap()
}
#[test]
fn shared_q_source_gate_and_original_d_journal_preserve_b_action_and_lost_effect_reply() {
    use agentos_kernel::{shared_authority::*, shared_egress::SharedTransport, shared_protocol::*};
    let (dir, mut b) = fresh_with_shared(true, "8", "50", 100, false, true);
    let qsecret = [31; 32];
    let ssecret = [32; 32];
    let pending = SharedPin {
        issuer: "q".into(),
        installation_id: "".into(),
        public_key: agentos_kernel::federation_messages::hex(
            &ed25519_dalek::SigningKey::from_bytes(&qsecret)
                .verifying_key()
                .to_bytes(),
        ),
    };
    let conf = |issuer: &str, secret: [u8; 32]| SharedConfiguration {
        issuer: issuer.into(),
        tenant: "t".into(),
        scope: "synthetic-procurement-v1".into(),
        account: "p3-test-account".into(),
        secret,
    };
    let mut source = ConditionalSource::open(
        &dir.path().join("shared-source.db"),
        conf("s", ssecret),
        pending,
        true,
    )
    .unwrap();
    let mut q = ClaimAuthority::open(
        &dir.path().join("q.db"),
        conf("q", qsecret),
        source.pin(),
        true,
    )
    .unwrap();
    source.enroll_q(q.pin()).unwrap();
    let profile = json!({"scopeId":"shared-procurement","effectScope":"synthetic-account:PURCHASE_SUBMIT","businessScope":"synthetic-procurement-v1","sourceAccount":"p3-test-account","q":q.pin(),"source":source.pin(),"qualification":"DEV_BOUNDED"});
    let mut c = ctx(&b);
    c.permissions.extend([
        "shared.scope.register".into(),
        "shared.claim.read".into(),
        "shared.claim.adopt".into(),
    ]);
    c.verified_evidence.insert("shared-scope".into());
    c.approved_payloads.insert(
        "shared-scope".into(),
        protocol::hash_bytes(&canonical(&profile).unwrap()),
    );
    b.register_shared_scope(&c, &profile).unwrap();
    bind(&mut b);
    confirm(&mut b);
    activate(&mut b);
    let s = spec();
    reserve(&mut b, "reserve", "a", "1", "2", s.clone());
    let now = c.now.clone();
    let old_mapping = json!({"parameters":s["parameters"],"businessKey":source::business_key(&s["parameters"]).unwrap(),"providerIdempotencyKey":source::idempotency_key(&s["parameters"]).unwrap(),"sourceFence":"1"});
    assert_eq!(
        admit(
            &mut b,
            "no-shared",
            "try-before-shared",
            "EXECUTE",
            "run:0",
            ("2", "0"),
            old_mapping
        )["error"]["code"],
        "SHARED_CLAIM_REQUIRED"
    );
    let intent = b.shared_action_intent(&c, "a").unwrap();
    source
        .register_fixture(&intent.identity, &intent.parameters)
        .unwrap();
    let receipt = q.acquire("d", "acquire", &intent, &now, None).unwrap();
    let proof = source
        .install("gate-admin", "install", &receipt, None)
        .unwrap();
    let active = q
        .observe("source-verifier", "observe", &proof, &now, None)
        .unwrap();
    b.adopt_shared_claim(&c, "a", &active, &proof).unwrap();
    let permit = q.permit(&active.body.claim_id, &now).unwrap();
    c.source_observations.insert(
        "shared-permit:a".into(),
        serde_json::to_value(&permit).unwrap(),
    );
    let mapping = mapped_request(&permit.body).unwrap();
    c.mapped_requests.insert("mapped".into(), mapping.clone());
    let mut v = versions();
    v["action"] = json!({"ref":r("a"),"revision":"0"});
    v["binding"] = json!({"ref":r("run:0"),"revision":"2"});
    let request = wire(
        "shared-admit",
        "AdmitAttempt",
        json!({"actionRef":r("a"),"attemptId":"shared-attempt","purpose":"EXECUTE","mappedRequestRef":r("mapped"),"bindingRef":r("run:0"),"previousAttemptRefs":[],"retryProofRefs":[]}),
        v,
    );
    let admitted = b.submit(&request, &c, None).unwrap();
    assert_eq!(admitted["status"], "COMMITTED", "{admitted}");
    let grant = b.send_grant(&c, "shared-attempt").unwrap();
    let mut d = egress::Egress::open(&dir.path().join("shared-d.db"), 1, true).unwrap();
    let mut transport = SharedTransport {
        q: &q,
        source: &mut source,
        grant: grant.clone(),
        now: now.clone(),
        drop_reply_after_commit: true,
    };
    let lost = d
        .dispatch(
            &grant,
            &mapping,
            &BAuthority {
                store: &b,
                context: c.clone(),
            },
            &mut transport,
            None,
        )
        .unwrap();
    assert_eq!(lost["knowledge"], "POSSIBLE");
    assert_eq!(
        d.dispatch(
            &grant,
            &mapping,
            &BAuthority {
                store: &b,
                context: c.clone()
            },
            &mut transport,
            None
        )
        .unwrap(),
        lost
    );
    drop(transport);
    let proof = source.proof(&active.body.claim_id).unwrap();
    assert_eq!(proof.body.effect_ids.len(), 1);
    assert_eq!(proof.body.final_charge, 8);
    assert_eq!(
        source.query_original("shared-attempt").unwrap()["knowledge"],
        "CONFIRMED"
    );
    let frozen = source
        .freeze("gate-admin", "freeze", &active.body.claim_id, None)
        .unwrap();
    q.observe("source-verifier", "freeze-observation", &frozen, &now, None)
        .unwrap();
    let mut fresh = c.clone();
    fresh.source_observations.remove("shared-permit:a");
    assert!(b.recheck_send(&fresh, &grant).is_err());
    let own = b.action_snapshot(&c, "a").unwrap();
    assert_eq!(own["workRef"], r("w"));
    assert_eq!(
        b.allocation_snapshot(&c, "w:PURCHASE:TEST_CNY_FEN")
            .unwrap()["outstanding"],
        "8"
    );
    let mut meter = c.clone();
    meter.permissions.insert("shared.source.observe".into());
    let usage = b.import_shared_usage(&meter, "a", &frozen).unwrap();
    assert_eq!(b.import_shared_usage(&meter, "a", &frozen).unwrap(), usage);
    let charged = b
        .allocation_snapshot(&c, "w:PURCHASE:TEST_CNY_FEN")
        .unwrap();
    assert_eq!(charged["charged"], "8");
    assert_eq!(charged["outstanding"], "0");
}

fn round1_admit_at(b: &mut Store, c: &mut VerifiedContext, name: &str) -> Value {
    let spec = spec();
    let p = &spec["parameters"];
    c.mapped_requests.insert("mapping".into(),json!({"parameters":p,"businessKey":source::business_key(p).unwrap(),"providerIdempotencyKey":source::idempotency_key(p).unwrap(),"sourceFence":"1"}));
    b.submit(&wire(name,"AdmitAttempt",json!({"actionRef":r("a"),"attemptId":name,"purpose":"EXECUTE","mappedRequestRef":r("mapping"),"bindingRef":r("run:0"),"previousAttemptRefs":[],"retryProofRefs":[]}),json!({"domain":{"ref":r("d"),"revision":"0"},"action":{"ref":r("a"),"revision":"0"},"binding":{"ref":r("run:0"),"revision":"2"}})),c,None).unwrap()
}
fn round1_reserved(deadline: &str) -> (tempfile::TempDir, Store) {
    let (d, mut b) = fresh_with_deadline(true, "8", "50", 100, false, false, deadline);
    assert_eq!(bind(&mut b)["status"], "COMMITTED");
    assert_eq!(confirm(&mut b)["status"], "COMMITTED");
    assert_eq!(activate(&mut b)["status"], "COMMITTED");
    assert_eq!(
        reserve(&mut b, "reserve", "a", "1", "2", spec())["status"],
        "COMMITTED"
    );
    (d, b)
}
#[test]
fn round1_work_deadline_bounds_grant_and_blocks_admission_at_and_after_expiry() {
    for now in ["2026-10-29T00:00:01.000Z", "2026-10-29T00:00:02.000Z"] {
        let (d, mut b) = round1_reserved("2026-10-29T00:00:01.000Z");
        let mut c = ctx(&b);
        c.now = now.into();
        c.send_not_after = "2026-10-29T00:00:12.000Z".into();
        let result = round1_admit_at(&mut b, &mut c, "late");
        assert_eq!(result["error"]["code"], "DEADLINE_EXCEEDED", "{result}");
        assert_eq!(
            b.action_snapshot(&c, "a").unwrap()["effectKnowledge"],
            "NO_ATTEMPT"
        );
        let db = rusqlite::Connection::open(d.path().join("b.db")).unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM attempts", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
    let (_d, mut b) = round1_reserved("2026-10-29T00:00:01.000Z");
    let mut c = ctx(&b);
    let result = round1_admit_at(&mut b, &mut c, "before");
    assert_eq!(result["status"], "COMMITTED", "{result}");
    let grant = b.send_grant(&c, "before").unwrap();
    assert_eq!(grant.not_after, "2026-10-29T00:00:01.000Z");
    assert!(b.recheck_send(&c, &grant).is_ok());
    c.now = "2026-10-29T00:00:01.000Z".into();
    assert!(b.recheck_send(&c, &grant).is_err());
}
#[test]
fn round1_environment_and_delegation_bound_execute_and_recheck() {
    let (_d, mut b) = round1_reserved("2026-10-29T00:00:09.000Z");
    let mut c = ctx(&b);
    c.principal = "sender".into();
    let grant = authority::WorkAuthorization {
        principal: "sender".into(),
        owner: "owner".into(),
        work_id: "w".into(),
        contract_revision: 0,
        permissions: ["attempt.admit".into()].into(),
        not_after: "2026-10-29T00:00:02.000Z".into(),
    };
    let mut invalid = grant.clone();
    invalid.owner = "wrong".into();
    invalid.not_after = "2026-10-30T00:00:00.000Z".into();
    c.work_authorizations = vec![grant, invalid];
    c.environment_receipts.get_mut("receipt").unwrap().not_after =
        "2026-10-29T00:00:03.000Z".into();
    let result = round1_admit_at(&mut b, &mut c, "bounded");
    assert_eq!(result["status"], "COMMITTED", "{result}");
    let grant = b.send_grant(&c, "bounded").unwrap();
    assert_eq!(grant.not_after, "2026-10-29T00:00:02.000Z");
    assert!(b.recheck_send(&c, &grant).is_ok());
    c.work_authorizations.clear();
    assert!(b.recheck_send(&c, &grant).is_err());
    let (_d, mut b) = round1_reserved("2026-10-29T00:00:09.000Z");
    let mut c = ctx(&b);
    c.environment_receipts.get_mut("receipt").unwrap().not_after =
        "2026-10-29T00:00:01.000Z".into();
    assert_eq!(
        round1_admit_at(&mut b, &mut c, "env")["status"],
        "COMMITTED"
    );
    let grant = b.send_grant(&c, "env").unwrap();
    assert_eq!(grant.not_after, "2026-10-29T00:00:01.000Z");
    c.now = "2026-10-29T00:00:01.000Z".into();
    assert!(b.recheck_send(&c, &grant).is_err());
}
#[test]
fn round1_indirect_binding_action_and_native_refs_do_not_grant_write_scope() {
    let (_d, mut b) = round1_reserved("2026-10-30T00:00:00.000Z");
    let mut c = ctx(&b);
    c.principal = "other".into();
    c.permissions.extend([
        "work.read.all".into(),
        "native.admit".into(),
        "supervisor.start".into(),
    ]);
    let result = round1_admit_at(&mut b, &mut c, "other");
    assert_eq!(result["error"]["code"], "DENIED");
    let result=b.submit(&wire("other-stop","SetRunMode",json!({"bindingRef":r("run:0"),"mode":"STOP","reason":"attempt to stop another work"}),binding_versions("2")),&c,None).unwrap();
    assert_eq!(result["error"]["code"], "DENIED", "{result}");
    assert!(
        b.begin_native_operation(&c, "run:0", "other-model", "MODEL", &json!({}))
            .is_err()
    );
}

#[test]
fn round1_new_bind_activation_reservation_and_native_calls_stop_at_work_deadline() {
    for stage in ["bind", "activate", "reserve", "native"] {
        let (_d, mut b) = fresh_with_deadline(
            true,
            "8",
            "50",
            100,
            false,
            false,
            "2026-10-29T00:00:01.000Z",
        );
        if stage != "bind" {
            assert_eq!(bind(&mut b)["status"], "COMMITTED");
            assert_eq!(confirm(&mut b)["status"], "COMMITTED");
        }
        if matches!(stage, "reserve" | "native") {
            assert_eq!(activate(&mut b)["status"], "COMMITTED");
        }
        let mut c = ctx(&b);
        c.now = "2026-10-29T00:00:01.000Z".into();
        if stage == "native" {
            c.permissions.insert("native.admit".into());
            assert_eq!(
                b.begin_native_operation(&c, "run:0", "late-native", "MODEL", &json!({}))
                    .unwrap_err(),
                "DEADLINE_EXCEEDED"
            );
            continue;
        }
        let (kind, p, v) = match stage {
            "bind" => (
                "BindRun",
                json!({"workRef":r("w"),"runId":"run","deploymentRef":r("synthetic-deployment"),"scope":{"allowedRefs":[],"purposes":[]},"capabilityRequirements":[],"executionIntent":{"kind":"START"}}),
                work_versions("1"),
            ),
            "activate" => (
                "ActivateBinding",
                json!({"bindingRef":r("run:0"),"confirmationRef":r("confirmation:run:0")}),
                binding_versions("1"),
            ),
            _ => {
                let mut v = work_versions("1");
                v["binding"] = json!({"ref":r("run:0"),"revision":"2"});
                v["plan"] = json!({"ref":r("plan:w"),"revision":"1"});
                (
                    "ReserveAction",
                    json!({"actionId":"a","bindingRef":r("run:0"),"spec":spec()}),
                    v,
                )
            }
        };
        let result = b.submit(&wire("late", kind, p, v), &c, None).unwrap();
        assert_eq!(
            result["error"]["code"], "DEADLINE_EXCEEDED",
            "{stage}: {result}"
        );
    }
}

#[test]
fn round1_original_business_approval_stays_blocked_in_closing_and_draining() {
    for closing in [true, false] {
        let (d, mut b) = fresh();
        let mut owner = ctx(&b);
        owner
            .permissions
            .extend(["context.build".into(), "human.open".into()]);
        let manifest = b
            .build_runtime_context(
                &owner,
                "w",
                &[],
                "synthetic-purchase-analysis",
                "2026-10-29T00:01:00.000Z",
            )
            .unwrap();
        let mut subject = spec();
        subject.as_object_mut().unwrap().remove("approvalRefs");
        subject["contextManifestRef"] = manifest["manifestRef"].clone();
        let question=b.open_human_work(&owner,&json!({"workRef":r("w"),"questionType":"APPROVE_ACTION","subject":subject,"notAfter":"2026-10-29T00:01:00.000Z"})).unwrap();
        let h = question["humanWorkRef"].clone();
        owner.permissions.insert("identity.register".into());
        owner.active_principals.insert("approver".into());
        b.register_runtime_principal(&owner, "approver", "HUMAN")
            .unwrap();
        let mut approver = ctx(&b);
        approver.principal = "approver".into();
        approver.logical_client = "approver".into();
        approver.permissions.extend([
            "human.claim".into(),
            "human.decide".into(),
            "role.approver".into(),
            "work.read.all".into(),
        ]);
        let claimed=b.submit(&wire("claim","ClaimHumanWork",json!({"humanWorkRef":h,"claimantRef":r("approver")}),json!({"domain":{"ref":r("d"),"revision":"0"},"humanWork":{"ref":h,"revision":"0"}})),&approver,None).unwrap();
        assert_eq!(claimed["status"], "COMMITTED", "{claimed}");
        let result = if closing {
            b.submit(&wire("close","CloseWork",json!({"workRef":r("w"),"phase":"BEGIN","basisRefs":[],"unresolvedDispositionRefs":[]}),json!({"domain":{"ref":r("d"),"revision":"0"},"work":{"ref":r("w"),"revision":"1"}})),&owner,None).unwrap()
        } else {
            owner.permissions.insert("domain.control".into());
            b.submit(&wire("drain","SetDomainMode",json!({"mode":"DRAINING","scopeRefs":[],"reason":"original dispositions only","evidenceRefs":[]}),versions()),&owner,None).unwrap()
        };
        assert_eq!(result["status"], "COMMITTED", "{result}");
        let revision = b.domain_snapshot(&owner).unwrap()["revision"].clone();
        let approved=b.submit(&wire("approve","HumanDecide",json!({"humanWorkRef":h,"claimRevision":"1","decision":"APPROVE","subjectDigest":question["subjectDigest"],"basisRefs":[]}),json!({"domain":{"ref":r("d"),"revision":revision},"humanWork":{"ref":h,"revision":"1"},"contract":{"ref":r("contract:w:0"),"revision":"0"}})),&approver,None).unwrap();
        assert_eq!(
            approved["error"]["code"],
            if closing {
                "DENIED"
            } else {
                "DOMAIN_NOT_SERVING"
            },
            "{approved}"
        );
        let db = rusqlite::Connection::open(d.path().join("b.db")).unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM human_decisions", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}

#[cfg(test)]
#[path = "query_window_host_controls_v3.rs"]
mod query_window_15s;

#[cfg(test)]
#[path="query_window17_host_controls.rs"] mod query_window_17s;
