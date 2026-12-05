use super::*;
use agentos_kernel::{
    EnvironmentReceipt, VerifiedContext,
    egress::{Authority, Cut, SendGrant, Transport},
    source,
};
#[path="standing_purchase.rs"]
mod standing_purchase;

const P_OWNER: &str = "purchase-owner";
const P_APPROVER: &str = "purchase-approver";
const P_VERIFIER: &str = "purchase-verifier";
const CERT: &str = "quote-certifier";
const P_ACCEPTOR: &str = "purchase-acceptor";
const P_EGRESS: &str = "purchase-egress";

fn cv(s: &Case, who: &str) -> VerifiedContext {
    let b = s.store.as_ref().unwrap();
    let mut c = context(b);
    c.now = time(s.now);
    c.send_not_after = time(s.now + 10);
    c.principal = who.into();
    c.logical_client = who.into();
    c.active_principals.extend(
        [
            P_OWNER, P_APPROVER, P_VERIFIER, CERT, OWNER, REVIEW, P_ACCEPTOR, P_EGRESS,
        ]
        .map(str::to_owned),
    );
    c.permissions.extend(
        [
            "purchase.s2",
            "risk.outcome.use",
            "plan.edit",
            "run.bind",
            "environment.confirm",
            "run.activate",
            "action.propose",
            "attempt.admit",
            "effect.observe",
            "recovery.query",
            "usage.observe",
            "outbox.read:S2_CUT",
            "run.observe",
        ]
        .map(str::to_owned),
    );
    c.work_authorizations=serde_json::from_value(json!([
        {"principal":who,"owner":P_OWNER,"work_id":"p","contract_revision":0,"permissions":["purchase.s2"],"not_after":time(400)},
        {"principal":who,"owner":OWNER,"work_id":"risk","contract_revision":0,"permissions":["risk.outcome.use"],"not_after":time(400)}
    ])).unwrap();
    c.source_observations.insert("legacy-deployment:synthetic-deployment".into(),json!({"engineNamespace":"openjiuwen/python","available":true}));
    c.verified_evidence
        .insert("s2-conditional-quote-fixture-v1".into());
    c.environment_receipts.insert(
        "p-env".into(),
        EnvironmentReceipt {
            binding_id: "p-run:0".into(),
            prepare_dispatch: "prepare:p-run:0".into(),
            environment_id: "synthetic-env".into(),
            profile: "DEV_SYNTHETIC".into(),
            not_after: time(300),
        },
    );
    c
}

fn refs(slot: &str, name: &str, revision: &str, v: &mut Value) {
    v[slot] = json!({"ref":r(name),"revision":revision});
}

fn legacy(
    s: &mut Case,
    c: &VerifiedContext,
    kind: &str,
    payload: Value,
    mut versions: Value,
) -> Value {
    s.seq += 1;
    versions["domain"] = json!({"ref":r("d"),"revision":s.store.as_ref().unwrap().domain_snapshot(c).unwrap()["revision"]});
    let bytes = retime(
        &wire(&format!("p{}", s.seq), kind, payload, versions),
        time(390),
    );
    if kind == "GrantRootResources" {
        let proof = with_approval(c.clone(), &bytes, "approvalRef");
        return s
            .store
            .as_mut()
            .unwrap()
            .submit(&bytes, &proof, None)
            .unwrap();
    }
    s.store.as_mut().unwrap().submit(&bytes, c, None).unwrap()
}

fn s2(s: &mut Case, c: &VerifiedContext, revision: &str, payload: Value) -> Value {
    s2_for(s, c, "p", revision, payload)
}

fn s2_for(s: &mut Case, c: &VerifiedContext, work: &str, revision: &str, payload: Value) -> Value {
    let command = s2_command(s, c, work, revision, payload);
    s.store.as_mut().unwrap().submit(&command, c, None).unwrap()
}

fn s2_command(
    s: &mut Case,
    c: &VerifiedContext,
    work: &str,
    revision: &str,
    payload: Value,
) -> Vec<u8> {
    let b = s.store.as_ref().unwrap();
    s.seq += 1;
    let versions = json!({"domain":{"ref":r("d"),"revision":b.domain_snapshot(c).unwrap()["revision"]},"work":{"ref":r(work),"revision":revision}});
    let body = json!({"protocolVersion":"agentos/1","schemaVersion":"1","extensionId":"purchase-s2-1","payloadType":"PurchaseS2",
        "targetRef":r(work),"expectedVersions":versions,"payload":payload,"kind":"COMMAND_PAYLOAD","tenantId":"t","authorityDomain":"d"});
    let command = json!({"protocolVersion":"agentos/1","schemaVersion":"1","extensionId":"purchase-s2-1","payloadType":"PurchaseS2",
        "targetRef":r(work),"expectedVersions":versions,"payload":payload,"requestId":format!("p{}",s.seq),"deadline":time(180),
        "payloadDigest":{"kind":"COMMAND_PAYLOAD","schemaVersion":"1","algorithm":"SHA-256","hex":protocol::hash_bytes(&canonical(&body).unwrap())}});
    canonical(&command).unwrap()
}

fn ok(result: Value) -> Value {
    assert_eq!(result["status"], "COMMITTED", "{result}");
    result["result"].clone()
}
fn denied(result: Value, code: &str) {
    assert_eq!(result["error"]["code"], code, "{result}");
}

fn prepare_purchase_work(s: &mut Case, sdk: bool) -> Value {
    let report_digest = if sdk {
        let fact = s.fixture("inventory", json!({"version":"2"}));
        s.inventory("I2", "2", "8");
        let epoch = s.take();
        s.inspect(&epoch);
        s.begin(&epoch, "s2-input");
        let d = s.dispatch(&epoch, "s2-input", "0", "Model", false);
        let candidate = s.fixture("candidate", fact);
        s.complete(RUNNER, "s2-input", "0", &d);
        let verdict = s.fixture("review", candidate.clone());
        s.ok(
            RUNNER,
            json!({"operation":"Candidate","epoch":epoch,"round":"s2-input","report":candidate}),
        );
        let settled = s.patch_settle(&epoch, "s2-input");
        let digest = settled["reportDigest"].clone();
        assert_eq!(verdict["reportDigest"], digest);
        s.verify(&digest, "Pass", verdict["evidence"].as_str().unwrap());
        digest
    } else {
        let digest = s.ready(0);
        s.verify(&digest, "Pass", "independent-review-test");
        digest
    };
    let q = s.ok(OWNER, json!({"operation":"OpenDelivery"}))["question"].clone();
    s.ok(ACCEPT, json!({"operation":"Claim","question":q}));
    s.ok(
        ACCEPT,
        json!({"operation":"Decide","question":q,"decision":"Accept"}),
    );
    create_purchase_work(s, "p", "purchase-scope", "query-scope");
    report_digest
}

fn create_purchase_work(s: &mut Case, work: &str, purchase_scope: &str, query_scope: &str) {
    let c = cv(s, P_OWNER);
    let mut roots = Vec::new();
    let mut resources = Vec::new();
    for (dimension, unit, scope, amount) in [
        ("PURCHASE", "TEST_CNY_FEN", purchase_scope, "24"),
        ("QUERY", "TEST_QUERY_UNITS", query_scope, "4"),
    ] {
        let mut v = versions();
        refs("resourceScope", scope, "0", &mut v);
        let gid = format!("{work}-grant-{dimension}");
        let resource = json!({"dimension":dimension,"unit":unit,"amount":amount});
        ok(legacy(
            s,
            &c,
            "GrantRootResources",
            json!({"grantId":gid,"resourceScopeRef":r(scope),"beneficiaryRef":r(P_OWNER),
            "resources":[resource],"purpose":"synthetic-purchase-s2","approvalRef":r("approval"),"expiresAt":time(300)}),
            v,
        ));
        resources.push(resource);
        roots.push(r(&gid));
    }
    let mut co = contract("24");
    co["purpose"] = json!("synthetic-purchase-s2");
    co["ownerRef"] = r(P_OWNER);
    co["deadline"] = json!(time(120));
    co["delegationScope"]["allowedPrincipals"] = json!([r(P_OWNER)]);
    co["recoveryPolicy"]["ownerRef"] = r(P_OWNER);
    co["recoveryPolicy"]["queryContractRef"] = r("synthetic.purchase.query.1");
    co["recoveryPolicy"]["maxAutomaticQueries"] = json!("2");
    co["resourceLimits"] = json!(resources);
    co["toolScope"] = json!({"allowedRefs":[r("synthetic.purchase.submit.1")],"purposes":["synthetic-purchase-s2"]});
    co["dataScope"] =
        json!({"allowedRefs":[r("synthetic-account")],"purposes":["synthetic-purchase-s2"]});
    ok(legacy(
        s,
        &c,
        "AcceptWork",
        json!({"workId":work,"contract":co,"rootAllocationRefs":roots,"inputRefs":[]}),
        versions(),
    ));
}

fn accept_initial_purchase_plan(s: &mut Case, c: &VerifiedContext) {
    accept_purchase_plan(s, c, "p")
}

fn accept_purchase_plan(s: &mut Case, c: &VerifiedContext, work: &str) {
    let mut v = versions();
    refs("work", work, "0", &mut v);
    refs("contract", &format!("contract:{work}:0"), "0", &mut v);
    refs("plan", &format!("plan:{work}"), "0", &mut v);
    ok(legacy(
        s,
        c,
        "AcceptPlanPatch",
        json!({"workRef":r(work),"basePlanRevision":"0","steps":[{"stepId":"purchase-step",
        "operationContractRef":r("synthetic.purchase.submit.1"),"purpose":"purchase"}],"dependencies":[],"basisRefs":[]}),
        v,
    ));
}

fn prepare(s: &mut Case, sdk: bool) -> (Value, Value) {
    let report_digest = prepare_purchase_work(s, sdk);
    let c = cv(s, P_OWNER);
    bind_purchase_run(s, &c, "p");
    (report_digest, purchase_spec("p", "case-s2"))
}

fn bind_purchase_run(s: &mut Case, c: &VerifiedContext, work: &str) {
    accept_purchase_plan(s, c, work);
    let run = format!("{work}-run");
    let binding = format!("{run}:0");
    let mut v = versions();
    refs("work", work, "1", &mut v);
    refs("contract", &format!("contract:{work}:0"), "0", &mut v);
    ok(legacy(
        s,
        c,
        "BindRun",
        json!({"workRef":r(work),"runId":run,"deploymentRef":r("synthetic-deployment"),
        "scope":{"allowedRefs":[],"purposes":[]},"capabilityRequirements":[],"executionIntent":{"kind":"START"}}),
        v,
    ));
    let mut v = versions();
    refs("binding", &binding, "0", &mut v);
    ok(legacy(
        s,
        c,
        "ConfirmEnvironment",
        json!({"bindingRef":r(&binding),"appliedReceiptRef":r(&format!("{work}-env"))}),
        v,
    ));
    let mut v = versions();
    refs("binding", &binding, "1", &mut v);
    ok(legacy(
        s,
        c,
        "ActivateBinding",
        json!({"bindingRef":r(&binding),"confirmationRef":r(&format!("confirmation:{binding}"))}),
        v,
    ));
}

fn purchase_spec(work: &str, organization: &str) -> Value {
    let parameters = json!({"organizationId":organization,"requisitionId":"REQ-01","approvedBatchId":"LOT-01","supplierId":"SUP-01",
        "lineItems":[{"itemId":"SKU-01","quantity":"7","unitPriceMinor":"3"}],"totalMinor":"21","currency":"TEST_CNY_FEN","expectedRequisitionRevision":"1"});
    json!({"originWorkRef":r(work),"planStepRef":r("purchase-step"),"occurrenceRef":r("purchase-occurrence"),
        "operationContractRef":r("synthetic.purchase.submit.1"),"parameters":parameters,"parametersDigest":protocol::typed_digest("ACTION_PARAMETERS",&parameters).unwrap(),
        "effectDomain":"synthetic-purchase","sourceAccountRef":r("synthetic-account"),"businessConflictRef":{"effectScope":"synthetic-account:PURCHASE_SUBMIT",
        "organizationId":organization,"requisitionId":"REQ-01","approvedBatchId":"LOT-01","obligationType":"PURCHASE_SUBMIT"},
        "approvalRefs":[r(&format!("{work}-approval"))],"maxExposure":[{"dimension":"PURCHASE","unit":"TEST_CNY_FEN","amount":"24"}],"contextManifestRef":r("context")})
}

fn reservation(s: &mut Case, c: &VerifiedContext, spec: &Value) -> Value {
    reservation_for(s, c, "p", spec)
}

fn reservation_for(s: &mut Case, c: &VerifiedContext, work: &str, spec: &Value) -> Value {
    let binding = format!("{work}-run:0");
    let mut v = versions();
    refs("work", work, "1", &mut v);
    refs("contract", &format!("contract:{work}:0"), "0", &mut v);
    refs("plan", &format!("plan:{work}"), "1", &mut v);
    refs("binding", &binding, "2", &mut v);
    legacy(
        s,
        c,
        "ReserveAction",
        json!({"actionId":format!("{work}-action"),"bindingRef":r(&binding),"spec":spec}),
        v,
    )
}

fn admit(
    s: &mut Case,
    c: &VerifiedContext,
    attempt: &str,
    mapping: &Value,
    binding: &str,
    purpose: &str,
) -> Value {
    admit_for(s, c, "p-action", attempt, mapping, binding, purpose)
}

fn admit_for(
    s: &mut Case,
    c: &VerifiedContext,
    action: &str,
    attempt: &str,
    mapping: &Value,
    binding: &str,
    purpose: &str,
) -> Value {
    let mut c = c.clone();
    c.mapped_requests.insert("mapping".into(), mapping.clone());
    let b = s.store.as_ref().unwrap();
    let mut v = versions();
    let version = b.action_snapshot(&c, action).unwrap()["revision"].clone();
    refs("action", action, version.as_str().unwrap(), &mut v);
    refs(
        "binding",
        binding,
        if purpose == "EXECUTE" { "2" } else { "0" },
        &mut v,
    );
    legacy(
        s,
        &c,
        "AdmitAttempt",
        json!({"actionRef":r(action),"attemptId":attempt,"purpose":purpose,
        "mappedRequestRef":r("mapping"),"bindingRef":r(binding),"previousAttemptRefs":[],"retryProofRefs":[]}),
        v,
    )
}

fn bind_p(s: &mut Case, report: &Value, spec: &Value) -> (Value, VerifiedContext) {
    let c = cv(s, P_OWNER);
    let request = json!({"operation":"Adopt","handoff":"r5-p1","producerRef":r("risk"),"reportDigest":report,"scope":"inventory-shortfall"});
    let mut outsider = c.clone();
    outsider.work_authorizations.clear();
    denied(s2(s, &outsider, "1", request.clone()), "DENIED");
    let adopted = ok(s2(s, &c, "1", request.clone()));
    assert_eq!(
        adopted["projection"],
        json!({"shortfall":"7","inventoryVersion":"2","inventoryEvent":"I2"})
    );
    assert_eq!(ok(s2(s, &c, "1", request))["duplicate"], true);
    let dep = adopted["dependencyDigest"].clone();
    let verifier = cv(s, P_VERIFIER);
    ok(s2(
        s,
        &verifier,
        "1",
        json!({"operation":"VerifyAdoption","dependencyDigest":dep}),
    ));
    denied(reservation(s, &c, spec), "EVIDENCE_REQUIRED");
    let mut approved = spec.clone();
    approved.as_object_mut().unwrap().remove("approvalRefs");
    let p = json!({"operation":"Approve","approval":"p-approval","specDigest":protocol::hash_bytes(&canonical(&approved).unwrap())});
    denied(s2(s, &c, "1", p.clone()), "DENIED");
    let approver = cv(s, P_APPROVER);
    ok(s2(s, &approver, "1", p));
    ok(reservation(s, &c, spec));
    let params = &spec["parameters"];
    let map = json!({"parameters":params,"businessKey":source::business_key(params).unwrap(),"providerIdempotencyKey":source::idempotency_key(params).unwrap(),
        "sourceFence":"1","quoteRef":"Q-01","executionGuard":{"work":"p","epoch":"0","dependencyDigest":dep}});
    denied(
        admit(s, &c, "unqualified", &map, "p-run:0", "EXECUTE"),
        "SOURCE_CONDITION_REQUIRED",
    );
    let cert = cv(s, CERT);
    ok(s2(
        s,
        &cert,
        "2",
        json!({"operation":"QualifySource","proof":"s2-conditional-quote-fixture-v1"}),
    ));
    (map, c)
}

struct AuthorityB<'a>(&'a Store, &'a VerifiedContext);
impl Authority for AuthorityB<'_> {
    fn recheck(&self, g: &SendGrant) -> Result<(), String> {
        self.0.recheck_send(self.1, g)
    }
}
struct Never;
impl Transport for Never {
    fn once(&mut self, _: &str, _: &Value) -> Result<Value, String> {
        panic!("revoked opportunity reached transport")
    }
}
struct PreviouslyRechecked;
impl Authority for PreviouslyRechecked {
    fn recheck(&self, _: &SendGrant) -> Result<(), String> {
        Ok(())
    }
}

#[test]
fn s2_real_b_t2_and_d_barrier_follow_upstream_change() {
    let mut s = Case::new();
    let (report, spec) = prepare(&mut s, true);
    let (mapping, c) = bind_p(&mut s, &report, &spec);
    ok(admit(
        &mut s,
        &c,
        "p-execute",
        &mapping,
        "p-run:0",
        "EXECUTE",
    ));
    let b = s.store.as_ref().unwrap();
    let g = b.send_grant(&c, "p-execute").unwrap();
    assert_eq!(g.not_after, time(10));
    b.recheck_send(&c, &g).unwrap();
    s.now = 1;
    s.inventory("I3", "3", "9");
    let c = cv(&s, P_OWNER);
    denied(
        admit(&mut s, &c, "p-replacement", &mapping, "p-run:0", "EXECUTE"),
        "VERIFICATION_UNSATISFIED",
    );
    let b = s.store.as_ref().unwrap();
    assert!(b.recheck_send(&c, &g).is_err());
    let cuts = b.pending_outbox(&c, "S2_CUT", 10).unwrap();
    assert_eq!(cuts.len(), 1);
    let cut: Cut = serde_json::from_value(cuts[0]["body"].clone()).unwrap();
    let path = s.database.with_file_name("d.db");
    let mut d = agentos_kernel::egress::Egress::open(&path, 1, true).unwrap();
    let witness = d.install_s2_cut(&cut).unwrap();
    let blocked = d
        .dispatch_with_clock(
            &g,
            &mapping,
            &PreviouslyRechecked,
            &mut Never,
            None,
            &|| Ok(time(1)),
        )
        .unwrap_err();
    assert_eq!(blocked, "EXECUTION_BARRIER");
    assert_eq!(
        b.action_snapshot(&c, "p-action").unwrap()["effectKnowledge"],
        "POSSIBLE"
    );
    drop(d);
    println!(
        "S2_LINK {}",
        json!({"reportDigest":report,"grant":g,"cut":cuts[0],"witness":witness,"blocked":blocked})
    );
    s.retain("s2-b-cut");
    if let Some(root) = std::env::var_os("V40_S2_EVIDENCE") {
        std::fs::copy(path, PathBuf::from(root).join("s2-b-cut/d.db")).unwrap();
    }
}

#[test]
fn s2_supplement_only_changes_b_admission_and_equal_expiry_blocks_d() {
    let mut s = Case::new();
    let (report, spec) = prepare(&mut s, false);
    let (mapping, c) = bind_p(&mut s, &report, &spec);
    ok(admit(
        &mut s,
        &c,
        "p-execute",
        &mapping,
        "p-run:0",
        "EXECUTE",
    ));
    ok(s2(
        &mut s,
        &c,
        "2",
        json!({"operation":"InvalidateSupplement"}),
    ));
    denied(
        admit(&mut s, &c, "later", &mapping, "p-run:0", "EXECUTE"),
        "DEPENDENCY_STALE",
    );
    let b = s.store.as_ref().unwrap();
    assert!(b.pending_outbox(&c, "S2_CUT", 10).unwrap().is_empty());
    let g = b.send_grant(&c, "p-execute").unwrap();
    b.recheck_send(&c, &g).unwrap();
    let mut d =
        agentos_kernel::egress::Egress::open(&s.database.with_file_name("d.db"), 1, true).unwrap();
    assert_eq!(
        d.dispatch_with_clock(&g, &mapping, &AuthorityB(b, &c), &mut Never, None, &|| Ok(
            time(10)
        ))
        .unwrap_err(),
        "SEND_GRANT_EXPIRED"
    );
}

#[test]
fn s2_withdrawal_and_verification_invalidation_freeze_original_t2() {
    for withdrawal in [true, false] {
        let mut s = Case::new();
        let (report, spec) = prepare(&mut s, false);
        let (mapping, c) = bind_p(&mut s, &report, &spec);
        ok(admit(
            &mut s,
            &c,
            "p-execute",
            &mapping,
            "p-run:0",
            "EXECUTE",
        ));
        if withdrawal {
            let op = json!({"operation":"WithdrawOutcome","reportDigest":report});
            s.reject(REVIEW, op.clone(), "DENIED");
            assert_eq!(s.ok(OWNER, op.clone())["outcome"], "WITHDRAWN");
            assert_eq!(s.ok(OWNER, op)["duplicate"], true);
        } else {
            let v = cv(&s, P_VERIFIER);
            let op = json!({"operation":"InvalidateVerification","dependencyDigest":mapping["executionGuard"]["dependencyDigest"]});
            assert_eq!(
                ok(s2(&mut s, &v, "2", op.clone()))["status"],
                "FROZEN_PENDING"
            );
            ok(s2(&mut s, &v, "2", op));
        }
        let b = s.store.as_ref().unwrap();
        let g = b.send_grant(&c, "p-execute").unwrap();
        assert!(b.recheck_send(&c, &g).is_err());
        let cuts = b.pending_outbox(&c, "S2_CUT", 10).unwrap();
        assert_eq!(cuts.len(), 1);
        let cut: Cut = serde_json::from_value(cuts[0]["body"].clone()).unwrap();
        let mut d =
            agentos_kernel::egress::Egress::open(&s.database.with_file_name("d.db"), 1, true)
                .unwrap();
        d.install_s2_cut(&cut).unwrap();
        assert_eq!(
            d.dispatch_with_clock(
                &g,
                &mapping,
                &PreviouslyRechecked,
                &mut Never,
                None,
                &|| Ok(time(1))
            )
            .unwrap_err(),
            "EXECUTION_BARRIER"
        );
    }
}

struct QuoteProcess {
    child: std::process::Child,
    input: std::process::ChildStdin,
    output: std::io::BufReader<std::process::ChildStdout>,
    parameters: Value,
    cut_reply: bool,
    cut_query_reply: bool,
}

impl QuoteProcess {
    fn open(area: &std::path::Path, parameters: Value, cut_reply: bool) -> Self {
        let root = PathBuf::from(std::env::var_os("V40_S2_ROOT").unwrap());
        let mut child = Command::new(std::env::var_os("V40_S2_PYTHON").unwrap())
            .args(["-I", "-B"])
            .arg(root.join("tools/v40_s2_source.py"))
            .arg(area.join("source.db"))
            .arg(area.file_name().unwrap())
            .arg(root.join("contracts/v40-reference/scenarios.json"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        Self {
            input: child.stdin.take().unwrap(),
            output: std::io::BufReader::new(child.stdout.take().unwrap()),
            child,
            parameters,
            cut_reply,
            cut_query_reply: false,
        }
    }
    fn call(&mut self, v: Value) -> Result<Value, String> {
        use std::io::BufRead;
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
            return Err("SOURCE_REPLY_LOST".into());
        }
        serde_json::from_str(&line).map_err(|e| e.to_string())
    }
}
impl Drop for QuoteProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Transport for QuoteProcess {
    fn once(&mut self, purpose: &str, m: &Value) -> Result<Value, String> {
        let key = m["businessKey"].as_str().ok_or("INVALID_MAPPING")?;
        let p = &m["parameters"];
        let mut result = if purpose == "EXECUTE" {
            self.call(json!({"method":"execute","crashAfterCommit":self.cut_reply,"purchase":{
                "requestId":format!("p-{key}"),"requisition":p["requisitionId"],"approvalLot":p["approvedBatchId"],"operation":"CREATE_ORDER",
                "quoteRef":m["quoteRef"],"quoteRevision":p["expectedRequisitionRevision"],"supplier":p["supplierId"],"sku":p["lineItems"][0]["itemId"],
                "quantity":p["lineItems"][0]["quantity"],"unitPrice":p["lineItems"][0]["unitPriceMinor"],"currency":"TEST"}}))?
        } else {
            self.call(json!({"method":"query","requestId":m["requestId"],"occurrence":m["queryOccurrence"],
                "crashAfterCommit":self.cut_query_reply}))?
        };
        if result["state"] == "COMMITTED" {
            result["knowledge"] = json!("CONFIRMED");
            result["businessKey"] = json!(key);
            result["parametersDigest"] =
                json!(protocol::hash_bytes(&canonical(&self.parameters).unwrap()));
        }
        Ok(result)
    }
}

fn observe_p(s: &mut Case, c: &VerifiedContext, obs: Value) -> Value {
    observe_purchase(s, c, "p-action", obs)
}

fn observe_purchase(s: &mut Case, c: &VerifiedContext, action: &str, obs: Value) -> Value {
    let mut c = c.clone();
    let eid = obs["observationId"].as_str().unwrap();
    c.source_observations.insert(eid.into(), obs.clone());
    legacy(
        s,
        &c,
        "ObserveEffect",
        json!({"actionRef":r(action),"attemptRef":r(obs["attemptId"].as_str().unwrap()),"sourceObservationRef":r(eid)}),
        versions(),
    )
}

fn bill_p(s: &mut Case, c: &VerifiedContext, bill: &Value, reservation: &str, unit: &str) -> Value {
    let mut c = c.clone();
    let eid = bill["recordId"].as_str().unwrap();
    let payload = json!({"meterAuthority":r("s2-source-meter"),"accountRef":r("synthetic-account"),"resourceDimension":bill["dimension"],
        "unit":unit,"billableInvocationRef":r(reservation),"streamId":bill["original"],"recordId":eid,"revision":bill["revision"],
        "mode":"CUMULATIVE","amount":bill["amount"],"finalFlag":bill["final"],"evidenceRef":r(eid)});
    c.verified_evidence.insert(eid.into());
    c.meter_observations.insert(eid.into(), payload.clone());
    legacy(s, &c, "RecordUsage", payload, versions())
}

fn close_p(
    s: &mut Case,
    c: &VerifiedContext,
    v: &str,
    phase: &str,
    basis: Value,
    unresolved: Value,
) -> Value {
    let mut versions = versions();
    refs("work", "p", v, &mut versions);
    legacy(
        s,
        c,
        "CloseWork",
        json!({"workRef":r("p"),"phase":phase,"basisRefs":basis,"unresolvedDispositionRefs":unresolved}),
        versions,
    )
}

#[test]
fn s2_purchase_from_adoption_recovers_effect_then_accepts_before_late_query_bill() {
    linked_purchase(false);
}

#[test]
fn s2_lost_query_reply_preserves_original_effect_fee_and_owner() {
    linked_purchase(true);
}


#[test]
fn s3_h09_preserves_original_purchase_on_source_recovery() { linked_purchase_with_handoff(false, true); }
fn linked_purchase(lose_query_reply: bool) { linked_purchase_with_handoff(lose_query_reply, false); }
fn linked_purchase_with_handoff(lose_query_reply: bool, handoff: bool) {
    linked_purchase_with_prepare_guard(lose_query_reply, handoff, None);
}
#[test]
fn protected_h09_keeps_original_query_and_holds_prepare() {
    linked_purchase_with_prepare_guard(false, true, Some("h09"));
}
#[test]
fn protected_legacy_handoff_keeps_original_query_and_holds_prepare() {
    linked_purchase_with_prepare_guard(false, true, Some("legacy"));
}
#[test]
fn protected_h09_original_query_qualification_releases_only_original_prepare() {
    linked_purchase_with_prepare_guard(false, true, Some("original-query"));
}
fn linked_purchase_with_prepare_guard(lose_query_reply: bool, handoff: bool, protected: Option<&str>) {
    linked_purchase_with_source_change(lose_query_reply,handoff,protected,false);
}

fn linked_purchase_with_source_change(lose_query_reply: bool, handoff: bool, protected: Option<&str>, standing:bool) {
    let mut s = Case::new_profile(handoff);
    let standing_fact=standing.then(|| standing_purchase::seed(&mut s));
    let mut correction_replay=None;
    let (report, spec) = prepare(&mut s, false);
    let (map, mut c) = bind_p(&mut s, &report, &spec);
    let area =
        PathBuf::from(std::env::var_os("V40_S2_EVIDENCE").unwrap()).join(if standing {"x20-consumed-source-change"} else if protected == Some("legacy") {"s5-protected-legacy-handoff"} else if protected == Some("original-query") {"s5-protected-original-query"} else if protected.is_some() {"s5-protected-handoff"} else if handoff {"s3-p3-handoff"} else if lose_query_reply {
            "s2-query-reply-loss"
        } else {
            "s2-linked-purchase"
        });
    std::fs::create_dir(&area).unwrap();
    let path = area.join("d.db");
    let mut d = support::process_egress::IndependentD::fresh(&path);
    let mut source = QuoteProcess::open(&area, spec["parameters"].clone(), true);
    ok(admit(&mut s, &c, "p-execute", &map, "p-run:0", "EXECUTE"));
    ok(s2(
        &mut s,
        &c,
        "2",
        json!({"operation":"InvalidateSupplement"}),
    ));
    let b = s.store.as_ref().unwrap();
    assert!(b.pending_outbox(&c, "S2_CUT", 10).unwrap().is_empty());
    let g = b.send_grant(&c, "p-execute").unwrap();
    let lost = d
        .dispatch_at(
            &g,
            &map,
            &AuthorityB(b, &c),
            &mut source,
            None,
            Some(&time(0)),
        )
        .unwrap();
    assert_eq!(lost["knowledge"], "POSSIBLE");
    assert_eq!(source.child.wait().unwrap().code(), Some(73));
    assert_eq!(
        ok(observe_p(&mut s, &c, lost.clone()))["effectKnowledge"],
        "POSSIBLE"
    );
    drop(source);
    let mut source = QuoteProcess::open(&area, spec["parameters"].clone(), false);
    let mut d = d.restart(&path, 2);
    c.sender_fence = 2;
    let b = s.store.as_ref().unwrap();
    assert_eq!(
        d.dispatch_at(
            &g,
            &map,
            &AuthorityB(b, &c),
            &mut source,
            None,
            Some(&time(0))
        )
        .unwrap(),
        lost
    );
    assert_eq!(d.transports, 0);
    if let Some(fact)=standing_fact {
        let (command,receipt)=standing_purchase::correct(&mut s,&fact);
        assert_eq!(receipt["result"]["controlRefs"].as_array().unwrap().len(),1);
        let b=s.store.as_ref().unwrap();
        assert!(b.recheck_send(&c,&g).is_err());
        let cut:Cut=serde_json::from_value(b.pending_outbox(&c,"S2_CUT",10).unwrap()[0]["body"].clone()).unwrap();
        assert_eq!(receipt["result"]["controlRefs"][0],r(&cut.cut_id));
        d.install_cut(&cut).unwrap();
        correction_replay=Some((command,receipt));
    }
    let worker_request = if handoff { s34_p3::resume(&mut s,&mut c,&mut d,protected) } else { None };
    if worker_request.is_some() {
        assert_eq!(source.call(json!({"method":"counts"})).unwrap(), json!({"requests":1,"orders":1,"queries":0}));
    }
    if protected == Some("h09") {
        assert_eq!(s5_cut::held_prepare_release_error(&mut s, false), "COMBINATION_UNSUPPORTED");
        assert_eq!(s5_cut::held_prepare_release_error(&mut s, true), "COMBINATION_UNSUPPORTED");
        println!("V40_PROTECTED_H09_EXECUTE_REFUSED");
    }
    let b = s.store.as_ref().unwrap();
    let mut v = versions();
    refs(
        "action",
        "p-action",
        b.action_snapshot(&c, "p-action").unwrap()["revision"]
            .as_str()
            .unwrap(),
        &mut v,
    );
    refs("obligation", "owner:p", "0", &mut v);
    refs("allocation", "p:QUERY:TEST_QUERY_UNITS", "0", &mut v);
    let recovery = ok(legacy(
        &mut s,
        &c,
        "BindRecovery",
        json!({"actionRef":r("p-action"),"obligationRef":r("owner:p"),"queryContractRef":r("synthetic.purchase.query.1"),
        "queryParameters":{"sourceAccountRef":spec["sourceAccountRef"],"businessConflictRef":spec["businessConflictRef"]},
        "resourceAllocationRef":r("p:QUERY:TEST_QUERY_UNITS"),"environmentQualificationRef":r("p-env")}),
        v,
    ));
    let binding = recovery["recoveryBindingRef"]["objectId"].as_str().unwrap();
    let task = recovery["queryTaskId"].as_str().unwrap();
    let request_id = format!("p-{}", map["businessKey"].as_str().unwrap());
    let q = json!({"businessKey":map["businessKey"],"requestId":request_id,"queryOccurrence":task});
    ok(admit(&mut s, &c, "p-query", &q, binding, "QUERY"));
    let b = s.store.as_ref().unwrap();
    let query = b.send_grant(&c, "p-query").unwrap();
    source.cut_query_reply = lose_query_reply;
    let mut observation = d
        .dispatch_at(
            &query,
            &q,
            &AuthorityB(b, &c),
            &mut source,
            None,
            Some(&time(0)),
        )
        .unwrap();
    if lose_query_reply {
        assert_eq!(source.child.wait().unwrap().code(), Some(74));
        assert_eq!(observation["knowledge"], "POSSIBLE");
        assert_eq!(
            ok(observe_p(&mut s, &c, observation.clone()))["effectKnowledge"],
            "POSSIBLE"
        );
        let mut query_versions = versions();
        refs("recoveryBinding", binding, "0", &mut query_versions);
        let original_task = ok(legacy(
            &mut s,
            &c,
            "QueryOriginal",
            json!({"recoveryBindingRef":r(binding),"queryRequestId":recovery["queryRequestId"]}),
            query_versions.clone(),
        ));
        assert_eq!(original_task["queryTaskRef"], r(task));
        denied(
            legacy(
                &mut s,
                &c,
                "QueryOriginal",
                json!({"recoveryBindingRef":r(binding),"queryRequestId":"replacement-query"}),
                query_versions,
            ),
            "CONFLICT_HELD",
        );
        let b = s.store.as_ref().unwrap();
        assert_eq!(
            b.allocation_snapshot(&c, "p:QUERY:TEST_QUERY_UNITS")
                .unwrap()["outstanding"],
            "2"
        );
        drop(source);
        source = QuoteProcess::open(&area, spec["parameters"].clone(), false);
        d = d.restart(&path, 3);
        c.sender_fence = 3;
        let b = s.store.as_ref().unwrap();
        assert_eq!(
            d.dispatch_at(
                &query,
                &q,
                &AuthorityB(b, &c),
                &mut source,
                None,
                Some(&time(0))
            )
            .unwrap(),
            observation
        );
        assert_eq!(d.transports, 0);
        let wrong = source
            .call(json!({"method":"queryReceipt","requestId":"different","occurrence":task}))
            .unwrap();
        assert_eq!(wrong["state"], "UNKNOWN");
        let mut receipt = source
            .call(json!({"method":"queryReceipt","requestId":request_id,"occurrence":task}))
            .unwrap();
        assert_eq!(receipt["state"], "COMMITTED");
        receipt["knowledge"] = json!("CONFIRMED");
        receipt["businessKey"] = map["businessKey"].clone();
        receipt["parametersDigest"] = json!(protocol::hash_bytes(
            &canonical(&spec["parameters"]).unwrap()
        ));
        observation["observationId"] = json!("original-source-query-receipt");
        observation["rawResponse"] = receipt;
        observation
            .as_object_mut()
            .unwrap()
            .remove("transportError");
        observation.as_object_mut().unwrap().remove("knowledge");
        println!(
            "S2_QUERY_RECOVERY {}",
            json!({"queryTaskId":task,"receipt":observation,"newDTransports":d.transports})
        );
    }
    assert_eq!(observation["rawResponse"]["amount"], "21");
    let query_attempt = observation["attemptId"].clone();
    let disposition = ok(observe_p(&mut s, &c, observation));
    assert_eq!(disposition["effectKnowledge"], "CONFIRMED");
    let counts = source.call(json!({"method":"counts"})).unwrap();
    assert_eq!(counts, json!({"requests":1,"orders":1,"queries":1}));
    if protected == Some("h09") {
        let denial = s5_cut::held_prepare_release_error(&mut s, false);
        assert_eq!(denial, "CONTINUATION_STALE");
        println!("V40_HELD_PREPARE_STALE {}", json!({"dispatch":"prepare:p-handoff:0","denial":denial}));
    }
    if let Some(worker) = worker_request {
        worker.finish(json!({"attemptId":"p-execute","queryAttemptId":query_attempt,
            "effectKnowledge":disposition["effectKnowledge"]}));
    }
    if handoff {
        let b=s.store.as_ref().unwrap();
        assert_eq!(b.allocation_snapshot(&c,"p:PURCHASE:TEST_CNY_FEN").unwrap()["outstanding"],"24");
        assert_eq!(b.allocation_snapshot(&c,"p:QUERY:TEST_QUERY_UNITS").unwrap()["outstanding"],"2");
        println!("S3_P3 {}",json!({"action":g.subject_id,"attempt":g.attempt_id,"query":query.attempt_id,"source":counts,"target":"p-handoff:0"}));
        drop(d);drop(source);drop(s.store.take());std::fs::copy(&s.database,area.join("b.db")).unwrap();
        return;
    }
    let purchase = source
        .call(json!({"method":"bill","dimension":"PURCHASE","original":request_id}))
        .unwrap();
    ok(bill_p(
        &mut s,
        &c,
        &purchase,
        "p-action:PURCHASE:TEST_CNY_FEN",
        "TEST_CNY_FEN",
    ));
    let qn = ok(s2(
        &mut s,
        &c,
        "2",
        json!({"operation":"OpenDelivery","actionRef":r("p-action")}),
    ))["question"]
        .clone();
    let accept = cv(&s, P_ACCEPTOR);
    ok(s2(
        &mut s,
        &accept,
        "2",
        json!({"operation":"Claim","question":qn}),
    ));
    assert_eq!(
        ok(close_p(&mut s, &c, "2", "BEGIN", json!([]), json!([])))["commitment"],
        "CLOSING"
    );
    let b = s.store.as_ref().unwrap();
    let cut: Cut =
        serde_json::from_value(b.pending_outbox(&c, "S2_CUT", 10).unwrap()[0]["body"].clone())
            .unwrap();
    let witness = d.install_cut(&cut).unwrap();
    let mut confirmer = cv(&s, P_EGRESS);
    confirmer.sender_fence = c.sender_fence;
    denied(
        s2(
            &mut s,
            &confirmer,
            "3",
            json!({"operation":"ConfirmCut","witness":witness}),
        ),
        "EVIDENCE_REQUIRED",
    );
    confirmer
        .verified_evidence
        .insert(protocol::hash_bytes(&canonical(&witness).unwrap()));
    ok(s2(
        &mut s,
        &confirmer,
        "3",
        json!({"operation":"ConfirmCut","witness":witness}),
    ));
    let accepted = ok(s2(
        &mut s,
        &accept,
        "3",
        json!({"operation":"Decide","question":qn,"decision":"Accept"}),
    ));
    let basis = json!([accepted["acceptanceRef"]]);
    denied(
        close_p(&mut s, &c, "3", "FINALIZE", basis.clone(), json!([])),
        "EVIDENCE_REQUIRED",
    );
    let stop = json!({"bindingRef":r("p-run:0"),"observationId":"s2-never-started","sourceRevision":"1","observation":"NOT_STARTED","exitEvidenceRef":r("s2-isolated-never-started")});
    let mut supervisor = c.clone();
    supervisor.run_observations.insert("s2-never-started".into(),json!({"payload":stop,"neverStarted":true,"jobZeroActive":true,"cleanupComplete":true,"inflightStartCleared":true}));
    ok(legacy(&mut s, &supervisor, "ObserveRun", stop, versions()));
    let b = s.store.as_ref().unwrap();
    let pending = b
        .allocation_snapshot(&c, "p:QUERY:TEST_QUERY_UNITS")
        .unwrap();
    assert_eq!(pending["outstanding"], "2");
    denied(
        close_p(&mut s, &c, "3", "FINALIZE", basis.clone(), json!([])),
        "EVIDENCE_REQUIRED",
    );
    let closed = ok(close_p(
        &mut s,
        &c,
        "3",
        "FINALIZE",
        basis,
        json!([r("owner:p")]),
    ));
    assert_eq!(closed["commitment"], "CLOSED");
    let query_bill = source
        .call(json!({"method":"bill","dimension":"QUERY","original":task}))
        .unwrap();
    assert_eq!(query_bill["amount"], "2");
    let mut wrong_bill = query_bill.clone();
    wrong_bill["original"] = json!(request_id);
    denied(
        bill_p(&mut s, &c, &wrong_bill, task, "TEST_QUERY_UNITS"),
        "INVALID_ORIGINAL_BILL",
    );
    ok(bill_p(&mut s, &c, &query_bill, task, "TEST_QUERY_UNITS"));
    ok(bill_p(&mut s, &c, &query_bill, task, "TEST_QUERY_UNITS"));
    let b = s.store.as_ref().unwrap();
    let pb = b
        .allocation_snapshot(&c, "p:PURCHASE:TEST_CNY_FEN")
        .unwrap();
    let qb = b
        .allocation_snapshot(&c, "p:QUERY:TEST_QUERY_UNITS")
        .unwrap();
    assert_eq!(pb["charged"], "21");
    assert_eq!(pb["outstanding"], "0");
    assert_eq!(qb["charged"], "2");
    assert_eq!(qb["outstanding"], "0");
    println!(
        "S2_PURCHASE {}",
        json!({"counts":counts,"action":g.subject_id,"attempt":g.attempt_id,"query":query.attempt_id,
        "queryPendingBeforeClose":pending,"accepted":accepted,"closed":closed,"purchaseBudget":pb,"queryBudget":qb})
    );
    drop(d);
    drop(source);
    drop(s.store.take());
    if let Some((command,receipt))=correction_replay {
        standing_purchase::cold_replay(&s,&command,&receipt);
    }
    std::fs::copy(&s.database, area.join("b.db")).unwrap();
}

#[path="s34_p3.rs"]
mod s34_p3;

#[path="s5_cut.rs"]
mod s5_cut;

include!("review_purchase_wait.rs");
