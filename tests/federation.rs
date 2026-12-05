mod support;
use agentos_kernel::*;
use serde_json::{Value, json};
use support::*;

#[test]
fn signatures_are_real_and_tenant_and_digest_bound() {
    let mut s = json!({"protocol":"agentos-federation/1","schemaVersion":"1","tenant":"t","senderDomain":"a","receiverDomain":"b","senderInstallationId":"0".repeat(32),"authorityEpoch":"1","logicalStreamId":"control","streamSeq":"1","messageId":"m","kind":"STOP","delegationId":"x","causationId":"c","payload":{"delegationId":"x","controlRevision":"1","reason":"test"},"payloadDigest":"","issuedAt":"2026-10-29T00:00:00.000Z","notAfter":"2026-10-30T00:00:00.000Z"});
    s["payloadDigest"] = federation_messages::payload_digest(&s).unwrap().into();
    let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
    let public = federation_messages::hex(&key.verifying_key().to_bytes());
    let e = federation_messages::sign(&s, "key", &[1; 32]).unwrap();
    federation_messages::verify(&e, &public).unwrap();
    let mut changed = e.clone();
    changed["statement"]["tenant"] = "other".into();
    assert!(federation_messages::verify(&changed, &public).is_err());
    assert!(federation_messages::verify(&e, &"0".repeat(64)).is_err());
}
#[test]
fn explicit_migration_is_backed_up_not_serving_and_survives_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("b.db");
    let mut b = Store::open(&path).unwrap();
    b.bootstrap("t", "d").unwrap();
    let mut c = context(&b);
    c.permissions
        .extend(["federation.migrate".into(), "federation.read".into()]);
    assert_eq!(b.federation_snapshot(&c, None).unwrap()["installed"], false);
    b.enable_federation(&c, &dir.path().join("before.db"), "stable-d")
        .unwrap();
    assert!(dir.path().join("before.db").is_file());
    assert_eq!(b.domain_snapshot(&c).unwrap()["mode"], "RECOVERY_ONLY");
    assert!(
        b.enable_federation(&c, &dir.path().join("other.db"), "other")
            .is_err()
    );
    let before = b.federation_snapshot(&c, None).unwrap();
    drop(b);
    let b = Store::open(&path).unwrap();
    let mut c = context(&b);
    c.permissions.insert("federation.read".into());
    assert_eq!(
        b.federation_snapshot(&c, None).unwrap()["installationId"],
        before["installationId"]
    );
}

struct Domain {
    b: Store,
    name: String,
    dir: tempfile::TempDir,
    secret: [u8; 32],
    next: u64,
}
impl Domain {
    fn new(name: &str, seed: u8) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut b = Store::open(&dir.path().join("b.db")).unwrap();
        b.bootstrap_federation_development(
            "t",
            name,
            &format!("stable-{name}"),
            &dir.path().join("backup.db"),
        )
        .unwrap();
        Self {
            b,
            name: name.into(),
            dir,
            secret: [seed; 32],
            next: 0,
        }
    }
    fn r(&self, id: &str) -> Value {
        json!({"tenantId":"t","authorityDomain":self.name,"objectId":id})
    }
    fn ctx(&self) -> VerifiedContext {
        VerifiedContext {
            work_authorizations: Vec::new(),original_effect_authorizations:Vec::new(),original_effect_envelopes:Default::default(),original_financial_authorizations:Vec::new(),original_bill_envelopes:Default::default(),original_correction_envelopes:Default::default(),
            tenant: "t".into(),
            domain: self.name.clone(),
            principal: "owner".into(),
            logical_client: "operator-console".into(),
            writer_generation: self.b.generation("t", &self.name).unwrap(),
            can_read_results: true,
            now: "2026-10-29T00:00:00.000Z".into(),
            permissions: [
                "resource.grant",
                "work.accept",
                "parent.delegate",
                "resource.return",
                "domain.control",
                "federation.read",
                "federation.migrate",
                "federation.gateway",
                "federation.peer.register",
                "delegation.offer",
                "delegation.prepare",
                "delegation.grant",
                "delegation.activate",
                "delegation.stop",
                "delegation.stop.apply",
                "delegation.query",
                "delegation.evidence",
                "delegation.freeze",
                "delegation.settle.seal",
                "delegation.settle.apply",
                "native.budget",
                "run.bind",
                "action.propose",
                "environment.confirm",
                "run.activate",
                "run.observe",
                "supervisor.start",
                "native.admit",
                "native.observe",
                "usage.observe",
                "context.build",
                "artifact.publish",
                "artifact.attest",
                "delegation.publish",
                "delegation.disposition.close",
                "identity.register",
                "callback.register",
                "wait.register",
                "wait.consume",
                "wait.expire",
            ]
            .map(str::to_owned)
            .into(),
            verified_evidence: ["approval".into(), "qualification".into()].into(),
            active_principals: ["owner".into(), "operator".into()].into(),
            accepted_transfers: Default::default(),
            approved_payloads: Default::default(),
            environment_receipts: Default::default(),
            mapped_requests: Default::default(),
            source_observations: Default::default(),
            meter_observations: Default::default(),
            authority_decisions: Default::default(),
            artifact_witnesses: Default::default(),
            run_observations: Default::default(),
            recovery_proofs: Default::default(),
            sender_fence: 1,
            send_not_after: "2026-10-29T00:00:10.000Z".into(),
        }
    }
    fn v(&self, key: &str, rev: &str) -> Value {
        json!({"ref":self.r(key),"revision":rev})
    }
    fn versions(&self) -> Value {
        json!({"domain":self.v(&self.name,self.b.domain_snapshot(&self.ctx()).unwrap()["revision"].as_str().unwrap())})
    }
    fn command(&mut self, name: &str, p: Value, mut v: Value, extension: bool) -> Value {
        self.next += 1;
        v["domain"] = self.versions()["domain"].clone();
        let mut cmd = json!({"protocolVersion":"agentos/1","schemaVersion":"1","requestId":format!("req-{}",self.next),"targetRef":self.r(&self.name),"payloadType":name,"payload":p,"expectedVersions":v,"deadline":"2026-10-30T00:00:00.000Z"});
        if extension {
            cmd["extensionId"] = "federation-1".into();
        }
        let mut body = json!({"kind":"COMMAND_PAYLOAD","protocolVersion":cmd["protocolVersion"],"schemaVersion":cmd["schemaVersion"],"payloadType":name,"tenantId":"t","authorityDomain":self.name,"targetRef":cmd["targetRef"],"expectedVersions":cmd["expectedVersions"],"payload":cmd["payload"]});
        if extension {
            body["extensionId"] = "federation-1".into();
        }
        cmd["payloadDigest"] = json!({"kind":"COMMAND_PAYLOAD","schemaVersion":"1","algorithm":"SHA-256","hex":protocol::hash_bytes(&canonical(&body).unwrap())});
        cmd
    }
    fn submit(&mut self, cmd: &Value) -> Value {
        let mut c = self.ctx();
        if cmd["payload"].get("approvalRef").is_some() {
            let mut p = cmd["payload"].clone();
            p.as_object_mut().unwrap().remove("approvalRef");
            c.approved_payloads.insert(
                "approval".into(),
                protocol::hash_bytes(&canonical(&p).unwrap()),
            );
        }
        self.b
            .submit(&canonical(cmd).unwrap(), &c, None)
            .unwrap_or_else(|e| panic!("submit {}: {}", cmd["payloadType"], e))
    }
    fn call(&mut self, name: &str, p: Value, v: Value, extension: bool) -> Value {
        let cmd = self.command(name, p, v, extension);
        let result = self.submit(&cmd);
        assert_eq!(result["status"], "COMMITTED", "{name}: {result}");
        result
    }
    fn contract(&self, amount: &str, dimension: &str, unit: &str) -> Value {
        let mut c = contract(amount);
        fn remap(v: &mut Value, domain: &str) {
            match v {
                Value::Object(m) => {
                    if m.contains_key("authorityDomain") {
                        m.insert("authorityDomain".into(), domain.into());
                    }
                    for v in m.values_mut() {
                        remap(v, domain);
                    }
                }
                Value::Array(a) => {
                    for v in a {
                        remap(v, domain);
                    }
                }
                _ => {}
            }
        }
        remap(&mut c, &self.name);
        c["toolScope"] = json!({"allowedRefs":[self.r("native.model.1")],"purposes":["test-work"]});
        c["modelScope"] =
            json!({"allowedRefs":[self.r("deepseek-flash")],"purposes":["test-work"]});
        c["resourceLimits"] = json!([{"dimension":dimension,"unit":unit,"amount":amount}]);
        c["delegationScope"]["maxChildren"] = "4".into();
        c
    }
    fn work(&mut self, name: &str, dimension: &str, unit: &str, scope: &str) {
        let g = format!("g-{name}");
        self.call("GrantRootResources",json!({"grantId":g,"resourceScopeRef":self.r(scope),"beneficiaryRef":self.r("owner"),"resources":[{"dimension":dimension,"unit":unit,"amount":"50"}],"purpose":"test-work","approvalRef":self.r("approval"),"expiresAt":"2026-10-30T00:00:00.000Z"}),json!({"resourceScope":self.v(scope,"0")}),false);
        self.call("AcceptWork",json!({"workId":name,"contract":self.contract("50",dimension,unit),"rootAllocationRefs":[self.r(&g)],"inputRefs":[]}),json!({}),false);
    }
    fn peer(&mut self, other: &Domain) {
        let installation =
            other.b.federation_snapshot(&other.ctx(), None).unwrap()["installationId"].clone();
        let public = federation_messages::hex(
            &ed25519_dalek::SigningKey::from_bytes(&other.secret)
                .verifying_key()
                .to_bytes(),
        );
        let profile = json!({"peerDomain":other.name,"stableAuthority":format!("stable-{}",other.name),"installationId":installation,"authorityEpoch":"1","revision":"1","state":"ACTIVE","keys":[{"keyId":"key","publicKeyHex":public,"notAfter":"2026-11-04T00:00:00.000Z"}],"qualification":"DEV_BOUNDED","assessorRef":self.r("operator"),"evidenceRefs":[self.r("qualification")],"validUntil":"2026-11-04T00:00:00.000Z","protocolDigest":federation::protocol_digest(),"retentionDays":"30","queryWindowDays":"30","maxClockSkewSeconds":"5"});
        self.call(
            "RegisterFederationPeer",
            json!({"peer":profile,"approvalRef":self.r("approval")}),
            json!({"peerHead":self.v(&other.name,"0")}),
            true,
        );
    }
    fn envelope(&self, out: &Value) -> Value {
        let id = out["result"]["outboxRefs"][0]["objectId"].as_str().unwrap();
        let s = self.b.federation_outbox(&self.ctx(), id).unwrap();
        federation_messages::sign(&s, "key", &self.secret)
            .unwrap_or_else(|e| panic!("sign {}: {e}", s["kind"]))
    }
    fn deliver(&self, out: &Value, other: &mut Domain) -> String {
        let e = self.envelope(out);
        let response = other
            .b
            .receive_federation(&other.ctx(), &canonical(&e).unwrap(), None)
            .unwrap();
        assert_eq!(response["state"], "READY");
        e["statement"]["messageId"].as_str().unwrap().into()
    }
    fn record(&self, key: &str) -> Value {
        self.b.federation_snapshot(&self.ctx(), Some(key)).unwrap()["delegation"].clone()
    }
    fn offer(&mut self, other: &Domain) -> Value {
        let mut child = other.contract("10", "MODEL", "TEST_UNITS");
        child["delegationScope"]["maxChildren"] = "0".into();
        child["delegationScope"]["maxDepth"] = "1".into();
        let p = json!({"delegationId":"child","peerDomain":other.name,"peerRevision":"1","approvalRef":self.r("approval"),"contract":{"parentRef":self.r("w"),"businessObligationRef":self.r("owner:w"),"parentContractRevision":"0","targetDomain":other.name,"targetOwnerId":"owner","childContract":child,"slices":[{"allocationRef":self.r("w:MODEL:TEST_UNITS"),"dimension":"MODEL","unit":"TEST_UNITS","amount":"10"}],"disclosureRefs":[],"dispositionAllocationRef":self.r("q:QUERY:TEST_QUERY_UNITS"),"dispositionOwnerRef":self.r("owner"),"dispositionReserve":"8","maxDepth":"1","maxChildren":"0","resultKind":"REPORT_ONLY","offlineSeconds":"0","notAfter":"2026-10-30T00:00:00.000Z"}});
        self.call("OfferDelegation",p,json!({"parent":self.v("w","0"),"contract":self.v("contract:w:0","0"),"allocation":self.v("w:MODEL:TEST_UNITS",self.b.allocation_snapshot(&self.ctx(),"w:MODEL:TEST_UNITS").unwrap()["revision"].as_str().unwrap()),"dispositionAllocation":self.v("q:QUERY:TEST_QUERY_UNITS","0"),"peerHead":self.v(&other.name,"1")}),true)
    }
}
fn pair() -> (Domain, Domain) {
    let mut a = Domain::new("alpha", 1);
    let mut b = Domain::new("beta", 2);
    a.work("w", "MODEL", "TEST_UNITS", "scope");
    a.work("q", "QUERY", "TEST_QUERY_UNITS", "query-scope");
    b.work("q", "QUERY", "TEST_QUERY_UNITS", "query-scope");
    a.peer(&b);
    b.peer(&a);
    (a, b)
}
fn activate_pair(mut a: Domain, mut b: Domain) -> (Domain, Domain, String) {
    let offer = a.offer(&b);
    let key = offer["result"]["objectRef"]["objectId"]
        .as_str()
        .unwrap()
        .to_string();
    let mid = a.deliver(&offer, &mut b);
    let prepared=b.call("PrepareDelegation",json!({"messageId":mid,"ownerRef":b.r("owner"),"dispositionAllocationRef":b.r("q:QUERY:TEST_QUERY_UNITS"),"dispositionReserve":"8","approvalRef":b.r("approval")}),json!({"inbox":b.v(&mid,"0"),"peerHead":b.v(&a.name,"1"),"dispositionAllocation":b.v("q:QUERY:TEST_QUERY_UNITS","0")}),true);
    let child = b.record(&key)["workId"].as_str().unwrap().to_string();
    assert!(
        b.b.open_model_budget(&b.ctx(), &child, "prepared-budget", 1)
            .is_err()
    );
    let mid = b.deliver(&prepared, &mut a);
    let grant = a.call(
        "GrantDelegation",
        json!({"messageId":mid,"delegationRef":a.r(&key)}),
        json!({"delegation":a.v(&key,"0"),"parent":a.v("w","1"),"peerHead":a.v(&b.name,"1")}),
        true,
    );
    let mid = a.deliver(&grant, &mut b);
    let active = b.call(
        "ActivateDelegation",
        json!({"messageId":mid,"delegationRef":b.r(&key)}),
        json!({"delegation":b.v(&key,"0"),"peerHead":b.v(&a.name,"1")}),
        true,
    );
    b.deliver(&active, &mut a);
    (a, b, key)
}
fn activated() -> (Domain, Domain, String) {
    let (a, b) = pair();
    activate_pair(a, b)
}
#[test]
fn original_queries_use_held_disposition_budget_backoff_and_never_create_actions() {
    let (mut a, _b, key) = activated();
    let before =
        a.b.allocation_snapshot(&a.ctx(), "q:QUERY:TEST_QUERY_UNITS")
            .unwrap();
    for n in 0..9 {
        let rev = a.record(&key)["revision"].as_str().unwrap().to_string();
        let cmd=a.command("QueryDelegationOriginal",json!({"delegationRef":a.r(&key),"purpose":"STATUS","queryAllocationRef":a.r("q:QUERY:TEST_QUERY_UNITS")}),json!({"delegation":a.v(&key,&rev),"allocation":a.v("q:QUERY:TEST_QUERY_UNITS",before["revision"].as_str().unwrap())}),true);
        let mut ctx = a.ctx();
        ctx.now = format!("2026-10-29T00:{:02}:00.000Z", n);
        let result = a.b.submit(&canonical(&cmd).unwrap(), &ctx, None).unwrap();
        if n == 8 {
            assert_eq!(result["error"]["code"], "QUERY_BUDGET_EXHAUSTED");
            break;
        }
        assert_eq!(result["status"], "COMMITTED", "{result}");
        // A new request at the same time cannot consume the next opportunity.
        let next = a.command(
            "QueryDelegationOriginal",
            cmd["payload"].clone(),
            cmd["expectedVersions"].clone(),
            true,
        );
        let denied = a.b.submit(&canonical(&next).unwrap(), &ctx, None).unwrap();
        assert_eq!(
            denied["error"]["code"],
            if n == 7 {
                "QUERY_BUDGET_EXHAUSTED"
            } else {
                "QUERY_BACKOFF"
            }
        );
    }
    assert_eq!(
        a.b.allocation_snapshot(&a.ctx(), "q:QUERY:TEST_QUERY_UNITS")
            .unwrap(),
        before
    );
    let db = rusqlite::Connection::open(a.dir.path().join("b.db")).unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM federation_query_intents", [], |r| r
            .get::<_, i64>(
            0
        ))
        .unwrap(),
        8
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM actions", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
}
#[test]
fn two_authorities_hold_prepare_activate_and_seal_without_shadow_root_grants() {
    let (mut a, mut b, key) = activated();
    assert!(b.record(&key)["revision"].is_string());
    assert!(b.record(&key)["controlRevision"].is_string());
    let child = b.record(&key)["workId"].as_str().unwrap().to_string();
    let allocation = protocol::object_id("allocation", &[&child, "MODEL", "TEST_UNITS"]);
    assert_eq!(
        a.b.allocation_snapshot(&a.ctx(), "w:MODEL:TEST_UNITS")
            .unwrap()["childNet"],
        "10"
    );
    assert_eq!(
        b.b.allocation_snapshot(&b.ctx(), &allocation).unwrap()["approved"],
        "10"
    );
    let freeze = b.call(
        "FreezeDelegationSlice",
        json!({"delegationRef":b.r(&key)}),
        json!({"delegation":b.v(&key,"1")}),
        true,
    );
    assert_eq!(freeze["result"]["state"], "FREEZING");
    assert!(
        b.b.open_model_budget(&b.ctx(), &child, "after-freeze", 1)
            .is_err()
    );
    let seal = b.call(
        "SealDelegationSettlement",
        json!({"delegationRef":b.r(&key),"closureEvidenceRefs":[]}),
        json!({"delegation":b.v(&key,"2")}),
        true,
    );
    let mid = b.deliver(&seal, &mut a);
    a.call(
        "ApplyDelegationSettlement",
        json!({"messageId":mid,"delegationRef":a.r(&key)}),
        json!({"delegation":a.v(&key,"1"),"peerHead":a.v("beta","1")}),
        true,
    );
    let after =
        a.b.allocation_snapshot(&a.ctx(), "w:MODEL:TEST_UNITS")
            .unwrap();
    assert_eq!(after["childNet"], "0");
    assert_eq!(after["charged"], "0");
    a.call(
        "ApplyDelegationSettlement",
        json!({"messageId":mid,"delegationRef":a.r(&key)}),
        json!({"delegation":a.v(&key,"2"),"peerHead":a.v("beta","1")}),
        true,
    );
    assert_eq!(
        after,
        a.b.allocation_snapshot(&a.ctx(), "w:MODEL:TEST_UNITS")
            .unwrap()
    );
}
impl Domain {
    fn call_with(&mut self, name: &str, p: Value, v: Value, c: &VerifiedContext) -> Value {
        let cmd = self.command(name, p, v, false);
        let value = self.b.submit(&canonical(&cmd).unwrap(), c, None).unwrap();
        assert_eq!(value["status"], "COMMITTED", "{name}: {value}");
        value
    }
    fn models(
        &mut self,
        w: &str,
        wrev: &str,
        count: usize,
    ) -> (String, String, VerifiedContext, Value) {
        let bound=self.call("BindRun",json!({"workRef":self.r(w),"runId":protocol::object_id("test-run",&[w]),"deploymentRef":self.r("synthetic-deployment"),"scope":{"allowedRefs":[],"purposes":[]},"capabilityRequirements":[],"executionIntent":{"kind":"START"}}),json!({"work":self.v(w,wrev),"contract":self.v(&protocol::object_id("contract",&[w,"0"]),"0")}),false);
        let binding = bound["result"]["bindingRef"]["objectId"]
            .as_str()
            .unwrap()
            .to_string();
        let prepare = bound["result"]["prepareDispatchId"]
            .as_str()
            .unwrap()
            .to_string();
        let mut c = self.ctx();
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
        let confirmed = self.call_with(
            "ConfirmEnvironment",
            json!({"bindingRef":self.r(&binding),"appliedReceiptRef":self.r("receipt")}),
            json!({"binding":self.v(&binding,"0")}),
            &c,
        );
        let active=self.call_with("ActivateBinding",json!({"bindingRef":self.r(&binding),"confirmationRef":confirmed["result"]["confirmationRef"]}),json!({"binding":self.v(&binding,"1")}),&c);
        let dispatch = active["result"]["startDispatchId"]
            .as_str()
            .unwrap()
            .to_string();
        let manifest = self
            .b
            .build_runtime_context(&c, w, &[], "test-work", "2026-10-29T00:00:30.000Z")
            .unwrap();
        let mid = manifest["manifestRef"]["objectId"].as_str().unwrap();
        self.b
            .claim_runtime_start(&c, &binding, &dispatch, mid, &json!({}))
            .unwrap();
        let request = json!({"modelRef":self.r("deepseek-flash"),"maxOutputTokens":"128","contextManifestRef":manifest["manifestRef"],"artifacts":[],"messages":[]});
        for i in 0..count {
            let begin = self
                .b
                .begin_native_operation(&c, &binding, &format!("model-{i}"), "MODEL", &request)
                .unwrap();
            let op = begin["operationRef"]["objectId"].as_str().unwrap();
            let result = json!({"content":"scripted"});
            c.source_observations.insert(op.into(),json!({"purpose":"NATIVE_OPERATION","operationRef":self.r(op),"fingerprint":begin["fingerprint"],"known":true,"result":result}));
            self.b
                .finish_native_operation(&c, op, &result, true)
                .unwrap();
        }
        (binding, dispatch, c, request)
    }
    fn retire(&mut self, binding: &str, dispatch: &str, mut c: VerifiedContext) {
        let p = json!({"bindingRef":self.r(binding),"nativeRef":self.r("same-native-id"),"observationId":"exit","sourceRevision":"1","observation":"EXITED","exitEvidenceRef":self.r("os-exit")});
        c.run_observations.insert("exit".into(),json!({"payload":p,"nativeRef":self.r("same-native-id"),"startDispatchId":dispatch,"processIdentity":{"pid":"10","creationTime":"20"},"engineBuild":{"kind":"APPLICATION_RELEASE","schemaVersion":"1","algorithm":"SHA-256","hex":"b".repeat(64)},"jobZeroActive":true,"cleanupComplete":true,"inflightStartCleared":true}));
        self.call_with("ObserveRun", p, json!({}), &c);
    }
}
#[test]
fn original_metered_calls_settle_50_8_10_3_to_39_and_stop_frozen_egress() {
    let (mut a, mut b) = pair();
    let (binding, dispatch, c, _) = a.models("w", "0", 8);
    a.retire(&binding, &dispatch, c);
    let offer = a.offer(&b);
    let key = offer["result"]["objectRef"]["objectId"]
        .as_str()
        .unwrap()
        .to_string();
    let mid = a.deliver(&offer, &mut b);
    let prepared=b.call("PrepareDelegation",json!({"messageId":mid,"ownerRef":b.r("owner"),"dispositionAllocationRef":b.r("q:QUERY:TEST_QUERY_UNITS"),"dispositionReserve":"8","approvalRef":b.r("approval")}),json!({"inbox":b.v(&mid,"0"),"peerHead":b.v("alpha","1"),"dispositionAllocation":b.v("q:QUERY:TEST_QUERY_UNITS","0")}),true);
    let mid = b.deliver(&prepared, &mut a);
    let grant = a.call(
        "GrantDelegation",
        json!({"messageId":mid,"delegationRef":a.r(&key)}),
        json!({"delegation":a.v(&key,"0"),"parent":a.v("w","1"),"peerHead":a.v("beta","1")}),
        true,
    );
    let mid = a.deliver(&grant, &mut b);
    let active = b.call(
        "ActivateDelegation",
        json!({"messageId":mid,"delegationRef":b.r(&key)}),
        json!({"delegation":b.v(&key,"0"),"peerHead":b.v("alpha","1")}),
        true,
    );
    b.deliver(&active, &mut a);
    let child = b.record(&key)["workId"].as_str().unwrap().to_string();
    let (binding, dispatch, c, request) = b.models(&child, "0", 3);
    let before =
        a.b.allocation_snapshot(&a.ctx(), "w:MODEL:TEST_UNITS")
            .unwrap();
    assert_eq!(before["charged"], "8");
    assert_eq!(before["childNet"], "10");
    b.call(
        "FreezeDelegationSlice",
        json!({"delegationRef":b.r(&key)}),
        json!({"delegation":b.v(&key,"1")}),
        true,
    );
    assert!(
        b.b.begin_native_operation(&c, &binding, "after-freeze", "MODEL", &request)
            .is_err()
    );
    let blocked = b.command(
        "SealDelegationSettlement",
        json!({"delegationRef":b.r(&key),"closureEvidenceRefs":[]}),
        json!({"delegation":b.v(&key,"2")}),
        true,
    );
    assert_eq!(b.submit(&blocked)["error"]["code"], "UNRESOLVED_EXPOSURE");
    b.retire(&binding, &dispatch, c);
    let seal = b.call(
        "SealDelegationSettlement",
        json!({"delegationRef":b.r(&key),"closureEvidenceRefs":[]}),
        json!({"delegation":b.v(&key,"2")}),
        true,
    );
    let e = b.envelope(&seal);
    let final_slice = &e["statement"]["payload"]["finalVector"][0];
    assert_eq!(final_slice["charged"], "3");
    assert_eq!(final_slice["unusedReturn"], "7");
    assert_eq!(final_slice["usageRefs"].as_array().unwrap().len(), 3);
    let mid = b.deliver(&seal, &mut a);
    a.call(
        "ApplyDelegationSettlement",
        json!({"messageId":mid,"delegationRef":a.r(&key)}),
        json!({"delegation":a.v(&key,"1"),"peerHead":a.v("beta","1")}),
        true,
    );
    let after =
        a.b.allocation_snapshot(&a.ctx(), "w:MODEL:TEST_UNITS")
            .unwrap();
    assert_eq!(after["charged"], "11");
    assert_eq!(after["childNet"], "0");
    assert_eq!(
        50 - after["charged"].as_str().unwrap().parse::<i64>().unwrap(),
        39
    );
    for _ in 0..10 {
        a.call(
            "ApplyDelegationSettlement",
            json!({"messageId":mid,"delegationRef":a.r(&key)}),
            json!({"delegation":a.v(&key,"2"),"peerHead":a.v("beta","1")}),
            true,
        );
    }
    assert_eq!(
        after,
        a.b.allocation_snapshot(&a.ctx(), "w:MODEL:TEST_UNITS")
            .unwrap()
    );
}

#[test]
fn independent_node_vectors_match_rust_and_old_namespace_conflicts() {
    let vectors: Value =
        serde_json::from_str(include_str!("../contracts/federation/vectors.json")).unwrap();
    for (c, g) in vectors["positive"]
        .as_array()
        .unwrap()
        .iter()
        .zip(vectors["golden"].as_array().unwrap())
    {
        federation::validate(c).unwrap();
        assert_eq!(protocol::command_fingerprint(c).unwrap(), g["fingerprint"]);
    }
    for e in vectors["messages"].as_array().unwrap() {
        federation_messages::verify(e, vectors["publicKey"].as_str().unwrap()).unwrap();
    }
    let mut a = Domain::new("d", 1);
    let mut command = vectors["positive"][0].clone();
    command["expectedVersions"]["domain"] = a.versions()["domain"].clone();
    // Shape vector has no independent qualification approval; it must remain rejected.
    let result = a.submit(&command);
    assert_eq!(result["status"], "REJECTED");
    let mut old: Value = serde_json::from_slice(&wire(
        "f1",
        "SetDomainMode",
        json!({"mode":"DRAINING","scopeRefs":[],"reason":"test","evidenceRefs":[]}),
        versions(),
    ))
    .unwrap();
    old["requestId"] = command["requestId"].clone();
    let result = a.submit(&old);
    assert_eq!(result["error"]["code"], "IDEMPOTENCY_CONFLICT");
}
#[test]
fn duplicate_message_and_different_message_same_grant_do_not_import_twice() {
    let (a, mut b, key) = activated();
    let child = b.record(&key)["workId"].as_str().unwrap().to_string();
    let allocation = protocol::object_id("allocation", &[&child, "MODEL", "TEST_UNITS"]);
    let before = b.b.allocation_snapshot(&b.ctx(), &allocation).unwrap();
    // Re-sign a persisted grant with a new transport message identity; the grant itself is unchanged.
    let a_out =
        a.b.federation_outbox(
            &a.ctx(),
            &protocol::object_id(
                "fm",
                &[
                    "alpha",
                    "beta",
                    &protocol::object_id("stream", &["beta", &key]),
                    "2",
                ],
            ),
        )
        .unwrap();
    let e = federation_messages::sign(&a_out, "key", &a.secret).unwrap();
    let duplicate =
        b.b.receive_federation(&b.ctx(), &canonical(&e).unwrap(), None)
            .unwrap();
    assert_eq!(duplicate["duplicate"], true);
    assert_eq!(duplicate["state"], "APPLIED");
    let mut changed = a_out;
    changed["streamSeq"] = "3".into();
    changed["messageId"] = "second-transport-message".into();
    changed["payloadDigest"] = federation_messages::payload_digest(&changed)
        .unwrap()
        .into();
    let e = federation_messages::sign(&changed, "key", &a.secret).unwrap();
    b.b.receive_federation(&b.ctx(), &canonical(&e).unwrap(), None)
        .unwrap();
    b.call(
        "ActivateDelegation",
        json!({"messageId":"second-transport-message","delegationRef":b.r(&key)}),
        json!({"delegation":b.v(&key,"1"),"peerHead":b.v("alpha","1")}),
        true,
    );
    assert_eq!(
        before,
        b.b.allocation_snapshot(&b.ctx(), &allocation).unwrap()
    );
}
#[test]
fn lost_offer_reply_and_cold_original_result_never_hold_twice() {
    let (mut a, b) = pair();
    let out = a.offer(&b);
    let key = out["result"]["objectRef"]["objectId"]
        .as_str()
        .unwrap()
        .to_string();
    let expected =
        a.b.allocation_snapshot(&a.ctx(), "w:MODEL:TEST_UNITS")
            .unwrap();
    let path = a.dir.path().join("b.db");
    let replacement = Store::open(&a.dir.path().join("unused.db")).unwrap();
    let old = std::mem::replace(&mut a.b, replacement);
    drop(old);
    a.b = Store::open(&path).unwrap();
    assert_eq!(
        a.b.domain_snapshot(&a.ctx()).unwrap()["mode"],
        "RECOVERY_ONLY"
    );
    assert_eq!(
        a.b.allocation_snapshot(&a.ctx(), "w:MODEL:TEST_UNITS")
            .unwrap(),
        expected
    );
    assert_eq!(a.record(&key)["phase"], "HELD");
    let duplicate=a.command("OfferDelegation",json!({"delegationId":"another","peerDomain":"beta","peerRevision":"1","approvalRef":a.r("approval"),"contract":a.record(&key)["contract"]}),json!({"parent":a.v("w","1"),"contract":a.v("contract:w:0","0"),"allocation":a.v("w:MODEL:TEST_UNITS","1"),"dispositionAllocation":a.v("q:QUERY:TEST_QUERY_UNITS","1"),"peerHead":a.v("beta","1")}),true);
    assert_eq!(a.submit(&duplicate)["error"]["code"], "DOMAIN_NOT_SERVING");
}
#[test]
fn stop_before_offer_blocks_late_preparation_even_with_a_control_gap() {
    let (mut a, mut b) = pair();
    let offered = a.offer(&b);
    let offer = a.envelope(&offered);
    let key = offered["result"]["objectRef"]["objectId"]
        .as_str()
        .unwrap()
        .to_string();
    let stopped = a.call(
        "RequestDelegationStop",
        json!({"delegationRef":a.r(&key),"reason":"cancel"}),
        json!({"delegation":a.v(&key,"0")}),
        true,
    );
    assert_eq!(
        a.b.allocation_snapshot(&a.ctx(), "w:MODEL:TEST_UNITS")
            .unwrap()["childNet"],
        "0"
    );
    let mut control = a.envelope(&stopped)["statement"].clone();
    control["streamSeq"] = "7".into();
    control["messageId"] = "late-control".into();
    control["payloadDigest"] = federation_messages::payload_digest(&control)
        .unwrap()
        .into();
    let envelope = federation_messages::sign(&control, "key", &a.secret).unwrap();
    assert_eq!(
        b.b.receive_federation(&b.ctx(), &canonical(&envelope).unwrap(), None)
            .unwrap()["state"],
        "BUFFERED_GAP"
    );
    b.b.receive_federation(&b.ctx(), &canonical(&offer).unwrap(), None)
        .unwrap();
    let mid = offer["statement"]["messageId"].as_str().unwrap();
    let cmd=b.command("PrepareDelegation",json!({"messageId":mid,"ownerRef":b.r("owner"),"dispositionAllocationRef":b.r("q:QUERY:TEST_QUERY_UNITS"),"dispositionReserve":"8","approvalRef":b.r("approval")}),json!({"inbox":b.v(mid,"0"),"peerHead":b.v("alpha","1"),"dispositionAllocation":b.v("q:QUERY:TEST_QUERY_UNITS","0")}),true);
    let result = b.submit(&cmd);
    assert_ne!(result["status"], "COMMITTED");
    assert!(b.b.federation_snapshot(&b.ctx(), Some(&key)).is_err());
}
#[test]
fn same_number_changed_statement_persists_dispute_and_blocks_existing_child() {
    let (a, mut b, key) = activated();
    let child = b.record(&key)["workId"].as_str().unwrap().to_string();
    let stream = protocol::object_id("stream", &["beta", &key]);
    let id = protocol::object_id("fm", &["alpha", "beta", &stream, "2"]);
    let mut s = a.b.federation_outbox(&a.ctx(), &id).unwrap();
    s["payload"]["slices"][0]["amount"] = "11".into();
    s["payloadDigest"] = federation_messages::payload_digest(&s).unwrap().into();
    let e = federation_messages::sign(&s, "key", &a.secret).unwrap();
    let response =
        b.b.receive_federation(&b.ctx(), &canonical(&e).unwrap(), None)
            .unwrap();
    assert_eq!(response["state"], "DISPUTED");
    assert!(
        b.b.open_model_budget(&b.ctx(), &child, "after-dispute", 1)
            .is_err()
    );
}
#[test]
fn wrong_audience_tenant_installation_epoch_key_and_body_auth_never_admit() {
    let (mut a, mut b) = pair();
    let out = a.offer(&b);
    let original = a.envelope(&out);
    for (field, value) in [
        ("tenant", "other"),
        ("receiverDomain", "other"),
        ("senderInstallationId", "00000000000000000000000000000000"),
        ("authorityEpoch", "2"),
    ] {
        let mut s = original["statement"].clone();
        s[field] = value.into();
        s["payloadDigest"] = federation_messages::payload_digest(&s).unwrap().into();
        let e = federation_messages::sign(&s, "key", &a.secret).unwrap();
        assert!(
            b.b.receive_federation(&b.ctx(), &canonical(&e).unwrap(), None)
                .is_err()
        );
    }
    let bad = federation_messages::sign(&original["statement"], "key", &[9; 32]).unwrap();
    assert!(
        b.b.receive_federation(&b.ctx(), &canonical(&bad).unwrap(), None)
            .is_err()
    );
    let mut unauthenticated = b.ctx();
    unauthenticated.permissions.clear();
    assert!(
        b.b.receive_federation(&unauthenticated, &canonical(&original).unwrap(), None)
            .is_err()
    );
    let mut forged = original.clone();
    forged["authenticated"] = true.into();
    assert!(
        b.b.receive_federation(&b.ctx(), &canonical(&forged).unwrap(), None)
            .is_err()
    );
}
#[test]
fn verified_meter_correction_keeps_real_overrun_and_returns_zero() {
    let (mut a, b) = pair();
    let (binding, dispatch, c, _) = a.models("w", "0", 8);
    a.retire(&binding, &dispatch, c);
    let (mut a, mut b, key) = activate_pair(a, b);
    let child = b.record(&key)["workId"].as_str().unwrap().to_string();
    let (binding, dispatch, mut c, _) = b.models(&child, "0", 1);
    let op = protocol::object_id("native-operation", &[&binding, "model-0"]);
    let bill = protocol::object_id("native-bill", &[&op]);
    let old = protocol::object_id(
        "usage",
        &["native-call-meter", "deepseek-dev", "call", &bill, "1"],
    );
    let p = json!({"meterAuthority":b.r("native-call-meter"),"accountRef":b.r("deepseek-dev"),"resourceDimension":"MODEL","unit":"TEST_UNITS","billableInvocationRef":b.r(&op),"streamId":"call","recordId":bill,"revision":"2","mode":"CUMULATIVE","amount":"12","finalFlag":true,"correctionOf":b.r(&old),"evidenceRef":b.r("corrected-invoice")});
    c.verified_evidence.insert("corrected-invoice".into());
    c.meter_observations
        .insert("corrected-invoice".into(), p.clone());
    b.call_with("RecordUsage", p, json!({}), &c);
    b.retire(&binding, &dispatch, c);
    b.call(
        "FreezeDelegationSlice",
        json!({"delegationRef":b.r(&key)}),
        json!({"delegation":b.v(&key,"1")}),
        true,
    );
    let seal = b.call(
        "SealDelegationSettlement",
        json!({"delegationRef":b.r(&key),"closureEvidenceRefs":[]}),
        json!({"delegation":b.v(&key,"2")}),
        true,
    );
    let e = b.envelope(&seal);
    assert_eq!(e["statement"]["payload"]["finalVector"][0]["charged"], "12");
    assert_eq!(
        e["statement"]["payload"]["finalVector"][0]["unusedReturn"],
        "0"
    );
    assert_eq!(e["statement"]["payload"]["finalVector"][0]["overrun"], "2");
    let mid = b.deliver(&seal, &mut a);
    a.call(
        "ApplyDelegationSettlement",
        json!({"messageId":mid,"delegationRef":a.r(&key)}),
        json!({"delegation":a.v(&key,"1"),"peerHead":a.v("beta","1")}),
        true,
    );
    let after =
        a.b.allocation_snapshot(&a.ctx(), "w:MODEL:TEST_UNITS")
            .unwrap();
    assert_eq!(after["charged"], "20");
    assert_eq!(after["childNet"], "0");
    assert_eq!(
        50 - after["charged"].as_str().unwrap().parse::<i64>().unwrap(),
        30
    );
}
#[test]
fn new_request_id_cannot_copy_the_original_business_obligation() {
    let (mut a, b) = pair();
    let first = a.offer(&b);
    let key = first["result"]["objectRef"]["objectId"]
        .as_str()
        .unwrap()
        .to_string();
    let d = a.record(&key);
    let duplicate=a.command("OfferDelegation",json!({"delegationId":"other","peerDomain":"beta","peerRevision":"1","contract":d["contract"],"approvalRef":a.r("approval")}),json!({"parent":a.v("w","1"),"contract":a.v("contract:w:0","0"),"allocation":a.v("w:MODEL:TEST_UNITS","1"),"dispositionAllocation":a.v("q:QUERY:TEST_QUERY_UNITS","1"),"peerHead":a.v("beta","1")}),true);
    assert_eq!(a.submit(&duplicate)["error"]["code"], "CONFLICT_HELD");
    assert_eq!(
        a.b.allocation_snapshot(&a.ctx(), "w:MODEL:TEST_UNITS")
            .unwrap()["childNet"],
        "10"
    );
}
fn prepared_pair() -> (Domain, Domain, String, Value) {
    let (mut a, mut b) = pair();
    let offer = a.offer(&b);
    let key = offer["result"]["objectRef"]["objectId"]
        .as_str()
        .unwrap()
        .to_string();
    let mid = a.deliver(&offer, &mut b);
    let prepared=b.call("PrepareDelegation",json!({"messageId":mid,"ownerRef":b.r("owner"),"dispositionAllocationRef":b.r("q:QUERY:TEST_QUERY_UNITS"),"dispositionReserve":"8","approvalRef":b.r("approval")}),json!({"inbox":b.v(&mid,"0"),"peerHead":b.v("alpha","1"),"dispositionAllocation":b.v("q:QUERY:TEST_QUERY_UNITS","0")}),true);
    (a, b, key, prepared)
}
#[test]
fn cancel_winner_blocks_late_prepared_and_grant_winner_retains_whole_hold() {
    let (mut a, b, key, prepared) = prepared_pair();
    let mid = b.deliver(&prepared, &mut a);
    a.call(
        "RequestDelegationStop",
        json!({"delegationRef":a.r(&key),"reason":"cancel"}),
        json!({"delegation":a.v(&key,"0")}),
        true,
    );
    let command = a.command(
        "GrantDelegation",
        json!({"messageId":mid,"delegationRef":a.r(&key)}),
        json!({"delegation":a.v(&key,"1"),"parent":a.v("w","1"),"peerHead":a.v("beta","1")}),
        true,
    );
    assert_ne!(a.submit(&command)["status"], "COMMITTED");
    assert_eq!(
        a.b.allocation_snapshot(&a.ctx(), "w:MODEL:TEST_UNITS")
            .unwrap()["childNet"],
        "0"
    );
    let (mut a, _b, key) = activated();
    a.call(
        "RequestDelegationStop",
        json!({"delegationRef":a.r(&key),"reason":"cancel"}),
        json!({"delegation":a.v(&key,"1")}),
        true,
    );
    assert_eq!(
        a.b.allocation_snapshot(&a.ctx(), "w:MODEL:TEST_UNITS")
            .unwrap()["childNet"],
        "10"
    );
}
#[test]
fn expired_never_imported_grant_is_permanently_rejected_and_sealed_before_return() {
    let (mut a, mut b, key, prepared) = prepared_pair();
    let mid = b.deliver(&prepared, &mut a);
    let granted = a.call(
        "GrantDelegation",
        json!({"messageId":mid,"delegationRef":a.r(&key)}),
        json!({"delegation":a.v(&key,"0"),"parent":a.v("w","1"),"peerHead":a.v("beta","1")}),
        true,
    );
    let mid = a.deliver(&granted, &mut b);
    let mut cmd = b.command(
        "ActivateDelegation",
        json!({"messageId":mid,"delegationRef":b.r(&key)}),
        json!({"delegation":b.v(&key,"0"),"peerHead":b.v("alpha","1")}),
        true,
    );
    cmd["deadline"] = "2026-11-03T00:00:00.000Z".into();
    let mut c = b.ctx();
    c.now = "2026-10-30T00:00:01.000Z".into();
    let rejected = b.b.submit(&canonical(&cmd).unwrap(), &c, None).unwrap();
    assert_eq!(rejected["result"]["state"], "REJECTED_EXPIRED");
    assert_eq!(
        a.b.allocation_snapshot(&a.ctx(), "w:MODEL:TEST_UNITS")
            .unwrap()["childNet"],
        "10"
    );
    let mut seal = b.command(
        "SealDelegationSettlement",
        json!({"delegationRef":b.r(&key),"closureEvidenceRefs":[]}),
        json!({"delegation":b.v(&key,"1")}),
        true,
    );
    seal["deadline"] = "2026-11-03T00:00:00.000Z".into();
    let sealed = b.b.submit(&canonical(&seal).unwrap(), &c, None).unwrap();
    assert_eq!(sealed["status"], "COMMITTED", "{sealed}");
    let id = sealed["result"]["outboxRefs"][0]["objectId"]
        .as_str()
        .unwrap();
    let s = b.b.federation_outbox(&c, id).unwrap();
    assert_eq!(s["payload"]["finalVector"][0]["charged"], "0");
    let e = federation_messages::sign(&s, "key", &b.secret).unwrap();
    let mut ac = a.ctx();
    ac.now = c.now.clone();
    a.b.receive_federation(&ac, &canonical(&e).unwrap(), None)
        .unwrap();
    let mut apply = a.command(
        "ApplyDelegationSettlement",
        json!({"messageId":id,"delegationRef":a.r(&key)}),
        json!({"delegation":a.v(&key,"1"),"peerHead":a.v("beta","1")}),
        true,
    );
    apply["deadline"] = "2026-11-03T00:00:00.000Z".into();
    assert_eq!(
        a.b.submit(&canonical(&apply).unwrap(), &ac, None).unwrap()["status"],
        "COMMITTED"
    );
    assert_eq!(
        a.b.allocation_snapshot(&ac, "w:MODEL:TEST_UNITS").unwrap()["childNet"],
        "0"
    );
    assert_eq!(
        b.b.submit(&canonical(&cmd).unwrap(), &c, None).unwrap(),
        rejected
    );
}
#[test]
fn receive_before_commit_rolls_back_and_after_commit_reply_loss_uses_original_record() {
    let (mut a, mut b) = pair();
    let out = a.offer(&b);
    let e = a.envelope(&out);
    let raw = canonical(&e).unwrap();
    assert_eq!(
        b.b.receive_federation(&b.ctx(), &raw, Some("before_commit"))
            .unwrap_err(),
        "INJECTED_BEFORE_COMMIT"
    );
    assert_eq!(
        b.b.receive_federation(&b.ctx(), &raw, Some("after_commit"))
            .unwrap_err(),
        "INJECTED_AFTER_COMMIT"
    );
    let original = b.b.receive_federation(&b.ctx(), &raw, None).unwrap();
    assert_eq!(original["duplicate"], true);
    assert_eq!(original["state"], "READY");
    let path = b.dir.path().join("b.db");
    let temporary = Store::open(&b.dir.path().join("unused.db")).unwrap();
    drop(std::mem::replace(&mut b.b, temporary));
    b.b = Store::open(&path).unwrap();
    assert_eq!(
        b.b.receive_federation(&b.ctx(), &raw, None).unwrap(),
        original
    );
}
#[test]
fn reverse_direction_uses_fresh_independent_work_and_installations() {
    let mut a = Domain::new("beta", 2);
    let mut b = Domain::new("alpha", 1);
    a.work("w", "MODEL", "TEST_UNITS", "scope");
    a.work("q", "QUERY", "TEST_QUERY_UNITS", "query-scope");
    b.work("q", "QUERY", "TEST_QUERY_UNITS", "query-scope");
    a.peer(&b);
    b.peer(&a);
    let (a, b, key) = activate_pair(a, b);
    assert_eq!(a.record(&key)["role"], "SOURCE");
    assert_eq!(b.record(&key)["role"], "TARGET");
    assert_ne!(
        a.b.federation_snapshot(&a.ctx(), None).unwrap()["installationId"],
        b.b.federation_snapshot(&b.ctx(), None).unwrap()["installationId"]
    );
}
#[test]
fn offer_write_cuts_are_atomic_and_original_result_survives_reply_loss_and_restart() {
    let (mut template, other) = pair();
    template.offer(&other);
    let read = rusqlite::Connection::open_with_flags(
        template.dir.path().join("b.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let bytes: Vec<u8> = read
        .query_row(
            "SELECT canonical_body FROM command_inbox WHERE request_id=?1",
            [format!("req-{}", template.next)],
            |r| r.get(0),
        )
        .unwrap();
    drop(read);
    let (mut a, _b) = pair();
    let c = with_approval(a.ctx(), &bytes, "approvalRef");
    assert_eq!(
        a.b.submit(&bytes, &c, Some("before_commit")).unwrap_err(),
        "INJECTED_BEFORE_COMMIT"
    );
    assert_eq!(
        a.b.allocation_snapshot(&a.ctx(), "w:MODEL:TEST_UNITS")
            .unwrap()["childNet"],
        "0"
    );
    assert_eq!(
        a.b.submit(&bytes, &c, Some("after_commit")).unwrap_err(),
        "INJECTED_AFTER_COMMIT"
    );
    let original = a.b.submit(&bytes, &c, None).unwrap();
    assert_eq!(original["status"], "COMMITTED");
    let balance =
        a.b.allocation_snapshot(&a.ctx(), "w:MODEL:TEST_UNITS")
            .unwrap();
    assert_eq!(balance["childNet"], "10");
    let path = a.dir.path().join("b.db");
    let other = Store::open(&a.dir.path().join("unused.db")).unwrap();
    drop(std::mem::replace(&mut a.b, other));
    a.b = Store::open(&path).unwrap();
    assert_eq!(a.b.submit(&bytes, &a.ctx(), None).unwrap(), original);
    assert_eq!(
        a.b.allocation_snapshot(&a.ctx(), "w:MODEL:TEST_UNITS")
            .unwrap(),
        balance
    );
}
#[test]
fn gap_control_application_is_durable_without_advancing_contiguous_history() {
    let (mut a, mut b) = pair();
    let offered = a.offer(&b);
    let key = offered["result"]["objectRef"]["objectId"]
        .as_str()
        .unwrap()
        .to_string();
    let stopped = a.call(
        "RequestDelegationStop",
        json!({"delegationRef":a.r(&key),"reason":"cancel"}),
        json!({"delegation":a.v(&key,"0")}),
        true,
    );
    let mut s = a.envelope(&stopped)["statement"].clone();
    s["messageId"] = "control-gap".into();
    s["streamSeq"] = "7".into();
    s["payloadDigest"] = federation_messages::payload_digest(&s).unwrap().into();
    let e = federation_messages::sign(&s, "key", &a.secret).unwrap();
    let raw = canonical(&e).unwrap();
    b.b.receive_federation(&b.ctx(), &raw, None).unwrap();
    let applied = b.call(
        "ApplyDelegationStop",
        json!({"messageId":"control-gap"}),
        json!({"inbox":b.v("control-gap","0"),"peerHead":b.v("alpha","1")}),
        true,
    );
    let receipt = b.b.receive_federation(&b.ctx(), &raw, None).unwrap();
    assert_eq!(receipt["state"], "APPLIED");
    assert_eq!(receipt["result"], applied["result"]);
}
#[test]
fn the_two_domain_contract_rejects_a_third_peer_even_if_locally_approved() {
    let (mut a, _b) = pair();
    let third = Domain::new("third", 3);
    let installation =
        third.b.federation_snapshot(&third.ctx(), None).unwrap()["installationId"].clone();
    let public = federation_messages::hex(
        &ed25519_dalek::SigningKey::from_bytes(&third.secret)
            .verifying_key()
            .to_bytes(),
    );
    let profile = json!({"peerDomain":"third","stableAuthority":"stable-third","installationId":installation,"authorityEpoch":"1","revision":"1","state":"ACTIVE","keys":[{"keyId":"key","publicKeyHex":public,"notAfter":"2026-11-04T00:00:00.000Z"}],"qualification":"DEV_BOUNDED","assessorRef":a.r("operator"),"evidenceRefs":[a.r("qualification")],"validUntil":"2026-11-04T00:00:00.000Z","protocolDigest":federation::protocol_digest(),"retentionDays":"30","queryWindowDays":"30","maxClockSkewSeconds":"5"});
    let cmd = a.command(
        "RegisterFederationPeer",
        json!({"peer":profile,"approvalRef":a.r("approval")}),
        json!({"peerHead":a.v("third","0")}),
        true,
    );
    assert_eq!(a.submit(&cmd)["error"]["code"], "UNSUPPORTED_PEER_TOPOLOGY");
}

#[test]
fn signed_peer_result_is_retained_once_without_source_billing_or_acceptance() {
    let (mut a, b, key) = activated();
    let db = rusqlite::Connection::open(b.dir.path().join("b.db")).unwrap();
    let bytes: Vec<u8> = db
        .query_row(
            "SELECT body FROM federation_outbox WHERE kind='ACTIVATED'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let mut s: Value = serde_json::from_slice(&bytes).unwrap();
    let d = b.record(&key);
    let child = b.r(d["workId"].as_str().unwrap());
    let artifact = json!({"ref":b.r("report"),"digest":{"kind":"ARTIFACT_CONTENT","schemaVersion":"1","algorithm":"SHA-256","hex":"a".repeat(64)},"sizeBytes":"12","mediaType":"text/plain","storageVersion":"1"});
    let evidence = json!({"delegationId":key,"childRef":child,"grantId":d["grantId"],"contractDigest":d["contractDigest"],"kind":"RESULT","artifactRef":artifact,"sourceRevision":"1","sourceIdentity":"beta","resultPackage":{"packageRef":b.r("package"),"childRef":child,"grantId":d["grantId"],"contractDigest":d["contractDigest"],"resultCriteriaRevision":"0","expectedResultContractDigest":"b".repeat(64),"artifactRefs":[artifact],"sourceUsageRefs":[],"sourceWatermark":"1","unresolvedRefs":[],"ownerRefs":[b.r("owner")]}});
    s["kind"] = "EVIDENCE".into();
    s["payload"] = evidence.clone();
    s["messageId"] = "peer-report-original".into();
    s["streamSeq"] = "3".into();
    s["payloadDigest"] = federation_messages::payload_digest(&s).unwrap().into();
    let envelope = federation_messages::sign(&s, "key", &b.secret).unwrap();
    assert_eq!(
        a.b.receive_federation(&a.ctx(), &canonical(&envelope).unwrap(), None)
            .unwrap()["state"],
        "READY"
    );
    let payload = json!({"messageId":"peer-report-original","evidence":evidence});
    let rev = a.record(&key)["revision"].as_str().unwrap().to_string();
    let v = json!({"delegation":a.v(&key,&rev),"peerHead":a.v("beta","1")});
    let result = a.call("RecordDelegationEvidence", payload.clone(), v.clone(), true);
    assert_eq!(result["result"]["state"], "PEER_EVIDENCE_RETAINED");
    assert_eq!(
        a.call("RecordDelegationEvidence", payload, v, true)["result"],
        result["result"]
    );
    assert_eq!(
        a.b.allocation_snapshot(&a.ctx(), "w:MODEL:TEST_UNITS")
            .unwrap()["charged"],
        "0"
    );
    let db = rusqlite::Connection::open(a.dir.path().join("b.db")).unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM federation_evidence", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn activation_and_stop_receipts_adopt_only_original_authority_without_finality() {
    let (mut a, mut b, key) = activated();
    let db = rusqlite::Connection::open(b.dir.path().join("b.db")).unwrap();
    let bytes: Vec<u8> = db
        .query_row(
            "SELECT body FROM federation_outbox WHERE kind='ACTIVATED'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let statement: Value = serde_json::from_slice(&bytes).unwrap();
    let mid = statement["messageId"].as_str().unwrap();
    let context = a.ctx();
    let adopted = a.b.apply_federation_receipt(&context, mid, None).unwrap();
    assert_eq!(adopted["state"], "ACTIVE");
    assert_eq!(
        a.b.apply_federation_receipt(&context, mid, None).unwrap(),
        adopted
    );
    assert_eq!(a.record(&key)["phase"], "ACTIVE");
    assert_eq!(
        a.b.allocation_snapshot(&a.ctx(), "w:MODEL:TEST_UNITS")
            .unwrap()["childNet"],
        "10"
    );
    let stopped = a.call(
        "RequestDelegationStop",
        json!({"delegationRef":a.r(&key),"reason":"cancel"}),
        json!({"delegation":a.v(&key,"2")}),
        true,
    );
    let stop = a.deliver(&stopped, &mut b);
    let ack = b.call(
        "ApplyDelegationStop",
        json!({"messageId":stop}),
        json!({"inbox":b.v(&stop,"0"),"peerHead":b.v("alpha","1")}),
        true,
    );
    let ack = b.deliver(&ack, &mut a);
    assert_eq!(
        a.b.apply_federation_receipt(&a.ctx(), &ack, Some("after_commit"))
            .unwrap_err(),
        "INJECTED_AFTER_COMMIT"
    );
    let r = a.b.apply_federation_receipt(&a.ctx(), &ack, None).unwrap();
    assert_eq!(r["state"], "ADMISSION_BLOCKED");
    assert_eq!(r["workersExited"], false);
    assert_eq!(r["costFinal"], false);
    assert_eq!(a.record(&key)["phase"], "STOP_REQUESTED");
    let mut denied = a.ctx();
    denied.permissions.remove("federation.gateway");
    assert_eq!(
        a.b.apply_federation_receipt(&denied, &ack, None)
            .unwrap_err(),
        "DENIED"
    );
}

#[test]
fn federation_wait_hydrates_early_original_receipt_and_rechecks_stop() {
    let (mut a, b, key) = activated();
    let db = rusqlite::Connection::open(b.dir.path().join("b.db")).unwrap();
    let mid: String = db
        .query_row(
            "SELECT message_id FROM federation_outbox WHERE kind='ACTIVATED'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    a.b.apply_federation_receipt(&a.ctx(), &mid, None).unwrap();
    let bound=a.call("BindRun",json!({"workRef":a.r("w"),"runId":"wait-run","deploymentRef":a.r("synthetic-deployment"),"scope":{"allowedRefs":[],"purposes":[]},"capabilityRequirements":[],"executionIntent":{"kind":"START"}}),json!({"work":a.v("w","1"),"contract":a.v("contract:w:0","0")}),false);
    let binding = bound["result"]["bindingRef"]["objectId"].as_str().unwrap();
    a.b.register_runtime_callback(&a.ctx(), "fed-callback", binding, "fed-wait", 0, 1, &key)
        .unwrap();
    let installation = b.b.federation_snapshot(&b.ctx(), None).unwrap()["installationId"].clone();
    let condition = json!({"kind":"DELEGATION_STATUS","delegationRef":a.r(&key),"peerDomain":"beta","senderInstallationId":installation,"authorityEpoch":"1","grantId":a.record(&key)["grantId"],"acceptedStateSet":["ACTIVE"],"minimumAppliedRevision":"1","contractRevision":"0"});
    a.b.register_runtime_principal(&a.ctx(), "owner", "HUMAN")
        .unwrap();
    let registered=a.call("RegisterWait",json!({"workRef":a.r("w"),"waitId":"fed-wait","generation":"0","conditionVersion":"1","condition":condition,"correlationRef":a.r(&key),"fromCursor":"0","deadline":"2026-10-30T00:00:00.000Z","ownerRef":a.r("owner")}),json!({"work":a.v("w","1")}),true);
    assert_eq!(registered["result"]["state"], "READY");
    let wait = registered["result"]["waitRef"]["objectId"]
        .as_str()
        .unwrap();
    let db = rusqlite::Connection::open(a.dir.path().join("b.db")).unwrap();
    let signal: String = db
        .query_row(
            "SELECT signal_id FROM signals WHERE wait_id='fed-wait'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let stopped = a.call(
        "RequestDelegationStop",
        json!({"delegationRef":a.r(&key),"reason":"cancel"}),
        json!({"delegation":a.v(&key,"2")}),
        true,
    );
    assert_eq!(stopped["status"], "COMMITTED");
    let consume = a.command(
        "ConsumeWait",
        json!({"waitRef":a.r(wait),"signalRef":a.r(&signal)}),
        json!({"wait":a.v(wait,"0")}),
        true,
    );
    assert_eq!(a.submit(&consume)["error"]["code"], "DENIED");
    assert_eq!(
        a.b.allocation_snapshot(&a.ctx(), "w:MODEL:TEST_UNITS")
            .unwrap()["childNet"],
        "10"
    );
}

#[test]
fn federation_query_meter_uses_original_reservation_once_and_preserves_other_holds() {
    let (mut a, _b, key) = activated();
    let queried=a.call("QueryDelegationOriginal",json!({"delegationRef":a.r(&key),"purpose":"STATUS","queryAllocationRef":a.r("q:QUERY:TEST_QUERY_UNITS")}),json!({"delegation":a.v(&key,"1"),"allocation":a.v("q:QUERY:TEST_QUERY_UNITS","1")}),true);
    let s = a.envelope(&queried);
    let query = s["statement"]["payload"]["queryId"].as_str().unwrap();
    let p = json!({"meterAuthority":a.r("original-query-meter"),"accountRef":a.r("query-account"),"resourceDimension":"QUERY","unit":"TEST_QUERY_UNITS","billableInvocationRef":a.r(query),"streamId":query,"recordId":"original-query-bill","revision":"1","mode":"CUMULATIVE","amount":"1","finalFlag":true,"evidenceRef":a.r("query-bill")});
    let command = a.command("RecordUsage", p.clone(), json!({}), false);
    let mut c = a.ctx();
    c.verified_evidence.insert("query-bill".into());
    c.meter_observations.insert("query-bill".into(), p.clone());
    assert_eq!(
        a.b.submit(&canonical(&command).unwrap(), &a.ctx(), None)
            .unwrap()["error"]["code"],
        "EVIDENCE_REQUIRED"
    );
    let first = a.b.submit(&canonical(&command).unwrap(), &c, None).unwrap();
    // Same rejected original request stays rejected; a fresh intake request is
    // required after independent verification, without making a new query.
    assert_eq!(first["status"], "REJECTED");
    let command = a.command("RecordUsage", p.clone(), json!({}), false);
    let first = a.b.submit(&canonical(&command).unwrap(), &c, None).unwrap();
    assert_eq!(first["status"], "COMMITTED", "{first}");
    assert_eq!(
        a.b.submit(&canonical(&command).unwrap(), &c, None).unwrap(),
        first
    );
    let balance =
        a.b.allocation_snapshot(&a.ctx(), "q:QUERY:TEST_QUERY_UNITS")
            .unwrap();
    assert_eq!(balance["charged"], "1");
    assert_eq!(balance["outstanding"], "7");
    let again = a.command("RecordUsage", p, json!({}), false);
    assert_eq!(
        a.b.submit(&canonical(&again).unwrap(), &c, None).unwrap()["status"],
        "COMMITTED"
    );
    assert_eq!(
        a.b.allocation_snapshot(&a.ctx(), "q:QUERY:TEST_QUERY_UNITS")
            .unwrap()["charged"],
        "1"
    );
}

#[test]
fn peer_result_body_transfer_is_digest_bound_and_wakes_original_wait_without_acceptance() {
    result_body_transfer(b"original peer report".to_vec(), false);
}
#[test]
fn host_full_mebibyte_report_chunks_keep_original_wait_and_once_only_adoption() {
    result_body_transfer(vec![42; 1024 * 1024], true);
}
fn body_rpc(d: &mut Domain, method: &str, args: Value, witnesses: Value) -> Value {
    let path = d.dir.path().join("body-host.json");
    let cfg = json!({"tenant":"t","domain":d.name,"credentials":[{"token_hash":protocol::hash_bytes(b"body"),"principal":"owner","logical_client":"body-client","audience":"agentos-local-host/1","not_after":"2026-10-30T00:00:00.000Z","permissions":["delegation.publish","federation.gateway","artifact.attest"],"methods":["federation-result-publish","federation-body-export","federation-body-adopt"],"witnesses":["artifacts"]}]});
    std::fs::write(&path, cfg.to_string()).unwrap();
    let packet = json!({"token":"body","method":method,"args":args,"witnesses":witnesses});
    // Exercise the real inbound strict parser and keep every frame below its limit.
    let parsed = parse_strict(&canonical(&packet).unwrap()).unwrap();
    host::handle_at(&mut d.b, &path, &parsed, "2026-10-29T00:00:00.000Z".into()).unwrap()
}
fn result_body_transfer(bytes: Vec<u8>, chunked: bool) {
    let (mut a, mut b, key) = activated();
    let source = rusqlite::Connection::open(b.dir.path().join("b.db")).unwrap();
    let mid: String = source
        .query_row(
            "SELECT message_id FROM federation_outbox WHERE kind='ACTIVATED'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    a.b.apply_federation_receipt(&a.ctx(), &mid, None).unwrap();
    a.b.register_runtime_principal(&a.ctx(), "owner", "HUMAN")
        .unwrap();
    b.b.register_runtime_principal(&b.ctx(), "owner", "HUMAN")
        .unwrap();
    b.b.register_runtime_principal(&b.ctx(), "operator", "HUMAN")
        .unwrap();
    let child = b.record(&key)["workId"].as_str().unwrap().to_owned();
    let mut artifact = json!({"ref":b.r("report"),"digest":{"kind":"ARTIFACT_CONTENT","schemaVersion":"1","algorithm":"SHA-256","hex":"a".repeat(64)},"sizeBytes":"12","mediaType":"text/plain","storageVersion":"1"});
    artifact["ref"] = b.r("report-body");
    artifact["digest"]["hex"] = protocol::artifact_content_digest(&bytes).into();
    artifact["sizeBytes"] = bytes.len().to_string().into();
    let witness = json!({"artifactRef":artifact,"workRef":b.r(&child),"purpose":"test-work","available":true});
    let mut c = b.ctx();
    c.principal = "owner".into();
    c.artifact_witnesses.insert("report-body".into(), witness);
    b.b.register_runtime_artifact(&c, &child, &artifact, "test-work")
        .unwrap();
    // A QUERY report and a result report may independently observe the same
    // delegation revision; query output must not consume result idempotency.
    let query=a.call("QueryDelegationOriginal",json!({"delegationRef":a.r(&key),"purpose":"STATUS","queryAllocationRef":a.r("q:QUERY:TEST_QUERY_UNITS")}),json!({"delegation":a.v(&key,"2"),"allocation":a.v("q:QUERY:TEST_QUERY_UNITS","1")}),true);
    let query_mid = a.deliver(&query, &mut b);
    let query_reply = b.b.respond_federation_query(&b.ctx(), &query_mid).unwrap();
    let statement =
        b.b.federation_outbox(&b.ctx(), query_reply["messageId"].as_str().unwrap())
            .unwrap();
    let envelope = federation_messages::sign(&statement, "key", &b.secret).unwrap();
    a.b.receive_federation(&a.ctx(), &canonical(&envelope).unwrap(), None)
        .unwrap();
    let d = b.record(&key);
    let result = json!({"delegationId":key,"childRef":b.r(&child),"grantId":d["grantId"],"contractDigest":d["contractDigest"],"kind":"RESULT","artifactRef":artifact,"sourceRevision":"1","sourceIdentity":"stable-beta","resultPackage":{"packageRef":b.r("package"),"childRef":b.r(&child),"grantId":d["grantId"],"contractDigest":d["contractDigest"],"resultCriteriaRevision":"0","expectedResultContractDigest":"b".repeat(64),"artifactRefs":[artifact],"sourceUsageRefs":[],"sourceWatermark":"1","unresolvedRefs":[],"ownerRefs":[b.r("owner")]}});
    let bodies = std::collections::BTreeMap::from([("report-body".into(), bytes.clone())]);
    let pub1 = if chunked {
        for (i, chunk) in bytes.chunks(65536).enumerate() {
            let args = json!({"delegation":key,"revision":"1","artifact":"report-body","offset":(i*65536).to_string(),"totalBytes":bytes.len().to_string(),"bodyHex":federation_messages::hex(chunk)});
            assert_eq!(
                body_rpc(&mut b, "federation-result-publish", args.clone(), json!({})),
                body_rpc(&mut b, "federation-result-publish", args, json!({}))
            );
        }
        body_rpc(
            &mut b,
            "federation-result-publish",
            json!({"delegation":key,"revision":"1","evidence":result,"bodies":{"report-body":{"stagedBody":true}}}),
            json!({"artifacts":c.artifact_witnesses}),
        )
    } else {
        b.b.publish_federation_result(&c, &key, 1, &result, &bodies)
            .unwrap()
    };
    assert_eq!(
        b.b.publish_federation_result(&c, &key, 1, &result, &bodies)
            .unwrap(),
        pub1
    );
    let mid = pub1["messageId"].as_str().unwrap();
    let s = b.b.federation_outbox(&b.ctx(), mid).unwrap();
    let envelope = federation_messages::sign(&s, "key", &b.secret).unwrap();
    a.b.receive_federation(&a.ctx(), &canonical(&envelope).unwrap(), None)
        .unwrap();
    a.call(
        "RecordDelegationEvidence",
        json!({"messageId":mid,"evidence":result}),
        json!({"delegation":a.v(&key,"2"),"peerHead":a.v("beta","1")}),
        true,
    );
    let bound=a.call("BindRun",json!({"workRef":a.r("w"),"runId":"result-wait-run","deploymentRef":a.r("synthetic-deployment"),"scope":{"allowedRefs":[],"purposes":[]},"capabilityRequirements":[],"executionIntent":{"kind":"START"}}),json!({"work":a.v("w","1"),"contract":a.v("contract:w:0","0")}),false);
    let binding = bound["result"]["bindingRef"]["objectId"].as_str().unwrap();
    a.b.register_runtime_callback(
        &a.ctx(),
        "result-callback",
        binding,
        "result-wait",
        0,
        1,
        &key,
    )
    .unwrap();
    let installation = b.b.federation_snapshot(&b.ctx(), None).unwrap()["installationId"].clone();
    let condition = json!({"kind":"DELEGATION_RESULT","delegationRef":a.r(&key),"peerDomain":"beta","senderInstallationId":installation,"authorityEpoch":"1","grantId":a.record(&key)["grantId"],"acceptedStateSet":["ACTIVE"],"minimumAppliedRevision":"1","contractRevision":"0","resultCriteriaRevision":"0","expectedResultContractDigest":"b".repeat(64)});
    let wait=a.call("RegisterWait",json!({"workRef":a.r("w"),"waitId":"result-wait","generation":"0","conditionVersion":"1","condition":condition,"correlationRef":a.r(&key),"fromCursor":"0","deadline":"2026-10-30T00:00:00.000Z","ownerRef":a.r("owner")}),json!({"work":a.v("w","1")}),true);
    assert_eq!(wait["result"]["state"], "WAITING");
    assert!(
        a.b.adopt_federation_body(&a.ctx(), mid, "report-body", b"wrong body")
            .is_err()
    );
    let transferred =
        b.b.federation_result_body(&b.ctx(), mid, "report-body")
            .unwrap();
    assert_eq!(transferred, bytes);
    let original = if chunked {
        for offset in (0..bytes.len()).step_by(65536) {
            let exported = body_rpc(
                &mut b,
                "federation-body-export",
                json!({"messageId":mid,"artifact":"report-body","offset":offset.to_string()}),
                json!({}),
            );
            assert!(canonical(&exported).unwrap().len() < protocol::MAX_FRAME);
            let args = json!({"messageId":mid,"artifact":"report-body","offset":offset.to_string(),"totalBytes":exported["totalBytes"],"bodyHex":exported["bodyHex"]});
            let staged = body_rpc(&mut a, "federation-body-adopt", args.clone(), json!({}));
            assert_eq!(staged["state"], "STAGED_VOLATILE");
            assert_eq!(
                body_rpc(&mut a, "federation-body-adopt", args, json!({})),
                staged
            );
        }
        body_rpc(
            &mut a,
            "federation-body-adopt",
            json!({"messageId":mid,"artifact":"report-body","stagedBody":true}),
            json!({}),
        )
    } else {
        a.b.adopt_federation_body(&a.ctx(), mid, "report-body", &transferred)
            .unwrap()
    };
    assert_eq!(
        a.b.adopt_federation_body(&a.ctx(), mid, "report-body", &transferred)
            .unwrap(),
        original
    );
    let db = rusqlite::Connection::open(a.dir.path().join("b.db")).unwrap();
    let signal: String = db
        .query_row(
            "SELECT signal_id FROM signals WHERE wait_id='result-wait'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let reference = wait["result"]["waitRef"]["objectId"].as_str().unwrap();
    let consume = a.command(
        "ConsumeWait",
        json!({"waitRef":a.r(reference),"signalRef":a.r(&signal)}),
        json!({"wait":a.v(reference,"1")}),
        true,
    );
    assert_eq!(
        a.b.submit(
            &canonical(&consume).unwrap(),
            &a.ctx(),
            Some("after_commit")
        )
        .unwrap_err(),
        "INJECTED_AFTER_COMMIT"
    );
    let consumed = a.submit(&consume);
    assert_eq!(consumed["status"], "COMMITTED");
    assert_eq!(a.submit(&consume), consumed);
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM wait_consumptions WHERE wait_id='result-wait'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM acceptances", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn original_query_reply_keeps_original_identity_and_does_not_become_final_source_bill() {
    let (mut a, mut b, key) = activated();
    for d in [&mut a, &mut b] {
        d.b.register_runtime_principal(&d.ctx(), "owner", "HUMAN")
            .unwrap();
    }
    let query=a.call("QueryDelegationOriginal",json!({"delegationRef":a.r(&key),"purpose":"STATUS","queryAllocationRef":a.r("q:QUERY:TEST_QUERY_UNITS")}),json!({"delegation":a.v(&key,"1"),"allocation":a.v("q:QUERY:TEST_QUERY_UNITS","1")}),true);
    let original = a.deliver(&query, &mut b);
    let reply = b.b.respond_federation_query(&b.ctx(), &original).unwrap();
    assert_eq!(
        b.b.respond_federation_query(&b.ctx(), &original).unwrap(),
        reply
    );
    let mid = reply["messageId"].as_str().unwrap();
    let s = b.b.federation_outbox(&b.ctx(), mid).unwrap();
    let envelope = federation_messages::sign(&s, "key", &b.secret).unwrap();
    a.b.receive_federation(&a.ctx(), &canonical(&envelope).unwrap(), None)
        .unwrap();
    assert!(a.b.adopt_federation_query_reply(&a.ctx(), mid).is_err());
    let artifact = s["payload"]["artifactRef"]["ref"]["objectId"]
        .as_str()
        .unwrap();
    let bytes = b.b.federation_result_body(&b.ctx(), mid, artifact).unwrap();
    a.b.adopt_federation_body(&a.ctx(), mid, artifact, &bytes)
        .unwrap();
    let accepted = a.b.adopt_federation_query_reply(&a.ctx(), mid).unwrap();
    assert_eq!(accepted["queryId"], reply["originalQueryId"]);
    assert_eq!(accepted["originalMessageId"], original);
    assert_eq!(accepted["costFinal"], false);
    assert_eq!(
        a.b.adopt_federation_query_reply(&a.ctx(), mid).unwrap(),
        accepted
    );
    assert_eq!(
        a.b.allocation_snapshot(&a.ctx(), "q:QUERY:TEST_QUERY_UNITS")
            .unwrap()["outstanding"],
        "8"
    );
    let db = rusqlite::Connection::open(a.dir.path().join("b.db")).unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM federation_query_replies", [], |r| r
            .get::<_, i64>(
            0
        ))
        .unwrap(),
        1
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM actions", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
}
#[test]
fn lifecycle_migration_is_explicit_backed_up_and_checks_its_digest_on_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("authority.db");
    let mut b = Store::open(&path).unwrap();
    b.bootstrap("t", "d").unwrap();
    let mut c = context(&b);
    c.permissions.insert("federation.migrate".into());
    b.enable_federation(&c, &dir.path().join("before-federation.db"), "stable-d")
        .unwrap();
    b.enable_federation_lifecycle(&c, &dir.path().join("before-lifecycle.db"))
        .unwrap();
    assert!(dir.path().join("before-lifecycle.db").is_file());
    assert!(
        b.enable_federation_lifecycle(&c, &dir.path().join("not-used.db"))
            .unwrap()["installed"]
            == true
    );
    assert!(!dir.path().join("not-used.db").exists());
    drop(b);
    let b = Store::open(&path).unwrap();
    drop(b);
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute(
        "UPDATE federation_lifecycle_schema SET ddl_digest='bad'",
        [],
    )
    .unwrap();
    drop(db);
    assert_eq!(
        Store::open(&path).err().unwrap(),
        "UNSUPPORTED_STORAGE_VERSION"
    );
}

#[test]
fn lifecycle_migration_checks_combined_holds_sharing_one_original_allocation() {
    let (mut a, b) = pair();
    a.offer(&b);
    let path = a.dir.path().join("b.db");
    let db = rusqlite::Connection::open(&path).unwrap();
    let bytes: Vec<u8> = db
        .query_row(
            "SELECT canonical_body FROM command_inbox WHERE request_id=?1",
            [format!("req-{}", a.next)],
            |r| r.get(0),
        )
        .unwrap();
    let mut command: Value = serde_json::from_slice(&bytes).unwrap();
    command["payload"]["delegationId"] = "second-child".into();
    db.execute("INSERT INTO obligations SELECT tenant_id,domain_id,'second-obligation',work_id,owner,status,revision FROM obligations WHERE obligation_id='owner:w'",[]).unwrap();
    command["payload"]["contract"]["businessObligationRef"] = a.r("second-obligation");
    a.call("OfferDelegation",command["payload"].clone(),json!({"parent":a.v("w","1"),"contract":a.v("contract:w:0","0"),"allocation":a.v("w:MODEL:TEST_UNITS","1"),"dispositionAllocation":a.v("q:QUERY:TEST_QUERY_UNITS","1"),"peerHead":a.v("beta","1")}),true);
    assert_eq!(
        a.b.allocation_snapshot(&a.ctx(), "q:QUERY:TEST_QUERY_UNITS")
            .unwrap()["outstanding"],
        "16"
    );
    // A legacy inconsistent aggregate must not be admitted merely because each
    // individual hold fits. Preserve it in recovery for explicit reconciliation.
    db.execute_batch(include_str!("../contracts/federation/rollback-003.sql"))
        .unwrap();
    db.execute(
        "UPDATE allocations SET outstanding=8 WHERE dimension='QUERY'",
        [],
    )
    .unwrap();
    drop(db);
    let mut c = a.ctx();
    drop(a.b);
    let mut reopened = Store::open(&path).unwrap();
    c.writer_generation = reopened.generation("t", "alpha").unwrap();
    let backup = a.dir.path().join("aggregate-before.db");
    assert_eq!(
        reopened
            .enable_federation_lifecycle(&c, &backup)
            .unwrap_err(),
        "UNRESOLVED_EXPOSURE"
    );
    assert!(backup.is_file());
    let db = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM sqlite_master WHERE name='federation_lifecycle_schema'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
}

#[test]
fn delayed_activation_ack_reports_current_stop_instead_of_reopening_state() {
    let (mut a, b, key) = activated();
    let db = rusqlite::Connection::open(b.dir.path().join("b.db")).unwrap();
    let mid: String = db
        .query_row(
            "SELECT message_id FROM federation_outbox WHERE kind='ACTIVATED'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    a.call(
        "RequestDelegationStop",
        json!({"delegationRef":a.r(&key),"reason":"before-activation-receipt"}),
        json!({"delegation":a.v(&key,"1")}),
        true,
    );
    let result = a.b.apply_federation_receipt(&a.ctx(), &mid, None).unwrap();
    assert_eq!(result["peerState"], "ACTIVE");
    assert_eq!(result["state"], "STOP_REQUESTED");
    assert_eq!(a.record(&key)["phase"], "STOP_REQUESTED");
}

#[test]
fn adopted_activation_receipt_still_accepts_one_original_whole_slice_settlement() {
    let (mut a, mut b, key) = activated();
    let db = rusqlite::Connection::open(b.dir.path().join("b.db")).unwrap();
    let mid: String = db
        .query_row(
            "SELECT message_id FROM federation_outbox WHERE kind='ACTIVATED'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    a.b.apply_federation_receipt(&a.ctx(), &mid, None).unwrap();
    assert_eq!(a.record(&key)["phase"], "ACTIVE");
    b.call(
        "FreezeDelegationSlice",
        json!({"delegationRef":b.r(&key)}),
        json!({"delegation":b.v(&key,"1")}),
        true,
    );
    let sealed = b.call(
        "SealDelegationSettlement",
        json!({"delegationRef":b.r(&key),"closureEvidenceRefs":[]}),
        json!({"delegation":b.v(&key,"2")}),
        true,
    );
    let mid = b.deliver(&sealed, &mut a);
    a.call(
        "ApplyDelegationSettlement",
        json!({"delegationRef":a.r(&key),"messageId":mid}),
        json!({"delegation":a.v(&key,"2"),"peerHead":a.v("beta","1")}),
        true,
    );
    let after =
        a.b.allocation_snapshot(&a.ctx(), "w:MODEL:TEST_UNITS")
            .unwrap();
    assert_eq!(after["childNet"], "0");
    assert_eq!(after["charged"], "0");
    a.call(
        "ApplyDelegationSettlement",
        json!({"delegationRef":a.r(&key),"messageId":mid}),
        json!({"delegation":a.v(&key,"3"),"peerHead":a.v("beta","1")}),
        true,
    );
    assert_eq!(
        a.b.allocation_snapshot(&a.ctx(), "w:MODEL:TEST_UNITS")
            .unwrap(),
        after
    );
}

#[test]
fn disposition_close_requires_original_final_state_and_exact_approval_then_replays_once() {
    let (mut a, b) = pair();
    let offered = a.offer(&b);
    let key = offered["result"]["objectRef"]["objectId"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut p = json!({"delegationRef":a.r(&key),"delegationRevision":"0","allocationRef":a.r("q:QUERY:TEST_QUERY_UNITS"),"allocationRevision":"1","ownerRef":a.r("owner"),"remaining":"8","approvalRef":a.r("approval")});
    let approved = |a: &Domain, p: &Value| {
        let mut c = a.ctx();
        let mut body = p.clone();
        body.as_object_mut().unwrap().remove("approvalRef");
        c.approved_payloads.insert(
            "approval".into(),
            protocol::hash_bytes(&canonical(&body).unwrap()),
        );
        c
    };
    assert_eq!(
        a.b.close_federation_disposition(&approved(&a, &p), &p)
            .unwrap_err(),
        "UNRESOLVED_EXPOSURE"
    );
    a.call(
        "RequestDelegationStop",
        json!({"delegationRef":a.r(&key),"reason":"cancel"}),
        json!({"delegation":a.v(&key,"0")}),
        true,
    );
    p["delegationRevision"] = "1".into();
    assert_eq!(
        a.b.close_federation_disposition(&a.ctx(), &p).unwrap_err(),
        "EVIDENCE_REQUIRED"
    );
    let c = approved(&a, &p);
    let result = a.b.close_federation_disposition(&c, &p).unwrap();
    assert_eq!(result["released"], "8");
    assert_eq!(a.b.close_federation_disposition(&c, &p).unwrap(), result);
    assert_eq!(
        a.b.allocation_snapshot(&a.ctx(), "q:QUERY:TEST_QUERY_UNITS")
            .unwrap()["outstanding"],
        "0"
    );
}

fn recovery_reopen(a: Domain) -> Domain {
    let Domain {
        b,
        name,
        dir,
        secret,
        next,
    } = a;
    drop(b);
    let b = Store::open(&dir.path().join("b.db")).unwrap();
    Domain {
        b,
        name,
        dir,
        secret,
        next,
    }
}
fn federation_recovery_bundle(
    a: &Domain,
    b: &Domain,
    purpose: &str,
) -> (VerifiedContext, requalification::ProofRegistration, Value) {
    use ed25519_dalek::{Signer, SigningKey};
    use recovery_proof::PinnedFile;
    use requalification::{ComponentRegistration, ProofRegistration};
    let mut c = a.ctx();
    c.permissions
        .extend(["recovery.qualify".into(), "federation.recover".into()]);
    c.sender_fence = 2;
    let source_path = a.dir.path().join("recovery-source.db");
    let existed = source_path.exists();
    let mut source = source::SyntheticSource::open(&source_path).unwrap();
    if !existed {
        source.close_admission(2).unwrap();
    }
    drop(source);
    let d_path = a.dir.path().join("recovery-d.db");
    drop(egress::Egress::open(&d_path, 2, true).unwrap());
    let components: std::collections::BTreeMap<String, ComponentRegistration> = [
        (
            "peer".into(),
            ComponentRegistration {
                kind: "PEER".into(),
                database: b.dir.path().join("b.db").to_string_lossy().into_owned(),
            },
        ),
        (
            "source".into(),
            ComponentRegistration {
                kind: "SOURCE".into(),
                database: source_path.to_string_lossy().into_owned(),
            },
        ),
        (
            "d".into(),
            ComponentRegistration {
                kind: "D".into(),
                database: d_path.to_string_lossy().into_owned(),
            },
        ),
    ]
    .into();
    let basis = a.b.recovery_basis(&c).unwrap();
    let mut exits = std::collections::BTreeMap::new();
    let mut pins = serde_json::Map::new();
    // C-signed unit fixtures exercise the verifier; actual process exits are a
    // separate integration requirement, not inferred from these fixed receipts.
    for (i, role) in ["WRITER", "SIGNER", "D", "SOURCE"].iter().enumerate() {
        let raw=canonical(&json!({"version":"recovery-actor-exit-1","role":role,"installationId":basis["installationId"],"writerGeneration":"1","pid":(300+i).to_string(),"instanceNonce":format!("{:064x}",i+1),"waitCompleted":true,"profile":"OWNED_PROCESS_TREE"})).unwrap();
        let path = a.dir.path().join(format!("exit-{role}.json"));
        std::fs::write(&path, &raw).unwrap();
        let digest = protocol::hash_bytes(&raw);
        exits.insert(
            role.to_string(),
            PinnedFile {
                path: path.to_string_lossy().into_owned(),
                sha256: digest.clone(),
            },
        );
        pins.insert(role.to_string(), json!(digest));
    }
    let snapshots: serde_json::Map<String, Value> = components
        .iter()
        .map(|(id, r)| (id.clone(), requalification::component_snapshot(r).unwrap()))
        .collect();
    let body = json!({"version":"federation-recovery-1","purpose":purpose,"scope":"DEV_REGISTERED","basis":basis,"peerDomain":b.name,"notBefore":"2026-10-28T00:00:00.000Z","notAfter":"2026-10-30T00:00:00.000Z","components":snapshots,"exits":pins});
    let key = SigningKey::from_bytes(&[88; 32]);
    let mut bytes = b"agentos-recovery/1\0".to_vec();
    bytes.extend(
        federation_messages::unhex::<32>(&protocol::hash_bytes(&canonical(&body).unwrap()))
            .unwrap(),
    );
    let raw=canonical(&json!({"statement":body,"signature":federation_messages::hex(&key.sign(&bytes).to_bytes())})).unwrap();
    let path = a.dir.path().join(format!("{purpose}.json"));
    std::fs::write(&path, &raw).unwrap();
    (
        c,
        ProofRegistration {
            manifest_path: path.to_string_lossy().into_owned(),
            manifest_sha256: protocol::hash_bytes(&raw),
            issuer_public_key_hex: federation_messages::hex(&key.verifying_key().to_bytes()),
            components,
            exits,
        },
        body,
    )
}
#[test]
fn cross_domain_recovery_retains_missing_message_grant_and_original_budget() {
    let (mut a, b) = pair();
    let offer = a.offer(&b);
    let key = offer["result"]["objectRef"]["objectId"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut a = recovery_reopen(a);
    let (c, reg, _) = federation_recovery_bundle(&a, &b, "RECONCILE");
    let before = a.b.allocation_snapshot(&c, "w:MODEL:TEST_UNITS").unwrap();
    let result =
        a.b.adopt_federation_recovery(&c, "original-gap", &reg)
            .unwrap();
    assert_eq!(result["status"], "PARTIAL_KEEP_UNKNOWN", "{result}");
    assert!(!result["gaps"].as_array().unwrap().is_empty());
    assert_eq!(
        a.b.allocation_snapshot(&c, "w:MODEL:TEST_UNITS").unwrap(),
        before
    );
    assert_eq!(before["childNet"], "10");
    assert_eq!(a.record(&key)["phase"], "HELD");
    assert_eq!(
        a.b.adopt_federation_recovery(&c, "original-gap", &reg)
            .unwrap(),
        result
    );
    let (c, reg, _) = federation_recovery_bundle(&a, &b, "RETIRE");
    assert!(
        a.b.adopt_federation_recovery(&c, "cannot-retire", &reg)
            .is_err()
    );
    assert_eq!(a.b.domain_snapshot(&c).unwrap()["mode"], "RECOVERY_ONLY");
}
#[test]
fn epoch_retirement_requires_zero_exposure_and_keeps_historical_identity() {
    let mut a = Domain::new("alpha", 1);
    let mut b = Domain::new("beta", 2);
    a.peer(&b);
    b.peer(&a);
    b.call("SetDomainMode",json!({"mode":"DRAINING","scopeRefs":[],"reason":"retire original epoch","evidenceRefs":[]}),json!({}),false);
    let mut a = recovery_reopen(a);
    let (c, reg, _) = federation_recovery_bundle(&a, &b, "RETIRE");
    let before = a.b.federation_snapshot(&c, None).unwrap();
    let result =
        a.b.adopt_federation_recovery(&c, "retire-old-epoch", &reg)
            .unwrap();
    assert_eq!(result["status"], "RETIRED", "{result}");
    assert_eq!(a.b.domain_snapshot(&c).unwrap()["mode"], "RECOVERY_ONLY");
    assert_eq!(
        a.b.federation_snapshot(&c, None).unwrap()["installationId"],
        before["installationId"]
    );
    let command=a.command("SetDomainMode",json!({"mode":"SERVING","scopeRefs":[],"reason":"must not revive retired epoch","evidenceRefs":[]}),json!({}),false);
    let denied = a.b.submit(&canonical(&command).unwrap(), &c, None).unwrap();
    assert_eq!(denied["error"]["code"], "AUTHORITY_EPOCH_RETIRED");
    let a = recovery_reopen(a);
    assert_eq!(
        a.b.domain_snapshot(&a.ctx()).unwrap()["mode"],
        "RECOVERY_ONLY"
    );
}
#[test]
fn cross_domain_recovery_requires_signer_identity_and_registered_peer_facts() {
    for fault in ["signer", "peer", "signature"] {
        let (a, b) = pair();
        let mut a = recovery_reopen(a);
        let (c, mut reg, _) = federation_recovery_bundle(&a, &b, "RECONCILE");
        match fault {
            "signer" => {
                reg.exits.remove("SIGNER");
            }
            "peer" => {
                reg.components.remove("peer");
            }
            _ => reg.issuer_public_key_hex = "0".repeat(64),
        };
        assert!(
            a.b.adopt_federation_recovery(&c, "bad", &reg).is_err(),
            "{fault}"
        );
        assert_eq!(a.b.domain_snapshot(&c).unwrap()["mode"], "RECOVERY_ONLY");
    }
}

#[test]
fn complete_cross_domain_proof_is_required_before_federated_serving_requalification() {
    use ed25519_dalek::{Signer, SigningKey};
    let mut a = Domain::new("alpha", 1);
    let mut b = Domain::new("beta", 2);
    a.peer(&b);
    b.peer(&a);
    let mut a = recovery_reopen(a);
    let (c, reg, body) = federation_recovery_bundle(&a, &b, "RECONCILE");
    let qualified = json!({"version":"requalification-1","purpose":"SERVING","scope":"DEV_REGISTERED","basis":body["basis"],"notBefore":body["notBefore"],"notAfter":body["notAfter"],"newSenderFence":"2","components":body["components"],"exits":body["exits"]});
    let mut serving_reg = reg.clone();
    serving_reg.manifest_path = a
        .dir
        .path()
        .join("serving.json")
        .to_string_lossy()
        .into_owned();
    let mut bytes = b"agentos-recovery/1\0".to_vec();
    bytes.extend(
        federation_messages::unhex::<32>(&protocol::hash_bytes(&canonical(&qualified).unwrap()))
            .unwrap(),
    );
    let raw=canonical(&json!({"statement":qualified,"signature":federation_messages::hex(&SigningKey::from_bytes(&[88;32]).sign(&bytes).to_bytes())})).unwrap();
    std::fs::write(&serving_reg.manifest_path, &raw).unwrap();
    serving_reg.manifest_sha256 = protocol::hash_bytes(&raw);
    assert_eq!(
        a.b.adopt_requalification(&c, "serving", &serving_reg)
            .unwrap_err(),
        "FEDERATION_RECOVERY_REQUIRED"
    );
    assert_eq!(
        a.b.adopt_federation_recovery(&c, "reconcile", &reg)
            .unwrap()["status"],
        "RECONCILED"
    );
    a.b.adopt_requalification(&c, "serving", &serving_reg)
        .unwrap();
    let command=a.command("SetDomainMode",json!({"mode":"SERVING","scopeRefs":[],"reason":"registered two-ledger proof","evidenceRefs":[a.r("serving")]}),json!({}),false);
    let result = a.b.submit(&canonical(&command).unwrap(), &c, None).unwrap();
    assert_eq!(result["status"], "COMMITTED", "{result}");
}
