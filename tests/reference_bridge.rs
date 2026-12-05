mod support;

use agentos_kernel::{canonical, host::utc_from_seconds, protocol::hash_bytes};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, ChildStdout, Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};
use support::{contract, r, versions};

struct Host {
    child: Child,
    stdout: BufReader<ChildStdout>,
}

impl Host {
    fn start(area: &Path, fresh: bool) -> Self {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_kernel-host"));
        cmd.arg(area.join("b.db"))
            .arg(area.join("credentials.json"));
        if fresh {
            cmd.arg("--initialize-dev");
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self { child, stdout }
    }

    fn call(&mut self, token: &str, method: &str, args: Value, witnesses: Option<Value>) -> Value {
        let mut packet = json!({"token":token,"method":method,"args":args});
        if let Some(witnesses) = witnesses {
            packet["witnesses"] = witnesses;
        }
        let pipe = self.child.stdin.as_mut().unwrap();
        writeln!(pipe, "{packet}").unwrap();
        pipe.flush().unwrap();
        let mut line = String::new();
        assert_ne!(self.stdout.read_line(&mut line).unwrap(), 0);
        serde_json::from_str(&line).unwrap()
    }

    fn ok(&mut self, method: &str, args: Value) -> Value {
        let reply = self.call("owner-token", method, args, None);
        assert!(reply.get("ok").is_some(), "{reply}");
        reply["ok"].clone()
    }

    fn submit(&mut self, command: &Value, witnesses: Option<Value>) -> Value {
        let reply = self.call(
            "owner-token",
            "submit",
            json!({"command":command}),
            witnesses,
        );
        assert_eq!(reply["ok"]["status"], "COMMITTED", "{reply}");
        reply["ok"].clone()
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn wire(
    id: &str,
    kind: &str,
    payload: Value,
    versions: Value,
    deadline: &str,
    reference: bool,
) -> Value {
    let mut body = json!({"protocolVersion":"agentos/1","schemaVersion":"1","targetRef":r("d"),
                           "payloadType":kind,"payload":payload,"expectedVersions":versions});
    if reference {
        body["extensionId"] = json!("v40-reference-1");
    }
    let mut digest = body.clone();
    digest["kind"] = json!("COMMAND_PAYLOAD");
    digest["tenantId"] = json!("t");
    digest["authorityDomain"] = json!("d");
    body["payloadDigest"] = json!({"kind":"COMMAND_PAYLOAD","schemaVersion":"1","algorithm":"SHA-256",
                                   "hex":hash_bytes(&canonical(&digest).unwrap())});
    body["requestId"] = json!(id);
    body["deadline"] = json!(deadline);
    body
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn save_config(area: &Path, config: &Value) {
    fs::write(area.join("credentials.json"), canonical(config).unwrap()).unwrap();
}

fn save_proof(area: &Path, config: &mut Value, issuer: &SigningKey, statement: &Value) {
    let mut message = b"agentos-v40-combination/1\0".to_vec();
    message.extend(canonical(statement).unwrap());
    let signed = canonical(
        &json!({"statement":statement,"signature":hex(&issuer.sign(&message).to_bytes())}),
    )
    .unwrap();
    fs::write(area.join("fixture-proof.json"), &signed).unwrap();
    config["reference_qualifications"][0]["manifest_sha256"] = json!(hash_bytes(&signed));
    save_config(area, config);
}

fn counters(area: &Path) -> Vec<i64> {
    let db = rusqlite::Connection::open_with_flags(
        area.join("b.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    ["command_results", "facts", "outbox", "actions"]
        .iter()
        .map(|table| {
            db.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap()
        })
        .collect()
}

#[test]
fn actual_host_negotiates_only_signed_current_basis_and_keeps_original_result_readable() {
    let root = std::path::PathBuf::from(std::env::var_os("V40_S5_EVIDENCE").unwrap());
    let area = root.join("reference-bridge");
    fs::create_dir(&area).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let deadline = utc_from_seconds(now + 240);
    let credential = |token: &str, principal, client| {
        json!({
            "token_hash":hash_bytes(token.as_bytes()),"principal":principal,"logical_client":client,
            "audience":"agentos-local-host/1","not_after":deadline,
            "permissions":["resource.grant","work.accept","run.bind","run.control","reference.negotiate","reference.result.read"],
            "methods":["submit","request","domain","reference-negotiate","reference-write-availability","reference-qualification-basis","reference-original-result"],
            "witnesses":["approvals"]
        })
    };
    let mut config = json!({"tenant":"t","domain":"d","credentials":[
        credential("owner-token","owner","owner-client"),credential("other-token","owner","other-client"),
        credential("other-principal-token","other","owner-client")
    ]});
    save_config(&area, &config);
    let mut host = Host::start(&area, true);
    let availability = host.ok("reference-write-availability", json!({}));
    assert_eq!(availability["contractVersion"], "v40-reference-1");
    for (kind, status) in [
        ("AdmitAttempt", "CONDITIONAL"),
        ("ConfirmEnvironment", "CONDITIONAL"),
        ("ActivateBinding", "CONDITIONAL"),
        ("PrepareContinuation", "CONDITIONAL"),
        ("CommitContinuation", "CONDITIONAL"),
        ("QueryOriginalResult", "READ_ONLY"),
        ("AdoptReferenceFact", "COMBINATION_UNSUPPORTED"),
        ("RecordVerificationResult", "COMBINATION_UNSUPPORTED"),
        ("AdoptWorkOutcome", "COMBINATION_UNSUPPORTED"),
        ("BeginManagedCut", "COMBINATION_UNSUPPORTED"),
        ("AdoptCutWitness", "COMBINATION_UNSUPPORTED"),
        ("AdoptContextWitness", "COMBINATION_UNSUPPORTED"),
        ("ReserveServiceInference", "COMBINATION_UNSUPPORTED"),
        ("RecordAdaptiveRound", "COMBINATION_UNSUPPORTED"),
    ] {
        assert_eq!(availability["operations"][kind], status);
    }
    assert_eq!(availability["operations"].as_object().unwrap().len(), 14);
    println!("V40_ABI_AVAILABILITY {availability}");
    let resources = json!([{"dimension":"MODEL","unit":"TEST_UNITS","amount":"50"}]);
    let grant = json!({"grantId":"g","resourceScopeRef":r("scope"),"beneficiaryRef":r("owner"),
                       "resources":resources,"purpose":"test-work","expiresAt":deadline});
    let mut approved = grant.clone();
    approved["approvalRef"] = r("approval");
    let mut grant_versions = versions();
    grant_versions["resourceScope"] = json!({"ref":r("scope"),"revision":"0"});
    host.submit(
        &wire(
            "grant",
            "GrantRootResources",
            approved,
            grant_versions,
            &deadline,
            false,
        ),
        Some(json!({"approvals":{"approval":hash_bytes(&canonical(&grant).unwrap())}})),
    );
    let mut work_contract = contract("50");
    work_contract["deadline"] = json!(deadline);
    let original = wire(
        "accept",
        "AcceptWork",
        json!({"workId":"work","contract":work_contract,
        "rootAllocationRefs":[r("g")],"inputRefs":[]}),
        versions(),
        &deadline,
        false,
    );
    let original_receipt = host.submit(&original, None);
    let mut bind_versions = versions();
    bind_versions["work"] = json!({"ref":r("work"),"revision":"0"});
    bind_versions["contract"] = json!({"ref":r("contract:work:0"),"revision":"0"});
    let bound = host.submit(
        &wire(
            "bind",
            "BindRun",
            json!({"workRef":r("work"),"runId":"run",
        "deploymentRef":r("staged-python"),"scope":{"allowedRefs":[],"purposes":[]},
        "capabilityRequirements":[],"executionIntent":{"kind":"START"}}),
            bind_versions,
            &deadline,
            false,
        ),
        None,
    );
    let binding = &bound["result"]["bindingRef"]["objectId"];
    let selector = json!({"binding":binding,"operation":"RISK_REVIEW"});
    let mut offer = selector.clone();
    offer["offer"] = json!({"supportedContracts":["v40-reference-1"],"requiredGuarantees":[],"optionalFeatures":[]});
    let refusal = json!({"reasonCode":"COMBINATION_UNSUPPORTED"});
    let before = counters(&area);
    assert_eq!(host.ok("reference-negotiate", offer.clone()), refusal);
    let mut asserted = offer.clone();
    asserted["offer"]["qualificationRef"] = r("caller-claim");
    assert_eq!(
        host.call("owner-token", "reference-negotiate", asserted, None)["error"],
        "INVALID_CONTRACT"
    );
    let issuer = SigningKey::from_bytes(&[47; 32]);
    config["reference_qualifications"] = json!([{"manifest_path":area.join("fixture-proof.json"),
        "manifest_sha256":"","issuer_public_key_hex":hex(issuer.verifying_key().as_bytes()),
        "binding":binding,"operation":"RISK_REVIEW","egress_ref":null,"source_account_ref":null,"provider_contract_ref":null}]);
    save_config(&area, &config);
    let basis = host.ok("reference-qualification-basis", selector);
    assert_eq!(basis["writerEpoch"], "1");
    assert_eq!(
        basis["buildDigest"],
        hash_bytes(&fs::read(env!("CARGO_BIN_EXE_kernel-host")).unwrap())
    );
    let guarantees: Vec<Value> = ["contextFence","durableWait","originalResult"].iter().map(|name| {
        json!({"name":name,"state":"SUPPORTED","evidenceRefs":["local-fixture-only"],"phases":["PREPARE","ACTIVATE","CONSUME"]})
    }).collect();
    let mut statement = json!({"kind":"COMBINATION_QUALIFIED","qualificationRef":"local-fixture-only","basis":basis,
        "validFrom":utc_from_seconds(now-1),"validUntil":deadline,"guarantees":guarantees});
    save_proof(&area, &mut config, &issuer, &statement);
    let selected = host.ok("reference-negotiate", offer.clone());
    assert_eq!(
        selected,
        json!({"bindingRef":bound["result"]["bindingRef"],"contractVersion":"v40-reference-1",
        "qualificationRef":r("local-fixture-only"),"enabledFeatures":[]})
    );
    let mut extra = offer.clone();
    extra["offer"]["requiredGuarantees"] = json!(["providerExecutionDedup"]);
    assert_eq!(host.ok("reference-negotiate", extra), refusal);
    let mut legacy = offer.clone();
    legacy["offer"]["supportedContracts"] = json!(["agentos/1"]);
    assert_eq!(host.ok("reference-negotiate", legacy), refusal);
    assert_eq!(
        host.call("other-token", "reference-negotiate", offer.clone(), None)["ok"],
        refusal
    );
    let hidden_offer = json!({"reasonCode":"NOT_VISIBLE"});
    let mut unregistered = offer.clone();
    unregistered["operation"] = json!("WORK_CONTINUATION");
    assert_eq!(
        host.ok("reference-negotiate", unregistered.clone()),
        refusal
    );
    let mut unknown_binding = offer.clone();
    unknown_binding["binding"] = json!("missing-binding");
    for probe in [offer.clone(), unregistered, unknown_binding] {
        assert_eq!(
            host.call("other-principal-token", "reference-negotiate", probe, None)["ok"],
            hidden_offer
        );
    }
    println!("V40_NEGOTIATION_VISIBILITY {hidden_offer}");
    let expiry = statement["validUntil"].clone();
    statement["validUntil"] = json!(utc_from_seconds(now));
    save_proof(&area, &mut config, &issuer, &statement);
    assert_eq!(host.ok("reference-negotiate", offer.clone()), refusal);
    statement["validUntil"] = expiry;
    save_proof(
        &area,
        &mut config,
        &SigningKey::from_bytes(&[32; 32]),
        &statement,
    );
    assert_eq!(host.ok("reference-negotiate", offer.clone()), refusal);
    save_proof(&area, &mut config, &issuer, &statement);
    let query = |client: &str, target: &str, request: &str| {
        json!({"command":wire("read","QueryOriginalResult",
        json!({"originalClientRef":r(client),"originalTargetRef":r(target),"originalRequestId":request}),
        json!({}),&deadline,true)})
    };
    let result = host.ok(
        "reference-original-result",
        query("owner-client", "d", "accept"),
    );
    assert_eq!(result["state"], "COMMITTED");
    assert_eq!(
        host.ok("request", json!({"request":"accept"}))["result"],
        original_receipt
    );
    let phase_versions = |activating: bool| {
        let mut v = versions();
        for name in ["binding", "control", "context", "environment"] {
            v[name] = json!({"ref":r(name),"revision":"0"});
        }
        if activating {
            v["qualification"] = json!({"ref":r("qualification"),"revision":"0"});
        }
        v
    };
    let activate = json!({"bindingRef":r("run:0"),"confirmationRef":r("confirmation:run:0"),
        "prepareDispatchRef":r("prepare:run:0"),"environmentEpoch":"0","contextEpoch":"0"});
    let mut missing_context = phase_versions(true);
    missing_context.as_object_mut().unwrap().remove("context");
    let missing = wire(
        "unavailable-phase",
        "ActivateBinding",
        activate.clone(),
        missing_context,
        &deadline,
        true,
    );
    let mut invalid_digest = wire(
        "unavailable-phase",
        "ActivateBinding",
        activate.clone(),
        phase_versions(true),
        &deadline,
        true,
    );
    invalid_digest["payload"]["environmentEpoch"] = json!("1");
    let confirmation = json!({"bindingRef":r("run:0"),"appliedReceiptRef":r("environment"),
        "prepareDispatchRef":r("prepare:run:0"),"environmentEpoch":"0","contextEpoch":"0",
        "manifestDigest":{"kind":"CONTINUATION_MANIFEST","schemaVersion":"1","algorithm":"SHA-256","hex":"0".repeat(64)},
        "contextProjectionWitnessRef":r("projection")});
    let managed_cut = json!({"controlReason":"CANCEL","causeRef":r("cause")});
    let mut cut_versions = versions();
    for name in ["work", "control"] {
        cut_versions[name] = json!({"ref":r(name),"revision":"0"});
    }
    for command in [wire(
        "unavailable-cut",
        "BeginManagedCut",
        managed_cut,
        cut_versions,
        &deadline,
        true,
    )] {
        assert_eq!(
            host.call("owner-token", "submit", json!({"command":command}), None)["error"],
            "COMBINATION_UNSUPPORTED"
        );
    }
    let confirm_collision = wire(
        "accept",
        "ConfirmEnvironment",
        confirmation,
        phase_versions(false),
        &deadline,
        true,
    );
    assert_eq!(
        host.call(
            "owner-token",
            "submit",
            json!({"command":confirm_collision}),
            None
        )["ok"]["error"]["code"],
        "IDEMPOTENCY_CONFLICT"
    );
    let collision = wire(
        "accept",
        "ActivateBinding",
        activate.clone(),
        phase_versions(true),
        &deadline,
        true,
    );
    assert_eq!(
        host.call("owner-token", "submit", json!({"command":collision}), None)["ok"]["error"]["code"],
        "IDEMPOTENCY_CONFLICT"
    );
    for (command, expected) in [
        (missing, "INVALID_CONTRACT"),
        (invalid_digest, "INVALID_CONTRACT: payloadDigest"),
    ] {
        assert_eq!(
            host.call("owner-token", "submit", json!({"command":command}), None)["error"],
            expected
        );
    }
    let legacy_extra = wire(
        "legacy-extra",
        "ActivateBinding",
        activate,
        phase_versions(true),
        &deadline,
        false,
    );
    let rejected = host.call(
        "owner-token",
        "submit",
        json!({"command":legacy_extra}),
        None,
    );
    assert!(
        rejected["error"]
            .as_str()
            .unwrap()
            .starts_with("INVALID_CONTRACT"),
        "{rejected}"
    );
    assert_eq!(
        host.ok("request", json!({"request":"accept"}))["result"],
        original_receipt
    );
    assert_eq!(
        host.ok(
            "reference-original-result",
            query("owner-client", "d", "unavailable-phase")
        ),
        json!({"requestId":"read","reasonCode":"NOT_VISIBLE"})
    );
    assert_eq!(counters(&area), before);
    println!(
        "V40_WRITE_AVAILABILITY {}",
        json!({"unavailable": ["BeginManagedCut"],
        "unsupported":"COMBINATION_UNSUPPORTED","missingContext":"INVALID_CONTRACT",
        "digestMismatch":"INVALID_CONTRACT: payloadDigest","businessWrites":0})
    );
    let hidden = json!({"requestId":"read","reasonCode":"NOT_VISIBLE"});
    assert_eq!(
        host.ok(
            "reference-original-result",
            query("owner-client", "other-target", "accept")
        ),
        hidden
    );
    assert_eq!(
        host.ok(
            "reference-original-result",
            query("owner-client", "d", "unknown")
        ),
        hidden
    );
    for token in ["other-token", "other-principal-token"] {
        assert_eq!(
            host.call(
                token,
                "reference-original-result",
                query("owner-client", "d", "accept"),
                None
            )["ok"],
            hidden
        );
    }
    let mut changed = query("owner-client", "d", "accept");
    changed["command"]["payload"]["originalRequestId"] = json!("bind");
    assert_eq!(
        host.call("owner-token", "reference-original-result", changed, None)["error"],
        "INVALID_CONTRACT: payloadDigest"
    );
    assert_eq!(counters(&area), before);
    let mut stop_versions = versions();
    stop_versions["binding"] = json!({"ref":bound["result"]["bindingRef"],"revision":"0"});
    host.submit(
        &wire(
            "stop",
            "SetRunMode",
            json!({"bindingRef":bound["result"]["bindingRef"],"mode":"STOP",
        "reason":"invalidate reference basis"}),
            stop_versions,
            &deadline,
            false,
        ),
        None,
    );
    assert_eq!(host.ok("reference-negotiate", offer.clone()), refusal);
    let mut fresh_versions = versions();
    fresh_versions["work"] = json!({"ref":r("work"),"revision":"0"});
    fresh_versions["contract"] = json!({"ref":r("contract:work:0"),"revision":"0"});
    let rebind = wire(
        "explicit-readmission",
        "BindRun",
        json!({"workRef":r("work"),"runId":"readmitted","deploymentRef":r("staged-python"),
               "scope":{"allowedRefs":[],"purposes":[]},"capabilityRequirements":[],"executionIntent":{"kind":"START"}}),
        fresh_versions,
        &deadline,
        false,
    );
    let fresh = host.submit(&rebind, None);
    let fresh_binding = fresh["result"]["bindingRef"]["objectId"].as_str().unwrap();
    assert_ne!(fresh_binding, binding);
    let mut fresh_offer = offer.clone();
    fresh_offer["binding"] = json!(fresh_binding);
    assert_eq!(host.ok("reference-negotiate", fresh_offer.clone()), refusal);
    config["reference_qualifications"][0]["binding"] = json!(fresh_binding);
    save_config(&area, &config);
    assert_eq!(host.ok("reference-negotiate", fresh_offer.clone()), refusal);
    statement["basis"] = host.ok(
        "reference-qualification-basis",
        json!({"binding":fresh_binding,"operation":"RISK_REVIEW"}),
    );
    statement["qualificationRef"] = json!("fresh-readmission-proof");
    save_proof(&area, &mut config, &issuer, &statement);
    let new_selection = host.ok("reference-negotiate", fresh_offer.clone());
    assert_eq!(
        new_selection["qualificationRef"],
        r("fresh-readmission-proof")
    );
    assert_eq!(host.ok("reference-negotiate", offer.clone()), refusal);
    assert_eq!(
        host.ok("request", json!({"request":"accept"}))["result"],
        original_receipt
    );
    drop(host);
    let mut cold = Host::start(&area, false);
    assert_eq!(cold.ok("domain", json!({}))["mode"], "RECOVERY_ONLY");
    assert_eq!(cold.ok("reference-negotiate", offer), refusal);
    assert_eq!(cold.ok("reference-negotiate", fresh_offer), refusal);
    assert_eq!(
        cold.ok("request", json!({"request":"explicit-readmission"}))["result"],
        fresh
    );
    assert_eq!(
        cold.ok(
            "reference-original-result",
            query("owner-client", "d", "accept")
        ),
        result
    );
    assert_eq!(
        cold.ok("request", json!({"request":"accept"}))["result"],
        original_receipt
    );
    println!(
        "V40_BRIDGE {}",
        json!({"scope":"SIGNED_LOCAL_TEST_PROOF","binding":binding,
        "negotiated":selected,"originalAfterColdOpen":result,"refusal":refusal,"nonWritingCalls":true})
    );
    println!(
        "V40_EXPLICIT_READMISSION {}",
        json!({"oldBinding":binding,"newBinding":fresh_binding,
        "newSelection":new_selection,"oldProofRefused":true,"originalReadAfterCold":true})
    );
}
