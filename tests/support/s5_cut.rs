use super::*;
use agentos_kernel::{AuthorityDecision, AuthorityEffect};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout};
use support::process_egress::IndependentD;

fn probe_message(reader: &mut impl BufRead) -> Value {
    let mut line = String::new();
    assert!(
        reader.read_line(&mut line).unwrap() > 0,
        "Windows worker probe closed unexpectedly"
    );
    serde_json::from_str(&line).unwrap()
}

fn send_probe(writer: &mut impl Write, value: &Value) {
    writeln!(writer, "{value}").unwrap();
    writer.flush().unwrap();
}

pub(super) struct OriginalDispositionProbe(Child, BufReader<ChildStdout>, ChildStdin);

impl OriginalDispositionProbe {
    pub(super) fn finish(mut self, result: Value) {
        send_probe(&mut self.2, &result);
        let outcome = probe_message(&mut self.1);
        assert_eq!(outcome["event"], "exited");
        assert_eq!(outcome["confirmed"]["attemptId"], result["attemptId"]);
        assert_eq!(
            outcome["confirmed"]["queryAttemptId"],
            result["queryAttemptId"]
        );
        assert!(self.0.wait().unwrap().success());
        println!("V40_PROTECTED_H09_WINDOWS {}", outcome);
    }
}

struct ReferenceAuthority<'a>(
    &'a std::cell::RefCell<Store>,
    &'a std::path::Path,
    &'a str,
    &'a str,
);

impl Authority for ReferenceAuthority<'_> {
    fn recheck(&self, grant: &SendGrant) -> Result<(), String> {
        host::handle_at(
            &mut self.0.borrow_mut(),
            self.1,
            &json!({"token":self.3,"method":"recheck-send","args":{"grant":grant}}),
            self.2.into(),
        )
        .map(|_| ())
    }
}

pub(super) fn held_prepare_release_error(case: &mut Case, signed: bool) -> String {
    protected_prepare(
        case,
        signed.then_some("PURCHASE_EXECUTE"),
        "synthetic-account",
    )
    .unwrap_err()
}

pub(super) fn protected_prepare(
    case: &mut Case,
    operation: Option<&str>,
    account: &str,
) -> Result<Value, String> {
    protected_request(
        case,
        operation,
        account,
        "reference-release-purchase-prepare",
        json!({"binding":"p-handoff:0","dispatch":"prepare:p-handoff:0"}),
        &json!({}),
    )
}

fn protected_request(
    case: &mut Case,
    operation: Option<&str>,
    account: &str,
    method: &str,
    args: Value,
    witnesses: &Value,
) -> Result<Value, String> {
    use ed25519_dalek::{Signer, SigningKey};

    let token = "continuation-prepare-owner";
    let mut config = json!({
        "tenant":"t","domain":"d","credentials":[{
            "token_hash":protocol::hash_bytes(token.as_bytes()),"principal":P_OWNER,
            "logical_client":P_OWNER,"audience":"agentos-local-host/1","not_after":time(390),
            "permissions":["environment.confirm","reference.negotiate","run.activate","supervisor.start","engine.attest","native.admit","action.propose"],
            "methods":["reference-release-purchase-prepare","reference-qualification-basis","reference-original-disposition","submit","claim","recheck","begin"],
            "witnesses":["environment","engine-attestations"]
        }]
    });
    let path = case
        .credentials
        .with_file_name("prepare-release-credentials.json");
    let now = time(case.now);
    let store = case.store.as_mut().unwrap();
    let mut rpc = |method, args, witnesses: &Value| {
        host::handle_at(
            store,
            &path,
            &json!({"token":token,"method":method,"args":args,"witnesses":witnesses}),
            now.clone(),
        )
    };
    if let Some(operation) = operation {
        let issuer = SigningKey::from_bytes(&[71; 32]);
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let proof_path = path.with_file_name("protected-h09-test-proof.json");
        config["reference_qualifications"] = json!([{
            "binding":"p-handoff:0","operation":operation,"manifest_path":proof_path,
            "manifest_sha256":"","issuer_public_key_hex":hex(issuer.verifying_key().as_bytes()),
            "egress_ref":P_EGRESS,"source_account_ref":account
        }]);
        std::fs::write(&path, canonical(&config).unwrap()).unwrap();
        let actual = rpc(
            "reference-qualification-basis",
            json!({"binding":"p-handoff:0","operation":operation}),
            &json!({}),
        )?;
        if operation == "PURCHASE_ORIGINAL_QUERY" {
            assert_eq!(
                actual["originalDisposition"]["attempts"][0]["attemptRef"],
                r("p-execute")
            );
            assert_eq!(
                actual["originalDisposition"]["attempts"][0]["actionRef"],
                r("p-action")
            );
        }
        let guarantees = [
            "contextFence",
            "managedCut",
            "originalResult",
            "sourceCondition",
        ]
        .map(|name| {
            json!({"name":name,"state":"SUPPORTED","evidenceRefs":["protected-h09-test"],
                   "phases":["PREPARE","ACTIVATE","CONSUME"]})
        });
        let statement = json!({"kind":"COMBINATION_QUALIFIED","qualificationRef":"protected-h09-test-qualification",
            "basis":actual,"validFrom":time(0),"validUntil":time(390),"guarantees":guarantees});
        let mut message = b"agentos-v40-combination/1\0".to_vec();
        message.extend(canonical(&statement).unwrap());
        let proof = canonical(
            &json!({"statement":statement,"signature":hex(&issuer.sign(&message).to_bytes())}),
        )
        .unwrap();
        let digest = protocol::hash_bytes(&proof);
        std::fs::write(proof_path, proof).unwrap();
        config["reference_qualifications"][0]["manifest_sha256"] = json!(digest);
        println!(
            "V40_PROTECTED_H09_PROOF {}",
            json!({"binding":actual["bindingRef"],"operation":operation,"digest":digest})
        );
    }
    std::fs::write(&path, canonical(&config).unwrap()).unwrap();
    rpc(method, args, witnesses)
}

pub(super) fn claim_protected_original_query(
    case: &mut Case,
    projection: &Value,
    profile: &Value,
    qualification: &Value,
) -> Option<OriginalDispositionProbe> {
    let operation = Some("PURCHASE_ORIGINAL_QUERY");
    let account = "synthetic-account";
    assert_eq!(
        protected_prepare(case, operation, "other-account").unwrap_err(),
        "COMBINATION_UNSUPPORTED"
    );
    let release = protected_prepare(case, operation, account).unwrap();
    assert_eq!(release["prepareDispatchId"], "prepare:p-handoff:0");
    assert_eq!(
        protected_prepare(case, operation, account).unwrap(),
        release
    );
    let binding = "p-handoff:0";
    let boot = json!({"originalDisposition":"p-execute"});
    let mut windows = std::env::var_os("V40_PROTECTED_H09_WINDOWS_INSTALL").map(|install| {
        use std::process::{Command, Stdio};
        let mut child = Command::new(std::env::var_os("V40_PROTECTED_H09_PYTHON").unwrap())
            .arg("-B")
            .arg(std::env::var_os("V40_PROTECTED_H09_PROBE").unwrap())
            .arg(install)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let mut writer = child.stdin.take().unwrap();
        send_probe(
            &mut writer,
            &json!({"prepare":release["prepareDispatchId"],"binding":binding,
            "projection":projection,"database":case.database,
            "case":case.database.parent().unwrap().file_name().unwrap().to_str().unwrap()}),
        );
        let prepared = probe_message(&mut reader);
        assert_eq!(prepared["event"], "prepared");
        OriginalDispositionProbe(child, reader, writer)
    });
    let receipt = "p3-env";
    let environment = json!({"environment":{receipt:{"bindingId":binding,
        "prepareDispatchId":release["prepareDispatchId"],"environmentId":receipt,
        "profile":"DEV_SYNTHETIC","notAfter":time(100)}}});
    let mut attested = environment.clone();
    attested["engine-attestations"] = json!({"environment:p-handoff:0":{
        "profileRef":profile["profileRef"],"receiptRef":r(receipt),"coverageClass":"HOSTED_OS",
        "qualificationKey":qualification["key"],"environmentDigest":qualification["environmentDigest"],
        "policyDigest":qualification["policyDigest"]
    }});
    let phase = |kind: &str, payload: Value, revision: &str| {
        let mut v = versions();
        refs("binding", binding, revision, &mut v);
        let command: Value =
            serde_json::from_slice(&retime(&wire(kind, kind, payload, v), time(100))).unwrap();
        json!({"command":command})
    };
    let confirm = ok(protected_request(
        case,
        operation,
        account,
        "submit",
        phase(
            "ConfirmEnvironment",
            json!({"bindingRef":r(binding),"appliedReceiptRef":r(receipt)}),
            "0",
        ),
        &attested,
    )
    .unwrap());
    let activate = ok(protected_request(
        case,
        operation,
        account,
        "submit",
        phase(
            "ActivateBinding",
            json!({"bindingRef":r(binding),"confirmationRef":confirm["confirmationRef"]}),
            "1",
        ),
        &environment,
    )
    .unwrap());
    let dispatch = &activate["startDispatchId"];
    let args = json!({"binding":binding,"dispatch":dispatch,"manifest":projection["manifestRef"]["objectId"],
        "configuration":{"boot":boot,"qualificationKey":qualification["key"]}});
    let claim = protected_request(
        case,
        operation,
        account,
        "claim",
        args.clone(),
        &environment,
    )
    .unwrap();
    assert_eq!(claim["newStartAllowed"], true);
    let replay = protected_request(case, operation, account, "claim", args, &environment).unwrap();
    assert_eq!(replay["newStartAllowed"], false);
    assert_eq!(claim["fingerprint"], replay["fingerprint"]);
    let recheck = |case: &mut Case| {
        protected_request(
            case,
            operation,
            account,
            "recheck",
            json!({"binding":binding,"dispatch":dispatch}),
            &environment,
        )
    };
    if let Some(OriginalDispositionProbe(_, reader, writer)) = &mut windows {
        send_probe(writer, &json!({"boot":boot,"dispatch":dispatch}));
        for _ in 0..2 {
            let checkpoint = probe_message(reader);
            assert_eq!(checkpoint["event"], "recheck");
            assert_eq!(&checkpoint["dispatch"], dispatch);
            let result = recheck(case);
            send_probe(writer, &json!({"allowed":result.is_ok()}));
            result.unwrap();
        }
        let request = probe_message(reader);
        assert_eq!(request["event"], "original-disposition-request");
        assert_eq!(request["attempt"], "p-execute");
        assert!(request["workerPid"].as_u64().unwrap() > 0);
        println!("V40_PROTECTED_H09_WORKER_REQUEST {}", request);
    } else {
        recheck(case).unwrap();
    }
    let request_original = |case: &mut Case, dispatch: &Value, attempt: &str| {
        protected_request(
            case,
            operation,
            account,
            "reference-original-disposition",
            json!({"binding":binding,"dispatch":dispatch,"attempt":attempt}),
            &environment,
        )
    };
    assert_eq!(
        request_original(case, dispatch, "another-attempt").unwrap_err(),
        "NOT_VISIBLE"
    );
    assert_eq!(
        request_original(case, &json!("wrong-launch"), "p-execute").unwrap_err(),
        "NOT_VISIBLE"
    );
    let scope = request_original(case, dispatch, "p-execute").unwrap();
    assert_eq!(
        scope,
        json!({"actionRef":r("p-action"),"attemptRef":r("p-execute")})
    );
    println!(
        "V40_PROTECTED_H09_ORIGINAL_DISPOSITION_AUTHORIZED {}",
        scope
    );
    let denied = protected_request(
        case,
        operation,
        account,
        "begin",
        json!({"binding":binding,"call":"new-model","kind":"MODEL","request":{"artifacts":[]}}),
        &environment,
    )
    .unwrap_err();
    assert_eq!(denied, "ORIGINAL_DISPOSITION_ONLY");
    let db = rusqlite::Connection::open_with_flags(
        &case.database,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let bytes: Vec<u8> = db
        .query_row(
            "SELECT body FROM actions WHERE action_id='p-action'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let spec: Value = serde_json::from_slice(&bytes).unwrap();
    let mut v = versions();
    let work_revision: i64 = db
        .query_row(
            "SELECT revision FROM work_items WHERE work_id='p'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let binding_revision: i64 = db
        .query_row(
            "SELECT revision FROM run_bindings WHERE binding_id=?1",
            [binding],
            |row| row.get(0),
        )
        .unwrap();
    refs("work", "p", &work_revision.to_string(), &mut v);
    refs("contract", "contract:p:0", "0", &mut v);
    refs("plan", "plan:p", "1", &mut v);
    refs("binding", binding, &binding_revision.to_string(), &mut v);
    let reserve: Value = serde_json::from_slice(&retime(
        &wire(
            "protected-new-purchase",
            "ReserveAction",
            json!({"actionId":"p-new-action","bindingRef":r(binding),"spec":spec}),
            v,
        ),
        time(100),
    ))
    .unwrap();
    super::denied(
        protected_request(
            case,
            operation,
            account,
            "submit",
            json!({"command":reserve}),
            &environment,
        )
        .unwrap(),
        "ORIGINAL_DISPOSITION_ONLY",
    );
    println!(
        "V40_PROTECTED_H09_ORIGINAL_QUERY_LAUNCH {}",
        json!({"prepare":release,"dispatch":dispatch,
        "claim":claim,"replay":replay,"nativeDenied":denied,"newPurchaseDenied":"ORIGINAL_DISPOSITION_ONLY"})
    );
    windows
}

#[test]
fn reference_purchase_confirmation_and_activation_require_current_signed_basis() {
    exercise_reference_purchase_phases(false);
}

#[test]
fn stale_continuation_records_the_original_protected_start_denial() {
    exercise_reference_purchase_phases(true);
}

fn exercise_reference_purchase_phases(stale_handoff: bool) {
    use ed25519_dalek::{Signer, SigningKey};
    let mut case = Case::new_profile(stale_handoff);
    prepare_purchase_work(&mut case, false);
    let owner = cv(&case, P_OWNER);
    accept_initial_purchase_plan(&mut case, &owner);
    let mut v = versions();
    refs("work", "p", "1", &mut v);
    refs("contract", "contract:p:0", "0", &mut v);
    let bound = ok(legacy(
        &mut case,
        &owner,
        "BindRun",
        json!({"workRef":r("p"),"runId":"p-run","deploymentRef":r("synthetic-deployment"),
            "scope":{"allowedRefs":[],"purposes":[]},"capabilityRequirements":[],"executionIntent":{"kind":"START"}}),
        v,
    ));
    let root = PathBuf::from(std::env::var_os("V40_S5_EVIDENCE").unwrap());
    let area = root.join(if stale_handoff {
        "reference-purchase-stale-start"
    } else {
        "reference-purchase-phases"
    });
    std::fs::create_dir(&area).unwrap();
    let proof_path = area.join("proof.json");
    let key = SigningKey::from_bytes(&[57; 32]);
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut cfg = json!({"tenant":"t","domain":"d","credentials":[{
        "token_hash":protocol::hash_bytes(P_OWNER.as_bytes()),"principal":P_OWNER,"logical_client":P_OWNER,
        "audience":"agentos-local-host/1","not_after":time(390),
        "permissions":["environment.confirm","run.activate","reference.negotiate","context.build","supervisor.start"],
        "methods":["submit","reference-qualification-basis","context","claim","recheck"],"witnesses":["environment"]
    }],"reference_qualifications":[{"binding":"p-run:0","operation":"PURCHASE_EXECUTE",
        "manifest_path":proof_path,"manifest_sha256":"","issuer_public_key_hex":hex(key.verifying_key().as_bytes()),
        "egress_ref":P_EGRESS,"source_account_ref":"synthetic-account"}]});
    let save =
        |config: &Value| std::fs::write(&case.credentials, canonical(config).unwrap()).unwrap();
    save(&cfg);
    let b = std::cell::RefCell::new(case.store.take().unwrap());
    let basis = || {
        host::handle_at(&mut b.borrow_mut(), &case.credentials, &json!({
        "token":P_OWNER,"method":"reference-qualification-basis","args":{"binding":"p-run:0","operation":"PURCHASE_EXECUTE"}
    }), time(0)).unwrap()
    };
    let sign_proof = |config: &mut Value, actual: &Value, id: &str, expiry| {
        let guarantees = ["contextFence","managedCut","originalResult","sourceCondition"].map(|name|
            json!({"name":name,"state":"SUPPORTED","evidenceRefs":["phase-fixture"],"phases":["PREPARE","ACTIVATE","CONSUME"]}));
        let statement = json!({"kind":"COMBINATION_QUALIFIED","qualificationRef":id,"basis":actual,
            "validFrom":time(0),"validUntil":time(expiry),"guarantees":guarantees});
        let mut message = b"agentos-v40-combination/1\0".to_vec();
        message.extend(canonical(&statement).unwrap());
        let signed = canonical(
            &json!({"statement":statement,"signature":hex(&key.sign(&message).to_bytes())}),
        )
        .unwrap();
        std::fs::write(&proof_path, &signed).unwrap();
        let digest = protocol::hash_bytes(&signed);
        std::fs::write(area.join(format!("manifest-{digest}.json")), &signed).unwrap();
        config["reference_qualifications"][0]["manifest_sha256"] = json!(digest);
        save(config);
        digest
    };
    let command = |request: &str, kind: &str, revision: &str, payload: Value| {
        let mut v = versions();
        refs(
            "binding",
            payload["bindingRef"]["objectId"].as_str().unwrap(),
            revision,
            &mut v,
        );
        serde_json::from_slice::<Value>(&retime(&wire(request, kind, payload, v), time(100)))
            .unwrap()
    };
    let confirm = |request| {
        command(
            request,
            "ConfirmEnvironment",
            "0",
            json!({
                "bindingRef":r("p-run:0"),"appliedReceiptRef":r("p-env")
            }),
        )
    };
    let activate = |request| {
        command(
            request,
            "ActivateBinding",
            "1",
            json!({
                "bindingRef":r("p-run:0"),"confirmationRef":r("confirmation:p-run:0")
            }),
        )
    };
    let environment = json!({"environment":{"p-env":{"bindingId":"p-run:0",
        "prepareDispatchId":bound["prepareDispatchId"],"environmentId":"synthetic-env",
        "profile":"DEV_SYNTHETIC","notAfter":time(90)}}});
    let submit = |command: Value, witnesses: &Value| {
        host::handle_at(&mut b.borrow_mut(), &case.credentials,
        &json!({"token":P_OWNER,"method":"submit","args":{"command":command},"witnesses":witnesses}),time(0)).unwrap()
    };
    if !stale_handoff {
        let reader = "purchase-phase-reader";
        let mut reader_config = cfg.clone();
        reader_config["credentials"].as_array_mut().unwrap().push(json!({
            "token_hash":protocol::hash_bytes(reader.as_bytes()),"principal":reader,
            "logical_client":reader,"audience":"agentos-local-host/1","not_after":time(390),
            "permissions":["environment.confirm","run.activate","work.read.all","workbench.read"],
            "methods":["submit","workbench"],"witnesses":[]
        }));
        save(&reader_config);
        let view = host::handle_at(
            &mut b.borrow_mut(),
            &case.credentials,
            &json!({"token":reader,"method":"workbench","args":{}}),
            time(0),
        )
        .unwrap();
        assert!(
            view["works"]
                .as_array()
                .unwrap()
                .iter()
                .any(|work| work["id"] == "p")
        );
        for (kind, reference, payload) in [
            (
                "ConfirmEnvironment",
                "known",
                confirm("unused")["payload"].clone(),
            ),
            (
                "ActivateBinding",
                "known",
                activate("unused")["payload"].clone(),
            ),
            (
                "ConfirmEnvironment",
                "missing",
                json!({"bindingRef":r("unknown-binding"),"appliedReceiptRef":r("p-env")}),
            ),
            (
                "ActivateBinding",
                "missing",
                json!({"bindingRef":r("unknown-binding"),"confirmationRef":r("confirmation:p-run:0")}),
            ),
        ] {
            let request = format!("phase-reader-{kind}-{reference}");
            let input = command(request.as_str(), kind, "0", payload);
            let reply = host::handle_at(
                &mut b.borrow_mut(),
                &case.credentials,
                &json!({"token":reader,"method":"submit","args":{"command":input}}),
                time(0),
            )
            .unwrap();
            denied(reply, "DENIED");
        }
        save(&cfg);
    }
    denied(
        submit(confirm("missing-proof"), &environment),
        "COMBINATION_UNSUPPORTED",
    );
    let unconfirmed = basis();
    let confirmation_manifest = sign_proof(&mut cfg, &unconfirmed, "phase-proof", 15);
    let mut invalid = environment.clone();
    invalid["environment"]["p-env"]["prepareDispatchId"] = json!("different");
    denied(
        submit(confirm("bad-witness"), &invalid),
        "EVIDENCE_REQUIRED",
    );
    let original_confirm = submit(confirm("confirm"), &environment);
    assert_eq!(
        ok(original_confirm.clone())["confirmationRef"],
        r("confirmation:p-run:0")
    );
    denied(
        submit(activate("pre-confirmation-proof"), &environment),
        "COMBINATION_UNSUPPORTED",
    );
    let confirmed = basis();
    assert_ne!(confirmed["bindingDigest"], unconfirmed["bindingDigest"]);
    if !stale_handoff {
        let db = rusqlite::Connection::open(&case.database).unwrap();
        db.execute("INSERT INTO s3_context_epochs VALUES('t','d','p',1)", [])
            .unwrap();
        let new_context = basis();
        assert_ne!(new_context["contextEpoch"], confirmed["contextEpoch"]);
        sign_proof(&mut cfg, &new_context, "phase-proof", 15);
        denied(
            submit(activate("requalified-after-context-change"), &environment),
            "CONTEXT_REVOKED",
        );
        assert_eq!(submit(confirm("confirm"), &environment), original_confirm);
        db.execute(
            "DELETE FROM s3_context_epochs WHERE tenant='t' AND domain='d' AND work='p'",
            [],
        )
        .unwrap();
        sign_proof(&mut cfg, &confirmed, "phase-proof", 15);
        let saved: Vec<u8> = db
            .query_row(
                "SELECT identity FROM reference_purchase_preparations WHERE binding_id='p-run:0'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let mut historical = serde_json::from_slice::<Value>(&saved).unwrap();
        assert_eq!(historical["contextEpoch"], confirmed["contextEpoch"]);
        historical.as_object_mut().unwrap().remove("contextEpoch");
        db.execute(
            "UPDATE reference_purchase_preparations SET identity=?1 WHERE binding_id='p-run:0'",
            [canonical(&historical).unwrap()],
        )
        .unwrap();
        denied(
            submit(
                activate("historical-confirmation-without-context"),
                &environment,
            ),
            "EVIDENCE_REQUIRED",
        );
        db.execute(
            "UPDATE reference_purchase_preparations SET identity=?1 WHERE binding_id='p-run:0'",
            [saved],
        )
        .unwrap();
        let activation_count: i64 = db
            .query_row(
                "SELECT count(*) FROM outbox WHERE message_id='activate:p-run:0'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(activation_count, 0);
        println!(
            "V40_CONFIRMED_CONTEXT {}",
            json!({"confirmedEpoch":confirmed["contextEpoch"],"freshQualificationEpoch":new_context["contextEpoch"],
                "activationAfterChange":"CONTEXT_REVOKED","historicalActivation":"EVIDENCE_REQUIRED",
                "startDispatchesAfterRefusal":activation_count,"originalConfirmationReplay":true})
        );
    }
    let mut removed = cfg.clone();
    removed["reference_qualifications"] = json!([]);
    save(&removed);
    denied(
        submit(activate("no-downgrade"), &environment),
        "COMBINATION_UNSUPPORTED",
    );
    assert_eq!(submit(confirm("confirm"), &environment), original_confirm);
    sign_proof(&mut cfg, &confirmed, "different-proof", 15);
    denied(
        submit(activate("different-identity"), &environment),
        "COMBINATION_UNSUPPORTED",
    );
    let activation_manifest = sign_proof(&mut cfg, &confirmed, "phase-proof", 15);
    assert_ne!(activation_manifest, confirmation_manifest);
    let mut changed = environment.clone();
    changed["environment"]["p-env"]["environmentId"] = json!("different-env");
    denied(
        submit(activate("environment-substitution"), &changed),
        "EVIDENCE_REQUIRED",
    );
    let activation = submit(activate("activate"), &environment);
    let dispatch = ok(activation.clone())["startDispatchId"].clone();
    let call = |method: &str, args: &Value, now| {
        host::handle_at(
            &mut b.borrow_mut(),
            &case.credentials,
            &json!({"token":P_OWNER,"method":method,"args":args,"witnesses":environment}),
            time(now),
        )
    };
    let manifest = call(
        "context",
        &json!({"work":"p","artifacts":[],"purpose":"synthetic-purchase-s2","expiry":time(90)}),
        0,
    )
    .unwrap();
    let claim = json!({"binding":"p-run:0","dispatch":dispatch,
        "manifest":manifest["manifestRef"]["objectId"],"configuration":{}});
    let recheck = json!({"binding":"p-run:0","dispatch":dispatch});
    assert_eq!(
        call("claim", &claim, 0).unwrap_err(),
        "COMBINATION_UNSUPPORTED"
    );
    let active = basis();
    assert_eq!(active["bindingRevision"], "2");
    let start_manifest = sign_proof(&mut cfg, &active, "phase-proof", 15);
    let pinned = cfg.clone();
    let intent = call("claim", &claim, 0).unwrap();
    assert_eq!(intent["newStartAllowed"], true);
    assert_eq!(call("recheck", &recheck, 1).unwrap(), true);
    let mut direct = owner.clone();
    direct.permissions.insert("supervisor.start".into());
    direct
        .environment_receipts
        .get_mut("p-env")
        .unwrap()
        .not_after = time(90);
    assert_eq!(
        b.borrow()
            .recheck_runtime_start(&direct, "p-run:0", dispatch.as_str().unwrap())
            .unwrap_err(),
        "COMBINATION_UNSUPPORTED"
    );
    if stale_handoff {
        // Inject an outdated continuation snapshot into the disposable binding
        // after claim. The reference proof and the original launch stay pinned.
        let db = rusqlite::Connection::open(&case.database).unwrap();
        let original: Vec<u8> = db
            .query_row(
                "SELECT body FROM run_bindings WHERE binding_id='p-run:0'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let mut stale: Value = serde_json::from_slice(&original).unwrap();
        stale["continuation"] = json!({
            "oldBindingRef":r("p-run:0"),"handoffBasis":null,
            "handoffWorkRevision":"2","handoffPlanRevision":"1","handoffContractRevision":"0"
        });
        db.execute(
            "UPDATE run_bindings SET body=?1 WHERE binding_id='p-run:0'",
            [canonical(&stale).unwrap()],
        )
        .unwrap();
        assert_eq!(
            b.borrow()
                .recheck_runtime_start(&direct, "p-run:0", dispatch.as_str().unwrap())
                .unwrap_err(),
            "CONTINUATION_STALE"
        );
        assert_eq!(
            call("recheck", &recheck, 1).unwrap_err(),
            "COMBINATION_UNSUPPORTED"
        );
        let saved: (String, Option<String>) = db
            .query_row(
                "SELECT dispatch_id,terminal_digest FROM reference_purchase_start_denials",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(saved, (dispatch.as_str().unwrap().to_owned(), None));
        db.execute(
            "UPDATE run_bindings SET body=?1 WHERE binding_id='p-run:0'",
            [original],
        )
        .unwrap();
        assert_eq!(
            call("recheck", &recheck, 1).unwrap_err(),
            "COMBINATION_UNSUPPORTED"
        );
        let replay = call("claim", &claim, 1).unwrap();
        assert_eq!(replay["fingerprint"], intent["fingerprint"]);
        assert_eq!(replay["newStartAllowed"], false);
        snapshot_purchase_ledger(&case.database, &area.join("b.db"));
        println!(
            "V40_STALE_START_DENIAL {}",
            json!({"dispatch":dispatch,"fingerprint":intent["fingerprint"],
            "replayedNewStartAllowed":replay["newStartAllowed"],"denial":"COMBINATION_UNSUPPORTED"})
        );
        return;
    }
    // Model a launch recorded by a build predating the confirmation epoch.
    // Recheck must stop the original dispatch and keep its claim identity.
    let db = rusqlite::Connection::open(&case.database).unwrap();
    let saved: Vec<u8> = db
        .query_row(
            "SELECT identity FROM reference_purchase_preparations WHERE binding_id='p-run:0'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let mut historical = serde_json::from_slice::<Value>(&saved).unwrap();
    historical.as_object_mut().unwrap().remove("contextEpoch");
    db.execute(
        "UPDATE reference_purchase_preparations SET identity=?1 WHERE binding_id='p-run:0'",
        [canonical(&historical).unwrap()],
    )
    .unwrap();
    assert_eq!(
        call("recheck", &recheck, 1).unwrap_err(),
        "REFERENCE_QUALIFICATION_REQUIRED"
    );
    let replay = call("claim", &claim, 1).unwrap();
    assert_eq!(replay["fingerprint"], intent["fingerprint"]);
    assert_eq!(replay["newStartAllowed"], false);
    println!(
        "V40_HISTORICAL_CONFIRMATION_START {}",
        json!({"dispatch":dispatch,"fingerprint":intent["fingerprint"],"sameClaim":true,
            "denial":"REFERENCE_QUALIFICATION_REQUIRED","newStartAllowed":false})
    );
    db.execute(
        "UPDATE reference_purchase_preparations SET identity=?1 WHERE binding_id='p-run:0'",
        [saved],
    )
    .unwrap();
    assert_eq!(
        db.execute(
            "DELETE FROM reference_purchase_start_denials WHERE dispatch_id=?1 AND terminal_digest IS NULL",
            [dispatch.as_str().unwrap()],
        )
        .unwrap(),
        1
    );
    let replacement_manifest = sign_proof(&mut cfg, &active, "phase-proof", 16);
    assert_ne!(replacement_manifest, start_manifest);
    assert_eq!(
        call("recheck", &recheck, 1).unwrap_err(),
        "COMBINATION_UNSUPPORTED"
    );
    save(&removed);
    assert_eq!(submit(activate("activate"), &environment), activation);
    assert_eq!(
        call("recheck", &recheck, 1).unwrap_err(),
        "COMBINATION_UNSUPPORTED"
    );
    let replay = call("claim", &claim, 1).unwrap();
    assert_eq!(replay["state"], "INTENT");
    assert_eq!(replay["fingerprint"], intent["fingerprint"]);
    assert_eq!(replay["newStartAllowed"], false);
    std::fs::copy(
        area.join(format!("manifest-{start_manifest}.json")),
        &proof_path,
    )
    .unwrap();
    save(&pinned);
    assert_eq!(
        call("recheck", &recheck, 15).unwrap_err(),
        "COMBINATION_UNSUPPORTED"
    );
    let snapshot = rusqlite::Connection::open_with_flags(
        &case.database,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let count: i64 = snapshot
        .query_row(
            "SELECT count(*) FROM outbox WHERE message_id=?1 AND destination='SUPERVISOR'",
            [dispatch.as_str().unwrap()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
    let manifests: (String,String) = snapshot.query_row(
        "SELECT confirmation_manifest,activation_manifest FROM reference_purchase_preparations WHERE binding_id='p-run:0'",
        [], |row| Ok((row.get(0)?,row.get(1)?))).unwrap();
    assert_eq!(
        manifests,
        (confirmation_manifest.clone(), activation_manifest.clone())
    );
    let launch: (String, String, String) = snapshot
        .query_row(
            "SELECT l.state,l.dispatch_id,p.manifest_sha256 FROM runtime_launches l
         JOIN reference_purchase_launches p USING(tenant_id,domain_id,dispatch_id)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        launch,
        (
            "INTENT".into(),
            dispatch.as_str().unwrap().into(),
            start_manifest.clone()
        )
    );
    snapshot
        .execute("VACUUM INTO ?1", [area.join("b.db").to_str().unwrap()])
        .unwrap();
    println!(
        "REFERENCE_PURCHASE_PHASES {}",
        json!({"binding":"p-run:0","confirmationManifest":confirmation_manifest,
        "activationManifest":activation_manifest,"activationDispatch":dispatch,"activationDispatches":count,
        "startManifest":start_manifest,"startIntents":1,"replayedNewStartAllowed":replay["newStartAllowed"]})
    );
}

#[test]
fn reference_purchase_binds_t2_and_d_recheck_to_signed_qualification() {
    use ed25519_dalek::{Signer, SigningKey};
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let key = SigningKey::from_bytes(&[43; 32]);
    let root = PathBuf::from(std::env::var_os("V40_S5_EVIDENCE").unwrap());
    for (label, remove, expires_at_consume, withdraw_at) in [
        ("reference-purchase-current", false, false, None),
        ("reference-purchase-removed", true, false, None),
        ("reference-purchase-expires-at-consume", false, true, None),
        ("reference-purchase-reroute-blocked", false, false, None),
        ("reference-purchase-historical-coverage", false, false, None),
        (
            "reference-purchase-withdrawn-before-consume",
            false,
            false,
            Some("beforeConsume"),
        ),
        (
            "reference-purchase-withdrawn-after-consume",
            false,
            false,
            Some("beforeTransport"),
        ),
        (
            "reference-purchase-cut-retry",
            false,
            false,
            Some("beforeConsume"),
        ),
    ] {
        let reroute = label == "reference-purchase-reroute-blocked";
        let historical = label == "reference-purchase-historical-coverage";
        let area = root.join(label);
        std::fs::create_dir(&area).unwrap();
        let mut case = Case::new();
        let (report, spec) = prepare(&mut case, false);
        let (mapping, owner) = bind_p(&mut case, &report, &spec);
        let manifest_path = area.join("proof.json");
        let credentials = [P_OWNER, P_EGRESS, P_VERIFIER, P_APPROVER, CERT, OWNER, REVIEW].map(|role| {
            let mut permissions = vec!["attempt.admit","egress.dispatch","reference.negotiate","reference.result.read"];
            if [P_OWNER, REVIEW].contains(&role) { permissions.push("reference.qualification.withdraw"); }
            if [P_OWNER, P_EGRESS].contains(&role) { permissions.extend(["outbox.read:S2_CUT","outbox.ack:S2_CUT"]); }
            json!({
            "token_hash":protocol::hash_bytes(role.as_bytes()),"principal":role,"logical_client":role,
            "audience":"agentos-local-host/1","not_after":time(390),
            "permissions":permissions,
            "methods":["submit","reference-negotiate","reference-qualification-basis","reference-original-result","reference-withdraw-purchase","reference-purchase-cuts","reference-ack-purchase-cut","recheck-send"],
            "witnesses":["mappings"],"work_authorizations":[{"principal":role,"owner":P_OWNER,
                "work_id":"p","contract_revision":0,"permissions":["attempt.admit"],"not_after":time(390)}]
        })});
        let mut config = json!({"tenant":"t","domain":"d","send_horizon_seconds":10,
            "reference_cut_consumer":P_EGRESS,
            "credentials":credentials,
            "reference_qualifications":[{"manifest_path":manifest_path,"manifest_sha256":"",
                "issuer_public_key_hex":hex(key.verifying_key().as_bytes()),"binding":"p-run:0",
                "operation":"PURCHASE_EXECUTE","egress_ref":P_EGRESS,"source_account_ref":"synthetic-account"}]
        });
        let save =
            |cfg: &Value| std::fs::write(&case.credentials, canonical(cfg).unwrap()).unwrap();
        save(&config);
        let b = std::cell::RefCell::new(case.store.take().unwrap());
        let call = |role: &str, method: &str, args: Value, witnesses: Value, now: u64| {
            host::handle_at(
                &mut b.borrow_mut(),
                &case.credentials,
                &json!({"token":role,"method":method,"args":args,"witnesses":witnesses}),
                time(now),
            )
        };
        let basis = call(
            P_OWNER,
            "reference-qualification-basis",
            json!({"binding":"p-run:0","operation":"PURCHASE_EXECUTE"}),
            json!({}),
            0,
        )
        .unwrap();
        let guarantees = [
            "contextFence",
            "managedCut",
            "originalResult",
            "sourceCondition",
        ]
        .map(|name| {
            json!({"name":name,"state":"SUPPORTED","evidenceRefs":[format!("fixture-{name}")],
                "phases":["PREPARE","ACTIVATE","CONSUME"]})
        });
        let statement = json!({"kind":"COMBINATION_QUALIFIED","qualificationRef":"fixture-purchase",
            "basis":basis,"validFrom":time(0),"validUntil":time(3),"guarantees":guarantees});
        let mut message = b"agentos-v40-combination/1\0".to_vec();
        message.extend(canonical(&statement).unwrap());
        let signed = canonical(&json!({"statement":statement,
            "signature":hex(&key.sign(&message).to_bytes())}))
        .unwrap();
        std::fs::write(manifest_path, &signed).unwrap();
        config["reference_qualifications"][0]["manifest_sha256"] =
            json!(protocol::hash_bytes(&signed));
        save(&config);
        let mut versions = versions();
        let domain = b.borrow().domain_snapshot(&owner).unwrap();
        let action = b.borrow().action_snapshot(&owner, "p-action").unwrap();
        refs(
            "domain",
            "d",
            domain["revision"].as_str().unwrap(),
            &mut versions,
        );
        refs(
            "action",
            "p-action",
            action["revision"].as_str().unwrap(),
            &mut versions,
        );
        refs("binding", "p-run:0", "2", &mut versions);
        let sign = |request: &str, kind: &str, payload: Value, expected: Value, enhanced: bool| {
            let mut command = json!({"protocolVersion":"agentos/1","schemaVersion":"1","targetRef":r("d"),
                "payloadType":kind,"payload":payload,"expectedVersions":expected});
            if enhanced {
                command["extensionId"] = json!("v40-reference-1");
            }
            let mut digest = command.clone();
            digest["kind"] = json!("COMMAND_PAYLOAD");
            digest["tenantId"] = json!("t");
            digest["authorityDomain"] = json!("d");
            command["payloadDigest"] = json!({"kind":"COMMAND_PAYLOAD","schemaVersion":"1","algorithm":"SHA-256",
                "hex":protocol::hash_bytes(&canonical(&digest).unwrap())});
            command["requestId"] = json!(request);
            command["deadline"] = json!(time(180));
            command
        };
        let submit = |command: &Value, now| {
            call(
                P_OWNER,
                "submit",
                json!({"command":command}),
                json!({"mappings":{"mapping":mapping}}),
                now,
            )
            .unwrap()
        };
        let mut payload = json!({"actionRef":r("p-action"),"attemptId":"ref-attempt","purpose":"EXECUTE",
            "mappedRequestRef":r("mapping"),"bindingRef":r("p-run:0"),"previousAttemptRefs":[],"retryProofRefs":[]});
        let legacy = sign(
            "old-envelope",
            "AdmitAttempt",
            payload.clone(),
            versions.clone(),
            false,
        );
        denied(submit(&legacy, 0), "REFERENCE_QUALIFICATION_REQUIRED");
        payload["contextEpoch"] = json!("1");
        payload["executionEpoch"] = json!("0");
        payload["dependencySetDigest"] = json!({"kind":"DEPENDENCY_SET","schemaVersion":"1",
            "algorithm":"SHA-256","hex":mapping["executionGuard"]["dependencyDigest"]});
        let stale = sign(
            "stale-context",
            "AdmitAttempt",
            payload.clone(),
            versions.clone(),
            true,
        );
        denied(submit(&stale, 0), "DEPENDENCY_STALE");
        payload["contextEpoch"] = statement["basis"]["contextEpoch"].clone();
        let command = sign("formal", "AdmitAttempt", payload, versions.clone(), true);
        if reroute {
            let reader = "purchase-coverage-reader";
            let mut reader_config = config.clone();
            reader_config["credentials"].as_array_mut().unwrap().push(json!({
                "token_hash":protocol::hash_bytes(reader.as_bytes()),"principal":reader,
                "logical_client":reader,"audience":"agentos-local-host/1","not_after":time(390),
                "permissions":["attempt.admit","work.read.all","workbench.read"],"methods":["submit","workbench"],"witnesses":["mappings"]
            }));
            save(&reader_config);
            let visible = call(reader, "workbench", json!({}), json!({}), 0).unwrap();
            assert!(
                visible["works"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|work| work["id"] == "p")
            );
            for (name, envelope, enhanced) in
                [("legacy", &legacy, false), ("reference", &command, true)]
            {
                for (variant, action, binding) in [
                    ("known", "p-action", "p-run:0"),
                    ("missing", "unknown-action", "p-run:0"),
                    ("wrong-binding", "p-action", "unknown-binding"),
                ] {
                    let mut payload = envelope["payload"].clone();
                    payload["actionRef"] = r(action);
                    payload["bindingRef"] = r(binding);
                    let mut expected = versions.clone();
                    refs("action", action, "0", &mut expected);
                    refs("binding", binding, "2", &mut expected);
                    let input = sign(
                        &format!("reader-{name}-{variant}"),
                        "AdmitAttempt",
                        payload,
                        expected,
                        enhanced,
                    );
                    denied(
                        call(
                            reader,
                            "submit",
                            json!({"command":input}),
                            json!({"mappings":{"mapping":mapping}}),
                            0,
                        )
                        .unwrap(),
                        "DENIED",
                    );
                }
            }
            assert!(b.borrow().send_grant(&owner, "ref-attempt").is_err());
            save(&config);
            let mut delegated = legacy.clone();
            delegated["requestId"] = json!("delegated-legacy-envelope");
            denied(
                call(
                    REVIEW,
                    "submit",
                    json!({"command":delegated}),
                    json!({"mappings":{"mapping":mapping}}),
                    0,
                )
                .unwrap(),
                "REFERENCE_QUALIFICATION_REQUIRED",
            );
            let mut absent = config.clone();
            absent["reference_cut_consumer"] = Value::Null;
            save(&absent);
            let mut unavailable = command.clone();
            unavailable["requestId"] = json!("no-cut-consumer");
            denied(submit(&unavailable, 0), "REFERENCE_COVERAGE_UNPROVEN");
            let mut alternate = config.clone();
            alternate["reference_cut_consumer"] = json!(P_OWNER);
            save(&alternate);
            unavailable["requestId"] = json!("different-cut-consumer");
            denied(submit(&unavailable, 0), "REFERENCE_COVERAGE_UNPROVEN");
            let mismatch = call(P_OWNER, "reference-negotiate", json!({
                "binding":"p-run:0","operation":"PURCHASE_EXECUTE",
                "offer":{"supportedContracts":["v40-reference-1"],"requiredGuarantees":[],"optionalFeatures":[]}
            }), json!({}), 0).unwrap();
            assert_eq!(mismatch["reasonCode"], "COMBINATION_UNSUPPORTED");
            assert!(b.borrow().send_grant(&owner, "ref-attempt").is_err());
            let mut duplicated = config.clone();
            let mut another = duplicated["credentials"][1].clone();
            another["token_hash"] = json!(protocol::hash_bytes(b"second-egress-token"));
            duplicated["credentials"]
                .as_array_mut()
                .unwrap()
                .push(another);
            save(&duplicated);
            unavailable["requestId"] = json!("ambiguous-cut-consumer");
            denied(submit(&unavailable, 0), "REFERENCE_COVERAGE_UNPROVEN");
            save(&config);
        }
        let receipt = submit(&command, 0);
        assert_eq!(ok(receipt.clone())["notAfter"], time(3));
        let grant = b.borrow().send_grant(&owner, "ref-attempt").unwrap();
        let clock = time(1);
        let authority = ReferenceAuthority(&b, &case.credentials, &clock, P_EGRESS);
        assert!(b.borrow().recheck_send(&owner, &grant).is_err());
        authority.recheck(&grant).unwrap();
        assert!(
            call(
                P_OWNER,
                "recheck-send",
                json!({"grant":grant}),
                json!({}),
                1
            )
            .is_err()
        );
        assert!(
            call(
                P_EGRESS,
                "recheck-send",
                json!({"grant":grant}),
                json!({}),
                3
            )
            .is_err()
        );
        if remove {
            config["reference_qualifications"] = json!([]);
            save(&config);
            assert_eq!(
                authority.recheck(&grant).unwrap_err(),
                "COMBINATION_UNSUPPORTED"
            );
            assert_eq!(submit(&command, 1), receipt);
            let query = sign(
                "read-formal",
                "QueryOriginalResult",
                json!({
                    "originalClientRef":r(P_OWNER),"originalRequestId":"formal","originalTargetRef":r("d")
                }),
                json!({}),
                true,
            );
            let original = call(
                P_OWNER,
                "reference-original-result",
                json!({"command":query}),
                json!({}),
                1,
            )
            .unwrap();
            assert_eq!(original["state"], "COMMITTED");
            refs("action", "p-action", "1", &mut versions);
            let mut payload = legacy["payload"].clone();
            payload["attemptId"] = json!("new-attempt");
            let fallback = sign(
                "downgrade",
                "AdmitAttempt",
                payload,
                versions.clone(),
                false,
            );
            denied(submit(&fallback, 1), "REFERENCE_QUALIFICATION_REQUIRED");
        }
        let journal = area.join("d.db");
        let mut d = IndependentD::fresh(&journal);
        let mut source = QuoteProcess::open(&area, spec["parameters"].clone(), false);
        if historical {
            // Emulate the historical schema in this disposable B fixture only.
            let fixture = rusqlite::Connection::open(&case.database).unwrap();
            assert_eq!(
                fixture
                    .execute("DELETE FROM reference_purchase_cut_owner", [])
                    .unwrap(),
                1
            );
            drop(fixture);
            assert_eq!(
                authority.recheck(&grant).unwrap_err(),
                "REFERENCE_COVERAGE_UNPROVEN"
            );
            let mut replacement = command["payload"].clone();
            replacement["attemptId"] = json!("historical-replacement");
            refs("action", "p-action", "1", &mut versions);
            denied(
                submit(
                    &sign(
                        "historical-replacement",
                        "AdmitAttempt",
                        replacement,
                        versions,
                        true,
                    ),
                    1,
                ),
                "REFERENCE_COVERAGE_UNPROVEN",
            );
            let observed = d.dispatch_at(
                &grant,
                &mapping,
                &authority,
                &mut source,
                None,
                Some(&clock),
            );
            assert!(observed.is_err());
            assert_eq!(d.transports, 0);
            let withdrawal = call(
                P_OWNER,
                "reference-withdraw-purchase",
                json!({"attempt":"ref-attempt"}),
                json!({}),
                1,
            )
            .unwrap();
            assert_eq!(withdrawal["state"], "WITHDRAWN");
            let cut = b.borrow().pending_outbox(&owner, "S2_CUT", 10).unwrap()[0]["body"].clone();
            let witness = json!({"cutId":cut["cutId"],"cutDigest":protocol::hash_bytes(&canonical(&cut).unwrap()),
                "minimumEpoch":cut["epoch"],"senderFence":"1"});
            assert_eq!(
                call(P_EGRESS, "reference-purchase-cuts", json!({}), json!({}), 1).unwrap_err(),
                "REFERENCE_COVERAGE_UNPROVEN"
            );
            assert_eq!(
                call(
                    P_EGRESS,
                    "reference-ack-purchase-cut",
                    json!({"witness":witness}),
                    json!({}),
                    1
                )
                .unwrap_err(),
                "REFERENCE_COVERAGE_UNPROVEN"
            );
            assert_eq!(submit(&command, 1), receipt);
            drop(b.into_inner());
            let fixture = rusqlite::Connection::open(&case.database).unwrap();
            fixture
                .execute_batch("DROP TABLE reference_purchase_cut_owner")
                .unwrap();
            drop(fixture);
            snapshot_purchase_ledger(&case.database, &area.join("b-before-upgrade.db"));
            case.reopen();
            case.now = 1;
            let mut recovered = owner.clone();
            recovered.now = time(1);
            recovered.send_not_after = time(11);
            recovered.writer_generation = cv(&case, P_OWNER).writer_generation;
            let recovered_b = case.store.as_mut().unwrap();
            let original = sign(
                "read-historical-formal",
                "QueryOriginalResult",
                json!({
                    "originalClientRef":r(P_OWNER),"originalRequestId":"formal","originalTargetRef":r("d")
                }),
                json!({}),
                true,
            );
            let host_call = |b: &mut Store, role, method, args| {
                host::handle_at(
                    b,
                    &case.credentials,
                    &json!({"token":role,"method":method,"args":args,"witnesses":{}}),
                    time(1),
                )
            };
            let original_result = host_call(
                recovered_b,
                P_OWNER,
                "reference-original-result",
                json!({"command":original}),
            )
            .unwrap();
            assert_eq!(original_result["state"], "COMMITTED");
            assert_eq!(
                host_call(recovered_b, P_OWNER, "submit", json!({"command":command})).unwrap(),
                receipt
            );
            let unsupported = host_call(recovered_b, P_OWNER, "reference-negotiate", json!({
                "binding":"p-run:0","operation":"PURCHASE_EXECUTE",
                "offer":{"supportedContracts":["v40-reference-1"],"requiredGuarantees":[],"optionalFeatures":[]}
            })).unwrap();
            assert_eq!(unsupported["reasonCode"], "COMBINATION_UNSUPPORTED");
            assert_eq!(
                host_call(recovered_b, P_EGRESS, "reference-purchase-cuts", json!({})).unwrap_err(),
                "REFERENCE_COVERAGE_UNPROVEN"
            );
            assert_eq!(
                host_call(
                    recovered_b,
                    P_EGRESS,
                    "reference-ack-purchase-cut",
                    json!({"witness":witness})
                )
                .unwrap_err(),
                "REFERENCE_COVERAGE_UNPROVEN"
            );
            query_original_purchase(
                &mut case,
                &recovered,
                &mut d,
                &mut source,
                "p",
                &spec,
                &mapping,
            );
            snapshot_purchase_ledger(&case.database, &area.join("b.db"));
            println!(
                "V40_HISTORICAL_COVERAGE {}",
                json!({"originalResult":original_result,"cut":cut,
                "negotiation":unsupported,"writeCoverage":"REFERENCE_COVERAGE_UNPROVEN"})
            );
        } else if reroute {
            config["reference_cut_consumer"] = json!(P_OWNER);
            save(&config);
            assert_eq!(
                authority.recheck(&grant).unwrap_err(),
                "REFERENCE_COVERAGE_UNPROVEN"
            );
            assert_eq!(
                call(P_OWNER, "reference-purchase-cuts", json!({}), json!({}), 1).unwrap_err(),
                "REFERENCE_COVERAGE_UNPROVEN"
            );
            assert_eq!(submit(&command, 1), receipt);
            assert!(
                d.dispatch_at(
                    &grant,
                    &mapping,
                    &authority,
                    &mut source,
                    None,
                    Some(&clock)
                )
                .is_err()
            );
            let alternate = ReferenceAuthority(&b, &case.credentials, &clock, P_OWNER);
            let mut other_d = IndependentD::fresh(&area.join("d-other.db"));
            assert!(
                other_d
                    .dispatch_at(
                        &grant,
                        &mapping,
                        &alternate,
                        &mut source,
                        None,
                        Some(&clock)
                    )
                    .is_err()
            );
            assert_eq!(other_d.transports, 0);
            config["reference_qualifications"][0]["egress_ref"] = json!(P_OWNER);
            save(&config);
            let mut alternate_statement = statement.clone();
            alternate_statement["basis"] = call(
                P_OWNER,
                "reference-qualification-basis",
                json!({"binding":"p-run:0","operation":"PURCHASE_EXECUTE"}),
                json!({}),
                1,
            )
            .unwrap();
            let mut bytes = b"agentos-v40-combination/1\0".to_vec();
            bytes.extend(canonical(&alternate_statement).unwrap());
            let alternate_signed = canonical(&json!({
                "statement":alternate_statement,"signature":hex(&key.sign(&bytes).to_bytes())
            }))
            .unwrap();
            std::fs::write(
                config["reference_qualifications"][0]["manifest_path"]
                    .as_str()
                    .unwrap(),
                &alternate_signed,
            )
            .unwrap();
            config["reference_qualifications"][0]["manifest_sha256"] =
                json!(protocol::hash_bytes(&alternate_signed));
            save(&config);
            let revision =
                b.borrow().action_snapshot(&owner, "p-action").unwrap()["revision"].clone();
            refs(
                "action",
                "p-action",
                revision.as_str().unwrap(),
                &mut versions,
            );
            let mut replacement = command["payload"].clone();
            replacement["attemptId"] = json!("different-outlet-attempt");
            let rerouted = sign(
                "new-signed-outlet",
                "AdmitAttempt",
                replacement,
                versions,
                true,
            );
            denied(submit(&rerouted, 1), "REFERENCE_COVERAGE_UNPROVEN");
            assert!(
                b.borrow()
                    .send_grant(&owner, "different-outlet-attempt")
                    .is_err()
            );
            let snapshot = rusqlite::Connection::open_with_flags(
                &case.database,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            let pinned: String = snapshot
                .query_row(
                    "SELECT logical_client_id FROM reference_purchase_cut_owner",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(pinned, P_EGRESS);
            snapshot
                .execute("VACUUM INTO ?1", [area.join("b.db").to_str().unwrap()])
                .unwrap();
        } else if let Some(boundary) = withdraw_at {
            let pull = boundary == "beforeConsume";
            d.hold_at_with_cuts(&grant, &mapping, &authority, &clock, boundary, pull);
            let withdraw_at = |role, attempt, now| {
                call(
                    role,
                    "reference-withdraw-purchase",
                    json!({"attempt":attempt}),
                    json!({}),
                    now,
                )
            };
            let withdraw = |role, attempt| withdraw_at(role, attempt, 1);
            assert_eq!(withdraw(P_EGRESS, "ref-attempt").unwrap_err(), "DENIED");
            assert_eq!(withdraw(REVIEW, "ref-attempt").unwrap_err(), "NOT_VISIBLE");
            assert_eq!(withdraw(P_OWNER, "missing").unwrap_err(), "NOT_VISIBLE");
            let withdrawn = withdraw(P_OWNER, "ref-attempt").unwrap();
            assert_eq!(withdrawn["state"], "WITHDRAWN");
            let commit = b.borrow().domain_snapshot(&owner).unwrap()["commitSeq"].clone();
            for attempt in ["ref-attempt", "missing"] {
                assert_eq!(withdraw_at(REVIEW, attempt, 0).unwrap_err(), "NOT_VISIBLE");
            }
            assert_eq!(
                withdraw_at(P_OWNER, "ref-attempt", 0).unwrap_err(),
                "TIME_UNTRUSTED"
            );
            assert_eq!(withdraw(P_OWNER, "ref-attempt").unwrap(), withdrawn);
            assert_eq!(
                b.borrow().domain_snapshot(&owner).unwrap()["commitSeq"],
                commit
            );
            println!(
                "V40_WITHDRAWAL_VISIBILITY {}",
                json!({"scenario":label,"unauthorizedKnown":"NOT_VISIBLE","unauthorizedMissing":"NOT_VISIBLE",
                    "ownerStale":"TIME_UNTRUSTED","ownerReplay":"WITHDRAWN","commitSeq":commit})
            );
            let cuts = b.borrow().pending_outbox(&owner, "S2_CUT", 10).unwrap();
            assert_eq!(cuts.len(), 1);
            assert_eq!(cuts[0]["messageId"], withdrawn["cutRef"]["objectId"]);
            assert!(authority.recheck(&grant).is_err());
            let negotiation = call(P_OWNER, "reference-negotiate", json!({
                "binding":"p-run:0","operation":"PURCHASE_EXECUTE",
                "offer":{"supportedContracts":["v40-reference-1"],"requiredGuarantees":[],"optionalFeatures":[]}
            }), json!({}), 1).unwrap();
            assert_eq!(negotiation["reasonCode"], "COMBINATION_UNSUPPORTED");
            assert_eq!(submit(&command, 1), receipt);
            let mut fresh = command["payload"].clone();
            fresh["attemptId"] = json!("after-withdrawal");
            let current = b.borrow().action_snapshot(&owner, "p-action").unwrap();
            refs(
                "action",
                "p-action",
                current["revision"].as_str().unwrap(),
                &mut versions,
            );
            denied(
                submit(
                    &sign("after-withdrawal", "AdmitAttempt", fresh, versions, true),
                    1,
                ),
                "COMBINATION_UNSUPPORTED",
            );
            if boundary == "beforeConsume" {
                let relay = |method: &str, args: Value| call(P_EGRESS, method, args, json!({}), 1);
                assert_eq!(
                    call(P_OWNER, "reference-purchase-cuts", json!({}), json!({}), 1).unwrap_err(),
                    "DENIED"
                );
                let pending = || relay("reference-purchase-cuts", json!({})).unwrap();
                assert_eq!(pending(), json!(cuts));
                let bad_ack = json!({"witness":{"cutId":cuts[0]["messageId"],"cutDigest":cuts[0]["digest"],
                    "minimumEpoch":"1","senderFence":"2"}});
                assert_eq!(
                    relay("reference-ack-purchase-cut", bad_ack).unwrap_err(),
                    "INVALID_CUT_WITNESS"
                );
                assert_eq!(pending(), json!(cuts));
                if label == "reference-purchase-cut-retry" {
                    let mut first_witness = Value::Null;
                    let paused = d.run_purchase_cut_rpc(true, |method, args| {
                        if method == "reference-ack-purchase-cut" {
                            first_witness = args;
                            return Err("FIXTURE_ACK_NOT_DELIVERED".into());
                        }
                        relay(method, args)
                    });
                    assert!(
                        paused["error"]
                            .as_str()
                            .unwrap()
                            .contains("FIXTURE_ACK_NOT_DELIVERED")
                    );
                    assert_eq!(pending(), json!(cuts));
                    (d, _) = d.restart_with_receipt(&journal, 1);
                    let mut first_receipt = Value::Null;
                    let lost = d.run_purchase_cut_rpc(false, |method, args| {
                        if method == "reference-ack-purchase-cut" {
                            assert_eq!(args, first_witness);
                            first_receipt = relay(method, args)?;
                            return Err("FIXTURE_ACK_RESPONSE_LOST".into());
                        }
                        relay(method, args)
                    });
                    assert!(
                        lost["error"]
                            .as_str()
                            .unwrap()
                            .contains("FIXTURE_ACK_RESPONSE_LOST")
                    );
                    assert_eq!(
                        relay("reference-ack-purchase-cut", first_witness).unwrap(),
                        first_receipt
                    );
                    assert_eq!(d.run_purchase_cut_rpc(false, relay)["result"], 0);
                } else {
                    assert_eq!(
                        d.run_purchase_cut_rpc(true, relay)["error"],
                        "EXECUTION_BARRIER"
                    );
                }
                assert_eq!(pending(), json!([]));
            } else {
                let cut: Cut = serde_json::from_value(cuts[0]["body"].clone()).unwrap();
                let witness = d.install_cut(&cut).unwrap();
                assert_eq!(witness["cutDigest"], cuts[0]["digest"]);
                assert_eq!(d.install_cut(&cut).unwrap(), witness);
                (d, _) = d.restart_with_receipt(&journal, 2);
                let replay = d
                    .dispatch_at(
                        &grant,
                        &mapping,
                        &authority,
                        &mut source,
                        None,
                        Some(&clock),
                    )
                    .unwrap();
                assert_eq!(replay["knowledge"], "POSSIBLE");
                assert_eq!(replay["attemptId"], grant.attempt_id);
            }
            rusqlite::Connection::open_with_flags(
                &case.database,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap()
            .execute("VACUUM INTO ?1", [area.join("b.db").to_str().unwrap()])
            .unwrap();
        } else if expires_at_consume {
            d.hold_at(&grant, &mapping, &authority, &time(3), "beforeConsume");
            assert_eq!(d.resume_at(&authority)["error"], "SEND_GRANT_EXPIRED");
        } else {
            let outcome = d.dispatch_at(
                &grant,
                &mapping,
                &authority,
                &mut source,
                None,
                Some(&clock),
            );
            if remove {
                assert!(outcome.is_err());
            } else {
                let observed = outcome.unwrap();
                assert_eq!(observed["rawResponse"]["knowledge"], "CONFIRMED");
                assert_eq!(
                    d.dispatch_at(
                        &grant,
                        &mapping,
                        &authority,
                        &mut source,
                        None,
                        Some(&clock)
                    )
                    .unwrap(),
                    observed
                );
            }
        }
        let expected =
            if historical || remove || reroute || expires_at_consume || withdraw_at.is_some() {
                0
            } else {
                1
            };
        let expected_opportunities = if withdraw_at == Some("beforeTransport") {
            1
        } else {
            expected
        };
        assert_eq!(d.transports, expected as usize + usize::from(historical));
        let counts = source.call(json!({"method":"counts"})).unwrap();
        let orders = counts["orders"].as_i64().unwrap();
        let d_db = rusqlite::Connection::open(area.join("d.db")).unwrap();
        let opportunities: i64 = d_db
            .query_row("SELECT count(*) FROM send_journal", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            (orders, opportunities),
            (expected, expected_opportunities + i64::from(historical))
        );
        if historical {
            assert_eq!(counts, json!({"requests":0,"orders":0,"queries":1}));
        }
        println!(
            "REFERENCE_PURCHASE {}",
            json!({"scenario":label,"transportInvocations":d.transports,"orders":orders,
                "opportunities":opportunities,"notAfter":grant.not_after})
        );
    }
}

#[test]
fn actual_d_installs_original_b_cut_between_recheck_and_consumption() {
    for cause in ["inventory", "withdrawal", "verification", "close"] {
        exercise(
            cause,
            "beforeConsume",
            &format!("x11-after-recheck-{cause}"),
        );
    }
}

#[test]
fn control_paths_install_cut_at_all_three_dispatch_boundaries() {
    for cause in ["switch", "revocation", "cancel", "close", "drain"] {
        for boundary in ["beforeRecheck", "beforeConsume", "beforeTransport"] {
            exercise(cause, boundary, &format!("x11-control-{cause}-{boundary}"));
        }
    }
}

#[test]
fn work_scoped_cut_preserves_another_purchase_and_the_original_query() {
    for cause in ["cancel", "switch", "close", "verification"] {
        for boundary in ["beforeRecheck", "beforeConsume", "beforeTransport"] {
            exercise_two_purchases(cause, boundary, false);
        }
    }
}

#[test]
fn domain_cut_freezes_both_purchases_and_preserves_original_queries() {
    for cause in ["revocation", "drain"] {
        for boundary in ["beforeRecheck", "beforeConsume", "beforeTransport"] {
            exercise_two_purchases(cause, boundary, false);
        }
    }
}

#[test]
fn domain_cut_recovers_partial_delivery_and_lost_confirmation() {
    for cause in ["revocation", "drain"] {
        exercise_two_purchases(cause, "beforeTransport", true);
    }
}

fn exercise_two_purchases(cause: &str, boundary: &str, recover_delivery: bool) {
    let domain_cut = matches!(cause, "revocation" | "drain");
    let mut case = Case::new_with_scopes(false, (cause == "revocation").then_some("x11-c"), true);
    if cause == "revocation" {
        authority_change(&mut case, AuthorityEffect::Allow);
    }
    let (report, first_spec) = prepare(&mut case, false);
    let (first_mapping, mut owner) = bind_p(&mut case, &report, &first_spec);
    create_purchase_work(&mut case, "p2", "p2-purchase-scope", "p2-query-scope");
    let mut environment = owner.environment_receipts["p-env"].clone();
    environment.binding_id = "p2-run:0".into();
    environment.prepare_dispatch = "prepare:p2-run:0".into();
    environment.environment_id = "second-env".into();
    owner
        .environment_receipts
        .insert("p2-env".into(), environment);
    bind_purchase_run(&mut case, &owner, "p2");
    let second_spec = purchase_spec("p2", "case-s2-other");
    let adopted = ok(s2_for(
        &mut case,
        &owner,
        "p2",
        "1",
        json!({
            "operation":"Adopt","handoff":"r5-p2","producerRef":r("risk"),
            "reportDigest":report,"scope":"inventory-shortfall"
        }),
    ));
    let second_role = |case: &Case, role| {
        let mut c = cv(case, role);
        let mut grant = c.work_authorizations[0].clone();
        grant.work_id = "p2".into();
        c.work_authorizations.push(grant);
        c
    };
    let verifier = second_role(&case, P_VERIFIER);
    ok(s2_for(
        &mut case,
        &verifier,
        "p2",
        "1",
        json!({
            "operation":"VerifyAdoption","dependencyDigest":adopted["dependencyDigest"]
        }),
    ));
    let mut approved = second_spec.clone();
    approved.as_object_mut().unwrap().remove("approvalRefs");
    let approver = second_role(&case, P_APPROVER);
    ok(s2_for(
        &mut case,
        &approver,
        "p2",
        "1",
        json!({
            "operation":"Approve","approval":"p2-approval","specDigest":protocol::hash_bytes(&canonical(&approved).unwrap())
        }),
    ));
    ok(reservation_for(&mut case, &owner, "p2", &second_spec));
    let certifier = second_role(&case, CERT);
    ok(s2_for(
        &mut case,
        &certifier,
        "p2",
        "2",
        json!({
            "operation":"QualifySource","proof":"s2-conditional-quote-fixture-v1"
        }),
    ));
    let parameters = &second_spec["parameters"];
    let second_mapping = json!({"parameters":parameters,"businessKey":source::business_key(parameters).unwrap(),
        "providerIdempotencyKey":source::idempotency_key(parameters).unwrap(),"sourceFence":"1",
        "quoteRef":"Q-01","executionGuard":{"work":"p2","epoch":"0","dependencyDigest":adopted["dependencyDigest"]}});
    assert_ne!(first_mapping["businessKey"], second_mapping["businessKey"]);
    ok(admit(
        &mut case,
        &owner,
        "p-original",
        &first_mapping,
        "p-run:0",
        "EXECUTE",
    ));
    if domain_cut {
        ok(admit_for(
            &mut case,
            &owner,
            "p2-action",
            "p2-execute",
            &second_mapping,
            "p2-run:0",
            "EXECUTE",
        ));
    }
    let b = case.store.as_ref().unwrap();
    let first = b.send_grant(&owner, "p-original").unwrap();
    let prefix = if recover_delivery {
        "x11-partial-cut"
    } else {
        "x11-two-purchases"
    };
    let area = PathBuf::from(std::env::var_os("V40_S5_EVIDENCE").unwrap())
        .join(format!("{prefix}-{cause}-{boundary}"));
    std::fs::create_dir(&area).unwrap();
    let journal = area.join("d.db");
    let mut d = IndependentD::fresh(&journal);
    let mut source = QuoteProcess::open(&area, parameters.clone(), false);
    d.hold_at(
        &first,
        &first_mapping,
        &AuthorityB(b, &owner),
        &time(1),
        boundary,
    );
    case.now = 1;
    owner.now = time(1);
    owner.send_not_after = time(11);
    owner.permissions.insert("run.control".into());
    let work_revision = match cause {
        "cancel" => {
            let mut v = versions();
            refs("binding", "p-run:0", "2", &mut v);
            ok(legacy(
                &mut case,
                &owner,
                "SetRunMode",
                json!({
                    "bindingRef":r("p-run:0"),"mode":"STOP","reason":"stop only the original purchase Work"
                }),
                v,
            ));
            "2"
        }
        "switch" => {
            let mut v = versions();
            refs("work", "p", "2", &mut v);
            refs("contract", "contract:p:0", "0", &mut v);
            refs("plan", "plan:p", "1", &mut v);
            ok(legacy(
                &mut case,
                &owner,
                "AcceptPlanPatch",
                json!({
                    "workRef":r("p"),"basePlanRevision":"1","steps":[{"stepId":"replacement-step",
                    "operationContractRef":r("synthetic.purchase.submit.1"),"purpose":"purchase"}],
                    "dependencies":[],"basisRefs":[]
                }),
                v,
            ));
            "3"
        }
        "close" => {
            ok(close_p(
                &mut case,
                &owner,
                "2",
                "BEGIN",
                json!([]),
                json!([]),
            ));
            "3"
        }
        "verification" => {
            let verifier = cv(&case, P_VERIFIER);
            ok(s2(
                &mut case,
                &verifier,
                "2",
                json!({
                    "operation":"InvalidateVerification",
                    "dependencyDigest":first_mapping["executionGuard"]["dependencyDigest"]
                }),
            ));
            "2"
        }
        "revocation" => {
            authority_change(&mut case, AuthorityEffect::Deny);
            "2"
        }
        "drain" => {
            drain_purchase_domain(&mut case);
            "2"
        }
        _ => unreachable!(),
    };
    let blocked = if domain_cut {
        ["p", "p2"].as_slice()
    } else {
        ["p"].as_slice()
    };
    for work in blocked {
        let mapping = if *work == "p" {
            &first_mapping
        } else {
            &second_mapping
        };
        let result = admit_for(
            &mut case,
            &owner,
            &format!("{work}-action"),
            &format!("{work}-replacement"),
            mapping,
            &format!("{work}-run:0"),
            "EXECUTE",
        );
        assert_eq!(result["status"], "REJECTED", "{work}: {result}");
    }
    let b = case.store.as_ref().unwrap();
    let cuts = b.pending_outbox(&owner, "S2_CUT", 10).unwrap();
    assert_eq!(cuts.len(), blocked.len());
    let mut cuts: Vec<Cut> = cuts
        .into_iter()
        .map(|row| serde_json::from_value(row["body"].clone()).unwrap())
        .collect();
    cuts.sort_by(|left, right| left.work.cmp(&right.work));
    assert_eq!(
        cuts.iter().map(|cut| cut.work.as_str()).collect::<Vec<_>>(),
        blocked
    );
    let mut recovery = None;
    let installed = if recover_delivery {
        let second = b.send_grant(&owner, "p2-execute").unwrap();
        assert!(b.recheck_send(&owner, &second).is_err());
        let (successor, witnesses, report) =
            recover_partial_purchase_cut(&mut case, &mut owner, d, &journal, &cuts);
        d = successor;
        recovery = Some(report);
        witnesses
    } else {
        cuts.into_iter()
            .map(|cut| {
                let witness = d.install_cut(&cut).unwrap();
                (cut, witness)
            })
            .collect()
    };
    let b = case.store.as_ref().unwrap();
    let consumed = boundary == "beforeTransport";
    if consumed {
        // The fixture waits for the old process to exit. B stays in the same
        // serving generation because this case does not requalify the domain.
        if !recover_delivery {
            d = d.restart(&journal, 1);
        }
        for (cut, witness) in &installed {
            assert_eq!(d.install_cut(cut).unwrap(), *witness);
        }
        let replay = d
            .dispatch_at(
                &first,
                &first_mapping,
                &PreviouslyRechecked,
                &mut source,
                None,
                Some(&time(1)),
            )
            .unwrap();
        assert_eq!(replay["knowledge"], "POSSIBLE");
        assert!(replay.get("rawResponse").is_none());
    } else {
        let expected = if boundary == "beforeRecheck" {
            "DENIED"
        } else {
            "EXECUTION_BARRIER"
        };
        assert_eq!(
            d.resume_at(&AuthorityB(b, &owner)),
            json!({"error":expected})
        );
    }
    assert_eq!(d.transports, 0);
    let mut confirmer = cv(&case, P_EGRESS);
    confirmer.sender_fence = owner.sender_fence;
    for (cut, witness) in &installed {
        if recover_delivery && cut.work == "p" {
            continue;
        }
        if cut.work == "p2" {
            let mut grant = confirmer.work_authorizations[0].clone();
            grant.work_id = cut.work.clone();
            confirmer.work_authorizations.push(grant);
        }
        confirmer
            .verified_evidence
            .insert(protocol::hash_bytes(&canonical(witness).unwrap()));
        assert_eq!(
            ok(s2_for(
                &mut case,
                &confirmer,
                &cut.work,
                work_revision,
                json!({"operation":"ConfirmCut","witness":witness}),
            ))["status"],
            "EFFECTIVE"
        );
    }
    if domain_cut {
        let b = case.store.as_ref().unwrap();
        let second = b.send_grant(&owner, "p2-execute").unwrap();
        assert!(b.recheck_send(&owner, &first).is_err());
        assert!(b.recheck_send(&owner, &second).is_err());
        let error = d
            .dispatch_at(
                &second,
                &second_mapping,
                &PreviouslyRechecked,
                &mut source,
                None,
                Some(&time(1)),
            )
            .unwrap_err();
        assert_eq!(
            error,
            if recover_delivery {
                "\"SENDER_FENCED\""
            } else {
                "\"EXECUTION_BARRIER\""
            }
        );
        assert_eq!(d.transports, 0);
        query_original_purchase(
            &mut case,
            &owner,
            &mut d,
            &mut source,
            "p2",
            &second_spec,
            &second_mapping,
        );
    } else {
        ok(admit_for(
            &mut case,
            &owner,
            "p2-action",
            "p2-execute",
            &second_mapping,
            "p2-run:0",
            "EXECUTE",
        ));
        let b = case.store.as_ref().unwrap();
        let second = b.send_grant(&owner, "p2-execute").unwrap();
        let observed = d
            .dispatch_at(
                &second,
                &second_mapping,
                &AuthorityB(b, &owner),
                &mut source,
                None,
                Some(&time(1)),
            )
            .unwrap();
        assert_eq!(observed["rawResponse"]["knowledge"], "CONFIRMED");
        assert_eq!(
            ok(observe_purchase(&mut case, &owner, "p2-action", observed))["effectKnowledge"],
            "CONFIRMED"
        );
    }
    query_original_purchase(
        &mut case,
        &owner,
        &mut d,
        &mut source,
        "p",
        &first_spec,
        &first_mapping,
    );
    let counts = source.call(json!({"method":"counts"})).unwrap();
    assert_eq!(
        counts,
        if domain_cut {
            json!({"requests":0,"orders":0,"queries":2})
        } else {
            json!({"requests":1,"orders":1,"queries":1})
        }
    );
    assert_eq!(d.transports, 2);
    snapshot_purchase_ledger(&case.database, &area.join("b.db"));
    if let Some(recovery) = recovery {
        println!(
            "V40_X11_PARTIAL_CUT {}",
            json!({"cause":cause,"checkpoint":boundary,
            "originalConsumedBeforeCut":consumed,"source":counts,"cuts":installed,"recovery":recovery})
        );
    } else if domain_cut {
        println!(
            "V40_X11_DOMAIN_TWO_WORKS {}",
            json!({"cause":cause,"checkpoint":boundary,"originalConsumedBeforeCut":consumed,
            "source":counts,"cuts":installed})
        );
    } else {
        let (cut, witness) = &installed[0];
        println!(
            "V40_X11_TWO_WORKS {}",
            json!({"cause":cause,"checkpoint":boundary,"originalConsumedBeforeCut":consumed,
            "originalExecute":"p-original","advanced":"p2-execute",
            "originalQuery":"p-original-query","source":counts,"cut":cut,"witness":witness})
        );
    }
}

fn snapshot_purchase_ledger(source: &std::path::Path, output: &std::path::Path) {
    rusqlite::Connection::open_with_flags(source, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap()
        .execute("VACUUM INTO ?1", [output.to_str().unwrap()])
        .unwrap();
}

fn recover_partial_purchase_cut(
    case: &mut Case,
    owner: &mut VerifiedContext,
    mut d: IndependentD,
    journal: &std::path::Path,
    cuts: &[Cut],
) -> (IndependentD, Vec<(Cut, Value)>, Value) {
    let old_witness = d.install_cut(&cuts[0]).unwrap();
    let mut confirmer = cv(case, P_EGRESS);
    confirmer
        .verified_evidence
        .insert(protocol::hash_bytes(&canonical(&old_witness).unwrap()));
    let payload = json!({"operation":"ConfirmCut","witness":old_witness});
    let original = s2_command(case, &confirmer, "p", "2", payload.clone());
    assert_eq!(
        case.store
            .as_mut()
            .unwrap()
            .submit(&original, &confirmer, Some("after_commit"))
            .unwrap_err(),
        "INJECTED_AFTER_COMMIT"
    );
    snapshot_purchase_ledger(journal, &journal.with_file_name("d-partial.db"));
    snapshot_purchase_ledger(&case.database, &journal.with_file_name("b-partial.db"));
    case.reopen();
    d = d.restart(journal, 2);
    owner.writer_generation = cv(case, P_OWNER).writer_generation;
    owner.sender_fence = 2;
    confirmer.writer_generation = owner.writer_generation;
    confirmer.sender_fence = 2;
    let receipt = case
        .store
        .as_mut()
        .unwrap()
        .submit(&original, &confirmer, None)
        .unwrap();
    assert_eq!(receipt["status"], "COMMITTED");
    assert_eq!(
        receipt["result"],
        json!({"cutId":cuts[0].cut_id,"status":"EFFECTIVE"})
    );
    denied(
        s2_for(case, &confirmer, "p", "2", payload),
        "EVIDENCE_REQUIRED",
    );
    let mut reloaded: Vec<Value> = case
        .store
        .as_ref()
        .unwrap()
        .pending_outbox(owner, "S2_CUT", 10)
        .unwrap()
        .into_iter()
        .map(|row| row["body"].clone())
        .collect();
    reloaded.sort_by(|left, right| left["work"].as_str().cmp(&right["work"].as_str()));
    assert_eq!(
        reloaded.as_slice(),
        serde_json::to_value(cuts)
            .unwrap()
            .as_array()
            .unwrap()
            .as_slice()
    );
    let reloaded_cut_ids: Vec<_> = reloaded.iter().map(|cut| cut["cutId"].clone()).collect();
    let installed = reloaded
        .into_iter()
        .map(|body| {
            let cut: Cut = serde_json::from_value(body).unwrap();
            let first_witness = d.install_cut(&cut).unwrap();
            let replayed = d.install_cut(&cut).unwrap();
            assert_eq!(first_witness, replayed);
            (cut, replayed)
        })
        .collect();
    let evidence = json!({"oldWitness":old_witness,"originalReceipt":receipt,
        "oldWitnessAsNewCommand":"EVIDENCE_REQUIRED","writerGeneration":owner.writer_generation,
        "reloadedCutIds":reloaded_cut_ids});
    (d, installed, evidence)
}

fn query_original_purchase(
    case: &mut Case,
    owner: &VerifiedContext,
    d: &mut IndependentD,
    source: &mut QuoteProcess,
    work: &str,
    spec: &Value,
    mapping: &Value,
) {
    let action = format!("{work}-action");
    let obligation = format!("owner:{work}");
    let allocation = format!("{work}:QUERY:TEST_QUERY_UNITS");
    let mut v = versions();
    refs("action", &action, "1", &mut v);
    refs("obligation", &obligation, "0", &mut v);
    refs("allocation", &allocation, "0", &mut v);
    let recovery = ok(legacy(
        case,
        owner,
        "BindRecovery",
        json!({
            "actionRef":r(&action),"obligationRef":r(&obligation),"queryContractRef":r("synthetic.purchase.query.1"),
            "queryParameters":{"sourceAccountRef":spec["sourceAccountRef"],"businessConflictRef":spec["businessConflictRef"]},
            "resourceAllocationRef":r(&allocation),"environmentQualificationRef":r(&format!("{work}-env"))
        }),
        v,
    ));
    let query = json!({"businessKey":mapping["businessKey"],"requestId":format!("p-{}",mapping["businessKey"].as_str().unwrap()),
        "queryOccurrence":recovery["queryTaskId"]});
    let recovery_binding = recovery["recoveryBindingRef"]["objectId"].as_str().unwrap();
    let attempt = format!("{work}-original-query");
    ok(admit_for(
        case,
        owner,
        &action,
        &attempt,
        &query,
        recovery_binding,
        "QUERY",
    ));
    let b = case.store.as_ref().unwrap();
    let query_grant = b.send_grant(owner, &attempt).unwrap();
    let observed = d
        .dispatch_at(
            &query_grant,
            &query,
            &AuthorityB(b, owner),
            source,
            None,
            Some(&time(1)),
        )
        .unwrap();
    assert_eq!(
        ok(observe_purchase(case, owner, &action, observed))["effectKnowledge"],
        "POSSIBLE"
    );
}

#[test]
fn cold_b_and_d_preserve_consumed_purchase_and_allow_only_original_query() {
    exercise("drain", "beforeTransport", "x11-recovery-fences");
}

#[test]
fn initial_purchase_plan_after_adoption_does_not_install_a_switch_barrier() {
    let mut case = Case::new();
    let report = prepare_purchase_work(&mut case, false);
    let owner = cv(&case, P_OWNER);
    let adopted = ok(s2(
        &mut case,
        &owner,
        "0",
        json!({"operation":"Adopt","handoff":"r5-p1",
        "producerRef":r("risk"),"reportDigest":report,"scope":"inventory-shortfall"}),
    ));
    accept_initial_purchase_plan(&mut case, &owner);
    let verifier = cv(&case, P_VERIFIER);
    let verified = ok(s2(
        &mut case,
        &verifier,
        "1",
        json!({"operation":"VerifyAdoption",
        "dependencyDigest":adopted["dependencyDigest"]}),
    ));
    assert_eq!(verified["verdict"], "Pass");
    assert!(
        case.store
            .as_ref()
            .unwrap()
            .pending_outbox(&owner, "S2_CUT", 10)
            .unwrap()
            .is_empty()
    );
}

fn blocked_competitor(mut cmd: Command, error: &str) {
    let output = cmd.stdin(Stdio::null()).output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && stderr.contains(error),
        "{stderr}"
    );
}

fn authority_change(case: &mut Case, effect: AuthorityEffect) {
    let mut c = cv(case, P_OWNER);
    c.permissions
        .extend(["grant.adopt".into(), "revoke.adopt".into()]);
    let denying = effect == AuthorityEffect::Deny;
    let reference = if denying { "cut-deny" } else { "cut-allow" };
    let installation = case.store.as_ref().unwrap().storage_identity().unwrap();
    c.verified_evidence.insert(reference.into());
    c.authority_decisions.insert(
        reference.into(),
        AuthorityDecision {
            issuer_id: "x11-c".into(),
            decision_id: reference.into(),
            tenant_id: "t".into(),
            authority_domain: "d".into(),
            audience: format!(
                "agentos/1:kernel:{}",
                installation["authorityInstallationId"].as_str().unwrap()
            ),
            sequence: if denying { 2 } else { 1 },
            trust_revision: 1,
            effect,
            scope: "DOMAIN_EXECUTION".into(),
            not_after: time(120),
            profile: "DEV_SYNTHETIC".into(),
        },
    );
    let (kind, payload) = if denying {
        (
            "AdoptRevocation",
            json!({"signedRevocationRef":r(reference)}),
        )
    } else {
        ("AdoptGrant", json!({"signedDecisionRef":r(reference)}))
    };
    ok(legacy(case, &c, kind, payload, versions()));
}

fn drain_purchase_domain(case: &mut Case) {
    let mut c = cv(case, P_OWNER);
    c.permissions.insert("domain.control".into());
    ok(legacy(
        case,
        &c,
        "SetDomainMode",
        json!({"mode":"DRAINING","scopeRefs":[],
            "reason":"drain reference domain","evidenceRefs":[]}),
        versions(),
    ));
}

fn exercise(cause: &str, boundary: &str, label: &str) {
    let mut case = Case::new_configured(false, (cause == "revocation").then_some("x11-c"));
    if cause == "revocation" {
        authority_change(&mut case, AuthorityEffect::Allow);
    }
    let (report, spec) = prepare(&mut case, false);
    let (mapping, owner) = bind_p(&mut case, &report, &spec);
    ok(admit(
        &mut case,
        &owner,
        "p-execute",
        &mapping,
        "p-run:0",
        "EXECUTE",
    ));
    let b = case.store.as_ref().unwrap();
    let grant = b.send_grant(&owner, "p-execute").unwrap();
    let directory = PathBuf::from(std::env::var_os("V40_S5_EVIDENCE").unwrap()).join(label);
    std::fs::create_dir(&directory).unwrap();
    let journal = directory.join("d.db");
    let mut d = IndependentD::fresh(&journal);
    let mut source = QuoteProcess::open(&directory, spec["parameters"].clone(), false);
    d.hold_at(&grant, &mapping, &AuthorityB(b, &owner), &time(1), boundary);
    let recover = label == "x11-recovery-fences";
    if recover {
        let mut competing_b = Command::new(env!("CARGO_BIN_EXE_kernel-host"));
        competing_b.arg(&case.database).arg(&case.credentials);
        blocked_competitor(competing_b, "WRITER_ALREADY_ACTIVE");
        let mut competing_d = Command::new(env!("CARGO_BIN_EXE_egress-process-fixture"));
        competing_d
            .arg(&journal)
            .args(["2", "OWNED_OLD_PROCESS_EXITED_OR_FRESH"]);
        blocked_competitor(competing_d, "SENDER_ALREADY_ACTIVE");
    }

    case.now = 1;
    match cause {
        "inventory" => {
            case.inventory("I3", "3", "9");
        }
        "withdrawal" => {
            case.ok(
                OWNER,
                json!({"operation":"WithdrawOutcome","reportDigest":report}),
            );
        }
        "verification" => {
            let verifier = cv(&case, P_VERIFIER);
            ok(s2(
                &mut case,
                &verifier,
                "2",
                json!({"operation":"InvalidateVerification",
                    "dependencyDigest":mapping["executionGuard"]["dependencyDigest"]}),
            ));
        }
        "close" => {
            let closer = cv(&case, P_OWNER);
            ok(close_p(
                &mut case,
                &closer,
                "2",
                "BEGIN",
                json!([]),
                json!([]),
            ));
        }
        "switch" => {
            let c = cv(&case, P_OWNER);
            let mut v = versions();
            refs("work", "p", "2", &mut v);
            refs("contract", "contract:p:0", "0", &mut v);
            refs("plan", "plan:p", "1", &mut v);
            let payload = json!({"workRef":r("p"),"basePlanRevision":"1","steps":[{"stepId":"replacement-step",
                    "operationContractRef":r("synthetic.purchase.submit.1"),"purpose":"purchase"}],
                    "dependencies":[],"basisRefs":[]});
            let mut stale = v.clone();
            refs("plan", "plan:p", "0", &mut stale);
            denied(
                legacy(&mut case, &c, "AcceptPlanPatch", payload.clone(), stale),
                "VERSION_CONFLICT",
            );
            assert!(
                case.store
                    .as_ref()
                    .unwrap()
                    .pending_outbox(&c, "S2_CUT", 10)
                    .unwrap()
                    .is_empty()
            );
            ok(legacy(&mut case, &c, "AcceptPlanPatch", payload, v));
        }
        "cancel" => {
            let mut c = cv(&case, P_OWNER);
            c.permissions.insert("run.control".into());
            let mut v = versions();
            refs("binding", "p-run:0", "2", &mut v);
            ok(legacy(
                &mut case,
                &c,
                "SetRunMode",
                json!({"bindingRef":r("p-run:0"),
                    "mode":"STOP","reason":"cancel original purchase execution"}),
                v,
            ));
        }
        "revocation" => authority_change(&mut case, AuthorityEffect::Deny),
        "drain" => drain_purchase_domain(&mut case),
        _ => unreachable!(),
    }
    let owner = cv(&case, P_OWNER);
    assert_ne!(
        admit(
            &mut case,
            &owner,
            "p-replacement",
            &mapping,
            "p-run:0",
            "EXECUTE"
        )["status"],
        "COMMITTED"
    );
    let b = case.store.as_ref().unwrap();
    assert!(b.recheck_send(&owner, &grant).is_err());
    let cuts = b.pending_outbox(&owner, "S2_CUT", 10).unwrap();
    assert_eq!(cuts.len(), 1);
    let cut: Cut = serde_json::from_value(cuts[0]["body"].clone()).unwrap();
    let witness = d.install_cut(&cut).unwrap();
    assert_eq!(d.install_cut(&cut).unwrap(), witness);
    let consumed = boundary == "beforeTransport";
    if !consumed {
        let reply = d.resume_at(&AuthorityB(b, &owner));
        let expected = if boundary == "beforeRecheck" {
            "DENIED"
        } else {
            "EXECUTION_BARRIER"
        };
        assert_eq!(reply, json!({"error":expected}));
    }
    assert_eq!(d.transports, 0);
    assert_eq!(
        b.action_snapshot(&owner, "p-action").unwrap()["effectKnowledge"],
        "POSSIBLE"
    );
    let counts = source.call(json!({"method":"counts"})).unwrap();
    assert_eq!(counts, json!({"requests":0,"orders":0,"queries":0}));
    let mut d = d.restart(&journal, 2);
    let successor_witness = d.install_cut(&cut).unwrap();
    assert_eq!(successor_witness["minimumEpoch"], "1");
    let replay = d.dispatch_at(
        &grant,
        &mapping,
        &PreviouslyRechecked,
        &mut source,
        None,
        Some(&time(1)),
    );
    let replay = if consumed {
        let replay = replay.unwrap();
        assert_eq!(replay["knowledge"], "POSSIBLE");
        assert!(replay.get("rawResponse").is_none());
        replay
    } else {
        let denied = replay.unwrap_err();
        assert!(denied.contains("SENDER_FENCED"), "{denied}");
        json!({"error":denied})
    };
    assert_eq!(d.transports, 0);
    let recovered = if recover {
        Some(recover_original(
            &mut case,
            &owner,
            &witness,
            &successor_witness,
            &mut d,
            &mut source,
            &spec,
            &mapping,
        ))
    } else {
        None
    };
    drop(d);
    drop(source);
    drop(case.store.take());
    std::fs::copy(&case.database, directory.join("b.db")).unwrap();
    let d_db =
        rusqlite::Connection::open_with_flags(&journal, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    assert_eq!(
        d_db.query_row("SELECT count(*) FROM send_journal", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        i64::from(consumed) + i64::from(recover)
    );
    assert_eq!(
        d_db.query_row("SELECT count(*) FROM s2_cut_journal", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    println!(
        "V40_X11_CUT {}",
        json!({"cause":cause,"checkpoint":boundary,
            "cut":cut,"witness":witness,"endpoint":counts,"oldConsumptions":i64::from(consumed),
        "executeConsumptionsAfterCut":0,"oldSenderAfterRestart":replay,"originalRecovery":recovered})
    );
}

#[allow(clippy::too_many_arguments)]
fn recover_original(
    case: &mut Case,
    stale_writer: &VerifiedContext,
    old_witness: &Value,
    new_witness: &Value,
    d: &mut IndependentD,
    source: &mut QuoteProcess,
    spec: &Value,
    mapping: &Value,
) -> Value {
    case.reopen();
    let mut confirmer = cv(case, P_EGRESS);
    confirmer.sender_fence = 2;
    for witness in [old_witness, new_witness] {
        confirmer
            .verified_evidence
            .insert(protocol::hash_bytes(&canonical(witness).unwrap()));
    }
    denied(
        s2(
            case,
            &confirmer,
            "2",
            json!({"operation":"ConfirmCut","witness":old_witness}),
        ),
        "EVIDENCE_REQUIRED",
    );
    assert_eq!(
        ok(s2(
            case,
            &confirmer,
            "2",
            json!({"operation":"ConfirmCut","witness":new_witness})
        ))["status"],
        "EFFECTIVE"
    );
    let mut owner = cv(case, P_OWNER);
    owner.sender_fence = 2;
    let mut v = versions();
    refs("action", "p-action", "1", &mut v);
    refs("obligation", "owner:p", "0", &mut v);
    refs("allocation", "p:QUERY:TEST_QUERY_UNITS", "0", &mut v);
    let payload = json!({"actionRef":r("p-action"),"obligationRef":r("owner:p"),
        "queryContractRef":r("synthetic.purchase.query.1"),
        "queryParameters":{"sourceAccountRef":spec["sourceAccountRef"],"businessConflictRef":spec["businessConflictRef"]},
        "resourceAllocationRef":r("p:QUERY:TEST_QUERY_UNITS"),"environmentQualificationRef":r("p-env")});
    let b = case.store.as_mut().unwrap();
    v["domain"]["revision"] = b.domain_snapshot(&owner).unwrap()["revision"].clone();
    let stale = retime(
        &wire("stale-b-query", "BindRecovery", payload.clone(), v.clone()),
        time(390),
    );
    assert_eq!(
        b.submit(&stale, stale_writer, None).unwrap_err(),
        "WRITER_FENCED"
    );
    let recovery = ok(legacy(case, &owner, "BindRecovery", payload, v));
    let binding = recovery["recoveryBindingRef"]["objectId"].as_str().unwrap();
    let task = &recovery["queryTaskId"];
    let query = json!({"businessKey":mapping["businessKey"],"requestId":format!("p-{}",mapping["businessKey"].as_str().unwrap()),
        "queryOccurrence":task});
    ok(admit(
        case,
        &owner,
        "cut-original-query",
        &query,
        binding,
        "QUERY",
    ));
    let b = case.store.as_ref().unwrap();
    let grant = b.send_grant(&owner, "cut-original-query").unwrap();
    let observed = d
        .dispatch_at(
            &grant,
            &query,
            &AuthorityB(b, &owner),
            source,
            None,
            Some(&time(1)),
        )
        .unwrap();
    assert_eq!(
        ok(observe_p(case, &owner, observed))["effectKnowledge"],
        "POSSIBLE"
    );
    assert_eq!(d.transports, 1);
    let counts = source.call(json!({"method":"counts"})).unwrap();
    assert_eq!(counts, json!({"requests":0,"orders":0,"queries":1}));
    let b = case.store.as_ref().unwrap();
    let held = b
        .allocation_snapshot(&owner, "p:QUERY:TEST_QUERY_UNITS")
        .unwrap();
    assert_eq!(held["outstanding"], "2");
    json!({"writer":"WRITER_FENCED","oldWitness":"EVIDENCE_REQUIRED","source":counts,"queryTask":task,"held":held})
}
