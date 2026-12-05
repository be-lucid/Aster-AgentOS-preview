use super::*;
use ed25519_dalek::{Signer, SigningKey};

const LOCK: &str = "LockAssetEvaluation";
const ADOPT: &str = "AdoptAssetEvaluation";

fn key() -> SigningKey {
    SigningKey::from_bytes(&[41; 32])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn digest(value: &Value) -> String {
    hash_bytes(&canonical(value).unwrap())
}

fn installation(case: &Case) -> String {
    let db = rusqlite::Connection::open(case.temp.path().join("b.db")).unwrap();
    db.query_row(
        "SELECT installation_id FROM authority_installation WHERE installation_key=1",
        [],
        |row| row.get(0),
    )
    .unwrap()
}

fn signed(case: &Case, name: &str, kind: &str, body: Value) -> Value {
    signed_for(case, name, kind, "evaluation", body)
}

fn signed_for(case: &Case, name: &str, kind: &str, work: &str, mut body: Value) -> Value {
    let statement = json!({"kind":kind,"audience":format!("agentos/1:kernel:{}", installation(case)),
        "actorRef":r("evaluator"),"workRef":r(work),"body":body});
    let mut input = b"agentos-prompt-evaluation/1\0".to_vec();
    input.extend(canonical(&statement).unwrap());
    let signature = hex(&key().sign(&input).to_bytes());
    if kind == ADOPT {
        body["attestationRef"] = r(&format!(
            "prompt-attestation:{}",
            hash_bytes(signature.as_bytes())
        ));
    }
    body["signature"] = json!(signature);
    extension(name, kind, work, body)
}

fn submit(case: &mut Case, command: &Value, now: &str) -> Value {
    case.rpc("evaluator", "submit", json!({"command":command}), true, now)
        .unwrap()
}

fn setup(same_responsibility: bool) -> (Case, Value) {
    let mut case = Case::new();
    let path = case.temp.path().join("credentials.json");
    let mut configuration: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    configuration["prompt_evaluation_roles"] = json!({
        "maintainer":{"responsibility_id":"prompt-author-team"},
        "evaluator":{"responsibility_id":if same_responsibility {"prompt-author-team"} else {"evaluation-team"},
            "evaluation_key_hex":hex(key().verifying_key().as_bytes())}
    });
    std::fs::write(path, canonical(&configuration).unwrap()).unwrap();
    let grant = case.authorize();
    let command = Case::register("candidate-for-eval", &grant, &Case::content());
    let candidate = committed(
        case.rpc(
            "maintainer",
            "submit",
            json!({"command":command}),
            true,
            NOW,
        )
        .unwrap(),
    );
    (case, candidate["versionRef"].clone())
}

fn sample(label: &str, work: &str) -> Value {
    json!({"caseDigest":hash_bytes(label.as_bytes()),"originWorkRef":r(work),
        "familyDigest":hash_bytes(format!("family-{label}").as_bytes()),
        "sourceEventDigest":hash_bytes(format!("event-{label}").as_bytes())})
}

fn lock_body(version: &Value, overlap: bool) -> Value {
    let config: Value =
        serde_json::from_slice(include_bytes!("../../contracts/prompt-evaluation.json")).unwrap();
    let mut dev = sample("curation-case", "risk");
    dev["caseDigest"] = json!(hash_bytes(b"synthetic review evidence"));
    let mut held = sample("held-out-case", "isolated-case");
    if overlap {
        held["familyDigest"] = dev["familyDigest"].clone();
    }
    let split = json!({"development":[dev],"holdout":[held]});
    json!({"versionRef":version,"profileRef":r(&format!("prompt-eval-profile:{}",digest(&config["profile"]))),
        "protocolRef":r(&format!("prompt-eval-protocol:{}",digest(&config["protocol"]))),
        "splitLockRef":r(&format!("prompt-split:{}",digest(&split))),"split":split,
        "budgetRef":r(&agentos_kernel::protocol::object_id("allocation", &["evaluation", "MODEL", "TEST_UNITS"])),"validUntil":EXPIRES})
}

fn result_body(version: &Value, plan: &Value, wrong_case: bool) -> Value {
    let result = json!({"basisDigest":plan["basisDigest"],"pairs":[{
        "caseDigest":hash_bytes(if wrong_case {b"unexpected-case"} else {b"held-out-case"}),
        "base":{"outcome":"UNKNOWN","traceDigest":hash_bytes(b"base-run"),"guardPassed":true,"costLower":"0","costUpper":"2"},
        "candidate":{"outcome":"QUALIFIED","traceDigest":hash_bytes(b"candidate-run"),"guardPassed":true,"costLower":"1","costUpper":"1"}}
    ]});
    json!({"versionRef":version,"evaluationPlanRef":plan["evaluationPlanRef"],
        "resultRef":r(&format!("prompt-result:{}",digest(&result))),"result":result})
}

#[test]
fn independent_signed_plan_and_result_round_trip_with_sealed_basis() {
    let (mut case, version) = setup(false);
    let lock = signed(&case, "lock", LOCK, lock_body(&version, false));
    let plan = committed(submit(&mut case, &lock, NOW));
    assert_eq!(plan["holdoutCount"], "1");
    let mismatched = signed(
        &case,
        "bad-result",
        ADOPT,
        result_body(&version, &plan, true),
    );
    assert_eq!(
        submit(&mut case, &mismatched, NOW)["error"]["code"],
        "EVALUATION_BASIS_MISMATCH"
    );
    let adopt = signed(
        &case,
        "good-result",
        ADOPT,
        result_body(&version, &plan, false),
    );
    let receipt = submit(&mut case, &adopt, NOW);
    let adopted = committed(receipt.clone());
    assert_eq!(adopted["disposition"], "VALUE_NOT_ESTABLISHED");
    assert_eq!(adopted["summary"]["attemptedPairs"], "1");
    assert_eq!(adopted["summary"]["baseUnknown"], "1");
    assert_eq!(adopted["summary"]["candidateQualified"], "1");
    let duplicate = signed(
        &case,
        "repeat-result",
        ADOPT,
        result_body(&version, &plan, false),
    );
    let replay = committed(submit(&mut case, &duplicate, NOW));
    assert_eq!(replay["evaluationRef"], adopted["evaluationRef"]);
    assert_eq!(replay["created"], false);
    let mut changed = result_body(&version, &plan, false);
    changed["result"]["pairs"][0]["candidate"]["outcome"] = json!("FAILED");
    changed["resultRef"] = r(&format!("prompt-result:{}", digest(&changed["result"])));
    let changed = signed(&case, "changed-result", ADOPT, changed);
    assert_eq!(
        submit(&mut case, &changed, NOW)["error"]["code"],
        "VERSION_CONFLICT"
    );
    drop(case.db);
    case.db = Store::open(&case.temp.path().join("b.db")).unwrap();
    assert_eq!(submit(&mut case, &adopt, EXPIRES), receipt);
    let original = case
        .rpc(
            "evaluator",
            "request",
            json!({"request":"good-result"}),
            false,
            EXPIRES,
        )
        .unwrap();
    assert_eq!(original["result"], receipt);
    assert!(
        !serde_json::to_string(&receipt)
            .unwrap()
            .contains(&hash_bytes(b"held-out-case"))
    );
}

#[test]
fn evaluation_rejects_responsibility_alias_leakage_and_tampering() {
    let (mut case, version) = setup(true);
    let alias = signed(&case, "alias", LOCK, lock_body(&version, false));
    assert_eq!(
        submit(&mut case, &alias, NOW)["error"]["code"],
        "EVALUATOR_NOT_INDEPENDENT"
    );

    let (mut case, version) = setup(false);
    let leaked = signed(&case, "leaked", LOCK, lock_body(&version, true));
    assert_eq!(
        submit(&mut case, &leaked, NOW)["error"]["code"],
        "HOLDOUT_CONTAMINATED"
    );
    let mut tampered =
        signed(&case, "tampered", LOCK, lock_body(&version, false))["payload"].clone();
    tampered["signature"] = json!("00".repeat(64));
    let tampered = extension("tampered", LOCK, "evaluation", tampered);
    assert_eq!(
        submit(&mut case, &tampered, NOW)["error"]["code"],
        "EVIDENCE_REQUIRED"
    );
    let expired = signed(&case, "expired", LOCK, lock_body(&version, false));
    assert_eq!(
        submit(&mut case, &expired, EXPIRES)["error"]["code"],
        "DEPENDENCY_STALE"
    );
    let db = rusqlite::Connection::open(case.temp.path().join("b.db")).unwrap();
    let count: i64 = db
        .query_row("SELECT count(*) FROM prompt_evaluation_plans", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn evaluation_rejects_previous_holdout_reuse_and_source_withdrawal_after_lock() {
    let (mut case, version) = setup(false);
    let plan = signed(&case, "lock-first", LOCK, lock_body(&version, false));
    let plan = committed(submit(&mut case, &plan, NOW));

    let mut another = lock_body(&version, false);
    another["budgetRef"] = r(&agentos_kernel::protocol::object_id(
        "allocation",
        &["evaluation-next", "MODEL", "TEST_UNITS"],
    ));
    let reused = signed_for(&case, "lock-reuse", LOCK, "evaluation-next", another);
    assert_eq!(
        submit(&mut case, &reused, NOW)["error"]["code"],
        "HOLDOUT_CONTAMINATED"
    );

    let withdraw = extension(
        "withdraw-after-lock",
        "ContextS3",
        "risk",
        json!({
            "operation":"Revoke","artifactRef":r("review-evidence")
        }),
    );
    let c = Case::actor(&case.db, "source");
    committed(
        case.db
            .submit(&canonical(&withdraw).unwrap(), &c, None)
            .unwrap(),
    );
    let result = signed(
        &case,
        "adopt-after-withdrawal",
        ADOPT,
        result_body(&version, &plan, false),
    );
    assert_eq!(
        submit(&mut case, &result, NOW)["error"]["code"],
        "DEPENDENCY_STALE"
    );
    let db = rusqlite::Connection::open(case.temp.path().join("b.db")).unwrap();
    let counts: (i64, i64) = db
        .query_row(
            "SELECT (SELECT count(*) FROM prompt_evaluation_plans),
        (SELECT count(*) FROM prompt_evaluation_results)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(counts, (1, 0));
}
