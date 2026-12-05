mod support;

use agentos_kernel::{Store, canonical, host, protocol::hash_bytes};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};
use support::{r, versions};

const SOURCE: &str = "inventory-source";
const STREAM: &str = "inventory-main";
const RESOURCE: &str = "SUP-01/SKU-01";
const SERVICE: &str = "standing-services";
const NOW: &str = "2026-10-29T00:00:20.000Z";
const VALID_UNTIL: &str = "2026-10-29T00:01:30.000Z";

struct Case {
    store: Store,
    credentials: PathBuf,
    _temp: tempfile::TempDir,
}

impl Case {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let mut store = Store::open(&temp.path().join("b.db")).unwrap();
        store
            .bootstrap_development("t", "d", "scope", "MODEL", "TEST_UNITS", 32)
            .unwrap();
        let credentials = temp.path().join("credentials.json");
        let case = Self {
            store,
            credentials,
            _temp: temp,
        };
        case.configure(true);
        case
    }

    fn configure(&self, register: bool) {
        configure(&self.credentials, register, "2026-10-30T00:00:00.000Z");
    }

    fn reopen(self) -> Self {
        let Self {
            store,
            credentials,
            _temp,
        } = self;
        drop(store);
        let store = Store::open(&_temp.path().join("b.db")).unwrap();
        Self {
            store,
            credentials,
            _temp,
        }
    }

    fn rpc(
        &mut self,
        role: &str,
        method: &str,
        args: Value,
        witnesses: Value,
        now: &str,
    ) -> Result<Value, String> {
        host::handle_at(
            &mut self.store,
            &self.credentials,
            &json!({
                "token":role,"method":method,"args":args,"witnesses":witnesses
            }),
            now.to_owned(),
        )
    }

    fn submit(&mut self, role: &str, command: &Value, witness: Value) -> Result<Value, String> {
        self.rpc(role, "submit", json!({"command":command}), witness, NOW)
    }

    fn head(&mut self, role: &str, now: &str) -> Result<Value, String> {
        self.rpc(
            role,
            "standing-source-head",
            json!({"sourceRef":r(SOURCE),
            "sourceStreamRef":r(STREAM),"resourceRef":r(RESOURCE)}),
            json!({}),
            now,
        )
    }
}

fn configure(path: &Path, register: bool, not_after: &str) {
    let roles = [
        (SOURCE, vec!["standing.observe", "standing.read"]),
        (SERVICE, vec!["standing.read"]),
        ("outsider", vec!["standing.observe", "standing.read"]),
    ]
    .map(|(role, permissions)| {
        json!({
            "token_hash":hash_bytes(role.as_bytes()), "principal":role, "logical_client":role,
            "audience":"agentos-local-host/1","not_after":not_after,
            "permissions":permissions, "methods":["submit","standing-source-head","request"],
            "witnesses":["standing-observations","source"],
        })
    });
    let registrations = if register {
        json!([{"source":SOURCE,"stream":STREAM,"resource":RESOURCE,"readers":[SERVICE]}])
    } else {
        json!([])
    };
    std::fs::write(
        path,
        canonical(&json!({
            "tenant":"t","domain":"d","credentials":roles,"standing_sources":registrations
        }))
        .unwrap(),
    )
    .unwrap();
}

fn sign(command: &mut Value) {
    let body = json!({"kind":"COMMAND_PAYLOAD","protocolVersion":"agentos/1","schemaVersion":"1",
        "extensionId":"v40-standing-1","payloadType":"AdoptStandingObservation","tenantId":"t",
        "authorityDomain":"d","targetRef":command["targetRef"],"expectedVersions":command["expectedVersions"],
        "payload":command["payload"]});
    command["payloadDigest"] = json!({"kind":"COMMAND_PAYLOAD","schemaVersion":"1","algorithm":"SHA-256",
        "hex":hash_bytes(&canonical(&body).unwrap())});
}

fn observation(
    request: &str,
    sequence: i64,
    version: i64,
    event: &str,
    amount: i64,
) -> (Value, Value) {
    let fact = json!({"onHand":amount.to_string()});
    let payload = json!({"sourceRef":r(SOURCE),"sourceStreamRef":r(STREAM),
        "resourceRef":r(RESOURCE),"sourceSeq":sequence.to_string(),"sourceVersion":version.to_string(),
        "eventId":event,"effectiveAt":"2026-10-29T00:00:05.000Z","expiresAt":VALID_UNTIL,
        "contentDigest":hash_bytes(&canonical(&fact).unwrap()),"witnessRef":r("observation-witness")});
    let mut expected = versions();
    expected["sourceStream"] = json!({"ref":r(STREAM),"revision":"0"});
    let mut command = json!({"protocolVersion":"agentos/1","schemaVersion":"1","extensionId":"v40-standing-1",
        "requestId":request,"payloadType":"AdoptStandingObservation","targetRef":r(STREAM),
        "expectedVersions":expected,"payload":payload,"deadline":"2026-10-29T00:05:00.000Z"});
    sign(&mut command);
    (
        command,
        json!({"standing-observations":{"observation-witness":fact}}),
    )
}

#[test]
fn stdio_host_keeps_pre_work_observations_and_original_receipts_after_restart() {
    let temp = tempfile::tempdir().unwrap();
    let db = temp.path().join("b.db");
    let credentials = temp.path().join("credentials.json");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let expiry = host::utc_from_seconds(now + 120);
    configure(&credentials, true, &expiry);

    let run = |initialize, requests: Vec<Value>| -> Vec<Value> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_kernel-host"));
        command.arg(&db).arg(&credentials);
        if initialize {
            command.arg("--initialize-dev");
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap());
        let responses = requests
            .into_iter()
            .map(|request| {
                writeln!(input, "{request}").unwrap();
                input.flush().unwrap();
                let mut line = String::new();
                assert!(
                    output.read_line(&mut line).unwrap() > 0,
                    "Host exited before replying"
                );
                let response: Value = serde_json::from_str(&line).unwrap();
                assert!(response.get("ok").is_some(), "{response}");
                response["ok"].clone()
            })
            .collect();
        drop(input);
        assert!(child.wait().unwrap().success());
        responses
    };
    let submit = |command, witness| {
        json!({"token":SOURCE,"method":"submit",
        "args":{"command":command},"witnesses":witness})
    };
    let head = json!({"token":SERVICE,"method":"standing-source-head","args":{
        "sourceRef":r(SOURCE),"sourceStreamRef":r(STREAM),"resourceRef":r(RESOURCE)}});
    let (mut original, initial) = observation("native", 1, 1, "e1", 20);
    let (mut conflict, conflicting) = observation("native-conflict", 1, 1, "e1", 8);
    for command in [&mut original, &mut conflict] {
        command["deadline"] = json!(expiry);
        command["payload"]["effectiveAt"] = json!(host::utc_from_seconds(now));
        command["payload"]["expiresAt"] = json!(expiry);
        sign(command);
    }
    let first = run(
        true,
        vec![
            submit(original.clone(), initial),
            head.clone(),
            submit(conflict.clone(), conflicting),
        ],
    );
    assert_eq!(first[0]["result"]["disposition"], "ADOPTED");
    assert_eq!(first[1]["eligibility"], "CURRENT");
    assert_eq!(first[2]["result"]["disposition"], "DISPUTED");
    let replay = run(
        false,
        vec![
            submit(original, json!({})),
            submit(conflict, json!({})),
            head,
        ],
    );
    assert_eq!(replay[0], first[0]);
    assert_eq!(replay[1], first[2]);
    assert_eq!(replay[2]["eligibility"], "DISPUTED");
    let readback = rusqlite::Connection::open(db).unwrap();
    let count = |table| -> i64 {
        readback
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(count("work_items"), 0);
    assert_eq!(count("standing_observations"), 2);
    assert_eq!(count("command_results"), 2);
}

#[test]
fn gaps_block_current_basis_until_filled_and_old_versions_do_not_replace_it() {
    let mut case = Case::new();
    for (seq, version, event, amount) in [(3, 2, "e3", 8), (1, 1, "e1", 20), (2, 1, "e2", 20)] {
        let (command, witness) = observation(event, seq, version, event, amount);
        let receipt = case.submit(SOURCE, &command, witness).unwrap();
        assert_eq!(receipt["status"], "COMMITTED", "{receipt}");
        let head = case.head(SERVICE, NOW).unwrap();
        assert_eq!(head["seenThrough"], "3");
        if seq != 2 {
            assert_eq!(head["eligibility"], "SOURCE_GAP", "{head}");
            assert_eq!(head["contiguousThrough"], if seq == 3 { "0" } else { "1" });
        } else {
            assert_eq!(head["eligibility"], "CURRENT", "{head}");
            assert_eq!(head["contiguousThrough"], "3");
            assert_eq!(head["current"]["eventId"], "e3");
            assert_eq!(head["current"]["onHand"], "8");
        }
    }
    let (late, witness) = observation("late", 4, 1, "e4", 20);
    assert_eq!(
        case.submit(SOURCE, &late, witness).unwrap()["status"],
        "COMMITTED"
    );
    assert_eq!(case.head(SERVICE, NOW).unwrap()["current"]["eventId"], "e3");
    assert_eq!(
        case.head(SERVICE, VALID_UNTIL).unwrap()["eligibility"],
        "EXPIRED"
    );
}

#[test]
fn trusted_conflict_commits_and_old_receipts_cannot_clear_it() {
    let mut case = Case::new();
    let (first, witness) = observation("first", 1, 1, "e1", 20);
    let original = case.submit(SOURCE, &first, witness).unwrap();
    assert_eq!(original["result"]["disposition"], "ADOPTED", "{original}");
    let (changed, witness) = observation("first", 1, 1, "e1", 8);
    let rejected = case.submit(SOURCE, &changed, witness).unwrap();
    assert_eq!(rejected["error"]["code"], "IDEMPOTENCY_CONFLICT");
    assert_eq!(case.head(SERVICE, NOW).unwrap()["eligibility"], "CURRENT");

    let (conflict, witness) = observation("conflict", 1, 1, "e1", 8);
    let receipt = case.submit(SOURCE, &conflict, witness).unwrap();
    assert_eq!(receipt["status"], "COMMITTED");
    assert_eq!(receipt["result"]["disposition"], "DISPUTED");
    assert!(receipt["result"]["disputeRef"]["objectId"].is_string());
    let mut case = case.reopen();
    assert_eq!(case.submit(SOURCE, &conflict, json!({})).unwrap(), receipt);
    assert_eq!(case.submit(SOURCE, &first, json!({})).unwrap(), original);
    assert_eq!(case.head(SERVICE, NOW).unwrap()["eligibility"], "DISPUTED");
}

#[test]
fn dispute_and_original_receipt_share_the_commit_boundary() {
    let mut case = Case::new();
    let (first, witness) = observation("first", 1, 1, "e1", 20);
    case.submit(SOURCE, &first, witness).unwrap();
    let (command, _) = observation("other-original", 2, 1, "e2", 8);
    let bytes = canonical(&command).unwrap();
    let mut context = support::context(&case.store);
    context.now = NOW.into();
    context.principal = SOURCE.into();
    context.logical_client = SOURCE.into();
    context.active_principals.insert(SOURCE.into());
    context
        .permissions
        .extend(["standing.observe".into(), "standing.read".into()]);
    context.source_observations.insert(
        "standing-verified:observation-witness".into(),
        json!({"onHand":"8"}),
    );
    assert_eq!(
        case.store
            .submit(&bytes, &context, Some("before_commit"))
            .unwrap_err(),
        "INJECTED_BEFORE_COMMIT"
    );
    assert_eq!(case.head(SERVICE, NOW).unwrap()["eligibility"], "CURRENT");
    assert!(
        case.store
            .command_record(&context, "other-original")
            .unwrap()
            .is_none()
    );

    assert_eq!(
        case.store
            .submit(&bytes, &context, Some("after_commit"))
            .unwrap_err(),
        "INJECTED_AFTER_COMMIT"
    );
    let mut case = case.reopen();
    let current = case.head(SERVICE, NOW).unwrap();
    assert_eq!(current["eligibility"], "DISPUTED");
    assert_eq!(current["contiguousThrough"], "1");
    assert_eq!(current["seenThrough"], "2");
    let original = case
        .rpc(
            SOURCE,
            "request",
            json!({"request":"other-original"}),
            json!({}),
            NOW,
        )
        .unwrap();
    assert_eq!(original["result"]["status"], "COMMITTED");
    assert_eq!(
        original["result"]["result"]["disputeRef"],
        current["disputeRef"]
    );
    assert_eq!(
        case.submit(SOURCE, &command, json!({})).unwrap(),
        original["result"]
    );
}

#[test]
fn registration_and_witness_roles_guard_original_and_current_reads() {
    let mut case = Case::new();
    let (command, witness) = observation("outside", 1, 1, "e1", 20);
    assert_eq!(
        case.submit("outsider", &command, witness.clone())
            .unwrap_err(),
        "NOT_VISIBLE"
    );
    assert_eq!(case.head("outsider", NOW).unwrap_err(), "NOT_VISIBLE");
    let bad = case
        .submit(
            SOURCE,
            &command,
            json!({"standing-observations":{
                "observation-witness":{"onHand":"21"}
            }}),
        )
        .unwrap();
    assert_eq!(bad["error"]["code"], "EVIDENCE_REQUIRED");
    let (command, _) = observation("generic-source", 1, 1, "e1", 20);
    let bad = case
        .submit(
            SOURCE,
            &command,
            json!({"source":{
                "observation-witness":{"onHand":"20"}
            }}),
        )
        .unwrap();
    assert_eq!(bad["error"]["code"], "EVIDENCE_REQUIRED");
    let (command, _) = observation("adopt", 1, 1, "e1", 20);
    assert_eq!(
        case.submit(SOURCE, &command, witness.clone()).unwrap()["status"],
        "COMMITTED"
    );
    case.configure(false);
    assert_eq!(
        case.submit(SOURCE, &command, json!({})).unwrap_err(),
        "NOT_VISIBLE"
    );
    assert_eq!(
        case.rpc(
            SOURCE,
            "request",
            json!({"request":"adopt"}),
            json!({}),
            NOW
        )
        .unwrap_err(),
        "NOT_VISIBLE"
    );

    case.configure(true);
    let mut configuration: Value =
        serde_json::from_slice(&std::fs::read(&case.credentials).unwrap()).unwrap();
    let other_stream = "replacement-stream";
    configuration["standing_sources"][0]["stream"] = json!(other_stream);
    std::fs::write(&case.credentials, canonical(&configuration).unwrap()).unwrap();
    let mut replacement = command;
    replacement["requestId"] = json!("rebind");
    replacement["targetRef"] = r(other_stream);
    replacement["payload"]["sourceStreamRef"] = r(other_stream);
    replacement["expectedVersions"]["sourceStream"]["ref"] = r(other_stream);
    sign(&mut replacement);
    assert_eq!(
        case.submit(SOURCE, &replacement, witness).unwrap()["error"]["code"],
        "NOT_VISIBLE"
    );
    assert_eq!(
        case.rpc(
            SERVICE,
            "standing-source-head",
            json!({"sourceRef":r(SOURCE),
            "sourceStreamRef":r(other_stream),"resourceRef":r(RESOURCE)}),
            json!({}),
            NOW
        )
        .unwrap_err(),
        "NOT_VISIBLE"
    );
}

// Append this fixture to the real tests/standing_observation.rs test module.
// Case/observation/sign are its existing private helpers, not replacements.
// Native authorization now may carry milliseconds; business timestamps remain
// whole seconds. No production implementation is included or stubbed here.
mod standing_head_clock_precision {
    use super::*;

    const NATIVE_NOW_MILLIS: &str = "2026-10-29T00:00:20.123Z";

    #[test]
    fn native_millisecond_now_reads_registered_empty_source() {
        let mut case = Case::new();
        let control = case.head(SERVICE, NOW).unwrap();
        assert_eq!(control["eligibility"], "EMPTY", "{control}");

        let precise = case
            .head(SERVICE, NATIVE_NOW_MILLIS)
            .expect("valid native .123 clock must reach standing EMPTY, not TIME_UNTRUSTED");
        assert_eq!(precise, control);
        assert!(precise["current"].is_null());
    }

    #[test]
    fn native_millisecond_now_reads_same_adopted_original_current() {
        let mut case = Case::new();
        let (command, witness) = observation("precise-head-original", 1, 1, "precise-e1", 8);
        let original = case.submit(SOURCE, &command, witness).unwrap();
        assert_eq!(original["status"], "COMMITTED", "{original}");
        assert_eq!(original["result"]["disposition"], "ADOPTED", "{original}");
        let control = case.head(SERVICE, NOW).unwrap();
        assert_eq!(control["eligibility"], "CURRENT", "{control}");

        let precise = case
            .head(SERVICE, NATIVE_NOW_MILLIS)
            .expect("valid native milliseconds must retain access to the original adopted Source fact");
        assert_eq!(precise, control);
        assert_eq!(precise["current"]["eventId"], "precise-e1");
        assert_eq!(precise["current"]["onHand"], "8");
        assert_eq!(precise["current"]["effectiveAt"], command["payload"]["effectiveAt"]);
        assert_eq!(precise["current"]["expiresAt"], command["payload"]["expiresAt"]);
    }

    #[test]
    fn native_millisecond_clock_keeps_original_source_expiry_boundary() {
        let mut case = Case::new();
        let (command, witness) = observation("precise-expiry-original", 1, 1, "expiry-e1", 8);
        assert_eq!(case.submit(SOURCE, &command, witness).unwrap()["status"], "COMMITTED");
        assert_eq!(command["payload"]["expiresAt"], VALID_UNTIL);

        let before = case
            .head(SERVICE, "2026-10-29T00:01:29.999Z")
            .expect("native .999 just before the unchanged expiry remains a valid clock");
        assert_eq!(before["eligibility"], "CURRENT", "{before}");
        assert_eq!(before["current"]["eventId"], "expiry-e1");
        let at = case.head(SERVICE, VALID_UNTIL).unwrap();
        assert_eq!(at["eligibility"], "EXPIRED", "{at}");
        assert!(at["current"].is_null());
        let after = case
            .head(SERVICE, "2026-10-29T00:01:30.123Z")
            .expect("native clock after expiry must be read as EXPIRED, not a malformed clock");
        assert_eq!(after["eligibility"], "EXPIRED", "{after}");
        assert!(after["current"].is_null());
        assert_eq!(after, at);
    }

    #[test]
    fn business_observation_payload_still_requires_whole_seconds() {
        for field in ["effectiveAt", "expiresAt"] {
            let mut case = Case::new();
            let (mut command, witness) = observation("fractional-business-payload", 1, 1, "invalid-e1", 8);
            command["payload"][field] = json!(if field == "effectiveAt" {
                "2026-10-29T00:00:05.123Z"
            } else {
                "2026-10-29T00:01:30.123Z"
            });
            sign(&mut command);
            assert_eq!(
                case.submit(SOURCE, &command, witness).unwrap_err(),
                "INVALID_CONTRACT:standing time",
                "{field} must retain its original whole-second business contract"
            );
            let head = case.head(SERVICE, NOW).unwrap();
            assert_eq!(head["eligibility"], "EMPTY", "{head}");
        }
    }

    #[test]
    fn millisecond_clock_earlier_than_committed_watermark_remains_untrusted() {
        let mut case = Case::new();
        let (command, witness) = observation("precise-watermark-original", 1, 1, "watermark-e1", 8);
        assert_eq!(case.submit(SOURCE, &command, witness).unwrap()["status"], "COMMITTED");
        assert_eq!(
            case.head(SERVICE, "2026-10-29T00:00:19.999Z").unwrap_err(),
            "TIME_UNTRUSTED"
        );
        assert_eq!(case.head(SERVICE, NOW).unwrap()["current"]["eventId"], "watermark-e1");
    }
}
