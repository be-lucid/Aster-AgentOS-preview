use super::*;
use std::{
    io::{BufRead, BufReader},
    process::Stdio,
    time::{SystemTime, UNIX_EPOCH},
};

const STREAM: &str = "standing-inventory";

pub(super) fn seed(s: &mut Case) -> Value {
    let mut config: Value =
        serde_json::from_slice(&std::fs::read(&s.credentials).unwrap()).unwrap();
    config["standing_sources"] =
        json!([{"source":SOURCE,"stream":STREAM,"resource":"SUP-01/SKU-01","readers":[]}]);
    let source = config["credentials"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| entry["principal"] == SOURCE)
        .unwrap();
    source["permissions"]
        .as_array_mut()
        .unwrap()
        .extend([json!("standing.observe"), json!("standing.read")]);
    source["witnesses"]
        .as_array_mut()
        .unwrap()
        .push(json!("standing-observations"));
    std::fs::write(&s.credentials, canonical(&config).unwrap()).unwrap();
    let first = observation(s, "I1", "1", "20", 0, None);
    let (_, adopted) = deliver(s, first);
    assert_eq!(adopted["result"]["disposition"], "ADOPTED");
    let second = observation(s, "I2", "2", "8", 0, None);
    let (_, adopted) = deliver(s, second);
    assert_eq!(adopted["result"]["disposition"], "ADOPTED");
    adopted["result"]["observationRef"].clone()
}

fn observation(
    s: &Case,
    event: &str,
    position: &str,
    amount: &str,
    at: u64,
    prior: Option<&Value>,
) -> (Value, Value) {
    let fact = json!({"onHand":amount});
    let mut payload = json!({"sourceRef":r(SOURCE),"sourceStreamRef":r(STREAM),"resourceRef":r("SUP-01/SKU-01"),
        "sourceSeq":position,"sourceVersion":position,"eventId":event,"effectiveAt":time(at),"expiresAt":time(150),
        "contentDigest":protocol::hash_bytes(&canonical(&fact).unwrap()),"witnessRef":r("standing-witness")});
    if let Some(prior) = prior {
        payload["kind"] = json!("CORRECTION");
        payload["lineageRef"] = prior.clone();
        payload["supersedesRef"] = prior.clone();
    }
    let b = s.store.as_ref().unwrap();
    let domain = b.domain_snapshot(&context(b)).unwrap();
    let expected = json!({"domain":{"ref":r("d"),"revision":domain["revision"]},
        "sourceStream":{"ref":r(STREAM),"revision":"0"}});
    let body = json!({"kind":"COMMAND_PAYLOAD","protocolVersion":"agentos/1","schemaVersion":"1",
        "extensionId":"v40-standing-1","payloadType":"AdoptStandingObservation","tenantId":"t",
        "authorityDomain":"d","targetRef":r(STREAM),"expectedVersions":expected,"payload":payload});
    let command = json!({"protocolVersion":"agentos/1","schemaVersion":"1","extensionId":"v40-standing-1",
        "requestId":format!("standing-{position}"),"payloadType":"AdoptStandingObservation","targetRef":r(STREAM),
        "expectedVersions":expected,"payload":payload,"deadline":time(300),"payloadDigest":{"kind":"COMMAND_PAYLOAD",
            "schemaVersion":"1","algorithm":"SHA-256","hex":protocol::hash_bytes(&canonical(&body).unwrap())}});
    (
        command,
        json!({"standing-observations":{"standing-witness":fact}}),
    )
}

fn deliver(s: &mut Case, (command, witness): (Value, Value)) -> (Value, Value) {
    let result = host::handle_at(
        s.store.as_mut().unwrap(),
        &s.credentials,
        &json!({"token":SOURCE,"method":"submit","args":{"command":command},"witnesses":witness}),
        time(s.now),
    )
    .unwrap();
    assert_eq!(result["status"], "COMMITTED", "{result}");
    (command, result)
}

pub(super) fn correct(s: &mut Case, prior: &Value) -> (Value, Value) {
    let proposed = observation(s, "I2", "3", "9", 31, Some(prior));
    let (command, result) = deliver(s, proposed);
    assert_eq!(result["result"]["disposition"], "CORRECTED");
    (command, result)
}

pub(super) fn cold_replay(s: &Case, command: &Value, result: &Value) {
    let mut config: Value =
        serde_json::from_slice(&std::fs::read(&s.credentials).unwrap()).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for row in config["credentials"].as_array_mut().unwrap() {
        row["not_after"] = json!(host::utc_from_seconds(now + 120));
    }
    std::fs::write(&s.credentials, canonical(&config).unwrap()).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_kernel-host"))
        .arg(&s.database)
        .arg(&s.credentials)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let response = json!({"token":SOURCE,"method":"submit","args":{"command":command}});
    writeln!(input, "{response}").unwrap();
    drop(input);
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    assert!(output.read_line(&mut line).unwrap() > 0);
    assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["ok"], *result);
    assert!(child.wait().unwrap().success());
}

#[test]
fn standing_correction_freezes_pending_purchase_and_native_d_refuses_old_send() {
    let mut s = Case::new();
    let source = seed(&mut s);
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
    let b = s.store.as_ref().unwrap();
    let grant = b.send_grant(&c, "p-execute").unwrap();
    b.recheck_send(&c, &grant).unwrap();
    let (command, correction) = correct(&mut s, &source);
    denied(
        admit(&mut s, &c, "p-replacement", &mapping, "p-run:0", "EXECUTE"),
        "VERIFICATION_UNSATISFIED",
    );
    let b = s.store.as_ref().unwrap();
    assert!(b.recheck_send(&c, &grant).is_err());
    let cuts = b.pending_outbox(&c, "S2_CUT", 10).unwrap();
    assert_eq!(cuts.len(), 1);
    let cut: Cut = serde_json::from_value(cuts[0]["body"].clone()).unwrap();
    assert_eq!(correction["result"]["controlRefs"], json!([r(&cut.cut_id)]));
    let path = s.database.with_file_name("standing-d.db");
    let mut d = support::process_egress::IndependentD::fresh(&path);
    d.install_cut(&cut).unwrap();
    let denied = d
        .dispatch_at(
            &grant,
            &mapping,
            &PreviouslyRechecked,
            &mut Never,
            None,
            Some(&time(0)),
        )
        .unwrap_err();
    assert_eq!(
        serde_json::from_str::<String>(&denied).unwrap(),
        "EXECUTION_BARRIER"
    );
    assert_eq!(d.transports, 0);
    drop(d);
    drop(s.store.take());
    cold_replay(&s, &command, &correction);
}

#[test]
fn standing_correction_preserves_consumed_purchase_query_and_original_bills() {
    linked_purchase_with_source_change(false, false, None, true);
}
