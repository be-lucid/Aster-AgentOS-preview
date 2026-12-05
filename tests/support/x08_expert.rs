use super::*;
use std::{
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

const T0: &str = "2026-10-29T00:00:00.000Z";
const T5: &str = "2026-10-29T00:00:05.000Z";
const T20: &str = "2026-10-29T00:00:20.000Z";
const QUESTION_END: &str = "2026-10-29T00:00:42.000Z";

fn managed(
    req: &str,
    kind: &str,
    human: &Value,
    version: &str,
    payload: Value,
    work: Option<&str>,
) -> Value {
    let mut versions = json!({"domain":{"ref":r("d"),"revision":"0"},"humanWork":{"ref":human,"revision":version}});
    if let Some(work) = work {
        versions["contract"] = json!({"ref":r(&format!("contract:{work}:0")),"revision":"0"});
    }
    let target = if matches!(kind, "HumanDecide" | "ClaimHumanWork") {
        r("d")
    } else {
        human.clone()
    };
    let body = json!({"kind":"COMMAND_PAYLOAD","protocolVersion":"agentos/1","schemaVersion":"1",
        "extensionId":"v40-collaboration-1","payloadType":kind,"tenantId":"t","authorityDomain":"d",
        "targetRef":target,"expectedVersions":versions,"payload":payload});
    json!({"protocolVersion":"agentos/1","schemaVersion":"1","extensionId":"v40-collaboration-1","requestId":req,
        "targetRef":target,"expectedVersions":versions,"payloadType":kind,"payload":payload,
        "deadline":"2026-10-30T00:00:00.000Z","payloadDigest":{"kind":"COMMAND_PAYLOAD","schemaVersion":"1",
        "algorithm":"SHA-256","hex":protocol::hash_bytes(&canonical(&body).unwrap())}})
}

#[test]
fn x08_shared_slot_renewal_expiry_reclaim_and_native_cold_decision_replay() {
    let (dir, mut b) = prepared();
    let first = evidence(&mut b, "ARTIFACT", "shared-first-artifact");
    let second = evidence(&mut b, "ARTIFACT", "shared-second-artifact");
    let evaluations=[first,second].into_iter().enumerate().map(|(i,e)|
        call(&mut b,"reviewer",&format!("shared-eval-{i}"),"EvaluateCriteria",json!({"workRef":r("w"),
            "criteriaRevision":"0","evidenceRefs":[e["result"]["evidenceRef"]],"evaluatorRef":r("reviewer")}),work_v())
    ).collect::<Vec<_>>();
    let credentials = dir.path().join("x08-host.json");
    let expiry = host::utc_from_seconds(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 300,
    );
    let roles=["owner","acceptor","approver"].into_iter().map(|who|
        json!({"token_hash":protocol::hash_bytes(who.as_bytes()),"principal":who,"logical_client":format!("web-{who}"),
         "audience":"agentos-local-host/1","not_after":expiry,
         "permissions":["human.open","human.claim","human.decide","human.renew","human.reclaim","role.acceptor","work.read.all","workbench.read"],
         "methods":["submit","request","human-open","human-lease","domain","workbench-portfolio"],"witnesses":[],
         "work_authorizations":if who=="acceptor" {json!([{"principal":who,"owner":"owner","work_id":"w","contract_revision":0,
             "permissions":["workbench.read"],"not_after":QUESTION_END}])}else{json!([])}})
    ).collect::<Vec<_>>();
    std::fs::write(
        &credentials,
        canonical(&json!({"tenant":"t","domain":"d","credentials":roles})).unwrap(),
    )
    .unwrap();
    let rpc = |b: &mut Store, role: &str, method: &str, args: Value, now: &str| {
        host::handle_at(
            b,
            &credentials,
            &json!({"token":role,"method":method,"args":args}),
            now.into(),
        )
        .unwrap()
    };
    let open = |b: &mut Store, e: &Value| {
        rpc(
            b,
            "owner",
            "human-open",
            json!({"workRef":r("w"),"questionType":"ACCEPT_DELIVERY",
        "subject":{"workRef":r("w"),"evaluationRef":e["result"]["evaluationRef"],"criteriaRevision":"0"},
        "expertPoolRef":r("shared-expert"),"notAfter":QUESTION_END}),
            T0,
        )
    };
    let h1 = open(&mut b, &evaluations[0]);
    let h2 = open(&mut b, &evaluations[1]);
    assert_ne!(h1["humanWorkRef"], h2["humanWorkRef"]);
    let portfolio=rpc(&mut b,"acceptor","workbench-portfolio",json!({"limit":"8"}),T0);
    assert_eq!(portfolio["expertTodos"].as_array().unwrap().len(),2);
    assert_eq!(portfolio["works"][0]["mainBlocker"]["kind"],"EXPERT_DECISION");
    assert_eq!(rpc(&mut b,"approver","workbench-portfolio",json!({"limit":"8"}),T0)["expertTodos"],json!([]));
    let key1 = &h1["humanWorkRef"];
    let key2 = &h2["humanWorkRef"];
    let submit = |b: &mut Store, who: &str, cmd: &Value, now: &str| {
        rpc(b, who, "submit", json!({"command":cmd}), now)
    };
    let claim = |req, key: &Value, who| {
        managed(
            req,
            "ClaimHumanWork",
            key,
            "0",
            json!({"humanWorkRef":key,"claimantRef":r(who)}),
            None,
        )
    };
    let decide = |req, h: &Value, generation, ev: &Value| {
        let key = &h["humanWorkRef"];
        managed(
            req,
            "HumanDecide",
            key,
            generation,
            json!({"humanWorkRef":key,"claimRevision":generation,
            "decision":"ACCEPT","subjectDigest":h["subjectDigest"],"basisRefs":[ev["result"]["evaluationRef"]]}),
            Some("w"),
        )
    };
    let old_claim = wire(
        "legacy-expert-escape",
        "ClaimHumanWork",
        json!({"humanWorkRef":key1,"claimantRef":r("acceptor")}),
        json!({"domain":{"ref":r("d"),"revision":"0"},"humanWork":{"ref":key1,"revision":"0"}}),
    );
    let old: Value = serde_json::from_slice(&old_claim).unwrap();
    assert_eq!(
        submit(&mut b, "acceptor", &old, T0)["error"]["code"],
        "SHARED_EXPERT_LEASE_REQUIRED"
    );
    let obtained = submit(
        &mut b,
        "acceptor",
        &claim("first-claim", key1, "acceptor"),
        T0,
    );
    assert_eq!(obtained["result"]["leaseUntil"], "2026-10-29T00:00:15.000Z");
    assert_eq!(
        submit(&mut b, "approver", &claim("full", key2, "approver"), T0)["error"]["code"],
        "EXPERT_CAPACITY_UNAVAILABLE"
    );
    let renew = managed(
        "renew",
        "RenewHumanWorkLease",
        key1,
        "1",
        json!({"humanWorkRef":key1,"claimRevision":"1"}),
        None,
    );
    assert_eq!(
        submit(&mut b, "acceptor", &renew, T5)["result"]["leaseUntil"],
        T20
    );
    assert_eq!(
        submit(
            &mut b,
            "acceptor",
            &decide("old-lease", &h1, "1", &evaluations[0]),
            T5
        )["error"]["code"],
        "VERSION_CONFLICT"
    );
    let too_late = decide("equal-lease-expiry", &h1, "2", &evaluations[0]);
    assert_eq!(
        submit(&mut b, "acceptor", &too_late, T20)["error"]["code"],
        "EXPERT_LEASE_STALE"
    );
    let reclaim = managed(
        "reclaim",
        "ReclaimHumanWorkLease",
        key1,
        "2",
        json!({"humanWorkRef":key1,"claimRevision":"2"}),
        None,
    );
    let reclaimed = submit(&mut b, "owner", &reclaim, T20);
    assert_eq!(reclaimed["result"]["state"], "OPEN");
    assert_eq!(reclaimed["result"]["ownerRef"], r("owner"));
    assert_eq!(submit(&mut b, "owner", &reclaim, T20), reclaimed);
    assert_eq!(
        submit(
            &mut b,
            "acceptor",
            &decide("after-reclaim", &h1, "2", &evaluations[0]),
            T20
        )["error"]["code"],
        "VERSION_CONFLICT"
    );
    assert_eq!(
        submit(
            &mut b,
            "approver",
            &claim("claim-next", key2, "approver"),
            T20
        )["result"]["claimRevision"],
        "1"
    );
    let decision = decide("original-expert-decision", &h2, "1", &evaluations[1]);
    let result = submit(&mut b, "approver", &decision, T20);
    assert_eq!(result["status"], "COMMITTED", "{result}");
    let read = rusqlite::Connection::open(dir.path().join("b.db")).unwrap();
    for (table, count) in [
        ("human_decisions", 1),
        ("product_human_signals", 1),
        ("collaboration_expert_slots", 0),
        ("collaboration_expert_exits", 1),
    ] {
        assert_eq!(
            read.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            count,
            "{table}"
        );
    }
    drop(read);
    drop(b);
    let mut child = Command::new(env!("CARGO_BIN_EXE_kernel-host"))
        .arg(dir.path().join("b.db"))
        .arg(&credentials)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    for (packet, expected) in [
        (
            json!({"token":"approver","method":"submit","args":{"command":decision}}),
            result,
        ),
        (
            json!({"token":"owner","method":"submit","args":{"command":reclaim}}),
            reclaimed,
        ),
    ] {
        writeln!(input, "{packet}").unwrap();
        input.flush().unwrap();
        let mut line = String::new();
        assert!(output.read_line(&mut line).unwrap() > 0);
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap()["ok"],
            expected
        );
    }
    drop(input);
    assert!(child.wait().unwrap().success());
}
