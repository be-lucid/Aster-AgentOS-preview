mod support;

use agentos_kernel::{canonical, egress::*, host, protocol::hash_bytes};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};
use support::process_egress::IndependentD;

struct Source {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Source {
    fn open(area: &Path) -> Self {
        let root = PathBuf::from(std::env::var_os("V40_S2_ROOT").unwrap());
        let mut child = Command::new(std::env::var_os("V40_S2_PYTHON").unwrap())
            .args(["-I", "-B"])
            .arg(root.join("tools/v40_quote_source_fixture.py"))
            .arg(area.join("source.db"))
            .arg(area.file_name().unwrap())
            .arg(root.join("contracts/v40-reference/scenarios.json"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        Self {
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
        }
    }

    fn call(&mut self, command: Value) -> Result<Value, String> {
        writeln!(self.input, "{command}")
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

impl Drop for Source {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Transport for Source {
    fn once(&mut self, purpose: &str, mapping: &Value) -> Result<Value, String> {
        match purpose {
            "EXECUTE" => self.call(json!({"method":"execute","purchase":mapping["purchase"],
                "crashAfterCommit":mapping["purchase"]["requestId"] == "drop-response"})),
            "QUERY" => {
                self.call(json!({"method":"queryOriginal","requestId":mapping["requestId"]}))
            }
            _ => Err("INVALID_PURPOSE".into()),
        }
    }
}

struct Rechecked;
impl Authority for Rechecked {
    fn recheck(&self, _: &SendGrant) -> Result<(), String> {
        Ok(())
    }
}

fn area(name: &str) -> PathBuf {
    let area = PathBuf::from(std::env::var_os("V40_S2_EVIDENCE").unwrap()).join(name);
    std::fs::create_dir(&area).unwrap();
    area
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn grant(attempt: &str, purpose: &str, fence: i64, mapping: &Value, deadline: u64) -> SendGrant {
    SendGrant {
        tenant: "t".into(),
        domain: "d".into(),
        attempt_id: attempt.into(),
        subject_id: "action-p".into(),
        purpose: purpose.into(),
        sender_fence: fence,
        mapped_request_digest: hash_bytes(&canonical(mapping).unwrap()),
        not_after: host::utc_from_seconds(deadline),
    }
}

fn purchase(work: &str, request: &str) -> Value {
    json!({"executionGuard":{"work":work,"epoch":"0","dependencyDigest":"ab".repeat(32)},
        "purchase":{"requestId":request,"requisition":"REQ-01","approvalLot":"LOT-01","operation":"CREATE_ORDER",
        "quoteRef":"Q-01","quoteRevision":"1","supplier":"SUP-01","sku":"SKU-01","quantity":"7","unitPrice":"3","currency":"TEST"}})
}

#[test]
fn s2_d_persists_cut_across_process_exit_without_erasing_consumed_exposure() {
    let area = area("barrier");
    let journal = area.join("d.db");
    let mut d = IndependentD::fresh(&journal);
    let mut source = Source::open(&area);
    let consumed = purchase("p", "consumed");
    let g = grant("consumed", "EXECUTE", 1, &consumed, now() + 20);
    // Cut the process after the actual journal commit, before transport.
    d.hold_transport(&g, &consumed, &Rechecked).unwrap();
    let mut d = d.restart(&journal, 2);
    let cut = Cut {
        tenant: "t".into(),
        domain: "d".into(),
        work: "p".into(),
        cut_id: "c1".into(),
        epoch: "1".into(),
    };
    let receipt = d.install_cut(&cut).unwrap();
    assert_eq!(d.install_cut(&cut).unwrap(), receipt);
    assert!(
        d.install_cut(&Cut {
            epoch: "2".into(),
            ..cut.clone()
        })
        .is_err()
    );
    let mut d = d.restart(&journal, 3);
    let old = purchase("p", "must-not-reach-source");
    let blocked = d
        .dispatch(
            &grant("old", "EXECUTE", 3, &old, now() + 20),
            &old,
            &Rechecked,
            &mut source,
            None,
        )
        .unwrap_err();
    assert!(blocked.contains("EXECUTION_BARRIER"), "{blocked}");
    let uncertain = d
        .dispatch(&g, &consumed, &Rechecked, &mut source, None)
        .unwrap();
    assert_eq!(uncertain["knowledge"], "POSSIBLE");
    assert_eq!(d.transports, 0);
    assert_eq!(
        source.call(json!({"method":"counts"})).unwrap(),
        json!({"requests":0,"orders":0,"queries":0})
    );
    let unaffected = purchase("unaffected", "permitted");
    let expired = d
        .dispatch(
            &grant("expired", "EXECUTE", 3, &unaffected, now()),
            &unaffected,
            &Rechecked,
            &mut source,
            None,
        )
        .unwrap_err();
    assert!(expired.contains("SEND_GRANT_EXPIRED"), "{expired}");
    let pass = d
        .dispatch(
            &grant("other", "EXECUTE", 3, &unaffected, now() + 20),
            &unaffected,
            &Rechecked,
            &mut source,
            None,
        )
        .unwrap();
    assert_eq!(pass["rawResponse"]["amount"], "21");
    println!(
        "S2_CUT {}",
        json!({"receipt":receipt,"blocked":blocked,"uncertain":uncertain,"unaffected":pass})
    );
}

#[test]
fn s2_d_source_rejects_changed_quote_and_recovers_original_commit_after_lost_reply() {
    let stale = area("stale-quote");
    let mut d = IndependentD::fresh(&stale.join("d.db"));
    let mut source = Source::open(&stale);
    let m = purchase("p", "original-stale");
    source.call(json!({"method":"advanceQuote"})).unwrap();
    let rejected = d
        .dispatch(
            &grant("original-stale", "EXECUTE", 1, &m, now() + 20),
            &m,
            &Rechecked,
            &mut source,
            None,
        )
        .unwrap();
    assert_eq!(rejected["rawResponse"]["code"], "SOURCE_CONDITION_FAILED");
    assert_eq!(
        source.call(json!({"method":"counts"})).unwrap()["orders"],
        0
    );

    let lost = area("lost-reply");
    let journal = lost.join("d.db");
    let mut d = IndependentD::fresh(&journal);
    let mut source = Source::open(&lost);
    let m = purchase("p", "drop-response");
    let original = grant("execute", "EXECUTE", 1, &m, now() + 20);
    let unknown = d
        .dispatch(&original, &m, &Rechecked, &mut source, None)
        .unwrap();
    assert_eq!(unknown["knowledge"], "POSSIBLE");
    assert_eq!(source.child.wait().unwrap().code(), Some(73));
    drop(source);
    let mut source = Source::open(&lost);
    let mut d = d.restart(&journal, 2);
    assert_eq!(
        d.dispatch(&original, &m, &Rechecked, &mut source, None)
            .unwrap(),
        unknown
    );
    assert_eq!(d.transports, 0);
    let q = json!({"requestId":"drop-response"});
    let known = d
        .dispatch(
            &grant("query", "QUERY", 2, &q, now() + 20),
            &q,
            &Rechecked,
            &mut source,
            None,
        )
        .unwrap();
    assert_eq!(known["rawResponse"]["amount"], "21");
    let counts = source.call(json!({"method":"counts"})).unwrap();
    assert_eq!(counts, json!({"requests":1,"orders":1,"queries":1}));
    println!(
        "S2_SOURCE {}",
        json!({"stale":rejected,"unknown":unknown,"resolved":known,"counts":counts})
    );
}
