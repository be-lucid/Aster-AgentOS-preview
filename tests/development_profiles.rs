use agentos_kernel::protocol::hash_bytes;
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
};
#[test]
fn purchase_profile_is_fresh_only_and_default_has_no_purchase_root() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("host.json");
    std::fs::write(&config,json!({"tenant":"t","domain":"d","credentials":[{"token_hash":hash_bytes(b"profile-test"),"principal":"owner","logical_client":"profile","audience":"agentos-local-host/1","not_after":"2099-01-01T00:00:00.000Z","permissions":["resource.grant"],"methods":["resource-scope"],"witnesses":[]}]}).to_string()).unwrap();
    for (profile, expected) in [
        ("--initialize-dev", false),
        ("--initialize-dev-purchase", true),
    ] {
        let database = directory
            .path()
            .join(if expected { "purchase.db" } else { "read.db" });
        let mut child = Command::new(env!("CARGO_BIN_EXE_kernel-host"))
            .arg(&database)
            .arg(&config)
            .arg(profile)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let packet = json!({"token":"profile-test","method":"resource-scope","args":{"scope":"purchase-scope","dimension":"PURCHASE","unit":"TEST_CNY_FEN"}});
        writeln!(child.stdin.as_mut().unwrap(), "{packet}").unwrap();
        child.stdin.as_mut().unwrap().flush().unwrap();
        let mut response = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut response)
            .unwrap();
        let response: Value = serde_json::from_str(&response).unwrap();
        if expected {
            assert_eq!(response["ok"]["available"], "100", "{response}");
        } else {
            assert!(response.get("error").is_some(), "{response}");
        }
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        if expected {
            let result = Command::new(env!("CARGO_BIN_EXE_kernel-host"))
                .arg(&database)
                .arg(&config)
                .arg(profile)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(
                !result.status.success(),
                "existing authority must never be re-bootstrapped"
            );
        }
    }
}
