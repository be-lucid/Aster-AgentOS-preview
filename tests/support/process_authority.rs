//! Actual owned Kernel Host process holding the original B database at the crash cut.
use agentos_kernel::{canonical, protocol::hash_bytes};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, Command, Stdio},
};
struct OwnedAuthority(Child);
impl Drop for OwnedAuthority {
    fn drop(&mut self) {
        if self.0.try_wait().unwrap().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}
pub fn kill_loaded_authority(database: &Path, directory: &Path, expected_actions: usize) -> Value {
    let cfg = directory.join("crash-authority-config.json");
    let value = json!({"tenant":"t","domain":"d","credentials":[{"token_hash":hash_bytes(b"owned-b-cut"),"principal":"owner","logical_client":"owned-b-crash-cut","audience":"agentos-local-host/1","not_after":"2099-01-01T00:00:00.000Z","permissions":["workbench.read","work.read.all","input.read.all","artifact.read.all"],"methods":["workbench"],"witnesses":[]}]});
    std::fs::write(&cfg, canonical(&value).unwrap()).unwrap();
    let mut process = OwnedAuthority(
        Command::new(env!("CARGO_BIN_EXE_kernel-host"))
            .arg(database)
            .arg(cfg)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let packet = json!({"token":"owned-b-cut","method":"workbench","args":{}});
    let input = process.0.stdin.as_mut().unwrap();
    input.write_all(&canonical(&packet).unwrap()).unwrap();
    input.write_all(b"\n").unwrap();
    input.flush().unwrap();
    let mut line = String::new();
    BufReader::new(process.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let response: Value = serde_json::from_str(&line).unwrap();
    assert!(response.get("error").is_none(), "{response}");
    let count: usize = response["ok"]["works"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["actions"].as_array().unwrap().len())
        .sum();
    assert_eq!(count, expected_actions);
    assert!(process.0.try_wait().unwrap().is_none());
    let pid = process.0.id();
    println!(
        "B_PROCESS_START_WITNESS {}",
        json!({"pid":pid,"loadedActions":count,"ownsWriter":true,"database":database})
    );
    process.0.kill().unwrap();
    let status = process.0.wait().unwrap();
    assert!(!status.success());
    let receipt = json!({"pid":pid,"waitCompleted":true,"exitSuccess":status.success(),"loadedActions":count});
    println!("B_PROCESS_EXIT_WITNESS {receipt}");
    receipt
}
