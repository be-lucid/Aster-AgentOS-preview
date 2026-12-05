use agentos_kernel::*;
use serde_json::{Value, json};

fn context(generation: i64, execute: bool, read: bool) -> VerifiedContext {
    VerifiedContext {
        work_authorizations: Vec::new(),original_effect_authorizations:Vec::new(),original_effect_envelopes:Default::default(),original_financial_authorizations:Vec::new(),original_bill_envelopes:Default::default(),original_correction_envelopes:Default::default(),
        tenant: "t".into(),
        domain: "d".into(),
        principal: "operator".into(),
        logical_client: "console".into(),
        writer_generation: generation,
        can_read_results: read,
        permissions: if execute {
            ["domain.control".into()].into()
        } else {
            Default::default()
        },
        now: "2026-10-29T00:00:00.000Z".into(),
        verified_evidence: Default::default(),
        active_principals: Default::default(),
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

fn command(reason: &str) -> Value {
    let target = json!({"tenantId":"t","authorityDomain":"d","objectId":"d"});
    let mut c = json!({"protocolVersion":"agentos/1","schemaVersion":"1","requestId":"request-1",
        "targetRef":target,"expectedVersions":{"domain":{"ref":target,"revision":"0"}},
        "payloadType":"SetDomainMode","payload":{"mode":"DRAINING","scopeRefs":[],"reason":reason,"evidenceRefs":[]},
        "deadline":"2026-10-30T00:00:00.000Z"});
    let p = json!({"kind":"COMMAND_PAYLOAD","protocolVersion":c["protocolVersion"],"schemaVersion":c["schemaVersion"],
        "payloadType":c["payloadType"],"tenantId":"t","authorityDomain":"d","targetRef":target,
        "expectedVersions":c["expectedVersions"],"payload":c["payload"]});
    c["payloadDigest"] = json!({"kind":"COMMAND_PAYLOAD","schemaVersion":"1","algorithm":"SHA-256",
        "hex":protocol::hash_bytes(&canonical(&p).unwrap())});
    c
}

fn submit(
    b: &mut Store,
    c: &Value,
    execute: bool,
    read: bool,
    fault: Option<&str>,
) -> Result<Value, String> {
    let generation = b.generation("t", "d")?;
    b.submit(&canonical(c)?, &context(generation, execute, read), fault)
}

#[test]
fn resource_example_and_unknown_tail() {
    let mut p = Budget::new(50);
    p.allocate(10).unwrap();
    p.reserve(8).unwrap();
    assert_eq!(p.available(), 32);
    p.cumulative(2, false).unwrap();
    p.cumulative(5, false).unwrap();
    p.cumulative(5, false).unwrap();
    p.cumulative(2, false).unwrap();
    assert_eq!((p.charged, p.outstanding, p.available()), (5, 3, 32));
    assert!(p.return_child(8, 3, 0).is_err());
    p.cumulative(5, true).unwrap();
    p.return_child(7, 3, 0).unwrap();
    assert_eq!(p.available(), 42);
}

#[test]
fn overrun_is_retained_and_blocks_new_spending() {
    let mut p = Budget::new(5);
    p.reserve(3).unwrap();
    p.cumulative(7, false).unwrap();
    assert!(p.overrun);
    assert_eq!(p.charged, 7);
    assert!(p.reserve(1).is_err());
}

#[test]
fn evidence_does_not_regress_confirmed_effect() {
    assert_eq!(
        merge_effect(Effect::Possible, Observation::NotFound),
        Effect::Possible
    );
    assert_eq!(
        merge_effect(Effect::Confirmed, Observation::NotFound),
        Effect::Confirmed
    );
    assert_eq!(
        merge_effect(Effect::Confirmed, Observation::AbsentProof),
        Effect::Disputed
    );
    assert_eq!(
        merge_effect(Effect::Possible, Observation::Partial),
        Effect::Partial
    );
}

#[test]
fn result_and_outbox_commit_together_and_replay_ignores_new_execution_denial() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("b.db");
    let mut b = Store::open(&path).unwrap();
    b.bootstrap("t", "d").unwrap();
    let c = command("maintenance");
    let r = submit(&mut b, &c, true, true, None).unwrap();
    assert_eq!(r["status"], "COMMITTED");
    assert_eq!(b.outbox_count().unwrap(), 1);
    assert_eq!(submit(&mut b, &c, false, true, None).unwrap(), r);
    let conflict = command("different-intent");
    assert_eq!(
        submit(&mut b, &conflict, true, true, None).unwrap()["error"]["code"],
        "IDEMPOTENCY_CONFLICT"
    );
    assert!(submit(&mut b, &c, true, false, None).is_err());
    assert!(Store::open(&path).is_err());
    drop(b);
    let mut recovered = Store::open(&path).unwrap();
    assert_eq!(submit(&mut recovered, &c, false, true, None).unwrap(), r);
    assert_eq!(recovered.outbox_count().unwrap(), 1);
}

#[test]
fn copied_db_waits_for_the_independent_old_host_process_to_exit() {
    use std::{
        io::{BufRead, BufReader},
        process::{Child, Command, Stdio},
    };
    struct Host(Child);
    impl Drop for Host {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let root = std::env::var_os("AGENTOS_STATE_ROOT").expect("protected state root required");
    let dir = tempfile::tempdir_in(root).unwrap();
    let path = dir.path().join("original.db");
    let copy = dir.path().join("copy.db");
    let mut b = Store::open(&path).unwrap();
    b.bootstrap("t", "d").unwrap();
    let c = command("independent Host");
    let original = submit(&mut b, &c, true, true, None).unwrap();
    let mut ctx = context(1, true, true);
    ctx.permissions.insert("operations.backup".into());
    b.snapshot_for_recovery(&ctx, &copy).unwrap();
    drop(b);
    let mut command = Command::new(env!("CARGO_BIN_EXE_kernel-writer-fixture"));
    command
        .arg(&path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    let mut child = Host(command.spawn().unwrap());
    let mut line = String::new();
    BufReader::new(child.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line.trim(), "READY");
    assert!(child.0.try_wait().unwrap().is_none());
    assert_eq!(
        Store::open(&copy).err().unwrap(),
        "AUTHORITY_INSTALLATION_ALREADY_ACTIVE"
    );
    child.0.kill().unwrap();
    assert!(!child.0.wait().unwrap().success());
    let mut restored = Store::open(&copy).unwrap();
    assert_eq!(
        submit(&mut restored, &c, false, true, None).unwrap(),
        original
    );
    assert_eq!(
        restored.domain_snapshot(&context(2, false, true)).unwrap()["mode"],
        "RECOVERY_ONLY"
    );
}

#[test]
fn populated_legacy_authority_without_installation_identity_is_not_silently_rebased() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy.db");
    let mut b = Store::open(&path).unwrap();
    b.bootstrap("t", "d").unwrap();
    drop(b);
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("DROP TABLE authority_installation")
        .unwrap();
    drop(db);
    assert_eq!(
        Store::open(&path).err().unwrap(),
        "OLD_AUTHORITY_IDENTITY_REQUIRED"
    );
    let db = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(
        db.query_row("SELECT writer_generation FROM domain_state", [], |x| x
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn a_live_authority_cannot_be_reopened_from_a_different_database_path() {
    let root = std::env::var_os("AGENTOS_STATE_ROOT").expect("protected state root required");
    let dir = tempfile::tempdir_in(root).unwrap();
    let path = dir.path().join("original.db");
    let copy = dir.path().join("copy.db");
    let mut b = Store::open(&path).unwrap();
    b.bootstrap("t", "d").unwrap();
    let c = command("authority identity");
    let result = submit(&mut b, &c, true, true, None).unwrap();
    let mut ctx = context(1, true, true);
    ctx.permissions.insert("operations.backup".into());
    b.snapshot_for_recovery(&ctx, &copy).unwrap();
    let digest = protocol::hash_bytes(&std::fs::read(&copy).unwrap());
    let error = Store::open(&copy)
        .err()
        .expect("live cloned DB must not create a second authority");
    assert_eq!(error, "AUTHORITY_INSTALLATION_ALREADY_ACTIVE");
    assert_eq!(protocol::hash_bytes(&std::fs::read(&copy).unwrap()), digest);
    drop(b);
    let mut restored = Store::open(&copy).unwrap();
    assert_eq!(
        submit(&mut restored, &c, false, true, None).unwrap(),
        result
    );
    assert_eq!(
        restored.domain_snapshot(&context(2, false, true)).unwrap()["mode"],
        "RECOVERY_ONLY"
    );
}

#[test]
#[cfg(windows)]
fn actual_readonly_database_rejects_startup_without_changing_committed_evidence() {
    struct Restore(std::path::PathBuf, std::fs::Permissions);
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, self.1.clone());
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("b.db");
    let mut b = Store::open(&path).unwrap();
    b.bootstrap("t", "d").unwrap();
    let c = command("readonly witness");
    let original = submit(&mut b, &c, true, true, None).unwrap();
    drop(b);
    let before = protocol::hash_bytes(&std::fs::read(&path).unwrap());
    let permissions = std::fs::metadata(&path).unwrap().permissions();
    let restore = Restore(path.clone(), permissions.clone());
    let mut readonly = permissions;
    readonly.set_readonly(true);
    std::fs::set_permissions(&path, readonly).unwrap();
    let error = Store::open(&path)
        .err()
        .expect("readonly authority must not start as writable");
    println!("READONLY_STORAGE_WITNESS {error}");
    assert_eq!(protocol::hash_bytes(&std::fs::read(&path).unwrap()), before);
    drop(restore);
    let mut b = Store::open(&path).unwrap();
    assert_eq!(submit(&mut b, &c, false, true, None).unwrap(), original);
    assert_eq!(b.outbox_count().unwrap(), 1);
}

#[test]
fn rollback_has_no_authority_or_outbox_and_rejection_is_terminal() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap("t", "d").unwrap();
    let c = command("maintenance");
    assert!(submit(&mut b, &c, true, true, Some("before_commit")).is_err());
    assert_eq!(b.outbox_count().unwrap(), 0);
    let rejected = submit(&mut b, &c, false, true, None).unwrap();
    assert_eq!(rejected["status"], "REJECTED");
    assert_eq!(submit(&mut b, &c, true, true, None).unwrap(), rejected);
}

#[test]
fn acknowledgement_loss_recovers_original_result() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("b.db");
    let c = command("maintenance");
    let mut b = Store::open(&path).unwrap();
    b.bootstrap("t", "d").unwrap();
    assert!(submit(&mut b, &c, true, true, Some("after_commit")).is_err());
    drop(b);
    let mut b = Store::open(&path).unwrap();
    assert_eq!(
        submit(&mut b, &c, true, true, None).unwrap()["status"],
        "COMMITTED"
    );
    assert_eq!(b.outbox_count().unwrap(), 1);
}

#[test]
fn command_inbox_and_consumer_receipt_survive_ack_loss_without_hiding_messages() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("b.db");
    let mut b = Store::open(&path).unwrap();
    b.bootstrap("t", "d").unwrap();
    let c = command("maintenance");
    assert!(submit(&mut b, &c, true, true, Some("before_commit")).is_err());
    let mut reader = context(b.generation("t", "d").unwrap(), true, true);
    assert!(b.command_record(&reader, "request-1").unwrap().is_none());
    submit(&mut b, &c, true, true, None).unwrap();
    let record = b.command_record(&reader, "request-1").unwrap().unwrap();
    assert_eq!(record["state"], "FINAL");
    assert_eq!(record["origin"], "RECEIVED");
    assert_eq!(record["command"], c);
    assert!(b.pending_outbox(&reader, "CONTROL", 10).is_err());
    reader.permissions.insert("outbox.read:CONTROL".into());
    reader.permissions.insert("outbox.ack:CONTROL".into());
    let pending = b.pending_outbox(&reader, "CONTROL", 10).unwrap();
    assert_eq!(pending.len(), 1);
    let id = pending[0]["messageId"].as_str().unwrap();
    let digest = pending[0]["digest"].as_str().unwrap();
    assert!(b.acknowledge_outbox(&reader, id, "wrong", None).is_err());
    assert!(
        b.acknowledge_outbox(&reader, id, digest, Some("before_commit"))
            .is_err()
    );
    assert_eq!(b.pending_outbox(&reader, "CONTROL", 10).unwrap().len(), 1);
    assert!(
        b.acknowledge_outbox(&reader, id, digest, Some("after_commit"))
            .is_err()
    );
    drop(b);
    let mut b = Store::open(&path).unwrap();
    reader.writer_generation = b.generation("t", "d").unwrap();
    let receipt = b.acknowledge_outbox(&reader, id, digest, None).unwrap();
    assert_eq!(receipt["consumerId"], reader.logical_client);
    assert!(b.pending_outbox(&reader, "CONTROL", 10).unwrap().is_empty());
    assert_eq!(
        b.command_record(&reader, "request-1").unwrap().unwrap(),
        record
    );
    let mut other = reader.clone();
    other.logical_client = "another-consumer".into();
    assert!(b.acknowledge_outbox(&other, id, digest, None).is_err());
    assert_eq!(b.outbox_count().unwrap(), 1);
}

#[test]
fn pre_inbox_snapshot_migration_retains_results_and_requeues_unproven_ack() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("b.db");
    let mut b = Store::open(&path).unwrap();
    b.bootstrap("t", "d").unwrap();
    let c = command("maintenance");
    let original = submit(&mut b, &c, true, true, None).unwrap();
    drop(b);
    let legacy = rusqlite::Connection::open(&path).unwrap();
    legacy.execute_batch("DROP TRIGGER result_requires_inbox; DROP TRIGGER outbox_ack_requires_receipt; DROP TABLE command_inbox; DROP TABLE consumer_inbox; UPDATE outbox SET acknowledged=1;").unwrap();
    drop(legacy);
    let mut b = Store::open(&path).unwrap();
    let mut ctx = context(b.generation("t", "d").unwrap(), false, true);
    ctx.permissions.insert("outbox.read:CONTROL".into());
    let record = b.command_record(&ctx, "request-1").unwrap().unwrap();
    assert_eq!(record["origin"], "LEGACY_RESULT");
    assert!(record["command"].is_null());
    assert_eq!(submit(&mut b, &c, false, true, None).unwrap(), original);
    assert_eq!(b.pending_outbox(&ctx, "CONTROL", 64).unwrap().len(), 1);
}

#[test]
fn jcs_orders_by_utf16_and_rejects_duplicate_keys() {
    let v =
        serde_json::json!({"\u{e000}":"bmp", "\u{1f600}":"astral", "amount":"9007199254740993"});
    assert_eq!(
        canonical(&v).unwrap(),
        "{\"amount\":\"9007199254740993\",\"😀\":\"astral\",\"\u{e000}\":\"bmp\"}".as_bytes()
    );
    assert!(parse_strict(br#"{"x":1,"x":2}"#).is_err());
    assert!(parse_strict(br#"{"x":"\ud800"}"#).is_err());
}
