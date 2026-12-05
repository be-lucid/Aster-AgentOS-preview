mod support;
use agentos_kernel::*;
use serde_json::{Value, json};
use support::*;

#[test]
fn recovery_host_exposes_original_basis_without_enabling_the_domain() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("b.db");
    let mut b = Store::open(&path).unwrap();
    b.bootstrap_development("t", "d", "scope", "MODEL", "TEST_UNITS", 100)
        .unwrap();
    drop(b);
    let mut b = Store::open(&path).unwrap();
    let cfg = dir.path().join("qualification-host.json");
    let credential = json!({"token_hash":protocol::hash_bytes(b"qualifier"),"principal":"owner","logical_client":"qualifier","audience":"agentos-local-host/1","not_after":"2026-10-30T00:00:00.000Z","permissions":["recovery.qualify","domain.control"],"methods":["recovery-basis","recovery-adopt","submit"],"witnesses":[]});
    std::fs::write(
        &cfg,
        canonical(&json!({"tenant":"t","domain":"d","credentials":[credential]})).unwrap(),
    )
    .unwrap();
    let result = host::handle_at(
        &mut b,
        &cfg,
        &json!({"token":"qualifier","method":"recovery-basis","args":{}}),
        "2026-10-29T00:00:00.000Z".into(),
    );
    assert!(
        result.is_ok(),
        "missing authenticated recovery basis: {result:?}"
    );
    let basis = result.unwrap();
    assert_eq!(
        basis["installationId"],
        b.storage_identity().unwrap()["authorityInstallationId"]
    );
    assert_eq!(basis["writerGeneration"], "2");
    assert_eq!(
        b.domain_snapshot(&context(&b)).unwrap()["mode"],
        "RECOVERY_ONLY"
    );
}

use agentos_kernel::recovery_proof::PinnedFile;
use agentos_kernel::requalification::{ComponentRegistration, ProofRegistration};
use ed25519_dalek::{Signer, SigningKey};
use std::collections::BTreeMap;
fn sign(reg: &mut ProofRegistration, body: &Value) {
    let key = SigningKey::from_bytes(&[71; 32]);
    let digest = protocol::hash_bytes(&canonical(body).unwrap());
    let mut bytes = b"agentos-recovery/1\0".to_vec();
    bytes.extend(federation_messages::unhex::<32>(&digest).unwrap());
    let raw=canonical(&json!({"statement":body,"signature":federation_messages::hex(&key.sign(&bytes).to_bytes())})).unwrap();
    std::fs::write(&reg.manifest_path, &raw).unwrap();
    reg.manifest_sha256 = protocol::hash_bytes(&raw);
}
fn fixture() -> (
    tempfile::TempDir,
    Store,
    VerifiedContext,
    ProofRegistration,
    Value,
) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("b.db");
    let mut b = Store::open(&path).unwrap();
    b.bootstrap_development("t", "d", "scope", "MODEL", "TEST_UNITS", 100)
        .unwrap();
    assert_eq!(grant(&mut b, "grant", "g", "0")["status"], "COMMITTED");
    assert_eq!(accept(&mut b, "accept", "w", "g")["status"], "COMMITTED");
    let mut c = context(&b);
    c.permissions.insert("native.budget".into());
    b.open_model_budget(&c, "w", "original-tail", 8).unwrap();
    drop(b);
    let b = Store::open(&path).unwrap();
    let mut c = context(&b);
    c.permissions
        .extend(["recovery.qualify".into(), "domain.control".into()]);
    c.sender_fence = 2;
    let source_path = dir.path().join("source.db");
    let mut source = source::SyntheticSource::open(&source_path).unwrap();
    source.resume_admission(2).unwrap();
    drop(source);
    let d_path = dir.path().join("d.db");
    drop(egress::Egress::open(&d_path, 2, true).unwrap());
    let mut components: BTreeMap<String, ComponentRegistration> = BTreeMap::new();
    components.insert(
        "d".into(),
        ComponentRegistration {
            kind: "D".into(),
            database: d_path.to_string_lossy().into_owned(),
        },
    );
    components.insert(
        "source".into(),
        ComponentRegistration {
            kind: "SOURCE".into(),
            database: source_path.to_string_lossy().into_owned(),
        },
    );
    let basis = b.recovery_basis(&c).unwrap();
    let mut exits = BTreeMap::new();
    let mut exit_digests = serde_json::Map::new();
    // These are signed C unit fixtures, not OS exit evidence. A separate process
    // rehearsal is required before claiming actual old-process isolation.
    for (i, role) in ["WRITER", "D"].iter().enumerate() {
        let raw=canonical(&json!({"version":"recovery-actor-exit-1","role":role,"installationId":basis["installationId"],"writerGeneration":"1","pid":(100+i).to_string(),"instanceNonce":format!("{:064x}",i+1),"waitCompleted":true,"profile":"OWNED_PROCESS_TREE"})).unwrap();
        let path = dir.path().join(format!("{role}.json"));
        std::fs::write(&path, &raw).unwrap();
        let digest = protocol::hash_bytes(&raw);
        exits.insert(
            role.to_string(),
            PinnedFile {
                path: path.to_string_lossy().into_owned(),
                sha256: digest.clone(),
            },
        );
        exit_digests.insert(role.to_string(), json!(digest));
    }
    let snapshots: serde_json::Map<String, Value> = components
        .iter()
        .map(|(k, v)| (k.clone(), requalification::component_snapshot(v).unwrap()))
        .collect();
    let key = SigningKey::from_bytes(&[71; 32]);
    let mut reg = ProofRegistration {
        manifest_path: dir.path().join("proof.json").to_string_lossy().into_owned(),
        manifest_sha256: String::new(),
        issuer_public_key_hex: federation_messages::hex(&key.verifying_key().to_bytes()),
        components,
        exits,
    };
    let body = json!({"version":"requalification-1","purpose":"SERVING","basis":basis,"scope":"DEV_REGISTERED","notBefore":"2026-10-28T00:00:00.000Z","notAfter":"2026-10-29T01:00:00.000Z","newSenderFence":"2","components":snapshots,"exits":exit_digests});
    sign(&mut reg, &body);
    (dir, b, c, reg, body)
}
fn serving(b: &mut Store, c: &VerifiedContext, key: &str, request: &str) -> Value {
    let mut v = versions();
    v["domain"]["revision"] = b.domain_snapshot(c).unwrap()["revision"].clone();
    b.submit(&wire(request,"SetDomainMode",json!({"mode":"SERVING","scopeRefs":[],"reason":"registered development recovery","evidenceRefs":[r(key)]}),v),c,None).unwrap()
}
#[test]
fn signed_requalification_enables_new_business_and_keeps_original_tail_and_owner() {
    let (_dir, mut b, c, reg, _body) = fixture();
    let before = b.allocation_snapshot(&c, "w:MODEL:TEST_UNITS").unwrap();
    assert_eq!(
        b.adopt_requalification(&c, "proof", &reg).unwrap()["state"],
        "ADOPTED"
    );
    assert_eq!(b.domain_snapshot(&c).unwrap()["mode"], "RECOVERY_ONLY");
    let result = serving(&mut b, &c, "proof", "serve");
    assert_eq!(result["status"], "COMMITTED", "{result}");
    assert_eq!(
        b.allocation_snapshot(&c, "w:MODEL:TEST_UNITS").unwrap(),
        before
    );
    assert_eq!(before["outstanding"], "8");
    assert_eq!(
        b.obligation_snapshot(&c, "owner:w").unwrap()["status"],
        "OPEN"
    );
    assert_eq!(
        b.adopt_requalification(&c, "proof", &reg).unwrap()["state"],
        "ALREADY_ADOPTED"
    );
    let mut v = versions();
    v["domain"]["revision"] = b.domain_snapshot(&c).unwrap()["revision"].clone();
    v["parent"] = json!({"ref":r("w"),"revision":"0"});
    v["contract"] = json!({"ref":r("contract:w:0"),"revision":"0"});
    let command = wire(
        "child-after-recovery",
        "AllocateChild",
        json!({"parentRef":r("w"),"childId":"child","kind":"TASK","contract":contract("10"),"resources":[{"dimension":"MODEL","unit":"TEST_UNITS","amount":"10"}],"narrowGrantRef":r("narrow")}),
        v,
    );
    let result = b
        .submit(
            &command,
            &with_approval(c.clone(), &command, "narrowGrantRef"),
            None,
        )
        .unwrap();
    assert_eq!(result["status"], "COMMITTED", "{result}");
}
#[test]
fn wrong_signed_identity_generation_time_or_incomplete_coverage_never_enables_serving() {
    for case in [
        "installation",
        "generation",
        "build",
        "expired",
        "future",
        "component",
        "exit",
        "scope",
        "fence",
        "signature",
        "permission",
    ] {
        let (_dir, mut b, mut c, mut reg, mut body) = fixture();
        match case {
            "installation" => body["basis"]["installationId"] = json!("f".repeat(32)),
            "generation" => body["basis"]["writerGeneration"] = json!("1"),
            "build" => body["basis"]["buildSha256"] = json!("0".repeat(64)),
            "expired" => body["notAfter"] = json!(c.now),
            "future" => body["notBefore"] = json!("2026-10-29T00:00:01.000Z"),
            "component" => {
                reg.components.remove("source");
                body["components"].as_object_mut().unwrap().remove("source");
            }
            "exit" => {
                reg.exits.remove("D");
                body["exits"].as_object_mut().unwrap().remove("D");
            }
            "scope" => body["scope"] = json!("PRODUCTION"),
            "fence" => body["newSenderFence"] = json!("1"),
            "permission" => {
                c.permissions.remove("recovery.qualify");
            }
            _ => {}
        }
        sign(&mut reg, &body);
        if case == "signature" {
            reg.issuer_public_key_hex = federation_messages::hex(
                &SigningKey::from_bytes(&[72; 32]).verifying_key().to_bytes(),
            );
        }
        assert!(b.adopt_requalification(&c, "bad", &reg).is_err(), "{case}");
        assert_eq!(b.domain_snapshot(&c).unwrap()["mode"], "RECOVERY_ONLY");
        assert_eq!(
            b.allocation_snapshot(&c, "w:MODEL:TEST_UNITS").unwrap()["outstanding"],
            "8"
        );
    }
}
#[test]
fn proof_is_invalidated_by_late_ledger_changes_component_changes_and_a_new_writer() {
    for case in ["ledger", "component", "writer"] {
        let (dir, mut b, mut c, reg, _) = fixture();
        b.adopt_requalification(&c, "proof", &reg).unwrap();
        match case {
            "ledger" => {
                let mut v = versions();
                v["domain"]["revision"] = b.domain_snapshot(&c).unwrap()["revision"].clone();
                let result=b.submit(&wire("unknown-command-result","ReturnAllocation",json!({"allocationRef":r("w:MODEL:TEST_UNITS"),"amount":"100","finalityEvidenceRefs":[]}),{v["allocation"]=json!({"ref":r("w:MODEL:TEST_UNITS"),"revision":"0"});v}),&c,None).unwrap();
                assert_eq!(result["status"], "REJECTED");
            }
            "component" => {
                let mut source = source::SyntheticSource::open(&PathBuf::from(
                    &reg.components["source"].database,
                ))
                .unwrap();
                source.query_original("unseen-original").unwrap();
            }
            _ => {
                drop(b);
                b = Store::open(&dir.path().join("b.db")).unwrap();
                c.writer_generation = b.generation("t", "d").unwrap();
            }
        }
        let result = serving(&mut b, &c, "proof", "stale");
        assert_eq!(result["status"], "REJECTED", "{case}: {result}");
        assert_eq!(b.domain_snapshot(&c).unwrap()["mode"], "RECOVERY_ONLY");
    }
}
use std::path::PathBuf;

#[test]
fn qualification_expiry_blocks_new_children_without_releasing_original_tail() {
    let (_dir, mut b, mut c, reg, _) = fixture();
    b.adopt_requalification(&c, "proof", &reg).unwrap();
    assert_eq!(serving(&mut b, &c, "proof", "serve")["status"], "COMMITTED");
    c.now = "2026-10-29T01:00:00.000Z".into();
    let mut v = versions();
    v["domain"]["revision"] = b.domain_snapshot(&c).unwrap()["revision"].clone();
    v["parent"] = json!({"ref":r("w"),"revision":"0"});
    v["contract"] = json!({"ref":r("contract:w:0"),"revision":"0"});
    let command = wire(
        "expired-child",
        "AllocateChild",
        json!({"parentRef":r("w"),"childId":"child","kind":"TASK","contract":contract("10"),"resources":[{"dimension":"MODEL","unit":"TEST_UNITS","amount":"10"}],"narrowGrantRef":r("narrow")}),
        v,
    );
    let result = b
        .submit(
            &command,
            &with_approval(c.clone(), &command, "narrowGrantRef"),
            None,
        )
        .unwrap();
    assert_eq!(result["error"]["code"], "DOMAIN_EXECUTION_DENIED");
    assert_eq!(
        b.allocation_snapshot(&c, "w:MODEL:TEST_UNITS").unwrap()["outstanding"],
        "8"
    );
    assert_eq!(
        b.obligation_snapshot(&c, "owner:w").unwrap()["status"],
        "OPEN"
    );
}
