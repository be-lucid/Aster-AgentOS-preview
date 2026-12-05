//! Defensive unit regressions: no listeners, endpoint replacement, or load generation.
use agentos_kernel::{
    egress::SendGrant,
    federation_messages::hex,
    protocol::{canonical, hash_bytes},
    service_http::FixedHttp,
    shared_authority::{ClaimAuthority, ConditionalSource, SharedConfiguration},
    shared_protocol::{ClaimReceipt, SharedClaim, SharedIdentity, SharedPin, SignedFact, mapped_request},
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};

const NOW: &str = "2026-12-01T00:00:00.000Z";
const QUERY: &str = "service.query.1";

fn config(issuer: &str, seed: u8) -> SharedConfiguration {
    SharedConfiguration {
        issuer: issuer.into(), tenant: "t".into(), scope: "synthetic-procurement-v1".into(),
        account: "p3-test-account".into(), secret: [seed; 32],
    }
}
fn claim() -> SharedClaim {
    let parameters = json!({"organizationId":"org","requisitionId":"req","approvedBatchId":"batch",
        "supplierId":"supplier","lineItems":[{"itemId":"item","quantity":"1","unitPriceMinor":"8"}],
        "totalMinor":"8","currency":"TEST_CNY_FEN","expectedRequisitionRevision":"1"});
    let reference = |id| json!({"tenantId":"t","authorityDomain":"alpha","objectId":id});
    SharedClaim {
        identity: SharedIdentity {
            tenant: "t".into(), business_scope: "synthetic-procurement-v1".into(),
            source_account: "p3-test-account".into(),
            stable_business_identity: agentos_kernel::source::business_identity(&parameters).unwrap(),
            authorized_occurrence: "batch".into(),
        },
        action_ref: reference("action"), holder_domain: "alpha".into(),
        holder_installation: "a".repeat(32), holder_epoch: 1,
        semantic_digest: hash_bytes(&canonical(&parameters).unwrap()),
        parameters, owner_ref: reference("owner"),
    }
}
fn shared() -> (tempfile::TempDir, ClaimAuthority, ConditionalSource, SignedFact<ClaimReceipt>) {
    let dir = tempfile::tempdir_in(std::env::var_os("AGENTOS_STATE_ROOT").expect("protected state root required")).unwrap();
    let pending = SharedPin {
        issuer: "q".into(), installation_id: "".into(),
        public_key: hex(&SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes()),
    };
    let mut source = ConditionalSource::open(&dir.path().join("s.db"), config("s", 2), pending, true).unwrap();
    let mut q = ClaimAuthority::open(&dir.path().join("q.db"), config("q", 1), source.pin(), true).unwrap();
    source.enroll_q(q.pin()).unwrap();
    let spec = claim();
    source.register_fixture(&spec.identity, &spec.parameters).unwrap();
    let offer = q.acquire("alpha", "acquire", &spec, NOW, None).unwrap();
    let proof = source.install("admin", "install", &offer, None).unwrap();
    q.observe("verifier", "observe", &proof, NOW, None).unwrap();
    let permit = q.permit_for_installation("alpha", &"a".repeat(32), &offer.body.claim_id, NOW).unwrap();
    (dir, q, source, permit)
}
fn accept_original(source: &mut ConditionalSource, permit: &SignedFact<ClaimReceipt>) {
    let grant = SendGrant {
        tenant: "t".into(), domain: "alpha".into(), attempt_id: "original-attempt".into(),
        subject_id: "action".into(), purpose: "EXECUTE".into(), sender_fence: 1,
        mapped_request_digest: hash_bytes(&canonical(&mapped_request(&permit.body).unwrap()).unwrap()),
        not_after: permit.body.not_after.clone(),
    };
    source.accept_for_installation("alpha", &"a".repeat(32), "accept", permit, &grant, NOW, None).unwrap();
}

#[test]
fn same_domain_different_installation_cannot_query_a_claim() {
    let (_dir, q, _source, permit) = shared();
    let original = q.query_for_installation("alpha", &"a".repeat(32), &permit.body.claim_id, NOW).unwrap();
    assert_eq!(original.body.spec.holder_installation, "a".repeat(32));
    assert_eq!(original.body.spec.parameters["requisitionId"], "req");
    assert_eq!(q.query_for_installation("alpha", &"b".repeat(32), &permit.body.claim_id, NOW).unwrap_err(), "SHARED_CLAIM_NOT_VISIBLE");
    let again = q.query_for_installation("alpha", &"a".repeat(32), &permit.body.claim_id, NOW).unwrap();
    assert_eq!(again.digest, original.digest, "denied reads must not change the original claim");
}

#[test]
fn missing_installation_or_wrong_domain_cannot_query_a_known_claim() {
    let (_dir, q, _source, permit) = shared();
    for (domain, installation) in [("alpha", "".to_owned()), ("beta", "a".repeat(32))] {
        assert_eq!(q.query_for_installation(domain, &installation, &permit.body.claim_id, NOW).unwrap_err(), "SHARED_CLAIM_NOT_VISIBLE");
    }
}

#[test]
fn same_domain_different_installation_cannot_read_an_accepted_original() {
    let (_dir, _q, mut source, permit) = shared();
    accept_original(&mut source, &permit);
    let original = source.query_original_for_installation("alpha", &"a".repeat(32), "original-attempt").unwrap();
    assert_eq!(original["knowledge"], "POSSIBLE");
    assert_eq!(source.query_original_for_installation("alpha", &"b".repeat(32), "original-attempt").unwrap_err(), "SHARED_HOLDER_DENIED");
    assert_eq!(source.query_original_for_installation("alpha", &"a".repeat(32), "original-attempt").unwrap(), original);
}

#[test]
fn final_original_results_remain_scoped_to_the_holding_installation() {
    let (_dir, _q, mut source, permit) = shared();
    accept_original(&mut source, &permit);
    source.complete("executor", "complete", "original-attempt", None).unwrap();
    for (domain, installation) in [("alpha", "b".repeat(32)), ("alpha", String::new()), ("beta", "a".repeat(32))] {
        assert_eq!(source.query_original_for_installation(domain, &installation, "original-attempt").unwrap_err(), "SHARED_HOLDER_DENIED");
    }
    let original = source.query_original_for_installation("alpha", &"a".repeat(32), "original-attempt").unwrap();
    assert_eq!(original["knowledge"], "CONFIRMED");
    assert_eq!(original["sourceProof"]["body"]["finalCharge"], "8");
}

fn mapped() -> Value {
    json!({"origin":"http://127.0.0.1:1","credentialReference":{"objectId":"credential"},
        "account":"phase2-scripted","generation":"1","correlation":"original-business-correlation",
        "operation":QUERY,"businessKey":"original-effect","parametersDigest":"original-digest"})
}
fn source_value() -> Value {
    json!({"account":"phase2-scripted","generation":"1","clientCorrelation":"original-business-correlation",
        "knowledge":"NOT_FOUND","neverAccepted":false})
}
fn transport() -> FixedHttp {
    let key = SigningKey::from_bytes(&[71; 32]);
    FixedHttp::new_pinned("http://127.0.0.1:1".into(), "credential".into(), "c".repeat(64), hex(&key.verifying_key().to_bytes())).unwrap()
}
fn signed(source: Value, nonce: &str, operation: &str) -> Value {
    let mut envelope = json!({"source":source,"requestNonce":nonce,"operation":operation});
    let mut message = b"agentos-fixed-service-receipt/3\0".to_vec();
    message.extend(canonical(&envelope).unwrap());
    envelope["signature"] = hex(&SigningKey::from_bytes(&[71; 32]).sign(&message).to_bytes()).into();
    envelope
}

#[test]
fn a_valid_receipt_binds_the_current_nonce_operation_and_original_business_identity() {
    let nonce = "11".repeat(32);
    let receipt = signed(source_value(), &nonce, QUERY);
    let result = transport().verify_receipt(&receipt, &mapped(), &nonce, QUERY).unwrap();
    assert_eq!(result["knowledge"], "NOT_FOUND");
    assert_eq!(result["service"]["clientCorrelation"], mapped()["correlation"]);
    assert_eq!(result["businessKey"], "original-effect");
}

#[test]
fn an_authentic_old_receipt_cannot_answer_a_new_query_of_the_same_original() {
    let old_nonce = "11".repeat(32); let current_nonce = "22".repeat(32);
    let old = signed(source_value(), &old_nonce, QUERY);
    assert!(transport().verify_receipt(&old, &mapped(), &old_nonce, QUERY).is_ok(), "the fixture must be an authentic old receipt");
    assert!(transport().verify_receipt(&old, &mapped(), &current_nonce, QUERY).is_err(), "same correlation and signing key do not establish freshness");
}

#[test]
fn a_valid_signature_for_another_operation_cannot_answer_this_query() {
    let nonce = "33".repeat(32);
    let other = signed(source_value(), &nonce, "service.cancel.query.1");
    let mut other_mapping = mapped(); other_mapping["operation"] = "service.cancel.query.1".into();
    assert!(transport().verify_receipt(&other, &other_mapping, &nonce, "service.cancel.query.1").is_ok());
    assert!(transport().verify_receipt(&other, &mapped(), &nonce, QUERY).is_err());
}

#[test]
fn editing_nonce_or_operation_without_resigning_does_not_refresh_a_receipt() {
    let nonce = "44".repeat(32);
    let original = signed(source_value(), &nonce, QUERY);
    let mut edited_nonce = original.clone(); edited_nonce["requestNonce"] = "55".repeat(32).into();
    assert!(transport().verify_receipt(&edited_nonce, &mapped(), &"55".repeat(32), QUERY).is_err());
    let mut edited_operation = original; edited_operation["operation"] = "service.cancel.query.1".into();
    let mut other_mapping = mapped(); other_mapping["operation"] = "service.cancel.query.1".into();
    assert!(transport().verify_receipt(&edited_operation, &other_mapping, &nonce, "service.cancel.query.1").is_err());
}

#[test]
fn a_legacy_valid_source_only_signature_cannot_supply_unsigned_request_binding() {
    let nonce = "66".repeat(32); let source = source_value();
    let mut message = b"agentos-fixed-service-receipt/2\0".to_vec(); message.extend(canonical(&source).unwrap());
    let receipt = json!({"source":source,"requestNonce":nonce,"operation":QUERY,
        "signature":hex(&SigningKey::from_bytes(&[71; 32]).sign(&message).to_bytes())});
    assert!(transport().verify_receipt(&receipt, &mapped(), &nonce, QUERY).is_err());
}

#[test]
fn authority_registry_is_private_and_writable_backup_ancestors_are_rejected() {
    use agentos_kernel::private_storage;
    use std::process::Command;
    assert!(private_storage::registry().is_ok());
    let root=std::env::var_os("AGENTOS_STATE_ROOT").expect("test requires isolated protected state root");
    let bad=tempfile::tempdir_in(root).unwrap();
    assert!(private_storage::validate(bad.path()).is_ok());
    let status=Command::new("C:/Windows/System32/icacls.exe")
        .arg(bad.path()).args(["/grant", "*S-1-1-0:(OI)(CI)M"]).status().unwrap();
    assert!(status.success());
    assert!(private_storage::validate(bad.path()).is_err());
    let error=private_storage::backup_target(&bad.path().join("backup.db")).unwrap_err();
    assert_ne!(error,"INVALID_PATH", "fixture must reach the ACL check");
}

#[test]
fn backup_scope_rejects_remote_relative_and_escaping_paths_before_filesystem_access() {
    use agentos_kernel::private_storage::backup_target;
    for name in ["//external.invalid/share/backup.db","relative.db","D:/AgentOS-v4.0/../outside.db"] {
        assert_eq!(backup_target(std::path::Path::new(name)).unwrap_err(),"INVALID_PATH");
    }
}

#[test]
fn null_dacl_is_not_mistaken_for_an_empty_private_allow_list() {
    use std::process::{Command,Stdio};
    use std::os::windows::process::CommandExt;
    let fixture=tempfile::tempdir_in(std::env::var_os("AGENTOS_STATE_ROOT").expect("protected state root required")).unwrap();
    assert!(agentos_kernel::private_storage::validate(fixture.path()).is_ok());
    let script="$s=[IO.Directory]::GetAccessControl($env:TEST_NULL_DACL,[Security.AccessControl.AccessControlSections]::Access);$s.SetSecurityDescriptorSddlForm('D:NO_ACCESS_CONTROL',[Security.AccessControl.AccessControlSections]::Access);[IO.Directory]::SetAccessControl($env:TEST_NULL_DACL,$s)";
    let status=Command::new("C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe").args(["-NoProfile","-NonInteractive","-Command",script]).env("TEST_NULL_DACL",fixture.path()).stdin(Stdio::null()).creation_flags(0x08000000).status().unwrap();
    assert!(status.success());
    assert!(agentos_kernel::private_storage::validate(fixture.path()).is_err());
}

#[test] fn gateway_foreign_and_absent_claims_have_identical_invisible_result(){let(_dir,q,_source,permit)=shared();let foreign=q.query_for_installation("alpha",&"b".repeat(32),&permit.body.claim_id,NOW).unwrap_err();let absent=q.query_for_installation("alpha",&"b".repeat(32),"absent-fixture",NOW).unwrap_err();assert_eq!(foreign,absent);assert!(q.query(&permit.body.claim_id,NOW).is_ok());}
