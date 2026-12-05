use agentos_kernel::{
    egress::SendGrant,
    protocol::{canonical, hash_bytes},
    shared_authority::*,
    shared_protocol::*,
};
use serde_json::json;
fn config(id: &str, seed: u8) -> SharedConfiguration {
    SharedConfiguration {
        issuer: id.into(),
        tenant: "t".into(),
        scope: "synthetic-procurement-v1".into(),
        account: "p3-test-account".into(),
        secret: [seed; 32],
    }
}
fn parameters() -> serde_json::Value {
    json!({"organizationId":"org","requisitionId":"req","approvedBatchId":"batch","supplierId":"supplier","lineItems":[{"itemId":"item","quantity":"1","unitPriceMinor":"8"}],"totalMinor":"8","currency":"TEST_CNY_FEN","expectedRequisitionRevision":"1"})
}
fn spec(domain: &str) -> SharedClaim {
    let p = parameters();
    SharedClaim {
        identity: SharedIdentity {
            tenant: "t".into(),
            business_scope: "synthetic-procurement-v1".into(),
            source_account: "p3-test-account".into(),
            stable_business_identity: agentos_kernel::source::business_identity(&p).unwrap(),
            authorized_occurrence: "batch".into(),
        },
        action_ref: json!({"tenantId":"t","authorityDomain":domain,"objectId":"action"}),
        holder_domain: domain.into(),
        holder_installation: if domain == "alpha" {
            "a".repeat(32)
        } else {
            "b".repeat(32)
        },
        holder_epoch: 1,
        parameters: p.clone(),
        semantic_digest: hash_bytes(&canonical(&p).unwrap()),
        owner_ref: json!({"tenantId":"t","authorityDomain":domain,"objectId":"owner"}),
    }
}
fn fresh() -> (tempfile::TempDir, ClaimAuthority, ConditionalSource) {
    let dir = tempfile::tempdir().unwrap();
    let pending = SharedPin {
        issuer: "q".into(),
        installation_id: "".into(),
        public_key: agentos_kernel::federation_messages::hex(
            &ed25519_dalek::SigningKey::from_bytes(&[1; 32])
                .verifying_key()
                .to_bytes(),
        ),
    };
    let mut source =
        ConditionalSource::open(&dir.path().join("s.db"), config("s", 2), pending, true).unwrap();
    let q =
        ClaimAuthority::open(&dir.path().join("q.db"), config("q", 1), source.pin(), true).unwrap();
    source.enroll_q(q.pin()).unwrap();
    source
        .register_fixture(&spec("alpha").identity, &parameters())
        .unwrap();
    (dir, q, source)
}
const NOW: &str = "2026-11-02T00:00:00.000Z";
fn activate(
    q: &mut ClaimAuthority,
    s: &mut ConditionalSource,
    domain: &str,
) -> SignedFact<ClaimReceipt> {
    let offer = q
        .acquire(domain, "acquire", &spec(domain), NOW, None)
        .unwrap();
    assert_eq!(offer.body.phase, "INSTALLING");
    assert!(q.permit(&offer.body.claim_id, NOW).is_err());
    let installed = s.install("gate-admin", "install", &offer, None).unwrap();
    q.observe("source-verifier", "observe-install", &installed, NOW, None)
        .unwrap();
    q.permit(&offer.body.claim_id, NOW).unwrap()
}
fn grant(p: &ClaimReceipt) -> SendGrant {
    SendGrant {
        tenant: "t".into(),
        domain: p.spec.holder_domain.clone(),
        attempt_id: "attempt-original".into(),
        subject_id: "action".into(),
        purpose: "EXECUTE".into(),
        sender_fence: 1,
        mapped_request_digest: hash_bytes(&canonical(&mapped_request(p).unwrap()).unwrap()),
        not_after: "2026-11-02T00:00:05.000Z".into(),
    }
}
#[test]
fn both_domains_share_one_business_obligation_and_one_source_effect() {
    let (_dir, mut q, mut s) = fresh();
    assert_eq!(
        spec("alpha").identity.key().unwrap(),
        spec("beta").identity.key().unwrap()
    );
    let p = activate(&mut q, &mut s, "alpha");
    assert!(
        q.acquire("beta", "competing", &spec("beta"), NOW, None)
            .is_err()
    );
    let g = grant(&p.body);
    s.accept("alpha", "accept", &p, &g, NOW, None).unwrap();
    let effect = s
        .complete("source-executor", "complete", &g.attempt_id, None)
        .unwrap();
    assert_eq!(effect["knowledge"], "CONFIRMED");
    assert_eq!(
        effect,
        s.complete("source-executor", "complete", &g.attempt_id, None)
            .unwrap()
    );
    let proof = s
        .freeze("gate-admin", "freeze", &p.body.claim_id, None)
        .unwrap();
    q.observe("source-verifier", "observe-final", &proof, NOW, None)
        .unwrap();
    assert_eq!(
        q.close("owner", "close", &proof, NOW, None)
            .unwrap()
            .body
            .phase,
        "CONFIRMED_EFFECT"
    );
    assert!(
        q.acquire("beta", "another", &spec("beta"), NOW, None)
            .is_err()
    );
    assert_eq!(s.proof(&p.body.claim_id).unwrap().body.final_charge, 8);
}
#[test]
fn lost_gate_ack_never_gives_installing_a_send_permit() {
    let (_dir, mut q, mut s) = fresh();
    let offer = q
        .acquire("alpha", "acquire", &spec("alpha"), NOW, None)
        .unwrap();
    assert_eq!(
        s.install("gate-admin", "install", &offer, Some("after_commit"))
            .unwrap_err(),
        "INJECTED_AFTER_COMMIT"
    );
    assert!(q.permit(&offer.body.claim_id, NOW).is_err());
    let original = s.proof(&offer.body.claim_id).unwrap();
    q.observe("source-verifier", "observe", &original, NOW, None)
        .unwrap();
    assert_eq!(
        q.permit(&offer.body.claim_id, NOW).unwrap().body.phase,
        "ACTIVE"
    );
    assert_eq!(
        offer.body.claim_id,
        q.acquire("alpha", "new-request-same-spec", &spec("alpha"), NOW, None)
            .unwrap()
            .body
            .claim_id
    );
}
#[test]
fn accepted_late_effect_survives_freeze_and_blocks_release() {
    let (_dir, mut q, mut s) = fresh();
    let p = activate(&mut q, &mut s, "alpha");
    let g = grant(&p.body);
    s.accept("alpha", "accept", &p, &g, NOW, None).unwrap();
    let frozen = s
        .freeze("gate-admin", "freeze", &p.body.claim_id, None)
        .unwrap();
    assert!(!frozen.body.cost_final);
    assert_eq!(frozen.body.pending_invocations.len(), 1);
    q.observe("source-verifier", "observe-freeze", &frozen, NOW, None)
        .unwrap();
    assert!(q.close("owner", "premature", &frozen, NOW, None).is_err());
    assert!(s.accept("alpha", "old-sender", &p, &g, NOW, None).is_err());
    s.complete("source-executor", "late-complete", &g.attempt_id, None)
        .unwrap();
    let proof = s.proof(&p.body.claim_id).unwrap();
    assert_eq!(proof.body.effect_ids.len(), 1);
    assert_eq!(
        s.query_original(&g.attempt_id).unwrap()["knowledge"],
        "CONFIRMED"
    );
}
#[test]
fn no_effect_handoff_requires_frozen_complete_source_proof_and_new_fence() {
    let (_dir, mut q, mut s) = fresh();
    let old = activate(&mut q, &mut s, "alpha");
    let proof = s
        .freeze("gate-admin", "freeze", &old.body.claim_id, None)
        .unwrap();
    q.observe("source-verifier", "observe-freeze", &proof, NOW, None)
        .unwrap();
    assert_eq!(
        q.close("owner", "close", &proof, NOW, None)
            .unwrap()
            .body
            .phase,
        "RELEASED"
    );
    let next = q.acquire("beta", "next", &spec("beta"), NOW, None).unwrap();
    assert_eq!(next.body.fence, 2);
    let installed = s.install("gate-admin", "new-install", &next, None).unwrap();
    q.observe("source-verifier", "new-observe", &installed, NOW, None)
        .unwrap();
    assert!(
        s.accept("alpha", "old-sender", &old, &grant(&old.body), NOW, None)
            .is_err()
    );
}
#[test]
fn wrong_role_semantics_signature_and_missing_original_are_not_absence() {
    let (_dir, mut q, mut s) = fresh();
    assert!(
        q.acquire("beta", "forged-domain", &spec("alpha"), NOW, None)
            .is_err()
    );
    let p = activate(&mut q, &mut s, "alpha");
    let mut bad = grant(&p.body);
    bad.mapped_request_digest = "0".repeat(64);
    assert!(
        s.accept("alpha", "wrong-mapping", &p, &bad, NOW, None)
            .is_err()
    );
    assert!(
        s.accept("beta", "wrong-holder", &p, &grant(&p.body), NOW, None)
            .is_err()
    );
    let mut altered = p.clone();
    altered.body.phase = "HELD".into();
    assert!(
        s.accept(
            "alpha",
            "forged-signature",
            &altered,
            &grant(&p.body),
            NOW,
            None
        )
        .is_err()
    );
    let original = s.query_original("unknown-original").unwrap();
    assert_eq!(original["knowledge"], "NOT_FOUND");
    assert_eq!(original["futureReject"], false);
}
#[test]
fn both_independent_authorities_reopen_in_recovery_without_new_qualification() {
    let (dir, mut q, mut s) = fresh();
    let p = activate(&mut q, &mut s, "alpha");
    let qpin = q.pin();
    let spin = s.pin();
    drop(q);
    q = ClaimAuthority::open(
        &dir.path().join("q.db"),
        config("q", 1),
        spin.clone(),
        false,
    )
    .unwrap();
    assert!(q.permit(&p.body.claim_id, NOW).is_err());
    assert_eq!(
        q.query(&p.body.claim_id, NOW).unwrap().body.claim_id,
        p.body.claim_id
    );
    drop(s);
    s = ConditionalSource::open(&dir.path().join("s.db"), config("s", 2), qpin, false).unwrap();
    assert!(!s.proof(&p.body.claim_id).unwrap().body.cost_final);
    assert!(
        s.accept("alpha", "after-recovery", &p, &grant(&p.body), NOW, None)
            .is_err()
    );
}

#[test]
fn shared_scope_capacity_is_four_across_domains_and_clock_rollback_denies_send() {
    let (_dir, mut q, mut s) = fresh();
    for n in 0..5 {
        let mut spec = spec(if n % 2 == 0 { "alpha" } else { "beta" });
        spec.parameters["approvedBatchId"] = format!("batch-{n}").into();
        spec.identity.authorized_occurrence = format!("batch-{n}");
        spec.identity.stable_business_identity =
            agentos_kernel::source::business_identity(&spec.parameters).unwrap();
        spec.semantic_digest = hash_bytes(&canonical(&spec.parameters).unwrap());
        s.register_fixture(&spec.identity, &spec.parameters)
            .unwrap();
        let offered = q
            .acquire(
                &spec.holder_domain,
                &format!("acquire-{n}"),
                &spec,
                NOW,
                None,
            )
            .unwrap();
        let gate = s
            .install("gate-admin", &format!("install-{n}"), &offered, None)
            .unwrap();
        q.observe("source-verifier", &format!("observe-{n}"), &gate, NOW, None)
            .unwrap();
        let permit = q.permit(&offered.body.claim_id, NOW).unwrap();
        let mut g = grant(&permit.body);
        g.attempt_id = format!("original-{n}");
        let admitted = s.accept(
            &spec.holder_domain,
            &format!("accept-{n}"),
            &permit,
            &g,
            NOW,
            None,
        );
        if n < 4 {
            assert!(admitted.is_ok(), "{admitted:?}");
        } else {
            assert_eq!(admitted.unwrap_err(), "SHARED_CAPACITY_EXCEEDED");
        }
    }
    let old = spec("alpha");
    assert!(
        q.acquire("alpha", "rollback", &old, "2026-11-01T23:59:59.000Z", None)
            .is_err()
    );
    assert_eq!(
        q.acquire("alpha", "after-rollback", &old, NOW, None)
            .unwrap_err(),
        "SHARED_RECOVERY_ONLY"
    );
}
