mod support;
use agentos_kernel::*;
use support::*;

#[test]
fn active_work_capacity_preserves_original_allocations_and_refuses_the_next_work() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap_development("t", "d", "scope", "MODEL", "TEST_UNITS", 100)
        .unwrap();
    for index in 0..33 {
        let mut v = versions();
        v["resourceScope"] = serde_json::json!({"ref":r("scope"),"revision":index.to_string()});
        let grant_id = format!("g{index}");
        let work_id = format!("w{index}");
        let c = wire(
            &format!("grant-{index}"),
            "GrantRootResources",
            serde_json::json!({"grantId":grant_id,"resourceScopeRef":r("scope"),"beneficiaryRef":r("owner"),"resources":[{"dimension":"MODEL","unit":"TEST_UNITS","amount":"1"}],"purpose":"test-work","approvalRef":r("approval"),"expiresAt":"2026-10-30T00:00:00.000Z"}),
            v,
        );
        assert_eq!(
            b.submit(&c, &with_approval(context(&b), &c, "approvalRef"), None)
                .unwrap()["status"],
            "COMMITTED"
        );
        let c = wire(
            &format!("work-{index}"),
            "AcceptWork",
            serde_json::json!({"workId":work_id,"contract":contract("1"),"rootAllocationRefs":[r(&grant_id)],"inputRefs":[]}),
            versions(),
        );
        let result = b.submit(&c, &context(&b), None).unwrap();
        if index < 32 {
            assert_eq!(result["status"], "COMMITTED", "{result}");
        } else {
            assert_eq!(result["error"]["code"], "CAPACITY_EXCEEDED", "{result}");
        }
    }
    assert!(
        b.allocation_snapshot(&context(&b), "w32:MODEL:TEST_UNITS")
            .is_err()
    );
    assert_eq!(
        b.allocation_snapshot(&context(&b), "w0:MODEL:TEST_UNITS")
            .unwrap()["approved"],
        "1"
    );
}

#[test]
fn child_contract_cannot_expand_its_delegation_or_exploration_authority() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap_development("t", "d", "scope", "MODEL", "TEST_UNITS", 100)
        .unwrap();
    grant(&mut b, "grant", "g", "0");
    accept(&mut b, "accept", "w", "g");
    for (index, field, value) in [
        (
            0,
            "delegationScope",
            serde_json::json!({"allowedPrincipals":[r("owner"),r("foreign")],"maxDepth":"2","maxChildren":"1"}),
        ),
        (
            1,
            "delegationScope",
            serde_json::json!({"allowedPrincipals":[r("owner")],"maxDepth":"3","maxChildren":"1"}),
        ),
        (
            2,
            "adaptiveBounds",
            serde_json::json!({"maxCandidates":"5","maxNoProgressRounds":"2","maxChildDepth":"2","maxChildren":"1"}),
        ),
    ] {
        let mut co = contract("10");
        co[field] = value;
        let mut v = versions();
        v["parent"] = serde_json::json!({"ref":r("w"),"revision":"0"});
        v["contract"] = serde_json::json!({"ref":r("contract:w:0"),"revision":"0"});
        let c = wire(
            &format!("expanded-{index}"),
            "AllocateChild",
            serde_json::json!({"parentRef":r("w"),"childId":"child","kind":"TASK","contract":co,"resources":[{"dimension":"MODEL","unit":"TEST_UNITS","amount":"10"}],"narrowGrantRef":r("narrow")}),
            v,
        );
        let result = b
            .submit(&c, &with_approval(context(&b), &c, "narrowGrantRef"), None)
            .unwrap();
        assert_eq!(result["error"]["code"], "DENIED", "{result}");
    }
    assert_eq!(
        b.allocation_snapshot(&context(&b), "w:MODEL:TEST_UNITS")
            .unwrap()["childNet"],
        "0"
    );
}

#[test]
fn committed_versions_cover_all_touched_aggregates_and_rejection_leaks_no_changes() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap_development("t", "d", "scope", "MODEL", "TEST_UNITS", 100)
        .unwrap();
    let granted = grant(&mut b, "grant", "g", "0");
    assert_eq!(
        granted["resultingVersions"]["version.resourceScope:scope:MODEL:TEST_UNITS"]["revision"],
        "1"
    );
    assert_eq!(
        granted["resultingVersions"]["version.rootGrant:g:MODEL:TEST_UNITS"]["revision"],
        "0"
    );
    let accepted = accept(&mut b, "accept", "w", "g");
    assert_eq!(
        accepted["resultingVersions"]["version.work:w"]["revision"],
        "0"
    );
    assert_eq!(
        accepted["resultingVersions"]["version.rootGrant:g:MODEL:TEST_UNITS"]["revision"],
        "1"
    );
    let before = b
        .allocation_snapshot(&context(&b), "w:MODEL:TEST_UNITS")
        .unwrap();
    let failed = child(&mut b, "invalid-child", "large", "51", "0");
    assert_eq!(failed["status"], "REJECTED");
    assert_eq!(failed["resultingVersions"], serde_json::json!({}));
    assert_eq!(
        b.allocation_snapshot(&context(&b), "w:MODEL:TEST_UNITS")
            .unwrap(),
        before
    );
    let child_result = child(&mut b, "child", "child", "10", "0");
    assert_eq!(child_result["status"], "COMMITTED", "{child_result}");
    let entries = child_result["resultingVersions"].as_object().unwrap();
    for (object, version) in [
        ("w", "1"),
        ("child", "0"),
        ("w:MODEL:TEST_UNITS", "1"),
        ("child:MODEL:TEST_UNITS", "0"),
        ("owner:child", "0"),
        ("contract:child:0", "0"),
    ] {
        assert!(
            entries
                .values()
                .any(|x| x["ref"]["objectId"] == object && x["revision"] == version),
            "missing {object}/{version}: {entries:?}"
        );
    }
    assert_eq!(grant(&mut b, "grant", "g", "0"), granted);
}

#[test]
fn closing_requires_an_exact_authorized_basis_and_persists_its_decision() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap_development("t", "d", "scope", "MODEL", "TEST_UNITS", 100)
        .unwrap();
    grant(&mut b, "grant", "g", "0");
    accept(&mut b, "accept", "w", "g");
    let mut v = versions();
    v["work"] = serde_json::json!({"ref":r("w"),"revision":"0"});
    let begin = wire(
        "begin",
        "CloseWork",
        serde_json::json!({"workRef":r("w"),"phase":"BEGIN","basisRefs":[],"unresolvedDispositionRefs":[]}),
        v.clone(),
    );
    assert_eq!(
        b.submit(&begin, &context(&b), None).unwrap()["status"],
        "COMMITTED"
    );
    v["work"]["revision"] = "1".into();
    let payload = serde_json::json!({"workRef":r("w"),"phase":"FINALIZE","basisRefs":[r("termination-decision")],"unresolvedDispositionRefs":[]});
    let denied = b
        .submit(
            &wire("no-proof", "CloseWork", payload.clone(), v.clone()),
            &context(&b),
            None,
        )
        .unwrap();
    assert_eq!(denied["error"]["code"], "EVIDENCE_REQUIRED", "{denied}");
    let mut c = context(&b);
    c.verified_evidence.insert("termination-decision".into());
    c.approved_payloads.insert(
        "termination-decision".into(),
        protocol::hash_bytes(&canonical(&payload).unwrap()),
    );
    let command = wire("finalize", "CloseWork", payload, v);
    let closed = b.submit(&command, &c, None).unwrap();
    assert_eq!(closed["result"]["commitment"], "CLOSED", "{closed}");
    assert_eq!(
        b.obligation_snapshot(&c, "owner:w").unwrap()["status"],
        "RESOLVED"
    );
    assert_eq!(b.submit(&command, &c, None).unwrap(), closed);
}

#[test]
fn root_grant_cannot_back_two_works_and_rejection_rolls_back_partial_creation() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap_development("t", "d", "scope", "MODEL", "TEST_UNITS", 100)
        .unwrap();
    assert_eq!(
        grant(&mut b, "grant-request", "g", "0")["status"],
        "COMMITTED"
    );
    assert_eq!(accept(&mut b, "accept-w", "w", "g")["status"], "COMMITTED");
    assert_eq!(
        accept(&mut b, "accept-other", "other", "g")["error"]["code"],
        "CONFLICT_HELD"
    );
    assert!(
        b.allocation_snapshot(&context(&b), "other:MODEL:TEST_UNITS")
            .is_err()
    );
    assert_eq!(
        b.allocation_snapshot(&context(&b), "w:MODEL:TEST_UNITS")
            .unwrap()["approved"],
        "50"
    );
}

#[test]
fn child_limit_and_overallocation_are_enforced_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap_development("t", "d", "scope", "MODEL", "TEST_UNITS", 100)
        .unwrap();
    grant(&mut b, "grant-request", "g", "0");
    accept(&mut b, "accept-w", "w", "g");
    assert_eq!(
        child(&mut b, "too-big", "large", "51", "0")["error"]["code"],
        "QUOTA_EXCEEDED"
    );
    assert_eq!(
        child(&mut b, "child-1", "child", "10", "0")["status"],
        "COMMITTED"
    );
    assert_eq!(
        b.allocation_snapshot(&context(&b), "w:MODEL:TEST_UNITS")
            .unwrap()["childNet"],
        "10"
    );
    assert_eq!(
        child(&mut b, "child-2", "second", "10", "1")["error"]["code"],
        "QUOTA_EXCEEDED"
    );
    assert!(
        b.allocation_snapshot(&context(&b), "second:MODEL:TEST_UNITS")
            .is_err()
    );
}

#[test]
fn storage_engine_is_locked_to_fixed_wal_build() {
    let dir = tempfile::tempdir().unwrap();
    let b = Store::open(&dir.path().join("b.db")).unwrap();
    let identity = b.storage_identity().unwrap();
    assert_eq!(identity["journalMode"], "wal");
    assert_eq!(identity["synchronous"], 2);
    assert!(identity["sourceId"].as_str().unwrap().len() > 40);
}

#[test]
fn root_unused_resources_return_to_source_once_without_reopening_the_grant() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap_development("t", "d", "scope", "MODEL", "TEST_UNITS", 100)
        .unwrap();
    grant(&mut b, "grant-request", "g", "0");
    accept(&mut b, "accept-w", "w", "g");
    let mut v = versions();
    v["allocation"] = serde_json::json!({"ref":r("w:MODEL:TEST_UNITS"),"revision":"0"});
    let c = wire(
        "return-root",
        "ReturnAllocation",
        serde_json::json!({"allocationRef":r("w:MODEL:TEST_UNITS"),"amount":"20","finalityEvidenceRefs":[]}),
        v,
    );
    let result = b.submit(&c, &context(&b), None).unwrap();
    assert_eq!(result["status"], "COMMITTED", "{result}");
    assert_eq!(b.submit(&c, &context(&b), None).unwrap(), result);
    assert_eq!(
        b.allocation_snapshot(&context(&b), "w:MODEL:TEST_UNITS")
            .unwrap()["approved"],
        "30"
    );
    assert_eq!(
        accept(&mut b, "cannot-reopen", "other", "g")["error"]["code"],
        "CONFLICT_HELD"
    );
    let mut v = versions();
    v["resourceScope"] = serde_json::json!({"ref":r("scope"),"revision":"2"});
    let c = wire(
        "new-grant",
        "GrantRootResources",
        serde_json::json!({"grantId":"new-grant","resourceScopeRef":r("scope"),"beneficiaryRef":r("owner"),"resources":[{"dimension":"MODEL","unit":"TEST_UNITS","amount":"65"}],
        "purpose":"test-work","approvalRef":r("approval"),"expiresAt":"2026-10-30T00:00:00.000Z"}),
        v,
    );
    assert_eq!(
        b.submit(&c, &with_approval(context(&b), &c, "approvalRef"), None)
            .unwrap()["status"],
        "COMMITTED"
    );
}

#[test]
fn unrelated_actor_cannot_transfer_obligation_using_a_receiver_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap_development("t", "d", "scope", "MODEL", "TEST_UNITS", 100)
        .unwrap();
    grant(&mut b, "g-request", "g", "0");
    accept(&mut b, "accept", "w", "g");
    let mut ctx = context(&b);
    ctx.principal = "unrelated".into();
    ctx.permissions.insert("obligation.transfer".into());
    ctx.active_principals.insert("new-owner".into());
    ctx.verified_evidence.insert("receiver-acceptance".into());
    ctx.accepted_transfers.insert(
        "receiver-acceptance".into(),
        TransferAcceptance {
            receiver: "new-owner".into(),
            obligation_id: "owner:w".into(),
            obligation_revision: 0,
            not_after: "2026-10-30T00:00:00.000Z".into(),
            scope_permitted: true,
        },
    );
    let mut v = versions();
    v["obligation"] = serde_json::json!({"ref":r("owner:w"),"revision":"0"});
    let c = wire(
        "transfer",
        "TransferObligation",
        serde_json::json!({"obligationRef":r("owner:w"),"receiverAcceptanceRef":r("receiver-acceptance")}),
        v,
    );
    let result = b.submit(&c, &ctx, None).unwrap();
    assert_eq!(result["error"]["code"], "DENIED");
}

#[test]
fn obligation_handoff_binds_the_exact_revision_and_keeps_a_live_owner() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap_development("t", "d", "scope", "MODEL", "TEST_UNITS", 100)
        .unwrap();
    grant(&mut b, "grant", "g", "0");
    accept(&mut b, "accept", "w", "g");
    let mut ctx = context(&b);
    ctx.principal = "owner".into();
    ctx.permissions.insert("obligation.transfer".into());
    ctx.active_principals.insert("new-owner".into());
    ctx.verified_evidence.insert("accepted".into());
    ctx.accepted_transfers.insert(
        "accepted".into(),
        TransferAcceptance {
            receiver: "new-owner".into(),
            obligation_id: "owner:w".into(),
            obligation_revision: 0,
            not_after: "2026-10-30T00:00:00.000Z".into(),
            scope_permitted: true,
        },
    );
    let mut v = versions();
    v["obligation"] = serde_json::json!({"ref":r("owner:w"),"revision":"0"});
    let c = wire(
        "transfer",
        "TransferObligation",
        serde_json::json!({"obligationRef":r("owner:w"),"receiverAcceptanceRef":r("accepted")}),
        v.clone(),
    );
    assert_eq!(b.submit(&c, &ctx, None).unwrap()["status"], "COMMITTED");
    assert_eq!(
        b.obligation_snapshot(&ctx, "owner:w").unwrap(),
        serde_json::json!({"owner":"new-owner","revision":"1","status":"OPEN"})
    );
    ctx.principal = "new-owner".into();
    v["obligation"]["revision"] = "1".into();
    let c = wire(
        "reuse-old-acceptance",
        "TransferObligation",
        serde_json::json!({"obligationRef":r("owner:w"),"receiverAcceptanceRef":r("accepted")}),
        v,
    );
    assert_eq!(b.submit(&c, &ctx, None).unwrap()["error"]["code"], "DENIED");
    assert_eq!(
        b.obligation_snapshot(&ctx, "owner:w").unwrap()["owner"],
        "new-owner"
    );
}
