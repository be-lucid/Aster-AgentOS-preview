mod support;
use agentos_kernel::*;
use serde_json::{Value, json};
use support::*;
fn actor(b: &Store, name: &str) -> VerifiedContext {
    let mut c = context(b);
    c.principal = name.into();
    c.logical_client = format!("web-{name}");
    c.active_principals = ["owner", "approver", "reviewer", "acceptor"]
        .map(str::to_owned)
        .into();
    c.permissions.extend("identity.register input.publish input.capture work.participate input.share input.correct workbench.read human.open human.claim human.decide evidence.append criteria.evaluate delivery.accept artifact.read.all work.read.all input.read.all work.close".split_whitespace().map(str::to_owned));
    match name {
        "approver" => {
            c.permissions.insert("role.approver".into());
        }
        "reviewer" => {
            c.permissions.insert("role.evaluator".into());
        }
        "acceptor" => {
            c.permissions.insert("role.acceptor".into());
        }
        _ => (),
    };
    c
}
fn artifact() -> Value {
    json!({"ref":r("report"),"digest":{"kind":"ARTIFACT_CONTENT","schemaVersion":"1","algorithm":"SHA-256","hex":"c".repeat(64)},"sizeBytes":"20","storageVersion":"v1","mediaType":"text/plain"})
}
fn witness(c: &mut VerifiedContext) {
    c.artifact_witnesses.insert(
        "report".into(),
        json!({"artifactRef":artifact(),"available":true,"purpose":"test-work","workRef":r("w")}),
    );
}
fn prepared() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap_development("t", "d", "scope", "MODEL", "TEST_UNITS", 100)
        .unwrap();
    grant(&mut b, "grant", "g", "0");
    for name in ["owner", "approver", "reviewer", "acceptor"] {
        b.register_runtime_principal(&actor(&b, "owner"), name, "HUMAN")
            .unwrap();
    }
    let mut co = contract("50");
    co["criteria"] = json!([{"criterionId":"report-present","revision":"0","targetType":"WORK","witnessTypes":["ARTIFACT","SELF_ASSESSMENT"],"allowedSources":[r("owner")],"rule":{"kind":"ARTIFACT_AVAILABLE","mediaType":"text/plain","maxBytes":"1024"},"decisionRole":"acceptor","separationRule":"DISTINCT_FROM_REQUESTER","validWindow":{"notBefore":"2026-10-28T00:00:00.000Z","notAfter":"2026-10-30T00:00:00.000Z"},"partialRule":"REJECT","disputeRule":"BLOCK_ACCEPTANCE"}]);
    co["closeRules"]["requireAcceptedDelivery"] = true.into();
    let response = b
        .submit(
            &wire(
                "accept",
                "AcceptWork",
                json!({"workId":"w","contract":co,"rootAllocationRefs":[r("g")],"inputRefs":[]}),
                versions(),
            ),
            &actor(&b, "owner"),
            None,
        )
        .unwrap();
    assert_eq!(response["status"], "COMMITTED", "{response}");
    let mut c = actor(&b, "owner");
    witness(&mut c);
    b.publish_product_artifact(&c, &artifact(), "test-work")
        .unwrap();
    (dir, b)
}
fn call(b: &mut Store, actor_name: &str, req: &str, kind: &str, p: Value, entries: Value) -> Value {
    let mut c = actor(b, actor_name);
    witness(&mut c);
    b.submit(&wire(req, kind, p, entries), &c, None).unwrap()
}
fn work_v() -> Value {
    let mut v = versions();
    v["work"] = json!({"ref":r("w"),"revision":"0"});
    v["contract"] = json!({"ref":r("contract:w:0"),"revision":"0"});
    v
}
fn evidence(b: &mut Store, kind: &str, req: &str) -> Value {
    call(
        b,
        "owner",
        req,
        "AppendEvidence",
        json!({"type":kind,"subjectRefs":[r("w")],"sourceRef":r("owner"),"sourceRevision":"1","observedAt":"2026-10-29T00:00:00.000Z","artifactRef":artifact(),"purpose":"test-work"}),
        versions(),
    )
}
#[test]
fn input_dedup_route_correction_preserves_history_and_ambiguous_input_is_not_auto_routed() {
    let (dir, mut b) = prepared();
    let p = json!({"channelInstance":"browser-owner","sourceEventId":"event-1","bodyRef":artifact(),"attachmentRefs":[],"candidateWorkRefs":[r("w"),r("other")]});
    let captured = call(
        &mut b,
        "owner",
        "capture",
        "CaptureInput",
        p.clone(),
        versions(),
    );
    assert_eq!(
        captured["result"]["routingState"], "NEEDS_CLARIFICATION",
        "{captured}"
    );
    assert_eq!(
        call(
            &mut b,
            "owner",
            "same-event",
            "CaptureInput",
            p.clone(),
            versions()
        )["result"],
        captured["result"]
    );
    let mut changed = p;
    changed["candidateWorkRefs"] = json!([]);
    assert_eq!(
        call(
            &mut b,
            "owner",
            "changed-event",
            "CaptureInput",
            changed,
            versions()
        )["error"]["code"],
        "DISPUTED"
    );
    let input = captured["result"]["inputRef"].clone();
    let mut v = versions();
    v["input"] = json!({"ref":input,"revision":"0"});
    v["work"] = json!({"ref":r("w"),"revision":"0"});
    let routed = call(
        &mut b,
        "owner",
        "route",
        "RouteInput",
        json!({"inputRef":input,"targetWorkRef":r("w"),"routeBasis":"explicit user target"}),
        v,
    );
    assert_eq!(routed["status"], "COMMITTED", "{routed}");
    let route = routed["result"]["routeRef"].clone();
    let mut v = versions();
    v["route"] = json!({"ref":route,"revision":"1"});
    let corrected = call(
        &mut b,
        "owner",
        "correct",
        "CorrectRoute",
        json!({"routeRef":route,"reason":"wrong target; clarify before re-routing"}),
        v,
    );
    assert_eq!(corrected["status"], "COMMITTED", "{corrected}");
    let read = rusqlite::Connection::open(dir.path().join("b.db")).unwrap();
    assert_eq!(
        read.query_row("SELECT count(*) FROM input_routes", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        2
    );
    assert_eq!(
        read.query_row("SELECT count(*) FROM input_corrections", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert!(read.execute("DELETE FROM input_routes", []).is_err());
}
#[test]
fn self_assessment_and_native_completion_cannot_replace_evidence_or_acceptance() {
    let (_dir, mut b) = prepared();
    let e = evidence(&mut b, "SELF_ASSESSMENT", "self-score");
    assert_eq!(e["status"], "COMMITTED", "{e}");
    let evaluated = call(
        &mut b,
        "reviewer",
        "evaluate-self",
        "EvaluateCriteria",
        json!({"workRef":r("w"),"criteriaRevision":"0","evidenceRefs":[e["result"]["evidenceRef"]],"evaluatorRef":r("reviewer")}),
        work_v(),
    );
    assert_eq!(
        evaluated["result"]["gaps"],
        json!(["report-present"]),
        "{evaluated}"
    );
    let rejected = call(
        &mut b,
        "acceptor",
        "no-human",
        "RecordAcceptance",
        json!({"workRef":r("w"),"criteriaRevision":"0","evaluationRef":evaluated["result"]["evaluationRef"],"decision":"ACCEPTED","basisRefs":[]}),
        work_v(),
    );
    assert_eq!(rejected["error"]["code"], "EVIDENCE_REQUIRED");
}
#[test]
fn exact_human_claim_and_current_evidence_are_required_for_separate_acceptance() {
    let (_dir, mut b) = prepared();
    let e = evidence(&mut b, "ARTIFACT", "report-evidence");
    assert_eq!(e["status"], "COMMITTED", "{e}");
    let evaluated = call(
        &mut b,
        "reviewer",
        "evaluate",
        "EvaluateCriteria",
        json!({"workRef":r("w"),"criteriaRevision":"0","evidenceRefs":[e["result"]["evidenceRef"]],"evaluatorRef":r("reviewer")}),
        work_v(),
    );
    assert_eq!(evaluated["result"]["gaps"], json!([]), "{evaluated}");
    let opened=b.open_human_work(&actor(&b,"owner"),&json!({"workRef":r("w"),"questionType":"ACCEPT_DELIVERY","subject":{"workRef":r("w"),"evaluationRef":evaluated["result"]["evaluationRef"],"criteriaRevision":"0"},"notAfter":"2026-10-29T00:01:00.000Z"})).unwrap();
    let human = opened["humanWorkRef"].clone();
    let mut v = versions();
    v["humanWork"] = json!({"ref":human,"revision":"0"});
    assert_eq!(
        call(
            &mut b,
            "owner",
            "self-claim",
            "ClaimHumanWork",
            json!({"humanWorkRef":human,"claimantRef":r("owner")}),
            v.clone()
        )["error"]["code"],
        "DENIED"
    );
    let claimed = call(
        &mut b,
        "acceptor",
        "claim",
        "ClaimHumanWork",
        json!({"humanWorkRef":human,"claimantRef":r("acceptor")}),
        v.clone(),
    );
    assert_eq!(claimed["result"]["claimRevision"], "1", "{claimed}");
    v["humanWork"]["revision"] = "1".into();
    v["contract"] = json!({"ref":r("contract:w:0"),"revision":"0"});
    let mut p = json!({"humanWorkRef":human,"claimRevision":"1","decision":"ACCEPT","subjectDigest":opened["subjectDigest"],"basisRefs":[evaluated["result"]["evaluationRef"]]});
    let good = p.clone();
    p["subjectDigest"]["hex"] = "d".repeat(64).into();
    assert_eq!(
        call(
            &mut b,
            "acceptor",
            "wrong-subject",
            "HumanDecide",
            p,
            v.clone()
        )["error"]["code"],
        "VERSION_CONFLICT"
    );
    let decision = call(&mut b, "acceptor", "decision", "HumanDecide", good, v);
    assert_eq!(decision["status"], "COMMITTED", "{decision}");
    let accepted = call(
        &mut b,
        "acceptor",
        "accept-delivery",
        "RecordAcceptance",
        json!({"workRef":r("w"),"criteriaRevision":"0","evaluationRef":evaluated["result"]["evaluationRef"],"decision":"ACCEPTED","basisRefs":[decision["result"]["decisionRef"]]}),
        work_v(),
    );
    assert_eq!(accepted["status"], "COMMITTED", "{accepted}");
    let began = call(
        &mut b,
        "owner",
        "begin-close",
        "CloseWork",
        json!({"workRef":r("w"),"phase":"BEGIN","basisRefs":[],"unresolvedDispositionRefs":[]}),
        json!({"domain":{"ref":r("d"),"revision":"0"},"work":{"ref":r("w"),"revision":"0"}}),
    );
    assert_eq!(began["status"], "COMMITTED", "{began}");
    let payload = json!({"workRef":r("w"),"phase":"FINALIZE","basisRefs":[accepted["result"]["acceptanceRef"]],"unresolvedDispositionRefs":[]});
    let mut v = versions();
    v["work"] = json!({"ref":r("w"),"revision":"1"});
    let mut c = actor(&b, "owner");
    witness(&mut c);
    c.artifact_witnesses.get_mut("report").unwrap()["available"] = false.into();
    let missing = b
        .submit(
            &wire("missing-close", "CloseWork", payload.clone(), v.clone()),
            &c,
            None,
        )
        .unwrap();
    assert_eq!(missing["error"]["code"], "EVIDENCE_REQUIRED");
    let closed = call(&mut b, "owner", "close", "CloseWork", payload, v);
    assert_eq!(closed["result"]["commitment"], "CLOSED", "{closed}");
}

fn evaluated(b: &mut Store, name: &str) -> Value {
    let e = evidence(b, "ARTIFACT", &format!("e-{name}"));
    call(
        b,
        "reviewer",
        name,
        "EvaluateCriteria",
        json!({"workRef":r("w"),"criteriaRevision":"0","evidenceRefs":[e["result"]["evidenceRef"]],"evaluatorRef":r("reviewer")}),
        work_v(),
    )
}
fn question(b: &mut Store, e: &Value) -> Value {
    let mut c = actor(b, "owner");
    witness(&mut c);
    b.open_human_work(&c,&json!({"workRef":r("w"),"questionType":"ACCEPT_DELIVERY","subject":{"workRef":r("w"),"evaluationRef":e["result"]["evaluationRef"],"criteriaRevision":"0"},"notAfter":"2026-10-29T00:01:00.000Z"})).unwrap()
}
#[test]
fn expired_claim_stale_version_and_evaluator_self_acceptance_fail_closed() {
    let (_d, mut b) = prepared();
    let e = evaluated(&mut b, "evaluation");
    let q = question(&mut b, &e);
    let h = q["humanWorkRef"].clone();
    let v = json!({"domain":{"ref":r("d"),"revision":"0"},"humanWork":{"ref":h,"revision":"0"}});
    let p = json!({"humanWorkRef":h,"claimantRef":r("acceptor")});
    let mut c = actor(&b, "acceptor");
    c.now = "2026-10-29T00:02:00.000Z".into();
    assert_eq!(
        b.submit(
            &wire("expired", "ClaimHumanWork", p.clone(), v.clone()),
            &c,
            None
        )
        .unwrap()["error"]["code"],
        "DENIED"
    );
    // Expired attempt advances the clock; use the same current clock for a new live question in another authority.
    let (_d, mut b) = prepared();
    let e = evaluated(&mut b, "evaluation");
    let q = question(&mut b, &e);
    let h = q["humanWorkRef"].clone();
    assert_eq!(
        call(
            &mut b,
            "acceptor",
            "claim",
            "ClaimHumanWork",
            p.clone(),
            v.clone()
        )["status"],
        "COMMITTED"
    );
    assert_eq!(
        call(&mut b, "acceptor", "stale", "ClaimHumanWork", p, v.clone())["error"]["code"],
        "VERSION_CONFLICT"
    );
    let mut reviewer = actor(&b, "reviewer");
    reviewer.permissions.insert("role.acceptor".into());
    let mut v = v;
    v["humanWork"]["revision"] = "1".into();
    v["contract"] = json!({"ref":r("contract:w:0"),"revision":"0"});
    let p = json!({"humanWorkRef":h,"claimRevision":"1","decision":"ACCEPT","subjectDigest":q["subjectDigest"],"basisRefs":[]});
    assert_eq!(
        b.submit(
            &wire("foreign-claimant", "HumanDecide", p, v),
            &reviewer,
            None
        )
        .unwrap()["error"]["code"],
        "VERSION_CONFLICT"
    );
}
#[test]
fn conflicting_source_revision_invalidates_current_evaluation_and_keeps_history() {
    let (d, mut b) = prepared();
    let e = evaluated(&mut b, "evaluate");
    assert_eq!(e["result"]["gaps"], json!([]));
    let disputed = call(
        &mut b,
        "owner",
        "changed-source",
        "AppendEvidence",
        json!({"type":"SELF_ASSESSMENT","subjectRefs":[r("w")],"sourceRef":r("owner"),"sourceRevision":"1","observedAt":"2026-10-29T00:00:00.000Z","artifactRef":artifact(),"purpose":"test-work"}),
        versions(),
    );
    assert_eq!(disputed["result"]["validation"], "DISPUTED");
    let mut c = actor(&b, "reviewer");
    witness(&mut c);
    let view = b.workbench_snapshot(&c).unwrap();
    assert_eq!(
        view["works"][0]["currentEvaluation"]["gaps"],
        json!(["report-present"])
    );
    assert_eq!(
        view["works"][0]["evaluations"][0]["body"]["gaps"],
        json!([])
    );
    let db = rusqlite::Connection::open(d.path().join("b.db")).unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM evidence", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        2
    );
}
#[test]
fn current_view_rechecks_content_and_installation_is_stable() {
    let (_d, mut b) = prepared();
    evaluated(&mut b, "evaluate");
    let mut c = actor(&b, "owner");
    witness(&mut c);
    let before = b.workbench_snapshot(&c).unwrap();
    c.artifact_witnesses.get_mut("report").unwrap()["available"] = false.into();
    let after = b.workbench_snapshot(&c).unwrap();
    assert_eq!(before["installationId"], after["installationId"]);
    assert!(before["installationId"].as_str().is_some());
    assert_eq!(
        after["works"][0]["currentEvaluation"]["gaps"],
        json!(["report-present"])
    );
    assert_eq!(after["works"][0]["currentlyAccepted"], false);
}
#[test]
fn foreign_or_missing_evaluation_cannot_be_queued_as_acceptance() {
    let (_d, mut b) = prepared();
    let mut c = actor(&b, "owner");
    witness(&mut c);
    assert!(b.open_human_work(&c,&json!({"workRef":r("w"),"questionType":"ACCEPT_DELIVERY","subject":{"workRef":r("w"),"evaluationRef":r("invented"),"criteriaRevision":"0"},"notAfter":"2026-10-29T00:01:00.000Z"})).is_err());
}

#[test]
fn cold_authority_allows_original_views_but_denies_new_product_primitives() {
    let (d, mut b) = prepared();
    let e = evaluated(&mut b, "evaluate");
    let q = question(&mut b, &e);
    drop(b);
    let mut b = Store::open(&d.path().join("b.db")).unwrap();
    let mut c = actor(&b, "owner");
    witness(&mut c);
    assert!(b.workbench_snapshot(&c).is_ok());
    assert_eq!(
        b.publish_product_artifact(&c, &artifact(), "test-work")
            .unwrap_err(),
        "DOMAIN_NOT_SERVING"
    );
    let err=b.open_human_work(&c,&json!({"workRef":r("w"),"questionType":"ACCEPT_DELIVERY","subject":{"workRef":r("w"),"evaluationRef":e["result"]["evaluationRef"],"criteriaRevision":"0"},"notAfter":"2026-10-29T00:01:00.000Z"})).unwrap_err();
    assert_eq!(err, "DOMAIN_NOT_SERVING");
    assert!(!q["humanWorkRef"].is_null());
}

// Review round 1: function permission and read access do not grant another Work's write authority.
fn round1_foreign_write_is_denied(kind: &str, payload: Value, entries: Value) {
    let (d, mut b) = prepared();
    let config = d.path().join("round1-credentials.json");
    std::fs::write(&config, canonical(&json!({"tenant":"t","domain":"d","credentials":[{"token_hash":protocol::hash_bytes(b"round1-other"),"principal":"other","logical_client":"other-client","audience":"agentos-local-host/1","not_after":"2026-10-30T00:00:00.000Z","permissions":["workbench.read","work.read.all","plan.edit","work.close","resource.return"],"methods":["submit","workbench"],"witnesses":[]}]})).unwrap()).unwrap();
    let db = rusqlite::Connection::open(d.path().join("b.db")).unwrap();
    let business = |db: &rusqlite::Connection| -> (i64, String, i64) {
        (
            db.query_row(
                "SELECT revision FROM work_items WHERE work_id='w'",
                [],
                |r| r.get(0),
            )
            .unwrap(),
            db.query_row(
                "SELECT commitment FROM work_items WHERE work_id='w'",
                [],
                |r| r.get(0),
            )
            .unwrap(),
            db.query_row(
                "SELECT approved FROM allocations WHERE allocation_id='w:MODEL:TEST_UNITS'",
                [],
                |r| r.get(0),
            )
            .unwrap(),
        )
    };
    let before = business(&db);
    let bytes = wire("round1-foreign", kind, payload.clone(), entries.clone());
    let cmd: Value = serde_json::from_slice(&bytes).unwrap();
    let response = host::handle_at(
        &mut b,
        &config,
        &json!({"token":"round1-other","method":"submit","args":{"command":cmd}}),
        "2026-10-29T00:00:00.000Z".into(),
    )
    .unwrap();
    assert_eq!(response["error"]["code"], "DENIED", "{kind}: {response}");
    assert_eq!(
        business(&db),
        before,
        "rejected command changed business state"
    );
    let mut owner = actor(&b, "owner");
    owner.permissions.insert("plan.edit".into());
    let own = b
        .submit(&wire("round1-owner", kind, payload, entries), &owner, None)
        .unwrap();
    assert_eq!(own["status"], "COMMITTED", "owner {kind}: {own}");
}
#[test]
fn round1_plan_requires_work_write_authority_even_with_global_read() {
    let mut v = work_v();
    v["plan"] = json!({"ref":r("plan:w"),"revision":"0"});
    round1_foreign_write_is_denied(
        "AcceptPlanPatch",
        json!({"workRef":r("w"),"basePlanRevision":"0","steps":[],"dependencies":[],"basisRefs":[]}),
        v,
    );
}
#[test]
fn round1_allocation_return_resolves_owning_work_before_writing() {
    let mut v = versions();
    v["allocation"] = json!({"ref":r("w:MODEL:TEST_UNITS"),"revision":"0"});
    round1_foreign_write_is_denied(
        "ReturnAllocation",
        json!({"allocationRef":r("w:MODEL:TEST_UNITS"),"amount":"5","finalityEvidenceRefs":[]}),
        v,
    );
}
#[test]
fn round1_close_requires_work_write_authority_even_with_global_read() {
    round1_foreign_write_is_denied(
        "CloseWork",
        json!({"workRef":r("w"),"phase":"BEGIN","basisRefs":[],"unresolvedDispositionRefs":[]}),
        json!({"domain":{"ref":r("d"),"revision":"0"},"work":{"ref":r("w"),"revision":"0"}}),
    );
}

fn round1_original_delivery_in_drain(closing: bool, choice: &str) {
    round1_original_delivery_in_mode(closing, false, choice);
}
fn round1_original_delivery_in_mode(closing: bool, recovering: bool, choice: &str) {
    let (_d, mut b) = prepared();
    let e = evaluated(&mut b, "round1-evaluation");
    let q = question(&mut b, &e);
    let h = q["humanWorkRef"].clone();
    let claim = call(
        &mut b,
        "acceptor",
        "round1-claim",
        "ClaimHumanWork",
        json!({"humanWorkRef":h,"claimantRef":r("acceptor")}),
        json!({"domain":{"ref":r("d"),"revision":"0"},"humanWork":{"ref":h,"revision":"0"}}),
    );
    assert_eq!(claim["status"], "COMMITTED", "{claim}");
    let work_revision = if closing {
        let begin = call(
            &mut b,
            "owner",
            "round1-begin",
            "CloseWork",
            json!({"workRef":r("w"),"phase":"BEGIN","basisRefs":[],"unresolvedDispositionRefs":[]}),
            json!({"domain":{"ref":r("d"),"revision":"0"},"work":{"ref":r("w"),"revision":"0"}}),
        );
        assert_eq!(begin["status"], "COMMITTED", "{begin}");
        "1"
    } else if recovering {
        drop(b);
        b = Store::open(&_d.path().join("b.db")).unwrap();
        "0"
    } else {
        let mut c = actor(&b, "owner");
        c.permissions.insert("domain.control".into());
        let mode = b.submit(&wire("round1-drain", "SetDomainMode", json!({"mode":"DRAINING","scopeRefs":[],"reason":"orderly drain","evidenceRefs":[]}), versions()), &c, None).unwrap();
        assert_eq!(mode["status"], "COMMITTED", "{mode}");
        "0"
    };
    let domain_revision = b.domain_snapshot(&actor(&b, "owner")).unwrap()["revision"].clone();
    let v = json!({"domain":{"ref":r("d"),"revision":domain_revision},"humanWork":{"ref":h,"revision":"1"},"contract":{"ref":r("contract:w:0"),"revision":"0"}});
    let p = json!({"humanWorkRef":h,"claimRevision":"1","decision":choice,"subjectDigest":q["subjectDigest"],"basisRefs":[e["result"]["evaluationRef"]]});
    let mut stale = v.clone();
    stale["humanWork"]["revision"] = "0".into();
    assert_ne!(
        call(
            &mut b,
            "acceptor",
            "round1-stale",
            "HumanDecide",
            p.clone(),
            stale
        )["status"],
        "COMMITTED"
    );
    assert_ne!(
        call(
            &mut b,
            "reviewer",
            "round1-wrong-role",
            "HumanDecide",
            p.clone(),
            v.clone()
        )["status"],
        "COMMITTED"
    );
    let decision = call(&mut b, "acceptor", "round1-decide", "HumanDecide", p, v);
    assert_eq!(decision["status"], "COMMITTED", "{decision}");
    let mut c = actor(&b, "owner");
    witness(&mut c);
    let blocked = b.open_human_work(&c, &json!({"workRef":r("w"),"questionType":"APPROVE_ACTION","subject":{},"notAfter":"2026-10-29T00:01:00.000Z"})).unwrap_err();
    assert!(
        matches!(blocked.as_str(), "DENIED" | "DOMAIN_NOT_SERVING"),
        "new business approval must be rejected by lifecycle gate: {blocked}"
    );
    if choice != "ACCEPT" {
        return;
    }
    let mut v = work_v();
    v["domain"]["revision"] = domain_revision.clone();
    v["work"]["revision"] = work_revision.into();
    let accepted = call(
        &mut b,
        "acceptor",
        "round1-accept",
        "RecordAcceptance",
        json!({"workRef":r("w"),"criteriaRevision":"0","evaluationRef":e["result"]["evaluationRef"],"decision":"ACCEPTED","basisRefs":[decision["result"]["decisionRef"]]}),
        v.clone(),
    );
    assert_eq!(accepted["status"], "COMMITTED", "{accepted}");
    if !closing {
        let begin = call(
            &mut b,
            "owner",
            "round1-begin",
            "CloseWork",
            json!({"workRef":r("w"),"phase":"BEGIN","basisRefs":[],"unresolvedDispositionRefs":[]}),
            {
                let mut close_v = v.clone();
                close_v.as_object_mut().unwrap().remove("contract");
                close_v
            },
        );
        assert_eq!(begin["status"], "COMMITTED", "{begin}");
        v["work"]["revision"] = "1".into();
    }
    v.as_object_mut().unwrap().remove("contract");
    let closed = call(
        &mut b,
        "owner",
        "round1-finalize",
        "CloseWork",
        json!({"workRef":r("w"),"phase":"FINALIZE","basisRefs":[accepted["result"]["acceptanceRef"]],"unresolvedDispositionRefs":[]}),
        v,
    );
    assert_eq!(closed["result"]["commitment"], "CLOSED", "{closed}");
}
#[test]
fn round1_closing_allows_original_delivery_acceptance_and_finalize() {
    round1_original_delivery_in_drain(true, "ACCEPT");
}
#[test]
fn round1_draining_allows_original_delivery_acceptance_and_finalize() {
    round1_original_delivery_in_drain(false, "ACCEPT");
}
#[test]
fn round1_closing_allows_original_delivery_rejection_and_dispute() {
    for choice in ["REJECT", "DISPUTE"] {
        round1_original_delivery_in_drain(true, choice);
    }
}
#[test]
fn round1_draining_allows_original_delivery_rejection_and_dispute() {
    for choice in ["REJECT", "DISPUTE"] {
        round1_original_delivery_in_drain(false, choice);
    }
}

#[test]
fn round1_lifecycle_exception_preserves_question_expiry() {
    for closing in [true, false] {
        let (_d, mut b) = prepared();
        let e = evaluated(&mut b, "round1-expiry-evaluation");
        let q = question(&mut b, &e);
        let h = q["humanWorkRef"].clone();
        let claim = call(
            &mut b,
            "acceptor",
            "round1-expiry-claim",
            "ClaimHumanWork",
            json!({"humanWorkRef":h,"claimantRef":r("acceptor")}),
            json!({"domain":{"ref":r("d"),"revision":"0"},"humanWork":{"ref":h,"revision":"0"}}),
        );
        assert_eq!(claim["status"], "COMMITTED", "{claim}");
        if closing {
            let begin = call(
                &mut b,
                "owner",
                "round1-expiry-begin",
                "CloseWork",
                json!({"workRef":r("w"),"phase":"BEGIN","basisRefs":[],"unresolvedDispositionRefs":[]}),
                json!({"domain":{"ref":r("d"),"revision":"0"},"work":{"ref":r("w"),"revision":"0"}}),
            );
            assert_eq!(begin["status"], "COMMITTED", "{begin}");
        } else {
            let mut c = actor(&b, "owner");
            c.permissions.insert("domain.control".into());
            let mode = b.submit(&wire("round1-expiry-drain", "SetDomainMode", json!({"mode":"DRAINING","scopeRefs":[],"reason":"orderly drain","evidenceRefs":[]}), versions()), &c, None).unwrap();
            assert_eq!(mode["status"], "COMMITTED", "{mode}");
        }
        let rev = b.domain_snapshot(&actor(&b, "owner")).unwrap()["revision"].clone();
        let mut c = actor(&b, "acceptor");
        witness(&mut c);
        c.now = "2026-10-29T00:02:00.000Z".into();
        let response = b.submit(&wire("round1-expired-original", "HumanDecide", json!({"humanWorkRef":h,"claimRevision":"1","decision":"ACCEPT","subjectDigest":q["subjectDigest"],"basisRefs":[e["result"]["evaluationRef"]]}), json!({"domain":{"ref":r("d"),"revision":rev},"humanWork":{"ref":h,"revision":"1"},"contract":{"ref":r("contract:w:0"),"revision":"0"}})), &c, None).unwrap();
        assert_eq!(response["error"]["code"], "DENIED", "{response}");
    }
}

fn round1_delegation_config(path: &std::path::Path, authorization: Value, active_owner: bool) {
    let credential = |name: &str, token: &str, permissions: Value, grants: Value| {
        json!({
        "token_hash":protocol::hash_bytes(token.as_bytes()),"principal":name,"logical_client":format!("round1-{name}"),
        "audience":"agentos-local-host/1","not_after":if name == "owner" && !active_owner { "2026-10-28T00:00:00.000Z" } else { "2026-10-30T00:00:00.000Z" },
        "permissions":permissions,"work_authorizations":grants,"methods":["submit","workbench"],"witnesses":[]})
    };
    let credentials = json!([
        credential(
            "delegate",
            "round1-delegate",
            json!([
                "plan.edit",
                "work.close",
                "resource.return",
                "work.read.all",
                "workbench.read"
            ]),
            json!([authorization])
        ),
        credential("owner", "round1-owner", json!([]), json!([]))
    ]);
    std::fs::write(
        path,
        canonical(&json!({"tenant":"t","domain":"d","credentials":credentials})).unwrap(),
    )
    .unwrap();
}
fn round1_plan_for(w: &str, req: &str) -> Value {
    let bytes = wire(
        req,
        "AcceptPlanPatch",
        json!({"workRef":r(w),"basePlanRevision":"0","steps":[],"dependencies":[],"basisRefs":[]}),
        json!({"domain":{"ref":r("d"),"revision":"0"},"work":{"ref":r(w),"revision":"0"},"contract":{"ref":r(&format!("contract:{w}:0")),"revision":"0"},"plan":{"ref":r(&format!("plan:{w}")),"revision":"0"}}),
    );
    serde_json::from_slice(&bytes).unwrap()
}
fn round1_delegate_submit(b: &mut Store, path: &std::path::Path, cmd: Value) -> Value {
    host::handle_at(
        b,
        path,
        &json!({"token":"round1-delegate","method":"submit","args":{"command":cmd}}),
        "2026-10-29T00:00:00.000Z".into(),
    )
    .unwrap()
}
fn round1_plan_grant() -> Value {
    json!({"principal":"delegate","owner":"owner","work_id":"w","contract_revision":0,"permissions":["plan.edit"],"not_after":"2026-10-29T00:01:00.000Z"})
}
#[test]
fn round1_host_delegation_is_limited_to_one_work_and_operation() {
    let (d, mut b) = prepared();
    assert_eq!(
        grant(&mut b, "round1-grant-other", "g2", "1")["status"],
        "COMMITTED"
    );
    assert_eq!(
        accept(&mut b, "round1-accept-other", "w2", "g2")["status"],
        "COMMITTED"
    );
    let path = d.path().join("delegated.json");
    round1_delegation_config(&path, round1_plan_grant(), true);
    let other = round1_delegate_submit(&mut b, &path, round1_plan_for("w2", "round1-other-plan"));
    assert_eq!(other["error"]["code"], "DENIED", "{other}");
    let close: Value = serde_json::from_slice(&wire(
        "round1-delegated-close",
        "CloseWork",
        json!({"workRef":r("w"),"phase":"BEGIN","basisRefs":[],"unresolvedDispositionRefs":[]}),
        json!({"domain":{"ref":r("d"),"revision":"0"},"work":{"ref":r("w"),"revision":"0"}}),
    ))
    .unwrap();
    let denied = round1_delegate_submit(&mut b, &path, close);
    assert_eq!(denied["error"]["code"], "DENIED", "{denied}");
    let plan = round1_delegate_submit(&mut b, &path, round1_plan_for("w", "round1-delegated-plan"));
    assert_eq!(plan["status"], "COMMITTED", "{plan}");
    let db = rusqlite::Connection::open(d.path().join("b.db")).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM plan_state WHERE work_id='w2'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    assert_eq!(
        db.query_row(
            "SELECT commitment FROM work_items WHERE work_id='w'",
            [],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        "ACCEPTED"
    );
}
#[test]
fn round1_host_delegation_rechecks_identity_contract_owner_and_expiry() {
    for (field, value) in [
        ("principal", json!("other")),
        ("owner", json!("foreign-owner")),
        ("work_id", json!("w2")),
        ("contract_revision", json!(1)),
        ("permissions", json!(["work.close"])),
        ("not_after", json!("2026-10-29T00:00:00.000Z")),
        ("not_after", json!("2026-10-28T23:59:59.000Z")),
    ] {
        let (d, mut b) = prepared();
        let mut authorization = round1_plan_grant();
        authorization[field] = value.clone();
        let path = d.path().join("invalid-delegated.json");
        round1_delegation_config(&path, authorization, true);
        let denied = round1_delegate_submit(
            &mut b,
            &path,
            round1_plan_for("w", "round1-invalid-delegation"),
        );
        assert_eq!(
            denied["error"]["code"], "DENIED",
            "{field}={value}: {denied}"
        );
        let db = rusqlite::Connection::open(d.path().join("b.db")).unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM plan_state", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
    let (d, mut b) = prepared();
    let path = d.path().join("inactive-owner.json");
    round1_delegation_config(&path, round1_plan_grant(), false);
    let denied =
        round1_delegate_submit(&mut b, &path, round1_plan_for("w", "round1-inactive-owner"));
    assert_eq!(denied["error"]["code"], "DENIED", "{denied}");
}

#[test]
fn round1_cold_recovery_allows_original_delivery_disposition_without_new_business() {
    for choice in ["ACCEPT", "REJECT", "DISPUTE"] {
        round1_original_delivery_in_mode(false, true, choice);
    }
}

#[path="support/x08_expert.rs"]
mod x08_expert;
