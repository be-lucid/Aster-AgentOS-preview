use agentos_kernel::{Store, host, protocol::hash_bytes};
use serde_json::json;
#[test]
fn body_staging_rechecks_credentials_and_never_adopts_incomplete_or_cross_client_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("body.json");
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap("t", "d").unwrap();
    let credential = |token: &[u8], client: &str| json!({"token_hash":hash_bytes(token),"principal":"owner","logical_client":client,"audience":"agentos-local-host/1","not_after":"2026-10-30T00:00:00.000Z","permissions":["federation.gateway"],"methods":["federation-body-adopt"],"witnesses":[]});
    let mut cfg = json!({"tenant":"t","domain":"d","credentials":[credential(b"one","one"),credential(b"two","two")]});
    std::fs::write(&path, cfg.to_string()).unwrap();
    let packet =
        |token: &str, args| json!({"token":token,"method":"federation-body-adopt","args":args});
    let args =
        json!({"messageId":"m","artifact":"a","totalBytes":"6","offset":"0","bodyHex":"616263"});
    let now = "2026-10-29T00:00:00.000Z";
    assert_eq!(
        host::handle_at(&mut b, &path, &packet("one", args.clone()), now.into()).unwrap()["state"],
        "STAGED_VOLATILE"
    );
    let complete = json!({"messageId":"m","artifact":"a","stagedBody":true});
    assert_eq!(
        host::handle_at(&mut b, &path, &packet("one", complete.clone()), now.into()).unwrap_err(),
        "BODY_UPLOAD_INCOMPLETE"
    );
    assert_eq!(
        host::handle_at(&mut b, &path, &packet("two", complete), now.into()).unwrap_err(),
        "BODY_UPLOAD_REQUIRED"
    );
    cfg["credentials"][0]["permissions"] = json!([]);
    std::fs::write(&path, cfg.to_string()).unwrap();
    assert_eq!(
        host::handle_at(&mut b, &path, &packet("one", args.clone()), now.into()).unwrap_err(),
        "DENIED"
    );
    cfg["credentials"][0]["token_hash"] = hash_bytes(b"rotated").into();
    std::fs::write(&path, cfg.to_string()).unwrap();
    assert_eq!(
        host::handle_at(&mut b, &path, &packet("one", args), now.into()).unwrap_err(),
        "UNAUTHENTICATED"
    );
}
#[test]
fn phase2_attestation_namespaces_require_their_own_host_roles() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credentials.json");
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap("t", "d").unwrap();
    let credential = json!({"token_hash":hash_bytes(b"recorder"),"principal":"recorder","logical_client":"catalog","audience":"agentos-local-host/1","not_after":"2026-11-03T00:00:00.000Z","permissions":["qualification.record"],"methods":["domain"],"witnesses":["engine-attestations","qualification-attestations","source"]});
    std::fs::write(
        &path,
        json!({"tenant":"t","domain":"d","credentials":[credential]}).to_string(),
    )
    .unwrap();
    for witnesses in [
        json!({"engine-attestations":{"engine:fake":{}}}),
        json!({"qualification-attestations":{"qualification:fake":{}}}),
        json!({"source":{"qualification:fake":{}}}),
    ] {
        let call = json!({"token":"recorder","method":"domain","args":{},"witnesses":witnesses});
        assert_eq!(
            host::handle_at(&mut b, &path, &call, "2026-11-02T00:00:00.000Z".into()).unwrap_err(),
            "WITNESS_ROLE_DENIED"
        );
    }
}
#[test]
fn native_model_budget_host_uses_canonical_quantities_and_private_permissions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credentials.json");
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap_development("t", "d", "scope", "MODEL", "TEST_UNITS", 100)
        .unwrap();
    let cfg = json!({"tenant":"t","domain":"d","credentials":[{"token_hash":hash_bytes(b"budget"),"principal":"owner","logical_client":"native-unprivileged","audience":"agentos-local-host/1","not_after":"2026-10-30T00:00:00.000Z","permissions":[],"methods":["model-budget-open"],"witnesses":[]}]});
    std::fs::write(&path, cfg.to_string()).unwrap();
    for maximum in ["08", "+8", "8.0"] {
        let call = json!({"token":"budget","method":"model-budget-open","args":{"work":"w","group":"g","maximum":maximum}});
        assert!(
            host::handle_at(&mut b, &path, &call, "2026-10-29T00:00:00.000Z".into())
                .unwrap_err()
                .starts_with("INVALID_CONTRACT: quantity")
        );
    }
    let call = json!({"token":"budget","method":"model-budget-open","args":{"work":"w","group":"g","maximum":"8"}});
    assert_eq!(
        host::handle_at(&mut b, &path, &call, "2026-10-29T00:00:00.000Z".into()).unwrap_err(),
        "DENIED"
    );
}
#[test]
fn authenticated_identity_is_server_owned_and_rotation_is_immediate() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credentials.json");
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap_development("t", "d", "scope", "MODEL", "TEST_UNITS", 100)
        .unwrap();
    let cfg = json!({"tenant":"t","domain":"d","credentials":[{"token_hash":hash_bytes(b"secret"),"principal":"owner","logical_client":"stable","audience":"agentos-local-host/1","not_after":"2026-10-30T00:00:00.000Z","permissions":[],"methods":["domain"],"witnesses":[]}]});
    std::fs::write(&path, cfg.to_string()).unwrap();
    let call = json!({"token":"secret","method":"domain","args":{}});
    let now = "2026-10-29T00:00:00.000Z";
    assert!(host::handle_at(&mut b, &path, &call, now.into()).is_ok());
    let mut forged = call.clone();
    forged["principal"] = "admin".into();
    assert!(host::handle_at(&mut b, &path, &forged, now.into()).is_err());
    forged = call.clone();
    forged["witnesses"] = json!({"runs":{"fake":{}}});
    assert_eq!(
        host::handle_at(&mut b, &path, &forged, now.into()).unwrap_err(),
        "WITNESS_ROLE_DENIED"
    );
    forged = call.clone();
    forged["token"] = "wrong".into();
    assert_eq!(
        host::handle_at(&mut b, &path, &forged, now.into()).unwrap_err(),
        "UNAUTHENTICATED"
    );
    std::fs::write(
        &path,
        json!({"tenant":"t","domain":"d","credentials":[]}).to_string(),
    )
    .unwrap();
    assert_eq!(
        host::handle_at(&mut b, &path, &call, now.into()).unwrap_err(),
        "UNAUTHENTICATED"
    );
    assert_eq!(host::utc_from_seconds(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(
        host::utc_from_seconds(951782400),
        "2000-02-29T00:00:00.000Z"
    );
    assert_eq!(
        host::utc_from_seconds(1793232000),
        "2026-10-29T00:00:00.000Z"
    );
}

#[test]
fn private_effect_witnesses_require_explicit_role_and_horizon_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("host.json");
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap_development("t", "d", "scope", "MODEL", "TEST_UNITS", 100)
        .unwrap();
    let mut cfg = json!({"tenant":"t","domain":"d","send_horizon_seconds":10,"sender_fence":1,"credentials":[{"token_hash":hash_bytes(b"native"),"principal":"owner","logical_client":"native","audience":"agentos-local-host/1","not_after":"2099-01-01T00:00:00.000Z","permissions":["native.admit"],"methods":["domain"],"witnesses":["source"]},{"token_hash":hash_bytes(b"egress"),"principal":"egress","logical_client":"egress","audience":"agentos-local-host/1","not_after":"2099-01-01T00:00:00.000Z","permissions":["attempt.admit","usage.observe"],"methods":["domain"],"witnesses":["mappings","meters"]}]});
    std::fs::write(&path, cfg.to_string()).unwrap();
    let now = "2026-10-29T23:59:58.000Z";
    for witness in ["mappings", "meters"] {
        let mut packet = json!({"token":"native","method":"domain","args":{},"witnesses":{}});
        packet["witnesses"][witness] = json!({"fixture":{}});
        assert_eq!(
            host::handle_at(&mut b, &path, &packet, now.into()).unwrap_err(),
            "WITNESS_ROLE_DENIED"
        );
        packet["token"] = "egress".into();
        assert!(host::handle_at(&mut b, &path, &packet, now.into()).is_ok());
    }
    cfg["send_horizon_seconds"] = 11.into();
    std::fs::write(&path, cfg.to_string()).unwrap();
    assert_eq!(
        host::handle_at(
            &mut b,
            &path,
            &json!({"token":"egress","method":"domain","args":{}}),
            now.into()
        )
        .unwrap_err(),
        "INVALID_HOST_CONFIGURATION"
    );
}
