use agentos_kernel::protocol::*;
use serde_json::Value;

#[test]
fn all_registered_command_and_response_shapes_reject_extra_versions_and_wrong_results() {
    let requests: Value =
        serde_json::from_str(include_str!("../contracts/commands.schema.json")).unwrap();
    let responses: Value =
        serde_json::from_str(include_str!("../contracts/responses.schema.json")).unwrap();
    let request_validator = jsonschema::draft202012::options()
        .should_validate_formats(true)
        .build(&requests)
        .unwrap();
    let response_validator = jsonschema::draft202012::options()
        .should_validate_formats(true)
        .build(&responses)
        .unwrap();
    let vectors: Value =
        serde_json::from_str(include_str!("../contracts/schema-vectors.json")).unwrap();
    assert_eq!(vectors["vectors"].as_array().unwrap().len(), 46);
    for v in vectors["vectors"].as_array().unwrap() {
        assert!(
            request_validator.is_valid(&v["schemaValidCommand"]),
            "{}",
            v["commandType"]
        );
        command_fingerprint(&v["schemaValidCommand"]).unwrap();
        for bad in v["schemaInvalidCommands"].as_array().unwrap() {
            assert!(
                !request_validator.is_valid(&bad["command"]),
                "{} {}",
                v["commandType"],
                bad["id"]
            );
        }
        let mut result = serde_json::json!({"commandType":v["commandType"],"response":v["schemaValidCommittedResponse"]});
        assert!(response_validator.is_valid(&result), "{}", v["commandType"]);
        result["response"]["result"]["unregisteredResult"] = true.into();
        assert!(!response_validator.is_valid(&result));
        result["response"]["result"] = serde_json::json!({});
        assert!(!response_validator.is_valid(&result));
    }
}

#[test]
fn independent_ecmascript_golden_bytes_and_command_digests() {
    let v: Value = serde_json::from_str(include_str!("../contracts/golden-vectors.json")).unwrap();
    for case in v["vectors"].as_array().unwrap() {
        let parsed = parse_strict(case["raw"].as_str().unwrap().as_bytes()).unwrap();
        let actual = canonical(&parsed).unwrap();
        assert_eq!(
            actual,
            case["canonical"].as_str().unwrap().as_bytes(),
            "{}",
            case["id"]
        );
        assert_eq!(hash_bytes(&actual), case["sha256"]);
    }
    assert_eq!(
        command_fingerprint(&v["command"]).unwrap(),
        v["expectedFingerprint"]
    );
    for raw in v["invalidRaw"].as_array().unwrap() {
        assert!(
            parse_strict(raw.as_str().unwrap().as_bytes()).is_err(),
            "{raw}"
        );
    }
}

#[test]
fn decimal_bounds_and_frame_limit() {
    assert!(canonical(&serde_json::json!(9_007_199_254_740_993_i64)).is_err());
    assert!(canonical(&serde_json::json!(1.0_f64)).is_err());
    for s in ["0", "9007199254740993", "9223372036854775807"] {
        assert!(quantity(s).is_ok());
    }
    for s in [
        "",
        "-0",
        "01",
        "+1",
        "1.0",
        "1e3",
        " 1",
        "9223372036854775808",
    ] {
        assert!(quantity(s).is_err());
    }
    assert!(parse_strict(&vec![b' '; MAX_FRAME + 1]).is_err());
}

#[test]
fn server_owned_ids_are_bounded_and_component_namespaces_do_not_alias() {
    let v: Value = serde_json::from_str(include_str!("../contracts/golden-vectors.json")).unwrap();
    for case in v["objectIds"].as_array().unwrap() {
        let parts: Vec<&str> = case["parts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        let id = object_id(case["kind"].as_str().unwrap(), &parts);
        assert_eq!(id, case["expected"]);
        assert!(id.len() <= 128);
        assert!(
            id.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))
        );
    }
    assert_ne!(
        object_id("allocation", &["a:b", "c", "u"]),
        object_id("allocation", &["a", "b:c", "u"])
    );
    assert_ne!(
        object_id("recovery", &["client-a", "request"]),
        object_id("recovery", &["client-b", "request"])
    );
}
