mod support;
use agentos_kernel::*;
use serde_json::Value;
use support::*;

fn rescope(value: &mut Value) {
    match value {
        Value::Object(object) => {
            if object.contains_key("tenantId") && object.contains_key("authorityDomain") {
                object.insert("tenantId".into(), "t".into());
                object.insert("authorityDomain".into(), "d".into());
            }
            for child in object.values_mut() {
                rescope(child);
            }
        }
        Value::Array(items) => {
            for item in items {
                rescope(item);
            }
        }
        _ => {}
    }
}

#[test]
fn all_registered_command_shapes_fail_closed_without_execution_permission() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap_development("t", "d", "scope", "MODEL", "TEST_UNITS", 100)
        .unwrap();
    let vectors: Value =
        serde_json::from_str(include_str!("../contracts/schema-vectors.json")).unwrap();
    let mut ctx = context(&b);
    ctx.permissions.clear();
    for vector in vectors["vectors"].as_array().unwrap() {
        let kind = vector["commandType"].as_str().unwrap();
        let mut payload = vector["schemaValidCommand"]["payload"].clone();
        rescope(&mut payload);
        let mut expected = vector["schemaValidCommand"]["expectedVersions"].clone();
        rescope(&mut expected);
        expected["domain"]["ref"] = r("d");
        let c = wire(&format!("no-permission-{kind}"), kind, payload, expected);
        let result = b.submit(&c, &ctx, None).unwrap();
        assert_eq!(result["status"], "REJECTED", "{kind}: {result}");
        assert!(
            matches!(
                result["error"]["code"].as_str(),
                Some("DENIED" | "UNSUPPORTED")
            ),
            "{kind}: {result}"
        );
        assert_eq!(result["error"]["durableAdmission"], true);
        assert_eq!(result["resultingVersions"], serde_json::json!({}));
        assert_eq!(b.submit(&c, &ctx, None).unwrap(), result);
        let mut unreadable = ctx.clone();
        unreadable.can_read_results = false;
        assert!(b.submit(&c, &unreadable, None).is_err());
    }
    assert_eq!(b.outbox_count().unwrap(), 0);
    assert_eq!(b.domain_snapshot(&ctx).unwrap()["revision"], "0");
    assert_eq!(b.recovery_counts(&ctx).unwrap()["actions"], 0);
}
