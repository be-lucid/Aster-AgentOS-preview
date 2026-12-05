#[test]
fn reference_executor_head_preserves_original_step_and_adopted_inventory() {
    let mut s = Case::new();
    let mut cfg: Value = serde_json::from_slice(&std::fs::read(&s.credentials).unwrap()).unwrap();
    for credential in cfg["credentials"].as_array_mut().unwrap() {
        if [COORD, SOURCE].contains(&credential["principal"].as_str().unwrap()) {
            credential["methods"].as_array_mut().unwrap().push(json!("risk-service-head"));
        }
    }
    std::fs::write(&s.credentials, canonical(&cfg).unwrap()).unwrap();
    s.inventory("I2", "2", "8");
    let epoch = s.take();
    s.inspect(&epoch);
    s.begin(&epoch, "autonomous");
    let dispatch = s.dispatch(&epoch, "autonomous", "0", "Inventory", true);
    let head = s.rpc(COORD, "risk-service-head", json!({"work":"risk"}));
    assert_eq!(head["pendingDispatch"], dispatch);
    assert_eq!(head["pendingStep"], json!({"round":"autonomous","ordinal":"0",
        "dispatch":dispatch,"lane":"Inventory"}));
    assert_eq!(head["inventoryBasis"], json!({"event":"I2","version":"2","quantity":"8"}));
    assert_eq!(head, s.rpc(COORD, "risk-service-head", json!({"work":"risk"})));
    let denied = host::handle_at(s.store.as_mut().unwrap(), &s.credentials,
        &json!({"token":SOURCE,"method":"risk-service-head","args":{"work":"risk"}}), time(s.now));
    assert_eq!(denied.unwrap_err(), "DENIED");
    s.ok(SOURCE, json!({"operation":"Complete","round":"autonomous","ordinal":"0",
        "dispatch":dispatch,"evidence":"original-read"}));
    let head = s.rpc(COORD, "risk-service-head", json!({"work":"risk"}));
    assert!(head["pendingDispatch"].is_null() && head["pendingStep"].is_null());
}
