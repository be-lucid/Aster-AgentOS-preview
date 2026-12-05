use rusqlite::Connection;
fn draft() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    for sql in [
        include_str!("../contracts/kernel.sql"),
        include_str!("../contracts/authority.sql"),
        include_str!("../contracts/resources.sql"),
        include_str!("../contracts/actions.sql"),
        include_str!("../contracts/attempts.sql"),
        include_str!("../contracts/incidents.sql"),
        include_str!("../contracts/messages.sql"),
        include_str!("../contracts/drafts/product.sql"),
        include_str!("../contracts/drafts/immutability.sql"),
    ] {
        db.execute_batch(sql).unwrap();
    }
    db
}
#[test]
fn complete_d1_draft_prepares_every_table_foreign_key_on_selected_bundled_sqlite() {
    let db = draft();
    let names: Vec<String> = db
        .prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(names.len() > 60);
    for name in &names {
        db.prepare(&format!("EXPLAIN INSERT INTO {name} DEFAULT VALUES"))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    let semantics: serde_json::Value =
        serde_json::from_str(include_str!("../contracts/command-semantics.json")).unwrap();
    assert_eq!(semantics["commands"].as_array().unwrap().len(), 46);
    for command in semantics["commands"].as_array().unwrap() {
        for key in ["reads", "writes"] {
            for table in command[key].as_array().unwrap() {
                db.prepare(&format!(
                    "SELECT * FROM {} LIMIT 0",
                    table.as_str().unwrap()
                ))
                .unwrap_or_else(|e| panic!("{} {key}: {e}", command["command"]));
            }
        }
    }
    assert!(
        !db.prepare("PRAGMA foreign_key_check")
            .unwrap()
            .exists([])
            .unwrap()
    );
    println!(
        "D1_DRAFT_SCHEMA {} tables SQLite {}",
        names.len(),
        rusqlite::version()
    );
}

#[test]
fn draft_input_route_identity_and_early_signal_generation_cannot_be_rebound() {
    let db = draft();
    db.execute_batch("INSERT INTO domain_state VALUES('t','d',1,0,0,'SERVING'); INSERT INTO principals VALUES('t','d','owner','HUMAN','ACTIVE',0); INSERT INTO work_items VALUES('t','d','w',NULL,'WORK','owner','ACCEPTED',0,0); INSERT INTO work_items VALUES('t','d','other',NULL,'WORK','owner','ACCEPTED',0,0); INSERT INTO run_bindings VALUES('t','d','b','w',0,'ACTIVE','RUN','prepare',NULL,NULL,x'7b7d');").unwrap();
    db.execute("INSERT INTO artifacts VALUES('t','d','a',?1,1,'text/plain','v1','test','owner','AVAILABLE',0)",["a".repeat(64)]).unwrap();
    db.execute(
        "INSERT INTO input_envelopes VALUES('t','d','i','channel','source-event','owner','a',?1,1)",
        ["a".repeat(64)],
    )
    .unwrap();
    db.execute_batch("INSERT INTO input_routes VALUES('t','d','i',0,'w',x'7b7d'); INSERT INTO input_route_heads VALUES('t','d','i',0,'w');").unwrap();
    assert!(
        db.execute(
            "INSERT INTO work_inputs VALUES('t','d','i','other',0,NULL)",
            []
        )
        .is_err()
    );
    db.execute("INSERT INTO work_inputs VALUES('t','d','i','w',0,NULL)", [])
        .unwrap();
    db.execute(
        "INSERT INTO callback_bindings VALUES('t','d','cb','b','wait',0,1,'correlation')",
        [],
    )
    .unwrap();
    db.execute(
        "INSERT INTO signals VALUES('t','d','s','cb','wait',0,1,1,?1,'a')",
        ["a".repeat(64)],
    )
    .unwrap();
    for generation in [0, 1] {
        db.execute("INSERT INTO waits VALUES('t','d','wait',?1,1,'w','correlation',0,'2026-10-30T00:00:00.000Z','owner','WAITING',x'7b7d')",[generation]).unwrap();
    }
    assert!(
        db.execute(
            "INSERT INTO wait_consumptions VALUES('t','d','wait',1,1,'s','ready-new')",
            []
        )
        .is_err()
    );
    db.execute(
        "INSERT INTO wait_consumptions VALUES('t','d','wait',0,1,'s','ready-old')",
        [],
    )
    .unwrap();
    assert!(
        db.execute(
            "INSERT INTO wait_consumptions VALUES('t','d','wait',0,1,'s','ready-duplicate')",
            []
        )
        .is_err()
    );
}
#[test]
fn draft_rejects_cross_domain_artifacts_forged_subjects_and_overwritten_evidence() {
    let db = draft();
    db.execute_batch("INSERT INTO domain_state VALUES('t','d',1,0,0,'SERVING'); INSERT INTO domain_state VALUES('other','d',1,0,0,'SERVING'); INSERT INTO principals VALUES('t','d','owner','HUMAN','ACTIVE',0);").unwrap();
    assert!(db.execute("INSERT INTO artifacts VALUES('other','d','a',?1,1,'text/plain','v1','test','owner','AVAILABLE',0)",["a".repeat(64)]).is_err());
    db.execute("INSERT INTO artifacts VALUES('t','d','a',?1,1,'text/plain','v1','test','owner','AVAILABLE',0)",["a".repeat(64)]).unwrap();
    db.execute("INSERT INTO evidence VALUES('t','d','e','SELF_ASSESSMENT','owner',0,'a','2026-10-29T00:00:00.000Z','test',x'7b7d')",[]).unwrap();
    assert!(
        db.execute(
            "UPDATE evidence SET type='SOURCE_EFFECT' WHERE evidence_id='e'",
            []
        )
        .is_err()
    );
    assert!(db.execute("DELETE FROM evidence", []).is_err());
    assert!(db.execute("INSERT INTO evidence_subjects VALUES('t','d','e','ACTION','missing',NULL,'missing',NULL)",[]).is_err());
    assert!(db.execute("INSERT INTO evidence_subjects VALUES('t','d','e','INCIDENT','missing','missing',NULL,'missing')",[]).is_err());
    assert!(db.execute("INSERT INTO input_envelopes VALUES('t','d','i','channel','source-1','owner','missing',?1,1)",["a".repeat(64)]).is_err());
}
