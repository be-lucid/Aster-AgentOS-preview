use super::*;
use serde_json::json;

fn fixture() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE attempts(tenant_id TEXT,domain_id TEXT,attempt_id TEXT,action_id TEXT,purpose TEXT,mapped_digest TEXT,mapped_body BLOB,send_grant BLOB,PRIMARY KEY(tenant_id,domain_id,attempt_id)); BEGIN IMMEDIATE;").unwrap();
    insert(&db, "old", 3, 4);
    db
}
fn insert(db: &Connection, id: &str, mapping_fence: i64, grant_fence: i64) {
    let mapping=json!({"sourceFence":mapping_fence.to_string()});
    let digest=hash_bytes(&canonical(&mapping).unwrap());
    let grant=json!({"tenant":"t","domain":"d","attempt_id":id,"subject_id":"a","purpose":"EXECUTE","sender_fence":grant_fence.to_string(),"mapped_request_digest":digest,"not_after":"2000-01-01T00:00:00.000Z"});
    db.execute("INSERT INTO attempts VALUES('t','d',?1,'a','EXECUTE',?2,?3,?4)",params![id,digest,canonical(&mapping).unwrap(),canonical(&grant).unwrap()]).unwrap();
}

// RED source: the frozen ObserveEffect map-only loop returns 3 here. The
// original persisted grant is already exposure 4, despite being expired.
#[test]
fn original_expired_grant_is_exposure_and_equality_does_not_close_it() {
    let db=fixture();
    assert_eq!(exposure_fences(&db,"t","d","a").unwrap().0,BTreeSet::from([3,4]));
    let upper=maximum_for_action(&db,"t","d","a").unwrap();
    assert_eq!(upper,4);
    let response=|fence:&str|json!({"knowledge":"NOT_FOUND","businessKey":"k","closedAdmissionFence":fence,"visibilityWatermark":"0","completenessScope":{"businessKey":"k","source":"SYNTHETIC_SINGLE_STORE"},"absenceProof":{"kind":"SOURCE_ADMISSION_CLOSED_ABSENCE","schemaVersion":"1","sourceAccount":"synthetic-account","effectScope":"synthetic-account:PURCHASE_SUBMIT","businessKey":"k","allEntrypointsFenced":true,"closedAdmissionFence":fence,"visibilityWatermark":"0"}});
    assert!(!crate::source::complete_absence_proof(&response("4"),"k",upper));
    assert!(crate::source::complete_absence_proof(&response("5"),"k",upper));
}
#[test]
fn every_execute_mapping_and_grant_counts_without_head_or_expiry_filter() {
    let db=fixture();insert(&db,"historical",8,11);
    assert_eq!(maximum_for_action(&db,"t","d","a").unwrap(),11);
}
#[test]
fn malformed_original_grant_never_falls_back_to_mapping() {
    let db=fixture();db.execute("UPDATE attempts SET send_grant=x'7b7d'",[]).unwrap();
    assert!(maximum_for_action(&db,"t","d","a").is_err());
}
#[test]
fn wrong_grant_identity_or_digest_is_unproven() {
    for field in ["subject_id","attempt_id","mapped_request_digest","tenant","domain","purpose"] {
        let db=fixture();let raw:Vec<u8>=db.query_row("SELECT send_grant FROM attempts",[],|r|r.get(0)).unwrap();
        let mut grant:Value=crate::parse_strict(&raw).unwrap();grant[field]=json!("wrong");
        db.execute("UPDATE attempts SET send_grant=?1",[canonical(&grant).unwrap()]).unwrap();
        assert!(maximum_for_action(&db,"t","d","a").is_err(),"{field}");
    }
}
#[test]
fn duplicate_json_or_zero_fence_cannot_lower_exposure() {
    let db=fixture();db.execute("UPDATE attempts SET mapped_body=?1",[br#"{"sourceFence":"9","sourceFence":"3"}"#.to_vec()]).unwrap();
    assert!(maximum_for_action(&db,"t","d","a").is_err());
    let db=fixture();db.execute("DELETE FROM attempts",[]).unwrap();insert(&db,"zero",0,4);
    assert!(maximum_for_action(&db,"t","d","a").is_err());
}
#[test]
fn partial_typed_schema_is_not_a_legacy_database() {
    let db=fixture();db.execute_batch("CREATE TABLE first_send_authorizations(sender_fence INTEGER)").unwrap();
    assert_eq!(maximum_for_action(&db,"t","d","a").unwrap_err(),"FIRST_SEND_SCHEMA_MIGRATION_REQUIRED");
}
#[test]
fn maximum_requires_the_authority_transaction() {
    let db=fixture();db.execute_batch("COMMIT").unwrap();
    assert_eq!(maximum_for_action(&db,"t","d","a").unwrap_err(),"FIRST_SEND_TRANSACTION_REQUIRED");
}

fn typed(db:&Connection) {
    db.execute_batch("CREATE TABLE actions(tenant_id,domain_id,action_id,PRIMARY KEY(tenant_id,domain_id,action_id)); CREATE TABLE run_bindings(tenant_id,domain_id,binding_id,PRIMARY KEY(tenant_id,domain_id,binding_id)); CREATE TABLE effect_claims(tenant_id,domain_id,effect_scope,business_key,PRIMARY KEY(tenant_id,domain_id,effect_scope,business_key)); CREATE TABLE reservations(tenant_id,domain_id,reservation_id,PRIMARY KEY(tenant_id,domain_id,reservation_id)); INSERT INTO actions VALUES('t','d','a');").unwrap();
    crate::first_send::install(db).unwrap();
}
#[test]
fn complete_empty_typed_schema_preserves_legacy_compatibility() {
    let db=fixture();typed(&db);
    assert_eq!(exposure_fences(&db,"t","d","a").unwrap(),(BTreeSet::from([3,4]),false));
}
#[test]
fn orphan_typed_authorization_never_disappears_into_legacy_path() {
    let db=fixture();typed(&db);
    // Construct an explicitly corrupted historical DB. SQLite ignores a
    // foreign_keys toggle inside a transaction, so end fixture setup first.
    db.execute_batch("COMMIT; PRAGMA foreign_keys=OFF;").unwrap();
    db.execute("INSERT INTO first_send_authorizations VALUES('t','d','missing-attempt','orphan','a','missing-ticket',99,'2000-01-01T00:00:00.000Z',x'7b7d')",[]).unwrap();
    db.execute_batch("PRAGMA foreign_keys=ON; BEGIN IMMEDIATE;").unwrap();
    assert!(db.query_row("PRAGMA foreign_keys",[],|r|r.get::<_,bool>(0)).unwrap());
    assert_eq!(maximum_for_action(&db,"t","d","a").unwrap_err(),"FIRST_SEND_LINEAGE_UNPROVEN");
}
#[test]
fn relevant_ticket_forces_strict_original_ledger_validation() {
    let db=fixture();typed(&db);
    db.execute("INSERT INTO first_send_tickets VALUES('t','d','ticket','a','old','old','digest','continuation',x'7b7d')",[]).unwrap();
    // These parent fixtures intentionally lack the complete original Action
    // bytes/claim/reservations. Presence of a real ticket must reject, not use 4.
    assert!(maximum_for_action(&db,"t","d","a").is_err());
}
