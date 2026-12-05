use super::*;
use rusqlite::params;

// These are B read-guard fixtures, not generated source/exit proofs. The public
// verifier remains the only way to construct a VerifiedRecoveryProof in Host.
fn fixture() -> Connection {
    let db=Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE actions(tenant_id TEXT,domain_id TEXT,action_id TEXT,body BLOB,PRIMARY KEY(tenant_id,domain_id,action_id)); CREATE TABLE attempts(tenant_id TEXT,domain_id TEXT,attempt_id TEXT,action_id TEXT,purpose TEXT,mapped_digest TEXT,mapped_body BLOB,send_grant BLOB,PRIMARY KEY(tenant_id,domain_id,attempt_id)); BEGIN IMMEDIATE;").unwrap();
    insert(&db,"a",3,4);db
}
fn insert(db:&Connection,action:&str,mapping_fence:i64,grant_fence:i64) {
    let spec=json!({"sourceAccountRef":{"objectId":"synthetic-account"},"businessConflictRef":{"effectScope":SCOPE}});
    db.execute("INSERT INTO actions VALUES('t','d',?1,?2)",params![action,canonical(&spec).unwrap()]).unwrap();
    let mapping=json!({"sourceFence":mapping_fence.to_string()});let digest=hash_bytes(&canonical(&mapping).unwrap());
    let grant=json!({"tenant":"t","domain":"d","attempt_id":action,"subject_id":action,"purpose":"EXECUTE","sender_fence":grant_fence.to_string(),"mapped_request_digest":digest,"not_after":"2000-01-01T00:00:00.000Z"});
    db.execute("INSERT INTO attempts VALUES('t','d',?1,?1,'EXECUTE',?2,?3,?4)",params![action,digest,canonical(&mapping).unwrap(),canonical(&grant).unwrap()]).unwrap();
}
fn evidence(closed:i64,fences:&[i64])->Value {
    let senders=fences.iter().enumerate().map(|(index,f)|json!({"pid":(index+1).to_string(),"instanceNonce":"a".repeat(64),"sourceFence":f.to_string()})).collect::<Vec<_>>();
    json!({"sourceGateClosed":true,"sourceFence":closed.to_string(),"manifest":{"senders":senders}})
}
#[test]
fn declared_map_fence_cannot_hide_an_original_authorized_sender() {
    let db=fixture();
    assert_eq!(authority_coverage(&db,"t","d",&evidence(5,&[3])).unwrap_err(),"INCOMPLETE_SENDER_COVERAGE");
    assert!(authority_coverage(&db,"t","d",&evidence(5,&[3,4])).is_ok());
}
#[test]
fn source_closed_fence_must_strictly_exceed_all_declared_and_b_grants() {
    let db=fixture();
    assert!(authority_coverage(&db,"t","d",&evidence(4,&[3,4])).is_err());
    assert!(authority_coverage(&db,"t","d",&evidence(5,&[3,4])).is_ok());
}
#[test]
fn complete_b_scope_is_read_even_when_manifest_omits_an_action() {
    let db=fixture();insert(&db,"unreported",6,8);
    assert_eq!(authority_coverage(&db,"t","d",&evidence(9,&[3,4])).unwrap_err(),"INCOMPLETE_SENDER_COVERAGE");
    assert!(authority_coverage(&db,"t","d",&evidence(9,&[3,4,6,8])).is_ok());
}
#[test]
fn orphan_execute_cannot_be_lost_by_joining_only_manifest_actions() {
    let db=fixture();db.execute("DELETE FROM actions",[]).unwrap();
    assert_eq!(authority_coverage(&db,"t","d",&evidence(100,&[3,4])).unwrap_err(),"EVIDENCE_REQUIRED");
}
#[test]
fn malformed_b_grant_retains_unknown_even_with_high_manifest_fence() {
    let db=fixture();db.execute("UPDATE attempts SET send_grant=x'7b7d'",[]).unwrap();
    assert!(authority_coverage(&db,"t","d",&evidence(100,&[3,4,99])).is_err());
}
