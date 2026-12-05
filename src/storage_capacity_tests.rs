//! Real SQLite FULL via a page cap, not a claim of physical-volume exhaustion.
use super::*;
use crate::protocol::hash_bytes;
fn reference(id: &str) -> Value {
    json!({"tenantId":"t","authorityDomain":"d","objectId":id})
}
fn command(request: &str, kind: &str, payload: Value, versions: Value) -> Value {
    let mut value = json!({"protocolVersion":"agentos/1","schemaVersion":"1","requestId":request,"targetRef":reference("d"),"payloadType":kind,"payload":payload,"expectedVersions":versions,"deadline":"2026-10-30T00:00:00.000Z"});
    let digest = json!({"kind":"COMMAND_PAYLOAD","protocolVersion":"agentos/1","schemaVersion":"1","payloadType":kind,"tenantId":"t","authorityDomain":"d","targetRef":reference("d"),"expectedVersions":value["expectedVersions"],"payload":value["payload"]});
    value["payloadDigest"] = json!({"kind":"COMMAND_PAYLOAD","schemaVersion":"1","algorithm":"SHA-256","hex":hash_bytes(&canonical(&digest).unwrap())});
    value
}
fn submit(b: &mut Store, config: &Path, c: Value, approve: bool) -> Result<Value> {
    let mut packet = json!({"token":"capacity-fixture","method":"submit","args":{"command":c}});
    if approve {
        let mut payload = packet["args"]["command"]["payload"].clone();
        payload.as_object_mut().unwrap().remove("approvalRef");
        packet["witnesses"] =
            json!({"approvals":{"capacity-approval":hash_bytes(&canonical(&payload).unwrap())}});
    }
    crate::host::handle_at(b, config, &packet, "2026-10-29T00:00:00.000Z".into())
}
#[test]
fn sqlite_full_rolls_back_new_work_preserves_original_and_allows_exact_retry() {
    let dir = tempfile::tempdir().unwrap();
    let mut b = Store::open(&dir.path().join("b.db")).unwrap();
    b.bootstrap_development("t", "d", "scope", "MODEL", "TEST_UNITS", 100)
        .unwrap();
    let config = dir.path().join("capacity-host.json");
    let cfg = json!({"tenant":"t","domain":"d","credentials":[{"token_hash":hash_bytes(b"capacity-fixture"),"principal":"owner","logical_client":"capacity-test","audience":"agentos-local-host/1","not_after":"2026-10-30T00:00:00.000Z","permissions":["resource.grant","work.accept"],"methods":["submit"],"witnesses":["approvals"]}]});
    std::fs::write(&config, canonical(&cfg).unwrap()).unwrap();
    let versions = json!({"domain":{"ref":reference("d"),"revision":"0"}});
    let mut grant_versions = versions.clone();
    grant_versions["resourceScope"] = json!({"ref":reference("scope"),"revision":"0"});
    let grant = command(
        "baseline",
        "GrantRootResources",
        json!({"grantId":"root","resourceScopeRef":reference("scope"),"beneficiaryRef":reference("owner"),"resources":[{"dimension":"MODEL","unit":"TEST_UNITS","amount":"50"}],"purpose":"capacity-test","approvalRef":reference("capacity-approval"),"expiresAt":"2026-10-30T00:00:00.000Z"}),
        grant_versions,
    );
    let baseline = submit(&mut b, &config, grant.clone(), true).unwrap();
    assert_eq!(baseline["status"], "COMMITTED", "{baseline}");
    let scope = json!({"allowedRefs":[],"purposes":[]});
    let contract = json!({"mode":"DISCOVERY","purpose":"capacity-test","goal":"atomic capacity failure test","nonGoals":vec!["x".repeat(4000);20],"ownerRef":reference("owner"),"dataScope":scope,"toolScope":scope,"modelScope":scope,"delegationScope":{"allowedPrincipals":[reference("owner")],"maxDepth":"2","maxChildren":"1"},"resourceLimits":[{"dimension":"MODEL","unit":"TEST_UNITS","amount":"50"}],"deadline":"2026-10-30T00:00:00.000Z","stopConditions":[],"criteria":[],"closeRules":{"requireAcceptedDelivery":false,"allowUnresolvedWithOwner":true},"recoveryPolicy":{"ownerRef":reference("owner"),"queryContractRef":reference("query-contract"),"maxAutomaticQueries":"8","queryReserve":[]},"amendmentRules":{"decisionRole":"approver","requireImpactReview":true},"adaptiveBounds":{"maxCandidates":"4","maxNoProgressRounds":"2","maxChildDepth":"2","maxChildren":"1"}});
    let wire = command(
        "original-capacity-request",
        "AcceptWork",
        json!({"workId":"capacity-work","contract":contract,"rootAllocationRefs":[reference("root")],"inputRefs":[]}),
        versions,
    );
    let pages: i64 = b
        .connection
        .query_row("PRAGMA page_count", [], |r| r.get(0))
        .unwrap();
    b.connection
        .pragma_update(None, "max_page_count", pages)
        .unwrap();
    let error = submit(&mut b, &config, wire.clone(), false).unwrap_err();
    assert!(error.to_lowercase().contains("full"), "{error}");
    assert!(b.connection.is_autocommit());
    assert_eq!(
        b.connection
            .query_row("SELECT count(*) FROM work_items", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        b.connection
            .query_row(
                "SELECT count(*) FROM command_results WHERE request_id='original-capacity-request'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    assert_eq!(submit(&mut b, &config, grant, true).unwrap(), baseline);
    b.connection
        .pragma_update(None, "max_page_count", 1_073_741_823_i64)
        .unwrap();
    let result = submit(&mut b, &config, wire.clone(), false).unwrap();
    assert_eq!(result["status"], "COMMITTED", "{result}");
    assert_eq!(submit(&mut b, &config, wire, false).unwrap(), result);
    assert_eq!(
        b.connection
            .query_row("SELECT count(*) FROM work_items", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        b.connection
            .query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "ok"
    );
    println!(
        "D6_SQLITE_CAPACITY_TRACE {}",
        json!({"sqliteFull":true,"newWorkRolledBack":true,"originalResultPreserved":true,"sameRequestRetriedOnce":true,"physicalVolumeFull":false})
    );
}
