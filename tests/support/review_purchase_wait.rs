#[test]
fn purchase_dependency_wait_exits_on_deadline_or_close_with_original_owner() {
    for close in [false, true] {
        let mut case = Case::new();
        let (report, spec) = prepare(&mut case, false);
        let (mapping, _) = bind_p(&mut case, &report, &spec);
        let verifier = cv(&case, P_VERIFIER);
        let cut = ok(s2(&mut case,&verifier,"2",json!({"operation":"InvalidateVerification",
            "dependencyDigest":mapping["executionGuard"]["dependencyDigest"]})))["cut"]["cutId"].clone();
        let wait_ref = r(&protocol::object_id("purchase-dependency-wait", &[cut.as_str().unwrap()]));
        let payload = json!({"operation":"RecheckDependencyWait","waitRef":wait_ref});
        let owner = cv(&case,P_OWNER);
        denied(s2(&mut case,&verifier,"2",payload.clone()),"DENIED");
        denied(s2(&mut case,&owner,"2",payload.clone()),"DEPENDENCY_WAIT_NOT_DUE");
        if close {
            ok(close_p(&mut case,&owner,"2","BEGIN",json!([]),json!([])));
        } else {
            case.now = 120;
        }
        case.store = None;
        case.store = Some(Store::open(&case.database).unwrap());
        let owner = cv(&case,P_OWNER);
        let revision = if close { "3" } else { "2" };
        let exit = ok(s2(&mut case,&owner,revision,payload.clone()));
        assert_eq!(exit["state"],"ESCALATED");
        assert_eq!(exit["ref"],wait_ref);
        assert_eq!(exit["ownerRef"],r(P_OWNER));
        assert_eq!(exit["exit"]["reason"],if close { "WORK_CLOSING" } else { "DEADLINE" });
        assert_eq!(exit,ok(s2(&mut case,&owner,revision,payload)));
        assert_eq!(case.store.as_ref().unwrap().pending_outbox(&owner,"S2_CUT",10).unwrap().len(),1);
    }
}
