#[test]
fn transient_inventory_review_recovers_without_overriding_conflicting_verdicts() {
    for conflicting in [false, true] {
        let mut case = Case::new();
        let digest = case.ready(5);
        let question = case.question(&digest);
        let absent = protocol::hash_bytes(&canonical(&json!([null,digest,"Unknown"])).unwrap());
        case.verify(&digest, "Unknown", &absent);
        case.reject(ACCEPT,json!({"operation":"Decide","question":question,"decision":"Accept"}),
                    "VERIFICATION_UNSATISFIED");
        if conflicting {
            case.verify(&digest, "Fail", "independent-counterevidence");
            case.reject(REVIEW,json!({"operation":"Verify","reportDigest":digest,"verdict":"Pass",
                "evidence":"unsupported-replacement","resolvesMissingEvidence":"independent-counterevidence"}),
                "REVIEW_MISSING_EVIDENCE_REQUIRED");
        } else {
            case.verify(&digest, "Pass", "inventory-source-restored");
        }
        let resolution = json!({"operation":"Verify","reportDigest":digest,"verdict":"Pass",
            "evidence":"inventory-source-restored","resolvesMissingEvidence":absent});
        case.reopen();
        case.reject(REVIEW,json!({"operation":"Verify","reportDigest":digest,"verdict":"Pass",
            "evidence":"new-review-during-recovery"}),"DOMAIN_NOT_SERVING");
        let mut wrong_original = resolution.clone();
        wrong_original["resolvesMissingEvidence"] = json!("independent-counterevidence");
        case.reject(REVIEW, wrong_original, "REVIEW_MISSING_EVIDENCE_REQUIRED");
        case.reject(ACCEPT, resolution.clone(), "DENIED");
        let command = case.command(resolution.clone());
        let receipt = case.submit(REVIEW, &command);
        assert_eq!(receipt["status"], "COMMITTED", "{receipt}");
        case.reopen();
        assert_eq!(case.submit(REVIEW, &command), receipt);
        let result = &receipt["result"];
        assert_eq!(result["resolvedMissingEvidence"], absent);
        assert_eq!(case.ok(REVIEW,resolution)["duplicate"], true);
        let decide = json!({"operation":"Decide","question":question,"decision":"Accept"});
        if conflicting {
            case.reject(ACCEPT,decide,"VERIFICATION_UNSATISFIED");
        } else {
            assert_eq!(case.ok(ACCEPT,decide)["decision"], "Accept");
        }
        case.reopen();
        assert_eq!(case.submit(REVIEW,&command),receipt);
    }
}
