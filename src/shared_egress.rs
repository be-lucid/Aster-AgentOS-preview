//! D transport adapter. The original Egress journal still owns the only send opportunity.
use crate::{
    egress::{SendGrant, Transport},
    protocol::{canonical, hash_bytes, object_id},
    shared_authority::{ClaimAuthority, ConditionalSource},
    shared_protocol::*,
};
use serde_json::{Value, json};
pub struct SharedTransport<'a> {
    pub q: &'a ClaimAuthority,
    pub source: &'a mut ConditionalSource,
    pub grant: SendGrant,
    pub now: String,
    pub drop_reply_after_commit: bool,
}
impl Transport for SharedTransport<'_> {
    fn once(&mut self, purpose: &str, mapping: &Value) -> Result<Value> {
        if hash_bytes(&canonical(mapping)?) != self.grant.mapped_request_digest
            || purpose != self.grant.purpose
        {
            return Err("MAPPING_MISMATCH".into());
        }
        let claim_id = mapping["shared"]["claimId"]
            .as_str()
            .ok_or("SHARED_CLAIM_REQUIRED")?;
        if purpose == "EXECUTE" {
            let permit = self.q.permit(claim_id, &self.now)?;
            if mapped_request(&permit.body)? != *mapping {
                return Err("MAPPING_MISMATCH".into());
            }
            self.source.accept(
                &self.grant.domain,
                &object_id("accept", &[&self.grant.attempt_id]),
                &permit,
                &self.grant,
                &self.now,
                None,
            )?;
            self.source.complete_for_claim(
                "source-executor",
                &object_id("complete", &[&self.grant.attempt_id]),
                claim_id,
                &self.grant.attempt_id,
                if self.drop_reply_after_commit {
                    Some("after_commit")
                } else {
                    None
                },
            )?;
        } else if purpose != "QUERY" {
            return Err("INVALID_PURPOSE".into());
        }
        let proof = self.source.proof(claim_id)?;
        let knowledge = if !proof.body.effect_ids.is_empty() {
            "CONFIRMED"
        } else if !proof.body.pending_invocations.is_empty() {
            "POSSIBLE"
        } else {
            "NOT_FOUND"
        };
        let original = if purpose == "EXECUTE" {
            self.grant.attempt_id.as_str()
        } else {
            mapping["shared"]["originalAttemptId"]
                .as_str()
                .ok_or("ORIGINAL_ATTEMPT_REQUIRED")?
        };
        let qfact = self.q.query(claim_id, &self.now)?;
        if qfact.body.spec.holder_domain != self.grant.domain
            || qfact.body.spec.action_ref["objectId"] != self.grant.subject_id
        {
            return Err("SHARED_HOLDER_DENIED".into());
        }
        let known = if purpose == "QUERY" {
            self.source.query_paid(
                &self.grant.domain,
                &qfact.body.spec.holder_installation,
                &object_id("query", &[&self.grant.attempt_id]),
                &self.grant,
                mapping,
                &self.now,
            )?
        } else {
            self.source.query_original_for_installation(
                &self.grant.domain, &qfact.body.spec.holder_installation, original,
            )?
        };
        if knowledge == "CONFIRMED" && known["knowledge"] != "CONFIRMED" {
            return Err("ORIGINAL_INVOCATION_MISMATCH".into());
        }
        let mut out = json!({"knowledge":knowledge,"businessKey":crate::source::business_key(&qfact.body.spec.parameters)?,"parametersDigest":qfact.body.spec.semantic_digest,"orderId":proof.body.effect_ids.first(),"totalMinor":proof.body.final_charge.to_string(),"finalFlag":proof.body.cost_final,"sharedSourceProof":proof});
        if let Some(b) = known.get("queryBill") {
            out["queryBill"] = b.clone();
        }
        Ok(out)
    }
    fn query_transport_settled(&self) -> bool {
        true
    }
}

/// Independent-process adapter. Source completion belongs to the separately credentialed
/// source executor; D only admits once or queries the original invocation.
pub struct SharedRemoteTransport {
    pub q: crate::shared_http::SharedRpc,
    pub source: crate::shared_http::SharedRpc,
    pub q_pin: SharedPin,
    pub source_pin: SharedPin,
    pub grant: SendGrant,
    pub drop_reply: bool,
}
impl Transport for SharedRemoteTransport {
    fn observation_tag(&self, grant_digest: &str, body: &[u8]) -> Option<String> {
        Some(crate::service_http::observation_mac(self.source.token.as_bytes(), grant_digest, body))
    }
    fn verify_replay(&self,grant:&SendGrant,mapping:&Value,_binding:&Value,raw:&Value)->Result<()> {
        let fact:SignedFact<ClaimReceipt>=serde_json::from_value(raw.get("sharedClaimFact").ok_or("SHARED_REPLAY_EVIDENCE_REQUIRED")?.clone()).map_err(|_|"INVALID_CONTRACT")?;
        self.q_pin.verify("SHARED_CLAIM_FACT",&fact)?;
        let id=mapping["shared"]["claimId"].as_str().ok_or("SHARED_CLAIM_REQUIRED")?;
        if fact.body.claim_id!=id || fact.body.spec.holder_domain!=grant.domain || fact.body.spec.identity.tenant!=grant.tenant || fact.body.spec.action_ref["objectId"]!=grant.subject_id{return Err("SHARED_HOLDER_DENIED".into());}
        let original=if grant.purpose=="EXECUTE"{grant.attempt_id.as_str()}else{mapping["shared"]["originalAttemptId"].as_str().ok_or("ORIGINAL_ATTEMPT_REQUIRED")?};
        let p=raw.get("sharedSourceProof").ok_or("SHARED_REPLAY_EVIDENCE_REQUIRED")?;
        let proof:SignedFact<GateProof>=serde_json::from_value(p.clone()).map_err(|_|"INVALID_CONTRACT")?;self.source_pin.verify("SOURCE_GATE_PROOF",&proof)?;
        if proof.body.claim_id!=id || proof.body.business_key!=fact.body.business_key || proof.body.action_ref!=fact.body.spec.action_ref || proof.body.holder_domain!=grant.domain || proof.body.fence!=fact.body.fence || proof.body.semantic_digest!=fact.body.spec.semantic_digest || proof.body.source_generation!=fact.body.source_generation || !proof.body.accepted_invocations.iter().all(|a|a==original){return Err("SHARED_PROOF_MISMATCH".into());}
        let knowledge=if !proof.body.effect_ids.is_empty(){"CONFIRMED"}else if !proof.body.pending_invocations.is_empty(){"POSSIBLE"}else{"NOT_FOUND"};
        let mut expected=json!({"knowledge":knowledge,"businessKey":crate::source::business_key(&fact.body.spec.parameters)?,"parametersDigest":fact.body.spec.semantic_digest,"finalFlag":proof.body.cost_final,"orderId":proof.body.effect_ids.first(),"totalMinor":proof.body.final_charge.to_string(),"sharedSourceProof":p,"sharedClaimFact":raw["sharedClaimFact"]});
        if grant.purpose=="QUERY"{
            let value=raw.get("queryBill").ok_or("SHARED_QUERY_BILL_MISMATCH")?;
            let bill:SignedFact<QueryBill>=serde_json::from_value(value.clone()).map_err(|_|"INVALID_CONTRACT")?;self.source_pin.verify("SOURCE_QUERY_BILL",&bill)?;
            if bill.body.query_attempt_id!=grant.attempt_id || bill.body.mapping_digest!=grant.mapped_request_digest || bill.body.original_invocation_id!=original || bill.body.claim_id!=id || bill.body.action_ref!=fact.body.spec.action_ref || bill.body.holder_domain!=grant.domain || bill.body.holder_installation!=fact.body.spec.holder_installation{return Err("SHARED_QUERY_BILL_MISMATCH".into());}
            expected["queryBill"]=value.clone();
        }
        if expected!=*raw{return Err("SHARED_RECEIPT_PROJECTION_CHANGED".into());}Ok(())
    }
    fn once(&mut self, purpose: &str, mapping: &Value) -> Result<Value> {
        if purpose != self.grant.purpose
            || hash_bytes(&canonical(mapping)?) != self.grant.mapped_request_digest
        {
            return Err("MAPPING_MISMATCH".into());
        }
        let id = mapping["shared"]["claimId"]
            .as_str()
            .ok_or("SHARED_CLAIM_REQUIRED")?;
        let fact: SignedFact<ClaimReceipt> =
            serde_json::from_value(self.q.call("query-claim", &json!({"claimId":id}))?)
                .map_err(|_| "INVALID_CONTRACT")?;
        self.q_pin.verify("SHARED_CLAIM_FACT", &fact)?;
        if fact.body.spec.holder_domain != self.grant.domain
            || fact.body.spec.action_ref["objectId"] != self.grant.subject_id
            || fact.body.spec.identity.tenant != self.grant.tenant
        {
            return Err("SHARED_HOLDER_DENIED".into());
        }
        let original = if purpose == "EXECUTE" {
            let permit: SignedFact<ClaimReceipt> =
                serde_json::from_value(self.q.call("permit", &json!({"claimId":id}))?)
                    .map_err(|_| "INVALID_CONTRACT")?;
            self.q_pin.verify("SHARED_SEND_PERMIT", &permit)?;
            if mapped_request(&permit.body)? != *mapping {
                return Err("MAPPING_MISMATCH".into());
            }
            let request = object_id("accept", &[&self.grant.attempt_id]);
            self.source.call("accept", &json!({"requestId":request,"permit":permit,"grant":self.grant}))?;
            self.grant.attempt_id.as_str()
        } else if purpose == "QUERY" {
            mapping["shared"]["originalAttemptId"]
                .as_str()
                .ok_or("ORIGINAL_ATTEMPT_REQUIRED")?
        } else {
            return Err("INVALID_PURPOSE".into());
        };
        if self.drop_reply && purpose == "EXECUTE" {
            self.drop_reply = false;
            return Err("SHARED_TRANSPORT_UNKNOWN".into());
        }
        let response = if purpose == "QUERY" {
            let request = object_id("query", &[&self.grant.attempt_id]);
            self.source.call("query-paid",&json!({"requestId":request,"grant":self.grant,"mapping":mapping}))?
        } else {
            self.source
                .call("query-original", &json!({"invocationId":original}))?
        };
        if self.drop_reply {
            self.drop_reply = false;
            return Err("SHARED_TRANSPORT_UNKNOWN".into());
        }
        let mut out = json!({"knowledge":response["knowledge"],"businessKey":crate::source::business_key(&fact.body.spec.parameters)?,"parametersDigest":fact.body.spec.semantic_digest,"finalFlag":false,"sharedClaimFact":fact});
        if let Some(p) = response.get("sourceProof") {
            let proof: SignedFact<GateProof> =
                serde_json::from_value(p.clone()).map_err(|_| "INVALID_CONTRACT")?;
            self.source_pin.verify("SOURCE_GATE_PROOF", &proof)?;
            if proof.body.claim_id != id
                || proof.body.business_key != fact.body.business_key
                || proof.body.action_ref != fact.body.spec.action_ref
                || proof.body.fence != fact.body.fence
                || proof.body.semantic_digest != fact.body.spec.semantic_digest
                || !proof
                    .body
                    .accepted_invocations
                    .iter()
                    .all(|a| a == original)
            {
                return Err("SHARED_PROOF_MISMATCH".into());
            }
            out["orderId"] = json!(proof.body.effect_ids.first());
            out["totalMinor"] = json!(proof.body.final_charge.to_string());
            out["finalFlag"] = json!(proof.body.cost_final);
            out["sharedSourceProof"] = p.clone();
        }
        if let Some(b) = response.get("queryBill") {
            let bill: SignedFact<QueryBill> =
                serde_json::from_value(b.clone()).map_err(|_| "INVALID_CONTRACT")?;
            self.source_pin.verify("SOURCE_QUERY_BILL", &bill)?;
            if bill.body.query_attempt_id != self.grant.attempt_id
                || bill.body.mapping_digest != self.grant.mapped_request_digest
            {
                return Err("SHARED_QUERY_BILL_MISMATCH".into());
            }
            out["queryBill"] = b.clone();
        }
        Ok(out)
    }
    fn query_transport_settled(&self) -> bool {
        true
    }
}
