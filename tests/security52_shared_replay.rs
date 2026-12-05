//! Defensive unit regressions: no listeners, endpoint replacement, or load generation.
use agentos_kernel::{
    egress::SendGrant,
    federation_messages::hex,
    protocol::{canonical, hash_bytes},
    service_http::FixedHttp,
    shared_authority::{ClaimAuthority, ConditionalSource, SharedConfiguration},
    shared_protocol::{ClaimReceipt, SharedClaim, SharedIdentity, SharedPin, SignedFact, mapped_request},
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};

const NOW: &str = "2026-12-01T00:00:00.000Z";
const QUERY: &str = "service.query.1";

fn config(issuer: &str, seed: u8) -> SharedConfiguration {
    SharedConfiguration {
        issuer: issuer.into(), tenant: "t".into(), scope: "synthetic-procurement-v1".into(),
        account: "p3-test-account".into(), secret: [seed; 32],
    }
}
fn claim() -> SharedClaim {
    let parameters = json!({"organizationId":"org","requisitionId":"req","approvedBatchId":"batch",
        "supplierId":"supplier","lineItems":[{"itemId":"item","quantity":"1","unitPriceMinor":"8"}],
        "totalMinor":"8","currency":"TEST_CNY_FEN","expectedRequisitionRevision":"1"});
    let reference = |id| json!({"tenantId":"t","authorityDomain":"alpha","objectId":id});
    SharedClaim {
        identity: SharedIdentity {
            tenant: "t".into(), business_scope: "synthetic-procurement-v1".into(),
            source_account: "p3-test-account".into(),
            stable_business_identity: agentos_kernel::source::business_identity(&parameters).unwrap(),
            authorized_occurrence: "batch".into(),
        },
        action_ref: reference("action"), holder_domain: "alpha".into(),
        holder_installation: "a".repeat(32), holder_epoch: 1,
        semantic_digest: hash_bytes(&canonical(&parameters).unwrap()),
        parameters, owner_ref: reference("owner"),
    }
}
fn shared() -> (tempfile::TempDir, ClaimAuthority, ConditionalSource, SignedFact<ClaimReceipt>) {
    let dir = tempfile::tempdir_in(std::env::var_os("AGENTOS_STATE_ROOT").expect("protected state root required")).unwrap();
    let pending = SharedPin {
        issuer: "q".into(), installation_id: "".into(),
        public_key: hex(&SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes()),
    };
    let mut source = ConditionalSource::open(&dir.path().join("s.db"), config("s", 2), pending, true).unwrap();
    let mut q = ClaimAuthority::open(&dir.path().join("q.db"), config("q", 1), source.pin(), true).unwrap();
    source.enroll_q(q.pin()).unwrap();
    let spec = claim();
    source.register_fixture(&spec.identity, &spec.parameters).unwrap();
    let offer = q.acquire("alpha", "acquire", &spec, NOW, None).unwrap();
    let proof = source.install("admin", "install", &offer, None).unwrap();
    q.observe("verifier", "observe", &proof, NOW, None).unwrap();
    let permit = q.permit_for_installation("alpha", &"a".repeat(32), &offer.body.claim_id, NOW).unwrap();
    (dir, q, source, permit)
}
fn accept_original(source: &mut ConditionalSource, permit: &SignedFact<ClaimReceipt>) {
    let grant = SendGrant {
        tenant: "t".into(), domain: "alpha".into(), attempt_id: "original-attempt".into(),
        subject_id: "action".into(), purpose: "EXECUTE".into(), sender_fence: 1,
        mapped_request_digest: hash_bytes(&canonical(&mapped_request(&permit.body).unwrap()).unwrap()),
        not_after: permit.body.not_after.clone(),
    };
    source.accept_for_installation("alpha", &"a".repeat(32), "accept", permit, &grant, NOW, None).unwrap();
}


use agentos_kernel::{egress::Transport,shared_egress::SharedRemoteTransport,shared_http::SharedRpc,shared_session::EndpointIdentity};
#[test]fn shared_replay_verifies_signed_facts_and_complete_projection_without_network(){
 let(_dir,q,mut source,permit)=shared();accept_original(&mut source,&permit);source.complete("executor","complete","original-attempt",None).unwrap();
 let m=mapped_request(&permit.body).unwrap();let g=SendGrant{tenant:"t".into(),domain:"alpha".into(),attempt_id:"original-attempt".into(),subject_id:"action".into(),purpose:"EXECUTE".into(),sender_fence:1,mapped_request_digest:hash_bytes(&canonical(&m).unwrap()),not_after:permit.body.not_after.clone()};
 let fact=q.query(&permit.body.claim_id,NOW).unwrap();let proof=source.proof(&permit.body.claim_id).unwrap();
 let rpc=|role:&str,pin:SharedPin|SharedRpc{port:1,token:"a".repeat(64),expected_peer:EndpointIdentity{role:role.into(),pin}};
 let t=SharedRemoteTransport{q:rpc("Q",q.pin()),source:rpc("SOURCE",source.pin()),q_pin:q.pin(),source_pin:source.pin(),grant:g.clone(),drop_reply:false};
 let raw=json!({"knowledge":"CONFIRMED","businessKey":agentos_kernel::source::business_key(&fact.body.spec.parameters).unwrap(),"parametersDigest":fact.body.spec.semantic_digest,"finalFlag":proof.body.cost_final,"orderId":proof.body.effect_ids.first(),"totalMinor":proof.body.final_charge.to_string(),"sharedSourceProof":proof,"sharedClaimFact":fact});
 t.verify_replay(&g,&m,&Value::Null,&raw).unwrap();let mut changed=raw.clone();changed["totalMinor"]="0".into();assert!(t.verify_replay(&g,&m,&Value::Null,&changed).is_err());changed=raw.clone();changed["sharedSourceProof"]["body"]["costFinal"]=false.into();assert!(t.verify_replay(&g,&m,&Value::Null,&changed).is_err());
}
