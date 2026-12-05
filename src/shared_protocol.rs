//! Strict shared-authority wire facts. Signatures identify a registered source, not arbitrary body claims.
use crate::{
    federation_messages::{hex, unhex},
    protocol::{canonical, hash_bytes},
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
pub type Result<T> = std::result::Result<T, String>;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct QueryBill {
    pub query_attempt_id: String,
    pub original_invocation_id: String,
    pub claim_id: String,
    pub action_ref: Value,
    pub holder_domain: String,
    pub holder_installation: String,
    pub source_account: String,
    pub mapping_digest: String,
    pub amount: String,
    pub unit: String,
    pub final_flag: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SharedIdentity {
    pub tenant: String,
    pub business_scope: String,
    pub source_account: String,
    pub stable_business_identity: Value,
    pub authorized_occurrence: String,
}
impl SharedIdentity {
    pub fn key(&self) -> Result<String> {
        Ok(hash_bytes(&canonical(
            &json!({"kind":"SHARED_BUSINESS_IDENTITY","schemaVersion":"1","tenantId":self.tenant,"businessScope":self.business_scope,"sourceAccount":self.source_account,"stableBusinessIdentity":self.stable_business_identity,"authorizedOccurrence":self.authorized_occurrence}),
        )?))
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SharedClaim {
    pub identity: SharedIdentity,
    pub action_ref: Value,
    pub holder_domain: String,
    pub holder_installation: String,
    #[serde(with = "crate::protocol::decimal_i64")]
    pub holder_epoch: i64,
    pub parameters: Value,
    pub semantic_digest: String,
    pub owner_ref: Value,
}
impl SharedClaim {
    pub fn validate(&self) -> Result<()> {
        static SCHEMA: std::sync::OnceLock<jsonschema::Validator> = std::sync::OnceLock::new();
        let schema=SCHEMA.get_or_init(||{
            let original:Value=serde_json::from_str(include_str!("../contracts/commands.schema.json")).expect("base schema");
            jsonschema::draft202012::options().should_validate_formats(true).build(&json!({"$defs":original["$defs"],"type":"object","properties":{"actionRef":{"$ref":"#/$defs/Ref"},"ownerRef":{"$ref":"#/$defs/Ref"},"parameters":{"$ref":"#/$defs/PurchaseParameters"}},"required":["actionRef","ownerRef","parameters"],"additionalProperties":false})).expect("shared nested schema")
        });
        if !schema.is_valid(&json!({"actionRef":self.action_ref,"ownerRef":self.owner_ref,"parameters":self.parameters})){return Err("INVALID_CONTRACT".into());}
        if self.holder_epoch != 1
            || self.action_ref["tenantId"] != self.identity.tenant
            || self.action_ref["authorityDomain"] != self.holder_domain
            || self.owner_ref["tenantId"] != self.identity.tenant
            || self.owner_ref["authorityDomain"] != self.holder_domain
            || self.action_ref["objectId"]
                .as_str()
                .is_none_or(|s| s.is_empty())
            || self.holder_installation.len() != 32
        {
            return Err("INVALID_SHARED_IDENTITY".into());
        }
        if self.identity.stable_business_identity
            != crate::source::business_identity(&self.parameters)?
            || self.parameters["approvedBatchId"] != self.identity.authorized_occurrence
            || self.semantic_digest != hash_bytes(&canonical(&self.parameters)?)
        {
            return Err("SHARED_SEMANTIC_MISMATCH".into());
        }
        if self.parameters["currency"] != "TEST_CNY_FEN" {
            return Err("SHARED_UNIT_MISMATCH".into());
        }
        crate::source::validate_purchase_totals(&self.parameters)?;
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ClaimReceipt {
    pub claim_id: String,
    pub business_key: String,
    pub spec: SharedClaim,
    #[serde(with = "crate::protocol::decimal_i64")]
    pub fence: i64,
    pub phase: String,
    pub source_generation: String,
    pub source_proof_digest: Option<String>,
    #[serde(with = "crate::protocol::decimal_i64")]
    pub authority_revision: i64,
    pub issued_at: String,
    pub not_after: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct GateProof {
    pub claim_id: String,
    pub business_key: String,
    pub action_ref: Value,
    pub holder_domain: String,
    pub semantic_digest: String,
    #[serde(with = "crate::protocol::decimal_i64")]
    pub fence: i64,
    pub source_generation: String,
    pub gate_state: String,
    pub source_admission: String,
    pub future_reject: bool,
    pub accepted_invocations: Vec<String>,
    pub pending_invocations: Vec<String>,
    pub effect_ids: Vec<String>,
    #[serde(with = "crate::protocol::decimal_i64")]
    pub final_charge: i64,
    pub cost_final: bool,
    #[serde(with = "crate::protocol::decimal_i64")]
    pub revision: i64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SignedFact<T> {
    pub kind: String,
    pub issuer: String,
    pub installation_id: String,
    pub body: T,
    pub digest: String,
    pub signature: String,
}
impl<T: Serialize + DeserializeOwned + Clone> SignedFact<T> {
    fn digest_for(kind: &str, issuer: &str, installation: &str, body: &T) -> Result<String> {
        Ok(hash_bytes(&canonical(
            &json!({"protocol":"agentos-shared/1","kind":kind,"issuer":issuer,"installationId":installation,"body":body}),
        )?))
    }
    pub fn sign(
        kind: &str,
        issuer: &str,
        installation: &str,
        body: T,
        secret: &[u8; 32],
    ) -> Result<Self> {
        let digest = Self::digest_for(kind, issuer, installation, &body)?;
        let mut bytes = b"agentos-shared/1\0".to_vec();
        bytes.extend(unhex::<32>(&digest)?);
        Ok(Self {
            kind: kind.into(),
            issuer: issuer.into(),
            installation_id: installation.into(),
            body,
            digest,
            signature: hex(&SigningKey::from_bytes(secret).sign(&bytes).to_bytes()),
        })
    }
    pub fn verify(&self, kind: &str, issuer: &str, installation: &str, key: &str) -> Result<()> {
        if self.kind != kind
            || self.issuer != issuer
            || self.installation_id != installation
            || self.digest != Self::digest_for(kind, issuer, installation, &self.body)?
        {
            return Err("SHARED_SOURCE_IDENTITY_DENIED".into());
        }
        let mut bytes = b"agentos-shared/1\0".to_vec();
        bytes.extend(unhex::<32>(&self.digest)?);
        VerifyingKey::from_bytes(&unhex::<32>(key)?)
            .map_err(|_| "SHARED_SOURCE_IDENTITY_DENIED")?
            .verify_strict(
                &bytes,
                &Signature::from_bytes(&unhex::<64>(&self.signature)?),
            )
            .map_err(|_| "SHARED_SOURCE_IDENTITY_DENIED".into())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SharedPin {
    pub issuer: String,
    pub installation_id: String,
    pub public_key: String,
}
impl SharedPin {
    pub fn verify<T: Serialize + DeserializeOwned + Clone>(
        &self,
        kind: &str,
        fact: &SignedFact<T>,
    ) -> Result<()> {
        fact.verify(kind, &self.issuer, &self.installation_id, &self.public_key)
    }
}

pub fn mapped_request(c: &ClaimReceipt) -> Result<Value> {
    Ok(
        serde_json::json!({"parameters":c.spec.parameters,"businessKey":crate::source::business_key(&c.spec.parameters)?,"providerIdempotencyKey":crate::source::idempotency_key(&c.spec.parameters)?,"sourceFence":"1","shared":{"claimId":c.claim_id,"businessKey":c.business_key,"fence":c.fence.to_string(),"sourceGeneration":c.source_generation,"semanticDigest":c.spec.semantic_digest,"actionRef":c.spec.action_ref}}),
    )
}
