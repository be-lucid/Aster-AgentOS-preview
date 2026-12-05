//! Record a delayed model result against the exact managed standing operation.
use super::{Result, current, native_occurrence::guard_risk_finish};
use crate::{VerifiedContext as Context, federation_messages::unhex, protocol::{canonical, hash_bytes, object_id},
    standing_admission::MANAGED_TEMPLATE, standing_observation::exact, work::{id, r, sql}};
use ed25519_dalek::{Signature, VerifyingKey};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

const PERMISSION: &str = "native.standing.reconcile";
const VERSION: &str = "standing-model-result-1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Registration {
    issuer: String,
    public_key_hex: String,
}

pub(crate) fn install(db: &Connection) -> Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS standing_model_result_receipts (
        tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, operation_id TEXT NOT NULL,
        receipt_digest TEXT NOT NULL, receipt BLOB NOT NULL,
        PRIMARY KEY(tenant_id,domain_id,operation_id),
        FOREIGN KEY(tenant_id,domain_id,operation_id) REFERENCES runtime_native_operations);").map_err(sql)
}

pub(crate) fn identity(db: &Connection, c: &Context, operation: &str) -> Result<Option<Value>> {
    db.query_row("SELECT s.work_id,n.binding_id,l.dispatch_id,n.fingerprint,
            json_extract(CAST(n.request_body AS TEXT),'$.modelRef.objectId')
        FROM risk_native_steps s JOIN runtime_native_operations n USING(tenant_id,domain_id,operation_id)
        JOIN runtime_launches l USING(tenant_id,domain_id,binding_id)
        JOIN standing_admissions a USING(tenant_id,domain_id,work_id)
        WHERE s.tenant_id=?1 AND s.domain_id=?2 AND s.operation_id=?3 AND n.kind='MODEL'
        AND json_extract(CAST(a.body AS TEXT),'$.templateRef.objectId')=?4",
        params![c.tenant,c.domain,operation,MANAGED_TEMPLATE], |row| {
            let reference = |column| -> rusqlite::Result<Value> { Ok(r(c,&row.get::<_,String>(column)?)) };
            Ok(json!({"workRef":reference(0)?,"bindingRef":reference(1)?,"startDispatchId":row.get::<_,String>(2)?,
                "operationRef":r(c,operation),"fingerprint":row.get::<_,String>(3)?,"modelRef":reference(4)?,
                "providerRequestId":object_id("standing-model-source",&[&c.tenant,&c.domain,operation])}))
        }).optional().map_err(sql)
}

fn verify(
    identity: &Value, receipt: &Value, registration: &Registration,
) -> Result<()> {
    let invalid = || "INVALID_ORIGINAL_MODEL_RECEIPT".to_string();
    if !exact(receipt,&["statement","result","signature"]) || !receipt["result"].is_object() {
        return Err(invalid());
    }
    let mut expected = identity.clone();
    expected["version"] = json!(VERSION);
    expected["issuerRef"] = json!(registration.issuer);
    expected["resultDigest"] = json!(hash_bytes(&canonical(&receipt["result"])?));
    if receipt["statement"] != expected { return Err(invalid()); }
    let public = unhex::<32>(&registration.public_key_hex).map_err(|_| invalid())?;
    let key = VerifyingKey::from_bytes(&public).map_err(|_| invalid())?;
    let signature = unhex::<64>(receipt["signature"].as_str().ok_or_else(invalid)?).map_err(|_| invalid())?;
    let mut message = b"agentos-standing-model-result/1\0".to_vec();
    message.extend(canonical(&expected)?);
    key.verify_strict(&message,&Signature::from_bytes(&signature)).map_err(|_| invalid())
}

pub(crate) fn adopt(
    db: &mut Connection, c: &Context, operation: &str, receipt: &Value, sources: &BTreeMap<String,Registration>,
) -> Result<Value> {
    current(db,c,PERMISSION)?;
    let packet = canonical(receipt)?;
    if packet.len() > 65_536 { return Err("OBSERVATION_EXCEEDS_LIMIT".into()); }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(sql)?;
    let target = identity(&tx,c,operation)?.ok_or("NOT_VISIBLE")?;
    super::native_occurrence::read_work(&tx,c,id(&target,"bindingRef")?,PERMISSION)?;
    let registration = sources.get(id(&target,"modelRef")?).ok_or("ORIGINAL_MODEL_SOURCE_NOT_REGISTERED")?;
    verify(&target,receipt,registration)?;
    let digest = hash_bytes(&packet);
    let previous: Option<String> = tx.query_row("SELECT receipt_digest FROM standing_model_result_receipts
        WHERE tenant_id=?1 AND domain_id=?2 AND operation_id=?3",params![c.tenant,c.domain,operation],
        |row|row.get(0)).optional().map_err(sql)?;
    let status = json!({"operationRef":target["operationRef"],"state":"DONE","sendAllowed":false,"receiptDigest":digest});
    if let Some(previous) = previous {
        return if previous == digest { Ok(status) } else { Err("DISPUTED".into()) };
    }

    let content = receipt["result"]["content"].as_str().ok_or("ORIGINAL_MODEL_EVIDENCE_MISMATCH")?;
    crate::risk_s1::validate_original_model_report(content)?;
    guard_risk_finish(&tx,c,operation,&receipt["result"])?;
    if tx.execute("UPDATE runtime_native_operations SET state='DONE',result_body=?4
        WHERE tenant_id=?1 AND domain_id=?2 AND operation_id=?3 AND state='UNKNOWN'",
        params![c.tenant,c.domain,operation,canonical(&receipt["result"])?]).map_err(sql)? != 1 {
        return Err("ORIGINAL_MODEL_NOT_PENDING".into());
    }
    tx.execute("INSERT INTO standing_model_result_receipts VALUES(?1,?2,?3,?4,?5)",
        params![c.tenant,c.domain,operation,digest,packet]).map_err(sql)?;
    tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
    Ok(status)
}
