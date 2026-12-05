//! Independent synthetic procurement ledger. It never reads B or D state.
use crate::protocol::{canonical, hash_bytes, quantity};
use fs2::FileExt;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
use std::{
    fs::{File, OpenOptions},
    path::Path,
};
type Result<T> = std::result::Result<T, String>;
fn err(e: rusqlite::Error) -> String {
    e.to_string()
}

pub fn business_identity(p: &Value) -> Result<Value> {
    let mut identity = json!({"obligationType":"PURCHASE_SUBMIT"});
    for key in ["organizationId", "requisitionId", "approvedBatchId"] {
        let s = p[key].as_str().ok_or("INVALID_PARAMETERS")?;
        if s.is_empty() {
            return Err("INVALID_PARAMETERS".into());
        }
        identity[key] = s.into();
    }
    Ok(identity)
}
pub fn business_key(p: &Value) -> Result<String> {
    Ok(hash_bytes(&canonical(&business_identity(p)?)?))
}
pub fn idempotency_key(p: &Value) -> Result<String> {
    Ok(format!("purchase/1:{}", business_key(p)?))
}

/// Applicable only to the fixed single-store fixture whose D and manual entry
/// paths share the same permanent admission gate. Ordinary NOT_FOUND is weaker.
pub fn complete_absence_proof(response: &Value, key: &str, old_source_fence: i64) -> bool {
    let proof = &response["absenceProof"];
    let fence = proof["closedAdmissionFence"]
        .as_str()
        .and_then(|x| quantity(x).ok());
    let watermark = proof["visibilityWatermark"]
        .as_str()
        .and_then(|x| quantity(x).ok());
    response["knowledge"] == "NOT_FOUND"
        && response["businessKey"] == key
        && response["completenessScope"]
            == json!({"businessKey":key,"source":"SYNTHETIC_SINGLE_STORE"})
        && proof["kind"] == "SOURCE_ADMISSION_CLOSED_ABSENCE"
        && proof["schemaVersion"] == "1"
        && proof["sourceAccount"] == "synthetic-account"
        && proof["effectScope"] == "synthetic-account:PURCHASE_SUBMIT"
        && proof["businessKey"] == key
        && proof["allEntrypointsFenced"] == true
        && fence.is_some_and(|f| f > old_source_fence && f > 0)
        && watermark.is_some()
        && proof["closedAdmissionFence"] == response["closedAdmissionFence"]
        && proof["visibilityWatermark"] == response["visibilityWatermark"]
}

pub struct SyntheticSource {
    db: Connection,
    _lock: File,
    validator: jsonschema::Validator,
    drop_next_reply: bool,
}

impl SyntheticSource {
    pub fn open(path: &Path) -> Result<Self> {
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path.with_extension("source-lock"))
            .map_err(|e| e.to_string())?;
        lock.try_lock_exclusive()
            .map_err(|_| "SOURCE_ALREADY_ACTIVE")?;
        let db = Connection::open(path).map_err(err)?;
        db.execute_batch(include_str!("../contracts/source.sql"))
            .map_err(|e| e.to_string())?;
        crate::storage::verify_connection(&db)?;
        let mut schema: Value =
            serde_json::from_str(include_str!("../contracts/commands.schema.json"))
                .map_err(|e| e.to_string())?;
        schema.as_object_mut().unwrap().remove("oneOf");
        schema["$ref"] = "#/$defs/PurchaseParameters".into();
        let validator = jsonschema::validator_for(&schema).map_err(|e| e.to_string())?;
        Ok(Self {
            db,
            _lock: lock,
            validator,
            drop_next_reply: false,
        })
    }
    fn validate(&self, p: &Value) -> Result<()> {
        self.validator
            .validate(p)
            .map_err(|e| format!("INVALID_PARAMETERS:{e}"))?;
        validate_purchase_totals(p)
    }
    /// Administrative fixture registration, never exposed to worker/executor credentials.
    pub fn register_approved_fixture(&mut self, p: &Value) -> Result<()> {
        self.validate(p)?;
        let body = canonical(p)?;
        self.db
            .execute(
                "INSERT INTO fixtures VALUES(?1,?2,?3,?4)",
                params![
                    business_key(p)?,
                    hash_bytes(&body),
                    quantity(p["expectedRequisitionRevision"].as_str().unwrap())?,
                    body
                ],
            )
            .map_err(err)?;
        Ok(())
    }
    pub fn inject_drop_next_reply(&mut self) {
        self.drop_next_reply = true;
    }
    pub fn close_admission(&mut self, fence: i64) -> Result<()> {
        if self
            .db
            .execute(
                "UPDATE gate SET fence=?1,closed=1 WHERE id=1 AND fence<?1",
                [fence],
            )
            .map_err(err)?
            != 1
        {
            return Err("STALE_FENCE".into());
        }
        Ok(())
    }
    /// Private source administrator only: a new generation fences every older
    /// sender, including manual entry. Existing business effects remain unique.
    pub fn resume_admission(&mut self, fence: i64) -> Result<()> {
        if self
            .db
            .execute(
                "UPDATE gate SET fence=?1,closed=0 WHERE id=1 AND fence<?1",
                [fence],
            )
            .map_err(err)?
            != 1
        {
            return Err("STALE_FENCE".into());
        }
        Ok(())
    }
    pub fn create(
        &mut self,
        p: &Value,
        key: &str,
        provider_key: &str,
        fence: i64,
        manual: bool,
    ) -> Result<Value> {
        self.validate(p)?;
        if key != business_key(p)? || provider_key != idempotency_key(p)? {
            return Err("INVALID_BUSINESS_IDENTITY".into());
        }
        let body = canonical(p)?;
        let digest = hash_bytes(&body);
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(err)?;
        let (current, closed): (i64, bool) = tx
            .query_row("SELECT fence,closed FROM gate WHERE id=1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .map_err(err)?;
        let existing: Option<(String, String, i64)> = tx
            .query_row(
                "SELECT parameters_digest,order_id,revision FROM orders WHERE business_key=?1",
                [key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(err)?;
        let origin = if manual { "MANUAL" } else { "D" };
        let mut result = if let Some((old, order, revision)) = existing {
            if old == digest {
                json!({"knowledge":"CONFIRMED","orderId":order,"sourceRevision":revision.to_string(),"idempotencyHit":true,"totalMinor":p["totalMinor"],"finalFlag":true})
            } else {
                json!({"error":"BUSINESS_CONFLICT"})
            }
        } else if closed || fence != current {
            json!({"error":"SOURCE_FENCED"})
        } else {
            let fixture: Option<(String, i64)> = tx
                .query_row(
                    "SELECT approved_digest,revision FROM fixtures WHERE business_key=?1",
                    [key],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(err)?;
            if fixture
                != Some((
                    digest.clone(),
                    quantity(p["expectedRequisitionRevision"].as_str().unwrap())?,
                ))
            {
                json!({"error":"SOURCE_CONDITION_FAILED"})
            } else {
                let order = format!("synthetic-order:{key}");
                tx.execute(
                    "INSERT INTO orders VALUES(?1,?2,?3,?4,1,?5,?6)",
                    params![
                        key,
                        provider_key,
                        digest,
                        order,
                        quantity(p["totalMinor"].as_str().unwrap())?,
                        body
                    ],
                )
                .map_err(err)?;
                tx.execute("INSERT INTO bills VALUES(?1,?2,'PURCHASE','TEST_CNY_FEN',?3,?1,1,'LIVE_SOURCE_COMMIT')",params![format!("purchase:{key}"),key,quantity(p["totalMinor"].as_str().unwrap())?]).map_err(err)?;
                json!({"knowledge":"CONFIRMED","orderId":order,"sourceRevision":"1","idempotencyHit":false,"totalMinor":p["totalMinor"],"finalFlag":true})
            }
        };
        if result.get("knowledge").is_some() {
            result["businessKey"] = key.into();
            result["parametersDigest"] = digest.clone().into();
        }
        tx.execute("INSERT INTO requests(origin,business_key,parameters_digest,result) VALUES(?1,?2,?3,?4)",params![origin,key,digest,result.to_string()]).map_err(err)?;
        tx.commit().map_err(err)?;
        if self.drop_next_reply {
            self.drop_next_reply = false;
            return Err("INJECTED_REPLY_LOSS_AFTER_SOURCE_COMMIT".into());
        }
        Ok(result)
    }
    pub fn query_original(&mut self, key: &str) -> Result<Value> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(err)?;
        let found:Option<(String,String,i64,i64)>=tx.query_row("SELECT order_id,parameters_digest,revision,total_minor FROM orders WHERE business_key=?1",[key],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(err)?;
        let watermark: i64 = tx
            .query_row("SELECT coalesce(max(seq),0) FROM requests", [], |r| {
                r.get(0)
            })
            .map_err(err)?;
        let (fence, closed): (i64, bool) = tx
            .query_row("SELECT fence,closed FROM gate WHERE id=1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .map_err(err)?;
        let mut result = match found {
            Some((order, digest, revision, total)) => {
                json!({"knowledge":"CONFIRMED","businessKey":key,"orderId":order,"parametersDigest":digest,"sourceRevision":revision.to_string(),"totalMinor":total.to_string(),"finalFlag":true})
            }
            None => json!({"knowledge":"NOT_FOUND","businessKey":key,"finalFlag":false}),
        };
        result["visibilityWatermark"] = watermark.to_string().into();
        result["completenessScope"] = json!({"businessKey":key,"source":"SYNTHETIC_SINGLE_STORE"});
        if closed {
            result["closedAdmissionFence"] = fence.to_string().into();
            if result["knowledge"] == "NOT_FOUND" {
                result["absenceProof"] = json!({"kind":"SOURCE_ADMISSION_CLOSED_ABSENCE","schemaVersion":"1","sourceAccount":"synthetic-account","effectScope":"synthetic-account:PURCHASE_SUBMIT","businessKey":key,"closedAdmissionFence":fence.to_string(),"visibilityWatermark":watermark.to_string(),"allEntrypointsFenced":true});
            }
        }
        tx.execute(
            "INSERT INTO queries(business_key,result) VALUES(?1,?2)",
            params![key, result.to_string()],
        )
        .map_err(err)?;
        Self::bill_query(&tx, key)?;
        tx.commit().map_err(err)?;
        Ok(result)
    }
    fn bill_query(tx: &rusqlite::Transaction<'_>, key: &str) -> Result<()> {
        let id = format!("query:{}", tx.last_insert_rowid());
        tx.execute("INSERT INTO bills VALUES(?1,?2,'QUERY','TEST_QUERY_UNITS',1,?1,1,'LIVE_SOURCE_COMMIT')",params![id,key]).map_err(err)?;
        Ok(())
    }
    /// Administrative source oracle. A real bill observer still needs its own authorization.
    pub fn bills(&self, key: &str) -> Result<Value> {
        let rows:Vec<Value>=self.db.prepare("SELECT bill_id,dimension,unit,amount,billable_invocation,origin FROM bills WHERE business_key=?1 ORDER BY bill_id").map_err(err)?
            .query_map([key],|r|Ok(json!({"billId":r.get::<_,String>(0)?,"dimension":r.get::<_,String>(1)?,"unit":r.get::<_,String>(2)?,"amount":r.get::<_,i64>(3)?.to_string(),"billableInvocation":r.get::<_,String>(4)?,"origin":r.get::<_,String>(5)?,"sourceRevision":"1","finality":true}))).map_err(err)?.collect::<std::result::Result<_,_>>().map_err(err)?;
        Ok(
            json!({"sourceAccount":"synthetic-account","businessKey":key,"bills":rows,"billingProfile":"SYNTHETIC_PURCHASE_ONCE_AND_EACH_QUERY"}),
        )
    }
    pub fn oracle(&self) -> Result<Value> {
        let count = |table: &str| {
            self.db
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| {
                    r.get::<_, i64>(0)
                })
                .map_err(err)
        };
        let hits: i64 = self
            .db
            .query_row(
                "SELECT count(*) FROM requests WHERE json_extract(result,'$.idempotencyHit')=1",
                [],
                |r| r.get(0),
            )
            .map_err(err)?;
        Ok(
            json!({"receivedRequests":count("requests")?,"uniqueBusinessEffects":count("orders")?,"queryCalls":count("queries")?,"idempotencyHits":hits}),
        )
    }
    pub fn query_scope(&mut self, scope: &str) -> Result<Value> {
        if scope != "synthetic-account:PURCHASE_SUBMIT" {
            return Err("INVALID_SCOPE".into());
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(err)?;
        let rows:Vec<Value>=tx.prepare("SELECT business_key,order_id,parameters_digest,revision,total_minor FROM orders ORDER BY business_key").map_err(err)?
            .query_map([],|r|Ok(json!({"businessKey":r.get::<_,String>(0)?,"orderId":r.get::<_,String>(1)?,"parametersDigest":r.get::<_,String>(2)?,"sourceRevision":r.get::<_,i64>(3)?.to_string(),"totalMinor":r.get::<_,i64>(4)?.to_string()}))).map_err(err)?.collect::<std::result::Result<_,_>>().map_err(err)?;
        let result = json!({"scope":scope,"coverage":"FULL_SYNTHETIC_ACCOUNT_HISTORY","orders":rows,"originalActionIdentity":"NOT_AVAILABLE_FROM_SOURCE","admissionClosed":false});
        tx.execute(
            "INSERT INTO queries(business_key,result) VALUES('*',?1)",
            [result.to_string()],
        )
        .map_err(err)?;
        Self::bill_query(&tx, "*")?;
        tx.commit().map_err(err)?;
        Ok(result)
    }
}

/// Exact synthetic purchase totals shared by Source and recovery-proof validation.
pub fn validate_purchase_totals(p: &Value) -> Result<()> {
    let total = quantity(p["totalMinor"].as_str().ok_or("INVALID_PARAMETERS")?)?;
    let mut sum = 0i128;
    let mut ids = std::collections::BTreeSet::new();
    for line in p["lineItems"].as_array().ok_or("INVALID_PARAMETERS")? {
        let count = quantity(line["quantity"].as_str().ok_or("INVALID_PARAMETERS")?)?;
        let price = quantity(
            line["unitPriceMinor"]
                .as_str()
                .ok_or("INVALID_PARAMETERS")?,
        )?;
        if count == 0 || !ids.insert(line["itemId"].as_str().ok_or("INVALID_PARAMETERS")?) {
            return Err("INVALID_PARAMETERS".into());
        }
        sum = sum
            .checked_add(count as i128 * price as i128)
            .ok_or("INVALID_PARAMETERS")?;
    }
    if sum != total as i128 || total == 0 {
        return Err("INVALID_TOTAL".into());
    }
    Ok(())
}
