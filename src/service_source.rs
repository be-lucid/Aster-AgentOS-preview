//! Independent, fixed synthetic service source. No B ledger or authority is consulted.
//! Acceptance consumes the sole execution opportunity before the executor is called.
use crate::protocol::{canonical, hash_bytes, object_id};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::path::Path;
type Result<T> = std::result::Result<T, String>;
const REQUEST_REJECTION_RETENTION: i64 = 128;
pub struct ServiceSource {
    db: Connection,
    _namespace: Vec<std::fs::File>,
}
impl ServiceSource {
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_store(path, None)
    }

    pub fn open_signed(path: &Path, public_key: &str, state_path: &str) -> Result<Self> {
        Self::open_store(path, Some((public_key, state_path)))
    }

    fn open_store(path: &Path, signer: Option<(&str, &str)>) -> Result<Self> {
        let namespace = crate::private_storage::sqlite_namespace(path)?;
        let mut db = if let Some((public_key, state_path)) = signer {
            // Verify the same handle that serves and records all business requests.
            // A missing, replaced, or legacy unsigned store cannot become a new signed ledger.
            let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
                .map_err(|_| "SOURCE_ORIGINAL_DATABASE_REQUIRED".to_string())?;
            db.execute_batch("PRAGMA trusted_schema=OFF").map_err(|e| e.to_string())?;
            let tables: i64 = db.query_row("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name='source_signing_identity'",
                [], |row| row.get(0)).map_err(|_| "SOURCE_LEDGER_IDENTITY_REQUIRED".to_string())?;
            if tables != 1 { return Err("SOURCE_LEDGER_IDENTITY_REQUIRED".into()); }
            let identity: (String, String) = db.query_row(
                "SELECT public_key,state_path FROM source_signing_identity WHERE singleton=1", [],
                |row| Ok((row.get(0)?, row.get(1)?))).map_err(|_| "SOURCE_LEDGER_IDENTITY_REQUIRED".to_string())?;
            if identity.0 != public_key || identity.1 != state_path {
                return Err("SOURCE_LEDGER_SIGNING_IDENTITY_MISMATCH".into());
            }
            db
        } else {
            Connection::open(path).map_err(|e| e.to_string())?
        };
        crate::private_storage::validate_secret(path)?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS service_calls(account TEXT NOT NULL,generation TEXT NOT NULL,correlation TEXT NOT NULL,fingerprint TEXT NOT NULL,invocation TEXT NOT NULL UNIQUE,request BLOB NOT NULL,result BLOB,cancel_requested INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(account,generation,correlation));").map_err(|e|e.to_string())?;
        if rusqlite::version_number() < 3_051_003 {
            return Err("UNQUALIFIED_SQLITE".into());
        }
        db.execute_batch("CREATE TABLE IF NOT EXISTS service_usage_events(account TEXT NOT NULL,generation TEXT NOT NULL,correlation TEXT NOT NULL,revision INTEGER NOT NULL,charged TEXT NOT NULL,finality INTEGER NOT NULL,PRIMARY KEY(account,generation,correlation,revision));").map_err(|e|e.to_string())?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS source_events(account TEXT NOT NULL,generation TEXT NOT NULL,correlation TEXT NOT NULL,seq INTEGER NOT NULL,body BLOB NOT NULL,PRIMARY KEY(account,generation,correlation,seq));").map_err(|e|e.to_string())?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS source_requests(seq INTEGER PRIMARY KEY AUTOINCREMENT,route TEXT NOT NULL,account TEXT NOT NULL,generation TEXT NOT NULL,correlation TEXT NOT NULL,request_digest TEXT NOT NULL);").map_err(|e|e.to_string())?;
        migrate_request_bindings(&mut db)?;
        Ok(Self { db, _namespace: namespace })
    }
    fn identity(account: &str, generation: &str, correlation: &str) -> Result<()> {
        if account != "phase2-scripted"
            || generation != "1"
            || correlation.is_empty()
            || correlation.len() > 512
        {
            return Err("SOURCE_IDENTITY_DENIED".into());
        }
        Ok(())
    }
    pub fn accept(&mut self, r: &Value) -> Result<Value> {
        let s = |k: &str| r[k].as_str().ok_or("INVALID_SERVICE_REQUEST".to_string());
        let (a, g, c) = (s("account")?, s("generation")?, s("clientCorrelation")?);
        Self::identity(a, g, c)?;
        let bytes = canonical(r)?;
        let fp = hash_bytes(&bytes);
        let tx = self.db.transaction().map_err(|e| e.to_string())?;
        let prior:Option<String>=tx.query_row("SELECT fingerprint FROM service_calls WHERE account=?1 AND generation=?2 AND correlation=?3",params![a,g,c],|r|r.get(0)).optional().map_err(|e|e.to_string())?;
        if let Some(prior) = prior {
            if prior != fp {
                return Err("IDEMPOTENCY_CONFLICT".into());
            }
            tx.commit().map_err(|e| e.to_string())?;
            let mut q = self.query(a, g, c)?;
            q["executeAllowed"] = false.into();
            return Ok(q);
        }
        if r.as_object().is_none_or(|o| o.len() != 5)
            || r["input"] != json!({"task":"fixed-report-v1"})
            || r["maximum"] != "6"
        {
            return Err("SOURCE_CONTRACT_REQUIRED".into());
        }
        let invocation = object_id("service-invocation", &[a, g, c]);
        tx.execute("INSERT INTO service_calls(account,generation,correlation,fingerprint,invocation,request) VALUES(?1,?2,?3,?4,?5,?6)",params![a,g,c,fp,invocation,bytes]).map_err(|e|e.to_string())?;
        tx.execute(
            "INSERT INTO service_usage_events VALUES(?1,?2,?3,1,'2',0)",
            params![a, g, c],
        )
        .map_err(|e| e.to_string())?;
        event(
            &tx,
            a,
            g,
            c,
            "STATUS",
            json!({"terminal":false,"costFinal":false,"charged":"2","knowledge":"ACCEPTED"}),
        )?;
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        let mut q = self.query(a, g, c)?;
        q["executeAllowed"] = true.into();
        Ok(q)
    }
    pub fn query(&self, a: &str, g: &str, c: &str) -> Result<Value> {
        Self::identity(a, g, c)?;
        let row:Option<(String,Option<Vec<u8>>,bool)>=self.db.query_row("SELECT invocation,result,cancel_requested FROM service_calls WHERE account=?1 AND generation=?2 AND correlation=?3",params![a,g,c],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(|e|e.to_string())?;
        let Some((invocation, result, cancel)) = row else {
            return Ok(
                json!({"knowledge":"NOT_FOUND","neverAccepted":false,"account":a,"generation":g,"clientCorrelation":c}),
            );
        };
        let terminal = result.is_some();
        let event_head:i64=self.db.query_row("SELECT coalesce(max(seq),0) FROM source_events WHERE account=?1 AND generation=?2 AND correlation=?3",params![a,g,c],|r|r.get(0)).map_err(|e|e.to_string())?;
        let result = result
            .map(|r| serde_json::from_slice::<Value>(&r).map_err(|e| e.to_string()))
            .transpose()?;
        let mut statement=self.db.prepare("SELECT revision,charged,finality FROM service_usage_events WHERE account=?1 AND generation=?2 AND correlation=?3 ORDER BY revision").map_err(|e|e.to_string())?;
        let usage=statement.query_map(params![a,g,c],|row|Ok(json!({"revision":row.get::<_,i64>(0)?.to_string(),"charged":row.get::<_,String>(1)?,"finalFlag":row.get::<_,bool>(2)?}))).map_err(|e|e.to_string())?.collect::<std::result::Result<Vec<Value>,_>>().map_err(|e|e.to_string())?;
        let usage_revision = usage
            .last()
            .map(|v| v["revision"].clone())
            .unwrap_or(json!(if terminal { "2" } else { "1" }));
        let mut value = json!({"account":a,"generation":g,"clientCorrelation":c,"invocationId":invocation,"knowledge":if terminal{"TERMINAL"}else{"ACCEPTED"},"terminal":terminal,"costFinal":terminal,"charged":if terminal{"4"}else{"2"},"usageRevision":usage_revision,"usageHistory":usage,"maximum":"6","currency":"TEST_CREDIT","cancelRequested":cancel,"noFurtherExecution":terminal,"inflightDispatchCleared":terminal,"result":result,"retention":"NO_DELETE_IN_FIXED_SOURCE_CONTRACT","executeAllowed":false});
        value["eventHead"] = json!(event_head.to_string());
        value["costKnown"] = json!(terminal || !usage.is_empty());
        if !terminal && usage.is_empty() {
            value["charged"] = Value::Null;
        }
        Ok(value)
    }
    pub fn finish(&mut self, a: &str, g: &str, c: &str, result: &Value) -> Result<Value> {
        Self::identity(a, g, c)?;
        if result["providerRequests"] != "0"
            || result["sdkCalls"] != "1"
            || result["report"]
                .as_str()
                .is_none_or(|s| s.len() > 1024 * 1024)
        {
            return Err("SOURCE_EXECUTOR_PROOF_REQUIRED".into());
        }
        let bytes = canonical(result)?;
        let old:Option<Option<Vec<u8>>>=self.db.query_row("SELECT result FROM service_calls WHERE account=?1 AND generation=?2 AND correlation=?3",params![a,g,c],|r|r.get(0)).optional().map_err(|e|e.to_string())?;
        match old {
            None => return Err("ORIGINAL_CALL_REQUIRED".into()),
            Some(Some(old)) if old != bytes => return Err("DISPUTED".into()),
            _ => {}
        }
        let tx = self.db.transaction().map_err(|e| e.to_string())?;
        let changed=tx.execute("UPDATE service_calls SET result=?4 WHERE account=?1 AND generation=?2 AND correlation=?3 AND result IS NULL",params![a,g,c,bytes]).map_err(|e|e.to_string())?;
        // Only new-contract calls have the original revision 1 event. Never fabricate
        // invoice history for a pre-migration source row.
        if changed == 1 {
            event(
                &tx,
                a,
                g,
                c,
                "USAGE",
                json!({"terminal":false,"costFinal":false,"charged":"4","knowledge":"ACCEPTED"}),
            )?;
            event(
                &tx,
                a,
                g,
                c,
                "FINALITY",
                json!({"terminal":true,"costFinal":true,"charged":"4","knowledge":"TERMINAL","noFurtherExecution":true,"inflightDispatchCleared":true,"result":result}),
            )?;
            tx.execute("INSERT INTO service_usage_events SELECT ?1,?2,?3,2,'4',0 WHERE EXISTS(SELECT 1 FROM service_usage_events WHERE account=?1 AND generation=?2 AND correlation=?3 AND revision=1)",params![a,g,c]).map_err(|e|e.to_string())?;
            tx.execute("INSERT INTO service_usage_events SELECT ?1,?2,?3,3,'4',1 WHERE EXISTS(SELECT 1 FROM service_usage_events WHERE account=?1 AND generation=?2 AND correlation=?3 AND revision=1)",params![a,g,c]).map_err(|e|e.to_string())?;
        }
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        self.query(a, g, c)
    }
    pub fn cancel(&mut self, a: &str, g: &str, c: &str) -> Result<Value> {
        Self::identity(a, g, c)?;
        let tx = self.db.transaction().map_err(|e| e.to_string())?;
        let exists:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM service_calls WHERE account=?1 AND generation=?2 AND correlation=?3)",params![a,g,c],|r|r.get(0)).map_err(|e|e.to_string())?;
        if !exists {
            return Err("ORIGINAL_CALL_REQUIRED".into());
        }
        let changed=tx.execute("UPDATE service_calls SET cancel_requested=1 WHERE account=?1 AND generation=?2 AND correlation=?3 AND cancel_requested=0",params![a,g,c]).map_err(|e|e.to_string())?;
        if changed == 1 {
            event(
                &tx,
                a,
                g,
                c,
                "CANCEL_ACK",
                json!({"terminal":false,"costFinal":false,"cancelRequested":true,"knowledge":"ACCEPTED","noFurtherExecution":false,"inflightDispatchCleared":false}),
            )?;
        }
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        self.query(a, g, c)
    }
    pub fn events(&self, a: &str, g: &str, c: &str, after: i64) -> Result<Value> {
        Self::identity(a, g, c)?;
        let head:i64=self.db.query_row("SELECT coalesce(max(seq),0) FROM source_events WHERE account=?1 AND generation=?2 AND correlation=?3",params![a,g,c],|r|r.get(0)).map_err(|e|e.to_string())?;
        if after < 0 || after > head {
            return Err("SOURCE_CURSOR_GAP".into());
        }
        let mut statement=self.db.prepare("SELECT seq,body FROM source_events WHERE account=?1 AND generation=?2 AND correlation=?3 AND seq>?4 ORDER BY seq LIMIT 1024").map_err(|e|e.to_string())?;
        let events = statement
            .query_map(params![a, g, c, after], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))
            })
            .map_err(|e| e.to_string())?
            .map(|row| {
                let (seq, bytes) = row.map_err(|e| e.to_string())?;
                let body: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
                Ok(json!({"cursor":seq.to_string(),"body":body}))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(json!({"head":head.to_string(),"events":events}))
    }
    pub fn counts(&self) -> Result<Value> {
        let (accepted, finished): (i64, i64) = self
            .db
            .query_row(
                "SELECT count(*),coalesce(sum(result IS NOT NULL),0) FROM service_calls",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| e.to_string())?;
        let (invoke,query,cancel,events,bound):(i64,i64,i64,i64,i64)=self.db.query_row(
            "SELECT count(*) FILTER (WHERE route='invoke'),count(*) FILTER (WHERE route='query'),
                    count(*) FILTER (WHERE route='cancel'),count(*) FILTER (WHERE route='events'),
                    count(request_nonce) FROM source_requests",
            [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))
        ).map_err(|e|e.to_string())?;
        // The newest retained sequence is the cumulative count since audit initialization.
        let (conflicts, retained): (i64, i64) = self.db.query_row(
            "SELECT coalesce(max(seq),0),count(*) FROM source_request_rejections",
            [], |r| Ok((r.get(0)?, r.get(1)?)),
        ).map_err(|e| e.to_string())?;
        Ok(
            json!({"acceptances":accepted,"executions":finished,"providerRequests":0,"invokeRequests":invoke,"queryRequests":query,"cancelRequests":cancel,"eventConnections":events,"boundPostRequests":bound,"unboundPostRequests":invoke+query+cancel-bound,"nonceConflictRequests":conflicts,"retainedNonceConflictRequests":retained,"requestAuditBaseline":if accepted>0&&invoke==0{"LEGACY_REQUEST_COUNT_UNKNOWN"}else{"CURRENT_RECEIVER_LOG"}}),
        )
    }
    pub fn received(&mut self, route: &str, envelope: &Value) -> Result<Value> {
        let nonce = envelope.get("requestNonce").and_then(Value::as_str);
        let operation = envelope.get("operation").and_then(Value::as_str);
        let mut request = envelope.clone();
        let fields = request.as_object_mut().ok_or("INVALID_SERVICE_REQUEST")?;
        let envelope_digest = match (route, operation) {
            ("events", None) if !fields.contains_key("requestNonce") && !fields.contains_key("operation") => None,
            ("invoke", Some("service.invoke.1")) | ("cancel", Some("service.cancel.1"))
                | ("query", Some("service.query.1" | "service.cancel.query.1")) => {
                let valid = nonce.is_some_and(|n| n.len() == 64 &&
                    n.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
                if !valid { return Err("SOURCE_REQUEST_BINDING_REQUIRED".into()); }
                fields.remove("requestNonce");
                fields.remove("operation");
                Some(hash_bytes(&canonical(envelope)?))
            }
            ("invoke" | "query" | "cancel" | "events", _) => return Err("SOURCE_REQUEST_BINDING_REQUIRED".into()),
            _ => return Err("SOURCE_ROUTE_DENIED".into()),
        };
        let a = request["account"]
            .as_str()
            .ok_or("INVALID_SERVICE_REQUEST")?;
        let g = request["generation"]
            .as_str()
            .ok_or("INVALID_SERVICE_REQUEST")?;
        let correlation = request[if route == "invoke" {
            "clientCorrelation"
        } else {
            "correlation"
        }]
        .as_str()
        .ok_or("INVALID_SERVICE_REQUEST")?;
        Self::identity(a, g, correlation)?;
        let business_digest = hash_bytes(&canonical(&request)?);
        let tx = self.db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        if let (Some(nonce), Some(digest)) = (nonce, envelope_digest.as_deref()) {
            let prior: Option<String> = tx.query_row(
                "SELECT envelope_digest FROM source_requests WHERE request_nonce=?1 LIMIT 1",
                [nonce], |r| r.get(0)).optional().map_err(|e| e.to_string())?;
            if let Some(original) = prior.filter(|original| original != digest) {
                // Snapshot only irreversible digests; a rejection never reaches the business tables.
                tx.execute("INSERT INTO source_request_rejections
                    (seq,reason,nonce_digest,original_envelope_digest,rejected_envelope_digest)
                    SELECT coalesce(max(seq),0)+1,'SOURCE_REQUEST_NONCE_CONFLICT',?1,?2,?3
                    FROM source_request_rejections",
                    params![hash_bytes(nonce.as_bytes()), original, digest]).map_err(|e| e.to_string())?;
                tx.execute("DELETE FROM source_request_rejections WHERE seq <=
                    (SELECT max(seq) FROM source_request_rejections)-?1",
                    [REQUEST_REJECTION_RETENTION]).map_err(|e| e.to_string())?;
                tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
                return Err("SOURCE_REQUEST_NONCE_CONFLICT".into());
            }
        }
        // One row per authenticated arrival, including an exact transport repeat.
        // Business idempotency and execution opportunities are owned by accept().
        tx.execute("INSERT INTO source_requests(route,account,generation,correlation,request_digest,
                    request_nonce,operation,envelope_digest) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                   params![route,a,g,correlation,business_digest,nonce,operation,envelope_digest])
            .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        Ok(json!({"recorded":true}))
    }
}

fn migrate_request_bindings(db: &mut Connection) -> Result<()> {
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| e.to_string())?;
    let columns: i64 = tx.query_row("SELECT count(*) FROM pragma_table_info('source_requests')
        WHERE name IN ('request_nonce','operation','envelope_digest')", [], |r| r.get(0))
        .map_err(|e| e.to_string())?;
    match columns {
        0 => tx.execute_batch("ALTER TABLE source_requests ADD COLUMN request_nonce TEXT;
                              ALTER TABLE source_requests ADD COLUMN operation TEXT;
                              ALTER TABLE source_requests ADD COLUMN envelope_digest TEXT;")
            .map_err(|e| e.to_string())?,
        3 => (),
        _ => return Err("SOURCE_REQUEST_AUDIT_SCHEMA_INCOMPLETE".into()),
    }
    // Prior POST rows retain NULL occurrence fields. Stream opens are identified by route.
    tx.execute_batch("CREATE INDEX IF NOT EXISTS source_requests_nonce ON source_requests(request_nonce)
                      WHERE request_nonce IS NOT NULL;
                      CREATE TABLE IF NOT EXISTS source_request_rejections(
                        seq INTEGER PRIMARY KEY CHECK(seq>0),
                        reason TEXT NOT NULL CHECK(reason='SOURCE_REQUEST_NONCE_CONFLICT'),
                        nonce_digest TEXT NOT NULL CHECK(length(nonce_digest)=64),
                        original_envelope_digest TEXT NOT NULL CHECK(length(original_envelope_digest)=64),
                        rejected_envelope_digest TEXT NOT NULL CHECK(length(rejected_envelope_digest)=64
                            AND rejected_envelope_digest<>original_envelope_digest))").map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())
}
fn event(db: &Connection, a: &str, g: &str, c: &str, kind: &str, mut body: Value) -> Result<()> {
    body["account"] = json!(a);
    body["generation"] = json!(g);
    body["clientCorrelation"] = json!(c);
    let value = json!({"kind":kind,"source":body});
    db.execute("INSERT INTO source_events SELECT ?1,?2,?3,coalesce(max(seq),0)+1,?4 FROM source_events WHERE account=?1 AND generation=?2 AND correlation=?3",params![a,g,c,canonical(&value)?]).map_err(|e|e.to_string())?;
    Ok(())
}
