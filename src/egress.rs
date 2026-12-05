//! D owns its own durable send opportunity and observation spool, independent of B.
use crate::protocol::object_id as oid;
use crate::protocol::{canonical, hash_bytes};
use fs2::FileExt;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::{File, OpenOptions},
    path::Path,
};
type Result<T> = std::result::Result<T, String>;
const KEY_IDENTITY_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS d_observation_key_identity(
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), verifier TEXT NOT NULL)";
#[path = "s2_egress.rs"]
mod guarded;
pub use guarded::Cut;
#[path = "first_send_egress.rs"]
mod first_send;
#[cfg(test)]
#[path = "first_send_egress_tests.rs"]
mod first_send_tests;

#[cfg(test)]
mod original_key_tests {
    use super::*;

    #[test]
    fn c54_recording_an_identity_requires_the_stored_verifier_to_match() {
        let mut db = Connection::open_in_memory().unwrap();
        let tx = db.transaction().unwrap();
        Egress::record_key_identity(&tx, "original").unwrap();
        Egress::record_key_identity(&tx, "original").unwrap();
        assert_eq!(Egress::record_key_identity(&tx, "different").unwrap_err(),
                   "D_ORIGINAL_OBSERVATION_KEY_REQUIRED");
        Egress::check_identity_marker(&tx, "original").unwrap();
    }

    #[test]
    fn c54_private_admission_preserves_the_verified_connection_and_rejects_before_schema_setup() {
        let key = [7; 32];
        let verifier = crate::service_http::observation_mac(&key, "agentos-d-key-continuity/1", b"");
        for pending in [false, true] {
            let area = tempfile::tempdir().unwrap();
            let path = area.path().join("original.db");
            let lock = Egress::writer_lock(&path, 1, true).unwrap();
            let mut db = Connection::open(&path).unwrap();
            db.execute_batch("CREATE TEMP TABLE connection_witness(value); INSERT INTO connection_witness VALUES(71)").unwrap();
            let initial = db.transaction().unwrap();
            Egress::record_key_identity(&initial, &verifier).unwrap();
            initial.commit().unwrap();
            assert_eq!(Egress::claim_original_identity(&mut db, &key, "different", pending).unwrap_err(),
                       "D_ORIGINAL_OBSERVATION_KEY_REQUIRED");
            let catalog: Vec<String> = db.prepare("SELECT name FROM sqlite_schema ORDER BY name").unwrap()
                .query_map([], |r| r.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
            assert_eq!(catalog, ["d_observation_key_identity"]);
            Egress::claim_original_identity(&mut db, &key, &verifier, pending).unwrap();
            // The witness belongs to the SQLite connection, independently of the ledger pathname.
            let admitted = Egress::install_schema(db, 1, 128 * 1024 * 1024, lock).unwrap();
            assert_eq!(admitted.db.query_row("SELECT value FROM connection_witness", [], |r| r.get::<_, i64>(0)).unwrap(), 71);
            assert_eq!(admitted.db.query_row("SELECT count(*) FROM send_journal", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
        }
    }

    #[test]
    fn c54_private_original_open_cannot_create_a_missing_database() {
        let area = tempfile::tempdir().unwrap();
        let path = area.path().join("missing.db");
        assert!(Egress::open_existing(&path).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn c53_legacy_key_migration_requires_a_verified_original_before_writing() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("../contracts/egress.sql")).unwrap();
        let key = [7u8; 32];
        let verifier = crate::service_http::observation_mac(&key, "agentos-d-key-continuity/1", b"");
        let check = || Egress::check_original_key(&db, &key, &verifier);
        assert_eq!(check().unwrap_err(), "D_ORIGINAL_OBSERVATION_KEY_REQUIRED");
        db.execute("INSERT INTO send_journal VALUES('t','d','a','grant','SEND_STARTED')", []).unwrap();
        assert_eq!(check().unwrap_err(), "D_ORIGINAL_OBSERVATION_KEY_REQUIRED");
        let body = br#"{"knowledge":"POSSIBLE"}"#.as_slice();
        db.execute("INSERT INTO observation_spool VALUES('t','d','a','o',?1)", [body]).unwrap();
        assert_eq!(check().unwrap_err(), "D_ORIGINAL_OBSERVATION_KEY_REQUIRED");
        assert_eq!(db.query_row("SELECT count(*) FROM sqlite_schema WHERE name='d_observation_key_identity'",
            [], |row|row.get::<_,i64>(0)).unwrap(), 0);
        let tag = crate::service_http::observation_mac(&key, "grant", body);
        db.execute("INSERT INTO observation_auth VALUES('t','d','a',?1)", [tag]).unwrap();
        assert!(check().is_ok());
        assert!(Egress::check_original_key(&db, &[9;32], "different").is_err());
    }

    #[test]
    fn c53_interrupted_key_identity_initialization_can_resume_with_original_key() {
        let area = tempfile::tempdir().unwrap();
        let path = area.path().join("original.db");
        let key = [7u8; 32];
        let verifier = crate::service_http::observation_mac(&key, "agentos-d-key-continuity/1", b"");
        for after_insert in [false, true] {
            let mut db = Connection::open(&path).unwrap();
            db.execute_batch(include_str!("../contracts/egress.sql")).unwrap();
            let tx = db.transaction().unwrap();
            tx.execute_batch(KEY_IDENTITY_SCHEMA).unwrap();
            if after_insert { Egress::record_key_identity(&tx, &verifier).unwrap(); }
            // Drop an uncommitted transaction at either cut, then cold-open the original DB.
            drop(tx);
            drop(db);
            let reopened = Connection::open(&path).unwrap();
            let tables: i64 = reopened.query_row("SELECT count(*) FROM sqlite_schema
                WHERE name='d_observation_key_identity'", [], |r|r.get(0)).unwrap();
            assert_eq!(tables, 0);
            assert_eq!(Egress::check_original_key(&reopened, &key, &verifier).unwrap_err(),
                "D_ORIGINAL_OBSERVATION_KEY_REQUIRED");
        }
        let mut db = Connection::open(&path).unwrap();
        let tx = db.transaction().unwrap();
        Egress::record_key_identity(&tx, &verifier).unwrap();
        tx.commit().unwrap();
        assert!(Egress::check_original_key(&db, &key, &verifier).is_ok());
        assert!(Egress::check_original_key(&db, &[0;32], "other").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn c53_provisioning_prefixes_cold_resume_same_key_before_any_dispatch() {
        let area = tempfile::tempdir().unwrap();
        for cut in 0..4 {
            let path = area.path().join(format!("d-{cut}.db"));
            let lock = Egress::writer_lock(&path, 1, true).unwrap();
            let key = crate::private_storage::observation_key(&path, true, true).unwrap();
            assert!(key.initializing());
            let original = key.material.clone();
            let verifier = crate::service_http::observation_mac(&original, "agentos-d-key-continuity/1", b"");
            if cut >= 1 {
                Egress::publish_initial_identity(&path, &verifier).unwrap();
            }
            if cut >= 2 {
                let provisioned = Egress::open_locked(&path, 1, 128 * 1024 * 1024, lock).unwrap();
                if cut == 3 { key.register().unwrap(); }
                drop(provisioned);
            } else { drop(lock); }
            drop(key);
            let admitted = Egress::open_private(&path, 1, true).unwrap();
            assert!(admitted.observation_key.as_ref() == Some(&original));
            let sends: i64 = admitted.db.query_row("SELECT count(*) FROM send_journal", [], |r|r.get(0)).unwrap();
            assert_eq!(sends, 0);
            drop(admitted);
            let cold = Egress::open_private(&path, 1, true).unwrap();
            assert!(cold.observation_key.as_ref() == Some(&original));
        }
    }

    #[cfg(windows)]
    #[test]
    fn c53_authenticated_legacy_path_registers_once_across_ntfs_basename_case() {
        let area = tempfile::tempdir().unwrap();
        let path = area.path().join("LegacyState.DB");
        let lock = Egress::writer_lock(&path, 1, true).unwrap();
        let db = Connection::open(&path).unwrap();
        db.execute_batch(include_str!("../contracts/egress.sql")).unwrap();
        let key = [7u8;32]; // Public test material at a fresh, suite-owned path.
        let identity = path.canonicalize().unwrap();
        let historical = crate::private_storage::registry().unwrap().join("locks").join(
            format!("d-observation-{}.key", hash_bytes(identity.to_str().unwrap().as_bytes())));
        assert!(!historical.exists());
        crate::private_storage::publish_private_leaf(&historical, &key).unwrap();
        let body = br#"{"knowledge":"POSSIBLE"}"#.as_slice();
        db.execute("INSERT INTO send_journal VALUES('t','d','a','grant','SEND_STARTED')", []).unwrap();
        db.execute("INSERT INTO observation_spool VALUES('t','d','a','o',?1)", [body]).unwrap();
        let tag = crate::service_http::observation_mac(&key,"grant",body);
        db.execute("INSERT INTO observation_auth VALUES('t','d','a',?1)", [tag]).unwrap();
        drop(db);
        drop(lock);
        let original = Egress::open_private(&path,1,true).unwrap();
        assert!(original.observation_key.as_deref() == Some(key.as_slice()));
        drop(original);
        assert!(historical.exists());
        let archived = area.path().join("original.archive");
        std::fs::rename(&path,&archived).unwrap();
        let alias = area.path().join("legacystate.db");
        match Egress::open_private(&alias,1,true) {
            Err(reason) => assert_eq!(reason, "D_ORIGINAL_DATABASE_REQUIRED"),
            Ok(_) => panic!("missing original ledger admitted"),
        }
        assert!(!path.exists());
        std::fs::rename(&archived,&path).unwrap();
        assert!(Egress::open_private(&alias,1,true).is_ok());
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendGrant {
    pub tenant: String,
    pub domain: String,
    pub attempt_id: String,
    pub subject_id: String,
    pub purpose: String,
    #[serde(with = "crate::protocol::compatible_fence")]
    pub sender_fence: i64,
    pub mapped_request_digest: String,
    pub not_after: String,
}
pub trait Transport {
    fn observation_tag(&self, _grant_digest: &str, _body: &[u8]) -> Option<String> { None }
    /// Local-only request material persisted atomically with the send opportunity.
    fn prepare_request(&mut self, _grant:&SendGrant, _mapping:&Value)->Result<Value>{Ok(Value::Null)}
    fn once_prepared(&mut self,purpose:&str,mapping:&Value,_binding:&Value)->Result<Value>{self.once(purpose,mapping)}
    /// No network is permitted here. Legacy signed responses without an original
    /// request binding must remain unproven rather than acquire invented evidence.
    fn verify_replay(&self,_grant:&SendGrant,_mapping:&Value,_binding:&Value,_raw:&Value)->Result<()>{Ok(())}
    /// Exactly one application request, with redirects, SDK retries and auth replay disabled.
    fn once(&mut self, purpose: &str, mapped_request: &Value) -> Result<Value>;
    /// Explicit typed path: implementations must use the actual authorization
    /// fence, while preserving the original mapped request bytes.
    fn once_first_send(&mut self, _purpose: &str, _mapped_request: &Value, _authorization: &Value) -> Result<Value> {
        Err("FIRST_SEND_TRANSPORT_REQUIRED".into())
    }
    /// A trusted synchronous transport may attest that returning from once leaves
    /// no socket/task/retry capable of dispatching this QUERY later. Default unknown.
    fn query_transport_settled(&self) -> bool {
        false
    }
}
pub trait Authority {
    /// Check exact persisted attempt, subject, audience, mapping, revocation, fence and freshness.
    fn recheck(&self, grant: &SendGrant) -> Result<()>;
    /// Full typed envelope must be checked against B's current authorization
    /// head, recovery, qualification, SDK start and original business read set.
    fn recheck_first_send(&self, _authorization: &Value) -> Result<()> {
        Err("FIRST_SEND_AUTHORITY_REQUIRED".into())
    }
    /// Service authenticated control at a dispatch boundary.
    /// This does not grant a sender capability or replace the transactional barrier check.
    fn control_at(&self, _boundary: &str, _install: &mut dyn FnMut(&Cut) -> Result<Value>) -> Result<()> {
        Ok(())
    }
}
fn observation_base(grant: &SendGrant) -> Value {
    json!({"observationId":oid("observation",&[&grant.attempt_id]),"attemptId":grant.attempt_id,
        "subjectId":grant.subject_id,"purpose":grant.purpose,"mappedRequestDigest":grant.mapped_request_digest})
}
pub struct Egress {
    db: Connection,
    _lock: File,
    sender_fence: i64,
    spool_capacity: i64,
    _private_namespace: Vec<File>,
    observation_key: Option<Vec<u8>>,
}
impl Egress {
    pub fn open_private(path:&Path,sender_fence:i64,old_sender_fenced:bool)->Result<Self>{
        if !old_sender_fenced || sender_fence <= 0 { return Err("OLD_SENDER_NOT_FENCED".into()); }
        let mut held=crate::private_storage::sqlite_namespace(path)?;
        let lock_path = path.with_extension("egress-lock");
        let lock_marker = b"agentos-d-private-writer/53\n";
        if lock_path.try_exists().map_err(|e|e.to_string())? {
            crate::private_storage::validate_secret(&lock_path)?;
        } else {
            crate::private_storage::publish_private_leaf(&lock_path, lock_marker)?;
        }
        let lock = Self::writer_lock(path, sender_fence, old_sender_fenced)?;
        crate::private_storage::validate_secret(&lock_path)?;
        let new_db = !path.try_exists().map_err(|e|e.to_string())?;
        if new_db {
            for suffix in ["-wal", "-shm", "-journal"] {
                if Path::new(&format!("{}{suffix}", path.display())).try_exists().map_err(|e|e.to_string())? {
                    return Err("D_ORIGINAL_DATABASE_REQUIRED".into());
                }
            }
        }
        // Check the independent key before SQLite can create or upgrade any table.
        // Original C52 writer locks are empty. Their continued existence proves
        // this location cannot be provisioned anew under a guessed filename.
        let fresh_lock = if new_db {
            let mut prefix = vec![0;lock_marker.len()];
            use std::io::Read;
            (&lock).read_exact(&mut prefix).is_ok() && prefix.as_slice() == lock_marker
        } else { false };
        let key = crate::private_storage::observation_key(path, new_db, fresh_lock)?;
        let verifier = crate::service_http::observation_mac(&key.material, "agentos-d-key-continuity/1", b"");
        if new_db {
            Self::publish_initial_identity(path, &verifier)?;
        }
        held.push(crate::private_storage::hold_sqlite_file(path)?);
        let mut db = Self::open_existing(path)?;
        Self::claim_original_identity(&mut db, &key.material, &verifier, key.initializing())?;
        let mut value=Self::install_schema(db, sender_fence, 128 * 1024 * 1024, lock)?;
        value.observation_key=Some(key.activate()?);
        value._private_namespace=held;Ok(value)
    }
    /// Caller must independently prove the previous sender cannot continue before calling open.
    pub fn open(path: &Path, sender_fence: i64, old_sender_fenced: bool) -> Result<Self> {
        Self::open_with_capacity(path, sender_fence, old_sender_fenced, 128 * 1024 * 1024)
    }
    /// Capacity bounds canonical observation body bytes, separately from DB/WAL overhead.
    pub fn open_with_capacity(
        path: &Path,
        sender_fence: i64,
        old_sender_fenced: bool,
        capacity: i64,
    ) -> Result<Self> {
        if !(crate::protocol::MAX_FRAME as i64..=128 * 1024 * 1024).contains(&capacity) {
            return Err("INVALID_CAPACITY".into());
        }
        let lock = Self::writer_lock(path, sender_fence, old_sender_fenced)?;
        Self::open_locked(path, sender_fence, capacity, lock)
    }

    fn writer_lock(path: &Path, sender_fence: i64, old_sender_fenced: bool) -> Result<File> {
        if !old_sender_fenced || sender_fence <= 0 {
            return Err("OLD_SENDER_NOT_FENCED".into());
        }
        let mut options = OpenOptions::new();
        #[cfg(windows)] {
            use std::os::windows::fs::OpenOptionsExt;
            options.share_mode(3).custom_flags(0x00200000); // No delete/rename of a live writer lock.
        }
        let lock = options.create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path.with_extension("egress-lock"))
            .map_err(|e| e.to_string())?;
        lock.try_lock_exclusive()
            .map_err(|_| "SENDER_ALREADY_ACTIVE")?;
        Ok(lock)
    }

    fn open_locked(path: &Path, sender_fence: i64, capacity: i64, lock: File) -> Result<Self> {
        let db = Connection::open(path).map_err(|e| e.to_string())?;
        Self::install_schema(db, sender_fence, capacity, lock)
    }

    fn open_existing(path: &Path) -> Result<Connection> {
        let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(|_| "D_ORIGINAL_DATABASE_REQUIRED".to_string())?;
        if db.is_readonly("main").map_err(|e| e.to_string())? {
            return Err("D_WRITABLE_ORIGINAL_DATABASE_REQUIRED".into());
        }
        Ok(db)
    }

    fn claim_original_identity(db: &mut Connection, key: &[u8], verifier: &str, pending: bool) -> Result<()> {
        db.execute_batch("PRAGMA trusted_schema=OFF").map_err(|e| e.to_string())?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
        if pending {
            Self::check_identity_marker(&tx, verifier)?;
        } else {
            Self::check_original_key(&tx, key, verifier)?;
        }
        Self::record_key_identity(&tx, verifier)?;
        tx.commit().map_err(|e| e.to_string())
    }

    fn install_schema(db: Connection, sender_fence: i64, capacity: i64, lock: File) -> Result<Self> {
        db.execute_batch(include_str!("../contracts/egress.sql"))
            .map_err(|e| e.to_string())?;
        crate::storage::verify_connection(&db)?;
        guarded::install(&db)?;
        first_send::install(&db)?;
        Ok(Self {
            db,
            _lock: lock,
            sender_fence,
            spool_capacity: capacity,
            _private_namespace: Vec::new(),
            observation_key: None,
        })
    }

    fn record_key_identity(tx: &rusqlite::Transaction<'_>, verifier: &str) -> Result<()> {
        tx.execute_batch(KEY_IDENTITY_SCHEMA).map_err(|e|e.to_string())?;
        tx.execute("INSERT INTO d_observation_key_identity VALUES(1,?1)
            ON CONFLICT(singleton) DO NOTHING", [verifier]).map_err(|e|e.to_string())?;
        Self::check_identity_marker(tx, verifier)
    }

    // The canonical path first becomes visible with a committed identity. A cut
    // while preparing a private scratch DB leaves the same pending key reusable.
    fn publish_initial_identity(path: &Path, verifier: &str) -> Result<()> {
        let temp = path.with_file_name(format!(".d-initialize-{}", crate::shared_session::random()?));
        let leaf = OpenOptions::new().write(true).create_new(true).open(&temp).map_err(|e|e.to_string())?;
        drop(leaf);
        let published = (|| -> Result<()> {
            crate::private_storage::validate_secret(&temp)?;
            let mut db = Self::open_existing(&temp)?;
            db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL").map_err(|e|e.to_string())?;
            let tx = db.transaction().map_err(|e|e.to_string())?;
            Self::record_key_identity(&tx, verifier)?;
            tx.commit().map_err(|e|e.to_string())?;
            db.close().map_err(|(_,e)|e.to_string())?;
            // No SQLite handle is live during no-replace publication on NTFS.
            std::fs::hard_link(&temp, path).map_err(|e|e.to_string())
        })();
        let removed = std::fs::remove_file(&temp).map_err(|e|e.to_string());
        published.and(removed)
    }

    fn check_identity_marker(db: &Connection, verifier: &str) -> Result<()> {
        let stored: String = db.query_row("SELECT verifier FROM d_observation_key_identity WHERE singleton=1",
            [], |r|r.get(0)).map_err(|_| "D_ORIGINAL_OBSERVATION_KEY_REQUIRED".to_string())?;
        if crate::shared_session::equal(&stored, verifier) { Ok(()) }
        else { Err("D_ORIGINAL_OBSERVATION_KEY_REQUIRED".into()) }
    }

    fn check_original_key(db: &Connection, key: &[u8], verifier: &str) -> Result<()> {
        const ORIGINAL: &str = "D_ORIGINAL_OBSERVATION_KEY_REQUIRED";
        let has_table = |name: &str| db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema
            WHERE type='table' AND name=?1)", [name], |r| r.get::<_,bool>(0)).map_err(|e|e.to_string());
        if has_table("d_observation_key_identity")? {
            return Self::check_identity_marker(db, verifier);
        }
        // For migration, only an authentic past observation can establish this key's custody.
        // SEND_STARTED without a receipt must retain its original uncertain disposition.
        let existing: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table')",
            [], |r| r.get(0)).map_err(|e|e.to_string())?;
        if !existing {return Err(ORIGINAL.into());}
        if !has_table("send_journal")? || !has_table("observation_spool")? {return Err(ORIGINAL.into());}
        let history: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM send_journal) OR
            EXISTS(SELECT 1 FROM observation_spool)", [], |r| r.get(0)).map_err(|e|e.to_string())?;
        if !history {return Err(ORIGINAL.into());}
        if !has_table("observation_auth")? {return Err(ORIGINAL.into());}
        let mut query = db.prepare("SELECT a.tag,j.fingerprint,o.body FROM observation_spool o
            LEFT JOIN send_journal j USING(tenant,domain,attempt_id)
            LEFT JOIN observation_auth a USING(tenant,domain,attempt_id)").map_err(|e|e.to_string())?;
        let mut rows = query.query([]).map_err(|e|e.to_string())?;
        let mut witnessed = false;
        while let Some(row) = rows.next().map_err(|e|e.to_string())? {
            let tag: String = row.get(0).map_err(|_|ORIGINAL.to_string())?;
            let grant: String = row.get(1).map_err(|_|ORIGINAL.to_string())?;
            let body: Vec<u8> = row.get(2).map_err(|_|ORIGINAL.to_string())?;
            if !crate::shared_session::equal(&tag, &crate::service_http::observation_mac(key, &grant, &body)) {
                return Err(ORIGINAL.into());
            }
            witnessed = true;
        }
        if witnessed {Ok(())} else {Err(ORIGINAL.into())}
    }
    pub fn dispatch(
        &mut self,
        grant: &SendGrant,
        mapping: &Value,
        authority: &dyn Authority,
        transport: &mut dyn Transport,
        fault: Option<&str>,
    ) -> Result<Value> {
        self.dispatch_with_clock(grant, mapping, authority, transport, fault, &|| {
            let time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_| "CLOCK_ERROR")?;
            let seconds = crate::host::utc_from_seconds(time.as_secs());
            Ok(format!("{}.{:03}Z", &seconds[..19], time.subsec_millis()))
        })
    }

    // The injected clock belongs to D (used by deterministic development tests).
    pub fn dispatch_with_clock(&mut self, grant: &SendGrant, mapping: &Value, authority: &dyn Authority,
        transport: &mut dyn Transport, fault: Option<&str>, clock: &dyn Fn() -> Result<String>) -> Result<Value> {
        self.dispatch_internal(grant,mapping,authority,transport,fault,clock,None)
    }

    /// Consume the original attempt only through an explicit current typed B
    /// authorization. Merely placing extra fields in SendGrant never selects it.
    pub fn dispatch_first_send(&mut self, authorization:&Value, mapping:&Value, authority:&dyn Authority,
        transport:&mut dyn Transport, fault:Option<&str>)->Result<Value> {
        self.dispatch_first_send_with_clock(authorization,mapping,authority,transport,fault,&|| {
            let time=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_|"CLOCK_ERROR")?;
            let seconds=crate::host::utc_from_seconds(time.as_secs());
            Ok(format!("{}.{:03}Z",&seconds[..19],time.subsec_millis()))
        })
    }

    pub fn dispatch_first_send_with_clock(&mut self, authorization:&Value, mapping:&Value, authority:&dyn Authority,
        transport:&mut dyn Transport, fault:Option<&str>, clock:&dyn Fn()->Result<String>)->Result<Value> {
        let grant=first_send::validate(authorization,mapping)?;
        self.dispatch_internal(&grant,mapping,authority,transport,fault,clock,Some(authorization))
    }

    fn dispatch_internal(&mut self, grant:&SendGrant, mapping:&Value, authority:&dyn Authority,
        transport:&mut dyn Transport, fault:Option<&str>, clock:&dyn Fn()->Result<String>, authorization:Option<&Value>)->Result<Value> {
        if hash_bytes(&canonical(mapping)?) != grant.mapped_request_digest {
            return Err("MAPPING_MISMATCH".into());
        }
        if grant.purpose != "EXECUTE" && grant.purpose != "QUERY" {
            return Err("INVALID_PURPOSE".into());
        }
        let fingerprint = hash_bytes(&canonical(
            &serde_json::to_value(grant).map_err(|e| e.to_string())?,
        )?);
        let existing:Option<String>=self.db.query_row("SELECT fingerprint FROM send_journal WHERE tenant=?1 AND domain=?2 AND attempt_id=?3",
            params![grant.tenant,grant.domain,grant.attempt_id],|r|r.get(0)).optional().map_err(|e|e.to_string())?;
        if let Some(old) = existing {
            if old != fingerprint {
                return Err("IDEMPOTENCY_CONFLICT".into());
            }
            let typed:Option<Vec<u8>>=self.db.query_row("SELECT body FROM first_send_consumption WHERE tenant=?1 AND domain=?2 AND attempt_id=?3",
                params![grant.tenant,grant.domain,grant.attempt_id],|r|r.get(0)).optional().map_err(|e|e.to_string())?;
            match (authorization,typed) {
                (Some(envelope),Some(body)) if canonical(envelope)?==body => (),
                (None,None)=>(),
                _=>return Err("FIRST_SEND_IDENTITY_CONFLICT".into()),
            }
            let body:Option<Vec<u8>>=self.db.query_row("SELECT body FROM observation_spool WHERE tenant=?1 AND domain=?2 AND attempt_id=?3",
                params![grant.tenant,grant.domain,grant.attempt_id],|r|r.get(0)).optional().map_err(|e|e.to_string())?;
            return match body {
                Some(b) => {
                    if let Some(tag) = self.observation_key.as_ref()
                        .map(|key| crate::service_http::observation_mac(key, &fingerprint, &b))
                        .or_else(|| transport.observation_tag(&fingerprint, &b)) {
                        let stored: Option<String> = self.db.query_row(
                            "SELECT tag FROM observation_auth WHERE tenant=?1 AND domain=?2 AND attempt_id=?3",
                            params![grant.tenant, grant.domain, grant.attempt_id], |r| r.get(0)
                        ).optional().map_err(|e| e.to_string())?;
                        if !stored.as_deref().is_some_and(|s| crate::shared_session::equal(s, &tag)) {
                            return Err("ORIGINAL_OBSERVATION_UNPROVEN".into());
                        }
                    }
                    let observation=crate::protocol::parse_strict(&b)?;
                    let expected=observation_base(grant);
                    for name in ["observationId","attemptId","subjectId","purpose","mappedRequestDigest"]{
                        if observation[name]!=expected[name]{return Err("OBSERVATION_IDENTITY_CONFLICT".into());}
                    }
                    if let Some(raw)=observation.get("rawResponse"){
                        let binding:Option<Vec<u8>>=self.db.query_row("SELECT body FROM send_request_bindings WHERE tenant=?1 AND domain=?2 AND attempt_id=?3",params![grant.tenant,grant.domain,grant.attempt_id],|r|r.get(0)).optional().map_err(|e|e.to_string())?;
                        let binding=match binding{Some(v)=>crate::protocol::parse_strict(&v)?,None=>Value::Null};
                        if !binding.is_null() && (binding["grantDigest"]!=fingerprint || binding["mappingDigest"]!=grant.mapped_request_digest || binding["attemptId"]!=grant.attempt_id || binding["tenant"]!=grant.tenant || binding["domain"]!=grant.domain){return Err("SOURCE_REQUEST_BINDING_DENIED".into());}
                        transport.verify_replay(grant,mapping,&binding["transport"],raw)?;
                    }
                    Ok(observation)
                },
                None => {
                    let mut observation = observation_base(grant);
                    observation["knowledge"] = "POSSIBLE".into();
                    Ok(observation)
                }
            };
        }
        if grant.sender_fence != self.sender_fence {
            return Err("SENDER_FENCED".into());
        }
        authority.control_at("beforeRecheck", &mut |cut| self.install_s2_cut(cut))?;
        if let Some(envelope)=authorization {authority.recheck_first_send(envelope)?;} else {authority.recheck(grant)?;}
        authority.control_at("beforeConsume", &mut |cut| self.install_s2_cut(cut))?;
        let used: i64 = self
            .db
            .query_row(
                "SELECT coalesce(sum(length(body)),0) FROM observation_spool",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if used > self.spool_capacity - crate::protocol::MAX_FRAME as i64 {
            return Err("SPOOL_CAPACITY_EXCEEDED".into());
        }
        let transport_binding=transport.prepare_request(grant,mapping)?;
        let request_binding=json!({"tenant":grant.tenant,"domain":grant.domain,"attemptId":grant.attempt_id,"grantDigest":fingerprint,"mappingDigest":grant.mapped_request_digest,"transport":transport_binding});
        let request_bytes=canonical(&request_binding)?;
        if request_bytes.len()>crate::protocol::MAX_FRAME{return Err("REQUEST_BINDING_LIMIT".into());}
        let tx = self.db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        if authorization.is_some() {first_send::check_deadline(grant,&clock()?)?;}
        if mapping.get("executionGuard").is_some() || mapping.get("queryOccurrence").is_some() {
            guarded::check_consumption(&tx, grant, mapping, &clock()?)?;
        }
        tx.execute(
                "INSERT INTO send_journal VALUES(?1,?2,?3,?4,'SEND_STARTED')",
                params![grant.tenant, grant.domain, grant.attempt_id, fingerprint],
            )
            .map_err(|e| e.to_string())?;
        tx.execute("INSERT INTO send_request_bindings VALUES(?1,?2,?3,?4)",params![grant.tenant,grant.domain,grant.attempt_id,request_bytes]).map_err(|e|e.to_string())?;
        if let Some(envelope)=authorization {
            tx.execute("INSERT INTO first_send_consumption VALUES(?1,?2,?3,?4,?5,?6)",
                params![grant.tenant,grant.domain,grant.attempt_id,envelope["authorizationRef"].as_str().ok_or("FIRST_SEND_INVALID_AUTHORIZATION")?,
                    envelope["authorizationDigest"].as_str().ok_or("FIRST_SEND_INVALID_AUTHORIZATION")?,canonical(envelope)?]).map_err(|e|e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        // The durable opportunity is consumed even if the process dies before Transport::once.
        if fault == Some("after_send_started") {
            return Err("INJECTED_AFTER_SEND_STARTED".into());
        }
        authority.control_at("beforeTransport", &mut |cut| self.install_s2_cut(cut))?;
        let observation_id = oid("observation", &[&grant.attempt_id]);
        let mut result = observation_base(grant);
        let transported=if let Some(envelope)=authorization {transport.once_first_send(&grant.purpose,mapping,envelope)} else {transport.once_prepared(&grant.purpose,mapping,&transport_binding)};
        match transported {
            Ok(response) => result["rawResponse"] = response,
            Err(error) => {
                result["knowledge"] = "POSSIBLE".into();
                result["transportError"] = error.chars().take(1024).collect::<String>().into();
            }
        }
        if grant.purpose == "QUERY" && transport.query_transport_settled() {
            result["localQueryTransportSettled"] = json!(true);
        }
        if fault == Some("before_spool") {
            return Err("INJECTED_BEFORE_SPOOL".into());
        }
        let response_body = canonical(&result)?;
        if response_body.len() > crate::protocol::MAX_FRAME {
            result = observation_base(grant);
            result["knowledge"] = "POSSIBLE".into();
            result["transportError"] = "OBSERVATION_EXCEEDS_LIMIT".into();
            result["discardedBodyDigest"] = hash_bytes(&response_body).into();
            result["discardedBodyBytes"] = response_body.len().to_string().into();
        }
        let body = canonical(&result)?;
        let tag = self.observation_key.as_ref()
            .map(|key| crate::service_http::observation_mac(key, &fingerprint, &body))
            .or_else(|| transport.observation_tag(&fingerprint, &body));
        let tx = self.db.transaction().map_err(|e| e.to_string())?;
        if let Some(tag) = tag {
            tx.execute("INSERT INTO observation_auth VALUES(?1,?2,?3,?4)",
                       params![grant.tenant, grant.domain, grant.attempt_id, tag]).map_err(|e| e.to_string())?;
        }
        tx
            .execute(
                "INSERT INTO observation_spool VALUES(?1,?2,?3,?4,?5)",
                params![
                    grant.tenant,
                    grant.domain,
                    grant.attempt_id,
                    observation_id,
                    body
                ],
            )
            .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(result)
    }
}
