use super::*;
use crate::{authority_lock, private_storage};
use rusqlite::OpenFlags;
use std::{fs, fs::OpenOptions, time::Duration};

const COMMON: &str = include_str!("../../contracts/federation/shared-common.sql");
const Q: &str = include_str!("../../contracts/federation/shared-q.sql");
const SOURCE: &str = include_str!("../../contracts/federation/shared-source.sql");
const QUERY: &str = include_str!("../../contracts/federation/shared-query.sql");
const NAMES: &str = include_str!("../../contracts/federation/shared-invocation-names.sql");
const V1: &str = "shared-authority/1";
const V2: &str = "shared-authority/2";
// Both C53 and C54 query for the literal /1 before updating the recovery mode.
const GENERATION: &str = "
DROP TABLE shared_schema;
CREATE TABLE shared_schema(version TEXT PRIMARY KEY CHECK(version='shared-authority/2'),ddl_digest TEXT NOT NULL);
CREATE TRIGGER shared_schema_no_update BEFORE UPDATE ON shared_schema BEGIN SELECT RAISE(ABORT,'immutable shared format'); END;
CREATE TRIGGER shared_schema_no_delete BEFORE DELETE ON shared_schema BEGIN SELECT RAISE(ABORT,'retain shared format'); END;";
const UNSUPPORTED: &str = "UNSUPPORTED_STORAGE_VERSION";
const ORIGINAL: &str = "SHARED_ORIGINAL_DATABASE_REQUIRED";
const DISPUTED: &str = "SHARED_INVOCATION_DISPUTED";

fn role_sql(role: &str) -> &'static str { if role == "Q" { Q } else { SOURCE } }
fn peer_name(role: &str) -> &'static str { if role == "Q" { "SOURCE" } else { "Q" } }

fn digest(role: &str, version: &str) -> String {
    if version == V1 {
        return hash_bytes([COMMON, role_sql(role)].concat().as_bytes());
    }
    let extensions = if role == "SOURCE" { [QUERY, NAMES] } else { ["", ""] };
    hash_bytes([COMMON, role_sql(role), MILLIS_CLOCK_SCHEMA, extensions[0], extensions[1], GENERATION]
        .concat().as_bytes())
}

fn create_tables(db: &Connection, role: &str, version: &str, names: bool) -> Result<()> {
    // Connection/journal PRAGMAs in the frozen /1 contract must stay outside the DDL transaction.
    let (_, common_tables) = COMMON.split_once("PRAGMA trusted_schema=OFF;").ok_or(UNSUPPORTED)?;
    db.execute_batch(common_tables).map_err(sql)?;
    db.execute_batch(role_sql(role)).map_err(sql)?;
    db.execute_batch(MILLIS_CLOCK_SCHEMA).map_err(sql)?;
    if role == "SOURCE" {
        db.execute_batch(QUERY).map_err(sql)?;
        if names { db.execute_batch(NAMES).map_err(sql)?; }
    }
    if version == V2 { db.execute_batch(GENERATION).map_err(sql)?; }
    Ok(())
}

fn table_exists(db: &Connection, name: &str) -> Result<bool> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1)",
        [name], |r| r.get(0)).map_err(sql)
}

fn catalog(db: &Connection) -> Result<Vec<(String, String, String)>> {
    let mut statement = db.prepare("SELECT type,name,sql FROM sqlite_schema
        WHERE substr(name,1,7)<>'sqlite_' ORDER BY type,name").map_err(sql)?;
    statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, String>(2)?.replace("\r\n", "\n"))))
        .map_err(sql)?.collect::<rusqlite::Result<_>>().map_err(sql)
}

fn validate_source_names(db: &Connection, names: bool) -> Result<()> {
    if !names {
        let scoped: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM shared_invocations
            WHERE typeof(invocation_id)<>'text')", [], |r| r.get(0)).map_err(sql)?;
        return if scoped { Err(DISPUTED.into()) } else { Ok(()) };
    }
    // /1 has two legal layouts. TEXT originals have no reverse entry. Each scoped BLOB has
    // exactly one entry tied to its original claim, holder and local name.
    let mut query = db.prepare("SELECT i.invocation_id,g.spec,n.local_id FROM shared_invocations i
        JOIN shared_gates g USING(claim_id) LEFT JOIN shared_invocation_names n USING(claim_id)
        WHERE typeof(i.invocation_id)<>'text' OR n.claim_id IS NOT NULL").map_err(sql)?;
    let mut rows = query.query([]).map_err(sql)?;
    while let Some(row) = rows.next().map_err(sql)? {
        let key: SqlValue = row.get(0).map_err(sql)?;
        if !matches!(key, SqlValue::Blob(_)) { return Err(DISPUTED.into()); }
        let owner: SharedClaim = decode(row.get(1).map_err(sql)?)?;
        let local = local_invocation_id(&key, &owner.holder_domain, &owner.holder_installation)?;
        let name: Option<String> = row.get(2).map_err(sql)?;
        if name.as_deref() != Some(&local) { return Err(DISPUTED.into()); }
        // A downgraded /1 writer could also have recorded the same local name as TEXT.
        let legacy: Option<Vec<u8>> = db.query_row("SELECT g.spec FROM shared_invocations i
            JOIN shared_gates g USING(claim_id) WHERE i.invocation_id=?1", [&local], |r| r.get(0))
            .optional().map_err(sql)?;
        if let Some(bytes) = legacy {
            let old: SharedClaim = decode(bytes)?;
            if (old.holder_domain, old.holder_installation) == (owner.holder_domain, owner.holder_installation) {
                return Err(DISPUTED.into());
            }
        }
    }
    Ok(())
}

fn identity(db: &Connection) -> Result<String> {
    db.query_row("SELECT installation_id FROM authority_installation WHERE installation_key=1", [],
        |r| r.get(0)).map_err(|_| "OLD_AUTHORITY_IDENTITY_REQUIRED".into())
}

fn check(db: &Connection, installation: &str, role: &str, config: &SharedConfiguration, peer: &SharedPin)
    -> Result<(String, SharedPin)> {
    if identity(db)? != installation { return Err("SHARED_INSTALLATION_IDENTITY_MISMATCH".into()); }
    let public = crate::federation_messages::hex(&SigningKey::from_bytes(&config.secret).verifying_key().to_bytes());
    let matches: bool = db.query_row("SELECT role=?1 AND issuer=?2 AND tenant=?3 AND scope=?4
        AND account=?5 AND public_key=?6 FROM shared_meta WHERE singleton=1",
        params![role, config.issuer, config.tenant, config.scope, config.account, public], |r| r.get(0))
        .map_err(sql)?;
    if !matches { return Err("SHARED_SOURCE_IDENTITY_DENIED".into()); }
    // Fail before migration DDL or persistent WAL conversion; check() is
    // called in the pre-WAL read transaction and again under IMMEDIATE.
    let can_advance: bool = db.query_row(
        "SELECT typeof(revision)='integer' AND revision>=0 AND revision<9223372036854775807 FROM shared_meta WHERE singleton=1",
        [], |row| row.get(0)).map_err(sql)?;
    if !can_advance { return Err("SHARED_REVISION_EXHAUSTED_OR_INVALID".into()); }
    let (version, pinned): (String, String) = db.query_row("SELECT version,ddl_digest FROM shared_schema", [],
        |r| Ok((r.get(0)?, r.get(1)?))).map_err(|_| UNSUPPORTED.to_string())?;
    if !matches!(version.as_str(), V1 | V2) || digest(role, &version) != pinned {
        return Err(UNSUPPORTED.into());
    }
    let names = table_exists(db, "shared_invocation_names")?;
    let expected = Connection::open_in_memory().map_err(sql)?;
    create_tables(&expected, role, &version, version == V2 || names)?;
    if catalog(db)? != catalog(&expected)? { return Err(UNSUPPORTED.into()); }
    if db.prepare("PRAGMA foreign_key_check").map_err(sql)?.query([]).map_err(sql)?
        .next().map_err(sql)?.is_some() { return Err("SHARED_LEDGER_REFERENCE_DISPUTED".into()); }
    if role == "SOURCE" { validate_source_names(db, names)?; }
    let retained = Ledger::bind_pin(db, peer_name(role), peer.clone(), false)?;
    Ok((version, retained))
}

fn open_existing(path: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .map_err(|_| ORIGINAL.to_owned())?;
    if db.is_readonly("main").map_err(sql)? { return Err(ORIGINAL.into()); }
    db.busy_timeout(Duration::from_millis(500)).map_err(sql)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL").map_err(sql)?;
    Ok(db)
}

fn publish(path: &Path, installation: &str, role: &str, config: &SharedConfiguration, peer: &SharedPin) -> Result<()> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sibling = path.as_os_str().to_owned();
        sibling.push(suffix);
        if Path::new(&sibling).try_exists().map_err(|e| e.to_string())? { return Err(ORIGINAL.into()); }
    }
    let stage = path.with_file_name(format!(".shared-initialize-{}", crate::shared_session::random()?));
    drop(OpenOptions::new().write(true).create_new(true).open(&stage).map_err(|e| e.to_string())?);
    let result = (|| {
        let leaf = private_storage::hold_sqlite_file(&stage)?;
        let mut db = open_existing(&stage)?;
        db.execute_batch("PRAGMA journal_mode=WAL").map_err(sql)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(sql)?;
        create_tables(&tx, role, V2, true)?;
        let public = crate::federation_messages::hex(&SigningKey::from_bytes(&config.secret).verifying_key().to_bytes());
        tx.execute("INSERT INTO authority_installation VALUES(1,?1)", [installation]).map_err(sql)?;
        tx.execute("INSERT INTO shared_meta VALUES(1,?1,?2,?3,?4,?5,?6,'SERVING',0)",
            params![role, config.issuer, config.tenant, config.scope, config.account, public]).map_err(sql)?;
        tx.execute("INSERT INTO shared_schema VALUES(?1,?2)", params![V2, digest(role, V2)]).map_err(sql)?;
        Ledger::bind_pin(&tx, peer_name(role), peer.clone(), true)?;
        tx.commit().map_err(sql)?;
        crate::storage::verify_connection(&db)?;
        let checkpoint: (i64, i64, i64) = db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(sql)?;
        if checkpoint != (0, 0, 0) { return Err("SHARED_INITIALIZATION_INCOMPLETE".into()); }
        db.close().map_err(|(_, e)| sql(e))?;
        drop(leaf);
        // No-replace publication: concurrent initializers cannot overwrite a committed ledger.
        fs::hard_link(&stage, path).map_err(|e| if e.kind() == std::io::ErrorKind::AlreadyExists {
            "DEVELOPMENT_PROFILE_REQUIRES_FRESH_AUTHORITY".into()
        } else { e.to_string() })
    })();
    let cleanup = fs::remove_file(stage).map_err(|e| e.to_string());
    result.and(cleanup)
}

pub(super) fn open(path: &Path, role: &str, config: SharedConfiguration, peer: SharedPin,
                   initialize: bool) -> Result<(Ledger, SharedPin)> {
    let namespace = private_storage::sqlite_namespace(path)?;
    let exists = path.try_exists().map_err(|e| e.to_string())?;
    let fresh = match (exists, initialize) {
        (true, true) => return Err("DEVELOPMENT_PROFILE_REQUIRES_FRESH_AUTHORITY".into()),
        (false, false) => return Err(ORIGINAL.into()),
        (false, true) => {
            let installation = authority_lock::fresh_identity()?;
            let lock = authority_lock::lock_identity(&installation)?;
            publish(path, &installation, role, &config, &peer)?;
            Some((installation, lock))
        }
        (true, false) => None,
    };
    let leaf = private_storage::hold_sqlite_file(path)?;
    let mut db = open_existing(path)?;
    let (installation, lock) = match fresh {
        Some(pair) => pair,
        None => {
            let installation = identity(&db)?;
            let lock = authority_lock::lock_identity(&installation)?;
            (installation, lock)
        }
    };
    // Offline SQLite backups may have a rollback journal header. Validate the original and
    // its complete layout before allowing that one persistent journal transition.
    let journal: String = db.query_row("PRAGMA journal_mode", [], |r| r.get(0)).map_err(sql)?;
    if journal != "wal" {
        let tx = db.transaction().map_err(sql)?;
        check(&tx, &installation, role, &config, &peer)?;
        let integrity: String = tx.query_row("PRAGMA quick_check", [], |r| r.get(0)).map_err(sql)?;
        if integrity != "ok" { return Err("STORAGE_CONFIGURATION".into()); }
        tx.commit().map_err(sql)?;
        db.execute_batch("PRAGMA journal_mode=WAL").map_err(sql)?;
    }
    crate::storage::verify_connection(&db)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(sql)?;
    let (version, retained) = check(&tx, &installation, role, &config, &peer)?;
    if version == V1 {
        if role == "SOURCE" { tx.execute_batch(NAMES).map_err(sql)?; }
        tx.execute_batch(GENERATION).map_err(sql)?;
        tx.execute("INSERT INTO shared_schema VALUES(?1,?2)", params![V2, digest(role, V2)]).map_err(sql)?;
    }
    if !initialize {
        tx.execute("UPDATE shared_meta SET mode='RECOVERY_ONLY',revision=revision+1 WHERE singleton=1", []).map_err(sql)?;
    }
    tx.commit().map_err(sql)?;
    Ok((Ledger { db, _leaf: leaf, _lock: lock, _namespace: namespace, installation, config }, retained))
}
