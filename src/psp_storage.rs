//! Explicit private PSP storage migration; never enables Serving or settles bills.
use rusqlite::{Connection,OptionalExtension,TransactionBehavior};
use std::path::Path;
use sha2::{Digest,Sha256};
type Result<T>=std::result::Result<T,String>;
pub(crate) const FLOOR:&str="hetero-1/001+psp-assurance/001";
const VERSION:&str="psp-assurance/001";
pub(crate) const ORIGINAL_DIGEST_VERSION:&str="PSP-MIGRATION-ORIGINAL/2";
const DDL:&str=include_str!("../contracts/psp/001.sql");
fn sql(e:rusqlite::Error)->String {e.to_string()}
fn hash(bytes:&[u8])->String {crate::protocol::hash_bytes(bytes)}
fn floor_digest()->Result<String> {
    Ok(hash(&crate::canonical(&serde_json::json!([hash(include_bytes!("../contracts/hetero/001.sql")),hash(DDL.as_bytes())]))?))
}
fn exists(db:&Connection,name:&str)->Result<bool> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1)",[name],|r|r.get(0)).map_err(sql)
}
pub(crate) fn verify(db:&Connection)->Result<bool> {
    let installed=exists(db,"psp_storage_schema")?;
    let hetero=exists(db,"hetero_schema")?;
    if !installed {
        if ["psp_authority_heads","psp_decision_receipts","psp_ledger_revision","psp_host_config_heads"].into_iter().any(|name|exists(db,name).unwrap_or(true)) {
            return Err("PSP_STORAGE_INCOMPLETE".into());
        }
        if hetero {
            let rows:Vec<(String,String)>=db.prepare("SELECT version,ddl_digest FROM hetero_schema").map_err(sql)?
                .query_map([],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
            if rows!=vec![("hetero-1/001".into(),hash(include_bytes!("../contracts/hetero/001.sql")))] {
                return Err("UNSUPPORTED_STORAGE_VERSION".into());
            }
        }
        return Ok(false);
    }
    if !hetero {return Err("PSP_STORAGE_INCOMPLETE".into());}
    let meta:Vec<(i64,String,String)>=db.prepare("SELECT id,version,ddl_digest FROM psp_storage_schema").map_err(sql)?
        .query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
    let floor:Vec<(String,String)>=db.prepare("SELECT version,ddl_digest FROM hetero_schema").map_err(sql)?
        .query_map([],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
    if meta!=vec![(1,VERSION.into(),hash(DDL.as_bytes()))] || floor!=vec![(FLOOR.into(),floor_digest()?)] {
        return Err("UNSUPPORTED_STORAGE_VERSION".into());
    }
    // Compare actual table/trigger definitions with the exact shipped contract,
    // rather than accepting a self-reported metadata digest alone.
    let expected=Connection::open_in_memory().map_err(sql)?;
    expected.execute_batch("CREATE TABLE hetero_schema(version TEXT PRIMARY KEY,ddl_digest TEXT);").map_err(sql)?;
    expected.execute_batch(DDL).map_err(sql)?;
    let mut query=expected.prepare("SELECT name,type,tbl_name,sql FROM sqlite_schema WHERE name!='hetero_schema' AND sql IS NOT NULL").map_err(sql)?;
    for item in query.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?))).map_err(sql)? {
        let (name,kind,table,ddl)=item.map_err(sql)?;
        let actual:Option<(String,String,String)>=db.query_row("SELECT type,tbl_name,sql FROM sqlite_schema WHERE name=?1",[name],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sql)?;
        if actual!=Some((kind,table,ddl)) {return Err("PSP_STORAGE_INCOMPLETE".into());}
    }
    crate::psp_ledger_stamp::snapshot(db)?;Ok(true)
}
pub(crate) fn migrate(db:&Connection,backup:&Path,fault:Option<&str>)->Result<()> {
    if !db.is_autocommit() {return Err("MAINTENANCE_REQUIRED".into());}
    if verify(db)? {return Ok(());}
    if !exists(db,"hetero_schema")? {return Err("HETERO_MIGRATION_REQUIRED".into());}
    let unsafe_domain:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM domain_state WHERE mode<>'RECOVERY_ONLY')",[],|r|r.get(0)).map_err(sql)?;
    if unsafe_domain {return Err("MAINTENANCE_REQUIRED".into());}
    crate::storage::verify_connection(db)?;
    db.execute("VACUUM INTO ?1",[backup.to_str().ok_or("INVALID_PATH")?]).map_err(sql)?;
    std::fs::OpenOptions::new().read(true).write(true).open(backup).and_then(|f|f.sync_all()).map_err(|e|e.to_string())?;
    let tx=rusqlite::Transaction::new_unchecked(db,TransactionBehavior::Immediate).map_err(sql)?;
    apply_in_transaction(&tx)?;
    if fault==Some("before_commit") {return Err("INJECTED_BEFORE_COMMIT".into());}
    tx.commit().map_err(|e|format!("COMMIT_UNKNOWN:{e}"))?;
    if fault==Some("after_commit") {return Err("INJECTED_AFTER_COMMIT".into());}Ok(())
}

fn apply_in_transaction(db:&Connection)->Result<()> {
    if db.is_autocommit() {return Err("PSP_LEDGER_TRANSACTION_REQUIRED".into());}
    db.execute("UPDATE hetero_schema SET version=?1,ddl_digest=?2",rusqlite::params![FLOOR,floor_digest()?]).map_err(sql)?;
    db.execute_batch(DDL).map_err(sql)?;
    db.execute("INSERT INTO psp_storage_schema VALUES(1,?1,?2)",rusqlite::params![VERSION,hash(DDL.as_bytes())]).map_err(sql)?;
    crate::psp_ledger_stamp::install_in_transaction(db)?;verify(db)?;
    let bad:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check)",[],|r|r.get(0)).map_err(sql)?;
    if bad {return Err("MIGRATION_INVALID".into());}Ok(())
}
/// The caller keeps this exact deny-write/delete object alive through COMMIT.
pub(crate) struct MigrationBackup {pub digest:String,pub logical_digest:String,_file:std::fs::File}
fn backup_read_lease(path:&Path)->Result<std::fs::File> {
    #[cfg(windows)] {
        use std::os::windows::fs::OpenOptionsExt;
        // A source DB alias conflicts with SQLite's existing READ_WRITE handle.
        // This checks the physical file object, including hardlinks/reparse paths.
        std::fs::OpenOptions::new().read(true).share_mode(1).open(path)
            .map_err(|_|"PSP_MIGRATION_BACKUP_UNSAFE".into())
    }
    #[cfg(not(windows))] {let _=path;Err("PSP_BACKUP_LEASE_UNSUPPORTED".into())}
}
fn quoted(name:&str)->String {format!("\"{}\"",name.replace('"',"\"\""))}
fn normalized_column(table:&str,column:&str)->bool {
    table=="domain_state" && matches!(column,"writer_generation"|"revision")
        || table=="clock_observed" && column=="watermark_utc"
        || table=="native_writer_identity_v1" && matches!(column,"writer_generation"|"database_path"|"pid"|"creation_time")
}
fn update_part(hash:&mut Sha256,tag:u8,bytes:&[u8]) {
    hash.update([tag]);hash.update((bytes.len() as u64).to_le_bytes());hash.update(bytes);
}
fn hex_digest(hash:Sha256)->String {hash.finalize().iter().map(|b|format!("{b:02x}")).collect()}
fn original_context(db:&Connection)->Result<Vec<(String,String,i64,i64,i64,String)>> {
    db.prepare("SELECT tenant_id,domain_id,writer_generation,revision,commit_seq,mode FROM domain_state ORDER BY tenant_id,domain_id").map_err(sql)?
        .query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).map_err(sql)?
        .collect::<std::result::Result<_,_>>().map_err(sql)
}
fn original_clocks(db:&Connection)->Result<Vec<(String,String,String)>> {
    db.prepare("SELECT tenant_id,domain_id,watermark_utc FROM clock_observed ORDER BY tenant_id,domain_id").map_err(sql)?
        .query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(sql)?
        .collect::<std::result::Result<_,_>>().map_err(sql)
}
fn domain_projection_presence(db:&Connection,contexts:&[(String,String,i64,i64,i64,String)])->Result<Vec<bool>> {
    let count:i64=db.query_row("SELECT count(*) FROM command_version_changes WHERE kind='domain'",[],|r|r.get(0)).map_err(sql)?;
    let mut present=Vec::with_capacity(contexts.len());
    for (tenant,domain,_,revision,_,_) in contexts {
        let valid:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM command_version_changes WHERE tenant_id=?1 AND domain_id=?2 AND kind='domain' AND object_id=?2 AND component1='' AND component2='' AND revision=?3)",
            rusqlite::params![tenant,domain,revision],|r|r.get(0)).map_err(sql)?;
        present.push(valid);
    }
    if present.iter().filter(|value|**value).count() as i64!=count {return Err("PSP_MIGRATION_BACKUP_MISMATCH".into());}
    Ok(present)
}
fn compare_context(current:&Connection,original:&Connection)->Result<()> {
    let now=original_context(current)?;let old=original_context(original)?;
    if now.is_empty() || now.len()!=old.len() || now.iter().zip(&old).any(|(a,b)|
        a.0!=b.0 || a.1!=b.1 || a.2<b.2 || a.3.checked_sub(b.3)!=a.2.checked_sub(b.2)
            || a.4!=b.4 || a.5!="RECOVERY_ONLY" || b.5!="RECOVERY_ONLY") {
        return Err("PSP_MIGRATION_BACKUP_MISMATCH".into());
    }
    let now=original_clocks(current)?;let old=original_clocks(original)?;
    if now.len()!=old.len() || now.iter().zip(&old).any(|(a,b)|a.0!=b.0 || a.1!=b.1 || a.2<b.2) {
        return Err("PSP_MIGRATION_BACKUP_MISMATCH".into());
    }
    // Store::open advances generation and revision together and replaces this
    // private current-writer row. Validate that exact transition, never erase
    // arbitrary authority changes from the logical backup comparison.
    let installation:String=current.query_row("SELECT installation_id FROM authority_installation",[],|r|r.get(0)).map_err(sql)?;
    let previous_installation:String=original.query_row("SELECT installation_id FROM authority_installation",[],|r|r.get(0)).map_err(sql)?;
    if installation!=previous_installation {return Err("PSP_MIGRATION_BACKUP_MISMATCH".into());}
    let current_path=std::fs::canonicalize(current.path().ok_or("PSP_FILE_AUTHORITY_REQUIRED")?).map_err(|e|e.to_string())?;
    let now=original_context(current)?;let old=original_context(original)?;
    let now_projection=domain_projection_presence(current,&now)?;
    let old_projection=domain_projection_presence(original,&old)?;
    for (index,(a,b)) in now.iter().zip(&old).enumerate() {
        if a.2==b.2 && now_projection[index]!=old_projection[index] || a.2>b.2 && !now_projection[index] {
            return Err("PSP_MIGRATION_BACKUP_MISMATCH".into());
        }
        if a.2==b.2 {
            let binding=|database:&Connection|->Result<(String,u32,String)> {
                database.query_row("SELECT database_path,pid,creation_time FROM native_writer_identity_v1 WHERE tenant_id=?1 AND domain_id=?2",
                    rusqlite::params![a.0,a.1],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(sql)
            };
            if binding(current)?!=binding(original)? {return Err("PSP_MIGRATION_BACKUP_MISMATCH".into());}
        }
    }
    for (database,contexts,is_current) in [(current,&now,true),(original,&old,false)] {
        let count:i64=database.query_row("SELECT count(*) FROM native_writer_identity_v1",[],|r|r.get(0)).map_err(sql)?;
        if count!=contexts.len() as i64 {return Err("PSP_MIGRATION_BACKUP_MISMATCH".into());}
        for (tenant,domain,generation,_,_,_) in contexts {
            let (saved_installation,saved_generation,path,pid,creation):(String,i64,String,u32,String)=database.query_row(
                "SELECT installation_id,writer_generation,database_path,pid,creation_time FROM native_writer_identity_v1 WHERE tenant_id=?1 AND domain_id=?2",
                rusqlite::params![tenant,domain],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).map_err(sql)?;
            let created=creation.parse::<u64>().map_err(|_|"PSP_MIGRATION_BACKUP_MISMATCH")?;
            if saved_installation!=installation || saved_generation!=*generation || pid==0 || created==0 || created.to_string()!=creation || !Path::new(&path).is_absolute() {
                return Err("PSP_MIGRATION_BACKUP_MISMATCH".into());
            }
            if is_current {
                let identity=crate::writer_identity::expected(current,tenant,domain,*generation)?;
                if pid!=std::process::id() || pid!=identity.pid || created!=identity.creation_time || Path::new(&path)!=current_path {
                    return Err("PSP_MIGRATION_BACKUP_MISMATCH".into());
                }
            }
        }
    }Ok(())
}
fn logical_original_digest(db:&Connection)->Result<String> {
    use rusqlite::types::ValueRef;
    let mut digest=Sha256::new();update_part(&mut digest,0,ORIGINAL_DIGEST_VERSION.as_bytes());
    for pragma in ["user_version","application_id"] {
        let value:i64=db.query_row(&format!("PRAGMA {pragma}"),[],|r|r.get(0)).map_err(sql)?;
        update_part(&mut digest,1,pragma.as_bytes());update_part(&mut digest,2,&value.to_le_bytes());
    }
    let mut schema=db.prepare("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name").map_err(sql)?;
    let entries:Vec<(String,String,String,Option<String>)>=schema.query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).map_err(sql)?
        .collect::<std::result::Result<_,_>>().map_err(sql)?;
    for entry in &entries {update_part(&mut digest,3,&crate::canonical(&serde_json::to_value(entry).map_err(|e|e.to_string())?)?);}
    // Every table is included, including qualifications, recovery rows and
    // sqlite_sequence. Only the domain working-set rows validated by
    // compare_context are represented through domain_state instead. No C
    // snapshot exclusion or whole working-set projection is used.
    for (kind,name,_,_) in &entries {
        if kind!="table" {continue;}
        let mut query=db.prepare(&format!("SELECT * FROM {}",quoted(name))).map_err(sql)?;
        let columns:Vec<String>=query.column_names().into_iter().map(str::to_owned).collect();drop(query);
        update_part(&mut digest,4,name.as_bytes());update_part(&mut digest,5,&crate::canonical(&serde_json::json!(columns))?);
        let order=columns.iter().enumerate().filter(|(_,column)|!normalized_column(name,column) && !(name=="command_version_changes" && *column=="revision")).map(|(index,_)|(index+1).to_string()).collect::<Vec<_>>().join(",");
        let mut query=db.prepare(&format!("SELECT * FROM {} ORDER BY {order}",quoted(name))).map_err(sql)?;let mut cursor=query.query([]).map_err(sql)?;
        while let Some(row)=cursor.next().map_err(sql)? {
            let domain_projection=name=="command_version_changes" && row.get::<_,String>("kind").map_err(sql)?=="domain";
            if domain_projection {continue;}
            update_part(&mut digest,6,b"row");
            for (index,column) in columns.iter().enumerate() {
                if normalized_column(name,column) {update_part(&mut digest,7,b"explicitly-monotonic-context");continue;}
                match row.get_ref(index).map_err(sql)? {
                    ValueRef::Null=>update_part(&mut digest,8,b""),
                    ValueRef::Integer(n)=>update_part(&mut digest,9,&n.to_le_bytes()),
                    ValueRef::Text(value)=>update_part(&mut digest,10,value),
                    ValueRef::Blob(value)=>update_part(&mut digest,11,value),
                    ValueRef::Real(_)=>return Err("UNSUPPORTED_LEDGER_TYPE".into()),
                }
            }
        }
    }Ok(hex_digest(digest))
}
pub(crate) fn resume_in_transaction(db:&Connection,backup:&Path)->Result<MigrationBackup> {
    use std::io::Read;
    if db.is_autocommit() {return Err("PSP_LEDGER_TRANSACTION_REQUIRED".into());}
    if verify(db)? || !exists(db,"hetero_schema")? {return Err("PSP_MIGRATION_BACKUP_MISMATCH".into());}
    crate::storage::verify_connection(db)?;
    let mut file=backup_read_lease(backup)?;
    for suffix in ["-wal","-journal"] {
        let side=backup.with_file_name(format!("{}{suffix}",backup.file_name().and_then(|n|n.to_str()).ok_or("INVALID_PATH")?));
        match std::fs::metadata(side) {Ok(meta) if meta.len()>0=>return Err("PSP_MIGRATION_BACKUP_UNSEALED".into()),Ok(_)=>{},Err(error) if error.kind()==std::io::ErrorKind::NotFound=>{},Err(error)=>return Err(error.to_string())}
    }
    let original=Connection::open_with_flags(backup,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY|rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX).map_err(sql)?;
    let integrity:String=original.query_row("PRAGMA integrity_check",[],|r|r.get(0)).map_err(sql)?;
    let bad:bool=original.query_row("SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check)",[],|r|r.get(0)).map_err(sql)?;
    if integrity!="ok" || bad || verify(&original)? {return Err("PSP_MIGRATION_BACKUP_MISMATCH".into());}
    compare_context(db,&original)?;let logical_digest=logical_original_digest(db)?;
    if logical_original_digest(&original)?!=logical_digest {return Err("PSP_MIGRATION_BACKUP_MISMATCH".into());}
    let mut digest=Sha256::new();let mut buffer=[0u8;65536];loop {let count=file.read(&mut buffer).map_err(|e|e.to_string())?;if count==0 {break;}digest.update(&buffer[..count]);}
    let digest=hex_digest(digest);apply_in_transaction(db)?;
    Ok(MigrationBackup{digest,logical_digest,_file:file})
}

#[cfg(test)]
#[path="../tests/support/mod.rs"]
mod support;
#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;
    use serde_json::Value;
    fn fixture()->(tempfile::TempDir,Connection) {
        let directory=tempfile::tempdir().unwrap();let path=directory.path().join("b.db");
        let mut b=Store::open(&path).unwrap();
        b.bootstrap_hetero_development("t","d",&directory.path().join("pre-hetero.db")).unwrap();
        assert_eq!(support::grant(&mut b,"original-grant","original-root","0")["status"],"COMMITTED");
        assert_eq!(support::accept(&mut b,"original-accept","original-work","original-root")["status"],"COMMITTED");
        drop(b);drop(Store::open(&path).unwrap());
        let db=Connection::open(&path).unwrap();db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;").unwrap();
        (directory,db)
    }
    fn business(db:&Connection)->Value {
        let mut value=crate::requalification::snapshot(db).unwrap()["tables"].clone();
        for name in ["hetero_schema","psp_storage_schema","psp_authority_heads","psp_decision_receipts","psp_ledger_revision","psp_host_config_heads"] {
            value.as_object_mut().unwrap().remove(name);
        }value
    }
    #[test]
    fn backed_up_migration_preserves_every_original_business_table_and_receipt() {
        let (directory,db)=fixture();let before=business(&db);let backup=directory.path().join("pre-psp.db");
        migrate(&db,&backup,None).unwrap();assert!(backup.is_file());assert!(verify(&db).unwrap());
        assert_eq!(business(&db),before);let original=Connection::open(backup).unwrap();assert_eq!(business(&original),before);
        let version:String=db.query_row("SELECT version FROM hetero_schema",[],|r|r.get(0)).unwrap();assert_eq!(version,FLOOR);
        let mode:String=db.query_row("SELECT mode FROM domain_state",[],|r|r.get(0)).unwrap();assert_eq!(mode,"RECOVERY_ONLY");
        crate::psp_ledger_stamp::snapshot(&db).unwrap();
    }
    #[test]
    fn before_commit_fault_rolls_back_schema_floor_guards_and_business_changes() {
        let (directory,db)=fixture();let before=crate::requalification::snapshot(&db).unwrap();
        assert_eq!(migrate(&db,&directory.path().join("before.db"),Some("before_commit")).unwrap_err(),"INJECTED_BEFORE_COMMIT");
        assert_eq!(crate::requalification::snapshot(&db).unwrap(),before);assert!(!verify(&db).unwrap());
        assert_eq!(db.query_row("SELECT count(*) FROM sqlite_schema WHERE name LIKE 'psp_%'",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    }
    #[test]
    fn after_commit_reply_loss_keeps_the_new_floor_and_replays_without_new_backup() {
        let (directory,db)=fixture();let before=business(&db);
        assert_eq!(migrate(&db,&directory.path().join("after.db"),Some("after_commit")).unwrap_err(),"INJECTED_AFTER_COMMIT");
        assert!(verify(&db).unwrap());let first=crate::psp_ledger_stamp::snapshot(&db).unwrap();
        let unused=directory.path().join("must-not-create.db");migrate(&db,&unused,None).unwrap();assert!(!unused.exists());
        assert_eq!(crate::psp_ledger_stamp::snapshot(&db).unwrap(),first);assert_eq!(business(&db),before);
    }
    #[test]
    fn serving_domain_or_existing_backup_is_refused_before_any_new_schema() {
        let (directory,db)=fixture();db.execute("UPDATE domain_state SET mode='SERVING'",[]).unwrap();
        let backup=directory.path().join("refused.db");
        assert_eq!(migrate(&db,&backup,None).unwrap_err(),"MAINTENANCE_REQUIRED");assert!(!backup.exists());
        db.execute("UPDATE domain_state SET mode='RECOVERY_ONLY'",[]).unwrap();std::fs::write(&backup,b"original backup").unwrap();
        assert!(migrate(&db,&backup,None).is_err());assert_eq!(std::fs::read(&backup).unwrap(),b"original backup");assert!(!verify(&db).unwrap());
    }
    #[test]
    fn schema_floor_and_digest_cannot_be_rolled_back_by_ordinary_sql() {
        let (directory,db)=fixture();migrate(&db,&directory.path().join("backup.db"),None).unwrap();
        for command in ["UPDATE hetero_schema SET version='hetero-1/001'","DELETE FROM hetero_schema", "UPDATE psp_storage_schema SET ddl_digest='forged'","DELETE FROM psp_storage_schema"] {
            assert!(db.execute(command,[]).is_err(),"{command}");assert!(verify(&db).unwrap());
        }
    }
    #[test]
    fn actual_old_kernel_host_refuses_protected_nonempty_ledger_without_business_changes() {
        let (directory,db)=fixture();let before=business(&db);migrate(&db,&directory.path().join("backup.db"),None).unwrap();
        let configuration=directory.path().join("old-host.json");std::fs::write(&configuration,b"{}").unwrap();
        let reply=std::process::Command::new(env!("V40_PSP_OLD_KERNEL_HOST"))
            .arg(directory.path().join("b.db")).arg(configuration).output().unwrap();
        assert!(!reply.status.success());assert!(String::from_utf8_lossy(&reply.stderr).contains("UNSUPPORTED_STORAGE_VERSION"));
        assert_eq!(business(&db),before);assert!(verify(&db).unwrap());
    }
    #[test]
    fn missing_protection_table_or_guard_is_detected_and_not_reinstalled_silently() {
        let (directory,db)=fixture();migrate(&db,&directory.path().join("backup.db"),None).unwrap();
        db.execute_batch("DROP TABLE psp_authority_heads").unwrap();assert!(verify(&db).is_err());
        assert!(migrate(&db,&directory.path().join("must-not-create.db"),None).is_err());
    }
    #[test]
    fn insert_and_replace_cannot_restore_a_legacy_schema_floor() {
        let (directory,db)=fixture();migrate(&db,&directory.path().join("backup.db"),None).unwrap();
        for command in ["INSERT OR REPLACE INTO hetero_schema VALUES('hetero-1/001+psp-assurance/001','forged')",
            "INSERT INTO hetero_schema VALUES('hetero-1/001','forged')",
            "INSERT OR REPLACE INTO psp_storage_schema VALUES(1,'psp-assurance/001','forged')"] {
            assert!(db.execute(command,[]).is_err(),"PSP_INSERT_BYPASS: {command}");assert!(verify(&db).unwrap());
        }
    }
    #[test]
    fn evidence_receipt_replace_cannot_delete_and_rewrite_an_original() {
        let (directory,db)=fixture();migrate(&db,&directory.path().join("backup.db"),None).unwrap();
        db.execute("INSERT INTO psp_decision_receipts VALUES('t','d','original-client','original-request','original-fp','original-decision',x'01')",[]).unwrap();
        assert!(db.execute("INSERT OR REPLACE INTO psp_decision_receipts VALUES('t','d','original-client','original-request','forged','forged',x'02')",[]).is_err(),"PSP_INSERT_BYPASS: original receipt");
        assert_eq!(db.query_row("SELECT body FROM psp_decision_receipts",[],|r|r.get::<_,Vec<u8>>(0)).unwrap(),vec![1]);
    }
    #[test]
    fn new_core_cold_opens_protected_nonempty_ledger_and_reads_the_original_receipt() {
        let (directory,db)=fixture();
        let original:Vec<u8>=db.query_row("SELECT result_body FROM command_results WHERE request_id='original-accept'",[],|r|r.get(0)).unwrap();
        migrate(&db,&directory.path().join("backup.db"),None).unwrap();drop(db);
        let b=Store::open(&directory.path().join("b.db")).unwrap();let c=support::context(&b);
        assert_eq!(b.domain_snapshot(&c).unwrap()["mode"],"RECOVERY_ONLY");
        assert_eq!(b.workbench_command_record(&c,"original-accept").unwrap().unwrap()["result"],serde_json::from_slice::<Value>(&original).unwrap());
    }
}
