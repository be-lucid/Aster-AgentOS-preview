//! Native whole-ledger mutation stamp primitive; not a public PSP permit.
//!
//! The eventual guard must compare before its own admission writes, inside
//! B's existing IMMEDIATE transaction. Clock validity remains a separate check.
use rusqlite::{Connection,OptionalExtension,TransactionBehavior};
use std::collections::BTreeMap;
type Result<T> = std::result::Result<T,String>;

#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct Stamp { pub revision:i64, pub schema_digest:String }

const COUNTER:&str="CREATE TABLE psp_ledger_revision(id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision>=0))";
const PREFIX:&str="psp_ledger_guard_";
fn sql(e:rusqlite::Error)->String {e.to_string()}
fn quote(s:&str)->String {format!("\"{}\"",s.replace('"',"\"\""))}
fn objects(db:&Connection)->Result<Vec<(String,String,String,String)>> {
    db.prepare("SELECT type,name,tbl_name,coalesce(sql,'') FROM sqlite_schema WHERE substr(name,1,7)!='sqlite_' ORDER BY type,name")
        .map_err(sql)?.query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))
        .map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)
}
fn guards(db:&Connection)->Result<BTreeMap<String,String>> {
    let mut expected=BTreeMap::new();
    expected.insert(format!("{PREFIX}counter_delete"),format!("CREATE TRIGGER {PREFIX}counter_delete BEFORE DELETE ON psp_ledger_revision BEGIN SELECT RAISE(ABORT,'PSP_LEDGER_COUNTER_PROTECTED'); END"));
    expected.insert(format!("{PREFIX}counter_insert"),format!("CREATE TRIGGER {PREFIX}counter_insert BEFORE INSERT ON psp_ledger_revision BEGIN SELECT RAISE(ABORT,'PSP_LEDGER_COUNTER_PROTECTED'); END"));
    expected.insert(format!("{PREFIX}counter_update"),format!("CREATE TRIGGER {PREFIX}counter_update BEFORE UPDATE ON psp_ledger_revision WHEN NEW.id!=OLD.id OR NEW.revision!=OLD.revision+1 BEGIN SELECT RAISE(ABORT,'PSP_LEDGER_COUNTER_PROTECTED'); END"));
    for (kind,name,_,ddl) in objects(db)? {
        if kind!="table" || matches!(name.as_str(),"psp_ledger_revision"|"psp_decision_receipts"|"clock_observed") {continue;}
        if ddl.to_ascii_uppercase().starts_with("CREATE VIRTUAL TABLE") {return Err("PSP_LEDGER_UNSUPPORTED_VIRTUAL_TABLE".into());}
        for operation in ["INSERT","UPDATE","DELETE"] {
            let suffix=crate::protocol::hash_bytes(format!("{name}\0{operation}").as_bytes());
            let trigger=format!("{PREFIX}{suffix}");
            let body=format!("CREATE TRIGGER {} AFTER {operation} ON {} BEGIN UPDATE psp_ledger_revision SET revision=revision+1 WHERE id=1; END",quote(&trigger),quote(&name));
            expected.insert(trigger,body);
        }
    }
    Ok(expected)
}
fn counter(db:&Connection)->Result<i64> {
    let ddl:Option<String>=db.query_row("SELECT sql FROM sqlite_schema WHERE type='table' AND name='psp_ledger_revision'",[],|r|r.get(0)).optional().map_err(sql)?;
    if ddl.as_deref()!=Some(COUNTER) {return Err("PSP_LEDGER_COUNTER_SCHEMA".into());}
    let rows:Vec<(i64,i64)>=db.prepare("SELECT id,revision FROM psp_ledger_revision").map_err(sql)?
        .query_map([],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
    match rows.as_slice() {[(1,n)] if *n>=0=>Ok(*n),_=>Err("PSP_LEDGER_COUNTER_INVALID".into())}
}
fn current(db:&Connection)->Result<Stamp> {
    let revision=counter(db)?;let expected=guards(db)?;let all=objects(db)?;
    let actual:BTreeMap<_,_>=all.iter().filter(|(_,name,_,_)|name.starts_with(PREFIX))
        .map(|(_,name,_,body)|(name.clone(),body.clone())).collect();
    if actual!=expected {return Err("PSP_LEDGER_GUARD_INCOMPLETE".into());}
    let bytes=serde_json::to_vec(&all).map_err(|e|e.to_string())?;
    Ok(Stamp{revision,schema_digest:crate::protocol::hash_bytes(&bytes)})
}
pub(crate) fn install(db:&Connection)->Result<()> {
    // Maintenance owns its transaction. Never silently commit a caller's work.
    if !db.is_autocommit() {return Err("PSP_LEDGER_MAINTENANCE_TRANSACTION_REQUIRED".into());}
    let tx=rusqlite::Transaction::new_unchecked(db,TransactionBehavior::Immediate).map_err(sql)?;
    install_in_transaction(&tx)?;tx.commit().map_err(sql)
}
/// The owning migration supplies its existing IMMEDIATE transaction. No commit
/// or rollback is performed here; its schema floor and guards remain atomic.
pub(crate) fn install_in_transaction(db:&Connection)->Result<()> {
    if db.is_autocommit() {return Err("PSP_LEDGER_TRANSACTION_REQUIRED".into());}
    let all=objects(db)?;
    let exists=all.iter().any(|(_,name,_,_)|name=="psp_ledger_revision");
    if !exists {
        if all.iter().any(|(_,name,_,_)|name.starts_with(PREFIX)) {return Err("PSP_LEDGER_COUNTER_MISSING".into());}
        db.execute_batch(COUNTER).map_err(sql)?;
        db.execute("INSERT INTO psp_ledger_revision VALUES(1,0)",[]).map_err(sql)?;
    } else {counter(db)?;}
    let expected=guards(db)?;
    let actual:BTreeMap<_,_>=objects(db)?.into_iter().filter(|(_,name,_,_)|name.starts_with(PREFIX))
        .map(|(_,name,_,body)|(name,body)).collect();
    if actual.iter().any(|(name,body)|expected.get(name)!=Some(body)) {return Err("PSP_LEDGER_GUARD_TAMPERED".into());}
    let mut changed=!exists;
    for (name,body) in expected {
        if !actual.contains_key(&name) {db.execute_batch(&body).map_err(sql)?;changed=true;}
    }
    if changed {db.execute("UPDATE psp_ledger_revision SET revision=revision+1 WHERE id=1",[]).map_err(sql)?;}
    current(db)?;Ok(())
}
pub(crate) fn snapshot(db:&Connection)->Result<Stamp> {
    if !db.is_autocommit() {return current(db);}
    let tx=db.unchecked_transaction().map_err(sql)?;
    // A single SQLite snapshot covers the counter, schema and guard inventory.
    let result=current(&tx)?;tx.commit().map_err(sql)?;Ok(result)
}
pub(crate) fn compare(db:&Connection,expected:&Stamp)->Result<()> {
    if snapshot(db)?!=*expected {return Err("PSP_LEDGER_HEAD_CHANGED".into());}Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::params;
    fn fixture()->Connection {
        let db=Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE obligations(id TEXT PRIMARY KEY,amount INTEGER NOT NULL); INSERT INTO obligations VALUES('original',8);").unwrap();
        db
    }
    #[test]
    fn install_retains_existing_business_rows_and_observes_committed_change() {
        let db=fixture();install(&db).unwrap();let old=snapshot(&db).unwrap();
        assert_eq!(db.query_row("SELECT amount FROM obligations WHERE id='original'",[],|r|r.get::<_,i64>(0)).unwrap(),8);
        db.execute("UPDATE obligations SET amount=9 WHERE id='original'",[]).unwrap();
        let current=snapshot(&db).unwrap();assert!(current.revision>old.revision);
        assert_eq!(compare(&db,&old),Err("PSP_LEDGER_HEAD_CHANGED".into()));
    }
    #[test]
    fn rollback_restores_both_original_data_and_mutation_stamp() {
        let db=fixture();install(&db).unwrap();let old=snapshot(&db).unwrap();
        db.execute_batch("BEGIN IMMEDIATE; UPDATE obligations SET amount=99; ROLLBACK;").unwrap();
        assert_eq!(snapshot(&db).unwrap(),old);compare(&db,&old).unwrap();
        assert_eq!(db.query_row("SELECT amount FROM obligations",[],|r|r.get::<_,i64>(0)).unwrap(),8);
    }
    #[test]
    fn private_authority_head_tables_are_not_excluded_by_name_prefix() {
        let db=fixture();db.execute_batch("CREATE TABLE psp_authority_heads(id TEXT PRIMARY KEY,version INTEGER);").unwrap();
        install(&db).unwrap();let old=snapshot(&db).unwrap();
        db.execute("INSERT INTO psp_authority_heads VALUES('authority',1)",[]).unwrap();
        assert_eq!(compare(&db,&old),Err("PSP_LEDGER_HEAD_CHANGED".into()));
    }
    #[test]
    fn new_or_missing_guarded_table_cannot_silently_keep_the_old_stamp() {
        let db=fixture();install(&db).unwrap();let old=snapshot(&db).unwrap();
        db.execute_batch("CREATE TABLE late_table(id TEXT);").unwrap();
        assert!(snapshot(&db).unwrap_err().contains("PSP_LEDGER_GUARD_INCOMPLETE"));
        install(&db).unwrap();assert_eq!(compare(&db,&old),Err("PSP_LEDGER_HEAD_CHANGED".into()));
    }
    #[test]
    fn evidence_receipt_storage_does_not_invalidate_its_own_prepared_read_set() {
        let db=fixture();db.execute_batch("CREATE TABLE psp_decision_receipts(id TEXT PRIMARY KEY,body BLOB);").unwrap();
        install(&db).unwrap();let old=snapshot(&db).unwrap();
        db.execute("INSERT INTO psp_decision_receipts VALUES('original',?1)",params![b"canonical original".as_slice()]).unwrap();
        compare(&db,&old).unwrap();
    }
    #[test]
    fn removing_a_guard_is_detected_and_repair_fences_the_previous_stamp() {
        let db=fixture();install(&db).unwrap();let old=snapshot(&db).unwrap();
        let name:String=db.query_row("SELECT name FROM sqlite_schema WHERE type='trigger' AND tbl_name='obligations' ORDER BY name LIMIT 1",[],|r|r.get(0)).unwrap();
        db.execute_batch(&format!("DROP TRIGGER \"{}\"",name.replace('"',"\"\""))).unwrap();
        assert!(snapshot(&db).is_err());install(&db).unwrap();
        assert_eq!(compare(&db,&old),Err("PSP_LEDGER_HEAD_CHANGED".into()));
    }
    #[test]
    fn existing_wrong_counter_schema_is_refused_without_changing_business_rows() {
        let db=fixture();db.execute_batch("CREATE TABLE psp_ledger_revision(wrong TEXT);").unwrap();
        assert!(install(&db).is_err());
        assert_eq!(db.query_row("SELECT amount FROM obligations",[],|r|r.get::<_,i64>(0)).unwrap(),8);
        assert_eq!(db.query_row("SELECT count(*) FROM psp_ledger_revision",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    }
    #[test]
    fn sqlite_like_user_table_is_still_an_authority_table() {
        let db=fixture();db.execute_batch("CREATE TABLE sqliteXauthority(id TEXT);").unwrap();
        install(&db).unwrap();let old=snapshot(&db).unwrap();
        db.execute("INSERT INTO sqliteXauthority VALUES('original')",[]).unwrap();
        assert_eq!(compare(&db,&old),Err("PSP_LEDGER_HEAD_CHANGED".into()));
    }
    #[test]
    fn reinstall_is_idempotent_and_quoted_table_names_are_guarded() {
        let db=fixture();db.execute_batch("CREATE TABLE \"authority\"\"quoted\"(id TEXT);").unwrap();
        install(&db).unwrap();let old=snapshot(&db).unwrap();install(&db).unwrap();compare(&db,&old).unwrap();
        db.execute("INSERT INTO \"authority\"\"quoted\" VALUES('original')",[]).unwrap();
        assert_eq!(compare(&db,&old),Err("PSP_LEDGER_HEAD_CHANGED".into()));
    }
    #[test]
    fn counter_regression_delete_and_replace_are_refused() {
        let db=fixture();install(&db).unwrap();let old=snapshot(&db).unwrap();
        for command in ["UPDATE psp_ledger_revision SET revision=0","DELETE FROM psp_ledger_revision","INSERT OR REPLACE INTO psp_ledger_revision VALUES(1,0)"] {
            assert!(db.execute(command,[]).is_err());compare(&db,&old).unwrap();
        }
    }
    #[test]
    fn forged_guard_is_not_silently_replaced_by_maintenance() {
        let db=fixture();install(&db).unwrap();
        let name:String=db.query_row("SELECT name FROM sqlite_schema WHERE type='trigger' AND tbl_name='obligations' LIMIT 1",[],|r|r.get(0)).unwrap();
        db.execute_batch(&format!("DROP TRIGGER {}; CREATE TRIGGER {} AFTER UPDATE ON obligations BEGIN SELECT 1; END",quote(&name),quote(&name))).unwrap();
        assert_eq!(install(&db),Err("PSP_LEDGER_GUARD_TAMPERED".into()));assert!(snapshot(&db).is_err());
    }
    #[test]
    fn maintenance_does_not_commit_or_modify_a_callers_open_transaction() {
        let db=fixture();db.execute_batch("BEGIN IMMEDIATE; UPDATE obligations SET amount=99;").unwrap();
        assert_eq!(install(&db),Err("PSP_LEDGER_MAINTENANCE_TRANSACTION_REQUIRED".into()));
        db.execute_batch("ROLLBACK").unwrap();assert_eq!(db.query_row("SELECT amount FROM obligations",[],|r|r.get::<_,i64>(0)).unwrap(),8);
        assert_eq!(db.query_row("SELECT count(*) FROM sqlite_schema WHERE name='psp_ledger_revision'",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    }
    #[test]
    fn failed_install_rolls_back_all_new_guards() {
        let db=fixture();db.execute_batch("CREATE TABLE psp_ledger_guard_counter_delete(id TEXT);").unwrap();
        assert!(install(&db).is_err());
        assert_eq!(db.query_row("SELECT count(*) FROM sqlite_schema WHERE name='psp_ledger_revision'",[],|r|r.get::<_,i64>(0)).unwrap(),0);
        assert_eq!(db.query_row("SELECT amount FROM obligations",[],|r|r.get::<_,i64>(0)).unwrap(),8);
    }
}
