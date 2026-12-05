//! Monotone liability reconciliation during the original writer-takeover transaction.
//! No allocation, effect, observation, receipt or send opportunity is created here.
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::BTreeMap;

type Result<T> = std::result::Result<T, String>;

const JOURNAL: &str = "CREATE TABLE IF NOT EXISTS responsibility_reconciliations57(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,obligation_id TEXT NOT NULL,
 before_revision INTEGER NOT NULL CHECK(before_revision>=0),
 after_revision INTEGER NOT NULL CHECK(after_revision=before_revision+1),
 body BLOB NOT NULL,PRIMARY KEY(tenant_id,domain_id,obligation_id,before_revision),
 FOREIGN KEY(tenant_id,domain_id,obligation_id) REFERENCES obligations);
 CREATE TRIGGER IF NOT EXISTS responsibility57_no_update BEFORE UPDATE ON responsibility_reconciliations57 BEGIN SELECT RAISE(ABORT,'immutable responsibility reconciliation'); END;
 CREATE TRIGGER IF NOT EXISTS responsibility57_no_delete BEFORE DELETE ON responsibility_reconciliations57 BEGIN SELECT RAISE(ABORT,'immutable responsibility reconciliation'); END;";

pub(crate) fn reconcile(db: &Connection) -> Result<()> {
    // The caller must keep schema creation, reconciliation and native writer
    // takeover in one transaction. Refuse accidental autocommit use.
    if db.is_autocommit() { return Err("RESPONSIBILITY_TRANSACTION_REQUIRED".into()); }
    db.execute_batch(JOURNAL).map_err(crate::work::sql)?;
    let mut pending: BTreeMap<(String,String,String),Vec<Value>> = BTreeMap::new();
    {
        let mut query=db.prepare("SELECT tenant_id,domain_id,work_id,action_id,revision,effect_knowledge
            FROM actions WHERE effect_knowledge IN('POSSIBLE','PARTIAL','DISPUTED')
            ORDER BY tenant_id,domain_id,work_id,action_id").map_err(crate::work::sql)?;
        let rows=query.query_map([],|row|Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?,
            row.get::<_,String>(2)?,row.get::<_,String>(3)?,row.get::<_,i64>(4)?,row.get::<_,String>(5)?)))
            .map_err(crate::work::sql)?;
        for row in rows {
            let (tenant,domain,work,action,revision,knowledge)=row.map_err(crate::work::sql)?;
            pending.entry((tenant,domain,work)).or_default().push(json!({
                "actionId":action,"revision":revision.to_string(),"effectKnowledge":knowledge}));
        }
    }
    for ((tenant,domain,work),actions) in pending {
        let obligation=crate::protocol::object_id("owner",&[&work]);
        let original:Option<(String,String,String,i64)>=db.query_row(
            "SELECT work_id,owner,status,revision FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3",
            params![tenant,domain,obligation],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))
            .optional().map_err(crate::work::sql)?;
        let (original_work,owner,status,revision)=original.ok_or("RESPONSIBILITY_RECONCILIATION_REQUIRED")?;
        if original_work!=work || revision<0 { return Err("RESPONSIBILITY_RECONCILIATION_REQUIRED".into()); }
        if status!="RESOLVED" { continue; }
        let next=revision.checked_add(1).ok_or("MAINTENANCE_REQUIRED")?;
        let evidence=json!({"kind":"COLD_RESPONSIBILITY_RECONCILIATION","version":"57/1",
            "workId":work,"obligationId":obligation,"owner":owner,
            "before":{"status":"RESOLVED","revision":revision.to_string()},
            "after":{"status":"OPEN","revision":next.to_string()},"originalActions":actions});
        let changed=db.execute("UPDATE obligations SET status='OPEN',revision=?4
            WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3 AND status='RESOLVED' AND revision=?5",
            params![tenant,domain,obligation,next,revision]).map_err(crate::work::sql)?;
        if changed!=1 { return Err("RESPONSIBILITY_RECONCILIATION_REQUIRED".into()); }
        db.execute("INSERT INTO responsibility_reconciliations57 VALUES(?1,?2,?3,?4,?5,?6)",
            params![tenant,domain,obligation,revision,next,crate::canonical(&evidence)?]).map_err(crate::work::sql)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn db(status:&str,revision:i64)->Connection {
        let db=Connection::open_in_memory().unwrap();
        db.execute_batch("PRAGMA foreign_keys=ON;
            CREATE TABLE obligations(tenant_id,domain_id,obligation_id,work_id,owner,status,revision,PRIMARY KEY(tenant_id,domain_id,obligation_id));
            CREATE TABLE actions(tenant_id,domain_id,work_id,action_id,revision,effect_knowledge);
            CREATE TABLE untouched_account(id TEXT PRIMARY KEY,charged INTEGER,outstanding INTEGER);
            INSERT INTO untouched_account VALUES('original',8,1);
            INSERT INTO actions VALUES('t','d','w','a',4,'DISPUTED');
            INSERT INTO actions VALUES('t','d','w','b',1,'POSSIBLE');").unwrap();
        db.execute("INSERT INTO obligations VALUES('t','d','owner:w','w','inactive-original-owner',?1,?2)",params![status,revision]).unwrap();db
    }
    fn owner(db:&Connection)->(String,String,i64) {db.query_row("SELECT owner,status,revision FROM obligations",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap()}
    #[test]
    fn one_work_multiple_uncertain_actions_reopens_original_once_and_retains_money() {
        let mut db=db("RESOLVED",1);
        {let tx=db.transaction().unwrap();reconcile(&tx).unwrap();tx.commit().unwrap();}
        assert_eq!(owner(&db),("inactive-original-owner".into(),"OPEN".into(),2));
        {let tx=db.transaction().unwrap();reconcile(&tx).unwrap();tx.commit().unwrap();}
        assert_eq!(owner(&db).2,2);
        assert_eq!(db.query_row("SELECT count(*) FROM responsibility_reconciliations57",[],|r|r.get::<_,i64>(0)).unwrap(),1);
        assert_eq!(db.query_row("SELECT charged,outstanding FROM untouched_account",[],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?))).unwrap(),(8,1));
        let bytes:Vec<u8>=db.query_row("SELECT body FROM responsibility_reconciliations57",[],|r|r.get(0)).unwrap();
        let evidence:Value=serde_json::from_slice(&bytes).unwrap();assert_eq!(evidence["originalActions"].as_array().unwrap().len(),2);
    }
    #[test]
    fn aborted_takeover_rolls_back_owner_and_new_audit_table() {
        let mut db=db("RESOLVED",1);
        {let tx=db.transaction().unwrap();reconcile(&tx).unwrap();}
        assert_eq!(owner(&db).1,"RESOLVED");
        assert_eq!(db.query_row("SELECT count(*) FROM sqlite_master WHERE name='responsibility_reconciliations57'",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    }
    #[test]
    fn maximum_revision_rejects_without_wrapping_or_losing_original_owner() {
        let mut db=db("RESOLVED",i64::MAX);
        {let tx=db.transaction().unwrap();assert_eq!(reconcile(&tx).unwrap_err(),"MAINTENANCE_REQUIRED");}
        assert_eq!(owner(&db),("inactive-original-owner".into(),"RESOLVED".into(),i64::MAX));
    }
    #[test]
    fn open_and_risk_accepted_responsibilities_do_not_reopen_or_gain_authority() {
        for status in ["OPEN","CLAIMED","WAITING","TRANSFER_PENDING","RISK_ACCEPTED"] {
            let mut db=db(status,7);let original=owner(&db);
            {let tx=db.transaction().unwrap();reconcile(&tx).unwrap();tx.commit().unwrap();}
            assert_eq!(owner(&db),original);
        }
    }
    #[test]
    fn no_autocommit_reconciliation_and_no_missing_primary_owner_admission() {
        let mut db=db("RESOLVED",1);
        assert_eq!(reconcile(&db).unwrap_err(),"RESPONSIBILITY_TRANSACTION_REQUIRED");
        db.execute("DELETE FROM obligations",[]).unwrap();
        let tx=db.transaction().unwrap();assert_eq!(reconcile(&tx).unwrap_err(),"RESPONSIBILITY_RECONCILIATION_REQUIRED");
    }
}
