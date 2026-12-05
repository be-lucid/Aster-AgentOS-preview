//! Transfer one never-admitted original QUERY task without creating another fee.
use crate::{VerifiedContext, actions::enqueue, protocol::object_id as oid, work::*};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value,json};
type Result<T> = std::result::Result<T,String>;

pub(crate) fn install(db:&Connection)->Result<()> {
    if db.is_autocommit() { return Err("RESPONSIBILITY_TRANSACTION_REQUIRED".into()); }
    db.execute_batch("CREATE TABLE IF NOT EXISTS prepared_query_rebindings57(
      tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,old_recovery_id TEXT NOT NULL,
      new_recovery_id TEXT NOT NULL,task_id TEXT NOT NULL,body BLOB NOT NULL,
      PRIMARY KEY(tenant_id,domain_id,old_recovery_id),UNIQUE(tenant_id,domain_id,new_recovery_id),
      FOREIGN KEY(tenant_id,domain_id,old_recovery_id) REFERENCES recovery_bindings,
      FOREIGN KEY(tenant_id,domain_id,new_recovery_id) REFERENCES recovery_bindings,
      FOREIGN KEY(tenant_id,domain_id,task_id) REFERENCES recovery_query_tasks);
      CREATE TRIGGER IF NOT EXISTS query_rebind57_no_update BEFORE UPDATE ON prepared_query_rebindings57 BEGIN SELECT RAISE(ABORT,'immutable query ownership'); END;
      CREATE TRIGGER IF NOT EXISTS query_rebind57_no_delete BEFORE DELETE ON prepared_query_rebindings57 BEGIN SELECT RAISE(ABORT,'immutable query ownership'); END;")
      .map_err(sql)
}

pub(crate) fn execute(db:&Connection,c:&Value,ctx:&VerifiedContext)->Result<Value> {
    if db.is_autocommit() {return Err("RESPONSIBILITY_TRANSACTION_REQUIRED".into());}
    let p=&c["payload"];
    let obligation=id(p,"obligationRef")?;
    let original:Option<(String,String,String,i64)>=db.query_row(
        "SELECT work_id,owner,status,revision FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3",
        params![ctx.tenant,ctx.domain,obligation],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(sql)?;
    let (ow,owner,status,ov)=original.ok_or("DENIED")?;
    if ctx.principal!=owner || !ctx.active_principals.contains(&owner) {return Err("DENIED".into());}
    revision(c,"obligation",obligation,ov)?;
    if status=="RESOLVED" {return Err("EVIDENCE_REQUIRED".into());}
    let action=id(p,"actionRef")?;
    let (aw,_,av,_,_)=crate::recovery::action(db,ctx,action)?;
    if aw!=ow {return Err("DENIED".into());}
    revision(c,"action",action,av)?;
    let old=id(p,"originalRecoveryBindingRef")?;
    type Prior=(String,String,String,String,String,String,i64,String,Vec<u8>,bool);
    let prior:Option<Prior>=db.query_row("SELECT action_id,obligation_id,owner,allocation_id,query_task_id,query_request_id,revision,expires_at,body,fenced
      FROM recovery_bindings WHERE tenant_id=?1 AND domain_id=?2 AND recovery_id=?3",params![ctx.tenant,ctx.domain,old],
      |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?))).optional().map_err(sql)?;
    let (oa,oo,old_owner,allocation,task,query_request,bv,old_expiry,old_body,fenced)=prior.ok_or("DENIED")?;
    if oa!=action || oo!=obligation || !fenced {return Err("DENIED".into());}
    revision(c,"recoveryBinding",old,bv)?;
    if old_expiry<=ctx.now {return Err("EVIDENCE_REQUIRED".into());}
    if task!=id(p,"originalQueryTaskRef")? {return Err("INVALID_CONTRACT".into());}
    // Responsibility lifecycle transitions can advance revision without changing
    // owner. Only the latest accepted transfer may justify this owner, while the
    // ordinary obligation CAS still binds the exact current lifecycle head.
    let latest_transfer:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM obligation_transfers
      WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3 AND new_owner=?4 AND old_revision>=0 AND old_revision<?5
      AND old_revision=(SELECT MAX(old_revision) FROM obligation_transfers WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3))",
      params![ctx.tenant,ctx.domain,obligation,owner,ov],|r|r.get(0)).map_err(sql)?;
    if !latest_transfer {return Err("EVIDENCE_REQUIRED".into());}
    let current:Option<(String,String,String,String)>=db.query_row("SELECT recovery_id,query_request_id,state,reservation_id FROM recovery_query_tasks
      WHERE tenant_id=?1 AND domain_id=?2 AND task_id=?3",params![ctx.tenant,ctx.domain,task],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(sql)?;
    let (binding,request,state,reservation)=current.ok_or("EVIDENCE_REQUIRED")?;
    if binding!=old || request!=query_request || reservation!=task || state!="PREPARED" {return Err("CONFLICT_HELD".into());}
    // PREPARED alone is not absence proof. Any historical admission of this
    // binding or authorization link of this original task forbids this route.
    let admitted:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3)
      OR EXISTS(SELECT 1 FROM query_attempt_tasks WHERE tenant_id=?1 AND domain_id=?2 AND task_id=?4)",
      params![ctx.tenant,ctx.domain,old,task],|r|r.get(0)).map_err(sql)?;
    if admitted {return Err("CONFLICT_HELD".into());}
    let retained:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM reservations s JOIN allocations a
      ON a.tenant_id=s.tenant_id AND a.domain_id=s.domain_id AND a.allocation_id=s.allocation_id
      WHERE s.tenant_id=?1 AND s.domain_id=?2 AND s.reservation_id=?3 AND s.allocation_id=?4
      AND a.work_id=?5 AND a.dimension='QUERY' AND a.unit='TEST_QUERY_UNITS'
      AND s.maximum>0 AND s.confirmed=0 AND s.finality=0 AND a.outstanding>=s.maximum)",
      params![ctx.tenant,ctx.domain,task,allocation,ow],|r|r.get(0)).map_err(sql)?;
    if !retained {return Err("EVIDENCE_REQUIRED".into());}
    let environment=ctx.environment_receipts.get(id(p,"environmentQualificationRef")?).ok_or("EVIDENCE_REQUIRED")?;
    if environment.profile!="DEV_SYNTHETIC" || environment.not_after<=ctx.now {return Err("EVIDENCE_REQUIRED".into());}
    let expiry=old_expiry.as_str().min(&environment.not_after);
    let new=oid("recovery",&[&ctx.logical_client,text(c,"requestId")?]);
    let dispatch=oid("prepare-rebound",&[&task,&new]);
    // Original body remains available on the fenced prior binding. The new
    // binding carries the original query contract/parameters, not new inputs.
    let body:Value=serde_json::from_slice(&old_body).map_err(|_|"INVALID_CONTRACT")?;
    db.execute("INSERT INTO recovery_bindings(tenant_id,domain_id,recovery_id,action_id,obligation_id,owner,allocation_id,query_task_id,query_request_id,revision,expires_at,body,fenced)
      VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,0,?10,?11,0)",
      params![ctx.tenant,ctx.domain,new,action,obligation,owner,allocation,task,query_request,expiry,crate::canonical(&body)?]).map_err(sql)?;
    let changed=db.execute("UPDATE recovery_query_tasks SET recovery_id=?4 WHERE tenant_id=?1 AND domain_id=?2 AND task_id=?3
      AND recovery_id=?5 AND state='PREPARED' AND query_request_id=?6 AND reservation_id=?3",
      params![ctx.tenant,ctx.domain,task,new,old,query_request]).map_err(sql)?;
    if changed!=1 {return Err("CONFLICT_HELD".into());}
    let audit=json!({"kind":"PREPARED_QUERY_OWNER_REBIND","version":"58/1","originalRecoveryBindingRef":r(ctx,old),
      "recoveryBindingRef":r(ctx,&new),"obligationRef":r(ctx,obligation),"obligationRevision":ov.to_string(),
      "oldOwner":old_owner,"owner":owner,"queryTaskId":task,"queryRequestId":query_request,"reservationId":reservation,"expiresAt":expiry});
    db.execute("INSERT INTO prepared_query_rebindings57 VALUES(?1,?2,?3,?4,?5,?6)",
      params![ctx.tenant,ctx.domain,old,new,task,crate::canonical(&audit)?]).map_err(sql)?;
    enqueue(db,ctx,&dispatch,"EGRESS",&audit)?;
    Ok(json!({"recoveryBindingRef":r(ctx,&new),"queryDispatchId":dispatch,"queryTaskId":task,"queryRequestId":query_request}))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture()->(Connection,Value,VerifiedContext) {
        // Deliberately constructed in-memory states test admission boundaries;
        // no real or preserved business ledger is edited by these tests.
        let db=Connection::open_in_memory().unwrap();
        db.execute_batch("PRAGMA foreign_keys=ON;
          CREATE TABLE obligations(tenant_id,domain_id,obligation_id,work_id,owner,status,revision,PRIMARY KEY(tenant_id,domain_id,obligation_id));
          CREATE TABLE actions(tenant_id,domain_id,action_id,work_id,binding_id,revision,effect_knowledge,body);
          CREATE TABLE recovery_bindings(tenant_id,domain_id,recovery_id,action_id,obligation_id,owner,allocation_id,query_task_id,query_request_id,revision,expires_at,body,fenced,PRIMARY KEY(tenant_id,domain_id,recovery_id));
          CREATE TABLE recovery_query_tasks(tenant_id,domain_id,task_id,recovery_id,query_request_id,state,reservation_id,PRIMARY KEY(tenant_id,domain_id,task_id));
          CREATE TABLE attempts(tenant_id,domain_id,attempt_id,binding_id);
          CREATE TABLE query_attempt_tasks(tenant_id,domain_id,task_id);
          CREATE TABLE obligation_transfers(tenant_id,domain_id,obligation_id,new_owner,old_revision);
          CREATE TABLE allocations(tenant_id,domain_id,allocation_id,work_id,dimension,unit,outstanding,charged);
          CREATE TABLE reservations(tenant_id,domain_id,reservation_id,allocation_id,maximum,confirmed,finality);
          CREATE TABLE domain_state(tenant_id,domain_id,commit_seq);
          CREATE TABLE outbox(tenant_id,domain_id,message_id,causal_seq,destination,body);
          INSERT INTO obligations VALUES('t','d','owner:w','w','receiver','OPEN',3);
          INSERT INTO actions VALUES('t','d','a','w','run:0',3,'DISPUTED',CAST('{}' AS BLOB));
          INSERT INTO recovery_bindings VALUES('t','d','old','a','owner:w','owner','allocation','q','original-query-request',1,'2026-10-30T00:00:00.000Z',CAST('{\"queryParameters\":{\"businessKey\":\"original\"}}' AS BLOB),1);
          INSERT INTO recovery_query_tasks VALUES('t','d','q','old','original-query-request','PREPARED','q');
          INSERT INTO obligation_transfers VALUES('t','d','owner:w','receiver',2);
          INSERT INTO allocations VALUES('t','d','allocation','w','QUERY','TEST_QUERY_UNITS',1,0);
          INSERT INTO reservations VALUES('t','d','q','allocation',1,0,0);
          INSERT INTO domain_state VALUES('t','d',0);").unwrap();
        let ctx=VerifiedContext {tenant:"t".into(),domain:"d".into(),principal:"receiver".into(),logical_client:"new-client".into(),
          writer_generation:1,can_read_results:true,now:"2026-10-29T00:00:00.000Z".into(),permissions:["recovery.query".into()].into(),
          work_authorizations:Vec::new(),original_effect_authorizations:Vec::new(),original_effect_envelopes:Default::default(),original_financial_authorizations:Vec::new(),original_bill_envelopes:Default::default(),original_correction_envelopes:Default::default(),verified_evidence:Default::default(),active_principals:["receiver".into()].into(),
          accepted_transfers:Default::default(),approved_payloads:Default::default(),environment_receipts:[("receipt".into(),crate::EnvironmentReceipt{
            binding_id:"run:0".into(),prepare_dispatch:"prepare:run:0".into(),environment_id:"synthetic".into(),profile:"DEV_SYNTHETIC".into(),not_after:"2026-10-31T00:00:00.000Z".into()})].into(),
          mapped_requests:Default::default(),source_observations:Default::default(),meter_observations:Default::default(),authority_decisions:Default::default(),
          artifact_witnesses:Default::default(),run_observations:Default::default(),recovery_proofs:Default::default(),sender_fence:1,send_not_after:"2026-10-29T00:00:10.000Z".into()};
        let c=json!({"requestId":"rebind","payload":{"actionRef":r(&ctx,"a"),"obligationRef":r(&ctx,"owner:w"),"originalRecoveryBindingRef":r(&ctx,"old"),"originalQueryTaskRef":r(&ctx,"q"),"environmentQualificationRef":r(&ctx,"receipt")},
          "expectedVersions":{"action":{"ref":r(&ctx,"a"),"revision":"3"},"obligation":{"ref":r(&ctx,"owner:w"),"revision":"3"},"recoveryBinding":{"ref":r(&ctx,"old"),"revision":"1"}}});
        db.execute_batch("BEGIN IMMEDIATE").unwrap();install(&db).unwrap();db.execute_batch("COMMIT").unwrap();
        (db,c,ctx)
    }
    fn money(db:&Connection)->(i64,i64,i64,i64,i64) {
        db.query_row("SELECT a.charged,a.outstanding,s.maximum,s.confirmed,s.finality FROM allocations a JOIN reservations s ON a.allocation_id=s.allocation_id",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap()
    }
    #[test]
    fn exact_original_task_and_reservation_move_once_without_fee_or_expiry_extension() {
        let (mut db,c,ctx)=fixture();let original=money(&db);
        let result={let tx=db.transaction().unwrap();let result=execute(&tx,&c,&ctx).unwrap();tx.commit().unwrap();result};
        assert_eq!(result["queryTaskId"],"q");assert_eq!(result["queryRequestId"],"original-query-request");
        assert_eq!(money(&db),original);
        let task:(String,String,String,String)=db.query_row("SELECT task_id,query_request_id,reservation_id,state FROM recovery_query_tasks",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
        assert_eq!(task,("q".into(),"original-query-request".into(),"q".into(),"PREPARED".into()));
        let new=result["recoveryBindingRef"]["objectId"].as_str().unwrap();
        let row:(String,String)=db.query_row("SELECT owner,expires_at FROM recovery_bindings WHERE recovery_id=?1",[new],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
        assert_eq!(row,("receiver".into(),"2026-10-30T00:00:00.000Z".into()));
        assert_eq!(db.query_row("SELECT fenced FROM recovery_bindings WHERE recovery_id='old'",[],|r|r.get::<_,i64>(0)).unwrap(),1);
        {let tx=db.transaction().unwrap();assert_eq!(execute(&tx,&c,&ctx).unwrap_err(),"CONFLICT_HELD");}
        assert_eq!(db.query_row("SELECT count(*) FROM recovery_bindings",[],|r|r.get::<_,i64>(0)).unwrap(),2);
        assert!(db.execute("DELETE FROM prepared_query_rebindings57",[]).is_err());
    }
    #[test]
    fn admitted_unknown_and_prepared_with_historical_authorization_are_rejected() {
        for mutation in ["UPDATE recovery_query_tasks SET state='ADMITTED'","UPDATE recovery_query_tasks SET state='UNKNOWN'",
          "INSERT INTO attempts VALUES('t','d','issued-earlier','old')","INSERT INTO query_attempt_tasks VALUES('t','d','q')"] {
            let (mut db,c,ctx)=fixture();db.execute_batch(mutation).unwrap();let original=money(&db);
            {let tx=db.transaction().unwrap();assert_eq!(execute(&tx,&c,&ctx).unwrap_err(),"CONFLICT_HELD");}
            assert_eq!(money(&db),original);
            assert_eq!(db.query_row("SELECT count(*) FROM recovery_bindings",[],|r|r.get::<_,i64>(0)).unwrap(),1);
        }
    }
    #[test]
    fn invalid_original_authority_identity_expiry_or_fee_never_moves_the_task() {
        for mutation in ["UPDATE recovery_bindings SET fenced=0","DELETE FROM obligation_transfers",
          "UPDATE recovery_bindings SET expires_at='2026-01-01T00:00:00.000Z'",
          "UPDATE reservations SET finality=1","UPDATE reservations SET confirmed=1",
          "UPDATE allocations SET outstanding=0","UPDATE obligations SET status='RESOLVED'",
          "UPDATE recovery_query_tasks SET reservation_id='different'"] {
            let (mut db,c,ctx)=fixture();db.execute_batch(mutation).unwrap();let original=money(&db);
            {let tx=db.transaction().unwrap();assert!(execute(&tx,&c,&ctx).is_err(),"{mutation}");}
            assert_eq!(money(&db),original);
            assert_eq!(db.query_row("SELECT recovery_id FROM recovery_query_tasks",[],|r|r.get::<_,String>(0)).unwrap(),"old");
        }
    }
    #[test]
    fn wrong_owner_missing_current_role_and_stale_versions_are_rejected() {
        for variant in 0..4 {
            let (mut db,mut c,mut ctx)=fixture();
            match variant {0=>ctx.principal="owner".into(),1=>ctx.active_principals.clear(),2=>c["expectedVersions"]["recoveryBinding"]["revision"]="0".into(),_=>c["payload"]["originalQueryTaskRef"]=r(&ctx,"wrong")}
            let tx=db.transaction().unwrap();assert!(execute(&tx,&c,&ctx).is_err());
        }
    }
    #[test]
    fn aborted_rebind_rolls_back_binding_task_message_and_audit_together() {
        let (mut db,c,ctx)=fixture();let original=money(&db);
        {let tx=db.transaction().unwrap();execute(&tx,&c,&ctx).unwrap();}
        assert_eq!(money(&db),original);
        for table in ["outbox","prepared_query_rebindings57"] {
            assert_eq!(db.query_row(&format!("SELECT count(*) FROM {table}"),[],|r|r.get::<_,i64>(0)).unwrap(),0);
        }
        assert_eq!(db.query_row("SELECT recovery_id FROM recovery_query_tasks",[],|r|r.get::<_,String>(0)).unwrap(),"old");
    }
    #[test]
    fn returned_owner_gets_a_new_binding_for_unissued_task_and_old_fence_stays() {
        let (mut db,mut c,mut ctx)=fixture();let original=money(&db);
        db.execute("UPDATE obligations SET owner='owner',revision=4",[]).unwrap();
        db.execute("INSERT INTO obligation_transfers VALUES('t','d','owner:w','owner',3)",[]).unwrap();
        ctx.principal="owner".into();ctx.logical_client="returned-owner".into();ctx.active_principals.insert("owner".into());
        c["expectedVersions"]["obligation"]["revision"]="4".into();
        let result={let tx=db.transaction().unwrap();let result=execute(&tx,&c,&ctx).unwrap();tx.commit().unwrap();result};
        assert_ne!(result["recoveryBindingRef"]["objectId"],"old");
        assert_eq!(money(&db),original);
        assert_eq!(db.query_row("SELECT fenced FROM recovery_bindings WHERE recovery_id='old'",[],|r|r.get::<_,i64>(0)).unwrap(),1);
        assert_eq!(db.query_row("SELECT count(*) FROM attempts",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    }
    #[test]
    fn lifecycle_revision_after_latest_transfer_keeps_original_task_but_older_owner_history_never_grants() {
        let (mut db,mut c,ctx)=fixture();let original=money(&db);
        db.execute("UPDATE obligations SET revision=4",[]).unwrap();
        c["expectedVersions"]["obligation"]["revision"]="4".into();
        {let tx=db.transaction().unwrap();let result=execute(&tx,&c,&ctx).unwrap();assert_eq!(result["queryTaskId"],"q");tx.commit().unwrap();}
        assert_eq!(money(&db),original);
        assert_eq!(db.query_row("SELECT count(*) FROM attempts",[],|r|r.get::<_,i64>(0)).unwrap(),0);
        assert_eq!(db.query_row("SELECT fenced FROM recovery_bindings WHERE recovery_id='old'",[],|r|r.get::<_,i64>(0)).unwrap(),1);
        let (mut db,mut c,ctx)=fixture();
        db.execute("UPDATE obligations SET revision=4",[]).unwrap();
        db.execute("INSERT INTO obligation_transfers VALUES('t','d','owner:w','other-owner',3)",[]).unwrap();
        c["expectedVersions"]["obligation"]["revision"]="4".into();
        let tx=db.transaction().unwrap();assert_eq!(execute(&tx,&c,&ctx).unwrap_err(),"EVIDENCE_REQUIRED");
    }
}
