//! Original signed financial observations; no Work execution delegation.
use crate::{VerifiedContext,protocol::{canonical,hash_bytes,object_id},work::{r,revision,sql}};
use ed25519_dalek::{Signature,VerifyingKey};
use rusqlite::{Connection,OptionalExtension,params};
use serde::{Deserialize,Serialize};
use serde_json::{Value,json};
type Result<T> = std::result::Result<T,String>;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Adoption {
    New,
    Replay,
}

#[derive(Clone,Debug,Deserialize,Serialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct BillScope {
    pub tenant:String,pub domain:String,pub work:String,pub owner:String,pub account:String,
    pub dimension:String,pub unit:String,pub reservation:String,pub original:String,pub meter:String,
    #[serde(rename="recordId")] pub record_id:String,
}
#[derive(Clone,Debug,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    pub principal:String,pub obligation_id:String,pub allocation_id:String,pub scope:BillScope,
    pub source_issuer:String,pub not_after:String,
    #[serde(default)] pub correction_issuer:Option<String>,
}
pub(crate) fn install(db:&Connection)->Result<()> {
    if db.is_autocommit(){return Err("ORIGINAL_FINANCE_TRANSACTION_REQUIRED".into());}
    db.execute_batch("CREATE TABLE IF NOT EXISTS original_financial_observations59(
      tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,reservation_id TEXT NOT NULL,
      bill_revision INTEGER NOT NULL CHECK(bill_revision>=1),bill_digest TEXT NOT NULL,
      usage_digest TEXT NOT NULL,body BLOB NOT NULL,
      PRIMARY KEY(tenant_id,domain_id,reservation_id,bill_revision),
      UNIQUE(tenant_id,domain_id,reservation_id,bill_digest),
      FOREIGN KEY(tenant_id,domain_id,reservation_id) REFERENCES reservations);
      CREATE TRIGGER IF NOT EXISTS original_finance59_no_update BEFORE UPDATE ON original_financial_observations59 BEGIN SELECT RAISE(ABORT,'immutable original financial observation'); END;
      CREATE TRIGGER IF NOT EXISTS original_finance59_no_delete BEFORE DELETE ON original_financial_observations59 BEGIN SELECT RAISE(ABORT,'immutable original financial observation'); END;")
      .map_err(sql)
}
fn need(ok:bool)->Result<()> {if ok {Ok(())} else {Err("ORIGINAL_FINANCIAL_AUTHORITY_REQUIRED".into())}}
fn decimal(v:&Value)->Result<i64> {
    let s=v.as_str().ok_or("INVALID_ORIGINAL_BILL")?;
    need(s=="0" || (!s.starts_with('0') && !s.is_empty() && s.bytes().all(|b|b.is_ascii_digit())))?;
    s.parse().map_err(|_|"INVALID_ORIGINAL_BILL".into())
}
fn instant(s:&str)->Result<()> {
    let b=s.as_bytes();need(b.len()==24 && b[19]==b'.' && b[23]==b'Z' && b[20..23].iter().all(u8::is_ascii_digit))?;
    crate::protocol::utc_seconds(s).map(|_|()).map_err(|_|"INVALID_ORIGINAL_FINANCIAL_EXPIRY".into())
}
fn digest(v:&Value)->Result<String>{Ok(hash_bytes(&canonical(v)?))}
fn correction_authorization(c:&VerifiedContext,g:&Authorization,bill:&Value,prior:&Value,previous_digest:&str)->Result<Value> {
    let issuer=g.correction_issuer.as_ref().ok_or("ORIGINAL_CORRECTION_AUTHORITY_REQUIRED")?;
    need(issuer!=&g.source_issuer)?;
    let envelope=c.original_correction_envelopes.get(&g.scope.record_id).ok_or("ORIGINAL_CORRECTION_AUTHORITY_REQUIRED")?;
    need(envelope.as_object().is_some_and(|m|m.len()==2 && m.contains_key("statement") && m.contains_key("signature")))?;
    let statement=&envelope["statement"];
    let fields=["version","authorizationId","sourceIssuer","scope","previousBillDigest","previousRevision","correctionOf","bill","notBefore","notAfter"];
    need(statement.as_object().is_some_and(|m|m.len()==fields.len() && fields.iter().all(|k|m.contains_key(*k))))?;
    let id=statement["authorizationId"].as_str().ok_or("INVALID_ORIGINAL_CORRECTION")?;
    need(!id.is_empty() && id.len()<=128 && id.bytes().all(|x|x.is_ascii_alphanumeric() || b"._:-".contains(&x)) && id.as_bytes()[0].is_ascii_alphanumeric())?;
    let scope=serde_json::to_value(&g.scope).map_err(|e|e.to_string())?;
    need(statement["version"]=="agentos-source-bill-correction/1" && statement["sourceIssuer"]==g.source_issuer && statement["scope"]==scope && statement["bill"]==*bill)?;
    need(statement["previousBillDigest"]==previous_digest && statement["previousRevision"]==prior["revision"]
        && statement["correctionOf"]==json!({"billDigest":previous_digest,"recordId":g.scope.record_id,"revision":prior["revision"]}))?;
    let begin=statement["notBefore"].as_str().ok_or("INVALID_ORIGINAL_CORRECTION")?;
    let end=statement["notAfter"].as_str().ok_or("INVALID_ORIGINAL_CORRECTION")?;
    instant(begin)?;instant(end)?;need(begin<end && begin<=c.now.as_str())?;
    // Source's fixed accepted-correction protocol enforces its original window.
    // A later Native adoption does not renew or resend that Source operation.
    let public=crate::federation_messages::unhex::<32>(issuer)?;
    let signature=crate::federation_messages::unhex::<64>(envelope["signature"].as_str().ok_or("INVALID_ORIGINAL_CORRECTION_SIGNATURE")?)?;
    let mut bytes=b"agentos-source-bill-correction/1\0".to_vec();bytes.extend(canonical(statement)?);
    VerifyingKey::from_bytes(&public).map_err(|_|"INVALID_ORIGINAL_CORRECTION_SIGNATURE")?.verify_strict(&bytes,&Signature::from_bytes(&signature)).map_err(|_|"INVALID_ORIGINAL_CORRECTION_SIGNATURE")?;
    Ok(envelope.clone())
}
pub(crate) fn enrolled(db:&Connection,c:&VerifiedContext,reservation:&str)->Result<bool> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM original_financial_observations59 WHERE tenant_id=?1 AND domain_id=?2 AND reservation_id=?3)",params![c.tenant,c.domain,reservation],|r|r.get(0)).map_err(sql)
}
/// Signature, scope, current liability and source chain are checked before any
/// ledger mutation. This audit shares the enclosing RecordUsage savepoint.
pub(crate) fn authorize(db:&Connection,command:&Value,c:&VerifiedContext,p:&Value,allocation:&str,work:&str)->Result<Adoption> {
    if db.is_autocommit(){return Err("ORIGINAL_FINANCE_TRANSACTION_REQUIRED".into());}
    need(c.permissions.contains("usage.observe") && c.permissions.contains("usage.observe.original") && c.active_principals.contains(&c.principal))?;
    let reservation=p["billableInvocationRef"]["objectId"].as_str().ok_or("INVALID_ORIGINAL_BILL")?;
    let candidates:Vec<_>=c.original_financial_authorizations.iter().filter(|g|g.principal==c.principal && g.scope.tenant==c.tenant && g.scope.domain==c.domain && g.scope.work==work && g.scope.reservation==reservation && g.allocation_id==allocation).collect();
    need(candidates.len()==1)?;let grant=candidates[0];let s=&grant.scope;
    instant(&grant.not_after)?;instant(&c.now)?;need(grant.not_after>c.now)?;
    let scope_json=serde_json::to_value(s).map_err(|e|e.to_string())?;
    need(scope_json.as_object().is_some_and(|m|m.values().all(|v|v.as_str().is_some_and(|x|!x.is_empty() && x.len()<=128 && x.is_ascii()))))?;
    need((s.dimension=="QUERY" && s.unit=="TEST_QUERY_UNITS") || (s.dimension=="PURCHASE" && s.unit=="TEST_CNY_FEN"))?;
    let owner:String=db.query_row("SELECT owner FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,work],|r|r.get(0)).map_err(sql)?;
    need(owner==s.owner && grant.obligation_id==object_id("owner",&[work]))?;
    let (ow,liability_owner,ov):(String,String,i64)=db.query_row("SELECT work_id,owner,revision FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3",params![c.tenant,c.domain,grant.obligation_id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(sql)?;
    need(ow==work && liability_owner==c.principal && ov>=0)?;revision(command,"obligation",&grant.obligation_id,ov)?;
    let actual:(String,String,String)=db.query_row("SELECT work_id,dimension,unit FROM allocations WHERE tenant_id=?1 AND domain_id=?2 AND allocation_id=?3",params![c.tenant,c.domain,allocation],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(sql)?;
    let actual_allocation:String=db.query_row("SELECT allocation_id FROM reservations WHERE tenant_id=?1 AND domain_id=?2 AND reservation_id=?3",params![c.tenant,c.domain,reservation],|r|r.get(0)).map_err(sql)?;
    need(actual==(s.work.clone(),s.dimension.clone(),s.unit.clone()) && actual_allocation==grant.allocation_id)?;
    let envelope=c.original_bill_envelopes.get(&s.record_id).ok_or("SIGNED_ORIGINAL_BILL_REQUIRED")?;
    need(envelope.as_object().is_some_and(|m|m.len()==2 && m.contains_key("statement") && m.contains_key("signature")))?;
    let statement=&envelope["statement"];
    need(statement.as_object().is_some_and(|m|m.len()==4 && ["version","scope","bill","previousBillDigest"].iter().all(|k|m.contains_key(*k))))?;
    need(statement["version"]=="agentos-source-bill/1" && statement["scope"]==scope_json)?;
    let public=crate::federation_messages::unhex::<32>(&grant.source_issuer)?;
    let signature=crate::federation_messages::unhex::<64>(envelope["signature"].as_str().ok_or("INVALID_ORIGINAL_BILL_SIGNATURE")?)?;
    let mut bytes=b"agentos-source-bill/1\0".to_vec();bytes.extend(canonical(statement)?);
    VerifyingKey::from_bytes(&public).map_err(|_|"INVALID_ORIGINAL_BILL_SIGNATURE")?.verify_strict(&bytes,&Signature::from_bytes(&signature)).map_err(|_|"INVALID_ORIGINAL_BILL_SIGNATURE")?;
    let bill=&statement["bill"];
    need(bill.as_object().is_some_and(|m|m.len()==6 && ["dimension","original","recordId","revision","amount","final"].iter().all(|k|m.contains_key(*k))))?;
    let bv=decimal(&bill["revision"])?;let amount=decimal(&bill["amount"])?;
    need(bv>=1 && bill["dimension"]==s.dimension && bill["original"]==s.original && bill["recordId"]==s.record_id && bill["final"].is_boolean())?;
    let expected=json!({"meterAuthority":r(c,&s.meter),"accountRef":r(c,&s.account),"resourceDimension":s.dimension,"unit":s.unit,"billableInvocationRef":r(c,&s.reservation),"streamId":s.original,"recordId":s.record_id,"revision":bill["revision"],"mode":"CUMULATIVE","amount":bill["amount"],"finalFlag":bill["final"],"evidenceRef":r(c,&s.record_id)});
    let mut comparable=p.clone();let correction=comparable.as_object_mut().ok_or("INVALID_ORIGINAL_BILL")?.remove("correctionOf");
    need(comparable==expected && c.meter_observations.get(&s.record_id)==Some(p))?;
    let bill_digest=digest(bill)?;let usage_digest=digest(p)?;
    let old:Option<Vec<u8>>=db.query_row("SELECT body FROM usage_observations WHERE tenant_id=?1 AND domain_id=?2 AND meter=?3 AND account=?4 AND stream=?5 AND record_id=?6 ORDER BY revision DESC LIMIT 1",params![c.tenant,c.domain,s.meter,s.account,s.original,s.record_id],|r|r.get(0)).optional().map_err(sql)?;
    let head:Option<(i64,String,String,Vec<u8>)>=db.query_row("SELECT bill_revision,bill_digest,usage_digest,body FROM original_financial_observations59 WHERE tenant_id=?1 AND domain_id=?2 AND reservation_id=?3 ORDER BY bill_revision DESC LIMIT 1",params![c.tenant,c.domain,reservation],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(sql)?;
    let check_correction=|prior:&[u8]|->Result<()> {
        if let Some(link)=&correction {
            let receipt:String=db.query_row("SELECT usage_id FROM usage_charge_entries WHERE tenant_id=?1 AND domain_id=?2 AND reservation_id=?3 AND body=?4",params![c.tenant,c.domain,reservation,prior],|r|r.get(0)).map_err(sql)?;
            need(*link==r(c,&receipt))?;
        }
        Ok(())
    };
    let mut approved_correction=None;
    if let Some((hv,hd,ud,body))=head {
        let history:Value=crate::parse_strict(&body)?;
        need(history["scope"]==scope_json && history["sourceIssuer"]==grant.source_issuer)?;
        let prior=old.as_ref().ok_or("ORIGINAL_FINANCIAL_LEDGER_HEAD_REQUIRED")?;let prior:Value=crate::parse_strict(prior)?;
        need(digest(&prior)?==ud)?;
        if bv==hv {
            need(bill_digest==hd && usage_digest==ud && history["envelope"]["statement"]==*statement)?;
            return Ok(Adoption::Replay);
        }
        check_correction(old.as_ref().ok_or("ORIGINAL_FINANCIAL_LEDGER_HEAD_REQUIRED")?)?;
        need(Some(bv)==hv.checked_add(1) && statement["previousBillDigest"]==hd)?;
        if amount<decimal(&prior["amount"])? {
            need(correction.is_some())?;
            approved_correction=Some(correction_authorization(c,grant,bill,&prior,&hd)?);
        }
    } else if let Some(prior)=old {
        check_correction(&prior)?;
        let prior:Value=crate::parse_strict(&prior)?;need(prior["mode"]=="CUMULATIVE" && Some(bv)==decimal(&prior["revision"])?.checked_add(1))?;
        let prior_bill=json!({"dimension":s.dimension,"original":s.original,"recordId":s.record_id,"revision":prior["revision"],"amount":prior["amount"],"final":prior["finalFlag"]});
        need(statement["previousBillDigest"]==digest(&prior_bill)?)?;
        if amount<decimal(&prior["amount"])? {
            need(correction.is_some())?;
            approved_correction=Some(correction_authorization(c,grant,bill,&prior,&digest(&prior_bill)?)?);
        }
    } else {need(bv==1 && correction.is_none() && statement["previousBillDigest"].is_null())?;}
    let mut audit=json!({"version":"59/1","scope":scope_json,"sourceIssuer":grant.source_issuer,"envelope":envelope,"billDigest":bill_digest,"usageDigest":usage_digest,"principal":c.principal,"obligationRef":r(c,&grant.obligation_id),"obligationRevision":ov.to_string(),"logicalClient":c.logical_client,"requestId":command["requestId"]});
    if let Some(approval)=approved_correction {
        audit["version"]=json!("60/1");audit["correctionIssuer"]=json!(grant.correction_issuer);audit["correctionAuthorization"]=approval;
    }
    db.execute("INSERT INTO original_financial_observations59 VALUES(?1,?2,?3,?4,?5,?6,?7)",params![c.tenant,c.domain,reservation,bv,bill_digest,usage_digest,canonical(&audit)?]).map_err(sql)?;
    Ok(Adoption::New)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer,SigningKey};
    fn signed(c:&mut VerifiedContext,p:&mut Value,key:&SigningKey,revision:&str,amount:&str,previous:Value) {
        let s=&c.original_financial_authorizations[0].scope;
        let statement=json!({"version":"agentos-source-bill/1","scope":s,"bill":{"dimension":s.dimension,"original":s.original,"recordId":s.record_id,"revision":revision,"amount":amount,"final":true},"previousBillDigest":previous});
        let mut bytes=b"agentos-source-bill/1\0".to_vec();bytes.extend(canonical(&statement).unwrap());
        let signature:String=key.sign(&bytes).to_bytes().iter().map(|b|format!("{b:02x}")).collect();
        *p=json!({"meterAuthority":r(c,&s.meter),"accountRef":r(c,&s.account),"resourceDimension":s.dimension,"unit":s.unit,"billableInvocationRef":r(c,&s.reservation),"streamId":s.original,"recordId":s.record_id,"revision":revision,"mode":"CUMULATIVE","amount":amount,"finalFlag":true,"evidenceRef":r(c,&s.record_id)});
        let record=s.record_id.clone();c.original_bill_envelopes.insert(record.clone(),json!({"statement":statement,"signature":signature}));c.meter_observations.insert(record,p.clone());
    }
    fn fixture()->(Connection,Value,VerifiedContext,Value,SigningKey) {
        let mut db=Connection::open_in_memory().unwrap();db.execute_batch("PRAGMA foreign_keys=ON;
          CREATE TABLE work_items(tenant_id,domain_id,work_id,owner);
          CREATE TABLE allocations(tenant_id,domain_id,allocation_id,work_id,dimension,unit);
          CREATE TABLE obligations(tenant_id,domain_id,obligation_id,work_id,owner,revision);
          CREATE TABLE reservations(tenant_id,domain_id,reservation_id,allocation_id,PRIMARY KEY(tenant_id,domain_id,reservation_id));
          CREATE TABLE usage_observations(tenant_id,domain_id,meter,account,stream,record_id,revision,body);
          CREATE TABLE usage_charge_entries(tenant_id,domain_id,reservation_id,usage_id,body);
          INSERT INTO work_items VALUES('t','d','w','old-owner');
          INSERT INTO allocations VALUES('t','d','allocation','w','QUERY','TEST_QUERY_UNITS');
          INSERT INTO obligations VALUES('t','d','owner:w','w','receiver',2);
          INSERT INTO reservations VALUES('t','d','q','allocation');").unwrap();
        {let tx=db.transaction().unwrap();install(&tx).unwrap();tx.commit().unwrap();}
        let key=SigningKey::from_bytes(&[61;32]);let issuer=key.verifying_key().to_bytes().iter().map(|b|format!("{b:02x}")).collect();
        let grant=Authorization{principal:"receiver".into(),obligation_id:"owner:w".into(),allocation_id:"allocation".into(),scope:BillScope{tenant:"t".into(),domain:"d".into(),work:"w".into(),owner:"old-owner".into(),account:"account".into(),dimension:"QUERY".into(),unit:"TEST_QUERY_UNITS".into(),reservation:"q".into(),original:"q".into(),meter:"meter".into(),record_id:"bill-q".into()},source_issuer:issuer,correction_issuer:None,not_after:"2026-10-30T00:00:00.000Z".into()};
        let mut c=VerifiedContext{tenant:"t".into(),domain:"d".into(),principal:"receiver".into(),logical_client:"financial-observer".into(),writer_generation:1,can_read_results:true,
          permissions:["usage.observe".into(),"usage.observe.original".into()].into(),work_authorizations:vec![],original_effect_authorizations:Vec::new(),original_effect_envelopes:Default::default(),original_financial_authorizations:vec![grant],original_bill_envelopes:Default::default(),original_correction_envelopes:Default::default(),
          now:"2026-10-29T00:00:00.000Z".into(),verified_evidence:Default::default(),active_principals:["receiver".into()].into(),accepted_transfers:Default::default(),approved_payloads:Default::default(),environment_receipts:Default::default(),mapped_requests:Default::default(),source_observations:Default::default(),meter_observations:Default::default(),authority_decisions:Default::default(),artifact_witnesses:Default::default(),run_observations:Default::default(),recovery_proofs:Default::default(),sender_fence:1,send_not_after:"2026-10-29T00:00:10.000Z".into()};
        let command=json!({"requestId":"finance-first","expectedVersions":{"obligation":{"ref":r(&c,"owner:w"),"revision":"2"}}});let mut payload=Value::Null;signed(&mut c,&mut payload,&key,"1","2",Value::Null);
        (db,command,c,payload,key)
    }
    fn rows(db:&Connection)->i64{db.query_row("SELECT count(*) FROM original_financial_observations59",[],|r|r.get(0)).unwrap()}
    fn ledger(db:&Connection,p:&Value) {
        db.execute("INSERT INTO usage_observations VALUES('t','d','meter','account','q','bill-q',?1,?2)",params![decimal(&p["revision"]).unwrap(),canonical(p).unwrap()]).unwrap();
        db.execute("INSERT INTO usage_charge_entries VALUES('t','d','q',?1,?2)",params![format!("u{}",p["revision"].as_str().unwrap()),canonical(p).unwrap()]).unwrap();
    }
    #[test]
    fn signed_original_scope_does_not_require_old_work_owner_or_work_delegation() {
        let (mut db,command,c,p,_)=fixture();assert!(!c.active_principals.contains("old-owner") && c.work_authorizations.is_empty());
        let tx=db.transaction().unwrap();authorize(&tx,&command,&c,&p,"allocation","w").unwrap();assert_eq!(rows(&tx),1);
        let audit:Vec<u8>=tx.query_row("SELECT body FROM original_financial_observations59",[],|r|r.get(0)).unwrap();let audit:Value=crate::parse_strict(&audit).unwrap();assert_eq!(audit["principal"],"receiver");assert_eq!(audit["scope"]["owner"],"old-owner");
    }
    #[test]
    fn invalid_signature_scope_role_expiry_or_payload_never_records_authority() {
        for variant in 0..10 {
            let (mut db,command,mut c,mut p,key)=fixture();
            match variant {
                0=>{signed(&mut c,&mut p,&SigningKey::from_bytes(&[62;32]),"1","2",Value::Null);},
                1=>c.original_financial_authorizations[0].scope.account="foreign".into(),
                2=>c.original_financial_authorizations[0].not_after=c.now.clone(),
                3=>c.original_financial_authorizations.clear(),
                4=>{c.permissions.remove("usage.observe.original");},
                5=>c.original_bill_envelopes.clear(),
                6=>c.active_principals.clear(),
                7=>p["amount"]="3".into(),
                8=>{let duplicate=c.original_financial_authorizations[0].clone();c.original_financial_authorizations.push(duplicate);},
                _=>{signed(&mut c,&mut p,&key,"1","2",json!("f".repeat(64)));},
            }
            {let tx=db.transaction().unwrap();assert!(authorize(&tx,&command,&c,&p,"allocation","w").is_err(),"variant {variant}");}
            assert_eq!(rows(&db),0);
        }
    }
    #[test]
    fn stale_liability_cas_or_changed_owner_never_uses_old_financial_grant() {
        for owner_change in [false,true] {
            let (mut db,mut command,c,p,_)=fixture();
            if owner_change{db.execute("UPDATE obligations SET owner='next-owner',revision=3",[]).unwrap();command["expectedVersions"]["obligation"]["revision"]="3".into();}
            else{command["expectedVersions"]["obligation"]["revision"]="1".into();}
            {let tx=db.transaction().unwrap();assert!(authorize(&tx,&command,&c,&p,"allocation","w").is_err());}
            assert_eq!(rows(&db),0);
        }
    }
    #[test]
    fn signed_source_head_tracks_actual_meter_predecessor_and_replay_once() {
        let (mut db,command,mut c,mut p,key)=fixture();let first=digest(&c.original_bill_envelopes["bill-q"]["statement"]["bill"]).unwrap();
        {let tx=db.transaction().unwrap();assert_eq!(authorize(&tx,&command,&c,&p,"allocation","w").unwrap(), Adoption::New);ledger(&tx,&p);tx.commit().unwrap();}
        signed(&mut c,&mut p,&key,"2","3",json!(first));
        {let tx=db.transaction().unwrap();assert_eq!(authorize(&tx,&command,&c,&p,"allocation","w").unwrap(), Adoption::New);ledger(&tx,&p);tx.commit().unwrap();}
        {let tx=db.transaction().unwrap();assert_eq!(authorize(&tx,&command,&c,&p,"allocation","w").unwrap(), Adoption::Replay);tx.commit().unwrap();}
        assert_eq!(rows(&db),2);assert!(db.execute("DELETE FROM original_financial_observations59",[]).is_err());
    }
    #[test]
    fn missing_source_predecessor_or_decreasing_bill_cannot_advance_head() {
        for decrease in [false,true] {
            let (mut db,command,mut c,mut p,key)=fixture();let first=digest(&c.original_bill_envelopes["bill-q"]["statement"]["bill"]).unwrap();
            {let tx=db.transaction().unwrap();authorize(&tx,&command,&c,&p,"allocation","w").unwrap();ledger(&tx,&p);tx.commit().unwrap();}
            signed(&mut c,&mut p,&key,"2",if decrease{"1"}else{"3"},if decrease{json!(first)}else{Value::Null});
            {let tx=db.transaction().unwrap();assert!(authorize(&tx,&command,&c,&p,"allocation","w").is_err());}
            assert_eq!(rows(&db),1);assert!(enrolled(&db,&c,"q").unwrap());
        }
    }
    #[test]
    fn finance_audit_rolls_back_with_uncommitted_original_ledger_work() {
        let (mut db,command,c,p,_)=fixture();
        {let tx=db.transaction().unwrap();authorize(&tx,&command,&c,&p,"allocation","w").unwrap();ledger(&tx,&p);assert_eq!(rows(&tx),1);}
        assert_eq!(rows(&db),0);assert_eq!(db.query_row("SELECT count(*) FROM usage_observations",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    }
    #[test]
    fn service_previous_usage_reference_is_exact_and_does_not_grant_refunds() {
        let (mut db,command,mut c,mut p,key)=fixture();let first=digest(&c.original_bill_envelopes["bill-q"]["statement"]["bill"]).unwrap();
        {let tx=db.transaction().unwrap();authorize(&tx,&command,&c,&p,"allocation","w").unwrap();ledger(&tx,&p);tx.commit().unwrap();}
        signed(&mut c,&mut p,&key,"2","3",json!(first));
        p["correctionOf"]=r(&c,"wrong-receipt");c.meter_observations.insert("bill-q".into(),p.clone());
        {let tx=db.transaction().unwrap();assert!(authorize(&tx,&command,&c,&p,"allocation","w").is_err());}assert_eq!(rows(&db),1);
        p["correctionOf"]=r(&c,"u1");c.meter_observations.insert("bill-q".into(),p.clone());
        {let tx=db.transaction().unwrap();authorize(&tx,&command,&c,&p,"allocation","w").unwrap();ledger(&tx,&p);tx.commit().unwrap();}
        {let tx=db.transaction().unwrap();authorize(&tx,&command,&c,&p,"allocation","w").unwrap();}assert_eq!(rows(&db),2);
    }

    fn approval(c:&mut VerifiedContext,key:&SigningKey,prior_digest:&str,prior_revision:&str) {
        let issuer:String=key.verifying_key().to_bytes().iter().map(|b|format!("{b:02x}")).collect();
        c.original_financial_authorizations[0].correction_issuer=Some(issuer);
        let statement=json!({"version":"agentos-source-bill-correction/1","authorizationId":"approved-refund-2","sourceIssuer":c.original_financial_authorizations[0].source_issuer,"scope":c.original_financial_authorizations[0].scope,
            "previousBillDigest":prior_digest,"previousRevision":prior_revision,"correctionOf":{"billDigest":prior_digest,"recordId":"bill-q","revision":prior_revision},"bill":c.original_bill_envelopes["bill-q"]["statement"]["bill"],"notBefore":"2026-10-28T00:00:00.000Z","notAfter":"2026-10-29T01:00:00.000Z"});
        approval_statement(c,key,statement);
    }
    fn approval_statement(c:&mut VerifiedContext,key:&SigningKey,statement:Value) {
        let mut bytes=b"agentos-source-bill-correction/1\0".to_vec();bytes.extend(canonical(&statement).unwrap());
        let signature:String=key.sign(&bytes).to_bytes().iter().map(|b|format!("{b:02x}")).collect();
        c.original_correction_envelopes.insert("bill-q".into(),json!({"statement":statement,"signature":signature}));
    }
    #[test]
    fn independently_approved_original_refund_keeps_scope_audit_and_historical_adoption() {
        let (mut db,command,mut c,mut p,key)=fixture();let first=digest(&c.original_bill_envelopes["bill-q"]["statement"]["bill"]).unwrap();
        {let tx=db.transaction().unwrap();authorize(&tx,&command,&c,&p,"allocation","w").unwrap();ledger(&tx,&p);tx.commit().unwrap();}
        signed(&mut c,&mut p,&key,"2","1",json!(first));p["correctionOf"]=r(&c,"u1");c.meter_observations.insert("bill-q".into(),p.clone());
        let approver=SigningKey::from_bytes(&[62;32]);approval(&mut c,&approver,&first,"1");
        c.now="2026-10-29T02:00:00.000Z".into(); // Source accepted the approval earlier; no new Source request.
        {let tx=db.transaction().unwrap();authorize(&tx,&command,&c,&p,"allocation","w").unwrap();ledger(&tx,&p);tx.commit().unwrap();}
        let raw:Vec<u8>=db.query_row("SELECT body FROM original_financial_observations59 WHERE bill_revision=2",[],|r|r.get(0)).unwrap();let audit:Value=crate::parse_strict(&raw).unwrap();
        assert_eq!(audit["version"],"60/1");assert_eq!(audit["correctionAuthorization"],c.original_correction_envelopes["bill-q"]);assert_eq!(audit["scope"]["owner"],"old-owner");assert_eq!(audit["principal"],"receiver");
        {let tx=db.transaction().unwrap();authorize(&tx,&command,&c,&p,"allocation","w").unwrap();}assert_eq!(rows(&db),2);
    }
    #[test]
    fn missing_forged_cross_scope_or_unbound_original_refund_never_advances_head() {
        for variant in 0..12 {
            let (mut db,command,mut c,mut p,key)=fixture();let first=digest(&c.original_bill_envelopes["bill-q"]["statement"]["bill"]).unwrap();
            {let tx=db.transaction().unwrap();authorize(&tx,&command,&c,&p,"allocation","w").unwrap();ledger(&tx,&p);tx.commit().unwrap();}
            signed(&mut c,&mut p,&key,"2","1",json!(first));p["correctionOf"]=r(&c,"u1");c.meter_observations.insert("bill-q".into(),p.clone());
            let approver=SigningKey::from_bytes(&[62;32]);approval(&mut c,&approver,&first,"1");
            let mut statement=c.original_correction_envelopes["bill-q"]["statement"].clone();
            match variant {
                0=>{c.original_financial_authorizations[0].correction_issuer=None;},
                1=>{c.original_correction_envelopes.clear();},
                2=>{statement["scope"]["account"]=json!("another-account");},
                3=>{statement["bill"]["amount"]=json!("0");},
                4=>{statement["previousBillDigest"]=json!("not-the-original-head");},
                5=>{statement["correctionOf"]["revision"]=json!("9");},
                6=>{statement["notBefore"]=json!("2026-10-30T00:00:00.000Z");statement["notAfter"]=json!("2026-10-31T00:00:00.000Z");},
                7=>{statement["extra"]=json!(true);},
                8=>{c.original_financial_authorizations[0].correction_issuer=Some(c.original_financial_authorizations[0].source_issuer.clone());},
                9=>{p["correctionOf"]=r(&c,"wrong-native-usage");c.meter_observations.insert("bill-q".into(),p.clone());},
                10=>{statement["sourceIssuer"]=json!("wrong-source");},
                11=>{},_=>unreachable!(),
            }
            if variant>1 {approval_statement(&mut c,&approver,statement);}
            if variant==11 {c.original_correction_envelopes.get_mut("bill-q").unwrap()["signature"]=json!("00".repeat(64));}
            {let tx=db.transaction().unwrap();assert!(authorize(&tx,&command,&c,&p,"allocation","w").is_err(),"variant {variant}");}
            assert_eq!(rows(&db),1,"variant {variant}");
        }
    }
    #[test]
    fn source_signature_cannot_skip_first_or_next_original_bill_revision() {
        for fresh in [true,false] {
            let (mut db,command,mut c,mut p,key)=fixture();let first=digest(&c.original_bill_envelopes["bill-q"]["statement"]["bill"]).unwrap();
            if !fresh {let tx=db.transaction().unwrap();authorize(&tx,&command,&c,&p,"allocation","w").unwrap();ledger(&tx,&p);tx.commit().unwrap();}
            signed(&mut c,&mut p,&key,if fresh{"2"}else{"3"},"3",if fresh{Value::Null}else{json!(first)});
            {let tx=db.transaction().unwrap();assert!(authorize(&tx,&command,&c,&p,"allocation","w").is_err());}
            assert_eq!(rows(&db),if fresh{0}else{1});
        }
    }
}
