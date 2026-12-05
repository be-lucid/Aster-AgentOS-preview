//! Explicit adoption of an already completed original QUERY. Never sends.
use crate::{VerifiedContext,protocol::{canonical,hash_bytes,object_id},work::{id,r,revision,sql}};
use ed25519_dalek::{Signature,VerifyingKey};
use rusqlite::{Connection,OptionalExtension,params};
use serde::{Deserialize,Serialize};
use serde_json::{Value,json};
type Result<T> = std::result::Result<T,String>;
#[derive(Clone,Debug,Deserialize,Serialize,PartialEq,Eq)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
pub struct EffectScope {
    pub tenant:String,pub domain:String,pub work:String,pub owner:String,pub account:String,
    pub action:String,pub original:String,pub query:String,pub parameters_digest:String,
}
#[derive(Clone,Debug,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    pub principal:String,pub obligation_id:String,pub scope:EffectScope,
    pub source_issuer:String,pub not_after:String,
    #[serde(default)] pub receipt_version:Option<String>,
}
fn need(ok:bool)->Result<()> {if ok{Ok(())}else{Err("ORIGINAL_EFFECT_AUTHORITY_REQUIRED".into())}}
pub(crate) fn install(db:&Connection)->Result<()> {
    if db.is_autocommit(){return Err("ORIGINAL_EFFECT_TRANSACTION_REQUIRED".into());}
    db.execute_batch("CREATE TABLE IF NOT EXISTS original_effect_observations61(
      tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,observation_id TEXT NOT NULL,
      body BLOB NOT NULL,PRIMARY KEY(tenant_id,domain_id,observation_id));
      CREATE TRIGGER IF NOT EXISTS original_effect61_no_update BEFORE UPDATE ON original_effect_observations61 BEGIN SELECT RAISE(ABORT,'immutable original effect authority'); END;
      CREATE TRIGGER IF NOT EXISTS original_effect61_no_delete BEFORE DELETE ON original_effect_observations61 BEGIN SELECT RAISE(ABORT,'immutable original effect authority'); END;") .map_err(sql)
}
fn instant(s:&str)->Result<()> {
    let b=s.as_bytes();need(b.len()==24 && b[19]==b'.' && b[23]==b'Z' && b[20..23].iter().all(u8::is_ascii_digit))?;
    crate::protocol::utc_seconds(s).map(|_|())
}
pub(crate) fn authorize(db:&Connection,command:&Value,c:&VerifiedContext)->Result<bool> {
    if db.is_autocommit(){return Err("ORIGINAL_EFFECT_TRANSACTION_REQUIRED".into());}
    need(c.permissions.contains("effect.observe") && c.permissions.contains("effect.observe.original") && c.active_principals.contains(&c.principal))?;
    let p=&command["payload"];let action=id(p,"actionRef")?;let obligation=id(p,"obligationRef")?;
    let attempt=id(p,"attemptRef")?;let observation_id=id(p,"sourceObservationRef")?;
    let (work,_,av,_,spec)=crate::recovery::action(db,c,action)?;
    let actual_task:String=db.query_row("SELECT q.task_id FROM query_attempt_tasks l JOIN recovery_query_tasks q ON q.tenant_id=l.tenant_id AND q.domain_id=l.domain_id AND q.task_id=l.task_id WHERE l.tenant_id=?1 AND l.domain_id=?2 AND l.attempt_id=?3",params![c.tenant,c.domain,attempt],|row|row.get(0)).optional().map_err(sql)?.ok_or("ORIGINAL_EFFECT_AUTHORITY_REQUIRED")?;
    let grants:Vec<_>=c.original_effect_authorizations.iter().filter(|g|g.principal==c.principal && g.obligation_id==obligation && g.scope.action==action && g.scope.work==work && g.scope.tenant==c.tenant && g.scope.domain==c.domain && g.scope.query==actual_task).collect();
    need(grants.len()==1)?;let grant=grants[0];let s=&grant.scope;
    instant(&grant.not_after)?;instant(&c.now)?;need(grant.not_after>c.now)?;
    let scope=serde_json::to_value(s).map_err(|e|e.to_string())?;
    need(scope.as_object().is_some_and(|m|m.values().all(|v|v.as_str().is_some_and(|x|!x.is_empty() && x.len()<=128 && x.is_ascii()))))?;
    need(obligation==object_id("owner",&[&work]) && spec["sourceAccountRef"]["objectId"]==s.account && spec["operationContractRef"]["objectId"]=="synthetic.purchase.submit.1")?;
    need(hash_bytes(&canonical(&spec["parameters"])?)==s.parameters_digest && s.original==format!("p-{}",crate::source::business_key(&spec["parameters"])?))?;
    let owner:String=db.query_row("SELECT owner FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,work],|row|row.get(0)).map_err(sql)?;need(owner==s.owner)?;
    let (ow,current_owner,ov):(String,String,i64)=db.query_row("SELECT work_id,owner,revision FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3",params![c.tenant,c.domain,obligation],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))).map_err(sql)?;
    need(ow==work && current_owner==c.principal && av>=0 && ov>=0)?;
    revision(command,"action",action,av)?;revision(command,"obligation",obligation,ov)?;
    if av==i64::MAX{return Err("MAINTENANCE_REQUIRED".into());}
    let (subject,purpose,mapped_digest,mapped):(String,String,String,Vec<u8>)=db.query_row("SELECT action_id,purpose,mapped_digest,mapped_body FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3",params![c.tenant,c.domain,attempt],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))).map_err(sql)?;
    let mapped:Value=crate::parse_strict(&mapped)?;
    need(subject==action && purpose=="QUERY" && mapped["requestId"]==s.original && mapped["queryOccurrence"]==s.query)?;
    need(actual_task==s.query)?;
    let observation=c.source_observations.get(observation_id).ok_or("EVIDENCE_REQUIRED")?;
    need(observation["observationId"]==observation_id && observation["attemptId"]==attempt && observation["purpose"]=="QUERY" && observation["subjectId"]==action && observation["mappedRequestDigest"]==mapped_digest)?;
    let envelope=c.original_effect_envelopes.get(observation_id).ok_or("SIGNED_ORIGINAL_QUERY_EFFECT_REQUIRED")?;
    need(envelope.as_object().is_some_and(|m|m.len()==2 && m.contains_key("statement") && m.contains_key("signature")))?;
    let statement=&envelope["statement"];
    let version=grant.receipt_version.as_deref().unwrap_or("1");need(matches!(version,"1"|"2"))?;
    let final_receipt=version=="2";
    let protocol=format!("agentos-source-query-effect/{version}");
    need(statement.as_object().is_some_and(|m|m.len()==(if final_receipt {4}else{3}) && ["version","scope","receipt"].iter().all(|k|m.contains_key(*k))) && statement["version"]==protocol && statement["scope"]==scope)?;
    if final_receipt {need(statement["queryReceiptFinal"].as_bool()==Some(true))?;}
    let receipt=&statement["receipt"];
    let confirmed=receipt["state"]=="COMMITTED";
    if confirmed {
        need(receipt.as_object().is_some_and(|m|m.len()==4 && ["state","orderId","amount","quoteRevision"].iter().all(|k|m.contains_key(*k))))?;
    } else {
        need(final_receipt && receipt.as_object().is_some_and(|m|m.len()==2 && m.contains_key("state") && m.contains_key("code"))
          && (receipt==&json!({"state":"UNKNOWN","code":"NOT_FOUND"}) || receipt["state"]=="REJECTED" && matches!(receipt["code"].as_str(),Some("SOURCE_CONDITION_FAILED"|"BUSINESS_CONFLICT"))))?;
    }
    let mut expected=receipt.clone();expected["knowledge"]=if confirmed {"CONFIRMED"}else{"UNKNOWN"}.into();expected["businessKey"]=crate::source::business_key(&spec["parameters"])?.into();
    if confirmed {expected["parametersDigest"]=s.parameters_digest.clone().into();}
    need(observation["rawResponse"]==expected)?;
    let key=crate::federation_messages::unhex::<32>(&grant.source_issuer)?;
    let signature=crate::federation_messages::unhex::<64>(envelope["signature"].as_str().ok_or("INVALID_ORIGINAL_EFFECT_SIGNATURE")?)?;
    let mut bytes=protocol.as_bytes().to_vec();bytes.push(0);bytes.extend(canonical(statement)?);
    VerifyingKey::from_bytes(&key).map_err(|_|"INVALID_ORIGINAL_EFFECT_SIGNATURE")?.verify_strict(&bytes,&Signature::from_bytes(&signature)).map_err(|_|"INVALID_ORIGINAL_EFFECT_SIGNATURE")?;
    // Replay keeps the original authority row. A new owner must still pass all
    // current grant, active-owner and CAS checks above; old evidence grants no send.
    let old:Option<Vec<u8>>=db.query_row("SELECT body FROM original_effect_observations61 WHERE tenant_id=?1 AND domain_id=?2 AND observation_id=?3",params![c.tenant,c.domain,observation_id],|row|row.get(0)).optional().map_err(sql)?;
    if let Some(old)=old {
        let old:Value=crate::parse_strict(&old)?;need(old["envelope"]==*envelope && old["observationDigest"]==hash_bytes(&canonical(observation)?))?;return Ok(final_receipt);
    }
    let mut body=json!({"version":"61/1","principal":c.principal,"logicalClient":c.logical_client,"obligationRef":r(c,obligation),"obligationRevision":ov.to_string(),"actionRevision":av.to_string(),"sourceIssuer":grant.source_issuer,"admittedAt":c.now,"envelope":envelope,"observationDigest":hash_bytes(&canonical(observation)?)});
    if final_receipt {body["version"]="62/1".into();body["receiptVersion"]="2".into();body["queryReceiptFinal"]=true.into();}
    db.execute("INSERT INTO original_effect_observations61 VALUES(?1,?2,?3,?4)",params![c.tenant,c.domain,observation_id,canonical(&body)?]).map_err(sql)?;Ok(final_receipt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer,SigningKey};
    fn signed(c:&mut VerifiedContext,key:&SigningKey) {
        let s=&c.original_effect_authorizations[0].scope;
        let receipt=json!({"state":"COMMITTED","orderId":"order-1","amount":"21","quoteRevision":"1"});
        let statement=json!({"version":"agentos-source-query-effect/1","scope":s,"receipt":receipt});
        let mut bytes=b"agentos-source-query-effect/1\0".to_vec();bytes.extend(canonical(&statement).unwrap());
        c.original_effect_envelopes.insert("obs".into(),json!({"statement":statement,"signature":key.sign(&bytes).to_bytes().iter().map(|b|format!("{b:02x}")).collect::<String>()}));
    }
    fn fixture()->(Connection,Value,VerifiedContext,SigningKey) {
        let db=Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE actions(tenant_id,domain_id,action_id,work_id,binding_id,revision,effect_knowledge,body);
        CREATE TABLE work_items(tenant_id,domain_id,work_id,owner);
        CREATE TABLE obligations(tenant_id,domain_id,obligation_id,work_id,owner,revision);
        CREATE TABLE attempts(tenant_id,domain_id,attempt_id,action_id,purpose,mapped_digest,mapped_body);
        CREATE TABLE recovery_query_tasks(tenant_id,domain_id,task_id);
        CREATE TABLE query_attempt_tasks(tenant_id,domain_id,attempt_id,task_id);
        INSERT INTO work_items VALUES('t','d','w','old');
        INSERT INTO obligations VALUES('t','d','owner:w','w','receiver',2);
        INSERT INTO recovery_query_tasks VALUES('t','d','q');
        INSERT INTO query_attempt_tasks VALUES('t','d','attempt','q');BEGIN IMMEDIATE;").unwrap();install(&db).unwrap();db.execute_batch("COMMIT").unwrap();
        let parameters=json!({"organizationId":"org","requisitionId":"req","approvedBatchId":"lot"});
        let key=crate::source::business_key(&parameters).unwrap();let digest=hash_bytes(&canonical(&parameters).unwrap());
        let spec=json!({"parameters":parameters,"sourceAccountRef":{"objectId":"account"},"operationContractRef":{"objectId":"synthetic.purchase.submit.1"}});
        db.execute("INSERT INTO actions VALUES('t','d','a','w','binding',1,'POSSIBLE',?1)",params![canonical(&spec).unwrap()]).unwrap();
        db.execute("INSERT INTO attempts VALUES('t','d','attempt','a','QUERY','mapping',?1)",params![canonical(&json!({"requestId":format!("p-{key}"),"queryOccurrence":"q"})).unwrap()]).unwrap();
        let signer=SigningKey::from_bytes(&[71;32]);let issuer=signer.verifying_key().to_bytes().iter().map(|b|format!("{b:02x}")).collect();
        let grant=Authorization{principal:"receiver".into(),obligation_id:"owner:w".into(),scope:EffectScope{tenant:"t".into(),domain:"d".into(),work:"w".into(),owner:"old".into(),account:"account".into(),action:"a".into(),original:format!("p-{key}"),query:"q".into(),parameters_digest:digest.clone()},source_issuer:issuer,receipt_version:None,not_after:"2026-12-04T00:00:00.000Z".into()};
        let mut c=VerifiedContext{tenant:"t".into(),domain:"d".into(),principal:"receiver".into(),logical_client:"effect-reader".into(),writer_generation:1,can_read_results:true,permissions:["effect.observe".into(),"effect.observe.original".into()].into(),work_authorizations:vec![],original_effect_authorizations:vec![grant],original_effect_envelopes:Default::default(),original_financial_authorizations:vec![],original_bill_envelopes:Default::default(),original_correction_envelopes:Default::default(),now:"2026-12-03T00:00:00.000Z".into(),verified_evidence:Default::default(),active_principals:["receiver".into()].into(),accepted_transfers:Default::default(),approved_payloads:Default::default(),environment_receipts:Default::default(),mapped_requests:Default::default(),source_observations:Default::default(),meter_observations:Default::default(),authority_decisions:Default::default(),artifact_witnesses:Default::default(),run_observations:Default::default(),recovery_proofs:Default::default(),sender_fence:1,send_not_after:"2026-12-03T00:00:10.000Z".into()};
        c.source_observations.insert("obs".into(),json!({"observationId":"obs","attemptId":"attempt","purpose":"QUERY","subjectId":"a","mappedRequestDigest":"mapping","rawResponse":{"state":"COMMITTED","orderId":"order-1","amount":"21","quoteRevision":"1","knowledge":"CONFIRMED","businessKey":key,"parametersDigest":digest}}));signed(&mut c,&signer);
        let command=json!({"payload":{"actionRef":r(&c,"a"),"attemptRef":r(&c,"attempt"),"sourceObservationRef":r(&c,"obs"),"obligationRef":r(&c,"owner:w")},"expectedVersions":{"action":{"ref":r(&c,"a"),"revision":"1"},"obligation":{"ref":r(&c,"owner:w"),"revision":"2"}}});
        (db,command,c,signer)
    }
    fn rows(db:&Connection)->i64 {db.query_row("SELECT count(*) FROM original_effect_observations61",[],|r|r.get(0)).unwrap()}
    fn resign_v2(c:&mut VerifiedContext,key:&SigningKey,prefix:&[u8]) {
        let envelope=c.original_effect_envelopes.get_mut("obs").unwrap();let mut bytes=prefix.to_vec();bytes.extend(canonical(&envelope["statement"]).unwrap());
        envelope["signature"]=key.sign(&bytes).to_bytes().iter().map(|b|format!("{b:02x}")).collect::<String>().into();
    }
    fn signed_v2(c:&mut VerifiedContext,key:&SigningKey,receipt:Value) {
        c.original_effect_authorizations[0].receipt_version=Some("2".into());
        let scope=serde_json::to_value(&c.original_effect_authorizations[0].scope).unwrap();
        let mut raw=receipt.clone();raw["knowledge"]="UNKNOWN".into();raw["businessKey"]=c.original_effect_authorizations[0].scope.original.strip_prefix("p-").unwrap().into();
        c.source_observations.get_mut("obs").unwrap()["rawResponse"]=raw;
        c.original_effect_envelopes.insert("obs".into(),json!({"statement":{"version":"agentos-source-query-effect/2","scope":scope,"receipt":receipt,"queryReceiptFinal":true},"signature":""}));
        resign_v2(c,key,b"agentos-source-query-effect/2\0");
    }
    #[test] fn missing_query_link_and_unmatched_grants_have_the_same_authority_denial() {
        for linked in [false,true] {
            let (db,wire,mut c,_)=fixture();c.original_effect_authorizations[0].scope.action="separately-authorized-action".into();
            if !linked {db.execute("DELETE FROM query_attempt_tasks",[]).unwrap();}
            db.execute_batch("BEGIN").unwrap();assert_eq!(authorize(&db,&wire,&c).unwrap_err(),"ORIGINAL_EFFECT_AUTHORITY_REQUIRED");assert_eq!(rows(&db),0);
        }
    }
    #[test] fn missing_query_row_is_denied_but_real_database_errors_are_preserved() {
        for broken_schema in [false,true] {
            let (db,wire,c,_)=fixture();
            if broken_schema {db.execute_batch("DROP TABLE query_attempt_tasks").unwrap();}else{db.execute("DELETE FROM recovery_query_tasks",[]).unwrap();}
            db.execute_batch("BEGIN").unwrap();let error=authorize(&db,&wire,&c).unwrap_err();
            if broken_schema {assert!(error.starts_with("STORAGE_ERROR:"),"{error}");}else{assert_eq!(error,"ORIGINAL_EFFECT_AUTHORITY_REQUIRED");}
            assert_eq!(rows(&db),0);
        }
    }
    #[test] fn another_exact_query_grant_cannot_poison_this_signed_receipt() {
        for version2 in [false,true] {
            for extra_first in [false,true] {
                let (db,wire,mut c,key)=fixture();
                if version2 {signed_v2(&mut c,&key,json!({"state":"UNKNOWN","code":"NOT_FOUND"}));}
                let mut other=c.original_effect_authorizations[0].clone();other.scope.query="separately-authorized-future-query".into();
                if extra_first {c.original_effect_authorizations.insert(0,other);}else{c.original_effect_authorizations.push(other);}
                db.execute_batch("BEGIN").unwrap();
                assert_eq!(authorize(&db,&wire,&c).unwrap(),version2);assert_eq!(rows(&db),1);
            }
        }
    }
    #[test] fn duplicate_matching_query_grants_remain_ambiguous_and_fail_closed() {
        let (db,wire,mut c,key)=fixture();signed_v2(&mut c,&key,json!({"state":"UNKNOWN","code":"NOT_FOUND"}));
        c.original_effect_authorizations.push(c.original_effect_authorizations[0].clone());
        db.execute_batch("BEGIN").unwrap();assert_eq!(authorize(&db,&wire,&c).unwrap_err(),"ORIGINAL_EFFECT_AUTHORITY_REQUIRED");assert_eq!(rows(&db),0);
    }
    #[test] fn v2_unknown_and_rejected_are_final_responses_only() {
        for receipt in [json!({"state":"UNKNOWN","code":"NOT_FOUND"}),json!({"state":"REJECTED","code":"SOURCE_CONDITION_FAILED"}),json!({"state":"REJECTED","code":"BUSINESS_CONFLICT"})] {
            let (db,wire,mut c,key)=fixture();signed_v2(&mut c,&key,receipt);
            db.execute_batch("CREATE TABLE money(held INTEGER);INSERT INTO money VALUES(24);BEGIN").unwrap();
            assert!(authorize(&db,&wire,&c).unwrap());assert!(authorize(&db,&wire,&c).unwrap());assert_eq!(rows(&db),1);
            assert_eq!(db.query_row("SELECT effect_knowledge FROM actions",[],|r|r.get::<_,String>(0)).unwrap(),"POSSIBLE");
            assert_eq!(db.query_row("SELECT held FROM money",[],|r|r.get::<_,i64>(0)).unwrap(),24);
        }
    }
    #[test] fn v1_default_cannot_consume_v2_response_receipts() {
        let (db,wire,mut c,key)=fixture();signed_v2(&mut c,&key,json!({"state":"UNKNOWN","code":"NOT_FOUND"}));
        c.original_effect_authorizations[0].receipt_version=None;db.execute_batch("BEGIN").unwrap();
        assert!(authorize(&db,&wire,&c).is_err());assert_eq!(rows(&db),0);
    }
    #[test] fn v2_requires_literal_finality_and_closed_signed_shapes() {
        for variant in 0..6 {
            let (db,wire,mut c,key)=fixture();signed_v2(&mut c,&key,json!({"state":"UNKNOWN","code":"NOT_FOUND"}));
            let statement=&mut c.original_effect_envelopes.get_mut("obs").unwrap()["statement"];
            match variant {
                0=>statement["queryReceiptFinal"]=false.into(),
                1=>statement["queryReceiptFinal"]="true".into(),
                2=>statement["receipt"]["absenceProof"]=json!({"complete":true}),
                3=>statement["receipt"]["code"]="TIMEOUT".into(),
                4=>statement["scopeExtra"]=true.into(),
                5=>c.original_effect_authorizations[0].receipt_version=Some("3".into()),
                _=>unreachable!(),
            }
            if matches!(variant,2|3) {
                let mut raw=c.original_effect_envelopes["obs"]["statement"]["receipt"].clone();raw["knowledge"]="UNKNOWN".into();raw["businessKey"]=c.original_effect_authorizations[0].scope.original.strip_prefix("p-").unwrap().into();c.source_observations.get_mut("obs").unwrap()["rawResponse"]=raw;
            }
            resign_v2(&mut c,&key,b"agentos-source-query-effect/2\0");db.execute_batch("BEGIN").unwrap();assert!(authorize(&db,&wire,&c).is_err(),"variant {variant}");assert_eq!(rows(&db),0);
        }
    }
    #[test] fn v2_signature_domain_and_current_liability_still_required() {
        for variant in 0..3 {
            let (db,wire,mut c,key)=fixture();signed_v2(&mut c,&key,json!({"state":"UNKNOWN","code":"NOT_FOUND"}));
            match variant {
                0=>resign_v2(&mut c,&key,b"agentos-source-query-effect/1\0"),
                1=>{db.execute("UPDATE obligations SET owner='other'",[]).unwrap();},
                2=>c.original_effect_authorizations[0].scope.query="other".into(),
                _=>unreachable!(),
            }
            db.execute_batch("BEGIN").unwrap();assert!(authorize(&db,&wire,&c).is_err());assert_eq!(rows(&db),0);
        }
    }
    #[test] fn v2_audit_is_immutable_and_rolls_back_with_the_transaction() {
        let (db,wire,mut c,key)=fixture();signed_v2(&mut c,&key,json!({"state":"UNKNOWN","code":"NOT_FOUND"}));db.execute_batch("BEGIN").unwrap();assert!(authorize(&db,&wire,&c).unwrap());
        let bytes:Vec<u8>=db.query_row("SELECT body FROM original_effect_observations61",[],|r|r.get(0)).unwrap();let row:Value=serde_json::from_slice(&bytes).unwrap();
        assert_eq!(row["version"],"62/1");assert_eq!(row["receiptVersion"],"2");assert_eq!(row["queryReceiptFinal"],true);
        assert!(db.execute("UPDATE original_effect_observations61 SET body=x'00'",[]).is_err());assert!(db.execute("DELETE FROM original_effect_observations61",[]).is_err());
        db.execute_batch("ROLLBACK").unwrap();assert_eq!(rows(&db),0);
    }
    #[test] fn current_owner_signed_original_query_needs_no_old_work_delegation() {
        let (db,wire,c,_)=fixture();assert!(!c.active_principals.contains("old") && c.work_authorizations.is_empty());
        db.execute_batch("BEGIN").unwrap();authorize(&db,&wire,&c).unwrap();assert_eq!(rows(&db),1);
        assert_eq!(db.query_row("SELECT effect_knowledge FROM actions",[],|r|r.get::<_,String>(0)).unwrap(),"POSSIBLE");
    }
    #[test] fn signature_grant_scope_and_actual_query_boundaries_fail_closed() {
        for variant in 0..17 {
            let (db,mut wire,mut c,key)=fixture();
            match variant {
                0=>signed(&mut c,&SigningKey::from_bytes(&[72;32])),
                1=>c.original_effect_authorizations.clear(),
                2=>{c.permissions.remove("effect.observe");},
                3=>{c.permissions.remove("effect.observe.original");},
                4=>c.original_effect_authorizations[0].not_after=c.now.clone(),
                5=>c.active_principals.clear(),
                6=>c.original_effect_authorizations[0].scope.account="foreign".into(),
                7=>c.original_effect_authorizations[0].scope.original="foreign".into(),
                8=>c.original_effect_authorizations[0].scope.parameters_digest="foreign".into(),
                9=>c.original_effect_authorizations[0].scope.owner="foreign".into(),
                10=>c.original_effect_envelopes.clear(),
                11=>{c.source_observations.get_mut("obs").unwrap()["rawResponse"]["amount"]="0".into();},
                12=>{db.execute("UPDATE attempts SET purpose='EXECUTE'",[]).unwrap();},
                13=>{db.execute("UPDATE obligations SET owner='other'",[]).unwrap();},
                14=>{wire["expectedVersions"]["action"]["revision"]="0".into();},
                15=>{wire["expectedVersions"]["obligation"]["revision"]="1".into();},
                16=>{db.execute("UPDATE actions SET revision=?1",params![i64::MAX]).unwrap();wire["expectedVersions"]["action"]["revision"]=i64::MAX.to_string().into();},
                _=>unreachable!(),
            }
            let _=key;db.execute_batch("BEGIN").unwrap();assert!(authorize(&db,&wire,&c).is_err(),"variant {variant}");assert_eq!(rows(&db),0);
        }
    }
    #[test] fn unknown_and_not_found_are_never_absence_or_settlement_proofs() {
        for state in ["UNKNOWN","NOT_FOUND"] {
            let (db,wire,mut c,key)=fixture();let envelope=c.original_effect_envelopes.get_mut("obs").unwrap();
            envelope["statement"]["receipt"]=json!({"state":state});
            let mut bytes=b"agentos-source-query-effect/1\0".to_vec();bytes.extend(canonical(&envelope["statement"]).unwrap());envelope["signature"]=key.sign(&bytes).to_bytes().iter().map(|b|format!("{b:02x}")).collect::<String>().into();
            db.execute_batch("BEGIN").unwrap();assert!(authorize(&db,&wire,&c).is_err());assert_eq!(rows(&db),0);
        }
    }
    #[test] fn replay_is_immutable_and_transaction_rollback_removes_authority() {
        let (db,wire,c,_)=fixture();db.execute_batch("BEGIN").unwrap();authorize(&db,&wire,&c).unwrap();authorize(&db,&wire,&c).unwrap();assert_eq!(rows(&db),1);
        assert!(db.execute("UPDATE original_effect_observations61 SET body=x'00'",[]).is_err());
        assert!(db.execute("DELETE FROM original_effect_observations61",[]).is_err());
        db.execute_batch("ROLLBACK").unwrap();assert_eq!(rows(&db),0);
        assert_eq!(authorize(&db,&wire,&c).unwrap_err(),"ORIGINAL_EFFECT_TRANSACTION_REQUIRED");
    }
}
