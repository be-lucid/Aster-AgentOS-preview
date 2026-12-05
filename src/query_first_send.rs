//! B-owned first consumption of the same admitted QUERY after an exited D.
//! The negative witness is the complete current-C signed D snapshot, never Source absence.
use crate::{VerifiedContext as C,egress::SendGrant,protocol::{canonical,hash_bytes},work::{text,sql,r}};
use rusqlite::{Connection,OptionalExtension,OpenFlags,params};
use serde_json::{Value,json};
type Result<T> = std::result::Result<T,String>;
fn hash(v:&Value)->Result<String>{Ok(hash_bytes(&canonical(v)?))}
pub(crate) fn install(db:&Connection)->Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS query_first_send_authorizations(
      tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,attempt_id TEXT NOT NULL,
      authorization_ref TEXT NOT NULL,body BLOB NOT NULL,
      PRIMARY KEY(tenant_id,domain_id,attempt_id),
      FOREIGN KEY(tenant_id,domain_id,attempt_id) REFERENCES attempts);
      CREATE TRIGGER IF NOT EXISTS query_fs_no_update BEFORE UPDATE ON query_first_send_authorizations
      BEGIN SELECT RAISE(ABORT,'immutable QUERY first send'); END;
      CREATE TRIGGER IF NOT EXISTS query_fs_no_delete BEFORE DELETE ON query_first_send_authorizations
      BEGIN SELECT RAISE(ABORT,'immutable QUERY first send'); END;
      CREATE TABLE IF NOT EXISTS query_first_send_authorization_heads(
      tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,attempt_id TEXT NOT NULL,
      revision INTEGER NOT NULL CHECK(revision=1),authorization_ref TEXT NOT NULL,
      PRIMARY KEY(tenant_id,domain_id,attempt_id),
      FOREIGN KEY(tenant_id,domain_id,attempt_id) REFERENCES query_first_send_authorizations);
      CREATE TRIGGER IF NOT EXISTS query_fsh_no_update BEFORE UPDATE ON query_first_send_authorization_heads
      BEGIN SELECT RAISE(ABORT,'immutable QUERY first send head'); END;
      CREATE TRIGGER IF NOT EXISTS query_fsh_no_delete BEFORE DELETE ON query_first_send_authorization_heads
      BEGIN SELECT RAISE(ABORT,'immutable QUERY first send head'); END;
      CREATE TABLE IF NOT EXISTS query_first_send_authorization_successors(
      tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,attempt_id TEXT NOT NULL,
      revision INTEGER NOT NULL CHECK(revision=2),parent_authorization_ref TEXT NOT NULL,
      authorization_ref TEXT NOT NULL,body BLOB NOT NULL,
      PRIMARY KEY(tenant_id,domain_id,attempt_id),
      FOREIGN KEY(tenant_id,domain_id,attempt_id) REFERENCES query_first_send_authorizations);
      CREATE TRIGGER IF NOT EXISTS query_fss_no_update BEFORE UPDATE ON query_first_send_authorization_successors
      BEGIN SELECT RAISE(ABORT,'immutable QUERY successor'); END;
      CREATE TRIGGER IF NOT EXISTS query_fss_no_delete BEFORE DELETE ON query_first_send_authorization_successors
      BEGIN SELECT RAISE(ABORT,'immutable QUERY successor'); END;") .map_err(sql)
}
fn root(db:&Connection,c:&C,attempt:&str)->Result<Value>{
    let body:Vec<u8>=db.query_row("SELECT a.body FROM query_first_send_authorizations a JOIN query_first_send_authorization_heads h USING(tenant_id,domain_id,attempt_id,authorization_ref) WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.attempt_id=?3 AND h.revision=1",params![c.tenant,c.domain,attempt],|r|r.get(0)).optional().map_err(sql)?.ok_or("QUERY_FIRST_SEND_AUTHORIZATION_REQUIRED")?;
    crate::parse_strict(&body)
}
fn current_head(db:&Connection,c:&C,attempt:&str)->Result<Value>{
    let original=root(db,c,attempt)?;
    let successor:Option<(i64,String,String,Vec<u8>)>=db.query_row("SELECT revision,parent_authorization_ref,authorization_ref,body FROM query_first_send_authorization_successors WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3",params![c.tenant,c.domain,attempt],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(sql)?;
    let Some((revision,parent,reference,raw))=successor else{return Ok(original)};
    let value=crate::parse_strict(&raw)?;
    if revision!=2 || value["headRevision"]!="2" || parent!=text(&original,"authorizationRef")?
        || value["previousAuthorizationRef"]!=parent || value["previousAuthorizationDigest"]!=original["authorizationDigest"]
        || value["authorizationRef"]!=reference {return Err("QUERY_FIRST_SEND_HEAD_REQUIRED".into());}
    Ok(value)
}
pub(crate) fn stored(db:&Connection,c:&C,attempt:&str)->Result<Value>{
    if !c.can_read_results || !c.permissions.contains("egress.dispatch"){return Err("DENIED".into());}
    current_head(db,c,attempt)
}
pub(crate) fn original_owner(db:&Connection,c:&C,attempt:&str)->Result<String>{
    db.query_row("SELECT r.owner FROM attempts a JOIN recovery_bindings r ON r.tenant_id=a.tenant_id AND r.domain_id=a.domain_id AND r.recovery_id=a.binding_id WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.attempt_id=?3 AND a.purpose='QUERY'",params![c.tenant,c.domain,attempt],|r|r.get(0)).map_err(sql)
}
fn basis(db:&Connection,c:&C,attempt:&str)->Result<(Value,Value)> {
    if db.is_autocommit(){return Err("QUERY_FIRST_SEND_TRANSACTION_REQUIRED".into());}
    crate::requalification::instant(&c.now)?;
    let watermark:Option<String>=db.query_row("SELECT watermark_utc FROM clock_observed WHERE tenant_id=?1 AND domain_id=?2",params![c.tenant,c.domain],|r|r.get(0)).optional().map_err(sql)?;
    if watermark.is_some_and(|v|c.now<v){return Err("TIME_UNTRUSTED".into());}
    let (generation,mode):(i64,String)=db.query_row("SELECT writer_generation,mode FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",params![c.tenant,c.domain],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
    if !c.can_read_results || !c.permissions.contains("query-first-send.authorize") || !c.permissions.contains("attempt.admit")
      || !c.active_principals.contains(&c.principal) || generation!=c.writer_generation || generation<2 || mode!="SERVING"
      || !crate::authority::allowed(db,c)?{return Err("QUERY_FIRST_SEND_CURRENT_AUTHORITY_REQUIRED".into());}
    let (binding,mapping,raw,mapped_digest,action):(String,Vec<u8>,Vec<u8>,String,String)=db.query_row("SELECT binding_id,mapped_body,send_grant,mapped_digest,action_id FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3 AND purpose='QUERY'",params![c.tenant,c.domain,attempt],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).map_err(sql)?;
    let original=crate::parse_strict(&raw)?;let grant:SendGrant=serde_json::from_value(original.clone()).map_err(|_|"QUERY_FIRST_SEND_ORIGINAL_REQUIRED")?;
    let mapping=crate::parse_strict(&mapping)?;
    if grant.tenant!=c.tenant || grant.domain!=c.domain || grant.attempt_id!=attempt || grant.purpose!="QUERY"
      || grant.sender_fence<=0 || grant.sender_fence>=c.sender_fence || grant.not_after<=c.now || c.send_not_after<grant.not_after
      || action!=grant.subject_id || grant.mapped_request_digest!=hash(&mapping)? || mapped_digest!=grant.mapped_request_digest{return Err("QUERY_FIRST_SEND_ORIGINAL_REQUIRED".into());}
    let identity:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM attempt_identities i JOIN attempts a USING(tenant_id,domain_id,attempt_id) WHERE i.tenant_id=?1 AND i.domain_id=?2 AND i.attempt_id=?3 AND i.subject_kind='ACTION' AND a.action_id=?4)",params![c.tenant,c.domain,attempt,grant.subject_id],|r|r.get(0)).map_err(sql)?;
    if !identity{return Err("QUERY_FIRST_SEND_ORIGINAL_REQUIRED".into());}
    // Reuse original QUERY authority/task/owner/deadline checks with its immutable old fence.
    let mut old=c.clone();old.sender_fence=grant.sender_fence;
    crate::recovery::recheck(db,&old,&grant)?;
    if original_owner(db,c,attempt)?!=c.principal{return Err("DENIED".into());}
    let (work,_,_,_,_)=crate::recovery::action(db,c,&grant.subject_id)?;
    if crate::work::work(db,c,&work)?.0!="ACCEPTED" || !db.query_row("SELECT EXISTS(SELECT 1 FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND owner=?4)",params![c.tenant,c.domain,work,c.principal],|r|r.get::<_,bool>(0)).map_err(sql)?{return Err("QUERY_FIRST_SEND_WORK_REQUIRED".into());}
    let (task,reservation,state):(String,String,String)=db.query_row("SELECT q.task_id,q.reservation_id,q.state FROM query_attempt_tasks l JOIN recovery_query_tasks q USING(tenant_id,domain_id,task_id) WHERE l.tenant_id=?1 AND l.domain_id=?2 AND l.attempt_id=?3",params![c.tenant,c.domain,attempt],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(sql)?;
    if state!="ADMITTED" || mapping["queryOccurrence"]!=task || mapping["requestId"].as_str().is_none_or(str::is_empty)
      || mapping["businessKey"].as_str().is_none_or(str::is_empty){return Err("QUERY_FIRST_SEND_ORIGINAL_REQUIRED".into());}
    let admitted:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM facts WHERE tenant_id=?1 AND domain_id=?2 AND principal=?3 AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='AdmitAttempt' AND json_extract(CAST(body AS TEXT),'$.command.payload.attemptId')=?4 AND json_extract(CAST(body AS TEXT),'$.command.payload.purpose')='QUERY' AND json_extract(CAST(body AS TEXT),'$.command.payload.bindingRef.objectId')=?5 AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED')",params![c.tenant,c.domain,c.principal,attempt,binding],|r|r.get(0)).map_err(sql)?;
    let bound:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM facts WHERE tenant_id=?1 AND domain_id=?2 AND principal=?3 AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='BindRecovery' AND json_extract(CAST(body AS TEXT),'$.command.payload.actionRef.objectId')=?4 AND json_extract(CAST(body AS TEXT),'$.result.result.recoveryBindingRef.objectId')=?5 AND json_extract(CAST(body AS TEXT),'$.result.result.queryTaskId')=?6 AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED')",params![c.tenant,c.domain,c.principal,grant.subject_id,binding,task],|r|r.get(0)).map_err(sql)?;
    if !admitted || !bound{return Err("QUERY_FIRST_SEND_ORIGINAL_FACTS_REQUIRED".into());}
    let reserved:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM reservations r JOIN allocations a USING(tenant_id,domain_id,allocation_id) WHERE r.tenant_id=?1 AND r.domain_id=?2 AND r.reservation_id=?3 AND a.work_id=?4 AND a.dimension='QUERY' AND r.maximum>0 AND r.confirmed=0 AND r.finality=0 AND a.outstanding>=r.maximum)",params![c.tenant,c.domain,reservation,work],|r|r.get(0)).map_err(sql)?;
    if !reserved{return Err("QUERY_FIRST_SEND_RESERVATION_REQUIRED".into());}
    let (digest,registration,statement):(String,Vec<u8>,Vec<u8>)=db.query_row("SELECT digest,registration,statement FROM requalification_proofs WHERE tenant_id=?1 AND domain_id=?2 AND writer_generation=?3 AND consumed=1 AND not_after>?4 ORDER BY rowid DESC LIMIT 1",params![c.tenant,c.domain,c.writer_generation,c.now],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sql)?.ok_or("QUERY_FIRST_SEND_CURRENT_C_REQUIRED")?;
    let registration=crate::parse_strict(&registration)?;let statement=crate::parse_strict(&statement)?;
    let installation:String=db.query_row("SELECT installation_id FROM authority_installation WHERE installation_key=1",[],|r|r.get(0)).map_err(sql)?;
    if statement["basis"]["installationId"]!=installation || statement["newSenderFence"]!=c.sender_fence.to_string(){return Err("QUERY_FIRST_SEND_CURRENT_C_REQUIRED".into());}
    let d=&registration["components"]["PURCHASE_D"];
    if d["kind"]!="D"{return Err("QUERY_FIRST_SEND_CURRENT_D_REQUIRED".into());}
    let path=text(d,"database")?;
    let exit=&registration["exits"]["PURCHASE_D"];
    let exit_hash=text(exit,"sha256")?;
    if statement["exits"]["PURCHASE_D"]!=exit_hash{return Err("QUERY_FIRST_SEND_EXIT_REQUIRED".into());}
    let exited=crate::requalification::pinned(text(exit,"path")?,exit_hash)?;
    if exited["version"]!="recovery-actor-exit-1" || exited["role"]!="D" || exited["waitCompleted"]!=true
      || exited["profile"]!="OWNED_PROCESS_TREE" || exited["installationId"]!=installation
      || exited["writerGeneration"]!=(c.writer_generation-1).to_string(){return Err("QUERY_FIRST_SEND_EXIT_REQUIRED".into());}
    let d=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(sql)?;
    d.execute_batch("PRAGMA query_only=ON; BEGIN").map_err(sql)?;
    let actual=json!({"kind":"D","ledger":crate::requalification::snapshot(&d)?});
    if actual!=statement["components"]["PURCHASE_D"]{return Err("QUERY_FIRST_SEND_CURRENT_D_CHANGED".into());}
    let used:bool=d.query_row("SELECT EXISTS(SELECT 1 FROM send_journal WHERE tenant=?1 AND domain=?2 AND attempt_id=?3)",params![c.tenant,c.domain,attempt],|r|r.get(0)).map_err(sql)?;
    if used{return Err("QUERY_FIRST_SEND_POSSIBLY_CONSUMED".into());}
    for table in ["first_send_consumption","observation_spool"] {
        let exists:bool=d.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",[table],|r|r.get(0)).map_err(sql)?;
        if exists && d.query_row(&format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE tenant=?1 AND domain=?2 AND attempt_id=?3)"),params![c.tenant,c.domain,attempt],|r|r.get::<_,bool>(0)).map_err(sql)? {
            return Err("QUERY_FIRST_SEND_POSSIBLY_CONSUMED".into());
        }
    }
    Ok((original,json!({"kind":"UNCONSUMED_QUERY_FIRST_SEND","originalBindingRef":r(c,&binding),"currentRecoveryProofDigest":digest,
      "headRevision":"1","scope":{"tenant":c.tenant,"domain":c.domain,"installationId":installation,
      "writerGeneration":c.writer_generation.to_string(),"oldSenderFence":grant.sender_fence.to_string(),
      "senderFence":c.sender_fence.to_string(),"queryTask":task,"originalGrantDigest":hash_bytes(&raw)}})))
}
pub(crate) fn authorize(db:&Connection,c:&C,attempt:&str)->Result<Value>{
    let (original,mut envelope)=basis(db,c,attempt)?;
    if db.query_row("SELECT EXISTS(SELECT 1 FROM query_first_send_authorizations WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3)",params![c.tenant,c.domain,attempt],|r|r.get::<_,bool>(0)).map_err(sql)?{return Err("QUERY_FIRST_SEND_ALREADY_AUTHORIZED".into());}
    let mut grant:SendGrant=serde_json::from_value(original).map_err(|_|"QUERY_FIRST_SEND_ORIGINAL_REQUIRED")?;
    grant.sender_fence=c.sender_fence;
    envelope["grant"]=serde_json::to_value(grant).map_err(|e|e.to_string())?;
    envelope["authorizationRef"]=json!(hash(&envelope["grant"])?);
    envelope["authorizationDigest"]=json!(hash(&envelope)?);
    db.execute("INSERT INTO query_first_send_authorizations VALUES(?1,?2,?3,?4,?5)",params![c.tenant,c.domain,attempt,text(&envelope,"authorizationRef")?,canonical(&envelope)?]).map_err(sql)?;
    db.execute("INSERT INTO query_first_send_authorization_heads VALUES(?1,?2,?3,1,?4)",params![c.tenant,c.domain,attempt,text(&envelope,"authorizationRef")?]).map_err(sql)?;
    Ok(envelope)
}
fn successor_envelope(c:&C,original:Value,mut envelope:Value,parent:&Value)->Result<Value>{
    let old:SendGrant=serde_json::from_value(parent["grant"].clone()).map_err(|_|"QUERY_FIRST_SEND_PARENT_REQUIRED")?;
    let mut expected:SendGrant=serde_json::from_value(original).map_err(|_|"QUERY_FIRST_SEND_ORIGINAL_REQUIRED")?;
    let mut old_expected=expected.clone();old_expected.sender_fence=old.sender_fence;
    let mut unsigned=parent.clone();unsigned.as_object_mut().ok_or("QUERY_FIRST_SEND_PARENT_REQUIRED")?.remove("authorizationDigest");
    if parent["headRevision"]!="1" || parent["kind"]!="UNCONSUMED_QUERY_FIRST_SEND"
        || serde_json::to_value(&old).map_err(|e|e.to_string())?!=serde_json::to_value(old_expected).map_err(|e|e.to_string())?
        || parent["authorizationRef"]!=hash(&parent["grant"])? || parent["authorizationDigest"]!=hash(&unsigned)?
        || old.sender_fence>=c.sender_fence
        || parent["scope"]["writerGeneration"].as_str().and_then(|s|s.parse::<i64>().ok()).is_none_or(|v|v>=c.writer_generation)
        || parent["originalBindingRef"]!=envelope["originalBindingRef"]
        || parent["scope"]["installationId"]!=envelope["scope"]["installationId"]
        || parent["scope"]["originalGrantDigest"]!=envelope["scope"]["originalGrantDigest"]
        || ["tenant","domain","oldSenderFence","queryTask"].iter().any(|key|parent["scope"][*key]!=envelope["scope"][*key]) {return Err("QUERY_FIRST_SEND_PARENT_REQUIRED".into());}
    expected.sender_fence=c.sender_fence;
    envelope["headRevision"]=json!("2");
    envelope["previousAuthorizationRef"]=parent["authorizationRef"].clone();
    envelope["previousAuthorizationDigest"]=parent["authorizationDigest"].clone();
    envelope["grant"]=serde_json::to_value(expected).map_err(|e|e.to_string())?;
    envelope["authorizationRef"]=json!(hash(&envelope["grant"])?);
    envelope["authorizationDigest"]=json!(hash(&envelope)?);
    Ok(envelope)
}
pub(crate) fn reauthorize(db:&Connection,c:&C,attempt:&str,previous:&str)->Result<Value>{
    if !c.permissions.contains("query-first-send.reauthorize"){return Err("DENIED".into());}
    let (original,envelope)=basis(db,c,attempt)?;
    let parent=current_head(db,c,attempt)?;
    if parent["headRevision"]!="1" {return Err("QUERY_FIRST_SEND_REAUTHORIZATION_LIMIT".into());}
    if text(&parent,"authorizationRef")?!=previous{return Err("QUERY_FIRST_SEND_PARENT_REQUIRED".into());}
    let value=successor_envelope(c,original,envelope,&parent)?;
    db.execute("INSERT INTO query_first_send_authorization_successors VALUES(?1,?2,?3,2,?4,?5,?6)",params![c.tenant,c.domain,attempt,previous,text(&value,"authorizationRef")?,canonical(&value)?]).map_err(sql)?;
    Ok(value)
}
pub(crate) fn recheck(db:&Connection,c:&C,envelope:&Value)->Result<()>{
    let attempt=text(&envelope["grant"],"attempt_id")?;
    if current_head(db,c,attempt)?!=*envelope{return Err("QUERY_FIRST_SEND_AUTHORIZATION_REQUIRED".into());}
    let (original,mut expected)=basis(db,c,attempt)?;
    if envelope["headRevision"]=="2" {
        if !c.permissions.contains("query-first-send.reauthorize"){return Err("DENIED".into());}
        let parent=root(db,c,attempt)?;
        if successor_envelope(c,original,expected,&parent)?!=*envelope{return Err("QUERY_FIRST_SEND_CURRENT_SCOPE_CHANGED".into());}
        return Ok(());
    }
    let mut grant:SendGrant=serde_json::from_value(original).map_err(|_|"QUERY_FIRST_SEND_ORIGINAL_REQUIRED")?;grant.sender_fence=c.sender_fence;
    expected["grant"]=serde_json::to_value(grant).map_err(|e|e.to_string())?;
    expected["authorizationRef"]=json!(hash(&expected["grant"])?);expected["authorizationDigest"]=json!(hash(&expected)?);
    if expected!=*envelope{return Err("QUERY_FIRST_SEND_CURRENT_SCOPE_CHANGED".into());}Ok(())
}

#[cfg(test)]
#[path="../tests/query_first_send_r20.rs"]
mod tests;
