//! Read-only verifier used while the *native executor* holds B's write mutex.
//! This process owns neither a business write nor the exclusion lease.
use super::*;
use rusqlite::{Connection,OpenFlags,params};

pub fn verify_start_guard_readonly(database:&Path,configuration:&Path,binding:&str,prepare:&str,envelope:&Value)->Result<u64> {
    let now=utc_now()?;
    verify_at(database,configuration,binding,prepare,envelope,now)
}

fn verify_at(database:&Path,configuration:&Path,binding:&str,prepare:&str,envelope:&Value,now:String)->Result<u64> {
    let fields=envelope.as_object().ok_or("INVALID_START_GUARD")?;
    if fields.len()!=2 || !fields.contains_key("request") || !fields.contains_key("boot") {return Err("INVALID_START_GUARD".into());}
    let request=&envelope["request"];
    if request.as_object().ok_or("INVALID_HOST_REQUEST")?.keys().any(|k|!["token","method","args","witnesses"].contains(&k.as_str())) {
        return Err("INVALID_HOST_REQUEST".into());
    }
    if text(request,"method")?!="recheck" {return Err("DENIED".into());}
    let args=&request["args"];
    if args.as_object().ok_or("INVALID_START_GUARD")?.len()!=2 || text(args,"binding")?!=binding {return Err("START_GUARD_SCOPE".into());}
    let dispatch=text(args,"dispatch")?;
    let cfg:Configuration=serde_json::from_value(parse_strict(&std::fs::read(configuration).map_err(|_|"HOST_CONFIGURATION_UNAVAILABLE")?)?).map_err(|_|"INVALID_HOST_CONFIGURATION")?;
    let token=hash_bytes(text(request,"token")?.as_bytes());
    let credential=cfg.credentials.iter().find(|v|equal(&v.token_hash,&token)&&v.audience=="agentos-local-host/1"&&now<v.not_after).ok_or("UNAUTHENTICATED")?;
    if !credential.methods.contains("recheck"){return Err("DENIED".into());}
    let db=Connection::open_with_flags(database,OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|_|"START_AUTHORITY_UNAVAILABLE")?;
    db.execute_batch("PRAGMA query_only=ON;PRAGMA trusted_schema=OFF;PRAGMA busy_timeout=0;BEGIN").map_err(|e|e.to_string())?;
    let generation=db.query_row("SELECT writer_generation FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",params![cfg.tenant,cfg.domain],|r|r.get(0)).map_err(|e|e.to_string())?;
    let installation:String=db.query_row("SELECT installation_id FROM authority_installation WHERE installation_key=1",[],|r|r.get(0)).map_err(|e|e.to_string())?;
    let mut c=context_with_generation(generation,&cfg,credential,now)?;
    apply_witnesses(&mut c,credential,request,"recheck")?;filter_formal_issuers(&cfg,&mut c);
    let (actual_prepare,body):(String,Vec<u8>)=db.query_row("SELECT prepare_dispatch,body FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,binding],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|e|e.to_string())?;
    if actual_prepare!=prepare {return Err("START_GUARD_PREPARE".into());}
    let (launch,fingerprint):(Vec<u8>,String)=db.query_row("SELECT body,fingerprint FROM runtime_launches WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3 AND dispatch_id=?4 AND logical_client_id=?5",params![c.tenant,c.domain,binding,dispatch,c.logical_client],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|e|e.to_string())?;
    let launch=parse_strict(&launch)?;
    if hash_bytes(&canonical(&launch)?)!=fingerprint || launch["binding"]!=binding || launch["dispatch"]!=dispatch
        || launch["configuration"].get("boot")!=Some(&envelope["boot"]) {return Err("START_GUARD_ORIGINAL_LAUNCH".into());}
    crate::writer_identity::with_readonly_writer(&db,&c.tenant,&c.domain,c.writer_generation,&installation,||
        crate::runtime_state::recheck_start_qualified(&db,&c,&installation,binding,dispatch,&cfg.reference_qualifications,&cfg.adapter_qualifications))?;
    let body=parse_strict(&body)?;
    let manifest:Vec<u8>=db.query_row("SELECT body FROM runtime_contexts WHERE tenant_id=?1 AND domain_id=?2 AND manifest_id=?3",params![c.tenant,c.domain,text(&launch,"manifest")?],|r|r.get(0)).map_err(|e|e.to_string())?;
    let manifest=parse_strict(&manifest)?;
    let mut until=credential.not_after.as_str().min(text(&body,"environmentNotAfter")?).min(text(&manifest,"expiry")?).to_owned();
    let receipt=c.environment_receipts.get(crate::work::id(&body,"appliedReceiptRef")?).ok_or("EVIDENCE_REQUIRED")?;
    until=until.min(receipt.not_after.clone());
    if let Some(qualification_until)=crate::hetero::valid_until(&db,&c,binding)? {
        until=until.min(qualification_until);
    }
    let (work,_,_,_,_,_,_)=crate::actions::binding(&db,&c,binding)?;
    if let Some(expiry)=crate::authority::start_authorization_until(&db,&c,&work,"supervisor.start")? {
        until=until.min(expiry);
    }
    if let Some(expiry)=crate::authority::decision_until(&db,&c)? {
        until=until.min(expiry);
    }
    if let Some(expiry)=crate::requalification::valid_until(&db,&c)? {
        until=until.min(expiry);
    }
    if let Some(expiry)=crate::runtime_state::adapter_qualification::launch_until(&db,&c,binding,&cfg.adapter_qualifications)? {
        until=until.min(expiry);
    }
    if let Some(expiry)=crate::runtime_state::hosted_binding::selection_until(&db,&c,binding,&cfg.adapter_qualifications)? {
        until=until.min(expiry);
    }
    if let Some(expiry)=crate::reference_bridge::purchase_until(&db,&c,&installation,&cfg.reference_qualifications,binding,dispatch)? {
        until=until.min(expiry);
    }
    let narrow=crate::reference_bridge::original_disposition_policy::is_target(&db,&c,binding)?
        && db.query_row("SELECT mode FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",params![c.tenant,c.domain],|r|r.get::<_,String>(0)).map_err(|e|e.to_string())?=="RECOVERY_ONLY";
    if !narrow {until=until.min(text(&crate::work::work(&db,&c,&work)?.2,"deadline")?.into());}
    let ticks=crate::protocol::utc_millis(&until)?.checked_mul(10_000).and_then(|v|v.checked_add(116_444_736_000_000_000)).ok_or("TIME_UNTRUSTED")?;
    db.execute_batch("ROLLBACK").map_err(|e|e.to_string())?;
    Ok(ticks)
}
