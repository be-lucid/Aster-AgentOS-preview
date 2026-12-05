//! Same-live-parent SDK exit evidence. Never a replacement cold-C death set.
use super::*;
use std::path::{Path,PathBuf};

fn require(ok:bool)->Result<()> {if ok {Ok(())}else{Err("LIVE_SDK_EVIDENCE_REQUIRED".into())}}
fn ro(path:&Path)->Result<Connection> {
    let db=Connection::open_with_flags(path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(sql)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN").map_err(sql)?;Ok(db)
}
fn exact_path(value:&str,expected:&Path)->Result<PathBuf> {
    let path=Path::new(value).canonicalize().map_err(|_|"LIVE_SDK_PATH_REQUIRED")?;
    require(path==expected.canonicalize().map_err(|_|"LIVE_SDK_PATH_REQUIRED")?)?;Ok(path)
}
fn current(db:&Connection,c:&Context)->Result<(String,Value,PathBuf)> {
    let (digest,raw,body):(String,Vec<u8>,Vec<u8>)=db.query_row("SELECT digest,registration,statement FROM requalification_proofs WHERE tenant_id=?1 AND domain_id=?2 AND writer_generation=?3 AND consumed=1 AND not_after>?4 ORDER BY rowid DESC LIMIT 1",params![c.tenant,c.domain,c.writer_generation,c.now],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sql)?.ok_or("LIVE_SDK_CURRENT_C_REQUIRED")?;
    let registration=crate::parse_strict(&raw)?;let statement=crate::parse_strict(&body)?;
    require(statement["newSenderFence"]==c.sender_fence.to_string())?;
    let d=Path::new(text(&registration["components"]["PURCHASE_D"],"database")?).canonicalize().map_err(|_|"LIVE_SDK_PATH_REQUIRED")?;
    require(d.file_name().and_then(|n|n.to_str())==Some("d.db"))?;
    Ok((digest,registration,d.parent().ok_or("LIVE_SDK_PATH_REQUIRED")?.to_path_buf()))
}
fn profile(root:&Path)->Result<(Value,PathBuf,Vec<u8>)> {
    let case=root.parent().and_then(Path::parent).ok_or("LIVE_SDK_PATH_REQUIRED")?;
    let path=case.join("purchase-installation.json");let bytes=std::fs::read(&path).map_err(|_|"LIVE_SDK_PROFILE_REQUIRED")?;
    Ok((crate::parse_strict(&bytes)?,path,bytes))
}
pub(super) fn declaration(db:&Connection,c:&Context,old:&str,target:&str)->Result<Value> {
    let (_,_,root)=current(db,c)?;let (installed,_,_)=profile(&root)?;
    let native=&installed["nativeContinuation"];
    let choices=native["successors"].as_array().ok_or("LIVE_SDK_DECLARATION_REQUIRED")?;
    let matches:Vec<_>=choices.iter().filter(|n|n["oldBinding"]==old && n["recoveryPurpose"]==LIVE
        && n["rootBinding"]==native["oldBinding"] && n["profile"]["profileRef"]==r(c,target)).collect();
    require(matches.len()==1)?;let next=matches[0];
    require(next["proofSlots"][LIVE]["operation"]==LIVE && next["proofSlots"][LIVE]["binding"]==old)?;
    Ok(next.clone())
}
pub(super) fn registration(db:&Connection,c:&Context,entry:&Registration,proof:&Value)->Result<()> {
    let scope=&proof["basis"]["scope"];let next=declaration(db,c,&entry.binding,id(scope,"targetProfileRef")?)?;
    let slot=&next["proofSlots"][LIVE];
    require(slot["binding"]==entry.binding && slot["operation"]==LIVE
        && text(slot,"issuer_public_key_hex")?==entry.issuer_public_key_hex
        && entry.source_account_ref.as_deref()==Some(text(slot,"source_account_ref")?))?;
    exact_path(&entry.manifest_path,Path::new(text(slot,"manifest_path")?))?;Ok(())
}

/// Core launches its fixed SHA-pinned native metadata probe. Caller evidence
/// never supplies command text, an executable, or a cached liveness assertion.
#[cfg(windows)]
fn alive(identities:&[Value])->Result<()> {
    crate::writer_identity::probe_alive(identities)
}
#[cfg(not(windows))]
fn alive(_: &[Value])->Result<()> {Err("LIVE_SDK_NATIVE_WINDOWS_REQUIRED".into())}

pub(super) fn check(db:&Connection,c:&Context,proof:&Value,readset:bool)->Result<()> {
    let writer=crate::writer_identity::expected(db,&c.tenant,&c.domain,c.writer_generation)?;
    let evidence=&proof["liveRecovery"];
    require(evidence.is_object() && proof.get("recovery").is_none())?;
    let scope=&proof["basis"]["scope"];let old=id(scope,"predecessorBindingRef")?;
    let (current_digest,_,root)=current(db,c)?;
    require(evidence["currentCDigest"]==current_digest)?;
    let (installed,profile_path,profile_raw)=profile(&root)?;
    exact_path(text(&evidence["installationProfile"],"path")?,&profile_path)?;
    require(evidence["installationProfile"]["sha256"]==hash_bytes(&profile_raw))?;
    let next=declaration(db,c,old,id(scope,"targetProfileRef")?)?;
    require(evidence["targetRunId"]==next["targetRunId"] && scope["successorBindingRef"]==r(c,&format!("{}:0",text(&next,"targetRunId")?)))?;
    let native=&installed["nativeContinuation"];
    let old_cfg=if format!("{}:0",text(native,"targetRunId")?)==old {native} else {
        native["successors"].as_array().ok_or("LIVE_SDK_DECLARATION_REQUIRED")?.iter().find(|n|n["targetRunId"].as_str().is_some_and(|run|format!("{run}:0")==old)).ok_or("LIVE_SDK_DECLARATION_REQUIRED")?
    };
    let runtime_dir=old_cfg.get("runtimeDirectory").and_then(Value::as_str).unwrap_or("disposition-runtime");
    require(!runtime_dir.is_empty() && runtime_dir.chars().all(|v|v.is_ascii_alphanumeric() || v=='-' || v=='_'))?;
    let supervisor_path=root.join(runtime_dir).join("supervisor/supervisor.db");
    let supervisor_path=exact_path(text(&evidence["supervisor"],"database")?,&supervisor_path)?;
    let collector_path=root.join("live-sdk-exit").join(old.trim_end_matches(":0")).join("collector.json");
    let collector_path=exact_path(text(&evidence["collector"],"path")?,&collector_path)?;
    let collector=requalification::pinned(collector_path.to_str().ok_or("LIVE_SDK_PATH_REQUIRED")?,text(&evidence["collector"],"sha256")?)?;
    require(collector["version"]=="live-parent-sdk-exit/1" && collector["oldBinding"]==r(c,old)
        && collector["beforeActors"]==collector["afterActors"] && collector["policyBefore"]==collector["policyAfter"]
        && collector["policyBefore"]["sequence"]==0 && collector["policyBefore"]["maxRestarts"]==3
        && collector["policyBefore"]["allowedRestarts"]==0 && collector["policyBefore"]["deniedRequests"]==0
        && collector["policyBefore"]["stopped"]==false)?;
    for at in ["beforeObservedAt","afterObservedAt"] {requalification::instant(text(&collector,at)?)?;require(text(&collector,at)?<=c.now.as_str())?;}
    require(text(&collector,"beforeObservedAt")?<=text(&collector,"afterObservedAt")?)?;
    let checkpoint_path=Path::new(text(&collector["checkpoint"],"path")?).canonicalize().map_err(|_|"LIVE_SDK_CHECKPOINT_REQUIRED")?;
    let case=root.parent().and_then(Path::parent).ok_or("LIVE_SDK_PATH_REQUIRED")?;
    let checkpoint_root=case.join("controller/checkpoints").canonicalize().map_err(|_|"LIVE_SDK_CHECKPOINT_REQUIRED")?;
    require(checkpoint_path.parent()==Some(checkpoint_root.as_path()))?;
    let checkpoint=requalification::pinned(checkpoint_path.to_str().ok_or("LIVE_SDK_PATH_REQUIRED")?,text(&collector["checkpoint"],"sha256")?)?;
    let registry=ro(&checkpoint_root.join("checkpoints.db"))?;
    let registered:(String,String)=registry.query_row("SELECT path,sha256 FROM checkpoints WHERE sequence=?1",params![checkpoint["sequence"].as_i64().ok_or("LIVE_SDK_CHECKPOINT_REQUIRED")?],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
    require(registered.0==checkpoint_path.file_name().and_then(|s|s.to_str()).ok_or("LIVE_SDK_CHECKPOINT_REQUIRED")?
        && registered.1==text(&collector["checkpoint"],"sha256")?
        && checkpoint["writerPid"]==writer.pid && checkpoint["writerGeneration"]==c.writer_generation.to_string()
        && checkpoint["purchaseInstallationPin"]["sourceSha256"]==hash_bytes(&profile_raw)
        && checkpoint["purchaseInstallationPin"]["profile"]==installed
        && checkpoint["recoveryPolicyAnchor"]==collector["policyBefore"])?;
    let actors=&collector["beforeActors"];let mut pids=std::collections::BTreeSet::new();
    let before_filetime=crate::protocol::utc_millis(text(&collector,"beforeObservedAt")?)?.checked_add(11_644_473_600_000).and_then(|v|v.checked_mul(10_000)).ok_or("LIVE_SDK_ACTOR_REQUIRED")?;
    for role in ["CONTROLLER","WRITER","D","SOURCE","PURCHASE_D","PURCHASE_SOURCE"] {
        let actor=&actors[role];require(pids.insert(text(actor,"pid")?.to_owned())
            && text(actor,"creationTime")?.parse::<u64>().map_err(|_|"LIVE_SDK_ACTOR_REQUIRED")?<=before_filetime)?;
        if role=="CONTROLLER" {require(checkpoint["controllerPid"].as_u64().map(|v|v.to_string()).as_deref()==actor["pid"].as_str()
            && checkpoint["controllerNonce"]==actor["instanceNonce"])?;}
        else {
            let saved=&checkpoint["runtimeActors"][role];
            require(saved["pid"].as_u64().map(|v|v.to_string()).as_deref()==actor["pid"].as_str()
                && saved["instanceNonce"]==actor["instanceNonce"]
                && saved.get("creationTime").is_none_or(|v|v==&actor["creationTime"]))?;
        }
    }
    alive(&["CONTROLLER","WRITER","D","SOURCE","PURCHASE_D","PURCHASE_SOURCE"].iter().map(|role|actors[*role].clone()).collect::<Vec<_>>())?;
    require(actors["WRITER"]["pid"]==writer.pid.to_string()
        && actors["WRITER"]["creationTime"]==writer.creation_time.to_string())?;
    let descriptor=&checkpoint["application"]["purchaseNativeRuntime"];let prepare=text(&descriptor["target"],"prepare")?;
    let role=format!("PURCHASE_NATIVE_{}",&hash_bytes(old.as_bytes())[..16]);let sdk=&collector["sdk"];
    require(checkpoint["application"]["purchaseCheckpoint"]["stage"]=="disposition-request"
        && descriptor["target"]["binding"]==old && sdk["role"]==role && sdk["handlePinnedBeforeExit"]==true && sdk["waitCompleted"]==true
        && descriptor["started"]["pid"].as_u64().map(|v|v.to_string()).as_deref()==sdk["pid"].as_str()
        && descriptor["started"]["creationTime"]==sdk["creationTime"]
        && checkpoint["runtimeActors"][&role]["instanceNonce"]==sdk["instanceNonce"]
        && !pids.contains(text(sdk,"pid")?) && text(sdk,"creationTime")?.parse::<u64>().map_err(|_|"LIVE_SDK_ACTOR_REQUIRED")?<=before_filetime)?;
    let contract:Vec<u8>=db.query_row("SELECT c.body FROM work_items w JOIN work_contracts c ON c.tenant_id=w.tenant_id AND c.domain_id=w.domain_id AND c.work_id=w.work_id AND c.revision=w.contract_revision WHERE w.tenant_id=?1 AND w.domain_id=?2 AND w.work_id=?3",params![c.tenant,c.domain,id(scope,"workRef")?],|r|r.get(0)).map_err(sql)?;
    let contract=crate::parse_strict(&contract)?;require(text(proof,"notAfter")?<=text(&contract,"deadline")? && c.now.as_str()<text(&contract,"deadline")?)?;
    let supervisor=ro(&supervisor_path)?;
    let (state,private,raw):(String,String,String)=supervisor.query_row("SELECT state,private_dir,receipt FROM dispatches WHERE dispatch_id=?1",[prepare],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(sql)?;
    let receipt=crate::parse_strict(raw.as_bytes())?;
    require(matches!(state.as_str(),"EXITED"|"FAILED") && receipt["jobZeroActive"]==true && receipt["cleanupComplete"]==true && receipt["activeProcesses"]==0
        && receipt["pid"].as_u64().map(|v|v.to_string()).as_deref()==sdk["pid"].as_str() && receipt["creationTime"]==sdk["creationTime"]
        && receipt["exitCode"]==sdk["exitCode"])?;
    let private=Path::new(&private).canonicalize().map_err(|_|"LIVE_SDK_EXIT_REQUIRED")?;
    require(private.starts_with(supervisor_path.parent().ok_or("LIVE_SDK_PATH_REQUIRED")?) && private.file_name().and_then(|s|s.to_str())==Some("private"))?;
    let exit_path=exact_path(text(&evidence["exit"],"path")?,&private.join("os-receipt.json"))?;
    let actual_exit=requalification::pinned(exit_path.to_str().ok_or("LIVE_SDK_PATH_REQUIRED")?,text(&evidence["exit"],"sha256")?)?;
    require(actual_exit==receipt)?;
    let (dispatch,launch):(String,Vec<u8>)=db.query_row("SELECT dispatch_id,body FROM runtime_launches WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,old],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
    let launch=crate::parse_strict(&launch)?;
    let started:String=supervisor.query_row("SELECT prepare_dispatch FROM starts WHERE start_dispatch=?1",[&dispatch],|r|r.get(0)).map_err(sql)?;
    require(started==prepare && launch["binding"]==old && launch["dispatch"]==dispatch)?;
    let head:Vec<u8>=db.query_row("SELECT body FROM runtime_run_heads WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3 AND observation='EXITED' AND result='FAILED' AND slot_state='RELEASED'",params![c.tenant,c.domain,old],|r|r.get(0)).map_err(sql)?;
    let head=crate::parse_strict(&head)?;require(head["processIdentity"]["pid"]==sdk["pid"] && head["processIdentity"]["creationTime"]==sdk["creationTime"] && head["jobZeroActive"]==true && head["cleanupComplete"]==true)?;
    let actual=requalification::component_snapshot(&requalification::ComponentRegistration{kind:"SUPERVISOR".into(),database:supervisor_path.to_str().ok_or("LIVE_SDK_PATH_REQUIRED")?.into()})?;
    require(actual==evidence["supervisor"]["snapshot"])?;
    if readset {
        let current=requalification::snapshot(db)?;
        for table in ["actions","attempts","allocations","reservations","obligations","runtime_run_heads","runtime_launches"] {require(evidence["authorityTables"][table]==current["tables"][table])?;}
        for (name,kind,file) in [("d","D","d.db"),("source","SOURCE","source.db")] {
            let expected=root.join(file);exact_path(text(&evidence[name],"database")?,&expected)?;
            let snapshot=requalification::component_snapshot(&requalification::ComponentRegistration{kind:kind.into(),database:expected.to_str().ok_or("LIVE_SDK_PATH_REQUIRED")?.into()})?;
            require(snapshot==evidence[name]["snapshot"])?;
        }
    }
    Ok(())
}

#[cfg(all(test,windows))]
mod tests {
    use super::*;
    #[test]
    fn actual_live_process_requires_exact_creation_identity() {
        let result=std::process::Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
            .args(["-NoLogo","-NoProfile","-NonInteractive","-Command",&format!("[Console]::Out.Write([System.Diagnostics.Process]::GetProcessById({}).StartTime.ToUniversalTime().ToFileTimeUtc())",std::process::id())]).output().unwrap();
        assert!(result.status.success());let ct=String::from_utf8(result.stdout).unwrap().parse::<u64>().unwrap();
        let identity=json!({"pid":std::process::id().to_string(),"creationTime":ct.to_string()});
        alive(&[identity.clone()]).expect("actual current identity must be alive");
        let mut foreign=identity.clone();foreign["creationTime"]=json!((ct+1).to_string());
        assert!(alive(&[foreign.clone()]).is_err(),"PID without exact creation identity cannot authorize LIVE");
        foreign["pid"]=json!("0");assert!(alive(&[foreign]).is_err());
    }
    #[test]
    fn old_reason_and_new_reason_are_distinct_from_unknown() {
        assert!(super::super::is_reason(&json!(REASON)));
        assert!(super::super::is_reason(&json!(LIVE_REASON)));
        assert!(!super::super::is_reason(&json!("ORIGINAL_PURCHASE_DISPOSITION_UNKNOWN")));
    }
}
