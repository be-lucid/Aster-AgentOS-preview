//! Protected namespace and atomic confidential backup publication.
use std::{path::{Path,PathBuf},process::{Command,Stdio},sync::OnceLock,io::Read,fs::{File,OpenOptions}};
#[cfg(windows)]
fn lease(path:&Path)->Result<Vec<File>,String>{
    use std::os::windows::fs::OpenOptionsExt;
    let absolute=std::path::absolute(path).map_err(|_|"PRIVATE_PATH_REQUIRED")?;
    let mut out=Vec::new();
    for p in absolute.ancestors(){if p.as_os_str().is_empty(){continue;}
        let f=OpenOptions::new().access_mode(0x80).share_mode(3).custom_flags(0x02200000).open(p).map_err(|_|"PRIVATE_PATH_LEASE_REQUIRED")?;
        use std::os::windows::fs::MetadataExt;
        if f.metadata().map_err(|_|"PRIVATE_PATH_LEASE_REQUIRED")?.file_attributes()&0x400!=0{return Err("PRIVATE_PATH_REPARSE_DENIED".into());}out.push(f);
    }Ok(out)
}
#[cfg(not(windows))]
fn lease(_: &Path)->Result<Vec<File>,String>{Err("WINDOWS_PRIVATE_STORAGE_REQUIRED".into())}
fn probe(verb:&str,path:&Path)->Result<(),String>{
    #[cfg(windows)]{use std::os::windows::{fs::OpenOptionsExt,process::CommandExt};
        let exe=std::env::current_exe().map_err(|_|"PRIVATE_STORAGE_CHECK_FAILED")?;
        let mut parent=exe.parent().ok_or("PRIVATE_STORAGE_CHECK_FAILED")?;
        if parent.file_name().is_some_and(|s|s=="deps"){parent=parent.parent().ok_or("PRIVATE_STORAGE_CHECK_FAILED")?;}
        let helper=parent.join("private-storage-probe.exe");let _held=lease(parent)?;
        let mut f=OpenOptions::new().read(true).share_mode(1).custom_flags(0x00200000).open(&helper).map_err(|_|"PRIVATE_STORAGE_CHECK_FAILED")?;
        let mut raw=Vec::new();f.by_ref().take(2*1024*1024).read_to_end(&mut raw).map_err(|_|"PRIVATE_STORAGE_CHECK_FAILED")?;
        if crate::protocol::hash_bytes(&raw)!=include!("private_storage_probe_pin.rs"){return Err("PRIVATE_STORAGE_PROBE_CHANGED".into());}
        if !Command::new(&helper).arg(verb).arg(path).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).creation_flags(0x08000000).status().map_err(|_|"PRIVATE_STORAGE_CHECK_FAILED")?.success(){return Err("PRIVATE_STORAGE_REQUIRED".into());}Ok(())
    }
    #[cfg(not(windows))]{let _=(verb,path);Err("WINDOWS_PRIVATE_STORAGE_REQUIRED".into())}
}
pub fn validate(path:&Path)->Result<(),String>{let _held=lease(path)?;probe("check",path)}
pub fn validate_secret(path:&Path)->Result<(),String>{let _held=lease(path)?;probe("secret",path)}
/// A pending key describes initial provisioning only. A registered key is never
/// used to recreate an absent ledger. Both names live outside the restored DB.
pub(crate) struct ObservationKey {
    pub(crate) material: Vec<u8>,
    pending: PathBuf,
    registered: PathBuf,
    source: PathBuf,
    initializing: bool,
}

impl ObservationKey {
    pub(crate) fn initializing(&self) -> bool { self.initializing }

    /// The caller holds the D lock and already committed a matching DB identity.
    pub(crate) fn register(&self) -> Result<(), String> {
        if self.source != self.registered {
            match std::fs::hard_link(&self.source, &self.registered) {
                Ok(()) => (),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(_) => return Err("D_KEY_ACTIVATION_REQUIRED".into()),
            }
            if read_secret(&self.registered, 32)? != self.material {
                return Err("D_ORIGINAL_OBSERVATION_KEY_REQUIRED".into());
            }
        }
        Ok(())
    }

    pub(crate) fn activate(self) -> Result<Vec<u8>, String> {
        self.register()?;
        if self.pending.try_exists().map_err(|_| "D_KEY_ACTIVATION_REQUIRED")? {
            if read_secret(&self.registered, 32)? != self.material ||
                read_secret(&self.pending, 32)? != self.material {
                return Err("D_ORIGINAL_OBSERVATION_KEY_REQUIRED".into());
            }
            std::fs::remove_file(&self.pending).map_err(|_|"D_KEY_ACTIVATION_REQUIRED")?;
        }
        Ok(self.material)
    }
}

/// Caller holds the exclusive D writer lock for this database.
pub(crate) fn observation_key(database: &Path, new_database: bool, fresh_lock: bool) -> Result<ObservationKey, String> {
    let directory = registry()?.join("locks");
    let _held = lease(&directory)?;
    probe("state", &directory)?;
    let absolute = if new_database {
        database.parent().and_then(|p| p.canonicalize().ok())
            .zip(database.file_name()).map(|(p,n)| p.join(n)).ok_or("D_STATE_IDENTITY_REQUIRED")?
    } else {
        database.canonicalize().map_err(|_| "D_STATE_IDENTITY_REQUIRED")?
    };
    let identity = absolute.to_str().ok_or("D_STATE_IDENTITY_REQUIRED")?;
    let basename = absolute.file_name().and_then(|s|s.to_str()).ok_or("D_STATE_IDENTITY_REQUIRED")?;
    if new_database && !basename.bytes().all(|v|v.is_ascii_alphanumeric() || b"._-".contains(&v)) {
        return Err("D_CANONICAL_DATABASE_NAME_REQUIRED".into());
    }
    let folded = absolute.with_file_name(basename.to_uppercase());
    let stable = folded.to_str().ok_or("D_STATE_IDENTITY_REQUIRED")?;
    let registered = directory.join(format!("d-observation-c53-{}.key", crate::protocol::hash_bytes(stable.as_bytes())));
    let legacy = directory.join(format!("d-observation-{}.key", crate::protocol::hash_bytes(identity.as_bytes())));
    let pending = registered.with_extension("initializing");
    let existing_key = registered.try_exists().map_err(|_| "D_OBSERVATION_KEY_REQUIRED")?;
    let legacy_key = legacy.try_exists().map_err(|_| "D_OBSERVATION_KEY_REQUIRED")?;
    if (existing_key || legacy_key) && new_database {
        return Err("D_ORIGINAL_DATABASE_REQUIRED".into());
    }
    let initializing = !existing_key && !legacy_key;
    if initializing && !pending.try_exists().map_err(|_| "D_OBSERVATION_KEY_REQUIRED")? {
        if !new_database {
            return Err("D_ORIGINAL_OBSERVATION_KEY_REQUIRED".into());
        }
        if !fresh_lock {return Err("D_ORIGINAL_DATABASE_REQUIRED".into());}
        let mut material = [0u8; 32];
        getrandom::fill(&mut material).map_err(|_| "D_OBSERVATION_KEY_REQUIRED")?;
        publish_private_leaf(&pending, &material)?;
    }
    let source = if existing_key { registered.clone() } else if legacy_key { legacy.clone() } else { pending.clone() };
    let key = read_secret(&source, 32)?;
    if key.len() != 32 { return Err("D_OBSERVATION_KEY_REQUIRED".into()); }
    if existing_key && legacy_key && read_secret(&legacy, 32)? != key {
        return Err("D_ORIGINAL_OBSERVATION_KEY_REQUIRED".into());
    }
    Ok(ObservationKey { material:key, pending, registered, source, initializing })
}

/// Publish a completed private leaf without changing an existing original.
pub(crate) fn publish_private_leaf(path:&Path, raw:&[u8]) -> Result<(),String> {
    use std::io::Write;
    let temp = path.with_file_name(format!("d-create-{}.pending", crate::shared_session::random()?));
    let mut out = OpenOptions::new().write(true).create_new(true).open(&temp).map_err(|e|e.to_string())?;
    let published = (|| -> Result<(),String> {
        validate_secret(&temp)?;
        out.write_all(raw).and_then(|_|out.sync_all()).map_err(|e|e.to_string())?;
        drop(out);
        match std::fs::hard_link(&temp, path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    })();
    let removed=std::fs::remove_file(&temp).map_err(|e|e.to_string());
    published.and(removed)
}
pub fn read_secret(path:&Path,max:usize)->Result<Vec<u8>,String>{
    let absolute=std::path::absolute(path).map_err(|_|"PRIVATE_PATH_REQUIRED")?;let path=absolute.as_path();
    let _held=lease(path)?;
    let mut options=OpenOptions::new();options.read(true);
    #[cfg(windows)]{use std::os::windows::fs::OpenOptionsExt;options.share_mode(1).custom_flags(0x00200000);}
    let file=options.open(path).map_err(|_|"PRIVATE_STORAGE_REQUIRED")?;probe("secret",path)?;
    let mut raw=Vec::new();file.take(max as u64+1).read_to_end(&mut raw).map_err(|_|"PRIVATE_STORAGE_READ_FAILED")?;
    if raw.len()>max{return Err("FRAME_LIMIT".into());}Ok(raw)
}
/// Retain the admitted leaf itself across SQLite operations that use its name.
pub(crate) fn hold_sqlite_file(path: &Path) -> Result<File, String> {
    let handles = lease(path)?;
    probe("secret", path)?;
    handles.into_iter().next().ok_or_else(|| "PRIVATE_PATH_LEASE_REQUIRED".into())
}

/// Private ledger entry points call this before touching the database or writer lock.
/// The directory must protect both itself and all newly inherited SQLite leaves.
pub fn sqlite_namespace(path:&Path)->Result<Vec<File>,String>{
    if !path.is_absolute() || path.components().any(|c|matches!(c,std::path::Component::ParentDir)||matches!(c,std::path::Component::Normal(n) if n.to_string_lossy().contains(':')||n.to_string_lossy().ends_with(['.',' ']))){return Err("PRIVATE_LOCAL_STATE_REQUIRED".into());}
    #[cfg(windows)]{if !matches!(path.components().next(),Some(std::path::Component::Prefix(p)) if matches!(p.kind(),std::path::Prefix::Disk(_))){return Err("PRIVATE_LOCAL_STATE_REQUIRED".into());}}
    let parent=path.parent().ok_or("PRIVATE_LOCAL_STATE_REQUIRED")?;let held=lease(parent)?;probe("state",parent)?;
    let mut names=vec![path.to_path_buf()];
    for suffix in ["-wal","-shm","-journal"]{names.push(PathBuf::from(format!("{}{suffix}",path.to_string_lossy())));}
    for name in names{match std::fs::symlink_metadata(&name){Ok(_)=>validate_secret(&name)?,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),Err(_)=>return Err("PRIVATE_STORAGE_REQUIRED".into())}}
    // When a parent has no inheritable ACEs Windows may supply the token default
    // DACL. Check what a real SQLite sibling will receive before opening any DB.
    let sample = parent.join(format!(".sqlite-inheritance-{}", crate::shared_session::random()?));
    let empty = OpenOptions::new().write(true).create_new(true).open(&sample).map_err(|e|e.to_string())?;
    let inherited = validate_secret(&sample);
    drop(empty);
    std::fs::remove_file(&sample).map_err(|e|e.to_string())?;
    inherited?;
    Ok(held)
}
pub fn registry()->Result<PathBuf,String>{static CHECK:OnceLock<Result<PathBuf,String>>=OnceLock::new();CHECK.get_or_init(||{let path=crate::state_root::configured_root()?.join(".authority-registry");validate(&path)?;validate(&path.join("locks"))?;Ok(path)}).clone()}
pub fn backup_lexical(path:&Path)->Result<(),String>{crate::state_root::validate_backup(&crate::state_root::configured_root()?,path)}
pub fn backup_target(path:&Path)->Result<(),String>{backup_lexical(path)?;validate(path.parent().ok_or("INVALID_PATH")?)?;if path.exists(){return Err("BACKUP_ALREADY_EXISTS".into());}Ok(())}
pub fn snapshot(db:&rusqlite::Connection,path:&Path)->Result<(),String>{
    backup_lexical(path)?;let parent=path.parent().ok_or("INVALID_PATH")?;let _held=lease(parent)?;validate(parent)?;
    if path.exists(){return Err("BACKUP_ALREADY_EXISTS".into());}
    let staging=parent.join(format!(".private-backup-{}",crate::shared_session::random()?));probe("mkdir",&staging)?;
    let temporary=staging.join("snapshot.db");
    let result=(||{validate_secret(&staging)?;db.execute("VACUUM main INTO ?1",[temporary.to_str().ok_or("INVALID_PATH")?]).map_err(|e|e.to_string())?;
        OpenOptions::new().read(true).write(true).open(&temporary).and_then(|f|f.sync_all()).map_err(|e|e.to_string())?;validate_secret(&temporary)?;
        std::fs::hard_link(&temporary,path).map_err(|_|"BACKUP_PUBLISH_FAILED")?;validate_secret(path).map_err(|_|"BACKUP_COMMITTED_FINAL_CHECK_FAILED".to_owned())
    })();let _=std::fs::remove_file(&temporary);let _=std::fs::remove_dir(&staging);result
}

#[cfg(test)] mod security51_lexical_tests{use super::*;
 #[test] fn outside_unc_parent_and_win32_alias_rejected_before_io(){let root=Path::new("E:/agent-state");for p in ["C:/never-contact",r"\\server\share\never-contact","E:/agent-state/../outside","E:/agent-state/.. /outside","E:/agent-state/file:stream"]{assert_eq!(crate::state_root::validate_backup(root,Path::new(p)).unwrap_err(),"INVALID_PATH");}}
 #[test] fn local_absolute_leaf_is_lexically_eligible(){crate::state_root::validate_backup(Path::new("E:/agent-state"),Path::new("E:/agent-state/private/backup.db")).unwrap();}
}
