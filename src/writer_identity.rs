//! Private B-owned native identity. Requests cannot select a delegated writer.
use rusqlite::{Connection, params};
use std::{cell::RefCell, path::PathBuf};
type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Identity { pub(crate) pid:u32, pub(crate) creation_time:u64 }
#[derive(Clone)]
struct Binding { tenant:String, domain:String, generation:i64, path:PathBuf, identity:Identity }
thread_local! { static READONLY:RefCell<Option<Binding>>=const { RefCell::new(None) }; }

pub(crate) fn install(db:&Connection)->Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS native_writer_identity_v1(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,installation_id TEXT NOT NULL,writer_generation INTEGER NOT NULL,database_path TEXT NOT NULL,pid INTEGER NOT NULL,creation_time TEXT NOT NULL,PRIMARY KEY(tenant_id,domain_id))").map_err(|e|e.to_string())
}
fn path(db:&Connection)->Result<PathBuf> {
    std::fs::canonicalize(db.path().ok_or("WRITER_IDENTITY_DATABASE_REQUIRED")?).map_err(|_|"WRITER_IDENTITY_DATABASE_REQUIRED".into())
}

#[cfg(windows)]
const PROCESS_PROBE_SHA256:&str="4bd9226365e0494af3f113a772fffe5dc9d920f25914df2427fa4eb1d66fe214";

#[cfg(windows)]
struct ProcessProbePin {
    path:PathBuf,
    _file:std::fs::File,
    _directory:std::fs::File,
}

#[cfg(windows)]
fn process_probe_path()->Result<PathBuf> {
    let executable=std::env::current_exe().map_err(|_|"PROCESS_IDENTITY_PROBE_REQUIRED")?;
    Ok(executable.parent().ok_or("PROCESS_IDENTITY_PROBE_REQUIRED")?.join("process-identity-probe.exe"))
}

#[cfg(windows)]
fn pin_process_probe(path:&std::path::Path,expected:&str)->Result<ProcessProbePin> {
    use std::io::Read;
    use std::os::windows::fs::{MetadataExt,OpenOptionsExt};
    use sha2::{Digest,Sha256};
    let required=||"PROCESS_IDENTITY_PROBE_REQUIRED".to_owned();
    if !path.is_absolute() || expected.len()!=64
        || !expected.bytes().all(|value|value.is_ascii_digit() || (b'a'..=b'f').contains(&value)) {
        return Err(required());
    }
    let parent=path.parent().ok_or_else(required)?;
    for name in [path,parent] {
        if std::fs::symlink_metadata(name).map_err(|_|required())?.file_attributes()&0x400!=0 {
            return Err(required());
        }
    }
    let canonical=std::fs::canonicalize(path).map_err(|_|required())?;
    let directory=std::fs::OpenOptions::new().read(true).share_mode(1)
        .custom_flags(0x02000000|0x00200000)
        .open(canonical.parent().ok_or_else(required)?).map_err(|_|required())?;
    let directory_metadata=directory.metadata().map_err(|_|required())?;
    if !directory_metadata.is_dir() || directory_metadata.file_attributes()&0x400!=0 {return Err(required());}
    let file=std::fs::OpenOptions::new().read(true).share_mode(1).custom_flags(0x00200000)
        .open(&canonical).map_err(|_|required())?;
    let metadata=file.metadata().map_err(|_|required())?;
    if !metadata.is_file() || metadata.file_attributes()&0x400!=0 || metadata.len()>4*1024*1024 {
        return Err(required());
    }
    let mut bytes=Vec::new();(&file).take(4*1024*1024+1).read_to_end(&mut bytes).map_err(|_|required())?;
    if bytes.len() as u64!=metadata.len() || format!("{:x}",Sha256::digest(&bytes))!=expected {
        return Err(required());
    }
    Ok(ProcessProbePin{path:canonical,_file:file,_directory:directory})
}

#[cfg(windows)]
fn invoke_process_probe(path:&std::path::Path,expected:&str,args:&[&str],input:Option<&[u8]>)->Result<Vec<u8>> {
    use std::io::{Read,Write};
    use std::os::windows::process::CommandExt;
    if input.is_some_and(|body|body.len()>1024) {return Err("PROCESS_IDENTITY_PROBE_REQUIRED".into());}
    let pin=pin_process_probe(path,expected)?;
    let mut child=std::process::Command::new(&pin.path).args(args).creation_flags(0x08000000)
        .stdin(if input.is_some(){std::process::Stdio::piped()}else{std::process::Stdio::null()})
        .stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null())
        .spawn().map_err(|_|"PROCESS_IDENTITY_PROBE_REQUIRED")?;
    let outcome=(|| {
        if let Some(body)=input {
            let mut stream=child.stdin.take().ok_or("PROCESS_IDENTITY_PROBE_REQUIRED")?;
            stream.write_all(body).map_err(|_|"PROCESS_IDENTITY_PROBE_REQUIRED")?;
            drop(stream); // The fixed native frame requires EOF before success.
        }
        let start=std::time::Instant::now();
        loop {
            if child.try_wait().map_err(|_|"PROCESS_IDENTITY_PROBE_REQUIRED")?.is_some(){break;}
            if start.elapsed()>std::time::Duration::from_secs(3) {
                return Err("PROCESS_IDENTITY_PROBE_TIMEOUT".to_owned());
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let status=child.wait().map_err(|_|"PROCESS_IDENTITY_PROBE_REQUIRED")?;
        let mut output=Vec::new();child.stdout.take().ok_or("PROCESS_IDENTITY_PROBE_REQUIRED")?
            .take(129).read_to_end(&mut output).map_err(|_|"PROCESS_IDENTITY_PROBE_REQUIRED")?;
        if !status.success() || output.len()>128 {return Err("PROCESS_IDENTITY_PROBE_REQUIRED".into());}
        Ok(output)
    })();
    if outcome.is_err(){let _=child.kill();let _=child.wait();}
    drop(pin);outcome
}

#[cfg(windows)]
fn own()->Result<Identity> {
    static OWN:std::sync::OnceLock<Identity>=std::sync::OnceLock::new();
    if let Some(identity)=OWN.get() { return Ok(identity.clone()); }
    let pid=std::process::id();
    let bytes=invoke_process_probe(&process_probe_path()?,PROCESS_PROBE_SHA256,&["own",&pid.to_string()],None)
        .map_err(|error|if error=="PROCESS_IDENTITY_PROBE_TIMEOUT"{"WRITER_IDENTITY_NATIVE_PROBE_TIMEOUT"}else{"WRITER_IDENTITY_NATIVE_PROBE_REQUIRED"})?;
    let output=std::str::from_utf8(&bytes).map_err(|_|"WRITER_IDENTITY_NATIVE_PROBE_REQUIRED")?;
    let fields:Vec<_>=output.split_ascii_whitespace().collect();
    if fields.len()!=3 || fields[0]!="OWN" || fields[1]!=pid.to_string() {return Err("WRITER_IDENTITY_NATIVE_PROBE_REQUIRED".into());}
    let creation_time=fields[2].parse::<u64>().map_err(|_|"WRITER_IDENTITY_NATIVE_PROBE_REQUIRED")?;
    if creation_time==0 || output!=format!("OWN {pid} {creation_time}\n") {return Err("WRITER_IDENTITY_NATIVE_PROBE_REQUIRED".into());}
    let identity=Identity{pid,creation_time};let _=OWN.set(identity.clone());Ok(identity)
}
#[cfg(not(windows))]
fn own()->Result<Identity> {Err("WRITER_IDENTITY_NATIVE_WINDOWS_REQUIRED".into())}

#[cfg(windows)]
pub(crate) fn probe_alive(identities:&[serde_json::Value])->Result<()> {
    if identities.is_empty() || identities.len()>6 {return Err("LIVE_SDK_ACTOR_REQUIRED".into());}
    let mut body=format!("{}\n",identities.len());
    for identity in identities {
        let pid_text=identity["pid"].as_str().ok_or("LIVE_SDK_ACTOR_REQUIRED")?;
        let time_text=identity["creationTime"].as_str().ok_or("LIVE_SDK_ACTOR_REQUIRED")?;
        let pid=pid_text.parse::<u32>().map_err(|_|"LIVE_SDK_ACTOR_REQUIRED")?;
        let creation=time_text.parse::<u64>().map_err(|_|"LIVE_SDK_ACTOR_REQUIRED")?;
        if pid==0 || creation==0 || pid_text!=pid.to_string() || time_text!=creation.to_string() {
            return Err("LIVE_SDK_ACTOR_REQUIRED".into());
        }
        body.push_str(&format!("{pid} {creation}\n"));
    }
    let output=invoke_process_probe(&process_probe_path()?,PROCESS_PROBE_SHA256,&["alive"],Some(body.as_bytes()))
        .map_err(|error|if error=="PROCESS_IDENTITY_PROBE_TIMEOUT"{"LIVE_SDK_NATIVE_PROBE_TIMEOUT"}else{"LIVE_SDK_NATIVE_PROBE_REQUIRED"})?;
    if output!=b"LIVE_SDK_ACTORS_VALID" {return Err("LIVE_SDK_EVIDENCE_REQUIRED".into());}Ok(())
}

/// Called only by Store while holding the installation lock, inside its transaction.
pub(crate) fn record(db:&Connection,installation:&str)->Result<()> {
    #[cfg(windows)] {
        let identity=own()?;let database=path(db)?;
        db.execute("INSERT OR REPLACE INTO native_writer_identity_v1 SELECT tenant_id,domain_id,?1,writer_generation,?2,?3,?4 FROM domain_state",
            params![installation,database.to_str().ok_or("WRITER_IDENTITY_DATABASE_REQUIRED")?,identity.pid,identity.creation_time.to_string()]).map_err(|e|e.to_string())?;
    }
    #[cfg(not(windows))] {let _=(db,installation);}
    Ok(())
}

struct Restore;
impl Drop for Restore {fn drop(&mut self) {READONLY.with(|slot|*slot.borrow_mut()=None);}}

/// The host's private readonly entry is the sole delegator. Row and generation are
/// read in the same transaction; LIVE still independently probes all six actors.
pub(crate) fn with_readonly_writer<T>(db:&Connection,tenant:&str,domain:&str,generation:i64,installation:&str,operation:impl FnOnce()->Result<T>)->Result<T> {
    if db.is_autocommit() {return Err("WRITER_IDENTITY_SNAPSHOT_REQUIRED".into());}
    let database=path(db)?;
    let (saved_generation,saved_installation,saved_path,pid,creation):(i64,String,String,u32,String)=db.query_row(
        "SELECT writer_generation,installation_id,database_path,pid,creation_time FROM native_writer_identity_v1 WHERE tenant_id=?1 AND domain_id=?2",
        params![tenant,domain],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).map_err(|_|"WRITER_IDENTITY_REQUIRED")?;
    let creation_time=creation.parse::<u64>().map_err(|_|"WRITER_IDENTITY_REQUIRED")?;
    if saved_generation!=generation || saved_installation!=installation || std::path::Path::new(&saved_path)!=database || pid==0 || creation_time==0 {
        return Err("WRITER_IDENTITY_SCOPE".into());
    }
    READONLY.with(|slot| {let mut slot=slot.borrow_mut();if slot.is_some(){return Err("WRITER_IDENTITY_NESTED_SCOPE".to_owned());}
        *slot=Some(Binding{tenant:tenant.into(),domain:domain.into(),generation,path:database,identity:Identity{pid,creation_time}});Ok(())})?;
    let _restore=Restore;operation()
}

pub(crate) fn expected(db:&Connection,tenant:&str,domain:&str,generation:i64)->Result<Identity> {
    READONLY.with(|slot| {
        if let Some(binding)=slot.borrow().as_ref() {
            if binding.tenant!=tenant || binding.domain!=domain || binding.generation!=generation || binding.path!=path(db)? {return Err("WRITER_IDENTITY_SCOPE".into());}
            Ok(binding.identity.clone())
        } else {own()}
    })
}

#[cfg(all(test,windows))]
#[path="../tests/native_process_identity_boundary.rs"]
mod native_process_identity_tests;
