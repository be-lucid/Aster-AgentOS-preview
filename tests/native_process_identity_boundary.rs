//! Append-only writer_identity private API controls; owned fixture processes only.
use super::*;
use std::{fs,io::Write,path::{Path,PathBuf},process::{Child,Command,Stdio}};

const PROBE_SHA:&str="4bd9226365e0494af3f113a772fffe5dc9d920f25914df2427fa4eb1d66fe214";

fn supplied_probe()->PathBuf {
    std::env::current_exe().unwrap().parent().unwrap().join("process-identity-probe.exe")
}
fn copied_probe()->(tempfile::TempDir,PathBuf) {
    let dir=tempfile::tempdir().unwrap();let path=dir.path().join("process-identity-probe.exe");
    fs::copy(supplied_probe(),&path).unwrap();(dir,path)
}
fn ps_creation(pid:u32)->u64 {
    let script=format!("$ErrorActionPreference='Stop';$p=[System.Diagnostics.Process]::GetProcessById({pid});try{{[Console]::Out.Write($p.StartTime.ToUniversalTime().ToFileTimeUtc())}}finally{{$p.Dispose()}}");
    let result=Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        .args(["-NoLogo","-NoProfile","-NonInteractive","-Command",&script]).stdin(Stdio::null()).output().unwrap();
    assert!(result.status.success());String::from_utf8(result.stdout).unwrap().parse().unwrap()
}
struct OwnedChild(Child);
impl OwnedChild {
    fn waiting()->Self {Self(Command::new(supplied_probe()).arg("alive").stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap())}
    fn identity(&self)->serde_json::Value {serde_json::json!({"pid":self.0.id().to_string(),"creationTime":ps_creation(self.0.id()).to_string()})}
    fn exit(&mut self) {drop(self.0.stdin.take());self.0.wait().unwrap();}
}
impl Drop for OwnedChild {fn drop(&mut self){drop(self.0.stdin.take());let _=self.0.kill();let _=self.0.wait();}}

#[test]
fn probe_path_is_fixed_to_actual_executable_directory() {
    assert_eq!(process_probe_path().unwrap(),supplied_probe());
}

#[test]
fn probe_pin_accepts_exact_file_rejects_wrong_hash_and_missing_file() {
    let (_dir,path)=copied_probe();let held=pin_process_probe(&path,PROBE_SHA).unwrap();drop(held);
    assert!(pin_process_probe(&path,&"0".repeat(64)).is_err());
    assert!(pin_process_probe(&path.with_file_name("missing.exe"),PROBE_SHA).is_err());
}

#[test]
fn probe_pin_denies_file_write_rename_and_parent_rename_until_drop() {
    let (dir,path)=copied_probe();let moved=dir.path().with_extension("renamed");
    let held=pin_process_probe(&path,PROBE_SHA).unwrap();
    assert!(fs::OpenOptions::new().write(true).open(&path).is_err());
    assert!(fs::rename(&path,path.with_file_name("renamed.exe")).is_err());
    assert!(fs::rename(dir.path(),&moved).is_err());
    drop(held);
    let mut file=fs::OpenOptions::new().write(true).open(&path).unwrap();file.write_all(b"fixture-after-pin-drop").unwrap();drop(file);
    fs::rename(&path,path.with_file_name("renamed.exe")).unwrap();
}

#[test]
fn probe_own_and_raw_own_match_fixed_ps_independent_self_identity() {
    let pid=std::process::id();let expected=ps_creation(pid);let identity=own().unwrap();
    assert_eq!((identity.pid,identity.creation_time),(pid,expected));
    let bytes=invoke_process_probe(&supplied_probe(),PROBE_SHA,&["own",&pid.to_string()],None).unwrap();
    assert_eq!(bytes,format!("OWN {pid} {expected}\n").into_bytes());
}

#[test]
fn probe_alive_same_identity_positive_wrong_ct_negative_positive() {
    let pid=std::process::id();let ct=ps_creation(pid);let valid=serde_json::json!({"pid":pid.to_string(),"creationTime":ct.to_string()});
    probe_alive(&[valid.clone()]).unwrap();
    assert!(probe_alive(&[serde_json::json!({"pid":pid.to_string(),"creationTime":(ct+1).to_string()})]).is_err());
    probe_alive(&[valid]).unwrap();
    assert!(probe_alive(&[]).is_err());
    assert!(probe_alive(&vec![serde_json::json!({"pid":"1","creationTime":"1"});7]).is_err());
}

#[test]
fn probe_alive_owned_child_exit_rejected_without_new_identity() {
    let mut child=OwnedChild::waiting();let identity=child.identity();probe_alive(&[identity.clone()]).unwrap();
    child.exit();assert!(probe_alive(&[identity]).is_err());
    let own_identity=own().unwrap();probe_alive(&[serde_json::json!({"pid":own_identity.pid.to_string(),"creationTime":own_identity.creation_time.to_string()})]).unwrap();
}
