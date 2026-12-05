//! Windows configuration read lease, held through a protected B transaction.
use std::{fs::File,path::Path};
type Result<T>=std::result::Result<T,String>;
pub(crate) struct ConfigurationRead {raw:Vec<u8>,digest:String,_file:File}
impl std::fmt::Debug for ConfigurationRead {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
        f.debug_struct("ConfigurationRead").field("bytes",&self.raw.len()).field("digest",&self.digest).finish_non_exhaustive()
    }
}
impl ConfigurationRead {
    pub(crate) fn open(path:&Path)->Result<Self> {
        #[cfg(not(windows))]
        {let _=path;Err("PSP_HOST_CONFIGURATION_LEASE_UNSUPPORTED".into())}
        #[cfg(windows)]
        {
            use std::{io::Read,os::windows::fs::OpenOptionsExt};
            // FILE_SHARE_READ only. An existing writer prevents acquisition;
            // after acquisition both in-place writes and replacement are denied.
            let mut file=std::fs::OpenOptions::new().read(true).share_mode(1).open(path)
                .map_err(|_|"HOST_CONFIGURATION_UNAVAILABLE")?;
            let mut raw=Vec::new();(&mut file).take((crate::protocol::MAX_FRAME+1) as u64).read_to_end(&mut raw)
                .map_err(|_|"HOST_CONFIGURATION_UNAVAILABLE")?;
            if raw.is_empty() || raw.len()>crate::protocol::MAX_FRAME {return Err("HOST_CONFIGURATION_LIMIT".into());}
            let digest=crate::protocol::hash_bytes(&raw);Ok(Self{raw,digest,_file:file})
        }
    }
    pub(crate) fn bytes(&self)->&[u8] {&self.raw}
    pub(crate) fn digest(&self)->&str {&self.digest}
}
#[cfg(all(test,windows))]
mod tests {
    use super::*;
    #[test]
    fn actual_open_handle_denies_writes_until_the_lease_is_dropped() {
        let d=tempfile::tempdir().unwrap();let path=d.path().join("config.json");std::fs::write(&path,b"{\"original\":true}").unwrap();
        let read=ConfigurationRead::open(&path).unwrap();assert_eq!(read.bytes(),b"{\"original\":true}");
        assert_eq!(read.digest(),crate::protocol::hash_bytes(read.bytes()));
        assert!(std::fs::write(&path,b"replacement").is_err());assert_eq!(std::fs::read(&path).unwrap(),read.bytes());
        drop(read);std::fs::write(&path,b"after release").unwrap();
    }
    #[test]
    fn actual_open_handle_denies_rename_and_delete_until_released() {
        let d=tempfile::tempdir().unwrap();let path=d.path().join("config.json");let moved=d.path().join("moved.json");
        std::fs::write(&path,b"{}").unwrap();let read=ConfigurationRead::open(&path).unwrap();
        assert!(std::fs::rename(&path,&moved).is_err());assert!(std::fs::remove_file(&path).is_err());assert!(path.exists());
        drop(read);std::fs::rename(&path,&moved).unwrap();assert!(moved.is_file());
    }
    #[test]
    fn missing_configuration_is_never_created_by_a_read() {
        let d=tempfile::tempdir().unwrap();let path=d.path().join("missing.json");
        assert_eq!(ConfigurationRead::open(&path).unwrap_err(),"HOST_CONFIGURATION_UNAVAILABLE");assert!(!path.exists());
    }
    #[test]
    fn oversized_configuration_is_bounded_and_does_not_leak_its_handle() {
        let d=tempfile::tempdir().unwrap();let path=d.path().join("oversized.json");
        std::fs::write(&path,vec![b' ';crate::protocol::MAX_FRAME+1]).unwrap();
        assert_eq!(ConfigurationRead::open(&path).unwrap_err(),"HOST_CONFIGURATION_LIMIT");std::fs::write(&path,b"{}").unwrap();
    }
    #[test]
    fn empty_configuration_is_refused_without_a_retained_handle() {
        let d=tempfile::tempdir().unwrap();let path=d.path().join("empty.json");std::fs::write(&path,b"").unwrap();
        assert_eq!(ConfigurationRead::open(&path).unwrap_err(),"HOST_CONFIGURATION_LIMIT");std::fs::write(&path,b"{}").unwrap();
    }
}
