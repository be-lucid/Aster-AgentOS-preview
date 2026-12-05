//! Cooperative Host exclusion across copied DB paths in this development installation.
//! This does not prove old D senders stopped or qualify a machine-wide C registry.
use fs2::FileExt;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use std::{
    fs::{File, OpenOptions},
    path::Path,
};
pub fn acquire(path: &Path) -> Result<(File, String), String> {
    let mut identity = None;
    if path.exists() && path.metadata().map_err(|e| e.to_string())?.len() > 0 {
        // Inspect before changing journal mode, schema or writer generation of a copy.
        let read = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| e.to_string())?;
        let metadata:bool=read.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='authority_installation')",[],|x|x.get(0)).map_err(|e|e.to_string())?;
        if metadata {
            identity = read
                .query_row(
                    "SELECT installation_id FROM authority_installation WHERE installation_key=1",
                    [],
                    |x| x.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| e.to_string())?;
        }
        if identity.is_none() {
            let domain_table:bool=read.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='domain_state')",[],|x|x.get(0)).map_err(|e|e.to_string())?;
            if domain_table {
                let domains: i64 = read
                    .query_row("SELECT count(*) FROM domain_state", [], |x| x.get(0))
                    .map_err(|e| e.to_string())?;
                if domains > 0 {
                    return Err("OLD_AUTHORITY_IDENTITY_REQUIRED".into());
                }
            }
        }
    }
    let identity = match identity {
        Some(value) => value,
        None => fresh_identity()?,
    };
    let lock = lock_identity(&identity)?;
    Ok((lock, identity))
}

pub(crate) fn fresh_identity() -> Result<String, String> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| e.to_string())?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

// Shared ledgers supply the identity read from their retained business connection.
pub(crate) fn lock_identity(identity: &str) -> Result<File, String> {
    if identity.len() != 32 || !identity.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        return Err("INVALID_AUTHORITY_IDENTITY".into());
    }
    // Fixed development anchor remains the same when the binary or DB is copied.
    // A production installation registry/ACL and legacy Host fencing remain separate gates.
    let root = crate::private_storage::registry()?.join("locks");
    std::fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).read(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(3).custom_flags(0x00200000); // READ|WRITE, no DELETE while the lock handle is held.
    }
    let leaf=root.join(format!("{identity}.lock"));
    if leaf.exists(){crate::private_storage::validate(&leaf)?;}
    let lock = options
        .open(&leaf)
        .map_err(|e| e.to_string())?;
    crate::private_storage::validate(&leaf)?;
    lock.try_lock_exclusive()
        .map_err(|_| "AUTHORITY_INSTALLATION_ALREADY_ACTIVE")?;
    Ok(lock)
}
