//! Explicit, local Windows authority root. Filesystem ACL and reparse checks are
//! performed by private_storage after these purely lexical checks.
use std::path::{Path, PathBuf};

fn local_path(path: &Path) -> Result<String, String> {
    let s = path.to_str().ok_or("INVALID_PATH")?.replace('\\', "/");
    let b = s.as_bytes();
    if b.len() < 4 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'/' || b[3] == b'/' {
        return Err("INVALID_PATH".into());
    }
    for part in s[3..].split('/') {
        if part.is_empty() { continue; }
        let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
        let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL") ||
            ((stem.starts_with("COM") || stem.starts_with("LPT")) && stem.len() == 4 && matches!(stem.as_bytes()[3], b'1'..=b'9'));
        if part == "." || part == ".." || part.ends_with(['.', ' ']) || reserved ||
           part.chars().any(|c| c.is_control() || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|')) {
            return Err("INVALID_PATH".into());
        }
    }
    Ok(s.trim_end_matches('/').to_ascii_lowercase())
}

pub(crate) fn validate_root(path: &Path) -> Result<PathBuf, String> {
    let s=local_path(path)?;
    if s.len() <= 3 { return Err("INVALID_PATH".into()); }
    Ok(path.to_path_buf())
}

pub(crate) fn configured_root() -> Result<PathBuf, String> {
    static ROOT: std::sync::OnceLock<Result<PathBuf, String>> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        let root=std::env::var_os("AGENTOS_STATE_ROOT").ok_or("AGENTOS_STATE_ROOT_REQUIRED")?;
        validate_root(Path::new(&root)).map_err(|_| "AGENTOS_STATE_ROOT_INVALID".into())
    }).clone()
}

pub(crate) fn validate_backup(root: &Path, path: &Path) -> Result<(), String> {
    validate_root(root)?;
    let base=local_path(root)?;
    let target=local_path(path)?;
    if !target.strip_prefix(&base).is_some_and(|tail| tail.starts_with('/') && tail.len() > 1) {
        return Err("INVALID_PATH".into());
    }
    Ok(())
}
