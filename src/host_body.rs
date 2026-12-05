//! Bounded volatile transport assembly. STAGED is never a durable business ACK.
pub(crate) const MAX_BODY: usize = 1024 * 1024;
pub(crate) const CHUNK: usize = 65536;
pub(crate) struct Upload {
    key: String,
    total: usize,
    bytes: Vec<u8>,
}
impl Upload {
    pub(crate) fn append(
        slot: &mut Option<Self>,
        key: String,
        total: usize,
        offset: usize,
        bytes: &[u8],
    ) -> Result<usize, String> {
        if total == 0
            || total > MAX_BODY
            || bytes.is_empty()
            || bytes.len() > CHUNK
            || offset
                .checked_add(bytes.len())
                .is_none_or(|end| end > total)
        {
            return Err("BODY_CHUNK_LIMIT".into());
        }
        if slot.as_ref().is_none_or(|u| u.key != key) {
            if offset != 0 {
                return Err("BODY_UPLOAD_RESTART_REQUIRED".into());
            }
            *slot = Some(Self {
                key,
                total,
                bytes: Vec::with_capacity(total),
            });
        }
        let upload = slot.as_mut().ok_or("BODY_UPLOAD_REQUIRED")?;
        if upload.total != total {
            return Err("BODY_UPLOAD_CONFLICT".into());
        }
        if offset < upload.bytes.len() {
            if upload.bytes.get(offset..offset + bytes.len()) != Some(bytes) {
                return Err("BODY_UPLOAD_CONFLICT".into());
            }
        } else if offset == upload.bytes.len() {
            upload.bytes.extend_from_slice(bytes);
        } else {
            return Err("BODY_CHUNK_GAP".into());
        }
        Ok(upload.bytes.len())
    }
    pub(crate) fn complete(slot: &Option<Self>, key: &str) -> Result<Vec<u8>, String> {
        let upload = slot
            .as_ref()
            .filter(|u| u.key == key)
            .ok_or("BODY_UPLOAD_REQUIRED")?;
        if upload.bytes.len() != upload.total {
            return Err("BODY_UPLOAD_INCOMPLETE".into());
        }
        Ok(upload.bytes.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_duplicate_gap_conflict_and_identity_are_separate() {
        let mut slot = None;
        assert_eq!(
            Upload::append(&mut slot, "a".into(), 6, 0, b"abc").unwrap(),
            3
        );
        assert!(Upload::complete(&slot, "a").is_err());
        assert_eq!(
            Upload::append(&mut slot, "a".into(), 6, 0, b"abc").unwrap(),
            3
        );
        assert!(Upload::append(&mut slot, "a".into(), 6, 0, b"bad").is_err());
        assert!(Upload::append(&mut slot, "a".into(), 6, 4, b"de").is_err());
        assert!(Upload::append(&mut slot, "other".into(), 6, 3, b"def").is_err());
        Upload::append(&mut slot, "a".into(), 6, 3, b"def").unwrap();
        assert_eq!(Upload::complete(&slot, "a").unwrap(), b"abcdef");
        assert!(Upload::complete(&slot, "other").is_err());
    }
    #[test]
    fn full_mebibyte_uses_sixteen_bounded_chunks_and_restart_loses_only_staging() {
        let mut slot = None;
        let bytes = vec![42; MAX_BODY];
        for offset in (0..MAX_BODY).step_by(CHUNK) {
            Upload::append(
                &mut slot,
                "original".into(),
                MAX_BODY,
                offset,
                &bytes[offset..offset + CHUNK],
            )
            .unwrap();
        }
        assert_eq!(Upload::complete(&slot, "original").unwrap(), bytes);
        assert!(Upload::append(&mut slot, "large".into(), MAX_BODY + 1, 0, b"x").is_err());
        assert!(
            Upload::append(
                &mut slot,
                "original".into(),
                MAX_BODY,
                0,
                &vec![0; CHUNK + 1]
            )
            .is_err()
        );
        slot = None;
        assert!(Upload::complete(&slot, "original").is_err());
        assert!(Upload::append(&mut slot, "original".into(), MAX_BODY, CHUNK, b"x").is_err());
    }
}
