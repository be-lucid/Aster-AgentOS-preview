//! Public shared-authority admission and on-disk compatibility contracts.
#![cfg(windows)]
use agentos_kernel::{
    federation_messages::hex,
    protocol::{canonical, hash_bytes},
    shared_authority::{ClaimAuthority, ConditionalSource, SharedConfiguration},
    shared_protocol::{SharedClaim, SharedPin},
};
use ed25519_dalek::SigningKey;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params, types::Value as SqlValue};
use serde_json::json;
use std::{fs, fs::OpenOptions, os::windows::fs::OpenOptionsExt, path::Path};

const COMMON: &str = include_str!("../contracts/federation/shared-common.sql");
const Q: &str = include_str!("../contracts/federation/shared-q.sql");
const SOURCE: &str = include_str!("../contracts/federation/shared-source.sql");
const CLOCK: &str = include_str!("../contracts/federation/shared-clock-millis.sql");
const QUERY: &str = include_str!("../contracts/federation/shared-query.sql");
const NAMES: &str = include_str!("../contracts/federation/shared-invocation-names.sql");

fn config(role: &str) -> SharedConfiguration {
    SharedConfiguration { issuer: role.into(), tenant: "tenant".into(), scope: "scope".into(),
        account: "account".into(), secret: [52; 32] }
}
fn peer() -> SharedPin {
    SharedPin { issuer: "counterpart".into(), installation_id: "b".repeat(32), public_key: "33".repeat(32) }
}
enum Authority { Q(ClaimAuthority), Source(ConditionalSource) }
impl Authority {
    fn pin(&self) -> SharedPin { match self { Self::Q(q) => q.pin(), Self::Source(s) => s.pin() } }
}
fn open(path: &Path, role: &str, cfg: SharedConfiguration, pin: SharedPin, init: bool) -> Result<Authority, String> {
    match role {
        "Q" => ClaimAuthority::open(path, cfg, pin, init).map(Authority::Q),
        "SOURCE" => ConditionalSource::open(path, cfg, pin, init).map(Authority::Source),
        _ => unreachable!(),
    }
}
fn read_only(path: &Path) -> Connection {
    Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap()
}
fn status(path: &Path) -> (String, String, i64) {
    read_only(path).query_row("SELECT version,mode,revision FROM shared_schema,shared_meta", [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap()
}
fn legacy_digest(role: &str) -> String {
    hash_bytes([COMMON, if role == "Q" { Q } else { SOURCE }].concat().as_bytes())
}
fn legacy_reader_digest(path: &Path) -> Option<String> {
    read_only(path).query_row("SELECT ddl_digest FROM shared_schema WHERE version='shared-authority/1'",
        [], |r| r.get(0)).optional().unwrap()
}
fn legacy(path: &Path, role: &str, names: bool, scoped: bool) -> String {
    let db = Connection::open(path).unwrap();
    db.execute_batch(COMMON).unwrap();
    db.execute_batch(if role == "Q" { Q } else { SOURCE }).unwrap();
    db.execute_batch(CLOCK).unwrap();
    let id = agentos_kernel::shared_session::random().unwrap()[..32].to_owned();
    db.execute("INSERT INTO authority_installation VALUES(1,?1)", [&id]).unwrap();
    let public = hex(&SigningKey::from_bytes(&[52; 32]).verifying_key().to_bytes());
    db.execute("INSERT INTO shared_meta VALUES(1,?1,?1,'tenant','scope','account',?2,'SERVING',7)",
        params![role, public]).unwrap();
    db.execute("INSERT INTO shared_schema VALUES('shared-authority/1',?1)", [legacy_digest(role)]).unwrap();
    db.execute("INSERT INTO shared_trust VALUES(?1,?2)", params![if role=="Q" {"SOURCE"} else {"Q"},
        canonical(&json!(peer())).unwrap()]).unwrap();
    db.execute("INSERT INTO shared_clock VALUES(1,5)", []).unwrap();
    db.execute("INSERT INTO shared_clock_millis VALUES(1,5123)", []).unwrap();
    if role == "SOURCE" {
        db.execute_batch(QUERY).unwrap();
        if names { db.execute_batch(NAMES).unwrap(); }
        let owner = "a".repeat(32);
        let spec: SharedClaim = serde_json::from_value(json!({
            "identity":{"tenant":"tenant","businessScope":"scope","sourceAccount":"account",
                "stableBusinessIdentity":{"order":"one"},"authorizedOccurrence":"order"},
            "holderDomain":"alpha","holderInstallation":owner,"holderEpoch":"1","parameters":{},
            "semanticDigest":"9".repeat(64),"actionRef":{"objectId":"action"},"ownerRef":{"objectId":"owner"}
        })).unwrap();
        let key = if scoped { SqlValue::Blob(canonical(&json!(["alpha", owner, "local"])).unwrap()) }
            else { SqlValue::Text("local".into()) };
        db.execute("INSERT INTO shared_gates VALUES('claim',?1,1,'ACTIVE',?2,2)",
            params![spec.identity.key().unwrap(),canonical(&json!(spec)).unwrap()]).unwrap();
        db.execute("INSERT INTO shared_invocations VALUES(?1,'claim','retained','ACCEPTED',?2)",
            params![key,b"original invocation receipt".as_slice()]).unwrap();
        if names && scoped { db.execute("INSERT INTO shared_invocation_names VALUES('claim','local')", []).unwrap(); }
    }
    id
}

#[test]
fn c55_missing_original_and_rejected_credentials_leave_storage_unchanged() {
    for role in ["Q","SOURCE"] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("original.db");
        assert_eq!(open(&path, role, config(role), peer(), false).err().unwrap(), "SHARED_ORIGINAL_DATABASE_REQUIRED");
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
        let original = open(&path, role, config(role), peer(), true).unwrap().pin();
        let before = fs::read(&path).unwrap();
        let mut wrong = config(role);
        wrong.secret = [66; 32];
        let mut other_peer = peer();
        other_peer.installation_id = "d".repeat(32);
        for (cfg, pin) in [(wrong, peer()), (config(role), other_peer)] {
            assert_eq!(open(&path, role, cfg, pin, false).err().unwrap(), "SHARED_SOURCE_IDENTITY_DENIED");
            assert_eq!(fs::read(&path).unwrap(), before);
        }
        assert_eq!(open(&path, role, config(role), peer(), true).err().unwrap(), "DEVELOPMENT_PROFILE_REQUIRES_FRESH_AUTHORITY");
        assert_eq!(status(&path), ("shared-authority/2".into(), "SERVING".into(), 0));
        assert_eq!(open(&path, role, config(role), peer(), false).unwrap().pin().installation_id, original.installation_id);
        assert_eq!(status(&path), ("shared-authority/2".into(), "RECOVERY_ONLY".into(), 1));
    }
}

#[test]
fn c55_retained_leaf_and_persisted_identity_exclude_a_second_writer() {
    for role in ["Q","SOURCE"] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("original.db");
        let active = open(&path, role, config(role), peer(), true).unwrap();
        let restored = root.path().join("private-copy.db");
        fs::copy(&path, &restored).unwrap();
        let before = fs::read(&restored).unwrap();
        assert_eq!(open(&restored, role, config(role), peer(), false).err().unwrap(), "AUTHORITY_INSTALLATION_ALREADY_ACTIVE");
        assert_eq!(fs::read(&restored).unwrap(), before);
        let delete_access = || OpenOptions::new().access_mode(0x10000).share_mode(7).open(&path);
        assert!(delete_access().is_err());
        let id = active.pin().installation_id;
        assert_eq!(read_only(&path).query_row("SELECT installation_id FROM authority_installation", [],
            |r| r.get::<_,String>(0)).unwrap(), id);
        drop(active);
        assert!(delete_access().is_ok());
        assert_eq!(open(&restored, role, config(role), peer(), false).unwrap().pin().installation_id, id);
    }
}

#[test]
fn c55_migrates_both_legacy_layouts_preserving_identity_clock_and_originals() {
    for (role, names, scoped) in [("Q",false,false),("SOURCE",false,false),("SOURCE",true,true)] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("private-legacy.db");
        let id = legacy(&path, role, names, scoped);
        assert_eq!(legacy_reader_digest(&path), Some(legacy_digest(role)));
        let active = open(&path, role, config(role), peer(), false).unwrap();
        assert_eq!(active.pin().installation_id, id);
        if let Authority::Source(source) = &active {
            let owner = "a".repeat(32);
            let answer = source.query_original_for_installation("alpha",&owner,"local").unwrap();
            assert_eq!(answer["sourceProof"]["body"]["claimId"], "claim");
            let (kind, bytes): (String,Vec<u8>) = read_only(&path).query_row(
                "SELECT typeof(invocation_id),body FROM shared_invocations", [],
                |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
            assert_eq!(kind, if scoped {"blob"} else {"text"});
            assert_eq!(bytes, b"original invocation receipt");
        }
        drop(active);
        assert_eq!(status(&path), ("shared-authority/2".into(), "RECOVERY_ONLY".into(), 8));
        let before = fs::read(&path).unwrap();
        assert_eq!(legacy_reader_digest(&path), None);
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(read_only(&path).query_row("SELECT millis FROM shared_clock_millis", [], |r| r.get::<_,i64>(0)).unwrap(), 5123);
        assert_eq!(open(&path, role, config(role), peer(), false).unwrap().pin().installation_id, id);
        assert_eq!(status(&path).2, 9);
    }
}

#[test]
fn c55_incomplete_legacy_scope_index_is_rejected_without_rewriting_the_original() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("incomplete.db");
    legacy(&path,"SOURCE",false,true);
    let before = fs::read(&path).unwrap();
    assert_eq!(open(&path,"SOURCE",config("SOURCE"),peer(),false).err().unwrap(), "SHARED_INVOCATION_DISPUTED");
    assert_eq!(status(&path), ("shared-authority/1".into(), "SERVING".into(), 7));
    assert_eq!(fs::read(&path).unwrap(), before);
}
