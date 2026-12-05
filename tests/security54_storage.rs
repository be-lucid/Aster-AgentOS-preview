//! Shared Q and Source must check the SQLite namespace before a ledger is opened.
#![cfg(windows)]
use rusqlite::{Connection, OpenFlags};
use serde_json::json;
use std::{fs, path::Path, process::{Command, Output, Stdio}};

fn config(path: &Path, role: &str) {
    let fixture = json!({
        "issuer": role, "role": role, "tenant": "fixture", "scope": "local",
        "account": "test-account", "secretHex": "11".repeat(32), "credentials": [],
        "counterpart": {"issuer": "counterpart", "installationId": "", "publicKey": "22".repeat(32)}
    });
    fs::write(path, serde_json::to_vec(&fixture).unwrap()).unwrap();
}

fn open_host(database: &Path, configuration: &Path, initialize: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_shared-host"));
    command.arg(database).arg(configuration).stdin(Stdio::null());
    if initialize {
        command.arg("--initialize-dev-shared");
    }
    command.output().unwrap()
}

fn add_fixture_reader(path: &Path, inherit_only: bool) {
    let grant = if inherit_only { "*S-1-5-32-545:(OI)(IO)(R)" } else { "*S-1-5-32-545:(R)" };
    let result = Command::new("C:/Windows/System32/icacls.exe")
        .arg(path).args(["/grant", grant]).output().unwrap();
    assert!(result.status.success(), "{result:?}");
}

fn rejected(result: &Output) {
    assert!(!result.status.success(), "{result:?}");
    assert!(String::from_utf8_lossy(&result.stderr).contains("PRIVATE_STORAGE_REQUIRED"), "{result:?}");
    assert!(result.stdout.is_empty());
}

#[test]
fn c54_shared_hosts_check_child_inheritance_before_initializing_a_ledger() {
    let area = tempfile::tempdir_in(std::env::var_os("AGENTOS_STATE_ROOT").expect("protected state root required")).unwrap();
    for role in ["Q", "SOURCE"] {
        let state = area.path().join(role);
        fs::create_dir(&state).unwrap();
        let settings = area.path().join(format!("{role}.json"));
        config(&settings, role);
        add_fixture_reader(&state, true);
        rejected(&open_host(&state.join("ledger.db"), &settings, true));
        assert_eq!(fs::read_dir(&state).unwrap().count(), 0);
    }
}

#[test]
fn c54_shared_hosts_check_every_restored_sidecar_before_opening_the_original() {
    let area = tempfile::tempdir_in(std::env::var_os("AGENTOS_STATE_ROOT").expect("protected state root required")).unwrap();
    for role in ["Q", "SOURCE"] {
        let state = area.path().join(role);
        fs::create_dir(&state).unwrap();
        let settings = area.path().join(format!("{role}.json"));
        let database = state.join("ledger.db");
        config(&settings, role);
        let initialized = open_host(&database, &settings, true);
        assert!(initialized.status.success(), "{initialized:?}");
        let original = fs::read(&database).unwrap();
        for suffix in ["-wal", "-shm", "-journal"] {
            let sidecar = state.join(format!("ledger.db{suffix}"));
            let sample = b"access-control fixture";
            fs::write(&sidecar, sample).unwrap();
            add_fixture_reader(&sidecar, false);
            rejected(&open_host(&database, &settings, false));
            assert_eq!(fs::read(&database).unwrap(), original);
            assert_eq!(fs::read(&sidecar).unwrap().as_slice(), sample);
            fs::remove_file(sidecar).unwrap();
        }
        let restored = open_host(&database, &settings, false);
        assert!(restored.status.success(), "{restored:?}");
        let db = Connection::open_with_flags(&database, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let row = db.query_row("SELECT role, mode, revision FROM shared_meta WHERE singleton=1", [],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))).unwrap();
        assert_eq!(row, (role.to_owned(), "RECOVERY_ONLY".to_owned(), 1));
    }
}
