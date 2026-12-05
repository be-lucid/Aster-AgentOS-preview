PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;PRAGMA foreign_keys=ON;PRAGMA trusted_schema=OFF;
            CREATE TABLE IF NOT EXISTS send_journal(tenant TEXT NOT NULL,domain TEXT NOT NULL,attempt_id TEXT NOT NULL,fingerprint TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state='SEND_STARTED'),PRIMARY KEY(tenant,domain,attempt_id));
            CREATE TABLE IF NOT EXISTS observation_spool(tenant TEXT NOT NULL,domain TEXT NOT NULL,attempt_id TEXT NOT NULL,observation_id TEXT NOT NULL,body BLOB NOT NULL,
            PRIMARY KEY(tenant,domain,attempt_id),UNIQUE(tenant,domain,observation_id),FOREIGN KEY(tenant,domain,attempt_id) REFERENCES send_journal);
CREATE TRIGGER IF NOT EXISTS journal_no_update BEFORE UPDATE ON send_journal BEGIN SELECT RAISE(ABORT,'immutable send opportunity'); END;
CREATE TRIGGER IF NOT EXISTS journal_no_delete BEFORE DELETE ON send_journal BEGIN SELECT RAISE(ABORT,'immutable send opportunity'); END;
CREATE TRIGGER IF NOT EXISTS spool_no_update BEFORE UPDATE ON observation_spool BEGIN SELECT RAISE(ABORT,'immutable observation'); END;
CREATE TRIGGER IF NOT EXISTS spool_no_delete BEFORE DELETE ON observation_spool BEGIN SELECT RAISE(ABORT,'immutable observation'); END;
CREATE TABLE IF NOT EXISTS send_request_bindings(tenant TEXT NOT NULL,domain TEXT NOT NULL,attempt_id TEXT NOT NULL,body BLOB NOT NULL,
 PRIMARY KEY(tenant,domain,attempt_id),FOREIGN KEY(tenant,domain,attempt_id) REFERENCES send_journal);
CREATE TRIGGER IF NOT EXISTS request_bindings_no_update BEFORE UPDATE ON send_request_bindings BEGIN SELECT RAISE(ABORT,'immutable original request binding'); END;
CREATE TRIGGER IF NOT EXISTS request_bindings_no_delete BEFORE DELETE ON send_request_bindings BEGIN SELECT RAISE(ABORT,'immutable original request binding'); END;
CREATE TABLE IF NOT EXISTS observation_auth(
 tenant TEXT NOT NULL,domain TEXT NOT NULL,attempt_id TEXT NOT NULL,tag TEXT NOT NULL,
 PRIMARY KEY(tenant,domain,attempt_id),FOREIGN KEY(tenant,domain,attempt_id) REFERENCES send_journal);
