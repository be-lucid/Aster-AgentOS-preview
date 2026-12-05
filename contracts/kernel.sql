PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS schema_version(version INTEGER PRIMARY KEY CHECK(version=1));
INSERT OR IGNORE INTO schema_version VALUES(1);
CREATE TABLE IF NOT EXISTS domain_state(
 tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, writer_generation INTEGER NOT NULL CHECK(writer_generation>0),
 revision INTEGER NOT NULL CHECK(revision>=0), commit_seq INTEGER NOT NULL CHECK(commit_seq>=0),
 mode TEXT NOT NULL CHECK(mode IN ('SERVING','DRAINING','RECOVERY_ONLY','STORAGE_UNAVAILABLE')),
 PRIMARY KEY(tenant_id,domain_id));
CREATE TABLE IF NOT EXISTS command_results(
 tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, logical_client_id TEXT NOT NULL, request_id TEXT NOT NULL,
 fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64), status TEXT NOT NULL CHECK(status IN ('COMMITTED','REJECTED')),
 commit_seq INTEGER NOT NULL, result_body BLOB NOT NULL, retired INTEGER NOT NULL DEFAULT 0 CHECK(retired IN(0,1)),
 PRIMARY KEY(tenant_id,domain_id,logical_client_id,request_id),
 FOREIGN KEY(tenant_id,domain_id) REFERENCES domain_state);
CREATE TABLE IF NOT EXISTS facts(
 tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, commit_seq INTEGER NOT NULL, event_index INTEGER NOT NULL,
 event_id TEXT NOT NULL, principal TEXT NOT NULL, body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,commit_seq,event_index), UNIQUE(tenant_id,domain_id,event_id),
 FOREIGN KEY(tenant_id,domain_id) REFERENCES domain_state);
CREATE TABLE IF NOT EXISTS outbox(
 tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, message_id TEXT NOT NULL, causal_seq INTEGER NOT NULL,
 destination TEXT NOT NULL, body BLOB NOT NULL, acknowledged INTEGER NOT NULL DEFAULT 0 CHECK(acknowledged IN(0,1)),
 PRIMARY KEY(tenant_id,domain_id,message_id), FOREIGN KEY(tenant_id,domain_id) REFERENCES domain_state);
CREATE INDEX IF NOT EXISTS pending_outbox ON outbox(tenant_id,domain_id,acknowledged,causal_seq);
-- Transaction-local working set, cleared before each new command. Its durable
-- history is the resultingVersions recorded in command_results/facts.
CREATE TABLE IF NOT EXISTS command_version_changes(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,kind TEXT NOT NULL,object_id TEXT NOT NULL,
 component1 TEXT NOT NULL DEFAULT '',component2 TEXT NOT NULL DEFAULT '',revision INTEGER NOT NULL CHECK(revision>=0),
 PRIMARY KEY(tenant_id,domain_id,kind,object_id,component1,component2));
CREATE TABLE IF NOT EXISTS clock_observed(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,watermark_utc TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id),FOREIGN KEY(tenant_id,domain_id) REFERENCES domain_state);
CREATE TRIGGER IF NOT EXISTS facts_no_update BEFORE UPDATE ON facts BEGIN SELECT RAISE(ABORT,'immutable fact'); END;
CREATE TRIGGER IF NOT EXISTS facts_no_delete BEFORE DELETE ON facts BEGIN SELECT RAISE(ABORT,'immutable fact'); END;
