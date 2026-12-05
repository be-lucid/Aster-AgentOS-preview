CREATE TABLE IF NOT EXISTS recovery_incidents(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,incident_id TEXT NOT NULL,owner TEXT NOT NULL,revision INTEGER NOT NULL,
 source_scope TEXT NOT NULL,time_window BLOB NOT NULL,body BLOB NOT NULL,PRIMARY KEY(tenant_id,domain_id,incident_id));
CREATE TABLE IF NOT EXISTS incident_recovery_bindings(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,recovery_id TEXT NOT NULL,incident_id TEXT NOT NULL,owner TEXT NOT NULL,
 allocation_id TEXT NOT NULL,reservation_id TEXT NOT NULL,expires_at TEXT NOT NULL,body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,recovery_id),UNIQUE(tenant_id,domain_id,incident_id),FOREIGN KEY(tenant_id,domain_id,incident_id) REFERENCES recovery_incidents,
 FOREIGN KEY(tenant_id,domain_id,allocation_id) REFERENCES allocations,FOREIGN KEY(tenant_id,domain_id,reservation_id) REFERENCES reservations);
CREATE TABLE IF NOT EXISTS incident_query_attempts(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,attempt_id TEXT NOT NULL,incident_id TEXT NOT NULL,recovery_id TEXT NOT NULL,
 purpose TEXT NOT NULL CHECK(purpose='QUERY'),mapped_digest TEXT NOT NULL,mapped_body BLOB NOT NULL,send_grant BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,attempt_id),UNIQUE(tenant_id,domain_id,recovery_id),FOREIGN KEY(tenant_id,domain_id,incident_id) REFERENCES recovery_incidents,
 FOREIGN KEY(tenant_id,domain_id,recovery_id) REFERENCES incident_recovery_bindings);
CREATE TABLE IF NOT EXISTS incident_reconciliations(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,reconciliation_id TEXT NOT NULL,incident_id TEXT NOT NULL,body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,reconciliation_id),FOREIGN KEY(tenant_id,domain_id,incident_id) REFERENCES recovery_incidents);
CREATE TABLE IF NOT EXISTS attempt_identities(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,attempt_id TEXT NOT NULL,
 subject_kind TEXT NOT NULL CHECK(subject_kind IN('ACTION','INCIDENT')),PRIMARY KEY(tenant_id,domain_id,attempt_id));
CREATE TRIGGER IF NOT EXISTS incidents_no_delete BEFORE DELETE ON recovery_incidents BEGIN SELECT RAISE(ABORT,'immutable incident'); END;
CREATE TRIGGER IF NOT EXISTS reconciliations_no_delete BEFORE DELETE ON incident_reconciliations BEGIN SELECT RAISE(ABORT,'immutable reconciliation'); END;
CREATE TRIGGER IF NOT EXISTS reconciliations_no_update BEFORE UPDATE ON incident_reconciliations BEGIN SELECT RAISE(ABORT,'immutable reconciliation'); END;
CREATE TABLE IF NOT EXISTS incident_imports(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,source_account TEXT NOT NULL,business_key TEXT NOT NULL,
 incident_id TEXT NOT NULL,identity_ref TEXT NOT NULL,identity_digest BLOB NOT NULL,allocation_id TEXT NOT NULL,
 amount INTEGER NOT NULL CHECK(amount>=0),body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,source_account,business_key),
 FOREIGN KEY(tenant_id,domain_id,incident_id) REFERENCES recovery_incidents,
 FOREIGN KEY(tenant_id,domain_id,allocation_id) REFERENCES allocations);
CREATE TRIGGER IF NOT EXISTS incident_imports_no_update BEFORE UPDATE ON incident_imports BEGIN SELECT RAISE(ABORT,'immutable recovered claim'); END;
CREATE TRIGGER IF NOT EXISTS incident_imports_no_delete BEFORE DELETE ON incident_imports BEGIN SELECT RAISE(ABORT,'immutable recovered claim'); END;
