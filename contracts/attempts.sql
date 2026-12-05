CREATE TABLE IF NOT EXISTS recovery_bindings(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,recovery_id TEXT NOT NULL,action_id TEXT NOT NULL,
 obligation_id TEXT NOT NULL,owner TEXT NOT NULL,allocation_id TEXT NOT NULL,query_task_id TEXT NOT NULL,query_request_id TEXT NOT NULL,
 revision INTEGER NOT NULL,expires_at TEXT NOT NULL,body BLOB NOT NULL,fenced INTEGER NOT NULL DEFAULT 0 CHECK(fenced IN(0,1)),
 PRIMARY KEY(tenant_id,domain_id,recovery_id),FOREIGN KEY(tenant_id,domain_id,action_id) REFERENCES actions,
 FOREIGN KEY(tenant_id,domain_id,obligation_id) REFERENCES obligations,FOREIGN KEY(tenant_id,domain_id,allocation_id) REFERENCES allocations);
CREATE TABLE IF NOT EXISTS recovery_query_tasks(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,task_id TEXT NOT NULL,recovery_id TEXT NOT NULL,query_request_id TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN('PREPARED','ADMITTED','TERMINAL','UNKNOWN')),reservation_id TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,task_id),UNIQUE(tenant_id,domain_id,recovery_id,query_request_id),
 FOREIGN KEY(tenant_id,domain_id,recovery_id) REFERENCES recovery_bindings,FOREIGN KEY(tenant_id,domain_id,reservation_id) REFERENCES reservations);
CREATE UNIQUE INDEX IF NOT EXISTS one_active_query ON recovery_query_tasks(tenant_id,domain_id,recovery_id) WHERE state IN('PREPARED','ADMITTED','UNKNOWN');
CREATE TABLE IF NOT EXISTS attempts(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,attempt_id TEXT NOT NULL,action_id TEXT NOT NULL,
 purpose TEXT NOT NULL CHECK(purpose IN('EXECUTE','QUERY')),binding_id TEXT NOT NULL,revision INTEGER NOT NULL,
 mapped_digest TEXT NOT NULL,mapped_body BLOB NOT NULL,send_grant BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,attempt_id),FOREIGN KEY(tenant_id,domain_id,action_id) REFERENCES actions);
CREATE UNIQUE INDEX IF NOT EXISTS one_initial_execute ON attempts(tenant_id,domain_id,action_id) WHERE purpose='EXECUTE';
CREATE TABLE IF NOT EXISTS query_attempt_tasks(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,attempt_id TEXT NOT NULL,task_id TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,attempt_id),UNIQUE(tenant_id,domain_id,task_id),
 FOREIGN KEY(tenant_id,domain_id,attempt_id) REFERENCES attempts,FOREIGN KEY(tenant_id,domain_id,task_id) REFERENCES recovery_query_tasks);
CREATE TABLE IF NOT EXISTS recovery_poll_windows(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,recovery_id TEXT NOT NULL,next_poll_ms INTEGER NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,recovery_id),FOREIGN KEY(tenant_id,domain_id,recovery_id) REFERENCES recovery_bindings);
-- Earlier draft admitted at most one QUERY per binding; preserve that original association.
INSERT OR IGNORE INTO query_attempt_tasks SELECT a.tenant_id,a.domain_id,a.attempt_id,r.query_task_id FROM attempts a JOIN recovery_bindings r ON r.tenant_id=a.tenant_id AND r.domain_id=a.domain_id AND r.recovery_id=a.binding_id WHERE a.purpose='QUERY';
