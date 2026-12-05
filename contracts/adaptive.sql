-- Installed only by the explicit maintenance operation after a durable backup.
CREATE TABLE adaptive_schema(version TEXT PRIMARY KEY CHECK(version='adapt-1'),ddl_digest TEXT NOT NULL);
CREATE UNIQUE INDEX adaptive_binding_work ON run_bindings(tenant_id,domain_id,work_id,binding_id);
CREATE TABLE adaptive_coordinators(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,work_id TEXT NOT NULL,dimension TEXT NOT NULL CHECK(dimension='office-adapt-1'),
 epoch INTEGER NOT NULL CHECK(epoch>0),binding_id TEXT NOT NULL,binding_revision INTEGER NOT NULL,principal_id TEXT NOT NULL,logical_client_id TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,work_id,dimension),FOREIGN KEY(tenant_id,domain_id,work_id,binding_id) REFERENCES run_bindings(tenant_id,domain_id,work_id,binding_id));
CREATE TABLE adaptive_decisions(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,work_id TEXT NOT NULL,decision_id TEXT NOT NULL,
 epoch INTEGER NOT NULL,binding_id TEXT NOT NULL,digest TEXT NOT NULL,body BLOB NOT NULL,state_body BLOB NOT NULL,body_ref BLOB NOT NULL,admission_digest TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,work_id,decision_id),FOREIGN KEY(tenant_id,domain_id,work_id,binding_id) REFERENCES run_bindings(tenant_id,domain_id,work_id,binding_id));
CREATE TABLE adaptive_steps(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,work_id TEXT NOT NULL,decision_id TEXT NOT NULL,step_id TEXT NOT NULL,
 logical_client_id TEXT NOT NULL,request_id TEXT NOT NULL,fingerprint TEXT NOT NULL,command BLOB NOT NULL,dependencies BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,work_id,decision_id,step_id),UNIQUE(tenant_id,domain_id,logical_client_id,request_id),
 FOREIGN KEY(tenant_id,domain_id,work_id,decision_id) REFERENCES adaptive_decisions);
CREATE TABLE adaptive_step_results(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,work_id TEXT NOT NULL,decision_id TEXT NOT NULL,step_id TEXT NOT NULL,wrapper_fingerprint TEXT NOT NULL,
 result BLOB NOT NULL,PRIMARY KEY(tenant_id,domain_id,work_id,decision_id,step_id),
 FOREIGN KEY(tenant_id,domain_id,work_id,decision_id,step_id) REFERENCES adaptive_steps);
CREATE TABLE adaptive_feedback(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,work_id TEXT NOT NULL,source_id TEXT NOT NULL,event_id TEXT NOT NULL,source_revision INTEGER NOT NULL,
 digest TEXT NOT NULL,subject_id TEXT NOT NULL,received_at TEXT NOT NULL,body BLOB NOT NULL,body_ref BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,work_id,source_id,event_id,source_revision,digest),FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items);
CREATE TABLE adaptive_ingress(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,work_id TEXT NOT NULL,source_id TEXT NOT NULL,event_id TEXT NOT NULL,received_at TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,work_id,source_id,event_id),FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items);
CREATE TABLE adaptive_feedback_heads(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,work_id TEXT NOT NULL,source_id TEXT NOT NULL,subject_id TEXT NOT NULL,
 source_revision INTEGER NOT NULL,event_id TEXT NOT NULL,digest TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN('VALID','DISPUTED','GAP')),
 PRIMARY KEY(tenant_id,domain_id,work_id,source_id,subject_id),FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items);
CREATE TABLE adaptive_counters(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,work_id TEXT NOT NULL,policy_scope TEXT NOT NULL CHECK(policy_scope='office-adapt-1'),
 explored_count INTEGER NOT NULL DEFAULT 0 CHECK(explored_count BETWEEN 0 AND 3),completed_rounds INTEGER NOT NULL DEFAULT 0 CHECK(completed_rounds>=0),
 no_progress_count INTEGER NOT NULL DEFAULT 0 CHECK(no_progress_count>=0),deadline TEXT NOT NULL,revision INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(tenant_id,domain_id,work_id,policy_scope),FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items);
CREATE TABLE adaptive_rounds(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,work_id TEXT NOT NULL,decision_id TEXT NOT NULL,evaluation_id TEXT NOT NULL,gaps BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,work_id,decision_id),UNIQUE(tenant_id,domain_id,evaluation_id),
 FOREIGN KEY(tenant_id,domain_id,work_id,decision_id) REFERENCES adaptive_decisions,FOREIGN KEY(tenant_id,domain_id,evaluation_id) REFERENCES evaluations);
CREATE TABLE adaptive_changes(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,work_id TEXT NOT NULL,change_id TEXT NOT NULL,decision_id TEXT NOT NULL,
 old_binding TEXT NOT NULL,target_digest TEXT NOT NULL,target_manifest BLOB NOT NULL,target_policy TEXT NOT NULL,
 phase TEXT NOT NULL CHECK(phase IN('REQUESTED','QUIESCING','EXIT_CONFIRMED','NEW_BOUND','ACTIVE','BLOCKED')),new_binding TEXT,
 PRIMARY KEY(tenant_id,domain_id,work_id,change_id),
 FOREIGN KEY(tenant_id,domain_id,work_id,decision_id) REFERENCES adaptive_decisions,
 FOREIGN KEY(tenant_id,domain_id,work_id,old_binding) REFERENCES run_bindings(tenant_id,domain_id,work_id,binding_id),
 FOREIGN KEY(tenant_id,domain_id,work_id,new_binding) REFERENCES run_bindings(tenant_id,domain_id,work_id,binding_id));
CREATE UNIQUE INDEX adaptive_one_change ON adaptive_changes(tenant_id,domain_id,old_binding) WHERE phase<>'ACTIVE';
CREATE TABLE adaptive_native_dispatches(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,work_id TEXT NOT NULL,decision_id TEXT NOT NULL,step_id TEXT NOT NULL,operation_id TEXT NOT NULL,claimed INTEGER NOT NULL DEFAULT 0 CHECK(claimed IN(0,1)),
 PRIMARY KEY(tenant_id,domain_id,operation_id),FOREIGN KEY(tenant_id,domain_id,work_id,decision_id,step_id) REFERENCES adaptive_steps,
 FOREIGN KEY(tenant_id,domain_id,operation_id) REFERENCES runtime_native_operations);
