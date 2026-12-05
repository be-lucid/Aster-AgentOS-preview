CREATE TABLE IF NOT EXISTS runtime_artifact_work(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,artifact_id TEXT NOT NULL,work_id TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,artifact_id),FOREIGN KEY(tenant_id,domain_id,artifact_id) REFERENCES artifacts,FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items);
CREATE TABLE IF NOT EXISTS runtime_wait_heads(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,reference_id TEXT NOT NULL,wait_id TEXT NOT NULL,generation INTEGER NOT NULL,
 revision INTEGER NOT NULL CHECK(revision>=0),PRIMARY KEY(tenant_id,domain_id,reference_id),UNIQUE(tenant_id,domain_id,wait_id,generation),FOREIGN KEY(tenant_id,domain_id,wait_id,generation) REFERENCES waits);
CREATE UNIQUE INDEX IF NOT EXISTS runtime_callback_identity ON callback_bindings(tenant_id,domain_id,source_binding,wait_id,generation,condition_version);
CREATE TABLE IF NOT EXISTS runtime_contexts(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,manifest_id TEXT NOT NULL,work_id TEXT NOT NULL,contract_revision INTEGER NOT NULL,digest TEXT NOT NULL,body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,manifest_id),FOREIGN KEY(tenant_id,domain_id,work_id,contract_revision) REFERENCES work_contracts);
CREATE TABLE IF NOT EXISTS runtime_run_heads(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,binding_id TEXT NOT NULL,source_revision INTEGER NOT NULL,
 observation TEXT NOT NULL,result TEXT NOT NULL,slot_state TEXT NOT NULL CHECK(slot_state IN('HELD','RELEASED','UNKNOWN')),body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,binding_id),FOREIGN KEY(tenant_id,domain_id,binding_id) REFERENCES run_bindings);
CREATE TABLE IF NOT EXISTS runtime_occurrence_maps(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,map_id TEXT NOT NULL,binding_id TEXT NOT NULL,digest TEXT NOT NULL,body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,map_id),FOREIGN KEY(tenant_id,domain_id,binding_id) REFERENCES run_bindings);
CREATE TRIGGER IF NOT EXISTS runtime_contexts_no_update BEFORE UPDATE ON runtime_contexts BEGIN SELECT RAISE(ABORT,'immutable context'); END;
CREATE TRIGGER IF NOT EXISTS runtime_contexts_no_delete BEFORE DELETE ON runtime_contexts BEGIN SELECT RAISE(ABORT,'immutable context'); END;
CREATE TRIGGER IF NOT EXISTS runtime_maps_no_update BEFORE UPDATE ON runtime_occurrence_maps BEGIN SELECT RAISE(ABORT,'immutable occurrence map'); END;
CREATE TRIGGER IF NOT EXISTS runtime_maps_no_delete BEFORE DELETE ON runtime_occurrence_maps BEGIN SELECT RAISE(ABORT,'immutable occurrence map'); END;
CREATE TRIGGER IF NOT EXISTS runtime_artifact_identity BEFORE UPDATE ON artifacts WHEN NEW.digest<>OLD.digest OR NEW.bytes<>OLD.bytes OR NEW.media_type<>OLD.media_type OR NEW.storage_version<>OLD.storage_version OR NEW.owner_id<>OLD.owner_id OR NEW.purpose<>OLD.purpose BEGIN SELECT RAISE(ABORT,'immutable artifact identity'); END;
CREATE TABLE IF NOT EXISTS runtime_launches(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,dispatch_id TEXT NOT NULL,binding_id TEXT NOT NULL,
 logical_client_id TEXT NOT NULL,fingerprint TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN('INTENT','RUNNING','EXITED','START_UNKNOWN')),body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,dispatch_id),UNIQUE(tenant_id,domain_id,binding_id),FOREIGN KEY(tenant_id,domain_id,binding_id) REFERENCES run_bindings);
CREATE TABLE IF NOT EXISTS runtime_native_operations(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,operation_id TEXT NOT NULL,binding_id TEXT NOT NULL,
 native_call_id TEXT NOT NULL,kind TEXT NOT NULL CHECK(kind IN('READ','SEARCH','MODEL','REPORT')),fingerprint TEXT NOT NULL,request_body BLOB NOT NULL,
 reservation_id TEXT,state TEXT NOT NULL CHECK(state IN('STARTED','DONE','UNKNOWN')),result_body BLOB,
 PRIMARY KEY(tenant_id,domain_id,operation_id),UNIQUE(tenant_id,domain_id,binding_id,native_call_id),FOREIGN KEY(tenant_id,domain_id,binding_id) REFERENCES run_bindings,
 FOREIGN KEY(tenant_id,domain_id,reservation_id) REFERENCES reservations);
CREATE TABLE IF NOT EXISTS runtime_events(seq INTEGER PRIMARY KEY AUTOINCREMENT,tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,
 logical_client_id TEXT NOT NULL,kind TEXT NOT NULL,reference_id TEXT NOT NULL,fingerprint TEXT NOT NULL,body BLOB NOT NULL);
CREATE TRIGGER IF NOT EXISTS runtime_events_no_update BEFORE UPDATE ON runtime_events BEGIN SELECT RAISE(ABORT,'immutable runtime event'); END;
CREATE TRIGGER IF NOT EXISTS runtime_events_no_delete BEFORE DELETE ON runtime_events BEGIN SELECT RAISE(ABORT,'immutable runtime event'); END;
