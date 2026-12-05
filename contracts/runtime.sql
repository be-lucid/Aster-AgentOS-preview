-- Implemented D4 tables promoted from D1. No D5 input/human/acceptance tables.
CREATE TABLE IF NOT EXISTS principals(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,principal_id TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN('HUMAN','SERVICE')),status TEXT NOT NULL CHECK(status IN('ACTIVE','RETIRED')),
 revision INTEGER NOT NULL CHECK(revision>=0),PRIMARY KEY(tenant_id,domain_id,principal_id),
 FOREIGN KEY(tenant_id,domain_id) REFERENCES domain_state);
CREATE TABLE IF NOT EXISTS artifacts(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,artifact_id TEXT NOT NULL,digest TEXT NOT NULL CHECK(length(digest)=64),
 bytes INTEGER NOT NULL CHECK(bytes>=0),media_type TEXT NOT NULL,storage_version TEXT NOT NULL,purpose TEXT NOT NULL,
 owner_id TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN('STAGING','AVAILABLE','MISSING','REVOKED')),revision INTEGER NOT NULL CHECK(revision>=0),
 PRIMARY KEY(tenant_id,domain_id,artifact_id),UNIQUE(tenant_id,domain_id,artifact_id,storage_version,digest),FOREIGN KEY(tenant_id,domain_id,owner_id) REFERENCES principals);
CREATE TABLE IF NOT EXISTS artifact_access(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,artifact_id TEXT NOT NULL,principal_id TEXT NOT NULL,purpose TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,artifact_id,principal_id,purpose),FOREIGN KEY(tenant_id,domain_id,artifact_id) REFERENCES artifacts,
 FOREIGN KEY(tenant_id,domain_id,principal_id) REFERENCES principals);
CREATE TABLE IF NOT EXISTS run_observations(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,observer_id TEXT NOT NULL,observation_id TEXT NOT NULL,binding_id TEXT NOT NULL,
 source_revision INTEGER NOT NULL CHECK(source_revision>=0),kind TEXT NOT NULL CHECK(kind IN('EXECUTION','RESULT','EXIT')),body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,observer_id,observation_id),FOREIGN KEY(tenant_id,domain_id,binding_id) REFERENCES run_bindings);
CREATE TABLE IF NOT EXISTS native_invocations(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,engine_namespace TEXT NOT NULL,runtime_instance TEXT NOT NULL,native_id TEXT NOT NULL,
 generation INTEGER NOT NULL CHECK(generation>=0),binding_id TEXT NOT NULL,body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,engine_namespace,runtime_instance,native_id,generation),FOREIGN KEY(tenant_id,domain_id,binding_id) REFERENCES run_bindings);
CREATE TABLE IF NOT EXISTS checkpoints(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,checkpoint_id TEXT NOT NULL,binding_id TEXT NOT NULL,artifact_id TEXT NOT NULL,
 engine_format TEXT NOT NULL,engine_build TEXT NOT NULL,last_commit_seq INTEGER NOT NULL CHECK(last_commit_seq>=0),occurrence_manifest BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,checkpoint_id),FOREIGN KEY(tenant_id,domain_id,binding_id) REFERENCES run_bindings,FOREIGN KEY(tenant_id,domain_id,artifact_id) REFERENCES artifacts);
CREATE TABLE IF NOT EXISTS callback_bindings(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,callback_id TEXT NOT NULL,source_binding TEXT NOT NULL,wait_id TEXT NOT NULL,
 generation INTEGER NOT NULL CHECK(generation>=0),condition_version INTEGER NOT NULL CHECK(condition_version>=0),correlation_id TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,callback_id),UNIQUE(tenant_id,domain_id,callback_id,wait_id,generation,condition_version),FOREIGN KEY(tenant_id,domain_id,source_binding) REFERENCES run_bindings);
CREATE TABLE IF NOT EXISTS waits(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,wait_id TEXT NOT NULL,generation INTEGER NOT NULL CHECK(generation>=0),condition_version INTEGER NOT NULL CHECK(condition_version>=0),
 work_id TEXT NOT NULL,correlation_id TEXT NOT NULL,from_cursor INTEGER NOT NULL CHECK(from_cursor>=0),deadline TEXT NOT NULL,owner_id TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN('WAITING','READY','CONSUMED','EXPIRED')),body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,wait_id,generation),UNIQUE(tenant_id,domain_id,wait_id,generation,condition_version),
 FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items,FOREIGN KEY(tenant_id,domain_id,owner_id) REFERENCES principals);
CREATE TABLE IF NOT EXISTS signals(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,signal_id TEXT NOT NULL,callback_id TEXT NOT NULL,wait_id TEXT NOT NULL,generation INTEGER NOT NULL,
 condition_version INTEGER NOT NULL,received_seq INTEGER NOT NULL CHECK(received_seq>=0),digest TEXT NOT NULL CHECK(length(digest)=64),payload_artifact TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,signal_id),UNIQUE(tenant_id,domain_id,signal_id,wait_id,generation,condition_version),
 FOREIGN KEY(tenant_id,domain_id,callback_id,wait_id,generation,condition_version) REFERENCES callback_bindings(tenant_id,domain_id,callback_id,wait_id,generation,condition_version),
 FOREIGN KEY(tenant_id,domain_id,payload_artifact) REFERENCES artifacts);
CREATE TABLE IF NOT EXISTS wait_consumptions(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,wait_id TEXT NOT NULL,generation INTEGER NOT NULL,condition_version INTEGER NOT NULL,
 signal_id TEXT NOT NULL,ready_id TEXT NOT NULL,PRIMARY KEY(tenant_id,domain_id,wait_id,generation),UNIQUE(tenant_id,domain_id,signal_id),
 FOREIGN KEY(tenant_id,domain_id,wait_id,generation,condition_version) REFERENCES waits(tenant_id,domain_id,wait_id,generation,condition_version),
 FOREIGN KEY(tenant_id,domain_id,signal_id,wait_id,generation,condition_version) REFERENCES signals(tenant_id,domain_id,signal_id,wait_id,generation,condition_version));
CREATE TABLE IF NOT EXISTS ready_items(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,ready_id TEXT NOT NULL,work_id TEXT NOT NULL,source_ref TEXT NOT NULL,
 lane TEXT NOT NULL CHECK(lane IN('CONTROL','FACT','RECOVERY','NORMAL')),state TEXT NOT NULL CHECK(state IN('READY','CLAIMED','DONE','BLOCKED')),
 revision INTEGER NOT NULL CHECK(revision>=0),next_at TEXT NOT NULL,body BLOB NOT NULL,PRIMARY KEY(tenant_id,domain_id,ready_id),FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items);
CREATE TRIGGER IF NOT EXISTS runtime_native_invocations_no_update BEFORE UPDATE ON native_invocations BEGIN SELECT RAISE(ABORT,'immutable runtime history'); END;
CREATE TRIGGER IF NOT EXISTS runtime_native_invocations_no_delete BEFORE DELETE ON native_invocations BEGIN SELECT RAISE(ABORT,'immutable runtime history'); END;
CREATE TRIGGER IF NOT EXISTS runtime_run_observations_no_update BEFORE UPDATE ON run_observations BEGIN SELECT RAISE(ABORT,'immutable runtime history'); END;
CREATE TRIGGER IF NOT EXISTS runtime_run_observations_no_delete BEFORE DELETE ON run_observations BEGIN SELECT RAISE(ABORT,'immutable runtime history'); END;
CREATE TRIGGER IF NOT EXISTS runtime_checkpoints_no_update BEFORE UPDATE ON checkpoints BEGIN SELECT RAISE(ABORT,'immutable runtime history'); END;
CREATE TRIGGER IF NOT EXISTS runtime_checkpoints_no_delete BEFORE DELETE ON checkpoints BEGIN SELECT RAISE(ABORT,'immutable runtime history'); END;
CREATE TRIGGER IF NOT EXISTS runtime_callback_bindings_no_update BEFORE UPDATE ON callback_bindings BEGIN SELECT RAISE(ABORT,'immutable runtime history'); END;
CREATE TRIGGER IF NOT EXISTS runtime_callback_bindings_no_delete BEFORE DELETE ON callback_bindings BEGIN SELECT RAISE(ABORT,'immutable runtime history'); END;
CREATE TRIGGER IF NOT EXISTS runtime_signals_no_update BEFORE UPDATE ON signals BEGIN SELECT RAISE(ABORT,'immutable runtime history'); END;
CREATE TRIGGER IF NOT EXISTS runtime_signals_no_delete BEFORE DELETE ON signals BEGIN SELECT RAISE(ABORT,'immutable runtime history'); END;
CREATE TRIGGER IF NOT EXISTS runtime_wait_consumptions_no_update BEFORE UPDATE ON wait_consumptions BEGIN SELECT RAISE(ABORT,'immutable runtime history'); END;
CREATE TRIGGER IF NOT EXISTS runtime_wait_consumptions_no_delete BEFORE DELETE ON wait_consumptions BEGIN SELECT RAISE(ABORT,'immutable runtime history'); END;
