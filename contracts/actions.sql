CREATE TABLE IF NOT EXISTS plan_state(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,work_id TEXT NOT NULL,revision INTEGER NOT NULL,body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,work_id,revision),FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items);
CREATE TABLE IF NOT EXISTS run_bindings(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,binding_id TEXT NOT NULL,work_id TEXT NOT NULL,
 revision INTEGER NOT NULL,admission TEXT NOT NULL CHECK(admission IN('PREPARING','ACTIVE','FENCED','RETIRED')),desired_mode TEXT NOT NULL CHECK(desired_mode IN('RUN','QUIESCE','STOP')),
 prepare_dispatch TEXT NOT NULL,activation_dispatch TEXT,environment_ref TEXT,body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,binding_id),UNIQUE(tenant_id,domain_id,prepare_dispatch),UNIQUE(tenant_id,domain_id,activation_dispatch),FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items);
CREATE TABLE IF NOT EXISTS actions(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,action_id TEXT NOT NULL,work_id TEXT NOT NULL,binding_id TEXT NOT NULL,
 revision INTEGER NOT NULL,plan_step TEXT NOT NULL,occurrence TEXT NOT NULL,spec_digest TEXT NOT NULL,body BLOB NOT NULL,
 effect_knowledge TEXT NOT NULL CHECK(effect_knowledge IN('NO_ATTEMPT','POSSIBLE','CONFIRMED','CONFIRMED_ABSENT','PARTIAL','DISPUTED')),
 PRIMARY KEY(tenant_id,domain_id,action_id),UNIQUE(tenant_id,domain_id,work_id,plan_step,occurrence),
 FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items,FOREIGN KEY(tenant_id,domain_id,binding_id) REFERENCES run_bindings);
CREATE TABLE IF NOT EXISTS effect_claims(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,effect_scope TEXT NOT NULL,business_key TEXT NOT NULL,action_id TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,effect_scope,business_key),FOREIGN KEY(tenant_id,domain_id,action_id) REFERENCES actions);
CREATE TABLE IF NOT EXISTS scope_quarantines(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,effect_scope TEXT NOT NULL,incident_id TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,effect_scope));
CREATE TABLE IF NOT EXISTS source_observations(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,observation_id TEXT NOT NULL,digest TEXT NOT NULL,body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,observation_id));
CREATE TRIGGER IF NOT EXISTS observations_no_update BEFORE UPDATE ON source_observations BEGIN SELECT RAISE(ABORT,'immutable observation'); END;
CREATE TRIGGER IF NOT EXISTS observations_no_delete BEFORE DELETE ON source_observations BEGIN SELECT RAISE(ABORT,'immutable observation'); END;
