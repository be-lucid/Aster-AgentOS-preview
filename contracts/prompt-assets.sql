CREATE TABLE IF NOT EXISTS prompt_asset_grants (
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, grant_id TEXT NOT NULL,
    body BLOB NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, grant_id)
);

CREATE TABLE IF NOT EXISTS prompt_asset_contents (
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, digest TEXT NOT NULL CHECK(length(digest)=64),
    body BLOB NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, digest)
);

CREATE TABLE IF NOT EXISTS prompt_asset_candidates (
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, version_id TEXT NOT NULL,
    content_digest TEXT NOT NULL, work_id TEXT NOT NULL, author TEXT NOT NULL, body BLOB NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, version_id),
    FOREIGN KEY (tenant_id, domain_id, content_digest) REFERENCES prompt_asset_contents,
    FOREIGN KEY (tenant_id, domain_id, work_id) REFERENCES work_items
);

CREATE TABLE IF NOT EXISTS prompt_asset_lineage (
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, version_id TEXT NOT NULL,
    grant_id TEXT NOT NULL, origin_work_id TEXT NOT NULL, material_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, version_id, grant_id),
    FOREIGN KEY (tenant_id, domain_id, version_id) REFERENCES prompt_asset_candidates,
    FOREIGN KEY (tenant_id, domain_id, grant_id) REFERENCES prompt_asset_grants
);

CREATE INDEX IF NOT EXISTS prompt_asset_lineage_source
    ON prompt_asset_lineage(tenant_id, domain_id, origin_work_id, material_id, version_id);

CREATE TABLE IF NOT EXISTS prompt_standing_materials (
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, stream_id TEXT NOT NULL,
    observation_id TEXT NOT NULL, origin_work_id TEXT NOT NULL, material_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, origin_work_id, material_id),
    FOREIGN KEY (tenant_id, domain_id, stream_id, observation_id) REFERENCES standing_observations,
    FOREIGN KEY (tenant_id, domain_id, origin_work_id) REFERENCES work_items
);

CREATE INDEX IF NOT EXISTS prompt_standing_materials_source
    ON prompt_standing_materials(tenant_id, domain_id, stream_id, observation_id);

CREATE TABLE IF NOT EXISTS prompt_evaluation_plans (
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, plan_id TEXT NOT NULL,
    work_id TEXT NOT NULL, version_id TEXT NOT NULL, body BLOB NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, plan_id),
    UNIQUE (tenant_id, domain_id, work_id),
    FOREIGN KEY (tenant_id, domain_id, work_id) REFERENCES work_items,
    FOREIGN KEY (tenant_id, domain_id, version_id) REFERENCES prompt_asset_candidates
);

CREATE TABLE IF NOT EXISTS prompt_evaluation_split_groups (
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, plan_id TEXT NOT NULL,
    axis TEXT NOT NULL, identity TEXT NOT NULL,
    partition TEXT NOT NULL CHECK(partition IN ('DEVELOPMENT','HOLDOUT')),
    PRIMARY KEY (tenant_id, domain_id, axis, identity),
    FOREIGN KEY (tenant_id, domain_id, plan_id) REFERENCES prompt_evaluation_plans
);

CREATE TABLE IF NOT EXISTS prompt_evaluation_results (
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, plan_id TEXT NOT NULL,
    result_digest TEXT NOT NULL, body BLOB NOT NULL, receipt BLOB NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, plan_id),
    FOREIGN KEY (tenant_id, domain_id, plan_id) REFERENCES prompt_evaluation_plans
);

CREATE TABLE IF NOT EXISTS prompt_trial_adoptions (
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, work_id TEXT NOT NULL,
    plan_id TEXT NOT NULL, case_digest TEXT NOT NULL, arm TEXT NOT NULL CHECK(arm IN ('base','candidate')),
    binding_id TEXT NOT NULL, dispatch_id TEXT NOT NULL, input_digest TEXT NOT NULL, body BLOB NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, work_id),
    UNIQUE (tenant_id, domain_id, plan_id, case_digest, arm),
    FOREIGN KEY (tenant_id, domain_id, plan_id) REFERENCES prompt_evaluation_plans,
    FOREIGN KEY (tenant_id, domain_id, binding_id) REFERENCES run_bindings
);

CREATE TABLE IF NOT EXISTS prompt_trial_model_calls (
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, work_id TEXT NOT NULL,
    operation_id TEXT NOT NULL, request_digest TEXT NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, work_id),
    UNIQUE (tenant_id, domain_id, operation_id),
    FOREIGN KEY (tenant_id, domain_id, work_id) REFERENCES prompt_trial_adoptions,
    FOREIGN KEY (tenant_id, domain_id, operation_id) REFERENCES runtime_native_operations
);

CREATE TABLE IF NOT EXISTS prompt_release_heads (
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, release_id TEXT NOT NULL,
    revision INTEGER NOT NULL, state TEXT NOT NULL CHECK(state IN ('ACTIVE','FROZEN')),
    version_id TEXT NOT NULL, body BLOB NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, release_id)
);

CREATE TABLE IF NOT EXISTS prompt_release_history (
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, release_id TEXT NOT NULL,
    revision INTEGER NOT NULL, body BLOB NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, release_id, revision),
    FOREIGN KEY (tenant_id, domain_id, release_id) REFERENCES prompt_release_heads
);

CREATE TABLE IF NOT EXISTS prompt_release_work (
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, work_id TEXT NOT NULL,
    release_id TEXT NOT NULL, contract_digest TEXT NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, work_id),
    FOREIGN KEY (tenant_id, domain_id, work_id) REFERENCES work_items
);

CREATE TABLE IF NOT EXISTS standing_prompt_wait_consumptions (
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, work_id TEXT NOT NULL,
    binding_id TEXT NOT NULL, release_revision INTEGER NOT NULL, asset_set_digest TEXT NOT NULL,
    consumed_seq INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, work_id),
    FOREIGN KEY (tenant_id, domain_id, work_id) REFERENCES prompt_release_work,
    FOREIGN KEY (tenant_id, domain_id, binding_id) REFERENCES run_bindings
);

CREATE TABLE IF NOT EXISTS prompt_release_adoptions (
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, work_id TEXT NOT NULL,
    release_id TEXT NOT NULL, release_revision INTEGER NOT NULL, binding_id TEXT NOT NULL,
    dispatch_id TEXT NOT NULL, body BLOB NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, work_id),
    FOREIGN KEY (tenant_id, domain_id, work_id) REFERENCES prompt_release_work,
    FOREIGN KEY (tenant_id, domain_id, release_id, release_revision) REFERENCES prompt_release_history,
    FOREIGN KEY (tenant_id, domain_id, binding_id) REFERENCES run_bindings
);

CREATE TABLE IF NOT EXISTS prompt_release_model_calls (
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, work_id TEXT NOT NULL,
    operation_id TEXT NOT NULL, request_digest TEXT NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, work_id),
    UNIQUE (tenant_id, domain_id, operation_id),
    FOREIGN KEY (tenant_id, domain_id, work_id) REFERENCES prompt_release_adoptions,
    FOREIGN KEY (tenant_id, domain_id, operation_id) REFERENCES runtime_native_operations
);

-- Preserve the former one-adoption-per-Work ledger. The binding-keyed ledger
-- admits a successor only through the original Work's continuation.
CREATE TABLE IF NOT EXISTS prompt_release_binding_adoptions (
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, work_id TEXT NOT NULL,
    release_id TEXT NOT NULL, release_revision INTEGER NOT NULL, binding_id TEXT NOT NULL,
    dispatch_id TEXT NOT NULL, body BLOB NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, binding_id),
    UNIQUE (tenant_id, domain_id, work_id, release_id, release_revision),
    UNIQUE (tenant_id, domain_id, work_id, dispatch_id),
    FOREIGN KEY (tenant_id, domain_id, work_id) REFERENCES prompt_release_work,
    FOREIGN KEY (tenant_id, domain_id, release_id, release_revision) REFERENCES prompt_release_history,
    FOREIGN KEY (tenant_id, domain_id, binding_id) REFERENCES run_bindings
);

CREATE TABLE IF NOT EXISTS prompt_release_binding_calls (
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, binding_id TEXT NOT NULL,
    operation_id TEXT NOT NULL, request_digest TEXT NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, binding_id),
    UNIQUE (tenant_id, domain_id, operation_id),
    FOREIGN KEY (tenant_id, domain_id, binding_id) REFERENCES prompt_release_binding_adoptions,
    FOREIGN KEY (tenant_id, domain_id, operation_id) REFERENCES runtime_native_operations
);

INSERT INTO prompt_release_binding_adoptions SELECT * FROM prompt_release_adoptions WHERE true
ON CONFLICT(tenant_id,domain_id,binding_id) DO NOTHING;

INSERT INTO prompt_release_binding_calls
    SELECT m.tenant_id,m.domain_id,a.binding_id,m.operation_id,m.request_digest
    FROM prompt_release_model_calls m JOIN prompt_release_adoptions a USING(tenant_id,domain_id,work_id)
    WHERE true ON CONFLICT(tenant_id,domain_id,binding_id) DO NOTHING;
