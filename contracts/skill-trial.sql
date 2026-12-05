CREATE TABLE IF NOT EXISTS risk_skill_work (
    tenant_id TEXT NOT NULL,
    domain_id TEXT NOT NULL,
    work_id TEXT NOT NULL,
    body BLOB NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, work_id),
    FOREIGN KEY (tenant_id, domain_id, work_id) REFERENCES work_items
);

CREATE TABLE IF NOT EXISTS risk_skill_adoptions (
    tenant_id TEXT NOT NULL,
    domain_id TEXT NOT NULL,
    work_id TEXT NOT NULL,
    binding_id TEXT NOT NULL,
    body BLOB NOT NULL,
    dispatch_id TEXT,
    operation_id TEXT,
    PRIMARY KEY (tenant_id, domain_id, work_id),
    UNIQUE (tenant_id, domain_id, dispatch_id),
    UNIQUE (tenant_id, domain_id, operation_id),
    FOREIGN KEY (tenant_id, domain_id, work_id) REFERENCES risk_skill_work,
    FOREIGN KEY (tenant_id, domain_id, binding_id) REFERENCES run_bindings,
    FOREIGN KEY (tenant_id, domain_id, operation_id) REFERENCES runtime_native_operations
);

CREATE TABLE IF NOT EXISTS risk_skill_release_heads (
    tenant_id TEXT NOT NULL,
    domain_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    body BLOB NOT NULL,
    PRIMARY KEY (tenant_id, domain_id)
);

CREATE TABLE IF NOT EXISTS risk_skill_binding_adoptions (
    tenant_id TEXT NOT NULL,
    domain_id TEXT NOT NULL,
    work_id TEXT NOT NULL,
    binding_id TEXT NOT NULL,
    round_id TEXT NOT NULL,
    release_revision INTEGER NOT NULL,
    output_id TEXT NOT NULL,
    body BLOB NOT NULL,
    dispatch_id TEXT,
    operation_id TEXT,
    PRIMARY KEY (tenant_id, domain_id, binding_id),
    UNIQUE (tenant_id, domain_id, work_id, round_id),
    UNIQUE (tenant_id, domain_id, work_id, release_revision),
    UNIQUE (tenant_id, domain_id, output_id),
    UNIQUE (tenant_id, domain_id, dispatch_id),
    UNIQUE (tenant_id, domain_id, operation_id),
    FOREIGN KEY (tenant_id, domain_id, work_id) REFERENCES risk_skill_work,
    FOREIGN KEY (tenant_id, domain_id, binding_id) REFERENCES run_bindings,
    FOREIGN KEY (tenant_id, domain_id, operation_id) REFERENCES runtime_native_operations
);

INSERT INTO risk_skill_binding_adoptions
SELECT tenant_id,domain_id,work_id,binding_id,json_extract(body,'$.basis.round'),
       coalesce(CAST(json_extract(body,'$.releaseRevision') AS INTEGER),0),
       json_extract(body,'$.skillOutputRef.objectId'),body,dispatch_id,operation_id
FROM risk_skill_adoptions WHERE true
ON CONFLICT (tenant_id, domain_id, binding_id) DO NOTHING;

CREATE TABLE IF NOT EXISTS risk_skill_release_history (
    tenant_id TEXT NOT NULL,
    domain_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    body BLOB NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, revision)
);

CREATE TABLE IF NOT EXISTS risk_asset_group_models (
    tenant_id TEXT NOT NULL,
    domain_id TEXT NOT NULL,
    read_binding_id TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, read_binding_id),
    UNIQUE (tenant_id, domain_id, operation_id),
    FOREIGN KEY (tenant_id, domain_id, read_binding_id) REFERENCES risk_skill_binding_adoptions,
    FOREIGN KEY (tenant_id, domain_id, operation_id) REFERENCES runtime_native_operations
);

CREATE TABLE IF NOT EXISTS risk_asset_group_cuts (
    tenant_id TEXT NOT NULL,
    domain_id TEXT NOT NULL,
    binding_id TEXT NOT NULL,
    work_id TEXT NOT NULL,
    causal_seq INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, binding_id),
    FOREIGN KEY (tenant_id, domain_id, binding_id) REFERENCES risk_skill_binding_adoptions
);

CREATE TABLE IF NOT EXISTS risk_asset_group_release_history (
    tenant_id TEXT NOT NULL,
    domain_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    body BLOB NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, revision)
);

CREATE TABLE IF NOT EXISTS standing_asset_waits (
    tenant_id TEXT NOT NULL,
    domain_id TEXT NOT NULL,
    work_id TEXT NOT NULL,
    wait_id TEXT NOT NULL,
    deadline TEXT NOT NULL,
    body BLOB NOT NULL,
    consumed_seq INTEGER,
    binding_id TEXT,
    PRIMARY KEY (tenant_id, domain_id, work_id),
    UNIQUE (tenant_id, domain_id, wait_id),
    FOREIGN KEY (tenant_id, domain_id, work_id) REFERENCES work_items,
    FOREIGN KEY (tenant_id, domain_id, binding_id) REFERENCES risk_skill_binding_adoptions,
    CHECK ((consumed_seq IS NULL) = (binding_id IS NULL))
);

CREATE TABLE IF NOT EXISTS standing_asset_wait_expirations (
    tenant_id TEXT NOT NULL,
    domain_id TEXT NOT NULL,
    wait_id TEXT NOT NULL,
    body BLOB NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, wait_id),
    FOREIGN KEY (tenant_id, domain_id, wait_id) REFERENCES standing_asset_waits (tenant_id, domain_id, wait_id)
);
