CREATE TABLE IF NOT EXISTS joint_capacity_policy (
    tenant_id TEXT NOT NULL,
    domain_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, domain_id),
    FOREIGN KEY (tenant_id, domain_id) REFERENCES domain_state
);

CREATE TABLE IF NOT EXISTS joint_terminal_witnesses (
    tenant_id TEXT NOT NULL,
    domain_id TEXT NOT NULL,
    binding_id TEXT NOT NULL,
    observer_id TEXT NOT NULL,
    observation_id TEXT NOT NULL,
    dispatch_id TEXT,
    manifest_id TEXT,
    PRIMARY KEY (tenant_id, domain_id, binding_id),
    FOREIGN KEY (tenant_id, domain_id, binding_id) REFERENCES run_bindings,
    FOREIGN KEY (tenant_id, domain_id, observer_id, observation_id) REFERENCES run_observations,
    FOREIGN KEY (tenant_id, domain_id, dispatch_id) REFERENCES runtime_launches,
    FOREIGN KEY (tenant_id, domain_id, manifest_id) REFERENCES runtime_contexts
);

CREATE TABLE IF NOT EXISTS joint_context_retirements (
    tenant_id TEXT NOT NULL,
    domain_id TEXT NOT NULL,
    manifest_id TEXT NOT NULL,
    binding_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, manifest_id),
    FOREIGN KEY (tenant_id, domain_id, manifest_id) REFERENCES runtime_contexts,
    FOREIGN KEY (tenant_id, domain_id, binding_id) REFERENCES joint_terminal_witnesses
);

CREATE INDEX IF NOT EXISTS joint_launch_manifest ON runtime_launches (
    tenant_id,domain_id,json_extract(CAST(body AS TEXT),'$.manifest'),state
);

CREATE TABLE IF NOT EXISTS joint_release_controls (
    tenant_id TEXT NOT NULL,
    domain_id TEXT NOT NULL,
    control_id TEXT NOT NULL,
    release_id TEXT NOT NULL,
    protected_revision INTEGER NOT NULL,
    freeze_revision INTEGER NOT NULL,
    causal_seq INTEGER NOT NULL,
    owner_id TEXT NOT NULL,
    escalation_id TEXT NOT NULL,
    review_at TEXT NOT NULL,
    origins BLOB NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, control_id),
    UNIQUE (tenant_id, domain_id, release_id, freeze_revision)
);

CREATE TABLE IF NOT EXISTS joint_release_bindings (
    tenant_id TEXT NOT NULL,
    domain_id TEXT NOT NULL,
    control_id TEXT NOT NULL,
    binding_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, control_id, binding_id),
    FOREIGN KEY (tenant_id, domain_id, control_id) REFERENCES joint_release_controls,
    FOREIGN KEY (tenant_id, domain_id, binding_id) REFERENCES run_bindings
);

CREATE TABLE IF NOT EXISTS joint_release_escalations (
    tenant_id TEXT NOT NULL,
    domain_id TEXT NOT NULL,
    control_id TEXT NOT NULL,
    body BLOB NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, control_id),
    FOREIGN KEY (tenant_id, domain_id, control_id) REFERENCES joint_release_controls
);

CREATE TABLE IF NOT EXISTS joint_release_scans (
    tenant_id TEXT NOT NULL,
    domain_id TEXT NOT NULL,
    control_id TEXT NOT NULL,
    scanned INTEGER NOT NULL,
    total INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, control_id),
    CHECK (scanned >= 0 AND scanned <= total AND total BETWEEN 1 AND 16),
    FOREIGN KEY (tenant_id, domain_id, control_id) REFERENCES joint_release_controls
);

CREATE VIEW IF NOT EXISTS joint_unscanned_contexts AS
    SELECT DISTINCT s.tenant_id,s.domain_id,json_extract(CAST(l.body AS TEXT),'$.manifest') AS manifest_id
    FROM joint_release_scans s JOIN joint_release_bindings b USING(tenant_id,domain_id,control_id)
    JOIN runtime_launches l USING(tenant_id,domain_id,binding_id)
    WHERE s.scanned<s.total;
