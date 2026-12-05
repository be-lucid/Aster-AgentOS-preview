CREATE TABLE IF NOT EXISTS collaboration_wait_dependencies(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, wait_ref TEXT NOT NULL,
    consumer_work TEXT NOT NULL, producer_work TEXT NOT NULL,
    PRIMARY KEY(tenant_id,domain_id,wait_ref,producer_work),
    FOREIGN KEY(tenant_id,domain_id,wait_ref) REFERENCES runtime_wait_heads(tenant_id,domain_id,reference_id),
    FOREIGN KEY(tenant_id,domain_id,producer_work) REFERENCES work_items
);
CREATE INDEX IF NOT EXISTS collaboration_wait_consumer
    ON collaboration_wait_dependencies(tenant_id,domain_id,consumer_work,producer_work);
CREATE TABLE IF NOT EXISTS collaboration_wait_receipts(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, ready_id TEXT NOT NULL,
    body BLOB NOT NULL, PRIMARY KEY(tenant_id,domain_id,ready_id),
    FOREIGN KEY(tenant_id,domain_id,ready_id) REFERENCES ready_items
);
CREATE TRIGGER IF NOT EXISTS collaboration_wait_receipts_no_update BEFORE UPDATE ON collaboration_wait_receipts
    BEGIN SELECT RAISE(ABORT,'immutable Wait receipt'); END;
CREATE TRIGGER IF NOT EXISTS collaboration_wait_receipts_no_delete BEFORE DELETE ON collaboration_wait_receipts
    BEGIN SELECT RAISE(ABORT,'immutable Wait receipt'); END;
CREATE TABLE IF NOT EXISTS collaboration_dependency_attempts(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, attempt_id TEXT NOT NULL, wait_ref TEXT NOT NULL,
    owner_id TEXT NOT NULL, outcome TEXT NOT NULL, body BLOB NOT NULL,
    PRIMARY KEY(tenant_id,domain_id,attempt_id),
    FOREIGN KEY(tenant_id,domain_id,wait_ref) REFERENCES runtime_wait_heads(tenant_id,domain_id,reference_id)
);
CREATE TABLE IF NOT EXISTS collaboration_expert_questions(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, human_work_id TEXT NOT NULL,
    pool_id TEXT NOT NULL CHECK(pool_id='shared-expert'),
    PRIMARY KEY(tenant_id,domain_id,human_work_id),
    FOREIGN KEY(tenant_id,domain_id,human_work_id) REFERENCES human_work_items
);
CREATE TABLE IF NOT EXISTS collaboration_expert_slots(
    tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,pool_id TEXT NOT NULL,
    human_work_id TEXT NOT NULL,claim_revision INTEGER NOT NULL,holder_id TEXT NOT NULL,lease_until TEXT NOT NULL,
    PRIMARY KEY(tenant_id,domain_id,pool_id),UNIQUE(tenant_id,domain_id,human_work_id),
    FOREIGN KEY(tenant_id,domain_id,human_work_id) REFERENCES collaboration_expert_questions,
    FOREIGN KEY(tenant_id,domain_id,human_work_id,claim_revision) REFERENCES human_claims
);
CREATE TABLE IF NOT EXISTS collaboration_expert_exits(
    tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,human_work_id TEXT NOT NULL,claim_revision INTEGER NOT NULL,
    reason TEXT NOT NULL,owner_id TEXT NOT NULL,recorded_at TEXT NOT NULL,
    PRIMARY KEY(tenant_id,domain_id,human_work_id,claim_revision),
    FOREIGN KEY(tenant_id,domain_id,human_work_id,claim_revision) REFERENCES human_claims
);
