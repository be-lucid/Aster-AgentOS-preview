CREATE TABLE IF NOT EXISTS risk_s1_work (
    tenant_id TEXT NOT NULL,
    domain_id TEXT NOT NULL,
    work_id TEXT NOT NULL,
    body BLOB NOT NULL,
    PRIMARY KEY (tenant_id, domain_id, work_id),
    FOREIGN KEY (tenant_id, domain_id, work_id) REFERENCES work_items
);
