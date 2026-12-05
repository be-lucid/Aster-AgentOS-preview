CREATE TABLE IF NOT EXISTS purchase_s2_work(
    tenant TEXT NOT NULL, domain TEXT NOT NULL, work TEXT NOT NULL,
    upstream TEXT NOT NULL, handoff TEXT NOT NULL, body BLOB NOT NULL,
    PRIMARY KEY(tenant,domain,work), UNIQUE(tenant,domain,work,handoff),
    FOREIGN KEY(tenant,domain,work) REFERENCES work_items
);
CREATE TABLE IF NOT EXISTS s2_outcome_withdrawals(
    tenant TEXT NOT NULL, domain TEXT NOT NULL, work TEXT NOT NULL, digest TEXT NOT NULL,
    PRIMARY KEY(tenant,domain,work,digest), FOREIGN KEY(tenant,domain,work) REFERENCES work_items
);
