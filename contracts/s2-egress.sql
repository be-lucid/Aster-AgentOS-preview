CREATE TABLE IF NOT EXISTS s2_cut_journal(
    tenant TEXT NOT NULL, domain TEXT NOT NULL, cut_id TEXT NOT NULL, work TEXT NOT NULL,
    epoch INTEGER NOT NULL CHECK(epoch>0), digest TEXT NOT NULL,
    PRIMARY KEY(tenant,domain,cut_id)
);
CREATE TABLE IF NOT EXISTS s2_barriers(
    tenant TEXT NOT NULL, domain TEXT NOT NULL, work TEXT NOT NULL,
    epoch INTEGER NOT NULL CHECK(epoch>0), PRIMARY KEY(tenant,domain,work)
);
