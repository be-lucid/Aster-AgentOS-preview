CREATE TABLE IF NOT EXISTS s3_context_epochs(
    tenant TEXT NOT NULL, domain TEXT NOT NULL, work TEXT NOT NULL, epoch INTEGER NOT NULL,
    PRIMARY KEY(tenant,domain,work)
);
CREATE TABLE IF NOT EXISTS s3_context_revocations(
    tenant TEXT NOT NULL, domain TEXT NOT NULL, work TEXT NOT NULL, artifact TEXT NOT NULL, epoch INTEGER NOT NULL,
    PRIMARY KEY(tenant,domain,work,artifact)
);
CREATE TABLE IF NOT EXISTS s3_fenced_bindings(
    tenant TEXT NOT NULL, domain TEXT NOT NULL, work TEXT NOT NULL, binding TEXT NOT NULL, epoch INTEGER NOT NULL,
    PRIMARY KEY(tenant,domain,work,binding)
);
CREATE TABLE IF NOT EXISTS s4_inference_calls(
    tenant TEXT NOT NULL, domain TEXT NOT NULL, work TEXT NOT NULL, slot TEXT NOT NULL,
    dispatch TEXT NOT NULL, body BLOB NOT NULL,
    PRIMARY KEY(tenant,domain,work,slot), UNIQUE(tenant,domain,dispatch)
);
CREATE TABLE IF NOT EXISTS s3_service_cuts(
    tenant TEXT NOT NULL, domain TEXT NOT NULL, work TEXT NOT NULL, epoch INTEGER NOT NULL,
    body BLOB NOT NULL, confirmed INTEGER NOT NULL DEFAULT 0 CHECK(confirmed IN(0,1)),
    PRIMARY KEY(tenant,domain,work,epoch)
);
