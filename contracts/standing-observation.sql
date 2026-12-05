CREATE TABLE IF NOT EXISTS standing_source_streams(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, stream_id TEXT NOT NULL,
    source_id TEXT NOT NULL, resource_id TEXT NOT NULL,
    seen_through INTEGER NOT NULL DEFAULT 0 CHECK(seen_through>=0),
    dispute_id TEXT,
    PRIMARY KEY(tenant_id,domain_id,stream_id),
    UNIQUE(tenant_id,domain_id,source_id,resource_id),
    FOREIGN KEY(tenant_id,domain_id) REFERENCES domain_state,
    FOREIGN KEY(tenant_id,domain_id,stream_id,dispute_id) REFERENCES standing_observations
);
CREATE TABLE IF NOT EXISTS standing_source_ranges(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, stream_id TEXT NOT NULL,
    first_seq INTEGER NOT NULL CHECK(first_seq>0),
    last_seq INTEGER NOT NULL CHECK(last_seq>=first_seq),
    PRIMARY KEY(tenant_id,domain_id,stream_id,first_seq),
    UNIQUE(tenant_id,domain_id,stream_id,last_seq),
    FOREIGN KEY(tenant_id,domain_id,stream_id) REFERENCES standing_source_streams
);
CREATE TABLE IF NOT EXISTS standing_observations(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, stream_id TEXT NOT NULL,
    observation_id TEXT NOT NULL, source_seq INTEGER NOT NULL CHECK(source_seq>0),
    event_id TEXT NOT NULL, source_version INTEGER NOT NULL CHECK(source_version>0),
    effective_at TEXT NOT NULL, expires_at TEXT NOT NULL CHECK(expires_at>effective_at),
    content_digest TEXT NOT NULL CHECK(length(content_digest)=64),
    on_hand INTEGER NOT NULL CHECK(on_hand>=0),
    adopted_at TEXT NOT NULL, adoption_seq INTEGER NOT NULL CHECK(adoption_seq>0),
    witness_id TEXT NOT NULL, conflicts_with TEXT,
    PRIMARY KEY(tenant_id,domain_id,stream_id,observation_id),
    UNIQUE(tenant_id,domain_id,adoption_seq),
    FOREIGN KEY(tenant_id,domain_id,stream_id) REFERENCES standing_source_streams,
    FOREIGN KEY(tenant_id,domain_id,stream_id,conflicts_with) REFERENCES standing_observations
);
CREATE INDEX IF NOT EXISTS standing_observation_event
    ON standing_observations(tenant_id,domain_id,stream_id,event_id,adoption_seq);
CREATE INDEX IF NOT EXISTS standing_observation_seq
    ON standing_observations(tenant_id,domain_id,stream_id,source_seq,adoption_seq);
CREATE INDEX IF NOT EXISTS standing_observation_version
    ON standing_observations(tenant_id,domain_id,stream_id,source_version DESC,source_seq);
CREATE TRIGGER IF NOT EXISTS standing_observations_no_update BEFORE UPDATE ON standing_observations
    BEGIN SELECT RAISE(ABORT,'immutable standing observation'); END;
CREATE TRIGGER IF NOT EXISTS standing_observations_no_delete BEFORE DELETE ON standing_observations
    BEGIN SELECT RAISE(ABORT,'immutable standing observation'); END;
CREATE TABLE IF NOT EXISTS standing_observation_changes(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, stream_id TEXT NOT NULL,
    observation_id TEXT NOT NULL, lineage_id TEXT NOT NULL, predecessor_id TEXT NOT NULL,
    anchor_id TEXT, kind TEXT NOT NULL CHECK(kind IN('CORRECTION','WITHDRAWAL')),
    PRIMARY KEY(tenant_id,domain_id,stream_id,observation_id),
    UNIQUE(tenant_id,domain_id,stream_id,predecessor_id),
    FOREIGN KEY(tenant_id,domain_id,stream_id,observation_id) REFERENCES standing_observations,
    FOREIGN KEY(tenant_id,domain_id,stream_id,predecessor_id) REFERENCES standing_observations
);
CREATE TABLE IF NOT EXISTS standing_observation_change_receipts(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, stream_id TEXT NOT NULL,
    observation_id TEXT NOT NULL, body BLOB NOT NULL,
    PRIMARY KEY(tenant_id,domain_id,stream_id,observation_id),
    FOREIGN KEY(tenant_id,domain_id,stream_id,observation_id) REFERENCES standing_observations
);
CREATE TABLE IF NOT EXISTS standing_dispute_resolutions(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, stream_id TEXT NOT NULL,
    dispute_id TEXT NOT NULL, resolution_id TEXT NOT NULL,
    PRIMARY KEY(tenant_id,domain_id,stream_id,dispute_id),
    FOREIGN KEY(tenant_id,domain_id,stream_id,resolution_id) REFERENCES standing_observations
);
CREATE VIEW IF NOT EXISTS standing_live_observations AS
    SELECT o.*,coalesce(c.lineage_id,o.observation_id) AS lineage_id,c.anchor_id,
        coalesce(c.kind,'SAMPLE') AS kind
    FROM standing_observations o LEFT JOIN standing_observation_changes c
    USING(tenant_id,domain_id,stream_id,observation_id)
    WHERE o.conflicts_with IS NULL AND NOT EXISTS(SELECT 1 FROM standing_observation_changes x
      WHERE x.tenant_id=o.tenant_id AND x.domain_id=o.domain_id AND x.stream_id=o.stream_id
        AND x.predecessor_id=o.observation_id);
CREATE TABLE IF NOT EXISTS standing_risk_inventory(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, work_id TEXT NOT NULL,
    event_id TEXT NOT NULL, stream_id TEXT NOT NULL, observation_id TEXT NOT NULL,
    PRIMARY KEY(tenant_id,domain_id,work_id,event_id),
    FOREIGN KEY(tenant_id,domain_id,stream_id,observation_id) REFERENCES standing_observations
);
CREATE INDEX IF NOT EXISTS standing_risk_observation
    ON standing_risk_inventory(tenant_id,domain_id,stream_id,observation_id,work_id);
CREATE TABLE IF NOT EXISTS standing_basis_reviews(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, work_id TEXT NOT NULL,
    change_id TEXT NOT NULL, original_observation TEXT NOT NULL,
    owner_id TEXT NOT NULL, reason TEXT NOT NULL, recorded_at TEXT NOT NULL,
    PRIMARY KEY(tenant_id,domain_id,work_id,change_id,original_observation)
);
