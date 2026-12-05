CREATE TABLE IF NOT EXISTS standing_mandates(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, mandate_id TEXT NOT NULL,
    resource_id TEXT NOT NULL, budget_id TEXT NOT NULL, head_revision INTEGER NOT NULL CHECK(head_revision>0),
    authority_floor INTEGER NOT NULL CHECK(authority_floor>=0),
    PRIMARY KEY(tenant_id,domain_id,mandate_id),
    UNIQUE(tenant_id,domain_id,resource_id), UNIQUE(tenant_id,domain_id,budget_id),
    FOREIGN KEY(tenant_id,domain_id) REFERENCES domain_state
);
CREATE TABLE IF NOT EXISTS standing_authority_heads(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, mandate_id TEXT NOT NULL, issuer TEXT NOT NULL,
    trust_pin TEXT NOT NULL, contiguous INTEGER NOT NULL, observed INTEGER NOT NULL,
    PRIMARY KEY(tenant_id,domain_id,mandate_id), FOREIGN KEY(tenant_id,domain_id) REFERENCES domain_state
);
CREATE TABLE IF NOT EXISTS standing_authority_decisions(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, mandate_id TEXT NOT NULL, sequence INTEGER NOT NULL,
    decision_id TEXT NOT NULL, effect TEXT NOT NULL CHECK(effect IN('ALLOW','DENY')), not_after TEXT NOT NULL,
    digest TEXT NOT NULL, body BLOB NOT NULL, receipt BLOB NOT NULL,
    PRIMARY KEY(tenant_id,domain_id,mandate_id,sequence), UNIQUE(tenant_id,domain_id,mandate_id,decision_id),
    FOREIGN KEY(tenant_id,domain_id) REFERENCES domain_state
);
CREATE TABLE IF NOT EXISTS standing_mandate_versions(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, mandate_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision>0), effective_slot INTEGER NOT NULL CHECK(effective_slot>=0),
    issuer TEXT NOT NULL, template_digest TEXT NOT NULL CHECK(length(template_digest)=64),
    rule_digest TEXT NOT NULL CHECK(length(rule_digest)=64),
    registration_digest TEXT NOT NULL CHECK(length(registration_digest)=64), body BLOB NOT NULL,
    PRIMARY KEY(tenant_id,domain_id,mandate_id,revision),
    UNIQUE(tenant_id,domain_id,mandate_id,effective_slot),
    FOREIGN KEY(tenant_id,domain_id,mandate_id) REFERENCES standing_mandates
);
CREATE TABLE IF NOT EXISTS standing_candidates(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, candidate_id TEXT NOT NULL, mandate_id TEXT NOT NULL,
    slot_start INTEGER NOT NULL CHECK(slot_start>=0), slot_rule_revision INTEGER NOT NULL, revision INTEGER NOT NULL CHECK(revision>=0),
    state TEXT NOT NULL CHECK(state IN('PENDING','WAITING','ADMITTED','EXPIRED','REJECTED')),
    not_after TEXT NOT NULL, next_review_at TEXT, body BLOB NOT NULL,
    PRIMARY KEY(tenant_id,domain_id,candidate_id),
    UNIQUE(tenant_id,domain_id,mandate_id,slot_start),
    FOREIGN KEY(tenant_id,domain_id,mandate_id,slot_rule_revision) REFERENCES standing_mandate_versions
);
CREATE INDEX IF NOT EXISTS standing_candidates_due
    ON standing_candidates(tenant_id,domain_id,mandate_id,state,next_review_at,slot_start);
CREATE TABLE IF NOT EXISTS standing_scan_heads(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, mandate_id TEXT NOT NULL,
    next_tick INTEGER NOT NULL, source_stream TEXT NOT NULL, source_position INTEGER NOT NULL DEFAULT 0,
    next_lane INTEGER NOT NULL DEFAULT 0 CHECK(next_lane BETWEEN 0 AND 2),
    PRIMARY KEY(tenant_id,domain_id,mandate_id),
    FOREIGN KEY(tenant_id,domain_id,mandate_id) REFERENCES standing_mandates
);
CREATE TABLE IF NOT EXISTS standing_scan_ranges(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, mandate_id TEXT NOT NULL,
    first_slot INTEGER NOT NULL, final_slot INTEGER NOT NULL CHECK(final_slot>=first_slot),
    disposition TEXT NOT NULL CHECK(disposition IN('MISSED','CLOSED')),
    omitted_count INTEGER NOT NULL CHECK(omitted_count>=0),
    recorded_at TEXT NOT NULL, owner_id TEXT NOT NULL, escalation TEXT NOT NULL,
    PRIMARY KEY(tenant_id,domain_id,mandate_id,first_slot),
    FOREIGN KEY(tenant_id,domain_id,mandate_id) REFERENCES standing_mandates
);
CREATE TABLE IF NOT EXISTS standing_scan_event_positions(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, mandate_id TEXT NOT NULL, stream_id TEXT NOT NULL,
    source_position INTEGER NOT NULL, turn INTEGER NOT NULL,
    PRIMARY KEY(tenant_id,domain_id,mandate_id,stream_id),
    FOREIGN KEY(tenant_id,domain_id,mandate_id) REFERENCES standing_mandates
);
CREATE TABLE IF NOT EXISTS standing_scan_deferred(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, mandate_id TEXT NOT NULL,
    observation_id TEXT NOT NULL, slot_start INTEGER NOT NULL,
    PRIMARY KEY(tenant_id,domain_id,mandate_id,observation_id),
    FOREIGN KEY(tenant_id,domain_id,mandate_id) REFERENCES standing_mandates
);
CREATE INDEX IF NOT EXISTS standing_scan_deferred_due
    ON standing_scan_deferred(tenant_id,domain_id,mandate_id,slot_start,observation_id);
CREATE TABLE IF NOT EXISTS standing_scan_offers(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, candidate_id TEXT NOT NULL,
    offered_at TEXT NOT NULL, PRIMARY KEY(tenant_id,domain_id,candidate_id),
    FOREIGN KEY(tenant_id,domain_id,candidate_id) REFERENCES standing_candidates
);
CREATE TABLE IF NOT EXISTS standing_closures(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, mandate_id TEXT NOT NULL,
    stop_revision INTEGER NOT NULL CHECK(stop_revision>0), closure_id TEXT NOT NULL,
    authority_sequence INTEGER, reason TEXT NOT NULL, cause_ref TEXT NOT NULL,
    closed_at TEXT NOT NULL, closed_through INTEGER,
    PRIMARY KEY(tenant_id,domain_id,mandate_id,stop_revision),
    UNIQUE(tenant_id,domain_id,mandate_id,closure_id),
    FOREIGN KEY(tenant_id,domain_id,mandate_id) REFERENCES standing_mandates
);
CREATE TABLE IF NOT EXISTS standing_control_heads(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, mandate_id TEXT NOT NULL,
    stop_revision INTEGER NOT NULL, closed_through INTEGER, resume_at INTEGER,
    PRIMARY KEY(tenant_id,domain_id,mandate_id),
    FOREIGN KEY(tenant_id,domain_id,mandate_id,stop_revision) REFERENCES standing_closures
);
CREATE TRIGGER IF NOT EXISTS standing_closures_no_update BEFORE UPDATE ON standing_closures
    BEGIN SELECT RAISE(ABORT,'immutable standing closure'); END;
CREATE TRIGGER IF NOT EXISTS standing_closures_no_delete BEFORE DELETE ON standing_closures
    BEGIN SELECT RAISE(ABORT,'immutable standing closure'); END;
CREATE TABLE IF NOT EXISTS standing_admissions(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, candidate_id TEXT NOT NULL,
    work_id TEXT NOT NULL, allocation_id TEXT NOT NULL, message_id TEXT NOT NULL,
    accepted_at TEXT NOT NULL, body BLOB NOT NULL,
    PRIMARY KEY(tenant_id,domain_id,candidate_id),
    UNIQUE(tenant_id,domain_id,work_id), UNIQUE(tenant_id,domain_id,allocation_id),
    FOREIGN KEY(tenant_id,domain_id,candidate_id) REFERENCES standing_candidates,
    FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items,
    FOREIGN KEY(tenant_id,domain_id,allocation_id) REFERENCES allocations,
    FOREIGN KEY(tenant_id,domain_id,message_id) REFERENCES outbox(tenant_id,domain_id,message_id)
);
CREATE TABLE IF NOT EXISTS standing_consumed_lineages(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, mandate_id TEXT NOT NULL,
    lineage_id TEXT NOT NULL, candidate_id TEXT NOT NULL,
    PRIMARY KEY(tenant_id,domain_id,mandate_id,lineage_id),
    FOREIGN KEY(tenant_id,domain_id,candidate_id) REFERENCES standing_admissions
);
CREATE TABLE IF NOT EXISTS standing_admission_facts(
    tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, candidate_id TEXT NOT NULL, observation_id TEXT NOT NULL,
    PRIMARY KEY(tenant_id,domain_id,observation_id,candidate_id),
    FOREIGN KEY(tenant_id,domain_id,candidate_id) REFERENCES standing_admissions
);
CREATE INDEX IF NOT EXISTS standing_observation_time
    ON standing_observations(tenant_id,domain_id,stream_id,effective_at,source_seq);
CREATE TRIGGER IF NOT EXISTS standing_mandate_versions_no_update BEFORE UPDATE ON standing_mandate_versions
    BEGIN SELECT RAISE(ABORT,'immutable standing mandate version'); END;
CREATE TRIGGER IF NOT EXISTS standing_mandate_versions_no_delete BEFORE DELETE ON standing_mandate_versions
    BEGIN SELECT RAISE(ABORT,'immutable standing mandate version'); END;
CREATE TRIGGER IF NOT EXISTS standing_admissions_no_update BEFORE UPDATE ON standing_admissions
    BEGIN SELECT RAISE(ABORT,'immutable standing admission'); END;
CREATE TRIGGER IF NOT EXISTS standing_admissions_no_delete BEFORE DELETE ON standing_admissions
    BEGIN SELECT RAISE(ABORT,'immutable standing admission'); END;
