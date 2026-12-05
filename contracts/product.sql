-- Implemented D5 tables; other D1 draft tables remain uninstalled.
CREATE TABLE IF NOT EXISTS input_envelopes(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,input_id TEXT NOT NULL,channel_instance TEXT NOT NULL,source_event_id TEXT NOT NULL,
 source_principal TEXT NOT NULL,body_artifact TEXT NOT NULL,source_digest TEXT NOT NULL CHECK(length(source_digest)=64),received_seq INTEGER NOT NULL CHECK(received_seq>=0),
 PRIMARY KEY(tenant_id,domain_id,input_id),UNIQUE(tenant_id,domain_id,channel_instance,source_event_id),
 FOREIGN KEY(tenant_id,domain_id,source_principal) REFERENCES principals,FOREIGN KEY(tenant_id,domain_id,body_artifact) REFERENCES artifacts);
CREATE TABLE IF NOT EXISTS input_routes(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,input_id TEXT NOT NULL,revision INTEGER NOT NULL CHECK(revision>=0),work_id TEXT,basis BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,input_id,revision),UNIQUE(tenant_id,domain_id,input_id,revision,work_id),FOREIGN KEY(tenant_id,domain_id,input_id) REFERENCES input_envelopes,
 FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items);
CREATE TABLE IF NOT EXISTS input_shares(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,share_id TEXT NOT NULL,input_id TEXT NOT NULL,target_work TEXT NOT NULL,
 purpose TEXT NOT NULL,decision_ref TEXT NOT NULL,body BLOB NOT NULL,PRIMARY KEY(tenant_id,domain_id,share_id),UNIQUE(tenant_id,domain_id,share_id,input_id,target_work),
 FOREIGN KEY(tenant_id,domain_id,input_id) REFERENCES input_envelopes,FOREIGN KEY(tenant_id,domain_id,target_work) REFERENCES work_items);
CREATE TABLE IF NOT EXISTS work_inputs(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,input_id TEXT NOT NULL,work_id TEXT NOT NULL,route_revision INTEGER,share_id TEXT,
 CHECK((route_revision IS NOT NULL AND share_id IS NULL) OR (route_revision IS NULL AND share_id IS NOT NULL)),
 PRIMARY KEY(tenant_id,domain_id,input_id,work_id),FOREIGN KEY(tenant_id,domain_id,input_id,route_revision,work_id) REFERENCES input_routes(tenant_id,domain_id,input_id,revision,work_id),
 FOREIGN KEY(tenant_id,domain_id,share_id,input_id,work_id) REFERENCES input_shares(tenant_id,domain_id,share_id,input_id,target_work),FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items);
CREATE TABLE IF NOT EXISTS input_route_heads(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,input_id TEXT NOT NULL,revision INTEGER NOT NULL,work_id TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,input_id),FOREIGN KEY(tenant_id,domain_id,input_id,revision,work_id) REFERENCES input_routes(tenant_id,domain_id,input_id,revision,work_id));
CREATE TABLE IF NOT EXISTS input_corrections(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,decision_id TEXT NOT NULL,input_id TEXT NOT NULL,old_revision INTEGER NOT NULL,new_revision INTEGER NOT NULL,
 body BLOB NOT NULL,CHECK(new_revision>old_revision),PRIMARY KEY(tenant_id,domain_id,decision_id),
 FOREIGN KEY(tenant_id,domain_id,input_id,old_revision) REFERENCES input_routes,FOREIGN KEY(tenant_id,domain_id,input_id,new_revision) REFERENCES input_routes);
CREATE TABLE IF NOT EXISTS human_work_items(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,human_work_id TEXT NOT NULL,work_id TEXT NOT NULL,contract_revision INTEGER NOT NULL,
 question_type TEXT NOT NULL,subject_digest TEXT NOT NULL CHECK(length(subject_digest)=64),decision_role TEXT NOT NULL,claimant TEXT,claim_revision INTEGER NOT NULL CHECK(claim_revision>=0),
 not_after TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN('OPEN','CLAIMED','DECIDED','EXPIRED')),body BLOB NOT NULL,PRIMARY KEY(tenant_id,domain_id,human_work_id),
 FOREIGN KEY(tenant_id,domain_id,work_id,contract_revision) REFERENCES work_contracts,FOREIGN KEY(tenant_id,domain_id,claimant) REFERENCES principals);
CREATE TABLE IF NOT EXISTS human_claims(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,human_work_id TEXT NOT NULL,claim_revision INTEGER NOT NULL,claimant TEXT NOT NULL,not_after TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,human_work_id,claim_revision),FOREIGN KEY(tenant_id,domain_id,human_work_id) REFERENCES human_work_items,FOREIGN KEY(tenant_id,domain_id,claimant) REFERENCES principals);
CREATE TABLE IF NOT EXISTS human_decisions(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,decision_id TEXT NOT NULL,human_work_id TEXT NOT NULL,claim_revision INTEGER NOT NULL,
 decider TEXT NOT NULL,decision TEXT NOT NULL,subject_digest TEXT NOT NULL CHECK(length(subject_digest)=64),body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,decision_id),FOREIGN KEY(tenant_id,domain_id,human_work_id,claim_revision) REFERENCES human_claims,FOREIGN KEY(tenant_id,domain_id,decider) REFERENCES principals);
CREATE TABLE IF NOT EXISTS evidence(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,evidence_id TEXT NOT NULL,type TEXT NOT NULL CHECK(type IN('SOURCE_EFFECT','SOURCE_ABSENCE','USAGE','ARTIFACT','HUMAN_DECISION','EXIT_WITNESS','SELF_ASSESSMENT')),
 source_id TEXT NOT NULL,source_revision INTEGER NOT NULL CHECK(source_revision>=0),artifact_id TEXT NOT NULL,observed_at TEXT NOT NULL,purpose TEXT NOT NULL,body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,evidence_id),FOREIGN KEY(tenant_id,domain_id,source_id) REFERENCES principals,FOREIGN KEY(tenant_id,domain_id,artifact_id) REFERENCES artifacts);
CREATE TABLE IF NOT EXISTS evidence_subjects(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,evidence_id TEXT NOT NULL,subject_kind TEXT NOT NULL CHECK(subject_kind IN('WORK','ACTION','INCIDENT')),subject_id TEXT NOT NULL,
 work_id TEXT,action_id TEXT,incident_id TEXT,CHECK((subject_kind='WORK' AND work_id IS NOT NULL AND action_id IS NULL AND incident_id IS NULL)
 OR(subject_kind='ACTION' AND work_id IS NULL AND action_id IS NOT NULL AND incident_id IS NULL) OR(subject_kind='INCIDENT' AND work_id IS NULL AND action_id IS NULL AND incident_id IS NOT NULL)),
 CHECK(subject_id=coalesce(work_id,action_id,incident_id)),PRIMARY KEY(tenant_id,domain_id,evidence_id,subject_kind,subject_id),FOREIGN KEY(tenant_id,domain_id,evidence_id) REFERENCES evidence,
 FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items,FOREIGN KEY(tenant_id,domain_id,action_id) REFERENCES actions,FOREIGN KEY(tenant_id,domain_id,incident_id) REFERENCES recovery_incidents);
CREATE TABLE IF NOT EXISTS validations(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,validation_id TEXT NOT NULL,evidence_id TEXT NOT NULL,validator_id TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN('VALID','INVALID','MISSING','REVOKED','DISPUTED')),body BLOB NOT NULL,PRIMARY KEY(tenant_id,domain_id,validation_id),
 FOREIGN KEY(tenant_id,domain_id,evidence_id) REFERENCES evidence,FOREIGN KEY(tenant_id,domain_id,validator_id) REFERENCES principals);
CREATE TABLE IF NOT EXISTS evaluations(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,evaluation_id TEXT NOT NULL,work_id TEXT NOT NULL,contract_revision INTEGER NOT NULL,
 criteria_revision INTEGER NOT NULL CHECK(criteria_revision>=0),evaluator_id TEXT NOT NULL,body BLOB NOT NULL,PRIMARY KEY(tenant_id,domain_id,evaluation_id),
 UNIQUE(tenant_id,domain_id,evaluation_id,work_id,contract_revision,criteria_revision),FOREIGN KEY(tenant_id,domain_id,work_id,contract_revision) REFERENCES work_contracts,
 FOREIGN KEY(tenant_id,domain_id,evaluator_id) REFERENCES principals);
CREATE TABLE IF NOT EXISTS acceptances(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,acceptance_id TEXT NOT NULL,work_id TEXT NOT NULL,contract_revision INTEGER NOT NULL,
 criteria_revision INTEGER NOT NULL,evaluation_id TEXT NOT NULL,decider_id TEXT NOT NULL,decision TEXT NOT NULL CHECK(decision IN('ACCEPTED','REJECTED','DISPUTED')),body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,acceptance_id),FOREIGN KEY(tenant_id,domain_id,evaluation_id,work_id,contract_revision,criteria_revision) REFERENCES evaluations(tenant_id,domain_id,evaluation_id,work_id,contract_revision,criteria_revision),
 FOREIGN KEY(tenant_id,domain_id,decider_id) REFERENCES principals);
CREATE TRIGGER IF NOT EXISTS product_evidence_subjects_no_update BEFORE UPDATE ON evidence_subjects BEGIN SELECT RAISE(ABORT,'immutable product history'); END;
CREATE TRIGGER IF NOT EXISTS product_evidence_subjects_no_delete BEFORE DELETE ON evidence_subjects BEGIN SELECT RAISE(ABORT,'immutable product history'); END;
CREATE TRIGGER IF NOT EXISTS product_validations_no_update BEFORE UPDATE ON validations BEGIN SELECT RAISE(ABORT,'immutable product history'); END;
CREATE TRIGGER IF NOT EXISTS product_validations_no_delete BEFORE DELETE ON validations BEGIN SELECT RAISE(ABORT,'immutable product history'); END;
CREATE TRIGGER IF NOT EXISTS product_input_corrections_no_update BEFORE UPDATE ON input_corrections BEGIN SELECT RAISE(ABORT,'immutable product history'); END;
CREATE TRIGGER IF NOT EXISTS product_input_corrections_no_delete BEFORE DELETE ON input_corrections BEGIN SELECT RAISE(ABORT,'immutable product history'); END;
CREATE TRIGGER IF NOT EXISTS product_evidence_no_update BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT,'immutable product history'); END;
CREATE TRIGGER IF NOT EXISTS product_evidence_no_delete BEFORE DELETE ON evidence BEGIN SELECT RAISE(ABORT,'immutable product history'); END;
CREATE TRIGGER IF NOT EXISTS product_input_envelopes_no_update BEFORE UPDATE ON input_envelopes BEGIN SELECT RAISE(ABORT,'immutable product history'); END;
CREATE TRIGGER IF NOT EXISTS product_input_envelopes_no_delete BEFORE DELETE ON input_envelopes BEGIN SELECT RAISE(ABORT,'immutable product history'); END;
CREATE TRIGGER IF NOT EXISTS product_human_claims_no_update BEFORE UPDATE ON human_claims BEGIN SELECT RAISE(ABORT,'immutable product history'); END;
CREATE TRIGGER IF NOT EXISTS product_human_claims_no_delete BEFORE DELETE ON human_claims BEGIN SELECT RAISE(ABORT,'immutable product history'); END;
CREATE TRIGGER IF NOT EXISTS product_input_routes_no_update BEFORE UPDATE ON input_routes BEGIN SELECT RAISE(ABORT,'immutable product history'); END;
CREATE TRIGGER IF NOT EXISTS product_input_routes_no_delete BEFORE DELETE ON input_routes BEGIN SELECT RAISE(ABORT,'immutable product history'); END;
CREATE TRIGGER IF NOT EXISTS product_evaluations_no_update BEFORE UPDATE ON evaluations BEGIN SELECT RAISE(ABORT,'immutable product history'); END;
CREATE TRIGGER IF NOT EXISTS product_evaluations_no_delete BEFORE DELETE ON evaluations BEGIN SELECT RAISE(ABORT,'immutable product history'); END;
CREATE TRIGGER IF NOT EXISTS product_human_decisions_no_update BEFORE UPDATE ON human_decisions BEGIN SELECT RAISE(ABORT,'immutable product history'); END;
CREATE TRIGGER IF NOT EXISTS product_human_decisions_no_delete BEFORE DELETE ON human_decisions BEGIN SELECT RAISE(ABORT,'immutable product history'); END;
CREATE TRIGGER IF NOT EXISTS product_input_shares_no_update BEFORE UPDATE ON input_shares BEGIN SELECT RAISE(ABORT,'immutable product history'); END;
CREATE TRIGGER IF NOT EXISTS product_input_shares_no_delete BEFORE DELETE ON input_shares BEGIN SELECT RAISE(ABORT,'immutable product history'); END;
CREATE TRIGGER IF NOT EXISTS product_acceptances_no_update BEFORE UPDATE ON acceptances BEGIN SELECT RAISE(ABORT,'immutable product history'); END;
CREATE TRIGGER IF NOT EXISTS product_acceptances_no_delete BEFORE DELETE ON acceptances BEGIN SELECT RAISE(ABORT,'immutable product history'); END;
