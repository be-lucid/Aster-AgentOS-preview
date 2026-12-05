-- D1 migration DRAFT for the remaining D4/D5 first-phase tables.
-- Dry-run against the current B schema only. Store::open MUST NOT install this.
-- No production/legacy import, Mission or federation tables.
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS principals(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,principal_id TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN('HUMAN','SERVICE')),status TEXT NOT NULL CHECK(status IN('ACTIVE','RETIRED')),
 revision INTEGER NOT NULL CHECK(revision>=0),PRIMARY KEY(tenant_id,domain_id,principal_id),
 FOREIGN KEY(tenant_id,domain_id) REFERENCES domain_state);
CREATE TABLE client_registry(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,client_id TEXT NOT NULL,principal_id TEXT NOT NULL,
 audience TEXT NOT NULL,credential_generation INTEGER NOT NULL CHECK(credential_generation>0),status TEXT NOT NULL CHECK(status IN('ACTIVE','RETIRED')),
 PRIMARY KEY(tenant_id,domain_id,client_id),FOREIGN KEY(tenant_id,domain_id,principal_id) REFERENCES principals);
CREATE TABLE mandates(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,mandate_id TEXT NOT NULL,grantor_id TEXT NOT NULL,delegate_id TEXT NOT NULL,parent_id TEXT,
 purpose TEXT NOT NULL,not_after TEXT NOT NULL,revision INTEGER NOT NULL CHECK(revision>=0),body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,mandate_id),FOREIGN KEY(tenant_id,domain_id,grantor_id) REFERENCES principals,
 FOREIGN KEY(tenant_id,domain_id,delegate_id) REFERENCES principals,FOREIGN KEY(tenant_id,domain_id,parent_id) REFERENCES mandates);
CREATE TABLE IF NOT EXISTS artifacts(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,artifact_id TEXT NOT NULL,digest TEXT NOT NULL CHECK(length(digest)=64),
 bytes INTEGER NOT NULL CHECK(bytes>=0),media_type TEXT NOT NULL,storage_version TEXT NOT NULL,purpose TEXT NOT NULL,
 owner_id TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN('STAGING','AVAILABLE','MISSING','REVOKED')),revision INTEGER NOT NULL CHECK(revision>=0),
 PRIMARY KEY(tenant_id,domain_id,artifact_id),UNIQUE(tenant_id,domain_id,artifact_id,storage_version,digest),FOREIGN KEY(tenant_id,domain_id,owner_id) REFERENCES principals);
CREATE TABLE IF NOT EXISTS artifact_access(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,artifact_id TEXT NOT NULL,principal_id TEXT NOT NULL,purpose TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,artifact_id,principal_id,purpose),FOREIGN KEY(tenant_id,domain_id,artifact_id) REFERENCES artifacts,
 FOREIGN KEY(tenant_id,domain_id,principal_id) REFERENCES principals);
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
CREATE TABLE plan_dependencies(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,work_id TEXT NOT NULL,plan_revision INTEGER NOT NULL,from_step TEXT NOT NULL,to_step TEXT NOT NULL,
 CHECK(from_step<>to_step),PRIMARY KEY(tenant_id,domain_id,work_id,plan_revision,from_step,to_step),
 FOREIGN KEY(tenant_id,domain_id,work_id,plan_revision) REFERENCES plan_state);
CREATE TABLE contract_impacts(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,impact_id TEXT NOT NULL,work_id TEXT NOT NULL,old_revision INTEGER NOT NULL,new_revision INTEGER NOT NULL,
 watermark INTEGER NOT NULL CHECK(watermark>=0),body BLOB NOT NULL,CHECK(new_revision>old_revision),PRIMARY KEY(tenant_id,domain_id,impact_id),
 FOREIGN KEY(tenant_id,domain_id,work_id,old_revision) REFERENCES work_contracts,FOREIGN KEY(tenant_id,domain_id,work_id,new_revision) REFERENCES work_contracts);
CREATE TABLE release_registry(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,release_id TEXT NOT NULL,revision INTEGER NOT NULL CHECK(revision>=0),manifest_artifact TEXT NOT NULL,
 digest TEXT NOT NULL CHECK(length(digest)=64),body BLOB NOT NULL,PRIMARY KEY(tenant_id,domain_id,release_id,revision),FOREIGN KEY(tenant_id,domain_id,manifest_artifact) REFERENCES artifacts);
CREATE TABLE policy_registry(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,policy_id TEXT NOT NULL,revision INTEGER NOT NULL CHECK(revision>=0),decision_ref TEXT NOT NULL,
 digest TEXT NOT NULL CHECK(length(digest)=64),body BLOB NOT NULL,PRIMARY KEY(tenant_id,domain_id,policy_id,revision),FOREIGN KEY(tenant_id,domain_id) REFERENCES domain_state);
CREATE TABLE deployment_registry(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,deployment_id TEXT NOT NULL,revision INTEGER NOT NULL CHECK(revision>=0),
 release_id TEXT NOT NULL,release_revision INTEGER NOT NULL,policy_id TEXT NOT NULL,policy_revision INTEGER NOT NULL,qualification BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,deployment_id,revision),FOREIGN KEY(tenant_id,domain_id,release_id,release_revision) REFERENCES release_registry,
 FOREIGN KEY(tenant_id,domain_id,policy_id,policy_revision) REFERENCES policy_registry);
CREATE TABLE environments(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,environment_id TEXT NOT NULL,generation INTEGER NOT NULL CHECK(generation>0),
 deployment_id TEXT NOT NULL,deployment_revision INTEGER NOT NULL,status TEXT NOT NULL CHECK(status IN('PREPARING','APPLIED','RETIRED','UNKNOWN')),body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,environment_id,generation),FOREIGN KEY(tenant_id,domain_id,deployment_id,deployment_revision) REFERENCES deployment_registry);
CREATE TABLE applied_receipts(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,receipt_id TEXT NOT NULL,environment_id TEXT NOT NULL,generation INTEGER NOT NULL,
 binding_id TEXT NOT NULL,prepare_dispatch TEXT NOT NULL,not_after TEXT NOT NULL,body BLOB NOT NULL,PRIMARY KEY(tenant_id,domain_id,receipt_id),
 FOREIGN KEY(tenant_id,domain_id,environment_id,generation) REFERENCES environments,FOREIGN KEY(tenant_id,domain_id,binding_id) REFERENCES run_bindings);
CREATE TABLE IF NOT EXISTS run_observations(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,observer_id TEXT NOT NULL,observation_id TEXT NOT NULL,binding_id TEXT NOT NULL,
 source_revision INTEGER NOT NULL CHECK(source_revision>=0),kind TEXT NOT NULL CHECK(kind IN('EXECUTION','RESULT','EXIT')),body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,observer_id,observation_id),FOREIGN KEY(tenant_id,domain_id,binding_id) REFERENCES run_bindings);
CREATE TABLE IF NOT EXISTS native_invocations(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,engine_namespace TEXT NOT NULL,runtime_instance TEXT NOT NULL,native_id TEXT NOT NULL,
 generation INTEGER NOT NULL CHECK(generation>=0),binding_id TEXT NOT NULL,body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,engine_namespace,runtime_instance,native_id,generation),FOREIGN KEY(tenant_id,domain_id,binding_id) REFERENCES run_bindings);
CREATE TABLE occurrence_map(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,work_id TEXT NOT NULL,plan_step TEXT NOT NULL,occurrence TEXT NOT NULL,action_id TEXT NOT NULL,
 native_provenance BLOB NOT NULL,PRIMARY KEY(tenant_id,domain_id,work_id,plan_step,occurrence),UNIQUE(tenant_id,domain_id,action_id),
 FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items,FOREIGN KEY(tenant_id,domain_id,action_id) REFERENCES actions);
CREATE TABLE IF NOT EXISTS checkpoints(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,checkpoint_id TEXT NOT NULL,binding_id TEXT NOT NULL,artifact_id TEXT NOT NULL,
 engine_format TEXT NOT NULL,engine_build TEXT NOT NULL,last_commit_seq INTEGER NOT NULL CHECK(last_commit_seq>=0),occurrence_manifest BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,checkpoint_id),FOREIGN KEY(tenant_id,domain_id,binding_id) REFERENCES run_bindings,FOREIGN KEY(tenant_id,domain_id,artifact_id) REFERENCES artifacts);
CREATE TABLE IF NOT EXISTS callback_bindings(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,callback_id TEXT NOT NULL,source_binding TEXT NOT NULL,wait_id TEXT NOT NULL,
 generation INTEGER NOT NULL CHECK(generation>=0),condition_version INTEGER NOT NULL CHECK(condition_version>=0),correlation_id TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,callback_id),UNIQUE(tenant_id,domain_id,callback_id,wait_id,generation,condition_version),FOREIGN KEY(tenant_id,domain_id,source_binding) REFERENCES run_bindings);
CREATE TABLE IF NOT EXISTS waits(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,wait_id TEXT NOT NULL,generation INTEGER NOT NULL CHECK(generation>=0),condition_version INTEGER NOT NULL CHECK(condition_version>=0),
 work_id TEXT NOT NULL,correlation_id TEXT NOT NULL,from_cursor INTEGER NOT NULL CHECK(from_cursor>=0),deadline TEXT NOT NULL,owner_id TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN('WAITING','READY','CONSUMED','EXPIRED')),body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,wait_id,generation),UNIQUE(tenant_id,domain_id,wait_id,generation,condition_version),
 FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items,FOREIGN KEY(tenant_id,domain_id,owner_id) REFERENCES principals);
CREATE TABLE IF NOT EXISTS signals(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,signal_id TEXT NOT NULL,callback_id TEXT NOT NULL,wait_id TEXT NOT NULL,generation INTEGER NOT NULL,
 condition_version INTEGER NOT NULL,received_seq INTEGER NOT NULL CHECK(received_seq>=0),digest TEXT NOT NULL CHECK(length(digest)=64),payload_artifact TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,signal_id),UNIQUE(tenant_id,domain_id,signal_id,wait_id,generation,condition_version),
 FOREIGN KEY(tenant_id,domain_id,callback_id,wait_id,generation,condition_version) REFERENCES callback_bindings(tenant_id,domain_id,callback_id,wait_id,generation,condition_version),
 FOREIGN KEY(tenant_id,domain_id,payload_artifact) REFERENCES artifacts);
CREATE TABLE IF NOT EXISTS wait_consumptions(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,wait_id TEXT NOT NULL,generation INTEGER NOT NULL,condition_version INTEGER NOT NULL,
 signal_id TEXT NOT NULL,ready_id TEXT NOT NULL,PRIMARY KEY(tenant_id,domain_id,wait_id,generation),UNIQUE(tenant_id,domain_id,signal_id),
 FOREIGN KEY(tenant_id,domain_id,wait_id,generation,condition_version) REFERENCES waits(tenant_id,domain_id,wait_id,generation,condition_version),
 FOREIGN KEY(tenant_id,domain_id,signal_id,wait_id,generation,condition_version) REFERENCES signals(tenant_id,domain_id,signal_id,wait_id,generation,condition_version));
CREATE TABLE IF NOT EXISTS ready_items(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,ready_id TEXT NOT NULL,work_id TEXT NOT NULL,source_ref TEXT NOT NULL,
 lane TEXT NOT NULL CHECK(lane IN('CONTROL','FACT','RECOVERY','NORMAL')),state TEXT NOT NULL CHECK(state IN('READY','CLAIMED','DONE','BLOCKED')),
 revision INTEGER NOT NULL CHECK(revision>=0),next_at TEXT NOT NULL,body BLOB NOT NULL,PRIMARY KEY(tenant_id,domain_id,ready_id),FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items);
CREATE INDEX ready_schedule ON ready_items(tenant_id,domain_id,lane,state,next_at);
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
CREATE TABLE meter_streams(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,meter TEXT NOT NULL,account TEXT NOT NULL,billable_invocation TEXT NOT NULL,dimension TEXT NOT NULL,stream_id TEXT NOT NULL,
 unit TEXT NOT NULL,mode TEXT NOT NULL CHECK(mode IN('DELTA','CUMULATIVE')),watermark INTEGER NOT NULL CHECK(watermark>=0),confirmed INTEGER NOT NULL CHECK(confirmed>=0),
 finality INTEGER NOT NULL CHECK(finality IN(0,1)),revision INTEGER NOT NULL CHECK(revision>=0),PRIMARY KEY(tenant_id,domain_id,meter,account,billable_invocation,dimension,stream_id),
 FOREIGN KEY(tenant_id,domain_id) REFERENCES domain_state);
CREATE TABLE meter_reservations(tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,meter TEXT NOT NULL,account TEXT NOT NULL,billable_invocation TEXT NOT NULL,dimension TEXT NOT NULL,stream_id TEXT NOT NULL,reservation_id TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,meter,account,billable_invocation,dimension,stream_id),FOREIGN KEY(tenant_id,domain_id,meter,account,billable_invocation,dimension,stream_id) REFERENCES meter_streams,
 FOREIGN KEY(tenant_id,domain_id,reservation_id) REFERENCES reservations);
CREATE VIEW action_specs AS SELECT tenant_id,domain_id,action_id,spec_digest,body FROM actions;
CREATE VIEW request_mappings AS SELECT tenant_id,domain_id,attempt_id,'ACTION' AS subject_kind,action_id AS subject_id,mapped_digest,mapped_body FROM attempts
 UNION ALL SELECT tenant_id,domain_id,attempt_id,'INCIDENT',incident_id,mapped_digest,mapped_body FROM incident_query_attempts;
CREATE VIEW charge_entries AS SELECT * FROM usage_charge_entries;
CREATE VIEW adjustments AS SELECT * FROM usage_charge_entries WHERE refund>0;
