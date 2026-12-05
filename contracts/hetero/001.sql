-- hetero-1/001. Installed only by Rust B under its exclusive writer lock.
CREATE TABLE hetero_schema(version TEXT PRIMARY KEY, ddl_digest TEXT NOT NULL);
CREATE TABLE engine_profiles(
 tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, profile_id TEXT NOT NULL,
 profile_digest TEXT NOT NULL, deployment_id TEXT NOT NULL, mode TEXT NOT NULL CHECK(mode IN ('HOSTED_ENGINE','CONNECTED_SERVICE')),
 body BLOB NOT NULL, deployment_revision INTEGER NOT NULL CHECK(deployment_revision>=0), PRIMARY KEY(tenant_id,domain_id,profile_id), UNIQUE(tenant_id,domain_id,profile_digest),
 FOREIGN KEY(tenant_id,domain_id) REFERENCES domain_state(tenant_id,domain_id));
CREATE TABLE engine_qualification_records(
 tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, qualification_id TEXT NOT NULL,
 qualification_key TEXT NOT NULL, profile_id TEXT NOT NULL, scope_id TEXT NOT NULL, valid_until TEXT NOT NULL,
 body BLOB NOT NULL, PRIMARY KEY(tenant_id,domain_id,qualification_id),
 FOREIGN KEY(tenant_id,domain_id,profile_id) REFERENCES engine_profiles(tenant_id,domain_id,profile_id));
CREATE TABLE engine_qualification_heads(
 tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, deployment_id TEXT NOT NULL, scope_id TEXT NOT NULL,
 qualification_id TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>=1), withdrawn INTEGER NOT NULL CHECK(withdrawn IN(0,1)),
 PRIMARY KEY(tenant_id,domain_id,deployment_id,scope_id),
 FOREIGN KEY(tenant_id,domain_id,qualification_id) REFERENCES engine_qualification_records(tenant_id,domain_id,qualification_id));
CREATE TABLE engine_binding_profiles(
 tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, binding_id TEXT NOT NULL, profile_id TEXT NOT NULL,
 qualification_id TEXT NOT NULL, adopted_revision INTEGER NOT NULL, required_capabilities BLOB NOT NULL,
 mode TEXT NOT NULL CHECK(mode IN('HOSTED_ENGINE','CONNECTED_SERVICE')), PRIMARY KEY(tenant_id,domain_id,binding_id),
 FOREIGN KEY(tenant_id,domain_id,binding_id) REFERENCES run_bindings(tenant_id,domain_id,binding_id),
 FOREIGN KEY(tenant_id,domain_id,profile_id) REFERENCES engine_profiles(tenant_id,domain_id,profile_id),
 FOREIGN KEY(tenant_id,domain_id,qualification_id) REFERENCES engine_qualification_records(tenant_id,domain_id,qualification_id));
CREATE TABLE service_endpoint_revisions(
 tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, endpoint_id TEXT NOT NULL, revision INTEGER NOT NULL,
 profile_id TEXT NOT NULL, body BLOB NOT NULL, PRIMARY KEY(tenant_id,domain_id,endpoint_id,revision),
 FOREIGN KEY(tenant_id,domain_id,profile_id) REFERENCES engine_profiles(tenant_id,domain_id,profile_id));
CREATE TABLE service_endpoint_heads(
 tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, endpoint_id TEXT NOT NULL, revision INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN('REGISTERED','DRAINING','RETIRED')), PRIMARY KEY(tenant_id,domain_id,endpoint_id),
 FOREIGN KEY(tenant_id,domain_id,endpoint_id,revision) REFERENCES service_endpoint_revisions(tenant_id,domain_id,endpoint_id,revision));
CREATE TABLE service_invocations(
 tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, call_id TEXT NOT NULL, work_id TEXT NOT NULL,
 binding_id TEXT NOT NULL, start_dispatch TEXT NOT NULL, invoke_action_id TEXT NOT NULL,
 endpoint_id TEXT NOT NULL, endpoint_revision INTEGER NOT NULL, client_correlation TEXT NOT NULL,
 source_generation TEXT NOT NULL, revision INTEGER NOT NULL, state TEXT NOT NULL CHECK(state IN('NOT_SENT','POSSIBLE','ACCEPTED','RUNNING','TERMINAL','DISPUTED')), body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,call_id), UNIQUE(tenant_id,domain_id,binding_id,start_dispatch),
 UNIQUE(tenant_id,domain_id,invoke_action_id), UNIQUE(tenant_id,domain_id,endpoint_id,endpoint_revision,client_correlation),
 FOREIGN KEY(tenant_id,domain_id,binding_id) REFERENCES run_bindings(tenant_id,domain_id,binding_id),
 FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items(tenant_id,domain_id,work_id),
 FOREIGN KEY(tenant_id,domain_id,invoke_action_id) REFERENCES actions(tenant_id,domain_id,action_id),
 FOREIGN KEY(tenant_id,domain_id,endpoint_id,endpoint_revision) REFERENCES service_endpoint_revisions(tenant_id,domain_id,endpoint_id,revision));
CREATE TABLE service_attempt_links(
 tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, call_id TEXT NOT NULL, execute_attempt_id TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,call_id), UNIQUE(tenant_id,domain_id,execute_attempt_id),
 FOREIGN KEY(tenant_id,domain_id,call_id) REFERENCES service_invocations(tenant_id,domain_id,call_id),
 FOREIGN KEY(tenant_id,domain_id,execute_attempt_id) REFERENCES attempts(tenant_id,domain_id,attempt_id));
CREATE TABLE runtime_native_identity_v2(
 tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, deployment_id TEXT NOT NULL, engine_namespace TEXT NOT NULL,
 runtime_instance TEXT NOT NULL, native_session TEXT NOT NULL, native_invocation TEXT NOT NULL, source_generation TEXT NOT NULL,
 binding_id TEXT NOT NULL, profile_id TEXT NOT NULL, provenance BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,deployment_id,engine_namespace,runtime_instance,native_session,native_invocation,source_generation),
 FOREIGN KEY(tenant_id,domain_id,binding_id) REFERENCES run_bindings(tenant_id,domain_id,binding_id),
 FOREIGN KEY(tenant_id,domain_id,profile_id) REFERENCES engine_profiles(tenant_id,domain_id,profile_id));
CREATE TABLE service_native_links(
 tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, call_id TEXT NOT NULL,
 deployment_id TEXT NOT NULL, engine_namespace TEXT NOT NULL, runtime_instance TEXT NOT NULL,
 native_session TEXT NOT NULL, native_invocation TEXT NOT NULL, source_generation TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,call_id,source_generation,native_invocation),
 UNIQUE(tenant_id,domain_id,deployment_id,engine_namespace,runtime_instance,native_session,native_invocation,source_generation),
 FOREIGN KEY(tenant_id,domain_id,call_id) REFERENCES service_invocations(tenant_id,domain_id,call_id),
 FOREIGN KEY(tenant_id,domain_id,deployment_id,engine_namespace,runtime_instance,native_session,native_invocation,source_generation)
 REFERENCES runtime_native_identity_v2(tenant_id,domain_id,deployment_id,engine_namespace,runtime_instance,native_session,native_invocation,source_generation));
CREATE TABLE service_observations(
 tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, endpoint_id TEXT NOT NULL, source_generation TEXT NOT NULL,
 source_event_id TEXT NOT NULL, observation_id TEXT NOT NULL, call_id TEXT NOT NULL, digest TEXT NOT NULL, body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,endpoint_id,source_generation,source_event_id), UNIQUE(tenant_id,domain_id,observation_id),
 FOREIGN KEY(tenant_id,domain_id,call_id) REFERENCES service_invocations(tenant_id,domain_id,call_id));
CREATE TABLE service_source_heads(
 tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, call_id TEXT NOT NULL, stream_kind TEXT NOT NULL,
 revision TEXT, cursor TEXT, gap INTEGER NOT NULL CHECK(gap IN(0,1)), PRIMARY KEY(tenant_id,domain_id,call_id,stream_kind),
 FOREIGN KEY(tenant_id,domain_id,call_id) REFERENCES service_invocations(tenant_id,domain_id,call_id));
CREATE TABLE service_capacity_witnesses(
 tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, witness_id TEXT NOT NULL, call_id TEXT NOT NULL,
 reservation_id TEXT NOT NULL, release_generation TEXT NOT NULL, body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,witness_id), UNIQUE(tenant_id,domain_id,reservation_id,release_generation),
 FOREIGN KEY(tenant_id,domain_id,reservation_id) REFERENCES reservations(tenant_id,domain_id,reservation_id),
 FOREIGN KEY(tenant_id,domain_id,call_id) REFERENCES service_invocations(tenant_id,domain_id,call_id));
CREATE TABLE binding_resource_links(
 tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, binding_id TEXT NOT NULL, reservation_id TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,binding_id,reservation_id),
 FOREIGN KEY(tenant_id,domain_id,reservation_id) REFERENCES reservations(tenant_id,domain_id,reservation_id),
 FOREIGN KEY(tenant_id,domain_id,binding_id) REFERENCES run_bindings(tenant_id,domain_id,binding_id));
CREATE TABLE service_binding_confirmations(
 tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, confirmation_id TEXT NOT NULL,
 binding_id TEXT NOT NULL, prepare_dispatch TEXT NOT NULL, body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,confirmation_id), UNIQUE(tenant_id,domain_id,binding_id,prepare_dispatch),
 FOREIGN KEY(tenant_id,domain_id,binding_id) REFERENCES run_bindings(tenant_id,domain_id,binding_id));
CREATE TABLE continuation_records(
 tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, continuation_id TEXT NOT NULL, manifest_digest TEXT NOT NULL,
 old_binding_id TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN('PREPARED','COMMITTED','SUPERSEDED','EXPIRED')),
 revision INTEGER NOT NULL, body BLOB NOT NULL, PRIMARY KEY(tenant_id,domain_id,continuation_id),
 UNIQUE(tenant_id,domain_id,manifest_digest), FOREIGN KEY(tenant_id,domain_id,old_binding_id) REFERENCES run_bindings(tenant_id,domain_id,binding_id));
CREATE TABLE continuation_heads(
 tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, old_binding_id TEXT NOT NULL, continuation_id TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,old_binding_id),
 FOREIGN KEY(tenant_id,domain_id,continuation_id) REFERENCES continuation_records(tenant_id,domain_id,continuation_id));
CREATE TABLE continuation_targets(
 tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, old_binding_id TEXT NOT NULL, new_binding_id TEXT NOT NULL, link_id TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,old_binding_id), UNIQUE(tenant_id,domain_id,new_binding_id), UNIQUE(tenant_id,domain_id,link_id),
 FOREIGN KEY(tenant_id,domain_id,old_binding_id) REFERENCES run_bindings(tenant_id,domain_id,binding_id),
 FOREIGN KEY(tenant_id,domain_id,new_binding_id) REFERENCES run_bindings(tenant_id,domain_id,binding_id));
CREATE INDEX engine_profile_deployment ON engine_profiles(tenant_id,domain_id,deployment_id);
CREATE INDEX qualification_dependency ON engine_binding_profiles(tenant_id,domain_id,qualification_id,binding_id);
CREATE INDEX service_pending ON service_invocations(tenant_id,domain_id,endpoint_id,state);
CREATE INDEX service_work ON service_invocations(tenant_id,domain_id,work_id,state);
CREATE INDEX service_observation_call ON service_observations(tenant_id,domain_id,call_id);
CREATE INDEX continuation_old ON continuation_records(tenant_id,domain_id,old_binding_id,state);
CREATE TRIGGER profile_immutable_update BEFORE UPDATE ON engine_profiles BEGIN SELECT RAISE(ABORT,'immutable profile'); END;
CREATE TRIGGER profile_immutable_delete BEFORE DELETE ON engine_profiles BEGIN SELECT RAISE(ABORT,'immutable profile'); END;
CREATE TRIGGER qualification_immutable_update BEFORE UPDATE ON engine_qualification_records BEGIN SELECT RAISE(ABORT,'immutable qualification'); END;
CREATE TRIGGER qualification_immutable_delete BEFORE DELETE ON engine_qualification_records BEGIN SELECT RAISE(ABORT,'immutable qualification'); END;
CREATE TRIGGER observation_immutable_update BEFORE UPDATE ON service_observations BEGIN SELECT RAISE(ABORT,'immutable observation'); END;
CREATE TRIGGER observation_immutable_delete BEFORE DELETE ON service_observations BEGIN SELECT RAISE(ABORT,'immutable observation'); END;
CREATE TRIGGER endpoint_immutable_update BEFORE UPDATE ON service_endpoint_revisions BEGIN SELECT RAISE(ABORT,'immutable endpoint'); END;
CREATE TRIGGER endpoint_immutable_delete BEFORE DELETE ON service_endpoint_revisions BEGIN SELECT RAISE(ABORT,'immutable endpoint'); END;
CREATE TRIGGER native_identity_immutable_update BEFORE UPDATE ON runtime_native_identity_v2 BEGIN SELECT RAISE(ABORT,'immutable identity'); END;
CREATE TRIGGER native_identity_immutable_delete BEFORE DELETE ON runtime_native_identity_v2 BEGIN SELECT RAISE(ABORT,'immutable identity'); END;
CREATE TRIGGER capacity_immutable_update BEFORE UPDATE ON service_capacity_witnesses BEGIN SELECT RAISE(ABORT,'immutable witness'); END;
CREATE TRIGGER capacity_immutable_delete BEFORE DELETE ON service_capacity_witnesses BEGIN SELECT RAISE(ABORT,'immutable witness'); END;
CREATE TRIGGER continuation_body_immutable BEFORE UPDATE ON continuation_records WHEN NEW.body<>OLD.body OR NEW.manifest_digest<>OLD.manifest_digest OR NEW.old_binding_id<>OLD.old_binding_id BEGIN SELECT RAISE(ABORT,'immutable continuation body'); END;
CREATE TRIGGER continuation_immutable_delete BEFORE DELETE ON continuation_records BEGIN SELECT RAISE(ABORT,'immutable continuation'); END;
CREATE TRIGGER continuation_target_immutable_update BEFORE UPDATE ON continuation_targets BEGIN SELECT RAISE(ABORT,'immutable continuation target'); END;
CREATE TRIGGER continuation_target_immutable_delete BEFORE DELETE ON continuation_targets BEGIN SELECT RAISE(ABORT,'immutable continuation target'); END;
CREATE TRIGGER profile_version AFTER INSERT ON engine_profiles BEGIN INSERT INTO command_version_changes VALUES(NEW.tenant_id,NEW.domain_id,'engineProfile',NEW.profile_id,'','',0) ON CONFLICT(tenant_id,domain_id,kind,object_id,component1,component2) DO UPDATE SET revision=excluded.revision; END;
CREATE TRIGGER qualification_version AFTER INSERT ON engine_qualification_records BEGIN INSERT INTO command_version_changes VALUES(NEW.tenant_id,NEW.domain_id,'qualification',NEW.qualification_id,'','',0) ON CONFLICT(tenant_id,domain_id,kind,object_id,component1,component2) DO UPDATE SET revision=excluded.revision; END;
CREATE TRIGGER qualification_head_insert AFTER INSERT ON engine_qualification_heads BEGIN INSERT INTO command_version_changes VALUES(NEW.tenant_id,NEW.domain_id,'qualificationHead',NEW.scope_id,NEW.deployment_id,'',NEW.revision) ON CONFLICT(tenant_id,domain_id,kind,object_id,component1,component2) DO UPDATE SET revision=excluded.revision; END;
CREATE TRIGGER qualification_head_update AFTER UPDATE ON engine_qualification_heads BEGIN INSERT INTO command_version_changes VALUES(NEW.tenant_id,NEW.domain_id,'qualificationHead',NEW.scope_id,NEW.deployment_id,'',NEW.revision) ON CONFLICT(tenant_id,domain_id,kind,object_id,component1,component2) DO UPDATE SET revision=excluded.revision; END;
