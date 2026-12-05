-- Internal durable messaging. This installs no transport or public endpoint.
CREATE TABLE IF NOT EXISTS command_inbox(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,logical_client_id TEXT NOT NULL,request_id TEXT NOT NULL,
 fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64),canonical_body BLOB,
 origin TEXT NOT NULL CHECK(origin IN('RECEIVED','LEGACY_RESULT')),
 state TEXT NOT NULL CHECK(state IN('PENDING','FINAL')),commit_seq INTEGER,
 PRIMARY KEY(tenant_id,domain_id,logical_client_id,request_id),
 UNIQUE(tenant_id,domain_id,logical_client_id,request_id,fingerprint),
 FOREIGN KEY(tenant_id,domain_id) REFERENCES domain_state,
 CHECK((origin='RECEIVED' AND canonical_body IS NOT NULL) OR (origin='LEGACY_RESULT' AND canonical_body IS NULL)),
 CHECK((state='PENDING' AND commit_seq IS NULL) OR (state='FINAL' AND commit_seq IS NOT NULL)));
-- Preserve pre-inbox result identities without inventing historical request bytes.
INSERT OR IGNORE INTO command_inbox
 SELECT tenant_id,domain_id,logical_client_id,request_id,fingerprint,NULL,'LEGACY_RESULT','FINAL',commit_seq FROM command_results;
CREATE INDEX IF NOT EXISTS pending_commands ON command_inbox(tenant_id,domain_id,state);
CREATE TRIGGER IF NOT EXISTS command_inbox_no_delete BEFORE DELETE ON command_inbox BEGIN SELECT RAISE(ABORT,'immutable command identity'); END;
CREATE TRIGGER IF NOT EXISTS command_inbox_identity BEFORE UPDATE ON command_inbox
 WHEN NEW.tenant_id<>OLD.tenant_id OR NEW.domain_id<>OLD.domain_id OR NEW.logical_client_id<>OLD.logical_client_id
 OR NEW.request_id<>OLD.request_id OR NEW.fingerprint<>OLD.fingerprint OR NEW.canonical_body IS NOT OLD.canonical_body
 OR NEW.origin<>OLD.origin OR OLD.state='FINAL'
 BEGIN SELECT RAISE(ABORT,'immutable command identity or finality'); END;
CREATE TRIGGER IF NOT EXISTS result_requires_inbox BEFORE INSERT ON command_results
 WHEN NOT EXISTS(SELECT 1 FROM command_inbox i WHERE i.tenant_id=NEW.tenant_id AND i.domain_id=NEW.domain_id
 AND i.logical_client_id=NEW.logical_client_id AND i.request_id=NEW.request_id AND i.fingerprint=NEW.fingerprint
 AND i.state='FINAL' AND i.commit_seq=NEW.commit_seq)
 BEGIN SELECT RAISE(ABORT,'result requires original final inbox'); END;
CREATE TABLE IF NOT EXISTS consumer_inbox(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,message_id TEXT NOT NULL,consumer_id TEXT NOT NULL,
 fingerprint TEXT NOT NULL CHECK(length(fingerprint)=64),receipt_body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,message_id),
 FOREIGN KEY(tenant_id,domain_id,message_id) REFERENCES outbox);
CREATE TRIGGER IF NOT EXISTS consumer_inbox_no_update BEFORE UPDATE ON consumer_inbox BEGIN SELECT RAISE(ABORT,'immutable delivery receipt'); END;
CREATE TRIGGER IF NOT EXISTS consumer_inbox_no_delete BEFORE DELETE ON consumer_inbox BEGIN SELECT RAISE(ABORT,'immutable delivery receipt'); END;
-- Old development snapshots could carry an ACK without a durable receipt.
-- Requeue instead of fabricating evidence; the consumer must deduplicate delivery.
UPDATE outbox SET acknowledged=0 WHERE acknowledged=1 AND NOT EXISTS(
 SELECT 1 FROM consumer_inbox i WHERE i.tenant_id=outbox.tenant_id AND i.domain_id=outbox.domain_id AND i.message_id=outbox.message_id);
CREATE TRIGGER IF NOT EXISTS outbox_no_delete BEFORE DELETE ON outbox BEGIN SELECT RAISE(ABORT,'retain original message'); END;
CREATE TRIGGER IF NOT EXISTS outbox_immutable_body BEFORE UPDATE ON outbox
 WHEN NEW.tenant_id<>OLD.tenant_id OR NEW.domain_id<>OLD.domain_id OR NEW.message_id<>OLD.message_id
 OR NEW.causal_seq<>OLD.causal_seq OR NEW.destination<>OLD.destination OR NEW.body IS NOT OLD.body
 BEGIN SELECT RAISE(ABORT,'immutable original message'); END;
CREATE TRIGGER IF NOT EXISTS outbox_ack_requires_receipt BEFORE UPDATE OF acknowledged ON outbox
 WHEN NEW.acknowledged<OLD.acknowledged OR (NEW.acknowledged=1 AND NOT EXISTS(
 SELECT 1 FROM consumer_inbox i WHERE i.tenant_id=NEW.tenant_id AND i.domain_id=NEW.domain_id AND i.message_id=NEW.message_id))
 BEGIN SELECT RAISE(ABORT,'ACK requires durable consumer receipt'); END;
