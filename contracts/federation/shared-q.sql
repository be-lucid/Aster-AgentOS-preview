CREATE TABLE IF NOT EXISTS shared_claims(claim_id TEXT PRIMARY KEY,business_key TEXT NOT NULL,fence INTEGER NOT NULL CHECK(fence>0),phase TEXT NOT NULL CHECK(phase IN('INSTALLING','ACTIVE','HELD','RELEASED','CONFIRMED_EFFECT')),spec BLOB NOT NULL,source_generation TEXT NOT NULL,proof_digest TEXT,revision INTEGER NOT NULL CHECK(revision>=0),UNIQUE(business_key,fence));
CREATE UNIQUE INDEX IF NOT EXISTS one_shared_holder ON shared_claims(business_key) WHERE phase<>'RELEASED';
CREATE TABLE IF NOT EXISTS shared_claim_heads(business_key TEXT PRIMARY KEY,fence INTEGER NOT NULL CHECK(fence>0),claim_id TEXT NOT NULL REFERENCES shared_claims);
CREATE TABLE IF NOT EXISTS shared_source_proofs(digest TEXT PRIMARY KEY,claim_id TEXT NOT NULL REFERENCES shared_claims,revision INTEGER NOT NULL CHECK(revision>=0),body BLOB NOT NULL,UNIQUE(claim_id,revision));
CREATE TABLE IF NOT EXISTS shared_q_outbox(claim_id TEXT NOT NULL REFERENCES shared_claims,kind TEXT NOT NULL,body BLOB NOT NULL,PRIMARY KEY(claim_id,kind));
CREATE TRIGGER IF NOT EXISTS claim_identity BEFORE UPDATE ON shared_claims WHEN NEW.claim_id<>OLD.claim_id OR NEW.business_key<>OLD.business_key OR NEW.fence<>OLD.fence OR NEW.spec<>OLD.spec OR NEW.source_generation<>OLD.source_generation BEGIN SELECT RAISE(ABORT,'immutable claim identity'); END;
CREATE TRIGGER IF NOT EXISTS claim_no_delete BEFORE DELETE ON shared_claims BEGIN SELECT RAISE(ABORT,'retain claim responsibility'); END;
CREATE TRIGGER IF NOT EXISTS q_proof_no_update BEFORE UPDATE ON shared_source_proofs BEGIN SELECT RAISE(ABORT,'immutable source proof'); END;
CREATE TRIGGER IF NOT EXISTS q_proof_no_delete BEFORE DELETE ON shared_source_proofs BEGIN SELECT RAISE(ABORT,'retain source proof'); END;

CREATE TABLE IF NOT EXISTS shared_q_disputes(claim_id TEXT NOT NULL REFERENCES shared_claims,conflicting_digest TEXT NOT NULL,body BLOB NOT NULL,PRIMARY KEY(claim_id,conflicting_digest));
