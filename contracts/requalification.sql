-- Additive private proof intake; public command contracts remain frozen.
CREATE TABLE IF NOT EXISTS requalification_proofs(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,proof_id TEXT NOT NULL,
 writer_generation INTEGER NOT NULL,not_after TEXT NOT NULL,digest TEXT NOT NULL,
 registration BLOB NOT NULL,statement BLOB NOT NULL,consumed INTEGER NOT NULL DEFAULT 0 CHECK(consumed IN(0,1)),
 PRIMARY KEY(tenant_id,domain_id,proof_id),FOREIGN KEY(tenant_id,domain_id) REFERENCES domain_state);
CREATE TRIGGER IF NOT EXISTS requalification_immutable BEFORE UPDATE ON requalification_proofs
 WHEN NEW.tenant_id<>OLD.tenant_id OR NEW.domain_id<>OLD.domain_id OR NEW.proof_id<>OLD.proof_id
 OR NEW.writer_generation<>OLD.writer_generation OR NEW.not_after<>OLD.not_after OR NEW.digest<>OLD.digest
 OR NEW.registration<>OLD.registration OR NEW.statement<>OLD.statement OR NEW.consumed<OLD.consumed
 BEGIN SELECT RAISE(ABORT,'immutable recovery proof'); END;
CREATE TRIGGER IF NOT EXISTS requalification_no_delete BEFORE DELETE ON requalification_proofs BEGIN SELECT RAISE(ABORT,'retain recovery proof'); END;
