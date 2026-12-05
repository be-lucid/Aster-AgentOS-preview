CREATE TABLE IF NOT EXISTS federation_recovery_proofs(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,proof_id TEXT NOT NULL,writer_generation INTEGER NOT NULL,
 digest TEXT NOT NULL,body BLOB NOT NULL,registration BLOB NOT NULL,complete INTEGER NOT NULL CHECK(complete IN(0,1)),
 PRIMARY KEY(tenant_id,domain_id,proof_id));
CREATE TABLE IF NOT EXISTS federation_recovery_retirements(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,installation_id TEXT NOT NULL,epoch INTEGER NOT NULL,
 proof_id TEXT NOT NULL,digest TEXT NOT NULL,body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,installation_id,epoch));
CREATE TRIGGER IF NOT EXISTS federation_recovery_proof_no_update BEFORE UPDATE ON federation_recovery_proofs BEGIN SELECT RAISE(ABORT,'immutable recovery proof'); END;
CREATE TRIGGER IF NOT EXISTS federation_recovery_proof_no_delete BEFORE DELETE ON federation_recovery_proofs BEGIN SELECT RAISE(ABORT,'retain recovery proof'); END;
CREATE TRIGGER IF NOT EXISTS federation_recovery_retire_no_update BEFORE UPDATE ON federation_recovery_retirements BEGIN SELECT RAISE(ABORT,'immutable epoch retirement'); END;
CREATE TRIGGER IF NOT EXISTS federation_recovery_retire_no_delete BEFORE DELETE ON federation_recovery_retirements BEGIN SELECT RAISE(ABORT,'retain epoch retirement'); END;
