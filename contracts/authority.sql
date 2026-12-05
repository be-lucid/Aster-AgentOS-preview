CREATE TABLE IF NOT EXISTS authority_installation(
 installation_key INTEGER PRIMARY KEY CHECK(installation_key=1),
 installation_id TEXT NOT NULL CHECK(length(installation_id)=32));
CREATE TRIGGER IF NOT EXISTS authority_identity_no_update BEFORE UPDATE ON authority_installation BEGIN SELECT RAISE(ABORT,'immutable authority installation identity'); END;
CREATE TRIGGER IF NOT EXISTS authority_identity_no_delete BEFORE DELETE ON authority_installation BEGIN SELECT RAISE(ABORT,'immutable authority installation identity'); END;
CREATE TABLE IF NOT EXISTS authority_sources(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,issuer_id TEXT NOT NULL,trust_revision INTEGER NOT NULL CHECK(trust_revision>0),
 profile TEXT NOT NULL CHECK(profile='DEV_SYNTHETIC'),PRIMARY KEY(tenant_id,domain_id),UNIQUE(tenant_id,domain_id,issuer_id),
 FOREIGN KEY(tenant_id,domain_id) REFERENCES domain_state);
CREATE TABLE IF NOT EXISTS adopted_decisions(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,issuer_id TEXT NOT NULL,decision_id TEXT NOT NULL,
 sequence INTEGER NOT NULL CHECK(sequence>0),effect TEXT NOT NULL CHECK(effect IN('ALLOW','DENY')),
 not_after TEXT NOT NULL,digest TEXT NOT NULL CHECK(length(digest)=64),body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,issuer_id,sequence),UNIQUE(tenant_id,domain_id,issuer_id,decision_id),
 FOREIGN KEY(tenant_id,domain_id,issuer_id) REFERENCES authority_sources(tenant_id,domain_id,issuer_id));
CREATE TABLE IF NOT EXISTS revocation_watermarks(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,issuer_id TEXT NOT NULL,
 contiguous_version INTEGER NOT NULL CHECK(contiguous_version>=0),observed_version INTEGER NOT NULL CHECK(observed_version>=contiguous_version),
 gap INTEGER NOT NULL CHECK(gap IN(0,1)),revision INTEGER NOT NULL DEFAULT 0 CHECK(revision>=0),
 PRIMARY KEY(tenant_id,domain_id),FOREIGN KEY(tenant_id,domain_id,issuer_id) REFERENCES authority_sources(tenant_id,domain_id,issuer_id));
CREATE TRIGGER IF NOT EXISTS authority_sources_no_update BEFORE UPDATE ON authority_sources BEGIN SELECT RAISE(ABORT,'immutable development trust root'); END;
CREATE TRIGGER IF NOT EXISTS authority_sources_no_delete BEFORE DELETE ON authority_sources BEGIN SELECT RAISE(ABORT,'immutable development trust root'); END;
CREATE TRIGGER IF NOT EXISTS adopted_no_update BEFORE UPDATE ON adopted_decisions BEGIN SELECT RAISE(ABORT,'immutable adopted decision'); END;
CREATE TRIGGER IF NOT EXISTS adopted_no_delete BEFORE DELETE ON adopted_decisions BEGIN SELECT RAISE(ABORT,'immutable adopted decision'); END;
CREATE TRIGGER IF NOT EXISTS watermark_no_regress BEFORE UPDATE ON revocation_watermarks WHEN NEW.contiguous_version<OLD.contiguous_version OR NEW.observed_version<OLD.observed_version BEGIN SELECT RAISE(ABORT,'watermark regression'); END;
