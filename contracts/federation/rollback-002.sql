-- Only an empty optional development migration may be rolled back. Never erase original facts.
BEGIN IMMEDIATE;
CREATE TEMP TABLE shared_rollback_guard(value INTEGER CHECK(value=0));
INSERT INTO shared_rollback_guard SELECT
 (SELECT count(*) FROM federation_shared_scopes)+
 (SELECT count(*) FROM federation_shared_claims)+
 (SELECT count(*) FROM federation_shared_observations);
DROP TABLE federation_shared_observations;
DROP TABLE federation_shared_claims;
DROP TABLE federation_shared_scopes;
DROP TABLE federation_shared_schema;
DROP TABLE shared_rollback_guard;
COMMIT;
