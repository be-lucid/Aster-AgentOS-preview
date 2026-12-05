BEGIN IMMEDIATE;
CREATE TEMP TABLE lifecycle_rollback_guard(empty INTEGER CHECK(empty=1));
INSERT INTO lifecycle_rollback_guard SELECT NOT EXISTS(SELECT 1 FROM federation_artifact_bodies) AND NOT EXISTS(SELECT 1 FROM federation_query_replies) AND NOT EXISTS(SELECT 1 FROM federation_disposition_closures);
DROP TABLE federation_artifact_bodies;
DROP TABLE federation_query_replies;
DROP TABLE federation_disposition_closures;
DROP TABLE federation_lifecycle_schema;
DROP TABLE lifecycle_rollback_guard;
COMMIT;
