-- Only installations writing scoped BLOB keys need a reverse index. Original
-- v1 TEXT keys remain directly searchable in shared_invocations' primary key.
CREATE TABLE IF NOT EXISTS shared_invocation_names (
    claim_id TEXT PRIMARY KEY REFERENCES shared_invocations(claim_id),
    local_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS shared_invocation_local ON shared_invocation_names(local_id);
CREATE TRIGGER IF NOT EXISTS shared_invocation_name_no_update BEFORE UPDATE ON shared_invocation_names
BEGIN SELECT RAISE(ABORT,'immutable original invocation name'); END;
CREATE TRIGGER IF NOT EXISTS shared_invocation_name_no_delete BEFORE DELETE ON shared_invocation_names
BEGIN SELECT RAISE(ABORT,'retain original invocation name'); END;
