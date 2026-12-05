CREATE TABLE IF NOT EXISTS shared_query_bills(
 query_attempt_id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, body BLOB NOT NULL);
CREATE TRIGGER IF NOT EXISTS shared_query_bill_no_update BEFORE UPDATE ON shared_query_bills BEGIN SELECT RAISE(ABORT,'immutable query bill'); END;
CREATE TRIGGER IF NOT EXISTS shared_query_bill_no_delete BEFORE DELETE ON shared_query_bills BEGIN SELECT RAISE(ABORT,'retain original query bill'); END;
