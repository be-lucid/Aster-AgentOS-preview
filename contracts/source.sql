PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;PRAGMA trusted_schema=OFF;
            CREATE TABLE IF NOT EXISTS gate(id INTEGER PRIMARY KEY CHECK(id=1),fence INTEGER NOT NULL,closed INTEGER NOT NULL CHECK(closed IN(0,1)));
            INSERT OR IGNORE INTO gate VALUES(1,1,0);
            CREATE TABLE IF NOT EXISTS fixtures(business_key TEXT PRIMARY KEY,approved_digest TEXT NOT NULL,revision INTEGER NOT NULL,body BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS orders(business_key TEXT PRIMARY KEY,idempotency_key TEXT NOT NULL UNIQUE,parameters_digest TEXT NOT NULL,order_id TEXT NOT NULL UNIQUE,revision INTEGER NOT NULL,total_minor INTEGER NOT NULL,body BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS requests(seq INTEGER PRIMARY KEY AUTOINCREMENT,origin TEXT NOT NULL,business_key TEXT NOT NULL,parameters_digest TEXT NOT NULL,result TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS queries(seq INTEGER PRIMARY KEY AUTOINCREMENT,business_key TEXT NOT NULL,result TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS orders_no_update BEFORE UPDATE ON orders BEGIN SELECT RAISE(ABORT,'immutable source effect'); END;
CREATE TRIGGER IF NOT EXISTS orders_no_delete BEFORE DELETE ON orders BEGIN SELECT RAISE(ABORT,'immutable source effect'); END;
CREATE TRIGGER IF NOT EXISTS requests_no_update BEFORE UPDATE ON requests BEGIN SELECT RAISE(ABORT,'immutable source request'); END;
CREATE TRIGGER IF NOT EXISTS requests_no_delete BEFORE DELETE ON requests BEGIN SELECT RAISE(ABORT,'immutable source request'); END;
CREATE TRIGGER IF NOT EXISTS queries_no_update BEFORE UPDATE ON queries BEGIN SELECT RAISE(ABORT,'immutable source query'); END;
CREATE TRIGGER IF NOT EXISTS queries_no_delete BEFORE DELETE ON queries BEGIN SELECT RAISE(ABORT,'immutable source query'); END;
CREATE TABLE IF NOT EXISTS bills(
 bill_id TEXT PRIMARY KEY,business_key TEXT NOT NULL,dimension TEXT NOT NULL CHECK(dimension IN('PURCHASE','QUERY')),
 unit TEXT NOT NULL,amount INTEGER NOT NULL CHECK(amount>=0),billable_invocation TEXT NOT NULL UNIQUE,
 finality INTEGER NOT NULL CHECK(finality=1),origin TEXT NOT NULL CHECK(origin IN('LIVE_SOURCE_COMMIT','SOURCE_LEDGER_DERIVED')),
 CHECK((dimension='PURCHASE' AND unit='TEST_CNY_FEN') OR (dimension='QUERY' AND unit='TEST_QUERY_UNITS')));
-- Old source-only snapshots can be reconciled from their own durable ledgers.
-- This does not invent B/Action/attempt identity or original bill timestamps.
INSERT OR IGNORE INTO bills SELECT 'purchase:'||business_key,business_key,'PURCHASE','TEST_CNY_FEN',total_minor,'purchase:'||business_key,1,'SOURCE_LEDGER_DERIVED' FROM orders;
INSERT OR IGNORE INTO bills SELECT 'query:'||seq,business_key,'QUERY','TEST_QUERY_UNITS',1,'query:'||seq,1,'SOURCE_LEDGER_DERIVED' FROM queries;
CREATE TRIGGER IF NOT EXISTS bills_no_update BEFORE UPDATE ON bills BEGIN SELECT RAISE(ABORT,'immutable source bill'); END;
CREATE TRIGGER IF NOT EXISTS bills_no_delete BEFORE DELETE ON bills BEGIN SELECT RAISE(ABORT,'immutable source bill'); END;
