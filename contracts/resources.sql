CREATE TABLE IF NOT EXISTS resource_scopes(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,scope_id TEXT NOT NULL,dimension TEXT NOT NULL,unit TEXT NOT NULL,
 approved INTEGER NOT NULL CHECK(approved>=0),available INTEGER NOT NULL CHECK(available>=0 AND available<=approved),revision INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(tenant_id,domain_id,scope_id,dimension,unit),FOREIGN KEY(tenant_id,domain_id) REFERENCES domain_state);
CREATE TABLE IF NOT EXISTS root_grants(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,grant_id TEXT NOT NULL,dimension TEXT NOT NULL,unit TEXT NOT NULL,
 scope_id TEXT NOT NULL,beneficiary TEXT NOT NULL,amount INTEGER NOT NULL CHECK(amount>0),expires_at TEXT NOT NULL,purpose TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN('UNBOUND','BOUND','RETURNED')),bound_work TEXT,revision INTEGER NOT NULL DEFAULT 0 CHECK(revision>=0),
 PRIMARY KEY(tenant_id,domain_id,grant_id,dimension,unit),
 FOREIGN KEY(tenant_id,domain_id,scope_id,dimension,unit) REFERENCES resource_scopes,
 CHECK((state='UNBOUND' AND bound_work IS NULL) OR (state<>'UNBOUND' AND bound_work IS NOT NULL)));
CREATE TABLE IF NOT EXISTS work_items(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,work_id TEXT NOT NULL,parent_id TEXT,kind TEXT NOT NULL CHECK(kind IN('WORK','TASK')),
 owner TEXT NOT NULL,commitment TEXT NOT NULL CHECK(commitment IN('ACCEPTED','CLOSING','CLOSED')),
 revision INTEGER NOT NULL CHECK(revision>=0),contract_revision INTEGER NOT NULL CHECK(contract_revision>=0),
 PRIMARY KEY(tenant_id,domain_id,work_id),
 FOREIGN KEY(tenant_id,domain_id,parent_id) REFERENCES work_items);
CREATE TABLE IF NOT EXISTS work_contracts(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,work_id TEXT NOT NULL,revision INTEGER NOT NULL,
 digest TEXT NOT NULL CHECK(length(digest)=64),body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,work_id,revision),FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items);
CREATE TABLE IF NOT EXISTS allocations(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,allocation_id TEXT NOT NULL,work_id TEXT NOT NULL,parent_id TEXT,
 dimension TEXT NOT NULL,unit TEXT NOT NULL,approved INTEGER NOT NULL CHECK(approved>=0),charged INTEGER NOT NULL CHECK(charged>=0),
 outstanding INTEGER NOT NULL CHECK(outstanding>=0),child_net INTEGER NOT NULL CHECK(child_net>=0),overrun INTEGER NOT NULL CHECK(overrun IN(0,1)),revision INTEGER NOT NULL CHECK(revision>=0),
 PRIMARY KEY(tenant_id,domain_id,allocation_id),UNIQUE(tenant_id,domain_id,work_id,dimension,unit),
 FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items,
 FOREIGN KEY(tenant_id,domain_id,parent_id) REFERENCES allocations);
CREATE TABLE IF NOT EXISTS reservations(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,reservation_id TEXT NOT NULL,allocation_id TEXT NOT NULL,
 maximum INTEGER NOT NULL CHECK(maximum>=0),confirmed INTEGER NOT NULL CHECK(confirmed>=0),source_revision INTEGER NOT NULL,
 finality INTEGER NOT NULL CHECK(finality IN(0,1)),last_digest TEXT NOT NULL,meter TEXT,account TEXT,stream TEXT,mode TEXT,revision INTEGER NOT NULL DEFAULT 0 CHECK(revision>=0),
 PRIMARY KEY(tenant_id,domain_id,reservation_id),FOREIGN KEY(tenant_id,domain_id,allocation_id) REFERENCES allocations);
CREATE TABLE IF NOT EXISTS usage_observations(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,meter TEXT NOT NULL,account TEXT NOT NULL,stream TEXT NOT NULL,record_id TEXT NOT NULL,revision INTEGER NOT NULL,
 fingerprint TEXT NOT NULL,body BLOB NOT NULL,PRIMARY KEY(tenant_id,domain_id,meter,account,stream,record_id,revision));
CREATE TABLE IF NOT EXISTS usage_meter_states(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,reservation_id TEXT NOT NULL,body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,reservation_id),FOREIGN KEY(tenant_id,domain_id,reservation_id) REFERENCES reservations);
CREATE TABLE IF NOT EXISTS usage_charge_entries(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,usage_id TEXT NOT NULL,reservation_id TEXT NOT NULL,
 debit INTEGER NOT NULL CHECK(debit>=0),refund INTEGER NOT NULL CHECK(refund>=0),
 before_total INTEGER NOT NULL CHECK(before_total>=0),after_total INTEGER NOT NULL CHECK(after_total>=0),body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,usage_id),FOREIGN KEY(tenant_id,domain_id,reservation_id) REFERENCES reservations);
CREATE TRIGGER IF NOT EXISTS usage_charge_no_update BEFORE UPDATE ON usage_charge_entries BEGIN SELECT RAISE(ABORT,'immutable charge'); END;
CREATE TRIGGER IF NOT EXISTS usage_charge_no_delete BEFORE DELETE ON usage_charge_entries BEGIN SELECT RAISE(ABORT,'immutable charge'); END;
CREATE TRIGGER IF NOT EXISTS usage_no_update BEFORE UPDATE ON usage_observations BEGIN SELECT RAISE(ABORT,'immutable usage'); END;
CREATE TRIGGER IF NOT EXISTS usage_no_delete BEFORE DELETE ON usage_observations BEGIN SELECT RAISE(ABORT,'immutable usage'); END;
CREATE TABLE IF NOT EXISTS obligations(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,obligation_id TEXT NOT NULL,work_id TEXT NOT NULL,owner TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN('OPEN','CLAIMED','WAITING','TRANSFER_PENDING','RESOLVED','RISK_ACCEPTED')),revision INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(tenant_id,domain_id,obligation_id),FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items);
CREATE TABLE IF NOT EXISTS allocation_returns(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,return_id TEXT NOT NULL,allocation_id TEXT NOT NULL,amount INTEGER NOT NULL CHECK(amount>0),
 PRIMARY KEY(tenant_id,domain_id,return_id),FOREIGN KEY(tenant_id,domain_id,allocation_id) REFERENCES allocations);
CREATE TABLE IF NOT EXISTS work_close_decisions(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,decision_id TEXT NOT NULL,work_id TEXT NOT NULL,phase TEXT NOT NULL CHECK(phase IN('CLOSING','CLOSED')),body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,decision_id),FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items);
CREATE TRIGGER IF NOT EXISTS close_no_update BEFORE UPDATE ON work_close_decisions BEGIN SELECT RAISE(ABORT,'immutable close decision'); END;
CREATE TRIGGER IF NOT EXISTS close_no_delete BEFORE DELETE ON work_close_decisions BEGIN SELECT RAISE(ABORT,'immutable close decision'); END;
CREATE TRIGGER IF NOT EXISTS contracts_no_update BEFORE UPDATE ON work_contracts BEGIN SELECT RAISE(ABORT,'immutable contract'); END;
CREATE TABLE IF NOT EXISTS allocation_grant_origins(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,allocation_id TEXT NOT NULL,grant_id TEXT NOT NULL,dimension TEXT NOT NULL,unit TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,allocation_id),FOREIGN KEY(tenant_id,domain_id,allocation_id) REFERENCES allocations,
 FOREIGN KEY(tenant_id,domain_id,grant_id,dimension,unit) REFERENCES root_grants);
CREATE TRIGGER IF NOT EXISTS contracts_no_delete BEFORE DELETE ON work_contracts BEGIN SELECT RAISE(ABORT,'immutable contract'); END;
CREATE TABLE IF NOT EXISTS obligation_transfers(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,transfer_id TEXT NOT NULL,obligation_id TEXT NOT NULL,old_owner TEXT NOT NULL,new_owner TEXT NOT NULL,
 receiver_decision_id TEXT NOT NULL,old_revision INTEGER NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,transfer_id),UNIQUE(tenant_id,domain_id,receiver_decision_id),FOREIGN KEY(tenant_id,domain_id,obligation_id) REFERENCES obligations);
