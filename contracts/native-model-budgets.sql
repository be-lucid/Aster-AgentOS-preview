-- Optional developer call-count group. Old Work allocations/fees are unchanged.
CREATE TABLE IF NOT EXISTS native_model_budgets(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,group_id TEXT NOT NULL,work_id TEXT NOT NULL,
 logical_client_id TEXT NOT NULL,reservation_id TEXT NOT NULL,maximum_calls INTEGER NOT NULL CHECK(maximum_calls BETWEEN 1 AND 128),
 state TEXT NOT NULL CHECK(state IN('ACTIVE','FINALIZING','FINAL')),body BLOB NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,group_id),UNIQUE(tenant_id,domain_id,work_id),UNIQUE(tenant_id,domain_id,reservation_id),
 FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items,
 FOREIGN KEY(tenant_id,domain_id,reservation_id) REFERENCES reservations);
CREATE TABLE IF NOT EXISTS native_model_budget_members(
 tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,group_id TEXT NOT NULL,operation_id TEXT NOT NULL,
 PRIMARY KEY(tenant_id,domain_id,operation_id),
 FOREIGN KEY(tenant_id,domain_id,group_id) REFERENCES native_model_budgets,
 FOREIGN KEY(tenant_id,domain_id,operation_id) REFERENCES runtime_native_operations);
CREATE TRIGGER IF NOT EXISTS native_model_budget_identity BEFORE UPDATE ON native_model_budgets
 WHEN NEW.group_id<>OLD.group_id OR NEW.work_id<>OLD.work_id OR NEW.logical_client_id<>OLD.logical_client_id OR NEW.reservation_id<>OLD.reservation_id OR NEW.maximum_calls<>OLD.maximum_calls OR NEW.body<>OLD.body
 BEGIN SELECT RAISE(ABORT,'immutable model budget identity'); END;
CREATE TRIGGER IF NOT EXISTS native_model_budget_no_delete BEFORE DELETE ON native_model_budgets BEGIN SELECT RAISE(ABORT,'immutable model budget'); END;
CREATE TRIGGER IF NOT EXISTS native_model_member_no_update BEFORE UPDATE ON native_model_budget_members BEGIN SELECT RAISE(ABORT,'immutable model budget member'); END;
CREATE TRIGGER IF NOT EXISTS native_model_member_no_delete BEFORE DELETE ON native_model_budget_members BEGIN SELECT RAISE(ABORT,'immutable model budget member'); END;
