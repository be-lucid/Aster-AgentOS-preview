//! Record only actual aggregate writes, without scanning the authority state.
use crate::{
    VerifiedContext,
    protocol::object_id as oid,
    work::{r, sql},
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};

pub fn install(db: &Connection) -> Result<(), String> {
    // Fixed identifiers only; no public string participates in generated SQL.
    for table in ["root_grants", "reservations"] {
        let names: Vec<String> = db
            .prepare(&format!("PRAGMA table_info({table})"))
            .map_err(sql)?
            .query_map([], |x| x.get(1))
            .map_err(sql)?
            .collect::<Result<_, _>>()
            .map_err(sql)?;
        if !names.iter().any(|x| x == "revision") {
            let migration = format!(
                "ALTER TABLE {table} ADD COLUMN revision INTEGER NOT NULL DEFAULT 0 CHECK(revision>=0)"
            );
            db.execute_batch("BEGIN IMMEDIATE; CREATE TABLE IF NOT EXISTS schema_migrations(migration_id TEXT PRIMARY KEY,digest TEXT NOT NULL);").map_err(sql)?;
            db.execute_batch(&migration).map_err(sql)?;
            db.execute(
                "INSERT INTO schema_migrations VALUES(?1,?2)",
                params![
                    format!("draft-aggregate-revision-{table}"),
                    crate::protocol::hash_bytes(migration.as_bytes())
                ],
            )
            .map_err(sql)?;
            db.execute_batch("COMMIT").map_err(sql)?;
        }
    }
    for (table, kind, object, c1, c2) in [
        ("domain_state", "domain", "NEW.domain_id", "''", "''"),
        (
            "revocation_watermarks",
            "authorityWatermark",
            "NEW.issuer_id",
            "''",
            "''",
        ),
        (
            "resource_scopes",
            "resourceScope",
            "NEW.scope_id",
            "NEW.dimension",
            "NEW.unit",
        ),
        (
            "root_grants",
            "rootGrant",
            "NEW.grant_id",
            "NEW.dimension",
            "NEW.unit",
        ),
        ("work_items", "work", "NEW.work_id", "''", "''"),
        ("runtime_wait_heads", "wait", "NEW.reference_id", "''", "''"),
        ("product_inputs", "input", "NEW.input_id", "''", "''"),
        (
            "work_contracts",
            "contract",
            "NEW.work_id",
            "CAST(NEW.revision AS TEXT)",
            "''",
        ),
        ("allocations", "allocation", "NEW.allocation_id", "''", "''"),
        (
            "reservations",
            "reservation",
            "NEW.reservation_id",
            "''",
            "''",
        ),
        ("obligations", "obligation", "NEW.obligation_id", "''", "''"),
        ("plan_state", "plan", "NEW.work_id", "''", "''"),
        ("run_bindings", "binding", "NEW.binding_id", "''", "''"),
        ("actions", "action", "NEW.action_id", "''", "''"),
        ("attempts", "attempt", "NEW.attempt_id", "''", "''"),
        (
            "recovery_bindings",
            "recoveryBinding",
            "NEW.recovery_id",
            "''",
            "''",
        ),
        (
            "recovery_incidents",
            "incident",
            "NEW.incident_id",
            "''",
            "''",
        ),
    ] {
        for event in ["INSERT", "UPDATE"] {
            let condition = if event == "UPDATE" {
                "WHEN NEW.revision<>OLD.revision"
            } else {
                ""
            };
            db.execute_batch(&format!("CREATE TRIGGER IF NOT EXISTS versions_{table}_{event} AFTER {event} ON {table} {condition} BEGIN INSERT INTO command_version_changes VALUES(NEW.tenant_id,NEW.domain_id,'{kind}',{object},{c1},{c2},NEW.revision) ON CONFLICT(tenant_id,domain_id,kind,object_id,component1,component2) DO UPDATE SET revision=excluded.revision; END;")).map_err(sql)?;
        }
    }
    for event in ["INSERT", "UPDATE"] {
        db.execute_batch(&format!("CREATE TRIGGER IF NOT EXISTS versions_product_human_{event} AFTER {event} ON human_work_items BEGIN INSERT INTO command_version_changes VALUES(NEW.tenant_id,NEW.domain_id,'humanWork',NEW.human_work_id,'','',NEW.claim_revision) ON CONFLICT(tenant_id,domain_id,kind,object_id,component1,component2) DO UPDATE SET revision=excluded.revision; END;")).map_err(sql)?;
    }
    db.execute_batch("CREATE TRIGGER IF NOT EXISTS versions_adopted_decision_INSERT AFTER INSERT ON adopted_decisions BEGIN INSERT INTO command_version_changes VALUES(NEW.tenant_id,NEW.domain_id,'adoptedDecision',NEW.decision_id,NEW.issuer_id,'',0) ON CONFLICT(tenant_id,domain_id,kind,object_id,component1,component2) DO UPDATE SET revision=excluded.revision; END;").map_err(sql)?;
    for (table, kind, column, version, changed) in [
        (
            "work_close_decisions",
            "closeDecision",
            "decision_id",
            "0",
            "0",
        ),
        (
            "allocation_returns",
            "allocationReturn",
            "return_id",
            "0",
            "0",
        ),
        (
            "obligation_transfers",
            "obligationTransfer",
            "transfer_id",
            "0",
            "0",
        ),
        ("usage_charge_entries", "usage", "usage_id", "0", "0"),
        ("input_routes", "route", "input_id", "NEW.revision", "0"),
        ("input_shares", "share", "share_id", "0", "0"),
        ("input_corrections", "correction", "decision_id", "0", "0"),
        ("human_decisions", "humanDecision", "decision_id", "0", "0"),
        ("evidence", "evidence", "evidence_id", "0", "0"),
        ("evaluations", "evaluation", "evaluation_id", "0", "0"),
        ("acceptances", "acceptance", "acceptance_id", "0", "0"),
        (
            "source_observations",
            "sourceObservation",
            "observation_id",
            "0",
            "0",
        ),
        ("effect_claims", "effectClaim", "business_key", "0", "0"),
        (
            "incident_recovery_bindings",
            "incidentRecoveryBinding",
            "recovery_id",
            "0",
            "0",
        ),
        (
            "incident_query_attempts",
            "incidentAttempt",
            "attempt_id",
            "0",
            "0",
        ),
        (
            "incident_reconciliations",
            "incidentReconciliation",
            "reconciliation_id",
            "0",
            "0",
        ),
        (
            "recovery_query_tasks",
            "queryTask",
            "task_id",
            "CASE NEW.state WHEN 'PREPARED' THEN 0 WHEN 'ADMITTED' THEN 1 WHEN 'UNKNOWN' THEN 2 ELSE 3 END",
            "NEW.state<>OLD.state",
        ),
    ] {
        for event in ["INSERT", "UPDATE"] {
            let condition = if event == "UPDATE" {
                format!("WHEN {changed}")
            } else {
                String::new()
            };
            db.execute_batch(&format!("CREATE TRIGGER IF NOT EXISTS versions_{table}_{event} AFTER {event} ON {table} {condition} BEGIN INSERT INTO command_version_changes VALUES(NEW.tenant_id,NEW.domain_id,'{kind}',NEW.{column},'','',{version}) ON CONFLICT(tenant_id,domain_id,kind,object_id,component1,component2) DO UPDATE SET revision=excluded.revision; END;")).map_err(sql)?;
        }
    }
    Ok(())
}

pub fn collect(db: &Connection, ctx: &VerifiedContext) -> Result<Value, String> {
    let mut statement=db.prepare("SELECT kind,object_id,component1,component2,revision FROM command_version_changes WHERE tenant_id=?1 AND domain_id=?2 ORDER BY kind,object_id,component1,component2").map_err(sql)?;
    let mut versions = serde_json::Map::new();
    for row in statement
        .query_map(params![ctx.tenant, ctx.domain], |x| {
            Ok((
                x.get::<_, String>(0)?,
                x.get::<_, String>(1)?,
                x.get::<_, String>(2)?,
                x.get::<_, String>(3)?,
                x.get::<_, i64>(4)?,
            ))
        })
        .map_err(sql)?
    {
        let (kind, id, c1, c2, revision) = row.map_err(sql)?;
        let reference = match kind.as_str() {
            "contract" => oid("contract", &[&id, &c1]),
            "plan" => oid("plan", &[&id]),
            "adoptedDecision" => oid("adopted", &[&c1, &id]),
            "route" => oid("route", &[&id, &revision.to_string()]),
            _ => id.clone(),
        };
        let key = if kind == "domain" {
            "domain".into()
        } else {
            let namespace = format!("version.{kind}");
            if c1.is_empty() && c2.is_empty() {
                oid(&namespace, &[&id])
            } else if c2.is_empty() {
                oid(&namespace, &[&id, &c1])
            } else {
                oid(&namespace, &[&id, &c1, &c2])
            }
        };
        versions.insert(
            key,
            json!({"ref":r(ctx,&reference),"revision":revision.to_string()}),
        );
    }
    Ok(Value::Object(versions))
}
