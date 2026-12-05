//! S2 control journal. Cut installation and first opportunity consumption share the D writer.
use super::{Egress, Result, SendGrant};
use crate::protocol::{canonical, hash_bytes, utc_seconds};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Cut {
    pub tenant: String,
    pub domain: String,
    pub work: String,
    pub cut_id: String,
    pub epoch: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Guard {
    work: String,
    epoch: String,
    dependency_digest: String,
}

pub(super) fn install(db: &Connection) -> Result<()> {
    db.execute_batch(include_str!("../contracts/s2-egress.sql"))
        .map_err(|e| e.to_string())
}

impl Egress {
    /// The caller is D's trusted control ingress. It obtains the cut from B's outbox.
    pub fn install_s2_cut(&mut self, cut: &Cut) -> Result<Value> {
        let epoch = crate::protocol::quantity(&cut.epoch)?;
        if epoch == 0
            || [&cut.tenant, &cut.domain, &cut.work, &cut.cut_id]
                .iter()
                .any(|v| v.is_empty() || v.len() > 256)
        {
            return Err("INVALID_CUT".into());
        }
        let digest = hash_bytes(&canonical(
            &serde_json::to_value(cut).map_err(|e| e.to_string())?,
        )?);
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let old: Option<String> = tx
            .query_row(
                "SELECT digest FROM s2_cut_journal WHERE tenant=?1 AND domain=?2 AND cut_id=?3",
                params![cut.tenant, cut.domain, cut.cut_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if old.as_ref().is_some_and(|v| v != &digest) {
            return Err("IDEMPOTENCY_CONFLICT".into());
        }
        if old.is_none() {
            tx.execute(
                "INSERT INTO s2_cut_journal VALUES(?1,?2,?3,?4,?5,?6)",
                params![cut.tenant, cut.domain, cut.cut_id, cut.work, epoch, digest],
            )
            .map_err(|e| e.to_string())?;
            tx.execute("INSERT INTO s2_barriers VALUES(?1,?2,?3,?4) ON CONFLICT(tenant,domain,work) DO UPDATE SET epoch=max(epoch,excluded.epoch)",
                params![cut.tenant, cut.domain, cut.work, epoch]).map_err(|e| e.to_string())?;
        }
        let current: i64 = tx
            .query_row(
                "SELECT epoch FROM s2_barriers WHERE tenant=?1 AND domain=?2 AND work=?3",
                params![cut.tenant, cut.domain, cut.work],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(
            json!({"cutId":cut.cut_id,"cutDigest":digest,"minimumEpoch":current.to_string(),"senderFence":self.sender_fence.to_string()}),
        )
    }
}

pub(super) fn check_consumption(
    db: &Connection,
    grant: &SendGrant,
    mapping: &Value,
    now: &str,
) -> Result<()> {
    let guard = mapping.get("executionGuard");
    let original_query = grant.purpose == "QUERY" && mapping.get("queryOccurrence").is_some();
    if guard.is_none() && !original_query {
        return Ok(());
    }
    // Milliseconds matter at T3 even though the calendar parser returns whole seconds.
    utc_seconds(now)?;
    utc_seconds(&grant.not_after)?;
    if now >= grant.not_after.as_str() {
        return Err("SEND_GRANT_EXPIRED".into());
    }
    let Some(raw) = guard else {
        return Ok(());
    };
    let g: Guard = serde_json::from_value(raw.clone()).map_err(|_| "INVALID_GUARD")?;
    if grant.purpose != "EXECUTE" || g.work.is_empty() || g.dependency_digest.len() != 64 {
        return Err("INVALID_GUARD".into());
    }
    let epoch = crate::protocol::quantity(&g.epoch)?;
    let floor: Option<i64> = db
        .query_row(
            "SELECT epoch FROM s2_barriers WHERE tenant=?1 AND domain=?2 AND work=?3",
            params![grant.tenant, grant.domain, g.work],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    if floor.is_some_and(|v| epoch < v) {
        return Err("EXECUTION_BARRIER".into());
    }
    Ok(())
}
