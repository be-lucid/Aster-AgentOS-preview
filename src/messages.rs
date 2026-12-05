//! Internal delivery receipts are not source-effect or process-exit witnesses.
use crate::{
    VerifiedContext,
    protocol::{canonical, hash_bytes},
    storage::Result,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
fn sql(e: rusqlite::Error) -> String {
    e.to_string()
}
fn readable(ctx: &VerifiedContext) -> Result<()> {
    if !ctx.can_read_results {
        return Err("DENIED".into());
    }
    Ok(())
}
pub(crate) fn record(
    db: &Connection,
    ctx: &VerifiedContext,
    request: &str,
) -> Result<Option<Value>> {
    readable(ctx)?;
    let row:Option<(String,String,String,Option<Vec<u8>>)>=db.query_row("SELECT fingerprint,state,origin,canonical_body FROM command_inbox WHERE tenant_id=?1 AND domain_id=?2 AND logical_client_id=?3 AND request_id=?4",params![ctx.tenant,ctx.domain,ctx.logical_client,request],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(sql)?;
    row.map(|(fp,state,origin,body)|Ok(json!({"fingerprint":fp,"state":state,"origin":origin,"command":body.map(|b|serde_json::from_slice::<Value>(&b)).transpose().map_err(|e|e.to_string())?}))).transpose()
}
fn permission(ctx: &VerifiedContext, action: &str, destination: &str) -> Result<()> {
    readable(ctx)?;
    if !matches!(destination, "CONTROL" | "SUPERVISOR" | "EGRESS" | "S2_CUT")
        || !ctx
            .permissions
            .contains(&format!("outbox.{action}:{destination}"))
    {
        return Err("DENIED".into());
    }
    Ok(())
}
pub(crate) fn pending(
    db: &Connection,
    ctx: &VerifiedContext,
    destination: &str,
    limit: usize,
) -> Result<Vec<Value>> {
    permission(ctx, "read", destination)?;
    if !(1..=64).contains(&limit) {
        return Err("INVALID_CONTRACT".into());
    }
    let mut statement=db.prepare("SELECT message_id,causal_seq,body FROM outbox WHERE tenant_id=?1 AND domain_id=?2 AND destination=?3 AND acknowledged=0 ORDER BY causal_seq,message_id LIMIT ?4").map_err(sql)?;
    let rows = statement
        .query_map(
            params![ctx.tenant, ctx.domain, destination, limit as i64],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            },
        )
        .map_err(sql)?;
    rows.map(|r|{let(id,seq,body)=r.map_err(sql)?;Ok(json!({"messageId":id,"causalSeq":seq.to_string(),"destination":destination,"digest":hash_bytes(&body),"body":serde_json::from_slice::<Value>(&body).map_err(|e|e.to_string())?}))}).collect()
}
pub(crate) fn acknowledge(
    db: &mut Connection,
    ctx: &VerifiedContext,
    message: &str,
    digest: &str,
    fault: Option<&str>,
) -> Result<Value> {
    readable(ctx)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sql)?;
    let generation: i64 = tx
        .query_row(
            "SELECT writer_generation FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
            params![ctx.tenant, ctx.domain],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if generation != ctx.writer_generation {
        return Err("WRITER_FENCED".into());
    }
    let(destination,body):(String,Vec<u8>)=tx.query_row("SELECT destination,body FROM outbox WHERE tenant_id=?1 AND domain_id=?2 AND message_id=?3",params![ctx.tenant,ctx.domain,message],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
    permission(ctx, "ack", &destination)?;
    if hash_bytes(&body) != digest {
        return Err("IDEMPOTENCY_CONFLICT".into());
    }
    let prior:Option<(String,String,Vec<u8>)>=tx.query_row("SELECT consumer_id,fingerprint,receipt_body FROM consumer_inbox WHERE tenant_id=?1 AND domain_id=?2 AND message_id=?3",params![ctx.tenant,ctx.domain,message],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sql)?;
    if let Some((consumer, fp, receipt)) = prior {
        if consumer != ctx.logical_client || fp != digest {
            return Err("IDEMPOTENCY_CONFLICT".into());
        }
        return serde_json::from_slice(&receipt).map_err(|e| e.to_string());
    }
    if destination == "S2_CUT" {
        crate::joint_capacity::release_control::review_witness(&tx,ctx,message,true)?;
    }
    let receipt = json!({"consumerId":ctx.logical_client,"messageId":message,"digest":digest,"meaning":"DURABLE_DELIVERY_ONLY"});
    tx.execute(
        "INSERT INTO consumer_inbox VALUES(?1,?2,?3,?4,?5,?6)",
        params![
            ctx.tenant,
            ctx.domain,
            message,
            ctx.logical_client,
            digest,
            canonical(&receipt)?
        ],
    )
    .map_err(sql)?;
    tx.execute(
        "UPDATE outbox SET acknowledged=1 WHERE tenant_id=?1 AND domain_id=?2 AND message_id=?3",
        params![ctx.tenant, ctx.domain, message],
    )
    .map_err(sql)?;
    if fault == Some("before_commit") {
        return Err("INJECTED_BEFORE_COMMIT".into());
    }
    tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
    if fault == Some("after_commit") {
        return Err("INJECTED_AFTER_COMMIT".into());
    }
    Ok(receipt)
}
