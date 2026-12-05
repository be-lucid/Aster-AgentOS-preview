//! B adopts already verified C observations; it never lets a command self-sign.
//! First slice: one explicitly enrolled DEV source, domain EXECUTE scope only.
use crate::{
    VerifiedContext,
    protocol::{canonical, hash_bytes, object_id as oid},
    work::{id, r, sql},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde_json::{Value, json};
use std::sync::OnceLock;
/// A Host-verified, owner-issued delegation for one Work and contract revision.
/// This is transport configuration, never a field supplied by a command.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkAuthorization {
    pub principal: String,
    pub owner: String,
    pub work_id: String,
    pub contract_revision: i64,
    pub permissions: std::collections::BTreeSet<String>,
    pub not_after: String,
}
pub(crate) fn read_work(db: &Connection, c: &VerifiedContext, work: &str) -> Result<(), String> {
    if !c.can_read_results { return Err("DENIED".into()); }
    if c.permissions.contains("work.read.all") { return Ok(()); }
    let (_, _, contract) = crate::work::work(db, c, work)?;
    if c.principal == id(&contract, "ownerRef")? { return Ok(()); }
    write_work(db, c, work, "work.read")
}
pub(crate) fn write_work(
    db: &Connection,
    c: &VerifiedContext,
    w: &str,
    permission: &str,
) -> Result<(), String> {
    write_until(db, c, w, permission).map(|_| ())
}
fn write_until(
    db: &Connection,
    c: &VerifiedContext,
    w: &str,
    permission: &str,
) -> Result<Option<String>, String> {
    let (_, _, contract) = crate::work::work(db, c, w)?;
    let owner = id(&contract, "ownerRef")?;
    if !c.permissions.contains(permission) {
        return Err("DENIED".into());
    }
    if c.principal == owner {
        return Ok(None);
    }
    let revision:i64=db.query_row("SELECT contract_revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,w],|r|r.get(0)).map_err(sql)?;
    let delegated = c.work_authorizations
        .iter()
        .filter(|g| {
            g.principal == c.principal
                && g.owner == owner
                && g.work_id == w
                && g.contract_revision == revision
                && g.not_after > c.now
                && c.active_principals.contains(owner)
                && g.permissions.contains(permission)
        })
        .map(|g| g.not_after.clone())
        .max();
    if delegated.is_some() {
        return Ok(delegated);
    }
    crate::standing_admission::managed_risk_grant(db,c,w,&c.principal,permission)?
        .map(Some).ok_or("DENIED".into())
}

/// Horizon of the delegated authorization used by this start, if any.
/// Owners and standing grants return their own applicable expiry or `None`.
pub(crate) fn start_authorization_until(
    db: &Connection,
    c: &VerifiedContext,
    w: &str,
    permission: &str,
) -> Result<Option<String>, String> {
    write_until(db, c, w, permission)
}

/// Expiry of the currently adopted ALLOW decision, when authority is enrolled.
/// A gap, DENY, or missing decision is left to `allowed` to refuse.
pub(crate) fn decision_until(db: &Connection, c: &VerifiedContext) -> Result<Option<String>, String> {
    let enrolled: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM authority_sources WHERE tenant_id=?1 AND domain_id=?2)",
            params![c.tenant, c.domain],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if !enrolled {
        return Ok(None);
    }
    let (version, gap): (i64, bool) = db
        .query_row(
            "SELECT contiguous_version,gap FROM revocation_watermarks WHERE tenant_id=?1 AND domain_id=?2",
            params![c.tenant, c.domain],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(sql)?;
    if gap || version == 0 {
        return Ok(None);
    }
    let decision: Option<(String, String)> = db
        .query_row(
            "SELECT effect,not_after FROM adopted_decisions WHERE tenant_id=?1 AND domain_id=?2 AND sequence=?3",
            params![c.tenant, c.domain, version],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sql)?;
    Ok(decision.and_then(|(effect, expires)| (effect == "ALLOW").then_some(expires)))
}

/// New business uses the current Work deadline. Recovery uses its own contract.
pub(crate) fn business_deadline(
    db: &Connection,
    c: &VerifiedContext,
    w: &str,
) -> Result<String, String> {
    let (_, _, contract) = crate::work::work(db, c, w)?;
    let deadline = crate::work::text(&contract, "deadline")?;
    if deadline <= c.now.as_str() {
        return Err("DEADLINE_EXCEEDED".into());
    }
    Ok(deadline.to_owned())
}

pub(crate) fn execute_until(
    db: &Connection,
    c: &VerifiedContext,
    w: &str,
    b: &str,
    permission: &str,
) -> Result<String, String> {
    let authorization_expiry = write_until(db, c, w, permission)?;
    crate::reference_bridge::require_execution_binding(db, c, b)?;
    if !allowed(db, c)? {
        return Err("DOMAIN_EXECUTION_DENIED".into());
    }
    let mut until = business_deadline(db, c, w)?;
    if let Some(expiry) = crate::requalification::valid_until(db, c)? {
        until = until.min(expiry);
    }
    let (_, _, _, _, prepare, env, body) = crate::actions::binding(db, c, b)?;
    let expiry = crate::work::text(&body, "environmentNotAfter")?;
    if env.is_none() || expiry <= c.now.as_str() {
        return Err("EVIDENCE_REQUIRED".into());
    }
    until = until.min(expiry.to_owned());
    if let Some(receipt) = body["appliedReceiptRef"]["objectId"]
        .as_str()
        .and_then(|id| c.environment_receipts.get(id))
    {
        if receipt.binding_id != b
            || receipt.prepare_dispatch != prepare
            || env.as_ref() != Some(&receipt.environment_id)
            || receipt.not_after <= c.now
        {
            return Err("EVIDENCE_REQUIRED".into());
        }
        until = until.min(receipt.not_after.clone());
    }
    if let Some(expiry) = crate::hetero::valid_until(db, c, b)? {
        until = until.min(expiry);
    }
    if let Some(expiry) = authorization_expiry {
        until = until.min(expiry);
    }
    if crate::federation::installed(db)? {
        let expiry:Option<String>=db.query_row("SELECT not_after FROM delegated_child_origins WHERE tenant_id=?1 AND domain_id=?2 AND child_id=?3",params![c.tenant,c.domain,w],|r|r.get(0)).optional().map_err(sql)?;
        if let Some(expiry) = expiry {
            until = until.min(expiry);
        }
    }
    let enrolled: Option<String> = db.query_row("SELECT d.not_after FROM adopted_decisions d JOIN revocation_watermarks r ON r.tenant_id=d.tenant_id AND r.domain_id=d.domain_id AND r.contiguous_version=d.sequence WHERE d.tenant_id=?1 AND d.domain_id=?2",params![c.tenant,c.domain],|r|r.get(0)).optional().map_err(sql)?;
    if let Some(expiry) = enrolled {
        until = until.min(expiry);
    }
    Ok(until)
}
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuthorityEffect {
    Allow,
    Deny,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorityDecision {
    pub issuer_id: String,
    pub decision_id: String,
    pub tenant_id: String,
    pub authority_domain: String,
    pub audience: String,
    #[serde(with = "crate::protocol::decimal_i64")]
    pub sequence: i64,
    #[serde(with = "crate::protocol::decimal_i64")]
    pub trust_revision: i64,
    pub effect: AuthorityEffect,
    pub scope: String,
    pub not_after: String,
    pub profile: String,
}
fn validator() -> &'static jsonschema::Validator {
    static VALIDATOR: OnceLock<jsonschema::Validator> = OnceLock::new();
    VALIDATOR.get_or_init(|| {
        let schema: Value =
            serde_json::from_str(include_str!("../contracts/authority-decision.schema.json"))
                .expect("compiled schema");
        jsonschema::draft202012::options()
            .should_validate_formats(true)
            .build(&schema)
            .expect("checked source schema")
    })
}
pub(crate) fn allowed(db: &Connection, ctx: &VerifiedContext) -> Result<bool, String> {
    if !crate::requalification::serving_valid(db, ctx)? {
        return Ok(false);
    }
    if !allowed_clock(db, ctx)? {
        return Ok(false);
    }
    allowed_decision(db, ctx)
}
pub(crate) fn allowed_clock(db: &Connection, ctx: &VerifiedContext) -> Result<bool, String> {
    let watermark: Option<String> = db
        .query_row(
            "SELECT watermark_utc FROM clock_observed WHERE tenant_id=?1 AND domain_id=?2",
            params![ctx.tenant, ctx.domain],
            |x| x.get(0),
        )
        .optional()
        .map_err(sql)?;
    if watermark.as_ref().is_some_and(|time| ctx.now < *time) {
        return Ok(false);
    }
    Ok(true)
}
fn allowed_decision(db: &Connection, ctx: &VerifiedContext) -> Result<bool, String> {
    let enrolled: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM authority_sources WHERE tenant_id=?1 AND domain_id=?2)",
            params![ctx.tenant, ctx.domain],
            |x| x.get(0),
        )
        .map_err(sql)?;
    // Legacy fixture mode still receives C permissions directly in VerifiedContext.
    // The domain can be SERVING without enrollment only through explicit dev bootstrap.
    if !enrolled {
        return Ok(true);
    }
    let (version,gap):(i64,bool)=db.query_row("SELECT contiguous_version,gap FROM revocation_watermarks WHERE tenant_id=?1 AND domain_id=?2",params![ctx.tenant,ctx.domain],|x|Ok((x.get(0)?,x.get(1)?))).map_err(sql)?;
    if gap || version == 0 {
        return Ok(false);
    }
    let (effect,expires):(String,String)=db.query_row("SELECT effect,not_after FROM adopted_decisions WHERE tenant_id=?1 AND domain_id=?2 AND sequence=?3",params![ctx.tenant,ctx.domain,version],|x|Ok((x.get(0)?,x.get(1)?))).map_err(sql)?;
    Ok(effect == "ALLOW" && expires > ctx.now)
}
pub(crate) fn snapshot(db: &Connection, ctx: &VerifiedContext) -> Result<Value, String> {
    let (issuer,contiguous,observed,gap,revision):(String,i64,i64,bool,i64)=db.query_row("SELECT issuer_id,contiguous_version,observed_version,gap,revision FROM revocation_watermarks WHERE tenant_id=?1 AND domain_id=?2",params![ctx.tenant,ctx.domain],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?,x.get(4)?))).map_err(sql)?;
    Ok(
        json!({"issuerRef":r(ctx,&issuer),"contiguousVersion":contiguous.to_string(),"observedVersion":observed.to_string(),"gap":gap,"revision":revision.to_string(),"executeAllowed":allowed(db,ctx)?}),
    )
}
pub(crate) fn execute(db: &Connection, c: &Value, ctx: &VerifiedContext) -> Result<Value, String> {
    let revoking = c["payloadType"] == "AdoptRevocation";
    let reference = id(
        &c["payload"],
        if revoking {
            "signedRevocationRef"
        } else {
            "signedDecisionRef"
        },
    )?;
    let witness = ctx
        .authority_decisions
        .get(reference)
        .ok_or("EVIDENCE_REQUIRED")?;
    let value = serde_json::to_value(witness).map_err(|e| e.to_string())?;
    if !validator().is_valid(&value)
        || !ctx.verified_evidence.contains(reference)
        || witness.decision_id != reference
        || witness.sequence <= 0
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let (issuer,trust,profile):(String,i64,String)=db.query_row("SELECT issuer_id,trust_revision,profile FROM authority_sources WHERE tenant_id=?1 AND domain_id=?2",params![ctx.tenant,ctx.domain],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?))).optional().map_err(sql)?.ok_or("DENIED")?;
    let installation: String = db
        .query_row(
            "SELECT installation_id FROM authority_installation WHERE installation_key=1",
            [],
            |x| x.get(0),
        )
        .map_err(sql)?;
    if issuer != witness.issuer_id
        || trust != witness.trust_revision
        || profile != witness.profile
        || witness.tenant_id != ctx.tenant
        || witness.authority_domain != ctx.domain
        || witness.audience != format!("agentos/1:kernel:{installation}")
        || revoking != (witness.effect == AuthorityEffect::Deny)
    {
        return Err("DENIED".into());
    }
    let body = canonical(&value)?;
    let digest = hash_bytes(&body);
    let prior:Option<String>=db.query_row("SELECT digest FROM adopted_decisions WHERE tenant_id=?1 AND domain_id=?2 AND issuer_id=?3 AND sequence=?4",params![ctx.tenant,ctx.domain,issuer,witness.sequence],|x|x.get(0)).optional().map_err(sql)?;
    let mut affected = Vec::new();
    if let Some(prior) = prior {
        if prior != digest {
            return Err("DISPUTED".into());
        }
    } else {
        // Expiry limits execution, not adoption of an authenticated historical fact.
        // Discarding an expired ALLOW could hide a gap containing a revocation.
        db.execute(
            "INSERT INTO adopted_decisions VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                ctx.tenant,
                ctx.domain,
                issuer,
                reference,
                witness.sequence,
                if revoking { "DENY" } else { "ALLOW" },
                witness.not_after,
                digest,
                body
            ],
        )
        .map_err(sql)?;
        let (mut contiguous,observed):(i64,i64)=db.query_row("SELECT contiguous_version,observed_version FROM revocation_watermarks WHERE tenant_id=?1 AND domain_id=?2",params![ctx.tenant,ctx.domain],|x|Ok((x.get(0)?,x.get(1)?))).map_err(sql)?;
        while let Some(next) = contiguous.checked_add(1) {
            let present:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM adopted_decisions WHERE tenant_id=?1 AND domain_id=?2 AND issuer_id=?3 AND sequence=?4)",params![ctx.tenant,ctx.domain,issuer,next],|x|x.get(0)).map_err(sql)?;
            if !present {
                break;
            }
            contiguous = next;
        }
        let observed = observed.max(witness.sequence);
        let gap = contiguous < observed;
        db.execute("UPDATE revocation_watermarks SET contiguous_version=?3,observed_version=?4,gap=?5,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2",params![ctx.tenant,ctx.domain,contiguous,observed,gap]).map_err(sql)?;
        if revoking {
            crate::standing_admission::close_for_revocation(db,ctx,reference,witness.sequence)?;
        }
        if !allowed(db, ctx)? {
            let mut bindings=db.prepare("SELECT binding_id,revision FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2 AND admission<>'RETIRED' AND desired_mode<>'STOP'").map_err(sql)?;
            let rows: Vec<(String, i64)> = bindings
                .query_map(params![ctx.tenant, ctx.domain], |x| {
                    Ok((x.get(0)?, x.get(1)?))
                })
                .map_err(sql)?
                .collect::<Result<_, _>>()
                .map_err(sql)?;
            for (binding, revision) in rows {
                db.execute("UPDATE run_bindings SET admission='FENCED',desired_mode='STOP',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![ctx.tenant,ctx.domain,binding]).map_err(sql)?;
                crate::actions::enqueue(
                    db,
                    ctx,
                    &oid("authority-stop", &[&issuer, reference, &binding]),
                    "SUPERVISOR",
                    &json!({"bindingRef":r(ctx,&binding),"mode":"STOP","fence":(revision+1).to_string(),"reason":"AUTHORITY_REVOKED_OR_GAP"}),
                )?;
                affected.push(r(ctx, &binding));
            }
        }
    }
    let state = snapshot(db, ctx)?;
    if revoking {
        Ok(json!({"watermark":state["contiguousVersion"],"affectedRefs":affected}))
    } else {
        Ok(
            json!({"adoptedDecisionRef":r(ctx,&oid("adopted",&[&issuer,reference])),"watermark":state["contiguousVersion"]}),
        )
    }
}
