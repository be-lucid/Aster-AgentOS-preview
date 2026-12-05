//! Commitment closure preserves unknown effects, cost tails, and stop obligations.
use crate::{
    VerifiedContext,
    protocol::{canonical, hash_bytes, object_id as oid},
    work::{id, r, revision, sql, text, work},
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub fn execute(db: &Connection, c: &Value, ctx: &VerifiedContext) -> Result<Value, String> {
    let p = &c["payload"];
    let w = id(p, "workRef")?;
    crate::authority::write_work(db, ctx, w, "work.close")?;
    let (state, v, contract) = work(db, ctx, w)?;
    revision(c, "work", w, v)?;
    let mut statement=db.prepare("WITH RECURSIVE owned(work_id) AS(SELECT work_id FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 UNION ALL SELECT child.work_id FROM work_items child JOIN owned ON child.parent_id=owned.work_id WHERE child.tenant_id=?1 AND child.domain_id=?2) SELECT work_id FROM owned").map_err(sql)?;
    let owned: Vec<String> = statement
        .query_map(params![ctx.tenant, ctx.domain, w], |x| x.get(0))
        .map_err(sql)?
        .collect::<Result<_, _>>()
        .map_err(sql)?;
    let mut inventory = Vec::new();
    let next = match text(p, "phase")? {
        "BEGIN" if state == "ACCEPTED" => {
            let seq: i64 = db
                .query_row(
                    "SELECT commit_seq+1 FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
                    params![ctx.tenant, ctx.domain],
                    |x| x.get(0),
                )
                .map_err(sql)?;
            for child in &owned {
                db.execute("UPDATE work_items SET commitment='CLOSING',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND commitment='ACCEPTED'",params![ctx.tenant,ctx.domain,child]).map_err(sql)?;
                let mut bindings=db.prepare("SELECT binding_id,revision FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND desired_mode<>'STOP'").map_err(sql)?;
                let rows: Vec<(String, i64)> = bindings
                    .query_map(params![ctx.tenant, ctx.domain, child], |x| {
                        Ok((x.get(0)?, x.get(1)?))
                    })
                    .map_err(sql)?
                    .collect::<Result<_, _>>()
                    .map_err(sql)?;
                for (b, bv) in rows {
                    db.execute("UPDATE run_bindings SET admission='FENCED',desired_mode='STOP',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![ctx.tenant,ctx.domain,b]).map_err(sql)?;
                    let dispatch = oid("close-stop", &[&seq.to_string(), &b]);
                    crate::actions::enqueue(
                        db,
                        ctx,
                        &dispatch,
                        "SUPERVISOR",
                        &json!({"bindingRef":r(ctx,&b),"mode":"STOP","fence":(bv+1).to_string(),"reason":"WORK_CLOSING"}),
                    )?;
                    inventory.push(json!({"bindingRef":r(ctx,&b),"stopDispatchId":dispatch,"exit":"NOT_PROVEN"}));
                }
            }
            "CLOSING"
        }
        "FINALIZE" if state == "CLOSING" => {
            crate::federation::closure_allowed(db, ctx, w)?;
            let basis = p["basisRefs"].as_array().ok_or("INVALID_CONTRACT")?;
            let expired_asset_basis = crate::skill_trial::standing_wait::close_basis(db,ctx,w,basis)?;
            let digest = hash_bytes(&canonical(p)?);
            let accepted = crate::product::accepted(db, ctx, w).unwrap_or(false);
            let risk_acceptance = crate::risk_s1::acceptance_ref(db, ctx, w)?.or(crate::purchase_s2::acceptance(db, ctx, w)?.flatten());
            let accepted_basis=accepted&&basis.iter().any(|reference|{
                let Some(id)=reference["objectId"].as_str() else{return false};
                if risk_acceptance.as_deref() == Some(id) { return true; }
                db.query_row("SELECT EXISTS(SELECT 1 FROM acceptances WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND acceptance_id=?4 AND decision='ACCEPTED' AND rowid=(SELECT max(rowid) FROM acceptances WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3))",params![ctx.tenant,ctx.domain,w,id],|r|r.get::<_,bool>(0)).unwrap_or(false)
            });
            if basis.is_empty()
                || !accepted_basis && !expired_asset_basis
                    && !basis.iter().any(|reference| {
                        reference["objectId"].as_str().is_some_and(|b| {
                            ctx.verified_evidence.contains(b)
                                && ctx.approved_payloads.get(b) == Some(&digest)
                        })
                    })
            {
                return Err("EVIDENCE_REQUIRED".into());
            }
            // Delivery acceptance is B authority; a C signature cannot substitute for it.
            if contract["closeRules"]["requireAcceptedDelivery"] == true && !accepted && !expired_asset_basis {
                return Err("EVIDENCE_REQUIRED".into());
            }
            let children:i64=db.query_row("SELECT count(*) FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND parent_id=?3 AND commitment<>'CLOSED'",params![ctx.tenant,ctx.domain,w],|x|x.get(0)).map_err(sql)?;
            if children > 0 {
                return Err("EVIDENCE_REQUIRED".into());
            }
            let mut required = BTreeSet::new();
            for child in &owned {
                let mut unknown:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM human_work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND state IN('OPEN','CLAIMED'))",params![ctx.tenant,ctx.domain,child],|r|r.get(0)).map_err(sql)?;
                for (table, key, predicate) in [
                    ("run_bindings", "binding_id", "admission<>'RETIRED'"),
                    (
                        "actions",
                        "action_id",
                        "effect_knowledge IN('POSSIBLE','PARTIAL','DISPUTED')",
                    ),
                    ("allocations", "allocation_id", "outstanding>0"),
                ] {
                    let query = format!(
                        "SELECT {key} FROM {table} WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND {predicate}"
                    );
                    let mut s = db.prepare(&query).map_err(sql)?;
                    for key in s
                        .query_map(params![ctx.tenant, ctx.domain, child], |x| {
                            x.get::<_, String>(0)
                        })
                        .map_err(sql)?
                    {
                        unknown = true;
                        inventory.push(json!({"kind":table,"subjectRef":r(ctx,&key.map_err(sql)?),"settled":false}));
                    }
                }
                let primary = oid("owner", &[child]);
                let mut obligations=db.prepare("SELECT obligation_id,owner,status FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND status<>'RESOLVED'").map_err(sql)?;
                let rows: Vec<(String, String, String)> = obligations
                    .query_map(params![ctx.tenant, ctx.domain, child], |x| {
                        Ok((x.get(0)?, x.get(1)?, x.get(2)?))
                    })
                    .map_err(sql)?
                    .collect::<Result<_, _>>()
                    .map_err(sql)?;
                if unknown && !rows.iter().any(|x| x.0 == primary) {
                    return Err("EVIDENCE_REQUIRED".into());
                }
                for (obligation, owner, status) in rows {
                    if obligation == primary && !unknown {
                        db.execute("UPDATE obligations SET status='RESOLVED',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3",params![ctx.tenant,ctx.domain,obligation]).map_err(sql)?;
                        continue;
                    }
                    if contract["closeRules"]["allowUnresolvedWithOwner"] != true
                        || !ctx.active_principals.contains(&owner)
                    {
                        return Err("EVIDENCE_REQUIRED".into());
                    }
                    required.insert(obligation.clone());
                    inventory.push(json!({"obligationRef":r(ctx,&obligation),"ownerRef":r(ctx,&owner),"status":status}));
                }
            }
            let dispositions = p["unresolvedDispositionRefs"]
                .as_array()
                .ok_or("INVALID_CONTRACT")?;
            let provided: BTreeSet<String> = dispositions
                .iter()
                .map(|x| text(x, "objectId").map(str::to_owned))
                .collect::<Result<_, _>>()?;
            if provided.len() != dispositions.len() || required != provided {
                return Err("EVIDENCE_REQUIRED".into());
            }
            db.execute("UPDATE work_items SET commitment='CLOSED',revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![ctx.tenant,ctx.domain,w]).map_err(sql)?;
            "CLOSED"
        }
        _ => return Err("VERSION_CONFLICT".into()),
    };
    let decision = oid("close", &[&ctx.logical_client, text(c, "requestId")?]);
    db.execute("INSERT INTO work_close_decisions VALUES(?1,?2,?3,?4,?5,?6)",params![ctx.tenant,ctx.domain,decision,w,next,canonical(&json!({"command":p,"inventory":inventory,"ownedWorkRefs":owned.iter().map(|x|r(ctx,x)).collect::<Vec<_>>(),"fullySettled":"NOT_DERIVED"}))?]).map_err(sql)?;
    Ok(json!({"commitment":next,"closeDecisionRef":r(ctx,&decision)}))
}
