//! Limited release of an exact Prompt/Skill pair on the hosted R path.
use super::*;
use crate::{
    prompt_assets::EvaluationRoles,
    standing_observation::reference,
    work::{qty, revision},
};

pub(crate) const PUBLISH: &str = "PublishAssetGroup";
pub(crate) const CONTROL: &str = "ControlAssetGroupRelease";
pub(in crate::skill_trial) const RELEASE: &str = "risk-asset-group-development-release";
const SCOPE: &str = "risk-asset-group-development/1";

pub(crate) fn validate(kind: &str, p: &Value) -> Result<()> {
    let valid = match kind {
        PUBLISH => {
            exact(
                p,
                &[
                    "scopeRef",
                    "promptVersionRef",
                    "baseWorkRef",
                    "candidateWorkRef",
                    "eligibleWorkRefs",
                    "validUntil",
                    "maxWorks",
                    "maxReads",
                ],
            ) && [
                "scopeRef",
                "promptVersionRef",
                "baseWorkRef",
                "candidateWorkRef",
            ]
            .iter()
            .all(|key| reference(&p[key]))
                && p["eligibleWorkRefs"]
                    .as_array()
                    .is_some_and(|v| (1..=12).contains(&v.len()) && v.iter().all(reference))
        }
        CONTROL => {
            exact(p, &["action", "causeRef", "targetAssetSetDigest"])
                && p["action"] == "ROLLBACK"
                && reference(&p["causeRef"])
                && runtime_state::adapter_qualification::hex_digest(text(
                    p,
                    "targetAssetSetDigest",
                )?)
        }
        _ => false,
    };
    if !valid {
        return Err("INVALID_CONTRACT:asset group release".into());
    }
    if kind == PUBLISH {
        utc_seconds(text(p, "validUntil")?)?;
        qty(p, "maxWorks")?;
        qty(p, "maxReads")?;
    }
    Ok(())
}

fn head(db: &Connection, c: &Context) -> Result<Option<Value>> {
    let bytes: Option<Vec<u8>> = db
        .query_row(
            "SELECT body FROM risk_asset_group_release_history WHERE tenant_id=?1 AND domain_id=?2
        ORDER BY revision DESC LIMIT 1",
            params![c.tenant, c.domain],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?;
    bytes.map(|bytes| parse_strict(&bytes)).transpose()
}

fn counts(db: &Connection, c: &Context) -> Result<(i64, i64, i64)> {
    db.query_row("SELECT count(DISTINCT work_id),count(dispatch_id),count(m.operation_id)
        FROM risk_skill_binding_adoptions a LEFT JOIN risk_asset_group_models m
        ON m.tenant_id=a.tenant_id AND m.domain_id=a.domain_id AND m.read_binding_id=a.binding_id
        WHERE a.tenant_id=?1 AND a.domain_id=?2 AND json_extract(a.body,'$.assetGroup.releaseRef.objectId')=?3",
        params![c.tenant,c.domain,RELEASE],|row| Ok((row.get(0)?,row.get(1)?,row.get(2)?))).map_err(sql)
}

fn snapshot(db: &Connection, c: &Context, mut h: Value) -> Result<Value> {
    let (works, reads, models) = counts(db, c)?;
    h["usedWorkCount"] = json!(works.to_string());
    h["readPositionCount"] = json!(reads.to_string());
    h["modelCallCount"] = json!(models.to_string());
    Ok(h)
}

fn store(db: &Connection, c: &Context, h: &Value) -> Result<()> {
    db.execute(
        "INSERT INTO risk_asset_group_release_history VALUES(?1,?2,?3,?4)",
        params![
            c.tenant,
            c.domain,
            qty(h, "releaseRevision")?,
            canonical(h)?
        ],
    )
    .map_err(sql)?;
    Ok(())
}

fn qualification(db: &Connection, c: &Context, reference: &Value) -> Result<Value> {
    let arm = super::super::release::qualified_arm(db, c, reference, "s1", "inventory-primary")?;
    let bound: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM risk_asset_group_models m
        JOIN runtime_native_operations n USING(tenant_id,domain_id,operation_id)
        WHERE m.tenant_id=?1 AND m.domain_id=?2 AND m.read_binding_id=?3
        AND n.kind='MODEL' AND n.state='DONE')",
            params![c.tenant, c.domain, id(&arm, "bindingRef")?],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if !bound
        || arm["assetGroup"]["slots"]
            .as_array()
            .is_none_or(|v| v.len() != 2)
        || !arm["assetGroup"]["releaseRef"].is_null()
        || arm["assetSetDigest"] != digest(&arm["assetGroup"]["slots"])?
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    Ok(arm)
}

pub(crate) fn publish(
    db: &Connection,
    c: &Context,
    cmd: &Value,
    roles: &EvaluationRoles,
) -> Result<Value> {
    let prior = head(db, c)?;
    revision(
        cmd,
        "release",
        RELEASE,
        prior
            .as_ref()
            .map_or(Ok(0), |h| qty(h, "releaseRevision"))?,
    )?;
    let p = &cmd["payload"];
    let window = utc_seconds(text(p, "validUntil")?)? - utc_seconds(&c.now)?;
    let eligible = p["eligibleWorkRefs"].as_array().ok_or("INVALID_CONTRACT")?;
    let mut ids = std::collections::BTreeSet::new();
    for value in eligible {
        let name = text(value, "objectId")?;
        if *value != r(c, name) || !ids.insert(name) {
            return Err("COMBINATION_UNSUPPORTED".into());
        }
    }
    if prior.is_some()
        || cmd["targetRef"] != r(c, RELEASE)
        || p["scopeRef"] != r(c, SCOPE)
        || !(1..=86_400).contains(&window)
        || !(1..=10).contains(&qty(p, "maxWorks")?)
        || qty(p, "maxWorks")? > eligible.len() as i64
        || !(1..=10).contains(&qty(p, "maxReads")?)
        || p["baseWorkRef"] == p["candidateWorkRef"]
        || p["promptVersionRef"] == r(c, BASE)
    {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    let version = id(p, "promptVersionRef")?;
    if p["promptVersionRef"] != r(c, version) {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    let (record, _, sources) = crate::prompt_assets::group_candidate(db, c, version)?;
    let author = id(&record, "ownerRef")?;
    crate::prompt_assets::release::independent_issuer(c, roles, author, "risk-reviewer")?;
    let base = qualification(db, c, &p["baseWorkRef"])?;
    let candidate = qualification(db, c, &p["candidateWorkRef"])?;
    let base_slots = &base["assetGroup"]["slots"];
    let candidate_slots = &candidate["assetGroup"]["slots"];
    if base_slots[0] != prompt(db, c, None, "s1")?.0
        || candidate_slots[0]["versionRef"] != p["promptVersionRef"]
        || candidate_slots[0]["contentDigest"] != record["contentDigest"]
        || candidate_slots[1] != base_slots[1]
        || candidate["basis"]["fact"] != base["basis"]["fact"]
        || candidate["basis"]["disputedGroup"] != base["basis"]["disputedGroup"]
        || catalog_basis(&candidate) != catalog_basis(&base)
        || sources
            .iter()
            .any(|s| s["validUntil"].as_str() < p["validUntil"].as_str())
        || ids.contains(id(p, "baseWorkRef")?)
        || ids.contains(id(p, "candidateWorkRef")?)
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let mut h = p.clone();
    h["eligibleWorkRefs"] = json!(ids.into_iter().map(|w| r(c, w)).collect::<Vec<_>>());
    h["releaseRef"] = r(c, RELEASE);
    h["releaseRevision"] = json!("1");
    h["state"] = json!("ACTIVE");
    h["slots"] = candidate_slots.clone();
    h["assetSetDigest"] = candidate["assetSetDigest"].clone();
    h["fallbackSlots"] = base_slots.clone();
    h["fallbackAssetSetDigest"] = base["assetSetDigest"].clone();
    h["authorRef"] = record["ownerRef"].clone();
    h["issuerRef"] = r(c, &c.principal);
    h["interpreterDigest"] = json!(interpreter_digest());
    h["promptPolicyDigest"] = json!(hash_bytes(POLICY));
    h["qualificationCeiling"] = json!("DEV_BOUNDED");
    crate::joint_capacity::admit_asset(db, c)?;
    store(db, c, &h)?;
    receipt(db, c, h)
}

fn catalog_basis(arm: &Value) -> Option<Vec<(&Value, &Value, &Value)>> {
    arm["basis"]["catalog"].as_array().map(|rows| {
        rows.iter()
            .map(|row| {
                (
                    &row["sourceGroup"],
                    &row["operationContractRef"],
                    &row["mappingDigest"],
                )
            })
            .collect()
    })
}

fn receipt(db: &Connection, c: &Context, h: Value) -> Result<Value> {
    let mut result = snapshot(db, c, h)?;
    result["created"] = json!(true);
    Ok(result)
}

fn current(c: &Context, h: &Value) -> Result<()> {
    if h["state"] != "ACTIVE" {
        return Err("ASSET_GROUP_REVOKED".into());
    }
    if h["interpreterDigest"] != interpreter_digest()
        || h["promptPolicyDigest"] != hash_bytes(POLICY)
        || text(h, "validUntil")? <= c.now.as_str()
    {
        return Err("DEPENDENCY_STALE".into());
    }
    Ok(())
}

pub(in crate::skill_trial) fn active(
    db: &Connection,
    c: &Context,
    w: &str,
) -> Result<(Value, PromptSlot)> {
    let h = head(db, c)?.ok_or("ASSET_GROUP_RELEASE_NOT_ACTIVE")?;
    current(c, &h)?;
    if !h["eligibleWorkRefs"]
        .as_array()
        .is_some_and(|v| v.contains(&r(c, w)))
    {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    let prompt = &h["slots"][0];
    let slot = PromptSlot {
        prompt_version_ref: prompt["versionRef"].clone(),
        prompt_content_digest: text(prompt, "contentDigest")?.into(),
    };
    Ok((h, slot))
}

pub(super) fn guard(db: &Connection, c: &Context, adopted: &Value) -> Result<()> {
    let group = &adopted["assetGroup"];
    if group["releaseRef"].is_null() {
        return Ok(());
    }
    let h = head(db, c)?.ok_or("ASSET_GROUP_REVOKED")?;
    if group["releaseRef"] != h["releaseRef"]
        || group["releaseRevision"] != h["releaseRevision"]
        || group["slots"] != h["slots"]
        || adopted["assetSetDigest"] != h["assetSetDigest"]
        || !h["eligibleWorkRefs"]
            .as_array()
            .is_some_and(|v| v.contains(&adopted["workRef"]))
    {
        return Err("ASSET_GROUP_REVOKED".into());
    }
    current(c, &h)
}

pub(in crate::skill_trial) fn reserve(
    db: &Connection,
    c: &Context,
    adopted: &Value,
    work: bool,
) -> Result<()> {
    if adopted["assetGroup"]["releaseRef"].is_null() {
        return Ok(());
    }
    guard(db, c, adopted)?;
    let h = head(db, c)?.ok_or("ASSET_GROUP_REVOKED")?;
    let (works, reads, _) = counts(db, c)?;
    let existing = work
        && first_adoption(db, c, id(adopted, "workRef")?)?.is_some_and(|original| {
            adoption_release(&original.body)["releaseRef"] == h["releaseRef"]
        });
    if work && !existing && works >= qty(&h, "maxWorks")? || !work && reads >= qty(&h, "maxReads")?
    {
        return Err("CAPACITY_UNAVAILABLE".into());
    }
    Ok(())
}

pub(in crate::skill_trial) fn rollback_predecessor(
    db: &Connection,
    c: &Context,
    work: &str,
    old_model: &str,
    prior: &Adoption,
) -> Result<bool> {
    let (h, _) = active(db, c, work)?;
    let old = adoption_release(&prior.body);
    if h["releaseRevision"] != "3"
        || h["assetSetDigest"] != h["fallbackAssetSetDigest"]
        || old["releaseRevision"] != "1"
        || old["releaseRef"] != h["releaseRef"]
        || old["slots"][0]["versionRef"] != h["promptVersionRef"]
        || old["slots"][1] != h["slots"][1]
    {
        return Ok(false);
    }
    let seq: Option<i64> = db
        .query_row(
            "SELECT causal_seq FROM risk_asset_group_cuts
        WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND binding_id=?4",
            params![c.tenant, c.domain, work, id(&prior.body, "bindingRef")?],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?;
    if !seq.is_some_and(|seq| {
        h["causeRef"]
            == r(
                c,
                &object_id("asset-group-release-cut", &[&seq.to_string()]),
            )
    }) {
        return Ok(false);
    }
    let risk = crate::risk_s1::adapter_basis(db, c, work)?.ok_or("RECONCILIATION_REQUIRED")?;
    if !matches!(risk["wait"]["state"].as_str(), Some("READY" | "CONSUMED")) {
        return Ok(false);
    }
    super::super::release::settled_predecessor(db, c, work, old_model, prior)
}

pub(in crate::skill_trial) fn successor_context(
    db: &Connection,
    c: &Context,
    work: &str,
    round: &str,
    prior: &Value,
    adopted: &Value,
) -> Result<bool> {
    let risk = crate::risk_s1::adapter_basis(db, c, work)?.ok_or("RECONCILIATION_REQUIRED")?;
    Ok(risk["wait"]["state"] == "CONSUMED"
        && risk["wait"]["resume_round"] == round
        && qty(&adopted["basis"], "contextEpoch")? > qty(&prior["basis"], "contextEpoch")?)
}

pub(super) fn source_revoked(db: &Connection, c: &Context, origins: &str, seq: i64) -> Result<()> {
    let Some(mut h) = head(db, c)? else {
        return Ok(());
    };
    if h["state"] != "ACTIVE" || h["releaseRevision"] != "1" {
        return Ok(());
    }
    let revoked: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM prompt_asset_lineage l
        JOIN s3_context_revocations x ON x.tenant=l.tenant_id AND x.domain=l.domain_id
        AND x.work=l.origin_work_id AND x.artifact=l.material_id
        WHERE l.tenant_id=?1 AND l.domain_id=?2 AND l.version_id=?3
        AND l.origin_work_id IN (SELECT value FROM json_each(?4)))",
            params![c.tenant, c.domain, id(&h, "promptVersionRef")?, origins],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if !revoked {
        return Ok(());
    }
    let cause = object_id("asset-group-release-cut", &[&seq.to_string()]);
    h["causeRef"] = r(c, &cause);
    h["state"] = json!("FROZEN");
    h["releaseRevision"] = json!("2");
    store(db, c, &h)?;
    db.execute(
        "INSERT INTO outbox(tenant_id,domain_id,message_id,causal_seq,destination,body)
        VALUES(?1,?2,?3,?4,'CONTROL',?5)",
        params![
            c.tenant,
            c.domain,
            cause,
            seq,
            canonical(&json!({"event":"AssetGroupReleaseFrozen","result":snapshot(db,c,h)?}))?
        ],
    )
    .map_err(sql)?;
    Ok(())
}

pub(crate) fn rollback(
    db: &Connection,
    c: &Context,
    cmd: &Value,
    roles: &EvaluationRoles,
) -> Result<Value> {
    let mut h = head(db, c)?.ok_or("NOT_VISIBLE")?;
    revision(cmd, "release", RELEASE, qty(&h, "releaseRevision")?)?;
    let p = &cmd["payload"];
    if cmd["targetRef"] != r(c, RELEASE)
        || h["state"] != "FROZEN"
        || p["causeRef"] != h["causeRef"]
        || p["targetAssetSetDigest"] != h["fallbackAssetSetDigest"]
    {
        return Err("VERSION_CONFLICT".into());
    }
    crate::prompt_assets::release::independent_issuer(
        c,
        roles,
        id(&h, "authorRef")?,
        "risk-reviewer",
    )?;
    let pending: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM risk_skill_binding_adoptions a
        JOIN allocations l USING(tenant_id,domain_id,work_id)
        LEFT JOIN runtime_native_operations n USING(tenant_id,domain_id,operation_id)
        WHERE a.tenant_id=?1 AND a.domain_id=?2 AND json_extract(a.body,'$.assetGroup.releaseRef.objectId')=?3
        AND l.dimension='MODEL' AND l.unit='TEST_UNITS'
        AND (l.outstanding<>0 OR (a.dispatch_id IS NOT NULL AND coalesce(n.state,'')<>'DONE')
            OR EXISTS(SELECT 1 FROM run_bindings b LEFT JOIN runtime_run_heads h USING(tenant_id,domain_id,binding_id)
                WHERE b.tenant_id=a.tenant_id AND b.domain_id=a.domain_id AND b.work_id=a.work_id
                AND (b.admission<>'RETIRED' OR b.desired_mode<>'STOP' OR coalesce(h.slot_state,'')<>'RELEASED'))))",
        params![c.tenant,c.domain,RELEASE],|row|row.get(0)).map_err(sql)?;
    if pending {
        return Err("WAITING_REPLACEMENT".into());
    }
    h["state"] = json!("ACTIVE");
    h["releaseRevision"] = json!("3");
    h["slots"] = h["fallbackSlots"].clone();
    h["assetSetDigest"] = h["fallbackAssetSetDigest"].clone();
    h["issuerRef"] = r(c, &c.principal);
    current(c, &h)?;
    store(db, c, &h)?;
    receipt(db, c, h)
}

pub(crate) fn read(db: &Connection, c: &Context) -> Result<Value> {
    runtime_state::current(db, c, "asset.group.release.read")?;
    snapshot(db, c, head(db, c)?.ok_or("NOT_VISIBLE")?)
}

pub(crate) fn model_original(db: &Connection, c: &Context, args: &Value) -> Result<Value> {
    runtime_state::current(db, c, "asset.skill.read")?;
    let op = id(args, "operationRef")?;
    if !exact(args, &["operationRef"]) || args["operationRef"] != r(c, op) {
        return Err("NOT_VISIBLE".into());
    }
    let (w, binding, dispatch, allocation, body, request_digest, state, charged, held):
        (String,String,String,String,Vec<u8>,String,String,i64,i64) = db.query_row(
        "SELECT a.work_id,n.binding_id,s.dispatch_id,l.allocation_id,a.body,m.request_digest,n.state,l.charged,l.outstanding
        FROM risk_asset_group_models m JOIN runtime_native_operations n USING(tenant_id,domain_id,operation_id)
        JOIN risk_native_steps s USING(tenant_id,domain_id,operation_id)
        JOIN risk_skill_binding_adoptions a ON a.tenant_id=m.tenant_id AND a.domain_id=m.domain_id AND a.binding_id=m.read_binding_id
        JOIN allocations l ON l.tenant_id=a.tenant_id AND l.domain_id=a.domain_id AND l.work_id=a.work_id
        WHERE m.tenant_id=?1 AND m.domain_id=?2 AND m.operation_id=?3 AND n.kind='MODEL'
        AND l.dimension='MODEL' AND l.unit='TEST_UNITS'",params![c.tenant,c.domain,op],
        |row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?,row.get(6)?,row.get(7)?,row.get(8)?)))
        .optional().map_err(sql)?.ok_or("NOT_VISIBLE")?;
    if !c.active_principals.contains(&c.principal)
        || work(db, c, &w)?.2["ownerRef"] != r(c, &c.principal)
    {
        return Err("NOT_VISIBLE".into());
    }
    let adoption = parse_strict(&body)?;
    let model_charged = crate::prompt_assets::release::model_charged(db, c, &w, &dispatch)?;
    Ok(
        json!({"operationRef":r(c,op),"workRef":r(c,&w),"bindingRef":r(c,&binding),"dispatch":dispatch,
        "allocationRef":r(c,&allocation),"assetSetDigest":adoption["assetSetDigest"],
        "releaseRef":adoption["assetGroup"]["releaseRef"],"releaseRevision":adoption["assetGroup"]["releaseRevision"],
        "requestDigest":request_digest,"state":state,"modelCharged":if model_charged {"2"} else {"0"},
        "workCharged":charged.to_string(),"workOutstanding":held.to_string(),"unit":"TEST_UNITS"}),
    )
}
