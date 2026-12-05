//! One limited development release for the R Inventory Skill.
use super::*;
use crate::{
    prompt_assets::EvaluationRoles,
    standing_observation::reference,
    work::{qty, revision},
};

pub(crate) const PUBLISH: &str = "PublishSkillVersion";
pub(crate) const CONTROL: &str = "ControlSkillRelease";
pub(super) const RELEASE: &str = "risk-skill-development-release";
const SCOPE: &str = "risk-skill-development/1";
const BASE: &str = "risk-evidence-check-s1";
const CANDIDATE: &str = "risk-evidence-check-s2";

pub(crate) fn validate(kind: &str, p: &Value) -> Result<()> {
    let refs: &[&str] = match kind {
        PUBLISH
            if exact(
                p,
                &[
                    "scopeRef",
                    "versionRef",
                    "fallbackVersionRef",
                    "baseWorkRef",
                    "candidateWorkRef",
                    "originWorkRef",
                    "materialRef",
                    "materialDigest",
                    "validUntil",
                    "maxWorks",
                    "maxReads",
                ],
            ) =>
        {
            utc_seconds(text(p, "validUntil")?)?;
            qty(p, "maxWorks")?;
            qty(p, "maxReads")?;
            if !runtime_state::adapter_qualification::hex_digest(text(p, "materialDigest")?) {
                return Err("INVALID_CONTRACT".into());
            }
            &[
                "scopeRef",
                "versionRef",
                "fallbackVersionRef",
                "baseWorkRef",
                "candidateWorkRef",
                "originWorkRef",
                "materialRef",
            ]
        }
        CONTROL
            if exact(p, &["action", "releaseRef", "causeRef", "targetVersionRef"])
                && p["action"] == "ROLLBACK" =>
        {
            &["releaseRef", "causeRef", "targetVersionRef"]
        }
        _ => return Err("INVALID_CONTRACT:skill release".into()),
    };
    if refs.iter().any(|key| !reference(&p[key])) {
        return Err("INVALID_CONTRACT".into());
    }
    Ok(())
}

fn head(db: &Connection, c: &Context) -> Result<Option<Value>> {
    let body: Option<Vec<u8>> = db
        .query_row(
            "SELECT body FROM risk_skill_release_heads WHERE tenant_id=?1 AND domain_id=?2",
            params![c.tenant, c.domain],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?;
    body.map(|body| parse_strict(&body)).transpose()
}

fn store(db: &Connection, c: &Context, head: &Value) -> Result<()> {
    let revision = qty(head, "releaseRevision")?;
    let bytes = canonical(head)?;
    db.execute(
        "INSERT INTO risk_skill_release_history VALUES(?1,?2,?3,?4)",
        params![c.tenant, c.domain, revision, bytes],
    )
    .map_err(sql)?;
    db.execute(
        "INSERT INTO risk_skill_release_heads VALUES(?1,?2,?3,?4) ON CONFLICT(tenant_id,domain_id)
        DO UPDATE SET revision=excluded.revision,body=excluded.body",
        params![c.tenant, c.domain, revision, bytes],
    )
    .map_err(sql)?;
    Ok(())
}

fn counts(db: &Connection, c: &Context) -> Result<(i64, i64, i64)> {
    db.query_row("SELECT count(DISTINCT work_id),count(dispatch_id),count(operation_id) FROM risk_skill_binding_adoptions
        WHERE tenant_id=?1 AND domain_id=?2 AND json_extract(CAST(body AS TEXT),'$.releaseRef.objectId')=?3",
        params![c.tenant,c.domain,RELEASE],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))).map_err(sql)
}

fn snapshot(db: &Connection, c: &Context, mut head: Value) -> Result<Value> {
    let (works, positions, reads) = counts(db, c)?;
    head["usedWorkCount"] = json!(works.to_string());
    head["readPositionCount"] = json!(positions.to_string());
    head["readCallCount"] = json!(reads.to_string());
    Ok(head)
}

fn current_build(head: &Value) -> Result<()> {
    if head["packagesDigest"] != hash_bytes(PACKAGES.as_bytes())
        || head["interpreterDigest"] != super::interpreter_digest()
        || head["promptPolicyDigest"]
            != hash_bytes(include_bytes!("../../contracts/prompt-policy.json"))
    {
        return Err("DEPENDENCY_STALE".into());
    }
    Ok(())
}

fn check_origin(db: &Connection, c: &Context, p: &Value) -> Result<String> {
    let w = id(p, "originWorkRef")?;
    let material = id(p, "materialRef")?;
    let (state, _, terms) = work(db, c, w)?;
    if p["originWorkRef"] != r(c, w)
        || p["materialRef"] != r(c, material)
        || state != "ACCEPTED"
        || terms["purpose"] != crate::risk_s1::PURPOSE
        || text(&terms, "deadline")? < text(p, "validUntil")?
        || !terms["dataScope"]["allowedRefs"]
            .as_array()
            .is_some_and(|refs| refs.contains(&p["materialRef"]))
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    crate::context_s3::available(db, c, w, material)?;
    let owner = id(&terms, "ownerRef")?;
    let available: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM artifacts a
        JOIN runtime_artifact_work p USING(tenant_id,domain_id,artifact_id)
        WHERE a.tenant_id=?1 AND a.domain_id=?2 AND p.work_id=?3 AND a.artifact_id=?4 AND a.digest=?5
        AND a.state='AVAILABLE' AND a.owner_id=?6 AND a.purpose='risk-review')",
        params![c.tenant,c.domain,w,material,text(p,"materialDigest")?,owner],|row|row.get(0)).map_err(sql)?;
    if !available || !c.active_principals.contains(owner) {
        return Err("EVIDENCE_REQUIRED".into());
    }
    Ok(owner.into())
}

pub(super) fn qualified_arm(
    db: &Connection,
    c: &Context,
    reference: &Value,
    version: &str,
    group: &str,
) -> Result<Value> {
    let w = text(reference, "objectId")?;
    if *reference != r(c, w) || work(db, c, w)?.0 != "CLOSED" {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let adopted = first_adoption(db, c, w)?.ok_or("EVIDENCE_REQUIRED")?.body;
    let skill = &parse_strict(PACKAGES.as_bytes())?[version];
    let selected = adopted["basis"]["catalog"]
        .as_array()
        .ok_or("EVIDENCE_REQUIRED")?
        .iter()
        .find(|row| row["candidateRef"] == adopted["choice"]["candidateRef"])
        .ok_or("EVIDENCE_REQUIRED")?;
    if !adopted["releaseRef"].is_null()
        || adopted["versionRef"] != r(c, &format!("risk-evidence-check-{version}"))
        || adopted["contentDigest"] != digest(skill)?
        || adopted["interpreterDigest"] != super::interpreter_digest()
        || selected["sourceGroup"] != group
        || adopted["choice"]["kind"] != "PROPOSE_READ"
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let accepted: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM facts rv JOIN facts accept
        USING(tenant_id,domain_id)
        WHERE rv.tenant_id=?1 AND rv.domain_id=?2 AND rv.principal='risk-reviewer' AND accept.principal='risk-acceptor'
        AND json_extract(CAST(rv.body AS TEXT),'$.command.targetRef.objectId')=?3
        AND json_extract(CAST(accept.body AS TEXT),'$.command.targetRef.objectId')=?3
        AND json_extract(CAST(rv.body AS TEXT),'$.command.payload.operation')='Verify'
        AND json_extract(CAST(rv.body AS TEXT),'$.result.result.verdict')='Pass'
        AND json_extract(CAST(accept.body AS TEXT),'$.command.payload.operation')='Decide'
        AND json_extract(CAST(accept.body AS TEXT),'$.result.result.decision')='Accept'
        AND json_extract(CAST(rv.body AS TEXT),'$.result.result.reportDigest')=
            json_extract(CAST(accept.body AS TEXT),'$.result.result.reportDigest'))",
        params![c.tenant,c.domain,w],|row|row.get(0)).map_err(sql)?;
    let settled: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM risk_skill_binding_adoptions a
        JOIN runtime_native_operations n USING(tenant_id,domain_id,operation_id)
        JOIN allocations l USING(tenant_id,domain_id,work_id)
        JOIN facts f USING(tenant_id,domain_id)
        WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.work_id=?3 AND n.kind='READ' AND n.state='DONE'
        AND l.dimension='MODEL' AND l.unit='TEST_UNITS' AND l.charged=6 AND l.outstanding=0
        AND f.principal='inventory-source'
        AND json_extract(CAST(f.body AS TEXT),'$.command.targetRef.objectId')=a.work_id
        AND json_extract(CAST(f.body AS TEXT),'$.command.payload.operation')='Complete'
        AND json_extract(CAST(f.body AS TEXT),'$.command.payload.dispatch')=a.dispatch_id
        AND json_extract(CAST(f.body AS TEXT),'$.result.result.status')='ORIGINAL_RESOLVED')",
        params![c.tenant,c.domain,w],|row|row.get(0)).map_err(sql)?;
    if !accepted || !settled {
        return Err("EVIDENCE_REQUIRED".into());
    }
    Ok(adopted)
}

pub(crate) fn publish(
    db: &Connection,
    c: &Context,
    cmd: &Value,
    roles: &EvaluationRoles,
) -> Result<Value> {
    revision(
        cmd,
        "release",
        RELEASE,
        head(db, c)?.map_or(Ok(0), |head| qty(&head, "releaseRevision"))?,
    )?;
    let p = &cmd["payload"];
    let max_works = qty(p, "maxWorks")?;
    let max_reads = qty(p, "maxReads")?;
    if head(db, c)?.is_some()
        || cmd["targetRef"] != r(c, RELEASE)
        || p["scopeRef"] != r(c, SCOPE)
        || p["versionRef"] != r(c, CANDIDATE)
        || p["fallbackVersionRef"] != r(c, BASE)
        || !(1..=10).contains(&max_works)
        || !(1..=10).contains(&max_reads)
    {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    let window = utc_seconds(text(p, "validUntil")?)? - utc_seconds(&c.now)?;
    if !(1..=86_400).contains(&window) {
        return Err("DEPENDENCY_STALE".into());
    }
    let author = check_origin(db, c, p)?;
    crate::prompt_assets::release::independent_issuer(c, roles, &author, "risk-reviewer")?;
    let base = qualified_arm(db, c, &p["baseWorkRef"], "s1", "inventory-primary")?;
    let candidate = qualified_arm(db, c, &p["candidateWorkRef"], "s2", "inventory-independent")?;
    if base["basis"]["fact"] != candidate["basis"]["fact"]
        || base["basis"]["disputedGroup"] != candidate["basis"]["disputedGroup"]
        || base["basis"]["catalog"].as_array().map(|rows| {
            rows.iter()
                .map(|row| row["sourceGroup"].clone())
                .collect::<Vec<_>>()
        }) != candidate["basis"]["catalog"].as_array().map(|rows| {
            rows.iter()
                .map(|row| row["sourceGroup"].clone())
                .collect::<Vec<_>>()
        })
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let mut head = p.clone();
    head["releaseRef"] = r(c, RELEASE);
    head["releaseRevision"] = json!("1");
    head["state"] = json!("ACTIVE");
    head["contentDigest"] = candidate["contentDigest"].clone();
    head["baseDigest"] = base["contentDigest"].clone();
    head["authorRef"] = r(c, &author);
    head["issuerRef"] = r(c, &c.principal);
    head["qualificationCeiling"] = json!("DEV_BOUNDED");
    head["packagesDigest"] = json!(hash_bytes(PACKAGES.as_bytes()));
    head["interpreterDigest"] = json!(super::interpreter_digest());
    head["promptPolicyDigest"] = json!(hash_bytes(include_bytes!(
        "../../contracts/prompt-policy.json"
    )));
    crate::joint_capacity::admit_asset(db, c)?;
    store(db, c, &head)?;
    let mut receipt = snapshot(db, c, head)?;
    receipt["created"] = json!(true);
    Ok(receipt)
}

pub(crate) fn revoke_source(db: &Connection, c: &Context, origins: &[String], seq: i64) -> Result<()> {
    let Some(mut head) = head(db, c)? else {
        return Ok(());
    };
    if head["state"] != "ACTIVE"
        || head["versionRef"] != r(c, CANDIDATE)
        || !origins.iter().any(|origin| head["originWorkRef"] == r(c, origin))
    {
        return Ok(());
    }
    match crate::context_s3::available(
        db,
        c,
        id(&head, "originWorkRef")?,
        id(&head, "materialRef")?,
    ) {
        Ok(()) => return Ok(()),
        Err(error) if error == "CONTEXT_REVOKED" => {}
        Err(error) => return Err(error),
    }
    db.execute(
        "INSERT INTO s3_context_epochs(tenant,domain,work,epoch)
        SELECT a.tenant_id,a.domain_id,a.work_id,1 FROM risk_skill_binding_adoptions a
        JOIN work_items w USING(tenant_id,domain_id,work_id)
        WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.release_revision=1 AND w.commitment='ACCEPTED'
        AND json_extract(a.body,'$.releaseRef.objectId')=?3
        ON CONFLICT(tenant,domain,work) DO UPDATE SET epoch=epoch+1",
        params![c.tenant, c.domain, RELEASE],
    )
    .map_err(sql)?;
    let cause = object_id("skill-source-cut", &[&seq.to_string()]);
    head["state"] = json!("FROZEN");
    head["releaseRevision"] = json!("2");
    head["causeRef"] = r(c, &cause);
    store(db, c, &head)?;
    db.execute(
        "INSERT INTO outbox(tenant_id,domain_id,message_id,causal_seq,destination,body)
        VALUES(?1,?2,?3,?4,'CONTROL',?5)",
        params![
            c.tenant,
            c.domain,
            cause,
            seq,
            canonical(&json!({"event":"SkillReleaseFrozen","result":snapshot(db,c,head)?}))?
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
    let mut head = head(db, c)?.ok_or("NOT_VISIBLE")?;
    revision(cmd, "release", RELEASE, qty(&head, "releaseRevision")?)?;
    let p = &cmd["payload"];
    if cmd["targetRef"] != r(c, RELEASE)
        || p["releaseRef"] != r(c, RELEASE)
        || p["targetVersionRef"] != r(c, BASE)
        || head["state"] != "FROZEN"
        || p["causeRef"] != head["causeRef"]
    {
        return Err("VERSION_CONFLICT".into());
    }
    crate::prompt_assets::release::independent_issuer(
        c,
        roles,
        id(&head, "authorRef")?,
        "risk-reviewer",
    )?;
    current_build(&head)?;
    if text(&head, "validUntil")? <= c.now.as_str() {
        return Err("DEPENDENCY_STALE".into());
    }
    let pending: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM risk_skill_binding_adoptions a
        JOIN run_bindings b USING(tenant_id,domain_id,binding_id)
        JOIN allocations l USING(tenant_id,domain_id,work_id)
        LEFT JOIN runtime_run_heads h USING(tenant_id,domain_id,binding_id)
        LEFT JOIN runtime_native_operations n USING(tenant_id,domain_id,operation_id)
        WHERE a.tenant_id=?1 AND a.domain_id=?2 AND json_extract(CAST(a.body AS TEXT),'$.releaseRef.objectId')=?3
        AND l.dimension='MODEL' AND l.unit='TEST_UNITS'
        AND (b.admission<>'RETIRED' OR b.desired_mode<>'STOP' OR coalesce(h.slot_state,'')<>'RELEASED'
            OR l.outstanding<>0 OR (a.dispatch_id IS NOT NULL AND coalesce(n.state,'')<>'DONE')))",
        params![c.tenant,c.domain,RELEASE],|row|row.get(0)).map_err(sql)?;
    if pending {
        return Err("WAITING_REPLACEMENT".into());
    }
    head["state"] = json!("ACTIVE");
    head["releaseRevision"] = json!("3");
    head["versionRef"] = r(c, BASE);
    head["contentDigest"] = head["baseDigest"].clone();
    head["issuerRef"] = r(c, &c.principal);
    store(db, c, &head)?;
    let mut receipt = snapshot(db, c, head)?;
    receipt["created"] = json!(true);
    Ok(receipt)
}

fn require_active(db: &Connection, c: &Context, head: &Value) -> Result<()> {
    if head["state"] != "ACTIVE" {
        return Err("SKILL_OUTPUT_REVOKED".into());
    }
    current_build(head)?;
    if text(head, "validUntil")? <= c.now.as_str() {
        return Err("DEPENDENCY_STALE".into());
    }
    if head["versionRef"] == r(c, CANDIDATE) {
        check_origin(db, c, head)?;
    }
    Ok(())
}

pub(super) fn active(db: &Connection, c: &Context) -> Result<Value> {
    let head = head(db, c)?.ok_or("SKILL_RELEASE_NOT_ACTIVE")?;
    require_active(db, c, &head)?;
    Ok(head)
}

pub(super) fn guard_output(db: &Connection, c: &Context, adopted: &Value) -> Result<Option<Value>> {
    if adopted["releaseRef"].is_null() {
        return Ok(None);
    }
    let head = head(db, c)?.ok_or("SKILL_OUTPUT_REVOKED")?;
    if adopted["releaseRef"] != head["releaseRef"]
        || adopted["releaseRevision"] != head["releaseRevision"]
        || adopted["versionRef"] != head["versionRef"]
        || adopted["contentDigest"] != head["contentDigest"]
    {
        return Err("SKILL_OUTPUT_REVOKED".into());
    }
    require_active(db, c, &head)?;
    Ok(Some(head))
}

pub(super) fn reserve(db: &Connection, c: &Context, adopted: &Value, work: bool) -> Result<()> {
    let Some(head) = guard_output(db, c, adopted)? else {
        return Ok(());
    };
    let (works, positions, _) = counts(db, c)?;
    let existing = work
        && first_adoption(db, c, id(adopted, "workRef")?)?
            .is_some_and(|prior| prior.body["releaseRef"] == head["releaseRef"]);
    if (work && !existing && works >= qty(&head, "maxWorks")?)
        || (!work && positions >= qty(&head, "maxReads")?)
    {
        return Err("CAPACITY_UNAVAILABLE".into());
    }
    Ok(())
}

pub(super) fn rollback_predecessor(
    db: &Connection,
    c: &Context,
    w: &str,
    old_model: &str,
    prior: &Adoption,
) -> Result<bool> {
    let Some(head) = head(db, c)? else {
        return Ok(false);
    };
    if head["releaseRevision"] != "3"
        || head["state"] != "ACTIVE"
        || head["versionRef"] != r(c, BASE)
        || head["causeRef"].is_null()
    {
        return Ok(false);
    }
    require_active(db, c, &head)?;
    if prior.body["releaseRevision"] != "1"
        || prior.body["releaseRef"] != head["releaseRef"]
        || prior.body["versionRef"] != r(c, CANDIDATE)
    {
        return Ok(false);
    }
    settled_predecessor(db, c, w, old_model, prior)
}

pub(super) fn settled_predecessor(
    db: &Connection,
    c: &Context,
    w: &str,
    old_model: &str,
    prior: &Adoption,
) -> Result<bool> {
    let Some(dispatch) = prior.dispatch.as_deref() else {
        return Ok(false);
    };
    let old_read = id(&prior.body, "bindingRef")?;
    let round = text(&prior.body["basis"], "round")?;
    let Some(risk) = crate::risk_s1::adapter_basis(db, c, w)? else {
        return Ok(false);
    };
    let step = &risk["rounds"][round]["steps"]["1"];
    if risk["rounds"][round]["settled"] != true
        || step["lane"] != "Model"
        || step["evidence"].is_null()
    {
        return Ok(false);
    }
    let (model_work, _, admission, desired, _, _, binding) = actions::binding(db, c, old_model)?;
    if model_work != w
        || admission != "RETIRED"
        || desired != "STOP"
        || binding["continuation"]["oldBindingRef"] != r(c, old_read)
        || !crate::reference_continuation::enhanced_target(db, c, old_model)?
    {
        return Ok(false);
    }
    let model_dispatch = text(step, "dispatch")?;
    let grouped = prior.body.get("assetGroup").is_some();
    let disposed: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM runtime_run_heads h
        JOIN risk_skill_binding_adoptions a ON a.tenant_id=h.tenant_id AND a.domain_id=h.domain_id
        JOIN runtime_native_operations n ON n.tenant_id=a.tenant_id AND n.domain_id=a.domain_id AND n.operation_id=a.operation_id
        JOIN runtime_run_heads prior ON prior.tenant_id=a.tenant_id AND prior.domain_id=a.domain_id AND prior.binding_id=a.binding_id
        JOIN risk_native_steps s ON s.tenant_id=h.tenant_id AND s.domain_id=h.domain_id AND s.work_id=a.work_id AND s.dispatch_id=?6
        JOIN runtime_native_operations model ON model.tenant_id=s.tenant_id AND model.domain_id=s.domain_id AND model.operation_id=s.operation_id
        WHERE h.tenant_id=?1 AND h.domain_id=?2 AND h.binding_id=?3 AND a.binding_id=?4 AND a.work_id=?5
        AND prior.slot_state='RELEASED' AND h.slot_state='RELEASED' AND n.state='DONE' AND n.kind='READ'
        AND model.state='DONE' AND model.kind='MODEL' AND model.binding_id=h.binding_id
        AND (NOT ?7 OR EXISTS(SELECT 1 FROM risk_asset_group_models m
            WHERE m.tenant_id=a.tenant_id AND m.domain_id=a.domain_id AND m.read_binding_id=a.binding_id
            AND m.operation_id=model.operation_id)))",
        params![c.tenant,c.domain,old_model,old_read,w,model_dispatch,grouped],|row|row.get(0),
    ).map_err(sql)?;
    Ok(disposed
        && read_charged(db, c, w, dispatch)?
        && (!grouped || crate::prompt_assets::release::model_charged(db, c, w, model_dispatch)?))
}

pub(crate) fn read(db: &Connection, c: &Context) -> Result<Value> {
    runtime_state::current(db, c, "asset.skill.release.read")?;
    snapshot(db, c, head(db, c)?.ok_or("NOT_VISIBLE")?)
}
