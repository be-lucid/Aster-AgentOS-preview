//! Single-scope Prompt rollout for the local hosted development profile.
use super::{evaluation::*, trial, *};
use crate::{protocol::utc_seconds, work::qty};

pub(super) const PUBLISH: &str = "PublishAssetVersion";
pub(super) const CONTROL: &str = "ControlAssetRelease";
pub(super) const ENROLL: &str = "EnrollPromptReleaseWork";
pub(crate) const RELEASE: &str = "risk-prompt-development-release";
const RELEASE_SCOPE: &str = "risk-prompt-development/1";

struct Head {
    revision: i64,
    state: String,
    version: String,
    body: Value,
}

pub(super) fn validate(kind: &str, p: &Value) -> Result<()> {
    let refs: &[&str] = match kind {
        PUBLISH => &[
            "evaluationPlanRef",
            "evaluationRef",
            "scopeRef",
            "versionRef",
            "fallbackVersionRef",
        ],
        CONTROL => &["releaseRef", "causeRef", "targetVersionRef"],
        ENROLL => &["scopeRef"],
        _ => &["releaseRef", "bindingRef", "contextManifestRef"],
    };
    let extra: &[&str] = match kind {
        PUBLISH => &["maxWorks", "validUntil"],
        CONTROL => &["action"],
        ENROLL => &[],
        _ => &["round", "ordinal", "dispatch"],
    };
    if !exact(p, &[refs, extra].concat()) || !refs.iter().all(|key| reference(&p[key])) {
        return Err("INVALID_CONTRACT:Prompt release".into());
    }
    match kind {
        PUBLISH => {
            instant(text(p, "validUntil")?)?;
            qty(p, "maxWorks")?;
        }
        CONTROL if p["action"] != "ROLLBACK" => {
            return Err("INVALID_CONTRACT:release action".into());
        }
        trial::BIND
            if p["ordinal"] != "0" || !p["round"].is_string() || !p["dispatch"].is_string() =>
        {
            return Err("INVALID_CONTRACT:release position".into());
        }
        _ => (),
    }
    Ok(())
}

fn head(db: &Connection, c: &Context) -> Result<Option<Head>> {
    let row: Option<(i64,String,String,Vec<u8>)> = db.query_row(
        "SELECT revision,state,version_id,body FROM prompt_release_heads WHERE tenant_id=?1 AND domain_id=?2 AND release_id=?3",
        params![c.tenant,c.domain,RELEASE], |row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
    ).optional().map_err(sql)?;
    row.map(|(revision, state, version, body)| {
        Ok(Head {
            revision,
            state,
            version,
            body: crate::parse_strict(&body)?,
        })
    })
    .transpose()
}

fn store_head(db: &Connection, c: &Context, head: &Head) -> Result<()> {
    let mut body = head.body.clone();
    body["state"] = json!(head.state);
    body["releaseRevision"] = json!(head.revision.to_string());
    let bytes = canonical(&body)?;
    db.execute(
        "INSERT INTO prompt_release_heads VALUES(?1,?2,?3,?4,?5,?6,?7)
        ON CONFLICT(tenant_id,domain_id,release_id) DO UPDATE SET revision=excluded.revision,
        state=excluded.state,version_id=excluded.version_id,body=excluded.body",
        params![
            c.tenant,
            c.domain,
            RELEASE,
            head.revision,
            head.state,
            head.version,
            bytes
        ],
    )
    .map_err(sql)?;
    db.execute(
        "INSERT INTO prompt_release_history VALUES(?1,?2,?3,?4,?5)",
        params![c.tenant, c.domain, RELEASE, head.revision, bytes],
    )
    .map_err(sql)?;
    Ok(())
}

fn counts(db: &Connection, c: &Context) -> Result<(i64, i64)> {
    db.query_row(
        "SELECT (SELECT count(*) FROM (
            SELECT work_id FROM prompt_release_binding_adoptions WHERE tenant_id=?1 AND domain_id=?2 AND release_id=?3
            UNION SELECT work_id FROM standing_prompt_wait_consumptions WHERE tenant_id=?1 AND domain_id=?2)),
         (SELECT count(*) FROM prompt_release_binding_adoptions a JOIN prompt_release_binding_calls m USING(tenant_id,domain_id,binding_id)
            WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.release_id=?3)",
        params![c.tenant, c.domain, RELEASE],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .map_err(sql)
}

fn snapshot(db: &Connection, c: &Context, head: &Head) -> Result<Value> {
    let (used, calls) = counts(db, c)?;
    Ok(
        json!({"releaseRef":r(c,RELEASE),"releaseRevision":head.revision.to_string(),"scopeRef":r(c,RELEASE_SCOPE),
        "versionRef":r(c,&head.version),"state":head.state,"maxWorks":head.body["maxWorks"],
        "usedWorkCount":used.to_string(),"modelCallCount":calls.to_string(),"causeRef":head.body["causeRef"],
        "validUntil":head.body["validUntil"],"qualificationCeiling":"DEV_BOUNDED"}),
    )
}

pub(crate) fn independent_issuer(
    c: &Context,
    roles: &Roles,
    author: &str,
    evaluator: &str,
) -> Result<()> {
    let issuer = roles
        .get(&c.principal)
        .filter(|role| role.development_release)
        .ok_or("DENIED")?;
    let author_role = roles.get(author).ok_or("EVIDENCE_REQUIRED")?;
    let evaluator_role = roles.get(evaluator).ok_or("EVIDENCE_REQUIRED")?;
    if issuer.responsibility_id.is_empty()
        || [author, evaluator].contains(&c.principal.as_str())
        || issuer.responsibility_id == author_role.responsibility_id
        || issuer.responsibility_id == evaluator_role.responsibility_id
    {
        return Err("DENIED".into());
    }
    Ok(())
}

pub(super) fn publish(db: &Connection, c: &Context, cmd: &Value, roles: &Roles) -> Result<Value> {
    revision(
        cmd,
        "release",
        RELEASE,
        head(db, c)?.map_or(0, |head| head.revision),
    )?;
    if cmd["targetRef"] != r(c, RELEASE) || head(db, c)?.is_some() {
        return Err("VERSION_CONFLICT".into());
    }
    let p = &cmd["payload"];
    if p["scopeRef"] != r(c, RELEASE_SCOPE)
        || p["fallbackVersionRef"] != r(c, BASE)
        || !(1..=10).contains(&qty(p, "maxWorks")?)
    {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    let until = text(p, "validUntil")?;
    if until <= c.now.as_str() || utc_seconds(until)? - utc_seconds(&c.now)? > 86_400 {
        return Err("DEPENDENCY_STALE".into());
    }
    let version = id(p, "versionRef")?;
    let (plan, evaluation): (Vec<u8>, Vec<u8>) = db
        .query_row(
            "SELECT e.body,q.receipt FROM prompt_evaluation_plans e
        JOIN prompt_evaluation_results q USING(tenant_id,domain_id,plan_id)
        WHERE e.tenant_id=?1 AND e.domain_id=?2 AND e.plan_id=?3 AND e.version_id=?4",
            params![c.tenant, c.domain, id(p, "evaluationPlanRef")?, version],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sql)?
        .ok_or("EVIDENCE_REQUIRED")?;
    let plan = crate::parse_strict(&plan)?;
    let evaluation = crate::parse_strict(&evaluation)?;
    let summary = &evaluation["summary"];
    if p["evaluationRef"] != evaluation["evaluationRef"]
        || evaluation["qualificationCeiling"] != "DEV_BOUNDED"
        || evaluation["disposition"] != "VALUE_NOT_ESTABLISHED"
        || !spec_current(&plan["basis"])
        || plan["lock"].get("hostedBasis").is_none()
        || until > text(&evaluation, "validUntil")?
        || summary["baseQualified"] != summary["attemptedPairs"]
        || summary["candidateQualified"] != summary["attemptedPairs"]
        || summary["budgetBoundEstablished"] != true
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let (record, package) = load_candidate(db, c, version)?;
    let author = id(&record, "ownerRef")?;
    let evaluator = id(&plan, "ownerRef")?;
    independent_issuer(c, roles, author, evaluator)?;
    if role_pin(roles, author, evaluator)?.1 != plan["trustDigest"] {
        return Err("DEPENDENCY_STALE".into());
    }
    for source in available_candidate(db, c, &record, package.as_deref())? {
        if until > text(&source, "validUntil")? {
            return Err("DEPENDENCY_STALE".into());
        }
    }
    let mut body = p.clone();
    body["issuerRef"] = r(c, &c.principal);
    body["authorRef"] = r(c, author);
    body["evaluatorRef"] = r(c, evaluator);
    body["hostedBasis"] = plan["lock"]["hostedBasis"].clone();
    body["policyDigest"] = json!(hash_bytes(POLICY));
    body["contentDigest"] = record["contentDigest"].clone();
    body["baseDigest"] = plan["basis"]["baseDigest"].clone();
    let head = Head {
        revision: 1,
        state: "ACTIVE".into(),
        version: version.into(),
        body,
    };
    crate::joint_capacity::admit_asset(db, c)?;
    store_head(db, c, &head)?;
    let mut receipt = snapshot(db, c, &head)?;
    receipt["created"] = json!(true);
    Ok(receipt)
}

pub(super) fn rollback(db: &Connection, c: &Context, cmd: &Value, roles: &Roles) -> Result<Value> {
    let mut head = head(db, c)?.ok_or("NOT_VISIBLE")?;
    revision(cmd, "release", RELEASE, head.revision)?;
    let p = &cmd["payload"];
    if cmd["targetRef"] != r(c, RELEASE)
        || p["releaseRef"] != r(c, RELEASE)
        || p["targetVersionRef"] != r(c, BASE)
        || head.state != "FROZEN"
        || p["causeRef"] != head.body["causeRef"]
    {
        return Err("VERSION_CONFLICT".into());
    }
    independent_issuer(
        c,
        roles,
        id(&head.body, "authorRef")?,
        id(&head.body, "evaluatorRef")?,
    )?;
    if text(&head.body, "validUntil")? <= c.now.as_str()
        || head.body["policyDigest"] != hash_bytes(POLICY)
    {
        return Err("DEPENDENCY_STALE".into());
    }
    let pending: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM prompt_release_binding_adoptions a
        JOIN prompt_release_binding_calls m USING(tenant_id,domain_id,binding_id)
        JOIN runtime_native_operations n USING(tenant_id,domain_id,operation_id)
        JOIN allocations l USING(tenant_id,domain_id,work_id)
        WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.release_id=?3
        AND (n.state<>'DONE' OR l.outstanding<>0))",
            params![c.tenant, c.domain, RELEASE],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if pending {
        return Err("WAITING_REPLACEMENT".into());
    }
    if crate::joint_capacity::enabled(db, c)? {
        let control = id(&head.body,"causeRef")?;
        let protected = crate::joint_capacity::release_control::previous(db,c,control)?
            .map_or(head.revision-1, |(revision,_)| revision);
        if crate::joint_capacity::release_control::pending(db,c,RELEASE,protected)? {
            return Err("WAITING_REPLACEMENT".into());
        }
        let exposed: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM run_bindings b
            JOIN (SELECT tenant_id,domain_id,binding_id,release_revision FROM prompt_release_binding_adoptions
                UNION SELECT tenant_id,domain_id,binding_id,release_revision FROM standing_prompt_wait_consumptions) a
            USING(tenant_id,domain_id,binding_id) WHERE b.tenant_id=?1 AND b.domain_id=?2
            AND a.release_revision=?3 AND b.admission<>'RETIRED')",
            params![c.tenant,c.domain,protected], |row| row.get(0)).map_err(sql)?;
        if exposed { return Err("WAITING_REPLACEMENT".into()); }
    }
    head.revision = head.revision.checked_add(1).ok_or("MAINTENANCE_REQUIRED")?;
    head.state = "ACTIVE".into();
    head.version = BASE.into();
    head.body["contentDigest"] = head.body["baseDigest"].clone();
    head.body["versionRef"] = r(c, BASE);
    head.body["issuerRef"] = r(c, &c.principal);
    store_head(db, c, &head)?;
    let mut receipt = snapshot(db, c, &head)?;
    receipt["created"] = json!(true);
    Ok(receipt)
}

pub(crate) fn source_revoked(db: &Connection, c: &Context, origins: &[String], seq: i64, standing: bool) -> Result<()> {
    let Some(mut head) = head(db, c)? else {
        return Ok(());
    };
    let joint = crate::joint_capacity::enabled(db,c)?;
    if (head.state != "ACTIVE" && !joint) || head.version == BASE {
        return Ok(());
    }
    let affected:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM prompt_asset_lineage l
        JOIN s3_context_revocations r ON r.tenant=l.tenant_id AND r.domain=l.domain_id AND r.work=l.origin_work_id AND r.artifact=l.material_id
        WHERE l.tenant_id=?1 AND l.domain_id=?2 AND l.version_id=?3 AND l.origin_work_id IN (SELECT value FROM json_each(?4)))",
        params![c.tenant,c.domain,head.version,canonical(&json!(origins))?],|row|row.get(0)).map_err(sql)?;
    if !affected {
        return Ok(());
    }
    let mut protected = head.revision;
    let roots = if joint { crate::joint_capacity::release_control::origins(db,c,&head.version)? } else { Value::Null };
    if head.state == "FROZEN" {
        let Some((original,previous)) = crate::joint_capacity::release_control::previous(db,c,id(&head.body,"causeRef")?)? else {
            return Ok(());
        };
        if roots == previous { return Ok(()); }
        protected = original;
    }
    db.execute(
        "INSERT INTO s3_context_epochs(tenant,domain,work,epoch)
        SELECT ?1,?2,work_id,1 FROM (
            SELECT work_id FROM prompt_release_binding_adoptions
            WHERE tenant_id=?1 AND domain_id=?2 AND release_id=?3 AND release_revision=?4
            UNION SELECT work_id FROM standing_prompt_wait_consumptions
            WHERE tenant_id=?1 AND domain_id=?2 AND release_revision=?4
        ) WHERE true
        ON CONFLICT(tenant,domain,work) DO UPDATE SET epoch=epoch+1",
        params![c.tenant, c.domain, RELEASE, protected],
    )
    .map_err(sql)?;
    head.state = "FROZEN".into();
    head.revision = head.revision.checked_add(1).ok_or("MAINTENANCE_REQUIRED")?;
    let cause = object_id("prompt-source-cut", &[&seq.to_string()]);
    head.body["causeRef"] = r(c, &cause);
    store_head(db, c, &head)?;
    if joint {
        crate::joint_capacity::release_control::record(db,c,&cause,RELEASE,protected,head.revision,seq,&head.body,&roots,standing)?;
    }
    let event = json!({"event":"PromptReleaseFrozen","result":snapshot(db,c,&head)?});
    db.execute(
        "INSERT INTO outbox(tenant_id,domain_id,message_id,causal_seq,destination,body)
        VALUES(?1,?2,?3,?4,'CONTROL',?5)",
        params![c.tenant, c.domain, cause, seq, canonical(&event)?],
    )
    .map_err(sql)?;
    Ok(())
}

fn release_work(db: &Connection, c: &Context, work_id: &str) -> Result<Value> {
    let (state, _, terms) = work(db, c, work_id)?;
    let scope =
        crate::standing_admission::work_scope(db, c, work_id)?.ok_or("COMBINATION_UNSUPPORTED")?;
    if state != "ACCEPTED"
        || terms["purpose"] != ORIGIN_PURPOSE
        || scope.resource != "SUP-01/SKU-01"
        || terms["modelScope"]["allowedRefs"] != json!([r(c, "deepseek-flash")])
        || terms["toolScope"]["allowedRefs"] != json!([r(c, "native.model.1")])
    {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    Ok(terms)
}

fn marker(db: &Connection, c: &Context, work_id: &str) -> Result<Option<String>> {
    db.query_row("SELECT contract_digest FROM prompt_release_work WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND release_id=?4",
        params![c.tenant,c.domain,work_id,RELEASE],|row|row.get(0)).optional().map_err(sql)
}

pub(super) fn enroll(db: &Connection, c: &Context, work_id: &str, p: &Value) -> Result<Value> {
    let terms = release_work(db, c, work_id)?;
    if terms["ownerRef"] != r(c, &c.principal) || p["scopeRef"] != r(c, RELEASE_SCOPE) {
        return Err("DENIED".into());
    }
    let digest = digest(&terms)?;
    if let Some(prior) = marker(db, c, work_id)? {
        if prior != digest {
            return Err("DEPENDENCY_STALE".into());
        }
        return Ok(json!({"workRef":r(c,work_id),"releaseRef":r(c,RELEASE),"created":false}));
    }
    let prior:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3)",
        params![c.tenant,c.domain,work_id],|row|row.get(0)).map_err(sql)?;
    if prior {
        return Err("RECONCILIATION_REQUIRED".into());
    }
    db.execute(
        "INSERT INTO prompt_release_work VALUES(?1,?2,?3,?4,?5)",
        params![c.tenant, c.domain, work_id, RELEASE, digest],
    )
    .map_err(sql)?;
    Ok(json!({"workRef":r(c,work_id),"releaseRef":r(c,RELEASE),"created":true}))
}

fn active_package(db: &Connection, c: &Context, head: &Head) -> Result<Value> {
    if head.state != "ACTIVE"
        || text(&head.body, "validUntil")? <= c.now.as_str()
        || head.body["policyDigest"] != hash_bytes(POLICY)
    {
        return Err("PROMPT_CONTEXT_REVOKED".into());
    }
    if head.version == BASE {
        return Ok(Value::Null);
    }
    let (record, package) = load_candidate(db, c, &head.version)?;
    if record["contentDigest"] != head.body["contentDigest"] {
        return Err("DEPENDENCY_STALE".into());
    }
    available_candidate(db, c, &record, package.as_deref())?;
    crate::parse_strict(&package.ok_or("EVIDENCE_REQUIRED")?)
}

fn asset_set(c: &Context, head: &Head) -> Value {
    json!([{"kind":"PROMPT","interfaceVersion":INTERFACE,"versionRef":r(c,&head.version),
        "contentDigest":head.body["contentDigest"]},"NONE"])
}

fn standing_adoption(db: &Connection, c: &Context, work: &str) -> Result<Option<(String, i64, String)>> {
    db.query_row("SELECT binding_id,release_revision,asset_set_digest FROM standing_prompt_wait_consumptions
        WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,work],
        |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?))).optional().map_err(sql)
}

pub(crate) fn check_standing_adoption(db: &Connection, c: &Context, work: &str, binding: Option<&str>) -> Result<()> {
    let Some((original, revision, assets)) = standing_adoption(db, c, work)? else { return Ok(()); };
    if binding.is_some_and(|binding| binding != original) {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    let head = head(db,c)?.ok_or("PROMPT_CONTEXT_REVOKED")?;
    if head.state != "ACTIVE" || head.revision != revision || text(&head.body,"validUntil")? <= c.now.as_str()
        || digest(&asset_set(c,&head))? != assets {
        return Err("PROMPT_CONTEXT_REVOKED".into());
    }
    Ok(())
}

pub(crate) fn reserve_for_wait(db: &Connection, c: &Context, work: &str, binding: &str, expected: &Value, seq: i64) -> Result<Value> {
    runtime_state::current(db, c, "asset.release.bind")?;
    let terms = release_work(db,c,work)?;
    if terms["ownerRef"] != r(c,&c.principal) {
        return Err("DENIED".into());
    }
    let (bound, _, state, mode, _, _, _) = crate::actions::binding(db,c,binding)?;
    if bound != work || state != "PREPARING" || mode != "RUN" {
        return Err("DENIED".into());
    }
    let head = head(db,c)?.ok_or("CAPACITY_UNAVAILABLE")?;
    active_package(db,c,&head)?;
    trial::check_engine_basis(db,c,binding,&head.body["hostedBasis"])?;
    let (used,calls) = counts(db,c)?;
    let ceiling = qty(&head.body,"maxWorks")?;
    if used >= ceiling || calls >= ceiling {
        return Err("CAPACITY_UNAVAILABLE".into());
    }
    let slots = asset_set(c,&head);
    let assets = digest(&slots)?;
    if *expected != assets {
        return Err("ASSET_GROUP_MISMATCH".into());
    }
    db.execute("INSERT INTO prompt_release_work VALUES(?1,?2,?3,?4,?5)",
        params![c.tenant,c.domain,work,RELEASE,digest(&terms)?]).map_err(sql)?;
    db.execute("INSERT INTO standing_prompt_wait_consumptions VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![c.tenant,c.domain,work,binding,head.revision,assets,seq]).map_err(sql)?;
    Ok(json!({"workRef":r(c,work),"bindingRef":r(c,binding),"assetSetDigest":assets,"slots":slots,
        "releaseRef":r(c,RELEASE),"releaseRevision":head.revision.to_string()}))
}

pub(super) fn bind(db: &Connection, c: &Context, work_id: &str, p: &Value) -> Result<Value> {
    let terms = release_work(db, c, work_id)?;
    if !c.permissions.contains("asset.release.bind")
        || terms["ownerRef"] != r(c, &c.principal)
        || p["releaseRef"] != r(c, RELEASE)
    {
        return Err("DENIED".into());
    }
    if marker(db, c, work_id)?.as_deref() != Some(digest(&terms)?.as_str()) {
        return Err("DEPENDENCY_STALE".into());
    }
    let head = head(db, c)?.ok_or("CAPACITY_UNAVAILABLE")?;
    let package = active_package(db, c, &head)?;
    let predecessor: Option<(i64,String,String,Vec<u8>)> = db.query_row(
        "SELECT release_revision,binding_id,dispatch_id,body FROM prompt_release_binding_adoptions
          WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND release_id=?4 ORDER BY release_revision DESC LIMIT 1",
        params![c.tenant,c.domain,work_id,RELEASE], |row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
    ).optional().map_err(sql)?;
    let (used, calls) = counts(db, c)?;
    let ceiling = qty(&head.body, "maxWorks")?;
    let standing_reserved = standing_adoption(db,c,work_id)?.is_some();
    if calls >= ceiling || (!standing_reserved && predecessor.is_none() && used >= ceiling) {
        return Err("CAPACITY_UNAVAILABLE".into());
    }
    let binding = id(p, "bindingRef")?;
    check_standing_adoption(db,c,work_id,Some(binding))?;
    let (bound, _, state, desired, _, _, binding_record) = crate::actions::binding(db, c, binding)?;
    if bound != work_id || state != "ACTIVE" || desired != "RUN" {
        return Err("DENIED".into());
    }
    trial::check_engine_basis(db, c, binding, &head.body["hostedBasis"])?;
    trial::context_current(db, c, work_id, id(p, "contextManifestRef")?)?;
    if let Some((old_revision, old, dispatch, body)) = predecessor {
        let prior = crate::parse_strict(&body)?;
        if head.version != BASE
            || head.revision <= old_revision
            || head.body["causeRef"].is_null()
            || binding_record["continuation"]["oldBindingRef"] != r(c, &old)
            || !crate::reference_continuation::enhanced_target(db, c, binding)?
            || p["contextManifestRef"] == prior["contextManifestRef"]
            || p["dispatch"] == dispatch
            || p["round"] == prior["round"]
        {
            return Err("RECONCILIATION_REQUIRED".into());
        }
        let (_, _, state, mode, _, _, _) = crate::actions::binding(db, c, &old)?;
        let settled: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM prompt_release_binding_calls m
              JOIN runtime_native_operations n USING(tenant_id,domain_id,operation_id)
              WHERE m.tenant_id=?1 AND m.domain_id=?2 AND m.binding_id=?3 AND n.state='DONE')",
                params![c.tenant, c.domain, old],
                |row| row.get(0),
            )
            .map_err(sql)?;
        if !settled
            || state != "RETIRED"
            || mode != "STOP"
            || runtime_state::run_snapshot(db, c, &old)?["slotState"] != "RELEASED"
            || !model_charged(db, c, work_id, &dispatch)?
        {
            return Err("RECONCILIATION_REQUIRED".into());
        }
    }
    let (_, fact) = trial::current_input(db, c, work_id, p)?;
    let launched:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM runtime_launches WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3)",
        params![c.tenant,c.domain,binding],|row|row.get(0)).map_err(sql)?;
    if launched {
        return Err("RECONCILIATION_REQUIRED".into());
    }
    let task = trial::render(
        &fact,
        &package,
        if head.version == BASE {
            "base"
        } else {
            "candidate"
        },
    )?;
    let version = r(c, &head.version);
    let set = digest(&asset_set(c,&head))?;
    let mut body = p.clone();
    body["task"] = json!(task);
    body["sourceDigest"] = json!(digest(&fact)?);
    body["assetSetDigest"] = json!(set);
    db.execute(
        "INSERT INTO prompt_release_binding_adoptions VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![
            c.tenant,
            c.domain,
            work_id,
            RELEASE,
            head.revision,
            binding,
            text(p, "dispatch")?,
            canonical(&body)?
        ],
    )
    .map_err(sql)?;
    Ok(
        json!({"adoptionRef":r(c,&object_id("prompt-release-adoption",&[work_id,&head.revision.to_string()])),"releaseRef":r(c,RELEASE),
        "releaseRevision":head.revision.to_string(),"versionRef":version,"assetSetDigest":set,
        "promptDigest":hash_bytes(task.as_bytes()),"task":task,"created":true}),
    )
}

pub(crate) fn guard_model(
    db: &Connection,
    c: &Context,
    binding: &str,
    args: &Value,
) -> Result<Option<String>> {
    if args.get("request").is_none() || args["kind"] != "MODEL" {
        return Ok(None);
    }
    let work_id = crate::actions::binding(db, c, binding)?.0;
    let Some(contract) = marker(db, c, &work_id)? else {
        return Ok(None);
    };
    runtime_state::current(db, c, "asset.release.consume")?;
    let (rev, body): (i64, Vec<u8>) = db
        .query_row(
            "SELECT release_revision,body FROM prompt_release_binding_adoptions
        WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND binding_id=?4",
            params![c.tenant, c.domain, work_id, binding],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sql)?
        .ok_or("PROMPT_ADOPTION_REQUIRED")?;
    let head = head(db, c)?.ok_or("PROMPT_CONTEXT_REVOKED")?;
    if rev != head.revision || head.state != "ACTIVE" {
        return Err("PROMPT_CONTEXT_REVOKED".into());
    }
    if contract != digest(&release_work(db, c, &work_id)?)? {
        return Err("CONTEXT_STALE".into());
    }
    active_package(db, c, &head)?;
    let record = crate::parse_strict(&body)?;
    let request = &args["request"];
    if request["contextManifestRef"] != record["contextManifestRef"]
        || ["dispatch", "round", "ordinal"]
            .iter()
            .any(|key| args[key] != record[key])
    {
        return Err("CONTEXT_STALE".into());
    }
    trial::check_engine_basis(db, c, binding, &head.body["hostedBasis"])?;
    trial::context_current(db, c, &work_id, id(&record, "contextManifestRef")?)?;
    let (_, fact) = trial::current_input(db, c, &work_id, &record)?;
    if digest(&fact)? != record["sourceDigest"] {
        return Err("DEPENDENCY_STALE".into());
    }
    trial::require_task(request, &record["task"])?;
    if counts(db, c)?.1 >= qty(&head.body, "maxWorks")? {
        return Err("CAPACITY_UNAVAILABLE".into());
    }
    Ok(Some(binding.to_owned()))
}

pub(crate) fn revoked_candidate(
    db: &Connection,
    c: &Context,
    work_id: &str,
    dispatch: &str,
    candidate: &Value,
) -> Result<bool> {
    let Some(head) = head(db, c)? else {
        return Ok(false);
    };
    if head.body["causeRef"].is_null() {
        return Ok(false);
    }
    let original: Option<Vec<u8>> = db
        .query_row(
            "SELECT n.result_body FROM prompt_release_binding_adoptions a
        JOIN prompt_release_binding_calls m USING(tenant_id,domain_id,binding_id)
        JOIN runtime_native_operations n USING(tenant_id,domain_id,operation_id)
        WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.work_id=?3 AND a.dispatch_id=?4
        AND a.release_revision<?5 AND n.kind='MODEL' AND n.state='DONE'",
            params![c.tenant, c.domain, work_id, dispatch, head.revision],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?;
    let Some(original) = original else {
        return Ok(false);
    };
    let result = crate::parse_strict(&original)?;
    let report = crate::parse_strict(text(&result, "content")?.as_bytes())?;
    Ok(report == *candidate && model_charged(db, c, work_id, dispatch)?)
}

pub(crate) fn record_model(
    db: &Connection,
    c: &Context,
    binding: &str,
    args: &Value,
    result: &Value,
) -> Result<()> {
    if result["sendAllowed"] == true {
        db.execute(
            "INSERT INTO prompt_release_binding_calls VALUES(?1,?2,?3,?4,?5)",
            params![
                c.tenant,
                c.domain,
                binding,
                id(result, "operationRef")?,
                digest(&args["request"])?
            ],
        )
        .map_err(sql)?;
    }
    Ok(())
}

pub(crate) fn read_head(db: &Connection, c: &Context) -> Result<Value> {
    runtime_state::current(db, c, "asset.release.read")?;
    snapshot(db, c, &head(db, c)?.ok_or("NOT_VISIBLE")?)
}

pub(crate) fn original(db: &Connection, c: &Context, args: &Value) -> Result<Value> {
    runtime_state::current(db, c, "asset.release.read")?;
    if !exact(args, &["operationRef"]) || !reference(&args["operationRef"]) {
        return Err("INVALID_CONTRACT".into());
    }
    let op = id(args, "operationRef")?;
    if args["operationRef"] != r(c, op) {
        return Err("NOT_VISIBLE".into());
    }
    let (work_id,binding,dispatch,revision,digest,state,allocation,charged,held):(String,String,String,i64,String,String,String,i64,i64)=db.query_row(
        "SELECT a.work_id,a.binding_id,a.dispatch_id,a.release_revision,m.request_digest,n.state,l.allocation_id,l.charged,l.outstanding
        FROM prompt_release_binding_calls m JOIN prompt_release_binding_adoptions a USING(tenant_id,domain_id,binding_id)
        JOIN runtime_native_operations n USING(tenant_id,domain_id,operation_id)
        JOIN allocations l USING(tenant_id,domain_id,work_id)
        WHERE m.tenant_id=?1 AND m.domain_id=?2 AND m.operation_id=?3 AND l.dimension='MODEL' AND l.unit='TEST_UNITS'",
        params![c.tenant,c.domain,op],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?,row.get(6)?,row.get(7)?,row.get(8)?)),
    ).optional().map_err(sql)?.ok_or("NOT_VISIBLE")?;
    if work(db, c, &work_id)?.2["ownerRef"] != r(c, &c.principal) {
        return Err("NOT_VISIBLE".into());
    }
    let model_charged = model_charged(db, c, &work_id, &dispatch)?;
    Ok(
        json!({"operationRef":r(c,op),"workRef":r(c,&work_id),"bindingRef":r(c,&binding),"dispatch":dispatch,
        "releaseRevision":revision.to_string(),"requestDigest":digest,"state":state,"allocationRef":r(c,&allocation),
        "modelCharged":if model_charged {"2"} else {"0"},"workCharged":charged.to_string(),"workOutstanding":held.to_string(),
        "feeState":if model_charged {"CHARGED"} else {"PENDING_ORIGINAL"},"unit":"TEST_UNITS"}),
    )
}

pub(crate) fn model_charged(
    db: &Connection,
    c: &Context,
    work_id: &str,
    dispatch: &str,
) -> Result<bool> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM facts WHERE tenant_id=?1 AND domain_id=?2 AND principal='risk-runner'
        AND json_extract(CAST(body AS TEXT),'$.command.targetRef.objectId')=?3
        AND json_extract(CAST(body AS TEXT),'$.command.payload.operation')='Complete'
        AND json_extract(CAST(body AS TEXT),'$.command.payload.dispatch')=?4
        AND json_extract(CAST(body AS TEXT),'$.result.result.status')='ORIGINAL_RESOLVED')",
        params![c.tenant,c.domain,work_id,dispatch],|row|row.get(0)).map_err(sql)
}
