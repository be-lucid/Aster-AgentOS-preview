//! B-owned declarative Skill trial for the managed R Inventory lane.
pub(crate) mod group;
pub(crate) mod release;
pub(crate) mod standing_wait;

use crate::{
    VerifiedContext as Context, actions, authority, parse_strict,
    protocol::{canonical, hash_bytes, object_id, utc_seconds},
    runtime_state::{self, hosted_binding},
    work::{id, r, sql, text, work},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, String>;
pub(crate) const EXTENSION: &str = "risk-s1-skill-1";
const PACKAGES: &str = include_str!("../contracts/skill-trial.json");

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Version {
    S1,
    S2,
    Release,
}

#[derive(Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum RuleProfile {
    BaselineOrder,
    IndependentCheckFirst,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReadCandidate {
    name: String,
    source_group: String,
    endpoint: String,
    mapping_digest: String,
    available_from: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Plan {
    version: Version,
    disputed_group: String,
    candidates: [ReadCandidate; 2],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rollback_candidates: Option<[ReadCandidate; 2]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    asset_group: Option<group::GroupPlan>,
    valid_until: String,
}

fn digest(value: &Value) -> Result<String> {
    Ok(hash_bytes(&canonical(value)?))
}

fn exact(args: &Value, fields: &[&str]) -> bool {
    args.as_object().is_some_and(|map| {
        map.len() == fields.len() && fields.iter().all(|field| map.contains_key(*field))
    })
}

fn plan(db: &Connection, c: &Context, w: &str) -> Result<Option<Plan>> {
    let body: Option<Vec<u8>> = db
        .query_row(
            "SELECT body FROM risk_skill_work WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",
            params![c.tenant, c.domain, w],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?;
    body.map(|body| serde_json::from_slice(&body).map_err(|e| e.to_string()))
        .transpose()
}

pub(crate) fn enroll(db: &Connection, c: &Context, w: &str, config: &Value) -> Result<Value> {
    runtime_state::current(db, c, "asset.skill.bind")?;
    standing_wait::require_standalone(db,c,w)?;
    require_serving(db, c)?;
    let (state, _, contract) = work(db, c, w)?;
    if state != "ACCEPTED"
        || contract["ownerRef"] != r(c, &c.principal)
        || contract["purpose"] != crate::risk_s1::PURPOSE
        || !authority::allowed(db, c)?
        || !hosted_binding::enabled(db, c, w)?
    {
        return Err("DENIED".into());
    }
    let config: Plan = serde_json::from_value(config.clone()).map_err(|_| "INVALID_CONTRACT")?;
    if let Some(group) = &config.asset_group {
        group::validate_enrollment(c, group, config.version)?;
    }
    if utc_seconds(&config.valid_until)? <= utc_seconds(&c.now)?
        || config.valid_until.as_str() > text(&contract, "deadline")?
        || config.rollback_candidates.is_some()
            && !matches!(config.version, Version::Release)
            && !matches!(config.asset_group, Some(group::GroupPlan::Release { .. }))
    {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    for [first, second] in
        std::iter::once(&config.candidates).chain(config.rollback_candidates.iter())
    {
        if first.name == second.name
            || first.endpoint == second.endpoint
            || first.source_group == second.source_group
            || config.disputed_group != first.source_group
            || matches!(config.version, Version::Release)
                && (first.source_group != "inventory-primary"
                    || second.source_group != "inventory-independent")
        {
            return Err("COMBINATION_UNSUPPORTED".into());
        }
    }
    for item in config
        .candidates
        .iter()
        .chain(config.rollback_candidates.iter().flatten())
    {
        if !contract["dataScope"]["allowedRefs"]
            .as_array()
            .is_some_and(|refs| refs.contains(&r(c, &item.endpoint)))
            || !runtime_state::adapter_qualification::hex_digest(&item.mapping_digest)
            || item.name.is_empty()
            || item.source_group.is_empty()
            || utc_seconds(&item.available_from)? >= utc_seconds(&config.valid_until)?
        {
            return Err("CAPABILITY_MAPPING_SCOPE".into());
        }
    }
    let config_body = serde_json::to_value(&config).map_err(|e| e.to_string())?;
    if let Some(original) = plan(db, c, w)? {
        return if serde_json::to_value(original).map_err(|e| e.to_string())? == config_body {
            Ok(json!({"workRef":r(c,w),"created":false}))
        } else {
            Err("IDEMPOTENCY_CONFLICT".into())
        };
    }
    let has_binding: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3)",
        params![c.tenant,c.domain,w], |row|row.get(0),
    ).map_err(sql)?;
    if has_binding
        || crate::risk_s1::adapter_basis(db, c, w)?
            .is_some_and(|b| b["rounds"].as_object().is_some_and(|r| !r.is_empty()))
    {
        return Err("RECONCILIATION_REQUIRED".into());
    }
    if !matches!(config.version, Version::Release)
        && !matches!(config.asset_group, Some(group::GroupPlan::Release { .. }))
    {
        crate::joint_capacity::admit_asset(db, c)?;
    }
    db.execute(
        "INSERT INTO risk_skill_work VALUES(?1,?2,?3,?4)",
        params![c.tenant, c.domain, w, canonical(&config_body)?],
    )
    .map_err(sql)?;
    Ok(json!({"workRef":r(c,w),"created":true}))
}

fn require_serving(db: &Connection, c: &Context) -> Result<()> {
    if crate::reference_bridge::original_disposition_policy::mode(db, c)? != "SERVING" {
        return Err("DOMAIN_NOT_SERVING".into());
    }
    Ok(())
}

fn interpreter_digest() -> String {
    hash_bytes(include_bytes!("skill_trial.rs"))
}

fn interpreter(profile: RuleProfile, disputed_group: &str, catalog: &[Value]) -> Value {
    let pick = if matches!(profile, RuleProfile::IndependentCheckFirst) {
        catalog
            .iter()
            .find(|row| row["sourceGroup"] != disputed_group)
    } else {
        catalog.iter().find(|row| row["ready"] == true)
    };
    match pick {
        Some(row) if row["ready"] == true => {
            json!({"kind":"PROPOSE_READ","candidateRef":row["candidateRef"]})
        }
        Some(row) if row["notYetAvailable"] == true => json!({"kind":"PROPOSE_WAIT",
            "conditionRef":row["candidateRef"],"reviewAfter":row["availableFrom"]}),
        _ => json!({"kind":"REVIEW_REQUIRED","reasonCode":"NO_CURRENT_INVENTORY_PATH"}),
    }
}

fn recommendation(
    db: &Connection,
    c: &Context,
    w: &str,
    round: &str,
    ordinal: &str,
    config: &Plan,
) -> Result<Value> {
    require_serving(db, c)?;
    if !authority::allowed(db, c)? || config.valid_until.as_str() <= c.now.as_str() {
        return Err("DEPENDENCY_STALE".into());
    }
    let mut basis = crate::risk_s1::skill_basis(db, c, w, round, ordinal)?;
    let release = if matches!(config.version, Version::Release) {
        Some(release::active(db, c)?)
    } else {
        None
    };
    let group_release = if matches!(config.asset_group, Some(group::GroupPlan::Release { .. })) {
        Some(group::release::active(db, c, w)?)
    } else {
        None
    };
    let head = release
        .as_ref()
        .or(group_release.as_ref().map(|(head, _)| head));
    let continuing = head.is_some_and(|h| h["releaseRevision"] == "3")
        && first_adoption(db, c, w)?.is_some_and(|a| {
            let original = adoption_release(&a.body);
            original["releaseRevision"] == "1"
                && head.is_some_and(|h| original["releaseRef"] == h["releaseRef"])
        });
    let candidates = if continuing {
        config
            .rollback_candidates
            .as_ref()
            .ok_or("RECONCILIATION_REQUIRED")?
    } else {
        &config.candidates
    };
    let mut catalog = Vec::new();
    for item in candidates {
        let available: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM artifacts a JOIN runtime_artifact_work aw USING(tenant_id,domain_id,artifact_id)
            JOIN artifact_access x USING(tenant_id,domain_id,artifact_id)
            WHERE a.tenant_id=?1 AND a.domain_id=?2 AND aw.work_id=?3 AND a.artifact_id=?4 AND a.digest=?5
            AND x.principal_id='risk-owner' AND x.purpose='risk-review' AND a.purpose='risk-review' AND a.state='AVAILABLE')",
            params![c.tenant,c.domain,w,item.endpoint,item.mapping_digest],|row|row.get(0),
        ).map_err(sql)?;
        let not_revoked = match crate::context_s3::available(db, c, w, &item.endpoint) {
            Ok(()) => true,
            Err(error) if error == "CONTEXT_REVOKED" => false,
            Err(error) => return Err(error),
        };
        catalog.push(json!({"candidateRef":r(c,&item.name),"sourceGroup":item.source_group,
            "operationContractRef":r(c,"native.read.1"),"endpoint":item.endpoint,"mappingDigest":item.mapping_digest,
            "availableFrom":item.available_from,"ready":available && not_revoked && item.available_from <= c.now,
            "notYetAvailable":available && not_revoked && item.available_from > c.now}));
    }
    let version = match config.version {
        Version::S1 => "s1",
        Version::S2 => "s2",
        Version::Release
            if release
                .as_ref()
                .is_some_and(|h| h["versionRef"] == r(c, "risk-evidence-check-s1")) =>
        {
            "s1"
        }
        Version::Release => "s2",
    };
    let package = &parse_strict(PACKAGES.as_bytes())?[version];
    let profile =
        serde_json::from_value(package["ruleProfile"].clone()).map_err(|_| "INVALID_CONTRACT")?;
    let version_ref = r(c, &format!("risk-evidence-check-{version}"));
    let content = digest(package)?;
    let selected = match (&config.asset_group, &group_release) {
        (Some(group::GroupPlan::Fixed(slot)), _) => Some(slot),
        (_, Some((_, slot))) => Some(slot),
        _ => None,
    };
    let (prompt, _, dependencies) = group::prompt(db, c, selected, version)?;
    let slots = json!([
        prompt,
        {"kind":"SKILL","versionRef":version_ref,"interfaceVersion":package["interfaceVersion"],"contentDigest":content}
    ]);
    let set = digest(&slots)?;
    basis["catalog"] = json!(catalog);
    basis["disputedGroup"] = json!(config.disputed_group);
    basis["contextEpoch"] = json!(crate::context_s3::epoch(db, c, w)?.to_string());
    basis["validUntil"] = json!(text(&basis, "validUntil")?.min(&config.valid_until));
    let choice = interpreter(profile, &config.disputed_group, &catalog);
    if let Some(head) = &release {
        if head["versionRef"] != version_ref || head["contentDigest"] != content {
            return Err("DEPENDENCY_STALE".into());
        }
        basis["validUntil"] = json!(text(&basis, "validUntil")?.min(text(head, "validUntil")?));
        basis["releaseRevision"] = head["releaseRevision"].clone();
    }
    let asset_group = if config.asset_group.is_some() {
        for source in &dependencies {
            basis["validUntil"] =
                json!(text(&basis, "validUntil")?.min(text(source, "validUntil")?));
        }
        basis["assetSetDigest"] = json!(set);
        let mut group =
            json!({"slots":slots,"dependencies":dependencies,"validUntil":basis["validUntil"]});
        if let Some((head, _)) = &group_release {
            if head["slots"] != slots || head["assetSetDigest"] != set {
                return Err("DEPENDENCY_STALE".into());
            }
            basis["validUntil"] = json!(text(&basis, "validUntil")?.min(text(head, "validUntil")?));
            basis["groupReleaseRevision"] = head["releaseRevision"].clone();
            group["validUntil"] = basis["validUntil"].clone();
            group["releaseRef"] = head["releaseRef"].clone();
            group["releaseRevision"] = head["releaseRevision"].clone();
        }
        Some(group)
    } else {
        None
    };
    let mut result = json!({"workRef":r(c,w),"versionRef":version_ref,"contentDigest":content,"assetSetDigest":set,
        "interpreterDigest":interpreter_digest(),"basisDigest":digest(&basis)?,"basis":basis,"choice":choice});
    if let Some(group) = asset_group {
        result["assetGroup"] = group;
    }
    if let Some(head) = release {
        result["releaseRef"] = head["releaseRef"].clone();
        result["releaseRevision"] = head["releaseRevision"].clone();
    }
    Ok(result)
}

#[derive(Clone, Copy)]
enum AdoptionKey<'a> {
    First,
    Binding(&'a str),
    Round(&'a str),
    Output(&'a str),
}

struct Adoption {
    body: Value,
    dispatch: Option<String>,
}

fn load_adoption(
    db: &Connection,
    c: &Context,
    w: &str,
    key: AdoptionKey<'_>,
) -> Result<Option<Adoption>> {
    let (clause, value) = match key {
        AdoptionKey::First => ("AND ?4 IS NULL ORDER BY release_revision LIMIT 1", None),
        AdoptionKey::Binding(value) => (
            "AND (a.binding_id=?4 OR EXISTS(
                SELECT 1 FROM runtime_events e
                 WHERE e.tenant_id=?1 AND e.domain_id=?2 AND e.reference_id=?4
                 AND e.kind='STANDING_ASSET_ADOPTION_CONTINUED'
                 AND json_extract(e.body,'$.value.originalBindingRef.objectId')=a.binding_id
                 AND json_extract(e.body,'$.value.skillAdoptionRef.objectId')=json_extract(a.body,'$.skillAdoptionRef.objectId')))",
            Some(value),
        ),
        AdoptionKey::Round(value) => ("AND round_id=?4", Some(value)),
        AdoptionKey::Output(value) => ("AND output_id=?4", Some(value)),
    };
    let query = format!(
        "SELECT body,dispatch_id FROM risk_skill_binding_adoptions a
        WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 {clause}"
    );
    let row: Option<(Vec<u8>, Option<String>)> = db
        .query_row(&query, params![c.tenant, c.domain, w, value], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .optional()
        .map_err(sql)?;
    row.map(|(bytes, dispatch)| {
        Ok(Adoption {
            body: parse_strict(&bytes)?,
            dispatch,
        })
    })
    .transpose()
}

fn first_adoption(db: &Connection, c: &Context, w: &str) -> Result<Option<Adoption>> {
    load_adoption(db, c, w, AdoptionKey::First)
}

fn adoption_release(adoption: &Value) -> &Value {
    adoption.get("assetGroup").unwrap_or(adoption)
}

pub(crate) fn rollback_mapping_allowed(
    db: &Connection,
    c: &Context,
    work: &str,
    old_model: &str,
    mapping: &hosted_binding::Mapping,
) -> Result<bool> {
    let Some(config) = plan(db, c, work)? else {
        return Ok(false);
    };
    let Some([primary, _]) = config.rollback_candidates else {
        return Ok(false);
    };
    if mapping.operation() != "native.read.1"
        || mapping.endpoint() != primary.endpoint
        || mapping.digest() != primary.mapping_digest
    {
        return Ok(false);
    }
    let Some(prior) = first_adoption(db, c, work)? else {
        return Ok(false);
    };
    match (config.version, config.asset_group) {
        (Version::Release, None) => release::rollback_predecessor(db, c, work, old_model, &prior),
        (Version::S1, Some(group::GroupPlan::Release { .. })) => {
            group::release::rollback_predecessor(db, c, work, old_model, &prior)
        }
        _ => Ok(false),
    }
}

pub(crate) fn decide(db: &Connection, c: &Context, args: &Value, adopt: bool) -> Result<Value> {
    standing_wait::require_consumed(db, c, text(args, "work")?)?;
    decide_inner(db, c, args, adopt, false)
}

fn decide_inner(
    db: &Connection,
    c: &Context,
    args: &Value,
    adopt: bool,
    waiting: bool,
) -> Result<Value> {
    runtime_state::current(db, c, "asset.skill.decide")?;
    if c.principal != "risk-coordinator" {
        return Err("DENIED".into());
    }
    let w = text(args, "work")?;
    let config = plan(db, c, w)?.ok_or("NOT_VISIBLE")?;
    let keys: &[&str] = match (adopt, config.asset_group.is_some()) {
        (true, true) => &[
            "work",
            "round",
            "ordinal",
            "binding",
            "contextManifestRef",
            "expectedAssetSetDigest",
        ],
        (true, false) => &["work", "round", "ordinal", "binding", "contextManifestRef"],
        _ => &["work", "round", "ordinal"],
    };
    if !exact(args, keys) {
        return Err(if adopt && config.asset_group.is_some() {
            "ASSET_GROUP_REQUIRED"
        } else {
            "DENIED"
        }
        .into());
    }
    let round = text(args, "round")?;
    let ordinal = text(args, "ordinal")?;
    let mut choice = recommendation(db, c, w, round, ordinal, &config)?;
    if adopt
        && config.asset_group.is_some()
        && args["expectedAssetSetDigest"] != choice["assetSetDigest"]
    {
        return Err("ASSET_GROUP_MISMATCH".into());
    }
    if !adopt || choice["choice"]["kind"] != "PROPOSE_READ" {
        return Ok(choice);
    }
    let binding = text(args, "binding")?;
    let (bound, _, state, desired, _, _, binding_body) = actions::binding(db, c, binding)?;
    let admission = if waiting { "PREPARING" } else { "ACTIVE" };
    if bound != w || state != admission || desired != "RUN" {
        return Err("DENIED".into());
    }
    if config.asset_group.is_some() {
        group::require_openjiuwen(db, c, binding)?;
    }
    let manifest = id(args, "contextManifestRef")?;
    if args["contextManifestRef"] != r(c, manifest) {
        return Err("DENIED".into());
    }
    let context: Vec<u8> = db.query_row(
        "SELECT body FROM runtime_contexts WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND manifest_id=?4",
        params![c.tenant,c.domain,w,manifest],|row|row.get(0),
    ).optional().map_err(sql)?.ok_or("CONTEXT_STALE")?;
    let context = parse_strict(&context)?;
    crate::context_s3::require_current(db, c, w, &context)?;
    let selected = choice["basis"]["catalog"]
        .as_array()
        .ok_or("INVALID_CONTRACT")?
        .iter()
        .find(|entry| entry["candidateRef"] == choice["choice"]["candidateRef"])
        .ok_or("CAPABILITY_MAPPING_REQUIRED")?;
    let mapping = hosted_binding::lookup(db, c, binding)?.ok_or("CAPABILITY_MAPPING_REQUIRED")?;
    if mapping.mapping.operation() != "native.read.1"
        || mapping.mapping.endpoint() != text(selected, "endpoint")?
        || mapping.mapping.digest() != text(selected, "mappingDigest")?
        || !serde_json::to_value(&mapping.mapping).map_err(|e| e.to_string())?["dependencyRefs"]
            .as_array()
            .is_some_and(|refs| refs.contains(&selected["sourceGroup"]))
        || !context["entries"].as_array().is_some_and(|v| {
            v.iter().any(|row| {
                row["artifactRef"]["ref"] == r(c, mapping.mapping.endpoint())
                    && row["artifactRef"]["digest"]["hex"] == mapping.mapping.digest()
            })
        })
        || text(&context, "expiry")? <= c.now.as_str()
    {
        return Err("SKILL_MAPPING_MISMATCH".into());
    }
    choice["bindingRef"] = r(c, binding);
    choice["contextManifestRef"] = args["contextManifestRef"].clone();
    let key = digest(&choice)?;
    choice["skillAdoptionRef"] = r(c, &object_id("skill-adoption", &[w, &key]));
    choice["skillOutputRef"] = r(c, &object_id("skill-output", &[w, &key]));
    if let Some(original) = load_adoption(db, c, w, AdoptionKey::Binding(binding))? {
        return if original.body == choice {
            Ok(original.body)
        } else {
            Err("RECONCILIATION_REQUIRED".into())
        };
    }
    if let Some(prior) = first_adoption(db, c, w)? {
        let predecessor = id(&binding_body["continuation"], "oldBindingRef")
            .map_err(|_| "RECONCILIATION_REQUIRED")?;
        if adoption_release(&choice)["releaseRevision"] != "3"
            || prior.body["basis"]["round"] == round
            || prior.body["contextManifestRef"] == args["contextManifestRef"]
            || crate::protocol::quantity(
                choice["basis"]["fact"][1]
                    .as_str()
                    .ok_or("DEPENDENCY_STALE")?,
            )? <= crate::protocol::quantity(
                prior.body["basis"]["fact"][1]
                    .as_str()
                    .ok_or("DEPENDENCY_STALE")?,
            )?
            || !crate::reference_continuation::enhanced_target(db, c, binding)?
            || !rollback_mapping_allowed(db, c, w, predecessor, &mapping.mapping)?
            || binding_body["continuation"]["targetContextManifestRef"]["digest"]["hex"]
                != crate::protocol::artifact_content_digest(&canonical(&context)?)
        {
            return Err("RECONCILIATION_REQUIRED".into());
        }
        if config.asset_group.is_some()
            && !group::release::successor_context(db, c, w, round, &prior.body, &choice)?
        {
            return Err("RECONCILIATION_REQUIRED".into());
        }
    }
    release::reserve(db, c, &choice, true)?;
    group::release::reserve(db, c, &choice, true)?;
    db.execute(
        "INSERT INTO risk_skill_binding_adoptions VALUES(?1,?2,?3,?4,?5,?6,?7,?8,NULL,NULL)",
        params![
            c.tenant,
            c.domain,
            w,
            binding,
            round,
            choice["releaseRevision"]
                .as_str()
                .or(choice["assetGroup"]["releaseRevision"].as_str())
                .unwrap_or("0"),
            id(&choice, "skillOutputRef")?,
            canonical(&choice)?
        ],
    )
    .map_err(sql)?;
    Ok(choice)
}

pub(crate) fn dispatch(
    db: &Connection,
    c: &Context,
    w: &str,
    cmd: &Value,
    round: &str,
    ordinal: &str,
    dispatch: &str,
) -> Result<()> {
    let enabled = plan(db, c, w)?;
    let opted = cmd["extensionId"] == EXTENSION;
    let Some(config) = enabled else {
        return if opted {
            Err("SKILL_ADOPTION_REQUIRED".into())
        } else {
            Ok(())
        };
    };
    if !opted {
        return Err("SKILL_ADOPTION_REQUIRED".into());
    }
    let payload = &cmd["payload"];
    let adopted = load_adoption(
        db,
        c,
        w,
        AdoptionKey::Output(id(payload, "skillOutputRef")?),
    )?
    .ok_or("SKILL_ADOPTION_REQUIRED")?
    .body;
    group::check(db, c, &adopted)?;
    release::reserve(db, c, &adopted, false)?;
    group::release::reserve(db, c, &adopted, false)?;
    let current = recommendation(db, c, w, round, ordinal, &config)?;
    let original = id(&adopted,"bindingRef")?;
    let (binding,manifest) = standing_wait::replacement::route(db,c,&adopted)?;
    let valid_basis = if binding == original {
        adopted["basisDigest"] == current["basisDigest"]
    } else {
        // A coordinator takeover advances the R revision. The adoption still pins
        // the entire executable basis, including the original round and deadline.
        let mut basis = current["basis"].clone();
        basis["riskRevision"] = adopted["basis"]["riskRevision"].clone();
        basis == adopted["basis"] && current["choice"] == adopted["choice"]
    };
    if !valid_basis {
        return Err("SKILL_OUTPUT_STALE".into());
    }
    let (bound, _, state, desired, _, _, _) = actions::binding(db, c, &binding)?;
    let context_current: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM runtime_contexts m JOIN work_items w
        USING(tenant_id,domain_id,work_id,contract_revision)
        WHERE m.tenant_id=?1 AND m.domain_id=?2 AND m.work_id=?3 AND m.manifest_id=?4
        AND json_extract(CAST(m.body AS TEXT),'$.expiry')>?5)",
            params![
                c.tenant,
                c.domain,
                w,
                manifest,
                c.now
            ],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if bound != w || state != "ACTIVE" || desired != "RUN" || !context_current {
        return Err("SKILL_OUTPUT_STALE".into());
    }
    if adopted["skillAdoptionRef"] != payload["skillAdoptionRef"]
        || adopted["skillOutputRef"] != payload["skillOutputRef"]
        || current["choice"]["candidateRef"] != payload["readCandidateRef"]
        || current["choice"]["kind"] != "PROPOSE_READ"
    {
        return Err("SKILL_OUTPUT_MISMATCH".into());
    }
    let rows = db
        .execute(
            "UPDATE risk_skill_binding_adoptions SET dispatch_id=?4 WHERE tenant_id=?1 AND domain_id=?2
        AND binding_id=?3 AND dispatch_id IS NULL",
        params![c.tenant,c.domain,original,dispatch],
        )
        .map_err(sql)?;
    if rows != 1 {
        return Err("RISK_ORIGINAL_STEP_PENDING".into());
    }
    Ok(())
}

pub(crate) fn guard_read(
    db: &Connection,
    c: &Context,
    binding: &str,
    args: &Value,
) -> Result<bool> {
    if args.get("request").is_none() || args.get("kind").is_some_and(|kind| kind != "READ") {
        return Ok(false);
    }
    let (w, _, _, _, _, _, _) = actions::binding(db, c, binding)?;
    if plan(db, c, &w)?.is_none() {
        return Ok(false);
    }
    let matched = load_adoption(db, c, &w, AdoptionKey::Binding(binding))?
        .ok_or("SKILL_ADOPTION_REQUIRED")?;
    let adopted = matched.body;
    group::check(db, c, &adopted)?;
    if adopted.get("assetGroup").is_some() {
        group::require_openjiuwen(db, c, binding)?;
    }
    release::guard_output(db, c, &adopted)?;
    let dispatch = matched.dispatch.ok_or("SKILL_ADOPTION_REQUIRED")?;
    let req = &args["request"];
    let current = crate::risk_s1::adapter_step(
        db,
        c,
        &w,
        text(args, "round")?,
        text(args, "ordinal")?,
        "READ",
        false,
    )?;
    let epoch = crate::context_s3::epoch(db, c, &w)?.to_string();
    let (effective,manifest) = standing_wait::replacement::route(db,c,&adopted)?;
    let launched: String = db
        .query_row(
            "SELECT json_extract(CAST(body AS TEXT),'$.manifest') FROM runtime_launches
        WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",
            params![c.tenant, c.domain, binding],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if effective != binding
        || args["dispatch"] != dispatch
        || current.dispatch != dispatch
        || adopted["basis"]["contextEpoch"] != epoch
        || manifest != launched
        || adopted["basis"]["fact"]
            != json!([
                current.event,
                current.inventory_version.to_string(),
                current.quantity.to_string()
            ])
        || text(&adopted["basis"], "validUntil")? <= c.now.as_str()
        || !adopted["basis"]["catalog"].as_array().is_some_and(|rows| {
            rows.iter().any(|row| {
                row["candidateRef"] == adopted["choice"]["candidateRef"]
                    && row["endpoint"] == req["documentId"]
                    && row["mappingDigest"] == req["artifacts"][0]["digest"]["hex"]
            })
        })
    {
        return Err("SKILL_READ_MISMATCH".into());
    }
    Ok(true)
}

pub(crate) fn record_read(
    db: &Connection,
    c: &Context,
    dispatch: &str,
    result: &Value,
) -> Result<()> {
    if result["sendAllowed"] == true {
        let rows = db.execute("UPDATE risk_skill_binding_adoptions SET operation_id=?4 WHERE tenant_id=?1 AND domain_id=?2
            AND dispatch_id=?3 AND operation_id IS NULL",params![c.tenant,c.domain,dispatch,id(result,"operationRef")?]).map_err(sql)?;
        if rows != 1 {
            return Err("RECONCILIATION_REQUIRED".into());
        }
    }
    Ok(())
}

pub(crate) fn model_basis(
    db: &Connection,
    c: &Context,
    w: &str,
    round: &str,
    ordinal: &str,
) -> Result<Option<(Value, Value)>> {
    if plan(db, c, w)?.is_none() {
        return Ok(None);
    }
    let adoption = load_adoption(db, c, w, AdoptionKey::Round(round))?
        .ok_or("SKILL_ADOPTION_REQUIRED")?
        .body;
    let package = group::check(db, c, &adoption)?;
    if adoption.get("assetGroup").is_some() && ordinal != "1" {
        return Err("ASSET_GROUP_MODEL_POSITION".into());
    }
    if adoption["basis"]["contextEpoch"] != crate::context_s3::epoch(db, c, w)?.to_string() {
        return Err("CONTEXT_REVOKED".into());
    }
    let read_done: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM risk_skill_binding_adoptions a
        JOIN runtime_native_operations n USING(tenant_id,domain_id,operation_id)
        WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.work_id=?3 AND a.round_id=?4 AND n.kind='READ' AND n.state='DONE')",
        params![c.tenant,c.domain,w,round],|row|row.get(0),
    ).map_err(sql)?;
    if !read_done {
        return Err("SKILL_READ_REQUIRED".into());
    }
    Ok(Some((adoption, package)))
}

pub(crate) fn guard_model(db: &Connection, c: &Context, binding: &str, args: &Value) -> Result<()> {
    if args.get("request").is_none() || args["kind"] != "MODEL" {
        return Ok(());
    }
    let (w, _, _, _, _, _, binding_body) = actions::binding(db, c, binding)?;
    let Some((adoption, package)) =
        model_basis(db, c, &w, text(args, "round")?, text(args, "ordinal")?)?
    else {
        return Ok(());
    };
    if adoption.get("assetGroup").is_some() {
        let (read_binding,_) = standing_wait::replacement::route(db,c,&adoption)?;
        if binding_body["continuation"]["oldBindingRef"] != r(c,&read_binding)
            || !crate::reference_continuation::enhanced_target(db, c, binding)?
        {
            return Err("ASSET_GROUP_BINDING_MISMATCH".into());
        }
        group::require_openjiuwen(db, c, binding)?;
    }
    let fact = &adoption["basis"]["fact"];
    let current = crate::risk_s1::adapter_step(
        db,
        c,
        &w,
        text(args, "round")?,
        text(args, "ordinal")?,
        "MODEL",
        false,
    )?;
    if *fact
        != json!([
            current.event,
            current.inventory_version.to_string(),
            current.quantity.to_string()
        ])
    {
        return Err("DEPENDENCY_STALE".into());
    }
    let input = json!({"eventId":fact[0],"sourceVersion":fact[1],"onHand":fact[2]});
    let task = crate::prompt_assets::trial::render(
        &input,
        &package,
        if package.is_null() {
            "base"
        } else {
            "candidate"
        },
    )?;
    crate::prompt_assets::trial::require_task(&args["request"], &json!(task))
}

pub(crate) fn record_group_model(
    db: &Connection,
    c: &Context,
    binding: &str,
    args: &Value,
    result: &Value,
) -> Result<()> {
    if args["kind"] != "MODEL" || result["sendAllowed"] != true {
        return Ok(());
    }
    let (w, _, _, _, _, _, _) = actions::binding(db, c, binding)?;
    let Some(adopted) = load_adoption(db, c, &w, AdoptionKey::Round(text(args, "round")?))? else {
        return Ok(());
    };
    if adopted.body.get("assetGroup").is_some() {
        db.execute(
            "INSERT INTO risk_asset_group_models VALUES(?1,?2,?3,?4,?5)",
            params![
                c.tenant,
                c.domain,
                id(&adopted.body, "bindingRef")?,
                id(result, "operationRef")?,
                digest(&args["request"])?
            ],
        )
        .map_err(sql)?;
    }
    Ok(())
}

pub(crate) fn original(db: &Connection, c: &Context, args: &Value) -> Result<Value> {
    runtime_state::current(db, c, "asset.skill.read")?;
    let op = id(args, "operationRef")?;
    if !exact(args, &["operationRef"]) || args["operationRef"] != r(c, op) {
        return Err("NOT_VISIBLE".into());
    }
    let (w,binding,dispatch,state,allocation,work_charged,outstanding,fingerprint):
        (String,String,String,String,String,i64,i64,String) = db.query_row(
        "SELECT a.work_id,n.binding_id,a.dispatch_id,n.state,l.allocation_id,l.charged,l.outstanding,n.fingerprint
        FROM risk_skill_binding_adoptions a JOIN runtime_native_operations n USING(tenant_id,domain_id,operation_id)
        JOIN allocations l USING(tenant_id,domain_id,work_id)
        WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.operation_id=?3 AND n.kind='READ'
        AND l.dimension='MODEL' AND l.unit='TEST_UNITS'",
        params![c.tenant,c.domain,op],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?,row.get(6)?,row.get(7)?)),
    ).optional().map_err(sql)?.ok_or("NOT_VISIBLE")?;
    if !c.active_principals.contains(&c.principal)
        || work(db, c, &w)?.2["ownerRef"] != r(c, &c.principal)
    {
        return Err("NOT_VISIBLE".into());
    }
    let charged = read_charged(db, c, &w, &dispatch)?;
    let mut receipt = json!({"operationRef":r(c,op),"workRef":r(c,&w),"bindingRef":r(c,&binding),"dispatch":dispatch,"state":state,
        "allocationRef":r(c,&allocation),"readCharged":if charged {"2"} else {"0"},"unit":"TEST_UNITS",
        "workCharged":work_charged.to_string(),"workOutstanding":outstanding.to_string(),"fingerprint":fingerprint});
    if let Some(adoption) = load_adoption(db, c, &w, AdoptionKey::Binding(&binding))? {
        let reference = adoption_release(&adoption.body);
        if adoption.body.get("assetGroup").is_some() && !reference["releaseRef"].is_null() {
            receipt["assetSetDigest"] = adoption.body["assetSetDigest"].clone();
        }
        if !reference["releaseRef"].is_null() {
            receipt["releaseRef"] = reference["releaseRef"].clone();
            receipt["releaseRevision"] = reference["releaseRevision"].clone();
        }
    }
    Ok(receipt)
}

fn read_charged(db: &Connection, c: &Context, w: &str, dispatch: &str) -> Result<bool> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM facts WHERE tenant_id=?1 AND domain_id=?2
        AND principal='inventory-source' AND json_extract(CAST(body AS TEXT),'$.command.targetRef.objectId')=?3
        AND json_extract(CAST(body AS TEXT),'$.command.payload.operation')='Complete'
        AND json_extract(CAST(body AS TEXT),'$.command.payload.dispatch')=?4
        AND json_extract(CAST(body AS TEXT),'$.result.result.status')='ORIGINAL_RESOLVED')",
        params![c.tenant,c.domain,w,dispatch],|row|row.get(0)).map_err(sql)
}
