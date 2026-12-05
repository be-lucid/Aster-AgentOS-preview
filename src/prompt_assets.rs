//! X24 development intake for the single Prompt slot of risk-review/1.
mod evaluation;
pub(crate) mod release;
pub(crate) mod standing_source;
pub(crate) mod trial;
use crate::{
    VerifiedContext as Context, authority, canonical, context_s3,
    protocol::{hash_bytes, object_id},
    runtime_state,
    standing_observation::{exact, instant, reference},
    work::{id, r, revision, sql, text, work},
};
pub(crate) use evaluation::Roles as EvaluationRoles;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, String>;

pub(crate) const EXTENSION: &str = "v40-asset-1";
const AUTHORIZE: &str = "AuthorizeAssetDerivation";
const REGISTER: &str = "RegisterAssetCandidate";
const ASSET: &str = "risk-review-prompt";
const BASE: &str = "risk-review-prompt-p1";
const INTERFACE: &str = "risk-report-prompt/1";
const SCOPE: &str = "risk-review/1";
const ORIGIN_PURPOSE: &str = "risk-review";
const MAINTENANCE_PURPOSE: &str = "risk-prompt-curation";
const POLICY: &[u8] = include_bytes!("../contracts/prompt-policy.json");
const CLAUSES: [&str; 4] = [
    "SOURCE_CONFLICT",
    "VERIFICATION_GAP",
    "CONDITIONAL_RECOMMENDATION",
    "NEXT_OWNER",
];

use crate::skill_trial::group::release as group_release;
use crate::skill_trial::release as skill_release;
use crate::skill_trial::standing_wait;

pub(crate) fn binds_wait(kind: &str, payload: &Value) -> bool {
    kind == trial::BIND && payload.get("waitRef").is_some()
}

pub(crate) fn freeze_sources(db: &Connection, c: &Context, origins: &[String], sequence: i64, standing: bool) -> Result<()> {
    release::source_revoked(db, c, origins, sequence, standing)?;
    skill_release::revoke_source(db, c, origins, sequence)?;
    crate::skill_trial::group::source_revoked(db, c, origins, sequence)
}

pub(crate) fn permission(kind: &str, payload: &Value) -> Option<&'static str> {
    match kind {
        AUTHORIZE => Some("asset.authorize"),
        REGISTER => Some("asset.register"),
        evaluation::LOCK | evaluation::ADOPT => Some("asset.evaluate"),
        release::PUBLISH | release::CONTROL => Some("asset.release.issue"),
        skill_release::PUBLISH | skill_release::CONTROL => Some("asset.skill.release.issue"),
        group_release::PUBLISH | group_release::CONTROL => Some("asset.group.release.issue"),
        release::ENROLL => Some("asset.release.bind"),
        trial::BIND if binds_wait(kind, payload) && standing_wait::prompt_payload(payload) => Some("asset.release.bind"),
        trial::BIND if binds_wait(kind, payload) => Some("asset.skill.decide"),
        trial::BIND => Some("asset.trial.bind"),
        _ => None,
    }
}

pub(crate) fn validate(command: &Value) -> Result<()> {
    let kind = text(command, "payloadType")?;
    let skill_control = matches!(kind, skill_release::PUBLISH | skill_release::CONTROL);
    let group_control = matches!(kind, group_release::PUBLISH | group_release::CONTROL);
    let release_control =
        skill_control || group_control || matches!(kind, release::PUBLISH | release::CONTROL);
    crate::risk_s1::validate_frame(
        command,
        EXTENSION,
        kind,
        if release_control { "release" } else { "work" },
    )?;
    let p = &command["payload"];
    if binds_wait(kind, p) {
        return standing_wait::validate(p);
    }
    if skill_control {
        return skill_release::validate(kind, p);
    }
    if group_control {
        return group_release::validate(kind, p);
    }
    if release_control
        || kind == release::ENROLL
        || kind == trial::BIND && p.get("releaseRef").is_some()
    {
        return release::validate(kind, p);
    }
    if matches!(kind, evaluation::LOCK | evaluation::ADOPT) {
        return evaluation::validate(kind, p);
    }
    if kind == trial::BIND {
        return trial::validate(p);
    }
    let digest = text(p, "contentDigest")?;
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("INVALID_CONTRACT:content digest".into());
    }
    let refs = match kind {
        AUTHORIZE => {
            let mut fields = vec!["maintenanceWorkRef", "manifestRef", "materialRef", "contentDigest", "validUntil"];
            if let Some(observation) = p.get("standingObservationRef") {
                if !reference(observation) {
                    return Err("INVALID_CONTRACT:standing observation reference".into());
                }
                fields.push("standingObservationRef");
            }
            if !exact(p, &fields) {
                return Err("INVALID_CONTRACT:asset command".into());
            }
            instant(text(p, "validUntil")?)?;
            &["maintenanceWorkRef", "manifestRef", "materialRef"][..]
        }
        REGISTER
            if exact(
                p,
                &[
                    "assetRef",
                    "kind",
                    "baseVersionRef",
                    "contentRef",
                    "contentDigest",
                    "content",
                    "interfaceVersion",
                    "maintenanceWorkRef",
                    "lineageRefs",
                    "proposedScope",
                ],
            ) =>
        {
            let lineage = p["lineageRefs"]
                .as_array()
                .ok_or("INVALID_CONTRACT:lineage")?;
            if !(1..=8).contains(&lineage.len()) || !lineage.iter().all(reference) {
                return Err("INVALID_CONTRACT:lineage".into());
            }
            let content = &p["content"];
            let clauses = content["clauses"]
                .as_array()
                .ok_or("INVALID_CONTRACT:clauses")?;
            let ordered = CLAUSES
                .iter()
                .filter(|clause| clauses.iter().any(|entry| entry == **clause));
            if p["kind"] != "PROMPT"
                || p["interfaceVersion"] != INTERFACE
                || !exact(content, &["interfaceVersion", "policyDigest", "clauses"])
                || content["interfaceVersion"] != INTERFACE
                || !content["policyDigest"].is_string()
                || clauses.is_empty()
                || !ordered
                    .map(|clause| Some(*clause))
                    .eq(clauses.iter().map(Value::as_str))
                || hash_bytes(&canonical(content)?) != digest
            {
                return Err("INVALID_CONTRACT:prompt content".into());
            }
            &[
                "assetRef",
                "baseVersionRef",
                "contentRef",
                "maintenanceWorkRef",
                "proposedScope",
            ][..]
        }
        _ => return Err("INVALID_CONTRACT:asset command".into()),
    };
    if !refs.iter().all(|key| reference(&p[key])) {
        return Err("INVALID_CONTRACT:asset reference".into());
    }
    Ok(())
}

fn maintenance(db: &Connection, c: &Context, name: &str) -> Result<Value> {
    let (state, _, terms) = work(db, c, name)?;
    if state != "ACCEPTED"
        || terms["purpose"] != MAINTENANCE_PURPOSE
        || text(&terms, "deadline")? <= c.now.as_str()
    {
        return Err("DENIED".into());
    }
    let funded: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM allocations WHERE tenant_id=?1 AND domain_id=?2
          AND work_id=?3 AND parent_id IS NULL AND approved>0 AND overrun=0)",
            params![c.tenant, c.domain, name],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if !funded {
        return Err("CAPACITY_UNAVAILABLE".into());
    }
    Ok(terms)
}

fn allows_material(terms: &Value, material: &Value, purpose: &str) -> bool {
    terms["dataScope"]["allowedRefs"]
        .as_array()
        .is_some_and(|refs| refs.contains(material))
        && terms["dataScope"]["purposes"]
            .as_array()
            .is_some_and(|purposes| purposes.contains(&json!(purpose)))
}

// Recheck the original Work projection, the independent availability witness,
// and the permission of the issuer who authorized the exact derivative.
fn material(db: &Connection, c: &Context, basis: &Value) -> Result<Value> {
    let origin = id(basis, "originWorkRef")?;
    let material = id(basis, "materialRef")?;
    let issuer = id(basis, "issuerRef")?;
    let until = text(basis, "validUntil")?;
    if until <= c.now.as_str() || !c.active_principals.contains(issuer) {
        return Err("DEPENDENCY_STALE".into());
    }
    let body: Vec<u8> = db.query_row(
        "SELECT m.body FROM runtime_contexts m JOIN work_items w
          ON w.tenant_id=m.tenant_id AND w.domain_id=m.domain_id AND w.work_id=m.work_id
          AND w.contract_revision=m.contract_revision
          WHERE m.tenant_id=?1 AND m.domain_id=?2 AND m.manifest_id=?3 AND m.work_id=?4 AND w.owner=?5",
        params![c.tenant, c.domain, id(basis, "manifestRef")?, origin, issuer], |row| row.get(0),
    ).optional().map_err(sql)?.ok_or("DEPENDENCY_STALE")?;
    let manifest = crate::parse_strict(&body)?;
    context_s3::require_current(db, c, origin, &manifest).map_err(stale_context)?;
    let entry = manifest["entries"]
        .as_array()
        .and_then(|entries| {
            entries
                .iter()
                .find(|entry| entry["source"] == basis["materialRef"])
        })
        .ok_or("EVIDENCE_REQUIRED")?;
    if entry["purpose"] != ORIGIN_PURPOSE
        || until > text(entry, "expiry")?
        || !context_s3::dependencies(db, c, origin, material)?.is_empty()
    {
        return Err("DEPENDENCY_STALE".into());
    }
    let descriptor = &entry["artifactRef"];
    if descriptor["ref"] != basis["materialRef"] {
        return Err("EVIDENCE_REQUIRED".into());
    }
    runtime_state::available_for_reader(db, c, origin, descriptor, ORIGIN_PURPOSE, issuer)
        .map_err(stale_context)?;
    if let Some(observation) = basis.get("standingObservationRef") {
        standing_source::current(db, c, issuer, observation, descriptor, until)?;
    }
    Ok(descriptor.clone())
}

fn stale_context(error: String) -> String {
    if error == "CONTEXT_REVOKED" {
        "DEPENDENCY_STALE".into()
    } else {
        error
    }
}

fn authorize(db: &Connection, c: &Context, origin: &str, p: &Value) -> Result<Value> {
    let terms = work(db, c, origin)?.2;
    let maint = maintenance(db, c, id(p, "maintenanceWorkRef")?)?;
    if terms["ownerRef"] != r(c, &c.principal)
        || terms["purpose"] != ORIGIN_PURPOSE
        || !allows_material(&terms, &p["materialRef"], ORIGIN_PURPOSE)
        || !allows_material(&maint, &p["materialRef"], MAINTENANCE_PURPOSE)
        || text(p, "validUntil")? > text(&maint, "deadline")?
    {
        return Err("DENIED".into());
    }
    let mut basis = p.clone();
    basis["originWorkRef"] = r(c, origin);
    basis["issuerRef"] = r(c, &c.principal);
    basis["granteeRef"] = maint["ownerRef"].clone();
    basis["maintenanceContractDigest"] = json!(hash_bytes(&canonical(&maint)?));
    basis["assetRef"] = r(c, ASSET);
    basis["baseVersionRef"] = r(c, BASE);
    basis["proposedScope"] = r(c, SCOPE);
    let descriptor = material(db, c, &basis)?;
    if let Some(observation) = p.get("standingObservationRef") {
        standing_source::link(db, c, origin, id(p, "materialRef")?, observation)?;
    }
    basis["sourceDigest"] = descriptor["digest"].clone();
    basis["sourceVersion"] = descriptor["storageVersion"].clone();
    let body = canonical(&basis)?;
    let grant = object_id("asset-use", &[&hash_bytes(&body)]);
    let inserted = db
        .execute(
            "INSERT INTO prompt_asset_grants VALUES(?1,?2,?3,?4) ON CONFLICT DO NOTHING",
            params![c.tenant, c.domain, grant, body],
        )
        .map_err(sql)?;
    Ok(json!({"useGrantRef":r(c,&grant), "validUntil":p["validUntil"], "created":inserted==1}))
}

fn load_grant(db: &Connection, c: &Context, name: &str) -> Result<Value> {
    let body: Vec<u8> = db.query_row(
        "SELECT body FROM prompt_asset_grants WHERE tenant_id=?1 AND domain_id=?2 AND grant_id=?3",
        params![c.tenant, c.domain, name], |row| row.get(0),
    ).optional().map_err(sql)?.ok_or("EVIDENCE_REQUIRED")?;
    if object_id("asset-use", &[&hash_bytes(&body)]) != name {
        return Err("STORAGE_ERROR:asset use grant identity".into());
    }
    crate::parse_strict(&body)
}

fn register(db: &Connection, c: &Context, name: &str, p: &Value) -> Result<Value> {
    authority::write_work(db, c, name, "asset.register")?;
    let terms = maintenance(db, c, name)?;
    let contract_digest = hash_bytes(&canonical(&terms)?);
    let digest = text(p, "contentDigest")?;
    if p["content"]["policyDigest"] != hash_bytes(POLICY) {
        return Err("DEPENDENCY_STALE".into());
    }
    if p["baseVersionRef"] != r(c, BASE)
        || p["assetRef"] != r(c, ASSET)
        || p["contentRef"] != r(c, &format!("prompt-content:{digest}"))
        || p["maintenanceWorkRef"] != r(c, name)
        || p["proposedScope"] != r(c, SCOPE)
        || terms["ownerRef"] != r(c, &c.principal)
    {
        return Err("DENIED".into());
    }
    let mut lineage = std::collections::BTreeMap::new();
    for reference in p["lineageRefs"].as_array().ok_or("INVALID_CONTRACT")? {
        let grant = text(reference, "objectId")?;
        let basis = load_grant(db, c, grant)?;
        if basis["maintenanceWorkRef"] != p["maintenanceWorkRef"]
            || basis["contentDigest"] != digest
            || basis["granteeRef"] != r(c, &c.principal)
            || !allows_material(&terms, &basis["materialRef"], MAINTENANCE_PURPOSE)
        {
            return Err("DENIED".into());
        }
        if basis["maintenanceContractDigest"] != contract_digest {
            return Err("DEPENDENCY_STALE".into());
        }
        let descriptor = material(db, c, &basis)?;
        if descriptor["digest"] != basis["sourceDigest"]
            || descriptor["storageVersion"] != basis["sourceVersion"]
        {
            return Err("DEPENDENCY_STALE".into());
        }
        if lineage.insert(grant, basis).is_some() {
            return Err("INVALID_CONTRACT:duplicate grant".into());
        }
    }

    let body = json!({"assetRef":p["assetRef"],"kind":p["kind"],"baseVersionRef":p["baseVersionRef"],
        "contentRef":p["contentRef"],"contentDigest":digest,"interfaceVersion":INTERFACE,
        "maintenanceWorkRef":r(c,name),"ownerRef":terms["ownerRef"],"proposedScope":p["proposedScope"],
        "lineageRefs":lineage.keys().map(|key|r(c,key)).collect::<Vec<_>>(),"disposition":"CANDIDATE"});
    let version = object_id("prompt-candidate", &[&hash_bytes(&canonical(&body)?)]);
    let mut record = body;
    record["createdAt"] = json!(c.now);
    db.execute(
        "INSERT INTO prompt_asset_contents VALUES(?1,?2,?3,?4) ON CONFLICT DO NOTHING",
        params![c.tenant, c.domain, digest, canonical(&p["content"])?],
    )
    .map_err(sql)?;
    let inserted = db.execute("INSERT INTO prompt_asset_candidates VALUES(?1,?2,?3,?4,?5,?6,?7) ON CONFLICT DO NOTHING",
        params![c.tenant, c.domain, version, digest, name, c.principal, canonical(&record)?]).map_err(sql)?;
    if inserted == 1 {
        for (grant, basis) in lineage {
            db.execute(
                "INSERT INTO prompt_asset_lineage VALUES(?1,?2,?3,?4,?5,?6)",
                params![
                    c.tenant,
                    c.domain,
                    version,
                    grant,
                    id(&basis, "originWorkRef")?,
                    id(&basis, "materialRef")?
                ],
            )
            .map_err(sql)?;
        }
    }
    Ok(json!({"versionRef":r(c,&version), "disposition":"CANDIDATE", "created":inserted==1}))
}

fn load_candidate(db: &Connection, c: &Context, version: &str) -> Result<(Value, Option<Vec<u8>>)> {
    let (record, content): (Vec<u8>, Option<Vec<u8>>) = db
        .query_row(
            "SELECT v.body,p.body FROM prompt_asset_candidates v LEFT JOIN prompt_asset_contents p
         ON p.tenant_id=v.tenant_id AND p.domain_id=v.domain_id AND p.digest=v.content_digest
         WHERE v.tenant_id=?1 AND v.domain_id=?2 AND v.version_id=?3",
            params![c.tenant, c.domain, version],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sql)?
        .ok_or("NOT_VISIBLE")?;
    Ok((crate::parse_strict(&record)?, content))
}

fn available_candidate(
    db: &Connection,
    c: &Context,
    record: &Value,
    content: Option<&[u8]>,
) -> Result<Vec<Value>> {
    let name = id(record, "maintenanceWorkRef")?;
    let terms = maintenance(db, c, name)?;
    if terms["ownerRef"] != record["ownerRef"] {
        return Err("DEPENDENCY_STALE".into());
    }
    let contract_digest = hash_bytes(&canonical(&terms)?);
    let mut sources = Vec::new();
    for reference in record["lineageRefs"]
        .as_array()
        .ok_or("STORAGE_ERROR:asset lineage")?
    {
        let key = text(reference, "objectId")?;
        let mut basis = load_grant(db, c, key)?;
        if basis["maintenanceContractDigest"] != contract_digest {
            return Err("DEPENDENCY_STALE".into());
        }
        let descriptor = material(db, c, &basis)?;
        if descriptor["digest"] != basis["sourceDigest"]
            || descriptor["storageVersion"] != basis["sourceVersion"]
        {
            return Err("DEPENDENCY_STALE".into());
        }
        basis["useGrantRef"] = reference.clone();
        sources.push(basis);
    }
    let bytes = content.ok_or("EVIDENCE_REQUIRED")?;
    if hash_bytes(bytes) != text(record, "contentDigest")? {
        return Err("EVIDENCE_REQUIRED".into());
    }
    if crate::parse_strict(bytes)?["policyDigest"] != hash_bytes(POLICY) {
        return Err("DEPENDENCY_STALE".into());
    }
    Ok(sources)
}

pub(crate) fn group_candidate(
    db: &Connection,
    c: &Context,
    version: &str,
) -> Result<(Value, Value, Vec<Value>)> {
    let (record, content) = load_candidate(db, c, version)?;
    let sources = available_candidate(db, c, &record, content.as_deref())?;
    let content = crate::parse_strict(&content.ok_or("EVIDENCE_REQUIRED")?)?;
    Ok((record, content, sources))
}

pub(crate) fn candidate(db: &Connection, c: &Context, args: &Value) -> Result<Value> {
    runtime_state::current(db, c, "asset.register")?;
    if !exact(args, &["versionRef"]) || !reference(&args["versionRef"]) {
        return Err("INVALID_CONTRACT:version reference".into());
    }
    let version = id(args, "versionRef")?;
    if args["versionRef"] != r(c, version) {
        return Err("NOT_VISIBLE".into());
    }
    let (record, content) = load_candidate(db, c, version)?;
    let terms = work(db, c, id(&record, "maintenanceWorkRef")?)?.2;
    if record["ownerRef"] != r(c, &c.principal) || terms["ownerRef"] != record["ownerRef"] {
        return Err("NOT_VISIBLE".into());
    }
    let digest = text(&record, "contentDigest")?;
    let mut response = json!({"versionRef":args["versionRef"],"contentDigest":digest,
        "ownerRef":terms["ownerRef"],"reviewBy":terms["deadline"],"disposition":"BLOCKED"});
    let check = (|| -> Result<(Value, Vec<Value>)> {
        let watermark: Option<String> = db
            .query_row(
                "SELECT watermark_utc FROM clock_observed WHERE tenant_id=?1 AND domain_id=?2",
                params![c.tenant, c.domain],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql)?;
        if watermark.is_some_and(|time| time > c.now) {
            return Err("TIME_UNTRUSTED".into());
        }
        available_candidate(db, c, &record, content.as_deref()).and_then(|sources| {
            Ok((
                crate::parse_strict(content.as_deref().ok_or("EVIDENCE_REQUIRED")?)?,
                sources,
            ))
        })
    })();
    match check {
        Ok((content, sources)) => {
            response["disposition"] = json!("CANDIDATE");
            response["content"] = content;
            response["lineage"] = json!(sources);
        }
        Err(error)
            if matches!(
                error.as_str(),
                "DEPENDENCY_STALE"
                    | "EVIDENCE_REQUIRED"
                    | "DENIED"
                    | "CAPACITY_UNAVAILABLE"
                    | "TIME_UNTRUSTED"
            ) =>
        {
            response["reasonCode"] = json!(error);
        }
        Err(error) => return Err(error),
    }
    Ok(response)
}

pub(crate) fn execute(
    db: &Connection,
    c: &Context,
    cmd: &Value,
    sequence: i64,
    roles: &EvaluationRoles,
) -> Result<Value> {
    let target = id(cmd, "targetRef")?;
    let kind = text(cmd, "payloadType")?;
    if !matches!(
        kind,
        release::PUBLISH
            | release::CONTROL
            | skill_release::PUBLISH
            | skill_release::CONTROL
            | group_release::PUBLISH
            | group_release::CONTROL
    ) {
        revision(cmd, "work", target, work(db, c, target)?.1)?;
    }
    let p = &cmd["payload"];
    let wait_binding = binds_wait(kind, p);
    if !wait_binding && matches!(kind, trial::BIND | release::ENROLL) {
        if kind == trial::BIND && p.get("releaseRef").is_some() {
            standing_wait::require_prompt_launch(db,c,target)?;
        } else {
            standing_wait::require_standalone(db, c, target)?;
        }
    }
    let result = match kind {
        AUTHORIZE => authorize(db, c, target, p)?,
        REGISTER => register(db, c, target, p)?,
        evaluation::LOCK | evaluation::ADOPT => evaluation::execute(db, c, target, kind, p, roles)?,
        release::PUBLISH => release::publish(db, c, cmd, roles)?,
        release::CONTROL => release::rollback(db, c, cmd, roles)?,
        skill_release::PUBLISH => skill_release::publish(db, c, cmd, roles)?,
        skill_release::CONTROL => skill_release::rollback(db, c, cmd, roles)?,
        group_release::PUBLISH => group_release::publish(db, c, cmd, roles)?,
        group_release::CONTROL => group_release::rollback(db, c, cmd, roles)?,
        release::ENROLL => release::enroll(db, c, target, p)?,
        trial::BIND if wait_binding => standing_wait::bind(db, c, target, p, sequence)?,
        trial::BIND if p.get("releaseRef").is_some() => release::bind(db, c, target, p)?,
        trial::BIND => trial::bind(db, c, target, p, roles)?,
        _ => return Err("UNSUPPORTED".into()),
    };
    if result["created"] == true {
        let mut notification = result.clone();
        if kind == trial::BIND {
            notification
                .as_object_mut()
                .ok_or("INVALID_CONTRACT")?
                .remove(if wait_binding { "context" } else { "task" });
        }
        db.execute(
            "INSERT INTO outbox(tenant_id,domain_id,message_id,causal_seq,destination,body)
            VALUES(?1,?2,?3,?4,'CONTROL',?5)",
            params![
                c.tenant,
                c.domain,
                format!("asset:{sequence}"),
                sequence,
                canonical(&json!({"event":kind,"result":notification}))?
            ],
        )
        .map_err(sql)?;
    }
    Ok(result)
}

pub(crate) fn original_access(
    db: &Connection,
    c: &Context,
    command: &Value,
    request: &str,
) -> Result<()> {
    let permitted = permission(text(command, "payloadType")?, &command["payload"])
        .is_some_and(|p| c.permissions.contains(p));
    let original: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM command_results b JOIN facts f ON f.tenant_id=b.tenant_id
          AND f.domain_id=b.domain_id AND f.commit_seq=b.commit_seq AND f.event_index=0
          WHERE b.tenant_id=?1 AND b.domain_id=?2 AND b.logical_client_id=?3 AND b.request_id=?4 AND f.principal=?5)",
        params![c.tenant,c.domain,c.logical_client,request,c.principal], |row|row.get(0),
    ).map_err(sql)?;
    let release_binding =
        command["payloadType"] == trial::BIND && command["payload"].get("releaseRef").is_some();
    if !permitted || !original || release_binding && !c.permissions.contains("asset.release.bind") {
        return Err("NOT_VISIBLE".into());
    }
    Ok(())
}
