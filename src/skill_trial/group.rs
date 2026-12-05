//! Opt-in Prompt/Skill version groups on the local hosted R path.
use super::*;

pub(crate) mod release;
pub(super) const POLICY: &[u8] = include_bytes!("../../contracts/prompt-policy.json");
pub(super) const BASE: &str = "risk-review-prompt-p1";

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct PromptSlot {
    prompt_version_ref: Value,
    prompt_content_digest: String,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
pub(super) enum GroupPlan {
    Fixed(PromptSlot),
    Release {
        #[serde(rename = "releaseRef")]
        release_ref: Value,
    },
}

pub(super) fn validate_enrollment(c: &Context, group: &GroupPlan, version: Version) -> Result<()> {
    if !c.permissions.contains("asset.group.bind") {
        return Err("DENIED".into());
    }
    let valid = match group {
        GroupPlan::Fixed(slot) => {
            let version_ref = text(&slot.prompt_version_ref, "objectId")?;
            slot.prompt_version_ref == r(c, version_ref)
                && !matches!(version, Version::Release)
                && runtime_state::adapter_qualification::hex_digest(&slot.prompt_content_digest)
        }
        GroupPlan::Release { release_ref } => {
            *release_ref == r(c, release::RELEASE) && matches!(version, Version::S1)
        }
    };
    if !valid {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    Ok(())
}

pub(super) fn require_openjiuwen(db: &Connection, c: &Context, binding: &str) -> Result<()> {
    if !crate::hetero::recheck(db, c, binding)?
        .is_some_and(|profile| profile["engineNamespace"] == "openjiuwen/python")
    {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    Ok(())
}

pub(super) fn prompt(
    db: &Connection,
    c: &Context,
    selected: Option<&PromptSlot>,
    skill: &str,
) -> Result<(Value, Value, Vec<Value>)> {
    let policy = parse_strict(POLICY)?;
    let baseline_digest = digest(&policy["baseline"])?;
    let baseline = json!({"kind":"PROMPT","versionRef":r(c,BASE),"interfaceVersion":policy["interfaceVersion"],
        "contentDigest":baseline_digest});
    let Some(selected) = selected else {
        return Ok((baseline, Value::Null, vec![]));
    };
    if selected.prompt_version_ref == r(c, BASE) {
        if selected.prompt_content_digest != baseline_digest {
            return Err("ASSET_GROUP_MISMATCH".into());
        }
        return Ok((baseline, Value::Null, vec![]));
    }
    if skill != "s1" {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    let version = text(&selected.prompt_version_ref, "objectId")?;
    let (record, content, lineage) = crate::prompt_assets::group_candidate(db, c, version)?;
    if record["contentDigest"] != selected.prompt_content_digest
        || record["proposedScope"] != r(c, "risk-review/1")
        || record["baseVersionRef"] != r(c, BASE)
    {
        return Err("ASSET_GROUP_MISMATCH".into());
    }
    let dependencies = lineage.iter().map(|row|json!({
        "useGrantRef":row["useGrantRef"],"originWorkRef":row["originWorkRef"],"materialRef":row["materialRef"],
        "sourceDigest":row["sourceDigest"],"validUntil":row["validUntil"]
    })).collect();
    let slot = json!({"kind":"PROMPT","versionRef":selected.prompt_version_ref,
        "interfaceVersion":record["interfaceVersion"],"contentDigest":record["contentDigest"]});
    Ok((slot, content, dependencies))
}

pub(super) fn check(db: &Connection, c: &Context, adopted: &Value) -> Result<Value> {
    let Some(group) = adopted.get("assetGroup") else {
        return Ok(Value::Null);
    };
    let binding = id(adopted, "bindingRef")?;
    let cut: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM risk_asset_group_cuts
        WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3)",
            params![c.tenant, c.domain, binding],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if cut {
        return Err("ASSET_GROUP_REVOKED".into());
    }
    release::guard(db, c, adopted)?;
    let slots = group["slots"].as_array().ok_or("EVIDENCE_REQUIRED")?;
    let [prompt_slot, skill_slot] = slots.as_slice() else {
        return Err("EVIDENCE_REQUIRED".into());
    };
    let plan = PromptSlot {
        prompt_version_ref: prompt_slot["versionRef"].clone(),
        prompt_content_digest: text(prompt_slot, "contentDigest")?.into(),
    };
    let skill = match text(&skill_slot["versionRef"], "objectId")? {
        "risk-evidence-check-s1" => "s1",
        "risk-evidence-check-s2" => "s2",
        _ => return Err("DEPENDENCY_STALE".into()),
    };
    let packages = parse_strict(PACKAGES.as_bytes())?;
    let package = &packages[skill];
    let version = r(c, &format!("risk-evidence-check-{skill}"));
    let content_digest = digest(package)?;
    let expected_skill = json!({"kind":"SKILL","versionRef":version,
        "interfaceVersion":package["interfaceVersion"],"contentDigest":content_digest});
    if *skill_slot != expected_skill
        || adopted["versionRef"] != version
        || adopted["contentDigest"] != content_digest
        || adopted["interpreterDigest"] != interpreter_digest()
    {
        return Err("DEPENDENCY_STALE".into());
    }
    let (current, content, dependencies) = prompt(db, c, Some(&plan), skill)?;
    if current != *prompt_slot
        || adopted["assetSetDigest"] != digest(&group["slots"])?
        || group["dependencies"] != json!(dependencies)
        || group["validUntil"]
            .as_str()
            .is_none_or(|v| v <= c.now.as_str())
    {
        return Err("DEPENDENCY_STALE".into());
    }
    Ok(content)
}

pub(crate) fn reject_alternate_model(db: &Connection, c: &Context, cmd: &Value) -> Result<()> {
    if cmd["payload"]["operation"] == "TakeRisk"
        && plan(db, c, id(cmd, "targetRef")?)?.is_some_and(|plan| plan.asset_group.is_some())
    {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    Ok(())
}

pub(crate) fn source_revoked(db: &Connection, c: &Context, origins: &[String], seq: i64) -> Result<()> {
    let origins_json = serde_json::to_string(origins).map_err(|e| e.to_string())?;
    release::source_revoked(db, c, &origins_json, seq)?;
    let changes = db.execute("INSERT OR IGNORE INTO risk_asset_group_cuts
        SELECT a.tenant_id,a.domain_id,a.binding_id,a.work_id,?4 FROM risk_skill_binding_adoptions a
        JOIN work_items w USING(tenant_id,domain_id,work_id)
        WHERE a.tenant_id=?1 AND a.domain_id=?2 AND w.commitment='ACCEPTED'
        AND json_type(a.body,'$.assetGroup')='object'
        AND EXISTS(SELECT 1 FROM prompt_asset_lineage l JOIN s3_context_revocations x
            ON x.tenant=l.tenant_id AND x.domain=l.domain_id AND x.work=l.origin_work_id AND x.artifact=l.material_id
            WHERE l.tenant_id=a.tenant_id AND l.domain_id=a.domain_id
            AND l.origin_work_id IN (SELECT value FROM json_each(?3))
            AND l.version_id=json_extract(a.body,'$.assetGroup.slots[0].versionRef.objectId'))",
        params![c.tenant,c.domain,origins_json,seq]).map_err(sql)?;
    if changes == 0 {
        return Ok(());
    }
    db.execute(
        "INSERT INTO s3_context_epochs(tenant,domain,work,epoch)
        SELECT DISTINCT tenant_id,domain_id,work_id,1 FROM risk_asset_group_cuts
        WHERE tenant_id=?1 AND domain_id=?2 AND causal_seq=?3
        ON CONFLICT(tenant,domain,work) DO UPDATE SET epoch=epoch+1",
        params![c.tenant, c.domain, seq],
    )
    .map_err(sql)?;
    let cause = object_id("asset-group-cut", &[&seq.to_string()]);
    db.execute("INSERT INTO outbox(tenant_id,domain_id,message_id,causal_seq,destination,body)
        VALUES(?1,?2,?3,?4,'CONTROL',?5)",params![c.tenant,c.domain,cause,seq,
            canonical(&json!({"event":"AssetGroupFrozen","causeRef":r(c,&cause),"originWorkRef":origins.first().map(|origin|r(c,origin)),
                              "originWorkRefs":origins.iter().map(|origin|r(c,origin)).collect::<Vec<_>>(),
                              "affectedBindingCount":changes.to_string()}))?]).map_err(sql)?;
    Ok(())
}
