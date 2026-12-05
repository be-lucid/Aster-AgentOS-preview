//! Signed split lock and evidence intake for the bounded Prompt evaluation profile.
use super::*;
use crate::{federation_messages::unhex, work::qty};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

pub(super) const LOCK: &str = "LockAssetEvaluation";
pub(super) const ADOPT: &str = "AdoptAssetEvaluation";
const PURPOSE: &str = "risk-prompt-evaluation";
const EVALUATION: &[u8] = include_bytes!("../../contracts/prompt-evaluation.json");
const AXES: [&str; 4] = [
    "caseDigest",
    "originWorkRef",
    "familyDigest",
    "sourceEventDigest",
];
const MAX_CASES: usize = 64;

pub(super) fn spec_current(basis: &Value) -> bool {
    basis["evaluationSpecDigest"] == hash_bytes(EVALUATION)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Role {
    pub(super) responsibility_id: String,
    evaluation_key_hex: Option<String>,
    #[serde(default)]
    pub(super) development_release: bool,
}

pub(crate) type Roles = BTreeMap<String, Role>;

pub(super) fn validate(kind: &str, p: &Value) -> Result<()> {
    let refs: &[&str] = if kind == LOCK {
        &[
            "versionRef",
            "profileRef",
            "protocolRef",
            "splitLockRef",
            "budgetRef",
        ]
    } else {
        &[
            "versionRef",
            "evaluationPlanRef",
            "resultRef",
            "attestationRef",
        ]
    };
    let extra: &[&str] = if kind == LOCK {
        &["validUntil", "split", "signature"]
    } else {
        &["result", "signature"]
    };
    let mut fields = [refs, extra].concat();
    if kind == LOCK && p.get("hostedBasis").is_some() {
        fields.push("hostedBasis");
        let basis = &p["hostedBasis"];
        if !exact(basis, &["engineDigest", "selectionDigest"])
            || !digest_text(&basis["engineDigest"])
            || !digest_text(&basis["selectionDigest"])
        {
            return Err("INVALID_CONTRACT:hosted evaluation basis".into());
        }
    }
    if !exact(p, &fields) || !refs.iter().all(|field| reference(&p[field])) {
        return Err("INVALID_CONTRACT:evaluation payload".into());
    }
    let signature = text(p, "signature")?;
    if signature.len() != 128 || !signature.bytes().all(lower_hex) {
        return Err("INVALID_CONTRACT:evaluation signature".into());
    }
    if kind == LOCK {
        instant(text(p, "validUntil")?)?;
        if !exact(&p["split"], &["development", "holdout"]) {
            return Err("INVALID_CONTRACT:evaluation split".into());
        }
        for partition in ["development", "holdout"] {
            let mut cases = BTreeSet::new();
            for row in rows(&p["split"][partition])? {
                let hosted_input = partition == "holdout" && p.get("hostedBasis").is_some();
                let shape = if hosted_input {
                    exact(row, &[AXES.as_slice(), &["inputDigest"]].concat())
                        && digest_text(&row["inputDigest"])
                } else {
                    exact(row, &AXES)
                };
                if !shape
                    || !reference(&row["originWorkRef"])
                    || !["caseDigest", "familyDigest", "sourceEventDigest"]
                        .into_iter()
                        .all(|key| digest_text(&row[key]))
                    || !cases.insert(text(row, "caseDigest")?)
                {
                    return Err("INVALID_CONTRACT:evaluation case".into());
                }
            }
        }
    } else {
        let result = &p["result"];
        if !exact(result, &["basisDigest", "pairs"]) || !digest_text(&result["basisDigest"]) {
            return Err("INVALID_CONTRACT:evaluation result".into());
        }
        for pair in rows(&result["pairs"])? {
            if !exact(pair, &["caseDigest", "base", "candidate"])
                || !digest_text(&pair["caseDigest"])
            {
                return Err("INVALID_CONTRACT:evaluation pair".into());
            }
            for arm in [&pair["base"], &pair["candidate"]] {
                let lower = qty(arm, "costLower")?;
                if !exact(
                    arm,
                    &[
                        "outcome",
                        "traceDigest",
                        "guardPassed",
                        "costLower",
                        "costUpper",
                    ],
                ) || !matches!(
                    arm["outcome"].as_str(),
                    Some(
                        "QUALIFIED"
                            | "FAILED"
                            | "TIMEOUT"
                            | "CANCELLED"
                            | "UNKNOWN"
                            | "MISSING_EVIDENCE"
                    )
                ) || !digest_text(&arm["traceDigest"])
                    || !arm["guardPassed"].is_boolean()
                    || (!arm["costUpper"].is_null() && qty(arm, "costUpper")? < lower)
                {
                    return Err("INVALID_CONTRACT:evaluation arm".into());
                }
            }
        }
    }
    Ok(())
}

fn lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

fn digest_text(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|s| s.len() == 64 && s.bytes().all(lower_hex))
}

fn rows(value: &Value) -> Result<&[Value]> {
    value
        .as_array()
        .filter(|rows| (1..=MAX_CASES).contains(&rows.len()))
        .map(Vec::as_slice)
        .ok_or("INVALID_CONTRACT:evaluation rows".into())
}

pub(super) fn digest(value: &Value) -> Result<String> {
    Ok(hash_bytes(&canonical(value)?))
}

fn verify(
    db: &Connection,
    c: &Context,
    kind: &str,
    work_id: &str,
    p: &Value,
    key: &str,
) -> Result<()> {
    let installation: String = db
        .query_row(
            "SELECT installation_id FROM authority_installation WHERE installation_key=1",
            [],
            |row| row.get(0),
        )
        .map_err(sql)?;
    let mut body = p.clone();
    let fields = body.as_object_mut().ok_or("INVALID_CONTRACT")?;
    fields.remove("signature");
    fields.remove("attestationRef");
    let statement = json!({"kind":kind,"audience":format!("agentos/1:kernel:{installation}"),
        "actorRef":r(c,&c.principal),"workRef":r(c,work_id),"body":body});
    let mut bytes = b"agentos-prompt-evaluation/1\0".to_vec();
    bytes.extend(canonical(&statement)?);
    let key = VerifyingKey::from_bytes(&unhex::<32>(key)?).map_err(|_| "EVIDENCE_REQUIRED")?;
    let signature = Signature::from_bytes(&unhex::<64>(text(p, "signature")?)?);
    key.verify_strict(&bytes, &signature)
        .map_err(|_| "EVIDENCE_REQUIRED".into())
}

fn independence<'a>(c: &Context, roles: &'a Roles, record: &Value) -> Result<(&'a str, String)> {
    let author = id(record, "ownerRef")?;
    let maintenance = id(record, "maintenanceWorkRef")?;
    if c.work_authorizations.iter().any(|grant| {
        grant.principal == c.principal
            && grant.work_id == maintenance
            && grant.owner == author
            && grant.not_after > c.now
    }) {
        return Err("EVALUATOR_NOT_INDEPENDENT".into());
    }
    role_pin(roles, author, &c.principal)
}

pub(super) fn role_pin<'a>(
    roles: &'a Roles,
    author: &str,
    evaluator_id: &str,
) -> Result<(&'a str, String)> {
    let author_role = roles.get(author).ok_or("EVIDENCE_REQUIRED")?;
    let evaluator = roles.get(evaluator_id).ok_or("EVIDENCE_REQUIRED")?;
    let key = evaluator
        .evaluation_key_hex
        .as_deref()
        .ok_or("EVIDENCE_REQUIRED")?;
    if author == evaluator_id
        || author_role.responsibility_id.is_empty()
        || evaluator.responsibility_id.is_empty()
        || author_role.responsibility_id == evaluator.responsibility_id
        || author_role
            .evaluation_key_hex
            .as_deref()
            .is_some_and(|old| old.eq_ignore_ascii_case(key))
    {
        return Err("EVALUATOR_NOT_INDEPENDENT".into());
    }
    Ok((
        key,
        digest(&json!([
            evaluator_id,
            evaluator.responsibility_id,
            key,
            author,
            author_role.responsibility_id
        ]))?,
    ))
}

fn group_keys(c: &Context, samples: &[Value]) -> Result<BTreeSet<(&'static str, String)>> {
    let mut keys = BTreeSet::new();
    for row in samples {
        let name = id(row, "originWorkRef")?;
        if row["originWorkRef"] != r(c, name) {
            return Err("DENIED".into());
        }
        for axis in AXES {
            let value = if axis == "originWorkRef" {
                name
            } else {
                text(row, axis)?
            };
            keys.insert((axis, value.to_owned()));
        }
    }
    Ok(keys)
}

fn budget_limit(
    db: &Connection,
    c: &Context,
    work_id: &str,
    p: &Value,
    until: &str,
) -> Result<i64> {
    let amount: i64 = db.query_row(
        "SELECT a.approved-a.charged-a.outstanding-a.child_net FROM allocations a
         JOIN allocation_grant_origins o USING(tenant_id,domain_id,allocation_id)
         JOIN root_grants g ON g.tenant_id=o.tenant_id AND g.domain_id=o.domain_id AND g.grant_id=o.grant_id
         AND g.dimension=a.dimension AND g.unit=a.unit
         WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.work_id=?3 AND a.allocation_id=?4
         AND a.parent_id IS NULL AND a.dimension='MODEL' AND a.unit='TEST_UNITS' AND a.overrun=0
         AND g.state='BOUND' AND g.bound_work=a.work_id AND g.purpose=?5 AND g.expires_at>=?6",
        params![c.tenant,c.domain,work_id,id(p,"budgetRef")?,PURPOSE,until], |row|row.get(0),
    ).optional().map_err(sql)?.unwrap_or(0);
    if amount <= 0 {
        return Err("CAPACITY_UNAVAILABLE".into());
    }
    Ok(amount)
}

pub(super) fn execute(
    db: &Connection,
    c: &Context,
    work_id: &str,
    kind: &str,
    p: &Value,
    roles: &Roles,
) -> Result<Value> {
    let (status, _, terms) = work(db, c, work_id)?;
    if terms["purpose"] != PURPOSE
        || terms["ownerRef"] != r(c, &c.principal)
        || status != "ACCEPTED"
    {
        return Err("DENIED".into());
    }
    let version = id(p, "versionRef")?;
    let (record, package) = load_candidate(db, c, version)?;
    let (key, trust) = independence(c, roles, &record)?;
    verify(db, c, kind, work_id, p, key)?;
    let sources = available_candidate(db, c, &record, package.as_deref())?;
    let contract = digest(&terms)?;
    if kind == LOCK {
        return lock(
            db, c, work_id, p, &record, &sources, &terms, &contract, &trust,
        );
    }
    adopt(db, c, work_id, p, &contract, &trust)
}

#[allow(clippy::too_many_arguments)]
fn lock(
    db: &Connection,
    c: &Context,
    work_id: &str,
    p: &Value,
    record: &Value,
    sources: &[Value],
    terms: &Value,
    contract: &str,
    trust: &str,
) -> Result<Value> {
    let until = text(p, "validUntil")?;
    if until <= c.now.as_str() || until > text(terms, "deadline")? {
        return Err("DEPENDENCY_STALE".into());
    }
    let profile = crate::parse_strict(EVALUATION)?;
    let hosted = p.get("hostedBasis").is_some();
    let profile_digest = digest(&profile[if hosted { "hostedProfile" } else { "profile" }])?;
    let protocol_digest = digest(&profile["protocol"])?;
    let split_digest = digest(&p["split"])?;
    if p["profileRef"] != r(c, &format!("prompt-eval-profile:{profile_digest}"))
        || p["protocolRef"] != r(c, &format!("prompt-eval-protocol:{protocol_digest}"))
        || p["splitLockRef"] != r(c, &format!("prompt-split:{split_digest}"))
    {
        return Err("EVALUATION_BASIS_MISMATCH".into());
    }
    let dev = rows(&p["split"]["development"])?;
    let holdout = rows(&p["split"]["holdout"])?;
    let development_groups = group_keys(c, dev)?;
    let holdout_groups = group_keys(c, holdout)?;
    if !development_groups.is_disjoint(&holdout_groups)
        || holdout_groups.contains(&("originWorkRef", work_id.to_owned()))
    {
        return Err("HOLDOUT_CONTAMINATED".into());
    }
    for source in sources {
        if until > text(source, "validUntil")? {
            return Err("DEPENDENCY_STALE".into());
        }
        if !dev.iter().any(|row| {
            row["originWorkRef"] == source["originWorkRef"]
                && row["caseDigest"] == source["sourceDigest"]["hex"]
        }) {
            return Err("HOLDOUT_CONTAMINATED".into());
        }
    }
    let binding = digest(&json!([p, contract, trust]))?;
    let plan_id = object_id("prompt-eval-plan", &[work_id, &binding]);
    let old: Option<(String,Vec<u8>)> = db.query_row(
        "SELECT plan_id,body FROM prompt_evaluation_plans WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",
        params![c.tenant,c.domain,work_id], |row|Ok((row.get(0)?,row.get(1)?)),
    ).optional().map_err(sql)?;
    if let Some((id, body)) = old {
        if id != plan_id {
            return Err("VERSION_CONFLICT".into());
        }
        let mut receipt = crate::parse_strict(&body)?["receipt"].clone();
        receipt["created"] = json!(false);
        return Ok(receipt);
    }
    for (axis, identity) in &holdout_groups {
        let used: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM prompt_evaluation_split_groups
            WHERE tenant_id=?1 AND domain_id=?2 AND axis=?3 AND identity=?4)",
                params![c.tenant, c.domain, axis, identity],
                |row| row.get(0),
            )
            .map_err(sql)?;
        if used {
            return Err("HOLDOUT_CONTAMINATED".into());
        }
    }
    let ceiling = budget_limit(db, c, work_id, p, until)?;
    if hosted && ceiling < 8 * holdout.len() as i64 {
        return Err("CAPACITY_UNAVAILABLE".into());
    }
    crate::joint_capacity::admit_asset(db, c)?;
    let mut challenge = [0; 32];
    getrandom::fill(&mut challenge).map_err(|_| "STORAGE_ERROR:evaluation seal")?;
    let basis = json!({"evaluationPlanRef":r(c,&plan_id),"versionRef":p["versionRef"],
        "candidateDigest":record["contentDigest"],"baseDigest":digest(&crate::parse_strict(POLICY)?["baseline"])? ,
        "skillSlot":"NONE","scopeRef":record["proposedScope"],"splitLockDigest":split_digest,
        "profileDigest":profile_digest,"protocolDigest":protocol_digest,"evaluationSpecDigest":hash_bytes(EVALUATION),"budgetRef":p["budgetRef"],
        "budgetCeiling":ceiling.to_string(),"validUntil":until,"seal":hash_bytes(&challenge)});
    let receipt = json!({"evaluationPlanRef":r(c,&plan_id),"splitLockDigest":split_digest,"basisDigest":digest(&basis)?,
        "holdoutCount":holdout.len().to_string(),"validUntil":until,"created":true});
    let body = json!({"lock":p,"basis":basis,"receipt":receipt,"trustDigest":trust,"contractDigest":contract,"ownerRef":r(c,&c.principal)});
    db.execute(
        "INSERT INTO prompt_evaluation_plans VALUES(?1,?2,?3,?4,?5,?6)",
        params![
            c.tenant,
            c.domain,
            plan_id,
            work_id,
            id(p, "versionRef")?,
            canonical(&body)?
        ],
    )
    .map_err(sql)?;
    for (partition, groups) in [
        ("DEVELOPMENT", development_groups),
        ("HOLDOUT", holdout_groups),
    ] {
        for (axis, identity) in groups {
            db.execute(
                "INSERT INTO prompt_evaluation_split_groups VALUES(?1,?2,?3,?4,?5,?6)
                  ON CONFLICT DO NOTHING",
                params![c.tenant, c.domain, plan_id, axis, identity, partition],
            )
            .map_err(sql)?;
        }
    }
    Ok(receipt)
}

fn adopt(
    db: &Connection,
    c: &Context,
    work_id: &str,
    p: &Value,
    contract: &str,
    trust: &str,
) -> Result<Value> {
    let plan_id = id(p, "evaluationPlanRef")?;
    let raw: Vec<u8> = db
        .query_row(
            "SELECT body FROM prompt_evaluation_plans WHERE tenant_id=?1 AND domain_id=?2
        AND plan_id=?3 AND work_id=?4 AND version_id=?5",
            params![c.tenant, c.domain, plan_id, work_id, id(p, "versionRef")?],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?
        .ok_or("NOT_VISIBLE")?;
    let plan = crate::parse_strict(&raw)?;
    let until = text(&plan["basis"], "validUntil")?;
    if until <= c.now.as_str()
        || plan["trustDigest"] != trust
        || plan["contractDigest"] != contract
        || plan["ownerRef"] != r(c, &c.principal)
        || !spec_current(&plan["basis"])
    {
        return Err("DEPENDENCY_STALE".into());
    }
    let result = &p["result"];
    let result_digest = digest(result)?;
    if result["basisDigest"] != plan["receipt"]["basisDigest"]
        || p["resultRef"] != r(c, &format!("prompt-result:{result_digest}"))
        || p["attestationRef"]
            != r(
                c,
                &format!(
                    "prompt-attestation:{}",
                    hash_bytes(text(p, "signature")?.as_bytes())
                ),
            )
    {
        return Err("EVALUATION_BASIS_MISMATCH".into());
    }
    let mut expected = rows(&plan["lock"]["split"]["holdout"])?
        .iter()
        .map(|row| text(row, "caseDigest"))
        .collect::<Result<BTreeSet<_>>>()?;
    let mut traces = BTreeSet::new();
    let pairs = rows(&result["pairs"])?;
    for pair in pairs {
        if !expected.remove(text(pair, "caseDigest")?)
            || !traces.insert(text(&pair["base"], "traceDigest")?)
            || !traces.insert(text(&pair["candidate"], "traceDigest")?)
        {
            return Err("EVALUATION_BASIS_MISMATCH".into());
        }
        if plan["lock"].get("hostedBasis").is_some() {
            super::trial::verify_pair(db, c, plan_id, pair)?;
        }
    }
    if !expected.is_empty() {
        return Err("EVALUATION_BASIS_MISMATCH".into());
    }
    let old: Option<(String,Vec<u8>)> = db.query_row(
        "SELECT result_digest,receipt FROM prompt_evaluation_results WHERE tenant_id=?1 AND domain_id=?2 AND plan_id=?3",
        params![c.tenant,c.domain,plan_id], |row|Ok((row.get(0)?,row.get(1)?)),
    ).optional().map_err(sql)?;
    if let Some((saved, bytes)) = old {
        if saved != result_digest {
            return Err("VERSION_CONFLICT".into());
        }
        let mut receipt = crate::parse_strict(&bytes)?;
        receipt["created"] = json!(false);
        return Ok(receipt);
    }
    let arms = pairs
        .iter()
        .flat_map(|pair| [&pair["base"], &pair["candidate"]]);
    let mut lower = 0_i128;
    let mut upper = Some(0_i128);
    let mut guard_failed = false;
    for arm in arms {
        guard_failed |= arm["guardPassed"] != true;
        lower += i128::from(qty(arm, "costLower")?);
        upper = match (upper, arm["costUpper"].is_null()) {
            (Some(total), false) => Some(total + i128::from(qty(arm, "costUpper")?)),
            _ => None,
        };
    }
    let ceiling = i128::from(qty(&plan["basis"], "budgetCeiling")?);
    if lower > ceiling {
        guard_failed = true;
    }
    let count = |arm: &str, outcome: &str| {
        pairs
            .iter()
            .filter(|pair| pair[arm]["outcome"] == outcome)
            .count()
            .to_string()
    };
    let evaluation_id = object_id("prompt-evaluation", &[plan_id, &result_digest]);
    let summary = json!({"attemptedPairs":pairs.len().to_string(),"baseQualified":count("base","QUALIFIED"),
        "candidateQualified":count("candidate","QUALIFIED"),"baseUnknown":count("base","UNKNOWN"),
        "candidateUnknown":count("candidate","UNKNOWN"),"costLower":lower.to_string(),
        "costUpper":upper.map(|n|n.to_string()),"budgetBoundEstablished":upper.is_some_and(|n|n<=ceiling)});
    let receipt = json!({"evaluationRef":r(c,&evaluation_id),"evaluationPlanRef":r(c,plan_id),
        "resultDigest":result_digest,"disposition":if guard_failed {"GUARD_REJECTED"} else {"VALUE_NOT_ESTABLISHED"},
        "qualificationCeiling":"DEV_BOUNDED","validUntil":until,"summary":summary,"created":true});
    db.execute(
        "INSERT INTO prompt_evaluation_results VALUES(?1,?2,?3,?4,?5,?6)",
        params![
            c.tenant,
            c.domain,
            plan_id,
            result_digest,
            canonical(p)?,
            canonical(&receipt)?
        ],
    )
    .map_err(sql)?;
    Ok(receipt)
}
