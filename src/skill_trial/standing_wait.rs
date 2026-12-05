//! First asset binding for an opt-in V40-3 standing admission.
use super::*;
use crate::{host::utc_from_seconds, standing_observation::reference, work::revision};
use crate::prompt_assets::release as prompt_release;

pub(crate) mod replacement;

const WINDOW_SECONDS: u64 = 30;
const GROUPS: [&str; 2] = ["inventory-primary", "inventory-independent"];
const PREPARE_PENDING: &str = "STANDING_ASSET_PREPARE_PENDING";
const PREPARE_AUTHORIZED: &str = "STANDING_ASSET_PREPARE_AUTHORIZED";

// A committed first adoption or its recorded READ replacement can carry an
// undelivered prepare across a writer change.
// The recovery proof must also cover the supervisor ledger for these dispatch identities.
pub(crate) fn recoverable_prepares(db: &Connection, c: &Context) -> Result<Vec<(String, String)>> {
    let mut query = db.prepare(
        "SELECT b.binding_id,b.prepare_dispatch FROM run_bindings b
        JOIN standing_asset_waits s USING(tenant_id,domain_id,work_id)
        LEFT JOIN risk_skill_binding_adoptions a ON a.tenant_id=s.tenant_id AND a.domain_id=s.domain_id
            AND a.work_id=s.work_id AND a.binding_id=s.binding_id
        LEFT JOIN standing_prompt_wait_consumptions p ON p.tenant_id=s.tenant_id AND p.domain_id=s.domain_id
            AND p.work_id=s.work_id AND p.binding_id=b.binding_id
        JOIN work_items w ON w.tenant_id=b.tenant_id AND w.domain_id=b.domain_id AND w.work_id=b.work_id
        JOIN outbox o ON o.tenant_id=b.tenant_id AND o.domain_id=b.domain_id
            AND o.message_id=b.prepare_dispatch
        WHERE b.tenant_id=?1 AND b.domain_id=?2 AND b.admission='PREPARING'
            AND b.desired_mode='RUN' AND b.revision=0 AND b.activation_dispatch IS NULL
            AND b.environment_ref IS NULL AND a.dispatch_id IS NULL AND a.operation_id IS NULL
            AND (a.binding_id IS NOT NULL OR p.binding_id=b.binding_id)
            AND w.commitment='ACCEPTED' AND o.destination='SUPERVISOR' AND o.acknowledged=0
            AND ((b.binding_id=coalesce(s.binding_id,p.binding_id) AND o.causal_seq=coalesce(s.consumed_seq,p.consumed_seq))
                OR EXISTS(SELECT 1 FROM runtime_events l
                    WHERE l.tenant_id=b.tenant_id AND l.domain_id=b.domain_id
                    AND l.reference_id=b.binding_id AND l.kind=?5
                    AND json_extract(l.body,'$.value.originalBindingRef.objectId')=s.binding_id
                    AND json_extract(l.body,'$.value.skillAdoptionRef.objectId')=
                        json_extract(a.body,'$.skillAdoptionRef.objectId')))
            AND EXISTS(SELECT 1 FROM runtime_events e WHERE e.tenant_id=b.tenant_id
                AND e.domain_id=b.domain_id AND e.reference_id=b.prepare_dispatch AND e.kind=?3)
            AND NOT EXISTS(SELECT 1 FROM runtime_events e WHERE e.tenant_id=b.tenant_id
                AND e.domain_id=b.domain_id AND e.reference_id=b.prepare_dispatch AND e.kind=?4)
            AND NOT EXISTS(SELECT 1 FROM runtime_launches l WHERE l.tenant_id=b.tenant_id
                AND l.domain_id=b.domain_id AND l.binding_id=b.binding_id)
            AND NOT EXISTS(SELECT 1 FROM runtime_run_heads h WHERE h.tenant_id=b.tenant_id
                AND h.domain_id=b.domain_id AND h.binding_id=b.binding_id)
            AND NOT EXISTS(SELECT 1 FROM runtime_native_operations n WHERE n.tenant_id=b.tenant_id
                AND n.domain_id=b.domain_id AND n.binding_id=b.binding_id)
            AND NOT EXISTS(SELECT 1 FROM risk_asset_group_cuts cut WHERE cut.tenant_id=b.tenant_id
                AND cut.domain_id=b.domain_id AND cut.binding_id=s.binding_id)",
    ).map_err(sql)?;
    query.query_map(params![c.tenant,c.domain,PREPARE_PENDING,PREPARE_AUTHORIZED,replacement::CONTINUED],
        |row| Ok((row.get(0)?,row.get(1)?)))
        .map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)
}

fn mark_prepare_pending(db: &Connection, c: &Context, binding: &str, dispatch: &str, wait: &Value) -> Result<()> {
    runtime_state::audit(db, c, PREPARE_PENDING, dispatch,
        &json!({"bindingRef":r(c,binding),"waitRef":wait["waitRef"]}))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    #[serde(default, skip_serializing_if = "is_false")]
    prompt_only: bool,
    #[serde(default)]
    primary_digest: String,
    #[serde(default)]
    independent_digest: String,
    not_after: String,
}

fn is_false(value: &bool) -> bool { !*value }

impl Config {
    pub(crate) fn validate(&self) -> Result<()> {
        utc_seconds(&self.not_after)?;
        if self.prompt_only && self.primary_digest.is_empty() && self.independent_digest.is_empty() {
            return Ok(());
        }
        if self.prompt_only {
            return Err("INVALID_HOST_CONFIGURATION".into());
        }
        if ![&self.primary_digest, &self.independent_digest]
            .into_iter()
            .all(|value| runtime_state::adapter_qualification::hex_digest(value))
        {
            return Err("INVALID_HOST_CONFIGURATION".into());
        }
        Ok(())
    }

    pub(crate) fn scope(&self, c: &Context, work: &str, contract: &mut Value) -> Result<()> {
        if self.prompt_only {
            return Ok(());
        }
        let data = contract["dataScope"]["allowedRefs"]
            .as_array_mut()
            .ok_or("INVALID_CONTRACT")?;
        data.extend(GROUPS.map(|group| r(c, &endpoint(work, group))));
        let tools = contract["toolScope"]["allowedRefs"]
            .as_array_mut()
            .ok_or("INVALID_CONTRACT")?;
        tools.push(r(c, "native.read.1"));
        Ok(())
    }

    pub(crate) fn admit(
        &self,
        db: &Connection,
        c: &Context,
        work: &str,
        receipt: &Value,
        contract: &Value,
        authorization_until: &str,
        escalation: &str,
    ) -> Result<Value> {
        let config = serde_json::to_value(self).map_err(|_| "INVALID_HOST_CONFIGURATION")?;
        let until = text(contract, "deadline")?
            .min(&self.not_after)
            .min(authorization_until);
        let deadline = utc_from_seconds(utc_seconds(&c.now)? + WINDOW_SECONDS);
        let deadline = deadline.as_str().min(until);
        if deadline <= c.now.as_str() {
            return Err("AUTHORIZATION_UNAVAILABLE".into());
        }
        let wait = object_id("standing-asset-wait", &[work]);
        let mut body = json!({"waitRef":r(c,&wait),"workRef":receipt["workRef"],"admissionRef":receipt["admissionRef"],
            "allocationRef":receipt["allocationRef"],"ownerRef":contract["ownerRef"],"escalationRef":r(c,escalation),
            "mode":"BOUNDED_ASSET_WAIT","state":"WAITING","revision":"0","reasonCode":"ASSET_GROUP_RELEASE_NOT_ACTIVE",
            "nextCondition":"CURRENT_ELIGIBLE_ASSET_GROUP","deadline":deadline,"nextReviewAt":c.now,
            "configurationDigest":digest(&config)?});
        if self.prompt_only {
            body["releaseRef"] = r(c,prompt_release::RELEASE);
            body["requiredSlots"] = json!(["PROMPT"]);
        } else {
            self.register_skill_plan(db,c,work,until,&mut body)?;
        }
        db.execute(
            "INSERT INTO standing_asset_waits VALUES(?1,?2,?3,?4,?5,?6,NULL,NULL)",
            params![c.tenant, c.domain, work, wait, deadline, canonical(&body)?],
        )
        .map_err(sql)?;
        Ok(body)
    }

    fn register_skill_plan(&self,db: &Connection,c: &Context,work: &str,until: &str,body: &mut Value) -> Result<()> {
        let candidates = std::array::from_fn(|i| {
            let group = GROUPS[i];
            let endpoint = endpoint(work, group);
            ReadCandidate {
                name: endpoint.clone(),
                source_group: group.into(),
                endpoint,
                mapping_digest: [&self.primary_digest, &self.independent_digest][i].clone(),
                available_from: c.now.clone(),
            }
        });
        let plan = Plan {
            version: Version::S1,
            disputed_group: GROUPS[0].into(),
            candidates,
            rollback_candidates: None,
            asset_group: Some(group::GroupPlan::Release {
                release_ref: r(c, group::release::RELEASE),
            }),
            valid_until: until.into(),
        };
        let pinned_plan = serde_json::to_value(plan).map_err(|_| "INVALID_HOST_CONFIGURATION")?;
        body["planDigest"]=json!(digest(&pinned_plan)?);
        body["releaseRef"]=r(c,group::release::RELEASE);
        body["requiredSlots"]=json!(["PROMPT","SKILL"]);
        db.execute(
            "INSERT INTO risk_skill_work VALUES(?1,?2,?3,?4)",
            params![c.tenant, c.domain, work, canonical(&pinned_plan)?],
        )
        .map_err(sql)?;
        Ok(())
    }
}

fn endpoint(work: &str, group: &str) -> String {
    format!("{work}-{group}.json")
}

fn load(db: &Connection, c: &Context, work: &str) -> Result<Option<Value>> {
    let row: Option<(Vec<u8>, Option<i64>, Option<String>)> = db
        .query_row(
            "SELECT s.body,coalesce(s.consumed_seq,p.consumed_seq),coalesce(s.binding_id,p.binding_id)
             FROM standing_asset_waits s LEFT JOIN standing_prompt_wait_consumptions p USING(tenant_id,domain_id,work_id)
             WHERE s.tenant_id=?1 AND s.domain_id=?2 AND s.work_id=?3",
            params![c.tenant, c.domain, work],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(sql)?;
    let Some((bytes, seq, binding)) = row else {
        return Ok(None);
    };
    let mut state = parse_strict(&bytes)?;
    state["revision"] = json!("0");
    if let Some(seq) = seq {
        state["state"] = json!("CONSUMED");
        state["revision"] = json!("1");
        state["consumedSequence"] = json!(seq.to_string());
        state["bindingRef"] = r(
            c,
            &binding.ok_or("STORAGE_ERROR:missing asset wait binding")?,
        );
        let state = state
            .as_object_mut()
            .ok_or("STORAGE_ERROR:invalid asset wait")?;
        for field in ["reasonCode", "nextCondition", "nextReviewAt"] {
            state.remove(field);
        }
    } else if let Some(record) = expiration(db, c, id(&state, "waitRef")?)? {
        state["state"] = json!("EXPIRED");
        state["revision"] = json!("1");
        state["reasonCode"] = json!("ASSET_WAIT_EXPIRED");
        state["expiration"] = record;
        let state = state
            .as_object_mut()
            .ok_or("STORAGE_ERROR:invalid asset wait")?;
        for field in ["nextCondition", "nextReviewAt"] {
            state.remove(field);
        }
    } else if text(&state, "deadline")? <= c.now.as_str() {
        state["state"] = json!("EXPIRED");
        state["reasonCode"] = json!("ASSET_WAIT_EXPIRED");
    }
    Ok(Some(state))
}

fn expiration(db: &Connection, c: &Context, wait: &str) -> Result<Option<Value>> {
    let row: Option<Vec<u8>> = db
        .query_row(
            "SELECT body FROM standing_asset_wait_expirations
        WHERE tenant_id=?1 AND domain_id=?2 AND wait_id=?3",
            params![c.tenant, c.domain, wait],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?;
    row.as_deref().map(parse_strict).transpose()
}

// Withheld prepares have no outbox release, environment, launch, or OS observation.
// Only this trusted negative proof permits retirement without a Supervisor witness.
fn require_unstarted(db: &Connection, c: &Context, work: &str) -> Result<()> {
    let exposed: bool = db.query_row("SELECT EXISTS(
        SELECT 1 FROM risk_skill_binding_adoptions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3
        UNION ALL SELECT 1 FROM runtime_contexts WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3
        UNION ALL SELECT 1 FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3
        UNION ALL SELECT 1 FROM allocations WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3
            AND (charged<>0 OR outstanding<>0 OR child_net<>0 OR overrun<>0)
        UNION ALL SELECT 1 FROM run_bindings b WHERE b.tenant_id=?1 AND b.domain_id=?2 AND b.work_id=?3
            AND (b.admission NOT IN('PREPARING','FENCED','RETIRED')
                OR b.activation_dispatch IS NOT NULL OR b.environment_ref IS NOT NULL
                OR EXISTS(SELECT 1 FROM outbox o WHERE o.tenant_id=b.tenant_id AND o.domain_id=b.domain_id
                    AND o.message_id=b.prepare_dispatch)
                OR EXISTS(SELECT 1 FROM runtime_launches l WHERE l.tenant_id=b.tenant_id AND l.domain_id=b.domain_id
                    AND l.binding_id=b.binding_id)
                OR EXISTS(SELECT 1 FROM runtime_run_heads h WHERE h.tenant_id=b.tenant_id AND h.domain_id=b.domain_id
                    AND h.binding_id=b.binding_id)
                OR EXISTS(SELECT 1 FROM runtime_native_operations n WHERE n.tenant_id=b.tenant_id AND n.domain_id=b.domain_id
                    AND n.binding_id=b.binding_id)))",
        params![c.tenant,c.domain,work],|row|row.get(0)).map_err(sql)?;
    if exposed {
        return Err("ASSET_WAIT_EXPOSURE_UNRESOLVED".into());
    }
    Ok(())
}

pub(crate) fn expire(db: &Connection, c: &Context, command: &Value) -> Result<Option<Value>> {
    let p = &command["payload"];
    let wait_ref = id(p, "waitRef")?;
    let work: Option<String> = db
        .query_row(
            "SELECT work_id FROM standing_asset_waits
        WHERE tenant_id=?1 AND domain_id=?2 AND wait_id=?3",
            params![c.tenant, c.domain, wait_ref],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?;
    let Some(work) = work else {
        return Ok(None);
    };
    runtime_state::current(db, c, "wait.expire")?;
    let wait = load(db, c, &work)?.ok_or("NOT_VISIBLE")?;
    if wait["waitRef"] != p["waitRef"]
        || (wait["ownerRef"] != r(c, &c.principal) && wait["escalationRef"] != r(c, &c.principal))
    {
        return Err("DENIED".into());
    }
    revision(
        command,
        "wait",
        wait_ref,
        crate::work::qty(&wait, "revision")?,
    )?;
    if wait["deadline"] != p["observedDeadline"] {
        return Err("EVIDENCE_REQUIRED".into());
    }
    match wait["state"].as_str() {
        Some("CONSUMED") => return Err("ASSET_WAIT_CONSUMED".into()),
        Some("EXPIRED") => {}
        _ => return Err("ASSET_WAIT_NOT_DUE".into()),
    }
    if let Some(original) = wait.get("expiration") {
        return Ok(Some(expiry_result(original)));
    }
    if !matches!(
        crate::work::work(db, c, &work)?.0.as_str(),
        "ACCEPTED" | "CLOSING"
    ) {
        return Err("VERSION_CONFLICT".into());
    }
    let obligation = object_id("owner", &[&work]);
    let accountable: String = db
        .query_row(
            "SELECT owner FROM obligations WHERE tenant_id=?1 AND domain_id=?2
        AND work_id=?3 AND obligation_id=?4 AND status<>'RESOLVED'",
            params![c.tenant, c.domain, work, obligation],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if !c.active_principals.contains(&accountable) {
        return Err("EVIDENCE_REQUIRED".into());
    }
    require_unstarted(db, c, &work)?;
    db.execute(
        "UPDATE run_bindings SET admission='RETIRED',desired_mode='STOP',revision=revision+1
        WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND admission<>'RETIRED'",
        params![c.tenant, c.domain, work],
    )
    .map_err(sql)?;
    let cause = object_id("standing-asset-wait-expired", &[wait_ref]);
    let receipt = json!({"timeoutRef":r(c,&cause),"waitRef":wait["waitRef"],"workRef":wait["workRef"],
        "allocationRef":wait["allocationRef"],"ownerRef":wait["ownerRef"],"escalationRef":wait["escalationRef"],
        "obligationRef":r(c,&obligation),"responsibilityOwnerRef":r(c,&accountable),
        "deadline":wait["deadline"],"expiredAt":c.now,"recordedBy":r(c,&c.principal),
        "state":"EXPIRED","reasonCode":"ASSET_WAIT_EXPIRED"});
    db.execute(
        "INSERT INTO standing_asset_wait_expirations VALUES(?1,?2,?3,?4)",
        params![c.tenant, c.domain, wait_ref, canonical(&receipt)?],
    )
    .map_err(sql)?;
    db.execute("INSERT INTO command_version_changes VALUES(?1,?2,'wait',?3,'','',1)
        ON CONFLICT(tenant_id,domain_id,kind,object_id,component1,component2) DO UPDATE SET revision=excluded.revision",
        params![c.tenant,c.domain,wait_ref]).map_err(sql)?;
    actions::enqueue(
        db,
        c,
        &cause,
        "CONTROL",
        &json!({"event":"StandingAssetWaitExpired","result":receipt}),
    )?;
    Ok(Some(expiry_result(&receipt)))
}

fn expiry_result(receipt: &Value) -> Value {
    json!({"timeoutRef":receipt["timeoutRef"],"obligationRef":receipt["obligationRef"]})
}

pub(crate) fn close_basis(
    db: &Connection,
    c: &Context,
    work: &str,
    basis: &[Value],
) -> Result<bool> {
    let Some(wait) = load(db, c, work)? else {
        return Ok(false);
    };
    let Some(expired) = wait.get("expiration") else {
        return Ok(false);
    };
    if !basis.contains(&expired["timeoutRef"]) {
        return Ok(false);
    }
    require_unstarted(db, c, work)?;
    Ok(true)
}

pub(crate) fn guard_return(
    db: &Connection,
    c: &Context,
    work: &str,
    allocation: &str,
) -> Result<()> {
    if let Some(wait) = load(db, c, work)?
        && wait["allocationRef"] == r(c, allocation)
        && wait["state"] != "CONSUMED"
        && (wait.get("expiration").is_none() || crate::work::work(db, c, work)?.0 != "CLOSED")
    {
        return Err("ASSET_WAIT_SETTLEMENT_REQUIRED".into());
    }
    Ok(())
}

pub(crate) fn expired_bind(db: &Connection, c: &Context, command: &Value) -> Result<bool> {
    let work = id(command, "targetRef")?;
    let Some(wait) = load(db, c, work)? else {
        return Ok(false);
    };
    let prompt = prompt_only(&wait);
    if (prompt && wait["ownerRef"] != r(c,&c.principal) || !prompt && c.principal != "risk-coordinator")
        || wait["waitRef"] != command["payload"]["waitRef"] || wait["state"] != "EXPIRED"
    {
        return Ok(false);
    }
    authority::write_work(db,c,work,if prompt {"asset.release.bind"} else {"asset.skill.decide"})?;
    Ok(true)
}

pub(crate) fn read(db: &Connection, c: &Context, work: &str) -> Result<Value> {
    runtime_state::current(db, c, "standing.read")?;
    if crate::work::work(db, c, work)?.2["ownerRef"] != r(c, &c.principal) {
        return Err("NOT_VISIBLE".into());
    }
    load(db, c, work)?.ok_or("NOT_VISIBLE".into())
}

pub(crate) fn require_consumed(db: &Connection, c: &Context, work: &str) -> Result<()> {
    if let Some(wait) = load(db, c, work)? {
        check_consumed(&wait)?;
        if prompt_only(&wait) {
            prompt_release::check_standing_adoption(db,c,work,None)?;
        }
    }
    Ok(())
}

fn check_consumed(wait: &Value) -> Result<()> {
    match wait["state"].as_str() {
        Some("CONSUMED") => Ok(()),
        Some("EXPIRED") => Err("ASSET_WAIT_EXPIRED".into()),
        _ => Err("ASSET_WAIT_REQUIRED".into()),
    }
}

pub(crate) fn guard_hosted_prepare(db: &Connection, c: &Context, work: &str, binding: &str) -> Result<()> {
    if let Some(wait) = load(db, c, work)? {
        if crate::reference_bridge::original_disposition_policy::mode(db, c)? != "SERVING" {
            return Err("DOMAIN_NOT_SERVING".into());
        }
        check_consumed(&wait)?;
        if prompt_only(&wait) {
            prompt_release::check_standing_adoption(db,c,work,Some(binding))?;
        }
    }
    Ok(())
}

pub(crate) fn authorize_hosted_prepare(db: &Connection, c: &Context, binding: &str, dispatch: &str) -> Result<()> {
    let pending: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM runtime_events WHERE tenant_id=?1 AND domain_id=?2 AND reference_id=?3 AND kind=?4)
         AND NOT EXISTS(SELECT 1 FROM runtime_events WHERE tenant_id=?1 AND domain_id=?2 AND reference_id=?3 AND kind=?5)",
        params![c.tenant,c.domain,dispatch,PREPARE_PENDING,PREPARE_AUTHORIZED], |row| row.get(0),
    ).map_err(sql)?;
    if pending {
        // Record authorization before the caller can receive it, including lost replies.
        runtime_state::audit(db, c, PREPARE_AUTHORIZED, dispatch, &json!({"bindingRef":r(c,binding)}))?;
    }
    Ok(())
}

pub(crate) fn require_standalone(db: &Connection, c: &Context, work: &str) -> Result<()> {
    if load(db, c, work)?.is_some() {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    Ok(())
}

pub(crate) fn require_prompt_launch(db: &Connection, c: &Context, work: &str) -> Result<()> {
    if let Some(wait) = load(db,c,work)? {
        if !prompt_only(&wait) { return Err("COMBINATION_UNSUPPORTED".into()); }
        check_consumed(&wait)?;
    }
    Ok(())
}

fn prompt_only(wait: &Value) -> bool { wait["requiredSlots"] == json!(["PROMPT"]) }

pub(crate) fn prompt_payload(p: &Value) -> bool {
    exact(p,&["waitRef","bindingRef","expectedAssetSetDigest"])
}

pub(crate) fn hold_prepare(db: &Connection, c: &Context, work: &str) -> Result<bool> {
    let wait = load(db, c, work)?;
    match wait.as_ref()
        .and_then(|wait| wait["state"].as_str())
    {
        Some("EXPIRED") => Err("ASSET_WAIT_EXPIRED".into()),
        Some("WAITING") => {
            let exists: bool = db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM run_bindings
                WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3)",
                    params![c.tenant, c.domain, work],
                    |row| row.get(0),
                )
                .map_err(sql)?;
            if exists {
                return Err("ASSET_WAIT_PREPARE_EXISTS".into());
            }
            Ok(true)
        }
        Some("CONSUMED") if wait.as_ref().is_some_and(prompt_only) => Err("ASSET_WAIT_PREPARE_EXISTS".into()),
        _ => Ok(false),
    }
}

pub(crate) fn validate(p: &Value) -> Result<()> {
    let prompt = prompt_payload(p);
    if !prompt && !exact(
        p,
        &[
            "waitRef",
            "bindingRef",
            "round",
            "artifact",
            "expectedAssetSetDigest",
        ],
    ) || !reference(&p["waitRef"])
        || !reference(&p["bindingRef"])
        || !prompt && !reference(&p["artifact"]["ref"])
        || !runtime_state::adapter_qualification::hex_digest(text(p, "expectedAssetSetDigest")?)
    {
        return Err("INVALID_CONTRACT:asset wait binding".into());
    }
    if !prompt { text(p, "round")?; }
    Ok(())
}

pub(crate) fn bind(db: &Connection, c: &Context, work: &str, p: &Value, seq: i64) -> Result<Value> {
    let permission=if prompt_payload(p) {"asset.release.bind"} else {"asset.skill.decide"};
    runtime_state::current(db, c, permission)?;
    authority::write_work(db, c, work, permission)?;
    let wait = load(db, c, work)?.ok_or("NOT_VISIBLE")?;
    if p["waitRef"] != wait["waitRef"] {
        return Err("NOT_VISIBLE".into());
    }
    match wait["state"].as_str() {
        Some("CONSUMED") => return Err("ASSET_WAIT_CONSUMED".into()),
        Some("EXPIRED") => return Err("ASSET_WAIT_EXPIRED".into()),
        Some("WAITING") => {}
        _ => return Err("STORAGE_ERROR:invalid asset wait state".into()),
    }
    if prompt_payload(p) != prompt_only(&wait) {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    let binding = id(p, "bindingRef")?;
    if p["bindingRef"] != r(c, binding) {
        return Err("DENIED".into());
    }
    if prompt_only(&wait) {
        let adopted=prompt_release::reserve_for_wait(db,c,work,binding,&p["expectedAssetSetDigest"],seq)?;
        release_prepare(db,c,binding,&wait)?;
        return Ok(json!({"created":true,"waitRef":wait["waitRef"],"state":"CONSUMED",
            "consumedSequence":seq.to_string(),"adoption":adopted}));
    }
    let plan = plan(db, c, work)?.ok_or("EVIDENCE_REQUIRED")?;
    if wait["planDigest"] != digest(&serde_json::to_value(&plan).map_err(|_| "INVALID_CONTRACT")?)?
    {
        return Err("DEPENDENCY_STALE".into());
    }
    let context = runtime_state::build_context(
        db,
        c,
        work,
        std::slice::from_ref(&p["artifact"]),
        crate::risk_s1::PURPOSE,
        &plan.valid_until,
        Some(id(&wait, "ownerRef")?),
    )?;
    let adopted = decide_inner(
        db,
        c,
        &json!({"work":work,"round":p["round"],"ordinal":"0",
        "binding":binding,"contextManifestRef":context["manifestRef"],"expectedAssetSetDigest":p["expectedAssetSetDigest"]}),
        true,
        true,
    )?;
    if adopted["choice"]["kind"] != "PROPOSE_READ"
        || adoption_release(&adopted)["releaseRef"] != wait["releaseRef"]
    {
        return Err("EVIDENCE_REQUIRED".into());
    }
    consume_prepare(db,c,work,binding,seq,&wait)?;
    Ok(
        json!({"created":true,"waitRef":wait["waitRef"],"state":"CONSUMED","consumedSequence":seq.to_string(),
        "adoption":adopted,"context":context}),
    )
}

fn consume_prepare(db: &Connection,c: &Context,work: &str,binding: &str,seq: i64,wait: &Value) -> Result<()> {
    let updated = db
        .execute(
            "UPDATE standing_asset_waits SET binding_id=?4,consumed_seq=?5
        WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND consumed_seq IS NULL",
            params![c.tenant, c.domain, work, binding, seq],
        )
        .map_err(sql)?;
    if updated != 1 {
        return Err("ASSET_WAIT_CONSUMED".into());
    }
    release_prepare(db,c,binding,wait)
}

fn release_prepare(db: &Connection,c: &Context,binding: &str,wait: &Value) -> Result<()> {
    let (_, _, _, _, prepare, _, body) = actions::binding(db, c, binding)?;
    actions::enqueue(db, c, &prepare, "SUPERVISOR", &body)?;
    mark_prepare_pending(db,c,binding,&prepare,wait)
}
