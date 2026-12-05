//! Prompt-only hosted trials on the existing R model occurrence.
use super::{evaluation::*, *};

pub(super) const BIND: &str = "BindWorkAsset";
const ARMS: [&str; 2] = ["base", "candidate"];

pub(super) fn validate(p: &Value) -> Result<()> {
    let refs = ["evaluationPlanRef", "bindingRef", "contextManifestRef"];
    if !exact(
        p,
        &[
            refs.as_slice(),
            &["caseDigest", "arm", "round", "ordinal", "dispatch"],
        ]
        .concat(),
    ) || !refs.iter().all(|key| reference(&p[key]))
        || !p["arm"].as_str().is_some_and(|arm| ARMS.contains(&arm))
        || p["ordinal"] != "0"
        || !["round", "dispatch"]
            .iter()
            .all(|field| p[field].is_string())
        || !p["caseDigest"].as_str().is_some_and(|s| s.len() == 64)
    {
        return Err("INVALID_CONTRACT:prompt trial".into());
    }
    Ok(())
}

fn load_plan(db: &Connection, c: &Context, id: &str) -> Result<(String, Value)> {
    let (work, raw): (String, Vec<u8>) = db.query_row(
        "SELECT work_id,body FROM prompt_evaluation_plans WHERE tenant_id=?1 AND domain_id=?2 AND plan_id=?3",
        params![c.tenant,c.domain,id],|row|Ok((row.get(0)?,row.get(1)?)),
    ).optional().map_err(sql)?.ok_or("NOT_VISIBLE")?;
    let plan = crate::parse_strict(&raw)?;
    if plan["lock"].get("hostedBasis").is_none() {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    Ok((work, plan))
}

fn current_plan(
    db: &Connection,
    c: &Context,
    plan_id: &str,
    roles: &Roles,
) -> Result<(Value, Value)> {
    let (work_id, plan) = load_plan(db, c, plan_id)?;
    let (state, _, terms) = work(db, c, &work_id)?;
    let assessor = id(&plan, "ownerRef")?;
    if state != "ACCEPTED"
        || terms["ownerRef"] != plan["ownerRef"]
        || !c.active_principals.contains(assessor)
        || digest(&terms)? != plan["contractDigest"]
        || text(&plan["basis"], "validUntil")? <= c.now.as_str()
        || !super::evaluation::spec_current(&plan["basis"])
    {
        return Err("DEPENDENCY_STALE".into());
    }
    let adopted: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM prompt_evaluation_results
        WHERE tenant_id=?1 AND domain_id=?2 AND plan_id=?3)",
            params![c.tenant, c.domain, plan_id],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if adopted {
        return Err("DEPENDENCY_STALE".into());
    }
    let (record, package) = load_candidate(db, c, id(&plan["basis"], "versionRef")?)?;
    let (_, trust) = role_pin(roles, id(&record, "ownerRef")?, assessor)?;
    if trust != plan["trustDigest"] || record["contentDigest"] != plan["basis"]["candidateDigest"] {
        return Err("DEPENDENCY_STALE".into());
    }
    available_candidate(db, c, &record, package.as_deref())?;
    Ok((
        plan,
        crate::parse_strict(&package.ok_or("EVIDENCE_REQUIRED")?)?,
    ))
}

fn engine_basis(db: &Connection, c: &Context, binding: &str, plan: &Value) -> Result<()> {
    check_engine_basis(db, c, binding, &plan["lock"]["hostedBasis"])
}

pub(super) fn check_engine_basis(
    db: &Connection,
    c: &Context,
    binding: &str,
    locked: &Value,
) -> Result<()> {
    let engine = crate::hetero::recheck(db, c, binding)?.ok_or("QUALIFICATION_REQUIRED")?;
    let selection = runtime_state::hosted_binding::lookup(db, c, binding)?
        .ok_or("CAPABILITY_MAPPING_REQUIRED")?;
    let selection = serde_json::to_value(selection).map_err(|error| error.to_string())?;
    if engine["engineNamespace"] != "openjiuwen/python"
        || locked["engineDigest"] != digest(&engine)?
        || locked["selectionDigest"] != digest(&selection)?
    {
        return Err("EVALUATION_BASIS_MISMATCH".into());
    }
    Ok(())
}

pub(super) fn context_current(
    db: &Connection,
    c: &Context,
    work_id: &str,
    manifest: &str,
) -> Result<()> {
    let body:Vec<u8> = db.query_row("SELECT m.body FROM runtime_contexts m JOIN work_items w
        ON w.tenant_id=m.tenant_id AND w.domain_id=m.domain_id AND w.work_id=m.work_id AND w.contract_revision=m.contract_revision
        WHERE m.tenant_id=?1 AND m.domain_id=?2 AND m.manifest_id=?3 AND m.work_id=?4",
        params![c.tenant,c.domain,manifest,work_id],|row|row.get(0)).optional().map_err(sql)?.ok_or("CONTEXT_STALE")?;
    let body = crate::parse_strict(&body)?;
    if text(&body, "expiry")? <= c.now.as_str()
        || body["entries"]
            .as_array()
            .is_none_or(|entries| !entries.is_empty())
    {
        return Err("CONTEXT_STALE".into());
    }
    context_s3::require_current(db, c, work_id, &body)
}

pub(super) fn current_input(
    db: &Connection,
    c: &Context,
    work_id: &str,
    p: &Value,
) -> Result<(String, Value)> {
    let original = crate::risk_s1::adapter_step(
        db,
        c,
        work_id,
        text(p, "round")?,
        text(p, "ordinal")?,
        "MODEL",
        true,
    )?;
    if p["dispatch"] != original.dispatch {
        return Err("EVALUATION_BASIS_MISMATCH".into());
    }
    let scope =
        crate::standing_admission::work_scope(db, c, work_id)?.ok_or("COMBINATION_UNSUPPORTED")?;
    if scope.resource != "SUP-01/SKU-01" {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    let source = json!({"sourceRef":r(c,&scope.source),"sourceStreamRef":r(c,&scope.stream),"resourceRef":r(c,&scope.resource)});
    let scope = crate::standing_observation::Scope::parse(&source, c)?;
    let fact = crate::standing_observation::head(db, c, scope)?["current"].clone();
    let input = json!({"eventId":original.event,"sourceVersion":original.inventory_version.to_string(),"onHand":original.quantity.to_string()});
    if ["eventId", "sourceVersion", "onHand"]
        .iter()
        .any(|field| fact[field] != input[field])
    {
        return Err("DEPENDENCY_STALE".into());
    }
    Ok((digest(&input)?, fact))
}

pub(crate) fn render(fact: &Value, package: &Value, arm: &str) -> Result<String> {
    let policy = crate::parse_strict(POLICY)?;
    let mut task = text(&policy["baseline"], "literalPrefix")?.to_owned();
    task.push_str(std::str::from_utf8(&canonical(fact)?).map_err(|_| "INVALID_CONTRACT")?);
    if arm == "candidate" {
        let clauses = package["clauses"].as_array().ok_or("EVIDENCE_REQUIRED")?;
        for entry in policy["clauses"].as_array().ok_or("EVIDENCE_REQUIRED")? {
            if clauses.contains(&entry["id"]) {
                task.push('\n');
                task.push_str(text(entry, "instruction")?);
            }
        }
    }
    Ok(task)
}

pub(super) fn bind(
    db: &Connection,
    c: &Context,
    work_id: &str,
    p: &Value,
    roles: &Roles,
) -> Result<Value> {
    authority::write_work(db, c, work_id, "asset.trial.bind")?;
    let (state, _, terms) = work(db, c, work_id)?;
    if state != "ACCEPTED"
        || terms["purpose"] != ORIGIN_PURPOSE
        || terms["ownerRef"] != r(c, &c.principal)
    {
        return Err("DENIED".into());
    }
    let plan_id = id(p, "evaluationPlanRef")?;
    let (plan, package) = current_plan(db, c, plan_id, roles)?;
    let binding = id(p, "bindingRef")?;
    let (bound, _, state, desired, _, _, _) = crate::actions::binding(db, c, binding)?;
    if bound != work_id || state != "ACTIVE" || desired != "RUN" {
        return Err("DENIED".into());
    }
    engine_basis(db, c, binding, &plan)?;
    context_current(db, c, work_id, id(p, "contextManifestRef")?)?;
    let (input_digest, fact) = current_input(db, c, work_id, p)?;
    let holdout = plan["lock"]["split"]["holdout"]
        .as_array()
        .ok_or("EVIDENCE_REQUIRED")?;
    if !holdout
        .iter()
        .any(|row| row["caseDigest"] == p["caseDigest"] && row["inputDigest"] == input_digest)
    {
        return Err("EVALUATION_BASIS_MISMATCH".into());
    }
    let prior: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM runtime_launches l JOIN run_bindings b
        USING(tenant_id,domain_id,binding_id) WHERE b.tenant_id=?1 AND b.domain_id=?2 AND b.work_id=?3)",
        params![c.tenant,c.domain,work_id],|row|row.get(0)).map_err(sql)?;
    if prior {
        return Err("RECONCILIATION_REQUIRED".into());
    }
    let arm = text(p, "arm")?;
    let prompt = render(&fact, &package, arm)?;
    let asset = if arm == "base" {
        r(c, BASE)
    } else {
        plan["basis"]["versionRef"].clone()
    };
    let content = &plan["basis"][if arm == "base" {
        "baseDigest"
    } else {
        "candidateDigest"
    }];
    let asset_set = digest(
        &json!([{"kind":"PROMPT","interfaceVersion":INTERFACE,"versionRef":asset,"contentDigest":content},"NONE"]),
    )?;
    let mut record = p.clone();
    record["task"] = json!(prompt);
    record["sourceDigest"] = json!(digest(&fact)?);
    record["assetSetDigest"] = json!(asset_set);
    let adoption = object_id("prompt-trial", &[work_id]);
    db.execute(
        "INSERT INTO prompt_trial_adoptions VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![
            c.tenant,
            c.domain,
            work_id,
            plan_id,
            text(p, "caseDigest")?,
            arm,
            binding,
            text(p, "dispatch")?,
            input_digest,
            canonical(&record)?
        ],
    )
    .map_err(sql)?;
    // Only the authorized Work owner receives the task; the control outbox receives digests.
    Ok(
        json!({"adoptionRef":r(c,&adoption),"assetSetDigest":asset_set,"versionRef":asset,
            "promptDigest":hash_bytes(prompt.as_bytes()),"task":prompt,"created":true}),
    )
}

pub(crate) fn guard_model(
    db: &Connection,
    c: &Context,
    binding: &str,
    args: &Value,
    roles: &Roles,
) -> Result<Option<String>> {
    if args.get("request").is_none() || args["kind"] != "MODEL" {
        return Ok(None);
    }
    let work_id = crate::actions::binding(db, c, binding)?.0;
    let row: Option<(String, String, Vec<u8>)> = db
        .query_row(
            "SELECT plan_id,binding_id,body FROM prompt_trial_adoptions
        WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",
            params![c.tenant, c.domain, work_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(sql)?;
    let Some((plan_id, original_binding, body)) = row else {
        return Ok(None);
    };
    runtime_state::current(db, c, "asset.trial.consume")?;
    let record = crate::parse_strict(&body)?;
    if original_binding != binding
        || ["dispatch", "round", "ordinal"]
            .iter()
            .any(|field| args[field] != record[field])
    {
        return Err("EVALUATION_BASIS_MISMATCH".into());
    }
    let request = &args["request"];
    if request["contextManifestRef"] != record["contextManifestRef"] {
        return Err("CONTEXT_STALE".into());
    }
    let (plan, _) = current_plan(db, c, &plan_id, roles)?;
    engine_basis(db, c, binding, &plan)?;
    context_current(db, c, &work_id, id(&record, "contextManifestRef")?)?;
    let (_, fact) = current_input(db, c, &work_id, &record)?;
    if digest(&fact)? != record["sourceDigest"] {
        return Err("DEPENDENCY_STALE".into());
    }
    require_task(request, &record["task"])?;
    Ok(Some(work_id))
}

pub(crate) fn require_task(request: &Value, expected: &Value) -> Result<()> {
    let messages = request["messages"].as_array().ok_or("INVALID_CONTRACT")?;
    let mut user = messages.iter().filter(|message| message["role"] == "user");
    if !user
        .next()
        .is_some_and(|message| message["content"] == *expected)
        || user.next().is_some()
        || messages
            .iter()
            .any(|message| !matches!(message["role"].as_str(), Some("user" | "system")))
    {
        return Err("PROMPT_ADOPTION_MISMATCH".into());
    }
    Ok(())
}

pub(crate) fn reject_alternate_model(db: &Connection, c: &Context, cmd: &Value) -> Result<()> {
    if cmd["payload"]["operation"] == "TakeRisk" && db.query_row(
        "SELECT EXISTS(SELECT 1 FROM prompt_trial_adoptions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3
         UNION ALL SELECT 1 FROM prompt_release_work WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3)",
        params![c.tenant,c.domain,id(cmd,"targetRef")?], |row|row.get::<_,bool>(0),
    ).map_err(sql)? {
        return Err("COMBINATION_UNSUPPORTED".into());
    }
    Ok(())
}

pub(crate) fn record_model(
    db: &Connection,
    c: &Context,
    work_id: &str,
    args: &Value,
    result: &Value,
) -> Result<()> {
    if result["sendAllowed"] == true {
        db.execute(
            "INSERT INTO prompt_trial_model_calls VALUES(?1,?2,?3,?4,?5)",
            params![
                c.tenant,
                c.domain,
                work_id,
                id(result, "operationRef")?,
                digest(&args["request"])?
            ],
        )
        .map_err(sql)?;
    }
    Ok(())
}

fn arm_evidence(
    db: &Connection,
    c: &Context,
    plan_id: &str,
    case_digest: &str,
    arm: &str,
) -> Result<Value> {
    let (work_id,binding,dispatch,op,request_digest,request,result): (String,String,String,String,String,Vec<u8>,Vec<u8>) = db.query_row(
        "SELECT a.work_id,a.binding_id,a.dispatch_id,o.operation_id,o.request_digest,n.request_body,n.result_body
        FROM prompt_trial_adoptions a JOIN prompt_trial_model_calls o USING(tenant_id,domain_id,work_id)
        JOIN runtime_native_operations n USING(tenant_id,domain_id,operation_id)
        WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.plan_id=?3 AND a.case_digest=?4 AND a.arm=?5 AND n.state='DONE'",
        params![c.tenant,c.domain,plan_id,case_digest,arm],|row|
            Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?,row.get(6)?)),
    ).optional().map_err(sql)?.ok_or("EVIDENCE_REQUIRED")?;
    if hash_bytes(&request) != request_digest || work(db, c, &work_id)?.0 != "CLOSED" {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let acceptance = crate::risk_s1::acceptance_ref(db, c, &work_id)?.ok_or("EVIDENCE_REQUIRED")?;
    let (charged,outstanding): (i64,i64) = db.query_row("SELECT charged,outstanding FROM allocations
        WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND dimension='MODEL' AND unit='TEST_UNITS' AND parent_id IS NULL",
        params![c.tenant,c.domain,work_id],|row|Ok((row.get(0)?,row.get(1)?))).map_err(sql)?;
    let model_completion:bool = db.query_row("SELECT EXISTS(SELECT 1 FROM facts WHERE tenant_id=?1 AND domain_id=?2
        AND principal='risk-runner' AND json_extract(body,'$.command.targetRef.objectId')=?3
        AND json_extract(body,'$.command.payloadType')='RiskReview' AND json_extract(body,'$.command.payload.operation')='Complete'
        AND json_extract(body,'$.command.payload.dispatch')=?4 AND json_extract(body,'$.command.payload.evidence')=?5
        AND json_extract(body,'$.result.result.status')='ORIGINAL_RESOLVED')",
        params![c.tenant,c.domain,work_id,dispatch,hash_bytes(&result)],|row|row.get(0)).map_err(sql)?;
    if outstanding != 0 || charged != 4 || !model_completion {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let response = crate::parse_strict(&result)?;
    let report = crate::parse_strict(text(&response, "content")?.as_bytes())?;
    let verdict_ref: String = db.query_row("SELECT json_extract(CAST(body AS TEXT),'$.command.payload.evidence') FROM facts
         WHERE tenant_id=?1 AND domain_id=?2 AND principal='risk-reviewer'
          AND json_extract(CAST(body AS TEXT),'$.command.targetRef.objectId')=?3
          AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='RiskReview'
          AND json_extract(CAST(body AS TEXT),'$.command.payload.operation')='Verify'
          AND json_extract(CAST(body AS TEXT),'$.command.payload.reportDigest')=?4
          AND json_extract(CAST(body AS TEXT),'$.result.result.verdict')='Pass' ORDER BY commit_seq DESC LIMIT 1",
        params![c.tenant,c.domain,work_id,digest(&report)?],|row|row.get(0),
    ).optional().map_err(sql)?.ok_or("EVIDENCE_REQUIRED")?;
    let basis = json!({"workRef":r(c,&work_id),"bindingRef":r(c,&binding),"dispatch":dispatch,"operationRef":r(c,&op),
        "requestDigest":request_digest,"resultDigest":hash_bytes(&result),"reviewEvidence":verdict_ref,
        "acceptanceRef":r(c,&acceptance),"charged":charged.to_string()});
    Ok(
        json!({"outcome":"QUALIFIED","traceDigest":digest(&basis)?,"guardPassed":true,
        "costLower":charged.to_string(),"costUpper":charged.to_string()}),
    )
}

pub(super) fn verify_pair(db: &Connection, c: &Context, plan_id: &str, p: &Value) -> Result<()> {
    for arm in ARMS {
        if p[arm] != arm_evidence(db, c, plan_id, text(p, "caseDigest")?, arm)? {
            return Err("EVALUATION_BASIS_MISMATCH".into());
        }
    }
    Ok(())
}

pub(crate) fn evidence(db: &Connection, c: &Context, args: &Value) -> Result<Value> {
    runtime_state::current(db, c, "asset.evaluate")?;
    if !exact(args, &["evaluationPlanRef", "caseDigest"]) || !reference(&args["evaluationPlanRef"])
    {
        return Err("INVALID_CONTRACT".into());
    }
    let plan = id(args, "evaluationPlanRef")?;
    if args["evaluationPlanRef"] != r(c, plan) {
        return Err("NOT_VISIBLE".into());
    }
    let (_, basis) = load_plan(db, c, plan)?;
    if basis["ownerRef"] != r(c, &c.principal) {
        return Err("NOT_VISIBLE".into());
    }
    let case = text(args, "caseDigest")?;
    Ok(
        json!({"caseDigest":case,"base":arm_evidence(db,c,plan,case,"base")?,
        "candidate":arm_evidence(db,c,plan,case,"candidate")?}),
    )
}
