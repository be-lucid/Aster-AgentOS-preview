//! Work plan positions for the bounded hosted-native operation contracts.
use super::{Result, current, original_native_result, serving_binding};
use crate::{VerifiedContext as Context, protocol::{canonical, hash_bytes, quantity, typed_digest}, work::{id, r, sql, text}};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

pub(crate) fn install(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS work_native_positions (
            tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,work_id TEXT NOT NULL,
            step_id TEXT NOT NULL,goal_revision INTEGER NOT NULL,ordinal INTEGER NOT NULL,
            occurrence_id TEXT NOT NULL,kind TEXT NOT NULL,request_digest TEXT NOT NULL,
            operation_id TEXT,approval_binding TEXT NOT NULL,approval_id TEXT NOT NULL,
            PRIMARY KEY(tenant_id,domain_id,work_id,step_id,ordinal),
            UNIQUE(tenant_id,domain_id,occurrence_id),
            UNIQUE(tenant_id,domain_id,approval_binding,approval_id),
            FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items,
            FOREIGN KEY(tenant_id,domain_id,operation_id) REFERENCES runtime_native_operations);
         CREATE TABLE IF NOT EXISTS work_native_proposals (
            tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,binding_id TEXT NOT NULL,
            proposal_id TEXT NOT NULL,occurrence_id TEXT NOT NULL,fingerprint TEXT NOT NULL,
            PRIMARY KEY(tenant_id,domain_id,binding_id,proposal_id),
            FOREIGN KEY(tenant_id,domain_id,occurrence_id) REFERENCES work_native_positions(tenant_id,domain_id,occurrence_id));
         CREATE TABLE IF NOT EXISTS risk_native_steps (
            tenant_id TEXT NOT NULL,domain_id TEXT NOT NULL,work_id TEXT NOT NULL,
            dispatch_id TEXT NOT NULL,operation_id TEXT NOT NULL,source_fact BLOB NOT NULL,
            PRIMARY KEY(tenant_id,domain_id,work_id,dispatch_id), UNIQUE(tenant_id,domain_id,operation_id),
            FOREIGN KEY(tenant_id,domain_id,operation_id) REFERENCES runtime_native_operations);
         CREATE TABLE IF NOT EXISTS occurrence_cursor_key (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1), secret TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS work_native_dynamic_approvals (
             tenant_id TEXT NOT NULL, domain_id TEXT NOT NULL, work_id TEXT NOT NULL,
             step_id TEXT NOT NULL, goal_revision INTEGER NOT NULL, expected_head INTEGER NOT NULL,
             approval_id TEXT NOT NULL, kind TEXT NOT NULL, request_digest TEXT NOT NULL,
             PRIMARY KEY(tenant_id,domain_id,work_id,approval_id),
             UNIQUE(tenant_id,domain_id,work_id,step_id,expected_head),
             FOREIGN KEY(tenant_id,domain_id,work_id) REFERENCES work_items);
         INSERT OR IGNORE INTO occurrence_cursor_key VALUES(1, lower(hex(randomblob(32))));"
    ).map_err(sql)?;
    super::standing_model_result::install(db)
}

fn identifier(value: &str) -> Result<&str> {
    if !value.is_empty() && value.len() <= 128 && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._:".contains(&b)) {
        Ok(value)
    } else {
        Err("INVALID_CONTRACT".into())
    }
}

fn kind_contract(kind: &str) -> Result<String> {
    match kind {
        "READ" | "SEARCH" | "MODEL" => Ok(format!("native.{}.1", kind.to_ascii_lowercase())),
        _ => Err("INVALID_CONTRACT".into()),
    }
}

pub(crate) fn read_work(db: &Connection, c: &Context, binding: &str, permission: &str) -> Result<String> {
    current(db, c, permission)?;
    if !c.active_principals.contains(&c.principal) { return Err("NOT_VISIBLE".into()); }
    let work = crate::actions::binding(db, c, binding)?.0;
    crate::authority::write_work(db, c, &work, permission).map_err(|_| "NOT_VISIBLE")?;
    Ok(work)
}

fn plan_step(db: &Connection, c: &Context, work: &str, step: &str, kind: &str, expected: &str) -> Result<i64> {
    let current: Option<(i64, Vec<u8>)> = db.query_row(
        "SELECT revision,body FROM plan_state WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3
         ORDER BY revision DESC LIMIT 1", params![c.tenant,c.domain,work], |row| Ok((row.get(0)?,row.get(1)?)),
    ).optional().map_err(sql)?;
    let (revision, body) = current.ok_or("WORK_STEP_REQUIRED")?;
    if revision != quantity(expected)? {
        return Err("VERSION_CONFLICT".into());
    }
    let plan: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    let contract = r(c, &kind_contract(kind)?);
    let (_, _, work_contract) = crate::work::work(db,c,work)?;
    if !plan["steps"].as_array().ok_or("INVALID_CONTRACT")?.iter().any(|entry|
        entry["stepId"] == step && entry["operationContractRef"] == contract && entry["purpose"] == work_contract["purpose"])
        || plan["dependencies"].as_array().ok_or("INVALID_CONTRACT")?.iter().any(|edge| edge["toStepId"] == step)
    {
        return Err("WORK_STEP_REQUIRED".into());
    }
    Ok(revision)
}

fn request_digest(kind: &str, request: &Value) -> Result<String> {
    let mut params = request.clone();
    let fields = params.as_object_mut().ok_or("INVALID_CONTRACT")?;
    let (required,optional): (&[&str],&[&str]) = match kind {
        "READ" => (&["documentId","artifacts"],&[]),
        "SEARCH" => (&["query","artifacts"],&[]),
        "MODEL" => (&["messages","tools","artifacts","modelRef","maxOutputTokens","contextManifestRef"],&["providerProfile"]),
        _ => return Err("INVALID_CONTRACT".into()),
    };
    if required.iter().any(|key|!fields.contains_key(*key))
        || fields.keys().any(|key|!required.contains(&key.as_str()) && !optional.contains(&key.as_str()))
        || !fields["artifacts"].is_array()
        || (kind=="READ" && !fields["documentId"].is_string())
        || (kind=="SEARCH" && !fields["query"].is_string())
        || (kind=="MODEL" && (!fields["messages"].is_array() || !fields["tools"].is_array()))
    { return Err("INVALID_CONTRACT".into()); }
    // The authorized projection is rechecked against B on each admission.
    // Its per-Run manifest reference is transport provenance.
    fields.remove("contextManifestRef");
    Ok(hash_bytes(&canonical(&json!({"kind":kind,"parameters":params}))?))
}

pub(crate) fn requires_stable(db: &Connection, c: &Context, work: &str) -> Result<bool> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM work_native_positions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3)",
                 params![c.tenant,c.domain,work], |row| row.get(0)).map_err(sql)
}

fn head(db: &Connection, c: &Context, work: &str, step: &str) -> Result<i64> {
    db.query_row("SELECT coalesce(max(ordinal)+1,0) FROM work_native_positions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND step_id=?4",
                 params![c.tenant,c.domain,work,step], |row| row.get(0)).map_err(sql)
}

pub(crate) fn preallocate(db: &Connection, c: &Context, b: &str, args: &Value) -> Result<Value> {
    current(db,c,"native.occurrence.approve")?;
    let work = serving_binding(db,c,b)?;
    crate::authority::write_work(db,c,&work,"native.occurrence.approve")?;
    let step = identifier(text(args,"step")?)?;
    let approval = identifier(text(args,"approval")?)?;
    let kind = text(args,"kind")?;
    let revision = plan_step(db,c,&work,step,kind,text(args,"goalRevision")?)?;
    let fingerprint = request_digest(kind,&args["request"])?;
    let expected = text(args,"expectedOccurrenceHeadRevision")?;
    match args.get("admission").map(Value::as_str) {
        Some(Some("DYNAMIC")) => return approve_dynamic(db,c,&work,step,revision,kind,&fingerprint,approval,expected),
        Some(_) => return Err("INVALID_CONTRACT".into()),
        None => (),
    }
    let old: Option<(String,String,String,i64,String,i64)> = db.query_row(
        "SELECT occurrence_id,kind,request_digest,goal_revision,step_id,ordinal FROM work_native_positions
         WHERE tenant_id=?1 AND domain_id=?2 AND approval_binding=?3 AND approval_id=?4",
        params![c.tenant,c.domain,b,format!("preallocated:{approval}")], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?)),
    ).optional().map_err(sql)?;
    if let Some((occurrence,old_kind,old_fp,old_rev,old_step,ordinal)) = old {
        if old_kind != kind || old_fp != fingerprint || old_rev != revision || old_step != step {
            return Err("IDEMPOTENCY_CONFLICT".into());
        }
        return Ok(json!({"logicalOccurrenceRef":r(c,&occurrence),"occurrenceHeadRevision":(ordinal+1).to_string(),"sendAllowed":false}));
    }
    allocate(db,c,b,&work,step,revision,kind,&fingerprint,&format!("preallocated:{approval}"),
              expected,false)
}

fn approve_dynamic(db: &Connection, c: &Context, work: &str, step: &str, revision: i64,
                   kind: &str, fingerprint: &str, approval: &str, expected: &str) -> Result<Value> {
    let requested = quantity(expected)?;
    if requested == 0 { return Err("DYNAMIC_APPROVAL_REQUIRES_PRIOR_POSITION".into()); }
    let prior: Option<(String,i64,i64,String,String)> = db.query_row(
        "SELECT step_id,goal_revision,expected_head,kind,request_digest FROM work_native_dynamic_approvals
         WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND approval_id=?4",
        params![c.tenant,c.domain,work,approval], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?)),
    ).optional().map_err(sql)?;
    if let Some((old_step,old_revision,old_head,old_kind,old_fp)) = prior {
        if (old_step.as_str(),old_revision,old_head,old_kind.as_str(),old_fp.as_str()) !=
           (step,revision,requested,kind,fingerprint) { return Err("IDEMPOTENCY_CONFLICT".into()); }
    } else {
        if head(db,c,work,step)? != requested { return Err("VERSION_CONFLICT".into()); }
        let written = db.execute("INSERT INTO work_native_dynamic_approvals VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)
            ON CONFLICT(tenant_id,domain_id,work_id,step_id,expected_head) DO NOTHING",
            params![c.tenant,c.domain,work,step,revision,requested,approval,kind,fingerprint]).map_err(sql)?;
        if written == 0 { return Err("VERSION_CONFLICT".into()); }
    }
    Ok(json!({"approvalRef":r(c,approval),"expectedOccurrenceHeadRevision":expected,"sendAllowed":false}))
}

fn allocate(db: &Connection, c: &Context, b: &str, work: &str, step: &str, revision: i64,
            kind: &str, fingerprint: &str, approval: &str, expected: &str, dynamic: bool) -> Result<Value> {
    let ordinal = head(db,c,work,step)?;
    if ordinal != quantity(expected)? { return Err("VERSION_CONFLICT".into()); }
    if ordinal >= 1024 { return Err("CAPACITY_EXCEEDED".into()); }
    let approved: Option<String> = if dynamic {
        db.query_row("SELECT approval_id FROM work_native_dynamic_approvals WHERE tenant_id=?1 AND domain_id=?2
            AND work_id=?3 AND step_id=?4 AND goal_revision=?5 AND expected_head=?6 AND kind=?7 AND request_digest=?8",
            params![c.tenant,c.domain,work,step,revision,ordinal,kind,fingerprint], |row| row.get(0)).optional().map_err(sql)?
    } else { None };
    let ambiguous: bool = db.query_row(
        "SELECT EXISTS(
           SELECT 1 FROM runtime_native_operations n JOIN run_bindings b USING(tenant_id,domain_id,binding_id)
           WHERE n.tenant_id=?1 AND n.domain_id=?2 AND b.work_id=?3
              AND NOT EXISTS(SELECT 1 FROM work_native_positions p WHERE p.tenant_id=n.tenant_id
                 AND p.domain_id=n.domain_id AND p.operation_id=n.operation_id)
           UNION ALL
           SELECT 1 FROM work_native_positions p LEFT JOIN runtime_native_operations n
               USING(tenant_id,domain_id,operation_id)
           WHERE p.tenant_id=?1 AND p.domain_id=?2 AND p.work_id=?3
               AND (n.state IN ('STARTED','UNKNOWN')
                    OR (?5 AND p.step_id=?4 AND (NOT ?6 OR coalesce(n.state,'PREALLOCATED')<>'DONE')))
           UNION ALL
           SELECT 1 FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3
              AND plan_step=?4 AND effect_knowledge IN ('POSSIBLE','PARTIAL','DISPUTED'))",
         params![c.tenant,c.domain,work,step,dynamic,approved.is_some()], |row| row.get(0)).map_err(sql)?;
    if ambiguous { return Err("RECONCILIATION_REQUIRED".into()); }
    let digest = typed_digest("OPERATION_OCCURRENCE", &json!({"tenantId":c.tenant,"authorityDomain":c.domain,
        "workRef":r(c,work),"goalRef":r(c,step),"goalRevision":revision.to_string(),"operationOrdinal":ordinal.to_string()}))?;
    let occurrence = format!("occurrence:{}",text(&digest,"hex")?);
    let approval = approved.map(|id| format!("dynamic-approval:{id}")).unwrap_or_else(||approval.to_owned());
    db.execute("INSERT INTO work_native_positions VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,NULL,?10,?11)",
               params![c.tenant,c.domain,work,step,revision,ordinal,occurrence,kind,fingerprint,b,approval]).map_err(sql)?;
    Ok(json!({"logicalOccurrenceRef":r(c,&occurrence),"occurrenceHeadRevision":(ordinal+1).to_string(),"sendAllowed":false}))
}

pub(crate) fn reconcile(db: &Connection,c: &Context,b: &str,args: &Value) -> Result<Value> {
    let work = read_work(db,c,b,"native.occurrence.reconcile")?;
    let step=identifier(text(args,"step")?)?;
    let head=head(db,c,&work,step)?;
    let contract:i64=db.query_row("SELECT contract_revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",
        params![c.tenant,c.domain,work],|row|row.get(0)).map_err(sql)?;
    let secret:String=db.query_row("SELECT secret FROM occurrence_cursor_key WHERE singleton=1",[],|row|row.get(0)).map_err(sql)?;
    let page_token = |last:i64| -> Result<String> {
        let scope = json!({"secret":secret,"tenant":c.tenant,"domain":c.domain,"binding":b,"work":work,"step":step,"head":head.to_string(),"after":last.to_string(),
            "client":c.logical_client,"principal":c.principal,"contractRevision":contract.to_string()});
        Ok(format!("{last}.{}",hash_bytes(&canonical(&scope)?)))
    };
    let expected=args.get("expectedOccurrenceHeadRevision").map(|value|value.as_str().ok_or("INVALID_CURSOR")).transpose()?;
    if let Some(expected)=expected {
        if quantity(expected)? != head { return Err("VERSION_CONFLICT".into()); }
    }
    let after = if let Some(cursor)=args.get("cursor") {
        let cursor=cursor.as_str().ok_or("INVALID_CURSOR")?;
        let (last,_)=cursor.split_once('.').ok_or("INVALID_CURSOR")?;
        let last=quantity(last)?;
        if expected.is_none() || last>=head || page_token(last)?!=cursor { return Err("INVALID_CURSOR".into()); }
        last
    } else {-1};
    let mut query = db.prepare(
        "SELECT p.occurrence_id,p.goal_revision,p.ordinal,p.kind,coalesce(n.state,'PREALLOCATED')
         FROM work_native_positions p LEFT JOIN runtime_native_operations n USING(tenant_id,domain_id,operation_id)
         WHERE p.tenant_id=?1 AND p.domain_id=?2 AND p.work_id=?3 AND p.step_id=?4 AND p.ordinal>?5
         ORDER BY p.ordinal LIMIT 129"
    ).map_err(sql)?;
    let mut positions = query.query_map(params![c.tenant,c.domain,work,step,after], |row| {
        Ok(json!({"logicalOccurrenceRef":r(c,&row.get::<_,String>(0)?),"goalRevision":row.get::<_,i64>(1)?.to_string(),
                  "operationOrdinal":row.get::<_,i64>(2)?.to_string(),"kind":row.get::<_,String>(3)?,"state":row.get::<_,String>(4)?}))
    }).map_err(sql)?.collect::<std::result::Result<Vec<_>,_>>().map_err(sql)?;
    let next=if positions.len()>128 {
        positions.pop();
        Some(page_token(quantity(text(positions.last().ok_or("INVALID_CURSOR")?,"operationOrdinal")?)?)?)
    } else {None};
    let mut result=json!({"positions":positions,"occurrenceHeadRevision":head.to_string(),"complete":next.is_none()});
    if let Some(next)=next { result["cursor"]=json!(next); }
    Ok(result)
}

pub(crate) fn propose(db: &Connection,c: &Context,b: &str,args: &Value) -> Result<Value> {
    let work = read_work(db,c,b,"native.admit")?;
    if super::hosted_binding::enabled(db,c,&work)? && crate::risk_s1::is_adapter_work(db,c,&work)? {
        return Err("RISK_ORIGINAL_STEP_REQUIRED".into());
    }
    let step = identifier(text(args,"step")?)?;
    let kind = text(args,"kind")?;
    let proposal = identifier(text(args,"proposal")?)?;
    let revision = quantity(text(args,"goalRevision")?)?;
    if args.get("originalOccurrenceRef").is_none() && args.get("expectedOccurrenceHeadRevision").is_none() {
        return Err("RECONCILIATION_REQUIRED".into());
    }
    let request = &args["request"];
    let request_fp = request_digest(kind,request)?;
    let original = args.get("originalOccurrenceRef").map(|v| {
        let name = text(v,"objectId")?;
        if *v != r(c,name) { return Err("NOT_VISIBLE".to_owned()); }
        Ok(name)
    }).transpose()?;
    let proposal_fp = hash_bytes(&canonical(&json!({"step":step,"kind":kind,"revision":revision.to_string(),
        "requestDigest":request_fp,"originalOccurrenceRef":original,"expectedOccurrenceHeadRevision":args.get("expectedOccurrenceHeadRevision")}))?);
    let old: Option<(String,String)> = db.query_row(
        "SELECT occurrence_id,fingerprint FROM work_native_proposals WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3 AND proposal_id=?4",
        params![c.tenant,c.domain,b,proposal], |row| Ok((row.get(0)?,row.get(1)?)),
    ).optional().map_err(sql)?;
    let occurrence = match (old,original) {
        (Some((occurrence,fp)),_) if fp==proposal_fp => occurrence,
        (Some(_),_) => return Err("IDEMPOTENCY_CONFLICT".into()),
        (None,Some(occurrence)) => occurrence.to_owned(),
        (None,None) => {
            serving_binding(db,c,b)?;
            plan_step(db,c,&work,step,kind,text(args,"goalRevision")?)?;
            let result = allocate(db,c,b,&work,step,revision,kind,&request_fp,&format!("dynamic:{proposal}"),
                                  text(args,"expectedOccurrenceHeadRevision")?,true)?;
            id(&result,"logicalOccurrenceRef")?.to_owned()
        }
    };
    let row: Option<(i64,String,String,Option<String>)> = db.query_row(
        "SELECT goal_revision,kind,request_digest,operation_id FROM work_native_positions
         WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND step_id=?4 AND occurrence_id=?5",
        params![c.tenant,c.domain,work,step,occurrence], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
    ).optional().map_err(sql)?;
    let (stored_rev,stored_kind,stored_fp,operation) = row.ok_or("NOT_VISIBLE")?;
    if stored_rev!=revision || stored_kind!=kind || stored_fp!=request_fp { return Err("IDEMPOTENCY_CONFLICT".into()); }
    let mut result = if let Some(operation) = operation {
        read_operation(db,c,&work,&operation,false)?
    } else {
        plan_step(db,c,&work,step,kind,text(args,"goalRevision")?)?;
        let running:bool=db.query_row(
            "SELECT EXISTS(SELECT 1 FROM runtime_launches WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3 AND state='RUNNING')",
            params![c.tenant,c.domain,b],|row|row.get(0)).map_err(sql)?;
        if !running { return Err("ADAPTER_LAUNCH_NOT_RUNNING".into()); }
        let unresolved: bool=db.query_row(
            "SELECT EXISTS(SELECT 1 FROM work_native_positions p JOIN runtime_native_operations n USING(tenant_id,domain_id,operation_id)
              WHERE p.tenant_id=?1 AND p.domain_id=?2 AND p.work_id=?3 AND p.step_id=?4
                AND n.state IN ('STARTED','UNKNOWN')
              UNION ALL SELECT 1 FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3
                AND plan_step=?4 AND effect_knowledge IN ('POSSIBLE','PARTIAL','DISPUTED'))",
            params![c.tenant,c.domain,work,step], |row|row.get(0)
        ).map_err(sql)?;
        if unresolved { return Err("RECONCILIATION_REQUIRED".into()); }
        let result = super::native_admit_at(db,c,b,&occurrence,kind,request,Some(&occurrence))?;
        db.execute("UPDATE work_native_positions SET operation_id=?4 WHERE tenant_id=?1 AND domain_id=?2 AND occurrence_id=?3",
                   params![c.tenant,c.domain,occurrence,id(&result,"operationRef")?]).map_err(sql)?;
        result
    };
    db.execute("INSERT OR IGNORE INTO work_native_proposals VALUES(?1,?2,?3,?4,?5,?6)",
               params![c.tenant,c.domain,b,proposal,occurrence,proposal_fp]).map_err(sql)?;
    result["logicalOccurrenceRef"] = r(c,&occurrence);
    Ok(result)
}

fn read_operation(db: &Connection,c: &Context,work: &str,operation: &str, model_identity: bool) -> Result<Value> {
    let (binding, dispatch, fp, state): (String,String,String,String) = db.query_row(
        "SELECT n.binding_id,l.dispatch_id,n.fingerprint,n.state FROM runtime_native_operations n
         JOIN runtime_launches l USING(tenant_id,domain_id,binding_id)
         JOIN run_bindings b USING(tenant_id,domain_id,binding_id)
         WHERE n.tenant_id=?1 AND n.domain_id=?2 AND b.work_id=?3 AND n.operation_id=?4",
        params![c.tenant,c.domain,work,operation], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
    ).optional().map_err(sql)?.ok_or("NOT_VISIBLE")?;
    if state == "DONE" {
        original_native_result(db,c,&binding,&dispatch,operation,&fp)
    } else if model_identity {
        Ok(json!({"operationRef":r(c,operation),"bindingRef":r(c,&binding),"startDispatchId":dispatch,
            "fingerprint":fp,"state":state,"sendAllowed":false}))
    } else {
        Ok(json!({"operationRef":r(c,operation),"state":state,"sendAllowed":false}))
    }
}

pub(crate) fn risk_inventory(db: &Connection, c: &Context, b: &str, args: &Value,
    installation: &str, registrations: &[super::adapter_qualification::Registration]) -> Result<Value> {
    let w = read_work(db,c,b,"native.admit")?;
    let kind=match args.get("kind").and_then(Value::as_str) {None|Some("READ")=>"READ",Some("MODEL")=>"MODEL",_=>return Err("INVALID_CONTRACT".into())};
    let request = args.get("request");
    if request.is_some() {
        serving_binding(db,c,b)?;
        super::hosted_binding::guard(db,c,installation,b,registrations)?;
    }
    let round = identifier(text(args,"round")?)?;
    let ordinal = text(args,"ordinal")?;
    let position = quantity(ordinal)?;
    let original = crate::risk_s1::adapter_step(db,c,&w,round,ordinal,kind,false)?;
    if args["dispatch"] != original.dispatch { return Err("NOT_VISIBLE".into()); }
    if kind == "MODEL" && crate::inference_s4::risk_owned(db, c, &w, &original.dispatch)? {
        return Err("RECONCILIATION_REQUIRED".into());
    }
    let prior: Option<String> = db.query_row("SELECT operation_id FROM risk_native_steps
        WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND dispatch_id=?4",
        params![c.tenant,c.domain,w,original.dispatch], |row| row.get(0)).optional().map_err(sql)?;
    if let Some(op) = prior {
        if let Some(request) = request {
            let stored: Option<(String, Vec<u8>)> = db.query_row("SELECT binding_id,request_body FROM runtime_native_operations
                WHERE tenant_id=?1 AND domain_id=?2 AND operation_id=?3",params![c.tenant,c.domain,op],
                |row|Ok((row.get(0)?,row.get(1)?))).optional().map_err(sql)?;
            let Some((origin, body)) = stored else { return Err("NOT_VISIBLE".into()); };
            if origin != b { return Err("RECONCILIATION_REQUIRED".into()); }
            if body != canonical(request)? { return Err("IDEMPOTENCY_CONFLICT".into()); }
        }
        let mut outcome = read_operation(db,c,&w,&op,kind=="MODEL")?;
        outcome["logicalOccurrenceRef"] = r(c,&op);
        if kind == "MODEL" && let Some(identity) = super::standing_model_result::identity(db,c,&op)? {
            outcome["modelSourceRequest"] = identity;
        }
        return Ok(outcome);
    }
    let request = request.ok_or("NOT_VISIBLE")?;
    let selection=super::hosted_binding::lookup(db,c,b)?.ok_or("CAPABILITY_MAPPING_REQUIRED")?;
    super::hosted_binding::guard_request(db,c,b,kind,request)?;
    let (key,digest)=super::adapter_qualification::launch_proof(db,c,b)?.ok_or("ADAPTER_PROOF_REQUIRED")?;
    let operation_contract=kind_contract(kind)?;
    super::adapter_qualification::check(db,c,installation,b,(&key,&digest),registrations,Some(&operation_contract))?;
    let running:bool = db.query_row("SELECT EXISTS(SELECT 1 FROM runtime_launches WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3 AND state='RUNNING')",
        params![c.tenant,c.domain,b],|row|row.get(0)).map_err(sql)?;
    if !running { return Err("ADAPTER_LAUNCH_NOT_RUNNING".into()); }
    if selection.mapping.operation() != operation_contract || request.get("providerProfile").is_some() { return Err("CAPABILITY_MAPPING_SCOPE".into()); }
    let fingerprint=request_digest(kind,request)?;
    let current = crate::risk_s1::adapter_step(db,c,&w,round,ordinal,kind,true)?;
    let goal = format!("risk-round:{round}");
    let digest = typed_digest("OPERATION_OCCURRENCE", &json!({"tenantId":c.tenant,"authorityDomain":c.domain,
        "workRef":r(c,&w),"goalRef":r(c,&goal),"goalRevision":current.goal_revision.to_string(),"operationOrdinal":ordinal}))?;
    let occurrence = format!("occurrence:{}",text(&digest,"hex")?);
    let result = super::native_admit_with_risk_hold(db,c,b,&occurrence,kind,request,Some(&occurrence),kind=="MODEL")?;
    db.execute("INSERT INTO work_native_positions VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?7,?10,?11)",
        params![c.tenant,c.domain,w,goal,current.goal_revision,position,occurrence,kind,fingerprint,b,current.dispatch]).map_err(sql)?;
    let fact = json!({"event":current.event,"version":current.inventory_version.to_string(),"quantity":current.quantity.to_string()});
    db.execute("INSERT INTO risk_native_steps VALUES(?1,?2,?3,?4,?5,?6)",
        params![c.tenant,c.domain,w,current.dispatch,occurrence,canonical(&fact)?]).map_err(sql)?;
    let mut result = result;
    result["logicalOccurrenceRef"] = r(c,&occurrence);
    Ok(result)
}

pub(crate) fn guard_risk_finish(db: &Connection, c: &Context, op: &str, result: &Value) -> Result<()> {
    let target: Option<(String,Vec<u8>,Vec<u8>)> = db.query_row("SELECT n.kind,s.source_fact,n.request_body FROM risk_native_steps s
        JOIN runtime_native_operations n USING(tenant_id,domain_id,operation_id)
        WHERE s.tenant_id=?1 AND s.domain_id=?2 AND s.operation_id=?3", params![c.tenant,c.domain,op],
        |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?))).optional().map_err(sql)?;
    if let Some((kind,fact, request)) = target {
        if kind=="MODEL" {
            let report=crate::parse_strict(text(result,"content")?.as_bytes())?;
            let fact=crate::parse_strict(&fact)?;
            if result["tool_calls"].as_array().is_none_or(|calls|!calls.is_empty())
                || report["inventoryEvent"]!=fact["event"] || report["inventoryVersion"]!=fact["version"] {
                return Err("ORIGINAL_MODEL_EVIDENCE_MISMATCH".into());
            }
            return Ok(());
        }
        let request = crate::parse_strict(&request)?;
        if result["documentId"] != request["documentId"]
            || canonical(&crate::parse_strict(text(result,"content")?.as_bytes())?)? != fact
        { return Err("ORIGINAL_INVENTORY_EVIDENCE_MISMATCH".into()); }
    }
    Ok(())
}

pub(crate) fn guard_risk_complete(db: &Connection,c: &Context,w: &str,dispatch: &str,evidence: &str) -> Result<()> {
    let fact: Option<(String,Vec<u8>)> = db.query_row("SELECT n.kind,CASE WHEN n.kind='MODEL' THEN n.result_body ELSE s.source_fact END FROM risk_native_steps s
        JOIN runtime_native_operations n USING(tenant_id,domain_id,operation_id)
        WHERE s.tenant_id=?1 AND s.domain_id=?2 AND s.work_id=?3 AND s.dispatch_id=?4 AND n.state='DONE'",
        params![c.tenant,c.domain,w,dispatch], |row| Ok((row.get(0)?,row.get(1)?))).optional().map_err(sql)?;
    if fact.is_none_or(|(_,body)| hash_bytes(&body)!=evidence) { return Err("ORIGINAL_INVENTORY_EVIDENCE_REQUIRED".into()); }
    Ok(())
}

pub(crate) fn risk_hold_exists(db:&Connection,c:&Context,operation:&str)->Result<bool> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM risk_native_steps WHERE tenant_id=?1 AND domain_id=?2 AND operation_id=?3)",
        params![c.tenant,c.domain,operation],|row|row.get(0)).map_err(sql)
}

pub(crate) fn guard_risk_candidate(db:&Connection,c:&Context,w:&str,dispatch:&str,report:&Value)->Result<()> {
    let (binding,bytes):(String,Vec<u8>)=db.query_row("SELECT n.binding_id,n.result_body FROM risk_native_steps s
        JOIN runtime_native_operations n USING(tenant_id,domain_id,operation_id)
        WHERE s.tenant_id=?1 AND s.domain_id=?2 AND s.work_id=?3 AND s.dispatch_id=?4 AND n.kind='MODEL' AND n.state='DONE'",
        params![c.tenant,c.domain,w,dispatch],|row|Ok((row.get(0)?,row.get(1)?))).optional().map_err(sql)?.ok_or("EVIDENCE_REQUIRED")?;
    let active_binding=risk_candidate_binding(db,&c.tenant,&c.domain,w,&binding)?;
    let running:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM runtime_launches WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3 AND state='RUNNING')",
        params![c.tenant,c.domain,active_binding],|row|row.get(0)).map_err(sql)?;
    let mapping=super::hosted_binding::lookup(db,c,&active_binding)?.ok_or("DEPENDENCY_STALE")?;
    if !running || mapping.mapping.operation()!="native.model.1" {return Err("DEPENDENCY_STALE".into());}
    let (work_id,_,admission,desired,_,_,_)=crate::actions::binding(db,c,&active_binding)?;
    let mode=crate::reference_bridge::original_disposition_policy::mode(db,c)?;
    if work_id!=w || admission!="ACTIVE" || desired!="RUN" || mode!="SERVING" ||
        !crate::authority::allowed(db,c)? || crate::hetero::recheck(db,c,&active_binding)?.is_none() {
        return Err("DEPENDENCY_STALE".into());
    }
    if !(admission=="ACTIVE" && desired=="RUN") {
        let recovered = admission=="RETIRED" && desired=="STOP"
            && crate::standing_admission::managed_risk_grant(db,c,w,"risk-runner","risk.s1")?.is_some()
            && crate::requalification::serving_valid(db,c)?
            && db.query_row("SELECT EXISTS(SELECT 1 FROM runtime_launches l
                JOIN runtime_run_heads h USING(tenant_id,domain_id,binding_id)
                JOIN runtime_events e ON e.tenant_id=l.tenant_id AND e.domain_id=l.domain_id AND e.reference_id=l.dispatch_id
                WHERE l.tenant_id=?1 AND l.domain_id=?2 AND l.binding_id=?3 AND l.state='EXITED'
                AND h.observation='EXITED' AND h.slot_state='RELEASED' AND e.kind='STANDING_NATIVE_RECOVERY_EXIT')",
                params![c.tenant,c.domain,binding],|row|row.get::<_,bool>(0)).map_err(sql)?;
        if !recovered { return Err("DEPENDENCY_STALE".into()); }
    }
    let context_epoch:String=db.query_row("SELECT COALESCE(json_extract(CAST(m.body AS TEXT),'$.contextEpoch'),'0')
         FROM runtime_native_operations n JOIN runtime_contexts m ON m.tenant_id=n.tenant_id AND m.domain_id=n.domain_id
         AND m.manifest_id=json_extract(CAST(n.request_body AS TEXT),'$.contextManifestRef.objectId')
         JOIN risk_native_steps s ON s.tenant_id=n.tenant_id AND s.domain_id=n.domain_id AND s.operation_id=n.operation_id
         WHERE s.tenant_id=?1 AND s.domain_id=?2 AND s.work_id=?3 AND s.dispatch_id=?4",
         params![c.tenant,c.domain,w,dispatch],|row|row.get(0)).map_err(sql)?;
    if context_epoch!=crate::context_s3::epoch(db,c,w)?.to_string() {return Err("CONTEXT_REVOKED".into());}
    let recorded=crate::parse_strict(&bytes)?;
    if crate::parse_strict(text(&recorded,"content")?.as_bytes())?!=*report {return Err("ORIGINAL_MODEL_EVIDENCE_MISMATCH".into());}
    Ok(())
}

// A confirmed original keeps its original native operation and bill. Only a
// committed H09 chain can carry its interpretation to a currently active Run.
fn risk_candidate_binding(db:&Connection,tenant:&str,domain:&str,w:&str,original:&str)->Result<String> {
    let mut binding=original.to_owned();
    let mut visited=std::collections::HashSet::new();
    for _ in 0..16 {
        if !visited.insert(binding.clone()) {return Err("DEPENDENCY_STALE".into());}
        let state:Option<(String,String,String)>=db.query_row(
            "SELECT work_id,admission,desired_mode FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",
            params![tenant,domain,binding],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sql)?;
        let Some((work,admission,desired))=state else {return Err("DEPENDENCY_STALE".into());};
        if work!=w {return Err("DEPENDENCY_STALE".into());}
        if admission=="ACTIVE" && desired=="RUN" {return Ok(binding);}
        if admission!="RETIRED" || desired!="STOP" {return Err("DEPENDENCY_STALE".into());}
        binding=db.query_row("SELECT t.new_binding_id FROM continuation_targets t JOIN continuation_records r
            ON r.tenant_id=t.tenant_id AND r.domain_id=t.domain_id AND r.continuation_id=t.link_id
            WHERE t.tenant_id=?1 AND t.domain_id=?2 AND t.old_binding_id=?3 AND r.state='COMMITTED'",
            params![tenant,domain,binding],|r|r.get(0)).optional().map_err(sql)?.ok_or("DEPENDENCY_STALE")?;
    }
    Err("DEPENDENCY_STALE".into())
}

#[cfg(test)]
mod candidate_continuation_tests {
    use super::*;
    fn fixture()->Connection {
        let db=Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE run_bindings(tenant_id,domain_id,binding_id,work_id,admission,desired_mode);
            CREATE TABLE continuation_targets(tenant_id,domain_id,old_binding_id,new_binding_id,link_id);
            CREATE TABLE continuation_records(tenant_id,domain_id,continuation_id,state);
            INSERT INTO run_bindings VALUES('t','d','old','risk','RETIRED','STOP'),('t','d','new','risk','ACTIVE','RUN');
            INSERT INTO continuation_targets VALUES('t','d','old','new','c');
            INSERT INTO continuation_records VALUES('t','d','c','COMMITTED');").unwrap();
        db
    }
    #[test]
    fn only_committed_same_work_active_successor_interprets_original() {
        let db=fixture();
        assert_eq!(risk_candidate_binding(&db,"t","d","risk","old").unwrap(),"new");
        db.execute("UPDATE continuation_records SET state='PREPARED'",[]).unwrap();
        assert!(risk_candidate_binding(&db,"t","d","risk","old").is_err());
        db.execute("UPDATE continuation_records SET state='COMMITTED'",[]).unwrap();
        db.execute("UPDATE run_bindings SET work_id='other' WHERE binding_id='new'",[]).unwrap();
        assert!(risk_candidate_binding(&db,"t","d","risk","old").is_err());
    }
    #[test]
    fn retired_or_fenced_successor_and_cycles_do_not_restore_authority() {
        let db=fixture();
        for admission in ["FENCED","RETIRED"] {
            db.execute("UPDATE run_bindings SET admission=?1,desired_mode='STOP' WHERE binding_id='new'",[admission]).unwrap();
            assert!(risk_candidate_binding(&db,"t","d","risk","old").is_err());
        }
        db.execute("UPDATE continuation_targets SET new_binding_id='old'",[]).unwrap();
        assert!(risk_candidate_binding(&db,"t","d","risk","old").is_err());
        assert!(risk_candidate_binding(&db,"other","d","risk","old").is_err());
    }
}

pub(crate) fn original(db: &Connection,c: &Context,b: &str,occurrence: &str) -> Result<Value> {
    let work = read_work(db,c,b,"native.occurrence.reconcile")?;
    let operation: Option<String> = db.query_row(
        "SELECT operation_id FROM work_native_positions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND occurrence_id=?4",
        params![c.tenant,c.domain,work,occurrence], |row| row.get(0),
    ).optional().map_err(sql)?.ok_or("NOT_VISIBLE")?;
    let mut result = match operation {
        Some(op) => read_operation(db,c,&work,&op,false)?,
        None => json!({"state":"PREALLOCATED","sendAllowed":false}),
    };
    result["logicalOccurrenceRef"] = r(c,occurrence);
    Ok(result)
}
