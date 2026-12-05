use super::*;
fn input(db: &Connection, c: &VerifiedContext, id: &str) -> Result<(i64, String, Value)> {
    let(v,s,b,owner):(i64,String,Vec<u8>,String)=db.query_row("SELECT p.revision,p.state,p.body,i.source_principal FROM product_inputs p JOIN input_envelopes i USING(tenant_id,domain_id,input_id) WHERE p.tenant_id=?1 AND p.domain_id=?2 AND p.input_id=?3",params![c.tenant,c.domain,id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).map_err(sql)?;
    if owner != c.principal && !c.permissions.contains("input.read.all") {
        return Err("DENIED".into());
    }
    Ok((v, s, serde_json::from_slice(&b).map_err(|e| e.to_string())?))
}
fn route(
    db: &Connection,
    c: &VerifiedContext,
    i: &str,
    w: &str,
    basis: &Value,
    v: i64,
) -> Result<Value> {
    let (_, _, body) = input(db, c, i)?;
    let (state, _, contract) = read_work(db, c, w)?;
    if state != "ACCEPTED" {
        return Err("DENIED".into());
    }
    fresh(db, c, &body["bodyRef"], text(&contract, "purpose")?)?;
    let old:Option<String>=db.query_row("SELECT work_id FROM input_route_heads WHERE tenant_id=?1 AND domain_id=?2 AND input_id=?3",params![c.tenant,c.domain,i],|r|r.get(0)).optional().map_err(sql)?;
    if old.is_some() {
        return Err("VERSION_CONFLICT".into());
    }
    db.execute(
        "INSERT INTO input_routes VALUES(?1,?2,?3,?4,?5,?6)",
        params![c.tenant, c.domain, i, v + 1, w, canonical(basis)?],
    )
    .map_err(sql)?;
    db.execute(
        "INSERT INTO input_route_heads VALUES(?1,?2,?3,?4,?5)",
        params![c.tenant, c.domain, i, v + 1, w],
    )
    .map_err(sql)?;
    db.execute(
        "INSERT INTO work_inputs VALUES(?1,?2,?3,?4,?5,NULL)",
        params![c.tenant, c.domain, i, w, v + 1],
    )
    .map_err(sql)?;
    db.execute("UPDATE product_inputs SET revision=?4,state='ROUTED' WHERE tenant_id=?1 AND domain_id=?2 AND input_id=?3",params![c.tenant,c.domain,i,v+1]).map_err(sql)?;
    db.execute("UPDATE work_items SET revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,w]).map_err(sql)?;
    let reference = oid("route", &[i, &(v + 1).to_string()]);
    db.execute(
        "INSERT INTO product_route_refs VALUES(?1,?2,?3,?4,?5)",
        params![c.tenant, c.domain, reference, i, v + 1],
    )
    .map_err(sql)?;
    Ok(json!({"routeRef":r(c,&reference),"targetRevision":work(db,c,w)?.1.to_string()}))
}
pub(crate) fn adopt(db: &Connection, command: &Value, c: &VerifiedContext, w: &str) -> Result<()> {
    for reference in command["payload"]["inputRefs"]
        .as_array()
        .ok_or("INVALID_CONTRACT")?
    {
        let i = text(reference, "objectId")?;
        let (v, state, _) = input(db, c, i)?;
        if state == "ROUTED" {
            return Err("VERSION_CONFLICT".into());
        }
        route(
            db,
            c,
            i,
            w,
            &json!({"kind":"ACCEPT_WORK_EXPLICIT_INPUT","requestId":command["requestId"]}),
            v,
        )?;
    }
    Ok(())
}
pub(crate) fn execute(db: &Connection, cmd: &Value, c: &VerifiedContext) -> Result<Value> {
    let p = &cmd["payload"];
    match text(cmd, "payloadType")? {
        "CaptureInput" => {
            let purpose = c
                .artifact_witnesses
                .get(id(&p["bodyRef"], "ref")?)
                .and_then(|w| w["purpose"].as_str())
                .ok_or("EVIDENCE_REQUIRED")?;
            fresh(db, c, &p["bodyRef"], purpose)?;
            for a in p["attachmentRefs"].as_array().ok_or("INVALID_CONTRACT")? {
                fresh(db, c, a, purpose)?;
            }
            let i = oid(
                "input",
                &[text(p, "channelInstance")?, text(p, "sourceEventId")?],
            );
            let digest = hash_bytes(&canonical(p)?);
            let old:Option<(String,String)>=db.query_row("SELECT source_digest,source_principal FROM input_envelopes WHERE tenant_id=?1 AND domain_id=?2 AND input_id=?3",params![c.tenant,c.domain,i],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?;
            if let Some((old, owner)) = old {
                if old != digest || owner != c.principal {
                    return Err("DISPUTED".into());
                }
                return Ok(json!({"inputRef":r(c,&i),"routingState":input(db,c,&i)?.1}));
            }
            let seq: i64 = db
                .query_row(
                    "SELECT commit_seq+1 FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
                    params![c.tenant, c.domain],
                    |r| r.get(0),
                )
                .map_err(sql)?;
            let state = if p["candidateWorkRefs"]
                .as_array()
                .ok_or("INVALID_CONTRACT")?
                .len()
                > 1
            {
                "NEEDS_CLARIFICATION"
            } else {
                "UNROUTED"
            };
            db.execute(
                "INSERT INTO input_envelopes VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    c.tenant,
                    c.domain,
                    i,
                    text(p, "channelInstance")?,
                    text(p, "sourceEventId")?,
                    c.principal,
                    id(&p["bodyRef"], "ref")?,
                    digest,
                    seq
                ],
            )
            .map_err(sql)?;
            db.execute(
                "INSERT INTO product_inputs VALUES(?1,?2,?3,0,?4,?5)",
                params![c.tenant, c.domain, i, state, canonical(p)?],
            )
            .map_err(sql)?;
            Ok(json!({"inputRef":r(c,&i),"routingState":state}))
        }
        "RouteInput" => {
            if p.get("callbackBinding").is_some() {
                return Err("UNSUPPORTED".into());
            }
            let i = id(p, "inputRef")?;
            let (v, _, _) = input(db, c, i)?;
            revision(cmd, "input", i, v)?;
            let w = id(p, "targetWorkRef")?;
            revision(cmd, "work", w, read_work(db, c, w)?.1)?;
            route(db, c, i, w, p, v)
        }
        "CorrectRoute" => {
            let reference = id(p, "routeRef")?;
            let(i,rv):(String,i64)=db.query_row("SELECT input_id,revision FROM product_route_refs WHERE tenant_id=?1 AND domain_id=?2 AND reference_id=?3",params![c.tenant,c.domain,reference],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
            let (v, _, _) = input(db, c, &i)?;
            revision(cmd, "route", reference, rv)?;
            if rv != v {
                return Err("VERSION_CONFLICT".into());
            }
            let old:String=db.query_row("SELECT work_id FROM input_route_heads WHERE tenant_id=?1 AND domain_id=?2 AND input_id=?3",params![c.tenant,c.domain,i],|r|r.get(0)).map_err(sql)?;
            db.execute("UPDATE work_items SET revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",params![c.tenant,c.domain,old]).map_err(sql)?;
            db.execute("DELETE FROM work_inputs WHERE tenant_id=?1 AND domain_id=?2 AND input_id=?3 AND route_revision IS NOT NULL",params![c.tenant,c.domain,i]).map_err(sql)?;
            db.execute(
                "DELETE FROM input_route_heads WHERE tenant_id=?1 AND domain_id=?2 AND input_id=?3",
                params![c.tenant, c.domain, i],
            )
            .map_err(sql)?;
            let result = if let Some(target) = p.get("newTargetRef") {
                route(db, c, &i, text(target, "objectId")?, p, v)?
            } else {
                db.execute("INSERT INTO input_routes VALUES(?1,?2,?3,?4,NULL,?5)",params![c.tenant,c.domain,i,v+1,canonical(&json!({"kind":"CORRECTION_TO_UNROUTED","previousWorkRef":r(c,&old),"newTargetRef":null,"reason":p["reason"],"alreadyDisclosed":true}))?]).map_err(sql)?;
                db.execute("UPDATE product_inputs SET revision=revision+1,state='NEEDS_CLARIFICATION' WHERE tenant_id=?1 AND domain_id=?2 AND input_id=?3",params![c.tenant,c.domain,i]).map_err(sql)?;
                json!({})
            };
            let decision = oid("correction", &[&c.logical_client, text(cmd, "requestId")?]);
            db.execute(
                "INSERT INTO input_corrections VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![
                    c.tenant,
                    c.domain,
                    decision,
                    i,
                    v,
                    v + 1,
                    canonical(
                        &json!({"payload":p,"previousWorkRef":r(c,&old),"alreadyDisclosed":true})
                    )?
                ],
            )
            .map_err(sql)?;
            let _ = result;
            Ok(json!({"correctionRef":r(c,&decision)}))
        }
        "ShareInput" => {
            let i = id(p, "inputRef")?;
            let (v, state, body) = input(db, c, i)?;
            revision(cmd, "input", i, v)?;
            if state != "ROUTED" {
                return Err("DENIED".into());
            }
            let targets = p["targetWorkRefs"].as_array().ok_or("INVALID_CONTRACT")?;
            if targets.is_empty() || targets.len() > 8 {
                return Err("INVALID_CONTRACT".into());
            }
            let mut refs = Vec::new();
            for target in targets {
                let w = text(target, "objectId")?;
                let (_, _, contract) = read_work(db, c, w)?;
                if contract["purpose"] != p["purpose"] {
                    return Err("DENIED".into());
                }
                fresh(db, c, &body["bodyRef"], text(p, "purpose")?)?;
                let share = oid("share", &[i, w, &c.logical_client, text(cmd, "requestId")?]);
                db.execute(
                    "INSERT INTO input_shares VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                    params![
                        c.tenant,
                        c.domain,
                        share,
                        i,
                        w,
                        text(p, "purpose")?,
                        text(cmd, "requestId")?,
                        canonical(p)?
                    ],
                )
                .map_err(sql)?;
                db.execute(
                    "INSERT INTO work_inputs VALUES(?1,?2,?3,?4,NULL,?5)",
                    params![c.tenant, c.domain, i, w, share],
                )
                .map_err(sql)?;
                refs.push(r(c, &share));
            }
            Ok(json!({"shareRefs":refs}))
        }
        _ => Err("UNSUPPORTED".into()),
    }
}
