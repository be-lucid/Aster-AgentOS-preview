//! Cross-ledger associations retain original uncertainty; retirement is separate.
use crate::{
    VerifiedContext, canonical, parse_strict,
    protocol::hash_bytes,
    requalification::{self, ProofRegistration},
    work::{qty, sql, text},
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
type Result<T> = std::result::Result<T, String>;
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Statement {
    version: String,
    purpose: String,
    scope: String,
    basis: Value,
    peer_domain: String,
    not_before: String,
    not_after: String,
    components: BTreeMap<String, Value>,
    exits: BTreeMap<String, String>,
}
pub(crate) fn retired(db: &Connection, c: &VerifiedContext) -> Result<bool> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM federation_recovery_retirements WHERE tenant_id=?1 AND domain_id=?2)",params![c.tenant,c.domain],|r|r.get(0)).map_err(sql)
}
pub(crate) fn complete_for(db: &Connection, c: &VerifiedContext, basis: &Value) -> Result<bool> {
    let bodies:Vec<(Vec<u8>,Vec<u8>)>=db.prepare("SELECT body,registration FROM federation_recovery_proofs WHERE tenant_id=?1 AND domain_id=?2 AND writer_generation=?3 AND complete=1").map_err(sql)?.query_map(params![c.tenant,c.domain,c.writer_generation],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
    for (body, registration) in bodies {
        let v = parse_strict(&body)?;
        if v["statement"]["basis"] != *basis || text(&v["statement"], "notAfter")? <= c.now.as_str()
        {
            continue;
        }
        let reg: ProofRegistration =
            serde_json::from_slice(&registration).map_err(|_| "INVALID_PROOF")?;
        if requalification::signed_statement(&reg)? != v["statement"] {
            return Err("PROOF_DIGEST_MISMATCH".into());
        }
        let mut same = true;
        for (id, r) in &reg.components {
            if requalification::component_snapshot(r)? != v["statement"]["components"][id] {
                same = false;
            }
        }
        if same {
            return Ok(true);
        }
    }
    Ok(false)
}

fn read(path: &str) -> Result<Connection> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|_| "COMPONENT_UNAVAILABLE")?;
    db.execute_batch("PRAGMA trusted_schema=OFF;PRAGMA query_only=ON;BEGIN")
        .map_err(sql)?;
    Ok(db)
}
fn messages(
    local: &Connection,
    remote: &Connection,
    c: &VerifiedContext,
    peer: &str,
    gaps: &mut Vec<Value>,
) -> Result<Vec<Value>> {
    let mut links = Vec::new();
    for (sender, receiver, domain, other) in [
        (local, remote, c.domain.as_str(), peer),
        (remote, local, peer, c.domain.as_str()),
    ] {
        let rows:Vec<(String,String)>=sender.prepare("SELECT message_id,digest FROM federation_outbox WHERE tenant_id=?1 AND domain_id=?2 AND peer_domain=?3 ORDER BY message_id LIMIT 65537").map_err(sql)?.query_map(params![c.tenant,domain,other],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
        if rows.len() > 65536 {
            return Err("PROOF_CAPACITY".into());
        }
        for (id, digest) in rows {
            let observed:Option<String>=receiver.query_row("SELECT digest FROM federation_inbox WHERE tenant_id=?1 AND domain_id=?2 AND peer_domain=?3 AND message_id=?4",params![c.tenant,other,domain,id],|r|r.get(0)).optional().map_err(sql)?;
            if observed.as_ref().is_some_and(|d| *d != digest) {
                return Err("RECOVERY_MESSAGE_DISPUTED".into());
            }
            if observed.is_none() {
                gaps.push(json!({"kind":"MISSING_RECEIVER_FACT","sender":domain,"messageId":id}));
            }
            links.push(json!({"sender":domain,"messageId":id,"statementDigest":digest,"receiverObserved":observed.is_some()}));
        }
    }
    Ok(links)
}
fn unresolved(db: &Connection, c: &VerifiedContext, domain: &str) -> Result<bool> {
    for (table, predicate) in [
        ("work_items", "commitment<>'CLOSED'"),
        ("allocations", "outstanding>0 OR child_net>0"),
        ("reservations", "finality=0"),
        ("obligations", "status<>'RESOLVED'"),
        ("run_bindings", "admission<>'RETIRED'"),
        ("waits", "state IN('WAITING','READY')"),
        (
            "actions",
            "effect_knowledge NOT IN('CONFIRMED','CONFIRMED_ABSENT')",
        ),
        ("human_work_items", "state IN('OPEN','CLAIMED')"),
        ("delegations", "phase NOT IN('CLOSED','CANCELLED')"),
        ("federation_disposition_holds", "remaining>0"),
        (
            "federation_stream_heads",
            "observed<>contiguous OR disputed=1",
        ),
        (
            "federation_inbox",
            "state IN('READY','BUFFERED_GAP','DISPUTED')",
        ),
    ] {
        let q = format!(
            "SELECT EXISTS(SELECT 1 FROM {table} WHERE tenant_id=?1 AND domain_id=?2 AND ({predicate}))"
        );
        if db
            .query_row(&q, params![c.tenant, domain], |r| r.get::<_, bool>(0))
            .map_err(sql)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}
pub(crate) fn adopt(
    db: &mut Connection,
    c: &VerifiedContext,
    key: &str,
    reg: &ProofRegistration,
) -> Result<Value> {
    crate::runtime_state::current(db, c, "federation.recover")?;
    if !crate::federation::installed(db)? || key.is_empty() || key.len() > 128 {
        return Err("INVALID_PROOF".into());
    }
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(sql)?;
    let raw = requalification::signed_statement(reg)?;
    let digest = hash_bytes(&canonical(&raw)?);
    let old:Option<(String,Vec<u8>)>=tx.query_row("SELECT digest,body FROM federation_recovery_proofs WHERE tenant_id=?1 AND domain_id=?2 AND proof_id=?3",params![c.tenant,c.domain,key],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?;
    if let Some((prior, body)) = old {
        if prior != digest {
            return Err("PROOF_IDENTITY_CONFLICT".into());
        }
        return parse_strict(&body);
    }
    let s: Statement = serde_json::from_value(raw.clone()).map_err(|_| "INVALID_PROOF")?;
    if s.version != "federation-recovery-1"
        || !matches!(s.purpose.as_str(), "RECONCILE" | "RETIRE")
        || s.scope != "DEV_REGISTERED"
        || s.peer_domain == c.domain
    {
        return Err("PROOF_SCOPE_MISMATCH".into());
    }
    requalification::instant(&s.not_before)?;
    requalification::instant(&s.not_after)?;
    if s.not_before > c.now || s.not_after <= c.now {
        return Err("PROOF_EXPIRED".into());
    }
    if s.basis != requalification::basis(&tx, c)? {
        return Err("STALE_RECOVERY_BASIS".into());
    }
    if s.components.keys().ne(reg.components.keys())
        || s.exits.keys().ne(reg.exits.keys())
        || reg.components.len() > 16
        || reg.exits.len() > 128
    {
        return Err("INCOMPLETE_RECOVERY_COVERAGE".into());
    }
    let mut kinds = BTreeSet::new();
    let mut peer = None;
    let mut d = None;
    let mut source = None;
    let mut shared_q = None;
    let mut shared_source = None;
    for (id, r) in &reg.components {
        let snap = requalification::component_snapshot(r)?;
        if s.components.get(id) != Some(&snap) {
            return Err("COMPONENT_CHANGED".into());
        }
        if !kinds.insert(r.kind.as_str()) {
            return Err("AMBIGUOUS_COMPONENT".into());
        }
        match r.kind.as_str() {
            "PEER" => {
                if peer.is_some() {
                    return Err("AMBIGUOUS_PEER".into());
                }
                peer = Some(read(&r.database)?);
            }
            "D" => d = Some(read(&r.database)?),
            "SOURCE" => source = Some(read(&r.database)?),
            "SHARED_Q" => shared_q = Some(read(&r.database)?),
            "SHARED_SOURCE" => shared_source = Some(read(&r.database)?),
            _ => {}
        }
    }
    if !["PEER", "D", "SOURCE"].iter().all(|k| kinds.contains(k)) {
        return Err("INCOMPLETE_RECOVERY_COVERAGE".into());
    }
    let peer = peer.ok_or("INCOMPLETE_RECOVERY_COVERAGE")?;
    let d = d.unwrap();
    let source = source.unwrap();
    let expected = crate::federation_messages::peer(&tx, c, &s.peer_domain, false)?;
    let peer_id:(String,String,i64)=peer.query_row("SELECT stable_authority,installation_id,authority_epoch FROM federation_local WHERE tenant_id=?1 AND domain_id=?2",params![c.tenant,s.peer_domain],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(|_|"PEER_IDENTITY_MISSING")?;
    if expected["stableAuthority"] != peer_id.0
        || expected["installationId"] != peer_id.1
        || qty(&expected, "authorityEpoch")? != peer_id.2
    {
        return Err("PEER_IDENTITY_MISMATCH".into());
    }
    let mut roles = BTreeSet::new();
    let mut actors = BTreeSet::new();
    for (id, file) in &reg.exits {
        if s.exits.get(id) != Some(&file.sha256) {
            return Err("PROOF_DIGEST_MISMATCH".into());
        }
        let e = requalification::pinned(&file.path, &file.sha256)?;
        if e["version"] != "recovery-actor-exit-1"
            || e["waitCompleted"] != true
            || e["profile"] != "OWNED_PROCESS_TREE"
            || e["installationId"] != s.basis["installationId"]
            || qty(&e, "writerGeneration")? != c.writer_generation - 1
            || qty(&e, "pid")? <= 0
            || crate::federation_messages::unhex::<32>(text(&e, "instanceNonce")?).is_err()
            || !actors.insert((
                text(&e, "pid")?.to_owned(),
                text(&e, "instanceNonce")?.to_owned(),
            ))
        {
            return Err("OLD_ACTOR_NOT_FENCED".into());
        }
        roles.insert(text(&e, "role")?.to_owned());
    }
    if !["WRITER", "SIGNER", "D", "SOURCE"]
        .iter()
        .all(|r| roles.contains(*r))
    {
        return Err("OLD_ACTOR_NOT_FENCED".into());
    }
    let source_fence: i64 = source
        .query_row("SELECT fence FROM gate WHERE id=1", [], |r| r.get(0))
        .map_err(sql)?;
    if source_fence < c.sender_fence || source_fence < 2 {
        return Err("SOURCE_NOT_FENCED".into());
    }
    let shared_installed = crate::federation_shared::installed(&tx)?;
    let shared: bool = if shared_installed {
        tx.query_row("SELECT EXISTS(SELECT 1 FROM federation_shared_scopes WHERE tenant_id=?1 AND domain_id=?2)",params![c.tenant,c.domain],|r|r.get(0)).map_err(sql)?
    } else {
        false
    };
    let registered_shared = kinds.contains("SHARED_Q") || kinds.contains("SHARED_SOURCE");
    if (shared || registered_shared)
        && !(kinds.contains("SHARED_Q") && kinds.contains("SHARED_SOURCE"))
    {
        return Err("INCOMPLETE_RECOVERY_COVERAGE".into());
    }
    let mut gaps = Vec::new();
    let mut shared_links = Vec::new();
    if shared || registered_shared {
        let q = shared_q.ok_or("INCOMPLETE_RECOVERY_COVERAGE")?;
        let source = shared_source.ok_or("INCOMPLETE_RECOVERY_COVERAGE")?;
        // Q/S retain authority facts even when acquire/install replies were lost
        // before B adopted a claim. B's local subset is not a coverage proof.
        let external: Vec<(String, String, Vec<u8>)> = q
            .prepare("SELECT claim_id,phase,spec FROM shared_claims")
            .map_err(sql)?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(sql)?
            .collect::<std::result::Result<_, _>>()
            .map_err(sql)?;
        let epoch: i64 = tx
            .query_row(
                "SELECT authority_epoch FROM federation_local WHERE tenant_id=?1 AND domain_id=?2",
                params![c.tenant, c.domain],
                |r| r.get(0),
            )
            .map_err(sql)?;
        for (claim, phase, bytes) in external {
            let spec = parse_strict(&bytes)?;
            if spec["holderDomain"] != c.domain
                || spec["holderInstallation"] != s.basis["installationId"]
                || qty(&spec, "holderEpoch")? != epoch
            {
                continue;
            }
            let adopted = if shared_installed {
                tx.query_row("SELECT EXISTS(SELECT 1 FROM federation_shared_claims WHERE tenant_id=?1 AND domain_id=?2 AND claim_id=?3)",params![c.tenant,c.domain,claim],|r|r.get::<_,bool>(0)).map_err(sql)?
            } else {
                false
            };
            let gate: Option<String> = source
                .query_row(
                    "SELECT state FROM shared_gates WHERE claim_id=?1",
                    [&claim],
                    |r| r.get(0),
                )
                .optional()
                .map_err(sql)?;
            let pending:bool=source.query_row("SELECT EXISTS(SELECT 1 FROM shared_invocations WHERE claim_id=?1 AND state<>'FINAL')",[&claim],|r|r.get(0)).map_err(sql)?;
            let invoked: bool = source
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM shared_invocations WHERE claim_id=?1)",
                    [&claim],
                    |r| r.get(0),
                )
                .map_err(sql)?;
            let live = matches!(phase.as_str(), "INSTALLING" | "ACTIVE" | "HELD")
                || gate.as_deref() != Some("FROZEN")
                || pending;
            if pending || !adopted && (live || invoked) || live && s.purpose == "RETIRE" {
                gaps.push(json!({"kind":"EXTERNAL_SHARED_AUTHORITY_UNRESOLVED","claimId":claim,"phase":phase,"gate":gate,"adopted":adopted,"pending":pending}));
            }
            shared_links.push(json!({"claimId":claim,"holderInstallation":spec["holderInstallation"],"holderEpoch":spec["holderEpoch"],"adopted":adopted,"phase":phase,"gate":gate,"pending":pending}));
        }
        let gates: Vec<(String, Vec<u8>)> = source
            .prepare("SELECT claim_id,spec FROM shared_gates")
            .map_err(sql)?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(sql)?
            .collect::<std::result::Result<_, _>>()
            .map_err(sql)?;
        for (claim, bytes) in gates {
            let spec = parse_strict(&bytes)?;
            if spec["holderDomain"] != c.domain
                || spec["holderInstallation"] != s.basis["installationId"]
                || qty(&spec, "holderEpoch")? != epoch
            {
                continue;
            }
            let other: Option<Vec<u8>> = q
                .query_row(
                    "SELECT spec FROM shared_claims WHERE claim_id=?1",
                    [&claim],
                    |r| r.get(0),
                )
                .optional()
                .map_err(sql)?;
            match other {
                Some(body) if parse_strict(&body)? != spec => {
                    return Err("RECOVERY_SHARED_CLAIM_DISPUTED".into());
                }
                None => gaps.push(json!({"kind":"SOURCE_CLAIM_WITHOUT_Q_FACT","claimId":claim})),
                _ => {}
            }
        }
        if shared_installed {
            for (kind, component) in [("q", &q), ("source", &source)] {
                let actual:(String,String)=component.query_row("SELECT i.installation_id,m.public_key FROM authority_installation i CROSS JOIN shared_meta m WHERE i.installation_key=1 AND m.singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
                let profiles: Vec<Vec<u8>> = tx
                .prepare(
                    "SELECT body FROM federation_shared_scopes WHERE tenant_id=?1 AND domain_id=?2",
                )
                .map_err(sql)?
                .query_map(params![c.tenant, c.domain], |r| r.get(0))
                .map_err(sql)?
                .collect::<std::result::Result<_, _>>()
                .map_err(sql)?;
                for bytes in profiles {
                    let p = parse_strict(&bytes)?;
                    if p[kind]["installationId"] != actual.0 || p[kind]["publicKey"] != actual.1 {
                        return Err("RECOVERY_SHARED_IDENTITY_MISMATCH".into());
                    }
                }
            }
            let claims:Vec<(String,String,i64,Vec<u8>)>=tx.prepare("SELECT action_id,claim_id,fence,body FROM federation_shared_claims WHERE tenant_id=?1 AND domain_id=?2").map_err(sql)?.query_map(params![c.tenant,c.domain],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
            for (action, claim, fence, bytes) in claims {
                let b = parse_strict(&bytes)?;
                let expected = &b["body"]["spec"];
                let qr: Option<(String, i64, Vec<u8>)> = q
                    .query_row(
                        "SELECT business_key,fence,spec FROM shared_claims WHERE claim_id=?1",
                        [&claim],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()
                    .map_err(sql)?;
                let sr: Option<(String, i64, Vec<u8>)> = source
                    .query_row(
                        "SELECT business_key,fence,spec FROM shared_gates WHERE claim_id=?1",
                        [&claim],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()
                    .map_err(sql)?;
                for observed in [&qr, &sr] {
                    if let Some((key, f, spec)) = observed {
                        if *f != fence
                            || b["body"]["businessKey"] != *key
                            || parse_strict(spec)? != *expected
                        {
                            return Err("RECOVERY_SHARED_CLAIM_DISPUTED".into());
                        }
                    } else {
                        gaps.push(json!({"kind":"MISSING_SHARED_CLAIM_FACT","claimId":claim}));
                    }
                }
                let stored: Vec<(rusqlite::types::Value, String)> = source
                    .prepare("SELECT invocation_id,state FROM shared_invocations WHERE claim_id=?1")
                    .map_err(sql)?
                    .query_map([&claim], |r| Ok((r.get(0)?, r.get(1)?)))
                    .map_err(sql)?
                    .collect::<std::result::Result<_, _>>()
                    .map_err(sql)?;
                let mut invocations = Vec::with_capacity(stored.len());
                for (storage, state) in stored {
                    let invocation = crate::shared_authority::local_invocation_id(
                        &storage, expected["holderDomain"].as_str().ok_or("INVALID_PROOF")?,
                        expected["holderInstallation"].as_str().ok_or("INVALID_PROOF")?,
                    )?;
                    let own:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM attempts WHERE tenant_id=?1 AND domain_id=?2 AND attempt_id=?3 AND action_id=?4)",params![c.tenant,c.domain,invocation,action],|r|r.get(0)).map_err(sql)?;
                    if !own {
                        return Err("RECOVERY_SHARED_INVOCATION_DISPUTED".into());
                    }
                    let bill: Option<(i64, String, bool)> = source
                        .query_row(
                            "SELECT amount,unit,finality FROM shared_bills WHERE invocation_id=?1",
                            [&storage],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                        )
                        .optional()
                        .map_err(sql)?;
                    let effect:bool=source.query_row("SELECT EXISTS(SELECT 1 FROM shared_effects WHERE invocation_id=?1 AND business_key=?2)",params![storage,b["body"]["businessKey"].as_str().ok_or("INVALID_PROOF")?],|r|r.get(0)).map_err(sql)?;
                    if state != "FINAL" || bill.is_none() || !effect {
                        gaps.push(json!({"kind":"PENDING_SHARED_ORIGINAL","claimId":claim,"attempt":invocation}));
                    }
                    if let Some((amount, unit, finality)) = bill {
                        let (_, _, _, _, spec) = crate::recovery::action(&tx, c, &action)?;
                        if unit != "TEST_CNY_FEN"
                            || !finality
                            || amount != qty(&spec["parameters"], "totalMinor")?
                        {
                            return Err("RECOVERY_SOURCE_BILL_DISPUTED".into());
                        }
                    }
                    invocations.push((invocation, state));
                }
                shared_links.push(json!({"action":action,"claimId":claim,"fence":fence.to_string(),"qObserved":qr.is_some(),"sourceObserved":sr.is_some(),"invocations":invocations}));
            }
        }
    }
    let messages = messages(&tx, &peer, c, &s.peer_domain, &mut gaps)?;
    let delegations:Vec<(String,String,String,String,Option<String>,String)>=tx.prepare("SELECT delegation_key,source_domain,delegation_id,contract_digest,grant_id,vector_digest FROM delegations WHERE tenant_id=?1 AND domain_id=?2 AND peer_domain=?3").map_err(sql)?.query_map(params![c.tenant,c.domain,s.peer_domain],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
    let mut associations = Vec::new();
    for (key, origin, id, contract, grant, vector) in delegations {
        let remote:Option<(String,Option<String>,String)>=peer.query_row("SELECT contract_digest,grant_id,vector_digest FROM delegations WHERE tenant_id=?1 AND domain_id=?2 AND source_domain=?3 AND delegation_id=?4",params![c.tenant,s.peer_domain,origin,id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sql)?;
        if let Some((rc, rg, rv)) = &remote {
            if *rc != contract || *rv != vector || grant.is_some() && rg.is_some() && grant != *rg {
                return Err("RECOVERY_GRANT_DISPUTED".into());
            }
        } else {
            gaps.push(json!({"kind":"MISSING_PEER_DELEGATION","delegation":key}));
        }
        associations.push(json!({"delegation":key,"originDomain":origin,"delegationId":id,"contractDigest":contract,"vectorDigest":vector,"grantId":grant,"peerObserved":remote.is_some()}));
    }
    let attempts:Vec<(String,String,Vec<u8>,Vec<u8>)>=tx.prepare("SELECT attempt_id,action_id,mapped_body,send_grant FROM attempts WHERE tenant_id=?1 AND domain_id=?2").map_err(sql)?.query_map(params![c.tenant,c.domain],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).map_err(sql)?.collect::<std::result::Result<_,_>>().map_err(sql)?;
    let mut effects = Vec::new();
    for (attempt, action, mapped, grant) in attempts {
        let mapping = parse_strict(&mapped)?;
        let grant = parse_strict(&grant)?;
        let fingerprint = hash_bytes(&canonical(&grant)?);
        let journal:Option<String>=d.query_row("SELECT fingerprint FROM send_journal WHERE tenant=?1 AND domain=?2 AND attempt_id=?3",params![c.tenant,c.domain,attempt],|r|r.get(0)).optional().map_err(sql)?;
        if journal.as_ref().is_some_and(|v| v != &fingerprint) {
            return Err("RECOVERY_JOURNAL_DISPUTED".into());
        }
        if journal.is_none() {
            gaps.push(json!({"kind":"NO_D_SEND_PROOF_KEEP_UNKNOWN","attempt":attempt}));
        }
        let key = text(&mapping, "businessKey")?;
        let source_effect: Option<(String, i64)> = source
            .query_row(
                "SELECT parameters_digest,total_minor FROM orders WHERE business_key=?1",
                [key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(sql)?;
        if let Some((digest, amount)) = &source_effect {
            let (_, _, _, _, spec) = crate::recovery::action(&tx, c, &action)?;
            if *digest != hash_bytes(&canonical(&spec["parameters"])?)
                || *amount != qty(&spec["parameters"], "totalMinor")?
            {
                return Err("RECOVERY_SOURCE_EFFECT_DISPUTED".into());
            }
            let bill:Option<i64>=source.query_row("SELECT amount FROM bills WHERE business_key=?1 AND dimension='PURCHASE' AND unit='TEST_CNY_FEN' AND finality=1",[key],|r|r.get(0)).optional().map_err(sql)?;
            if bill != Some(*amount) {
                return Err("RECOVERY_SOURCE_BILL_DISPUTED".into());
            }
        }
        effects.push(json!({"action":action,"attempt":attempt,"businessKey":key,"dSendObserved":journal.is_some(),"sourceEffect":source_effect.map(|(p,n)|json!({"parametersDigest":p,"amount":n.to_string()})),"bKnowledgeUnchanged":true}));
    }
    let complete = gaps.is_empty();
    if s.purpose == "RETIRE" {
        let peer_mode: String = peer
            .query_row(
                "SELECT mode FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
                params![c.tenant, s.peer_domain],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if !c.permissions.contains("domain.control")
            || peer_mode == "SERVING"
            || !complete
            || unresolved(&tx, c, &c.domain)?
            || unresolved(&peer, c, &s.peer_domain)?
        {
            return Err("UNRESOLVED_EPOCH_EXPOSURE".into());
        }
        let closed: bool = source
            .query_row("SELECT closed FROM gate WHERE id=1", [], |r| r.get(0))
            .map_err(sql)?;
        if !closed {
            return Err("SOURCE_NOT_FENCED".into());
        }
    }
    let result = json!({"status":if s.purpose=="RETIRE"{"RETIRED"}else if complete{"RECONCILED"}else{"PARTIAL_KEEP_UNKNOWN"},"proofId":key,"statement":raw,"messageLinks":messages,"delegationLinks":associations,"effectLinks":effects,"sharedLinks":shared_links,"gaps":gaps,"qualificationCeiling":"DEV_REGISTERED","originalFactsRewritten":false});
    tx.execute(
        "INSERT INTO federation_recovery_proofs VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![
            c.tenant,
            c.domain,
            key,
            c.writer_generation,
            digest,
            canonical(&result)?,
            canonical(&serde_json::to_value(reg).map_err(|_| "INVALID_PROOF")?)?,
            complete
        ],
    )
    .map_err(sql)?;
    if s.purpose == "RETIRE" {
        let (install,epoch):(String,i64)=tx.query_row("SELECT installation_id,authority_epoch FROM federation_local WHERE tenant_id=?1 AND domain_id=?2",params![c.tenant,c.domain],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
        tx.execute(
            "INSERT INTO federation_recovery_retirements VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![
                c.tenant,
                c.domain,
                install,
                epoch,
                key,
                digest,
                canonical(&result)?
            ],
        )
        .map_err(sql)?;
        tx.execute("UPDATE domain_state SET mode='RECOVERY_ONLY',revision=revision+1,commit_seq=commit_seq+1 WHERE tenant_id=?1 AND domain_id=?2",params![c.tenant,c.domain]).map_err(sql)?;
    }
    tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
    Ok(result)
}
