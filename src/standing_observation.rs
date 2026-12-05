//! V40-3 development intake for an authenticated inventory source, before Work exists.
mod change;
use crate::{
    VerifiedContext, canonical,
    protocol::{hash_bytes, object_id, utc_seconds},
    standing_admission::SLOT_SECONDS,
    work::{id, qty, r, revision, sql, text},
};
pub(crate) use change::{bind_inventory, corrects_inventory_basis};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub(crate) const EXTENSION: &str = "v40-standing-1";
pub(crate) const ADOPT: &str = "AdoptStandingObservation";
pub(crate) const WITNESS: &str = "standing-verified:";
type Result<T> = std::result::Result<T, String>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Registration {
    source: String,
    stream: String,
    resource: String,
    readers: BTreeSet<String>,
}

#[derive(Clone, Copy)]
pub(crate) struct Scope<'a> {
    source: &'a str,
    stream: &'a str,
    resource: &'a str,
}

impl<'a> Scope<'a> {
    pub(crate) fn parse(value: &'a Value, c: &VerifiedContext) -> Result<Self> {
        for key in ["sourceRef", "sourceStreamRef", "resourceRef"] {
            if !reference(&value[key])
                || value[key]["tenantId"] != c.tenant
                || value[key]["authorityDomain"] != c.domain
            {
                return Err("NOT_VISIBLE".into());
            }
        }
        Ok(Self {
            source: id(value, "sourceRef")?,
            stream: id(value, "sourceStreamRef")?,
            resource: id(value, "resourceRef")?,
        })
    }

    pub(crate) fn authorize(
        self,
        registrations: &[Registration],
        c: &VerifiedContext,
        mode: Access,
    ) -> Result<()> {
        let mut entries = registrations.iter().filter(|row| {
            row.stream == self.stream
                || (row.source == self.source && row.resource == self.resource)
        });
        let row = entries.next().ok_or("NOT_VISIBLE")?;
        if entries.next().is_some() {
            return Err("INVALID_HOST_CONFIGURATION".into());
        }
        let permitted = match mode {
            Access::Submit => {
                self.source == c.principal && c.permissions.contains("standing.observe")
            }
            Access::Original => {
                self.source == c.principal && c.permissions.contains("standing.read")
            }
            Access::Current => {
                c.permissions.contains("standing.read")
                    && (self.source == c.principal || row.readers.contains(&c.principal))
            }
        };
        if row.source != self.source
            || row.resource != self.resource
            || row.stream != self.stream
            || !permitted
        {
            return Err("NOT_VISIBLE".into());
        }
        Ok(())
    }

    pub(crate) fn registered(self, registrations: &[Registration]) -> bool {
        let mut overlaps = registrations.iter().filter(|row| {
            row.stream == self.stream
                || (row.source == self.source && row.resource == self.resource)
        });
        overlaps.next().is_some_and(|row| {
            row.source == self.source && row.stream == self.stream && row.resource == self.resource
        }) && overlaps.next().is_none()
    }

    pub(crate) fn event_slot(
        self,
        db: &Connection,
        c: &VerifiedContext,
        refs: &Value,
        demand:i64,
    ) -> Result<u64> {
        let before = text(&refs[0], "objectId")?;
        let after = text(&refs[1], "objectId")?;
        let effective: String = db
            .query_row(
                "SELECT n.effective_at FROM standing_live_observations n JOIN standing_live_observations p
                ON p.tenant_id=n.tenant_id AND p.domain_id=n.domain_id AND p.stream_id=n.stream_id
                AND ((n.kind='SAMPLE' AND p.source_seq=n.source_seq-1) OR p.observation_id=n.anchor_id)
             WHERE n.tenant_id=?1 AND n.domain_id=?2 AND n.stream_id=?3
               AND p.observation_id=?4 AND n.observation_id=?5
               AND p.kind<>'WITHDRAWAL' AND n.kind<>'WITHDRAWAL'
               AND p.on_hand>=?6 AND n.on_hand<?6 AND p.source_version<n.source_version
               AND p.effective_at<=n.effective_at AND n.effective_at<p.expires_at",
                params![c.tenant, c.domain, self.stream, before, after, demand],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql)?
            .ok_or("TRIGGER_NOT_ELIGIBLE")?;
        let at = utc_seconds(&effective)?;
        Ok(at - at % SLOT_SECONDS)
    }

    pub(crate) fn check_observation_refs(
        self,
        db: &Connection,
        c: &VerifiedContext,
        refs: &Value,
    ) -> Result<()> {
        for reference in refs.as_array().ok_or("INVALID_CONTRACT:observationRefs")? {
            if !db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM standing_observations WHERE tenant_id=?1
                 AND domain_id=?2 AND stream_id=?3 AND observation_id=?4)",
                    params![
                        c.tenant,
                        c.domain,
                        self.stream,
                        text(reference, "objectId")?
                    ],
                    |row| row.get::<_, bool>(0),
                )
                .map_err(sql)?
            {
                return Err("NOT_VISIBLE".into());
            }
        }
        Ok(())
    }

    pub(crate) fn event_basis(
        self,
        db: &Connection,
        c: &VerifiedContext,
        start: &str,
        end: &str,
        mandate: &str,
        demand:i64,
    ) -> Result<Option<Value>> {
        db.query_row(
            "SELECT p.observation_id,p.source_version,p.adoption_seq,p.content_digest,
                    n.observation_id,n.source_version,n.adoption_seq,n.content_digest,n.effective_at,n.on_hand,n.lineage_id
             FROM standing_live_observations n JOIN standing_live_observations p
                ON p.tenant_id=n.tenant_id AND p.domain_id=n.domain_id AND p.stream_id=n.stream_id
                AND ((n.kind='SAMPLE' AND p.source_seq=n.source_seq-1) OR p.observation_id=n.anchor_id)
             WHERE n.tenant_id=?1 AND n.domain_id=?2 AND n.stream_id=?3
               AND n.effective_at>=?4 AND n.effective_at<?5 AND n.effective_at<=?6
               AND n.expires_at>?6 AND p.expires_at>?6 AND p.effective_at<=n.effective_at
               AND p.on_hand>=?7 AND n.on_hand<?7 AND p.source_version<n.source_version
               AND p.kind<>'WITHDRAWAL' AND n.kind<>'WITHDRAWAL'
               AND NOT EXISTS(SELECT 1 FROM standing_consumed_lineages used WHERE used.tenant_id=n.tenant_id
                   AND used.domain_id=n.domain_id AND used.mandate_id=?8 AND used.lineage_id=n.lineage_id)
               AND NOT EXISTS(SELECT 1 FROM standing_observations h
                 WHERE h.tenant_id=n.tenant_id AND h.domain_id=n.domain_id AND h.stream_id=n.stream_id
                   AND h.source_seq<p.source_seq AND h.source_version>p.source_version)
             ORDER BY n.effective_at,n.source_seq LIMIT 1",
            params![c.tenant,c.domain,self.stream,start,end,c.now,demand,mandate], |row| {
                let fact = |offset| -> rusqlite::Result<Value> {
                    Ok(json!({"observationRef":r(c,&row.get::<_,String>(offset)?),
                        "sourceVersion":row.get::<_,i64>(offset+1)?.to_string(),
                        "adoptionSeq":row.get::<_,i64>(offset+2)?.to_string(),
                        "contentDigest":row.get::<_,String>(offset+3)?}))
                };
                Ok(json!({"branch":"EVENT","facts":[fact(0_usize)?,fact(4_usize)?],
                    "effectiveAt":row.get::<_,String>(8)?,"onHand":row.get::<_,i64>(9)?.to_string(),
                    "lineageRef":r(c,&row.get::<_,String>(10)?)}))
            },
        ).optional().map_err(sql)
    }
}

pub(crate) enum Access {
    Submit,
    Original,
    Current,
}

pub(crate) fn exact(v: &Value, keys: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|o| o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k)))
}

fn atom(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_:./".contains(&b))
}

pub(crate) fn reference(v: &Value) -> bool {
    let keys = ["tenantId", "authorityDomain", "objectId"];
    exact(v, &keys) && keys.iter().all(|key| v[*key].as_str().is_some_and(atom))
}

pub(crate) fn instant(value: &str) -> Result<()> {
    let seconds = utc_seconds(value).map_err(|_| "INVALID_CONTRACT:standing time")?;
    if crate::host::utc_from_seconds(seconds) != value {
        return Err("INVALID_CONTRACT:standing time".into());
    }
    Ok(())
}

pub(crate) fn validate(command: &Value) -> Result<()> {
    crate::risk_s1::validate_frame(command, EXTENSION, ADOPT, "sourceStream")?;
    let p = &command["payload"];
    let mut keys = vec![
        "sourceRef",
        "sourceStreamRef",
        "resourceRef",
        "sourceSeq",
        "sourceVersion",
        "eventId",
        "effectiveAt",
        "expiresAt",
        "contentDigest",
        "witnessRef",
    ];
    if p.get("kind").is_some() {
        keys.extend(["kind", "lineageRef", "supersedesRef"]);
        if !matches!(p["kind"].as_str(), Some("CORRECTION" | "WITHDRAWAL"))
            || !reference(&p["lineageRef"])
            || !reference(&p["supersedesRef"])
        {
            return Err("INVALID_CONTRACT:standing change".into());
        }
        if p.get("resolvesDisputeRef").is_some() {
            keys.push("resolvesDisputeRef");
            if !reference(&p["resolvesDisputeRef"]) {
                return Err("INVALID_CONTRACT:dispute ref".into());
            }
        }
    }
    if !exact(p, &keys)
        || !["sourceRef", "sourceStreamRef", "resourceRef", "witnessRef"]
            .iter()
            .all(|k| reference(&p[*k]))
        || p["sourceStreamRef"] != command["targetRef"]
        || !atom(text(p, "eventId")?)
        || qty(p, "sourceSeq")? == 0
        || qty(p, "sourceVersion")? == 0
    {
        return Err("INVALID_CONTRACT:standing observation".into());
    }
    let digest = text(p, "contentDigest")?;
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("INVALID_CONTRACT:contentDigest".into());
    }
    instant(text(p, "effectiveAt")?)?;
    instant(text(p, "expiresAt")?)?;
    if p["effectiveAt"].as_str() >= p["expiresAt"].as_str() {
        return Err("INVALID_CONTRACT:standing observation window".into());
    }
    Ok(())
}

pub(crate) fn original_access(command: &Value, c: &VerifiedContext) -> Result<()> {
    if !c.permissions.contains("standing.read")
        || id(&command["payload"], "sourceRef")? != c.principal
    {
        return Err("NOT_VISIBLE".into());
    }
    Ok(())
}

fn record_position(db: &Connection, c: &VerifiedContext, stream: &str, seq: i64) -> Result<()> {
    let left: Option<(i64, i64)> = db
        .query_row(
            "SELECT first_seq,last_seq FROM standing_source_ranges
         WHERE tenant_id=?1 AND domain_id=?2 AND stream_id=?3 AND first_seq<=?4
         ORDER BY first_seq DESC LIMIT 1",
            params![c.tenant, c.domain, stream, seq],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sql)?;
    if left.is_some_and(|(_, end)| end >= seq) {
        return Ok(());
    }
    let right: Option<i64> = if let Some(next) = seq.checked_add(1) {
        db.query_row(
            "SELECT last_seq FROM standing_source_ranges
            WHERE tenant_id=?1 AND domain_id=?2 AND stream_id=?3 AND first_seq=?4",
            params![c.tenant, c.domain, stream, next],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?
    } else {
        None
    };
    if right.is_some() {
        db.execute(
            "DELETE FROM standing_source_ranges
            WHERE tenant_id=?1 AND domain_id=?2 AND stream_id=?3 AND first_seq=?4",
            params![c.tenant, c.domain, stream, seq + 1],
        )
        .map_err(sql)?;
    }
    if let Some((start, _)) = left.filter(|(_, end)| *end == seq - 1) {
        db.execute(
            "UPDATE standing_source_ranges SET last_seq=?5
            WHERE tenant_id=?1 AND domain_id=?2 AND stream_id=?3 AND first_seq=?4",
            params![c.tenant, c.domain, stream, start, right.unwrap_or(seq)],
        )
        .map_err(sql)?;
    } else {
        db.execute(
            "INSERT INTO standing_source_ranges VALUES(?1,?2,?3,?4,?5)",
            params![c.tenant, c.domain, stream, seq, right.unwrap_or(seq)],
        )
        .map_err(sql)?;
    }
    Ok(())
}

fn receipt(c: &VerifiedContext, obs: &str, adopted: i64, disputed: bool) -> Value {
    let mut result = json!({"observationRef":r(c,obs),"adoptionSeq":adopted.to_string(),
        "disposition":if disputed {"DISPUTED"} else {"ADOPTED"}});
    if disputed {
        result["disputeRef"] = r(c, &object_id("standing-dispute", &[obs]));
        result["controlRefs"] = json!([]);
    }
    result
}

pub(crate) fn adopt(
    db: &Connection,
    c: &VerifiedContext,
    command: &Value,
    adopted: i64,
    authority: Option<&crate::standing_admission::Authority<'_>>,
) -> Result<Value> {
    let p = &command["payload"];
    let scope = Scope::parse(p, c)?;
    if c.principal != scope.source || !c.active_principals.contains(scope.source) {
        return Err("NOT_VISIBLE".into());
    }
    revision(command, "sourceStream", scope.stream, 0)?;
    let witness = id(p, "witnessRef")?;
    let fact = c
        .source_observations
        .get(&format!("{WITNESS}{witness}"))
        .ok_or("EVIDENCE_REQUIRED")?;
    if !exact(fact, &["onHand"]) || hash_bytes(&canonical(fact)?) != text(p, "contentDigest")? {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let amount = qty(fact, "onHand")?;
    if p.get("kind").is_some() {
        return change::adopt(db, c, scope, p, amount, adopted, authority);
    }
    let sequence = qty(p, "sourceSeq")?;
    let version = qty(p, "sourceVersion")?;
    let event = text(p, "eventId")?;
    let digest = text(p, "contentDigest")?;
    let effective = text(p, "effectiveAt")?;
    let expires = text(p, "expiresAt")?;
    let obs = object_id(
        "standing-observation",
        &[
            scope.stream,
            event,
            text(p, "sourceSeq")?,
            text(p, "sourceVersion")?,
            digest,
            effective,
            expires,
        ],
    );
    db.execute(
        "INSERT INTO standing_source_streams(tenant_id,domain_id,stream_id,source_id,resource_id)
        VALUES(?1,?2,?3,?4,?5) ON CONFLICT DO NOTHING",
        params![
            c.tenant,
            c.domain,
            scope.stream,
            scope.source,
            scope.resource
        ],
    )
    .map_err(sql)?;
    stream_state(db, c, scope)?.ok_or("NOT_VISIBLE")?;
    let prior: Option<(i64, bool)> = db.query_row("SELECT adoption_seq, conflicts_with IS NOT NULL
        FROM standing_observations WHERE tenant_id=?1 AND domain_id=?2 AND stream_id=?3 AND observation_id=?4",
        params![c.tenant,c.domain,scope.stream,obs], |row| Ok((row.get(0)?,row.get(1)?)))
        .optional().map_err(sql)?;
    if let Some((prior, disputed)) = prior {
        if disputed && let Some(saved) = change::original(db, c, scope.stream, &obs)? {
            return Ok(saved);
        }
        return Ok(receipt(c, &obs, prior, disputed));
    }

    let conflict: Option<String> = db
        .query_row(
            "SELECT coalesce(
           (SELECT observation_id FROM standing_observations
             WHERE tenant_id=?1 AND domain_id=?2 AND stream_id=?3 AND event_id=?4
             ORDER BY adoption_seq LIMIT 1),
           (SELECT observation_id FROM standing_observations
             WHERE tenant_id=?1 AND domain_id=?2 AND stream_id=?3 AND source_seq=?5
             ORDER BY adoption_seq LIMIT 1),
           (SELECT observation_id FROM standing_observations
             WHERE tenant_id=?1 AND domain_id=?2 AND stream_id=?3 AND source_version=?6 AND
               (content_digest<>?7 OR effective_at<>?8 OR expires_at<>?9)
             ORDER BY adoption_seq LIMIT 1)
         )",
            params![
                c.tenant,
                c.domain,
                scope.stream,
                event,
                sequence,
                version,
                digest,
                effective,
                expires
            ],
            |row| row.get(0),
        )
        .map_err(sql)?;
    db.execute("INSERT INTO standing_observations VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
        params![c.tenant,c.domain,scope.stream,obs,sequence,event,version,effective,expires,digest,amount,
            c.now,adopted,witness,conflict]).map_err(sql)?;
    if conflict.is_none() {
        record_position(db, c, scope.stream, sequence)?;
    }
    let dispute = conflict.as_ref().map(|_| &obs);
    db.execute(
        "UPDATE standing_source_streams SET seen_through=max(seen_through,?4),
            dispute_id=coalesce(dispute_id,?5)
        WHERE tenant_id=?1 AND domain_id=?2 AND stream_id=?3",
        params![c.tenant, c.domain, scope.stream, sequence, dispute],
    )
    .map_err(sql)?;
    let mut result = receipt(c, &obs, adopted, conflict.is_some());
    if let Some(prior) = conflict {
        result["controlRefs"] = change::invalidate(db, c, scope, &obs, &prior, true, adopted)?;
        change::save_receipt(db, c, scope.stream, &obs, &result)?;
    }
    Ok(result)
}

struct StreamState {
    seen: i64,
    contiguous: i64,
    dispute: Option<String>,
}

fn stream_state(
    db: &Connection,
    c: &VerifiedContext,
    scope: Scope<'_>,
) -> Result<Option<StreamState>> {
    let row: Option<(String, String, StreamState)> = db.query_row(
        "SELECT s.source_id,s.resource_id,s.seen_through,coalesce(r.last_seq,0),s.dispute_id
         FROM standing_source_streams s LEFT JOIN standing_source_ranges r
           ON r.tenant_id=s.tenant_id AND r.domain_id=s.domain_id AND r.stream_id=s.stream_id AND r.first_seq=1
         WHERE s.tenant_id=?1 AND s.domain_id=?2 AND s.stream_id=?3",
        params![c.tenant,c.domain,scope.stream], |row| Ok((row.get(0)?,row.get(1)?,StreamState {
            seen:row.get(2)?, contiguous:row.get(3)?, dispute:row.get(4)?,
        }))).optional().map_err(sql)?;
    match row {
        Some((source, resource, state)) if source == scope.source && resource == scope.resource => {
            Ok(Some(state))
        }
        Some(_) => Err("NOT_VISIBLE".into()),
        None => {
            let rebound: bool = db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM standing_source_streams
                WHERE tenant_id=?1 AND domain_id=?2 AND source_id=?3 AND resource_id=?4)",
                    params![c.tenant, c.domain, scope.source, scope.resource],
                    |row| row.get(0),
                )
                .map_err(sql)?;
            if rebound {
                Err("NOT_VISIBLE".into())
            } else {
                Ok(None)
            }
        }
    }
}

pub(crate) fn head(db: &Connection, c: &VerifiedContext, scope: Scope<'_>) -> Result<Value> {
    let watermark: Option<String> = db
        .query_row(
            "SELECT watermark_utc FROM clock_observed
        WHERE tenant_id=?1 AND domain_id=?2",
            params![c.tenant, c.domain],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?;
    crate::protocol::utc_millis(&c.now).map_err(|_| "TIME_UNTRUSTED")?;
    if watermark.is_some_and(|w| c.now < w) {
        return Err("TIME_UNTRUSTED".into());
    }
    let Some(state) = stream_state(db, c, scope)? else {
        return Ok(
            json!({"seenThrough":"0","contiguousThrough":"0","eligibility":"EMPTY","current":null}),
        );
    };
    let mut result = json!({"seenThrough":state.seen.to_string(),
        "contiguousThrough":state.contiguous.to_string(),"current":null});
    if let Some(dispute) = state.dispute {
        result["eligibility"] = json!("DISPUTED");
        result["disputeRef"] = r(c, &object_id("standing-dispute", &[&dispute]));
    } else if state.contiguous < state.seen {
        result["eligibility"] = json!("SOURCE_GAP");
    } else {
        let (current, effective, expires, kind) = db.query_row(
            "SELECT observation_id,source_seq,event_id,source_version,content_digest,on_hand,
             effective_at,expires_at,adoption_seq,kind FROM standing_live_observations
             WHERE tenant_id=?1 AND domain_id=?2 AND stream_id=?3
             ORDER BY source_version DESC,source_seq LIMIT 1",
            params![c.tenant,c.domain,scope.stream], |row| {
                let effective: String = row.get(6)?;
                let expires: String = row.get(7)?;
                Ok((json!({"observationRef":r(c,&row.get::<_,String>(0)?),
                    "sourceSeq":row.get::<_,i64>(1)?.to_string(),"eventId":row.get::<_,String>(2)?,
                    "sourceVersion":row.get::<_,i64>(3)?.to_string(),"contentDigest":row.get::<_,String>(4)?,
                    "onHand":row.get::<_,i64>(5)?.to_string(),"adoptionSeq":row.get::<_,i64>(8)?.to_string(),
                    "effectiveAt":effective,"expiresAt":expires}),effective,expires,row.get::<_,String>(9)?))
            }).map_err(sql)?;
        result["eligibility"] = json!(if kind == "WITHDRAWAL" {
            "WITHDRAWN"
        } else if c.now < effective {
            "NOT_YET_EFFECTIVE"
        } else if c.now >= expires {
            "EXPIRED"
        } else {
            "CURRENT"
        });
        if result["eligibility"] == "CURRENT" {
            result["current"] = current;
        }
    }
    Ok(result)
}
