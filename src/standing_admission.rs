//! Reference X20 mandate, occurrence and root Work admission on B's command writer.
mod control;
mod scan;
use crate::{
    VerifiedContext, canonical,
    host::utc_from_seconds,
    protocol::{hash_bytes, object_id, parse_strict, utc_seconds},
    risk_s1::{OWNER, PURPOSE},
    standing_observation::{self as observation, Scope, exact, instant, reference},
    work::{self, id, qty, r, revision, sql, text},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap,BTreeSet};

pub(crate) const PUBLISH: &str = "PublishStandingMandate";
pub(crate) const RECORD: &str = "RecordTriggerCandidate";
pub(crate) const ADMIT: &str = "AdmitTriggeredWork";
pub(crate) const SCAN: &str = "ScanStandingMandate";
pub(crate) const STOP: &str = "StopStandingMandate";
pub(crate) const REFERENCE_RESOURCE: &str = "SUP-01/SKU-01";
const RESOURCES: [&str; 4] = [REFERENCE_RESOURCE, "SUP-01/SKU-02", "SUP-01/SKU-03", "SUP-01/SKU-04"];
const SERIES: &str = "supplier-risk-slots/1";
const TEMPLATE: &str = "risk-review/1";
pub(crate) const MANAGED_TEMPLATE: &str = "risk-review-managed/1";
const RULE: &str = "inventory-threshold-15/1";
const LOWER_RULE: &str = "inventory-threshold-10/1";
const STOP_POLICY: &str = "COMPLETE_INDEPENDENT_WORK";
pub(crate) const SLOT_SECONDS: u64 = 30;
pub(crate) const DEMAND: i64 = 15;
const TICK_SECONDS: u64 = 15;
const WINDOW_SECONDS: u64 = 90;
const WORK_SECONDS: u64 = 180;
const UNITS: i64 = 16;
type Result<T> = std::result::Result<T, String>;

pub(crate) mod c_authority;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Registration {
    mandate: String,
    publisher: String,
    owner: String,
    source: String,
    stream: String,
    resource: String,
    budget: String,
    grant: String,
    admission_principals: BTreeSet<String>,
    not_after: String,
    #[serde(default, skip_serializing_if = "is_false")]
    managed_execution: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    asset_group: Option<crate::skill_trial::standing_wait::Config>,
    #[serde(default, skip_serializing_if = "is_false")]
    single_inflight: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authority_issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    alternate_sources: Vec<SourceChoice>,
}

#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct SourceChoice { source:String, stream:String }

fn is_false(value: &bool) -> bool { !*value }

pub(crate) struct Authority<'a> {
    registration: &'a Registration,
    sources: &'a [observation::Registration],
    trust_pin: Option<String>,
}

impl Registration {
    pub(crate) fn for_source<'a>(
        registrations: &'a [Self],
        sources: &'a [observation::Registration],
        issuers: &BTreeMap<String,c_authority::Issuer>,
        c: &VerifiedContext,
        p: &Value,
    ) -> Result<Option<Authority<'a>>> {
        let matching = registrations.iter().find(|reg| reg.scopes(c).iter().any(|scope|
            ["sourceRef","sourceStreamRef","resourceRef"].iter().all(|key|scope[key]==p[key])));
        matching
            .map(|reg| Self::select(registrations, sources, issuers,c, &r(c, &reg.mandate)))
            .transpose()
    }
    pub(crate) fn select<'a>(
        registrations: &'a [Self],
        sources: &'a [observation::Registration],
        issuers: &BTreeMap<String,c_authority::Issuer>,
        c: &VerifiedContext,
        mandate: &Value,
    ) -> Result<Authority<'a>> {
        if !reference(mandate)
            || mandate["tenantId"] != c.tenant
            || mandate["authorityDomain"] != c.domain
        {
            return Err("NOT_VISIBLE".into());
        }
        let name = text(mandate, "objectId")?;
        let mut matches = registrations.iter().filter(|reg| reg.mandate == name);
        let registration = matches.next().ok_or("NOT_VISIBLE")?;
        if matches.next().is_some()
            || !RESOURCES.contains(&registration.resource.as_str())
            || registration.owner != OWNER
            || registration.publisher == registration.source
            || registration.managed_execution && registration.resource != REFERENCE_RESOURCE
            || registration.asset_group.is_some() && !registration.managed_execution
            || registration.admission_principals.is_empty()
            || registration.alternate_sources.len()>3
            || registration
                .admission_principals
                .contains(&registration.source)
        {
            return Err("INVALID_HOST_CONFIGURATION".into());
        }
        instant(&registration.not_after).map_err(|_| "INVALID_HOST_CONFIGURATION")?;
        if let Some(config) = &registration.asset_group {
            config.validate().map_err(|_| "INVALID_HOST_CONFIGURATION")?;
        }
        Ok(Authority {
            registration,
            sources,
            trust_pin:registration.authority_issuer.as_ref().and_then(|issuer|issuers.get(issuer).map(|cfg|(issuer,cfg)))
                .map(|(issuer,cfg)|cfg.pin(issuer)).transpose()?,
        })
    }

    fn scope(&self, c: &VerifiedContext) -> Value {
        json!({"sourceRef":r(c,&self.source),"sourceStreamRef":r(c,&self.stream),"resourceRef":r(c,&self.resource)})
    }

    fn scopes(&self,c:&VerifiedContext) -> Vec<Value> {
        let mut scopes=vec![self.scope(c)];
        scopes.extend(self.alternate_sources.iter().map(|s|
            json!({"sourceRef":r(c,&s.source),"sourceStreamRef":r(c,&s.stream),"resourceRef":r(c,&self.resource)})));
        scopes
    }
}

impl Authority<'_> {
    pub(crate) fn authorize(&self, c: &VerifiedContext, operation: &str) -> Result<()> {
        let reg = self.registration;
        let allowed = match operation {
            PUBLISH | STOP => c.principal == reg.publisher,
            RECORD | ADMIT | SCAN => reg.admission_principals.contains(&c.principal),
            "read" => {
                c.principal == reg.owner
                    || c.principal == reg.publisher
                    || reg.admission_principals.contains(&c.principal)
            }
            "dispatch" => reg.admission_principals.contains(&c.principal)
                || reg.managed_execution && c.principal == reg.owner,
            _ => false,
        };
        let permission = match operation {
            "read" => "standing.read",
            "dispatch" => "standing.dispatch",
            _ => permission(operation).ok_or("UNSUPPORTED")?,
        };
        if !allowed || !c.permissions.contains(permission) || !c.can_read_results {
            return Err("NOT_VISIBLE".into());
        }
        Ok(())
    }
}

pub(crate) fn original_access(db: &Connection, c: &VerifiedContext, request: &str) -> Result<()> {
    let owns: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM command_results r JOIN facts f
         USING(tenant_id,domain_id,commit_seq) WHERE r.tenant_id=?1 AND r.domain_id=?2
         AND r.logical_client_id=?3 AND r.request_id=?4 AND f.event_index=0 AND f.principal=?5)",
            params![c.tenant, c.domain, c.logical_client, request, c.principal],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if !owns || !c.permissions.contains("standing.read") {
        return Err("NOT_VISIBLE".into());
    }
    Ok(())
}

pub(crate) fn permission(operation: &str) -> Option<&'static str> {
    Some(match operation {
        PUBLISH => "standing.publish",
        STOP => "standing.stop",
        RECORD | SCAN => "standing.trigger",
        ADMIT => "standing.admit",
        _ => return None,
    })
}

pub(crate) fn validate(command: &Value) -> Result<()> {
    let kind = text(command, "payloadType")?;
    let p = &command["payload"];
    let (keys, refs): (&[&str], &[&str]) = match kind {
        PUBLISH => (
            &[
                "mandateRef",
                "templateRef",
                "triggerMode",
                "triggerRuleRef",
                "effectiveFromSlot",
                "admissionGrantRef",
                "ownerRef",
                "scope",
                "budgetRef",
                "validFrom",
                "validUntil",
                "stopPolicy",
            ],
            &[
                "mandateRef",
                "templateRef",
                "triggerRuleRef",
                "admissionGrantRef",
                "ownerRef",
                "budgetRef",
            ],
        ),
        RECORD if p["branch"] == "EVENT" => (
            &["mandateRef", "branch", "observationRefs"],
            &["mandateRef"],
        ),
        RECORD if p["branch"] == "TICK" => (
            &[
                "mandateRef",
                "branch",
                "resourceRef",
                "slotStartUtc",
                "observationRefs",
            ],
            &["mandateRef", "resourceRef"],
        ),
        ADMIT => (&["candidateRef"], &["candidateRef"]),
        SCAN => (&["mandateRef", "limit"], &["mandateRef"]),
        STOP => (
            &["mandateRef", "scope", "causeRef"],
            &["mandateRef", "causeRef"],
        ),
        _ => return Err("INVALID_CONTRACT:standing command".into()),
    };
    crate::risk_s1::validate_frame(
        command,
        observation::EXTENSION,
        kind,
        if kind == ADMIT {
            "candidate"
        } else {
            "mandate"
        },
    )?;
    let mut full_keys = keys.to_vec();
    if kind == PUBLISH && (p.get("resumeFromSlot").is_some() || p.get("closureRef").is_some()) {
        full_keys.extend(["resumeFromSlot", "closureRef"]);
        if !reference(&p["closureRef"]) {
            return Err("INVALID_CONTRACT:closureRef".into());
        }
        instant(text(p, "resumeFromSlot")?)?;
    }
    if !exact(p, &full_keys)
        || !refs.iter().all(|key| reference(&p[*key]))
        || kind != ADMIT && p["mandateRef"] != command["targetRef"]
    {
        return Err("INVALID_CONTRACT:standing payload".into());
    }
    if kind == PUBLISH || kind == STOP {
        if !exact(
            &p["scope"],
            &["sourceRef", "sourceStreamRef", "resourceRef"],
        ) || !["sourceRef", "sourceStreamRef", "resourceRef"]
            .iter()
            .all(|key| reference(&p["scope"][*key]))
        {
            return Err("INVALID_CONTRACT:standing scope".into());
        }
    }
    if kind == PUBLISH {
        for field in ["effectiveFromSlot", "validFrom", "validUntil"] {
            instant(text(p, field)?)?;
        }
    }
    if kind == RECORD {
        let refs = p["observationRefs"]
            .as_array()
            .ok_or("INVALID_CONTRACT:observationRefs")?;
        if !refs.iter().all(reference)
            || p["branch"] == "EVENT" && (refs.len() != 2 || refs[0] == refs[1])
            || p["branch"] == "TICK" && refs.len() > 1
        {
            return Err("INVALID_CONTRACT:observationRefs".into());
        }
        if p["branch"] == "TICK" {
            instant(text(p, "slotStartUtc")?)?;
        }
    }
    Ok(())
}

pub(crate) fn guard_legacy(db: &Connection, c: &VerifiedContext, payload: &Value) -> Result<()> {
    // In the frozen reference R profile, the purpose selects the route and the
    // R verifier fixes SUP-01/SKU-01. Caller-supplied data hints cannot narrow it.
    if payload["contract"]["purpose"] == PURPOSE && db.query_row(
        "SELECT EXISTS(SELECT 1 FROM standing_mandates WHERE tenant_id=?1 AND domain_id=?2 AND resource_id=?3)",
        params![c.tenant,c.domain,REFERENCE_RESOURCE], |row| row.get::<_,bool>(0),
    ).map_err(sql)? {
        return Err("STANDING_ADMISSION_REQUIRED".into());
    }
    Ok(())
}

pub(crate) fn guard_budget(db: &Connection, c: &VerifiedContext, scope: &str) -> Result<()> {
    if db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM standing_mandates
        WHERE tenant_id=?1 AND domain_id=?2 AND budget_id=?3)",
            params![c.tenant, c.domain, scope],
            |row| row.get::<_, bool>(0),
        )
        .map_err(sql)?
    {
        return Err("STANDING_BUDGET_RESERVED".into());
    }
    Ok(())
}

pub(crate) fn accepted_at(
    db: &Connection,
    c: &VerifiedContext,
    work: &str,
) -> Result<Option<String>> {
    db.query_row("SELECT accepted_at FROM standing_admissions WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",
        params![c.tenant,c.domain,work], |row| row.get(0)).optional().map_err(sql)
}

pub(crate) struct WorkSource {
    pub resource: String,
    pub stream: String,
    pub source: String,
}

pub(crate) fn work_scope(db: &Connection, c: &VerifiedContext, work: &str) -> Result<Option<WorkSource>> {
    db.query_row("SELECT m.resource_id,
        json_extract(CAST(v.body AS TEXT),'$.policy.scope.sourceStreamRef.objectId'),
        json_extract(CAST(v.body AS TEXT),'$.policy.scope.sourceRef.objectId')
        FROM standing_admissions a JOIN standing_candidates q USING(tenant_id,domain_id,candidate_id)
        JOIN standing_mandates m USING(tenant_id,domain_id,mandate_id)
        JOIN standing_mandate_versions v ON v.tenant_id=q.tenant_id AND v.domain_id=q.domain_id
          AND v.mandate_id=q.mandate_id AND v.revision=q.slot_rule_revision
        WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.work_id=?3",
        params![c.tenant,c.domain,work], |row| Ok(WorkSource {
            resource: row.get(0)?, stream: row.get(1)?, source: row.get(2)?,
        })).optional().map_err(sql)
}

fn digest(value: &Value) -> Result<String> {
    Ok(hash_bytes(&canonical(value)?))
}

fn threshold(policy:&Value) -> Result<i64> {
    match id(policy,"triggerRuleRef")? {
        RULE=>Ok(DEMAND), LOWER_RULE=>Ok(10), _=>Err("INVALID_CONTRACT:standing rule".into())
    }
}

fn rule_digest(c: &VerifiedContext, demand:i64) -> Result<String> {
    digest(
        &json!({"seriesRef":r(c,SERIES),"widthSeconds":SLOT_SECONDS.to_string(),
        "tickSeconds":TICK_SECONDS.to_string(),"notAfterSeconds":WINDOW_SECONDS.to_string(),
        "demand":demand.to_string(),"triggerMode":"EVENT_OR_TICK"}),
    )
}

fn template_digest(c: &VerifiedContext, resource: &str, template: &str) -> Result<String> {
    digest(&contract(c, resource, "1970-01-01T00:00:00.000Z", template))
}

fn registration_digest(reg: &Registration) -> Result<String> {
    digest(&serde_json::to_value(reg).map_err(|err| err.to_string())?)
}

fn contract(c: &VerifiedContext, resource: &str, end: &str, template: &str) -> Value {
    let general = json!({"allowedRefs":[],"purposes":[]});
    let mut body = json!({"mode":"DISCOVERY","purpose":PURPOSE,"goal":"Assess supplier inventory risk",
        "nonGoals":["No purchase approval or execution"],"ownerRef":r(c,OWNER),
        "dataScope":{"allowedRefs":[r(c,resource)],"purposes":[PURPOSE]},
        "toolScope":general,"modelScope":general,
        "delegationScope":{"allowedPrincipals":[r(c,OWNER)],"maxDepth":"0","maxChildren":"0"},
        "resourceLimits":[{"dimension":"MODEL","unit":"TEST_UNITS","amount":UNITS.to_string()}],"deadline":end,
        "stopConditions":[],"criteria":[],"closeRules":{"requireAcceptedDelivery":true,"allowUnresolvedWithOwner":true},
        "recoveryPolicy":{"ownerRef":r(c,OWNER),"queryContractRef":r(c,"query-contract"),
            "maxAutomaticQueries":"8","queryReserve":[]},
        "amendmentRules":{"decisionRole":"approver","requireImpactReview":true},
        "adaptiveBounds":{"maxCandidates":"4","maxNoProgressRounds":"2","maxChildDepth":"0","maxChildren":"0"}});
    if template == MANAGED_TEMPLATE {
        body["toolScope"] = json!({"allowedRefs":[r(c,"native.model.1")],"purposes":[PURPOSE]});
        body["modelScope"] = json!({"allowedRefs":[r(c,"deepseek-flash")],"purposes":[PURPOSE]});
    }
    body
}

pub(crate) fn managed_risk_grant(db: &Connection, c: &VerifiedContext, work: &str, principal: &str, permission: &str) -> Result<Option<String>> {
    let asset_bind = principal == "risk-coordinator" && permission == "asset.skill.decide";
    if !c.active_principals.contains(OWNER) || !asset_bind && !matches!((principal, permission),
        ("risk-coordinator", "risk.s1" | "plan.edit") |
        ("inventory-source" | "risk-runner" | "risk-reviewer" | "risk-acceptor", "risk.s1")) {
        return Ok(None);
    }
    db.query_row("SELECT json_extract(CAST(v.body AS TEXT),'$.policy.validUntil') FROM standing_admissions a
        JOIN standing_candidates q USING(tenant_id,domain_id,candidate_id)
        JOIN standing_mandate_versions v ON v.tenant_id=q.tenant_id AND v.domain_id=q.domain_id
          AND v.mandate_id=q.mandate_id AND v.revision=q.slot_rule_revision
        JOIN work_items w ON w.tenant_id=a.tenant_id AND w.domain_id=a.domain_id AND w.work_id=a.work_id
        WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.work_id=?3 AND w.owner=?5 AND w.contract_revision=0
          AND json_extract(CAST(v.body AS TEXT),'$.policy.templateRef.objectId')=?4
          AND json_extract(CAST(v.body AS TEXT),'$.policy.validUntil')>?6
          AND (NOT ?7 OR EXISTS(SELECT 1 FROM standing_asset_waits s
              WHERE s.tenant_id=a.tenant_id AND s.domain_id=a.domain_id AND s.work_id=a.work_id))",
        params![c.tenant,c.domain,work,MANAGED_TEMPLATE,OWNER,c.now,asset_bind], |row| row.get(0)).optional().map_err(sql)
}

fn authority_head(db: &Connection, c: &VerifiedContext) -> Result<Option<(i64, String)>> {
    db.query_row("SELECT d.sequence,d.decision_id FROM revocation_watermarks w JOIN adopted_decisions d
        ON d.tenant_id=w.tenant_id AND d.domain_id=w.domain_id
        AND d.issuer_id=w.issuer_id AND d.sequence=w.contiguous_version
        WHERE w.tenant_id=?1 AND w.domain_id=?2 AND w.gap=0 AND d.effect='ALLOW' AND d.not_after>?3",
        params![c.tenant,c.domain,c.now], |row| Ok((row.get(0)?,row.get(1)?))).optional().map_err(sql)
}

fn revoked(db: &Connection, c: &VerifiedContext, floor: i64) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM adopted_decisions WHERE tenant_id=?1 AND domain_id=?2
        AND effect='DENY' AND sequence>?3)",
        params![c.tenant, c.domain, floor],
        |row| row.get(0),
    )
    .map_err(sql)
}

fn publish(db: &Connection, c: &VerifiedContext, cmd: &Value, a: &Authority<'_>) -> Result<Value> {
    let reg = a.registration;
    let p = &cmd["payload"];
    let mandate = &reg.mandate;
    let template = id(p, "templateRef")?;
    let demand=threshold(p)?;
    if !reg.scopes(c).contains(&p["scope"])
        || id(p, "ownerRef")? != reg.owner
        || id(p, "budgetRef")? != reg.budget
        || id(p, "admissionGrantRef")? != reg.grant
        || p["triggerMode"] != "EVENT_OR_TICK"
        || !(template == TEMPLATE || template == MANAGED_TEMPLATE && reg.managed_execution)
        || reg.asset_group.is_some() && template != MANAGED_TEMPLATE
        || p["stopPolicy"] != STOP_POLICY
    {
        return Err("INVALID_CONTRACT:standing registration".into());
    }
    let from = text(p, "validFrom")?;
    let until = text(p, "validUntil")?;
    let effective = text(p, "effectiveFromSlot")?;
    let start = utc_seconds(effective)?;
    let now = utc_seconds(&c.now)?;
    if start % SLOT_SECONDS != 0
        || start < now - now % SLOT_SECONDS
        || until <= c.now.as_str()
        || until <= from
        || until <= effective
        || until > reg.not_after.as_str()
    {
        return Err("INVALID_CONTRACT:standing validity".into());
    }
    if !Scope::parse(&p["scope"],c)?.registered(a.sources)
        || !c.active_principals.contains(id(&p["scope"],"sourceRef")?)
        || !c.active_principals.contains(&reg.owner)
        || !crate::authority::allowed(db, c)?
    {
        return Err("DOMAIN_EXECUTION_DENIED".into());
    }
    let scoped = c_authority::head(db,c,a)?;
    if c_authority::required(db,c,reg)? && scoped.as_ref().is_none_or(|(_,grant)|
        text(grant,"notAfter").map_or(true,|expires| expires<=effective || expires<=from)) {
        return Err("AUTHORIZATION_UNAVAILABLE".into());
    }
    let current: Option<(i64,i64,i64,String,Option<String>)> = db.query_row(
        "SELECT m.head_revision,m.authority_floor,v.effective_slot,m.budget_id,json_extract(CAST(v.body AS TEXT),'$.scopedIssuer') FROM standing_mandates m
         JOIN standing_mandate_versions v USING(tenant_id,domain_id,mandate_id)
         WHERE m.tenant_id=?1 AND m.domain_id=?2 AND m.mandate_id=?3 AND v.revision=m.head_revision",
        params![c.tenant,c.domain,mandate], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?)),
    ).optional().map_err(sql)?;
    let previous = current.as_ref().map_or(0, |row| row.0);
    revision(cmd, "mandate", mandate, previous)?;
    let version = previous.checked_add(1).ok_or("MAINTENANCE_REQUIRED")?;
    let mut resumed = None;
    if let Some((_, floor, last, budget, issuer)) = current {
        if start <= now - now % SLOT_SECONDS
            || start as i64 <= last
            || budget != reg.budget
            || issuer.is_some() && issuer != reg.authority_issuer
            || p.get("resumeFromSlot").is_none() && revoked(db, c, floor)?
        {
            return Err("CONFLICT_HELD".into());
        }
        resumed = control::resume(db, c, mandate, p, start)?;
        db.execute("UPDATE standing_mandates SET head_revision=?4 WHERE tenant_id=?1 AND domain_id=?2 AND mandate_id=?3",
            params![c.tenant,c.domain,mandate,version]).map_err(sql)?;
    } else {
        if p.get("resumeFromSlot").is_some() {
            return Err("CONFLICT_HELD".into());
        }
        let available = db.query_row("SELECT available=approved AND approved>=?4 AND NOT EXISTS(
          SELECT 1 FROM root_grants g WHERE g.tenant_id=s.tenant_id AND g.domain_id=s.domain_id AND g.scope_id=s.scope_id)
          FROM resource_scopes s WHERE tenant_id=?1 AND domain_id=?2 AND scope_id=?3 AND dimension='MODEL' AND unit='TEST_UNITS'",
            params![c.tenant,c.domain,reg.budget,UNITS], |row| row.get::<_,bool>(0)).optional().map_err(sql)?;
        if available != Some(true) {
            return Err("EVIDENCE_REQUIRED".into());
        }
        let floor = authority_head(db, c)?.map_or(0, |row| row.0);
        db.execute(
            "INSERT INTO standing_mandates VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![
                c.tenant,
                c.domain,
                mandate,
                reg.resource,
                reg.budget,
                version,
                floor
            ],
        )
        .map_err(sql)?;
    }
    let mut version_body = json!({"policy":p,"admissionPrincipals":scoped.as_ref().map_or_else(||json!(reg.admission_principals),
        |(_,grant)|grant["admissionPrincipals"].clone()),"scopedIssuer":reg.authority_issuer});
    if let Some(config) = &reg.asset_group {
        version_body["assetConfigurationDigest"] = json!(digest(&serde_json::to_value(config).map_err(|_| "INVALID_HOST_CONFIGURATION")?)?);
    }
    db.execute(
        "INSERT INTO standing_mandate_versions VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![
            c.tenant,
            c.domain,
            mandate,
            version,
            start as i64,
            c.principal,
            template_digest(c, &reg.resource, template)?,
            rule_digest(c,demand)?,
            registration_digest(reg)?,
            canonical(&version_body)?
        ],
    )
    .map_err(sql)?;
    let mut result = json!({"mandateRef":r(c,mandate),"revision":version.to_string(),"status":"ACTIVE",
        "effectiveFromSlot":p["effectiveFromSlot"]});
    if let Some(fields) = resumed.and_then(|value| value.as_object().cloned()) {
        result
            .as_object_mut()
            .ok_or("STORAGE_ERROR:missing publication receipt")?
            .extend(fields);
    }
    Ok(result)
}

struct Rule {
    revision: i64,
    authority_floor: i64,
    template_digest: String,
    rule_digest: String,
    policy: Value,
    admission_principals: BTreeSet<String>,
    scoped_issuer: Option<String>,
    asset_configuration_digest: Option<String>,
}

impl Rule {
    fn authorize_admission(&self, c: &VerifiedContext) -> Result<()> {
        if self.admission_principals.contains(&c.principal) {
            Ok(())
        } else {
            Err("NOT_VISIBLE".into())
        }
    }
}

fn rule(db: &Connection, c: &VerifiedContext, mandate: &str, slot: u64) -> Result<Rule> {
    let (version, floor, template, rules, policy): (i64, i64, String, String, Vec<u8>) = db.query_row(
        "SELECT v.revision,m.authority_floor,v.template_digest,v.rule_digest,v.body
           FROM standing_mandate_versions v JOIN standing_mandates m
           USING(tenant_id,domain_id,mandate_id) WHERE v.tenant_id=?1 AND v.domain_id=?2 AND v.mandate_id=?3
           AND v.effective_slot<=?4 ORDER BY v.effective_slot DESC LIMIT 1",
        params![c.tenant,c.domain,mandate,slot as i64],
        |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?)),
    ).optional().map_err(sql)?.ok_or("SLOT_OUTSIDE_MANDATE")?;
    let body = parse_strict(&policy)?;
    let admission_principals = serde_json::from_value(body["admissionPrincipals"].clone())
        .map_err(|_| "STORAGE_ERROR:invalid standing mandate principals")?;
    Ok(Rule {
        revision: version,
        authority_floor: floor,
        template_digest: template,
        rule_digest: rules,
        policy: body["policy"].clone(),
        admission_principals,
        scoped_issuer:body["scopedIssuer"].as_str().map(str::to_owned),
        asset_configuration_digest:body["assetConfigurationDigest"].as_str().map(str::to_owned),
    })
}

struct Candidate {
    id: String,
    slot: u64,
    rule: i64,
    version: i64,
    body: Value,
}

impl Candidate {
    fn load(
        db: &Connection,
        c: &VerifiedContext,
        mandate: &str,
        candidate: &str,
    ) -> Result<Option<Self>> {
        let row: Option<(i64, i64, i64, Vec<u8>)> = db
            .query_row(
                "SELECT slot_start,slot_rule_revision,revision,body FROM standing_candidates
             WHERE tenant_id=?1 AND domain_id=?2 AND candidate_id=?3 AND mandate_id=?4",
                params![c.tenant, c.domain, candidate, mandate],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(sql)?;
        row.map(|(slot, rule, version, body)| {
            Ok(Self {
                id: candidate.to_owned(),
                slot: slot
                    .try_into()
                    .map_err(|_| "STORAGE_ERROR:invalid standing slot")?,
                rule,
                version,
                body: parse_strict(&body)?,
            })
        })
        .transpose()
    }

    fn terminal(&self) -> bool {
        matches!(
            self.body["state"].as_str(),
            Some("ADMITTED" | "REJECTED" | "EXPIRED")
        )
    }

    fn persist(
        &mut self,
        db: &Connection,
        c: &VerifiedContext,
        a: &Authority<'_>,
        decision: Value,
    ) -> Result<Value> {
        if self.body == decision {
            return Ok(self.projection());
        }
        let state = text(&decision, "state")?;
        let review = decision["nextReviewAt"].as_str();
        let until = utc_from_seconds(self.slot + WINDOW_SECONDS);
        if self.body.is_null() {
            db.execute(
                "INSERT INTO standing_candidates VALUES(?1,?2,?3,?4,?5,?6,0,?7,?8,?9,?10)",
                params![
                    c.tenant,
                    c.domain,
                    self.id,
                    a.registration.mandate,
                    self.slot as i64,
                    self.rule,
                    state,
                    until,
                    review,
                    canonical(&decision)?
                ],
            )
            .map_err(sql)?;
        } else {
            self.version = self.version.checked_add(1).ok_or("MAINTENANCE_REQUIRED")?;
            db.execute(
                "UPDATE standing_candidates SET revision=?4,state=?5,next_review_at=?6,body=?7
                WHERE tenant_id=?1 AND domain_id=?2 AND candidate_id=?3",
                params![
                    c.tenant,
                    c.domain,
                    self.id,
                    self.version,
                    state,
                    review,
                    canonical(&decision)?
                ],
            )
            .map_err(sql)?;
        }
        self.body = decision;
        Ok(self.projection())
    }

    fn projection(&self) -> Value {
        let mut out = self.body.clone();
        out["revision"] = json!(self.version.to_string());
        out
    }
}

fn state(
    c: &VerifiedContext,
    reg: &Registration,
    candidate: &Candidate,
    state: &str,
    reason: Option<&str>,
    next: Option<String>,
    basis: Option<Value>,
) -> Value {
    let branch = basis.as_ref().and_then(|basis| basis["branch"].as_str());
    json!({"mandateRef":r(c,&reg.mandate),"candidateRef":r(c,&candidate.id),"ownerRef":r(c,&reg.owner),
        "resourceRef":r(c,&reg.resource),"triggerSeriesRef":r(c,SERIES),"slotStartUtc":utc_from_seconds(candidate.slot),
        "notAfter":utc_from_seconds(candidate.slot+WINDOW_SECONDS),"slotRuleRevision":candidate.rule.to_string(),
        "state":state,"reasonCode":reason,"nextReviewAt":next,"selectedBranch":branch,"basis":basis})
}

fn evaluate(
    db: &Connection,
    c: &VerifiedContext,
    a: &Authority<'_>,
    candidate: &Candidate,
    rule: &Rule,
) -> Result<Value> {
    let reg = a.registration;
    let slot = candidate.slot;
    let now = utc_seconds(&c.now)?;
    let wait = |reason: &str, at: u64| {
        state(
            c,
            reg,
            candidate,
            "WAITING",
            Some(reason),
            Some(utc_from_seconds(at.min(slot + WINDOW_SECONDS))),
            None,
        )
    };
    if let Some(control) = control::current(db, c, &reg.mandate)?
        && control.closes(slot as i64)
    {
        return Ok(state(
            c,
            reg,
            candidate,
            "REJECTED",
            Some(control.reason()),
            None,
            None,
        ));
    }
    if now >= slot + WINDOW_SECONDS {
        return Ok(state(
            c,
            reg,
            candidate,
            "EXPIRED",
            Some("SLOT_EXPIRED"),
            None,
            None,
        ));
    }
    if revoked(db, c, rule.authority_floor)? {
        return Ok(state(
            c,
            reg,
            candidate,
            "REJECTED",
            Some("AUTHORITY_REVOKED"),
            None,
            None,
        ));
    }
    let validity = &rule.policy;
    let template = id(&rule.policy,"templateRef")?;
    let demand=threshold(validity)?;
    if rule.template_digest != template_digest(c, &reg.resource, template)? || rule.rule_digest != rule_digest(c,demand)?
        || template == MANAGED_TEMPLATE && !reg.managed_execution {
        return Ok(wait("STANDING_INSTALLATION_MISMATCH", now + 1));
    }
    if !reg.scopes(c).contains(&validity["scope"])
        || id(validity, "admissionGrantRef")? != reg.grant
        || text(validity, "validUntil")? <= c.now.as_str()
        || text(validity, "validFrom")? > c.now.as_str()
        || reg.not_after <= c.now
        || !c.active_principals.contains(&reg.owner)
        || !crate::authority::allowed(db, c)?
    {
        return Ok(wait("AUTHORIZATION_UNAVAILABLE", now + 1));
    }
    if rule.scoped_issuer.is_some() && rule.scoped_issuer != reg.authority_issuer
        || c_authority::required(db,c,reg)? && c_authority::head(db,c,a)?.is_none_or(|(_,grant)|
        !grant["admissionPrincipals"].as_array().is_some_and(|roles|roles.contains(&json!(c.principal)))) {
        return Ok(wait("AUTHORIZATION_UNAVAILABLE",now+1));
    }
    let source = &validity["scope"];
    let scope = Scope::parse(source, c)?;
    if !scope.registered(a.sources) || !c.active_principals.contains(id(source,"sourceRef")?) {
        return Ok(wait("SOURCE_UNAVAILABLE", now + 1));
    }
    let head = observation::head(db, c, scope)?;
    if head["eligibility"] != "CURRENT" {
        let reason = match head["eligibility"].as_str() {
            Some("SOURCE_GAP") => "SOURCE_GAP",
            Some("DISPUTED") => "SOURCE_DISPUTED",
            _ => "INVENTORY_NOT_CURRENT",
        };
        return Ok(wait(reason, now + 1));
    }
    if qty(&head["current"], "onHand")? < demand
        && let Some(basis) = scope.event_basis(
            db,
            c,
            &utc_from_seconds(slot),
            &utc_from_seconds(slot + SLOT_SECONDS),
            &reg.mandate,
            demand,
        )?
    {
        return Ok(state(c, reg, candidate, "PENDING", None, None, Some(basis)));
    }
    if now < slot + TICK_SECONDS {
        return Ok(wait("TICK_NOT_DUE", slot + TICK_SECONDS));
    }
    let basis = json!({"branch":"TICK","facts":[head["current"]],"dueAt":utc_from_seconds(slot+TICK_SECONDS)});
    Ok(state(c, reg, candidate, "PENDING", None, None, Some(basis)))
}

fn record(db: &Connection, c: &VerifiedContext, cmd: &Value, a: &Authority<'_>) -> Result<Value> {
    let reg = a.registration;
    let p = &cmd["payload"];
    let slot = if p["branch"] == "EVENT" {
        let after=text(&p["observationRefs"][1],"objectId")?;
        let date:String=db.query_row("SELECT effective_at FROM standing_observations WHERE tenant_id=?1 AND domain_id=?2 AND observation_id=?3",
            params![c.tenant,c.domain,after],|r|r.get(0)).optional().map_err(sql)?.ok_or("TRIGGER_NOT_ELIGIBLE")?;
        let at=utc_seconds(&date)?;
        at-at%SLOT_SECONDS
    } else {
        if id(p, "resourceRef")? != reg.resource {
            return Err("NOT_VISIBLE".into());
        }
        utc_seconds(text(p, "slotStartUtc")?)?
    };
    if slot % SLOT_SECONDS != 0 || slot > utc_seconds(&c.now)? {
        return Err("SLOT_NOT_OPEN".into());
    }
    let rule = rule(db, c, &reg.mandate, slot)?;
    let scoped=Scope::parse(&rule.policy["scope"],c)?;
    if p["branch"]=="EVENT" {
        scoped.event_slot(db,c,&p["observationRefs"],threshold(&rule.policy)?)?;
    } else {
        scoped.check_observation_refs(db,c,&p["observationRefs"])?;
    }
    revision(cmd, "mandate", &reg.mandate, rule.revision)?;
    rule.authorize_admission(c)?;
    record_slot(db, c, a, slot, &rule)
}

fn record_slot(
    db: &Connection,
    c: &VerifiedContext,
    a: &Authority<'_>,
    slot: u64,
    rule: &Rule,
) -> Result<Value> {
    let reg = a.registration;
    let key = object_id(
        "standing-candidate",
        &[&reg.mandate, &reg.resource, SERIES, &slot.to_string()],
    );
    let mut candidate = Candidate::load(db, c, &reg.mandate, &key)?.unwrap_or(Candidate {
        id: key,
        slot,
        rule: rule.revision,
        version: 0,
        body: Value::Null,
    });
    if candidate.terminal() {
        return Ok(candidate.projection());
    }
    if candidate.body.is_null()
        && let Some((first, disposition)) = scan::range_for(db, c, &reg.mandate, slot)?
    {
        let mut decision = state(
            c,
            reg,
            &candidate,
            if disposition == "CLOSED" {
                "REJECTED"
            } else {
                "EXPIRED"
            },
            Some(if disposition == "CLOSED" {
                "SLOT_CLOSED"
            } else {
                "SCAN_WINDOW_MISSED"
            }),
            None,
            None,
        );
        decision["scanRangeRef"] = r(c, &scan::range_id(&reg.mandate, first));
        return Ok(decision);
    }
    let mut decision = evaluate(db, c, a, &candidate, rule)?;
    if decision["state"] == "PENDING"
        && candidate.body["reasonCode"] == "CAPACITY_UNAVAILABLE"
        && !capacity_available(db, c, reg)?
    {
        decision["state"] = json!("WAITING");
        decision["reasonCode"] = json!("CAPACITY_UNAVAILABLE");
        decision["nextReviewAt"] = candidate.body["nextReviewAt"].clone();
    }
    candidate.persist(db, c, a, decision)
}

fn capacity_available(db: &Connection, c: &VerifiedContext, reg: &Registration) -> Result<bool> {
    let available = db.query_row("SELECT EXISTS(SELECT 1 FROM resource_scopes s
        WHERE s.tenant_id=?1 AND s.domain_id=?2 AND s.scope_id=?3 AND s.dimension='MODEL' AND s.unit='TEST_UNITS'
        AND s.available>=?4) AND (SELECT count(*) FROM work_items w
        WHERE w.tenant_id=?1 AND w.domain_id=?2 AND w.commitment<>'CLOSED'
        AND EXISTS(SELECT 1 FROM standing_admissions a WHERE a.tenant_id=w.tenant_id
        AND a.domain_id=w.domain_id AND a.work_id=w.work_id))<4
        AND (NOT ?5 OR NOT EXISTS(
            SELECT 1 FROM standing_candidates q JOIN standing_admissions a USING(tenant_id,domain_id,candidate_id)
            JOIN work_items w USING(tenant_id,domain_id,work_id)
            JOIN allocations b USING(tenant_id,domain_id,allocation_id)
            WHERE q.tenant_id=?1 AND q.domain_id=?2 AND q.mandate_id=?6
              AND (w.commitment<>'CLOSED' OR b.approved<>b.charged OR b.outstanding<>0 OR b.child_net<>0)))",
        params![c.tenant,c.domain,reg.budget,UNITS,reg.single_inflight,reg.mandate], |row| row.get::<_,bool>(0)).map_err(sql)?;
    Ok(available && work::work_capacity(db, c)?)
}

fn admission(db: &Connection, c: &VerifiedContext, candidate: &str) -> Result<Option<Value>> {
    let body: Option<Vec<u8>> = db.query_row(
        "SELECT body FROM standing_admissions WHERE tenant_id=?1 AND domain_id=?2 AND candidate_id=?3",
        params![c.tenant,c.domain,candidate], |row| row.get(0),
    ).optional().map_err(sql)?;
    body.as_deref().map(parse_strict).transpose()
}

fn admit(db: &Connection, c: &VerifiedContext, cmd: &Value, a: &Authority<'_>) -> Result<Value> {
    let reg = a.registration;
    let key = id(&cmd["payload"], "candidateRef")?;
    if cmd["expectedVersions"]["candidate"]["ref"] != cmd["payload"]["candidateRef"] {
        return Err("VERSION_CONFLICT".into());
    }
    let mut candidate = Candidate::load(db, c, &reg.mandate, key)?.ok_or("NOT_VISIBLE")?;
    if candidate.body["state"] == "ADMITTED" {
        a.authorize(c, "read")?;
        return admission(db, c, key)?.ok_or("STORAGE_ERROR:standing admission missing".into());
    }
    if candidate.terminal() {
        a.authorize(c, "read")?;
        return Ok(candidate.projection());
    }
    revision(cmd, "candidate", key, candidate.version)?;
    let rule = rule(db, c, &reg.mandate, candidate.slot)?;
    rule.authorize_admission(c)?;
    if candidate.rule != rule.revision {
        return Err("STORAGE_ERROR:standing rule changed".into());
    }
    let mut decision = evaluate(db, c, a, &candidate, &rule)?;
    if decision["state"] != "PENDING" {
        return candidate.persist(db, c, a, decision);
    }
    let now = utc_seconds(&c.now)?;
    if !capacity_available(db, c, reg)? {
        decision["state"] = json!("WAITING");
        decision["reasonCode"] = json!("CAPACITY_UNAVAILABLE");
        decision["nextReviewAt"] = json!(utc_from_seconds(
            (now + 1).min(candidate.slot + WINDOW_SECONDS)
        ));
        return candidate.persist(db, c, a, decision);
    }
    let debit = db.execute("UPDATE resource_scopes SET available=available-?4,revision=revision+1
        WHERE tenant_id=?1 AND domain_id=?2 AND scope_id=?3 AND dimension='MODEL' AND unit='TEST_UNITS' AND available>=?4",
        params![c.tenant,c.domain,reg.budget,UNITS]).map_err(sql)?;
    if debit != 1 {
        return Err("STORAGE_ERROR:standing budget changed during admission".into());
    }
    // Legacy clients choose their own Work IDs. An unpredictable server ID
    // prevents a client from reserving a future occurrence's Work name.
    let nonce: String = db
        .query_row("SELECT lower(hex(randomblob(16)))", [], |row| row.get(0))
        .map_err(sql)?;
    let work_id = object_id("standing-work", &[&nonce]);
    let grant = object_id("standing-root", &[&nonce]);
    let end = utc_from_seconds(now + WORK_SECONDS);
    let template = id(&rule.policy,"templateRef")?;
    let mut contract = contract(c, &reg.resource, &end, template);
    let asset_config = if let Some(expected) = &rule.asset_configuration_digest {
        let config = reg.asset_group.as_ref().ok_or("STANDING_INSTALLATION_MISMATCH")?;
        if *expected != digest(&serde_json::to_value(config).map_err(|_| "INVALID_HOST_CONFIGURATION")?)? {
            return Err("STANDING_INSTALLATION_MISMATCH".into());
        }
        config.scope(c,&work_id,&mut contract)?;
        Some(config)
    } else {
        None
    };
    db.execute("INSERT INTO root_grants VALUES(?1,?2,?3,'MODEL','TEST_UNITS',?4,?5,?6,?7,?8,'UNBOUND',NULL,0)",
        params![c.tenant,c.domain,grant,reg.budget,reg.owner,UNITS,end,PURPOSE]).map_err(sql)?;
    let accepted = work::accept_root_work(
        db,
        &json!({"requestId":cmd["requestId"],"payload":{
        "workId":work_id,"contract":contract,"rootAllocationRefs":[r(c,&grant)],"inputRefs":[]}}),
        c,
    )?;
    let admission_id = object_id("standing-admission", &[key]);
    let message = object_id("standing-dispatch", &[key]);
    let head: i64 = db
        .query_row(
            "SELECT head_revision FROM standing_mandates
        WHERE tenant_id=?1 AND domain_id=?2 AND mandate_id=?3",
            params![c.tenant, c.domain, reg.mandate],
            |row| row.get(0),
        )
        .map_err(sql)?;
    let scoped = if reg.authority_issuer.is_some() { c_authority::head(db,c,a)? } else { None };
    let authority = if reg.authority_issuer.is_some() {
        scoped.as_ref().map(|(decision,_)|r(c,decision))
    } else { authority_head(db, c)?.map(|(_, decision)| r(c, &decision)) };
    let mut receipt = json!({"admissionRef":r(c,&admission_id),"receiptRef":r(c,&admission_id),
        "mandateRef":r(c,&reg.mandate),"candidateRef":r(c,key),"state":"ADMITTED",
        "workRef":accepted["workRef"],"contractRef":accepted["contractRef"],
        "allocationRef":accepted["allocationRefs"][0],"rootGrantRef":r(c,&grant),
        "slotRuleRevision":rule.revision.to_string(),"adoptedMandateRevision":head.to_string(),
        "authorizationBasisRef":r(c,&reg.grant),"authorizationBasisDigest":registration_digest(reg)?,
        "authorityDecisionRef":authority,"workTemplateDigest":rule.template_digest,"triggerRuleDigest":rule.rule_digest,
        "contractDigest":digest(&contract)?,"triggerBasisDigest":digest(&decision["basis"])?,
        "selectedBranch":decision["selectedBranch"],"triggerBasis":decision["basis"],
        "acceptedAt":c.now,"acceptedBy":r(c,&c.principal)});
    if template == MANAGED_TEMPLATE {
        receipt["templateRef"] = r(c,template);
    }
    let mut dispatch = json!({"mandateRef":r(c,&reg.mandate),"candidateRef":r(c,key),
        "admissionRef":receipt["admissionRef"],"workRef":receipt["workRef"]});
    if let Some(config) = asset_config {
        let mut until = text(&rule.policy,"validUntil")?.min(reg.not_after.as_str());
        if let Some((_,grant)) = &scoped {
            until = until.min(text(grant,"notAfter")?);
        }
        let wait = config.admit(db,c,&work_id,&receipt,&contract,until,&reg.publisher)?;
        dispatch["assetWaitRef"] = wait["waitRef"].clone();
        receipt["assetWait"] = wait;
    }
    crate::actions::enqueue(db,c,&message,"STANDING",&dispatch)?;
    db.execute(
        "INSERT INTO standing_admissions VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![
            c.tenant,
            c.domain,
            key,
            work_id,
            id(&receipt, "allocationRef")?,
            message,
            c.now,
            canonical(&receipt)?
        ],
    )
    .map_err(sql)?;
    if receipt["selectedBranch"] == "EVENT" {
        db.execute(
            "INSERT INTO standing_consumed_lineages VALUES(?1,?2,?3,?4,?5)",
            params![
                c.tenant,
                c.domain,
                reg.mandate,
                id(&receipt["triggerBasis"], "lineageRef")?,
                key
            ],
        )
        .map_err(sql)?;
    }
    for fact in receipt["triggerBasis"]["facts"]
        .as_array()
        .ok_or("STORAGE_ERROR:standing basis missing")?
    {
        db.execute(
            "INSERT INTO standing_admission_facts VALUES(?1,?2,?3,?4)",
            params![c.tenant, c.domain, key, id(fact, "observationRef")?],
        )
        .map_err(sql)?;
    }
    decision["state"] = json!("ADMITTED");
    candidate.persist(db, c, a, decision)?;
    Ok(receipt)
}

pub(crate) fn execute(
    db: &Connection,
    c: &VerifiedContext,
    cmd: &Value,
    a: &Authority<'_>,
) -> Result<Value> {
    let operation = text(cmd, "payloadType")?;
    a.authorize(c, operation)?;
    match operation {
        PUBLISH => publish(db, c, cmd, a),
        RECORD => record(db, c, cmd, a),
        ADMIT => admit(db, c, cmd, a),
        SCAN => scan::execute(db, c, cmd, a),
        STOP => control::stop(db, c, cmd, a),
        _ => Err("UNSUPPORTED".into()),
    }
}

pub(crate) fn scan_head(db: &Connection, c: &VerifiedContext, a: &Authority<'_>) -> Result<Value> {
    a.authorize(c, "read")?;
    scan::head(db, c, a.registration)
}

pub(crate) fn close_for_revocation(
    db: &Connection,
    c: &VerifiedContext,
    reference: &str,
    sequence: i64,
) -> Result<()> {
    control::revoke(db, c, reference, sequence)
}

pub(crate) fn revise_observed_slots(
    db: &Connection,
    c: &VerifiedContext,
    a: &Authority<'_>,
    observation: &str,
    stream: &str,
    previous: u64,
    current: Option<u64>,
) -> Result<()> {
    let mandate = &a.registration.mandate;
    let exists: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM standing_candidates WHERE tenant_id=?1
        AND domain_id=?2 AND mandate_id=?3 AND slot_start=?4)",
            params![c.tenant, c.domain, mandate, previous as i64],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if exists {
        let rule = rule(db, c, mandate, previous)?;
        if id(&rule.policy["scope"],"sourceStreamRef")?==stream { record_slot(db, c, a, previous, &rule)?; }
    }
    if let Some(slot) = current.filter(|slot| *slot != previous) {
        let selected = match rule(db, c, mandate, slot) {
            Ok(rule) => rule,
            Err(e) if e == "SLOT_OUTSIDE_MANDATE" => return Ok(()),
            Err(e) => return Err(e),
        };
        if id(&selected.policy["scope"],"sourceStreamRef")?!=stream { return Ok(()); }
        if slot > utc_seconds(&c.now)? {
            db.execute(
                "INSERT INTO standing_scan_deferred VALUES(?1,?2,?3,?4,?5) ON CONFLICT DO NOTHING",
                params![c.tenant, c.domain, mandate, observation, slot as i64],
            )
            .map_err(sql)?;
        } else {
            record_slot(db, c, a, slot, &selected)?;
        }
    }
    Ok(())
}

fn scan_range_boundary(
    db: &Connection,
    c: &VerifiedContext,
    mandate: &str,
    first: i64,
    last: i64,
) -> Result<(i64, &'static str)> {
    if let Some(control) = control::current(db, c, mandate)? {
        if control.stopped() {
            return Ok((last, "CLOSED"));
        }
        if let Some(through) = control.through()
            && first <= through
        {
            return Ok((last.min(through), "CLOSED"));
        }
    }
    Ok((last, "MISSED"))
}

pub(crate) fn candidate_view(
    db: &Connection,
    c: &VerifiedContext,
    a: &Authority<'_>,
    key: &str,
) -> Result<Value> {
    a.authorize(c, "read")?;
    let candidate = Candidate::load(db, c, &a.registration.mandate, key)?.ok_or("NOT_VISIBLE")?;
    let mut out = candidate.projection();
    out["admission"] = json!(admission(db, c, key)?);
    Ok(out)
}

pub(crate) fn dispatches(
    db: &Connection,
    c: &VerifiedContext,
    a: &Authority<'_>,
    after: i64,
    limit: i64,
) -> Result<Value> {
    a.authorize(c, "dispatch")?;
    if !(1..=16).contains(&limit) {
        return Err("INVALID_CONTRACT:dispatch limit".into());
    }
    let mut query = db
        .prepare(
            "SELECT o.message_id,o.causal_seq,o.body FROM outbox o
        JOIN standing_admissions a USING(tenant_id,domain_id,message_id)
        JOIN standing_candidates q USING(tenant_id,domain_id,candidate_id)
        WHERE o.tenant_id=?1 AND o.domain_id=?2 AND o.destination='STANDING' AND q.mandate_id=?3
        AND o.causal_seq>?4 ORDER BY o.causal_seq LIMIT ?5",
        )
        .map_err(sql)?;
    let mut rows = query
        .query(params![
            c.tenant,
            c.domain,
            a.registration.mandate,
            after,
            limit
        ])
        .map_err(sql)?;
    let mut messages = Vec::new();
    let mut cursor = after;
    while let Some(row) = rows.next().map_err(sql)? {
        let id: String = row.get(0).map_err(sql)?;
        cursor = row.get(1).map_err(sql)?;
        let body: Vec<u8> = row.get(2).map_err(sql)?;
        messages.push(
            json!({"messageId":id,"causalSeq":cursor.to_string(),"body":parse_strict(&body)?}),
        );
    }
    Ok(json!({"messages":messages,"afterSequence":cursor.to_string()}))
}
