//! Independent M07 claim authority and independent final source gate. Neither writes a Work ledger.
use crate::{
    protocol::{canonical, hash_bytes, object_id, quantity},
    shared_protocol::*,
    work::sql,
};
use ed25519_dalek::SigningKey;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params, types::Value as SqlValue};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{fs::File, path::Path};

mod storage55;

#[derive(Clone)]
pub struct SharedConfiguration {
    pub issuer: String,
    pub tenant: String,
    pub scope: String,
    pub account: String,
    pub secret: [u8; 32],
}
struct Ledger {
    db: Connection,
    _leaf: File,
    _lock: File,
    _namespace: Vec<File>,
    installation: String,
    config: SharedConfiguration,
}

// Preserve the seconds high water of older ledgers alongside the millisecond clock.
const MILLIS_CLOCK_SCHEMA: &str = include_str!("../contracts/federation/shared-clock-millis.sql");

fn inherited_clock_millis(precise: Option<i64>, legacy_seconds: Option<i64>) -> Result<Option<i64>> {
    if precise.is_some_and(|value| value < 0) || legacy_seconds.is_some_and(|value| value < 0) {
        return Err("TIME_UNTRUSTED".into());
    }
    let Some(seconds) = legacy_seconds else { return Ok(precise); };
    let lower = seconds.checked_mul(1000).ok_or("TIME_UNTRUSTED")?;
    if precise.is_some_and(|value| value >= lower) {
        return Ok(precise);
    }
    // A legacy row cannot tell us its fractional high water. Inherit the last
    // millisecond conservatively, including a newer row written by an old binary.
    Ok(Some(lower.checked_add(999).ok_or("TIME_UNTRUSTED")?))
}

#[cfg(test)]
mod clock_precision_tests {
    use super::*;

    fn config() -> SharedConfiguration {
        SharedConfiguration { issuer: "clock-q".into(), tenant: "t".into(),
            scope: "clock-scope".into(), account: "clock-account".into(), secret: [83; 32] }
    }
    fn open(path: &Path, initialize: bool) -> Ledger {
        let peer = SharedPin { issuer: "clock-source".into(), installation_id: String::new(), public_key: "00".repeat(32) };
        Ledger::open(path, "Q", config(), peer, initialize).unwrap().0
    }
    fn state(ledger: &Ledger) -> (i64, i64, String) {
        ledger.db.query_row("SELECT c.seconds,m.millis,s.mode FROM shared_clock c JOIN shared_clock_millis m USING(singleton) JOIN shared_meta s USING(singleton)", [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))).unwrap()
    }

    #[test]
    fn same_second_rollback_enters_recovery_and_retains_original_high_water() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = open(&dir.path().join("q.db"), true);
        ledger.trust_time("2026-11-19T12:00:00.999Z").unwrap();
        let old = state(&ledger);
        assert_eq!(ledger.trust_time("2026-11-19T12:00:00.001Z").unwrap_err(), "TIME_UNTRUSTED");
        let after = state(&ledger);
        assert_eq!((after.0, after.1), (old.0, old.1));
        assert_eq!(after.2, "RECOVERY_ONLY");
        assert_eq!(after.1 % 1000, 999);
        assert_eq!(after.1 / 1000, after.0);
    }

    #[test]
    fn equal_clock_is_allowed_and_999ms_boundary_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("q.db");
        let ledger = open(&path, true);
        ledger.trust_time("2026-11-19T12:00:00.999Z").unwrap();
        ledger.trust_time("2026-11-19T12:00:00.999Z").unwrap();
        let before = state(&ledger);
        drop(ledger);
        let ledger = open(&path, false);
        assert_eq!(state(&ledger).1, before.1);
        assert_eq!(ledger.trust_time("2026-11-19T12:00:00.998Z").unwrap_err(), "TIME_UNTRUSTED");
        ledger.trust_time("2026-11-19T12:00:01.000Z").unwrap();
        let next = state(&ledger);
        assert_eq!(next.1, before.1 + 1);
        assert_eq!(next.0, before.0 + 1);
        // Passing time cannot qualify a recovered authority for serving.
        assert_eq!(next.2, "RECOVERY_ONLY");
    }

    #[test]
    fn old_seconds_row_is_preserved_and_unknown_fraction_inherits_second_end() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("q.db");
        let ledger = open(&path, true);
        let seconds = crate::protocol::utc_seconds("2026-11-19T12:00:00.000Z").unwrap() as i64;
        ledger.db.execute("INSERT INTO shared_clock VALUES(1,?1)", [seconds]).unwrap();
        drop(ledger);
        let ledger = open(&path, false);
        assert_eq!(ledger.trust_time("2026-11-19T12:00:00.998Z").unwrap_err(), "TIME_UNTRUSTED");
        let inherited = state(&ledger);
        assert_eq!(inherited.0, seconds);
        assert_eq!(inherited.1, seconds * 1000 + 999);
        ledger.trust_time("2026-11-19T12:00:00.999Z").unwrap();
        assert_eq!(state(&ledger).1, inherited.1);
    }

    #[test]
    fn later_legacy_writer_cannot_bypass_or_reset_precise_high_water() {
        assert_eq!(inherited_clock_millis(Some(1999), Some(1)).unwrap(), Some(1999));
        assert_eq!(inherited_clock_millis(Some(1999), Some(2)).unwrap(), Some(2999));
        assert_eq!(inherited_clock_millis(Some(1001), Some(1)).unwrap(), Some(1001));
        assert_eq!(inherited_clock_millis(None, None).unwrap(), None);
        assert!(inherited_clock_millis(Some(-1), None).is_err());
        assert!(inherited_clock_millis(None, Some(i64::MAX)).is_err());
    }
}

enum RequestScope<'a> {
    Principal(&'a str),
    Holder { domain: &'a str, installation: &'a str },
    Executor { principal: &'a str, claim: &'a str },
}

impl RequestScope<'_> {
    fn actor(&self) -> &str {
        match self {
            Self::Principal(actor) | Self::Executor { principal: actor, .. } => actor,
            Self::Holder { domain, .. } => domain,
        }
    }

    fn key(&self) -> Result<SqlValue> {
        match self {
            Self::Principal(actor) => Ok(SqlValue::Text((*actor).into())),
            Self::Holder { domain, installation } => Ok(SqlValue::Blob(canonical(&json!(["holder",domain,installation]))?)),
            Self::Executor { principal, claim } => Ok(SqlValue::Blob(canonical(&json!(["executor",principal,claim]))?)),
        }
    }

    // Old TEXT request keys could be shared by several installations. Consult an
    // immutable v1 result only if its recorded claim or invocation identifies this owner.
    fn owns_legacy(&self, db: &Connection, raw: &[u8]) -> Result<bool> {
        let prior: Value = serde_json::from_slice(raw).map_err(|_| "INVALID_CONTRACT")?;
        match self {
            Self::Principal(_) => Ok(false),
            Self::Holder { domain, installation } => {
                if let Some(spec) = prior.get("spec") {
                    return Ok(spec["holderDomain"] == *domain && spec["holderInstallation"] == *installation);
                }
                if prior["knowledge"] != "ACCEPTED" { return Ok(false); }
                let id = prior["invocationId"].as_str().ok_or("INVALID_CONTRACT")?;
                let spec: Vec<u8> = db.query_row("SELECT g.spec FROM shared_invocations i
                    JOIN shared_gates g USING(claim_id) WHERE i.invocation_id=?1", [id], |r| r.get(0)).map_err(sql)?;
                let owner: SharedClaim = decode(spec)?;
                Ok(owner.holder_domain == *domain && owner.holder_installation == *installation)
            }
            Self::Executor { claim, .. } => {
                if prior["knowledge"] != "CONFIRMED" { return Ok(false); }
                let id = prior["invocationId"].as_str().ok_or("INVALID_CONTRACT")?;
                let effect = prior["effectId"].as_str().ok_or("INVALID_CONTRACT")?;
                db.query_row("SELECT EXISTS(SELECT 1 FROM shared_effects e JOIN shared_invocations i
                    USING(invocation_id) WHERE i.invocation_id=?1 AND i.claim_id=?2 AND e.effect_id=?3)",
                    params![id,claim,effect], |r| r.get(0)).map_err(sql)
            }
        }
    }
}

fn request_result(db: &Connection, actor: &SqlValue, request: &str) -> Result<Option<(String, Vec<u8>)>> {
    db.query_row("SELECT fingerprint,result FROM shared_requests WHERE actor=?1 AND request_id=?2",
        params![actor,request], |r| Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)
}

impl Ledger {
    fn trust_time(&self, now: &str) -> Result<()> {
        let millis = i64::try_from(crate::protocol::utc_millis(now)?).map_err(|_| "TIME_UNTRUSTED")?;
        let tx = rusqlite::Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)
            .map_err(sql)?;
        let legacy: Option<i64> = tx
            .query_row(
                "SELECT seconds FROM shared_clock WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql)?;
        let precise: Option<i64> = tx.query_row(
            "SELECT millis FROM shared_clock_millis WHERE singleton=1", [], |r| r.get(0),
        ).optional().map_err(sql)?;
        let previous = inherited_clock_millis(precise, legacy)?;
        let high_water = previous.unwrap_or(millis).max(millis);
        tx.execute("INSERT INTO shared_clock_millis VALUES(1,?1) ON CONFLICT(singleton) DO UPDATE SET millis=max(millis,excluded.millis)",[high_water]).map_err(sql)?;
        // Keep the compatibility column in seconds; never put milliseconds here.
        tx.execute("INSERT INTO shared_clock VALUES(1,?1) ON CONFLICT(singleton) DO UPDATE SET seconds=max(seconds,excluded.seconds)",[high_water / 1000]).map_err(sql)?;
        if previous.is_some_and(|p| p > millis) {
            tx.execute("UPDATE shared_meta SET mode='RECOVERY_ONLY',revision=revision+1 WHERE singleton=1",[]).map_err(sql)?;
            tx.commit().map_err(sql)?;
            return Err("TIME_UNTRUSTED".into());
        }
        tx.commit().map_err(sql)?;
        Ok(())
    }
    fn open(path: &Path, role: &str, config: SharedConfiguration, peer: SharedPin, initialize: bool) -> Result<(Self, SharedPin)> {
        storage55::open(path, role, config, peer, initialize)
    }
    fn serving(db: &Connection) -> Result<()> {
        let mode: String = db
            .query_row("SELECT mode FROM shared_meta WHERE singleton=1", [], |r| {
                r.get(0)
            })
            .map_err(sql)?;
        if mode != "SERVING" {
            return Err("SHARED_RECOVERY_ONLY".into());
        }
        Ok(())
    }
    fn pin(&self) -> SharedPin {
        SharedPin {
            issuer: self.config.issuer.clone(),
            installation_id: self.installation.clone(),
            public_key: crate::federation_messages::hex(
                &SigningKey::from_bytes(&self.config.secret)
                    .verifying_key()
                    .to_bytes(),
            ),
        }
    }
    fn bind_pin(db: &Connection, name: &str, pin: SharedPin, enroll: bool) -> Result<SharedPin> {
        let old: Option<Vec<u8>> = db
            .query_row("SELECT body FROM shared_trust WHERE name=?1", [name], |r| {
                r.get(0)
            })
            .optional()
            .map_err(sql)?;
        if let Some(raw) = old {
            let previous: SharedPin = decode(raw)?;
            if previous.issuer != pin.issuer
                || previous.public_key != pin.public_key
                || (!pin.installation_id.is_empty()
                    && previous.installation_id != pin.installation_id)
            {
                return Err("SHARED_SOURCE_IDENTITY_DENIED".into());
            }
            return Ok(previous);
        }
        if !pin.installation_id.is_empty() {
            if !enroll { return Err("SHARED_RECOVERY_ONLY".into()); }
            Self::serving(db)?;
            db.execute(
                    "INSERT INTO shared_trust VALUES(?1,?2)",
                    params![
                        name,
                        canonical(&serde_json::to_value(&pin).map_err(|_| "INVALID_CONTRACT")?)?
                    ],
                )
                .map_err(sql)?;
        }
        Ok(pin)
    }
    fn sign<T: Serialize + DeserializeOwned + Clone>(
        &self,
        kind: &str,
        body: T,
    ) -> Result<SignedFact<T>> {
        SignedFact::sign(
            kind,
            &self.config.issuer,
            &self.installation,
            body,
            &self.config.secret,
        )
    }
    fn scope(&self, s: &SharedClaim) -> Result<()> {
        s.validate()?;
        if s.identity.tenant != self.config.tenant
            || s.identity.business_scope != self.config.scope
            || s.identity.source_account != self.config.account
        {
            return Err("SHARED_SCOPE_DENIED".into());
        }
        Ok(())
    }
    fn transaction<T: Serialize + DeserializeOwned>(
        &mut self,
        actor: &str,
        request: &str,
        value: &Value,
        work: impl FnOnce(&Connection) -> Result<T>,
        fault: Option<&str>,
    ) -> Result<T> {
        self.transaction_as(RequestScope::Principal(actor), request, value, work, fault)
    }

    fn transaction_as<T: Serialize + DeserializeOwned>(
        &mut self,
        scope: RequestScope<'_>,
        request: &str,
        value: &Value,
        work: impl FnOnce(&Connection) -> Result<T>,
        fault: Option<&str>,
    ) -> Result<T> {
        if scope.actor().is_empty() || request.is_empty() || request.len() > 128 {
            return Err("INVALID_CONTRACT".into());
        }
        let actor = scope.key()?;
        let digest = hash_bytes(&canonical(value)?);
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql)?;
        let mut prior = request_result(&tx, &actor, request)?;
        if prior.is_none() && !matches!(scope, RequestScope::Principal(_)) {
            if let Some(old) = request_result(&tx, &SqlValue::Text(scope.actor().into()), request)? {
                if scope.owns_legacy(&tx, &old.1)? { prior = Some(old); }
            }
        }
        if let Some((old, body)) = prior {
            if old != digest {
                return Err("IDEMPOTENCY_CONFLICT".into());
            }
            return serde_json::from_slice(&body).map_err(|_| "INVALID_CONTRACT".into());
        }
        let result = work(&tx)?;
        tx.execute(
            "INSERT INTO shared_requests VALUES(?1,?2,?3,?4)",
            params![
                actor,
                request,
                digest,
                canonical(&serde_json::to_value(&result).map_err(|_| "INVALID_CONTRACT")?)?
            ],
        )
        .map_err(sql)?;
        if fault == Some("before_commit") {
            return Err("INJECTED_BEFORE_COMMIT".into());
        }
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        if fault == Some("after_commit") {
            return Err("INJECTED_AFTER_COMMIT".into());
        }
        Ok(result)
    }
}
fn decode<T: DeserializeOwned>(b: Vec<u8>) -> Result<T> {
    serde_json::from_slice(&b).map_err(|_| "INVALID_CONTRACT".into())
}
fn valid_attempt_id(id: &str) -> bool {
    let mut bytes = id.bytes();
    id.len() <= 128 && bytes.next().is_some_and(|first| first.is_ascii_alphanumeric())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}
fn end(now: &str) -> Result<String> {
    Ok(crate::host::utc_from_seconds(
        crate::protocol::utc_seconds(now)?
            .checked_add(5)
            .ok_or("TIME_UNTRUSTED")?,
    ))
}
fn claim(db: &Connection, id: &str, now: &str, send: bool) -> Result<ClaimReceipt> {
    scoped_claim(db, id, now, send, None)
}

fn scoped_claim(db: &Connection, id: &str, now: &str, send: bool,
                owner: Option<(&str, &str)>) -> Result<ClaimReceipt> {
    let (domain, principal) = owner.unzip();
    let missing = if owner.is_some() { "SHARED_CLAIM_NOT_VISIBLE" } else { "SHARED_CLAIM_NOT_FOUND" };
    let (key, fence, phase, body, generation, proof, revision):
        (String, i64, String, Vec<u8>, String, Option<String>, i64) = db.query_row(
        "SELECT business_key,fence,phase,spec,source_generation,proof_digest,revision
         FROM shared_claims WHERE claim_id=?1 AND (?2 IS NULL OR
         (json_extract(CAST(spec AS TEXT),'$.holderDomain')=?2 AND
          json_extract(CAST(spec AS TEXT),'$.ownerRef.objectId')=?3))",
        params![id, domain, principal],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
    ).optional().map_err(sql)?.ok_or(missing)?;
    Ok(ClaimReceipt {
        claim_id: id.into(),
        business_key: key,
        spec: decode(body)?,
        fence,
        phase,
        source_generation: generation,
        source_proof_digest: proof,
        authority_revision: revision,
        issued_at: now.into(),
        not_after: if send { end(now)? } else { now.into() },
    })
}
fn proof_matches(claim: &ClaimReceipt, p: &GateProof) -> Result<()> {
    if p.claim_id != claim.claim_id
        || p.business_key != claim.business_key
        || p.action_ref != claim.spec.action_ref
        || p.holder_domain != claim.spec.holder_domain
        || p.semantic_digest != claim.spec.semantic_digest
        || p.fence != claim.fence
        || p.source_generation != claim.source_generation
    {
        return Err("SHARED_PROOF_MISMATCH".into());
    }
    Ok(())
}
pub struct ClaimAuthority {
    ledger: Ledger,
    source: SharedPin,
}
impl ClaimAuthority {
    pub fn open(
        path: &Path,
        config: SharedConfiguration,
        source: SharedPin,
        initialize: bool,
    ) -> Result<Self> {
        let (ledger, source) = Ledger::open(path, "Q", config, source, initialize)?;
        Ok(Self { ledger, source })
    }
    pub fn pin(&self) -> SharedPin {
        self.ledger.pin()
    }
    pub fn acquire(
        &mut self,
        actor_domain: &str,
        request: &str,
        spec: &SharedClaim,
        now: &str,
        fault: Option<&str>,
    ) -> Result<SignedFact<ClaimReceipt>> {
        if self.source.installation_id.is_empty() {
            return Err("PEER_UNQUALIFIED".into());
        }
        self.ledger.scope(spec)?;
        if actor_domain != spec.holder_domain {
            return Err("SHARED_HOLDER_DENIED".into());
        }
        self.ledger.trust_time(now)?;
        let key = spec.identity.key()?;
        let generation = self.source.installation_id.clone();
        let actor = RequestScope::Holder { domain: actor_domain, installation: &spec.holder_installation };
        let body=self.ledger.transaction_as(actor,request,&json!({"method":"Q01","spec":spec}),|db|{
   Ledger::serving(db)?;
   let old:Option<(String,Vec<u8>)>=db.query_row("SELECT claim_id,spec FROM shared_claims WHERE business_key=?1 AND phase<>'RELEASED'",[&key],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?;
   if let Some((id,previous))=old {
    if decode::<SharedClaim>(previous)?!=*spec{return Err("CONFLICT_HELD".into());}return claim(db,&id,now,false);
   }
   let fence:i64=db.query_row("SELECT coalesce((SELECT fence FROM shared_claim_heads WHERE business_key=?1),0)",[&key],|r|r.get(0)).map_err(sql)?;
   let fence=fence.checked_add(1).ok_or("MAINTENANCE_REQUIRED")?;let id=object_id("shared-claim",&[&key,&fence.to_string()]);
   db.execute("INSERT INTO shared_claims VALUES(?1,?2,?3,'INSTALLING',?4,?5,NULL,0)",params![id,key,fence,canonical(&serde_json::to_value(spec).map_err(|_|"INVALID_CONTRACT")?)?,generation]).map_err(sql)?;
   db.execute("INSERT INTO shared_claim_heads VALUES(?1,?2,?3) ON CONFLICT(business_key) DO UPDATE SET fence=excluded.fence,claim_id=excluded.claim_id",params![key,fence,id]).map_err(sql)?;
   let c=claim(db,&id,now,false)?;db.execute("INSERT INTO shared_q_outbox VALUES(?1,'INSTALL_GATE',?2)",params![id,canonical(&serde_json::to_value(&c).map_err(|_|"INVALID_CONTRACT")?)?]).map_err(sql)?;Ok(c)
  },fault)?;
        self.ledger.sign("SHARED_CLAIM_FACT", body)
    }
    pub fn observe(
        &mut self,
        actor: &str,
        request: &str,
        proof: &SignedFact<GateProof>,
        now: &str,
        fault: Option<&str>,
    ) -> Result<SignedFact<ClaimReceipt>> {
        self.source.verify("SOURCE_GATE_PROOF", proof)?;
        self.ledger.trust_time(now)?;
        let p = &proof.body;
        let digest = proof.digest.clone();
        let raw = serde_json::to_value(proof).map_err(|_| "INVALID_CONTRACT")?;
        let body=self.ledger.transaction(actor,request,&json!({"method":"Q02","proof":proof}),|db|{
   let previous=claim(db,&p.claim_id,now,false)?;proof_matches(&previous,p)?;
   let collision:Option<String>=db.query_row("SELECT digest FROM shared_source_proofs WHERE claim_id=?1 AND revision=?2",params![p.claim_id,p.revision],|r|r.get(0)).optional().map_err(sql)?;
   if let Some(old)=collision {
    if old!=digest {
     db.execute("INSERT OR IGNORE INTO shared_q_disputes VALUES(?1,?2,?3)",params![p.claim_id,digest,canonical(&raw)?]).map_err(sql)?;
     db.execute("UPDATE shared_meta SET mode='RECOVERY_ONLY',revision=revision+1 WHERE singleton=1",[]).map_err(sql)?;
     db.execute("UPDATE shared_claims SET phase='HELD',revision=revision+1 WHERE claim_id=?1 AND phase NOT IN('RELEASED','CONFIRMED_EFFECT')",[&p.claim_id]).map_err(sql)?;
    }
    return claim(db,&p.claim_id,now,false);
   }
   let highest:i64=db.query_row("SELECT coalesce(max(revision),-1) FROM shared_source_proofs WHERE claim_id=?1",[&p.claim_id],|r|r.get(0)).map_err(sql)?;
   db.execute("INSERT INTO shared_source_proofs VALUES(?1,?2,?3,?4)",params![digest,p.claim_id,p.revision,canonical(&raw)?]).map_err(sql)?;
   if p.revision<highest{return claim(db,&p.claim_id,now,false);}
   if (previous.phase=="CONFIRMED_EFFECT"&&p.effect_ids.is_empty())||(previous.phase=="RELEASED"&&!p.effect_ids.is_empty()) {
    db.execute("UPDATE shared_meta SET mode='RECOVERY_ONLY',revision=revision+1 WHERE singleton=1",[]).map_err(sql)?;return claim(db,&p.claim_id,now,false);
   }
   let phase=if !p.effect_ids.is_empty(){"CONFIRMED_EFFECT"}else if p.gate_state=="FROZEN"||p.source_admission!="SERVING"||!p.pending_invocations.is_empty(){"HELD"}else if previous.phase=="INSTALLING"&&p.gate_state=="ACTIVE"{"ACTIVE"}else{previous.phase.as_str()};
   if previous.phase=="RELEASED"&&phase!="RELEASED"{return Err("SHARED_TERMINAL_CONFLICT".into());}
   db.execute("UPDATE shared_claims SET phase=?2,proof_digest=?3,revision=revision+1 WHERE claim_id=?1",params![p.claim_id,phase,digest]).map_err(sql)?;claim(db,&p.claim_id,now,false)
  },fault)?;
        self.ledger.sign("SHARED_CLAIM_FACT", body)
    }
    pub fn close(
        &mut self,
        actor: &str,
        request: &str,
        proof: &SignedFact<GateProof>,
        now: &str,
        fault: Option<&str>,
    ) -> Result<SignedFact<ClaimReceipt>> {
        self.source.verify("SOURCE_GATE_PROOF", proof)?;
        let p = &proof.body;
        let body=self.ledger.transaction(actor,request,&json!({"method":"Q03","proof":proof}),|db|{
   let c=claim(db,&p.claim_id,now,false)?;proof_matches(&c,p)?;
   if !p.future_reject||p.gate_state!="FROZEN"||!p.pending_invocations.is_empty()||!p.cost_final{return Err("UNRESOLVED_EXPOSURE".into());}
   let known:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM shared_source_proofs WHERE digest=?1 AND claim_id=?2)",params![proof.digest,p.claim_id],|r|r.get(0)).map_err(sql)?;if !known||c.source_proof_digest.as_deref()!=Some(proof.digest.as_str()){return Err("EVIDENCE_REQUIRED".into());}
   if c.phase=="CONFIRMED_EFFECT"&&p.effect_ids.is_empty(){return Err("SHARED_TERMINAL_CONFLICT".into());}
   let phase=if p.effect_ids.is_empty(){"RELEASED"}else{"CONFIRMED_EFFECT"};db.execute("UPDATE shared_claims SET phase=?2,revision=revision+1 WHERE claim_id=?1",params![p.claim_id,phase]).map_err(sql)?;claim(db,&p.claim_id,now,false)
  },fault)?;
        self.ledger.sign("SHARED_CLAIM_FACT", body)
    }
    pub fn query(&self, id: &str, now: &str) -> Result<SignedFact<ClaimReceipt>> {
        self.ledger
            .sign("SHARED_CLAIM_FACT", claim(&self.ledger.db, id, now, false)?)
    }
    pub fn query_for_owner(&self, domain: &str, owner: &str, id: &str, now: &str) -> Result<SignedFact<ClaimReceipt>> {
        let receipt = scoped_claim(&self.ledger.db, id, now, false, Some((domain, owner)))?;
        self.ledger.sign("SHARED_CLAIM_FACT", receipt)
    }
    pub fn close_for_owner(&mut self, domain: &str, owner: &str, request: &str,
                           proof: &SignedFact<GateProof>, now: &str) -> Result<SignedFact<ClaimReceipt>> {
        // The immutable owner binding must match before either proof errors or cached results are returned.
        scoped_claim(&self.ledger.db, &proof.body.claim_id, now, false, Some((domain, owner)))?;
        self.close(owner, request, proof, now, None)
    }
    pub fn query_for_installation(&self, domain: &str, installation: &str, id: &str, now: &str) -> Result<SignedFact<ClaimReceipt>> {
        let original=self.query(id,now).map_err(|error| if error=="SHARED_CLAIM_NOT_FOUND" {"SHARED_CLAIM_NOT_VISIBLE".to_owned()} else {error})?;
        if installation.is_empty() || original.body.spec.holder_domain!=domain || original.body.spec.holder_installation!=installation {return Err("SHARED_CLAIM_NOT_VISIBLE".into());}
        Ok(original)
    }
    pub fn permit_for_installation(&self, domain: &str, installation: &str, id: &str, now: &str) -> Result<SignedFact<ClaimReceipt>> {
        self.query_for_installation(domain,installation,id,now)?;
        self.permit(id, now)
    }
    pub fn permit(&self, id: &str, now: &str) -> Result<SignedFact<ClaimReceipt>> {
        self.ledger.trust_time(now)?;
        Ledger::serving(&self.ledger.db)?;
        let c = claim(&self.ledger.db, id, now, true)?;
        if c.phase != "ACTIVE" {
            return Err("SHARED_CLAIM_NOT_ACTIVE".into());
        }
        self.ledger.sign("SHARED_SEND_PERMIT", c)
    }
}

pub struct ConditionalSource {
    ledger: Ledger,
    q: SharedPin,
}

fn invocation_key(domain: &str, installation: &str, local: &str) -> Result<SqlValue> {
    Ok(SqlValue::Blob(canonical(&json!([domain, installation, local]))?))
}

// Storage keys are internal. Gate proofs, Work attempts and signed query bills
// continue to carry the original local invocation identifier.
pub(crate) fn local_invocation_id(storage: &SqlValue, domain: &str, installation: &str) -> Result<String> {
    match storage {
        SqlValue::Text(legacy) => Ok(legacy.clone()),
        SqlValue::Blob(bytes) => {
            let (owner, installed, local): (String, String, String) =
                serde_json::from_slice(bytes).map_err(|_| "SHARED_INVOCATION_DISPUTED")?;
            if owner != domain || installed != installation || invocation_key(domain, installation, &local)? != *storage {
                return Err("SHARED_INVOCATION_DISPUTED".into());
            }
            Ok(local)
        }
        _ => Err("SHARED_INVOCATION_DISPUTED".into()),
    }
}

fn holder_invocation_claim(db: &Connection, domain: &str, installation: &str, local: &str) -> Result<Option<String>> {
    let key = invocation_key(domain, installation, local)?;
    let mut statement = db.prepare("SELECT i.claim_id,g.spec FROM shared_invocations i
        JOIN shared_gates g USING(claim_id) WHERE i.invocation_id IN (?1,?2)").map_err(sql)?;
    let mut candidates = statement.query(params![key,local]).map_err(sql)?;
    let mut found = None;
    while let Some(row) = candidates.next().map_err(sql)? {
        let spec: SharedClaim = decode(row.get(1).map_err(sql)?)?;
        if spec.holder_domain == domain && spec.holder_installation == installation {
            if found.is_some() { return Err("SHARED_INVOCATION_DISPUTED".into()); }
            found = Some(row.get(0).map_err(sql)?);
        }
    }
    Ok(found)
}

fn unique_invocation_claim(db: &Connection, local: &str) -> Result<Option<String>> {
    let mut statement = db.prepare("SELECT claim_id FROM shared_invocations WHERE invocation_id=?1
        UNION ALL SELECT claim_id FROM shared_invocation_names WHERE local_id=?1 LIMIT 2").map_err(sql)?;
    let mut rows = statement.query([local]).map_err(sql)?;
    let first = rows.next().map_err(sql)?.map(|r| r.get(0)).transpose().map_err(sql)?;
    if rows.next().map_err(sql)?.is_some() { return Err("AMBIGUOUS_SHARED_INVOCATION".into()); }
    Ok(first)
}

impl ConditionalSource {
    pub fn open(
        path: &Path,
        config: SharedConfiguration,
        q: SharedPin,
        initialize: bool,
    ) -> Result<Self> {
        let (ledger, q) = Ledger::open(path, "SOURCE", config, q, initialize)?;
        Ok(Self { ledger, q })
    }
    pub fn pin(&self) -> SharedPin {
        self.ledger.pin()
    }
    pub fn enroll_q(&mut self, pin: SharedPin) -> Result<()> {
        if self.q.issuer != pin.issuer
            || self.q.public_key != pin.public_key
            || (!self.q.installation_id.is_empty() && self.q.installation_id != pin.installation_id)
        {
            return Err("SHARED_SOURCE_IDENTITY_DENIED".into());
        }
        self.q = Ledger::bind_pin(&self.ledger.db, "Q", pin, true)?;
        Ok(())
    }
    pub fn register_fixture(
        &mut self,
        identity: &SharedIdentity,
        parameters: &Value,
    ) -> Result<()> {
        Ledger::serving(&self.ledger.db)?;
        if identity.tenant != self.ledger.config.tenant
            || identity.business_scope != self.ledger.config.scope
            || identity.source_account != self.ledger.config.account
            || identity.stable_business_identity != crate::source::business_identity(parameters)?
        {
            return Err("SHARED_SCOPE_DENIED".into());
        }
        crate::source::validate_purchase_totals(parameters)?;
        self.ledger
            .db
            .execute(
                "INSERT INTO shared_fixtures VALUES(?1,?2,?3)",
                params![
                    identity.key()?,
                    hash_bytes(&canonical(parameters)?),
                    canonical(parameters)?
                ],
            )
            .map_err(sql)?;
        Ok(())
    }
    pub fn install(
        &mut self,
        actor: &str,
        request: &str,
        receipt: &SignedFact<ClaimReceipt>,
        fault: Option<&str>,
    ) -> Result<SignedFact<GateProof>> {
        self.q.verify("SHARED_CLAIM_FACT", receipt)?;
        let c = &receipt.body;
        self.ledger.scope(&c.spec)?;
        if c.phase != "INSTALLING"
            || c.business_key != c.spec.identity.key()?
            || c.source_generation != self.ledger.installation
        {
            return Err("SHARED_PROOF_MISMATCH".into());
        }
        let body=self.ledger.transaction(actor,request,&json!({"method":"INSTALL_GATE","receipt":receipt}),|db|{
   Ledger::serving(db)?;
   let existing:Option<Vec<u8>>=db.query_row("SELECT spec FROM shared_gates WHERE claim_id=?1",[&c.claim_id],|r|r.get(0)).optional().map_err(sql)?;
   if let Some(old)=existing{if decode::<SharedClaim>(old)?!=c.spec{return Err("SHARED_PROOF_MISMATCH".into());}return Ok(c.claim_id.clone());}
   let parameters:Option<String>=db.query_row("SELECT parameters_digest FROM shared_fixtures WHERE business_key=?1",[&c.business_key],|r|r.get(0)).optional().map_err(sql)?;
   if parameters.as_deref()!=Some(&c.spec.semantic_digest){return Err("SOURCE_CONDITION_FAILED".into());}
   let effects:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM shared_effects WHERE business_key=?1)",[&c.business_key],|r|r.get(0)).map_err(sql)?;
   let unresolved:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM shared_gates g LEFT JOIN shared_invocations i USING(claim_id) WHERE g.business_key=?1 AND (g.state<>'FROZEN' OR i.state='ACCEPTED'))",[&c.business_key],|r|r.get(0)).map_err(sql)?;
   let highest:i64=db.query_row("SELECT coalesce(max(fence),0) FROM shared_gates WHERE business_key=?1",[&c.business_key],|r|r.get(0)).map_err(sql)?;
   if effects||unresolved||c.fence<=highest{return Err("SOURCE_FENCE_UNPROVEN".into());}
   db.execute("INSERT INTO shared_gates VALUES(?1,?2,?3,'ACTIVE',?4,0)",params![c.claim_id,c.business_key,c.fence,canonical(&serde_json::to_value(&c.spec).map_err(|_|"INVALID_CONTRACT")?)?]).map_err(sql)?;Ok(c.claim_id.clone())
  },fault)?;
        self.proof(&body)
    }
    pub fn freeze(
        &mut self,
        actor: &str,
        request: &str,
        id: &str,
        fault: Option<&str>,
    ) -> Result<SignedFact<GateProof>> {
        let key=self.ledger.transaction(actor,request,&json!({"method":"FREEZE_GATE","claimId":id}),|db|{if db.execute("UPDATE shared_gates SET state='FROZEN',revision=revision+1 WHERE claim_id=?1",[id]).map_err(sql)?!=1{return Err("SHARED_CLAIM_NOT_FOUND".into());}Ok(id.to_string())},fault)?;
        self.proof(&key)
    }
    pub fn proof(&self, id: &str) -> Result<SignedFact<GateProof>> {
        let (key, fence, state, spec, revision): (String, i64, String, Vec<u8>, i64) = self
            .ledger
            .db
            .query_row(
                "SELECT business_key,fence,state,spec,revision FROM shared_gates WHERE claim_id=?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(sql)?
            .ok_or("SHARED_CLAIM_NOT_FOUND")?;
        let spec: SharedClaim = decode(spec)?;
        let mut invocations=self.ledger.db.prepare("SELECT invocation_id,state FROM shared_invocations WHERE claim_id=?1 ORDER BY invocation_id").map_err(sql)?;
        let rows: Vec<(SqlValue, String)> = invocations
            .query_map([id], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(sql)?
            .collect::<std::result::Result<_, _>>()
            .map_err(sql)?;
        let rows: Vec<_> = rows.into_iter().map(|(id, state)|
            Ok((local_invocation_id(&id, &spec.holder_domain, &spec.holder_installation)?, state))
        ).collect::<Result<_>>()?;
        let accepted = rows.iter().map(|(id, _)| id.clone()).collect();
        let pending: Vec<String> = rows
            .iter()
            .filter(|(_, s)| s == "ACCEPTED")
            .map(|(i, _)| i.clone())
            .collect();
        let mut effects = self
            .ledger
            .db
            .prepare(
                "SELECT effect_id FROM shared_effects WHERE business_key=?1 ORDER BY effect_id",
            )
            .map_err(sql)?;
        let effect_ids = effects
            .query_map([&key], |r| r.get(0))
            .map_err(sql)?
            .collect::<std::result::Result<_, _>>()
            .map_err(sql)?;
        let charge:i64=self.ledger.db.query_row("SELECT coalesce(sum(b.amount),0) FROM shared_bills b JOIN shared_invocations i USING(invocation_id) WHERE i.claim_id=?1",[id],|r|r.get(0)).map_err(sql)?;
        let complete = Ledger::serving(&self.ledger.db).is_ok();
        self.ledger.sign(
            "SOURCE_GATE_PROOF",
            GateProof {
                claim_id: id.into(),
                business_key: key,
                action_ref: spec.action_ref,
                holder_domain: spec.holder_domain,
                semantic_digest: spec.semantic_digest,
                fence,
                source_generation: self.ledger.installation.clone(),
                gate_state: state.clone(),
                source_admission: if complete {
                    "SERVING".into()
                } else {
                    "RECOVERY_ONLY".into()
                },
                future_reject: state == "FROZEN" && complete,
                accepted_invocations: accepted,
                pending_invocations: pending.clone(),
                effect_ids,
                final_charge: charge,
                cost_final: pending.is_empty() && complete,
                revision,
            },
        )
    }
    pub fn accept_for_installation(&mut self, domain: &str, installation: &str, request: &str,
        permit: &SignedFact<ClaimReceipt>, grant: &crate::egress::SendGrant, now: &str, fault: Option<&str>) -> Result<Value> {
        self.q.verify("SHARED_SEND_PERMIT", permit)?;
        if permit.body.spec.holder_domain != domain || permit.body.spec.holder_installation != installation {
            return Err("SHARED_HOLDER_DENIED".into());
        }
        self.accept(domain, request, permit, grant, now, fault)
    }
    pub fn accept(
        &mut self,
        domain: &str,
        request: &str,
        permit: &SignedFact<ClaimReceipt>,
        grant: &crate::egress::SendGrant,
        now: &str,
        fault: Option<&str>,
    ) -> Result<Value> {
        self.q.verify("SHARED_SEND_PERMIT", permit)?;
        self.ledger.trust_time(now)?;
        let c = &permit.body;
        self.ledger.scope(&c.spec)?;
        let time_valid = crate::protocol::utc_window_open(now, &c.issued_at, &c.not_after, 5)?;
        let now_millis = crate::protocol::utc_millis(now)?;
        let grant_until = crate::protocol::utc_millis(&grant.not_after)?;
        if c.phase != "ACTIVE"
            || c.spec.holder_domain != domain
            || grant.domain != domain
            || grant.tenant != c.spec.identity.tenant
            || grant.mapped_request_digest != hash_bytes(&canonical(&mapped_request(c)?)?)
            || grant.purpose != "EXECUTE"
            || c.spec.action_ref["objectId"] != grant.subject_id
            || !time_valid
            || grant_until <= now_millis
        {
            return Err("SHARED_SEND_DENIED".into());
        }
        let actor = RequestScope::Holder { domain, installation: &c.spec.holder_installation };
        self.ledger.transaction_as(actor,request,&json!({"method":"ACCEPT","permit":permit,"grant":grant}),|db|{
   Ledger::serving(db)?;let(gate,fence,spec):(String,i64,Vec<u8>)=db.query_row("SELECT state,fence,spec FROM shared_gates WHERE claim_id=?1",[&c.claim_id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(sql)?;
   if gate!="ACTIVE"||fence!=c.fence||decode::<SharedClaim>(spec)?!=c.spec{return Err("SOURCE_FENCED".into());}
   let previous:Option<(SqlValue,String)>=db.query_row("SELECT invocation_id,request_digest FROM shared_invocations WHERE claim_id=?1",[&c.claim_id],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?;
   let digest=hash_bytes(&canonical(&json!({"grant":grant,"claimId":c.claim_id,"semanticDigest":c.spec.semantic_digest}))?);
   if let Some((storage,old))=previous{
       let id=local_invocation_id(&storage,domain,&c.spec.holder_installation)?;
       if id!=grant.attempt_id||old!=digest{return Err("SOURCE_ALREADY_ACCEPTED".into());}
       return Ok(json!({"invocationId":id,"knowledge":"ACCEPTED","duplicate":true}));
   }
   if !valid_attempt_id(&grant.attempt_id) { return Err("SHARED_SEND_DENIED".into()); }
   if holder_invocation_claim(db,domain,&c.spec.holder_installation,&grant.attempt_id)?.is_some(){
       return Err("SOURCE_ALREADY_ACCEPTED".into());
   }
   let capacity:i64=db.query_row("SELECT count(*) FROM shared_invocations WHERE state='ACCEPTED'",[],|r|r.get(0)).map_err(sql)?;
   if capacity>=4{return Err("SHARED_CAPACITY_EXCEEDED".into());}
   let storage=invocation_key(domain,&c.spec.holder_installation,&grant.attempt_id)?;
   db.execute("INSERT INTO shared_invocations VALUES(?1,?2,?3,'ACCEPTED',?4)",params![storage,c.claim_id,digest,canonical(&json!({"grant":grant,"permit":permit}))?]).map_err(sql)?;
   db.execute("INSERT INTO shared_invocation_names(claim_id,local_id) VALUES(?1,?2)",params![c.claim_id,grant.attempt_id]).map_err(sql)?;
   db.execute("UPDATE shared_gates SET revision=revision+1 WHERE claim_id=?1",[&c.claim_id]).map_err(sql)?;
   Ok(json!({"invocationId":grant.attempt_id,"knowledge":"ACCEPTED","duplicate":false}))
  },fault)
    }
    /// Completing an already accepted source opportunity remains legal after FreezeGate.
    pub fn complete(
        &mut self,
        actor: &str,
        request: &str,
        invocation: &str,
        fault: Option<&str>,
    ) -> Result<Value> {
        let claim = unique_invocation_claim(&self.ledger.db, invocation)?.ok_or("SHARED_INVOCATION_NOT_FOUND")?;
        self.complete_for_claim(actor, request, &claim, invocation, fault)
    }

    pub fn complete_for_claim(&mut self, actor: &str, request: &str, claim: &str, invocation: &str, fault: Option<&str>) -> Result<Value> {
        let executor = RequestScope::Executor { principal: actor, claim };
        self.ledger.transaction_as(executor, request, &json!({"method":"COMPLETE","invocationId":invocation}), |db| {
            let (storage,state,key,spec): (SqlValue,String,String,Vec<u8>) = db.query_row(
                "SELECT i.invocation_id,i.state,g.business_key,g.spec FROM shared_invocations i
                 JOIN shared_gates g USING(claim_id) WHERE i.claim_id=?1", [claim],
                |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))
            ).optional().map_err(sql)?.ok_or("SHARED_INVOCATION_NOT_FOUND")?;
            let spec: SharedClaim = decode(spec)?;
            if local_invocation_id(&storage,&spec.holder_domain,&spec.holder_installation)? != invocation {
                return Err("ORIGINAL_INVOCATION_MISMATCH".into());
            }
            let effect = object_id("shared-effect", &[&key]);
            if state != "FINAL" {
                let amount = quantity(spec.parameters["totalMinor"].as_str().ok_or("INVALID_CONTRACT")?)?;
                let bill_id = match &storage {
                    SqlValue::Text(_) => object_id("shared-bill", &[invocation]),
                    _ => object_id("shared-scoped-bill", &[&spec.holder_domain,&spec.holder_installation,invocation]),
                };
                let bill = json!({"originalInvocationId":invocation,"totalMinor":amount.to_string(),"finalFlag":true});
                db.execute("INSERT INTO shared_effects VALUES(?1,?2,?3,?4)",params![effect,key,storage,canonical(&spec.parameters)?]).map_err(sql)?;
                db.execute("INSERT INTO shared_bills VALUES(?1,?2,?3,'TEST_CNY_FEN',1,?4)",params![bill_id,storage,amount,canonical(&bill)?]).map_err(sql)?;
                db.execute("UPDATE shared_invocations SET state='FINAL' WHERE invocation_id=?1",[&storage]).map_err(sql)?;
                db.execute("UPDATE shared_gates SET revision=revision+1 WHERE claim_id=?1",[claim]).map_err(sql)?;
            }
            Ok(json!({"invocationId":invocation,"effectId":effect,"knowledge":"CONFIRMED","finalFlag":true,"totalMinor":spec.parameters["totalMinor"]}))
        }, fault)
    }

    fn original_for_claim(&self, claim: &str, invocation: &str) -> Result<Value> {
        let proof = self.proof(claim)?;
        if proof.body.accepted_invocations.as_slice() != [invocation] {
            return Err("ORIGINAL_INVOCATION_MISMATCH".into());
        }
        let knowledge = if proof.body.pending_invocations.is_empty() { "CONFIRMED" } else { "POSSIBLE" };
        Ok(json!({"invocationId":invocation,"knowledge":knowledge,"sourceProof":proof}))
    }

    pub fn query_original(&self, invocation: &str) -> Result<Value> {
        match unique_invocation_claim(&self.ledger.db, invocation)? {
            Some(id) => self.original_for_claim(&id, invocation),
            None => Ok(json!({"invocationId":invocation,"knowledge":"NOT_FOUND","completeness":"NOT_PROVEN","futureReject":false})),
        }
    }
    pub fn query_original_for_installation(&self, domain: &str, installation: &str, invocation: &str) -> Result<Value> {
        let id = holder_invocation_claim(&self.ledger.db, domain, installation, invocation)?.ok_or("SHARED_HOLDER_DENIED")?;
        self.original_for_claim(&id, invocation)
    }
    fn original_bill(&self, domain: &str, installation: &str, attempt: &str) -> Result<Option<(String, Value)>> {
        // C52 used a global text key. Keep those immutable bytes readable only by their
        // recorded holder. All new bills use a typed, installation-scoped primary key.
        let scoped = canonical(&json!([domain, installation, attempt]))?;
        let mut stmt = self.ledger.db.prepare("SELECT fingerprint,body FROM shared_query_bills
            WHERE query_attempt_id IN (?1,?2) ORDER BY typeof(query_attempt_id)='blob' DESC").map_err(sql)?;
        let mut rows = stmt.query(params![scoped, attempt]).map_err(sql)?;
        while let Some(row) = rows.next().map_err(sql)? {
            let result: Value = decode(row.get(1).map_err(sql)?)?;
            let owner = &result["queryBill"]["body"];
            if owner["holderDomain"] == domain && owner["holderInstallation"] == installation {
                return Ok(Some((row.get(0).map_err(sql)?, result)));
            }
        }
        Ok(None)
    }
    pub fn query_bill(&self, domain: &str, installation: &str, attempt: &str) -> Result<Value> {
        self.original_bill(domain, installation, attempt)?.map(|(_,body)|body)
            .ok_or_else(||"QUERY_BILL_NOT_OBSERVED".into())
    }
    pub fn query_paid(
        &mut self,
        domain: &str,
        installation: &str,
        request: &str,
        grant: &crate::egress::SendGrant,
        mapping: &Value,
        now: &str,
    ) -> Result<Value> {
        let id = mapping["shared"]["claimId"]
            .as_str()
            .ok_or("SHARED_CLAIM_REQUIRED")?;
        let original = mapping["shared"]["originalAttemptId"]
            .as_str()
            .ok_or("ORIGINAL_ATTEMPT_REQUIRED")?;
        let bytes: Vec<u8> = self
            .ledger
            .db
            .query_row(
                "SELECT spec FROM shared_gates WHERE claim_id=?1",
                [id],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql)?
            .ok_or("SHARED_QUERY_DENIED")?;
        let spec: SharedClaim = decode(bytes)?;
        self.ledger.scope(&spec)?;
        let expected = json!({"businessKey":crate::source::business_key(&spec.parameters)?,"shared":{"claimId":id,"originalAttemptId":original}});
        if grant.purpose != "QUERY"
            || spec.holder_installation != installation
            || request != object_id("query", &[&grant.attempt_id])
            || grant.domain != domain
            || spec.holder_domain != domain
            || grant.tenant != spec.identity.tenant
            || spec.action_ref["objectId"] != grant.subject_id
            || mapping != &expected
            || grant.mapped_request_digest != hash_bytes(&canonical(mapping)?)
            || request.is_empty()
            || grant.attempt_id.is_empty()
        {
            return Err("SHARED_QUERY_DENIED".into());
        }
        // Preserve a billed original even when this gate's subsequent state has advanced.
        let fingerprint = hash_bytes(&canonical(&json!({"grant":grant,"mapping":mapping}))?);
        if let Some((prior, body)) = self.original_bill(domain, installation, &grant.attempt_id)? {
            if prior != fingerprint {
                return Err("IDEMPOTENCY_CONFLICT".into());
            }
            return Ok(body);
        }
        if !valid_attempt_id(&grant.attempt_id) {
            return Err("SHARED_QUERY_DENIED".into());
        }
        let accepted: Option<SqlValue> = self
            .ledger
            .db
            .query_row(
                "SELECT invocation_id FROM shared_invocations WHERE claim_id=?1",
                [id],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql)?;
        if let Some(storage) = &accepted {
            if local_invocation_id(storage, domain, installation)? != original {
                return Err("ORIGINAL_INVOCATION_MISMATCH".into());
            }
        }
        crate::requalification::instant(&grant.not_after)?;
        if grant.not_after.as_str() <= now {
            return Err("SHARED_QUERY_EXPIRED".into());
        }
        self.ledger.trust_time(now)?;
        let result = if accepted.is_some() {
            self.original_for_claim(id, original)?
        } else {
            json!({"invocationId":original,"knowledge":"NOT_FOUND","completeness":"NOT_PROVEN","futureReject":false})
        };
        let bill = self.ledger.sign(
            "SOURCE_QUERY_BILL",
            QueryBill {
                query_attempt_id: grant.attempt_id.clone(),
                original_invocation_id: original.into(),
                claim_id: id.into(),
                action_ref: spec.action_ref,
                holder_domain: domain.into(),
                holder_installation: spec.holder_installation,
                source_account: spec.identity.source_account,
                mapping_digest: grant.mapped_request_digest.clone(),
                amount: "1".into(),
                unit: "TEST_QUERY_UNITS".into(),
                final_flag: true,
            },
        )?;
        let mut reply = result;
        if reply.get("sourceProof").is_none() {
            reply["sourceProof"] =
                serde_json::to_value(self.proof(id)?).map_err(|_| "INVALID_CONTRACT")?;
        }
        reply["queryBill"] = serde_json::to_value(bill).map_err(|_| "INVALID_CONTRACT")?;
        let bill_key = canonical(&json!([domain, installation, grant.attempt_id]))?;
        let actor = format!("query-installation:{}", hash_bytes(&canonical(&json!([domain, installation]))?));
        self.ledger.transaction(
            &actor,
            request,
            &json!({"method":"QUERY_PAID","grant":grant,"mapping":mapping}),
            |db| {
                db.execute(
                    "INSERT INTO shared_query_bills VALUES(?1,?2,?3)",
                    params![bill_key, fingerprint, canonical(&reply)?],
                )
                .map_err(sql)?;
                Ok(reply.clone())
            },
            None,
        )
    }
}
