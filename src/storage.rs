//! Single-process authority host. Transport authentication must supply VerifiedContext.
//! No network operations or external business writes occur in a B transaction.
use crate::protocol::{canonical, command_fingerprint, parse_strict};
use fs2::FileExt;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions},
    path::Path,
    time::Duration,
};

pub type Result<T> = std::result::Result<T, String>;
pub(crate) fn verify_connection(db: &Connection) -> Result<()> {
    if rusqlite::version_number() < 3_051_003 {
        return Err("UNQUALIFIED_SQLITE".into());
    }
    let mode: String = db
        .query_row("PRAGMA journal_mode", [], |x| x.get(0))
        .map_err(|e| e.to_string())?;
    let sync: i64 = db
        .query_row("PRAGMA synchronous", [], |x| x.get(0))
        .map_err(|e| e.to_string())?;
    let fk: i64 = db
        .query_row("PRAGMA foreign_keys", [], |x| x.get(0))
        .map_err(|e| e.to_string())?;
    let integrity: String = db
        .query_row("PRAGMA quick_check", [], |x| x.get(0))
        .map_err(|e| e.to_string())?;
    if mode != "wal" || sync != 2 || fk != 1 || integrity != "ok" {
        return Err("STORAGE_CONFIGURATION".into());
    }
    Ok(())
}

#[derive(Clone)]
pub struct VerifiedContext {
    pub tenant: String,
    pub domain: String,
    pub principal: String,
    pub logical_client: String,
    pub writer_generation: i64,
    pub can_read_results: bool,
    pub permissions: BTreeSet<String>,
    pub work_authorizations: Vec<crate::authority::WorkAuthorization>,
    pub original_effect_authorizations: Vec<crate::OriginalEffectAuthorization>,
    pub original_effect_envelopes: BTreeMap<String, Value>,
    pub original_financial_authorizations: Vec<crate::OriginalFinancialAuthorization>,
    pub original_bill_envelopes: BTreeMap<String, Value>,
    pub original_correction_envelopes: BTreeMap<String, Value>,
    pub now: String,
    pub verified_evidence: BTreeSet<String>,
    pub active_principals: BTreeSet<String>,
    pub accepted_transfers: BTreeMap<String, TransferAcceptance>,
    pub approved_payloads: BTreeMap<String, String>,
    pub environment_receipts: BTreeMap<String, EnvironmentReceipt>,
    pub mapped_requests: BTreeMap<String, Value>,
    pub source_observations: BTreeMap<String, Value>,
    pub meter_observations: BTreeMap<String, Value>,
    pub authority_decisions: BTreeMap<String, crate::authority::AuthorityDecision>,
    pub artifact_witnesses: BTreeMap<String, Value>,
    pub run_observations: BTreeMap<String, Value>,
    pub recovery_proofs: BTreeMap<String, crate::recovery_proof::VerifiedRecoveryProof>,
    pub sender_fence: i64,
    pub send_not_after: String,
}

#[derive(Clone)]
pub struct EnvironmentReceipt {
    pub binding_id: String,
    pub prepare_dispatch: String,
    pub environment_id: String,
    pub profile: String,
    pub not_after: String,
}
#[derive(Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TransferAcceptance {
    pub receiver: String,
    pub obligation_id: String,
    #[serde(with = "crate::protocol::decimal_i64")]
    pub obligation_revision: i64,
    pub not_after: String,
    pub scope_permitted: bool,
}

pub struct Store {
    host_upload: Option<crate::host_body::Upload>,
    connection: Connection,
    _writer_lock: File,
    _installation_lock: File,
    installation_id: String,
    validator: jsonschema::Validator,
    response_validator: jsonschema::Validator,
    instant_validator: jsonschema::Validator,
}

impl Store {
    pub(crate) fn first_send_basis(&self,c:&VerifiedContext,entries:&[crate::first_send_policy::Registration],a:&Value)->Result<Value>{
        let tx=self.connection.unchecked_transaction().map_err(crate::work::sql)?;
        let value=crate::first_send_policy::read_basis(&tx,c,&self.installation_id,entries,a)?;
        tx.commit().map_err(crate::work::sql)?;Ok(value)
    }
    pub(crate) fn first_send_grant(&self,c:&VerifiedContext,attempt:&str)->Result<Value>{
        if !c.can_read_results || !c.permissions.contains("egress.dispatch") || !c.permissions.contains("attempt.admit"){return Err("DENIED".into());}
        let tx=self.connection.unchecked_transaction().map_err(crate::work::sql)?;
        let value=crate::first_send::lineage::current_authorization(&tx,&c.tenant,&c.domain,attempt)?.ok_or("FIRST_SEND_AUTHORIZATION_REQUIRED")?;
        tx.commit().map_err(crate::work::sql)?;Ok(value)
    }
    pub(crate) fn query_first_send_grant(&self,c:&VerifiedContext,attempt:&str)->Result<Value>{crate::query_first_send::stored(&self.connection,c,attempt)}
    pub(crate) fn query_first_send_owner(&self,c:&VerifiedContext,attempt:&str)->Result<String>{crate::query_first_send::original_owner(&self.connection,c,attempt)}
    pub(crate) fn recheck_query_first_send(&self,c:&VerifiedContext,envelope:&Value)->Result<()>{
        let tx=self.connection.unchecked_transaction().map_err(crate::work::sql)?;
        crate::query_first_send::recheck(&tx,c,envelope)?;
        tx.commit().map_err(crate::work::sql)
    }
    pub(crate) fn first_send_original_owner(&self,c:&VerifiedContext,envelope:&Value)->Result<(String,String)>{
        if !c.can_read_results || !c.permissions.contains("egress.dispatch"){return Err("DENIED".into());}
        let attempt=envelope["grant"]["attempt_id"].as_str().ok_or("INVALID_HOST_REQUEST")?;
        crate::first_send_policy::admission_owner(&self.connection,&c.tenant,&c.domain,attempt)
    }
    pub(crate) fn recheck_first_send(&self,c:&VerifiedContext,envelope:&Value,entries:&[crate::first_send_policy::Registration],reference:&[crate::reference_bridge::Registration],adapter:&[crate::runtime_state::adapter_qualification::Registration])->Result<()>{
        let tx=self.connection.unchecked_transaction().map_err(crate::work::sql)?;
        crate::first_send_policy::recheck(&tx,c,&self.installation_id,envelope,entries,reference,adapter)?;
        tx.commit().map_err(crate::work::sql)
    }
    pub(crate) fn stage_host_body(
        &mut self,
        c: &VerifiedContext,
        permission: &str,
        key: String,
        total: usize,
        offset: usize,
        bytes: &[u8],
    ) -> Result<Value> {
        crate::runtime_state::current(&self.connection, c, permission)?;
        let received =
            crate::host_body::Upload::append(&mut self.host_upload, key, total, offset, bytes)?;
        Ok(
            json!({"state":"STAGED_VOLATILE","receivedBytes":received.to_string(),"totalBytes":total.to_string()}),
        )
    }
    pub(crate) fn staged_host_body(
        &self,
        c: &VerifiedContext,
        permission: &str,
        key: &str,
    ) -> Result<Vec<u8>> {
        crate::runtime_state::current(&self.connection, c, permission)?;
        crate::host_body::Upload::complete(&self.host_upload, key)
    }
    /// Empty, independent synthetic domain only; cannot resume or enable an existing ledger.
    pub fn bootstrap_hetero_development(
        &mut self,
        tenant: &str,
        domain: &str,
        backup: &Path,
    ) -> Result<()> {
        let nonempty:bool=self.connection.query_row("SELECT EXISTS(SELECT 1 FROM domain_state) OR EXISTS(SELECT 1 FROM command_results)",[],|r|r.get(0)).map_err(|e|e.to_string())?;
        if nonempty || crate::hetero::installed(&self.connection)? {
            return Err("DEVELOPMENT_PROFILE_REQUIRES_FRESH_AUTHORITY".into());
        }
        verify_connection(&self.connection)?;
        crate::private_storage::snapshot(&self.connection,backup)?;
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(backup)
            .and_then(|f| f.sync_all())
            .map_err(|e| e.to_string())?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        tx.execute_batch(include_str!("../contracts/hetero/001.sql"))
            .map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO hetero_schema VALUES('hetero-1/001',?1)",
            [crate::protocol::hash_bytes(include_bytes!(
                "../contracts/hetero/001.sql"
            ))],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        self.bootstrap_development(tenant, domain, "scope", "MODEL", "TEST_UNITS", 100)?;
        for (name, dim, unit) in [
            ("service-scope", "SERVICE", "TEST_CREDIT"),
            ("service-slots", "SERVICE_CONCURRENCY", "TEST_SLOTS"),
            ("query-scope", "QUERY", "TEST_QUERY_UNITS"),
        ] {
            self.install_development_scope(tenant, domain, name, dim, unit, 100)?;
        }
        Ok(())
    }
    pub fn hetero_description(&self, ctx: &VerifiedContext) -> Result<Value> {
        crate::runtime_state::current(&self.connection, ctx, "engine.read")?;
        let installed = crate::hetero::installed(&self.connection)?;
        Ok(
            json!({"extensionId":"hetero-1","schemaVersion":"1","installed":installed,"schemaDigest":crate::protocol::hash_bytes(include_bytes!("../contracts/hetero/commands.schema.json")),"supportedCommands":if installed {vec!["RegisterEngineProfile","RecordQualification","WithdrawQualification","RegisterServiceEndpoint","LinkServiceInvocation","RecordServiceObservation","RecordServiceCapacity","ConfirmServiceBinding","RetireServiceEndpoint","PrepareContinuation","CommitContinuation"]}else{vec![]},"qualificationCeiling":"DEV_BOUNDED","serviceExecution":"FIXED_LOOPBACK_DEV_ONLY","nativeResume":"UNSUPPORTED","continuation":"B_VERIFIED_NEW_RUN_ONLY"}),
        )
    }
    /// Fresh synthetic installations only; never enables an existing authority ledger.
    pub fn bootstrap_federation_development(
        &mut self,
        tenant: &str,
        domain: &str,
        stable: &str,
        backup: &Path,
    ) -> Result<()> {
        let nonempty:bool=self.connection.query_row("SELECT EXISTS(SELECT 1 FROM domain_state) OR EXISTS(SELECT 1 FROM command_results)",[],|r|r.get(0)).map_err(crate::work::sql)?;
        if nonempty
            || crate::federation::installed(&self.connection)?
            || stable.is_empty()
            || stable.len() > 128
        {
            return Err("DEVELOPMENT_PROFILE_REQUIRES_FRESH_AUTHORITY".into());
        }
        verify_connection(&self.connection)?;
        crate::private_storage::snapshot(&self.connection,backup)?;
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(backup)
            .and_then(|f| f.sync_all())
            .map_err(|e| e.to_string())?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::work::sql)?;
        tx.execute_batch(include_str!("../contracts/federation/001.sql"))
            .map_err(crate::work::sql)?;
        tx.execute(
            "INSERT INTO federation_schema VALUES('federation-1/001',?1)",
            [crate::protocol::hash_bytes(include_bytes!(
                "../contracts/federation/001.sql"
            ))],
        )
        .map_err(crate::work::sql)?;
        tx.execute(
            "INSERT INTO domain_state VALUES(?1,?2,1,0,0,'SERVING')",
            params![tenant, domain],
        )
        .map_err(crate::work::sql)?;
        for (scope, dimension, unit) in [
            ("scope", "MODEL", "TEST_UNITS"),
            ("query-scope", "QUERY", "TEST_QUERY_UNITS"),
            ("purchase-scope", "PURCHASE", "TEST_CNY_FEN"),
        ] {
            tx.execute(
                "INSERT INTO resource_scopes VALUES(?1,?2,?3,?4,?5,100,100,0)",
                params![tenant, domain, scope, dimension, unit],
            )
            .map_err(crate::work::sql)?;
        }
        tx.execute_batch(include_str!("../contracts/federation/003.sql"))
            .map_err(crate::work::sql)?;
        tx.execute(
            "INSERT INTO federation_lifecycle_schema VALUES('federation-1/003',?1)",
            [crate::protocol::hash_bytes(include_bytes!(
                "../contracts/federation/003.sql"
            ))],
        )
        .map_err(crate::work::sql)?;
        tx.execute(
            "INSERT INTO federation_local VALUES(?1,?2,?3,?4,1)",
            params![tenant, domain, stable, self.installation_id],
        )
        .map_err(crate::work::sql)?;
        crate::writer_identity::record(&tx,&self.installation_id)?;
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        Ok(())
    }
    pub fn enable_shared_authority(&mut self, c: &VerifiedContext, backup: &Path) -> Result<Value> {
        crate::runtime_state::current(&self.connection, c, "shared.migrate")?;
        if crate::federation_shared::installed(&self.connection)? {
            crate::federation_shared::verify_storage(&self.connection)?;
            return Ok(json!({"installed":true}));
        }
        let safe:bool=self.connection.query_row("SELECT NOT EXISTS(SELECT 1 FROM domain_state WHERE mode<>'RECOVERY_ONLY') OR (NOT EXISTS(SELECT 1 FROM command_results) AND NOT EXISTS(SELECT 1 FROM work_items))",[],|r|r.get(0)).map_err(crate::work::sql)?;
        if !safe {
            return Err("MAINTENANCE_REQUIRED".into());
        }
        verify_connection(&self.connection)?;
        crate::private_storage::snapshot(&self.connection,backup)?;
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(backup)
            .and_then(|f| f.sync_all())
            .map_err(|e| e.to_string())?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::work::sql)?;
        tx.execute_batch(include_str!("../contracts/federation/002.sql"))
            .map_err(crate::work::sql)?;
        tx.execute(
            "INSERT INTO federation_shared_schema VALUES('federation-1/002',?1)",
            [crate::protocol::hash_bytes(include_bytes!(
                "../contracts/federation/002.sql"
            ))],
        )
        .map_err(crate::work::sql)?;
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        Ok(json!({"installed":true,"qualificationCeiling":"DEV_BOUNDED"}))
    }
    pub fn register_shared_scope(&mut self, c: &VerifiedContext, profile: &Value) -> Result<Value> {
        crate::runtime_state::current(&self.connection, c, "shared.scope.register")?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::work::sql)?;
        let result = crate::federation_shared::register(&tx, c, profile)?;
        crate::runtime_state::audit(
            &tx,
            c,
            "SHARED_SCOPE_REGISTERED",
            crate::work::text(profile, "scopeId")?,
            &result,
        )?;
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        Ok(result)
    }
    pub fn shared_action_intent(
        &self,
        c: &VerifiedContext,
        action: &str,
    ) -> Result<crate::shared_protocol::SharedClaim> {
        crate::runtime_state::current(&self.connection, c, "shared.claim.read")?;
        crate::federation_shared::intent(&self.connection, c, action)
    }
    pub fn adopt_shared_claim(
        &mut self,
        c: &VerifiedContext,
        action: &str,
        receipt: &crate::shared_protocol::SignedFact<crate::shared_protocol::ClaimReceipt>,
        proof: &crate::shared_protocol::SignedFact<crate::shared_protocol::GateProof>,
    ) -> Result<Value> {
        crate::runtime_state::current(&self.connection, c, "shared.claim.adopt")?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::work::sql)?;
        let result = crate::federation_shared::adopt(&tx, c, action, receipt, proof)?;
        crate::runtime_state::audit(&tx, c, "SHARED_CLAIM_ADOPTED", action, &result)?;
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        Ok(result)
    }
    pub fn import_shared_query_usage(
        &mut self,
        ctx: &VerifiedContext,
        attempt: &str,
        bill: &crate::shared_protocol::SignedFact<crate::shared_protocol::QueryBill>,
    ) -> Result<Value> {
        crate::runtime_state::current(&self.connection, ctx, "shared.source.observe")?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::work::sql)?;
        let result = crate::federation_shared::import_query_usage(&tx, ctx, attempt, bill)?;
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        Ok(result)
    }
    pub fn import_shared_usage(
        &mut self,
        c: &VerifiedContext,
        action: &str,
        proof: &crate::shared_protocol::SignedFact<crate::shared_protocol::GateProof>,
    ) -> Result<Value> {
        crate::runtime_state::current(&self.connection, c, "shared.source.observe")?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::work::sql)?;
        let result = crate::federation_shared::import_usage(&tx, c, action, proof)?;
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        Ok(result)
    }
    pub fn enable_federation(
        &mut self,
        ctx: &VerifiedContext,
        backup: &Path,
        stable_authority: &str,
    ) -> Result<Value> {
        crate::runtime_state::current(&self.connection, ctx, "federation.migrate")?;
        if crate::federation::installed(&self.connection)? {
            crate::federation::verify_storage(&self.connection)?;
            let same:bool=self.connection.query_row("SELECT EXISTS(SELECT 1 FROM federation_local WHERE tenant_id=?1 AND domain_id=?2 AND stable_authority=?3)",params![ctx.tenant,ctx.domain,stable_authority],|r|r.get(0)).map_err(crate::work::sql)?;
            if !same {
                return Err("AUTHORITY_IDENTITY_MISMATCH".into());
            }
            return Ok(json!({"extensionId":"federation-1","installed":true}));
        }
        let safe: bool = self
            .connection
            .query_row(
                "SELECT count(*)=1 AND min(mode)='RECOVERY_ONLY' FROM domain_state",
                [],
                |r| r.get(0),
            )
            .map_err(crate::work::sql)?;
        if !safe || stable_authority.is_empty() || stable_authority.len() > 128 {
            return Err("MAINTENANCE_REQUIRED".into());
        }
        verify_connection(&self.connection)?;
        crate::private_storage::snapshot(&self.connection,backup)?;
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(backup)
            .and_then(|f| f.sync_all())
            .map_err(|e| e.to_string())?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::work::sql)?;
        tx.execute_batch(include_str!("../contracts/federation/001.sql"))
            .map_err(crate::work::sql)?;
        tx.execute(
            "INSERT INTO federation_schema VALUES('federation-1/001',?1)",
            [crate::protocol::hash_bytes(include_bytes!(
                "../contracts/federation/001.sql"
            ))],
        )
        .map_err(crate::work::sql)?;
        tx.execute(
            "INSERT INTO federation_local VALUES(?1,?2,?3,?4,1)",
            params![
                ctx.tenant,
                ctx.domain,
                stable_authority,
                self.installation_id
            ],
        )
        .map_err(crate::work::sql)?;
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        Ok(
            json!({"extensionId":"federation-1","installed":true,"qualificationCeiling":"DEV_BOUNDED"}),
        )
    }
    pub fn federation_snapshot(&self, c: &VerifiedContext, key: Option<&str>) -> Result<Value> {
        crate::runtime_state::current(&self.connection, c, "federation.read")?;
        if !crate::federation::installed(&self.connection)? {
            return Ok(json!({"installed":false}));
        }
        let (stable,epoch):(String,i64)=self.connection.query_row("SELECT stable_authority,authority_epoch FROM federation_local WHERE tenant_id=?1 AND domain_id=?2",params![c.tenant,c.domain],|r|Ok((r.get(0)?,r.get(1)?))).map_err(crate::work::sql)?;
        let mut delegation = key
            .map(|k| crate::federation::record(&self.connection, c, k))
            .transpose()?;
        if let Some(d) = delegation.as_mut() {
            // Internal arithmetic uses i64; every public revision remains decimal text.
            for field in ["revision", "controlRevision"] {
                d[field] = d[field]
                    .as_i64()
                    .ok_or("INVALID_CONTRACT")?
                    .to_string()
                    .into();
            }
        }
        Ok(
            json!({"installed":true,"installationId":self.installation_id,"stableAuthority":stable,"authorityEpoch":epoch.to_string(),"delegation":delegation,"productionCertified":false}),
        )
    }
    pub fn federation_outbox(&self, c: &VerifiedContext, message_id: &str) -> Result<Value> {
        crate::runtime_state::current(&self.connection, c, "federation.gateway")?;
        let body:Vec<u8>=self.connection.query_row("SELECT body FROM federation_outbox WHERE tenant_id=?1 AND domain_id=?2 AND message_id=?3",params![c.tenant,c.domain,message_id],|r|r.get(0)).map_err(crate::work::sql)?;
        let s: Value = serde_json::from_slice(&body).map_err(|_| "INVALID_CONTRACT")?;
        let new = matches!(
            s["kind"].as_str(),
            Some("OFFER" | "PREPARED" | "GRANT" | "ACTIVATED")
        );
        crate::federation_messages::peer(
            &self.connection,
            c,
            crate::work::text(&s, "receiverDomain")?,
            new,
        )?;
        if new {
            crate::federation::not_stopped(
                &self.connection,
                c,
                if s["kind"] == "OFFER" || s["kind"] == "GRANT" {
                    &c.domain
                } else {
                    crate::work::text(&s, "receiverDomain")?
                },
                crate::work::text(&s, "delegationId")?,
            )?;
            if crate::work::text(&s, "notAfter")? <= c.now.as_str() {
                return Err("DEADLINE_EXCEEDED".into());
            }
        }
        Ok(s)
    }
    pub fn close_federation_disposition(
        &mut self,
        c: &VerifiedContext,
        p: &Value,
    ) -> Result<Value> {
        crate::runtime_state::current(&self.connection, c, "delegation.disposition.close")?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::work::sql)?;
        let result = crate::federation_resources::close_disposition(&tx, c, p)?;
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        Ok(result)
    }
    pub fn enable_federation_lifecycle(
        &mut self,
        c: &VerifiedContext,
        backup: &Path,
    ) -> Result<Value> {
        crate::runtime_state::current(&self.connection, c, "federation.migrate")?;
        if crate::federation_artifacts::installed(&self.connection)? {
            crate::federation_artifacts::verify(&self.connection)?;
            return Ok(json!({"schemaVersion":"federation-1/003","installed":true}));
        }
        let safe: bool = self
            .connection
            .query_row(
                "SELECT count(*)=1 AND min(mode)='RECOVERY_ONLY' FROM domain_state",
                [],
                |r| r.get(0),
            )
            .map_err(crate::work::sql)?;
        if !safe || !crate::federation::installed(&self.connection)? {
            return Err("MAINTENANCE_REQUIRED".into());
        }
        verify_connection(&self.connection)?;
        crate::private_storage::snapshot(&self.connection,backup)?;
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(backup)
            .and_then(|f| f.sync_all())
            .map_err(|e| e.to_string())?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::work::sql)?;
        tx.execute_batch(include_str!("../contracts/federation/003.sql"))
            .map_err(crate::work::sql)?;
        tx.execute(
            "INSERT INTO federation_lifecycle_schema VALUES('federation-1/003',?1)",
            [crate::protocol::hash_bytes(include_bytes!(
                "../contracts/federation/003.sql"
            ))],
        )
        .map_err(crate::work::sql)?;
        // Backfill only already assigned original query units, preserving the
        // existing outstanding total, Action identity, and historical bill.
        let bad:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM allocations a WHERE a.tenant_id=?1 AND a.domain_id=?2 AND a.outstanding < (SELECT coalesce(sum(h.remaining),0) FROM federation_disposition_holds h WHERE h.tenant_id=a.tenant_id AND h.domain_id=a.domain_id AND h.allocation_id=a.allocation_id)+(SELECT count(*) FROM federation_query_intents q JOIN federation_disposition_holds h USING(tenant_id,domain_id,delegation_key) WHERE h.tenant_id=a.tenant_id AND h.domain_id=a.domain_id AND h.allocation_id=a.allocation_id AND NOT EXISTS(SELECT 1 FROM reservations r WHERE r.tenant_id=q.tenant_id AND r.domain_id=q.domain_id AND r.reservation_id=q.query_id)))",params![c.tenant,c.domain],|r|r.get(0)).map_err(crate::work::sql)?;
        if bad {
            return Err("UNRESOLVED_EXPOSURE".into());
        }
        tx.execute("INSERT INTO reservations(tenant_id,domain_id,reservation_id,allocation_id,maximum,confirmed,source_revision,finality,last_digest) SELECT q.tenant_id,q.domain_id,q.query_id,h.allocation_id,1,0,-1,0,'' FROM federation_query_intents q JOIN federation_disposition_holds h USING(tenant_id,domain_id,delegation_key) WHERE q.tenant_id=?1 AND q.domain_id=?2 AND NOT EXISTS(SELECT 1 FROM reservations r WHERE r.tenant_id=q.tenant_id AND r.domain_id=q.domain_id AND r.reservation_id=q.query_id)",params![c.tenant,c.domain]).map_err(crate::work::sql)?;
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        Ok(json!({"schemaVersion":"federation-1/003","installed":true,"mode":"RECOVERY_ONLY"}))
    }
    pub fn respond_federation_query(&mut self, c: &VerifiedContext, mid: &str) -> Result<Value> {
        crate::runtime_state::current(&self.connection, c, "federation.gateway")?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::work::sql)?;
        let result = crate::federation_queries::respond(&tx, c, mid)?;
        crate::runtime_state::audit(&tx, c, "FEDERATION_QUERY_RESPONDED", mid, &result)?;
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        Ok(result)
    }
    pub fn adopt_federation_query_reply(
        &mut self,
        c: &VerifiedContext,
        mid: &str,
    ) -> Result<Value> {
        crate::runtime_state::current(&self.connection, c, "federation.gateway")?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::work::sql)?;
        let result = crate::federation_queries::adopt(&tx, c, mid)?;
        crate::runtime_state::audit(&tx, c, "FEDERATION_QUERY_REPLY_ADOPTED", mid, &result)?;
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        Ok(result)
    }
    pub fn publish_federation_result(
        &mut self,
        c: &VerifiedContext,
        key: &str,
        revision: i64,
        evidence: &Value,
        bodies: &std::collections::BTreeMap<String, Vec<u8>>,
    ) -> Result<Value> {
        crate::runtime_state::current(&self.connection, c, "delegation.publish")?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::work::sql)?;
        let result = crate::federation_artifacts::publish(&tx, c, key, revision, evidence, bodies)?;
        crate::runtime_state::audit(&tx, c, "FEDERATION_RESULT_PUBLISHED", key, &result)?;
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        Ok(result)
    }
    pub fn federation_result_body(
        &self,
        c: &VerifiedContext,
        mid: &str,
        id: &str,
    ) -> Result<Vec<u8>> {
        crate::runtime_state::current(&self.connection, c, "federation.gateway")?;
        crate::federation_artifacts::body(&self.connection, c, mid, id)
    }
    pub fn adopt_federation_body(
        &mut self,
        c: &VerifiedContext,
        mid: &str,
        id: &str,
        bytes: &[u8],
    ) -> Result<Value> {
        crate::runtime_state::current(&self.connection, c, "federation.gateway")?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::work::sql)?;
        let result = crate::federation_artifacts::adopt(&tx, c, mid, id, bytes)?;
        crate::runtime_state::audit(&tx, c, "FEDERATION_BODY_ADOPTED", mid, &result)?;
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        Ok(result)
    }
    pub fn apply_federation_receipt(
        &mut self,
        c: &VerifiedContext,
        message_id: &str,
        fault: Option<&str>,
    ) -> Result<Value> {
        crate::runtime_state::current(&self.connection, c, "federation.gateway")?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::work::sql)?;
        let result = crate::federation_receipts::apply(&tx, c, message_id)?;
        if fault == Some("before_commit") {
            return Err("INJECTED_BEFORE_COMMIT".into());
        }
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        if fault == Some("after_commit") {
            return Err("INJECTED_AFTER_COMMIT".into());
        }
        Ok(result)
    }
    pub fn receive_federation(
        &mut self,
        c: &VerifiedContext,
        bytes: &[u8],
        fault: Option<&str>,
    ) -> Result<Value> {
        crate::runtime_state::current(&self.connection, c, "federation.gateway")?;
        if !crate::federation::installed(&self.connection)? {
            return Err("UNSUPPORTED".into());
        }
        let envelope = parse_strict(bytes)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::work::sql)?;
        let v = crate::federation_messages::receive(&tx, c, &envelope)?;
        if fault == Some("before_commit") {
            return Err("INJECTED_BEFORE_COMMIT".into());
        }
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        if fault == Some("after_commit") {
            return Err("INJECTED_AFTER_COMMIT".into());
        }
        Ok(v)
    }
    pub fn enable_hetero(&mut self, ctx: &VerifiedContext, backup: &Path) -> Result<Value> {
        crate::runtime_state::current(&self.connection, ctx, "hetero.migrate")?;
        let mode: String = self
            .connection
            .query_row(
                "SELECT mode FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
                params![ctx.tenant, ctx.domain],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        let unsafe_domains: bool = self
            .connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM domain_state WHERE mode<>'RECOVERY_ONLY')",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if mode != "RECOVERY_ONLY" || unsafe_domains {
            return Err("MAINTENANCE_REQUIRED".into());
        }
        if crate::hetero::installed(&self.connection)? {
            crate::hetero::verify_storage(&self.connection)?;
            return Ok(json!({"extensionId":"hetero-1","installed":true}));
        }
        verify_connection(&self.connection)?;
        crate::private_storage::snapshot(&self.connection,backup)?;
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(backup)
            .and_then(|f| f.sync_all())
            .map_err(|e| e.to_string())?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        tx.execute_batch(include_str!("../contracts/hetero/001.sql"))
            .map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO hetero_schema VALUES('hetero-1/001',?1)",
            [crate::protocol::hash_bytes(include_bytes!(
                "../contracts/hetero/001.sql"
            ))],
        )
        .map_err(|e| e.to_string())?;
        let bad: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check)",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if bad {
            return Err("MIGRATION_INVALID".into());
        }
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        Ok(json!({"extensionId":"hetero-1","installed":true,"backup":backup.to_str()}))
    }
    pub fn enable_adaptive(&mut self, ctx: &VerifiedContext, backup: &Path) -> Result<Value> {
        if !ctx.permissions.contains("adaptive.migrate") || !ctx.can_read_results {
            return Err("DENIED".into());
        }
        let (mode,generation):(String,i64)=self.connection.query_row("SELECT mode,writer_generation FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",params![ctx.tenant,ctx.domain],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|e|e.to_string())?;
        let empty:bool=self.connection.query_row("SELECT NOT EXISTS(SELECT 1 FROM command_results) AND NOT EXISTS(SELECT 1 FROM work_items)",[],|r|r.get(0)).map_err(|e|e.to_string())?;
        if generation != ctx.writer_generation || mode != "RECOVERY_ONLY" && !empty {
            return Err("MAINTENANCE_REQUIRED".into());
        }
        if crate::adaptive::installed(&self.connection)? {
            return Ok(json!({"schemaVersion":"adapt-1","installed":true}));
        }
        verify_connection(&self.connection)?;
        crate::private_storage::snapshot(&self.connection,backup)?;
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(backup)
            .and_then(|f| f.sync_all())
            .map_err(|e| e.to_string())?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        tx.execute_batch(include_str!("../contracts/adaptive.sql"))
            .map_err(|e| e.to_string())?;
        for table in [
            "adaptive_decisions",
            "adaptive_steps",
            "adaptive_step_results",
            "adaptive_feedback",
            "adaptive_rounds",
        ] {
            tx.execute_batch(&format!("CREATE TRIGGER {table}_immutable_update BEFORE UPDATE ON {table} BEGIN SELECT RAISE(ABORT,'immutable adaptive record'); END; CREATE TRIGGER {table}_immutable_delete BEFORE DELETE ON {table} BEGIN SELECT RAISE(ABORT,'immutable adaptive record'); END;")).map_err(|e|e.to_string())?;
        }
        tx.execute(
            "INSERT INTO adaptive_schema VALUES('adapt-1',?1)",
            [crate::protocol::hash_bytes(include_bytes!(
                "../contracts/adaptive.sql"
            ))],
        )
        .map_err(|e| e.to_string())?;
        let violations: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check)",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if violations {
            return Err("MIGRATION_INVALID".into());
        }
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        Ok(json!({"schemaVersion":"adapt-1","installed":true,"backup":backup.to_str()}))
    }
    pub fn adaptive_snapshot(&self, ctx: &VerifiedContext, work: &str) -> Result<Value> {
        if !ctx.can_read_results || !ctx.permissions.contains("adaptive.read") {
            return Err("DENIED".into());
        }
        crate::authority::read_work(&self.connection,ctx,work)?;
        crate::adaptive::snapshot(&self.connection, ctx, work, None)
    }
    pub fn stamp_adaptive_feedback(
        &mut self,
        c: &VerifiedContext,
        work: &str,
        event: &str,
    ) -> Result<Value> {
        if !c.can_read_results
            || !c.permissions.contains("adaptive.feedback")
            || !c.permissions.contains("source.attest")
        {
            return Err("DENIED".into());
        }
        crate::adaptive::stamp_feedback(&self.connection, c, work, event)
    }
    pub fn claim_adaptive_evidence(&mut self, c: &VerifiedContext, op: &str) -> Result<Value> {
        if !c.can_read_results
            || !c.permissions.contains("native.admit")
            || !c.permissions.contains("adaptive.coordinate")
        {
            return Err("DENIED".into());
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let result = crate::adaptive::claim_evidence(&tx, c, op)?;
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        Ok(result)
    }
    pub fn open(path: &Path) -> Result<Self> {
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path.with_extension("writer-lock"))
            .map_err(|e| e.to_string())?;
        lock.try_lock_exclusive()
            .map_err(|_| "WRITER_ALREADY_ACTIVE")?;
        let (installation_lock, installation_id) = crate::authority_lock::acquire(path)?;
        let connection = Connection::open(path).map_err(|e| e.to_string())?;
        crate::hetero::verify_storage(&connection)?;
        crate::federation::verify_storage(&connection)?;
        crate::federation_shared::verify_storage(&connection)?;
        crate::federation_artifacts::verify(&connection)?;
        if crate::adaptive::installed(&connection)? {
            let (version, digest): (String, String) = connection
                .query_row("SELECT version,ddl_digest FROM adaptive_schema", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .map_err(|e| e.to_string())?;
            if version != "adapt-1"
                || digest
                    != crate::protocol::hash_bytes(include_bytes!("../contracts/adaptive.sql"))
            {
                return Err("UNSUPPORTED_STORAGE_VERSION".into());
            }
        }
        connection
            .busy_timeout(Duration::from_millis(500))
            .map_err(|e| e.to_string())?;
        connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF;")
            .map_err(|e| e.to_string())?;
        let version = rusqlite::version_number();
        if version < 3_051_003 {
            return Err(format!("UNQUALIFIED_SQLITE:{version}"));
        }
        let mode: String = connection
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let sync: i64 = connection
            .query_row("PRAGMA synchronous", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let fk: i64 = connection
            .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let integrity: String = connection
            .query_row("PRAGMA quick_check", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        if mode != "wal" || sync != 2 || fk != 1 || integrity != "ok" {
            return Err("STORAGE_CONFIGURATION".into());
        }
        connection
            .execute_batch(include_str!("../contracts/authority.sql"))
            .map_err(|e| e.to_string())?;
        connection
            .execute_batch(include_str!("../contracts/requalification.sql"))
            .map_err(|e| e.to_string())?;
        connection
            .execute_batch(include_str!("../contracts/federation-recovery.sql"))
            .map_err(|e| e.to_string())?;
        connection
            .execute(
                "INSERT OR IGNORE INTO authority_installation VALUES(1,?1)",
                [&installation_id],
            )
            .map_err(|e| e.to_string())?;
        connection
            .execute_batch(include_str!("../contracts/kernel.sql"))
            .map_err(|e| e.to_string())?;
        connection
            .execute_batch(include_str!("../contracts/standing-observation.sql"))
            .map_err(|e| e.to_string())?;
        connection
            .execute_batch(include_str!("../contracts/resources.sql"))
            .map_err(|e| e.to_string())?;
        connection
            .execute_batch(include_str!("../contracts/standing-admission.sql"))
            .map_err(|e| e.to_string())?;
        connection
            .execute_batch(include_str!("../contracts/actions.sql"))
            .map_err(|e| e.to_string())?;
        connection
            .execute_batch(include_str!("../contracts/attempts.sql"))
            .map_err(|e| e.to_string())?;
        let recovery_columns: Vec<String> = connection
            .prepare("PRAGMA table_info(recovery_bindings)")
            .map_err(|e| e.to_string())?
            .query_map([], |r| r.get(1))
            .map_err(|e| e.to_string())?
            .collect::<std::result::Result<_, _>>()
            .map_err(|e| e.to_string())?;
        if !recovery_columns.iter().any(|name| name == "fenced") {
            // Draft-1 upgrade is fail-closed: old bindings need newly authorized replacements.
            const MIGRATION: &str = "ALTER TABLE recovery_bindings ADD COLUMN fenced INTEGER NOT NULL DEFAULT 0 CHECK(fenced IN(0,1)); UPDATE recovery_bindings SET fenced=1,revision=revision+1;";
            connection.execute_batch("BEGIN IMMEDIATE; CREATE TABLE IF NOT EXISTS schema_migrations(migration_id TEXT PRIMARY KEY,digest TEXT NOT NULL);").map_err(|e|e.to_string())?;
            connection
                .execute_batch(MIGRATION)
                .map_err(|e| e.to_string())?;
            connection
                .execute(
                    "INSERT INTO schema_migrations VALUES('draft1-recovery-fence',?1)",
                    [crate::protocol::hash_bytes(MIGRATION.as_bytes())],
                )
                .map_err(|e| e.to_string())?;
            connection
                .execute_batch("COMMIT")
                .map_err(|e| e.to_string())?;
        }
        connection
            .execute_batch(include_str!("../contracts/incidents.sql"))
            .map_err(|e| e.to_string())?;
        connection
            .execute_batch(include_str!("../contracts/runtime.sql"))
            .map_err(|e| e.to_string())?;
        connection
            .execute_batch(include_str!("../contracts/runtime-support.sql"))
            .map_err(|e| e.to_string())?;
        crate::runtime_state::deepseek_reconciliation::install(&connection)?;
        crate::runtime_state::native_occurrence::install(&connection)?;
        crate::runtime_state::adapter_qualification::install(&connection)?;
        crate::reference_bridge::original_disposition_policy::install(&connection)?;
        crate::runtime_state::hosted_binding::install(&connection)?;
        connection
            .execute_batch(include_str!("../contracts/native-model-budgets.sql"))
            .map_err(|e| e.to_string())?;
        connection
            .execute_batch(include_str!("../contracts/product.sql"))
            .map_err(|e| e.to_string())?;
        connection
            .execute_batch(include_str!("../contracts/product-support.sql"))
            .map_err(|e| e.to_string())?;
        connection.execute_batch(include_str!("../contracts/collaboration.sql"))
            .map_err(|e|e.to_string())?;
        crate::risk_s1::install(&connection)?;
        crate::purchase_s2::install(&connection)?;
        crate::reference_bridge::install(&connection)?;
        crate::first_send_policy::install(&connection)?;
        crate::context_s3::install(&connection)?;
        connection.execute_batch(include_str!("../contracts/prompt-assets.sql"))
            .map_err(crate::work::sql)?;
        connection.execute_batch(include_str!("../contracts/skill-trial.sql")).map_err(crate::work::sql)?;
        connection.execute_batch(include_str!("../contracts/joint-capacity.sql")).map_err(crate::work::sql)?;
        crate::versions::install(&connection)?;
        connection
            .execute_batch(include_str!("../contracts/messages.sql"))
            .map_err(|e| e.to_string())?;
        // The OS-held lock excludes another host using this API. This does not fence old D senders.
        let exhausted:bool=connection.query_row("SELECT EXISTS(SELECT 1 FROM domain_state WHERE writer_generation=9223372036854775807 OR revision=9223372036854775807)",[],|r|r.get(0)).map_err(|e|e.to_string())?;
        if exhausted {
            return Err("MAINTENANCE_REQUIRED".into());
        }
        crate::writer_identity::install(&connection)?;
        let writer_tx=connection.unchecked_transaction().map_err(|e|e.to_string())?;
        crate::responsibility_recovery::reconcile(&writer_tx)?;
        crate::prepared_query_rebind::install(&writer_tx)?;
          crate::original_finance::install(&writer_tx)?;
          crate::original_effect::install(&writer_tx)?;
        writer_tx
            .execute(
                "UPDATE domain_state SET writer_generation=writer_generation+1,revision=revision+1,mode='RECOVERY_ONLY' WHERE writer_generation<9223372036854775807 AND revision<9223372036854775807",
                [],
            )
            .map_err(|e| e.to_string())?;
        crate::writer_identity::record(&writer_tx,&installation_id)?;
        writer_tx.commit().map_err(|e|format!("COMMIT_UNKNOWN:{e}"))?;
        let schema: Value = serde_json::from_str(include_str!("../contracts/commands.schema.json"))
            .map_err(|e| e.to_string())?;
        let validator = jsonschema::draft202012::options()
            .should_validate_formats(true)
            .build(&schema)
            .map_err(|e| e.to_string())?;
        let instant_validator = jsonschema::draft202012::options()
            .should_validate_formats(true)
            .build(&schema["$defs"]["Instant"])
            .map_err(|e| e.to_string())?;
        let response_schema: Value =
            serde_json::from_str(include_str!("../contracts/responses.schema.json"))
                .map_err(|e| e.to_string())?;
        let response_validator = jsonschema::draft202012::options()
            .should_validate_formats(true)
            .build(&response_schema)
            .map_err(|e| e.to_string())?;
        Ok(Self {
            host_upload: None,
            connection,
            _writer_lock: lock,
            _installation_lock: installation_lock,
            installation_id,
            validator,
            response_validator,
            instant_validator,
        })
    }

    // Restricted installation entry, called before any public command. Never creates a Work/Action.
    pub fn bootstrap(&mut self, tenant: &str, domain: &str) -> Result<()> {
        let tx=self.connection.unchecked_transaction().map_err(|e|e.to_string())?;
        tx
            .execute(
                "INSERT INTO domain_state VALUES(?1,?2,1,0,0,'RECOVERY_ONLY')",
                params![tenant, domain],
            )
            .map_err(|e| e.to_string())?;
        crate::writer_identity::record(&tx,&self.installation_id)?;
        tx.commit().map_err(|e|format!("COMMIT_UNKNOWN:{e}"))?;
        Ok(())
    }

    pub fn generation(&self, tenant: &str, domain: &str) -> Result<i64> {
        self.connection
            .query_row(
                "SELECT writer_generation FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
                params![tenant, domain],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())
    }
    pub fn domain_snapshot(&self, ctx: &VerifiedContext) -> Result<Value> {
        if !ctx.can_read_results {
            return Err("DENIED".into());
        }
        self.connection.query_row("SELECT writer_generation,revision,mode,commit_seq,(SELECT watermark_utc FROM clock_observed WHERE tenant_id=?1 AND domain_id=?2) FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",params![ctx.tenant,ctx.domain],|r|Ok(json!({"writerGeneration":r.get::<_,i64>(0)?.to_string(),"revision":r.get::<_,i64>(1)?.to_string(),"mode":r.get::<_,String>(2)?,"commitSeq":r.get::<_,i64>(3)?.to_string(),"clockWatermarkUtc":r.get::<_,Option<String>>(4)?}))).map_err(|e|e.to_string())
    }
    pub fn recovery_basis(&self, ctx: &VerifiedContext) -> Result<Value> {
        self.connection
            .execute_batch("BEGIN")
            .map_err(|e| e.to_string())?;
        let value = crate::requalification::basis(&self.connection, ctx);
        self.connection
            .execute_batch("ROLLBACK")
            .map_err(|e| e.to_string())?;
        value
    }
    pub fn adopt_requalification(
        &mut self,
        ctx: &VerifiedContext,
        key: &str,
        registration: &crate::requalification::ProofRegistration,
    ) -> Result<Value> {
        crate::requalification::adopt(&mut self.connection, ctx, key, registration)
    }
    pub fn adopt_federation_recovery(
        &mut self,
        ctx: &VerifiedContext,
        key: &str,
        registration: &crate::requalification::ProofRegistration,
    ) -> Result<Value> {
        crate::federation_recovery::adopt(&mut self.connection, ctx, key, registration)
    }
    pub fn snapshot_for_recovery(&self, ctx: &VerifiedContext, path: &Path) -> Result<()> {
        if !ctx.permissions.contains("operations.backup") {
            return Err("DENIED".into());
        }
        crate::private_storage::snapshot(&self.connection,path)?;
        Ok(())
    }
    pub fn recovery_counts(&self, ctx: &VerifiedContext) -> Result<Value> {
        if !ctx.can_read_results {
            return Err("DENIED".into());
        }
        let count = |table: &str| {
            self.connection
                .query_row(
                    &format!("SELECT count(*) FROM {table} WHERE tenant_id=?1 AND domain_id=?2"),
                    params![ctx.tenant, ctx.domain],
                    |r| r.get::<_, i64>(0),
                )
                .map_err(|e| e.to_string())
        };
        Ok(
            json!({"actions":count("actions")?,"incidents":count("recovery_incidents")?,"reconciliations":count("incident_reconciliations")?,"quarantines":count("scope_quarantines")?}),
        )
    }

    /// Fresh synthetic installation only. No imported Work/Action and no production qualification.
    pub fn bootstrap_development(
        &mut self,
        tenant: &str,
        domain: &str,
        scope: &str,
        dimension: &str,
        unit: &str,
        approved: i64,
    ) -> Result<()> {
        if approved < 0 {
            return Err("INVALID_CONTRACT".into());
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO domain_state VALUES(?1,?2,1,0,0,'SERVING')",
            params![tenant, domain],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO resource_scopes VALUES(?1,?2,?3,?4,?5,?6,?6,0)",
            params![tenant, domain, scope, dimension, unit, approved],
        )
        .map_err(|e| e.to_string())?;
        crate::writer_identity::record(&tx,&self.installation_id)?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn allocation_snapshot(&self, ctx: &VerifiedContext, allocation: &str) -> Result<Value> {
        if !ctx.can_read_results {
            return Err("DENIED".into());
        }
        let work: String = self.connection.query_row("SELECT work_id FROM allocations WHERE tenant_id=?1 AND domain_id=?2 AND allocation_id=?3", params![ctx.tenant,ctx.domain,allocation], |r|r.get(0)).map_err(|_| "DENIED")?;
        crate::authority::read_work(&self.connection, ctx, &work)?;
        self.connection.query_row("SELECT approved,charged,outstanding,child_net,overrun,revision FROM allocations WHERE tenant_id=?1 AND domain_id=?2 AND allocation_id=?3",
            params![ctx.tenant,ctx.domain,allocation],|r|Ok(json!({"approved":r.get::<_,i64>(0)?.to_string(),"charged":r.get::<_,i64>(1)?.to_string(),
                "outstanding":r.get::<_,i64>(2)?.to_string(),"childNet":r.get::<_,i64>(3)?.to_string(),"overrun":r.get::<_,bool>(4)?,"revision":r.get::<_,i64>(5)?.to_string()}))).map_err(|e|e.to_string())
    }
    pub fn obligation_snapshot(&self, ctx: &VerifiedContext, obligation: &str) -> Result<Value> {
        if !ctx.can_read_results {
            return Err("DENIED".into());
        }
        let work: String = self.connection.query_row("SELECT work_id FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3", params![ctx.tenant,ctx.domain,obligation], |r|r.get(0)).map_err(|_| "DENIED")?;
        let holder:String=self.connection.query_row("SELECT owner FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3",params![ctx.tenant,ctx.domain,obligation],|r|r.get(0)).map_err(|_| "DENIED")?;
        // Handoff conveys this obligation's own metadata, not the Work budget
        // or Binding. The original Work owner/delegates keep their scoped read.
        if holder!=ctx.principal {crate::authority::read_work(&self.connection, ctx, &work)?;}
        self.connection.query_row("SELECT owner,revision,status FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND obligation_id=?3",params![ctx.tenant,ctx.domain,obligation],|r|Ok(json!({"owner":r.get::<_,String>(0)?,"revision":r.get::<_,i64>(1)?.to_string(),"status":r.get::<_,String>(2)?}))).map_err(|e|e.to_string())
    }
    pub fn action_snapshot(&self, ctx: &VerifiedContext, action: &str) -> Result<Value> {
        if !ctx.can_read_results {
            return Err("DENIED".into());
        }
        let work: String = self.connection.query_row("SELECT work_id FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3", params![ctx.tenant,ctx.domain,action], |r|r.get(0)).map_err(|_| "DENIED")?;
        crate::authority::read_work(&self.connection, ctx, &work)?;
        self.connection.query_row("SELECT work_id,binding_id,revision,effect_knowledge FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3",params![ctx.tenant,ctx.domain,action],|x|Ok(json!({"ref":crate::work::r(ctx,action),"workRef":crate::work::r(ctx,&x.get::<_,String>(0)?),"bindingRef":crate::work::r(ctx,&x.get::<_,String>(1)?),"revision":x.get::<_,i64>(2)?.to_string(),"effectKnowledge":x.get::<_,String>(3)?}))).map_err(|e|e.to_string())
    }
    /// Select the joint capacities during fresh X27 development initialization.
    pub fn install_joint_development_capacity(&self, tenant: &str, domain: &str) -> Result<()> {
        self.connection.execute("INSERT INTO joint_capacity_policy VALUES(?1,?2)",
            params![tenant,domain]).map_err(crate::work::sql)?;
        Ok(())
    }
    pub fn install_development_scope(
        &mut self,
        tenant: &str,
        domain: &str,
        scope: &str,
        dimension: &str,
        unit: &str,
        approved: i64,
    ) -> Result<()> {
        if approved < 0 {
            return Err("INVALID_CONTRACT".into());
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let commands: i64 = tx
            .query_row(
                "SELECT count(*) FROM command_results WHERE tenant_id=?1 AND domain_id=?2",
                params![tenant, domain],
                |x| x.get(0),
            )
            .map_err(|e| e.to_string())?;
        if commands != 0 {
            return Err("INSTALLATION_ALREADY_USED".into());
        }
        tx.execute(
            "INSERT INTO resource_scopes VALUES(?1,?2,?3,?4,?5,?6,?6,0)",
            params![tenant, domain, scope, dimension, unit, approved],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }
    /// One DEV trust root before first command; not a public command or C signing service.
    pub fn install_development_authority_source(
        &mut self,
        tenant: &str,
        domain: &str,
        issuer: &str,
    ) -> Result<()> {
        if issuer.is_empty()
            || issuer.len() > 128
            || !issuer.as_bytes()[0].is_ascii_alphanumeric()
            || !issuer
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))
        {
            return Err("INVALID_CONTRACT".into());
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let (generation,mode):(i64,String)=tx.query_row("SELECT writer_generation,mode FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",params![tenant,domain],|x|Ok((x.get(0)?,x.get(1)?))).map_err(|e|e.to_string())?;
        let commands: i64 = tx
            .query_row(
                "SELECT count(*) FROM command_results WHERE tenant_id=?1 AND domain_id=?2",
                params![tenant, domain],
                |x| x.get(0),
            )
            .map_err(|e| e.to_string())?;
        if generation != 1 || mode != "SERVING" || commands != 0 {
            return Err("INSTALLATION_ALREADY_USED".into());
        }
        tx.execute(
            "INSERT INTO authority_sources VALUES(?1,?2,?3,1,'DEV_SYNTHETIC')",
            params![tenant, domain, issuer],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO revocation_watermarks VALUES(?1,?2,?3,0,0,0,0)",
            params![tenant, domain, issuer],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    }
    pub fn execution_authority_snapshot(&self, ctx: &VerifiedContext) -> Result<Value> {
        if !ctx.can_read_results {
            return Err("DENIED".into());
        }
        crate::authority::snapshot(&self.connection, ctx)
    }

    pub fn storage_identity(&self) -> Result<Value> {
        let source_id: String = self
            .connection
            .query_row("SELECT sqlite_source_id()", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let options: Vec<String> = self
            .connection
            .prepare("PRAGMA compile_options")
            .map_err(|e| e.to_string())?
            .query_map([], |r| r.get(0))
            .map_err(|e| e.to_string())?
            .collect::<std::result::Result<_, _>>()
            .map_err(|e| e.to_string())?;
        Ok(
            json!({"sqliteVersion":rusqlite::version(),"sourceId":source_id,"compileOptions":options,
            "journalMode":"wal","synchronous":2,"foreignKeys":1,"quickCheck":"ok","authorityInstallationId":self.installation_id}),
        )
    }

    pub fn outbox_count(&self) -> Result<i64> {
        self.connection
            .query_row("SELECT count(*) FROM outbox", [], |r| r.get(0))
            .map_err(|e| e.to_string())
    }
    pub fn command_record(&self, ctx: &VerifiedContext, request: &str) -> Result<Option<Value>> {
        let record = crate::messages::record(&self.connection, ctx, request)?;
        if let Some(value)=&record {
            crate::storage::psp_store::original_access(&self.connection,ctx,request,value["fingerprint"].as_str().ok_or("NOT_VISIBLE")?,false)?;
        }
        if let Some(value) = &record
            && value["command"]["extensionId"] == crate::prompt_assets::EXTENSION
        {
            crate::prompt_assets::original_access(&self.connection, ctx, &value["command"], request)?;
        }
        if let Some(value)=&record
            && value["command"]["extensionId"]==crate::collaboration::EXTENSION
        {
            crate::collaboration::original_access(&self.connection,ctx,&value["command"],request)?;
        }
        if let Some(value) = &record
            && value["command"]["extensionId"] == crate::standing_observation::EXTENSION
        {
            if value["command"]["payloadType"] == crate::standing_observation::ADOPT {
                crate::standing_observation::original_access(&value["command"], ctx)?;
            } else {
                crate::standing_admission::original_access(&self.connection,ctx,request)?;
            }
        }
        Ok(record)
    }
    pub(crate) fn joint_release_review(&mut self,c:&VerifiedContext,control:&str,scan_after:Option<&str>)->Result<Value> {
        crate::runtime_state::current(&self.connection,c,"asset.release.read")?;
        let tx=self.connection.transaction_with_behavior(TransactionBehavior::Immediate).map_err(crate::work::sql)?;
        let result=match scan_after {
            Some(after)=>crate::joint_capacity::release_control::scan(&tx,c,control,after)?,
            None=>crate::joint_capacity::release_control::review(&tx,c,control,true)?,
        };
        tx.commit().map_err(|error|format!("COMMIT_UNKNOWN:{error}"))?;
        Ok(result)
    }
    pub(crate) fn prompt_release_read(&self,c:&VerifiedContext,args:Option<&Value>)->Result<Value> {
        let tx=self.connection.unchecked_transaction().map_err(crate::work::sql)?;
        let value=match args {
            Some(args)=>crate::prompt_assets::release::original(&tx,c,args)?,
            None=>crate::prompt_assets::release::read_head(&tx,c)?,
        };
        tx.commit().map_err(crate::work::sql)?;
        Ok(value)
    }
    pub(crate) fn skill_trial_enroll(&mut self,c:&VerifiedContext,w:&str,configs:&BTreeMap<String,Value>) -> Result<Value> {
        let config = configs.get(w).ok_or("NOT_VISIBLE")?;
        let tx = self.connection.transaction_with_behavior(TransactionBehavior::Immediate).map_err(crate::work::sql)?;
        let result = crate::skill_trial::enroll(&tx,c,w,config)?;
        tx.commit().map_err(crate::work::sql)?;
        Ok(result)
    }
    pub(crate) fn skill_trial_decide(&mut self,c:&VerifiedContext,args:&Value,adopt:bool) -> Result<Value> {
        let tx = self.connection.transaction_with_behavior(TransactionBehavior::Immediate).map_err(crate::work::sql)?;
        let result = crate::skill_trial::decide(&tx,c,args,adopt)?;
        tx.commit().map_err(crate::work::sql)?;
        Ok(result)
    }
    pub(crate) fn standing_asset_wait(&self,c:&VerifiedContext,w:&str) -> Result<Value> {
        crate::skill_trial::standing_wait::read(&self.connection,c,w)
    }
    pub(crate) fn skill_release_head(&self,c:&VerifiedContext) -> Result<Value> {
        let tx=self.connection.unchecked_transaction().map_err(crate::work::sql)?;
        let result=crate::skill_trial::release::read(&tx,c)?;
        tx.commit().map_err(crate::work::sql)?;
        Ok(result)
    }
    pub(crate) fn asset_group_read(&self,c:&VerifiedContext,args:Option<&Value>) -> Result<Value> {
        let tx=self.connection.unchecked_transaction().map_err(crate::work::sql)?;
        let result=match args {
            Some(args)=>crate::skill_trial::group::release::model_original(&tx,c,args)?,
            None=>crate::skill_trial::group::release::read(&tx,c)?,
        };
        tx.commit().map_err(crate::work::sql)?;
        Ok(result)
    }
    pub(crate) fn skill_trial_original(&self,c:&VerifiedContext,args:&Value) -> Result<Value> {
        let tx = self.connection.unchecked_transaction().map_err(crate::work::sql)?;
        let result = crate::skill_trial::original(&tx,c,args)?;
        tx.commit().map_err(crate::work::sql)?;
        Ok(result)
    }
    pub(crate) fn prompt_trial_evidence(&self, c: &VerifiedContext, args: &Value) -> Result<Value> {
        let tx = self.connection.unchecked_transaction().map_err(crate::work::sql)?;
        let value=crate::prompt_assets::trial::evidence(&tx,c,args)?;
        tx.commit().map_err(crate::work::sql)?;
        Ok(value)
    }
    pub(crate) fn prompt_asset_candidate(&self, c: &VerifiedContext, args: &Value) -> Result<Value> {
        let tx = self.connection.unchecked_transaction().map_err(crate::work::sql)?;
        let value = crate::prompt_assets::candidate(&tx, c, args)?;
        tx.commit().map_err(crate::work::sql)?;
        Ok(value)
    }
    pub(crate) fn standing_source_head(
        &self, ctx: &VerifiedContext, scope: crate::standing_observation::Scope<'_>,
    ) -> Result<Value> {
        crate::standing_observation::head(&self.connection, ctx, scope)
    }
    pub(crate) fn standing_candidate(&self, c: &VerifiedContext,
        a: &crate::standing_admission::Authority<'_>, key: &str) -> Result<Value> {
        crate::standing_admission::candidate_view(&self.connection, c, a, key)
    }
    pub(crate) fn standing_dispatches(&self, c: &VerifiedContext,
        a: &crate::standing_admission::Authority<'_>, after: i64, limit: i64) -> Result<Value> {
        crate::standing_admission::dispatches(&self.connection, c, a, after, limit)
    }
    pub(crate) fn standing_scan_head(&self, c: &VerifiedContext,
        a: &crate::standing_admission::Authority<'_>) -> Result<Value> {
        crate::standing_admission::scan_head(&self.connection,c,a)
    }
    pub(crate) fn adopt_standing_authority(&mut self,c:&VerifiedContext,a:&crate::standing_admission::Authority<'_>,
        packet:&Value,issuers:&BTreeMap<String,crate::standing_admission::c_authority::Issuer>) -> Result<Value> {
        crate::standing_admission::c_authority::adopt(&mut self.connection,c,a,packet,issuers)
    }
    pub(crate) fn standing_managed_risk_actor(&self, c: &VerifiedContext, work: &str, role: &str) -> Result<bool> {
        Ok(crate::standing_admission::managed_risk_grant(&self.connection,c,work,role,"risk.s1")?.is_some())
    }

    pub fn workbench_command_record(
        &self,
        c: &VerifiedContext,
        request: &str,
    ) -> Result<Option<Value>> {
        let Some(mut record) = self.command_record(c, request)? else {
            return Ok(None);
        };
        let result:Option<Vec<u8>>=self.connection.query_row("SELECT result_body FROM command_results WHERE tenant_id=?1 AND domain_id=?2 AND logical_client_id=?3 AND request_id=?4",params![c.tenant,c.domain,c.logical_client,request],|r|r.get(0)).optional().map_err(|e|e.to_string())?;
        record["result"] = result
            .map(|b| serde_json::from_slice::<Value>(&b))
            .transpose()
            .map_err(|e| e.to_string())?
            .unwrap_or(Value::Null);
        Ok(Some(record))
    }
    pub fn register_runtime_principal(
        &self,
        c: &VerifiedContext,
        name: &str,
        kind: &str,
    ) -> Result<()> {
        crate::runtime_state::principal(&self.connection, c, name, kind)
    }
    pub fn register_runtime_artifact(
        &mut self,
        c: &VerifiedContext,
        work: &str,
        artifact: &Value,
        purpose: &str,
    ) -> Result<()> {
        crate::runtime_state::artifact(&mut self.connection, c, work, artifact, purpose)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn register_runtime_callback(
        &self,
        c: &VerifiedContext,
        callback: &str,
        binding: &str,
        wait: &str,
        generation: i64,
        condition: i64,
        correlation: &str,
    ) -> Result<()> {
        crate::runtime_state::callback(
            &self.connection,
            c,
            callback,
            binding,
            wait,
            generation,
            condition,
            correlation,
        )
    }
    pub fn build_runtime_context(
        &mut self,
        c: &VerifiedContext,
        work: &str,
        artifacts: &[Value],
        purpose: &str,
        expiry: &str,
    ) -> Result<Value> {
        crate::runtime_state::context(&mut self.connection, c, work, artifacts, purpose, expiry)
    }
    pub fn wait_snapshot(&self, c: &VerifiedContext, reference: &str) -> Result<Value> {
        crate::runtime_state::snapshot(&self.connection, c, reference)
    }
    pub(crate) fn purchase_dependency_wait(&self, c: &VerifiedContext, work: &str) -> Result<Value> {
        crate::purchase_s2::dependency_wait(&self.connection, c, work)
    }
    pub fn publish_product_artifact(
        &mut self,
        c: &VerifiedContext,
        a: &Value,
        purpose: &str,
    ) -> Result<()> {
        crate::product::publish(&mut self.connection, c, a, purpose)
    }
    pub(crate) fn wait_recovery(&self,c:&VerifiedContext,key:&str)->Result<Value> {
        crate::collaboration::wait_recovery(&self.connection,c,key)
    }
    pub(crate) fn wait_recovery_page(&self,c:&VerifiedContext,key:&str,after:&str,limit:i64)->Result<Value> {
        crate::collaboration::wait_page(&self.connection,c,key,after,limit)
    }
    pub(crate) fn expert_lease(&self,c:&VerifiedContext,key:&str)->Result<Value> {
        crate::product::decisions::lease_view(&self.connection,c,key)
    }
    pub fn open_human_work(&mut self, c: &VerifiedContext, args: &Value) -> Result<Value> {
        crate::product::open(&mut self.connection, c, args)
    }
    pub fn workbench_snapshot(&self, c: &VerifiedContext) -> Result<Value> {
        let mut value = crate::product::snapshot(&self.connection, c)?;
        value["heterogeneous"] = crate::hetero::snapshot(&self.connection, c, &value["works"])?;
        Ok(value)
    }
    pub(crate) fn workbench_portfolio(&self,c:&VerifiedContext,after:&str,limit:i64) -> Result<Value> {
        let tx=self.connection.unchecked_transaction().map_err(crate::work::sql)?;
        crate::product::portfolio::snapshot(&tx,c,after,limit)
    }
    pub fn workbench_resource_scope(&self, c: &VerifiedContext, scope: &str) -> Result<Value> {
        self.workbench_resource_scope_dimension(c, scope, "MODEL", "TEST_UNITS")
    }
    pub fn workbench_resource_scope_dimension(
        &self,
        c: &VerifiedContext,
        scope: &str,
        dimension: &str,
        unit: &str,
    ) -> Result<Value> {
        if !c.can_read_results || !c.permissions.contains("resource.grant") {
            return Err("DENIED".into());
        }
        self.connection.query_row("SELECT available,revision FROM resource_scopes WHERE tenant_id=?1 AND domain_id=?2 AND scope_id=?3 AND dimension=?4 AND unit=?5",params![c.tenant,c.domain,scope,dimension,unit],|r|Ok(json!({"available":r.get::<_,i64>(0)?.to_string(),"revision":r.get::<_,i64>(1)?.to_string()}))).map_err(|e|e.to_string())
    }
    pub fn runtime_binding_snapshot(&self, c: &VerifiedContext, b: &str) -> Result<Value> {
        if !c.can_read_results {
            return Err("DENIED".into());
        }
        let (w, v, a, d, prepare, env, body) = crate::actions::binding(&self.connection, c, b)?;
        crate::authority::read_work(&self.connection, c, &w)?;
        let activation:Option<String>=self.connection.query_row("SELECT activation_dispatch FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",params![c.tenant,c.domain,b],|r|r.get(0)).map_err(|e|e.to_string())?;
        Ok(
            json!({"ref":{"tenantId":c.tenant,"authorityDomain":c.domain,"objectId":b},"workId":w,"revision":v.to_string(),"admission":a,"desiredMode":d,"prepareDispatchId":prepare,"startDispatchId":activation,"environmentId":env,"body":body,"referencePrepareRequired":crate::reference_bridge::prepare_required(&self.connection,c,b)?}),
        )
    }
    pub fn runtime_run_snapshot(&self, c: &VerifiedContext, b: &str) -> Result<Value> {
        crate::runtime_state::run_snapshot(&self.connection, c, b)
    }
    pub fn continuation_basis(&self, c: &VerifiedContext, w: &str, b: &str) -> Result<Value> {
        crate::continuation::basis(&self.connection, c, w, b)
    }
    pub fn claim_runtime_start(
        &mut self,
        c: &VerifiedContext,
        b: &str,
        dispatch: &str,
        manifest: &str,
        configuration: &Value,
    ) -> Result<Value> {
        self.claim_runtime_start_with_reference(c, b, dispatch, manifest, configuration, &[], &[])
    }
    pub(crate) fn claim_runtime_start_with_reference(
        &mut self,
        c: &VerifiedContext,
        b: &str,
        dispatch: &str,
        manifest: &str,
        configuration: &Value,
        registrations: &[crate::reference_bridge::Registration],
        adapter_registrations: &[crate::runtime_state::adapter_qualification::Registration],
    ) -> Result<Value> {
        let installation = &self.installation_id;
        crate::runtime_state::claim_launch(
            &mut self.connection,
            c,
            b,
            dispatch,
            manifest,
            configuration,
            |db| {
                use crate::runtime_state::hosted_binding;
                if let Some(proof)=crate::reference_bridge::original_disposition_policy::guard_target(db,c,installation,b,registrations)? {
                    let expected=crate::work::id(&proof["basis"]["scope"],"executeAttemptRef")?;
                    if configuration["boot"]!=json!({"originalDisposition":expected}) || configuration.get("adapterProofRef").is_some() {
                        return Err("ORIGINAL_DISPOSITION_ONLY".into());
                    }
                }
                hosted_binding::guard(db,c,installation,b,adapter_registrations)?;
                if hosted_binding::lookup(db,c,b)?.is_some() && configuration.get("adapterProofRef").is_none() {
                    return Err("ADAPTER_PROOF_REQUIRED".into());
                }
                if let Some(key) = configuration.get("adapterProofRef") {
                    let key = key.as_str().ok_or("INVALID_ADAPTER_PROOF")?;
                    let digest=crate::work::text(configuration,"adapterProofDigest")?;
                    crate::runtime_state::adapter_qualification::check(db,c,installation,b,(key,digest),adapter_registrations,None)?;
                }
                crate::reference_bridge::guard_purchase_launch(db, c, installation, registrations, b, dispatch, true)
            },
        )
    }
    pub fn original_model_provider(
        &mut self, c: &VerifiedContext, operation: &str, receipt: Option<&Value>,
    ) -> Result<Value> {
        crate::runtime_state::original_model_provider(&mut self.connection, c, operation, receipt)
    }
    pub fn deepseek_reconciliation(
        &mut self, c: &VerifiedContext, operation: &str,
        action: crate::runtime_state::deepseek_reconciliation::Action<'_>,
    ) -> Result<Value> {
        crate::runtime_state::deepseek_reconciliation::execute(&mut self.connection, c, operation, action)
    }
    pub fn original_native_result(
        &self, c: &VerifiedContext, binding: &str, dispatch: &str, operation: &str, fingerprint: &str,
    ) -> Result<Value> {
        crate::runtime_state::original_native_result(&self.connection, c, binding, dispatch, operation, fingerprint)
    }
    pub(crate) fn native_occurrence(
        &mut self, c: &VerifiedContext, binding: &str, method: &str, args: &Value,
        registrations: &[crate::runtime_state::adapter_qualification::Registration],
    ) -> Result<Value> {
        use crate::runtime_state::native_occurrence as occurrence;
        let tx = self.connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(crate::work::sql)?;
        if matches!(method,"occurrence-preallocate"|"occurrence-propose") {
            use crate::runtime_state::adapter_qualification as qualification;
            crate::runtime_state::hosted_binding::guard(&tx,c,&self.installation_id,binding,registrations)?;
            let (key,digest) = qualification::launch_proof(&tx,c,binding)?.ok_or("ADAPTER_PROOF_REQUIRED")?;
            let operation = format!("native.{}.1",crate::work::text(args,"kind")?.to_ascii_lowercase());
            qualification::check(&tx,c,&self.installation_id,binding,(&key,&digest),registrations,Some(&operation))?;
        }
        let result = match method {
            "occurrence-preallocate" => occurrence::preallocate(&tx,c,binding,args),
            "occurrence-propose" => occurrence::propose(&tx,c,binding,args),
            "occurrence-reconcile" => occurrence::reconcile(&tx,c,binding,args),
            "occurrence-original" => occurrence::original(&tx,c,binding,crate::work::text(args,"occurrence")?),
            _ => Err("INVALID_HOST_REQUEST".into()),
        }?;
        tx.commit().map_err(crate::work::sql)?;
        Ok(result)
    }
    pub fn runtime_launch_snapshot(
        &self,
        c: &VerifiedContext,
        dispatch: &str,
    ) -> Result<Option<Value>> {
        crate::runtime_state::launch_snapshot(&self.connection, c, dispatch)
    }
    pub fn recheck_runtime_start(
        &self,
        c: &VerifiedContext,
        b: &str,
        dispatch: &str,
    ) -> Result<()> {
        crate::runtime_state::recheck_start(&self.connection, c, b, dispatch, |db| {
            crate::reference_bridge::guard_purchase_launch(db, c, &self.installation_id, &[], b, dispatch, false)
        })
    }
    pub(crate) fn recheck_runtime_start_with_reference(
        &self,
        c: &VerifiedContext,
        b: &str,
        dispatch: &str,
        registrations: &[crate::reference_bridge::Registration],
        adapter_registrations: &[crate::runtime_state::adapter_qualification::Registration],
    ) -> Result<()> {
        let result = crate::runtime_state::recheck_start_qualified(&self.connection,c,&self.installation_id,b,dispatch,registrations,adapter_registrations);
        if matches!(result.as_ref().err().map(String::as_str), Some("CONTINUATION_STALE" | "CONTEXT_REVOKED"))
            && crate::reference_bridge::record_purchase_start_denial(&self.connection, c, b, dispatch)?
        {
            return Err("COMBINATION_UNSUPPORTED".into());
        }
        result
    }
    pub(crate) fn adapter_proof_basis(&self, c: &VerifiedContext, binding: &str) -> Result<Value> {
        crate::runtime_state::current(&self.connection,c,"supervisor.start")?;
        let work=crate::actions::binding(&self.connection,c,binding)?.0;
        crate::authority::write_work(&self.connection,c,&work,"supervisor.start")?;
        let profile=crate::hetero::recheck(&self.connection,c,binding)?.ok_or("ADAPTER_PROFILE_REQUIRED")?;
        crate::runtime_state::adapter_qualification::basis(&self.installation_id,&profile)
    }
    pub(crate) fn authorize_adapter_projection(&self,c:&VerifiedContext,binding:&str,dispatch:&str,
        registrations:&[crate::runtime_state::adapter_qualification::Registration]) -> Result<()> {
        crate::runtime_state::adapter_qualification::authorize_projection(
            &self.connection,c,&self.installation_id,binding,dispatch,registrations).map(|_| ())
    }
    pub(crate) fn adapter_recovery_qualification(&mut self,c:&VerifiedContext,proof:&str,
        registration:&crate::requalification::ProofRegistration) -> Result<Value> {
        let tx=self.connection.transaction_with_behavior(TransactionBehavior::Deferred).map_err(crate::work::sql)?;
        crate::runtime_state::adapter_qualification::verify_cold(&tx,c,proof,registration)
    }
    pub(crate) fn adapter_contribute(&mut self,c:&VerifiedContext,binding:&str,dispatch:&str,request:&Value,entry:&Value,
        registrations:&[crate::runtime_state::adapter_qualification::Registration]) -> Result<Value> {
        let tx=self.connection.transaction_with_behavior(TransactionBehavior::Immediate).map_err(crate::work::sql)?;
        let result=crate::runtime_state::adapter_qualification::contribute_candidate(
            &tx,c,&self.installation_id,binding,dispatch,request,entry,registrations)?;
        tx.commit().map_err(|error|format!("COMMIT_UNKNOWN:{error}"))?;
        Ok(result)
    }
    pub(crate) fn hosted_enroll(&mut self, c:&VerifiedContext, work:&str) -> Result<Value> {
        let tx=self.connection.transaction_with_behavior(TransactionBehavior::Immediate).map_err(crate::work::sql)?;
        let result=crate::runtime_state::hosted_binding::enroll(&tx,c,work)?;
        tx.commit().map_err(crate::work::sql)?;
        Ok(result)
    }
    pub(crate) fn hosted_risk_inventory(&mut self,c:&VerifiedContext,binding:&str,args:&Value,
        registrations:&[crate::runtime_state::adapter_qualification::Registration],
        roles:&crate::prompt_assets::EvaluationRoles) -> Result<Value> {
        let tx=self.connection.transaction_with_behavior(TransactionBehavior::Immediate).map_err(crate::work::sql)?;
        let skill = crate::skill_trial::guard_read(&tx,c,binding,args)?;
        crate::skill_trial::guard_model(&tx,c,binding,args)?;
        let release=crate::prompt_assets::release::guard_model(&tx,c,binding,args)?;
        let trial=if release.is_none() { crate::prompt_assets::trial::guard_model(&tx,c,binding,args,roles)? } else { None };
        let result=crate::runtime_state::native_occurrence::risk_inventory(&tx,c,binding,args,&self.installation_id,registrations)?;
        crate::skill_trial::record_group_model(&tx,c,binding,args,&result)?;
        if skill {
            crate::skill_trial::record_read(&tx,c,crate::work::text(args,"dispatch")?,&result)?;
        }
        if let Some(binding) = release {
            crate::prompt_assets::release::record_model(&tx,c,&binding,args,&result)?;
        }
        if let Some(work) = trial {
            crate::prompt_assets::trial::record_model(&tx,c,&work,args,&result)?;
        }
        tx.commit().map_err(crate::work::sql)?;
        Ok(result)
    }
    pub(crate) fn hosted_mapping(&self, c:&VerifiedContext, binding:&str, active:bool,
        registrations:&[crate::runtime_state::adapter_qualification::Registration]) -> Result<Value> {
        use crate::runtime_state::{current,hosted_binding,serving_binding};
        current(&self.connection,c,"native.occurrence.reconcile")?;
        let work=crate::actions::binding(&self.connection,c,binding)?.0;
        crate::authority::write_work(&self.connection,c,&work,"native.occurrence.reconcile")?;
        if active {
            serving_binding(&self.connection,c,binding)?;
            hosted_binding::guard(&self.connection,c,&self.installation_id,binding,registrations)?;
        }
        Ok(hosted_binding::public_mapping(&self.connection,c,binding)?.unwrap_or(Value::Null))
    }
    pub(crate) fn hosted_discover(&self, c:&VerifiedContext, work:&str, operation:&str) -> Result<Value> {
        crate::runtime_state::hosted_binding::discover(&self.connection,c,work,operation)
    }
    pub(crate) fn hosted_verify(&self, c:&VerifiedContext,args:&Value,
        registrations:&[crate::runtime_state::adapter_qualification::Registration]) -> Result<Value> {
        crate::runtime_state::hosted_binding::verify_discovery(&self.connection,c,&self.installation_id,args,registrations)
    }
    pub(crate) fn hosted_installation(&self, c:&VerifiedContext) -> Result<Value> {
        crate::runtime_state::current(&self.connection,c,"capability.bind")?;
        Ok(json!({"installationId":self.installation_id}))
    }
    pub(crate) fn hosted_prepare(&mut self, c:&VerifiedContext,binding:&str,dispatch:&str,
        registrations:&[crate::runtime_state::adapter_qualification::Registration]) -> Result<Value> {
        use crate::runtime_state::{current,hosted_binding};
        let tx = self.connection.transaction_with_behavior(TransactionBehavior::Immediate).map_err(crate::work::sql)?;
        current(&tx,c,"supervisor.start")?;
        let (work,_,state,desired,expected,_,_) = crate::actions::binding(&tx,c,binding)?;
        crate::authority::write_work(&tx,c,&work,"supervisor.start")?;
        crate::skill_trial::standing_wait::guard_hosted_prepare(&tx,c,&work,binding)?;
        let managed=hosted_binding::enabled(&tx,c,&work)?;
        if managed {
            if state!="PREPARING" || desired!="RUN" || expected!=dispatch || !crate::authority::allowed(&tx,c)? {
                return Err("CAPABILITY_PREPARE_DENIED".into());
            }
            hosted_binding::guard(&tx,c,&self.installation_id,binding,registrations)?;
            crate::skill_trial::standing_wait::authorize_hosted_prepare(&tx,c,binding,dispatch)?;
        }
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        Ok(json!(managed))
    }
    pub fn open_model_budget(
        &mut self,
        c: &VerifiedContext,
        work: &str,
        group: &str,
        maximum: i64,
    ) -> Result<Value> {
        crate::native_model_budget::open(&mut self.connection, c, work, group, maximum)
    }
    pub fn model_budget_snapshot(&self, c: &VerifiedContext, group: &str) -> Result<Value> {
        crate::native_model_budget::snapshot(&self.connection, c, group)
    }
    pub fn finalize_model_budget(&mut self, c: &VerifiedContext, group: &str) -> Result<Value> {
        crate::native_model_budget::finalize(&mut self.connection, c, group)
    }
    pub fn begin_native_operation(
        &mut self,
        c: &VerifiedContext,
        b: &str,
        call: &str,
        kind: &str,
        request: &Value,
    ) -> Result<Value> {
        crate::runtime_state::native_begin(&mut self.connection, c, b, call, kind, request)
    }
    pub fn finish_native_operation(
        &mut self,
        c: &VerifiedContext,
        operation: &str,
        result: &Value,
        known: bool,
    ) -> Result<Value> {
        crate::runtime_state::native_finish(&mut self.connection, c, operation, result, known)
    }
    pub(crate) fn adopt_standing_model_result(
        &mut self, c: &VerifiedContext, operation: &str, receipt: &Value,
        sources: &BTreeMap<String, crate::runtime_state::standing_model_result::Registration>,
    ) -> Result<Value> {
        crate::runtime_state::standing_model_result::adopt(&mut self.connection,c,operation,receipt,sources)
    }
    pub fn register_runtime_occurrence_map(
        &self,
        c: &VerifiedContext,
        binding: &str,
        map: &str,
    ) -> Result<Value> {
        crate::runtime_state::occurrence_map(&self.connection, c, binding, map)
    }
    pub fn pending_outbox(
        &self,
        ctx: &VerifiedContext,
        destination: &str,
        limit: usize,
    ) -> Result<Vec<Value>> {
        crate::messages::pending(&self.connection, ctx, destination, limit)
    }
    pub fn acknowledge_outbox(
        &mut self,
        ctx: &VerifiedContext,
        message: &str,
        digest: &str,
        fault: Option<&str>,
    ) -> Result<Value> {
        crate::messages::acknowledge(&mut self.connection, ctx, message, digest, fault)
    }
    pub fn usage_snapshot(&self, ctx: &VerifiedContext, reservation: &str) -> Result<Value> {
        if !ctx.can_read_results {
            return Err("DENIED".into());
        }
        let work:String=self.connection.query_row("SELECT a.work_id FROM reservations r JOIN allocations a USING(tenant_id,domain_id,allocation_id) WHERE r.tenant_id=?1 AND r.domain_id=?2 AND r.reservation_id=?3",params![ctx.tenant,ctx.domain,reservation],|r|r.get(0)).map_err(|_| "DENIED")?;
        crate::authority::read_work(&self.connection,ctx,&work)?;
        let body:Vec<u8>=self.connection.query_row("SELECT body FROM usage_meter_states WHERE tenant_id=?1 AND domain_id=?2 AND reservation_id=?3",params![ctx.tenant,ctx.domain,reservation],|r|r.get(0)).map_err(|e|e.to_string())?;
        serde_json::from_slice(&body).map_err(|e| e.to_string())
    }
    pub fn send_grant(
        &self,
        ctx: &VerifiedContext,
        attempt: &str,
    ) -> Result<crate::egress::SendGrant> {
        if let Some(grant)=crate::inference_s4::grant(&self.connection,ctx,attempt)? {return Ok(grant);}
        crate::recovery::stored_grant(&self.connection, ctx, attempt)
    }
    pub fn recheck_send(
        &self,
        ctx: &VerifiedContext,
        grant: &crate::egress::SendGrant,
    ) -> Result<()> {
        self.recheck_send_with_reference(ctx, grant, &[], None, |_, _| Err("COMBINATION_UNSUPPORTED".into()))
    }
    pub(crate) fn recheck_send_with_reference(
        &self,
        ctx: &VerifiedContext,
        grant: &crate::egress::SendGrant,
        registrations: &[crate::reference_bridge::Registration],
        consumer: Option<&str>,
        original: impl FnOnce(&str, &str) -> Result<VerifiedContext>,
    ) -> Result<()> {
        if !ctx.can_read_results {
            return Err("DENIED".into());
        }
        if !self.instant_validator.is_valid(&json!(ctx.now)) {
            return Err("TIME_UNTRUSTED".into());
        }
        let watermark: Option<String> = self
            .connection
            .query_row(
                "SELECT watermark_utc FROM clock_observed WHERE tenant_id=?1 AND domain_id=?2",
                params![ctx.tenant, ctx.domain],
                |x| x.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if watermark.is_some_and(|t| ctx.now < t) {
            return Err("TIME_UNTRUSTED".into());
        }
        if grant.purpose == "EXECUTE" && crate::first_send::is_closed_grant(&self.connection,grant)? {
            return Err("FIRST_SEND_OLD_GRANT_CLOSED".into());
        }
        if grant.purpose == "EXECUTE" && !crate::authority::allowed(&self.connection, ctx)? {
            return Err("DOMAIN_EXECUTION_DENIED".into());
        }
        if crate::inference_s4::recheck(&self.connection,ctx,grant)? {return Ok(());}
        crate::recovery::recheck(&self.connection, ctx, grant)?;
        crate::reference_bridge::recheck_purchase(&self.connection, ctx, grant, &self.installation_id, registrations, consumer, original)
    }

    pub fn submit(
        &mut self,
        bytes: &[u8],
        ctx: &VerifiedContext,
        fault: Option<&str>,
    ) -> Result<Value> {
        self.submit_with_reference(bytes, ctx, fault, &[], None, &[], None, &[], None, &Default::default())
    }
    pub(crate) fn submit_with_reference(
        &mut self,
        bytes: &[u8],
        ctx: &VerifiedContext,
        fault: Option<&str>,
        registrations: &[crate::reference_bridge::Registration],
        consumer: Option<&str>,
        adapter_registrations: &[crate::runtime_state::adapter_qualification::Registration],
        selection: Option<&crate::runtime_state::hosted_binding::Selection>,
        first_send_owners: &[crate::first_send_policy::Registration],
        standing_authority: Option<&crate::standing_admission::Authority<'_>>,
        evaluation_roles: &crate::prompt_assets::EvaluationRoles,
    ) -> Result<Value> {
        self.submit_with_reference_assurance(bytes,ctx,fault,registrations,consumer,adapter_registrations,selection,
            first_send_owners,standing_authority,evaluation_roles,None)
    }
    pub(crate) fn submit_with_reference_assurance(
        &mut self,
        bytes: &[u8],
        ctx: &VerifiedContext,
        fault: Option<&str>,
        registrations: &[crate::reference_bridge::Registration],
        consumer: Option<&str>,
        adapter_registrations: &[crate::runtime_state::adapter_qualification::Registration],
        selection: Option<&crate::runtime_state::hosted_binding::Selection>,
        first_send_owners: &[crate::first_send_policy::Registration],
        standing_authority: Option<&crate::standing_admission::Authority<'_>>,
        evaluation_roles: &crate::prompt_assets::EvaluationRoles,
        assurance: Option<&crate::storage::psp_store::Assurance<'_>>,
    ) -> Result<Value> {
        let envelope = parse_strict(bytes)?;
        use crate::reference_bridge::original_disposition_policy as disposition;
        let narrow = envelope["extensionId"] == disposition::EXTENSION;
        let first_send = envelope["extensionId"] == crate::first_send_policy::EXTENSION;
        let reference = narrow || envelope["extensionId"] == "v40-reference-1";
        let federation = envelope["extensionId"] == "federation-1";
        let hetero = envelope["extensionId"] == "hetero-1";
        let extension = envelope["schemaVersion"] == "adapt-1";
        let risk = envelope["extensionId"] == "risk-s1-1" || envelope["extensionId"] == crate::skill_trial::EXTENSION;
        let asset = envelope["extensionId"] == crate::prompt_assets::EXTENSION;
        let purchase = envelope["extensionId"] == "purchase-s2-1";
        let s3 = envelope["extensionId"] == "context-s3-1";
        let s4 = envelope["extensionId"] == "inference-s4-1";
        let standing = envelope["extensionId"] == crate::standing_observation::EXTENSION;
        let collaboration=envelope["extensionId"]==crate::collaboration::EXTENSION;
        let standing_observe = standing && envelope["payloadType"] == crate::standing_observation::ADOPT;
        if first_send {
            crate::first_send_policy::validate(&envelope)?;
        } else if narrow {
            if !matches!(envelope["payloadType"].as_str(),Some("PrepareContinuation"|"CommitContinuation"|"ConfirmEnvironment"|"ActivateBinding")) {
                return Err("INVALID_CONTRACT".into());
            }
            let mut shape=envelope.clone();
            shape["extensionId"]=json!("v40-reference-1");
            crate::reference_bridge::validate_write(&shape,bytes.len())?;
        } else if reference { crate::reference_bridge::validate_write(&envelope, bytes.len())?;
        } else if s3 { crate::context_s3::validate(&envelope)?;
        } else if s4 { crate::inference_s4::validate(&envelope)?;
        } else if purchase {
            crate::purchase_s2::validate(&envelope)?;
        } else if collaboration {
            if matches!(envelope["payloadType"].as_str(),Some("ClaimHumanWork"|"HumanDecide")) {
                let mut shape=envelope.clone();
                shape.as_object_mut().ok_or("INVALID_CONTRACT")?.remove("extensionId");
                self.validator.validate(&shape).map_err(|e|format!("INVALID_CONTRACT:{e}"))?;
            } else {
                crate::collaboration::validate(&envelope)?;
            }
        } else if standing {
            if standing_observe {
                crate::standing_observation::validate(&envelope)?;
            } else {
                crate::standing_admission::validate(&envelope)?;
            }
        } else if asset {
            crate::prompt_assets::validate(&envelope)?;
        } else if risk {
            crate::risk_s1::validate(&envelope)?;
        } else if federation {
            crate::federation::validate(&envelope)?;
            if !crate::federation::installed(&self.connection)? {
                return Err("UNSUPPORTED".into());
            }
        } else if hetero {
            crate::hetero::validate(&envelope)?;
            if !crate::hetero::installed(&self.connection)? {
                return Err("UNSUPPORTED".into());
            }
        } else if extension {
            crate::adaptive::validate(&envelope)?;
        } else {
            self.validator
                .validate(&envelope)
                .map_err(|e| format!("INVALID_CONTRACT:{e}"))?;
        }
        let wrapper = if extension && envelope["payloadType"] == "SubmitAdaptiveStep" {
            Some(envelope.clone())
        } else {
            None
        };
        if envelope["payloadType"] == "BeginNativeEvidence" {
            return Err("ADAPTIVE_STEP_REQUIRED".into());
        }
        if wrapper.is_some() {
            crate::protocol::command_fingerprint(&envelope)?;
        }
        let c = wrapper
            .as_ref()
            .map(|v| v["payload"]["command"].clone())
            .unwrap_or(envelope);
        if assurance.is_some() && wrapper.is_some() {return Err("PSP_NATIVE_WRAPPER_UNSUPPORTED".into());}
        let fingerprint = command_fingerprint(&c)?;
        if c["targetRef"]["tenantId"] != ctx.tenant
            || c["targetRef"]["authorityDomain"] != ctx.domain
            || !ctx.can_read_results
        {
            return Err("DENIED".into());
        }
        fn check_refs(v: &Value, ctx: &VerifiedContext) -> bool {
            match v {
                Value::Object(m) => {
                    if m.contains_key("tenantId")
                        && m.contains_key("authorityDomain")
                        && m.contains_key("objectId")
                        && (m["tenantId"] != ctx.tenant || m["authorityDomain"] != ctx.domain)
                    {
                        return false;
                    }
                    m.values().all(|x| check_refs(x, ctx))
                }
                Value::Array(a) => a.iter().all(|x| check_refs(x, ctx)),
                _ => true,
            }
        }
        if (!federation && !check_refs(&c, ctx))
            || !check_refs(&c["expectedVersions"], ctx)
            || wrapper.as_ref().is_some_and(|w| !check_refs(w, ctx))
        {
            return Err("DENIED".into());
        }
        let req = c["requestId"].as_str().ok_or("INVALID_CONTRACT")?;
        let fp = fingerprint["hex"].as_str().ok_or("INVALID_CONTRACT")?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let supplied = selection.map(|s| serde_json::to_value(s).map_err(|e| e.to_string()))
            .transpose()?.as_ref().map(canonical).transpose()?;
        if let Some(w) = &wrapper {
            crate::adaptive::pre_step(&tx, ctx, w)?;
        } else if crate::adaptive::installed(&tx)? {
            let registered:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM adaptive_steps WHERE tenant_id=?1 AND domain_id=?2 AND logical_client_id=?3 AND request_id=?4)",params![ctx.tenant,ctx.domain,ctx.logical_client,req],|r|r.get(0)).map_err(|e|e.to_string())?;
            if registered {
                return Err("ADAPTIVE_STEP_REQUIRED".into());
            }
        }
        let prior: Option<(String,Vec<u8>,bool)> = tx.query_row(
            "SELECT fingerprint,result_body,retired FROM command_results WHERE tenant_id=?1 AND domain_id=?2 AND logical_client_id=?3 AND request_id=?4",
            params![ctx.tenant,ctx.domain,ctx.logical_client,req], |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))
            .optional().map_err(|e|e.to_string())?;
        if let Some((old, body, retired)) = prior {
            crate::storage::psp_store::original_access(&tx,ctx,req,&old,assurance.is_some())?;
            if asset && old == fp {
                crate::prompt_assets::original_access(&tx, ctx, &c, req)?;
            }
            if standing_observe {
                crate::standing_observation::original_access(&c, ctx)?;
            } else if standing {
                standing_authority.ok_or("NOT_VISIBLE")?.authorize(ctx,"read")?;
                crate::standing_admission::original_access(&tx,ctx,req)?;
            }
            if reference && !crate::reference_bridge::owns_result(&tx, ctx, req)? {
                return Err("NOT_VISIBLE".into());
            }
            if collaboration {
                crate::collaboration::original_access(&tx,ctx,&c,req)?;
            }
            let prior_selection: Option<Vec<u8>> = tx.query_row(
                "SELECT body FROM hosted_selection_requests WHERE tenant_id=?1 AND domain_id=?2 AND logical_client_id=?3 AND request_id=?4",
                params![ctx.tenant,ctx.domain,ctx.logical_client,req], |r|r.get(0)).optional().map_err(crate::work::sql)?;
            if old != fp || (supplied.is_some() && supplied!=prior_selection) {
                return Ok(
                    json!({"requestId":req,"status":"REJECTED","resultingVersions":{},"error":{"code":"IDEMPOTENCY_CONFLICT","message":"IDEMPOTENCY_CONFLICT","retryable":false,"durableAdmission":true}}),
                );
            }
            if retired {
                return Ok(
                    json!({"requestId":req,"status":"REJECTED","resultingVersions":{},"error":{"code":"RESULT_RETIRED","message":"RESULT_RETIRED","retryable":false,"durableAdmission":true}}),
                );
            }
            return serde_json::from_slice(&body).map_err(|e| e.to_string());
        }
        if !self.instant_validator.is_valid(&json!(ctx.now)) {
            return Err("TIME_UNTRUSTED".into());
        }
        let (generation, revision, seq): (i64,i64,i64) = tx.query_row(
            "SELECT writer_generation,revision,commit_seq FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
            params![ctx.tenant,ctx.domain], |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(|e|e.to_string())?;
        if generation != ctx.writer_generation {
            return Err("WRITER_FENCED".into());
        }
        let kind = c["payloadType"].as_str().ok_or("INVALID_CONTRACT")?;
        let target = &c["targetRef"];
        let domain_version = &c["expectedVersions"]["domain"];
        // An authenticated terminal witness for a denied original launch is checked
        // against that launch in the business transaction, even after writer recovery.
        let original_purchase_stop = kind == "ObserveRun"
            && c["payload"]["observationId"].as_str()
                .and_then(|id| ctx.run_observations.get(id))
                .is_some_and(|witness| witness.get("purchaseStop").is_some());
        let reference_continuation = reference && matches!(kind, "PrepareContinuation" | "CommitContinuation");
        let permission = if first_send {Some(if c["payload"]["operation"]=="QueryAuthorize" {"query-first-send.authorize"}else if c["payload"]["operation"]=="QueryReauthorize" {"query-first-send.reauthorize"}else{"first-send.authorize"})} else if asset { crate::prompt_assets::permission(kind, &c["payload"]) }
        else if collaboration {crate::collaboration::permission(kind)}
        else if standing_observe { Some("standing.observe") } else if standing {
            crate::standing_admission::permission(kind)
        } else if reference_continuation { crate::continuation::permission(kind) } else if s3 { Some("context.revoke") } else if s4 { Some("inference.s4") } else if purchase {
            Some("purchase.s2")
        } else if risk {
            Some("risk.s1")
        } else if kind == "SetDomainMode" {
            Some("domain.control")
        } else {
            if federation {
                crate::federation::permission(kind)
            } else if hetero {
                crate::hetero::permission(kind)
            } else {
                crate::adaptive::permission(kind).or_else(|| crate::work::permission(kind))
            }
        };
        let clock_watermark: Option<String> = tx
            .query_row(
                "SELECT watermark_utc FROM clock_observed WHERE tenant_id=?1 AND domain_id=?2",
                params![ctx.tenant, ctx.domain],
                |x| x.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let time_rollback = clock_watermark.is_some_and(|t| ctx.now < t);
        let safe_during_rollback = (federation && crate::federation::safe_disposition(kind))
            || standing && kind == crate::standing_admission::STOP
            || matches!(
                kind,
                "RecordUsage"
                    | "ObserveEffect" | "ObserveOriginalQueryEffect"
                    | "ObserveIncident"
                    | "ReturnAllocation"
                    | "AdoptRevocation"
                    | "ObserveRun"
                    | "AppendSignal"
                    | "WithdrawQualification"
            )
            || kind == "SetDomainMode" && c["payload"]["mode"] != "SERVING"
            || kind == "SetRunMode" && c["payload"]["mode"] != "RUN"
            || kind == "CloseWork" && c["payload"]["phase"] == "BEGIN";
        let serving_proof = if kind == "SetDomainMode" && c["payload"]["mode"] == "SERVING" {
            Some(crate::requalification::check_mode(&tx, ctx, &c))
        } else {
            None
        };
        let mut error = if permission.is_none() {
            Some("UNSUPPORTED")
        } else if !permission.is_some_and(|p| ctx.permissions.contains(p)) {
            Some("DENIED")
        } else if crate::federation_recovery::retired(&tx, ctx)? {
            Some("AUTHORITY_EPOCH_RETIRED")
        } else if time_rollback && !safe_during_rollback {
            Some("TIME_UNTRUSTED")
        } else if matches!(
            kind,
            "AcceptWork" | "AllocateChild" | "GrantRootResources" | "PrepareDelegation"
        ) && !crate::requalification::serving_valid(&tx, ctx)?
            || (matches!(
                kind,
                "BindRun"
                    | "ActivateBinding"
                    | "ReserveAction"
                    | "OfferDelegation"
                    | "GrantDelegation"
                    | "ActivateDelegation"
            ) || kind == "AdmitAttempt" && c["payload"]["purpose"] == "EXECUTE")
                && !crate::authority::allowed(&tx, ctx)?
        {
            Some("DOMAIN_EXECUTION_DENIED")
        } else if c["deadline"].as_str().unwrap_or("") <= ctx.now.as_str() {
            Some("DEADLINE_EXCEEDED")
        } else if domain_version["ref"]["objectId"] != ctx.domain
            || (!original_purchase_stop && domain_version["revision"]
                .as_str()
                .and_then(|s| crate::protocol::quantity(s).ok())
                != Some(revision))
        {
            Some("VERSION_CONFLICT")
        } else if kind == "SetDomainMode" && c["payload"]["mode"] == "SERVING" {
            serving_proof
                .as_ref()
                .and_then(|r| r.as_ref().err())
                .map(String::as_str)
        } else {
            None
        };
        // Original results returned above do not re-enter a new assurance window.
        // Compare before our first admission write, in the same IMMEDIATE tx.
        if crate::storage::psp_store::required(&tx,ctx,&c)? && assurance.is_none() {return Err("PSP_DECISION_REQUIRED".into());}
        let expired_close=assurance.is_some_and(|input|input.scope==crate::storage::psp_store::AdmissionScope::ExpiredOriginalClose);
        let bound_query=assurance.is_some_and(|input|input.scope==crate::storage::psp_store::AdmissionScope::BoundQuery);
        let bound_meter=assurance.is_some_and(|input|input.scope==crate::storage::psp_store::AdmissionScope::BoundMeter);
        let psp_decision=if expired_close {
            if time_rollback {return Err("TIME_UNTRUSTED".into());}
            crate::storage::psp_store::check_expired_close(&tx,ctx,&c,assurance.unwrap())?;
            // The only unsigned disposition is a tombstone in the same inbox
            // transaction. No business handler is reachable from this scope.
            error=Some("DEADLINE_EXCEEDED");None
        }else if bound_query {
            if time_rollback {return Err("TIME_UNTRUSTED".into());}
            crate::storage::psp_store::check_bound_query(&tx,ctx,&c,assurance.unwrap())?;None
        }else if bound_meter {
            if time_rollback {return Err("TIME_UNTRUSTED".into());}
            crate::storage::psp_store::check_bound_meter(&tx,ctx,&c,assurance.unwrap())?;None
        }else{assurance.map(|input|crate::storage::psp_store::check(&tx,ctx,&self.installation_id,bytes,input)).transpose()?};
        let next_seq = seq.checked_add(1).ok_or("MAINTENANCE_REQUIRED")?;
        tx.execute(
            "DELETE FROM command_version_changes WHERE tenant_id=?1 AND domain_id=?2",
            params![ctx.tenant, ctx.domain],
        )
        .map_err(|e| e.to_string())?;
        let mut business_result = None;
        let mut business_error = None;
        if error.is_none() && kind != "SetDomainMode" {
            let mode: String = tx
                .query_row(
                    "SELECT mode FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
                    params![ctx.tenant, ctx.domain],
                    |r| r.get(0),
                )
                .map_err(|e| e.to_string())?;
            // A recovery query is separately owner-bound and prepaid by
            // BindRecovery. Its exact QUERY mapping cannot become EXECUTE.
            let original_query_admission = matches!(mode.as_str(), "RECOVERY_ONLY" | "DRAINING")
                && kind == "AdmitAttempt"
                && c["payload"]["purpose"] == "QUERY";
            let original_delivery=purchase && c["payload"]["operation"]=="OpenDelivery"
                && disposition::recovered_delivery(&tx,ctx,crate::work::id(&c,"targetRef")?,
                    crate::work::id(&c["payload"],"actionRef")?)?;
            if matches!(mode.as_str(), "RECOVERY_ONLY" | "DRAINING") && asset
                && crate::prompt_assets::binds_wait(kind,&c["payload"])
                && crate::skill_trial::standing_wait::expired_bind(&tx,ctx,&c)?
            {
                business_error = Some("ASSET_WAIT_EXPIRED".to_string());
            } else if mode != "SERVING"
                && !(standing_observe && mode == "RECOVERY_ONLY")
                && !(standing && kind == crate::standing_admission::SCAN && mode == "RECOVERY_ONLY")
                && !(standing && kind == crate::standing_admission::STOP && matches!(mode.as_str(),"RECOVERY_ONLY"|"DRAINING"))
                && !(collaboration && matches!(kind, crate::collaboration::RECLAIM | crate::collaboration::RECEIVE)
                    && matches!(mode.as_str(),"RECOVERY_ONLY"|"DRAINING"))
                && !(narrow && mode=="RECOVERY_ONLY")
                && !(risk && crate::risk_s1::original_disposition(&c, &mode))
                && !(purchase && crate::purchase_s2::original(&c))
                && !(s3 && matches!(c["payload"]["operation"].as_str(),Some("Status"|"ConfirmCut")))
                && !(s4 && crate::inference_s4::original(&c))
                && !original_query_admission
                && !original_delivery
                && !crate::product::original_disposition(&tx, ctx, &c)?
                && !(federation && crate::federation::safe_disposition(kind))
                && ![
                    "RecordUsage",
                    "ObserveRun",
                    "AppendSignal",
                    "ConsumeWait",
                    "ExpireWait",
                    "RecordCheckpoint",
                    "CloseWork",
                    "TransferObligation",
                    "ReturnAllocation",
                    "SetRunMode",
                    "ObserveEffect",
                    "ObserveOriginalQueryEffect",
                    "BindRecovery",
                    "RebindPreparedRecovery",
                    "QueryOriginal",
                    "OpenRecoveryIncident",
                    "BindIncidentRecovery",
                    "AdmitIncidentQuery",
                    "ObserveIncident",
                    "RecordIncidentReconciliation",
                    "AdoptGrant",
                    "AdoptRevocation",
                    "QueryAdaptiveDecision",
                    "WithdrawQualification",
                    "RecordServiceObservation",
                    "RecordServiceCapacity",
                    "RetireServiceEndpoint",
                ]
                .contains(&kind)
            {
                business_error = Some("DOMAIN_NOT_SERVING".to_string());
            } else {
                tx.execute_batch("SAVEPOINT business")
                    .map_err(|e| e.to_string())?;
                let executed = crate::federation::guard_command(&tx, &c, ctx).and_then(|()| {
                    use crate::runtime_state::hosted_binding;
                    if kind == "BindRun" {
                        // H09 creates its reserved binding inside the continuation transaction.
                        crate::continuation::guard_direct_binding(&tx, ctx, &c)?;
                    }
                    let selection = hosted_binding::before_command(&tx,ctx,&self.installation_id,&c,selection,adapter_registrations)?;
                    let result = if first_send {
                        crate::first_send_policy::execute(&tx,ctx,&self.installation_id,&c,first_send_owners,registrations,adapter_registrations)
                    } else if reference_continuation {
                        if kind=="PrepareContinuation" {
                            let proof=disposition::check_prepare(&tx,ctx,&self.installation_id,&c,registrations)?;
                            let result=crate::reference_continuation::execute(&tx,ctx,&c,registrations)?;
                            if let Some(proof)=proof {disposition::record_prepare(&tx,ctx,&c,&proof,registrations)?;}
                            Ok(result)
                        } else {
                            let proof=disposition::check_commit(&tx,ctx,&self.installation_id,&c,registrations)?;
                            let result=crate::reference_continuation::execute(&tx,ctx,&c,registrations)?;
                            if let Some((proof,digest))=proof {
                                disposition::record_target(&tx,ctx,crate::work::id(&result,"newBindingRef")?,&proof,&digest)?;
                            }
                            Ok(result)
                        }
                    } else if reference && matches!(kind, "ConfirmEnvironment" | "ActivateBinding") {
                        crate::reference_bridge::execute_phase(&tx, ctx, &c, &self.installation_id, registrations)
                    } else if reference {
                        crate::reference_bridge::execute_purchase(&tx, ctx, &c, &self.installation_id, registrations, consumer)
                    } else if s3 {
                        let result=crate::context_s3::execute(&tx,&c,ctx)?;
                        if c["payload"]["operation"] == "Revoke" {
                            let origin=crate::work::id(&c,"targetRef")?.to_owned();
                            crate::prompt_assets::freeze_sources(&tx,ctx,&[origin],next_seq,false)?;
                        }
                        Ok(result)
                    } else if s4 {
                        crate::prompt_assets::trial::reject_alternate_model(&tx,ctx,&c)?;
                        crate::skill_trial::group::reject_alternate_model(&tx,ctx,&c)?;
                        crate::inference_s4::execute(&tx, &c, ctx)
                    } else if purchase {
                        crate::purchase_s2::execute(&tx, &c, ctx)
                    } else if collaboration {
                        crate::collaboration::execute(&tx,ctx,&c)
                    } else if asset {
                        crate::prompt_assets::execute(&tx, ctx, &c, next_seq, evaluation_roles)
                    } else if standing_observe {
                        crate::standing_observation::adopt(&tx, ctx, &c, next_seq,standing_authority)
                    } else if standing {
                        crate::standing_admission::execute(&tx,ctx,&c,standing_authority.ok_or("NOT_VISIBLE")?)
                    } else if risk {
                        let result = crate::risk_s1::execute(&tx, &c, ctx, next_seq)?;
                        if matches!(c["payload"]["operation"].as_str(), Some("Inventory" | "Verify" | "WithdrawOutcome")) && result["duplicate"] != true {
                            crate::purchase_s2::dependency_changed(&tx, ctx, crate::work::id(&c,"targetRef")?)?;
                        }
                        Ok(result)
                    } else if federation {
                        crate::federation::execute(&tx, &c, ctx)
                    } else if hetero {
                        crate::hetero::execute(&tx, &c, ctx, registrations)
                    } else if c["schemaVersion"] == "adapt-1" {
                        crate::adaptive::execute(&tx, &c, ctx)
                    } else {
                        if kind != "BindRun" || selection.is_none() {
                            crate::risk_s1::guard_legacy(&tx, &c, ctx)?;
                        }
                        crate::purchase_s2::guard_legacy(&tx, ctx, &c)?;
                        crate::reference_bridge::guard_legacy(&tx, ctx, &c, registrations)?;
                        crate::reference_bridge::guard_purchase_phase(&tx, ctx, &c, &self.installation_id, registrations)?;
                        if kind == "RecordUsage" {
                            let reservation = crate::work::id(&c["payload"], "billableInvocationRef")?;
                            crate::runtime_state::deepseek_reconciliation::guard_generic_usage(&tx, ctx, reservation)?;
                        }
                        let close_context;
                        let context = if kind == "CloseWork" {
                            close_context = crate::runtime_state::deepseek_reconciliation::close_context(&tx, ctx, &c["payload"])?;
                            &close_context
                        } else { ctx };
                        let result = crate::work::execute_with_reference(&tx, &c, context, registrations)?;
                        crate::purchase_s2::freeze_after_control(&tx, ctx, &c)?;
                        Ok(result)
                    }?;
                    hosted_binding::after_command(&tx,ctx,&c,&result,selection,adapter_registrations)
                });
                match executed {
                    Ok(v) => business_result = Some(v),
                    Err(e) => {
                        tx.execute_batch("ROLLBACK TO business")
                            .map_err(|e| e.to_string())?;
                        if e.starts_with("STORAGE_ERROR:") {
                            return Err(e);
                        }
                        business_error = Some(e);
                    }
                }
                tx.execute_batch("RELEASE business")
                    .map_err(|e| e.to_string())?;
            }
        }
        let final_error = error.map(str::to_string).or(business_error);
        if let Some(bytes) = supplied {
            tx.execute("INSERT INTO hosted_selection_requests VALUES(?1,?2,?3,?4,?5)",
                params![ctx.tenant,ctx.domain,ctx.logical_client,req,bytes]).map_err(crate::work::sql)?;
        }
        let mut result = if let Some(code) = final_error {
            json!({"requestId":req,"status":"REJECTED","resultingVersions":{},
                "error":{"code":code,"message":code,"retryable":false,"durableAdmission":true}})
        } else if risk && business_result.as_ref().is_some_and(|r| r.get("rejection").is_some()) {
            let output = business_result.unwrap();
            let code = &output["rejection"];
            json!({"requestId":req,"status":"REJECTED","resultingVersions":{},"result":output,
                "error":{"code":code,"message":code,"retryable":false,"durableAdmission":true}})
        } else if let Some(output) = business_result {
            json!({"requestId":req,"status":"COMMITTED","resultingVersions":{},"result":output})
        } else {
            let new_revision = revision.checked_add(1).ok_or("MAINTENANCE_REQUIRED")?;
            if let Some(Ok(proof)) = &serving_proof {
                crate::requalification::consume(&tx, ctx, proof)?;
            }
            tx.execute(
                "UPDATE domain_state SET revision=?3,mode=?4 WHERE tenant_id=?1 AND domain_id=?2",
                params![
                    ctx.tenant,
                    ctx.domain,
                    new_revision,
                    c["payload"]["mode"].as_str()
                ],
            )
            .map_err(|e| e.to_string())?;
            if c["payload"]["mode"] != "SERVING" {
                crate::purchase_s2::freeze_domain(&tx, ctx)?;
            }
            let message_id = format!("mode:{next_seq}");
            let body = canonical(
                &json!({"mode":c["payload"]["mode"],"modeRevision":new_revision.to_string()}),
            )?;
            tx.execute("INSERT INTO outbox(tenant_id,domain_id,message_id,causal_seq,destination,body) VALUES(?1,?2,?3,?4,'CONTROL',?5)",
                params![ctx.tenant,ctx.domain,message_id,next_seq,body]).map_err(|e|e.to_string())?;
            json!({"requestId":req,"status":"COMMITTED","resultingVersions":{"domain":{"ref":target,"revision":new_revision.to_string()}},
                "result":{"modeRevision":new_revision.to_string()}})
        };
        if result["status"] == "COMMITTED" {
            result["resultingVersions"] = crate::versions::collect(&tx, ctx)?;
        }
        if risk || purchase || s3 || s4 || first_send || standing || collaboration || asset {
            crate::risk_s1::validate_result(&result)?;
        } else if federation {
            crate::federation::validate_result(kind, &result)?;
        } else if hetero || reference_continuation {
            crate::hetero::validate_result(kind, &result)?;
        } else if c["schemaVersion"] != "adapt-1" {
            self.response_validator
                .validate(&json!({"commandType":kind,"response":result}))
                .map_err(|e| format!("INTERNAL_RESULT_CONTRACT:{e}"))?;
        } else {
            crate::adaptive::validate_result(kind, &result)?;
        }
        if let Some(w) = &wrapper {
            crate::adaptive::post_step(&tx, ctx, w, &result)?;
        }
        tx.execute("INSERT INTO clock_observed VALUES(?1,?2,?3) ON CONFLICT(tenant_id,domain_id) DO UPDATE SET watermark_utc=max(watermark_utc,excluded.watermark_utc)",params![ctx.tenant,ctx.domain,ctx.now]).map_err(|e|e.to_string())?;
        tx.execute(
            "UPDATE domain_state SET commit_seq=?3 WHERE tenant_id=?1 AND domain_id=?2",
            params![ctx.tenant, ctx.domain, next_seq],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO command_inbox VALUES(?1,?2,?3,?4,?5,?6,'RECEIVED','FINAL',?7)",
            params![
                ctx.tenant,
                ctx.domain,
                ctx.logical_client,
                req,
                fp,
                canonical(&c)?,
                next_seq
            ],
        )
        .map_err(|e| e.to_string())?;
        tx.execute("INSERT INTO command_results(tenant_id,domain_id,logical_client_id,request_id,fingerprint,status,commit_seq,result_body) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![ctx.tenant,ctx.domain,ctx.logical_client,req,fp,result["status"].as_str(),next_seq,canonical(&result)?]).map_err(|e|e.to_string())?;
        let mut fact=json!({"command":c,"result":result,"admittedAt":ctx.now,"admissionClock":if time_rollback{"ROLLBACK_OBSERVED"}else{"TRUSTED_HOST_INPUT"},"writerGeneration":ctx.writer_generation.to_string()});
        if expired_close {
            let configuration=assurance.and_then(|input|input.configuration).ok_or("PSP_HOST_PROFILE_REQUIRED")?;
            fact["pspExpiredOriginalClose"]=json!({"version":"PSP_EXPIRED_REJECTION/1","configurationDigest":configuration.digest()});
        }
        if bound_query || bound_meter {
            let configuration=assurance.and_then(|input|input.configuration).ok_or("PSP_HOST_PROFILE_REQUIRED")?;
            fact["nativeBoundAdmission"]=json!({"version":if bound_query {"NATIVE_BOUND_QUERY/1"}else{"NATIVE_BOUND_METER/1"},"configurationDigest":configuration.digest(),
                "nativeCaller":{"tenantId":ctx.tenant,"authorityDomain":ctx.domain,"logicalClientId":ctx.logical_client,"subjectRef":ctx.principal}});
        }
        if let (Some(decision),Some(input))=(&psp_decision,assurance) {
            crate::storage::psp_store::record(&tx,ctx,req,fp,decision,input)?;
            fact["pspDecisionDigest"]=json!(decision.digest);
            if let Some(configuration)=input.configuration {fact["pspConfigurationDigest"]=json!(configuration.digest());}
        }
        tx.execute(
            "INSERT INTO facts VALUES(?1,?2,?3,0,?4,?5,?6)",
            params![
                ctx.tenant,
                ctx.domain,
                next_seq,
                format!("command:{next_seq}"),
                ctx.principal,
                canonical(&fact)?
            ],
        )
        .map_err(|e| e.to_string())?;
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

#[cfg(test)]
mod storage_fault_tests {
    use super::*;
    #[test]
    fn sqlite_full_rolls_back_authority_result_fact_and_outbox_before_ack() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(&dir.path().join("b.db")).unwrap();
        store.bootstrap("t", "d").unwrap();
        let pages: i64 = store
            .connection
            .query_row("PRAGMA page_count", [], |x| x.get(0))
            .unwrap();
        store
            .connection
            .pragma_update(None, "max_page_count", pages)
            .unwrap();
        let target = json!({"tenantId":"t","authorityDomain":"d","objectId":"d"});
        let mut c = json!({"protocolVersion":"agentos/1","schemaVersion":"1","requestId":"full-store","targetRef":target,"expectedVersions":{"domain":{"ref":target,"revision":"0"}},"payloadType":"SetDomainMode","payload":{"mode":"DRAINING","scopeRefs":[],"reason":"x".repeat(4096),"evidenceRefs":[]},"deadline":"2026-10-30T00:00:00.000Z"});
        let p = json!({"kind":"COMMAND_PAYLOAD","protocolVersion":c["protocolVersion"],"schemaVersion":c["schemaVersion"],"payloadType":c["payloadType"],"targetRef":target,"tenantId":"t","authorityDomain":"d","expectedVersions":c["expectedVersions"],"payload":c["payload"]});
        c["payloadDigest"] = json!({"kind":"COMMAND_PAYLOAD","schemaVersion":"1","algorithm":"SHA-256","hex":crate::protocol::hash_bytes(&canonical(&p).unwrap())});
        let ctx = VerifiedContext {
            work_authorizations: Vec::new(),original_effect_authorizations:Vec::new(),original_effect_envelopes:Default::default(),original_financial_authorizations:Vec::new(),original_bill_envelopes:Default::default(),original_correction_envelopes:Default::default(),
            tenant: "t".into(),
            domain: "d".into(),
            principal: "operator".into(),
            logical_client: "console".into(),
            writer_generation: 1,
            can_read_results: true,
            permissions: ["domain.control".into()].into(),
            now: "2026-10-29T00:00:00.000Z".into(),
            verified_evidence: Default::default(),
            active_principals: Default::default(),
            accepted_transfers: Default::default(),
            approved_payloads: Default::default(),
            environment_receipts: Default::default(),
            mapped_requests: Default::default(),
            source_observations: Default::default(),
            meter_observations: Default::default(),
            authority_decisions: Default::default(),
            artifact_witnesses: Default::default(),
            run_observations: Default::default(),
            recovery_proofs: Default::default(),
            sender_fence: 1,
            send_not_after: "2026-10-29T00:00:10.000Z".into(),
        };
        let bytes = canonical(&c).unwrap();
        let error = store.submit(&bytes, &ctx, None).unwrap_err();
        assert!(error.contains("full"), "{error}");
        println!("SQLITE_FULL_WITNESS {error}");
        for table in [
            "command_inbox",
            "consumer_inbox",
            "command_results",
            "facts",
            "outbox",
            "command_version_changes",
        ] {
            let count: i64 = store
                .connection
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |x| x.get(0))
                .unwrap();
            // bootstrap itself writes a domain change, restored by rollback of the clearing step.
            if table != "command_version_changes" {
                assert_eq!(count, 0, "{table}");
            }
        }
        assert_eq!(store.domain_snapshot(&ctx).unwrap()["revision"], "0");
        store
            .connection
            .pragma_update(None, "max_page_count", 1_073_741_823_i64)
            .unwrap();
        assert_eq!(
            store.submit(&bytes, &ctx, None).unwrap()["status"],
            "COMMITTED"
        );
        assert_eq!(store.outbox_count().unwrap(), 1);
    }
}

#[cfg(test)]
#[path = "hetero_tests.rs"]
mod hetero_tests;
#[cfg(test)]
#[path = "storage_capacity_tests.rs"]
mod storage_capacity_tests;

impl Store {
    pub fn risk_wait_scan_head(&self, c: &VerifiedContext, work: &str) -> Result<Value> {
        crate::risk_s1::wait_scan_head(&self.connection, c, work)
    }

    pub(crate) fn risk_service_head(&self, c: &VerifiedContext, work: &str) -> Result<Value> {
        crate::risk_s1::service_head(&self.connection, c, work)
    }

    pub(crate) fn risk_review_head(&self, c: &VerifiedContext, work: &str) -> Result<Value> {
        crate::risk_s1::review_head(&self.connection, c, work)
    }

    pub(crate) fn context_scope(&self, c: &VerifiedContext, work: &str) -> Result<Value> {
        crate::context_s3::scope(&self.connection, c, work)
    }

    pub(crate) fn context_control_head(&self, c: &VerifiedContext, work: &str) -> Result<Value> {
        crate::context_s3::control_head(&self.connection, c, work)
    }

    pub(crate) fn register_context_derivation(&mut self, c: &VerifiedContext, work: &str,
                                               derivative: &Value, sources: &[Value]) -> Result<()> {
        crate::context_s3::register_derivation(&mut self.connection,c,work,derivative,sources)
    }

    pub(crate) fn publish_context_derivative(&mut self, c: &VerifiedContext, work: &str,
                                              artifact: &Value, purpose: &str, sources: &[Value]) -> Result<()> {
        crate::runtime_state::artifact_with_derivation(&mut self.connection,c,work,artifact,purpose,Some(sources))
    }
}

impl Store {
    pub fn inference_projection(&self,c:&VerifiedContext,work:&str,slot:&str)->Result<Value> {
        crate::runtime_state::current(&self.connection,c,"inference.s4")?;
        crate::inference_s4::view(&self.connection,c,work,slot)
    }

    pub(crate) fn inference_service_head(&self, c: &VerifiedContext, work: &str, position: &str) -> Result<Value> {
        crate::inference_s4::service_head(&self.connection, c, work, position)
    }
}

impl Store {
    pub(crate) fn reference_original_disposition(
        &self, c: &VerifiedContext, entries: &[crate::reference_bridge::Registration], binding: &str, dispatch: &str, attempt: &str,
    ) -> Result<Value> {
        crate::reference_bridge::original_disposition(&self.connection, c, &self.installation_id, entries, binding, dispatch, attempt)
    }
    pub(crate) fn adapter_original_disposition(
        &mut self, c: &VerifiedContext, entries: &[crate::reference_bridge::Registration], binding: &str, dispatch: &str, attempt: &str,
    ) -> Result<Value> {
        let tx=self.connection.transaction_with_behavior(TransactionBehavior::Deferred).map_err(crate::work::sql)?;
        let mode:String=tx.query_row("SELECT mode FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",
            params![c.tenant,c.domain],|row|row.get(0)).map_err(crate::work::sql)?;
        if mode!="SERVING" && (mode!="RECOVERY_ONLY" ||
            !crate::reference_bridge::original_disposition_policy::is_target(&tx,c,binding)?) { return Err("NOT_VISIBLE".into()); }
        let running:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM runtime_launches WHERE tenant_id=?1 AND domain_id=?2
            AND binding_id=?3 AND dispatch_id=?4 AND logical_client_id=?5 AND state='RUNNING')",
            params![c.tenant,c.domain,binding,dispatch,c.logical_client],|row|row.get(0)).map_err(crate::work::sql)?;
        if !running { return Err("NOT_VISIBLE".into()); }
        let mut result=crate::reference_bridge::original_disposition(&tx,c,&self.installation_id,entries,binding,dispatch,attempt)?;
        let action=crate::work::id(&result,"actionRef")?;
        let (knowledge,queries)={
            let knowledge:String=tx.query_row("SELECT effect_knowledge FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3",
                params![c.tenant,c.domain,action],|row|row.get(0)).map_err(crate::work::sql)?;
            let mut query=tx.prepare("SELECT q.query_request_id,q.state,t.attempt_id
                FROM recovery_query_tasks q JOIN recovery_bindings r USING(tenant_id,domain_id,recovery_id)
                LEFT JOIN query_attempt_tasks t USING(tenant_id,domain_id,task_id)
                WHERE r.tenant_id=?1 AND r.domain_id=?2 AND r.action_id=?3
                ORDER BY q.query_request_id,t.attempt_id LIMIT 129").map_err(crate::work::sql)?;
            let rows=query.query_map(params![c.tenant,c.domain,action],|row| {
                let request:String=row.get(0)?;
                let state:String=row.get(1)?;
                let attempt:Option<String>=row.get(2)?;
                Ok(serde_json::json!({"queryRequestId":request,"state":state,"queryAttemptRef":attempt.map(|id|crate::work::r(c,&id))}))
            }).map_err(crate::work::sql)?.collect::<std::result::Result<Vec<_>,_>>().map_err(crate::work::sql)?;
            (knowledge, rows)
        };
        if queries.len()>128 { return Err("CAPACITY_UNAVAILABLE".into()); }
        result["effectKnowledge"]=serde_json::json!(knowledge);
        result["originalQueries"]=serde_json::json!(queries);
        Ok(result)
    }
    pub(crate) fn reference_continuation_prepare_basis(&self, c: &VerifiedContext, work: &str, old: &str) -> Result<Value> {
        crate::reference_continuation::prepare_basis(&self.connection, c, work, old)
    }
    pub(crate) fn original_disposition_basis(&self,c:&VerifiedContext,old:&str,attempt:&str,target:&str)->Result<Value> {
        crate::runtime_state::current(&self.connection,c,"run.continue.prepare")?;
        crate::reference_bridge::original_disposition_policy::basis(&self.connection,c,&self.installation_id,old,attempt,target)
    }
    pub(crate) fn original_disposition_live_basis(&self,c:&VerifiedContext,old:&str,attempt:&str,target:&str)->Result<Value> {
        crate::runtime_state::current(&self.connection,c,"run.continue.prepare")?;
        crate::reference_bridge::original_disposition_policy::live_basis(&self.connection,c,&self.installation_id,old,attempt,target)
    }
    pub(crate) fn reference_continuation_commit_basis(&self, c: &VerifiedContext, name: &str) -> Result<Value> {
        crate::reference_continuation::commit_basis(&self.connection, c, name)
    }
    pub(crate) fn reference_phase_basis(
        &self, c: &VerifiedContext, entries: &[crate::reference_bridge::Registration], binding: &str, kind: &str,
    ) -> Result<Value> {
        crate::reference_bridge::phase_basis(&self.connection, c, &self.installation_id, entries, binding, kind)
    }
    pub(crate) fn reference_record_prepare_projection(&mut self, c: &VerifiedContext, request: &Value) -> Result<Value> {
        let tx = self.connection.transaction_with_behavior(TransactionBehavior::Immediate).map_err(crate::work::sql)?;
        let result = crate::reference_bridge::record_prepare_projection(&tx, c, request)?;
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        Ok(result)
    }
    pub(crate) fn reference_pending_purchase_stops(&self, c: &VerifiedContext) -> Result<Value> {
        crate::reference_bridge::pending_purchase_stops(&self.connection,c)
    }
    pub(crate) fn reference_release_purchase_prepare(
        &mut self, c: &VerifiedContext, entries: &[crate::reference_bridge::Registration], b: &str, dispatch: &str,
    ) -> Result<Value> {
        let tx = self.connection.transaction_with_behavior(TransactionBehavior::Immediate).map_err(crate::work::sql)?;
        let receipt = crate::reference_bridge::release_purchase_prepare(&tx, c, &self.installation_id, entries, b, dispatch)?;
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        Ok(receipt)
    }
    pub(crate) fn reference_pending_purchase_cuts(&self, c: &VerifiedContext) -> Result<Value> {
        crate::reference_bridge::cut_sender(&self.connection, c, "outbox.read:S2_CUT")?;
        Ok(json!(self.pending_outbox(c, "S2_CUT", 16)?))
    }
    pub(crate) fn reference_ack_purchase_cut(&mut self, c: &VerifiedContext, witness: &Value) -> Result<Value> {
        let (id, digest) = crate::reference_bridge::cut_ack_basis(&self.connection, c, witness)?;
        let receipt = self.acknowledge_outbox(c, &id, &digest, None)?;
        let tx=self.connection.transaction_with_behavior(TransactionBehavior::Immediate).map_err(crate::work::sql)?;
        tx.execute("INSERT OR IGNORE INTO reference_purchase_cut_owner VALUES(?1,?2,?3)",
            params![c.tenant,c.domain,c.logical_client]).map_err(crate::work::sql)?;
        tx.execute("INSERT OR IGNORE INTO purchase_readmission_cuts VALUES(?1,?2,?3,?4)",
            params![c.tenant,c.domain,id,c.sender_fence]).map_err(crate::work::sql)?;
        tx.commit().map_err(|error|format!("COMMIT_UNKNOWN:{error}"))?;
        Ok(receipt)
    }
    pub(crate) fn reference_withdraw_purchase(&mut self, c: &VerifiedContext, attempt: &str) -> Result<Value> {
        let tx = self.connection.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(crate::work::sql)?;
        let receipt = crate::reference_bridge::withdraw_purchase(&tx, c, attempt)?;
        tx.commit().map_err(|e| format!("COMMIT_UNKNOWN:{e}"))?;
        Ok(receipt)
    }
    pub(crate) fn reference_qualification_basis(&self, c: &VerifiedContext, registration: &crate::reference_bridge::Registration) -> Result<Value> {
        crate::reference_bridge::basis(&self.connection, c, &self.installation_id, registration)
    }
    pub(crate) fn reference_negotiate(
        &self, c: &VerifiedContext, offer: &Value, selector: (&str, &str),
        registrations: &[crate::reference_bridge::Registration], consumer: Option<&str>,
    ) -> Result<Value> {
        crate::reference_bridge::negotiate(&self.connection, c, &self.installation_id, offer, selector, registrations, consumer)
    }
    pub(crate) fn reference_original_result(&self, c: &VerifiedContext, command: &Value) -> Result<Value> {
        crate::reference_bridge::original(&self.connection, c, command)
    }
}

#[path="psp_store.rs"] pub(crate) mod psp_store;
