//! Child of storage: the existing Store retains exclusive ownership of B.
use crate::{Store,VerifiedContext};
use crate::psp_decision::Registration;
use serde_json::Value;
use std::path::Path;
type Result<T>=std::result::Result<T,String>;
#[derive(Clone,Copy,PartialEq,Eq)]
pub(crate) enum AdmissionScope {Additional,LocalDevHost,ExpiredOriginalClose,BoundQuery,BoundMeter}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HeadPublisher {pub principal:String,pub logical_client:String,pub epoch:String}
pub(crate) fn local_development_scope(scope:&Value)->bool {
    scope["environment"]=="TEST_INSTALLATION" && scope["features"].as_array().is_some_and(|features|
        features.iter().all(Value::is_string) && features.iter().any(|feature|feature=="LOCAL_DEV_BOUNDED"))
}
pub(crate) struct Assurance<'a> {
    pub envelope:&'a [u8],pub registration:Option<&'a Registration>,pub lower:&'a str,pub upper:&'a str,
    pub configuration:Option<&'a crate::psp_host_config::ConfigurationRead>,
    pub scope:AdmissionScope,
}
impl Store {
    pub(crate) fn psp_meter_basis(&self,c:&VerifiedContext,configuration:&crate::psp_host_config::ConfigurationRead,reservation:&str)->Result<Value> {
        use rusqlite::OptionalExtension;
        if reservation.is_empty() || reservation.len()>256 {return Err("INVALID_HOST_REQUEST".into());}
        let tx=self.connection.unchecked_transaction().map_err(|e|e.to_string())?;
        crate::runtime_state::current(&tx,c,"usage.observe")?;current_configuration(&tx,c,configuration)?;
        let watermark:Option<String>=tx.query_row("SELECT watermark_utc FROM clock_observed WHERE tenant_id=?1 AND domain_id=?2",rusqlite::params![c.tenant,c.domain],|r|r.get(0)).optional().map_err(|e|e.to_string())?;
        if let Some(watermark)=watermark {if crate::protocol::utc_millis(&c.now)?<crate::protocol::utc_millis(&watermark)? {return Err("CLOCK_ROLLBACK".into());}}
        let mut result=meter_original_scope(&tx,c,reservation)?;
        let domain_revision:i64=tx.query_row("SELECT revision FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",rusqlite::params![c.tenant,c.domain],|r|r.get(0)).map_err(|e|e.to_string())?;
        result["version"]="NATIVE_METER_BASIS/1".into();result["installationId"]=self.installation_id.clone().into();
        result["nativeCaller"]=serde_json::json!({"tenantId":c.tenant,"authorityDomain":c.domain,"logicalClientId":c.logical_client,"subjectRef":c.principal});result["domainRevision"]=domain_revision.to_string().into();
        tx.commit().map_err(|e|e.to_string())?;Ok(result)
    }
    pub(crate) fn psp_query_basis(&self,c:&VerifiedContext,configuration:&crate::psp_host_config::ConfigurationRead,action:&str)->Result<Value> {
        use rusqlite::OptionalExtension;
        if action.is_empty() || action.len()>256 {return Err("INVALID_HOST_REQUEST".into());}
        let tx=self.connection.unchecked_transaction().map_err(|e|e.to_string())?;
        crate::runtime_state::current(&tx,c,"recovery.query")?;current_configuration(&tx,c,configuration)?;
        let watermark:Option<String>=tx.query_row("SELECT watermark_utc FROM clock_observed WHERE tenant_id=?1 AND domain_id=?2",rusqlite::params![c.tenant,c.domain],|r|r.get(0)).optional().map_err(|e|e.to_string())?;
        if let Some(watermark)=watermark {if crate::protocol::utc_millis(&c.now)?<crate::protocol::utc_millis(&watermark)? {return Err("CLOCK_ROLLBACK".into());}}
        let (work,revision,body):(String,i64,Vec<u8>)=tx.query_row("SELECT work_id,revision,body FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3",rusqlite::params![c.tenant,c.domain,action],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(|_|"NOT_VISIBLE")?;
        let obligation=crate::protocol::object_id("owner",&[&work]);
        let (owner,obligation_revision):(String,i64)=tx.query_row("SELECT owner,revision FROM obligations WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND obligation_id=?4",rusqlite::params![c.tenant,c.domain,work,obligation],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|"NOT_VISIBLE")?;
        if owner!=c.principal || !c.active_principals.contains(&owner) {return Err("NOT_VISIBLE".into());}
        let (allocation,allocation_revision):(String,i64)=tx.query_row("SELECT allocation_id,revision FROM allocations WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3 AND dimension='QUERY' AND unit='TEST_QUERY_UNITS'",rusqlite::params![c.tenant,c.domain,work],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|"NOT_VISIBLE")?;
        let (seq,raw):(i64,Vec<u8>)=tx.query_row("SELECT commit_seq,body FROM facts WHERE tenant_id=?1 AND domain_id=?2 AND event_index=0 AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='ReserveAction' AND json_extract(CAST(body AS TEXT),'$.command.payload.actionId')=?3 AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED' ORDER BY commit_seq LIMIT 1",rusqlite::params![c.tenant,c.domain,action],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|"NOT_VISIBLE")?;
        let fact=crate::parse_strict(&raw)?;let mode=crate::recovery::original_admission_mode(&tx,c,action)?;
        let assurance=assurance_metadata(&tx,c,seq,&fact)?;
        if mode.as_deref()!=Some("PSP_READSET") || assurance.is_null() {return Err("PSP_ORIGINAL_ACTION_REQUIRED".into());}
        let work_revision:i64=tx.query_row("SELECT revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",rusqlite::params![c.tenant,c.domain,work],|r|r.get(0)).map_err(|e|e.to_string())?;
        let domain_revision:i64=tx.query_row("SELECT revision FROM domain_state WHERE tenant_id=?1 AND domain_id=?2",rusqlite::params![c.tenant,c.domain],|r|r.get(0)).map_err(|e|e.to_string())?;
        let spec=crate::parse_strict(&body)?;let contract=if crate::service_calls::is_service(&spec) {"service.query.1"}else{"synthetic.purchase.query.1"};
        let result=serde_json::json!({"version":"NATIVE_ORIGINAL_QUERY_BASIS/1","installationId":self.installation_id,
            "nativeCaller":{"tenantId":c.tenant,"authorityDomain":c.domain,"logicalClientId":c.logical_client,"subjectRef":c.principal},
            "domainRevision":domain_revision.to_string(),"workRef":crate::work::r(c,&work),"actionRef":crate::work::r(c,action),"obligationRef":crate::work::r(c,&obligation),"allocationRef":crate::work::r(c,&allocation),"queryContractRef":crate::work::r(c,contract),
            "workRevision":work_revision.to_string(),"actionRevision":revision.to_string(),"obligationRevision":obligation_revision.to_string(),"allocationRevision":allocation_revision.to_string(),"spec":spec,"admissionMode":mode,"originalAssurance":assurance});
        tx.commit().map_err(|e|e.to_string())?;Ok(result)
    }
    pub(crate) fn psp_current_projection(&self,c:&VerifiedContext,configuration:&crate::psp_host_config::ConfigurationRead,kind:&str,object:&str)->Result<Value> {
        use rusqlite::OptionalExtension;
        if !matches!(kind,"WORK"|"ACTION") || object.is_empty() || object.len()>256 {return Err("INVALID_HOST_REQUEST".into());}
        let tx=self.connection.unchecked_transaction().map_err(|e|e.to_string())?;
        crate::runtime_state::current(&tx,c,"work.read")?;current_configuration(&tx,c,configuration)?;
        let watermark:Option<String>=tx.query_row("SELECT watermark_utc FROM clock_observed WHERE tenant_id=?1 AND domain_id=?2",
            rusqlite::params![c.tenant,c.domain],|r|r.get(0)).optional().map_err(|e|e.to_string())?;
        if let Some(watermark)=watermark {
            if crate::protocol::utc_millis(&c.now)?<crate::protocol::utc_millis(&watermark)? {return Err("CLOCK_ROLLBACK".into());}
        }
        let action:Option<(String,String,i64,String,Vec<u8>)>=if kind=="ACTION" {
            Some(tx.query_row("SELECT work_id,binding_id,revision,effect_knowledge,body FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3",
                rusqlite::params![c.tenant,c.domain,object],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional().map_err(|e|e.to_string())?.ok_or("NOT_VISIBLE")?)
        }else{None};
        let work=action.as_ref().map(|row|row.0.as_str()).unwrap_or(object).to_owned();
        // Reuse the existing owner/work.read.all visibility contract. This read
        // does not require, delegate or manufacture attempt.admit authority.
        let (state,revision,contract)=crate::product::read_work(&tx,c,&work).map_err(|_|"NOT_VISIBLE")?;
        let contract_revision:i64=tx.query_row("SELECT contract_revision FROM work_items WHERE tenant_id=?1 AND domain_id=?2 AND work_id=?3",
            rusqlite::params![c.tenant,c.domain,work],|r|r.get(0)).map_err(|_|"NOT_VISIBLE")?;
        let action=match action {
            Some((_,binding,revision,effect,body))=>{
                let mode=crate::recovery::original_admission_mode(&tx,c,object)?;
                serde_json::json!({"ref":crate::work::r(c,object),"workRef":crate::work::r(c,&work),"revision":revision.to_string(),
                    "bindingRef":crate::work::r(c,&binding),"admissionMode":mode,"effectKnowledge":effect,"spec":crate::parse_strict(&body)?})
            },None=>Value::Null,
        };
        let result=serde_json::json!({"version":"NATIVE_CURRENT_PROJECTION/1","installationId":self.installation_id,"kind":kind,"objectRef":crate::work::r(c,object),
            "nativeCaller":{"tenantId":c.tenant,"authorityDomain":c.domain,"logicalClientId":c.logical_client,"subjectRef":c.principal},
            "observedAt":c.now,"writerGeneration":c.writer_generation.to_string(),
            "work":{"ref":crate::work::r(c,&work),"state":state,"revision":revision.to_string(),"contractRevision":contract_revision.to_string(),"contract":contract},
            "action":action,"assurance":null});
        tx.commit().map_err(|e|e.to_string())?;Ok(result)
    }
    pub(crate) fn psp_action_basis(&self,c:&VerifiedContext,configuration:&crate::psp_host_config::ConfigurationRead,action:&str)->Result<Value> {
        let tx=self.connection.unchecked_transaction().map_err(|e|e.to_string())?;
        crate::runtime_state::current(&tx,c,"psp.readset")?;current_configuration(&tx,c,configuration)?;
        let (work,binding,revision,body):(String,String,i64,Vec<u8>)=tx.query_row("SELECT work_id,binding_id,revision,body FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3",
            rusqlite::params![c.tenant,c.domain,action],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).map_err(|_|"NOT_VISIBLE")?;
        crate::authority::write_work(&tx,c,&work,"attempt.admit").map_err(|_|"NOT_VISIBLE")?;
        let (seq,raw):(i64,Vec<u8>)=tx.query_row("SELECT commit_seq,body FROM facts WHERE tenant_id=?1 AND domain_id=?2 AND event_index=0 AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='ReserveAction' AND json_extract(CAST(body AS TEXT),'$.command.payload.actionId')=?3 AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED' ORDER BY commit_seq LIMIT 1",
            rusqlite::params![c.tenant,c.domain,action],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|"NOT_VISIBLE")?;
        let fact=crate::parse_strict(&raw)?;let (_,work_revision,contract)=crate::work::work(&tx,c,&work)?;
        let binding_revision:i64=tx.query_row("SELECT revision FROM run_bindings WHERE tenant_id=?1 AND domain_id=?2 AND binding_id=?3",rusqlite::params![c.tenant,c.domain,binding],|r|r.get(0)).map_err(|_|"NOT_VISIBLE")?;
        let mut result=basis(&tx,&self.installation_id)?;
        result["spec"]=crate::parse_strict(&body)?;result["actionRef"]=crate::work::r(c,action);result["bindingRef"]=crate::work::r(c,&binding);
        result["actionRevision"]=revision.to_string().into();result["workRevision"]=work_revision.to_string().into();result["bindingRevision"]=binding_revision.to_string().into();
        result["contract"]=contract;result["writerGeneration"]=c.writer_generation.to_string().into();result["correlationRef"]=fact["command"]["correlationRef"].clone();
        result["admissionMode"]=fact["command"]["payload"]["admissionMode"].clone();result["assurance"]=assurance_metadata(&tx,c,seq,&fact)?;
        tx.commit().map_err(|e|e.to_string())?;Ok(result)
    }
    pub(crate) fn psp_migrate_configuration(&mut self,c:&VerifiedContext,configuration:&crate::psp_host_config::ConfigurationRead)->Result<Value> {
        let document=crate::parse_strict(configuration.bytes())?;
        if document["tenant"]!=c.tenant || document["domain"]!=c.domain {return Err("PSP_HOST_CONFIGURATION_SCOPE".into());}
        if document["psp_profile"]!="LOCAL_DEV_BOUNDED" {return Err("PSP_HOST_PROFILE_REQUIRED".into());}
        let path=self.connection.path().filter(|p|!p.is_empty()).ok_or("PSP_FILE_AUTHORITY_REQUIRED")?;
        let backup=Path::new(path).with_extension("pre-psp.db");
        crate::runtime_state::current(&self.connection,c,"psp.migrate")?;
        if !crate::psp_storage::verify(&self.connection)? && backup.try_exists().map_err(|e|e.to_string())? {
            return Err("PSP_MIGRATION_BACKUP_EXISTS".into());
        }
        self.enable_psp_assurance(c,&backup)
    }
    pub(crate) fn psp_resume_migration_configuration(&mut self,c:&VerifiedContext,configuration:&crate::psp_host_config::ConfigurationRead)->Result<Value> {
        let document=crate::parse_strict(configuration.bytes())?;
        if document["tenant"]!=c.tenant || document["domain"]!=c.domain {return Err("PSP_HOST_CONFIGURATION_SCOPE".into());}
        if document["psp_profile"]!="LOCAL_DEV_BOUNDED" {return Err("PSP_HOST_PROFILE_REQUIRED".into());}
        let path=self.connection.path().filter(|p|!p.is_empty()).ok_or("PSP_FILE_AUTHORITY_REQUIRED")?;let backup=Path::new(path).with_extension("pre-psp.db");
        let tx=self.connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|e|e.to_string())?;
        crate::runtime_state::current(&tx,c,"psp.migrate")?;crate::runtime_state::current(&tx,c,"psp.migrate.resume")?;
        let installed=crate::psp_storage::verify(&tx)?;
        let unsafe_domain:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM domain_state WHERE mode<>'RECOVERY_ONLY')",[],|r|r.get(0)).map_err(|e|e.to_string())?;
        if unsafe_domain {return Err("MAINTENANCE_REQUIRED".into());}
        let lease=if installed {None}else{Some(crate::psp_storage::resume_in_transaction(&tx,&backup)?)};
        let digest=lease.as_ref().map(|v|v.digest.clone());let original=lease.as_ref().map(|v|v.logical_digest.clone());
        let original_version=lease.as_ref().map(|_|crate::psp_storage::ORIGINAL_DIGEST_VERSION);
        tx.commit().map_err(|e|format!("COMMIT_UNKNOWN:{e}"))?;
        // Keep the exact backup object protected until COMMIT has returned.
        drop(lease);
        Ok(serde_json::json!({"version":"psp-assurance/001","installed":true,"previouslyInstalled":installed,"resumedExistingBackup":!installed,
            "backup":backup,"backupSha256":digest,"logicalOriginalDigest":original,"logicalOriginalDigestVersion":original_version}))
    }
    pub(crate) fn psp_publish_authority_head(&mut self,c:&VerifiedContext,configuration:&crate::psp_host_config::ConfigurationRead,
        publisher:&HeadPublisher,authority:&str,expected:&Value,head:&Value,original_digest:&str)->Result<Value> {
        use rusqlite::params;
        if !c.permissions.contains("psp.head.advance") {return Err("DENIED".into());}
        if publisher.principal!=c.principal || publisher.logical_client!=c.logical_client {return Err("PSP_HEAD_PUBLISHER_MISMATCH".into());}
        fn watermark(head:&Value,epoch:&str)->Result<u64> {
            if epoch.is_empty() || !head.as_object().is_some_and(|fields|fields.len()==2 && fields.contains_key("epoch") && fields.contains_key("watermark"))
                || head["epoch"]!=epoch {return Err("PSP_AUTHORITY_HEAD_INVALID".into());}
            let text=head["watermark"].as_str().ok_or("PSP_AUTHORITY_HEAD_INVALID")?;
            let number=text.parse::<u64>().map_err(|_|"PSP_AUTHORITY_HEAD_INVALID")?;
            if number.to_string()!=text {return Err("PSP_AUTHORITY_HEAD_INVALID".into());}Ok(number)
        }
        let next=watermark(head,&publisher.epoch)?;
        let digest=original_digest.strip_prefix("sha256:").ok_or("PSP_AUTHORITY_HEAD_INVALID")?;
        if authority.is_empty() || authority.len()>256 || digest.len()!=64 || !digest.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)) {
            return Err("PSP_AUTHORITY_HEAD_INVALID".into());
        }
        let tx=self.connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|e|e.to_string())?;
        crate::runtime_state::current(&tx,c,"psp.head.advance")?;
        if !crate::psp_storage::verify(&tx)? {return Err("PSP_NOT_INSTALLED".into());}
        current_configuration(&tx,c,configuration)?;
        let current=heads(&tx)?;let old=current.get(authority).cloned().unwrap_or(Value::Null);
        if old!=*expected {return Err("PSP_AUTHORITY_HEAD_CHANGED".into());}
        if old!=*head {
            if !old.is_null() && next<=watermark(&old,&publisher.epoch)? {return Err("PSP_AUTHORITY_HEAD_INVALID".into());}
            let raw=crate::canonical(head)?;
            if old.is_null() {
                tx.execute("INSERT INTO psp_authority_heads VALUES(?1,?2,?3,?4)",params![authority,publisher.epoch,head["watermark"].as_str(),raw]).map_err(|e|e.to_string())?;
            } else {
                tx.execute("UPDATE psp_authority_heads SET epoch=?2,watermark=?3,body=?4 WHERE authority_ref=?1",params![authority,publisher.epoch,head["watermark"].as_str(),raw]).map_err(|e|e.to_string())?;
            }
            crate::runtime_state::audit(&tx,c,"psp-authority-head",&format!("psp-head:{authority}:{}",head["watermark"].as_str().unwrap()),
                &serde_json::json!({"authorityRef":authority,"previousHead":old,"head":head,"authenticatedOriginalDigest":original_digest,
                    "configurationDigest":configuration.digest()}))?;
        }
        let result=basis(&tx,&self.installation_id)?;tx.commit().map_err(|e|format!("COMMIT_UNKNOWN:{e}"))?;Ok(result)
    }
    /// Isolated synthetic birth only. Existing nonempty authorities use the
    /// authorized RecoveryOnly maintenance operation, never this constructor.
    pub fn bootstrap_psp_development(&mut self,tenant:&str,domain:&str,backup:&Path)->Result<()> {
        let nonempty:bool=self.connection.query_row("SELECT EXISTS(SELECT 1 FROM domain_state) OR EXISTS(SELECT 1 FROM work_items) OR EXISTS(SELECT 1 FROM command_results)",[],|r|r.get(0)).map_err(|e|e.to_string())?;
        if nonempty {return Err("DEVELOPMENT_PROFILE_REQUIRES_FRESH_AUTHORITY".into());}
        self.bootstrap_hetero_development(tenant,domain,&backup.with_extension("pre-hetero.db"))?;
        // This is the initial synthetic birth, before any Work or actor exists.
        // It is not a path for requalifying/reopening an existing installation.
        self.connection.execute("UPDATE domain_state SET mode='RECOVERY_ONLY' WHERE tenant_id=?1 AND domain_id=?2",rusqlite::params![tenant,domain]).map_err(|e|e.to_string())?;
        crate::psp_storage::migrate(&self.connection,backup,None)?;
        self.install_development_scope(tenant,domain,"purchase-scope","PURCHASE","TEST_CNY_FEN",100)?;
        self.connection.execute("UPDATE domain_state SET mode='SERVING' WHERE tenant_id=?1 AND domain_id=?2",rusqlite::params![tenant,domain]).map_err(|e|e.to_string())?;
        Ok(())
    }
    pub(crate) fn psp_configuration_basis(&self,c:&VerifiedContext,configuration:&crate::psp_host_config::ConfigurationRead)->Result<Value> {
        let tx=self.connection.unchecked_transaction().map_err(|e|e.to_string())?;
        crate::runtime_state::current(&tx,c,"psp.readset")?;let result=basis(&tx,&self.installation_id)?;
        current_configuration(&tx,c,configuration)?;tx.commit().map_err(|e|e.to_string())?;Ok(result)
    }
    pub(crate) fn psp_prepare_configuration(&mut self,c:&VerifiedContext,configuration:&crate::psp_host_config::ConfigurationRead)->Result<Value> {
        use rusqlite::{OptionalExtension,TransactionBehavior,params};
        let tx=self.connection.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e|e.to_string())?;
        crate::runtime_state::current(&tx,c,"psp.prepare")?;crate::runtime_state::current(&tx,c,"psp.readset")?;
        if !crate::psp_storage::verify(&tx)? {return Err("PSP_NOT_INSTALLED".into());}
        let document=crate::parse_strict(configuration.bytes())?;
        if document["tenant"]!=c.tenant || document["domain"]!=c.domain {return Err("PSP_HOST_CONFIGURATION_SCOPE".into());}
        let old:Option<(i64,String)>=tx.query_row("SELECT revision,digest FROM psp_host_config_heads WHERE tenant_id=?1 AND domain_id=?2",
            params![c.tenant,c.domain],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(|e|e.to_string())?;
        if old.as_ref().is_none_or(|(_,digest)|digest!=configuration.digest()) {
            let revision=old.as_ref().map_or(Ok(1),|(n,_)|n.checked_add(1).ok_or("MAINTENANCE_REQUIRED"))?;
            if old.is_some() {
                tx.execute("UPDATE psp_host_config_heads SET revision=?3,digest=?4 WHERE tenant_id=?1 AND domain_id=?2",
                    params![c.tenant,c.domain,revision,configuration.digest()]).map_err(|e|e.to_string())?;
            } else {
                tx.execute("INSERT INTO psp_host_config_heads VALUES(?1,?2,?3,?4)",params![c.tenant,c.domain,revision,configuration.digest()]).map_err(|e|e.to_string())?;
            }
            crate::runtime_state::audit(&tx,c,"psp-host-configuration",&format!("psp-host-config:{revision}"),
                &serde_json::json!({"revision":revision.to_string(),"digest":configuration.digest()}))?;
        }
        let result=basis(&tx,&self.installation_id)?;tx.commit().map_err(|e|format!("COMMIT_UNKNOWN:{e}"))?;Ok(result)
    }
    pub(crate) fn psp_original_record(&self,c:&VerifiedContext,request:&str)->Result<Option<Value>> {
        let mut record=self.workbench_command_record(c,request)?;
        if let Some(value)=&record {original_access(&self.connection,c,request,value["fingerprint"].as_str().ok_or("NOT_VISIBLE")?,true)?;}
        if let Some(value)=&mut record {
            let (seq,raw):(i64,Vec<u8>)=self.connection.query_row("SELECT f.commit_seq,f.body FROM command_inbox i JOIN facts f USING(tenant_id,domain_id,commit_seq) WHERE i.tenant_id=?1 AND i.domain_id=?2 AND i.logical_client_id=?3 AND i.request_id=?4 AND f.event_index=0",
                rusqlite::params![c.tenant,c.domain,c.logical_client,request],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|"PSP_ORIGINAL_METADATA_MISSING")?;
            let fact=crate::parse_strict(&raw)?;value["commitSeq"]=seq.to_string().into();value["admittedAt"]=fact["admittedAt"].clone();
            value["writerGeneration"]=fact["writerGeneration"].clone();value["assurance"]=assurance_metadata(&self.connection,c,seq,&fact)?;
            value["installationId"]=self.installation_id.clone().into();value["expiredOriginalClose"]=fact.get("pspExpiredOriginalClose").cloned().unwrap_or(Value::Null);
            value["nativeBoundAdmission"]=fact.get("nativeBoundAdmission").cloned().unwrap_or(Value::Null);
        }
        Ok(record)
    }
    pub(crate) fn enable_psp_assurance(&mut self,c:&VerifiedContext,backup:&Path)->Result<Value> {
        crate::runtime_state::current(&self.connection,c,"psp.migrate")?;
        let installed=crate::psp_storage::verify(&self.connection)?;
        crate::psp_storage::migrate(&self.connection,backup,None)?;
        Ok(serde_json::json!({"version":"psp-assurance/001","installed":true,"previouslyInstalled":installed,
            "backup":if installed {None}else{backup.to_str()}}))
    }
    pub(crate) fn psp_assurance_basis(&self,c:&VerifiedContext)->Result<Value> {
        let tx=self.connection.unchecked_transaction().map_err(|e|e.to_string())?;
        crate::runtime_state::current(&tx,c,"psp.readset")?;
        let result=basis(&tx,&self.installation_id)?;
        tx.commit().map_err(|e|e.to_string())?;Ok(result)
    }
    pub(crate) fn submit_assured(&mut self,bytes:&[u8],c:&VerifiedContext,fault:Option<&str>,assurance:&Assurance<'_>)->Result<Value> {
        self.submit_with_reference_assurance(bytes,c,fault,&[],None,&[],None,&[],None,&Default::default(),Some(assurance))
    }
}
fn meter_original_scope(db:&rusqlite::Connection,c:&VerifiedContext,reservation:&str)->Result<Value> {
    let (work,owner,contract_revision,dimension,unit):(String,String,i64,String,String)=db.query_row("SELECT a.work_id,w.owner,w.contract_revision,a.dimension,a.unit FROM reservations r JOIN allocations a USING(tenant_id,domain_id,allocation_id) JOIN work_items w ON w.tenant_id=a.tenant_id AND w.domain_id=a.domain_id AND w.work_id=a.work_id WHERE r.tenant_id=?1 AND r.domain_id=?2 AND r.reservation_id=?3",rusqlite::params![c.tenant,c.domain,reservation],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).map_err(|_|"NOT_VISIBLE")?;
    crate::authority::write_work(db,c,&work,"usage.observe").map_err(|_|"NOT_VISIBLE")?;
    let (action,body):(String,Vec<u8>)=if dimension=="QUERY" && unit=="TEST_QUERY_UNITS" {
        db.query_row("SELECT a.action_id,a.body FROM recovery_query_tasks q JOIN recovery_bindings r USING(tenant_id,domain_id,recovery_id) JOIN actions a ON a.tenant_id=r.tenant_id AND a.domain_id=r.domain_id AND a.action_id=r.action_id WHERE q.tenant_id=?1 AND q.domain_id=?2 AND q.reservation_id=?3 AND a.work_id=?4",rusqlite::params![c.tenant,c.domain,reservation,work],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|"NOT_VISIBLE")?
    }else if dimension=="PURCHASE" && unit=="TEST_CNY_FEN" {
        db.query_row("SELECT a.action_id,a.body FROM facts f JOIN json_each(CAST(f.body AS TEXT),'$.result.result.reservationRefs') rr JOIN actions a ON a.tenant_id=f.tenant_id AND a.domain_id=f.domain_id AND a.action_id=json_extract(CAST(f.body AS TEXT),'$.command.payload.actionId') WHERE f.tenant_id=?1 AND f.domain_id=?2 AND f.event_index=0 AND json_extract(CAST(f.body AS TEXT),'$.command.payloadType')='ReserveAction' AND json_extract(CAST(f.body AS TEXT),'$.result.status')='COMMITTED' AND json_extract(rr.value,'$.objectId')=?3 AND a.work_id=?4",rusqlite::params![c.tenant,c.domain,reservation,work],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|"NOT_VISIBLE")?
    }else{return Err("PSP_METER_SCOPE_UNSUPPORTED".into());};
    let spec=crate::parse_strict(&body)?;
    Ok(serde_json::json!({"workRef":crate::work::r(c,&work),"ownerRef":crate::work::r(c,&owner),"contractRevision":contract_revision.to_string(),"sourceAccountRef":spec["sourceAccountRef"],"actionRef":crate::work::r(c,&action),"reservationRef":crate::work::r(c,reservation),"resourceDimension":dimension,"unit":unit}))
}
fn assurance_metadata(db:&rusqlite::Connection,c:&VerifiedContext,seq:i64,fact:&Value)->Result<Value> {
    let Some(expected)=fact["pspDecisionDigest"].as_str() else {return Ok(Value::Null)};
    let (digest,raw):(String,Vec<u8>)=db.query_row("SELECT p.decision_digest,p.body FROM command_inbox i JOIN psp_decision_receipts p USING(tenant_id,domain_id,logical_client_id,request_id) WHERE i.tenant_id=?1 AND i.domain_id=?2 AND i.commit_seq=?3",
        rusqlite::params![c.tenant,c.domain,seq],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|"PSP_ORIGINAL_RECEIPT_INVALID")?;
    if digest!=expected || crate::protocol::hash_bytes(&raw)!=digest {return Err("PSP_ORIGINAL_RECEIPT_INVALID".into());}
    let envelope=crate::parse_strict(&raw)?;let statement=&envelope["statement"];
    Ok(serde_json::json!({"decisionDigest":digest,"verifierRef":statement["verifierRef"],"coverageScope":statement["coverageScope"],"operationContract":statement["operationContract"]}))
}
fn basis(db:&rusqlite::Connection,installation:&str)->Result<Value> {
    if !crate::psp_storage::verify(db)? {return Err("PSP_NOT_INSTALLED".into());}
    let stamp=crate::psp_ledger_stamp::snapshot(db)?;
    Ok(serde_json::json!({"installationId":installation,
        "decisionReadSet":{"kind":"B_LEDGER_STAMP/1","revision":stamp.revision.to_string(),"schemaDigest":stamp.schema_digest},
        "authorityHeads":heads(db)?}))
}
fn heads(db:&rusqlite::Connection)->Result<Value> {
    let mut out=serde_json::Map::new();
    let mut query=db.prepare("SELECT authority_ref,epoch,watermark,body FROM psp_authority_heads ORDER BY authority_ref").map_err(|e|e.to_string())?;
    for row in query.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,Vec<u8>>(3)?))).map_err(|e|e.to_string())? {
        let (authority,epoch,watermark,raw)=row.map_err(|e|e.to_string())?;
        let body=crate::parse_strict(&raw)?;
        if authority.is_empty() || epoch.is_empty() || watermark.is_empty()
            || body!=serde_json::json!({"epoch":epoch,"watermark":watermark}) || crate::canonical(&body)?!=raw {
            return Err("PSP_AUTHORITY_HEAD_INVALID".into());
        }
        out.insert(authority,body);
    }Ok(Value::Object(out))
}
pub(crate) fn required(db:&rusqlite::Connection,c:&VerifiedContext,command:&Value)->Result<bool> {
    if command["payloadType"]=="ReserveAction" && command["payload"]["admissionMode"]=="PSP_READSET" {
        let work=crate::work::id(&command["payload"]["spec"],"originWorkRef")?;
        // Preserve the underlying native denial for a caller who cannot write
        // this Work; a new assurance error must not disclose its mode.
        return Ok(crate::authority::write_work(db,c,work,"action.propose").is_ok());
    }
    if command["payloadType"]=="AdmitAttempt" && command["payload"]["purpose"]=="EXECUTE" {
        use rusqlite::OptionalExtension;
        let action=crate::work::id(&command["payload"],"actionRef")?;
        let work:Option<String>=db.query_row("SELECT work_id FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3",
            rusqlite::params![c.tenant,c.domain,action],|r|r.get(0)).optional().map_err(|e|e.to_string())?;
        if let Some(work)=work {
            if crate::authority::write_work(db,c,&work,"attempt.admit").is_ok() {
                return Ok(crate::recovery::original_admission_mode(db,c,action)?.as_deref()==Some("PSP_READSET"));
            }
        }
    }
    Ok(false)
}
/// A private, explicitly authorized no-admission operation. This is never an
/// optional-signature path for business admission; storage forces REJECTED.
pub(crate) fn check_expired_close(db:&rusqlite::Connection,c:&VerifiedContext,command:&Value,input:&Assurance<'_>)->Result<()> {
    if db.is_autocommit() || input.scope!=AdmissionScope::ExpiredOriginalClose {return Err("PSP_LEDGER_TRANSACTION_REQUIRED".into());}
    crate::runtime_state::current(db,c,"psp.close-original")?;
    if !crate::psp_storage::verify(db)? {return Err("PSP_NOT_INSTALLED".into());}
    crate::psp_ledger_stamp::snapshot(db)?;
    let configuration=input.configuration.ok_or("PSP_HOST_PROFILE_REQUIRED")?;
    let document=crate::parse_strict(configuration.bytes())?;
    if document["tenant"]!=c.tenant || document["domain"]!=c.domain || document["psp_profile"]!="LOCAL_DEV_BOUNDED" {return Err("PSP_HOST_PROFILE_REQUIRED".into());}
    if !command["extensionId"].is_null() || !required(db,c,command)? {return Err("PSP_HOST_OPERATION_UNSUPPORTED".into());}
    if command["deadline"].as_str().ok_or("INVALID_CONTRACT")? > c.now.as_str() {return Err("PSP_ORIGINAL_NOT_EXPIRED".into());}
    Ok(())
}
pub(crate) fn check_bound_query(db:&rusqlite::Connection,c:&VerifiedContext,command:&Value,input:&Assurance<'_>)->Result<()> {
    if db.is_autocommit() || input.scope!=AdmissionScope::BoundQuery {return Err("PSP_LEDGER_TRANSACTION_REQUIRED".into());}
    if !command["extensionId"].is_null() || !(command["payloadType"]=="BindRecovery" || command["payloadType"]=="AdmitAttempt" && command["payload"]["purpose"]=="QUERY") {return Err("PSP_HOST_OPERATION_UNSUPPORTED".into());}
    let permission=if command["payloadType"]=="BindRecovery" {"recovery.query"}else{"attempt.admit"};
    crate::runtime_state::current(db,c,permission)?;
    let configuration=input.configuration.ok_or("PSP_HOST_PROFILE_REQUIRED")?;
    let document=crate::parse_strict(configuration.bytes())?;
    if document["psp_profile"]!="LOCAL_DEV_BOUNDED" {return Err("PSP_HOST_PROFILE_REQUIRED".into());}
    current_configuration(db,c,configuration)?;
    let action=crate::work::id(&command["payload"],"actionRef")?;
    if crate::recovery::original_admission_mode(db,c,action)?.as_deref()!=Some("PSP_READSET") {return Err("PSP_ORIGINAL_ACTION_REQUIRED".into());}
    Ok(())
}
pub(crate) fn check_bound_meter(db:&rusqlite::Connection,c:&VerifiedContext,command:&Value,input:&Assurance<'_>)->Result<()> {
    if db.is_autocommit() || input.scope!=AdmissionScope::BoundMeter {return Err("PSP_LEDGER_TRANSACTION_REQUIRED".into());}
    if !command["extensionId"].is_null() || command["payloadType"]!="RecordUsage" {return Err("PSP_HOST_OPERATION_UNSUPPORTED".into());}
    crate::runtime_state::current(db,c,"usage.observe")?;
    let configuration=input.configuration.ok_or("PSP_HOST_PROFILE_REQUIRED")?;let document=crate::parse_strict(configuration.bytes())?;
    if document["psp_profile"]!="LOCAL_DEV_BOUNDED" {return Err("PSP_HOST_PROFILE_REQUIRED".into());}current_configuration(db,c,configuration)?;
    let p=&command["payload"];let scope=meter_original_scope(db,c,crate::work::id(p,"billableInvocationRef")?)?;
    if p["accountRef"]!=scope["sourceAccountRef"] || p["resourceDimension"]!=scope["resourceDimension"] || p["unit"]!=scope["unit"] {return Err("PSP_METER_SOURCE_SCOPE_MISMATCH".into());}
    Ok(())
}
pub(crate) fn check(db:&rusqlite::Connection,c:&VerifiedContext,installation:&str,command:&[u8],input:&Assurance<'_>)->Result<crate::psp_decision::Decision> {
    if db.is_autocommit() {return Err("PSP_LEDGER_TRANSACTION_REQUIRED".into());}
    if !crate::psp_storage::verify(db)? {return Err("PSP_NOT_INSTALLED".into());}
    if let Some(configuration)=input.configuration {current_configuration(db,c,configuration)?;}
    let registration=input.registration.ok_or("PSP_VERIFIER_NOT_REGISTERED")?;
    let scope=&registration.coverage_scope;
    if scope["tenantId"]!=c.tenant || scope["authorityDomain"]!=c.domain || scope["installationRef"]!=installation {
        return Err("PSP_DECISION_REGISTRATION".into());
    }
    if input.scope==AdmissionScope::LocalDevHost {
        if input.configuration.is_none() || !local_development_scope(scope) {return Err("PSP_HOST_PROFILE_REQUIRED".into());}
        let native=crate::parse_strict(command)?;
        let spec=if native["payloadType"]=="AdmitAttempt" && native["payload"]["purpose"]=="EXECUTE" {
            let action=crate::work::id(&native["payload"],"actionRef")?;
            let work:String=db.query_row("SELECT work_id FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3",
                rusqlite::params![c.tenant,c.domain,action],|r|r.get(0)).map_err(|_|"PSP_ORIGINAL_ACTION_REQUIRED")?;
            crate::authority::write_work(db,c,&work,"attempt.admit")?;
            if crate::recovery::original_admission_mode(db,c,action)?.as_deref()!=Some("PSP_READSET") {return Err("PSP_ORIGINAL_ACTION_REQUIRED".into());}
            let body:Vec<u8>=db.query_row("SELECT body FROM actions WHERE tenant_id=?1 AND domain_id=?2 AND action_id=?3",
                rusqlite::params![c.tenant,c.domain,action],|r|r.get(0)).map_err(|_|"PSP_ORIGINAL_ACTION_REQUIRED")?;
            crate::parse_strict(&body)?
        } else if native["payloadType"]=="ReserveAction" && native["payload"]["admissionMode"]=="PSP_READSET" {
            let spec=native["payload"]["spec"].clone();let work=crate::work::id(&spec,"originWorkRef")?;
            crate::authority::write_work(db,c,work,"action.propose")?;spec
        } else {
            return Err("PSP_HOST_OPERATION_UNSUPPORTED".into());
        };
        let covered=|field:&str,value:&Value|scope[field].as_array().is_some_and(|items|items.contains(value));
        let work=crate::work::id(&spec,"originWorkRef")?;let (_,_,contract)=crate::work::work(db,c,work)?;
        let account=&spec["sourceAccountRef"];
        if !covered("operations",&native["payloadType"]) || !covered("resourceRefs",&account["objectId"])
            || !covered("purposes",&contract["purpose"]) || account["tenantId"]!=c.tenant || account["authorityDomain"]!=c.domain
            || spec["operationContractRef"]["tenantId"]!=c.tenant || spec["operationContractRef"]["authorityDomain"]!=c.domain
            || registration.operation_contract["ref"]!=spec["operationContractRef"]["objectId"] {
            return Err("PSP_NATIVE_COVERAGE".into());
        }
    }
    let decision=crate::psp_decision::verify(input.envelope,command,c,registration,&heads(db)?,input.lower,input.upper)?;
    crate::psp_ledger_stamp::compare(db,&decision.stamp)?;Ok(decision)
}
fn current_configuration(db:&rusqlite::Connection,c:&VerifiedContext,configuration:&crate::psp_host_config::ConfigurationRead)->Result<()> {
    use rusqlite::OptionalExtension;
    let document=crate::parse_strict(configuration.bytes())?;
    if document["tenant"]!=c.tenant || document["domain"]!=c.domain {return Err("PSP_HOST_CONFIGURATION_SCOPE".into());}
    let observed:Option<String>=db.query_row("SELECT digest FROM psp_host_config_heads WHERE tenant_id=?1 AND domain_id=?2",
        rusqlite::params![c.tenant,c.domain],|r|r.get(0)).optional().map_err(|e|e.to_string())?;
    match observed {
        None=>Err("PSP_HOST_CONFIGURATION_NOT_PREPARED".into()),
        Some(digest) if digest!=configuration.digest()=>Err("PSP_HOST_CONFIGURATION_CHANGED".into()),
        Some(_)=>Ok(()),
    }
}
pub(crate) fn record(db:&rusqlite::Connection,c:&VerifiedContext,request:&str,fingerprint:&str,decision:&crate::psp_decision::Decision,input:&Assurance<'_>)->Result<()> {
    db.execute("INSERT INTO psp_decision_receipts VALUES(?1,?2,?3,?4,?5,?6,?7)",
        rusqlite::params![c.tenant,c.domain,c.logical_client,request,fingerprint,decision.digest,input.envelope]).map_err(|e|e.to_string())?;
    Ok(())
}
pub(crate) fn original_access(db:&rusqlite::Connection,c:&VerifiedContext,request:&str,fingerprint:&str,strict:bool)->Result<()> {
    use rusqlite::OptionalExtension;
    let installed:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='psp_decision_receipts')",[],|r|r.get(0)).map_err(|e|e.to_string())?;
    if installed {
        let original:Option<(String,String,Vec<u8>)>=db.query_row("SELECT command_fingerprint,decision_digest,body FROM psp_decision_receipts WHERE tenant_id=?1 AND domain_id=?2 AND logical_client_id=?3 AND request_id=?4",
            rusqlite::params![c.tenant,c.domain,c.logical_client,request],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(|e|e.to_string())?;
        if let Some((fp,digest,raw))=original {
            if fp!=fingerprint || crate::protocol::hash_bytes(&raw)!=digest {return Err("PSP_ORIGINAL_RECEIPT_INVALID".into());}
            // This is B's immutable record of a previously verified signature,
            // not a fresh caller artifact or a renewal of its old permission.
            let body=crate::parse_strict(&raw)?;
            let caller=serde_json::json!({"tenantId":c.tenant,"authorityDomain":c.domain,"subjectRef":c.principal,"logicalClientId":c.logical_client});
            if body["statement"]["nativeCaller"]!=caller {return Err("NOT_VISIBLE".into());}
            return Ok(());
        }
    }
    if strict {
        let principal:Option<String>=db.query_row("SELECT f.principal FROM command_inbox i JOIN facts f ON f.tenant_id=i.tenant_id AND f.domain_id=i.domain_id AND f.commit_seq=i.commit_seq AND f.event_index=0 WHERE i.tenant_id=?1 AND i.domain_id=?2 AND i.logical_client_id=?3 AND i.request_id=?4",
            rusqlite::params![c.tenant,c.domain,c.logical_client,request],|r|r.get(0)).optional().map_err(|e|e.to_string())?;
        if principal.as_deref()!=Some(c.principal.as_str()) {return Err("NOT_VISIBLE".into());}
    }
    Ok(())
}
#[cfg(test)]
#[path="../tests/support/mod.rs"]
mod support;
#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{canonical,hash_bytes};
    use serde_json::json;
    use ed25519_dalek::{Signer,SigningKey};
    fn fixture()->(tempfile::TempDir,Store,VerifiedContext) {
        let directory=tempfile::tempdir().unwrap();let mut b=Store::open(&directory.path().join("b.db")).unwrap();
        b.bootstrap_hetero_development("t","d",&directory.path().join("pre-hetero.db")).unwrap();
        assert_eq!(support::grant(&mut b,"original-grant","original-root","0")["status"],"COMMITTED");
        assert_eq!(support::accept(&mut b,"original-accept","original-work","original-root")["status"],"COMMITTED");
        let mut c=support::context(&b);c.permissions.extend(["psp.migrate".into(),"psp.readset".into()]);
        // Explicit unit fixture mode control, not a current-C adoption claim.
        b.connection.execute("UPDATE domain_state SET mode='RECOVERY_ONLY'",[]).unwrap();
        b.enable_psp_assurance(&c,&directory.path().join("pre-psp.db")).unwrap();
        b.connection.execute("UPDATE domain_state SET mode='SERVING'",[]).unwrap();
        b.connection.execute("INSERT INTO psp_authority_heads VALUES('authority:A','e1','1',?1)",[canonical(&json!({"epoch":"e1","watermark":"1"})).unwrap()]).unwrap();
        (directory,b,c)
    }
    fn command()->Vec<u8> {
        let mut versions=support::versions();versions["parent"]=json!({"ref":support::r("original-work"),"revision":"0"});
        versions["contract"]=json!({"ref":support::r("contract:original-work:0"),"revision":"0"});
        support::wire("guarded-child","AllocateChild",json!({"parentRef":support::r("original-work"),"childId":"guarded-child","kind":"TASK",
            "contract":support::contract("10"),"resources":[{"dimension":"MODEL","unit":"TEST_UNITS","amount":"10"}],"narrowGrantRef":support::r("narrow")}),versions)
    }
    fn prepared(b:&Store,c:&VerifiedContext,command:&[u8])->(Registration,Vec<u8>) {
        let basis=b.psp_assurance_basis(c).unwrap();
        let key=SigningKey::from_bytes(&[22;32]);let digest=format!("sha256:{}","a".repeat(64));
        let r=Registration{verifier_ref:"owned-test-verifier".into(),public_key:key.verifying_key().to_bytes(),
            operation_contract:json!({"ref":"bounded-transaction-test","revision":"1","digest":digest}),
            coverage_scope:json!({"tenantId":"t","authorityDomain":"d","installationRef":basis["installationId"],"operations":["PRIVATE_TRANSACTION_TEST"]}),
            required_authorities_digest:digest.clone(),policy_digest:digest.clone()};
        let s=json!({"version":"psp-intake-decision/1","purpose":"PRE_NATIVE_COMPARE_ONLY","verifierRef":r.verifier_ref,
            "decision":"ALLOW","verificationKind":"ADAPTER_REPORTED","nativeCommandBytesDigest":format!("sha256:{}",hash_bytes(command)),
            "nativeCaller":{"tenantId":c.tenant,"authorityDomain":c.domain,"subjectRef":c.principal,"logicalClientId":c.logical_client},
            "operationContract":r.operation_contract,"coverageScope":r.coverage_scope,"declarationDigest":digest,"collectionDigest":digest,
            "intakeDigest":digest,"requiredAuthoritySetDigest":r.required_authorities_digest,"authorityHeadVector":basis["authorityHeads"],
            "decisionReadSet":basis["decisionReadSet"],"evaluatedClockInterval":{"lower":c.now,"upper":c.now},
            "validityWindow":{"notBefore":c.now,"notAfter":"2026-10-29T00:00:01.000000Z"},
            "authenticatedOriginals":[{"digest":digest,"authorityRef":"authority:A","role":"EVIDENCE_VERIFIER","purpose":"PSP_COMPLETE_AUTHORITY_QUERY",
                "policyDigest":r.policy_digest,"notBefore":c.now,"notAfter":"2026-10-29T00:00:01Z","signedOriginalDigest":digest,"publicKeyDigest":digest}]});
        let mut message=b"agentos-psp-intake-decision/1\0".to_vec();message.extend(canonical(&s).unwrap());
        let signature=key.sign(&message).to_bytes().iter().map(|b|format!("{b:02x}")).collect::<String>();
        (r,canonical(&json!({"statement":s,"signature":signature})).unwrap())
    }
    fn execute(b:&mut Store,c:&VerifiedContext,command:&[u8],r:&Registration,raw:&[u8],fault:Option<&str>)->Result<Value> {
        let c=support::with_approval(c.clone(),command,"narrowGrantRef");
        b.submit_assured(command,&c,fault,&Assurance{envelope:raw,registration:Some(r),lower:&c.now,upper:&c.now,configuration:None,scope:AdmissionScope::Additional})
    }
    fn journal(db:&rusqlite::Connection)->Value {crate::requalification::snapshot(db).unwrap()}
    #[test]
    fn actual_native_commit_and_original_replay_consume_one_immutable_decision() {
        let (_directory,mut b,c)=fixture();let command=command();let (r,raw)=prepared(&b,&c,&command);
        let first=execute(&mut b,&c,&command,&r,&raw,None).unwrap();assert_eq!(first["status"],"COMMITTED","{first}");
        let mut later=c;later.now="2026-10-29T00:00:02.000Z".into();
        assert_eq!(execute(&mut b,&later,&command,&r,&raw,None).unwrap(),first);
        assert_eq!(b.connection.query_row("SELECT count(*) FROM psp_decision_receipts",[],|r|r.get::<_,i64>(0)).unwrap(),1);
        assert_eq!(b.connection.query_row("SELECT count(*) FROM work_items WHERE work_id='guarded-child'",[],|r|r.get::<_,i64>(0)).unwrap(),1);
        let digest:String=b.connection.query_row("SELECT decision_digest FROM psp_decision_receipts",[],|r|r.get(0)).unwrap();assert_eq!(digest,hash_bytes(&raw));
        let fact:Vec<u8>=b.connection.query_row("SELECT f.body FROM facts f JOIN command_inbox i ON f.tenant_id=i.tenant_id AND f.domain_id=i.domain_id AND f.commit_seq=i.commit_seq WHERE i.request_id='guarded-child' AND f.event_index=0",[],|r|r.get(0)).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&fact).unwrap()["pspDecisionDigest"],digest);
    }
    #[test]
    fn changed_current_b_rows_are_refused_before_any_admission_write() {
        let (_directory,mut b,c)=fixture();let command=command();let (r,raw)=prepared(&b,&c,&command);
        b.connection.execute("UPDATE work_items SET revision=revision+1 WHERE work_id='original-work'",[]).unwrap();let before=journal(&b.connection);
        assert_eq!(execute(&mut b,&c,&command,&r,&raw,None).unwrap_err(),"PSP_LEDGER_HEAD_CHANGED");assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn changed_authority_vector_is_refused_before_any_admission_write() {
        let (_directory,mut b,c)=fixture();let command=command();let (r,raw)=prepared(&b,&c,&command);
        b.connection.execute("UPDATE psp_authority_heads SET watermark='2',body=?1",[canonical(&json!({"epoch":"e1","watermark":"2"})).unwrap()]).unwrap();
        let before=journal(&b.connection);assert_eq!(execute(&mut b,&c,&command,&r,&raw,None).unwrap_err(),"PSP_DECISION_AUTHORITY_HEAD_CHANGED");
        assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn before_commit_rolls_back_business_fact_original_and_mutation_stamp() {
        let (_directory,mut b,c)=fixture();let command=command();let (r,raw)=prepared(&b,&c,&command);let before=journal(&b.connection);
        assert_eq!(execute(&mut b,&c,&command,&r,&raw,Some("before_commit")).unwrap_err(),"INJECTED_BEFORE_COMMIT");
        assert_eq!(journal(&b.connection),before);assert_eq!(execute(&mut b,&c,&command,&r,&raw,None).unwrap()["status"],"COMMITTED");
    }
    #[test]
    fn after_commit_lost_reply_replays_original_without_second_child_or_charge() {
        let (_directory,mut b,c)=fixture();let command=command();let (r,raw)=prepared(&b,&c,&command);
        assert_eq!(execute(&mut b,&c,&command,&r,&raw,Some("after_commit")).unwrap_err(),"INJECTED_AFTER_COMMIT");
        let before=journal(&b.connection);assert_eq!(execute(&mut b,&c,&command,&r,&raw,None).unwrap()["status"],"COMMITTED");
        assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn decision_expiry_equality_is_refused_without_inbox_or_budget_changes() {
        let (_directory,mut b,mut c)=fixture();let command=command();let (r,raw)=prepared(&b,&c,&command);let before=journal(&b.connection);
        c.now="2026-10-29T00:00:01.000Z".into();
        assert_eq!(execute(&mut b,&c,&command,&r,&raw,None).unwrap_err(),"PSP_DECISION_TIME");assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn supplied_interval_cannot_hide_a_later_actual_native_context_clock() {
        let (_directory,mut b,mut c)=fixture();let command=command();let (r,raw)=prepared(&b,&c,&command);let before=journal(&b.connection);
        let old=c.now.clone();c.now="2026-10-29T00:00:02.000Z".into();let c=support::with_approval(c,&command,"narrowGrantRef");
        let reply=b.submit_assured(&command,&c,None,&Assurance{envelope:&raw,registration:Some(&r),lower:&old,upper:&old,configuration:None,scope:AdmissionScope::Additional});
        assert!(reply.is_err(),"PSP_CLOCK_NOT_BOUND: {reply:?}");assert_eq!(reply.unwrap_err(),"PSP_DECISION_TIME");assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn signed_decision_never_grants_the_underlying_native_business_permission() {
        let (_directory,mut b,mut c)=fixture();let command=command();let (r,raw)=prepared(&b,&c,&command);
        c.permissions.remove("parent.delegate");let reply=execute(&mut b,&c,&command,&r,&raw,None).unwrap();
        assert_eq!(reply["error"]["code"],"DENIED");
        assert_eq!(b.connection.query_row("SELECT count(*) FROM work_items WHERE work_id='guarded-child'",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    }
    #[test]
    fn different_logical_client_cannot_consume_the_original_decision() {
        let (_directory,mut b,mut c)=fixture();let command=command();let (r,raw)=prepared(&b,&c,&command);let before=journal(&b.connection);
        c.logical_client="different-client".into();assert_eq!(execute(&mut b,&c,&command,&r,&raw,None).unwrap_err(),"PSP_DECISION_CALLER");
        assert_eq!(journal(&b.connection),before);
    }
    fn action_fixture()->(tempfile::TempDir,Store,VerifiedContext,Vec<u8>,Vec<u8>) {
        let vectors:Value=serde_json::from_slice(include_bytes!("../fixtures/psp-native-mode-commands.json")).unwrap();
        assert_eq!(vectors["scope"],"CONTROLLED_FRESH_LEDGER_NATIVE_COMMAND_VECTORS_NOT_OLD_TRIAL_CONTINUATION");
        let directory=tempfile::tempdir().unwrap();let mut b=Store::open(&directory.path().join("b.db")).unwrap();
        b.bootstrap_hetero_development("t","d",&directory.path().join("pre-hetero.db")).unwrap();
        b.install_development_scope("t","d","purchase-scope","PURCHASE","TEST_CNY_FEN",100).unwrap();
        let mut c=support::context(&b);c.permissions.extend(["plan.edit","run.bind","environment.confirm","run.activate","action.propose","attempt.admit","psp.migrate","psp.readset"].map(str::to_owned));
        c.source_observations.insert("legacy-deployment:synthetic-deployment".into(),json!({"engineNamespace":"openjiuwen/python","available":true}));
        c.environment_receipts.insert("receipt".into(),crate::EnvironmentReceipt{binding_id:"run:0".into(),prepare_dispatch:"prepare:run:0".into(),
            environment_id:"synthetic-env".into(),profile:"DEV_SYNTHETIC".into(),not_after:vectors["reserve"]["deadline"].as_str().unwrap().into()});
        for command in vectors["setup"].as_array().unwrap() {
            if command["payloadType"]=="GrantRootResources" {
                let mut approved=command["payload"].clone();approved.as_object_mut().unwrap().remove("approvalRef");
                c.approved_payloads.insert(command["payload"]["approvalRef"]["objectId"].as_str().unwrap().into(),hash_bytes(&canonical(&approved).unwrap()));
            }
            let reply=b.submit(&canonical(command).unwrap(),&c,None).unwrap();assert_eq!(reply["status"],"COMMITTED","{reply}");
        }
        b.connection.execute("UPDATE domain_state SET mode='RECOVERY_ONLY'",[]).unwrap();
        b.enable_psp_assurance(&c,&directory.path().join("pre-psp.db")).unwrap();
        b.connection.execute("UPDATE domain_state SET mode='SERVING'",[]).unwrap();
        b.connection.execute("INSERT INTO psp_authority_heads VALUES('authority:A','e1','1',?1)",[canonical(&json!({"epoch":"e1","watermark":"1"})).unwrap()]).unwrap();
        let mut reserve=vectors["reserve"].clone();reserve["payload"]["admissionMode"]="PSP_READSET".into();
        let mut approved=reserve["payload"]["spec"].clone();approved.as_object_mut().unwrap().remove("approvalRefs");
        c.approved_payloads.insert("action-approval".into(),hash_bytes(&canonical(&approved).unwrap()));
        let parameters=&reserve["payload"]["spec"]["parameters"];
        c.mapped_requests.insert("mapping".into(),json!({"parameters":parameters,"businessKey":crate::source::business_key(parameters).unwrap(),
            "providerIdempotencyKey":crate::source::idempotency_key(parameters).unwrap(),"sourceFence":"1"}));
        let attempt=canonical(&vectors["attempt"]).unwrap();
        (directory,b,c,rewrite(reserve),attempt)
    }
    fn rewrite(mut command:Value)->Vec<u8> {
        let payload=json!({"kind":"COMMAND_PAYLOAD","protocolVersion":command["protocolVersion"],"schemaVersion":command["schemaVersion"],
            "payloadType":command["payloadType"],"tenantId":command["targetRef"]["tenantId"],"authorityDomain":command["targetRef"]["authorityDomain"],
            "targetRef":command["targetRef"],"expectedVersions":command["expectedVersions"],"payload":command["payload"]});
        command["payloadDigest"]=json!({"kind":"COMMAND_PAYLOAD","schemaVersion":"1","algorithm":"SHA-256","hex":hash_bytes(&canonical(&payload).unwrap())});
        canonical(&command).unwrap()
    }
    fn action_execute(b:&mut Store,c:&VerifiedContext,command:&[u8],r:&Registration,raw:&[u8])->Result<Value> {
        b.submit_assured(command,c,None,&Assurance{envelope:raw,registration:Some(r),lower:&c.now,upper:&c.now,configuration:None,scope:AdmissionScope::Additional})
    }
    #[test]
    fn explicit_psp_t1_without_decision_is_refused_before_any_b_write() {
        let (_directory,mut b,c,reserve,_)=action_fixture();let before=journal(&b.connection);
        assert_eq!(b.submit(&reserve,&c,None).unwrap_err(),"PSP_DECISION_REQUIRED");assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn signed_current_t1_reserves_original_exposure_without_attempt_or_send() {
        let (_directory,mut b,c,reserve,_)=action_fixture();let (r,raw)=prepared(&b,&c,&reserve);
        let reply=action_execute(&mut b,&c,&reserve,&r,&raw).unwrap();assert_eq!(reply["status"],"COMMITTED","{reply}");
        assert_eq!(b.connection.query_row("SELECT revision FROM work_items WHERE work_id='w'",[],|r|r.get::<_,i64>(0)).unwrap(),2);
        assert_eq!(b.connection.query_row("SELECT outstanding FROM allocations WHERE work_id='w' AND dimension='PURCHASE'",[],|r|r.get::<_,i64>(0)).unwrap(),8);
        assert_eq!(b.connection.query_row("SELECT count(*) FROM attempts",[],|r|r.get::<_,i64>(0)).unwrap(),0);
        // ReserveAction retains its existing PREPARE delivery. It is not an
        // EXECUTE send grant; only AdmitAttempt can enqueue this attempt ID.
        assert_eq!(b.connection.query_row("SELECT count(*) FROM outbox WHERE destination='EGRESS' AND json_extract(CAST(body AS TEXT),'$.attempt_id')='mode-attempt'",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    }
    fn marked_action()->(tempfile::TempDir,Store,VerifiedContext,Vec<u8>,Vec<u8>) {
        let (directory,mut b,c,reserve,attempt)=action_fixture();let (r,raw)=prepared(&b,&c,&reserve);
        assert_eq!(action_execute(&mut b,&c,&reserve,&r,&raw).unwrap()["status"],"COMMITTED");
        (directory,b,c,reserve,attempt)
    }
    #[test]
    fn ordinary_t2_cannot_bypass_the_original_psp_action_mode() {
        let (_directory,mut b,c,_,attempt)=marked_action();let before=journal(&b.connection);
        let reply=b.submit(&attempt,&c,None);assert!(reply.is_err(),"PSP_T2_BYPASS: {reply:?}");
        assert_eq!(reply.unwrap_err(),"PSP_DECISION_REQUIRED");assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn signed_t2_cannot_omit_the_original_work_cas() {
        let (_directory,mut b,c,_,attempt)=marked_action();let mut command:Value=serde_json::from_slice(&attempt).unwrap();
        command["expectedVersions"].as_object_mut().unwrap().remove("work");let command=rewrite(command);let (r,raw)=prepared(&b,&c,&command);
        let reply=action_execute(&mut b,&c,&command,&r,&raw).unwrap();
        assert_eq!(reply["error"]["code"],"WORK_VERSION_REQUIRED","PSP_T2_BYPASS: {reply}");
        assert_eq!(b.connection.query_row("SELECT count(*) FROM attempts",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    }
    #[test]
    fn current_t2_commits_and_original_replay_preserves_one_attempt_and_original_hold() {
        let (_directory,mut b,mut c,_,attempt)=marked_action();let (r,raw)=prepared(&b,&c,&attempt);
        let first=action_execute(&mut b,&c,&attempt,&r,&raw).unwrap();assert_eq!(first["status"],"COMMITTED","{first}");
        let before=journal(&b.connection);c.now="2026-10-29T00:00:02.000Z".into();
        assert_eq!(b.submit(&attempt,&c,None).unwrap(),first);assert_eq!(journal(&b.connection),before);
        assert_eq!(b.connection.query_row("SELECT revision FROM work_items WHERE work_id='w'",[],|r|r.get::<_,i64>(0)).unwrap(),3);
        assert_eq!(b.connection.query_row("SELECT outstanding FROM allocations WHERE work_id='w' AND dimension='PURCHASE'",[],|r|r.get::<_,i64>(0)).unwrap(),8);
        assert_eq!(b.connection.query_row("SELECT count(*) FROM attempts",[],|r|r.get::<_,i64>(0)).unwrap(),1);
        assert_eq!(b.connection.query_row("SELECT count(*) FROM outbox WHERE destination='EGRESS' AND json_extract(CAST(body AS TEXT),'$.attempt_id')='mode-attempt'",[],|r|r.get::<_,i64>(0)).unwrap(),1);
    }
    #[test]
    fn replaying_t1_with_legacy_mode_cannot_rewrite_the_original_psp_fact() {
        let (_directory,mut b,c,reserve,_)=marked_action();let mut legacy:Value=serde_json::from_slice(&reserve).unwrap();
        legacy["payload"]["admissionMode"]="WORK_CAS".into();let before=journal(&b.connection);
        assert_eq!(b.submit(&rewrite(legacy),&c,None).unwrap()["error"]["code"],"IDEMPOTENCY_CONFLICT");assert_eq!(journal(&b.connection),before);
        let raw:Vec<u8>=b.connection.query_row("SELECT body FROM facts WHERE event_index=0 AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='ReserveAction' AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED'",[],|r|r.get(0)).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&raw).unwrap()["command"]["payload"]["admissionMode"],"PSP_READSET");
    }
    #[test]
    fn foreign_t2_caller_keeps_native_denial_without_disclosing_the_mode() {
        let (_directory,mut b,mut c,_,attempt)=marked_action();c.principal="foreign".into();c.logical_client="foreign-client".into();
        let reply=b.submit(&attempt,&c,None).unwrap();assert_eq!(reply["error"]["code"],"DENIED");
        assert_eq!(b.connection.query_row("SELECT count(*) FROM attempts",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    }
    #[test]
    fn signed_stale_work_t2_never_creates_an_attempt_or_second_reservation() {
        let (_directory,mut b,c,_,attempt)=marked_action();let mut stale:Value=serde_json::from_slice(&attempt).unwrap();
        stale["expectedVersions"]["work"]["revision"]="1".into();let command=rewrite(stale);let (r,raw)=prepared(&b,&c,&command);
        assert_eq!(action_execute(&mut b,&c,&command,&r,&raw).unwrap()["error"]["code"],"VERSION_CONFLICT");
        assert_eq!(b.connection.query_row("SELECT count(*) FROM attempts",[],|r|r.get::<_,i64>(0)).unwrap(),0);
        assert_eq!(b.connection.query_row("SELECT outstanding FROM allocations WHERE work_id='w' AND dimension='PURCHASE'",[],|r|r.get::<_,i64>(0)).unwrap(),8);
    }
    #[test]
    fn replay_cannot_transfer_a_psp_receipt_to_another_subject_with_the_same_logical_client() {
        let (_directory,mut b,mut c,_,attempt)=marked_action();let (r,raw)=prepared(&b,&c,&attempt);
        assert_eq!(action_execute(&mut b,&c,&attempt,&r,&raw).unwrap()["status"],"COMMITTED");let before=journal(&b.connection);
        c.principal="replacement-subject".into();let reply=b.submit(&attempt,&c,None);
        assert!(reply.is_err(),"PSP_REPLAY_SUBJECT_BYPASS: {reply:?}");assert_eq!(reply.unwrap_err(),"NOT_VISIBLE");assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn request_read_cannot_transfer_a_psp_receipt_to_another_subject_with_the_same_logical_client() {
        let (_directory,mut b,mut c,_,attempt)=marked_action();let (r,raw)=prepared(&b,&c,&attempt);
        assert_eq!(action_execute(&mut b,&c,&attempt,&r,&raw).unwrap()["status"],"COMMITTED");
        c.principal="replacement-subject".into();let reply=b.workbench_command_record(&c,"mode-cas");
        assert!(reply.is_err(),"PSP_REPLAY_SUBJECT_BYPASS: {reply:?}");assert_eq!(reply.unwrap_err(),"NOT_VISIBLE");
    }
    #[test]
    fn preparing_actual_configuration_advances_b_head_once_without_business_changes() {
        let (directory,mut b,mut c)=fixture();c.permissions.insert("psp.prepare".into());
        let path=directory.path().join("actual-host.json");std::fs::write(&path,br#"{"tenant":"t","domain":"d","credentials":[]}"#).unwrap();
        let configuration=crate::psp_host_config::ConfigurationRead::open(&path).unwrap();let old=crate::psp_ledger_stamp::snapshot(&b.connection).unwrap();
        let original=journal(&b.connection);let first=b.psp_prepare_configuration(&c,&configuration).unwrap();
        let current=crate::psp_ledger_stamp::snapshot(&b.connection).unwrap();assert!(current.revision>old.revision);
        assert_eq!(b.psp_prepare_configuration(&c,&configuration).unwrap(),first);assert_eq!(crate::psp_ledger_stamp::snapshot(&b.connection).unwrap(),current);
        let observed:String=b.connection.query_row("SELECT digest FROM psp_host_config_heads WHERE tenant_id='t' AND domain_id='d'",[],|r|r.get(0)).unwrap();
        assert_eq!(observed,configuration.digest());
        let after=journal(&b.connection);
        for table in ["work_items","allocations","command_inbox","command_results","facts"] {assert_eq!(original["tables"][table],after["tables"][table],"{table}");}
    }
    #[test]
    fn preparing_configuration_requires_its_own_native_permission() {
        let (directory,mut b,c)=fixture();let path=directory.path().join("actual-host.json");
        std::fs::write(&path,br#"{"tenant":"t","domain":"d","credentials":[]}"#).unwrap();
        let configuration=crate::psp_host_config::ConfigurationRead::open(&path).unwrap();let before=journal(&b.connection);
        assert_eq!(b.psp_prepare_configuration(&c,&configuration).unwrap_err(),"DENIED");assert_eq!(journal(&b.connection),before);
    }
    fn configured_execute(b:&mut Store,c:&VerifiedContext,command:&[u8],r:&Registration,raw:&[u8],configuration:&crate::psp_host_config::ConfigurationRead)->Result<Value> {
        let c=support::with_approval(c.clone(),command,"narrowGrantRef");
        b.submit_assured(command,&c,None,&Assurance{envelope:raw,registration:Some(r),lower:&c.now,upper:&c.now,configuration:Some(configuration),scope:AdmissionScope::Additional})
    }
    #[test]
    fn host_submission_requires_a_prepared_b_configuration_head() {
        let (directory,mut b,c)=fixture();let path=directory.path().join("host.json");
        std::fs::write(&path,br#"{"tenant":"t","domain":"d","credentials":[]}"#).unwrap();
        let configuration=crate::psp_host_config::ConfigurationRead::open(&path).unwrap();let command=command();let (r,raw)=prepared(&b,&c,&command);let before=journal(&b.connection);
        let reply=configured_execute(&mut b,&c,&command,&r,&raw,&configuration);
        assert!(reply.is_err(),"PSP_CONFIGURATION_HEAD_BYPASS: {reply:?}");assert_eq!(reply.unwrap_err(),"PSP_HOST_CONFIGURATION_NOT_PREPARED");assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn rotated_configuration_refuses_the_old_readset_before_any_admission_write() {
        let (directory,mut b,mut c)=fixture();c.permissions.insert("psp.prepare".into());let path=directory.path().join("host.json");
        std::fs::write(&path,br#"{"tenant":"t","domain":"d","credentials":[],"send_horizon_seconds":1}"#).unwrap();
        let configuration=crate::psp_host_config::ConfigurationRead::open(&path).unwrap();b.psp_prepare_configuration(&c,&configuration).unwrap();
        let command=command();let (r,raw)=prepared(&b,&c,&command);drop(configuration);
        std::fs::write(&path,br#"{"tenant":"t","domain":"d","credentials":[],"send_horizon_seconds":10}"#).unwrap();
        let current=crate::psp_host_config::ConfigurationRead::open(&path).unwrap();let before=journal(&b.connection);
        let reply=configured_execute(&mut b,&c,&command,&r,&raw,&current);
        assert!(reply.is_err(),"PSP_CONFIGURATION_HEAD_BYPASS: {reply:?}");assert_eq!(reply.unwrap_err(),"PSP_HOST_CONFIGURATION_CHANGED");assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn prepared_current_configuration_allows_one_actual_native_commit() {
        let (directory,mut b,mut c)=fixture();c.permissions.insert("psp.prepare".into());let path=directory.path().join("host.json");
        std::fs::write(&path,br#"{"tenant":"t","domain":"d","credentials":[]}"#).unwrap();let configuration=crate::psp_host_config::ConfigurationRead::open(&path).unwrap();
        b.psp_prepare_configuration(&c,&configuration).unwrap();let command=command();let (r,raw)=prepared(&b,&c,&command);
        assert_eq!(configured_execute(&mut b,&c,&command,&r,&raw,&configuration).unwrap()["status"],"COMMITTED");
        assert_eq!(b.connection.query_row("SELECT revision FROM psp_host_config_heads",[],|r|r.get::<_,i64>(0)).unwrap(),1);
    }
    #[test]
    fn foreign_configuration_namespace_never_creates_a_head_or_event() {
        let (directory,mut b,mut c)=fixture();c.permissions.insert("psp.prepare".into());let path=directory.path().join("host.json");
        std::fs::write(&path,br#"{"tenant":"foreign","domain":"d","credentials":[]}"#).unwrap();let configuration=crate::psp_host_config::ConfigurationRead::open(&path).unwrap();
        let before=journal(&b.connection);assert_eq!(b.psp_prepare_configuration(&c,&configuration).unwrap_err(),"PSP_HOST_CONFIGURATION_SCOPE");assert_eq!(journal(&b.connection),before);
    }
    const HOST_TOKEN:&str="controlled-native-host-token-not-a-production-credential";
    fn signed_host_scope(raw:&[u8],scope:&Value)->Vec<u8> {
        let mut statement:Value=serde_json::from_slice::<Value>(raw).unwrap()["statement"].clone();statement["coverageScope"]=scope.clone();
        let mut message=b"agentos-psp-intake-decision/1\0".to_vec();message.extend(canonical(&statement).unwrap());
        let signature=SigningKey::from_bytes(&[22;32]).sign(&message).to_bytes().iter().map(|b|format!("{b:02x}")).collect::<String>();
        canonical(&json!({"statement":statement,"signature":signature})).unwrap()
    }
    fn host_prepared(b:&Store,c:&VerifiedContext,command:&[u8])->(Registration,Vec<u8>) {
        let (mut r,raw)=prepared(b,c,command);r.coverage_scope["environment"]="TEST_INSTALLATION".into();
        r.coverage_scope["features"]=json!(["LOCAL_DEV_BOUNDED"]);
        r.coverage_scope["configurationDigest"]=json!(format!("sha256:{}","a".repeat(64)));
        r.coverage_scope["direction"]="LOCAL".into();r.coverage_scope["endpointRefs"]=json!(["private-stdio"]);
        r.coverage_scope["operations"]=json!(["ReserveAction","AdmitAttempt"]);
        r.coverage_scope["resourceRefs"]=json!(["synthetic-account"]);r.coverage_scope["purposes"]=json!(["synthetic-purchase-analysis"]);
        r.operation_contract["ref"]="synthetic.purchase.submit.1".into();
        let mut statement:Value=serde_json::from_slice::<Value>(&raw).unwrap()["statement"].clone();statement["coverageScope"]=r.coverage_scope.clone();
        statement["operationContract"]=r.operation_contract.clone();
        let mut message=b"agentos-psp-intake-decision/1\0".to_vec();message.extend(canonical(&statement).unwrap());
        let signature=SigningKey::from_bytes(&[22;32]).sign(&message).to_bytes().iter().map(|b|format!("{b:02x}")).collect::<String>();
        (r,canonical(&json!({"statement":statement,"signature":signature})).unwrap())
    }
    fn host_configuration(directory:&tempfile::TempDir,b:&Store,c:&VerifiedContext,command:&[u8])->std::path::PathBuf {
        let (r,_)=host_prepared(b,c,command);let mut permissions=c.permissions.clone();permissions.insert("psp.prepare".into());
        let mut verifiers=serde_json::Map::new();verifiers.insert(r.verifier_ref.clone(),serde_json::to_value(&r).unwrap());
        let configuration=json!({"tenant":c.tenant,"domain":c.domain,"send_horizon_seconds":10,"psp_profile":"LOCAL_DEV_BOUNDED","psp_verifiers":verifiers,
            "credentials":[{"token_hash":hash_bytes(HOST_TOKEN.as_bytes()),"principal":c.principal,"logical_client":c.logical_client,"audience":"agentos-local-host/1",
                "not_after":"2026-10-30T00:00:00.000Z","permissions":permissions,
                "methods":["domain","psp-prepare","psp-readset","psp-submit","psp-original","psp-action-basis"],"witnesses":["approvals","environment","mappings"]}]});
        let path=directory.path().join("host-private.json");std::fs::write(&path,canonical(&configuration).unwrap()).unwrap();path
    }
    fn host_call(b:&mut Store,path:&Path,c:&VerifiedContext,method:&str,args:Value)->Result<Value> {
        let mut request=json!({"token":HOST_TOKEN,"method":method,"args":args});
        if method=="psp-submit" {request["witnesses"]=json!({"approvals":c.approved_payloads,"mappings":c.mapped_requests});}
        crate::host::handle_at(b,path,&request,c.now.clone())
    }
    fn head_configuration(directory:&tempfile::TempDir,b:&Store,c:&VerifiedContext,reserve:&[u8])->std::path::PathBuf {
        let path=host_configuration(directory,b,c,reserve);let mut value:Value=serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        value["credentials"][0]["permissions"].as_array_mut().unwrap().push("psp.head.advance".into());
        value["credentials"][0]["methods"].as_array_mut().unwrap().push("psp-publish-head".into());
        value["psp_head_publishers"]=json!({"authority:A":{"principal":c.principal,"logical_client":c.logical_client,"epoch":"e1"}});
        std::fs::write(&path,canonical(&value).unwrap()).unwrap();path
    }
    fn head_args(expected:Value,head:Value)->Value {
        json!({"authorityRef":"authority:A","expectedHead":expected,"head":head,"originalDigest":format!("sha256:{}","a".repeat(64))})
    }
    fn legacy_host_migration()->(tempfile::TempDir,Store,VerifiedContext,std::path::PathBuf) {
        let directory=tempfile::tempdir().unwrap();let db=directory.path().join("b.db");let mut b=Store::open(&db).unwrap();
        b.bootstrap_hetero_development("t","d",&directory.path().join("pre-hetero.db")).unwrap();
        assert_eq!(support::grant(&mut b,"original-grant","original-root","0")["status"],"COMMITTED");
        assert_eq!(support::accept(&mut b,"original-accept","original-work","original-root")["status"],"COMMITTED");
        drop(b);let b=Store::open(&db).unwrap();let mut c=support::context(&b);c.permissions.insert("psp.migrate".into());
        let cfg=json!({"tenant":"t","domain":"d","psp_profile":"LOCAL_DEV_BOUNDED","credentials":[{
            "token_hash":hash_bytes(HOST_TOKEN.as_bytes()),"principal":c.principal,"logical_client":c.logical_client,"audience":"agentos-local-host/1",
            "not_after":"2026-10-30T00:00:00Z","permissions":c.permissions,"methods":["domain","psp-migrate"],"witnesses":[]}]});
        let path=directory.path().join("host.json");std::fs::write(&path,canonical(&cfg).unwrap()).unwrap();(directory,b,c,path)
    }
    #[test]
    fn actual_host_migrates_nonempty_legacy_authority_with_original_backup_and_receipts() {
        let (directory,mut b,c,path)=legacy_host_migration();let original=b.command_record(&c,"original-accept").unwrap();
        let work=b.connection.query_row("SELECT body FROM work_contracts",[],|r|r.get::<_,Vec<u8>>(0)).unwrap();
        let result=host_call(&mut b,&path,&c,"psp-migrate",json!({})).unwrap();assert_eq!(result["installed"],true);
        assert_eq!(b.command_record(&c,"original-accept").unwrap(),original);
        assert_eq!(b.connection.query_row("SELECT body FROM work_contracts",[],|r|r.get::<_,Vec<u8>>(0)).unwrap(),work);
        let backup=directory.path().join("b.pre-psp.db");let saved=std::fs::read(&backup).unwrap();let before=journal(&b.connection);
        assert_eq!(host_call(&mut b,&path,&c,"psp-migrate",json!({})).unwrap()["previouslyInstalled"],true);
        assert_eq!(std::fs::read(&backup).unwrap(),saved);assert_eq!(journal(&b.connection),before);
        assert_eq!(b.domain_snapshot(&c).unwrap()["mode"],"RECOVERY_ONLY");
    }
    #[test]
    fn actual_host_migration_requires_its_own_native_permission() {
        let (_directory,mut b,c,path)=legacy_host_migration();let mut value:Value=serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        value["credentials"][0]["permissions"].as_array_mut().unwrap().retain(|v|v!="psp.migrate");std::fs::write(&path,canonical(&value).unwrap()).unwrap();
        let before=journal(&b.connection);let result=host_call(&mut b,&path,&c,"psp-migrate",json!({}));
        assert_eq!(result.unwrap_err(),"DENIED");assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn actual_host_migration_never_changes_a_serving_legacy_authority() {
        let (directory,mut b,c,path)=legacy_host_migration();b.connection.execute("UPDATE domain_state SET mode='SERVING'",[]).unwrap();let before=journal(&b.connection);
        assert_eq!(host_call(&mut b,&path,&c,"psp-migrate",json!({})).unwrap_err(),"MAINTENANCE_REQUIRED");
        assert_eq!(journal(&b.connection),before);assert!(!directory.path().join("b.pre-psp.db").exists());
    }
    #[test]
    fn actual_host_migration_never_overwrites_an_existing_backup() {
        let (directory,mut b,c,path)=legacy_host_migration();let backup=directory.path().join("b.pre-psp.db");std::fs::write(&backup,b"original backup").unwrap();let before=journal(&b.connection);
        let error=host_call(&mut b,&path,&c,"psp-migrate",json!({})).unwrap_err();assert_eq!(error,"PSP_MIGRATION_BACKUP_EXISTS");
        assert_eq!(journal(&b.connection),before);assert_eq!(std::fs::read(&backup).unwrap(),b"original backup");
    }
    #[test]
    fn actual_host_publisher_advances_the_b_head_once_and_replay_is_read_only() {
        let (directory,mut b,c,reserve,_)=action_fixture();let path=head_configuration(&directory,&b,&c,&reserve);
        let before=host_call(&mut b,&path,&c,"psp-prepare",json!({})).unwrap();
        let args=head_args(json!({"epoch":"e1","watermark":"1"}),json!({"epoch":"e1","watermark":"2"}));
        let current=host_call(&mut b,&path,&c,"psp-publish-head",args).unwrap();
        assert_eq!(current["authorityHeads"]["authority:A"],json!({"epoch":"e1","watermark":"2"}));
        assert_ne!(current["decisionReadSet"],before["decisionReadSet"]);let journal_before=journal(&b.connection);
        let args=head_args(json!({"epoch":"e1","watermark":"2"}),json!({"epoch":"e1","watermark":"2"}));
        assert_eq!(host_call(&mut b,&path,&c,"psp-publish-head",args).unwrap(),current);assert_eq!(journal(&b.connection),journal_before);
    }
    #[test]
    fn actual_host_publisher_requires_both_native_permission_and_registered_identity() {
        for missing_permission in [true,false] {
            let (directory,mut b,c,reserve,_)=action_fixture();let path=head_configuration(&directory,&b,&c,&reserve);
            let mut value:Value=serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            if missing_permission {value["credentials"][0]["permissions"].as_array_mut().unwrap().retain(|v|v!="psp.head.advance");}
            else {value["psp_head_publishers"]["authority:A"]["principal"]="another-publisher".into();}
            std::fs::write(&path,canonical(&value).unwrap()).unwrap();host_call(&mut b,&path,&c,"psp-prepare",json!({})).unwrap();let before=journal(&b.connection);
            let result=host_call(&mut b,&path,&c,"psp-publish-head",head_args(json!({"epoch":"e1","watermark":"1"}),json!({"epoch":"e1","watermark":"2"})));
            assert_eq!(result.unwrap_err(),if missing_permission {"DENIED"}else{"PSP_HEAD_PUBLISHER_MISMATCH"});assert_eq!(journal(&b.connection),before);
        }
    }
    #[test]
    fn actual_host_publisher_cannot_overwrite_a_changed_expected_head() {
        let (directory,mut b,c,reserve,_)=action_fixture();let path=head_configuration(&directory,&b,&c,&reserve);
        host_call(&mut b,&path,&c,"psp-prepare",json!({})).unwrap();let before=journal(&b.connection);
        let result=host_call(&mut b,&path,&c,"psp-publish-head",head_args(json!({"epoch":"e1","watermark":"0"}),json!({"epoch":"e1","watermark":"2"})));
        assert_eq!(result.unwrap_err(),"PSP_AUTHORITY_HEAD_CHANGED");assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn actual_host_publisher_never_regresses_or_resets_the_registered_epoch() {
        for head in [json!({"epoch":"e1","watermark":"0"}),json!({"epoch":"e2","watermark":"2"}),
            json!({"epoch":"e1","watermark":"02"}),json!({"epoch":"e1","watermark":"-1"})] {
            let (directory,mut b,c,reserve,_)=action_fixture();let path=head_configuration(&directory,&b,&c,&reserve);
            host_call(&mut b,&path,&c,"psp-prepare",json!({})).unwrap();let before=journal(&b.connection);
            let result=host_call(&mut b,&path,&c,"psp-publish-head",head_args(json!({"epoch":"e1","watermark":"1"}),head));
            assert_eq!(result.unwrap_err(),"PSP_AUTHORITY_HEAD_INVALID");assert_eq!(journal(&b.connection),before);
        }
    }
    fn rejects_unrelated_native_coverage(field:&str) {
        for second in [false,true] {
        let (directory,mut b,c,reserve,attempt)=if second {marked_action()}else{action_fixture()};let command=if second {&attempt}else{&reserve};
        let path=host_configuration(&directory,&b,&c,command);
        let mut config:Value=serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let root=&mut config["psp_verifiers"]["owned-test-verifier"];
        if field=="contract" {root["operation_contract"]["ref"]="unrelated.contract.1".into();}
        else {root["coverage_scope"][field]=json!(["unrelated-scope"]);}
        let registration=root.clone();std::fs::write(&path,canonical(&config).unwrap()).unwrap();host_call(&mut b,&path,&c,"psp-prepare",json!({})).unwrap();
        let (_,raw)=host_prepared(&b,&c,command);let mut statement=serde_json::from_slice::<Value>(&raw).unwrap()["statement"].clone();
        statement["coverageScope"]=registration["coverage_scope"].clone();statement["operationContract"]=registration["operation_contract"].clone();
        let mut message=b"agentos-psp-intake-decision/1\0".to_vec();message.extend(canonical(&statement).unwrap());
        let signature=SigningKey::from_bytes(&[22;32]).sign(&message).to_bytes().iter().map(|b|format!("{b:02x}")).collect::<String>();
        let before=journal(&b.connection);let result=host_call(&mut b,&path,&c,"psp-submit",json!({"command":serde_json::from_slice::<Value>(command).unwrap(),
            "verifierRef":"owned-test-verifier","decision":{"statement":statement,"signature":signature}}));
        assert!(matches!(result,Err(ref error) if error=="PSP_NATIVE_COVERAGE"),"PSP_NATIVE_COVERAGE required: {result:?}");assert_eq!(journal(&b.connection),before);
        }
    }
    #[test] fn actual_host_signed_operation_scope_must_cover_the_native_operation() {rejects_unrelated_native_coverage("operations");}
    #[test] fn actual_host_signed_resource_scope_must_cover_the_original_source_account() {rejects_unrelated_native_coverage("resourceRefs");}
    #[test] fn actual_host_signed_purpose_scope_must_cover_the_original_work_purpose() {rejects_unrelated_native_coverage("purposes");}
    #[test] fn actual_host_signed_contract_must_match_the_original_action_contract() {rejects_unrelated_native_coverage("contract");}
    #[test]
    fn actual_host_authenticates_prepare_and_readset_against_its_configuration() {
        let (directory,mut b,c,reserve,_)=action_fixture();let path=host_configuration(&directory,&b,&c,&reserve);
        let first=host_call(&mut b,&path,&c,"psp-prepare",json!({})).unwrap();
        assert_eq!(host_call(&mut b,&path,&c,"psp-readset",json!({})).unwrap(),first);
        assert_eq!(b.connection.query_row("SELECT revision FROM psp_host_config_heads",[],|r|r.get::<_,i64>(0)).unwrap(),1);
    }
    #[test]
    fn original_psp_record_exposes_immutable_fact_time_sequence_and_assurance() {
        let (_directory,b,c,_,_)=marked_action();let record=b.psp_original_record(&c,"reserve").unwrap().unwrap();
        assert_eq!(record["admittedAt"],c.now,"PSP_ORIGINAL_METADATA_REQUIRED");
        assert!(record["commitSeq"].as_str().is_some(),"PSP_ORIGINAL_METADATA_REQUIRED");
        assert_eq!(record["assurance"]["verifierRef"],"owned-test-verifier","PSP_ORIGINAL_METADATA_REQUIRED");
    }
    #[test]
    fn legacy_original_is_explicitly_unassured_without_invented_psp_metadata() {
        let (_directory,mut b,c,reserve,_)=action_fixture();let mut command:Value=serde_json::from_slice(&reserve).unwrap();
        command["payload"]["admissionMode"]="WORK_CAS".into();assert_eq!(b.submit(&rewrite(command),&c,None).unwrap()["status"],"COMMITTED");
        let record=b.psp_original_record(&c,"reserve").unwrap().unwrap();
        assert!(record.as_object().unwrap().contains_key("assurance"),"PSP_ORIGINAL_METADATA_REQUIRED");assert!(record["assurance"].is_null());
    }
    #[test]
    fn actual_host_action_basis_reads_original_spec_and_current_versions_without_writes() {
        let (directory,mut b,c,reserve,_)=marked_action();let path=host_configuration(&directory,&b,&c,&reserve);
        host_call(&mut b,&path,&c,"psp-prepare",json!({})).unwrap();let before=journal(&b.connection);
        let basis=host_call(&mut b,&path,&c,"psp-action-basis",json!({"action":"a"})).unwrap();
        assert_eq!(basis["spec"]["sourceAccountRef"],support::r("synthetic-account"));
        assert_eq!(basis["admissionMode"],"PSP_READSET");assert_eq!(basis["workRevision"],"2");assert_eq!(basis["bindingRevision"],"2");
        assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn action_basis_hides_known_and_unknown_actions_from_an_unqualified_work_principal() {
        let (directory,mut b,mut c,reserve,_)=marked_action();c.principal="another-owner".into();let path=host_configuration(&directory,&b,&c,&reserve);
        host_call(&mut b,&path,&c,"psp-prepare",json!({})).unwrap();let lease=crate::psp_host_config::ConfigurationRead::open(&path).unwrap();let before=journal(&b.connection);
        for action in ["a","absent"] {assert_eq!(b.psp_action_basis(&c,&lease,action).unwrap_err(),"NOT_VISIBLE");}
        assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn actual_host_registration_cannot_promote_model_or_production_scope() {
        for environment in ["MODEL_ONLY","PRODUCTION","LOCAL_DEV_BOUNDED"] {
            let (directory,mut b,c,reserve,_)=action_fixture();let path=host_configuration(&directory,&b,&c,&reserve);
            let mut configuration:Value=serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            configuration["psp_verifiers"]["owned-test-verifier"]["coverage_scope"]["environment"]=environment.into();
            std::fs::write(&path,canonical(&configuration).unwrap()).unwrap();host_call(&mut b,&path,&c,"psp-prepare",json!({})).unwrap();
            let (r,raw)=host_prepared(&b,&c,&reserve);let raw=signed_host_scope(&raw,&configuration["psp_verifiers"]["owned-test-verifier"]["coverage_scope"]);let before=journal(&b.connection);
            let reply=host_call(&mut b,&path,&c,"psp-submit",json!({"command":serde_json::from_slice::<Value>(&reserve).unwrap(),"verifierRef":r.verifier_ref,"decision":serde_json::from_slice::<Value>(&raw).unwrap()}));
            assert!(reply.is_err(),"UNSUPPORTED_HOST_SCOPE_COMMITTED: {reply:?}");
            assert_eq!(journal(&b.connection),before);
        }
    }
    #[test]
    fn actual_host_test_installation_requires_explicit_development_boundary() {
        let (directory,mut b,c,reserve,_)=action_fixture();let path=host_configuration(&directory,&b,&c,&reserve);
        let mut configuration:Value=serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        configuration["psp_verifiers"]["owned-test-verifier"]["coverage_scope"]["features"]=json!([]);
        std::fs::write(&path,canonical(&configuration).unwrap()).unwrap();host_call(&mut b,&path,&c,"psp-prepare",json!({})).unwrap();
        let (r,raw)=host_prepared(&b,&c,&reserve);let raw=signed_host_scope(&raw,&configuration["psp_verifiers"]["owned-test-verifier"]["coverage_scope"]);let before=journal(&b.connection);
        assert!(host_call(&mut b,&path,&c,"psp-submit",json!({"command":serde_json::from_slice::<Value>(&reserve).unwrap(),"verifierRef":r.verifier_ref,"decision":serde_json::from_slice::<Value>(&raw).unwrap()})).is_err());
        assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn actual_host_t1_t2_and_historical_replay_keep_original_identity_and_hold() {
        let (directory,mut b,mut c,reserve,attempt)=action_fixture();let path=host_configuration(&directory,&b,&c,&reserve);
        host_call(&mut b,&path,&c,"psp-prepare",json!({})).unwrap();
        for command in [&reserve,&attempt] {
            let (r,raw)=host_prepared(&b,&c,command);
            let reply=host_call(&mut b,&path,&c,"psp-submit",json!({"command":serde_json::from_slice::<Value>(command).unwrap(),"verifierRef":r.verifier_ref,"decision":serde_json::from_slice::<Value>(&raw).unwrap()})).unwrap();
            assert_eq!(reply["status"],"COMMITTED","{reply}");
        }
        let original=b.psp_original_record(&c,"mode-cas").unwrap().unwrap()["result"].clone();
        let mut configuration:Value=serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();configuration["psp_verifiers"]=json!({});configuration["psp_profile"]=Value::Null;
        std::fs::write(&path,canonical(&configuration).unwrap()).unwrap();c.now="2026-10-29T00:00:02.000Z".into();
        assert_eq!(host_call(&mut b,&path,&c,"psp-original",json!({"request":"mode-cas"})).unwrap()["result"],original);
        assert_eq!(host_call(&mut b,&path,&c,"psp-submit",json!({"command":serde_json::from_slice::<Value>(&attempt).unwrap(),"verifierRef":"removed","decision":Value::Null})).unwrap(),original);
        assert_eq!(b.connection.query_row("SELECT count(*) FROM attempts",[],|r|r.get::<_,i64>(0)).unwrap(),1);
        assert_eq!(b.connection.query_row("SELECT outstanding FROM allocations WHERE work_id='w' AND dimension='PURCHASE'",[],|r|r.get::<_,i64>(0)).unwrap(),8);
    }
    #[test]
    fn actual_host_original_read_uses_original_b_subject_without_a_new_decision() {
        let (directory,mut b,c,reserve,attempt)=marked_action();let (r,raw)=prepared(&b,&c,&attempt);
        let first=action_execute(&mut b,&c,&attempt,&r,&raw).unwrap();let path=host_configuration(&directory,&b,&c,&reserve);
        assert_eq!(host_call(&mut b,&path,&c,"psp-original",json!({"request":"mode-cas"})).unwrap()["result"],first);
    }
    #[test]
    fn actual_host_wrong_bearer_is_denied_before_any_b_write() {
        let (directory,mut b,c,reserve,_)=action_fixture();let path=host_configuration(&directory,&b,&c,&reserve);let before=journal(&b.connection);
        let reply=crate::host::handle_at(&mut b,&path,&json!({"token":"wrong-token","method":"psp-prepare","args":{}}),c.now);
        assert_eq!(reply.unwrap_err(),"UNAUTHENTICATED");assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn actual_host_rejects_request_supplied_identity_context() {
        let (directory,mut b,c,reserve,_)=action_fixture();let path=host_configuration(&directory,&b,&c,&reserve);let before=journal(&b.connection);
        let reply=crate::host::handle_at(&mut b,&path,&json!({"token":HOST_TOKEN,"method":"psp-prepare","args":{},"client":{"subjectRef":"owner"}}),c.now);
        assert_eq!(reply.unwrap_err(),"INVALID_HOST_REQUEST");assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn fresh_psp_development_birth_creates_no_work_action_or_attempt() {
        let directory=tempfile::tempdir().unwrap();let mut b=Store::open(&directory.path().join("b.db")).unwrap();
        b.bootstrap_psp_development("t","d",&directory.path().join("pre-psp.db")).unwrap();
        assert!(crate::psp_storage::verify(&b.connection).unwrap());let c=support::context(&b);
        assert_eq!(b.domain_snapshot(&c).unwrap()["mode"],"SERVING");assert_eq!(b.generation("t","d").unwrap(),1);
        for table in ["work_items","actions","attempts","command_results"] {
            assert_eq!(b.connection.query_row(&format!("SELECT count(*) FROM {table}"),[],|r|r.get::<_,i64>(0)).unwrap(),0);
        }
        assert_eq!(b.connection.query_row("SELECT approved FROM resource_scopes WHERE scope_id='purchase-scope'",[],|r|r.get::<_,i64>(0)).unwrap(),100);
    }
    #[test]
    fn psp_development_birth_never_reinitializes_existing_work_or_budget() {
        let (directory,mut b,_c)=fixture();let before=journal(&b.connection);let backup=directory.path().join("must-not-create.db");
        assert_eq!(b.bootstrap_psp_development("t","d",&backup).unwrap_err(),"DEVELOPMENT_PROFILE_REQUIRES_FRESH_AUTHORITY");
        assert_eq!(journal(&b.connection),before);assert!(!backup.exists());
    }
    #[test]
    fn psp_requalification_snapshot_is_stable_across_its_own_proof_counter_advance() {
        let (_directory,b,c)=fixture();let before=crate::requalification::snapshot(&b.connection).unwrap();
        let stamp=crate::psp_ledger_stamp::snapshot(&b.connection).unwrap();
        b.connection.execute("INSERT INTO requalification_proofs VALUES(?1,?2,'self-counter',?3,?4,?5,?6,?6,0)",
            rusqlite::params![c.tenant,c.domain,c.writer_generation,c.now,"a".repeat(64),b"{}".as_slice()]).unwrap();
        assert!(crate::psp_ledger_stamp::snapshot(&b.connection).unwrap().revision>stamp.revision);
        assert_eq!(crate::requalification::snapshot(&b.connection).unwrap(),before,"PSP_C_COUNTER_SELF_INVALIDATION");
    }
    #[test]
    fn psp_requalification_snapshot_still_tracks_authority_and_configuration_changes() {
        let (_directory,b,c)=fixture();let before=crate::requalification::snapshot(&b.connection).unwrap();
        b.connection.execute("UPDATE psp_authority_heads SET watermark='2',body=?1 WHERE authority_ref='authority:A'",[canonical(&json!({"epoch":"e1","watermark":"2"})).unwrap()]).unwrap();
        let after_head=crate::requalification::snapshot(&b.connection).unwrap();assert_ne!(before,after_head);
        b.connection.execute("INSERT INTO psp_host_config_heads VALUES(?1,?2,1,?3)",rusqlite::params![c.tenant,c.domain,"b".repeat(64)]).unwrap();
        assert_ne!(crate::requalification::snapshot(&b.connection).unwrap(),after_head);
    }
    #[test]
    fn psp_requalification_snapshot_rejects_a_broken_counter_guard() {
        let (_directory,b,_c)=fixture();b.connection.execute_batch("DROP TRIGGER psp_ledger_guard_counter_update;").unwrap();
        let result=crate::requalification::snapshot(&b.connection);
        assert!(matches!(result,Err(ref error) if error=="PSP_LEDGER_GUARD_INCOMPLETE"),"PSP_C_COUNTER_GUARD_NOT_CHECKED:{result:?}");
    }

    fn close_configuration(directory:&tempfile::TempDir,b:&Store,c:&VerifiedContext,command:&[u8])->std::path::PathBuf {
        let path=host_configuration(directory,b,c,command);
        let mut document:Value=serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        document["credentials"][0]["methods"].as_array_mut().unwrap().push(json!("psp-close-expired-original"));
        document["credentials"][0]["permissions"].as_array_mut().unwrap().push(json!("psp.close-original"));
        // This new fixture remains authenticated after the pinned November
        // command deadline. The business packet and its deadline are unchanged.
        document["credentials"][0]["not_after"]="2026-12-31T00:00:00.000Z".into();
        std::fs::write(&path,canonical(&document).unwrap()).unwrap();path
    }
    #[test]
    fn psp_expired_original_t1_is_durable_rejection_without_action_or_hold() {
        let (directory,mut b,mut c,reserve,_)=action_fixture();let path=close_configuration(&directory,&b,&c,&reserve);
        c.now=serde_json::from_slice::<Value>(&reserve).unwrap()["deadline"].as_str().unwrap().into();
        let reply=host_call(&mut b,&path,&c,"psp-close-expired-original",json!({"command":serde_json::from_slice::<Value>(&reserve).unwrap()}));
        assert!(reply.is_ok(),"PSP_EXPIRED_ORIGINAL_NOT_CLOSED:{reply:?}");let reply=reply.unwrap();
        assert_eq!(reply["status"],"REJECTED");assert_eq!(reply["error"]["code"],"DEADLINE_EXCEEDED");
        assert_eq!(b.connection.query_row("SELECT count(*) FROM actions",[],|r|r.get::<_,i64>(0)).unwrap(),0);
        assert_eq!(b.connection.query_row("SELECT coalesce(sum(outstanding),0) FROM allocations",[],|r|r.get::<_,i64>(0)).unwrap(),0);
        let original=b.psp_original_record(&c,"reserve").unwrap().unwrap();assert_eq!(original["result"],reply);assert!(original["assurance"].is_null());
        assert_eq!(original["installationId"],b.installation_id);assert_eq!(original["expiredOriginalClose"]["version"],"PSP_EXPIRED_REJECTION/1");
        let before=journal(&b.connection);assert_eq!(b.submit(&reserve,&c,None).unwrap(),reply);assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn psp_expired_original_t2_keeps_original_action_and_no_attempt() {
        let (directory,mut b,mut c,reserve,attempt)=marked_action();let path=close_configuration(&directory,&b,&c,&reserve);
        c.now=serde_json::from_slice::<Value>(&attempt).unwrap()["deadline"].as_str().unwrap().into();
        let reply=host_call(&mut b,&path,&c,"psp-close-expired-original",json!({"command":serde_json::from_slice::<Value>(&attempt).unwrap()}));
        assert!(reply.is_ok(),"PSP_EXPIRED_ORIGINAL_NOT_CLOSED:{reply:?}");assert_eq!(reply.unwrap()["status"],"REJECTED");
        assert_eq!(b.connection.query_row("SELECT count(*) FROM actions",[],|r|r.get::<_,i64>(0)).unwrap(),1);
        assert_eq!(b.connection.query_row("SELECT count(*) FROM attempts",[],|r|r.get::<_,i64>(0)).unwrap(),0);
        assert_eq!(b.connection.query_row("SELECT outstanding FROM allocations WHERE work_id='w' AND dimension='PURCHASE'",[],|r|r.get::<_,i64>(0)).unwrap(),8);
    }
    #[test]
    fn psp_expired_original_returns_committed_before_current_window_or_root() {
        let (directory,mut b,mut c,reserve,attempt)=marked_action();let (r,raw)=prepared(&b,&c,&attempt);
        let first=action_execute(&mut b,&c,&attempt,&r,&raw).unwrap();let path=close_configuration(&directory,&b,&c,&reserve);
        let mut document:Value=serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();document["psp_verifiers"]=json!({});document["psp_profile"]=Value::Null;
        std::fs::write(&path,canonical(&document).unwrap()).unwrap();c.now=serde_json::from_slice::<Value>(&attempt).unwrap()["deadline"].as_str().unwrap().into();
        let before=journal(&b.connection);let reply=host_call(&mut b,&path,&c,"psp-close-expired-original",json!({"command":serde_json::from_slice::<Value>(&attempt).unwrap()}));
        assert!(reply.is_ok(),"PSP_EXPIRED_ORIGINAL_NOT_CLOSED:{reply:?}");assert_eq!(reply.unwrap(),first);assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn psp_expired_original_refuses_live_packet_without_any_write() {
        let (directory,mut b,c,reserve,_)=action_fixture();let path=close_configuration(&directory,&b,&c,&reserve);let before=journal(&b.connection);
        assert!(host_call(&mut b,&path,&c,"psp-close-expired-original",json!({"command":serde_json::from_slice::<Value>(&reserve).unwrap()})).is_err());
        assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn psp_expired_original_requires_explicit_private_permission_without_write() {
        let (directory,mut b,mut c,reserve,_)=action_fixture();let path=close_configuration(&directory,&b,&c,&reserve);
        let mut document:Value=serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();document["credentials"][0]["permissions"].as_array_mut().unwrap().retain(|p|p!="psp.close-original");
        std::fs::write(&path,canonical(&document).unwrap()).unwrap();c.now=serde_json::from_slice::<Value>(&reserve).unwrap()["deadline"].as_str().unwrap().into();let before=journal(&b.connection);
        assert_eq!(host_call(&mut b,&path,&c,"psp-close-expired-original",json!({"command":serde_json::from_slice::<Value>(&reserve).unwrap()})).unwrap_err(),"DENIED");
        assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn psp_expired_original_is_not_a_general_unsigned_submit_entry() {
        let (directory,mut b,mut c,reserve,_)=action_fixture();let path=close_configuration(&directory,&b,&c,&reserve);
        let mut command:Value=serde_json::from_slice(&reserve).unwrap();command["payload"]["admissionMode"]="WORK_CAS".into();let command:Value=serde_json::from_slice(&rewrite(command)).unwrap();
        c.now=command["deadline"].as_str().unwrap().into();let before=journal(&b.connection);
        assert_eq!(host_call(&mut b,&path,&c,"psp-close-expired-original",json!({"command":command})).unwrap_err(),"PSP_HOST_OPERATION_UNSUPPORTED");assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn psp_expired_original_refuses_clock_rollback_without_durable_tombstone() {
        let (directory,mut b,mut c,reserve,_)=action_fixture();let path=close_configuration(&directory,&b,&c,&reserve);c.now=serde_json::from_slice::<Value>(&reserve).unwrap()["deadline"].as_str().unwrap().into();
        b.connection.execute("UPDATE clock_observed SET watermark_utc='2026-12-01T00:00:00.000Z'",[]).unwrap();let before=journal(&b.connection);
        assert_eq!(host_call(&mut b,&path,&c,"psp-close-expired-original",json!({"command":serde_json::from_slice::<Value>(&reserve).unwrap()})).unwrap_err(),"TIME_UNTRUSTED");assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn psp_expired_original_tombstone_is_strictly_original_subject_visible() {
        let (directory,mut b,mut c,reserve,_)=action_fixture();let path=close_configuration(&directory,&b,&c,&reserve);c.now=serde_json::from_slice::<Value>(&reserve).unwrap()["deadline"].as_str().unwrap().into();let args=json!({"command":serde_json::from_slice::<Value>(&reserve).unwrap()});
        assert_eq!(host_call(&mut b,&path,&c,"psp-close-expired-original",args.clone()).unwrap()["status"],"REJECTED");
        let mut document:Value=serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();document["credentials"][0]["principal"]="different-subject".into();std::fs::write(&path,canonical(&document).unwrap()).unwrap();let before=journal(&b.connection);
        assert_eq!(host_call(&mut b,&path,&c,"psp-close-expired-original",args).unwrap_err(),"NOT_VISIBLE");assert_eq!(journal(&b.connection),before);
    }
    #[test]
    fn psp_expired_original_commit_reply_loss_has_one_original_unassured_rejection() {
        let (directory,mut b,mut c,reserve,_)=action_fixture();let path=close_configuration(&directory,&b,&c,&reserve);c.permissions.insert("psp.close-original".into());c.now=serde_json::from_slice::<Value>(&reserve).unwrap()["deadline"].as_str().unwrap().into();
        let configuration=crate::psp_host_config::ConfigurationRead::open(&path).unwrap();
        let input=Assurance{envelope:b"",registration:None,lower:&c.now,upper:&c.now,configuration:Some(&configuration),scope:AdmissionScope::ExpiredOriginalClose};
        assert_eq!(b.submit_assured(&reserve,&c,Some("after_commit"),&input).unwrap_err(),"INJECTED_AFTER_COMMIT");let original=b.psp_original_record(&c,"reserve").unwrap().unwrap();assert_eq!(original["result"]["status"],"REJECTED");assert!(original["assurance"].is_null());let before=journal(&b.connection);
        assert_eq!(b.submit_assured(&reserve,&c,None,&input).unwrap(),original["result"]);assert_eq!(journal(&b.connection),before);
        assert_eq!(b.connection.query_row("SELECT count(*) FROM actions",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    }

    fn resume_host_fixture()->(tempfile::TempDir,Store,VerifiedContext,std::path::PathBuf) {
        let (directory,b,c,path)=legacy_host_migration();
        let mut document:Value=serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        document["credentials"][0]["methods"].as_array_mut().unwrap().push(json!("psp-migrate-resume"));
        document["credentials"][0]["permissions"].as_array_mut().unwrap().push(json!("psp.migrate.resume"));
        std::fs::write(&path,canonical(&document).unwrap()).unwrap();(directory,b,c,path)
    }
    fn resume_originals(db:&rusqlite::Connection)->Value {
        let mut tables=journal(db)["tables"].clone();
        for name in ["hetero_schema","psp_storage_schema","psp_authority_heads","psp_decision_receipts","psp_ledger_revision","psp_host_config_heads"] {
            tables.as_object_mut().unwrap().remove(name);
        }tables
    }
    #[test]
    fn psp_resume_reuses_exact_before_commit_backup_without_overwrite_or_business_change() {
        let (directory,mut b,c,path)=resume_host_fixture();let backup=directory.path().join("b.pre-psp.db");
        assert_eq!(crate::psp_storage::migrate(&b.connection,&backup,Some("before_commit")).unwrap_err(),"INJECTED_BEFORE_COMMIT");
        let saved=std::fs::read(&backup).unwrap();let original=resume_originals(&b.connection);
        assert_eq!(host_call(&mut b,&path,&c,"psp-migrate",json!({})).unwrap_err(),"PSP_MIGRATION_BACKUP_EXISTS");
        let reply=host_call(&mut b,&path,&c,"psp-migrate-resume",json!({}));assert!(reply.is_ok(),"PSP_RESUME_NOT_IMPLEMENTED:{reply:?}");let reply=reply.unwrap();
        assert_eq!(reply["resumedExistingBackup"],true);assert_eq!(reply["previouslyInstalled"],false);assert!(crate::psp_storage::verify(&b.connection).unwrap());
        assert_eq!(resume_originals(&b.connection),original);assert_eq!(std::fs::read(&backup).unwrap(),saved);
        let before=journal(&b.connection);let replay=host_call(&mut b,&path,&c,"psp-migrate-resume",json!({})).unwrap();assert_eq!(replay["previouslyInstalled"],true);assert_eq!(replay["resumedExistingBackup"],false);
        assert_eq!(journal(&b.connection),before);assert_eq!(std::fs::read(&backup).unwrap(),saved);
    }
    #[test]
    fn psp_resume_accepts_only_explicit_monotonic_cold_writer_change() {
        let (directory,b,c,path)=resume_host_fixture();let backup=directory.path().join("b.pre-psp.db");
        assert!(crate::psp_storage::migrate(&b.connection,&backup,Some("before_commit")).is_err());let saved=std::fs::read(&backup).unwrap();let generation=c.writer_generation;drop(b);
        let mut b=Store::open(&directory.path().join("b.db")).unwrap();let next=support::context(&b);assert!(next.writer_generation>generation);let original=resume_originals(&b.connection);
        let reply=host_call(&mut b,&path,&next,"psp-migrate-resume",json!({}));assert!(reply.is_ok(),"PSP_RESUME_NOT_IMPLEMENTED:{reply:?}");assert_eq!(reply.unwrap()["installed"],true);
        assert_eq!(resume_originals(&b.connection),original);assert_eq!(std::fs::read(&backup).unwrap(),saved);assert_eq!(b.domain_snapshot(&next).unwrap()["mode"],"RECOVERY_ONLY");
    }
    #[test]
    fn psp_resume_requires_both_original_migrate_and_separate_resume_permission() {
        for permission in ["psp.migrate","psp.migrate.resume"] {
            let (directory,mut b,c,path)=resume_host_fixture();let backup=directory.path().join("b.pre-psp.db");assert!(crate::psp_storage::migrate(&b.connection,&backup,Some("before_commit")).is_err());
            let saved=std::fs::read(&backup).unwrap();let mut document:Value=serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();document["credentials"][0]["permissions"].as_array_mut().unwrap().retain(|p|p!=permission);std::fs::write(&path,canonical(&document).unwrap()).unwrap();let before=journal(&b.connection);
            let reply=host_call(&mut b,&path,&c,"psp-migrate-resume",json!({}));assert!(matches!(&reply,Err(error) if error=="DENIED"),"PSP_RESUME_NOT_IMPLEMENTED:{reply:?}");assert_eq!(journal(&b.connection),before);assert_eq!(std::fs::read(&backup).unwrap(),saved);
        }
    }
    #[test]
    fn psp_resume_rejects_wrong_installation_changed_original_and_source_hardlink() {
        for case in ["other-installation","changed-original","source-hardlink","forged-writer","revision-drift","clock-regression","hidden-original","forged-backup-writer","domain-projection-drift","other-projection-drift","foreign-domain-projection","domain-projection-component","source-domain-absence","forged-backup-domain-absence"] {
            let (directory,mut b,c,path)=resume_host_fixture();let db=directory.path().join("b.db");let backup=directory.path().join("b.pre-psp.db");
            if case=="other-installation" {
                let (_other_directory,other,_other_context,_other_path)=legacy_host_migration();other.connection.execute("VACUUM INTO ?1",[backup.to_str().unwrap()]).unwrap();
            } else if case=="changed-original" {
                assert!(crate::psp_storage::migrate(&b.connection,&backup,Some("before_commit")).is_err());
                assert_eq!(support::grant(&mut b,"later-rejected-original","later-root","0")["status"],"REJECTED");
            } else if case=="source-hardlink" {
                drop(b);std::fs::hard_link(&db,&backup).unwrap();b=Store::open(&db).unwrap();
            } else if case=="forged-backup-writer" || case=="forged-backup-domain-absence" {
                assert!(crate::psp_storage::migrate(&b.connection,&backup,Some("before_commit")).is_err());
                let forged=rusqlite::Connection::open(&backup).unwrap();
                forged.execute(if case=="forged-backup-writer" {"UPDATE native_writer_identity_v1 SET pid=pid+1"}else{"DELETE FROM command_version_changes WHERE kind='domain'"},[]).unwrap();drop(forged);
            } else {
                if case=="hidden-original" {b.connection.execute_batch("CREATE TABLE requalification_resume_original(v BLOB NOT NULL);INSERT INTO requalification_resume_original VALUES(x'01');").unwrap();}
                assert!(crate::psp_storage::migrate(&b.connection,&backup,Some("before_commit")).is_err());
                let mutation=match case {
                    "forged-writer"=>"UPDATE native_writer_identity_v1 SET pid=pid+1",
                    "revision-drift"=>"UPDATE domain_state SET revision=revision+1",
                    "clock-regression"=>"UPDATE clock_observed SET watermark_utc='1999-01-01T00:00:00.000Z'",
                    "domain-projection-drift"=>"UPDATE command_version_changes SET revision=revision+1 WHERE kind='domain'",
                    "other-projection-drift"=>"UPDATE command_version_changes SET revision=revision+1 WHERE kind<>'domain'",
                    "foreign-domain-projection"=>"INSERT INTO command_version_changes VALUES('t','foreign','domain','foreign','','',0)",
                    "domain-projection-component"=>"UPDATE command_version_changes SET component1='forged' WHERE kind='domain'",
                    "source-domain-absence"=>"DELETE FROM command_version_changes WHERE kind='domain'",
                    _=>"UPDATE requalification_resume_original SET v=x'02'",
                };b.connection.execute_batch(mutation).unwrap();
            }
            let saved=std::fs::read(&backup).unwrap();let before=journal(&b.connection);let reply=host_call(&mut b,&path,&c,"psp-migrate-resume",json!({}));
            assert!(reply.is_err(),"PSP_BACKUP_UNSAFE_REUSE:{case}:{reply:?}");assert_eq!(journal(&b.connection),before);assert_eq!(std::fs::read(&backup).unwrap(),saved);assert!(!crate::psp_storage::verify(&b.connection).unwrap());
        }
    }

// Append inside storage::psp_store::tests only after candidate10 SDK batch.
#[test]
fn psp_resume_accepts_valid_absent_domain_working_set_before_and_after_cold_open() {
    for cold in [false,true] {
        let (directory,mut b,c,path)=resume_host_fixture();let database=directory.path().join("b.db");let backup=directory.path().join("b.pre-psp.db");
        assert_eq!(support::grant(&mut b,"legitimate-prior-rejection","legitimate-prior-root","0")["status"],"REJECTED");
        assert_eq!(b.connection.query_row("SELECT count(*) FROM command_version_changes WHERE kind='domain'",[],|r|r.get::<_,i64>(0)).unwrap(),0);
        assert_eq!(crate::psp_storage::migrate(&b.connection,&backup,Some("before_commit")).unwrap_err(),"INJECTED_BEFORE_COMMIT");
        let saved=std::fs::read(&backup).unwrap();
        if cold {drop(b);b=Store::open(&database).unwrap();}
        let originals=resume_originals(&b.connection);let before=journal(&b.connection);
        let domain_rows_before:i64=b.connection.query_row("SELECT count(*) FROM command_version_changes WHERE kind='domain'",[],|r|r.get(0)).unwrap();
        let reply=host_call(&mut b,&path,&c,"psp-migrate-resume",json!({}));
        assert!(reply.is_ok(),"PSP_RESUME_VALID_EMPTY_DOMAIN_PROJECTION_REJECTED:cold={cold}:{reply:?}");
        assert_eq!(reply.unwrap()["resumedExistingBackup"],true);
        assert_eq!(resume_originals(&b.connection),originals);assert_eq!(std::fs::read(&backup).unwrap(),saved);assert!(crate::psp_storage::verify(&b.connection).unwrap());
        assert_eq!(b.connection.query_row("SELECT count(*) FROM command_version_changes WHERE kind='domain'",[],|r|r.get::<_,i64>(0)).unwrap(),domain_rows_before);
        let migrated=journal(&b.connection);assert_ne!(migrated,before);
        assert_eq!(host_call(&mut b,&path,&c,"psp-migrate-resume",json!({})).unwrap()["previouslyInstalled"],true);
        assert_eq!(journal(&b.connection),migrated);
    }
}

// Prepared fragment for storage::psp_store::tests, not executed or adopted yet.
const PUBLIC_READ_TOKEN:&str="psp-test-current-read-only";
fn current_reader_fixture(subject:&str,read_all:bool)->(tempfile::TempDir,Store,VerifiedContext,std::path::PathBuf) {
    let (directory,mut b,c,reserve,_)=marked_action();let path=host_configuration(&directory,&b,&c,&reserve);
    let mut document:Value=serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let permissions=if read_all {json!(["work.read","work.read.all"])}else{json!(["work.read"])};
    document["credentials"].as_array_mut().unwrap().push(json!({
        "token_hash":hash_bytes(PUBLIC_READ_TOKEN.as_bytes()),"principal":subject,"logical_client":"public-read-client",
        "audience":"agentos-local-host/1","not_after":"2026-10-30T00:00:00.000Z","permissions":permissions,
        "methods":["domain","psp-read-current"],"witnesses":[]}));
    std::fs::write(&path,canonical(&document).unwrap()).unwrap();host_call(&mut b,&path,&c,"psp-prepare",json!({})).unwrap();
    (directory,b,c,path)
}
fn current_reader_call(b:&mut Store,path:&Path,c:&VerifiedContext,args:Value)->Result<Value> {
    crate::host::handle_at(b,path,&json!({"token":PUBLIC_READ_TOKEN,"method":"psp-read-current","args":args}),c.now.clone())
}
#[test]
fn psp_current_read_owner_needs_only_read_permission_and_never_admits() {
    let (_directory,mut b,c,path)=current_reader_fixture("owner",false);let before=journal(&b.connection);
    let reply=current_reader_call(&mut b,&path,&c,json!({"kind":"WORK","objectId":"w"}));
    assert!(reply.is_ok(),"PSP_CURRENT_READ_NOT_IMPLEMENTED:{reply:?}");let view=reply.unwrap();
    assert_eq!(view["version"],"NATIVE_CURRENT_PROJECTION/1");assert_eq!(view["installationId"],b.installation_id);
    assert_eq!(view["kind"],"WORK");assert_eq!(view["objectRef"],support::r("w"));
    assert_eq!(view["nativeCaller"],json!({"tenantId":"t","authorityDomain":"d","logicalClientId":"public-read-client","subjectRef":"owner"}));
    assert_eq!(view["work"]["ref"],support::r("w"));assert_eq!(view["work"]["revision"],"2");
    assert_eq!(view["work"]["state"],"ACCEPTED");
    assert_eq!(view["observedAt"],c.now);assert_eq!(view["writerGeneration"],c.writer_generation.to_string());
    assert!(view["action"].is_null() && view["assurance"].is_null());assert_eq!(journal(&b.connection),before);
}
#[test]
fn psp_current_read_action_returns_actual_original_association_without_assurance() {
    let (_directory,mut b,c,path)=current_reader_fixture("owner",false);let before=journal(&b.connection);
    let reply=current_reader_call(&mut b,&path,&c,json!({"kind":"ACTION","objectId":"a"}));
    assert!(reply.is_ok(),"PSP_CURRENT_READ_NOT_IMPLEMENTED:{reply:?}");let view=reply.unwrap();
    assert_eq!(view["kind"],"ACTION");assert_eq!(view["objectRef"],support::r("a"));
    assert_eq!(view["work"]["ref"],support::r("w"));assert_eq!(view["action"]["workRef"],view["work"]["ref"]);
    assert_eq!(view["action"]["ref"],support::r("a"));assert_eq!(view["action"]["admissionMode"],"PSP_READSET");
    assert_eq!(view["action"]["effectKnowledge"],"NO_ATTEMPT");assert_eq!(view["action"]["spec"]["sourceAccountRef"],support::r("synthetic-account"));
    assert!(view["assurance"].is_null());assert_eq!(journal(&b.connection),before);
}
#[test]
fn psp_current_read_unrelated_subject_and_unknown_objects_share_not_visible() {
    let (_directory,mut b,c,path)=current_reader_fixture("another-owner",false);let before=journal(&b.connection);
    for (kind,id) in [("WORK","w"),("WORK","absent"),("ACTION","a"),("ACTION","absent")] {
        assert_eq!(current_reader_call(&mut b,&path,&c,json!({"kind":kind,"objectId":id})).unwrap_err(),"NOT_VISIBLE");
    }
    assert_eq!(journal(&b.connection),before);
}
#[test]
fn psp_current_read_all_is_an_explicit_additional_permission() {
    let (_directory,mut b,c,path)=current_reader_fixture("another-owner",true);let before=journal(&b.connection);
    for (kind,id) in [("WORK","w"),("ACTION","a")] {
        let reply=current_reader_call(&mut b,&path,&c,json!({"kind":kind,"objectId":id}));
        assert!(reply.is_ok(),"PSP_CURRENT_READ_NOT_IMPLEMENTED:{reply:?}");assert_eq!(reply.unwrap()["work"]["ref"],support::r("w"));
    }
    assert_eq!(journal(&b.connection),before);
}
#[test]
fn psp_current_read_rejects_wrong_bearer_scope_and_request_identity_without_writes() {
    let (_directory,mut b,c,path)=current_reader_fixture("owner",false);let before=journal(&b.connection);
    let packet=json!({"token":"wrong","method":"psp-read-current","args":{"kind":"WORK","objectId":"w"}});
    assert!(crate::host::handle_at(&mut b,&path,&packet,c.now.clone()).is_err());
    for args in [json!({"kind":"OTHER","objectId":"w"}),json!({"kind":"WORK","objectId":null}),json!({"kind":"WORK"}),
        json!({"kind":"WORK","objectId":"w","principal":"owner"}),json!({"kind":"WORK","objectId":"w","tenantId":"other"}),json!([])] {
        assert!(current_reader_call(&mut b,&path,&c,args).is_err());
    }
    assert_eq!(journal(&b.connection),before);
}
#[test]
fn psp_current_read_expiry_revocation_and_method_removal_are_current() {
    for case in ["expiry","permission","method"] {
        let (_directory,mut b,c,path)=current_reader_fixture("owner",false);
        let mut document:Value=serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();let reader=&mut document["credentials"][1];
        match case {"expiry"=>reader["not_after"]=c.now.clone().into(),"permission"=>reader["permissions"]=json!([]),_=>reader["methods"]=json!(["domain"])};
        std::fs::write(&path,canonical(&document).unwrap()).unwrap();
        // Adopt the changed configuration through the still-authorized owner,
        // so a stale configuration head cannot mask the specific refusal.
        host_call(&mut b,&path,&c,"psp-prepare",json!({})).unwrap();let before=journal(&b.connection);
        assert!(current_reader_call(&mut b,&path,&c,json!({"kind":"WORK","objectId":"w"})).is_err(),"CURRENT_READ_REVOCATION_IGNORED:{case}");
        assert_eq!(journal(&b.connection),before);
    }
}

// One follow-up test after the first111 current-read GREEN.
#[test]
fn psp_current_read_refuses_known_host_clock_rollback_without_disclosure_or_writes() {
    let (_directory,mut b,c,path)=current_reader_fixture("owner",false);
    // Model a persisted observation from a later valid Host time. Do not change
    // the machine clock or any business/permission field in this fixture.
    b.connection.execute("UPDATE clock_observed SET watermark_utc='2030-01-01T00:00:00.000Z'",[]).unwrap();
    let before=journal(&b.connection);
    let reply=current_reader_call(&mut b,&path,&c,json!({"kind":"WORK","objectId":"w"}));
    assert!(matches!(&reply,Err(error) if error=="CLOCK_ROLLBACK"),"PSP_CURRENT_READ_KNOWN_CLOCK_ROLLBACK_ADMITTED:{reply:?}");
    assert_eq!(journal(&b.connection),before);
}

fn query_bind_cas_fixture(work:Option<(&str,&str)>)->(tempfile::TempDir,Store,VerifiedContext,Vec<u8>) {
    let (directory,b,mut c,reserve,_)=marked_action();c.permissions.insert("recovery.query".into());
    // Explicit unit allocation fixture; no external funding/qualification claim.
    b.connection.execute("INSERT INTO allocations VALUES('t','d','w:QUERY:TEST_QUERY_UNITS','w',NULL,'QUERY','TEST_QUERY_UNITS',4,0,0,0,0,0)",[]).unwrap();
    let spec=&crate::parse_strict(&reserve).unwrap()["payload"]["spec"];
    let mut versions=json!({"domain":{"ref":support::r("d"),"revision":"0"},"action":{"ref":support::r("a"),"revision":"0"},"obligation":{"ref":support::r("owner:w"),"revision":"0"},"allocation":{"ref":support::r("w:QUERY:TEST_QUERY_UNITS"),"revision":"0"}});
    if let Some((id,revision))=work {versions["work"]=json!({"ref":support::r(id),"revision":revision});}
    let command=support::wire("public-query-bind","BindRecovery",json!({"actionRef":support::r("a"),"obligationRef":support::r("owner:w"),"queryContractRef":support::r("synthetic.purchase.query.1"),"queryParameters":{"sourceAccountRef":spec["sourceAccountRef"],"businessConflictRef":spec["businessConflictRef"]},"resourceAllocationRef":support::r("w:QUERY:TEST_QUERY_UNITS"),"environmentQualificationRef":support::r("receipt")}),versions);
    (directory,b,c,command)
}
#[test]
fn psp_query_bind_current_work_cas_advances_once_and_replays_original() {
    let (_directory,mut b,c,command)=query_bind_cas_fixture(Some(("w","2")));
    let result=b.submit(&command,&c,None).unwrap();assert_eq!(result["status"],"COMMITTED","QUERY_BIND_CAS_MISSING:{result}");
    let revision:i64=b.connection.query_row("SELECT revision FROM work_items WHERE work_id='w'",[],|r|r.get(0)).unwrap();assert_eq!(revision,3);
    let before=journal(&b.connection);assert_eq!(b.submit(&command,&c,None).unwrap(),result);assert_eq!(journal(&b.connection),before);
}
#[test]
fn psp_query_bind_stale_or_other_work_never_reserves_query() {
    for (id,revision) in [("w","1"),("other","2")] {
        let (_directory,mut b,c,command)=query_bind_cas_fixture(Some((id,revision)));
        let result=b.submit(&command,&c,None).unwrap();assert_eq!(result["status"],"REJECTED","QUERY_BIND_CAS_MISSING:{result}");
        assert_eq!(result["error"]["code"],"VERSION_CONFLICT");
        let count:i64=b.connection.query_row("SELECT count(*) FROM recovery_query_tasks",[],|r|r.get(0)).unwrap();assert_eq!(count,0);
        let held:i64=b.connection.query_row("SELECT outstanding FROM allocations WHERE dimension='QUERY'",[],|r|r.get(0)).unwrap();assert_eq!(held,0);
    }
}
#[test]
fn psp_query_bind_legacy_without_work_keeps_old_revision() {
    let (_directory,mut b,c,command)=query_bind_cas_fixture(None);let result=b.submit(&command,&c,None).unwrap();assert_eq!(result["status"],"COMMITTED","{result}");
    let revision:i64=b.connection.query_row("SELECT revision FROM work_items WHERE work_id='w'",[],|r|r.get(0)).unwrap();assert_eq!(revision,2);
}

fn query_basis_host_fixture()->(tempfile::TempDir,Store,VerifiedContext,std::path::PathBuf) {
    let (directory,mut b,c,_)=query_bind_cas_fixture(None);
    let reserve=b.psp_original_record(&c,"reserve").unwrap().unwrap()["command"].clone();
    let path=host_configuration(&directory,&b,&c,&canonical(&reserve).unwrap());
    let mut document:Value=crate::parse_strict(&std::fs::read(&path).unwrap()).unwrap();
    document["credentials"][0]["permissions"].as_array_mut().unwrap().push("recovery.query".into());
    document["credentials"][0]["methods"].as_array_mut().unwrap().push("psp-query-basis".into());
    std::fs::write(&path,canonical(&document).unwrap()).unwrap();host_call(&mut b,&path,&c,"psp-prepare",json!({})).unwrap();
    (directory,b,c,path)
}
#[test]
fn psp_query_basis_reads_actual_owner_obligation_account_and_versions_without_writes() {
    let (_directory,mut b,c,path)=query_basis_host_fixture();let before=journal(&b.connection);
    let reply=host_call(&mut b,&path,&c,"psp-query-basis",json!({"action":"a"}));assert!(reply.is_ok(),"QUERY_BASIS_MISSING:{reply:?}");let value=reply.unwrap();
    assert_eq!(value["version"],"NATIVE_ORIGINAL_QUERY_BASIS/1");assert_eq!(value["workRef"],support::r("w"));assert_eq!(value["actionRef"],support::r("a"));
    assert_eq!(value["obligationRef"],support::r("owner:w"));assert_eq!(value["allocationRef"],support::r("w:QUERY:TEST_QUERY_UNITS"));
    assert_eq!(value["workRevision"],"2");assert_eq!(value["actionRevision"],"0");assert_eq!(value["queryContractRef"],support::r("synthetic.purchase.query.1"));
    assert_eq!(value["nativeCaller"]["subjectRef"],"owner");assert_eq!(journal(&b.connection),before);
}
#[test]
fn psp_query_basis_requires_current_recovery_permission_and_original_owner() {
    for case in ["permission","owner","method","unknown"] {
        let (_directory,mut b,c,path)=query_basis_host_fixture();let mut cfg:Value=crate::parse_strict(&std::fs::read(&path).unwrap()).unwrap();
        if case=="permission" {cfg["credentials"][0]["permissions"].as_array_mut().unwrap().retain(|v|v!="recovery.query");}
        if case=="owner" {cfg["credentials"].as_array_mut().unwrap().push(json!({"token_hash":hash_bytes(b"query-foreign"),"principal":"foreign","logical_client":"foreign-query","audience":"agentos-local-host/1","not_after":"2026-10-30T00:00:00.000Z","permissions":["recovery.query"],"methods":["domain","psp-query-basis"],"witnesses":[]}));}
        if case=="method" {cfg["credentials"][0]["methods"].as_array_mut().unwrap().retain(|v|v!="psp-query-basis");}
        std::fs::write(&path,canonical(&cfg).unwrap()).unwrap();
        host_call(&mut b,&path,&c,"psp-prepare",json!({})).unwrap();
        let before=journal(&b.connection);let reply=if case=="owner" {crate::host::handle_at(&mut b,&path,&json!({"token":"query-foreign","method":"psp-query-basis","args":{"action":"a"}}),c.now.clone())}else{host_call(&mut b,&path,&c,"psp-query-basis",json!({"action":if case=="unknown" {"absent"} else {"a"}}))};
        assert!(reply.is_err(),"QUERY_BASIS_MISSING:{case}:{reply:?}");assert_ne!(reply.unwrap_err(),"UNSUPPORTED_HOST_METHOD","QUERY_BASIS_MISSING");assert_eq!(journal(&b.connection),before);
    }
}

#[test]
fn psp_bound_query_submit_checks_actual_caller_current_configuration_and_exact_operation() {
    let (_directory,mut b,c,path)=query_basis_host_fixture();
    let mut cfg:Value=crate::parse_strict(&std::fs::read(&path).unwrap()).unwrap();cfg["credentials"][0]["methods"].as_array_mut().unwrap().push("psp-query-submit".into());
    std::fs::write(&path,canonical(&cfg).unwrap()).unwrap();host_call(&mut b,&path,&c,"psp-prepare",json!({})).unwrap();
    let (_,_,_,command)=query_bind_cas_fixture(Some(("w","2")));let command:Value=crate::parse_strict(&command).unwrap();
    let caller=json!({"tenantId":c.tenant,"authorityDomain":c.domain,"logicalClientId":c.logical_client,"subjectRef":c.principal});
    let call=|b:&mut Store,args:Value|crate::host::handle_at(b,&path,&json!({"token":HOST_TOKEN,"method":"psp-query-submit","args":args,"witnesses":{"environment":{"receipt":{"bindingId":"run:0","prepareDispatchId":"prepare:run:0","environmentId":"synthetic-env","profile":"DEV_SYNTHETIC","notAfter":"2026-10-30T00:00:00.000Z"}}}}),c.now.clone());
    let before=journal(&b.connection);let mut foreign=caller.clone();foreign["subjectRef"]="foreign".into();
    let bad=call(&mut b,json!({"command":command,"expectedCaller":foreign}));assert_eq!(bad.unwrap_err(),"CALLER_CONTEXT_CHANGED","BOUND_QUERY_SUBMIT_MISSING");assert_eq!(journal(&b.connection),before);
    let reserve=b.psp_original_record(&c,"reserve").unwrap().unwrap()["command"].clone();
    assert_eq!(call(&mut b,json!({"command":reserve,"expectedCaller":caller})).unwrap_err(),"PSP_HOST_OPERATION_UNSUPPORTED");assert_eq!(journal(&b.connection),before);
    let reply=call(&mut b,json!({"command":command,"expectedCaller":caller}));assert!(reply.is_ok(),"BOUND_QUERY_SUBMIT_MISSING:{reply:?}");assert_eq!(reply.unwrap()["status"],"COMMITTED");
    let mut changed=cfg.clone();changed["send_horizon_seconds"]=9.into();std::fs::write(&path,canonical(&changed).unwrap()).unwrap();
    let before=journal(&b.connection);let mut new_command=command.clone();new_command["requestId"]="new-bound-query-stale-config".into();let new_command=crate::parse_strict(&rewrite(new_command)).unwrap();
    let stale=call(&mut b,json!({"command":new_command,"expectedCaller":caller}));assert!(stale.is_err(),"BOUND_QUERY_CONFIGURATION_NOT_CHECKED");assert_eq!(journal(&b.connection),before);
}

const PUBLIC_METER_TOKEN:&str="fixed-public-meter-server";
fn meter_host_fixture()->(tempfile::TempDir,Store,VerifiedContext,std::path::PathBuf) {
    let (directory,mut b,c,path)=query_basis_host_fixture();let mut cfg:Value=crate::parse_strict(&std::fs::read(&path).unwrap()).unwrap();
    cfg["credentials"].as_array_mut().unwrap().push(json!({"token_hash":hash_bytes(PUBLIC_METER_TOKEN.as_bytes()),"principal":"source-meter","logical_client":"public-source-meter","audience":"agentos-local-host/1","not_after":"2026-10-30T00:00:00.000Z",
        "permissions":["usage.observe"],"methods":["domain","psp-original","psp-meter-basis","psp-meter-submit"],"witnesses":["meters"],
        "work_authorizations":[{"principal":"source-meter","owner":"owner","work_id":"w","contract_revision":0,"permissions":["usage.observe"],"not_after":"2026-10-30T00:00:00.000Z"}]}));
    std::fs::write(&path,canonical(&cfg).unwrap()).unwrap();host_call(&mut b,&path,&c,"psp-prepare",json!({})).unwrap();(directory,b,c,path)
}
fn meter_host_call(b:&mut Store,path:&Path,c:&VerifiedContext,method:&str,args:Value,witnesses:Value)->Result<Value> {
    crate::host::handle_at(b,path,&json!({"token":PUBLIC_METER_TOKEN,"method":method,"args":args,"witnesses":witnesses}),c.now.clone())
}
#[test]
fn psp_meter_basis_is_read_only_and_uses_actual_reservation_source_and_delegation() {
    let (_directory,mut b,c,path)=meter_host_fixture();let before=journal(&b.connection);
    let reply=meter_host_call(&mut b,&path,&c,"psp-meter-basis",json!({"reservation":"a:PURCHASE:TEST_CNY_FEN"}),json!({}));
    assert!(reply.is_ok(),"METER_BASIS_MISSING:{reply:?}");let value=reply.unwrap();assert_eq!(value["version"],"NATIVE_METER_BASIS/1");assert_eq!(value["installationId"],b.installation_id);
    assert_eq!(value["workRef"],support::r("w"));assert_eq!(value["ownerRef"],support::r("owner"));assert_eq!(value["actionRef"],support::r("a"));assert_eq!(value["sourceAccountRef"],support::r("synthetic-account"));
    assert_eq!(value["resourceDimension"],"PURCHASE");assert_eq!(value["unit"],"TEST_CNY_FEN");assert_eq!(value["nativeCaller"]["subjectRef"],"source-meter");assert_eq!(journal(&b.connection),before);
    assert_eq!(meter_host_call(&mut b,&path,&c,"psp-meter-basis",json!({"reservation":"absent"}),json!({})).unwrap_err(),"NOT_VISIBLE");assert_eq!(journal(&b.connection),before);
}
#[test]
fn psp_meter_basis_never_uses_owner_fallback_or_stale_contract_delegation() {
    for case in ["permission","delegation","contract-revision","work-scope"] {
        let (_directory,mut b,c,path)=meter_host_fixture();let mut cfg:Value=crate::parse_strict(&std::fs::read(&path).unwrap()).unwrap();let meter=&mut cfg["credentials"][1];
        if case=="permission" {meter["permissions"]=json!([]);}
        if case=="delegation" {meter["work_authorizations"]=json!([]);}
        if case=="contract-revision" {meter["work_authorizations"][0]["contract_revision"]=1.into();}
        if case=="work-scope" {meter["work_authorizations"][0]["work_id"]="foreign".into();}
        std::fs::write(&path,canonical(&cfg).unwrap()).unwrap();host_call(&mut b,&path,&c,"psp-prepare",json!({})).unwrap();let before=journal(&b.connection);
        let reply=meter_host_call(&mut b,&path,&c,"psp-meter-basis",json!({"reservation":"a:PURCHASE:TEST_CNY_FEN"}),json!({}));assert!(reply.is_err(),"METER_SCOPE_NOT_CHECKED:{case}");assert_ne!(reply.unwrap_err(),"UNSUPPORTED_HOST_METHOD","METER_BASIS_MISSING");assert_eq!(journal(&b.connection),before);
    }
}

#[test]
fn psp_bound_meter_submit_checks_caller_account_operation_and_original_charge_provenance() {
    let (_directory,mut b,c,path)=meter_host_fixture();
    let payload=json!({"meterAuthority":support::r("source-meter"),"accountRef":support::r("synthetic-account"),"resourceDimension":"PURCHASE","unit":"TEST_CNY_FEN","billableInvocationRef":support::r("a:PURCHASE:TEST_CNY_FEN"),"streamId":"fixed-source-purchase","recordId":"bill-native","revision":"1","mode":"CUMULATIVE","amount":"8","finalFlag":true,"evidenceRef":support::r("bill-native")});
    let command:Value=crate::parse_strict(&support::wire("native-public-meter-bill","RecordUsage",payload.clone(),support::versions())).unwrap();
    let caller=json!({"tenantId":"t","authorityDomain":"d","logicalClientId":"public-source-meter","subjectRef":"source-meter"});
    let call=|b:&mut Store,command:Value,caller:Value|meter_host_call(b,&path,&c,"psp-meter-submit",json!({"command":command,"expectedCaller":caller}),json!({"meters":{"bill-native":payload}}));
    let before=journal(&b.connection);let mut wrong=caller.clone();wrong["subjectRef"]="owner".into();
    assert_eq!(call(&mut b,command.clone(),wrong).unwrap_err(),"CALLER_CONTEXT_CHANGED","BOUND_METER_SUBMIT_MISSING");assert_eq!(journal(&b.connection),before);
    let reserve=b.psp_original_record(&c,"reserve").unwrap().unwrap()["command"].clone();assert_eq!(call(&mut b,reserve,caller.clone()).unwrap_err(),"PSP_HOST_OPERATION_UNSUPPORTED");assert_eq!(journal(&b.connection),before);
    let mut wrong_account=command.clone();wrong_account["payload"]["accountRef"]=support::r("other-source-account");let wrong_account=crate::parse_strict(&rewrite(wrong_account)).unwrap();
    assert_eq!(call(&mut b,wrong_account,caller.clone()).unwrap_err(),"PSP_METER_SOURCE_SCOPE_MISMATCH");assert_eq!(journal(&b.connection),before);
    let result=call(&mut b,command.clone(),caller.clone()).unwrap();assert_eq!(result["status"],"COMMITTED","{result}");assert_eq!(result["result"]["charged"],"8");assert_eq!(result["result"]["outstandingReserve"],"0");
    let original=meter_host_call(&mut b,&path,&c,"psp-original",json!({"request":"native-public-meter-bill"}),json!({})).unwrap();assert_eq!(original["nativeBoundAdmission"]["version"],"NATIVE_BOUND_METER/1");assert_eq!(original["nativeBoundAdmission"]["nativeCaller"],caller);assert_eq!(original["result"],result);assert!(original["assurance"].is_null());
    let before=journal(&b.connection);assert_eq!(call(&mut b,command,caller).unwrap(),result);assert_eq!(journal(&b.connection),before);
}

}
