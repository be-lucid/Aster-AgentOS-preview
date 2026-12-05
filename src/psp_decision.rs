//! Private signed intake artifact verifier, never a replacement for B permission checks.
use crate::{VerifiedContext,psp_ledger_stamp::Stamp};
use serde_json::Value;
use serde::Deserialize;
use crate::protocol::{canonical,parse_strict,hash_bytes};
use ed25519_dalek::{Signature,VerifyingKey};
type Result<T>=std::result::Result<T,String>;

#[derive(Clone,serde::Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Registration {
    pub verifier_ref:String,
    pub public_key:[u8;32],
    pub operation_contract:Value,
    pub coverage_scope:Value,
    pub required_authorities_digest:String,
    pub policy_digest:String,
}
#[derive(Debug)]
pub(crate) struct Decision {pub stamp:Stamp,pub digest:String}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {statement:Statement,signature:String}
#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
struct Statement {
    version:String,purpose:String,verifier_ref:String,decision:String,verification_kind:String,
    native_command_bytes_digest:String,native_caller:Value,operation_contract:Value,coverage_scope:Value,
    declaration_digest:String,collection_digest:String,intake_digest:String,required_authority_set_digest:String,
    authority_head_vector:Value,decision_read_set:Value,evaluated_clock_interval:Interval,
    validity_window:Window,authenticated_originals:Vec<Original>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Interval {lower:String,upper:String}
#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
struct Window {not_before:String,not_after:String}
#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
struct Original {digest:String,authority_ref:String,role:String,purpose:String,policy_digest:String,
    not_before:String,not_after:String,signed_original_digest:String,public_key_digest:String}
#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
struct ReadSet {kind:String,revision:String,schema_digest:String}
fn hex(value:&str)->bool {value.len()==64 && value.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn digest(value:&str)->bool {value.strip_prefix("sha256:").is_some_and(hex)}
fn instant(value:&str)->Result<String> {
    static VALIDATOR:std::sync::OnceLock<jsonschema::Validator>=std::sync::OnceLock::new();
    let validator=VALIDATOR.get_or_init(||jsonschema::draft202012::options().should_validate_formats(true)
        .build(&serde_json::json!({"type":"string","format":"date-time","pattern":"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,6})?Z$"})).expect("PSP private time schema"));
    if !validator.is_valid(&serde_json::json!(value)) || value.get(..19).is_none_or(|whole|whole<"1970-01-01T00:00:00")
        || value.as_bytes().get(17..19)==Some(b"60") {
        return Err("PSP_DECISION_TIME".into());
    }
    let body=value.strip_suffix('Z').ok_or("PSP_DECISION_TIME")?;
    let (whole,fraction)=body.split_once('.').unwrap_or((body,""));
    Ok(format!("{whole}.{fraction:0<6}Z"))
}
fn window(window:&Window,lower:&str,upper:&str)->Result<()> {
    if !(instant(&window.not_before)?.as_str()<=lower && lower<=upper && upper<instant(&window.not_after)?.as_str()) {
        return Err("PSP_DECISION_TIME".into());
    }Ok(())
}
pub(crate) fn verify(raw:&[u8],command:&[u8],caller:&VerifiedContext,registration:&Registration,
    heads:&Value,lower:&str,upper:&str)->Result<Decision> {
    let value=parse_strict(raw).map_err(|_|"PSP_DECISION_SHAPE")?;
    if canonical(&value)?!=raw {return Err("PSP_DECISION_CANONICAL_BYTES".into());}
    let envelope:Envelope=serde_json::from_value(value.clone()).map_err(|_|"PSP_DECISION_SHAPE")?;
    let mut message=b"agentos-psp-intake-decision/1\0".to_vec();message.extend(canonical(&value["statement"])?);
    let signature=crate::federation_messages::unhex::<64>(&envelope.signature).map_err(|_|"PSP_DECISION_SIGNATURE")?;
    VerifyingKey::from_bytes(&registration.public_key).map_err(|_|"PSP_DECISION_SIGNATURE")?
        .verify_strict(&message,&Signature::from_bytes(&signature)).map_err(|_|"PSP_DECISION_SIGNATURE")?;
    let s=envelope.statement;
    if s.version!="psp-intake-decision/1" || s.purpose!="PRE_NATIVE_COMPARE_ONLY"
        || ![&s.declaration_digest,&s.collection_digest,&s.intake_digest].into_iter().all(|d|digest(d)) {return Err("PSP_DECISION_SHAPE".into());}
    if s.native_command_bytes_digest!=format!("sha256:{}",hash_bytes(command)) {return Err("PSP_DECISION_COMMAND".into());}
    let identity=serde_json::json!({"tenantId":caller.tenant,"authorityDomain":caller.domain,"subjectRef":caller.principal,"logicalClientId":caller.logical_client});
    if s.native_caller!=identity {return Err("PSP_DECISION_CALLER".into());}
    if s.verifier_ref!=registration.verifier_ref || s.operation_contract!=registration.operation_contract
        || s.coverage_scope!=registration.coverage_scope || s.required_authority_set_digest!=registration.required_authorities_digest {
        return Err("PSP_DECISION_REGISTRATION".into());
    }
    if s.decision!="ALLOW" {return Err("PSP_DECISION_NOT_ALLOW".into());}
    if s.verification_kind!="ADAPTER_REPORTED" {return Err("PSP_DECISION_NOT_AUTHENTICATED".into());}
    if s.authority_head_vector!=*heads {return Err("PSP_DECISION_AUTHORITY_HEAD_CHANGED".into());}
    let read:ReadSet=serde_json::from_value(s.decision_read_set).map_err(|_|"PSP_DECISION_READ_SET")?;
    let revision=read.revision.parse::<i64>().map_err(|_|"PSP_DECISION_READ_SET")?;
    if read.kind!="B_LEDGER_STAMP/1" || revision<0 || revision.to_string()!=read.revision || !hex(&read.schema_digest) {
        return Err("PSP_DECISION_READ_SET".into());
    }
    let lower=instant(lower)?;let upper=instant(upper)?;window(&s.validity_window,&lower,&upper)?;
    let observed=instant(&caller.now)?;
    if observed<lower || observed>upper {return Err("PSP_DECISION_TIME".into());}
    let evaluated_lower=instant(&s.evaluated_clock_interval.lower)?;let evaluated_upper=instant(&s.evaluated_clock_interval.upper)?;
    if !(evaluated_lower<=evaluated_upper && evaluated_upper<=lower) {return Err("PSP_DECISION_TIME".into());}
    window(&s.validity_window,&evaluated_lower,&evaluated_upper)?;
    if s.authenticated_originals.is_empty() {return Err("PSP_DECISION_ORIGINALS".into());}
    let mut seen=std::collections::BTreeSet::new();
    for original in s.authenticated_originals {
        if original.authority_ref.is_empty() || original.role.is_empty() || original.purpose.is_empty()
            || ![&original.digest,&original.signed_original_digest,&original.public_key_digest].into_iter().all(|d|digest(d))
            || original.policy_digest!=registration.policy_digest || !seen.insert(original.signed_original_digest) {
            return Err("PSP_DECISION_ORIGINALS".into());
        }
        window(&Window{not_before:original.not_before,not_after:original.not_after},&lower,&upper)?;
    }
    Ok(Decision{stamp:Stamp{revision,schema_digest:read.schema_digest},digest:hash_bytes(raw)})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{canonical,hash_bytes};
    use ed25519_dalek::{Signer,SigningKey};
    use serde_json::json;
    fn caller()->VerifiedContext {
        VerifiedContext{tenant:"t".into(),domain:"d".into(),principal:"owner".into(),logical_client:"original-client".into(),
            writer_generation:2,can_read_results:true,permissions:Default::default(),work_authorizations:vec![],original_effect_authorizations:Vec::new(),original_effect_envelopes:Default::default(),original_financial_authorizations:Vec::new(),original_bill_envelopes:Default::default(),original_correction_envelopes:Default::default(),
            now:"2026-11-28T00:00:00.100Z".into(),verified_evidence:Default::default(),active_principals:Default::default(),
            accepted_transfers:Default::default(),approved_payloads:Default::default(),environment_receipts:Default::default(),
            mapped_requests:Default::default(),source_observations:Default::default(),meter_observations:Default::default(),
            authority_decisions:Default::default(),artifact_witnesses:Default::default(),run_observations:Default::default(),
            recovery_proofs:Default::default(),sender_fence:3,send_not_after:"2026-11-28T00:00:01.000Z".into()}
    }
    fn fixture()->(SigningKey,Registration,Value,Vec<u8>,Value) {
        let key=SigningKey::from_bytes(&[17;32]);let digest=format!("sha256:{}","a".repeat(64));
        let registration=Registration{verifier_ref:"local-registered-verifier".into(),public_key:key.verifying_key().to_bytes(),
            operation_contract:json!({"ref":"original-contract","revision":"1","digest":digest}),
            coverage_scope:json!({"tenantId":"t","authorityDomain":"d","operation":"AdmitAction","sut":"actual-local-installation"}),
            required_authorities_digest:digest.clone(),policy_digest:digest.clone()};
        let command=canonical(&json!({"requestId":"original-request","payloadType":"ReserveAction"})).unwrap();
        let heads=json!({"authority:A":{"epoch":"e1","watermark":"1"}});
        let statement=json!({"version":"psp-intake-decision/1","purpose":"PRE_NATIVE_COMPARE_ONLY","verifierRef":registration.verifier_ref,
            "decision":"ALLOW","verificationKind":"ADAPTER_REPORTED","nativeCommandBytesDigest":format!("sha256:{}",hash_bytes(&command)),
            "nativeCaller":{"tenantId":"t","authorityDomain":"d","subjectRef":"owner","logicalClientId":"original-client"},
            "operationContract":registration.operation_contract,"coverageScope":registration.coverage_scope,
            "declarationDigest":digest,"collectionDigest":digest,"intakeDigest":digest,
            "requiredAuthoritySetDigest":registration.required_authorities_digest,"authorityHeadVector":heads,
            "decisionReadSet":{"kind":"B_LEDGER_STAMP/1","revision":"7","schemaDigest":"b".repeat(64)},
            "evaluatedClockInterval":{"lower":"2026-11-28T00:00:00Z","upper":"2026-11-28T00:00:00.000000Z"},
            "validityWindow":{"notBefore":"2026-11-28T00:00:00Z","notAfter":"2026-11-28T00:00:00.100001Z"},
            "authenticatedOriginals":[{"digest":digest,"authorityRef":"authority:A","role":"EVIDENCE_VERIFIER",
                "purpose":"PSP_COMPLETE_AUTHORITY_QUERY","policyDigest":registration.policy_digest,
                "notBefore":"2026-11-28T00:00:00Z","notAfter":"2026-11-28T00:00:01Z","signedOriginalDigest":digest,"publicKeyDigest":digest}]});
        (key,registration,statement,command,heads)
    }
    fn signed(key:&SigningKey,statement:&Value)->Vec<u8> {
        let mut message=b"agentos-psp-intake-decision/1\0".to_vec();message.extend(canonical(statement).unwrap());
        let hex=key.sign(&message).to_bytes().iter().map(|b|format!("{b:02x}")).collect::<String>();
        canonical(&json!({"statement":statement,"signature":hex})).unwrap()
    }
    fn check(raw:&[u8],command:&[u8],r:&Registration,heads:&Value)->Result<Decision> {
        verify(raw,command,&caller(),r,heads,"2026-11-28T00:00:00.100000Z","2026-11-28T00:00:00.100000Z")
    }
    #[test]
    fn actual_ed25519_signature_and_exact_command_preserve_microsecond_boundary() {
        let (key,r,s,c,h)=fixture();let raw=signed(&key,&s);let d=check(&raw,&c,&r,&h).unwrap();
        assert_eq!(d.stamp,Stamp{revision:7,schema_digest:"b".repeat(64)});assert_eq!(d.digest,hash_bytes(&raw));
        assert!(verify(&raw,&c,&caller(),&r,&h,"2026-11-28T00:00:00.100001Z","2026-11-28T00:00:00.100001Z").unwrap_err().contains("PSP_DECISION_TIME"));
    }
    #[test]
    fn wrong_signature_key_or_changed_command_are_denied() {
        let (key,mut r,s,c,h)=fixture();let raw=signed(&key,&s);
        assert_eq!(check(&raw,b"{}",&r,&h).unwrap_err(),"PSP_DECISION_COMMAND");
        r.public_key=SigningKey::from_bytes(&[18;32]).verifying_key().to_bytes();
        assert_eq!(check(&raw,&c,&r,&h).unwrap_err(),"PSP_DECISION_SIGNATURE");
    }
    #[test]
    fn every_native_identity_dimension_is_exact() {
        let (key,r,s,c,h)=fixture();
        for field in ["tenantId","authorityDomain","subjectRef","logicalClientId"] {
            let mut bad=s.clone();bad["nativeCaller"][field]="foreign".into();
            assert_eq!(check(&signed(&key,&bad),&c,&r,&h).unwrap_err(),"PSP_DECISION_CALLER");
        }
    }
    #[test]
    fn registered_scope_contract_authority_policy_and_verifier_cannot_be_replaced() {
        let (key,r,s,c,h)=fixture();
        for field in ["verifierRef","operationContract","coverageScope","requiredAuthoritySetDigest"] {
            let mut bad=s.clone();bad[field]="foreign".into();
            assert_eq!(check(&signed(&key,&bad),&c,&r,&h).unwrap_err(),"PSP_DECISION_REGISTRATION");
        }
        let mut bad=s;bad["authenticatedOriginals"][0]["policyDigest"]="foreign".into();
        assert_eq!(check(&signed(&key,&bad),&c,&r,&h).unwrap_err(),"PSP_DECISION_ORIGINALS");
    }
    #[test]
    fn current_authority_vector_and_closed_native_stamp_shape_are_required() {
        let (key,r,s,c,h)=fixture();
        assert_eq!(check(&signed(&key,&s),&c,&r,&json!({})).unwrap_err(),"PSP_DECISION_AUTHORITY_HEAD_CHANGED");
        for readset in [json!({}),json!({"kind":"B_LEDGER_STAMP/1","revision":"07","schemaDigest":"b".repeat(64)}),
            json!({"kind":"B_LEDGER_STAMP/1","revision":"7","schemaDigest":"b".repeat(64),"untracked":true})] {
            let mut bad=s.clone();bad["decisionReadSet"]=readset;
            assert_eq!(check(&signed(&key,&bad),&c,&r,&h).unwrap_err(),"PSP_DECISION_READ_SET");
        }
    }
    #[test]
    fn reversed_overprecise_invalid_and_untrusted_time_are_rejected_without_rounding() {
        let (key,r,s,c,h)=fixture();let raw=signed(&key,&s);
        for (lo,hi) in [("2026-11-28T00:00:00.100001Z","2026-11-28T00:00:00.100000Z"),
            ("2026-11-28T00:00:00.1000001Z","2026-11-28T00:00:00.1000001Z"),
            ("2026-02-30T00:00:00Z","2026-02-30T00:00:00Z"),
            ("2026-11-28T00:00:00+00:00","2026-11-28T00:00:00Z")] {
            let error=verify(&raw,&c,&caller(),&r,&h,lo,hi).unwrap_err();
            assert!(error.contains("PSP_DECISION_TIME"),"{error}");
        }
    }
    #[test]
    fn incomplete_original_metadata_test_only_and_non_allow_never_become_permits() {
        let (key,r,s,c,h)=fixture();
        for (field,value,error) in [("verificationKind",json!("TEST_ONLY"),"PSP_DECISION_NOT_AUTHENTICATED"),
            ("decision",json!("DENY"),"PSP_DECISION_NOT_ALLOW"),("authenticatedOriginals",json!([]),"PSP_DECISION_ORIGINALS")] {
            let mut bad=s.clone();bad[field]=value;assert_eq!(check(&signed(&key,&bad),&c,&r,&h).unwrap_err(),error);
        }
    }
    #[test]
    fn duplicate_or_unknown_fields_and_noncanonical_envelopes_are_denied() {
        let (key,r,s,c,h)=fixture();let mut bad=s;bad["extra"]=true.into();
        assert_eq!(check(&signed(&key,&bad),&c,&r,&h).unwrap_err(),"PSP_DECISION_SHAPE");
        let raw=signed(&key,&fixture().2);let spaced=[b" ".as_slice(),raw.as_slice()].concat();
        assert_eq!(check(&spaced,&c,&r,&h).unwrap_err(),"PSP_DECISION_CANONICAL_BYTES");
        assert!(check(br#"{"statement":{},"statement":{},"signature":""}"#,&c,&r,&h).is_err());
    }
    #[test]
    fn epoch_and_equivalent_fraction_widths_are_lossless() {
        assert_eq!(instant("1970-01-01T00:00:00.000000Z").unwrap(),"1970-01-01T00:00:00.000000Z");
        assert_eq!(instant("1970-01-01T00:00:00Z").unwrap(),"1970-01-01T00:00:00.000000Z");
        assert_eq!(instant("2026-11-28T00:00:00.1Z").unwrap(),instant("2026-11-28T00:00:00.100000Z").unwrap());
        assert!(instant("1969-12-31T23:59:59.999999Z").is_err());
    }
    #[test]
    fn consumes_actual_python_signer_bytes_without_reserializing_the_signature_message() {
        let v:Value=serde_json::from_slice(include_bytes!("../fixtures/psp-python-decision.json")).unwrap();
        assert_eq!(v["scope"],"CONTROLLED_PYTHON_TO_RUST_BYTES_AND_CRYPTO_ONLY_NOT_NATIVE_AUTH");
        let mut c=caller();c.tenant=v["caller"]["tenantId"].as_str().unwrap().into();c.domain=v["caller"]["authorityDomain"].as_str().unwrap().into();
        c.principal=v["caller"]["subjectRef"].as_str().unwrap().into();c.logical_client=v["caller"]["logicalClientId"].as_str().unwrap().into();
        c.now=v["lower"].as_str().unwrap().into();
        let r=Registration{verifier_ref:v["envelope"]["statement"]["verifierRef"].as_str().unwrap().into(),
            public_key:crate::federation_messages::unhex::<32>(v["publicKey"].as_str().unwrap()).unwrap(),
            operation_contract:v["operationContract"].clone(),coverage_scope:v["coverageScope"].clone(),
            required_authorities_digest:v["requiredAuthoritiesDigest"].as_str().unwrap().into(),policy_digest:v["policyDigest"].as_str().unwrap().into()};
        let d=verify(&canonical(&v["envelope"]).unwrap(),&canonical(&v["nativeCommand"]).unwrap(),&c,&r,&v["heads"],
            v["lower"].as_str().unwrap(),v["upper"].as_str().unwrap()).unwrap();
        assert_eq!(d.stamp.revision,7);assert_eq!(d.stamp.schema_digest,"b".repeat(64));
    }
}
