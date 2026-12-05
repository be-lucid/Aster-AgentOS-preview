//! Fixed loopback DEV transport: one POST, no proxy, redirect, retry or credential replay.
//! Request MACs never disclose the credential; receipts require a pinned Ed25519 key.
use crate::{
    egress::{Transport,SendGrant},
    protocol::{MAX_FRAME, canonical, parse_strict},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};
pub fn mac(key: &[u8], data: &[u8]) -> String {
    let key = if key.len() > 64 {
        Sha256::digest(key).to_vec()
    } else {
        key.to_vec()
    };
    let mut inner = [0x36; 64];
    let mut outer = [0x5c; 64];
    for (i, k) in key.iter().enumerate() {
        inner[i] ^= k;
        outer[i] ^= k;
    }
    let mut h = Sha256::new();
    h.update(inner);
    h.update(data);
    let middle = h.finalize();
    let mut h = Sha256::new();
    h.update(outer);
    h.update(middle);
    format!("{:x}", h.finalize())
}
pub(crate) fn observation_mac(key: &[u8], grant_digest: &str, body: &[u8]) -> String {
    let mut input = b"agentos-d-observation/1\0".to_vec();
    input.extend_from_slice(grant_digest.as_bytes());
    input.push(0);
    input.extend_from_slice(body);
    mac(key, &input)
}

pub struct FixedHttp {
    pub origin: String,
    pub credential_id: String,
    token: String,
    source_key: ed25519_dalek::VerifyingKey,
    pub drop_next_reply: bool,
}
impl FixedHttp {
    pub fn new(_origin: String, _credential_id: String, _token: String) -> Result<Self, String> {
        Err("SOURCE_PUBLIC_KEY_REQUIRED".into())
    }
    pub fn new_pinned(origin: String, credential_id: String, token: String, public_key_hex: String) -> Result<Self, String> {
        let source_key = ed25519_dalek::VerifyingKey::from_bytes(&crate::federation_messages::unhex::<32>(&public_key_hex)?)
            .map_err(|_| "SOURCE_PUBLIC_KEY_REQUIRED")?;
        if !origin.starts_with("http://127.0.0.1:")
            || origin[17..].parse::<u16>().is_err()
            || token.len() != 64
            || !token.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("FIXED_SOURCE_CONFIGURATION_REQUIRED".into());
        }
        Ok(Self {
            origin,
            credential_id,
            token,
            source_key,
            drop_next_reply: false,
        })
    }
}
impl Transport for FixedHttp {
    fn observation_tag(&self, grant_digest: &str, body: &[u8]) -> Option<String> {
        Some(observation_mac(self.token.as_bytes(), grant_digest, body))
    }
    fn prepare_request(&mut self,_grant:&SendGrant,m:&Value)->Result<Value,String>{
        let mut entropy=[0u8;32];getrandom::fill(&mut entropy).map_err(|_|"SOURCE_NONCE_REQUIRED")?;
        let nonce:String=entropy.iter().map(|b|format!("{b:02x}")).collect();
        Ok(json!({"requestNonce":nonce,"operation":m["operation"],"mappingDigest":crate::protocol::hash_bytes(&canonical(m)?)}))
    }
    fn once_prepared(&mut self,purpose:&str,m:&Value,binding:&Value)->Result<Value,String>{
        self.send_bound(purpose,m,binding)
    }
    fn verify_replay(&self,_grant:&SendGrant,m:&Value,binding:&Value,raw:&Value)->Result<(),String>{
        let nonce=binding["requestNonce"].as_str().ok_or("SOURCE_ORIGINAL_REQUEST_BINDING_REQUIRED")?;
        if binding["operation"]!=m["operation"] || binding["mappingDigest"]!=crate::protocol::hash_bytes(&canonical(m)?){return Err("SOURCE_REQUEST_BINDING_DENIED".into());}
        let signed=raw.get("sourceReceipt").ok_or("SOURCE_RECEIPT_MATERIAL_INCOMPLETE")?;
        let verified=self.verify_receipt(signed,m,nonce,m["operation"].as_str().ok_or("SOURCE_OPERATION_DENIED")?)?;
        if verified!=*raw{return Err("SOURCE_RECEIPT_PROJECTION_CHANGED".into());}Ok(())
    }
    fn query_transport_settled(&self) -> bool {
        true
    }
    fn once(&mut self, purpose: &str, m: &Value) -> Result<Value, String> {
        let mut entropy=[0u8;32];getrandom::fill(&mut entropy).map_err(|_|"SOURCE_NONCE_REQUIRED")?;
        let nonce:String=entropy.iter().map(|b|format!("{b:02x}")).collect();
        self.send_bound(purpose,m,&json!({"requestNonce":nonce,"operation":m["operation"],"mappingDigest":crate::protocol::hash_bytes(&canonical(m)?)}))
    }
}
impl FixedHttp {
    fn send_bound(&mut self,purpose:&str,m:&Value,request_binding:&Value)->Result<Value,String>{
        if m["origin"] != self.origin
            || m["credentialReference"]["objectId"] != self.credential_id
            || m["account"] != "phase2-scripted"
            || m["generation"] != "1"
        {
            return Err("SOURCE_IDENTITY_DENIED".into());
        }
        let deadline=std::time::Instant::now()+Duration::from_secs(10);
        let execute = purpose == "EXECUTE";
        let cancel = matches!(
            m["operation"].as_str(),
            Some("service.cancel.1" | "service.cancel.query.1")
        );
        if m["operation"]
            != match (execute, cancel) {
                (true, false) => "service.invoke.1",
                (true, true) => "service.cancel.1",
                (false, false) => "service.query.1",
                (false, true) => "service.cancel.query.1",
            }
        {
            return Err("SOURCE_OPERATION_DENIED".into());
        }
        let mut body = json!({"account":m["account"],"generation":m["generation"],"correlation":m["correlation"]});
        if execute && !cancel {
            body = json!({"account":m["account"],"generation":m["generation"],"clientCorrelation":m["correlation"],"input":m["input"],"maximum":m["maximum"]});
        }
        let nonce=request_binding["requestNonce"].as_str().ok_or("SOURCE_ORIGINAL_REQUEST_BINDING_REQUIRED")?;
        if nonce.len()!=64 || !nonce.bytes().all(|b|b.is_ascii_hexdigit()) || request_binding["operation"]!=m["operation"] || request_binding["mappingDigest"]!=crate::protocol::hash_bytes(&canonical(m)?){return Err("SOURCE_REQUEST_BINDING_DENIED".into());}
        let operation=m["operation"].as_str().ok_or("SOURCE_OPERATION_DENIED")?;
        body["requestNonce"]=nonce.into();body["operation"]=operation.into();
        let data = canonical(&body)?;
        let port = self.origin[17..]
            .parse::<u16>()
            .map_err(|_| "SOURCE_ORIGIN")?;
        let mut stream=crate::http_deadline::connect(&SocketAddr::from((Ipv4Addr::LOCALHOST,port)),deadline)?;
        let fault = if self.drop_next_reply {
            "X-Dev-Drop-Reply: 1\r\n"
        } else {
            ""
        };
        self.drop_next_reply = false;
        let route = if execute && cancel { "/cancel" } else if execute { "/invoke" } else { "/query" };
        let mut authenticated = b"agentos-fixed-service-request/2\0".to_vec();
        authenticated.extend_from_slice(route.as_bytes());
        authenticated.push(0);
        authenticated.extend_from_slice(&data);
        let request_mac = mac(self.token.as_bytes(), &authenticated);
        let header = format!(
            "POST {route} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: AgentOS-HMAC {request_mac}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{fault}\r\n", data.len()
        );
        crate::http_deadline::write(&mut stream,header.as_bytes(),deadline)?;
        crate::http_deadline::write(&mut stream,&data,deadline)?;
        let reply=crate::http_deadline::read(&mut stream,MAX_FRAME+8192,deadline)?;
        if reply.len() > MAX_FRAME + 8192 {
            return Err("SOURCE_FRAME_LIMIT".into());
        }
        let split = reply
            .windows(4)
            .position(|b| b == b"\r\n\r\n")
            .ok_or("SOURCE_REPLY_UNKNOWN")?;
        if split > 8192 {
            return Err("SOURCE_HEADER_LIMIT".into());
        }
        let headers = std::str::from_utf8(&reply[..split]).map_err(|_| "SOURCE_HEADER")?;
        if headers
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            != Some("200")
        {
            return Err("SOURCE_HTTP_STATUS_NO_RETRY".into());
        }
        let signed = parse_strict(&reply[split + 4..])?;
        self.verify_receipt(&signed,m,&nonce,operation)
    }
}
impl FixedHttp {
    pub fn verify_persisted_receipt(&self,raw:&Value,original_mapping:&Value)->Result<Value,String>{
        let binding=raw.get("sourceRequestBinding").ok_or("SOURCE_RECEIPT_MATERIAL_INCOMPLETE")?;
        let receipt=raw.get("sourceReceipt").ok_or("SOURCE_RECEIPT_MATERIAL_INCOMPLETE")?;
        if binding["mappingDigest"]!=crate::protocol::hash_bytes(&canonical(original_mapping)?){return Err("SOURCE_REQUEST_BINDING_DENIED".into());}
        let verified=self.verify_receipt(receipt,original_mapping,binding["requestNonce"].as_str().ok_or("SOURCE_RECEIPT_MATERIAL_INCOMPLETE")?,binding["operation"].as_str().ok_or("SOURCE_RECEIPT_MATERIAL_INCOMPLETE")?)?;
        if verified!=*raw{return Err("SOURCE_RECEIPT_PROJECTION_CHANGED".into());}Ok(verified)
    }
    pub fn verify_receipt(&self,signed:&Value,m:&Value,nonce:&str,operation:&str)->Result<Value,String> {
        let source = &signed["source"];
        let observed = signed["signature"].as_str().ok_or("SOURCE_SIGNATURE_REQUIRED")?;
        let signature = ed25519_dalek::Signature::from_bytes(&crate::federation_messages::unhex::<64>(observed)
            .map_err(|_| "SOURCE_SIGNATURE_INVALID")?);
        let binding=json!({"source":source,"requestNonce":signed["requestNonce"],"operation":signed["operation"]});
        let mut message = b"agentos-fixed-service-receipt/3\0".to_vec();
        message.extend_from_slice(&canonical(&binding)?);
        self.source_key.verify_strict(&message, &signature).map_err(|_| "SOURCE_SIGNATURE_INVALID")?;
        if signed["requestNonce"]!=nonce || signed["operation"]!=operation || m["operation"]!=operation {return Err("SOURCE_REQUEST_BINDING_DENIED".into());}
        let cancel=operation=="service.cancel.1" || operation=="service.cancel.query.1";
        for (key, target) in [
            ("account", "account"),
            ("generation", "generation"),
            ("clientCorrelation", "correlation"),
        ] {
            if source[key] != m[target] {
                return Err("SOURCE_IDENTITY_DENIED".into());
            }
        }
        Ok(
            json!({"knowledge":if source["knowledge"]=="NOT_FOUND" || cancel && source["cancelRequested"]!=true {"NOT_FOUND"}else{"CONFIRMED"},"businessKey":m["businessKey"],"parametersDigest":m["parametersDigest"],"service":source,"sourceSignature":signed["signature"],"sourceReceipt":signed,"sourceRequestBinding":{"requestNonce":nonce,"operation":operation,"mappingDigest":crate::protocol::hash_bytes(&canonical(m)?) }}),
        )
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn python_hmac_golden() {
        assert_eq!(
            super::mac(b"key", b"The quick brown fox jumps over the lazy dog"),
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
    }
}

#[cfg(test)] mod security51_receipt_tests{
 use super::*;use ed25519_dalek::{SigningKey,Signer};
 fn fixture()->(FixedHttp,Value,Value){let key=SigningKey::from_bytes(&[23;32]);let http=FixedHttp::new_pinned("http://127.0.0.1:1".into(),"cred".into(),"a".repeat(64),crate::federation_messages::hex(&key.verifying_key().to_bytes())).unwrap();let m=json!({"operation":"service.query.1","account":"phase2-scripted","generation":"1","correlation":"original","businessKey":"business","parametersDigest":"parameters"});let binding=json!({"source":{"account":"phase2-scripted","generation":"1","clientCorrelation":"original","knowledge":"NOT_FOUND"},"requestNonce":"a".repeat(64),"operation":"service.query.1"});let mut bytes=b"agentos-fixed-service-receipt/3\0".to_vec();bytes.extend(canonical(&binding).unwrap());let mut receipt=binding;receipt["signature"]=crate::federation_messages::hex(&key.sign(&bytes).to_bytes()).into();(http,m,receipt)}
 #[test] fn durable_material_survives_round_trip_and_offline_verifies(){let(h,m,s)=fixture();let raw=h.verify_receipt(&s,&m,&"a".repeat(64),"service.query.1").unwrap();let saved:Value=serde_json::from_slice(&canonical(&raw).unwrap()).unwrap();assert_eq!(h.verify_persisted_receipt(&saved,&m).unwrap(),raw);}
 #[test] fn original_mapping_nonce_and_projection_changes_rejected(){let(h,m,s)=fixture();let raw=h.verify_receipt(&s,&m,&"a".repeat(64),"service.query.1").unwrap();for field in 0..3{let mut changed=raw.clone();match field{0=>changed["sourceRequestBinding"]["requestNonce"]="b".repeat(64).into(),1=>changed["sourceRequestBinding"]["mappingDigest"]="ff".into(),_=>changed["knowledge"]="CONFIRMED".into()}assert!(h.verify_persisted_receipt(&changed,&m).is_err());}}
 #[test] fn legacy_incomplete_receipt_stays_unproven(){let(h,m,_)=fixture();assert_eq!(h.verify_persisted_receipt(&json!({"sourceSignature":"old"}),&m).unwrap_err(),"SOURCE_RECEIPT_MATERIAL_INCOMPLETE");}
}
