//! Mutual one-use challenge binding. Only credential identifiers cross the wire.
use crate::{protocol::{canonical,hash_bytes},service_http::mac};
use serde_json::Value;
pub fn random() -> Result<String,String> {
    let mut raw=[0u8;32];getrandom::fill(&mut raw).map_err(|_|"SHARED_ENTROPY_REQUIRED")?;
    Ok(raw.iter().map(|b|format!("{b:02x}")).collect())
}
pub fn identifier(key:&str)->String {hash_bytes(key.as_bytes())}
pub fn proof(key:&str,domain:&str,value:&Value)->Result<String,String> {
    let mut bytes=domain.as_bytes().to_vec();bytes.push(0);bytes.extend(canonical(value)?);Ok(mac(key.as_bytes(),&bytes))
}
pub fn equal(a:&str,b:&str)->bool {a.len()==b.len() && a.bytes().zip(b.bytes()).fold(0u8,|x,(y,z)|x|(y^z))==0}

use crate::shared_protocol::SharedPin;
use ed25519_dalek::{Signature,Signer,SigningKey,VerifyingKey};
use serde::{Serialize,Deserialize};
use serde_json::json;
use std::{collections::BTreeMap,time::{Instant,Duration}};
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointIdentity {pub role:String,pub pin:SharedPin}
fn signing_bytes(session:&Value)->Result<Vec<u8>,String>{let mut v=b"agentos-shared-service/4\0".to_vec();v.extend(canonical(session)?);Ok(v)}
pub fn verify_service_challenge(answer:&Value,expected:&EndpointIdentity,id:&str,nonce:&str)->Result<(),String>{
    let session=&answer["session"];
    if session["service"]!=serde_json::to_value(expected).map_err(|_|"INVALID_CONTRACT")? || session["credentialId"]!=id || session["clientNonce"]!=nonce {return Err("SHARED_SOURCE_IDENTITY_DENIED".into());}
    let key=VerifyingKey::from_bytes(&crate::federation_messages::unhex::<32>(&expected.pin.public_key)?).map_err(|_|"SHARED_SOURCE_IDENTITY_DENIED")?;
    let sig=Signature::from_bytes(&crate::federation_messages::unhex::<64>(answer["serviceSignature"].as_str().ok_or("SHARED_SOURCE_IDENTITY_DENIED")?)?);
    key.verify_strict(&signing_bytes(session)?,&sig).map_err(|_|"SHARED_SOURCE_IDENTITY_DENIED".into())
}
pub struct SessionAuthority {identity:EndpointIdentity,key:SigningKey,epoch:String,start:Instant,capacity:usize,used:BTreeMap<String,BTreeMap<String,u128>>}
impl SessionAuthority {
    pub fn new(identity:EndpointIdentity,key:SigningKey,capacity:usize)->Result<Self,String>{
        if !matches!(identity.role.as_str(),"Q"|"SOURCE")||capacity==0||crate::federation_messages::hex(&key.verifying_key().to_bytes())!=identity.pin.public_key{return Err("SHARED_SOURCE_IDENTITY_DENIED".into());}
        Ok(Self{identity,key,epoch:random()?,start:Instant::now(),capacity,used:BTreeMap::new()})
    }
    pub fn issue(&self,id:&str,nonce:&str)->Result<Value,String>{
        if [id,nonce].iter().any(|s|s.len()!=64||!s.bytes().all(|b|b.is_ascii_hexdigit())){return Err("INVALID_CONTRACT".into());}
        let session=json!({"service":self.identity,"serverEpoch":self.epoch,"sessionId":random()?,"credentialId":id,"clientNonce":nonce,"serverNonce":random()?,"expiresMillis":(self.start.elapsed()+Duration::from_secs(5)).as_millis().to_string()});
        let sig=self.key.sign(&signing_bytes(&session)?);Ok(json!({"serviceSignature":crate::federation_messages::hex(&sig.to_bytes()),"session":session}))
    }
    pub fn authenticate(&mut self,request:&Value,key_hash:&str,request_mac:&str)->Result<(),String>{
        let session=&request["session"];let id=identifier(key_hash);
        verify_service_challenge(request,&self.identity,&id,session["clientNonce"].as_str().ok_or("UNAUTHENTICATED")?)?;
        let now=self.start.elapsed().as_millis();let expires=session["expiresMillis"].as_str().and_then(|s|s.parse::<u128>().ok()).ok_or("UNAUTHENTICATED")?;
        if session["serverEpoch"]!=self.epoch||expires<=now||expires>now+5000{return Err("SHARED_SESSION_EXPIRED".into());}
        if !equal(request_mac,&proof(key_hash,"agentos-shared-request/4",request)?){return Err("UNAUTHENTICATED".into());}
        // Only a fully authenticated request can allocate or consume replay state.
        let used=self.used.entry(id).or_default();used.retain(|_,until|*until>now);
        let sid=session["sessionId"].as_str().ok_or("UNAUTHENTICATED")?;
        if used.contains_key(sid){return Err("SHARED_SESSION_REPLAY".into());}
        if used.len()>=self.capacity{return Err("SHARED_SESSION_LIMIT".into());}used.insert(sid.to_string(),expires);Ok(())
    }
    pub fn used_count(&self,id:&str)->usize{self.used.get(id).map_or(0,BTreeMap::len)}
}
#[cfg(test)] mod security51_tests{
 use super::*;
 fn authority()->SessionAuthority{let key=SigningKey::from_bytes(&[17;32]);let pin=SharedPin{issuer:"q".into(),installation_id:"a".repeat(32),public_key:crate::federation_messages::hex(&key.verifying_key().to_bytes())};SessionAuthority::new(EndpointIdentity{role:"Q".into(),pin},key,2).unwrap()}
 fn request(a:&SessionAuthority,key:&str)->Value{let c=a.issue(&identifier(key),&"a".repeat(64)).unwrap();json!({"session":c["session"],"serviceSignature":c["serviceSignature"],"method":"query-claim","args":{}})}
 #[test] fn invalid_mac_does_not_consume(){let mut a=authority();let key="k";let r=request(&a,key);assert!(a.authenticate(&r,key,"bad").is_err());assert_eq!(a.used_count(&identifier(key)),0);a.authenticate(&r,key,&proof(key,"agentos-shared-request/4",&r).unwrap()).unwrap();assert!(a.authenticate(&r,key,&proof(key,"agentos-shared-request/4",&r).unwrap()).is_err());}
 #[test] fn issue_allocates_no_pending_and_capacity_is_per_identity(){let mut a=authority();for _ in 0..4{a.issue(&identifier("a"),&"a".repeat(64)).unwrap();}assert_eq!(a.used_count(&identifier("a")),0);for _ in 0..2{let r=request(&a,"a");a.authenticate(&r,"a",&proof("a","agentos-shared-request/4",&r).unwrap()).unwrap();}let r=request(&a,"a");assert!(a.authenticate(&r,"a",&proof("a","agentos-shared-request/4",&r).unwrap()).is_err());let r=request(&a,"b");a.authenticate(&r,"b",&proof("b","agentos-shared-request/4",&r).unwrap()).unwrap();}
 #[test] fn wrong_role_issuer_installation_key_rejected_before_arguments(){let a=authority();let c=a.issue(&identifier("a"),&"a".repeat(64)).unwrap();for field in 0..4{let mut other=a.identity.clone();match field{0=>other.role="SOURCE".into(),1=>other.pin.issuer="wrong".into(),2=>other.pin.installation_id="b".repeat(32),_=>other.pin.public_key="ff".repeat(32)}assert!(verify_service_challenge(&c,&other,&identifier("a"),&"a".repeat(64)).is_err());}}
}
