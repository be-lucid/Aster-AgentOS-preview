//! Bounded loopback RPC for the independent Q/S development processes. One request, no retries.
use crate::{
    protocol::{MAX_FRAME, canonical, parse_strict},
    shared_session::{random,identifier,proof,equal,EndpointIdentity,verify_service_challenge},
    protocol::hash_bytes,
    shared_protocol::Result,
};
use serde_json::{Value, json};
use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};
#[derive(Clone)]
pub struct SharedRpc {
    pub port: u16,
    pub token: String,
    pub expected_peer:EndpointIdentity,
}
impl SharedRpc {
    pub fn call(&self, method: &str, args: &Value) -> Result<Value> {
        if self.port == 0
            || self.token.len() != 64
            || !self.token.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("INVALID_SHARED_ENDPOINT".into());
        }
        let deadline=std::time::Instant::now()+Duration::from_secs(5);
        let key=hash_bytes(self.token.as_bytes());
        let challenge=json!({"credentialId":identifier(&key),"clientNonce":random()?});
        let answer=self.exchange("/challenge",&challenge,None,deadline)?;
        verify_service_challenge(&answer,&self.expected_peer,challenge["credentialId"].as_str().ok_or("INVALID_CONTRACT")?,challenge["clientNonce"].as_str().ok_or("INVALID_CONTRACT")?)?;
        let request=json!({"session":answer["session"],"serviceSignature":answer["serviceSignature"],"method":method,"args":args});
        let signature=proof(&key,"agentos-shared-request/4",&request)?;
        let response=self.exchange("/rpc",&request,Some(&signature),deadline)?;
        let expected=proof(&key,"agentos-shared-response/4",&json!({"request":request,"response":response["response"]}))?;
        if !equal(response["proof"].as_str().unwrap_or(""),&expected) {return Err("SHARED_SOURCE_IDENTITY_DENIED".into());}
        let v=&response["response"];
        if let Some(error)=v["error"].as_str(){return Err(error.into());}
        v.get("ok").cloned().ok_or("SHARED_TRANSPORT_UNKNOWN".into())
    }
    fn exchange(&self,route:&str,value:&Value,signature:Option<&str>,deadline:std::time::Instant)->Result<Value> {
        let body=canonical(value)?;
        if body.len()>MAX_FRAME {return Err("FRAME_LIMIT".into());}
        let mut socket=crate::http_deadline::connect(&SocketAddr::from((Ipv4Addr::LOCALHOST,self.port)),deadline)?;
        let header = format!(
            "POST {route} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: AgentOS-Session {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.port,
            signature.unwrap_or(""),
            body.len()
        );
        crate::http_deadline::write(&mut socket,header.as_bytes(),deadline)?;
        crate::http_deadline::write(&mut socket,&body,deadline)?;
        let response=crate::http_deadline::read(&mut socket,MAX_FRAME+8192,deadline)?;
        let cut = response
            .windows(4)
            .position(|b| b == b"\r\n\r\n")
            .ok_or("SHARED_TRANSPORT_UNKNOWN")?;
        if cut > 8192 || response.len() > MAX_FRAME + 8192 {
            return Err("FRAME_LIMIT".into());
        }
        let headers =
            std::str::from_utf8(&response[..cut]).map_err(|_| "SHARED_TRANSPORT_UNKNOWN")?;
        let mut lines = headers.split("\r\n");
        if lines.next() != Some("HTTP/1.1 200 OK") {
            return Err("SHARED_TRANSPORT_UNKNOWN".into());
        }
        let mut h = std::collections::BTreeMap::new();
        for line in lines {
            let (k, v) = line.split_once(':').ok_or("SHARED_TRANSPORT_UNKNOWN")?;
            if h.insert(k.trim().to_ascii_lowercase(), v.trim()).is_some() {
                return Err("SHARED_TRANSPORT_UNKNOWN".into());
            }
        }
        let bytes = &response[cut + 4..];
        if h.get("content-length").and_then(|s|s.parse::<usize>().ok())!=Some(bytes.len()) || h.contains_key("transfer-encoding") {return Err("SHARED_TRANSPORT_UNKNOWN".into());}
        parse_strict(bytes)
    }
}
