use agentos_kernel::{
    egress::Transport,
    protocol::canonical,
    service_http::FixedHttp,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    net::TcpListener,
    thread,
};
fn exchange(status: &str, source: Value, signature_valid: bool) -> Result<Value, String> {
    exchange_mode(status,source,if signature_valid {"valid"}else{"invalid"})
}
fn exchange_mode(status: &str, source: Value, mode: &str) -> Result<Value, String> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let token = "a".repeat(64);
    let signing = SigningKey::from_bytes(&[7; 32]);
    let public_key = agentos_kernel::federation_messages::hex(&signing.verifying_key().to_bytes());
    let status = status.to_string();
    let mode=mode.to_owned();
    let server_token=token.clone();
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        let mut buf = [0; 4096];
        loop {
            let n = socket.read(&mut buf).unwrap();
            request.extend_from_slice(&buf[..n]);
            if let Some(split) = request.windows(4).position(|s| s == b"\r\n\r\n") {
                let header = String::from_utf8_lossy(&request[..split]);
                let length: usize = header
                    .lines()
                    .find_map(|l| l.strip_prefix("Content-Length: "))
                    .unwrap()
                    .parse()
                    .unwrap();
                if request.len() >= split + 4 + length {
                    break;
                }
            }
        }
        let split=request.windows(4).position(|s|s==b"\r\n\r\n").unwrap();
        let headers=String::from_utf8_lossy(&request[..split]);
        assert!(!headers.contains("Bearer"));assert!(!headers.contains(&"a".repeat(64)));
        let authenticator=headers.lines().find_map(|l|l.strip_prefix("Authorization: AgentOS-HMAC ")).expect("request authentication missing");
        let mut message=b"agentos-fixed-service-request/2\0/query\0".to_vec();message.extend_from_slice(&request[split+4..]);
        assert_eq!(authenticator,agentos_kernel::service_http::mac("a".repeat(64).as_bytes(),&message));
        let request_body:Value=serde_json::from_slice(&request[split+4..]).unwrap();
        let mut envelope=json!({"source":source,"requestNonce":request_body["requestNonce"],"operation":request_body["operation"]});
        let mut signed_message=b"agentos-fixed-service-receipt/3\0".to_vec();signed_message.extend(canonical(&envelope).unwrap());
        let signature=match mode.as_str() {
            "valid"=>agentos_kernel::federation_messages::hex(&signing.sign(&signed_message).to_bytes()),
            "wrong-key"=>agentos_kernel::federation_messages::hex(&SigningKey::from_bytes(&[8;32]).sign(&signed_message).to_bytes()),
            "bearer-forgery"=>agentos_kernel::service_http::mac(server_token.as_bytes(),&signed_message),
            "request-mac-forgery"=>agentos_kernel::service_http::mac(authenticator.as_bytes(),&signed_message),
            "malformed"=>"g".repeat(128),
            _=>"0".repeat(128),
        };
        envelope["signature"]=signature.into();let bytes=canonical(&envelope).unwrap();
        write!(socket,"HTTP/1.1 {status}\r\nContent-Length: {}\r\nLocation: http://127.0.0.1:{port}/again\r\nConnection: close\r\n\r\n",bytes.len()).unwrap();
        socket.write_all(&bytes).unwrap();
        drop(socket);
        listener.set_nonblocking(true).unwrap();
        assert!(
            listener.accept().is_err(),
            "implicit retry/redirect sent another request"
        );
    });
    let mut transport = FixedHttp::new_pinned(
        format!("http://127.0.0.1:{port}"),
        "credential".into(),
        token,
        public_key,
    )
    .unwrap();
    let mapping = json!({"origin":format!("http://127.0.0.1:{port}"),"credentialReference":{"objectId":"credential"},"account":"phase2-scripted","generation":"1","correlation":"original","operation":"service.query.1","businessKey":"original-effect","parametersDigest":"original-digest"});
    let result = transport.once("QUERY", &mapping);
    server.join().unwrap();
    result
}
#[test]
fn authenticated_original_query_and_not_found_do_not_assert_absence() {
    let source = json!({"account":"phase2-scripted","generation":"1","clientCorrelation":"original","knowledge":"NOT_FOUND","neverAccepted":false});
    let result = exchange("200 OK", source, true).unwrap();
    assert_eq!(result["knowledge"], "NOT_FOUND");
    assert_eq!(result["service"]["neverAccepted"], false);
}
#[test]
fn forged_signature_wrong_account_generation_and_correlation_are_denied() {
    let source = json!({"account":"phase2-scripted","generation":"1","clientCorrelation":"original","knowledge":"TERMINAL"});
    assert!(
        exchange("200 OK", source.clone(), false)
            .unwrap_err()
            .contains("SIGNATURE")
    );
    for (field, value) in [
        ("account", "foreign"),
        ("generation", "2"),
        ("clientCorrelation", "other"),
    ] {
        let mut bad = source.clone();
        bad[field] = json!(value);
        assert_eq!(
            exchange("200 OK", bad, true).unwrap_err(),
            "SOURCE_IDENTITY_DENIED"
        );
    }
}
#[test]
fn redirect_and_authentication_errors_never_retry_or_refresh() {
    for status in [
        "307 Temporary Redirect",
        "401 Unauthorized",
        "503 Unavailable",
    ] {
        assert_eq!(
            exchange(status, json!({}), true).unwrap_err(),
            "SOURCE_HTTP_STATUS_NO_RETRY"
        );
    }
}
#[test]
fn endpoint_cannot_forge_a_receipt_with_the_bearer_it_received() {
    let source=json!({"account":"phase2-scripted","generation":"1","clientCorrelation":"original","knowledge":"TERMINAL"});
    for mode in ["bearer-forgery","request-mac-forgery","wrong-key","malformed"] {
        let error=exchange_mode("200 OK",source.clone(),mode).unwrap_err();
        assert!(error.contains("SIGNATURE"),"unexpected rejection for {mode}: {error}");
    }
}
#[test]
fn legacy_transport_without_a_separate_source_pin_is_fail_closed() {
    assert!(matches!(FixedHttp::new("http://127.0.0.1:1".into(),"credential".into(),"a".repeat(64)),Err(_)),"un-pinned transport still trusts an endpoint holding only its bearer");
}
#[test]
fn malformed_source_public_key_is_rejected_before_connect() {
    for key in ["", "g", &"g".repeat(64), &"a".repeat(63)] {
        assert!(FixedHttp::new_pinned("http://127.0.0.1:1".into(),"credential".into(),"a".repeat(64),key.into()).is_err());
    }
}
