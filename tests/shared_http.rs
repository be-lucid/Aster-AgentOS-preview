use agentos_kernel::shared_http::SharedRpc;
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
#[test]
fn forged_loopback_response_is_denied_after_one_transport_request() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        seen.fetch_add(1, Ordering::SeqCst);
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut bytes = Vec::new();
        loop {
            let mut b = [0; 1];
            socket.read_exact(&mut b).unwrap();
            bytes.push(b[0]);
            if bytes.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let header = String::from_utf8(bytes).unwrap();
        let size: usize = header
            .lines()
            .find_map(|s| s.strip_prefix("Content-Length: "))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let mut body = vec![0; size];
        socket.read_exact(&mut body).unwrap();
        assert!(header.starts_with("POST /challenge "));
        assert!(!header.contains(&"a".repeat(64)));
        assert!(!header.contains("Bearer"));
        let value:serde_json::Value=serde_json::from_slice(&body).unwrap();
        assert!(value.get("method").is_none() && value.get("args").is_none());
        let response = b"{\"ok\":{\"knowledge\":\"CONFIRMED\"}}";
        write!(socket,"HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Shared-Mac: {}\r\nConnection: close\r\n\r\n",response.len(),"0".repeat(64)).unwrap();
        socket.write_all(response).unwrap();
    });
    let rpc = SharedRpc {
        expected_peer: peer(),
        port,
        token: "a".repeat(64),
    };
    assert_eq!(
        rpc.call(
            "query-original",
            &serde_json::json!({"invocationId":"original"})
        )
        .unwrap_err(),
        "SHARED_SOURCE_IDENTITY_DENIED"
    );
    server.join().unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 1);
}
#[test]
fn header_injection_is_rejected_before_connect() {
    let rpc = SharedRpc {
        expected_peer:peer(),
        port: 1,
        token: "a\r\nAuthorization: Bearer b".into(),
    };
    assert_eq!(
        rpc.call("pin", &serde_json::json!({})).unwrap_err(),
        "INVALID_SHARED_ENDPOINT"
    );
}

fn peer()->agentos_kernel::shared_session::EndpointIdentity{agentos_kernel::shared_session::EndpointIdentity{role:"Q".into(),pin:agentos_kernel::shared_protocol::SharedPin{issuer:"q".into(),installation_id:"a".repeat(32),public_key:"11".repeat(32)}}}
