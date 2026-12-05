//! Private Q or source host. Authentication and roles come only from local configuration.
use agentos_kernel::{
    egress::SendGrant,
    parse_strict,
    protocol::{MAX_FRAME, hash_bytes},
    shared_authority::*,
    shared_protocol::*,
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, Read, Write},
    path::Path,
};
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Credential {
    token_hash: String,
    principal: String,
    role: String,
    domain: Option<String>,
    installation_id: Option<String>,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Configuration {
    issuer: String,
    tenant: String,
    scope: String,
    account: String,
    secret_hex: String,
    role: String,
    counterpart: SharedPin,
    credentials: Vec<Credential>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Packet {
    token: String,
    method: String,
    args: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Acquire {
    request_id: String,
    spec: SharedClaim,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Observe {
    request_id: String,
    proof: SignedFact<GateProof>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ClaimId {
    claim_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Install {
    request_id: String,
    receipt: SignedFact<ClaimReceipt>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Freeze {
    request_id: String,
    claim_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Accept {
    request_id: String,
    permit: SignedFact<ClaimReceipt>,
    grant: SendGrant,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Complete {
    request_id: String,
    invocation_id: String,
    claim_id: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Original {
    invocation_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    identity: SharedIdentity,
    parameters: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enroll {
    pin: SharedPin,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PaidQuery {
    request_id: String,
    grant: SendGrant,
    mapping: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct QueryBillLookup {
    attempt_id: String,
}
fn decode<T: DeserializeOwned>(value: Value) -> Result<T> {
    serde_json::from_value(value).map_err(|_| "INVALID_CONTRACT".into())
}
enum Backend {
    Q(Box<ClaimAuthority>),
    Source(Box<ConditionalSource>),
}
fn authorized(role: &str, method: &str) -> bool {
    match role {
        "ROOT" => matches!(method, "pin" | "enroll" | "fixture"),
        "DOMAIN_GATEWAY" => matches!(
            method,
            "acquire"
                | "permit"
                | "query-claim"
                | "accept"
                | "query-original"
                | "query-paid"
                | "query-bill"
        ),
        "GATE_ADMIN" => matches!(method, "install" | "freeze" | "query-gate"),
        "SOURCE_VERIFIER" => method == "observe",
        "Q_OWNER" => matches!(method, "close" | "query-claim"),
        "SOURCE_EXECUTOR" => method == "complete",
        _ => false,
    }
}
fn to_value<T: serde::Serialize>(v: T) -> Result<Value> {
    serde_json::to_value(v).map_err(|_| "INVALID_CONTRACT".into())
}
fn handle(backend: &mut Backend, config: &Configuration, packet: Packet) -> Result<Value> {
    let hash = hash_bytes(packet.token.as_bytes());
    let c = config
        .credentials
        .iter()
        .find(|c| {
            c.token_hash.len() == hash.len()
                && c.token_hash
                    .bytes()
                    .zip(hash.bytes())
                    .fold(0u8, |a, (b, d)| a | (b ^ d))
                    == 0
        })
        .ok_or("UNAUTHENTICATED")?;
    handle_authenticated(backend,c,packet.method,packet.args)
}
fn handle_authenticated(backend:&mut Backend,c:&Credential,method:String,a:Value)->Result<Value> {
    if !authorized(&c.role, &method) {
        return Err("DENIED".into());
    }
    let now = agentos_kernel::host::utc_now().map_err(|_|"TIME_UNTRUSTED")?;
    let domain = c.domain.as_deref().unwrap_or("");
    let method = method.as_str();
    match (backend, method) {
        (Backend::Q(q), "pin") => {
            if a != json!({}) {
                return Err("INVALID_CONTRACT".into());
            }
            to_value(q.pin())
        }
        (Backend::Source(s), "pin") => {
            if a != json!({}) {
                return Err("INVALID_CONTRACT".into());
            }
            to_value(s.pin())
        }
        (Backend::Q(q), "acquire") => {
            let a: Acquire = decode(a)?;
            if c.installation_id.as_deref() != Some(&a.spec.holder_installation) {
                return Err("SHARED_HOLDER_DENIED".into());
            }
            to_value(q.acquire(domain, &a.request_id, &a.spec, &now, None)?)
        }
        (Backend::Q(q), "observe") => {
            let a: Observe = decode(a)?;
            to_value(q.observe(&c.principal, &a.request_id, &a.proof, &now, None)?)
        }
        (Backend::Q(q), "close") => {
            let a: Observe = decode(a)?;
            to_value(q.close_for_owner(domain, &c.principal, &a.request_id, &a.proof, &now)?)
        }
        (Backend::Q(q), "query-claim" | "permit") => {
            let a: ClaimId = decode(a)?;
            if c.role == "Q_OWNER" {
                return to_value(q.query_for_owner(domain, &c.principal, &a.claim_id, &now)?);
            }
            let installation = c.installation_id.as_deref().unwrap_or("");
            if method == "permit" {
                to_value(q.permit_for_installation(domain, installation, &a.claim_id, &now)?)
            } else {
                to_value(q.query_for_installation(domain, installation, &a.claim_id, &now)?)
            }
        }
        (Backend::Source(s), "enroll") => {
            let a: Enroll = decode(a)?;
            s.enroll_q(a.pin)?;
            Ok(json!({"registered":true}))
        }
        (Backend::Source(s), "fixture") => {
            let a: Fixture = decode(a)?;
            s.register_fixture(&a.identity, &a.parameters)?;
            Ok(json!({"registered":true}))
        }
        (Backend::Source(s), "install") => {
            let a: Install = decode(a)?;
            to_value(s.install(&c.principal, &a.request_id, &a.receipt, None)?)
        }
        (Backend::Source(s), "freeze") => {
            let a: Freeze = decode(a)?;
            to_value(s.freeze(&c.principal, &a.request_id, &a.claim_id, None)?)
        }
        (Backend::Source(s), "query-gate") => {
            let a: ClaimId = decode(a)?;
            to_value(s.proof(&a.claim_id)?)
        }
        (Backend::Source(s), "accept") => {
            let a: Accept = decode(a)?;
            s.accept_for_installation(domain, c.installation_id.as_deref().ok_or("SHARED_HOLDER_DENIED")?, &a.request_id, &a.permit, &a.grant, &now, None)
        }
        (Backend::Source(s), "complete") => {
            let a: Complete = decode(a)?;
            match a.claim_id {
                Some(claim) => s.complete_for_claim(&c.principal, &a.request_id, &claim, &a.invocation_id, None),
                None => s.complete(&c.principal, &a.request_id, &a.invocation_id, None),
            }
        }
        (Backend::Source(s), "query-bill") => {
            let request: QueryBillLookup = decode(a)?;
            s.query_bill(
                domain,
                c.installation_id.as_deref().ok_or("SHARED_HOLDER_DENIED")?,
                &request.attempt_id,
            )
        }
        (Backend::Source(s), "query-paid") => {
            let a: PaidQuery = decode(a)?;
            let reply = s.query_paid(
                domain,
                c.installation_id.as_deref().ok_or("SHARED_HOLDER_DENIED")?,
                &a.request_id,
                &a.grant,
                &a.mapping,
                &now,
            )?;
            if reply["queryBill"]["body"]["holderInstallation"]
                != c.installation_id.as_deref().unwrap_or("")
            {
                return Err("SHARED_HOLDER_DENIED".into());
            }
            Ok(reply)
        }
        (Backend::Source(s), "query-original") => {
            let a: Original = decode(a)?;
            s.query_original_for_installation(domain,c.installation_id.as_deref().ok_or("SHARED_HOLDER_DENIED")?,&a.invocation_id)
        }
        _ => Err("UNSUPPORTED".into()),
    }
}
fn request_remaining(socket: &std::net::TcpStream, deadline: std::time::Instant) -> Result<()> {
    let remaining = deadline.checked_duration_since(std::time::Instant::now()).ok_or("REQUEST_DEADLINE")?;
    if remaining.is_zero() { return Err("REQUEST_DEADLINE".into()); }
    socket.set_read_timeout(Some(remaining)).map_err(|_| "TRANSPORT_UNKNOWN".into())
}
fn serve_http(
    mut socket: std::net::TcpStream,
    backend: &std::sync::Mutex<Backend>,
    config: &Configuration,
    sessions: &std::sync::Mutex<agentos_kernel::shared_session::SessionAuthority>,
    port: u16,
) -> Result<()> {
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .map_err(|_| "TRANSPORT_UNKNOWN")?;
    socket
        .set_write_timeout(Some(std::time::Duration::from_secs(5)))
        .map_err(|_| "TRANSPORT_UNKNOWN")?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut bytes = Vec::new();
    let cut = loop {
        request_remaining(&socket, deadline)?;
        let mut b = [0; 1];
        if socket.read(&mut b).map_err(|_| "TRANSPORT_UNKNOWN")? == 0 {
            return Err("TRANSPORT_UNKNOWN".into());
        }
        bytes.push(b[0]);
        if bytes.len() > 8192 {
            return Err("FRAME_LIMIT".into());
        }
        if bytes.ends_with(b"\r\n\r\n") {
            break bytes.len() - 4;
        }
    };
    let headers = std::str::from_utf8(&bytes[..cut]).map_err(|_| "INVALID_HTTP")?;
    let mut lines = headers.split("\r\n");
    let route=lines.next().ok_or("INVALID_HTTP")?;
    if route!="POST /rpc HTTP/1.1" && route!="POST /challenge HTTP/1.1" {
        return Err("INVALID_HTTP".into());
    }
    let mut fields = std::collections::BTreeMap::new();
    for line in lines {
        let (k, v) = line.split_once(':').ok_or("INVALID_HTTP")?;
        if fields
            .insert(k.trim().to_ascii_lowercase(), v.trim().to_string())
            .is_some()
        {
            return Err("INVALID_HTTP".into());
        }
    }
    if fields.get("host") != Some(&format!("127.0.0.1:{port}"))
        || fields.contains_key("transfer-encoding")
        || fields.get("content-type").map(String::as_str) != Some("application/json")
    {
        return Err("INVALID_HTTP".into());
    }
    let size = fields
        .get("content-length")
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|n| *n > 0 && *n <= MAX_FRAME)
        .ok_or("FRAME_LIMIT")?;
    let mut body = vec![0; size];
    let mut offset = 0;
    while offset < body.len() {
        request_remaining(&socket, deadline)?;
        let n = socket.read(&mut body[offset..]).map_err(|_| "TRANSPORT_UNKNOWN")?;
        if n == 0 { return Err("TRANSPORT_UNKNOWN".into()); }
        offset += n;
    }
    request_remaining(&socket, deadline)?;
    use agentos_kernel::shared_session::{identifier,proof};
    let request=parse_strict(&body)?;
    let mut sessions=sessions.lock().map_err(|_|"SHARED_RECOVERY_ONLY")?;

    let value=if route=="POST /challenge HTTP/1.1" {
        let c=config.credentials.iter().find(|c|request["credentialId"]==identifier(&c.token_hash)).ok_or("UNAUTHENTICATED")?;
        let nonce=request["clientNonce"].as_str().ok_or("INVALID_CONTRACT")?;
        sessions.issue(&identifier(&c.token_hash),nonce)?
    } else {
        let session=&request["session"];
        let c=config.credentials.iter().find(|c|session["credentialId"]==identifier(&c.token_hash)).ok_or("UNAUTHENTICATED")?;
        let auth=fields.get("authorization").and_then(|s|s.strip_prefix("AgentOS-Session ")).ok_or("UNAUTHENTICATED")?;
        sessions.authenticate(&request,&c.token_hash,auth)?;
        drop(sessions);
        let result=handle_authenticated(&mut *backend.lock().map_err(|_|"SHARED_RECOVERY_ONLY")?,c,request["method"].as_str().ok_or("INVALID_CONTRACT")?.to_string(),request["args"].clone());
        let response=match result {Ok(v)=>json!({"ok":v}),Err(e)=>json!({"error":e})};
        json!({"proof":proof(&c.token_hash,"agentos-shared-response/4",&json!({"request":request,"response":response}))?,"response":response})
    };
    let bytes=agentos_kernel::canonical(&value)?;
    if bytes.len()>MAX_FRAME {return Err("FRAME_LIMIT".into());}
    let h = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    socket
        .write_all(h.as_bytes())
        .and_then(|_| socket.write_all(&bytes))
        .map_err(|_| "TRANSPORT_UNKNOWN")?;
    Ok(())
}
fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let configuration=Path::new(args.get(2).ok_or("private configuration required")?);
    agentos_kernel::private_storage::validate_secret(configuration)?;
    let database=Path::new(args.get(1).ok_or("independent database required")?);
    let config: Configuration = decode(parse_strict(&agentos_kernel::private_storage::read_secret(configuration,262144)?)?)?;
    let cfg = SharedConfiguration {
        issuer: config.issuer.clone(),
        tenant: config.tenant.clone(),
        scope: config.scope.clone(),
        account: config.account.clone(),
        secret: agentos_kernel::federation_messages::unhex::<32>(&config.secret_hex)?,
    };
    let init = args.get(3).is_some_and(|v| v == "--initialize-dev-shared");
    let mut backend = match config.role.as_str() {
        "Q" => Backend::Q(Box::new(ClaimAuthority::open(
            database,
            cfg,
            config.counterpart.clone(),
            init,
        )?)),
        "SOURCE" => Backend::Source(Box::new(ConditionalSource::open(
            database,
            cfg,
            config.counterpart.clone(),
            init,
        )?)),
        _ => return Err("INVALID_SHARED_ROLE".into()),
    };
    if let Some(port) = args
        .iter()
        .find_map(|s| s.strip_prefix("--listen-loopback="))
        .map(str::parse::<u16>)
        .transpose()?
    {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))?;
        let port = listener.local_addr()?.port();
        writeln!(
            io::stdout(),
            "{}",
            json!({"ready":std::process::id(),"port":port})
        )?;
        io::stdout().flush()?;
        let pin=match &backend{Backend::Q(q)=>q.pin(),Backend::Source(s)=>s.pin()};
        let identity=agentos_kernel::shared_session::EndpointIdentity{role:config.role.clone(),pin};
        let key=ed25519_dalek::SigningKey::from_bytes(&agentos_kernel::federation_messages::unhex::<32>(&config.secret_hex)?);
        let sessions=std::sync::Arc::new(std::sync::Mutex::new(agentos_kernel::shared_session::SessionAuthority::new(identity,key,1024)?));
        let backend = std::sync::Arc::new(std::sync::Mutex::new(backend));
        let config = std::sync::Arc::new(config);
        let active = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for socket in listener.incoming() {
            let socket = socket?;
            if active.load(std::sync::atomic::Ordering::Acquire) >= 16 { drop(socket); continue; }
            active.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            let (backend, config, active, sessions) = (backend.clone(), config.clone(), active.clone(), sessions.clone());
            let _ = std::thread::spawn(move || {
                struct Slot(std::sync::Arc<std::sync::atomic::AtomicUsize>);
                impl Drop for Slot { fn drop(&mut self) { self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel); } }
                let _slot = Slot(active);
                let _ = serve_http(socket, &backend, &config, &sessions, port);
            });
        }
        return Ok(());
    }
    let mut input = io::BufReader::new(io::stdin());
    let mut output = io::stdout();
    loop {
        let mut bytes = Vec::new();
        if input
            .by_ref()
            .take((MAX_FRAME + 1) as u64)
            .read_until(b'\n', &mut bytes)?
            == 0
        {
            break;
        }
        let result = parse_strict(&bytes)
            .and_then(decode::<Packet>)
            .and_then(|p| handle(&mut backend, &config, p));
        let result = match result {
            Ok(v) => json!({"ok":v}),
            Err(e) => json!({"error":e}),
        };
        let bytes = agentos_kernel::canonical(&result)?;
        if bytes.len() > MAX_FRAME {
            return Err("RESPONSE_FRAME_LIMIT".into());
        }
        output.write_all(&bytes)?;
        output.write_all(b"\n")?;
        output.flush()?;
    }
    Ok(())
}
