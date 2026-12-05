//! Independent shared-scope D owns the HTTP socket and durable once-only journal.
use agentos_kernel::{
    egress::{Authority, Egress, SendGrant},
    parse_strict,
    shared_egress::SharedRemoteTransport,
    shared_http::SharedRpc,
    shared_protocol::SharedPin,
};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    io::{self, BufRead, Read, Write},
    path::Path,
};
struct Bridge {
    input: io::BufReader<io::Stdin>,
}
impl Bridge {
    fn send(&mut self, v: &Value) -> Result<(), String> {
        let mut o = io::stdout().lock();
        writeln!(o, "{v}").map_err(|e| e.to_string())?;
        o.flush().map_err(|e| e.to_string())
    }
    fn read(&mut self) -> Result<Value, String> {
        let mut b = Vec::new();
        self.input
            .by_ref()
            .take(262_145)
            .read_until(b'\n', &mut b)
            .map_err(|e| e.to_string())?;
        parse_strict(&b)
    }
}
struct Parent<'a>(&'a RefCell<Bridge>);
impl Authority for Parent<'_> {
    fn recheck(&self, g: &SendGrant) -> Result<(), String> {
        let mut b = self.0.borrow_mut();
        b.send(&json!({"event":"recheck","grant":g}))?;
        if b.read()?["ok"] != true {
            return Err("DENIED".into());
        }
        Ok(())
    }
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let configuration=Path::new(args.get(2).ok_or("private source configuration required")?);
    let config=parse_strict(&agentos_kernel::private_storage::read_secret(configuration,262144)?)?;
    let endpoint = |name: &str| -> Result<SharedRpc, Box<dyn std::error::Error>> {
            Ok(SharedRpc {
                expected_peer: agentos_kernel::shared_session::EndpointIdentity{role:if name=="q"{"Q"}else{"SOURCE"}.into(),pin:serde_json::from_value(config[if name=="q"{"qPin"}else{"sourcePin"}].clone())?},
                port: u16::try_from(config[name]["port"].as_u64().ok_or("port required")?)?,
                token: config[name]["token"]
                    .as_str()
                    .ok_or("credential required")?
                    .into(),
            })
        };
    let q=endpoint("q")?;let source=endpoint("source")?;
    let mut d = Egress::open_private(
        Path::new(args.get(1).ok_or("D database required")?),
        1,
        true,
    )?;
    let bridge = RefCell::new(Bridge {
        input: io::BufReader::new(io::stdin()),
    });
    bridge
        .borrow_mut()
        .send(&json!({"ready":std::process::id()}))?;
    loop {
        let command = match bridge.borrow_mut().read() {
            Ok(v) => v,
            Err(e) if e.contains("frame") => break,
            Err(e) => return Err(e.into()),
        };
        let grant: SendGrant = serde_json::from_value(command["grant"].clone())?;
        let mut transport = SharedRemoteTransport {
            q: q.clone(),
            source: source.clone(),
            q_pin: serde_json::from_value::<SharedPin>(config["qPin"].clone())?,
            source_pin: serde_json::from_value::<SharedPin>(config["sourcePin"].clone())?,
            grant: grant.clone(),
            drop_reply: command["fault"] == "drop_source_reply",
        };
        let result = d.dispatch(
            &grant,
            &command["mapping"],
            &Parent(&bridge),
            &mut transport,
            command["fault"]
                .as_str()
                .filter(|s| *s != "drop_source_reply"),
        );
        bridge.borrow_mut().send(&match result {
            Ok(v) => json!({"result":v}),
            Err(e) => json!({"error":e}),
        })?;
    }
    Ok(())
}
