//! Independent D owns the HTTP socket and durable once-only journal.
use agentos_kernel::{
    egress::{Authority, Egress, SendGrant},
    parse_strict,
    service_http::FixedHttp,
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
    let s = |k: &str| {
        config[k]
            .as_str()
            .ok_or("source configuration field required")
    };
    let mut transport = FixedHttp::new_pinned(
        s("origin")?.into(),
        s("credentialId")?.into(),
        s("token")?.into(),
        s("sourcePublicKey")?.into(),
    )?;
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
        transport.drop_next_reply = command["fault"] == "drop_source_reply";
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
