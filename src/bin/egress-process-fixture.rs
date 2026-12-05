//! Isolated test D process. Stdio courier is a fault harness, not product IPC.
use agentos_kernel::{
    egress::{Authority, Cut, Egress, SendGrant, Transport},
    protocol::{MAX_FRAME, parse_strict},
};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    io::{self, BufRead, Read, Write},
    path::Path,
};
struct Courier {
    input: io::BufReader<io::Stdin>,
    output: io::Stdout,
}
impl Courier {
    fn read(&mut self) -> Result<Option<Value>, String> {
        let mut bytes = Vec::new();
        let n = self
            .input
            .by_ref()
            .take((MAX_FRAME + 1) as u64)
            .read_until(b'\n', &mut bytes)
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(None);
        }
        if n > MAX_FRAME {
            return Err("FRAME_LIMIT".into());
        }
        parse_strict(&bytes).map(Some)
    }
    fn write(&mut self, value: &Value) -> Result<(), String> {
        writeln!(self.output, "{value}").map_err(|e| e.to_string())?;
        self.output.flush().map_err(|e| e.to_string())
    }
    fn rpc(&mut self, value: Value) -> Result<Value, String> {
        self.write(&value)?;
        let response = self.read()?.ok_or("COURIER_CLOSED")?;
        if let Some(error) = response.get("error") {
            return Err(error.to_string());
        }
        Ok(response["ok"].clone())
    }
}
struct Parent<'a>(&'a RefCell<Courier>, Option<&'a str>, bool);
impl Authority for Parent<'_> {
    fn recheck_first_send(&self, authorization:&Value) -> Result<(),String> {
        let result=self.0.borrow_mut().rpc(json!({"event":"recheck-first-send","authorization":authorization}))?;
        if result!=true {return Err("DENIED".into());} Ok(())
    }
    fn recheck(&self, g: &SendGrant) -> Result<(), String> {
        let result = self
            .0
            .borrow_mut()
            .rpc(json!({"event":"recheck","grant":g}))?;
        if result != true {
            return Err("DENIED".into());
        }
        Ok(())
    }

    fn control_at(&self, boundary: &str, install: &mut dyn FnMut(&Cut) -> Result<Value, String>) -> Result<(), String> {
        if self.1 == Some(boundary) {
            let mut channel = self.0.borrow_mut();
            channel.write(&json!({"event":boundary}))?;
            loop {
                let frame = channel.read()?.ok_or("COURIER_CLOSED")?;
                if frame == json!({"resume":true}) { break; }
                let cut = serde_json::from_value(frame["installCut"].clone()).map_err(|_|"INVALID_CUT")?;
                let reply = match install(&cut) {
                    Ok(result) => json!({"result":result}),
                    Err(error) => json!({"error":error}),
                };
                channel.write(&reply)?;
            }
        }
        if self.2 && boundary == "beforeConsume" {
            sync_cuts(self.0, install)?;
        }
        Ok(())
    }
}
fn sync_cuts(channel: &RefCell<Courier>, install: impl FnMut(&Cut) -> Result<Value, String>) -> Result<usize, String> {
    agentos_kernel::purchase_cut_delivery::synchronize_purchase_cuts(
        |method, args| channel.borrow_mut().rpc(json!({"event":"purchase-cut-rpc","method":method,"args":args})),
        install,
    )
}
impl Transport for Parent<'_> {
    fn once_first_send(&mut self,purpose:&str,mapping:&Value,authorization:&Value)->Result<Value,String> {
        let grant:SendGrant=serde_json::from_value(authorization["grant"].clone()).map_err(|_|"FIRST_SEND_INVALID_AUTHORIZATION")?;
        self.0.borrow_mut().rpc(json!({"event":"transport-first-send","purpose":purpose,"mapping":mapping,
            "actualSenderFence":grant.sender_fence.to_string(),"authorizationRef":authorization["authorizationRef"],
            "authorization":authorization}))
    }
    fn once(&mut self, purpose: &str, mapping: &Value) -> Result<Value, String> {
        self.0
            .borrow_mut()
            .rpc(json!({"event":"transport","purpose":purpose,"mapping":mapping}))
    }
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).ok_or("D database required")?;
    let fence = args.get(2).ok_or("fence required")?.parse::<i64>()?;
    // Only the owned-process test harness may supply this witnessed-exit assertion.
    let fenced = args
        .get(3)
        .is_some_and(|x| x == "OWNED_OLD_PROCESS_EXITED_OR_FRESH");
    let mut d = Egress::open(Path::new(path), fence, fenced)?;
    let channel = RefCell::new(Courier {
        input: io::BufReader::new(io::stdin()),
        output: io::stdout(),
    });
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|_| "nonce unavailable")?;
    let instance_nonce = agentos_kernel::protocol::hash_bytes(&nonce);
    channel
        .borrow_mut()
        .write(&json!({"ready":std::process::id(),"instanceNonce":instance_nonce}))?;
    loop {
        let Some(command) = channel.borrow_mut().read()? else {
            break;
        };
        if command["syncPurchaseCuts"] == true {
            let reply = match sync_cuts(&channel, |cut| d.install_s2_cut(cut)) {
                Ok(count) => json!({"result":count}),
                Err(error) => json!({"error":error}),
            };
            channel.borrow_mut().write(&reply)?;
            continue;
        }
        if let Some(body) = command.get("installCut") {
            let cut = serde_json::from_value(body.clone())?;
            let reply = match d.install_s2_cut(&cut) {
                Ok(v) => json!({"result":v}), Err(e) => json!({"error":e}),
            };
            channel.borrow_mut().write(&reply)?;
            continue;
        }
        let authority=Parent(&channel,command["checkpoint"].as_str(),command["pullPurchaseCuts"] == true);
        let mut transport=Parent(&channel,None,false);
        let result = if let Some(envelope)=command.get("firstSendAuthorization") {
            if command.get("grant").is_some() {Err("AMBIGUOUS_FIRST_SEND_COMMAND".into())}
            else if let Some(clock)=command["fixtureClock"].as_str() {
                d.dispatch_first_send_with_clock(envelope,&command["mapping"],&authority,&mut transport,command["fault"].as_str(),&||Ok(clock.into()))
            } else {d.dispatch_first_send(envelope,&command["mapping"],&authority,&mut transport,command["fault"].as_str())}
        } else {
            let grant:SendGrant=serde_json::from_value(command["grant"].clone())?;
            if let Some(clock)=command["fixtureClock"].as_str() {
                d.dispatch_with_clock(&grant,&command["mapping"],&authority,&mut transport,command["fault"].as_str(),&||Ok(clock.into()))
            } else {d.dispatch(&grant,&command["mapping"],&authority,&mut transport,command["fault"].as_str())}
        };
        let response = match result {
            Ok(value) => json!({"result":value}),
            Err(error) => json!({"error":error}),
        };
        channel.borrow_mut().write(&response)?;
    }
    Ok(())
}
