use agentos_kernel::egress::*;
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};
pub struct IndependentD {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    pub transports: usize,
    instance_nonce: String,
}
impl IndependentD {
    pub fn identity(&self) -> Value {
        json!({"pid":self.child.id().to_string(),"instanceNonce":self.instance_nonce})
    }
    pub fn stop_with_receipt(&mut self) -> Value {
        let pid = self.child.id();
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        json!({"version":"owned-egress-exit-1","pid":pid.to_string(),"instanceNonce":self.instance_nonce,"waitCompleted":true,"profile":"FIXED_EGRESS_NO_CHILDREN"})
    }
    pub fn restart_with_receipt(mut self, path: &Path, fence: i64) -> (Self, Value) {
        let pid = self.child.id();
        let receipt = self.stop_with_receipt();
        println!(
            "D_PROCESS_EXIT_WITNESS {}",
            json!({"oldPid":pid,"waitCompleted":true,"exitSuccess":false})
        );
        (Self::start(path, fence), receipt)
    }
    pub fn is_alive(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }
    /// Pause an actual D after SEND_STARTED and its last B recheck, before transport.
    pub fn hold_transport(
        &mut self,
        g: &SendGrant,
        mapping: &Value,
        authority: &dyn Authority,
    ) -> Result<Value, String> {
        self.write(&json!({"grant":g,"mapping":mapping}))?;
        let check = self.read()?;
        if check["event"] != "recheck" {
            return Err("EXPECTED_RECHECK".into());
        }
        let grant: SendGrant =
            serde_json::from_value(check["grant"].clone()).map_err(|e| e.to_string())?;
        authority.recheck(&grant)?;
        self.write(&json!({"ok":true}))?;
        let transport = self.read()?;
        if transport["event"] != "transport" || transport["mapping"] != *mapping {
            return Err("EXPECTED_ORIGINAL_TRANSPORT".into());
        }
        Ok(transport)
    }
    pub fn release_transport(
        &mut self,
        held: &Value,
        source: &mut dyn Transport,
    ) -> Result<Value, String> {
        self.transports += 1;
        let reply = match source.once(
            held["purpose"].as_str().ok_or("INVALID_PURPOSE")?,
            &held["mapping"],
        ) {
            Ok(v) => json!({"ok":v}),
            Err(e) => json!({"error":e}),
        };
        self.write(&reply)?;
        let done = self.read()?;
        if let Some(error) = done.get("error") {
            Err(error.to_string())
        } else {
            Ok(done["result"].clone())
        }
    }
    pub fn hold_at(&mut self, grant: &SendGrant, mapping: &Value, authority: &dyn Authority, clock: &str, checkpoint: &str) {
        self.hold_at_with_cuts(grant, mapping, authority, clock, checkpoint, false);
    }
    pub fn hold_at_with_cuts(&mut self, grant: &SendGrant, mapping: &Value, authority: &dyn Authority, clock: &str, checkpoint: &str, pull: bool) {
        self.write(&json!({"grant":grant,"mapping":mapping,"fixtureClock":clock,"checkpoint":checkpoint,"pullPurchaseCuts":pull})).unwrap();
        if checkpoint != "beforeRecheck" {
            let frame = self.read().unwrap();
            assert_eq!(frame["event"],"recheck");
            let observed:SendGrant = serde_json::from_value(frame["grant"].clone()).unwrap();
            assert_eq!(observed.attempt_id,grant.attempt_id);
            authority.recheck(&observed).unwrap();
            self.write(&json!({"ok":true})).unwrap();
        }
        assert_eq!(self.read().unwrap(),json!({"event":checkpoint}));
    }
    pub fn run_purchase_cut_rpc(&mut self, resume: bool, mut host: impl FnMut(&str, Value) -> Result<Value, String>) -> Value {
        self.write(&if resume { json!({"resume":true}) } else { json!({"syncPurchaseCuts":true}) }).unwrap();
        loop {
            let frame = self.read().unwrap();
            if frame["event"] != "purchase-cut-rpc" { return frame; }
            let reply = match host(frame["method"].as_str().unwrap(), frame["args"].clone()) {
                Ok(value) => json!({"ok":value}),
                Err(error) => json!({"error":error}),
            };
            self.write(&reply).unwrap();
        }
    }
    pub fn resume_at(&mut self, authority: &dyn Authority) -> Value {
        self.write(&json!({"resume":true})).unwrap();
        let frame = self.read().unwrap();
        if frame["event"] != "recheck" { return frame; }
        let grant = serde_json::from_value(frame["grant"].clone()).unwrap();
        let result = authority.recheck(&grant);
        assert!(result.is_err(), "B allowed a frozen original qualification");
        self.write(&json!({"ok":false})).unwrap();
        self.read().unwrap()
    }
    pub fn install_cut(&mut self, cut: &Cut) -> Result<Value, String> {
        self.write(&json!({"installCut":cut}))?;
        let reply = self.read()?;
        reply["error"].as_str().map_or_else(|| Ok(reply["result"].clone()), |e| Err(e.into()))
    }
    pub fn fresh(path: &Path) -> Self {
        Self::start(path, 1)
    }
    fn start(path: &Path, fence: i64) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_egress-process-fixture"))
            .arg(path)
            .arg(fence.to_string())
            .arg("OWNED_OLD_PROCESS_EXITED_OR_FRESH")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut d = Self {
            child,
            input,
            output,
            transports: 0,
            instance_nonce: String::new(),
        };
        let ready = d.read().unwrap();
        assert_eq!(ready["ready"], d.child.id());
        d.instance_nonce = ready["instanceNonce"].as_str().unwrap().to_owned();
        println!(
            "D_PROCESS_START_WITNESS {}",
            json!({"pid":d.child.id(),"readyReceived":true})
        );
        d
    }
    pub fn restart(mut self, path: &Path, fence: i64) -> Self {
        let pid = self.child.id();
        self.child.kill().unwrap();
        let status = self.child.wait().unwrap();
        assert!(!status.success());
        println!(
            "D_PROCESS_EXIT_WITNESS {}",
            json!({"oldPid":pid,"waitCompleted":true,"exitSuccess":status.success()})
        );
        Self::start(path, fence)
    }
    fn read(&mut self) -> Result<Value, String> {
        let mut line = String::new();
        if self
            .output
            .read_line(&mut line)
            .map_err(|e| e.to_string())?
            == 0
        {
            return Err("D_PROCESS_CLOSED".into());
        }
        serde_json::from_str(&line).map_err(|e| e.to_string())
    }
    fn write(&mut self, value: &Value) -> Result<(), String> {
        writeln!(self.input, "{value}").map_err(|e| e.to_string())?;
        self.input.flush().map_err(|e| e.to_string())
    }
    pub fn dispatch(
        &mut self,
        g: &SendGrant,
        mapping: &Value,
        authority: &dyn Authority,
        source: &mut dyn Transport,
        fault: Option<&str>,
    ) -> Result<Value, String> {
        self.dispatch_at(g,mapping,authority,source,fault,None)
    }
    pub fn dispatch_at(&mut self, g:&SendGrant,mapping:&Value,authority:&dyn Authority,source:&mut dyn Transport,
        fault:Option<&str>,clock:Option<&str>) -> Result<Value,String> {
        self.write(&json!({"grant":g,"mapping":mapping,"fault":fault,"fixtureClock":clock}))?;
        loop {
            let message = self.read()?;
            let reply = match message["event"].as_str() {
                Some("recheck") => {
                    let grant: SendGrant = serde_json::from_value(message["grant"].clone())
                        .map_err(|e| e.to_string())?;
                    authority.recheck(&grant).map(|()| json!(true))
                }
                Some("transport") => {
                    self.transports += 1;
                    source.once(
                        message["purpose"].as_str().ok_or("INVALID_PURPOSE")?,
                        &message["mapping"],
                    )
                }
                _ => {
                    return if let Some(e) = message.get("error") {
                        Err(e.to_string())
                    } else {
                        Ok(message["result"].clone())
                    };
                }
            };
            self.write(&match reply {
                Ok(v) => json!({"ok":v}),
                Err(e) => json!({"error":e}),
            })?;
        }
    }
}
impl Drop for IndependentD {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
