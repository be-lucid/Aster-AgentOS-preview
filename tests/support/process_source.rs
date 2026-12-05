use agentos_kernel::egress::*;
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};
pub struct IndependentSource {
    pub child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}
impl IndependentSource {
    pub fn start(path: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_synthetic-source"))
            .arg(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            input,
            output,
        }
    }
    pub fn call(&mut self, c: Value) -> Result<Value, String> {
        writeln!(self.input, "{c}").map_err(|e| e.to_string())?;
        self.input.flush().map_err(|e| e.to_string())?;
        let mut line = String::new();
        if self
            .output
            .read_line(&mut line)
            .map_err(|e| e.to_string())?
            == 0
        {
            return Err("SOURCE_REPLY_LOST".into());
        }
        let v: Value = serde_json::from_str(&line).map_err(|e| e.to_string())?;
        if let Some(e) = v.get("error") {
            Err(e.to_string())
        } else {
            Ok(v["ok"].clone())
        }
    }
}
impl Drop for IndependentSource {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Transport for IndependentSource {
    fn once(&mut self, purpose: &str, mapping: &Value) -> Result<Value, String> {
        if purpose == "EXECUTE" {
            self.call(json!({"op":"create","parameters":mapping["parameters"],"sourceFence":"1","manual":false}))
        } else {
            if mapping.get("businessKey").is_some() {
                self.call(json!({"op":"query","businessKey":mapping["businessKey"]}))
            } else {
                self.call(json!({"op":"query-scope","sourceScope":mapping["sourceScope"]}))
            }
        }
    }
}
