//! Stdio fixture executable for independent-process tests, not a public service or privileged IPC.
use agentos_kernel::{
    protocol::{MAX_FRAME, parse_strict},
    source::{SyntheticSource, business_key, idempotency_key},
};
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, Read, Write},
    path::Path,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args().nth(1).ok_or("source DB path required")?;
    let mut source = SyntheticSource::open(Path::new(&path))?;
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut out = io::stdout().lock();
    loop {
        let mut bytes = Vec::new();
        let n = input
            .by_ref()
            .take((MAX_FRAME + 1) as u64)
            .read_until(b'\n', &mut bytes)?;
        if n == 0 {
            break;
        }
        if n > MAX_FRAME {
            return Err("frame limit".into());
        }
        let c = parse_strict(&bytes)?;
        let result: Result<Value, String> = (|| match c["op"].as_str().ok_or("invalid operation")? {
            "register" => {
                source.register_approved_fixture(&c["parameters"])?;
                Ok(json!({"registered":true}))
            }
            "drop-next-reply" => {
                source.inject_drop_next_reply();
                Ok(json!({"injected":true}))
            }
            "resume-admission" => {
                source.resume_admission(
                    c["fence"]
                        .as_str()
                        .ok_or("missing fence")?
                        .parse::<i64>()
                        .map_err(|_| "invalid fence")?,
                )?;
                Ok(json!({"resumed":true}))
            }
            "create" => {
                let p = &c["parameters"];
                source.create(
                    p,
                    &business_key(p)?,
                    &idempotency_key(p)?,
                    c["sourceFence"]
                        .as_str()
                        .ok_or("missing fence")?
                        .parse::<i64>()
                        .map_err(|e| e.to_string())?,
                    c["manual"] == true,
                )
            }
            "query" => source.query_original(c["businessKey"].as_str().ok_or("missing key")?),
            "query-scope" => source.query_scope(c["sourceScope"].as_str().ok_or("missing scope")?),
            "oracle" => source.oracle(),
            "bills" => source.bills(c["businessKey"].as_str().ok_or("missing key")?),
            "close-admission" => {
                source.close_admission(
                    c["fence"]
                        .as_str()
                        .ok_or("missing fence")?
                        .parse::<i64>()
                        .map_err(|e| e.to_string())?,
                )?;
                Ok(json!({"closed":true}))
            }
            _ => Err("UNSUPPORTED".into()),
        })();
        // Simulate source death after a committed effect, before any reply bytes.
        if result
            .as_ref()
            .is_err_and(|e| e == "INJECTED_REPLY_LOSS_AFTER_SOURCE_COMMIT")
        {
            std::process::exit(73);
        }
        let response = match result {
            Ok(v) => json!({"ok":v}),
            Err(e) => json!({"error":e}),
        };
        writeln!(out, "{response}")?;
        out.flush()?;
    }
    Ok(())
}
