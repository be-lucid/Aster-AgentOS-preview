use agentos_kernel::{canonical, parse_strict, service_source::ServiceSource};
use serde_json::json;
use std::io::{self, BufRead, Write};
fn main() {
    let mut args = std::env::args().skip(1);
    let path = args.next().expect("source database path");
    let database = std::path::Path::new(&path);
    let mut source = match (args.next(), args.next(), args.next()) {
        (None, None, None) => ServiceSource::open(database),
        (Some(public), Some(scope), None) => ServiceSource::open_signed(database, &public, &scope),
        _ => Err("INVALID_SOURCE_IDENTITY_ARGUMENTS".into()),
    }.expect("source store");
    for line in io::stdin().lock().split(b'\n') {
        let result = (|| {
            let v = parse_strict(&line.map_err(|e| e.to_string())?)?;
            let s = |k: &str| v[k].as_str().ok_or("INVALID_REQUEST".to_string());
            match s("method")? {
                "accept" => source.accept(&v["request"]),
                "query" => source.query(s("account")?, s("generation")?, s("correlation")?),
                "cancel" => source.cancel(s("account")?, s("generation")?, s("correlation")?),
                "finish" => source.finish(
                    s("account")?,
                    s("generation")?,
                    s("correlation")?,
                    &v["result"],
                ),
                "counts" => source.counts(),
                "received" => source.received(s("route")?, &v["request"]),
                "events" => source.events(
                    s("account")?,
                    s("generation")?,
                    s("correlation")?,
                    agentos_kernel::protocol::quantity(s("after")?)?,
                ),
                _ => Err("UNSUPPORTED".into()),
            }
        })();
        let response = match result {
            Ok(v) => json!({"ok":v}),
            Err(e) => json!({"error":e}),
        };
        let mut out = io::stdout().lock();
        out.write_all(&canonical(&response).unwrap()).unwrap();
        out.write_all(b"\n").unwrap();
        out.flush().unwrap();
    }
}
