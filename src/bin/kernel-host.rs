//! Private stdio Host. No listener; no worker-supplied identity or clock.
use agentos_kernel::{Store, host, parse_strict, protocol::MAX_FRAME};
use serde_json::json;
use std::{
    io::{self, BufRead, Read, Write},
    path::Path,
};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        return Err("database and private credential configuration required".into());
    }
    if args.get(3).is_some_and(|v|v=="--verify-start-guard") {
        if args.len()!=6{return Err("INVALID_START_GUARD_ARGUMENTS".into());}
        let mut bytes=Vec::new();io::stdin().take((MAX_FRAME+1) as u64).read_to_end(&mut bytes)?;
        let allowed=if bytes.len()>MAX_FRAME {Err("FRAME_LIMIT".to_owned())}else{
            parse_strict(&bytes).and_then(|v|host::verify_start_guard_readonly(Path::new(&args[1]),Path::new(&args[2]),&args[4],&args[5],&v))
        };
        // Only a public decision/deadline crosses back; no request/token logging.
        match allowed {Ok(ticks)=>println!("ALLOW {ticks}"),Err(error)=>{
            let code=if !error.is_empty()&&error.len()<=64&&error.bytes().all(|b|b.is_ascii_uppercase()||b.is_ascii_digit()||b==b'_'){error.as_str()}else{"GUARD_ERROR"};
            println!("DENY {code}");
        }};
        return Ok(());
    }
    if args.get(3).is_some_and(|v|v=="--verify-first-send") {
        if args.len()!=4{return Err("INVALID_READONLY_ARGUMENTS".into());}
        let mut bytes=Vec::new();io::stdin().take((MAX_FRAME+1) as u64).read_to_end(&mut bytes)?;
        if bytes.len()>MAX_FRAME{return Err("FRAME_LIMIT".into());}
        let result=host::verify_first_send_readonly(Path::new(&args[1]),Path::new(&args[2]),&parse_strict(&bytes)?);
        let reply=match result {Ok(())=>json!({"ok":true}),Err(e)=>json!({"error":e})};
        println!("{reply}");return Ok(());
    }
    let federation_profile = args
        .get(3)
        .is_some_and(|v| v == "--initialize-dev-federation");
    let psp_profile=args.get(3).is_some_and(|v|v=="--initialize-dev-psp");
    if psp_profile && Path::new(&args[1]).exists() {return Err("DEVELOPMENT_PROFILE_REQUIRES_FRESH_AUTHORITY".into());}
    let purchase_profile = args
        .get(3)
        .is_some_and(|v| v == "--initialize-dev-purchase");
    let x27_profile = args.get(3).is_some_and(|v| v == "--initialize-dev-x27");
    let delivery_profile = x27_profile || args
        .get(3)
        .is_some_and(|v| v == "--initialize-dev-delivery");
    let hetero_profile = args.get(3).is_some_and(|v| v == "--initialize-dev-hetero");
    if (hetero_profile || delivery_profile) && Path::new(&args[1]).exists() {
        return Err("DEVELOPMENT_PROFILE_REQUIRES_FRESH_AUTHORITY".into());
    }
    if purchase_profile && Path::new(&args[1]).exists() {
        return Err("DEVELOPMENT_PROFILE_REQUIRES_FRESH_AUTHORITY".into());
    }
    if args.get(3).is_some_and(|v| {
        v != "--initialize-dev"
            && v != "--initialize-dev-purchase"
            && v != "--initialize-dev-hetero"
            && v != "--initialize-dev-federation"
            && v != "--initialize-dev-delivery"
            && v != "--initialize-dev-x27"
            && v != "--initialize-dev-psp"
    }) {
        return Err("UNSUPPORTED_DEVELOPMENT_PROFILE".into());
    }
    host::prepare_reference_build_identity();
    let mut store = Store::open(Path::new(&args[1]))?;
    if psp_profile {
        let cfg:host::Configuration=serde_json::from_slice(&std::fs::read(&args[2])?)?;
        store.bootstrap_psp_development(&cfg.tenant,&cfg.domain,&Path::new(&args[1]).with_extension("pre-psp.db"))?;
    } else if federation_profile {
        let cfg: host::Configuration = serde_json::from_slice(&std::fs::read(&args[2])?)?;
        store.bootstrap_federation_development(
            &cfg.tenant,
            &cfg.domain,
            &format!("dev-{}", cfg.domain),
            &Path::new(&args[1]).with_extension("pre-federation.db"),
        )?;
    } else if hetero_profile || delivery_profile {
        let cfg: host::Configuration = serde_json::from_slice(&std::fs::read(&args[2])?)?;
        store.bootstrap_hetero_development(
            &cfg.tenant,
            &cfg.domain,
            &Path::new(&args[1]).with_extension("pre-hetero.db"),
        )?;
        if delivery_profile {
            store.install_development_scope(
                &cfg.tenant,
                &cfg.domain,
                "purchase-scope",
                "PURCHASE",
                "TEST_CNY_FEN",
                5_000_000,
            )?;
        }
        if x27_profile {
            store.install_joint_development_capacity(&cfg.tenant,&cfg.domain)?;
            store.install_development_scope(&cfg.tenant,&cfg.domain,"standing-budget","MODEL","TEST_UNITS",96)?;
            for budget in ["standing-budget-2", "standing-budget-3", "standing-budget-4"] {
                store.install_development_scope(&cfg.tenant, &cfg.domain, budget, "MODEL", "TEST_UNITS", 96)?;
            }
        }
    } else if purchase_profile || args.get(3).is_some_and(|v| v == "--initialize-dev") {
        let cfg: host::Configuration = serde_json::from_slice(&std::fs::read(&args[2])?)?;
        store.bootstrap_development(
            &cfg.tenant,
            &cfg.domain,
            "scope",
            "MODEL",
            "TEST_UNITS",
            100,
        )?;
        if purchase_profile {
            store.install_development_scope(
                &cfg.tenant,
                &cfg.domain,
                "purchase-scope",
                "PURCHASE",
                "TEST_CNY_FEN",
                100,
            )?;
            store.install_development_scope(
                &cfg.tenant,
                &cfg.domain,
                "query-scope",
                "QUERY",
                "TEST_QUERY_UNITS",
                10,
            )?;
        }
    }
    let mut input = io::BufReader::new(io::stdin());
    let mut output = io::stdout();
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
            break;
        }
        let result =
            parse_strict(&bytes).and_then(|v| host::handle(&mut store, Path::new(&args[2]), &v));
        let response = match result {
            Ok(v) => json!({"ok":v}),
            Err(e) => json!({"error":e}),
        };
        let response = if response.to_string().len() > MAX_FRAME {
            json!({"error":"RESPONSE_FRAME_LIMIT"})
        } else {
            response
        };
        writeln!(output, "{response}")?;
        output.flush()?;
    }
    Ok(())
}
