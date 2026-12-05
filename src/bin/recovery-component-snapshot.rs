//! Read-only fixture assessor utility. A snapshot alone grants no authority.
use agentos_kernel::requalification::{ComponentRegistration, component_snapshot};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let registration = ComponentRegistration {
        kind: args.get(1).ok_or("component kind required")?.clone(),
        database: args.get(2).ok_or("database path required")?.clone(),
    };
    println!("{}", component_snapshot(&registration)?);
    Ok(())
}
