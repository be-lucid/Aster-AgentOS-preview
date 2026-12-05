use agentos_kernel::Store;
use std::path::Path;
fn main() -> Result<(), String> {
    let path = std::env::args()
        .nth(1)
        .ok_or("isolated probe DB path required")?;
    let b = Store::open(Path::new(&path))?;
    println!(
        "{}",
        serde_json::to_string_pretty(&b.storage_identity()?).map_err(|e| e.to_string())?
    );
    Ok(())
}
