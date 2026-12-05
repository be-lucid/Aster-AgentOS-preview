//! Test fixture only: hold an existing installation's Host lock until stdin EOF.
//! No command transport, bootstrap, network, credentials or child processes.
use agentos_kernel::Store;
use std::{
    io::{self, BufRead, Write},
    path::Path,
};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args().nth(1).ok_or("existing DB path required")?;
    let _store = Store::open(Path::new(&path))?;
    println!("READY");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(())
}
