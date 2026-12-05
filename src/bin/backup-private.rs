use std::path::Path;
fn main()->Result<(),String>{let a:Vec<_>=std::env::args().collect();if a.len()!=3{return Err("BACKUP_ARGUMENTS".into());}let db=rusqlite::Connection::open_with_flags(&a[1],rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e|e.to_string())?;agentos_kernel::private_storage::snapshot(&db,Path::new(&a[2]))?;println!("PRIVATE_BACKUP_COMMITTED");Ok(())}
