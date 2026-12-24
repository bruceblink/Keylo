use std::{io::Read, process::Child};

/// Read bounded stderr and expose only fixed categories. Raw output can contain
/// database credentials, socket paths, key paths, tokens, or local stack paths.
pub(crate) fn worker_exit_category(child: &mut Child) -> &'static str {
    let mut stderr = String::new();
    if let Some(pipe) = child.stderr.take() {
        let _ = pipe.take(65_536).read_to_string(&mut stderr);
    }
    if stderr.contains("JWT private key directory") || stderr.contains("JWT public key directory") {
        "web JWT initialization reached"
    } else if stderr.contains("Resource temporarily unavailable") || stderr.contains("os error 35")
    {
        "runtime resource unavailable"
    } else if stderr.contains("Failed to load .env") {
        "environment file initialization failed"
    } else if stderr.contains("panicked at") {
        "unclassified panic"
    } else if stderr.contains("database") || stderr.contains("DATABASE_URL") {
        "database initialization or operation failed"
    } else {
        "unclassified process failure"
    }
}
