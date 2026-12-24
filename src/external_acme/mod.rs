//! Optional external ACME client for a separately operated public TLS service.
//!
//! The command owns its ACME account and order state. The TLS service owns the
//! leaf key and supplies a DER CSR. The HTTP server must serve the configured
//! webroot on port 80. The normal Keylo HTTP process never loads these secrets.

mod config;
mod store;
mod verify;
mod workflow;

use std::{ffi::OsString, path::PathBuf};

use anyhow::{bail, ensure, Context, Result};

/// Run one explicit registration or renewal pass. A scheduler may invoke `run`
/// periodically. Unknown order outcomes require operator review.
pub async fn run(args: impl Iterator<Item = OsString>) -> Result<()> {
    let args: Vec<_> = args.collect();
    if args.len() == 1 && args[0] == "--help" {
        println!("keylo external-acme register CONFIG --agree-terms");
        println!("keylo external-acme run CONFIG");
        return Ok(());
    }
    ensure!(
        args.len() >= 2,
        "usage: keylo external-acme <register|run> CONFIG [--agree-terms]"
    );
    let command = args[0].to_str().context("invalid external ACME command")?;
    let path = PathBuf::from(&args[1]);
    let config = config::Config::load(&path)?;
    let _lock = store::lock(&config.state_dir)?;
    match (command, &args[2..]) {
        ("register", [flag]) if flag == "--agree-terms" => workflow::register(&config).await,
        ("run", []) => workflow::run(&config).await,
        _ => bail!("usage: keylo external-acme <register CONFIG --agree-terms|run CONFIG>"),
    }
}
