//! Disposable signer process used by the local T4.2 IPC acceptance.
//!
//! The process exposes only the metadata-only signer boundary. It does not
//! read keys, certificates, CSRs, or provider credentials.

#[cfg(unix)]
use keylo::{
    private_ca_signer_ipc::serve_one, private_ca_synthetic_signer::SyntheticCertificateSigner,
};
#[cfg(unix)]
use std::{env, error::Error, fs, path::PathBuf, sync::Arc};
#[cfg(unix)]
use tokio::net::UnixListener;

#[cfg(unix)]
#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let socket_path = socket_argument()?;
    if socket_path.exists() {
        return Err(format!("signer socket already exists: {}", socket_path.display()).into());
    }

    let listener = UnixListener::bind(&socket_path)?;
    let signer = Arc::new(SyntheticCertificateSigner::new("process-acceptance")?);
    let result = serve_one(&listener, signer).await;
    drop(listener);
    let cleanup_result = fs::remove_file(&socket_path);

    match (result, cleanup_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), _) => Err(Box::new(error) as Box<dyn Error>),
        (Ok(()), Err(error)) => Err(Box::new(error) as Box<dyn Error>),
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!("private_ca_signer_process requires a Unix platform");
    std::process::exit(1);
}

#[cfg(unix)]
fn socket_argument() -> Result<PathBuf, Box<dyn Error>> {
    let mut arguments = env::args_os().skip(1);
    let Some(path) = arguments.next() else {
        return Err("usage: private_ca_signer_process <unix_socket_path>".into());
    };
    if arguments.next().is_some() {
        return Err("usage: private_ca_signer_process <unix_socket_path>".into());
    }
    Ok(path.into())
}
