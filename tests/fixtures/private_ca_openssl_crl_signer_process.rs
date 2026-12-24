//! Disposable test-only CRL signer process backed by OpenSSL.

#![cfg(unix)]

use keylo::private_ca_crl_artifact::CrlArtifactMetadata;
use keylo::private_ca_crl_signer_ipc::{
    bind_private_socket, serve_one, CrlSignerIpcError, CrlSignerIpcRequest, CrlSignerIpcResponder,
    CrlSignerIpcResponse,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env,
    error::Error,
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
};
use x509_parser::prelude::parse_x509_crl;

struct OpenSslCrlResponder {
    config: PathBuf,
    issuer_der: PathBuf,
    output_pem: PathBuf,
    output_der: PathBuf,
}

impl CrlSignerIpcResponder for OpenSslCrlResponder {
    fn respond(
        &self,
        request: &CrlSignerIpcRequest,
    ) -> Result<CrlSignerIpcResponse, CrlSignerIpcError> {
        run_openssl(&[
            "ca",
            "-config",
            path_arg(&self.config),
            "-gencrl",
            "-batch",
            "-out",
            path_arg(&self.output_pem),
        ])?;
        run_openssl(&[
            "crl",
            "-in",
            path_arg(&self.output_pem),
            "-outform",
            "DER",
            "-out",
            path_arg(&self.output_der),
        ])?;
        let der = fs::read(&self.output_der).map_err(|_| responder_unavailable())?;
        let issuer_der = fs::read(&self.issuer_der).map_err(|_| responder_unavailable())?;
        let (_, crl) = parse_x509_crl(&der).map_err(|_| responder_unavailable())?;
        let serials = crl
            .iter_revoked_certificates()
            .map(|entry| entry.raw_serial_as_string())
            .collect::<BTreeSet<_>>();
        let expected_serials = request
            .serial_numbers()
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        if serials.len() != request.revoked_entry_count() || serials != expected_serials {
            return Err(responder_unavailable());
        }
        let metadata = CrlArtifactMetadata {
            issuer: crl.issuer().to_string(),
            this_update: crl.last_update().timestamp(),
            next_update: crl.next_update().map(|value| value.timestamp()),
        };
        let result = keylo::private_ca_crl_signer::CrlSignerResult::new(
            &hex::encode(Sha256::digest(&der)),
            request.snapshot_sha256(),
            &hex::encode(Sha256::digest(&issuer_der)),
            request.revoked_entry_count(),
            metadata,
        )
        .map_err(|_| responder_unavailable())?;
        CrlSignerIpcResponse::new(der, issuer_der, result)
    }
}

fn responder_unavailable() -> CrlSignerIpcError {
    CrlSignerIpcError::Responder("openssl_crl_signer_unavailable")
}

fn run_openssl(arguments: &[&str]) -> Result<(), CrlSignerIpcError> {
    let output = Command::new("openssl")
        .args(arguments)
        .stdout(Stdio::null())
        .output()
        .map_err(|_| responder_unavailable())?;
    if output.status.success() {
        Ok(())
    } else {
        let detail = String::from_utf8_lossy(&output.stderr);
        eprintln!(
            "OpenSSL CRL signer command {} failed: {}",
            arguments.first().copied().unwrap_or("unknown"),
            detail.trim()
        );
        Err(responder_unavailable())
    }
}

fn validate_private_key(path: &Path) -> Result<(), Box<dyn Error>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err("crl signer key is not a regular file".into());
    }
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.permissions().mode() & 0o077 != 0 {
        return Err("crl signer key ownership or permissions are invalid".into());
    }
    Ok(())
}

fn path_arg(path: &Path) -> &str {
    path.to_str().expect("temporary signer path must be UTF-8")
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args_os().skip(1);
    let socket = PathBuf::from(args.next().ok_or("missing socket path")?);
    let config = PathBuf::from(args.next().ok_or("missing OpenSSL config")?);
    let issuer_key = PathBuf::from(args.next().ok_or("missing issuer key")?);
    let issuer_der = PathBuf::from(args.next().ok_or("missing issuer DER")?);
    if args.next().is_some() {
        return Err("unexpected signer argument".into());
    }
    validate_private_key(&issuer_key)?;
    let responder = Arc::new(OpenSslCrlResponder {
        config,
        issuer_der,
        output_pem: socket.with_extension("crl.pem"),
        output_der: socket.with_extension("crl.der"),
    });
    let listener = bind_private_socket(&socket)?;
    serve_one(&listener, responder).await?;
    drop(listener);
    let _ = fs::remove_file(socket);
    Ok(())
}

#[cfg(not(unix))]
fn main() {
    eprintln!("private_ca_openssl_crl_signer_process requires Unix");
    std::process::exit(1);
}
