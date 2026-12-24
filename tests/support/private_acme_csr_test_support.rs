//! Disposable OpenSSL CSR generation for one or more ACME DNS identifiers.

use anyhow::{ensure, Context, Result};
use std::{fs, path::Path, process::Stdio};
use uuid::Uuid;

pub(super) fn create_client_csr(
    test_root: &Path,
    dns_name: &str,
) -> Result<(Vec<u8>, std::path::PathBuf)> {
    create_client_csr_for_names(test_root, &[dns_name.to_owned()])
}

pub(super) fn create_client_csr_for_names(
    test_root: &Path,
    dns_names: &[String],
) -> Result<(Vec<u8>, std::path::PathBuf)> {
    ensure!(!dns_names.is_empty(), "ACME CSR name set is empty");
    let directory = test_root.parent().context("TLS root has no directory")?;
    let suffix = Uuid::new_v4().simple().to_string();
    let key_path = directory.join(format!("acme-client-{suffix}.key.pem"));
    let csr_pem = directory.join(format!("acme-client-{suffix}.csr.pem"));
    let csr_der = directory.join(format!("acme-client-{suffix}.csr.der"));
    let san_names = dns_names
        .iter()
        .map(|dns_name| format!("DNS:{dns_name}"))
        .collect::<Vec<_>>()
        .join(",");
    let san = format!("subjectAltName=critical,{san_names}");
    let status = std::process::Command::new("openssl")
        .args([
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-384",
            "-nodes",
            "-sha384",
            "-subj",
            "/",
            "-addext",
            &san,
            "-keyout",
            path_arg(&key_path)?,
            "-out",
            path_arg(&csr_pem)?,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    ensure!(status.success(), "OpenSSL CSR generation failed");
    let status = std::process::Command::new("openssl")
        .args([
            "req",
            "-in",
            path_arg(&csr_pem)?,
            "-outform",
            "DER",
            "-out",
            path_arg(&csr_der)?,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    ensure!(status.success(), "OpenSSL CSR DER conversion failed");
    Ok((fs::read(csr_der)?, key_path))
}

fn path_arg(path: &Path) -> Result<&str> {
    path.to_str().context("test CA path is UTF-8")
}
