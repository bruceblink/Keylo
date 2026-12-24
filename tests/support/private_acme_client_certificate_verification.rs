//! Verify the public certificate chain delivered to the ACME client.

use anyhow::{ensure, Context, Result};
use std::{
    fs,
    path::Path,
    process::{Command, Stdio},
};

pub(super) fn verify_client_certificate(
    test_root: &Path,
    chain_pem: &str,
    client_key: &Path,
    dns_name: &str,
) -> Result<()> {
    verify_client_certificate_for_names(test_root, chain_pem, client_key, &[dns_name.to_owned()])
}

pub(super) fn verify_client_certificate_for_names(
    test_root: &Path,
    chain_pem: &str,
    client_key: &Path,
    dns_names: &[String],
) -> Result<()> {
    ensure!(!dns_names.is_empty(), "certificate name set is empty");
    let directory = test_root.parent().context("TLS root has no directory")?;
    let leaf_end = chain_pem
        .find("-----END CERTIFICATE-----")
        .context("certificate response omitted the leaf")?
        + "-----END CERTIFICATE-----".len();
    let leaf = directory.join("acme-received-leaf.pem");
    let untrusted = directory.join("acme-received-intermediates.pem");
    let leaf_public = directory.join("acme-received-leaf.pub.pem");
    let request_public = directory.join("acme-request.pub.pem");
    fs::write(&leaf, &chain_pem[..leaf_end])?;
    fs::write(&untrusted, &chain_pem[leaf_end..])?;
    run_openssl([
        "x509",
        "-in",
        path_arg(&leaf)?,
        "-pubkey",
        "-noout",
        "-out",
        path_arg(&leaf_public)?,
    ])?;
    run_openssl([
        "pkey",
        "-in",
        path_arg(client_key)?,
        "-pubout",
        "-out",
        path_arg(&request_public)?,
    ])?;
    ensure!(fs::read(&leaf_public)? == fs::read(&request_public)?);
    for dns_name in dns_names {
        run_openssl([
            "verify",
            "-CAfile",
            path_arg(test_root)?,
            "-untrusted",
            path_arg(&untrusted)?,
            "-purpose",
            "sslserver",
            "-verify_hostname",
            dns_name,
            path_arg(&leaf)?,
        ])?;
    }
    Ok(())
}

fn path_arg(path: &Path) -> Result<&str> {
    path.to_str().context("test CA path is UTF-8")
}

fn run_openssl<const N: usize>(arguments: [&str; N]) -> Result<()> {
    let status = Command::new("openssl")
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    ensure!(status.success(), "OpenSSL certificate verification failed");
    Ok(())
}
