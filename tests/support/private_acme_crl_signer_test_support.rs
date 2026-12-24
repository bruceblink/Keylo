//! Disposable OpenSSL CRL signer process and index setup for acceptance tests.

use super::super::test_ca::TestCa;
use anyhow::{ensure, Context, Result};
use chrono::{DateTime, Utc};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    time::Duration,
};
use x509_parser::prelude::FromDer;

pub(super) struct RunningCrlSignerProcess {
    child: Option<Child>,
}

impl RunningCrlSignerProcess {
    pub(super) async fn start(signing_ca: &TestCa, config: &Path) -> Result<Self> {
        let socket = crl_signer_socket_path(signing_ca);
        let (_, issuer_der, _, issuer_key) = signing_ca.issuer_provider_files();
        let child = Command::new(env!("CARGO_BIN_EXE_private_ca_openssl_crl_signer_process"))
            .arg(&socket)
            .arg(config)
            .arg(issuer_key)
            .arg(issuer_der)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()?;
        let mut signer = Self { child: Some(child) };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !socket.exists() {
            if let Some(status) = signer.try_wait()? {
                anyhow::bail!("CRL signer exited before binding its socket with {status}");
            }
            if tokio::time::Instant::now() >= deadline {
                anyhow::bail!("CRL signer did not bind its socket");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok(signer)
    }

    fn try_wait(&mut self) -> Result<Option<ExitStatus>> {
        Ok(self
            .child
            .as_mut()
            .context("CRL signer process is present")?
            .try_wait()?)
    }

    pub(super) fn wait(mut self) -> Result<ExitStatus> {
        Ok(self
            .child
            .take()
            .context("CRL signer process is present")?
            .wait()?)
    }
}

impl Drop for RunningCrlSignerProcess {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub(super) fn crl_signer_socket_path(signing_ca: &TestCa) -> PathBuf {
    signing_ca.socket_path().with_file_name("crl-signer.sock")
}

pub(super) fn prepare_crl_signer(
    signing_ca: &TestCa,
    certificate_der: &[u8],
    previously_revoked_certificates: &[(&[u8], chrono::NaiveDateTime)],
) -> Result<PathBuf> {
    let mut index_entries = previously_revoked_certificates
        .iter()
        .map(|(certificate_der, revoked_at)| crl_index_entry(certificate_der, Some(*revoked_at)))
        .collect::<Result<Vec<_>>>()?;
    index_entries.push(crl_index_entry(certificate_der, None)?);
    write_crl_signer_config(signing_ca, &index_entries)
}

pub(super) fn prepare_crl_signer_from_snapshot(
    signing_ca: &TestCa,
    certificate_der: &[u8],
    snapshot: &keylo::models::CertificateRevocationListSnapshot,
) -> Result<PathBuf> {
    let mut index_entries = snapshot
        .entries
        .iter()
        .map(snapshot_crl_index_entry)
        .collect::<Result<Vec<_>>>()?;
    index_entries.push(crl_index_entry(certificate_der, None)?);
    write_crl_signer_config(signing_ca, &index_entries)
}

fn write_crl_signer_config(signing_ca: &TestCa, index_entries: &[String]) -> Result<PathBuf> {
    let index = signing_ca.path("crl-index.txt");
    fs::write(&index, index_entries.concat())?;

    let new_certs = signing_ca.path("crl-new-certs");
    fs::create_dir_all(&new_certs)?;
    fs::set_permissions(&new_certs, fs::Permissions::from_mode(0o700))?;
    let serial_file = signing_ca.path("crl-serial");
    let crlnumber_file = signing_ca.path("crl-number");
    fs::write(&serial_file, "1000\n")?;
    fs::write(&crlnumber_file, "1000\n")?;
    let (_, _, issuer_certificate, issuer_key) = signing_ca.issuer_provider_files();
    let config = signing_ca.path("crl-openssl.cnf");
    fs::write(
        &config,
        format!(
            "[ca]\ndefault_ca=CA_default\n[CA_default]\ndatabase={}\nnew_certs_dir={}\ncertificate={}\nprivate_key={}\nserial={}\ncrlnumber={}\ndefault_md=sha256\ndefault_crl_days=7\ncrl_extensions=crl_ext\n[crl_ext]\nauthorityKeyIdentifier=keyid:always\n",
            path_arg(&index),
            path_arg(&new_certs),
            path_arg(&issuer_certificate),
            path_arg(&issuer_key),
            path_arg(&serial_file),
            path_arg(&crlnumber_file),
        ),
    )?;
    Ok(config)
}

fn snapshot_crl_index_entry(
    entry: &keylo::models::CertificateRevocationListEntry,
) -> Result<String> {
    let not_after = (Utc::now() + chrono::Duration::days(6)).format("%y%m%d%H%M%SZ");
    let revoked_at = entry.revoked_at.and_utc().format("%y%m%d%H%M%SZ");
    let serial = entry.serial_number.replace(':', "").to_ascii_uppercase();
    ensure!(!serial.is_empty(), "snapshot serial must not be empty");
    let reason = openssl_reason(&entry.reason)?;
    Ok(format!(
        "R\t{not_after}\t{revoked_at},{reason}\t{serial}\tunknown\t/CN=Revoked Certificate\n"
    ))
}

fn crl_index_entry(
    certificate_der: &[u8],
    persisted_revoked_at: Option<chrono::NaiveDateTime>,
) -> Result<String> {
    let (remaining, certificate) =
        x509_parser::certificate::X509Certificate::from_der(certificate_der)
            .map_err(|_| anyhow::anyhow!("test CRL certificate must parse"))?;
    ensure!(
        remaining.is_empty(),
        "test CRL certificate must be one DER value"
    );
    let not_after =
        DateTime::<Utc>::from_timestamp(certificate.validity().not_after.timestamp(), 0)
            .context("test CRL certificate expiry must be representable")?
            .format("%y%m%d%H%M%SZ");
    let revoked_at = persisted_revoked_at
        .map(|timestamp| timestamp.and_utc())
        .unwrap_or_else(Utc::now)
        .format("%y%m%d%H%M%SZ");
    let serial = certificate
        .tbs_certificate
        .raw_serial_as_string()
        .replace(':', "")
        .to_ascii_uppercase();
    ensure!(!serial.is_empty(), "test CRL certificate serial must exist");
    let revocation_entry = format!("{revoked_at},unspecified");
    Ok(format!(
        "R\t{not_after}\t{revocation_entry}\t{serial}\tunknown\t/CN=Revoked ACME Certificate\n"
    ))
}

fn openssl_reason(reason: &str) -> Result<&'static str> {
    match reason {
        "unspecified" => Ok("unspecified"),
        "keyCompromise" => Ok("keyCompromise"),
        "cACompromise" => Ok("CACompromise"),
        "affiliationChanged" => Ok("affiliationChanged"),
        "superseded" => Ok("superseded"),
        "cessationOfOperation" => Ok("cessationOfOperation"),
        "certificateHold" => Ok("certificateHold"),
        "privilegeWithdrawn" => Ok("privilegeWithdrawn"),
        "aACompromise" => Ok("AACompromise"),
        _ => anyhow::bail!("unsupported CRL snapshot reason"),
    }
}

fn path_arg(path: &Path) -> &str {
    path.to_str().expect("temporary OpenSSL path must be UTF-8")
}
