//! Test-only OpenSSL CRL signer child process over the bounded Unix IPC.

#![cfg(unix)]

use keylo::{
    models::{CertificateRevocationListEntry, CertificateRevocationListSnapshot},
    private_ca_crl_signer::bind_verified_crl_signer_result,
    private_ca_crl_signer_ipc::{sign_once_with_timeout, CrlSignerIpcRequest},
};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    process::Command,
    time::{sleep, timeout, Instant},
};
use uuid::Uuid;

struct Fixture {
    directory: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let directory = PathBuf::from("/tmp").join(format!(
            "keylo-openssl-crl-ipc-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&directory).expect("private fixture directory must be created");
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
            .expect("fixture directory must be owner-only");
        Self { directory }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }

    fn generate_ca_and_config(&self) -> (PathBuf, PathBuf, PathBuf) {
        let key = self.path("ca.key.pem");
        let cert = self.path("ca.cert.pem");
        let key_arg = path_arg(&key);
        let cert_arg = path_arg(&cert);
        run_openssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-sha256",
            "-days",
            "30",
            "-subj",
            "/C=US/O=Keylo Test/CN=IPC CRL CA",
            "-keyout",
            &key_arg,
            "-out",
            &cert_arg,
        ]);
        let issuer_der = self.path("ca.cert.der");
        let issuer_der_arg = path_arg(&issuer_der);
        run_openssl(&[
            "x509",
            "-in",
            &cert_arg,
            "-outform",
            "DER",
            "-out",
            &issuer_der_arg,
        ]);
        fs::write(self.path("serial"), "1000\n").expect("serial file must be written");
        fs::write(self.path("crlnumber"), "1000\n").expect("CRL number must be written");
        fs::create_dir(self.path("newcerts")).expect("newcerts must be created");
        fs::write(
            self.path("index.txt"),
            "R\t291231235959Z\t261220000000Z,keyCompromise\t01\tunknown\t/C=US/O=Keylo Test/CN=One\nR\t291231235959Z\t261220000100Z,cessationOfOperation\t02\tunknown\t/C=US/O=Keylo Test/CN=Two\n",
        )
        .expect("OpenSSL index must be written");
        let config = self.path("openssl.cnf");
        fs::write(
            &config,
            format!(
                "[ ca ]\ndefault_ca = CA_default\n[ CA_default ]\ndatabase = {}\nnew_certs_dir = {}\ncertificate = {}\nprivate_key = {}\nserial = {}\ncrlnumber = {}\ndefault_md = sha256\ndefault_crl_days = 7\n",
                path_arg(&self.path("index.txt")), path_arg(&self.path("newcerts")),
                path_arg(&cert), path_arg(&key), path_arg(&self.path("serial")),
                path_arg(&self.path("crlnumber")),
            ),
        )
        .expect("OpenSSL config must be written");
        (config, key, issuer_der)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn path_arg(path: &Path) -> String {
    path.to_str()
        .expect("fixture path must be UTF-8")
        .to_owned()
}

fn run_openssl(arguments: &[&str]) {
    let status = std::process::Command::new("openssl")
        .args(arguments)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("OpenSSL must be installed");
    assert!(status.success(), "OpenSSL command must succeed");
}

fn snapshot() -> CertificateRevocationListSnapshot {
    CertificateRevocationListSnapshot::new(
        "ipc-domain".to_owned(),
        "ipc.example.test".to_owned(),
        Some("ipc-tenant".to_owned()),
        Some("ipc-organization".to_owned()),
        ["01", "02"]
            .into_iter()
            .enumerate()
            .map(|(index, serial)| CertificateRevocationListEntry {
                id: format!("revocation-{index}"),
                tenant_id: Some("ipc-tenant".to_owned()),
                organization_id: Some("ipc-organization".to_owned()),
                trust_domain_id: "ipc-domain".to_owned(),
                trust_domain: "ipc.example.test".to_owned(),
                certificate_id: format!("certificate-{index}"),
                serial_number: serial.to_owned(),
                certificate_sha256: "a".repeat(64),
                revoked_at: chrono::NaiveDateTime::parse_from_str(
                    &format!("2026-12-20T00:00:{index:02}"),
                    "%Y-%m-%dT%H:%M:%S",
                )
                .expect("fixed timestamp must parse"),
                reason: "keyCompromise".to_owned(),
            })
            .collect(),
    )
}

async fn wait_for_socket(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !path.exists() {
        assert!(Instant::now() < deadline, "signer socket must appear");
        sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
#[ignore = "requires local OpenSSL command"]
async fn openssl_crl_signer_child_roundtrips_public_result_over_ipc() -> anyhow::Result<()> {
    let fixture = Fixture::new();
    let (config, key, issuer_der) = fixture.generate_ca_and_config();
    let socket = fixture.path("signer.sock");
    let mut child = Command::new(env!("CARGO_BIN_EXE_private_ca_openssl_crl_signer_process"))
        .arg(&socket)
        .arg(&config)
        .arg(&key)
        .arg(&issuer_der)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    wait_for_socket(&socket).await;
    let snapshot = snapshot();
    let request = CrlSignerIpcRequest::new(
        "ipc-domain",
        snapshot.canonical_sha256()?,
        2,
        vec!["01".to_owned(), "02".to_owned()],
    )?;
    let response = sign_once_with_timeout(&socket, &request, Duration::from_secs(5)).await?;
    let artifact = bind_verified_crl_signer_result(
        response.der(),
        response.issuer_der(),
        &snapshot,
        response.signer_result(),
    )?;
    assert_eq!(artifact.snapshot_entry_count(), 2);
    assert!(artifact.metadata().issuer.contains("IPC CRL CA"));
    let status = timeout(Duration::from_secs(5), child.wait()).await??;
    assert!(status.success(), "signer child must exit successfully");
    assert!(!socket.exists(), "signer socket must be cleaned up");
    Ok(())
}
