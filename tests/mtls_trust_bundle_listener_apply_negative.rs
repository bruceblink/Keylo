#![cfg(unix)]

//! Fail-closed acceptance for trust bundle listener application.
//!
//! A rejected snapshot or server credential must leave an already configured
//! listener usable. The test uses a real TLS handshake after each rejection so
//! it checks the observable listener state instead of only matching errors.

use axum::serve::Listener;
use keylo::{
    machine_mtls_listener::MachineMtlsListener,
    mtls_trust_bundle_listener_apply::{
        apply_trust_bundle_snapshot_to_listener, TrustBundleListenerApplyError,
    },
    mtls_trust_bundle_runtime::MachineTrustBundleRuntime,
    mtls_trust_bundle_server::build_machine_server_config_from_snapshot,
};
use rustls::{
    client::ClientConfig,
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName},
    RootCertStore,
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{io::AsyncWriteExt, net::TcpStream, time::timeout};
use tokio_rustls::{client::TlsStream, TlsConnector};
use uuid::Uuid;

struct CertificateFixture {
    path: PathBuf,
}

impl CertificateFixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "keylo-trust-listener-negative-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&path).expect("create certificate fixture directory");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .expect("certificate fixture directory must be private");
        Self { path }
    }

    fn ca(&self, name: &str) -> (PathBuf, PathBuf) {
        let certificate = self.path.join(format!("{name}.ca.crt.pem"));
        let private_key = self.path.join(format!("{name}.ca.key.pem"));
        run_openssl([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-sha256",
            "-days",
            "2",
            "-subj",
            &format!("/CN={name} Test CA"),
            "-addext",
            "basicConstraints=critical,CA:TRUE,pathlen:1",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            path(&private_key),
            "-out",
            path(&certificate),
        ]);
        (certificate, private_key)
    }

    fn leaf(
        &self,
        name: &str,
        ca_certificate: &Path,
        ca_key: &Path,
        extended_key_usage: &str,
        subject_alt_name: &str,
    ) -> (PathBuf, PathBuf) {
        let certificate = self.path.join(format!("{name}.crt.pem"));
        let private_key = self.path.join(format!("{name}.key.pem"));
        let csr = self.path.join(format!("{name}.csr.pem"));
        let extension_file = self.path.join(format!("{name}.ext"));
        fs::write(
            &extension_file,
            format!(
                "basicConstraints=critical,CA:FALSE\n\
                 keyUsage=critical,digitalSignature,keyEncipherment\n\
                 extendedKeyUsage=critical,{extended_key_usage}\n\
                 subjectAltName={subject_alt_name}\n"
            ),
        )
        .expect("write leaf certificate extensions");
        run_openssl([
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-sha256",
            "-subj",
            &format!("/CN={name}"),
            "-keyout",
            path(&private_key),
            "-out",
            path(&csr),
        ]);
        run_openssl([
            "x509",
            "-req",
            "-in",
            path(&csr),
            "-CA",
            path(ca_certificate),
            "-CAkey",
            path(ca_key),
            "-CAcreateserial",
            "-days",
            "1",
            "-sha256",
            "-extfile",
            path(&extension_file),
            "-out",
            path(&certificate),
        ]);
        (certificate, private_key)
    }
}

impl Drop for CertificateFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[tokio::test]
async fn rejected_snapshot_and_server_credentials_keep_listener_configuration() {
    let fixture = CertificateFixture::new();
    let (server_ca, server_ca_key) = fixture.ca("negative-server");
    let (server_certificate, server_key) = fixture.leaf(
        "negative-server",
        &server_ca,
        &server_ca_key,
        "serverAuth",
        "DNS:localhost",
    );
    let (client_ca, client_ca_key) = fixture.ca("negative-client");
    let (client_certificate, client_key) = fixture.leaf(
        "negative-client",
        &client_ca,
        &client_ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/negative",
    );
    let client_bundle = fs::read(&client_ca).expect("read client CA bundle");
    let runtime = MachineTrustBundleRuntime::new();
    runtime
        .publish(
            1,
            "machine",
            "example.test",
            &client_bundle,
            Some(&bundle_digest(&client_bundle)),
            Some(1),
        )
        .expect("initial snapshot must publish");
    let snapshot = runtime
        .snapshot()
        .expect("snapshot read")
        .expect("snapshot exists");
    let initial_config =
        build_machine_server_config_from_snapshot(&server_certificate, &server_key, &snapshot)
            .expect("initial server config must build");
    let mut listener = MachineMtlsListener::bind("127.0.0.1:0".parse().unwrap(), initial_config)
        .await
        .expect("listener must bind");
    let address = listener.local_addr().expect("listener address");

    let empty_runtime = MachineTrustBundleRuntime::new();
    assert!(matches!(
        apply_trust_bundle_snapshot_to_listener(
            &empty_runtime,
            &fixture.path.join("missing-server.pem"),
            &fixture.path.join("missing-server.key"),
            &listener,
        ),
        Err(TrustBundleListenerApplyError::SnapshotUnavailable)
    ));

    let invalid_certificate = fixture.path.join("invalid-server.pem");
    fs::write(&invalid_certificate, b"not a certificate").expect("write invalid certificate");
    assert!(matches!(
        apply_trust_bundle_snapshot_to_listener(
            &runtime,
            &invalid_certificate,
            &server_key,
            &listener,
        ),
        Err(TrustBundleListenerApplyError::ServerConfig(_))
    ));

    let invalid_key = fixture.path.join("invalid-server.key");
    fs::write(&invalid_key, b"not a private key").expect("write invalid key");
    assert!(matches!(
        apply_trust_bundle_snapshot_to_listener(
            &runtime,
            &server_certificate,
            &invalid_key,
            &listener
        ),
        Err(TrustBundleListenerApplyError::ServerConfig(_))
    ));
    assert_eq!(
        runtime
            .snapshot()
            .expect("snapshot read after rejected applies")
            .expect("initial snapshot remains available")
            .metadata
            .version,
        1
    );

    let client_task = tokio::spawn({
        let server_ca = server_ca.clone();
        let client_certificate = client_certificate.clone();
        let client_key = client_key.clone();
        async move { connect_client(address, &server_ca, &client_certificate, &client_key).await }
    });
    let (_server, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .expect("listener must accept client after rejected applies");
    client_task
        .await
        .expect("client task must not panic")
        .expect("existing listener configuration must remain usable");
}

fn path(value: &Path) -> &str {
    value.to_str().expect("certificate fixture path is UTF-8")
}

fn run_openssl<const N: usize>(args: [&str; N]) {
    let status = Command::new("openssl")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("OpenSSL is required for this acceptance");
    assert!(status.success(), "OpenSSL command failed");
}

fn certificates(path: &Path) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(&fs::read(path).expect("read certificate PEM"))
        .collect::<Result<Vec<_>, _>>()
        .expect("decode certificate PEM")
        .into_iter()
        .map(CertificateDer::into_owned)
        .collect()
}

fn private_key(path: &Path) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_slice(&fs::read(path).expect("read private key PEM"))
        .expect("decode private key PEM")
}

fn bundle_digest(pem: &[u8]) -> String {
    hex::encode(Sha256::digest(pem))
}

fn client_config(
    server_ca: &Path,
    client_certificate: &Path,
    client_key: &Path,
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for certificate in certificates(server_ca) {
        roots.add(certificate).expect("add server CA root");
    }
    let builder =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 client configuration")
            .with_root_certificates(roots);
    Arc::new(
        builder
            .with_client_auth_cert(certificates(client_certificate), private_key(client_key))
            .expect("client certificate configuration"),
    )
}

async fn connect_client(
    address: SocketAddr,
    server_ca: &Path,
    client_certificate: &Path,
    client_key: &Path,
) -> Result<TlsStream<TcpStream>, String> {
    let connector = TlsConnector::from(client_config(server_ca, client_certificate, client_key));
    let stream = TcpStream::connect(address)
        .await
        .map_err(|error| format!("connect: {error}"))?;
    let server_name = ServerName::try_from(String::from("localhost"))
        .map_err(|error| format!("server name: {error}"))?;
    let mut stream = connector
        .connect(server_name, stream)
        .await
        .map_err(|error| format!("TLS handshake: {error}"))?;
    stream
        .write_all(b"listener-still-usable")
        .await
        .map_err(|error| format!("write: {error}"))?;
    Ok(stream)
}
