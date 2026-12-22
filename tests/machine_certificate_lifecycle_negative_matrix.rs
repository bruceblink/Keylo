//! Machine mTLS certificate lifecycle and identity rejection matrix.
//!
//! The listener must reject certificates with an invalid EKU, invalid validity
//! window, or invalid URI SAN, and it must continue accepting a valid peer
//! after each rejected connection. The test uses the real Rustls verifier and
//! `MachineMtlsListener`; it does not call business handlers or a database.

use axum::serve::Listener;
use keylo::machine_mtls_listener::{MachineMtlsListener, MachineMtlsRemoteAddr};
use keylo::mtls::{MtlsConfig, MtlsSettings};
use rustls::{
    client::ClientConfig,
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName},
    RootCertStore,
};
use std::{
    fs,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpStream, task::JoinHandle, time::timeout};
use tokio_rustls::{client::TlsStream, TlsConnector};
use uuid::Uuid;

struct CertificateFixture {
    path: PathBuf,
}

impl CertificateFixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "keylo-machine-certificate-lifecycle-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&path).expect("certificate fixture directory must be created");
        Self { path }
    }

    fn ca(&self, name: &str) -> (PathBuf, PathBuf) {
        let certificate = self.path.join(format!("{name}.ca.crt.pem"));
        let private_key = self.path.join(format!("{name}.ca.key.pem"));
        run_openssl(vec![
            "req".into(),
            "-x509".into(),
            "-newkey".into(),
            "rsa:2048".into(),
            "-nodes".into(),
            "-sha256".into(),
            "-days".into(),
            "2".into(),
            "-subj".into(),
            format!("/CN={name} machine CA"),
            "-addext".into(),
            "basicConstraints=critical,CA:TRUE,pathlen:1".into(),
            "-addext".into(),
            "keyUsage=critical,keyCertSign,cRLSign".into(),
            "-keyout".into(),
            path(&private_key).into(),
            "-out".into(),
            path(&certificate).into(),
        ]);
        (certificate, private_key)
    }

    fn leaf(
        &self,
        name: &str,
        ca_certificate: &Path,
        ca_key: &Path,
        extended_key_usage: &str,
        subject_alt_name: Option<&str>,
        validity: Option<(&str, &str)>,
    ) -> (PathBuf, PathBuf) {
        let certificate = self.path.join(format!("{name}.crt.pem"));
        let private_key = self.path.join(format!("{name}.key.pem"));
        let csr = self.path.join(format!("{name}.csr.pem"));
        let extension_file = self.path.join(format!("{name}.ext"));
        let mut extensions = format!(
            "basicConstraints=critical,CA:FALSE\n\
             keyUsage=critical,digitalSignature,keyEncipherment\n\
             extendedKeyUsage=critical,{extended_key_usage}\n"
        );
        if let Some(subject_alt_name) = subject_alt_name {
            extensions.push_str(&format!("subjectAltName={subject_alt_name}\n"));
        }
        fs::write(&extension_file, extensions).expect("leaf extensions must be written");
        run_openssl(vec![
            "req".into(),
            "-new".into(),
            "-newkey".into(),
            "rsa:2048".into(),
            "-nodes".into(),
            "-sha256".into(),
            "-subj".into(),
            format!("/CN={name}"),
            "-keyout".into(),
            path(&private_key).into(),
            "-out".into(),
            path(&csr).into(),
        ]);
        let mut signing_args = vec![
            "x509".into(),
            "-req".into(),
            "-in".into(),
            path(&csr).into(),
            "-CA".into(),
            path(ca_certificate).into(),
            "-CAkey".into(),
            path(ca_key).into(),
            "-CAcreateserial".into(),
            "-sha256".into(),
            "-extfile".into(),
            path(&extension_file).into(),
            "-out".into(),
            path(&certificate).into(),
        ];
        match validity {
            Some((not_before, not_after)) => {
                signing_args.extend([
                    "-not_before".into(),
                    not_before.into(),
                    "-not_after".into(),
                    not_after.into(),
                ]);
            }
            None => signing_args.extend(["-days".into(), "2".into()]),
        }
        run_openssl(signing_args);
        (certificate, private_key)
    }
}

impl Drop for CertificateFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn path(value: &Path) -> &str {
    value.to_str().expect("fixture path must be UTF-8")
}

fn run_openssl(arguments: Vec<String>) {
    let status = Command::new("openssl")
        .args(arguments)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("OpenSSL is required for this acceptance");
    assert!(status.success(), "OpenSSL command must succeed");
}

fn certificates(path: &Path) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(&fs::read(path).expect("certificate PEM must be readable"))
        .collect::<Result<Vec<_>, _>>()
        .expect("certificate PEM must decode")
        .into_iter()
        .map(CertificateDer::into_owned)
        .collect()
}

fn private_key(path: &Path) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_slice(&fs::read(path).expect("private key PEM must be readable"))
        .expect("private key PEM must decode")
}

fn server_config(
    server_certificate: &Path,
    server_key: &Path,
    client_ca: &Path,
) -> Arc<rustls::ServerConfig> {
    MtlsConfig::from_settings(MtlsSettings::enabled(
        server_certificate,
        server_key,
        client_ca,
        SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 0),
    ))
    .expect("machine mTLS configuration must build")
    .server_config()
    .expect("machine mTLS configuration must be enabled")
}

fn client_config(
    server_ca: &Path,
    client_certificate: &Path,
    client_key: &Path,
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for certificate in certificates(server_ca) {
        roots.add(certificate).expect("server CA must be trusted");
    }
    let builder =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 client configuration must build")
            .with_root_certificates(roots);
    Arc::new(
        builder
            .with_client_auth_cert(certificates(client_certificate), private_key(client_key))
            .expect("client certificate configuration must build"),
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
    connector
        .connect(server_name, stream)
        .await
        .map_err(|error| format!("TLS handshake: {error}"))
}

async fn accepted_peer(task: JoinHandle<MachineMtlsRemoteAddr>) -> MachineMtlsRemoteAddr {
    timeout(Duration::from_secs(3), task)
        .await
        .expect("listener must accept a valid peer after invalid peers")
        .expect("listener accept task must not panic")
}

#[tokio::test]
async fn machine_listener_rejects_lifecycle_and_identity_invalid_certificates() {
    let fixture = CertificateFixture::new();
    let (ca_certificate, ca_key) = fixture.ca("lifecycle");
    let (server_certificate, server_key) = fixture.leaf(
        "server",
        &ca_certificate,
        &ca_key,
        "serverAuth",
        Some("DNS:localhost"),
        None,
    );
    let (wrong_eku_certificate, wrong_eku_key) = fixture.leaf(
        "wrong-eku",
        &ca_certificate,
        &ca_key,
        "serverAuth",
        Some("URI:spiffe://example.test/workload/wrong-eku"),
        None,
    );
    let (expired_certificate, expired_key) = fixture.leaf(
        "expired",
        &ca_certificate,
        &ca_key,
        "clientAuth",
        Some("URI:spiffe://example.test/workload/expired"),
        Some(("20000101000000Z", "20010101000000Z")),
    );
    let (not_yet_certificate, not_yet_key) = fixture.leaf(
        "not-yet",
        &ca_certificate,
        &ca_key,
        "clientAuth",
        Some("URI:spiffe://example.test/workload/not-yet"),
        Some(("20990101000000Z", "21000101000000Z")),
    );
    let (wrong_san_certificate, wrong_san_key) = fixture.leaf(
        "wrong-san",
        &ca_certificate,
        &ca_key,
        "clientAuth",
        Some("DNS:workload.example.test"),
        None,
    );
    let (missing_san_certificate, missing_san_key) = fixture.leaf(
        "missing-san",
        &ca_certificate,
        &ca_key,
        "clientAuth",
        None,
        None,
    );
    let (valid_certificate, valid_key) = fixture.leaf(
        "valid",
        &ca_certificate,
        &ca_key,
        "clientAuth",
        Some("URI:spiffe://example.test/workload/valid"),
        None,
    );

    let listener = MachineMtlsListener::bind(
        "127.0.0.1:0".parse().expect("loopback address must parse"),
        server_config(&server_certificate, &server_key, &ca_certificate),
    )
    .await
    .expect("machine listener must bind");
    let address = listener.local_addr().expect("listener address must exist");
    let accept_task = tokio::spawn(async move {
        let mut listener = listener;
        listener.accept().await.1
    });

    for (certificate, key) in [
        (&wrong_eku_certificate, &wrong_eku_key),
        (&expired_certificate, &expired_key),
        (&not_yet_certificate, &not_yet_key),
        (&wrong_san_certificate, &wrong_san_key),
        (&missing_san_certificate, &missing_san_key),
    ] {
        if let Ok(stream) = connect_client(address, &ca_certificate, certificate, key).await {
            drop(stream);
        }
    }

    let valid_stream = connect_client(address, &ca_certificate, &valid_certificate, &valid_key)
        .await
        .expect("valid client must complete TLS after rejected peers");
    let remote_addr = accepted_peer(accept_task).await;
    assert_eq!(
        remote_addr
            .connection_info()
            .expect("valid peer must carry verified context")
            .candidate()
            .canonical_uri(),
        "spiffe://example.test/workload/valid"
    );
    drop(valid_stream);
}
