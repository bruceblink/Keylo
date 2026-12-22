use axum::{routing::get, serve::Listener, Router};
use keylo::machine_mtls::{MachineMtlsConnectionError, MachineMtlsConnectionInfo};
use keylo::mtls::{
    MtlsConfig, MtlsListener, MtlsSettings, VerifiedPeerContext, VerifiedPeerContextError,
};
use keylo::mtls_identity::UriSanCandidateError;
use rustls::{
    client::ClientConfig,
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName},
    RootCertStore, ServerConnection,
};
use std::{
    fs,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use uuid::Uuid;

struct CertificateFixture {
    path: PathBuf,
}

impl CertificateFixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "keylo-mtls-listener-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&path).expect("create mTLS test directory");
        Self { path }
    }

    fn generate_ca(&self, name: &str) -> (PathBuf, PathBuf) {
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

    fn generate_leaf(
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

fn path(path: &Path) -> &str {
    path.to_str().expect("temporary certificate path is UTF-8")
}

fn run_openssl<const N: usize>(args: [&str; N]) {
    let status = Command::new("openssl")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("OpenSSL is required for the synthetic mTLS test");
    assert!(status.success(), "OpenSSL command failed");
}

fn pem_certificates(path: &Path) -> Vec<CertificateDer<'static>> {
    let bytes = fs::read(path).expect("read certificate PEM");
    CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .expect("decode certificate PEM")
        .into_iter()
        .map(CertificateDer::into_owned)
        .collect()
}

fn pem_private_key(path: &Path) -> PrivateKeyDer<'static> {
    let bytes = fs::read(path).expect("read private key PEM");
    PrivateKeyDer::from_pem_slice(&bytes).expect("decode private key PEM")
}

fn client_config(
    server_ca: &Path,
    client_certificate: Option<&Path>,
    client_key: Option<&Path>,
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for certificate in pem_certificates(server_ca) {
        roots.add(certificate).expect("add server CA root");
    }
    let builder =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 client configuration")
            .with_root_certificates(roots);
    let config = match (client_certificate, client_key) {
        (Some(certificate), Some(key)) => builder
            .with_client_auth_cert(pem_certificates(certificate), pem_private_key(key))
            .expect("client certificate configuration"),
        (None, None) => builder.with_no_client_auth(),
        _ => panic!("client certificate and key must be supplied together"),
    };
    Arc::new(config)
}

async fn start_server(
    server_certificate: &Path,
    server_key: &Path,
    client_ca: &Path,
) -> (SocketAddr, JoinHandle<()>) {
    let settings = MtlsSettings::enabled(
        server_certificate,
        server_key,
        client_ca,
        SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 0),
    );
    let config = MtlsConfig::from_settings(settings).expect("mTLS configuration must build");
    let listener = MtlsListener::bind(
        "127.0.0.1:0".parse().expect("loopback address"),
        config
            .server_config()
            .expect("mTLS server config is enabled"),
    )
    .await
    .expect("mTLS listener must bind");
    let address = listener.local_addr().expect("mTLS listener address");
    let router = Router::new().route("/readyz", get(|| async { "ok" }));
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (address, task)
}

async fn start_context_server(
    server_certificate: &Path,
    server_key: &Path,
    client_ca: &Path,
) -> (
    SocketAddr,
    JoinHandle<Result<VerifiedPeerContext, VerifiedPeerContextError>>,
) {
    let settings = MtlsSettings::enabled(
        server_certificate,
        server_key,
        client_ca,
        SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 0),
    );
    let config = MtlsConfig::from_settings(settings).expect("mTLS configuration must build");
    let mut listener = MtlsListener::bind(
        "127.0.0.1:0".parse().expect("loopback address"),
        config
            .server_config()
            .expect("mTLS server config is enabled"),
    )
    .await
    .expect("mTLS listener must bind");
    let address = listener.local_addr().expect("mTLS listener address");
    let task = tokio::spawn(async move {
        let (stream, remote_addr) = listener.accept().await;
        VerifiedPeerContext::from_stream(&stream, remote_addr.socket_addr())
    });
    (address, task)
}

async fn complete_client_handshake(
    address: SocketAddr,
    server_ca: &Path,
    client_certificate: &Path,
    client_key: &Path,
) -> Result<(), String> {
    let connector = TlsConnector::from(client_config(
        server_ca,
        Some(client_certificate),
        Some(client_key),
    ));
    let stream = TcpStream::connect(address)
        .await
        .map_err(|error| format!("connect: {error}"))?;
    let server_name = ServerName::try_from(String::from("localhost"))
        .map_err(|error| format!("server name: {error}"))?;
    connector
        .connect(server_name, stream)
        .await
        .map_err(|error| format!("TLS handshake: {error}"))?;
    Ok(())
}

async fn context_for_client(
    server_certificate: &Path,
    server_key: &Path,
    client_ca: &Path,
    client_certificate: &Path,
    client_key: &Path,
) -> VerifiedPeerContext {
    let (address, server) = start_context_server(server_certificate, server_key, client_ca).await;
    complete_client_handshake(address, client_ca, client_certificate, client_key)
        .await
        .expect("client handshake must complete");
    timeout(Duration::from_secs(2), server)
        .await
        .expect("context server must finish")
        .expect("context server task must not panic")
        .expect("verified peer context must be available")
}

async fn start_machine_context_server(
    server_certificate: &Path,
    server_key: &Path,
    client_ca: &Path,
) -> (
    SocketAddr,
    JoinHandle<Result<MachineMtlsConnectionInfo, MachineMtlsConnectionError>>,
) {
    let settings = MtlsSettings::enabled(
        server_certificate,
        server_key,
        client_ca,
        SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 0),
    );
    let config = MtlsConfig::from_settings(settings).expect("mTLS configuration must build");
    let mut listener = MtlsListener::bind(
        "127.0.0.1:0".parse().expect("loopback address"),
        config
            .server_config()
            .expect("mTLS server config is enabled"),
    )
    .await
    .expect("mTLS listener must bind");
    let address = listener.local_addr().expect("mTLS listener address");
    let task = tokio::spawn(async move {
        let (stream, remote_addr) = listener.accept().await;
        MachineMtlsConnectionInfo::from_stream(&stream, remote_addr.socket_addr())
    });
    (address, task)
}

async fn machine_context_for_client(
    server_certificate: &Path,
    server_key: &Path,
    client_ca: &Path,
    client_certificate: &Path,
    client_key: &Path,
) -> Result<MachineMtlsConnectionInfo, MachineMtlsConnectionError> {
    let (address, server) =
        start_machine_context_server(server_certificate, server_key, client_ca).await;
    complete_client_handshake(address, client_ca, client_certificate, client_key)
        .await
        .expect("client handshake must complete");
    timeout(Duration::from_secs(2), server)
        .await
        .expect("machine context server must finish")
        .expect("machine context server task must not panic")
}

async fn mtls_request(
    address: SocketAddr,
    server_ca: &Path,
    client_certificate: Option<&Path>,
    client_key: Option<&Path>,
) -> Result<Vec<u8>, String> {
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
        .write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .map_err(|error| format!("write: {error}"))?;
    let mut response = Vec::new();
    timeout(Duration::from_secs(2), stream.read_to_end(&mut response))
        .await
        .map_err(|error| format!("response timeout: {error}"))?
        .map_err(|error| format!("read: {error}"))?;
    Ok(response)
}

fn assert_connection_rejected(error: String) {
    assert!(
        error.contains("TLS handshake") || error.contains("read") || error.contains("connect"),
        "mTLS connection must fail closed: {error}"
    );
}

#[test]
fn disabled_mtls_does_not_build_a_server_configuration() {
    let config = MtlsConfig::from_settings(MtlsSettings::disabled())
        .expect("disabled mTLS settings must be accepted");
    assert!(!config.is_enabled());
    assert!(config.server_config().is_none());
}

#[tokio::test]
async fn mtls_listener_accepts_a_client_certificate_from_the_trusted_ca() {
    let fixture = CertificateFixture::new();
    let (ca_certificate, ca_key) = fixture.generate_ca("trusted");
    let (server_certificate, server_key) = fixture.generate_leaf(
        "server",
        &ca_certificate,
        &ca_key,
        "serverAuth",
        "DNS:localhost",
    );
    let (client_certificate, client_key) = fixture.generate_leaf(
        "client",
        &ca_certificate,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example/workload",
    );
    let (address, server) = start_server(&server_certificate, &server_key, &ca_certificate).await;

    let response = mtls_request(
        address,
        &ca_certificate,
        Some(&client_certificate),
        Some(&client_key),
    )
    .await
    .expect("trusted client certificate must complete mTLS");
    assert!(response.starts_with(b"HTTP/1.1 200 OK"));
    assert!(response.ends_with(b"ok"));

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn mtls_listener_rejects_a_client_without_a_certificate() {
    let fixture = CertificateFixture::new();
    let (ca_certificate, ca_key) = fixture.generate_ca("trusted");
    let (server_certificate, server_key) = fixture.generate_leaf(
        "server",
        &ca_certificate,
        &ca_key,
        "serverAuth",
        "DNS:localhost",
    );
    let (address, server) = start_server(&server_certificate, &server_key, &ca_certificate).await;

    let error = mtls_request(address, &ca_certificate, None, None)
        .await
        .expect_err("mTLS must reject a client without a certificate");
    assert_connection_rejected(error);

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn mtls_listener_rejects_a_client_from_an_untrusted_ca() {
    let fixture = CertificateFixture::new();
    let (trusted_ca, trusted_key) = fixture.generate_ca("trusted");
    let (untrusted_ca, untrusted_key) = fixture.generate_ca("untrusted");
    let (server_certificate, server_key) = fixture.generate_leaf(
        "server",
        &trusted_ca,
        &trusted_key,
        "serverAuth",
        "DNS:localhost",
    );
    let (client_certificate, client_key) = fixture.generate_leaf(
        "untrusted-client",
        &untrusted_ca,
        &untrusted_key,
        "clientAuth",
        "URI:spiffe://untrusted/workload",
    );
    let (address, server) = start_server(&server_certificate, &server_key, &trusted_ca).await;

    let error = mtls_request(
        address,
        &trusted_ca,
        Some(&client_certificate),
        Some(&client_key),
    )
    .await
    .expect_err("mTLS must reject a client from an untrusted CA");
    assert_connection_rejected(error);

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn mtls_listener_rejects_a_client_with_server_only_eku() {
    let fixture = CertificateFixture::new();
    let (ca_certificate, ca_key) = fixture.generate_ca("trusted");
    let (server_certificate, server_key) = fixture.generate_leaf(
        "server",
        &ca_certificate,
        &ca_key,
        "serverAuth",
        "DNS:localhost",
    );
    let (client_certificate, client_key) = fixture.generate_leaf(
        "wrong-eku-client",
        &ca_certificate,
        &ca_key,
        "serverAuth",
        "URI:spiffe://example/not-a-client",
    );
    let (address, server) = start_server(&server_certificate, &server_key, &ca_certificate).await;

    let error = mtls_request(
        address,
        &ca_certificate,
        Some(&client_certificate),
        Some(&client_key),
    )
    .await
    .expect_err("mTLS must reject a client certificate with server-only EKU");
    assert_connection_rejected(error);

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn verified_peer_context_records_stable_leaf_digest() {
    let fixture = CertificateFixture::new();
    let (ca_certificate, ca_key) = fixture.generate_ca("stable-context");
    let (server_certificate, server_key) = fixture.generate_leaf(
        "stable-server",
        &ca_certificate,
        &ca_key,
        "serverAuth",
        "DNS:localhost",
    );
    let (client_certificate, client_key) = fixture.generate_leaf(
        "stable-client",
        &ca_certificate,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example/stable",
    );

    let first = context_for_client(
        &server_certificate,
        &server_key,
        &ca_certificate,
        &client_certificate,
        &client_key,
    )
    .await;
    let second = context_for_client(
        &server_certificate,
        &server_key,
        &ca_certificate,
        &client_certificate,
        &client_key,
    )
    .await;

    assert_eq!(
        first.leaf_certificate_sha256(),
        second.leaf_certificate_sha256()
    );
    assert_eq!(first.certificate_chain_len(), 1);
    assert!(first.client_certificate_verified());
    assert_eq!(first.remote_addr().ip(), IpAddr::from([127, 0, 0, 1]));
}

#[tokio::test]
async fn verified_peer_context_changes_for_a_different_leaf_certificate() {
    let fixture = CertificateFixture::new();
    let (ca_certificate, ca_key) = fixture.generate_ca("different-context");
    let (server_certificate, server_key) = fixture.generate_leaf(
        "different-server",
        &ca_certificate,
        &ca_key,
        "serverAuth",
        "DNS:localhost",
    );
    let (first_client_certificate, first_client_key) = fixture.generate_leaf(
        "first-client",
        &ca_certificate,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example/first",
    );
    let (second_client_certificate, second_client_key) = fixture.generate_leaf(
        "second-client",
        &ca_certificate,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example/second",
    );

    let first = context_for_client(
        &server_certificate,
        &server_key,
        &ca_certificate,
        &first_client_certificate,
        &first_client_key,
    )
    .await;
    let second = context_for_client(
        &server_certificate,
        &server_key,
        &ca_certificate,
        &second_client_certificate,
        &second_client_key,
    )
    .await;

    assert_ne!(
        first.leaf_certificate_sha256(),
        second.leaf_certificate_sha256()
    );
}

#[test]
fn verified_peer_context_rejects_an_incomplete_handshake() {
    let fixture = CertificateFixture::new();
    let (ca_certificate, ca_key) = fixture.generate_ca("missing-context");
    let (server_certificate, server_key) = fixture.generate_leaf(
        "missing-server",
        &ca_certificate,
        &ca_key,
        "serverAuth",
        "DNS:localhost",
    );
    let settings = MtlsSettings::enabled(
        &server_certificate,
        &server_key,
        &ca_certificate,
        "127.0.0.1:0".parse().expect("loopback address"),
    );
    let config = MtlsConfig::from_settings(settings).expect("mTLS configuration must build");
    let connection = ServerConnection::new(config.server_config().expect("server config"))
        .expect("server connection must build");

    let error = VerifiedPeerContext::from_server_connection(
        &connection,
        "127.0.0.1:443".parse().expect("socket address"),
    )
    .expect_err("missing peer certificate must fail closed");
    assert_eq!(error, VerifiedPeerContextError::HandshakeIncomplete);
}

#[tokio::test]
async fn machine_mtls_connection_info_extracts_one_verified_uri_candidate() {
    let fixture = CertificateFixture::new();
    let (ca_certificate, ca_key) = fixture.generate_ca("machine-valid");
    let (server_certificate, server_key) = fixture.generate_leaf(
        "machine-server",
        &ca_certificate,
        &ca_key,
        "serverAuth",
        "DNS:localhost",
    );
    let (client_certificate, client_key) = fixture.generate_leaf(
        "machine-client",
        &ca_certificate,
        &ca_key,
        "clientAuth",
        "URI:spiffe://EXAMPLE.TEST/workload/api",
    );

    let info = machine_context_for_client(
        &server_certificate,
        &server_key,
        &ca_certificate,
        &client_certificate,
        &client_key,
    )
    .await
    .expect("valid URI SAN must produce machine connection info");

    assert!(info.peer_context().client_certificate_verified());
    assert_eq!(info.candidate().trust_domain(), "example.test");
    assert_eq!(info.candidate().workload_path(), "/workload/api");
    assert_eq!(
        info.candidate().canonical_uri(),
        "spiffe://example.test/workload/api"
    );
    assert_eq!(info.remote_addr().ip(), IpAddr::from([127, 0, 0, 1]));
    assert_eq!(info.leaf_certificate_sha256().len(), 64);
}

#[tokio::test]
async fn machine_mtls_connection_info_rejects_a_missing_uri_candidate() {
    let fixture = CertificateFixture::new();
    let (ca_certificate, ca_key) = fixture.generate_ca("machine-missing");
    let (server_certificate, server_key) = fixture.generate_leaf(
        "machine-server",
        &ca_certificate,
        &ca_key,
        "serverAuth",
        "DNS:localhost",
    );
    let (client_certificate, client_key) = fixture.generate_leaf(
        "machine-client",
        &ca_certificate,
        &ca_key,
        "clientAuth",
        "DNS:workload.example.test",
    );

    let error = machine_context_for_client(
        &server_certificate,
        &server_key,
        &ca_certificate,
        &client_certificate,
        &client_key,
    )
    .await
    .expect_err("missing URI SAN must fail closed");

    assert_eq!(
        error,
        MachineMtlsConnectionError::InvalidUriSan(
            UriSanCandidateError::NonUriSubjectAlternativeName
        )
    );
}

#[tokio::test]
async fn machine_mtls_connection_info_rejects_an_invalid_uri_candidate() {
    let fixture = CertificateFixture::new();
    let (ca_certificate, ca_key) = fixture.generate_ca("machine-invalid");
    let (server_certificate, server_key) = fixture.generate_leaf(
        "machine-server",
        &ca_certificate,
        &ca_key,
        "serverAuth",
        "DNS:localhost",
    );
    let (client_certificate, client_key) = fixture.generate_leaf(
        "machine-client",
        &ca_certificate,
        &ca_key,
        "clientAuth",
        "URI:https://example.test/workload/api",
    );

    let error = machine_context_for_client(
        &server_certificate,
        &server_key,
        &ca_certificate,
        &client_certificate,
        &client_key,
    )
    .await
    .expect_err("non-SPIFFE URI SAN must fail closed");

    assert_eq!(
        error,
        MachineMtlsConnectionError::InvalidUriSan(UriSanCandidateError::InvalidScheme)
    );
}
