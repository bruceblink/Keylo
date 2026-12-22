use axum::{
    extract::Extension, http::StatusCode, middleware, routing::get, serve::Listener, Router,
};
use axum_test::TestServer;
use keylo::{
    machine_mtls::MachineMtlsConnectionInfo,
    machine_mtls_listener::{
        machine_connection_info_middleware, MachineMtlsListener, MachineMtlsRemoteAddr,
    },
    mtls::{MtlsConfig, MtlsSettings},
};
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
            "keylo-machine-mtls-listener-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&path).expect("create certificate fixture directory");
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
    path.to_str().expect("certificate fixture path is UTF-8")
}

fn run_openssl<const N: usize>(args: [&str; N]) {
    let status = Command::new("openssl")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("OpenSSL is required for the machine mTLS test");
    assert!(status.success(), "OpenSSL command failed");
}

fn pem_certificates(path: &Path) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(&fs::read(path).expect("read certificate PEM"))
        .collect::<Result<Vec<_>, _>>()
        .expect("decode certificate PEM")
        .into_iter()
        .map(CertificateDer::into_owned)
        .collect()
}

fn pem_private_key(path: &Path) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_slice(&fs::read(path).expect("read private key PEM"))
        .expect("decode private key PEM")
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

fn server_config(
    server_certificate: &Path,
    server_key: &Path,
    client_ca: &Path,
) -> Arc<rustls::ServerConfig> {
    let settings = MtlsSettings::enabled(
        server_certificate,
        server_key,
        client_ca,
        SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 0),
    );
    MtlsConfig::from_settings(settings)
        .expect("mTLS configuration must build")
        .server_config()
        .expect("mTLS server configuration must be enabled")
}

async fn start_machine_app(
    server_certificate: &Path,
    server_key: &Path,
    client_ca: &Path,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = MachineMtlsListener::bind(
        "127.0.0.1:0".parse().expect("loopback address"),
        server_config(server_certificate, server_key, client_ca),
    )
    .await
    .expect("machine mTLS listener must bind");
    let address = listener.local_addr().expect("listener address");
    async fn probe(Extension(info): Extension<MachineMtlsConnectionInfo>) -> String {
        info.candidate().canonical_uri().to_owned()
    }
    let app = Router::new()
        .route("/probe", get(probe))
        .layer(middleware::from_fn(machine_connection_info_middleware));
    let task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<MachineMtlsRemoteAddr>(),
        )
        .await;
    });
    (address, task)
}

async fn start_machine_acceptor(
    server_certificate: &Path,
    server_key: &Path,
    client_ca: &Path,
) -> (SocketAddr, JoinHandle<MachineMtlsRemoteAddr>) {
    let mut listener = MachineMtlsListener::bind(
        "127.0.0.1:0".parse().expect("loopback address"),
        server_config(server_certificate, server_key, client_ca),
    )
    .await
    .expect("machine mTLS listener must bind");
    let address = listener.local_addr().expect("listener address");
    let task = tokio::spawn(async move {
        let (_stream, remote_addr) = listener.accept().await;
        remote_addr
    });
    (address, task)
}

async fn machine_request(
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
        .write_all(
            b"GET /probe HTTP/1.1\r\nHost: localhost\r\nX-Machine-Principal: forged\r\nConnection: close\r\n\r\n",
        )
        .await
        .map_err(|error| format!("write: {error}"))?;
    let mut response = Vec::new();
    timeout(Duration::from_secs(2), stream.read_to_end(&mut response))
        .await
        .map_err(|error| format!("response timeout: {error}"))?
        .map_err(|error| format!("read: {error}"))?;
    Ok(response)
}

async fn wait_for_accept(task: JoinHandle<MachineMtlsRemoteAddr>) -> MachineMtlsRemoteAddr {
    timeout(Duration::from_secs(2), task)
        .await
        .expect("listener must accept a valid machine peer")
        .expect("listener task must not panic")
}

#[tokio::test]
async fn machine_listener_injects_verified_context_and_ignores_headers() {
    let fixture = CertificateFixture::new();
    let (ca_certificate, ca_key) = fixture.generate_ca("valid");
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
        "URI:spiffe://example.test/workload/api",
    );
    let (address, task) =
        start_machine_app(&server_certificate, &server_key, &ca_certificate).await;

    let response = machine_request(
        address,
        &ca_certificate,
        Some(&client_certificate),
        Some(&client_key),
    )
    .await
    .expect("valid machine request must complete");
    let response = String::from_utf8(response).expect("response must be UTF-8");
    assert!(response.starts_with("HTTP/1.1 200 OK"));
    assert!(response.contains("spiffe://example.test/workload/api"));
    assert!(!response.contains("forged"));

    task.abort();
    let _ = task.await;
}

#[tokio::test]
async fn machine_listener_skips_invalid_uri_san_and_accepts_next_peer() {
    let fixture = CertificateFixture::new();
    let (ca_certificate, ca_key) = fixture.generate_ca("invalid-san");
    let (server_certificate, server_key) = fixture.generate_leaf(
        "server",
        &ca_certificate,
        &ca_key,
        "serverAuth",
        "DNS:localhost",
    );
    let (invalid_certificate, invalid_key) = fixture.generate_leaf(
        "invalid-client",
        &ca_certificate,
        &ca_key,
        "clientAuth",
        "DNS:workload.example.test",
    );
    let (valid_certificate, valid_key) = fixture.generate_leaf(
        "valid-client",
        &ca_certificate,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/next",
    );
    let (address, task) =
        start_machine_acceptor(&server_certificate, &server_key, &ca_certificate).await;

    let _ = machine_request(
        address,
        &ca_certificate,
        Some(&invalid_certificate),
        Some(&invalid_key),
    )
    .await;
    let _ = machine_request(
        address,
        &ca_certificate,
        Some(&valid_certificate),
        Some(&valid_key),
    )
    .await;
    let remote_addr = wait_for_accept(task).await;
    assert_eq!(
        remote_addr
            .connection_info()
            .expect("valid peer must carry context")
            .candidate()
            .canonical_uri(),
        "spiffe://example.test/workload/next"
    );
}

#[tokio::test]
async fn machine_listener_skips_missing_client_certificate() {
    let fixture = CertificateFixture::new();
    let (ca_certificate, ca_key) = fixture.generate_ca("missing-cert");
    let (server_certificate, server_key) = fixture.generate_leaf(
        "server",
        &ca_certificate,
        &ca_key,
        "serverAuth",
        "DNS:localhost",
    );
    let (valid_certificate, valid_key) = fixture.generate_leaf(
        "valid-client",
        &ca_certificate,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/after-missing",
    );
    let (address, task) =
        start_machine_acceptor(&server_certificate, &server_key, &ca_certificate).await;

    let missing = machine_request(address, &ca_certificate, None, None).await;
    assert!(
        missing.is_err(),
        "missing client certificate must fail closed"
    );
    let _ = machine_request(
        address,
        &ca_certificate,
        Some(&valid_certificate),
        Some(&valid_key),
    )
    .await;
    let remote_addr = wait_for_accept(task).await;
    assert!(remote_addr.connection_info().is_some());
}

#[tokio::test]
async fn machine_context_middleware_rejects_requests_without_listener_evidence() {
    let app = Router::new()
        .route("/probe", get(|| async { "unexpected" }))
        .layer(middleware::from_fn(machine_connection_info_middleware));
    let server = TestServer::new(app);
    let response = server.get("/probe").await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
}
