use axum::{routing::get, Router};
use keylo::tls::{TlsConfig, TlsListener, TlsSettings};
use rustls::{
    client::ClientConfig,
    pki_types::{pem::PemObject, CertificateDer, ServerName},
    RootCertStore,
};
use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use uuid::Uuid;

struct FixtureDirectory {
    path: PathBuf,
}

impl FixtureDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "keylo-tls-listener-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&path).expect("create TLS listener test directory");
        Self { path }
    }

    fn generate_certificate(&self, name: &str) -> (PathBuf, PathBuf) {
        let certificate = self.path.join(format!("{name}.crt.pem"));
        let private_key = self.path.join(format!("{name}.key.pem"));
        let status = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-sha256",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                "keyUsage=critical,digitalSignature,keyEncipherment",
                "-addext",
                "extendedKeyUsage=serverAuth",
                "-keyout",
                private_key.to_str().expect("temporary key path is UTF-8"),
                "-out",
                certificate
                    .to_str()
                    .expect("temporary certificate path is UTF-8"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("OpenSSL is required for the synthetic TLS listener test");
        assert!(
            status.success(),
            "OpenSSL failed to generate TLS listener test material"
        );
        (certificate, private_key)
    }
}

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn test_router() -> Router {
    Router::new().route("/readyz", get(|| async { "ok" }))
}

async fn start_tls_server(certificate: &Path, private_key: &Path) -> (SocketAddr, JoinHandle<()>) {
    let tls = TlsConfig::from_settings(TlsSettings::enabled(certificate, private_key))
        .expect("synthetic TLS material must build a server config");
    let listener = TlsListener::bind(
        "127.0.0.1:0".parse().expect("loopback address"),
        tls.server_config().expect("TLS server config is enabled"),
    )
    .await
    .expect("TLS listener must bind");
    let address = listener.local_addr().expect("TLS listener address");
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, test_router()).await;
    });
    (address, task)
}

async fn tls_request(address: SocketAddr, certificate: &Path) -> Vec<u8> {
    let certificate = CertificateDer::from_pem_file(certificate).expect("read test certificate");
    let mut roots = RootCertStore::empty();
    roots.add(certificate).expect("add test certificate root");
    let client_config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 client config")
            .with_root_certificates(roots)
            .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_config));
    let stream = TcpStream::connect(address)
        .await
        .expect("connect TLS listener");
    let server_name =
        ServerName::try_from(String::from("localhost")).expect("localhost is a valid server name");
    let mut stream = connector
        .connect(server_name, stream)
        .await
        .expect("TLS 1.3 handshake");
    assert_eq!(
        stream.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3),
        "listener must negotiate TLS 1.3"
    );
    stream
        .write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("send TLS HTTP request");
    let mut response = Vec::new();
    timeout(Duration::from_secs(2), stream.read_to_end(&mut response))
        .await
        .expect("TLS response timeout")
        .expect("read TLS response");
    response
}

#[tokio::test]
async fn tls_listener_accepts_tls13_and_serves_http() {
    let fixture = FixtureDirectory::new();
    let (certificate, private_key) = fixture.generate_certificate("valid");
    let (address, server) = start_tls_server(&certificate, &private_key).await;

    let response = tls_request(address, &certificate).await;
    assert!(response.starts_with(b"HTTP/1.1 200 OK"));
    assert!(response.ends_with(b"ok"));

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn tls_listener_rejects_plain_http_and_continues_accepting_tls() {
    let fixture = FixtureDirectory::new();
    let (certificate, private_key) = fixture.generate_certificate("plain-rejected");
    let (address, server) = start_tls_server(&certificate, &private_key).await;

    let mut plain = TcpStream::connect(address)
        .await
        .expect("connect TLS listener with plain TCP");
    plain
        .write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .expect("write plain HTTP probe");
    let mut rejected = [0_u8; 16];
    let result = timeout(Duration::from_secs(2), plain.read(&mut rejected))
        .await
        .expect("plain connection rejection timeout");
    if let Ok(count) = result {
        assert!(
            count == 0 || !rejected[..count].starts_with(b"HTTP/1.1"),
            "plain HTTP must not receive an HTTP response"
        );
    }

    let response = tls_request(address, &certificate).await;
    assert!(response.starts_with(b"HTTP/1.1 200 OK"));

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn default_tcp_listener_still_serves_plain_http() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind plain HTTP listener");
    let address = listener.local_addr().expect("plain listener address");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, test_router()).await;
    });

    let mut stream = TcpStream::connect(address)
        .await
        .expect("connect plain HTTP listener");
    stream
        .write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("send plain HTTP request");
    let mut response = Vec::new();
    timeout(Duration::from_secs(2), stream.read_to_end(&mut response))
        .await
        .expect("plain HTTP response timeout")
        .expect("read plain HTTP response");
    assert!(response.starts_with(b"HTTP/1.1 200 OK"));

    server.abort();
    let _ = server.await;
}

#[test]
fn invalid_tls_material_fails_before_listener_startup() {
    let fixture = FixtureDirectory::new();
    let (certificate, private_key) = fixture.generate_certificate("certificate");
    let (_, mismatched_key) = fixture.generate_certificate("other-key");
    let mismatch = TlsConfig::from_settings(TlsSettings::enabled(&certificate, &mismatched_key));
    assert!(
        mismatch.is_err(),
        "certificate/key mismatch must fail startup"
    );

    let mut invalid_protocol = TlsSettings::enabled(certificate, private_key);
    invalid_protocol.protocol = "tls1.2".to_string();
    assert!(
        TlsConfig::from_settings(invalid_protocol).is_err(),
        "unsupported protocol must fail startup"
    );
}
