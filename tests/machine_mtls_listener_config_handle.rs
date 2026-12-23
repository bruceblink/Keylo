//! Cloneable machine mTLS listener configuration handle acceptance.
//!
//! The test uses two client CAs. It proves that a replacement through a
//! detached handle affects new handshakes while a connection that already
//! completed the handshake remains usable. No watcher or database source is
//! involved.

use axum::serve::Listener;
use keylo::{
    machine_mtls_listener::{MachineMtlsListener, MachineMtlsListenerConfigHandle},
    mtls::{MtlsConfig, MtlsSettings},
    mtls_trust_bundle_listener_apply::apply_trust_bundle_snapshot_to_listener_handle,
    mtls_trust_bundle_runtime::MachineTrustBundleRuntime,
};
use rustls::{
    client::ClientConfig,
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName},
    RootCertStore,
};
use sha2::{Digest, Sha256};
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
    time::timeout,
};
use tokio_rustls::{client::TlsStream, TlsConnector};
use uuid::Uuid;

struct CertificateFixture {
    path: PathBuf,
}

impl CertificateFixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "keylo-machine-mtls-reload-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&path).expect("create certificate fixture directory");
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

fn path(path: &Path) -> &str {
    path.to_str().expect("certificate fixture path is UTF-8")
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
        .expect("mTLS server configuration must build")
        .server_config()
        .expect("mTLS server configuration must be enabled")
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
    connector
        .connect(server_name, stream)
        .await
        .map_err(|error| format!("TLS handshake: {error}"))
}

#[tokio::test]
async fn explicit_server_config_swap_only_changes_future_handshakes() {
    let fixture = CertificateFixture::new();
    let (server_ca, server_ca_key) = fixture.ca("server");
    let (server_certificate, server_key) = fixture.leaf(
        "server",
        &server_ca,
        &server_ca_key,
        "serverAuth",
        "DNS:localhost",
    );
    let (client_ca_a, client_ca_a_key) = fixture.ca("client-a");
    let (client_a_certificate, client_a_key) = fixture.leaf(
        "client-a",
        &client_ca_a,
        &client_ca_a_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/reload-a",
    );
    let (client_ca_b, client_ca_b_key) = fixture.ca("client-b");
    let (client_b_certificate, client_b_key) = fixture.leaf(
        "client-b",
        &client_ca_b,
        &client_ca_b_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/reload-b",
    );

    let listener_config = server_config(&server_certificate, &server_key, &client_ca_a);
    let listener = MachineMtlsListener::bind(
        "127.0.0.1:0".parse().expect("loopback address"),
        listener_config,
    )
    .await
    .expect("machine listener must bind");
    let address = listener.local_addr().expect("machine listener address");
    let config_handle: MachineMtlsListenerConfigHandle = listener.config_handle();
    let mut listener = listener;

    let client_a_task = tokio::spawn({
        let server_ca = server_ca.clone();
        let client_certificate = client_a_certificate.clone();
        let client_key = client_a_key.clone();
        async move { connect_client(address, &server_ca, &client_certificate, &client_key).await }
    });
    let (mut server_a, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .expect("listener must accept the first client");
    let mut client_a = client_a_task
        .await
        .expect("client task must not panic")
        .expect("client A must complete the initial handshake");

    client_a
        .write_all(b"old")
        .await
        .expect("old client remains writable");
    let mut old_data = [0_u8; 3];
    server_a
        .read_exact(&mut old_data)
        .await
        .expect("old connection remains readable");
    assert_eq!(&old_data, b"old");

    let client_b_bundle = fs::read(&client_ca_b).expect("client B CA must be readable");
    let runtime = MachineTrustBundleRuntime::new();
    runtime
        .publish(
            1,
            "machine",
            "example.test",
            &client_b_bundle,
            Some(&hex::encode(Sha256::digest(&client_b_bundle))),
            Some(1),
        )
        .expect("client B trust bundle must publish");
    apply_trust_bundle_snapshot_to_listener_handle(
        &runtime,
        &server_certificate,
        &server_key,
        &config_handle,
    )
    .expect("handle snapshot application must succeed");

    let accept_task = tokio::spawn(async move { listener.accept().await });
    let old_client =
        connect_client(address, &server_ca, &client_a_certificate, &client_a_key).await;

    let client_b = connect_client(address, &server_ca, &client_b_certificate, &client_b_key)
        .await
        .expect("the new client CA must be accepted after replacement");
    let (_server_b, remote_b) = timeout(Duration::from_secs(2), accept_task)
        .await
        .expect("listener must accept the new client")
        .expect("listener task must not panic");
    assert_eq!(
        remote_b
            .connection_info()
            .expect("new client must carry verified context")
            .candidate()
            .canonical_uri(),
        "spiffe://example.test/workload/reload-b"
    );
    drop(old_client);
    drop(client_b);

    client_a
        .write_all(b"still")
        .await
        .expect("existing client remains writable after replacement");
    let mut retained_data = [0_u8; 5];
    server_a
        .read_exact(&mut retained_data)
        .await
        .expect("existing server stream remains readable after replacement");
    assert_eq!(&retained_data, b"still");
}
