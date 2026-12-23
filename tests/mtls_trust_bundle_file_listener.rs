#![cfg(unix)]

//! Acceptance for the file watcher and machine listener composition.
//!
//! The test uses local OpenSSL certificates. It verifies that an accepted
//! bundle changes future handshakes, while a malformed later file leaves the
//! last working listener configuration active.

use axum::serve::Listener;
use keylo::{
    machine_mtls_listener::MachineMtlsListener,
    mtls_trust_bundle_file::reload_trust_bundle_file,
    mtls_trust_bundle_file_listener::{
        watch_trust_bundle_file_and_apply_listener, TrustBundleFileListenerConfig,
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
use tokio::{
    net::TcpStream,
    sync::watch,
    time::{sleep, timeout},
};
use tokio_rustls::{client::TlsStream, TlsConnector};
use uuid::Uuid;

struct Files {
    directory: PathBuf,
    bundle: PathBuf,
    manifest: PathBuf,
}

impl Files {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "keylo-trust-file-listener-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&directory).expect("fixture directory must be created");
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
            .expect("fixture directory must be private");
        Self {
            bundle: directory.join("bundle.pem"),
            manifest: directory.join("bundle.json"),
            directory,
        }
    }

    fn write(&self, version: u64, pem: &[u8], count: usize) {
        write_bundle(&self.bundle, &self.manifest, version, pem, count);
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

struct CertificateFixture {
    path: PathBuf,
}

impl CertificateFixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "keylo-trust-file-listener-certs-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&path).expect("certificate fixture directory must be created");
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
        .expect("leaf extension file must be written");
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

struct ListenerContext {
    _certificates: CertificateFixture,
    files: Files,
    runtime: MachineTrustBundleRuntime,
    server_ca: PathBuf,
    server_certificate: PathBuf,
    server_key: PathBuf,
    client_a_certificate: PathBuf,
    client_a_key: PathBuf,
    client_b_certificate: PathBuf,
    client_b_key: PathBuf,
    listener: MachineMtlsListener,
}

async fn listener_context() -> ListenerContext {
    let certificates = CertificateFixture::new();
    let (server_ca, server_ca_key) = certificates.ca("file-listener-server");
    let (server_certificate, server_key) = certificates.leaf(
        "file-listener-server",
        &server_ca,
        &server_ca_key,
        "serverAuth",
        "DNS:localhost",
    );
    let (client_ca_a, client_ca_a_key) = certificates.ca("file-listener-client-a");
    let (client_a_certificate, client_a_key) = certificates.leaf(
        "file-listener-client-a",
        &client_ca_a,
        &client_ca_a_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/file-a",
    );
    let (client_ca_b, client_ca_b_key) = certificates.ca("file-listener-client-b");
    let (client_b_certificate, client_b_key) = certificates.leaf(
        "file-listener-client-b",
        &client_ca_b,
        &client_ca_b_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/file-b",
    );
    let client_a_pem = fs::read(&client_ca_a).expect("client A CA must be readable");
    let files = Files::new();
    files.write(1, &client_a_pem, 1);
    let runtime = MachineTrustBundleRuntime::new();
    reload_trust_bundle_file(&runtime, &files.bundle, &files.manifest)
        .expect("initial file reload must succeed");
    let snapshot = runtime
        .snapshot()
        .expect("snapshot read must succeed")
        .expect("initial snapshot must exist");
    let server_config =
        build_machine_server_config_from_snapshot(&server_certificate, &server_key, &snapshot)
            .expect("initial server config must build");
    let listener = MachineMtlsListener::bind("127.0.0.1:0".parse().unwrap(), server_config)
        .await
        .expect("machine listener must bind");
    ListenerContext {
        _certificates: certificates,
        files,
        runtime,
        server_ca,
        server_certificate,
        server_key,
        client_a_certificate,
        client_a_key,
        client_b_certificate,
        client_b_key,
        listener,
    }
}

#[tokio::test]
async fn watcher_applies_new_bundle_keeps_last_working_listener_and_stops() {
    let ListenerContext {
        _certificates,
        files,
        runtime,
        server_ca,
        server_certificate,
        server_key,
        client_a_certificate,
        client_a_key,
        client_b_certificate,
        client_b_key,
        mut listener,
    } = listener_context().await;
    let client_b_pem = fs::read(_certificates.path.join("file-listener-client-b.ca.crt.pem"))
        .expect("client B CA must be readable");
    let address = listener
        .local_addr()
        .expect("listener address must be readable");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let bundle_path = files.bundle.clone();
    let manifest_path = files.manifest.clone();
    let runtime_for_updates = runtime.clone();
    let client_b_for_update = client_b_pem.clone();
    let update_task = tokio::spawn(async move {
        sleep(Duration::from_millis(50)).await;
        write_bundle(&bundle_path, &manifest_path, 2, &client_b_for_update, 1);
        wait_for_version(&runtime_for_updates, 2).await;
        sleep(Duration::from_millis(30)).await;
        write_bundle(
            &bundle_path,
            &manifest_path,
            3,
            b"-----BEGIN PRIVATE KEY-----\ninvalid\n-----END PRIVATE KEY-----\n",
            1,
        );
        sleep(Duration::from_millis(70)).await;
        shutdown_tx
            .send(true)
            .expect("watcher shutdown receiver exists");
    });
    watch_trust_bundle_file_and_apply_listener(
        runtime.clone(),
        TrustBundleFileListenerConfig {
            bundle_path: files.bundle.clone(),
            manifest_path: files.manifest.clone(),
            server_certificate_path: server_certificate.clone(),
            server_private_key_path: server_key.clone(),
            poll_interval: Duration::from_millis(10),
        },
        &listener,
        shutdown_rx,
    )
    .await
    .expect("watcher must stop cleanly");
    update_task.await.expect("update task must not panic");
    assert_eq!(snapshot_version(&runtime), 2);

    let accept_task = tokio::spawn(async move { listener.accept().await });
    let _old_client = connect_client(
        address,
        server_ca.clone(),
        client_a_certificate,
        client_a_key,
    )
    .await;
    sleep(Duration::from_millis(80)).await;
    assert!(
        !accept_task.is_finished(),
        "client A must not be returned by the listener after bundle B is applied"
    );
    let client_b = connect_client(
        address,
        server_ca.clone(),
        client_b_certificate,
        client_b_key,
    )
    .await
    .expect("client B must connect after bundle B is applied");
    let (_server_b, remote_b) = timeout(Duration::from_secs(2), accept_task)
        .await
        .expect("listener must accept client B")
        .expect("listener task must not panic");
    assert_eq!(
        remote_b
            .connection_info()
            .expect("client B connection info must exist")
            .candidate()
            .canonical_uri(),
        "spiffe://example.test/workload/file-b"
    );
    drop(client_b);
}

#[tokio::test]
async fn watcher_restores_runtime_after_apply_failure_and_retries() {
    let ListenerContext {
        _certificates,
        files,
        runtime,
        server_ca,
        server_certificate,
        server_key,
        client_b_certificate,
        client_b_key,
        mut listener,
        ..
    } = listener_context().await;
    let client_b_pem = fs::read(_certificates.path.join("file-listener-client-b.ca.crt.pem"))
        .expect("client B CA must be readable");
    let invalid_key = files.directory.join("invalid-server.key.pem");
    fs::write(&invalid_key, b"not a private key").expect("invalid key must be written");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let bundle_path = files.bundle.clone();
    let manifest_path = files.manifest.clone();
    let runtime_for_updates = runtime.clone();
    let valid_key = server_key.clone();
    let invalid_key_for_update = invalid_key.clone();
    let update_task = tokio::spawn(async move {
        sleep(Duration::from_millis(30)).await;
        write_bundle(&bundle_path, &manifest_path, 2, &client_b_pem, 1);
        sleep(Duration::from_millis(100)).await;
        assert_eq!(snapshot_version(&runtime_for_updates), 1);
        fs::copy(valid_key, invalid_key_for_update).expect("server key repair must succeed");
        wait_for_version(&runtime_for_updates, 2).await;
        shutdown_tx
            .send(true)
            .expect("watcher shutdown receiver exists");
    });
    watch_trust_bundle_file_and_apply_listener(
        runtime.clone(),
        TrustBundleFileListenerConfig {
            bundle_path: files.bundle.clone(),
            manifest_path: files.manifest.clone(),
            server_certificate_path: server_certificate,
            server_private_key_path: invalid_key,
            poll_interval: Duration::from_millis(10),
        },
        &listener,
        shutdown_rx,
    )
    .await
    .expect("watcher must stop cleanly after repair");
    update_task.await.expect("update task must not panic");
    assert_eq!(snapshot_version(&runtime), 2);

    let address = listener
        .local_addr()
        .expect("listener address must be readable");
    let client_b_task = tokio::spawn(connect_client(
        address,
        server_ca,
        client_b_certificate,
        client_b_key,
    ));
    let (_server_b, remote_b) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .expect("listener must accept client B after repair");
    assert_eq!(
        remote_b
            .connection_info()
            .expect("client B connection info must exist")
            .candidate()
            .canonical_uri(),
        "spiffe://example.test/workload/file-b"
    );
    client_b_task
        .await
        .expect("client B task must not panic")
        .expect("client B must connect after repair");
}

fn write_bundle(bundle: &Path, manifest: &Path, version: u64, pem: &[u8], count: usize) {
    fs::write(bundle, pem).expect("bundle must be written");
    let metadata = serde_json::json!({
        "version": version,
        "scope": "machine",
        "trust_domain": "example.test",
        "bundle_sha256": hex::encode(Sha256::digest(pem)),
        "certificate_count": count,
    });
    fs::write(
        manifest,
        serde_json::to_vec(&metadata).expect("manifest must encode"),
    )
    .expect("manifest must be written");
}

fn snapshot_version(runtime: &MachineTrustBundleRuntime) -> u64 {
    runtime
        .snapshot()
        .expect("snapshot read must succeed")
        .expect("snapshot must exist")
        .metadata
        .version
}

async fn wait_for_version(runtime: &MachineTrustBundleRuntime, expected: u64) {
    for _ in 0..100 {
        if runtime
            .snapshot()
            .expect("snapshot read must succeed")
            .is_some_and(|snapshot| snapshot.metadata.version == expected)
        {
            return;
        }
        sleep(Duration::from_millis(10)).await;
    }
    panic!("watcher did not publish version {expected}");
}

fn path(value: &Path) -> &str {
    value.to_str().expect("fixture path must be UTF-8")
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

fn client_config(
    server_ca: &Path,
    client_certificate: &Path,
    client_key: &Path,
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for certificate in certificates(server_ca) {
        roots
            .add(certificate)
            .expect("server CA root must be added");
    }
    let builder =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 client config must build")
            .with_root_certificates(roots);
    Arc::new(
        builder
            .with_client_auth_cert(certificates(client_certificate), private_key(client_key))
            .expect("client certificate config must build"),
    )
}

async fn connect_client(
    address: SocketAddr,
    server_ca: PathBuf,
    client_certificate: PathBuf,
    client_key: PathBuf,
) -> Result<TlsStream<TcpStream>, String> {
    let connector = TlsConnector::from(client_config(&server_ca, &client_certificate, &client_key));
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
