#![cfg(unix)]

//! Acceptance for explicit trust bundle snapshots applied to new mTLS handshakes.
//!
//! The listener uses a snapshot produced by `MachineTrustBundleRuntime`. A
//! later explicit replacement accepts a new client CA while an established
//! connection remains usable. Invalid or stale publications leave the current
//! snapshot and listener configuration unchanged.

use axum::serve::Listener;
use keylo::{
    machine_connection::{
        MachineConnectionIdentity, MachineConnectionState, MachineRevocationResult,
    },
    machine_connection_runtime::MachineConnectionRuntime,
    machine_mtls_listener::MachineMtlsListener,
    mtls_identity::parse_leaf_uri_san,
    mtls_trust_bundle_listener_apply::apply_trust_bundle_snapshot_to_listener,
    mtls_trust_bundle_runtime::{MachineTrustBundleRuntime, TrustBundleRuntimeError},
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
    time::{Duration, Instant},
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

#[tokio::test]
async fn apply_published_snapshot_replaces_future_listener_handshakes() {
    let fixture = CertificateFixture::new();
    let (server_ca, server_ca_key) = fixture.ca("apply-server");
    let (server_certificate, server_key) = fixture.leaf(
        "apply-server",
        &server_ca,
        &server_ca_key,
        "serverAuth",
        "DNS:localhost",
    );
    let (client_ca_a, client_ca_a_key) = fixture.ca("apply-client-a");
    let (client_a_certificate, client_a_key) = fixture.leaf(
        "apply-client-a",
        &client_ca_a,
        &client_ca_a_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/apply-a",
    );
    let (client_ca_b, client_ca_b_key) = fixture.ca("apply-client-b");
    let (client_b_certificate, client_b_key) = fixture.leaf(
        "apply-client-b",
        &client_ca_b,
        &client_ca_b_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/apply-b",
    );
    let client_a_pem = fs::read(&client_ca_a).expect("read client A bundle");
    let client_b_pem = fs::read(&client_ca_b).expect("read client B bundle");
    let runtime = MachineTrustBundleRuntime::new();
    runtime
        .publish(
            1,
            "machine",
            "example.test",
            &client_a_pem,
            Some(&bundle_digest(&client_a_pem)),
            Some(1),
        )
        .expect("initial snapshot must publish");
    let snapshot = runtime
        .snapshot()
        .expect("snapshot read")
        .expect("snapshot exists");
    let initial_config =
        build_machine_server_config_from_snapshot(&server_certificate, &server_key, &snapshot)
            .expect("initial config must build");
    let listener = MachineMtlsListener::bind("127.0.0.1:0".parse().unwrap(), initial_config)
        .await
        .expect("listener must bind");
    let address = listener.local_addr().expect("listener address");
    let mut listener = listener;

    let applied = apply_trust_bundle_snapshot_to_listener(
        &runtime,
        &server_certificate,
        &server_key,
        &listener,
    )
    .expect("initial snapshot apply must succeed");
    assert_eq!(applied.version, 1);
    let client_a_task = tokio::spawn({
        let ca = server_ca.clone();
        let certificate = client_a_certificate.clone();
        let key = client_a_key.clone();
        async move { connect_client(address, &ca, &certificate, &key).await }
    });
    let (_server_a, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .expect("listener must accept client A");
    client_a_task
        .await
        .expect("client A task must not panic")
        .expect("client A must connect before replacement");

    runtime
        .publish(
            2,
            "machine",
            "example.test",
            &client_b_pem,
            Some(&bundle_digest(&client_b_pem)),
            Some(1),
        )
        .expect("replacement snapshot must publish");
    let applied = apply_trust_bundle_snapshot_to_listener(
        &runtime,
        &server_certificate,
        &server_key,
        &listener,
    )
    .expect("replacement snapshot apply must succeed");
    assert_eq!(applied.version, 2);

    let accept_task = tokio::spawn(async move { listener.accept().await });
    let _old_client =
        connect_client(address, &server_ca, &client_a_certificate, &client_a_key).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !accept_task.is_finished(),
        "old client CA must not be returned by the listener after apply"
    );
    let client_b = connect_client(address, &server_ca, &client_b_certificate, &client_b_key)
        .await
        .expect("new client CA must be accepted after apply");
    let (_server_b, remote_b) = timeout(Duration::from_secs(2), accept_task)
        .await
        .expect("listener must accept client B")
        .expect("listener task must not panic");
    assert_eq!(
        remote_b
            .connection_info()
            .expect("client B must carry connection info")
            .candidate()
            .canonical_uri(),
        "spiffe://example.test/workload/apply-b"
    );
    drop(client_b);
}

impl CertificateFixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "keylo-trust-listener-{}-{}",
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
    connector
        .connect(server_name, stream)
        .await
        .map_err(|error| format!("TLS handshake: {error}"))
}

#[tokio::test]
async fn trust_snapshot_replacement_changes_future_machine_handshakes() {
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
        "URI:spiffe://example.test/workload/runtime-a",
    );
    let (client_ca_b, client_ca_b_key) = fixture.ca("client-b");
    let (client_b_certificate, client_b_key) = fixture.leaf(
        "client-b",
        &client_ca_b,
        &client_ca_b_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/runtime-b",
    );
    let client_a_pem = fs::read(&client_ca_a).expect("read client A CA bundle");
    let client_b_pem = fs::read(&client_ca_b).expect("read client B CA bundle");
    let client_a_leaf = certificates(&client_a_certificate)
        .into_iter()
        .next()
        .expect("client A certificate must contain one leaf");
    assert_eq!(
        parse_leaf_uri_san(client_a_leaf.as_ref())
            .expect("client A URI SAN must parse")
            .canonical_uri(),
        "spiffe://example.test/workload/runtime-a"
    );
    let runtime = MachineTrustBundleRuntime::new();
    runtime
        .publish(
            1,
            "machine",
            "example.test",
            &client_a_pem,
            Some(&bundle_digest(&client_a_pem)),
            Some(1),
        )
        .expect("initial trust bundle must publish");
    let snapshot_a = runtime
        .snapshot()
        .expect("initial snapshot read")
        .expect("initial snapshot exists");
    let listener_config =
        build_machine_server_config_from_snapshot(&server_certificate, &server_key, &snapshot_a)
            .expect("initial machine server config must build");
    let listener = MachineMtlsListener::bind("127.0.0.1:0".parse().unwrap(), listener_config)
        .await
        .expect("machine listener must bind");
    let address = listener.local_addr().expect("machine listener address");
    let mut listener = listener;

    let client_a_task = tokio::spawn({
        let server_ca = server_ca.clone();
        let certificate = client_a_certificate.clone();
        let key = client_a_key.clone();
        async move { connect_client(address, &server_ca, &certificate, &key).await }
    });
    let (mut server_a, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .expect("listener must accept client A");
    let mut client_a = client_a_task
        .await
        .expect("client A task must not panic")
        .expect("client A must complete initial handshake");
    client_a.write_all(b"before").await.expect("client A write");
    let mut old_data = [0_u8; 6];
    server_a
        .read_exact(&mut old_data)
        .await
        .expect("server read");
    assert_eq!(&old_data, b"before");

    assert!(matches!(
        runtime.publish(
            1,
            "machine",
            "example.test",
            &client_b_pem,
            Some(&bundle_digest(&client_b_pem)),
            Some(1),
        ),
        Err(TrustBundleRuntimeError::StaleVersion { .. })
    ));
    assert_eq!(
        runtime.publish(
            2,
            "other",
            "example.test",
            &client_b_pem,
            Some(&bundle_digest(&client_b_pem)),
            Some(1),
        ),
        Err(TrustBundleRuntimeError::ScopeMismatch)
    );
    assert_eq!(
        runtime
            .snapshot()
            .expect("snapshot read after rejected publishes")
            .expect("snapshot remains available")
            .metadata
            .version,
        1
    );

    let client_a_again_task = tokio::spawn({
        let server_ca = server_ca.clone();
        let certificate = client_a_certificate.clone();
        let key = client_a_key.clone();
        async move { connect_client(address, &server_ca, &certificate, &key).await }
    });
    let (_server_a_again, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .expect("listener must accept client A while stale publish is rejected");
    client_a_again_task
        .await
        .expect("second client A task must not panic")
        .expect("client A must remain accepted");

    runtime
        .publish(
            2,
            "machine",
            "example.test",
            &client_b_pem,
            Some(&bundle_digest(&client_b_pem)),
            Some(1),
        )
        .expect("new client B trust bundle must publish");
    let snapshot_b = runtime
        .snapshot()
        .expect("new snapshot read")
        .expect("new snapshot exists");
    assert_eq!(snapshot_b.metadata.version, 2);
    assert_eq!(snapshot_b.roots.len(), 1);
    assert_eq!(
        snapshot_b.metadata.bundle.sha256,
        bundle_digest(&client_b_pem)
    );
    assert_ne!(
        snapshot_a.roots.roots[0].subject,
        snapshot_b.roots.roots[0].subject
    );
    let replacement =
        build_machine_server_config_from_snapshot(&server_certificate, &server_key, &snapshot_b)
            .expect("replacement machine server config must build");
    listener
        .replace_server_config(replacement)
        .expect("explicit listener replacement must succeed");

    let accept_task = tokio::spawn(async move { listener.accept().await });
    let _old_client =
        connect_client(address, &server_ca, &client_a_certificate, &client_a_key).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !accept_task.is_finished(),
        "client A must not be returned by the machine listener after replacement"
    );
    let client_b = connect_client(address, &server_ca, &client_b_certificate, &client_b_key)
        .await
        .expect("client B must succeed after replacement");
    let (_server_b, remote_b) = timeout(Duration::from_secs(2), accept_task)
        .await
        .expect("listener must accept client B")
        .expect("listener task must not panic");
    assert_eq!(
        remote_b
            .connection_info()
            .expect("client B must carry verified context")
            .candidate()
            .canonical_uri(),
        "spiffe://example.test/workload/runtime-b"
    );

    client_a
        .write_all(b"after")
        .await
        .expect("old client remains writable");
    let mut retained_data = [0_u8; 5];
    server_a
        .read_exact(&mut retained_data)
        .await
        .expect("old connection remains readable");
    assert_eq!(&retained_data, b"after");
    drop(client_b);
}

#[tokio::test]
async fn trust_rotation_and_revocation_drain_keep_connection_boundaries() {
    let fixture = CertificateFixture::new();
    let (server_ca, server_ca_key) = fixture.ca("combined-server");
    let (server_certificate, server_key) = fixture.leaf(
        "combined-server",
        &server_ca,
        &server_ca_key,
        "serverAuth",
        "DNS:localhost",
    );
    let (client_ca_a, client_ca_a_key) = fixture.ca("combined-client-a");
    let (client_a_certificate, client_a_key) = fixture.leaf(
        "combined-client-a",
        &client_ca_a,
        &client_ca_a_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/combined-a",
    );
    let (client_ca_b, client_ca_b_key) = fixture.ca("combined-client-b");
    let (client_b_certificate, client_b_key) = fixture.leaf(
        "combined-client-b",
        &client_ca_b,
        &client_ca_b_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/combined-b",
    );
    let client_a_pem = fs::read(&client_ca_a).expect("read client A CA bundle");
    let client_b_pem = fs::read(&client_ca_b).expect("read client B CA bundle");
    let trust_runtime = MachineTrustBundleRuntime::new();
    trust_runtime
        .publish(
            1,
            "machine",
            "example.test",
            &client_a_pem,
            Some(&bundle_digest(&client_a_pem)),
            Some(1),
        )
        .expect("initial trust bundle must publish");
    let snapshot = trust_runtime
        .snapshot()
        .expect("initial snapshot read")
        .expect("initial snapshot exists");
    let initial_config =
        build_machine_server_config_from_snapshot(&server_certificate, &server_key, &snapshot)
            .expect("initial machine server config must build");
    let machine_runtime = MachineConnectionRuntime::new();
    let listener = MachineMtlsListener::bind_with_runtime(
        "127.0.0.1:0".parse().expect("loopback address"),
        initial_config,
        machine_runtime.clone(),
    )
    .await
    .expect("machine listener must bind");
    let address = listener.local_addr().expect("listener address");
    let mut listener = listener;

    let client_a_task = tokio::spawn({
        let server_ca = server_ca.clone();
        let certificate = client_a_certificate.clone();
        let key = client_a_key.clone();
        async move { connect_client(address, &server_ca, &certificate, &key).await }
    });
    let (mut server_a, remote_a) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .expect("listener must accept client A");
    let mut client_a = client_a_task
        .await
        .expect("client A task must not panic")
        .expect("client A must complete initial handshake");
    client_a.write_all(b"before").await.expect("client A write");
    let mut before = [0_u8; 6];
    server_a
        .read_exact(&mut before)
        .await
        .expect("server A must read before rotation");
    assert_eq!(&before, b"before");

    let old_connection_id = remote_a
        .connection_id()
        .expect("accepted client A must have a connection ID")
        .to_owned();
    let old_info = remote_a
        .connection_info()
        .expect("accepted client A must have connection info")
        .clone();
    let old_identity = MachineConnectionIdentity::new(
        old_info.candidate().canonical_uri(),
        old_info.leaf_certificate_sha256(),
    )
    .expect("client A identity must be valid");
    let old_lease = machine_runtime
        .begin_request(&old_connection_id, old_identity)
        .expect("client A request must be admitted");

    trust_runtime
        .publish(
            2,
            "machine",
            "example.test",
            &client_b_pem,
            Some(&bundle_digest(&client_b_pem)),
            Some(1),
        )
        .expect("replacement trust bundle must publish");
    let applied = apply_trust_bundle_snapshot_to_listener(
        &trust_runtime,
        &server_certificate,
        &server_key,
        &listener,
    )
    .expect("replacement trust bundle must apply");
    assert_eq!(applied.version, 2);

    client_a
        .write_all(b"retained")
        .await
        .expect("old client must remain writable after rotation");
    let mut retained = [0_u8; 8];
    server_a
        .read_exact(&mut retained)
        .await
        .expect("old server stream must remain readable after rotation");
    assert_eq!(&retained, b"retained");

    let accept_task = tokio::spawn(async move { listener.accept().await });
    let _old_handshake = timeout(
        Duration::from_secs(2),
        connect_client(address, &server_ca, &client_a_certificate, &client_a_key),
    )
    .await
    .expect("old handshake must terminate after rotation");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !accept_task.is_finished(),
        "old client CA must not be accepted after rotation"
    );
    let client_b = connect_client(address, &server_ca, &client_b_certificate, &client_b_key)
        .await
        .expect("new client CA must be accepted after rotation");
    let (_server_b, remote_b) = timeout(Duration::from_secs(2), accept_task)
        .await
        .expect("listener must accept client B")
        .expect("listener task must not panic");
    assert_eq!(
        remote_b
            .connection_info()
            .expect("client B must carry connection info")
            .candidate()
            .canonical_uri(),
        "spiffe://example.test/workload/combined-b"
    );
    let new_connection_id = remote_b
        .connection_id()
        .expect("accepted client B must have a connection ID")
        .to_owned();
    let new_info = remote_b
        .connection_info()
        .expect("accepted client B must have connection info")
        .clone();
    let new_identity = MachineConnectionIdentity::new(
        new_info.candidate().canonical_uri(),
        new_info.leaf_certificate_sha256(),
    )
    .expect("client B identity must be valid");
    let new_lease = machine_runtime
        .begin_request(&new_connection_id, new_identity.clone())
        .expect("client B request must be admitted");
    drop(new_lease);

    let started = Instant::now();
    let revocation = machine_runtime
        .revoke_certificate(old_info.leaf_certificate_sha256(), Duration::from_secs(1))
        .expect("old certificate revocation must apply");
    let elapsed = started.elapsed();
    eprintln!(
        "combined_rotation_revocation_elapsed_ms={}",
        elapsed.as_secs_f64() * 1000.0
    );
    assert_eq!(
        revocation,
        MachineRevocationResult::Applied {
            affected_connections: 1,
            draining_connections: 1,
        }
    );
    assert_eq!(
        machine_runtime
            .state(&old_connection_id)
            .expect("old connection must remain while request drains"),
        MachineConnectionState::Draining
    );
    assert_eq!(
        machine_runtime
            .state(&new_connection_id)
            .expect("new connection must remain active"),
        MachineConnectionState::Active
    );
    drop(old_lease);
    assert_eq!(
        machine_runtime
            .state(&old_connection_id)
            .expect("revoked connection must remain observable"),
        MachineConnectionState::Revoked
    );
    let new_lease = machine_runtime
        .begin_request(&new_connection_id, new_identity)
        .expect("new certificate connection must remain usable");
    drop(new_lease);
    drop(client_b);
}
