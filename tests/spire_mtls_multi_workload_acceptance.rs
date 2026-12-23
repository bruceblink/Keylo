#![cfg(unix)]

//! Local SPIRE SVIDs through the real Keylo machine mTLS listener.
//!
//! The shell orchestrator starts the disposable SPIRE fixture and supplies
//! fetched SVIDs and certificate paths through environment variables. This
//! test verifies the transport boundary and the distinct URI SAN evidence for
//! two registered workloads. It does not query SPIRE registration state from
//! the listener and does not grant business authorization.

use axum::serve::Listener;
use keylo::{
    machine_mtls_listener::{MachineMtlsListener, MachineMtlsRemoteAddr},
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
    env, fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{sleep, timeout},
};
use tokio_rustls::{
    client::TlsStream as ClientTlsStream, server::TlsStream as ServerTlsStream, TlsConnector,
};

const TRUST_DOMAIN: &str = "keylo.test";
const WORKLOAD_A_URI: &str = "spiffe://keylo.test/workload/keylo-acceptance-a";
const WORKLOAD_B_URI: &str = "spiffe://keylo.test/workload/keylo-acceptance-b";

#[tokio::test]
#[ignore = "requires the local SPIRE Docker mTLS fixture"]
async fn spire_svids_complete_distinct_machine_mtls_handshakes() {
    let material = RuntimeMaterial::from_env();
    let bundle = fs::read(&material.bundle).expect("read SPIRE trust bundle");
    let runtime = MachineTrustBundleRuntime::new();
    runtime
        .publish(
            1,
            "machine",
            TRUST_DOMAIN,
            &bundle,
            Some(&bundle_digest(&bundle)),
            None,
        )
        .expect("SPIRE trust bundle must publish");
    let snapshot = runtime
        .snapshot()
        .expect("read SPIRE trust snapshot")
        .expect("SPIRE trust snapshot must exist");
    let server_config = build_machine_server_config_from_snapshot(
        &material.server_certificate,
        &material.server_key,
        &snapshot,
    )
    .expect("build machine listener config from SPIRE trust bundle");
    let mut listener = MachineMtlsListener::bind(
        "127.0.0.1:0".parse().expect("loopback listener address"),
        server_config,
    )
    .await
    .expect("bind machine listener");
    let address = listener
        .local_addr()
        .expect("read machine listener address");

    let (server_a, remote_a, client_a) = accept_client(
        &mut listener,
        address,
        &material,
        &material.workload_a,
        WORKLOAD_A_URI,
    )
    .await;
    assert_connection_identity(&remote_a, WORKLOAD_A_URI);
    assert_echo(server_a, client_a, b"workload-a", b"ack-a").await;

    let (server_b, remote_b, client_b) = accept_client(
        &mut listener,
        address,
        &material,
        &material.workload_b,
        WORKLOAD_B_URI,
    )
    .await;
    assert_connection_identity(&remote_b, WORKLOAD_B_URI);
    assert_ne!(
        remote_a
            .connection_info()
            .expect("workload A connection evidence")
            .leaf_certificate_sha256(),
        remote_b
            .connection_info()
            .expect("workload B connection evidence")
            .leaf_certificate_sha256(),
        "SPIRE must provide distinct leaf certificates for the workloads"
    );
    assert_echo(server_b, client_b, b"workload-b", b"ack-b").await;

    listener = reject_invalid_client(
        listener,
        address,
        &material,
        &material.bad_trust,
        &material.workload_a,
        WORKLOAD_A_URI,
        "a client signed by an unrelated CA",
    )
    .await;
    let _listener = reject_invalid_client(
        listener,
        address,
        &material,
        &material.bad_uri,
        &material.workload_b,
        WORKLOAD_B_URI,
        "a trusted certificate with an invalid SPIFFE URI scheme",
    )
    .await;
}

async fn accept_client(
    listener: &mut MachineMtlsListener,
    address: SocketAddr,
    material: &RuntimeMaterial,
    client: &CertificateMaterial,
    expected_uri: &str,
) -> (
    ServerTlsStream<TcpStream>,
    MachineMtlsRemoteAddr,
    ClientTlsStream<TcpStream>,
) {
    let server_ca = material.server_ca.clone();
    let client_certificate = client.certificate.clone();
    let client_key = client.key.clone();
    let client_task = tokio::spawn(async move {
        connect_client(address, &server_ca, &client_certificate, &client_key).await
    });
    let (server_stream, remote) = timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("machine listener must accept a valid SPIRE SVID");
    let client_stream = client_task
        .await
        .expect("valid SPIRE client task must not panic")
        .expect("valid SPIRE SVID client handshake must succeed");
    assert_connection_identity(&remote, expected_uri);
    (server_stream, remote, client_stream)
}

async fn reject_invalid_client(
    listener: MachineMtlsListener,
    address: SocketAddr,
    material: &RuntimeMaterial,
    invalid_client: &CertificateMaterial,
    valid_client: &CertificateMaterial,
    valid_uri: &str,
    reason: &str,
) -> MachineMtlsListener {
    let accept_task = tokio::spawn(async move {
        let mut listener = listener;
        let accepted = listener.accept().await;
        (listener, accepted)
    });
    let invalid_result = timeout(
        Duration::from_secs(2),
        connect_client(
            address,
            &material.server_ca,
            &invalid_client.certificate,
            &invalid_client.key,
        ),
    )
    .await;
    drop(invalid_result);
    sleep(Duration::from_millis(150)).await;
    assert!(
        !accept_task.is_finished(),
        "{reason} must not produce an accepted machine connection"
    );

    let server_ca = material.server_ca.clone();
    let valid_certificate = valid_client.certificate.clone();
    let valid_key = valid_client.key.clone();
    let valid_task = tokio::spawn(async move {
        connect_client(address, &server_ca, &valid_certificate, &valid_key).await
    });
    let (listener, (server_stream, remote)) = timeout(Duration::from_secs(3), accept_task)
        .await
        .expect("listener must return after a valid recovery connection")
        .expect("listener accept task must not panic");
    assert_connection_identity(&remote, valid_uri);
    let client_stream = valid_task
        .await
        .expect("recovery client task must not panic")
        .expect("recovery client handshake must succeed");
    drop(server_stream);
    drop(client_stream);
    listener
}

fn assert_connection_identity(remote: &MachineMtlsRemoteAddr, expected_uri: &str) {
    let info = remote
        .connection_info()
        .expect("accepted machine connection must carry identity evidence");
    assert_eq!(info.candidate().canonical_uri(), expected_uri);
    assert!(info.peer_context().client_certificate_verified());
}

async fn assert_echo(
    mut server: ServerTlsStream<TcpStream>,
    mut client: ClientTlsStream<TcpStream>,
    payload: &[u8],
    response: &[u8],
) {
    client
        .write_all(payload)
        .await
        .expect("client writes payload");
    let mut received = vec![0_u8; payload.len()];
    server
        .read_exact(&mut received)
        .await
        .expect("server reads payload");
    assert_eq!(received, payload);
    server
        .write_all(response)
        .await
        .expect("server writes response");
    let mut acknowledged = vec![0_u8; response.len()];
    client
        .read_exact(&mut acknowledged)
        .await
        .expect("client reads response");
    assert_eq!(acknowledged, response);
}

async fn connect_client(
    address: SocketAddr,
    server_ca: &Path,
    client_certificate: &Path,
    client_key: &Path,
) -> Result<ClientTlsStream<TcpStream>, String> {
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

struct RuntimeMaterial {
    server_certificate: PathBuf,
    server_key: PathBuf,
    server_ca: PathBuf,
    bundle: PathBuf,
    workload_a: CertificateMaterial,
    workload_b: CertificateMaterial,
    bad_trust: CertificateMaterial,
    bad_uri: CertificateMaterial,
}

struct CertificateMaterial {
    certificate: PathBuf,
    key: PathBuf,
}

impl RuntimeMaterial {
    fn from_env() -> Self {
        Self {
            server_certificate: required_path("KEYLO_SPIRE_MTLS_SERVER_CERT"),
            server_key: required_path("KEYLO_SPIRE_MTLS_SERVER_KEY"),
            server_ca: required_path("KEYLO_SPIRE_MTLS_SERVER_CA"),
            bundle: required_path("KEYLO_SPIRE_MTLS_BUNDLE"),
            workload_a: CertificateMaterial {
                certificate: required_path("KEYLO_SPIRE_MTLS_WORKLOAD_A_CERT"),
                key: required_path("KEYLO_SPIRE_MTLS_WORKLOAD_A_KEY"),
            },
            workload_b: CertificateMaterial {
                certificate: required_path("KEYLO_SPIRE_MTLS_WORKLOAD_B_CERT"),
                key: required_path("KEYLO_SPIRE_MTLS_WORKLOAD_B_KEY"),
            },
            bad_trust: CertificateMaterial {
                certificate: required_path("KEYLO_SPIRE_MTLS_BAD_TRUST_CERT"),
                key: required_path("KEYLO_SPIRE_MTLS_BAD_TRUST_KEY"),
            },
            bad_uri: CertificateMaterial {
                certificate: required_path("KEYLO_SPIRE_MTLS_BAD_URI_CERT"),
                key: required_path("KEYLO_SPIRE_MTLS_BAD_URI_KEY"),
            },
        }
    }
}

fn required_path(name: &str) -> PathBuf {
    env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| panic!("{name} must point to local acceptance material"))
}
