#![cfg(unix)]

//! Local-only acceptance for a SPIRE SVID and trust-root rotation.
//!
//! The C orchestrator supplies artifacts from one disposable local SPIRE
//! fixture. This test exercises the real Keylo trust-bundle runtime and
//! machine mTLS listener. It does not connect to a remote SPIRE service.

use axum::serve::Listener;
use chrono::Utc;
use keylo::{
    machine_mtls_listener::{MachineMtlsListener, MachineMtlsRemoteAddr},
    mtls_trust_bundle_runtime::{MachineTrustBundleRuntime, TrustBundleSnapshot},
    mtls_trust_bundle_server::build_machine_server_config_from_snapshot,
};
use rustls::{
    client::ClientConfig,
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName},
    AlertDescription, Error as RustlsError, RootCertStore,
};
use sha2::{Digest, Sha256};
use std::{
    env, fs, io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{
    client::TlsStream as ClientTlsStream, server::TlsStream as ServerTlsStream, TlsConnector,
};

#[path = "support/spire_live_trust_listener.rs"]
mod live_trust_listener;

const TRUST_DOMAIN: &str = "keylo.test";
const WORKLOAD_URI: &str = "spiffe://keylo.test/workload/keylo-rotation";
const SERVER_NAME: &str = "keylo.test";
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(4);

#[tokio::test]
#[ignore = "requires the local SPIRE Docker rotation fixture and KEYLO_SPIRE_ROTATION_* material"]
async fn spire_leaf_and_root_rotation_changes_future_machine_mtls_handshakes() {
    let material = RotationMaterial::from_env();
    let initial_bundle = bundle_certificates(&material.initial.bundle);
    let rotated_bundle = bundle_certificates(&material.leaf_rotated.bundle);
    let final_bundle = bundle_certificates(&material.final_svid.bundle);
    assert_eq!(
        initial_bundle, rotated_bundle,
        "leaf rotation must retain the initial trust bundle"
    );
    assert!(
        initial_bundle
            .iter()
            .all(|root| !final_bundle.contains(root)),
        "the final trust bundle must remove every initial trust root"
    );

    let initial_leaf = first_certificate(&material.initial.certificate);
    let rotated_leaf = first_certificate(&material.leaf_rotated.certificate);
    assert_ne!(
        initial_leaf.as_ref(),
        rotated_leaf.as_ref(),
        "leaf rotation must produce different certificate DER"
    );
    assert_certificate_is_current(&material.initial.certificate);

    let runtime = MachineTrustBundleRuntime::new();
    let initial_snapshot = publish_snapshot(&runtime, 1, &material.initial.bundle);
    let initial_server_config = build_server_config(&material, &initial_snapshot);
    let mut listener = MachineMtlsListener::bind(
        "127.0.0.1:0".parse().expect("loopback listener address"),
        initial_server_config,
    )
    .await
    .expect("bind local machine mTLS listener");
    let address = listener.local_addr().expect("read local listener address");

    let (server_initial, remote_initial, client_initial) =
        accept_client(&mut listener, address, &material, &material.initial).await;
    assert_connection_identity(&remote_initial);
    assert_echo(server_initial, client_initial, b"initial", b"initial-ok").await;

    let (server_rotated, remote_rotated, client_rotated) =
        accept_client(&mut listener, address, &material, &material.leaf_rotated).await;
    assert_connection_identity(&remote_rotated);
    assert_echo(server_rotated, client_rotated, b"rotated", b"rotated-ok").await;

    let (server_old, remote_old, client_old) =
        accept_client(&mut listener, address, &material, &material.initial).await;
    assert_connection_identity(&remote_old);
    assert_echo(server_old, client_old, b"old-root", b"old-root-ok").await;

    assert_certificate_is_current(&material.initial.certificate);
    let final_snapshot = publish_snapshot(&runtime, 2, &material.final_svid.bundle);
    let final_server_config = build_server_config(&material, &final_snapshot);
    listener
        .config_handle()
        .replace_server_config(final_server_config)
        .expect("replace listener config with the final trust roots");

    let reject_task = tokio::spawn(async move { listener.accept().await });
    let old_attempt = timeout(
        CONNECTION_TIMEOUT,
        connect_client(address, &material, &material.initial),
    )
    .await;
    assert_old_svid_rejected(old_attempt).await;

    let final_client_task = tokio::spawn({
        let material = material.clone();
        async move {
            timeout(
                CONNECTION_TIMEOUT,
                connect_client(address, &material, &material.final_svid),
            )
            .await
        }
    });
    let (server_final, remote_final) = timeout(CONNECTION_TIMEOUT, reject_task)
        .await
        .expect("listener must accept the final SVID after the rejected old SVID")
        .expect("listener accept task must not panic");
    let client_final = final_client_task
        .await
        .expect("final client task must not panic")
        .expect("final SVID handshake must complete instead of timing out")
        .expect("final SVID handshake must succeed");
    assert_connection_identity(&remote_final);
    assert_echo(server_final, client_final, b"final", b"final-ok").await;
}

async fn assert_old_svid_rejected(
    attempt: Result<
        Result<ClientTlsStream<TcpStream>, ClientConnectError>,
        tokio::time::error::Elapsed,
    >,
) {
    match attempt.expect("old SVID rejection must not time out") {
        Err(ClientConnectError::Tls(error)) => assert_ca_rejection(&error),
        Err(ClientConnectError::Tcp(error)) => {
            panic!("old SVID TCP connection failed before a TLS rejection: {error}")
        }
        Ok(mut stream) => {
            // TLS 1.3 can complete the client-side flight just before the
            // server's client-certificate alert reaches this socket. Read a
            // bounded amount to observe that alert before judging acceptance.
            let mut byte = [0_u8; 1];
            match timeout(CONNECTION_TIMEOUT, stream.read(&mut byte))
                .await
                .expect("old SVID rejection alert must not time out")
            {
                Err(error) => assert_ca_rejection(&error),
                Ok(0) => panic!("old SVID connection closed without a TLS CA rejection alert"),
                Ok(_) => panic!("old SVID received application data after root removal"),
            }
        }
    }
}

fn assert_ca_rejection(error: &io::Error) {
    let source = error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<RustlsError>());
    assert!(
        matches!(
            source,
            Some(RustlsError::AlertReceived(
                AlertDescription::UnknownCA | AlertDescription::CertificateUnknown
            ))
        ),
        "old SVID must receive an UnknownCA or CertificateUnknown TLS alert; got {error:?}"
    );
}

async fn accept_client(
    listener: &mut MachineMtlsListener,
    address: SocketAddr,
    material: &RotationMaterial,
    client: &SvidMaterial,
) -> (
    ServerTlsStream<TcpStream>,
    MachineMtlsRemoteAddr,
    ClientTlsStream<TcpStream>,
) {
    let material_for_client = material.clone();
    let client_for_task = client.clone();
    let client_task = tokio::spawn(async move {
        timeout(
            CONNECTION_TIMEOUT,
            connect_client(address, &material_for_client, &client_for_task),
        )
        .await
    });
    let (server_stream, remote) = timeout(CONNECTION_TIMEOUT, listener.accept())
        .await
        .expect("machine listener must accept a valid local SPIRE SVID");
    let client_stream = client_task
        .await
        .expect("valid client task must not panic")
        .expect("valid client handshake must not time out")
        .expect("valid SPIRE SVID handshake must succeed");
    (server_stream, remote, client_stream)
}

fn assert_connection_identity(remote: &MachineMtlsRemoteAddr) {
    let info = remote
        .connection_info()
        .expect("accepted connection must carry verified machine identity");
    assert_eq!(info.candidate().canonical_uri(), WORKLOAD_URI);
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
    let mut received = vec![0; payload.len()];
    server
        .read_exact(&mut received)
        .await
        .expect("server reads payload");
    assert_eq!(received, payload);
    server
        .write_all(response)
        .await
        .expect("server writes response");
    let mut acknowledged = vec![0; response.len()];
    client
        .read_exact(&mut acknowledged)
        .await
        .expect("client reads response");
    assert_eq!(acknowledged, response);
}

async fn connect_client(
    address: SocketAddr,
    material: &RotationMaterial,
    client: &SvidMaterial,
) -> Result<ClientTlsStream<TcpStream>, ClientConnectError> {
    let stream = TcpStream::connect(address)
        .await
        .map_err(ClientConnectError::Tcp)?;
    let server_name = ServerName::try_from(String::from(SERVER_NAME))
        .expect("fixed DNS server name must be valid");
    TlsConnector::from(client_config(material, client))
        .connect(server_name, stream)
        .await
        .map_err(ClientConnectError::Tls)
}

fn client_config(material: &RotationMaterial, client: &SvidMaterial) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for certificate in certificates(&material.server_ca) {
        roots.add(certificate).expect("add independent server CA");
    }
    let builder =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 client configuration")
            .with_root_certificates(roots);
    Arc::new(
        builder
            .with_client_auth_cert(certificates(&client.certificate), private_key(&client.key))
            .expect("SVID client certificate configuration"),
    )
}

fn publish_snapshot(
    runtime: &MachineTrustBundleRuntime,
    version: u64,
    bundle_path: &Path,
) -> TrustBundleSnapshot {
    let bundle = fs::read(bundle_path).expect("read local SPIRE trust bundle");
    let digest = hex::encode(Sha256::digest(&bundle));
    runtime
        .publish(
            version,
            "machine",
            TRUST_DOMAIN,
            &bundle,
            Some(&digest),
            None,
        )
        .expect("publish validated SPIRE trust bundle");
    runtime
        .snapshot()
        .expect("read SPIRE trust snapshot")
        .expect("published SPIRE trust snapshot must exist")
}

fn build_server_config(
    material: &RotationMaterial,
    snapshot: &TrustBundleSnapshot,
) -> Arc<rustls::ServerConfig> {
    build_machine_server_config_from_snapshot(
        &material.server_certificate,
        &material.server_key,
        snapshot,
    )
    .expect("build machine listener config from published trust snapshot")
}

fn certificates(path: &Path) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(&fs::read(path).expect("read local certificate PEM"))
        .collect::<Result<Vec<_>, _>>()
        .expect("decode local certificate PEM")
        .into_iter()
        .map(CertificateDer::into_owned)
        .collect()
}

fn first_certificate(path: &Path) -> CertificateDer<'static> {
    certificates(path)
        .into_iter()
        .next()
        .expect("SVID PEM must contain a leaf certificate")
}

fn bundle_certificates(path: &Path) -> Vec<Vec<u8>> {
    let mut certificates = certificates(path)
        .into_iter()
        .map(|certificate| certificate.as_ref().to_vec())
        .collect::<Vec<_>>();
    certificates.sort();
    certificates
}

fn assert_certificate_is_current(path: &Path) {
    let certificate = first_certificate(path);
    let (_, parsed) = x509_parser::parse_x509_certificate(certificate.as_ref())
        .expect("parse local SVID validity period");
    let now = Utc::now().timestamp();
    assert!(
        parsed.validity().not_before.timestamp() <= now,
        "old SVID must be valid before root removal"
    );
    assert!(
        parsed.validity().not_after.timestamp() > now,
        "old SVID must remain unexpired when its root is removed"
    );
}

fn private_key(path: &Path) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_slice(&fs::read(path).expect("read local SVID private key PEM"))
        .expect("decode local SVID private key PEM")
}

#[derive(Debug)]
enum ClientConnectError {
    Tcp(io::Error),
    Tls(io::Error),
}

#[derive(Clone)]
struct SvidMaterial {
    certificate: PathBuf,
    key: PathBuf,
    bundle: PathBuf,
}

#[derive(Clone)]
struct RotationMaterial {
    server_certificate: PathBuf,
    server_key: PathBuf,
    server_ca: PathBuf,
    initial: SvidMaterial,
    leaf_rotated: SvidMaterial,
    final_svid: SvidMaterial,
}

impl RotationMaterial {
    fn from_env() -> Self {
        let artifacts = required_path("KEYLO_SPIRE_ROTATION_ARTIFACTS");
        Self {
            server_certificate: required_path("KEYLO_SPIRE_ROTATION_SERVER_CERT"),
            server_key: required_path("KEYLO_SPIRE_ROTATION_SERVER_KEY"),
            server_ca: required_path("KEYLO_SPIRE_ROTATION_SERVER_CA"),
            initial: SvidMaterial::under(&artifacts, "initial"),
            leaf_rotated: SvidMaterial::under(&artifacts, "leaf-rotated"),
            final_svid: SvidMaterial::under(&artifacts, "final"),
        }
    }
}

impl SvidMaterial {
    fn under(artifacts: &Path, stage: &str) -> Self {
        let directory = artifacts.join(stage);
        Self {
            certificate: directory.join("svid.pem"),
            key: directory.join("key.pem"),
            bundle: directory.join("bundle.pem"),
        }
    }
}

fn required_path(name: &str) -> PathBuf {
    env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| panic!("{name} must point to local acceptance material"))
}
