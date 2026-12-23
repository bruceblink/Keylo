#![cfg(unix)]

//! Local-only acceptance for SPIRE federation through Keylo's machine mTLS listener.
//!
//! The shell orchestrator supplies SVIDs and trust bundles from two disposable
//! local SPIRE trust domains. It runs the `before` phase while federation is
//! active and the `after` phase after A removes trust in B.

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
use sha2::Digest;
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
    time::{error::Elapsed, timeout},
};
use tokio_rustls::{
    client::TlsStream as ClientTlsStream, server::TlsStream as ServerTlsStream, TlsConnector,
};
use x509_parser::extensions::GeneralName;

const TRUST_DOMAIN: &str = "keylo.test";
const LOCAL_URI: &str = "spiffe://keylo.test/workload/keylo-federation";
const LOCAL_CLIENT_URI: &str = "spiffe://keylo.test/workload/keylo-federation-local";
const PEER_URI: &str = "spiffe://partner.test/workload/partner-federation";
const SERVER_NAME: &str = "keylo.test";
const PHASE_ENV: &str = "KEYLO_SPIRE_FEDERATION_PHASE";
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(4);

#[tokio::test]
#[ignore = "requires the local two-domain SPIRE fixture, artifacts, and KEYLO_SPIRE_FEDERATION_PHASE"]
async fn federation_trust_updates_accept_and_revoke_partner_svids() {
    let material = FederationMaterial::from_env();
    assert_svid(&material.local.certificate, LOCAL_URI, Some(SERVER_NAME));
    assert_svid(&material.local_client.certificate, LOCAL_CLIENT_URI, None);
    assert_svid(&material.peer.certificate, PEER_URI, None);

    match FederationPhase::from_env() {
        FederationPhase::BeforeRevocation => run_before_revocation(&material).await,
        FederationPhase::AfterRevocation => run_after_revocation(&material).await,
    }
}

async fn run_before_revocation(material: &FederationMaterial) {
    assert_before_bundle_contract(material);
    let runtime = MachineTrustBundleRuntime::new();
    let before = publish_snapshot(&runtime, 1, &material.trusted_before);
    let initial_config = build_server_config(&material.local, &before);
    let listener = MachineMtlsListener::bind(
        "127.0.0.1:0".parse().expect("loopback listener address"),
        initial_config,
    )
    .await
    .expect("bind local machine mTLS listener");
    let address = listener.local_addr().expect("read listener address");

    let mut listener = reject_peer_then_accept_local(
        listener,
        address,
        material,
        "before federation",
        b"local-before",
        b"local-before-ok",
    )
    .await;

    let federated = publish_snapshot(&runtime, 2, &material.trusted_federated);
    listener
        .replace_server_config(build_server_config(&material.local, &federated))
        .expect("apply explicit A+B trust snapshot to future handshakes");
    let (server_peer, remote_peer, client_peer) =
        accept_client(&mut listener, address, &material.peer).await;
    assert_connection_identity(&remote_peer, PEER_URI);
    assert_echo(
        server_peer,
        client_peer,
        b"peer-federated",
        b"peer-federated-ok",
    )
    .await;
}

async fn run_after_revocation(material: &FederationMaterial) {
    assert_after_bundle_contract(material);
    let runtime = MachineTrustBundleRuntime::new();
    let federated = publish_snapshot(&runtime, 1, &material.trusted_federated);
    let server_config = build_server_config(&material.local, &federated);
    let mut listener = MachineMtlsListener::bind(
        "127.0.0.1:0".parse().expect("loopback listener address"),
        server_config,
    )
    .await
    .expect("bind machine mTLS listener after federation revocation");
    let address = listener.local_addr().expect("read listener address");
    let (server_peer, remote_peer, client_peer) =
        accept_client(&mut listener, address, &material.peer).await;
    assert_connection_identity(&remote_peer, PEER_URI);
    assert_echo(
        server_peer,
        client_peer,
        b"peer-before-revoke",
        b"peer-before-revoke-ok",
    )
    .await;

    let after = publish_snapshot(&runtime, 2, &material.trusted_after);
    listener
        .replace_server_config(build_server_config(&material.local, &after))
        .expect("apply A-only trust snapshot after federation revocation");
    let _listener = reject_peer_then_accept_local(
        listener,
        address,
        material,
        "after federation revocation",
        b"local-after",
        b"local-after-ok",
    )
    .await;
}

fn assert_local_bundle_contract(material: &FederationMaterial) -> Vec<Vec<u8>> {
    let local_roots = certificate_set(&material.local.bundle);
    let local_client_roots = certificate_set(&material.local_client.bundle);
    assert_eq!(
        local_client_roots, local_roots,
        "A-only client Workload API bundle must match the A server's trust domain"
    );
    local_roots
}

fn assert_before_bundle_contract(material: &FederationMaterial) {
    let local_roots = assert_local_bundle_contract(material);
    let peer_roots = certificate_set(&material.peer.bundle);
    let before_roots = certificate_set(&material.trusted_before);
    let federated_roots = certificate_set(&material.trusted_federated);

    assert_eq!(
        before_roots, local_roots,
        "trusted-before must contain A roots only"
    );
    assert_eq!(
        federated_roots, peer_roots,
        "A's explicitly federated response must match B's A+B Workload API bundle"
    );
    assert_peer_bundle_extends_local(&local_roots, &peer_roots);
}

fn assert_after_bundle_contract(material: &FederationMaterial) {
    let local_roots = assert_local_bundle_contract(material);
    let peer_roots = certificate_set(&material.peer.bundle);
    let federated_roots = certificate_set(&material.trusted_federated);
    let after_roots = certificate_set(&material.trusted_after);
    assert_eq!(
        after_roots, local_roots,
        "trusted-after must restore the A root set"
    );
    assert_eq!(
        federated_roots, peer_roots,
        "captured A+B bundle must match B's Workload API bundle"
    );
    assert_peer_bundle_extends_local(&local_roots, &peer_roots);
}

enum FederationPhase {
    BeforeRevocation,
    AfterRevocation,
}

impl FederationPhase {
    fn from_env() -> Self {
        match env::var(PHASE_ENV).as_deref() {
            Ok("before") => Self::BeforeRevocation,
            Ok("after") => Self::AfterRevocation,
            Ok(value) => panic!("{PHASE_ENV} must be 'before' or 'after', got {value:?}"),
            Err(_) => panic!("{PHASE_ENV} must be set to 'before' or 'after'"),
        }
    }
}

fn assert_peer_bundle_extends_local(local_roots: &[Vec<u8>], peer_roots: &[Vec<u8>]) {
    assert!(
        local_roots.iter().all(|root| peer_roots.contains(root)),
        "B's bundle must contain every A root so its client can verify the A server"
    );
    assert_eq!(
        peer_roots.len(),
        local_roots.len() + 1,
        "the fresh A+B fixture must add exactly B's root to the A-only set"
    );
}

fn assert_svid(certificate_path: &Path, expected_uri: &str, expected_dns: Option<&str>) {
    let leaf = first_certificate(certificate_path);
    let (_, parsed) = x509_parser::parse_x509_certificate(leaf.as_ref())
        .expect("SPIRE SVID leaf must parse as X.509");
    let now = Utc::now().timestamp();
    assert!(
        parsed.validity().not_before.timestamp() <= now,
        "SPIRE SVID must already be valid"
    );
    assert!(
        parsed.validity().not_after.timestamp() > now,
        "SPIRE SVID must remain valid during the federation transition"
    );
    let san = parsed
        .subject_alternative_name()
        .expect("SPIRE SVID SAN extension must parse")
        .expect("SPIRE SVID must include subjectAltName");
    assert!(
        san.value
            .general_names
            .iter()
            .any(|name| matches!(name, GeneralName::URI(uri) if *uri == expected_uri)),
        "SPIRE SVID must contain the expected SPIFFE URI SAN {expected_uri}"
    );
    if let Some(expected_dns) = expected_dns {
        assert!(
            san.value
                .general_names
                .iter()
                .any(|name| matches!(name, GeneralName::DNSName(dns) if *dns == expected_dns)),
            "the local SVID server certificate must contain DNS SAN {expected_dns}"
        );
    }
}

async fn reject_peer_then_accept_local(
    listener: MachineMtlsListener,
    address: SocketAddr,
    material: &FederationMaterial,
    phase: &str,
    payload: &[u8],
    response: &[u8],
) -> MachineMtlsListener {
    let accept_task = tokio::spawn(async move {
        let mut listener = listener;
        let accepted = listener.accept().await;
        (listener, accepted)
    });
    let peer = material.peer.clone();
    let peer_attempt = timeout(CONNECTION_TIMEOUT, connect_client(address, &peer)).await;
    assert_peer_ca_rejected(peer_attempt, phase).await;

    let local = material.local_client.clone();
    let local_task =
        tokio::spawn(
            async move { timeout(CONNECTION_TIMEOUT, connect_client(address, &local)).await },
        );
    let (listener, (server, remote)) = timeout(CONNECTION_TIMEOUT, accept_task)
        .await
        .unwrap_or_else(|_| panic!("listener must recover and accept local SVID {phase}"))
        .expect("listener accept task must not panic");
    let client = local_task
        .await
        .expect("local client task must not panic")
        .expect("local SVID handshake must not time out")
        .expect("local A SVID must remain trusted during recovery");
    assert_connection_identity(&remote, LOCAL_CLIENT_URI);
    assert_echo(server, client, payload, response).await;
    listener
}

async fn assert_peer_ca_rejected(
    attempt: Result<Result<ClientTlsStream<TcpStream>, ClientConnectError>, Elapsed>,
    phase: &str,
) {
    match attempt {
        Err(_) => panic!("B SVID TLS connection timed out {phase}; no CA alert was observed"),
        Ok(Err(ClientConnectError::Tcp(error))) => {
            panic!("B SVID TCP connection failed before TLS rejection {phase}: {error}")
        }
        Ok(Err(ClientConnectError::Tls(error))) => assert_ca_rejection(&error, phase),
        Ok(Ok(mut stream)) => {
            let mut byte = [0_u8; 1];
            match timeout(CONNECTION_TIMEOUT, stream.read(&mut byte)).await {
                Err(_) => panic!("B SVID TLS rejection alert timed out {phase}"),
                Ok(Err(error)) => assert_ca_rejection(&error, phase),
                Ok(Ok(0)) => panic!("B SVID connection closed without a CA alert {phase}"),
                Ok(Ok(_)) => panic!("B SVID exchanged application data while untrusted {phase}"),
            }
        }
    }
}

fn assert_ca_rejection(error: &io::Error, phase: &str) {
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
        "B SVID must receive an UnknownCA or CertificateUnknown alert {phase}; got {error:?}"
    );
}

async fn accept_client(
    listener: &mut MachineMtlsListener,
    address: SocketAddr,
    client: &SvidMaterial,
) -> (
    ServerTlsStream<TcpStream>,
    MachineMtlsRemoteAddr,
    ClientTlsStream<TcpStream>,
) {
    let client = client.clone();
    let client_task =
        tokio::spawn(
            async move { timeout(CONNECTION_TIMEOUT, connect_client(address, &client)).await },
        );
    let (server, remote) = timeout(CONNECTION_TIMEOUT, listener.accept())
        .await
        .expect("machine listener must accept trusted SVID");
    let client = client_task
        .await
        .expect("trusted client task must not panic")
        .expect("trusted SVID handshake must not time out")
        .expect("trusted SVID handshake must succeed");
    (server, remote, client)
}

fn assert_connection_identity(remote: &MachineMtlsRemoteAddr, expected_uri: &str) {
    let info = remote
        .connection_info()
        .expect("accepted connection must carry verified machine identity");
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
    client: &SvidMaterial,
) -> Result<ClientTlsStream<TcpStream>, ClientConnectError> {
    let stream = TcpStream::connect(address)
        .await
        .map_err(ClientConnectError::Tcp)?;
    let server_name = ServerName::try_from(String::from(SERVER_NAME))
        .expect("fixed DNS server name must be valid");
    TlsConnector::from(client_config(client))
        .connect(server_name, stream)
        .await
        .map_err(ClientConnectError::Tls)
}

fn client_config(client: &SvidMaterial) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for certificate in certificates(&client.bundle) {
        roots
            .add(certificate)
            .expect("add client Workload API roots");
    }
    let builder =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 client configuration")
            .with_root_certificates(roots);
    Arc::new(
        builder
            .with_client_auth_cert(certificates(&client.certificate), private_key(&client.key))
            .expect("SPIRE SVID client certificate configuration"),
    )
}

fn publish_snapshot(
    runtime: &MachineTrustBundleRuntime,
    version: u64,
    bundle_path: &Path,
) -> TrustBundleSnapshot {
    let bundle = fs::read(bundle_path).expect("read SPIRE trust bundle response");
    let digest = hex::encode(sha2::Sha256::digest(&bundle));
    runtime
        .publish(
            version,
            "machine",
            TRUST_DOMAIN,
            &bundle,
            Some(&digest),
            None,
        )
        .expect("publish validated SPIRE trust bundle response");
    runtime
        .snapshot()
        .expect("read SPIRE trust snapshot")
        .expect("published SPIRE trust snapshot must exist")
}

fn build_server_config(
    server: &SvidMaterial,
    snapshot: &TrustBundleSnapshot,
) -> Arc<rustls::ServerConfig> {
    build_machine_server_config_from_snapshot(&server.certificate, &server.key, snapshot)
        .expect("build machine listener config from explicit trust snapshot")
}

fn certificates(path: &Path) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(&fs::read(path).expect("read certificate PEM"))
        .collect::<Result<Vec<_>, _>>()
        .expect("decode certificate PEM")
        .into_iter()
        .map(CertificateDer::into_owned)
        .collect()
}

fn first_certificate(path: &Path) -> CertificateDer<'static> {
    certificates(path)
        .into_iter()
        .next()
        .expect("SPIRE SVID PEM must contain a leaf certificate")
}

fn certificate_set(path: &Path) -> Vec<Vec<u8>> {
    let mut certificates = certificates(path)
        .into_iter()
        .map(|certificate| certificate.as_ref().to_vec())
        .collect::<Vec<_>>();
    certificates.sort();
    assert!(
        certificates.windows(2).all(|pair| pair[0] != pair[1]),
        "SPIRE trust bundle must not contain duplicate certificate DER"
    );
    certificates
}

fn private_key(path: &Path) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_slice(&fs::read(path).expect("read SPIRE SVID private key PEM"))
        .expect("decode SPIRE SVID private key PEM")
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

struct FederationMaterial {
    local: SvidMaterial,
    local_client: SvidMaterial,
    peer: SvidMaterial,
    trusted_before: PathBuf,
    trusted_federated: PathBuf,
    trusted_after: PathBuf,
}

impl FederationMaterial {
    fn from_env() -> Self {
        let root = required_path("KEYLO_SPIRE_FEDERATION_ARTIFACTS");
        Self {
            local: SvidMaterial::under(&root, "local"),
            local_client: SvidMaterial::under(&root, "local-client"),
            peer: SvidMaterial::under(&root, "peer"),
            trusted_before: root.join("trusted-before.pem"),
            trusted_federated: root.join("trusted-federated.pem"),
            trusted_after: root.join("trusted-after.pem"),
        }
    }
}

impl SvidMaterial {
    fn under(root: &Path, domain: &str) -> Self {
        let directory = root.join(domain);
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
