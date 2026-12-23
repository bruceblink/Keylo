#![cfg(unix)]

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use keylo::{
    private_ca_certificate_delivery::verify_certificate_delivery_artifact_at,
    private_ca_csr::VerifiedCertificateRequest,
    private_ca_issuance::CertificateIssuanceError,
    private_ca_policy::{CertificateRequestPolicy, ProfileType},
    private_ca_signer::{CertificateSignRequest, RestrictedCertificateSigner},
    private_ca_signer_client::{PrivateCaSignerClient, PrivateCaSignerClientError},
    private_ca_signer_execution::{
        execute_private_ca_signing, submit_verified_certificate_issuance_with_signer_client,
        CertificateSignerIssuance, PrivateCaSignerExecutionError, PrivateCaSignerIssuanceError,
    },
    private_ca_signer_ipc::{bind_private_socket, serve_one},
    private_ca_synthetic_signer::SyntheticCertificateSigner,
};
use sqlx::postgres::PgPoolOptions;

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const ROOT_DER: &[u8] = include_bytes!("fixtures/root.der");
const INTERMEDIATE_DER: &[u8] = include_bytes!("fixtures/intermediate.der");
const LEAF_DER: &[u8] = include_bytes!("fixtures/leaf.der");
const LEAF_SHA256: &str = "3bda48d7f2e1d423b97ab3df832dacc3a5f495a3d1ca6a81f9edcce878f8576c";
const LEAF_SUBJECT: &str = "CN=Keylo Chain Leaf, O=Keylo Test";
const LEAF_PUBLIC_KEY_SHA256: &str =
    "887ca207a646db752545b74899a7eb7940cf2c5b2e5f71bb34e4a2bf9b2db54d";
static SOCKET_COUNTER: AtomicU64 = AtomicU64::new(0);

fn socket_path() -> (PathBuf, PathBuf) {
    let root = PathBuf::from(format!(
        "/tmp/klo-se-{}-{}",
        std::process::id(),
        SOCKET_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).expect("private IPC directory must be created");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
        .expect("private IPC directory must be owner-only");
    (root.clone(), root.join("signer.sock"))
}

fn request(subject: &str, digest: &str) -> CertificateSignRequest {
    CertificateSignRequest::new("example.test", "machine-v1", "order-1", subject, digest)
        .expect("test signer request must validate")
}

fn verified(subject: &str, digest: &str) -> VerifiedCertificateRequest {
    VerifiedCertificateRequest {
        subject: subject.to_owned(),
        public_key_sha256: digest.to_owned(),
        request_sha256: "aa".repeat(32),
    }
}

fn current_uid() -> u32 {
    // The client check compares the OS-provided effective UID with the peer
    // credentials returned by the Unix socket API.
    unsafe { libc::geteuid() }
}

fn fixture_verified_request() -> VerifiedCertificateRequest {
    VerifiedCertificateRequest {
        subject: LEAF_SUBJECT.to_owned(),
        public_key_sha256: LEAF_PUBLIC_KEY_SHA256.to_owned(),
        request_sha256: "00".repeat(32),
    }
}

fn fixture_artifact() -> keylo::private_ca_certificate_delivery::VerifiedCertificateArtifact {
    let verified = fixture_verified_request();
    verify_certificate_delivery_artifact_at(
        &[ROOT_DER, INTERMEDIATE_DER, LEAF_DER],
        LEAF_SHA256,
        &verified,
        x509_parser::prelude::ASN1Time::from_timestamp(1_797_984_000)
            .expect("fixture validation time must be representable"),
    )
    .expect("static certificate chain must produce a verified artifact")
}

fn unavailable_pool() -> sqlx::PgPool {
    PgPoolOptions::new()
        .max_connections(1)
        .connect_lazy("postgres://keylo:keylo@127.0.0.1:1/keylo_signer_execution")
        .expect("test PostgreSQL URL must parse")
}

#[tokio::test]
async fn execution_round_trips_through_real_signer_ipc() {
    let (root, socket) = socket_path();
    let listener = Arc::new(bind_private_socket(&socket).expect("private socket must bind"));
    let server_listener = Arc::clone(&listener);
    let server = tokio::spawn(async move {
        serve_one(
            &server_listener,
            Arc::new(SyntheticCertificateSigner::new("issuer-a").expect("issuer validates")),
        )
        .await
    });

    let sign_request = request("spiffe://example.test/workload/a", DIGEST);
    let verified_request = verified(sign_request.subject(), sign_request.public_key_sha256());
    let client = keylo::private_ca_signer_client::PrivateCaSignerClient::new_with_peer_uid(
        socket.clone(),
        Duration::from_secs(1),
        current_uid(),
    );
    let result = execute_private_ca_signing(&sign_request, &verified_request, &client)
        .await
        .expect("signer execution must succeed");
    let expected = SyntheticCertificateSigner::new("issuer-a")
        .expect("issuer validates")
        .sign(&sign_request)
        .expect("synthetic signer must return metadata");
    assert_eq!(result, expected);
    server
        .await
        .expect("server task must join")
        .expect("server request must succeed");
    drop(listener);
    fs::remove_file(&socket).expect("socket path must be removable");
    fs::remove_dir(root).expect("private IPC directory must be removable");
}

#[tokio::test]
async fn binding_rejection_happens_before_socket_connect() {
    let sign_request = request("spiffe://example.test/workload/a", DIGEST);
    let verified_request = verified("spiffe://example.test/workload/b", DIGEST);
    let client = keylo::private_ca_signer_client::PrivateCaSignerClient::new(
        "/tmp/keylo-signer-execution-missing.sock",
        Duration::from_secs(1),
    );

    let error = execute_private_ca_signing(&sign_request, &verified_request, &client)
        .await
        .expect_err("subject mismatch must fail before connecting");
    assert!(matches!(
        error,
        PrivateCaSignerExecutionError::RequestBinding(CertificateIssuanceError::SubjectMismatch)
    ));
    assert_eq!(error.code(), "private_ca_issuance_subject_mismatch");
    assert!(!error.is_retryable());
}

#[tokio::test]
async fn missing_socket_is_a_retryable_execution_error() {
    let (root, socket) = socket_path();
    let sign_request = request("spiffe://example.test/workload/a", DIGEST);
    let verified_request = verified(sign_request.subject(), sign_request.public_key_sha256());
    let client = keylo::private_ca_signer_client::PrivateCaSignerClient::new(
        socket.clone(),
        Duration::from_secs(1),
    );

    let error = execute_private_ca_signing(&sign_request, &verified_request, &client)
        .await
        .expect_err("missing socket must fail to connect");
    assert!(matches!(
        error,
        PrivateCaSignerExecutionError::Client(PrivateCaSignerClientError::Connect(_))
    ));
    assert_eq!(error.code(), "private_ca_signer_client_connect");
    assert!(error.is_retryable());
    fs::remove_dir(root).expect("private IPC directory must be removable");
}

#[tokio::test]
async fn wrong_peer_uid_is_permanent_and_does_not_retry() {
    let (root, socket) = socket_path();
    let listener = Arc::new(bind_private_socket(&socket).expect("private socket must bind"));
    let server_listener = Arc::clone(&listener);
    let server = tokio::spawn(async move {
        serve_one(
            &server_listener,
            Arc::new(SyntheticCertificateSigner::new("issuer-a").expect("issuer validates")),
        )
        .await
    });

    let sign_request = request("spiffe://example.test/workload/a", DIGEST);
    let verified_request = verified(sign_request.subject(), sign_request.public_key_sha256());
    let client = keylo::private_ca_signer_client::PrivateCaSignerClient::new_with_peer_uid(
        socket.clone(),
        Duration::from_secs(1),
        current_uid().wrapping_add(1),
    );
    let error = execute_private_ca_signing(&sign_request, &verified_request, &client)
        .await
        .expect_err("wrong peer UID must fail closed");
    assert!(matches!(
        error,
        PrivateCaSignerExecutionError::Client(PrivateCaSignerClientError::Protocol(_))
    ));
    assert_eq!(error.code(), "private_ca_signer_client_protocol");
    assert!(!error.is_retryable());
    assert!(
        server.await.expect("server task must join").is_err(),
        "peer mismatch must not reach the signer responder"
    );
    drop(listener);
    fs::remove_file(&socket).expect("socket path must be removable");
    fs::remove_dir(root).expect("private IPC directory must be removable");
}

#[tokio::test]
async fn issuance_adapter_rejects_request_binding_before_client_connect() {
    let artifact = fixture_artifact();
    let verified_request = fixture_verified_request();
    let sign_request = request("CN=Wrong Subject, O=Keylo Test", LEAF_PUBLIC_KEY_SHA256);
    let client = PrivateCaSignerClient::new(
        "/tmp/keylo-signer-issuance-missing.sock",
        Duration::from_secs(1),
    );
    let policy = CertificateRequestPolicy::for_profile(
        "example.test",
        "machine-v1",
        ProfileType::Server,
        604_800,
    );

    let extensions = Default::default();
    let input = CertificateSignerIssuance {
        sign_request: &sign_request,
        verified_request: &verified_request,
        policy: &policy,
        requested_extensions: &extensions,
        expected_spiffe_uri: None,
        artifact: &artifact,
        not_before: artifact.leaf_not_before(),
        not_after: artifact.leaf_not_after(),
        client: &client,
    };
    let error =
        submit_verified_certificate_issuance_with_signer_client(&unavailable_pool(), &input)
            .await
            .expect_err("request binding must fail before opening the signer socket");
    assert!(matches!(
        error,
        PrivateCaSignerIssuanceError::RequestBinding(CertificateIssuanceError::SubjectMismatch)
    ));
    assert_eq!(error.code(), "private_ca_issuance_subject_mismatch");
    assert!(!error.is_retryable());
}

#[tokio::test]
async fn issuance_adapter_preserves_retryable_client_connect_failure() {
    let artifact = fixture_artifact();
    let verified_request = fixture_verified_request();
    let sign_request = request(LEAF_SUBJECT, LEAF_PUBLIC_KEY_SHA256);
    let client = PrivateCaSignerClient::new(
        "/tmp/keylo-signer-issuance-connect-missing.sock",
        Duration::from_secs(1),
    );
    let policy = CertificateRequestPolicy::for_profile(
        "example.test",
        "machine-v1",
        ProfileType::Server,
        604_800,
    );

    let extensions = Default::default();
    let input = CertificateSignerIssuance {
        sign_request: &sign_request,
        verified_request: &verified_request,
        policy: &policy,
        requested_extensions: &extensions,
        expected_spiffe_uri: None,
        artifact: &artifact,
        not_before: artifact.leaf_not_before(),
        not_after: artifact.leaf_not_after(),
        client: &client,
    };
    let error =
        submit_verified_certificate_issuance_with_signer_client(&unavailable_pool(), &input)
            .await
            .expect_err("missing signer socket must fail before database submission");
    assert!(matches!(
        error,
        PrivateCaSignerIssuanceError::Client(PrivateCaSignerClientError::Connect(_))
    ));
    assert_eq!(error.code(), "private_ca_signer_client_connect");
    assert!(error.is_retryable());
}
