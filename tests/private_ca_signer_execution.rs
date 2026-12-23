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
    private_ca_csr::VerifiedCertificateRequest,
    private_ca_issuance::CertificateIssuanceError,
    private_ca_signer::{CertificateSignRequest, RestrictedCertificateSigner},
    private_ca_signer_client::PrivateCaSignerClientError,
    private_ca_signer_execution::{execute_private_ca_signing, PrivateCaSignerExecutionError},
    private_ca_signer_ipc::{bind_private_socket, serve_one},
    private_ca_synthetic_signer::SyntheticCertificateSigner,
};

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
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
