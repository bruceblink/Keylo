#![cfg(unix)]

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use keylo::{
    models::{CertificateRevocationListEntry, CertificateRevocationListSnapshot},
    private_ca_crl_artifact::verify_private_ca_crl_artifact_with_issuer,
    private_ca_crl_signer::CrlSignerResult,
    private_ca_crl_signer_client::PrivateCaCrlSignerClientError,
    private_ca_crl_signer_execution::{
        execute_private_ca_crl_signing, PrivateCaCrlSignerExecutionError,
        PRIVATE_CA_CRL_SIGNER_EXECUTION_REQUEST_INVALID,
    },
    private_ca_crl_signer_ipc::{
        bind_private_socket, CrlSignerIpcError, CrlSignerIpcRequest, CrlSignerIpcResponder,
        CrlSignerIpcResponse,
    },
};
use sha2::{Digest, Sha256};
use tokio::time::timeout;

const CRL_DER: &[u8] = include_bytes!("fixtures/private_ca_crl_signed.der");
const ISSUER_DER: &[u8] = include_bytes!("fixtures/private_ca_crl_issuer.der");

static SOCKET_COUNTER: AtomicU64 = AtomicU64::new(0);

fn socket_path() -> (PathBuf, PathBuf) {
    let root = PathBuf::from(format!(
        "/tmp/kcrl-execution-{}-{}",
        std::process::id(),
        SOCKET_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).expect("private CRL execution directory must be created");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
        .expect("private CRL execution directory must be owner-only");
    (root.clone(), root.join("signer.sock"))
}

fn snapshot() -> CertificateRevocationListSnapshot {
    CertificateRevocationListSnapshot::new(
        "crl-domain".to_owned(),
        "crl.example.test".to_owned(),
        Some("crl-tenant".to_owned()),
        Some("crl-organization".to_owned()),
        vec![CertificateRevocationListEntry {
            id: "revocation-0".to_owned(),
            tenant_id: Some("crl-tenant".to_owned()),
            organization_id: Some("crl-organization".to_owned()),
            trust_domain_id: "crl-domain".to_owned(),
            trust_domain: "crl.example.test".to_owned(),
            certificate_id: "certificate-0".to_owned(),
            serial_number: "01".to_owned(),
            certificate_sha256: "a".repeat(64),
            revoked_at: chrono::NaiveDateTime::parse_from_str(
                "2026-12-20T00:00:00",
                "%Y-%m-%dT%H:%M:%S",
            )
            .expect("fixed timestamp must parse"),
            reason: "keyCompromise".to_owned(),
        }],
    )
}

fn response(snapshot: &CertificateRevocationListSnapshot) -> CrlSignerIpcResponse {
    let artifact = verify_private_ca_crl_artifact_with_issuer(CRL_DER, ISSUER_DER, snapshot)
        .expect("signed CRL fixture must verify");
    let signer_result = CrlSignerResult::new(
        artifact.artifact_sha256(),
        artifact.snapshot_sha256(),
        &hex::encode(Sha256::digest(ISSUER_DER)),
        artifact.snapshot_entry_count(),
        artifact.metadata().clone(),
    )
    .expect("fixture signer result must validate");
    CrlSignerIpcResponse::new(CRL_DER.to_vec(), ISSUER_DER.to_vec(), signer_result)
        .expect("fixture response must validate")
}

fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

#[derive(Clone)]
struct RecordingResponder {
    response: CrlSignerIpcResponse,
    request: Arc<Mutex<Option<CrlSignerIpcRequest>>>,
}

impl CrlSignerIpcResponder for RecordingResponder {
    fn respond(
        &self,
        request: &CrlSignerIpcRequest,
    ) -> Result<CrlSignerIpcResponse, CrlSignerIpcError> {
        *self
            .request
            .lock()
            .expect("request lock must not be poisoned") = Some(request.clone());
        Ok(self.response.clone())
    }
}

#[tokio::test]
async fn execution_round_trips_through_real_crl_signer_ipc() {
    let (root, socket) = socket_path();
    let listener = Arc::new(bind_private_socket(&socket).expect("private socket must bind"));
    let request_seen = Arc::new(Mutex::new(None));
    let snapshot = snapshot();
    let response = response(&snapshot);
    let server_listener = Arc::clone(&listener);
    let server = tokio::spawn({
        let request_seen = Arc::clone(&request_seen);
        async move {
            keylo::private_ca_crl_signer_ipc::serve_one(
                &server_listener,
                Arc::new(RecordingResponder {
                    response,
                    request: request_seen,
                }),
            )
            .await
        }
    });

    let client = keylo::private_ca_crl_signer_client::PrivateCaCrlSignerClient::new_with_peer_uid(
        socket.clone(),
        Duration::from_secs(1),
        current_uid(),
    );
    let result = execute_private_ca_crl_signing(&snapshot, &client)
        .await
        .expect("CRL signer execution must succeed");
    assert_eq!(result.der(), CRL_DER);
    assert_eq!(result.issuer_der(), ISSUER_DER);
    assert_eq!(result.signer_result().snapshot_entry_count(), 1);
    let request = request_seen
        .lock()
        .expect("request lock must not be poisoned")
        .clone()
        .expect("responder must receive one request");
    assert_eq!(request.trust_domain_id(), snapshot.trust_domain_id);
    assert_eq!(
        request.snapshot_sha256(),
        snapshot.canonical_sha256().unwrap()
    );
    assert_eq!(request.revoked_entry_count(), 1);
    assert_eq!(request.serial_numbers(), &["01".to_owned()]);
    server
        .await
        .expect("server task must join")
        .expect("server request must succeed");
    drop(listener);
    fs::remove_file(&socket).expect("socket path must be removable");
    fs::remove_dir(root).expect("private CRL execution directory must be removable");
}

#[tokio::test]
async fn invalid_request_is_rejected_before_socket_connect() {
    let (root, socket) = socket_path();
    let snapshot = CertificateRevocationListSnapshot::new(
        "crl-domain".to_owned(),
        "crl.example.test".to_owned(),
        None,
        None,
        vec![CertificateRevocationListEntry {
            id: "revocation-invalid".to_owned(),
            tenant_id: None,
            organization_id: None,
            trust_domain_id: "crl-domain".to_owned(),
            trust_domain: "crl.example.test".to_owned(),
            certificate_id: "certificate-invalid".to_owned(),
            serial_number: "x".repeat(256),
            certificate_sha256: "a".repeat(64),
            revoked_at: chrono::NaiveDateTime::parse_from_str(
                "2026-12-20T00:00:00",
                "%Y-%m-%dT%H:%M:%S",
            )
            .expect("fixed timestamp must parse"),
            reason: "keyCompromise".to_owned(),
        }],
    );
    let client = keylo::private_ca_crl_signer_client::PrivateCaCrlSignerClient::new(
        socket,
        Duration::from_secs(1),
    );
    let error = execute_private_ca_crl_signing(&snapshot, &client)
        .await
        .expect_err("oversized serial must fail before connecting");
    assert!(matches!(
        error,
        PrivateCaCrlSignerExecutionError::Request(_)
    ));
    assert_eq!(
        error.code(),
        PRIVATE_CA_CRL_SIGNER_EXECUTION_REQUEST_INVALID
    );
    assert!(!error.is_retryable());
    fs::remove_dir(root).expect("private CRL execution directory must be removable");
}

#[tokio::test]
async fn missing_socket_is_a_retryable_execution_error() {
    let (root, socket) = socket_path();
    let client = keylo::private_ca_crl_signer_client::PrivateCaCrlSignerClient::new(
        socket,
        Duration::from_secs(1),
    );
    let error = execute_private_ca_crl_signing(&snapshot(), &client)
        .await
        .expect_err("missing socket must fail to connect");
    assert!(matches!(
        error,
        PrivateCaCrlSignerExecutionError::Client(PrivateCaCrlSignerClientError::Connect(_))
    ));
    assert_eq!(error.code(), "private_ca_crl_signer_client_connect");
    assert!(error.is_retryable());
    fs::remove_dir(root).expect("private CRL execution directory must be removable");
}

#[tokio::test]
async fn wrong_peer_uid_is_permanent_and_does_not_retry() {
    let (root, socket) = socket_path();
    let listener = Arc::new(bind_private_socket(&socket).expect("private socket must bind"));
    let server_listener = Arc::clone(&listener);
    let server = tokio::spawn(async move {
        keylo::private_ca_crl_signer_ipc::serve_one(
            &server_listener,
            Arc::new(RecordingResponder {
                response: response(&snapshot()),
                request: Arc::new(Mutex::new(None)),
            }),
        )
        .await
    });
    let client = keylo::private_ca_crl_signer_client::PrivateCaCrlSignerClient::new_with_peer_uid(
        socket.clone(),
        Duration::from_secs(1),
        current_uid().wrapping_add(1),
    );
    let error = execute_private_ca_crl_signing(&snapshot(), &client)
        .await
        .expect_err("wrong peer UID must fail closed");
    assert!(matches!(
        error,
        PrivateCaCrlSignerExecutionError::Client(PrivateCaCrlSignerClientError::Protocol(_))
    ));
    assert_eq!(error.code(), "private_ca_crl_signer_client_protocol");
    assert!(!error.is_retryable());
    assert!(
        timeout(Duration::from_secs(1), server)
            .await
            .expect("server task must finish")
            .expect("server task must join")
            .is_err(),
        "peer mismatch must not reach the responder"
    );
    drop(listener);
    fs::remove_file(&socket).expect("socket path must be removable");
    fs::remove_dir(root).expect("private CRL execution directory must be removable");
}
