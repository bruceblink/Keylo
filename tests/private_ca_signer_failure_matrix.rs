#![cfg(unix)]

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use keylo::{
    private_ca_csr::VerifiedCertificateRequest,
    private_ca_issuance::CertificateIssuanceError,
    private_ca_signer::CertificateSignRequest,
    private_ca_signer_client::PrivateCaSignerClientError,
    private_ca_signer_execution::{execute_private_ca_signing, PrivateCaSignerIssuanceError},
    private_ca_signer_ipc::SignerIpcError,
};

static SOCKET_COUNTER: AtomicU64 = AtomicU64::new(0);

fn assert_classification(
    error: PrivateCaSignerIssuanceError,
    expected_code: &str,
    expected_retryable: bool,
) {
    assert_eq!(error.code(), expected_code);
    assert_eq!(error.is_retryable(), expected_retryable);
}

#[test]
fn issuance_failure_matrix_has_stable_codes_and_retryability() {
    assert_classification(
        PrivateCaSignerIssuanceError::RequestBinding(CertificateIssuanceError::SubjectMismatch),
        "private_ca_issuance_subject_mismatch",
        false,
    );
    assert_classification(
        PrivateCaSignerIssuanceError::Artifact(
            CertificateIssuanceError::CertificateArtifactMismatch("serial_number"),
        ),
        "private_ca_signer_issuance_artifact",
        false,
    );
    assert_classification(
        PrivateCaSignerIssuanceError::Policy(CertificateIssuanceError::PolicyContextMismatch(
            "profile_id",
        )),
        "private_ca_signer_issuance_policy",
        false,
    );
    assert_classification(
        PrivateCaSignerIssuanceError::Submission(CertificateIssuanceError::OrderBindingMismatch(
            "issuer_provider_id",
        )),
        "private_ca_signer_issuance_submission",
        false,
    );
    assert_classification(
        PrivateCaSignerIssuanceError::Client(PrivateCaSignerClientError::Connect(
            SignerIpcError::Connect(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "missing socket",
            )),
        )),
        "private_ca_signer_client_connect",
        true,
    );
    assert_classification(
        PrivateCaSignerIssuanceError::Client(PrivateCaSignerClientError::Timeout),
        "private_ca_signer_client_timeout",
        true,
    );
    assert_classification(
        PrivateCaSignerIssuanceError::Client(PrivateCaSignerClientError::Protocol(
            SignerIpcError::PeerIdentityMismatch {
                expected: 1000,
                actual: 1001,
            },
        )),
        "private_ca_signer_client_protocol",
        false,
    );
}

fn missing_socket_path() -> (PathBuf, PathBuf) {
    let root = std::env::temp_dir().join(format!(
        "keylo-t542-binding-{}-{}",
        std::process::id(),
        SOCKET_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).expect("binding test directory must be created");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
        .expect("binding test directory must be owner-only");
    (root.clone(), root.join("signer.sock"))
}

#[tokio::test]
async fn binding_mismatch_rejects_before_missing_socket_connect() {
    let (root, socket) = missing_socket_path();
    let sign_request = CertificateSignRequest::new(
        "example.test",
        "machine-v1",
        "order-1",
        "spiffe://example.test/workload/a",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    )
    .expect("test sign request must validate");
    let verified_request = VerifiedCertificateRequest {
        subject: "spiffe://example.test/workload/b".to_owned(),
        public_key_sha256: sign_request.public_key_sha256().to_owned(),
        request_sha256: "aa".repeat(32),
    };
    let client = keylo::private_ca_signer_client::PrivateCaSignerClient::new(
        socket,
        Duration::from_millis(100),
    );

    let error = execute_private_ca_signing(&sign_request, &verified_request, &client)
        .await
        .expect_err("subject mismatch must reject before opening the missing socket");
    assert!(matches!(
        error,
        keylo::private_ca_signer_execution::PrivateCaSignerExecutionError::RequestBinding(
            CertificateIssuanceError::SubjectMismatch
        )
    ));
    assert_eq!(error.code(), "private_ca_issuance_subject_mismatch");
    assert!(!error.is_retryable());

    fs::remove_dir(root).expect("binding test directory must be removable");
}
