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
    private_ca_certificate_delivery::{
        verify_certificate_delivery_artifact_at,
        verify_certificate_delivery_artifact_for_request_extensions_at,
        VerifiedCertificateArtifact,
    },
    private_ca_csr::{
        CsrRequestedExtension, CsrRequestedExtensions, VerifiedCertificateRequest,
        VerifiedCsrBasicConstraints,
    },
    private_ca_issuance::CertificateIssuanceError,
    private_ca_policy::{CertificateRequestPolicy, ProfileType},
    private_ca_signer::{
        CertificateSignRequest, CertificateSignResult, RestrictedCertificateSigner,
        SignerBoundaryError,
    },
    private_ca_signer_client::{PrivateCaSignerClient, PrivateCaSignerClientError},
    private_ca_signer_execution::{
        execute_private_ca_signing, submit_verified_certificate_issuance_with_signer_client,
        CertificateSignerIssuance, PrivateCaSignerIssuanceError,
    },
    private_ca_signer_ipc::{bind_private_socket, serve_one, SignerIpcError},
    private_ca_synthetic_signer::SyntheticCertificateSigner,
};
use sqlx::postgres::PgPoolOptions;

const ROOT_DER: &[u8] = include_bytes!("fixtures/root.der");
const INTERMEDIATE_DER: &[u8] = include_bytes!("fixtures/intermediate.der");
const LEAF_DER: &[u8] = include_bytes!("fixtures/leaf.der");
const LEAF_SHA256: &str = "3bda48d7f2e1d423b97ab3df832dacc3a5f495a3d1ca6a81f9edcce878f8576c";
const LEAF_SUBJECT: &str = "CN=Keylo Chain Leaf, O=Keylo Test";
const LEAF_PUBLIC_KEY_SHA256: &str =
    "887ca207a646db752545b74899a7eb7940cf2c5b2e5f71bb34e4a2bf9b2db54d";

static SOCKET_COUNTER: AtomicU64 = AtomicU64::new(0);

fn assert_classification(
    error: PrivateCaSignerIssuanceError,
    expected_code: &str,
    expected_retryable: bool,
) {
    assert_eq!(error.code(), expected_code);
    assert_eq!(error.is_retryable(), expected_retryable);
}

fn fixture_verified_request() -> VerifiedCertificateRequest {
    VerifiedCertificateRequest {
        subject: LEAF_SUBJECT.to_owned(),
        public_key_sha256: LEAF_PUBLIC_KEY_SHA256.to_owned(),
        request_sha256: "00".repeat(32),
    }
}

fn fixture_artifact() -> VerifiedCertificateArtifact {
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

fn fixture_extensions() -> CsrRequestedExtensions {
    CsrRequestedExtensions {
        extensions: vec![
            CsrRequestedExtension {
                oid: "2.5.29.17".to_owned(),
                critical: false,
            },
            CsrRequestedExtension {
                oid: "2.5.29.37".to_owned(),
                critical: false,
            },
            CsrRequestedExtension {
                oid: "2.5.29.15".to_owned(),
                critical: true,
            },
            CsrRequestedExtension {
                oid: "2.5.29.19".to_owned(),
                critical: true,
            },
        ],
        dns_names: vec!["leaf.chain.test".to_owned()],
        ip_addresses: Vec::new(),
        uri_sans: Vec::new(),
        eku: vec!["serverauth".to_owned()],
        key_usage: vec!["digitalsignature".to_owned(), "keyencipherment".to_owned()],
        basic_constraints: Some(VerifiedCsrBasicConstraints {
            is_ca: false,
            path_len_constraint: None,
        }),
    }
}

fn fixture_extension_bound_artifact() -> VerifiedCertificateArtifact {
    let verified = fixture_verified_request();
    let extensions = fixture_extensions();
    verify_certificate_delivery_artifact_for_request_extensions_at(
        &[ROOT_DER, INTERMEDIATE_DER, LEAF_DER],
        LEAF_SHA256,
        &verified,
        &extensions,
        x509_parser::prelude::ASN1Time::from_timestamp(1_797_984_000)
            .expect("fixture validation time must be representable"),
    )
    .expect("static certificate chain and extensions must produce an artifact")
}

#[derive(Clone)]
struct StaticSigner(CertificateSignResult);

impl RestrictedCertificateSigner for StaticSigner {
    fn sign(
        &self,
        _request: &CertificateSignRequest,
    ) -> Result<CertificateSignResult, SignerBoundaryError> {
        Ok(self.0.clone())
    }
}

fn unavailable_pool() -> sqlx::PgPool {
    PgPoolOptions::new()
        .max_connections(1)
        .connect_lazy("postgres://keylo:keylo@127.0.0.1:1/keylo_signer_failure_matrix")
        .expect("test PostgreSQL URL must parse")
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

#[tokio::test]
async fn missing_socket_submission_adapter_preserves_retryable_connect_failure() {
    let artifact = fixture_artifact();
    let verified_request = fixture_verified_request();
    let sign_request = CertificateSignRequest::new(
        "example.test",
        "machine-v1",
        "order-1",
        LEAF_SUBJECT,
        LEAF_PUBLIC_KEY_SHA256,
    )
    .expect("fixture sign request must validate");
    let client =
        PrivateCaSignerClient::new("/tmp/keylo-t542-missing.sock", Duration::from_millis(100));
    let policy = CertificateRequestPolicy::for_profile(
        "example.test",
        "machine-v1",
        ProfileType::Server,
        604_800,
    );
    let requested_extensions = Default::default();
    let input = CertificateSignerIssuance {
        sign_request: &sign_request,
        verified_request: &verified_request,
        policy: &policy,
        requested_extensions: &requested_extensions,
        expected_spiffe_uri: None,
        artifact: &artifact,
        not_before: artifact.leaf_not_before(),
        not_after: artifact.leaf_not_after(),
        client: &client,
    };

    let error =
        submit_verified_certificate_issuance_with_signer_client(&unavailable_pool(), &input)
            .await
            .expect_err("matched request must reach the missing signer socket");

    assert!(matches!(
        error,
        PrivateCaSignerIssuanceError::Client(PrivateCaSignerClientError::Connect(_))
    ));
    assert_eq!(error.code(), "private_ca_signer_client_connect");
    assert!(error.is_retryable());
}

#[tokio::test]
async fn submission_adapter_rejects_policy_context_before_database_write() {
    let artifact = fixture_artifact();
    let verified_request = fixture_verified_request();
    let sign_request = CertificateSignRequest::new(
        "wrong.example.test",
        "machine-v1",
        "order-1",
        LEAF_SUBJECT,
        LEAF_PUBLIC_KEY_SHA256,
    )
    .expect("fixture sign request must validate");
    let (root, socket) = missing_socket_path();
    let listener = Arc::new(bind_private_socket(&socket).expect("signer socket must bind"));
    let server_listener = Arc::clone(&listener);
    let server = tokio::spawn(async move {
        serve_one(
            &server_listener,
            Arc::new(SyntheticCertificateSigner::new("issuer-a").expect("issuer validates")),
        )
        .await
    });
    let client = PrivateCaSignerClient::new(socket.clone(), Duration::from_millis(100));
    let policy = CertificateRequestPolicy::for_profile(
        "example.test",
        "machine-v1",
        ProfileType::Server,
        604_800,
    );
    let requested_extensions = Default::default();
    let input = CertificateSignerIssuance {
        sign_request: &sign_request,
        verified_request: &verified_request,
        policy: &policy,
        requested_extensions: &requested_extensions,
        expected_spiffe_uri: None,
        artifact: &artifact,
        not_before: artifact.leaf_not_before(),
        not_after: artifact.leaf_not_after(),
        client: &client,
    };

    let error =
        submit_verified_certificate_issuance_with_signer_client(&unavailable_pool(), &input)
            .await
            .expect_err("policy context mismatch must reject before database access");
    assert_eq!(error.code(), "private_ca_signer_issuance_policy");
    assert!(!error.is_retryable());
    server
        .await
        .expect("signer task must join")
        .expect("signer request must succeed");
    drop(listener);
    fs::remove_file(socket).expect("signer socket must be removable");
    fs::remove_dir(root).expect("signer directory must be removable");
}

#[tokio::test]
async fn submission_adapter_rejects_wrong_signer_serial_before_database_write() {
    let artifact = fixture_extension_bound_artifact();
    let verified_request = fixture_verified_request();
    let sign_request = CertificateSignRequest::new(
        "example.test",
        "machine-v1",
        "order-1",
        LEAF_SUBJECT,
        LEAF_PUBLIC_KEY_SHA256,
    )
    .expect("fixture sign request must validate");
    let (root, socket) = missing_socket_path();
    let listener = Arc::new(bind_private_socket(&socket).expect("signer socket must bind"));
    let server_listener = Arc::clone(&listener);
    let signed = CertificateSignResult::new("wrong-serial", LEAF_SHA256)
        .expect("static signer result must validate");
    let server =
        tokio::spawn(
            async move { serve_one(&server_listener, Arc::new(StaticSigner(signed))).await },
        );
    let client = PrivateCaSignerClient::new(socket.clone(), Duration::from_millis(100));
    let policy = CertificateRequestPolicy::for_profile(
        "example.test",
        "machine-v1",
        ProfileType::Server,
        3_000_000,
    );
    let requested_extensions = fixture_extensions();
    let input = CertificateSignerIssuance {
        sign_request: &sign_request,
        verified_request: &verified_request,
        policy: &policy,
        requested_extensions: &requested_extensions,
        expected_spiffe_uri: None,
        artifact: &artifact,
        not_before: artifact.leaf_not_before(),
        not_after: artifact.leaf_not_after(),
        client: &client,
    };

    let error =
        submit_verified_certificate_issuance_with_signer_client(&unavailable_pool(), &input)
            .await
            .expect_err("wrong signer serial must reject before database access");
    assert!(matches!(error, PrivateCaSignerIssuanceError::Artifact(_)));
    assert_eq!(error.code(), "private_ca_signer_issuance_artifact");
    assert!(!error.is_retryable());
    server
        .await
        .expect("signer task must join")
        .expect("signer request must succeed");
    drop(listener);
    fs::remove_file(socket).expect("signer socket must be removable");
    fs::remove_dir(root).expect("signer directory must be removable");
}
