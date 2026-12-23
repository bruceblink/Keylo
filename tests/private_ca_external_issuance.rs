use chrono::Utc;
use keylo::{
    private_ca_csr::verify_csr_and_extract_extensions,
    private_ca_external_issuance::{
        submit_external_certificate_issuance_from_der, ExternalCertificateIssuanceError,
        ExternalCertificateIssuanceInput,
    },
    private_ca_policy::{CertificateRequestPolicy, PolicyError, ProfileType},
    private_ca_signer::{CertificateSignRequest, CertificateSignResult},
};
use sqlx::postgres::PgPoolOptions;
use x509_parser::prelude::ASN1Time;

const MACHINE_CSR_DER: &[u8] = include_bytes!("fixtures/private_ca_csr.der");
const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn unavailable_pool() -> sqlx::PgPool {
    PgPoolOptions::new()
        .max_connections(1)
        .connect_lazy("postgres://keylo:keylo@127.0.0.1:1/keylo_external_issuance")
        .expect("test PostgreSQL URL must parse")
}

fn policy() -> CertificateRequestPolicy {
    CertificateRequestPolicy::for_profile("example.test", "machine-v1", ProfileType::Machine, 3_600)
}

fn sign_request() -> CertificateSignRequest {
    let (verified, _) = verify_csr_and_extract_extensions(MACHINE_CSR_DER)
        .expect("machine CSR fixture must verify");
    CertificateSignRequest::new(
        "example.test",
        "machine-v1",
        "order-1",
        verified.subject(),
        verified.public_key_sha256(),
    )
    .expect("sign request must validate")
}

#[tokio::test]
async fn malformed_csr_fails_before_database_submission() {
    let sign_request =
        CertificateSignRequest::new("example.test", "server-v1", "order-1", "subject", DIGEST)
            .expect("sign request must validate");
    let policy = policy();
    let signed = CertificateSignResult::new("serial-1", DIGEST).expect("sign result must validate");
    let empty_chain: [&[u8]; 0] = [];
    let input = ExternalCertificateIssuanceInput {
        sign_request: &sign_request,
        policy: &policy,
        expected_spiffe_uri: None,
        csr_der: &[],
        chain: &empty_chain,
        signed: &signed,
        at: ASN1Time::now(),
        not_before: Utc::now().naive_utc(),
        not_after: (Utc::now() + chrono::Duration::minutes(1)).naive_utc(),
    };
    let error = submit_external_certificate_issuance_from_der(&unavailable_pool(), &input)
        .await
        .expect_err("malformed CSR must fail before DB access");
    assert!(matches!(
        error,
        ExternalCertificateIssuanceError::Csr(keylo::private_ca_csr::CsrError::EmptyInput)
    ));
}

#[tokio::test]
async fn policy_rejection_fails_before_database_submission() {
    let sign_request = sign_request();
    let policy = policy();
    let signed = CertificateSignResult::new("serial-1", DIGEST).expect("sign result must validate");
    let empty_chain: [&[u8]; 0] = [];
    let input = ExternalCertificateIssuanceInput {
        sign_request: &sign_request,
        policy: &policy,
        expected_spiffe_uri: None,
        csr_der: MACHINE_CSR_DER,
        chain: &empty_chain,
        signed: &signed,
        at: ASN1Time::now(),
        not_before: Utc::now().naive_utc(),
        not_after: (Utc::now() + chrono::Duration::minutes(1)).naive_utc(),
    };
    let error = submit_external_certificate_issuance_from_der(&unavailable_pool(), &input)
        .await
        .expect_err("policy rejection must fail before DB access");
    assert!(matches!(
        error,
        ExternalCertificateIssuanceError::Policy(PolicyError::CaConstraint)
    ));
}
