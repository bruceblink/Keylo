//! Restricted metadata-only certificate issuance submission.
//!
//! This module is the boundary between an already policy-validated signing
//! request and the private CA metadata record. It binds the CSR metadata to
//! the signer request before the signer is called, then records only the
//! signer result and requested validity through the existing database API.
//! It does not generate, parse, return, or persist certificate DER/PEM, and it
//! does not assert that the returned certificate digest identifies a real
//! certificate. [`SyntheticCertificateSigner`](crate::private_ca_synthetic_signer::SyntheticCertificateSigner)
//! remains a metadata test double only. The database-writing function accepts
//! that concrete test signer so arbitrary signer metadata cannot be marked as
//! an issued record. A generic signer can use [`prepare_certificate_issuance`]
//! to validate the CSR binding and obtain a result without a database write.

use std::{error::Error, fmt};

use chrono::{Duration, NaiveDateTime};
use sqlx::PgPool;

use crate::{
    db,
    models::IssuedCertificate,
    private_ca_certificate_delivery::VerifiedCertificateArtifact,
    private_ca_csr::{CsrRequestedExtensions, VerifiedCertificateRequest},
    private_ca_policy::{CertificateRequestPolicy, PolicyError},
    private_ca_signer::{
        CertificateSignRequest, CertificateSignResult, RestrictedCertificateSigner,
        SignerBoundaryError,
    },
    private_ca_synthetic_signer::SyntheticCertificateSigner,
};

/// Errors returned by the restricted issuance submission boundary.
#[derive(Debug)]
pub enum CertificateIssuanceError {
    /// The CSR subject did not match the already policy-validated signer
    /// request. The signer is not called for this error.
    SubjectMismatch,
    /// The CSR SPKI SHA-256 did not match the signer request digest. The
    /// signer is not called for this error.
    PublicKeyDigestMismatch,
    /// The isolated signer rejected or could not service the request. No
    /// database operation is attempted after this error.
    SignerBoundary(SignerBoundaryError),
    /// The metadata record could not be committed by the database boundary.
    Database(anyhow::Error),
    /// The order and its enrollment/provider/profile/trust-domain metadata do
    /// not bind to the already verified request.
    OrderBindingMismatch(&'static str),
    /// The requested validity interval is empty or reversed.
    InvalidValidity,
    /// The concrete synthetic signer returned metadata different from its
    /// deterministic expected result.
    SyntheticResultMismatch,
    /// The verified public certificate artifact and signer metadata disagree.
    CertificateArtifactMismatch(&'static str),
    /// The server-side profile policy rejected the verified CSR declarations
    /// or requested validity before the external provider transaction.
    Policy(PolicyError),
    /// The policy context does not match the restricted signer request.
    PolicyContextMismatch(&'static str),
}

impl fmt::Display for CertificateIssuanceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SubjectMismatch => formatter.write_str("private_ca_issuance_subject_mismatch"),
            Self::PublicKeyDigestMismatch => {
                formatter.write_str("private_ca_issuance_public_key_digest_mismatch")
            }
            Self::SignerBoundary(error) => {
                write!(formatter, "private_ca_issuance_signer_boundary:{error}")
            }
            Self::Database(error) => write!(formatter, "private_ca_issuance_database:{error}"),
            Self::OrderBindingMismatch(field) => {
                write!(
                    formatter,
                    "private_ca_issuance_order_binding_mismatch:{field}"
                )
            }
            Self::InvalidValidity => formatter.write_str("private_ca_issuance_validity_invalid"),
            Self::SyntheticResultMismatch => {
                formatter.write_str("private_ca_issuance_synthetic_result_mismatch")
            }
            Self::CertificateArtifactMismatch(field) => write!(
                formatter,
                "private_ca_issuance_certificate_artifact_mismatch:{field}"
            ),
            Self::Policy(error) => write!(formatter, "private_ca_issuance_policy:{error}"),
            Self::PolicyContextMismatch(field) => write!(
                formatter,
                "private_ca_issuance_policy_context_mismatch:{field}"
            ),
        }
    }
}

impl Error for CertificateIssuanceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SignerBoundary(error) => Some(error),
            Self::Database(error) => Some(error.as_ref()),
            Self::SubjectMismatch
            | Self::PublicKeyDigestMismatch
            | Self::OrderBindingMismatch(_)
            | Self::InvalidValidity
            | Self::SyntheticResultMismatch
            | Self::CertificateArtifactMismatch(_)
            | Self::PolicyContextMismatch(_) => None,
            Self::Policy(error) => Some(error),
        }
    }
}

/// Descriptive alias for callers that prefer the shorter error name.
pub type IssuanceError = CertificateIssuanceError;

/// All inputs required to submit one verified certificate result.
///
/// Keeping the request, policy, CSR declarations, signer result, public
/// artifact, and validity window together prevents callers from accidentally
/// omitting the profile-policy check when they cross the database boundary.
#[derive(Clone, Copy, Debug)]
pub struct VerifiedCertificateIssuance<'a> {
    pub sign_request: &'a CertificateSignRequest,
    pub verified_request: &'a VerifiedCertificateRequest,
    pub policy: &'a CertificateRequestPolicy,
    pub requested_extensions: &'a CsrRequestedExtensions,
    pub expected_spiffe_uri: Option<&'a str>,
    pub signed: &'a CertificateSignResult,
    pub artifact: &'a VerifiedCertificateArtifact,
    pub not_before: NaiveDateTime,
    pub not_after: NaiveDateTime,
}

/// Validate one already verified request and call a generic signer boundary.
///
/// This helper never accesses the database. It is useful to exercise the
/// generic signer boundary, including fail-closed unavailable behavior,
/// without turning arbitrary signer metadata into an issued record.
pub fn prepare_certificate_issuance(
    sign_request: &CertificateSignRequest,
    verified_request: &VerifiedCertificateRequest,
    signer: &dyn RestrictedCertificateSigner,
) -> Result<CertificateSignResult, CertificateIssuanceError> {
    validate_request_binding(sign_request, verified_request)?;
    signer
        .sign(sign_request)
        .map_err(CertificateIssuanceError::SignerBoundary)
}

/// Submit one already verified synthetic signing result to the private CA
/// metadata store.
///
/// The CSR subject and SPKI digest are checked before the signer boundary is
/// called. A signer failure returns immediately and therefore cannot write an
/// issued-certificate row. The concrete synthetic signer result is compared
/// with its deterministic expected result before the atomic database helper
/// atomically advances the order and inserts the metadata record. The
/// certificate SHA-256 is stored exactly as supplied by the signer boundary;
/// this function does not verify or represent it as a hash of a real
/// certificate.
pub async fn submit_synthetic_certificate_issuance(
    pool: &PgPool,
    sign_request: &CertificateSignRequest,
    verified_request: &VerifiedCertificateRequest,
    signer: &SyntheticCertificateSigner,
    not_before: NaiveDateTime,
    not_after: NaiveDateTime,
) -> Result<IssuedCertificate, CertificateIssuanceError> {
    if not_after <= not_before {
        return Err(CertificateIssuanceError::InvalidValidity);
    }
    let signed = prepare_certificate_issuance(sign_request, verified_request, signer)?;
    let expected = signer
        .expected_result(sign_request)
        .map_err(CertificateIssuanceError::SignerBoundary)?;
    if signed != expected {
        return Err(CertificateIssuanceError::SyntheticResultMismatch);
    }
    db::record_synthetic_issued_certificate(
        pool,
        sign_request,
        verified_request,
        signed.serial_number(),
        signed.certificate_sha256(),
        not_before,
        not_after,
    )
    .await
    .map_err(CertificateIssuanceError::Database)
}

/// Submit metadata from a real signer only after its profile policy, CSR
/// extensions, and public certificate artifact have passed validation.
///
/// The policy and artifact are checked before the external-provider
/// transaction starts. The artifact is not persisted; its leaf serial and
/// digest are compared with the signer result so a metadata-only response
/// cannot be marked issued without a matching public certificate.
pub fn validate_verified_certificate_issuance(
    issuance: &VerifiedCertificateIssuance<'_>,
) -> Result<(), CertificateIssuanceError> {
    if issuance.not_after <= issuance.not_before {
        return Err(CertificateIssuanceError::InvalidValidity);
    }
    validate_request_binding(issuance.sign_request, issuance.verified_request)?;
    validate_external_request_policy(
        issuance.sign_request,
        issuance.policy,
        issuance.requested_extensions,
        issuance.expected_spiffe_uri,
        issuance.not_before,
        issuance.not_after,
    )?;
    if issuance.not_before != issuance.artifact.leaf_not_before()
        || issuance.not_after != issuance.artifact.leaf_not_after()
    {
        return Err(CertificateIssuanceError::CertificateArtifactMismatch(
            "validity",
        ));
    }
    if !issuance.artifact.has_verified_extensions() {
        return Err(CertificateIssuanceError::CertificateArtifactMismatch(
            "extensions",
        ));
    }
    if issuance.artifact.leaf_subject() != issuance.verified_request.subject() {
        return Err(CertificateIssuanceError::CertificateArtifactMismatch(
            "subject",
        ));
    }
    if issuance.artifact.leaf_public_key_sha256() != issuance.verified_request.public_key_sha256() {
        return Err(CertificateIssuanceError::CertificateArtifactMismatch(
            "public_key_sha256",
        ));
    }
    if issuance.artifact.metadata().leaf_sha256() != issuance.signed.certificate_sha256() {
        return Err(CertificateIssuanceError::CertificateArtifactMismatch(
            "certificate_sha256",
        ));
    }
    if issuance.artifact.leaf_serial_number() != issuance.signed.serial_number() {
        return Err(CertificateIssuanceError::CertificateArtifactMismatch(
            "serial_number",
        ));
    }
    Ok(())
}

pub async fn submit_verified_certificate_issuance(
    pool: &PgPool,
    issuance: &VerifiedCertificateIssuance<'_>,
) -> Result<IssuedCertificate, CertificateIssuanceError> {
    submit_verified_issuance_with_source(pool, issuance, None).await
}

/// Submit a renewal only while its source remains eligible in the same transaction.
pub async fn submit_verified_renewal_certificate_issuance(
    pool: &PgPool,
    issuance: &VerifiedCertificateIssuance<'_>,
    source_certificate_id: &str,
    as_of: NaiveDateTime,
) -> Result<IssuedCertificate, CertificateIssuanceError> {
    submit_verified_issuance_with_source(pool, issuance, Some((source_certificate_id, as_of))).await
}

async fn submit_verified_issuance_with_source(
    pool: &PgPool,
    issuance: &VerifiedCertificateIssuance<'_>,
    source: Option<(&str, NaiveDateTime)>,
) -> Result<IssuedCertificate, CertificateIssuanceError> {
    validate_verified_certificate_issuance(issuance)?;
    let issuing_ca_sha256 = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&issuance.artifact.chain_der()[1]))
    };
    let values = db::IssuanceValues {
        serial_number: issuance.signed.serial_number(),
        certificate_sha256: issuance.signed.certificate_sha256(),
        not_before: issuance.not_before,
        not_after: issuance.not_after,
        expected_profile_type: Some(issuance.policy.profile_type.as_str()),
        root_sha256: Some(issuance.artifact.metadata().root_sha256()),
        issuing_ca_sha256: Some(&issuing_ca_sha256),
    };
    let result = match source {
        Some((id, at)) => {
            db::private_ca_issuance::record_verified_renewal_issued_certificate(
                pool,
                issuance.sign_request,
                issuance.verified_request,
                values,
                id,
                at,
            )
            .await
        }
        None => {
            db::record_verified_issued_certificate(
                pool,
                issuance.sign_request,
                issuance.verified_request,
                values,
            )
            .await
        }
    };
    result.map_err(CertificateIssuanceError::Database)
}

fn validate_external_request_policy(
    sign_request: &CertificateSignRequest,
    policy: &CertificateRequestPolicy,
    requested_extensions: &CsrRequestedExtensions,
    expected_spiffe_uri: Option<&str>,
    not_before: NaiveDateTime,
    not_after: NaiveDateTime,
) -> Result<(), CertificateIssuanceError> {
    if sign_request.trust_domain() != policy.trust_domain {
        return Err(CertificateIssuanceError::PolicyContextMismatch(
            "trust_domain",
        ));
    }
    if sign_request.profile_id() != policy.profile_id {
        return Err(CertificateIssuanceError::PolicyContextMismatch(
            "profile_id",
        ));
    }
    policy
        .validate_csr_extensions_with_expected_spiffe_uri(requested_extensions, expected_spiffe_uri)
        .map_err(CertificateIssuanceError::Policy)?;
    let validity = not_after.signed_duration_since(not_before);
    let max_seconds = i64::try_from(policy.max_validity_seconds).unwrap_or(i64::MAX);
    if validity <= Duration::zero() || validity > Duration::seconds(max_seconds) {
        return Err(CertificateIssuanceError::Policy(
            PolicyError::ValidityExceedsMax,
        ));
    }
    Ok(())
}

/// Validate that a server-side signing request is bound to the verified CSR
/// metadata before any signer boundary is called.
///
/// This check compares only the subject and SPKI SHA-256 metadata. Callers
/// must run it before opening a signer IPC request so a mismatched request
/// cannot reach the signer process.
pub fn validate_request_binding(
    sign_request: &CertificateSignRequest,
    verified_request: &VerifiedCertificateRequest,
) -> Result<(), CertificateIssuanceError> {
    if verified_request.subject() != sign_request.subject() {
        return Err(CertificateIssuanceError::SubjectMismatch);
    }
    if verified_request.public_key_sha256() != sign_request.public_key_sha256() {
        return Err(CertificateIssuanceError::PublicKeyDigestMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    use chrono::{Duration, Utc};
    use sqlx::postgres::PgPoolOptions;

    use crate::private_ca_csr::VerifiedCsrBasicConstraints;
    use crate::private_ca_policy::ProfileType;

    use super::*;

    const DIGEST_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const DIGEST_B: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    fn request(subject: &str, public_key_sha256: &str) -> CertificateSignRequest {
        CertificateSignRequest::new(
            "example.test",
            "machine-v1",
            "order-1",
            subject,
            public_key_sha256,
        )
        .expect("test signer request must validate")
    }

    fn verified(subject: &str, public_key_sha256: &str) -> VerifiedCertificateRequest {
        VerifiedCertificateRequest {
            subject: subject.to_owned(),
            public_key_sha256: public_key_sha256.to_owned(),
            request_sha256: "aa".repeat(32),
        }
    }

    fn unavailable_pool() -> PgPool {
        PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy("postgres://keylo:keylo@127.0.0.1:1/keylo_issuance_unit")
            .expect("test PostgreSQL URL must parse")
    }

    struct CountingUnavailableSigner {
        calls: Arc<AtomicUsize>,
    }

    impl RestrictedCertificateSigner for CountingUnavailableSigner {
        fn sign(
            &self,
            _request: &CertificateSignRequest,
        ) -> Result<CertificateSignResult, SignerBoundaryError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(SignerBoundaryError::Unavailable)
        }
    }

    #[test]
    fn subject_mismatch_is_rejected_before_signer_boundary() {
        let request = request("subject-a", DIGEST_A);
        let verified = verified("subject-b", DIGEST_A);

        assert!(matches!(
            validate_request_binding(&request, &verified),
            Err(CertificateIssuanceError::SubjectMismatch)
        ));
    }

    #[test]
    fn public_key_digest_mismatch_is_rejected_after_subject_match() {
        let request = request("subject", DIGEST_A);
        let verified = verified("subject", DIGEST_B);

        assert!(matches!(
            validate_request_binding(&request, &verified),
            Err(CertificateIssuanceError::PublicKeyDigestMismatch)
        ));
    }

    #[test]
    fn unavailable_signer_returns_without_touching_database() {
        let calls = Arc::new(AtomicUsize::new(0));
        let signer = CountingUnavailableSigner {
            calls: Arc::clone(&calls),
        };
        let request = request("subject", DIGEST_A);
        let verified = verified("subject", DIGEST_A);

        let error = prepare_certificate_issuance(&request, &verified, &signer)
            .expect_err("unavailable signer must fail closed");

        assert!(matches!(
            error,
            CertificateIssuanceError::SignerBoundary(SignerBoundaryError::Unavailable)
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    fn server_policy() -> CertificateRequestPolicy {
        CertificateRequestPolicy::for_profile(
            "example.test",
            "server-v1",
            ProfileType::Server,
            3_600,
        )
    }

    fn server_extensions() -> CsrRequestedExtensions {
        CsrRequestedExtensions {
            dns_names: vec!["api.example.test".to_owned()],
            eku: vec!["serverAuth".to_owned()],
            key_usage: vec!["digitalSignature".to_owned(), "keyEncipherment".to_owned()],
            basic_constraints: Some(VerifiedCsrBasicConstraints {
                is_ca: false,
                path_len_constraint: None,
            }),
            ..CsrRequestedExtensions::default()
        }
    }

    #[test]
    fn external_policy_rejects_csr_extension_mismatch_before_database() {
        let request = CertificateSignRequest::new(
            "example.test",
            "server-v1",
            "order-1",
            "subject",
            DIGEST_A,
        )
        .expect("test signer request must validate");
        let policy = server_policy();
        let mut extensions = server_extensions();
        extensions.eku = vec!["clientAuth".to_owned()];
        let not_before = Utc::now().naive_utc();
        let error = validate_external_request_policy(
            &request,
            &policy,
            &extensions,
            None,
            not_before,
            not_before + Duration::seconds(60),
        )
        .expect_err("profile policy must reject a client EKU for a server profile");
        assert!(matches!(
            error,
            CertificateIssuanceError::Policy(PolicyError::EkuMismatch)
        ));
    }

    #[test]
    fn external_policy_rejects_context_and_validity_mismatch_before_database() {
        let request = CertificateSignRequest::new(
            "example.test",
            "server-v1",
            "order-1",
            "subject",
            DIGEST_A,
        )
        .expect("test signer request must validate");
        let mut policy = server_policy();
        policy.profile_id = "other-profile".to_owned();
        let not_before = Utc::now().naive_utc();
        let error = validate_external_request_policy(
            &request,
            &policy,
            &server_extensions(),
            None,
            not_before,
            not_before + Duration::seconds(60),
        )
        .expect_err("policy profile must bind to the signer request");
        assert!(matches!(
            error,
            CertificateIssuanceError::PolicyContextMismatch("profile_id")
        ));

        policy.profile_id = request.profile_id().to_owned();
        let error = validate_external_request_policy(
            &request,
            &policy,
            &server_extensions(),
            None,
            not_before,
            not_before + Duration::seconds(3_601),
        )
        .expect_err("requested validity must remain within the profile limit");
        assert!(matches!(
            error,
            CertificateIssuanceError::Policy(PolicyError::ValidityExceedsMax)
        ));
    }

    #[test]
    fn signer_result_maps_to_metadata_record_fields() {
        let request = request("subject", DIGEST_A);
        let signer = SyntheticCertificateSigner::new("test-issuer")
            .expect("synthetic issuer namespace must validate");
        let signed = signer
            .expected_result(&request)
            .expect("synthetic result must be deterministic");
        assert_eq!(request.order_id(), "order-1");
        assert_eq!(request.subject(), "subject");
        assert_eq!(signed, signer.sign(&request).expect("signer must succeed"));
        assert_eq!(signed.certificate_sha256().len(), 64);
        assert!(signed
            .serial_number()
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit()));
    }

    #[tokio::test]
    async fn invalid_validity_is_rejected_before_signer_or_database() {
        let request = request("subject", DIGEST_A);
        let verified = verified("subject", DIGEST_A);
        let signer = SyntheticCertificateSigner::new("test-issuer")
            .expect("synthetic issuer namespace must validate");
        let not_before = Utc::now().naive_utc();

        let error = submit_synthetic_certificate_issuance(
            &unavailable_pool(),
            &request,
            &verified,
            &signer,
            not_before,
            not_before - Duration::seconds(1),
        )
        .await
        .expect_err("reversed validity must fail closed");
        assert!(matches!(error, CertificateIssuanceError::InvalidValidity));
    }
}
