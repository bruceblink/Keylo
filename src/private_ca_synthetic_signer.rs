//! Deterministic metadata-only signer for the T4.2 test boundary.
//!
//! [`SyntheticCertificateSigner`] deliberately produces only the two metadata
//! values accepted by [`CertificateSignResult`]. It does not create a
//! certificate, encode PEM or DER, read or retain a private key, or contact a
//! KMS/HSM. A caller must construct the request through the policy boundary
//! before passing it here; this module only provides a stable test result for
//! that already verified request.

use sha2::{Digest, Sha256};

use crate::private_acme_signer::{AcmeFinalizeSignerRequest, RestrictedAcmeFinalizeSigner};
use crate::private_ca_signer::{
    CertificateSignRequest, CertificateSignResult, RestrictedCertificateSigner, SignerBoundaryError,
};

/// Maximum UTF-8 byte length accepted for an issuer namespace.
pub const MAX_ISSUER_NAMESPACE_LENGTH: usize = 255;

const SERIAL_DOMAIN: &[u8] = b"keylo.private-ca.synthetic.serial.v1";
const CERTIFICATE_DOMAIN: &[u8] = b"keylo.private-ca.synthetic.certificate.v1";

/// A deterministic signer that returns test metadata without issuing a
/// certificate or accessing key material.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyntheticCertificateSigner {
    issuer_namespace: String,
}

impl SyntheticCertificateSigner {
    /// Build a signer isolated to one issuer namespace.
    ///
    /// The namespace is part of every derived value. Empty, trimmed, control
    /// character, and overlong values are rejected before a signer can be
    /// used.
    pub fn new(issuer_namespace: impl Into<String>) -> Result<Self, SignerBoundaryError> {
        let issuer_namespace = issuer_namespace.into();
        validate_namespace(&issuer_namespace)?;
        Ok(Self { issuer_namespace })
    }

    pub fn issuer_namespace(&self) -> &str {
        &self.issuer_namespace
    }

    /// Derive the deterministic metadata that this test signer expects for a
    /// request. This is exposed so the issuance boundary can compare the
    /// signer result with an independently named expected-result operation
    /// before recording metadata as issued.
    pub fn expected_result(
        &self,
        request: &CertificateSignRequest,
    ) -> Result<CertificateSignResult, SignerBoundaryError> {
        validate_request(request)?;

        let serial_number = derive_hex(SERIAL_DOMAIN, &self.issuer_namespace, request);
        let certificate_sha256 = derive_hex(CERTIFICATE_DOMAIN, &self.issuer_namespace, request);
        CertificateSignResult::new(&serial_number, &certificate_sha256)
    }
}

impl RestrictedCertificateSigner for SyntheticCertificateSigner {
    fn sign(
        &self,
        request: &CertificateSignRequest,
    ) -> Result<CertificateSignResult, SignerBoundaryError> {
        self.expected_result(request)
    }
}

impl RestrictedAcmeFinalizeSigner for SyntheticCertificateSigner {
    fn sign_acme_finalize(
        &self,
        request: &AcmeFinalizeSignerRequest,
    ) -> Result<CertificateSignResult, SignerBoundaryError> {
        let mut serial_number = derive_acme_hex(
            b"keylo.private-acme.synthetic.serial.v1",
            &self.issuer_namespace,
            request,
        );
        serial_number.truncate(40);
        let certificate_sha256 = derive_acme_hex(
            b"keylo.private-acme.synthetic.certificate.v1",
            &self.issuer_namespace,
            request,
        );
        CertificateSignResult::new(&serial_number, &certificate_sha256)
    }
}

fn validate_namespace(value: &str) -> Result<(), SignerBoundaryError> {
    if value.trim() != value
        || value.is_empty()
        || value.len() > MAX_ISSUER_NAMESPACE_LENGTH
        || value.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(SignerBoundaryError::InvalidField("issuer_namespace"));
    }
    Ok(())
}

fn validate_request(request: &CertificateSignRequest) -> Result<(), SignerBoundaryError> {
    for (field, value, max_len) in [
        ("trust_domain", request.trust_domain(), 253),
        ("profile_id", request.profile_id(), 255),
        ("order_id", request.order_id(), 255),
        ("subject", request.subject(), 512),
    ] {
        if value.trim() != value
            || value.is_empty()
            || value.len() > max_len
            || value.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(SignerBoundaryError::InvalidField(field));
        }
    }

    let digest = request.public_key_sha256();
    if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(SignerBoundaryError::InvalidDigest);
    }
    Ok(())
}

fn derive_hex(domain: &[u8], issuer_namespace: &str, request: &CertificateSignRequest) -> String {
    let fields = [
        domain,
        issuer_namespace.as_bytes(),
        request.trust_domain().as_bytes(),
        request.profile_id().as_bytes(),
        request.order_id().as_bytes(),
        request.subject().as_bytes(),
        request.public_key_sha256().as_bytes(),
    ];
    let mut hasher = Sha256::new();
    for field in fields {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field);
    }
    hex::encode(hasher.finalize())
}

fn derive_acme_hex(
    domain: &[u8],
    issuer_namespace: &str,
    request: &AcmeFinalizeSignerRequest,
) -> String {
    let profile_version = request.profile_version().to_be_bytes();
    let dns_critical = [u8::from(request.dns_san_critical())];
    let mut hasher = Sha256::new();
    for field in [
        domain,
        issuer_namespace.as_bytes(),
        request.admission_id().as_bytes(),
        request.trust_domain_id().as_bytes(),
        request.account_id().as_bytes(),
        request.order_id().as_bytes(),
        request.profile_id().as_bytes(),
        profile_version.as_slice(),
        request.issuer_provider_id().as_bytes(),
        request.request_sha256().as_bytes(),
        request.public_key_sha256().as_bytes(),
        request.subject().as_bytes(),
        &dns_critical,
    ] {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field);
    }
    for name in request.names() {
        for field in [name.dns_name().as_bytes(), name.grant_id().as_bytes()] {
            hasher.update((field.len() as u64).to_be_bytes());
            hasher.update(field);
        }
    }
    for value in request
        .effective_eku()
        .iter()
        .chain(request.effective_key_usage())
    {
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value.as_bytes());
    }
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn request() -> CertificateSignRequest {
        CertificateSignRequest::new(
            "example.test",
            "machine-v1",
            "order-1",
            "spiffe://example.test/workload/a",
            DIGEST,
        )
        .expect("test request must validate")
    }

    #[test]
    fn namespace_is_required_and_bounded() {
        assert!(matches!(
            SyntheticCertificateSigner::new(""),
            Err(SignerBoundaryError::InvalidField("issuer_namespace"))
        ));
        assert!(matches!(
            SyntheticCertificateSigner::new(" "),
            Err(SignerBoundaryError::InvalidField("issuer_namespace"))
        ));
        assert!(matches!(
            SyntheticCertificateSigner::new("a\nnamespace"),
            Err(SignerBoundaryError::InvalidField("issuer_namespace"))
        ));
        assert!(matches!(
            SyntheticCertificateSigner::new("a".repeat(MAX_ISSUER_NAMESPACE_LENGTH + 1)),
            Err(SignerBoundaryError::InvalidField("issuer_namespace"))
        ));
    }

    #[test]
    fn derived_values_are_hex_metadata() {
        let signer = SyntheticCertificateSigner::new("test-issuer").expect("namespace validates");
        let result = signer.sign(&request()).expect("request signs");
        assert_eq!(result.serial_number().len(), 64);
        assert_eq!(result.certificate_sha256().len(), 64);
        assert!(result
            .serial_number()
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit()));
        assert!(result
            .certificate_sha256()
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit()));
    }
}
