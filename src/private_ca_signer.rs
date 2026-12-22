//! Restricted signing boundary for the T4.1 private CA control plane.
//!
//! This module defines the data contract only. It does not contain private
//! keys, parse PEM, call an HSM, or implement certificate issuance. Production
//! signers must live behind a separate process or an explicitly reviewed
//! external provider.

use std::{error::Error, fmt};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertificateSignRequest {
    trust_domain: String,
    profile_id: String,
    order_id: String,
    subject: String,
    public_key_sha256: String,
}

impl CertificateSignRequest {
    pub fn new(
        trust_domain: &str,
        profile_id: &str,
        order_id: &str,
        subject: &str,
        public_key_sha256: &str,
    ) -> Result<Self, SignerBoundaryError> {
        let trust_domain = required(trust_domain, "trust_domain", 253)?;
        let profile_id = required(profile_id, "profile_id", 255)?;
        let order_id = required(order_id, "order_id", 255)?;
        let subject = required(subject, "subject", 512)?;
        let public_key_sha256 = normalize_digest(public_key_sha256)?;
        Ok(Self {
            trust_domain,
            profile_id,
            order_id,
            subject,
            public_key_sha256,
        })
    }

    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    pub fn order_id(&self) -> &str {
        &self.order_id
    }

    pub fn subject(&self) -> &str {
        &self.subject
    }

    pub fn public_key_sha256(&self) -> &str {
        &self.public_key_sha256
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertificateSignResult {
    serial_number: String,
    certificate_sha256: String,
}

impl CertificateSignResult {
    pub fn new(serial_number: &str, certificate_sha256: &str) -> Result<Self, SignerBoundaryError> {
        Ok(Self {
            serial_number: required(serial_number, "serial_number", 255)?,
            certificate_sha256: normalize_digest(certificate_sha256)?,
        })
    }

    pub fn serial_number(&self) -> &str {
        &self.serial_number
    }

    pub fn certificate_sha256(&self) -> &str {
        &self.certificate_sha256
    }
}

/// A narrow interface for a signer owned by a separately reviewed boundary.
pub trait RestrictedCertificateSigner: Send + Sync {
    fn sign(
        &self,
        request: &CertificateSignRequest,
    ) -> Result<CertificateSignResult, SignerBoundaryError>;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SignerBoundaryError {
    InvalidField(&'static str),
    InvalidDigest,
    Unavailable,
    Rejected(&'static str),
}

impl fmt::Display for SignerBoundaryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidField(field) => {
                write!(formatter, "private_ca_signer_field_invalid:{field}")
            }
            Self::InvalidDigest => formatter.write_str("private_ca_signer_digest_invalid"),
            Self::Unavailable => formatter.write_str("private_ca_signer_unavailable"),
            Self::Rejected(reason) => write!(formatter, "private_ca_signer_rejected:{reason}"),
        }
    }
}

impl Error for SignerBoundaryError {}

fn required(
    value: &str,
    field: &'static str,
    max_len: usize,
) -> Result<String, SignerBoundaryError> {
    let value = value.trim();
    if value.is_empty() || value.len() > max_len {
        return Err(SignerBoundaryError::InvalidField(field));
    }
    Ok(value.to_owned())
}

fn normalize_digest(value: &str) -> Result<String, SignerBoundaryError> {
    let value = required(value, "digest", 64)?.to_ascii_lowercase();
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(SignerBoundaryError::InvalidDigest);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct RejectingSigner;

    impl RestrictedCertificateSigner for RejectingSigner {
        fn sign(
            &self,
            _request: &CertificateSignRequest,
        ) -> Result<CertificateSignResult, SignerBoundaryError> {
            Err(SignerBoundaryError::Unavailable)
        }
    }

    #[test]
    fn sign_request_is_strict_and_contains_no_key_material() {
        let request = CertificateSignRequest::new(
            "example.test",
            "profile-1",
            "order-1",
            "spiffe://example.test/workload/a",
            &"ab".repeat(32),
        )
        .expect("request must validate");
        assert_eq!(request.trust_domain(), "example.test");
        assert!(request.subject().contains("spiffe://"));
        assert!(
            CertificateSignRequest::new("", "profile", "order", "subject", &"ab".repeat(32))
                .is_err()
        );
    }

    #[test]
    fn signer_boundary_propagates_unavailable_without_fallback() {
        let request = CertificateSignRequest::new(
            "example.test",
            "profile-1",
            "order-1",
            "subject",
            &"cd".repeat(32),
        )
        .expect("request must validate");
        assert_eq!(
            RejectingSigner.sign(&request),
            Err(SignerBoundaryError::Unavailable)
        );
    }
}
