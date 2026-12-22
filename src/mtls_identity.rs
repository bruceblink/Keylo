//! Strict URI SAN parsing for already verified mTLS leaf certificates.
//!
//! This module only extracts a transport-independent candidate from a leaf
//! certificate that was already accepted by `WebPkiClientVerifier`. It does
//! not verify signatures, consult a trust store, map a workload to a Principal,
//! or grant any business permission.

use std::fmt;

use url::Url;
use x509_parser::{
    extensions::GeneralName,
    prelude::{FromDer, X509Certificate},
};

/// A normalized SPIFFE URI SAN candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpiffeUriSanCandidate {
    raw_uri: String,
    trust_domain: String,
    workload_path: String,
}

impl SpiffeUriSanCandidate {
    /// Return the URI exactly as it appeared in the certificate SAN.
    pub fn raw_uri(&self) -> &str {
        &self.raw_uri
    }

    /// Return the URI authority used as the candidate TrustDomain.
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    /// Return the URI path used as the candidate workload identity.
    pub fn workload_path(&self) -> &str {
        &self.workload_path
    }

    /// Return the canonical URI used for persisted certificate bindings.
    ///
    /// `raw_uri` remains available as evidence from the certificate. Callers
    /// that persist a binding must use this normalized form.
    pub fn canonical_uri(&self) -> String {
        format!("spiffe://{}{}", self.trust_domain, self.workload_path)
    }
}

/// Errors returned when a certificate cannot provide one strict SPIFFE URI SAN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UriSanCandidateError {
    /// The leaf DER could not be parsed as one complete X.509 certificate.
    InvalidCertificate,
    /// The certificate does not contain a subject alternative name extension.
    MissingSubjectAlternativeName,
    /// The subject alternative name extension is empty.
    EmptySubjectAlternativeName,
    /// A SAN entry is not a URI. Strict workload certificates contain only one URI SAN.
    NonUriSubjectAlternativeName,
    /// More than one URI SAN was supplied.
    MultipleUriSans,
    /// The same URI SAN was supplied more than once.
    DuplicateUriSan,
    /// The URI is not a valid UTF-8 URI value.
    InvalidUri,
    /// The URI is not a SPIFFE URI.
    InvalidScheme,
    /// The URI has no non-empty TrustDomain authority.
    MissingTrustDomain,
    /// The URI has a query, fragment, userinfo, or port component.
    ForbiddenUriComponent,
    /// The URI has no non-empty workload path.
    MissingWorkloadPath,
}

impl fmt::Display for UriSanCandidateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidCertificate => "invalid X.509 leaf certificate",
            Self::MissingSubjectAlternativeName => "subject alternative name is missing",
            Self::EmptySubjectAlternativeName => "subject alternative name is empty",
            Self::NonUriSubjectAlternativeName => "subject alternative name is not a URI",
            Self::MultipleUriSans => "multiple URI subject alternative names are not allowed",
            Self::DuplicateUriSan => "duplicate URI subject alternative name",
            Self::InvalidUri => "URI subject alternative name is invalid",
            Self::InvalidScheme => "URI subject alternative name must use the spiffe scheme",
            Self::MissingTrustDomain => "SPIFFE URI has no TrustDomain",
            Self::ForbiddenUriComponent => {
                "SPIFFE URI contains a query, fragment, userinfo, or port"
            }
            Self::MissingWorkloadPath => "SPIFFE URI has no workload path",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for UriSanCandidateError {}

/// Parse one already verified X.509 leaf certificate into a strict URI SAN candidate.
pub fn parse_leaf_uri_san(leaf_der: &[u8]) -> Result<SpiffeUriSanCandidate, UriSanCandidateError> {
    let (remaining, certificate) = X509Certificate::from_der(leaf_der)
        .map_err(|_| UriSanCandidateError::InvalidCertificate)?;
    if !remaining.is_empty() {
        return Err(UriSanCandidateError::InvalidCertificate);
    }

    let san = certificate
        .subject_alternative_name()
        .map_err(|_| UriSanCandidateError::InvalidCertificate)?
        .ok_or(UriSanCandidateError::MissingSubjectAlternativeName)?;
    let names = &san.value.general_names;
    if names.is_empty() {
        return Err(UriSanCandidateError::EmptySubjectAlternativeName);
    }

    let mut uri = None;
    for name in names {
        let GeneralName::URI(value) = name else {
            return Err(UriSanCandidateError::NonUriSubjectAlternativeName);
        };
        if let Some(previous) = uri {
            if previous == *value {
                return Err(UriSanCandidateError::DuplicateUriSan);
            }
            return Err(UriSanCandidateError::MultipleUriSans);
        }
        uri = Some(*value);
    }

    parse_spiffe_uri(uri.ok_or(UriSanCandidateError::InvalidUri)?)
}

/// Parse one URI SAN string into a strict SPIFFE candidate.
pub fn parse_spiffe_uri(raw_uri: &str) -> Result<SpiffeUriSanCandidate, UriSanCandidateError> {
    let url = Url::parse(raw_uri).map_err(|_| UriSanCandidateError::InvalidUri)?;
    if url.scheme() != "spiffe" {
        return Err(UriSanCandidateError::InvalidScheme);
    }
    if url.username() != "" || url.password().is_some() || url.port().is_some() {
        return Err(UriSanCandidateError::ForbiddenUriComponent);
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(UriSanCandidateError::ForbiddenUriComponent);
    }

    let trust_domain = url
        .host_str()
        .filter(|value| !value.is_empty())
        .ok_or(UriSanCandidateError::MissingTrustDomain)?;
    if !trust_domain.is_ascii() {
        return Err(UriSanCandidateError::MissingTrustDomain);
    }
    let workload_path = url.path();
    if workload_path.is_empty() || workload_path == "/" {
        return Err(UriSanCandidateError::MissingWorkloadPath);
    }

    Ok(SpiffeUriSanCandidate {
        raw_uri: raw_uri.to_owned(),
        trust_domain: trust_domain.to_ascii_lowercase(),
        workload_path: workload_path.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_strict_spiffe_uri_components() {
        let candidate = parse_spiffe_uri("spiffe://EXAMPLE.TEST/workload/api")
            .expect("valid SPIFFE URI must parse");
        assert_eq!(candidate.raw_uri(), "spiffe://EXAMPLE.TEST/workload/api");
        assert_eq!(candidate.trust_domain(), "example.test");
        assert_eq!(candidate.workload_path(), "/workload/api");
    }

    #[test]
    fn rejects_forbidden_spiffe_uri_components() {
        for raw_uri in [
            "spiffe://example.test/workload?query=1",
            "spiffe://example.test/workload#fragment",
            "spiffe://user@example.test/workload",
            "spiffe://example.test:443/workload",
        ] {
            assert!(matches!(
                parse_spiffe_uri(raw_uri),
                Err(UriSanCandidateError::ForbiddenUriComponent)
            ));
        }
    }

    #[test]
    fn rejects_missing_spiffe_uri_components() {
        assert!(matches!(
            parse_spiffe_uri("spiffe:///workload"),
            Err(UriSanCandidateError::MissingTrustDomain)
        ));
        assert!(matches!(
            parse_spiffe_uri("spiffe://example.test/"),
            Err(UriSanCandidateError::MissingWorkloadPath)
        ));
        assert!(matches!(
            parse_spiffe_uri("https://example.test/workload"),
            Err(UriSanCandidateError::InvalidScheme)
        ));
    }
}
