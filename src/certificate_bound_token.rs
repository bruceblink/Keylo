//! Strict certificate thumbprints for RFC 8705 certificate-bound tokens.
//!
//! This module provides only the `x5t#S256` calculation and comparison
//! primitive. It does not issue tokens, validate JWT claims, perform mTLS, or
//! grant authorization. Callers must obtain the leaf DER from an already
//! authenticated TLS connection and perform the remaining token and policy
//! checks separately.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use sha2::{Digest, Sha256};
use std::{fmt, str::FromStr};

/// The JOSE confirmation member used by RFC 8705 for a SHA-256 certificate
/// thumbprint.
pub const X5T_S256_MEMBER: &str = "x5t#S256";

/// A canonical, base64url-without-padding SHA-256 certificate thumbprint.
///
/// The value identifies the exact leaf DER bytes supplied by the caller. It
/// is a binding check input, not an authorization capability or a Principal.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct CertificateThumbprint {
    encoded: String,
    digest: [u8; 32],
}

impl CertificateThumbprint {
    /// Compute the `x5t#S256` value for one complete leaf DER byte sequence.
    ///
    /// DER parsing and TLS verification remain the caller's responsibility.
    /// Empty input is rejected so an absent certificate cannot be represented
    /// as a valid bound-token thumbprint.
    pub fn from_leaf_der(leaf_der: &[u8]) -> Result<Self, CertificateBoundTokenError> {
        if leaf_der.is_empty() {
            return Err(CertificateBoundTokenError::EmptyLeafDer);
        }
        let digest = Sha256::digest(leaf_der);
        let mut bytes = [0_u8; 32];
        bytes.copy_from_slice(&digest);
        Ok(Self::from_digest(bytes))
    }

    /// Build one thumbprint from the lowercase hexadecimal SHA-256 digest
    /// recorded by an already verified TLS transport context.
    pub fn from_sha256_hex(value: &str) -> Result<Self, CertificateBoundTokenError> {
        Ok(Self::from_digest(decode_sha256_hex(value)?))
    }

    /// Parse a canonical `x5t#S256` value from a token confirmation object.
    pub fn parse(value: &str) -> Result<Self, CertificateBoundTokenError> {
        if value.contains('=') {
            return Err(CertificateBoundTokenError::NonCanonicalEncoding);
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(value.as_bytes())
            .map_err(|_| CertificateBoundTokenError::InvalidEncoding)?;
        if decoded.len() != 32 {
            return Err(CertificateBoundTokenError::InvalidLength);
        }
        let canonical = URL_SAFE_NO_PAD.encode(&decoded);
        if canonical != value {
            return Err(CertificateBoundTokenError::NonCanonicalEncoding);
        }
        let mut digest = [0_u8; 32];
        digest.copy_from_slice(&decoded);
        Ok(Self {
            encoded: canonical,
            digest,
        })
    }

    /// Return the canonical base64url-without-padding representation.
    pub fn as_str(&self) -> &str {
        &self.encoded
    }

    /// Compare this binding to the leaf DER from an authenticated TLS peer.
    ///
    /// A mismatch reports a stable error without including certificate bytes
    /// or the expected/actual thumbprint in the error text.
    pub fn matches_leaf_der(&self, leaf_der: &[u8]) -> Result<(), CertificateBoundTokenError> {
        let actual = Self::from_leaf_der(leaf_der)?;
        if digests_match(&self.digest, &actual.digest) {
            Ok(())
        } else {
            Err(CertificateBoundTokenError::ThumbprintMismatch)
        }
    }

    /// Compare this binding to the lowercase hexadecimal SHA-256 digest
    /// recorded by already verified transport evidence.
    ///
    /// The digest must contain exactly 64 lowercase hexadecimal characters.
    /// This method does not parse a certificate or establish TLS trust.
    pub fn matches_sha256_hex(&self, leaf_digest: &str) -> Result<(), CertificateBoundTokenError> {
        let actual = decode_sha256_hex(leaf_digest)?;
        if digests_match(&self.digest, &actual) {
            Ok(())
        } else {
            Err(CertificateBoundTokenError::ThumbprintMismatch)
        }
    }

    fn from_digest(digest: [u8; 32]) -> Self {
        Self {
            encoded: URL_SAFE_NO_PAD.encode(digest),
            digest,
        }
    }
}

impl AsRef<str> for CertificateThumbprint {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl FromStr for CertificateThumbprint {
    type Err = CertificateBoundTokenError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

/// Compute and compare a token's `x5t#S256` value against leaf DER bytes.
pub fn verify_x5t_s256(leaf_der: &[u8], expected: &str) -> Result<(), CertificateBoundTokenError> {
    CertificateThumbprint::parse(expected)?.matches_leaf_der(leaf_der)
}

/// Compare a token `x5t#S256` value with a verified leaf SHA-256 hex digest.
///
/// The caller must obtain `leaf_digest` from an authenticated transport
/// context. This helper does not grant authorization or validate the context.
pub fn verify_x5t_s256_hex_digest(
    leaf_digest: &str,
    expected: &str,
) -> Result<(), CertificateBoundTokenError> {
    CertificateThumbprint::parse(expected)?.matches_sha256_hex(leaf_digest)
}

/// Errors returned by the certificate binding primitive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertificateBoundTokenError {
    EmptyLeafDer,
    InvalidEncoding,
    NonCanonicalEncoding,
    InvalidLength,
    InvalidLeafDigest,
    ThumbprintMismatch,
}

impl fmt::Display for CertificateBoundTokenError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::EmptyLeafDer => "certificate_bound_token_leaf_der_empty",
            Self::InvalidEncoding => "certificate_bound_token_thumbprint_encoding_invalid",
            Self::NonCanonicalEncoding => "certificate_bound_token_thumbprint_noncanonical",
            Self::InvalidLength => "certificate_bound_token_thumbprint_length_invalid",
            Self::InvalidLeafDigest => "certificate_bound_token_leaf_digest_invalid",
            Self::ThumbprintMismatch => "certificate_bound_token_thumbprint_mismatch",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for CertificateBoundTokenError {}

fn decode_sha256_hex(value: &str) -> Result<[u8; 32], CertificateBoundTokenError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(CertificateBoundTokenError::InvalidLeafDigest);
    }

    let bytes = value.as_bytes();
    let mut digest = [0_u8; 32];
    let (pairs, remainder) = bytes.as_chunks::<2>();
    debug_assert!(remainder.is_empty());
    for (index, pair) in pairs.iter().enumerate() {
        digest[index] = (hex_nibble(pair[0]) << 4) | hex_nibble(pair[1]);
    }
    Ok(digest)
}

fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => unreachable!("decode_sha256_hex validates every character"),
    }
}

fn digests_match(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut difference = 0_u8;
    for (left_byte, right_byte) in left.iter().zip(right) {
        difference |= left_byte ^ right_byte;
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_rfc8705_style_sha256_thumbprint() {
        let thumbprint = CertificateThumbprint::from_leaf_der(b"abc").unwrap();
        assert_eq!(
            thumbprint.as_str(),
            "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"
        );
        assert_eq!(thumbprint, thumbprint.as_str().parse().unwrap());
    }

    #[test]
    fn rejects_empty_noncanonical_and_wrong_length_values() {
        assert_eq!(
            CertificateThumbprint::from_leaf_der(&[]).unwrap_err(),
            CertificateBoundTokenError::EmptyLeafDer
        );
        assert_eq!(
            CertificateThumbprint::parse("=").unwrap_err(),
            CertificateBoundTokenError::NonCanonicalEncoding
        );
        assert_eq!(
            CertificateThumbprint::parse(&format!("{}=", "a".repeat(43))).unwrap_err(),
            CertificateBoundTokenError::NonCanonicalEncoding
        );
        assert_eq!(
            CertificateThumbprint::parse("YQ").unwrap_err(),
            CertificateBoundTokenError::InvalidLength
        );
    }

    #[test]
    fn verifies_matching_and_mismatching_leaf_der_without_disclosing_values() {
        let expected = CertificateThumbprint::from_leaf_der(b"leaf-a").unwrap();
        assert!(expected.matches_leaf_der(b"leaf-a").is_ok());
        let error = expected.matches_leaf_der(b"leaf-b").unwrap_err();
        assert_eq!(error, CertificateBoundTokenError::ThumbprintMismatch);
        assert_eq!(
            error.to_string(),
            "certificate_bound_token_thumbprint_mismatch"
        );
        assert!(verify_x5t_s256(b"leaf-a", expected.as_str()).is_ok());
        assert_eq!(
            verify_x5t_s256(b"leaf-b", expected.as_str()).unwrap_err(),
            CertificateBoundTokenError::ThumbprintMismatch
        );
    }
}
