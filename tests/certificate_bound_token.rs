use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use keylo::certificate_bound_token::{
    verify_x5t_s256, verify_x5t_s256_hex_digest, CertificateBoundTokenError, CertificateThumbprint,
};

#[test]
fn rfc8705_thumbprint_uses_sha256_and_unpadded_base64url() {
    let thumbprint = CertificateThumbprint::from_leaf_der(b"abc").unwrap();
    assert_eq!(
        thumbprint.as_str(),
        "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"
    );
    assert_eq!(
        CertificateThumbprint::parse(thumbprint.as_str()).unwrap(),
        thumbprint
    );
}

#[test]
fn parser_rejects_noncanonical_encoding_and_wrong_digest_length() {
    let thumbprint = CertificateThumbprint::from_leaf_der(b"abc").unwrap();
    assert_eq!(
        CertificateThumbprint::parse(&format!("{}=", thumbprint.as_str())).unwrap_err(),
        CertificateBoundTokenError::NonCanonicalEncoding
    );
    assert_eq!(
        CertificateThumbprint::parse("AB").unwrap_err(),
        CertificateBoundTokenError::InvalidEncoding
    );
    assert_eq!(
        CertificateThumbprint::parse(&URL_SAFE_NO_PAD.encode([0_u8; 31])).unwrap_err(),
        CertificateBoundTokenError::InvalidLength
    );
    assert_eq!(
        CertificateThumbprint::parse("not+base64").unwrap_err(),
        CertificateBoundTokenError::InvalidEncoding
    );
}

#[test]
fn matching_is_required_and_errors_do_not_include_certificate_material() {
    let expected = CertificateThumbprint::from_leaf_der(b"leaf-a").unwrap();
    assert!(verify_x5t_s256(b"leaf-a", expected.as_str()).is_ok());
    let mismatch = verify_x5t_s256(b"leaf-b", expected.as_str()).unwrap_err();
    assert_eq!(mismatch, CertificateBoundTokenError::ThumbprintMismatch);
    assert!(!mismatch.to_string().contains("leaf-a"));
    assert!(!mismatch.to_string().contains("leaf-b"));
}

#[test]
fn verified_transport_hex_digest_matches_the_thumbprint_without_rehashing_der() {
    let thumbprint = CertificateThumbprint::from_leaf_der(b"abc").unwrap();
    let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert!(thumbprint.matches_sha256_hex(digest).is_ok());
    assert!(verify_x5t_s256_hex_digest(digest, thumbprint.as_str()).is_ok());
}

#[test]
fn verified_transport_hex_digest_requires_canonical_lowercase_sha256() {
    let thumbprint = CertificateThumbprint::from_leaf_der(b"abc").unwrap();
    let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    for invalid in [
        digest.to_ascii_uppercase(),
        digest[..62].to_owned(),
        "z".repeat(64),
    ] {
        assert_eq!(
            thumbprint.matches_sha256_hex(&invalid).unwrap_err(),
            CertificateBoundTokenError::InvalidLeafDigest
        );
    }
    assert_eq!(
        thumbprint
            .matches_sha256_hex("ca7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
            .unwrap_err(),
        CertificateBoundTokenError::ThumbprintMismatch
    );
}
