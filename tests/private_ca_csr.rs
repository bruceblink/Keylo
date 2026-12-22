use keylo::private_ca_csr::{
    verify_csr, verify_csr_with_expected_public_key_sha256, CsrError, MAX_CSR_DER_LENGTH,
};

const CSR_DER: &[u8] = include_bytes!("fixtures/private_ca_csr.der");
const CSR_WITH_CHALLENGE_PASSWORD: &[u8] = include_bytes!("fixtures/private_ca_csr_challenge.der");
const PUBLIC_KEY_SHA256: &str = "a25800754398cfdc007d8575fdc1cf6e711e7796055440453285f6971ea18342";
const REQUEST_SHA256: &str = "e919213b38dd8f1125cd49ef3c5fa098c0d4ae45e6cecce6eb3a6b27184a1da1";

#[test]
fn valid_fixture_proves_possession_and_returns_metadata_only() {
    let verified = verify_csr(CSR_DER).expect("fixture CSR must verify");

    assert_eq!(verified.subject(), "CN=keylo-csr-fixture, O=Keylo Test");
    assert_eq!(verified.public_key_sha256(), PUBLIC_KEY_SHA256);
    assert_eq!(verified.request_sha256(), REQUEST_SHA256);
    assert_eq!(verified.subject.len(), verified.subject().len());
}

#[test]
fn expected_public_key_digest_is_bound_after_signature_verification() {
    let verified = verify_csr_with_expected_public_key_sha256(
        CSR_DER,
        &PUBLIC_KEY_SHA256.to_ascii_uppercase(),
    )
    .expect("matching digest must bind");

    assert_eq!(verified.public_key_sha256(), PUBLIC_KEY_SHA256);
    assert_eq!(
        verified.verify_expected_public_key_digest(PUBLIC_KEY_SHA256),
        Ok(())
    );
    assert_eq!(
        verified.verify_expected_public_key_sha256(&"00".repeat(32)),
        Err(CsrError::DigestMismatch)
    );
}

#[test]
fn tampered_signature_is_rejected() {
    let mut tampered = CSR_DER.to_vec();
    let last = tampered.last_mut().expect("fixture must not be empty");
    *last ^= 0x01;

    assert_eq!(verify_csr(&tampered), Err(CsrError::Signature));
}

#[test]
fn trailing_bytes_are_rejected_even_when_the_csr_is_valid() {
    let mut with_trailing_bytes = CSR_DER.to_vec();
    with_trailing_bytes.extend_from_slice(&[0xde, 0xad]);

    assert_eq!(
        verify_csr(&with_trailing_bytes),
        Err(CsrError::TrailingBytes)
    );
}

#[test]
fn empty_input_is_rejected() {
    assert_eq!(verify_csr(&[]), Err(CsrError::EmptyInput));
}

#[test]
fn malformed_digest_is_rejected_as_a_mismatch() {
    assert_eq!(
        verify_csr_with_expected_public_key_sha256(CSR_DER, "not-a-digest"),
        Err(CsrError::DigestMismatch)
    );
}

#[test]
fn oversized_input_is_rejected_before_der_parsing() {
    let oversized = vec![0_u8; MAX_CSR_DER_LENGTH + 1];
    assert_eq!(verify_csr(&oversized), Err(CsrError::InputTooLarge));
}

#[test]
fn only_pkcs10_v1_is_accepted() {
    let mut version_two = CSR_DER.to_vec();
    assert_eq!(
        version_two[10], 0,
        "fixture version offset must stay explicit"
    );
    version_two[10] = 1;

    assert_eq!(verify_csr(&version_two), Err(CsrError::UnsupportedVersion));
}

#[test]
fn challenge_password_attribute_is_not_an_authorization_input() {
    assert_eq!(
        verify_csr(CSR_WITH_CHALLENGE_PASSWORD),
        Err(CsrError::InvalidAttributes)
    );
}

#[test]
fn sha1_signature_algorithm_is_not_accepted() {
    let mut sha1_csr = CSR_DER.to_vec();
    let sha256_with_rsa_oid = [
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
    ];
    let oid_offset = sha1_csr
        .windows(sha256_with_rsa_oid.len())
        .position(|window| window == sha256_with_rsa_oid)
        .expect("fixture must contain sha256WithRSAEncryption OID");
    sha1_csr[oid_offset + sha256_with_rsa_oid.len() - 1] = 0x05;

    assert_eq!(verify_csr(&sha1_csr), Err(CsrError::UnsupportedAlgorithm));
}
