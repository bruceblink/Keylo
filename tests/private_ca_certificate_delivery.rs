use keylo::private_ca_certificate_delivery::{
    verify_certificate_delivery_at, CertificateDeliveryError,
};
use keylo::private_ca_chain::CertificateChainError;
use x509_parser::prelude::ASN1Time;

const ROOT_DER: &[u8] = include_bytes!("fixtures/root.der");
const INTERMEDIATE_DER: &[u8] = include_bytes!("fixtures/intermediate.der");
const LEAF_DER: &[u8] = include_bytes!("fixtures/leaf.der");
const LEAF_SHA256: &str = "3bda48d7f2e1d423b97ab3df832dacc3a5f495a3d1ca6a81f9edcce878f8576c";
const ROOT_SHA256: &str = "7e9980e09127fd90a3109f0892d6d76207e57b892f991009ec95e4a350315b1c";

fn validation_time() -> ASN1Time {
    ASN1Time::from_timestamp(1_797_984_000).expect("fixture validation time is representable")
}

fn valid_chain() -> [&'static [u8]; 3] {
    [ROOT_DER, INTERMEDIATE_DER, LEAF_DER]
}

#[test]
fn delivery_binding_returns_only_verified_chain_metadata() {
    let verified = verify_certificate_delivery_at(&valid_chain(), LEAF_SHA256, validation_time())
        .expect("valid chain and issued digest must bind");

    assert_eq!(verified.length(), 3);
    assert_eq!(verified.root_sha256(), ROOT_SHA256);
    assert_eq!(verified.leaf_sha256(), LEAF_SHA256);
}

#[test]
fn delivery_binding_normalizes_hex_case_but_rejects_malformed_digest() {
    let uppercase = LEAF_SHA256.to_ascii_uppercase();
    let verified = verify_certificate_delivery_at(&valid_chain(), &uppercase, validation_time())
        .expect("canonical digest comparison may accept hex case");
    assert_eq!(verified.leaf_sha256(), LEAF_SHA256);

    assert_eq!(
        verify_certificate_delivery_at(&valid_chain(), "not-a-digest", validation_time()),
        Err(CertificateDeliveryError::InvalidExpectedLeafDigest)
    );
}

#[test]
fn delivery_binding_rejects_leaf_digest_mismatch() {
    let wrong_digest = "00".repeat(32);
    assert_eq!(
        verify_certificate_delivery_at(&valid_chain(), &wrong_digest, validation_time()),
        Err(CertificateDeliveryError::LeafDigestMismatch)
    );
}

#[test]
fn delivery_binding_preserves_chain_fail_closed_errors() {
    let mut tampered_leaf = LEAF_DER.to_vec();
    *tampered_leaf.last_mut().expect("leaf fixture is non-empty") ^= 1;
    let chain = [ROOT_DER, INTERMEDIATE_DER, tampered_leaf.as_slice()];

    assert_eq!(
        verify_certificate_delivery_at(&chain, LEAF_SHA256, validation_time()),
        Err(CertificateDeliveryError::Chain(
            CertificateChainError::Signature
        ))
    );
}
