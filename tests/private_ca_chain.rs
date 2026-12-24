use keylo::private_ca_chain::{
    verify_certificate_chain_at, CertificateChainError, MAX_CERTIFICATE_CHAIN_LENGTH,
    MAX_CERTIFICATE_DER_LENGTH, MAX_CHAIN_DER_LENGTH,
};
use x509_parser::prelude::ASN1Time;

const ROOT_DER: &[u8] = include_bytes!("fixtures/root.der");
const INTERMEDIATE_DER: &[u8] = include_bytes!("fixtures/intermediate.der");
const INTERMEDIATE_ALT_DER: &[u8] = include_bytes!("fixtures/intermediate-alt.der");
const INTERMEDIATE_NON_CA_DER: &[u8] = include_bytes!("fixtures/intermediate-noca.der");
const INTERMEDIATE_NO_KEY_CERT_SIGN_DER: &[u8] =
    include_bytes!("fixtures/intermediate-nokeyusage.der");
const LEAF_DER: &[u8] = include_bytes!("fixtures/leaf.der");
const LEAF_CA_DER: &[u8] = include_bytes!("fixtures/leaf-ca.der");
const LEAF_LONG_DER: &[u8] = include_bytes!("fixtures/leaf-long.der");
const LEAF_MISSING_BASIC_CONSTRAINTS_DER: &[u8] = include_bytes!("fixtures/leaf-missing-bc.der");
const LEAF_NON_CA_ISSUER_DER: &[u8] = include_bytes!("fixtures/leaf-noca.der");
const LEAF_NO_KEY_CERT_SIGN_DER: &[u8] = include_bytes!("fixtures/leaf-nokeyusage.der");
const LEAF_UNKNOWN_CRITICAL_EXTENSION_DER: &[u8] = include_bytes!("fixtures/leaf-unknown.der");

const ROOT_SHA256: &str = "7e9980e09127fd90a3109f0892d6d76207e57b892f991009ec95e4a350315b1c";
const LEAF_SHA256: &str = "3bda48d7f2e1d423b97ab3df832dacc3a5f495a3d1ca6a81f9edcce878f8576c";

fn validation_time() -> ASN1Time {
    ASN1Time::from_timestamp(1_797_984_000).expect("fixture validation time is representable")
}

fn valid_chain() -> [&'static [u8]; 3] {
    [ROOT_DER, INTERMEDIATE_DER, LEAF_DER]
}

#[test]
fn valid_chain_returns_only_length_and_root_leaf_digests() {
    let verified = verify_certificate_chain_at(&valid_chain(), validation_time())
        .expect("OpenSSL chain fixture must verify");

    assert_eq!(verified.length(), 3);
    assert_eq!(verified.root_sha256(), ROOT_SHA256);
    assert_eq!(verified.leaf_sha256(), LEAF_SHA256);
}

#[test]
fn verifier_clock_skew_at_leaf_validity_boundaries() {
    // The leaf is the narrowest validity interval in this signed chain.
    let (_, leaf) = x509_parser::parse_x509_certificate(LEAF_DER).unwrap();
    let start = leaf.validity.not_before.timestamp();
    let end = leaf.validity.not_after.timestamp();
    let chain = valid_chain();
    for timestamp in [start, start + 60, end - 60, end] {
        assert!(
            verify_certificate_chain_at(&chain, ASN1Time::from_timestamp(timestamp).unwrap())
                .is_ok()
        );
    }
    for (timestamp, error) in [
        (start - 60, CertificateChainError::NotYetValid),
        (start - 1, CertificateChainError::NotYetValid),
        (end + 1, CertificateChainError::Expired),
        (end + 60, CertificateChainError::Expired),
    ] {
        assert_eq!(
            verify_certificate_chain_at(&chain, ASN1Time::from_timestamp(timestamp).unwrap()),
            Err(error)
        );
    }
}

#[test]
fn wrong_order_is_rejected() {
    let chain = [LEAF_DER, INTERMEDIATE_DER, ROOT_DER];
    assert_eq!(
        verify_certificate_chain_at(&chain, validation_time()),
        Err(CertificateChainError::RootNotCa)
    );
}

#[test]
fn root_and_child_signature_failures_are_rejected() {
    let mut tampered_leaf = LEAF_DER.to_vec();
    *tampered_leaf.last_mut().expect("leaf fixture is non-empty") ^= 1;
    let chain = [ROOT_DER, INTERMEDIATE_DER, tampered_leaf.as_slice()];
    assert_eq!(
        verify_certificate_chain_at(&chain, validation_time()),
        Err(CertificateChainError::Signature)
    );

    let mut tampered_intermediate = INTERMEDIATE_DER.to_vec();
    *tampered_intermediate
        .last_mut()
        .expect("intermediate fixture is non-empty") ^= 1;
    let chain = [ROOT_DER, tampered_intermediate.as_slice(), LEAF_DER];
    assert_eq!(
        verify_certificate_chain_at(&chain, validation_time()),
        Err(CertificateChainError::Signature)
    );

    let mut tampered_root = ROOT_DER.to_vec();
    *tampered_root.last_mut().expect("root fixture is non-empty") ^= 1;
    let chain = [tampered_root.as_slice(), INTERMEDIATE_DER, LEAF_DER];
    assert_eq!(
        verify_certificate_chain_at(&chain, validation_time()),
        Err(CertificateChainError::RootSignature)
    );
}

#[test]
fn issuer_subject_raw_names_must_match() {
    let chain = [ROOT_DER, INTERMEDIATE_ALT_DER, LEAF_DER];
    assert_eq!(
        verify_certificate_chain_at(&chain, validation_time()),
        Err(CertificateChainError::IssuerMismatch)
    );
}

#[test]
fn basic_constraints_are_required_for_each_certificate_role() {
    let leaf_ca_chain = [ROOT_DER, INTERMEDIATE_DER, LEAF_CA_DER];
    assert_eq!(
        verify_certificate_chain_at(&leaf_ca_chain, validation_time()),
        Err(CertificateChainError::LeafIsCa)
    );

    let non_ca_issuer_chain = [ROOT_DER, INTERMEDIATE_NON_CA_DER, LEAF_NON_CA_ISSUER_DER];
    assert_eq!(
        verify_certificate_chain_at(&non_ca_issuer_chain, validation_time()),
        Err(CertificateChainError::IssuerNotCa)
    );

    let missing_basic_constraints_chain = [
        ROOT_DER,
        INTERMEDIATE_DER,
        LEAF_MISSING_BASIC_CONSTRAINTS_DER,
    ];
    assert_eq!(
        verify_certificate_chain_at(&missing_basic_constraints_chain, validation_time()),
        Err(CertificateChainError::MissingBasicConstraints)
    );
}

#[test]
fn key_usage_and_critical_extension_checks_fail_closed() {
    let no_key_cert_sign_chain = [
        ROOT_DER,
        INTERMEDIATE_NO_KEY_CERT_SIGN_DER,
        LEAF_NO_KEY_CERT_SIGN_DER,
    ];
    assert_eq!(
        verify_certificate_chain_at(&no_key_cert_sign_chain, validation_time()),
        Err(CertificateChainError::InvalidKeyUsage)
    );

    let unknown_critical_extension_chain = [
        ROOT_DER,
        INTERMEDIATE_DER,
        LEAF_UNKNOWN_CRITICAL_EXTENSION_DER,
    ];
    assert_eq!(
        verify_certificate_chain_at(&unknown_critical_extension_chain, validation_time()),
        Err(CertificateChainError::UnsupportedCriticalExtension)
    );
}

#[test]
fn signature_algorithm_whitelist_and_tbs_match_are_enforced() {
    let sha256_oid = [
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
    ];
    let mut sha1_leaf = LEAF_DER.to_vec();
    let offsets = sha1_leaf
        .windows(sha256_oid.len())
        .enumerate()
        .filter_map(|(index, window)| (window == sha256_oid).then_some(index))
        .collect::<Vec<_>>();
    assert_eq!(offsets.len(), 2, "certificate has TBS and outer algorithms");
    for offset in offsets {
        sha1_leaf[offset + sha256_oid.len() - 1] = 0x05;
    }
    let chain = [ROOT_DER, INTERMEDIATE_DER, sha1_leaf.as_slice()];
    assert_eq!(
        verify_certificate_chain_at(&chain, validation_time()),
        Err(CertificateChainError::UnsupportedSignatureAlgorithm)
    );

    let mut mismatched_leaf = LEAF_DER.to_vec();
    let offset = mismatched_leaf
        .windows(sha256_oid.len())
        .position(|window| window == sha256_oid)
        .expect("certificate has a TBS signature algorithm");
    mismatched_leaf[offset + sha256_oid.len() - 1] = 0x05;
    let chain = [ROOT_DER, INTERMEDIATE_DER, mismatched_leaf.as_slice()];
    assert_eq!(
        verify_certificate_chain_at(&chain, validation_time()),
        Err(CertificateChainError::SignatureAlgorithmMismatch)
    );
}

#[test]
fn validity_is_checked_at_supplied_time_and_child_period_is_contained() {
    let not_yet_valid = ASN1Time::from_timestamp(1_735_689_600).expect("time is representable");
    let expired = ASN1Time::from_timestamp(1_830_297_600).expect("time is representable");
    let chain = valid_chain();
    assert_eq!(
        verify_certificate_chain_at(&chain, not_yet_valid),
        Err(CertificateChainError::NotYetValid)
    );
    assert_eq!(
        verify_certificate_chain_at(&chain, expired),
        Err(CertificateChainError::Expired)
    );

    let not_contained_chain = [ROOT_DER, INTERMEDIATE_DER, LEAF_LONG_DER];
    assert_eq!(
        verify_certificate_chain_at(&not_contained_chain, validation_time()),
        Err(CertificateChainError::ValidityNotContained)
    );
}

#[test]
fn each_certificate_rejects_outer_trailing_bytes() {
    let mut trailing = INTERMEDIATE_DER.to_vec();
    trailing.extend_from_slice(&[0xde, 0xad]);
    let chain = [ROOT_DER, trailing.as_slice(), LEAF_DER];
    assert_eq!(
        verify_certificate_chain_at(&chain, validation_time()),
        Err(CertificateChainError::TrailingBytes)
    );
}

#[test]
fn empty_duplicate_and_boundary_chains_are_rejected() {
    assert_eq!(
        verify_certificate_chain_at(&[], validation_time()),
        Err(CertificateChainError::EmptyChain)
    );
    assert_eq!(
        verify_certificate_chain_at(&[ROOT_DER, LEAF_DER], validation_time()),
        Err(CertificateChainError::ChainTooShort)
    );

    let overlong = vec![ROOT_DER; MAX_CERTIFICATE_CHAIN_LENGTH + 1];
    assert_eq!(
        verify_certificate_chain_at(&overlong, validation_time()),
        Err(CertificateChainError::ChainTooLong)
    );

    let duplicate = [ROOT_DER, INTERMEDIATE_DER, INTERMEDIATE_DER];
    assert_eq!(
        verify_certificate_chain_at(&duplicate, validation_time()),
        Err(CertificateChainError::DuplicateCertificate)
    );

    let empty_certificate: &[u8] = &[];
    let chain = [ROOT_DER, empty_certificate, LEAF_DER];
    assert_eq!(
        verify_certificate_chain_at(&chain, validation_time()),
        Err(CertificateChainError::EmptyCertificate)
    );

    let malformed = b"not-a-certificate";
    let chain = [ROOT_DER, malformed.as_slice(), LEAF_DER];
    assert_eq!(
        verify_certificate_chain_at(&chain, validation_time()),
        Err(CertificateChainError::Parse)
    );

    let oversized = vec![0_u8; MAX_CERTIFICATE_DER_LENGTH + 1];
    let chain = [ROOT_DER, INTERMEDIATE_DER, oversized.as_slice()];
    assert_eq!(
        verify_certificate_chain_at(&chain, validation_time()),
        Err(CertificateChainError::CertificateTooLarge)
    );

    let aggregate_a = vec![0_u8; MAX_CHAIN_DER_LENGTH / 2];
    let aggregate_b = vec![1_u8; MAX_CHAIN_DER_LENGTH / 2];
    let chain = [ROOT_DER, aggregate_a.as_slice(), aggregate_b.as_slice()];
    assert_eq!(
        verify_certificate_chain_at(&chain, validation_time()),
        Err(CertificateChainError::ChainInputTooLarge)
    );
}
