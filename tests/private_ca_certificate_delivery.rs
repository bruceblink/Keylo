use keylo::private_ca_certificate_delivery::{
    verify_certificate_delivery_artifact_at,
    verify_certificate_delivery_artifact_for_issued_metadata_at, verify_certificate_delivery_at,
    verify_certificate_delivery_for_request_at, CertificateDeliveryError,
};
use keylo::private_ca_chain::CertificateChainError;
use keylo::private_ca_csr::VerifiedCertificateRequest;
use x509_parser::prelude::{ASN1Time, FromDer, X509Certificate};

const ROOT_DER: &[u8] = include_bytes!("fixtures/root.der");
const INTERMEDIATE_DER: &[u8] = include_bytes!("fixtures/intermediate.der");
const LEAF_DER: &[u8] = include_bytes!("fixtures/leaf.der");
const LEAF_SHA256: &str = "3bda48d7f2e1d423b97ab3df832dacc3a5f495a3d1ca6a81f9edcce878f8576c";
const ROOT_SHA256: &str = "7e9980e09127fd90a3109f0892d6d76207e57b892f991009ec95e4a350315b1c";
const LEAF_SUBJECT: &str = "CN=Keylo Chain Leaf, O=Keylo Test";
const LEAF_PUBLIC_KEY_SHA256: &str =
    "887ca207a646db752545b74899a7eb7940cf2c5b2e5f71bb34e4a2bf9b2db54d";

fn validation_time() -> ASN1Time {
    ASN1Time::from_timestamp(1_797_984_000).expect("fixture validation time is representable")
}

fn valid_chain() -> [&'static [u8]; 3] {
    [ROOT_DER, INTERMEDIATE_DER, LEAF_DER]
}

fn verified_request() -> VerifiedCertificateRequest {
    VerifiedCertificateRequest {
        subject: LEAF_SUBJECT.to_owned(),
        public_key_sha256: LEAF_PUBLIC_KEY_SHA256.to_owned(),
        request_sha256: "00".repeat(32),
    }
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

#[test]
fn delivery_binding_matches_leaf_subject_and_csr_public_key() {
    let verified = verify_certificate_delivery_for_request_at(
        &valid_chain(),
        LEAF_SHA256,
        &verified_request(),
        validation_time(),
    )
    .expect("leaf metadata must match the verified request");

    assert_eq!(verified.leaf_sha256(), LEAF_SHA256);
}

#[test]
fn delivery_binding_rejects_leaf_subject_mismatch() {
    let mut request = verified_request();
    request.subject = "CN=Unexpected Leaf, O=Keylo Test".to_owned();

    assert_eq!(
        verify_certificate_delivery_for_request_at(
            &valid_chain(),
            LEAF_SHA256,
            &request,
            validation_time(),
        ),
        Err(CertificateDeliveryError::LeafSubjectMismatch)
    );
}

#[test]
fn delivery_binding_rejects_leaf_public_key_mismatch() {
    let mut request = verified_request();
    request.public_key_sha256 = "00".repeat(32);

    assert_eq!(
        verify_certificate_delivery_for_request_at(
            &valid_chain(),
            LEAF_SHA256,
            &request,
            validation_time(),
        ),
        Err(CertificateDeliveryError::LeafPublicKeyDigestMismatch)
    );
}

#[test]
fn delivery_binding_rejects_malformed_request_public_key_digest() {
    let mut request = verified_request();
    request.public_key_sha256 = "not-a-digest".to_owned();

    assert_eq!(
        verify_certificate_delivery_for_request_at(
            &valid_chain(),
            LEAF_SHA256,
            &request,
            validation_time(),
        ),
        Err(CertificateDeliveryError::InvalidRequestPublicKeyDigest)
    );
}

#[test]
fn artifact_owns_verified_public_der_chain_and_metadata() {
    let mut root = ROOT_DER.to_vec();
    let mut intermediate = INTERMEDIATE_DER.to_vec();
    let mut leaf = LEAF_DER.to_vec();
    let original_chain = [root.as_slice(), intermediate.as_slice(), leaf.as_slice()];
    let artifact = verify_certificate_delivery_artifact_at(
        &original_chain,
        LEAF_SHA256,
        &verified_request(),
        validation_time(),
    )
    .expect("verified public chain must produce an artifact");

    root[0] ^= 1;
    intermediate[0] ^= 1;
    leaf[0] ^= 1;

    assert_eq!(artifact.chain_der().len(), 3);
    assert_eq!(artifact.chain_der()[0], ROOT_DER);
    assert_eq!(artifact.chain_der()[1], INTERMEDIATE_DER);
    assert_eq!(artifact.chain_der()[2], LEAF_DER);
    assert_eq!(artifact.metadata().leaf_sha256(), LEAF_SHA256);
    let (remaining, leaf) = X509Certificate::from_der(LEAF_DER).expect("leaf fixture parses");
    assert!(remaining.is_empty());
    assert_eq!(
        artifact.leaf_not_before().and_utc().timestamp(),
        leaf.validity.not_before.timestamp()
    );
    assert_eq!(
        artifact.leaf_not_after().and_utc().timestamp(),
        leaf.validity.not_after.timestamp()
    );
}

#[test]
fn artifact_builds_a_root_store_from_the_root_only() {
    let artifact = verify_certificate_delivery_artifact_at(
        &valid_chain(),
        LEAF_SHA256,
        &verified_request(),
        validation_time(),
    )
    .expect("verified public chain must produce an artifact");

    let roots = artifact
        .build_root_store()
        .expect("validated root must build a trust store");
    assert_eq!(artifact.root_der(), ROOT_DER);
    assert_eq!(artifact.chain_der().len(), 3);
    assert_eq!(roots.len(), 1, "only the root may become a trust anchor");
}

#[test]
fn artifact_reuses_fail_closed_metadata_binding() {
    let mut request = verified_request();
    request.subject = "CN=Unexpected Leaf, O=Keylo Test".to_owned();

    assert_eq!(
        verify_certificate_delivery_artifact_at(
            &valid_chain(),
            LEAF_SHA256,
            &request,
            validation_time(),
        ),
        Err(CertificateDeliveryError::LeafSubjectMismatch)
    );
}

#[test]
fn issued_metadata_binding_rejects_serial_and_validity_mismatch() {
    let (_, leaf) = X509Certificate::from_der(LEAF_DER).expect("leaf fixture parses");
    let not_before =
        chrono::DateTime::<chrono::Utc>::from_timestamp(leaf.validity.not_before.timestamp(), 0)
            .expect("leaf not_before is representable")
            .naive_utc();
    let not_after =
        chrono::DateTime::<chrono::Utc>::from_timestamp(leaf.validity.not_after.timestamp(), 0)
            .expect("leaf not_after is representable")
            .naive_utc();
    let serial = leaf.tbs_certificate.raw_serial_as_string();

    let artifact = verify_certificate_delivery_artifact_for_issued_metadata_at(
        &valid_chain(),
        LEAF_SHA256,
        LEAF_SUBJECT,
        &serial,
        not_before,
        not_after,
        validation_time(),
    )
    .expect("issued metadata must bind to the verified leaf");
    assert_eq!(artifact.leaf_serial_number(), serial);

    assert_eq!(
        verify_certificate_delivery_artifact_for_issued_metadata_at(
            &valid_chain(),
            LEAF_SHA256,
            LEAF_SUBJECT,
            "wrong-serial",
            not_before,
            not_after,
            validation_time(),
        ),
        Err(CertificateDeliveryError::LeafSerialMismatch)
    );
    assert_eq!(
        verify_certificate_delivery_artifact_for_issued_metadata_at(
            &valid_chain(),
            LEAF_SHA256,
            LEAF_SUBJECT,
            &serial,
            not_before + chrono::Duration::seconds(1),
            not_after,
            validation_time(),
        ),
        Err(CertificateDeliveryError::LeafValidityMismatch)
    );
}
