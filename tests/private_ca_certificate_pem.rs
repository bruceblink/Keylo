use keylo::private_ca_certificate_delivery::verify_certificate_delivery_artifact_at;
use keylo::private_ca_certificate_pem::encode_verified_certificate_artifact_pem;
use keylo::private_ca_csr::VerifiedCertificateRequest;
use rustls::pki_types::{pem::PemObject, CertificateDer};
use x509_parser::prelude::ASN1Time;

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

fn artifact() -> keylo::private_ca_certificate_delivery::VerifiedCertificateArtifact {
    let chain = [ROOT_DER, INTERMEDIATE_DER, LEAF_DER];
    let request = VerifiedCertificateRequest {
        subject: LEAF_SUBJECT.to_owned(),
        public_key_sha256: LEAF_PUBLIC_KEY_SHA256.to_owned(),
        request_sha256: "00".repeat(32),
    };
    verify_certificate_delivery_artifact_at(&chain, LEAF_SHA256, &request, validation_time())
        .expect("verified fixture chain must produce an artifact")
}

#[test]
fn encodes_verified_public_chain_and_preserves_metadata() {
    let pem = encode_verified_certificate_artifact_pem(&artifact())
        .expect("verified artifact must encode as PEM");
    let certificates = CertificateDer::pem_slice_iter(pem.chain_pem())
        .collect::<Result<Vec<_>, _>>()
        .expect("encoded PEM must decode");
    assert_eq!(certificates.len(), 3);
    assert_eq!(certificates[0].as_ref(), ROOT_DER);
    assert_eq!(certificates[1].as_ref(), INTERMEDIATE_DER);
    assert_eq!(certificates[2].as_ref(), LEAF_DER);
    assert_eq!(pem.certificate_count(), 3);
    assert_eq!(pem.root_sha256(), ROOT_SHA256);
    assert_eq!(pem.leaf_sha256(), LEAF_SHA256);
    assert_eq!(pem.leaf_serial_number(), artifact().leaf_serial_number());
}

#[test]
fn pem_contains_only_certificate_blocks_with_bounded_lines() {
    let pem = encode_verified_certificate_artifact_pem(&artifact())
        .expect("verified artifact must encode as PEM");
    let text = std::str::from_utf8(pem.chain_pem()).expect("PEM must be UTF-8");
    assert_eq!(text.matches("-----BEGIN CERTIFICATE-----").count(), 3);
    assert_eq!(text.matches("-----END CERTIFICATE-----").count(), 3);
    assert!(!text.contains("PRIVATE KEY"));
    assert!(!text.contains("CERTIFICATE REQUEST"));
    assert!(text
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .all(|line| line.len() <= 64));
}
