//! Pure Rust tests for verified public CRL PEM encoding.

use base64::{engine::general_purpose::STANDARD, Engine};
use keylo::{
    models::{CertificateRevocationListEntry, CertificateRevocationListSnapshot},
    private_ca_crl_artifact::verify_private_ca_crl_artifact,
    private_ca_crl_pem::encode_verified_crl_artifact_pem,
};
use sha2::{Digest, Sha256};

const CRL_DER: &[u8] = include_bytes!("fixtures/private_ca_crl.der");

fn snapshot_with_serials(serials: &[&str]) -> CertificateRevocationListSnapshot {
    CertificateRevocationListSnapshot::new(
        "crl-domain".to_owned(),
        "crl.example.test".to_owned(),
        Some("crl-tenant".to_owned()),
        Some("crl-organization".to_owned()),
        serials
            .iter()
            .enumerate()
            .map(|(index, serial)| CertificateRevocationListEntry {
                id: format!("revocation-{index}"),
                tenant_id: Some("crl-tenant".to_owned()),
                organization_id: Some("crl-organization".to_owned()),
                trust_domain_id: "crl-domain".to_owned(),
                trust_domain: "crl.example.test".to_owned(),
                certificate_id: format!("certificate-{index}"),
                serial_number: (*serial).to_owned(),
                certificate_sha256: "a".repeat(64),
                revoked_at: chrono::NaiveDateTime::parse_from_str(
                    &format!("2026-12-20T00:00:{index:02}"),
                    "%Y-%m-%dT%H:%M:%S",
                )
                .expect("test timestamp must parse"),
                reason: "keyCompromise".to_owned(),
            })
            .collect(),
    )
}

fn artifact() -> keylo::private_ca_crl_artifact::VerifiedCrlArtifact {
    verify_private_ca_crl_artifact(CRL_DER, &snapshot_with_serials(&["01"]))
        .expect("fixture CRL must bind to the metadata snapshot")
}

#[test]
fn crl_pem_round_trips_base64_to_the_verified_der() {
    let artifact = artifact();
    let pem = encode_verified_crl_artifact_pem(&artifact).expect("verified CRL must encode");
    let text = std::str::from_utf8(pem.crl_pem()).expect("PEM must be UTF-8");
    assert!(text.ends_with('\n'));

    let mut lines = text.lines();
    assert_eq!(lines.next(), Some("-----BEGIN X509 CRL-----"));
    let mut encoded = String::new();
    let mut payload_lines = 0;
    for line in lines {
        if line == "-----END X509 CRL-----" {
            break;
        }
        assert!(!line.is_empty());
        assert!(line.len() <= 64);
        encoded.push_str(line);
        payload_lines += 1;
    }
    assert!(payload_lines > 1, "fixture must exercise PEM line wrapping");
    assert_eq!(
        STANDARD.decode(encoded).expect("base64 must decode"),
        CRL_DER
    );
    assert!(text.ends_with("-----END X509 CRL-----\n"));
}

#[test]
fn crl_pem_preserves_digests_and_revocation_metadata() {
    let artifact = artifact();
    let pem = encode_verified_crl_artifact_pem(&artifact).expect("verified CRL must encode");
    assert_eq!(pem.pem(), pem.crl_pem());
    assert_eq!(pem.artifact_sha256(), hex::encode(Sha256::digest(CRL_DER)));
    assert_eq!(pem.artifact_sha256(), artifact.artifact_sha256());
    assert_eq!(pem.der_sha256(), artifact.artifact_sha256());
    assert_eq!(pem.snapshot_sha256(), artifact.snapshot_sha256());
    assert_eq!(pem.entry_count(), artifact.snapshot_entry_count());
    assert_eq!(pem.snapshot_entry_count(), 1);
    assert_eq!(pem.serial_numbers(), artifact.serial_numbers());
    assert_eq!(pem.metadata(), artifact.metadata());
    assert_eq!(pem.issuer(), artifact.metadata().issuer);
}

#[test]
fn crl_pem_contains_only_the_x509_crl_label() {
    let pem = encode_verified_crl_artifact_pem(&artifact()).expect("verified CRL must encode");
    let text = std::str::from_utf8(pem.crl_pem()).expect("PEM must be UTF-8");
    assert_eq!(text.matches("-----BEGIN X509 CRL-----").count(), 1);
    assert_eq!(text.matches("-----END X509 CRL-----").count(), 1);
    assert!(!text.contains("BEGIN CERTIFICATE"));
    assert!(!text.contains("CERTIFICATE REQUEST"));
    assert!(!text.contains("PRIVATE KEY"));
}
