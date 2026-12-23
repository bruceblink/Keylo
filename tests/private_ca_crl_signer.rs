//! Pure Rust tests for the CRL signer result binding boundary.

use keylo::{
    models::{CertificateRevocationListEntry, CertificateRevocationListSnapshot},
    private_ca_crl_artifact::{
        verify_private_ca_crl_artifact_with_issuer, CrlArtifactMetadata, PrivateCaCrlArtifactError,
    },
    private_ca_crl_signer::{
        bind_verified_crl_signer_result, CrlSignerResult, CrlSignerResultError,
        MAX_CRL_SIGNER_DER_BYTES, MAX_CRL_SIGNER_ISSUER_DER_BYTES,
    },
};
use sha2::{Digest, Sha256};

const SIGNED_CRL_DER: &[u8] = include_bytes!("fixtures/private_ca_crl_signed.der");
const SIGNED_CRL_ISSUER_DER: &[u8] = include_bytes!("fixtures/private_ca_crl_issuer.der");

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

fn valid_artifact() -> (
    CertificateRevocationListSnapshot,
    keylo::private_ca_crl_artifact::VerifiedCrlArtifact,
) {
    let snapshot = snapshot_with_serials(&["01"]);
    let artifact = verify_private_ca_crl_artifact_with_issuer(
        SIGNED_CRL_DER,
        SIGNED_CRL_ISSUER_DER,
        &snapshot,
    )
    .expect("signed fixture must verify");
    (snapshot, artifact)
}

fn signer_result(
    artifact: &keylo::private_ca_crl_artifact::VerifiedCrlArtifact,
) -> CrlSignerResult {
    CrlSignerResult::new(
        artifact.artifact_sha256(),
        artifact.snapshot_sha256(),
        &hex::encode(Sha256::digest(SIGNED_CRL_ISSUER_DER)),
        artifact.snapshot_entry_count(),
        artifact.metadata().clone(),
    )
    .expect("verified artifact metadata must form a signer result")
}

#[test]
fn signer_result_binds_public_der_snapshot_issuer_and_metadata() {
    let (snapshot, artifact) = valid_artifact();
    let result = signer_result(&artifact);
    let bound =
        bind_verified_crl_signer_result(SIGNED_CRL_DER, SIGNED_CRL_ISSUER_DER, &snapshot, &result)
            .expect("matching signer result must bind");
    assert_eq!(bound, artifact);
    assert!(!bound.der().windows(10).any(|value| value == b"PRIVATE KEY"));
}

#[test]
fn signer_result_rejects_digest_snapshot_count_and_issuer_mismatches() {
    let (snapshot, artifact) = valid_artifact();
    let valid_result = signer_result(&artifact);
    let wrong_artifact_digest = CrlSignerResult::new(
        &"0".repeat(64),
        valid_result.snapshot_sha256(),
        valid_result.issuer_certificate_sha256(),
        valid_result.snapshot_entry_count(),
        valid_result.metadata().clone(),
    )
    .expect("replacement digest must be valid");
    assert_eq!(
        bind_verified_crl_signer_result(
            SIGNED_CRL_DER,
            SIGNED_CRL_ISSUER_DER,
            &snapshot,
            &wrong_artifact_digest,
        ),
        Err(CrlSignerResultError::ArtifactDigestMismatch)
    );

    let wrong_snapshot_result = CrlSignerResult::new(
        artifact.artifact_sha256(),
        &"f".repeat(64),
        &hex::encode(Sha256::digest(SIGNED_CRL_ISSUER_DER)),
        artifact.snapshot_entry_count(),
        artifact.metadata().clone(),
    )
    .expect("replacement snapshot digest must be valid");
    assert_eq!(
        bind_verified_crl_signer_result(
            SIGNED_CRL_DER,
            SIGNED_CRL_ISSUER_DER,
            &snapshot,
            &wrong_snapshot_result,
        ),
        Err(CrlSignerResultError::SnapshotDigestMismatch)
    );

    let wrong_count = CrlSignerResult::new(
        artifact.artifact_sha256(),
        artifact.snapshot_sha256(),
        &hex::encode(Sha256::digest(SIGNED_CRL_ISSUER_DER)),
        artifact.snapshot_entry_count() + 1,
        artifact.metadata().clone(),
    )
    .expect("replacement entry count must be valid");
    assert_eq!(
        bind_verified_crl_signer_result(
            SIGNED_CRL_DER,
            SIGNED_CRL_ISSUER_DER,
            &snapshot,
            &wrong_count,
        ),
        Err(CrlSignerResultError::EntryCountMismatch)
    );

    let wrong_issuer_digest = CrlSignerResult::new(
        artifact.artifact_sha256(),
        artifact.snapshot_sha256(),
        &"0".repeat(64),
        artifact.snapshot_entry_count(),
        artifact.metadata().clone(),
    )
    .expect("replacement issuer digest must be valid");
    assert_eq!(
        bind_verified_crl_signer_result(
            SIGNED_CRL_DER,
            SIGNED_CRL_ISSUER_DER,
            &snapshot,
            &wrong_issuer_digest,
        ),
        Err(CrlSignerResultError::IssuerDigestMismatch)
    );
}

#[test]
fn signer_result_rejects_metadata_signature_and_issuer_der_failures() {
    let (snapshot, artifact) = valid_artifact();
    let mut wrong_issuer = artifact.metadata().clone();
    wrong_issuer.issuer = "C=US, O=Other, CN=Other CA".to_owned();
    let result = CrlSignerResult::new(
        artifact.artifact_sha256(),
        artifact.snapshot_sha256(),
        &hex::encode(Sha256::digest(SIGNED_CRL_ISSUER_DER)),
        artifact.snapshot_entry_count(),
        wrong_issuer,
    )
    .expect("issuer metadata is bounded");
    assert_eq!(
        bind_verified_crl_signer_result(SIGNED_CRL_DER, SIGNED_CRL_ISSUER_DER, &snapshot, &result,),
        Err(CrlSignerResultError::Artifact(
            PrivateCaCrlArtifactError::IssuerMismatch
        ))
    );

    let mut wrong_time = artifact.metadata().clone();
    wrong_time.this_update += 1;
    let result = CrlSignerResult::new(
        artifact.artifact_sha256(),
        artifact.snapshot_sha256(),
        &hex::encode(Sha256::digest(SIGNED_CRL_ISSUER_DER)),
        artifact.snapshot_entry_count(),
        wrong_time,
    )
    .expect("time metadata is bounded");
    assert_eq!(
        bind_verified_crl_signer_result(SIGNED_CRL_DER, SIGNED_CRL_ISSUER_DER, &snapshot, &result,),
        Err(CrlSignerResultError::Artifact(
            PrivateCaCrlArtifactError::ThisUpdateMismatch
        ))
    );

    let result = signer_result(&artifact);
    let mut tampered = SIGNED_CRL_DER.to_vec();
    *tampered.last_mut().expect("fixture must contain signature") ^= 1;
    assert_eq!(
        bind_verified_crl_signer_result(&tampered, SIGNED_CRL_ISSUER_DER, &snapshot, &result),
        Err(CrlSignerResultError::Artifact(
            PrivateCaCrlArtifactError::SignatureInvalid
        ))
    );

    let mut issuer_with_trailing = SIGNED_CRL_ISSUER_DER.to_vec();
    issuer_with_trailing.push(0);
    assert_eq!(
        bind_verified_crl_signer_result(SIGNED_CRL_DER, &issuer_with_trailing, &snapshot, &result,),
        Err(CrlSignerResultError::Artifact(
            PrivateCaCrlArtifactError::IssuerDerTrailingBytes
        ))
    );
}

#[test]
fn signer_result_rejects_empty_uppercase_and_oversized_inputs() {
    let (snapshot, artifact) = valid_artifact();
    let issuer_digest = hex::encode(Sha256::digest(SIGNED_CRL_ISSUER_DER));
    assert_eq!(
        CrlSignerResult::new(
            "",
            artifact.snapshot_sha256(),
            &issuer_digest,
            artifact.snapshot_entry_count(),
            artifact.metadata().clone(),
        ),
        Err(CrlSignerResultError::DigestInvalid)
    );
    assert_eq!(
        CrlSignerResult::new(
            &artifact.artifact_sha256().to_ascii_uppercase(),
            artifact.snapshot_sha256(),
            &issuer_digest,
            artifact.snapshot_entry_count(),
            artifact.metadata().clone(),
        ),
        Err(CrlSignerResultError::DigestInvalid)
    );

    let invalid_metadata = CrlArtifactMetadata {
        issuer: String::new(),
        ..artifact.metadata().clone()
    };
    assert_eq!(
        CrlSignerResult::new(
            artifact.artifact_sha256(),
            artifact.snapshot_sha256(),
            &issuer_digest,
            artifact.snapshot_entry_count(),
            invalid_metadata,
        ),
        Err(CrlSignerResultError::MetadataInvalid)
    );

    let invalid_time = CrlArtifactMetadata {
        next_update: Some(artifact.metadata().this_update - 1),
        ..artifact.metadata().clone()
    };
    assert_eq!(
        CrlSignerResult::new(
            artifact.artifact_sha256(),
            artifact.snapshot_sha256(),
            &issuer_digest,
            artifact.snapshot_entry_count(),
            invalid_time,
        ),
        Err(CrlSignerResultError::MetadataInvalid)
    );

    let result = signer_result(&artifact);
    assert_eq!(
        bind_verified_crl_signer_result(
            &vec![0; MAX_CRL_SIGNER_DER_BYTES + 1],
            SIGNED_CRL_ISSUER_DER,
            &snapshot,
            &result,
        ),
        Err(CrlSignerResultError::DerTooLarge)
    );
    assert_eq!(
        bind_verified_crl_signer_result(&[], SIGNED_CRL_ISSUER_DER, &snapshot, &result),
        Err(CrlSignerResultError::DerInvalid)
    );
    assert_eq!(
        bind_verified_crl_signer_result(
            SIGNED_CRL_DER,
            &vec![0; MAX_CRL_SIGNER_ISSUER_DER_BYTES + 1],
            &snapshot,
            &result,
        ),
        Err(CrlSignerResultError::IssuerDerTooLarge)
    );
}
