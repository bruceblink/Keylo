//! Pure Rust HTTP response tests for verified public CRL PEM artifacts.

use axum::http::{header, StatusCode};
use http_body_util::BodyExt;
use keylo::{
    models::{CertificateRevocationListEntry, CertificateRevocationListSnapshot},
    private_ca_crl_artifact::verify_private_ca_crl_artifact,
    private_ca_crl_freshness::CrlFreshnessPolicy,
    private_ca_crl_http::{
        fresh_verified_crl_pem_response, verified_crl_pem_response, CRL_CONTENT_TYPE,
    },
    private_ca_crl_pem::encode_verified_crl_artifact_pem,
};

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

fn pem_artifact() -> keylo::private_ca_crl_pem::VerifiedCrlPemArtifact {
    let artifact = verified_artifact();
    encode_verified_crl_artifact_pem(&artifact).expect("verified CRL must encode as PEM")
}

fn verified_artifact() -> keylo::private_ca_crl_artifact::VerifiedCrlArtifact {
    verify_private_ca_crl_artifact(CRL_DER, &snapshot_with_serials(&["01"]))
        .expect("fixture CRL must bind to the metadata snapshot")
}

#[tokio::test]
async fn formats_a_public_crl_pem_response_with_fixed_download_headers() {
    let pem = pem_artifact();
    let response = verified_crl_pem_response(&pem);

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .expect("content type must be present"),
        CRL_CONTENT_TYPE
    );
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .expect("content disposition must be present"),
        "attachment; filename=\"certificate-revocation-list.pem\""
    );

    let body = response
        .into_body()
        .collect()
        .await
        .expect("response body must be readable")
        .to_bytes();
    assert_eq!(body.as_ref(), pem.crl_pem());
    let text = std::str::from_utf8(&body).expect("PEM response must be UTF-8");
    assert!(text.starts_with("-----BEGIN X509 CRL-----\n"));
    assert!(text.ends_with("-----END X509 CRL-----\n"));
    assert!(!text.contains("PRIVATE KEY"));
    assert!(!text.contains("CERTIFICATE REQUEST"));
    assert!(!text.contains("BEGIN CERTIFICATE"));
}

#[test]
fn freshness_aware_formatter_accepts_current_and_rejects_stale_crl() {
    let artifact = verified_artifact();
    let as_of = artifact.metadata().this_update;
    let policy = CrlFreshnessPolicy::new(1, i64::MAX).expect("freshness policy must validate");
    let response = fresh_verified_crl_pem_response(&artifact, as_of, policy)
        .expect("current CRL must produce a response");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .expect("content type must be present"),
        CRL_CONTENT_TYPE
    );

    let stale = fresh_verified_crl_pem_response(&artifact, as_of + 2, policy)
        .expect_err("stale CRL must not produce a response");
    assert_eq!(
        stale.code(),
        keylo::private_ca_crl_freshness::PRIVATE_CA_CRL_FRESHNESS_STALE
    );
}
