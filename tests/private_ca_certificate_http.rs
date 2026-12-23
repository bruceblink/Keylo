use axum::http::{header, StatusCode};
use http_body_util::BodyExt;
use keylo::private_ca_certificate_delivery::verify_certificate_delivery_artifact_at;
use keylo::private_ca_certificate_http::{
    verified_certificate_pem_response, CERTIFICATE_CHAIN_CONTENT_TYPE,
};
use keylo::private_ca_certificate_pem::encode_verified_certificate_artifact_pem;
use keylo::private_ca_csr::VerifiedCertificateRequest;
use rustls::pki_types::{pem::PemObject, CertificateDer};
use x509_parser::prelude::ASN1Time;

const ROOT_DER: &[u8] = include_bytes!("fixtures/root.der");
const INTERMEDIATE_DER: &[u8] = include_bytes!("fixtures/intermediate.der");
const LEAF_DER: &[u8] = include_bytes!("fixtures/leaf.der");
const LEAF_SHA256: &str = "3bda48d7f2e1d423b97ab3df832dacc3a5f495a3d1ca6a81f9edcce878f8576c";
const LEAF_SUBJECT: &str = "CN=Keylo Chain Leaf, O=Keylo Test";
const LEAF_PUBLIC_KEY_SHA256: &str =
    "887ca207a646db752545b74899a7eb7940cf2c5b2e5f71bb34e4a2bf9b2db54d";

fn artifact() -> keylo::private_ca_certificate_delivery::VerifiedCertificateArtifact {
    let chain = [ROOT_DER, INTERMEDIATE_DER, LEAF_DER];
    let request = VerifiedCertificateRequest {
        subject: LEAF_SUBJECT.to_owned(),
        public_key_sha256: LEAF_PUBLIC_KEY_SHA256.to_owned(),
        request_sha256: "00".repeat(32),
    };
    verify_certificate_delivery_artifact_at(
        &chain,
        LEAF_SHA256,
        &request,
        ASN1Time::from_timestamp(1_797_984_000).expect("fixture time is representable"),
    )
    .expect("verified fixture chain must produce an artifact")
}

#[tokio::test]
async fn formats_a_public_pem_chain_response_without_sensitive_blocks() {
    let pem = encode_verified_certificate_artifact_pem(&artifact())
        .expect("verified artifact must encode as PEM");
    let response = verified_certificate_pem_response(&pem);
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .expect("content type must be present"),
        CERTIFICATE_CHAIN_CONTENT_TYPE
    );
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .expect("content disposition must be present"),
        "attachment; filename=\"certificate-chain.pem\""
    );

    let body = response
        .into_body()
        .collect()
        .await
        .expect("response body must be readable")
        .to_bytes();
    assert_eq!(body.as_ref(), pem.chain_pem());
    let certificates = CertificateDer::pem_slice_iter(body.as_ref())
        .collect::<Result<Vec<_>, _>>()
        .expect("response body must remain a valid PEM chain");
    assert_eq!(certificates.len(), 3);
    let text = std::str::from_utf8(&body).expect("PEM response must be UTF-8");
    assert!(!text.contains("PRIVATE KEY"));
    assert!(!text.contains("CERTIFICATE REQUEST"));
}
