#![cfg(unix)]

use chrono::Duration;
use keylo::{
    private_ca_certificate_delivery::{
        verify_certificate_delivery_artifact_for_request_extensions_at, VerifiedCertificateArtifact,
    },
    private_ca_csr::{
        CsrRequestedExtension, CsrRequestedExtensions, VerifiedCertificateRequest,
        VerifiedCsrBasicConstraints,
    },
    private_ca_issuance::CertificateIssuanceError,
    private_ca_policy::{CertificateRequestPolicy, ProfileType},
    private_ca_renewal_signer::{
        PrivateCaRenewalSignerInput, PrivateCaRenewalSignerInputError,
        PrivateCaRenewalSignerInputParts,
    },
    private_ca_signer::{CertificateSignRequest, CertificateSignResult},
};

const ROOT_DER: &[u8] = include_bytes!("fixtures/root.der");
const INTERMEDIATE_DER: &[u8] = include_bytes!("fixtures/intermediate.der");
const LEAF_DER: &[u8] = include_bytes!("fixtures/leaf.der");
const LEAF_SHA256: &str = "3bda48d7f2e1d423b97ab3df832dacc3a5f495a3d1ca6a81f9edcce878f8576c";
const LEAF_SUBJECT: &str = "CN=Keylo Chain Leaf, O=Keylo Test";
const LEAF_PUBLIC_KEY_SHA256: &str =
    "887ca207a646db752545b74899a7eb7940cf2c5b2e5f71bb34e4a2bf9b2db54d";

fn verified_request(request_sha256: &str) -> VerifiedCertificateRequest {
    VerifiedCertificateRequest {
        subject: LEAF_SUBJECT.to_owned(),
        public_key_sha256: LEAF_PUBLIC_KEY_SHA256.to_owned(),
        request_sha256: request_sha256.to_owned(),
    }
}

fn extensions() -> CsrRequestedExtensions {
    CsrRequestedExtensions {
        extensions: vec![
            CsrRequestedExtension {
                oid: "2.5.29.17".to_owned(),
                critical: false,
            },
            CsrRequestedExtension {
                oid: "2.5.29.37".to_owned(),
                critical: false,
            },
            CsrRequestedExtension {
                oid: "2.5.29.15".to_owned(),
                critical: true,
            },
            CsrRequestedExtension {
                oid: "2.5.29.19".to_owned(),
                critical: true,
            },
        ],
        dns_names: vec!["leaf.chain.test".to_owned()],
        ip_addresses: Vec::new(),
        uri_sans: Vec::new(),
        eku: vec!["serverauth".to_owned()],
        key_usage: vec!["digitalsignature".to_owned(), "keyencipherment".to_owned()],
        basic_constraints: Some(VerifiedCsrBasicConstraints {
            is_ca: false,
            path_len_constraint: None,
        }),
    }
}

fn artifact() -> VerifiedCertificateArtifact {
    let verified = verified_request(&"00".repeat(32));
    verify_certificate_delivery_artifact_for_request_extensions_at(
        &[ROOT_DER, INTERMEDIATE_DER, LEAF_DER],
        LEAF_SHA256,
        &verified,
        &extensions(),
        x509_parser::prelude::ASN1Time::from_timestamp(1_797_984_000)
            .expect("fixture validation time must be representable"),
    )
    .expect("fixture certificate chain must verify")
}

fn valid_input() -> PrivateCaRenewalSignerInput {
    let artifact = artifact();
    let not_before = artifact.leaf_not_before();
    let not_after = artifact.leaf_not_after();
    PrivateCaRenewalSignerInput::new(PrivateCaRenewalSignerInputParts {
        sign_request: CertificateSignRequest::new(
            "example.test",
            "renewal-profile",
            "renewal-order",
            LEAF_SUBJECT,
            LEAF_PUBLIC_KEY_SHA256,
        )
        .expect("sign request must validate"),
        verified_request: verified_request(&"00".repeat(32)),
        policy: CertificateRequestPolicy::for_profile(
            "example.test",
            "renewal-profile",
            ProfileType::Server,
            3_000_000,
        ),
        requested_extensions: extensions(),
        expected_spiffe_uri: None,
        signed: CertificateSignResult::new(artifact.leaf_serial_number(), LEAF_SHA256)
            .expect("sign result must validate"),
        artifact,
        not_before,
        not_after,
    })
    .expect("renewal signer input must validate")
}

fn parts_with(
    input: &PrivateCaRenewalSignerInput,
    sign_request: CertificateSignRequest,
    verified_request: VerifiedCertificateRequest,
    signed: CertificateSignResult,
    not_before: chrono::NaiveDateTime,
    not_after: chrono::NaiveDateTime,
) -> PrivateCaRenewalSignerInputParts {
    PrivateCaRenewalSignerInputParts {
        sign_request,
        verified_request,
        policy: input.policy().clone(),
        requested_extensions: input.requested_extensions().clone(),
        expected_spiffe_uri: input.expected_spiffe_uri().map(str::to_owned),
        signed,
        artifact: input.artifact().clone(),
        not_before,
        not_after,
    }
}

#[test]
fn valid_contract_preserves_all_signer_metadata() {
    let input = valid_input();
    assert_eq!(input.sign_request().trust_domain(), "example.test");
    assert_eq!(input.sign_request().profile_id(), "renewal-profile");
    assert_eq!(input.sign_request().order_id(), "renewal-order");
    assert_eq!(
        input.verified_request().public_key_sha256(),
        LEAF_PUBLIC_KEY_SHA256
    );
    assert_eq!(input.verified_request().request_sha256(), "00".repeat(32));
    assert_eq!(input.signed().certificate_sha256(), LEAF_SHA256);
    input
        .validate()
        .expect("validated contract must remain valid");
}

#[test]
fn request_binding_mismatches_fail_closed() {
    let input = valid_input();
    let wrong_subject = CertificateSignRequest::new(
        "example.test",
        "renewal-profile",
        "renewal-order",
        "CN=Wrong Subject, O=Keylo Test",
        LEAF_PUBLIC_KEY_SHA256,
    )
    .expect("wrong subject request must validate its shape");
    let error = PrivateCaRenewalSignerInput::new(parts_with(
        &input,
        wrong_subject,
        input.verified_request().clone(),
        input.signed().clone(),
        input.not_before(),
        input.not_after(),
    ))
    .expect_err("subject mismatch must fail closed");
    assert!(matches!(
        error,
        PrivateCaRenewalSignerInputError::Issuance(CertificateIssuanceError::SubjectMismatch)
    ));
    assert_eq!(error.code(), "private_ca_issuance_subject_mismatch");

    let wrong_digest = CertificateSignRequest::new(
        "example.test",
        "renewal-profile",
        "renewal-order",
        LEAF_SUBJECT,
        &"f".repeat(64),
    )
    .expect("wrong digest request must validate its shape");
    let error = PrivateCaRenewalSignerInput::new(parts_with(
        &input,
        wrong_digest,
        input.verified_request().clone(),
        input.signed().clone(),
        input.not_before(),
        input.not_after(),
    ))
    .expect_err("SPKI mismatch must fail closed");
    assert!(matches!(
        error,
        PrivateCaRenewalSignerInputError::Issuance(
            CertificateIssuanceError::PublicKeyDigestMismatch
        )
    ));
}

#[test]
fn request_digest_and_artifact_mismatches_fail_closed() {
    let input = valid_input();
    let error = PrivateCaRenewalSignerInput::new(parts_with(
        &input,
        input.sign_request().clone(),
        verified_request("not-a-sha256-digest"),
        input.signed().clone(),
        input.not_before(),
        input.not_after(),
    ))
    .expect_err("invalid CSR digest must fail closed");
    assert!(matches!(
        error,
        PrivateCaRenewalSignerInputError::RequestDigestInvalid
    ));

    let wrong_serial = CertificateSignResult::new("wrong-serial", LEAF_SHA256)
        .expect("wrong serial result must validate its shape");
    let error = PrivateCaRenewalSignerInput::new(parts_with(
        &input,
        input.sign_request().clone(),
        input.verified_request().clone(),
        wrong_serial,
        input.not_before(),
        input.not_after(),
    ))
    .expect_err("artifact serial mismatch must fail closed");
    assert!(matches!(
        error,
        PrivateCaRenewalSignerInputError::Issuance(
            CertificateIssuanceError::CertificateArtifactMismatch("serial_number")
        )
    ));

    let shifted_not_before = input.not_before() + Duration::minutes(1);
    let error = PrivateCaRenewalSignerInput::new(parts_with(
        &input,
        input.sign_request().clone(),
        input.verified_request().clone(),
        input.signed().clone(),
        shifted_not_before,
        input.not_after(),
    ))
    .expect_err("artifact validity mismatch must fail closed");
    assert!(matches!(
        error,
        PrivateCaRenewalSignerInputError::Issuance(
            CertificateIssuanceError::CertificateArtifactMismatch("validity")
        )
    ));
}
