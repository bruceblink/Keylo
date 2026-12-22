use keylo::private_ca_signer::{
    CertificateSignRequest, RestrictedCertificateSigner, SignerBoundaryError,
};
use keylo::private_ca_synthetic_signer::{SyntheticCertificateSigner, MAX_ISSUER_NAMESPACE_LENGTH};

const DIGEST_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const DIGEST_B: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

fn request(
    profile_id: &str,
    order_id: &str,
    subject: &str,
    public_key_sha256: &str,
) -> CertificateSignRequest {
    CertificateSignRequest::new(
        "example.test",
        profile_id,
        order_id,
        subject,
        public_key_sha256,
    )
    .expect("test request must validate")
}

#[test]
fn synthetic_signer_is_deterministic_and_returns_metadata_only() {
    let signer = SyntheticCertificateSigner::new("issuer-a").expect("namespace must validate");
    let request = request(
        "machine-v1",
        "order-1",
        "spiffe://example.test/workload/a",
        DIGEST_A,
    );

    let first = signer.sign(&request).expect("synthetic request must sign");
    let repeated = signer.sign(&request).expect("same request must sign");
    assert_eq!(first, repeated);
    assert_eq!(first.serial_number().len(), 64);
    assert_eq!(first.certificate_sha256().len(), 64);
    assert!(first
        .serial_number()
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit()));
    assert!(first
        .certificate_sha256()
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit()));
}

#[test]
fn request_fields_are_each_part_of_the_derived_identity() {
    let signer = SyntheticCertificateSigner::new("issuer-a").expect("namespace must validate");
    let base = signer
        .sign(&request(
            "machine-v1",
            "order-1",
            "spiffe://example.test/workload/a",
            DIGEST_A,
        ))
        .expect("base request must sign");
    let variants = [
        request(
            "machine-v1",
            "order-2",
            "spiffe://example.test/workload/a",
            DIGEST_A,
        ),
        request(
            "machine-v2",
            "order-1",
            "spiffe://example.test/workload/a",
            DIGEST_A,
        ),
        request(
            "machine-v1",
            "order-1",
            "spiffe://example.test/workload/b",
            DIGEST_A,
        ),
        request(
            "machine-v1",
            "order-1",
            "spiffe://example.test/workload/a",
            DIGEST_B,
        ),
    ];

    for variant in variants {
        let result = signer.sign(&variant).expect("variant request must sign");
        assert_ne!(result.serial_number(), base.serial_number());
        assert_ne!(result.certificate_sha256(), base.certificate_sha256());
    }
}

#[test]
fn signer_namespaces_isolate_results() {
    let request = request(
        "machine-v1",
        "order-1",
        "spiffe://example.test/workload/a",
        DIGEST_A,
    );
    let first = SyntheticCertificateSigner::new("issuer-a")
        .expect("first namespace must validate")
        .sign(&request)
        .expect("first request must sign");
    let second = SyntheticCertificateSigner::new("issuer-b")
        .expect("second namespace must validate")
        .sign(&request)
        .expect("second request must sign");

    assert_ne!(first.serial_number(), second.serial_number());
    assert_ne!(first.certificate_sha256(), second.certificate_sha256());
}

#[test]
fn synthetic_signer_can_be_called_through_the_restricted_trait() {
    fn invoke(
        signer: &dyn RestrictedCertificateSigner,
        request: &CertificateSignRequest,
    ) -> String {
        signer
            .sign(request)
            .expect("trait invocation must sign")
            .serial_number()
            .to_owned()
    }

    let signer = SyntheticCertificateSigner::new("issuer-a").expect("namespace must validate");
    let request = request(
        "machine-v1",
        "order-1",
        "spiffe://example.test/workload/a",
        DIGEST_A,
    );
    assert_eq!(
        invoke(&signer, &request),
        signer.sign(&request).unwrap().serial_number()
    );
}

#[test]
fn namespace_and_request_boundaries_fail_closed() {
    for namespace in ["", " ", "issuer\nnamespace"] {
        assert!(matches!(
            SyntheticCertificateSigner::new(namespace),
            Err(SignerBoundaryError::InvalidField("issuer_namespace"))
        ));
    }
    assert!(matches!(
        SyntheticCertificateSigner::new("a".repeat(MAX_ISSUER_NAMESPACE_LENGTH + 1)),
        Err(SignerBoundaryError::InvalidField("issuer_namespace"))
    ));

    assert!(matches!(
        CertificateSignRequest::new("", "profile", "order", "subject", DIGEST_A),
        Err(SignerBoundaryError::InvalidField("trust_domain"))
    ));
    assert!(matches!(
        CertificateSignRequest::new("example.test", "profile", "order", "subject", "bad"),
        Err(SignerBoundaryError::InvalidDigest)
    ));
    assert!(CertificateSignRequest::new(
        "example.test",
        "profile",
        "order",
        "subject",
        &"ab".repeat(32),
    )
    .and_then(|request| SyntheticCertificateSigner::new("issuer-a")?.sign(&request))
    .is_ok());

    let request_with_control = CertificateSignRequest::new(
        "example.test",
        "profile",
        "order",
        &format!("subject{}part", char::from(0)),
        DIGEST_A,
    )
    .expect("request constructor preserves internal controls for boundary validation");
    assert!(matches!(
        SyntheticCertificateSigner::new("issuer-a")
            .expect("namespace must validate")
            .sign(&request_with_control),
        Err(SignerBoundaryError::InvalidField("subject"))
    ));
}
