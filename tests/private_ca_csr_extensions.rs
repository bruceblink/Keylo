use keylo::private_ca_csr::{
    verify_csr_and_extract_extensions, CsrError, CsrRequestedExtension,
    VerifiedCsrBasicConstraints, VerifiedCsrExtensions,
};
use keylo::private_ca_policy::{CertificateRequestPolicy, PolicyError, ProfileType};

const CSR_DER: &[u8] = include_bytes!("fixtures/private_ca_server_csr.der");

#[test]
fn valid_server_csr_extracts_owned_metadata_and_extension_declarations() {
    let (verified, extensions) =
        verify_csr_and_extract_extensions(CSR_DER).expect("server CSR must verify");

    assert_eq!(verified.subject(), "CN=server.keylo.test, O=Keylo Test");
    assert_eq!(
        extensions.dns_names(),
        &["server.keylo.test".to_owned(), "api.keylo.test".to_owned()]
    );
    assert_eq!(extensions.ip_addresses(), &["192.0.2.10".to_owned()]);
    assert_eq!(
        extensions.uri_sans(),
        &["spiffe://example.test/workload/server".to_owned()]
    );
    assert_eq!(extensions.eku(), &["serverauth".to_owned()]);
    assert_eq!(
        extensions.key_usage(),
        &["digitalsignature".to_owned(), "keyencipherment".to_owned()]
    );
    assert_eq!(
        extensions.basic_constraints(),
        Some(&VerifiedCsrBasicConstraints {
            is_ca: false,
            path_len_constraint: None,
        })
    );
    assert_eq!(
        extensions.extensions(),
        &[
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
                critical: false,
            },
            CsrRequestedExtension {
                oid: "2.5.29.19".to_owned(),
                critical: true,
            },
        ]
    );
}

#[test]
fn wrong_san_type_is_rejected() {
    let mut der = CSR_DER.to_vec();
    let name = b"\x82\x11server.keylo.test";
    let offset = der
        .windows(name.len())
        .position(|window| window == name)
        .expect("fixture must contain the DNS SAN");
    der[offset] = 0x81; // RFC822Name is not an accepted SAN type here.

    assert_eq!(
        verify_csr_and_extract_extensions(&der),
        Err(CsrError::Signature)
    );
}

#[test]
fn duplicate_extension_oid_is_rejected() {
    let mut der = CSR_DER.to_vec();
    let eku_oid = b"\x06\x03U\x1d%";
    let san_oid = b"\x06\x03U\x1d\x11";
    let offset = der
        .windows(eku_oid.len())
        .position(|window| window == eku_oid)
        .expect("fixture must contain the EKU OID");
    der[offset..offset + eku_oid.len()].copy_from_slice(san_oid);

    assert_eq!(
        verify_csr_and_extract_extensions(&der),
        Err(CsrError::InvalidAttributes)
    );
}

#[test]
fn unknown_extension_oid_is_rejected() {
    let mut der = CSR_DER.to_vec();
    let key_usage_oid = b"\x06\x03U\x1d\x0f";
    let unknown_oid = b"\x06\x03U\x1dc";
    let offset = der
        .windows(key_usage_oid.len())
        .position(|window| window == key_usage_oid)
        .expect("fixture must contain the KeyUsage OID");
    der[offset..offset + key_usage_oid.len()].copy_from_slice(unknown_oid);

    assert_eq!(
        verify_csr_and_extract_extensions(&der),
        Err(CsrError::InvalidAttributes)
    );
}

#[test]
fn critical_unknown_extension_is_rejected() {
    let mut der = CSR_DER.to_vec();
    let basic_constraints_oid = b"\x06\x03U\x1d\x13";
    let unknown_oid = b"\x06\x03U\x1dc";
    let offset = der
        .windows(basic_constraints_oid.len())
        .position(|window| window == basic_constraints_oid)
        .expect("fixture must contain the critical BasicConstraints OID");
    der[offset..offset + basic_constraints_oid.len()].copy_from_slice(unknown_oid);

    assert_eq!(
        verify_csr_and_extract_extensions(&der),
        Err(CsrError::InvalidAttributes)
    );
}

#[test]
fn tampered_signature_is_rejected() {
    let mut der = CSR_DER.to_vec();
    *der.last_mut().expect("fixture must not be empty") ^= 1;

    assert_eq!(
        verify_csr_and_extract_extensions(&der),
        Err(CsrError::Signature)
    );
}

#[test]
fn trailing_bytes_are_rejected() {
    let mut der = CSR_DER.to_vec();
    der.extend_from_slice(&[0xde, 0xad]);

    assert_eq!(
        verify_csr_and_extract_extensions(&der),
        Err(CsrError::TrailingBytes)
    );
}

#[test]
fn empty_input_is_rejected() {
    assert_eq!(
        verify_csr_and_extract_extensions(&[]),
        Err(CsrError::EmptyInput)
    );
}

#[test]
fn policy_binding_checks_profile_san_eku_key_usage_and_ca_constraints() {
    let server_policy =
        CertificateRequestPolicy::for_profile("example.test", "server", ProfileType::Server, 3_600);
    let server_extensions = VerifiedCsrExtensions {
        dns_names: vec!["api.example.test".to_owned()],
        eku: vec!["serverauth".to_owned()],
        key_usage: vec!["digitalsignature".to_owned()],
        basic_constraints: Some(VerifiedCsrBasicConstraints {
            is_ca: false,
            path_len_constraint: None,
        }),
        ..VerifiedCsrExtensions::default()
    };
    assert!(server_policy
        .validate_csr_extensions(&server_extensions)
        .is_ok());
    let critical_san = VerifiedCsrExtensions {
        extensions: vec![CsrRequestedExtension {
            oid: "2.5.29.17".to_owned(),
            critical: true,
        }],
        ..server_extensions.clone()
    };
    assert_eq!(
        server_policy.validate_csr_extensions(&critical_san),
        Err(PolicyError::InvalidRequest("critical_extension"))
    );

    let wildcard = VerifiedCsrExtensions {
        dns_names: vec!["*.example.test".to_owned()],
        ..server_extensions.clone()
    };
    assert_eq!(
        server_policy.validate_csr_extensions(&wildcard),
        Err(PolicyError::WildcardNotAllowed)
    );
    let wrong_domain = VerifiedCsrExtensions {
        dns_names: vec!["api..example.test".to_owned()],
        ..server_extensions
    };
    assert_eq!(
        server_policy.validate_csr_extensions(&wrong_domain),
        Err(PolicyError::InvalidSan("dns"))
    );

    let machine_policy = CertificateRequestPolicy::for_profile(
        "example.test",
        "machine",
        ProfileType::Machine,
        3_600,
    );
    let machine = VerifiedCsrExtensions {
        uri_sans: vec!["spiffe://example.test/workload/api".to_owned()],
        eku: vec!["clientauth".to_owned()],
        key_usage: vec!["digitalsignature".to_owned()],
        basic_constraints: Some(VerifiedCsrBasicConstraints {
            is_ca: false,
            path_len_constraint: None,
        }),
        ..VerifiedCsrExtensions::default()
    };
    assert!(machine_policy
        .validate_csr_extensions_with_expected_spiffe_uri(
            &machine,
            Some("spiffe://EXAMPLE.TEST/workload/api")
        )
        .is_ok());
    let wrong_trust_domain = VerifiedCsrExtensions {
        uri_sans: vec!["spiffe://other.test/workload/api".to_owned()],
        ..machine.clone()
    };
    assert_eq!(
        machine_policy.validate_csr_extensions(&wrong_trust_domain),
        Err(PolicyError::TrustDomainMismatch)
    );
    let wrong_eku = VerifiedCsrExtensions {
        eku: vec!["serverauth".to_owned()],
        ..machine
    };
    assert_eq!(
        machine_policy.validate_csr_extensions(&wrong_eku),
        Err(PolicyError::EkuMismatch)
    );

    let intermediate_policy = CertificateRequestPolicy::for_profile(
        "example.test",
        "intermediate",
        ProfileType::Intermediate,
        86_400,
    );
    let intermediate = VerifiedCsrExtensions {
        key_usage: vec!["keycertsign".to_owned()],
        basic_constraints: Some(VerifiedCsrBasicConstraints {
            is_ca: true,
            path_len_constraint: Some(0),
        }),
        ..VerifiedCsrExtensions::default()
    };
    assert!(intermediate_policy
        .validate_csr_extensions(&intermediate)
        .is_ok());
}
