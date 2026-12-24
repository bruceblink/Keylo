#[path = "support/private_acme_finalize.rs"]
mod finalize_support;

use keylo::private_acme_finalize::verify_acme_finalize_csr;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyUsagePurpose, SanType,
};

#[test]
fn instant_acme_shaped_san_only_csr_uses_server_defaults() {
    let der = finalize_support::instant_acme_shape_csr(vec![
        "api.example.test".to_owned(),
        "www.example.test".to_owned(),
    ])
    .expect("test CSR generation must succeed");

    let verified = verify_acme_finalize_csr(&der).expect("standard SAN-only CSR must pass");
    assert!(verified.request().subject().is_empty());
    assert_eq!(verified.requested_extensions().dns_names().len(), 2);
    assert!(verified.requested_extensions().eku().is_empty());
    assert!(verified.requested_extensions().key_usage().is_empty());
    assert!(verified
        .requested_extensions()
        .basic_constraints()
        .is_none());
    assert_eq!(verified.effective_eku(), &["serverauth"]);
    assert_eq!(verified.effective_key_usage(), &["digitalsignature"]);
    assert!(verified
        .requested_extensions()
        .extensions()
        .iter()
        .any(|extension| extension.oid() == "2.5.29.17" && extension.critical()));

    verified
        .verify_order_names(&["www.example.test".to_owned(), "api.example.test".to_owned()])
        .expect("SAN order must not affect exact-set matching");
}

#[test]
fn finalize_csr_rejects_missing_and_extra_order_names() {
    let der = finalize_support::instant_acme_shape_csr(vec!["api.example.test".to_owned()])
        .expect("test CSR generation must succeed");
    let verified = verify_acme_finalize_csr(&der).expect("well-formed CSR must pass parsing");

    assert!(verified
        .verify_order_names(&["api.example.test".to_owned(), "www.example.test".to_owned()])
        .is_err());
    assert!(verified
        .verify_order_names(&["api.example.test".to_owned(), "api.example.test".to_owned()])
        .is_err());
}

#[test]
fn finalize_csr_rejects_wildcards_and_invalid_signatures() {
    let wildcard = finalize_support::instant_acme_shape_csr(vec!["*.example.test".to_owned()])
        .expect("rcgen should encode a wildcard DNS SAN");
    assert!(verify_acme_finalize_csr(&wildcard)
        .expect_err("wildcard SAN must be rejected")
        .to_string()
        .contains("wildcard_not_allowed"));

    let mut tampered =
        finalize_support::instant_acme_shape_csr(vec!["api.example.test".to_owned()])
            .expect("test CSR generation must succeed");
    *tampered.last_mut().expect("CSR has DER bytes") ^= 1;
    assert!(verify_acme_finalize_csr(&tampered).is_err());
}

#[test]
fn finalize_csr_rejects_ip_uri_ca_and_wrong_explicit_usage() {
    let mut ip_params = CertificateParams::new(vec!["api.example.test".to_owned()])
        .expect("DNS parameters must be valid");
    ip_params.subject_alt_names.push(SanType::IpAddress(
        "192.0.2.10".parse().expect("valid test IP"),
    ));
    let ip_csr = finalize_support::csr_from_params(ip_params).expect("IP CSR must encode");
    assert!(verify_acme_finalize_csr(&ip_csr)
        .expect_err("IP SAN must be rejected")
        .to_string()
        .contains("san_type_unsupported"));

    let mut uri_params = CertificateParams::new(vec!["api.example.test".to_owned()])
        .expect("DNS parameters must be valid");
    uri_params.subject_alt_names.push(SanType::URI(
        "https://service.example.test"
            .try_into()
            .expect("valid test URI"),
    ));
    let uri_csr = finalize_support::csr_from_params(uri_params).expect("URI CSR must encode");
    assert!(verify_acme_finalize_csr(&uri_csr)
        .expect_err("URI SAN must be rejected")
        .to_string()
        .contains("san_type_unsupported"));

    let mut ca_params = CertificateParams::new(vec!["api.example.test".to_owned()])
        .expect("DNS parameters must be valid");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_csr = finalize_support::csr_from_params(ca_params).expect("CA CSR must encode");
    assert!(verify_acme_finalize_csr(&ca_csr)
        .expect_err("CA basic constraints must be rejected")
        .to_string()
        .contains("ca_constraints_not_allowed"));

    let mut eku_params = CertificateParams::new(vec!["api.example.test".to_owned()])
        .expect("DNS parameters must be valid");
    eku_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let eku_csr = finalize_support::csr_from_params(eku_params).expect("EKU CSR must encode");
    assert!(verify_acme_finalize_csr(&eku_csr)
        .expect_err("wrong explicit EKU must be rejected")
        .to_string()
        .contains("server_profile_mismatch"));

    let mut usage_params = CertificateParams::new(vec!["api.example.test".to_owned()])
        .expect("DNS parameters must be valid");
    usage_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let usage_csr =
        finalize_support::csr_from_params(usage_params).expect("KeyUsage CSR must encode");
    assert!(verify_acme_finalize_csr(&usage_csr)
        .expect_err("CA signing usage must be rejected")
        .to_string()
        .contains("server_profile_mismatch"));
}

#[test]
fn common_name_must_match_an_order_identifier_when_it_is_a_dns_name() {
    let mut matching = CertificateParams::new(vec!["api.example.test".to_owned()])
        .expect("DNS parameters must be valid");
    matching.distinguished_name = DistinguishedName::new();
    matching
        .distinguished_name
        .push(DnType::CommonName, "API.EXAMPLE.TEST");
    let matching_csr =
        finalize_support::csr_from_params(matching).expect("matching common name CSR must encode");
    let matching_csr =
        verify_acme_finalize_csr(&matching_csr).expect("matching DNS common name must pass");
    matching_csr
        .verify_order_names(&["api.example.test".to_owned()])
        .expect("common name must match one exact SAN identifier");

    let mut mismatched = CertificateParams::new(vec!["api.example.test".to_owned()])
        .expect("DNS parameters must be valid");
    mismatched.distinguished_name = DistinguishedName::new();
    mismatched
        .distinguished_name
        .push(DnType::CommonName, "other.example.test");
    let mismatched_csr = finalize_support::csr_from_params(mismatched)
        .expect("mismatched common name CSR must encode");
    let mismatched_csr =
        verify_acme_finalize_csr(&mismatched_csr).expect("well-formed CSR must pass parsing");
    assert!(mismatched_csr
        .verify_order_names(&["api.example.test".to_owned()])
        .is_err());
}
