use keylo::private_ca_policy::{
    CertificateRequestAttributes, CertificateRequestPolicy, PolicyError, ProfileType,
};
use keylo::private_ca_signer::SignerBoundaryError;

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn attributes() -> CertificateRequestAttributes {
    CertificateRequestAttributes::new("order-1", "service", DIGEST, 3_600)
        .with_dns_names(["api.example.test"])
        .with_eku(["serverAuth"])
        .with_key_usage(["digitalSignature", "keyEncipherment"])
}

fn policy(profile_type: ProfileType) -> CertificateRequestPolicy {
    CertificateRequestPolicy::new("example.test", "profile-1", profile_type, 86_400, false)
}

#[test]
fn private_ca_policy_server_builds_the_restricted_sign_request() {
    let request = policy(ProfileType::Server)
        .validate_and_build(&attributes())
        .expect("server profile should accept DNS SAN");
    assert_eq!(request.trust_domain(), "example.test");
    assert_eq!(request.profile_id(), "profile-1");
    assert_eq!(request.order_id(), "order-1");
    assert_eq!(request.subject(), "service");
    assert_eq!(request.public_key_sha256(), DIGEST);
}

#[test]
fn private_ca_policy_leaf_profiles_reject_ca_and_excess_validity() {
    let mut request = attributes();
    request.is_ca = true;
    assert!(matches!(
        policy(ProfileType::Server).validate(&request),
        Err(PolicyError::CaConstraint)
    ));
    request.is_ca = false;
    request.validity_seconds = 86_401;
    assert!(matches!(
        policy(ProfileType::Server).validate(&request),
        Err(PolicyError::ValidityExceedsMax)
    ));
}

#[test]
fn private_ca_policy_server_rejects_wrong_san_eku_and_all_wildcards() {
    let mut request = attributes().with_spiffe_uri("spiffe://example.test/workload/api");
    assert!(matches!(
        policy(ProfileType::Server).validate(&request),
        Err(PolicyError::UnexpectedSan("server"))
    ));
    request = attributes().with_eku(["clientAuth"]);
    assert!(matches!(
        policy(ProfileType::Server).validate(&request),
        Err(PolicyError::EkuMismatch)
    ));

    for wildcard in ["*.example.test", "api.*.example.test", "*example.test"] {
        let request = attributes().with_dns_names([wildcard]);
        assert!(matches!(
            policy(ProfileType::Server)
                .with_allow_wildcard(true)
                .validate(&request),
            Err(PolicyError::WildcardNotAllowed)
        ));
    }
}

#[test]
fn private_ca_policy_server_dns_sans_require_strict_names_or_ip_addresses() {
    for name in [
        " api.example.test",
        "api.example.test ",
        "-api.example.test",
    ] {
        let request = attributes().with_dns_names([name]);
        assert!(matches!(
            policy(ProfileType::Server).validate(&request),
            Err(PolicyError::InvalidSan("dns"))
        ));
    }
    for name in ["127.0.0.1", "2001:db8::1"] {
        let request = attributes().with_dns_names([name]);
        assert!(policy(ProfileType::Server).validate(&request).is_ok());
    }
}

#[test]
fn private_ca_policy_client_and_machine_profiles_require_matching_spiffe_uri() {
    let request = CertificateRequestAttributes::new("order-1", "workload", DIGEST, 60)
        .with_spiffe_uri("spiffe://example.test/workload/api")
        .with_eku(["clientAuth"])
        .with_key_usage(["digitalSignature"]);
    assert!(policy(ProfileType::Client).validate(&request).is_ok());
    assert!(policy(ProfileType::Machine).validate(&request).is_ok());
    let wrong_domain = request
        .clone()
        .with_spiffe_uri("spiffe://other.test/workload/api");
    assert!(matches!(
        policy(ProfileType::Machine).validate(&wrong_domain),
        Err(PolicyError::TrustDomainMismatch)
    ));
    let missing = CertificateRequestAttributes {
        dns_names: vec!["api.example.test".to_owned()],
        ..request
    };
    assert!(matches!(
        policy(ProfileType::Client).validate(&missing),
        Err(PolicyError::UnexpectedSan("client"))
    ));
}

#[test]
fn private_ca_policy_intermediate_requires_ca_key_usage_and_no_leaf_extensions() {
    let request =
        CertificateRequestAttributes::new("order-1", "Example Intermediate", DIGEST, 86_400)
            .with_key_usage(["keyCertSign", "cRLSign"])
            .with_ca(true);
    assert!(policy(ProfileType::Intermediate).validate(&request).is_ok());

    let with_san = request.clone().with_dns_names(["ca.example.test"]);
    assert!(matches!(
        policy(ProfileType::Intermediate).validate(&with_san),
        Err(PolicyError::UnexpectedSan("intermediate"))
    ));
    let without_ca = request.with_ca(false);
    assert!(matches!(
        policy(ProfileType::Intermediate).validate(&without_ca),
        Err(PolicyError::CaConstraint)
    ));
}

#[test]
fn private_ca_policy_rejects_invalid_profile_and_request_bounds() {
    let invalid_domain =
        CertificateRequestPolicy::new(" example.test", "profile-1", ProfileType::Server, 60, false);
    assert!(matches!(
        invalid_domain.validate(&attributes()),
        Err(PolicyError::InvalidPolicy("trust_domain"))
    ));
    let invalid_max = policy(ProfileType::Server);
    let invalid_max = CertificateRequestPolicy {
        max_validity_seconds: 0,
        ..invalid_max
    };
    assert!(matches!(
        invalid_max.validate(&attributes()),
        Err(PolicyError::InvalidPolicy("max_validity_seconds"))
    ));
    let zero_validity = attributes().with_validity_seconds(0);
    assert!(matches!(
        policy(ProfileType::Server).validate(&zero_validity),
        Err(PolicyError::ValidityExceedsMax)
    ));
}

#[test]
fn private_ca_policy_malformed_request_is_rejected_at_signer_conversion() {
    let request = CertificateRequestAttributes::new("order-1", "service", "bad", 60)
        .with_dns_names(["api.example.test"])
        .with_eku(["serverAuth"])
        .with_key_usage(["digitalSignature"]);
    assert!(matches!(
        policy(ProfileType::Server).validate_and_build(&request),
        Err(PolicyError::SignerBoundary(
            SignerBoundaryError::InvalidDigest
        ))
    ));
}

#[test]
fn private_ca_policy_profile_type_round_trips_persisted_names() {
    for profile in [
        ProfileType::Server,
        ProfileType::Client,
        ProfileType::Machine,
        ProfileType::Intermediate,
    ] {
        assert_eq!(profile.to_string().parse::<ProfileType>(), Ok(profile));
    }
}
