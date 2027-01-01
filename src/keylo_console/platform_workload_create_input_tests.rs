use super::{CreateWorkload, PrincipalChoice};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, SanType};
use serde_json::json;

fn certificate(uris: &[&str], ca: bool, expired: bool) -> String {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.subject_alt_names = uris
        .iter()
        .map(|uri| SanType::URI((*uri).try_into().unwrap()))
        .collect();
    if ca {
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    }
    if expired {
        params.not_before = rcgen::date_time_ymd(2000, 1, 1);
        params.not_after = rcgen::date_time_ymd(2001, 1, 1);
    }
    params
        .self_signed(&KeyPair::generate().unwrap())
        .unwrap()
        .pem()
}

fn input(pem: &str, principal: serde_json::Value) -> Option<super::ValidatedWorkload> {
    serde_json::from_value::<CreateWorkload>(json!({"certificate_pem":pem,"principal":principal}))
        .ok()?
        .validate()
}

#[test]
fn accepts_only_one_current_non_ca_spiffe_leaf() {
    let leaf = certificate(&["spiffe://example.test/workload/device"], false, false);
    let value = input(&leaf, json!({"type":"existing","principal_id":"device-1"})).unwrap();
    assert_eq!(value.certificate.identity.trust_domain(), "example.test");
    assert_eq!(
        value.certificate.identity.workload_path(),
        "/workload/device"
    );
    assert_eq!(value.certificate.sha256.len(), 64);
    assert!(matches!(value.principal, PrincipalChoice::Existing { .. }));
    for invalid in [
        format!("{leaf}{leaf}"),
        format!("{leaf}-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
        "not a certificate".to_owned(),
        certificate(&["spiffe://example.test/workload/device"], true, false),
        certificate(&["spiffe://example.test/workload/device"], false, true),
        certificate(
            &["spiffe://example.test/a", "spiffe://example.test/b"],
            false,
            false,
        ),
        certificate(&["https://example.test/a"], false, false),
        certificate(&[], false, false),
        format!("{}{leaf}", " ".repeat(32_768)),
    ] {
        assert!(input(
            &invalid,
            json!({"type":"existing","principal_id":"device-1"})
        )
        .is_none());
    }
}

#[test]
fn fingerprint_binds_the_certificate_and_principal_without_pem_formatting() {
    let leaf = certificate(&["spiffe://example.test/a"], false, false);
    let principal = json!({"type":"existing","principal_id":"device-1"});
    let digest = input(&leaf, principal.clone()).unwrap().fingerprint();
    assert_eq!(
        digest,
        input(&format!("\n{leaf}\n"), principal.clone())
            .unwrap()
            .fingerprint()
    );
    assert_ne!(
        digest,
        input(&leaf, json!({"type":"existing","principal_id":"device-2"}))
            .unwrap()
            .fingerprint()
    );
    assert_ne!(
        digest,
        input(
            &certificate(&["spiffe://example.test/a"], false, false),
            principal
        )
        .unwrap()
        .fingerprint()
    );
}

#[test]
fn principal_choice_is_explicit_and_bounded() {
    let leaf = certificate(&["spiffe://example.test/a"], false, false);
    assert!(input(
        &leaf,
        json!({"type":"new_device","display_name":"Device A"})
    )
    .is_some());
    for principal in [
        json!({"type":"existing","principal_id":""}),
        json!({"type":"existing","principal_id":"p","display_name":"changed"}),
        json!({"type":"new_device","display_name":"\n"}),
        json!({"type":"new_device","display_name":"x","principal_id":"p"}),
        json!({"type":"new_service","display_name":"x"}),
    ] {
        assert!(input(&leaf, principal).is_none());
    }
}
