use super::*;

#[test]
fn maximum_schema_bounded_policy_config_round_trips_under_acme_limit() {
    let names = (0..MAX_DNS_NAMES)
        .map(|index| AcmeSignerAuthorizedName {
            dns_name: max_dns_name(index),
            grant_id: format!("{index:03}{}", "\\".repeat(252)),
        })
        .collect();
    let expected = AcmeFinalizeSignerRequest {
        admission_id: padded_identifier(b'a'),
        tenant_id: Some(padded_identifier(b'b')),
        organization_id: Some(padded_identifier(b'c')),
        trust_domain_id: padded_identifier(b'd'),
        account_id: padded_identifier(b'e'),
        order_id: padded_identifier(b'f'),
        profile_id: padded_identifier(b'g'),
        profile_version: 1,
        issuer_provider_id: padded_identifier(b'h'),
        request_sha256: "ab".repeat(32),
        public_key_sha256: "cd".repeat(32),
        subject: "\\".repeat(512),
        names,
        dns_san_critical: true,
        effective_eku: vec!["serverauth".to_owned()],
        effective_key_usage: vec!["digitalsignature".to_owned()],
    };
    expected
        .validate()
        .expect("maximum valid signer request must validate");
    let policy = AcmeFinalizeSignerPolicy { expected };
    let encoded = policy
        .to_config_json()
        .expect("maximum policy must serialize");
    assert!(encoded.len() <= MAX_CONFIG_JSON_BYTES);
    assert_eq!(
        AcmeFinalizeSignerPolicy::from_config_json(&encoded)
            .expect("maximum policy config must parse"),
        policy
    );
    #[cfg(unix)]
    {
        let mut changed_scope = policy.clone();
        changed_scope.expected.profile_version += 1;
        assert_ne!(policy.policy_sha256(), changed_scope.policy_sha256());
    }
}

fn padded_identifier(prefix: u8) -> String {
    format!("{}{}", prefix as char, "\\".repeat(254))
}

fn max_dns_name(index: usize) -> String {
    format!(
        "{}.{}.{}.{:02}{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        index,
        "d".repeat(59)
    )
}
