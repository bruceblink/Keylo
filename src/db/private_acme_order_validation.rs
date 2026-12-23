use anyhow::{ensure, Result};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

use crate::models::PrivateAcmeRequestedName;

const MAX_PRIVATE_ACME_ORDER_NAMES: usize = 100;

#[derive(Debug, Clone)]
pub(super) struct PreparedName {
    pub(super) dns_name: String,
    pub(super) grant_id: String,
}

#[derive(Serialize)]
struct CanonicalOrderRequest<'a> {
    trust_domain_id: &'a str,
    account_id: &'a str,
    profile_id: &'a str,
    profile_version: i64,
    issuer_provider_id: &'a str,
    names: Vec<(&'a str, &'a str)>,
}

#[derive(Serialize)]
struct CanonicalProtocolOrderRequest<'a> {
    trust_domain_id: &'a str,
    account_id: &'a str,
    profile_id: &'a str,
    profile_version: i64,
    issuer_provider_id: &'a str,
    dns_names: Vec<&'a str>,
}

pub(super) fn canonical_dns_name(value: &str) -> Result<String> {
    ensure!(
        value.len() >= 3 && value.len() <= 253 && value == value.to_ascii_lowercase(),
        "private_acme_dns_name_not_canonical"
    );
    ensure!(
        value.split('.').count() >= 2
            && value.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label.as_bytes()[0].is_ascii_alphanumeric()
                    && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                    && label.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
            })
            && value.parse::<std::net::IpAddr>().is_err(),
        "private_acme_dns_name_not_canonical"
    );
    Ok(value.to_owned())
}

pub(super) fn required_text(value: &str, field: &'static str, max_length: usize) -> Result<String> {
    ensure!(
        !value.trim().is_empty()
            && value.len() <= max_length
            && !value.chars().any(char::is_control),
        "private_acme_{field}_invalid"
    );
    Ok(value.to_owned())
}

pub(super) fn prepare_names(names: &[PrivateAcmeRequestedName<'_>]) -> Result<Vec<PreparedName>> {
    ensure!(
        !names.is_empty() && names.len() <= MAX_PRIVATE_ACME_ORDER_NAMES,
        "private_acme_order_name_count_invalid"
    );
    let mut prepared = names
        .iter()
        .map(|name| {
            Ok(PreparedName {
                dns_name: canonical_dns_name(name.dns_name)?,
                grant_id: required_text(name.grant_id, "dns_grant_id", 255)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    prepared.sort_by(|left, right| left.dns_name.cmp(&right.dns_name));
    ensure!(
        prepared
            .windows(2)
            .all(|pair| pair[0].dns_name != pair[1].dns_name),
        "private_acme_order_duplicate_dns_name"
    );
    ensure!(
        prepared
            .iter()
            .map(|name| name.grant_id.as_str())
            .collect::<HashSet<_>>()
            .len()
            == prepared.len(),
        "private_acme_order_duplicate_dns_grant"
    );
    Ok(prepared)
}

pub(super) fn names_snapshot(names: &[PreparedName]) -> Value {
    Value::Array(
        names
            .iter()
            .map(|name| json!({"dns_name": name.dns_name, "grant_id": name.grant_id}))
            .collect(),
    )
}

pub(super) fn order_request_digest(
    trust_domain_id: &str,
    account_id: &str,
    profile_id: &str,
    profile_version: i64,
    issuer_provider_id: &str,
    names: &[PreparedName],
) -> Result<String> {
    let canonical = CanonicalOrderRequest {
        trust_domain_id,
        account_id,
        profile_id,
        profile_version,
        issuer_provider_id,
        names: names
            .iter()
            .map(|name| (name.dns_name.as_str(), name.grant_id.as_str()))
            .collect(),
    };
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&canonical)?)))
}

pub(super) fn protocol_order_request_digest(
    trust_domain_id: &str,
    account_id: &str,
    profile_id: &str,
    profile_version: i64,
    issuer_provider_id: &str,
    names: &[PreparedName],
) -> Result<String> {
    let canonical = CanonicalProtocolOrderRequest {
        trust_domain_id,
        account_id,
        profile_id,
        profile_version,
        issuer_provider_id,
        dns_names: names.iter().map(|name| name.dns_name.as_str()).collect(),
    };
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&canonical)?)))
}

#[cfg(test)]
mod tests {
    use super::{canonical_dns_name, order_request_digest, prepare_names};
    use crate::models::PrivateAcmeRequestedName;

    #[test]
    fn canonical_dns_grants_accept_lowercase_alabels() {
        assert_eq!(
            canonical_dns_name("api.example.test").unwrap(),
            "api.example.test"
        );
        assert_eq!(
            canonical_dns_name("xn--bcher-kva.example.test").unwrap(),
            "xn--bcher-kva.example.test"
        );
    }

    #[test]
    fn canonical_dns_grants_reject_ambiguous_or_non_dns_names() {
        for value in [
            "Upper.example.test",
            "*.example.test",
            "example.test.",
            "127.0.0.1",
            "bad_name.example.test",
            "single-label",
            "a..example.test",
            "-bad.example.test",
            "bad-.example.test",
        ] {
            assert!(canonical_dns_name(value).is_err(), "{value}");
        }
    }

    #[test]
    fn order_names_sort_before_digest_and_reject_duplicate_names() {
        let unsorted = [
            PrivateAcmeRequestedName {
                dns_name: "www.example.test",
                grant_id: "grant-www",
            },
            PrivateAcmeRequestedName {
                dns_name: "api.example.test",
                grant_id: "grant-api",
            },
        ];
        let sorted = prepare_names(&unsorted).unwrap();
        assert_eq!(sorted[0].dns_name, "api.example.test");
        assert_eq!(
            order_request_digest("domain-1", "account-1", "profile-1", 3, "issuer-1", &sorted)
                .unwrap(),
            order_request_digest(
                "domain-1",
                "account-1",
                "profile-1",
                3,
                "issuer-1",
                &prepare_names(&[
                    PrivateAcmeRequestedName {
                        dns_name: "api.example.test",
                        grant_id: "grant-api",
                    },
                    PrivateAcmeRequestedName {
                        dns_name: "www.example.test",
                        grant_id: "grant-www",
                    },
                ])
                .unwrap()
            )
            .unwrap()
        );

        assert!(prepare_names(&[
            PrivateAcmeRequestedName {
                dns_name: "api.example.test",
                grant_id: "grant-api",
            },
            PrivateAcmeRequestedName {
                dns_name: "api.example.test",
                grant_id: "grant-other",
            },
        ])
        .is_err());
    }
}
