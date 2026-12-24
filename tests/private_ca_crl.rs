//! Metadata-only CRL source snapshot tests.

use chrono::Duration;
use keylo::{
    db,
    models::{
        CertificateRevocationListEntry, CertificateRevocationListSnapshot,
        CertificateRevocationListSnapshotError, CreateCertificateOrderParams,
        CreateCertificateProfileParams, CreateEnrollmentParams, CreateTrustDomainParams,
        RecordCertificateParams, RegisterIssuerProviderParams,
    },
};
use sha2::Digest;
use sqlx::PgPool;
use uuid::Uuid;

#[path = "support/private_ca_crl.rs"]
mod private_ca_support;

use private_ca_support::{drop_database, fixed_time, fresh_database};

#[test]
fn crl_snapshot_serializes_metadata_and_sorts_ties() {
    let revoked_at = fixed_time("2026-12-25T17:30:00");
    let entry = |id: &str| CertificateRevocationListEntry {
        id: id.to_owned(),
        tenant_id: Some("tenant-1".to_owned()),
        organization_id: Some("organization-1".to_owned()),
        trust_domain_id: "domain-1".to_owned(),
        trust_domain: "example.test".to_owned(),
        certificate_id: format!("certificate-{id}"),
        serial_number: format!("serial-{id}"),
        certificate_sha256: "a".repeat(64),
        revoked_at,
        reason: "keyCompromise".to_owned(),
    };
    let snapshot = CertificateRevocationListSnapshot::new(
        "domain-1".to_owned(),
        "example.test".to_owned(),
        Some("tenant-1".to_owned()),
        Some("organization-1".to_owned()),
        vec![entry("revocation-b"), entry("revocation-a")],
    );

    assert_eq!(
        snapshot
            .entries
            .iter()
            .map(|entry| entry.id.as_str())
            .collect::<Vec<_>>(),
        vec!["revocation-a", "revocation-b"]
    );
    let encoded = serde_json::to_value(&snapshot).expect("CRL snapshot must serialize");
    assert_eq!(encoded["trust_domain"], "example.test");
    assert_eq!(
        encoded["entries"][0]["certificate_id"],
        "certificate-revocation-a"
    );
    for forbidden in ["cert_bytes", "certificate_pem", "der", "csr", "private_key"] {
        assert!(!encoded.to_string().contains(forbidden));
    }
}

#[test]
fn crl_snapshot_fingerprint_is_deterministic_and_changes_with_metadata() {
    let revoked_at = fixed_time("2026-12-25T17:30:00");
    let entry = |id: &str| CertificateRevocationListEntry {
        id: id.to_owned(),
        tenant_id: Some("tenant-1".to_owned()),
        organization_id: Some("organization-1".to_owned()),
        trust_domain_id: "domain-1".to_owned(),
        trust_domain: "example.test".to_owned(),
        certificate_id: format!("certificate-{id}"),
        serial_number: format!("serial-{id}"),
        certificate_sha256: "a".repeat(64),
        revoked_at,
        reason: "keyCompromise".to_owned(),
    };
    let snapshot_a = CertificateRevocationListSnapshot::new(
        "domain-1".to_owned(),
        "example.test".to_owned(),
        Some("tenant-1".to_owned()),
        Some("organization-1".to_owned()),
        vec![entry("revocation-b"), entry("revocation-a")],
    );
    let snapshot_b = CertificateRevocationListSnapshot::new(
        "domain-1".to_owned(),
        "example.test".to_owned(),
        Some("tenant-1".to_owned()),
        Some("organization-1".to_owned()),
        vec![entry("revocation-a"), entry("revocation-b")],
    );

    assert_eq!(snapshot_a.validate(), Ok(()));
    let fingerprint = snapshot_a
        .canonical_sha256()
        .expect("valid snapshot must fingerprint");
    assert_eq!(fingerprint.len(), 64);
    assert!(fingerprint
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    assert_eq!(
        fingerprint,
        snapshot_b
            .canonical_sha256()
            .expect("same metadata must fingerprint identically")
    );

    let mut changed = snapshot_a.clone();
    changed.entries[0].reason = "cessationOfOperation".to_owned();
    assert_ne!(
        fingerprint,
        changed
            .canonical_sha256()
            .expect("changed valid metadata must fingerprint")
    );
}

#[test]
fn crl_snapshot_validation_rejects_scope_digest_order_and_required_field_errors() {
    let revoked_at = fixed_time("2026-12-25T17:30:00");
    let entry = |id: &str| CertificateRevocationListEntry {
        id: id.to_owned(),
        tenant_id: Some("tenant-1".to_owned()),
        organization_id: Some("organization-1".to_owned()),
        trust_domain_id: "domain-1".to_owned(),
        trust_domain: "example.test".to_owned(),
        certificate_id: format!("certificate-{id}"),
        serial_number: format!("serial-{id}"),
        certificate_sha256: "a".repeat(64),
        revoked_at,
        reason: "keyCompromise".to_owned(),
    };
    let valid = CertificateRevocationListSnapshot::new(
        "domain-1".to_owned(),
        "example.test".to_owned(),
        Some("tenant-1".to_owned()),
        Some("organization-1".to_owned()),
        vec![entry("revocation-a"), entry("revocation-b")],
    );

    let mut snapshot_scope = valid.clone();
    snapshot_scope.trust_domain_id.clear();
    assert_eq!(
        snapshot_scope.validate(),
        Err(CertificateRevocationListSnapshotError::SnapshotScopeInvalid("trust_domain_id"))
    );

    let mut entry_scope = valid.clone();
    entry_scope.entries[0].trust_domain_id = "domain-2".to_owned();
    assert_eq!(
        entry_scope.validate(),
        Err(CertificateRevocationListSnapshotError::EntryScopeMismatch(
            "trust_domain_id"
        ))
    );

    let mut entry_domain = valid.clone();
    entry_domain.entries[0].trust_domain = "other.test".to_owned();
    assert_eq!(
        entry_domain.validate(),
        Err(CertificateRevocationListSnapshotError::EntryDomainMismatch)
    );

    let mut digest = valid.clone();
    digest.entries[0].certificate_sha256 = "A".repeat(64);
    assert_eq!(
        digest.validate(),
        Err(CertificateRevocationListSnapshotError::DigestInvalid)
    );

    let unsorted = CertificateRevocationListSnapshot {
        entries: vec![entry("revocation-b"), entry("revocation-a")],
        ..valid.clone()
    };
    assert_eq!(
        unsorted.canonical_sha256(),
        Err(CertificateRevocationListSnapshotError::EntryOrderInvalid)
    );

    let mut required = valid;
    required.entries[0].reason.clear();
    assert_eq!(
        required.validate(),
        Err(CertificateRevocationListSnapshotError::EntryFieldInvalid(
            "reason"
        ))
    );
}

#[test]
fn crl_snapshot_validation_rejects_duplicate_serials_across_sources() {
    let revoked_at = fixed_time("2026-12-25T17:30:00");
    let entry = |id: &str, certificate_id: &str| CertificateRevocationListEntry {
        id: id.to_owned(),
        tenant_id: Some("tenant-1".to_owned()),
        organization_id: Some("organization-1".to_owned()),
        trust_domain_id: "domain-1".to_owned(),
        trust_domain: "example.test".to_owned(),
        certificate_id: certificate_id.to_owned(),
        serial_number: "01".to_owned(),
        certificate_sha256: "a".repeat(64),
        revoked_at,
        reason: "keyCompromise".to_owned(),
    };
    let snapshot = CertificateRevocationListSnapshot::new(
        "domain-1".to_owned(),
        "example.test".to_owned(),
        Some("tenant-1".to_owned()),
        Some("organization-1".to_owned()),
        vec![
            entry("private-ca-revocation:one", "private-ca-certificate:one"),
            entry(
                "private-acme-revocation:two",
                "private-acme-certificate:two",
            ),
        ],
    );

    assert_eq!(
        snapshot.validate(),
        Err(CertificateRevocationListSnapshotError::DuplicateSerial)
    );
    assert_eq!(
        snapshot.canonical_sha256(),
        Err(CertificateRevocationListSnapshotError::DuplicateSerial)
    );
}

async fn organization(pool: &PgPool, suffix: &str) -> anyhow::Result<(String, String)> {
    let tenant_id = format!("crl-tenant-{suffix}");
    let organization_id = format!("crl-organization-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind("CRL acceptance tenant")
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind("CRL acceptance organization")
    .bind(&tenant_id)
    .execute(pool)
    .await?;
    Ok((tenant_id, organization_id))
}

async fn ca_context(pool: &PgPool, suffix: &str) -> anyhow::Result<(String, String, String)> {
    let (_, organization_id) = organization(pool, suffix).await?;
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: Some(&organization_id),
            name: &format!("crl-{suffix}.test"),
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "crl-machine",
            version: 1,
            profile_type: "machine",
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id)
        .await?
        .expect("CRL profile must exist");
    let provider = db::register_issuer_provider(
        pool,
        RegisterIssuerProviderParams {
            trust_domain_id: &domain.id,
            name: "crl-synthetic",
            provider_type: "synthetic",
            endpoint: None,
        },
    )
    .await?;
    Ok((domain.id, profile.id, provider.id))
}

async fn issue(
    pool: &PgPool,
    domain_id: &str,
    profile_id: &str,
    provider_id: &str,
    suffix: &str,
) -> anyhow::Result<keylo::models::IssuedCertificate> {
    let subject = format!("spiffe://{suffix}.test/workload/crl");
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: domain_id,
            profile_id,
            issuer_provider_id: Some(provider_id),
            subject: &subject,
            idempotency_key: &format!("crl-enrollment-{suffix}"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: &hex::encode(sha2::Sha256::digest(suffix.as_bytes())),
            idempotency_key: &format!("crl-order-{suffix}"),
        },
    )
    .await?;
    let as_of = fixed_time("2026-12-25T17:30:00");
    db::record_issued_certificate(
        pool,
        RecordCertificateParams {
            order_id: &order.id,
            serial_number: &format!("crl-serial-{suffix}"),
            certificate_sha256: &hex::encode(sha2::Sha256::digest(
                format!("crl-certificate-{suffix}").as_bytes(),
            )),
            subject: &subject,
            not_before: as_of - Duration::hours(1),
            not_after: as_of + Duration::hours(1),
        },
    )
    .await
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database"]
async fn crl_snapshot_filters_active_domain_scope_and_revocation_state() -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        let suffix = Uuid::new_v4().simple().to_string();
        let (domain_a, profile_a, provider_a) = ca_context(&pool, &format!("a-{suffix}")).await?;
        let (domain_b, profile_b, provider_b) = ca_context(&pool, &format!("b-{suffix}")).await?;
        let revoked_a_first = issue(
            &pool,
            &domain_a,
            &profile_a,
            &provider_a,
            &format!("a-first-{suffix}"),
        )
        .await?;
        let revoked_a_second = issue(
            &pool,
            &domain_a,
            &profile_a,
            &provider_a,
            &format!("a-second-{suffix}"),
        )
        .await?;
        let unrevoked_a = issue(
            &pool,
            &domain_a,
            &profile_a,
            &provider_a,
            &format!("a-live-{suffix}"),
        )
        .await?;
        let revoked_b = issue(
            &pool,
            &domain_b,
            &profile_b,
            &provider_b,
            &format!("b-revoked-{suffix}"),
        )
        .await?;
        let first_revocation = db::revoke_certificate(
            &pool,
            keylo::models::RevokeCertificateParams {
                certificate_id: &revoked_a_first.id,
                reason: "keyCompromise",
            },
        )
        .await?
        .expect("first revocation must be recorded");
        let second_revocation = db::revoke_certificate(
            &pool,
            keylo::models::RevokeCertificateParams {
                certificate_id: &revoked_a_second.id,
                reason: "cessationOfOperation",
            },
        )
        .await?
        .expect("second revocation must be recorded");
        db::revoke_certificate(
            &pool,
            keylo::models::RevokeCertificateParams {
                certificate_id: &revoked_b.id,
                reason: "keyCompromise",
            },
        )
        .await?
        .expect("other-domain revocation must be recorded");

        let snapshot = db::list_certificate_revocation_list_snapshot(&pool, &domain_a).await?;
        assert_eq!(snapshot.trust_domain_id, domain_a);
        assert!(snapshot.trust_domain.starts_with("crl-a-"));
        assert_eq!(snapshot.entries.len(), 2);
        let expected = if first_revocation.revoked_at <= second_revocation.revoked_at {
            [revoked_a_first.id.as_str(), revoked_a_second.id.as_str()]
        } else {
            [revoked_a_second.id.as_str(), revoked_a_first.id.as_str()]
        };
        assert_eq!(
            snapshot
                .entries
                .iter()
                .map(|entry| entry.certificate_id.as_str())
                .collect::<Vec<_>>(),
            expected
        );
        assert!(snapshot.entries.iter().all(|entry| {
            entry.tenant_id == snapshot.tenant_id
                && entry.organization_id == snapshot.organization_id
                && entry.trust_domain_id == snapshot.trust_domain_id
        }));
        assert!(!snapshot
            .entries
            .iter()
            .any(|entry| entry.certificate_id == unrevoked_a.id));
        assert!(!snapshot
            .entries
            .iter()
            .any(|entry| entry.certificate_id == revoked_b.id));

        let empty_domain = ca_context(&pool, &format!("empty-{suffix}")).await?.0;
        let empty = db::list_certificate_revocation_list_snapshot(&pool, &empty_domain).await?;
        assert!(empty.entries.is_empty());

        sqlx::query("UPDATE trust_domains SET status = 'disabled' WHERE id = $1")
            .bind(&domain_a)
            .execute(&pool)
            .await?;
        let disabled = db::list_certificate_revocation_list_snapshot(&pool, &domain_a)
            .await
            .expect_err("disabled trust domain must fail closed");
        assert_eq!(disabled.to_string(), "private_ca_trust_domain_not_active");
        let missing = db::list_certificate_revocation_list_snapshot(&pool, "missing-domain")
            .await
            .expect_err("unknown trust domain must fail closed");
        assert_eq!(missing.to_string(), "private_ca_trust_domain_not_active");
        let invalid = db::list_certificate_revocation_list_snapshot(&pool, "  ")
            .await
            .expect_err("blank trust domain must fail closed");
        assert_eq!(invalid.to_string(), "private_ca_trust_domain_id_invalid");
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    result
}
