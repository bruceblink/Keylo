//! PostgreSQL acceptance for the read-only certificate renewal candidate query.

use chrono::{Duration, Utc};
use keylo::{
    db,
    models::{
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        CreateTrustDomainParams, RecordCertificateParams, RegisterIssuerProviderParams,
    },
};
use sha2::Digest;
use sqlx::PgPool;
use uuid::Uuid;

async fn pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for renewal candidate acceptance");
    let pool = db::init_db_pool(&url)
        .await
        .expect("PostgreSQL 17 acceptance pool must connect");
    db::run_migrations(&pool)
        .await
        .expect("PostgreSQL migrations must apply");
    pool
}

async fn organization(pool: &PgPool, suffix: &str) -> (String, String) {
    let tenant = format!("renewal-tenant-{suffix}");
    let organization = format!("renewal-org-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant)
    .bind(format!("{tenant}-slug"))
    .bind("Renewal candidate tenant")
    .execute(pool)
    .await
    .expect("tenant must insert");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization)
    .bind(format!("{organization}-slug"))
    .bind("Renewal candidate organization")
    .bind(&tenant)
    .execute(pool)
    .await
    .expect("organization must insert");
    (tenant, organization)
}

async fn issue(
    pool: &PgPool,
    domain_id: &str,
    profile_id: &str,
    provider_id: &str,
    label: &str,
    as_of: chrono::NaiveDateTime,
    not_after: chrono::NaiveDateTime,
) -> keylo::models::IssuedCertificate {
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: domain_id,
            profile_id,
            issuer_provider_id: Some(provider_id),
            subject: &format!("spiffe://{label}.test/workload/renewal"),
            idempotency_key: &format!("enrollment-{label}"),
        },
    )
    .await
    .expect("enrollment must create");
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: &hex::encode(sha2::Sha256::digest(label.as_bytes())),
            idempotency_key: &format!("order-{label}"),
        },
    )
    .await
    .expect("order must create");
    db::record_issued_certificate(
        pool,
        RecordCertificateParams {
            order_id: &order.id,
            serial_number: &format!("serial-{label}"),
            certificate_sha256: &hex::encode(sha2::Sha256::digest(
                format!("cert-{label}").as_bytes(),
            )),
            subject: &format!("spiffe://{label}.test/workload/renewal"),
            not_before: as_of - Duration::hours(1),
            not_after,
        },
    )
    .await
    .expect("certificate must issue")
}

async fn ca_context(pool: &PgPool, suffix: &str) -> (String, String, String) {
    let (_, organization_id) = organization(pool, suffix).await;
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: Some(&organization_id),
            name: &format!("renewal-{suffix}.test"),
        },
    )
    .await
    .expect("trust domain must create");
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "renewal-machine",
            version: 1,
            profile_type: "machine",
        },
    )
    .await
    .expect("profile must create");
    db::activate_certificate_profile(pool, &profile.id)
        .await
        .expect("profile status must update")
        .expect("profile must exist");
    let provider = db::register_issuer_provider(
        pool,
        RegisterIssuerProviderParams {
            trust_domain_id: &domain.id,
            name: "renewal-synthetic",
            provider_type: "synthetic",
            endpoint: None,
        },
    )
    .await
    .expect("provider must create");
    (domain.id, profile.id, provider.id)
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database"]
async fn renewal_candidates_filter_status_window_order_limit_and_scope() -> anyhow::Result<()> {
    let pool = pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let (domain_a, profile_a, provider_a) = ca_context(&pool, &format!("a-{suffix}")).await;
    let (domain_b, profile_b, provider_b) = ca_context(&pool, &format!("b-{suffix}")).await;
    let as_of = Utc::now().naive_utc();
    let due_a = issue(
        &pool,
        &domain_a,
        &profile_a,
        &provider_a,
        &format!("a-due-{suffix}"),
        as_of,
        as_of + Duration::minutes(10),
    )
    .await;
    let due_b = issue(
        &pool,
        &domain_b,
        &profile_b,
        &provider_b,
        &format!("b-due-{suffix}"),
        as_of,
        as_of + Duration::minutes(20),
    )
    .await;
    let due_b_later = issue(
        &pool,
        &domain_b,
        &profile_b,
        &provider_b,
        &format!("b-due-later-{suffix}"),
        as_of,
        as_of + Duration::minutes(25),
    )
    .await;
    let not_due = issue(
        &pool,
        &domain_a,
        &profile_a,
        &provider_a,
        &format!("a-not-due-{suffix}"),
        as_of,
        as_of + Duration::hours(2),
    )
    .await;
    let expired = issue(
        &pool,
        &domain_a,
        &profile_a,
        &provider_a,
        &format!("a-expired-{suffix}"),
        as_of,
        as_of - Duration::minutes(1),
    )
    .await;
    let revoked = issue(
        &pool,
        &domain_b,
        &profile_b,
        &provider_b,
        &format!("b-revoked-{suffix}"),
        as_of,
        as_of + Duration::minutes(5),
    )
    .await;
    db::revoke_certificate(
        &pool,
        keylo::models::RevokeCertificateParams {
            certificate_id: &revoked.id,
            reason: "renewal candidate acceptance",
        },
    )
    .await?
    .expect("revocation must be recorded");
    let superseded = issue(
        &pool,
        &domain_b,
        &profile_b,
        &provider_b,
        &format!("b-superseded-{suffix}"),
        as_of,
        as_of + Duration::minutes(15),
    )
    .await;
    sqlx::query("UPDATE issued_certificates SET status = 'superseded' WHERE id = $1")
        .bind(&superseded.id)
        .execute(&pool)
        .await?;

    let candidates =
        db::list_certificates_due_for_renewal(&pool, as_of, Duration::minutes(30), 10).await?;
    assert_eq!(
        candidates
            .iter()
            .map(|row| row.id.as_str())
            .collect::<Vec<_>>(),
        vec![
            due_a.id.as_str(),
            due_b.id.as_str(),
            due_b_later.id.as_str()
        ]
    );
    assert!(candidates.iter().any(|row| row.tenant_id.is_some()));
    assert!(!candidates.iter().any(|row| row.id == not_due.id));
    assert!(!candidates.iter().any(|row| row.id == expired.id));
    assert!(!candidates.iter().any(|row| row.id == revoked.id));
    assert!(!candidates.iter().any(|row| row.id == superseded.id));

    let limited =
        db::list_certificates_due_for_renewal(&pool, as_of, Duration::minutes(30), 2).await?;
    assert_eq!(limited.len(), 2);
    assert_eq!(limited[0].id, due_a.id);
    assert_eq!(limited[1].id, due_b.id);
    assert!(
        db::list_certificates_due_for_renewal(&pool, as_of, -Duration::minutes(1), 10,)
            .await
            .is_err()
    );
    assert!(
        db::list_certificates_due_for_renewal(&pool, as_of, Duration::minutes(30), 0)
            .await
            .is_err()
    );
    Ok(())
}
