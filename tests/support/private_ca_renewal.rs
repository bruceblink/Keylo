use anyhow::Context;
use chrono::{Duration, NaiveDateTime};
use keylo::db;
use keylo::models::{
    CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
    CreateTrustDomainParams, RecordCertificateParams, RegisterIssuerProviderParams,
};
use sha2::Digest;
use sqlx::PgPool;
use uuid::Uuid;

fn database_url_for_name(database_url: &str, database_name: &str) -> anyhow::Result<String> {
    let mut url = url::Url::parse(database_url)?;
    url.set_path(&format!("/{database_name}"));
    Ok(url.to_string())
}

fn assert_generated_database_name(name: &str) {
    let suffix = name
        .strip_prefix("keylo_private_ca_renewal_")
        .expect("only generated renewal databases may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

pub(crate) async fn fresh_database() -> anyhow::Result<(String, String, PgPool)> {
    let configured_url = std::env::var("TEST_DATABASE_URL")
        .context("TEST_DATABASE_URL must point to PostgreSQL 17")?;
    let maintenance_url = database_url_for_name(&configured_url, "postgres")?;
    let database_name = format!("keylo_private_ca_renewal_{}", Uuid::new_v4().simple());
    assert_generated_database_name(&database_name);
    let database_url = database_url_for_name(&configured_url, &database_name)?;
    let maintenance = db::init_db_pool(&maintenance_url).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{database_name}\""
    )))
    .execute(&maintenance)
    .await?;
    maintenance.close().await;
    Ok((
        maintenance_url,
        database_name,
        db::init_db_pool(&database_url).await?,
    ))
}

pub(crate) async fn drop_database(
    maintenance_url: &str,
    database_name: &str,
) -> anyhow::Result<()> {
    assert_generated_database_name(database_name);
    let maintenance = db::init_db_pool(maintenance_url).await?;
    sqlx::query(
        "SELECT pg_terminate_backend(pid)
         FROM pg_stat_activity
         WHERE datname = $1 AND pid <> pg_backend_pid()",
    )
    .bind(database_name)
    .execute(&maintenance)
    .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS \"{database_name}\""
    )))
    .execute(&maintenance)
    .await?;
    maintenance.close().await;
    Ok(())
}

pub(crate) fn fixed_time(value: &str) -> NaiveDateTime {
    NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S")
        .expect("fixed acceptance timestamp must parse")
}

pub(crate) async fn revalidation_context(
    pool: &PgPool,
    suffix: &str,
    as_of: NaiveDateTime,
    not_after: NaiveDateTime,
) -> anyhow::Result<keylo::models::IssuedCertificate> {
    revalidation_context_with_root(pool, suffix, as_of, not_after, None).await
}

pub(crate) async fn revalidation_context_with_root(
    pool: &PgPool,
    suffix: &str,
    as_of: NaiveDateTime,
    not_after: NaiveDateTime,
    root: Option<&str>,
) -> anyhow::Result<keylo::models::IssuedCertificate> {
    let tenant_id = format!("renewal-live-tenant-{suffix}");
    let organization_id = format!("renewal-live-org-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind("Renewal live revalidation tenant")
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind("Renewal live revalidation organization")
    .bind(&tenant_id)
    .execute(pool)
    .await?;
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: Some(&organization_id),
            name: &format!("renewal-live-{suffix}.test"),
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "renewal-live-profile",
            version: 1,
            profile_type: "machine",
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id)
        .await?
        .expect("profile must exist");
    let provider = db::register_issuer_provider_with_trusted_root(
        pool,
        RegisterIssuerProviderParams {
            trust_domain_id: &domain.id,
            name: "renewal-live-provider",
            provider_type: "external",
            endpoint: None,
        },
        root,
    )
    .await?;
    let subject = format!("spiffe://{suffix}.test/workload/renewal");
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: &domain.id,
            profile_id: &profile.id,
            issuer_provider_id: Some(&provider.id),
            subject: &subject,
            idempotency_key: &format!("renewal-live-enrollment-{suffix}"),
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: &hex::encode(sha2::Sha256::digest(suffix.as_bytes())),
            idempotency_key: &format!("renewal-live-order-{suffix}"),
        },
    )
    .await?;
    db::record_issued_certificate(
        pool,
        RecordCertificateParams {
            order_id: &order.id,
            serial_number: &format!("renewal-live-serial-{suffix}"),
            certificate_sha256: &hex::encode(sha2::Sha256::digest(
                format!("renewal-live-certificate-{suffix}").as_bytes(),
            )),
            subject: &subject,
            not_before: as_of - Duration::hours(1),
            not_after,
        },
    )
    .await
}
