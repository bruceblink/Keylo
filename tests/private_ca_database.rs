use chrono::{Duration, Utc};
use keylo::{
    db,
    models::{
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        CreateTrustDomainParams, RecordCertificateParams, RegisterIssuerProviderParams,
        RevokeCertificateParams,
    },
    private_ca_signer::{CertificateSignRequest, RestrictedCertificateSigner, SignerBoundaryError},
};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::str::FromStr;
use uuid::Uuid;

const MIGRATION: &str = include_str!("../migrations/20261225160000_add_private_ca_core.sql");

async fn admin_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for private CA acceptance");
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL acceptance database");
    db::run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

async fn organization(pool: &PgPool, suffix: &str) -> (String, String) {
    let tenant_id = format!("private-ca-tenant-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind("Private CA acceptance Tenant")
    .execute(pool)
    .await
    .expect("create acceptance tenant");
    let organization_id = format!("private-ca-org-{suffix}");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind("Private CA acceptance organization")
    .bind(&tenant_id)
    .execute(pool)
    .await
    .expect("create acceptance organization");
    (tenant_id, organization_id)
}

async fn create_runtime_role(pool: &PgPool, role: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE \"{role}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
         GRANT USAGE ON SCHEMA public TO \"{role}\";
         GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO \"{role}\";
         GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO \"{role}\";"
    )))
    .execute(pool)
    .await
    .expect("create private CA runtime role");
}

async fn drop_runtime_role(pool: &PgPool, role: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP OWNED BY \"{role}\"; DROP ROLE IF EXISTS \"{role}\";"
    )))
    .execute(pool)
    .await
    .expect("drop private CA runtime role");
}

struct RejectingSigner;

impl RestrictedCertificateSigner for RejectingSigner {
    fn sign(
        &self,
        _request: &CertificateSignRequest,
    ) -> Result<keylo::private_ca_signer::CertificateSignResult, SignerBoundaryError> {
        Err(SignerBoundaryError::Unavailable)
    }
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the T4.1 acceptance step"]
async fn private_ca_core_records_enforce_scope_idempotency_and_lifecycle() -> anyhow::Result<()> {
    let pool = admin_pool().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(MIGRATION))
        .execute(&pool)
        .await
        .expect("private CA migration must be rerunnable");

    let suffix = Uuid::new_v4().simple().to_string();
    let (_tenant_id, organization_id) = organization(&pool, &suffix).await;
    let domain_name = format!("ca-{suffix}.test");
    let platform_domain = db::create_trust_domain(
        &pool,
        CreateTrustDomainParams {
            organization_id: None,
            name: &domain_name,
        },
    )
    .await?;
    assert_eq!(platform_domain.status, "active");
    assert!(db::create_trust_domain(
        &pool,
        CreateTrustDomainParams {
            organization_id: None,
            name: &domain_name,
        },
    )
    .await
    .is_err());

    let org_domain_name = format!("org-{suffix}.test");
    let org_domain = db::create_trust_domain(
        &pool,
        CreateTrustDomainParams {
            organization_id: Some(&organization_id),
            name: &org_domain_name,
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        &pool,
        CreateCertificateProfileParams {
            trust_domain_id: &org_domain.id,
            name: "machine-leaf",
            version: 1,
            profile_type: "machine",
        },
    )
    .await?;
    assert_eq!(profile.status, "draft");
    db::activate_certificate_profile(&pool, &profile.id)
        .await?
        .expect("profile must activate");
    assert!(
        sqlx::query("UPDATE certificate_profiles SET version = 2 WHERE id = $1")
            .bind(&profile.id)
            .execute(&pool)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("UPDATE trust_domains SET name = 'changed.test' WHERE id = $1")
            .bind(&org_domain.id)
            .execute(&pool)
            .await
            .is_err()
    );
    assert!(db::create_certificate_profile(
        &pool,
        CreateCertificateProfileParams {
            trust_domain_id: "missing-domain",
            name: "invalid",
            version: 1,
            profile_type: "machine",
        },
    )
    .await
    .is_err());

    let provider = db::register_issuer_provider(
        &pool,
        RegisterIssuerProviderParams {
            trust_domain_id: &org_domain.id,
            name: "synthetic-provider",
            provider_type: "synthetic",
            endpoint: None,
        },
    )
    .await?;
    let enrollment_params = CreateEnrollmentParams {
        trust_domain_id: &org_domain.id,
        profile_id: &profile.id,
        issuer_provider_id: Some(&provider.id),
        subject: "spiffe://example.test/workload/private-ca",
        idempotency_key: "enrollment-1",
    };
    let enrollment = db::create_enrollment(&pool, enrollment_params).await?;
    let duplicate_enrollment = db::create_enrollment(&pool, enrollment_params).await?;
    assert_eq!(enrollment.id, duplicate_enrollment.id);
    assert!(db::create_enrollment(
        &pool,
        CreateEnrollmentParams {
            subject: "different-subject",
            ..enrollment_params
        },
    )
    .await
    .is_err());

    let order_params = CreateCertificateOrderParams {
        enrollment_id: &enrollment.id,
        request_digest: &"11".repeat(32),
        idempotency_key: "order-1",
    };
    let order = db::create_certificate_order(&pool, order_params).await?;
    let duplicate_order = db::create_certificate_order(&pool, order_params).await?;
    assert_eq!(order.id, duplicate_order.id);
    assert!(
        sqlx::query("UPDATE certificate_orders SET request_digest = $2 WHERE id = $1",)
            .bind(&order.id)
            .bind("22".repeat(32))
            .execute(&pool)
            .await
            .is_err()
    );
    assert!(db::create_certificate_order(
        &pool,
        CreateCertificateOrderParams {
            request_digest: &"22".repeat(32),
            ..order_params
        },
    )
    .await
    .is_err());

    let now = Utc::now().naive_utc();
    let certificate = db::record_issued_certificate(
        &pool,
        RecordCertificateParams {
            order_id: &order.id,
            serial_number: "serial-1",
            certificate_sha256: &"aa".repeat(32),
            subject: "spiffe://example.test/workload/private-ca",
            not_before: now - Duration::minutes(1),
            not_after: now + Duration::hours(1),
        },
    )
    .await?;
    assert_eq!(certificate.status, "issued");
    assert!(
        sqlx::query("UPDATE issued_certificates SET serial_number = 'changed' WHERE id = $1")
            .bind(&certificate.id)
            .execute(&pool)
            .await
            .is_err()
    );
    let revocation = db::revoke_certificate(
        &pool,
        RevokeCertificateParams {
            certificate_id: &certificate.id,
            reason: "acceptance",
        },
    )
    .await?
    .expect("revocation must be recorded");
    assert_eq!(revocation.certificate_id, certificate.id);
    let repeated = db::revoke_certificate(
        &pool,
        RevokeCertificateParams {
            certificate_id: &certificate.id,
            reason: "different reason",
        },
    )
    .await?
    .expect("revocation must be idempotent");
    assert_eq!(repeated.id, revocation.id);
    assert_eq!(
        db::get_issued_certificate(&pool, &certificate.id)
            .await?
            .unwrap()
            .status,
        "revoked"
    );

    let disabled = db::disable_trust_domain(&pool, &org_domain.id)
        .await?
        .expect("domain must disable");
    assert_eq!(disabled.status, "disabled");
    assert!(db::create_certificate_profile(
        &pool,
        CreateCertificateProfileParams {
            trust_domain_id: &org_domain.id,
            name: "after-disabled",
            version: 1,
            profile_type: "machine",
        },
    )
    .await
    .is_err());

    let role = format!("private_ca_rls_{}", Uuid::new_v4().simple());
    create_runtime_role(&pool, &role).await;
    let database_url = std::env::var("TEST_DATABASE_URL")?;
    let options = PgConnectOptions::from_str(&database_url)?.options([("role", role.as_str())]);
    let scoped = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await?;
    let mut transaction = scoped.begin().await?;
    sqlx::query(
        "SELECT set_config('keylo.scope', 'tenant', true),
                set_config('keylo.tenant_id', $1, true)",
    )
    .bind(&_tenant_id)
    .execute(&mut *transaction)
    .await?;
    let visible: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM trust_domains WHERE organization_id = $1")
            .bind(&organization_id)
            .fetch_one(&mut *transaction)
            .await?;
    assert_eq!(visible, 1);
    transaction.commit().await?;
    scoped.close().await;
    drop_runtime_role(&pool, &role).await;

    let sign_request = CertificateSignRequest::new(
        &domain_name,
        &profile.id,
        &order.id,
        "subject",
        &"bb".repeat(32),
    )?;
    assert_eq!(
        RejectingSigner.sign(&sign_request),
        Err(SignerBoundaryError::Unavailable)
    );
    Ok(())
}
