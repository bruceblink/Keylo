use chrono::{Duration, Utc};
use keylo::db::{
    activate_trust_bundle_version, create_trust_bundle_version, get_trust_bundle_version,
    init_db_pool, list_trust_bundle_versions, retire_trust_bundle_version,
    revoke_trust_bundle_version, run_migrations, select_active_trust_bundle_version,
};
use keylo::models::CreateTrustBundleVersionParams;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::str::FromStr;
use uuid::Uuid;

const MIGRATION: &str = include_str!("../migrations/20261225130000_add_trust_bundle_versions.sql");

async fn admin_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for trust bundle acceptance");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

async fn create_organization(pool: &PgPool, suffix: &str, label: &str) -> (String, String) {
    let tenant_id = format!("trust-bundle-tenant-{label}-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind(format!("Trust bundle Tenant {label}"))
    .execute(pool)
    .await
    .expect("create trust bundle Tenant");

    let organization_id = format!("trust-bundle-org-{label}-{suffix}");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind(format!("Trust bundle Organization {label}"))
    .bind(&tenant_id)
    .execute(pool)
    .await
    .expect("create trust bundle organization");
    (tenant_id, organization_id)
}

struct BundleInput {
    organization_id: Option<String>,
    trust_domain: String,
    version: i64,
    bundle_sha256: String,
    not_before: chrono::NaiveDateTime,
    not_after: chrono::NaiveDateTime,
}

impl BundleInput {
    fn params(&self) -> CreateTrustBundleVersionParams<'_> {
        CreateTrustBundleVersionParams {
            organization_id: self.organization_id.as_deref(),
            trust_domain: &self.trust_domain,
            version: self.version,
            bundle_sha256: &self.bundle_sha256,
            certificate_count: 2,
            not_before: self.not_before,
            not_after: self.not_after,
        }
    }
}

fn bundle_input(
    organization_id: Option<&str>,
    trust_domain: &str,
    version: i64,
    fingerprint_byte: u8,
    not_before: chrono::NaiveDateTime,
    not_after: chrono::NaiveDateTime,
) -> BundleInput {
    BundleInput {
        organization_id: organization_id.map(str::to_owned),
        trust_domain: trust_domain.to_owned(),
        version,
        bundle_sha256: format!("{fingerprint_byte:02x}").repeat(32),
        not_before,
        not_after,
    }
}

async fn create_fixture_role(pool: &PgPool, role: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE \"{role}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
         GRANT USAGE ON SCHEMA public TO \"{role}\";
         GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO \"{role}\";
         GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO \"{role}\";"
    )))
    .execute(pool)
    .await
    .expect("create trust bundle RLS role");
}

async fn drop_fixture_role(pool: &PgPool, role: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP OWNED BY \"{role}\"; DROP ROLE IF EXISTS \"{role}\";"
    )))
    .execute(pool)
    .await
    .expect("drop trust bundle RLS role");
}

async fn scoped_pool(database_url: &str, role: &str) -> PgPool {
    let options = PgConnectOptions::from_str(database_url)
        .expect("parse PostgreSQL URL")
        .options([("role", role)]);
    PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("connect trust bundle RLS role")
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the trust bundle acceptance step"]
async fn trust_bundle_versions_enforce_lifecycle_validity_and_rls() -> anyhow::Result<()> {
    let pool = admin_pool().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(MIGRATION))
        .execute(&pool)
        .await
        .expect("trust bundle migration must be rerunnable");

    let suffix = Uuid::new_v4().simple().to_string();
    let domain = format!("bundle{suffix}.test");
    let (tenant_a, organization_a) = create_organization(&pool, &suffix, "a").await;
    let (_tenant_b, organization_b) = create_organization(&pool, &suffix, "b").await;
    let now = Utc::now().naive_utc();
    let future = now + Duration::hours(1);
    let later = now + Duration::hours(2);

    let platform_v1 = create_trust_bundle_version(
        &pool,
        bundle_input(None, &domain, 1, 0x11, now - Duration::minutes(1), future).params(),
    )
    .await?;
    assert_eq!(platform_v1.status, "staged");
    assert!(
        select_active_trust_bundle_version(&pool, None, &domain, 1)
            .await?
            .is_none(),
        "staged bundles must not be selected"
    );
    activate_trust_bundle_version(&pool, &platform_v1.id)
        .await?
        .expect("activate platform bundle");
    assert!(select_active_trust_bundle_version(&pool, None, &domain, 1)
        .await?
        .is_some());

    let organization_v1 = create_trust_bundle_version(
        &pool,
        bundle_input(
            Some(&organization_a),
            &domain,
            1,
            0x22,
            now - Duration::minutes(1),
            future,
        )
        .params(),
    )
    .await?;
    activate_trust_bundle_version(&pool, &organization_v1.id).await?;
    let platform_v2 = create_trust_bundle_version(
        &pool,
        bundle_input(None, &domain, 2, 0x33, now - Duration::minutes(1), later).params(),
    )
    .await?;
    activate_trust_bundle_version(&pool, &platform_v2.id).await?;
    assert_eq!(
        list_trust_bundle_versions(&pool, None, Some(&domain))
            .await?
            .len(),
        2,
        "multiple active versions may overlap"
    );
    assert!(select_active_trust_bundle_version(&pool, None, &domain, 2)
        .await?
        .is_some());

    let expired = create_trust_bundle_version(
        &pool,
        bundle_input(
            Some(&organization_a),
            &domain,
            2,
            0x44,
            now - Duration::hours(2),
            now - Duration::hours(1),
        )
        .params(),
    )
    .await?;
    activate_trust_bundle_version(&pool, &expired.id).await?;
    assert!(
        select_active_trust_bundle_version(&pool, Some(&organization_a), &domain, 2)
            .await?
            .is_none(),
        "expired bundles must fail closed"
    );

    let not_yet_valid = create_trust_bundle_version(
        &pool,
        bundle_input(
            Some(&organization_a),
            &domain,
            3,
            0x55,
            later,
            later + Duration::hours(1),
        )
        .params(),
    )
    .await?;
    activate_trust_bundle_version(&pool, &not_yet_valid.id).await?;
    assert!(
        select_active_trust_bundle_version(&pool, Some(&organization_a), &domain, 3)
            .await?
            .is_none(),
        "not-yet-valid bundles must fail closed"
    );

    let retired = retire_trust_bundle_version(&pool, &platform_v1.id)
        .await?
        .expect("retire active platform bundle");
    assert_eq!(retired.status, "retired");
    assert!(select_active_trust_bundle_version(&pool, None, &domain, 1)
        .await?
        .is_none());
    let revoked = revoke_trust_bundle_version(&pool, &platform_v2.id, Some("rotation"))
        .await?
        .expect("revoke active platform bundle");
    assert_eq!(revoked.status, "revoked");
    assert!(select_active_trust_bundle_version(&pool, None, &domain, 2)
        .await?
        .is_none());
    assert!(
        revoke_trust_bundle_version(&pool, &revoked.id, None)
            .await?
            .is_some(),
        "repeating terminal revoke is idempotent"
    );
    assert!(get_trust_bundle_version(&pool, &revoked.id)
        .await?
        .is_some());

    let duplicate_version = create_trust_bundle_version(
        &pool,
        bundle_input(None, &domain, 1, 0x66, now - Duration::minutes(1), future).params(),
    )
    .await;
    assert!(duplicate_version.is_err(), "scope/version must be unique");
    let duplicate_fingerprint = create_trust_bundle_version(
        &pool,
        bundle_input(None, &domain, 3, 0x11, now - Duration::minutes(1), future).params(),
    )
    .await;
    assert!(
        duplicate_fingerprint.is_err(),
        "scope/fingerprint must be unique"
    );

    assert!(
        sqlx::query("UPDATE trust_bundle_versions SET trust_domain = $2 WHERE id = $1")
            .bind(&revoked.id)
            .bind(format!("other{suffix}.test"))
            .execute(&pool)
            .await
            .is_err(),
        "bundle identity must be immutable"
    );
    assert!(
        sqlx::query("UPDATE trust_bundle_versions SET status = 'active' WHERE id = $1")
            .bind(&revoked.id)
            .execute(&pool)
            .await
            .is_err(),
        "revoked bundles cannot be reactivated"
    );
    assert!(
        sqlx::query("DELETE FROM trust_bundle_versions WHERE id = $1")
            .bind(&revoked.id)
            .execute(&pool)
            .await
            .is_err(),
        "bundle history cannot be deleted"
    );
    assert!(
        select_active_trust_bundle_version(&pool, Some(&organization_b), &domain, 1)
            .await?
            .is_none(),
        "cross-organization selection must fail closed"
    );
    assert!(
        select_active_trust_bundle_version(&pool, None, &format!("other{suffix}.test"), 1)
            .await?
            .is_none(),
        "cross-domain selection must fail closed"
    );
    assert!(
        list_trust_bundle_versions(&pool, Some(&organization_b), Some(&domain))
            .await?
            .is_empty()
    );

    let role = format!("trust_bundle_rls_{}", Uuid::new_v4().simple());
    create_fixture_role(&pool, &role).await;
    let database_url = std::env::var("TEST_DATABASE_URL")?;
    let fixture = scoped_pool(&database_url, &role).await;
    let mut transaction = fixture.begin().await?;
    sqlx::query(
        "SELECT set_config('keylo.scope', 'tenant', true), set_config('keylo.tenant_id', $1, true)",
    )
    .bind(&tenant_a)
    .execute(&mut *transaction)
    .await?;
    let visible: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM trust_bundle_versions WHERE trust_domain = $1")
            .bind(&domain)
            .fetch_one(&mut *transaction)
            .await?;
    assert_eq!(visible, 3, "Tenant A must see its organization rows only");
    transaction.commit().await?;
    let (scope, tenant): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT NULLIF(current_setting('keylo.scope', true), ''),
                NULLIF(current_setting('keylo.tenant_id', true), '')",
    )
    .fetch_one(&fixture)
    .await?;
    assert!(
        scope.is_none() && tenant.is_none(),
        "scope must clear after commit"
    );
    fixture.close().await;
    drop_fixture_role(&pool, &role).await;
    Ok(())
}
