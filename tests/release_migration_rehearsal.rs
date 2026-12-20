//! Synthetic upgrade and database restore rehearsal against PostgreSQL 17.
//!
//! This test covers a compatible pre-application schema, current migrations,
//! replayable feature migrations, and a same-cluster database snapshot restore.
//! It does not convert a Keystone database or prove production backup behavior.

#[path = "support/release_migration.rs"]
mod support;

use anyhow::{Context, Result};
use keylo::{
    db,
    models::{CreateApplicationRequest, CreateTenantEntitlementRequest, CreateTenantQuotaRequest},
};
use sqlx::{migrate::Migrator, PgPool, Row};
use uuid::Uuid;

const PRE_APPLICATION_VERSION: i64 = 20261225080000;
const FEATURE_MIGRATIONS: [&str; 3] = [
    "migrations/20261225080000_add_applications.sql",
    "migrations/20261225100000_add_tenant_entitlements.sql",
    "migrations/20261225110000_add_tenant_quotas.sql",
];

#[derive(Debug, Clone)]
struct LegacyRows {
    user_id: String,
    principal_id: String,
    organization_id: String,
    tenant_id: String,
    mfa_user_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RowSnapshot {
    users: i64,
    memberships: i64,
    mfa_credentials: i64,
    applications: i64,
    entitlements: i64,
    quotas: i64,
}

fn generated_role_name() -> String {
    format!("migration_rehearsal_runtime_{}", Uuid::new_v4().simple())
}

fn generated_database_name() -> String {
    format!("keylo_application_registration_{}", Uuid::new_v4().simple())
}

fn assert_generated_name(name: &str) {
    let suffix = name
        .strip_prefix("keylo_application_registration_")
        .expect("only generated rehearsal databases may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

fn assert_generated_role(name: &str) {
    let suffix = name
        .strip_prefix("migration_rehearsal_runtime_")
        .expect("only generated rehearsal roles may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

async fn create_database_from_template(
    maintenance: &PgPool,
    database_name: &str,
    template_name: &str,
) -> Result<()> {
    assert_generated_name(database_name);
    assert_generated_name(template_name);
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{database_name}\" TEMPLATE \"{template_name}\""
    )))
    .execute(maintenance)
    .await?;
    Ok(())
}

async fn create_empty_database(maintenance: &PgPool, database_name: &str) -> Result<()> {
    assert_generated_name(database_name);
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{database_name}\""
    )))
    .execute(maintenance)
    .await?;
    Ok(())
}

async fn drop_generated_database(maintenance_url: &str, database_name: &str) -> Result<()> {
    assert_generated_name(database_name);
    support::drop_database(maintenance_url, database_name).await
}

async fn drop_generated_role(maintenance_url: &str, role_name: &str) -> Result<()> {
    assert_generated_role(role_name);
    support::drop_runtime_role(maintenance_url, role_name).await
}

async fn run_pre_application_migrations(pool: &PgPool) -> Result<usize> {
    let full = sqlx::migrate!("./migrations");
    let prior = Migrator::with_migrations(
        full.iter()
            .filter(|migration| migration.version < PRE_APPLICATION_VERSION)
            .cloned()
            .collect(),
    );
    let count = prior.iter().count();
    prior.run(pool).await?;
    Ok(count)
}

async fn replay_feature_migrations(pool: &PgPool) -> Result<()> {
    for path in FEATURE_MIGRATIONS {
        let migration =
            std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path))
                .with_context(|| format!("read migration body {path}"))?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(migration))
            .execute(pool)
            .await
            .with_context(|| format!("replay migration body {path}"))?;
    }
    Ok(())
}

async fn seed_legacy_rows(pool: &PgPool, suffix: &str) -> Result<LegacyRows> {
    let rows = LegacyRows {
        user_id: format!("migration-rehearsal-user-{suffix}"),
        principal_id: format!("migration-rehearsal-principal-{suffix}"),
        organization_id: "org-internal".to_owned(),
        tenant_id: "tenant-default".to_owned(),
        mfa_user_id: format!("migration-rehearsal-mfa-{suffix}"),
    };
    let mut transaction = pool.begin().await?;
    db::set_global_scope(&mut transaction).await?;
    sqlx::query(
        "INSERT INTO users (id, username, email, password_hash, active, user_class)
         VALUES ($1, $2, $3, $4, TRUE, 'internal_employee')",
    )
    .bind(&rows.user_id)
    .bind(format!("migration-rehearsal-{suffix}"))
    .bind(format!("migration-rehearsal-{suffix}@example.test"))
    .bind("synthetic-compatible-password-hash")
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO principals
            (id, principal_type, subject, ref_id, display_name, active)
         VALUES ($1, 'user', $2, $3, $4, TRUE)",
    )
    .bind(&rows.principal_id)
    .bind(format!("user:{}", rows.user_id))
    .bind(&rows.user_id)
    .bind(format!("Migration rehearsal {suffix}"))
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO organization_memberships
            (organization_id, principal_id, status, management_role)
         VALUES ($1, $2, 'active', 'owner')",
    )
    .bind(&rows.organization_id)
    .bind(&rows.principal_id)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO mfa_totp_credentials (user_id, encrypted_seed, enabled_at)
         VALUES ($1, $2, NOW())",
    )
    .bind(&rows.user_id)
    .bind("synthetic-compatible-encrypted-seed")
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO mfa_recovery_codes (id, user_id, code_hash)
         VALUES ($1, $2, $3)",
    )
    .bind(&rows.mfa_user_id)
    .bind(&rows.user_id)
    .bind("synthetic-compatible-recovery-hash")
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(rows)
}

async fn row_snapshot(pool: &PgPool) -> Result<RowSnapshot> {
    let mut transaction = pool.begin().await?;
    db::set_global_scope(&mut transaction).await?;
    let counts = RowSnapshot {
        users: sqlx::query_scalar("SELECT count(*) FROM users")
            .fetch_one(&mut *transaction)
            .await?,
        memberships: sqlx::query_scalar("SELECT count(*) FROM organization_memberships")
            .fetch_one(&mut *transaction)
            .await?,
        mfa_credentials: sqlx::query_scalar("SELECT count(*) FROM mfa_totp_credentials")
            .fetch_one(&mut *transaction)
            .await?,
        applications: sqlx::query_scalar("SELECT count(*) FROM applications")
            .fetch_one(&mut *transaction)
            .await?,
        entitlements: sqlx::query_scalar("SELECT count(*) FROM tenant_entitlements")
            .fetch_one(&mut *transaction)
            .await?,
        quotas: sqlx::query_scalar("SELECT count(*) FROM tenant_quotas")
            .fetch_one(&mut *transaction)
            .await?,
    };
    transaction.commit().await?;
    Ok(counts)
}

async fn schema_fingerprint(pool: &PgPool) -> Result<(i64, i64, i64)> {
    let mut transaction = pool.begin().await?;
    db::set_global_scope(&mut transaction).await?;
    let foreign_keys: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_constraint WHERE contype = 'f' AND convalidated",
    )
    .fetch_one(&mut *transaction)
    .await?;
    let rls_tables: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_class
         WHERE relnamespace = 'public'::regnamespace AND relrowsecurity AND relforcerowsecurity",
    )
    .fetch_one(&mut *transaction)
    .await?;
    let policies: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_policy
         WHERE polname = 'keylo_scope_isolation'",
    )
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok((foreign_keys, rls_tables, policies))
}

async fn create_runtime_acl(
    maintenance: &PgPool,
    restored: &PgPool,
    role_name: &str,
) -> Result<()> {
    assert_generated_role(role_name);
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE \"{role_name}\" NOSUPERUSER NOBYPASSRLS NOLOGIN;"
    )))
    .execute(maintenance)
    .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "GRANT USAGE ON SCHEMA public TO \"{role_name}\";
         GRANT SELECT ON public.applications, public.tenant_entitlements,
             public.tenant_quotas TO \"{role_name}\";"
    )))
    .execute(restored)
    .await?;
    Ok(())
}

async fn assert_runtime_acl(
    maintenance: &PgPool,
    restored: &PgPool,
    role_name: &str,
) -> Result<()> {
    let role = sqlx::query("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = $1")
        .bind(role_name)
        .fetch_one(maintenance)
        .await
        .context("runtime role must be visible after creation")?;
    assert!(!role.get::<bool, _>("rolsuper"));
    assert!(!role.get::<bool, _>("rolbypassrls"));
    let can_read: bool =
        sqlx::query_scalar("SELECT has_table_privilege($1, 'public.applications', 'SELECT')")
            .bind(role_name)
            .fetch_one(restored)
            .await?;
    let can_write_migrations: bool =
        sqlx::query_scalar("SELECT has_table_privilege($1, 'public._sqlx_migrations', 'INSERT')")
            .bind(role_name)
            .fetch_one(restored)
            .await?;
    assert!(can_read);
    assert!(!can_write_migrations);
    Ok(())
}

async fn scoped_application_count(pool: &PgPool, role_name: &str, tenant_id: &str) -> Result<i64> {
    let mut transaction = pool.begin().await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET LOCAL ROLE \"{role_name}\""
    )))
    .execute(&mut *transaction)
    .await?;
    sqlx::query("SELECT set_config('keylo.scope', 'tenant', true)")
        .execute(&mut *transaction)
        .await?;
    sqlx::query("SELECT set_config('keylo.tenant_id', $1, true)")
        .bind(tenant_id)
        .execute(&mut *transaction)
        .await?;
    let count = sqlx::query_scalar("SELECT count(*) FROM applications")
        .fetch_one(&mut *transaction)
        .await?;
    transaction.rollback().await?;
    Ok(count)
}

async fn guard_database_is_unchanged(
    maintenance: &PgPool,
    source_name: &str,
    guard_name: &str,
    guard_url: &str,
) -> Result<()> {
    let guard = db::init_db_pool(guard_url).await?;
    sqlx::query("CREATE TABLE restore_guard (marker TEXT NOT NULL)")
        .execute(&guard)
        .await?;
    sqlx::query("INSERT INTO restore_guard (marker) VALUES ('before-failed-restore')")
        .execute(&guard)
        .await?;
    guard.close().await;
    let failed = create_database_from_template(maintenance, guard_name, source_name).await;
    assert!(
        failed.is_err(),
        "restoring over an existing database must fail"
    );
    let guard = db::init_db_pool(guard_url).await?;
    let marker: String = sqlx::query_scalar("SELECT marker FROM restore_guard")
        .fetch_one(&guard)
        .await?;
    guard.close().await;
    assert_eq!(marker, "before-failed-restore");
    Ok(())
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in migration rehearsal acceptance"]
async fn migration_rehearsal_preserves_legacy_rows_and_restores_snapshot() -> Result<()> {
    let (maintenance_url, source_name, _source_url, source) = support::fresh_database().await?;
    let configured_url = std::env::var("TEST_DATABASE_URL")?;
    let restored_name = generated_database_name();
    let guard_name = generated_database_name();
    let restored_url = support::database_url_for_name(&configured_url, &restored_name)?;
    let guard_url = support::database_url_for_name(&configured_url, &guard_name)?;
    let role_name = generated_role_name();
    let result = async {
        let prior_count = run_pre_application_migrations(&source)
            .await
            .context("pre-application migrations")?;
        assert!(prior_count > 0);
        let suffix = Uuid::new_v4().simple().to_string();
        let legacy = seed_legacy_rows(&source, &suffix)
            .await
            .context("seed legacy rows")?;
        let before_latest: Option<i64> =
            sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations WHERE success = TRUE")
                .fetch_one(&source)
                .await?;
        assert!(before_latest.is_some_and(|version| version < PRE_APPLICATION_VERSION));

        db::run_migrations(&source)
            .await
            .context("apply current migrations")?;
        db::run_migrations(&source)
            .await
            .context("current migrations must be replayable")?;
        replay_feature_migrations(&source).await?;
        let source_status = db::migration_status(&source).await?;
        assert!(source_status.current);
        let app = db::create_application_as_organization_manager(
            &source,
            &legacy.organization_id,
            &legacy.principal_id,
            &CreateApplicationRequest {
                slug: format!("legacy-{suffix}"),
                name: "Restored legacy application".to_owned(),
                description: Some("synthetic migration rehearsal".to_owned()),
                kind: "api".to_owned(),
                contact_email: None,
                api_base_url: None,
            },
        )
        .await
        .context("create restored legacy application")?;
        assert_eq!(app.tenant_id, legacy.tenant_id);
        db::create_tenant_entitlement(
            &source,
            &CreateTenantEntitlementRequest {
                tenant_id: legacy.tenant_id.clone(),
                entitlement_key: format!("feature.{suffix}"),
                expires_at: None,
            },
            "migration-rehearsal",
        )
        .await
        .context("create rehearsal entitlement")?;
        db::create_tenant_quota(
            &source,
            &CreateTenantQuotaRequest {
                tenant_id: legacy.tenant_id.clone(),
                quota_key: format!("worker.{suffix}"),
                limit_value: 2,
                expires_at: None,
            },
            "migration-rehearsal",
        )
        .await
        .context("create rehearsal quota")?;
        let source_rows = row_snapshot(&source).await.context("source row snapshot")?;
        let source_schema = schema_fingerprint(&source)
            .await
            .context("source schema fingerprint")?;
        source.close().await;

        let maintenance = db::init_db_pool(&maintenance_url).await?;
        create_empty_database(&maintenance, &guard_name)
            .await
            .context("create guard database")?;
        guard_database_is_unchanged(&maintenance, &source_name, &guard_name, &guard_url)
            .await
            .context("failed restore guard")?;
        create_database_from_template(&maintenance, &restored_name, &source_name)
            .await
            .context("create restored database")?;
        let restored = db::init_db_pool(&restored_url)
            .await
            .context("connect restored database")?;
        db::run_migrations(&restored)
            .await
            .context("replay restored migrations")?;
        replay_feature_migrations(&restored)
            .await
            .context("replay restored feature migrations")?;
        assert_eq!(
            db::migration_status(&restored)
                .await
                .context("restored migration status")?,
            source_status
        );
        assert_eq!(
            row_snapshot(&restored)
                .await
                .context("restored row snapshot")?,
            source_rows
        );
        assert_eq!(
            schema_fingerprint(&restored)
                .await
                .context("restored schema fingerprint")?,
            source_schema
        );
        let user_exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)")
                .bind(&legacy.user_id)
                .fetch_one(&restored)
                .await?;
        let mfa_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM mfa_totp_credentials WHERE user_id = $1)",
        )
        .bind(&legacy.user_id)
        .fetch_one(&restored)
        .await?;
        assert!(user_exists && mfa_exists);
        create_runtime_acl(&maintenance, &restored, &role_name).await?;
        assert_runtime_acl(&maintenance, &restored, &role_name).await?;
        assert_eq!(
            scoped_application_count(&restored, &role_name, &legacy.tenant_id).await?,
            1
        );
        restored.close().await;
        maintenance.close().await;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    source.close().await;
    let restored_cleanup = drop_generated_database(&maintenance_url, &restored_name).await;
    let guard_cleanup = drop_generated_database(&maintenance_url, &guard_name).await;
    drop_generated_database(&maintenance_url, &source_name).await?;
    let role_cleanup = drop_generated_role(&maintenance_url, &role_name).await;
    role_cleanup?;
    restored_cleanup?;
    guard_cleanup?;
    result
}
