//! Synthetic upgrade and rollback rehearsal against PostgreSQL 17.
//!
//! The rollback target is restored from a pre-upgrade database template. The
//! test records the deliberate data-loss boundary: writes made after the
//! backup do not exist in the restored target. It never runs an old binary
//! against the upgraded schema and does not represent a production rollback.

#[path = "support/rollback_rehearsal.rs"]
mod support;

use anyhow::{Context, Result};
use keylo::db;
use sha2::{Digest, Sha256};
use sqlx::{migrate::Migrator, PgPool};
use uuid::Uuid;

const UPGRADE_CUTOFF: i64 = 20261225080000;

#[derive(Debug, Clone)]
struct PreUpgradeRows {
    user_id: String,
    principal_id: String,
    session_id: String,
    revoked_token_id: String,
    audit_id: String,
}

fn database_name() -> String {
    format!("keylo_application_registration_{}", Uuid::new_v4().simple())
}

fn token_hash(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

fn assert_database_name(name: &str) {
    let suffix = name
        .strip_prefix("keylo_application_registration_")
        .expect("only generated rehearsal databases may be modified");
    assert_eq!(suffix.len(), 32);
    assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

async fn create_from_template(
    maintenance: &PgPool,
    database_name: &str,
    template_name: &str,
) -> Result<()> {
    assert_database_name(database_name);
    assert_database_name(template_name);
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE \"{database_name}\" TEMPLATE \"{template_name}\""
    )))
    .execute(maintenance)
    .await?;
    Ok(())
}

async fn run_pre_upgrade_migrations(pool: &PgPool) -> Result<usize> {
    let full = sqlx::migrate!("./migrations");
    let prior = Migrator::with_migrations(
        full.iter()
            .filter(|migration| migration.version < UPGRADE_CUTOFF)
            .cloned()
            .collect(),
    );
    let count = prior.iter().count();
    prior.run(pool).await?;
    Ok(count)
}

async fn seed_pre_upgrade_rows(pool: &PgPool, suffix: &str) -> Result<PreUpgradeRows> {
    let rows = PreUpgradeRows {
        user_id: format!("rollback-user-{suffix}"),
        principal_id: format!("rollback-principal-{suffix}"),
        session_id: format!("rollback-session-{suffix}"),
        revoked_token_id: format!("rollback-revoked-{suffix}"),
        audit_id: format!("rollback-audit-{suffix}"),
    };
    let mut transaction = pool.begin().await?;
    db::set_global_scope(&mut transaction).await?;
    sqlx::query(
        "INSERT INTO users (id, username, email, password_hash, active, user_class)
         VALUES ($1, $2, $3, $4, TRUE, 'internal_employee')",
    )
    .bind(&rows.user_id)
    .bind(format!("rollback-{suffix}"))
    .bind(format!("rollback-{suffix}@example.test"))
    .bind("synthetic-rollback-password-hash")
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
    .bind(format!("Rollback rehearsal {suffix}"))
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO organization_memberships
            (organization_id, principal_id, status, management_role)
         VALUES ('org-internal', $1, 'active', 'owner')",
    )
    .bind(&rows.principal_id)
    .execute(&mut *transaction)
    .await?;
    db::set_tenant_context_for_organization(&mut transaction, &rows.principal_id, "org-internal")
        .await?;
    sqlx::query(
        "INSERT INTO sessions (id, user_id, token_hash, expires_at)
         VALUES ($1, $2, $3, NOW() - INTERVAL '1 hour')",
    )
    .bind(&rows.session_id)
    .bind(&rows.user_id)
    .bind(token_hash(&format!("rollback-session-token-{suffix}")))
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO blacklisted_tokens (id, token_hash, reason, expires_at)
         VALUES ($1, $2, 'pre-upgrade revocation', NOW() + INTERVAL '1 hour')",
    )
    .bind(&rows.revoked_token_id)
    .bind(token_hash(&format!("rollback-revoked-token-{suffix}")))
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO audit_logs (id, event_type, actor, detail)
         VALUES ($1, 'rollback.pre_upgrade', $2, 'pre-upgrade marker')",
    )
    .bind(&rows.audit_id)
    .bind(&rows.principal_id)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(rows)
}

async fn assert_pre_upgrade_state(pool: &PgPool, rows: &PreUpgradeRows) -> Result<()> {
    let mut transaction = pool.begin().await?;
    db::set_global_scope(&mut transaction).await?;
    let latest: Option<i64> =
        sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations WHERE success = TRUE")
            .fetch_one(&mut *transaction)
            .await?;
    assert!(latest.is_some_and(|version| version < UPGRADE_CUTOFF));
    let user_exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)")
        .bind(&rows.user_id)
        .fetch_one(&mut *transaction)
        .await?;
    let principal_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM principals WHERE id = $1)")
            .bind(&rows.principal_id)
            .fetch_one(&mut *transaction)
            .await?;
    let session_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sessions WHERE id = $1)")
            .bind(&rows.session_id)
            .fetch_one(&mut *transaction)
            .await?;
    let revoked_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM blacklisted_tokens WHERE id = $1)")
            .bind(&rows.revoked_token_id)
            .fetch_one(&mut *transaction)
            .await?;
    let audit_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM audit_logs WHERE id = $1)")
            .bind(&rows.audit_id)
            .fetch_one(&mut *transaction)
            .await?;
    let applications_exists: bool =
        sqlx::query_scalar("SELECT to_regclass('public.applications') IS NOT NULL")
            .fetch_one(&mut *transaction)
            .await?;
    transaction.commit().await?;
    assert!(user_exists && principal_exists && session_exists && revoked_exists && audit_exists);
    assert!(
        !applications_exists,
        "rollback target must keep the old schema"
    );
    Ok(())
}

async fn write_post_upgrade_rows(pool: &PgPool, suffix: &str, rows: &PreUpgradeRows) -> Result<()> {
    db::run_migrations(pool).await?;
    db::run_migrations(pool)
        .await
        .context("upgrade migrations must be replayable")?;
    let mut transaction = pool.begin().await?;
    db::set_global_scope(&mut transaction).await?;
    sqlx::query(
        "INSERT INTO applications
            (id, tenant_id, organization_id, slug, name, kind, status, created_by)
         VALUES ($1, 'tenant-default', 'org-internal', $2, 'Post-upgrade application', 'api', 'active', $3)",
    )
    .bind(format!("rollback-post-application-{suffix}"))
    .bind(format!("rollback-post-{suffix}"))
    .bind(&rows.principal_id)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO blacklisted_tokens (id, token_hash, reason, expires_at)
         VALUES ($1, $2, 'post-upgrade revocation', NOW() + INTERVAL '1 hour')",
    )
    .bind(format!("rollback-post-revoked-{suffix}"))
    .bind(token_hash(&format!("rollback-post-token-{suffix}")))
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO audit_logs (id, event_type, actor, detail)
         VALUES ($1, 'rollback.post_upgrade', NULL, 'post-upgrade marker')",
    )
    .bind(format!("rollback-post-audit-{suffix}"))
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(())
}

async fn assert_rollback_target(pool: &PgPool, rows: &PreUpgradeRows, suffix: &str) -> Result<()> {
    assert_pre_upgrade_state(pool, rows).await?;
    let mut transaction = pool.begin().await?;
    db::set_global_scope(&mut transaction).await?;
    let post_revocation_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM blacklisted_tokens WHERE id = $1)")
            .bind(format!("rollback-post-revoked-{suffix}"))
            .fetch_one(&mut *transaction)
            .await?;
    let post_audit_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM audit_logs WHERE id = $1)")
            .bind(format!("rollback-post-audit-{suffix}"))
            .fetch_one(&mut *transaction)
            .await?;
    transaction.commit().await?;
    assert!(!post_revocation_exists && !post_audit_exists);
    Ok(())
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in upgrade rollback acceptance"]
async fn upgrade_backup_restores_pre_upgrade_state_and_data_loss_boundary() -> Result<()> {
    let (maintenance_url, source_name, source_url, source) = support::fresh_database().await?;
    let backup_name = database_name();
    let rollback_name = database_name();
    let configured_url = std::env::var("TEST_DATABASE_URL")?;
    let rollback_url = support::database_url_for_name(&configured_url, &rollback_name)?;
    let source = source;
    let result = async {
        let prior_count = run_pre_upgrade_migrations(&source).await?;
        assert!(prior_count > 0);
        let suffix = Uuid::new_v4().simple().to_string();
        let rows = seed_pre_upgrade_rows(&source, &suffix).await?;
        source.close().await;

        let maintenance = db::init_db_pool(&maintenance_url).await?;
        create_from_template(&maintenance, &backup_name, &source_name).await?;
        maintenance.close().await;

        let upgraded = db::init_db_pool(&source_url).await?;
        write_post_upgrade_rows(&upgraded, &suffix, &rows).await?;
        let post_schema_exists: bool =
            sqlx::query_scalar("SELECT to_regclass('public.applications') IS NOT NULL")
                .fetch_one(&upgraded)
                .await?;
        assert!(post_schema_exists);
        let (legacy_absent, user_preserved, audit_preserved): (bool, bool, bool) = sqlx::query_as(
            "SELECT to_regclass('public.sessions') IS NULL AND to_regclass('public.refresh_tokens') IS NULL,
             EXISTS(SELECT 1 FROM users WHERE id = $1), EXISTS(SELECT 1 FROM audit_logs WHERE id = $2)",
        ).bind(&rows.user_id).bind(&rows.audit_id).fetch_one(&upgraded).await?;
        assert!(legacy_absent && user_preserved && audit_preserved);
        upgraded.close().await;

        let maintenance = db::init_db_pool(&maintenance_url).await?;
        create_from_template(&maintenance, &rollback_name, &backup_name).await?;
        maintenance.close().await;
        let rollback = db::init_db_pool(&rollback_url).await?;
        assert_rollback_target(&rollback, &rows, &suffix).await?;
        rollback.close().await;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    source.close().await;
    let rollback_cleanup = support::drop_database(&maintenance_url, &rollback_name).await;
    let backup_cleanup = support::drop_database(&maintenance_url, &backup_name).await;
    let source_cleanup = support::drop_database(&maintenance_url, &source_name).await;
    rollback_cleanup?;
    backup_cleanup?;
    source_cleanup?;
    result
}
