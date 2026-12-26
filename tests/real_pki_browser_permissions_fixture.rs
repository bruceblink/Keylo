//! Prepare or revoke a synthetic reader in the isolated real-browser database.
//! Recovery tests may prepare a synthetic claim. This fixture never invokes a CA.

use anyhow::{ensure, Context, Result};
use chrono::{Duration, Utc};
use keylo::{db, models::USER_CLASS_INTERNAL_EMPLOYEE, private_ca_renewal_scheduler};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

#[path = "support/pki_browser_recovery.rs"]
mod recovery;

fn required(name: &str) -> Result<String> {
    std::env::var(name).with_context(|| format!("{name} is required"))
}

async fn fixture_pool() -> Result<sqlx::PgPool> {
    let port = required("KEYLO_REAL_FIXTURE_PG_PORT")?.parse::<u16>()?;
    let password = std::fs::read_to_string(required("KEYLO_REAL_FIXTURE_PASSWORD_FILE")?)?;
    let options = PgConnectOptions::new()
        .host("127.0.0.1")
        .port(port)
        .username("postgres")
        .password(password.trim())
        .database("keylo_test");
    Ok(PgPoolOptions::new()
        .max_connections(2)
        .connect_with(options)
        .await?)
}

async fn reader_role(pool: &sqlx::PgPool) -> Result<String> {
    let role = match db::get_role_by_name(pool, "admin").await? {
        Some(role) => role,
        None => db::create_role_with_options(pool, "admin", None, "user", false).await?,
    };
    let permission = match db::get_permission_by_name(pool, "platform.private_ca.certificates.read")
        .await?
    {
        Some(permission) => permission,
        None => db::create_permission(pool, "platform.private_ca.certificates.read", None).await?,
    };
    let existing = db::get_role_permissions(pool, &role.id).await?;
    ensure!(
        existing.iter().all(|p| p.id == permission.id),
        "test admin role has unexpected permissions"
    );
    db::assign_permission_to_role(pool, &role.id, &permission.id).await?;
    Ok(role.id)
}

async fn create_reader(pool: &sqlx::PgPool, username: &str) -> Result<()> {
    let role = reader_role(pool).await?;
    let password = required("KEYLO_REAL_FIXTURE_USER_PASSWORD")?;
    let email = format!("{username}@example.test");
    let user = db::provision_user_with_roles_as_class(
        pool,
        username,
        &email,
        Some(&password),
        USER_CLASS_INTERNAL_EMPLOYEE,
        &[role],
        &[],
    )
    .await?
    .0;
    ensure!(
        db::user_is_platform_admin(pool, &user.id).await?,
        "reader must be a platform administrator"
    );
    ensure!(
        db::user_has_permission(pool, &user.id, "platform.private_ca.certificates.read").await?,
        "reader lacks read permission"
    );
    ensure!(
        !db::user_has_permission(pool, &user.id, "platform.private_ca.certificates.write").await?,
        "reader has write permission"
    );
    ensure!(
        !db::user_has_permission(pool, &user.id, "admin.full").await?,
        "reader has full admin permission"
    );
    Ok(())
}

async fn seed_failed_task(pool: &sqlx::PgPool, certificate_id: &str) -> Result<()> {
    let due = db::list_certificates_due_for_renewal(
        pool,
        Utc::now().naive_utc(),
        Duration::hours(2),
        1000,
    )
    .await?;
    let candidate = due
        .iter()
        .find(|cert| cert.id == certificate_id)
        .context("test certificate is not due")?;
    let result = private_ca_renewal_scheduler::enqueue_certificate_renewal_task(
        pool,
        candidate,
        "browser-test",
    )
    .await?;
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let updated = sqlx::query("UPDATE scheduler_tasks SET status = 'failed', error_code = 'test_failure', updated_at = NOW() WHERE id = $1 AND status = 'queued'")
        .bind(&result.task.id).execute(&mut *tx).await?;
    ensure!(updated.rows_affected() == 1, "test task was not queued");
    tx.commit().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires the isolated real-browser PostgreSQL runner"]
async fn prepare_pki_browser_permission_fixture() -> Result<()> {
    let pool = fixture_pool().await?;
    match required("KEYLO_REAL_FIXTURE_ACTION")?.as_str() {
        "seed_recovery" => {
            recovery::seed_recovery(&pool, &required("KEYLO_REAL_FIXTURE_SUFFIX")?).await?
        }
        "assert_recovery" => {
            recovery::assert_recovery(
                &pool,
                &required("KEYLO_REAL_FIXTURE_ORIGINAL_ID")?,
                &required("KEYLO_REAL_FIXTURE_REQUEST_ID")?,
                &required("KEYLO_REAL_FIXTURE_RECOVERY_ID")?,
            )
            .await?
        }
        "create_reader" => create_reader(&pool, &required("KEYLO_REAL_FIXTURE_USERNAME")?).await?,
        "fail_task" => {
            seed_failed_task(&pool, &required("KEYLO_REAL_FIXTURE_CERTIFICATE_ID")?).await?
        }
        "revoke_reader" => {
            let user = db::get_user_by_username(&pool, &required("KEYLO_REAL_FIXTURE_USERNAME")?)
                .await?
                .context("reader missing")?;
            let role = db::get_role_by_name(&pool, "admin")
                .await?
                .context("reader role missing")?;
            ensure!(
                db::revoke_role_from_user(&pool, &user.id, &role.id).await?,
                "reader role was not revoked"
            );
        }
        _ => anyhow::bail!("invalid browser fixture action"),
    }
    pool.close().await;
    Ok(())
}
