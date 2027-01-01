//! 在隔离 PostgreSQL 库验证平台角色升级和安装授权撤销。

#[allow(dead_code)]
#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_database.rs"]
mod database;
#[allow(dead_code)]
#[path = "support/keylo_console_http.rs"]
mod http;

use anyhow::{ensure, Context, Result};
use axum::Router;
use keylo::{db, keylo_console, models, state::AppState};
use serde_json::json;
use sqlx::{PgPool, Postgres, Transaction};
use std::sync::Arc;
use totp_rs::{Algorithm, Secret, TOTP};

const MIGRATION: &str = include_str!("../migrations/20270101080000_use_principal_roles.sql");
const OLD_GRANTS: &str =
    include_str!("../migrations/20270101000000_add_console_installation_platform_grants.sql");

/// 通过真实安装入口创建首位平台管理员和四条安装授权。
async fn install_platform(pool: &PgPool) -> Result<String> {
    let credential = models::generate_totp_seed();
    let seed = models::generate_totp_seed();
    let password = format!("Aa1!{}", uuid::Uuid::new_v4());
    let mut config = config::configuration(&credential, http::ORIGIN)?;
    config.oidc_public_issuer = Some("https://keylo.example.test".into());
    config.mfa_secret_key = Some(uuid::Uuid::new_v4().simple().to_string());
    config.mfa_require_for_admins = true;
    let state = AppState::new(config, Some(Arc::new(pool.clone())))?;
    let router: Router = keylo_console::routes().with_state(state);
    let bytes = Secret::Encoded(seed.clone())
        .to_bytes()
        .map_err(|_| anyhow::anyhow!("invalid test seed"))?;
    let totp = TOTP::new(Algorithm::SHA1, 6, 0, 30, bytes, None, "test".into())
        .map_err(|_| anyhow::anyhow!("invalid test TOTP"))?;
    let initial = http::bootstrap(&router).await?;
    let browser = http::Browser::from_bootstrap(&initial)?;
    let result = browser.post(&router, "/api/v1/installation", json!({
        "installation_credential": credential, "mode": "platform", "deployment_mode": "standalone-admin",
        "site_name": "Test site", "public_url": "https://keylo.example.test",
        "administrator": {"username": "platform-admin", "password": password},
        "totp": {"secret": seed, "code": totp.generate(chrono::Utc::now().timestamp() as u64)}
    })).await?;
    ensure!(result.status == 201, "platform installation failed");
    Ok(result.body["administrator_id"]
        .as_str()
        .context("missing administrator")?
        .into())
}

/// 重建 3.0.3 的表、安装授权函数和触发器，并模拟仅写旧表的首位管理员。
async fn restore_legacy(tx: &mut Transaction<'_, Postgres>, user: &str) -> Result<()> {
    db::set_global_scope(tx).await?;
    sqlx::raw_sql("DROP TRIGGER keylo_console_remove_installation_grants ON principal_roles;
        DROP TRIGGER keylo_console_remove_principal_grants ON principals;
        CREATE TABLE user_roles (user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
            assigned_at TIMESTAMP NOT NULL DEFAULT NOW(), PRIMARY KEY (user_id, role_id));
        INSERT INTO user_roles (user_id, role_id, assigned_at)
            SELECT p.ref_id, pr.role_id, pr.assigned_at FROM principal_roles pr
            JOIN principals p ON p.id = pr.principal_id AND p.principal_type = 'user';
        CREATE TRIGGER keylo_check_platform_role_owner BEFORE INSERT OR UPDATE OF role_id ON user_roles
            FOR EACH ROW EXECUTE FUNCTION keylo_check_platform_role_owner();")
        .execute(&mut **tx).await?;
    sqlx::raw_sql(OLD_GRANTS).execute(&mut **tx).await?;
    sqlx::query(
        "DELETE FROM principal_roles WHERE principal_id IN
        (SELECT id FROM principals WHERE principal_type = 'user' AND ref_id = $1)
        AND role_id = 'keylo-console-platform-admin'",
    )
    .bind(user)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn legacy_founder_and_revocation_survive_migration() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let user = install_platform(&runtime).await?;
        let mut tx = admin.begin().await?;
        restore_legacy(&mut tx, &user).await?;
        // 审计保留期可能已清理安装事件，已有授权仍须保留。
        sqlx::query("DELETE FROM audit_logs WHERE event_type = 'console.installation'")
            .execute(&mut *tx).await?;
        tx.commit().await?;
        let mut tx = admin.begin().await?;
        db::set_global_scope(&mut tx).await?;
        sqlx::raw_sql(MIGRATION).execute(&mut *tx).await?;
        tx.commit().await?;
        let mut tx = admin.begin().await?;
        db::set_global_scope(&mut tx).await?;
        sqlx::raw_sql(MIGRATION).execute(&mut *tx).await?;
        tx.commit().await?;
        let grants: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM console_installation_platform_grants WHERE user_id = $1",
        )
        .bind(&user)
        .fetch_one(&admin)
        .await?;
        ensure!(grants == 4, "installation grants were not preserved");
        let effective: i64 = sqlx::query_scalar("SELECT count(*) FROM console_installation_platform_grants g
            JOIN principals p ON p.principal_type = 'user' AND p.ref_id = g.user_id
            JOIN principal_roles pr ON pr.principal_id = p.id AND pr.role_id = 'keylo-console-platform-admin'
            WHERE g.user_id = $1")
            .bind(&user).fetch_one(&admin).await?;
        ensure!(effective == 4, "installation grants stopped being effective");
        let principal: String = sqlx::query_scalar(
            "SELECT id FROM principals WHERE principal_type = 'user' AND ref_id = $1",
        )
        .bind(&user)
        .fetch_one(&admin)
        .await?;
        ensure!(
            db::revoke_role_from_principal(&runtime, &principal, "keylo-console-platform-admin")
                .await?,
            "role was not revoked"
        );
        db::assign_role_to_principal(&runtime, &principal, "keylo-console-platform-admin").await?;
        let remaining: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM console_installation_platform_grants WHERE user_id = $1",
        )
        .bind(&user)
        .fetch_one(&admin)
        .await?;
        ensure!(remaining == 0, "reassignment restored installation grants");
        Ok(())
    })
    .await
}

/// 冲突迁移必须回滚，旧表与安装授权保持完整。
async fn reject_migration(pool: &PgPool) -> Result<()> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    ensure!(
        sqlx::raw_sql(MIGRATION).execute(&mut *tx).await.is_err(),
        "conflicting migration succeeded"
    );
    tx.rollback().await?;
    let exists: bool = sqlx::query_scalar("SELECT to_regclass('public.user_roles') IS NOT NULL")
        .fetch_one(pool)
        .await?;
    ensure!(exists, "failed migration removed the legacy table");
    Ok(())
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn conflicting_bindings_abort_without_changing_grants() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let founder = install_platform(&runtime).await?;
        let mut tx = admin.begin().await?;
        restore_legacy(&mut tx, &founder).await?;
        sqlx::query("INSERT INTO principals (id, principal_type, subject, ref_id, display_name)
            VALUES ('migration-test-service', 'service', 'service:migration-test', 'migration-test', 'Test service')")
            .execute(&mut *tx).await?;
        let role: String = sqlx::query_scalar("INSERT INTO roles (id, name, assignable_to, scope)
            VALUES ('migration-test-role', 'migration_test_role', 'all', 'platform') RETURNING id")
            .fetch_one(&mut *tx).await?;
        sqlx::query("INSERT INTO principal_roles (principal_id, role_id) VALUES ('migration-test-service', $1)")
            .bind(&role).execute(&mut *tx).await?;
        // 首位管理员的主体独有角色可能扩大权限，必须阻止升级。
        let principal: String = sqlx::query_scalar("SELECT id FROM principals WHERE principal_type = 'user' AND ref_id = $1")
            .bind(&founder).fetch_one(&mut *tx).await?;
        sqlx::query("INSERT INTO principal_roles (principal_id, role_id) VALUES ($1, $2)")
            .bind(&principal).bind(&role).execute(&mut *tx).await?;
        tx.commit().await?;
        reject_migration(&admin).await?;
        let grants: i64 = sqlx::query_scalar("SELECT count(*) FROM console_installation_platform_grants WHERE user_id = $1")
            .bind(&founder).fetch_one(&admin).await?;
        ensure!(grants == 4, "failed migration changed installation grants");
        sqlx::query("DELETE FROM principal_roles WHERE principal_id = $1 AND role_id = $2")
            .bind(&principal).bind(&role).execute(&admin).await?;
        let mut tx = admin.begin().await?;
        db::set_global_scope(&mut tx).await?;
        sqlx::raw_sql(MIGRATION).execute(&mut *tx).await?;
        tx.commit().await?;
        let retained: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM principal_roles
            WHERE principal_id = 'migration-test-service' AND role_id = $1)")
            .bind(&role).fetch_one(&admin).await?;
        ensure!(retained, "non-human role was removed");
        Ok(())
    }).await
}
