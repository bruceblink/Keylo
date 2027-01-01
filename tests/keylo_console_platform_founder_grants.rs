//! Isolated PostgreSQL acceptance for installation-only platform permissions.

#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_database.rs"]
mod database;
#[path = "support/keylo_console_org_http.rs"]
mod http;

use anyhow::{ensure, Context, Result};
use axum::{http::Method, Router};
use keylo::{db, keylo_console, models, state::AppState};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::sync::Arc;

const ROLE: &str = "keylo-console-platform-admin";
const PERMISSIONS: [&str; 4] = [
    "platform.identity_sources.write",
    "platform.private_ca.trust_domains.write",
    "platform.private_ca.profiles.write",
    "platform.workload_identities.write",
];

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn installation_grants_are_personal_and_remain_revoked() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let credential = models::generate_totp_seed();
        let mut config = config::configuration(&credential, http::ORIGIN)?;
        config.oidc_public_issuer = Some(http::ORIGIN.into());
        let state = AppState::new(config, Some(Arc::new(runtime)))?;
        let router = keylo_console::routes().with_state(state);
        let browser = http::bootstrap(&router).await?;
        let password = format!("Aa1!{}", uuid::Uuid::new_v4().simple());
        let installed = browser
            .post(
                &router,
                "/api/v1/installation",
                &json!({"installation_credential":credential,"mode":"platform",
                    "deployment_mode":"standalone-admin","site_name":"Test",
                    "public_url":http::ORIGIN,"administrator":{"username":"founder","password":password}}),
            )
            .await?;
        http::expect(&installed, 201, None)?;
        let founder = installed.body["administrator_id"]
            .as_str()
            .context("missing founder")?;
        let founder_browser = login(&router, "founder", &password).await?;
        check_permissions(&router, &founder_browser, &PERMISSIONS).await?;
        let anonymous = http::anonymous_get(&router, "/api/v1/platform/identity-sources").await?;
        http::expect(&anonymous, 401, Some("unauthenticated"))?;
        check_sensitive_requires_totp(&router, &founder_browser).await?;

        let other = db::create_user_with_email_verified_as_class(
            &admin, "other-admin", "other@example.test", Some(&password), false, "internal_employee",
        ).await?;
        db::assign_role_to_user(&admin, &other.id, ROLE).await?;
        let other_browser = login(&router, "other-admin", &password).await?;
        check_permissions(&router, &other_browser, &[]).await?;
        let copied = sqlx::query(
            "INSERT INTO console_installation_platform_grants (user_id, permission_id)
             SELECT $1, id FROM permissions WHERE name = $2",
        ).bind(&other.id).bind(PERMISSIONS[0]).execute(&admin).await;
        ensure!(copied.is_err(), "another user received an installation grant");

        reset_upgrade(&admin).await?;
        sqlx::query("INSERT INTO audit_logs (id, event_type, detail)
                     SELECT $1, 'rbac.role.permission_revoked', 'role_id=unrelated, permission_id=' || id
                     FROM permissions WHERE name = $2")
            .bind(uuid::Uuid::new_v4().to_string()).bind(PERMISSIONS[0]).execute(&admin).await?;
        replay_migration(&admin).await?;
        check_permissions(&router, &founder_browser, &PERMISSIONS).await?;
        check_permissions(&router, &other_browser, &[]).await?;

        reset_upgrade(&admin).await?;
        sqlx::query("INSERT INTO audit_logs (id, event_type, detail)
                     SELECT $1, 'rbac.role.permission_revoked', 'role_id=' || $3 || ', permission_id=' || id
                     FROM permissions WHERE name = $2")
            .bind(uuid::Uuid::new_v4().to_string()).bind(PERMISSIONS[0]).bind(ROLE).execute(&admin).await?;
        replay_migration(&admin).await?;
        check_permissions(&router, &founder_browser, &PERMISSIONS[1..]).await?;

        sqlx::query("DELETE FROM console_installation_platform_grants WHERE user_id = $1
                     AND permission_id = (SELECT id FROM permissions WHERE name = $2)")
            .bind(founder).bind(PERMISSIONS[1]).execute(&admin).await?;
        replay_migration(&admin).await?;
        check_permissions(&router, &founder_browser, &PERMISSIONS[2..]).await?;
        ensure!(db::revoke_role_from_user(&admin, founder, ROLE).await?);
        check_permissions(&router, &founder_browser, &[]).await?;
        db::assign_role_to_user(&admin, founder, ROLE).await?;
        replay_migration(&admin).await?;
        check_permissions(&router, &founder_browser, &[]).await?;
        reset_upgrade(&admin).await?;
        sqlx::query("INSERT INTO audit_logs (id, event_type, detail)
                     VALUES ($1, 'rbac.user.role_revoked', $2)")
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(format!("target_user_id={founder}, role_id={ROLE}"))
            .execute(&admin).await?;
        replay_migration(&admin).await?;
        check_permissions(&router, &founder_browser, &[]).await?;
        reset_upgrade(&admin).await?;
        sqlx::query("INSERT INTO audit_logs (id, event_type) VALUES ($1, 'console.installation')")
            .bind(uuid::Uuid::new_v4().to_string()).execute(&admin).await?;
        replay_migration(&admin).await?;
        check_permissions(&router, &founder_browser, &[]).await?;
        Ok(())
    }).await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn saas_installation_uses_tenant_scoped_audit_for_upgrade() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let credential = models::generate_totp_seed();
        let mut config = config::configuration(&credential, http::ORIGIN)?;
        config.mode = keylo::config::KeyloMode::SaasPlatform;
        config.oidc_public_issuer = Some(http::ORIGIN.into());
        let state = AppState::new(config, Some(Arc::new(runtime)))?;
        let router = keylo_console::routes().with_state(state);
        let browser = http::bootstrap(&router).await?;
        let password = format!("Aa1!{}", uuid::Uuid::new_v4().simple());
        let reply = browser.post(&router, "/api/v1/installation", &json!({
            "installation_credential":credential,"mode":"platform","deployment_mode":"saas-platform",
            "site_name":"Test","public_url":http::ORIGIN,"organization_name":"Test organization",
            "administrator":{"username":"founder","password":password}
        })).await?;
        http::expect(&reply, 201, None)?;
        let tenant_scoped: bool = sqlx::query_scalar(
            "SELECT tenant_id IS NOT NULL FROM audit_logs WHERE event_type = 'console.installation'",
        ).fetch_one(&admin).await?;
        ensure!(tenant_scoped, "installation audit should have a tenant");
        reset_upgrade(&admin).await?;
        replay_migration(&admin).await?;
        let founder = login(&router, "founder", &password).await?;
        check_permissions(&router, &founder, &PERMISSIONS).await
    }).await
}

/// Simulate an installed database just before the new migration.
async fn reset_upgrade(pool: &PgPool) -> Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM console_installation_platform_grants")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "DELETE FROM system_settings WHERE key = 'console.installation.platform_grants_migrated'",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn login(router: &Router, username: &str, password: &str) -> Result<http::Browser> {
    let browser = http::bootstrap(router).await?;
    let reply = browser
        .post(
            router,
            "/api/v1/session",
            &json!({"username":username,"password":password}),
        )
        .await?;
    http::expect(&reply, 200, None)?;
    http::Browser::from_reply(&reply)
}

async fn check_permissions(
    router: &Router,
    browser: &http::Browser,
    expected: &[&str],
) -> Result<()> {
    let reply = browser.get(router, "/api/v1/session").await?;
    http::expect(&reply, 200, None)?;
    let permissions: &Vec<Value> = reply.body["platform_permissions"]
        .as_array()
        .context("missing permissions")?;
    for permission in PERMISSIONS {
        ensure!(
            permissions.contains(&json!(permission)) == expected.contains(&permission),
            "incorrect permission {permission}"
        );
    }
    ensure!(!permissions.contains(&json!("platform.private_ca.certificates.write")));
    Ok(())
}

async fn check_sensitive_requires_totp(router: &Router, browser: &http::Browser) -> Result<()> {
    let version = format!("\"{}\"", "a".repeat(64));
    let operation = uuid::Uuid::new_v4().to_string();
    let reply = browser
        .write_with_headers(
            router,
            Method::PUT,
            "/api/v1/platform/identity-sources/missing/status",
            &json!({"active":false}),
            &[("if-match", &version), ("idempotency-key", &operation)],
        )
        .await?;
    http::expect(&reply, 403, Some("permission_denied"))
}

async fn replay_migration(pool: &PgPool) -> Result<()> {
    let migration = std::fs::read_to_string(
        "migrations/20270101000000_add_console_installation_platform_grants.sql",
    )?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(migration))
        .execute(pool)
        .await?;
    Ok(())
}
