//! 在专用 PostgreSQL 测试库验证浏览器会话的空闲和绝对时限。

#[allow(dead_code)]
#[path = "support/keylo_console_session_http.rs"]
mod browser;
#[allow(dead_code)]
#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_database.rs"]
mod database;
#[allow(dead_code)]
#[path = "support/keylo_console_session_fixture.rs"]
mod fixture;
#[allow(dead_code)]
#[path = "support/keylo_console_http.rs"]
mod http;

use aes_gcm::aead::{rand_core::RngCore, OsRng};
use anyhow::{ensure, Context, Result};
use axum::{
    body::Body,
    http::{header, Method, Request},
    Router,
};
use browser::Browser;
use keylo::{config::Config, keylo_console, state::AppState};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::sync::Arc;

fn secret() -> String {
    let mut bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn app(config: Config, pool: &PgPool) -> Result<Router> {
    let state = AppState::new(config, Some(Arc::new(pool.clone())))?;
    Ok(keylo_console::routes().with_state(state))
}

fn expect(reply: &http::Reply, status: u16, _: Option<&str>) -> Result<()> {
    ensure!(
        reply.status.as_u16() == status,
        "expected HTTP {status}, received {}",
        reply.status.as_u16()
    );
    Ok(())
}

async fn sign_in(fixture: &fixture::SessionFixture) -> Result<(Browser, Value)> {
    sign_in_as(fixture, &fixture.username, &fixture.password).await
}

async fn sign_in_as(
    fixture: &fixture::SessionFixture,
    username: &str,
    password: &str,
) -> Result<(Browser, Value)> {
    let bootstrap = http::bootstrap(&fixture.router).await?;
    let browser = Browser::from_reply(&bootstrap)?;
    let reply = browser
        .write(
            &fixture.router,
            Method::POST,
            "/api/v1/session",
            Some(&json!({"username": username, "password": password})),
        )
        .await?;
    ensure!(reply.status == 200, "login failed");
    Ok((Browser::from_reply(&reply)?, reply.body))
}

fn lifetime(body: &Value) -> Result<(i64, i64, i64)> {
    let value = &body["lifetime"];
    Ok((
        value["server_time"]
            .as_i64()
            .context("missing server time")?,
        value["idle_expires_at"]
            .as_i64()
            .context("missing idle expiry")?,
        value["absolute_expires_at"]
            .as_i64()
            .context("missing absolute expiry")?,
    ))
}

async fn bound_write(
    fixture: &fixture::SessionFixture,
    browser: &Browser,
    method: Method,
    path: &str,
    session_id: &str,
) -> Result<http::Reply> {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::COOKIE, &browser.cookie)
        .header(header::ORIGIN, http::ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-csrf-token", &browser.csrf)
        .header("x-session-id", session_id)
        .body(Body::from("{}"))?;
    http::send(&fixture.router, request).await
}

async fn assign_test_role(
    fixture: &fixture::SessionFixture,
    user: &str,
    role: &str,
) -> Result<String> {
    let principal = fixture::principal_id(&fixture.admin, user).await?;
    keylo::db::upsert_organization_membership(
        &fixture.admin,
        &fixture.organization_id,
        &principal,
        "active",
        None,
        Some("admin"),
    )
    .await?;
    keylo::db::assign_organization_role(
        &fixture.admin,
        &fixture.organization_id,
        &principal,
        role,
        None,
    )
    .await?;
    Ok(principal)
}

async fn suspend_test_membership(fixture: &fixture::SessionFixture, principal: &str) -> Result<()> {
    sqlx::query("UPDATE organization_memberships SET status = 'suspended' WHERE organization_id = $1 AND principal_id = $2")
        .bind(&fixture.organization_id).bind(principal).execute(&fixture.admin).await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn organization_admin_policy_requires_active_membership() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::SessionFixture::create(&admin, &runtime).await?;
        let username = format!("org-role-{}", secret());
        let password = format!("Aa1!{}", secret());
        let user = keylo::db::create_user(&admin, &username, &format!("{username}@example.test"), Some(&password)).await?;
        let principal = assign_test_role(&fixture, &user.id, "keylo-console-org-admin").await?;
        let (_, login) = sign_in_as(&fixture, &username, &password).await?;
        let (now, idle, absolute) = lifetime(&login)?;
        ensure!(idle - now == 900 && absolute - now == 28800, "organization admin policy mismatch");
        ensure!(login["is_platform_admin"] == false, "organization admin became platform admin");
        suspend_test_membership(&fixture, &principal).await?;
        let (_, login) = sign_in_as(&fixture, &username, &password).await?;
        let (now, idle, absolute) = lifetime(&login)?;
        ensure!(idle - now == 1800 && absolute - now == 86400, "suspended member retained admin policy");
        sqlx::query("UPDATE organization_role_bindings SET role_id = 'keylo-console-org-member' WHERE organization_id = $1 AND principal_id = $2 AND role_id = 'keylo-console-org-admin'")
            .bind(&fixture.organization_id).bind(&principal).execute(&admin).await?;
        sqlx::query("UPDATE organization_memberships SET status = 'active' WHERE organization_id = $1 AND principal_id = $2")
            .bind(&fixture.organization_id).bind(&principal).execute(&admin).await?;
        let (_, login) = sign_in_as(&fixture, &username, &password).await?;
        let (now, idle, absolute) = lifetime(&login)?;
        ensure!(idle - now == 1800 && absolute - now == 86400, "ordinary organization role used admin policy");
        Ok(())
    }).await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn browser_lifetime_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::SessionFixture::create(&admin, &runtime).await?;
        let (browser, login) = sign_in(&fixture).await?;
        let (now, idle, absolute) = lifetime(&login)?;
        ensure!((899..=900).contains(&(idle - now)), "administrator idle policy");
        ensure!((28_799..=28_800).contains(&(absolute - now)), "administrator absolute policy");
        let token = browser.token(&fixture.config)?;
        // 将空闲截止时间调近，普通读取和组织切换不得续期。
        sqlx::query("UPDATE console_browser_sessions SET idle_expires_at = clock_timestamp() + INTERVAL '90 seconds' WHERE token_hash = $1")
            .bind(keylo::keylo_console::browser::token_digest(&token)).execute(&admin).await?;
        let read = browser.get(&fixture.router, "/api/v1/session").await?;
        ensure!(read.status == 200, "session read failed");
        let (_, shortened, _) = lifetime(&read.body)?;
        let selection = browser.write(&fixture.router, Method::PUT, "/api/v1/session/organization",
            Some(&json!({"organization_id": fixture.organization_id}))).await?;
        ensure!(selection.status == 200, "organization selection failed");
        let (_, selected_idle, selected_absolute) = lifetime(&selection.body)?;
        ensure!(selected_idle == shortened && selected_absolute == absolute, "selection extended session");
        ensure!(selection.body["session_id"] == login["session_id"], "selection changed login identity");
        let browser = Browser::from_reply(&selection)?;
        let activity = browser.write(&fixture.router, Method::POST, "/api/v1/session/activity", Some(&json!({}))).await?;
        ensure!(activity.status == 200, "activity failed");
        let new_idle = activity.body["idle_expires_at"].as_i64().context("missing activity expiry")?;
        ensure!(new_idle > shortened && new_idle <= absolute, "activity did not extend within the cap");
        let token = browser.token(&fixture.config)?;
        let digest = keylo::keylo_console::browser::token_digest(&token);
        sqlx::query("UPDATE console_browser_sessions SET expires_at = clock_timestamp() + INTERVAL '90 seconds', idle_expires_at = clock_timestamp() + INTERVAL '10 seconds' WHERE token_hash = $1")
            .bind(&digest).execute(&admin).await?;
        let activity = browser.write(&fixture.router, Method::POST, "/api/v1/session/activity", Some(&json!({}))).await?;
        ensure!(activity.status == 200 && activity.body["idle_expires_at"] == activity.body["absolute_expires_at"], "activity did not respect absolute cap");
        sqlx::query("UPDATE console_browser_sessions SET idle_expires_at = clock_timestamp() - INTERVAL '1 second' WHERE token_hash = $1")
            .bind(&digest).execute(&admin).await?;
        let activity = browser.write(&fixture.router, Method::POST, "/api/v1/session/activity", Some(&json!({}))).await?;
        ensure!(activity.status == 401, "expired session was revived");
        ensure!(browser.get(&fixture.router, "/api/v1/session").await?.status == 401, "expired read accepted");
        let denied = browser.write(&fixture.router, Method::PUT, "/api/v1/session/organization",
            Some(&json!({"organization_id": fixture.second_organization_id}))).await?;
        ensure!(denied.status == 401, "expired session switched organization");
        Ok(())
    }).await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn ordinary_user_and_policy_snapshot() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::SessionFixture::create(&admin, &runtime).await?;
        let username = format!("ordinary-{}", secret());
        let password = format!("Aa1!{}", secret());
        keylo::db::create_user(&admin, &username, &format!("{username}@example.test"), Some(&password)).await?;
        let (browser, login) = sign_in_as(&fixture, &username, &password).await?;
        let (now, idle, absolute) = lifetime(&login)?;
        ensure!(login["is_platform_admin"] == false, "ordinary user classified as administrator");
        ensure!(idle - now == 1800 && absolute - now == 86400, "ordinary policy mismatch");
        let wrong = bound_write(&fixture, &browser, Method::POST, "/api/v1/session/activity", "stale-login").await?;
        ensure!(wrong.status == 409 && wrong.body["code"] == "session_changed", "stale activity accepted");
        let wrong = bound_write(&fixture, &browser, Method::DELETE, "/api/v1/session", "stale-login").await?;
        ensure!(wrong.status == 409 && !wrong.headers.contains_key(header::SET_COOKIE), "stale logout cleared cookie");
        ensure!(browser.get(&fixture.router, "/api/v1/session").await?.status == 200, "stale logout revoked session");
        sqlx::query("UPDATE system_settings SET value = $1 WHERE key = 'console.session.security_policy'")
            .bind(json!({"admin_idle_minutes": 10, "admin_absolute_minutes": 60,
                "user_idle_minutes": 5, "user_absolute_minutes": 30, "version": 2}))
            .execute(&admin).await?;
        let active = browser.write(&fixture.router, Method::POST, "/api/v1/session/activity", Some(&json!({}))).await?;
        ensure!(active.status == 200 && active.body["absolute_expires_at"] == absolute, "policy changed existing session");
        let (new_browser, new_login) = sign_in_as(&fixture, &username, &password).await?;
        let (now, idle, absolute) = lifetime(&new_login)?;
        ensure!(idle - now == 300 && absolute - now == 1800, "new policy not applied");
        let token = new_browser.token(&fixture.config)?;
        let digest = keylo::keylo_console::browser::token_digest(&token);
        sqlx::query("UPDATE console_browser_sessions SET expires_at = NOW() - INTERVAL '1 second', idle_expires_at = NOW() - INTERVAL '1 second' WHERE token_hash = $1")
            .bind(digest).execute(&admin).await?;
        let expired = new_browser.write(&fixture.router, Method::POST, "/api/v1/session/activity", Some(&json!({}))).await?;
        ensure!(expired.status == 401, "absolute expiry was revived");
        Ok(())
    }).await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn upgrade_legacy_browser_sessions() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::SessionFixture::create(&admin, &runtime).await?;
        let (admin_browser, admin_login) = sign_in(&fixture).await?;
        ensure!(lifetime(&admin_login)?.1 - lifetime(&admin_login)?.0 == 900, "installer has incorrect idle policy");
        let username = format!("legacy-{}", secret());
        let password = format!("Aa1!{}", secret());
        let user = keylo::db::create_user(&admin, &username, &format!("{username}@example.test"), Some(&password)).await?;
        let principal = assign_test_role(&fixture, &user.id, "keylo-console-org-admin").await?;
        suspend_test_membership(&fixture, &principal).await?;
        let (user_browser, _) = sign_in_as(&fixture, &username, &password).await?;
        let digest = |browser: &Browser| -> Result<String> {
            Ok(keylo::keylo_console::browser::token_digest(&browser.token(&fixture.config)?))
        };
        let admin_digest = digest(&admin_browser)?;
        let user_digest = digest(&user_browser)?;
        let mut tx = admin.begin().await?;
        keylo::db::set_global_scope(&mut tx).await?;
        // 重建升级前的表结构，并保留原有绝对截止时间。
        sqlx::raw_sql("CREATE TABLE user_roles (user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE, assigned_at TIMESTAMP NOT NULL DEFAULT NOW(),
            PRIMARY KEY (user_id, role_id));
            INSERT INTO user_roles (user_id, role_id, assigned_at)
            SELECT p.ref_id, pr.role_id, pr.assigned_at FROM principal_roles pr
            JOIN principals p ON p.id = pr.principal_id AND p.principal_type = 'user';")
            .execute(&mut *tx).await?;
        sqlx::query("ALTER TABLE console_browser_sessions DROP COLUMN idle_expires_at, DROP COLUMN idle_timeout_seconds, DROP COLUMN login_session_id")
            .execute(&mut *tx).await?;
        sqlx::query("UPDATE console_browser_sessions SET expires_at = clock_timestamp() + INTERVAL '4 hours' WHERE token_hash IN ($1, $2)")
            .bind(&admin_digest).bind(&user_digest).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO console_browser_sessions (id, token_hash, user_id, browser_auth_version, expires_at, mfa_verified)
            SELECT $1, $2, user_id, browser_auth_version, clock_timestamp() - INTERVAL '1 second', mfa_verified
            FROM console_browser_sessions WHERE token_hash = $3")
            .bind(uuid::Uuid::new_v4().to_string()).bind(keylo::keylo_console::browser::token_digest(&secret()))
            .bind(&user_digest).execute(&mut *tx).await?;
        sqlx::query("CREATE TEMP TABLE legacy_console_expiries ON COMMIT DROP AS SELECT id, expires_at FROM console_browser_sessions")
            .execute(&mut *tx).await?;
        sqlx::raw_sql(include_str!("../migrations/20270101040000_add_console_session_lifetime.sql"))
            .execute(&mut *tx).await?;
        sqlx::query("DROP TABLE user_roles").execute(&mut *tx).await?;
        let preserved: bool = sqlx::query_scalar("SELECT bool_and(s.expires_at = old.expires_at AND s.id = s.login_session_id AND s.idle_expires_at <= s.expires_at)
            FROM console_browser_sessions s JOIN legacy_console_expiries old ON old.id = s.id")
            .fetch_one(&mut *tx).await?;
        ensure!(preserved, "migration changed a legacy absolute deadline or login identity");
        for (digest, expected) in [(&admin_digest, 900_i64), (&user_digest, 1800_i64)] {
            let seconds: i64 = sqlx::query_scalar("SELECT idle_timeout_seconds FROM console_browser_sessions WHERE token_hash = $1")
                .bind(digest).fetch_one(&mut *tx).await?;
            ensure!(seconds == expected, "legacy account received the wrong idle policy");
        }
        let expired_stays_expired: bool = sqlx::query_scalar("SELECT bool_and(idle_expires_at <= clock_timestamp()) FROM console_browser_sessions WHERE expires_at <= clock_timestamp()")
            .fetch_one(&mut *tx).await?;
        ensure!(expired_stays_expired, "migration revived an expired session");
        tx.commit().await?;
        ensure!(admin_browser.get(&fixture.router, "/api/v1/session").await?.status == 200, "legacy session rejected");
        Ok(())
    }).await
}
