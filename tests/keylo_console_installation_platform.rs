//! PostgreSQL acceptance for platform installation and TOTP login.

#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_database.rs"]
mod database;
#[path = "support/keylo_console_http.rs"]
mod http;
#[path = "support/keylo_console_migration_preservation.rs"]
mod migration_preservation;

use anyhow::{ensure, Context, Result};
use axum::Router;
use http::{bootstrap, Browser, ORIGIN};
use keylo::{config::Config, keylo_console, models, state::AppState};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::sync::Arc;
use totp_rs::{Algorithm, Secret, TOTP};

fn app(config: Config, pool: &PgPool) -> Result<Router> {
    let state = AppState::new(config, Some(Arc::new(pool.clone())))?;
    Ok(keylo_console::routes().with_state(state))
}

fn totp(seed: &str) -> Result<TOTP> {
    let secret = Secret::Encoded(seed.to_owned())
        .to_bytes()
        .map_err(|_| anyhow::anyhow!("invalid test seed"))?;
    TOTP::new(
        Algorithm::SHA1,
        6,
        0,
        30,
        secret,
        Some("Keylo".into()),
        "test".into(),
    )
    .map_err(|_| anyhow::anyhow!("could not create test TOTP"))
}

fn request(credential: &str, password: &str, seed: &str, code: &str) -> Value {
    json!({"installation_credential": credential, "mode": "platform",
        "deployment_mode": "standalone-admin", "site_name": "Test site",
        "public_url": "https://keylo.example.test", "administrator": {
            "username": "platform-admin", "password": password
        }, "totp": {"secret": seed, "code": code}, "recovery_codes": true})
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_installation_and_totp_login() -> Result<()> {
    let credential = models::generate_totp_seed();
    let password = format!("Aa1!{}", uuid::Uuid::new_v4().simple());
    let seed = models::generate_totp_seed();
    let mut config = config::configuration(&credential, ORIGIN)?;
    config.oidc_public_issuer = Some("https://keylo.example.test".into());
    config.mfa_secret_key = Some("01234567890123456789012345678901".into());
    config.mfa_require_for_admins = true;
    database::with_database(move |admin, runtime| async move {
        scenario(&admin, &runtime, config, &credential, &password, &seed).await
    })
    .await
}

async fn scenario(
    admin: &PgPool,
    runtime: &PgPool,
    config: Config,
    credential: &str,
    password: &str,
    seed: &str,
) -> Result<()> {
    let router = app(config.clone(), runtime)?;
    let initial = bootstrap(&router).await?;
    ensure!(
        initial.body["public_url"] == "https://keylo.example.test"
            && initial.body["mfa_setup_available"] == true
            && initial.body["mfa_setup_required"] == true,
        "incorrect bootstrap settings"
    );
    let browser = Browser::from_bootstrap(&initial)?;
    let totp = totp(seed)?;
    let now = chrono::Utc::now().timestamp() as u64;
    let body = request(credential, password, seed, &totp.generate(now));
    check_rollback(admin, &router, &browser, &body).await?;
    let tampered = browser
        .with_tampered_cookie()
        .post(&router, "/api/v1/installation", body.clone())
        .await?;
    ensure!(
        tampered.status.as_u16() == 403,
        "tampered browser cookie was accepted"
    );
    for (field, value) in [
        ("deployment_mode", json!("saas-platform")),
        ("public_url", json!("https://other.example.test")),
        ("totp", Value::Null),
    ] {
        let mut invalid = body.clone();
        invalid[field] = value;
        let reply = browser
            .post(&router, "/api/v1/installation", invalid)
            .await?;
        ensure!(
            reply.status.as_u16() == 400,
            "invalid platform request was accepted"
        );
    }
    let (a, b) = tokio::join!(
        browser.post(&router, "/api/v1/installation", body.clone()),
        browser.post(&router, "/api/v1/installation", body)
    );
    let (a, b) = (a?, b?);
    let (success, conflict) = if a.status.as_u16() == 201 {
        (a, b)
    } else {
        (b, a)
    };
    ensure!(
        success.status.as_u16() == 201 && conflict.status.as_u16() == 409,
        "concurrent platform installation did not produce one success"
    );
    ensure!(
        success.body["organization_id"].is_null(),
        "unexpected initial organization"
    );
    let user = success.body["administrator_id"]
        .as_str()
        .context("missing administrator")?;
    check_records(admin, user, seed).await?;
    let ready = http::get(&router, "/api/v1/bootstrap").await?;
    ensure!(
        ready.body["installation"] == "ready" && ready.body["site_name"] == "Test site",
        "installation settings did not persist"
    );
    migration_preservation::check(admin, &config, user).await?;
    check_login(&router, &browser, &totp, now, password).await
}

async fn check_rollback(
    admin: &PgPool,
    router: &Router,
    browser: &Browser,
    body: &Value,
) -> Result<()> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "CREATE FUNCTION keylo_test_platform_reject() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'test failure'; END $$;
         CREATE TRIGGER keylo_test_platform_reject BEFORE INSERT ON system_settings FOR EACH ROW
         WHEN (NEW.key = 'console.installation.completed') EXECUTE FUNCTION keylo_test_platform_reject();",
    )).execute(admin).await?;
    let reply = browser
        .post(router, "/api/v1/installation", body.clone())
        .await?;
    ensure!(
        reply.status.as_u16() == 503,
        "injected failure did not reject installation"
    );
    let counts: (i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM principal_roles),
         (SELECT count(*) FROM mfa_totp_credentials),
         (SELECT count(*) FROM system_settings WHERE key LIKE 'console.installation.%'),
         (SELECT count(*) FROM audit_logs WHERE event_type = 'console.installation')",
    )
    .fetch_one(admin)
    .await?;
    ensure!(
        counts == (0, 0, 0, 0, 0),
        "failed platform installation left partial records"
    );
    let grants: i64 =
        sqlx::query_scalar("SELECT count(*) FROM console_installation_platform_grants")
            .fetch_one(admin)
            .await?;
    ensure!(grants == 0, "failed platform installation left permissions");
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "DROP TRIGGER keylo_test_platform_reject ON system_settings; DROP FUNCTION keylo_test_platform_reject();"
    )).execute(admin).await?;
    Ok(())
}

async fn check_records(admin: &PgPool, user: &str, seed: &str) -> Result<()> {
    let (class, role, organizations, encrypted): (String, String, i64, String) = sqlx::query_as(
        "SELECT u.user_class, r.name, (SELECT count(*) FROM organizations WHERE kind = 'customer'), t.encrypted_seed
         FROM users u JOIN principals p ON p.principal_type = 'user' AND p.ref_id = u.id
         JOIN principal_roles ur ON ur.principal_id = p.id JOIN roles r ON r.id = ur.role_id
         JOIN mfa_totp_credentials t ON t.user_id = u.id AND t.enabled_at IS NOT NULL WHERE u.id = $1")
        .bind(user).fetch_one(admin).await?;
    ensure!(
        class == "internal_employee"
            && role == "keylo_console_platform_admin"
            && organizations == 0,
        "incorrect platform identity or role"
    );
    ensure!(
        !encrypted.contains(seed),
        "TOTP seed was stored in plaintext"
    );
    let memberships: i64 = sqlx::query_scalar("SELECT count(*) FROM organization_memberships m
        JOIN principals p ON p.id = m.principal_id WHERE p.ref_id = $1 AND p.principal_type = 'user'")
        .bind(user).fetch_one(admin).await?;
    ensure!(
        memberships == 0,
        "platform account unexpectedly belongs to an organization"
    );
    let permission: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM principal_roles ur
        JOIN principals principal ON principal.id = ur.principal_id AND principal.principal_type = 'user'
        JOIN role_permissions rp ON rp.role_id = ur.role_id JOIN permissions p ON p.id = rp.permission_id
        WHERE principal.ref_id = $1 AND p.name = 'platform.accounts.read')")
        .bind(user).fetch_one(admin).await?;
    ensure!(permission, "platform role lacks its expected permission");
    Ok(())
}

async fn check_login(
    router: &Router,
    browser: &Browser,
    totp: &TOTP,
    now: u64,
    password: &str,
) -> Result<()> {
    let login = browser
        .post(
            router,
            "/api/v1/session",
            json!({"username":"platform-admin", "password":password}),
        )
        .await?;
    ensure!(login.status.as_u16() == 202, "login did not require TOTP");
    let id = login.body["verification_id"]
        .as_str()
        .context("missing verification ID")?;
    let reused = browser
        .post(
            router,
            "/api/v1/session/verification",
            json!({"verification_id":id,"code":totp.generate(now)}),
        )
        .await?;
    ensure!(
        reused.status.as_u16() != 200,
        "enrollment code was reusable"
    );
    let verified = browser
        .post(
            router,
            "/api/v1/session/verification",
            json!({"verification_id":id,"code":totp.generate((now / 30 + 1) * 30)}),
        )
        .await?;
    ensure!(
        verified.status.as_u16() == 200
            && verified.body["platform_permissions"]
                .as_array()
                .is_some_and(|permissions| permissions
                    .iter()
                    .any(|p| p == "platform.accounts.read")),
        "platform login did not return permissions"
    );
    Ok(())
}
