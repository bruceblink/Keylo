//! Real PostgreSQL acceptance for the Keylo Console installation API.
//! Set TEST_DATABASE_URL to the dedicated test database and run with --ignored.

#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_database.rs"]
mod database;
#[path = "support/keylo_console_http.rs"]
mod http;
#[path = "support/keylo_console_limits.rs"]
mod limits;

use aes_gcm::aead::{rand_core::RngCore, OsRng};
use anyhow::{ensure, Context, Result};
use axum::{http::header, routing::get, Router};
use http::{bootstrap, bootstrap_from, Browser, Reply, ORIGIN};
use keylo::{
    config::{Config, KeyloMode},
    keylo_console,
    state::AppState,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::sync::Arc;
use uuid::Uuid;

const INSTALL: &str = "/api/v1/installation";

fn secret() -> String {
    let mut bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn app(config: Config, pool: &PgPool) -> Result<Router> {
    let state = AppState::new(config, Some(Arc::new(pool.clone())))?;
    Ok(keylo_console::routes()
        .route("/readyz", get(keylo::handlers::readyz))
        .with_state(state))
}

fn installation(credential: &str, password: &str) -> Value {
    json!({
        "installation_credential": credential,
        "organization_name": "Acceptance organization",
        "administrator": { "username": "acceptance-admin", "password": password }
    })
}

fn check_error(reply: &Reply, status: u16, code: &str) -> Result<()> {
    let actual_code = safe_error_code(reply);
    ensure!(
        reply.status.as_u16() == status && actual_code == code,
        "expected HTTP {status} / {code}, received HTTP {} / {actual_code}",
        reply.status.as_u16()
    );
    for field in ["message", "request_id"] {
        ensure!(
            reply.body[field].as_str().is_some_and(|s| !s.is_empty()),
            "missing error field"
        );
    }
    ensure!(
        reply
            .headers
            .get(header::CACHE_CONTROL)
            .is_some_and(|v| v == "no-store"),
        "error response is cacheable"
    );
    ensure!(
        reply
            .headers
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            == reply.body["request_id"].as_str(),
        "error request ID does not match response header"
    );
    Ok(())
}

// Never print an arbitrary response value: it could contain a credential.
fn safe_error_code(reply: &Reply) -> &str {
    match reply.body["code"].as_str() {
        Some(
            code @ ("permission_denied" | "validation_failed" | "already_installed" | "unavailable"
            | "rate_limited"),
        ) => code,
        _ => "unrecognized",
    }
}

fn check_bootstrap(reply: &Reply, installation: &str, credential: &str) -> Result<()> {
    ensure!(
        reply.status.as_u16() == 200,
        "bootstrap returned HTTP {} / {}",
        reply.status.as_u16(),
        safe_error_code(reply)
    );
    ensure!(
        reply
            .headers
            .get(header::CACHE_CONTROL)
            .is_some_and(|v| v == "no-store"),
        "bootstrap is cacheable"
    );
    ensure!(
        reply.body["installation"] == installation,
        "unexpected installation state"
    );
    ensure!(reply.body["api_version"] == "1", "unexpected API version");
    ensure!(
        reply.body["login_methods"] == json!(["password"]),
        "unexpected login methods"
    );
    ensure!(
        reply.body["csrf_token"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "missing CSRF token"
    );
    ensure!(
        reply.body.as_object().is_some_and(|body| body.len() == 7),
        "unexpected bootstrap fields"
    );
    ensure!(
        reply.body["site_name"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "missing site name"
    );
    ensure!(reply.body["mode"] == "standalone-admin", "unexpected mode");
    check_modules(
        reply,
        &["authentication", "organization-management"],
        &["private-ca", "quota"],
    )?;
    ensure!(
        !reply.body.to_string().contains(credential),
        "bootstrap exposed credential"
    );
    let cookie = reply
        .headers
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| anyhow::anyhow!("bootstrap did not set cookie"))?;
    ensure!(
        cookie.starts_with("__Host-keylo-session="),
        "unexpected cookie name"
    );
    for flag in ["Path=/", "Secure", "HttpOnly", "SameSite=Strict"] {
        ensure!(
            cookie.split(';').any(|part| part.trim() == flag),
            "missing cookie flag"
        );
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn installation_browser_and_database_acceptance() -> Result<()> {
    let _diagnostics = limits::installation_diagnostics();
    let credential = secret();
    let password = format!("Aa1!{}", secret());
    let config = config::configuration(&credential, ORIGIN)?;
    database::with_database(move |admin, runtime| async move {
        installation_scenarios(&admin, &runtime, config, &credential, &password).await
    })
    .await
}

async fn installation_scenarios(
    admin: &PgPool,
    runtime: &PgPool,
    config: Config,
    credential: &str,
    password: &str,
) -> Result<()> {
    let router = app(config.clone(), runtime)?;
    let initial = bootstrap(&router).await?;
    check_bootstrap(&initial, "setup_required", credential).context("initial bootstrap")?;
    check_mode_variants(&config, runtime)
        .await
        .context("mode bootstrap")?;
    let browser = Browser::from_bootstrap(&initial)?;
    reject_invalid_requests(&router, &browser, credential, password)
        .await
        .context("reject invalid requests")?;
    check_missing_configuration(&config, runtime, credential, password)
        .await
        .context("missing installation configuration")?;
    check_existing_deployment(admin, &router, &browser, credential, password)
        .await
        .context("existing deployment")?;
    check_rollback(admin, &router, &browser, credential, password)
        .await
        .context("transaction rollback")?;
    limits::check_rate_limits(admin, runtime, &config)
        .await
        .context("PostgreSQL rate limit")?;
    limits::check_store_unavailable(runtime, &config)
        .await
        .context("security store failure")?;
    let installed = install_concurrently(admin, &router, &browser, credential, password)
        .await
        .context("concurrent installation")?;
    let restarted = app(config, runtime)?;
    check_bootstrap(&bootstrap(&restarted).await?, "ready", credential)?;
    let readiness = http::get(&restarted, "/readyz").await?;
    ensure!(
        readiness.status.as_u16() == 200,
        "readiness returned HTTP {}",
        readiness.status.as_u16()
    );
    ensure!(
        readiness.body["status"] == "ok"
            && readiness.body["checks"]["database"] == "ok"
            && readiness.body["checks"]["setup"]["completed"] == true,
        "readiness did not recognize completed installation"
    );
    let retry = browser
        .post(&restarted, INSTALL, installation(credential, password))
        .await?;
    check_error(&retry, 409, "already_installed")?;
    check_identity(admin, &installed, password)
        .await
        .context("installed identity")
}

fn check_modules(reply: &Reply, enabled: &[&str], unavailable: &[&str]) -> Result<()> {
    let modules = reply.body["modules"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("bootstrap modules are missing"))?;
    let contains = |key: &str| modules.iter().any(|module| module.as_str() == Some(key));
    ensure!(
        enabled.iter().all(|key| contains(key)),
        "enabled module is missing"
    );
    ensure!(
        unavailable.iter().all(|key| !contains(key)),
        "unavailable module was advertised"
    );
    Ok(())
}

async fn check_mode_variants(config: &Config, runtime: &PgPool) -> Result<()> {
    for (mode, name, enabled, unavailable) in [
        (
            KeyloMode::StandaloneIam,
            "standalone-iam",
            &["authentication", "applications"][..],
            &["organization-management", "private-ca", "quota"][..],
        ),
        (
            KeyloMode::SaasPlatform,
            "saas-platform",
            &["organization-management", "tenant-self-service", "quota"][..],
            &["private-ca"][..],
        ),
        (
            KeyloMode::StandalonePki,
            "standalone-pki",
            &["authentication", "private-ca"][..],
            &["organization-management", "applications", "quota"][..],
        ),
    ] {
        let mut variant = config.clone();
        variant.mode = mode;
        let reply = bootstrap(&app(variant, runtime)?).await?;
        ensure!(
            reply.status.as_u16() == 200,
            "mode bootstrap returned HTTP {} / {}",
            reply.status.as_u16(),
            safe_error_code(&reply)
        );
        ensure!(reply.body["mode"] == name, "incorrect bootstrap mode");
        check_modules(&reply, enabled, unavailable)?;
    }
    Ok(())
}

async fn reject_invalid_requests(
    router: &Router,
    browser: &Browser,
    credential: &str,
    password: &str,
) -> Result<()> {
    let foreign = bootstrap_from(router, Some("https://other.example.test")).await?;
    check_error(&foreign, 403, "permission_denied")?;
    let other_browser = Browser::from_bootstrap(&bootstrap(router).await?)?;
    ensure!(
        other_browser.csrf != browser.csrf,
        "anonymous browsers share a CSRF token"
    );
    for (origin, csrf) in [
        (None, Some(browser.csrf.as_str())),
        (
            Some("https://other.example.test"),
            Some(browser.csrf.as_str()),
        ),
        (Some(ORIGIN), None),
        (Some(ORIGIN), Some("invalid")),
        (Some(ORIGIN), Some(other_browser.csrf.as_str())),
    ] {
        let reply = browser
            .write(
                router,
                INSTALL,
                installation(credential, password),
                origin,
                csrf,
            )
            .await?;
        check_error(&reply, 403, "permission_denied")?;
    }
    let tampered = browser.with_tampered_cookie();
    let reply = tampered
        .post(router, INSTALL, installation(credential, password))
        .await?;
    check_error(&reply, 403, "permission_denied")?;
    let bad_credential = secret();
    let reply = browser
        .post(router, INSTALL, installation(&bad_credential, password))
        .await?;
    check_error(&reply, 403, "permission_denied")?;
    ensure!(
        !reply.body.to_string().contains(&bad_credential),
        "error exposed credential"
    );
    let mut invalid = installation(credential, password);
    invalid["organization_name"] = json!(" ");
    let reply = browser.post(router, INSTALL, invalid).await?;
    check_error(&reply, 400, "validation_failed")?;
    ensure!(
        reply.body["issues"]
            .as_array()
            .is_some_and(|issues| !issues.is_empty()),
        "missing validation issues"
    );
    ensure!(
        reply.body["issues"][0]["path"] == json!(["organization_name"]),
        "validation issue points to the wrong field"
    );
    let mut unknown = installation(credential, password);
    unknown["unexpected"] = json!(true);
    let reply = browser.post(router, INSTALL, unknown).await?;
    check_error(&reply, 400, "validation_failed")?;
    Ok(())
}

async fn check_missing_configuration(
    config: &Config,
    runtime: &PgPool,
    credential: &str,
    password: &str,
) -> Result<()> {
    let mut unavailable = config.clone();
    unavailable.installation_credential = None;
    let router = app(unavailable, runtime)?;
    let initial = bootstrap(&router).await?;
    check_bootstrap(&initial, "unavailable", credential)?;
    let browser = Browser::from_bootstrap(&initial)?;
    let reply = browser
        .post(&router, INSTALL, installation(credential, password))
        .await?;
    check_error(&reply, 503, "unavailable")
}

async fn check_existing_deployment(
    admin: &PgPool,
    router: &Router,
    browser: &Browser,
    credential: &str,
    password: &str,
) -> Result<()> {
    keylo::db::mark_setup_completed(admin).await?;
    let reply = browser
        .post(router, INSTALL, installation(credential, password))
        .await?;
    check_error(&reply, 409, "already_installed")?;
    sqlx::query(
        "DELETE FROM system_settings WHERE key IN ('setup.completed', 'setup.completed_at')",
    )
    .execute(admin)
    .await?;

    let id = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO users (id, username, email) VALUES ($1, $2, $3)")
        .bind(&id)
        .bind(format!("legacy-{id}"))
        .bind(format!("{id}@example.test"))
        .execute(admin)
        .await?;
    let reply = browser
        .post(router, INSTALL, installation(credential, password))
        .await?;
    check_error(&reply, 409, "already_installed")?;
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(id)
        .execute(admin)
        .await?;
    Ok(())
}

type Counts = (i64, i64, i64, i64, i64, i64, i64, i64);

async fn counts(admin: &PgPool) -> Result<Counts> {
    Ok(sqlx::query_as(
        "SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM principals),
                (SELECT count(*) FROM tenants), (SELECT count(*) FROM organizations),
                (SELECT count(*) FROM organization_memberships),
                (SELECT count(*) FROM organization_role_bindings),
                (SELECT count(*) FROM system_settings WHERE key = 'console.installation.completed'),
                (SELECT count(*) FROM audit_logs WHERE event_type = 'console.installation')",
    )
    .fetch_one(admin)
    .await?)
}

async fn check_rollback(
    admin: &PgPool,
    router: &Router,
    browser: &Browser,
    credential: &str,
    password: &str,
) -> Result<()> {
    let before = counts(admin).await?;
    // Fail the last write after identity, organization, role and audit inserts.
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "CREATE FUNCTION keylo_console_test_reject_completion() RETURNS trigger
         LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test failure'; END $$;
         CREATE TRIGGER keylo_console_test_reject_completion BEFORE INSERT ON system_settings
         FOR EACH ROW WHEN (NEW.key = 'console.installation.completed')
         EXECUTE FUNCTION keylo_console_test_reject_completion();",
    ))
    .execute(admin)
    .await?;
    let reply = browser
        .post(router, INSTALL, installation(credential, password))
        .await?;
    check_error(&reply, 503, "unavailable")?;
    ensure!(
        counts(admin).await? == before,
        "installation left partial records"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        "DROP TRIGGER keylo_console_test_reject_completion ON system_settings;
         DROP FUNCTION keylo_console_test_reject_completion();",
    ))
    .execute(admin)
    .await?;
    check_bootstrap(&bootstrap(router).await?, "setup_required", credential)
}

async fn install_concurrently(
    admin: &PgPool,
    router: &Router,
    browser: &Browser,
    credential: &str,
    password: &str,
) -> Result<Value> {
    let before = counts(admin).await?;
    let (first, second) = tokio::join!(
        browser.post(router, INSTALL, installation(credential, password)),
        browser.post(router, INSTALL, installation(credential, password)),
    );
    let (first, second) = (first?, second?);
    let (success, conflict) = if first.status.as_u16() == 201 {
        (first, second)
    } else {
        (second, first)
    };
    ensure!(
        success.status.as_u16() == 201,
        "expected one HTTP 201, received HTTP {} / {} and HTTP {} / {}",
        success.status.as_u16(),
        safe_error_code(&success),
        conflict.status.as_u16(),
        safe_error_code(&conflict)
    );
    check_error(&conflict, 409, "already_installed")?;
    ensure!(
        success.body["organization_id"]
            .as_str()
            .is_some_and(|id| !id.is_empty()),
        "missing organization ID"
    );
    ensure!(
        success.body["administrator_id"]
            .as_str()
            .is_some_and(|id| !id.is_empty()),
        "missing administrator ID"
    );
    ensure!(
        !success.body.to_string().contains(credential)
            && !success.body.to_string().contains(password),
        "installation exposed a credential"
    );
    let after = counts(admin).await?;
    ensure!(
        after
            == (
                before.0 + 1,
                before.1 + 1,
                before.2 + 1,
                before.3 + 1,
                before.4 + 1,
                before.5 + 1,
                before.6 + 1,
                before.7 + 1
            ),
        "installation created inconsistent records"
    );
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM console_browser_sessions")
        .fetch_one(admin)
        .await?;
    ensure!(
        sessions == 0,
        "installation must not log in the administrator"
    );
    Ok(success.body)
}

async fn check_identity(admin: &PgPool, result: &Value, password: &str) -> Result<()> {
    let user = result["administrator_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing user ID"))?;
    let org = result["organization_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing organization ID"))?;
    let linked: bool = sqlx::query_scalar(
        "SELECT EXISTS (
           SELECT 1 FROM users u
           JOIN principals p ON p.principal_type = 'user' AND p.ref_id = u.id
           JOIN organization_memberships m ON m.principal_id = p.id
           JOIN organizations o ON o.id = m.organization_id
           JOIN tenants t ON t.id = o.tenant_id
           JOIN organization_role_bindings b ON b.organization_id = o.id AND b.principal_id = p.id
           JOIN roles r ON r.id = b.role_id AND r.scope = b.scope
           WHERE u.id = $1 AND u.username = 'acceptance-admin' AND u.active AND p.active
             AND m.status = 'active' AND m.management_role = 'admin' AND o.id = $2
             AND o.name = 'Acceptance organization' AND o.status = 'active'
             AND r.name = 'organization_admin' AND r.scope = 'organization'
         )",
    )
    .bind(user)
    .bind(org)
    .fetch_one(admin)
    .await?;
    ensure!(linked, "installed identity and organization are not linked");
    let platform_roles: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM user_roles ur JOIN roles r ON r.id = ur.role_id
                  WHERE ur.user_id = $1 AND r.scope = 'platform') +
                (SELECT count(*) FROM principal_roles pr JOIN principals p ON p.id = pr.principal_id
                  JOIN roles r ON r.id = pr.role_id
                  WHERE p.principal_type = 'user' AND p.ref_id = $1 AND r.scope = 'platform')",
    )
    .bind(user)
    .fetch_one(admin)
    .await?;
    ensure!(platform_roles == 0, "installation granted a platform role");
    let permissions: Vec<String> = sqlx::query_scalar(
        "SELECT p.name FROM permissions p JOIN role_permissions rp ON rp.permission_id = p.id
         JOIN roles r ON r.id = rp.role_id WHERE r.name = 'organization_admin'
         AND r.scope = 'organization' ORDER BY p.name",
    )
    .fetch_all(admin)
    .await?;
    ensure!(
        permissions
            == [
                "organization.audit.read",
                "organization.invitations.create",
                "organization.members.read",
                "organization.members.roles.read",
                "organization.members.roles.write",
                "organization.roles.read",
            ],
        "organization administrator permissions do not match the API design"
    );
    let hash: Option<String> = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(user)
        .fetch_one(admin)
        .await?;
    ensure!(
        hash.as_deref()
            .is_some_and(|hash| bcrypt::verify(password, hash).unwrap_or(false)),
        "administrator password was not stored as a valid hash"
    );
    Ok(())
}
