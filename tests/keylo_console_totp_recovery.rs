//! 使用隔离 PostgreSQL 验证恢复码、换绑和原生登录。仅运行合成账号。

#[path = "support/keylo_console_session_http.rs"]
#[allow(dead_code)]
mod browser;
#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_database.rs"]
mod database;
#[path = "support/keylo_console_session_fixture.rs"]
#[allow(dead_code)]
mod fixture;
#[path = "support/keylo_console_http.rs"]
#[allow(dead_code)]
mod http;

use anyhow::{ensure, Context, Result};
use axum::{
    routing::{get, post as route_post},
    Router,
};
use keylo::{config::Config, keylo_console, state::AppState};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::sync::Arc;
use totp_rs::{Algorithm, Secret, TOTP};

fn secret() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

fn app(mut config: Config, pool: &PgPool) -> Result<Router> {
    config
        .jwt_audiences
        .push(keylo::models::KEYLO_API_AUDIENCE.to_owned());
    config.session_policy = "single_user_session".into();
    let state = AppState::new(config, Some(Arc::new(pool.clone())))?;
    Ok(keylo_console::routes()
        .route("/v1/auth/token", route_post(keylo::handlers::auth_token))
        .route(
            "/v1/auth/refresh",
            route_post(keylo::handlers::auth_refresh),
        )
        .route("/v1/auth/me", get(keylo::handlers::auth_me))
        .route(
            "/v1/auth/organization-context",
            route_post(keylo::handlers::auth_select_organization_context),
        )
        .with_state(state))
}

#[track_caller]
fn expect(reply: &http::Reply, status: u16, code: Option<&str>) -> Result<()> {
    let location = std::panic::Location::caller();
    let category = [
        "login_lockout_unavailable",
        "mfa_required",
        "wrong_credentials",
        "invalid_token",
        "database_error",
        "too_many_requests",
        "permission_denied",
        "validation_failed",
        "invalid_credentials",
        "enrollment_conflict",
        "client_upgrade_required",
        "rate_limited",
        "unavailable",
    ]
    .into_iter()
    .find(|known| reply.body["code"] == *known || reply.body["error"] == *known)
    .unwrap_or("other");
    ensure!(
        reply.status.as_u16() == status,
        "{}:{} expected HTTP {status}, got {} ({category})",
        location.file(),
        location.line(),
        reply.status.as_u16()
    );
    if let Some(code) = code {
        ensure!(
            reply.body["code"] == code || reply.body["error"] == code,
            "{}:{} expected error code {code}",
            location.file(),
            location.line()
        );
    }
    Ok(())
}

fn value(body: &Value, field: &str) -> Result<String> {
    body[field]
        .as_str()
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .with_context(|| format!("missing {field}"))
}

fn code(seed: &str, offset: i64) -> Result<String> {
    let secret = Secret::Encoded(seed.to_owned())
        .to_bytes()
        .map_err(|_| anyhow::anyhow!("invalid test seed"))?;
    let totp = TOTP::new(Algorithm::SHA1, 6, 0, 30, secret, None, "test".into())
        .map_err(|_| anyhow::anyhow!("invalid test TOTP"))?;
    let step = chrono::Utc::now().timestamp() / 30 + offset;
    Ok(totp.generate(step as u64 * 30))
}

async fn anonymous(router: &Router) -> Result<browser::Browser> {
    browser::Browser::from_reply(&http::bootstrap(router).await?)
}

async fn login(router: &Router, username: &str, password: &str) -> Result<http::Reply> {
    anonymous(router)
        .await?
        .write(
            router,
            axum::http::Method::POST,
            "/api/v1/session",
            Some(&json!({"username": username, "password": password})),
        )
        .await
}

async fn post(
    browser: &browser::Browser,
    router: &Router,
    path: &str,
    body: Value,
) -> Result<http::Reply> {
    browser
        .write(router, axum::http::Method::POST, path, Some(&body))
        .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn totp_recovery_and_native_login_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::SessionFixture::create(&admin, &runtime).await?;
        recovery_scenarios(&fixture).await
    })
    .await
}

async fn recovery_scenarios(f: &fixture::SessionFixture) -> Result<()> {
    let router = &f.factor_router;
    let reply = login(router, &f.username, &f.password).await?;
    expect(&reply, 200, None)?;
    let signed = browser::Browser::from_reply(&reply)?;
    let enrollment = post(
        &signed,
        router,
        "/api/v1/account/totp/enroll",
        json!({"password": f.password}),
    )
    .await?;
    expect(&enrollment, 200, None)?;
    let seed = value(&enrollment.body, "secret")?;
    let id = value(&enrollment.body, "enrollment_id")?;
    let old = post(
        &signed,
        router,
        "/api/v1/account/totp/verify",
        json!({"enrollment_id": id, "code": code(&seed, 0)?}),
    )
    .await?;
    expect(&old, 409, Some("client_upgrade_required"))?;
    let verified = post(
        &signed,
        router,
        "/api/v1/account/totp/verify",
        json!({"enrollment_id": id, "code": code(&seed, 0)?, "recovery_codes": true}),
    )
    .await?;
    expect(&verified, 200, None)?;
    let codes = verified.body["recovery_codes"]
        .as_array()
        .context("missing recovery codes")?;
    ensure!(codes.len() == 10, "unexpected recovery code count");
    let recovery = codes[0]
        .as_str()
        .context("invalid recovery code")?
        .to_owned();
    expect(&signed.get(router, "/api/v1/session").await?, 401, None)?;
    let (old_access, old_refresh) = native_login_checks(router, f, &seed).await?;
    expect(&native_get(router, &old_access).await?, 200, None)?;
    organization_checks(router, f, &old_access).await?;
    let (anon, new_seed, enrollment_id) = start_rebind(f, &recovery).await?;
    let other = anonymous(router).await?;
    let confirmation = json!({"enrollment_id": enrollment_id, "code": code(&new_seed, 0)?});
    expect(
        &post(
            &other,
            router,
            "/api/v1/account/totp/rebind/confirm",
            confirmation.clone(),
        )
        .await?,
        409,
        Some("enrollment_conflict"),
    )?;
    let confirmed = post(
        &anon,
        router,
        "/api/v1/account/totp/rebind/confirm",
        confirmation.clone(),
    )
    .await?;
    expect(&confirmed, 200, None)?;
    expect(
        &native_get(router, &old_access).await?,
        401,
        Some("invalid_token"),
    )?;
    expect(
        &native_post(
            router,
            "/v1/auth/refresh",
            None,
            json!({"refresh_token": old_refresh}),
        )
        .await?,
        401,
        Some("invalid_token"),
    )?;
    ensure!(
        confirmed.body["recovery_codes"]
            .as_array()
            .is_some_and(|codes| codes.len() == 10),
        "replacement recovery codes missing"
    );
    expect(
        &post(
            &anon,
            router,
            "/api/v1/account/totp/rebind/confirm",
            confirmation,
        )
        .await?,
        409,
        Some("enrollment_conflict"),
    )?;
    let replay = post(
        &anon,
        router,
        "/api/v1/account/totp/rebind",
        json!({"username": f.username, "password": f.password, "recovery_code": recovery}),
    )
    .await?;
    expect(&replay, 403, Some("invalid_credentials"))?;
    let error_body = replay.body.to_string();
    for secret in [&f.password, &seed, &new_seed, &recovery] {
        ensure!(
            !error_body.contains(secret),
            "error response contained a credential"
        );
    }
    check_notifications_and_audit(f, &seed, &new_seed, &recovery).await?;
    Ok(())
}

async fn start_rebind(
    f: &fixture::SessionFixture,
    recovery: &str,
) -> Result<(browser::Browser, String, String)> {
    let router = &f.factor_router;
    let anon = anonymous(router).await?;
    let request =
        json!({"username": f.username, "password": f.password, "recovery_code": recovery});
    let rejected = anon
        .request(
            router,
            axum::http::Method::POST,
            "/api/v1/account/totp/rebind",
            Some(&request),
            Some(http::ORIGIN),
            None,
        )
        .await?;
    expect(&rejected, 403, Some("permission_denied"))?;
    let (first, second) = tokio::join!(
        post(
            &anon,
            router,
            "/api/v1/account/totp/rebind",
            request.clone()
        ),
        post(&anon, router, "/api/v1/account/totp/rebind", request)
    );
    let first = first?;
    let second = second?;
    ensure!(
        matches!(
            (first.status.as_u16(), second.status.as_u16()),
            (200, 403) | (403, 200)
        ),
        "concurrent recovery consumption must succeed exactly once"
    );
    let started = if first.status.as_u16() == 200 {
        first
    } else {
        second
    };
    let new_seed = value(&started.body, "secret")?;
    let enrollment_id = value(&started.body, "enrollment_id")?;
    Ok((anon, new_seed, enrollment_id))
}

async fn check_notifications_and_audit(
    f: &fixture::SessionFixture,
    seed: &str,
    new_seed: &str,
    recovery: &str,
) -> Result<()> {
    let router = &f.factor_router;
    let login = login(router, &f.username, &f.password).await?;
    expect(&login, 202, None)?;
    let signed = login_totp(router, &f.username, &f.password, &code(new_seed, 1)?).await?;
    let notifications = signed
        .get(router, "/api/v1/account/totp/notifications")
        .await?;
    expect(&notifications, 200, None)?;
    let events = notifications.body["events"]
        .as_array()
        .context("missing notifications")?;
    ensure!(
        events.iter().any(|event| event["type"] == "totp_rebound"),
        "missing account notification"
    );
    let other = login_totp(
        router,
        &f.mfa.username,
        &f.mfa.password,
        &code(&f.mfa.seed, 0)?,
    )
    .await?;
    let notifications = other
        .get(router, "/api/v1/account/totp/notifications")
        .await?;
    expect(&notifications, 200, None)?;
    ensure!(
        !notifications.body["events"]
            .as_array()
            .context("missing notifications")?
            .iter()
            .any(|event| event["type"] == "totp_rebound"),
        "another account's notification was visible"
    );
    let mut tx = f.runtime.begin().await?;
    keylo::db::set_user_scope(&mut tx, &f.mfa.id).await?;
    let visible: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM console_account_security_notifications WHERE user_id = $1",
    )
    .bind(&f.user_id)
    .fetch_one(&mut *tx)
    .await?;
    ensure!(visible == 0, "RLS exposed another account's notification");
    tx.commit().await?;
    let mut tx = f.admin.begin().await?;
    keylo::db::set_global_scope(&mut tx).await?;
    for secret in [f.password.as_str(), seed, new_seed, recovery] {
        let exposed: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM audit_logs WHERE event_type LIKE 'account.totp.%'
             AND strpos(COALESCE(detail, ''), $1) > 0)",
        )
        .bind(secret)
        .fetch_one(&mut *tx)
        .await?;
        ensure!(!exposed, "audit contained a credential");
    }
    tx.commit().await?;
    Ok(())
}

async fn native_login_checks(
    router: &Router,
    f: &fixture::SessionFixture,
    seed: &str,
) -> Result<(String, String)> {
    let body = json!({"client_id": f.username, "client_secret": f.password});
    expect(
        &native_post(router, "/v1/auth/token", None, body.clone()).await?,
        403,
        Some("mfa_required"),
    )?;
    let mut body = body;
    body["totp_code"] = json!(code(seed, 1)?);
    let reply = native_post(router, "/v1/auth/token", None, body).await?;
    expect(&reply, 200, None)?;
    ensure!(
        reply.body["access_token"].as_str().is_some(),
        "missing native access token"
    );
    let refresh = value(&reply.body, "refresh_token")?;
    let denied = native_post(
        router,
        "/v1/auth/token",
        None,
        json!({
            "client_id": f.username, "client_secret": f.password, "force": true
        }),
    )
    .await?;
    expect(&denied, 403, Some("mfa_required"))?;
    let rotated = native_post(
        router,
        "/v1/auth/refresh",
        None,
        json!({"refresh_token":refresh}),
    )
    .await?;
    expect(&rotated, 200, None)?;
    Ok((
        value(&rotated.body, "access_token")?,
        value(&rotated.body, "refresh_token")?,
    ))
}

async fn native_post(
    router: &Router,
    path: &str,
    token: Option<&str>,
    body: Value,
) -> Result<http::Reply> {
    let mut request = axum::http::Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    http::send(
        router,
        request.body(axum::body::Body::from(body.to_string()))?,
    )
    .await
}

async fn native_get(router: &Router, token: &str) -> Result<http::Reply> {
    let request = axum::http::Request::builder()
        .uri("/v1/auth/me")
        .header("authorization", format!("Bearer {token}"))
        .body(axum::body::Body::empty())?;
    http::send(router, request).await
}

async fn organization_checks(
    router: &Router,
    f: &fixture::SessionFixture,
    token: &str,
) -> Result<()> {
    let path = "/v1/auth/organization-context";
    let selected = native_post(
        router,
        path,
        Some(token),
        json!({"organization_id": f.organization_id}),
    )
    .await?;
    expect(&selected, 200, None)?;
    expect(
        &native_post(
            router,
            path,
            Some(token),
            json!({"organization_id": f.second_organization_id}),
        )
        .await?,
        200,
        None,
    )?;
    expect(
        &native_post(
            router,
            path,
            Some(token),
            json!({"organization_id": f.foreign_organization_id}),
        )
        .await?,
        403,
        Some("forbidden"),
    )?;
    let mut tx = f.admin.begin().await?;
    keylo::db::set_global_scope(&mut tx).await?;
    sqlx::query("UPDATE organization_memberships SET status = 'removed'
        WHERE organization_id = $1 AND principal_id IN (SELECT id FROM principals WHERE ref_id = $2 AND principal_type = 'user')")
        .bind(&f.organization_id).bind(&f.user_id).execute(&mut *tx).await?;
    tx.commit().await?;
    expect(
        &native_post(
            router,
            path,
            Some(token),
            json!({"organization_id": f.organization_id}),
        )
        .await?,
        403,
        None,
    )?;
    Ok(())
}

async fn login_totp(
    router: &Router,
    username: &str,
    password: &str,
    code: &str,
) -> Result<browser::Browser> {
    let anon = anonymous(router).await?;
    let login = post(
        &anon,
        router,
        "/api/v1/session",
        json!({"username":username,"password":password}),
    )
    .await?;
    expect(&login, 202, None)?;
    let id = value(&login.body, "verification_id")?;
    let verified = post(
        &anon,
        router,
        "/api/v1/session/verification",
        json!({"verification_id":id,"code":code}),
    )
    .await?;
    expect(&verified, 200, None)?;
    browser::Browser::from_reply(&verified)
}

#[path = "support/keylo_totp_installation_cases.rs"]
mod installation_cases;
