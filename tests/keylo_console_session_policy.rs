//! 在独立 PostgreSQL 数据库中通过产品路由验证会话策略。

#[path = "support/keylo_console_business_fixture.rs"]
#[allow(dead_code)]
mod business;
#[path = "support/keylo_console_business_mfa.rs"]
mod business_mfa;
#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_database.rs"]
mod database;
#[path = "support/keylo_console_org_fixture.rs"]
#[allow(dead_code)]
mod fixture;
#[path = "support/keylo_console_org_http.rs"]
#[allow(dead_code)]
mod http;

use anyhow::{ensure, Context, Result};
use axum::{http::Method, Router};
use keylo::{config::Config, keylo_console, state::AppState};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::sync::Arc;

fn app(config: Config, pool: &PgPool) -> Result<Router> {
    Ok(keylo_console::routes().with_state(AppState::new(config, Some(Arc::new(pool.clone())))?))
}

const POLICY: &str = "/api/v1/platform/session-policy";

fn etag(reply: &http::Reply) -> Result<&str> {
    reply
        .headers
        .get("etag")
        .and_then(|value| value.to_str().ok())
        .context("missing ETag")
}

async fn put(
    browser: &http::Browser,
    router: &Router,
    body: &Value,
    version: &str,
    key: &str,
    proof: Option<&str>,
) -> Result<http::Reply> {
    let mut headers = vec![("if-match", version), ("idempotency-key", key)];
    if let Some(proof) = proof {
        headers.push(("x-step-up-proof", proof));
    }
    browser
        .write_with_headers(router, Method::PUT, POLICY, body, &headers)
        .await
}

fn check_lifetime(body: &Value, idle: i64, absolute: i64) -> Result<()> {
    let lifetime = &body["lifetime"];
    let now = lifetime["server_time"]
        .as_i64()
        .context("missing server time")?;
    let idle_seconds = lifetime["idle_expires_at"]
        .as_i64()
        .context("missing idle expiry")?
        - now;
    let absolute_seconds = lifetime["absolute_expires_at"]
        .as_i64()
        .context("missing absolute expiry")?
        - now;
    ensure!(
        (idle * 60 - 1..=idle * 60).contains(&idle_seconds),
        "incorrect idle policy"
    );
    ensure!(
        (absolute * 60 - 1..=absolute * 60).contains(&absolute_seconds),
        "incorrect absolute policy"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn session_policy_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let f = business::BusinessFixture::create(&admin, &runtime).await?;
        let router = &f.org.router;
        for browser in [&f.member, &f.foreign, &f.internal_without_role] {
            http::expect(&browser.get(router, POLICY).await?, 403, None)?;
            http::expect(&put(browser, router, &json!({"admin_idle_minutes":20,
                "admin_absolute_minutes":60,"user_idle_minutes":30,"user_absolute_minutes":1440}),
                &format!("\"{}\"", "0".repeat(64)), &uuid::Uuid::new_v4().simple().to_string(), None).await?, 403, None)?;
        }
        let (browser, user, seed) = business_mfa::sign_in(&f, false).await?;
        let old_session = browser.get(router, "/api/v1/session").await?;
        http::expect(&old_session, 200, None)?;
        check_lifetime(&old_session.body, 15, 480)?;
        let initial = browser.get(router, POLICY).await?;
        http::expect(&initial, 200, None)?;
        ensure!(initial.body["version"] == 1, "initial version");
        let version = etag(&initial)?;
        let key = uuid::Uuid::new_v4().simple().to_string();
        let update = json!({"admin_idle_minutes":20,"admin_absolute_minutes":60,
            "user_idle_minutes":35,"user_absolute_minutes":120});
        let required = put(&browser, router, &update, version, &key, None).await?;
        http::expect(&required, 428, Some("step_up_required"))?;
        let verification = required.body["verification_id"].as_str().context("missing verification")?;
        let code = business_mfa::next_code(&admin, &user, &seed).await?;
        let verified = browser.post(router, "/api/v1/session/step-up", &json!({"verification_id":verification,"code":code})).await?;
        http::expect(&verified, 200, None)?;
        let proof = verified.body["proof"].as_str().context("missing proof")?;
        let updated = put(&browser, router, &update, version, &key, Some(proof)).await?;
        http::expect(&updated, 200, None)?;
        ensure!(updated.body["version"] == 2 && etag(&updated)? != version, "version did not advance");
        let replay = put(&browser, router, &update, version, &key, Some(proof)).await?;
        http::expect(&replay, 200, None)?;
        ensure!(replay.body == updated.body, "replay changed response");
        let mut different = update.clone();
        different["admin_idle_minutes"] = json!(25);
        http::expect(&put(&browser, router, &different, version, &key, None).await?, 409, Some("idempotency_conflict"))?;
        let next_key = uuid::Uuid::new_v4().simple().to_string();
        http::expect(&put(&browser, router, &update, version, &next_key, None).await?, 412, Some("version_conflict"))?;
        let current = browser.get(router, "/api/v1/session").await?;
        http::expect(&current, 200, None)?;
        ensure!(current.body["lifetime"]["absolute_expires_at"] == old_session.body["lifetime"]["absolute_expires_at"], "existing session changed");
        let (new_browser, _, _) = business_mfa::sign_in(&f, false).await?;
        let new_session = new_browser.get(router, "/api/v1/session").await?;
        http::expect(&new_session, 200, None)?;
        // The read occurs after login; allow elapsed seconds by checking the stored idle duration.
        let stored: i64 = sqlx::query_scalar("SELECT idle_timeout_seconds FROM console_browser_sessions WHERE login_session_id = $1")
            .bind(new_session.body["session_id"].as_str().context("missing session ID")?).fetch_one(&admin).await?;
        ensure!(stored == 20 * 60, "new session did not use new idle policy");
        let absolute: i64 = new_session.body["lifetime"]["absolute_expires_at"].as_i64().context("missing absolute expiry")?;
        let now: i64 = new_session.body["lifetime"]["server_time"].as_i64().context("missing server time")?;
        ensure!((3590..=3600).contains(&(absolute - now)), "new absolute policy");
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM console_platform_audit_events WHERE actor_id = $1 AND action = 'session_policy.replace' AND target_type = 'session_policy' AND result = 'success'")
            .bind(&user).fetch_one(&admin).await?;
        ensure!(count == 1, "expected one successful audit event");
        Ok(())
    }).await
}
