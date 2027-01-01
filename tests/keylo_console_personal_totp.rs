//! 在隔离 PostgreSQL 库通过 HTTP 验证账号自助 TOTP 生命周期。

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
    http::{header, Method},
    Router,
};
use browser::Browser;
use keylo::security_state_key::SecurityStateKey;
use keylo::{config::Config, db, keylo_console, models, state::AppState};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::sync::Arc;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;

const STATUS: &str = "/api/v1/account/totp";
const ENROLL: &str = "/api/v1/account/totp/enroll";
const VERIFY: &str = "/api/v1/account/totp/verify";
const DISABLE: &str = "/api/v1/account/totp/disable";

fn secret() -> String {
    let mut bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn app(config: Config, pool: &PgPool) -> Result<Router> {
    Ok(keylo_console::routes().with_state(AppState::new(config, Some(Arc::new(pool.clone())))?))
}

fn expect(reply: &http::Reply, status: u16, _: Option<&str>) -> Result<()> {
    ensure!(
        reply.status.as_u16() == status,
        "expected HTTP {status}, got {}",
        reply.status.as_u16()
    );
    Ok(())
}

async fn login(router: &Router, username: &str, password: &str) -> Result<Browser> {
    let anonymous = Browser::from_reply(&http::bootstrap(router).await?)?;
    let reply = anonymous
        .write(
            router,
            Method::POST,
            "/api/v1/session",
            Some(&json!({"username": username, "password": password})),
        )
        .await?;
    expect(&reply, 200, None)?;
    Browser::from_reply(&reply)
}

async fn post(browser: &Browser, router: &Router, path: &str, body: Value) -> Result<http::Reply> {
    browser.write(router, Method::POST, path, Some(&body)).await
}

fn totp(seed: &str) -> Result<TOTP> {
    let bytes = Secret::Encoded(seed.into())
        .to_bytes()
        .map_err(|_| anyhow::anyhow!("invalid test seed"))?;
    TOTP::new(Algorithm::SHA1, 6, 0, 30, bytes, None, "test".into())
        .map_err(|_| anyhow::anyhow!("invalid test TOTP"))
}

/// 在允许的时间窗口内选择未消费的验证码，避免依赖睡眠。
fn next_code(seed: &str, last: Option<i64>) -> Result<(String, i64)> {
    let totp = totp(seed)?;
    let now = chrono::Utc::now().timestamp() as u64;
    let current = (now / 30) as i64;
    for step in (current - 1)..=(current + 1) {
        if last.is_some_and(|last| step <= last) {
            continue;
        }
        let code = totp.generate(step as u64 * 30);
        let matched = models::verify_totp_code(seed, &code, now).map_err(anyhow::Error::msg)?;
        if matched == Some(step) {
            return Ok((code, step));
        }
    }
    anyhow::bail!("no unused test TOTP step is available")
}

/// 避开时间步末尾，确保请求到达时验证码仍在允许窗口。
async fn stable_code(seed: &str, last: Option<i64>) -> Result<(String, i64)> {
    let seconds = chrono::Utc::now().timestamp().rem_euclid(30) as u64;
    if seconds >= 25 {
        tokio::time::sleep(std::time::Duration::from_secs(31 - seconds)).await;
    }
    next_code(seed, last)
}

fn invalid_code(seed: &str) -> Result<String> {
    let now = chrono::Utc::now().timestamp() as u64;
    (0..100)
        .map(|n| format!("{n:06}"))
        .find(|code| models::verify_totp_code(seed, code, now).is_ok_and(|step| step.is_none()))
        .context("could not choose an invalid test code")
}

fn enrollment(reply: &http::Reply) -> Result<(String, String)> {
    expect(reply, 200, None)?;
    ensure!(
        reply
            .headers
            .get(header::CACHE_CONTROL)
            .is_some_and(|v| v == "no-store"),
        "enrollment response was cacheable"
    );
    ensure!(
        reply.body["provisioning_uri"]
            .as_str()
            .is_some_and(|uri| uri.starts_with("otpauth://totp/"))
            && reply.body["expires_at"].as_str().is_some(),
        "missing enrollment metadata"
    );
    Ok((
        reply.body["enrollment_id"]
            .as_str()
            .context("missing enrollment ID")?
            .into(),
        reply.body["secret"]
            .as_str()
            .context("missing enrollment secret")?
            .into(),
    ))
}

async fn login_with_totp(
    router: &Router,
    username: &str,
    password: &str,
    code: &str,
) -> Result<Browser> {
    let anonymous = Browser::from_reply(&http::bootstrap(router).await?)?;
    let login = post(
        &anonymous,
        router,
        "/api/v1/session",
        json!({"username":username, "password":password}),
    )
    .await?;
    expect(&login, 202, None)?;
    let id = login.body["verification_id"]
        .as_str()
        .context("missing login verification")?;
    let verified = post(
        &anonymous,
        router,
        "/api/v1/session/verification",
        json!({"verification_id":id, "code":code}),
    )
    .await?;
    expect(&verified, 200, None)?;
    Browser::from_reply(&verified)
}

async fn check_audit(pool: &PgPool, user: &str, secrets: &[&str]) -> Result<()> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let events: Vec<String> = sqlx::query_scalar(
        "SELECT event_type FROM audit_logs
        WHERE CASE WHEN event_type LIKE 'account.totp.%' THEN detail::jsonb->>'user_id' END = $1",
    )
    .bind(user)
    .fetch_all(&mut *tx)
    .await?;
    for event in [
        "account.totp.enroll",
        "account.totp.enable",
        "account.totp.disable",
        "account.totp.verification_failed",
    ] {
        ensure!(
            events.iter().any(|value| value == event),
            "missing TOTP audit event {event}"
        );
    }
    for secret in secrets {
        let exposed: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM audit_logs a
            CROSS JOIN LATERAL jsonb_each_text(CASE WHEN event_type LIKE 'account.totp.%' THEN detail::jsonb ELSE '{}'::jsonb END) field
            WHERE (length($1) <= 6 AND field.value = $1) OR (length($1) > 6 AND strpos(field.value, $1) > 0))")
            .bind(secret).fetch_one(&mut *tx).await?;
        ensure!(!exposed, "TOTP audit contained sensitive input");
    }
    tx.commit().await?;
    Ok(())
}

struct RenewalCredentials {
    principal: String,
    refresh: String,
    oidc: String,
}

/// 创建可实际续期的本人或他人凭据，供启停前后验证。
async fn renewal_credentials(pool: &PgPool, user: &str) -> Result<RenewalCredentials> {
    let principal = fixture::principal_id(pool, user).await?;
    let refresh = secret();
    let oidc = secret();
    let session = Uuid::new_v4().to_string();
    let token_id = Uuid::new_v4().to_string();
    let jti = Uuid::new_v4().to_string();
    let expires_at = chrono::Utc::now().timestamp() + 3600;
    db::create_refresh_session(
        pool,
        db::CreateRefreshSessionParams {
            session_id: &session,
            principal_id: &principal,
            client_id: "web",
            organization_id: None,
            refresh_token_id: &token_id,
            refresh_token: &refresh,
            access_jti: &jti,
            login_ip: None,
            user_agent: None,
            expires_at,
        },
    )
    .await?;
    db::create_browser_session(
        pool,
        &oidc,
        &models::OidcBrowserSession {
            user_id: user.into(),
            expires_at,
        },
    )
    .await?;
    ensure!(
        db::has_active_refresh_session_for_principal(pool, &principal).await?,
        "refresh setup failed"
    );
    ensure!(
        db::resolve_browser_session(pool, &oidc).await?.is_some(),
        "OIDC setup failed"
    );
    Ok(RenewalCredentials {
        principal,
        refresh,
        oidc,
    })
}

async fn check_renewal(
    pool: &PgPool,
    credentials: &RenewalCredentials,
    revoked: bool,
) -> Result<()> {
    let active = db::has_active_refresh_session_for_principal(pool, &credentials.principal).await?;
    ensure!(
        active != revoked,
        "refresh session had incorrect revocation state"
    );
    // 同一主体可能有多条续期会话，因此再直接消费本次生成的令牌。
    let replacement = secret();
    let id = Uuid::new_v4().to_string();
    let jti = Uuid::new_v4().to_string();
    let result = db::consume_and_rotate_refresh_session(
        pool,
        &credentials.refresh,
        None,
        &id,
        &replacement,
        &jti,
    )
    .await?;
    let rotated = matches!(result, db::ConsumeRefreshSessionResult::Consumed(_));
    ensure!(
        rotated != revoked,
        "refresh token had incorrect revocation state"
    );
    let oidc = db::resolve_browser_session(pool, &credentials.oidc)
        .await?
        .is_some();
    ensure!(
        oidc != revoked,
        "OIDC browser session had incorrect revocation state"
    );
    Ok(())
}

/// 耗尽登记尝试后清除测试锁，核对旧登记已失效。
async fn exhaust_enrollment(
    owner: &Browser,
    router: &Router,
    admin: &PgPool,
    fixture: &fixture::SessionFixture,
    user: &str,
    password: &str,
) -> Result<(String, String)> {
    let (old_id, old_seed) =
        enrollment(&post(owner, router, ENROLL, json!({"password":password})).await?)?;
    let wrong = invalid_code(&old_seed)?;
    for attempt in 1..=5 {
        let reply = post(
            owner,
            router,
            VERIFY,
            json!({"enrollment_id":old_id,"code":wrong,"recovery_codes":true}),
        )
        .await?;
        expect(&reply, if attempt == 5 { 429 } else { 403 }, None)?;
    }
    let (old_code, _) = stable_code(&old_seed, None).await?;
    expect(
        &post(
            owner,
            router,
            VERIFY,
            json!({"enrollment_id":old_id,"code":old_code,"recovery_codes":true}),
        )
        .await?,
        429,
        None,
    )?;
    let lock_key = format!(
        "console:account:totp:{}",
        keylo_console::browser::token_digest(user)
    );
    let lock = SecurityStateKey::lock(&fixture.config.security_state_namespace, &lock_key)
        .map_err(|_| anyhow::anyhow!("could not construct test lock key"))?;
    let removed = sqlx::query("DELETE FROM security_login_states WHERE key_digest = $1")
        .bind(lock.digest().as_slice())
        .execute(admin)
        .await?
        .rows_affected();
    ensure!(removed == 1, "test account lock was not present");
    expect(
        &post(
            owner,
            router,
            VERIFY,
            json!({"enrollment_id":old_id,"code":old_code,"recovery_codes":true}),
        )
        .await?,
        409,
        None,
    )?;
    Ok((old_id, old_code))
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn attempts_and_renewal_revocation_are_account_scoped() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::SessionFixture::create(&admin, &runtime).await?;
        let router = &fixture.factor_router;
        let username = format!("totp-owner-{}", Uuid::new_v4().simple());
        let other_name = format!("totp-other-{}", Uuid::new_v4().simple());
        let password = format!("Aa1!{}", secret());
        let user = db::create_user(
            &admin,
            &username,
            &format!("{username}@example.test"),
            Some(&password),
        )
        .await?;
        let other = db::create_user(
            &admin,
            &other_name,
            &format!("{other_name}@example.test"),
            Some(&password),
        )
        .await?;
        let owner = login(router, &username, &password).await?;
        let other_browser = login(router, &other_name, &password).await?;
        let owner_old = renewal_credentials(&admin, &user.id).await?;
        let other_old = renewal_credentials(&admin, &other.id).await?;

        let (old_id, old_code) =
            exhaust_enrollment(&owner, router, &admin, &fixture, &user.id, &password).await?;
        let (id, seed) =
            enrollment(&post(&owner, router, ENROLL, json!({"password":password})).await?)?;
        expect(
            &post(
                &owner,
                router,
                VERIFY,
                json!({"enrollment_id":old_id,"code":old_code,"recovery_codes":true}),
            )
            .await?,
            409,
            None,
        )?;
        let (code, step) = stable_code(&seed, None).await?;
        expect(
            &post(
                &owner,
                router,
                VERIFY,
                json!({"enrollment_id":id,"code":code,"recovery_codes":true}),
            )
            .await?,
            200,
            None,
        )?;
        check_renewal(&admin, &owner_old, true).await?;
        ensure!(
            other_browser.get(router, "/api/v1/session").await?.status == 200,
            "other Console session was revoked"
        );

        let (login_code, login_step) = stable_code(&seed, Some(step)).await?;
        let signed_in = login_with_totp(router, &username, &password, &login_code).await?;
        let owner_new = renewal_credentials(&admin, &user.id).await?;
        let (disable_code, _) = stable_code(&seed, Some(login_step)).await?;
        expect(
            &post(
                &signed_in,
                router,
                DISABLE,
                json!({"password":password,"code":disable_code}),
            )
            .await?,
            200,
            None,
        )?;
        check_renewal(&admin, &owner_new, true).await?;
        check_renewal(&admin, &other_old, false).await?;
        ensure!(
            other_browser.get(router, "/api/v1/session").await?.status == 200,
            "other Console session changed"
        );

        let mut config = fixture.config.clone();
        config.auth_rate_limit_max_requests = 2;
        config.security_state_namespace = format!("totp-rate-{}", Uuid::new_v4().simple());
        let limited = app(config, &runtime)?;
        for expected in [200, 200, 429] {
            expect(&other_browser.get(&limited, STATUS).await?, expected, None)?;
        }
        let owner_browser = login(&limited, &username, &password).await?;
        expect(&owner_browser.get(&limited, STATUS).await?, 200, None)?;
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn personal_totp_enroll_login_disable() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::SessionFixture::create(&admin, &runtime).await?;
        let router = &fixture.factor_router;
        let username = format!("totp-{}", Uuid::new_v4().simple());
        let password = format!("Aa1!{}", secret());
        let user = db::create_user(&admin, &username, &format!("{username}@example.test"), Some(&password)).await?;
        let first = login(router, &username, &password).await?;
        let second = login(router, &username, &password).await?;
        let status = first.get(router, STATUS).await?;
        expect(&status, 200, None)?;
        ensure!(status.body["enabled"] == false && status.body["required"] == false && status.body["available"] == true, "incorrect initial status");
        let body = json!({"password":password});
        let no_origin = first.request(router, Method::POST, ENROLL, Some(&body), None, Some(&first.csrf)).await?;
        expect(&no_origin, 403, None)?;
        let no_csrf = first.request(router, Method::POST, ENROLL, Some(&body), Some(http::ORIGIN), None).await?;
        expect(&no_csrf, 403, None)?;
        let denied = post(&first, router, ENROLL, json!({"password":secret()})).await?;
        expect(&denied, 403, None)?;
        let expired = post(&first, router, ENROLL, json!({"password":password})).await?;
        let (expired_id, expired_seed) = enrollment(&expired)?;
        let token = first.token(&fixture.config)?;
        let mut tx = admin.begin().await?;
        db::set_global_scope(&mut tx).await?;
        let changed = sqlx::query("UPDATE console_browser_sessions SET totp_enrollment_expires_at = clock_timestamp() - INTERVAL '1 second'
            WHERE token_hash = $1").bind(keylo_console::browser::token_digest(&token)).execute(&mut *tx).await?.rows_affected();
        ensure!(changed == 1, "test enrollment was not expired");
        tx.commit().await?;
        let (expired_code, _) = stable_code(&expired_seed, None).await?;
        expect(&post(&first, router, VERIFY, json!({"enrollment_id":expired_id,"code":expired_code,"recovery_codes":true})).await?, 409, None)?;
        let (id, seed) = enrollment(&post(&first, router, ENROLL, json!({"password":password})).await?)?;
        let (code, step) = stable_code(&seed, None).await?;
        expect(&post(&second, router, VERIFY, json!({"enrollment_id":id,"code":code,"recovery_codes":true})).await?, 409, None)?;
        let wrong = invalid_code(&seed)?;
        expect(&post(&first, router, VERIFY, json!({"enrollment_id":id,"code":wrong,"recovery_codes":true})).await?, 403, None)?;
        let enabled = post(&first, router, VERIFY, json!({"enrollment_id":id,"code":code,"recovery_codes":true})).await?;
        expect(&enabled, 200, None)?;
        ensure!(enabled.headers.get(header::SET_COOKIE).and_then(|v| v.to_str().ok()).is_some_and(|v| v.contains("Max-Age=0")), "enable did not clear the cookie");
        ensure!(enabled.body["enabled"] == true, "TOTP was not enabled");
        expect(&first.get(router, "/api/v1/session").await?, 401, None)?;
        expect(&second.get(router, "/api/v1/session").await?, 401, None)?;
        let (login_code, login_step) = stable_code(&seed, Some(step)).await?;
        let signed_in = login_with_totp(router, &username, &password, &login_code).await?;
        expect(&post(&signed_in, router, ENROLL, json!({"password":password})).await?, 409, None)?;
        expect(&post(&signed_in, router, DISABLE, json!({"password":secret(),"code":wrong})).await?, 403, None)?;
        expect(&post(&signed_in, router, DISABLE, json!({"password":password,"code":wrong})).await?, 403, None)?;
        let (disable_code, _) = stable_code(&seed, Some(login_step)).await?;
        let disabled = post(&signed_in, router, DISABLE, json!({"password":password,"code":disable_code})).await?;
        expect(&disabled, 200, None)?;
        ensure!(disabled.headers.get(header::SET_COOKIE).and_then(|v| v.to_str().ok()).is_some_and(|v| v.contains("Max-Age=0")), "disable did not clear the cookie");
        ensure!(disabled.body["enabled"] == false, "TOTP was not disabled");
        expect(&signed_in.get(router, "/api/v1/session").await?, 401, None)?;
        let password_only = login(router, &username, &password).await?;
        ensure!(password_only.get(router, STATUS).await?.body["enabled"] == false, "TOTP remained enabled");
        check_audit(&admin, &user.id, &[&password, &seed, &expired_seed, &code, &login_code, &disable_code, &id]).await
    }).await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn required_admin_totp_cannot_be_disabled() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::SessionFixture::create(&admin, &runtime).await?;
        let username = format!("totp-admin-{}", Uuid::new_v4().simple());
        let password = format!("Aa1!{}", secret());
        let user = db::create_user_with_email_verified_as_class(
            &admin, &username, &format!("{username}@example.test"), Some(&password), false, "internal_employee",
        ).await?;
        db::assign_role_to_user(&admin, &user.id, "keylo-console-platform-admin").await?;
        let seed = models::generate_totp_seed();
        let key = fixture.config.mfa_secret_key_bytes().map_err(anyhow::Error::msg)?;
        let encrypted = models::encrypt_totp_seed(&seed, &key).map_err(anyhow::Error::msg)?;
        db::save_pending_totp_credential(&admin, &user.id, &encrypted).await?;
        ensure!(db::enable_totp_credential(&admin, &user.id, 0).await?, "could not enroll test administrator");
        let mut config = fixture.config.clone();
        config.mfa_require_for_admins = true;
        let router = app(config, &runtime)?;
        let (code, step) = stable_code(&seed, None).await?;
        let signed_in = login_with_totp(&router, &username, &password, &code).await?;
        let status = signed_in.get(&router, STATUS).await?;
        expect(&status, 200, None)?;
        ensure!(status.body["enabled"] == true && status.body["required"] == true, "administrator MFA was not required");
        let (next, _) = stable_code(&seed, Some(step)).await?;
        let denied = post(&signed_in, &router, DISABLE, json!({"password":password,"code":next})).await?;
        expect(&denied, 403, None)?;
        ensure!(denied.body["code"] == "permission_denied", "required MFA denial was not identified");
        let status = signed_in.get(&router, STATUS).await?;
        ensure!(status.status == 200 && status.body["enabled"] == true, "required MFA was disabled");
        let mut tx = admin.begin().await?;
        db::set_global_scope(&mut tx).await?;
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE event_type = 'account.totp.disable'
            AND CASE WHEN event_type = 'account.totp.disable' THEN detail::jsonb->>'user_id' END = $1")
            .bind(&user.id).fetch_one(&mut *tx).await?;
        tx.commit().await?;
        ensure!(count == 0, "forbidden disable was recorded as successful");
        Ok(())
    }).await
}
