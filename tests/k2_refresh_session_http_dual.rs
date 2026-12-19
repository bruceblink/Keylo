//! K2 刷新会话双 HTTP Router 并发与撤销验收。
//!
//! 测试使用两个独立的 AppState Router 共享 PostgreSQL 17。两个 Router 同时消费同一
//! refresh token，数据库事务必须只允许一个请求完成旋转，重放请求必须撤销原会话。
//! 该测试不连接 Redis，也不把两个 Router 解释为真实的多进程或数据库高可用证明。

use axum_test::TestServer;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{NaiveDateTime, Utc};
use http::StatusCode;
use keylo::db::{create_refresh_session, init_db_pool, run_migrations, CreateRefreshSessionParams};
use keylo::models::{Claims, Keys};
use keylo::{config::Config, startup};
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use serde_json::json;
use sqlx::PgPool;
use std::sync::{Arc, LazyLock};
use uuid::Uuid;

const ADMIN_CLIENT_ID: &str = "k2-refresh-http-admin";

fn fixture_provider_keyring() -> Arc<keylo::provider_credentials::ProviderKeyring> {
    let config = json!({
        "version": 1,
        "active_key_id": "k2-http-fixture-key",
        "keys": [{
            "key_id": "k2-http-fixture-key",
            "key": URL_SAFE_NO_PAD.encode([7_u8; 32])
        }]
    });
    Arc::new(
        keylo::provider_credentials::ProviderKeyring::parse(
            &serde_json::to_vec(&config).expect("encode fixture provider keyring"),
        )
        .expect("parse fixture provider keyring"),
    )
}

static JWT_KEYS: LazyLock<(String, String)> = LazyLock::new(|| {
    let private = rsa::RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 2048)
        .expect("synthetic JWT key generation must succeed");
    let public = rsa::RsaPublicKey::from(&private);
    (
        private
            .to_pkcs8_pem(LineEnding::LF)
            .expect("synthetic JWT private key encoding must succeed")
            .to_string(),
        public
            .to_public_key_pem(LineEnding::LF)
            .expect("synthetic JWT public key encoding must succeed"),
    )
});

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("K2 refresh HTTP acceptance requires TEST_DATABASE_URL");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect to PostgreSQL acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

fn postgres_config(database_url: &str) -> Config {
    Config {
        jwt_private_key_pem: JWT_KEYS.0.clone(),
        jwt_public_key_pem: JWT_KEYS.1.clone(),
        jwt_keys_generated: false,
        database_url: database_url.to_owned(),
        environment: "test".to_owned(),
        redis_url: None,
        oauth_state_backend: "local".to_owned(),
        security_state_backend: "postgres".to_owned(),
        mail_provider: "disabled".to_owned(),
        enable_setup_wizard: false,
        enable_super_admin_bootstrap: false,
        provider_credential_keyring: Some(fixture_provider_keyring()),
        ..Config::default()
    }
}

fn refresh_claims(config: &Config, principal_id: &str, username: &str, token_id: &str) -> Claims {
    let now = Utc::now().timestamp();
    Claims {
        sub: format!("user:{username}"),
        uid: Some(format!("k2-http-user-{principal_id}")),
        principal_id: Some(principal_id.to_owned()),
        principal_type: Some("user".to_owned()),
        organization_id: None,
        tenant_id: None,
        customer_support_grant_id: None,
        iss: config.jwt_issuer.clone(),
        aud: "admin-backend".to_owned(),
        scope: vec!["refresh".to_owned()],
        role: Vec::new(),
        token_type: "refresh".to_owned(),
        password_change_required: false,
        exp: now + config.refresh_token_expiry_seconds,
        iat: now,
        jti: token_id.to_owned(),
    }
}

async fn seed_fixture(
    pool: &PgPool,
    config: &Config,
    principal_id: &str,
    username: &str,
    session_id: &str,
    token_id: &str,
    access_jti: &str,
) -> String {
    let user_id = format!("k2-http-user-{principal_id}");
    sqlx::query(
        "INSERT INTO users (id, username, email, password_hash, active)
         VALUES ($1, $2, $3, NULL, TRUE)",
    )
    .bind(&user_id)
    .bind(username)
    .bind(format!("{username}@example.test"))
    .execute(pool)
    .await
    .expect("create synthetic refresh user");

    sqlx::query(
        "INSERT INTO principals
            (id, principal_type, subject, ref_id, display_name, active)
         VALUES ($1, 'user', $2, $3, $4, TRUE)",
    )
    .bind(principal_id)
    .bind(username)
    .bind(&user_id)
    .bind(format!("K2 refresh HTTP {principal_id}"))
    .execute(pool)
    .await
    .expect("create synthetic refresh principal");

    let claims = refresh_claims(config, principal_id, username, token_id);
    let keys = Keys::from_config(config).expect("load synthetic JWT key pair");
    let refresh_token = keys
        .sign_token(&claims)
        .expect("sign synthetic refresh token");
    create_refresh_session(
        pool,
        CreateRefreshSessionParams {
            session_id,
            principal_id,
            client_id: "k2-refresh-http-client",
            organization_id: None,
            refresh_token_id: token_id,
            refresh_token: &refresh_token,
            access_jti,
            login_ip: None,
            user_agent: Some("k2-refresh-http-dual"),
            expires_at: claims.exp,
        },
    )
    .await
    .expect("create synthetic refresh session");
    refresh_token
}

async fn cleanup_fixture(pool: &PgPool, session_id: &str, principal_id: &str, user_id: &str) {
    let _ = sqlx::query("DELETE FROM refresh_sessions WHERE id = $1")
        .bind(session_id)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM principals WHERE id = $1")
        .bind(principal_id)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(pool)
        .await;
    let _ = sqlx::query(
        "DELETE FROM audit_logs
         WHERE detail LIKE $1",
    )
    .bind(format!("%session_id={session_id}%"))
    .execute(pool)
    .await;
}

/// Ensures synthetic rows are removed even if an assertion aborts the test.
struct FixtureGuard {
    pool: PgPool,
    session_id: String,
    principal_id: String,
    user_id: String,
    cleaned: bool,
}

impl FixtureGuard {
    fn new(pool: &PgPool, session_id: &str, principal_id: &str, user_id: &str) -> Self {
        Self {
            pool: pool.clone(),
            session_id: session_id.to_owned(),
            principal_id: principal_id.to_owned(),
            user_id: user_id.to_owned(),
            cleaned: false,
        }
    }

    async fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        cleanup_fixture(
            &self.pool,
            &self.session_id,
            &self.principal_id,
            &self.user_id,
        )
        .await;
        self.cleaned = true;
    }
}

impl Drop for FixtureGuard {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        let pool = self.pool.clone();
        let session_id = self.session_id.clone();
        let principal_id = self.principal_id.clone();
        let user_id = self.user_id.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                cleanup_fixture(&pool, &session_id, &principal_id, &user_id).await;
            });
        }
    }
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K2 Rust acceptance step"]
async fn concurrent_refresh_http_instances_rotate_once_and_revoke_replay_session() {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("K2 refresh HTTP acceptance requires TEST_DATABASE_URL");
    let pool = test_pool().await;
    let verification_pool = init_db_pool(&database_url)
        .await
        .expect("connect verification PostgreSQL pool");
    let suffix = Uuid::new_v4().simple().to_string();
    let principal_id = format!("k2-http-principal-{suffix}");
    let username = format!("k2-http-user-{suffix}");
    let user_id = format!("k2-http-user-{principal_id}");
    let session_id = format!("k2-http-session-{suffix}");
    let token_id = format!("k2-http-token-{suffix}");
    let access_jti = format!("k2-http-access-{suffix}");
    let mut fixture = FixtureGuard::new(&pool, &session_id, &principal_id, &user_id);
    let config = postgres_config(&database_url);
    let refresh_token = seed_fixture(
        &pool,
        &config,
        &principal_id,
        &username,
        &session_id,
        &token_id,
        &access_jti,
    )
    .await;

    let admin_client_secret = format!("K2RefreshHttpAdmin#{}", Uuid::new_v4().simple());
    let router_a = startup::init_app_router_with_db_and_admin(
        config.clone(),
        &database_url,
        ADMIN_CLIENT_ID,
        &admin_client_secret,
    )
    .await
    .expect("initialize first PostgreSQL-backed HTTP Router");
    let router_b = startup::init_app_router_with_db_and_admin(
        config,
        &database_url,
        ADMIN_CLIENT_ID,
        &admin_client_secret,
    )
    .await
    .expect("initialize second PostgreSQL-backed HTTP Router");
    let server_a = TestServer::new(router_a);
    let server_b = TestServer::new(router_b);

    let (response_a, response_b) = tokio::join!(
        server_a
            .post("/v1/auth/refresh")
            .json(&json!({"refresh_token": &refresh_token})),
        server_b
            .post("/v1/auth/refresh")
            .json(&json!({"refresh_token": &refresh_token})),
    );
    let statuses = [response_a.status_code(), response_b.status_code()];
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::OK)
            .count(),
        1,
        "exactly one HTTP Router may rotate the refresh token"
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::UNAUTHORIZED)
            .count(),
        1,
        "the losing HTTP Router must observe a replay"
    );

    let body_a = response_a.json::<serde_json::Value>();
    let body_b = response_b.json::<serde_json::Value>();
    let (winner_body, replay_body) = if statuses[0] == StatusCode::OK {
        (body_a, body_b)
    } else {
        (body_b, body_a)
    };
    assert_eq!(replay_body["error"], "invalid_token");
    let replacement_token = winner_body["refresh_token"]
        .as_str()
        .expect("winning HTTP response must include a replacement refresh token");

    // Dropping one Router releases its AppState pool; the remaining Router must still
    // observe the committed session revocation before the independent catalog check.
    drop(server_a);
    let after_close = server_b
        .post("/v1/auth/refresh")
        .json(&json!({"refresh_token": replacement_token}))
        .await;
    assert_eq!(
        after_close.status_code(),
        StatusCode::UNAUTHORIZED,
        "remaining HTTP Router must read the revoked session after its peer closes"
    );

    // The independent verification pool must also observe the committed revocation
    // and replacement token.
    let (revoked, reason): (bool, Option<String>) = sqlx::query_as(
        "SELECT revoked_at IS NOT NULL, revoke_reason
         FROM refresh_sessions WHERE id = $1",
    )
    .bind(&session_id)
    .fetch_one(&verification_pool)
    .await
    .expect("read replay-revoked session after Router close");
    assert!(revoked);
    assert_eq!(reason.as_deref(), Some("refresh_token_replay"));

    let token_rows: Vec<(String, Option<NaiveDateTime>, Option<NaiveDateTime>)> = sqlx::query_as(
        "SELECT token_id, consumed_at, revoked_at
         FROM refresh_session_tokens WHERE session_id = $1",
    )
    .bind(&session_id)
    .fetch_all(&verification_pool)
    .await
    .expect("read rotated refresh token rows");
    assert_eq!(token_rows.len(), 2);
    assert!(token_rows
        .iter()
        .any(|(id, consumed_at, _)| { id == &token_id && consumed_at.is_some() }));
    assert_eq!(
        token_rows
            .iter()
            .filter(|(_, consumed_at, revoked_at)| {
                consumed_at.is_none() && revoked_at.is_none()
            })
            .count(),
        1,
        "only the winning HTTP Router may create an active replacement token"
    );

    drop(server_b);
    fixture.cleanup().await;
    verification_pool.close().await;
    pool.close().await;
}
