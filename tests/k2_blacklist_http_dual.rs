//! K2 HTTP 双 Router 在线黑名单撤销验收。
//!
//! 两个独立 AppState Router 共享 PostgreSQL 17。Router A 处理退出并写入黑名单，
//! Router B 在 Router A 关闭后复核同一 access token。该测试不连接 Redis，也不等同
//! 真实多进程或数据库高可用。

use axum_test::TestServer;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{NaiveDateTime, Utc};
use http::StatusCode;
use keylo::db::{init_db_pool, run_migrations};
use keylo::models::{Claims, Keys};
use keylo::{config::Config, startup};
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::sync::{Arc, LazyLock};
use uuid::Uuid;

const ADMIN_CLIENT_ID: &str = "k2-blacklist-http-admin";

fn fixture_provider_keyring() -> Arc<keylo::provider_credentials::ProviderKeyring> {
    let config = serde_json::json!({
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
            .expect("synthetic JWT public key encoding must succeed")
            .to_string(),
    )
});

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("K2 blacklist HTTP acceptance requires TEST_DATABASE_URL");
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

fn access_claims(
    config: &Config,
    principal_id: &str,
    user_id: &str,
    username: &str,
    token_id: &str,
) -> Claims {
    let now = Utc::now().timestamp();
    Claims {
        sub: format!("user:{username}"),
        uid: Some(user_id.to_owned()),
        principal_id: Some(principal_id.to_owned()),
        principal_type: Some("user".to_owned()),
        organization_id: None,
        tenant_id: None,
        customer_support_grant_id: None,
        iss: config.jwt_issuer.clone(),
        aud: "admin-backend".to_owned(),
        scope: vec!["openid".to_owned()],
        role: vec!["user".to_owned()],
        token_type: "access".to_owned(),
        password_change_required: false,
        exp: now + config.token_expiry_seconds,
        iat: now,
        jti: token_id.to_owned(),
    }
}

/// 生成与数据库 token_hash 约定相同的摘要，仅用于断言和清理。
fn token_hash_for_test(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

async fn seed_fixture(
    pool: &PgPool,
    config: &Config,
    principal_id: &str,
    user_id: &str,
    username: &str,
    token_id: &str,
) -> (String, i64) {
    sqlx::query(
        "INSERT INTO users (id, username, email, password_hash, active)
         VALUES ($1, $2, $3, NULL, TRUE)",
    )
    .bind(user_id)
    .bind(username)
    .bind(format!("{username}@example.test"))
    .execute(pool)
    .await
    .expect("create synthetic blacklist user");
    sqlx::query(
        "INSERT INTO principals
            (id, principal_type, subject, ref_id, display_name, active)
         VALUES ($1, 'user', $2, $3, $4, TRUE)",
    )
    .bind(principal_id)
    .bind(username)
    .bind(user_id)
    .bind(format!("K2 blacklist HTTP {principal_id}"))
    .execute(pool)
    .await
    .expect("create synthetic blacklist principal");

    let claims = access_claims(config, principal_id, user_id, username, token_id);
    let expires_at = claims.exp;
    let token = Keys::from_config(config)
        .expect("load synthetic JWT key pair")
        .sign_token(&claims)
        .expect("sign synthetic access token");
    (token, expires_at)
}

async fn cleanup_fixture(
    pool: &PgPool,
    token_hash: &str,
    principal_id: &str,
    user_id: &str,
    subject: &str,
) {
    let _ = sqlx::query("DELETE FROM blacklisted_tokens WHERE token_hash = $1")
        .bind(token_hash)
        .execute(pool)
        .await;
    let _ = sqlx::query(
        "DELETE FROM audit_logs
         WHERE event_type = 'auth.logout' AND actor = $1",
    )
    .bind(subject)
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
}

/// 确保断言失败时也清理合成用户、主体、黑名单和审计记录。
struct FixtureGuard {
    pool: PgPool,
    token_hash: String,
    principal_id: String,
    user_id: String,
    subject: String,
    cleaned: bool,
}

impl FixtureGuard {
    fn new(
        pool: &PgPool,
        token_hash: &str,
        principal_id: &str,
        user_id: &str,
        subject: &str,
    ) -> Self {
        Self {
            pool: pool.clone(),
            token_hash: token_hash.to_owned(),
            principal_id: principal_id.to_owned(),
            user_id: user_id.to_owned(),
            subject: subject.to_owned(),
            cleaned: false,
        }
    }

    async fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        cleanup_fixture(
            &self.pool,
            &self.token_hash,
            &self.principal_id,
            &self.user_id,
            &self.subject,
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
        let token_hash = self.token_hash.clone();
        let principal_id = self.principal_id.clone();
        let user_id = self.user_id.clone();
        let subject = self.subject.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                cleanup_fixture(&pool, &token_hash, &principal_id, &user_id, &subject).await;
            });
        }
    }
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K2 Rust acceptance step"]
async fn logout_blacklist_is_shared_between_http_routers() {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("K2 blacklist HTTP acceptance requires TEST_DATABASE_URL");
    let pool = test_pool().await;
    let verification_pool = init_db_pool(&database_url)
        .await
        .expect("connect verification PostgreSQL pool");
    let suffix = Uuid::new_v4().simple().to_string();
    let principal_id = format!("k2-blacklist-http-principal-{suffix}");
    let user_id = format!("k2-blacklist-http-user-{suffix}");
    let username = format!("k2-blacklist-http-user-{suffix}");
    let token_id = format!("k2-blacklist-http-token-{suffix}");
    let subject = format!("user:{username}");
    let config = postgres_config(&database_url);
    let (access_token, expires_at) = seed_fixture(
        &pool,
        &config,
        &principal_id,
        &user_id,
        &username,
        &token_id,
    )
    .await;
    let token_hash = token_hash_for_test(&access_token);
    let mut fixture = FixtureGuard::new(&pool, &token_hash, &principal_id, &user_id, &subject);

    let admin_client_secret = format!("K2BlacklistHttpAdmin#{}", Uuid::new_v4().simple());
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

    let logout = server_a
        .post("/v1/auth/logout")
        .add_header("Authorization", format!("Bearer {access_token}"))
        .await;
    assert_eq!(logout.status_code(), StatusCode::OK);

    let (stored_hash, stored_expiry): (String, NaiveDateTime) = sqlx::query_as(
        "SELECT token_hash, expires_at
         FROM public.blacklisted_tokens
         WHERE token_hash = $1",
    )
    .bind(&token_hash)
    .fetch_one(&verification_pool)
    .await
    .expect("read blacklisted token from independent pool");
    assert_eq!(stored_hash, token_hash);
    assert_eq!(stored_expiry.and_utc().timestamp(), expires_at);

    drop(server_a);
    let rejected = server_b
        .get("/v1/auth/me")
        .add_header("Authorization", format!("Bearer {access_token}"))
        .await;
    assert_eq!(rejected.status_code(), StatusCode::UNAUTHORIZED);

    let blacklisted: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM public.blacklisted_tokens
             WHERE token_hash = $1 AND expires_at > NOW()
         )",
    )
    .bind(&token_hash)
    .fetch_one(&verification_pool)
    .await
    .expect("verify active blacklist from independent pool");
    assert!(blacklisted);

    drop(server_b);
    fixture.cleanup().await;
    verification_pool.close().await;
    pool.close().await;
}
