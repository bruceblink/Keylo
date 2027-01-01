//! K1.3 AppState PostgreSQL OAuth backend 验收。
//!
//! 该文件通过两个独立 HTTP Router 复用同一个 PostgreSQL 数据库，验证 OAuth
//! transaction 不依赖进程内 map。测试使用真实 PostgreSQL 17。

use axum_test::TestServer;
use keylo::{config::Config, db, startup};
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use sqlx::PgPool;
use std::sync::LazyLock;
use url::Url;

const ADMIN_CLIENT_ID: &str = "k13-appstate-oauth-admin";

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
        .expect("K1.3 AppState OAuth acceptance requires TEST_DATABASE_URL");
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("connect to PostgreSQL acceptance database");
    db::run_migrations(&pool)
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
        mail_provider: "disabled".to_owned(),
        account_email_enabled: false,
        enable_setup_wizard: false,
        enable_super_admin_bootstrap: false,
        ..Config::default()
    }
}

async fn cleanup_provider(pool: &PgPool, provider_name: &str) {
    sqlx::query("DELETE FROM public.oauth_providers WHERE name = $1")
        .bind(provider_name)
        .execute(pool)
        .await
        .expect("cleanup OAuth provider fixture");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K1.3 Rust acceptance step"]
async fn appstate_postgres_oauth_transaction_is_shared_between_router_instances() {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("K1.3 AppState OAuth acceptance requires TEST_DATABASE_URL");
    let pool = test_pool().await;
    let admin_client_secret = format!("K13AppStateOauthAdmin#{}", uuid::Uuid::new_v4().simple());
    let provider_client_secret = format!("K13OAuthProvider#{}", uuid::Uuid::new_v4().simple());
    let provider_name = format!("k13-appstate-oauth-{}", uuid::Uuid::new_v4().simple());
    db::create_oauth_provider(
        &pool,
        &provider_name,
        "k13-oauth-client",
        &provider_client_secret,
        "https://idp.example.test/authorize",
        "https://127.0.0.1:1/token",
        "https://127.0.0.1:1/userinfo",
        "openid profile",
        "https://keylo.example.test/callback",
        None,
    )
    .await
    .expect("create OAuth provider fixture");

    let router_a = startup::init_app_router_with_db_and_admin(
        postgres_config(&database_url),
        &database_url,
        ADMIN_CLIENT_ID,
        &admin_client_secret,
    )
    .await
    .expect("initialize first PostgreSQL-backed AppState router");
    let router_b = startup::init_app_router_with_db_and_admin(
        postgres_config(&database_url),
        &database_url,
        ADMIN_CLIENT_ID,
        &admin_client_secret,
    )
    .await
    .expect("initialize second PostgreSQL-backed AppState router");
    let server_a = TestServer::new(router_a);
    let server_b = TestServer::new(router_b);

    // Router A 写入授权 transaction，Router B 负责消费，证明状态来自 PostgreSQL。
    let start = server_a
        .get(&format!("/v1/auth/oauth/login/{provider_name}"))
        .await;
    assert_eq!(start.status_code(), 303);
    let location = start
        .header("location")
        .to_str()
        .expect("OAuth redirect location")
        .to_owned();
    let state = Url::parse(&location)
        .expect("parse OAuth redirect location")
        .query_pairs()
        .find(|(name, _)| name == "state")
        .map(|(_, value)| value.into_owned())
        .expect("OAuth state in redirect");
    let cookie = start
        .header("set-cookie")
        .to_str()
        .expect("OAuth transaction cookie")
        .split(';')
        .next()
        .expect("OAuth cookie pair")
        .to_owned();

    let stored: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.oauth_authorization_transactions WHERE state = $1",
    )
    .bind(&state)
    .fetch_one(&pool)
    .await
    .expect("read PostgreSQL OAuth transaction");
    assert_eq!(stored, 1);

    let callback_path =
        format!("/v1/auth/oauth/callback/{provider_name}?state={state}&code=synthetic-code");
    let first_callback = server_b
        .get(&callback_path)
        .add_header("Cookie", cookie.clone())
        .await;
    assert_eq!(first_callback.status_code(), 400);

    let consumed: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.oauth_authorization_transactions WHERE state = $1",
    )
    .bind(&state)
    .fetch_one(&pool)
    .await
    .expect("read consumed PostgreSQL OAuth transaction");
    assert_eq!(consumed, 0);

    // 第二次请求必须失败，不能从任一 Router 的本地状态恢复已消费记录。
    let replay = server_a
        .get(&callback_path)
        .add_header("Cookie", cookie)
        .await;
    assert_eq!(replay.status_code(), 400);

    drop(server_a);
    drop(server_b);
    cleanup_provider(&pool, &provider_name).await;
    pool.close().await;
}

#[tokio::test]
async fn database_free_state_without_explicit_fallback_denies_security_operations() {
    let mut config = postgres_config("postgres://unused");
    config.allow_in_memory_fallback = false;
    let state = keylo::state::AppState::new(config, None).expect("initialize diagnostic state");
    assert_eq!(
        state.is_login_locked("synthetic-principal").await,
        Err(keylo::state::LoginLockoutError::Unavailable)
    );
    assert_eq!(
        state.auth_rate_decision("synthetic-principal", 60, 1).await,
        db::RateDecision::Unavailable
    );
}
