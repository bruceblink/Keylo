//! K1.3/K1.5 AppState 双 PostgreSQL backend 综合验收。
//!
//! 该测试让同一个 HTTP Router 同时使用 PostgreSQL OAuth transaction store 和
//! PostgreSQL security state store。测试使用两个独立 Router 验证 OAuth 状态共享，
//! 再通过错误登录请求验证限流和登录失败记录没有回退到进程内 map。

use axum_test::TestServer;
use keylo::{config::Config, db, security_state_key::SecurityStateKey, startup};
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use serde_json::json;
use sqlx::PgPool;
use std::sync::LazyLock;
use url::Url;

const ADMIN_CLIENT_ID: &str = "k13-appstate-combined-admin";

#[derive(sqlx::FromRow)]
struct OAuthTransactionMetadataRow {
    stored_count: i64,
    digest: Option<Vec<u8>>,
    version: Option<i16>,
    family: Option<i16>,
    namespace: Option<String>,
    logical_key: Option<String>,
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
        .expect("K1.3 combined AppState acceptance requires TEST_DATABASE_URL");
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("connect to PostgreSQL acceptance database");
    db::run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

fn postgres_config(database_url: &str, namespace: &str) -> Config {
    Config {
        jwt_private_key_pem: JWT_KEYS.0.clone(),
        jwt_public_key_pem: JWT_KEYS.1.clone(),
        jwt_keys_generated: false,
        database_url: database_url.to_owned(),
        environment: "test".to_owned(),
        redis_url: None,
        redis_key_prefix: namespace.to_owned(),
        oauth_state_backend: "postgres".to_owned(),
        security_state_backend: "postgres".to_owned(),
        mail_provider: "disabled".to_owned(),
        enable_setup_wizard: false,
        enable_super_admin_bootstrap: false,
        ..Config::default()
    }
}

async fn cleanup_fixture(pool: &PgPool, provider_name: &str, namespace: &str) {
    sqlx::query("DELETE FROM public.oauth_providers WHERE name = $1")
        .bind(provider_name)
        .execute(pool)
        .await
        .expect("cleanup OAuth provider fixture");
    sqlx::query("DELETE FROM public.security_rate_buckets WHERE key_namespace = $1")
        .bind(namespace)
        .execute(pool)
        .await
        .expect("cleanup PostgreSQL rate fixture");
    sqlx::query("DELETE FROM public.security_login_states WHERE key_namespace = $1")
        .bind(namespace)
        .execute(pool)
        .await
        .expect("cleanup PostgreSQL login fixture");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K1.3 Rust acceptance step"]
async fn appstate_combined_postgres_backends_share_and_persist_state() {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("K1.3 combined AppState acceptance requires TEST_DATABASE_URL");
    let pool = test_pool().await;
    let namespace = format!("k13-combined-{}", uuid::Uuid::new_v4().simple());
    let admin_client_secret = format!("K13CombinedAdmin#{}", uuid::Uuid::new_v4().simple());
    let provider_client_secret = format!("K13CombinedProvider#{}", uuid::Uuid::new_v4().simple());
    let provider_name = format!("k13-combined-{}", uuid::Uuid::new_v4().simple());
    let failed_login_id = format!("k13-combined-user-{}", uuid::Uuid::new_v4().simple());

    db::create_oauth_provider(
        &pool,
        &provider_name,
        "k13-combined-oauth-client",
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

    let config = postgres_config(&database_url, &namespace);
    let router_a = startup::init_app_router_with_db_and_admin(
        config.clone(),
        &database_url,
        ADMIN_CLIENT_ID,
        &admin_client_secret,
    )
    .await
    .expect("initialize first combined PostgreSQL AppState router");
    let router_b = startup::init_app_router_with_db_and_admin(
        config,
        &database_url,
        ADMIN_CLIENT_ID,
        &admin_client_secret,
    )
    .await
    .expect("initialize second combined PostgreSQL AppState router");
    let server_a = TestServer::new(router_a);
    let server_b = TestServer::new(router_b);

    // 错误登录必须把失败状态写入 PostgreSQL security store。
    let failed_login = server_a
        .post("/v1/auth/token")
        .json(&json!({
            "client_id": failed_login_id,
            "client_secret": "wrong-password"
        }))
        .await;
    assert_eq!(failed_login.status_code(), 401);
    let failure_count: i64 = sqlx::query_scalar(
        "SELECT failed_count
         FROM public.security_login_states
         WHERE key_namespace = $1 AND key_logical_key = $2",
    )
    .bind(&namespace)
    .bind(&failed_login_id)
    .fetch_one(&pool)
    .await
    .expect("read PostgreSQL login failure state");
    assert_eq!(failure_count, 1);

    // Router A 写入 OAuth transaction，Router B 负责消费，证明状态不依赖本地 map。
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

    // 新建 OAuth transaction 必须写入版本化 typed key 元数据。
    let key = SecurityStateKey::oauth(&namespace, &state).expect("OAuth typed state key");
    let metadata: OAuthTransactionMetadataRow = sqlx::query_as(
        "SELECT COUNT(*) AS stored_count,
                state_digest AS digest,
                state_key_version AS version,
                state_key_family AS family,
                state_key_namespace AS namespace,
                state_key_logical_key AS logical_key
         FROM public.oauth_authorization_transactions
         WHERE state = $1
         GROUP BY state_digest, state_key_version, state_key_family,
                  state_key_namespace, state_key_logical_key",
    )
    .bind(&state)
    .fetch_one(&pool)
    .await
    .expect("read PostgreSQL OAuth transaction");
    assert_eq!(metadata.stored_count, 1);
    assert_eq!(metadata.digest, Some(key.digest().to_vec()));
    assert_eq!(metadata.version, Some(i16::from(key.version())));
    assert_eq!(metadata.family, Some(i16::from(key.family() as u8)));
    assert_eq!(metadata.namespace.as_deref(), Some(namespace.as_str()));
    assert_eq!(metadata.logical_key.as_deref(), Some(state.as_str()));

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

    // 已消费的 state 不能从任一 Router 的本地状态恢复。
    let replay = server_a
        .get(&callback_path)
        .add_header("Cookie", cookie)
        .await;
    assert_eq!(replay.status_code(), 400);

    drop(server_a);
    drop(server_b);
    cleanup_fixture(&pool, &provider_name, &namespace).await;
    pool.close().await;
}
