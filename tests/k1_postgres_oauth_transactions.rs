use chrono::{Duration, Utc};
use keylo::db::{
    init_db_pool, run_migrations, OAuthTransactionStoreError, PostgresOAuthTransactionStore,
};
use keylo::models::{OAuthAuthorizationTransaction, OAuthProvider, OAuthTransactionPurpose};
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::time::Duration as StdDuration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

async fn test_pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&url).await.expect("connect to PostgreSQL");
    run_migrations(&pool).await.expect("run migrations");
    pool
}

fn provider() -> OAuthProvider {
    let now = Utc::now().naive_utc();
    OAuthProvider {
        id: "k13-provider".to_owned(),
        name: "K1.3 provider".to_owned(),
        client_id: "k13-client".to_owned(),
        authorization_url: "https://idp.example.test/authorize".to_owned(),
        token_url: "https://idp.example.test/token".to_owned(),
        user_info_url: "https://idp.example.test/userinfo".to_owned(),
        scope: "openid profile".to_owned(),
        redirect_url: "https://keylo.example.test/callback/k13".to_owned(),
        active: true,
        created_at: now,
        updated_at: now,
    }
}

fn transaction(state: String, expires_at: i64) -> OAuthAuthorizationTransaction {
    OAuthAuthorizationTransaction::new(
        state,
        expires_at,
        &provider(),
        OAuthTransactionPurpose::Link {
            user_id: "user-k13".to_owned(),
            principal_id: Some("principal-k13".to_owned()),
            organization_id: Some("organization-k13".to_owned()),
            token_id: "token-k13".to_owned(),
        },
        &"b".repeat(64),
    )
}

async fn cleanup(pool: &PgPool, state: &str) {
    sqlx::query("DELETE FROM public.oauth_authorization_transactions WHERE state = $1")
        .bind(state)
        .execute(pool)
        .await
        .expect("cleanup OAuth transaction");
}

async fn forward_until_commit(
    mut backend: tokio::net::tcp::OwnedReadHalf,
    mut frontend: tokio::net::tcp::OwnedWriteHalf,
) -> std::io::Result<()> {
    loop {
        let tag = backend.read_u8().await?;
        let length = backend.read_u32().await?;
        if !(4..=1024 * 1024).contains(&length) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid PostgreSQL backend frame length",
            ));
        }
        let mut payload = vec![0; (length - 4) as usize];
        backend.read_exact(&mut payload).await?;
        if tag == b'C' && payload.as_slice() == b"COMMIT\0" {
            return Ok(());
        }
        frontend.write_u8(tag).await?;
        frontend.write_u32(length).await?;
        frontend.write_all(&payload).await?;
    }
}

async fn drop_commit_ack(client: TcpStream, server: TcpStream) -> std::io::Result<()> {
    let (mut from_client, to_client) = client.into_split();
    let (from_server, mut to_server) = server.into_split();
    tokio::select! {
        result = forward_until_commit(from_server, to_client) => result,
        result = tokio::io::copy(&mut from_client, &mut to_server) => {
            result?;
            Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "client disconnected before PostgreSQL confirmed COMMIT",
            ))
        }
    }
}

async fn oauth_commit_ack_proxy(
    listener: TcpListener,
    upstream_host: String,
    upstream_port: u16,
    dropped: oneshot::Sender<()>,
) -> std::io::Result<()> {
    let (client, _) = listener.accept().await?;
    let server = TcpStream::connect((upstream_host.as_str(), upstream_port)).await?;
    drop_commit_ack(client, server).await?;
    dropped.send(()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::BrokenPipe, "fault observer disappeared")
    })
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.3 Rust acceptance step"]
async fn postgres_oauth_transaction_store_preserves_context_and_consumes_once() {
    let pool = test_pool().await;
    let store = PostgresOAuthTransactionStore::new(pool.clone());
    let state = uuid::Uuid::new_v4().to_string();
    let original = transaction(state.clone(), Utc::now().timestamp() + 300);
    cleanup(&pool, &state).await;

    assert_eq!(store.store(&original).await, Ok(()));
    assert_eq!(
        store.store(&original).await,
        Err(OAuthTransactionStoreError::Duplicate)
    );
    let consumed = store
        .consume(&state)
        .await
        .expect("consume transaction")
        .expect("transaction exists");
    assert!(consumed == original);
    assert!(store
        .consume(&state)
        .await
        .expect("consume replay")
        .is_none());
    cleanup(&pool, &state).await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.3 Rust acceptance step"]
async fn postgres_oauth_transaction_store_allows_one_concurrent_consumer() {
    let pool = test_pool().await;
    let store_a = PostgresOAuthTransactionStore::new(pool.clone());
    let store_b = PostgresOAuthTransactionStore::new(pool.clone());
    let state = uuid::Uuid::new_v4().to_string();
    let original = transaction(state.clone(), Utc::now().timestamp() + 300);
    cleanup(&pool, &state).await;
    store_a.store(&original).await.expect("store transaction");

    let (first, second) = tokio::join!(store_a.consume(&state), store_b.consume(&state));
    let first = first.expect("first consume result");
    let second = second.expect("second consume result");
    assert!(matches!(
        (&first, &second),
        (Some(_), None) | (None, Some(_))
    ));
    assert!(first.or(second).is_some_and(|value| value == original));
    cleanup(&pool, &state).await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.3 Rust acceptance step"]
async fn postgres_oauth_transaction_store_rejects_invalid_and_purges_expired() {
    let pool = test_pool().await;
    let store = PostgresOAuthTransactionStore::new(pool.clone());
    let invalid_state = "invalid-state";
    let invalid = transaction(invalid_state.to_owned(), Utc::now().timestamp() + 300);
    assert_eq!(
        store.store(&invalid).await,
        Err(OAuthTransactionStoreError::Invalid)
    );

    let expired_state = uuid::Uuid::new_v4().to_string();
    let expired_at = Utc::now() - Duration::hours(1);
    let expired = transaction(expired_state.clone(), expired_at.timestamp());
    sqlx::query(
        "INSERT INTO public.oauth_authorization_transactions
             (state, transaction, expires_at, created_at)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&expired_state)
    .bind(serde_json::to_value(&expired).expect("serialize expired transaction"))
    .bind(expired_at)
    .bind(expired_at - Duration::seconds(30))
    .execute(&pool)
    .await
    .expect("seed expired transaction");
    assert!(store
        .consume(&expired_state)
        .await
        .expect("consume expired transaction")
        .is_none());
    let purged = store
        .purge_expired(10)
        .await
        .expect("purge expired transactions");
    assert!(purged >= 1);
    let remaining: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.oauth_authorization_transactions WHERE state = $1",
    )
    .bind(&expired_state)
    .fetch_one(&pool)
    .await
    .expect("read purged transaction");
    assert_eq!(remaining, 0);
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.3 Rust acceptance step"]
async fn postgres_oauth_transaction_store_returns_unavailable_on_lost_commit_ack() {
    let observer = test_pool().await;
    let state = uuid::Uuid::new_v4().to_string();
    let original = transaction(state.clone(), Utc::now().timestamp() + 300);
    cleanup(&observer, &state).await;
    PostgresOAuthTransactionStore::new(observer.clone())
        .store(&original)
        .await
        .expect("store transaction before fault injection");

    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let options: sqlx::postgres::PgConnectOptions =
        database_url.parse().expect("parse PostgreSQL test URL");
    let host = options.get_host().to_owned();
    let port = options.get_port();
    assert!(
        matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1"),
        "fault proxy requires an isolated loopback database"
    );
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind PostgreSQL fault proxy");
    let proxy_port = listener.local_addr().expect("read proxy address").port();
    let fault_options = options
        .host("127.0.0.1")
        .port(proxy_port)
        .ssl_mode(sqlx::postgres::PgSslMode::Disable);
    let (dropped_tx, dropped_rx) = oneshot::channel();
    let proxy = tokio::spawn(oauth_commit_ack_proxy(listener, host, port, dropped_tx));

    let fault_pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(StdDuration::from_secs(2))
        .connect_with(fault_options)
        .await
        .expect("connect through PostgreSQL fault proxy");
    let result = tokio::time::timeout(
        StdDuration::from_secs(5),
        PostgresOAuthTransactionStore::new(fault_pool.clone()).consume(&state),
    )
    .await
    .expect("lost commit acknowledgement must be bounded");
    dropped_rx
        .await
        .expect("proxy must observe COMMIT before dropping acknowledgement");
    assert!(matches!(
        result,
        Err(OAuthTransactionStoreError::Unavailable)
    ));

    let remaining: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.oauth_authorization_transactions WHERE state = $1",
    )
    .bind(&state)
    .fetch_one(&observer)
    .await
    .expect("read transaction after unknown commit outcome");
    assert!(matches!(remaining, 0 | 1));
    fault_pool.close().await;
    proxy.abort();
    let _ = proxy.await;
    cleanup(&observer, &state).await;
    observer.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.3 Rust acceptance step"]
async fn postgres_oauth_transaction_store_returns_unavailable_on_closed_pool() {
    let pool = test_pool().await;
    let store = PostgresOAuthTransactionStore::new(pool.clone());
    pool.close().await;
    assert!(matches!(
        store.consume(&uuid::Uuid::new_v4().to_string()).await,
        Err(OAuthTransactionStoreError::Unavailable)
    ));
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.3 Rust acceptance step"]
async fn postgres_oauth_transaction_store_lock_timeout_recovers_pool() {
    let pool = test_pool().await;
    let store = PostgresOAuthTransactionStore::new(pool.clone());
    let state = uuid::Uuid::new_v4().to_string();
    let original = transaction(state.clone(), Utc::now().timestamp() + 300);
    cleanup(&pool, &state).await;
    store.store(&original).await.expect("store transaction");

    let mut blocker = pool.begin().await.expect("begin row lock blocker");
    sqlx::query(
        "SELECT 1 FROM public.oauth_authorization_transactions
         WHERE state = $1 FOR UPDATE",
    )
    .bind(&state)
    .fetch_one(&mut *blocker)
    .await
    .expect("hold OAuth transaction row lock");

    let unavailable = tokio::time::timeout(StdDuration::from_secs(3), store.consume(&state))
        .await
        .expect("lock timeout must be bounded");
    assert!(matches!(
        unavailable,
        Err(OAuthTransactionStoreError::Unavailable)
    ));

    blocker.rollback().await.expect("release row lock");
    let recovered = store
        .consume(&state)
        .await
        .expect("pool must recover after lock timeout")
        .expect("transaction remains after failed consume");
    assert!(recovered == original);
    cleanup(&pool, &state).await;
    pool.close().await;
}
