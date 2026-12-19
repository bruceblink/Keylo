use chrono::{Duration, Utc};
use keylo::db::{
    init_db_pool, run_migrations, OAuthTransactionStoreError, PostgresOAuthTransactionStore,
};
use keylo::models::{OAuthAuthorizationTransaction, OAuthProvider, OAuthTransactionPurpose};
use sqlx::PgPool;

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

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.3 Rust acceptance step"]
async fn postgres_oauth_transaction_store_preserves_context_and_consumes_once() {
    let pool = test_pool().await;
    let store = PostgresOAuthTransactionStore::new(&pool);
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
    let store_a = PostgresOAuthTransactionStore::new(&pool);
    let store_b = PostgresOAuthTransactionStore::new(&pool);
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
    let store = PostgresOAuthTransactionStore::new(&pool);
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
