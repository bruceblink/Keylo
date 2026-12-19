use chrono::Utc;
use keylo::db::{init_db_pool, run_migrations, PostgresOAuthTransactionStore};
use keylo::models::{OAuthAuthorizationTransaction, OAuthProvider, OAuthTransactionPurpose};
use std::process::Output;
use tokio::process::Command;

async fn test_pool() -> sqlx::PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect to PostgreSQL test database");
    run_migrations(&pool)
        .await
        .expect("run PostgreSQL migrations");
    pool
}

async fn cleanup(pool: &sqlx::PgPool, digest: &[u8; 32]) {
    sqlx::query("DELETE FROM public.security_rate_buckets WHERE key_digest = $1")
        .bind(digest)
        .execute(pool)
        .await
        .expect("clean process competition state");
}

async fn cleanup_oauth_state(pool: &sqlx::PgPool, state: &str) {
    sqlx::query("DELETE FROM public.oauth_authorization_transactions WHERE state = $1")
        .bind(state)
        .execute(pool)
        .await
        .expect("clean OAuth process competition state");
}

fn output_text(output: Output) -> String {
    assert!(output.status.success(), "probe process failed: {output:?}");
    String::from_utf8(output.stdout)
        .expect("probe output is UTF-8")
        .trim()
        .to_owned()
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn process_competition_postgres_two_independent_probes_share_one_bucket() {
    let pool = test_pool().await;
    let digest = [0xC1; 32];
    cleanup(&pool, &digest).await;
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let probe = env!("CARGO_BIN_EXE_k1_security_state_probe");
    let digest_hex = hex::encode(digest);

    // 两个独立进程分别创建连接池，不能共享测试进程内的锁或状态。
    let first = Command::new(probe)
        .arg(&digest_hex)
        .env("TEST_DATABASE_URL", &database_url)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn first K1.2 probe");
    let second = Command::new(probe)
        .arg(&digest_hex)
        .env("TEST_DATABASE_URL", &database_url)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn second K1.2 probe");
    let (first, second) = tokio::join!(first.wait_with_output(), second.wait_with_output());
    let outputs = [
        output_text(first.expect("wait for first K1.2 probe")),
        output_text(second.expect("wait for second K1.2 probe")),
    ];
    let mut sorted = outputs;
    sorted.sort();
    assert_eq!(sorted, ["allowed:1", "exhausted:2"]);

    let count: i64 = sqlx::query_scalar(
        r#"SELECT COALESCE(SUM("count"), 0)::BIGINT
           FROM public.security_rate_buckets WHERE key_digest = $1"#,
    )
    .bind(digest)
    .fetch_one(&pool)
    .await
    .expect("read process competition bucket");
    assert_eq!(count, 2);

    cleanup(&pool, &digest).await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.5 Rust acceptance step"]
async fn process_competition_postgres_two_independent_oauth_consumers_allow_one() {
    let pool = test_pool().await;
    let state = uuid::Uuid::new_v4().to_string();
    cleanup_oauth_state(&pool, &state).await;
    let now = Utc::now().naive_utc();
    let provider = OAuthProvider {
        id: "k15-process-provider".to_owned(),
        name: "K1.5 process provider".to_owned(),
        client_id: "k15-process-client".to_owned(),
        authorization_url: "https://idp.example.test/authorize".to_owned(),
        token_url: "https://idp.example.test/token".to_owned(),
        user_info_url: "https://idp.example.test/userinfo".to_owned(),
        scope: "openid profile".to_owned(),
        redirect_url: "https://keylo.example.test/callback".to_owned(),
        active: true,
        created_at: now,
        updated_at: now,
    };
    let transaction = OAuthAuthorizationTransaction::new(
        state.clone(),
        Utc::now().timestamp() + 300,
        &provider,
        OAuthTransactionPurpose::Login,
        &"k15-browser-proof".repeat(8),
    );
    PostgresOAuthTransactionStore::new(pool.clone())
        .store(&transaction)
        .await
        .expect("store OAuth transaction before process competition");

    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let probe = env!("CARGO_BIN_EXE_k1_oauth_state_probe");
    let first = Command::new(probe)
        .arg(&state)
        .env("TEST_DATABASE_URL", &database_url)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn first OAuth process probe");
    let second = Command::new(probe)
        .arg(&state)
        .env("TEST_DATABASE_URL", &database_url)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn second OAuth process probe");
    let (first, second) = tokio::join!(first.wait_with_output(), second.wait_with_output());
    let mut outputs = [
        output_text(first.expect("wait for first OAuth process probe")),
        output_text(second.expect("wait for second OAuth process probe")),
    ];
    outputs.sort();
    assert_eq!(outputs, ["consumed", "missing"]);

    let remaining: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.oauth_authorization_transactions WHERE state = $1",
    )
    .bind(&state)
    .fetch_one(&pool)
    .await
    .expect("read OAuth transaction after process competition");
    assert_eq!(remaining, 0);
    cleanup_oauth_state(&pool, &state).await;
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.5 Rust acceptance step"]
async fn process_restart_postgres_oauth_state_survives_closed_pool_and_stays_consumed() {
    let pool = test_pool().await;
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let probe = env!("CARGO_BIN_EXE_k1_oauth_state_probe");

    let recoverable_state = uuid::Uuid::new_v4().to_string();
    cleanup_oauth_state(&pool, &recoverable_state).await;
    let provider = OAuthProvider {
        id: "k15-restart-provider".to_owned(),
        name: "K1.5 restart provider".to_owned(),
        client_id: "k15-restart-client".to_owned(),
        authorization_url: "https://idp.example.test/authorize".to_owned(),
        token_url: "https://idp.example.test/token".to_owned(),
        user_info_url: "https://idp.example.test/userinfo".to_owned(),
        scope: "openid profile".to_owned(),
        redirect_url: "https://keylo.example.test/callback".to_owned(),
        active: true,
        created_at: Utc::now().naive_utc(),
        updated_at: Utc::now().naive_utc(),
    };
    let recoverable = OAuthAuthorizationTransaction::new(
        recoverable_state.clone(),
        Utc::now().timestamp() + 300,
        &provider,
        OAuthTransactionPurpose::Login,
        &"k15-restart-proof".repeat(8),
    );
    PostgresOAuthTransactionStore::new(pool.clone())
        .store(&recoverable)
        .await
        .expect("store recoverable OAuth transaction");

    let closed = Command::new(probe)
        .arg("--close-before-consume")
        .arg(&recoverable_state)
        .env("TEST_DATABASE_URL", &database_url)
        .output()
        .await
        .expect("run process that closes its pool before consumption");
    assert_eq!(output_text(closed), "closed");
    let recovered = Command::new(probe)
        .arg(&recoverable_state)
        .env("TEST_DATABASE_URL", &database_url)
        .output()
        .await
        .expect("run replacement consumer process");
    assert_eq!(output_text(recovered), "consumed");

    let consumed_state = uuid::Uuid::new_v4().to_string();
    cleanup_oauth_state(&pool, &consumed_state).await;
    let consumed = OAuthAuthorizationTransaction::new(
        consumed_state.clone(),
        Utc::now().timestamp() + 300,
        &provider,
        OAuthTransactionPurpose::Login,
        &"k15-consumed-proof".repeat(8),
    );
    PostgresOAuthTransactionStore::new(pool.clone())
        .store(&consumed)
        .await
        .expect("store consumed OAuth transaction");
    let first = Command::new(probe)
        .arg(&consumed_state)
        .env("TEST_DATABASE_URL", &database_url)
        .output()
        .await
        .expect("run first consumer process");
    assert_eq!(output_text(first), "consumed");
    let restarted = Command::new(probe)
        .arg(&consumed_state)
        .env("TEST_DATABASE_URL", &database_url)
        .output()
        .await
        .expect("run restarted consumer process");
    assert_eq!(output_text(restarted), "missing");

    cleanup_oauth_state(&pool, &recoverable_state).await;
    cleanup_oauth_state(&pool, &consumed_state).await;
    pool.close().await;
}
