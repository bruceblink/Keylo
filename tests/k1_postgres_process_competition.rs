use keylo::db::{init_db_pool, run_migrations};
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
