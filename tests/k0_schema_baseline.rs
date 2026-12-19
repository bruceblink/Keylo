//! K0 PostgreSQL schema and migration baseline acceptance.
//!
//! 该 Rust 测试只检查隔离 PostgreSQL 测试库的迁移记录和核心表目录。
//! 它不读取生产数据，也不把测试结果解释为生产角色、消费者或性能限制已验证。

use keylo::db::{init_db_pool, migration_status, run_migrations};
use sqlx::PgPool;
use std::collections::HashSet;

/// 打开显式配置的 PostgreSQL 测试库，并执行当前迁移。
async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("K0 schema acceptance requires TEST_DATABASE_URL");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect to the PostgreSQL 17 test fixture");
    run_migrations(&pool)
        .await
        .expect("apply the current SQLx migrations");
    pool
}

/// 读取 public schema 的普通表，供稳定的目录断言使用。
async fn public_tables(pool: &PgPool) -> HashSet<String> {
    sqlx::query_scalar(
        "SELECT table_name
         FROM information_schema.tables
         WHERE table_schema = 'public' AND table_type = 'BASE TABLE'",
    )
    .fetch_all(pool)
    .await
    .expect("read the public table catalog")
    .into_iter()
    .collect()
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K0 Rust acceptance step"]
async fn k0_postgres_schema_matches_current_migration_ledger() {
    let pool = test_pool().await;

    let status = migration_status(&pool)
        .await
        .expect("read the SQLx migration ledger");
    assert_eq!(status.applied, status.expected);
    assert!(
        status.current,
        "migration checksums must match the compiled set"
    );

    let failed_migrations: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)
         FROM public._sqlx_migrations
         WHERE success = FALSE",
    )
    .fetch_one(&pool)
    .await
    .expect("count failed SQLx migrations");
    assert_eq!(
        failed_migrations, 0,
        "failed migration rows must not remain"
    );

    let tables = public_tables(&pool).await;
    for table in [
        "users",
        "principals",
        "organizations",
        "security_rate_buckets",
        "security_login_states",
        "oauth_authorization_transactions",
    ] {
        assert!(
            tables.contains(table),
            "K0 core table is missing from the public schema: {table}"
        );
    }

    pool.close().await;
}
