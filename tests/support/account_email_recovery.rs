//! K31-02 的真实 PostgreSQL 事务验收。使用隔离数据库运行。
use keylo::db;
use sqlx::PgPool;
use uuid::Uuid;

pub async fn pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL").expect("隔离 PostgreSQL 地址");
    let pool = db::init_db_pool(&url).await.unwrap();
    db::run_migrations(&pool).await.unwrap();
    pool
}

pub async fn account(pool: &PgPool) -> keylo::models::User {
    let name = format!("email-recovery-{}", Uuid::new_v4().simple());
    db::create_user(
        pool,
        &name,
        &format!("{name}@example.test"),
        Some("Initial#12345"),
    )
    .await
    .unwrap()
}

pub async fn session(pool: &PgPool, user_id: &str) -> (String, i64) {
    let id = Uuid::new_v4().to_string();
    let version: i64 = sqlx::query_scalar("SELECT credential_version FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO console_browser_sessions
         (id, token_hash, user_id, browser_auth_version, expires_at, idle_expires_at,
          idle_timeout_seconds, login_session_id, mfa_verified)
         SELECT $1, $2, id, browser_auth_version, NOW() + INTERVAL '1 hour',
                NOW() + INTERVAL '30 minutes', 1800, $1, FALSE FROM users WHERE id = $3",
    )
    .bind(&id)
    .bind(format!("{:064x}", Uuid::new_v4().as_u128()))
    .bind(user_id)
    .execute(pool)
    .await
    .unwrap();
    (id, version)
}
