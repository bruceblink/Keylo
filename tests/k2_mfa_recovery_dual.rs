//! K2 MFA 恢复码双实例并发验收。
//!
//! 测试使用两个独立 PostgreSQL 连接池，不连接 Redis。两个实例同时消费同一
//! 恢复码，数据库事务必须只确认一方消费成功，并创建对应的 token 绑定验证记录。

use chrono::Utc;
use keylo::db::{
    consume_recovery_code_and_record_recent_verification, create_user, delete_user,
    enable_totp_credential_with_recovery_codes, init_db_pool,
    save_pending_totp_credential_with_version,
};
use keylo::models::generate_recovery_codes;
use sqlx::PgPool;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL acceptance database");
    keylo::db::run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

struct FixtureGuard {
    pool: PgPool,
    user_id: String,
    cleaned: bool,
}

impl FixtureGuard {
    fn new(pool: &PgPool, user_id: String) -> Self {
        Self {
            pool: pool.clone(),
            user_id,
            cleaned: false,
        }
    }

    async fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        let _ = delete_user(&self.pool, &self.user_id, None).await;
        self.cleaned = true;
    }
}

impl Drop for FixtureGuard {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        let pool = self.pool.clone();
        let user_id = self.user_id.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = delete_user(&pool, &user_id, None).await;
            });
        }
    }
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K2 Rust acceptance step"]
async fn concurrent_mfa_recovery_consumption_has_one_winner_and_one_recent_proof() {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool_a = test_pool().await;
    let pool_b = init_db_pool(&database_url)
        .await
        .expect("connect second PostgreSQL acceptance pool");

    let suffix = Uuid::new_v4().simple().to_string();
    let username = format!("k2-mfa-{suffix}");
    let email = format!("{username}@example.test");
    let user = create_user(&pool_a, &username, &email, None)
        .await
        .expect("create synthetic MFA user");
    let mut fixture = FixtureGuard::new(&pool_b, user.id.clone());

    let encrypted_seed = format!("synthetic-mfa-seed-{suffix}");
    let enrollment_version =
        save_pending_totp_credential_with_version(&pool_a, &user.id, &encrypted_seed)
            .await
            .expect("save pending MFA credential")
            .expect("pending MFA credential must be created");
    let recovery_codes = generate_recovery_codes();
    assert!(enable_totp_credential_with_recovery_codes(
        &pool_a,
        &user.id,
        1,
        enrollment_version,
        &encrypted_seed,
        &recovery_codes,
    )
    .await
    .expect("enable synthetic MFA credential"));

    let recovery_code = recovery_codes
        .first()
        .cloned()
        .expect("generated recovery code");
    let token_jti = format!("k2-mfa-token-{suffix}");
    let expires_at = Utc::now().timestamp() + 300;
    let (result_a, result_b) = tokio::join!(
        consume_recovery_code_and_record_recent_verification(
            &pool_a,
            &user.id,
            &recovery_code,
            &token_jti,
            expires_at,
        ),
        consume_recovery_code_and_record_recent_verification(
            &pool_b,
            &user.id,
            &recovery_code,
            &token_jti,
            expires_at,
        ),
    );
    let result_a = result_a.expect("first MFA recovery consumption should complete");
    let result_b = result_b.expect("second MFA recovery consumption should complete");
    assert_eq!(u8::from(result_a) + u8::from(result_b), 1);

    let used_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mfa_recovery_codes
         WHERE user_id = $1 AND used_at IS NOT NULL",
    )
    .bind(&user.id)
    .fetch_one(&pool_b)
    .await
    .expect("read consumed MFA recovery code count");
    assert_eq!(used_count, 1);
    let recent_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mfa_recent_verifications
         WHERE user_id = $1 AND token_jti = $2 AND expires_at > NOW()",
    )
    .bind(&user.id)
    .bind(&token_jti)
    .fetch_one(&pool_b)
    .await
    .expect("read token-bound MFA verification count");
    assert_eq!(recent_count, 1);

    // 关闭第一连接池后，第二实例仍能读取已提交的恢复码消费和验证结果。
    pool_a.close().await;
    let used_after_close: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM mfa_recovery_codes
         WHERE user_id = $1 AND used_at IS NOT NULL",
    )
    .bind(&user.id)
    .fetch_one(&pool_b)
    .await
    .expect("second pool reads MFA state after first pool closes");
    assert_eq!(used_after_close, 1);

    fixture.cleanup().await;
    pool_b.close().await;
}
