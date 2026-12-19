//! K2 刷新会话双实例并发与撤销验收。
//!
//! 测试使用两个独立 PostgreSQL 连接池，不连接 Redis。两个实例同时消费同一个
//! refresh token，数据库行锁必须保证只有一个实例完成旋转，重放实例必须撤销会话。

use chrono::Utc;
use keylo::db::{
    consume_and_rotate_refresh_session, create_refresh_session, init_db_pool,
    ConsumeRefreshSessionResult, CreateRefreshSessionParams,
};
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

async fn cleanup_fixture(pool: &PgPool, session_id: &str, principal_id: &str) {
    let _ = sqlx::query("DELETE FROM refresh_sessions WHERE id = $1")
        .bind(session_id)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM principals WHERE id = $1")
        .bind(principal_id)
        .execute(pool)
        .await;
}

struct FixtureGuard {
    pool: PgPool,
    session_id: String,
    principal_id: String,
    cleaned: bool,
}

impl FixtureGuard {
    fn new(pool: &PgPool, session_id: String, principal_id: String) -> Self {
        Self {
            pool: pool.clone(),
            session_id,
            principal_id,
            cleaned: false,
        }
    }

    async fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        cleanup_fixture(&self.pool, &self.session_id, &self.principal_id).await;
        self.cleaned = true;
    }
}

impl Drop for FixtureGuard {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        let pool = self.pool.clone();
        let session_id = self.session_id.clone();
        let principal_id = self.principal_id.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                cleanup_fixture(&pool, &session_id, &principal_id).await;
            });
        }
    }
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K2 Rust acceptance step"]
async fn concurrent_refresh_rotation_has_one_winner_and_revokes_replay_session() {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool_a = test_pool().await;
    let pool_b = init_db_pool(&database_url)
        .await
        .expect("connect second PostgreSQL acceptance pool");

    let suffix = Uuid::new_v4().simple().to_string();
    let principal_id = format!("k2-refresh-principal-{suffix}");
    let subject = format!("k2-refresh-subject-{suffix}");
    let session_id = format!("k2-refresh-session-{suffix}");
    let refresh_token_id = format!("k2-refresh-token-{suffix}");
    let refresh_token = format!("k2-refresh-raw-{suffix}");
    let replacement_a_id = format!("k2-refresh-replacement-a-{suffix}");
    let replacement_a = format!("k2-refresh-replacement-raw-a-{suffix}");
    let replacement_b_id = format!("k2-refresh-replacement-b-{suffix}");
    let replacement_b = format!("k2-refresh-replacement-raw-b-{suffix}");
    let mut fixture = FixtureGuard::new(&pool_b, session_id.clone(), principal_id.clone());

    // 直接建立合成 principal，避免测试依赖登录 HTTP 或固定凭据。
    sqlx::query(
        "INSERT INTO principals
            (id, principal_type, subject, ref_id, display_name, active)
         VALUES ($1, 'user', $2, $1, $3, TRUE)",
    )
    .bind(&principal_id)
    .bind(&subject)
    .bind(format!("K2 refresh {suffix}"))
    .execute(&pool_a)
    .await
    .expect("create synthetic refresh principal");

    create_refresh_session(
        &pool_a,
        CreateRefreshSessionParams {
            session_id: &session_id,
            principal_id: &principal_id,
            client_id: "k2-refresh-client",
            organization_id: None,
            refresh_token_id: &refresh_token_id,
            refresh_token: &refresh_token,
            access_jti: "k2-refresh-access-initial",
            login_ip: None,
            user_agent: None,
            expires_at: Utc::now().timestamp() + 3_600,
        },
    )
    .await
    .expect("create synthetic refresh session");

    // 两个独立实例同时消费同一旧 token，数据库事务负责决定唯一成功方。
    let (result_a, result_b) = tokio::join!(
        consume_and_rotate_refresh_session(
            &pool_a,
            &refresh_token,
            None,
            &replacement_a_id,
            &replacement_a,
            "k2-refresh-access-a",
        ),
        consume_and_rotate_refresh_session(
            &pool_b,
            &refresh_token,
            None,
            &replacement_b_id,
            &replacement_b,
            "k2-refresh-access-b",
        ),
    );
    let result_a = result_a.expect("first refresh rotation should complete");
    let result_b = result_b.expect("second refresh rotation should complete");
    let results = [result_a, result_b];
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, ConsumeRefreshSessionResult::Consumed(_)))
            .count(),
        1,
        "exactly one instance may rotate the refresh token"
    );
    let replay = results
        .iter()
        .find_map(|result| match result {
            ConsumeRefreshSessionResult::Replayed { session_id } => Some(session_id.as_str()),
            _ => None,
        })
        .expect("the losing instance must observe a replay");
    assert_eq!(replay, session_id);

    let (revoked, reason): (bool, Option<String>) = sqlx::query_as(
        "SELECT revoked_at IS NOT NULL, revoke_reason
         FROM refresh_sessions WHERE id = $1",
    )
    .bind(&session_id)
    .fetch_one(&pool_b)
    .await
    .expect("read replay-revoked session");
    assert!(revoked);
    assert_eq!(reason.as_deref(), Some("refresh_token_replay"));

    let token_rows: Vec<(
        String,
        Option<chrono::NaiveDateTime>,
        Option<chrono::NaiveDateTime>,
    )> = sqlx::query_as(
        "SELECT token_id, consumed_at, revoked_at
             FROM refresh_session_tokens WHERE session_id = $1",
    )
    .bind(&session_id)
    .fetch_all(&pool_b)
    .await
    .expect("read rotated refresh token rows");
    assert_eq!(token_rows.len(), 2);
    assert!(token_rows
        .iter()
        .any(|(id, consumed_at, _)| { id == &refresh_token_id && consumed_at.is_some() }));
    let replacement_ids = [&replacement_a_id, &replacement_b_id];
    assert_eq!(
        token_rows
            .iter()
            .filter(|(id, consumed_at, revoked_at)| {
                replacement_ids.contains(&id) && consumed_at.is_none() && revoked_at.is_none()
            })
            .count(),
        1,
        "only the winning instance may create an active replacement token"
    );

    // 关闭第一个连接池后，第二个实例仍可读取已提交的撤销状态。
    pool_a.close().await;
    let revoked_after_close: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM refresh_sessions WHERE id = $1")
            .bind(&session_id)
            .fetch_one(&pool_b)
            .await
            .expect("second pool reads revoked state after first pool closes");
    assert!(revoked_after_close);

    fixture.cleanup().await;
    pool_b.close().await;
}
