//! K2.2 真实 OS 进程 refresh-session 竞争验收。
//!
//! 两个独立 Rust 进程共享 PostgreSQL。数据库事务必须只允许一个进程旋转旧 token，
//! 另一个进程必须观察重放并撤销原会话。

use chrono::Utc;
use keylo::db::{create_refresh_session, init_db_pool, run_migrations, CreateRefreshSessionParams};
use std::process::Output;
use tokio::process::Command;
use uuid::Uuid;

async fn test_pool() -> sqlx::PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("K2 process acceptance requires TEST_DATABASE_URL");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect to PostgreSQL acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

fn output_text(output: Output) -> String {
    assert!(output.status.success(), "process probe failed: {output:?}");
    String::from_utf8(output.stdout)
        .expect("process probe output must be UTF-8")
        .trim()
        .to_owned()
}

async fn cleanup(pool: &sqlx::PgPool, session_id: &str, principal_id: &str) {
    sqlx::query("DELETE FROM refresh_sessions WHERE id = $1")
        .bind(session_id)
        .execute(pool)
        .await
        .expect("clean process refresh session");
    sqlx::query("DELETE FROM principals WHERE id = $1")
        .bind(principal_id)
        .execute(pool)
        .await
        .expect("clean process refresh principal");
}

struct FixtureGuard {
    pool: sqlx::PgPool,
    session_id: String,
    principal_id: String,
    cleaned: bool,
}

impl FixtureGuard {
    fn new(pool: &sqlx::PgPool, session_id: String, principal_id: String) -> Self {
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
        cleanup(&self.pool, &self.session_id, &self.principal_id).await;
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
                cleanup(&pool, &session_id, &principal_id).await;
            });
        }
    }
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K2 Rust acceptance step"]
async fn two_os_processes_rotate_one_refresh_token_once() {
    let pool = test_pool().await;
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL");
    let probe = env!("CARGO_BIN_EXE_k2_refresh_session_process_probe");
    let suffix = Uuid::new_v4().simple().to_string();
    let principal_id = format!("k2-process-principal-{suffix}");
    let session_id = format!("k2-process-session-{suffix}");
    let refresh_token_id = format!("k2-process-token-{suffix}");
    let refresh_token = format!("k2-process-refresh-{suffix}");
    let replacement_a_id = format!("k2-process-replacement-a-{suffix}");
    let replacement_a = format!("k2-process-refresh-a-{suffix}");
    let replacement_b_id = format!("k2-process-replacement-b-{suffix}");
    let replacement_b = format!("k2-process-refresh-b-{suffix}");
    let access_a = "k2-process-access-a";
    let access_b = "k2-process-access-b";
    let mut fixture = FixtureGuard::new(&pool, session_id.clone(), principal_id.clone());

    sqlx::query(
        "INSERT INTO principals
            (id, principal_type, subject, ref_id, display_name, active)
         VALUES ($1, 'user', $2, $1, $3, TRUE)",
    )
    .bind(&principal_id)
    .bind(format!("k2-process-subject-{suffix}"))
    .bind(format!("K2 process {suffix}"))
    .execute(&pool)
    .await
    .expect("create process competition principal");
    create_refresh_session(
        &pool,
        CreateRefreshSessionParams {
            session_id: &session_id,
            principal_id: &principal_id,
            client_id: "k2-process-client",
            organization_id: None,
            refresh_token_id: &refresh_token_id,
            refresh_token: &refresh_token,
            access_jti: "k2-process-access-initial",
            login_ip: None,
            user_agent: Some("k2-process-test"),
            expires_at: Utc::now().timestamp() + 3_600,
        },
    )
    .await
    .expect("create process competition refresh session");

    let first = Command::new(probe)
        .args([
            refresh_token.as_str(),
            replacement_a_id.as_str(),
            replacement_a.as_str(),
            access_a,
            "",
        ])
        .env("TEST_DATABASE_URL", &database_url)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn first refresh process");
    let second = Command::new(probe)
        .args([
            refresh_token.as_str(),
            replacement_b_id.as_str(),
            replacement_b.as_str(),
            access_b,
            "",
        ])
        .env("TEST_DATABASE_URL", &database_url)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn second refresh process");
    let (first, second) = tokio::join!(first.wait_with_output(), second.wait_with_output());
    let mut results = [
        output_text(first.expect("wait for first refresh process")),
        output_text(second.expect("wait for second refresh process")),
    ];
    results.sort();
    assert_eq!(results, ["consumed", "replayed"]);

    let (revoked, reason): (bool, Option<String>) = sqlx::query_as(
        "SELECT revoked_at IS NOT NULL, revoke_reason FROM refresh_sessions WHERE id = $1",
    )
    .bind(&session_id)
    .fetch_one(&pool)
    .await
    .expect("read process replay state");
    assert!(revoked);
    assert_eq!(reason.as_deref(), Some("refresh_token_replay"));

    let active_replacements: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM refresh_session_tokens
         WHERE session_id = $1 AND consumed_at IS NULL AND revoked_at IS NULL",
    )
    .bind(&session_id)
    .fetch_one(&pool)
    .await
    .expect("read active process replacement token");
    assert_eq!(active_replacements, 1);

    fixture.cleanup().await;
    pool.close().await;
}
