//! PostgreSQL policy, session storage, and concurrent lock regressions.

use super::*;

#[tokio::test]
async fn policy_and_session_storage_failures_do_not_clear_login_failures() {
    let context = TestContext::new(3, 30, 100, 1_000).await;
    let restricted = context.user("password-change", Some(USER_PASSWORD)).await;
    assert_api_wrong_credentials(
        context
            .api_login(&restricted.username, WRONG_PASSWORD)
            .await,
    );
    let previous_failures = context
        .login_failures(&restricted.username)
        .await
        .expect("The failed login must persist before the policy rejection");
    sqlx::query("UPDATE users SET password_change_required = TRUE WHERE id = $1")
        .bind(&restricted.id)
        .execute(&context.pool)
        .await
        .expect("Synthetic user must require a password change");
    let denied = context
        .oidc_login(&restricted.username, USER_PASSWORD)
        .await;
    assert_eq!(denied.status_code(), StatusCode::FORBIDDEN);
    assert_eq!(denied.json::<Value>()["error"], "password_change_required");
    assert!(denied.maybe_header("set-cookie").is_none());
    assert_eq!(
        context.login_failures(&restricted.username).await,
        Some(previous_failures)
    );

    let user = context.user("session-storage", Some(USER_PASSWORD)).await;
    assert_api_wrong_credentials(context.api_login(&user.username, WRONG_PASSWORD).await);
    let previous_failures = context
        .login_failures(&user.username)
        .await
        .expect("The failed login must persist before the storage failure");
    // Only this generated user's session insert is rejected; other fixtures
    // sharing the test database remain valid.
    // DDL identifiers and CHECK definitions cannot use bind parameters.
    // Validate the generated suffix and render the user ID as a canonical UUID.
    assert_eq!(context.suffix.len(), 32);
    assert!(context.suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let user_id = uuid::Uuid::parse_str(&user.id).expect("Synthetic user ID must be a UUID");
    let constraint = format!("oidc_session_failure_{}", context.suffix);
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "ALTER TABLE oidc_browser_sessions ADD CONSTRAINT {constraint} CHECK (user_id <> '{user_id}')"
    )))
    .execute(&context.pool)
    .await
    .expect("Synthetic session storage failure must be installed");
    let failed = context.oidc_login(&user.username, USER_PASSWORD).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "ALTER TABLE oidc_browser_sessions DROP CONSTRAINT {constraint}"
    )))
    .execute(&context.pool)
    .await
    .expect("Synthetic session storage failure must be removed");
    assert_eq!(failed.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(failed.maybe_header("set-cookie").is_none());
    assert_eq!(
        context.login_failures(&user.username).await,
        Some(previous_failures)
    );

    let success = context.oidc_login(&user.username, USER_PASSWORD).await;
    assert_eq!(success.status_code(), StatusCode::OK);
    assert!(success.maybe_header("set-cookie").is_some());
    assert_eq!(context.login_failures(&user.username).await, None);
}

#[tokio::test]
async fn lock_created_while_oidc_session_insert_waits_denies_cookie() {
    let context = TestContext::new(1, 300, 100, 1_000).await;
    let user = context.user("concurrent-lock", Some(USER_PASSWORD)).await;
    let mut gate = context
        .pool
        .begin()
        .await
        .expect("Begin isolated session insert gate");
    let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await
        .expect("Read gate backend PID");
    // SHARE permits reads but blocks the session INSERT's ROW EXCLUSIVE
    // table lock. Observe the real blocked INSERT rather than relying on a
    // sleep or a guessed bcrypt execution duration.
    sqlx::query("LOCK TABLE oidc_browser_sessions IN SHARE MODE")
        .execute(&mut *gate)
        .await
        .expect("Install session insert gate");

    let (response, ()) = timeout(Duration::from_secs(30), async {
        tokio::join!(context.oidc_login(&user.username, USER_PASSWORD), async {
            timeout(Duration::from_secs(15), async {
                loop {
                    let waiting: bool = sqlx::query_scalar(
                        "SELECT EXISTS (SELECT 1 FROM pg_locks
                             WHERE relation = 'oidc_browser_sessions'::regclass
                               AND mode = 'RowExclusiveLock' AND NOT granted
                               AND $1 = ANY(pg_blocking_pids(pid)))",
                    )
                    .bind(blocker)
                    .fetch_one(&context.pool)
                    .await
                    .expect("Observe blocked session insertion");
                    if waiting {
                        break;
                    }
                    sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("OIDC login must reach the session insertion boundary");
            context
                .state
                .record_login_failure(&user.username, 1, 300)
                .await
                .expect("Concurrent failure must establish a lock");
            gate.rollback()
                .await
                .expect("Release the session insert gate");
        },)
    })
    .await
    .expect("OIDC login and concurrent lock fixture must complete");
    assert_json_rate_limited(response);
    assert_eq!(
        context.state.is_login_locked(&user.username).await,
        Ok(true)
    );
    let (total, active): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COUNT(*) FILTER (WHERE revoked_at IS NULL)
         FROM oidc_browser_sessions WHERE user_id = $1",
    )
    .bind(&user.id)
    .fetch_one(&context.pool)
    .await
    .expect("Inspect only the synthetic user's unissued session");
    assert_eq!((total, active), (1, 0));
}
