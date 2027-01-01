//! K3 password reset and email verification Tenant context regression.
//!
//! The test uses one synthetic user with an active membership in the default
//! Tenant. It verifies that token transitions use the same transaction-local
//! scope, that public audit rows keep their documented NULL scope, and that
//! the pooled connection has no scope after commit.

use chrono::Utc;
use keylo::db::{
    consume_email_verification_token, consume_password_reset_token, create_browser_session,
    create_user, get_principal_by_ref, init_db_pool, issue_email_verification_token,
    issue_password_reset_token, revoke_email_verification_token, revoke_password_reset_token,
    run_migrations, upsert_organization_membership, ConsumeEmailVerificationTokenResult,
    ConsumePasswordResetTokenResult,
};
use keylo::models::OidcBrowserSession;
use sqlx::PgPool;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect to PostgreSQL acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn legacy_security_tokens_use_verified_tenant_scope_and_clear_pool_context() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let username = format!("k3-legacy-security-{suffix}");
    let email = format!("{username}@example.test");
    let user = create_user(&pool, &username, &email, Some("InitialPassword#42"))
        .await
        .expect("create synthetic security user");
    let principal = get_principal_by_ref(&pool, "user", &user.id)
        .await
        .expect("read synthetic security principal")
        .expect("synthetic security principal must exist");
    sqlx::query("UPDATE users SET user_class = 'internal_employee' WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .expect("classify synthetic security user for org-internal membership");
    upsert_organization_membership(&pool, "org-internal", &principal.id, "active", None, None)
        .await
        .expect("create active default Tenant membership");

    let verification = issue_email_verification_token(&pool, &user.id, 900)
        .await
        .expect("issue email verification token")
        .expect("active unverified user must receive a token");
    assert_eq!(
        consume_email_verification_token(&pool, &verification.token)
            .await
            .expect("consume email verification token"),
        ConsumeEmailVerificationTokenResult::Verified {
            user_id: user.id.clone()
        }
    );
    let verification_audit_tenant: Option<String> = sqlx::query_scalar(
        "SELECT tenant_id FROM audit_logs
         WHERE event_type = 'user.email_verified' AND detail LIKE $1
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(format!("%user_id={}%", user.id))
    .fetch_one(&pool)
    .await
    .expect("email verification audit must be recorded");
    // The public verification endpoint has no authenticated actor, so its
    // audit row remains platform-scoped (NULL) under the migration contract.
    assert!(verification_audit_tenant.is_none());

    sqlx::query("UPDATE users SET email_verified = FALSE WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .expect("reset email verification state for revoke coverage");
    let pending_verification = issue_email_verification_token(&pool, &user.id, 900)
        .await
        .expect("issue second email verification token")
        .expect("unverified user must receive a second token");
    assert!(
        revoke_email_verification_token(&pool, &pending_verification.id)
            .await
            .expect("revoke undelivered email verification token")
    );
    let verification_revoked: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NOT NULL FROM email_verification_tokens WHERE id = $1",
    )
    .bind(&pending_verification.id)
    .fetch_one(&pool)
    .await
    .expect("read revoked email verification token");
    assert!(verification_revoked);
    let verification = issue_email_verification_token(&pool, &user.id, 900)
        .await
        .expect("issue fresh verification")
        .expect("active unverified user");
    assert!(matches!(
        consume_email_verification_token(&pool, &verification.token)
            .await
            .unwrap(),
        ConsumeEmailVerificationTokenResult::Verified { .. }
    ));
    let browser_cookie = format!("k3-legacy-security-browser-{suffix}");
    create_browser_session(
        &pool,
        &browser_cookie,
        &OidcBrowserSession {
            user_id: user.id.clone(),
            expires_at: Utc::now().timestamp() + 3_600,
        },
    )
    .await
    .expect("create tenant browser session for reset revocation");
    let reset = issue_password_reset_token(&pool, &email, 900)
        .await
        .expect("issue password reset token")
        .expect("verified local user must receive a reset token");
    assert_eq!(
        consume_password_reset_token(&pool, &reset.token, "ResetPassword#42")
            .await
            .expect("consume password reset token"),
        ConsumePasswordResetTokenResult::Reset {
            user_id: user.id.clone(),
            email: email.clone(),
            revoked_refresh_sessions: 0,
            revoked_browser_sessions: 1,
        }
    );
    let browser_revoked: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NOT NULL FROM oidc_browser_sessions
         WHERE session_hash = $1",
    )
    .bind(keylo::models::browser_session_hash(&browser_cookie))
    .fetch_one(&pool)
    .await
    .expect("password reset must revoke the tenant browser session");
    assert!(browser_revoked);
    let reset_audit_tenant: Option<String> = sqlx::query_scalar(
        "SELECT tenant_id FROM audit_logs
         WHERE event_type = 'user.password_reset' AND detail LIKE $1
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(format!("%user_id={}%", user.id))
    .fetch_one(&pool)
    .await
    .expect("password reset audit must be recorded");
    // Public recovery has no authenticated actor. The audit migration keeps
    // such records platform-scoped (NULL) by design, while session revocation
    // above proves the transaction used the user's verified Tenant context.
    assert!(reset_audit_tenant.is_none());

    let pending_reset = issue_password_reset_token(&pool, &email, 900)
        .await
        .expect("issue second password reset token")
        .expect("verified local user must receive a second reset token");
    assert!(revoke_password_reset_token(&pool, &pending_reset.id)
        .await
        .expect("revoke undelivered password reset token"));
    let reset_revoked: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NOT NULL FROM password_reset_tokens WHERE id = $1",
    )
    .bind(&pending_reset.id)
    .fetch_one(&pool)
    .await
    .expect("read revoked password reset token");
    assert!(reset_revoked);

    let leaked_scope: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting('keylo.scope', true), '')")
            .fetch_one(&pool)
            .await
            .expect("read pooled connection scope");
    assert!(
        leaked_scope.is_none(),
        "SET LOCAL scope must not survive transaction commit"
    );

    sqlx::query("DELETE FROM audit_logs WHERE detail LIKE $1")
        .bind(format!("%user_id={}%", user.id))
        .execute(&pool)
        .await
        .expect("clean synthetic security audit rows");
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .expect("clean synthetic security user");
    pool.close().await;
}
