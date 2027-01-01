//! K31-02 的真实 PostgreSQL 密码恢复事务验收。使用隔离数据库。
use chrono::Utc;
use keylo::db;
use sqlx::PgPool;
use uuid::Uuid;
#[path = "support/account_email_recovery.rs"]
mod support;
use support::*;

async fn seed_factor(pool: &PgPool, user_id: &str) -> String {
    let seed = keylo::models::generate_totp_seed();
    let key = Uuid::new_v4().simple().to_string();
    let encrypted = keylo::models::encrypt_totp_seed(&seed, key.as_bytes()).unwrap();
    let codes = db::mfa::prepare_recovery_set().await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    db::set_global_scope(&mut tx).await.unwrap();
    sqlx::query("INSERT INTO mfa_totp_credentials (user_id, encrypted_seed, enabled_at) VALUES ($1, $2, NOW())")
        .bind(user_id).bind(&encrypted).execute(&mut *tx).await.unwrap();
    db::mfa::replace_recovery_set(&mut tx, user_id, &codes)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    encrypted
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17"]
async fn reset_has_one_winner_preserves_factors_and_revokes_all_old_sessions() {
    let pool = pool().await;
    let user = account(&pool).await;
    let encrypted = seed_factor(&pool, &user.id).await;
    let verification = db::issue_email_verification_token(&pool, &user.id, 900)
        .await
        .unwrap()
        .unwrap();
    db::consume_email_verification_token(&pool, &verification.token)
        .await
        .unwrap();
    let (sid, version) = session(&pool, &user.id).await;
    let principal = db::get_principal_by_ref(&pool, "user", &user.id)
        .await
        .unwrap()
        .unwrap();
    let refresh_id = Uuid::new_v4().to_string();
    let refresh_token = Uuid::new_v4().to_string();
    db::create_refresh_session(
        &pool,
        db::CreateRefreshSessionParams {
            session_id: &refresh_id,
            principal_id: &principal.id,
            client_id: "admin-backend",
            organization_id: None,
            refresh_token_id: &Uuid::new_v4().to_string(),
            refresh_token: &refresh_token,
            access_jti: &Uuid::new_v4().to_string(),
            login_ip: None,
            user_agent: None,
            expires_at: Utc::now().timestamp() + 3600,
        },
    )
    .await
    .unwrap();
    let cookie = Uuid::new_v4().to_string();
    db::create_browser_session(
        &pool,
        &cookie,
        &keylo::models::OidcBrowserSession {
            user_id: user.id.clone(),
            expires_at: Utc::now().timestamp() + 3600,
        },
    )
    .await
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    db::set_global_scope(&mut tx).await.unwrap();
    sqlx::query(
        "INSERT INTO oidc_clients (id, client_id, name, client_type, redirect_uris)
        VALUES ($1, $1, 'Synthetic', 'public', ARRAY['https://example.test/callback'])",
    )
    .bind(&refresh_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("INSERT INTO oidc_authorization_codes
        (id, code_hash, client_id, user_id, redirect_uri, scopes, code_challenge, code_challenge_method, expires_at)
        VALUES ($1, $1, $2, $3, 'https://example.test/callback', ARRAY['openid'], 'synthetic', 'S256', NOW() + INTERVAL '1 hour')")
        .bind(&refresh_id).bind(&refresh_id).bind(&user.id).execute(&mut *tx).await.unwrap();
    sqlx::query(
        "INSERT INTO mfa_recent_verifications (user_id, token_jti, expires_at)
        VALUES ($1, $2, NOW() + INTERVAL '1 hour')",
    )
    .bind(&user.id)
    .bind(&refresh_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO console_totp_rebindings
        (user_id, enrollment_hash, browser_hash, credential_version, encrypted_seed, expires_at)
        VALUES ($1, $2, $2, $3, $4, NOW() + INTERVAL '1 hour')",
    )
    .bind(&user.id)
    .bind(format!("{:064x}", Uuid::new_v4().as_u128()))
    .bind(version)
    .bind(&encrypted)
    .execute(&mut *tx)
    .await
    .unwrap();
    let hashes: Vec<String> = sqlx::query_scalar(
        "SELECT code_hash FROM mfa_recovery_codes WHERE user_id = $1 ORDER BY id",
    )
    .bind(&user.id)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let reset = db::issue_password_reset_token(&pool, &user.email, 900)
        .await
        .unwrap()
        .unwrap();
    let (a, b) = tokio::join!(
        db::consume_password_reset_token(&pool, &reset.token, "NewPassword#12345"),
        db::consume_password_reset_token(&pool, &reset.token, "NewPassword#12345"),
    );
    let outcomes = [a.unwrap(), b.unwrap()];
    assert_eq!(
        outcomes
            .iter()
            .filter(|r| matches!(r, db::ConsumePasswordResetTokenResult::Reset { .. }))
            .count(),
        1
    );
    let mut tx = pool.begin().await.unwrap();
    db::set_global_scope(&mut tx).await.unwrap();
    let stored: String = sqlx::query_scalar("SELECT encrypted_seed FROM mfa_totp_credentials WHERE user_id = $1 AND enabled_at IS NOT NULL")
        .bind(&user.id).fetch_one(&mut *tx).await.unwrap();
    assert!(stored == encrypted, "TOTP must remain unchanged");
    let after: Vec<String> = sqlx::query_scalar("SELECT code_hash FROM mfa_recovery_codes WHERE user_id = $1 AND used_at IS NULL ORDER BY id")
        .bind(&user.id).fetch_all(&mut *tx).await.unwrap();
    assert!(
        after == hashes && !after.is_empty(),
        "offline codes must remain unchanged"
    );
    let revoked: (bool, bool, bool, bool, bool, bool, bool) = sqlx::query_as(
        "SELECT (SELECT revoked_at IS NOT NULL FROM refresh_sessions WHERE id = $1),
          (SELECT revoked_at IS NOT NULL FROM oidc_browser_sessions WHERE user_id = $2 LIMIT 1),
          NOT EXISTS(SELECT 1 FROM console_browser_sessions WHERE id = $3),
          NOT EXISTS(SELECT 1 FROM oidc_authorization_codes WHERE id = $1),
          NOT EXISTS(SELECT 1 FROM mfa_recent_verifications WHERE user_id = $2),
          NOT EXISTS(SELECT 1 FROM console_totp_rebindings WHERE user_id = $2),
          (SELECT credential_version > $4 AND NOT password_change_required FROM users WHERE id = $2)",
    ).bind(&refresh_id).bind(&user.id).bind(&sid).bind(version).fetch_one(&mut *tx).await.unwrap();
    assert_eq!(revoked, (true, true, true, true, true, true, true));
    tx.commit().await.unwrap();
    assert!(
        db::validate_user_credentials(&pool, &user.username, "NewPassword#12345")
            .await
            .unwrap()
            .is_some()
    );
}
