//! K31-02 的真实 PostgreSQL 邮箱事务验收。使用隔离数据库。
use chrono::Utc;
use keylo::db;
use uuid::Uuid;
#[path = "support/account_email_recovery.rs"]
mod support;
use support::*;

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17"]
async fn links_require_current_session_and_only_latest_link_can_change_address() {
    let pool = pool().await;
    let user = account(&pool).await;
    let (sid, version) = session(&pool, &user.id).await;
    let expiry = Utc::now().timestamp() + 300;
    let target = format!("first-{}@example.test", Uuid::new_v4().simple());
    let first =
        db::issue_account_email_request(&pool, &user.id, &target, &sid, version, expiry, 900)
            .await
            .unwrap();
    let db::AccountEmailRequestResult::Issued(first) = first else {
        panic!("issue failed")
    };
    let second = db::resend_account_email_request(
        &pool,
        &user.id,
        &first.request_id,
        &sid,
        version,
        expiry,
        900,
    )
    .await
    .unwrap();
    let db::AccountEmailRequestResult::Issued(second) = second else {
        panic!("resend failed")
    };
    assert_eq!(
        db::get_account_email(&pool, &user.id).await.unwrap().email,
        user.email
    );
    assert_eq!(
        db::consume_email_verification_token_with_session(
            &pool,
            &first.verification.token,
            Some(&sid),
        )
        .await
        .unwrap(),
        db::ConsumeEmailVerificationTokenResult::Invalid
    );
    assert_eq!(
        db::consume_email_verification_token_with_session(&pool, &second.verification.token, None,)
            .await
            .unwrap(),
        db::ConsumeEmailVerificationTokenResult::Invalid
    );
    let (a, b) = tokio::join!(
        db::consume_email_verification_token_with_session(
            &pool,
            &second.verification.token,
            Some(&sid)
        ),
        db::consume_email_verification_token_with_session(
            &pool,
            &second.verification.token,
            Some(&sid)
        ),
    );
    let results = [a.unwrap(), b.unwrap()];
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(
                r,
                db::ConsumeEmailVerificationTokenResult::AddressChanged { .. }
            ))
            .count(),
        1
    );
    let state = db::get_account_email(&pool, &user.id).await.unwrap();
    assert_eq!(state.email, target);
    assert!(state.recovery_verified);
    assert!(state.pending.is_none());
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17"]
async fn administrator_flags_and_legacy_links_cannot_enable_recovery() {
    let pool = pool().await;
    let user = account(&pool).await;
    db::mark_user_email_verified(&pool, &user.id, Some("test-admin"))
        .await
        .unwrap();
    assert!(db::issue_password_reset_token(&pool, &user.email, 900)
        .await
        .unwrap()
        .is_none());
    let (sid, version) = session(&pool, &user.id).await;
    let result = db::issue_account_email_request(
        &pool,
        &user.id,
        &user.email,
        &sid,
        version,
        Utc::now().timestamp() + 300,
        900,
    )
    .await
    .unwrap();
    let db::AccountEmailRequestResult::Issued(issued) = result else {
        panic!("issue failed")
    };
    assert!(matches!(
        db::consume_email_verification_token_with_session(
            &pool,
            &issued.verification.token,
            Some(&sid),
        )
        .await
        .unwrap(),
        db::ConsumeEmailVerificationTokenResult::Verified { .. }
    ));
    let reset = db::issue_password_reset_token(&pool, &user.email, 900)
        .await
        .unwrap()
        .unwrap();
    let result = db::consume_password_reset_token(&pool, &reset.token, "NewPassword#12345")
        .await
        .unwrap();
    assert!(matches!(
        result,
        db::ConsumePasswordResetTokenResult::Reset { .. }
    ));
    assert!(
        db::consume_password_reset_token(&pool, &reset.token, "NewPassword#12345")
            .await
            .is_ok_and(|r| r == db::ConsumePasswordResetTokenResult::Invalid)
    );
    let required: bool =
        sqlx::query_scalar("SELECT password_change_required FROM users WHERE id = $1")
            .bind(&user.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!required);
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17"]
async fn failed_delivery_expiry_and_other_accounts_cannot_confirm_or_cancel() {
    let pool = pool().await;
    let user = account(&pool).await;
    let other = account(&pool).await;
    let (sid, version) = session(&pool, &user.id).await;
    let (other_sid, other_version) = session(&pool, &other.id).await;
    let expires = Utc::now().timestamp() + 120;
    let target = format!("{}@example.test", Uuid::new_v4().simple());
    assert!(matches!(
        db::issue_account_email_request(
            &pool, &user.id, &target, &other_sid, version, expires, 900,
        )
        .await
        .unwrap(),
        db::AccountEmailRequestResult::Conflict
    ));
    assert!(matches!(
        db::issue_account_email_request(&pool, &user.id, &target, &sid, version + 1, expires, 900,)
            .await
            .unwrap(),
        db::AccountEmailRequestResult::Conflict
    ));
    let db::AccountEmailRequestResult::Issued(issued) =
        db::issue_account_email_request(&pool, &user.id, &target, &sid, version, expires, 900)
            .await
            .unwrap()
    else {
        panic!("issue failed")
    };
    assert!(
        !db::cancel_account_email_request(&pool, &other.id, &issued.request_id)
            .await
            .unwrap()
    );
    assert!(matches!(
        db::resend_account_email_request(
            &pool,
            &other.id,
            &issued.request_id,
            &other_sid,
            other_version,
            expires,
            900,
        )
        .await
        .unwrap(),
        db::AccountEmailRequestResult::Conflict
    ));
    assert!(
        db::revoke_email_verification_token(&pool, &issued.verification.id)
            .await
            .unwrap()
    );
    assert_eq!(
        db::consume_email_verification_token_with_session(
            &pool,
            &issued.verification.token,
            Some(&sid),
        )
        .await
        .unwrap(),
        db::ConsumeEmailVerificationTokenResult::Invalid
    );
    let db::AccountEmailRequestResult::Issued(resent) = db::resend_account_email_request(
        &pool,
        &user.id,
        &issued.request_id,
        &sid,
        version,
        expires,
        900,
    )
    .await
    .unwrap() else {
        panic!("resend failed")
    };
    let mut tx = pool.begin().await.unwrap();
    db::set_global_scope(&mut tx).await.unwrap();
    sqlx::query("UPDATE account_email_requests SET reauth_expires_at = clock_timestamp() - INTERVAL '1 second' WHERE id = $1")
        .bind(&issued.request_id).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        db::consume_email_verification_token_with_session(
            &pool,
            &resent.verification.token,
            Some(&sid),
        )
        .await
        .unwrap(),
        db::ConsumeEmailVerificationTokenResult::Invalid
    );
    assert_eq!(
        db::get_account_email(&pool, &user.id).await.unwrap().email,
        user.email
    );
    assert!(
        db::cancel_account_email_request(&pool, &user.id, &issued.request_id)
            .await
            .unwrap()
    );
}

#[test]
fn normalization_rejects_reserved_and_malformed_addresses() {
    assert_eq!(
        db::normalize_account_email(" User@Example.TEST ").as_deref(),
        Some("user@example.test")
    );
    for address in [
        "a@keylo.invalid",
        "a@sub.keylo.invalid",
        "a@example.test\n",
        "a@@example.test",
        "a..b@example.test",
    ] {
        assert!(db::normalize_account_email(address).is_none());
    }
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17"]
async fn disabling_an_account_revokes_links_without_removing_verified_email() {
    let pool = pool().await;
    let user = account(&pool).await;
    let verification = db::issue_email_verification_token(&pool, &user.id, 900)
        .await
        .unwrap()
        .unwrap();
    db::consume_email_verification_token(&pool, &verification.token)
        .await
        .unwrap();
    let (sid, version) = session(&pool, &user.id).await;
    let expires = Utc::now().timestamp() + 120;
    let target = format!("{}@example.test", Uuid::new_v4().simple());
    let db::AccountEmailRequestResult::Issued(pending) =
        db::issue_account_email_request(&pool, &user.id, &target, &sid, version, expires, 900)
            .await
            .unwrap()
    else {
        panic!("issue failed")
    };
    let reset = db::issue_password_reset_token(&pool, &user.email, 900)
        .await
        .unwrap()
        .unwrap();
    sqlx::query("UPDATE users SET active = FALSE WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(db::issue_password_reset_token(&pool, &user.email, 900)
        .await
        .unwrap()
        .is_none());
    assert!(matches!(
        db::issue_account_email_request(&pool, &user.id, &target, &sid, version, expires, 900,)
            .await
            .unwrap(),
        db::AccountEmailRequestResult::Conflict
    ));
    sqlx::query("UPDATE users SET active = TRUE WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        db::consume_email_verification_token_with_session(
            &pool,
            &pending.verification.token,
            Some(&sid),
        )
        .await
        .unwrap(),
        db::ConsumeEmailVerificationTokenResult::Invalid
    );
    assert_eq!(
        db::consume_password_reset_token(&pool, &reset.token, "NewPassword#12345")
            .await
            .unwrap(),
        db::ConsumePasswordResetTokenResult::Invalid
    );
    assert!(
        db::get_account_email(&pool, &user.id)
            .await
            .unwrap()
            .recovery_verified
    );
    let (new_sid, new_version) = session(&pool, &user.id).await;
    let db::AccountEmailRequestResult::Issued(new_request) = db::issue_account_email_request(
        &pool,
        &user.id,
        &target,
        &new_sid,
        new_version,
        expires,
        900,
    )
    .await
    .unwrap() else {
        panic!("new request failed")
    };
    assert!(matches!(
        db::consume_email_verification_token_with_session(
            &pool,
            &new_request.verification.token,
            Some(&new_sid),
        )
        .await
        .unwrap(),
        db::ConsumeEmailVerificationTokenResult::AddressChanged { .. }
    ));
    assert!(db::issue_password_reset_token(&pool, &target, 900)
        .await
        .unwrap()
        .is_some());
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17"]
async fn concurrent_claims_for_one_address_have_one_winner() {
    let pool = pool().await;
    let a = account(&pool).await;
    let b = account(&pool).await;
    let (sa, va) = session(&pool, &a.id).await;
    let (sb, vb) = session(&pool, &b.id).await;
    let target = format!("{}@example.test", Uuid::new_v4().simple());
    let expiry = Utc::now().timestamp() + 120;
    let db::AccountEmailRequestResult::Issued(ra) =
        db::issue_account_email_request(&pool, &a.id, &target, &sa, va, expiry, 900)
            .await
            .unwrap()
    else {
        panic!("first request failed")
    };
    let db::AccountEmailRequestResult::Issued(rb) =
        db::issue_account_email_request(&pool, &b.id, &target, &sb, vb, expiry, 900)
            .await
            .unwrap()
    else {
        panic!("second request failed")
    };
    let (first, second) = tokio::join!(
        db::consume_email_verification_token_with_session(&pool, &ra.verification.token, Some(&sa)),
        db::consume_email_verification_token_with_session(&pool, &rb.verification.token, Some(&sb)),
    );
    let results = [first.unwrap(), second.unwrap()];
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(
                r,
                db::ConsumeEmailVerificationTokenResult::AddressChanged { .. }
            ))
            .count(),
        1
    );
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, db::ConsumeEmailVerificationTokenResult::Invalid))
            .count(),
        1
    );
    let sa = db::get_account_email(&pool, &a.id).await.unwrap();
    let sb = db::get_account_email(&pool, &b.id).await.unwrap();
    assert!((sa.email == target) != (sb.email == target));
    assert!(sa.recovery_verified != sb.recovery_verified);
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17"]
async fn address_round_trip_and_admin_unverify_invalidate_recovery() {
    let pool = pool().await;
    let user = account(&pool).await;
    let verification = db::issue_email_verification_token(&pool, &user.id, 900)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        db::consume_email_verification_token(&pool, &verification.token)
            .await
            .unwrap(),
        db::ConsumeEmailVerificationTokenResult::Verified { .. }
    ));
    let reset = db::issue_password_reset_token(&pool, &user.email, 900)
        .await
        .unwrap()
        .unwrap();
    let changed = format!("{}@example.test", Uuid::new_v4().simple());
    db::update_user(
        &pool,
        &user.id,
        None,
        Some(&changed),
        None,
        None,
        Some("test-admin"),
    )
    .await
    .unwrap()
    .unwrap();
    sqlx::query("UPDATE users SET email = $2 WHERE id = $1")
        .bind(&user.id)
        .bind(&user.email)
        .execute(&pool)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    db::set_global_scope(&mut tx).await.unwrap();
    let revoked: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NOT NULL FROM password_reset_tokens WHERE id = $1",
    )
    .bind(&reset.id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(revoked);
    tx.commit().await.unwrap();
    db::mark_user_email_verified(&pool, &user.id, Some("test-admin"))
        .await
        .unwrap();
    assert!(
        !db::get_account_email(&pool, &user.id)
            .await
            .unwrap()
            .recovery_verified
    );
    assert_eq!(
        db::consume_password_reset_token(&pool, &reset.token, "NewPassword#12345")
            .await
            .unwrap(),
        db::ConsumePasswordResetTokenResult::Invalid
    );
    assert!(db::issue_password_reset_token(&pool, &user.email, 900)
        .await
        .unwrap()
        .is_none());
    sqlx::query("UPDATE users SET email_verified = FALSE WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .unwrap();
    let verification = db::issue_email_verification_token(&pool, &user.id, 900)
        .await
        .unwrap()
        .unwrap();
    db::consume_email_verification_token(&pool, &verification.token)
        .await
        .unwrap();
    sqlx::query("UPDATE users SET email_verified = FALSE WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .unwrap();
    db::mark_user_email_verified(&pool, &user.id, Some("test-admin"))
        .await
        .unwrap();
    assert!(
        !db::get_account_email(&pool, &user.id)
            .await
            .unwrap()
            .recovery_verified
    );
}
