// 本人邮箱测试配置与异步邮件等待。

fn email_test_config() -> Config {
    Config {
        account_email_enabled: true,
        mail_provider: "smtp".into(),
        smtp_host: Some("smtp.example.test".into()),
        smtp_from: Some("Keylo <no-reply@example.test>".into()),
        oidc_public_issuer: Some("http://127.0.0.1:2345".into()),
        allow_insecure_internal_http: true,
        ..test_config()
    }
}

async fn verify_recovery_email(pool: &sqlx::PgPool, user_id: &str) {
    let issued = db::issue_email_verification_token(pool, user_id, 900)
        .await
        .unwrap()
        .expect("email verification must be issued");
    let result = db::consume_email_verification_token(pool, &issued.token)
        .await
        .unwrap();
    assert!(matches!(
        result,
        db::ConsumeEmailVerificationTokenResult::Verified { .. }
    ));
}

async fn wait_for_revoked_reset(pool: &sqlx::PgPool, user_id: &str) -> i64 {
    for _ in 0..100 {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM password_reset_tokens WHERE user_id = $1 AND revoked_at IS NOT NULL"
        ).bind(user_id).fetch_one(pool).await.unwrap();
        if count > 0 {
            return count;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    0
}

async fn wait_for_reset_message(provider: &RecordingMailProvider) -> MailMessage {
    for _ in 0..100 {
        if let Some(message) = provider
            .deliveries()
            .into_iter()
            .find(|message| message.subject == "Reset your Keylo password")
        {
            return message;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("Password reset message was not delivered");
}
