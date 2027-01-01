use super::*;

fn smtp_config() -> Config {
    Config {
        mail_provider: "smtp".to_string(),
        smtp_host: Some("smtp.example.test".to_string()),
        smtp_from: Some("Keylo <no-reply@example.test>".to_string()),
        smtp_tls_mode: "starttls".to_string(),
        smtp_timeout_seconds: 3,
        ..Default::default()
    }
}

fn message() -> MailMessage {
    MailMessage::new("person@example.test", "Reset password", "one-time-token")
}

#[test]
fn html_alternative_is_redacted_and_requires_nonempty_text() {
    let mail = message().with_html("<a href=\"https://example.test/#private-token\">Continue</a>");
    let debug = format!("{mail:?}");
    assert!(!debug.contains("private-token"));
    assert!(!debug.contains("one-time-token"));
    assert!(!debug.contains("person@example.test"));
    assert_eq!(mail.validate(), Ok(()));
    assert_eq!(
        message().with_html("  ").validate(),
        Err(MailDeliveryError::InvalidMessage)
    );
    assert_eq!(
        MailMessage::new("person@example.test", "subject", "")
            .with_html("<p>body</p>")
            .validate(),
        Err(MailDeliveryError::InvalidMessage)
    );
}

#[test]
fn smtp_formats_html_as_multipart_alternative_and_preserves_plain_mail() {
    let provider = SmtpMailProvider::from_config(&smtp_config()).unwrap();
    let plain = String::from_utf8(provider.build_message(message()).unwrap().formatted()).unwrap();
    assert!(plain.contains("text/plain"));
    assert!(!plain.contains("multipart/alternative"));
    let mail = message().with_html("<p>HTML alternative</p>");
    let multipart = String::from_utf8(provider.build_message(mail).unwrap().formatted()).unwrap();
    assert!(multipart.contains("multipart/alternative"));
    let text = multipart.find("text/plain").unwrap();
    let html = multipart.find("text/html").unwrap();
    assert!(text < html);
    assert!(multipart.contains("one-time-token"));
    assert!(multipart.contains("<p>HTML alternative</p>"));
}

#[tokio::test]
async fn disabled_provider_returns_stable_configuration_error() {
    let error = DisabledMailProvider.send(message()).await.unwrap_err();

    assert_eq!(error, MailDeliveryError::NotConfigured);
    assert_eq!(error.to_string(), "Mail provider is not configured");
}

#[tokio::test]
async fn in_memory_provider_captures_successful_message_without_debug_secrets() {
    let provider = InMemoryMailProvider::new();
    provider.send(message()).await.unwrap();

    let deliveries = provider.deliveries();
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].recipient, "person@example.test");
    assert!(!format!("{:?}", deliveries[0]).contains("one-time-token"));
}

#[tokio::test]
async fn in_memory_provider_returns_configured_failure_without_capturing_message() {
    let provider = InMemoryMailProvider::new();
    provider.set_failure(Some(MailDeliveryError::Timeout));

    let error = provider.send(message()).await.unwrap_err();

    assert_eq!(error, MailDeliveryError::Timeout);
    assert!(provider.deliveries().is_empty());
}

#[tokio::test]
async fn providers_reject_incomplete_messages() {
    let invalid = MailMessage::new("", "subject", "body");

    assert_eq!(
        DisabledMailProvider
            .send(invalid.clone())
            .await
            .unwrap_err(),
        MailDeliveryError::InvalidMessage
    );
    assert_eq!(
        InMemoryMailProvider::new().send(invalid).await.unwrap_err(),
        MailDeliveryError::InvalidMessage
    );
}

#[test]
fn smtp_provider_requires_valid_sender_and_explicit_tls_mode() {
    let provider = SmtpMailProvider::from_config(&smtp_config());
    assert!(provider.is_ok());

    let mut invalid_sender = smtp_config();
    invalid_sender.smtp_from = Some("not an address".to_string());
    assert!(SmtpMailProvider::from_config(&invalid_sender).is_err());

    let mut invalid_tls = smtp_config();
    invalid_tls.smtp_tls_mode = "opportunistic".to_string();
    assert!(SmtpMailProvider::from_config(&invalid_tls).is_err());

    let mut invalid_credentials = smtp_config();
    invalid_credentials.smtp_username = Some("keylo".to_string());
    assert!(SmtpMailProvider::from_config(&invalid_credentials).is_err());

    let mut invalid_timeout = smtp_config();
    invalid_timeout.smtp_timeout_seconds = 0;
    assert!(SmtpMailProvider::from_config(&invalid_timeout).is_err());
}

#[test]
fn smtp_configuration_errors_have_stable_actions() {
    let (category, action) = MailProviderConfigError::InvalidTransport.classification();
    assert_eq!(category, "invalid_transport");
    assert!(action.contains("SMTP_HOST"));
    assert_eq!(
        MailProviderConfigError::PlainProduction.to_string(),
        "Plain SMTP is disabled in production"
    );
}

#[tokio::test]
async fn smtp_provider_rejects_invalid_recipient_before_network_io() {
    let provider = SmtpMailProvider::from_config(&smtp_config()).unwrap();
    let error = provider
        .send(MailMessage::new("invalid", "subject", "body"))
        .await
        .unwrap_err();

    assert_eq!(error, MailDeliveryError::InvalidMessage);
}
