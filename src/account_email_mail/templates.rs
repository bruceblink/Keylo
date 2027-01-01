//! Keylo account messages. Links are supplied by `account_email_mail::link`, which
//! binds them to the configured issuer. Never log the rendered bodies or URLs.

use chrono::{DateTime, Utc};
use url::Url;

use crate::mail::MailMessage;

struct Action {
    subject: &'static str,
    title: &'static str,
    introduction: &'static str,
    button: &'static str,
    guidance: &'static str,
}

const VERIFY: Action = Action {
    subject: "Verify your Keylo email address",
    title: "Verify your email address",
    introduction: "Confirm this address for your Keylo account using the one-time link below.",
    button: "Verify email address",
    guidance: "If you did not request this, ignore this message. Your address will not be changed by opening this email.",
};

const RESET: Action = Action {
    subject: "Reset your Keylo password",
    title: "Reset your password",
    introduction: "Use the one-time link below to choose a new password for your Keylo account.",
    button: "Choose a new password",
    guidance: "If you did not request a reset, ignore this message. Your password stays unchanged until you complete the reset.",
};

pub(crate) fn verification_message(
    recipient: String,
    action_url: &str,
    expires_at: i64,
) -> MailMessage {
    action_message(recipient, action_url, expires_at, &VERIFY)
}

pub(crate) fn password_reset_message(
    recipient: String,
    action_url: &str,
    expires_at: i64,
) -> MailMessage {
    action_message(recipient, action_url, expires_at, &RESET)
}

/// Invalid input produces an invalid message, which the delivery boundary rejects.
/// The issuer may use HTTP only in explicitly configured development environments.
fn action_message(
    recipient: String,
    action_url: &str,
    expires_at: i64,
    action: &Action,
) -> MailMessage {
    let Some(origin) = action_origin(action_url) else {
        return MailMessage::new(recipient, action.subject, "");
    };
    let Some(expiry) = DateTime::<Utc>::from_timestamp(expires_at, 0) else {
        return MailMessage::new(recipient, action.subject, "");
    };
    let expiry = expiry.format("%Y-%m-%d %H:%M:%S UTC").to_string();
    let text = format!(
        "Keylo account security\n\n{}\n\n{}\n\n{}\n\nThis link can be used once and expires at {}.\n\n{}\n\nService: {}",
        action.title, action.introduction, action_url, expiry, action.guidance, origin,
    );
    let content = format!(
        "<h1 style=\"margin:0 0 16px;font-size:28px;line-height:1.2;color:#18212b\">{}</h1>\
         <p style=\"margin:0 0 24px;font-size:16px;line-height:1.6;color:#34404c\">{}</p>\
         <table role=\"presentation\" cellspacing=\"0\" cellpadding=\"0\" border=\"0\" style=\"margin:0 0 24px\"><tr>\
         <td style=\"background:#202a35;border-radius:4px\"><a href=\"{}\" style=\"display:inline-block;padding:14px 22px;color:#ffffff;font-size:16px;font-weight:700;text-decoration:none\">{}</a></td>\
         </tr></table>\
         <p style=\"margin:0 0 14px;font-size:14px;line-height:1.5;color:#34404c\">This link can be used once and expires at <strong>{}</strong>.</p>\
         <p style=\"margin:0 0 6px;font-size:13px;line-height:1.5;color:#53616e\">If the button does not work, copy this address into your browser.</p>\
         <p style=\"margin:0 0 22px;font-size:13px;line-height:1.5;word-break:break-all;overflow-wrap:anywhere;color:#34404c\">{}</p>\
         <p style=\"margin:0;font-size:14px;line-height:1.5;color:#53616e\">{}</p>",
        escape(action.title), escape(action.introduction), escape(action_url), escape(action.button),
        escape(&expiry), escape(action_url), escape(action.guidance),
    );
    MailMessage::new(recipient, action.subject, text).with_html(card(&content, Some(&origin)))
}

fn action_origin(value: &str) -> Option<String> {
    if value
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return None;
    }
    let url = Url::parse(value).ok()?;
    if !matches!(url.scheme(), "https" | "http")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || !url
            .fragment()
            .and_then(|fragment| fragment.strip_prefix("token="))
            .is_some_and(|token| !token.is_empty())
    {
        return None;
    }
    Some(url.origin().ascii_serialization())
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// A table-based layout keeps the card readable in mail clients without remote assets.
fn card(content: &str, origin: Option<&str>) -> String {
    let footer = origin.map_or_else(
        || "Keylo account security".to_string(),
        |origin| format!("Keylo account security &nbsp;·&nbsp; {}", escape(origin)),
    );
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"></head>\
         <body style=\"margin:0;padding:0;background:#eeefed;font-family:Arial,Helvetica,sans-serif\">\
         <table role=\"presentation\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" border=\"0\" style=\"background:#eeefed\"><tr>\
         <td align=\"center\" style=\"padding:32px 12px\">\
         <table role=\"presentation\" width=\"600\" cellspacing=\"0\" cellpadding=\"0\" border=\"0\" style=\"width:100%;max-width:600px;background:#ffffff;border:1px solid #cdd2d4;border-top:5px solid #b73522\">\
         <tr><td style=\"padding:22px 26px 18px;border-bottom:1px solid #dce0e1\">\
         <span style=\"font-size:22px;font-weight:700;letter-spacing:1px;color:#18212b\">Keylo</span>\
         <span style=\"font-size:12px;color:#53616e;letter-spacing:1px\"> &nbsp; / &nbsp; ACCOUNT SECURITY</span>\
         </td></tr><tr><td style=\"padding:28px 26px 26px\">{content}</td></tr>\
         <tr><td style=\"padding:16px 26px;border-top:1px solid #dce0e1;font-size:12px;line-height:1.5;color:#53616e\">\
         {footer}</td></tr></table></td></tr></table></body></html>",
    )
}

pub(super) fn security_message(recipient: String, subject: &'static str) -> MailMessage {
    let guidance = "A change was made to your Keylo account. If you did not make this change, contact your administrator.";
    let text = format!("Keylo account security\n\n{subject}\n\n{guidance}");
    let content = format!(
        "<h1 style=\"margin:0 0 16px;font-size:28px;line-height:1.2;color:#18212b\">{}</h1>\
         <p style=\"margin:0;font-size:16px;line-height:1.6;color:#34404c\">{}</p>",
        escape(subject),
        escape(guidance),
    );
    MailMessage::new(recipient, subject, text).with_html(card(&content, None))
}

#[cfg(test)]
mod tests {
    use super::{password_reset_message, security_message, verification_message};
    use crate::mail::MailDeliveryError;

    #[test]
    fn action_messages_have_distinct_subjects_deadlines_and_plain_links() {
        let verify = "https://keylo.example/account/email-verification#token=synthetic";
        let reset = "https://keylo.example/account/password-reset#token=synthetic";
        for (message, link, subject) in [
            (
                verification_message("user@example.test".into(), verify, 0),
                verify,
                "Verify your Keylo email address",
            ),
            (
                password_reset_message("user@example.test".into(), reset, 0),
                reset,
                "Reset your Keylo password",
            ),
        ] {
            assert_eq!(message.subject, subject);
            assert!(message.text_body.lines().any(|line| line == link));
            assert!(message.text_body.contains("1970-01-01 00:00:00 UTC"));
            let html = message.html_body.as_deref().unwrap();
            assert!(html.contains(&format!("href=\"{link}\"")));
            assert!(html.contains("1970-01-01 00:00:00 UTC"));
            assert!(html.contains("https://keylo.example"));
            for forbidden in ["<script", "<img", "src=", "@import", "url("] {
                assert!(!html.contains(forbidden));
            }
        }
    }

    #[test]
    fn dynamic_links_and_notice_subjects_are_html_escaped() {
        let link = "https://keylo.example/account/email-verification#token=a&x=\"<svg>";
        let message = verification_message("user@example.test".into(), link, 0);
        let html = message.html_body.as_deref().unwrap();
        assert!(html.contains("#token=a&amp;x=&quot;&lt;svg&gt;"));
        assert!(!html.contains("<svg>"));
        assert!(message.text_body.lines().any(|line| line == link));
        let notice = security_message("user@example.test".into(), "<Changed & confirmed>");
        assert!(notice
            .html_body
            .unwrap()
            .contains("&lt;Changed &amp; confirmed&gt;"));
    }

    #[test]
    fn invalid_action_urls_and_deadlines_are_not_deliverable() {
        for link in [
            "javascript:alert(1)",
            "https://user@keylo.example/account/email-verification#token=x",
            "https://keylo.example/account/email-verification?token=x",
            "https://keylo.example/account/email-verification#token=",
            "https://keylo.example/account/email-verification#token=x\nother",
        ] {
            let message = verification_message("user@example.test".into(), link, 0);
            assert_eq!(message.validate(), Err(MailDeliveryError::InvalidMessage));
            assert!(message.html_body.is_none());
        }
        let message = password_reset_message(
            "user@example.test".into(),
            "https://keylo.example/account/password-reset#token=x",
            i64::MAX,
        );
        assert_eq!(message.validate(), Err(MailDeliveryError::InvalidMessage));
    }
}
