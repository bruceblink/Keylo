//! Bounded account mail delivery. Tokens and addresses never enter logs.

use crate::mail::{MailDeliveryError, MailMessage};
use crate::state::AppState;
use std::time::Duration;

pub(crate) fn link(state: &AppState, path: &str, token: &str) -> String {
    format!(
        "{}{}#token={}",
        state.config.oidc_issuer().trim_end_matches('/'),
        path,
        urlencoding::encode(token)
    )
}

pub(crate) async fn deliver(
    state: &AppState,
    message: MailMessage,
) -> Result<(), MailDeliveryError> {
    let timeout = Duration::from_secs(state.config.smtp_timeout_seconds.clamp(1, 60) as u64);
    tokio::time::timeout(timeout, state.deliver_mail(message))
        .await
        .unwrap_or(Err(MailDeliveryError::Timeout))
}

/// Security notices follow a committed change. Delivery failure is reported
/// without undoing the change or exposing its recipient.
pub(crate) fn notify(state: &AppState, recipients: Vec<String>, subject: &'static str) {
    let Ok(permit) = state.account_mail_slots.clone().try_acquire_owned() else {
        tracing::warn!("Account security notification capacity exhausted");
        return;
    };
    let state = state.clone();
    tokio::spawn(async move {
        let _permit = permit;
        for recipient in recipients {
            let message = MailMessage::new(
                recipient,
                subject,
                "A change was made to your Keylo account. If you did not make this change, contact your administrator.",
            );
            if let Err(error) = deliver(&state, message).await {
                tracing::warn!(
                    reason = error.code(),
                    "Account security notification failed"
                );
            }
        }
    });
}
