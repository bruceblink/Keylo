//! Send invitation credentials only through the configured mail provider.

use crate::{mail::MailMessage, state::AppState};

fn message(recipient: &str, organization: &str, credential: &str) -> MailMessage {
    MailMessage::new(
        recipient,
        "Keylo 组织邀请 / Organization invitation",
        format!(
            concat!(
                "您收到 Keylo 组织 {} 的邀请。请在 Keylo Console 登录页点击“接受邀请”，",
                "输入以下一次性凭据并创建账号。凭据 24 小时内有效，请勿转发。\n\n",
                "You have been invited to Keylo organization {}. On the Keylo Console sign-in page, ",
                "select “Accept invitation” and enter this one-time credential to create an account. ",
                "It expires in 24 hours. Do not share it.\n\n邀请凭据 / Invitation credential: {}\n"
            ),
            organization,
            organization,
            credential
        ),
    )
}

/// The provider receives the only copy of the credential outside this request.
pub(super) async fn deliver(
    state: &AppState,
    recipient: &str,
    organization: &str,
    credential: &str,
) -> &'static str {
    match state
        .deliver_mail(message(recipient, organization, credential))
        .await
    {
        Ok(()) => "sent",
        Err(_) => "failed",
    }
}

#[cfg(test)]
#[path = "invitation_delivery_tests.rs"]
mod tests;
