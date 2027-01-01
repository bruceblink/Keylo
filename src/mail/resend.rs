//! Resend HTTPS delivery for text-only account messages.

use super::{
    MailDeliveryError, MailDeliveryFuture, MailMessage, MailProvider, MailProviderConfigError,
};
use crate::config::Config;
use lettre::message::Mailbox;
use reqwest::header::{HeaderValue, AUTHORIZATION};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use std::time::Duration;

const MAX_RESPONSE_BYTES: usize = 4096;
pub(super) const SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// The destination is fixed at startup from validated configuration. Redirects
/// are disabled so credentials and messages cannot be forwarded elsewhere.
pub struct ResendMailProvider {
    client: Client,
    endpoint: reqwest::Url,
    authorization: HeaderValue,
    sender: String,
}

#[derive(Serialize)]
struct EmailRequest<'a> {
    from: &'a str,
    to: [&'a str; 1],
    subject: &'a str,
    text: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    html: Option<&'a str>,
}

#[derive(Deserialize)]
struct EmailResponse {
    id: String,
}

fn transport_error(error: reqwest::Error) -> MailDeliveryError {
    if error.is_timeout() {
        MailDeliveryError::Timeout
    } else {
        MailDeliveryError::TemporarilyUnavailable
    }
}

/// Accept only the documented success response. Bound the actual streamed
/// body even when Content-Length is absent or inaccurate. Never expose it.
async fn validate_response(mut response: reqwest::Response) -> Result<(), MailDeliveryError> {
    match response.status() {
        StatusCode::OK => {}
        StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS => {
            return Err(MailDeliveryError::TemporarilyUnavailable);
        }
        status if status.is_server_error() || status.is_success() => {
            return Err(MailDeliveryError::TemporarilyUnavailable);
        }
        _ => return Err(MailDeliveryError::Rejected),
    }
    if response
        .content_length()
        .is_some_and(|n| n > MAX_RESPONSE_BYTES as u64)
    {
        return Err(MailDeliveryError::TemporarilyUnavailable);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(transport_error)? {
        if chunk.len() > MAX_RESPONSE_BYTES - body.len() {
            return Err(MailDeliveryError::TemporarilyUnavailable);
        }
        body.extend_from_slice(&chunk);
    }
    let valid_id = serde_json::from_slice::<EmailResponse>(&body)
        .ok()
        .is_some_and(|result| uuid::Uuid::parse_str(&result.id).is_ok());
    if valid_id {
        Ok(())
    } else {
        Err(MailDeliveryError::TemporarilyUnavailable)
    }
}

fn client_builder() -> reqwest::ClientBuilder {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(Duration::from_secs(5))
        .timeout(SEND_TIMEOUT)
}

impl ResendMailProvider {
    /// Validate configuration once. The credential is kept in a sensitive
    /// header and never included in error values or diagnostic output.
    pub fn from_config(config: &Config) -> Result<Self, MailProviderConfigError> {
        let key = config
            .resend_api_key
            .as_deref()
            .filter(|key| !key.trim().is_empty())
            .ok_or(MailProviderConfigError::MissingResendKey)?;
        if !key.is_ascii() || !key.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(MailProviderConfigError::InvalidResendKey);
        }
        let mut authorization = HeaderValue::from_str(&format!("Bearer {key}"))
            .map_err(|_| MailProviderConfigError::InvalidResendKey)?;
        authorization.set_sensitive(true);
        let sender = config
            .resend_from
            .as_deref()
            .filter(|sender| !sender.trim().is_empty())
            .ok_or(MailProviderConfigError::MissingResendSender)?;
        if sender.chars().any(char::is_control) {
            return Err(MailProviderConfigError::InvalidResendSender);
        }
        let sender = sender
            .parse::<Mailbox>()
            .map_err(|_| MailProviderConfigError::InvalidResendSender)?
            .to_string();
        let endpoint = config
            .resend_api_endpoint()
            .ok_or(MailProviderConfigError::InvalidResendTransport)?;
        let client = client_builder()
            .https_only(endpoint.scheme() == "https")
            .build()
            .map_err(|_| MailProviderConfigError::InvalidResendTransport)?;
        Ok(Self {
            client,
            endpoint,
            authorization,
            sender,
        })
    }

    /// Send once and discard the bounded success body after validation. Provider
    /// diagnostics are never exposed. Callers own token revocation and retry
    /// decisions after any failure or cancellation.
    async fn deliver(&self, message: MailMessage) -> Result<(), MailDeliveryError> {
        message.validate()?;
        let recipient = message
            .recipient
            .parse::<Mailbox>()
            .map_err(|_| MailDeliveryError::InvalidMessage)?
            .to_string();
        let payload = EmailRequest {
            from: &self.sender,
            to: [&recipient],
            subject: &message.subject,
            text: &message.text_body,
            html: message.html_body.as_deref(),
        };
        let response = self
            .client
            .post(self.endpoint.clone())
            .header(AUTHORIZATION, self.authorization.clone())
            .json(&payload)
            .send()
            .await
            .map_err(transport_error)?;
        validate_response(response).await
    }
}

impl MailProvider for ResendMailProvider {
    fn send<'a>(&'a self, message: MailMessage) -> MailDeliveryFuture<'a> {
        Box::pin(self.deliver(message))
    }
}

#[cfg(test)]
#[path = "resend_tests.rs"]
mod tests;
