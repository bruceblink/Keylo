//! Pluggable mail delivery boundary used by account self-service flows.
//!
//! Authentication code should construct a [`MailMessage`] and depend only on
//! [`MailProvider`]. Concrete SMTP or external-service adapters belong outside
//! the authentication decision path and must map provider-specific failures to
//! [`MailDeliveryError`] without retaining raw credentials or message content.

use crate::config::Config;
use lettre::message::{header::ContentType, Mailbox, MultiPart, SinglePart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
#[cfg(test)]
use std::sync::Mutex;
use std::time::Duration;

mod resend;
pub use resend::ResendMailProvider;

/// A message with a required text body and an optional HTML alternative.
///
/// The message body may contain a one-time token, so this type deliberately
/// redacts every field in debug output and never exposes message content in
/// provider errors.
#[derive(Clone, PartialEq, Eq)]
pub struct MailMessage {
    /// Destination address owned by the account record; providers must not log it.
    pub recipient: String,
    /// Human-readable subject selected by the account workflow, not by an adapter.
    pub subject: String,
    /// Text template output, which may contain a secret and must never be persisted as an audit detail.
    pub text_body: String,
    /// Optional HTML alternative, which may contain the same sensitive links as the text.
    pub html_body: Option<String>,
}

impl MailMessage {
    /// Build a message while leaving address and template validation to the boundary.
    pub fn new(
        recipient: impl Into<String>,
        subject: impl Into<String>,
        text_body: impl Into<String>,
    ) -> Self {
        Self {
            recipient: recipient.into(),
            subject: subject.into(),
            text_body: text_body.into(),
            html_body: None,
        }
    }

    /// Add an HTML alternative while retaining the required plain-text fallback.
    pub fn with_html(mut self, html_body: impl Into<String>) -> Self {
        self.html_body = Some(html_body.into());
        self
    }

    /// Reject incomplete messages before a provider can attempt delivery.
    pub fn validate(&self) -> Result<(), MailDeliveryError> {
        if self.recipient.trim().is_empty()
            || self.subject.trim().is_empty()
            || self.text_body.trim().is_empty()
            || self
                .html_body
                .as_ref()
                .is_some_and(|body| body.trim().is_empty())
        {
            return Err(MailDeliveryError::InvalidMessage);
        }

        Ok(())
    }
}

impl fmt::Debug for MailMessage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MailMessage")
            .field("recipient", &"<redacted>")
            .field("subject", &"<redacted>")
            .field("text_body", &"<redacted>")
            .field("html_body", &"<redacted>")
            .finish()
    }
}

/// Stable provider outcomes that callers can audit without leaking adapter details.
///
/// These variants are intentionally closed: adapter-specific response codes,
/// SMTP replies, URLs, and credentials stay inside the adapter. Callers can
/// choose a public HTTP result and an audit category without turning provider
/// diagnostics into an account-enumeration or secret-disclosure channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailDeliveryError {
    InvalidMessage,
    NotConfigured,
    Timeout,
    TemporarilyUnavailable,
    Rejected,
}

impl fmt::Display for MailDeliveryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidMessage => "Invalid mail message",
            Self::NotConfigured => "Mail provider is not configured",
            Self::Timeout => "Mail provider timed out",
            Self::TemporarilyUnavailable => "Mail provider is temporarily unavailable",
            Self::Rejected => "Mail provider rejected the message",
        };
        formatter.write_str(message)
    }
}

impl MailDeliveryError {
    /// Return a stable category for audit details without exposing adapter diagnostics.
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidMessage => "invalid_message",
            Self::NotConfigured => "not_configured",
            Self::Timeout => "timeout",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
            Self::Rejected => "rejected",
        }
    }
}

/// Stable startup failures for the SMTP adapter.
///
/// This closed set separates configuration mistakes from transport failures without carrying
/// hostnames, credentials, certificate details, or library diagnostics into operational logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailProviderConfigError {
    UnsupportedProvider,
    MissingHost,
    MissingSender,
    InvalidSender,
    InvalidPort,
    InvalidTimeout,
    CredentialsIncomplete,
    InvalidTlsMode,
    PlainProduction,
    InvalidTransport,
    MissingResendKey,
    InvalidResendKey,
    MissingResendSender,
    InvalidResendSender,
    InvalidResendTransport,
}

impl MailProviderConfigError {
    /// Return the stable log category and the next operator action for one startup failure.
    pub fn classification(self) -> (&'static str, &'static str) {
        match self {
            Self::UnsupportedProvider => (
                "unsupported_provider",
                "set MAIL_PROVIDER to disabled, smtp, or resend",
            ),
            Self::MissingHost => ("missing_host", "set SMTP_HOST to the relay hostname"),
            Self::MissingSender => ("missing_sender", "set SMTP_FROM to a valid sender"),
            Self::InvalidSender => ("invalid_sender", "set SMTP_FROM to a valid mailbox"),
            Self::InvalidPort => ("invalid_port", "set SMTP_PORT to a non-zero relay port"),
            Self::InvalidTimeout => (
                "invalid_timeout",
                "set SMTP_TIMEOUT_SECONDS to a positive value",
            ),
            Self::CredentialsIncomplete => (
                "incomplete_credentials",
                "configure SMTP_USERNAME and SMTP_PASSWORD together",
            ),
            Self::InvalidTlsMode => (
                "invalid_tls_mode",
                "set SMTP_TLS_MODE to starttls, tls, or plain",
            ),
            Self::PlainProduction => (
                "plain_disabled_in_production",
                "use STARTTLS or implicit TLS in production",
            ),
            Self::InvalidTransport => (
                "invalid_transport",
                "verify SMTP_HOST and the selected TLS mode",
            ),
            Self::MissingResendKey | Self::InvalidResendKey => {
                ("invalid_resend_key", "configure a valid RESEND_API_KEY")
            }
            Self::MissingResendSender | Self::InvalidResendSender => (
                "invalid_resend_sender",
                "configure RESEND_FROM as a valid verified sender",
            ),
            Self::InvalidResendTransport => (
                "invalid_resend_transport",
                "verify RESEND_API_URL and the HTTPS client configuration",
            ),
        }
    }
}

impl fmt::Display for MailProviderConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::UnsupportedProvider => "MAIL_PROVIDER must be disabled, smtp, or resend",
            Self::MissingHost => "SMTP_HOST must not be empty when MAIL_PROVIDER=smtp",
            Self::MissingSender => "SMTP_FROM must not be empty when MAIL_PROVIDER=smtp",
            Self::InvalidSender => "SMTP_FROM must be a valid mailbox",
            Self::InvalidPort => "SMTP_PORT must be greater than 0",
            Self::InvalidTimeout => "SMTP_TIMEOUT_SECONDS must be greater than 0",
            Self::CredentialsIncomplete => {
                "SMTP_USERNAME and SMTP_PASSWORD must be configured together"
            }
            Self::InvalidTlsMode => "SMTP_TLS_MODE must be starttls, tls, or plain",
            Self::PlainProduction => "Plain SMTP is disabled in production",
            Self::InvalidTransport => "SMTP transport configuration is invalid",
            Self::MissingResendKey => "RESEND_API_KEY must be set when using Resend",
            Self::InvalidResendKey => "RESEND_API_KEY is invalid",
            Self::MissingResendSender => "RESEND_FROM must be set when using Resend",
            Self::InvalidResendSender => "RESEND_FROM must be a valid mailbox",
            Self::InvalidResendTransport => "Resend HTTPS transport configuration is invalid",
        };
        formatter.write_str(message)
    }
}

/// Future returned by a provider without requiring an async-trait dependency.
///
/// Dropping the future is cancellation: an adapter must stop or detach its
/// request and must not report delivery success after cancellation. The
/// account workflow treats any returned error as a failed delivery and revokes
/// the associated one-time token.
pub type MailDeliveryFuture<'a> =
    Pin<Box<dyn Future<Output = Result<(), MailDeliveryError>> + Send + 'a>>;

/// Minimal asynchronous contract used by account self-service workflows.
///
/// Providers own transport resources and may implement SMTP or an external
/// service, but they do not decide account state, token validity, retries, or
/// audit contents. The caller owns the message value until this future
/// resolves or is cancelled.
pub trait MailProvider: Send + Sync {
    fn send<'a>(&'a self, message: MailMessage) -> MailDeliveryFuture<'a>;
}

/// Bound the whole account delivery independently of the selected transport.
pub(crate) fn delivery_timeout(config: &Config) -> Duration {
    match config.mail_provider.as_str() {
        "smtp" => Duration::from_secs(config.smtp_timeout_seconds.clamp(1, 60) as u64),
        _ => resend::SEND_TIMEOUT,
    }
}

/// SMTP adapter that owns the transport configuration and no account state.
///
/// `sender` is parsed once at startup, while the transport owns its TLS and
/// optional authentication material. Account handlers retain token validity,
/// rate limits, and audit redaction. The provider has no retry loop: callers
/// revoke a newly issued one-time token after a failed attempt, so automatic
/// retries here could otherwise deliver a token after its account state changed.
pub struct SmtpMailProvider {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    sender: Mailbox,
    send_timeout: Duration,
}

impl SmtpMailProvider {
    /// Build a transport from validated runtime configuration without exposing credentials.
    ///
    /// STARTTLS and implicit TLS validate the relay certificate using the host
    /// name. Plain SMTP is only available outside production and remains an
    /// explicit configuration choice. A bad address or relay configuration is a
    /// startup failure rather than a request-time failure for every account flow.
    pub fn from_config(config: &Config) -> Result<Self, MailProviderConfigError> {
        let host = config
            .smtp_host
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .ok_or(MailProviderConfigError::MissingHost)?;
        let sender = config
            .smtp_from
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .ok_or(MailProviderConfigError::MissingSender)?
            .parse::<Mailbox>()
            .map_err(|_| MailProviderConfigError::InvalidSender)?;
        if config.smtp_port == 0 {
            return Err(MailProviderConfigError::InvalidPort);
        }
        if config.smtp_timeout_seconds <= 0 {
            return Err(MailProviderConfigError::InvalidTimeout);
        }
        if config.smtp_username.is_some() != config.smtp_password.is_some() {
            return Err(MailProviderConfigError::CredentialsIncomplete);
        }
        let timeout = Duration::from_secs(config.smtp_timeout_seconds as u64);
        let builder = match config.smtp_tls_mode.as_str() {
            "starttls" => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)
                .map_err(|_| MailProviderConfigError::InvalidTransport)?,
            "tls" => AsyncSmtpTransport::<Tokio1Executor>::relay(host)
                .map_err(|_| MailProviderConfigError::InvalidTransport)?,
            "plain" if !config.is_production() => {
                AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host)
            }
            "plain" => return Err(MailProviderConfigError::PlainProduction),
            _ => return Err(MailProviderConfigError::InvalidTlsMode),
        };
        let mut builder = builder.port(config.smtp_port).timeout(Some(timeout));
        if let (Some(username), Some(password)) =
            (config.smtp_username.as_ref(), config.smtp_password.as_ref())
        {
            builder = builder.credentials(Credentials::new(username.clone(), password.clone()));
        }

        Ok(Self {
            transport: builder.build(),
            sender,
            send_timeout: timeout,
        })
    }

    /// Convert a redacted account message into an RFC-compliant SMTP message.
    fn build_message(&self, message: MailMessage) -> Result<Message, MailDeliveryError> {
        message.validate()?;
        let recipient = message
            .recipient
            .parse::<Mailbox>()
            .map_err(|_| MailDeliveryError::InvalidMessage)?;
        let builder = Message::builder()
            .from(self.sender.clone())
            .to(recipient)
            .subject(message.subject);
        let result = match message.html_body {
            Some(html) => builder.multipart(
                MultiPart::alternative()
                    .singlepart(SinglePart::plain(message.text_body))
                    .singlepart(SinglePart::html(html)),
            ),
            None => builder
                .header(ContentType::TEXT_PLAIN)
                .body(message.text_body),
        };
        result.map_err(|_| MailDeliveryError::InvalidMessage)
    }
}

impl MailProvider for SmtpMailProvider {
    fn send<'a>(&'a self, message: MailMessage) -> MailDeliveryFuture<'a> {
        Box::pin(async move {
            let email = self.build_message(message)?;
            match tokio::time::timeout(self.send_timeout, self.transport.send(email)).await {
                Err(_) => {
                    log_smtp_failure("timeout", "check relay latency and network health");
                    Err(MailDeliveryError::Timeout)
                }
                Ok(Err(error)) if error.is_timeout() => {
                    log_smtp_failure("timeout", "check relay latency and network health");
                    Err(MailDeliveryError::Timeout)
                }
                Ok(Err(error)) if error.is_tls() => {
                    log_smtp_failure(
                        "tls_certificate",
                        "verify SMTP_TLS_MODE, hostname, certificate chain, and system CA bundle",
                    );
                    Err(MailDeliveryError::TemporarilyUnavailable)
                }
                Ok(Ok(_)) => Ok(()),
                Ok(Err(error)) if error.is_permanent() => {
                    log_smtp_failure(
                        "rejected",
                        "verify sender, recipient policy, relay policy, and authentication",
                    );
                    Err(MailDeliveryError::Rejected)
                }
                Ok(Err(error)) if error.is_transient() => {
                    log_smtp_failure(
                        "temporarily_unavailable",
                        "check relay availability and network policy before retrying through the caller",
                    );
                    Err(MailDeliveryError::TemporarilyUnavailable)
                }
                Ok(Err(error)) => {
                    let _ = error;
                    log_smtp_failure(
                        "network",
                        "verify SMTP_HOST, SMTP_PORT, DNS, and network policy",
                    );
                    Err(MailDeliveryError::TemporarilyUnavailable)
                }
            }
        })
    }
}

/// Emit only a stable SMTP failure category and an actionable next step.
fn log_smtp_failure(error_category: &'static str, next_action: &'static str) {
    tracing::warn!(
        component = "smtp",
        error_category,
        next_action,
        "SMTP delivery failed"
    );
}

/// Select the configured delivery adapter once during application startup.
///
/// A disabled provider preserves the no-delivery default. Provider initialization
/// is explicit and fallible so a malformed sender or transport cannot leave a
/// production process accepting account-security requests it can never deliver.
pub fn provider_from_config(
    config: &Config,
) -> Result<Arc<dyn MailProvider>, MailProviderConfigError> {
    let result: Result<Arc<dyn MailProvider>, MailProviderConfigError> =
        match config.mail_provider.as_str() {
            "disabled" => Ok(Arc::new(DisabledMailProvider) as Arc<dyn MailProvider>),
            "smtp" => SmtpMailProvider::from_config(config)
                .map(|provider| Arc::new(provider) as Arc<dyn MailProvider>),
            "resend" => ResendMailProvider::from_config(config)
                .map(|provider| Arc::new(provider) as Arc<dyn MailProvider>),
            _ => Err(MailProviderConfigError::UnsupportedProvider),
        };
    if let Err(error) = result.as_ref() {
        let (error_category, next_action) = error.classification();
        tracing::error!(
            component = "mail",
            error_category,
            next_action,
            "Mail provider startup check failed"
        );
    }
    result
}

/// Default provider used until an explicitly configured delivery adapter exists.
#[derive(Clone, Copy, Debug, Default)]
pub struct DisabledMailProvider;

impl MailProvider for DisabledMailProvider {
    fn send<'a>(&'a self, message: MailMessage) -> MailDeliveryFuture<'a> {
        Box::pin(async move {
            message.validate()?;
            Err(MailDeliveryError::NotConfigured)
        })
    }
}

/// In-memory provider for deterministic tests of future account workflows.
#[cfg(test)]
#[derive(Clone, Default)]
pub struct InMemoryMailProvider {
    deliveries: Arc<Mutex<Vec<MailMessage>>>,
    failure: Arc<Mutex<Option<MailDeliveryError>>>,
}

#[cfg(test)]
impl InMemoryMailProvider {
    /// Create an empty provider whose successful sends are retained in memory.
    pub fn new() -> Self {
        Self::default()
    }

    /// Configure a stable failure for subsequent sends without storing the message.
    pub fn set_failure(&self, failure: Option<MailDeliveryError>) {
        if let Ok(mut configured_failure) = self.failure.lock() {
            *configured_failure = failure;
        }
    }

    /// Return captured messages for assertions without exposing them through logs.
    pub fn deliveries(&self) -> Vec<MailMessage> {
        self.deliveries
            .lock()
            .map(|messages| messages.clone())
            .unwrap_or_default()
    }
}

#[cfg(test)]
impl MailProvider for InMemoryMailProvider {
    fn send<'a>(&'a self, message: MailMessage) -> MailDeliveryFuture<'a> {
        let configured_failure = self.failure.lock().ok().and_then(|failure| *failure);
        let deliveries = Arc::clone(&self.deliveries);

        Box::pin(async move {
            message.validate()?;
            if let Some(failure) = configured_failure {
                return Err(failure);
            }

            deliveries
                .lock()
                .map_err(|_| MailDeliveryError::TemporarilyUnavailable)?
                .push(message);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests;
