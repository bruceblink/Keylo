//! Validate platform OIDC creation and limited maintenance inputs.

use crate::{models::parse_oidc_upstream_config, provider_credentials::MAX_SECRET_BYTES};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;
use url::Url;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateSource {
    pub name: String,
    pub display_name: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EditSource {
    pub display_name: String,
    #[serde(default, deserialize_with = "present_secret")]
    pub client_secret: Option<String>,
}

// Omission preserves the credential. An explicit null is an invalid rotation.
fn present_secret<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

fn text(value: &str, max: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}

fn secret(value: &str) -> bool {
    text(value, MAX_SECRET_BYTES) && value != "[REDACTED]"
}

impl CreateSource {
    /// Match the callback to the installation's public origin and reuse OIDC validation.
    pub fn validate(mut self, public_origin: &str) -> Option<Self> {
        if !text(&self.name, 128)
            || !text(&self.display_name, 200)
            || !text(&self.client_id, 512)
            || !secret(&self.client_secret)
            || !text(&self.issuer, 2048)
            || !text(&self.redirect_uri, 2048)
        {
            return None;
        }
        self.name = self.name.trim().to_ascii_lowercase();
        self.display_name = self.display_name.trim().to_owned();
        if !self.name.as_bytes()[0].is_ascii_alphanumeric()
            || !self.name.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_' || b == b'.'
            })
        {
            return None;
        }
        let issuer = Url::parse(&self.issuer).ok()?;
        if self.issuer.trim() != self.issuer
            || self.client_id.trim() != self.client_id
            || self.redirect_uri.trim() != self.redirect_uri
            || issuer.scheme() != "https"
            || issuer.query().is_some()
        {
            return None;
        }
        if self.redirect_uri != format!("{public_origin}/v1/upstream/oidc/callback") {
            return None;
        }
        let config = json!({"issuer": self.issuer, "client_id": self.client_id,
            "client_secret": self.client_secret, "redirect_uri": self.redirect_uri});
        parse_oidc_upstream_config(&config).ok()?;
        Some(self)
    }
}

impl EditSource {
    pub fn validate(mut self) -> Option<Self> {
        if !text(&self.display_name, 200)
            || self.client_secret.as_deref().is_some_and(|s| !secret(s))
        {
            return None;
        }
        self.display_name = self.display_name.trim().to_owned();
        Some(self)
    }
}

#[cfg(test)]
#[path = "platform_identity_source_input_tests.rs"]
mod tests;
