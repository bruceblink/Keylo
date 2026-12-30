//! Validate client configuration at the product API boundary.

use crate::models::{valid_oidc_callback_uri, validate_oidc_scopes, validate_redirect_uris};
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateInput {
    pub client_id: String,
    pub client_type: String,
    pub redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReplaceInput {
    pub redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
    pub active: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RotateInput {}

impl CreateInput {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(3..=128).contains(&self.client_id.len())
            || !self
                .client_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err("client_id");
        }
        if !matches!(self.client_type.as_str(), "public" | "confidential") {
            return Err("client_type");
        }
        validate_configuration(&self.redirect_uris, &self.scopes)
    }
}

impl ReplaceInput {
    pub fn validate(&self) -> Result<(), &'static str> {
        validate_configuration(&self.redirect_uris, &self.scopes)
    }
}

fn validate_configuration(redirects: &[String], scopes: &[String]) -> Result<(), &'static str> {
    let mut unique = redirects.to_vec();
    unique.sort();
    unique.dedup();
    if !(1..=10).contains(&redirects.len())
        || unique.len() != redirects.len()
        || redirects.iter().any(|uri| {
            uri.len() > 2048
                || uri.chars().any(|c| c.is_control() || c.is_whitespace())
                || uri.contains('\\')
                || !valid_oidc_callback_uri(uri)
                || url::Url::parse(uri).is_ok_and(|url| url.query().is_some())
                || uri.split_once("://").is_none_or(|(_, rest)| {
                    rest.split(['/', '?', '#'])
                        .next()
                        .is_none_or(|host| host.contains('@'))
                })
        })
        || validate_redirect_uris(redirects).is_err()
    {
        return Err("redirect_uris");
    }
    validate_oidc_scopes(scopes).map_err(|_| "scopes")
}

#[cfg(test)]
#[path = "application_oidc_input_tests.rs"]
mod tests;
