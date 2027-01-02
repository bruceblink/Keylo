//! Validate the legacy organization request and explicit platform installation.

use super::validate_new_account;
use crate::config::{Config, KeyloMode};
use serde::Deserialize;
use url::Url;

#[cfg(test)]
#[path = "installation_input_tests.rs"]
mod tests;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationRequest {
    pub installation_credential: String,
    pub organization_name: Option<String>,
    pub administrator: Administrator,
    pub mode: Option<String>,
    pub deployment_mode: Option<String>,
    pub site_name: Option<String>,
    pub public_url: Option<String>,
    pub totp: Option<TotpEnrollment>,
    pub recovery_codes: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Administrator {
    pub username: String,
    pub password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TotpEnrollment {
    pub secret: String,
    pub code: String,
}

impl InstallationRequest {
    /// Validate fields without reading deployment configuration.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.installation_credential.is_empty() {
            return Err("installation_credential");
        }
        match self.mode.as_deref() {
            None => {
                if self.deployment_mode.is_some()
                    || self.site_name.is_some()
                    || self.public_url.is_some()
                    || self.totp.is_some()
                {
                    return Err("mode");
                }
                validate_name(self.organization_name.as_deref(), "organization_name")?;
            }
            Some("platform") => {
                validate_name(self.site_name.as_deref(), "site_name")?;
                if self
                    .deployment_mode
                    .as_deref()
                    .is_none_or(|mode| matches!(KeyloMode::parse(mode), KeyloMode::Invalid(_)))
                {
                    return Err("deployment_mode");
                }
                if self.public_url.as_deref().and_then(public_origin).is_none() {
                    return Err("public_url");
                }
                if let Some(name) = self.organization_name.as_deref() {
                    validate_name(Some(name), "organization_name")?;
                }
                if let Some(totp) = &self.totp {
                    if totp.secret.len() != 32
                        || !totp
                            .secret
                            .bytes()
                            .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
                    {
                        return Err("totp.secret");
                    }
                    if totp.code.len() != 6 || !totp.code.bytes().all(|b| b.is_ascii_digit()) {
                        return Err("totp.code");
                    }
                }
            }
            _ => return Err("mode"),
        }
        validate_new_account(&self.administrator.username, &self.administrator.password).map_err(
            |field| match field {
                "username" => "administrator.username",
                _ => "administrator.password",
            },
        )
    }

    /// Match the requested mode and public origin against the running deployment.
    pub fn validate_for(&self, config: &Config) -> Result<(), &'static str> {
        self.validate()?;
        // Legacy setup only creates an organization administrator, never a platform owner.
        if self.mode.is_none() && matches!(config.mode, KeyloMode::SaasPlatform) {
            return Err("mode");
        }
        if config.mfa_require_for_admins && self.totp.is_none() {
            return Err("totp");
        }
        if !self.is_platform() {
            return Ok(());
        }
        if self.deployment_mode.as_deref() != Some(config.mode.as_str()) {
            return Err("deployment_mode");
        }
        let organization = self.organization_name.is_some();
        match config.mode {
            KeyloMode::SaasPlatform if !organization => return Err("organization_name"),
            KeyloMode::StandaloneIam | KeyloMode::StandalonePki if organization => {
                return Err("organization_name");
            }
            _ => {}
        }
        let origin = self
            .public_url
            .as_deref()
            .and_then(public_origin)
            .ok_or("public_url")?;
        let allowed = match config.oidc_public_issuer.as_deref() {
            Some(issuer) => public_origin(issuer).as_deref() == Some(origin.as_str()),
            None => config
                .cors_allowed_origins
                .iter()
                .any(|allowed| public_origin(allowed).as_deref() == Some(origin.as_str())),
        };
        if !allowed || (origin.starts_with("http://") && !config.allow_insecure_internal_http) {
            return Err("public_url");
        }
        Ok(())
    }

    pub(super) fn is_platform(&self) -> bool {
        self.mode.as_deref() == Some("platform")
    }
}

fn validate_name(name: Option<&str>, field: &'static str) -> Result<(), &'static str> {
    let name = name.ok_or(field)?;
    if name.trim().is_empty() || name.chars().count() > 200 || name.chars().any(char::is_control) {
        return Err(field);
    }
    Ok(())
}

/// Accept a public HTTP(S) origin without credentials, paths, queries or fragments.
pub(super) fn public_origin(value: &str) -> Option<String> {
    let (_, authority_and_path) = value.split_once("://")?;
    let raw_path = authority_and_path
        .find('/')
        .map(|index| &authority_and_path[index..]);
    if value.contains('\\') || raw_path.is_some_and(|path| path != "/") {
        return None;
    }
    let url = Url::parse(value).ok()?;
    if !matches!(url.scheme(), "https" | "http")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || value.trim() != value
    {
        return None;
    }
    Some(url.origin().ascii_serialization())
}
