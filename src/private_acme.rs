//! Explicit service configuration for the private ACME account stage.
//!
//! Startup code must construct this value only after its private-service opt-in
//! and TLS checks pass. The directory URL is fixed so signed request targets
//! can be compared with the exact URLs advertised to clients.

use crate::config::KeyloMode;
use anyhow::{bail, ensure, Result};
use http::{HeaderMap, Uri};
use std::{env, fmt};
use url::Url;

#[doc(hidden)]
pub mod dns01;
pub(crate) mod jws;

pub const PRIVATE_ACME_DIRECTORY_PATH: &str = "/acme/directory";
pub const PRIVATE_ACME_NEW_NONCE_PATH: &str = "/acme/new-nonce";
pub const PRIVATE_ACME_NEW_ACCOUNT_PATH: &str = "/acme/new-account";
pub const PRIVATE_ACME_ACCOUNT_PATH: &str = "/acme/account/";
pub const PRIVATE_ACME_NEW_ORDER_PATH: &str = "/acme/new-order";
pub const PRIVATE_ACME_ORDER_PATH: &str = "/acme/order/";
pub const PRIVATE_ACME_AUTHORIZATION_PATH: &str = "/acme/authorization/";
pub const PRIVATE_ACME_CHALLENGE_PATH: &str = "/acme/challenge/";
const PRIVATE_ACME_ENABLED_ENV: &str = "KEYLO_PRIVATE_ACME_ENABLED";
const PRIVATE_ACME_DIRECTORY_ENV: &str = "KEYLO_PRIVATE_ACME_DIRECTORY_URL";
const PRIVATE_ACME_TRUST_DOMAIN_ENV: &str = "KEYLO_PRIVATE_ACME_TRUST_DOMAIN_ID";

#[derive(Clone)]
pub struct PrivateAcmeServiceConfig {
    directory_url: String,
    origin: String,
    trust_domain_id: String,
}

impl PrivateAcmeServiceConfig {
    /// Read the default-off runtime opt-in and validate its fixed service scope.
    pub fn from_environment(mode: &KeyloMode) -> Result<Option<Self>> {
        let enabled = match env::var(PRIVATE_ACME_ENABLED_ENV) {
            Ok(value) => parse_enabled_value(Some(&value))?,
            Err(env::VarError::NotPresent) => false,
            Err(_) => bail!("KEYLO_PRIVATE_ACME_ENABLED must be valid UTF-8"),
        };
        let directory_url = env::var(PRIVATE_ACME_DIRECTORY_ENV).ok();
        let trust_domain_id = env::var(PRIVATE_ACME_TRUST_DOMAIN_ENV).ok();
        Self::from_values(
            enabled,
            mode,
            directory_url.as_deref(),
            trust_domain_id.as_deref(),
        )
    }

    /// Reject enabling the ACME service when the public listener is plaintext.
    pub fn validate_tls_enabled(enabled: bool, tls_enabled: bool) -> Result<()> {
        ensure!(
            !enabled || tls_enabled,
            "KEYLO_PRIVATE_ACME_ENABLED requires TLS_ENABLED=true"
        );
        Ok(())
    }

    /// Build the explicit configuration used by the isolated ACME route set.
    pub fn new(directory_url: &str, trust_domain_id: &str) -> Result<Self> {
        let directory = Url::parse(directory_url)?;
        ensure!(directory.scheme() == "https", "private_acme_requires_https");
        ensure!(
            directory.username().is_empty() && directory.password().is_none(),
            "private_acme_directory_credentials_forbidden"
        );
        ensure!(
            directory.query().is_none() && directory.fragment().is_none(),
            "private_acme_directory_query_or_fragment_forbidden"
        );
        ensure!(
            directory.path() == PRIVATE_ACME_DIRECTORY_PATH,
            "private_acme_directory_path_invalid"
        );
        ensure!(
            directory.as_str() == directory_url,
            "private_acme_directory_url_must_be_canonical"
        );
        let trust_domain_id = trust_domain_id.trim();
        if trust_domain_id.is_empty()
            || trust_domain_id.len() > 255
            || trust_domain_id.chars().any(char::is_control)
        {
            bail!("private_acme_trust_domain_id_invalid");
        }

        Ok(Self {
            directory_url: directory.as_str().to_owned(),
            origin: directory.origin().ascii_serialization(),
            trust_domain_id: trust_domain_id.to_owned(),
        })
    }

    fn from_values(
        enabled: bool,
        mode: &KeyloMode,
        directory_url: Option<&str>,
        trust_domain_id: Option<&str>,
    ) -> Result<Option<Self>> {
        if !enabled {
            return Ok(None);
        }
        ensure!(
            matches!(mode, KeyloMode::StandalonePki),
            "KEYLO_PRIVATE_ACME_ENABLED requires KEYLO_MODE=standalone-pki"
        );
        let directory_url = directory_url
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| anyhow::anyhow!("KEYLO_PRIVATE_ACME_DIRECTORY_URL is required"))?;
        let trust_domain_id = trust_domain_id
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| anyhow::anyhow!("KEYLO_PRIVATE_ACME_TRUST_DOMAIN_ID is required"))?;
        Self::new(directory_url, trust_domain_id).map(Some)
    }

    pub fn directory_url(&self) -> &str {
        &self.directory_url
    }

    pub(crate) fn trust_domain_id(&self) -> &str {
        &self.trust_domain_id
    }

    pub(crate) fn new_nonce_url(&self) -> String {
        format!("{}{}", self.origin, PRIVATE_ACME_NEW_NONCE_PATH)
    }

    pub(crate) fn new_account_url(&self) -> String {
        format!("{}{}", self.origin, PRIVATE_ACME_NEW_ACCOUNT_PATH)
    }

    pub(crate) fn new_order_url(&self) -> String {
        format!("{}{}", self.origin, PRIVATE_ACME_NEW_ORDER_PATH)
    }

    pub(crate) fn account_url(&self, account_id: &str) -> String {
        format!("{}{PRIVATE_ACME_ACCOUNT_PATH}{account_id}", self.origin)
    }

    pub(crate) fn account_id_from_url<'a>(&self, account_url: &'a str) -> Option<&'a str> {
        let prefix = format!("{}{PRIVATE_ACME_ACCOUNT_PATH}", self.origin);
        let account_id = account_url.strip_prefix(&prefix)?;
        (!account_id.is_empty()
            && account_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')))
        .then_some(account_id)
    }

    pub(crate) fn order_url(&self, order_id: &str) -> String {
        format!("{}{PRIVATE_ACME_ORDER_PATH}{order_id}", self.origin)
    }

    pub(crate) fn authorization_url(&self, order_id: &str, dns_name: &str) -> String {
        format!(
            "{}{PRIVATE_ACME_AUTHORIZATION_PATH}{order_id}/{dns_name}",
            self.origin
        )
    }

    pub(crate) fn challenge_url(&self, challenge_id: &str) -> String {
        format!("{}{PRIVATE_ACME_CHALLENGE_PATH}{challenge_id}", self.origin)
    }

    pub(crate) fn request_uses_configured_host(&self, headers: &HeaderMap) -> bool {
        if headers.get_all(http::header::HOST).iter().count() != 1 {
            return false;
        }
        let Some(host) = headers
            .get(http::header::HOST)
            .and_then(|value| value.to_str().ok())
        else {
            return false;
        };
        let configured_authority = self.origin.strip_prefix("https://").unwrap_or_default();
        host.eq_ignore_ascii_case(configured_authority)
    }

    pub(crate) fn request_path_matches(uri: &Uri, path: &str) -> bool {
        uri.path() == path && uri.query().is_none()
    }
}

impl fmt::Debug for PrivateAcmeServiceConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PrivateAcmeServiceConfig")
            .field("directory_url", &"[configured]")
            .field("trust_domain_id", &"[configured]")
            .finish()
    }
}

fn parse_enabled_value(value: Option<&str>) -> Result<bool> {
    match value.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        None | Some("false" | "0" | "no" | "off") => Ok(false),
        Some("true" | "1" | "yes" | "on") => Ok(true),
        Some(_) => bail!("KEYLO_PRIVATE_ACME_ENABLED must be true or false"),
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_enabled_value, PrivateAcmeServiceConfig};
    use crate::config::KeyloMode;

    #[test]
    fn private_acme_requires_one_canonical_https_directory_and_domain() {
        assert!(PrivateAcmeServiceConfig::new(
            "https://acme.keylo.test/acme/directory",
            "trust-domain-1"
        )
        .is_ok());
        assert!(PrivateAcmeServiceConfig::new(
            "http://acme.keylo.test/acme/directory",
            "trust-domain-1"
        )
        .is_err());
        assert!(PrivateAcmeServiceConfig::new(
            "https://acme.keylo.test/acme/directory?mode=other",
            "trust-domain-1"
        )
        .is_err());
        assert!(PrivateAcmeServiceConfig::new(
            "https://acme.keylo.test/acme/directory/",
            "trust-domain-1"
        )
        .is_err());
        assert!(
            PrivateAcmeServiceConfig::new("https://acme.keylo.test/acme/directory", "  ").is_err()
        );
    }

    #[test]
    fn private_acme_environment_boundary_is_default_off_and_pki_only() {
        assert!(!parse_enabled_value(None).unwrap());
        assert!(!parse_enabled_value(Some("false")).unwrap());
        assert!(parse_enabled_value(Some("true")).unwrap());
        assert!(parse_enabled_value(Some("ambiguous")).is_err());
        assert!(PrivateAcmeServiceConfig::from_values(
            true,
            &KeyloMode::StandaloneAdmin,
            Some("https://acme.keylo.test/acme/directory"),
            Some("trust-domain-1")
        )
        .is_err());
        assert!(PrivateAcmeServiceConfig::from_values(
            true,
            &KeyloMode::StandalonePki,
            None,
            Some("trust-domain-1")
        )
        .is_err());
        assert!(PrivateAcmeServiceConfig::from_values(
            false,
            &KeyloMode::StandalonePki,
            None,
            None
        )
        .unwrap()
        .is_none());
        assert!(PrivateAcmeServiceConfig::validate_tls_enabled(false, false).is_ok());
        assert!(PrivateAcmeServiceConfig::validate_tls_enabled(true, false).is_err());
        assert!(PrivateAcmeServiceConfig::validate_tls_enabled(true, true).is_ok());
    }
}
