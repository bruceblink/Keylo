//! Explicit service configuration for the private ACME account stage.
//!
//! Startup code must construct this value only after its private-service opt-in
//! and TLS checks pass. The directory URL is fixed so signed request targets
//! can be compared with the exact URLs advertised to clients.

use crate::config::KeyloMode;
use anyhow::{bail, ensure, Result};
use http::{HeaderMap, Uri};
#[cfg(unix)]
use std::time::Duration;
use std::{env, fmt, path::PathBuf, sync::Arc};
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
pub const PRIVATE_ACME_REVOKE_CERT_PATH: &str = "/acme/revoke-cert";
const PRIVATE_ACME_ENABLED_ENV: &str = "KEYLO_PRIVATE_ACME_ENABLED";
const PRIVATE_ACME_DIRECTORY_ENV: &str = "KEYLO_PRIVATE_ACME_DIRECTORY_URL";
const PRIVATE_ACME_TRUST_DOMAIN_ENV: &str = "KEYLO_PRIVATE_ACME_TRUST_DOMAIN_ID";
const PRIVATE_ACME_ISSUANCE_ENABLED_ENV: &str = "KEYLO_PRIVATE_ACME_ISSUANCE_ENABLED";

#[derive(Clone)]
pub struct PrivateAcmeServiceConfig {
    directory_url: String,
    origin: String,
    trust_domain_id: String,
    issuance: Option<Arc<PrivateAcmeIssuanceConfig>>,
}

/// One server-selected issuer and protected CA process for ACME issuance.
#[derive(Clone, Debug)]
pub struct PrivateAcmeIssuanceConfig {
    signer_socket: PathBuf,
    signer_uid: u32,
    issuer_provider_id: String,
    issuer_root_sha256: String,
    dns_verifier: dns01::Dns01Verifier,
    #[cfg(unix)]
    crl_signer: Option<PrivateAcmeCrlSignerConfig>,
}

/// One protected CRL signer used by the ACME certificate revocation route.
#[cfg(unix)]
#[derive(Clone, Debug)]
pub struct PrivateAcmeCrlSignerConfig {
    client: crate::private_ca_crl_signer_client::PrivateCaCrlSignerClient,
}

#[cfg(unix)]
impl PrivateAcmeCrlSignerConfig {
    pub fn new(socket: PathBuf, peer_uid: u32) -> Result<Self> {
        ensure!(
            socket.is_absolute() && !socket.as_os_str().is_empty(),
            "private_acme_crl_signer_socket_invalid"
        );
        Ok(Self {
            client:
                crate::private_ca_crl_signer_client::PrivateCaCrlSignerClient::new_with_peer_uid(
                    socket,
                    Duration::from_secs(10),
                    peer_uid,
                ),
        })
    }

    pub(crate) fn client(&self) -> &crate::private_ca_crl_signer_client::PrivateCaCrlSignerClient {
        &self.client
    }
}

impl PrivateAcmeIssuanceConfig {
    pub fn new(
        signer_socket: PathBuf,
        signer_uid: u32,
        issuer_provider_id: &str,
        issuer_root_sha256: &str,
        dns_resolver: std::net::SocketAddr,
    ) -> Result<Self> {
        let issuer_provider_id = issuer_provider_id.trim();
        ensure!(
            !signer_socket.as_os_str().is_empty() && signer_socket.is_absolute(),
            "private_acme_signer_socket_invalid"
        );
        ensure!(
            !issuer_provider_id.is_empty()
                && issuer_provider_id.len() <= 255
                && !issuer_provider_id.chars().any(char::is_control),
            "private_acme_issuer_provider_invalid"
        );
        ensure!(
            issuer_root_sha256.len() == 64
                && issuer_root_sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
            "private_acme_issuer_root_digest_invalid"
        );
        let dns_verifier = dns01::Dns01Verifier::new(dns_resolver)
            .map_err(|_| anyhow::anyhow!("private_acme_dns_resolver_invalid"))?;
        Ok(Self {
            signer_socket,
            signer_uid,
            issuer_provider_id: issuer_provider_id.to_owned(),
            issuer_root_sha256: issuer_root_sha256.to_owned(),
            dns_verifier,
            #[cfg(unix)]
            crl_signer: None,
        })
    }

    #[cfg(unix)]
    pub fn with_crl_signer(mut self, signer: PrivateAcmeCrlSignerConfig) -> Self {
        self.crl_signer = Some(signer);
        self
    }

    pub fn signer_socket(&self) -> &std::path::Path {
        &self.signer_socket
    }

    pub const fn signer_uid(&self) -> u32 {
        self.signer_uid
    }

    pub fn issuer_provider_id(&self) -> &str {
        &self.issuer_provider_id
    }

    pub fn issuer_root_sha256(&self) -> &str {
        &self.issuer_root_sha256
    }

    pub(crate) const fn dns_verifier(&self) -> dns01::Dns01Verifier {
        self.dns_verifier
    }

    #[cfg(unix)]
    pub(crate) fn crl_signer(&self) -> Option<&PrivateAcmeCrlSignerConfig> {
        self.crl_signer.as_ref()
    }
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
        let mut config = Self::from_values(
            enabled,
            mode,
            directory_url.as_deref(),
            trust_domain_id.as_deref(),
        )?;
        let issuance_enabled = match env::var(PRIVATE_ACME_ISSUANCE_ENABLED_ENV) {
            Ok(value) => parse_enabled_value(Some(&value))?,
            Err(env::VarError::NotPresent) => false,
            Err(_) => bail!("KEYLO_PRIVATE_ACME_ISSUANCE_ENABLED must be valid UTF-8"),
        };
        if issuance_enabled {
            ensure!(
                matches!(mode, KeyloMode::StandalonePki),
                "KEYLO_PRIVATE_ACME_ISSUANCE_ENABLED requires KEYLO_MODE=standalone-pki"
            );
            let service = config
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("KEYLO_PRIVATE_ACME_ENABLED is required"))?;
            let mut issuance = issuance_config_from_environment()?;
            #[cfg(unix)]
            if let Some(crl_signer) = crl_signer_config_from_environment()? {
                issuance = issuance.with_crl_signer(crl_signer);
            }
            #[cfg(not(unix))]
            ensure!(
                env::var_os("KEYLO_PRIVATE_ACME_CRL_SIGNER_SOCKET").is_none()
                    && env::var_os("KEYLO_PRIVATE_ACME_CRL_SIGNER_UID").is_none(),
                "KEYLO_PRIVATE_ACME_CRL_SIGNER_REQUIRES_UNIX"
            );
            service.issuance = Some(Arc::new(issuance));
        } else {
            ensure!(
                env::var_os("KEYLO_PRIVATE_ACME_CRL_SIGNER_SOCKET").is_none()
                    && env::var_os("KEYLO_PRIVATE_ACME_CRL_SIGNER_UID").is_none(),
                "KEYLO_PRIVATE_ACME_CRL_SIGNER_REQUIRES_ISSUANCE"
            );
        }
        Ok(config)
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
            issuance: None,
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

    pub fn with_issuance(mut self, issuance: PrivateAcmeIssuanceConfig) -> Self {
        self.issuance = Some(Arc::new(issuance));
        self
    }

    pub(crate) fn issuance(&self) -> Option<&PrivateAcmeIssuanceConfig> {
        self.issuance.as_deref()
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

    pub(crate) fn finalize_url(&self, order_id: &str) -> String {
        format!(
            "{}{PRIVATE_ACME_ORDER_PATH}{order_id}/finalize",
            self.origin
        )
    }

    pub(crate) fn certificate_url(&self, order_id: &str) -> String {
        format!(
            "{}{PRIVATE_ACME_ORDER_PATH}{order_id}/certificate",
            self.origin
        )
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

    pub(crate) fn revoke_cert_url(&self) -> String {
        format!("{}{PRIVATE_ACME_REVOKE_CERT_PATH}", self.origin)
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

fn issuance_config_from_environment() -> Result<PrivateAcmeIssuanceConfig> {
    let required = |name: &str| -> Result<String> {
        env::var(name).map_err(|_| anyhow::anyhow!("{name} is required for ACME issuance"))
    };
    let signer_socket = PathBuf::from(required("KEYLO_PRIVATE_ACME_SIGNER_SOCKET")?);
    let signer_uid = required("KEYLO_PRIVATE_ACME_SIGNER_UID")?
        .parse::<u32>()
        .map_err(|_| anyhow::anyhow!("KEYLO_PRIVATE_ACME_SIGNER_UID is invalid"))?;
    let issuer_provider_id = required("KEYLO_PRIVATE_ACME_ISSUER_PROVIDER_ID")?;
    let issuer_root_sha256 = required("KEYLO_PRIVATE_ACME_ISSUER_ROOT_SHA256")?;
    let dns_resolver = required("KEYLO_PRIVATE_ACME_DNS_RESOLVER")?
        .parse::<std::net::SocketAddr>()
        .map_err(|_| anyhow::anyhow!("KEYLO_PRIVATE_ACME_DNS_RESOLVER is invalid"))?;
    PrivateAcmeIssuanceConfig::new(
        signer_socket,
        signer_uid,
        &issuer_provider_id,
        &issuer_root_sha256,
        dns_resolver,
    )
}

#[cfg(unix)]
fn crl_signer_config_from_environment() -> Result<Option<PrivateAcmeCrlSignerConfig>> {
    let socket = env::var_os("KEYLO_PRIVATE_ACME_CRL_SIGNER_SOCKET");
    let peer_uid = env::var("KEYLO_PRIVATE_ACME_CRL_SIGNER_UID");
    match (socket, peer_uid) {
        (None, Err(env::VarError::NotPresent)) => Ok(None),
        (Some(socket), Ok(peer_uid)) => {
            let peer_uid = peer_uid
                .parse::<u32>()
                .map_err(|_| anyhow::anyhow!("KEYLO_PRIVATE_ACME_CRL_SIGNER_UID is invalid"))?;
            PrivateAcmeCrlSignerConfig::new(PathBuf::from(socket), peer_uid).map(Some)
        }
        _ => bail!("KEYLO_PRIVATE_ACME_CRL_SIGNER_SOCKET and UID must be set together"),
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
