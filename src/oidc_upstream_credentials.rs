//! Resolve explicitly marked OIDC credentials at the upstream exchange boundary.

use crate::{
    models::{parse_oidc_upstream_config, OidcUpstreamConfig},
    provider_credentials::{ProviderCredentialDomain::OidcUpstream, ProviderKeyring},
};
use serde_json::Value;

pub(crate) const FORMAT_FIELD: &str = "keylo_credential_format";
pub(crate) const FORMAT: &str = "provider-secret:v1";

/// Existing unmarked configurations retain their legacy behavior. Marked values
/// require the keyring and authenticated decryption, without plaintext fallback.
pub(crate) fn resolve(
    source_id: &str,
    config: &Value,
    keyring: Option<&ProviderKeyring>,
) -> Result<OidcUpstreamConfig, &'static str> {
    if config.get(FORMAT_FIELD).is_none() {
        return parse_oidc_upstream_config(config).map_err(|_| "Invalid OIDC configuration");
    }
    if config.get(FORMAT_FIELD).and_then(Value::as_str) != Some(FORMAT) {
        return Err("Unsupported OIDC credential format");
    }
    let envelope = config
        .get("client_secret")
        .and_then(Value::as_str)
        .ok_or("OIDC credential is unavailable")?;
    let secret = keyring
        .ok_or("OIDC credential keyring is unavailable")?
        .decrypt(OidcUpstream, source_id, envelope)
        .map_err(|_| "OIDC credential cannot be decrypted")?;
    let mut resolved = config.clone();
    resolved["client_secret"] = Value::String(secret.into_string());
    parse_oidc_upstream_config(&resolved).map_err(|_| "Invalid OIDC configuration")
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use serde_json::json;

    #[test]
    fn encrypted_credentials_require_the_matching_key_and_source() {
        let ring = ProviderKeyring::parse(&serde_json::to_vec(&json!({
            "version":1,"active_key_id":"test","keys":[{"key_id":"test","key":URL_SAFE_NO_PAD.encode([3_u8;32])}]
        })).unwrap()).unwrap();
        let encrypted = ring.encrypt(OidcUpstream, "source", "synthetic").unwrap();
        let config = json!({"issuer":"https://idp.example.test","client_id":"client",
            "client_secret":encrypted,"redirect_uri":"https://keylo.example.test/v1/upstream/oidc/callback",
            (FORMAT_FIELD):FORMAT});
        assert!(
            resolve("source", &config, Some(&ring)).is_ok_and(|c| c.client_secret == "synthetic")
        );
        assert!(resolve("other", &config, Some(&ring)).is_err());
        assert!(resolve("source", &config, None).is_err());
        assert_ne!(
            ring.oidc_operation_digest(b"first"),
            ring.oidc_operation_digest(b"second")
        );
        let mut legacy = config;
        legacy.as_object_mut().unwrap().remove(FORMAT_FIELD);
        legacy["client_secret"] = json!("synthetic");
        assert!(resolve("source", &legacy, None).is_ok());
    }
}
