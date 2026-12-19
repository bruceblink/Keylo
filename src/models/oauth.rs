use serde::{Deserialize, Serialize};
use sqlx::FromRow;

/// OAuth provider metadata. No upstream client credential is loaded or serialized.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct OAuthProvider {
    pub id: String,
    pub name: String,
    pub client_id: String,
    pub authorization_url: String,
    pub token_url: String,
    pub user_info_url: String,
    pub scope: String,
    pub redirect_url: String,
    pub active: bool,
    pub created_at: chrono::NaiveDateTime,
    pub updated_at: chrono::NaiveDateTime,
}

/// A credential obtained only for an authorized, current provider exchange.
/// Deliberately not Clone, Serialize or Deserialize; Debug never reveals bytes.
pub(crate) struct OAuthProviderSecret(String);

impl OAuthProviderSecret {
    pub(crate) fn new(value: String) -> Self {
        Self(value)
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for OAuthProviderSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("OAuthProviderSecret([REDACTED])")
    }
}

/// Versioned server-side OAuth authorization state. Only a digest of the
/// independent browser proof is retained; no upstream token or secret is stored.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OAuthAuthorizationTransaction {
    version: u8,
    pub(crate) state: String,
    pub(crate) expires_at: i64,
    provider_id: String,
    provider_updated_at: chrono::NaiveDateTime,
    purpose: OAuthTransactionPurpose,
    browser_digest: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum OAuthTransactionPurpose {
    Login,
    Link {
        user_id: String,
        principal_id: Option<String>,
        organization_id: Option<String>,
        token_id: String,
    },
}

pub(crate) const OAUTH_TRANSACTION_TTL_SECONDS: i64 = 600;

impl OAuthAuthorizationTransaction {
    pub fn new(
        state: String,
        expires_at: i64,
        provider: &OAuthProvider,
        purpose: OAuthTransactionPurpose,
        browser_proof: &str,
    ) -> Self {
        use sha2::{Digest, Sha256};
        Self {
            version: 1,
            state,
            expires_at,
            provider_id: provider.id.clone(),
            provider_updated_at: provider.updated_at,
            purpose,
            browser_digest: hex::encode(Sha256::digest(browser_proof.as_bytes())),
        }
    }

    /// Return the canonical state identifier used as the transaction key.
    pub fn state(&self) -> &str {
        &self.state
    }

    /// Return the Unix expiry used by storage backends and cleanup jobs.
    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }

    pub(crate) fn valid_at(&self, state: &str, now: i64) -> bool {
        self.version == 1
            && self.state == state
            && canonical_oauth_state(state).is_some()
            && self.expires_at > now
            && self.expires_at <= now.saturating_add(OAUTH_TRANSACTION_TTL_SECONDS)
            && !self.provider_id.is_empty()
            && valid_browser_proof(&self.browser_digest)
    }

    pub(crate) fn matches_context(
        &self,
        provider: &OAuthProvider,
        purpose: &OAuthTransactionPurpose,
        browser_proof: &str,
    ) -> bool {
        use sha2::{Digest, Sha256};
        if !provider.active
            || self.provider_id != provider.id
            || self.provider_updated_at != provider.updated_at
            || &self.purpose != purpose
            || !valid_browser_proof(browser_proof)
        {
            return false;
        }
        let digest = hex::encode(Sha256::digest(browser_proof.as_bytes()));
        // Compare the fixed-size digest without early exit on unequal bytes.
        self.browser_digest.len() == digest.len()
            && self
                .browser_digest
                .as_bytes()
                .iter()
                .zip(digest.as_bytes())
                .fold(0_u8, |difference, (left, right)| {
                    difference | (left ^ right)
                })
                == 0
    }
}

pub(crate) fn canonical_oauth_state(state: &str) -> Option<uuid::Uuid> {
    let parsed = uuid::Uuid::parse_str(state).ok()?;
    (parsed.to_string() == state && parsed.get_version() == Some(uuid::Version::Random))
        .then_some(parsed)
}

pub(crate) fn valid_browser_proof(proof: &str) -> bool {
    proof.len() == 64
        && proof
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// 创建OAuth提供商的请求
#[derive(Deserialize)]
pub struct CreateOAuthProviderRequest {
    pub name: String,
    pub client_id: String,
    pub client_secret: String,
    pub authorization_url: String,
    pub token_url: String,
    pub user_info_url: String,
    pub scope: String,
    pub redirect_url: String,
}

/// 更新OAuth提供商的请求
#[derive(Deserialize)]
pub struct UpdateOAuthProviderRequest {
    pub name: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub authorization_url: Option<String>,
    pub token_url: Option<String>,
    pub user_info_url: Option<String>,
    pub scope: Option<String>,
    pub redirect_url: Option<String>,
    pub active: Option<bool>,
}

// Avoid formatting any request input: even a malformed URL can contain a credential.
impl std::fmt::Debug for CreateOAuthProviderRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CreateOAuthProviderRequest([REDACTED])")
    }
}

impl std::fmt::Debug for UpdateOAuthProviderRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("UpdateOAuthProviderRequest([REDACTED])")
    }
}

/// Internal OAuth account metadata; persisted legacy token values are not loaded.
#[derive(Debug, Clone, FromRow)]
pub struct UserOAuthAccount {
    pub id: String,
    pub user_id: String,
    pub provider_id: String,
    pub provider_user_id: String,
    pub provider_username: Option<String>,
    pub provider_email: Option<String>,
    /// Historical expiry metadata, if retained from an older version.
    pub token_expires_at: Option<chrono::NaiveDateTime>,
    pub linked_at: chrono::NaiveDateTime,
    pub last_login_at: Option<chrono::NaiveDateTime>,
}

/// Public account metadata. The internal row is deliberately not serializable.
#[derive(Debug, Serialize)]
pub struct UserOAuthAccountResponse {
    pub id: String,
    pub user_id: String,
    pub provider_id: String,
    pub provider_user_id: String,
    pub provider_username: Option<String>,
    pub provider_email: Option<String>,
    pub token_expires_at: Option<chrono::NaiveDateTime>,
    pub linked_at: chrono::NaiveDateTime,
    pub last_login_at: Option<chrono::NaiveDateTime>,
}

impl From<UserOAuthAccount> for UserOAuthAccountResponse {
    fn from(account: UserOAuthAccount) -> Self {
        Self {
            id: account.id,
            user_id: account.user_id,
            provider_id: account.provider_id,
            provider_user_id: account.provider_user_id,
            provider_username: account.provider_username,
            provider_email: account.provider_email,
            token_expires_at: account.token_expires_at,
            linked_at: account.linked_at,
            last_login_at: account.last_login_at,
        }
    }
}

/// OAuth用户信息（从提供商获取）
#[derive(Debug, Deserialize)]
pub struct OAuthUserInfo {
    pub id: String,
    pub login: Option<String>,
    pub email: Option<String>,
    pub name: Option<String>,
    pub avatar_url: Option<String>,
}

/// OAuth token响应
#[derive(Debug, Deserialize)]
pub struct OAuthTokenResponse {
    pub access_token: String,
    pub token_type: Option<String>,
    pub scope: Option<String>,
    pub expires_in: Option<i64>,
}

/// OAuth授权URL查询参数
#[derive(Debug, Deserialize)]
pub struct OAuthAuthorizeQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

/// 关联OAuth账户的请求
#[derive(Debug, Deserialize)]
pub struct LinkOAuthAccountRequest {
    pub provider: String,
    pub code: String,
    pub state: Option<String>,
}

/// OAuth登录响应
#[derive(Debug, Serialize)]
pub struct OAuthLoginResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: i64,
    // Reserved for a Keylo-issued refresh token. Legacy OAuth login currently
    // does not create a refresh session; this field must remain null.
    pub refresh_token: Option<String>,
    pub user: OAuthUserResponse,
}

/// OAuth用户响应
#[derive(Debug, Serialize)]
pub struct OAuthUserResponse {
    pub id: String,
    pub username: Option<String>,
    pub email: Option<String>,
    pub linked_providers: Vec<String>,
}

#[cfg(test)]
mod provider_credential_tests {
    use super::*;

    #[test]
    fn provider_credentials_and_requests_have_redacted_debug() {
        let sentinel = "synthetic-provider-debug-secret";
        let secret = OAuthProviderSecret::new(sentinel.to_owned());
        assert!(!format!("{secret:?}").contains(sentinel));
        assert!(secret.expose() == sentinel);
        let create: CreateOAuthProviderRequest = serde_json::from_value(serde_json::json!({
            "name": "fixture",
            "client_id": "client",
            "client_secret": sentinel,
            "authorization_url": "https://idp.example.test/authorize",
            "token_url": "https://idp.example.test/token",
            "user_info_url": "https://idp.example.test/userinfo",
            "scope": "profile",
            "redirect_url": "https://keylo.example.test/callback"
        }))
        .unwrap();
        let update: UpdateOAuthProviderRequest = serde_json::from_value(serde_json::json!({
            "client_secret": sentinel
        }))
        .unwrap();
        assert!(!format!("{create:?}").contains(sentinel));
        assert!(!format!("{update:?}").contains(sentinel));
    }
}
