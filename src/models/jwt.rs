use crate::config::Config;
use crate::errors::AuthError;
use crate::state::AppState;
use axum::extract::FromRequestParts;
use axum::RequestPartsExt;
use axum_extra::headers::authorization::Bearer;
use axum_extra::headers::Authorization;
use axum_extra::TypedHeader;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use http::request::Parts;
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fmt::Display;
use std::sync::{Arc, RwLock};
use tracing::warn;

/// Audience for tokens issued to access the Keylo API.
pub const KEYLO_API_AUDIENCE: &str = "keylo";

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    /// Subject：身份主体
    /// user:xxx | client:xxx
    pub sub: String,

    /// User ID（users表主键）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,

    /// Keylo 2.0 unified Principal ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,

    /// Keylo 2.0 Principal type: user | service | client.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal_type: Option<String>,

    /// Active organization context selected after a live membership check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,

    /// Tenant context derived from the active organization membership.
    ///
    /// This field is optional for compatibility with tokens issued before the
    /// Tenant context rollout. New organization-scoped tokens always carry
    /// the database-derived value; callers must never accept a client-supplied
    /// value without rechecking the membership and organization mapping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,

    /// One-time customer-support grant that bounds a dedicated support token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub customer_support_grant_id: Option<String>,

    /// Issuer：签发方
    pub iss: String,

    /// Audience：token 适用对象
    /// keylo | crawler | a configured resource audience
    pub aud: String,

    /// Scope：权限集合（核心）
    pub scope: Vec<String>,

    /// Role：授权角色
    #[serde(default, deserialize_with = "deserialize_roles")]
    pub role: Vec<String>,

    /// Token 类型：access_token 或 refresh_token
    pub token_type: String,

    /// The token is limited to the password-change recovery flow.
    #[serde(default, skip_serializing_if = "is_false")]
    pub password_change_required: bool,

    /// Expiration time (unix timestamp)
    pub exp: i64,

    /// Issued at
    pub iat: i64,

    /// JWT ID（为吊销、审计预留）
    pub jti: String,
}

impl Display for Claims {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Sub: {}\nScop: {:?}\nRole: {:?}",
            self.sub, self.scope, self.role
        )
    }
}

impl Claims {
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scope.iter().any(|value| value == scope)
    }

    pub fn has_audience(&self, audience: &str) -> bool {
        self.aud == audience || self.aud == "*"
    }

    pub fn has_role(&self, role: &str) -> bool {
        self.role.iter().any(|value| value == role)
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RolesField {
    One(String),
    Many(Vec<String>),
}

fn deserialize_roles<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let parsed = Option::<RolesField>::deserialize(deserializer)?;
    Ok(match parsed {
        Some(RolesField::One(value)) => vec![value],
        Some(RolesField::Many(values)) => values,
        None => Vec::new(),
    })
}

impl FromRequestParts<AppState> for Claims {
    type Rejection = AuthError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(claims) = parts.extensions.get::<Claims>() {
            return Ok(claims.clone());
        }

        let TypedHeader(Authorization(bearer)) = parts
            .extract::<TypedHeader<Authorization<Bearer>>>()
            .await
            .map_err(|_| AuthError::InvalidToken)?;

        state.jwt_keys.decode_token(bearer.token())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(rename = "use")]
    pub use_: String,
    pub alg: String,
    pub kid: String,
    pub n: String,
    pub e: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwksDocument {
    pub keys: Vec<Jwk>,
}

#[derive(Clone)]
struct KeyPair {
    key_id: String,
    private_key_pem: Option<String>,
    public_key_pem: String,
    encoding: Option<EncodingKey>,
    decoding: DecodingKey,
    jwk: Jwk,
    expires_at: Option<i64>,
}

/// 固定时钟下判断 key 是否仍可用于验证。到期时刻本身不可用。
pub(crate) fn jwt_key_is_live_at(expires_at: Option<i64>, now: i64) -> bool {
    match expires_at {
        Some(expires_at) => expires_at > now,
        None => true,
    }
}

/// 固定时钟下判断 passive kid 是否可以参与验签。
pub(crate) fn jwt_passive_key_matches(
    requested_kid: &str,
    key_id: &str,
    expires_at: Option<i64>,
    now: i64,
) -> bool {
    requested_kid == key_id && jwt_key_is_live_at(expires_at, now)
}

impl KeyPair {
    fn from_pem(
        key_id: String,
        private_key_pem: Option<&str>,
        public_key_pem: &str,
        expires_at: Option<i64>,
    ) -> Result<Self, String> {
        let decoding = DecodingKey::from_rsa_pem(public_key_pem.as_bytes())
            .map_err(|err| format!("invalid RSA public key: {err}"))?;
        let public_key = RsaPublicKey::from_public_key_pem(public_key_pem)
            .map_err(|err| format!("failed to parse RSA public key for JWKS: {err}"))?;
        let encoding = private_key_pem
            .map(|pem| {
                // Parsing each half separately does not establish that it is a pair.
                let private = RsaPrivateKey::from_pkcs8_pem(pem)
                    .or_else(|_| RsaPrivateKey::from_pkcs1_pem(pem))
                    .map_err(|_| "invalid RSA private key".to_string())?;
                if private.n() != public_key.n() || private.e() != public_key.e() {
                    return Err("JWT RSA private and public keys do not match".to_string());
                }
                EncodingKey::from_rsa_pem(pem.as_bytes())
                    .map_err(|err| format!("invalid RSA private key: {err}"))
            })
            .transpose()?;
        Ok(Self {
            key_id: key_id.clone(),
            private_key_pem: private_key_pem.map(str::to_string),
            public_key_pem: public_key_pem.to_string(),
            encoding,
            decoding,
            jwk: Jwk {
                kty: "RSA".to_string(),
                use_: "sig".to_string(),
                alg: "RS256".to_string(),
                kid: key_id,
                n: URL_SAFE_NO_PAD.encode(public_key.n().to_bytes_be()),
                e: URL_SAFE_NO_PAD.encode(public_key.e().to_bytes_be()),
            },
            expires_at,
        })
    }

    fn is_live(&self, now: i64) -> bool {
        jwt_key_is_live_at(self.expires_at, now)
    }
}

#[derive(Clone)]
pub struct Keys {
    active: Arc<RwLock<KeyPair>>,
    passive: Arc<RwLock<Vec<KeyPair>>>,
    lifecycle: Arc<tokio::sync::Mutex<()>>,
    algorithm: Algorithm,
    issuer: String,
    audiences: Vec<String>,
}

impl Keys {
    /// Load the active signer and any configured passive verifier from startup configuration.
    pub fn from_config(config: &Config) -> Result<Self, String> {
        crate::jwt_key_storage::ensure_no_pending(&config.jwt_key_id_path).map_err(|_| {
            "JWT key persistence requires operator recovery before startup".to_string()
        })?;
        let active = KeyPair::from_pem(
            config.jwt_key_id.clone(),
            Some(&config.jwt_private_key_pem),
            &config.jwt_public_key_pem,
            None,
        )?;
        let passive = match (
            config.jwt_passive_key_id.as_deref(),
            config.jwt_passive_public_key_pem.as_deref(),
            config.jwt_passive_key_expires_at,
        ) {
            (Some(key_id), Some(public_key_pem), Some(expires_at))
                if expires_at > chrono::Utc::now().timestamp() =>
            {
                if key_id == active.key_id {
                    return Err("JWT passive key id must differ from active key id".to_string());
                }
                vec![KeyPair::from_pem(
                    key_id.to_string(),
                    config.jwt_passive_private_key_pem.as_deref(),
                    public_key_pem,
                    Some(expires_at),
                )?]
            }
            (Some(_), Some(_), Some(_)) => Vec::new(),
            (None, None, None) => Vec::new(),
            _ => {
                return Err(
                    "JWT passive key requires key id, public key, and absolute expiry".to_string(),
                )
            }
        };
        Ok(Self {
            active: Arc::new(RwLock::new(active)),
            passive: Arc::new(RwLock::new(passive)),
            lifecycle: Arc::new(tokio::sync::Mutex::new(())),
            algorithm: Algorithm::RS256,
            issuer: config.jwt_issuer.clone(),
            audiences: config.jwt_audiences.clone(),
        })
    }

    /// Serialize administrative key lifecycle operations across cloned request state.
    /// The caller holds this guard from state inspection through persistence and publication.
    pub(crate) async fn lock_lifecycle(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.lifecycle.lock().await
    }

    pub fn sign_token<T: Serialize>(&self, claims: &T) -> Result<String, AuthError> {
        let mut header = Header::new(self.algorithm);
        let active = self.active.read().map_err(|_| AuthError::TokenCreation)?;
        header.kid = Some(active.key_id.clone());
        let encoding = active.encoding.as_ref().ok_or(AuthError::TokenCreation)?;
        encode(&header, claims, encoding).map_err(|_| AuthError::TokenCreation)
    }

    pub fn jwks(&self) -> JwksDocument {
        let now = chrono::Utc::now().timestamp();
        let active = self.active.read().expect("JWT active key lock poisoned");
        let passive = self.passive.read().expect("JWT passive key lock poisoned");
        let mut keys = vec![active.jwk.clone()];
        keys.extend(
            passive
                .iter()
                .filter(|key| key.is_live(now))
                .map(|key| key.jwk.clone()),
        );
        JwksDocument { keys }
    }

    pub fn active_key_id(&self) -> String {
        self.active
            .read()
            .expect("JWT active key lock poisoned")
            .key_id
            .clone()
    }

    pub fn active_key_material(&self) -> (String, String) {
        let active = self.active.read().expect("JWT active key lock poisoned");
        (
            active
                .private_key_pem
                .clone()
                .expect("JWT active key must retain private material"),
            active.public_key_pem.clone(),
        )
    }

    pub fn passive_key_material(&self, key_id: &str) -> Option<(String, String)> {
        self.passive
            .read()
            .expect("JWT passive key lock poisoned")
            .iter()
            .find(|key| key.key_id == key_id && key.is_live(chrono::Utc::now().timestamp()))
            .and_then(|key| Some((key.private_key_pem.clone()?, key.public_key_pem.clone())))
    }

    pub fn passive_key_ids(&self) -> Vec<String> {
        self.passive
            .read()
            .expect("JWT passive key lock poisoned")
            .iter()
            .filter(|key| key.is_live(chrono::Utc::now().timestamp()))
            .map(|key| key.key_id.clone())
            .collect()
    }

    /// Promote a new signing pair and retain the previous pair for verification overlap.
    pub fn rotate(
        &self,
        key_id: &str,
        private_key_pem: &str,
        public_key_pem: &str,
        overlap_seconds: i64,
    ) -> Result<(), String> {
        let expires_at = chrono::Utc::now().timestamp() + overlap_seconds;
        self.rotate_at(key_id, private_key_pem, public_key_pem, expires_at)
    }

    /// Promote a new signer with an explicitly persisted absolute passive expiry.
    pub fn rotate_at(
        &self,
        key_id: &str,
        private_key_pem: &str,
        public_key_pem: &str,
        passive_expires_at: i64,
    ) -> Result<(), String> {
        self.rotate_at_with_persistence(
            key_id,
            private_key_pem,
            public_key_pem,
            passive_expires_at,
            || Ok(()),
        )
    }

    /// Validate and prepare the complete in-memory transition before persistence.
    /// Hold both locks until persistence succeeds; publication cannot fail afterward.
    pub(crate) fn rotate_at_with_persistence(
        &self,
        key_id: &str,
        private_key_pem: &str,
        public_key_pem: &str,
        passive_expires_at: i64,
        persist: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        if key_id.trim().is_empty() {
            return Err("JWT key id must not be empty".to_string());
        }
        if passive_expires_at <= chrono::Utc::now().timestamp() {
            return Err("JWT passive key expiry must be in the future".to_string());
        }
        let mut active = self
            .active
            .write()
            .map_err(|_| "JWT active key lock poisoned".to_string())?;
        if active.key_id == key_id {
            return Err("JWT key id must differ from the active key".to_string());
        }
        let mut previous = active.clone();
        previous.expires_at = Some(passive_expires_at);
        let next = KeyPair::from_pem(
            key_id.to_string(),
            Some(private_key_pem),
            public_key_pem,
            None,
        )?;
        let mut passive = self
            .passive
            .write()
            .map_err(|_| "JWT passive key lock poisoned".to_string())?;
        if passive
            .iter()
            .any(|key| key.key_id == key_id && key.is_live(chrono::Utc::now().timestamp()))
        {
            return Err("JWT key id must differ from a live passive key".to_string());
        }
        persist()?;
        *active = next;
        *passive = vec![previous];
        Ok(())
    }

    /// Retire one passive key before its normal overlap expiry.
    pub fn retire_passive(&self, key_id: &str) -> bool {
        self.retire_with_persistence(key_id, || Ok(()))
            .expect("JWT passive key lock poisoned")
    }

    pub(crate) fn retire_with_persistence(
        &self,
        key_id: &str,
        persist: impl FnOnce() -> Result<(), String>,
    ) -> Result<bool, String> {
        let mut passive = self
            .passive
            .write()
            .map_err(|_| "JWT passive key lock poisoned".to_string())?;
        if !passive.iter().any(|key| key.key_id == key_id) {
            return Ok(false);
        }
        persist()?;
        passive.retain(|key| key.key_id != key_id);
        Ok(true)
    }

    /// Restore the passive private key as the signer while retaining the current signer for overlap.
    pub fn rollback(&self, key_id: &str, overlap_seconds: i64) -> Result<(), String> {
        self.rollback_at(key_id, chrono::Utc::now().timestamp() + overlap_seconds)
    }

    /// Restore a retained passive key with an explicitly persisted absolute expiry.
    pub fn rollback_at(&self, key_id: &str, passive_expires_at: i64) -> Result<(), String> {
        self.rollback_at_with_persistence(key_id, passive_expires_at, || Ok(()))
    }

    pub(crate) fn rollback_at_with_persistence(
        &self,
        key_id: &str,
        passive_expires_at: i64,
        persist: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        if passive_expires_at <= chrono::Utc::now().timestamp() {
            return Err("JWT passive key expiry must be in the future".to_string());
        }
        let mut active = self
            .active
            .write()
            .map_err(|_| "JWT active key lock poisoned".to_string())?;
        let mut passive = self
            .passive
            .write()
            .map_err(|_| "JWT passive key lock poisoned".to_string())?;
        let index = passive
            .iter()
            .position(|key| key.key_id == key_id && key.is_live(chrono::Utc::now().timestamp()))
            .ok_or_else(|| "JWT passive key not found or expired".to_string())?;
        if passive[index].encoding.is_none() {
            return Err("JWT passive key has no private key for rollback".to_string());
        }
        let mut previous = active.clone();
        previous.expires_at = Some(passive_expires_at);
        let mut promoted = passive[index].clone();
        promoted.expires_at = None;
        persist()?;
        *active = promoted;
        passive.clear();
        passive.push(previous);
        Ok(())
    }

    /// Select the active or still-live passive key by JWT `kid` before verifying claims.
    fn decode_with_key<T: DeserializeOwned>(
        &self,
        token: &str,
        validation: &Validation,
    ) -> Result<jsonwebtoken::TokenData<T>, jsonwebtoken::errors::Error> {
        let header = jsonwebtoken::decode_header(token)?;
        let now = chrono::Utc::now().timestamp();
        let active = self.active.read().expect("JWT active key lock poisoned");
        if header.kid.is_none() || header.kid.as_deref() == Some(active.key_id.as_str()) {
            return decode(token, &active.decoding, validation);
        }
        let passive = self.passive.read().expect("JWT passive key lock poisoned");
        let Some(key) = passive.iter().find(|key| {
            header
                .kid
                .as_deref()
                .is_some_and(|kid| jwt_passive_key_matches(kid, &key.key_id, key.expires_at, now))
        }) else {
            return Err(jsonwebtoken::errors::Error::from(ErrorKind::InvalidToken));
        };
        decode(token, &key.decoding, validation)
    }

    pub fn decode_token(&self, token: &str) -> Result<Claims, AuthError> {
        let mut validation = Validation::new(self.algorithm);
        let audiences = self
            .audiences
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        validation.set_audience(&audiences);
        validation.set_issuer(&[self.issuer.as_str()]);

        self.decode_with_key::<Claims>(token, &validation)
            .map(|data| data.claims)
            .map_err(|err| match err.kind() {
                ErrorKind::ExpiredSignature => AuthError::ExpiredToken,
                ErrorKind::InvalidAudience => AuthError::InvalidAudience,
                _ => {
                    match err.kind() {
                        ErrorKind::InvalidToken => warn!("JWT decode failed: invalid token"),
                        ErrorKind::InvalidSignature => {
                            warn!("JWT decode failed: invalid signature")
                        }
                        ErrorKind::InvalidIssuer => warn!("JWT decode failed: invalid issuer"),
                        ErrorKind::InvalidAudience => {
                            warn!("JWT decode failed: invalid audience")
                        }
                        _ => warn!("JWT decode failed: {:?}", err),
                    }
                    AuthError::InvalidToken
                }
            })
    }

    pub fn decode_service_token(
        &self,
        token: &str,
    ) -> Result<crate::models::service::ServiceClaims, AuthError> {
        let mut validation = Validation::new(self.algorithm);
        validation.validate_aud = false;
        validation.set_issuer(&[self.issuer.as_str()]);

        let claims = self
            .decode_with_key::<crate::models::service::ServiceClaims>(token, &validation)
            .map(|data| data.claims)
            .map_err(|err| match err.kind() {
                ErrorKind::ExpiredSignature => AuthError::ExpiredToken,
                _ => AuthError::InvalidToken,
            })?;

        // Ensure aud field is present and non-empty; precise audience enforcement
        // is performed by the middleware layer (ensure_service_claims).
        if claims.aud.trim().is_empty() {
            return Err(AuthError::InvalidToken);
        }

        Ok(claims)
    }

    /// Decode an OIDC access token whose audience is the relying party rather than Keylo's API audience list.
    pub fn decode_oidc_access_token(
        &self,
        token: &str,
        issuer: &str,
    ) -> Result<crate::models::OidcAccessTokenClaims, AuthError> {
        let mut validation = Validation::new(self.algorithm);
        validation.validate_aud = false;
        validation.set_issuer(&[issuer]);
        self.decode_with_key::<crate::models::OidcAccessTokenClaims>(token, &validation)
            .map(|data| data.claims)
            .map_err(|err| match err.kind() {
                ErrorKind::ExpiredSignature => AuthError::ExpiredToken,
                _ => AuthError::InvalidToken,
            })
    }

    /// Like [`decode_service_token`] but also validates that the token's `aud` matches
    /// `expected_audience` at the JWT level, providing defense-in-depth for call sites
    /// that know the expected audience at decode time.
    pub fn decode_service_token_for_audience(
        &self,
        token: &str,
        expected_audience: &str,
    ) -> Result<crate::models::service::ServiceClaims, AuthError> {
        let mut validation = Validation::new(self.algorithm);
        validation.set_audience(&[expected_audience]);
        validation.set_issuer(&[self.issuer.as_str()]);

        self.decode_with_key::<crate::models::service::ServiceClaims>(token, &validation)
            .map(|data| data.claims)
            .map_err(|err| match err.kind() {
                ErrorKind::ExpiredSignature => AuthError::ExpiredToken,
                _ => AuthError::InvalidToken,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
    use rsa::rand_core::OsRng;
    use rsa::RsaPrivateKey;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn sample_claims(state: &AppState) -> Claims {
        Claims {
            sub: "user:rotation-test".to_string(),
            uid: Some("rotation-user".to_string()),
            principal_id: Some("user-rotation-user".to_string()),
            principal_type: Some("user".to_string()),
            organization_id: None,
            tenant_id: None,
            customer_support_grant_id: None,
            password_change_required: false,
            iss: state.config.jwt_issuer.clone(),
            aud: crate::models::KEYLO_API_AUDIENCE.to_string(),
            scope: vec!["read".to_string()],
            role: Vec::new(),
            token_type: "access_token".to_string(),
            exp: chrono::Utc::now().timestamp() + 300,
            iat: chrono::Utc::now().timestamp(),
            jti: "rotation-test-jti".to_string(),
        }
    }

    #[test]
    fn tenant_claim_is_optional_for_old_tokens_and_round_trips_when_present() {
        let state = {
            let _env_guard = crate::config::test_process_env_lock();
            AppState::default()
        };
        let claims = sample_claims(&state);
        let old_payload = serde_json::to_value(&claims).expect("serialize legacy claims");
        let decoded_legacy: Claims =
            serde_json::from_value(old_payload).expect("decode legacy claims without tenant_id");
        assert!(decoded_legacy.tenant_id.is_none());

        let mut tenant_payload = serde_json::to_value(&claims).expect("serialize claims");
        tenant_payload["tenant_id"] = serde_json::json!("tenant-default");
        let decoded_tenant: Claims =
            serde_json::from_value(tenant_payload).expect("decode tenant-scoped claims");
        assert_eq!(decoded_tenant.tenant_id.as_deref(), Some("tenant-default"));
    }

    /// 创建共享 key 目录中的初始 active keyset。
    fn keyset_config(root: &Path) -> Config {
        let mut config = Config::default();
        let path = |name: &str| root.join(name).display().to_string();
        config.jwt_private_key_path = path("private.pem");
        config.jwt_public_key_path = path("public.pem");
        config.jwt_key_id_path = path("key-id");
        config.jwt_passive_private_key_path = path("passive-private.pem");
        config.jwt_passive_public_key_path = path("passive-public.pem");
        config.jwt_passive_key_id_path = path("passive-key-id");
        config.jwt_passive_key_expires_at_path = path("passive-key-expires-at");
        let (private_key, public_key) = crate::config::generate_rsa_key_pair().unwrap();
        config.jwt_private_key_pem = private_key.clone();
        config.jwt_public_key_pem = public_key.clone();
        config.jwt_key_id = "initial".to_string();
        fs::write(&config.jwt_private_key_path, private_key).unwrap();
        fs::write(&config.jwt_public_key_path, public_key).unwrap();
        fs::write(&config.jwt_key_id_path, &config.jwt_key_id).unwrap();
        config
    }

    /// 从共享目录重新读取 active/passive 文件，模拟第二个进程重载。
    fn reload_keyset(config: &Config) -> Config {
        let mut restored = config.clone();
        restored.jwt_private_key_pem = fs::read_to_string(&config.jwt_private_key_path).unwrap();
        restored.jwt_public_key_pem = fs::read_to_string(&config.jwt_public_key_path).unwrap();
        restored.jwt_key_id = fs::read_to_string(&config.jwt_key_id_path).unwrap();
        let read_optional = |path: &str| fs::read_to_string(path).ok();
        restored.jwt_passive_private_key_pem = read_optional(&config.jwt_passive_private_key_path);
        restored.jwt_passive_public_key_pem = read_optional(&config.jwt_passive_public_key_path);
        restored.jwt_passive_key_id = read_optional(&config.jwt_passive_key_id_path);
        restored.jwt_passive_key_expires_at =
            read_optional(&config.jwt_passive_key_expires_at_path)
                .and_then(|value| value.trim().parse().ok());
        restored
    }

    /// 按现有七文件布局持久化一次完整 keyset 变更。
    fn persist_keyset(
        config: &Config,
        active: (&str, &str, &str),
        passive: Option<(&str, &str, &str, &str)>,
    ) -> Result<(), String> {
        let (passive_private, passive_public, passive_id, passive_expiry) = passive
            .map(|value| (Some(value.1), Some(value.2), Some(value.0), Some(value.3)))
            .unwrap_or((None, None, None, None));
        crate::jwt_key_storage::persist(
            config,
            &[
                crate::jwt_key_storage::KeyFileChange {
                    path: &config.jwt_passive_private_key_path,
                    contents: passive_private,
                    private: true,
                },
                crate::jwt_key_storage::KeyFileChange {
                    path: &config.jwt_passive_public_key_path,
                    contents: passive_public,
                    private: false,
                },
                crate::jwt_key_storage::KeyFileChange {
                    path: &config.jwt_passive_key_id_path,
                    contents: passive_id,
                    private: false,
                },
                crate::jwt_key_storage::KeyFileChange {
                    path: &config.jwt_passive_key_expires_at_path,
                    contents: passive_expiry,
                    private: false,
                },
                crate::jwt_key_storage::KeyFileChange {
                    path: &config.jwt_private_key_path,
                    contents: Some(active.1),
                    private: true,
                },
                crate::jwt_key_storage::KeyFileChange {
                    path: &config.jwt_public_key_path,
                    contents: Some(active.2),
                    private: false,
                },
                crate::jwt_key_storage::KeyFileChange {
                    path: &config.jwt_key_id_path,
                    contents: Some(active.0),
                    private: false,
                },
            ],
        )
    }

    #[test]
    fn passive_key_liveness_uses_strict_fixed_clock_boundary() {
        let now = 1_700_000_000;
        assert!(jwt_key_is_live_at(Some(now + 1), now));
        assert!(!jwt_key_is_live_at(Some(now), now));
        assert!(!jwt_key_is_live_at(Some(now - 1), now));
        assert!(jwt_key_is_live_at(None, now));
    }

    #[test]
    fn passive_kid_selection_rejects_unknown_and_retired_keys() {
        let now = 1_700_000_000;
        assert!(jwt_passive_key_matches(
            "passive",
            "passive",
            Some(now + 1),
            now
        ));
        assert!(!jwt_passive_key_matches(
            "unknown",
            "passive",
            Some(now + 1),
            now
        ));
        assert!(!jwt_passive_key_matches(
            "passive",
            "passive",
            Some(now),
            now
        ));
        assert!(!jwt_passive_key_matches(
            "passive",
            "passive",
            Some(now - 1),
            now
        ));
    }

    #[tokio::test]
    async fn claims_extractor_reuses_middleware_claims() {
        let state = {
            let _env_guard = crate::config::test_process_env_lock();
            AppState::default()
        };
        let claims = Claims {
            sub: "user:alice".to_string(),
            uid: Some("user-1".to_string()),
            principal_id: Some("user-user-1".to_string()),
            principal_type: Some("user".to_string()),
            organization_id: None,
            tenant_id: None,
            customer_support_grant_id: None,
            password_change_required: false,
            iss: state.config.jwt_issuer.clone(),
            aud: crate::models::KEYLO_API_AUDIENCE.to_string(),
            scope: vec!["read".to_string(), "write".to_string()],
            role: vec!["user".to_string()],
            token_type: "access".to_string(),
            exp: chrono::Utc::now().timestamp() + 60,
            iat: chrono::Utc::now().timestamp(),
            jti: "test-jti".to_string(),
        };

        let request = http::Request::builder().uri("/").body(()).unwrap();
        let (mut parts, _) = request.into_parts();
        parts.extensions.insert(claims.clone());

        let extracted =
            <Claims as FromRequestParts<AppState>>::from_request_parts(&mut parts, &state)
                .await
                .unwrap();

        assert_eq!(extracted.sub, claims.sub);
        assert_eq!(extracted.uid, claims.uid);
        assert_eq!(extracted.principal_id, claims.principal_id);
        assert_eq!(extracted.jti, claims.jti);
    }

    #[test]
    fn active_passive_rotation_keeps_overlap_and_supports_rollback() {
        let state = AppState::default();
        let keys = state.jwt_keys.clone();
        let old_claims = sample_claims(&state);
        let old_token = keys.sign_token(&old_claims).expect("old token should sign");

        let new_private =
            RsaPrivateKey::new(&mut OsRng, 2048).expect("new RSA key should generate");
        let new_private_pem = new_private
            .to_pkcs8_pem(LineEnding::LF)
            .expect("new private key should encode")
            .to_string();
        let new_public_pem = new_private
            .to_public_key()
            .to_public_key_pem(LineEnding::LF)
            .expect("new public key should encode");

        let old_key_id = keys.active_key_id();
        keys.rotate("rotation-test-next", &new_private_pem, &new_public_pem, 300)
            .expect("rotation should promote a new active key");
        assert_eq!(keys.active_key_id(), "rotation-test-next");
        assert_eq!(keys.passive_key_ids(), vec![old_key_id.clone()]);
        assert_eq!(keys.jwks().keys.len(), 2);
        assert_eq!(keys.decode_token(&old_token).unwrap().sub, old_claims.sub);

        let new_token = keys.sign_token(&old_claims).expect("new token should sign");
        assert_eq!(keys.decode_token(&new_token).unwrap().sub, old_claims.sub);

        keys.rollback(&old_key_id, 300)
            .expect("rollback should use the retained private key");
        assert_eq!(keys.active_key_id(), old_key_id);
        assert_eq!(
            keys.passive_key_ids(),
            vec!["rotation-test-next".to_string()]
        );
        assert_eq!(keys.decode_token(&new_token).unwrap().sub, old_claims.sub);

        assert!(keys.retire_passive("rotation-test-next"));
        assert!(keys.passive_key_ids().is_empty());
        assert!(matches!(
            keys.decode_token(&new_token),
            Err(AuthError::InvalidToken)
        ));
    }

    #[test]
    fn two_key_instances_reload_rotation_overlap_rollback_and_retirement() {
        let root = std::env::temp_dir().join(format!(
            "keylo-k22-keyset-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&root).unwrap();
        struct TempKeysetDir(PathBuf);
        impl Drop for TempKeysetDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _root_guard = TempKeysetDir(root.clone());
        let config = keyset_config(&root);
        let keys_a = Keys::from_config(&config).expect("first key instance should load");
        let mut keys_b =
            Keys::from_config(&reload_keyset(&config)).expect("second key instance should load");
        assert_eq!(keys_b.active_key_id(), "initial");
        let state = AppState::default();
        let old_claims = sample_claims(&state);
        let old_token = keys_a.sign_token(&old_claims).unwrap();
        let old_id = keys_a.active_key_id();
        let (next_private, next_public) = crate::config::generate_rsa_key_pair().unwrap();
        let next_expiry = chrono::Utc::now().timestamp() + 300;
        let next_expiry_text = next_expiry.to_string();

        keys_a
            .rotate_at_with_persistence(
                "k22-next",
                &next_private,
                &next_public,
                next_expiry,
                || {
                    persist_keyset(
                        &config,
                        ("k22-next", &next_private, &next_public),
                        Some((
                            &old_id,
                            &config.jwt_private_key_pem,
                            &config.jwt_public_key_pem,
                            &next_expiry_text,
                        )),
                    )
                },
            )
            .unwrap();
        keys_b = Keys::from_config(&reload_keyset(&config)).unwrap();
        assert_eq!(keys_b.active_key_id(), "k22-next");
        assert_eq!(keys_b.passive_key_ids(), vec![old_id.clone()]);
        assert!(keys_b.decode_token(&old_token).is_ok());
        let next_token = keys_a.sign_token(&old_claims).unwrap();
        assert!(keys_b.decode_token(&old_token).is_ok());
        assert!(keys_b.decode_token(&next_token).is_ok());

        let rollback_expiry = chrono::Utc::now().timestamp() + 300;
        let rollback_expiry_text = rollback_expiry.to_string();
        keys_a
            .rollback_at_with_persistence(&old_id, rollback_expiry, || {
                persist_keyset(
                    &config,
                    (
                        &old_id,
                        &config.jwt_private_key_pem,
                        &config.jwt_public_key_pem,
                    ),
                    Some((
                        "k22-next",
                        &next_private,
                        &next_public,
                        &rollback_expiry_text,
                    )),
                )
            })
            .unwrap();
        keys_b = Keys::from_config(&reload_keyset(&config)).unwrap();
        assert_eq!(keys_b.active_key_id(), old_id);
        assert_eq!(keys_b.passive_key_ids(), vec!["k22-next".to_string()]);
        assert!(keys_b.decode_token(&next_token).is_ok());

        keys_a
            .retire_with_persistence("k22-next", || {
                persist_keyset(
                    &config,
                    (
                        &old_id,
                        &config.jwt_private_key_pem,
                        &config.jwt_public_key_pem,
                    ),
                    None,
                )
            })
            .unwrap();
        keys_b = Keys::from_config(&reload_keyset(&config)).unwrap();
        assert_eq!(keys_b.active_key_id(), old_id);
        assert!(keys_b.passive_key_ids().is_empty());
        assert!(matches!(
            keys_b.decode_token(&next_token),
            Err(AuthError::InvalidToken)
        ));
        assert!(keys_b.decode_token(&old_token).is_ok());
    }

    #[test]
    fn rotation_validates_pair_and_expiry_before_persistence_and_preserves_failed_state() {
        let state = AppState::default();
        let keys = state.jwt_keys.clone();
        let claims = sample_claims(&state);
        let old_token = keys.sign_token(&claims).unwrap();
        let old_jwks = serde_json::to_value(keys.jwks()).unwrap();
        let old_id = keys.active_key_id();
        let (_, old_public) = keys.active_key_material();
        let (new_private, new_public) = crate::config::generate_rsa_key_pair().unwrap();
        let now = chrono::Utc::now().timestamp();

        assert!(keys
            .rotate_at_with_persistence(
                "mismatched-pair",
                &new_private,
                &old_public,
                now + 300,
                || panic!("mismatched RSA pair must not reach persistence"),
            )
            .is_err());
        assert!(keys
            .rotate_at_with_persistence(
                "expired-rotation",
                &new_private,
                &new_public,
                now - 1,
                || panic!("invalid expiry must not reach persistence"),
            )
            .is_err());
        let result = keys.rotate_at_with_persistence(
            "failed-rotation",
            &new_private,
            &new_public,
            now + 300,
            || Err("synthetic persistence failure".to_string()),
        );
        assert_eq!(result.unwrap_err(), "synthetic persistence failure");
        assert_eq!(keys.active_key_id(), old_id);
        assert_eq!(serde_json::to_value(keys.jwks()).unwrap(), old_jwks);
        assert!(keys.decode_token(&old_token).is_ok());
    }

    #[test]
    fn startup_loads_live_passive_key_material_for_verification() {
        let state = AppState::default();
        let (passive_private, passive_public) =
            crate::config::generate_rsa_key_pair().expect("passive key should generate");
        let mut config = state.config.as_ref().clone();
        config.jwt_passive_key_id = Some("startup-passive".to_string());
        config.jwt_passive_private_key_pem = Some(passive_private.clone());
        config.jwt_passive_public_key_pem = Some(passive_public);
        config.jwt_passive_key_expires_at = Some(chrono::Utc::now().timestamp() + 300);

        let keys = Keys::from_config(&config).expect("configured passive key should load");
        assert_eq!(keys.passive_key_ids(), vec!["startup-passive"]);
        assert_eq!(keys.jwks().keys.len(), 2);

        let claims = sample_claims(&state);
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("startup-passive".to_string());
        let passive_token = encode(
            &header,
            &claims,
            &EncodingKey::from_rsa_pem(passive_private.as_bytes())
                .expect("passive private key should encode"),
        )
        .expect("passive token should sign");
        keys.decode_token(&passive_token)
            .expect("startup passive key should verify tokens");
    }

    #[test]
    fn startup_does_not_reactivate_expired_passive_key() {
        let mut config = crate::config::Config::default();
        let (passive_private, passive_public) =
            crate::config::generate_rsa_key_pair().expect("passive key should generate");
        config.jwt_passive_key_id = Some("expired-passive".to_string());
        config.jwt_passive_private_key_pem = Some(passive_private);
        config.jwt_passive_public_key_pem = Some(passive_public);
        config.jwt_passive_key_expires_at = Some(chrono::Utc::now().timestamp() - 1);

        let keys = Keys::from_config(&config).expect("expired passive key should be ignored");
        assert!(keys.passive_key_ids().is_empty());
    }

    #[test]
    fn startup_rejects_passive_key_without_persisted_expiry() {
        let mut config = crate::config::Config::default();
        let (passive_private, passive_public) =
            crate::config::generate_rsa_key_pair().expect("passive key should generate");
        config.jwt_passive_key_id = Some("unknown-expiry".to_string());
        config.jwt_passive_private_key_pem = Some(passive_private);
        config.jwt_passive_public_key_pem = Some(passive_public);

        match Keys::from_config(&config) {
            Ok(_) => panic!("unknown expiry must fail closed"),
            Err(error) => assert!(error.contains("absolute expiry")),
        }
    }
}
