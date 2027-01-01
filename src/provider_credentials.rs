//! Versioned authenticated encryption for upstream provider client credentials.
//!
//! This module is a pure primitive. It does not load process configuration,
//! access a database, change startup policy, or migrate any stored credentials.

use aes_gcm::{
    aead::{
        rand_core::{OsRng, RngCore},
        Aead, KeyInit, Payload,
    },
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;
use std::{collections::BTreeMap, fmt};

pub(crate) const MAX_CONFIG_BYTES: usize = 8192;
const MAX_KEYS: usize = 8;
pub(crate) const MAX_PROVIDER_ID_BYTES: usize = 256;
pub(crate) const MAX_SECRET_BYTES: usize = 4096;
pub(crate) const MAX_ENVELOPE_BYTES: usize = 5600;
const AAD_DOMAIN: &[u8] = b"keylo/provider-client-secret/v1";
const PREFIX: &str = "provider-secret";
const VERSION: &str = "v1";

/// The storage domains cannot decrypt one another's credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderCredentialDomain {
    LegacyOAuth,
    OidcUpstream,
}

impl ProviderCredentialDomain {
    fn identifier(self) -> &'static [u8] {
        match self {
            Self::LegacyOAuth => b"legacy-oauth",
            Self::OidcUpstream => b"oidc-upstream",
        }
    }
}

/// Stable diagnostics. Never retain or format secret input or parser details.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderCredentialError {
    ConfigTooLarge,
    MalformedConfig,
    UnsupportedVersion,
    InvalidKeyId,
    InvalidKeyMaterial,
    InvalidKeyCount,
    DuplicateKeyId,
    DuplicateKeyMaterial,
    MissingActiveKey,
    UnknownKey,
    InvalidProviderId,
    SecretTooLarge,
    InvalidEnvelope,
    EntropyUnavailable,
    EncryptionFailed,
    AuthenticationFailed,
    InvalidSecretEncoding,
}

impl fmt::Display for ProviderCredentialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ConfigTooLarge => "Provider keyring configuration exceeds size limit",
            Self::MalformedConfig => "Invalid provider keyring configuration",
            Self::UnsupportedVersion => "Unsupported provider credential format version",
            Self::InvalidKeyId => "Invalid provider credential key identifier",
            Self::InvalidKeyMaterial => "Invalid provider credential key material",
            Self::InvalidKeyCount => "Invalid provider keyring key count",
            Self::DuplicateKeyId => "Duplicate provider credential key identifier",
            Self::DuplicateKeyMaterial => "Duplicate provider credential key material",
            Self::MissingActiveKey => "Provider keyring active key is missing",
            Self::UnknownKey => "Unknown provider credential key",
            Self::InvalidProviderId => "Invalid immutable provider identifier",
            Self::SecretTooLarge => "Provider credential exceeds size limit",
            Self::InvalidEnvelope => "Invalid provider credential envelope",
            Self::EntropyUnavailable => "Provider credential randomness unavailable",
            Self::EncryptionFailed => "Provider credential encryption failed",
            Self::AuthenticationFailed => "Provider credential authentication failed",
            Self::InvalidSecretEncoding => "Invalid provider credential text encoding",
        })
    }
}

impl std::error::Error for ProviderCredentialError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireKeyring {
    version: u8,
    active_key_id: String,
    keys: Vec<WireKey>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireKey {
    key_id: String,
    key: String,
}

/// In-memory keyring: only the declared active key encrypts, and only the
/// exact key identifier stored in an envelope may decrypt it.
pub struct ProviderKeyring {
    active: String,
    keys: BTreeMap<String, [u8; 32]>,
}

impl fmt::Debug for ProviderKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderKeyring")
            .field("key_count", &self.keys.len())
            .field("material", &"[REDACTED]")
            .finish()
    }
}

/// An authenticated UTF-8 credential. Deliberately not Clone or serializable.
/// The caller must explicitly expose it only at its outbound exchange boundary.
pub struct ProviderCredentialSecret(String);

impl ProviderCredentialSecret {
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub(crate) fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Debug for ProviderCredentialSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProviderCredentialSecret([REDACTED])")
    }
}

fn valid_key_id(value: &str) -> bool {
    (1..=32).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        })
}

fn canonical_decode(value: &str) -> Option<Vec<u8>> {
    let decoded = URL_SAFE_NO_PAD.decode(value).ok()?;
    (URL_SAFE_NO_PAD.encode(&decoded) == value).then_some(decoded)
}

// Four length-prefixed byte strings prevent ambiguous concatenation. The
// immutable provider ID, domain, format, and key ID are authenticated.
fn associated_data(
    domain: ProviderCredentialDomain,
    provider_id: &str,
    key_id: &str,
) -> Result<Vec<u8>, ProviderCredentialError> {
    if provider_id.is_empty()
        || provider_id.len() > MAX_PROVIDER_ID_BYTES
        || provider_id.chars().any(char::is_control)
    {
        return Err(ProviderCredentialError::InvalidProviderId);
    }
    let mut aad = Vec::new();
    for field in [
        AAD_DOMAIN,
        domain.identifier(),
        provider_id.as_bytes(),
        key_id.as_bytes(),
    ] {
        // Each field is already bounded by the contract.
        aad.extend_from_slice(&(field.len() as u32).to_be_bytes());
        aad.extend_from_slice(field);
    }
    Ok(aad)
}

impl ProviderKeyring {
    /// Strictly parse bounded version-1 JSON. No generated key, implicit
    /// selection, legacy key format, or fallback is accepted.
    pub fn parse(raw: &[u8]) -> Result<Self, ProviderCredentialError> {
        use ProviderCredentialError::*;
        if raw.len() > MAX_CONFIG_BYTES {
            return Err(ConfigTooLarge);
        }
        let wire: WireKeyring = serde_json::from_slice(raw).map_err(|_| MalformedConfig)?;
        if wire.version != 1 {
            return Err(UnsupportedVersion);
        }
        if !valid_key_id(&wire.active_key_id) {
            return Err(InvalidKeyId);
        }
        if wire.keys.is_empty() || wire.keys.len() > MAX_KEYS {
            return Err(InvalidKeyCount);
        }
        let mut keys = BTreeMap::new();
        for entry in wire.keys {
            if !valid_key_id(&entry.key_id) {
                return Err(InvalidKeyId);
            }
            if keys.contains_key(&entry.key_id) {
                return Err(DuplicateKeyId);
            }
            let bytes = canonical_decode(&entry.key).ok_or(InvalidKeyMaterial)?;
            let key: [u8; 32] = bytes.try_into().map_err(|_| InvalidKeyMaterial)?;
            if keys.values().any(|existing| existing == &key) {
                return Err(DuplicateKeyMaterial);
            }
            keys.insert(entry.key_id, key);
        }
        if !keys.contains_key(&wire.active_key_id) {
            return Err(MissingActiveKey);
        }
        Ok(Self {
            active: wire.active_key_id,
            keys,
        })
    }

    /// Only a nonsecret identifier, for explicit rotation planning.
    pub fn active_key_id(&self) -> &str {
        &self.active
    }

    /// Bind an OIDC management operation without storing a guessable secret hash.
    /// The dedicated domain separates this use from credential encryption.
    pub(crate) fn oidc_operation_digest(&self, content: &[u8]) -> String {
        let key = self.keys.get(&self.active).expect("validated active key");
        let mut derivation =
            <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key");
        derivation.update(b"keylo/oidc-upstream/console-operation-key/v1");
        let derived_key = derivation.finalize().into_bytes();
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(&derived_key).expect("HMAC accepts any key");
        mac.update(content);
        hex::encode(mac.finalize().into_bytes())
    }

    /// Encrypt with the active key and a fresh 96-bit OS-random nonce.
    /// The canonical result is an authenticated versioned envelope.
    pub fn encrypt(
        &self,
        domain: ProviderCredentialDomain,
        provider_id: &str,
        secret: &str,
    ) -> Result<String, ProviderCredentialError> {
        use ProviderCredentialError::*;
        if secret.len() > MAX_SECRET_BYTES {
            return Err(SecretTooLarge);
        }
        let key_id = self.active_key_id();
        let aad = associated_data(domain, provider_id, key_id)?;
        let key = self.keys.get(key_id).ok_or(MissingActiveKey)?;
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| InvalidKeyMaterial)?;
        let mut nonce = [0u8; 12];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| EntropyUnavailable)?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: secret.as_bytes(),
                    aad: &aad,
                },
            )
            .map_err(|_| EncryptionFailed)?;
        Ok(format!(
            "{PREFIX}:{VERSION}:{key_id}:{}:{}",
            URL_SAFE_NO_PAD.encode(nonce),
            URL_SAFE_NO_PAD.encode(ciphertext)
        ))
    }

    /// Authenticate the exact envelope and provider context. Unknown versions,
    /// retired keys, tampering, and plaintext fail closed, without fallback.
    pub fn decrypt(
        &self,
        domain: ProviderCredentialDomain,
        provider_id: &str,
        envelope: &str,
    ) -> Result<ProviderCredentialSecret, ProviderCredentialError> {
        self.decrypt_with_key_id(domain, provider_id, envelope)
            .map(|(secret, _)| secret)
    }

    /// Return the envelope key identifier only after authenticating its value,
    /// domain and provider binding. Rotation never trusts an unverified header.
    pub(crate) fn decrypt_with_key_id<'a>(
        &self,
        domain: ProviderCredentialDomain,
        provider_id: &str,
        envelope: &'a str,
    ) -> Result<(ProviderCredentialSecret, &'a str), ProviderCredentialError> {
        use ProviderCredentialError::*;
        if envelope.len() > MAX_ENVELOPE_BYTES {
            return Err(InvalidEnvelope);
        }
        let mut fields = envelope.split(':');
        let (Some(prefix), Some(version), Some(key_id), Some(nonce), Some(ciphertext), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(InvalidEnvelope);
        };
        if prefix != PREFIX {
            return Err(InvalidEnvelope);
        }
        if version != VERSION {
            return Err(UnsupportedVersion);
        }
        if !valid_key_id(key_id) {
            return Err(InvalidKeyId);
        }
        let aad = associated_data(domain, provider_id, key_id)?;
        let key = self.keys.get(key_id).ok_or(UnknownKey)?;
        let nonce: [u8; 12] = canonical_decode(nonce)
            .ok_or(InvalidEnvelope)?
            .try_into()
            .map_err(|_| InvalidEnvelope)?;
        let ciphertext = canonical_decode(ciphertext).ok_or(InvalidEnvelope)?;
        if !(16..=MAX_SECRET_BYTES + 16).contains(&ciphertext.len()) {
            return Err(InvalidEnvelope);
        }
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| InvalidKeyMaterial)?;
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| AuthenticationFailed)?;
        let secret = String::from_utf8(plaintext).map_err(|_| InvalidSecretEncoding)?;
        Ok((ProviderCredentialSecret(secret), key_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use ProviderCredentialDomain::{LegacyOAuth, OidcUpstream};
    use ProviderCredentialError::*;

    const ID: &str = "fixture-provider";
    const SECRET: &str = "synthetic-provider-credential";
    const VECTOR_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    const VECTOR: &str = "provider-secret:v1:key-a:AAECAwQFBgcICQoL:NHu4b62AtnLubOHu0p0XH66l4leCHiuN-EVyLkf14ZtGqsjXTXfF";

    fn entry(id: &str, byte: u8) -> Value {
        json!({"key_id":id, "key":URL_SAFE_NO_PAD.encode([byte;32])})
    }

    fn config(active: &str, entries: Vec<Value>) -> Value {
        json!({"version":1,"active_key_id":active,"keys":entries})
    }

    fn parse(v: Value) -> Result<ProviderKeyring, ProviderCredentialError> {
        ProviderKeyring::parse(&serde_json::to_vec(&v).unwrap())
    }

    fn ring() -> ProviderKeyring {
        parse(config("key-a", vec![entry("key-a", 7)])).unwrap()
    }

    #[test]
    fn validates_config_and_redacts_diagnostics() {
        let r = ring();
        assert_eq!(r.active_key_id(), "key-a");
        assert!(!format!("{r:?}").contains(&URL_SAFE_NO_PAD.encode([7; 32])));
        assert_eq!(
            parse(config("key-b", vec![entry("key-a", 7)])).unwrap_err(),
            MissingActiveKey
        );
        assert_eq!(
            parse(config("key-a", vec![entry("key-a", 7), entry("key-a", 8)])).unwrap_err(),
            DuplicateKeyId
        );
        assert_eq!(
            parse(config("key-a", vec![entry("key-a", 7), entry("key-b", 7)])).unwrap_err(),
            DuplicateKeyMaterial
        );
        assert_eq!(parse(config("key-a", vec![])).unwrap_err(), InvalidKeyCount);
        let many = (0..9).map(|i| entry(&format!("key-{i}"), i)).collect();
        assert_eq!(parse(config("key-0", many)).unwrap_err(), InvalidKeyCount);
        assert_eq!(
            ProviderKeyring::parse(&vec![b'x'; MAX_CONFIG_BYTES + 1]).unwrap_err(),
            ConfigTooLarge
        );
    }

    #[test]
    fn rejects_noncanonical_material_and_invalid_ids() {
        for bad in [
            URL_SAFE_NO_PAD.encode([7; 31]),
            URL_SAFE_NO_PAD.encode([7; 33]),
            format!("{}=", URL_SAFE_NO_PAD.encode([7; 32])),
            "bad!".to_owned(),
            String::new(),
        ] {
            assert_eq!(
                parse(config("key-a", vec![json!({"key_id":"key-a","key":bad})])).unwrap_err(),
                InvalidKeyMaterial
            );
        }
        for id in ["", "UPPER", "invalid:key", "a b", "你好", &"a".repeat(33)] {
            assert_eq!(
                parse(config(id, vec![entry(id, 7)])).unwrap_err(),
                InvalidKeyId
            );
        }
    }

    #[test]
    fn rejects_schema_drift_and_duplicate_json_fields() {
        let mut v = config("key-a", vec![entry("key-a", 7)]);
        v["version"] = json!(2);
        assert_eq!(parse(v).unwrap_err(), UnsupportedVersion);
        let mut v = config("key-a", vec![entry("key-a", 7)]);
        v["extra"] = json!(true);
        assert_eq!(parse(v).unwrap_err(), MalformedConfig);
        let mut v = config("key-a", vec![entry("key-a", 7)]);
        v["keys"][0]["extra"] = json!(true);
        assert_eq!(parse(v).unwrap_err(), MalformedConfig);
        for raw in [
            r#"{"version":1,"version":1,"active_key_id":"a","keys":[]}"#,
            r#"{"version":1,"active_key_id":"a","keys":[{"key_id":"a","key_id":"b","key":"x"}]}"#,
        ] {
            assert_eq!(
                ProviderKeyring::parse(raw.as_bytes()).unwrap_err(),
                MalformedConfig
            );
        }
    }

    #[test]
    fn decrypts_independent_aes_gcm_fixture() {
        // Python cryptography AESGCM, fixed synthetic key bytes 0..31,
        // nonce bytes 0..11, and four u32 big-endian length-prefixed AAD fields.
        let r = parse(config(
            "key-a",
            vec![json!({"key_id":"key-a","key":VECTOR_KEY})],
        ))
        .unwrap();
        assert!(r.decrypt(LegacyOAuth, ID, VECTOR).unwrap().expose() == "synthetic-vector-secret");
        assert_eq!(
            r.decrypt(OidcUpstream, ID, VECTOR).unwrap_err(),
            AuthenticationFailed
        );
    }

    #[test]
    fn round_trips_utf8_empty_and_limit_and_uses_fresh_nonces() {
        let r = ring();
        for text in ["", SECRET, "凭据-秘密", &"x".repeat(MAX_SECRET_BYTES)] {
            let envelope = r.encrypt(LegacyOAuth, ID, text).unwrap();
            assert!(envelope.starts_with("provider-secret:v1:key-a:"));
            assert!(r.decrypt(LegacyOAuth, ID, &envelope).unwrap().expose() == text);
        }
        let mut nonces = std::collections::BTreeSet::new();
        for _ in 0..64 {
            let envelope = r.encrypt(LegacyOAuth, ID, SECRET).unwrap();
            assert!(!envelope.contains(SECRET));
            assert!(nonces.insert(envelope.split(':').nth(3).unwrap().to_owned()));
            let recovered = r.decrypt(LegacyOAuth, ID, &envelope).unwrap();
            assert!(!format!("{recovered:?}").contains(SECRET));
        }
    }

    #[test]
    fn rejects_cross_provider_domain_and_key_id() {
        let r = parse(config("key-a", vec![entry("key-a", 7), entry("key-b", 8)])).unwrap();
        let e = r.encrypt(LegacyOAuth, ID, SECRET).unwrap();
        assert_eq!(
            r.decrypt(LegacyOAuth, "other-provider", &e).unwrap_err(),
            AuthenticationFailed
        );
        assert_eq!(
            r.decrypt(OidcUpstream, ID, &e).unwrap_err(),
            AuthenticationFailed
        );
        let substituted = e.replacen(":key-a:", ":key-b:", 1);
        assert_eq!(
            r.decrypt(LegacyOAuth, ID, &substituted).unwrap_err(),
            AuthenticationFailed
        );
        let wrong = parse(config("key-a", vec![entry("key-a", 8)])).unwrap();
        assert_eq!(
            wrong.decrypt(LegacyOAuth, ID, &e).unwrap_err(),
            AuthenticationFailed
        );
    }

    #[test]
    fn rejects_tampering_plaintext_noncanonical_and_overlong_envelopes() {
        let r = ring();
        let e = r.encrypt(LegacyOAuth, ID, SECRET).unwrap();
        let mut parts: Vec<_> = e.split(':').map(str::to_owned).collect();
        let mut ciphertext = canonical_decode(&parts[4]).unwrap();
        ciphertext[0] ^= 1;
        parts[4] = URL_SAFE_NO_PAD.encode(ciphertext);
        assert_eq!(
            r.decrypt(LegacyOAuth, ID, &parts.join(":")).unwrap_err(),
            AuthenticationFailed
        );
        let mut parts: Vec<_> = e.split(':').map(str::to_owned).collect();
        let mut nonce = canonical_decode(&parts[3]).unwrap();
        nonce[0] ^= 1;
        parts[3] = URL_SAFE_NO_PAD.encode(nonce);
        assert_eq!(
            r.decrypt(LegacyOAuth, ID, &parts.join(":")).unwrap_err(),
            AuthenticationFailed
        );
        for malformed in [
            SECRET.to_owned(),
            format!("{e}:extra"),
            format!("{e}="),
            e.replacen("provider-secret:", "other:", 1),
            "x".repeat(MAX_ENVELOPE_BYTES + 1),
        ] {
            assert_eq!(
                r.decrypt(LegacyOAuth, ID, &malformed).unwrap_err(),
                InvalidEnvelope
            );
        }
        assert_eq!(
            r.decrypt(LegacyOAuth, ID, &e.replacen(":v1:", ":v2:", 1))
                .unwrap_err(),
            UnsupportedVersion
        );
        assert_eq!(
            r.decrypt(LegacyOAuth, ID, &e.replacen(":key-a:", ":missing:", 1))
                .unwrap_err(),
            UnknownKey
        );
    }

    #[test]
    fn rejects_invalid_context_and_secret_size() {
        let r = ring();
        let e = r.encrypt(LegacyOAuth, ID, SECRET).unwrap();
        for id in ["", "bad\nid", &"a".repeat(MAX_PROVIDER_ID_BYTES + 1)] {
            assert_eq!(
                r.encrypt(LegacyOAuth, id, SECRET).unwrap_err(),
                InvalidProviderId
            );
            assert_eq!(
                r.decrypt(LegacyOAuth, id, &e).unwrap_err(),
                InvalidProviderId
            );
        }
        assert_eq!(
            r.encrypt(LegacyOAuth, ID, &"x".repeat(MAX_SECRET_BYTES + 1))
                .unwrap_err(),
            SecretTooLarge
        );
    }

    #[test]
    fn rotation_requires_explicit_retention_and_never_guesses_key() {
        let old = ring();
        let next = parse(config("key-b", vec![entry("key-a", 7), entry("key-b", 8)])).unwrap();
        let retired = parse(config("key-b", vec![entry("key-b", 8)])).unwrap();
        let historical = old.encrypt(LegacyOAuth, ID, SECRET).unwrap();
        assert!(next.decrypt(LegacyOAuth, ID, &historical).unwrap().expose() == SECRET);
        assert_eq!(
            retired.decrypt(LegacyOAuth, ID, &historical).unwrap_err(),
            UnknownKey
        );
        let current = next.encrypt(LegacyOAuth, ID, SECRET).unwrap();
        assert!(current.starts_with("provider-secret:v1:key-b:"));
        assert!(retired.decrypt(LegacyOAuth, ID, &current).unwrap().expose() == SECRET);
        assert_eq!(
            old.decrypt(LegacyOAuth, ID, &current).unwrap_err(),
            UnknownKey
        );
        // The same actual key under a different ID cannot authenticate old AAD.
        let renamed = parse(config("key-b", vec![entry("key-b", 7)])).unwrap();
        assert_eq!(
            renamed
                .decrypt(
                    LegacyOAuth,
                    ID,
                    &historical.replacen(":key-a:", ":key-b:", 1)
                )
                .unwrap_err(),
            AuthenticationFailed
        );
    }
}
