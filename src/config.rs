use crate::provider_credentials::ProviderKeyring;
use crate::provider_keyring_file::{load_optional_provider_keyring, ProviderKeyringFileError};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
#[cfg(test)]
use parking_lot::{ReentrantMutex, ReentrantMutexGuard};
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::rand_core::OsRng;
use rsa::RsaPrivateKey;
use std::env;
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;
#[cfg(test)]
use std::sync::LazyLock;
use std::sync::{Arc, Once};
use urlencoding::encode;

static DOTENV_INIT: Once = Once::new();

const DEFAULT_JWT_ISSUER: &str = "keylo";
const DEFAULT_JWT_KEY_ID: &str = "keylo-rs256-1";
const DEFAULT_JWT_AUDIENCES: &str = "admin-backend,crawler";
const DEFAULT_CORS_ALLOWED_ORIGINS: &str =
    "http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173";
const DEFAULT_ADMIN_CLIENT_ID: &str = "cli-admin-root";
const DEFAULT_JWT_PRIVATE_KEY_PATH: &str = "./keys/private.pem";
const DEFAULT_JWT_PUBLIC_KEY_PATH: &str = "./keys/public.pem";
const DEFAULT_JWT_KEY_ID_PATH: &str = "./keys/key-id";
const DEFAULT_JWT_PASSIVE_PRIVATE_KEY_PATH: &str = "./keys/passive-private.pem";
const DEFAULT_JWT_PASSIVE_PUBLIC_KEY_PATH: &str = "./keys/passive-public.pem";
const DEFAULT_JWT_PASSIVE_KEY_ID_PATH: &str = "./keys/passive-key-id";
const DEFAULT_JWT_PASSIVE_KEY_EXPIRES_AT_PATH: &str = "./keys/passive-key-expires-at";
const DEFAULT_JWT_KEY_OVERLAP_SECONDS: i64 = 300;
const DEFAULT_OIDC_METADATA_CACHE_CAPACITY: usize = 256;
const DEFAULT_OIDC_METADATA_CACHE_TTL_SECONDS: i64 = 300;
const DEFAULT_KEYLO_MODE: &str = "standalone-admin";
const DEFAULT_DATABASE_PASSWORD_ENC_PATHS: [&str; 6] = [
    "./.secrets/.database_password.enc",
    "/run/secrets/.database_password.enc",
    "/run/secrets/database_password.enc",
    "./.secrets/.postgres_password.enc",
    "/run/secrets/.postgres_password.enc",
    "/run/secrets/postgres_password.enc",
];
const DEFAULT_DATABASE_PASSWORD_KEY_PATHS: [&str; 3] = [
    "./.secrets/.database_password.key",
    "/run/secrets/.database_password.key",
    "/run/secrets/database_password.key",
];
const DEFAULT_REDIS_URL_ENC_PATHS: [&str; 3] = [
    "./.secrets/.redis_url.enc",
    "/run/secrets/.redis_url.enc",
    "/run/secrets/redis_url.enc",
];
const DEFAULT_REDIS_URL_KEY_PATHS: [&str; 3] = [
    "./.secrets/.redis_url.key",
    "/run/secrets/.redis_url.key",
    "/run/secrets/redis_url.key",
];
const DEFAULT_REDIS_PASSWORD_ENC_PATHS: [&str; 3] = [
    "./.secrets/.redis_password.enc",
    "/run/secrets/.redis_password.enc",
    "/run/secrets/redis_password.enc",
];
const DEFAULT_REDIS_PASSWORD_KEY_PATHS: [&str; 3] = [
    "./.secrets/.redis_password.key",
    "/run/secrets/.redis_password.key",
    "/run/secrets/redis_password.key",
];
const DEFAULT_SMTP_PASSWORD_ENC_PATHS: [&str; 3] = [
    "./.secrets/.smtp_password.enc",
    "/run/secrets/.smtp_password.enc",
    "/run/secrets/smtp_password.enc",
];
const DEFAULT_SMTP_PASSWORD_KEY_PATHS: [&str; 3] = [
    "./.secrets/.smtp_password.key",
    "/run/secrets/.smtp_password.key",
    "/run/secrets/smtp_password.key",
];

/// Functional deployment mode declared by `KEYLO_MODE`.
///
/// Route and task rules use this mode after startup validation accepts it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyloMode {
    StandaloneAdmin,
    StandaloneIam,
    SaasPlatform,
    StandalonePki,
    Invalid(String),
}

impl KeyloMode {
    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "standalone-admin" => Self::StandaloneAdmin,
            "standalone-iam" => Self::StandaloneIam,
            "saas-platform" => Self::SaasPlatform,
            "standalone-pki" => Self::StandalonePki,
            value => Self::Invalid(value.to_string()),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::StandaloneAdmin => "standalone-admin",
            Self::StandaloneIam => "standalone-iam",
            Self::SaasPlatform => "saas-platform",
            Self::StandalonePki => "standalone-pki",
            Self::Invalid(value) => value,
        }
    }

    fn validation_error(&self) -> Option<String> {
        match self {
            Self::Invalid(value) => Some(format!(
                "KEYLO_MODE has unsupported value '{}'; expected standalone-admin, standalone-iam, saas-platform, or standalone-pki",
                value
            )),
            _ => None,
        }
    }
}

/// Serializes test-only process environment reads and mutations across modules.
///
/// The lock is reentrant because environment-focused tests must hold it while
/// `Config::from_env` reads their temporary values on the same thread.
#[cfg(test)]
pub(crate) static TEST_PROCESS_ENV_LOCK: LazyLock<ReentrantMutex<()>> =
    LazyLock::new(|| ReentrantMutex::new(()));

#[cfg(test)]
pub(crate) fn test_process_env_lock() -> ReentrantMutexGuard<'static, ()> {
    TEST_PROCESS_ENV_LOCK.lock()
}

#[cfg(test)]
mod env_lock_tests;

fn read_env_or_file(value_key: &str, path_key: &str) -> Option<String> {
    if let Ok(value) = env::var(value_key) {
        if !value.trim().is_empty() {
            return Some(value);
        }
    }

    if let Ok(path) = env::var(path_key) {
        if !path.trim().is_empty() {
            if let Ok(contents) = fs::read_to_string(&path) {
                if !contents.trim().is_empty() {
                    return Some(contents);
                }
            }
        }
    }

    None
}

fn read_first_existing_file(paths: &[&str]) -> Option<String> {
    paths.iter().find_map(|path| {
        fs::read_to_string(path)
            .ok()
            .filter(|contents| !contents.trim().is_empty())
    })
}

fn any_default_file_exists(paths: &[&str]) -> bool {
    paths.iter().any(|path| {
        fs::metadata(path)
            .map(|metadata| metadata.is_file() && metadata.len() > 0)
            .unwrap_or(false)
    })
}

/// JWT file sources have exactly one resolved path. An explicit path must
/// never silently fall back to a different file, and unreadable or empty
/// existing key files must not be treated as absent.
fn read_jwt_source(value_key: &str, path_key: &str, default_path: &str) -> Option<String> {
    if let Some(value) = nonempty_environment_value(value_key) {
        return Some(value);
    }
    let path = env_or_default_path(path_key, default_path);
    match fs::read_to_string(path) {
        Ok(contents) if !contents.trim().is_empty() => Some(contents),
        Ok(_) => panic!("{path_key} refers to an empty JWT key file"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(_) => panic!("{path_key} refers to an unreadable JWT key file"),
    }
}

fn nonempty_environment_value(key: &str) -> Option<String> {
    env::var(key).ok().filter(|value| !value.trim().is_empty())
}

const JWT_INLINE_OVERRIDE_NAMES: [&str; 7] = [
    "JWT_PRIVATE_KEY_PEM",
    "JWT_PUBLIC_KEY_PEM",
    "JWT_KEY_ID",
    "JWT_PASSIVE_PRIVATE_KEY_PEM",
    "JWT_PASSIVE_PUBLIC_KEY_PEM",
    "JWT_PASSIVE_KEY_ID",
    "JWT_PASSIVE_KEY_EXPIRES_AT",
];

fn jwt_inline_overrides_configured() -> bool {
    JWT_INLINE_OVERRIDE_NAMES
        .iter()
        .any(|name| nonempty_environment_value(name).is_some())
}

/// The fallback id is a literal bootstrap default, not an alternate file.
fn read_key_id(value_key: &str, path_key: &str, default_path: &str, fallback: &str) -> String {
    read_jwt_source(value_key, path_key, default_path)
        .unwrap_or_else(|| fallback.to_string())
        .trim()
        .to_string()
}

fn env_or_default_path(path_key: &str, default_path: &str) -> String {
    env::var(path_key)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| default_path.to_string())
}

/// Generate an RSA key pair for an explicit rotation operation without persisting it.
pub fn generate_rsa_key_pair() -> Result<(String, String), String> {
    let private_key = RsaPrivateKey::new(&mut OsRng, 2048)
        .map_err(|err| format!("Failed to generate RSA private key: {err}"))?;
    let public_key = private_key.to_public_key();
    let private_pem = private_key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|err| format!("Failed to encode RSA private key: {err}"))?
        .to_string();
    let public_pem = public_key
        .to_public_key_pem(LineEnding::LF)
        .map_err(|err| format!("Failed to encode RSA public key: {err}"))?;
    Ok((private_pem, public_pem))
}

fn generate_and_store_rsa_key_pair(
    private_key_path: &str,
    public_key_path: &str,
) -> Result<(String, String), String> {
    let private_path = Path::new(private_key_path);
    let public_path = Path::new(public_key_path);

    if let Some(parent) = private_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "Failed to create JWT private key directory '{}': {err}",
                parent.display()
            )
        })?;
    }
    if let Some(parent) = public_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "Failed to create JWT public key directory '{}': {err}",
                parent.display()
            )
        })?;
    }

    let (private_pem, public_pem) = generate_rsa_key_pair()?;

    fs::write(private_path, private_pem.as_bytes()).map_err(|err| {
        format!(
            "Failed to write JWT private key '{}': {err}",
            private_path.display()
        )
    })?;
    fs::write(public_path, public_pem.as_bytes()).map_err(|err| {
        format!(
            "Failed to write JWT public key '{}': {err}",
            public_path.display()
        )
    })?;

    Ok((private_pem, public_pem))
}

fn load_or_generate_jwt_keys(allow_generation: bool) -> (String, String, bool) {
    let private_key = read_jwt_source(
        "JWT_PRIVATE_KEY_PEM",
        "JWT_PRIVATE_KEY_PATH",
        DEFAULT_JWT_PRIVATE_KEY_PATH,
    );
    let public_key = read_jwt_source(
        "JWT_PUBLIC_KEY_PEM",
        "JWT_PUBLIC_KEY_PATH",
        DEFAULT_JWT_PUBLIC_KEY_PATH,
    );

    match (private_key, public_key) {
        (Some(private_key), Some(public_key)) => (private_key, public_key, false),
        (Some(_), None) => {
            panic!("JWT private key is configured but JWT public key is missing")
        }
        (None, Some(_)) => panic!("JWT public key is configured but JWT private key is missing"),
        (None, None) if !allow_generation => {
            panic!(
                "JWT RSA keys must be explicitly configured in production; automatic key generation is disabled"
            )
        }
        (None, None) => {
            let private_key_path =
                env_or_default_path("JWT_PRIVATE_KEY_PATH", DEFAULT_JWT_PRIVATE_KEY_PATH);
            let public_key_path =
                env_or_default_path("JWT_PUBLIC_KEY_PATH", DEFAULT_JWT_PUBLIC_KEY_PATH);
            let (private_key, public_key) =
                generate_and_store_rsa_key_pair(&private_key_path, &public_key_path)
                    .unwrap_or_else(|err| panic!("{err}"));
            (private_key, public_key, true)
        }
    }
}

pub fn load_dotenv() {
    DOTENV_INIT.call_once(|| {
        if let Err(err) = dotenvy::dotenv() {
            match &err {
                dotenvy::Error::Io(io_err) if io_err.kind() == io::ErrorKind::NotFound => {}
                _ => panic!("Failed to load .env: {err}"),
            }
        }
    });
}

fn dotenv_value(key: &str) -> Option<String> {
    let iter = match dotenvy::dotenv_iter() {
        Ok(iter) => iter,
        Err(dotenvy::Error::Io(err)) if err.kind() == io::ErrorKind::NotFound => return None,
        Err(err) => panic!("Failed to read .env: {err}"),
    };

    for item in iter {
        let (dotenv_key, value) = item.unwrap_or_else(|err| panic!("Failed to parse .env: {err}"));
        if dotenv_key == key {
            return Some(value);
        }
    }

    None
}

fn env_non_empty_or_dotenv(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| dotenv_value(key).filter(|value| !value.trim().is_empty()))
}

fn default_admin_client_id() -> String {
    DEFAULT_ADMIN_CLIENT_ID.to_string()
}

pub fn build_database_url(base_url: String, password: Option<String>) -> String {
    let Some(password) = password else {
        return base_url;
    };

    let password = password.trim();
    if password.is_empty() {
        return base_url;
    }

    let Some((scheme, rest)) = base_url.split_once("://") else {
        return base_url;
    };
    let Some((userinfo, host_and_path)) = rest.split_once('@') else {
        return base_url;
    };
    if userinfo.contains(':') {
        return base_url;
    }

    format!(
        "{}://{}:{}@{}",
        scheme,
        userinfo,
        encode(password),
        host_and_path
    )
}

fn parse_csv_env(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

pub(crate) fn default_cors_allowed_origins() -> Vec<String> {
    parse_csv_env(DEFAULT_CORS_ALLOWED_ORIGINS)
}

fn parse_cors_origins(value: &str) -> Vec<String> {
    parse_csv_env(value)
        .into_iter()
        .map(|origin| origin.trim_end_matches('/').to_string())
        .collect()
}

fn parse_bool_env(key: &str, default: bool) -> bool {
    env::var(key)
        .ok()
        .map(|value| matches!(value.to_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(default)
}

fn parse_i64_env(key: &str, default: i64) -> i64 {
    env::var(key)
        .ok()
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(default)
}

fn parse_u32_env(key: &str, default: u32) -> u32 {
    env::var(key)
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(default)
}

fn parse_usize_env(key: &str, default: usize) -> usize {
    env::var(key)
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(default)
}

pub fn database_password_from_env_result() -> Result<Option<String>, String> {
    let encrypted_password =
        read_env_or_file("DATABASE_PASSWORD_ENC", "DATABASE_PASSWORD_ENC_FILE")
            .or_else(|| read_first_existing_file(&DEFAULT_DATABASE_PASSWORD_ENC_PATHS));
    if let Some(encrypted_password) = encrypted_password {
        let key = read_env_or_file("DATABASE_PASSWORD_KEY", "DATABASE_PASSWORD_KEY_FILE")
            .or_else(|| read_first_existing_file(&DEFAULT_DATABASE_PASSWORD_KEY_PATHS))
            .ok_or_else(|| {
                "DATABASE_PASSWORD_KEY or DATABASE_PASSWORD_KEY_FILE must be set when using encrypted database password"
                    .to_string()
            })?;
        return decrypt_database_password(&encrypted_password, &key).map(Some);
    }

    Ok(read_env_or_file(
        "DATABASE_PASSWORD",
        "DATABASE_PASSWORD_FILE",
    ))
}

pub fn redis_url_from_env_result() -> Result<Option<String>, String> {
    let encrypted_url = read_env_or_file("REDIS_URL_ENC", "REDIS_URL_ENC_FILE")
        .or_else(|| read_first_existing_file(&DEFAULT_REDIS_URL_ENC_PATHS));
    if let Some(encrypted_url) = encrypted_url {
        let key = read_env_or_file("REDIS_URL_KEY", "REDIS_URL_KEY_FILE")
            .or_else(|| read_first_existing_file(&DEFAULT_REDIS_URL_KEY_PATHS))
            .ok_or_else(|| {
                "REDIS_URL_KEY or REDIS_URL_KEY_FILE must be set when using encrypted Redis URL"
                    .to_string()
            })?;
        let redis_url = decrypt_redis_url(&encrypted_url, &key)?.trim().to_string();
        return Ok((!redis_url.is_empty()).then_some(redis_url));
    }

    if let Some(password) = redis_password_from_env_result()? {
        return Ok(Some(build_redis_url_from_env(password)));
    }

    Ok(read_env_or_file("REDIS_URL", "REDIS_URL_FILE")
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty()))
}

pub fn redis_password_from_env_result() -> Result<Option<String>, String> {
    let encrypted_password = read_env_or_file("REDIS_PASSWORD_ENC", "REDIS_PASSWORD_ENC_FILE")
        .or_else(|| read_first_existing_file(&DEFAULT_REDIS_PASSWORD_ENC_PATHS));
    if let Some(encrypted_password) = encrypted_password {
        let key = read_env_or_file("REDIS_PASSWORD_KEY", "REDIS_PASSWORD_KEY_FILE")
            .or_else(|| read_first_existing_file(&DEFAULT_REDIS_PASSWORD_KEY_PATHS))
            .ok_or_else(|| {
                "REDIS_PASSWORD_KEY or REDIS_PASSWORD_KEY_FILE must be set when using encrypted Redis password"
                    .to_string()
            })?;
        return decrypt_redis_password(&encrypted_password, &key).map(Some);
    }

    Ok(None)
}

/// Resolve the SMTP credential from the shared encrypted-secret format.
///
/// Plaintext is accepted only for local development. Production validation
/// rejects that source before startup, while the provider receives only the
/// decrypted value held in memory for the transport lifetime.
pub fn smtp_password_from_env_result() -> Result<Option<String>, String> {
    let encrypted_password = read_env_or_file("SMTP_PASSWORD_ENC", "SMTP_PASSWORD_ENC_FILE")
        .or_else(|| read_first_existing_file(&DEFAULT_SMTP_PASSWORD_ENC_PATHS));
    if let Some(encrypted_password) = encrypted_password {
        let key = read_env_or_file("SMTP_PASSWORD_KEY", "SMTP_PASSWORD_KEY_FILE")
            .or_else(|| read_first_existing_file(&DEFAULT_SMTP_PASSWORD_KEY_PATHS))
            .ok_or_else(|| {
                "SMTP_PASSWORD_KEY or SMTP_PASSWORD_KEY_FILE must be set when using encrypted SMTP password"
                    .to_string()
            })?;
        return decrypt_smtp_password(&encrypted_password, &key).map(Some);
    }

    Ok(read_env_or_file("SMTP_PASSWORD", "SMTP_PASSWORD_FILE"))
}

fn build_redis_url_from_env(password: String) -> String {
    let scheme = env::var("REDIS_SCHEME")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "redis".to_string());
    let host = env::var("REDIS_HOST")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "redis".to_string());
    let port = env::var("REDIS_PORT")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "6379".to_string());
    let username = env::var("REDIS_USERNAME")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "keylo".to_string());
    let database = env::var("REDIS_DATABASE")
        .ok()
        .filter(|value| !value.trim().is_empty());

    let mut url = format!(
        "{}://{}:{}@{}:{}",
        scheme.trim(),
        encode(username.trim()),
        encode(password.trim()),
        host.trim(),
        port.trim()
    );
    if let Some(database) = database {
        url.push('/');
        url.push_str(database.trim());
    }
    url
}

pub fn database_password_source_is_plaintext() -> bool {
    env_value_is_non_empty("DATABASE_PASSWORD") || env_value_is_non_empty("DATABASE_PASSWORD_FILE")
}

pub fn database_password_source_is_encrypted() -> bool {
    env_value_is_non_empty("DATABASE_PASSWORD_ENC")
        || env_value_is_non_empty("DATABASE_PASSWORD_ENC_FILE")
        || any_default_file_exists(&DEFAULT_DATABASE_PASSWORD_ENC_PATHS)
}

pub fn redis_url_source_is_plaintext() -> bool {
    env_value_is_non_empty("REDIS_URL") || env_value_is_non_empty("REDIS_URL_FILE")
}

pub fn redis_url_source_is_encrypted() -> bool {
    redis_password_source_is_encrypted()
        || env_value_is_non_empty("REDIS_URL_ENC")
        || env_value_is_non_empty("REDIS_URL_ENC_FILE")
        || any_default_file_exists(&DEFAULT_REDIS_URL_ENC_PATHS)
}

pub fn redis_password_source_is_encrypted() -> bool {
    env_value_is_non_empty("REDIS_PASSWORD_ENC")
        || env_value_is_non_empty("REDIS_PASSWORD_ENC_FILE")
        || any_default_file_exists(&DEFAULT_REDIS_PASSWORD_ENC_PATHS)
}

pub fn smtp_password_source_is_plaintext() -> bool {
    env_value_is_non_empty("SMTP_PASSWORD") || env_value_is_non_empty("SMTP_PASSWORD_FILE")
}

pub fn smtp_password_source_is_encrypted() -> bool {
    env_value_is_non_empty("SMTP_PASSWORD_ENC")
        || env_value_is_non_empty("SMTP_PASSWORD_ENC_FILE")
        || any_default_file_exists(&DEFAULT_SMTP_PASSWORD_ENC_PATHS)
}

pub fn configured_database_url_contains_password() -> bool {
    env::var("DATABASE_URL")
        .ok()
        .is_some_and(|url| database_url_contains_password(&url))
}

pub fn decrypt_database_password(encrypted: &str, key: &str) -> Result<String, String> {
    decrypt_config_secret(
        encrypted,
        key,
        "DATABASE_PASSWORD_ENC",
        "DATABASE_PASSWORD_KEY",
    )
}

pub fn decrypt_redis_url(encrypted: &str, key: &str) -> Result<String, String> {
    decrypt_config_secret(encrypted, key, "REDIS_URL_ENC", "REDIS_URL_KEY")
}

pub fn decrypt_redis_password(encrypted: &str, key: &str) -> Result<String, String> {
    decrypt_config_secret(encrypted, key, "REDIS_PASSWORD_ENC", "REDIS_PASSWORD_KEY")
}

pub fn decrypt_smtp_password(encrypted: &str, key: &str) -> Result<String, String> {
    decrypt_config_secret(encrypted, key, "SMTP_PASSWORD_ENC", "SMTP_PASSWORD_KEY")
}

fn decrypt_config_secret(
    encrypted: &str,
    key: &str,
    encrypted_label: &str,
    key_label: &str,
) -> Result<String, String> {
    let encrypted = encrypted.trim();
    let parts = encrypted.split(':').collect::<Vec<_>>();
    if parts.len() != 5 || parts[0] != "secret" || parts[1] != "v1" || parts[2] != "aes-256-gcm" {
        return Err(
            format!(
                "{encrypted_label} must use format secret:v1:aes-256-gcm:<nonce_base64>:<ciphertext_base64>"
            ),
        );
    }

    let nonce = BASE64
        .decode(parts[3])
        .map_err(|err| format!("Invalid {encrypted_label} nonce: {err}"))?;
    if nonce.len() != 12 {
        return Err(format!("{encrypted_label} nonce must decode to 12 bytes"));
    }

    let ciphertext = BASE64
        .decode(parts[4])
        .map_err(|err| format!("Invalid {encrypted_label} ciphertext: {err}"))?;
    let key = decode_config_secret_key(key, key_label)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| format!("{key_label} must decode to 32 bytes"))?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce), ciphertext.as_ref())
        .map_err(|_| format!("Failed to decrypt {encrypted_label}"))?;

    String::from_utf8(plaintext)
        .map_err(|_| format!("{encrypted_label} decrypted to non-UTF-8 data"))
}

fn decode_config_secret_key(key: &str, key_label: &str) -> Result<Vec<u8>, String> {
    let key = key.trim();
    if let Ok(decoded) = BASE64.decode(key) {
        if decoded.len() == 32 {
            return Ok(decoded);
        }
    }

    let raw = key.as_bytes().to_vec();
    if raw.len() == 32 {
        return Ok(raw);
    }

    Err(format!(
        "{key_label} must be 32 bytes or base64-encoded 32 bytes"
    ))
}

/// 应用配置
#[derive(Clone)]
pub struct Config {
    /// JWT Issuer
    pub jwt_issuer: String,
    /// JWT Key ID
    pub jwt_key_id: String,
    /// Captures startup source precedence, without retaining any secret values.
    /// Inline key overrides support fixed signing but not managed persistence.
    pub jwt_inline_key_overrides: bool,
    /// JWT audiences accepted for user/admin access tokens
    pub jwt_audiences: Vec<String>,
    /// JWT 私钥 PEM（RS256）
    pub jwt_private_key_pem: String,
    /// JWT 公钥 PEM（RS256）
    pub jwt_public_key_pem: String,
    /// Path used by the managed key-rotation operation to persist the active private key.
    pub jwt_private_key_path: String,
    /// Path used by the managed key-rotation operation to persist the active public key.
    pub jwt_public_key_path: String,
    /// Optional previous public key retained for passive verification during overlap.
    pub jwt_passive_public_key_pem: Option<String>,
    /// Optional previous private key retained only for an in-memory rollback operation.
    pub jwt_passive_private_key_pem: Option<String>,
    /// Identifier for the passive verification key, when configured.
    pub jwt_passive_key_id: Option<String>,
    /// Absolute Unix timestamp at which the passive key stops being valid.
    pub jwt_passive_key_expires_at: Option<i64>,
    /// Path used to persist the active key id during rotation.
    pub jwt_key_id_path: String,
    /// Path used to persist the passive key id during rotation.
    pub jwt_passive_key_id_path: String,
    /// Path used to persist the passive key absolute expiry during rotation.
    pub jwt_passive_key_expires_at_path: String,
    /// Path used to persist the passive private key during rotation.
    pub jwt_passive_private_key_path: String,
    /// Path used to persist the passive public key during rotation.
    pub jwt_passive_public_key_path: String,
    /// How long the previous signing key remains valid after rotation.
    pub jwt_key_overlap_seconds: i64,
    /// Whether JWT key files were generated during startup because no key config was found.
    pub jwt_keys_generated: bool,
    /// 数据库URL
    pub database_url: String,
    /// 服务监听地址
    pub server_addr: String,
    /// 服务监听端口
    pub server_port: u16,
    /// Public issuer used by OIDC Discovery and OIDC tokens; separate from the bind address.
    pub oidc_public_issuer: Option<String>,
    /// OIDC Discovery/JWKS cache entry limit.
    pub oidc_metadata_cache_capacity: usize,
    /// OIDC Discovery/JWKS cache TTL in seconds.
    pub oidc_metadata_cache_ttl_seconds: i64,
    /// Permit HTTP only for an explicitly isolated internal OIDC deployment.
    pub allow_insecure_internal_http: bool,
    /// AES-256 key for encrypting user MFA seeds at rest.
    pub mfa_secret_key: Option<String>,
    /// Optional, explicitly loaded upstream provider keyring snapshot.
    /// New or replaced OAuth provider credentials use this keyring when configured.
    pub provider_credential_keyring: Option<Arc<ProviderKeyring>>,
    /// Require all human administrators to enroll and verify MFA before management writes.
    pub mfa_require_for_admins: bool,
    /// 环境
    pub environment: String,
    /// Functional deployment mode declared by KEYLO_MODE.
    pub mode: KeyloMode,
    /// JWT token过期时间（秒）
    pub token_expiry_seconds: i64,
    /// 刷新token过期时间（秒）
    pub refresh_token_expiry_seconds: i64,
    /// Refresh-session based login policy: multi_session | single_user_session | single_principal_session.
    pub session_policy: String,
    /// 连续登录失败次数阈值
    pub max_failed_login_attempts: u32,
    /// 登录锁定时长（秒）
    pub login_lockout_seconds: i64,
    /// 认证接口限流窗口（秒）
    pub auth_rate_limit_window_seconds: i64,
    /// 认证接口限流窗口内最大请求数
    pub auth_rate_limit_max_requests: u32,
    /// 全局认证接口限流窗口内最大请求数
    pub auth_global_rate_limit_max_requests: u32,
    /// Account email delivery mode: disabled or smtp.
    pub mail_provider: String,
    /// SMTP server hostname used by the configured mail provider.
    pub smtp_host: Option<String>,
    /// SMTP server port.
    pub smtp_port: u16,
    /// Optional SMTP authentication username.
    pub smtp_username: Option<String>,
    /// SMTP authentication password, decrypted only in process memory.
    pub smtp_password: Option<String>,
    /// Sender address placed in outgoing account messages.
    pub smtp_from: Option<String>,
    /// SMTP transport security: starttls, tls, or plain.
    pub smtp_tls_mode: String,
    /// Maximum time allowed for one SMTP send operation.
    pub smtp_timeout_seconds: i64,
    /// 是否信任代理转发头（X-Forwarded-For/X-Real-IP）
    pub trust_proxy_headers: bool,
    /// Allowed browser origins for credentialed CORS requests.
    pub cors_allowed_origins: Vec<String>,
    /// Deployment supplied one-time product installation credential. Never log it.
    pub installation_credential: Option<String>,
    /// Admin client ID seeded at startup when both ID and secret are configured.
    pub admin_client_id: Option<String>,
    /// Admin client secret seeded at startup when both ID and secret are configured.
    pub admin_client_secret: Option<String>,
    /// Redis URL（可选，配置后用于分布式状态存储）
    pub redis_url: Option<String>,
    /// Redis key 前缀（用于多环境隔离）
    pub redis_key_prefix: String,
    /// OAuth transaction 存储后端。`auto` 保持现有 Redis 或本地选择逻辑。
    pub oauth_state_backend: String,
    /// 安全限流和登录锁定存储后端。`auto` 保持现有 Redis 或本地选择逻辑。
    pub security_state_backend: String,
    /// 审计日志保留天数
    pub audit_log_retention_days: i64,
    /// 服务间鉴权 Token 过期时间（秒），默认 3600（1 小时）
    pub service_token_expiry_seconds: i64,
    /// 是否启用超级管理员初始化引导
    pub enable_super_admin_bootstrap: bool,
    /// 超级管理员用户名
    pub super_admin_username: Option<String>,
    /// 超级管理员邮箱
    pub super_admin_email: Option<String>,
    /// 超级管理员初始密码
    pub super_admin_password: Option<String>,
    /// 是否同时输出日志到文件
    pub log_to_file: bool,
    /// 日志目录
    pub log_dir: String,
    /// 日志文件名前缀
    pub log_file_prefix: String,
    /// Maximum bytes of request/response body content written into HTTP access logs.
    pub http_log_body_max_bytes: usize,
    /// Allow non-production startup to fall back to a no-database router.
    pub allow_in_memory_fallback: bool,
    /// Enable first-run setup wizard routes.
    pub enable_setup_wizard: bool,
    /// Directory where setup wizard can generate RSA key files.
    pub setup_keys_dir: String,
}

impl fmt::Debug for Config {
    /// Keep operational context visible while excluding credentials, keys, and
    /// connection strings that must never appear in logs or panic reports.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("environment", &self.environment)
            .field("mode", &self.mode)
            .field("server_addr", &self.server_addr)
            .field("server_port", &self.server_port)
            .field("oidc_public_issuer", &self.oidc_public_issuer)
            .field("mail_provider", &self.mail_provider)
            .field("smtp_host", &self.smtp_host)
            .field("smtp_port", &self.smtp_port)
            .field(
                "smtp_username",
                &self.smtp_username.as_ref().map(|_| "[configured]"),
            )
            .field(
                "smtp_password",
                &self.smtp_password.as_ref().map(|_| "[redacted]"),
            )
            .field("smtp_from", &self.smtp_from)
            .field("smtp_tls_mode", &self.smtp_tls_mode)
            .field("smtp_timeout_seconds", &self.smtp_timeout_seconds)
            .field(
                "provider_keyring_configured",
                &self.provider_credential_keyring.is_some(),
            )
            .field("redis_configured", &self.redis_url.is_some())
            .field("log_to_file", &self.log_to_file)
            .field("log_dir", &self.log_dir)
            .field("log_file_prefix", &self.log_file_prefix)
            .field("enable_setup_wizard", &self.enable_setup_wizard)
            .finish()
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::from_env()
    }
}

impl Config {
    pub fn from_env() -> Self {
        Self::from_env_checked()
            .unwrap_or_else(|error| panic!("Failed to load provider keyring: {error}"))
    }

    /// Return explicit provider keyring file errors before initializing other
    /// runtime configuration. Existing legacy configuration failure behavior
    /// is unchanged; normal service startup uses this checked entry point.
    pub fn from_env_checked() -> Result<Self, ProviderKeyringFileError> {
        #[cfg(test)]
        let _process_env_guard = test_process_env_lock();
        load_dotenv();
        let provider_keyring_path = env::var_os("PROVIDER_CREDENTIAL_KEYRING_FILE");
        let provider_credential_keyring =
            load_optional_provider_keyring(provider_keyring_path.as_deref().map(Path::new))?
                .map(Arc::new);

        let environment = env::var("ENVIRONMENT").unwrap_or_else(|_| "development".to_string());
        let mode = env::var("KEYLO_MODE")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(|value| KeyloMode::parse(&value))
            .unwrap_or_else(|| KeyloMode::parse(DEFAULT_KEYLO_MODE));
        let allow_generated_jwt_keys = !environment.eq_ignore_ascii_case("production");
        // Refuse interrupted keyset writes before loading or auto-generating any key.
        let jwt_key_id_path = env_or_default_path("JWT_KEY_ID_PATH", DEFAULT_JWT_KEY_ID_PATH);
        crate::jwt_key_storage::ensure_no_pending(&jwt_key_id_path).unwrap_or_else(|_| {
            panic!("JWT key persistence requires operator recovery before startup")
        });
        let jwt_issuer = env::var("JWT_ISSUER").unwrap_or_else(|_| DEFAULT_JWT_ISSUER.to_string());
        let jwt_inline_key_overrides = jwt_inline_overrides_configured();
        let jwt_key_id = read_key_id(
            "JWT_KEY_ID",
            "JWT_KEY_ID_PATH",
            DEFAULT_JWT_KEY_ID_PATH,
            DEFAULT_JWT_KEY_ID,
        );
        let jwt_audiences = parse_csv_env(
            &env::var("JWT_AUDIENCES").unwrap_or_else(|_| DEFAULT_JWT_AUDIENCES.to_string()),
        );
        let (jwt_private_key_pem, jwt_public_key_pem, jwt_keys_generated) =
            load_or_generate_jwt_keys(allow_generated_jwt_keys);
        let jwt_private_key_path =
            env_or_default_path("JWT_PRIVATE_KEY_PATH", DEFAULT_JWT_PRIVATE_KEY_PATH);
        let jwt_public_key_path =
            env_or_default_path("JWT_PUBLIC_KEY_PATH", DEFAULT_JWT_PUBLIC_KEY_PATH);
        let jwt_passive_private_key_path = env_or_default_path(
            "JWT_PASSIVE_PRIVATE_KEY_PATH",
            DEFAULT_JWT_PASSIVE_PRIVATE_KEY_PATH,
        );
        let jwt_passive_public_key_path = env_or_default_path(
            "JWT_PASSIVE_PUBLIC_KEY_PATH",
            DEFAULT_JWT_PASSIVE_PUBLIC_KEY_PATH,
        );
        let jwt_passive_key_id_path =
            env_or_default_path("JWT_PASSIVE_KEY_ID_PATH", DEFAULT_JWT_PASSIVE_KEY_ID_PATH);
        let jwt_passive_key_expires_at_path = env_or_default_path(
            "JWT_PASSIVE_KEY_EXPIRES_AT_PATH",
            DEFAULT_JWT_PASSIVE_KEY_EXPIRES_AT_PATH,
        );
        let jwt_passive_key_id = read_key_id(
            "JWT_PASSIVE_KEY_ID",
            "JWT_PASSIVE_KEY_ID_PATH",
            &jwt_passive_key_id_path,
            "",
        );
        let jwt_passive_key_id =
            (!jwt_passive_key_id.trim().is_empty()).then_some(jwt_passive_key_id);
        let jwt_passive_key_expires_at = read_jwt_source(
            "JWT_PASSIVE_KEY_EXPIRES_AT",
            "JWT_PASSIVE_KEY_EXPIRES_AT_PATH",
            &jwt_passive_key_expires_at_path,
        )
        .and_then(|value| value.trim().parse::<i64>().ok());
        let jwt_passive_public_key_pem = read_jwt_source(
            "JWT_PASSIVE_PUBLIC_KEY_PEM",
            "JWT_PASSIVE_PUBLIC_KEY_PATH",
            &jwt_passive_public_key_path,
        );
        let jwt_passive_private_key_pem = read_jwt_source(
            "JWT_PASSIVE_PRIVATE_KEY_PEM",
            "JWT_PASSIVE_PRIVATE_KEY_PATH",
            &jwt_passive_private_key_path,
        );
        let jwt_key_overlap_seconds =
            parse_i64_env("JWT_KEY_OVERLAP_SECONDS", DEFAULT_JWT_KEY_OVERLAP_SECONDS);

        let database_url = env::var("DATABASE_URL").unwrap_or_default();

        let server_addr = env::var("SERVER_ADDR").unwrap_or_else(|_| "127.0.0.1".to_string());

        let server_port = env::var("SERVER_PORT")
            .unwrap_or_else(|_| "2345".to_string())
            .parse::<u16>()
            .unwrap_or(2345);
        let oidc_public_issuer = env::var("OIDC_PUBLIC_ISSUER")
            .ok()
            .filter(|value| !value.trim().is_empty());
        let allow_insecure_internal_http = parse_bool_env("ALLOW_INSECURE_INTERNAL_HTTP", false);
        let oidc_metadata_cache_capacity = parse_usize_env(
            "OIDC_METADATA_CACHE_CAPACITY",
            DEFAULT_OIDC_METADATA_CACHE_CAPACITY,
        );
        let oidc_metadata_cache_ttl_seconds = parse_i64_env(
            "OIDC_METADATA_CACHE_TTL_SECONDS",
            DEFAULT_OIDC_METADATA_CACHE_TTL_SECONDS,
        );
        let mfa_secret_key = env::var("MFA_SECRET_KEY")
            .ok()
            .filter(|value| !value.trim().is_empty());
        let mfa_require_for_admins = parse_bool_env("MFA_REQUIRE_FOR_ADMINS", false);

        let token_expiry_seconds = parse_i64_env("TOKEN_EXPIRY_SECONDS", 900);
        let refresh_token_expiry_seconds = parse_i64_env("REFRESH_TOKEN_EXPIRY_SECONDS", 2_592_000);
        let session_policy = env::var("SESSION_POLICY")
            .ok()
            .filter(|value| {
                matches!(
                    value.as_str(),
                    "multi_session" | "single_user_session" | "single_principal_session"
                )
            })
            .unwrap_or_else(|| "multi_session".to_string());
        let max_failed_login_attempts = parse_u32_env("MAX_FAILED_LOGIN_ATTEMPTS", 5);
        let login_lockout_seconds = parse_i64_env("LOGIN_LOCKOUT_SECONDS", 300);
        let auth_rate_limit_window_seconds = parse_i64_env("AUTH_RATE_LIMIT_WINDOW_SECONDS", 60);
        let auth_rate_limit_max_requests = parse_u32_env("AUTH_RATE_LIMIT_MAX_REQUESTS", 30);
        let auth_global_rate_limit_max_requests =
            parse_u32_env("AUTH_GLOBAL_RATE_LIMIT_MAX_REQUESTS", 300);
        let mail_provider = env::var("MAIL_PROVIDER")
            .unwrap_or_else(|_| "disabled".to_string())
            .trim()
            .to_ascii_lowercase();
        let smtp_host = env::var("SMTP_HOST")
            .ok()
            .filter(|value| !value.trim().is_empty());
        let smtp_port = env::var("SMTP_PORT")
            .ok()
            .and_then(|value| value.parse::<u16>().ok())
            .unwrap_or(587);
        let smtp_username = env::var("SMTP_USERNAME")
            .ok()
            .filter(|value| !value.trim().is_empty());
        let smtp_password = smtp_password_from_env_result()
            .unwrap_or_else(|err| panic!("Failed to load SMTP password: {err}"));
        let smtp_from = env::var("SMTP_FROM")
            .ok()
            .filter(|value| !value.trim().is_empty());
        let smtp_tls_mode = env::var("SMTP_TLS_MODE")
            .unwrap_or_else(|_| "starttls".to_string())
            .trim()
            .to_ascii_lowercase();
        let smtp_timeout_seconds = parse_i64_env("SMTP_TIMEOUT_SECONDS", 10);
        let trust_proxy_headers = parse_bool_env("TRUST_PROXY_HEADERS", false);
        let cors_allowed_origins = env::var("CORS_ALLOWED_ORIGINS").map_or_else(
            |_| default_cors_allowed_origins(),
            |value| parse_cors_origins(&value),
        );
        let installation_credential = read_env_or_file(
            "KEYLO_INSTALLATION_CREDENTIAL",
            "KEYLO_INSTALLATION_CREDENTIAL_FILE",
        )
        .map(|value| value.trim().to_owned())
        // A configured but unreadable file must fail startup, not enable the
        // legacy bootstrap as if no product credential had been configured.
        .or_else(|| env_value_is_non_empty("KEYLO_INSTALLATION_CREDENTIAL_FILE").then(String::new));

        let admin_client_id =
            env_non_empty_or_dotenv("ADMIN_CLIENT_ID").or_else(|| Some(default_admin_client_id()));
        let admin_client_secret = env_non_empty_or_dotenv("ADMIN_CLIENT_SECRET");

        let redis_url = redis_url_from_env_result()
            .unwrap_or_else(|err| panic!("Failed to load Redis URL: {err}"));
        let redis_key_prefix = env::var("REDIS_KEY_PREFIX").unwrap_or_else(|_| "keylo".into());
        let oauth_state_backend = env::var("OAUTH_STATE_BACKEND")
            .unwrap_or_else(|_| "auto".to_string())
            .trim()
            .to_ascii_lowercase();
        let security_state_backend = env::var("SECURITY_STATE_BACKEND")
            .unwrap_or_else(|_| "auto".to_string())
            .trim()
            .to_ascii_lowercase();

        let audit_log_retention_days = parse_i64_env("AUDIT_LOG_RETENTION_DAYS", 30);
        let service_token_expiry_seconds = parse_i64_env("SERVICE_TOKEN_EXPIRY_SECONDS", 3600);
        let enable_super_admin_bootstrap = parse_bool_env("ENABLE_SUPER_ADMIN_BOOTSTRAP", false);

        let super_admin_username = env::var("SUPER_ADMIN_USERNAME").ok();
        let super_admin_email = env::var("SUPER_ADMIN_EMAIL").ok();
        let super_admin_password = env::var("SUPER_ADMIN_PASSWORD").ok();

        let log_to_file = parse_bool_env("LOG_TO_FILE", true);
        let log_dir = env::var("LOG_DIR").unwrap_or_else(|_| "./logs".to_string());
        let log_file_prefix = env::var("LOG_FILE_PREFIX").unwrap_or_else(|_| "keylo".to_string());
        let http_log_body_max_bytes = parse_usize_env("HTTP_LOG_BODY_MAX_BYTES", 8192);
        let allow_in_memory_fallback = parse_bool_env("ALLOW_IN_MEMORY_FALLBACK", false);
        let enable_setup_wizard = parse_bool_env("ENABLE_SETUP_WIZARD", true);
        let setup_keys_dir = env::var("SETUP_KEYS_DIR").unwrap_or_else(|_| "./keys".to_string());

        Ok(Self {
            jwt_issuer,
            jwt_key_id,
            jwt_inline_key_overrides,
            jwt_audiences,
            jwt_private_key_pem,
            jwt_public_key_pem,
            jwt_private_key_path,
            jwt_public_key_path,
            jwt_passive_public_key_pem,
            jwt_passive_private_key_pem,
            jwt_passive_key_id,
            jwt_passive_key_expires_at,
            jwt_key_id_path,
            jwt_passive_key_id_path,
            jwt_passive_key_expires_at_path,
            jwt_passive_private_key_path,
            jwt_passive_public_key_path,
            jwt_key_overlap_seconds,
            jwt_keys_generated,
            database_url,
            server_addr,
            server_port,
            oidc_public_issuer,
            oidc_metadata_cache_capacity,
            oidc_metadata_cache_ttl_seconds,
            allow_insecure_internal_http,
            mfa_secret_key,
            provider_credential_keyring,
            mfa_require_for_admins,
            environment,
            mode,
            token_expiry_seconds,
            refresh_token_expiry_seconds,
            session_policy,
            max_failed_login_attempts,
            login_lockout_seconds,
            auth_rate_limit_window_seconds,
            auth_rate_limit_max_requests,
            auth_global_rate_limit_max_requests,
            mail_provider,
            smtp_host,
            smtp_port,
            smtp_username,
            smtp_password,
            smtp_from,
            smtp_tls_mode,
            smtp_timeout_seconds,
            trust_proxy_headers,
            cors_allowed_origins,
            installation_credential,
            admin_client_id,
            admin_client_secret,
            redis_url,
            redis_key_prefix,
            oauth_state_backend,
            security_state_backend,
            audit_log_retention_days,
            service_token_expiry_seconds,
            enable_super_admin_bootstrap,
            super_admin_username,
            super_admin_email,
            super_admin_password,
            log_to_file,
            log_dir,
            log_file_prefix,
            http_log_body_max_bytes,
            allow_in_memory_fallback,
            enable_setup_wizard,
            setup_keys_dir,
        })
    }

    /// 获取完整的服务器地址
    pub fn server_url(&self) -> String {
        format!("http://{}:{}", self.server_addr, self.server_port)
    }

    /// Return the externally stable issuer for OIDC, with a local bind-address fallback for development.
    pub fn oidc_issuer(&self) -> String {
        self.oidc_public_issuer
            .clone()
            .unwrap_or_else(|| self.server_url())
    }

    /// Keep browser session cookies secure unless an explicitly opted-in internal HTTP issuer is active.
    pub fn oidc_session_cookie_secure(&self) -> bool {
        !(self.allow_insecure_internal_http && self.oidc_issuer().starts_with("http://"))
    }

    /// Decode the dedicated AES-256 key used by MFA persistence.
    pub fn mfa_secret_key_bytes(&self) -> Result<Vec<u8>, String> {
        let key = self
            .mfa_secret_key
            .as_deref()
            .ok_or_else(|| "MFA_SECRET_KEY must be configured".to_string())?;
        decode_config_secret_key(key, "MFA_SECRET_KEY")
    }

    /// 判断是否生产环境
    pub fn is_production(&self) -> bool {
        self.environment.to_lowercase() == "production"
    }

    pub fn validate_for_database_startup(&self) -> Result<(), String> {
        let mut errors = Vec::new();

        self.validate_common(&mut errors);
        if self
            .installation_credential
            .as_ref()
            .is_some_and(|value| value.trim().is_empty())
        {
            errors.push(
                "KEYLO_INSTALLATION_CREDENTIAL_FILE must contain a readable, nonempty credential"
                    .to_string(),
            );
        }
        if !option_is_blank(self.installation_credential.as_deref())
            && self.enable_super_admin_bootstrap
        {
            errors.push("KEYLO_INSTALLATION_CREDENTIAL and ENABLE_SUPER_ADMIN_BOOTSTRAP cannot be enabled together".to_string());
        }
        if self.oidc_metadata_cache_capacity == 0 {
            errors.push("OIDC_METADATA_CACHE_CAPACITY must be greater than zero".to_string());
        }
        if self.oidc_metadata_cache_ttl_seconds <= 0 {
            errors.push("OIDC_METADATA_CACHE_TTL_SECONDS must be greater than zero".to_string());
        }
        if !matches!(
            self.oauth_state_backend.as_str(),
            "auto" | "local" | "redis" | "postgres"
        ) {
            errors.push(
                "OAUTH_STATE_BACKEND must be one of auto, local, redis, or postgres".to_string(),
            );
        }
        if self.is_production() && self.oauth_state_backend == "local" {
            errors.push("OAUTH_STATE_BACKEND=local is not allowed in production".to_string());
        }
        if self.oauth_state_backend == "redis" && self.redis_url.is_none() {
            errors.push("OAUTH_STATE_BACKEND=redis requires Redis configuration".to_string());
        }
        if !matches!(
            self.security_state_backend.as_str(),
            "auto" | "local" | "redis" | "postgres"
        ) {
            errors.push(
                "SECURITY_STATE_BACKEND must be one of auto, local, redis, or postgres".to_string(),
            );
        }
        if self.is_production() && self.security_state_backend == "local" {
            errors.push("SECURITY_STATE_BACKEND=local is not allowed in production".to_string());
        }
        if self.security_state_backend == "redis" && self.redis_url.is_none() {
            errors.push("SECURITY_STATE_BACKEND=redis requires Redis configuration".to_string());
        }
        if self.security_state_backend == "postgres" && self.database_url.trim().is_empty() {
            errors.push("SECURITY_STATE_BACKEND=postgres requires a database URL".to_string());
        }
        self.validate_optional_management_client_seed(&mut errors);

        if self.database_url.trim().is_empty() {
            errors.push(
                "DATABASE_URL must be set when starting Keylo with database support".to_string(),
            );
        }

        if self.is_production() {
            self.validate_production_jwt_keys(&mut errors);

            if database_password_source_is_plaintext() {
                errors.push(
                    "DATABASE_PASSWORD/DATABASE_PASSWORD_FILE cannot be used in production; use DATABASE_PASSWORD_ENC or DATABASE_PASSWORD_ENC_FILE"
                        .to_string(),
                );
            }

            // Validate the URL that this Config instance will use. Reading the
            // process-wide DATABASE_URL here makes isolated config tests depend
            // on unrelated runner environment and can reject a passwordless
            // Config because another test service exported its own URL.
            if !database_password_source_is_encrypted()
                && database_url_contains_password(&self.database_url)
            {
                errors.push(
                    "DATABASE_URL must not contain a plaintext password in production; use DATABASE_PASSWORD_ENC or DATABASE_PASSWORD_ENC_FILE"
                        .to_string(),
                );
            }
            if self.mfa_secret_key_bytes().is_err() {
                errors.push("MFA_SECRET_KEY must be a 32-byte raw or base64-encoded AES-256 key in production".to_string());
            }
        }

        // 任一安全状态后端未使用 PostgreSQL 时，生产启动都必须校验 Redis 凭据。
        if self.is_production()
            && (self.oauth_state_backend != "postgres" || self.security_state_backend != "postgres")
        {
            if redis_url_source_is_plaintext() {
                errors.push(
                    "REDIS_URL/REDIS_URL_FILE cannot be used in production; use REDIS_PASSWORD_ENC or REDIS_PASSWORD_ENC_FILE"
                        .to_string(),
                );
            }

            if option_is_blank(self.redis_url.as_deref()) {
                errors.push("REDIS_PASSWORD_ENC must be set in production".to_string());
            }

            if self
                .redis_url
                .as_deref()
                .is_some_and(redis_url_lacks_credentials)
            {
                errors.push(
                    "Redis URL must include Redis ACL username and password in production"
                        .to_string(),
                );
            }

            if !redis_url_source_is_encrypted() {
                errors.push(
                    "Redis password must be encrypted in production; use REDIS_PASSWORD_ENC or REDIS_PASSWORD_ENC_FILE"
                        .to_string(),
                );
            }
        }

        self.validate_mail_provider(&mut errors);

        self.validate_setup_wizard_startup(&mut errors);

        config_result(errors)
    }

    pub fn validate_for_setup_initialization(&self) -> Result<(), String> {
        let mut errors = Vec::new();

        self.validate_common(&mut errors);
        self.validate_optional_management_client_seed(&mut errors);

        if self.database_url.trim().is_empty() {
            errors.push("DATABASE_URL must be set before setup initialization".to_string());
        }

        self.validate_production_jwt_keys(&mut errors);

        self.validate_setup_wizard_startup(&mut errors);

        config_result(errors)
    }

    pub fn validate_for_in_memory_startup(&self) -> Result<(), String> {
        let mut errors = Vec::new();

        self.validate_common(&mut errors);
        self.validate_optional_management_client_seed(&mut errors);

        if matches!(self.mode, KeyloMode::StandalonePki) {
            errors.push(
                "standalone-pki requires PostgreSQL and cannot use in-memory fallback".to_string(),
            );
        }

        if self.is_production() {
            errors.push("ALLOW_IN_MEMORY_FALLBACK cannot be used in production".to_string());
        }

        if !self.allow_in_memory_fallback {
            errors.push(
                "ALLOW_IN_MEMORY_FALLBACK=true is required to start without database support"
                    .to_string(),
            );
        }

        self.validate_setup_wizard_startup(&mut errors);

        config_result(errors)
    }

    fn validate_setup_wizard_startup(&self, errors: &mut Vec<String>) {
        if !self.enable_setup_wizard {
            return;
        }

        if self.setup_keys_dir.trim().is_empty() {
            errors.push("SETUP_KEYS_DIR must not be empty".to_string());
        }
    }

    /// Reject startup with a process-generated key pair in production, where key continuity must be managed explicitly.
    fn validate_production_jwt_keys(&self, errors: &mut Vec<String>) {
        if self.is_production() && self.jwt_keys_generated {
            errors.push(
                "Production requires explicitly configured persistent JWT RSA keys; automatically generated keys are not allowed"
                    .to_string(),
            );
        }
    }

    fn validate_optional_management_client_seed(&self, errors: &mut Vec<String>) {
        if !option_is_blank(self.admin_client_secret.as_deref())
            && option_is_blank(self.admin_client_id.as_deref())
        {
            errors.push(
                "ADMIN_CLIENT_ID must not be empty when ADMIN_CLIENT_SECRET is set".to_string(),
            );
        }
    }

    fn validate_mail_provider(&self, errors: &mut Vec<String>) {
        match self.mail_provider.as_str() {
            "disabled" => {}
            "smtp" => {
                require_non_empty_option(errors, "SMTP_HOST", self.smtp_host.as_deref());
                require_non_empty_option(errors, "SMTP_FROM", self.smtp_from.as_deref());
                if self.smtp_username.is_some() != self.smtp_password.is_some() {
                    errors.push(
                        "SMTP_USERNAME and SMTP_PASSWORD must be configured together".to_string(),
                    );
                }
                if !matches!(self.smtp_tls_mode.as_str(), "starttls" | "tls" | "plain") {
                    errors.push("SMTP_TLS_MODE must be one of starttls, tls, or plain".to_string());
                }
                if self.smtp_port == 0 {
                    errors.push("SMTP_PORT must be greater than 0".to_string());
                }
                require_positive(errors, "SMTP_TIMEOUT_SECONDS", self.smtp_timeout_seconds);
                if self.is_production() && smtp_password_source_is_plaintext() {
                    errors.push(
                        "SMTP_PASSWORD/SMTP_PASSWORD_FILE cannot be used in production; use SMTP_PASSWORD_ENC or SMTP_PASSWORD_ENC_FILE"
                            .to_string(),
                    );
                }
                if self.is_production() && self.smtp_tls_mode == "plain" {
                    errors.push("SMTP_TLS_MODE=plain is not allowed in production".to_string());
                }
                if self.is_production()
                    && self.smtp_username.is_some()
                    && !smtp_password_source_is_encrypted()
                {
                    errors.push(
                        "Authenticated SMTP requires encrypted SMTP_PASSWORD in production"
                            .to_string(),
                    );
                }
            }
            _ => errors.push("MAIL_PROVIDER must be disabled or smtp".to_string()),
        }
    }

    fn validate_common(&self, errors: &mut Vec<String>) {
        require_non_empty(errors, "JWT_ISSUER", &self.jwt_issuer);
        require_non_empty(errors, "JWT_KEY_ID", &self.jwt_key_id);
        if self.jwt_audiences.is_empty() {
            errors.push("JWT_AUDIENCES must include at least one audience".to_string());
        }
        if self.cors_allowed_origins.is_empty() {
            errors.push("CORS_ALLOWED_ORIGINS must include at least one origin".to_string());
        }
        for origin in &self.cors_allowed_origins {
            if !valid_cors_origin(origin) {
                errors.push(format!(
                    "CORS_ALLOWED_ORIGINS contains invalid origin '{}'",
                    origin
                ));
            }
        }

        if self.jwt_private_key_pem.trim().is_empty() {
            errors.push(
                "JWT_PRIVATE_KEY_PEM or JWT_PRIVATE_KEY_PATH must be set to an RSA private key"
                    .to_string(),
            );
        }

        if self.jwt_public_key_pem.trim().is_empty() {
            errors.push(
                "JWT_PUBLIC_KEY_PEM or JWT_PUBLIC_KEY_PATH must be set to an RSA public key"
                    .to_string(),
            );
        }

        if self.jwt_passive_key_id.is_some() != self.jwt_passive_public_key_pem.is_some() {
            errors.push(
                "JWT_PASSIVE_KEY_ID and JWT_PASSIVE_PUBLIC_KEY_PEM/PATH must be configured together"
                    .to_string(),
            );
        }
        if self.jwt_passive_key_id.is_some() && self.jwt_passive_key_expires_at.is_none() {
            errors.push(
                "JWT_PASSIVE_KEY_EXPIRES_AT/PATH must contain an absolute Unix expiry when a passive key is configured"
                    .to_string(),
            );
        }
        if self.jwt_passive_private_key_pem.is_some()
            && (self.jwt_passive_key_id.is_none() || self.jwt_passive_public_key_pem.is_none())
        {
            errors.push(
                "JWT_PASSIVE_PRIVATE_KEY_PEM/PATH requires a complete passive verification key"
                    .to_string(),
            );
        }
        if self
            .jwt_passive_key_id
            .as_deref()
            .is_some_and(|passive| passive == self.jwt_key_id)
        {
            errors.push("JWT_PASSIVE_KEY_ID must differ from JWT_KEY_ID".to_string());
        }
        require_positive(
            errors,
            "JWT_KEY_OVERLAP_SECONDS",
            self.jwt_key_overlap_seconds,
        );

        require_non_empty(errors, "ENVIRONMENT", &self.environment);
        if let Some(error) = self.mode.validation_error() {
            errors.push(error);
        }
        require_non_empty(errors, "SERVER_ADDR", &self.server_addr);
        require_positive(errors, "SERVER_PORT", self.server_port as i64);
        if self.is_production() {
            match self.oidc_public_issuer.as_deref() {
                Some(issuer)
                    if valid_oidc_public_issuer(issuer, self.allow_insecure_internal_http) => {}
                _ => errors.push(
                    "OIDC_PUBLIC_ISSUER must be an absolute HTTPS origin, or an explicit internal HTTP origin with ALLOW_INSECURE_INTERNAL_HTTP=true, without a path, query, fragment, or trailing slash in production"
                        .to_string(),
                ),
            }
        }
        require_positive(errors, "TOKEN_EXPIRY_SECONDS", self.token_expiry_seconds);
        require_positive(
            errors,
            "REFRESH_TOKEN_EXPIRY_SECONDS",
            self.refresh_token_expiry_seconds,
        );
        require_positive(
            errors,
            "MAX_FAILED_LOGIN_ATTEMPTS",
            self.max_failed_login_attempts as i64,
        );
        require_positive(errors, "LOGIN_LOCKOUT_SECONDS", self.login_lockout_seconds);
        require_positive(
            errors,
            "AUTH_RATE_LIMIT_WINDOW_SECONDS",
            self.auth_rate_limit_window_seconds,
        );
        require_positive(
            errors,
            "AUTH_RATE_LIMIT_MAX_REQUESTS",
            self.auth_rate_limit_max_requests as i64,
        );
        require_positive(
            errors,
            "AUTH_GLOBAL_RATE_LIMIT_MAX_REQUESTS",
            self.auth_global_rate_limit_max_requests as i64,
        );
        require_positive(
            errors,
            "SERVICE_TOKEN_EXPIRY_SECONDS",
            self.service_token_expiry_seconds,
        );
        require_positive(
            errors,
            "AUDIT_LOG_RETENTION_DAYS",
            self.audit_log_retention_days,
        );

        if self.enable_super_admin_bootstrap {
            if option_is_blank(self.super_admin_username.as_deref()) {
                errors.push(
                    "SUPER_ADMIN_USERNAME must be set when ENABLE_SUPER_ADMIN_BOOTSTRAP=true"
                        .to_string(),
                );
            }
            if option_is_blank(self.super_admin_email.as_deref()) {
                errors.push(
                    "SUPER_ADMIN_EMAIL must be set when ENABLE_SUPER_ADMIN_BOOTSTRAP=true"
                        .to_string(),
                );
            }
            if option_is_blank(self.super_admin_password.as_deref()) {
                errors.push(
                    "SUPER_ADMIN_PASSWORD must be set when ENABLE_SUPER_ADMIN_BOOTSTRAP=true"
                        .to_string(),
                );
            }
        }

        if self.log_to_file {
            require_non_empty(errors, "LOG_DIR", &self.log_dir);
            require_non_empty(errors, "LOG_FILE_PREFIX", &self.log_file_prefix);
        }
    }
}

fn database_url_contains_password(database_url: &str) -> bool {
    let Some((_, rest)) = database_url.split_once("://") else {
        return false;
    };
    let Some((userinfo, _)) = rest.split_once('@') else {
        return false;
    };
    userinfo.contains(':')
}

fn redis_url_lacks_credentials(redis_url: &str) -> bool {
    let Some((scheme, rest)) = redis_url.split_once("://") else {
        return true;
    };
    if scheme != "redis" && scheme != "rediss" {
        return true;
    }
    let Some((userinfo, _)) = rest.split_once('@') else {
        return true;
    };
    let Some((username, password)) = userinfo.split_once(':') else {
        return true;
    };

    username.trim().is_empty() || password.trim().is_empty()
}

fn valid_cors_origin(origin: &str) -> bool {
    let Ok(uri) = origin.parse::<http::Uri>() else {
        return false;
    };

    matches!(uri.scheme_str(), Some("http" | "https"))
        && uri.host().is_some()
        && uri
            .path_and_query()
            .is_none_or(|path_and_query| path_and_query.as_str() == "/")
}

fn valid_oidc_public_issuer(issuer: &str, allow_insecure_internal_http: bool) -> bool {
    let Ok(uri) = issuer.parse::<http::Uri>() else {
        return false;
    };
    (uri.scheme_str() == Some("https")
        || (allow_insecure_internal_http && uri.scheme_str() == Some("http")))
        && uri.host().is_some()
        && uri
            .path_and_query()
            .is_none_or(|path_and_query| path_and_query.as_str() == "/")
        && !issuer.ends_with('/')
}

fn env_value_is_non_empty(key: &str) -> bool {
    env::var(key)
        .ok()
        .is_some_and(|value| !value.trim().is_empty())
        || dotenv_value(key).is_some_and(|value| !value.trim().is_empty())
}

fn require_non_empty(errors: &mut Vec<String>, name: &str, value: &str) {
    if value.trim().is_empty() {
        errors.push(format!("{name} must not be empty"));
    }
}

fn require_non_empty_option(errors: &mut Vec<String>, name: &str, value: Option<&str>) {
    if option_is_blank(value) {
        errors.push(format!("{name} must not be empty"));
    }
}

fn require_positive(errors: &mut Vec<String>, name: &str, value: i64) {
    if value <= 0 {
        errors.push(format!("{name} must be greater than 0"));
    }
}

fn option_is_blank(value: Option<&str>) -> bool {
    value.is_none_or(|value| value.trim().is_empty())
}

fn config_result(errors: Vec<String>) -> Result<(), String> {
    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "Invalid startup configuration:\n- {}",
            errors.join("\n- ")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_config() -> Config {
        Config {
            jwt_issuer: "keylo".to_string(),
            jwt_key_id: "keylo-rs256-1".to_string(),
            jwt_inline_key_overrides: false,
            jwt_audiences: vec!["admin-backend".to_string(), "crawler".to_string()],
            jwt_private_key_pem: "private-key".to_string(),
            jwt_public_key_pem: "public-key".to_string(),
            jwt_private_key_path: "./keys/private.pem".to_string(),
            jwt_public_key_path: "./keys/public.pem".to_string(),
            jwt_passive_public_key_pem: None,
            jwt_passive_private_key_pem: None,
            jwt_passive_key_id: None,
            jwt_passive_key_expires_at: None,
            jwt_key_id_path: "./keys/key-id".to_string(),
            jwt_passive_key_id_path: "./keys/passive-key-id".to_string(),
            jwt_passive_key_expires_at_path: "./keys/passive-key-expires-at".to_string(),
            jwt_passive_private_key_path: "./keys/passive-private.pem".to_string(),
            jwt_passive_public_key_path: "./keys/passive-public.pem".to_string(),
            jwt_key_overlap_seconds: 300,
            jwt_keys_generated: false,
            database_url: "postgres://keylo_user@localhost:5432/keylo".to_string(),
            server_addr: "127.0.0.1".to_string(),
            server_port: 2345,
            oidc_public_issuer: Some("https://identity.example.com".to_string()),
            oidc_metadata_cache_capacity: 256,
            oidc_metadata_cache_ttl_seconds: 300,
            allow_insecure_internal_http: false,
            mfa_secret_key: Some("01234567890123456789012345678901".to_string()),
            provider_credential_keyring: None,
            mfa_require_for_admins: false,
            environment: "development".to_string(),
            mode: KeyloMode::StandaloneAdmin,
            token_expiry_seconds: 900,
            refresh_token_expiry_seconds: 2_592_000,
            session_policy: "multi_session".to_string(),
            max_failed_login_attempts: 5,
            login_lockout_seconds: 300,
            auth_rate_limit_window_seconds: 60,
            auth_rate_limit_max_requests: 30,
            auth_global_rate_limit_max_requests: 300,
            mail_provider: "disabled".to_string(),
            smtp_host: None,
            smtp_port: 587,
            smtp_username: None,
            smtp_password: None,
            smtp_from: None,
            smtp_tls_mode: "starttls".to_string(),
            smtp_timeout_seconds: 10,
            trust_proxy_headers: false,
            cors_allowed_origins: default_cors_allowed_origins(),
            installation_credential: None,
            admin_client_id: Some("cli-admin-root".to_string()),
            admin_client_secret: Some("strong-admin-secret".to_string()),
            redis_url: None,
            redis_key_prefix: "keylo".to_string(),
            oauth_state_backend: "auto".to_string(),
            security_state_backend: "auto".to_string(),
            audit_log_retention_days: 30,
            service_token_expiry_seconds: 3600,
            enable_super_admin_bootstrap: false,
            super_admin_username: None,
            super_admin_email: None,
            super_admin_password: None,
            log_to_file: false,
            log_dir: "./logs".to_string(),
            log_file_prefix: "keylo".to_string(),
            http_log_body_max_bytes: 8192,
            allow_in_memory_fallback: false,
            enable_setup_wizard: true,
            setup_keys_dir: "./keys".to_string(),
        }
    }

    #[test]
    fn product_and_super_admin_bootstrap_are_mutually_exclusive() {
        let mut config = valid_config();
        assert!(!config.enable_super_admin_bootstrap);
        assert!(config.installation_credential.is_none());
        assert!(config.validate_for_database_startup().is_ok());
        config.installation_credential = Some(String::new());
        assert!(config
            .validate_for_database_startup()
            .unwrap_err()
            .contains("KEYLO_INSTALLATION_CREDENTIAL_FILE"));
        config.installation_credential = Some("synthetic-installation-credential".into());
        assert!(config.validate_for_database_startup().is_ok());
        config.enable_super_admin_bootstrap = true;
        config.super_admin_username = Some("test-admin".into());
        config.super_admin_email = Some("test@example.invalid".into());
        config.super_admin_password = Some("synthetic-test-password".into());
        let error = config.validate_for_database_startup().unwrap_err();
        assert!(error.contains("cannot be enabled together"));
        assert!(!error.contains("synthetic-installation-credential"));
    }

    #[test]
    fn oauth_state_backend_accepts_explicit_values_and_rejects_unknown() {
        let mut config = valid_config();
        config.oauth_state_backend = "local".to_string();
        assert!(config.validate_for_database_startup().is_ok());
        config.oauth_state_backend = "redis".to_string();
        config.redis_url = Some("redis://127.0.0.1:6379".to_string());
        assert!(config.validate_for_database_startup().is_ok());
        config.oauth_state_backend = "postgres".to_string();
        assert!(config.validate_for_database_startup().is_ok());
        config.oauth_state_backend = "unknown".to_string();
        assert!(config.validate_for_database_startup().is_err());
    }

    #[test]
    fn keylo_mode_parses_supported_values_and_preserves_invalid_values() {
        assert_eq!(
            KeyloMode::parse("standalone-admin"),
            KeyloMode::StandaloneAdmin
        );
        assert_eq!(KeyloMode::parse("Standalone-IAM"), KeyloMode::StandaloneIam);
        assert_eq!(KeyloMode::parse("saas-platform"), KeyloMode::SaasPlatform);
        let pki = KeyloMode::parse("standalone-pki");
        assert!(!matches!(pki, KeyloMode::Invalid(_)));
        assert_eq!(pki.as_str(), "standalone-pki");
        assert_eq!(KeyloMode::parse("unknown-mode").as_str(), "unknown-mode");
    }

    #[test]
    fn keylo_mode_validation_accepts_declared_modes_and_rejects_unknown() {
        let mut config = valid_config();
        for mode in [
            KeyloMode::StandaloneAdmin,
            KeyloMode::StandaloneIam,
            KeyloMode::SaasPlatform,
            KeyloMode::parse("standalone-pki"),
        ] {
            config.mode = mode;
            assert!(config.validate_for_database_startup().is_ok());
        }

        config.mode = KeyloMode::Invalid("unsupported".to_string());
        let error = config.validate_for_database_startup().unwrap_err();
        assert!(error.contains("KEYLO_MODE"));
        assert!(error.contains("unsupported"));
    }

    #[test]
    fn standalone_pki_rejects_in_memory_startup() {
        let mut config = valid_config();
        config.mode = KeyloMode::parse("standalone-pki");
        config.allow_in_memory_fallback = true;

        let error = config
            .validate_for_in_memory_startup()
            .expect_err("Standalone PKI requires PostgreSQL");
        assert!(error.contains("standalone-pki"));
        assert!(error.contains("PostgreSQL"));
    }

    #[test]
    fn config_reads_keylo_mode_from_environment() {
        let _guard = test_process_env_lock();
        let previous = std::env::var("KEYLO_MODE").ok();
        std::env::set_var("KEYLO_MODE", "saas-platform");

        let config = Config::from_env();

        restore_env("KEYLO_MODE", previous);
        assert_eq!(config.mode, KeyloMode::SaasPlatform);
    }

    #[test]
    fn production_rejects_local_oauth_state_backend() {
        let mut config = valid_config();
        config.environment = "production".to_string();
        config.oauth_state_backend = "local".to_string();
        config.redis_url = Some("redis://keylo:secret@127.0.0.1:6379".to_string());
        assert!(config.validate_for_database_startup().is_err());
    }

    #[test]
    fn security_state_backend_accepts_explicit_values_and_rejects_unknown() {
        let mut config = valid_config();
        config.security_state_backend = "local".to_string();
        assert!(config.validate_for_database_startup().is_ok());
        config.security_state_backend = "redis".to_string();
        config.redis_url = Some("redis://127.0.0.1:6379".to_string());
        assert!(config.validate_for_database_startup().is_ok());
        config.security_state_backend = "postgres".to_string();
        assert!(config.validate_for_database_startup().is_ok());
        config.security_state_backend = "unknown".to_string();
        assert!(config.validate_for_database_startup().is_err());
    }

    #[test]
    fn production_rejects_local_security_state_backend() {
        let mut config = valid_config();
        config.environment = "production".to_string();
        config.security_state_backend = "local".to_string();
        assert!(config.validate_for_database_startup().is_err());
    }

    #[test]
    fn oidc_metadata_cache_requires_positive_capacity_and_ttl() {
        let mut config = valid_config();
        config.oidc_metadata_cache_capacity = 0;
        assert!(config.validate_for_database_startup().is_err());
        config.oidc_metadata_cache_capacity = 2;
        config.oidc_metadata_cache_ttl_seconds = 0;
        assert!(config.validate_for_database_startup().is_err());
    }

    #[test]
    fn database_password_file_can_complete_passwordless_url() {
        let url = build_database_url(
            "postgres://keylo_user@postgres:5432/keylo".to_string(),
            Some("<encoded-secret>".to_string()),
        );

        assert!(url.starts_with("postgres://keylo_user:"));
        assert!(url.contains("%3Cencoded-secret%3E"));
        assert!(url.ends_with("@postgres:5432/keylo"));
    }

    #[test]
    fn explicit_database_url_password_is_preserved() {
        let url_with_password = format!(
            "{}{}{}",
            "postgres://keylo_user:", "<existing-secret>", "@postgres:5432/keylo"
        );
        let url = build_database_url(url_with_password.clone(), Some("ignored".to_string()));

        assert_eq!(url, url_with_password);
    }

    #[test]
    fn explicit_jwt_path_never_falls_back_to_another_key_file() {
        let _guard = test_process_env_lock();
        const VALUE: &str = "KEYLO_TEST_JWT_SOURCE_VALUE";
        const PATH: &str = "KEYLO_TEST_JWT_SOURCE_PATH";
        let previous_value = env::var(VALUE).ok();
        let previous_path = env::var(PATH).ok();
        let root = env::temp_dir().join(format!(
            "keylo-jwt-source-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir(&root).unwrap();
        let default_path = root.join("default-key");
        let selected_path = root.join("selected-key");
        fs::write(&default_path, "fixture-default").unwrap();
        env::remove_var(VALUE);
        env::set_var(PATH, &selected_path);
        let default_path = default_path.to_str().unwrap();

        // A different default file must not be selected if the explicit
        // path is missing, unreadable, or empty.
        let missing = read_jwt_source(VALUE, PATH, default_path);
        let missing_id = read_key_id(VALUE, PATH, default_path, "bootstrap-id");
        fs::create_dir(&selected_path).unwrap();
        let unreadable = std::panic::catch_unwind(|| read_jwt_source(VALUE, PATH, default_path));
        fs::remove_dir(&selected_path).unwrap();
        fs::write(&selected_path, "  ").unwrap();
        let empty = std::panic::catch_unwind(|| read_jwt_source(VALUE, PATH, default_path));
        fs::write(&selected_path, "fixture-selected").unwrap();
        let selected = read_jwt_source(VALUE, PATH, default_path);
        env::set_var(VALUE, "fixture-inline");
        let inline = read_jwt_source(VALUE, PATH, default_path);
        env::remove_var(VALUE);
        env::remove_var(PATH);
        let conventional = read_jwt_source(VALUE, PATH, default_path);

        restore_env(VALUE, previous_value);
        restore_env(PATH, previous_path);
        fs::remove_dir_all(root).unwrap();
        assert!(missing.is_none());
        assert_eq!(missing_id, "bootstrap-id");
        assert!(unreadable.is_err());
        assert!(empty.is_err());
        assert_eq!(selected.as_deref(), Some("fixture-selected"));
        assert_eq!(inline.as_deref(), Some("fixture-inline"));
        assert_eq!(conventional.as_deref(), Some("fixture-default"));
    }

    #[test]
    fn every_inline_jwt_override_disables_managed_file_configuration() {
        let _guard = test_process_env_lock();
        // Load dotenv before inspecting and temporarily clearing the seven
        // effective startup variables; restore them before assertions.
        load_dotenv();
        let previous = JWT_INLINE_OVERRIDE_NAMES.map(|name| env::var(name).ok());
        for name in JWT_INLINE_OVERRIDE_NAMES {
            env::remove_var(name);
        }
        let no_overrides = jwt_inline_overrides_configured();
        let blank_overrides = JWT_INLINE_OVERRIDE_NAMES.map(|name| {
            env::set_var(name, "  ");
            let result = jwt_inline_overrides_configured();
            env::remove_var(name);
            result
        });
        let configured_overrides = JWT_INLINE_OVERRIDE_NAMES.map(|name| {
            env::set_var(name, "synthetic-inline-value");
            let result = jwt_inline_overrides_configured();
            env::remove_var(name);
            result
        });
        // Use isolated file paths so the actual Config loader does not
        // depend on, or create, keys in the developer's working directory.
        let root = env::temp_dir().join(format!(
            "keylo-inline-source-mode-{}",
            uuid::Uuid::new_v4().simple()
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        }
        #[cfg(not(unix))]
        fs::create_dir(&root).unwrap();
        let (private, public) = generate_rsa_key_pair().unwrap();
        let private_path = root.join("private.pem");
        let public_path = root.join("public.pem");
        let key_id_path = root.join("key-id");
        fs::write(&private_path, private).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&private_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        fs::write(&public_path, public).unwrap();
        fs::write(&key_id_path, "fixture-file-kid").unwrap();
        let paths = [
            ("JWT_PRIVATE_KEY_PATH", private_path),
            ("JWT_PUBLIC_KEY_PATH", public_path),
            ("JWT_KEY_ID_PATH", key_id_path),
            (
                "JWT_PASSIVE_PRIVATE_KEY_PATH",
                root.join("passive-private.pem"),
            ),
            (
                "JWT_PASSIVE_PUBLIC_KEY_PATH",
                root.join("passive-public.pem"),
            ),
            ("JWT_PASSIVE_KEY_ID_PATH", root.join("passive-key-id")),
            (
                "JWT_PASSIVE_KEY_EXPIRES_AT_PATH",
                root.join("passive-key-expires-at"),
            ),
        ];
        let previous_paths = paths.each_ref().map(|(name, _)| env::var(name).ok());
        for (name, path) in &paths {
            env::set_var(name, path);
        }
        let file_config = std::panic::catch_unwind(Config::from_env);
        env::set_var("JWT_KEY_ID", "fixture-fixed-kid");
        let captured = std::panic::catch_unwind(Config::from_env);
        for ((name, _), value) in paths.into_iter().zip(previous_paths) {
            restore_env(name, value);
        }
        for (name, value) in JWT_INLINE_OVERRIDE_NAMES.into_iter().zip(previous) {
            restore_env(name, value);
        }
        fs::remove_dir_all(root).unwrap();
        assert!(!no_overrides);
        assert!(blank_overrides.into_iter().all(|present| !present));
        assert!(configured_overrides.into_iter().all(|present| present));
        let config = file_config.expect("file-based key configuration must load");
        assert!(!config.jwt_inline_key_overrides);
        assert_eq!(config.jwt_key_id, "fixture-file-kid");
        let config = captured.expect("fixed-key configuration must load");
        assert!(config.jwt_inline_key_overrides);
        assert_eq!(config.jwt_key_id, "fixture-fixed-kid");
    }

    #[test]
    fn generated_jwt_key_files_are_valid_and_reused() {
        let temp_root = std::env::temp_dir().join(format!(
            "keylo-test-keys-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap()
        ));
        let private_path = temp_root.join("private.pem");
        let public_path = temp_root.join("public.pem");

        let (private_key, public_key) = generate_and_store_rsa_key_pair(
            private_path.to_str().unwrap(),
            public_path.to_str().unwrap(),
        )
        .unwrap();

        assert!(private_key.contains("BEGIN PRIVATE KEY"));
        assert!(public_key.contains("BEGIN PUBLIC KEY"));
        assert_eq!(fs::read_to_string(&private_path).unwrap(), private_key);
        assert_eq!(fs::read_to_string(&public_path).unwrap(), public_key);

        let jwt_keys = crate::models::Keys::from_config(&Config {
            jwt_private_key_pem: private_key,
            jwt_public_key_pem: public_key,
            ..valid_config()
        })
        .unwrap();
        assert_eq!(jwt_keys.jwks().keys.len(), 1);

        let _ = fs::remove_dir_all(temp_root);
    }

    #[test]
    fn encrypted_database_password_can_be_decrypted() {
        let key = "0123456789abcdef0123456789abcdef";
        let nonce = b"123456789012";
        let cipher = Aes256Gcm::new_from_slice(key.as_bytes()).unwrap();
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(nonce), b"db-secret".as_ref())
            .unwrap();
        let encrypted = format!(
            "secret:v1:aes-256-gcm:{}:{}",
            BASE64.encode(nonce),
            BASE64.encode(ciphertext)
        );

        let password = decrypt_database_password(&encrypted, key).unwrap();

        assert_eq!(password, "db-secret");
    }

    #[test]
    fn encrypted_database_password_rejects_legacy_keylo_format() {
        let key = "0123456789abcdef0123456789abcdef";
        let encrypted = format!(
            "keylo:v1:{}:{}",
            BASE64.encode(b"123456789012"),
            BASE64.encode(b"ciphertext")
        );

        let err = decrypt_database_password(&encrypted, key).unwrap_err();

        assert!(err.contains("secret:v1:aes-256-gcm"));
    }

    #[test]
    fn encrypted_database_password_accepts_python_secret_tool_vector() {
        let key = "oN06GRBVOr2G8lFxKisSmnONozK0Ru8z9Og2q7Bsbww=";
        let encrypted = "secret:v1:aes-256-gcm:Mq+2ogeNoFKYIQYe:ZXSfffeenjQZTYXIRWJpH2xaBZgiRBAiuv4qVpzIZMrZy/B/rw==";

        let password = decrypt_database_password(encrypted, key).unwrap();

        assert_eq!(password, "python-rust-db-secret");
    }

    #[test]
    fn encrypted_redis_url_can_be_decrypted() {
        let key = "0123456789abcdef0123456789abcdef";
        let nonce = b"123456789012";
        let cipher = Aes256Gcm::new_from_slice(key.as_bytes()).unwrap();
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(nonce),
                b"redis://keylo:redis-secret@redis:6379".as_ref(),
            )
            .unwrap();
        let encrypted = format!(
            "secret:v1:aes-256-gcm:{}:{}",
            BASE64.encode(nonce),
            BASE64.encode(ciphertext)
        );

        let redis_url = decrypt_redis_url(&encrypted, key).unwrap();

        assert_eq!(redis_url, "redis://keylo:redis-secret@redis:6379");
    }

    #[test]
    fn encrypted_redis_password_can_be_decrypted() {
        let key = "0123456789abcdef0123456789abcdef";
        let nonce = b"123456789012";
        let cipher = Aes256Gcm::new_from_slice(key.as_bytes()).unwrap();
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(nonce), b"redis-secret".as_ref())
            .unwrap();
        let encrypted = format!(
            "secret:v1:aes-256-gcm:{}:{}",
            BASE64.encode(nonce),
            BASE64.encode(ciphertext)
        );

        let password = decrypt_redis_password(&encrypted, key).unwrap();

        assert_eq!(password, "redis-secret");
    }

    #[test]
    fn production_database_startup_rejects_plaintext_password_source() {
        let _guard = test_process_env_lock();
        std::env::set_var("DATABASE_PASSWORD", "plain-secret");
        let mut config = valid_config();
        config.environment = "production".to_string();
        config.redis_url = Some("redis://keylo:redis-secret@localhost:6379".to_string());

        let err = config.validate_for_database_startup().unwrap_err();

        std::env::remove_var("DATABASE_PASSWORD");
        assert!(err.contains("DATABASE_PASSWORD/DATABASE_PASSWORD_FILE cannot be used"));
    }

    #[test]
    fn production_database_startup_rejects_generated_jwt_keys() {
        let mut config = valid_config();
        config.environment = "production".to_string();
        config.jwt_keys_generated = true;
        config.redis_url = Some("redis://keylo:redis-secret@localhost:6379".to_string());

        let err = config.validate_for_database_startup().unwrap_err();

        assert!(err.contains("automatically generated keys are not allowed"));
    }

    #[test]
    fn production_database_startup_rejects_plaintext_password_file_config() {
        let _guard = test_process_env_lock();
        std::env::set_var("DATABASE_PASSWORD_FILE", "./.secrets/.database_password");
        let mut config = valid_config();
        config.environment = "production".to_string();
        config.redis_url = Some("redis://keylo:redis-secret@localhost:6379".to_string());

        let err = config.validate_for_database_startup().unwrap_err();

        std::env::remove_var("DATABASE_PASSWORD_FILE");
        assert!(err.contains("DATABASE_PASSWORD/DATABASE_PASSWORD_FILE cannot be used"));
    }

    #[test]
    fn production_database_startup_rejects_password_in_database_url() {
        let mut config = valid_config();
        config.environment = "production".to_string();
        config.redis_url = Some("redis://keylo:redis-secret@localhost:6379".to_string());
        config.database_url = format!(
            "{}{}{}",
            "postgres://keylo_user:", "<plain-secret>", "@localhost:5432/keylo"
        );

        let err = config.validate_for_database_startup().unwrap_err();

        assert!(err.contains("Invalid startup configuration"));
    }

    #[test]
    fn database_startup_allows_missing_admin_client_credentials() {
        let mut config = valid_config();
        config.admin_client_id = Some("cli-admin-root".to_string());
        config.admin_client_secret = None;

        assert!(config.validate_for_database_startup().is_ok());
    }

    #[test]
    fn database_startup_rejects_admin_secret_without_client_id() {
        let mut config = valid_config();
        config.admin_client_id = Some("".to_string());
        config.admin_client_secret = Some("strong-admin-secret".to_string());

        let err = config.validate_for_database_startup().unwrap_err();
        assert!(err.contains("ADMIN_CLIENT_ID"));
    }

    #[test]
    fn smtp_provider_requires_complete_and_safe_configuration() {
        let mut config = valid_config();
        config.mail_provider = "smtp".to_string();
        config.smtp_host = None;
        config.smtp_from = None;

        let err = config.validate_for_database_startup().unwrap_err();
        assert!(err.contains("SMTP_HOST"));
        assert!(err.contains("SMTP_FROM"));

        config.smtp_host = Some("smtp.example.test".to_string());
        config.smtp_from = Some("Keylo <no-reply@example.test>".to_string());
        config.smtp_port = 0;
        config.smtp_tls_mode = "opportunistic".to_string();
        let err = config.validate_for_database_startup().unwrap_err();
        assert!(err.contains("SMTP_PORT"));
        assert!(err.contains("SMTP_TLS_MODE"));
    }

    #[test]
    fn production_smtp_rejects_plaintext_password_and_plain_transport() {
        let _guard = test_process_env_lock();
        let previous_password = std::env::var("SMTP_PASSWORD").ok();
        std::env::set_var("SMTP_PASSWORD", "plaintext-test-password");

        let mut config = valid_config();
        config.environment = "production".to_string();
        config.redis_url = Some("redis://keylo:redis-secret@localhost:6379".to_string());
        config.mail_provider = "smtp".to_string();
        config.smtp_host = Some("smtp.example.test".to_string());
        config.smtp_from = Some("Keylo <no-reply@example.test>".to_string());
        config.smtp_username = Some("keylo".to_string());
        config.smtp_password = Some("plaintext-test-password".to_string());
        config.smtp_tls_mode = "plain".to_string();

        let err = config.validate_for_database_startup().unwrap_err();

        restore_env("SMTP_PASSWORD", previous_password);
        assert!(err.contains("SMTP_PASSWORD/SMTP_PASSWORD_FILE cannot be used"));
        assert!(err.contains("SMTP_TLS_MODE=plain"));
    }

    #[test]
    fn config_debug_redacts_credentials_and_private_keys() {
        let mut config = valid_config();
        config.database_url = "postgres://user:database-secret@example.test/keylo".to_string();
        config.smtp_password = Some("smtp-secret".to_string());
        config.admin_client_secret = Some("admin-secret".to_string());
        config.installation_credential = Some("installation-secret".to_string());
        config.jwt_private_key_pem = "private-key-material".to_string();

        let rendered = format!("{config:?}");

        assert!(rendered.contains("mail_provider"));
        assert!(rendered.contains("[redacted]"));
        assert!(!rendered.contains("database-secret"));
        assert!(!rendered.contains("smtp-secret"));
        assert!(!rendered.contains("admin-secret"));
        assert!(!rendered.contains("installation-secret"));
        assert!(!rendered.contains("private-key-material"));
    }

    #[test]
    fn production_setup_initialization_has_no_extra_token_requirement() {
        let mut config = valid_config();
        config.environment = "production".to_string();
        config.redis_url = Some("redis://keylo:redis-secret@localhost:6379".to_string());

        assert!(config.validate_for_setup_initialization().is_ok());
    }

    #[test]
    fn production_startup_allows_http_oidc_issuer_only_with_internal_opt_in() {
        let mut config = valid_config();
        config.environment = "production".to_string();
        config.oidc_public_issuer = None;
        assert!(config
            .validate_for_setup_initialization()
            .unwrap_err()
            .contains("OIDC_PUBLIC_ISSUER"));

        config.oidc_public_issuer = Some("http://identity.example.com".to_string());
        assert!(config.validate_for_setup_initialization().is_err());

        config.allow_insecure_internal_http = true;
        assert!(config.validate_for_setup_initialization().is_ok());

        config.oidc_public_issuer = Some("https://identity.example.com".to_string());
        assert!(config.validate_for_setup_initialization().is_ok());
    }

    #[test]
    fn oidc_session_cookie_is_insecure_only_for_explicit_internal_http() {
        let mut config = valid_config();
        assert!(config.oidc_session_cookie_secure());
        config.oidc_public_issuer = Some("http://identity.internal".to_string());
        assert!(config.oidc_session_cookie_secure());
        config.allow_insecure_internal_http = true;
        assert!(!config.oidc_session_cookie_secure());
    }

    #[test]
    fn production_startup_requires_a_valid_mfa_encryption_key() {
        let mut config = valid_config();
        config.environment = "production".to_string();
        config.mfa_secret_key = None;
        assert!(config
            .validate_for_database_startup()
            .unwrap_err()
            .contains("MFA_SECRET_KEY"));

        config.mfa_secret_key = Some("too-short".to_string());
        assert!(config
            .validate_for_database_startup()
            .unwrap_err()
            .contains("MFA_SECRET_KEY"));
        config.mfa_secret_key = Some("01234567890123456789012345678901".to_string());
        assert!(!config
            .validate_for_database_startup()
            .unwrap_err()
            .contains("MFA_SECRET_KEY"));
    }

    #[test]
    fn config_uses_conventional_admin_client_id() {
        assert_eq!(default_admin_client_id(), "cli-admin-root");
    }

    #[test]
    fn config_parses_jwt_audiences_from_csv() {
        let _guard = test_process_env_lock();
        std::env::set_var(
            "JWT_AUDIENCES",
            "admin-backend, inventory-svc,, payment-svc ",
        );

        let config = Config::from_env();

        std::env::remove_var("JWT_AUDIENCES");
        assert_eq!(
            config.jwt_audiences,
            vec![
                "admin-backend".to_string(),
                "inventory-svc".to_string(),
                "payment-svc".to_string()
            ]
        );
    }

    #[test]
    fn database_startup_requires_jwt_keys() {
        let mut config = valid_config();
        config.jwt_private_key_pem.clear();
        config.jwt_public_key_pem.clear();

        let err = config.validate_for_database_startup().unwrap_err();

        assert!(err.contains("JWT_PRIVATE_KEY_PEM or JWT_PRIVATE_KEY_PATH"));
        assert!(err.contains("JWT_PUBLIC_KEY_PEM or JWT_PUBLIC_KEY_PATH"));
    }

    #[test]
    fn production_database_startup_requires_redis() {
        let mut config = valid_config();
        config.environment = "production".to_string();
        config.redis_url = None;

        let err = config.validate_for_database_startup().unwrap_err();

        assert!(err.contains("REDIS_PASSWORD_ENC"));
    }

    #[test]
    fn production_database_startup_requires_redis_credentials() {
        let mut config = valid_config();
        config.environment = "production".to_string();
        config.redis_url = Some("redis://localhost:6379".to_string());

        let err = config.validate_for_database_startup().unwrap_err();

        assert!(err.contains("Redis URL must include Redis ACL username and password"));
    }

    #[test]
    fn production_postgres_oauth_requires_redis_for_auto_security_backend() {
        let mut config = valid_config();
        config.environment = "production".to_string();
        config.oauth_state_backend = "postgres".to_string();
        config.security_state_backend = "auto".to_string();
        config.redis_url = None;

        let err = config.validate_for_database_startup().unwrap_err();

        assert!(err.contains("REDIS_PASSWORD_ENC"));
    }

    #[test]
    fn production_postgres_oauth_requires_redis_for_explicit_security_redis() {
        let mut config = valid_config();
        config.environment = "production".to_string();
        config.oauth_state_backend = "postgres".to_string();
        config.security_state_backend = "redis".to_string();
        config.redis_url = None;

        let err = config.validate_for_database_startup().unwrap_err();

        assert!(err.contains("REDIS_PASSWORD_ENC"));
    }

    #[test]
    fn production_postgres_backends_do_not_require_redis() {
        let mut config = valid_config();
        config.environment = "production".to_string();
        config.oauth_state_backend = "postgres".to_string();
        config.security_state_backend = "postgres".to_string();
        config.redis_url = None;

        assert!(config.validate_for_database_startup().is_ok());
    }

    #[test]
    fn production_database_startup_rejects_plaintext_redis_url_source() {
        let _guard = test_process_env_lock();
        let previous_redis_url = std::env::var("REDIS_URL").ok();
        std::env::set_var("REDIS_URL", "redis://keylo:redis-secret@localhost:6379");
        let mut config = valid_config();
        config.environment = "production".to_string();
        config.redis_url = Some("redis://keylo:redis-secret@localhost:6379".to_string());

        let err = config.validate_for_database_startup().unwrap_err();

        restore_env("REDIS_URL", previous_redis_url);
        assert!(err.contains("REDIS_URL/REDIS_URL_FILE cannot be used in production"));
    }

    #[test]
    fn config_builds_redis_url_from_encrypted_password_file() {
        let _guard = test_process_env_lock();
        let previous_redis_url = std::env::var("REDIS_URL").ok();
        let previous_redis_url_file = std::env::var("REDIS_URL_FILE").ok();
        let previous_redis_url_enc_file = std::env::var("REDIS_URL_ENC_FILE").ok();
        let previous_redis_url_key_file = std::env::var("REDIS_URL_KEY_FILE").ok();
        let previous_redis_password_enc_file = std::env::var("REDIS_PASSWORD_ENC_FILE").ok();
        let previous_redis_password_key_file = std::env::var("REDIS_PASSWORD_KEY_FILE").ok();
        let previous_redis_host = std::env::var("REDIS_HOST").ok();
        let previous_redis_port = std::env::var("REDIS_PORT").ok();
        let previous_redis_username = std::env::var("REDIS_USERNAME").ok();
        let previous_redis_database = std::env::var("REDIS_DATABASE").ok();
        std::env::set_var("REDIS_URL", "");
        std::env::remove_var("REDIS_URL_FILE");
        std::env::remove_var("REDIS_URL_ENC_FILE");
        std::env::remove_var("REDIS_URL_KEY_FILE");
        let temp_root = std::env::temp_dir().join(format!(
            "keylo-test-redis-password-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap()
        ));
        fs::create_dir_all(&temp_root).unwrap();
        let key = "0123456789abcdef0123456789abcdef";
        let nonce = b"123456789012";
        let cipher = Aes256Gcm::new_from_slice(key.as_bytes()).unwrap();
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(nonce), b"redis-secret".as_ref())
            .unwrap();
        let encrypted = format!(
            "secret:v1:aes-256-gcm:{}:{}",
            BASE64.encode(nonce),
            BASE64.encode(ciphertext)
        );
        let redis_password_enc_file = temp_root.join("redis_password.enc");
        let redis_password_key_file = temp_root.join("redis_password.key");
        fs::write(&redis_password_enc_file, encrypted).unwrap();
        fs::write(&redis_password_key_file, key).unwrap();
        std::env::set_var("REDIS_PASSWORD_ENC_FILE", &redis_password_enc_file);
        std::env::set_var("REDIS_PASSWORD_KEY_FILE", &redis_password_key_file);
        std::env::set_var("REDIS_HOST", "10.17.17.74");
        std::env::set_var("REDIS_PORT", "63790");
        std::env::set_var("REDIS_USERNAME", "keylo");
        std::env::set_var("REDIS_DATABASE", "2");

        let config = Config::from_env();

        restore_env("REDIS_URL", previous_redis_url);
        restore_env("REDIS_URL_FILE", previous_redis_url_file);
        restore_env("REDIS_URL_ENC_FILE", previous_redis_url_enc_file);
        restore_env("REDIS_URL_KEY_FILE", previous_redis_url_key_file);
        restore_env("REDIS_PASSWORD_ENC_FILE", previous_redis_password_enc_file);
        restore_env("REDIS_PASSWORD_KEY_FILE", previous_redis_password_key_file);
        restore_env("REDIS_HOST", previous_redis_host);
        restore_env("REDIS_PORT", previous_redis_port);
        restore_env("REDIS_USERNAME", previous_redis_username);
        restore_env("REDIS_DATABASE", previous_redis_database);
        let _ = fs::remove_dir_all(temp_root);
        assert_eq!(
            config.redis_url.as_deref(),
            Some("redis://keylo:redis-secret@10.17.17.74:63790/2")
        );
    }

    #[test]
    fn config_loads_redis_url_from_encrypted_file() {
        let _guard = test_process_env_lock();
        let previous_redis_url = std::env::var("REDIS_URL").ok();
        let previous_redis_url_file = std::env::var("REDIS_URL_FILE").ok();
        let previous_redis_url_enc_file = std::env::var("REDIS_URL_ENC_FILE").ok();
        let previous_redis_url_key_file = std::env::var("REDIS_URL_KEY_FILE").ok();
        let previous_redis_password_enc_file = std::env::var("REDIS_PASSWORD_ENC_FILE").ok();
        let previous_redis_password_key_file = std::env::var("REDIS_PASSWORD_KEY_FILE").ok();
        let previous_redis_host = std::env::var("REDIS_HOST").ok();
        let previous_redis_port = std::env::var("REDIS_PORT").ok();
        let previous_redis_username = std::env::var("REDIS_USERNAME").ok();
        let previous_redis_database = std::env::var("REDIS_DATABASE").ok();
        std::env::set_var("REDIS_URL", "");
        std::env::remove_var("REDIS_URL_FILE");
        std::env::remove_var("REDIS_URL_ENC_FILE");
        std::env::remove_var("REDIS_URL_KEY_FILE");
        std::env::remove_var("REDIS_PASSWORD_ENC_FILE");
        std::env::remove_var("REDIS_PASSWORD_KEY_FILE");
        std::env::remove_var("REDIS_HOST");
        std::env::remove_var("REDIS_PORT");
        std::env::remove_var("REDIS_USERNAME");
        std::env::remove_var("REDIS_DATABASE");
        let temp_root = std::env::temp_dir().join(format!(
            "keylo-test-redis-url-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap()
        ));
        fs::create_dir_all(&temp_root).unwrap();
        let key = "0123456789abcdef0123456789abcdef";
        let nonce = b"123456789012";
        let cipher = Aes256Gcm::new_from_slice(key.as_bytes()).unwrap();
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(nonce),
                b"redis://keylo:redis-secret@localhost:6379".as_ref(),
            )
            .unwrap();
        let encrypted = format!(
            "secret:v1:aes-256-gcm:{}:{}",
            BASE64.encode(nonce),
            BASE64.encode(ciphertext)
        );
        let redis_url_enc_file = temp_root.join("redis_url.enc");
        let redis_url_key_file = temp_root.join("redis_url.key");
        fs::write(&redis_url_enc_file, encrypted).unwrap();
        fs::write(&redis_url_key_file, key).unwrap();
        std::env::set_var("REDIS_URL_ENC_FILE", &redis_url_enc_file);
        std::env::set_var("REDIS_URL_KEY_FILE", &redis_url_key_file);

        let config = Config::from_env();

        restore_env("REDIS_URL", previous_redis_url);
        restore_env("REDIS_URL_FILE", previous_redis_url_file);
        restore_env("REDIS_URL_ENC_FILE", previous_redis_url_enc_file);
        restore_env("REDIS_URL_KEY_FILE", previous_redis_url_key_file);
        restore_env("REDIS_PASSWORD_ENC_FILE", previous_redis_password_enc_file);
        restore_env("REDIS_PASSWORD_KEY_FILE", previous_redis_password_key_file);
        restore_env("REDIS_HOST", previous_redis_host);
        restore_env("REDIS_PORT", previous_redis_port);
        restore_env("REDIS_USERNAME", previous_redis_username);
        restore_env("REDIS_DATABASE", previous_redis_database);
        let _ = fs::remove_dir_all(temp_root);
        assert_eq!(
            config.redis_url.as_deref(),
            Some("redis://keylo:redis-secret@localhost:6379")
        );
    }

    fn restore_env(key: &str, value: Option<String>) {
        if let Some(value) = value {
            std::env::set_var(key, value);
        } else {
            std::env::remove_var(key);
        }
    }

    #[test]
    fn in_memory_startup_allows_missing_admin_client_credentials() {
        let mut config = valid_config();
        config.allow_in_memory_fallback = true;
        config.admin_client_id = Some("cli-admin-root".to_string());
        config.admin_client_secret = None;
        config.database_url.clear();

        assert!(config.validate_for_in_memory_startup().is_ok());
    }

    #[test]
    fn in_memory_startup_is_forbidden_in_production() {
        let mut config = valid_config();
        config.allow_in_memory_fallback = true;
        config.environment = "production".to_string();

        let err = config.validate_for_in_memory_startup().unwrap_err();

        assert!(err.contains("cannot be used in production"));
    }
}
