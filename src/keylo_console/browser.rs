//! Authenticated browser state for the product API. Tokens never enter logs.

use aes_gcm::aead::{rand_core::RngCore, Aead, OsRng, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use axum::http::{header, HeaderMap, HeaderValue};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const SESSION_COOKIE: &str = "__Host-keylo-session";
const COOKIE_CONTEXT: &[u8] = b"keylo-console/browser/v1";

#[derive(Serialize, Deserialize)]
pub struct BrowserState {
    pub csrf: String,
    expires_at: i64,
    session_token: Option<String>,
}

impl BrowserState {
    pub const TTL_SECONDS: i64 = 15 * 60;
    pub const SESSION_TTL_SECONDS: i64 = 8 * 60 * 60;

    pub fn anonymous(now: i64) -> Self {
        Self {
            csrf: random_token(),
            expires_at: now + Self::TTL_SECONDS,
            session_token: None,
        }
    }

    /// Bind a fresh CSRF value to the opaque browser session token.
    pub fn for_session(now: i64, token: &str) -> Self {
        Self {
            csrf: random_token(),
            expires_at: now + Self::SESSION_TTL_SECONDS,
            session_token: Some(token.to_owned()),
        }
    }

    /// Rotate a session without extending its original expiry.
    pub fn for_session_until(token: &str, expires_at: i64) -> Self {
        Self {
            csrf: random_token(),
            expires_at,
            session_token: Some(token.to_owned()),
        }
    }

    pub fn session_token(&self) -> Option<&str> {
        self.session_token.as_deref()
    }

    pub fn max_age(&self) -> i64 {
        (self.expires_at - chrono::Utc::now().timestamp()).max(0)
    }
}

/// Domain-separated authenticated encryption using the configured signing key.
/// Instances sharing the signing key can read each other's short-lived cookies.
pub struct BrowserCookies(Aes256Gcm);

impl BrowserCookies {
    pub fn new(signing_material: &[u8]) -> Self {
        let mut digest = Sha256::new();
        digest.update(COOKIE_CONTEXT);
        digest.update(signing_material);
        Self(Aes256Gcm::new(&digest.finalize()))
    }

    pub fn seal(&self, state: &BrowserState) -> Option<String> {
        let plaintext = serde_json::to_vec(state).ok()?;
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let ciphertext = self
            .0
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plaintext,
                    aad: COOKIE_CONTEXT,
                },
            )
            .ok()?;
        let mut bytes = nonce.to_vec();
        bytes.extend(ciphertext);
        Some(URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn open(&self, encoded: &str, now: i64) -> Option<BrowserState> {
        if encoded.len() > 2048 {
            return None;
        }
        let bytes = URL_SAFE_NO_PAD.decode(encoded).ok()?;
        let (nonce, ciphertext) = bytes.split_at_checked(12)?;
        let plaintext = self
            .0
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: COOKIE_CONTEXT,
                },
            )
            .ok()?;
        let state: BrowserState = serde_json::from_slice(&plaintext).ok()?;
        (now < state.expires_at).then_some(state)
    }
}

pub fn random_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn token_digest(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// Reject duplicate cookie headers or names rather than choosing one.
#[derive(Debug)]
pub struct InvalidCookie;

pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, InvalidCookie> {
    let mut headers = headers.get_all(header::COOKIE).iter();
    let Some(header) = headers.next() else {
        return Ok(None);
    };
    if headers.next().is_some() {
        return Err(InvalidCookie);
    }
    let mut values = header
        .to_str()
        .map_err(|_| InvalidCookie)?
        .split(';')
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(key, _)| *key == name)
        .map(|(_, value)| value);
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(InvalidCookie);
    }
    Ok((!value.is_empty()).then_some(value))
}

pub fn browser_cookie(value: &str, state: &BrowserState) -> Option<HeaderValue> {
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={}",
        state.max_age()
    ))
    .ok()
}

/// Require an explicitly configured origin and exactly one matching CSRF header.
pub fn valid_write(headers: &HeaderMap, origins: &[String], state: &BrowserState) -> bool {
    let origin = single_header(headers, header::ORIGIN.as_str());
    let csrf = single_header(headers, "x-csrf-token");
    fetch_site_allowed(headers)
        && origin.is_some_and(|origin| origins.iter().any(|allowed| allowed == origin))
        && csrf.is_some_and(|csrf| constant_time_equal(csrf, &state.csrf))
}

/// Browsers must not submit product requests from a different site.
pub fn fetch_site_allowed(headers: &HeaderMap) -> bool {
    !headers.contains_key("sec-fetch-site")
        || single_header(headers, "sec-fetch-site")
            .is_some_and(|site| matches!(site, "same-origin" | "same-site" | "none"))
}

pub fn read_origin_allowed(headers: &HeaderMap, origins: &[String]) -> bool {
    fetch_site_allowed(headers)
        && (!headers.contains_key(header::ORIGIN)
            || single_header(headers, header::ORIGIN.as_str())
                .is_some_and(|origin| origins.iter().any(|allowed| allowed == origin)))
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

pub(crate) fn constant_time_equal(left: &str, right: &str) -> bool {
    let left = Sha256::digest(left.as_bytes());
    let right = Sha256::digest(right.as_bytes());
    left.iter()
        .zip(right.iter())
        .fold(0u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}
