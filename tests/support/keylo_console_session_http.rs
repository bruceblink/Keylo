//! Browser requests for session acceptance. Keep cookies and credentials in memory.

use super::http::{self, Reply, ORIGIN};
use anyhow::{ensure, Context, Result};
use axum::{
    body::Body,
    http::{header, Method, Request},
    Router,
};
use keylo::{
    config::Config,
    keylo_console::browser::{BrowserCookies, SESSION_COOKIE},
};
use serde_json::Value;

#[derive(Clone)]
pub(crate) struct Browser {
    pub(crate) cookie: String,
    pub(crate) csrf: String,
}

impl Browser {
    pub(crate) fn from_reply(reply: &Reply) -> Result<Self> {
        let cookie = reply
            .headers
            .get(header::SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .filter(|value| value.starts_with(SESSION_COOKIE))
            .context("response did not set the browser cookie")?;
        let csrf = reply.body["csrf_token"]
            .as_str()
            .filter(|value| !value.is_empty())
            .context("response did not return a CSRF token")?;
        Ok(Self {
            cookie: cookie.into(),
            csrf: csrf.into(),
        })
    }

    pub(crate) fn token(&self, config: &Config) -> Result<String> {
        let value = self
            .cookie
            .split_once('=')
            .context("invalid browser cookie")?
            .1;
        BrowserCookies::new(config.jwt_private_key_pem.as_bytes())
            .open(value, chrono::Utc::now().timestamp())
            .and_then(|state| state.session_token().map(str::to_owned))
            .context("cookie does not contain a live session token")
    }

    pub(crate) async fn request(
        &self,
        router: &Router,
        method: Method,
        path: &str,
        body: Option<&Value>,
        origin: Option<&str>,
        csrf: Option<&str>,
    ) -> Result<Reply> {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, &self.cookie);
        if let Some(origin) = origin {
            request = request.header(header::ORIGIN, origin);
        }
        if let Some(csrf) = csrf {
            request = request.header("x-csrf-token", csrf);
        }
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        let request = request
            .body(Body::from(body.map(Value::to_string).unwrap_or_default()))
            .map_err(|_| anyhow::anyhow!("could not build session request"))?;
        let reply = http::send(router, request).await?;
        if let Some(body) = body {
            let response = reply.body.to_string();
            for field in ["password", "verification_id"] {
                if let Some(value) = body[field].as_str() {
                    ensure!(
                        value.is_empty() || !response.contains(value),
                        "response exposed a credential"
                    );
                }
            }
            // A short TOTP can occur by chance inside a random proof or CSRF
            // token. Check for an echoed JSON value without matching substrings.
            if let Some(code) = body["code"].as_str() {
                ensure!(
                    !contains_value(&reply.body, code),
                    "response echoed the TOTP code"
                );
            }
        }
        Ok(reply)
    }

    pub(crate) async fn write(
        &self,
        router: &Router,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Reply> {
        self.request(router, method, path, body, Some(ORIGIN), Some(&self.csrf))
            .await
    }

    pub(crate) async fn get(&self, router: &Router, path: &str) -> Result<Reply> {
        self.request(router, Method::GET, path, None, None, None)
            .await
    }
}

fn contains_value(value: &Value, expected: &str) -> bool {
    match value {
        Value::String(value) => value == expected,
        Value::Array(values) => values.iter().any(|value| contains_value(value, expected)),
        Value::Object(values) => values.values().any(|value| contains_value(value, expected)),
        _ => false,
    }
}
