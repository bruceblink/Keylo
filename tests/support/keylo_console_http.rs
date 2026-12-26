//! In-process browser requests. Do not include cookies, tokens or bodies in errors.

use anyhow::{ensure, Context, Result};
use axum::{
    body::Body,
    http::{header, HeaderMap, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

pub(crate) const ORIGIN: &str = "https://console.example.test";

pub(crate) struct Reply {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Value,
}

pub(crate) struct Browser {
    cookie: String,
    pub(crate) csrf: String,
}

impl Browser {
    pub(crate) fn from_bootstrap(reply: &Reply) -> Result<Self> {
        let cookie = reply
            .headers
            .get(header::SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .context("bootstrap did not set a browser cookie")?
            .to_owned();
        let csrf = reply.body["csrf_token"]
            .as_str()
            .filter(|value| !value.is_empty())
            .context("bootstrap did not return a CSRF token")?
            .to_owned();
        Ok(Self { cookie, csrf })
    }

    pub(crate) async fn write(
        &self,
        router: &Router,
        path: &str,
        body: Value,
        origin: Option<&str>,
        csrf: Option<&str>,
    ) -> Result<Reply> {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, &self.cookie);
        if let Some(origin) = origin {
            request = request.header(header::ORIGIN, origin);
        }
        if let Some(csrf) = csrf {
            request = request.header("x-csrf-token", csrf);
        }
        let credentials = [
            body["installation_credential"].as_str(),
            body["administrator"]["password"].as_str(),
        ];
        let request = request
            .body(Body::from(body.to_string()))
            .map_err(|_| anyhow::anyhow!("could not build browser request"))?;
        let reply = send(router, request).await?;
        let response = reply.body.to_string();
        ensure!(
            credentials
                .into_iter()
                .flatten()
                .all(|value| value.is_empty() || !response.contains(value)),
            "response exposed a credential"
        );
        Ok(reply)
    }

    pub(crate) async fn post(&self, router: &Router, path: &str, body: Value) -> Result<Reply> {
        self.write(router, path, body, Some(ORIGIN), Some(&self.csrf))
            .await
    }

    pub(crate) fn with_tampered_cookie(&self) -> Self {
        Self {
            cookie: format!("{}x", self.cookie),
            csrf: self.csrf.clone(),
        }
    }
}

pub(crate) async fn bootstrap(router: &Router) -> Result<Reply> {
    bootstrap_from(router, None).await
}

pub(crate) async fn get(router: &Router, path: &str) -> Result<Reply> {
    let request = Request::builder()
        .uri(path)
        .body(Body::empty())
        .context("could not build GET request")?;
    send(router, request).await
}

pub(crate) async fn bootstrap_from(router: &Router, origin: Option<&str>) -> Result<Reply> {
    let mut request = Request::builder().uri("/api/v1/bootstrap");
    if let Some(origin) = origin {
        request = request.header(header::ORIGIN, origin);
    }
    let request = request
        .body(Body::empty())
        .context("could not build bootstrap request")?;
    send(router, request).await
}

pub(crate) async fn send(router: &Router, request: Request<Body>) -> Result<Reply> {
    let response = router
        .clone()
        .oneshot(request)
        .await
        .map_err(|_| anyhow::anyhow!("router request failed"))?;
    let (parts, body) = response.into_parts();
    let bytes = body
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("response body failed"))?
        .to_bytes();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("response is not JSON"))?
    };
    Ok(Reply {
        status: parts.status,
        headers: parts.headers,
        body,
    })
}
