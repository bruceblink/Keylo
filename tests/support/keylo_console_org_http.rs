//! Browser requests use the real product router without opening a listener.
//! Cookies, passwords and CSRF values stay in memory and out of diagnostics.

use anyhow::{Context, Result};
use axum::{
    body::{Body, Bytes},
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

#[derive(Clone)]
pub(crate) struct Browser {
    cookie: String,
    csrf: String,
}

impl Browser {
    /// Capture the rotated cookie and token after bootstrap, login or selection.
    pub(crate) fn from_reply(reply: &Reply) -> Result<Self> {
        let cookie = reply
            .headers
            .get(header::SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .context("missing browser cookie")?;
        let csrf = reply.body["csrf_token"]
            .as_str()
            .filter(|value| !value.is_empty())
            .context("missing browser CSRF token")?;
        Ok(Self {
            cookie: cookie.into(),
            csrf: csrf.into(),
        })
    }

    pub(crate) async fn get(&self, router: &Router, path: &str) -> Result<Reply> {
        self.get_with_headers(router, path, &[]).await
    }

    pub(crate) async fn get_with_headers(
        &self,
        router: &Router,
        path: &str,
        headers: &[(&str, &str)],
    ) -> Result<Reply> {
        decode(self.get_raw(router, path, headers).await?)
    }

    /// Preserve binary response bytes for download tests.
    pub(crate) async fn get_raw(
        &self,
        router: &Router,
        path: &str,
        headers: &[(&str, &str)],
    ) -> Result<(StatusCode, HeaderMap, Bytes)> {
        let mut request = Request::builder()
            .uri(path)
            .header(header::COOKIE, &self.cookie);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        send_raw(router, request.body(Body::empty())?).await
    }

    pub(crate) async fn post(&self, router: &Router, path: &str, body: &Value) -> Result<Reply> {
        self.write(router, Method::POST, path, body).await
    }

    pub(crate) async fn write(
        &self,
        router: &Router,
        method: Method,
        path: &str,
        body: &Value,
    ) -> Result<Reply> {
        self.write_with_headers(router, method, path, body, &[])
            .await
    }

    pub(crate) async fn write_with_headers(
        &self,
        router: &Router,
        method: Method,
        path: &str,
        body: &Value,
        headers: &[(&str, &str)],
    ) -> Result<Reply> {
        decode(
            self.write_raw(
                router,
                method,
                path,
                body.to_string(),
                "application/json",
                headers,
            )
            .await?,
        )
    }

    /// Submit malformed media types and bounded request bodies to the real router.
    pub(crate) async fn write_raw(
        &self,
        router: &Router,
        method: Method,
        path: &str,
        body: String,
        content_type: &str,
        headers: &[(&str, &str)],
    ) -> Result<(StatusCode, HeaderMap, Bytes)> {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, &self.cookie)
            .header(header::ORIGIN, ORIGIN)
            .header("x-csrf-token", &self.csrf)
            .header(header::CONTENT_TYPE, content_type);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(Body::from(body))?;
        send_raw(router, request).await
    }
}

pub(crate) async fn bootstrap(router: &Router) -> Result<Browser> {
    let request = Request::builder()
        .uri("/api/v1/bootstrap")
        .body(Body::empty())?;
    let reply = send(router, request).await?;
    expect(&reply, 200, None)?;
    Browser::from_reply(&reply)
}

pub(crate) async fn anonymous_get(router: &Router, path: &str) -> Result<Reply> {
    send(router, Request::builder().uri(path).body(Body::empty())?).await
}

async fn send(router: &Router, request: Request<Body>) -> Result<Reply> {
    decode(send_raw(router, request).await?)
}

async fn send_raw(
    router: &Router,
    request: Request<Body>,
) -> Result<(StatusCode, HeaderMap, Bytes)> {
    let response = router
        .clone()
        .oneshot(request)
        .await
        .map_err(|_| anyhow::anyhow!("product router request failed"))?;
    let (parts, body) = response.into_parts();
    let bytes = body
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("response body failed"))?
        .to_bytes();
    Ok((parts.status, parts.headers, bytes))
}

fn decode((status, headers, bytes): (StatusCode, HeaderMap, Bytes)) -> Result<Reply> {
    let body = serde_json::from_slice(&bytes).context("response is not JSON")?;
    Ok(Reply {
        status,
        headers,
        body,
    })
}

/// Never print response bodies, which can contain browser credentials.
pub(crate) fn expect(reply: &Reply, status: u16, code: Option<&str>) -> Result<()> {
    anyhow::ensure!(
        reply.status.as_u16() == status,
        "expected HTTP {status}, received {}",
        reply.status.as_u16()
    );
    if let Some(code) = code {
        anyhow::ensure!(
            reply.body["code"] == code
                && reply.body["message"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty())
                && reply.body["request_id"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty()),
            "expected structured error {code}"
        );
    } else {
        anyhow::ensure!(
            reply.headers.get("x-request-id").is_some()
                && reply
                    .headers
                    .get(header::CACHE_CONTROL)
                    .is_some_and(|v| v == "no-store"),
            "missing request metadata or cache protection"
        );
    }
    Ok(())
}
