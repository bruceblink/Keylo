//! Exercise step-up for platform and organization parameter writes.

use super::{business::BusinessFixture, business_mfa, http, parameters as p};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use serde_json::{json, Value};

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    let (platform, user, seed) = business_mfa::sign_in(f, false).await?;
    let path = p::item(&p::platform(), p::ACTIVITY);
    exercise(
        f,
        &platform,
        &user,
        &seed,
        &path,
        json!({"value":true,"overridable":true}),
        json!({"value":false,"overridable":true}),
    )
    .await?;
    let (organization, user, seed) = business_mfa::sign_in(f, true).await?;
    let path = p::item(&p::organization(&f.org.organization), p::WELCOME);
    exercise(
        f,
        &organization,
        &user,
        &seed,
        &path,
        json!({"value":"Verified"}),
        json!({"value":"Different"}),
    )
    .await
}

async fn exercise(
    f: &BusinessFixture,
    browser: &http::Browser,
    user: &str,
    seed: &str,
    path: &str,
    body: Value,
    changed: Value,
) -> Result<()> {
    let before = p::read(f, browser, path).await?;
    http::expect(&before, 200, None)?;
    let version = p::etag(&before)?;
    let key = p::key();
    let required = p::replace(f, browser, path, &body, version, &key).await?;
    http::expect(&required, 428, Some("step_up_required"))?;
    let id = required.body["verification_id"]
        .as_str()
        .context("missing verification ID")?;
    let code = business_mfa::next_code(&f.org.admin, user, seed).await?;
    let verified = browser
        .post(
            &f.org.router,
            "/api/v1/session/step-up",
            &json!({"verification_id":id,"code":code}),
        )
        .await?;
    http::expect(&verified, 200, None)?;
    let proof = verified.body["proof"]
        .as_str()
        .context("missing step-up proof")?;
    let headers = [
        ("if-match", version),
        ("idempotency-key", key.as_str()),
        ("x-step-up-proof", proof),
    ];
    let mismatch = browser
        .write_with_headers(&f.org.router, Method::PUT, path, &changed, &headers)
        .await?;
    http::expect(&mismatch, 403, Some("permission_denied"))?;
    let success = browser
        .write_with_headers(&f.org.router, Method::PUT, path, &body, &headers)
        .await?;
    http::expect(&success, 200, None)?;
    let replay = browser
        .write_with_headers(&f.org.router, Method::PUT, path, &body, &headers)
        .await?;
    http::expect(&replay, 200, None)?;
    ensure!(
        success.body == replay.body && p::etag(&success)? == p::etag(&replay)?,
        "verified replay changed result"
    );
    let next_key = p::key();
    let reused = browser
        .write_with_headers(
            &f.org.router,
            Method::PUT,
            path,
            &changed,
            &[
                ("if-match", p::etag(&success)?),
                ("idempotency-key", &next_key),
                ("x-step-up-proof", proof),
            ],
        )
        .await?;
    http::expect(&reused, 403, Some("permission_denied"))
}
