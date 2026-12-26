//! Verify bound, single-use step-up proofs for both announcement scopes.

use super::{announcements as a, business::BusinessFixture, business_mfa, http};
use anyhow::{Context, Result};
use axum::http::Method;
use serde_json::json;

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    let (platform, user, seed) = business_mfa::sign_in(f, false).await?;
    exercise(f, &platform, &user, &seed, &a::platform()).await?;
    let (org, user, seed) = business_mfa::sign_in(f, true).await?;
    exercise(f, &org, &user, &seed, &a::organization(&f.org.organization)).await
}

async fn exercise(
    f: &BusinessFixture,
    browser: &http::Browser,
    user: &str,
    seed: &str,
    path: &str,
) -> Result<()> {
    let body = a::body("Verified", "all");
    let key = a::key();
    let required = a::create(f, browser, path, &body, &key).await?;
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
        ("idempotency-key", key.as_str()),
        ("x-step-up-proof", proof),
    ];
    let altered = a::body("Changed", "all");
    let mismatch = browser
        .write_with_headers(&f.org.router, Method::POST, path, &altered, &headers)
        .await?;
    http::expect(&mismatch, 403, Some("permission_denied"))?;
    let success = browser
        .write_with_headers(&f.org.router, Method::POST, path, &body, &headers)
        .await?;
    http::expect(&success, 201, None)?;
    let replay = browser
        .write_with_headers(&f.org.router, Method::POST, path, &body, &headers)
        .await?;
    a::same(&success, &replay).context("verified creation replay")?;
    let next_key = a::key();
    let reused = browser
        .write_with_headers(
            &f.org.router,
            Method::POST,
            path,
            &altered,
            &[("idempotency-key", &next_key), ("x-step-up-proof", proof)],
        )
        .await?;
    http::expect(&reused, 403, Some("permission_denied"))
}
