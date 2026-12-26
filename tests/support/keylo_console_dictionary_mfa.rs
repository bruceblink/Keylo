//! A platform administrator without an organization uses a bound one-use proof.

use super::{business::BusinessFixture, business_mfa, dictionary_http as d, http};
use anyhow::{Context, Result};
use axum::http::Method;
use serde_json::json;

pub(crate) async fn platform_step_up(f: &BusinessFixture) -> Result<()> {
    let (browser, user, seed) = business_mfa::sign_in(f, false).await?;
    let key = d::key();
    let body = d::body("mfa");
    let path = d::platform();
    let required = d::create(f, &browser, &path, &body, &key).await?;
    http::expect(&required, 428, Some("step_up_required"))?;
    let id = required.body["verification_id"]
        .as_str()
        .context("missing verification ID")?;
    let code = business_mfa::next_code(&f.org.admin, &user, &seed).await?;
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
    let mut altered = body.clone();
    altered["name"] = json!("Changed");
    let mismatch = browser
        .write_with_headers(&f.org.router, Method::POST, &path, &altered, &headers)
        .await?;
    http::expect(&mismatch, 403, Some("permission_denied"))?;
    let success = browser
        .write_with_headers(&f.org.router, Method::POST, &path, &body, &headers)
        .await?;
    http::expect(&success, 201, None)?;
    let replay = browser
        .write_with_headers(&f.org.router, Method::POST, &path, &body, &headers)
        .await?;
    d::expect_replay(&success, &replay)?;
    let reused = browser
        .write_with_headers(
            &f.org.router,
            Method::POST,
            &path,
            &d::body("mfa_other"),
            &[("idempotency-key", &d::key()), ("x-step-up-proof", proof)],
        )
        .await?;
    http::expect(&reused, 403, Some("permission_denied"))?;
    Ok(())
}
