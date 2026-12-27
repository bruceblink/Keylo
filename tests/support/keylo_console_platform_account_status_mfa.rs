//! A status change requires a one-use proof bound to its original request.

use super::{business::BusinessFixture, business_mfa, http, support::*};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use serde_json::json;

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    let (browser, user, seed) = business_mfa::sign_in(f, false).await?;
    let target = &f.org.target_user;
    let path = format!("{}/status", path(target));
    let version = version(f, target).await?;
    let operation = key();
    let body = json!({"status":"disabled"});
    let headers = [
        ("if-match", version.as_str()),
        ("idempotency-key", operation.as_str()),
    ];
    let required = browser
        .write_with_headers(&f.org.router, Method::PUT, &path, &body, &headers)
        .await?;
    http::expect(&required, 428, Some("step_up_required"))?;
    ensure!(
        count(&f.org.admin, &operation, false).await? == 0,
        "step-up created a receipt"
    );
    let verification = required.body["verification_id"]
        .as_str()
        .context("missing verification ID")?;
    let code = business_mfa::next_code(&f.org.admin, &user, &seed).await?;
    let verified = browser
        .post(
            &f.org.router,
            "/api/v1/session/step-up",
            &json!({"verification_id":verification,"code":code}),
        )
        .await?;
    http::expect(&verified, 200, None)?;
    let proof = verified.body["proof"]
        .as_str()
        .context("missing step-up proof")?;
    let headers = [headers[0], headers[1], ("x-step-up-proof", proof)];
    let other_operation = key();
    let mismatch = browser
        .write_with_headers(
            &f.org.router,
            Method::PUT,
            &path,
            &body,
            &[
                headers[0],
                ("idempotency-key", &other_operation),
                headers[2],
            ],
        )
        .await?;
    http::expect(&mismatch, 403, Some("permission_denied"))?;
    let unchanged = browser
        .write_with_headers(
            &f.org.router,
            Method::PUT,
            &path,
            &json!({"status":"active"}),
            &[headers[0], ("idempotency-key", &other_operation)],
        )
        .await?;
    http::expect(&unchanged, 409, Some("invalid_transition"))?;
    let success = browser
        .write_with_headers(&f.org.router, Method::PUT, &path, &body, &headers)
        .await?;
    http::expect(&success, 200, None)?;
    let replay = browser
        .write_with_headers(&f.org.router, Method::PUT, &path, &body, &headers)
        .await?;
    http::expect(&replay, 200, None)?;
    ensure!(
        success.body == replay.body && etag(&success)? == etag(&replay)?,
        "verified replay changed result"
    );
    let next = key();
    let reused = browser
        .write_with_headers(
            &f.org.router,
            Method::PUT,
            &path,
            &json!({"status":"active"}),
            &[
                ("if-match", etag(&success)?),
                ("idempotency-key", &next),
                ("x-step-up-proof", proof),
            ],
        )
        .await?;
    http::expect(&reused, 403, Some("permission_denied"))?;
    ensure!(
        count(&f.org.admin, &next, false).await? == 0,
        "reused proof created an operation"
    );
    Ok(())
}
