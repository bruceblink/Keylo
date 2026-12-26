//! File uploads bind step-up proofs to the name, content and operation ID.

use super::{business::BusinessFixture, business_mfa, http};
use anyhow::{Context, Result};
use axum::http::Method;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::json;
use uuid::Uuid;

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    let (browser, user, seed) = business_mfa::sign_in(f, true).await?;
    let path = format!("/api/v1/organizations/{}/files", f.org.organization);
    let key = Uuid::new_v4().simple().to_string();
    let input = json!({"name":"verified.txt", "media_type":"text/plain", "content_base64":STANDARD.encode(b"original")});
    let required = browser
        .write_with_headers(
            &f.org.router,
            Method::POST,
            &path,
            &input,
            &[("idempotency-key", &key)],
        )
        .await?;
    http::expect(&required, 428, Some("step_up_required"))?;
    let id = required.body["verification_id"]
        .as_str()
        .context("missing file verification ID")?;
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
        .context("missing file verification proof")?;
    let headers = [
        ("idempotency-key", key.as_str()),
        ("x-step-up-proof", proof),
    ];
    for (field, value) in [
        ("name", json!("changed.txt")),
        ("content_base64", json!(STANDARD.encode(b"changed"))),
    ] {
        let mut changed = input.clone();
        changed[field] = value;
        let mismatch = browser
            .write_with_headers(&f.org.router, Method::POST, &path, &changed, &headers)
            .await?;
        http::expect(&mismatch, 403, Some("permission_denied"))?;
    }
    let saved = browser
        .write_with_headers(&f.org.router, Method::POST, &path, &input, &headers)
        .await?;
    http::expect(&saved, 201, None)?;
    let replay = browser
        .write_with_headers(&f.org.router, Method::POST, &path, &input, &headers)
        .await?;
    http::expect(&replay, 201, None)?;
    anyhow::ensure!(
        saved.body == replay.body,
        "verified file replay changed metadata"
    );
    let next_key = Uuid::new_v4().simple().to_string();
    let reused = browser
        .write_with_headers(
            &f.org.router,
            Method::POST,
            &path,
            &input,
            &[("idempotency-key", &next_key), ("x-step-up-proof", proof)],
        )
        .await?;
    http::expect(&reused, 403, Some("permission_denied"))
}
