//! Send the real browser recovery requests and obtain bound TOTP proofs.

use super::{
    business::BusinessFixture,
    business_mfa,
    http::{self, Browser, Reply},
};
use anyhow::{Context, Result};
use axum::http::Method;
use serde_json::json;
use uuid::Uuid;

pub(crate) fn key() -> String {
    Uuid::new_v4().to_string()
}

pub(crate) fn path(id: &str) -> String {
    format!("/api/v1/platform/certificates/{id}/renewal-recovery")
}

pub(crate) async fn read(f: &BusinessFixture, browser: &Browser, id: &str) -> Result<Reply> {
    browser.get(&f.org.router, &path(id)).await
}

pub(crate) async fn version(f: &BusinessFixture, browser: &Browser, id: &str) -> Result<String> {
    let reply = read(f, browser, id).await?;
    http::expect(&reply, 200, None)?;
    anyhow::ensure!(
        reply.body == json!({"certificate_id":id}),
        "unexpected recovery metadata"
    );
    let tag = reply
        .headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .context("missing ETag")?;
    anyhow::ensure!(
        tag.len() == 66
            && tag.starts_with('"')
            && tag.ends_with('"')
            && tag[1..65].bytes().all(|b| b.is_ascii_hexdigit()),
        "expected strong ETag"
    );
    Ok(tag.to_owned())
}

pub(crate) async fn post(
    f: &BusinessFixture,
    browser: &Browser,
    id: &str,
    version: &str,
    key: &str,
    proof: Option<&str>,
) -> Result<Reply> {
    let mut headers = vec![("if-match", version), ("idempotency-key", key)];
    if let Some(proof) = proof {
        headers.push(("x-step-up-proof", proof));
    }
    browser
        .write_with_headers(&f.org.router, Method::POST, &path(id), &json!({}), &headers)
        .await
}

pub(crate) async fn proof(
    f: &BusinessFixture,
    actor: (&Browser, &str, &str),
    id: &str,
    version: &str,
    key: &str,
) -> Result<String> {
    let (browser, user, seed) = actor;
    let required = post(f, browser, id, version, key, None).await?;
    http::expect(&required, 428, Some("step_up_required"))?;
    let verification = required.body["verification_id"]
        .as_str()
        .context("missing verification ID")?;
    let code = business_mfa::next_code(&f.org.admin, user, seed).await?;
    let verified = browser
        .post(
            &f.org.router,
            "/api/v1/session/step-up",
            &json!({"verification_id":verification,"code":code}),
        )
        .await?;
    http::expect(&verified, 200, None)?;
    Ok(verified.body["proof"]
        .as_str()
        .context("missing proof")?
        .to_owned())
}
