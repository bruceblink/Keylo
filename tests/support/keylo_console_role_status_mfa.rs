//! Verify step-up proof is bound to the requested role status change.

use super::super::{
    fixture::OrganizationFixture,
    http,
    mfa::{next_code, sign_in},
    role_edit::{context, etag, new_role},
    support::{count, key, same_result},
};
use super::change;
use anyhow::{ensure, Context, Result};
use serde_json::json;

pub(super) async fn check(f: &OrganizationFixture) -> Result<()> {
    let role = new_role(f, "Verified status").await?;
    let (browser, user, seed) = sign_in(f).await?;
    let before = context(f, &browser, &role).await?;
    http::expect(&before, 200, None)?;
    let version = etag(&before)?;
    let operation = key();
    let required = change(f, &browser, &role, &version, &operation, "disabled", None).await?;
    http::expect(&required, 428, Some("step_up_required"))?;
    ensure!(
        count(f, "operations", &operation).await? == 0,
        "verification claimed operation"
    );
    let id = required.body["verification_id"]
        .as_str()
        .context("missing verification ID")?;
    let code = next_code(&f.admin, &user, &seed).await?;
    let verified = browser
        .post(
            &f.router,
            "/api/v1/session/step-up",
            &json!({"verification_id":id,"code":code}),
        )
        .await?;
    http::expect(&verified, 200, None)?;
    let proof = verified.body["proof"].as_str().context("missing proof")?;
    http::expect(
        &change(
            f,
            &browser,
            &role,
            &version,
            &operation,
            "active",
            Some(proof),
        )
        .await?,
        403,
        Some("permission_denied"),
    )?;
    let changed = change(
        f,
        &browser,
        &role,
        &version,
        &operation,
        "disabled",
        Some(proof),
    )
    .await?;
    http::expect(&changed, 200, None)?;
    let replay = change(
        f,
        &browser,
        &role,
        &version,
        &operation,
        "disabled",
        Some(proof),
    )
    .await?;
    http::expect(&replay, 200, None)?;
    same_result(&changed, &replay)?;
    let next = key();
    http::expect(
        &change(
            f,
            &browser,
            &role,
            &etag(&changed)?,
            &next,
            "active",
            Some(proof),
        )
        .await?,
        403,
        Some("permission_denied"),
    )?;
    ensure!(
        count(f, "operations", &next).await? == 0,
        "reused proof claimed operation"
    );
    Ok(())
}
