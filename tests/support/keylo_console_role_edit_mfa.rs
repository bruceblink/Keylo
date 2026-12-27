//! Verify an edit proof is bound to the exact role, version and request.

use super::{
    fixture::OrganizationFixture,
    http,
    mfa::{next_code, sign_in},
    role_edit::{context, etag, new_role, replace},
    support::{count, key, same_result},
};
use anyhow::{ensure, Context, Result};
use serde_json::json;

pub(crate) async fn check(f: &OrganizationFixture) -> Result<()> {
    let role = new_role(f, "Verified edit").await?;
    let (browser, user, seed) = sign_in(f).await?;
    let current = context(f, &browser, &role).await?;
    http::expect(&current, 200, None)?;
    let version = etag(&current)?;
    let operation = key();
    let body = json!({"name":"Verified update","permissions":["organization.parameters.write"]});
    let required = replace(f, &browser, &role, &version, &operation, &body, None).await?;
    http::expect(&required, 428, Some("step_up_required"))?;
    ensure!(
        count(f, "operations", &operation).await? == 0,
        "step-up committed an operation"
    );
    let id = required.body["verification_id"]
        .as_str()
        .context("missing verification ID")?;
    let code = next_code(&f.admin, &user, &seed).await?;
    let verification = browser
        .post(
            &f.router,
            "/api/v1/session/step-up",
            &json!({"verification_id":id,"code":code}),
        )
        .await?;
    http::expect(&verification, 200, None)?;
    let proof = verification.body["proof"]
        .as_str()
        .context("missing proof")?;
    let changed = json!({"name":"Different edit","permissions":["organization.parameters.write"]});
    http::expect(
        &replace(
            f,
            &browser,
            &role,
            &version,
            &operation,
            &changed,
            Some(proof),
        )
        .await?,
        403,
        Some("permission_denied"),
    )?;
    let edited = replace(f, &browser, &role, &version, &operation, &body, Some(proof)).await?;
    http::expect(&edited, 200, None)?;
    let replay = replace(f, &browser, &role, &version, &operation, &body, Some(proof)).await?;
    http::expect(&replay, 200, None)?;
    same_result(&edited, &replay)?;
    let next = key();
    http::expect(
        &replace(
            f,
            &browser,
            &role,
            &etag(&edited)?,
            &next,
            &body,
            Some(proof),
        )
        .await?,
        403,
        Some("permission_denied"),
    )?;
    ensure!(
        count(f, "operations", &next).await? == 0,
        "reused proof claimed an operation"
    );
    Ok(())
}
