//! Verify that creating a role requires a proof bound to the original request.

use super::{
    creation::create,
    fixture::OrganizationFixture,
    http,
    mfa::{next_code, sign_in},
    support::{count, key, same_result},
};
use anyhow::{ensure, Context, Result};
use serde_json::json;

pub(crate) async fn check(f: &OrganizationFixture) -> Result<()> {
    let (browser, user, seed) = sign_in(f).await?;
    let operation = key();
    let body = json!({"name":"Verified role", "permissions":["organization.parameters.read"]});
    let required = create(f, &browser, &operation, &body, None).await?;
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
            &json!({"verification_id":id, "code":code}),
        )
        .await?;
    http::expect(&verification, 200, None)?;
    let proof = verification.body["proof"]
        .as_str()
        .context("missing proof")?;
    let changed = json!({"name":"Different role", "permissions":["organization.parameters.read"]});
    http::expect(
        &create(f, &browser, &operation, &changed, Some(proof)).await?,
        403,
        Some("permission_denied"),
    )?;
    let created = create(f, &browser, &operation, &body, Some(proof)).await?;
    http::expect(&created, 201, None)?;
    let replay = create(f, &browser, &operation, &body, Some(proof)).await?;
    http::expect(&replay, 201, None)?;
    same_result(&created, &replay)?;
    let next_operation = key();
    http::expect(
        &create(f, &browser, &next_operation, &body, Some(proof)).await?,
        403,
        Some("permission_denied"),
    )?;
    ensure!(
        count(f, "operations", &next_operation).await? == 0,
        "reused proof claimed an operation"
    );
    Ok(())
}
