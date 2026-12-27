//! Exercise the real TOTP verification endpoint and one-use role-change proof.

use super::{
    fixture::{OrganizationFixture, ADMIN_ROLE, MEMBER_ROLE, MFA_KEY},
    http::{self, Browser},
    support::{count, etag, key},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::{
    db,
    models::{encrypt_totp_seed, generate_totp_seed, verify_totp_code},
};
use serde_json::json;
use sqlx::PgPool;
use totp_rs::{Algorithm, Secret, TOTP};

pub(crate) async fn check_step_up(f: &OrganizationFixture, _runtime: &PgPool) -> Result<()> {
    let (browser, user, seed) = sign_in(f).await.context("sign in with TOTP")?;
    let path = f.member_roles_path();
    let version = etag(f, &path).await?;
    let operation = key();
    let body = json!({"role_ids":[MEMBER_ROLE]});
    let headers = [
        ("if-match", version.as_str()),
        ("idempotency-key", operation.as_str()),
    ];
    let required = browser
        .write_with_headers(&f.router, Method::PUT, &path, &body, &headers)
        .await?;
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
        .context("missing step-up proof")?;
    let headers = [
        ("if-match", version.as_str()),
        ("idempotency-key", operation.as_str()),
        ("x-step-up-proof", proof),
    ];
    check_mismatch(f, &browser, &path, &version, &operation, proof).await?;
    let success = browser
        .write_with_headers(&f.router, Method::PUT, &path, &body, &headers)
        .await?;
    http::expect(&success, 200, None)?;
    let replay = browser
        .write_with_headers(&f.router, Method::PUT, &path, &body, &headers)
        .await?;
    http::expect(&replay, 200, None)?;
    super::support::same_result(&success, &replay)?;
    let next_operation = key();
    let current_version = etag(f, &path).await?;
    ensure!(
        current_version != version,
        "successful change did not update version"
    );
    let reused = browser
        .write_with_headers(
            &f.router,
            Method::PUT,
            &path,
            &json!({"role_ids":[]}),
            &[
                ("if-match", &current_version),
                ("idempotency-key", &next_operation),
                ("x-step-up-proof", proof),
            ],
        )
        .await?;
    http::expect(&reused, 403, Some("permission_denied"))?;
    ensure!(
        count(f, "operations", &next_operation).await? == 0,
        "reused proof created an operation"
    );
    Ok(())
}

async fn check_mismatch(
    f: &OrganizationFixture,
    browser: &Browser,
    path: &str,
    version: &str,
    operation: &str,
    proof: &str,
) -> Result<()> {
    let other_operation = key();
    let other_target = format!(
        "/api/v1/organizations/{}/members/{}/roles",
        f.organization, f.actor
    );
    let other_version = etag(f, &other_target).await?;
    for (target, tag, key, body) in [
        (path, version, operation, json!({"role_ids":[]})),
        (
            path,
            version,
            other_operation.as_str(),
            json!({"role_ids":[MEMBER_ROLE]}),
        ),
        (
            other_target.as_str(),
            other_version.as_str(),
            operation,
            json!({"role_ids":[MEMBER_ROLE]}),
        ),
    ] {
        let reply = browser
            .write_with_headers(
                &f.router,
                Method::PUT,
                target,
                &body,
                &[
                    ("if-match", tag),
                    ("idempotency-key", key),
                    ("x-step-up-proof", proof),
                ],
            )
            .await?;
        http::expect(&reply, 403, Some("permission_denied"))?;
    }
    // Change the actual assignment version without consuming the proof.
    let mut tx = f.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("INSERT INTO organization_role_bindings (organization_id, principal_id, role_id) VALUES ($1, $2, $3)")
        .bind(&f.organization).bind(&f.target).bind(MEMBER_ROLE).execute(&mut *tx).await?;
    tx.commit().await?;
    let changed = etag(f, path).await?;
    ensure!(changed != version, "test assignment did not change version");
    let rejected = browser
        .write_with_headers(
            &f.router,
            Method::PUT,
            path,
            &json!({"role_ids":[MEMBER_ROLE]}),
            &[
                ("if-match", &changed),
                ("idempotency-key", operation),
                ("x-step-up-proof", proof),
            ],
        )
        .await?;
    http::expect(&rejected, 403, Some("permission_denied"))?;
    let mut tx = f.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("DELETE FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3")
        .bind(&f.organization).bind(&f.target).bind(MEMBER_ROLE).execute(&mut *tx).await?;
    tx.commit().await?;
    ensure!(
        etag(f, path).await? == version,
        "original version was not restored"
    );
    Ok(())
}

pub(crate) async fn sign_in(f: &OrganizationFixture) -> Result<(Browser, String, String)> {
    let username = format!("mfa-{}", key());
    let password = format!("Aa1!{}", key());
    let user = db::create_user(
        &f.admin,
        &username,
        &format!("{username}@example.test"),
        Some(&password),
    )
    .await?;
    let principal = super::fixture::principal(&f.admin, &user.id).await?;
    db::upsert_organization_membership(&f.admin, &f.organization, &principal, "active", None, None)
        .await?;
    db::assign_organization_role(&f.admin, &f.organization, &principal, ADMIN_ROLE, None).await?;
    let seed = generate_totp_seed();
    let encrypted =
        encrypt_totp_seed(&seed, &MFA_KEY).map_err(|_| anyhow::anyhow!("encrypt test TOTP"))?;
    db::save_pending_totp_credential(&f.admin, &user.id, &encrypted).await?;
    ensure!(
        db::enable_totp_credential(&f.admin, &user.id, 0).await?,
        "enable test TOTP"
    );
    let browser = http::bootstrap(&f.router).await?;
    let login = browser
        .post(
            &f.router,
            "/api/v1/session",
            &json!({"username":username,"password":password}),
        )
        .await?;
    http::expect(&login, 202, None)?;
    let id = login.body["verification_id"]
        .as_str()
        .context("missing login verification ID")?;
    let code = next_code(&f.admin, &user.id, &seed).await?;
    let verified = browser
        .post(
            &f.router,
            "/api/v1/session/verification",
            &json!({"verification_id":id,"code":code}),
        )
        .await?;
    http::expect(&verified, 200, None)?;
    Ok((Browser::from_reply(&verified)?, user.id, seed))
}

pub(crate) async fn next_code(admin: &PgPool, user: &str, seed: &str) -> Result<String> {
    let mut tx = admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let last: Option<i64> = sqlx::query_scalar(
        "SELECT last_verified_step FROM mfa_totp_credentials WHERE user_id = $1",
    )
    .bind(user)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    let secret = Secret::Encoded(seed.to_owned())
        .to_bytes()
        .map_err(|_| anyhow::anyhow!("invalid test seed"))?;
    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        0,
        30,
        secret,
        Some("Keylo".into()),
        "test".into(),
    )
    .map_err(|_| anyhow::anyhow!("invalid test TOTP"))?;
    let now = chrono::Utc::now().timestamp() as u64;
    let current = (now / 30) as i64;
    for step in current.max(last.unwrap_or(0) + 1)..=current + 1 {
        let code = totp.generate(step as u64 * 30);
        if verify_totp_code(seed, &code, now).map_err(|_| anyhow::anyhow!("verify test TOTP"))?
            == Some(step)
        {
            return Ok(code);
        }
    }
    anyhow::bail!("no unused TOTP step is currently valid")
}
