//! Browser checks, input validation, concurrent delivery and provider failure.

use super::{
    fixture::{self, Fixture},
    flow, http,
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use serde_json::json;
use sha2::{Digest, Sha256};

pub(crate) async fn browser_and_permissions(f: &Fixture) -> Result<()> {
    let path = f.invite_path();
    let recipient = fixture::recipient();
    let operation = fixture::key();
    let body = json!({"recipient":recipient});
    for headers in [
        vec![
            ("idempotency-key", operation.as_str()),
            ("origin", "https://untrusted.example.test"),
        ],
        vec![
            ("idempotency-key", operation.as_str()),
            ("x-csrf-token", "invalid"),
        ],
    ] {
        let denied = f
            .browser
            .write_with_headers(&f.router, Method::POST, &path, &body, &headers)
            .await?;
        http::expect(&denied, 403, Some("permission_denied"))?;
    }
    let invalid_key = f.invite(&recipient, "short").await?;
    http::expect(&invalid_key, 400, Some("validation_failed"))?;
    for recipient in [
        "bad",
        "a..b@example.test",
        "用@example.test",
        "a@-example.test",
    ] {
        let invalid = f.invite(recipient, &fixture::key()).await?;
        http::expect(&invalid, 400, Some("validation_failed"))?;
    }
    let anonymous = http::bootstrap(&f.router).await?;
    let denied = anonymous.write_with_headers(&f.router, Method::POST, "/api/v1/invitations/accept",
        &json!({"invitation_credential":"invalid", "username":"member", "password":f.member_password}),
        &[("origin", "https://untrusted.example.test")]).await?;
    http::expect(&denied, 403, Some("permission_denied"))?;
    let invalid = f.accept("invalid", "member").await?;
    http::expect(&invalid, 403, Some("invitation_unavailable"))?;
    let anonymous_receipt =
        http::anonymous_get(&f.router, &format!("/api/v1/operations/{}", fixture::key())).await?;
    http::expect(&anonymous_receipt, 401, None)?;
    let foreign = fixture::key();
    fixture::execute(&f.admin,
        "INSERT INTO organizations (id,slug,name,kind,tenant_id) SELECT $1,$1,'Other organization','customer',tenant_id FROM organizations WHERE id=$2",
        &[&foreign, &f.organization]).await?;
    let foreign_path = format!("/api/v1/organizations/{foreign}/invitations");
    let cross = f
        .browser
        .write_with_headers(
            &f.router,
            Method::POST,
            &foreign_path,
            &body,
            &[("idempotency-key", &operation)],
        )
        .await?;
    http::expect(&cross, 404, Some("not_found"))?;
    role_only(f, &body).await?;
    let missing = fixture::count(
        &f.admin,
        "SELECT count(*) FROM console_organization_operations WHERE operation_id=$1",
        &[&operation],
    )
    .await?;
    ensure!(missing == 0, "rejected request created an operation");
    f.mail.assert_empty(&recipient).await
}

async fn role_only(f: &Fixture, body: &serde_json::Value) -> Result<()> {
    let username = format!("role-manager-{}", fixture::key());
    let user = keylo::db::create_user(
        &f.admin,
        &username,
        &fixture::recipient(),
        Some(&f.member_password),
    )
    .await?;
    let principal = keylo::db::get_principal_by_ref(&f.admin, "user", &user.id)
        .await?
        .context("missing test principal")?;
    let role = fixture::key();
    fixture::execute(&f.admin,
        "INSERT INTO roles (id,name,assignable_to,system,scope) VALUES ($1,'invitation_role_manager','user',FALSE,'organization')", &[&role]).await?;
    fixture::execute(&f.admin,
        "INSERT INTO role_permissions (role_id,permission_id) SELECT $1,id FROM permissions WHERE name='organization.members.roles.write'", &[&role]).await?;
    keylo::db::upsert_organization_membership(
        &f.admin,
        &f.organization,
        &principal.id,
        "active",
        None,
        None,
    )
    .await?;
    keylo::db::assign_organization_role(&f.admin, &f.organization, &principal.id, &role, None)
        .await?;
    let anonymous = http::bootstrap(&f.router).await?;
    let login = anonymous
        .post(
            &f.router,
            "/api/v1/session",
            &json!({"username":username,"password":f.member_password}),
        )
        .await?;
    http::expect(&login, 200, None)?;
    let browser = http::Browser::from_reply(&login)?;
    let denied = browser
        .write_with_headers(
            &f.router,
            Method::POST,
            &f.invite_path(),
            body,
            &[("idempotency-key", &fixture::key())],
        )
        .await?;
    http::expect(&denied, 403, Some("permission_denied"))
}

pub(crate) async fn failed_delivery(f: &Fixture) -> Result<()> {
    let recipient = fixture::recipient();
    let operation = fixture::key();
    let failed = f
        .browser
        .write_with_headers(
            &f.disabled,
            Method::POST,
            &f.invite_path(),
            &json!({"recipient":recipient}),
            &[("idempotency-key", &operation)],
        )
        .await?;
    http::expect(&failed, 201, None)?;
    ensure!(
        failed.body["delivery_status"] == "failed",
        "disabled provider did not fail delivery"
    );
    let id = failed.body["id"]
        .as_str()
        .context("missing failed invitation ID")?;
    flow::check_create_audit(f, &operation, id, "failed").await?;
    let receipt = f
        .browser
        .get(&f.router, &format!("/api/v1/operations/{operation}"))
        .await?;
    http::expect(&receipt, 200, None)?;
    ensure!(
        receipt.body["status"] == "completed"
            && receipt.body["delivery_status"] == "failed"
            && !receipt.body.to_string().contains(&recipient),
        "invalid failed delivery receipt"
    );
    f.mail.assert_empty(&recipient).await?;
    // Give the failed row a known synthetic digest to test that delivery status
    // prevents consumption even if a credential is presented.
    let credential = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let digest = hex::encode(Sha256::digest(credential.as_bytes()));
    fixture::execute(
        &f.admin,
        "UPDATE console_organization_invitations SET credential_hash=$1 WHERE id=$2",
        &[&digest, id],
    )
    .await?;
    let denied = f.accept(credential, "failed-member").await?;
    http::expect(&denied, 403, Some("invitation_unavailable"))?;
    let users = fixture::count(
        &f.admin,
        "SELECT count(*) FROM users WHERE username=$1",
        &["failed-member"],
    )
    .await?;
    ensure!(users == 0, "failed invitation created a user");
    let replay = f.invite(&recipient, &operation).await?;
    http::expect(&replay, 201, None)?;
    ensure!(
        replay.body == failed.body,
        "failed delivery replay changed result"
    );
    f.mail.assert_empty(&recipient).await
}

pub(crate) async fn concurrent_creation(f: &Fixture) -> Result<()> {
    let recipient = fixture::recipient();
    let operation = fixture::key();
    let (left, right) = tokio::join!(
        f.invite(&recipient, &operation),
        f.invite(&recipient, &operation)
    );
    let (left, right) = (left?, right?);
    let success = if left.status.as_u16() == 201 {
        &left
    } else {
        &right
    };
    let other = if left.status.as_u16() == 201 {
        &right
    } else {
        &left
    };
    http::expect(success, 201, None)?;
    ensure!(
        matches!(other.status.as_u16(), 201 | 503),
        "unexpected concurrent creation result"
    );
    if other.status.as_u16() == 201 {
        ensure!(
            other.body == success.body,
            "concurrent replay changed result"
        );
    }
    let _credential = f.mail.take_credential(&recipient).await?;
    let replay = f.invite(&recipient, &operation).await?;
    http::expect(&replay, 201, None)?;
    ensure!(
        replay.body == success.body,
        "concurrent creation did not settle"
    );
    f.mail.assert_empty(&recipient).await
}
