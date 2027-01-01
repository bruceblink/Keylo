//! Successful delivery, retries and account creation through the real router.

use super::{
    fixture::{self, Fixture},
    http,
};
use anyhow::{ensure, Context, Result};
use serde_json::json;

pub(crate) async fn delivery_and_replay(f: &Fixture) -> Result<()> {
    let recipient = fixture::recipient();
    let operation = fixture::key();
    let first = f.invite(&recipient.to_uppercase(), &operation).await?;
    http::expect(&first, 201, None)?;
    ensure!(
        first.body["recipient"] == recipient && first.body["delivery_status"] == "sent",
        "invitation delivery result differs"
    );
    let id = first.body["id"].as_str().context("missing invitation ID")?;
    let credential = f.mail.take_credential(&recipient).await?;
    ensure!(
        !first.body.to_string().contains(&credential),
        "response contains credential"
    );
    let replay = f.invite(&recipient, &operation).await?;
    http::expect(&replay, 201, None)?;
    ensure!(
        replay.body == first.body,
        "replay changed invitation response"
    );
    f.mail.assert_empty(&recipient).await?;
    let conflict = f.invite(&fixture::recipient(), &operation).await?;
    http::expect(&conflict, 409, Some("idempotency_conflict"))?;
    check_receipt(f, &operation, id, &recipient, &credential).await?;
    check_create_audit(f, &operation, id, "success").await?;
    fixture::execute(&f.admin,
        "UPDATE console_organization_operations SET created_at=created_at-INTERVAL '2 days', expires_at=expires_at-INTERVAL '2 days' WHERE operation_id=$1",
        &[&operation]).await?;
    let expired = f.invite(&recipient, &operation).await?;
    http::expect(&expired, 410, Some("operation_expired"))?;
    let expired_receipt = f
        .browser
        .get(&f.router, &format!("/api/v1/operations/{operation}"))
        .await?;
    http::expect(&expired_receipt, 410, None)?;
    let username = format!("member-{}", fixture::key());
    let accepted = f.accept(&credential, &username).await?;
    http::expect(&accepted, 201, None)?;
    ensure!(
        !accepted.headers.contains_key("set-cookie"),
        "acceptance created a login session"
    );
    ensure!(
        accepted.body["organization_id"] == f.organization,
        "wrong organization"
    );
    let member = accepted.body["member_id"]
        .as_str()
        .context("missing member ID")?;
    let user = accepted.body["user_id"]
        .as_str()
        .context("missing user ID")?;
    check_member(f, member, user, &username).await?;
    let reused = f
        .accept(&credential, &format!("reused-{}", fixture::key()))
        .await?;
    http::expect(&reused, 403, Some("invitation_unavailable"))?;
    Ok(())
}

async fn check_receipt(
    f: &Fixture,
    operation: &str,
    id: &str,
    recipient: &str,
    credential: &str,
) -> Result<()> {
    let receipt = f
        .browser
        .get(&f.router, &format!("/api/v1/operations/{operation}"))
        .await?;
    http::expect(&receipt, 200, None)?;
    ensure!(
        receipt.body["status"] == "completed"
            && receipt.body["resource_id"] == id
            && receipt.body["delivery_status"] == "sent"
            && receipt.body["audit_event_id"].is_string(),
        "invalid invitation receipt"
    );
    let text = receipt.body.to_string();
    ensure!(
        !text.contains(recipient) && !text.contains(credential),
        "receipt contains private data"
    );
    let anonymous = http::bootstrap(&f.router).await?;
    let denied = anonymous
        .get(&f.router, &format!("/api/v1/operations/{operation}"))
        .await?;
    http::expect(&denied, 401, None)
}

pub(crate) async fn check_create_audit(
    f: &Fixture,
    operation: &str,
    id: &str,
    result: &str,
) -> Result<()> {
    let path = format!(
        "/api/v1/organizations/{}/audit-events?operation_id={operation}",
        f.organization
    );
    let reply = f.browser.get(&f.router, &path).await?;
    http::expect(&reply, 200, None)?;
    let items = reply.body["items"]
        .as_array()
        .context("missing audit events")?;
    ensure!(
        items.len() == 1
            && items[0]["action"] == "invitation.create"
            && items[0]["target_type"] == "invitation"
            && items[0]["target_id"] == id
            && items[0]["actor_id"] == f.user
            && items[0]["result"] == result
            && items[0].get("role_change").is_none(),
        "invalid invitation audit event"
    );
    Ok(())
}

async fn check_member(f: &Fixture, member: &str, user: &str, username: &str) -> Result<()> {
    let roles = fixture::count(&f.admin,
        "SELECT count(*) FROM organization_role_bindings WHERE organization_id=$1 AND principal_id=$2 AND role_id='keylo-console-org-member'",
        &[&f.organization, member]).await?;
    let all_roles = fixture::count(&f.admin,
        "SELECT count(*) FROM organization_role_bindings WHERE organization_id=$1 AND principal_id=$2",
        &[&f.organization, member]).await?;
    let audit = fixture::count(&f.admin,
        "SELECT count(*) FROM console_organization_audit_events WHERE action='invitation.accept' AND target_type='member' AND target_id=$1 AND actor_id=$2 AND result='success' AND roles_before IS NULL AND roles_after IS NULL",
        &[member, user]).await?;
    let verified = fixture::count(&f.admin,
        "SELECT count(*) FROM users WHERE id=$1 AND email_verified=TRUE AND user_class='external_customer' AND active=TRUE",
        &[user]).await?;
    let platform_roles = fixture::count(
        &f.admin,
        "SELECT count(*) FROM principal_roles pr JOIN principals p ON p.id = pr.principal_id
         WHERE p.principal_type = 'user' AND p.ref_id = $1",
        &[user],
    )
    .await?;
    ensure!(
        roles == 1 && all_roles == 1 && audit == 1 && verified == 1 && platform_roles == 0,
        "member identity, roles or audit mismatch"
    );
    let anonymous = http::bootstrap(&f.router).await?;
    let login = anonymous
        .post(
            &f.router,
            "/api/v1/session",
            &json!({
                "username":username, "password":f.member_password
            }),
        )
        .await?;
    http::expect(&login, 200, None)?;
    let browser = http::Browser::from_reply(&login)?;
    // 普通邀请只证明收件人能加入该组织，不授予接管权或密码恢复资格。
    let memberships = fixture::count(
        &f.admin,
        "SELECT count(*) FROM organization_memberships WHERE principal_id=$1",
        &[member],
    )
    .await?;
    let ordinary = fixture::count(
        &f.admin,
        "SELECT count(*) FROM organization_memberships
         WHERE principal_id=$1 AND organization_id=$2 AND status='active' AND management_role='member'",
        &[member, &f.organization],
    )
    .await?;
    ensure!(
        memberships == 1 && ordinary == 1,
        "ordinary invitation must create only the intended non-admin membership"
    );
    let email = browser.get(&f.router, "/api/v1/account/email").await?;
    http::expect(&email, 200, None)?;
    ensure!(
        email.body["email_verified"] == true && email.body["recovery_eligible"] == false,
        "invitation delivery must not count as personal recovery verification"
    );
    let denied = browser
        .write_with_headers(
            &f.router,
            axum::http::Method::POST,
            &f.invite_path(),
            &json!({"recipient":fixture::recipient()}),
            &[("idempotency-key", &fixture::key())],
        )
        .await?;
    http::expect(&denied, 403, Some("permission_denied"))
}

pub(crate) async fn replacement_and_expiration(f: &Fixture) -> Result<()> {
    let recipient = fixture::recipient();
    let old = f.issued(&recipient).await?;
    let new = f.issued(&recipient).await?;
    let denied = f.accept(&old, "revoked-member").await?;
    http::expect(&denied, 403, Some("invitation_unavailable"))?;
    fixture::execute(&f.admin,
        "UPDATE console_organization_invitations SET created_at=created_at-INTERVAL '2 days', expires_at=expires_at-INTERVAL '2 days' WHERE organization_id=$1 AND recipient=$2 AND revoked_at IS NULL",
        &[&f.organization, &recipient]).await?;
    let expired = f.accept(&new, "expired-member").await?;
    http::expect(&expired, 403, Some("invitation_unavailable"))
}

pub(crate) async fn account_conflicts(f: &Fixture) -> Result<()> {
    let recipient = fixture::recipient();
    let credential = f.issued(&recipient).await?;
    let conflict = f.accept(&credential, "invite-admin").await?;
    http::expect(&conflict, 409, Some("account_exists"))?;
    let created = keylo::db::create_user(
        &f.admin,
        &format!("existing-{}", fixture::key()),
        &recipient,
        Some(&f.member_password),
    )
    .await?;
    let conflict = f
        .accept(&credential, &format!("unused-{}", fixture::key()))
        .await?;
    http::expect(&conflict, 409, Some("account_exists"))?;
    let count = fixture::count(&f.admin,
        "SELECT count(*) FROM principals p JOIN organization_memberships m ON m.principal_id=p.id WHERE p.ref_id=$1 AND m.organization_id=$2",
        &[&created.id, &f.organization]).await?;
    ensure!(count == 0, "existing account was merged into organization");
    Ok(())
}

pub(crate) async fn concurrent_acceptance(f: &Fixture) -> Result<()> {
    let credential = f.issued(&fixture::recipient()).await?;
    let left_name = format!("left-{}", fixture::key());
    let right_name = format!("right-{}", fixture::key());
    let (left, right) = tokio::join!(
        f.accept(&credential, &left_name),
        f.accept(&credential, &right_name)
    );
    let (left, right) = (left?, right?);
    let (success, failure) = if left.status.as_u16() == 201 {
        (&left, &right)
    } else {
        (&right, &left)
    };
    http::expect(success, 201, None)?;
    http::expect(failure, 403, Some("invitation_unavailable"))?;
    let count = fixture::count(
        &f.admin,
        "SELECT count(*) FROM users WHERE username IN ($1,$2)",
        &[&left_name, &right_name],
    )
    .await?;
    ensure!(count == 1, "concurrent acceptance left extra users");
    Ok(())
}
