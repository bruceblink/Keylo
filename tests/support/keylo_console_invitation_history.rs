//! 邀请历史通过真实路由和受限 PostgreSQL 角色检查隔离、筛选与状态。

use super::{
    fixture::{self, Fixture},
    http,
};
use anyhow::{ensure, Context, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub(crate) async fn acceptance(f: &Fixture) -> Result<()> {
    let recipient = fixture::recipient();
    let prefix = recipient
        .split('@')
        .next()
        .context("missing test email prefix")?;
    let first = f.invite(&recipient, &fixture::key()).await?;
    http::expect(&first, 201, None)?;
    let old_credential = f.mail.take_credential(&recipient).await?;
    let second = f.invite(&recipient, &fixture::key()).await?;
    http::expect(&second, 201, None)?;
    let credential = f.mail.take_credential(&recipient).await?;
    let accepted = f
        .accept(&credential, &format!("history-{}", fixture::key()))
        .await?;
    http::expect(&accepted, 201, None)?;
    let rejected = f.accept(&old_credential, "unused-history").await?;
    http::expect(&rejected, 403, Some("invitation_unavailable"))?;
    for status in ["pending", "sent", "expired", "failed"] {
        seed(
            f,
            &f.organization,
            &f.user,
            &format!("{prefix}-{status}@example.test"),
            status,
        )
        .await?;
    }
    let other_user = keylo::db::create_user(
        &f.admin,
        &format!("history-user-{}", fixture::key()),
        &fixture::recipient(),
        Some(&f.member_password),
    )
    .await?;
    seed(
        f,
        &f.organization,
        &other_user.id,
        &format!("{prefix}-other@example.test"),
        "sent",
    )
    .await?;
    let other_org = fixture::key();
    fixture::execute(&f.admin,
        "INSERT INTO organizations (id,slug,name,kind,tenant_id) SELECT $1,$1,'History organization','customer',tenant_id FROM organizations WHERE id=$2",
        &[&other_org, &f.organization]).await?;
    seed(
        f,
        &other_org,
        &f.user,
        &format!("{prefix}-org@example.test"),
        "sent",
    )
    .await?;
    let other_tenant = fixture::key();
    let other_tenant_org = fixture::key();
    fixture::execute(
        &f.admin,
        "INSERT INTO tenants (id,slug,name) VALUES ($1,$1,'History tenant')",
        &[&other_tenant],
    )
    .await?;
    fixture::execute(
        &f.admin,
        "INSERT INTO organizations (id,slug,name,kind,tenant_id) VALUES ($1,$1,'History tenant organization','customer',$2)",
        &[&other_tenant_org, &other_tenant],
    )
    .await?;
    seed(
        f,
        &other_tenant_org,
        &f.user,
        &format!("{prefix}-tenant@example.test"),
        "sent",
    )
    .await?;
    check_results(
        f,
        prefix,
        first.body["id"].as_str().context("missing old ID")?,
        second.body["id"].as_str().context("missing new ID")?,
    )
    .await?;
    check_boundaries(f, &other_org).await?;
    check_boundaries(f, &other_tenant_org).await?;
    check_other_user(f, &other_user, prefix).await
}

/// 插入测试数据，不使用真实邀请凭证。
async fn seed(
    f: &Fixture,
    organization: &str,
    user: &str,
    recipient: &str,
    status: &str,
) -> Result<()> {
    let id = fixture::key();
    let digest = hex::encode(Sha256::digest(id.as_bytes()));
    fixture::execute(&f.admin,
        "WITH stamp AS (
           SELECT date_trunc('day', statement_timestamp()) + INTERVAL '1 hour'
             - CASE WHEN $5::text = 'expired' THEN INTERVAL '2 days' ELSE INTERVAL '0 days' END AS t
         )
         INSERT INTO console_organization_invitations
           (id,tenant_id,organization_id,recipient,credential_hash,created_by,delivery_status,created_at,expires_at,revoked_at,accepted_at)
         SELECT $1,o.tenant_id,o.id,$3,$6,$4,
           CASE WHEN $5::text IN ('pending','failed') THEN $5 ELSE 'sent' END,
           t,t+INTERVAL '24 hours',
           CASE WHEN $5::text='invalidated' THEN t+INTERVAL '1 hour' END,
           CASE WHEN $5::text='accepted' THEN t+INTERVAL '1 hour' END
         FROM organizations o CROSS JOIN stamp WHERE o.id=$2",
        &[&id, organization, recipient, user, status, &digest]).await
}

async fn page(f: &Fixture, query: &str) -> Result<Value> {
    let reply = f
        .browser
        .get(&f.router, &format!("{}?{query}", f.invite_path()))
        .await?;
    http::expect(&reply, 200, None)?;
    Ok(reply.body)
}

async fn check_results(f: &Fixture, prefix: &str, old: &str, new: &str) -> Result<()> {
    let all = page(f, &format!("q={prefix}&page_size=100")).await?;
    let items = all["items"].as_array().context("missing items")?;
    ensure!(
        items.len() == 6 && all["pagination"]["total"] == 6,
        "unexpected visible invitations"
    );
    let uppercase = page(f, &format!("q={}", prefix.to_uppercase())).await?;
    ensure!(
        uppercase["pagination"]["total"] == 6,
        "search is not case insensitive"
    );
    let find = |id: &str| {
        items
            .iter()
            .find(|item| item["id"] == id)
            .map(|item| &item["status"])
    };
    ensure!(
        find(old) == Some(&Value::from("invalidated"))
            && find(new) == Some(&Value::from("accepted")),
        "replacement or acceptance status mismatch"
    );
    for status in [
        "pending",
        "sent",
        "accepted",
        "invalidated",
        "expired",
        "failed",
    ] {
        let filtered = page(f, &format!("q={prefix}&status={status}&page_size=1")).await?;
        ensure!(
            filtered["pagination"]["total"] == 1 && filtered["items"][0]["status"] == status,
            "status filter mismatch"
        );
    }
    for item in items {
        let fields = item.as_object().context("invalid item")?;
        ensure!(
            fields.len() == 5
                && ["id", "recipient", "status", "created_at", "expires_at"]
                    .iter()
                    .all(|key| fields.contains_key(*key)),
            "unexpected invitation fields"
        );
    }
    let second = page(f, &format!("q={prefix}&page=2&page_size=2")).await?;
    ensure!(
        second["pagination"]["total"] == 6
            && second["pagination"]["total_pages"] == 3
            && second["items"] == serde_json::json!(&items[2..4]),
        "pagination mismatch"
    );
    let literal = page(f, "q=%25_").await?;
    ensure!(
        literal["pagination"]["total"] == 0,
        "search treated wildcard as pattern"
    );
    Ok(())
}

async fn check_boundaries(f: &Fixture, other_org: &str) -> Result<()> {
    let anonymous = http::anonymous_get(&f.router, &f.invite_path()).await?;
    http::expect(&anonymous, 401, None)?;
    let cross = f
        .browser
        .get(
            &f.router,
            &format!("/api/v1/organizations/{other_org}/invitations"),
        )
        .await?;
    http::expect(&cross, 404, Some("not_found"))?;
    for query in [
        "q=",
        "q=%00",
        "q=a&q=b",
        "status=unknown",
        "status=sent&status=failed",
        "page=0",
        "page_size=101",
        "unknown=1",
    ] {
        let invalid = f
            .browser
            .get(&f.router, &format!("{}?{query}", f.invite_path()))
            .await?;
        http::expect(&invalid, 400, Some("validation_failed"))?;
    }
    Ok(())
}

async fn check_other_user(f: &Fixture, user: &keylo::models::User, prefix: &str) -> Result<()> {
    let principal = keylo::db::get_principal_by_ref(&f.admin, "user", &user.id)
        .await?
        .context("missing test principal")?;
    keylo::db::upsert_organization_membership(
        &f.admin,
        &f.organization,
        &principal.id,
        "active",
        None,
        None,
    )
    .await?;
    keylo::db::assign_organization_role(
        &f.admin,
        &f.organization,
        &principal.id,
        "keylo-console-org-member",
        None,
    )
    .await?;
    let anonymous = http::bootstrap(&f.router).await?;
    let login = anonymous
        .post(
            &f.router,
            "/api/v1/session",
            &serde_json::json!({
                "username":user.username, "password":f.member_password
            }),
        )
        .await?;
    http::expect(&login, 200, None)?;
    let browser = http::Browser::from_reply(&login)?;
    let denied = browser.get(&f.router, &f.invite_path()).await?;
    http::expect(&denied, 403, Some("permission_denied"))?;
    keylo::db::assign_organization_role(
        &f.admin,
        &f.organization,
        &principal.id,
        "keylo-console-org-admin",
        None,
    )
    .await?;
    let own = browser
        .get(&f.router, &format!("{}?q={prefix}", f.invite_path()))
        .await?;
    http::expect(&own, 200, None)?;
    ensure!(
        own.body["pagination"]["total"] == 1
            && own.body["items"][0]["recipient"] == format!("{prefix}-other@example.test"),
        "another creator's invitations were visible"
    );
    Ok(())
}
