//! Exercise role creation and its permission catalog through the product router.

use super::{
    fixture::{OrganizationFixture, ADMIN_ROLE, MEMBER_ROLE},
    http::{self, Browser, Reply},
    support::{count, create_actor, execute_global, key, receipt, same_result},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use serde_json::{json, Value};
use std::collections::BTreeSet;

const READ: &str = "organization.parameters.read";
const WRITE: &str = "organization.parameters.write";
const CREATE: &str = "organization.roles.create";
const MEMBER_WRITE: &str = "organization.members.roles.write";

pub(super) fn roles_path(org: &str) -> String {
    format!("/api/v1/organizations/{org}/roles")
}

pub(super) fn catalog_path(org: &str) -> String {
    format!("/api/v1/organizations/{org}/role-permissions")
}

pub(super) async fn create(
    f: &OrganizationFixture,
    browser: &Browser,
    operation: &str,
    body: &Value,
    proof: Option<&str>,
) -> Result<Reply> {
    let mut headers = vec![("idempotency-key", operation)];
    if let Some(proof) = proof {
        headers.push(("x-step-up-proof", proof));
    }
    browser
        .write_with_headers(
            &f.router,
            Method::POST,
            &roles_path(&f.organization),
            body,
            &headers,
        )
        .await
}

async fn catalog(f: &OrganizationFixture) -> Result<()> {
    let path = catalog_path(&f.organization);
    let reply = f.browser.get(&f.router, &path).await?;
    http::expect(&reply, 200, None)?;
    let permissions = reply.body["permissions"]
        .as_array()
        .context("missing catalog")?;
    let names: Vec<_> = permissions
        .iter()
        .map(|p| p.as_str().unwrap_or_default())
        .collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    sorted.dedup();
    ensure!(
        names == sorted
            && names.contains(&READ)
            && names.contains(&WRITE)
            && !names.contains(&CREATE)
            && !names.contains(&MEMBER_WRITE)
            && names.iter().all(|p| p.starts_with("organization.")),
        "invalid permission catalog"
    );
    database_catalog_matches(f, &names).await?;
    for path in [
        format!("{path}?page=1"),
        catalog_path(&f.same_tenant),
        catalog_path(&f.foreign_tenant),
    ] {
        let reply = f.browser.get(&f.router, &path).await?;
        http::expect(&reply, if path.contains('?') { 400 } else { 404 }, None)?;
    }
    Ok(())
}

/// The installed administrator can delegate the complete product catalog.
/// Compare it with the database guard used by role creation and editing.
async fn database_catalog_matches(f: &OrganizationFixture, names: &[&str]) -> Result<()> {
    let allowed: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM public.permissions
         WHERE public.keylo_console_role_permission_allowed(name) IS TRUE",
    )
    .fetch_all(&f.admin)
    .await?;
    let database: BTreeSet<&str> = allowed.iter().map(String::as_str).collect();
    let product: BTreeSet<&str> = names.iter().copied().collect();
    ensure!(
        database == product,
        "database and product delegation differ: missing {:?}, extra {:?}",
        product.difference(&database).collect::<Vec<_>>(),
        database.difference(&product).collect::<Vec<_>>()
    );
    let forbidden: bool = sqlx::query_scalar(
        "SELECT bool_or(public.keylo_console_role_permission_allowed(name) IS TRUE)
         FROM unnest($1::text[]) AS names(name)",
    )
    .bind(
        &[
            "organization.roles.create",
            "organization.roles.write",
            "organization.members.roles.write",
            "organization.unknown",
            "platform.accounts.read",
        ][..],
    )
    .fetch_one(&f.admin)
    .await?;
    ensure!(!forbidden, "database allowed a protected permission");
    Ok(())
}

async fn invalid_inputs(f: &OrganizationFixture) -> Result<()> {
    for body in [
        json!({"name":"", "permissions":[READ]}),
        json!({"name":"   ", "permissions":[READ]}),
        json!({"name":"a\nb", "permissions":[READ]}),
        json!({"name":"x".repeat(81), "permissions":[READ]}),
        json!({"name":"组织管理员", "permissions":[READ]}),
        json!({"name":"Organization_Admin", "permissions":[READ]}),
        json!({"name":"Support", "permissions":[]}),
        json!({"name":"Support", "permissions":[READ,READ]}),
        json!({"name":"Support", "permissions":["organization.unknown"]}),
        json!({"name":"Support", "permissions":["platform.accounts.read"]}),
        json!({"name":"Support", "permissions":[CREATE]}),
        json!({"name":"Support", "permissions":[MEMBER_WRITE]}),
        json!({"name":"Support", "permissions":["organization.roles.write"]}),
        json!({"name":"Support", "permissions":[READ], "system":true}),
    ] {
        let operation = key();
        http::expect(
            &create(f, &f.browser, &operation, &body, None).await?,
            400,
            None,
        )?;
        ensure!(
            count(f, "operations", &operation).await? == 0,
            "invalid input claimed an operation"
        );
    }
    Ok(())
}

async fn create_and_replay(f: &OrganizationFixture) -> Result<()> {
    let operation = key();
    let first = create(
        f,
        &f.browser,
        &operation,
        &json!({
            "name":"  Parameter support  ", "permissions":[WRITE,READ]
        }),
        None,
    )
    .await?;
    http::expect(&first, 201, None)?;
    let id = first.body["id"].as_str().context("missing role id")?;
    ensure!(
        first.body["name"] == "Parameter support"
            && first.body["owner_organization_id"] == f.organization
            && first.body["permissions"] == json!([READ, WRITE]),
        "incorrect created role"
    );
    let replay = create(
        f,
        &f.browser,
        &operation,
        &json!({
            "name":"Parameter support", "permissions":[READ,WRITE]
        }),
        None,
    )
    .await?;
    http::expect(&replay, 201, None)?;
    same_result(&first, &replay)?;
    http::expect(
        &create(
            f,
            &f.browser,
            &operation,
            &json!({
                "name":"Different", "permissions":[READ]
            }),
            None,
        )
        .await?,
        409,
        Some("idempotency_conflict"),
    )?;
    let duplicate = key();
    http::expect(
        &create(
            f,
            &f.browser,
            &duplicate,
            &json!({
                "name":"parameter SUPPORT", "permissions":[READ]
            }),
            None,
        )
        .await?,
        409,
        Some("role_name_conflict"),
    )?;
    ensure!(
        count(f, "operations", &operation).await? == 1
            && count(f, "audit", &operation).await? == 1
            && count(f, "audit", &duplicate).await? == 1,
        "missing or duplicate creation receipt or audit"
    );
    let detail = f
        .browser
        .get(
            &f.router,
            &format!("{}/{}", roles_path(&f.organization), id),
        )
        .await?;
    http::expect(&detail, 200, None)?;
    ensure!(detail.body == first.body, "created role detail differs");
    let members = f
        .browser
        .get(
            &f.router,
            &format!("{}/{}/members", roles_path(&f.organization), id),
        )
        .await?;
    http::expect(&members, 200, None)?;
    ensure!(
        members.body["items"] == json!([]),
        "new role was assigned automatically"
    );
    http::expect(
        &f.browser.get(&f.router, &receipt(&operation)).await?,
        200,
        None,
    )
}

async fn check_audit_rollback(f: &OrganizationFixture) -> Result<()> {
    execute_global(&f.admin, "CREATE FUNCTION public.test_reject_role_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action = 'role.create' THEN RAISE EXCEPTION 'test audit failure'; END IF; RETURN NEW; END $$", &[]).await?;
    execute_global(&f.admin, "CREATE TRIGGER test_reject_role_audit BEFORE INSERT ON console_organization_audit_events FOR EACH ROW EXECUTE FUNCTION public.test_reject_role_audit()", &[]).await?;
    let operation = key();
    let response = create(
        f,
        &f.browser,
        &operation,
        &json!({"name":"Rollback test", "permissions":[READ]}),
        None,
    )
    .await;
    execute_global(
        &f.admin,
        "DROP TRIGGER test_reject_role_audit ON console_organization_audit_events",
        &[],
    )
    .await?;
    execute_global(
        &f.admin,
        "DROP FUNCTION public.test_reject_role_audit()",
        &[],
    )
    .await?;
    http::expect(&response?, 503, None)?;
    ensure!(
        count(f, "operations", &operation).await? == 0 && count(f, "audit", &operation).await? == 0,
        "failed audit left an operation or event"
    );
    let mut tx = f.admin.begin().await?;
    keylo::db::set_global_scope(&mut tx).await?;
    let roles: i64 = sqlx::query_scalar("SELECT count(*) FROM roles WHERE owner_organization_id = $1 AND organization_role_name = 'Rollback test'")
        .bind(&f.organization).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    ensure!(roles == 0, "failed audit left a role");
    Ok(())
}

async fn check_authorization(f: &OrganizationFixture) -> Result<()> {
    let (browser, actor, _) = create_actor(f).await?;
    execute_global(&f.admin, "DELETE FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3",
        &[&f.organization, &actor, ADMIN_ROLE]).await?;
    keylo::db::assign_organization_role(&f.admin, &f.organization, &actor, MEMBER_ROLE, None)
        .await?;
    http::expect(
        &browser
            .get(&f.router, &catalog_path(&f.organization))
            .await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &create(
            f,
            &browser,
            &key(),
            &json!({"name":"Denied", "permissions":[READ]}),
            None,
        )
        .await?,
        403,
        Some("permission_denied"),
    )?;
    Ok(())
}

pub(crate) async fn check(f: &OrganizationFixture) -> Result<()> {
    catalog(f).await.context("permission catalog")?;
    invalid_inputs(f).await.context("input validation")?;
    create_and_replay(f).await.context("creation and replay")?;
    check_audit_rollback(f).await.context("atomic audit")?;
    check_authorization(f)
        .await
        .context("permission revocation")?;
    super::creation_access::check(f)
        .await
        .context("delegation scope and revocation")?;
    super::creation_mfa::check(f)
        .await
        .context("creation step-up")
}
