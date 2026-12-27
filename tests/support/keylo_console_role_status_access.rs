//! Verify role lifecycle authorization and transaction rollback.

use super::super::{
    fixture::OrganizationFixture,
    http,
    role_edit::{context, etag, new_role},
    support::{count, create_actor, execute_global, key, receipt},
};
use super::change;
use anyhow::{ensure, Result};

const LIMITED: &str = "role-status-limited-actor";
const REQUIRED: [&str; 5] = [
    "organization.roles.write",
    "organization.roles.read",
    "organization.members.read",
    "organization.members.roles.read",
    "organization.members.roles.write",
];

async fn permission(f: &OrganizationFixture, name: &str, grant: bool) -> Result<()> {
    let sql = if grant {
        "INSERT INTO role_permissions (role_id, permission_id) SELECT $1, id FROM permissions WHERE name = $2"
    } else {
        "DELETE FROM role_permissions WHERE role_id = $1
         AND permission_id IN (SELECT id FROM permissions WHERE name = $2)"
    };
    ensure!(
        execute_global(&f.admin, sql, &[LIMITED, name]).await? == 1,
        "missing permission"
    );
    Ok(())
}

async fn permissions(f: &OrganizationFixture, role: &str) -> Result<()> {
    execute_global(&f.admin,
        "INSERT INTO roles (id, name, assignable_to, system, scope) VALUES ($1, $1, 'user', false, 'organization')",
        &[LIMITED]).await?;
    for name in REQUIRED.into_iter().chain(["organization.parameters.read"]) {
        permission(f, name, true).await?;
    }
    let (browser, principal, _) = create_actor(f).await?;
    super::super::role_edit::assign_only(f, &principal, LIMITED).await?;
    let before = context(f, &browser, role).await?;
    http::expect(&before, 200, None)?;
    let version = etag(&before)?;
    let operation = key();
    let result = change(f, &browser, role, &version, &operation, "active", None).await?;
    http::expect(&result, 200, None)?;
    let path = receipt(&operation);
    for name in REQUIRED {
        permission(f, name, false).await?;
        http::expect(
            &change(f, &browser, role, &version, &key(), "disabled", None).await?,
            403,
            Some("permission_denied"),
        )?;
        http::expect(
            &browser.get(&f.router, &path).await?,
            403,
            Some("permission_denied"),
        )?;
        permission(f, name, true).await?;
        http::expect(&browser.get(&f.router, &path).await?, 200, None)?;
    }
    permission(f, "organization.parameters.read", false).await?;
    http::expect(
        &change(f, &browser, role, &version, &key(), "disabled", None).await?,
        403,
        Some("permission_denied"),
    )?;
    Ok(())
}

async fn rollback(f: &OrganizationFixture, role: &str) -> Result<()> {
    let before = context(f, &f.browser, role).await?;
    http::expect(&before, 200, None)?;
    let version = etag(&before)?;
    execute_global(&f.admin, "CREATE FUNCTION public.test_reject_role_status_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action = 'role.disable' THEN RAISE EXCEPTION 'test audit failure'; END IF; RETURN NEW; END $$", &[]).await?;
    execute_global(&f.admin, "CREATE TRIGGER test_reject_role_status_audit BEFORE INSERT ON console_organization_audit_events FOR EACH ROW EXECUTE FUNCTION public.test_reject_role_status_audit()", &[]).await?;
    let operation = key();
    let reply = change(f, &f.browser, role, &version, &operation, "disabled", None).await;
    execute_global(
        &f.admin,
        "DROP TRIGGER test_reject_role_status_audit ON console_organization_audit_events",
        &[],
    )
    .await?;
    execute_global(
        &f.admin,
        "DROP FUNCTION public.test_reject_role_status_audit()",
        &[],
    )
    .await?;
    http::expect(&reply?, 503, None)?;
    let after = context(f, &f.browser, role).await?;
    ensure!(
        etag(&after)? == version
            && after.body == before.body
            && count(f, "audit", &operation).await? == 0
            && count(f, "operations", &operation).await? == 0,
        "failed audit changed role"
    );
    Ok(())
}

pub(super) async fn check(f: &OrganizationFixture) -> Result<()> {
    let role = new_role(f, "Status access").await?;
    rollback(f, &role).await?;
    permissions(f, &role).await
}
