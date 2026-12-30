//! Check the installed identity and its exact organization and platform permissions.

use anyhow::{ensure, Result};
use serde_json::Value;
use sqlx::PgPool;

pub(super) async fn check_identity(admin: &PgPool, result: &Value, password: &str) -> Result<()> {
    let user = result["administrator_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing user ID"))?;
    let org = result["organization_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing organization ID"))?;
    let linked: bool = sqlx::query_scalar(
        "SELECT EXISTS (
           SELECT 1 FROM users u
           JOIN principals p ON p.principal_type = 'user' AND p.ref_id = u.id
           JOIN organization_memberships m ON m.principal_id = p.id
           JOIN organizations o ON o.id = m.organization_id
           JOIN tenants t ON t.id = o.tenant_id
           JOIN organization_role_bindings b ON b.organization_id = o.id AND b.principal_id = p.id
           JOIN roles r ON r.id = b.role_id AND r.scope = b.scope
           WHERE u.id = $1 AND u.username = 'acceptance-admin' AND u.active AND p.active
             AND m.status = 'active' AND m.management_role = 'admin' AND o.id = $2
             AND o.name = 'Acceptance organization' AND o.status = 'active'
             AND r.name = 'organization_admin' AND r.scope = 'organization'
         )",
    )
    .bind(user)
    .bind(org)
    .fetch_one(admin)
    .await?;
    ensure!(linked, "installed identity and organization are not linked");
    let platform_roles: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM user_roles ur JOIN roles r ON r.id = ur.role_id
                  WHERE ur.user_id = $1 AND r.scope = 'platform') +
                (SELECT count(*) FROM principal_roles pr JOIN principals p ON p.id = pr.principal_id
                  JOIN roles r ON r.id = pr.role_id
                  WHERE p.principal_type = 'user' AND p.ref_id = $1 AND r.scope = 'platform')",
    )
    .bind(user)
    .fetch_one(admin)
    .await?;
    ensure!(platform_roles == 0, "installation granted a platform role");
    let permissions: Vec<String> = sqlx::query_scalar(
        "SELECT p.name FROM permissions p JOIN role_permissions rp ON rp.permission_id = p.id
         JOIN roles r ON r.id = rp.role_id WHERE r.name = 'organization_admin'
         AND r.scope = 'organization' ORDER BY p.name",
    )
    .fetch_all(admin)
    .await?;
    ensure!(
        permissions
            == [
                "organization.announcements.publish",
                "organization.announcements.read",
                "organization.announcements.write",
                "organization.applications.read",
                "organization.applications.write",
                "organization.approvals.manage",
                "organization.approvals.review",
                "organization.audit.read",
                "organization.departments.read",
                "organization.departments.write",
                "organization.dictionaries.delete",
                "organization.dictionaries.export",
                "organization.dictionaries.import",
                "organization.dictionaries.read",
                "organization.dictionaries.write",
                "organization.dictionary_job_results.delete",
                "organization.dictionary_job_statistics.read",
                "organization.files.delete",
                "organization.files.download",
                "organization.files.read",
                "organization.files.write",
                "organization.invitations.create",
                "organization.login_statistics.read",
                "organization.members.read",
                "organization.members.roles.read",
                "organization.members.roles.write",
                "organization.oidc_clients.read",
                "organization.oidc_clients.write",
                "organization.parameters.read",
                "organization.parameters.write",
                "organization.roles.create",
                "organization.roles.read",
                "organization.roles.write",
            ],
        "organization administrator permissions do not match the API design"
    );
    let hash: Option<String> = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(user)
        .fetch_one(admin)
        .await?;
    ensure!(
        hash.as_deref()
            .is_some_and(|hash| bcrypt::verify(password, hash).unwrap_or(false)),
        "administrator password was not stored as a valid hash"
    );
    Ok(())
}
