//! Toggle one permission in an installed, isolated browser test database.

use super::{isolated_database, required, validate_username, FIXTURE_LOCK, PLATFORM_ADMIN};
use anyhow::{anyhow, ensure, Result};
use keylo::db;
use sqlx::{Postgres, Transaction};

#[derive(Clone, Copy)]
enum Permission {
    Audit,
    Accounts,
}

impl Permission {
    fn id(self) -> &'static str {
        match self {
            Self::Audit => "keylo-console-platform-audit-read",
            Self::Accounts => "keylo-console-platform-accounts-read",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Audit => "platform.audit.read",
            Self::Accounts => "platform.accounts.read",
        }
    }

    fn action_variable(self) -> &'static str {
        match self {
            Self::Audit => "KEYLO_E2E_PLATFORM_AUDIT_ACTION",
            Self::Accounts => "KEYLO_E2E_PLATFORM_ACCOUNTS_ACTION",
        }
    }
}

fn opt_in(name: &str) -> Result<bool> {
    match std::env::var_os(name) {
        None => Ok(false),
        Some(value) if value == "1" => Ok(true),
        _ => Err(anyhow!("{name} must be unset or 1")),
    }
}

fn permission() -> Result<Option<Permission>> {
    match (
        opt_in("KEYLO_E2E_PLATFORM_AUDIT")?,
        opt_in("KEYLO_E2E_PLATFORM_ACCOUNTS")?,
    ) {
        (true, true) => Err(anyhow!("select only one platform permission scenario")),
        (true, false) => Ok(Some(Permission::Audit)),
        (false, true) => Ok(Some(Permission::Accounts)),
        (false, false) => Ok(None),
    }
}

pub(super) fn enabled() -> Result<bool> {
    Ok(permission()?.is_some())
}

#[derive(Clone, Copy)]
pub(super) enum Action {
    Revoke,
    Restore,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Self::Revoke => "revoke",
            Self::Restore => "restore",
        }
    }
}

// Do not include connection options or query values in test diagnostics.
fn checked<T>(result: std::result::Result<T, sqlx::Error>) -> Result<T> {
    result.map_err(|_| anyhow!("isolated platform permission fixture database operation failed"))
}

/// Check the installed administrator and synthetic platform identity before
/// changing any permissions. The fresh-install check no longer applies once
/// the business fixture has created its accounts.
async fn identities(
    tx: &mut Transaction<'_, Postgres>,
    installed: &str,
    platform: &str,
) -> Result<(String, String)> {
    let installed_ok: bool = checked(
        sqlx::query_scalar(
            "SELECT EXISTS (
               SELECT 1 FROM users u
               JOIN principals p ON p.ref_id = u.id AND p.principal_type = 'user'
               JOIN organization_memberships m ON m.principal_id = p.id AND m.status = 'active'
               JOIN organizations o ON o.id = m.organization_id
               JOIN organization_role_bindings b ON b.organization_id = o.id AND b.principal_id = p.id
               WHERE u.username = $1 AND u.active AND p.active
                 AND u.user_class = 'external_customer' AND o.kind = 'customer'
                 AND o.name = 'Keylo E2E Admin Organization' AND b.role_id = 'keylo-console-org-admin'
                 AND EXISTS (SELECT 1 FROM audit_logs a WHERE a.actor = p.id
                             AND a.tenant_id = o.tenant_id AND a.event_type = 'console.installation')
             ) AND EXISTS (SELECT 1 FROM system_settings
                           WHERE key = 'console.installation.completed' AND value = 'true'::jsonb)",
        )
        .bind(installed)
        .fetch_one(&mut **tx)
        .await,
    )?;
    ensure!(
        installed_ok,
        "installed synthetic administrator does not match"
    );
    let account: Option<(String, String)> = checked(
        sqlx::query_as(
            "SELECT u.id, p.id FROM users u
             JOIN principals p ON p.ref_id = u.id AND p.principal_type = 'user'
             WHERE u.username = $1 AND u.active AND p.active
               AND u.user_class = 'internal_employee' AND u.password_hash IS NOT NULL
               AND NOT u.password_change_required FOR UPDATE OF u, p",
        )
        .bind(platform)
        .fetch_optional(&mut **tx)
        .await,
    )?;
    let account = account.ok_or_else(|| anyhow!("synthetic platform account does not match"))?;
    let organization_bound: bool = checked(
        sqlx::query_scalar(
            "SELECT EXISTS (
               SELECT 1 FROM organization_role_bindings b
               JOIN organizations o ON o.id = b.organization_id
               JOIN organization_memberships m
                 ON m.organization_id = b.organization_id AND m.principal_id = b.principal_id
               WHERE b.principal_id = $1 AND b.role_id = 'keylo-console-org-admin'
                 AND o.name = 'Keylo E2E Admin Organization' AND o.status = 'active'
                 AND m.status = 'active'
             )",
        )
        .bind(&account.1)
        .fetch_one(&mut **tx)
        .await,
    )?;
    ensure!(
        organization_bound,
        "platform fixture organization binding is missing"
    );
    Ok(account)
}

/// Require the exact built-in role and permission, with no inherited or
/// wildcard access that could make this test revoke ineffective.
async fn verify_role(
    tx: &mut Transaction<'_, Postgres>,
    user: &str,
    principal: &str,
    target: Permission,
) -> Result<()> {
    let role: Option<String> = checked(
        sqlx::query_scalar(
            "SELECT id FROM roles WHERE id = $1 AND name = 'keylo_console_platform_admin'
               AND scope = 'platform' AND assignable_to = 'user' AND system FOR UPDATE",
        )
        .bind(PLATFORM_ADMIN)
        .fetch_optional(&mut **tx)
        .await,
    )?;
    ensure!(role.is_some(), "platform fixture role does not match");
    let permission: Option<String> = checked(
        sqlx::query_scalar("SELECT id FROM permissions WHERE id = $1 AND name = $2 FOR UPDATE")
            .bind(target.id())
            .bind(target.name())
            .fetch_optional(&mut **tx)
            .await,
    )?;
    ensure!(
        permission.is_some(),
        "platform fixture permission does not match"
    );
    let exclusive: bool = checked(
        sqlx::query_scalar(
            "SELECT (SELECT count(*) FROM user_roles WHERE role_id = $1) = 1
              AND EXISTS (SELECT 1 FROM user_roles WHERE role_id = $1 AND user_id = $2)
              AND (SELECT count(*) FROM principal_roles WHERE role_id = $1) = 1
              AND EXISTS (SELECT 1 FROM principal_roles WHERE role_id = $1 AND principal_id = $3)
              AND (SELECT count(*) FROM user_roles WHERE user_id = $2) = 1
              AND (SELECT count(*) FROM principal_roles WHERE principal_id = $3) = 1
              AND NOT EXISTS (SELECT 1 FROM role_inheritances
                              WHERE parent_role_id = $1 OR child_role_id = $1)
              AND NOT EXISTS (SELECT 1 FROM role_permissions rp
                              JOIN permissions p ON p.id = rp.permission_id
                              WHERE rp.role_id = $1 AND p.name IN ('*:*:*', 'admin.full'))",
        )
        .bind(PLATFORM_ADMIN)
        .bind(user)
        .bind(principal)
        .fetch_one(&mut **tx)
        .await,
    )?;
    ensure!(exclusive, "platform fixture role is not exclusive");
    Ok(())
}

async fn set_permission(
    tx: &mut Transaction<'_, Postgres>,
    action: Action,
    target: Permission,
) -> Result<()> {
    let present: bool = checked(
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM role_permissions WHERE role_id = $1 AND permission_id = $2)",
        )
        .bind(PLATFORM_ADMIN)
        .bind(target.id())
        .fetch_one(&mut **tx)
        .await,
    )?;
    match action {
        Action::Revoke => {
            ensure!(present, "platform permission was not bound");
            let result = checked(
                sqlx::query(
                    "DELETE FROM role_permissions WHERE role_id = $1 AND permission_id = $2",
                )
                .bind(PLATFORM_ADMIN)
                .bind(target.id())
                .execute(&mut **tx)
                .await,
            )?;
            ensure!(
                result.rows_affected() == 1,
                "platform permission was not revoked"
            );
        }
        Action::Restore if !present => {
            checked(
                sqlx::query(
                    "INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2)",
                )
                .bind(PLATFORM_ADMIN)
                .bind(target.id())
                .execute(&mut **tx)
                .await,
            )?;
        }
        Action::Restore => {}
    }
    Ok(())
}

/// Require both the exact test name and an explicit matching action.
pub(super) async fn run(action: Action) -> Result<()> {
    let target = permission()?.ok_or_else(|| anyhow!("select a platform permission scenario"))?;
    ensure!(
        required(target.action_variable())? == action.name(),
        "platform permission action does not match the requested test"
    );
    let url = required("TEST_DATABASE_URL")?;
    let database = isolated_database(&url)?;
    let installed = required("KEYLO_E2E_USERNAME")?;
    let platform = required("KEYLO_E2E_PLATFORM_USERNAME")?;
    validate_username(&installed, "keylo-e2e-")?;
    validate_username(&platform, "platform-")?;
    let pool = checked(
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&url)
            .await,
    )?;
    let current: String = checked(
        sqlx::query_scalar("SELECT current_database()")
            .fetch_one(&pool)
            .await,
    )?;
    ensure!(
        current == database,
        "connected database does not match test target"
    );
    let mut tx = checked(pool.begin().await)?;
    db::set_global_scope(&mut tx)
        .await
        .map_err(|_| anyhow!("cannot set isolated fixture scope"))?;
    checked(
        sqlx::query("SET LOCAL lock_timeout = '10s'")
            .execute(&mut *tx)
            .await,
    )?;
    checked(
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(FIXTURE_LOCK)
            .execute(&mut *tx)
            .await,
    )?;
    let (user, principal) = identities(&mut tx, &installed, &platform).await?;
    verify_role(&mut tx, &user, &principal, target).await?;
    set_permission(&mut tx, action, target).await?;
    checked(tx.commit().await)?;
    pool.close().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Action;

    #[test]
    fn actions_have_distinct_explicit_names() {
        assert_eq!(Action::Revoke.name(), "revoke");
        assert_eq!(Action::Restore.name(), "restore");
    }
}
