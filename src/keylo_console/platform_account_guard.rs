//! Protect administrators and revoke credentials when a global account changes.

use super::{organization_role_changes::effective_admins, sessions};
use crate::{admin_guard, db};
use anyhow::Result;
use sqlx::{Postgres, Transaction};

#[cfg(test)]
#[path = "platform_account_guard_tests.rs"]
mod tests;

pub(super) enum GuardResult {
    Ready,
    Unchanged,
    NotFound,
    LastAdmin,
    LastPlatformAdmin,
}

fn removes_last(admins: &[String], target: &str) -> bool {
    admins.iter().any(|id| id == target) && !admins.iter().any(|id| id != target)
}

/// Lock the account and affected organizations until the caller commits or rolls back.
/// A concurrent organization writer causes a database error and the caller must roll back.
pub(super) async fn check(
    tx: &mut Transaction<'_, Postgres>,
    user_id: &str,
    active: bool,
    login: sessions::LoginPolicy,
) -> Result<GuardResult> {
    let account: Option<(bool, String, Option<String>)> = sqlx::query_as(
        "SELECT u.active, u.user_class, (SELECT p.id FROM principals p
          WHERE p.ref_id = u.id AND p.principal_type = 'user')
         FROM users u WHERE u.id = $1 FOR UPDATE OF u NOWAIT",
    )
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some((current, class, principal)) = account else {
        return Ok(GuardResult::NotFound);
    };
    // 全局目录可读取普通用户，但本状态写入入口只管理既有两类账号。
    if !crate::models::is_managed_user_class(&class) {
        return Ok(GuardResult::NotFound);
    }
    if current == active {
        return Ok(GuardResult::Unchanged);
    }
    if active {
        return Ok(GuardResult::Ready);
    }
    if class == "internal_employee" && !platform_admins_safe(tx, user_id, login).await? {
        return Ok(GuardResult::LastPlatformAdmin);
    }
    let factors = sessions::factor_policies(tx, &[user_id.to_owned()]).await?;
    let eligible_login = factors
        .iter()
        .any(|factor| login.allows(factor.totp, factor.passkey, factor.admin));
    if let Some(principal) = principal.filter(|_| eligible_login) {
        if !organization_admins_safe(tx, &principal, login).await? {
            return Ok(GuardResult::LastAdmin);
        }
    }
    Ok(GuardResult::Ready)
}

async fn platform_admins_safe(
    tx: &mut Transaction<'_, Postgres>,
    user_id: &str,
    login: sessions::LoginPolicy,
) -> Result<bool> {
    // The existing guard locks all active employees. Acquire the same locks without
    // waiting first, since the caller already holds its own account lock.
    sqlx::query_scalar::<_, String>(
        "SELECT id FROM users WHERE active AND user_class = 'internal_employee'
         ORDER BY id FOR UPDATE NOWAIT",
    )
    .fetch_all(&mut **tx)
    .await?;
    if let Err(error) = db::rbac::enforce_last_platform_admin_guard(
        tx,
        user_id,
        admin_guard::Operation::DeactivateUser,
        None,
    )
    .await
    {
        if error.to_string() == admin_guard::LAST_PLATFORM_ADMIN_REASON {
            return Ok(false);
        }
        return Err(error);
    }
    // Count accounts that can actually use the platform account management permission.
    let candidates: Vec<String> = sqlx::query_scalar(
        "WITH RECURSIVE roles_for_user(user_id, role_id) AS (
           SELECT p.ref_id, pr.role_id FROM principal_roles pr
           JOIN principals p ON p.id = pr.principal_id AND p.principal_type = 'user'
           UNION
           SELECT r.user_id, i.parent_role_id FROM roles_for_user r
           JOIN role_inheritances i ON i.child_role_id = r.role_id AND i.scope = 'platform'
         )
         SELECT u.id FROM users u
         JOIN principals p ON p.ref_id = u.id AND p.principal_type = 'user' AND p.active
         JOIN roles_for_user r ON r.user_id = u.id
         JOIN roles role ON role.id = r.role_id AND role.scope = 'platform'
         LEFT JOIN role_permissions rp ON rp.role_id = role.id
         LEFT JOIN permissions perm ON perm.id = rp.permission_id
         WHERE u.active AND u.user_class = 'internal_employee'
           AND NOT u.password_change_required
           AND u.password_hash ~ '^[$]2[abxy][$](0[4-9]|[12][0-9]|3[01])[$][./A-Za-z0-9]{53}$'
         GROUP BY u.id
         HAVING bool_or(role.name = 'super_admin' OR
                        COALESCE(perm.name IN ('platform.accounts.read', '*:*:*', 'admin.full'), FALSE))
            AND bool_or(role.name = 'super_admin' OR
                        COALESCE(perm.name IN ('platform.accounts.write', '*:*:*', 'admin.full'), FALSE))",
    )
    .fetch_all(&mut **tx)
    .await?;
    let eligible: Vec<String> = sessions::factor_policies(tx, &candidates)
        .await?
        .into_iter()
        .filter(|f| login.allows(f.totp, f.passkey, f.admin))
        .map(|f| f.user_id)
        .collect();
    Ok(!removes_last(&eligible, user_id))
}

async fn organization_admins_safe(
    tx: &mut Transaction<'_, Postgres>,
    principal: &str,
    login: sessions::LoginPolicy,
) -> Result<bool> {
    // Organization writers lock the organization before locking the acting account.
    // NOWAIT prevents a cycle when a writer is waiting for this account.
    let organizations: Vec<String> = sqlx::query_scalar(
        "SELECT o.id FROM organizations o JOIN tenants t ON t.id = o.tenant_id
         WHERE o.status = 'active' AND t.status = 'active'
           AND EXISTS (
               SELECT 1 FROM organization_memberships m
               JOIN principals p ON p.id = m.principal_id AND p.active AND p.principal_type = 'user'
               JOIN users u ON u.id = p.ref_id AND u.active AND NOT u.password_change_required
               WHERE m.organization_id = o.id AND m.principal_id = $1 AND m.status = 'active'
                 AND u.password_hash ~ '^[$]2[abxy][$](0[4-9]|[12][0-9]|3[01])[$][./A-Za-z0-9]{53}$'
                 AND (u.user_class = 'internal_employee'
                      OR (u.user_class = 'external_customer' AND o.kind = 'customer'))
           )
         ORDER BY o.id FOR NO KEY UPDATE OF o NOWAIT",
    )
    .bind(principal)
    .fetch_all(&mut **tx)
    .await?;
    // The verified tenant context also locks the tenant row. Acquire these
    // locks without waiting before switching context to avoid a lock cycle.
    sqlx::query_scalar::<_, String>(
        "SELECT t.id FROM tenants t
         WHERE EXISTS (SELECT 1 FROM organizations o
                        WHERE o.tenant_id = t.id AND o.id = ANY($1))
         ORDER BY t.id FOR UPDATE OF t NOWAIT",
    )
    .bind(&organizations)
    .fetch_all(&mut **tx)
    .await?;
    for organization in organizations {
        db::set_tenant_context_for_organization(tx, principal, &organization).await?;
        let admins = effective_admins(tx, &organization, principal, login).await?;
        db::set_global_scope(tx).await?;
        if removes_last(&admins, principal) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Change the account after authorization, version checks and any required verification.
/// The browser authentication version trigger invalidates previously issued credentials.
pub(super) async fn apply(
    tx: &mut Transaction<'_, Postgres>,
    user_id: &str,
    active: bool,
) -> Result<()> {
    sqlx::query(
        "UPDATE users SET active = $2, updated_at = NOW() AT TIME ZONE 'UTC' WHERE id = $1",
    )
    .bind(user_id)
    .bind(active)
    .execute(&mut **tx)
    .await?;
    if !active {
        sqlx::query(
            "UPDATE refresh_sessions SET revoked_at = NOW(), revoke_reason = 'user_disabled'
             WHERE principal_id IN (SELECT id FROM principals WHERE principal_type = 'user' AND ref_id = $1)
               AND revoked_at IS NULL",
        )
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
        sqlx::query(
            "UPDATE oidc_browser_sessions SET revoked_at = NOW()
             WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
        sqlx::query("DELETE FROM console_browser_sessions WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut **tx)
            .await?;
        sqlx::query("DELETE FROM console_browser_verifications WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}
