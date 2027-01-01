//! Browser sessions use native accounts and current organization memberships.

use super::browser::{random_token, token_digest};
use super::organization_policy::{PLATFORM_PERMISSIONS, PRODUCT_PERMISSIONS};
use crate::db;
use anyhow::Result;
use serde::Serialize;
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use uuid::Uuid;

#[path = "session_lifetime.rs"]
pub(in crate::keylo_console) mod lifetime;

#[cfg(test)]
#[path = "sessions_factor_tests.rs"]
mod factor_tests;

#[derive(FromRow)]
pub(super) struct Account {
    pub id: String,
    pub username: String,
    pub console_display_name: Option<String>,
    pub principal_id: String,
    pub password_hash: Option<String>,
    pub password_change_required: bool,
    pub browser_auth_version: i64,
}

const ACCOUNT_QUERY: &str =
    "SELECT a.id, a.username, a.console_display_name, p.id AS principal_id, a.password_hash,
    a.password_change_required, a.browser_auth_version FROM users a
    JOIN principals p ON p.ref_id = a.id AND p.principal_type = 'user'
    WHERE a.active AND p.active";

/// Fetch a password snapshot; the caller must recheck it under a row lock after hashing.
pub(super) async fn password_account(pool: &PgPool, username: &str) -> Result<Option<Account>> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let query = format!("{ACCOUNT_QUERY} AND a.username = $1");
    let account = sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(username)
        .fetch_optional(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(account)
}

/// Lock the current account before creating or verifying a browser credential.
pub(super) async fn lock_account(
    tx: &mut Transaction<'_, Postgres>,
    user_id: &str,
) -> Result<Option<Account>> {
    let query = format!("{ACCOUNT_QUERY} AND a.id = $1 FOR UPDATE OF a, p");
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(user_id)
        .fetch_optional(&mut **tx)
        .await?)
}

/// Check enrolled factors and the same platform administrator condition used by Keylo.
pub(super) async fn factor_policy(
    tx: &mut Transaction<'_, Postgres>,
    account: &Account,
) -> Result<(bool, bool, bool)> {
    let factors = factor_policies(tx, std::slice::from_ref(&account.id)).await?;
    let Some(factor) = factors.first() else {
        anyhow::bail!("account missing during factor lookup");
    };
    Ok((factor.totp, factor.passkey, factor.admin))
}

#[derive(FromRow)]
pub(super) struct FactorPolicy {
    pub user_id: String,
    pub totp: bool,
    pub passkey: bool,
    pub admin: bool,
}

/// Read factors for known account IDs in global scope. The same role inheritance
/// rules apply to login and to checks for usable organization administrators.
pub(super) async fn factor_policies(
    tx: &mut Transaction<'_, Postgres>,
    user_ids: &[String],
) -> Result<Vec<FactorPolicy>> {
    Ok(sqlx::query_as(
        "WITH RECURSIVE platform_roles(user_id, id) AS (
            SELECT p.ref_id, pr.role_id FROM principal_roles pr
            JOIN principals p ON p.id = pr.principal_id AND p.principal_type = 'user'
            WHERE p.ref_id = ANY($1)
            UNION SELECT r.user_id, i.parent_role_id FROM role_inheritances i
            JOIN platform_roles r ON r.id = i.child_role_id WHERE i.scope = 'platform'
         ) SELECT a.id AS user_id,
            EXISTS (SELECT 1 FROM mfa_totp_credentials WHERE user_id = a.id AND enabled_at IS NOT NULL) AS totp,
            EXISTS (SELECT 1 FROM passkey_credentials WHERE user_id = a.id AND enabled AND revoked_at IS NULL) AS passkey,
            EXISTS (SELECT 1 FROM platform_roles p JOIN roles r ON r.id = p.id
                    WHERE p.user_id = a.id AND a.user_class = 'internal_employee'
                    AND r.scope = 'platform' AND r.name IN ('super_admin', 'admin', 'keylo_console_platform_admin')) AS admin
           FROM users a WHERE a.id = ANY($1)"
    ).bind(user_ids).fetch_all(&mut **tx).await?)
}

/// Password login accepts only factors supported by the current console.
#[derive(Clone, Copy)]
pub(super) struct LoginPolicy {
    pub require_admin_mfa: bool,
    pub totp_available: bool,
}

impl LoginPolicy {
    pub fn allows(self, totp: bool, passkey: bool, admin: bool) -> bool {
        if totp {
            self.totp_available
        } else {
            !passkey && !(self.require_admin_mfa && admin)
        }
    }
}

#[derive(Serialize)]
pub struct NamedResource {
    pub id: String,
    pub name: String,
}

#[derive(Serialize)]
pub struct SessionUser {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

impl SessionUser {
    fn new(id: &str, name: &str, display_name: &Option<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            display_name: display_name.clone(),
        }
    }
}

#[derive(Serialize)]
pub(super) struct SessionView {
    pub session_id: String,
    pub lifetime: lifetime::SessionLifetime,
    pub is_platform_admin: bool,
    pub user: SessionUser,
    pub organizations: Vec<NamedResource>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_organization_id: Option<String>,
    pub permissions: Vec<String>,
    pub platform_permissions: Vec<String>,
}

#[derive(FromRow)]
pub struct LiveSession {
    pub id: String,
    pub user_id: String,
    pub principal_id: String,
    pub username: String,
    pub console_display_name: Option<String>,
    pub organization_id: Option<String>,
    pub tenant_id: Option<String>,
    pub browser_auth_version: i64,
    pub mfa_verified: bool,
    pub expires_at: i64,
    pub idle_expires_at: i64,
    pub idle_timeout_seconds: i64,
    pub server_time: i64,
    pub login_session_id: String,
}

const LIVE_QUERY: &str =
    "SELECT s.id, s.user_id, p.id AS principal_id, a.username, a.console_display_name,
    s.organization_id, s.tenant_id, s.browser_auth_version, s.mfa_verified,
    FLOOR(EXTRACT(EPOCH FROM s.expires_at))::bigint AS expires_at,
    FLOOR(EXTRACT(EPOCH FROM s.idle_expires_at))::bigint AS idle_expires_at,
    FLOOR(EXTRACT(EPOCH FROM clock_timestamp()))::bigint AS server_time,
    s.idle_timeout_seconds, s.login_session_id
    FROM console_browser_sessions s JOIN users a ON a.id = s.user_id
    JOIN principals p ON p.ref_id = a.id AND p.principal_type = 'user'
    LEFT JOIN organizations o ON o.id = s.organization_id AND o.tenant_id = s.tenant_id
    LEFT JOIN tenants t ON t.id = s.tenant_id
    LEFT JOIN organization_memberships m ON m.organization_id = o.id AND m.principal_id = p.id
    WHERE s.token_hash = $1 AND s.expires_at > clock_timestamp()
      AND s.idle_expires_at > clock_timestamp() AND a.active AND p.active
      AND NOT a.password_change_required AND a.browser_auth_version = s.browser_auth_version
      AND (s.organization_id IS NULL OR (o.status = 'active' AND t.status = 'active'
           AND m.status = 'active' AND (a.user_class = 'internal_employee'
                OR (a.user_class = 'external_customer' AND o.kind = 'customer'))))";

/// The global lookup is limited to a token digest; subsequent permission reads use tenant scope.
pub(super) async fn lookup_session(
    tx: &mut Transaction<'_, Postgres>,
    token: &str,
    lock: bool,
) -> Result<Option<LiveSession>> {
    let query = if lock {
        format!("{LIVE_QUERY} FOR UPDATE OF s, a, p")
    } else {
        LIVE_QUERY.to_owned()
    };
    let session: Option<LiveSession> = sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(token_digest(token))
        .fetch_optional(&mut **tx)
        .await?;
    if let Some(session) = session.as_ref().filter(|_| lock) {
        // 等待行锁期间可能跨过截止时间，取得锁后重新检查。
        let live: bool = sqlx::query_scalar(
            "SELECT idle_expires_at > clock_timestamp()
            AND expires_at > clock_timestamp() FROM console_browser_sessions WHERE id = $1",
        )
        .bind(&session.id)
        .fetch_one(&mut **tx)
        .await?;
        if !live {
            return Ok(None);
        }
    }
    Ok(session)
}

/// Used by bootstrap to preserve a valid browser session.
pub async fn live_session(pool: &PgPool, token: &str) -> Result<Option<LiveSession>> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let session = lookup_session(&mut tx, token, false).await?;
    tx.commit().await?;
    Ok(session)
}

#[derive(FromRow)]
pub(super) struct Membership {
    pub id: String,
    pub name: String,
    pub tenant_id: String,
}

pub(super) async fn memberships(
    tx: &mut Transaction<'_, Postgres>,
    principal: &str,
) -> Result<Vec<Membership>> {
    Ok(sqlx::query_as(
        "SELECT o.id, o.name, o.tenant_id FROM organization_memberships m
         JOIN organizations o ON o.id = m.organization_id JOIN tenants t ON t.id = o.tenant_id
         JOIN principals p ON p.id = m.principal_id JOIN users a ON a.id = p.ref_id
         WHERE m.principal_id = $1 AND m.status = 'active' AND o.status = 'active'
           AND t.status = 'active' AND p.active AND p.principal_type = 'user' AND a.active
           AND (a.user_class = 'internal_employee' OR (a.user_class = 'external_customer' AND o.kind = 'customer'))
         ORDER BY o.id"
    ).bind(principal).fetch_all(&mut **tx).await?)
}

/// Recompute organization permissions for every response under a verified tenant scope.
async fn view(
    tx: &mut Transaction<'_, Postgres>,
    user: SessionUser,
    principal: &str,
    selected: Option<&str>,
    memberships: Vec<Membership>,
    organization_management: bool,
    timing: &lifetime::SessionTiming,
) -> Result<SessionView> {
    let factors = factor_policies(tx, std::slice::from_ref(&user.id)).await?;
    let is_platform_admin = factors.first().is_some_and(|factor| factor.admin);
    let organizations = memberships
        .into_iter()
        .map(|m| NamedResource {
            id: m.id,
            name: m.name,
        })
        .collect();
    let platform_permissions = if organization_management {
        platform_permissions(tx, &user.id).await?
    } else {
        Vec::new()
    };
    let permissions = if let Some(org) = selected.filter(|_| organization_management) {
        db::set_tenant_context_for_organization(tx, principal, org).await?;
        organization_permissions(tx, principal, org).await?
    } else {
        Vec::new()
    };
    Ok(SessionView {
        session_id: timing.login_session_id.clone(),
        lifetime: timing.lifetime,
        is_platform_admin,
        user,
        organizations,
        active_organization_id: selected.map(str::to_owned),
        permissions,
        platform_permissions,
    })
}

/// Resolve only platform permissions for active internal employees, including inherited roles.
pub(super) async fn platform_permissions(
    tx: &mut Transaction<'_, Postgres>,
    user_id: &str,
) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "WITH RECURSIVE effective_roles(id) AS (
            SELECT pr.role_id FROM principal_roles pr
            JOIN principals principal ON principal.id = pr.principal_id AND principal.principal_type = 'user'
            WHERE principal.ref_id = $1
            UNION SELECT i.parent_role_id FROM role_inheritances i
            JOIN effective_roles e ON e.id = i.child_role_id WHERE i.scope = 'platform'
         ) SELECT permission FROM unnest($2::text[]) AS permission
         WHERE EXISTS (SELECT 1 FROM users u WHERE u.id = $1 AND u.active AND u.user_class = 'internal_employee')
           AND (EXISTS (SELECT 1 FROM effective_roles e JOIN roles r ON r.id = e.id
             LEFT JOIN role_permissions rp ON rp.role_id = r.id
             LEFT JOIN permissions p ON p.id = rp.permission_id
             WHERE r.scope = 'platform' AND (r.name = 'super_admin'
                OR p.name IN (permission, '*:*:*', 'admin.full')))
             OR EXISTS (SELECT 1 FROM console_installation_platform_grants g
               JOIN permissions p ON p.id = g.permission_id
               JOIN principals principal ON principal.ref_id = g.user_id AND principal.principal_type = 'user'
               JOIN principal_roles pr ON pr.principal_id = principal.id
                 AND pr.role_id = 'keylo-console-platform-admin'
               WHERE g.user_id = $1 AND p.name = permission))
         ORDER BY permission",
    )
    .bind(user_id)
    .bind(PLATFORM_PERMISSIONS)
    .fetch_all(&mut **tx)
    .await?)
}

/// Read current product permissions only after selecting a verified tenant context.
pub(super) async fn organization_permissions(
    tx: &mut Transaction<'_, Postgres>,
    principal: &str,
    org: &str,
) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar::<_, String>(
            "SELECT DISTINCT p.name FROM organization_role_bindings b
             JOIN roles r ON r.id = b.role_id AND r.scope = b.scope
             JOIN role_permissions rp ON rp.role_id = r.id JOIN permissions p ON p.id = rp.permission_id
             JOIN organization_memberships m ON m.organization_id = b.organization_id AND m.principal_id = b.principal_id
             JOIN organizations o ON o.id = b.organization_id JOIN tenants t ON t.id = o.tenant_id
             JOIN principals principal ON principal.id = b.principal_id JOIN users a ON a.id = principal.ref_id
             WHERE b.principal_id = $1 AND b.organization_id = $2 AND r.scope = 'organization'
               AND r.organization_role_status = 'active'
               AND r.assignable_to IN ('user', 'all')
               AND (r.owner_organization_id IS NULL OR r.owner_organization_id = b.organization_id)
               AND (r.owner_organization_id IS NULL OR p.name NOT IN
                    ('organization.members.roles.write', 'organization.roles.create', 'organization.roles.write'))
               AND m.status = 'active' AND o.status = 'active' AND t.status = 'active'
               AND principal.active AND principal.principal_type = 'user' AND a.active
               AND (a.user_class = 'internal_employee' OR (a.user_class = 'external_customer' AND o.kind = 'customer'))
               AND p.name = ANY($3) ORDER BY p.name"
        ).bind(principal).bind(org).bind(PRODUCT_PERMISSIONS).fetch_all(&mut **tx).await?)
}

pub(super) struct IssuedSession {
    pub token: String,
    pub expires_at: i64,
    pub view: Box<SessionView>,
}

/// Bound cleanup to one user's expired rows on writes; active rows are untouched.
pub(super) async fn cleanup(tx: &mut Transaction<'_, Postgres>, user_id: &str) -> Result<()> {
    sqlx::query("DELETE FROM console_totp_rebindings WHERE user_id = $1 AND expires_at <= clock_timestamp()")
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "DELETE FROM console_browser_verifications WHERE id_hash IN (
        SELECT id_hash FROM console_browser_verifications WHERE user_id = $1 AND expires_at <= NOW()
        ORDER BY expires_at LIMIT 100)",
    )
    .bind(user_id)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "DELETE FROM console_step_up_proofs WHERE proof_hash IN (
        SELECT proof_hash FROM console_step_up_proofs WHERE user_id = $1 AND expires_at <= NOW()
        ORDER BY expires_at LIMIT 100)",
    )
    .bind(user_id)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "DELETE FROM console_browser_sessions WHERE id IN (
        SELECT id FROM console_browser_sessions WHERE user_id = $1 AND expires_at <= NOW()
        ORDER BY expires_at LIMIT 100)",
    )
    .bind(user_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Insert a new token digest; rotation calls this before revoking the old session in the same transaction.
async fn insert_session(
    tx: &mut Transaction<'_, Postgres>,
    account: &Account,
    selected: Option<&Membership>,
    timing: &lifetime::SessionTiming,
    mfa_verified: bool,
) -> Result<String> {
    let token = random_token();
    sqlx::query(
        "INSERT INTO console_browser_sessions
        (id, token_hash, user_id, browser_auth_version, organization_id, tenant_id, expires_at, mfa_verified,
         idle_expires_at, idle_timeout_seconds, login_session_id)
        VALUES ($1, $2, $3, $4, $5, $6, to_timestamp($7), $8, to_timestamp($9), $10, $11)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(token_digest(&token))
    .bind(&account.id)
    .bind(account.browser_auth_version)
    .bind(selected.map(|m| &m.id))
    .bind(selected.map(|m| &m.tenant_id))
    .bind(timing.lifetime.absolute_expires_at)
    .bind(mfa_verified)
    .bind(timing.lifetime.idle_expires_at)
    .bind(timing.idle_timeout_seconds)
    .bind(&timing.login_session_id)
    .execute(&mut **tx)
    .await?;
    Ok(token)
}

/// Complete an authenticated login. Single-session policies apply only to browser sessions.
pub(super) async fn create_session(
    tx: &mut Transaction<'_, Postgres>,
    account: &Account,
    policy: &str,
    organization_management: bool,
    mfa_verified: bool,
) -> Result<IssuedSession> {
    cleanup(tx, &account.id).await?;
    if matches!(policy, "single_user_session" | "single_principal_session") {
        sqlx::query("DELETE FROM console_browser_sessions WHERE user_id = $1")
            .bind(&account.id)
            .execute(&mut **tx)
            .await?;
    }
    let memberships = memberships(tx, &account.principal_id).await?;
    let selected = (memberships.len() == 1).then(|| &memberships[0]);
    let (_, _, platform_admin) = factor_policy(tx, account).await?;
    let admin = platform_admin || lifetime::organization_admin(tx, &account.principal_id).await?;
    let policy = lifetime::read_policy(tx).await?;
    let now: i64 =
        sqlx::query_scalar("SELECT FLOOR(EXTRACT(EPOCH FROM clock_timestamp()))::bigint")
            .fetch_one(&mut **tx)
            .await?;
    let (lifetime, idle_timeout_seconds) = policy.issue(now, admin);
    let timing = lifetime::SessionTiming {
        login_session_id: Uuid::new_v4().to_string(),
        lifetime,
        idle_timeout_seconds,
    };
    let token = insert_session(tx, account, selected, &timing, mfa_verified).await?;
    let selected_id = selected.map(|m| m.id.clone());
    let view = view(
        tx,
        SessionUser::new(
            &account.id,
            &account.username,
            &account.console_display_name,
        ),
        &account.principal_id,
        selected_id.as_deref(),
        memberships,
        organization_management,
        &timing,
    )
    .await?;
    Ok(IssuedSession {
        token,
        expires_at: lifetime.absolute_expires_at,
        view: Box::new(view),
    })
}

pub(super) async fn read(
    pool: &PgPool,
    token: &str,
    organization_management: bool,
) -> Result<Option<SessionView>> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let Some(session) = lookup_session(&mut tx, token, false).await? else {
        return Ok(None);
    };
    let memberships = memberships(&mut tx, &session.principal_id).await?;
    let result = view(
        &mut tx,
        SessionUser::new(
            &session.user_id,
            &session.username,
            &session.console_display_name,
        ),
        &session.principal_id,
        session.organization_id.as_deref(),
        memberships,
        organization_management,
        &session.timing(),
    )
    .await?;
    tx.commit().await?;
    Ok(Some(result))
}

pub(super) enum Selection {
    InvalidSession,
    Forbidden,
    Issued(IssuedSession),
}

/// Check the destination before rotating. Every failure rolls back the old session intact.
pub(super) async fn select(
    pool: &PgPool,
    token: &str,
    organization: &str,
    organization_management: bool,
) -> Result<Selection> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let Some(session) = lookup_session(&mut tx, token, true).await? else {
        return Ok(Selection::InvalidSession);
    };
    let memberships = memberships(&mut tx, &session.principal_id).await?;
    let Some(selected) = memberships.iter().find(|m| m.id == organization) else {
        return Ok(Selection::Forbidden);
    };
    let Some(account) = lock_account(&mut tx, &session.user_id).await? else {
        return Ok(Selection::InvalidSession);
    };
    let new_token = insert_session(
        &mut tx,
        &account,
        Some(selected),
        &session.timing(),
        session.mfa_verified,
    )
    .await?;
    sqlx::query("DELETE FROM console_browser_sessions WHERE id = $1")
        .bind(&session.id)
        .execute(&mut *tx)
        .await?;
    cleanup(&mut tx, &session.user_id).await?;
    let view = view(
        &mut tx,
        SessionUser::new(
            &session.user_id,
            &session.username,
            &session.console_display_name,
        ),
        &session.principal_id,
        Some(organization),
        memberships,
        organization_management,
        &session.timing(),
    )
    .await?;
    tx.commit().await?;
    Ok(Selection::Issued(IssuedSession {
        token: new_token,
        expires_at: session.expires_at,
        view: Box::new(view),
    }))
}

/// Session deletion cascades to outstanding step-up requests and proofs.
pub(super) async fn revoke(pool: &PgPool, token: &str) -> Result<bool> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let Some(session) = lookup_session(&mut tx, token, true).await? else {
        return Ok(false);
    };
    sqlx::query("DELETE FROM console_browser_sessions WHERE id = $1")
        .bind(session.id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(true)
}
