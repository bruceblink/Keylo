//! 浏览器会话的策略快照、截止时间和主动续期。

use super::{lookup_session, LiveSession};
use crate::db;
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgPool, Postgres, Transaction};

pub(in crate::keylo_console) const POLICY_KEY: &str = "console.session.security_policy";

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::keylo_console) struct SecurityPolicy {
    pub admin_idle_minutes: i64,
    pub admin_absolute_minutes: i64,
    pub user_idle_minutes: i64,
    pub user_absolute_minutes: i64,
    pub version: i64,
}

impl SecurityPolicy {
    /// 拒绝无效配置，避免产生无限期或无法使用的会话。
    pub(in crate::keylo_console) fn valid(&self) -> bool {
        (5..=120).contains(&self.admin_idle_minutes)
            && (15..=1440).contains(&self.admin_absolute_minutes)
            && (5..=120).contains(&self.user_idle_minutes)
            && (15..=1440).contains(&self.user_absolute_minutes)
            && self.admin_idle_minutes <= self.admin_absolute_minutes
            && self.user_idle_minutes <= self.user_absolute_minutes
            && self.version >= 1
    }

    /// 登录时固定时限，后续策略调整不会改变已有会话。
    pub(super) fn issue(&self, now: i64, admin: bool) -> (SessionLifetime, i64) {
        let (idle, absolute) = if admin {
            (self.admin_idle_minutes, self.admin_absolute_minutes)
        } else {
            (self.user_idle_minutes, self.user_absolute_minutes)
        };
        let idle_seconds = idle * 60;
        (
            SessionLifetime {
                server_time: now,
                idle_expires_at: now + idle_seconds,
                absolute_expires_at: now + absolute * 60,
            },
            idle_seconds,
        )
    }
}

/// 平台管理员或任一有效组织的内置管理员使用管理员会话时限。
pub(super) async fn organization_admin(
    tx: &mut Transaction<'_, Postgres>,
    principal: &str,
) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM organization_role_bindings b
            JOIN roles r ON r.id = b.role_id AND r.scope = b.scope
            JOIN organization_memberships m ON m.organization_id = b.organization_id AND m.principal_id = b.principal_id
            JOIN organizations o ON o.id = b.organization_id JOIN tenants t ON t.id = o.tenant_id
            JOIN principals p ON p.id = b.principal_id AND p.principal_type = 'user' AND p.active
            JOIN users u ON u.id = p.ref_id AND u.active
            WHERE b.principal_id = $1 AND b.scope = 'organization'
              AND r.id = 'keylo-console-org-admin' AND r.name = 'organization_admin' AND r.system
              AND r.owner_organization_id IS NULL AND r.assignable_to = 'user'
              AND r.organization_role_status = 'active' AND m.status = 'active'
              AND o.status = 'active' AND t.status = 'active'
              AND (u.user_class = 'internal_employee' OR (u.user_class = 'external_customer' AND o.kind = 'customer'))
        )",
    ).bind(principal).fetch_one(&mut **tx).await?)
}

#[derive(Clone, Copy, Debug, FromRow, Serialize)]
pub(in crate::keylo_console) struct SessionLifetime {
    pub server_time: i64,
    pub idle_expires_at: i64,
    pub absolute_expires_at: i64,
}

/// 登录标识不参与认证；轮换凭据时保留本次登录的时限和标识。
pub(super) struct SessionTiming {
    pub login_session_id: String,
    pub lifetime: SessionLifetime,
    pub idle_timeout_seconds: i64,
}

pub(in crate::keylo_console) enum Mutation<T> {
    InvalidSession,
    SessionChanged,
    Applied(T),
}

fn changed(session: &LiveSession, expected: Option<&str>) -> bool {
    expected.is_some_and(|id| id != session.login_session_id)
}

/// 在调用者事务中读取策略；缺失或无效时拒绝签发。
pub(in crate::keylo_console) async fn read_policy(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<SecurityPolicy> {
    let value: serde_json::Value =
        sqlx::query_scalar("SELECT value FROM system_settings WHERE key = $1")
            .bind(POLICY_KEY)
            .fetch_one(&mut **tx)
            .await?;
    let policy: SecurityPolicy = serde_json::from_value(value)?;
    ensure!(policy.valid(), "invalid console session security policy");
    Ok(policy)
}

impl LiveSession {
    pub(super) fn lifetime(&self) -> SessionLifetime {
        SessionLifetime {
            server_time: self.server_time,
            idle_expires_at: self.idle_expires_at,
            absolute_expires_at: self.expires_at,
        }
    }

    pub(super) fn timing(&self) -> SessionTiming {
        SessionTiming {
            login_session_id: self.login_session_id.clone(),
            lifetime: self.lifetime(),
            idle_timeout_seconds: self.idle_timeout_seconds,
        }
    }
}

/// 锁住会话和身份后再次检查数据库时钟；过期、撤销或切换均不能复活旧凭据。
pub(in crate::keylo_console) async fn activity(
    pool: &PgPool,
    token: &str,
    expected: Option<&str>,
) -> Result<Mutation<SessionLifetime>> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let Some(session) = lookup_session(&mut tx, token, true).await? else {
        return Ok(Mutation::InvalidSession);
    };
    if changed(&session, expected) {
        return Ok(Mutation::SessionChanged);
    }
    let lifetime = sqlx::query_as::<_, SessionLifetime>(
        "WITH time AS MATERIALIZED (SELECT clock_timestamp() AS now)
         UPDATE console_browser_sessions s
         SET idle_expires_at = LEAST(s.expires_at, time.now + s.idle_timeout_seconds * INTERVAL '1 second')
         FROM time WHERE s.id = $1 AND s.idle_expires_at > time.now AND s.expires_at > time.now
         RETURNING FLOOR(EXTRACT(EPOCH FROM time.now))::bigint AS server_time,
                   FLOOR(EXTRACT(EPOCH FROM s.idle_expires_at))::bigint AS idle_expires_at,
                   FLOOR(EXTRACT(EPOCH FROM s.expires_at))::bigint AS absolute_expires_at",
    ).bind(&session.id).fetch_optional(&mut *tx).await?;
    tx.commit().await?;
    Ok(lifetime.map_or(Mutation::InvalidSession, Mutation::Applied))
}

/// 退出前核对登录标识，避免旧标签页退出另一次登录。
pub(in crate::keylo_console) async fn revoke(
    pool: &PgPool,
    token: &str,
    expected: Option<&str>,
) -> Result<Mutation<()>> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let Some(session) = lookup_session(&mut tx, token, true).await? else {
        return Ok(Mutation::InvalidSession);
    };
    if changed(&session, expected) {
        return Ok(Mutation::SessionChanged);
    }
    sqlx::query("DELETE FROM console_browser_sessions WHERE id = $1")
        .bind(session.id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Mutation::Applied(()))
}

#[cfg(test)]
#[path = "session_lifetime_tests.rs"]
mod tests;
