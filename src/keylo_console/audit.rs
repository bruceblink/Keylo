//! Public organization events contain only structured business data.

use super::{
    operations::{valid_operation_key, OperationContext},
    organization_pagination::{Page, PageResult},
    organization_policy::RolePolicy,
    organization_store::VISIBLE_ROLES_FROM,
};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, Postgres, Transaction};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

/// Store business outcomes without request bodies or configuration values.
pub(super) async fn record_business(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &OperationContext<'_>,
    action: &str,
    target_type: &str,
    target_id: &str,
    request_id: &str,
    result: &str,
) -> Result<String> {
    let id = Uuid::new_v4().to_string();
    if let Some(org) = ctx.organization_id {
        sqlx::query(
            "INSERT INTO console_organization_audit_events
            (id, tenant_id, organization_id, actor_id, action, target_type, target_id,
             result, request_id, operation_id)
            VALUES ($1, current_setting('keylo.tenant_id'), $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&id)
        .bind(org)
        .bind(ctx.actor_id)
        .bind(action)
        .bind(target_type)
        .bind(target_id)
        .bind(result)
        .bind(request_id)
        .bind(ctx.operation_id)
        .execute(&mut **tx)
        .await?;
    } else {
        sqlx::query(
            "INSERT INTO console_platform_audit_events
            (id, actor_id, action, target_type, target_id, result, request_id, operation_id)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(&id)
        .bind(ctx.actor_id)
        .bind(action)
        .bind(target_type)
        .bind(target_id)
        .bind(result)
        .bind(request_id)
        .bind(ctx.operation_id)
        .execute(&mut **tx)
        .await?;
    }
    Ok(id)
}

/// Record an invitation outcome without recipient, credential or role details.
pub(super) async fn record_invitation(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &OperationContext<'_>,
    target_id: &str,
    request_id: &str,
    action: &str,
    result: &str,
) -> Result<String> {
    let target_type = match action {
        "invitation.create" => "invitation",
        "invitation.accept" => "member",
        _ => anyhow::bail!("unknown invitation audit action"),
    };
    let id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO console_organization_audit_events
            (id, tenant_id, organization_id, actor_id, action, target_type, target_id,
             result, request_id, operation_id)
         VALUES ($1, current_setting('keylo.tenant_id'), $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(&id)
    .bind(
        ctx.organization_id
            .context("organization audit requires an organization")?,
    )
    .bind(ctx.actor_id)
    .bind(action)
    .bind(target_type)
    .bind(target_id)
    .bind(result)
    .bind(request_id)
    .bind(ctx.operation_id)
    .execute(&mut **tx)
    .await?;
    Ok(id)
}

/// Record complete assignments in the caller's business transaction.
pub(super) async fn record_role_change(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &OperationContext<'_>,
    target_id: &str,
    request_id: &str,
    before: &[String],
    after: &[String],
) -> Result<String> {
    record_role_event(
        tx,
        ctx,
        target_id,
        request_id,
        "success",
        Some(before),
        Some(after),
    )
    .await
}

/// Save permission names read before and after the role update in the same transaction.
pub(super) async fn record_role_definition_change(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &OperationContext<'_>,
    target_id: &str,
    request_id: &str,
    before: &[String],
    after: &[String],
) -> Result<String> {
    let id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO console_organization_audit_events
         (id, tenant_id, organization_id, actor_id, action, target_type, target_id,
          result, request_id, operation_id, role_definition_before, role_definition_after)
         VALUES ($1, current_setting('keylo.tenant_id'), $2, $3, 'role.replace', 'role',
                 $4, 'success', $5, $6, $7, $8)",
    )
    .bind(&id)
    .bind(
        ctx.organization_id
            .context("organization audit requires an organization")?,
    )
    .bind(ctx.actor_id)
    .bind(target_id)
    .bind(request_id)
    .bind(ctx.operation_id)
    .bind(before)
    .bind(after)
    .execute(&mut **tx)
    .await?;
    Ok(id)
}

/// Record a rejected business change without publishing unmodified role details.
pub(super) async fn record_role_failure(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &OperationContext<'_>,
    target_id: &str,
    request_id: &str,
) -> Result<String> {
    record_role_event(tx, ctx, target_id, request_id, "failed", None, None).await
}

async fn record_role_event(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &OperationContext<'_>,
    target_id: &str,
    request_id: &str,
    result: &str,
    before: Option<&[String]>,
    after: Option<&[String]>,
) -> Result<String> {
    let id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO console_organization_audit_events
            (id, tenant_id, organization_id, actor_id, action, target_type, target_id,
             result, request_id, operation_id, roles_before, roles_after)
         VALUES ($1, current_setting('keylo.tenant_id'), $2, $3, 'member.roles.replace',
                 'member', $4, $5, $6, $7, $8, $9)",
    )
    .bind(&id)
    .bind(
        ctx.organization_id
            .context("organization audit requires an organization")?,
    )
    .bind(ctx.actor_id)
    .bind(target_id)
    .bind(result)
    .bind(request_id)
    .bind(ctx.operation_id)
    .bind(before)
    .bind(after)
    .execute(&mut **tx)
    .await?;
    Ok(id)
}

pub(super) struct AuditFilter {
    pub page: Page,
    operation_id: Option<String>,
    request_id: Option<String>,
    actor_id: Option<String>,
    target_id: Option<String>,
    action: Option<String>,
    result: Option<String>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
}

impl AuditFilter {
    pub fn parse(query: Option<&str>) -> Result<Self, &'static str> {
        let query = query.unwrap_or_default();
        if !valid_query_encoding(query) {
            return Err("query");
        }
        let mut fields = BTreeMap::new();
        let mut page_query = url::form_urlencoded::Serializer::new(String::new());
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            if !matches!(
                key.as_ref(),
                "page"
                    | "page_size"
                    | "operation_id"
                    | "request_id"
                    | "actor_id"
                    | "target_id"
                    | "action"
                    | "result"
                    | "from"
                    | "to"
            ) || value.is_empty()
                || value.chars().any(char::is_control)
                || fields.insert(key.to_string(), value.to_string()).is_some()
            {
                return Err("query");
            }
            if matches!(key.as_ref(), "page" | "page_size") {
                page_query.append_pair(&key, &value);
            }
        }
        let page = Page::parse(Some(&page_query.finish()))?;
        let operation_id = fields.remove("operation_id");
        if operation_id
            .as_deref()
            .is_some_and(|id| !valid_operation_key(id))
        {
            return Err("operation_id");
        }
        let from = parse_time(fields.remove("from"), "from")?;
        let to = parse_time(fields.remove("to"), "to")?;
        if matches!((from, to), (Some(start), Some(end)) if start >= end) {
            return Err("to");
        }
        let action = fields.remove("action");
        if action.as_deref().is_some_and(|value| !valid_action(value)) {
            return Err("action");
        }
        let result = fields.remove("result");
        if result
            .as_deref()
            .is_some_and(|value| !matches!(value, "success" | "denied" | "failed"))
        {
            return Err("result");
        }
        Ok(Self {
            page,
            operation_id,
            request_id: fields.remove("request_id"),
            actor_id: fields.remove("actor_id"),
            target_id: fields.remove("target_id"),
            action,
            result,
            from,
            to,
        })
    }
}

fn valid_action(value: &str) -> bool {
    value.len() <= 80
        && value.contains('.')
        && value.split('.').all(|part| {
            let mut bytes = part.bytes();
            bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
                && bytes
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        })
}

async fn limit_query_time(tx: &mut Transaction<'_, Postgres>) -> Result<()> {
    sqlx::query("SET LOCAL statement_timeout = '3s'")
        .execute(&mut **tx)
        .await?;
    Ok(())
}

// The form parser replaces invalid UTF-8, which would make distinct inputs
// indistinguishable. Reject malformed escapes before parsing the query.
pub(super) fn valid_query_encoding(query: &str) -> bool {
    let mut decoded = Vec::with_capacity(query.len());
    let mut bytes = query.bytes();
    while let Some(byte) = bytes.next() {
        if byte != b'%' {
            decoded.push(byte);
            continue;
        }
        let Some(high) = bytes.next().and_then(|b| (b as char).to_digit(16)) else {
            return false;
        };
        let Some(low) = bytes.next().and_then(|b| (b as char).to_digit(16)) else {
            return false;
        };
        decoded.push((high * 16 + low) as u8);
    }
    std::str::from_utf8(&decoded).is_ok()
}

fn parse_time(
    value: Option<String>,
    field: &'static str,
) -> Result<Option<DateTime<Utc>>, &'static str> {
    value
        .map(|value| {
            DateTime::parse_from_rfc3339(&value)
                .map(|time| time.with_timezone(&Utc))
                .map_err(|_| field)
        })
        .transpose()
}

#[derive(FromRow)]
struct AuditRow {
    id: String,
    organization_id: String,
    actor_id: String,
    action: String,
    target_type: String,
    target_id: String,
    result: String,
    occurred_at: DateTime<Utc>,
    request_id: String,
    operation_id: String,
    roles_before: Option<Vec<String>>,
    roles_after: Option<Vec<String>>,
    definition_before: Option<Vec<String>>,
    definition_after: Option<Vec<String>>,
}

#[derive(Serialize)]
struct RoleChange {
    before: Vec<String>,
    after: Vec<String>,
}

#[derive(Serialize)]
struct RoleDefinitionChange {
    before: Vec<String>,
    after: Vec<String>,
}

#[derive(Serialize)]
pub(super) struct AuditEvent {
    id: String,
    organization_id: String,
    actor_id: String,
    action: String,
    target_type: String,
    target_id: String,
    result: String,
    occurred_at: DateTime<Utc>,
    request_id: String,
    operation_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    role_change: Option<RoleChange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    role_definition_change: Option<RoleDefinitionChange>,
}

#[derive(FromRow, Serialize)]
pub(super) struct PlatformAuditEvent {
    id: String,
    actor_id: String,
    action: String,
    target_type: String,
    target_id: String,
    result: String,
    occurred_at: DateTime<Utc>,
    request_id: String,
    operation_id: String,
}

const PLATFORM_FILTER: &str = "FROM console_platform_audit_events
    WHERE current_setting('keylo.scope', true) = 'global'
      AND action NOT IN ('inbox.state.replace', 'account.workspace_tabs.replace')
      AND ($1::text IS NULL OR operation_id = $1)
      AND ($2::text IS NULL OR request_id = $2)
      AND ($3::text IS NULL OR actor_id = $3)
      AND ($4::text IS NULL OR target_id = $4)
      AND ($5::timestamptz IS NULL OR occurred_at >= $5)
      AND ($6::timestamptz IS NULL OR occurred_at < $6)
      AND ($7::text IS NULL OR action = $7)
      AND ($8::text IS NULL OR result = $8)";

pub(super) async fn platform_events(
    tx: &mut Transaction<'_, Postgres>,
    filter: AuditFilter,
) -> Result<PageResult<PlatformAuditEvent>> {
    limit_query_time(tx).await?;
    let count = format!("SELECT COUNT(*) {PLATFORM_FILTER}");
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count))
        .bind(&filter.operation_id)
        .bind(&filter.request_id)
        .bind(&filter.actor_id)
        .bind(&filter.target_id)
        .bind(filter.from)
        .bind(filter.to)
        .bind(&filter.action)
        .bind(&filter.result)
        .fetch_one(&mut **tx)
        .await?;
    let query = format!(
        "SELECT id, actor_id, action, target_type, target_id, result,
        occurred_at, request_id, operation_id {PLATFORM_FILTER}
        ORDER BY occurred_at DESC, id DESC LIMIT $9 OFFSET $10"
    );
    let items = sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(&filter.operation_id)
        .bind(&filter.request_id)
        .bind(&filter.actor_id)
        .bind(&filter.target_id)
        .bind(filter.from)
        .bind(filter.to)
        .bind(&filter.action)
        .bind(&filter.result)
        .bind(i64::from(filter.page.size))
        .bind(filter.page.offset())
        .fetch_all(&mut **tx)
        .await?;
    Ok(PageResult {
        items,
        pagination: filter.page.pagination(total as u64),
    })
}

impl AuditRow {
    fn into_event(self, visible: Option<&BTreeSet<String>>, member_roles_read: bool) -> AuditEvent {
        let role_definition_change = visible
            .filter(|ids| {
                self.action == "role.replace"
                    && self.result == "success"
                    && ids.contains(&self.target_id)
            })
            .and(self.definition_before.zip(self.definition_after))
            .map(|(before, after)| RoleDefinitionChange { before, after });
        let role_change = visible
            .filter(|_| member_roles_read)
            .zip(self.roles_before.zip(self.roles_after))
            .map(|(ids, (before, after))| RoleChange {
                before: before.into_iter().filter(|id| ids.contains(id)).collect(),
                after: after.into_iter().filter(|id| ids.contains(id)).collect(),
            });
        AuditEvent {
            id: self.id,
            organization_id: self.organization_id,
            actor_id: self.actor_id,
            action: self.action,
            target_type: self.target_type,
            target_id: self.target_id,
            result: self.result,
            occurred_at: self.occurred_at,
            request_id: self.request_id,
            operation_id: self.operation_id,
            role_change,
            role_definition_change,
        }
    }
}

// The count and page use the identical filters within one repeatable-read transaction.
const FILTER: &str = "FROM console_organization_audit_events
    WHERE tenant_id = current_setting('keylo.tenant_id', true) AND organization_id = $1
      AND ($2::text IS NULL OR operation_id = $2)
      AND ($3::text IS NULL OR request_id = $3)
      AND ($4::text IS NULL OR actor_id = $4)
      AND ($5::text IS NULL OR target_id = $5)
      AND ($6::timestamptz IS NULL OR occurred_at >= $6)
      AND ($7::timestamptz IS NULL OR occurred_at < $7)
      AND (action NOT IN ('role.create', 'role.replace', 'role.disable', 'role.enable') OR $8::boolean)
      AND (action NOT IN ('department.create', 'department.replace', 'department.disable', 'department.enable') OR $9::boolean)
      AND (action NOT IN ('application.create', 'application.replace', 'application.disable', 'application.enable') OR $10::boolean)
      AND ($11::text IS NULL OR action = $11)
      AND ($12::text IS NULL OR result = $12)";

pub(super) async fn events(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
    policy: &RolePolicy,
    filter: AuditFilter,
) -> Result<PageResult<AuditEvent>> {
    limit_query_time(tx).await?;
    let count = format!("SELECT COUNT(*) {FILTER}");
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count))
        .bind(organization)
        .bind(&filter.operation_id)
        .bind(&filter.request_id)
        .bind(&filter.actor_id)
        .bind(&filter.target_id)
        .bind(filter.from)
        .bind(filter.to)
        .bind(policy.allows("organization.roles.read"))
        .bind(policy.allows("organization.departments.read"))
        .bind(policy.allows("organization.applications.read"))
        .bind(&filter.action)
        .bind(&filter.result)
        .fetch_one(&mut **tx)
        .await?;
    let query = format!(
        "SELECT id, organization_id, actor_id, action, target_type, target_id, result,
                occurred_at, request_id, operation_id, roles_before, roles_after,
                role_definition_before AS definition_before, role_definition_after AS definition_after
         {FILTER} ORDER BY occurred_at DESC, id DESC LIMIT $13 OFFSET $14"
    );
    let rows: Vec<AuditRow> = sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(organization)
        .bind(&filter.operation_id)
        .bind(&filter.request_id)
        .bind(&filter.actor_id)
        .bind(&filter.target_id)
        .bind(filter.from)
        .bind(filter.to)
        .bind(policy.allows("organization.roles.read"))
        .bind(policy.allows("organization.departments.read"))
        .bind(policy.allows("organization.applications.read"))
        .bind(&filter.action)
        .bind(&filter.result)
        .bind(i64::from(filter.page.size))
        .bind(filter.page.offset())
        .fetch_all(&mut **tx)
        .await?;
    let visible = if policy.allows("organization.roles.read") {
        Some(visible_roles(tx, organization, &rows).await?)
    } else {
        None
    };
    let items = rows
        .into_iter()
        .map(|row| {
            row.into_event(
                visible.as_ref(),
                policy.allows("organization.members.roles.read"),
            )
        })
        .collect();
    Ok(PageResult {
        items,
        pagination: filter.page.pagination(total as u64),
    })
}

/// Historical role IDs are exposed only while they remain visible to the reader.
async fn visible_roles(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
    rows: &[AuditRow],
) -> Result<BTreeSet<String>> {
    let ids: Vec<String> = rows
        .iter()
        .flat_map(|row| row.roles_before.iter().chain(&row.roles_after).flatten())
        .cloned()
        .chain(
            rows.iter()
                .filter(|row| row.definition_before.is_some())
                .map(|row| row.target_id.clone()),
        )
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let query = format!("SELECT r.id {VISIBLE_ROLES_FROM} AND r.id = ANY($2)");
    let visible: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(query))
        .bind(organization)
        .bind(ids)
        .fetch_all(&mut **tx)
        .await?;
    Ok(visible.into_iter().collect())
}

#[cfg(test)]
#[path = "audit_tests.rs"]
mod tests;
