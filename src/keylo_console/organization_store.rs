//! Organization reads share one authenticated, tenant-scoped transaction.

use super::{
    directory_query::DirectoryQuery,
    organization_pagination::PageResult,
    organization_policy::{
        assignment_view, role_view, AssignmentView, RolePolicy, RoleRecord, RoleView,
    },
    sessions,
};
use crate::db;
use anyhow::Result;
use serde::Serialize;
use sqlx::{PgPool, Postgres, Transaction};

pub(super) enum AccessError {
    Unauthenticated,
    NotFound,
    Forbidden,
}

pub(super) struct OrganizationAccess<'a> {
    pub tx: Transaction<'a, Postgres>,
    pub organization: String,
    pub user_id: String,
    pub policy: RolePolicy,
}

/// Verify the live session and selected organization before selecting tenant scope.
/// Repeatable reads keep each page's count, rows and permissions consistent.
pub(super) async fn authorize<'a>(
    pool: &'a PgPool,
    token: &str,
    requested_organization: Option<&str>,
    permission: Option<&str>,
) -> Result<Result<OrganizationAccess<'a>, AccessError>> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await?;
    db::set_global_scope(&mut tx).await?;
    let Some(session) = sessions::lookup_session(&mut tx, token, false).await? else {
        return Ok(Err(AccessError::Unauthenticated));
    };
    let Some(organization) = session.organization_id else {
        return Ok(Err(AccessError::NotFound));
    };
    if requested_organization.is_some_and(|requested| requested != organization) {
        return Ok(Err(AccessError::NotFound));
    }
    db::set_tenant_context_for_organization(&mut tx, &session.principal_id, &organization).await?;
    let permissions =
        sessions::organization_permissions(&mut tx, &session.principal_id, &organization).await?;
    let policy = RolePolicy::new(permissions.into_iter().collect());
    if permission.is_some_and(|permission| !policy.allows(permission)) {
        return Ok(Err(AccessError::Forbidden));
    }
    Ok(Ok(OrganizationAccess {
        tx,
        organization,
        user_id: session.user_id,
        policy,
    }))
}

#[derive(Serialize, sqlx::FromRow)]
pub(super) struct MemberView {
    id: String,
    user_id: String,
    name: String,
    status: String,
}

// Members are human accounts. Removed memberships are no longer visible.
pub(super) const MEMBERS_FROM: &str = "FROM organization_memberships m
    JOIN organizations o ON o.id = m.organization_id
    JOIN principals p ON p.id = m.principal_id AND p.principal_type = 'user'
    JOIN users a ON a.id = p.ref_id
    WHERE m.organization_id = $1 AND m.status <> 'removed'";

const ACTIVE_MEMBER: &str = "m.status = 'active' AND p.active AND a.active
    AND (a.user_class = 'internal_employee' OR (a.user_class = 'external_customer' AND o.kind = 'customer'))";

// 使用列表显示的成员状态，并限定直接角色绑定。查询词只匹配用户名。
fn member_filter() -> String {
    format!(
        "AND ($2::text IS NULL OR strpos(lower(a.username), lower($2)) > 0)
        AND ($3::text IS NULL OR (CASE WHEN {ACTIVE_MEMBER} THEN 'active' ELSE 'disabled' END) = $3)
        AND ($4::text IS NULL OR EXISTS (SELECT 1 FROM organization_role_bindings b
             WHERE b.organization_id = $1 AND b.principal_id = p.id
               AND b.role_id = $4 AND b.scope = 'organization'))"
    )
}

pub(super) async fn member_list(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
    role: Option<&str>,
    query: &DirectoryQuery,
) -> Result<PageResult<MemberView>> {
    let filter = member_filter();
    let count = format!("SELECT COUNT(*) {MEMBERS_FROM} {filter}");
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count))
        .bind(organization)
        .bind(query.q.as_deref())
        .bind(query.status)
        .bind(role)
        .fetch_one(&mut **tx)
        .await?;
    let sql = format!(
        "SELECT {} {MEMBERS_FROM} {filter} ORDER BY p.id LIMIT $5 OFFSET $6",
        member_fields()
    );
    let items = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(organization)
        .bind(query.q.as_deref())
        .bind(query.status)
        .bind(role)
        .bind(i64::from(query.page.size))
        .bind(query.page.offset())
        .fetch_all(&mut **tx)
        .await?;
    Ok(PageResult {
        items,
        pagination: query.page.pagination(total as u64),
    })
}

/// Keep list and detail projections identical; never select the account record.
pub(super) fn member_fields() -> String {
    format!("p.id, a.id AS user_id, a.username AS name, CASE WHEN {ACTIVE_MEMBER} THEN 'active' ELSE 'disabled' END AS status")
}

pub(super) async fn active_member_count(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
) -> Result<i64> {
    let query = format!("SELECT count(*) {MEMBERS_FROM} AND {ACTIVE_MEMBER}");
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(query))
        .bind(org)
        .fetch_one(&mut **tx)
        .await?)
}

/// Count visible human memberships with the same activation rule as member views.
pub(super) async fn member_activation_counts(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
) -> Result<(i64, i64)> {
    let query = format!("SELECT count(*) FILTER (WHERE {ACTIVE_MEMBER}), count(*) {MEMBERS_FROM}");
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(org)
        .fetch_one(&mut **tx)
        .await?)
}

pub(super) const ROLE_FIELDS: &str = "r.id, r.name, r.assignable_to, r.system, r.version,
    r.owner_organization_id, r.organization_role_name, r.organization_role_status,
    ARRAY(SELECT p.name FROM role_permissions rp JOIN permissions p ON p.id = rp.permission_id
          WHERE rp.role_id = r.id ORDER BY p.name) AS permissions";

// Owned roles are visible even before assignment. Historical shared roles keep
// their existing visibility rules and never acquire an inferred owner.
pub(super) const VISIBLE_ROLES_FROM: &str = "FROM roles r WHERE r.scope = 'organization'
    AND r.assignable_to IN ('user', 'all')
    AND (r.owner_organization_id = $1 OR
         (r.owner_organization_id IS NULL AND
          (r.id IN ('keylo-console-org-admin', 'keylo-console-org-member')
           OR EXISTS (SELECT 1 FROM organization_role_bindings b
                      WHERE b.organization_id = $1 AND b.role_id = r.id))))";

impl OrganizationAccess<'_> {
    pub async fn member(&mut self, member: &str) -> Result<Option<MemberView>> {
        let query = format!("SELECT {} {MEMBERS_FROM} AND p.id = $2", member_fields());
        Ok(sqlx::query_as(sqlx::AssertSqlSafe(query))
            .bind(&self.organization)
            .bind(member)
            .fetch_optional(&mut *self.tx)
            .await?)
    }

    pub async fn roles(&mut self, query: &DirectoryQuery) -> Result<PageResult<RoleView>> {
        // 内置角色在界面上有中英文名称，仅对固定系统角色匹配这些名称。
        let filter = "AND ($2::text IS NULL
            OR strpos(lower(COALESCE(r.organization_role_name, r.name)), lower($2)) > 0
            OR (r.system AND r.owner_organization_id IS NULL AND (
                (r.id = 'keylo-console-org-admin' AND
                    (strpos('组织管理员', $2) > 0 OR strpos('organization administrator', lower($2)) > 0))
                OR (r.id = 'keylo-console-org-member' AND
                    (strpos('普通成员', $2) > 0 OR strpos('standard member', lower($2)) > 0))
            )))
                      AND ($3::text IS NULL OR r.organization_role_status = $3)";
        let count_query = format!("SELECT COUNT(*) {VISIBLE_ROLES_FROM} {filter}");
        let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count_query))
            .bind(&self.organization)
            .bind(query.q.as_deref())
            .bind(query.status)
            .fetch_one(&mut *self.tx)
            .await?;
        let sql = format!(
            "SELECT {ROLE_FIELDS} {VISIBLE_ROLES_FROM} {filter}
            ORDER BY COALESCE(r.organization_role_name, r.name), r.id LIMIT $4 OFFSET $5"
        );
        let records: Vec<RoleRecord> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(&self.organization)
            .bind(query.q.as_deref())
            .bind(query.status)
            .bind(i64::from(query.page.size))
            .bind(query.page.offset())
            .fetch_all(&mut *self.tx)
            .await?;
        let items = records
            .iter()
            .filter_map(|role| role_view(role, &self.policy, &self.organization))
            .collect();
        Ok(PageResult {
            items,
            pagination: query.page.pagination(total as u64),
        })
    }

    pub async fn member_roles(&mut self, member: &str) -> Result<Option<AssignmentView>> {
        let Some(roles) = member_role_records(&mut self.tx, &self.organization, member).await?
        else {
            return Ok(None);
        };
        Ok(Some(assignment_view(
            &self.organization,
            member,
            &roles,
            &self.policy,
        )))
    }
}

/// Read every binding, including hidden roles, for both version checks and views.
pub(super) async fn member_role_records(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
    member: &str,
) -> Result<Option<Vec<RoleRecord>>> {
    let exists: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT 1 {MEMBERS_FROM} AND p.id = $2)"
    )))
    .bind(organization)
    .bind(member)
    .fetch_one(&mut **tx)
    .await?;
    if !exists {
        return Ok(None);
    }
    let query = format!(
        "SELECT {ROLE_FIELDS} FROM organization_role_bindings b
         JOIN roles r ON r.id = b.role_id AND r.scope = b.scope
         WHERE b.organization_id = $1 AND b.principal_id = $2 ORDER BY r.id"
    );
    Ok(Some(
        sqlx::query_as(sqlx::AssertSqlSafe(query))
            .bind(organization)
            .bind(member)
            .fetch_all(&mut **tx)
            .await?,
    ))
}

/// Only organization-scoped roles can be considered for a product assignment.
pub(super) async fn organization_role_records(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
    ids: &[String],
) -> Result<Vec<RoleRecord>> {
    let query =
        format!("SELECT {ROLE_FIELDS} {VISIBLE_ROLES_FROM} AND r.id = ANY($2) ORDER BY r.id");
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(organization)
        .bind(ids)
        .fetch_all(&mut **tx)
        .await?)
}
