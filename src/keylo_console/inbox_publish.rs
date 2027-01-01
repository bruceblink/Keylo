//! Create inbox references for the audience at publication time.

use super::business_write::BusinessScope;
use anyhow::Result;
use sqlx::{Postgres, Transaction};

// Match the live session rules for active human accounts.
const ACTIVE_USERS: &str = "FROM users u JOIN principals p
    ON p.ref_id = u.id AND p.principal_type = 'user'
    WHERE u.active AND p.active AND NOT u.password_change_required";

pub(super) async fn record(
    tx: &mut Transaction<'_, Postgres>,
    scope: BusinessScope<'_>,
    announcement: &str,
) -> Result<()> {
    let recipient_records = match scope {
        BusinessScope::Platform => platform(tx, announcement).await?,
        BusinessScope::Organization(org) => organization(tx, org, announcement).await?,
    };
    sqlx::query(
        "INSERT INTO console_inbox_delivery_observations (organization_id, tenant_id, recipient_records)
         VALUES ($1, CASE WHEN $1::text IS NOT NULL THEN current_setting('keylo.tenant_id') END, $2)",
    )
    .bind(scope.organization_id())
    .bind(i64::try_from(recipient_records)?)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn platform(tx: &mut Transaction<'_, Postgres>, announcement: &str) -> Result<u64> {
    // Platform permission inheritance and super-admin handling match sessions::platform_permissions.
    let sql = format!(
        "WITH RECURSIVE effective(user_id, role_id) AS (
            SELECT p.ref_id, pr.role_id FROM principal_roles pr
            JOIN principals p ON p.id = pr.principal_id AND p.principal_type = 'user'
            UNION SELECT e.user_id, i.parent_role_id FROM effective e
            JOIN role_inheritances i ON i.child_role_id = e.role_id AND i.scope = 'platform'
         ), eligible AS (
            SELECT u.id {ACTIVE_USERS}
            AND (u.user_class = 'internal_employee' OR u.user_class = 'external_customer')
         )
         INSERT INTO console_inbox_messages
            (id, user_id, platform_announcement_id, publication_version)
         SELECT gen_random_uuid()::text, u.id, a.id, a.version
         FROM eligible u CROSS JOIN console_platform_announcements a
         WHERE a.id = $1 AND a.status = 'published'
           AND (a.audience = 'all' OR EXISTS (
             SELECT 1 FROM users account JOIN effective e ON e.user_id = account.id
             JOIN roles r ON r.id = e.role_id
             LEFT JOIN role_permissions rp ON rp.role_id = r.id
             LEFT JOIN permissions p ON p.id = rp.permission_id
             WHERE account.id = u.id AND account.user_class = 'internal_employee'
               AND r.scope = 'platform' AND (r.name = 'super_admin'
                 OR p.name IN ('platform.announcements.publish', '*:*:*', 'admin.full'))))
         ON CONFLICT DO NOTHING"
    );
    Ok(sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(announcement)
        .execute(&mut **tx)
        .await?
        .rows_affected())
}

async fn organization(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    announcement: &str,
) -> Result<u64> {
    // The organization role checks mirror sessions::organization_permissions.
    Ok(sqlx::query(
        "INSERT INTO console_inbox_messages
            (id, user_id, organization_announcement_id, organization_id, tenant_id, publication_version)
         SELECT gen_random_uuid()::text, u.id, a.id, a.organization_id, a.tenant_id, a.version
         FROM console_organization_announcements a
         JOIN organizations o ON o.id = a.organization_id AND o.tenant_id = a.tenant_id
         JOIN tenants t ON t.id = o.tenant_id
         JOIN organization_memberships m ON m.organization_id = o.id AND m.status = 'active'
         JOIN principals p ON p.id = m.principal_id AND p.active AND p.principal_type = 'user'
         JOIN users u ON u.id = p.ref_id AND u.active AND NOT u.password_change_required
         WHERE a.id = $1 AND a.organization_id = $2 AND a.status = 'published'
           AND o.status = 'active' AND t.status = 'active'
           AND (u.user_class = 'internal_employee' OR
                (u.user_class = 'external_customer' AND o.kind = 'customer'))
           AND (a.audience = 'all' OR EXISTS (
             SELECT 1 FROM organization_role_bindings b
             JOIN roles r ON r.id = b.role_id AND r.scope = b.scope
             JOIN role_permissions rp ON rp.role_id = r.id
             JOIN permissions perm ON perm.id = rp.permission_id
             WHERE b.principal_id = p.id AND b.organization_id = o.id
               AND r.scope = 'organization' AND r.organization_role_status = 'active'
               AND r.assignable_to IN ('user', 'all')
               AND (r.owner_organization_id IS NULL OR r.owner_organization_id = o.id)
               AND perm.name = 'organization.announcements.publish'))
         ON CONFLICT DO NOTHING",
    )
    .bind(announcement)
    .bind(org)
    .execute(&mut **tx)
    .await?
    .rows_affected())
}
