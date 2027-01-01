//! Recent activity is restricted to the actor and currently readable resources.

use super::business_write::BusinessScope;
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, Postgres, Transaction};

pub(super) fn allowed_actions(
    scope: BusinessScope<'_>,
    permissions: &[String],
) -> Vec<&'static str> {
    let mut actions = Vec::new();
    let has = |p: &str| permissions.iter().any(|value| value == p);
    if matches!(scope, BusinessScope::Platform) && has("platform.accounts.read") {
        actions.extend([
            "account.enable",
            "account.disable",
            "account.profile.replace",
        ]);
    }
    if matches!(scope, BusinessScope::Platform) && has("platform.identity_sources.read") {
        actions.extend([
            "identity_source.create",
            "identity_source.replace",
            "identity_source.enable",
            "identity_source.disable",
        ]);
    }
    if matches!(scope, BusinessScope::Platform) && has("platform.private_ca.certificates.read") {
        actions.extend(["certificate.revoke", "certificate.renewal_recover"]);
    }
    if matches!(scope, BusinessScope::Platform) && has("platform.private_ca.trust_domains.read") {
        actions.extend(["trust_domain.create", "trust_domain.disable"]);
    }
    if matches!(scope, BusinessScope::Platform) && has("platform.private_ca.profiles.read") {
        actions.extend(["certificate_profile.create", "certificate_profile.activate"]);
    }
    if matches!(scope, BusinessScope::Platform) && has("platform.workload_identities.read") {
        actions.extend([
            "workload_identity.create",
            "workload_identity.disable",
            "workload_identity.revoke",
        ]);
    }
    let (dictionary, parameter, announcement) = match scope {
        BusinessScope::Platform => (
            "platform.dictionaries.read",
            "platform.parameters.read",
            "platform.announcements.read",
        ),
        BusinessScope::Organization(_) => (
            "organization.dictionaries.read",
            "organization.parameters.read",
            "organization.announcements.read",
        ),
    };
    if has(dictionary) {
        actions.extend([
            "dictionary.create",
            "dictionary.replace",
            "dictionary.delete",
        ]);
    }
    if has(parameter) {
        actions.push("parameter.replace");
        if matches!(scope, BusinessScope::Organization(_)) {
            actions.push("parameter.reset");
        }
    }
    if has(announcement) {
        actions.extend([
            "announcement.create",
            "announcement.replace",
            "announcement.publish",
            "announcement.withdraw",
            "announcement.reopen",
            "announcement.archive",
        ]);
    }
    if matches!(scope, BusinessScope::Organization(_)) {
        if has("organization.members.roles.read") {
            actions.push("member.roles.replace");
        }
        if has("organization.roles.read") {
            actions.extend(["role.create", "role.replace", "role.disable", "role.enable"]);
        }
        if has("organization.departments.read") {
            actions.extend([
                "department.create",
                "department.replace",
                "department.disable",
                "department.enable",
            ]);
        }
        if has("organization.invitations.create") {
            actions.push("invitation.create");
        }
    }
    actions
}

#[derive(FromRow, Serialize)]
pub(super) struct WorkbenchActivity {
    id: String,
    action: String,
    result: String,
    target_type: String,
    target_id: String,
    occurred_at: DateTime<Utc>,
    operation_id: String,
}

pub(super) async fn recent(
    tx: &mut Transaction<'_, Postgres>,
    scope: BusinessScope<'_>,
    actor: &str,
    permissions: &[String],
) -> Result<Vec<WorkbenchActivity>> {
    let actions = allowed_actions(scope, permissions);
    if actions.is_empty() {
        return Ok(Vec::new());
    }
    let rows = match scope {
        BusinessScope::Platform => {
            sqlx::query_as(
                "SELECT id, action, result, target_type, target_id, occurred_at, operation_id
             FROM console_platform_audit_events WHERE actor_id = $1 AND action = ANY($2)
               AND result IN ('success', 'failed') ORDER BY occurred_at DESC, id DESC LIMIT 5",
            )
            .bind(actor)
            .bind(&actions)
            .fetch_all(&mut **tx)
            .await?
        }
        BusinessScope::Organization(org) => {
            sqlx::query_as(
                "SELECT id, action, result, target_type, target_id, occurred_at, operation_id
             FROM console_organization_audit_events WHERE actor_id = $1 AND action = ANY($2)
               AND organization_id = $3 AND tenant_id = current_setting('keylo.tenant_id')
               AND result IN ('success', 'failed') ORDER BY occurred_at DESC, id DESC LIMIT 5",
            )
            .bind(actor)
            .bind(&actions)
            .bind(org)
            .fetch_all(&mut **tx)
            .await?
        }
    };
    Ok(rows)
}

#[cfg(test)]
#[path = "workbench_activity_tests.rs"]
mod tests;
