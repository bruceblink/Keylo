//! Classify organization roles using the caller's current organization permissions.

use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::FromRow;
use std::collections::BTreeSet;

pub(super) const PRODUCT_PERMISSIONS: &[&str] = &[
    "organization.applications.read",
    "organization.applications.write",
    "organization.oidc_clients.read",
    "organization.oidc_clients.write",
    "organization.departments.read",
    "organization.departments.write",
    "organization.invitations.create",
    "organization.members.read",
    "organization.roles.read",
    "organization.roles.create",
    "organization.roles.write",
    "organization.members.roles.read",
    "organization.members.roles.write",
    "organization.audit.read",
    "organization.login_statistics.read",
    "organization.dictionary_job_statistics.read",
    "organization.dictionary_job_results.delete",
    "organization.dictionaries.read",
    "organization.dictionaries.write",
    "organization.dictionaries.delete",
    "organization.dictionaries.export",
    "organization.dictionaries.import",
    "organization.parameters.read",
    "organization.parameters.write",
    "organization.announcements.read",
    "organization.announcements.write",
    "organization.announcements.publish",
    "organization.files.read",
    "organization.files.write",
    "organization.files.download",
    "organization.files.delete",
    "organization.approvals.manage",
    "organization.approvals.review",
];

pub(super) const PLATFORM_PERMISSIONS: &[&str] = &[
    "platform.accounts.read",
    "platform.accounts.write",
    "platform.identity_sources.read",
    "platform.identity_sources.write",
    "platform.private_ca.certificates.read",
    "platform.private_ca.certificates.write",
    "platform.private_ca.trust_domains.read",
    "platform.private_ca.trust_domains.write",
    "platform.private_ca.profiles.read",
    "platform.private_ca.profiles.write",
    "platform.workload_identities.read",
    "platform.workload_identities.write",
    "platform.audit.read",
    "platform.login_statistics.read",
    "platform.dictionaries.read",
    "platform.dictionaries.write",
    "platform.dictionaries.delete",
    "platform.parameters.read",
    "platform.parameters.write",
    "platform.announcements.read",
    "platform.announcements.write",
    "platform.announcements.publish",
];

#[derive(Clone, FromRow, Serialize)]
pub(super) struct RoleRecord {
    pub id: String,
    pub name: String,
    pub assignable_to: String,
    pub system: bool,
    pub version: i64,
    pub permissions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_organization_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization_role_name: Option<String>,
    pub organization_role_status: String,
}

#[derive(Clone)]
pub(super) struct RolePolicy {
    permissions: BTreeSet<String>,
}

impl RolePolicy {
    pub fn new(permissions: BTreeSet<String>) -> Self {
        Self { permissions }
    }

    pub fn allows(&self, permission: &str) -> bool {
        self.permissions.contains(permission)
    }
}

#[derive(Serialize)]
pub(super) struct RoleView {
    pub id: String,
    pub name: String,
    pub permissions: Vec<String>,
    pub grantable: bool,
    pub removable: bool,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restriction_reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_organization_id: Option<String>,
}

fn human_role(role: &RoleRecord) -> bool {
    matches!(role.assignable_to.as_str(), "user" | "all")
}

fn owned_role(role: &RoleRecord, organization: &str) -> bool {
    role.owner_organization_id.as_deref() == Some(organization)
        && role.organization_role_name.is_some()
}

fn managed_role(role: &RoleRecord, organization: &str) -> bool {
    role.assignable_to == "user"
        && ((role.system
            && role.owner_organization_id.is_none()
            && matches!(
                role.id.as_str(),
                "keylo-console-org-admin" | "keylo-console-org-member"
            ))
            || (!role.system && owned_role(role, organization)))
}

fn delegable_permissions(role: &RoleRecord, policy: &RolePolicy) -> bool {
    (role.owner_organization_id.is_none() || !role.permissions.is_empty())
        && role.permissions.iter().all(|permission| {
            known_permission(permission)
                && (role.owner_organization_id.is_none() || delegable_permission(permission))
                && policy.allows(permission)
        })
}

/// A role with any unknown or non-delegable permission remains protected.
pub(super) fn role_view(
    role: &RoleRecord,
    policy: &RolePolicy,
    organization: &str,
) -> Option<RoleView> {
    if !policy.allows("organization.roles.read")
        || !human_role(role)
        || (role.owner_organization_id.is_some() && !owned_role(role, organization))
    {
        return None;
    }
    let reason = if !managed_role(role, organization) {
        Some("role_not_managed")
    } else if !policy.allows("organization.members.roles.write") {
        Some("permission_denied")
    } else if !delegable_permissions(role, policy) {
        Some("delegation_scope")
    } else if role.organization_role_status != "active" {
        Some("role_disabled")
    } else {
        None
    };
    let mut permissions: Vec<_> = role
        .permissions
        .iter()
        .filter(|p| known_permission(p))
        .cloned()
        .collect();
    permissions.sort();
    permissions.dedup();
    Some(RoleView {
        id: role.id.clone(),
        name: role
            .organization_role_name
            .as_ref()
            .filter(|_| role.owner_organization_id.is_some())
            .unwrap_or(&role.name)
            .clone(),
        permissions,
        grantable: reason.is_none(),
        removable: reason.is_none(),
        status: role.organization_role_status.clone(),
        restriction_reason: reason,
        owner_organization_id: role.owner_organization_id.clone(),
    })
}

fn known_permission(permission: &str) -> bool {
    PRODUCT_PERMISSIONS.contains(&permission)
}

/// Role administration cannot be delegated through custom roles.
pub(super) fn delegable_permission(permission: &str) -> bool {
    known_permission(permission)
        && !matches!(
            permission,
            "organization.roles.create"
                | "organization.roles.write"
                | "organization.members.roles.write"
        )
}

#[derive(Serialize)]
pub(super) struct MemberRoles {
    pub member_id: String,
    pub role_ids: Vec<String>,
    pub has_protected_roles: bool,
    pub protected_roles: Vec<RoleView>,
}

pub(super) struct AssignmentView {
    pub body: MemberRoles,
    pub etag: String,
}

/// Include every assignment and its current metadata, even when it is hidden.
pub(super) fn assignment_view(
    organization: &str,
    member: &str,
    roles: &[RoleRecord],
    policy: &RolePolicy,
) -> AssignmentView {
    let mut ordered: Vec<_> = roles.iter().collect();
    ordered.sort_by(|a, b| a.id.cmp(&b.id));
    let mut body = MemberRoles {
        member_id: member.into(),
        role_ids: Vec::new(),
        has_protected_roles: false,
        protected_roles: Vec::new(),
    };
    for role in &ordered {
        match role_view(role, policy, organization) {
            Some(view) if view.grantable && view.removable => body.role_ids.push(role.id.clone()),
            Some(view) => {
                body.has_protected_roles = true;
                body.protected_roles.push(view);
            }
            None => body.has_protected_roles = true,
        }
    }
    let version = serde_json::to_vec(&(organization, member, ordered, &body))
        .expect("role metadata is serializable");
    let etag = format!("\"{}\"", hex::encode(Sha256::digest(version)));
    AssignmentView { body, etag }
}
