//! Normalize role definitions before authorization and idempotency checks.

use super::organization_policy::{delegable_permission, RolePolicy, PRODUCT_PERMISSIONS};
use serde::Deserialize;
use sha2::{Digest, Sha256};

pub(super) const RESERVED_NAMES: &[&str] = &[
    "keylo-console-org-admin",
    "keylo-console-org-member",
    "organization_admin",
    "organization_member",
    "organization administrator",
    "standard member",
    "组织管理员",
    "普通成员",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateRole {
    pub name: String,
    pub permissions: Vec<String>,
}

impl CreateRole {
    /// Reject invalid permissions before checking the caller's delegation scope.
    pub fn normalize(mut self) -> Option<Self> {
        if self.name.chars().any(char::is_control) {
            return None;
        }
        self.name = self.name.trim().to_owned();
        if self.name.is_empty()
            || self.name.chars().count() > 80
            || RESERVED_NAMES
                .iter()
                .any(|reserved| self.name.to_lowercase() == *reserved)
        {
            return None;
        }
        self.permissions.sort();
        if self.permissions.is_empty()
            || self.permissions.iter().any(|p| !delegable_permission(p))
            || self.permissions.windows(2).any(|pair| pair[0] == pair[1])
        {
            return None;
        }
        Some(self)
    }

    pub fn fingerprint(&self, organization: &str) -> String {
        let data =
            serde_json::to_vec(&("role.create", organization, &self.name, &self.permissions))
                .expect("role fields serialize");
        hex::encode(Sha256::digest(data))
    }
}

/// Return only permissions the current actor can delegate to a custom role.
pub(super) fn catalog(policy: &RolePolicy) -> Vec<&'static str> {
    let mut permissions: Vec<_> = PRODUCT_PERMISSIONS
        .iter()
        .copied()
        .filter(|permission| delegable_permission(permission) && policy.allows(permission))
        .collect();
    permissions.sort_unstable();
    permissions
}

#[cfg(test)]
#[path = "organization_role_create_input_tests.rs"]
mod tests;
