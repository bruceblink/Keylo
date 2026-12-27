//! Load the exact role and direct member state shown before editing.

use super::{
    organization_policy::{role_view, RolePolicy, RoleRecord, RoleView},
    organization_role_create_input::catalog,
    organization_store::organization_role_records,
};
use anyhow::Result;
use futures_util::TryStreamExt;
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Transaction};

pub(super) const PERMISSION: &str = "organization.roles.write";

pub(super) fn can_edit(policy: &RolePolicy) -> bool {
    [
        PERMISSION,
        "organization.roles.read",
        "organization.members.read",
        "organization.members.roles.read",
        "organization.members.roles.write",
    ]
    .iter()
    .all(|permission| policy.allows(permission))
}

#[derive(Clone, Serialize, sqlx::FromRow)]
pub(super) struct EditMember {
    pub id: String,
    pub status: String,
    pub principal_active: bool,
    pub account_active: bool,
}

#[derive(Serialize)]
pub(super) struct EditContext {
    pub role: RoleView,
    pub delegable_permissions: Vec<&'static str>,
    pub direct_member_count: usize,
}

pub(super) struct EditSnapshot {
    pub record: RoleRecord,
    pub body: EditContext,
    pub etag: String,
}

pub(super) enum EditAccess {
    Missing,
    Forbidden,
    Ready(Box<EditSnapshot>),
}

/// Hash each member in database order without retaining the entire member list.
struct EditDigest {
    hash: Sha256,
    count: usize,
}

impl EditDigest {
    fn new(org: &str, role: &RoleRecord, catalog: &[&str]) -> Self {
        let data = serde_json::to_vec(&(org, role, catalog)).expect("role state is serializable");
        let mut hash = Sha256::new();
        hash.update((data.len() as u64).to_be_bytes());
        hash.update(data);
        Self { hash, count: 0 }
    }

    fn member(&mut self, member: &EditMember) {
        let data = serde_json::to_vec(member).expect("member state is serializable");
        self.hash.update((data.len() as u64).to_be_bytes());
        self.hash.update(data);
        self.count += 1;
    }

    fn etag(&self) -> String {
        format!("\"{}\"", hex::encode(self.hash.clone().finalize()))
    }
}

#[cfg(test)]
fn edit_etag(org: &str, role: &RoleRecord, catalog: &[&str], members: &[EditMember]) -> String {
    let mut digest = EditDigest::new(org, role, catalog);
    for member in members {
        digest.member(member);
    }
    digest.etag()
}

/// Read only roles explicitly owned by this organization and currently delegable.
pub(super) async fn load(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    id: &str,
    policy: &RolePolicy,
) -> Result<EditAccess> {
    if !can_edit(policy) {
        return Ok(EditAccess::Forbidden);
    }
    let roles = organization_role_records(tx, org, &[id.into()]).await?;
    let Some(record) = roles.into_iter().next() else {
        return Ok(EditAccess::Missing);
    };
    if record.owner_organization_id.as_deref() != Some(org)
        || record.system
        || record.assignable_to != "user"
    {
        return Ok(EditAccess::Missing);
    }
    let Some(role) = role_view(&record, policy, org) else {
        return Ok(EditAccess::Missing);
    };
    if (!role.grantable || !role.removable) && role.restriction_reason != Some("role_disabled") {
        return Ok(EditAccess::Forbidden);
    }
    Ok(EditAccess::Ready(Box::new(
        snapshot(tx, org, record, role, policy).await?,
    )))
}

/// Build a response after an edit, even if the actor lost a read permission in that edit.
pub(super) async fn after_edit(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    id: &str,
    view_policy: &RolePolicy,
    current_policy: &RolePolicy,
) -> Result<EditSnapshot> {
    let record = organization_role_records(tx, org, &[id.into()])
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("edited role disappeared"))?;
    let role = role_view(&record, view_policy, org)
        .ok_or_else(|| anyhow::anyhow!("edited role is unavailable"))?;
    snapshot(tx, org, record, role, current_policy).await
}

async fn snapshot(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    record: RoleRecord,
    role: RoleView,
    policy: &RolePolicy,
) -> Result<EditSnapshot> {
    let id = &record.id;
    let catalog = catalog(policy);
    let mut digest = EditDigest::new(org, &record, &catalog);
    let mut members = sqlx::query_as::<_, EditMember>(
        "SELECT p.id, m.status, p.active AS principal_active, a.active AS account_active
         FROM organization_role_bindings b
         JOIN organization_memberships m ON m.organization_id = b.organization_id AND m.principal_id = b.principal_id
         JOIN principals p ON p.id = b.principal_id AND p.principal_type = 'user'
         JOIN users a ON a.id = p.ref_id
         WHERE b.organization_id = $1 AND b.role_id = $2 AND b.scope = 'organization'
           AND m.status <> 'removed' ORDER BY p.id COLLATE \"C\"",
    )
    .bind(org)
    .bind(id)
    .fetch(&mut **tx);
    while let Some(member) = members.try_next().await? {
        digest.member(&member);
    }
    drop(members);
    let etag = digest.etag();
    Ok(EditSnapshot {
        record,
        body: EditContext {
            role,
            delegable_permissions: catalog,
            direct_member_count: digest.count,
        },
        etag,
    })
}

#[cfg(test)]
#[path = "organization_role_edit_context_tests.rs"]
mod tests;
