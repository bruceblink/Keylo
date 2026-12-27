//! Replace only the role assignments the current actor may manage.

use super::{
    audit,
    operations::{self, Claim, OperationContext, StoredResponse},
    organization_policy::{assignment_view, role_view, RolePolicy, RoleRecord},
    organization_role_input::fingerprint,
    organization_store::{member_role_records, organization_role_records},
    organization_write::{self, WriteAccess, WriteAccessError},
    sessions,
    step_up::{self, StepUpBinding},
};
use crate::db;
use anyhow::Result;
use serde_json::json;
use sqlx::{PgPool, Postgres, Transaction};
use std::collections::BTreeSet;

const PERMISSION: &str = "organization.members.roles.write";
const ADMIN_ROLE: &str = "keylo-console-org-admin";

pub(super) struct RolePlan {
    pub before: Vec<String>,
    pub after: Vec<String>,
    pub remove: Vec<String>,
    pub add: Vec<String>,
}

/// Requested roles must all be organization roles currently grantable by the actor.
/// Existing assignments outside the actor's management scope are preserved.
pub(super) fn role_plan(
    current: &[RoleRecord],
    requested: &[String],
    records: &[RoleRecord],
    policy: &RolePolicy,
) -> Result<RolePlan, ()> {
    let grantable: BTreeSet<_> = records
        .iter()
        .filter(|role| role_view(role, policy).is_some_and(|view| view.grantable))
        .map(|role| role.id.as_str())
        .collect();
    if requested.iter().any(|id| !grantable.contains(id.as_str())) {
        return Err(());
    }
    let before: BTreeSet<_> = current.iter().map(|role| role.id.clone()).collect();
    let mut after: BTreeSet<_> = requested.iter().cloned().collect();
    for role in current {
        if !role_view(role, policy).is_some_and(|view| view.removable) {
            after.insert(role.id.clone());
        }
    }
    Ok(RolePlan {
        remove: before.difference(&after).cloned().collect(),
        add: after.difference(&before).cloned().collect(),
        before: before.into_iter().collect(),
        after: after.into_iter().collect(),
    })
}

pub(super) fn would_remove_last_admin(plan: &RolePlan, member: &str, admins: &[String]) -> bool {
    plan.remove.iter().any(|id| id == ADMIN_ROLE)
        && admins.iter().any(|id| id == member)
        && !admins.iter().any(|id| id != member)
}

/// Recheck historical response IDs against the actor's current visible roles.
async fn replay_visible(
    access: &mut WriteAccess<'_>,
    organization: &str,
    response: &StoredResponse,
) -> Result<bool> {
    if response.status != 200 {
        return Ok(true);
    }
    let Some(role_ids) = response.body["role_ids"].as_array() else {
        return Ok(false);
    };
    let Some(protected) = response.body["protected_roles"].as_array() else {
        return Ok(false);
    };
    let ids: Option<Vec<String>> = role_ids
        .iter()
        .map(|id| id.as_str().map(str::to_owned))
        .chain(
            protected
                .iter()
                .map(|role| role["id"].as_str().map(str::to_owned)),
        )
        .collect();
    let Some(ids) = ids else {
        return Ok(false);
    };
    let visible: Vec<String> = sqlx::query_scalar(
        "SELECT r.id FROM roles r WHERE r.scope = 'organization' AND r.id = ANY($2)
         AND (r.id IN ('keylo-console-org-admin', 'keylo-console-org-member')
              OR EXISTS (SELECT 1 FROM organization_role_bindings b WHERE b.organization_id = $1 AND b.role_id = r.id))"
    ).bind(organization).bind(&ids).fetch_all(&mut *access.tx).await?;
    let records = organization_role_records(&mut access.tx, &ids).await?;
    Ok(ids.iter().all(|id| visible.contains(id))
        && records.len() == ids.len()
        && records
            .iter()
            .all(|role| role_view(role, &access.policy).is_some()))
}

#[derive(sqlx::FromRow)]
struct AdminCandidate {
    principal_id: String,
    user_id: String,
}

/// Count only active administrators who can enter the current console login flow.
pub(super) async fn effective_admins(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
    actor: &str,
    login: sessions::LoginPolicy,
) -> Result<Vec<String>> {
    let candidates: Vec<AdminCandidate> = sqlx::query_as(
        "SELECT DISTINCT m.principal_id, a.id AS user_id FROM organization_role_bindings b
         JOIN organization_memberships m ON m.organization_id = b.organization_id AND m.principal_id = b.principal_id
         JOIN organizations o ON o.id = m.organization_id JOIN tenants t ON t.id = o.tenant_id
         JOIN principals p ON p.id = m.principal_id JOIN users a ON a.id = p.ref_id
         JOIN roles r ON r.id = b.role_id AND r.scope = b.scope
         WHERE b.organization_id = $1 AND r.id = $2 AND r.scope = 'organization'
           AND r.system AND r.assignable_to = 'user' AND m.status = 'active'
           AND o.status = 'active' AND t.status = 'active' AND p.active AND p.principal_type = 'user'
           AND a.active AND NOT a.password_change_required
           AND a.password_hash ~ '^[$]2[abxy][$](0[4-9]|[12][0-9]|3[01])[$][./A-Za-z0-9]{53}$'
           AND (a.user_class = 'internal_employee' OR (a.user_class = 'external_customer' AND o.kind = 'customer'))
           AND EXISTS (SELECT 1 FROM role_permissions rp JOIN permissions perm ON perm.id = rp.permission_id
                       WHERE rp.role_id = r.id AND perm.name = 'organization.members.roles.write')"
    ).bind(organization).bind(ADMIN_ROLE).fetch_all(&mut **tx).await?;
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let users: Vec<_> = candidates.iter().map(|c| c.user_id.clone()).collect();
    // Factor records have account-level RLS. Limit the global lookup to the
    // verified candidates, then restore tenant scope for all business writes.
    db::set_global_scope(tx).await?;
    let factors = sessions::factor_policies(tx, &users).await?;
    db::set_tenant_context_for_organization(tx, actor, organization).await?;
    let eligible: BTreeSet<_> = factors
        .into_iter()
        .filter(|f| login.allows(f.totp, f.passkey, f.admin))
        .map(|f| f.user_id)
        .collect();
    Ok(candidates
        .into_iter()
        .filter(|c| eligible.contains(&c.user_id))
        .map(|c| c.principal_id)
        .collect())
}

async fn apply_plan(
    access: &mut WriteAccess<'_>,
    input: &ChangeInput<'_>,
    plan: &RolePlan,
) -> Result<()> {
    if !plan.remove.is_empty() {
        sqlx::query("DELETE FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id = ANY($3)")
            .bind(input.organization).bind(input.member).bind(&plan.remove).execute(&mut *access.tx).await?;
    }
    for role in &plan.add {
        sqlx::query("INSERT INTO organization_role_bindings (organization_id, principal_id, role_id, assigned_by) VALUES ($1, $2, $3, $4)")
            .bind(input.organization).bind(input.member).bind(role).bind(&access.session.principal_id)
            .execute(&mut *access.tx).await?;
    }
    Ok(())
}

pub(super) struct ChangeInput<'a> {
    pub organization: &'a str,
    pub member: &'a str,
    pub version: &'a str,
    pub roles: &'a [String],
    pub operation: &'a str,
    pub request_id: &'a str,
    pub proof: Option<&'a str>,
}

impl ChangeInput<'_> {
    pub fn binding(&self) -> StepUpBinding {
        StepUpBinding {
            organization_id: self.organization.into(),
            operation: "member.roles.replace".into(),
            target: self.member.into(),
            content_digest: fingerprint(self.organization, self.member, self.version, self.roles),
            version: self.version.into(),
            idempotency_key: self.operation.into(),
        }
    }
}

pub(super) enum Decision {
    Response(StoredResponse),
    Unauthenticated,
    NotFound,
    Forbidden,
    Conflict,
    Processing,
    Expired,
    StepUp,
    Unavailable,
}

/// All business data, audit and the receipt commit together. Other outcomes roll back.
pub(super) async fn replace(
    pool: &PgPool,
    token: &str,
    input: &ChangeInput<'_>,
    login: sessions::LoginPolicy,
) -> Result<Decision> {
    let mut access =
        match organization_write::authorize(pool, token, input.organization, PERMISSION).await? {
            Ok(access) => access,
            Err(WriteAccessError::Unauthenticated) => return Ok(Decision::Unauthenticated),
            Err(WriteAccessError::NotFound) => return Ok(Decision::NotFound),
            Err(WriteAccessError::Forbidden) => return Ok(Decision::Forbidden),
        };
    let decision = decide(&mut access, token, input, login).await?;
    if matches!(decision, Decision::Response(_)) {
        access.tx.commit().await?;
    } else {
        // In particular, release every lock before issuing a step-up request.
        access.tx.rollback().await?;
    }
    Ok(decision)
}

async fn decide(
    access: &mut WriteAccess<'_>,
    token: &str,
    input: &ChangeInput<'_>,
    login: sessions::LoginPolicy,
) -> Result<Decision> {
    // A response contains role details. Require current read access even for a replay.
    if !access.policy.allows("organization.roles.read")
        || !access.policy.allows("organization.members.roles.read")
    {
        return Ok(Decision::Forbidden);
    }
    let Some(current) =
        member_role_records(&mut access.tx, input.organization, input.member).await?
    else {
        return Ok(Decision::NotFound);
    };
    let digest = fingerprint(input.organization, input.member, input.version, input.roles);
    let actor_id = access.session.user_id.clone();
    let ctx = OperationContext {
        operation_id: input.operation,
        organization_id: Some(input.organization),
        actor_id: &actor_id,
        permission: PERMISSION,
        fingerprint: &digest,
    };
    let claim = operations::claim(&mut access.tx, &ctx).await?;
    match claim {
        Claim::Conflict => return Ok(Decision::Conflict),
        Claim::Processing => return Ok(Decision::Processing),
        Claim::Expired => return Ok(Decision::Expired),
        Claim::New | Claim::Replay(_) => {}
    }
    let records = organization_role_records(&mut access.tx, input.roles).await?;
    let Ok(plan) = role_plan(&current, input.roles, &records, &access.policy) else {
        return Ok(Decision::Forbidden);
    };
    if let Claim::Replay(response) = claim {
        if !replay_visible(access, input.organization, &response).await? {
            return Ok(Decision::Forbidden);
        }
        return Ok(Decision::Response(response));
    }
    let view = assignment_view(input.organization, input.member, &current, &access.policy);
    if view.etag != input.version {
        return failure(
            &mut access.tx,
            &ctx,
            input.member,
            412,
            "version_conflict",
            "成员角色已变化，请刷新。",
            input.request_id,
        )
        .await;
    }
    if plan.remove.iter().any(|id| id == ADMIN_ROLE) {
        let admins = effective_admins(
            &mut access.tx,
            input.organization,
            &access.session.principal_id,
            login,
        )
        .await?;
        if would_remove_last_admin(&plan, input.member, &admins) {
            return failure(
                &mut access.tx,
                &ctx,
                input.member,
                409,
                "last_admin",
                "必须保留至少一名组织管理员。",
                input.request_id,
            )
            .await;
        }
    }
    // Known conflicts do not change roles and need no additional verification.
    if access.unsupported_factor {
        return Ok(Decision::Unavailable);
    }
    if access.totp_enabled && input.proof.is_none() {
        return Ok(Decision::StepUp);
    }
    if let Some(proof) = input.proof {
        if !access.totp_enabled
            || !step_up::consume_in_transaction(&mut access.tx, token, &input.binding(), proof)
                .await?
        {
            return Ok(Decision::Forbidden);
        }
    }
    apply_plan(access, input, &plan).await?;
    let updated = member_role_records(&mut access.tx, input.organization, input.member)
        .await?
        .ok_or_else(|| anyhow::anyhow!("member disappeared during role change"))?;
    let response = response_after_change(access, input, &updated).await?;
    let event_id = audit::record_role_change(
        &mut access.tx,
        &ctx,
        input.member,
        input.request_id,
        &plan.before,
        &plan.after,
    )
    .await?;
    operations::complete(&mut access.tx, &ctx, input.member, &event_id, &response).await?;
    Ok(Decision::Response(response))
}

/// Recompute visibility after a self-change removes the actor's permissions.
async fn response_after_change(
    access: &mut WriteAccess<'_>,
    input: &ChangeInput<'_>,
    updated: &[RoleRecord],
) -> Result<StoredResponse> {
    let permissions = sessions::organization_permissions(
        &mut access.tx,
        &access.session.principal_id,
        input.organization,
    )
    .await?;
    let policy = RolePolicy::new(
        if permissions
            .iter()
            .any(|p| p == "organization.members.roles.read")
        {
            permissions.into_iter().collect()
        } else {
            Default::default()
        },
    );
    let view = assignment_view(input.organization, input.member, updated, &policy);
    Ok(StoredResponse {
        status: 200,
        body: serde_json::to_value(view.body)?,
        etag: Some(view.etag),
    })
}

async fn failure(
    tx: &mut Transaction<'_, Postgres>,
    ctx: &OperationContext<'_>,
    member: &str,
    status: u16,
    code: &str,
    message: &str,
    request_id: &str,
) -> Result<Decision> {
    let response = StoredResponse {
        status,
        body: json!({"code": code, "message": message, "request_id": request_id}),
        etag: None,
    };
    let event_id = audit::record_role_failure(tx, ctx, member, request_id).await?;
    operations::fail(tx, ctx, &event_id, &response).await?;
    Ok(Decision::Response(response))
}
