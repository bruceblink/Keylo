//! Create platform CA records with bound TOTP, receipts and two audits.

use super::{
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessBinding, BusinessEvent, StepUpDecision},
    operations::{OperationContext, StoredResponse},
    platform_ca_create_input::CreateResource,
    platform_profile_store, platform_trust_domain_store, sensitive_write, sessions,
    step_up::PlatformStepUpBinding,
};
use anyhow::Result;
use sqlx::PgPool;
use uuid::Uuid;

pub(super) struct CreateInput<'a> {
    pub resource: &'a CreateResource,
    pub operation: &'a str,
    pub request_id: &'a str,
    pub proof: Option<&'a str>,
}

impl CreateInput<'_> {
    pub fn binding(&self) -> BusinessBinding {
        BusinessBinding::Platform(PlatformStepUpBinding {
            operation: self.resource.action().into(),
            target: self.resource.target().into(),
            content_digest: self.resource.fingerprint(),
            version: String::new(),
            idempotency_key: self.operation.into(),
        })
    }
}

/// Recheck permissions and enrollment before replaying or creating a receipt.
pub(super) async fn create(
    pool: &PgPool,
    token: &str,
    input: &CreateInput<'_>,
    binding: &BusinessBinding,
) -> Result<Decision> {
    let mut access =
        match sensitive_write::authorize(pool, token, input.resource.permission()).await? {
            Ok(access) => access,
            Err(decision) => return Ok(decision),
        };
    if matches!(input.resource, CreateResource::Profile(_)) {
        let permissions =
            sessions::platform_permissions(&mut access.tx, &access.session.user_id).await?;
        if !permissions
            .iter()
            .any(|p| p == "platform.private_ca.trust_domains.read")
        {
            return Ok(Decision::Forbidden);
        }
    }
    let actor = access.session.user_id.clone();
    let digest = input.resource.fingerprint();
    let ctx = OperationContext {
        operation_id: input.operation,
        organization_id: None,
        actor_id: &actor,
        permission: input.resource.permission(),
        fingerprint: &digest,
    };
    let decision = decide(&mut access, token, input, binding, &ctx).await?;
    sensitive_write::close(access, decision).await
}

async fn decide(
    access: &mut business_write::BusinessAccess<'_>,
    token: &str,
    input: &CreateInput<'_>,
    binding: &BusinessBinding,
    ctx: &OperationContext<'_>,
) -> Result<Decision> {
    if let Some(decision) = sensitive_write::claim(access, ctx).await? {
        return Ok(decision);
    }
    let id = Uuid::new_v4().to_string();
    if let Some(decision) = preflight(access, input, ctx, &id).await? {
        return Ok(decision);
    }
    match business_write::check_step_up(access, token, binding, input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok(Decision::StepUp),
        StepUpDecision::Forbidden => return Ok(Decision::Forbidden),
        StepUpDecision::Unavailable => return Ok(Decision::Unavailable),
    }
    let response = match input.resource {
        CreateResource::Domain(domain) => {
            let inserted = sqlx::query(
                "INSERT INTO trust_domains (id, name) VALUES ($1, $2) ON CONFLICT DO NOTHING",
            )
            .bind(&id)
            .bind(&domain.name)
            .execute(&mut *access.tx)
            .await?
            .rows_affected();
            if inserted == 0 {
                return conflict(
                    access,
                    ctx,
                    input,
                    &id,
                    "trust_domain_name_conflict",
                    "平台已存在同名信任域。",
                )
                .await;
            }
            let value = platform_trust_domain_store::get(&mut access.tx, &id, false)
                .await?
                .ok_or_else(|| anyhow::anyhow!("created trust domain unavailable"))?;
            StoredResponse {
                status: 201,
                etag: Some(value.etag()),
                body: serde_json::to_value(value.entry)?,
            }
        }
        CreateResource::Profile(profile) => {
            let inserted = sqlx::query(
                "INSERT INTO certificate_profiles (id, trust_domain_id, name, version, profile_type)
                 VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
            ).bind(&id).bind(&profile.trust_domain_id).bind(&profile.name)
                .bind(profile.version_number()).bind(&profile.profile_type)
                .execute(&mut *access.tx).await?.rows_affected();
            if inserted == 0 {
                return conflict(
                    access,
                    ctx,
                    input,
                    &id,
                    "certificate_profile_version_conflict",
                    "该信任域已存在同名同版本策略。",
                )
                .await;
            }
            let value = platform_profile_store::get(&mut access.tx, &id, false)
                .await?
                .ok_or_else(|| anyhow::anyhow!("created certificate profile unavailable"))?;
            StoredResponse {
                status: 201,
                etag: Some(value.etag()),
                body: serde_json::to_value(value)?,
            }
        }
    };
    let (target_type, system_event) = match input.resource {
        CreateResource::Domain(_) => ("trust_domain", "private_ca.trust_domain.created"),
        CreateResource::Profile(_) => (
            "certificate_profile",
            "private_ca.certificate_profile.created",
        ),
    };
    let event = BusinessEvent {
        action: input.resource.action(),
        target_type,
        target_id: &id,
        request_id: input.request_id,
    };
    business_write::finish_with_system_audit(&mut access.tx, ctx, &event, &response, system_event)
        .await?;
    Ok(Decision::Response(response))
}

/// Check visible conflicts before requesting a proof. The parent lock is held until commit.
async fn preflight(
    access: &mut business_write::BusinessAccess<'_>,
    input: &CreateInput<'_>,
    ctx: &OperationContext<'_>,
    id: &str,
) -> Result<Option<Decision>> {
    match input.resource {
        CreateResource::Domain(domain) => {
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM trust_domains WHERE organization_id IS NULL
                 AND tenant_id IS NULL AND name = $1)",
            )
            .bind(&domain.name)
            .fetch_one(&mut *access.tx)
            .await?;
            if exists {
                return Ok(Some(
                    conflict(
                        access,
                        ctx,
                        input,
                        id,
                        "trust_domain_name_conflict",
                        "平台已存在同名信任域。",
                    )
                    .await?,
                ));
            }
        }
        CreateResource::Profile(profile) => {
            let Some(domain) =
                platform_trust_domain_store::get(&mut access.tx, &profile.trust_domain_id, true)
                    .await?
            else {
                return Ok(Some(Decision::NotFound));
            };
            if domain.entry.status != "active" {
                return Ok(Some(
                    conflict(
                        access,
                        ctx,
                        input,
                        id,
                        "trust_domain_inactive",
                        "仅启用中的信任域可以创建策略。",
                    )
                    .await?,
                ));
            }
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM certificate_profiles WHERE organization_id IS NULL
                 AND tenant_id IS NULL AND trust_domain_id = $1 AND name = $2 AND version = $3)",
            )
            .bind(&profile.trust_domain_id)
            .bind(&profile.name)
            .bind(profile.version_number())
            .fetch_one(&mut *access.tx)
            .await?;
            if exists {
                return Ok(Some(
                    conflict(
                        access,
                        ctx,
                        input,
                        id,
                        "certificate_profile_version_conflict",
                        "该信任域已存在同名同版本策略。",
                    )
                    .await?,
                ));
            }
        }
    }
    Ok(None)
}

async fn conflict(
    access: &mut business_write::BusinessAccess<'_>,
    ctx: &OperationContext<'_>,
    input: &CreateInput<'_>,
    id: &str,
    code: &str,
    message: &str,
) -> Result<Decision> {
    let target_type = match input.resource {
        CreateResource::Domain(_) => "trust_domain",
        CreateResource::Profile(_) => "certificate_profile",
    };
    let event = BusinessEvent {
        action: input.resource.action(),
        target_type,
        target_id: id,
        request_id: input.request_id,
    };
    sensitive_write::failure(access, ctx, &event, 409, code, message).await
}
