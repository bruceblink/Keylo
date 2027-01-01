//! Create and maintain platform OIDC sources with transactional proof and receipts.

use super::{
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessAccess, BusinessBinding, BusinessEvent, StepUpDecision},
    operations::{OperationContext, StoredResponse},
    platform_identity_source_input::{CreateSource, EditSource},
    platform_identity_source_store as store, sensitive_write,
    step_up::PlatformStepUpBinding,
};
use crate::{
    oidc_upstream_credentials::{FORMAT, FORMAT_FIELD},
    provider_credentials::{ProviderCredentialDomain::OidcUpstream, ProviderKeyring},
};
use anyhow::Result;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

pub(super) const WRITE: &str = "platform.identity_sources.write";

pub(super) enum SourceChange<'a> {
    Create(&'a CreateSource),
    Edit {
        id: &'a str,
        version: &'a str,
        input: &'a EditSource,
    },
}

impl SourceChange<'_> {
    fn action(&self) -> &'static str {
        match self {
            Self::Create(_) => "identity_source.create",
            Self::Edit { .. } => "identity_source.replace",
        }
    }

    /// Authenticate the full request with a dedicated keyring domain.
    fn digest(&self, keyring: &ProviderKeyring) -> String {
        let content = match self {
            Self::Create(input) => serde_json::to_vec(&(self.action(), input)),
            Self::Edit { id, version, input } => {
                serde_json::to_vec(&(self.action(), id, version, input))
            }
        }
        .expect("source operation serializes");
        keyring.oidc_operation_digest(&content)
    }

    pub fn binding(&self, keyring: &ProviderKeyring, operation: &str) -> BusinessBinding {
        let (target, version) = match self {
            Self::Create(_) => ("identity_source", ""),
            Self::Edit { id, version, .. } => (*id, *version),
        };
        BusinessBinding::Platform(PlatformStepUpBinding {
            operation: self.action().into(),
            target: target.into(),
            content_digest: self.digest(keyring),
            version: version.into(),
            idempotency_key: operation.into(),
        })
    }
}

pub(super) struct WriteInput<'a> {
    pub change: SourceChange<'a>,
    pub operation: &'a str,
    pub request_id: &'a str,
    pub proof: Option<&'a str>,
    pub keyring: &'a ProviderKeyring,
}

/// Reauthorize every request, including a replay, before claiming its receipt.
pub(super) async fn write(
    pool: &PgPool,
    token: &str,
    input: &WriteInput<'_>,
    binding: &BusinessBinding,
) -> Result<Decision> {
    let mut access = match sensitive_write::authorize(pool, token, WRITE).await? {
        Ok(access) => access,
        Err(decision) => return Ok(decision),
    };
    let actor = access.session.user_id.clone();
    let digest = input.change.digest(input.keyring);
    let ctx = OperationContext {
        operation_id: input.operation,
        organization_id: None,
        actor_id: &actor,
        permission: WRITE,
        fingerprint: &digest,
    };
    let decision = decide(&mut access, token, input, binding, &ctx).await?;
    sensitive_write::close(access, decision).await
}

async fn decide(
    access: &mut BusinessAccess<'_>,
    token: &str,
    input: &WriteInput<'_>,
    binding: &BusinessBinding,
    ctx: &OperationContext<'_>,
) -> Result<Decision> {
    if let Some(decision) = sensitive_write::claim(access, ctx).await? {
        return Ok(decision);
    }
    let id = match &input.change {
        SourceChange::Create(source) => {
            let id = Uuid::new_v4().to_string();
            if store::name_exists(&mut access.tx, &source.name).await? {
                return duplicate(access, ctx, input, &id).await;
            }
            id
        }
        SourceChange::Edit {
            id,
            version,
            input: edit,
        } => {
            let Some(current) = store::get(&mut access.tx, id, true).await? else {
                return Ok(Decision::NotFound);
            };
            if current.etag() != *version {
                return failure(
                    access,
                    ctx,
                    input,
                    id,
                    412,
                    "version_conflict",
                    "身份源已变化，请刷新。",
                )
                .await;
            }
            if edit.client_secret.is_some() && current.entry.source_type != "oidc_upstream" {
                return failure(
                    access,
                    ctx,
                    input,
                    id,
                    409,
                    "invalid_transition",
                    "此身份源不支持 OIDC 凭据轮换。",
                )
                .await;
            }
            (*id).to_owned()
        }
    };
    match business_write::check_step_up(access, token, binding, input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok(Decision::StepUp),
        StepUpDecision::Forbidden => return Ok(Decision::Forbidden),
        StepUpDecision::Unavailable => return Ok(Decision::Unavailable),
    }
    let (result, invalidation) = match &input.change {
        SourceChange::Create(source) => {
            let encrypted = input
                .keyring
                .encrypt(OidcUpstream, &id, &source.client_secret)?;
            let config = json!({"issuer": source.issuer, "client_id": source.client_id,
                "client_secret": encrypted, "redirect_uri": source.redirect_uri,
                (FORMAT_FIELD): FORMAT});
            if !store::create(
                &mut access.tx,
                &id,
                &source.name,
                &source.display_name,
                &config,
            )
            .await?
            {
                return duplicate(access, ctx, input, &id).await;
            }
            (201, None)
        }
        SourceChange::Edit { input: edit, .. } => {
            let encrypted = edit
                .client_secret
                .as_deref()
                .map(|secret| input.keyring.encrypt(OidcUpstream, &id, secret))
                .transpose()?;
            let invalidation = store::edit(
                &mut access.tx,
                &id,
                &edit.display_name,
                encrypted.as_deref(),
            )
            .await?;
            (200, invalidation)
        }
    };
    let updated = store::get(&mut access.tx, &id, false)
        .await?
        .ok_or_else(|| anyhow::anyhow!("source disappeared"))?;
    let response = StoredResponse {
        status: result,
        etag: Some(updated.etag()),
        body: updated.public_body(),
    };
    let event = event(input, &id);
    if let Some(counts) = invalidation {
        business_write::finish_with_system_audit_detail(
            &mut access.tx,
            ctx,
            &event,
            &response,
            "identity_source.credential_rotated",
            &counts.detail(&id),
        )
        .await?;
    } else {
        business_write::finish(&mut access.tx, ctx, &event, &response).await?;
    }
    Ok(Decision::Response(response))
}

fn event<'a>(input: &'a WriteInput<'_>, id: &'a str) -> BusinessEvent<'a> {
    BusinessEvent {
        action: input.change.action(),
        target_type: "identity_source",
        target_id: id,
        request_id: input.request_id,
    }
}

async fn failure(
    access: &mut BusinessAccess<'_>,
    ctx: &OperationContext<'_>,
    input: &WriteInput<'_>,
    id: &str,
    status: u16,
    code: &str,
    message: &str,
) -> Result<Decision> {
    sensitive_write::failure(access, ctx, &event(input, id), status, code, message).await
}

async fn duplicate(
    access: &mut BusinessAccess<'_>,
    ctx: &OperationContext<'_>,
    input: &WriteInput<'_>,
    id: &str,
) -> Result<Decision> {
    failure(
        access,
        ctx,
        input,
        id,
        409,
        "identity_source_conflict",
        "身份源名称已存在。",
    )
    .await
}
