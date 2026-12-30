//! Serialize application changes and save their audit events and receipts.

use super::{
    application_input::{ApplicationInput, ApplicationStatus},
    application_query::READ,
    application_store as store,
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessBinding, BusinessEvent, BusinessScope, StepUpDecision},
    operations::{self, Claim, OperationContext, StoredResponse},
    step_up::StepUpBinding,
};
use anyhow::Result;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

pub(super) const WRITE: &str = "organization.applications.write";

pub(super) enum Change {
    Create(ApplicationInput),
    Replace {
        id: String,
        input: ApplicationInput,
        version: String,
    },
    Status {
        id: String,
        status: ApplicationStatus,
        version: String,
    },
}

pub(super) struct Input<'a> {
    pub org: &'a str,
    pub change: &'a Change,
    pub operation: &'a str,
    pub request_id: &'a str,
    pub proof: Option<&'a str>,
}

impl Input<'_> {
    fn parts(&self) -> (&'static str, &str, &str) {
        match self.change {
            Change::Create(input) => (
                "application.create",
                input.slug.as_deref().expect("create slug"),
                "",
            ),
            Change::Replace { id, version, .. } => ("application.replace", id, version),
            Change::Status {
                id,
                status,
                version,
            } => (status.action(), id, version),
        }
    }

    fn fingerprint(&self) -> String {
        let (action, target, version) = self.parts();
        let body = match self.change {
            Change::Create(input) | Change::Replace { input, .. } => json!(input),
            Change::Status { status, .. } => json!(status),
        };
        let bytes = serde_json::to_vec(&(action, self.org, target, version, body))
            .expect("application fields serialize");
        hex::encode(Sha256::digest(bytes))
    }

    pub fn binding(&self) -> BusinessBinding {
        let (action, target, version) = self.parts();
        BusinessBinding::Organization(StepUpBinding {
            organization_id: self.org.into(),
            operation: action.into(),
            target: target.into(),
            content_digest: self.fingerprint(),
            version: version.into(),
            idempotency_key: self.operation.into(),
        })
    }
}

pub(super) async fn apply(pool: &PgPool, token: &str, input: &Input<'_>) -> Result<Decision> {
    let mut access =
        match business_write::authorize(pool, token, BusinessScope::Organization(input.org), WRITE)
            .await?
        {
            Ok(access) => access,
            Err(business_write::BusinessAccessError::Unauthenticated) => {
                return Ok(Decision::Unauthenticated)
            }
            Err(business_write::BusinessAccessError::NotFound) => return Ok(Decision::NotFound),
            Err(business_write::BusinessAccessError::Forbidden) => return Ok(Decision::Forbidden),
        };
    if !access
        .organization_policy
        .as_ref()
        .expect("organization access")
        .allows(READ)
    {
        return Ok(Decision::Forbidden);
    }
    let decision = decide(&mut access, token, input).await?;
    if matches!(decision, Decision::Response(_)) {
        access.tx.commit().await?;
    } else {
        access.tx.rollback().await?;
    }
    Ok(decision)
}

async fn decide(
    access: &mut business_write::BusinessAccess<'_>,
    token: &str,
    input: &Input<'_>,
) -> Result<Decision> {
    let fingerprint = input.fingerprint();
    let actor = access.session.user_id.clone();
    let ctx = OperationContext {
        operation_id: input.operation,
        organization_id: Some(input.org),
        actor_id: &actor,
        permission: WRITE,
        fingerprint: &fingerprint,
    };
    match operations::claim(&mut access.tx, &ctx).await? {
        Claim::Replay(response) => return Ok(Decision::Response(response)),
        Claim::Conflict => return Ok(Decision::Conflict),
        Claim::Processing => return Ok(Decision::Processing),
        Claim::Expired => return Ok(Decision::Expired),
        Claim::New => {}
    }
    let plan = prepare(access, input).await?;
    match plan {
        Plan::Missing => return Ok(Decision::NotFound),
        Plan::Failure {
            target,
            code,
            message,
            status,
        } => {
            let response = StoredResponse {
                status,
                body: json!({"code":code,"message":message,"request_id":input.request_id}),
                etag: None,
            };
            finish(access, &ctx, input, &target, &response).await?;
            return Ok(Decision::Response(response));
        }
        _ => {}
    }
    match business_write::check_step_up(access, token, &input.binding(), input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok(Decision::StepUp),
        StepUpDecision::Forbidden => return Ok(Decision::Forbidden),
        StepUpDecision::Unavailable => return Ok(Decision::Unavailable),
    }
    let (target, status) = execute(access, input, plan).await?;
    if status == 409 {
        let response = StoredResponse {
            status,
            body: json!({"code":"conflict","message":"本组织已存在相同的应用标识。","request_id":input.request_id}),
            etag: None,
        };
        finish(access, &ctx, input, &target, &response).await?;
        return Ok(Decision::Response(response));
    }
    let application = store::get(&mut access.tx, input.org, &target)
        .await?
        .expect("application exists");
    let etag = application.etag(input.org);
    let response = StoredResponse {
        status,
        body: serde_json::to_value(application)?,
        etag: Some(etag),
    };
    finish(access, &ctx, input, &target, &response).await?;
    Ok(Decision::Response(response))
}

async fn finish(
    access: &mut business_write::BusinessAccess<'_>,
    ctx: &OperationContext<'_>,
    input: &Input<'_>,
    target: &str,
    response: &StoredResponse,
) -> Result<()> {
    business_write::finish(
        &mut access.tx,
        ctx,
        &BusinessEvent {
            action: input.parts().0,
            target_type: "application",
            target_id: target,
            request_id: input.request_id,
        },
        response,
    )
    .await
}

enum Plan {
    Missing,
    Failure {
        target: String,
        status: u16,
        code: &'static str,
        message: &'static str,
    },
    Create(String),
    Replace(String),
    Status {
        id: String,
        changed: bool,
    },
}

async fn prepare(
    access: &mut business_write::BusinessAccess<'_>,
    input: &Input<'_>,
) -> Result<Plan> {
    let (id, version) = match input.change {
        Change::Create(body) => {
            let id = Uuid::new_v4().to_string();
            let slug = body.slug.as_deref().expect("create slug");
            return Ok(
                if store::slug_taken(&mut access.tx, input.org, slug).await? {
                    Plan::Failure {
                        target: id,
                        status: 409,
                        code: "conflict",
                        message: "本组织已存在相同的应用标识。",
                    }
                } else {
                    Plan::Create(id)
                },
            );
        }
        Change::Replace { id, version, .. } | Change::Status { id, version, .. } => (id, version),
    };
    let Some(current) = store::lock(&mut access.tx, input.org, id).await? else {
        return Ok(Plan::Missing);
    };
    if current.etag(input.org) != *version {
        return Ok(Plan::Failure {
            target: id.clone(),
            status: 412,
            code: "version_conflict",
            message: "应用信息已变化，请重新核对。",
        });
    }
    if current.status == "archived" {
        return Ok(Plan::Failure {
            target: id.clone(),
            status: 409,
            code: "invalid_transition",
            message: "已归档的应用不能修改。",
        });
    }
    Ok(match input.change {
        Change::Replace { .. } => Plan::Replace(id.clone()),
        Change::Status { status, .. } => Plan::Status {
            id: id.clone(),
            changed: current.status != status.as_str(),
        },
        Change::Create(_) => unreachable!("creation was handled"),
    })
}

async fn execute(
    access: &mut business_write::BusinessAccess<'_>,
    input: &Input<'_>,
    plan: Plan,
) -> Result<(String, u16)> {
    match (plan, input.change) {
        (Plan::Create(id), Change::Create(body)) => {
            let inserted = store::create(
                &mut access.tx,
                input.org,
                &id,
                &access.session.principal_id,
                body,
            )
            .await?;
            Ok((id, if inserted { 201 } else { 409 }))
        }
        (Plan::Replace(id), Change::Replace { input: body, .. }) => {
            store::replace(&mut access.tx, input.org, &id, body).await?;
            Ok((id, 200))
        }
        (Plan::Status { id, changed }, Change::Status { status, .. }) => {
            if changed {
                store::status(&mut access.tx, input.org, &id, status.as_str()).await?;
            }
            Ok((id, 200))
        }
        _ => unreachable!("validated application plan"),
    }
}
