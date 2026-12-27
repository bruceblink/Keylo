//! Serialize department changes with other organization writes and save receipts.

use super::{
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessBinding, BusinessEvent, BusinessScope, StepUpDecision},
    department_input::{DepartmentInput, DepartmentStatus},
    department_store::{self as store, ParentCheck},
    operations::{self, Claim, OperationContext, StoredResponse},
    step_up::StepUpBinding,
};
use anyhow::Result;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

pub(super) const READ: &str = "organization.departments.read";
pub(super) const WRITE: &str = "organization.departments.write";

pub(super) enum Change {
    Create(DepartmentInput),
    Replace {
        id: String,
        input: DepartmentInput,
        version: String,
    },
    Status {
        id: String,
        status: DepartmentStatus,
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
            Change::Create(input) => ("department.create", &input.code, ""),
            Change::Replace { id, version, .. } => ("department.replace", id, version),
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
            .expect("department fields serialize");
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
            status,
            code,
            message,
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
    let department = store::get(&mut access.tx, input.org, &target)
        .await?
        .expect("department exists");
    let etag = department.etag(input.org);
    let response = StoredResponse {
        status,
        body: serde_json::to_value(department)?,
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
            target_type: "department",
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

fn invalid(target: &str) -> Plan {
    Plan::Failure {
        target: target.into(),
        status: 409,
        code: "invalid_transition",
        message: "部门层级或状态不允许此操作。",
    }
}

async fn prepare(
    access: &mut business_write::BusinessAccess<'_>,
    input: &Input<'_>,
) -> Result<Plan> {
    let (id, version) = match input.change {
        Change::Create(_) => (Uuid::new_v4().to_string(), None),
        Change::Replace { id, version, .. } | Change::Status { id, version, .. } => {
            (id.clone(), Some(version))
        }
    };
    if let Some(version) = version {
        let Some(current) = store::get(&mut access.tx, input.org, &id).await? else {
            return Ok(Plan::Missing);
        };
        if current.etag(input.org) != *version {
            return Ok(Plan::Failure {
                target: id,
                status: 412,
                code: "version_conflict",
                message: "部门信息已变化，请重新核对。",
            });
        }
        if matches!(input.change, Change::Replace { .. }) && current.status == "disabled" {
            return Ok(invalid(&id));
        }
        if let Change::Status {
            status: DepartmentStatus::Disabled,
            ..
        } = input.change
        {
            if current.status == "active"
                && store::active_children(&mut access.tx, input.org, &id).await?
            {
                return Ok(invalid(&id));
            }
        }
        if let Change::Status {
            status: DepartmentStatus::Active,
            ..
        } = input.change
        {
            if current.status == "active" {
                return Ok(Plan::Status { id, changed: false });
            }
            match store::valid_parent(
                &mut access.tx,
                input.org,
                Some(&id),
                current.parent_id.as_deref(),
            )
            .await?
            {
                ParentCheck::Valid => {}
                _ => return Ok(invalid(&id)),
            }
        }
        if let Change::Status { status, .. } = input.change {
            return Ok(Plan::Status {
                id,
                changed: (current.status == "active") != status.active(),
            });
        }
    }
    match input.change {
        Change::Create(body) | Change::Replace { input: body, .. } => {
            let existing = version.map(|_| id.as_str());
            if store::code_taken(&mut access.tx, input.org, &body.code, existing).await? {
                return Ok(Plan::Failure {
                    target: id,
                    status: 409,
                    code: "conflict",
                    message: "本组织已存在相同的部门编码。",
                });
            }
            match store::valid_parent(
                &mut access.tx,
                input.org,
                existing,
                body.parent_id.as_deref(),
            )
            .await?
            {
                ParentCheck::Missing => return Ok(Plan::Missing),
                ParentCheck::Invalid => return Ok(invalid(&id)),
                ParentCheck::Valid => {}
            }
            if existing.is_some() {
                Ok(Plan::Replace(id))
            } else {
                Ok(Plan::Create(id))
            }
        }
        Change::Status { .. } => unreachable!("status was checked with its version"),
    }
}

async fn execute(
    access: &mut business_write::BusinessAccess<'_>,
    input: &Input<'_>,
    plan: Plan,
) -> Result<(String, u16)> {
    match (plan, input.change) {
        (Plan::Create(id), Change::Create(body)) => {
            store::create(&mut access.tx, input.org, &id, body).await?;
            Ok((id, 201))
        }
        (Plan::Replace(id), Change::Replace { input: body, .. }) => {
            store::replace(&mut access.tx, input.org, &id, body).await?;
            Ok((id, 200))
        }
        (Plan::Status { id, changed }, Change::Status { status, .. }) => {
            if changed {
                store::status(&mut access.tx, input.org, &id, status.active()).await?;
            }
            Ok((id, 200))
        }
        _ => unreachable!("validated department plan"),
    }
}
