//! Enqueue and cancel owned export jobs with receipts in the same transaction.

use super::{
    business_request::WriteDecision,
    business_write::{self, BusinessBinding, BusinessEvent, BusinessScope, StepUpDecision},
    dictionary, export_job_store,
    operations::{self, Claim, OperationContext, StoredResponse},
    sessions,
    step_up::StepUpBinding,
};
use anyhow::Result;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

pub(super) enum JobDecision {
    Write(WriteDecision),
    VersionConflict,
    NotCancellable,
}

pub(super) struct CreateJob<'a> {
    pub organization: &'a str,
    pub code: &'a str,
    pub version: &'a str,
    pub operation: &'a str,
    pub request_id: &'a str,
    pub proof: Option<&'a str>,
}

impl CreateJob<'_> {
    fn fingerprint(&self) -> String {
        digest(&("job.create", self.organization, self.code, self.version))
    }

    pub fn binding(&self) -> BusinessBinding {
        BusinessBinding::Organization(StepUpBinding {
            organization_id: self.organization.to_owned(),
            operation: "job.create".into(),
            target: self.code.to_owned(),
            content_digest: self.fingerprint(),
            version: self.version.to_owned(),
            idempotency_key: self.operation.to_owned(),
        })
    }
}

pub(super) struct CancelJob<'a> {
    pub organization: &'a str,
    pub job_id: &'a str,
    pub operation: &'a str,
    pub request_id: &'a str,
}

impl CancelJob<'_> {
    fn fingerprint(&self) -> String {
        digest(&("job.cancel", self.organization, self.job_id))
    }

    pub fn binding(&self) -> BusinessBinding {
        BusinessBinding::Organization(StepUpBinding {
            organization_id: self.organization.to_owned(),
            operation: "job.cancel".into(),
            target: self.job_id.to_owned(),
            content_digest: self.fingerprint(),
            version: String::new(),
            idempotency_key: self.operation.to_owned(),
        })
    }
}

fn digest(value: &impl serde::Serialize) -> String {
    let bytes = serde_json::to_vec(value).expect("job request serializes");
    hex::encode(Sha256::digest(bytes))
}

async fn authorize<'a>(
    pool: &'a PgPool,
    token: &str,
    organization: &str,
) -> Result<std::result::Result<business_write::BusinessAccess<'a>, WriteDecision>> {
    Ok(
        match business_write::authorize(
            pool,
            token,
            BusinessScope::Organization(organization),
            "organization.dictionaries.export",
        )
        .await?
        {
            Ok(access) => Ok(access),
            Err(business_write::BusinessAccessError::Unauthenticated) => {
                Err(WriteDecision::Unauthenticated)
            }
            Err(business_write::BusinessAccessError::NotFound) => Err(WriteDecision::NotFound),
            Err(business_write::BusinessAccessError::Forbidden) => Err(WriteDecision::Forbidden),
        },
    )
}

pub(super) async fn create(
    pool: &PgPool,
    token: &str,
    input: &CreateJob<'_>,
) -> Result<JobDecision> {
    let mut access = match authorize(pool, token, input.organization).await? {
        Ok(access) => access,
        Err(error) => return Ok(JobDecision::Write(error)),
    };
    let permissions = sessions::organization_permissions(
        &mut access.tx,
        &access.session.principal_id,
        input.organization,
    )
    .await?;
    if !permissions
        .iter()
        .any(|p| p == "organization.dictionaries.read")
    {
        return Ok(JobDecision::Write(WriteDecision::Forbidden));
    }
    let actor = access.session.user_id.clone();
    let fingerprint = input.fingerprint();
    let context = OperationContext {
        operation_id: input.operation,
        organization_id: Some(input.organization),
        actor_id: &actor,
        permission: "organization.dictionaries.export",
        fingerprint: &fingerprint,
    };
    let decision = create_in_transaction(&mut access, token, input, &context).await?;
    if matches!(decision, JobDecision::Write(WriteDecision::Response(_))) {
        access.tx.commit().await?;
    } else {
        access.tx.rollback().await?;
    }
    Ok(decision)
}

async fn create_in_transaction(
    access: &mut business_write::BusinessAccess<'_>,
    token: &str,
    input: &CreateJob<'_>,
    context: &OperationContext<'_>,
) -> Result<JobDecision> {
    match operations::claim(&mut access.tx, context).await? {
        Claim::Replay(response) => {
            return Ok(JobDecision::Write(WriteDecision::Response(response)))
        }
        Claim::Conflict => return Ok(JobDecision::Write(WriteDecision::Conflict)),
        Claim::Processing => return Ok(JobDecision::Write(WriteDecision::Processing)),
        Claim::Expired => return Ok(JobDecision::Write(WriteDecision::Expired)),
        Claim::New => {}
    }
    let scope = BusinessScope::Organization(input.organization);
    let Some(source) = dictionary::load(&mut access.tx, scope, input.code).await? else {
        return Ok(JobDecision::Write(WriteDecision::NotFound));
    };
    if dictionary::etag(scope, input.code, source.version) != input.version {
        return Ok(JobDecision::VersionConflict);
    }
    match business_write::check_step_up(access, token, &input.binding(), input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok(JobDecision::Write(WriteDecision::StepUp)),
        StepUpDecision::Forbidden => return Ok(JobDecision::Write(WriteDecision::Forbidden)),
        StepUpDecision::Unavailable => return Ok(JobDecision::Write(WriteDecision::Unavailable)),
    }
    let id = Uuid::new_v4().to_string();
    let job = export_job_store::enqueue(
        &mut access.tx,
        input.organization,
        context.actor_id,
        &access.session.principal_id,
        &id,
        input.code,
        source.version,
    )
    .await?;
    let response = StoredResponse {
        status: 202,
        body: serde_json::to_value(job)?,
        etag: None,
    };
    let event = BusinessEvent {
        action: "job.create",
        target_type: "job",
        target_id: &id,
        request_id: input.request_id,
    };
    business_write::finish(&mut access.tx, context, &event, &response).await?;
    Ok(JobDecision::Write(WriteDecision::Response(response)))
}

pub(super) async fn cancel(
    pool: &PgPool,
    token: &str,
    input: &CancelJob<'_>,
) -> Result<JobDecision> {
    let mut access = match authorize(pool, token, input.organization).await? {
        Ok(access) => access,
        Err(error) => return Ok(JobDecision::Write(error)),
    };
    let actor = access.session.user_id.clone();
    let fingerprint = input.fingerprint();
    let context = OperationContext {
        operation_id: input.operation,
        organization_id: Some(input.organization),
        actor_id: &actor,
        permission: "organization.dictionaries.export",
        fingerprint: &fingerprint,
    };
    let decision = cancel_in_transaction(&mut access, input, &context).await?;
    if matches!(decision, JobDecision::Write(WriteDecision::Response(_))) {
        access.tx.commit().await?;
    } else {
        access.tx.rollback().await?;
    }
    Ok(decision)
}

async fn cancel_in_transaction(
    access: &mut business_write::BusinessAccess<'_>,
    input: &CancelJob<'_>,
    context: &OperationContext<'_>,
) -> Result<JobDecision> {
    match operations::claim(&mut access.tx, context).await? {
        Claim::Replay(response) => {
            return Ok(JobDecision::Write(WriteDecision::Response(response)))
        }
        Claim::Conflict => return Ok(JobDecision::Write(WriteDecision::Conflict)),
        Claim::Processing => return Ok(JobDecision::Write(WriteDecision::Processing)),
        Claim::Expired => return Ok(JobDecision::Write(WriteDecision::Expired)),
        Claim::New => {}
    }
    let Some(_) = export_job_store::get(
        &mut access.tx,
        input.organization,
        context.actor_id,
        input.job_id,
    )
    .await?
    else {
        return Ok(JobDecision::Write(WriteDecision::NotFound));
    };
    let Some(job) = export_job_store::cancel(
        &mut access.tx,
        input.organization,
        context.actor_id,
        input.job_id,
    )
    .await?
    else {
        return Ok(JobDecision::NotCancellable);
    };
    let response = StoredResponse {
        status: 200,
        body: serde_json::to_value(job)?,
        etag: None,
    };
    let event = BusinessEvent {
        action: "job.cancel",
        target_type: "job",
        target_id: input.job_id,
        request_id: input.request_id,
    };
    business_write::finish(&mut access.tx, context, &event, &response).await?;
    Ok(JobDecision::Write(WriteDecision::Response(response)))
}
