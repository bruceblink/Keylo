//! Remove an owned export's CSV while retaining its job and operation history.

use super::{
    business_request::{self, WriteDecision as Decision},
    business_write::{self, BusinessBinding, BusinessEvent, BusinessScope, StepUpDecision},
    dictionary_job_routes, dictionary_job_store as store,
    operations::{self, Claim, OperationContext, StoredResponse},
    routes::{self, RequestId},
    step_up::StepUpBinding,
};
use crate::state::AppState;
use anyhow::Result;
use axum::{
    body::to_bytes,
    extract::{rejection::PathRejection, Extension, Path, RawQuery, Request, State},
    http::StatusCode,
    response::Response,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

pub(super) const PERMISSION: &str = "organization.dictionary_job_results.delete";
pub(super) const ADDITIONAL_PERMISSIONS: &[&str] =
    &[dictionary_job_routes::READ, dictionary_job_routes::EXPORT];

struct DeleteResult<'a> {
    org: &'a str,
    job: &'a str,
    version: &'a str,
    operation: &'a str,
    request: &'a str,
    proof: Option<&'a str>,
}

impl DeleteResult<'_> {
    fn fingerprint(&self) -> String {
        let bytes = serde_json::to_vec(&("job.result.delete", self.org, self.job, self.version))
            .expect("job result deletion identity serializes");
        hex::encode(Sha256::digest(bytes))
    }

    fn binding(&self) -> BusinessBinding {
        BusinessBinding::Organization(StepUpBinding {
            organization_id: self.org.to_owned(),
            operation: "job.result.delete".into(),
            target: self.job.to_owned(),
            content_digest: self.fingerprint(),
            version: self.version.to_owned(),
            idempotency_key: self.operation.to_owned(),
        })
    }
}

enum Outcome {
    Write(Decision),
    Stale,
    Removed,
    NotReady,
}

pub(super) fn removed(id: &RequestId) -> Response {
    routes::error(
        id,
        StatusCode::GONE,
        "job_result_removed",
        "任务结果已删除。",
    )
}

/// Accept no body. The job detail ETag identifies the state the user reviewed.
pub(super) async fn route(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    path: Result<Path<(String, String)>, PathRejection>,
    RawQuery(query): RawQuery,
    request: Request,
) -> Response {
    let Ok(Path((org, job))) = path else {
        return routes::invalid(&id, Some("path"));
    };
    let token =
        match business_write::browser_token(&state, &id, request.headers(), PERMISSION).await {
            Ok(token) => token,
            Err(response) => return *response,
        };
    if !dictionary_job_routes::valid_id(&job) || query.as_deref().is_some_and(|q| !q.is_empty()) {
        return routes::invalid(&id, Some("path"));
    }
    let headers = match business_request::write_headers(request.headers(), &id, true) {
        Ok(headers) => headers,
        Err(response) => return *response,
    };
    if !matches!(to_bytes(request.into_body(), 0).await, Ok(bytes) if bytes.is_empty()) {
        return routes::invalid(&id, Some("body"));
    }
    let Some(pool) = state.db.as_deref() else {
        return routes::unavailable(&id);
    };
    let input = DeleteResult {
        org: &org,
        job: &job,
        version: headers.version.as_deref().expect("required job ETag"),
        operation: &headers.operation,
        request: &id.0,
        proof: headers.proof.as_deref(),
    };
    match delete(pool, &token, &input).await {
        Ok(Outcome::Write(decision)) => {
            business_request::decision_response(decision, &state, &id, &token, &input.binding())
                .await
        }
        Ok(Outcome::Stale) => routes::error(
            &id,
            StatusCode::PRECONDITION_FAILED,
            "version_conflict",
            "任务已变化，请刷新。",
        ),
        Ok(Outcome::Removed) => removed(&id),
        Ok(Outcome::NotReady) => routes::error(
            &id,
            StatusCode::CONFLICT,
            "job_result_unavailable",
            "任务结果尚不可用。",
        ),
        Err(_) => routes::unavailable(&id),
    }
}

async fn delete(pool: &PgPool, token: &str, input: &DeleteResult<'_>) -> Result<Outcome> {
    let mut access = match business_write::authorize(
        pool,
        token,
        BusinessScope::Organization(input.org),
        PERMISSION,
    )
    .await?
    {
        Ok(access) => access,
        Err(business_write::BusinessAccessError::Unauthenticated) => {
            return Ok(Outcome::Write(Decision::Unauthenticated));
        }
        Err(business_write::BusinessAccessError::NotFound) => {
            return Ok(Outcome::Write(Decision::NotFound));
        }
        Err(business_write::BusinessAccessError::Forbidden) => {
            return Ok(Outcome::Write(Decision::Forbidden));
        }
    };
    let policy = access
        .organization_policy
        .as_ref()
        .expect("organization access policy");
    if !ADDITIONAL_PERMISSIONS.iter().all(|p| policy.allows(p)) {
        return Ok(Outcome::Write(Decision::Forbidden));
    }
    let actor = access.session.user_id.clone();
    let fingerprint = input.fingerprint();
    let context = OperationContext {
        operation_id: input.operation,
        organization_id: Some(input.org),
        actor_id: &actor,
        permission: PERMISSION,
        fingerprint: &fingerprint,
    };
    let outcome = decide(&mut access, token, input, &context).await?;
    if matches!(outcome, Outcome::Write(Decision::Response(_))) {
        access.tx.commit().await?;
    } else {
        access.tx.rollback().await?;
    }
    Ok(outcome)
}

async fn decide(
    access: &mut business_write::BusinessAccess<'_>,
    token: &str,
    input: &DeleteResult<'_>,
    context: &OperationContext<'_>,
) -> Result<Outcome> {
    let Some(job) =
        store::lock_export(&mut access.tx, input.org, context.actor_id, input.job).await?
    else {
        return Ok(Outcome::Write(Decision::NotFound));
    };
    match operations::claim(&mut access.tx, context).await? {
        Claim::Replay(response) => return Ok(Outcome::Write(Decision::Response(response))),
        Claim::Conflict => return Ok(Outcome::Write(Decision::Conflict)),
        Claim::Processing => return Ok(Outcome::Write(Decision::Processing)),
        Claim::Expired => return Ok(Outcome::Write(Decision::Expired)),
        Claim::New => {}
    }
    if store::etag(input.org, context.actor_id, &job) != input.version {
        return Ok(Outcome::Stale);
    }
    if job.result_deleted_at.is_some() {
        return Ok(Outcome::Removed);
    }
    if job.status != "succeeded" {
        return Ok(Outcome::NotReady);
    }
    match business_write::check_step_up(access, token, &input.binding(), input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok(Outcome::Write(Decision::StepUp)),
        StepUpDecision::Forbidden => return Ok(Outcome::Write(Decision::Forbidden)),
        StepUpDecision::Unavailable => return Ok(Outcome::Write(Decision::Unavailable)),
    }
    let job = store::remove_result(&mut access.tx, input.org, context.actor_id, input.job).await?;
    let response = StoredResponse {
        status: 200,
        body: json!({"id": job.id, "result_deleted_at": job.result_deleted_at}),
        etag: None,
    };
    let event = BusinessEvent {
        action: "job.result.delete",
        target_type: "job",
        target_id: input.job,
        request_id: input.request,
    };
    business_write::finish(&mut access.tx, context, &event, &response).await?;
    Ok(Outcome::Write(Decision::Response(response)))
}
