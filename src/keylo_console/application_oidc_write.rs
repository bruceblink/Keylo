//! Apply client changes with authorization, audit and a secret-free receipt.

use super::{
    application_oidc_input::{CreateInput, ReplaceInput},
    application_oidc_view as view,
    application_query::READ as APPLICATION_READ,
    application_store, browser,
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessBinding, BusinessEvent, BusinessScope, StepUpDecision},
    operations::{self, Claim, OperationContext, StoredResponse},
    step_up::StepUpBinding,
};
use crate::{
    db,
    models::{CreateOidcClientRequest, UpdateOidcClientRequest},
};
use anyhow::Result;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{Acquire, PgPool};

pub(super) const READ: &str = "organization.oidc_clients.read";
pub(super) const WRITE: &str = "organization.oidc_clients.write";

pub(super) enum Change {
    Create(CreateInput),
    Replace(ReplaceInput),
    Rotate,
}

pub(super) struct Input<'a> {
    pub org: &'a str,
    pub application: &'a str,
    pub version: &'a str,
    pub operation: &'a str,
    pub request_id: &'a str,
    pub proof: Option<&'a str>,
    pub change: &'a Change,
}

impl Input<'_> {
    fn action(&self) -> &'static str {
        match self.change {
            Change::Create(_) => "application.oidc-client.create",
            Change::Replace(_) => "application.oidc-client.replace",
            Change::Rotate => "application.oidc-client.rotate",
        }
    }

    fn fingerprint(&self) -> String {
        let body = match self.change {
            Change::Create(body) => json!(body),
            Change::Replace(body) => json!(body),
            Change::Rotate => json!({}),
        };
        let bytes = serde_json::to_vec(&(
            self.action(),
            self.org,
            self.application,
            self.version,
            body,
        ))
        .expect("client fields serialize");
        hex::encode(Sha256::digest(bytes))
    }

    pub fn binding(&self) -> BusinessBinding {
        BusinessBinding::Organization(StepUpBinding {
            organization_id: self.org.into(),
            operation: self.action().into(),
            target: self.application.into(),
            content_digest: self.fingerprint(),
            version: self.version.into(),
            idempotency_key: self.operation.into(),
        })
    }
}

/// The optional secret is returned only after a successful commit. Replays
/// return the stored public response and never populate the optional secret.
pub(super) async fn apply(
    pool: &PgPool,
    token: &str,
    input: &Input<'_>,
) -> Result<(Decision, Option<String>)> {
    let mut access =
        match business_write::authorize(pool, token, BusinessScope::Organization(input.org), WRITE)
            .await?
        {
            Ok(access) => access,
            Err(business_write::BusinessAccessError::Unauthenticated) => {
                return Ok((Decision::Unauthenticated, None))
            }
            Err(business_write::BusinessAccessError::NotFound) => {
                return Ok((Decision::NotFound, None))
            }
            Err(business_write::BusinessAccessError::Forbidden) => {
                return Ok((Decision::Forbidden, None))
            }
        };
    let policy = access
        .organization_policy
        .as_ref()
        .expect("organization access");
    if !policy.allows(APPLICATION_READ) || !policy.allows(READ) {
        return Ok((Decision::Forbidden, None));
    }
    let (decision, secret) = decide(&mut access, token, input).await?;
    if matches!(decision, Decision::Response(_)) {
        access.tx.commit().await?;
        Ok((decision, secret))
    } else {
        access.tx.rollback().await?;
        Ok((decision, None))
    }
}

async fn decide(
    access: &mut business_write::BusinessAccess<'_>,
    token: &str,
    input: &Input<'_>,
) -> Result<(Decision, Option<String>)> {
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
        Claim::Replay(response) => return Ok((Decision::Response(response), None)),
        Claim::Conflict => return Ok((Decision::Conflict, None)),
        Claim::Processing => return Ok((Decision::Processing, None)),
        Claim::Expired => return Ok((Decision::Expired, None)),
        Claim::New => {}
    }
    let Some(app) = application_store::lock(&mut access.tx, input.org, input.application).await?
    else {
        return Ok((Decision::NotFound, None));
    };
    let client =
        db::get_application_oidc_client(&mut access.tx, input.org, input.application).await?;
    let snapshot = view::snapshot(input.org, &app, client.as_ref());
    let failure = if snapshot.etag != input.version {
        Some((412, "version_conflict", "客户端信息已变化，请重新核对。"))
    } else if !valid_transition(input.change, client.as_ref(), &app.status) {
        Some((
            409,
            "invalid_transition",
            "当前应用或客户端状态不允许此操作。",
        ))
    } else {
        None
    };
    if let Some((status, code, message)) = failure {
        let response = failure_response(input.request_id, status, code, message);
        finish(access, &ctx, input, &response).await?;
        return Ok((Decision::Response(response), None));
    }
    match business_write::check_step_up(access, token, &input.binding(), input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok((Decision::StepUp, None)),
        StepUpDecision::Forbidden => return Ok((Decision::Forbidden, None)),
        StepUpDecision::Unavailable => return Ok((Decision::Unavailable, None)),
    }
    let version = client.as_ref().map(|client| client.console_version);
    let result = execute(access, input, &app, version).await?;
    let (response, secret) = match result {
        Some(secret) => {
            let client =
                db::get_application_oidc_client(&mut access.tx, input.org, input.application)
                    .await?
                    .expect("client exists after write");
            let snapshot = view::snapshot(input.org, &app, Some(&client));
            let status = if matches!(input.change, Change::Create(_)) {
                201
            } else {
                200
            };
            (
                StoredResponse {
                    status,
                    body: snapshot.body,
                    etag: Some(snapshot.etag),
                },
                secret,
            )
        }
        None => (
            failure_response(input.request_id, 409, "conflict", "客户端标识已存在。"),
            None,
        ),
    };
    finish(access, &ctx, input, &response).await?;
    Ok((Decision::Response(response), secret))
}

fn failure_response(request_id: &str, status: u16, code: &str, message: &str) -> StoredResponse {
    StoredResponse {
        status,
        body: json!({"code":code,"message":message,"request_id":request_id}),
        etag: None,
    }
}

fn valid_transition(
    change: &Change,
    client: Option<&crate::models::ApplicationOidcClient>,
    app_status: &str,
) -> bool {
    match (change, client) {
        (Change::Create(_), None) => app_status == "active",
        (Change::Replace(body), Some(_)) => !body.active || app_status == "active",
        (Change::Rotate, Some(client)) => {
            app_status == "active" && client.active && client.client_type == "confidential"
        }
        _ => false,
    }
}

async fn finish(
    access: &mut business_write::BusinessAccess<'_>,
    ctx: &OperationContext<'_>,
    input: &Input<'_>,
    response: &StoredResponse,
) -> Result<()> {
    business_write::finish(
        &mut access.tx,
        ctx,
        &BusinessEvent {
            action: input.action(),
            target_type: "application",
            target_id: input.application,
            request_id: input.request_id,
        },
        response,
    )
    .await
}

fn unique_violation(error: &anyhow::Error) -> bool {
    error.downcast_ref::<sqlx::Error>().is_some_and(|error| {
        error
            .as_database_error()
            .is_some_and(|db| db.code().as_deref() == Some("23505"))
    })
}

// The outer option distinguishes a duplicate client ID from a successful write.
async fn execute(
    access: &mut business_write::BusinessAccess<'_>,
    input: &Input<'_>,
    app: &application_store::ApplicationDetail,
    version: Option<i64>,
) -> Result<Option<Option<String>>> {
    match input.change {
        Change::Create(body) => {
            let secret = (body.client_type == "confidential").then(browser::random_token);
            let request = CreateOidcClientRequest {
                client_id: body.client_id.clone(),
                client_secret: secret.clone(),
                name: app.name.clone(),
                description: app.description.clone(),
                client_type: body.client_type.clone(),
                redirect_uris: body.redirect_uris.clone(),
                grant_types: Some(vec!["authorization_code".into()]),
                scopes: Some(body.scopes.clone()),
            };
            let mut savepoint = access.tx.begin().await?;
            match db::create_application_oidc_client(
                &mut savepoint,
                input.org,
                input.application,
                &request,
            )
            .await
            {
                Ok(_) => {
                    savepoint.commit().await?;
                    Ok(Some(secret))
                }
                Err(error) if unique_violation(&error) => {
                    savepoint.rollback().await?;
                    Ok(None)
                }
                Err(error) => Err(error),
            }
        }
        Change::Replace(body) => {
            let request = UpdateOidcClientRequest {
                name: None,
                description: None,
                redirect_uris: Some(body.redirect_uris.clone()),
                grant_types: None,
                scopes: Some(body.scopes.clone()),
                active: Some(body.active),
            };
            let changed = db::update_application_oidc_client(
                &mut access.tx,
                input.org,
                input.application,
                version.expect("bound client"),
                &request,
            )
            .await?;
            anyhow::ensure!(changed.is_some(), "locked client version changed");
            Ok(Some(None))
        }
        Change::Rotate => {
            let secret = browser::random_token();
            let changed = db::rotate_application_oidc_secret(
                &mut access.tx,
                input.org,
                input.application,
                version.expect("bound client"),
                &secret,
            )
            .await?;
            anyhow::ensure!(changed.is_some(), "locked client version changed");
            Ok(Some(Some(secret)))
        }
    }
}
