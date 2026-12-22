//! 独立的机器工作负载业务入口。
//!
//! 该路由只描述机器 mTLS 入口的业务边界。启动流程暂不挂载它到公开
//! database router；独立 listener 接线后必须在握手阶段注入
//! `MachineMtlsConnectionInfo`，本模块不会从 HTTP header 推断机器身份。

use axum::{
    body::Body,
    extract::{ConnectInfo, Extension, Path, State},
    http::{Method, Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use axum_extra::headers::{authorization::Bearer, Authorization};
use axum_extra::TypedHeader;
use serde::Deserialize;
use serde_json::json;

use crate::{
    api_registry::AccessType,
    errors::AuthError,
    machine_connection::MachineConnectionIdentity,
    machine_connection_runtime::MachineConnectionRuntime,
    machine_mtls::MachineMtlsConnectionInfo,
    machine_mtls_listener::MachineMtlsRemoteAddr,
    models::ResolvedMachineCertificateApplicationIdentity,
    operation_pdp::{self, OperationDecision, OperationPdpError, OperationRequest},
    state::AppState,
};
use std::time::Duration;

pub const MACHINE_PROBE_SCOPE: &str = "machine.probe.read";
pub const MACHINE_PROBE_AUDIENCE: &str = "keylo-machine-probe";
pub const MACHINE_SERVICE_TOKEN_ISSUE_SCOPE: &str = "machine.service_token.issue";
pub const MACHINE_BOUND_RESOURCE_SCOPE: &str = "machine.service_token.read";
pub const MACHINE_BOUND_RESOURCE_AUDIENCE: &str = "keylo-machine-resource";
pub const MACHINE_OAUTH_TOKEN_SCOPE: &str = "machine.oauth.token.issue";
pub const MACHINE_OAUTH_DISCOVERY_SCOPE: &str = "machine.oauth.discovery.read";

#[derive(Debug, Deserialize)]
pub struct MachineProbePath {
    pub organization_id: String,
    pub application_id: String,
}

/// Construct the isolated machine workload route group.
pub fn machine_workload_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/machine/organizations/{organization_id}/applications/{application_id}/probe",
            get(machine_probe),
        )
        .route(
            "/v1/machine/service-token",
            post(crate::handlers::service::machine_service_token),
        )
        .route(
            "/v1/machine/oauth/token",
            post(crate::handlers::machine_oauth::machine_oauth_token),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(crate::handlers::machine_oauth::machine_oauth_discovery),
        )
        .route("/v1/machine/bound-resource", get(machine_bound_resource))
}

/// Enforce the registered machine operation before the handler performs the
/// database identity and application constraint lookup.
pub async fn machine_operation_pdp_middleware(request: Request<Body>, next: Next) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    match evaluate_machine_operation(&method, &path, AccessType::Machine) {
        Ok(Some(_)) => next.run(request).await,
        Ok(None) | Err(_) => (
            StatusCode::FORBIDDEN,
            axum::Json(json!({
                "success": false,
                "error": "operation_not_authorized"
            })),
        )
            .into_response(),
    }
}

fn evaluate_machine_operation(
    method: &Method,
    path: &str,
    access_type: AccessType,
) -> Result<Option<OperationDecision>, OperationPdpError> {
    let method = operation_pdp::http_method(method).ok_or(OperationPdpError::MethodMismatch)?;
    let organization_id = organization_id_from_path(path);
    let permissions = if path == "/v1/machine/service-token" {
        &[MACHINE_SERVICE_TOKEN_ISSUE_SCOPE][..]
    } else if path == "/v1/machine/oauth/token" {
        &[MACHINE_OAUTH_TOKEN_SCOPE][..]
    } else if path == "/.well-known/oauth-authorization-server" {
        &[MACHINE_OAUTH_DISCOVERY_SCOPE][..]
    } else if path == "/v1/machine/bound-resource" {
        &[MACHINE_BOUND_RESOURCE_SCOPE][..]
    } else {
        &[MACHINE_PROBE_SCOPE][..]
    };
    let request = OperationRequest {
        method,
        path,
        access_type: Some(access_type),
        application_scope: Some("machine"),
        organization_id,
        permissions,
    };
    let boundary = operation_pdp::evaluate_registered_boundary(request.clone())?;
    if boundary.is_none() {
        return Ok(None);
    }
    operation_pdp::evaluate(request).map(Some)
}

fn organization_id_from_path(path: &str) -> Option<&str> {
    let segments = path.split('/').collect::<Vec<_>>();
    segments
        .windows(2)
        .find(|pair| pair[0] == "organizations")
        .and_then(|pair| (!pair[1].is_empty()).then_some(pair[1]))
}

/// Resolve the verified certificate against one application constraint and
/// return only stable identity metadata. A missing connection context,
/// database, or active constraint fails closed.
pub async fn machine_probe(
    State(state): State<AppState>,
    Path(path): Path<MachineProbePath>,
    connection: Option<Extension<MachineMtlsConnectionInfo>>,
    remote_addr: ConnectInfo<MachineMtlsRemoteAddr>,
    runtime: Extension<MachineConnectionRuntime>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let Some(Extension(connection)) = connection else {
        return Err(AuthError::Unauthorized);
    };
    let connection_id = remote_addr
        .0
        .connection_id()
        .map(str::to_owned)
        .ok_or(AuthError::Unauthorized)?;
    let runtime = runtime.0;
    let leaf_certificate_sha256 = connection.leaf_certificate_sha256().to_owned();
    let candidate = connection.candidate().clone();
    drop(connection);
    drop(remote_addr);
    let database = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_owned()))?;
    let identity = crate::db::resolve_machine_certificate_application_identity(
        database,
        &leaf_certificate_sha256,
        &candidate,
        Some(&path.organization_id),
        &path.application_id,
        MACHINE_PROBE_SCOPE,
        MACHINE_PROBE_AUDIENCE,
    )
    .await
    .map_err(|_error| {
        tracing::warn!(
            organization_id = %path.organization_id,
            application_id = %path.application_id,
            "machine workload identity lookup failed"
        );
        AuthError::DatabaseError("Machine workload identity lookup failed".to_owned())
    })?;
    let Some(identity) = identity else {
        let lifecycle_revoked = crate::db::machine_certificate_application_identity_is_revoked(
            database,
            &leaf_certificate_sha256,
            &candidate,
            Some(&path.organization_id),
            &path.application_id,
        )
        .await
        .map_err(|_error| {
            AuthError::DatabaseError("Machine workload lifecycle lookup failed".to_owned())
        })?;
        if lifecycle_revoked {
            runtime
                .revoke_certificate(&leaf_certificate_sha256, Duration::from_secs(5))
                .map_err(|_error| AuthError::Forbidden)?;
        }
        return Err(AuthError::Forbidden);
    };

    let connection_identity = MachineConnectionIdentity::new(
        identity.machine_certificate_binding_id.clone(),
        &leaf_certificate_sha256,
    )
    .map_err(|_error| AuthError::Forbidden)?;
    let _request_lease = runtime
        .begin_request(&connection_id, connection_identity)
        .map_err(|_error| AuthError::Forbidden)?;

    Ok(Json(machine_probe_payload(&identity)))
}

/// A resource endpoint that accepts only certificate-bound service tokens.
///
/// It is mounted on the isolated machine listener. The bearer token alone is
/// insufficient: the request must also carry the verified mTLS leaf that
/// matches `cnf.x5t#S256`.
pub async fn machine_bound_resource(
    State(state): State<AppState>,
    connection: Option<Extension<MachineMtlsConnectionInfo>>,
    authorization: Option<TypedHeader<Authorization<Bearer>>>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let Some(Extension(connection)) = connection else {
        return Err(AuthError::Unauthorized);
    };
    let Some(TypedHeader(Authorization(bearer))) = authorization else {
        return Err(AuthError::Unauthorized);
    };
    let claims = crate::handlers::service::validate_certificate_bound_service_token(
        &state,
        bearer.token(),
        connection.leaf_certificate_sha256(),
        connection.candidate(),
        MACHINE_BOUND_RESOURCE_AUDIENCE,
        MACHINE_BOUND_RESOURCE_SCOPE,
    )
    .await?;
    Ok(Json(json!({
        "success": true,
        "data": {
            "subject": claims.sub,
            "audience": claims.aud,
            "scope": claims.scope,
            "certificate_bound": true
        }
    })))
}

fn machine_probe_payload(
    identity: &ResolvedMachineCertificateApplicationIdentity,
) -> serde_json::Value {
    json!({
        "success": true,
        "data": {
            "principal_id": identity.principal_id,
            "principal_type": identity.principal_type,
            "application_id": identity.application_id,
            "application_slug": identity.application_slug,
            "tenant_id": identity.tenant_id,
            "organization_id": identity.organization_id,
            "scope": MACHINE_PROBE_SCOPE,
            "audience": MACHINE_PROBE_AUDIENCE
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{
        evaluate_machine_operation, machine_probe_payload, organization_id_from_path,
        MachineProbePath, MACHINE_PROBE_AUDIENCE, MACHINE_PROBE_SCOPE,
    };
    use crate::api_registry::AccessType;
    use crate::models::ResolvedMachineCertificateApplicationIdentity;
    use axum::http::Method;

    #[test]
    fn machine_probe_uses_fixed_scope_and_audience() {
        assert_eq!(MACHINE_PROBE_SCOPE, "machine.probe.read");
        assert_eq!(MACHINE_PROBE_AUDIENCE, "keylo-machine-probe");
    }

    #[test]
    fn machine_probe_payload_contains_stable_identity_without_certificate_material() {
        let identity = ResolvedMachineCertificateApplicationIdentity {
            principal_id: "principal-1".to_owned(),
            principal_type: "service".to_owned(),
            principal_subject: "service:orders".to_owned(),
            principal_display_name: "Orders".to_owned(),
            machine_certificate_binding_id: "binding-1".to_owned(),
            application_id: "application-1".to_owned(),
            application_slug: "orders".to_owned(),
            application_name: "Orders".to_owned(),
            tenant_id: "tenant-1".to_owned(),
            organization_id: "org-1".to_owned(),
            constraint_id: "constraint-1".to_owned(),
            allowed_scopes: vec![MACHINE_PROBE_SCOPE.to_owned()],
            allowed_audiences: vec![MACHINE_PROBE_AUDIENCE.to_owned()],
        };

        let payload = machine_probe_payload(&identity);
        assert_eq!(payload["data"]["principal_id"], "principal-1");
        assert_eq!(payload["data"]["application_id"], "application-1");
        assert!(payload.get("certificate_sha256").is_none());
        assert!(payload.get("uri_san").is_none());
    }

    #[test]
    fn machine_probe_path_has_explicit_organization_and_application_segments() {
        let path: MachineProbePath = serde_json::from_value(serde_json::json!({
            "organization_id": "org-1",
            "application_id": "application-1"
        }))
        .expect("machine probe path must deserialize");
        assert_eq!(path.organization_id, "org-1");
        assert_eq!(path.application_id, "application-1");
    }

    #[test]
    fn machine_operation_pdp_rejects_non_machine_access_types() {
        let path = "/v1/machine/organizations/org-1/applications/app-1/probe";
        assert_eq!(organization_id_from_path(path), Some("org-1"));
        let error = evaluate_machine_operation(&Method::GET, path, AccessType::Service)
            .expect_err("service access must not satisfy machine operation");
        assert_eq!(error.to_string(), "operation_access_type_mismatch");
        let error = evaluate_machine_operation(&Method::GET, path, AccessType::Public)
            .expect_err("public access must not satisfy machine operation");
        assert_eq!(error.to_string(), "operation_access_type_mismatch");
    }

    #[test]
    fn machine_operation_pdp_accepts_only_the_registered_machine_boundary() {
        let path = "/v1/machine/organizations/org-1/applications/app-1/probe";
        let decision = evaluate_machine_operation(&Method::GET, path, AccessType::Machine)
            .expect("machine operation must evaluate")
            .expect("machine operation must be registered");
        assert_eq!(decision.operation_id, "machine.workload.probe");
        assert!(organization_id_from_path("/v1/machine/probe").is_none());
    }
}
