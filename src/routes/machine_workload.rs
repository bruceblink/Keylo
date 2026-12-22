//! 独立的机器工作负载业务入口。
//!
//! 该路由只描述机器 mTLS 入口的业务边界。启动流程暂不挂载它到公开
//! database router；独立 listener 接线后必须在握手阶段注入
//! `MachineMtlsConnectionInfo`，本模块不会从 HTTP header 推断机器身份。

use axum::{
    extract::{Extension, Path, State},
    routing::get,
    Json, Router,
};
use serde::Deserialize;
use serde_json::json;

use crate::{
    errors::AuthError, machine_mtls::MachineMtlsConnectionInfo,
    models::ResolvedMachineCertificateApplicationIdentity, state::AppState,
};

pub const MACHINE_PROBE_SCOPE: &str = "machine.probe.read";
pub const MACHINE_PROBE_AUDIENCE: &str = "keylo-machine-probe";

#[derive(Debug, Deserialize)]
pub struct MachineProbePath {
    pub organization_id: String,
    pub application_id: String,
}

/// Construct the isolated machine workload route group.
pub fn machine_workload_routes() -> Router<AppState> {
    Router::new().route(
        "/v1/machine/organizations/{organization_id}/applications/{application_id}/probe",
        get(machine_probe),
    )
}

/// Resolve the verified certificate against one application constraint and
/// return only stable identity metadata. A missing connection context,
/// database, or active constraint fails closed.
pub async fn machine_probe(
    State(state): State<AppState>,
    Path(path): Path<MachineProbePath>,
    connection: Option<Extension<MachineMtlsConnectionInfo>>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let Some(Extension(connection)) = connection else {
        return Err(AuthError::Unauthorized);
    };
    let database = state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_owned()))?;
    let identity = crate::db::resolve_machine_certificate_application_identity(
        database,
        connection.leaf_certificate_sha256(),
        connection.candidate(),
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
    })?
    .ok_or(AuthError::Forbidden)?;

    Ok(Json(machine_probe_payload(&identity)))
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
        machine_probe_payload, MachineProbePath, MACHINE_PROBE_AUDIENCE, MACHINE_PROBE_SCOPE,
    };
    use crate::models::ResolvedMachineCertificateApplicationIdentity;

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
}
