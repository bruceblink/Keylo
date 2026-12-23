//! Operation policy decision point.
//!
//! The decision point resolves an active registry entry and evaluates its
//! access, application, organization, and permission requirements. It is pure
//! and does not read the database.

use crate::api_registry::{runtime_registry, AccessType, HttpMethod, RegistryStatus};
use axum::http::Method;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationRequest<'a> {
    pub method: HttpMethod,
    pub path: &'a str,
    pub access_type: Option<AccessType>,
    pub application_scope: Option<&'a str>,
    pub organization_id: Option<&'a str>,
    pub permissions: &'a [&'a str],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationDecision {
    pub operation_id: String,
    pub required_permissions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationPdpError {
    UnknownOperation,
    MethodMismatch,
    InactiveOperation,
    AccessTypeRequired,
    AccessTypeMismatch,
    ApplicationScopeRequired,
    ApplicationScopeMismatch,
    OrganizationScopeRequired,
    PermissionRequired(String),
}

impl fmt::Display for OperationPdpError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownOperation => formatter.write_str("operation_not_registered"),
            Self::MethodMismatch => formatter.write_str("operation_method_mismatch"),
            Self::InactiveOperation => formatter.write_str("operation_not_active"),
            Self::AccessTypeRequired => formatter.write_str("operation_access_type_required"),
            Self::AccessTypeMismatch => formatter.write_str("operation_access_type_mismatch"),
            Self::ApplicationScopeRequired => {
                formatter.write_str("operation_application_scope_required")
            }
            Self::ApplicationScopeMismatch => {
                formatter.write_str("operation_application_scope_mismatch")
            }
            Self::OrganizationScopeRequired => {
                formatter.write_str("operation_organization_scope_required")
            }
            Self::PermissionRequired(permission) => {
                write!(formatter, "operation_permission_required:{permission}")
            }
        }
    }
}

impl std::error::Error for OperationPdpError {}

pub fn evaluate(request: OperationRequest<'_>) -> Result<OperationDecision, OperationPdpError> {
    evaluate_internal(request, true)
}

/// Evaluate the registered route boundary while leaving operation-specific
/// authorization to the route family's existing live check.
pub fn evaluate_boundary(
    request: OperationRequest<'_>,
) -> Result<OperationDecision, OperationPdpError> {
    evaluate_internal(request, false)
}

fn evaluate_internal(
    request: OperationRequest<'_>,
    enforce_permissions: bool,
) -> Result<OperationDecision, OperationPdpError> {
    let registry = runtime_registry().map_err(|_| OperationPdpError::UnknownOperation)?;
    let path_matches = registry
        .entries
        .iter()
        .filter(|entry| path_matches_template(&entry.path_template, request.path))
        .collect::<Vec<_>>();
    let entry = path_matches
        .iter()
        .find(|entry| entry.method == request.method)
        .copied()
        .ok_or({
            if path_matches.is_empty() {
                OperationPdpError::UnknownOperation
            } else {
                OperationPdpError::MethodMismatch
            }
        })?;

    if entry.status != RegistryStatus::Active {
        return Err(OperationPdpError::InactiveOperation);
    }
    if entry.access_type != AccessType::Public {
        let access_type = request
            .access_type
            .ok_or(OperationPdpError::AccessTypeRequired)?;
        if access_type != entry.access_type {
            return Err(OperationPdpError::AccessTypeMismatch);
        }
    }
    if entry.application_scope != "none" {
        let application_scope = request
            .application_scope
            .ok_or(OperationPdpError::ApplicationScopeRequired)?;
        if application_scope != entry.application_scope {
            return Err(OperationPdpError::ApplicationScopeMismatch);
        }
    }
    if entry.organization_scope.as_str() != "none" && request.organization_id.is_none() {
        return Err(OperationPdpError::OrganizationScopeRequired);
    }
    if enforce_permissions {
        for permission in &entry.required_permissions {
            if !request
                .permissions
                .iter()
                .any(|candidate| candidate == permission || *candidate == "admin.full")
            {
                return Err(OperationPdpError::PermissionRequired(permission.clone()));
            }
        }
    }

    Ok(OperationDecision {
        operation_id: entry.operation_id.clone(),
        required_permissions: entry.required_permissions.clone(),
    })
}

/// Evaluate a route that has a dedicated live authorization mechanism.
/// Unknown legacy routes continue through that mechanism until registered.
/// A known path with an unsupported method is rejected.
pub fn evaluate_registered_boundary(
    request: OperationRequest<'_>,
) -> Result<Option<OperationDecision>, OperationPdpError> {
    let method = match request.method {
        HttpMethod::Get => Method::GET,
        HttpMethod::Head => Method::HEAD,
        HttpMethod::Post => Method::POST,
        HttpMethod::Put => Method::PUT,
        HttpMethod::Patch => Method::PATCH,
        HttpMethod::Delete => Method::DELETE,
    };
    match access_type_for_request(&method, request.path) {
        Ok(expected) => {
            if expected != AccessType::Public && request.access_type != Some(expected) {
                return Err(OperationPdpError::AccessTypeMismatch);
            }
            evaluate_boundary(request).map(Some)
        }
        Err(OperationPdpError::UnknownOperation) if request.method == HttpMethod::Head => {
            Err(OperationPdpError::UnknownOperation)
        }
        Err(OperationPdpError::UnknownOperation) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Convert an Axum method to the closed registry method set.
pub fn http_method(method: &Method) -> Option<HttpMethod> {
    match *method {
        Method::GET => Some(HttpMethod::Get),
        Method::HEAD => Some(HttpMethod::Head),
        Method::POST => Some(HttpMethod::Post),
        Method::PUT => Some(HttpMethod::Put),
        Method::PATCH => Some(HttpMethod::Patch),
        Method::DELETE => Some(HttpMethod::Delete),
        _ => None,
    }
}

/// Return the access class registered for an incoming route.
pub fn access_type_for_request(
    method: &Method,
    path: &str,
) -> Result<AccessType, OperationPdpError> {
    let method = http_method(method).ok_or(OperationPdpError::MethodMismatch)?;
    let registry = runtime_registry().map_err(|_| OperationPdpError::UnknownOperation)?;
    let path_matches = registry
        .entries
        .iter()
        .filter(|entry| path_matches_template(&entry.path_template, path))
        .collect::<Vec<_>>();
    let entry = path_matches
        .iter()
        .find(|entry| entry.method == method)
        .copied()
        .ok_or({
            if path_matches.is_empty() {
                OperationPdpError::UnknownOperation
            } else {
                OperationPdpError::MethodMismatch
            }
        })?;
    if entry.status != RegistryStatus::Active {
        return Err(OperationPdpError::InactiveOperation);
    }
    Ok(entry.access_type)
}

fn path_matches_template(template: &str, path: &str) -> bool {
    let template_segments = template.trim_matches('/').split('/').collect::<Vec<_>>();
    let path_segments = path.trim_matches('/').split('/').collect::<Vec<_>>();
    let has_catch_all = template_segments
        .last()
        .is_some_and(|segment| segment.starts_with("{*"));
    if has_catch_all {
        if path_segments.len() < template_segments.len() {
            return false;
        }
    } else if template_segments.len() != path_segments.len() {
        return false;
    }
    template_segments
        .iter()
        .zip(path_segments.iter())
        .all(|(template, path)| {
            (template.starts_with('{') && template.ends_with('}')) || template == path
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADMIN: &[&str] = &["admin.rbac.roles.read"];

    #[test]
    fn catch_all_template_requires_a_resource_segment() {
        let template = "/setup/assets/{*path}";

        assert!(!path_matches_template(template, "/setup"));
        assert!(!path_matches_template(template, "/setup/assets"));
        assert!(path_matches_template(template, "/setup/assets/app.js"));
        assert!(path_matches_template(
            template,
            "/setup/assets/admin/main.js"
        ));
    }

    #[test]
    fn exact_template_still_requires_the_same_path() {
        assert!(path_matches_template("/setup", "/setup"));
        assert!(!path_matches_template("/setup", "/setup/assets"));
        assert!(!path_matches_template("/setup/assets", "/setup"));
    }

    #[test]
    fn resolves_public_and_admin_operations() {
        assert_eq!(
            access_type_for_request(&Method::GET, "/healthz"),
            Ok(AccessType::Public)
        );

        let public = evaluate(OperationRequest {
            method: HttpMethod::Get,
            path: "/healthz",
            access_type: None,
            application_scope: None,
            organization_id: None,
            permissions: &[],
        })
        .expect("health must resolve");
        assert_eq!(public.operation_id, "public.health.read");

        let admin = evaluate(OperationRequest {
            method: HttpMethod::Get,
            path: "/api/rbac/roles",
            access_type: Some(AccessType::Admin),
            application_scope: Some("admin"),
            organization_id: Some("org-1"),
            permissions: ADMIN,
        })
        .expect("admin operation must resolve");
        assert_eq!(admin.operation_id, "admin.rbac.roles.list");
    }

    #[test]
    fn rejects_method_access_scope_and_permission_mismatches() {
        let base = OperationRequest {
            method: HttpMethod::Get,
            path: "/api/rbac/roles",
            access_type: Some(AccessType::Admin),
            application_scope: Some("admin"),
            organization_id: Some("org-1"),
            permissions: ADMIN,
        };
        assert_eq!(
            evaluate(OperationRequest {
                method: HttpMethod::Patch,
                ..base.clone()
            }),
            Err(OperationPdpError::MethodMismatch)
        );
        assert_eq!(
            evaluate(OperationRequest {
                access_type: Some(AccessType::User),
                ..base.clone()
            }),
            Err(OperationPdpError::AccessTypeMismatch)
        );
        assert_eq!(
            evaluate(OperationRequest {
                application_scope: Some("client"),
                ..base.clone()
            }),
            Err(OperationPdpError::ApplicationScopeMismatch)
        );
        assert_eq!(
            evaluate(OperationRequest {
                permissions: &[],
                ..base
            }),
            Err(OperationPdpError::PermissionRequired(
                "admin.rbac.roles.read".into()
            ))
        );
    }

    #[test]
    fn machine_access_type_has_stable_name_and_fails_closed_on_human_operation() {
        let parsed: AccessType = serde_json::from_str("\"machine\"")
            .expect("machine access type must use the stable snake_case name");
        assert_eq!(parsed, AccessType::Machine);
        assert!(AccessType::ALL.contains(&AccessType::Machine));

        let error = evaluate(OperationRequest {
            method: HttpMethod::Get,
            path: "/api/rbac/roles",
            access_type: Some(AccessType::Machine),
            application_scope: Some("admin"),
            organization_id: Some("org-1"),
            permissions: ADMIN,
        })
        .expect_err("machine identity must not satisfy a human admin boundary");
        assert_eq!(error, OperationPdpError::AccessTypeMismatch);
    }

    #[test]
    fn registered_boundary_accepts_public_and_rejects_known_method_mismatch() {
        let health = evaluate_registered_boundary(OperationRequest {
            method: HttpMethod::Get,
            path: "/healthz",
            access_type: None,
            application_scope: Some("client"),
            organization_id: None,
            permissions: &[],
        })
        .expect("public operation should resolve")
        .expect("health should be registered");
        assert_eq!(health.operation_id, "public.health.read");

        assert_eq!(
            evaluate_registered_boundary(OperationRequest {
                method: HttpMethod::Post,
                path: "/healthz",
                access_type: None,
                application_scope: Some("client"),
                organization_id: None,
                permissions: &[],
            }),
            Err(OperationPdpError::MethodMismatch)
        );
    }

    #[test]
    fn registered_boundary_leaves_unregistered_legacy_route_to_family_middleware() {
        let result = evaluate_registered_boundary(OperationRequest {
            method: HttpMethod::Get,
            path: "/v1/user/mfa/status",
            access_type: Some(AccessType::User),
            application_scope: Some("client"),
            organization_id: Some("global"),
            permissions: &[],
        })
        .expect("legacy route boundary lookup should be safe");
        assert!(result.is_none());
    }
}
