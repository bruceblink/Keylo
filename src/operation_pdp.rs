//! K4 operation policy decision point.
//!
//! The decision point resolves an active registry entry and evaluates its
//! access, application, organization, and permission requirements. It is pure
//! and does not read the database.

use crate::api_registry::{candidate_registry, AccessType, HttpMethod, RegistryStatus};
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
    let registry = candidate_registry().map_err(|_| OperationPdpError::UnknownOperation)?;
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
    for permission in &entry.required_permissions {
        if !request
            .permissions
            .iter()
            .any(|candidate| candidate == permission || *candidate == "admin.full")
        {
            return Err(OperationPdpError::PermissionRequired(permission.clone()));
        }
    }

    Ok(OperationDecision {
        operation_id: entry.operation_id.clone(),
        required_permissions: entry.required_permissions.clone(),
    })
}

/// Convert an Axum method to the closed registry method set.
pub fn http_method(method: &Method) -> Option<HttpMethod> {
    match *method {
        Method::GET => Some(HttpMethod::Get),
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
    let registry = candidate_registry().map_err(|_| OperationPdpError::UnknownOperation)?;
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
    if template_segments.len() != path_segments.len()
        && !template_segments
            .last()
            .is_some_and(|segment| segment.starts_with("{*"))
    {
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
    fn resolves_public_and_admin_operations() {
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
}
