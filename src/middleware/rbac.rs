use axum::{
    body::Body,
    extract::State,
    http::{Method, Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Json, Response},
};
use serde_json::json;

use crate::{db::user_has_permission, models::Claims, state::AppState};

/// Resolve operation permissions for registered administrative write routes.
pub fn admin_permission_for_request(method: &Method, path: &str) -> Option<&'static str> {
    let segments = path.trim_matches('/').split('/').collect::<Vec<_>>();
    if segments.starts_with(&["v1", "admin", "abac", "policies"]) {
        return abac_policy_permission(method, &segments[4..]);
    }
    if segments.starts_with(&["api", "oauth"]) {
        return oauth_provider_permission(method, &segments[2..]);
    }
    if segments.starts_with(&["api", "rbac"]) {
        return rbac_permission(method, &segments[2..]);
    }
    if segments.starts_with(&["v1", "admin", "organizations"]) {
        return organization_permission(method, &segments[3..]);
    }
    if segments.starts_with(&["v1", "admin", "dictionaries"]) {
        return dictionary_permission(method, &segments[3..]);
    }
    if segments.starts_with(&["v1", "admin", "config", "entries"]) {
        return config_entry_permission(method, &segments[4..]);
    }
    if segments.starts_with(&["v1", "admin", "notices"]) {
        return notice_permission(method, &segments[3..]);
    }
    if segments.starts_with(&["v1", "admin", "files"]) {
        return file_permission(method, &segments[3..]);
    }
    if segments.starts_with(&["v1", "admin", "principals"]) {
        return principal_permission(method, &segments[3..]);
    }
    if segments.starts_with(&["v1", "admin", "authorization-audit-logs"]) {
        return audit_permission(method, &segments[3..]);
    }
    if segments.starts_with(&["v1", "admin", "scheduler"]) {
        return scheduler_permission(method, &segments[3..]);
    }
    if segments.starts_with(&["v1", "admin", "customer-support-grants"]) {
        return customer_support_grant_permission(method, &segments[3..]);
    }
    if segments.starts_with(&["v1", "admin", "customer-support-audit-logs"]) {
        return match segments[3..] {
            [] if *method == Method::GET => Some("platform.customer_support.audit.read"),
            _ => None,
        };
    }
    if segments == ["v1", "admin", "blacklist"] && *method == Method::POST {
        return Some("admin.blacklist.write");
    }
    if segments == ["v1", "admin", "blacklisted-tokens"] && *method == Method::GET {
        return Some("admin.blacklist.read");
    }
    if segments == ["v1", "admin", "audit-logs"] && *method == Method::GET {
        return Some("admin.audit.read");
    }
    if segments == ["v1", "admin", "audit-logs", "export"] && *method == Method::GET {
        return Some("admin.audit.read");
    }
    if segments == ["v1", "admin", "audit-logs", "cleanup"] && *method == Method::POST {
        return Some("admin.audit.write");
    }
    if segments.starts_with(&["v1", "admin", "clients"]) {
        return match segments[3..] {
            [] if *method == Method::GET => Some("admin.clients.read"),
            [] if *method == Method::POST => Some("admin.clients.write"),
            [client_id] if !client_id.is_empty() && *method == Method::PUT => {
                Some("admin.clients.write")
            }
            [client_id, "rotate-secret"] if !client_id.is_empty() && *method == Method::POST => {
                Some("admin.clients.write")
            }
            _ => None,
        };
    }
    if segments.starts_with(&["v1", "admin", "resources"]) {
        return resource_permission(method, &segments[3..]);
    }
    if segments.starts_with(&["v1", "admin", "devices"]) {
        return device_permission(method, &segments[3..]);
    }
    if segments.starts_with(&["v1", "admin", "oidc", "clients"]) {
        return match segments[4..] {
            [] if *method == Method::GET => Some("platform.oidc.clients.read"),
            [] if *method == Method::POST => Some("platform.oidc.clients.write"),
            [client_id] if !client_id.is_empty() && *method == Method::GET => {
                Some("platform.oidc.clients.read")
            }
            [client_id] if !client_id.is_empty() && *method == Method::PUT => {
                Some("platform.oidc.clients.write")
            }
            [client_id, "rotate-secret"] if !client_id.is_empty() && *method == Method::POST => {
                Some("platform.oidc.clients.write")
            }
            _ => None,
        };
    }
    if segments.starts_with(&["v1", "admin", "services"]) {
        return match segments[3..] {
            [] if *method == Method::GET => Some("platform.services.read"),
            [] if *method == Method::POST => Some("platform.services.write"),
            [service_id] if !service_id.is_empty() && *method == Method::GET => {
                Some("platform.services.read")
            }
            [service_id] if !service_id.is_empty() && *method == Method::PUT => {
                Some("platform.services.write")
            }
            [service_id, "rotate-secret"] if !service_id.is_empty() && *method == Method::POST => {
                Some("platform.services.write")
            }
            _ => None,
        };
    }
    if segments.starts_with(&["v1", "admin", "private-ca"]) {
        return private_ca_permission(method, &segments[3..]);
    }
    if segments.starts_with(&["v1", "admin", "identity-sources"]) {
        return match segments[3..] {
            [] if *method == Method::GET => Some("platform.identity_sources.read"),
            [] if *method == Method::POST => Some("platform.identity_sources.write"),
            [source_id] if !source_id.is_empty() && *method == Method::GET => {
                Some("platform.identity_sources.read")
            }
            [source_id] if !source_id.is_empty() && *method == Method::PUT => {
                Some("platform.identity_sources.write")
            }
            [source_id, "oidc", "discover"] if !source_id.is_empty() && *method == Method::POST => {
                Some("platform.identity_sources.read")
            }
            [source_id, "links"] if !source_id.is_empty() && *method == Method::GET => {
                Some("platform.identity_sources.read")
            }
            [source_id, "links", user_id]
                if !source_id.is_empty() && !user_id.is_empty() && *method == Method::DELETE =>
            {
                Some("platform.identity_sources.write")
            }
            _ => None,
        };
    }
    if segments.starts_with(&["v1", "admin", "entitlements"]) {
        return entitlement_permission(method, &segments[3..]);
    }
    if segments.starts_with(&["v1", "admin", "quotas"]) {
        return quota_permission(method, &segments[3..]);
    }
    if segments.starts_with(&["v1", "admin", "monitoring"]) {
        return monitoring_permission(method, &segments[3..]);
    }
    if segments.starts_with(&["v1", "admin", "refresh-sessions"]) {
        return session_permission(method, &segments[3..]);
    }
    if segments.starts_with(&["v1", "admin", "users"]) {
        if segments.starts_with(&["v1", "admin", "users", "tabular"]) {
            return tabular_user_permission(method, &segments[4..]);
        }
        return user_admin_permission(method, &segments[3..]);
    }
    if (segments == ["v1", "admin", "security", "jwt-keys", "rotate"]
        || segments == ["v1", "admin", "security", "jwt-keys", "retire"]
        || segments == ["v1", "admin", "security", "jwt-keys", "rollback"])
        && *method == Method::POST
    {
        return Some("platform.jwt.manage");
    }
    None
}

fn private_ca_permission(method: &Method, segments: &[&str]) -> Option<&'static str> {
    if let ["renewals", "alerts"] = segments {
        return (*method == Method::GET).then_some("platform.private_ca.certificates.read");
    }
    if let ["renewals", task_id, "recover"] = segments {
        return (*method == Method::POST && !task_id.is_empty())
            .then_some("platform.private_ca.certificates.write");
    }
    let (resource, rest) = segments.split_first()?;
    let (read, write) = match *resource {
        "trust-domains" => (
            "platform.private_ca.trust_domains.read",
            "platform.private_ca.trust_domains.write",
        ),
        "profiles" => (
            "platform.private_ca.profiles.read",
            "platform.private_ca.profiles.write",
        ),
        "issuers" => (
            "platform.private_ca.issuers.read",
            "platform.private_ca.issuers.write",
        ),
        "enrollments" => (
            "platform.private_ca.enrollments.read",
            "platform.private_ca.enrollments.write",
        ),
        "orders" => (
            "platform.private_ca.orders.read",
            "platform.private_ca.orders.write",
        ),
        "certificates" => (
            "platform.private_ca.certificates.read",
            "platform.private_ca.certificates.write",
        ),
        _ => return None,
    };
    match rest {
        [trust_domain_id, "acme", "dns-grants"]
            if !trust_domain_id.is_empty() && *method == Method::POST =>
        {
            Some(write)
        }
        [trust_domain_id, "acme", "dns-grants", grant_id]
            if !trust_domain_id.is_empty() && !grant_id.is_empty() && *method == Method::GET =>
        {
            Some(read)
        }
        [] if *method == Method::GET => Some(read),
        [] if *method == Method::POST => Some(write),
        [resource_id] if !resource_id.is_empty() && *method == Method::GET => Some(read),
        [resource_id] if !resource_id.is_empty() && *method == Method::POST => Some(write),
        [resource_id, action]
            if !resource_id.is_empty() && *method == Method::POST && *action == "disable" =>
        {
            Some(write)
        }
        [resource_id, "crl"] if !resource_id.is_empty() && *method == Method::GET => Some(read),
        [resource_id, "crl", "delivery"] if !resource_id.is_empty() && *method == Method::POST => {
            Some(read)
        }
        [resource_id, action]
            if !resource_id.is_empty() && *method == Method::POST && *action == "activate" =>
        {
            Some(write)
        }
        [resource_id, action]
            if !resource_id.is_empty() && *method == Method::POST && *action == "revoke" =>
        {
            Some(write)
        }
        [resource_id, action]
            if !resource_id.is_empty() && *method == Method::POST && *action == "delivery" =>
        {
            Some(write)
        }
        _ => None,
    }
}

fn resource_permission(method: &Method, segments: &[&str]) -> Option<&'static str> {
    match segments {
        [] if *method == Method::GET => Some("admin.resources.read"),
        [] if *method == Method::POST => Some("admin.resources.write"),
        [resource_id] if !resource_id.is_empty() && *method == Method::PUT => {
            Some("admin.resources.write")
        }
        [resource_id, "changes"] if !resource_id.is_empty() && *method == Method::GET => {
            Some("admin.resources.read")
        }
        [resource_id, "changes", version, "revert"]
            if !resource_id.is_empty() && !version.is_empty() && *method == Method::POST =>
        {
            Some("admin.resources.write")
        }
        [resource_id, "permissions"] if !resource_id.is_empty() && *method == Method::GET => {
            Some("admin.resources.read")
        }
        [resource_id, "permissions"] if !resource_id.is_empty() && *method == Method::POST => {
            Some("admin.resources.write")
        }
        [resource_id, "permissions", permission_id]
            if !resource_id.is_empty()
                && !permission_id.is_empty()
                && *method == Method::DELETE =>
        {
            Some("admin.resources.write")
        }
        _ => None,
    }
}

fn device_permission(method: &Method, segments: &[&str]) -> Option<&'static str> {
    match segments {
        [] if *method == Method::GET => Some("admin.devices.read"),
        [] if *method == Method::POST => Some("admin.devices.write"),
        [device_id] if !device_id.is_empty() && *method == Method::GET => {
            Some("admin.devices.read")
        }
        [device_id] if !device_id.is_empty() && *method == Method::PUT => {
            Some("admin.devices.write")
        }
        _ => None,
    }
}

fn abac_policy_permission(method: &Method, segments: &[&str]) -> Option<&'static str> {
    match segments {
        ["validate"] if *method == Method::POST => Some("abac.policy.validate"),
        [_, "drafts"] if *method == Method::POST => Some("abac.policy.write"),
        [_, "versions", _, "publish"] if *method == Method::POST => Some("abac.policy.publish"),
        [_, "versions", _, "rollback"] if *method == Method::POST => Some("abac.policy.rollback"),
        [_, "versions", _, "simulate"] if *method == Method::POST => Some("abac.policy.simulate"),
        [_, "evaluate"] if *method == Method::POST => Some("abac.policy.evaluate"),
        _ => None,
    }
}

fn oauth_provider_permission(method: &Method, segments: &[&str]) -> Option<&'static str> {
    match segments {
        ["providers"] if *method == Method::GET => Some("platform.oauth.providers.read"),
        ["providers"] if *method == Method::POST => Some("platform.oauth.providers.write"),
        ["providers", provider_id] if !provider_id.is_empty() && *method == Method::GET => {
            Some("platform.oauth.providers.read")
        }
        ["providers", provider_id] if !provider_id.is_empty() && *method == Method::PUT => {
            Some("platform.oauth.providers.write")
        }
        ["providers", provider_id] if !provider_id.is_empty() && *method == Method::DELETE => {
            Some("platform.oauth.providers.write")
        }
        ["accounts"] if *method == Method::GET => Some("platform.oauth.accounts.read"),
        ["link", "start", provider] if !provider.is_empty() && *method == Method::POST => {
            Some("platform.oauth.accounts.write")
        }
        ["link"] if *method == Method::POST => Some("platform.oauth.accounts.write"),
        ["unlink", provider] if !provider.is_empty() && *method == Method::DELETE => {
            Some("platform.oauth.accounts.write")
        }
        _ => None,
    }
}

fn rbac_permission(method: &Method, segments: &[&str]) -> Option<&'static str> {
    match segments {
        ["roles"] if *method == Method::GET => Some("admin.rbac.roles.read"),
        ["roles"] if *method == Method::POST => Some("admin.rbac.roles.write"),
        ["roles", _] if *method == Method::GET => Some("admin.rbac.roles.read"),
        ["roles", _] if *method == Method::PUT || *method == Method::DELETE => {
            Some("admin.rbac.roles.write")
        }
        ["roles", _, "changes"] if *method == Method::GET => Some("admin.rbac.roles.read"),
        ["roles", _, "changes", _, "revert"] if *method == Method::POST => {
            Some("admin.rbac.roles.write")
        }
        ["permissions"] if *method == Method::GET => Some("admin.rbac.permissions.read"),
        ["permissions"] if *method == Method::POST => Some("admin.rbac.permissions.write"),
        ["permissions", _] if *method == Method::GET => Some("admin.rbac.permissions.read"),
        ["permissions", _] if *method == Method::PUT || *method == Method::DELETE => {
            Some("admin.rbac.permissions.write")
        }
        ["permissions", _, "changes"] if *method == Method::GET => {
            Some("admin.rbac.permissions.read")
        }
        ["permissions", _, "changes", _, "revert"] if *method == Method::POST => {
            Some("admin.rbac.permissions.write")
        }
        ["users", _, "roles"] if *method == Method::GET => Some("admin.rbac.bindings.read"),
        ["users", _, "roles"] if *method == Method::POST => Some("admin.rbac.bindings.write"),
        ["users", _, "roles", "batch"] if *method == Method::POST => {
            Some("admin.rbac.bindings.write")
        }
        ["users", _, "roles", _] if *method == Method::DELETE => Some("admin.rbac.bindings.write"),
        ["roles", _, "permissions"] if *method == Method::GET => Some("admin.rbac.bindings.read"),
        ["roles", _, "permissions"] if *method == Method::POST => Some("admin.rbac.bindings.write"),
        ["roles", _, "permissions", "batch"] if *method == Method::POST => {
            Some("admin.rbac.bindings.write")
        }
        ["roles", _, "permissions", _] if *method == Method::DELETE => {
            Some("admin.rbac.bindings.write")
        }
        ["users", _, "permissions"] if *method == Method::GET => Some("admin.rbac.bindings.read"),
        ["users", _, "check-permission", _] if *method == Method::GET => {
            Some("admin.rbac.bindings.read")
        }
        _ => None,
    }
}

fn organization_permission(method: &Method, segments: &[&str]) -> Option<&'static str> {
    match segments {
        [] if *method == Method::GET => Some("platform.organizations.read"),
        [] if *method == Method::POST => Some("platform.organizations.write"),
        [organization_id] if !organization_id.is_empty() && *method == Method::GET => {
            Some("platform.organizations.read")
        }
        [organization_id, "status"] if !organization_id.is_empty() && *method == Method::PUT => {
            Some("platform.organizations.write")
        }
        [organization_id, "memberships"]
            if !organization_id.is_empty() && *method == Method::GET =>
        {
            Some("platform.organizations.memberships.read")
        }
        [organization_id, "memberships", principal_id]
            if !organization_id.is_empty()
                && !principal_id.is_empty()
                && *method == Method::GET =>
        {
            Some("platform.organizations.memberships.read")
        }
        [organization_id, "memberships", principal_id]
            if !organization_id.is_empty()
                && !principal_id.is_empty()
                && *method == Method::PUT =>
        {
            Some("platform.organizations.memberships.write")
        }
        [organization_id, "departments"]
            if !organization_id.is_empty() && *method == Method::GET =>
        {
            Some("platform.organizations.departments.read")
        }
        [organization_id, "departments"]
            if !organization_id.is_empty() && *method == Method::POST =>
        {
            Some("platform.organizations.departments.write")
        }
        [organization_id, "departments", department_id]
            if !organization_id.is_empty()
                && !department_id.is_empty()
                && *method == Method::PUT =>
        {
            Some("platform.organizations.departments.write")
        }
        [organization_id, "departments", department_id, "deactivate"]
            if !organization_id.is_empty()
                && !department_id.is_empty()
                && *method == Method::POST =>
        {
            Some("platform.organizations.departments.write")
        }
        [organization_id, "posts"] if !organization_id.is_empty() && *method == Method::GET => {
            Some("platform.organizations.posts.read")
        }
        [organization_id, "posts"] if !organization_id.is_empty() && *method == Method::POST => {
            Some("platform.organizations.posts.write")
        }
        [organization_id, "posts", post_id]
            if !organization_id.is_empty() && !post_id.is_empty() && *method == Method::PUT =>
        {
            Some("platform.organizations.posts.write")
        }
        [organization_id, "posts", post_id, "deactivate"]
            if !organization_id.is_empty() && !post_id.is_empty() && *method == Method::POST =>
        {
            Some("platform.organizations.posts.write")
        }
        _ => None,
    }
}

fn dictionary_permission(method: &Method, segments: &[&str]) -> Option<&'static str> {
    match segments {
        ["types"] if *method == Method::GET => Some("platform.dictionaries.types.read"),
        ["types"] if *method == Method::POST => Some("platform.dictionaries.types.write"),
        ["types", type_id] if !type_id.is_empty() && *method == Method::GET => {
            Some("platform.dictionaries.types.read")
        }
        ["types", type_id]
            if !type_id.is_empty() && (*method == Method::PUT || *method == Method::DELETE) =>
        {
            Some("platform.dictionaries.types.write")
        }
        ["types", type_id, "deactivate"] if !type_id.is_empty() && *method == Method::POST => {
            Some("platform.dictionaries.types.write")
        }
        ["data"] if *method == Method::GET => Some("platform.dictionaries.data.read"),
        ["data"] if *method == Method::POST => Some("platform.dictionaries.data.write"),
        ["data", data_id] if !data_id.is_empty() && *method == Method::GET => {
            Some("platform.dictionaries.data.read")
        }
        ["data", data_id]
            if !data_id.is_empty() && (*method == Method::PUT || *method == Method::DELETE) =>
        {
            Some("platform.dictionaries.data.write")
        }
        ["data", data_id, "deactivate"] if !data_id.is_empty() && *method == Method::POST => {
            Some("platform.dictionaries.data.write")
        }
        ["cache", "refresh"] if *method == Method::POST => {
            Some("platform.dictionaries.cache.write")
        }
        _ => None,
    }
}

fn config_entry_permission(method: &Method, segments: &[&str]) -> Option<&'static str> {
    match segments {
        [] if *method == Method::GET => Some("platform.config.entries.read"),
        [] if *method == Method::POST => Some("platform.config.entries.write"),
        [key] if !key.is_empty() && *method == Method::GET => Some("platform.config.entries.read"),
        [key] if !key.is_empty() && (*method == Method::PUT || *method == Method::DELETE) => {
            Some("platform.config.entries.write")
        }
        [key, "deactivate"] if !key.is_empty() && *method == Method::POST => {
            Some("platform.config.entries.write")
        }
        ["cache", "refresh"] if *method == Method::POST => {
            Some("platform.config.entries.cache.write")
        }
        _ => None,
    }
}

fn file_permission(method: &Method, segments: &[&str]) -> Option<&'static str> {
    match segments {
        [] if *method == Method::GET => Some("platform.files.read"),
        [] if *method == Method::POST => Some("platform.files.write"),
        [file_id] if !file_id.is_empty() && *method == Method::GET => Some("platform.files.read"),
        [file_id] if !file_id.is_empty() && *method == Method::DELETE => {
            Some("platform.files.write")
        }
        [file_id, "content"] if !file_id.is_empty() && *method == Method::GET => {
            Some("platform.files.read")
        }
        _ => None,
    }
}

fn notice_permission(method: &Method, segments: &[&str]) -> Option<&'static str> {
    match segments {
        [] if *method == Method::GET => Some("platform.notices.read"),
        [] if *method == Method::POST => Some("platform.notices.write"),
        [notice_id] if !notice_id.is_empty() && *method == Method::GET => {
            Some("platform.notices.read")
        }
        [notice_id] if !notice_id.is_empty() && *method == Method::PUT => {
            Some("platform.notices.write")
        }
        [notice_id] if !notice_id.is_empty() && *method == Method::DELETE => {
            Some("platform.notices.write")
        }
        [notice_id, "publish"] | [notice_id, "archive"]
            if !notice_id.is_empty() && *method == Method::POST =>
        {
            Some("platform.notices.publish")
        }
        _ => None,
    }
}

fn principal_permission(method: &Method, segments: &[&str]) -> Option<&'static str> {
    match segments {
        [] | [_] if *method == Method::GET => Some("admin.principals.read"),
        [_, "api-keys"] if *method == Method::GET => Some("admin.principals.read"),
        [_, "api-keys"] if *method == Method::POST => Some("admin.principals.write"),
        [_, "api-keys", _, "rotate"] if *method == Method::POST => Some("admin.principals.write"),
        [_, "api-keys", _] if *method == Method::DELETE => Some("admin.principals.write"),
        [_, "roles"] if *method == Method::GET => Some("admin.rbac.bindings.read"),
        [_, "roles"] if *method == Method::POST => Some("admin.rbac.bindings.write"),
        [_, "roles", _] if *method == Method::DELETE => Some("admin.rbac.bindings.write"),
        [_, "effective-permissions"] if *method == Method::GET => Some("admin.rbac.bindings.read"),
        [_, "refresh-sessions"] if *method == Method::GET => Some("admin.sessions.read"),
        [_, "refresh-sessions"] if *method == Method::DELETE => Some("admin.sessions.write"),
        [_, "refresh-sessions", _] if *method == Method::DELETE => Some("admin.sessions.write"),
        _ => None,
    }
}

fn audit_permission(method: &Method, segments: &[&str]) -> Option<&'static str> {
    match segments {
        [] if *method == Method::GET => Some("admin.audit.read"),
        ["cleanup"] if *method == Method::POST => Some("admin.audit.write"),
        _ => None,
    }
}

fn monitoring_permission(method: &Method, segments: &[&str]) -> Option<&'static str> {
    match segments {
        ["audit-logs"] | ["summary"] if *method == Method::GET => Some("admin.audit.read"),
        _ => None,
    }
}

fn scheduler_permission(method: &Method, segments: &[&str]) -> Option<&'static str> {
    match segments {
        ["catalog"] if *method == Method::GET => Some("platform.scheduler.catalog.read"),
        ["tasks"] if *method == Method::POST => Some("platform.scheduler.tasks.write"),
        ["tasks", _] if *method == Method::GET => Some("platform.scheduler.tasks.read"),
        ["tasks", _, "cancel"] if *method == Method::POST => {
            Some("platform.scheduler.tasks.cancel")
        }
        _ => None,
    }
}

fn customer_support_grant_permission(method: &Method, segments: &[&str]) -> Option<&'static str> {
    match segments {
        [] if *method == Method::GET => Some("platform.customer_support.grants.read"),
        [] if *method == Method::POST => Some("platform.customer_support.grants.write"),
        [_] if *method == Method::DELETE => Some("platform.customer_support.grants.write"),
        _ => None,
    }
}

fn entitlement_permission(method: &Method, segments: &[&str]) -> Option<&'static str> {
    match segments {
        [] if *method == Method::GET => Some("platform.entitlements.read"),
        [] if *method == Method::POST => Some("platform.entitlements.write"),
        [_] if *method == Method::GET => Some("platform.entitlements.read"),
        [_] if *method == Method::PUT => Some("platform.entitlements.write"),
        _ => None,
    }
}

fn quota_permission(method: &Method, segments: &[&str]) -> Option<&'static str> {
    match segments {
        [] if *method == Method::GET => Some("platform.quotas.read"),
        [] if *method == Method::POST => Some("platform.quotas.write"),
        [_] if *method == Method::GET => Some("platform.quotas.read"),
        [_] if *method == Method::PUT => Some("platform.quotas.write"),
        _ => None,
    }
}

fn session_permission(method: &Method, segments: &[&str]) -> Option<&'static str> {
    match segments {
        [] if *method == Method::GET => Some("admin.sessions.read"),
        [_] if *method == Method::DELETE => Some("admin.sessions.write"),
        _ => None,
    }
}

fn user_admin_permission(method: &Method, segments: &[&str]) -> Option<&'static str> {
    match segments {
        [] if *method == Method::GET => Some("admin.users.read"),
        [] if *method == Method::POST => Some("admin.users.write"),
        ["provision"] if *method == Method::POST => Some("admin.users.write"),
        [_, "effective-permissions"] if *method == Method::GET => Some("admin.users.read"),
        ["migrations", "import"] if *method == Method::POST => Some("admin.users.write"),
        ["migrations", "jobs"] if *method == Method::POST => Some("admin.users.write"),
        ["migrations", "jobs", _] if *method == Method::GET => Some("admin.users.read"),
        [_, "reset-password"] | [_, "verify-email"] if *method == Method::POST => {
            Some("admin.users.write")
        }
        [_] if *method == Method::GET => Some("admin.users.read"),
        [_] if *method == Method::PUT || *method == Method::DELETE => Some("admin.users.write"),
        _ => None,
    }
}

fn tabular_user_permission(method: &Method, segments: &[&str]) -> Option<&'static str> {
    match segments {
        ["import"] if *method == Method::POST => Some("platform.users.import"),
        ["export"] if *method == Method::GET => Some("platform.users.export"),
        _ => None,
    }
}

/// 权限检查中间件
pub async fn require_permission(
    State(state): State<AppState>,
    required_permission: String,
    request: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    let claims = request
        .extensions()
        .get::<Claims>()
        .ok_or(StatusCode::UNAUTHORIZED)?;

    let user_id = claims.uid.as_deref().unwrap_or(&claims.sub);

    let db = match state.db.as_deref() {
        Some(db) => db,
        None => {
            let body = Json(json!({
                "success": false,
                "error": "Database not initialized",
            }));
            let response = (StatusCode::INTERNAL_SERVER_ERROR, body).into_response();
            return Ok(response);
        }
    };

    // 检查用户是否有所需权限
    match user_has_permission(db, user_id, &required_permission).await {
        Ok(true) => Ok(next.run(request).await),
        Ok(false) => {
            let body = Json(json!({
                "success": false,
                "error": format!("Insufficient permissions. Required: {}", required_permission)
            }));
            let response = (StatusCode::FORBIDDEN, body).into_response();
            Ok(response)
        }
        Err(_) => {
            let body = Json(json!({
                "success": false,
                "error": "Internal server error"
            }));
            let response = (StatusCode::INTERNAL_SERVER_ERROR, body).into_response();
            Ok(response)
        }
    }
}

/// 创建需要特定权限的中间件
#[allow(clippy::type_complexity)]
pub fn permission_middleware(
    permission: &str,
) -> impl Fn(
    State<AppState>,
    Request<Body>,
    Next,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Response, StatusCode>> + Send>,
> + Clone {
    let permission = permission.to_string();
    move |state, request, next| {
        let permission = permission.clone();
        Box::pin(require_permission(state, permission, request, next))
    }
}

#[cfg(test)]
mod operation_permission_tests {
    use super::admin_permission_for_request;
    use axum::http::Method;

    #[test]
    fn maps_registered_rbac_writes() {
        assert_eq!(
            admin_permission_for_request(&Method::POST, "/api/rbac/roles"),
            Some("admin.rbac.roles.write")
        );
        assert_eq!(
            admin_permission_for_request(&Method::DELETE, "/api/rbac/users/u/roles/r"),
            Some("admin.rbac.bindings.write")
        );
        assert_eq!(
            admin_permission_for_request(&Method::GET, "/api/rbac/roles"),
            Some("admin.rbac.roles.read")
        );
    }

    #[test]
    fn maps_private_ca_crl_metadata_to_trust_domain_read_permission() {
        assert_eq!(
            admin_permission_for_request(
                &Method::GET,
                "/v1/admin/private-ca/trust-domains/domain-id/crl"
            ),
            Some("platform.private_ca.trust_domains.read")
        );
        assert_eq!(
            admin_permission_for_request(
                &Method::POST,
                "/v1/admin/private-ca/trust-domains/domain-id/crl"
            ),
            None
        );
        assert_eq!(
            admin_permission_for_request(
                &Method::POST,
                "/v1/admin/private-ca/trust-domains/domain-id/crl/delivery"
            ),
            Some("platform.private_ca.trust_domains.read")
        );
    }

    #[test]
    fn maps_registered_organization_writes_and_rejects_method_mismatch() {
        assert_eq!(
            admin_permission_for_request(&Method::POST, "/v1/admin/organizations"),
            Some("platform.organizations.write")
        );
        assert_eq!(
            admin_permission_for_request(
                &Method::PUT,
                "/v1/admin/organizations/org/memberships/principal"
            ),
            Some("platform.organizations.memberships.write")
        );
        assert_eq!(
            admin_permission_for_request(&Method::POST, "/v1/admin/organizations/org/status"),
            None
        );
        assert_eq!(
            admin_permission_for_request(&Method::POST, "/v1/admin/organizations/org/departments"),
            Some("platform.organizations.departments.write")
        );
    }

    #[test]
    fn maps_global_dictionary_reads_writes_and_refresh() {
        let cases = [
            (
                Method::GET,
                "/v1/admin/dictionaries/types",
                "platform.dictionaries.types.read",
            ),
            (
                Method::POST,
                "/v1/admin/dictionaries/types",
                "platform.dictionaries.types.write",
            ),
            (
                Method::GET,
                "/v1/admin/dictionaries/types/type-id",
                "platform.dictionaries.types.read",
            ),
            (
                Method::PUT,
                "/v1/admin/dictionaries/types/type-id",
                "platform.dictionaries.types.write",
            ),
            (
                Method::DELETE,
                "/v1/admin/dictionaries/types/type-id",
                "platform.dictionaries.types.write",
            ),
            (
                Method::POST,
                "/v1/admin/dictionaries/types/type-id/deactivate",
                "platform.dictionaries.types.write",
            ),
            (
                Method::GET,
                "/v1/admin/dictionaries/data",
                "platform.dictionaries.data.read",
            ),
            (
                Method::POST,
                "/v1/admin/dictionaries/data",
                "platform.dictionaries.data.write",
            ),
            (
                Method::GET,
                "/v1/admin/dictionaries/data/data-id",
                "platform.dictionaries.data.read",
            ),
            (
                Method::PUT,
                "/v1/admin/dictionaries/data/data-id",
                "platform.dictionaries.data.write",
            ),
            (
                Method::DELETE,
                "/v1/admin/dictionaries/data/data-id",
                "platform.dictionaries.data.write",
            ),
            (
                Method::POST,
                "/v1/admin/dictionaries/data/data-id/deactivate",
                "platform.dictionaries.data.write",
            ),
            (
                Method::POST,
                "/v1/admin/dictionaries/cache/refresh",
                "platform.dictionaries.cache.write",
            ),
        ];
        for (method, path, expected) in cases {
            assert_eq!(admin_permission_for_request(&method, path), Some(expected));
        }
        assert_eq!(
            admin_permission_for_request(&Method::PATCH, "/v1/admin/dictionaries/types"),
            None
        );
    }

    #[test]
    fn maps_global_config_entry_reads_writes_and_refresh() {
        let cases = [
            (
                Method::GET,
                "/v1/admin/config/entries",
                "platform.config.entries.read",
            ),
            (
                Method::POST,
                "/v1/admin/config/entries",
                "platform.config.entries.write",
            ),
            (
                Method::GET,
                "/v1/admin/config/entries/app.name",
                "platform.config.entries.read",
            ),
            (
                Method::PUT,
                "/v1/admin/config/entries/app.name",
                "platform.config.entries.write",
            ),
            (
                Method::DELETE,
                "/v1/admin/config/entries/app.name",
                "platform.config.entries.write",
            ),
            (
                Method::POST,
                "/v1/admin/config/entries/app.name/deactivate",
                "platform.config.entries.write",
            ),
            (
                Method::POST,
                "/v1/admin/config/entries/cache/refresh",
                "platform.config.entries.cache.write",
            ),
        ];
        for (method, path, expected) in cases {
            assert_eq!(admin_permission_for_request(&method, path), Some(expected));
        }
        assert_eq!(
            admin_permission_for_request(&Method::PATCH, "/v1/admin/config/entries"),
            None
        );
    }

    #[test]
    fn maps_platform_file_import_export_and_delete() {
        let cases = [
            (Method::GET, "/v1/admin/files", "platform.files.read"),
            (Method::POST, "/v1/admin/files", "platform.files.write"),
            (
                Method::GET,
                "/v1/admin/files/file-id",
                "platform.files.read",
            ),
            (
                Method::GET,
                "/v1/admin/files/file-id/content",
                "platform.files.read",
            ),
            (
                Method::DELETE,
                "/v1/admin/files/file-id",
                "platform.files.write",
            ),
        ];
        for (method, path, expected) in cases {
            assert_eq!(admin_permission_for_request(&method, path), Some(expected));
        }
        assert_eq!(
            admin_permission_for_request(&Method::PUT, "/v1/admin/files/file-id"),
            None
        );
    }

    #[test]
    fn maps_excel_compatible_tabular_user_import_and_export() {
        assert_eq!(
            admin_permission_for_request(&Method::POST, "/v1/admin/users/tabular/import"),
            Some("platform.users.import")
        );
        assert_eq!(
            admin_permission_for_request(&Method::GET, "/v1/admin/users/tabular/export"),
            Some("platform.users.export")
        );
        assert_eq!(
            admin_permission_for_request(&Method::PUT, "/v1/admin/users/tabular/import"),
            None
        );
    }

    #[test]
    fn maps_platform_notice_lifecycle_routes() {
        let cases = [
            (Method::GET, "/v1/admin/notices", "platform.notices.read"),
            (Method::POST, "/v1/admin/notices", "platform.notices.write"),
            (
                Method::GET,
                "/v1/admin/notices/notice-id",
                "platform.notices.read",
            ),
            (
                Method::PUT,
                "/v1/admin/notices/notice-id",
                "platform.notices.write",
            ),
            (
                Method::POST,
                "/v1/admin/notices/notice-id/publish",
                "platform.notices.publish",
            ),
            (
                Method::POST,
                "/v1/admin/notices/notice-id/archive",
                "platform.notices.publish",
            ),
            (
                Method::DELETE,
                "/v1/admin/notices/notice-id",
                "platform.notices.write",
            ),
        ];
        for (method, path, expected) in cases {
            assert_eq!(admin_permission_for_request(&method, path), Some(expected));
        }
    }

    #[test]
    fn maps_registered_admin_read_and_write_routes() {
        let cases = [
            (Method::GET, "/v1/admin/users", "admin.users.read"),
            (Method::POST, "/v1/admin/users", "admin.users.write"),
            (
                Method::POST,
                "/v1/admin/abac/policies/validate",
                "abac.policy.validate",
            ),
            (
                Method::POST,
                "/v1/admin/abac/policies/policy-id/drafts",
                "abac.policy.write",
            ),
            (
                Method::POST,
                "/v1/admin/abac/policies/policy-id/versions/3/publish",
                "abac.policy.publish",
            ),
            (
                Method::POST,
                "/v1/admin/abac/policies/policy-id/versions/3/rollback",
                "abac.policy.rollback",
            ),
            (
                Method::POST,
                "/v1/admin/abac/policies/policy-id/versions/3/simulate",
                "abac.policy.simulate",
            ),
            (
                Method::POST,
                "/v1/admin/abac/policies/policy-id/evaluate",
                "abac.policy.evaluate",
            ),
            (Method::POST, "/v1/admin/blacklist", "admin.blacklist.write"),
            (
                Method::POST,
                "/v1/admin/audit-logs/cleanup",
                "admin.audit.write",
            ),
            (Method::GET, "/v1/admin/clients", "admin.clients.read"),
            (Method::POST, "/v1/admin/clients", "admin.clients.write"),
            (
                Method::PUT,
                "/v1/admin/clients/client-id",
                "admin.clients.write",
            ),
            (Method::GET, "/v1/admin/resources", "admin.resources.read"),
            (Method::POST, "/v1/admin/resources", "admin.resources.write"),
            (
                Method::PUT,
                "/v1/admin/resources/resource-id",
                "admin.resources.write",
            ),
            (
                Method::GET,
                "/v1/admin/resources/resource-id/changes",
                "admin.resources.read",
            ),
            (
                Method::POST,
                "/v1/admin/resources/resource-id/changes/3/revert",
                "admin.resources.write",
            ),
            (
                Method::GET,
                "/v1/admin/resources/resource-id/permissions",
                "admin.resources.read",
            ),
            (
                Method::POST,
                "/v1/admin/resources/resource-id/permissions",
                "admin.resources.write",
            ),
            (
                Method::DELETE,
                "/v1/admin/resources/resource-id/permissions/permission-id",
                "admin.resources.write",
            ),
            (
                Method::DELETE,
                "/v1/admin/users/user-id",
                "admin.users.write",
            ),
            (
                Method::GET,
                "/v1/admin/principals/principal-id/refresh-sessions",
                "admin.sessions.read",
            ),
            (
                Method::DELETE,
                "/v1/admin/refresh-sessions/session-id",
                "admin.sessions.write",
            ),
            (
                Method::GET,
                "/v1/admin/authorization-audit-logs",
                "admin.audit.read",
            ),
            (
                Method::POST,
                "/v1/admin/authorization-audit-logs/cleanup",
                "admin.audit.write",
            ),
            (
                Method::POST,
                "/v1/admin/security/jwt-keys/rotate",
                "platform.jwt.manage",
            ),
            (
                Method::POST,
                "/v1/admin/security/jwt-keys/retire",
                "platform.jwt.manage",
            ),
            (
                Method::POST,
                "/v1/admin/security/jwt-keys/rollback",
                "platform.jwt.manage",
            ),
            (
                Method::POST,
                "/v1/admin/services/service-id/rotate-secret",
                "platform.services.write",
            ),
            (Method::GET, "/v1/admin/services", "platform.services.read"),
            (
                Method::POST,
                "/v1/admin/services",
                "platform.services.write",
            ),
            (
                Method::GET,
                "/v1/admin/services/service-id",
                "platform.services.read",
            ),
            (
                Method::PUT,
                "/v1/admin/services/service-id",
                "platform.services.write",
            ),
            (
                Method::GET,
                "/v1/admin/oidc/clients",
                "platform.oidc.clients.read",
            ),
            (
                Method::POST,
                "/v1/admin/oidc/clients",
                "platform.oidc.clients.write",
            ),
            (
                Method::GET,
                "/v1/admin/oidc/clients/client-id",
                "platform.oidc.clients.read",
            ),
            (
                Method::PUT,
                "/v1/admin/oidc/clients/client-id",
                "platform.oidc.clients.write",
            ),
            (
                Method::GET,
                "/api/oauth/providers/provider-id",
                "platform.oauth.providers.read",
            ),
            (
                Method::PUT,
                "/api/oauth/providers/provider-id",
                "platform.oauth.providers.write",
            ),
            (
                Method::DELETE,
                "/api/oauth/providers/provider-id",
                "platform.oauth.providers.write",
            ),
            (
                Method::GET,
                "/api/oauth/providers",
                "platform.oauth.providers.read",
            ),
            (
                Method::POST,
                "/api/oauth/providers",
                "platform.oauth.providers.write",
            ),
            (
                Method::GET,
                "/api/oauth/accounts",
                "platform.oauth.accounts.read",
            ),
            (
                Method::POST,
                "/api/oauth/link/start/provider",
                "platform.oauth.accounts.write",
            ),
            (
                Method::POST,
                "/api/oauth/link",
                "platform.oauth.accounts.write",
            ),
            (
                Method::DELETE,
                "/api/oauth/unlink/provider",
                "platform.oauth.accounts.write",
            ),
            (Method::GET, "/v1/admin/devices", "admin.devices.read"),
            (Method::POST, "/v1/admin/devices", "admin.devices.write"),
            (
                Method::GET,
                "/v1/admin/devices/device-id",
                "admin.devices.read",
            ),
            (
                Method::PUT,
                "/v1/admin/devices/device-id",
                "admin.devices.write",
            ),
            (
                Method::GET,
                "/v1/admin/identity-sources",
                "platform.identity_sources.read",
            ),
            (
                Method::POST,
                "/v1/admin/identity-sources",
                "platform.identity_sources.write",
            ),
            (
                Method::POST,
                "/v1/admin/identity-sources/source-id/oidc/discover",
                "platform.identity_sources.read",
            ),
            (
                Method::GET,
                "/v1/admin/identity-sources/source-id/links",
                "platform.identity_sources.read",
            ),
            (
                Method::GET,
                "/v1/admin/identity-sources/source-id",
                "platform.identity_sources.read",
            ),
            (
                Method::PUT,
                "/v1/admin/identity-sources/source-id",
                "platform.identity_sources.write",
            ),
            (
                Method::DELETE,
                "/v1/admin/identity-sources/source-id/links/user-id",
                "platform.identity_sources.write",
            ),
            (
                Method::GET,
                "/v1/admin/principals/principal-id/api-keys",
                "admin.principals.read",
            ),
            (
                Method::POST,
                "/v1/admin/principals/principal-id/api-keys",
                "admin.principals.write",
            ),
            (
                Method::POST,
                "/v1/admin/principals/principal-id/api-keys/key-id/rotate",
                "admin.principals.write",
            ),
            (
                Method::DELETE,
                "/v1/admin/principals/principal-id/api-keys/key-id",
                "admin.principals.write",
            ),
        ];
        for (method, path, expected) in cases {
            assert_eq!(admin_permission_for_request(&method, path), Some(expected));
        }
    }

    #[test]
    fn maps_customer_support_admin_routes() {
        let cases = [
            (
                Method::GET,
                "/v1/admin/customer-support-grants",
                "platform.customer_support.grants.read",
            ),
            (
                Method::POST,
                "/v1/admin/customer-support-grants",
                "platform.customer_support.grants.write",
            ),
            (
                Method::DELETE,
                "/v1/admin/customer-support-grants/grant-id",
                "platform.customer_support.grants.write",
            ),
            (
                Method::GET,
                "/v1/admin/customer-support-audit-logs",
                "platform.customer_support.audit.read",
            ),
        ];
        for (method, path, expected) in cases {
            assert_eq!(admin_permission_for_request(&method, path), Some(expected));
        }
        assert_eq!(
            admin_permission_for_request(
                &Method::PUT,
                "/v1/admin/customer-support-grants/grant-id"
            ),
            None
        );
    }

    #[test]
    fn maps_entitlement_admin_routes() {
        let cases = [
            (
                Method::GET,
                "/v1/admin/entitlements",
                "platform.entitlements.read",
            ),
            (
                Method::POST,
                "/v1/admin/entitlements",
                "platform.entitlements.write",
            ),
            (
                Method::GET,
                "/v1/admin/entitlements/entitlement-id",
                "platform.entitlements.read",
            ),
            (
                Method::PUT,
                "/v1/admin/entitlements/entitlement-id",
                "platform.entitlements.write",
            ),
        ];
        for (method, path, expected) in cases {
            assert_eq!(admin_permission_for_request(&method, path), Some(expected));
        }
        assert_eq!(
            admin_permission_for_request(&Method::DELETE, "/v1/admin/entitlements/entitlement-id"),
            None
        );
    }
}
