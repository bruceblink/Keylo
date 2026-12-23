//! K4 API registry coverage checks that stay independent from registry
//! implementation tests.
//!
//! These tests verify that each active entry names a real source declaration,
//! records runtime policy evidence, and preserves explicit public protocol
//! permissions.

use axum::http::Method;
use keylo::api_registry::{candidate_registry, AccessType, HttpMethod, RegistryStatus};
use keylo::middleware::rbac::admin_permission_for_request;
use keylo::operation_pdp::{
    access_type_for_request, evaluate, evaluate_registered_boundary, http_method,
    OperationPdpError, OperationRequest,
};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

#[test]
fn every_candidate_names_a_live_route_declaration() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));

    for entry in &registry.entries {
        let source_path = root.join(&entry.source_path);
        let source = fs::read_to_string(&source_path)
            .unwrap_or_else(|error| panic!("read {}: {error}", entry.source_path));
        let source_path_template = entry
            .path_template
            .strip_prefix(&entry.mount_prefix)
            .filter(|path| path.starts_with('/'))
            .unwrap_or(&entry.path_template);
        assert!(
            source.contains(source_path_template),
            "{} must retain path template {} in {}",
            entry.operation_id,
            source_path_template,
            entry.source_path
        );
        assert!(
            source.contains(&entry.route_declaration),
            "{} must retain route declaration {} in {}",
            entry.operation_id,
            entry.route_declaration,
            entry.source_path
        );
    }
}

#[test]
fn missing_route_declaration_is_rejected_before_registry_use() {
    let mut registry = candidate_registry().expect("candidate registry must validate");
    registry.entries[0].route_declaration = "get(route_that_was_removed)".to_owned();

    let error = registry
        .validate()
        .expect_err("a declaration absent from the source must fail validation");
    assert!(error.to_string().contains("route declaration"));
}

#[test]
fn duplicate_operation_and_method_path_entries_are_rejected() {
    let mut duplicate_operation = candidate_registry().expect("candidate registry must validate");
    duplicate_operation.entries[1].operation_id =
        duplicate_operation.entries[0].operation_id.clone();
    let error = duplicate_operation
        .validate()
        .expect_err("operation_id must be unique");
    assert!(error.to_string().contains("duplicate operation_id"));

    let mut duplicate_method_path = candidate_registry().expect("candidate registry must validate");
    duplicate_method_path.entries[1].path_template =
        duplicate_method_path.entries[0].path_template.clone();
    duplicate_method_path.entries[1].method = duplicate_method_path.entries[0].method;
    let error = duplicate_method_path
        .validate()
        .expect_err("method/path_template must be unique");
    assert!(error.to_string().contains("duplicate method/path_template"));
}

#[test]
fn public_and_protocol_candidates_are_active_with_explicit_protocol_policy() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let public_entries = registry
        .entries
        .iter()
        .filter(|entry| entry.access_type.as_str() == "public")
        .collect::<Vec<_>>();

    assert!(
        !public_entries.is_empty(),
        "public candidates must be explicit"
    );
    let operation_ids = public_entries
        .iter()
        .map(|entry| entry.operation_id.as_str())
        .collect::<HashSet<_>>();
    assert!(operation_ids.contains("public.health.read"));
    assert!(operation_ids.contains("public.metrics.read"));
    assert!(operation_ids.contains("public.readiness.read"));
    assert!(operation_ids.contains("platform.mode.read"));
    assert!(operation_ids.contains("auth.token.issue"));
    assert!(operation_ids.contains("service.token.issue"));
    assert!(operation_ids.contains("oidc.discovery"));
    assert!(operation_ids.contains("identity.upstream.callback"));
    assert!(operation_ids.contains("oauth.callback"));

    for entry in public_entries {
        assert_eq!(entry.status, RegistryStatus::Active);
        assert_eq!(entry.runtime_policy, "public_protocol_handler_check");
        assert!(
            entry.required_permissions.is_empty(),
            "public route {} must not receive an implicit permission",
            entry.operation_id
        );
        assert_eq!(entry.organization_scope.as_str(), "none");
        assert!(
            entry.application_scope == "none" || entry.application_scope == "client",
            "unexpected public application scope for {}",
            entry.operation_id
        );
    }
}

#[test]
fn platform_mode_route_has_explicit_protocol_policy() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entry = registry
        .find_by_operation_id("platform.mode.read")
        .expect("platform mode operation must be registered");

    assert_eq!(entry.method, HttpMethod::Get);
    assert_eq!(entry.path_template, "/v1/platform/mode");
    assert_eq!(entry.access_type, AccessType::Public);
    assert!(entry.required_permissions.is_empty());
    assert_eq!(entry.organization_scope.as_str(), "none");
    assert_eq!(entry.application_scope, "none");
    assert_eq!(entry.handler_module, "src/routes/account.rs");
    assert_eq!(entry.mount_constructor, "account_routes");
    assert_eq!(entry.route_declaration, "get(platform_mode)");
    assert_eq!(entry.runtime_policy, "public_protocol_handler_check");
    assert_eq!(entry.status, RegistryStatus::Active);
}

#[test]
fn infrastructure_public_routes_have_explicit_protocol_policy() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let expected = [
        ("public.metrics.read", "/metrics", "get(metrics)"),
        ("public.readiness.read", "/readyz", "get(readyz)"),
    ];

    let entries = registry
        .entries
        .iter()
        .filter(|entry| {
            entry.handler_module == "src/startup.rs"
                && entry.mount_constructor == "base_public_routes"
                && matches!(entry.path_template.as_str(), "/metrics" | "/readyz")
        })
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), expected.len());

    for (operation_id, path, route_declaration) in expected {
        let entry = registry
            .find_by_operation_id(operation_id)
            .unwrap_or_else(|| panic!("{operation_id} must be registered"));
        assert_eq!(entry.method, HttpMethod::Get);
        assert_eq!(entry.path_template, path);
        assert_eq!(entry.access_type, AccessType::Public);
        assert!(entry.required_permissions.is_empty());
        assert_eq!(entry.organization_scope.as_str(), "none");
        assert_eq!(entry.application_scope, "none");
        assert_eq!(entry.handler_module, "src/startup.rs");
        assert_eq!(entry.mount_constructor, "base_public_routes");
        assert_eq!(entry.route_declaration, route_declaration);
        assert_eq!(entry.runtime_policy, "public_protocol_handler_check");
        assert_eq!(entry.status, RegistryStatus::Active);
    }
}

#[test]
fn service_token_issue_has_explicit_protocol_policy() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entry = registry
        .find_by_operation_id("service.token.issue")
        .expect("service token issue operation must be registered");

    assert_eq!(entry.method, HttpMethod::Post);
    assert_eq!(entry.path_template, "/v1/service/token");
    assert_eq!(entry.access_type, AccessType::Public);
    assert!(entry.required_permissions.is_empty());
    assert_eq!(entry.organization_scope.as_str(), "none");
    assert_eq!(entry.application_scope, "client");
    assert_eq!(entry.handler_module, "src/routes/service.rs");
    assert_eq!(entry.mount_constructor, "service_public_routes");
    assert_eq!(entry.route_declaration, "post(service_token)");
    assert_eq!(entry.runtime_policy, "public_protocol_handler_check");
    assert_eq!(entry.status, RegistryStatus::Active);
}

#[test]
fn service_integration_route_has_explicit_policy_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entry = registry
        .find_by_operation_id("service.auth.introspect")
        .expect("service integration operation must be registered");

    assert_eq!(entry.method, HttpMethod::Post);
    assert_eq!(entry.path_template, "/v1/auth/introspect");
    assert_eq!(entry.access_type, AccessType::Service);
    assert!(entry.required_permissions.is_empty());
    assert_eq!(entry.organization_scope.as_str(), "none");
    assert_eq!(entry.application_scope, "service");
    assert_eq!(entry.handler_module, "src/routes/auth.rs");
    assert_eq!(entry.mount_constructor, "service_integration_routes");
    assert_eq!(entry.route_declaration, "post(auth_introspect)");
    assert_eq!(entry.runtime_policy, "service_integration_middleware");
    assert_eq!(entry.status, RegistryStatus::Active);

    let decision = evaluate_registered_boundary(OperationRequest {
        method: HttpMethod::Post,
        path: "/v1/auth/introspect",
        access_type: Some(AccessType::Service),
        application_scope: Some("service"),
        organization_id: None,
        permissions: &[],
    })
    .expect("service integration boundary must resolve")
    .expect("service integration operation must be registered");
    assert_eq!(decision.operation_id, "service.auth.introspect");

    let error = evaluate_registered_boundary(OperationRequest {
        method: HttpMethod::Post,
        path: "/v1/auth/introspect",
        access_type: Some(AccessType::Authenticated),
        application_scope: Some("client"),
        organization_id: None,
        permissions: &[],
    })
    .expect_err("service integration must reject a normal authenticated boundary");
    assert_eq!(error.to_string(), "operation_access_type_mismatch");
}

#[test]
fn oidc_public_routes_have_explicit_protocol_policy() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let expected = [
        (
            "oidc.authorize",
            HttpMethod::Get,
            "/v1/oidc/authorize",
            "get(oidc::authorize)",
        ),
        (
            "oidc.login",
            HttpMethod::Post,
            "/v1/oidc/login",
            "post(oidc::login)",
        ),
        (
            "oidc.consent",
            HttpMethod::Post,
            "/v1/oidc/consent",
            "post(oidc::consent)",
        ),
        (
            "oidc.logout",
            HttpMethod::Post,
            "/v1/oidc/logout",
            "post(oidc::logout)",
        ),
        (
            "oidc.token",
            HttpMethod::Post,
            "/v1/oidc/token",
            "post(oidc::token)",
        ),
        (
            "oidc.userinfo",
            HttpMethod::Get,
            "/v1/oidc/userinfo",
            "get(oidc::userinfo)",
        ),
        (
            "oidc.discovery",
            HttpMethod::Get,
            "/.well-known/openid-configuration",
            "get(oidc::discovery)",
        ),
    ];

    let entries = registry
        .entries
        .iter()
        .filter(|entry| entry.operation_id.starts_with("oidc."))
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), expected.len());

    for (operation_id, method, path, route_declaration) in expected {
        let entry = registry
            .find_by_operation_id(operation_id)
            .unwrap_or_else(|| panic!("{operation_id} must be registered"));
        assert_eq!(entry.method, method);
        assert_eq!(entry.path_template, path);
        assert_eq!(entry.access_type, AccessType::Public);
        assert!(entry.required_permissions.is_empty());
        assert_eq!(entry.organization_scope.as_str(), "none");
        assert_eq!(entry.application_scope, "client");
        assert_eq!(entry.handler_module, "src/routes/oidc.rs");
        assert_eq!(entry.mount_constructor, "public_routes");
        assert_eq!(entry.route_declaration, route_declaration);
        assert_eq!(entry.runtime_policy, "public_protocol_handler_check");
        assert_eq!(entry.status, RegistryStatus::Active);
    }
}

#[test]
fn identity_public_routes_have_explicit_protocol_policy() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let expected = [
        (
            "identity.upstream.login",
            HttpMethod::Get,
            "/v1/upstream/oidc/{source_name}/login",
            "get(begin_oidc_upstream_login)",
        ),
        (
            "identity.upstream.callback",
            HttpMethod::Get,
            "/v1/upstream/oidc/callback",
            "get(complete_oidc_upstream_login)",
        ),
    ];

    let entries = registry
        .entries
        .iter()
        .filter(|entry| {
            entry.handler_module == "src/routes/identity.rs"
                && entry.mount_constructor == "identity_public_routes"
        })
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), expected.len());

    for (operation_id, method, path, route_declaration) in expected {
        let entry = registry
            .find_by_operation_id(operation_id)
            .unwrap_or_else(|| panic!("{operation_id} must be registered"));
        assert_eq!(entry.method, method);
        assert_eq!(entry.path_template, path);
        assert_eq!(entry.access_type, AccessType::Public);
        assert!(entry.required_permissions.is_empty());
        assert_eq!(entry.organization_scope.as_str(), "none");
        assert_eq!(entry.application_scope, "client");
        assert_eq!(entry.handler_module, "src/routes/identity.rs");
        assert_eq!(entry.mount_constructor, "identity_public_routes");
        assert_eq!(entry.route_declaration, route_declaration);
        assert_eq!(entry.runtime_policy, "public_protocol_handler_check");
        assert_eq!(entry.status, RegistryStatus::Active);
    }
}

#[test]
fn identity_self_routes_have_explicit_user_policy_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let expected = [
        (
            "user.identity_sources.links.list",
            HttpMethod::Get,
            "/v1/user/identity-sources/links",
            "get(list_my_oidc_upstream_identities)",
        ),
        (
            "user.identity_sources.unlink",
            HttpMethod::Delete,
            "/v1/user/identity-sources/{source_id}/link",
            "delete(unlink_oidc_upstream_identity)",
        ),
    ];

    let entries = registry
        .entries
        .iter()
        .filter(|entry| {
            entry.handler_module == "src/routes/identity.rs"
                && entry.mount_constructor == "identity_self_routes"
        })
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), expected.len());

    for (operation_id, method, path, route_declaration) in expected {
        let entry = registry
            .find_by_operation_id(operation_id)
            .unwrap_or_else(|| panic!("{operation_id} must be registered"));
        assert_eq!(entry.method, method);
        assert_eq!(entry.path_template, path);
        assert_eq!(entry.access_type, AccessType::User);
        assert_eq!(entry.required_permissions, ["user.self"]);
        assert_eq!(entry.organization_scope.as_str(), "active");
        assert_eq!(entry.application_scope, "client");
        assert_eq!(entry.handler_module, "src/routes/identity.rs");
        assert_eq!(entry.mount_constructor, "identity_self_routes");
        assert_eq!(entry.route_declaration, route_declaration);
        assert_eq!(entry.runtime_policy, "user_authorization_middleware");
        assert_eq!(entry.status, RegistryStatus::Active);
    }
}

#[test]
fn oauth_public_routes_have_explicit_protocol_policy() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let expected = [
        (
            "oauth.login",
            HttpMethod::Get,
            "/v1/auth/oauth/login/{provider}",
            "get(oauth_login)",
        ),
        (
            "oauth.callback",
            HttpMethod::Get,
            "/v1/auth/oauth/callback/{provider}",
            "get(oauth_callback)",
        ),
    ];

    let entries = registry
        .entries
        .iter()
        .filter(|entry| {
            entry.handler_module == "src/routes/oauth.rs"
                && entry.mount_constructor == "oauth_public_routes"
        })
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), expected.len());

    for (operation_id, method, path, route_declaration) in expected {
        let entry = registry
            .find_by_operation_id(operation_id)
            .unwrap_or_else(|| panic!("{operation_id} must be registered"));
        assert_eq!(entry.method, method);
        assert_eq!(entry.path_template, path);
        assert_eq!(entry.access_type, AccessType::Public);
        assert!(entry.required_permissions.is_empty());
        assert_eq!(entry.organization_scope.as_str(), "none");
        assert_eq!(entry.application_scope, "client");
        assert_eq!(entry.handler_module, "src/routes/oauth.rs");
        assert_eq!(entry.mount_constructor, "oauth_public_routes");
        assert_eq!(entry.route_declaration, route_declaration);
        assert_eq!(entry.runtime_policy, "public_protocol_handler_check");
        assert_eq!(entry.status, RegistryStatus::Active);
    }
}

#[test]
fn auth_public_routes_have_explicit_protocol_policy() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let expected = [
        (
            "auth.configuration.read",
            HttpMethod::Get,
            "/.well-known/keylo-configuration",
            "get(keylo_configuration)",
        ),
        (
            "auth.jwks.read",
            HttpMethod::Get,
            "/.well-known/jwks.json",
            "get(auth_jwks)",
        ),
        (
            "auth.register",
            HttpMethod::Post,
            "/v1/auth/register",
            "post(register_user)",
        ),
        (
            "auth.email_verification.confirm",
            HttpMethod::Post,
            "/v1/auth/email-verification/confirm",
            "post(confirm_email_verification)",
        ),
        (
            "auth.password_reset.request",
            HttpMethod::Post,
            "/v1/auth/password-reset/request",
            "post(request_password_reset)",
        ),
        (
            "auth.password_reset.confirm",
            HttpMethod::Post,
            "/v1/auth/password-reset/confirm",
            "post(confirm_password_reset)",
        ),
        (
            "auth.jit_register",
            HttpMethod::Post,
            "/v1/auth/migrations/jit-register",
            "post(jit_register_user)",
        ),
        (
            "auth.token.issue",
            HttpMethod::Post,
            "/v1/auth/token",
            "post(auth_token)",
        ),
        (
            "admin.token.issue",
            HttpMethod::Post,
            "/v1/admin/token",
            "post(admin_token)",
        ),
        (
            "auth.refresh",
            HttpMethod::Post,
            "/v1/auth/refresh",
            "post(auth_refresh)",
        ),
        (
            "auth.refresh.logout",
            HttpMethod::Post,
            "/v1/auth/logout-refresh-token",
            "post(auth_logout_refresh_token)",
        ),
    ];

    let entries = registry
        .entries
        .iter()
        .filter(|entry| {
            entry.handler_module == "src/routes/auth.rs"
                && entry.mount_constructor == "public_router"
        })
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), expected.len());

    for (operation_id, method, path, route_declaration) in expected {
        let entry = registry
            .find_by_operation_id(operation_id)
            .unwrap_or_else(|| panic!("{operation_id} must be registered"));
        assert_eq!(entry.method, method);
        assert_eq!(entry.path_template, path);
        assert_eq!(entry.access_type, AccessType::Public);
        assert!(entry.required_permissions.is_empty());
        assert_eq!(entry.organization_scope.as_str(), "none");
        assert_eq!(entry.application_scope, "client");
        assert_eq!(entry.handler_module, "src/routes/auth.rs");
        assert_eq!(entry.mount_constructor, "public_router");
        assert_eq!(entry.route_declaration, route_declaration);
        assert_eq!(entry.runtime_policy, "public_protocol_handler_check");
        assert_eq!(entry.status, RegistryStatus::Active);
    }
}

#[test]
fn auth_protected_routes_have_explicit_auth_policy() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let expected = [
        (
            "auth.logout",
            HttpMethod::Post,
            "/v1/auth/logout",
            "post(auth_logout)",
        ),
        (
            "auth.me.read",
            HttpMethod::Get,
            "/v1/auth/me",
            "get(auth_me)",
        ),
        (
            "auth.organization_context.select",
            HttpMethod::Post,
            "/v1/auth/organization-context",
            "post(auth_select_organization_context)",
        ),
    ];

    let entries = registry
        .entries
        .iter()
        .filter(|entry| {
            entry.handler_module == "src/routes/auth.rs"
                && entry.mount_constructor == "protected_router"
        })
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), expected.len());

    for (operation_id, method, path, route_declaration) in expected {
        let entry = registry
            .find_by_operation_id(operation_id)
            .unwrap_or_else(|| panic!("{operation_id} must be registered"));
        assert_eq!(entry.method, method);
        assert_eq!(entry.path_template, path);
        assert_eq!(entry.access_type, AccessType::Authenticated);
        assert!(entry.required_permissions.is_empty());
        assert_eq!(entry.organization_scope.as_str(), "none");
        assert_eq!(entry.application_scope, "client");
        assert_eq!(entry.handler_module, "src/routes/auth.rs");
        assert_eq!(entry.mount_constructor, "protected_router");
        assert_eq!(entry.route_declaration, route_declaration);
        assert_eq!(entry.runtime_policy, "auth_middleware");
        assert_eq!(entry.status, RegistryStatus::Active);
    }
}

#[test]
fn authorization_routes_have_explicit_handler_auth_boundary() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entries = registry
        .entries
        .iter()
        .filter(|entry| entry.operation_id.starts_with("authorization."))
        .collect::<Vec<_>>();

    assert_eq!(entries.len(), 4);
    for entry in entries {
        assert_eq!(entry.access_type, AccessType::Public);
        assert!(entry.required_permissions.is_empty());
        assert_eq!(entry.organization_scope.as_str(), "none");
        assert_eq!(entry.application_scope, "client");
        assert_eq!(entry.status, RegistryStatus::Active);
        assert_eq!(entry.runtime_policy, "public_protocol_handler_check");
        assert_eq!(entry.handler_module, "src/routes/authorization.rs");
        assert_eq!(entry.mount_constructor, "authorization_routes");
    }
}

#[test]
fn rbac_and_principal_routes_have_explicit_admin_policy_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entries = registry
        .entries
        .iter()
        .filter(|entry| {
            entry.operation_id.starts_with("admin.rbac.")
                || entry.operation_id.starts_with("admin.principals.")
                || entry
                    .operation_id
                    .starts_with("admin.authorization_audit_logs.")
                || entry.operation_id.starts_with("admin.refresh_sessions.")
        })
        .collect::<Vec<_>>();

    assert_eq!(entries.len(), 37);
    for entry in entries {
        assert_eq!(entry.access_type.as_str(), "admin");
        assert_eq!(entry.application_scope, "admin");
        assert_eq!(entry.organization_scope.as_str(), "active");
        assert_eq!(entry.status, RegistryStatus::Active);
        assert_eq!(entry.runtime_policy, "admin_permission_middleware");
        assert_eq!(entry.required_permissions.len(), 1);
        assert!(entry.required_permissions[0].starts_with("admin."));
        if entry.operation_id.starts_with("admin.rbac.") {
            let expected_mount = if entry.method == HttpMethod::Get {
                "rbac_routes"
            } else {
                "human_admin_rbac_routes"
            };
            assert_eq!(entry.mount_constructor, expected_mount);
        } else if entry.operation_id.starts_with("admin.principals.")
            || entry
                .operation_id
                .starts_with("admin.authorization_audit_logs.")
            || entry.operation_id.starts_with("admin.refresh_sessions.")
        {
            let expected_mount = match entry.operation_id.as_str() {
                "admin.principals.roles.assign"
                | "admin.principals.roles.revoke"
                | "admin.principals.refresh_sessions.revoke_all"
                | "admin.principals.refresh_sessions.revoke"
                | "admin.refresh_sessions.revoke"
                | "admin.authorization_audit_logs.cleanup" => {
                    "human_admin_principal_mutation_routes"
                }
                _ => "principal_admin_routes",
            };
            assert_eq!(entry.mount_constructor, expected_mount);
        }
    }

    let nested_rbac = registry
        .find_by_operation_id("admin.rbac.roles.list")
        .expect("nested RBAC route must be registered");
    assert_eq!(nested_rbac.mount_prefix, "/api/rbac");
    assert_eq!(nested_rbac.path_template, "/api/rbac/roles");
}

#[test]
fn user_and_organization_routes_have_explicit_policy_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entries = registry
        .entries
        .iter()
        .filter(|entry| {
            entry.operation_id.starts_with("admin.user.")
                || entry.operation_id.starts_with("user.email_verification.")
                || entry.operation_id.starts_with("platform.organization.")
                || entry.operation_id.starts_with("organization.")
        })
        .collect::<Vec<_>>();

    assert_eq!(entries.len(), 65);
    for entry in entries {
        assert_eq!(entry.status, RegistryStatus::Active);
        assert!(!entry.runtime_policy.is_empty());
        assert_eq!(entry.required_permissions.len(), 1);
        assert!(!entry.required_permissions[0].is_empty());
        assert!(
            entry.handler_module == "src/routes/user.rs"
                || entry.handler_module == "src/routes/organization.rs"
                || entry.handler_module == "src/routes/department.rs"
                || entry.handler_module == "src/routes/post.rs"
                || entry.handler_module == "src/routes/application.rs"
                || entry.handler_module == "src/routes/machine.rs"
                || entry.handler_module == "src/routes/oidc.rs"
        );
    }

    for operation_id in ["admin.user.update", "admin.user.delete"] {
        let entry = registry
            .find_by_operation_id(operation_id)
            .expect("admin user mutation route must be registered");
        assert_eq!(entry.mount_constructor, "human_admin_user_mutation_routes");
    }

    for operation_id in ["admin.user.create", "admin.user.provision"] {
        let entry = registry
            .find_by_operation_id(operation_id)
            .expect("admin user creation route must be registered");
        assert_eq!(entry.mount_constructor, "human_admin_user_create_routes");
    }

    for operation_id in [
        "admin.user.migrations.import",
        "admin.user.migrations.jobs.create",
    ] {
        let entry = registry
            .find_by_operation_id(operation_id)
            .expect("admin user migration route must be registered");
        assert_eq!(entry.mount_constructor, "human_admin_user_migration_routes");
    }

    for operation_id in [
        "platform.organization.create",
        "platform.organization.status.update",
        "platform.organization.membership.upsert",
    ] {
        let entry = registry
            .find_by_operation_id(operation_id)
            .expect("organization mutation route must be registered");
        assert_eq!(
            entry.mount_constructor,
            "human_admin_organization_mutation_routes"
        );
    }

    let user_email = registry
        .find_by_operation_id("user.email_verification.request")
        .expect("self user route must be registered");
    assert_eq!(user_email.access_type.as_str(), "user");
    assert_eq!(user_email.organization_scope.as_str(), "active");
    assert_eq!(user_email.application_scope, "client");

    let platform_organization = registry
        .find_by_operation_id("platform.organization.list")
        .expect("platform organization route must be registered");
    assert_eq!(platform_organization.access_type.as_str(), "platform_admin");
    assert_eq!(platform_organization.organization_scope.as_str(), "none");
    assert_eq!(platform_organization.application_scope, "admin");

    let organization_service = registry
        .find_by_operation_id("organization.services.rotate_secret")
        .expect("organization service route must be registered");
    assert_eq!(organization_service.access_type.as_str(), "user");
    assert_eq!(organization_service.organization_scope.as_str(), "active");
    assert_eq!(organization_service.application_scope, "client");
}

#[test]
fn organization_machine_routes_have_explicit_user_policy_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let expected = [
        (
            "organization.machine.devices.list",
            HttpMethod::Get,
            "/v1/organizations/{organization_id}/devices",
            "organization.machine.devices.read",
            "get(list_organization_devices_handler)",
        ),
        (
            "organization.machine.devices.create",
            HttpMethod::Post,
            "/v1/organizations/{organization_id}/devices",
            "organization.machine.devices.write",
            "post(create_organization_device_handler)",
        ),
        (
            "organization.machine.devices.get",
            HttpMethod::Get,
            "/v1/organizations/{organization_id}/devices/{device_id}",
            "organization.machine.devices.read",
            "get(get_organization_device_handler)",
        ),
        (
            "organization.machine.devices.update",
            HttpMethod::Put,
            "/v1/organizations/{organization_id}/devices/{device_id}",
            "organization.machine.devices.write",
            "put(update_organization_device_handler)",
        ),
        (
            "organization.machine.api_keys.list",
            HttpMethod::Get,
            "/v1/organizations/{organization_id}/principals/{principal_id}/api-keys",
            "organization.machine.api_keys.read",
            "get(list_organization_api_keys_handler)",
        ),
        (
            "organization.machine.api_keys.create",
            HttpMethod::Post,
            "/v1/organizations/{organization_id}/principals/{principal_id}/api-keys",
            "organization.machine.api_keys.write",
            "post(create_organization_api_key_handler)",
        ),
        (
            "organization.machine.api_keys.rotate",
            HttpMethod::Post,
            "/v1/organizations/{organization_id}/principals/{principal_id}/api-keys/{key_id}/rotate",
            "organization.machine.api_keys.write",
            "post(rotate_organization_api_key_handler)",
        ),
        (
            "organization.machine.api_keys.revoke",
            HttpMethod::Delete,
            "/v1/organizations/{organization_id}/principals/{principal_id}/api-keys/{key_id}",
            "organization.machine.api_keys.write",
            "delete(revoke_organization_api_key_handler)",
        ),
    ];

    for (operation_id, method, path_template, permission, route_declaration) in expected {
        let entry = registry
            .find_by_operation_id(operation_id)
            .unwrap_or_else(|| {
                panic!("organization machine operation must be registered: {operation_id}")
            });
        assert_eq!(entry.method, method);
        assert_eq!(entry.path_template, path_template);
        assert_eq!(entry.access_type, AccessType::User);
        assert_eq!(entry.required_permissions, [permission]);
        assert_eq!(entry.organization_scope.as_str(), "active");
        assert_eq!(entry.application_scope, "client");
        assert_eq!(entry.handler_module, "src/routes/machine.rs");
        assert_eq!(entry.mount_constructor, "organization_machine_routes");
        assert_eq!(entry.route_declaration, route_declaration);
        assert_eq!(entry.runtime_policy, "user_authorization_middleware");
        assert_eq!(entry.status, RegistryStatus::Active);
    }
}

#[test]
fn organization_oidc_routes_have_explicit_user_policy_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let expected = [
        (
            "organization.oidc.clients.list",
            HttpMethod::Get,
            "/v1/organizations/{organization_id}/oidc/clients",
            "organization.oidc.clients.read",
            "get(oidc::list_organization_clients)",
        ),
        (
            "organization.oidc.clients.create",
            HttpMethod::Post,
            "/v1/organizations/{organization_id}/oidc/clients",
            "organization.oidc.clients.write",
            "post(oidc::create_organization_client)",
        ),
        (
            "organization.oidc.clients.get",
            HttpMethod::Get,
            "/v1/organizations/{organization_id}/oidc/clients/{client_id}",
            "organization.oidc.clients.read",
            "get(oidc::get_organization_client)",
        ),
        (
            "organization.oidc.clients.update",
            HttpMethod::Put,
            "/v1/organizations/{organization_id}/oidc/clients/{client_id}",
            "organization.oidc.clients.write",
            "put(oidc::update_organization_client)",
        ),
        (
            "organization.oidc.clients.secret.rotate",
            HttpMethod::Post,
            "/v1/organizations/{organization_id}/oidc/clients/{client_id}/rotate-secret",
            "organization.oidc.clients.write",
            "post(oidc::rotate_organization_client_secret)",
        ),
    ];

    let entries = registry
        .entries
        .iter()
        .filter(|entry| entry.operation_id.starts_with("organization.oidc.clients."))
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), expected.len());

    for (operation_id, method, path_template, permission, route_declaration) in expected {
        let entry = registry
            .find_by_operation_id(operation_id)
            .unwrap_or_else(|| {
                panic!("organization OIDC operation must be registered: {operation_id}")
            });
        assert_eq!(entry.method, method);
        assert_eq!(entry.path_template, path_template);
        assert_eq!(entry.access_type, AccessType::User);
        assert_eq!(entry.required_permissions, [permission]);
        assert_eq!(entry.organization_scope.as_str(), "active");
        assert_eq!(entry.application_scope, "client");
        assert_eq!(entry.handler_module, "src/routes/oidc.rs");
        assert_eq!(entry.mount_constructor, "organization_routes");
        assert_eq!(entry.route_declaration, route_declaration);
        assert_eq!(entry.runtime_policy, "user_authorization_middleware");
        assert_eq!(entry.status, RegistryStatus::Active);
    }
}

#[test]
fn mfa_routes_have_explicit_user_policy_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entries = registry
        .entries
        .iter()
        .filter(|entry| entry.operation_id.starts_with("user.mfa."))
        .collect::<Vec<_>>();

    assert_eq!(entries.len(), 4);
    for entry in entries {
        assert_eq!(entry.access_type, AccessType::User);
        assert_eq!(entry.required_permissions, ["user.self"]);
        assert_eq!(entry.organization_scope.as_str(), "active");
        assert_eq!(entry.application_scope, "client");
        assert_eq!(entry.handler_module, "src/routes/mfa.rs");
        assert_eq!(entry.mount_constructor, "mfa_routes");
        assert_eq!(entry.runtime_policy, "user_authorization_middleware");
        assert_eq!(entry.status, RegistryStatus::Active);
    }
}

#[test]
fn setup_routes_have_explicit_state_policy_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let expected = [
        (
            "setup.page.read",
            HttpMethod::Get,
            "/setup",
            "get(setup_page)",
        ),
        (
            "setup.status_page.read",
            HttpMethod::Get,
            "/setup/status-page",
            "get(setup_status_page)",
        ),
        (
            "setup.asset.read",
            HttpMethod::Get,
            "/setup/assets/{*path}",
            "get(setup_asset)",
        ),
        (
            "setup.status.read",
            HttpMethod::Get,
            "/setup/status",
            "get(setup_status)",
        ),
        (
            "setup.initialize",
            HttpMethod::Post,
            "/setup/initialize",
            "post(setup_initialize)",
        ),
    ];

    for (operation_id, method, path_template, route_declaration) in expected {
        let entry = registry
            .find_by_operation_id(operation_id)
            .unwrap_or_else(|| panic!("setup operation must be registered: {operation_id}"));
        assert_eq!(entry.method, method);
        assert_eq!(entry.path_template, path_template);
        assert_eq!(entry.access_type, AccessType::Setup);
        assert!(entry.required_permissions.is_empty());
        assert_eq!(entry.organization_scope.as_str(), "none");
        assert_eq!(entry.application_scope, "setup");
        assert_eq!(entry.handler_module, "src/routes/setup.rs");
        assert_eq!(entry.mount_constructor, "setup_routes");
        assert_eq!(entry.route_declaration, route_declaration);
        assert_eq!(entry.runtime_policy, "setup_state_handler_check");
        assert_eq!(entry.status, RegistryStatus::Active);
    }
}

#[test]
fn global_dictionary_routes_have_platform_policy_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entries = registry
        .entries
        .iter()
        .filter(|entry| entry.operation_id.starts_with("platform.dictionary."))
        .collect::<Vec<_>>();

    assert_eq!(entries.len(), 13);
    for entry in entries {
        assert_eq!(entry.access_type, AccessType::PlatformAdmin);
        assert_eq!(entry.organization_scope.as_str(), "none");
        assert_eq!(entry.application_scope, "admin");
        assert_eq!(entry.status, RegistryStatus::Active);
        assert_eq!(entry.runtime_policy, "admin_platform_permission_middleware");
        assert_eq!(entry.required_permissions.len(), 1);
        assert!(entry.required_permissions[0].starts_with("platform.dictionaries."));
        assert_eq!(entry.handler_module, "src/routes/dictionary.rs");
        let expected_mount = match entry.operation_id.as_str() {
            "platform.dictionary.types.list"
            | "platform.dictionary.types.get"
            | "platform.dictionary.data.list"
            | "platform.dictionary.data.get" => "dictionary_admin_routes",
            "platform.dictionary.types.create"
            | "platform.dictionary.types.update"
            | "platform.dictionary.types.delete"
            | "platform.dictionary.types.deactivate"
            | "platform.dictionary.data.create"
            | "platform.dictionary.data.update"
            | "platform.dictionary.data.delete"
            | "platform.dictionary.data.deactivate"
            | "platform.dictionary.cache.refresh" => "human_admin_dictionary_routes",
            other => panic!("unexpected dictionary operation: {other}"),
        };
        assert_eq!(entry.mount_constructor, expected_mount);
    }
}

#[test]
fn global_config_entry_routes_have_platform_policy_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entries = registry
        .entries
        .iter()
        .filter(|entry| entry.operation_id.starts_with("platform.config.entries."))
        .collect::<Vec<_>>();

    assert_eq!(entries.len(), 7);
    for entry in entries {
        assert_eq!(entry.access_type, AccessType::PlatformAdmin);
        assert_eq!(entry.organization_scope.as_str(), "none");
        assert_eq!(entry.application_scope, "admin");
        assert_eq!(entry.status, RegistryStatus::Active);
        assert_eq!(entry.runtime_policy, "admin_platform_permission_middleware");
        assert_eq!(entry.required_permissions.len(), 1);
        assert!(entry.required_permissions[0].starts_with("platform.config.entries."));
        assert_eq!(entry.handler_module, "src/routes/config_entry.rs");
        let expected_mount = match entry.operation_id.as_str() {
            "platform.config.entries.list" | "platform.config.entries.get" => {
                "config_entry_admin_routes"
            }
            "platform.config.entries.create"
            | "platform.config.entries.update"
            | "platform.config.entries.delete"
            | "platform.config.entries.deactivate"
            | "platform.config.entries.cache.refresh" => "human_admin_config_entry_routes",
            other => panic!("unexpected config entry operation: {other}"),
        };
        assert_eq!(entry.mount_constructor, expected_mount);
    }
}

#[test]
fn global_entitlement_and_quota_routes_have_platform_policy_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entries = registry
        .entries
        .iter()
        .filter(|entry| {
            entry.operation_id.starts_with("platform.entitlements.")
                || entry.operation_id.starts_with("platform.quotas.")
        })
        .collect::<Vec<_>>();

    assert_eq!(entries.len(), 8);
    for entry in entries {
        assert_eq!(entry.access_type, AccessType::PlatformAdmin);
        assert_eq!(entry.organization_scope.as_str(), "none");
        assert_eq!(entry.application_scope, "admin");
        assert_eq!(entry.status, RegistryStatus::Active);
        assert_eq!(entry.runtime_policy, "admin_platform_permission_middleware");
        assert_eq!(entry.required_permissions.len(), 1);
        assert!(
            entry.required_permissions[0].ends_with(".read")
                || entry.required_permissions[0].ends_with(".write")
        );

        let expected_mount = match entry.operation_id.as_str() {
            "platform.entitlements.list" | "platform.entitlements.get" => {
                "entitlement_admin_routes"
            }
            "platform.entitlements.create" | "platform.entitlements.update" => {
                "human_admin_entitlement_mutation_routes"
            }
            "platform.quotas.list" | "platform.quotas.get" => "quota_admin_routes",
            "platform.quotas.create" | "platform.quotas.update" => {
                "human_admin_quota_mutation_routes"
            }
            other => panic!("unexpected entitlement/quota operation: {other}"),
        };
        assert_eq!(entry.mount_constructor, expected_mount);
    }
}

#[test]
fn service_admin_routes_have_platform_policy_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entries = registry
        .entries
        .iter()
        .filter(|entry| entry.operation_id.starts_with("platform.services."))
        .collect::<Vec<_>>();

    assert_eq!(entries.len(), 5);
    for entry in entries {
        assert_eq!(entry.access_type, AccessType::PlatformAdmin);
        assert_eq!(entry.organization_scope.as_str(), "none");
        assert_eq!(entry.application_scope, "admin");
        assert_eq!(entry.status, RegistryStatus::Active);
        assert_eq!(entry.runtime_policy, "admin_platform_permission_middleware");
        assert_eq!(entry.required_permissions.len(), 1);
        assert!(entry.required_permissions[0].starts_with("platform.services."));
        let expected_mount = match entry.operation_id.as_str() {
            "platform.services.list" | "platform.services.get" => "service_admin_routes",
            "platform.services.create" | "platform.services.update" => {
                "human_admin_service_mutation_routes"
            }
            "platform.services.secret.rotate" => "human_admin_service_routes",
            other => panic!("unexpected service operation: {other}"),
        };
        assert_eq!(entry.mount_constructor, expected_mount);
    }
}

#[test]
fn identity_source_routes_have_explicit_policy_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entries = registry
        .entries
        .iter()
        .filter(|entry| entry.operation_id.starts_with("platform.identity_sources."))
        .collect::<Vec<_>>();

    assert_eq!(entries.len(), 7);
    for entry in entries {
        assert_eq!(entry.access_type, AccessType::Admin);
        assert_eq!(entry.organization_scope.as_str(), "active");
        assert_eq!(entry.application_scope, "admin");
        assert_eq!(entry.status, RegistryStatus::Active);
        assert_eq!(entry.runtime_policy, "admin_permission_middleware");
        assert_eq!(entry.handler_module, "src/routes/identity.rs");
        assert_eq!(entry.required_permissions.len(), 1);
        assert!(
            entry.required_permissions[0] == "platform.identity_sources.read"
                || entry.required_permissions[0] == "platform.identity_sources.write"
        );
        let expected_mount = match entry.operation_id.as_str() {
            "platform.identity_sources.list"
            | "platform.identity_sources.create"
            | "platform.identity_sources.get"
            | "platform.identity_sources.discover"
            | "platform.identity_sources.links.list" => "identity_admin_routes",
            "platform.identity_sources.update" => "human_admin_identity_source_routes",
            "platform.identity_sources.unlink" => "human_admin_identity_unlink_routes",
            other => panic!("unexpected identity source operation: {other}"),
        };
        assert_eq!(entry.mount_constructor, expected_mount);
    }
}

#[test]
fn auth_admin_routes_have_explicit_policy_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entries = registry
        .entries
        .iter()
        .filter(|entry| {
            matches!(
                entry.operation_id.as_str(),
                "admin.clients.list"
                    | "admin.blacklist.list"
                    | "admin.audit_logs.list"
                    | "admin.audit_logs.export"
                    | "admin.blacklist.write"
                    | "admin.audit_logs.cleanup"
                    | "admin.clients.create"
                    | "admin.clients.update"
            )
        })
        .collect::<Vec<_>>();

    assert_eq!(entries.len(), 8);
    for entry in entries {
        assert_eq!(entry.access_type, AccessType::Admin);
        assert_eq!(entry.organization_scope.as_str(), "none");
        assert_eq!(entry.application_scope, "admin");
        assert_eq!(entry.status, RegistryStatus::Active);
        assert_eq!(entry.runtime_policy, "admin_permission_middleware");
        let expected_mount = match entry.operation_id.as_str() {
            "admin.clients.list"
            | "admin.blacklist.list"
            | "admin.audit_logs.list"
            | "admin.audit_logs.export" => "admin_router",
            "admin.blacklist.write"
            | "admin.audit_logs.cleanup"
            | "admin.clients.create"
            | "admin.clients.update" => "human_admin_auth_mutation_routes",
            other => panic!("unexpected auth admin operation: {other}"),
        };
        assert_eq!(entry.mount_constructor, expected_mount);
        assert_eq!(entry.handler_module, "src/routes/auth.rs");
    }
}

#[test]
fn abac_policy_routes_have_explicit_policy_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entries = registry
        .entries
        .iter()
        .filter(|entry| entry.operation_id.starts_with("admin.abac.policies."))
        .collect::<Vec<_>>();

    assert_eq!(entries.len(), 6);
    for entry in entries {
        assert_eq!(entry.access_type, AccessType::Admin);
        assert_eq!(entry.organization_scope.as_str(), "active");
        assert_eq!(entry.application_scope, "admin");
        assert_eq!(entry.status, RegistryStatus::Active);
        assert_eq!(entry.runtime_policy, "admin_permission_middleware");
        assert_eq!(entry.mount_constructor, "policy_admin_routes");
        assert_eq!(entry.handler_module, "src/routes/abac.rs");
        assert_eq!(entry.required_permissions.len(), 1);
        assert!(entry.required_permissions[0].starts_with("abac.policy."));
    }
}

#[test]
fn resource_admin_routes_have_explicit_policy_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entries = registry
        .entries
        .iter()
        .filter(|entry| entry.operation_id.starts_with("admin.resources."))
        .collect::<Vec<_>>();

    assert_eq!(entries.len(), 8);
    for entry in entries {
        assert_eq!(entry.access_type, AccessType::Admin);
        assert_eq!(entry.organization_scope.as_str(), "active");
        assert_eq!(entry.application_scope, "admin");
        assert_eq!(entry.status, RegistryStatus::Active);
        assert_eq!(entry.runtime_policy, "admin_permission_middleware");
        assert_eq!(entry.mount_constructor, "resource_admin_routes");
        assert_eq!(entry.handler_module, "src/routes/resource.rs");
        assert_eq!(entry.required_permissions.len(), 1);
        assert!(matches!(
            entry.required_permissions[0].as_str(),
            "admin.resources.read" | "admin.resources.write"
        ));
    }
}

#[test]
fn oidc_admin_routes_have_explicit_platform_policy_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entries = registry
        .entries
        .iter()
        .filter(|entry| entry.operation_id.starts_with("platform.oidc.clients."))
        .collect::<Vec<_>>();

    assert_eq!(entries.len(), 5);
    for entry in entries {
        assert_eq!(entry.access_type, AccessType::PlatformAdmin);
        assert_eq!(entry.organization_scope.as_str(), "none");
        assert_eq!(entry.application_scope, "admin");
        assert_eq!(entry.status, RegistryStatus::Active);
        assert_eq!(entry.runtime_policy, "admin_platform_permission_middleware");
        assert_eq!(entry.handler_module, "src/routes/oidc.rs");
        assert_eq!(entry.required_permissions.len(), 1);
        assert!(matches!(
            entry.required_permissions[0].as_str(),
            "platform.oidc.clients.read" | "platform.oidc.clients.write"
        ));
        let expected_mount = match entry.operation_id.as_str() {
            "platform.oidc.clients.list"
            | "platform.oidc.clients.create"
            | "platform.oidc.clients.get"
            | "platform.oidc.clients.update" => "admin_routes",
            "platform.oidc.clients.secret.rotate" => "human_admin_routes",
            other => panic!("unexpected OIDC operation: {other}"),
        };
        assert_eq!(entry.mount_constructor, expected_mount);
    }
}

#[test]
fn oauth_admin_routes_have_explicit_policy_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entries = registry
        .entries
        .iter()
        .filter(|entry| entry.operation_id.starts_with("platform.oauth."))
        .collect::<Vec<_>>();

    assert_eq!(entries.len(), 9);
    for entry in entries {
        assert_eq!(entry.access_type, AccessType::Admin);
        assert_eq!(entry.organization_scope.as_str(), "active");
        assert_eq!(entry.application_scope, "admin");
        assert_eq!(entry.status, RegistryStatus::Active);
        assert_eq!(entry.runtime_policy, "admin_permission_middleware");
        assert_eq!(entry.handler_module, "src/routes/oauth.rs");
        assert_eq!(entry.required_permissions.len(), 1);
        assert!(matches!(
            entry.required_permissions[0].as_str(),
            "platform.oauth.providers.read"
                | "platform.oauth.providers.write"
                | "platform.oauth.accounts.read"
                | "platform.oauth.accounts.write"
        ));
        let expected_mount = match entry.operation_id.as_str() {
            "platform.oauth.providers.list"
            | "platform.oauth.providers.create"
            | "platform.oauth.accounts.list"
            | "platform.oauth.accounts.link.start"
            | "platform.oauth.accounts.link"
            | "platform.oauth.accounts.unlink" => "oauth_admin_routes",
            "platform.oauth.providers.get" => "oauth_admin_routes",
            "platform.oauth.providers.update" => "human_admin_oauth_routes",
            "platform.oauth.providers.delete" => "human_admin_oauth_delete_routes",
            other => panic!("unexpected OAuth operation: {other}"),
        };
        assert_eq!(entry.mount_constructor, expected_mount);
    }
}

#[test]
fn machine_admin_routes_have_explicit_platform_policy_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entries = registry
        .entries
        .iter()
        .filter(|entry| entry.operation_id.starts_with("platform.machine."))
        .collect::<Vec<_>>();

    assert_eq!(entries.len(), 8);
    for entry in entries {
        assert_eq!(entry.access_type, AccessType::PlatformAdmin);
        assert_eq!(entry.organization_scope.as_str(), "none");
        assert_eq!(entry.application_scope, "admin");
        assert_eq!(entry.status, RegistryStatus::Active);
        assert_eq!(entry.runtime_policy, "admin_platform_permission_middleware");
        assert_eq!(entry.handler_module, "src/routes/machine.rs");
        let expected_mount = match entry.operation_id.as_str() {
            "platform.machine.devices.list"
            | "platform.machine.devices.create"
            | "platform.machine.devices.get"
            | "platform.machine.devices.update"
            | "platform.machine.api_keys.list"
            | "platform.machine.api_keys.create" => "machine_admin_routes",
            "platform.machine.api_keys.rotate" | "platform.machine.api_keys.revoke" => {
                "human_admin_routes"
            }
            other => panic!("unexpected machine operation: {other}"),
        };
        assert_eq!(entry.mount_constructor, expected_mount);
        assert_eq!(entry.required_permissions.len(), 1);
        assert!(matches!(
            entry.required_permissions[0].as_str(),
            "admin.devices.read"
                | "admin.devices.write"
                | "admin.principals.read"
                | "admin.principals.write"
        ));
    }
}

#[test]
fn machine_workload_probe_has_explicit_mtls_policy_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entry = registry
        .find_by_operation_id("machine.workload.probe")
        .expect("machine workload probe must be registered");

    assert_eq!(entry.method, HttpMethod::Get);
    assert_eq!(
        entry.path_template,
        "/v1/machine/organizations/{organization_id}/applications/{application_id}/probe"
    );
    assert_eq!(entry.access_type, AccessType::Machine);
    assert_eq!(entry.organization_scope.as_str(), "path_resource");
    assert_eq!(entry.application_scope, "machine");
    assert_eq!(entry.handler_module, "src/routes/machine_workload.rs");
    assert_eq!(entry.mount_constructor, "machine_workload_routes");
    assert_eq!(entry.route_declaration, "get(machine_probe)");
    assert_eq!(entry.runtime_policy, "machine_mtls_pep_pdp");
    assert_eq!(entry.required_permissions, ["machine.probe.read"]);

    let decision = evaluate_registered_boundary(OperationRequest {
        method: HttpMethod::Get,
        path: "/v1/machine/organizations/org-1/applications/app-1/probe",
        access_type: Some(AccessType::Machine),
        application_scope: Some("machine"),
        organization_id: Some("org-1"),
        permissions: &["machine.probe.read"],
    })
    .expect("machine workload boundary must resolve")
    .expect("machine workload operation must be registered");
    assert_eq!(decision.operation_id, "machine.workload.probe");

    let error = evaluate_registered_boundary(OperationRequest {
        method: HttpMethod::Get,
        path: "/v1/machine/organizations/org-1/applications/app-1/probe",
        access_type: Some(AccessType::Service),
        application_scope: Some("service"),
        organization_id: Some("org-1"),
        permissions: &["machine.probe.read"],
    })
    .expect_err("machine workload route must reject service access");
    assert_eq!(error.to_string(), "operation_access_type_mismatch");
}

#[test]
fn certificate_bound_service_token_routes_have_machine_boundaries() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let issue = registry
        .find_by_operation_id("machine.service_token.issue")
        .expect("machine service-token issue route must be registered");
    assert_eq!(issue.method, HttpMethod::Post);
    assert_eq!(issue.path_template, "/v1/machine/service-token");
    assert_eq!(issue.access_type, AccessType::Machine);
    assert_eq!(issue.application_scope, "machine");
    assert_eq!(issue.organization_scope.as_str(), "none");
    assert_eq!(issue.required_permissions, ["machine.service_token.issue"]);
    assert_eq!(issue.runtime_policy, "machine_mtls_pep_pdp");
    let resource = registry
        .find_by_operation_id("machine.service_token.resource")
        .expect("machine bound resource route must be registered");
    assert_eq!(resource.method, HttpMethod::Get);
    assert_eq!(resource.path_template, "/v1/machine/bound-resource");
    assert_eq!(resource.access_type, AccessType::Machine);
    assert_eq!(
        resource.required_permissions,
        ["machine.service_token.read"]
    );
    assert_eq!(resource.runtime_policy, "machine_mtls_pep_pdp");

    let decision = evaluate_registered_boundary(OperationRequest {
        method: HttpMethod::Post,
        path: "/v1/machine/service-token",
        access_type: Some(AccessType::Machine),
        application_scope: Some("machine"),
        organization_id: None,
        permissions: &["machine.service_token.issue"],
    })
    .expect("machine issue boundary must resolve")
    .expect("machine issue operation must be registered");
    assert_eq!(decision.operation_id, "machine.service_token.issue");
}

#[test]
fn machine_oauth_routes_have_machine_mtls_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let token = registry
        .find_by_operation_id("machine.oauth.token")
        .expect("machine OAuth token route must be registered");
    assert_eq!(token.method, HttpMethod::Post);
    assert_eq!(token.path_template, "/v1/machine/oauth/token");
    assert_eq!(token.access_type, AccessType::Machine);
    assert_eq!(token.application_scope, "machine");
    assert_eq!(token.required_permissions, ["machine.oauth.token.issue"]);
    assert_eq!(token.runtime_policy, "machine_mtls_pep_pdp");

    let discovery = registry
        .find_by_operation_id("machine.oauth.discovery")
        .expect("machine OAuth discovery route must be registered");
    assert_eq!(discovery.method, HttpMethod::Get);
    assert_eq!(
        discovery.path_template,
        "/.well-known/oauth-authorization-server"
    );
    assert_eq!(discovery.access_type, AccessType::Machine);
    assert_eq!(discovery.application_scope, "machine");
    assert_eq!(
        discovery.required_permissions,
        ["machine.oauth.discovery.read"]
    );
    assert_eq!(discovery.runtime_policy, "machine_mtls_pep_pdp");

    let token_decision = evaluate_registered_boundary(OperationRequest {
        method: HttpMethod::Post,
        path: "/v1/machine/oauth/token",
        access_type: Some(AccessType::Machine),
        application_scope: Some("machine"),
        organization_id: None,
        permissions: &["machine.oauth.token.issue"],
    })
    .expect("machine OAuth token boundary must resolve")
    .expect("machine OAuth token operation must be registered");
    assert_eq!(token_decision.operation_id, "machine.oauth.token");
}

#[test]
fn notice_routes_have_human_mutation_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entries = registry
        .entries
        .iter()
        .filter(|entry| entry.operation_id.starts_with("platform.notices."))
        .collect::<Vec<_>>();

    assert_eq!(entries.len(), 7);
    for entry in entries {
        assert_eq!(entry.access_type, AccessType::PlatformAdmin);
        assert_eq!(entry.organization_scope.as_str(), "none");
        assert_eq!(entry.application_scope, "admin");
        assert_eq!(entry.status, RegistryStatus::Active);
        assert_eq!(entry.runtime_policy, "admin_platform_permission_middleware");
        assert_eq!(entry.required_permissions.len(), 1);
        assert!(entry.required_permissions[0].starts_with("platform.notices."));
        assert_eq!(entry.handler_module, "src/routes/notice.rs");
        let expected_mount = match entry.operation_id.as_str() {
            "platform.notices.list" | "platform.notices.get" => "notice_admin_routes",
            "platform.notices.create"
            | "platform.notices.update"
            | "platform.notices.delete"
            | "platform.notices.publish"
            | "platform.notices.archive" => "human_admin_notice_routes",
            other => panic!("unexpected notice operation: {other}"),
        };
        assert_eq!(entry.mount_constructor, expected_mount);
    }
}

#[test]
fn platform_file_routes_have_human_mutation_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entries = registry
        .entries
        .iter()
        .filter(|entry| entry.operation_id.starts_with("platform.files."))
        .collect::<Vec<_>>();

    assert_eq!(entries.len(), 5);
    for entry in entries {
        assert_eq!(entry.access_type, AccessType::PlatformAdmin);
        assert_eq!(entry.organization_scope.as_str(), "none");
        assert_eq!(entry.application_scope, "admin");
        assert_eq!(entry.status, RegistryStatus::Active);
        assert_eq!(entry.runtime_policy, "admin_platform_permission_middleware");
        assert_eq!(entry.required_permissions.len(), 1);
        assert!(entry.required_permissions[0].starts_with("platform.files."));
        assert_eq!(entry.handler_module, "src/routes/file.rs");
        let expected_mount = match entry.operation_id.as_str() {
            "platform.files.list" | "platform.files.get" | "platform.files.download" => {
                "file_admin_routes"
            }
            "platform.files.create" | "platform.files.delete" => "human_admin_file_routes",
            other => panic!("unexpected platform file operation: {other}"),
        };
        assert_eq!(entry.mount_constructor, expected_mount);
    }
}

#[test]
fn tabular_user_routes_have_human_admin_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entries = registry
        .entries
        .iter()
        .filter(|entry| entry.operation_id.starts_with("platform.users.tabular_"))
        .collect::<Vec<_>>();

    assert_eq!(entries.len(), 2);
    for entry in entries {
        assert_eq!(entry.access_type, AccessType::PlatformAdmin);
        assert_eq!(entry.organization_scope.as_str(), "none");
        assert_eq!(entry.application_scope, "admin");
        assert_eq!(entry.status, RegistryStatus::Active);
        assert_eq!(entry.runtime_policy, "admin_platform_permission_middleware");
        assert_eq!(entry.required_permissions.len(), 1);
        assert!(entry.required_permissions[0].starts_with("platform.users."));
        assert_eq!(entry.handler_module, "src/routes/tabular.rs");
        assert_eq!(entry.mount_constructor, "human_admin_tabular_user_routes");
    }
}

#[test]
fn customer_support_grant_mutations_have_human_admin_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entries = registry
        .entries
        .iter()
        .filter(|entry| {
            entry
                .operation_id
                .starts_with("platform.customer_support.grants.")
        })
        .collect::<Vec<_>>();

    assert_eq!(entries.len(), 3);
    for entry in entries {
        assert_eq!(entry.access_type, AccessType::PlatformAdmin);
        assert_eq!(entry.organization_scope.as_str(), "none");
        assert_eq!(entry.application_scope, "admin");
        assert_eq!(entry.status, RegistryStatus::Active);
        assert_eq!(entry.runtime_policy, "admin_platform_permission_middleware");
        assert_eq!(entry.required_permissions.len(), 1);
        assert!(entry.required_permissions[0].starts_with("platform.customer_support.grants."));
        assert_eq!(entry.handler_module, "src/routes/customer_support.rs");
        let expected_mount = match entry.operation_id.as_str() {
            "platform.customer_support.grants.list" => "customer_support_admin_routes",
            "platform.customer_support.grants.create"
            | "platform.customer_support.grants.revoke" => {
                "human_admin_customer_support_grant_routes"
            }
            other => panic!("unexpected customer-support operation: {other}"),
        };
        assert_eq!(entry.mount_constructor, expected_mount);
    }
}

#[test]
fn customer_support_context_and_access_routes_have_explicit_policy_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let expected = [
        (
            "customer_support.context.issue",
            HttpMethod::Post,
            "/v1/customer-support/context",
            AccessType::User,
            "user.self",
            "none",
            "client",
            "customer_support_context_routes",
            "post(mint_customer_support_context)",
            "user_authorization_middleware",
        ),
        (
            "customer_support.organization.read",
            HttpMethod::Get,
            "/v1/customer-support/organizations/{organization_id}",
            AccessType::CustomerSupport,
            "customer_support.read",
            "path_resource",
            "support",
            "customer_support_access_routes",
            "get(get_customer_support_organization)",
            "customer_support_auth_middleware",
        ),
        (
            "customer_support.memberships.list",
            HttpMethod::Get,
            "/v1/customer-support/organizations/{organization_id}/memberships",
            AccessType::CustomerSupport,
            "customer_support.read",
            "path_resource",
            "support",
            "customer_support_access_routes",
            "get(list_customer_support_memberships)",
            "customer_support_auth_middleware",
        ),
        (
            "customer_support.resources.list",
            HttpMethod::Get,
            "/v1/customer-support/organizations/{organization_id}/resources",
            AccessType::CustomerSupport,
            "customer_support.read",
            "path_resource",
            "support",
            "customer_support_access_routes",
            "get(list_customer_support_resources)",
            "customer_support_auth_middleware",
        ),
        (
            "customer_support.authorization_audit_logs.list",
            HttpMethod::Get,
            "/v1/customer-support/organizations/{organization_id}/authorization-audit-logs",
            AccessType::CustomerSupport,
            "customer_support.read",
            "path_resource",
            "support",
            "customer_support_access_routes",
            "get(list_customer_support_authorization_audit_logs)",
            "customer_support_auth_middleware",
        ),
        (
            "customer_support.refresh_sessions.list",
            HttpMethod::Get,
            "/v1/customer-support/organizations/{organization_id}/refresh-sessions",
            AccessType::CustomerSupport,
            "customer_support.read",
            "path_resource",
            "support",
            "customer_support_access_routes",
            "get(list_customer_support_refresh_sessions)",
            "customer_support_auth_middleware",
        ),
    ];

    let entries = registry
        .entries
        .iter()
        .filter(|entry| {
            entry.operation_id == "customer_support.context.issue"
                || entry.operation_id.starts_with("customer_support.")
        })
        .filter(|entry| {
            entry.mount_constructor == "customer_support_context_routes"
                || entry.mount_constructor == "customer_support_access_routes"
        })
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), expected.len());

    for (
        operation_id,
        method,
        path_template,
        access_type,
        permission,
        organization_scope,
        application_scope,
        mount_constructor,
        route_declaration,
        runtime_policy,
    ) in expected
    {
        let entry = registry
            .find_by_operation_id(operation_id)
            .unwrap_or_else(|| {
                panic!("customer-support operation must be registered: {operation_id}")
            });
        assert_eq!(entry.method, method);
        assert_eq!(entry.path_template, path_template);
        assert_eq!(entry.access_type, access_type);
        assert_eq!(entry.required_permissions, [permission]);
        assert_eq!(entry.organization_scope.as_str(), organization_scope);
        assert_eq!(entry.application_scope, application_scope);
        assert_eq!(entry.handler_module, "src/routes/customer_support.rs");
        assert_eq!(entry.mount_constructor, mount_constructor);
        assert_eq!(entry.route_declaration, route_declaration);
        assert_eq!(entry.runtime_policy, runtime_policy);
        assert_eq!(entry.status, RegistryStatus::Active);
    }

    let context_permissions = ["user.self"];
    let context = evaluate_registered_boundary(OperationRequest {
        method: HttpMethod::Post,
        path: "/v1/customer-support/context",
        access_type: Some(AccessType::User),
        application_scope: Some("client"),
        organization_id: None,
        permissions: &context_permissions,
    })
    .expect("context operation must resolve")
    .expect("context operation must be registered");
    assert_eq!(context.operation_id, "customer_support.context.issue");

    let support_permissions = ["customer_support.read"];
    let memberships = evaluate_registered_boundary(OperationRequest {
        method: HttpMethod::Get,
        path: "/v1/customer-support/organizations/org-1/memberships",
        access_type: Some(AccessType::CustomerSupport),
        application_scope: Some("support"),
        organization_id: Some("org-1"),
        permissions: &support_permissions,
    })
    .expect("membership operation must resolve")
    .expect("membership operation must be registered");
    assert_eq!(
        memberships.operation_id,
        "customer_support.memberships.list"
    );

    let error = evaluate_registered_boundary(OperationRequest {
        method: HttpMethod::Get,
        path: "/v1/customer-support/organizations/org-1/resources",
        access_type: Some(AccessType::User),
        application_scope: Some("support"),
        organization_id: Some("org-1"),
        permissions: &support_permissions,
    })
    .expect_err("support route must reject a normal user boundary");
    assert_eq!(error.to_string(), "operation_access_type_mismatch");

    let error = evaluate_registered_boundary(OperationRequest {
        method: HttpMethod::Get,
        path: "/v1/customer-support/organizations/org-1/resources",
        access_type: Some(AccessType::CustomerSupport),
        application_scope: Some("support"),
        organization_id: None,
        permissions: &support_permissions,
    })
    .expect_err("support route must require a path organization");
    assert_eq!(error.to_string(), "operation_organization_scope_required");
}

#[test]
fn scheduler_mutations_have_human_admin_metadata() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entries = registry
        .entries
        .iter()
        .filter(|entry| entry.operation_id.starts_with("platform.scheduler."))
        .collect::<Vec<_>>();

    assert_eq!(entries.len(), 4);
    for entry in entries {
        assert_eq!(entry.access_type, AccessType::PlatformAdmin);
        assert_eq!(entry.organization_scope.as_str(), "none");
        assert_eq!(entry.application_scope, "admin");
        assert_eq!(entry.status, RegistryStatus::Active);
        assert_eq!(entry.runtime_policy, "admin_platform_permission_middleware");
        assert_eq!(entry.required_permissions.len(), 1);
        assert!(entry.required_permissions[0].starts_with("platform.scheduler."));
        assert_eq!(entry.handler_module, "src/routes/scheduler.rs");
        let expected_mount = match entry.operation_id.as_str() {
            "platform.scheduler.catalog.list" | "platform.scheduler.tasks.get" => {
                "scheduler_admin_routes"
            }
            "platform.scheduler.tasks.enqueue" | "platform.scheduler.tasks.cancel" => {
                "human_admin_scheduler_routes"
            }
            other => panic!("unexpected scheduler operation: {other}"),
        };
        assert_eq!(entry.mount_constructor, expected_mount);
    }
}

#[test]
fn every_active_entry_has_runtime_policy_evidence() {
    let registry = candidate_registry().expect("candidate registry must validate");
    assert_eq!(registry.status, RegistryStatus::Active);
    assert_eq!(registry.entries.len(), 321);
    for entry in &registry.entries {
        assert_eq!(entry.status, RegistryStatus::Active);
        let expected_policy = match entry.operation_id.as_str() {
            "service.auth.introspect" => "service_integration_middleware",
            _ => match entry.access_type {
                AccessType::Admin => "admin_permission_middleware",
                AccessType::PlatformAdmin => "admin_platform_permission_middleware",
                AccessType::User => "user_authorization_middleware",
                AccessType::Machine => "machine_mtls_pep_pdp",
                AccessType::Service => "service_auth_middleware",
                AccessType::CustomerSupport => "customer_support_auth_middleware",
                AccessType::Setup => "setup_state_handler_check",
                AccessType::Public => "public_protocol_handler_check",
                AccessType::Authenticated => "auth_middleware",
            },
        };
        assert_eq!(
            entry.runtime_policy, expected_policy,
            "{}",
            entry.operation_id
        );
    }
}

#[test]
fn all_registered_admin_and_platform_routes_have_runtime_permission_mapping() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let mut checked = 0usize;
    for entry in registry.entries.iter().filter(|entry| {
        matches!(
            entry.access_type,
            AccessType::Admin | AccessType::PlatformAdmin
        )
    }) {
        let method = match entry.method {
            HttpMethod::Get => Method::GET,
            HttpMethod::Head => Method::HEAD,
            HttpMethod::Post => Method::POST,
            HttpMethod::Put => Method::PUT,
            HttpMethod::Patch => Method::PATCH,
            HttpMethod::Delete => Method::DELETE,
        };
        let permission = admin_permission_for_request(&method, &entry.path_template)
            .unwrap_or_else(|| panic!("{} has no runtime permission mapping", entry.operation_id));
        assert_eq!(permission, entry.required_permissions[0]);
        checked += 1;
    }
    assert_eq!(checked, 196);
}

#[test]
fn every_active_registry_entry_resolves_through_operation_pdp() {
    let registry = candidate_registry().expect("candidate registry must validate");
    assert_eq!(registry.entries.len(), 321);

    for entry in &registry.entries {
        let path = entry
            .path_template
            .split('/')
            .map(|segment| {
                if segment.starts_with("{*") {
                    "asset"
                } else if segment.starts_with('{') {
                    "value"
                } else {
                    segment
                }
            })
            .collect::<Vec<_>>()
            .join("/");
        let permissions = entry
            .required_permissions
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        let method = match entry.method {
            HttpMethod::Get => keylo::api_registry::HttpMethod::Get,
            HttpMethod::Head => keylo::api_registry::HttpMethod::Head,
            HttpMethod::Post => keylo::api_registry::HttpMethod::Post,
            HttpMethod::Put => keylo::api_registry::HttpMethod::Put,
            HttpMethod::Patch => keylo::api_registry::HttpMethod::Patch,
            HttpMethod::Delete => keylo::api_registry::HttpMethod::Delete,
        };
        let decision = evaluate(OperationRequest {
            method,
            path: &path,
            access_type: Some(entry.access_type),
            application_scope: (entry.application_scope != "none")
                .then_some(entry.application_scope.as_str()),
            organization_id: (entry.organization_scope.as_str() != "none").then_some("org-test"),
            permissions: &permissions,
        })
        .unwrap_or_else(|error| panic!("{} did not resolve: {error}", entry.operation_id));
        assert_eq!(decision.operation_id, entry.operation_id);
    }
}

#[test]
fn private_ca_crl_route_has_human_admin_read_policy() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entry = registry
        .find_by_operation_id("platform.private_ca.trust_domains.crl.get")
        .expect("private CA CRL metadata operation must be registered");

    assert_eq!(entry.method, HttpMethod::Get);
    assert_eq!(
        entry.path_template,
        "/v1/admin/private-ca/trust-domains/{trust_domain_id}/crl"
    );
    assert_eq!(entry.access_type, AccessType::Admin);
    assert_eq!(
        entry.required_permissions,
        ["platform.private_ca.trust_domains.read"]
    );
    assert_eq!(entry.organization_scope.as_str(), "none");
    assert_eq!(entry.application_scope, "admin");
    assert_eq!(entry.mount_constructor, "human_admin_private_ca_routes");
    assert_eq!(
        entry.route_declaration,
        "get(private_ca::get_certificate_revocation_list_snapshot)"
    );
    assert_eq!(entry.runtime_policy, "admin_permission_middleware");

    let path = "/v1/admin/private-ca/trust-domains/domain-id/crl";
    assert_eq!(
        admin_permission_for_request(&Method::GET, path),
        Some("platform.private_ca.trust_domains.read")
    );
    let decision = evaluate_registered_boundary(OperationRequest {
        method: HttpMethod::Get,
        path,
        access_type: Some(AccessType::Admin),
        application_scope: Some("admin"),
        organization_id: None,
        permissions: &[],
    })
    .expect("private CA CRL operation boundary must resolve")
    .expect("private CA CRL operation must be registered");
    assert_eq!(decision.operation_id, entry.operation_id);
}

#[test]
fn private_ca_crl_delivery_route_has_human_admin_read_policy() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let entry = registry
        .find_by_operation_id("platform.private_ca.trust_domains.crl.delivery")
        .expect("private CA CRL delivery operation must be registered");

    assert_eq!(entry.method, HttpMethod::Post);
    assert_eq!(
        entry.path_template,
        "/v1/admin/private-ca/trust-domains/{trust_domain_id}/crl/delivery"
    );
    assert_eq!(entry.access_type, AccessType::Admin);
    assert_eq!(
        entry.required_permissions,
        ["platform.private_ca.trust_domains.read"]
    );
    assert_eq!(entry.mount_constructor, "human_admin_private_ca_routes");
    assert_eq!(
        entry.route_declaration,
        "post(private_ca::deliver_certificate_revocation_list)"
    );
    assert_eq!(entry.runtime_policy, "admin_permission_middleware");

    let path = "/v1/admin/private-ca/trust-domains/domain-id/crl/delivery";
    assert_eq!(
        admin_permission_for_request(&Method::POST, path),
        Some("platform.private_ca.trust_domains.read")
    );
}

#[test]
fn private_acme_dns_grant_routes_have_exact_permission_boundaries() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let expected = [
        (
            "platform.private_ca.acme.dns_grants.create",
            HttpMethod::Post,
            "/v1/admin/private-ca/trust-domains/{trust_domain_id}/acme/dns-grants",
            "platform.private_ca.trust_domains.write",
            "post(private_acme_admin::create_dns_grant)",
        ),
        (
            "platform.private_ca.acme.dns_grants.get",
            HttpMethod::Get,
            "/v1/admin/private-ca/trust-domains/{trust_domain_id}/acme/dns-grants/{grant_id}",
            "platform.private_ca.trust_domains.read",
            "get(private_acme_admin::get_dns_grant)",
        ),
    ];

    for (operation_id, method, path, permission, declaration) in expected {
        let entry = registry
            .find_by_operation_id(operation_id)
            .unwrap_or_else(|| panic!("{operation_id} must be registered"));
        assert_eq!(entry.method, method);
        assert_eq!(entry.path_template, path);
        assert_eq!(entry.access_type, AccessType::Admin);
        assert_eq!(entry.required_permissions, [permission]);
        assert_eq!(entry.organization_scope.as_str(), "none");
        assert_eq!(entry.application_scope, "admin");
        assert_eq!(entry.handler_module, "src/handlers/private_acme_admin.rs");
        assert_eq!(
            entry.mount_constructor,
            "human_admin_private_acme_dns_grant_routes"
        );
        assert_eq!(entry.route_declaration, declaration);
        assert_eq!(entry.source_path, "src/routes/private_acme_admin.rs");
        assert_eq!(entry.runtime_policy, "admin_permission_middleware");

        let concrete_path = path
            .replace("{trust_domain_id}", "domain-test")
            .replace("{grant_id}", "grant-test");
        let actual_method = match method {
            HttpMethod::Get => Method::GET,
            HttpMethod::Post => Method::POST,
            _ => panic!("only GET and POST are expected"),
        };
        assert_eq!(
            admin_permission_for_request(&actual_method, &concrete_path),
            Some(permission)
        );
        let decision = evaluate_registered_boundary(OperationRequest {
            method,
            path: &concrete_path,
            access_type: Some(AccessType::Admin),
            application_scope: Some("admin"),
            organization_id: None,
            permissions: &[permission],
        })
        .expect("private ACME grant route boundary must resolve")
        .expect("private ACME grant route must be registered");
        assert_eq!(decision.operation_id, operation_id);
    }
    assert_eq!(
        admin_permission_for_request(
            &Method::GET,
            "/v1/admin/private-ca/trust-domains/domain-test/acme/dns-grants"
        ),
        None
    );
}

#[test]
fn private_acme_protocol_registry_covers_head_and_rejects_unknown_head_paths() {
    let registry = candidate_registry().expect("candidate registry must validate");
    let expected = [
        (
            "private_acme.directory.read",
            HttpMethod::Get,
            "/acme/directory",
        ),
        ("private_acme.nonce.get", HttpMethod::Get, "/acme/new-nonce"),
        (
            "private_acme.nonce.head",
            HttpMethod::Head,
            "/acme/new-nonce",
        ),
        (
            "private_acme.account.create",
            HttpMethod::Post,
            "/acme/new-account",
        ),
        (
            "private_acme.account.update",
            HttpMethod::Post,
            "/acme/account/{account_id}",
        ),
    ];
    for (operation_id, method, path) in expected {
        let entry = registry
            .find_by_operation_id(operation_id)
            .expect("private ACME protocol operation must be registered");
        assert_eq!(entry.method, method);
        assert_eq!(entry.path_template, path);
        assert_eq!(entry.access_type, AccessType::Public);
        assert!(entry.required_permissions.is_empty());
        assert_eq!(entry.organization_scope.as_str(), "none");
        assert_eq!(entry.application_scope, "none");
        assert_eq!(entry.mount_constructor, "private_acme_routes");
        assert_eq!(entry.source_path, "src/routes/private_acme.rs");
        assert_eq!(entry.handler_module, "src/handlers/private_acme.rs");
        assert_eq!(entry.runtime_policy, "public_protocol_handler_check");
    }

    assert_eq!(http_method(&Method::HEAD), Some(HttpMethod::Head));
    assert_eq!(
        access_type_for_request(&Method::HEAD, "/acme/new-nonce"),
        Ok(AccessType::Public)
    );
    assert_eq!(
        access_type_for_request(&Method::HEAD, "/acme/new-account"),
        Err(OperationPdpError::MethodMismatch)
    );
    assert_eq!(
        access_type_for_request(&Method::HEAD, "/acme/unknown"),
        Err(OperationPdpError::UnknownOperation)
    );
    assert_eq!(
        evaluate_registered_boundary(OperationRequest {
            method: HttpMethod::Head,
            path: "/acme/unknown",
            access_type: None,
            application_scope: None,
            organization_id: None,
            permissions: &[],
        }),
        Err(OperationPdpError::UnknownOperation)
    );
}
