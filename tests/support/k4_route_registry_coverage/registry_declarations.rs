use super::common::*;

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
    assert_eq!(entry.handler_module, "src/routes/setup.rs");
    assert_eq!(entry.mount_constructor, "platform_mode_routes");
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
