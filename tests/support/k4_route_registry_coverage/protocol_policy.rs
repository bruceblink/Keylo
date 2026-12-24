use super::common::*;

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
