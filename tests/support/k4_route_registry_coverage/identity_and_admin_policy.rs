use super::common::*;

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
