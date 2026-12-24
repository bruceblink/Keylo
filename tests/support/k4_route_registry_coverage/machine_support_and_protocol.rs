use super::common::*;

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

    let matching_entry_count = registry
        .entries
        .iter()
        .filter(|entry| {
            (entry.operation_id == "customer_support.context.issue"
                || entry.operation_id.starts_with("customer_support."))
                && (entry.mount_constructor == "customer_support_context_routes"
                    || entry.mount_constructor == "customer_support_access_routes")
        })
        .count();
    assert_eq!(matching_entry_count, expected.len());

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
}

#[test]
fn customer_support_context_and_access_routes_enforce_registered_boundaries() {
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
    assert_eq!(registry.entries.len(), 331);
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
    assert_eq!(checked, 198);
}

#[test]
fn every_active_registry_entry_resolves_through_operation_pdp() {
    let registry = candidate_registry().expect("candidate registry must validate");
    assert_eq!(registry.entries.len(), 331);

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
            "src/handlers/private_acme.rs",
        ),
        (
            "private_acme.nonce.get",
            HttpMethod::Get,
            "/acme/new-nonce",
            "src/handlers/private_acme.rs",
        ),
        (
            "private_acme.nonce.head",
            HttpMethod::Head,
            "/acme/new-nonce",
            "src/handlers/private_acme.rs",
        ),
        (
            "private_acme.account.create",
            HttpMethod::Post,
            "/acme/new-account",
            "src/handlers/private_acme.rs",
        ),
        (
            "private_acme.account.update",
            HttpMethod::Post,
            "/acme/account/{account_id}",
            "src/handlers/private_acme.rs",
        ),
        (
            "private_acme.order.create",
            HttpMethod::Post,
            "/acme/new-order",
            "src/handlers/private_acme_order.rs",
        ),
        (
            "private_acme.order.read",
            HttpMethod::Post,
            "/acme/order/{order_id}",
            "src/handlers/private_acme_order.rs",
        ),
        (
            "private_acme.authorization.read",
            HttpMethod::Post,
            "/acme/authorization/{order_id}/{dns_name}",
            "src/handlers/private_acme_order.rs",
        ),
        (
            "private_acme.challenge.verify",
            HttpMethod::Post,
            "/acme/challenge/{challenge_id}",
            "src/handlers/private_acme_order.rs",
        ),
        (
            "private_acme.order.finalize",
            HttpMethod::Post,
            "/acme/order/{order_id}/finalize",
            "src/handlers/private_acme_finalize_order.rs",
        ),
        (
            "private_acme.certificate.read",
            HttpMethod::Post,
            "/acme/order/{order_id}/certificate",
            "src/handlers/private_acme_finalize_order.rs",
        ),
        (
            "private_acme.certificate.revoke",
            HttpMethod::Post,
            "/acme/revoke-cert",
            "src/handlers/private_acme_revocation.rs",
        ),
    ];
    for (operation_id, method, path, handler_module) in expected {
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
        assert_eq!(entry.handler_module, handler_module);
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
