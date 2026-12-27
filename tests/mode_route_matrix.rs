//! Runtime mode HTTP route matrix.
//!
//! This fixture mounts the same route modules used by the database router, but
//! keeps the database absent.  Requests without credentials therefore stop at
//! the normal authentication boundary for enabled routes.  Standalone IAM and
//! invalid modes must stop earlier in the mode middleware with a stable 404.

use axum::{middleware, Router};
use axum_test::TestServer;
use http::{Method, StatusCode};
use keylo::config::{Config, KeyloMode};
use keylo::middleware::{auth, mode};
use keylo::routes;
use keylo::state::AppState;

#[derive(Clone, Copy)]
struct RouteCase {
    method: &'static str,
    path: &'static str,
}

const IAM_DISABLED_ROUTES: [RouteCase; 8] = [
    RouteCase {
        method: "GET",
        path: "/v1/admin/organizations/org-1",
    },
    RouteCase {
        method: "GET",
        path: "/v1/organizations/org-1/services",
    },
    RouteCase {
        method: "GET",
        path: "/v1/admin/resources",
    },
    RouteCase {
        method: "GET",
        path: "/v1/principals/me/resource-tree",
    },
    RouteCase {
        method: "POST",
        path: "/v1/customer-support/context",
    },
    RouteCase {
        method: "GET",
        path: "/v1/customer-support/organizations/org-1",
    },
    RouteCase {
        method: "GET",
        path: "/v1/admin/customer-support-grants",
    },
    RouteCase {
        method: "GET",
        path: "/v1/admin/customer-support-audit-logs",
    },
];

const SHARED_ROUTES: [RouteCase; 4] = [
    RouteCase {
        method: "GET",
        path: "/v1/admin/users",
    },
    RouteCase {
        method: "GET",
        path: "/v1/admin/services",
    },
    RouteCase {
        method: "GET",
        path: "/v1/auth/me",
    },
    RouteCase {
        method: "POST",
        path: "/v1/authorize/check",
    },
];

const STANDALONE_PKI_PRIVATE_CA_ROUTES: [RouteCase; 18] = [
    RouteCase {
        method: "POST",
        path: "/v1/admin/private-ca/trust-domains",
    },
    RouteCase {
        method: "GET",
        path: "/v1/admin/private-ca/trust-domains/domain-1",
    },
    RouteCase {
        method: "GET",
        path: "/v1/admin/private-ca/trust-domains/domain-1/crl",
    },
    RouteCase {
        method: "POST",
        path: "/v1/admin/private-ca/trust-domains/domain-1/crl/delivery",
    },
    RouteCase {
        method: "POST",
        path: "/v1/admin/private-ca/trust-domains/domain-1/disable",
    },
    RouteCase {
        method: "POST",
        path: "/v1/admin/private-ca/profiles",
    },
    RouteCase {
        method: "GET",
        path: "/v1/admin/private-ca/profiles/profile-1",
    },
    RouteCase {
        method: "POST",
        path: "/v1/admin/private-ca/profiles/profile-1/activate",
    },
    RouteCase {
        method: "POST",
        path: "/v1/admin/private-ca/issuers",
    },
    RouteCase {
        method: "GET",
        path: "/v1/admin/private-ca/issuers/issuer-1",
    },
    RouteCase {
        method: "POST",
        path: "/v1/admin/private-ca/enrollments",
    },
    RouteCase {
        method: "GET",
        path: "/v1/admin/private-ca/enrollments/enrollment-1",
    },
    RouteCase {
        method: "POST",
        path: "/v1/admin/private-ca/orders",
    },
    RouteCase {
        method: "GET",
        path: "/v1/admin/private-ca/orders/order-1",
    },
    RouteCase {
        method: "POST",
        path: "/v1/admin/private-ca/certificates",
    },
    RouteCase {
        method: "GET",
        path: "/v1/admin/private-ca/certificates/certificate-1",
    },
    RouteCase {
        method: "POST",
        path: "/v1/admin/private-ca/certificates/certificate-1/delivery",
    },
    RouteCase {
        method: "POST",
        path: "/v1/admin/private-ca/certificates/certificate-1/revoke",
    },
];

const STANDALONE_PKI_ACME_ROUTES: [RouteCase; 5] = [
    RouteCase {
        method: "GET",
        path: "/acme/directory",
    },
    RouteCase {
        method: "HEAD",
        path: "/acme/new-nonce",
    },
    RouteCase {
        method: "GET",
        path: "/acme/new-nonce",
    },
    RouteCase {
        method: "POST",
        path: "/acme/new-account",
    },
    RouteCase {
        method: "POST",
        path: "/acme/account/account-1",
    },
];

fn test_config(mode: KeyloMode) -> Config {
    Config {
        mode,
        environment: "test".to_string(),
        database_url: "postgres://mode-user:mode-password@127.0.0.1/keylo-mode-fixture".to_string(),
        redis_url: None,
        oauth_state_backend: "local".to_string(),
        security_state_backend: "local".to_string(),
        mail_provider: "disabled".to_string(),
        admin_client_id: Some("mode-fixture-admin".to_string()),
        admin_client_secret: Some("mode-fixture-secret".to_string()),
        smtp_password: Some("mode-fixture-smtp-secret".to_string()),
        ..Config::default()
    }
}

/// Build the route families from `startup::database_router` without opening a
/// PostgreSQL connection.  The outer auth layer makes enabled protected routes
/// return the same 401 boundary as the production router when no token exists.
fn mode_route_server(mode: KeyloMode) -> TestServer {
    let state = AppState::new(test_config(mode), None).expect("mode HTTP state must initialize");
    let protected = Router::new()
        .merge(routes::auth::protected_router())
        .merge(routes::customer_support::customer_support_context_routes())
        .merge(routes::customer_support::customer_support_admin_routes())
        .merge(routes::customer_support::customer_support_access_routes())
        .merge(routes::organization::organization_admin_routes())
        .merge(routes::organization::organization_member_routes())
        .merge(routes::machine::organization_machine_routes())
        .merge(routes::oidc::organization_routes())
        .merge(routes::resource::resource_admin_routes())
        .merge(routes::private_ca::human_admin_private_ca_routes())
        .merge(routes::authorization::authorization_routes())
        .merge(routes::user::admin_user_routes())
        .merge(routes::service::service_admin_routes())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::auth_middleware,
        ));
    let app = Router::new()
        .merge(routes::setup::platform_mode_routes())
        .merge(protected)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            mode::mode_route_middleware,
        ))
        .with_state(state);
    TestServer::new(app)
}

async fn status(server: &TestServer, route: RouteCase) -> StatusCode {
    match route.method {
        "GET" => server.get(route.path).await.status_code(),
        "POST" => server.post(route.path).await.status_code(),
        method => panic!("unsupported route method in fixture: {method}"),
    }
}

#[tokio::test]
async fn mode_endpoint_and_route_matrix_are_consistent_without_credentials() {
    for (mode, expected_mode) in [
        (KeyloMode::StandaloneAdmin, "standalone-admin"),
        (KeyloMode::StandaloneIam, "standalone-iam"),
        (KeyloMode::SaasPlatform, "saas-platform"),
    ] {
        let server = mode_route_server(mode.clone());
        let manifest_response = server.get("/v1/platform/mode").await;
        assert_eq!(manifest_response.status_code(), StatusCode::OK);
        let manifest: serde_json::Value = manifest_response.json();
        assert_eq!(manifest["mode"], expected_mode);
        assert!(manifest["modules"].is_array());
        assert!(manifest["dependencies"].is_array());

        for route in IAM_DISABLED_ROUTES {
            let first = status(&server, route).await;
            let second = status(&server, route).await;
            if matches!(mode, KeyloMode::StandaloneIam) {
                assert_eq!(
                    first,
                    StatusCode::NOT_FOUND,
                    "{} {}",
                    route.method,
                    route.path
                );
                assert_eq!(second, first, "status must be stable for {}", route.path);
            } else {
                assert_eq!(
                    first,
                    StatusCode::UNAUTHORIZED,
                    "{} {}",
                    route.method,
                    route.path
                );
                assert_eq!(second, first, "status must be stable for {}", route.path);
            }
        }

        for route in SHARED_ROUTES {
            let first = status(&server, route).await;
            let second = status(&server, route).await;
            assert_eq!(
                first,
                StatusCode::UNAUTHORIZED,
                "{} {}",
                route.method,
                route.path
            );
            assert_eq!(second, first, "status must be stable for {}", route.path);
        }
    }
}

#[test]
fn standalone_pki_mode_has_only_the_minimum_mode_route_surface() {
    let mode = KeyloMode::parse("standalone-pki");

    for path in [
        "/healthz",
        "/readyz",
        "/v1/platform/mode",
        "/setup/status",
        "/setup/initialize",
        "/v1/auth/token",
        "/v1/auth/me",
        "/v1/auth/logout",
        "/v1/auth/refresh",
        "/v1/auth/logout-refresh-token",
        "/v1/user/profile",
        "/v1/user/change-password",
        "/v1/user/mfa/totp/enroll",
        "/v1/user/mfa/totp/verify",
        "/v1/user/mfa/totp/reset",
        "/v1/user/mfa/verify",
        "/v1/user/passkeys",
        "/v1/user/passkeys/passkey-1",
        "/v1/user/passkeys/registration/options",
        "/v1/user/passkeys/registration/complete",
        "/v1/user/passkeys/authentication/options",
        "/v1/user/passkeys/authentication/complete",
        "/v1/admin/audit-logs",
        "/v1/admin/private-ca/trust-domains/domain-1/acme/dns-grants",
        "/v1/admin/private-ca/trust-domains/domain-1/acme/dns-grants/grant-1",
    ] {
        assert!(mode::route_enabled(&mode, path), "{path}");
    }
    for route in STANDALONE_PKI_PRIVATE_CA_ROUTES {
        assert!(mode::route_enabled(&mode, route.path), "{}", route.path);
        let method = Method::from_bytes(route.method.as_bytes()).unwrap();
        assert!(
            mode::route_enabled_for_method(&mode, &method, route.path),
            "{} {}",
            route.method,
            route.path
        );
    }
    for route in STANDALONE_PKI_ACME_ROUTES {
        assert!(mode::route_enabled(&mode, route.path), "{}", route.path);
        let method = Method::from_bytes(route.method.as_bytes()).unwrap();
        assert!(
            mode::route_enabled_for_method(&mode, &method, route.path),
            "{} {}",
            route.method,
            route.path
        );
    }
    for path in [
        "/setup",
        "/setup/status-page",
        "/setup/assets/admin.js",
        "/setup/admin",
        "/setup/admin/",
        "/setup/account",
        "/setup/account/",
        "/account/password-reset",
        "/account/email-verification",
        "/v1/admin/users",
        "/v1/admin/organizations/org-1",
        "/v1/organizations/org-1/services",
        "/v1/admin/resources/resource-1",
        "/v1/customer-support/context",
        "/v1/admin/entitlements",
        "/v1/admin/quotas",
        "/v1/tenant/profile",
        "/v1/admin/private-ca-legacy",
        "/v1/admin/private-ca/profiles/profile-1/activate/extra",
    ] {
        assert!(!mode::route_enabled(&mode, path), "{path}");
    }
    assert!(!mode::route_enabled_for_method(
        &mode,
        &Method::GET,
        "/v1/admin/private-ca/trust-domains"
    ));
    assert!(!mode::route_enabled_for_method(
        &mode,
        &Method::GET,
        "/v1/admin/private-ca/trust-domains/domain-1/acme/dns-grants"
    ));
    assert!(!mode::route_enabled_for_method(
        &mode,
        &Method::POST,
        "/v1/admin/private-ca/trust-domains/domain-1/acme/dns-grants/grant-1"
    ));
    assert!(!mode::route_enabled_for_method(
        &mode,
        &Method::POST,
        "/v1/admin/private-ca/profiles/profile-1"
    ));
    assert!(!mode::route_enabled_for_method(
        &mode,
        &Method::POST,
        "/acme/directory"
    ));
    assert!(!mode::route_enabled_for_method(
        &mode,
        &Method::GET,
        "/acme/new-account"
    ));
    assert!(!mode::route_enabled_for_method(
        &mode,
        &Method::GET,
        "/acme/account/account-1"
    ));
}

#[tokio::test]
async fn standalone_pki_passes_allowed_private_ca_paths_to_authentication_first() {
    let server = mode_route_server(KeyloMode::parse("standalone-pki"));

    let manifest_response = server.get("/v1/platform/mode").await;
    assert_eq!(manifest_response.status_code(), StatusCode::OK);
    assert_eq!(
        manifest_response.json::<serde_json::Value>()["mode"],
        "standalone-pki"
    );

    let private_ca = server
        .get("/v1/admin/private-ca/trust-domains/domain-1")
        .await;
    assert_eq!(private_ca.status_code(), StatusCode::UNAUTHORIZED);

    let human_identity = server.get("/v1/auth/me").await;
    assert_eq!(human_identity.status_code(), StatusCode::UNAUTHORIZED);

    let disabled = server.get("/v1/admin/users").await;
    assert_eq!(disabled.status_code(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn standalone_pki_private_ca_route_gate_checks_the_registered_method() {
    let server = mode_route_server(KeyloMode::parse("standalone-pki"));

    let registered_method = server
        .post("/v1/admin/private-ca/trust-domains")
        .json(&serde_json::json!({"name":"mode-gate.test"}))
        .await;
    assert_eq!(registered_method.status_code(), StatusCode::UNAUTHORIZED);

    let wrong_method = server.get("/v1/admin/private-ca/trust-domains").await;
    assert_eq!(wrong_method.status_code(), StatusCode::NOT_FOUND);

    let near_path = server
        .post("/v1/admin/private-ca/trust-domains-extra")
        .json(&serde_json::json!({"name":"mode-gate.test"}))
        .await;
    assert_eq!(near_path.status_code(), StatusCode::NOT_FOUND);
}

#[test]
fn other_modes_keep_their_existing_route_gate_behavior() {
    for mode in [
        KeyloMode::StandaloneAdmin,
        KeyloMode::StandaloneIam,
        KeyloMode::SaasPlatform,
    ] {
        assert!(mode::route_enabled_for_method(
            &mode,
            &Method::POST,
            "/v1/admin/private-ca/trust-domains/domain-1/acme/dns-grants"
        ));
        assert!(mode::route_enabled_for_method(
            &mode,
            &Method::GET,
            "/v1/admin/private-ca/trust-domains/domain-1/acme/dns-grants/grant-1"
        ));
    }
}

#[tokio::test]
async fn invalid_mode_fails_closed_and_mode_response_does_not_expose_credentials() {
    let server = mode_route_server(KeyloMode::Invalid("unsupported-fixture-mode".to_string()));

    let response = server.get("/v1/platform/mode").await;
    assert_eq!(response.status_code(), StatusCode::NOT_FOUND);
    let body = response.text();
    assert!(!body.contains("mode-fixture-admin"));
    assert!(!body.contains("mode-fixture-secret"));
    assert!(!body.contains("mode-fixture-smtp-secret"));
    assert!(!body.contains("mode-password"));

    for route in IAM_DISABLED_ROUTES.into_iter().chain(SHARED_ROUTES) {
        let first = status(&server, route).await;
        let second = status(&server, route).await;
        assert_eq!(
            first,
            StatusCode::NOT_FOUND,
            "{} {}",
            route.method,
            route.path
        );
        assert_eq!(second, first, "status must be stable for {}", route.path);
    }
}
