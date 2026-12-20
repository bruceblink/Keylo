//! K6 runtime mode HTTP route matrix.
//!
//! This fixture mounts the same route modules used by the database router, but
//! keeps the database absent.  Requests without credentials therefore stop at
//! the normal authentication boundary for enabled routes.  Standalone IAM and
//! invalid modes must stop earlier in the mode middleware with a stable 404.

use axum::{middleware, Router};
use axum_test::TestServer;
use http::StatusCode;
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

fn test_config(mode: KeyloMode) -> Config {
    let mut config = Config::default();
    config.mode = mode;
    config.environment = "test".to_string();
    config.database_url =
        "postgres://mode-user:mode-password@127.0.0.1/keylo-mode-fixture".to_string();
    config.redis_url = None;
    config.oauth_state_backend = "local".to_string();
    config.security_state_backend = "local".to_string();
    config.mail_provider = "disabled".to_string();
    config.admin_client_id = Some("mode-fixture-admin".to_string());
    config.admin_client_secret = Some("mode-fixture-secret".to_string());
    config.smtp_password = Some("mode-fixture-smtp-secret".to_string());
    config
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
        .merge(routes::authorization::authorization_routes())
        .merge(routes::user::admin_user_routes())
        .merge(routes::service::service_admin_routes())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::auth_middleware,
        ));
    let app = Router::new()
        .merge(routes::account::account_routes())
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
