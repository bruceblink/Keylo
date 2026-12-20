use axum::{
    body::Body,
    extract::State,
    http::{Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::{config::KeyloMode, state::AppState};

/// Prefixes for business administration surfaces that Standalone IAM does not expose.
///
/// Protocol, account, identity, client, service and authorization routes remain
/// available in Standalone IAM. The list is intentionally explicit so a new
/// route cannot be silently classified as an IAM route by a broad catch-all.
const STANDALONE_IAM_DISABLED_PREFIXES: [&str; 8] = [
    "/v1/customer-support",
    "/v1/admin/customer-support",
    "/v1/admin/customer-support-grants",
    "/v1/admin/customer-support-audit-logs",
    "/v1/admin/organizations",
    "/v1/organizations",
    "/v1/admin/resources",
    "/v1/principals/me/resource-tree",
];

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    path == prefix || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

/// Return whether the selected functional mode exposes a registered path.
///
/// Standalone Admin and SaaS Platform preserve the current route surface until
/// their module-specific policies are defined. Standalone IAM removes only the
/// explicitly classified customer-support, organization and resource surfaces.
/// Invalid configuration fails closed even when a router is assembled directly
/// by a test without running startup validation.
pub fn route_enabled(mode: &KeyloMode, path: &str) -> bool {
    match mode {
        KeyloMode::StandaloneAdmin | KeyloMode::SaasPlatform => true,
        KeyloMode::StandaloneIam => !STANDALONE_IAM_DISABLED_PREFIXES
            .iter()
            .any(|prefix| path_matches_prefix(path, prefix)),
        KeyloMode::Invalid(_) => false,
    }
}

/// Reject a route before authentication or a domain handler executes when the
/// current functional mode disables that surface. A disabled route is returned
/// as 404 to avoid exposing whether a resource exists in another mode.
pub async fn mode_route_middleware(
    State(state): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    if route_enabled(&state.config.mode, request.uri().path()) {
        next.run(request).await
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
        middleware,
        routing::get,
        Router,
    };
    use tower::ServiceExt;

    fn test_state(mode: KeyloMode) -> AppState {
        let config = crate::config::Config {
            mode,
            ..crate::config::Config::default()
        };
        AppState::new(config, None).expect("mode fixture must build AppState")
    }

    #[test]
    fn standalone_iam_disables_explicit_business_prefixes_only() {
        let mode = KeyloMode::StandaloneIam;
        assert!(!route_enabled(&mode, "/v1/customer-support/context"));
        assert!(!route_enabled(&mode, "/v1/admin/customer-support-grants"));
        assert!(!route_enabled(
            &mode,
            "/v1/admin/customer-support-audit-logs"
        ));
        assert!(!route_enabled(&mode, "/v1/admin/organizations/org-1"));
        assert!(!route_enabled(&mode, "/v1/organizations/org-1/services"));
        assert!(!route_enabled(&mode, "/v1/admin/resources/resource-1"));
        assert!(!route_enabled(&mode, "/v1/principals/me/resource-tree"));
        assert!(route_enabled(&mode, "/v1/admin/users"));
        assert!(route_enabled(&mode, "/v1/admin/services"));
        assert!(route_enabled(&mode, "/v1/authorize/check"));
        assert!(route_enabled(&mode, "/v1/admin/resources-legacy"));
    }

    #[test]
    fn standalone_admin_and_saas_keep_current_route_surface() {
        for mode in [KeyloMode::StandaloneAdmin, KeyloMode::SaasPlatform] {
            assert!(route_enabled(&mode, "/v1/admin/resources"));
            assert!(route_enabled(&mode, "/v1/organizations/org-1"));
        }
    }

    #[test]
    fn invalid_mode_fails_closed() {
        assert!(!route_enabled(
            &KeyloMode::Invalid("unknown".to_string()),
            "/v1/auth/me"
        ));
    }

    #[tokio::test]
    async fn disabled_route_returns_not_found_before_handler() {
        let state = test_state(KeyloMode::StandaloneIam);
        let app = Router::new()
            .route(
                "/v1/admin/resources",
                get(|| async { StatusCode::IM_A_TEAPOT }),
            )
            .layer(middleware::from_fn_with_state(
                state.clone(),
                mode_route_middleware,
            ))
            .with_state(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/v1/admin/resources")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn enabled_route_reaches_handler() {
        let state = test_state(KeyloMode::StandaloneIam);
        let app = Router::new()
            .route("/v1/admin/users", get(|| async { StatusCode::NO_CONTENT }))
            .layer(middleware::from_fn_with_state(
                state.clone(),
                mode_route_middleware,
            ))
            .with_state(state);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/v1/admin/users")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }
}
