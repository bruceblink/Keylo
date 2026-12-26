use axum::{
    body::Body,
    extract::State,
    http::{header, HeaderValue, Method, Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};

use crate::{
    config::KeyloMode,
    keylo_console::registry::{ProductRoute, PRODUCT_ROUTES},
    mode_manifest::ModeModuleState,
    state::AppState,
};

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

#[derive(Clone, Copy)]
struct ModeRouteMethod {
    method: &'static str,
    path: &'static str,
}

/// Minimal human-admin, setup, readiness, and PKI route surface for Standalone PKI.
const STANDALONE_PKI_ROUTE_METHODS: &[ModeRouteMethod] = &[
    ModeRouteMethod {
        method: "GET",
        path: "/api/v1/bootstrap",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/api/v1/installation",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/v1/admin/private-ca/renewals/alerts",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/admin/private-ca/renewals/{task_id}/recover",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/v1/private-ca/trust-domains/{trust_domain_id}/issuers/{issuer_id}/crl",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/healthz",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/readyz",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/v1/platform/mode",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/setup",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/setup/status-page",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/setup/assets/{*path}",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/setup/status",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/setup/initialize",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/setup/admin",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/setup/admin/",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/setup/account",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/setup/account/",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/auth/token",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/auth/refresh",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/auth/logout-refresh-token",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/v1/auth/me",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/auth/logout",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/v1/user/profile",
    },
    ModeRouteMethod {
        method: "PUT",
        path: "/v1/user/profile",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/user/change-password",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/user/mfa/totp/enroll",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/user/mfa/totp/verify",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/user/mfa/totp/reset",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/user/mfa/verify",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/v1/user/passkeys",
    },
    ModeRouteMethod {
        method: "DELETE",
        path: "/v1/user/passkeys/{passkey_id}",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/user/passkeys/registration/options",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/user/passkeys/registration/complete",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/user/passkeys/authentication/options",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/user/passkeys/authentication/complete",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/v1/admin/audit-logs",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/v1/admin/monitoring/audit-logs",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/admin/private-ca/trust-domains",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/v1/admin/private-ca/trust-domains/{trust_domain_id}",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/admin/private-ca/trust-domains/{trust_domain_id}/acme/dns-grants",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/v1/admin/private-ca/trust-domains/{trust_domain_id}/acme/dns-grants/{grant_id}",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/v1/admin/private-ca/trust-domains/{trust_domain_id}/crl",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/admin/private-ca/trust-domains/{trust_domain_id}/crl/delivery",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/admin/private-ca/trust-domains/{trust_domain_id}/disable",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/admin/private-ca/profiles",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/v1/admin/private-ca/profiles/{profile_id}",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/admin/private-ca/profiles/{profile_id}/activate",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/admin/private-ca/issuers",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/v1/admin/private-ca/issuers/{issuer_id}",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/admin/private-ca/enrollments",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/v1/admin/private-ca/enrollments/{enrollment_id}",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/admin/private-ca/orders",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/v1/admin/private-ca/orders/{order_id}",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/admin/private-ca/certificates",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/v1/admin/private-ca/certificates",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/v1/admin/private-ca/certificates/{certificate_id}",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/admin/private-ca/certificates/{certificate_id}/delivery",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/v1/admin/private-ca/certificates/{certificate_id}/revoke",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/acme/directory",
    },
    ModeRouteMethod {
        method: "HEAD",
        path: "/acme/new-nonce",
    },
    ModeRouteMethod {
        method: "GET",
        path: "/acme/new-nonce",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/acme/new-account",
    },
    ModeRouteMethod {
        method: "POST",
        path: "/acme/account/{account_id}",
    },
];

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    path == prefix || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

fn path_matches_pattern(path: &str, pattern: &str) -> bool {
    if path == pattern {
        return true;
    }

    let mut path_segments = path.strip_prefix('/').unwrap_or(path).split('/');
    for pattern_segment in pattern.strip_prefix('/').unwrap_or(pattern).split('/') {
        if pattern_segment.starts_with("{*") && pattern_segment.ends_with('}') {
            return path_segments
                .next()
                .is_some_and(|segment| !segment.is_empty())
                && path_segments.all(|segment| !segment.is_empty());
        }
        let Some(path_segment) = path_segments.next() else {
            return false;
        };
        let is_parameter = pattern_segment.starts_with('{') && pattern_segment.ends_with('}');
        if path_segment.is_empty() || (!is_parameter && path_segment != pattern_segment) {
            return false;
        }
    }
    path_segments.next().is_none()
}

fn standalone_pki_path_enabled(path: &str) -> bool {
    STANDALONE_PKI_ROUTE_METHODS
        .iter()
        .any(|route| path_matches_pattern(path, route.path))
}

fn product_path(path: &str) -> Option<&'static ProductRoute> {
    PRODUCT_ROUTES
        .iter()
        .find(|route| path_matches_pattern(path, route.path))
}

fn product_route_enabled(mode: &KeyloMode, route: &ProductRoute) -> bool {
    if matches!(mode, KeyloMode::Invalid(_)) {
        return false;
    }
    !route.boundary.requires_organization_management()
        || mode
            .mode_manifest()
            .module("organization-management")
            .is_some_and(|module| module.state == ModeModuleState::Enabled)
}

/// Return whether the selected functional mode exposes a registered path.
///
/// Standalone Admin and SaaS Platform preserve the current route surface until
/// their module-specific policies are defined. Standalone IAM removes only the
/// explicitly classified customer-support, organization and resource surfaces.
/// Invalid configuration fails closed even when a router is assembled directly
/// by a test without running startup validation.
pub fn route_enabled(mode: &KeyloMode, path: &str) -> bool {
    if let Some(route) = product_path(path) {
        return product_route_enabled(mode, route);
    }
    match mode {
        KeyloMode::StandaloneAdmin | KeyloMode::SaasPlatform => true,
        KeyloMode::StandaloneIam => !STANDALONE_IAM_DISABLED_PREFIXES
            .iter()
            .any(|prefix| path_matches_prefix(path, prefix)),
        KeyloMode::StandalonePki => standalone_pki_path_enabled(path),
        KeyloMode::Invalid(_) => false,
    }
}

/// Check a method and path together for modes with a narrow HTTP surface.
/// Other routes keep their existing mode-specific path checks.
pub fn route_enabled_for_method(mode: &KeyloMode, method: &Method, path: &str) -> bool {
    if !matches!(mode, KeyloMode::StandalonePki) {
        return route_enabled(mode, path);
    }

    STANDALONE_PKI_ROUTE_METHODS.iter().any(|route| {
        path_matches_pattern(path, route.path)
            && (method == Method::OPTIONS
                || route.method == method.as_str()
                || (route.method == "GET" && method == Method::HEAD))
    }) || PRODUCT_ROUTES.iter().any(|route| {
        path_matches_pattern(path, route.path)
            && product_route_enabled(mode, route)
            && (method == Method::OPTIONS
                || route.method.as_str().eq_ignore_ascii_case(method.as_str()))
    })
}

fn product_not_found() -> Response {
    let id = uuid::Uuid::new_v4().to_string();
    let mut response = (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({"code":"not_found", "message":"资源不存在或不可见。", "request_id":id})),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        "x-request-id",
        HeaderValue::from_str(&id).expect("UUID is a valid header"),
    );
    response
}

/// Reject a route before authentication or a domain handler executes when the
/// current functional mode disables that surface. A disabled route is returned
/// as 404 to avoid exposing whether a resource exists in another mode.
pub async fn mode_route_middleware(
    State(state): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    if route_enabled_for_method(&state.config.mode, request.method(), request.uri().path()) {
        next.run(request).await
    } else if product_path(request.uri().path()).is_some() {
        product_not_found()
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
    fn standalone_pki_checks_exact_method_and_segment_boundaries() {
        let mode = KeyloMode::StandalonePki;
        assert!(route_enabled_for_method(
            &mode,
            &Method::POST,
            "/v1/admin/private-ca/trust-domains"
        ));
        assert!(route_enabled_for_method(
            &mode,
            &Method::GET,
            "/v1/admin/private-ca/trust-domains/domain-1"
        ));
        assert!(route_enabled_for_method(
            &mode,
            &Method::HEAD,
            "/v1/admin/private-ca/trust-domains/domain-1"
        ));
        assert!(route_enabled_for_method(
            &mode,
            &Method::OPTIONS,
            "/v1/admin/private-ca/trust-domains/domain-1"
        ));
        assert!(!route_enabled_for_method(
            &mode,
            &Method::GET,
            "/v1/admin/private-ca/trust-domains"
        ));
        assert!(!route_enabled_for_method(
            &mode,
            &Method::POST,
            "/v1/admin/private-ca/trust-domains-extra"
        ));
        assert!(!route_enabled_for_method(
            &mode,
            &Method::POST,
            "/v1/admin/private-ca/profiles/profile-1/activate/extra"
        ));
        assert!(route_enabled_for_method(
            &mode,
            &Method::GET,
            "/setup/assets/admin/main.js"
        ));
    }

    #[test]
    fn product_path_matching_requires_complete_segments() {
        let path = "/api/v1/organizations/org-1/members/principal-1/roles";
        assert_eq!(product_path(path).unwrap().id, "getMemberRoles");
        for invalid in [
            "/api/v1/organizations//members/principal-1/roles",
            "/api/v1/organizations/org-1/members/principal-1/roles/extra",
            "/api/v1/organizations/org-1/members/principal-1/roles-extra",
        ] {
            assert!(product_path(invalid).is_none(), "{invalid}");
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
