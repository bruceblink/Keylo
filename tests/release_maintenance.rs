use axum::{
    body::Body,
    http::{Request, StatusCode},
    routing::any,
    Router,
};
use keylo::release_maintenance::MaintenanceMode;
use tower::ServiceExt;

fn router(setting: Option<&str>) -> Router {
    MaintenanceMode::from_setting(setting)
        .unwrap()
        .wrap(Router::new().fallback(any(|| async { (StatusCode::CREATED, "original") })))
}

async fn status(router: &Router, method: &str, uri: &str) -> (u16, Option<String>) {
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let cache = response
        .headers()
        .get("cache-control")
        .map(|v| v.to_str().unwrap().to_owned());
    (response.status().as_u16(), cache)
}

#[test]
fn settings_are_strict_and_default_off() {
    for value in [None, Some("false"), Some("true")] {
        assert!(MaintenanceMode::from_setting(value).is_ok());
    }
    for value in ["", "TRUE", "1", " true", "false ", "yes"] {
        assert!(MaintenanceMode::from_setting(Some(value)).is_err());
    }
}

#[tokio::test]
async fn only_exact_get_probes_are_allowed() {
    let app = router(Some("true"));
    for path in ["/healthz", "/readyz", "/api/v1/bootstrap"] {
        assert_eq!(status(&app, "GET", path).await.0, 201);
        for (method, uri) in [
            ("HEAD", path.to_owned()),
            ("POST", path.to_owned()),
            ("GET", format!("{path}?x=1")),
            ("GET", format!("{path}/")),
        ] {
            assert_eq!(status(&app, method, &uri).await.0, 503);
        }
    }
}

#[tokio::test]
async fn all_other_requests_are_blocked_and_disabling_restores_behavior() {
    let enabled = router(Some("true"));
    let disabled = router(Some("false"));
    for path in [
        "/",
        "/metrics",
        "/setup",
        "/setup/initialize",
        "/v1/auth/token",
        "/v1/oidc/token",
        "/api/v1/session",
        "/v1/machine",
        "/ws",
        "/unknown",
    ] {
        for method in ["GET", "POST", "PUT", "DELETE", "OPTIONS"] {
            let (code, cache) = status(&enabled, method, path).await;
            assert_eq!(code, 503, "{method} {path}");
            assert_eq!(cache.as_deref(), Some("no-store"));
            assert_eq!(status(&disabled, method, path).await.0, 201);
        }
    }
    assert_eq!(
        status(&router(None), "POST", "/api/v1/session").await.0,
        201
    );
}

#[tokio::test]
async fn registered_get_route_is_guarded_before_method_dispatch() {
    let original = keylo::startup::init_app_router();
    let enabled = MaintenanceMode::from_setting(Some("true"))
        .unwrap()
        .wrap(original.clone());
    let disabled = MaintenanceMode::from_setting(Some("false"))
        .unwrap()
        .wrap(original);
    assert_eq!(status(&enabled, "GET", "/healthz").await.0, 200);
    for method in ["POST", "OPTIONS", "HEAD"] {
        let response = enabled
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers().get("retry-after").unwrap(), "120");
        assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
        assert_ne!(status(&disabled, method, "/healthz").await.0, 503);
    }
    let response = enabled
        .oneshot(
            Request::builder()
                .uri("/ws")
                .header("connection", "upgrade")
                .header("upgrade", "websocket")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn websocket_upgrade_cannot_use_a_probe_path() {
    let app = router(Some("true"));
    for path in ["/healthz", "/readyz", "/api/v1/bootstrap"] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header("connection", "upgrade")
                    .header("upgrade", "websocket")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}

#[cfg(unix)]
#[test]
fn invalid_unicode_fails_without_disclosing_the_value() {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt, process::Command};
    let output = Command::new(env!("CARGO_BIN_EXE_keylo"))
        .arg("serve")
        .env(
            "KEYLO_MAINTENANCE_MODE",
            OsString::from_vec(b"private-marker\xff".to_vec()),
        )
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("KEYLO_MAINTENANCE_MODE"));
    assert!(!stderr.contains("private-marker"));
}
