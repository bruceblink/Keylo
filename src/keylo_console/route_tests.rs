use super::registry::PRODUCT_ROUTES;
use super::routes;
use crate::db::RateDecision;
use crate::state::AppState;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use tower::ServiceExt;

#[test]
fn rate_store_failure_is_not_reported_as_exhaustion() {
    use super::routes::rate_status;
    assert_eq!(rate_status(RateDecision::Allowed { count: 1 }), None);
    assert_eq!(
        rate_status(RateDecision::Exhausted { count: 2 }),
        Some(StatusCode::TOO_MANY_REQUESTS)
    );
    assert_eq!(
        rate_status(RateDecision::Unavailable),
        Some(StatusCode::SERVICE_UNAVAILABLE)
    );
}

#[tokio::test]
async fn local_rate_decision_consumes_each_request_once() {
    let config = crate::startup::tests::test_config();
    let state = AppState::new(config, None).unwrap();
    assert_eq!(
        state.auth_rate_decision("console:test", 60, 1).await,
        RateDecision::Allowed { count: 1 }
    );
    assert_eq!(
        state.auth_rate_decision("console:test", 60, 1).await,
        RateDecision::Exhausted { count: 1 }
    );
}

fn router() -> axum::Router {
    let state = AppState::new(crate::startup::tests::test_config(), None).unwrap();
    routes().with_state(state)
}

#[tokio::test]
async fn bootstrap_without_database_is_unavailable_and_uncacheable() {
    let response = router()
        .oneshot(
            Request::builder()
                .uri("/api/v1/bootstrap")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert!(response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .contains("__Host-keylo-session="));
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["installation"], "unavailable");
    assert_eq!(json["site_name"], "Keylo");
    assert!(json["mfa_setup_available"].is_boolean());
    assert!(json["mfa_setup_required"].is_boolean());
    assert!(json["csrf_token"]
        .as_str()
        .is_some_and(|token| !token.is_empty()));
}

#[tokio::test]
async fn installation_without_browser_state_is_forbidden() {
    let response = router()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/installation")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let id = response.headers()["x-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["code"], "permission_denied");
    assert_eq!(json["request_id"], id);
}

#[test]
fn product_registry_matches_every_implemented_openapi_operation() {
    let spec: Value =
        serde_json::from_str(include_str!("../../docs/design/keylo.openapi.json")).unwrap();
    assert_eq!(spec["servers"][0]["url"], "/api/v1");
    let implemented = spec["x-implemented-operations"].as_array().unwrap();
    let ids: BTreeSet<_> = implemented.iter().map(|id| id.as_str().unwrap()).collect();
    assert_eq!(ids.len(), implemented.len());
    let mut declared = BTreeMap::new();
    for (path, methods) in spec["paths"].as_object().unwrap() {
        for (method, operation) in methods.as_object().unwrap() {
            if method == "parameters" {
                assert!(operation.is_array());
                continue;
            }
            assert!(matches!(
                method.as_str(),
                "get" | "post" | "put" | "delete" | "patch" | "head" | "options" | "trace"
            ));
            let id = operation["operationId"].as_str().unwrap();
            assert!(declared
                .insert(id, (format!("/api/v1{path}"), method.as_str()))
                .is_none());
        }
    }
    let mut mounted_ids = BTreeSet::new();
    let mut mounted_paths = BTreeSet::new();
    for route in PRODUCT_ROUTES {
        assert!(mounted_ids.insert(route.id));
        assert!(mounted_paths.insert((route.path, route.method.as_str())));
        let (path, method) = declared
            .get(route.id)
            .expect("registered operation exists in OpenAPI");
        assert_eq!(path, route.path);
        assert_eq!(*method, route.method.as_str());
    }
    assert_eq!(
        mounted_ids, ids,
        "implemented operations must match the mounted router"
    );
}

// Keep the expected route list independent of the router's mode policy.
fn product_route_requires_organization_management(id: &str) -> bool {
    matches!(
        id,
        "listOrganizationInvitations"
            | "inviteMember"
            | "getAnnouncementApprovalWorkflow"
            | "getAnnouncementArchiveApprovalWorkflow"
            | "replaceAnnouncementApprovalDraft"
            | "replaceAnnouncementArchiveApprovalDraft"
            | "publishAnnouncementApprovalWorkflow"
            | "publishAnnouncementArchiveApprovalWorkflow"
            | "deactivateAnnouncementApprovalWorkflow"
            | "deactivateAnnouncementArchiveApprovalWorkflow"
            | "listOrganizationApprovals"
            | "submitOrganizationApproval"
            | "getOrganizationApproval"
            | "decideOrganizationApproval"
            | "withdrawOrganizationApproval"
            | "executeOrganizationApproval"
            | "previewOrganizationDictionaryImport"
            | "getOrganizationJobCatalog"
            | "listOrganizationJobs"
            | "createOrganizationJob"
            | "getOrganizationJob"
            | "cancelOrganizationJob"
            | "downloadOrganizationJobResult"
            | "deleteOrganizationJobResult"
            | "listOrganizationFiles"
            | "createOrganizationFile"
            | "getOrganizationFile"
            | "deleteOrganizationFile"
            | "downloadOrganizationFile"
            | "acceptInvitation"
            | "listOrganizationMembers"
            | "getOrganizationMember"
            | "listOrganizationRoles"
            | "listOrganizationRolePermissions"
            | "createOrganizationRole"
            | "getOrganizationRole"
            | "getOrganizationRoleEditContext"
            | "replaceOrganizationRole"
            | "replaceOrganizationRoleStatus"
            | "listOrganizationDepartments"
            | "listOrganizationApplications"
            | "createOrganizationApplication"
            | "getOrganizationApplication"
            | "replaceOrganizationApplication"
            | "replaceOrganizationApplicationStatus"
            | "getApplicationOidcClient"
            | "createApplicationOidcClient"
            | "replaceApplicationOidcClient"
            | "rotateApplicationOidcClientSecret"
            | "createOrganizationDepartment"
            | "getOrganizationDepartment"
            | "replaceOrganizationDepartment"
            | "replaceOrganizationDepartmentStatus"
            | "listOrganizationRoleMembers"
            | "getMemberRoles"
            | "replaceMemberRoles"
            | "listOrganizationAuditEvents"
            | "listInboxMessages"
            | "getInboxMessage"
            | "replaceInboxMessageState"
            | "getWorkbench"
            | "getOrganizationWorkbench"
            | "getOrganizationDashboardMetrics"
            | "getPlatformDashboardMetrics"
            | "getPlatformDashboardInsights"
            | "getOrganizationDashboardInsights"
            | "getPlatformDashboardLoginStatistics"
            | "getOrganizationDashboardLoginStatistics"
            | "getOrganizationDashboardDictionaryJobHealth"
            | "getPlatformDashboardHealth"
            | "getOrganizationDashboardHealth"
            | "listPlatformAuditEvents"
            | "listPlatformAccounts"
            | "getPlatformAccount"
            | "replacePlatformAccountStatus"
            | "listPlatformIdentitySources"
            | "createPlatformIdentitySource"
            | "getPlatformIdentitySource"
            | "replacePlatformIdentitySource"
            | "replacePlatformIdentitySourceStatus"
            | "listPlatformCertificates"
            | "listPlatformCertificateRenewalAlerts"
            | "getPlatformCertificate"
            | "revokePlatformCertificate"
            | "getPlatformCertificateRenewalRecovery"
            | "queuePlatformCertificateRenewalRecovery"
            | "listPlatformTrustDomains"
            | "createPlatformTrustDomain"
            | "getPlatformTrustDomain"
            | "disablePlatformTrustDomain"
            | "listPlatformCertificateProfiles"
            | "createPlatformCertificateProfile"
            | "getPlatformCertificateProfile"
            | "activatePlatformCertificateProfile"
            | "listPlatformWorkloadIdentities"
            | "createPlatformWorkloadIdentity"
            | "listPlatformWorkloadIdentityCandidates"
            | "getPlatformWorkloadIdentity"
            | "replacePlatformWorkloadIdentityStatus"
            | "listPlatformDictionaries"
            | "createPlatformDictionary"
            | "getPlatformDictionary"
            | "replacePlatformDictionary"
            | "deletePlatformDictionary"
            | "listOrganizationDictionaries"
            | "createOrganizationDictionary"
            | "getOrganizationDictionary"
            | "replaceOrganizationDictionary"
            | "deleteOrganizationDictionary"
            | "getPublicDictionary"
            | "getPublishedOrganizationDictionary"
            | "listPlatformParameters"
            | "getPlatformParameter"
            | "replacePlatformParameter"
            | "listOrganizationParameters"
            | "getOrganizationParameter"
            | "replaceOrganizationParameter"
            | "listPlatformAnnouncements"
            | "createPlatformAnnouncement"
            | "getPlatformAnnouncement"
            | "replacePlatformAnnouncement"
            | "setPlatformAnnouncementStatus"
            | "listOrganizationAnnouncements"
            | "createOrganizationAnnouncement"
            | "getOrganizationAnnouncement"
            | "replaceOrganizationAnnouncement"
            | "setOrganizationAnnouncementStatus"
            | "listPublishedAnnouncements"
            | "listPublishedOrganizationAnnouncements"
    )
}

#[test]
fn product_routes_follow_mode_and_use_real_path_segments() {
    use crate::{config::KeyloMode, middleware::mode::route_enabled_for_method};
    use axum::http::Method;

    for mode in [
        KeyloMode::StandaloneAdmin,
        KeyloMode::StandaloneIam,
        KeyloMode::SaasPlatform,
        KeyloMode::StandalonePki,
    ] {
        for route in PRODUCT_ROUTES {
            let method =
                Method::from_bytes(route.method.as_str().to_uppercase().as_bytes()).unwrap();
            let path = route
                .path
                .replace("{organization_id}", "org-1")
                .replace("{member_id}", "principal-1")
                .replace("{role_id}", "role-1")
                .replace("{user_id}", "user-1")
                .replace("{source_id}", "source-1")
                .replace("{certificate_id}", "certificate-1")
                .replace("{trust_domain_id}", "domain-1")
                .replace("{profile_id}", "profile-1")
                .replace("{binding_id}", "binding-1")
                .replace("{code}", "colors")
                .replace("{key}", "workbench.show_activity")
                .replace("{announcement_id}", "announcement-1")
                .replace("{file_id}", "0195b4e2-0000-7000-8000-000000000001")
                .replace("{job_id}", "0195b4e2-0000-7000-8000-000000000001")
                .replace("{approval_id}", "0195b4e2-0000-7000-8000-000000000001")
                .replace("{message_id}", "message-1")
                .replace("{operation_id}", "0195b4e2-0000-7000-8000-000000000001");
            let organization_route = product_route_requires_organization_management(route.id);
            let expected = !organization_route
                || matches!(mode, KeyloMode::StandaloneAdmin | KeyloMode::SaasPlatform);
            assert_eq!(
                route_enabled_for_method(&mode, &method, &path),
                expected,
                "{mode:?}: {path}"
            );
            if organization_route && matches!(mode, KeyloMode::StandalonePki) {
                assert!(!route_enabled_for_method(
                    &mode,
                    &method,
                    &format!("{path}/extra")
                ));
            }
        }
    }
    assert!(!route_enabled_for_method(
        &KeyloMode::StandalonePki,
        &Method::PATCH,
        "/api/v1/session"
    ));
    assert!(!route_enabled_for_method(
        &KeyloMode::Invalid("invalid".into()),
        &Method::GET,
        "/api/v1/session"
    ));
}

#[tokio::test]
async fn disabled_organization_routes_return_product_error() {
    use crate::config::KeyloMode;
    for mode in [KeyloMode::StandaloneIam, KeyloMode::StandalonePki] {
        let mut config = crate::startup::tests::test_config();
        config.mode = mode;
        let app = crate::startup::init_app_router_with_config(config);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/organizations/org-1/members/principal-1/roles")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let request_id = response.headers()["x-request-id"]
            .to_str()
            .unwrap()
            .to_owned();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let error: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(error["code"], "not_found");
        assert_eq!(error["request_id"], request_id);
    }
}

#[tokio::test]
async fn unclassified_operations_and_methods_are_not_mounted() {
    for (method, path, status) in [
        ("PATCH", "/api/v1/session", StatusCode::METHOD_NOT_ALLOWED),
        (
            "GET",
            "/api/v1/session/verification",
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        (
            "GET",
            "/api/v1/session/step-up",
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        (
            "POST",
            "/api/v1/session/organization",
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        ("GET", "/api/v1/organizations", StatusCode::NOT_FOUND),
        ("GET", "/api/v1/unknown", StatusCode::NOT_FOUND),
        ("POST", "/api/v1/bootstrap", StatusCode::METHOD_NOT_ALLOWED),
        ("HEAD", "/api/v1/bootstrap", StatusCode::METHOD_NOT_ALLOWED),
        (
            "GET",
            "/api/v1/installation",
            StatusCode::METHOD_NOT_ALLOWED,
        ),
    ] {
        let response = router()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), status, "{method} {path}");
    }
}

#[tokio::test]
async fn session_routes_reject_missing_browser_credentials() {
    for (method, path, expected) in [
        ("GET", "/api/v1/session", StatusCode::UNAUTHORIZED),
        ("GET", "/api/v1/account/profile", StatusCode::UNAUTHORIZED),
        ("PUT", "/api/v1/account/profile", StatusCode::UNAUTHORIZED),
        (
            "GET",
            "/api/v1/account/workspace-tabs",
            StatusCode::UNAUTHORIZED,
        ),
        (
            "PUT",
            "/api/v1/account/workspace-tabs",
            StatusCode::UNAUTHORIZED,
        ),
        ("POST", "/api/v1/session", StatusCode::FORBIDDEN),
        ("DELETE", "/api/v1/session", StatusCode::UNAUTHORIZED),
        (
            "POST",
            "/api/v1/session/verification",
            StatusCode::FORBIDDEN,
        ),
        ("POST", "/api/v1/session/step-up", StatusCode::UNAUTHORIZED),
        (
            "PUT",
            "/api/v1/session/organization",
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let response = router()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected, "{method} {path}");
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert!(response.headers().contains_key("x-request-id"));
    }
}

#[tokio::test]
async fn organization_reads_require_a_browser_session() {
    for path in [
        "/api/v1/organizations/org-1/members",
        "/api/v1/organizations/org-1/roles",
        "/api/v1/organizations/org-1/role-permissions",
        "/api/v1/organizations/org-1/roles/role-1",
        "/api/v1/organizations/org-1/roles/role-1/members",
        "/api/v1/organizations/org-1/members/principal-1/roles",
        "/api/v1/organizations/org-1/audit-events",
        "/api/v1/operations/0195b4e2-0000-7000-8000-000000000001",
    ] {
        let response = router()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert!(response.headers().contains_key("x-request-id"));
    }
}

#[tokio::test]
async fn invitation_routes_require_browser_state() {
    for (path, status) in [
        (
            "/api/v1/organizations/org-1/roles",
            StatusCode::UNAUTHORIZED,
        ),
        (
            "/api/v1/organizations/org-1/invitations",
            StatusCode::UNAUTHORIZED,
        ),
        ("/api/v1/invitations/accept", StatusCode::FORBIDDEN),
    ] {
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), status, "{path}");
        assert_eq!(response.headers()["cache-control"], "no-store");
    }
}

#[tokio::test]
async fn invitation_history_is_a_protected_get_only() {
    for (method, status) in [
        ("GET", StatusCode::UNAUTHORIZED),
        ("HEAD", StatusCode::METHOD_NOT_ALLOWED),
        ("PUT", StatusCode::METHOD_NOT_ALLOWED),
        ("DELETE", StatusCode::METHOD_NOT_ALLOWED),
    ] {
        let response = router()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri("/api/v1/organizations/org-1/invitations?q=private")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()["cache-control"], "no-store");
    }
}
