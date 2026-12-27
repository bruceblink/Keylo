//! Product API routes. Browser credentials and request bodies are never logged.

use super::{
    announcement_routes, approval_routes, approval_workflow_routes, browser, dashboard,
    dashboard_health, dashboard_insights, dictionary_job_health, dictionary_job_routes,
    dictionary_routes, file_routes, installation, invitation_accept_routes, invitation_routes,
    login_statistics, organization_receipt_routes, organization_role_routes, organization_routes,
    parameter_routes, platform_account_routes,
    registry::{BrowserBoundary, BusinessBoundary, ProductMethod, PRODUCT_ROUTES},
    session_routes, sessions, workbench,
};
use crate::{config::KeyloMode, state::AppState};
use axum::{
    extract::{rejection::JsonRejection, DefaultBodyLimit, Extension, State},
    http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{on, MethodRouter},
    Json, Router,
};
use serde::Serialize;
use serde_json::json;
use std::time::Duration;
use uuid::Uuid;

#[derive(Clone)]
pub(super) struct RequestId(pub(super) String);

/// Mount the product paths independently of legacy management routes.
pub fn routes() -> Router<AppState> {
    let mut router = Router::new();
    for route in PRODUCT_ROUTES {
        router = router.route(route.path, handler(route.boundary, route.method));
    }
    router
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(middleware::from_fn(request_metadata))
}

fn handler(boundary: BrowserBoundary, method: ProductMethod) -> MethodRouter<AppState> {
    let filter = method.filter();
    match boundary {
        BrowserBoundary::Bootstrap => on(filter, bootstrap),
        BrowserBoundary::Installation => on(filter, install),
        BrowserBoundary::SessionRead => on(filter, session_routes::read),
        BrowserBoundary::Login => on(filter, session_routes::login),
        BrowserBoundary::Logout => on(filter, session_routes::logout),
        BrowserBoundary::LoginVerification => on(filter, session_routes::verify_login),
        BrowserBoundary::StepUp => on(filter, session_routes::verify_step_up),
        BrowserBoundary::OrganizationSelection => on(filter, session_routes::select_organization),
        BrowserBoundary::InviteMember => on(filter, invitation_routes::create),
        BrowserBoundary::AcceptInvitation => on(filter, invitation_accept_routes::accept),
        BrowserBoundary::OrganizationMembers => on(filter, organization_routes::members),
        BrowserBoundary::OrganizationMember => on(filter, organization_routes::member),
        BrowserBoundary::OrganizationRoles => on(filter, organization_routes::roles),
        BrowserBoundary::MemberRoles => on(filter, organization_routes::member_roles),
        BrowserBoundary::ReplaceMemberRoles => on(filter, organization_role_routes::replace),
        BrowserBoundary::OrganizationAuditEvents => {
            on(filter, organization_receipt_routes::audit_events)
        }
        BrowserBoundary::OperationReceipt => on(filter, organization_receipt_routes::operation),
        BrowserBoundary::Business(boundary) => business_handler(boundary, method),
    }
}

/// Each business boundary has an explicit handler.
fn business_handler(boundary: BusinessBoundary, method: ProductMethod) -> MethodRouter<AppState> {
    let filter = method.filter();
    match boundary {
        BusinessBoundary::AnnouncementApprovalWorkflowGet => {
            on(filter, approval_workflow_routes::get)
        }
        BusinessBoundary::AnnouncementApprovalDraft => on(filter, approval_workflow_routes::draft),
        BusinessBoundary::AnnouncementApprovalPublish => {
            on(filter, approval_workflow_routes::publish)
        }
        BusinessBoundary::AnnouncementApprovalDeactivate => {
            on(filter, approval_workflow_routes::deactivate)
        }
        BusinessBoundary::OrganizationApprovalList => on(filter, approval_routes::list),
        BusinessBoundary::OrganizationApprovalSubmit => on(filter, approval_routes::submit),
        BusinessBoundary::OrganizationApprovalGet => on(filter, approval_routes::get),
        BusinessBoundary::OrganizationApprovalDecision => on(filter, approval_routes::decide),
        BusinessBoundary::OrganizationApprovalWithdrawal => on(filter, approval_routes::withdraw),
        BusinessBoundary::OrganizationApprovalExecution => on(filter, approval_routes::execute),
        BusinessBoundary::OrganizationJobList => on(filter, dictionary_job_routes::list),
        BusinessBoundary::OrganizationJobCreate => on(filter, dictionary_job_routes::create),
        BusinessBoundary::OrganizationJobImportPreview => {
            on(filter, dictionary_job_routes::preview)
        }
        BusinessBoundary::OrganizationJobGet => on(filter, dictionary_job_routes::get),
        BusinessBoundary::OrganizationJobCancel => on(filter, dictionary_job_routes::cancel),
        BusinessBoundary::OrganizationJobResult => on(filter, dictionary_job_routes::result),
        BusinessBoundary::OrganizationFileList => on(filter, file_routes::list),
        BusinessBoundary::OrganizationFileCreate => on(filter, file_routes::create),
        BusinessBoundary::OrganizationFileGet => on(filter, file_routes::get),
        BusinessBoundary::OrganizationFileDownload => on(filter, file_routes::download),
        BusinessBoundary::PlatformWorkbench => on(filter, workbench::platform),
        BusinessBoundary::OrganizationWorkbench => on(filter, workbench::organization),
        BusinessBoundary::PlatformDashboardMetrics => on(filter, dashboard::platform),
        BusinessBoundary::OrganizationDashboardMetrics => on(filter, dashboard::organization),
        BusinessBoundary::PlatformDashboardHealth => on(filter, dashboard_health::platform),
        BusinessBoundary::OrganizationDashboardHealth => on(filter, dashboard_health::organization),
        BusinessBoundary::PlatformDashboardInsights => on(filter, dashboard_insights::platform),
        BusinessBoundary::OrganizationDashboardInsights => {
            on(filter, dashboard_insights::organization)
        }
        BusinessBoundary::PlatformDashboardLoginStatistics => {
            on(filter, login_statistics::platform)
        }
        BusinessBoundary::OrganizationDashboardLoginStatistics => {
            on(filter, login_statistics::organization)
        }
        BusinessBoundary::OrganizationDashboardDictionaryJobHealth => {
            on(filter, dictionary_job_health::organization)
        }
        BusinessBoundary::PlatformAnnouncementList => {
            on(filter, announcement_routes::platform_list)
        }
        BusinessBoundary::PlatformAnnouncementCreate => {
            on(filter, announcement_routes::platform_create)
        }
        BusinessBoundary::PlatformAnnouncementGet => on(filter, announcement_routes::platform_get),
        BusinessBoundary::PlatformAnnouncementReplace => {
            on(filter, announcement_routes::platform_replace)
        }
        BusinessBoundary::PlatformAnnouncementStatus => {
            on(filter, announcement_routes::platform_status)
        }
        BusinessBoundary::OrganizationAnnouncementList => {
            on(filter, announcement_routes::organization_list)
        }
        BusinessBoundary::OrganizationAnnouncementCreate => {
            on(filter, announcement_routes::organization_create)
        }
        BusinessBoundary::OrganizationAnnouncementGet => {
            on(filter, announcement_routes::organization_get)
        }
        BusinessBoundary::OrganizationAnnouncementReplace => {
            on(filter, announcement_routes::organization_replace)
        }
        BusinessBoundary::OrganizationAnnouncementStatus => {
            on(filter, announcement_routes::organization_status)
        }
        BusinessBoundary::PlatformPublishedAnnouncements => {
            on(filter, announcement_routes::platform_published)
        }
        BusinessBoundary::OrganizationPublishedAnnouncements => {
            on(filter, announcement_routes::organization_published)
        }
        BusinessBoundary::PlatformParameterList => on(filter, parameter_routes::platform_list),
        BusinessBoundary::PlatformParameterGet => on(filter, parameter_routes::platform_get),
        BusinessBoundary::PlatformParameterReplace => {
            on(filter, parameter_routes::platform_replace)
        }
        BusinessBoundary::OrganizationParameterList => {
            on(filter, parameter_routes::organization_list)
        }
        BusinessBoundary::OrganizationParameterGet => {
            on(filter, parameter_routes::organization_get)
        }
        BusinessBoundary::OrganizationParameterReplace => {
            on(filter, parameter_routes::organization_replace)
        }
        BusinessBoundary::PlatformAuditEvents => {
            on(filter, organization_receipt_routes::platform_audit_events)
        }
        BusinessBoundary::PlatformAccountList => on(filter, platform_account_routes::list),
        BusinessBoundary::PlatformAccountGet => on(filter, platform_account_routes::get),
        BusinessBoundary::PlatformDictionaryList => on(filter, dictionary_routes::platform_list),
        BusinessBoundary::PlatformDictionaryGet => on(filter, dictionary_routes::platform_get),
        BusinessBoundary::PlatformDictionaryCreate => {
            on(filter, dictionary_routes::platform_create)
        }
        BusinessBoundary::PlatformDictionaryReplace => {
            on(filter, dictionary_routes::platform_replace)
        }
        BusinessBoundary::OrganizationDictionaryList => {
            on(filter, dictionary_routes::organization_list)
        }
        BusinessBoundary::OrganizationDictionaryGet => {
            on(filter, dictionary_routes::organization_get)
        }
        BusinessBoundary::OrganizationDictionaryCreate => {
            on(filter, dictionary_routes::organization_create)
        }
        BusinessBoundary::OrganizationDictionaryReplace => {
            on(filter, dictionary_routes::organization_replace)
        }
        BusinessBoundary::PublicDictionaryGet => on(filter, dictionary_routes::public_get),
        BusinessBoundary::PublishedOrganizationDictionaryGet => {
            on(filter, dictionary_routes::published_get)
        }
    }
}

async fn request_metadata(mut request: Request<axum::body::Body>, next: Next) -> Response {
    let id = RequestId(Uuid::new_v4().to_string());
    let header_id = HeaderValue::from_str(&id.0).expect("UUID is a valid header");
    request.extensions_mut().insert(id);
    // Axum dispatches HEAD to GET by default; product operations are explicit.
    let mut response = if request.method() == Method::HEAD {
        StatusCode::METHOD_NOT_ALLOWED.into_response()
    } else {
        next.run(request).await
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert("x-request-id", header_id);
    response
}

#[derive(Serialize)]
struct Bootstrap {
    installation: &'static str,
    mode: String,
    site_name: &'static str,
    modules: Vec<&'static str>,
    login_methods: Vec<&'static str>,
    api_version: &'static str,
    csrf_token: String,
}

async fn bootstrap(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    headers: HeaderMap,
) -> Response {
    if !browser::read_origin_allowed(&headers, &state.config.cors_allowed_origins) {
        return forbidden(&id);
    }
    if !prepare_bootstrap_connection_if_capacity(&state).await {
        return unavailable(&id);
    }
    if let Some(response) = rate_failure(&state, &id, "console:bootstrap", true).await {
        return response;
    }
    let cookies = browser::BrowserCookies::new(state.config.jwt_private_key_pem.as_bytes());
    let encoded = match browser::cookie(&headers, browser::SESSION_COOKIE) {
        Ok(value) => value,
        Err(_) => return forbidden(&id),
    };
    let now = chrono::Utc::now().timestamp();
    let previous = encoded.and_then(|value| cookies.open(value, now));
    let browser_state = match restore_browser(&state, previous, now).await {
        Ok(browser_state) => browser_state,
        Err(()) => return unavailable(&id),
    };
    let installation = match state.db.as_deref() {
        Some(pool) => match installation::is_installed(pool).await {
            Ok(true) => "ready",
            Ok(false) if state.config.installation_credential.is_some() => "setup_required",
            Ok(false) => "unavailable",
            Err(_) => return unavailable(&id),
        },
        None => "unavailable",
    };
    if matches!(state.config.mode, KeyloMode::Invalid(_)) {
        return unavailable(&id);
    }
    let manifest = state.config.mode.mode_manifest();
    let Some(cookie) = cookies
        .seal(&browser_state)
        .and_then(|value| browser::browser_cookie(&value, &browser_state))
    else {
        return unavailable(&id);
    };
    let mut response = Json(Bootstrap {
        installation,
        mode: manifest.mode,
        site_name: "Keylo",
        modules: manifest
            .modules
            .into_iter()
            .filter(|module| module.state == crate::mode_manifest::ModeModuleState::Enabled)
            .map(|module| module.key)
            .collect(),
        login_methods: vec!["password"],
        api_version: "1",
        csrf_token: browser_state.csrf,
    })
    .into_response();
    response.headers_mut().insert(header::SET_COOKIE, cookie);
    response
}

/// Prepare an available PostgreSQL connection before the bounded security transaction.
/// The bootstrap route has already checked the browser origin.
async fn prepare_bootstrap_connection_if_capacity(state: &AppState) -> bool {
    if state.config.security_state_backend != "postgres" {
        return true;
    }
    let Some(pool) = state.db.as_deref() else {
        return true;
    };
    // A nonzero size can consist entirely of checked-out connections. Prepare
    // one only when the pool has no idle connection and can still grow.
    if pool.num_idle() > 0 || pool.size() >= pool.options().get_max_connections() {
        return true;
    }

    // One deadline covers connection setup and its return to the pool.
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut connection = pool.acquire().await.map_err(|error| match error {
            sqlx::Error::PoolClosed => "pool_closed",
            sqlx::Error::PoolTimedOut => "pool_timeout",
            _ => "connection",
        })?;
        return_bootstrap_connection(&mut connection).await;
        if pool.is_closed() {
            return Err("pool_closed");
        }
        if pool.size() == 0 {
            return Err("return_failed");
        }
        Ok(())
    })
    .await;
    let failure = match result {
        Ok(Ok(())) => return true,
        Ok(Err(failure)) => failure,
        Err(_) => "timeout",
    };
    tracing::warn!(failure, "Console bootstrap connection preparation failed");
    false
}

/// SQLx 0.9.1 exposes this hidden API to await the return to the pool.
/// Dropping the connection schedules its return, which can race the next acquire.
/// Recheck this behavior when upgrading SQLx.
async fn return_bootstrap_connection(connection: &mut sqlx::pool::PoolConnection<sqlx::Postgres>) {
    connection.return_to_pool().await;
}

async fn restore_browser(
    state: &AppState,
    previous: Option<browser::BrowserState>,
    now: i64,
) -> Result<browser::BrowserState, ()> {
    let Some(previous) = previous else {
        return Ok(browser::BrowserState::anonymous(now));
    };
    let Some(token) = previous.session_token() else {
        return Ok(previous);
    };
    let pool = state.db.as_deref().ok_or(())?;
    if sessions::live_session(pool, token)
        .await
        .map_err(|_| ())?
        .is_some()
    {
        Ok(previous)
    } else {
        Ok(browser::BrowserState::anonymous(now))
    }
}

async fn install(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    headers: HeaderMap,
    payload: Result<Json<installation::InstallationRequest>, JsonRejection>,
) -> Response {
    if let Some(response) = rate_failure(&state, &id, "console:installation", false).await {
        return response;
    }
    let cookies = browser::BrowserCookies::new(state.config.jwt_private_key_pem.as_bytes());
    let browser_state = browser::cookie(&headers, browser::SESSION_COOKIE)
        .ok()
        .flatten()
        .and_then(|value| cookies.open(value, chrono::Utc::now().timestamp()));
    let Some(browser_state) = browser_state else {
        return forbidden(&id);
    };
    if browser_state.session_token().is_some()
        || !browser::valid_write(&headers, &state.config.cors_allowed_origins, &browser_state)
    {
        return forbidden(&id);
    }
    let Ok(Json(payload)) = payload else {
        return invalid(&id, None);
    };
    if let Err(field) = payload.validate() {
        return invalid(&id, Some(field));
    }
    let Some(pool) = state.db.as_deref() else {
        return unavailable(&id);
    };
    match installation::install(
        pool,
        state.config.installation_credential.as_deref(),
        payload,
        &id.0,
    )
    .await
    {
        Ok(result) => (StatusCode::CREATED, Json(result)).into_response(),
        Err(installation::InstallError::AlreadyInstalled) => error(
            &id,
            StatusCode::CONFLICT,
            "already_installed",
            "系统已完成初始化，请登录。",
        ),
        Err(installation::InstallError::Forbidden) => forbidden(&id),
        Err(installation::InstallError::Unavailable) => unavailable(&id),
    }
}

pub(super) fn rate_status(decision: crate::db::RateDecision) -> Option<StatusCode> {
    match decision {
        crate::db::RateDecision::Allowed { .. } => None,
        crate::db::RateDecision::Exhausted { .. } => Some(StatusCode::TOO_MANY_REQUESTS),
        crate::db::RateDecision::Unavailable => Some(StatusCode::SERVICE_UNAVAILABLE),
    }
}

pub(super) async fn rate_failure(
    state: &AppState,
    id: &RequestId,
    key: &str,
    public: bool,
) -> Option<Response> {
    let config = &state.config;
    let max = if public {
        config.auth_global_rate_limit_max_requests
    } else {
        config.auth_rate_limit_max_requests
    };
    let decision = state
        .auth_rate_decision(key, config.auth_rate_limit_window_seconds, max)
        .await;
    match rate_status(decision) {
        None => None,
        Some(StatusCode::TOO_MANY_REQUESTS) => Some(rate_limited(id, state)),
        Some(_) => Some(unavailable(id)),
    }
}

pub(super) fn error(id: &RequestId, status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(json!({"code": code, "message": message, "request_id": id.0})),
    )
        .into_response()
}

pub(super) fn forbidden(id: &RequestId) -> Response {
    error(
        id,
        StatusCode::FORBIDDEN,
        "permission_denied",
        "无权执行此操作。",
    )
}

pub(super) fn unavailable(id: &RequestId) -> Response {
    error(
        id,
        StatusCode::SERVICE_UNAVAILABLE,
        "unavailable",
        "服务暂不可用，请稍后重试。",
    )
}

pub(super) fn invalid(id: &RequestId, field: Option<&str>) -> Response {
    let mut body =
        json!({"code": "validation_failed", "message": "请检查输入。", "request_id": id.0});
    if let Some(field) = field {
        body["issues"] = json!([{"path": field.split('.').collect::<Vec<_>>(),
            "code": "invalid", "message": "输入无效。"}]);
    }
    (StatusCode::BAD_REQUEST, Json(body)).into_response()
}

pub(super) fn rate_limited(id: &RequestId, state: &AppState) -> Response {
    let mut response = error(
        id,
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limited",
        "请求过于频繁。",
    );
    if let Ok(value) =
        HeaderValue::from_str(&state.config.auth_rate_limit_window_seconds.to_string())
    {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}
