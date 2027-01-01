//! Product API routes. Browser credentials and request bodies are never logged.

use super::{
    account_email_routes, account_totp_recovery_routes, account_totp_routes, announcement_routes,
    application_oidc_routes, application_routes, application_write_routes, approval_routes,
    approval_store::ApprovalKind,
    approval_workflow_routes, browser, dashboard, dashboard_health, dashboard_insights,
    department_routes, dictionary_delete_routes, dictionary_job_health,
    dictionary_job_result_delete, dictionary_job_routes, dictionary_routes, file_routes,
    inbox_routes, installation, invitation_accept_routes, invitation_routes, login_statistics,
    organization_receipt_routes, organization_role_create_routes, organization_role_edit_routes,
    organization_role_read, organization_role_routes, organization_role_status,
    organization_routes, parameter_routes, personal_profile_routes, platform_account_routes,
    platform_ca_create_routes, platform_certificate_profiles, platform_certificate_routes,
    platform_certificates, platform_identity_source_routes, platform_identity_source_write_routes,
    platform_identity_sources, platform_profile_routes, platform_renewal_alerts,
    platform_renewal_recovery_routes, platform_trust_domain_routes, platform_trust_domains,
    platform_workload_create_routes, platform_workload_identities, platform_workload_routes,
    registry::{BrowserBoundary, BusinessBoundary, ProductMethod, PRODUCT_ROUTES},
    session_policy_routes, session_routes, sessions, workbench, workspace_tabs_routes,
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
        BrowserBoundary::SessionActivity => on(filter, session_routes::activity),
        BrowserBoundary::SessionPolicyGet => on(filter, session_policy_routes::get),
        BrowserBoundary::SessionPolicyReplace => on(filter, session_policy_routes::replace),
        BrowserBoundary::AccountEmailGet => on(filter, account_email_routes::get),
        BrowserBoundary::AccountEmailRequest => on(filter, account_email_routes::request),
        BrowserBoundary::AccountEmailResend => on(filter, account_email_routes::resend),
        BrowserBoundary::AccountEmailCancel => on(filter, account_email_routes::cancel),
        BrowserBoundary::AccountTotpGet => on(filter, account_totp_routes::get),
        BrowserBoundary::AccountTotpEnroll => on(filter, account_totp_routes::enroll),
        BrowserBoundary::AccountTotpVerify => on(filter, account_totp_routes::verify),
        BrowserBoundary::AccountTotpDisable => on(filter, account_totp_routes::disable),
        BrowserBoundary::AccountTotpRecoveryGet => on(filter, account_totp_recovery_routes::get),
        BrowserBoundary::RegenerateAccountTotpRecoveryCodes => {
            on(filter, account_totp_recovery_routes::regenerate)
        }
        BrowserBoundary::StartAccountTotpRebind => on(filter, account_totp_recovery_routes::start),
        BrowserBoundary::ConfirmAccountTotpRebind => {
            on(filter, account_totp_recovery_routes::confirm)
        }
        BrowserBoundary::AccountTotpNotifications => {
            on(filter, account_totp_recovery_routes::notifications)
        }
        BrowserBoundary::Login => on(filter, session_routes::login),
        BrowserBoundary::Logout => on(filter, session_routes::logout),
        BrowserBoundary::LoginVerification => on(filter, session_routes::verify_login),
        BrowserBoundary::StepUp => on(filter, session_routes::verify_step_up),
        BrowserBoundary::OrganizationSelection => on(filter, session_routes::select_organization),
        BrowserBoundary::MyProfileGet => on(filter, personal_profile_routes::get),
        BrowserBoundary::MyProfileReplace => on(filter, personal_profile_routes::replace),
        BrowserBoundary::MyWorkspaceTabsGet => on(filter, workspace_tabs_routes::get),
        BrowserBoundary::MyWorkspaceTabsReplace => on(filter, workspace_tabs_routes::replace),
        BrowserBoundary::InboxList => on(filter, inbox_routes::list),
        BrowserBoundary::InboxDetail => on(filter, inbox_routes::detail),
        BrowserBoundary::InboxState => on(filter, inbox_routes::replace),
        BrowserBoundary::DepartmentList => on(filter, department_routes::list),
        BrowserBoundary::DepartmentCreate => on(filter, department_routes::create),
        BrowserBoundary::DepartmentDetail => on(filter, department_routes::detail),
        BrowserBoundary::DepartmentReplace => on(filter, department_routes::replace),
        BrowserBoundary::DepartmentStatus => on(filter, department_routes::status),
        BrowserBoundary::InviteMember => on(filter, invitation_routes::create),
        BrowserBoundary::InvitationHistory => on(filter, invitation_routes::list),
        BrowserBoundary::AcceptInvitation => on(filter, invitation_accept_routes::accept),
        BrowserBoundary::OrganizationMembers => on(filter, organization_routes::members),
        BrowserBoundary::OrganizationMember => on(filter, organization_routes::member),
        BrowserBoundary::OrganizationRoles => on(filter, organization_routes::roles),
        BrowserBoundary::OrganizationRolePermissions => {
            on(filter, organization_role_create_routes::permissions)
        }
        BrowserBoundary::CreateOrganizationRole => {
            on(filter, organization_role_create_routes::create)
        }
        BrowserBoundary::OrganizationRole => on(filter, organization_role_read::role),
        BrowserBoundary::OrganizationRoleEditContext => {
            on(filter, organization_role_edit_routes::context)
        }
        BrowserBoundary::ReplaceOrganizationRole => {
            on(filter, organization_role_edit_routes::replace)
        }
        BrowserBoundary::ReplaceOrganizationRoleStatus => {
            on(filter, organization_role_status::replace)
        }
        BrowserBoundary::OrganizationRoleMembers => on(filter, organization_role_read::members),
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
    use BusinessBoundary::*;
    let filter = method.filter();
    match boundary {
        OrganizationApplicationList => on(filter, application_routes::list),
        OrganizationApplicationCreate => on(filter, application_write_routes::create),
        OrganizationApplicationGet => on(filter, application_write_routes::detail),
        OrganizationApplicationReplace => on(filter, application_write_routes::replace),
        OrganizationApplicationStatus => on(filter, application_write_routes::status),
        ApplicationOidcGet => on(filter, application_oidc_routes::get),
        ApplicationOidcCreate => on(filter, application_oidc_routes::create),
        ApplicationOidcReplace => on(filter, application_oidc_routes::replace),
        ApplicationOidcRotate => on(filter, application_oidc_routes::rotate),
        AnnouncementApprovalWorkflowGet => on(filter, approval_workflow_routes::get)
            .layer(Extension(ApprovalKind::AnnouncementPublish)),
        AnnouncementArchiveApprovalWorkflowGet => on(filter, approval_workflow_routes::get)
            .layer(Extension(ApprovalKind::AnnouncementArchive)),
        AnnouncementApprovalDraft => on(filter, approval_workflow_routes::draft)
            .layer(Extension(ApprovalKind::AnnouncementPublish)),
        AnnouncementArchiveApprovalDraft => on(filter, approval_workflow_routes::draft)
            .layer(Extension(ApprovalKind::AnnouncementArchive)),
        AnnouncementApprovalPublish => on(filter, approval_workflow_routes::publish)
            .layer(Extension(ApprovalKind::AnnouncementPublish)),
        AnnouncementArchiveApprovalPublish => on(filter, approval_workflow_routes::publish)
            .layer(Extension(ApprovalKind::AnnouncementArchive)),
        AnnouncementApprovalDeactivate => on(filter, approval_workflow_routes::deactivate)
            .layer(Extension(ApprovalKind::AnnouncementPublish)),
        AnnouncementArchiveApprovalDeactivate => on(filter, approval_workflow_routes::deactivate)
            .layer(Extension(ApprovalKind::AnnouncementArchive)),
        OrganizationApprovalList => on(filter, approval_routes::list),
        OrganizationApprovalSubmit => on(filter, approval_routes::submit),
        OrganizationApprovalGet => on(filter, approval_routes::get),
        OrganizationApprovalDecision => on(filter, approval_routes::decide),
        OrganizationApprovalWithdrawal => on(filter, approval_routes::withdraw),
        OrganizationApprovalExecution => on(filter, approval_routes::execute),
        OrganizationJobCatalog => on(filter, dictionary_job_routes::catalog),
        OrganizationJobList => on(filter, dictionary_job_routes::list),
        OrganizationJobCreate => on(filter, dictionary_job_routes::create),
        OrganizationJobImportPreview => on(filter, dictionary_job_routes::preview),
        OrganizationJobGet => on(filter, dictionary_job_routes::get),
        OrganizationJobCancel => on(filter, dictionary_job_routes::cancel),
        OrganizationJobResult => on(filter, dictionary_job_routes::result),
        OrganizationJobResultDelete => on(filter, dictionary_job_result_delete::route),
        OrganizationFileList => on(filter, file_routes::list),
        OrganizationFileCreate => on(filter, file_routes::create),
        OrganizationFileGet => on(filter, file_routes::get),
        OrganizationFileDelete => on(filter, file_routes::delete),
        OrganizationFileDownload => on(filter, file_routes::download),
        PlatformWorkbench => on(filter, workbench::platform),
        OrganizationWorkbench => on(filter, workbench::organization),
        PlatformDashboardMetrics => on(filter, dashboard::platform),
        OrganizationDashboardMetrics => on(filter, dashboard::organization),
        PlatformDashboardHealth => on(filter, dashboard_health::platform),
        OrganizationDashboardHealth => on(filter, dashboard_health::organization),
        PlatformDashboardInsights => on(filter, dashboard_insights::platform),
        OrganizationDashboardInsights => on(filter, dashboard_insights::organization),
        PlatformDashboardLoginStatistics => on(filter, login_statistics::platform),
        OrganizationDashboardLoginStatistics => on(filter, login_statistics::organization),
        OrganizationDashboardDictionaryJobHealth => on(filter, dictionary_job_health::organization),
        PlatformAnnouncementList => on(filter, announcement_routes::platform_list),
        PlatformAnnouncementCreate => on(filter, announcement_routes::platform_create),
        PlatformAnnouncementGet => on(filter, announcement_routes::platform_get),
        PlatformAnnouncementReplace => on(filter, announcement_routes::platform_replace),
        PlatformAnnouncementStatus => on(filter, announcement_routes::platform_status),
        OrganizationAnnouncementList => on(filter, announcement_routes::organization_list),
        OrganizationAnnouncementCreate => on(filter, announcement_routes::organization_create),
        OrganizationAnnouncementGet => on(filter, announcement_routes::organization_get),
        OrganizationAnnouncementReplace => on(filter, announcement_routes::organization_replace),
        OrganizationAnnouncementStatus => on(filter, announcement_routes::organization_status),
        PlatformPublishedAnnouncements => on(filter, announcement_routes::platform_published),
        OrganizationPublishedAnnouncements => {
            on(filter, announcement_routes::organization_published)
        }
        PlatformParameterList => on(filter, parameter_routes::platform_list),
        PlatformParameterGet => on(filter, parameter_routes::platform_get),
        PlatformParameterReplace => on(filter, parameter_routes::platform_replace),
        OrganizationParameterList => on(filter, parameter_routes::organization_list),
        OrganizationParameterGet => on(filter, parameter_routes::organization_get),
        OrganizationParameterReplace => on(filter, parameter_routes::organization_replace),
        PlatformAuditEvents => on(filter, organization_receipt_routes::platform_audit_events),
        PlatformAccountList => on(filter, platform_account_routes::list),
        PlatformAccountGet => on(filter, platform_account_routes::get),
        PlatformAccountStatus => on(filter, platform_account_routes::replace),
        PlatformIdentitySourceList => on(filter, platform_identity_sources::list),
        PlatformIdentitySourceCreate => on(filter, platform_identity_source_write_routes::create),
        PlatformIdentitySourceGet => on(filter, platform_identity_source_routes::get),
        PlatformIdentitySourceEdit => on(filter, platform_identity_source_write_routes::edit),
        PlatformIdentitySourceStatus => on(filter, platform_identity_source_routes::replace),
        PlatformCertificateList => on(filter, platform_certificates::list),
        PlatformRenewalAlerts => on(filter, platform_renewal_alerts::list),
        PlatformCertificateGet => on(filter, platform_certificate_routes::get),
        PlatformCertificateRevocation => on(filter, platform_certificate_routes::revoke),
        PlatformRenewalRecoveryGet => on(filter, platform_renewal_recovery_routes::get),
        PlatformRenewalRecoveryQueue => on(filter, platform_renewal_recovery_routes::queue),
        PlatformTrustDomainList => on(filter, platform_trust_domains::list),
        PlatformTrustDomainCreate => on(filter, platform_ca_create_routes::domain),
        PlatformTrustDomainGet => on(filter, platform_trust_domain_routes::get),
        PlatformTrustDomainStatus => on(filter, platform_trust_domain_routes::disable),
        PlatformCertificateProfileList => on(filter, platform_certificate_profiles::list),
        PlatformCertificateProfileCreate => on(filter, platform_ca_create_routes::profile),
        PlatformCertificateProfileGet => on(filter, platform_profile_routes::get),
        PlatformCertificateProfileStatus => on(filter, platform_profile_routes::activate),
        PlatformWorkloadIdentityList => on(filter, platform_workload_identities::list),
        PlatformWorkloadIdentityCreate => on(filter, platform_workload_create_routes::create),
        PlatformWorkloadIdentityCandidates => {
            on(filter, platform_workload_create_routes::candidates)
        }
        PlatformWorkloadIdentityGet => on(filter, platform_workload_routes::get),
        PlatformWorkloadIdentityStatus => on(filter, platform_workload_routes::change),
        PlatformDictionaryList => on(filter, dictionary_routes::platform_list),
        PlatformDictionaryGet => on(filter, dictionary_routes::platform_get),
        PlatformDictionaryCreate => on(filter, dictionary_routes::platform_create),
        PlatformDictionaryReplace => on(filter, dictionary_routes::platform_replace),
        PlatformDictionaryDelete => on(filter, dictionary_delete_routes::platform),
        OrganizationDictionaryList => on(filter, dictionary_routes::organization_list),
        OrganizationDictionaryGet => on(filter, dictionary_routes::organization_get),
        OrganizationDictionaryCreate => on(filter, dictionary_routes::organization_create),
        OrganizationDictionaryReplace => on(filter, dictionary_routes::organization_replace),
        OrganizationDictionaryDelete => on(filter, dictionary_delete_routes::organization),
        PublicDictionaryGet => on(filter, dictionary_routes::public_get),
        PublishedOrganizationDictionaryGet => on(filter, dictionary_routes::published_get),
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
    site_name: String,
    public_url: Option<String>,
    mfa_setup_available: bool,
    mfa_setup_required: bool,
    account_email_enabled: bool,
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
            Ok(false)
                if state.config.mfa_require_for_admins
                    && state.config.mfa_secret_key_bytes().is_err() =>
            {
                "unavailable"
            }
            Ok(false) if state.config.installation_credential.is_some() => "setup_required",
            Ok(false) => "unavailable",
            Err(_) => return unavailable(&id),
        },
        None => "unavailable",
    };
    let settings = match installation::bootstrap_settings(state.db.as_deref(), &state.config).await
    {
        Ok(settings) => settings,
        Err(_) => return unavailable(&id),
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
        site_name: settings.site_name,
        public_url: settings.public_url,
        mfa_setup_available: settings.mfa_setup_available,
        mfa_setup_required: settings.mfa_setup_required,
        account_email_enabled: state.config.account_email_available(),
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
    let Some(pool) = state.db.as_deref() else {
        return unavailable(&id);
    };
    match installation::install(pool, &state.config, payload, &id.0).await {
        Ok(result) => (StatusCode::CREATED, Json(result)).into_response(),
        Err(installation::InstallError::AlreadyInstalled) => error(
            &id,
            StatusCode::CONFLICT,
            "already_installed",
            "系统已完成初始化，请登录。",
        ),
        Err(installation::InstallError::Forbidden) => forbidden(&id),
        Err(installation::InstallError::Invalid(field)) => invalid(&id, Some(field)),
        Err(installation::InstallError::ClientUpgradeRequired) => error(
            &id,
            StatusCode::CONFLICT,
            "client_upgrade_required",
            "请升级客户端后再启用 TOTP。",
        ),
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
