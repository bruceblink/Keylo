use anyhow::Result;
use axum::{
    extract::{Path, RawQuery, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Json, Redirect, Response},
    routing::{delete, get, post, put},
    Router,
};
use serde_json::json;
use std::collections::HashSet;
use std::time::Duration;
use url::Url;
use uuid::Uuid;

use crate::{
    db::*,
    errors::is_unique_violation,
    models::{Claims, *},
    state::AppState,
    utils::{require_db, ApiResponse},
};

/// 创建OAuth路由
pub fn oauth_admin_routes() -> Router<AppState> {
    Router::new()
        // OAuth提供商管理路由 (管理员)
        .route("/providers", get(get_oauth_providers))
        .route("/providers", post(create_oauth_provider_handler))
        .route("/providers/{provider_id}", get(get_oauth_provider))
        .route(
            "/providers/{provider_id}",
            put(update_oauth_provider_handler),
        )
        .route(
            "/providers/{provider_id}",
            delete(delete_oauth_provider_handler),
        )
        // 用户OAuth账户管理路由
        .route("/accounts", get(get_user_oauth_accounts_handler))
        .route("/link/start/{provider}", post(begin_oauth_account_link))
        .route("/link", post(link_oauth_account_handler))
        .route("/unlink/{provider}", delete(unlink_oauth_account_handler))
}

/// OAuth公开路由（无需鉴权）
pub fn oauth_public_routes() -> Router<AppState> {
    Router::new()
        .route("/login/{provider}", get(oauth_login))
        .route("/callback/{provider}", get(oauth_callback))
}

fn oauth_err(
    status: StatusCode,
    error: impl Into<String>,
) -> (StatusCode, Json<serde_json::Value>) {
    (
        status,
        Json(json!({
            "success": false,
            "error": error.into()
        })),
    )
}

fn oauth_db_err(e: impl std::fmt::Display) -> (StatusCode, Json<serde_json::Value>) {
    oauth_err(
        StatusCode::INTERNAL_SERVER_ERROR,
        format!("Database error: {}", e),
    )
}

const INVALID_OAUTH_STATE: &str = "Invalid or expired OAuth state";
const OAUTH_UPSTREAM_HTTP_TIMEOUT: Duration = Duration::from_secs(5);

/// Build the default client for legacy OAuth provider calls with a bounded request lifetime.
fn oauth_upstream_http_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .timeout(OAUTH_UPSTREAM_HTTP_TIMEOUT)
        .build()
}

fn invalid_oauth_transaction() -> (StatusCode, Json<serde_json::Value>) {
    oauth_err(StatusCode::BAD_REQUEST, INVALID_OAUTH_STATE)
}

fn transaction_cookie_name(state: &str) -> Option<String> {
    canonical_oauth_state(state).map(|value| format!("__Host-keylo_oauth_tx_{}", value.simple()))
}

fn browser_transaction_proof(headers: &HeaderMap, state: &str) -> Option<String> {
    let expected = transaction_cookie_name(state)?;
    let mut found = None;
    for header in headers.get_all(header::COOKIE) {
        for pair in header.to_str().ok()?.split(';') {
            if let Some((name, value)) = pair.trim().split_once('=') {
                if name == expected {
                    if found.is_some() || !valid_browser_proof(value) {
                        return None;
                    }
                    found = Some(value.to_owned());
                }
            }
        }
    }
    found
}

fn transaction_cookie(state: &str, proof: &str, max_age: i64) -> Option<HeaderValue> {
    let name = transaction_cookie_name(state)?;
    if max_age != 0 && !valid_browser_proof(proof) {
        return None;
    }
    HeaderValue::from_str(&format!(
        "{name}={proof}; Path=/; Max-Age={max_age}; Secure; HttpOnly; SameSite=Lax"
    ))
    .ok()
}

fn protect_oauth_response(response: &mut Response) {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
}

fn finish_oauth_transaction(mut response: Response, state: Option<&str>) -> Response {
    protect_oauth_response(&mut response);
    // A temporary storage outage may allow a retry of the same transaction.
    // All confirmed terminal outcomes retire this browser's transaction cookie.
    if response.status() != StatusCode::SERVICE_UNAVAILABLE {
        if let Some(cookie) = state.and_then(|state| transaction_cookie(state, "", 0)) {
            response.headers_mut().append(header::SET_COOKIE, cookie);
        }
    }
    response
}

fn oauth_storage_unavailable() -> (StatusCode, Json<serde_json::Value>) {
    oauth_err(
        StatusCode::SERVICE_UNAVAILABLE,
        "OAuth state storage unavailable",
    )
}

async fn consume_bound_oauth_transaction(
    state: &AppState,
    state_value: Option<&str>,
    headers: &HeaderMap,
    provider_name: &str,
    purpose: &OAuthTransactionPurpose,
) -> Result<OAuthProvider, (StatusCode, Json<serde_json::Value>)> {
    let callback_state =
        state_value.ok_or_else(|| oauth_err(StatusCode::BAD_REQUEST, "Missing OAuth state"))?;
    let transaction = state
        .consume_oauth_transaction(callback_state)
        .await
        .map_err(|_| oauth_storage_unavailable())?
        .ok_or_else(invalid_oauth_transaction)?;

    let proof =
        browser_transaction_proof(headers, callback_state).ok_or_else(invalid_oauth_transaction)?;
    let db = require_db(state)?;
    let provider = get_oauth_provider_by_name(db, provider_name)
        .await
        .map_err(|_| {
            oauth_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "OAuth provider lookup failed",
            )
        })?
        .ok_or_else(invalid_oauth_transaction)?;
    if !transaction.matches_context(&provider, purpose, &proof) {
        return Err(invalid_oauth_transaction());
    }
    Ok(provider)
}

async fn load_exchange_secret(
    db: &sqlx::PgPool,
    provider: &OAuthProvider,
    keyring: Option<&crate::provider_credentials::ProviderKeyring>,
) -> Result<OAuthProviderSecret, (StatusCode, Json<serde_json::Value>)> {
    get_oauth_provider_exchange_secret(db, provider, keyring)
        .await
        .map_err(|_| {
            oauth_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "OAuth provider credential lookup failed",
            )
        })?
        .ok_or_else(invalid_oauth_transaction)
}

async fn audit_event(state: &AppState, event_type: &str, actor: Option<&str>, detail: String) {
    if let Some(db) = &state.db {
        if let Err(err) = create_audit_log(db, event_type, actor, Some(&detail)).await {
            tracing::warn!("Failed to write OAuth audit log: {}", err);
        }
    }
}

/// 获取所有OAuth提供商
async fn get_oauth_providers(State(state): State<AppState>) -> ApiResponse {
    let db = require_db(&state)?;

    match get_all_oauth_providers(db).await {
        Ok(providers) => Ok(Json(json!({
            "success": true,
            "data": providers
        }))),
        Err(_) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": "Failed to get OAuth providers"
            })),
        )),
    }
}

/// 创建OAuth提供商
async fn create_oauth_provider_handler(
    State(state): State<AppState>,
    Json(req): Json<CreateOAuthProviderRequest>,
) -> ApiResponse {
    let db = require_db(&state)?;

    match create_oauth_provider(
        db,
        &req.name,
        &req.client_id,
        &req.client_secret,
        &req.authorization_url,
        &req.token_url,
        &req.user_info_url,
        &req.scope,
        &req.redirect_url,
        state.config.provider_credential_keyring.as_deref(),
    )
    .await
    {
        Ok(provider) => Ok(Json(json!({
            "success": true,
            "data": provider
        }))),
        Err(e) => {
            if is_unique_violation(e.as_ref()) {
                Err((
                    StatusCode::CONFLICT,
                    Json(json!({
                        "success": false,
                        "error": "OAuth provider with this name already exists"
                    })),
                ))
            } else {
                Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({
                        "success": false,
                        "error": "Failed to create OAuth provider"
                    })),
                ))
            }
        }
    }
}

/// 获取单个OAuth提供商
async fn get_oauth_provider(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
) -> ApiResponse {
    let db = require_db(&state)?;

    match get_oauth_provider_by_id(db, &provider_id).await {
        Ok(Some(provider)) => Ok(Json(json!({
            "success": true,
            "data": provider
        }))),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "success": false,
                "error": "OAuth provider not found"
            })),
        )),
        Err(_) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": "Failed to get OAuth provider"
            })),
        )),
    }
}

/// 更新OAuth提供商
async fn update_oauth_provider_handler(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
    Json(req): Json<UpdateOAuthProviderRequest>,
) -> ApiResponse {
    let db = require_db(&state)?;

    match update_oauth_provider(
        db,
        &provider_id,
        req.name.as_deref(),
        req.client_id.as_deref(),
        req.client_secret.as_deref(),
        req.authorization_url.as_deref(),
        req.token_url.as_deref(),
        req.user_info_url.as_deref(),
        req.scope.as_deref(),
        req.redirect_url.as_deref(),
        req.active,
        state.config.provider_credential_keyring.as_deref(),
    )
    .await
    {
        Ok(Some(provider)) => Ok(Json(json!({
            "success": true,
            "data": provider
        }))),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "success": false,
                "error": "OAuth provider not found"
            })),
        )),
        Err(e) => {
            if is_unique_violation(e.as_ref()) {
                Err((
                    StatusCode::CONFLICT,
                    Json(json!({
                        "success": false,
                        "error": "OAuth provider with this name already exists"
                    })),
                ))
            } else {
                Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({
                        "success": false,
                        "error": "Failed to update OAuth provider"
                    })),
                ))
            }
        }
    }
}

/// 删除OAuth提供商
async fn delete_oauth_provider_handler(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
) -> ApiResponse {
    let db = require_db(&state)?;

    match delete_oauth_provider(db, &provider_id).await {
        Ok(true) => Ok(Json(json!({
            "success": true,
            "message": "OAuth provider deleted successfully"
        }))),
        Ok(false) => Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "success": false,
                "error": "OAuth provider not found"
            })),
        )),
        Err(_) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": "Failed to delete OAuth provider"
            })),
        )),
    }
}

const INVALID_AUTHORIZATION_URL: &str = "Invalid OAuth authorization URL";
const INVALID_AUTHORIZATION_PARAMETERS: &str = "Invalid OAuth authorization parameters";

// These fields belong to the server-owned authorization request or to other
// protocol steps. Do not let provider defaults or optional request parameters
// redefine them.
const RESERVED_AUTHORIZATION_PARAMETERS: &[&str] = &[
    "client_id",
    "client_secret",
    "redirect_uri",
    "response_type",
    "response_mode",
    "scope",
    "state",
    "code",
    "grant_type",
    "code_challenge",
    "code_challenge_method",
    "code_verifier",
    "nonce",
    "request",
    "request_uri",
    "error",
    "error_description",
    "error_uri",
    "access_token",
    "refresh_token",
    "id_token",
];

fn decode_authorization_component(raw: &str) -> Result<String, &'static str> {
    // Form encoding uses '+' for spaces. Validate percent encoding before
    // decoding; malformed input must not silently acquire another meaning.
    let bytes = raw.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return Err(INVALID_AUTHORIZATION_PARAMETERS);
            }
            index += 3;
        } else {
            index += 1;
        }
    }

    let form_component = raw.replace('+', " ");
    let decoded = urlencoding::decode(&form_component)
        .map_err(|_| INVALID_AUTHORIZATION_PARAMETERS)?
        .into_owned();
    if decoded.chars().any(char::is_control) {
        return Err(INVALID_AUTHORIZATION_PARAMETERS);
    }
    Ok(decoded)
}

fn collect_authorization_parameters(
    query: Option<&str>,
    seen: &mut HashSet<String>,
    pairs: &mut Vec<(String, String)>,
) -> Result<(), &'static str> {
    let Some(query) = query.filter(|query| !query.is_empty()) else {
        return Ok(());
    };

    for pair in query.split('&') {
        let (raw_name, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = decode_authorization_component(raw_name)?;
        let value = decode_authorization_component(raw_value)?;
        let canonical_name = name.to_ascii_lowercase();
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
            || RESERVED_AUTHORIZATION_PARAMETERS.contains(&canonical_name.as_str())
            || !seen.insert(canonical_name)
        {
            return Err(INVALID_AUTHORIZATION_PARAMETERS);
        }
        pairs.push((name, value));
    }
    Ok(())
}

fn build_authorization_url(
    provider: &OAuthProvider,
    oauth_state: &str,
    extra_query: Option<&str>,
) -> Result<Url, &'static str> {
    if !provider.authorization_url.starts_with("https://")
        || provider.authorization_url.chars().any(char::is_control)
    {
        return Err(INVALID_AUTHORIZATION_URL);
    }
    let mut url = Url::parse(&provider.authorization_url).map_err(|_| INVALID_AUTHORIZATION_URL)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(INVALID_AUTHORIZATION_URL);
    }

    // Keep all decoded pairs until duplicate and reserved-name checks finish.
    // Using a HashMap extractor here would discard repeated request fields.
    let mut seen = HashSet::new();
    let mut pairs = Vec::new();
    collect_authorization_parameters(url.query(), &mut seen, &mut pairs)?;
    collect_authorization_parameters(extra_query, &mut seen, &mut pairs)?;

    url.set_query(None);
    {
        let mut query = url.query_pairs_mut();
        query.extend_pairs(pairs);
        query
            .append_pair("client_id", &provider.client_id)
            .append_pair("redirect_uri", &provider.redirect_url)
            .append_pair("scope", &provider.scope)
            .append_pair("response_type", "code")
            .append_pair("state", oauth_state);
    }
    Ok(url)
}

async fn issue_bound_oauth_transaction(
    state: &AppState,
    provider_name: &str,
    extra_query: Option<&str>,
    purpose: OAuthTransactionPurpose,
    expires_by: Option<i64>,
) -> Result<(Url, HeaderValue), (StatusCode, Json<serde_json::Value>)> {
    let db = require_db(state)?;
    let provider = get_oauth_provider_by_name(db, provider_name)
        .await
        .map_err(|_| {
            oauth_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "OAuth provider lookup failed",
            )
        })?
        .ok_or_else(|| oauth_err(StatusCode::NOT_FOUND, "OAuth provider not found"))?;

    let oauth_state = Uuid::new_v4().to_string();
    let auth_url = build_authorization_url(&provider, &oauth_state, extra_query)
        .map_err(|error| oauth_err(StatusCode::BAD_REQUEST, error))?;
    let now = chrono::Utc::now().timestamp();
    let expiry = (now + OAUTH_TRANSACTION_TTL_SECONDS).min(expires_by.unwrap_or(i64::MAX));
    if expiry <= now {
        return Err(oauth_err(
            StatusCode::UNAUTHORIZED,
            "OAuth authorization context expired",
        ));
    }
    // Independent random browser material, never placed in the redirect URL.
    let proof = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let cookie = transaction_cookie(&oauth_state, &proof, expiry - now)
        .ok_or_else(oauth_storage_unavailable)?;
    let transaction =
        OAuthAuthorizationTransaction::new(oauth_state, expiry, &provider, purpose, &proof);
    state
        .store_oauth_transaction(transaction)
        .await
        .map_err(|_| oauth_storage_unavailable())?;
    Ok((auth_url, cookie))
}

struct ProtectedOAuthIssuanceError((StatusCode, Json<serde_json::Value>));

impl IntoResponse for ProtectedOAuthIssuanceError {
    fn into_response(self) -> Response {
        // Issuance errors have no successful transaction to retire.
        finish_oauth_transaction(self.0.into_response(), None)
    }
}

/// 发起OAuth登录
async fn oauth_login(
    State(state): State<AppState>,
    Path(provider_name): Path<String>,
    RawQuery(params): RawQuery,
) -> Result<Response, ProtectedOAuthIssuanceError> {
    let (url, cookie) = issue_bound_oauth_transaction(
        &state,
        &provider_name,
        params.as_deref(),
        OAuthTransactionPurpose::Login,
        None,
    )
    .await
    .map_err(ProtectedOAuthIssuanceError)?;
    let mut response = Redirect::to(url.as_str()).into_response();
    protect_oauth_response(&mut response);
    response.headers_mut().append(header::SET_COOKIE, cookie);
    Ok(response)
}

/// Start a distinct account-link transaction under the existing admin policy.
/// The browser receives a URL to navigate to, never a login-purpose state.
async fn begin_oauth_account_link(
    claims: Claims,
    State(state): State<AppState>,
    Path(provider_name): Path<String>,
    RawQuery(params): RawQuery,
) -> Result<Response, ProtectedOAuthIssuanceError> {
    let user_id = require_uid(&claims).map_err(ProtectedOAuthIssuanceError)?;
    let purpose = link_transaction_purpose(&claims, user_id);
    let (url, cookie) = issue_bound_oauth_transaction(
        &state,
        &provider_name,
        params.as_deref(),
        purpose,
        Some(claims.exp),
    )
    .await
    .map_err(ProtectedOAuthIssuanceError)?;
    let mut response = Json(json!({
        "success": true, "data": {"authorization_url": url.as_str()}
    }))
    .into_response();
    protect_oauth_response(&mut response);
    response.headers_mut().append(header::SET_COOKIE, cookie);
    Ok(response)
}

fn link_transaction_purpose(claims: &Claims, user_id: String) -> OAuthTransactionPurpose {
    OAuthTransactionPurpose::Link {
        user_id,
        principal_id: claims.principal_id.clone(),
        organization_id: claims.organization_id.clone(),
        token_id: claims.jti.clone(),
    }
}

const INVALID_CALLBACK_PARAMETERS: &str = "Invalid OAuth callback parameters";

// Parse the raw query before consuming any state. Duplicate fields and
// malformed form encoding are structural errors: they cannot select a
// transaction to consume or a cookie to retire. Unknown, unique extension
// fields are accepted but not used by this legacy OAuth callback.
fn parse_oauth_callback_query(raw: Option<&str>) -> Result<OAuthAuthorizeQuery, &'static str> {
    let mut query = OAuthAuthorizeQuery {
        code: None,
        state: None,
        error: None,
    };
    let Some(raw) = raw.filter(|raw| !raw.is_empty()) else {
        return Ok(query);
    };
    let mut seen = HashSet::new();
    for pair in raw.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = decode_authorization_component(name).map_err(|_| INVALID_CALLBACK_PARAMETERS)?;
        let value =
            decode_authorization_component(value).map_err(|_| INVALID_CALLBACK_PARAMETERS)?;
        if name.is_empty() || !seen.insert(name.clone()) {
            return Err(INVALID_CALLBACK_PARAMETERS);
        }
        match name.as_str() {
            "state" => query.state = Some(value),
            "code" => query.code = Some(value),
            "error" => query.error = Some(value),
            _ => {}
        }
    }
    Ok(query)
}

/// OAuth回调处理
async fn oauth_callback(
    State(state): State<AppState>,
    Path(provider_name): Path<String>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    oauth_callback_with_client(state, provider_name, headers, query.as_deref(), None).await
}

// Keep client selection private. The runtime always selects its default trust
// roots; an explicit client is only used by the in-process HTTPS test fixture.
async fn oauth_callback_with_client(
    state: AppState,
    provider_name: String,
    headers: HeaderMap,
    raw_query: Option<&str>,
    client: Option<&reqwest::Client>,
) -> Response {
    let query = match parse_oauth_callback_query(raw_query) {
        Ok(query) => query,
        Err(error) => {
            return finish_oauth_transaction(
                oauth_err(StatusCode::BAD_REQUEST, error).into_response(),
                None,
            )
        }
    };
    let callback_state = query.state.clone();
    let result = complete_oauth_login(state, provider_name, headers, query, client).await;
    finish_oauth_transaction(result.into_response(), callback_state.as_deref())
}

async fn complete_oauth_login(
    state: AppState,
    provider_name: String,
    headers: HeaderMap,
    query: OAuthAuthorizeQuery,
    client: Option<&reqwest::Client>,
) -> Result<Json<OAuthLoginResponse>, (StatusCode, Json<serde_json::Value>)> {
    let provider = consume_bound_oauth_transaction(
        &state,
        query.state.as_deref(),
        &headers,
        &provider_name,
        &OAuthTransactionPurpose::Login,
    )
    .await?;
    let code = match (query.code.as_deref(), query.error.as_deref()) {
        (Some(code), None) if !code.trim().is_empty() => code,
        (None, Some(error)) if !error.trim().is_empty() => {
            return Err(oauth_err(
                StatusCode::BAD_REQUEST,
                "OAuth authorization cancelled",
            ))
        }
        _ => {
            return Err(oauth_err(
                StatusCode::BAD_REQUEST,
                INVALID_CALLBACK_PARAMETERS,
            ))
        }
    };
    let db = require_db(&state)?;

    let secret = load_exchange_secret(
        db,
        &provider,
        state.config.provider_credential_keyring.as_deref(),
    )
    .await?;

    // Select the HTTP client only after the bound transaction was validated.
    let default_client;
    let client = match client {
        Some(client) => client,
        None => {
            default_client = oauth_upstream_http_client().map_err(|_| {
                oauth_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "OAuth upstream HTTP client unavailable",
                )
            })?;
            &default_client
        }
    };

    // 交换授权码获取访问令牌
    let token_response = match exchange_code_with_client(client, &provider, &secret, code).await {
        Ok(token) => token,
        Err(_) => {
            return Err(oauth_err(
                StatusCode::BAD_REQUEST,
                "Failed to exchange code for token: upstream request failed",
            ))
        }
    };

    drop(secret);

    // 获取用户信息
    let user_info = match get_oauth_user_info_with_client(
        client,
        &provider,
        &token_response.access_token,
    )
    .await
    {
        Ok(info) => info,
        Err(_) => {
            return Err(oauth_err(
                StatusCode::BAD_REQUEST,
                "Failed to get user info: upstream request failed",
            ))
        }
    };
    drop(token_response);

    // 检查是否已有关联账户
    let existing_account = find_oauth_account_by_provider_user_id(db, &provider.id, &user_info.id)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "success": false,
                    "error": format!("Database error: {}", e)
                })),
            )
        })?;

    let user_id = if let Some(account) = existing_account {
        // Upstream credentials are needed only for the current userinfo request.
        record_oauth_account_login(db, &account.id)
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({
                        "success": false,
                        "error": format!("Failed to record OAuth login: {}", e)
                    })),
                )
            })?;

        account.user_id
    } else {
        // 创建新用户
        let username = user_info
            .login
            .clone()
            .unwrap_or_else(|| format!("user_{}", Uuid::new_v4().simple()));
        let email = user_info
            .email
            .clone()
            .unwrap_or_else(|| format!("{}@oauth.local", username));

        // 创建用户记录
        // create_user 参数为 (username, email, password)
        // OAuth 首次登录场景不设置本地密码
        let created_user = crate::db::create_user(db, &username, &email, None)
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({
                        "success": false,
                        "error": format!("Failed to create user: {}", e)
                    })),
                )
            })?;

        // 关联OAuth账户
        link_oauth_account(
            db,
            &created_user.id,
            &provider.id,
            &user_info.id,
            user_info.login.as_deref(),
            user_info.email.as_deref(),
        )
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "success": false,
                    "error": format!("Failed to link OAuth account: {}", e)
                })),
            )
        })?;

        created_user.id
    };

    // 生成JWT token
    let principal = crate::db::ensure_user_principal(db, &user_id)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "success": false,
                    "error": format!("Failed to resolve principal: {}", e)
                })),
            )
        })?;
    let password_change_required = crate::db::user::get_user_by_id(db, &user_id)
        .await
        .map_err(oauth_db_err)?
        .filter(|user| user.active)
        .map(|user| user.password_change_required)
        .ok_or_else(|| oauth_err(StatusCode::UNAUTHORIZED, "User is not active"))?;
    let token_expires_in = 3600; // 1小时
    let now = chrono::Utc::now().timestamp();
    let access_claims = crate::models::Claims {
        sub: user_id.clone(),
        uid: Some(user_id.clone()),
        principal_id: principal.as_ref().map(|value| value.id.clone()),
        principal_type: Some("user".to_string()),
        organization_id: None,
        customer_support_grant_id: None,
        password_change_required,
        iss: state.config.jwt_issuer.clone(),
        aud: "admin-backend".to_string(),
        scope: vec!["read".into(), "write".into()],
        role: vec!["user".into()],
        iat: now,
        exp: now + token_expires_in,
        jti: uuid::Uuid::new_v4().to_string(),
        token_type: "access".to_string(),
    };

    let token = state.jwt_keys.sign_token(&access_claims).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": format!("Failed to generate token: {}", e)
            })),
        )
    })?;

    // 获取用户的关联提供商列表
    let oauth_accounts = get_user_oauth_accounts(db, &user_id)
        .await
        .unwrap_or_default();
    let linked_providers = oauth_accounts
        .into_iter()
        .map(|acc| acc.provider_id)
        .collect();

    let response = OAuthLoginResponse {
        access_token: token,
        token_type: "Bearer".to_string(),
        expires_in: token_expires_in,
        refresh_token: None,
        user: OAuthUserResponse {
            id: user_id,
            username: user_info.login,
            email: user_info.email,
            linked_providers,
        },
    };

    Ok(Json(response))
}

fn require_uid(claims: &Claims) -> Result<String, (StatusCode, Json<serde_json::Value>)> {
    claims.uid.clone().ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "success": false,
                "error": "Missing uid in token"
            })),
        )
    })
}

/// 获取用户的OAuth账户
async fn get_user_oauth_accounts_handler(
    claims: crate::models::Claims,
    State(state): State<AppState>,
) -> ApiResponse {
    let db = require_db(&state)?;
    let user_id = require_uid(&claims)?;

    match get_user_oauth_accounts(db, &user_id).await {
        Ok(accounts) => {
            let metadata: Vec<UserOAuthAccountResponse> = accounts
                .into_iter()
                .map(UserOAuthAccountResponse::from)
                .collect();
            Ok(Json(json!({
                "success": true,
                "data": metadata
            })))
        }
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": format!("Failed to get OAuth accounts: {}", e)
            })),
        )),
    }
}

/// 关联OAuth账户
async fn link_oauth_account_handler(
    claims: Claims,
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<LinkOAuthAccountRequest>,
) -> Response {
    oauth_account_link_with_client(claims, state, headers, req, None).await
}

// The normal protected handler always uses the default HTTP client. Only
// private in-process tests supply a client trusting their temporary CA.
async fn oauth_account_link_with_client(
    claims: Claims,
    state: AppState,
    headers: HeaderMap,
    req: LinkOAuthAccountRequest,
    client: Option<&reqwest::Client>,
) -> Response {
    let callback_state = req.state.clone();
    let result = complete_oauth_account_link(claims, state, headers, req, client).await;
    finish_oauth_transaction(result.into_response(), callback_state.as_deref())
}

async fn complete_oauth_account_link(
    claims: Claims,
    state: AppState,
    headers: HeaderMap,
    req: LinkOAuthAccountRequest,
    client: Option<&reqwest::Client>,
) -> ApiResponse {
    let actor = claims.sub.clone();
    let user_id = require_uid(&claims)?;
    let purpose = link_transaction_purpose(&claims, user_id.clone());
    let provider = consume_bound_oauth_transaction(
        &state,
        req.state.as_deref(),
        &headers,
        &req.provider,
        &purpose,
    )
    .await?;
    let db = require_db(&state)?;
    if req.code.trim().is_empty() {
        return Err(oauth_err(
            StatusCode::BAD_REQUEST,
            "Invalid OAuth callback parameters",
        ));
    }

    let secret = load_exchange_secret(
        db,
        &provider,
        state.config.provider_credential_keyring.as_deref(),
    )
    .await?;
    let default_client;
    let client = match client {
        Some(client) => client,
        None => {
            default_client = oauth_upstream_http_client().map_err(|_| {
                oauth_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "OAuth upstream HTTP client unavailable",
                )
            })?;
            &default_client
        }
    };

    // 交换授权码获取访问令牌
    let token_response =
        match exchange_code_with_client(client, &provider, &secret, &req.code).await {
            Ok(token) => token,
            Err(_) => {
                return Err(oauth_err(
                    StatusCode::BAD_REQUEST,
                    "Failed to exchange code for token: upstream request failed",
                ))
            }
        };

    drop(secret);

    // 获取用户信息
    let user_info = match get_oauth_user_info_with_client(
        client,
        &provider,
        &token_response.access_token,
    )
    .await
    {
        Ok(info) => info,
        Err(_) => {
            return Err(oauth_err(
                StatusCode::BAD_REQUEST,
                "Failed to get user info: upstream request failed",
            ))
        }
    };
    drop(token_response);

    // 检查是否已被其他用户关联
    if (find_oauth_account_by_provider_user_id(db, &provider.id, &user_info.id)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "success": false,
                    "error": format!("Database error: {}", e)
                })),
            )
        })?)
    .is_some()
    {
        return Err((
            StatusCode::CONFLICT,
            Json(json!({
                "success": false,
                "error": "OAuth account already linked to another user"
            })),
        ));
    }

    // 关联OAuth账户
    match link_oauth_account(
        db,
        &user_id,
        &provider.id,
        &user_info.id,
        user_info.login.as_deref(),
        user_info.email.as_deref(),
    )
    .await
    {
        Ok(account) => {
            audit_event(
                &state,
                "oauth.account.linked",
                Some(&actor),
                format!(
                    "user_id={}, provider_name={}, provider_id={}",
                    user_id, req.provider, provider.id
                ),
            )
            .await;
            Ok(Json(json!({
                "success": true,
                "data": UserOAuthAccountResponse::from(account)
            })))
        }
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": format!("Failed to link OAuth account: {}", e)
            })),
        )),
    }
}

/// 取消关联OAuth账户
async fn unlink_oauth_account_handler(
    claims: Claims,
    State(state): State<AppState>,
    Path(provider_name): Path<String>,
) -> ApiResponse {
    let actor = claims.sub.clone();
    let user_id = require_uid(&claims)?;

    // 获取提供商ID
    let db = require_db(&state)?;
    let provider = match get_oauth_provider_by_name(db, &provider_name).await {
        Ok(Some(p)) => p,
        Ok(None) => {
            return Err(oauth_err(StatusCode::NOT_FOUND, "OAuth provider not found"));
        }
        Err(e) => {
            return Err(oauth_db_err(e));
        }
    };

    match unlink_oauth_account(db, &user_id, &provider.id).await {
        Ok(true) => {
            audit_event(
                &state,
                "oauth.account.unlinked",
                Some(&actor),
                format!(
                    "user_id={}, provider_name={}, provider_id={}",
                    user_id, provider_name, provider.id
                ),
            )
            .await;
            Ok(Json(json!({
                "success": true,
                "message": "OAuth account unlinked successfully"
            })))
        }
        Ok(false) => Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "success": false,
                "error": "OAuth account not found"
            })),
        )),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": format!("Failed to unlink OAuth account: {}", e)
            })),
        )),
    }
}

/// 交换授权码获取访问令牌
async fn exchange_code_with_client(
    client: &reqwest::Client,
    provider: &OAuthProvider,
    secret: &OAuthProviderSecret,
    code: &str,
) -> Result<OAuthTokenResponse, anyhow::Error> {
    let params = [
        ("client_id", provider.client_id.as_str()),
        ("client_secret", secret.expose()),
        ("code", code),
        ("grant_type", "authorization_code"),
        ("redirect_uri", provider.redirect_url.as_str()),
    ];

    let response = client
        .post(&provider.token_url)
        .form(&params)
        .send()
        .await?;

    if !response.status().is_success() {
        return Err(anyhow::anyhow!(
            "Token exchange failed: {}",
            response.status()
        ));
    }

    let token_response: OAuthTokenResponse = response.json().await?;
    Ok(token_response)
}

/// 获取OAuth用户信息
async fn get_oauth_user_info_with_client(
    client: &reqwest::Client,
    provider: &OAuthProvider,
    access_token: &str,
) -> Result<OAuthUserInfo, anyhow::Error> {
    let response = client
        .get(&provider.user_info_url)
        .header("Authorization", format!("Bearer {}", access_token))
        .header("User-Agent", "Keylo-OAuth/1.0")
        .send()
        .await?;

    if !response.status().is_success() {
        return Err(anyhow::anyhow!(
            "Failed to get user info: {}",
            response.status()
        ));
    }

    let user_info: OAuthUserInfo = response.json().await?;
    Ok(user_info)
}

#[cfg(test)]
mod authorization_url_tests {
    use super::*;

    fn fixture_provider_keyring() -> std::sync::Arc<crate::provider_credentials::ProviderKeyring> {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        let config = json!({
            "version":1, "active_key_id":"fixture-key",
            "keys":[{"key_id":"fixture-key","key":URL_SAFE_NO_PAD.encode([7u8;32])}]
        });
        std::sync::Arc::new(
            crate::provider_credentials::ProviderKeyring::parse(
                &serde_json::to_vec(&config).unwrap(),
            )
            .unwrap(),
        )
    }

    fn provider_fixture() -> OAuthProvider {
        let now = chrono::Utc::now().naive_utc();
        OAuthProvider {
            id: "fixture-provider-id".into(),
            name: "fixture-provider".into(),
            client_id: "fixture+client".into(),
            authorization_url: "https://identity.example.test/authorize?tenant=fixture%20tenant"
                .into(),
            token_url: "https://identity.example.test/token".into(),
            user_info_url: "https://identity.example.test/userinfo".into(),
            scope: "profile email".into(),
            redirect_url: "https://keylo.example.test/callback/fixture-provider".into(),
            active: true,
            created_at: now,
            updated_at: now,
        }
    }

    #[tokio::test]
    async fn oauth_upstream_default_client_bounds_exchange_and_userinfo() {
        use std::time::Instant;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stalled OAuth upstream fixture");
        let port = listener
            .local_addr()
            .expect("read stalled OAuth upstream fixture address")
            .port();
        let fixture = tokio::spawn(async move {
            let mut connections = Vec::new();
            for _ in 0..2 {
                let (stream, _) = listener
                    .accept()
                    .await
                    .expect("accept stalled OAuth upstream request");
                connections.push(stream);
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
        });

        let mut provider = provider_fixture();
        provider.token_url = format!("http://127.0.0.1:{port}/token");
        provider.user_info_url = format!("http://127.0.0.1:{port}/userinfo");
        let client = oauth_upstream_http_client().expect("build bounded OAuth upstream client");
        let secret = OAuthProviderSecret::new("fixture-secret".to_owned());
        let bounded = tokio::time::timeout(Duration::from_secs(7), async {
            let started = Instant::now();
            let (exchange, userinfo) = tokio::join!(
                exchange_code_with_client(&client, &provider, &secret, "fixture-code"),
                get_oauth_user_info_with_client(&client, &provider, "fixture-token"),
            );
            assert!(started.elapsed() < Duration::from_secs(7));
            (exchange, userinfo)
        })
        .await
        .expect("OAuth upstream requests must have a bounded total duration");

        assert!(bounded.0.is_err(), "stalled token exchange must fail");
        assert!(bounded.1.is_err(), "stalled userinfo request must fail");
        fixture.abort();
        let _ = fixture.await;
    }

    #[test]
    fn oauth_authorization_url_preserves_ordinary_query_and_encoding() {
        let provider = provider_fixture();
        let state = Uuid::new_v4().to_string();
        let params = "prompt=select_account&login_hint=fixture%2Bbrowser%40example.test";
        let url = build_authorization_url(&provider, &state, Some(params)).unwrap();
        let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(
            query.get("tenant").map(String::as_str),
            Some("fixture tenant")
        );
        assert_eq!(
            query.get("client_id").map(String::as_str),
            Some(provider.client_id.as_str())
        );
        assert_eq!(
            query.get("redirect_uri").map(String::as_str),
            Some(provider.redirect_url.as_str())
        );
        assert_eq!(
            query.get("scope").map(String::as_str),
            Some("profile email")
        );
        assert_eq!(query.get("response_type").map(String::as_str), Some("code"));
        assert_eq!(query.get("state").map(String::as_str), Some(state.as_str()));
        assert_eq!(
            query.get("prompt").map(String::as_str),
            Some("select_account")
        );
        assert_eq!(
            query.get("login_hint").map(String::as_str),
            Some("fixture+browser@example.test")
        );
    }

    #[test]
    fn ordinary_authorization_without_extra_query_preserves_required_fields() {
        let mut provider = provider_fixture();
        provider.authorization_url = "https://identity.example.test/authorize".into();
        let state = Uuid::new_v4().to_string();
        let url = build_authorization_url(&provider, &state, None).unwrap();
        let pairs: Vec<_> = url.query_pairs().into_owned().collect();
        assert_eq!(pairs.len(), 5);
        assert!(pairs.contains(&("client_id".into(), provider.client_id)));
        assert!(pairs.contains(&("redirect_uri".into(), provider.redirect_url)));
        assert!(pairs.contains(&("state".into(), state)));
    }

    #[test]
    fn authorization_parameters_require_unique_non_reserved_names() {
        let provider = provider_fixture();
        let state = Uuid::new_v4().to_string();
        for query in [
            "scope=profile",
            "prompt=login&prompt=login",
            "tenant=fixture",
        ] {
            assert_eq!(
                build_authorization_url(&provider, &state, Some(query)),
                Err(INVALID_AUTHORIZATION_PARAMETERS)
            );
        }

        let mut provider = provider;
        provider.authorization_url =
            "https://identity.example.test/authorize?client_id=registered-client".into();
        assert_eq!(
            build_authorization_url(&provider, &state, None),
            Err(INVALID_AUTHORIZATION_PARAMETERS)
        );
    }

    #[test]
    fn authorization_parameters_validate_encoding_and_preserve_unicode_values() {
        let provider = provider_fixture();
        let state = Uuid::new_v4().to_string();
        let url = build_authorization_url(
            &provider,
            &state,
            Some("login_hint=Jos%C3%A9%2Bfixture%40example.test"),
        )
        .unwrap();
        let pairs: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(
            pairs.get("login_hint").map(String::as_str),
            Some("José+fixture@example.test")
        );
        for query in ["prompt=%", "prompt=%ZZ", "prompt=%FF", "=fixture"] {
            assert_eq!(
                build_authorization_url(&provider, &state, Some(query)),
                Err(INVALID_AUTHORIZATION_PARAMETERS)
            );
        }
    }

    #[test]
    fn authorization_endpoint_requires_https_without_fragment_or_credentials() {
        let mut provider = provider_fixture();
        let state = Uuid::new_v4().to_string();
        for endpoint in [
            "http://identity.example.test/authorize",
            "https://identity.example.test/authorize#section",
            "https://fixture@identity.example.test/authorize",
        ] {
            provider.authorization_url = endpoint.into();
            assert_eq!(
                build_authorization_url(&provider, &state, None),
                Err(INVALID_AUTHORIZATION_URL)
            );
        }
    }

    #[test]
    fn oauth_callback_query_preserves_opaque_values_and_unique_extensions() {
        let query = parse_oauth_callback_query(Some(
            "code=fixture%2Bcode%3D&state=fixture-state&provider_extension=normal%20metadata",
        ))
        .unwrap();
        assert_eq!(query.code.as_deref(), Some("fixture+code="));
        assert_eq!(query.state.as_deref(), Some("fixture-state"));
        assert!(query.error.is_none());
    }

    #[test]
    fn oauth_callback_query_rejects_structural_ambiguity() {
        for raw in [
            "state=one&state=two",
            "code=one&code=two",
            "error=one&error=two",
            "provider_extension=%",
            "provider_extension=%FF",
            "provider_extension=%00",
            "state=one&&code=two",
        ] {
            assert!(matches!(
                parse_oauth_callback_query(Some(raw)),
                Err(INVALID_CALLBACK_PARAMETERS)
            ));
        }
    }

    #[test]
    fn oauth_transaction_context_requires_matching_provider_revision_purpose_and_browser() {
        let provider = provider_fixture();
        let state = Uuid::new_v4().to_string();
        let proof = "a".repeat(64);
        let purpose = OAuthTransactionPurpose::Login;
        let record = OAuthAuthorizationTransaction::new(
            state,
            chrono::Utc::now().timestamp() + 300,
            &provider,
            purpose.clone(),
            &proof,
        );
        assert!(record.matches_context(&provider, &purpose, &proof));
        assert!(!record.matches_context(&provider, &purpose, &"b".repeat(64)));
        let mut changed = provider.clone();
        changed.updated_at += chrono::Duration::microseconds(1);
        assert!(!record.matches_context(&changed, &purpose, &proof));
        changed = provider.clone();
        changed.id = "another-fixture-provider".into();
        assert!(!record.matches_context(&changed, &purpose, &proof));
        changed = provider.clone();
        changed.active = false;
        assert!(!record.matches_context(&changed, &purpose, &proof));
        let link = OAuthTransactionPurpose::Link {
            user_id: "synthetic-user".into(),
            principal_id: Some("synthetic-principal".into()),
            organization_id: None,
            token_id: "synthetic-token".into(),
        };
        assert!(!record.matches_context(&provider, &link, &proof));
        let link_record = OAuthAuthorizationTransaction::new(
            Uuid::new_v4().to_string(),
            chrono::Utc::now().timestamp() + 300,
            &provider,
            link.clone(),
            &proof,
        );
        assert!(link_record.matches_context(&provider, &link, &proof));
        assert!(!link_record.matches_context(&provider, &purpose, &proof));
        let changed_context = OAuthTransactionPurpose::Link {
            user_id: "synthetic-user".into(),
            principal_id: Some("synthetic-principal".into()),
            organization_id: None,
            token_id: "new-synthetic-token".into(),
        };
        assert!(!link_record.matches_context(&provider, &changed_context, &proof));
    }

    #[test]
    fn oauth_transaction_cookie_is_independent_secure_and_canonical() {
        let state = Uuid::new_v4().to_string();
        let other = Uuid::new_v4().to_string();
        let proof = "a".repeat(64);
        let name = transaction_cookie_name(&state).unwrap();
        assert_ne!(name, transaction_cookie_name(&other).unwrap());
        let cookie = transaction_cookie(&state, &proof, 600).unwrap();
        assert!(cookie
            .to_str()
            .unwrap()
            .ends_with("; Path=/; Max-Age=600; Secure; HttpOnly; SameSite=Lax"));
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{name}={proof}")).unwrap(),
        );
        assert_eq!(
            browser_transaction_proof(&headers, &state).as_deref(),
            Some(proof.as_str())
        );
        assert!(browser_transaction_proof(&headers, &other).is_none());
        headers.append(
            header::COOKIE,
            HeaderValue::from_str(&format!("{name}={proof}")).unwrap(),
        );
        assert!(browser_transaction_proof(&headers, &state).is_none());
        assert!(transaction_cookie_name("invalid-fixture").is_none());
    }

    #[test]
    fn oauth_transaction_response_retires_cookie_only_on_terminal_outcome() {
        let state = Uuid::new_v4().to_string();
        let response =
            finish_oauth_transaction(StatusCode::BAD_REQUEST.into_response(), Some(&state));
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[header::REFERRER_POLICY], "no-referrer");
        assert!(response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0"));
        let response = finish_oauth_transaction(
            StatusCode::SERVICE_UNAVAILABLE.into_response(),
            Some(&state),
        );
        assert!(!response.headers().contains_key(header::SET_COOKIE));
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    }

    #[tokio::test]
    #[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
    async fn k1_oauth05_redis_structural_query_baseline() {
        use serde_json::Value;
        use std::time::Duration;

        // INFO is available only on this dedicated synthetic test server.
        // Never reset global statistics or require INFO in deployment ACLs.
        async fn getdel_counts(conn: &mut redis::aio::MultiplexedConnection) -> (u64, u64, u64) {
            let info: String = redis::cmd("INFO")
                .arg("commandstats")
                .query_async(conn)
                .await
                .expect("read isolated Redis command statistics");
            let Some(line) = info
                .lines()
                .find_map(|line| line.strip_prefix("cmdstat_getdel:"))
            else {
                return (0, 0, 0);
            };
            let count = |field: &str| {
                line.split(',')
                    .find_map(|entry| {
                        let (key, value) = entry.split_once('=')?;
                        (key == field).then_some(value)
                    })
                    .expect("Redis command statistics field")
                    .parse::<u64>()
                    .expect("Redis command count")
            };
            (
                count("calls"),
                count("rejected_calls"),
                count("failed_calls"),
            )
        }

        let vectors: Value = serde_json::from_str(include_str!(
            "../../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
        ))
        .expect("frozen fixture JSON");
        let vector = vectors["cases"]
            .as_array()
            .expect("fixture vectors")
            .iter()
            .find(|v| v["id"] == "OAUTH-05")
            .expect("OAUTH-05 fixture");
        let records = vector["initial"]["records"]
            .as_array()
            .expect("fixture records");
        let steps = vector["steps"].as_array().expect("fixture steps");
        assert_eq!((records.len(), steps.len()), (1, 2));
        assert_eq!(records[0]["id"], "login-A");
        assert_eq!(steps[0]["op"], "callback");
        assert_eq!(steps[0]["record"], records[0]["id"]);
        assert_eq!(steps[0]["structural_query"], "duplicate_state");
        assert_eq!(steps[0]["expect"]["http"], 400);
        assert_eq!(steps[0]["expect"]["store_called"], false);
        assert_eq!(steps[1]["op"], "consume");
        assert_eq!(steps[1]["record"], records[0]["id"]);
        assert_eq!(steps[1]["expect"]["outcome"], "Consumed");
        let first_time = steps[0]["time"].as_i64().expect("callback time");
        let consume_time = steps[1]["time"].as_i64().expect("consume time");
        let expiry = records[0]["expires_at"].as_i64().expect("fixture expiry");
        assert_eq!((first_time, consume_time, expiry), (110, 111, 700));
        let remaining = expiry - first_time;
        let gap = consume_time - first_time;

        let port = std::env::var("KEYLO_K1_TEST_REDIS_PORT")
            .expect("isolated Redis port required")
            .parse::<u16>()
            .expect("valid loopback port");
        assert_ne!(port, 0);
        let password = std::env::var("KEYLO_K1_TEST_REDIS_PASSWORD")
            .expect("synthetic Redis password required");
        assert!(password.len() == 48 && password.bytes().all(|b| b.is_ascii_hexdigit()));
        let url = format!("redis://:{password}@127.0.0.1:{port}/");
        let prefix = format!("keylo-k1-oauth05-{}", Uuid::new_v4());
        let init_state = || {
            AppState::new(
                crate::config::Config {
                    environment: "production".into(),
                    redis_url: Some(url.clone()),
                    redis_key_prefix: prefix.clone(),
                    oauth_state_backend: "auto".to_string(),
                    mail_provider: "disabled".into(),
                    ..crate::config::Config::default()
                },
                None,
            )
            .expect("initialize independent isolated OAuth state")
        };
        let a = init_state();
        let b = init_state();
        let client = redis::Client::open(url).expect("loopback Redis URL");
        let mut observer = tokio::time::timeout(
            Duration::from_secs(5),
            client.get_multiplexed_async_connection(),
        )
        .await
        .expect("bounded observer connection")
        .expect("authenticated disposable Redis connection");

        tokio::time::timeout(Duration::from_secs(15), async {
            let provider = provider_fixture();
            let uuid = Uuid::new_v4().to_string();
            let proof = "a".repeat(64);
            let original = OAuthAuthorizationTransaction::new(
                uuid.clone(), chrono::Utc::now().timestamp() + remaining,
                &provider, OAuthTransactionPurpose::Login, &proof,
            );
            let key = format!("{prefix}:oauth:state:{uuid}");
            assert!(original.matches_context(&provider, &OAuthTransactionPurpose::Login, &proof));
            assert!(a.store_oauth_transaction(original.clone()).await.is_ok());
            let before: (String, i64, i64) = redis::pipe()
                .cmd("GET").arg(&key)
                .cmd("PEXPIRETIME").arg(&key)
                .cmd("PTTL").arg(&key)
                .query_async(&mut observer).await.expect("observe initial record");
            assert_eq!(before.0, serde_json::to_string(&original).unwrap());
            assert_eq!(before.1, original.expires_at * 1000);
            assert!((1..=remaining * 1000).contains(&before.2));
            let counts_before = getdel_counts(&mut observer).await;

            // Same canonical ID twice, otherwise valid code and browser
            // proof. The actual public HTTP route must reject ambiguity.
            let router = Router::new().nest("/v1/auth/oauth", oauth_public_routes()).with_state(a.clone());
            let server = axum_test::TestServer::builder()
                .http_transport().do_not_save_cookies().build(router);
            let path = format!("/v1/auth/oauth/callback/{}?state={uuid}&state={uuid}&code=fixture-code", provider.name);
            let browser = format!("{}={proof}", transaction_cookie_name(&uuid).unwrap());
            let result = server.get(&path).add_header("Cookie", browser.as_str()).await;
            assert_eq!(result.status_code(), StatusCode::BAD_REQUEST);
            assert_eq!(result.json::<Value>(), json!({"success":false,"error":INVALID_CALLBACK_PARAMETERS}));
            assert_eq!(result.header("cache-control"), "no-store");
            assert_eq!(result.header("referrer-policy"), "no-referrer");
            assert!(result.maybe_header("set-cookie").is_none());
            assert!(result.maybe_header("location").is_none());

            // Observe no attempted, failed or rejected GETDEL during the
            // malformed request. The raw parser returns before store access;
            // byte-for-byte and absolute-expiry checks exclude replacement.
            let counts_after = getdel_counts(&mut observer).await;
            assert_eq!(counts_after, counts_before);
            let after: (String, i64, i64) = redis::pipe()
                .cmd("GET").arg(&key)
                .cmd("PEXPIRETIME").arg(&key)
                .cmd("PTTL").arg(&key)
                .query_async(&mut observer).await.expect("observe retained record");
            assert_eq!((&after.0, after.1), (&before.0, before.1));
            assert!((1..=before.2).contains(&after.2));

            tokio::time::sleep(Duration::from_secs(gap as u64)).await;
            let consumed = b.consume_oauth_transaction(&uuid).await
                .expect("confirmed corrected consumption").expect("original still usable");
            assert!(consumed == original);
            let counts_control = getdel_counts(&mut observer).await;
            assert_eq!(counts_control, (counts_after.0 + 1, counts_after.1, counts_after.2));
            let final_key: (Option<String>, i64) = redis::pipe()
                .cmd("GET").arg(&key).cmd("PTTL").arg(&key)
                .query_async(&mut observer).await.expect("observe consumed key");
            assert_eq!(final_key, (None, -2));
            println!(
                "OAUTH-05 baseline initial_remaining_secs={remaining} initial_ttl_ms={} retained_ttl_ms={} duplicate_state_http=400 exact_public_error=true no_cookie_retirement=true no_redirect=true getdel_delta=0 rejected_getdel_delta=0 failed_getdel_delta=0 bytes_unchanged=true absolute_expiry_unchanged=true consume_gap_secs={gap} corrected_consume_getdel_delta=1 consumed_original=true key_absent=true",
                before.2, after.2
            );
        })
        .await
        .expect("bounded OAuth structural callback and later consumption observation");
    }

    /// Test-only HTTPS fixture; owns its private CA and child process.
    struct HttpsFixtureDirectory(std::path::PathBuf);

    impl Drop for HttpsFixtureDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct HttpsFixture {
        child: tokio::process::Child,
        lines: tokio::io::Lines<tokio::io::BufReader<tokio::process::ChildStdout>>,
        directory: HttpsFixtureDirectory,
        provider: OAuthProvider,
        client_secret: OAuthProviderSecret,
        code: String,
        address: std::net::SocketAddr,
        keylo_origin: Option<String>,
        provider_origin: Option<String>,
    }

    impl HttpsFixture {
        async fn start(suffix: Option<&str>) -> Self {
            Self::start_mode(suffix, false).await
        }

        async fn start_mode(suffix: Option<&str>, browser_mode: bool) -> Self {
            use std::{net::SocketAddr, process::Stdio, time::Duration};
            use tokio::io::{AsyncBufReadExt, BufReader};
            use tokio::process::Command;
            use tokio::time::timeout;

            let path = std::env::temp_dir().join(format!("keylo-oauth-https-{}", Uuid::new_v4()));
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(&path)
                .expect("Create isolated HTTPS fixture directory");
            let directory = HttpsFixtureDirectory(path);
            let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/legacy_oauth_https.py");
            let mut command = Command::new("python3");
            command.arg(script).arg(&directory.0);
            if let Some(suffix) = suffix {
                command.arg(suffix);
            }
            if browser_mode {
                assert!(suffix.is_some());
                command.arg("browser");
            }
            let mut child = command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .expect("Launch isolated HTTPS fixture (requires Python 3 and OpenSSL)");
            let mut lines = BufReader::new(child.stdout.take().expect("Fixture stdout")).lines();
            let ready = timeout(Duration::from_secs(45), lines.next_line())
                .await
                .expect("HTTPS fixture startup exceeded its deadline")
                .expect("Read HTTPS fixture readiness")
                .expect("HTTPS fixture exited before readiness");
            let fixture: serde_json::Value =
                serde_json::from_str(&ready).expect("Parse HTTPS fixture manifest");
            let port = u16::try_from(fixture["port"].as_u64().expect("Fixture port"))
                .expect("Valid fixture port");
            let address = SocketAddr::from(([127, 0, 0, 1], port));
            let mut provider = provider_fixture();
            provider.client_id = fixture["client_id"]
                .as_str()
                .expect("Fixture client ID")
                .to_owned();
            let client_secret = OAuthProviderSecret::new(
                fixture["client_secret"]
                    .as_str()
                    .expect("Fixture credential")
                    .to_owned(),
            );
            provider.redirect_url = fixture["redirect_uri"]
                .as_str()
                .expect("Fixture callback")
                .to_owned();
            let keylo_origin = fixture["keylo_origin"].as_str().map(str::to_owned);
            let provider_origin = fixture["provider_origin"].as_str().map(str::to_owned);
            provider.authorization_url = provider_origin
                .as_ref()
                .map(|origin| format!("{origin}/authorize"))
                .unwrap_or_else(|| format!("https://localhost:{port}/authorize"));
            provider.token_url = format!("https://localhost:{port}/token");
            provider.user_info_url = format!("https://localhost:{port}/userinfo");
            let code = fixture["code"]
                .as_str()
                .expect("Fixture authorization code")
                .to_owned();

            Self {
                child,
                lines,
                directory,
                provider,
                client_secret,
                code,
                address,
                keylo_origin,
                provider_origin,
            }
        }

        async fn configure_browser(&mut self, target: &str) {
            use tokio::io::AsyncWriteExt;
            let stdin = self.child.stdin.as_mut().expect("Fixture stdin");
            stdin
                .write_all(format!("{target}\n").as_bytes())
                .await
                .expect("Configure loopback browser proxy");
            stdin.flush().await.expect("Flush proxy configuration");
            let ready =
                tokio::time::timeout(std::time::Duration::from_secs(5), self.lines.next_line())
                    .await
                    .expect("Browser proxy readiness deadline")
                    .expect("Read proxy readiness")
                    .expect("Browser proxy exited");
            assert_eq!(ready, "browser-ready");
        }

        fn client(&self, trust_fixture: bool) -> reqwest::Client {
            let builder = reqwest::Client::builder()
                .no_proxy()
                .resolve("localhost", self.address)
                .timeout(std::time::Duration::from_secs(5));
            let builder = if trust_fixture {
                let certificate = reqwest::Certificate::from_pem(
                    &std::fs::read(self.directory.0.join("ca.pem")).expect("Read temporary CA"),
                )
                .expect("Parse temporary CA");
                builder
                    .tls_built_in_root_certs(false)
                    .add_root_certificate(certificate)
            } else {
                builder
            };
            builder
                .build()
                .expect("Build verified HTTPS fixture client")
        }

        async fn finish(self) {
            self.finish_with_counts(json!({"exchange": 1, "userinfo": 1}))
                .await;
        }

        async fn finish_with_counts(mut self, expected: serde_json::Value) {
            use std::time::Duration;
            use tokio::time::timeout;
            drop(self.child.stdin.take());
            let counts = timeout(Duration::from_secs(10), self.lines.next_line())
                .await
                .expect("HTTPS fixture shutdown exceeded its deadline")
                .expect("Read HTTPS fixture request counts")
                .expect("HTTPS fixture omitted its request counts");
            let counts: serde_json::Value =
                serde_json::from_str(&counts).expect("Parse HTTPS fixture request counts");
            assert_eq!(counts, expected);
            assert!(timeout(Duration::from_secs(10), self.child.wait())
                .await
                .expect("HTTPS fixture exit exceeded its deadline")
                .expect("Wait for HTTPS fixture")
                .success());
        }
    }

    /// Real loopback HTTPS with a temporary CA. The runtime still uses its
    /// existing default certificate trust configuration.
    #[tokio::test]
    async fn legacy_oauth_transport_exchanges_code_and_reads_profile_over_verified_tls() {
        let fixture = HttpsFixture::start(None).await;
        assert!(
            exchange_code_with_client(
                &fixture.client(false),
                &fixture.provider,
                &fixture.client_secret,
                &fixture.code
            )
            .await
            .is_err(),
            "An untrusted private CA must not authorize the provider"
        );

        let trusted = fixture.client(true);
        let mut different_host = fixture.provider.clone();
        different_host.token_url = format!("https://127.0.0.1:{}/token", fixture.address.port());
        assert!(
            exchange_code_with_client(
                &trusted,
                &different_host,
                &fixture.client_secret,
                &fixture.code
            )
            .await
            .is_err(),
            "A trusted CA must not bypass hostname verification"
        );

        let tokens = exchange_code_with_client(
            &trusted,
            &fixture.provider,
            &fixture.client_secret,
            &fixture.code,
        )
        .await
        .expect("Keylo exchange helper must receive a token over verified TLS");
        assert!(!tokens.access_token.is_empty());
        assert_eq!(tokens.token_type.as_deref(), Some("Bearer"));
        assert_eq!(tokens.expires_in, Some(60));
        let profile =
            get_oauth_user_info_with_client(&trusted, &fixture.provider, &tokens.access_token)
                .await
                .expect("Keylo userinfo helper must receive a profile over verified TLS");
        assert_eq!(profile.id, "isolated-fixture-subject");
        assert_eq!(profile.login.as_deref(), Some("fixture-user"));
        assert_eq!(profile.email.as_deref(), Some("fixture-user@example.test"));
        fixture.finish().await;
        println!("Verified legacy OAuth TLS transport: one exchange and one userinfo request");
    }

    // Check only presence, never read or print a stored credential value.
    async fn assert_oauth_account_has_no_stored_credentials(pool: &sqlx::PgPool, account_id: &str) {
        let empty: bool = sqlx::query_scalar(
            "SELECT access_token IS NULL AND refresh_token IS NULL AND token_expires_at IS NULL
             FROM user_oauth_accounts WHERE id = $1",
        )
        .bind(account_id)
        .fetch_one(pool)
        .await
        .expect("Check synthetic account storage contract");
        assert!(
            empty,
            "New OAuth account must not retain upstream credentials or expiry"
        );
    }

    /// Separate, explicit database-dependent acceptance. Keep dependency-free
    /// cargo test --lib working; the full integration suite must run this test.
    #[tokio::test]
    #[ignore = "requires an explicitly isolated TEST_DATABASE_URL and the HTTPS fixture"]
    async fn legacy_oauth_public_callback_persists_user_and_signs_jwt() {
        use std::sync::Arc;
        let provider_keyring = fixture_provider_keyring();

        let database_url = std::env::var("TEST_DATABASE_URL")
            .expect("OAuth callback acceptance requires TEST_DATABASE_URL");
        let pool = crate::db::init_db_pool(&database_url)
            .await
            .expect("Connect to isolated OAuth acceptance database");
        crate::db::run_migrations(&pool)
            .await
            .expect("Migrate isolated OAuth acceptance database");

        let suffix = Uuid::new_v4().simple().to_string();
        let username = format!("fixture-user-{suffix}");
        let email = format!("{username}@example.test");
        let subject = format!("isolated-fixture-subject-{suffix}");
        let fixture = HttpsFixture::start(Some(&suffix)).await;
        let provider = crate::db::create_oauth_provider(
            &pool,
            &format!("oauth-login-fixture-{suffix}"),
            &fixture.provider.client_id,
            fixture.client_secret.expose(),
            &fixture.provider.authorization_url,
            &fixture.provider.token_url,
            &fixture.provider.user_info_url,
            &fixture.provider.scope,
            &fixture.provider.redirect_url,
            Some(provider_keyring.as_ref()),
        )
        .await
        .expect("Create only the synthetic provider");

        let state = AppState::new(
            crate::config::Config {
                environment: "test".to_owned(),
                mail_provider: "disabled".to_owned(),
                redis_url: None,
                provider_credential_keyring: Some(provider_keyring.clone()),
                ..Default::default()
            },
            Some(Arc::new(pool.clone())),
        )
        .expect("Create isolated application state");
        fn login_server(state: AppState, trusted: reqwest::Client) -> axum_test::TestServer {
            // Only the test router supplies a fixture-trusted client. The public
            // runtime route calls this same callback with default certificate roots.
            let router = Router::new()
                .route("/v1/auth/oauth/login/{provider}", get(oauth_login))
                .route(
                    "/v1/auth/oauth/callback/{provider}",
                    get(
                        move |State(state): State<AppState>,
                              Path(provider_name): Path<String>,
                              headers: HeaderMap,
                              RawQuery(query): RawQuery| {
                            let trusted = trusted.clone();
                            async move {
                                oauth_callback_with_client(
                                    state,
                                    provider_name,
                                    headers,
                                    query.as_deref(),
                                    Some(&trusted),
                                )
                                .await
                            }
                        },
                    ),
                )
                .with_state(state);
            axum_test::TestServer::builder()
                .http_transport()
                .do_not_save_cookies()
                .build(router)
        }

        async fn issue_login_callback(
            server: &axum_test::TestServer,
            provider_name: &str,
            code: &str,
        ) -> (String, String) {
            let start = server
                .get(&format!("/v1/auth/oauth/login/{}", provider_name))
                .await;
            assert_eq!(start.status_code(), StatusCode::SEE_OTHER);
            let location = Url::parse(
                start
                    .header("location")
                    .to_str()
                    .expect("Authorization redirect"),
            )
            .expect("Parse authorization redirect");
            let state_value = location
                .query_pairs()
                .find(|(name, _)| name == "state")
                .expect("Issued transaction state")
                .1
                .into_owned();
            let cookie_header = start.header("set-cookie");
            let cookie = cookie_header
                .to_str()
                .expect("Browser transaction cookie")
                .split(';')
                .next()
                .expect("Browser cookie pair")
                .to_owned();

            // This HTTP fixture models browser cookie transport explicitly. It
            // does not replace the separate real HTTPS browser navigation gate.
            let query = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("state", &state_value)
                .append_pair("code", code)
                .finish();
            let callback_path = format!("/v1/auth/oauth/callback/{}?{}", provider_name, query);
            (callback_path, cookie)
        }

        let server = login_server(state.clone(), fixture.client(true));
        let (callback_path, cookie) =
            issue_login_callback(&server, &provider.name, &fixture.code).await;
        let response = server
            .get(&callback_path)
            .add_header("Cookie", &cookie)
            .await;
        assert_eq!(response.status_code(), StatusCode::OK);
        assert_eq!(response.header("cache-control"), "no-store");
        assert_eq!(response.header("referrer-policy"), "no-referrer");
        assert!(response
            .header("set-cookie")
            .to_str()
            .unwrap()
            .contains("Max-Age=0"));

        let body: serde_json::Value = response.json();
        let user_id = body["user"]["id"].as_str().expect("OAuth response user ID");
        let access_token = body["access_token"].as_str().expect("Keylo access token");
        assert_eq!(body["user"]["username"], username);
        assert_eq!(body["user"]["email"], email);
        assert_eq!(body["token_type"], "Bearer");
        assert!(
            body.get("refresh_token")
                .is_some_and(serde_json::Value::is_null),
            "Legacy OAuth login must not return an upstream refresh token"
        );
        assert_eq!(body["user"]["linked_providers"], json!([provider.id]));
        let claims = state
            .jwt_keys
            .decode_token(access_token)
            .expect("Verify locally signed OAuth access token");
        assert_eq!(claims.uid.as_deref(), Some(user_id));
        assert_eq!(claims.principal_type.as_deref(), Some("user"));
        assert_eq!(claims.role, vec!["user".to_owned()]);
        assert_eq!(claims.token_type, "access");

        let user = crate::db::get_user_by_id(&pool, user_id)
            .await
            .expect("Read persisted OAuth user")
            .expect("OAuth user exists");
        assert_eq!(user.username, username);
        assert_eq!(user.email, email);
        assert!(user.active);
        assert!(!user.email_verified);
        assert!(user.password_hash.is_none());
        let account =
            crate::db::find_oauth_account_by_provider_user_id(&pool, &provider.id, &subject)
                .await
                .expect("Read persisted OAuth account")
                .expect("OAuth account exists");
        assert_eq!(account.user_id, user_id);
        assert_oauth_account_has_no_stored_credentials(&pool, &account.id).await;
        let principal_id: String = sqlx::query_scalar(
            "SELECT id FROM principals WHERE principal_type = 'user' AND ref_id = $1 AND active = TRUE"
        ).bind(user_id).fetch_one(&pool).await.expect("Read persisted user Principal");
        assert_eq!(claims.principal_id.as_deref(), Some(principal_id.as_str()));

        let replay = server
            .get(&callback_path)
            .add_header("Cookie", &cookie)
            .await;
        assert_eq!(replay.status_code(), StatusCode::BAD_REQUEST);
        let rejection: serde_json::Value = replay.json();
        assert_eq!(rejection["error"], "Invalid or expired OAuth state");
        assert!(rejection.get("access_token").is_none());
        let account_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM user_oauth_accounts WHERE provider_id = $1")
                .bind(&provider.id)
                .fetch_one(&pool)
                .await
                .expect("Count synthetic provider accounts");
        assert_eq!(account_count, 1);
        fixture.finish().await;

        // Represent a pre-upgrade row using only synthetic test material.
        // Re-login must not overwrite or silently delete historical data.
        let historical = chrono::Utc::now().naive_utc() - chrono::Duration::days(1);
        let historical_access = "synthetic-historical-access";
        let historical_refresh = "synthetic-historical-refresh";
        sqlx::query(
            "UPDATE user_oauth_accounts SET access_token = $2, refresh_token = $3,
             token_expires_at = $4, last_login_at = $4 WHERE id = $1",
        )
        .bind(&account.id)
        .bind(historical_access)
        .bind(historical_refresh)
        .bind(historical)
        .execute(&pool)
        .await
        .expect("Prepare only this synthetic historical account");

        let next_fixture = HttpsFixture::start(Some(&suffix)).await;
        crate::db::update_oauth_provider(
            &pool,
            &provider.id,
            None,
            Some(&next_fixture.provider.client_id),
            Some(next_fixture.client_secret.expose()),
            Some(&next_fixture.provider.authorization_url),
            Some(&next_fixture.provider.token_url),
            Some(&next_fixture.provider.user_info_url),
            None,
            Some(&next_fixture.provider.redirect_url),
            None,
            Some(provider_keyring.as_ref()),
        )
        .await
        .expect("Configure the second isolated HTTPS fixture")
        .expect("Synthetic provider exists");
        let next_server = login_server(state.clone(), next_fixture.client(true));
        let (next_callback, next_cookie) =
            issue_login_callback(&next_server, &provider.name, &next_fixture.code).await;
        let next_response = next_server
            .get(&next_callback)
            .add_header("Cookie", &next_cookie)
            .await;
        assert_eq!(next_response.status_code(), StatusCode::OK);
        let next_body: serde_json::Value = next_response.json();
        assert_eq!(next_body["user"]["id"], user_id);
        assert!(next_body["refresh_token"].is_null());
        let preserved: bool = sqlx::query_scalar(
            "SELECT access_token = $2 AND refresh_token = $3
                 AND token_expires_at = $4 AND last_login_at > $4
             FROM user_oauth_accounts WHERE id = $1",
        )
        .bind(&account.id)
        .bind(historical_access)
        .bind(historical_refresh)
        .bind(historical)
        .fetch_one(&pool)
        .await
        .expect("Check historical synthetic account and updated login timestamp");
        assert!(
            preserved,
            "Re-login must preserve historical storage and advance last_login_at"
        );
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM user_oauth_accounts WHERE provider_id = $1")
                .bind(&provider.id)
                .fetch_one(&pool)
                .await
                .expect("Count accounts after repeat login");
        assert_eq!(count, 1);
        next_fixture.finish().await;

        // Exact synthetic IDs only; never reset a shared test database.
        assert!(
            crate::db::delete_user(&pool, user_id, Some("oauth-test-fixture"))
                .await
                .expect("Remove synthetic OAuth user")
        );
        assert!(crate::db::delete_oauth_provider(&pool, &provider.id)
            .await
            .expect("Remove synthetic OAuth provider"));
        println!(
            "Verified public OAuth login, repeat login, signed JWT and minimized account storage"
        );
    }

    /// Verify the independent, authenticated account-link path with real
    /// middleware, the normal password-token endpoint, PostgreSQL and HTTPS.
    #[tokio::test]
    #[ignore = "requires an explicitly isolated TEST_DATABASE_URL and the HTTPS fixture"]
    async fn legacy_oauth_account_link_persists_existing_user() {
        use axum::middleware::from_fn_with_state;
        use axum_test::TestServer;
        use std::sync::Arc;
        let provider_keyring = fixture_provider_keyring();

        let database_url = std::env::var("TEST_DATABASE_URL")
            .expect("OAuth account-link acceptance requires TEST_DATABASE_URL");
        let pool = crate::db::init_db_pool(&database_url)
            .await
            .expect("Connect to isolated account-link database");
        crate::db::run_migrations(&pool)
            .await
            .expect("Migrate isolated account-link database");

        let suffix = Uuid::new_v4().simple().to_string();
        let username = format!("link-operator-{suffix}");
        let email = format!("{username}@example.test");
        let password = format!("Fixture#1-{suffix}");
        let ordinary_name = format!("link-customer-{suffix}");
        let ordinary_email = format!("{ordinary_name}@example.test");
        let config = crate::config::Config {
            environment: "test".to_owned(),
            mail_provider: "disabled".to_owned(),
            redis_url: None,
            provider_credential_keyring: Some(provider_keyring.clone()),
            session_policy: "multi_session".to_owned(),
            enable_super_admin_bootstrap: true,
            super_admin_username: Some(username.clone()),
            super_admin_email: Some(email.clone()),
            super_admin_password: Some(password.clone()),
            ..Default::default()
        };
        // Use the same supported bootstrap and password authentication as
        // the application, only for synthetic accounts in the isolated DB.
        crate::db::seed_super_admin_user(&pool, &config)
            .await
            .expect("Create isolated operator fixture");
        let operator = crate::db::get_user_by_username(&pool, &username)
            .await
            .expect("Read operator fixture")
            .expect("Operator exists");
        assert!(crate::db::user_is_platform_admin(&pool, &operator.id)
            .await
            .expect("Check operator role"));
        let ordinary =
            crate::db::create_user(&pool, &ordinary_name, &ordinary_email, Some(&password))
                .await
                .expect("Create isolated ordinary user");
        assert!(!crate::db::user_is_platform_admin(&pool, &ordinary.id)
            .await
            .expect("Check ordinary user role"));

        let fixture = HttpsFixture::start(Some(&suffix)).await;
        let provider = crate::db::create_oauth_provider(
            &pool,
            &format!("oauth-link-fixture-{suffix}"),
            &fixture.provider.client_id,
            fixture.client_secret.expose(),
            &fixture.provider.authorization_url,
            &fixture.provider.token_url,
            &fixture.provider.user_info_url,
            &fixture.provider.scope,
            &fixture.provider.redirect_url,
            Some(provider_keyring.as_ref()),
        )
        .await
        .expect("Create synthetic provider");
        let state = AppState::new(config, Some(Arc::new(pool.clone())))
            .expect("Create isolated application state");

        let trusted = fixture.client(true);
        // Match the protected router's authentication and authorization
        // layer order. Only the outbound TLS client is supplied by the test.
        let protected = Router::new()
            .route(
                "/api/oauth/link/start/{provider}",
                post(begin_oauth_account_link),
            )
            .route("/api/oauth/accounts", get(get_user_oauth_accounts_handler))
            .route(
                "/api/oauth/link",
                post(
                    move |claims: Claims,
                          State(state): State<AppState>,
                          headers: HeaderMap,
                          Json(req): Json<LinkOAuthAccountRequest>| {
                        let trusted = trusted.clone();
                        async move {
                            oauth_account_link_with_client(
                                claims,
                                state,
                                headers,
                                req,
                                Some(&trusted),
                            )
                            .await
                        }
                    },
                ),
            )
            .route_layer(from_fn_with_state(
                state.clone(),
                crate::middleware::auth::admin_authorization_middleware,
            ))
            .layer(from_fn_with_state(
                state.clone(),
                crate::middleware::auth::auth_middleware,
            ));
        let router = Router::new()
            .route("/v1/auth/token", post(crate::handlers::auth_token))
            .merge(protected)
            .with_state(state.clone());
        let server = TestServer::builder()
            .http_transport()
            .do_not_save_cookies()
            .build(router);

        async fn password_token(server: &TestServer, username: &str, password: &str) -> String {
            let response = server
                .post("/v1/auth/token")
                .json(&json!({"client_id": username, "client_secret": password}))
                .await;
            assert_eq!(response.status_code(), StatusCode::OK);
            response.json::<serde_json::Value>()["access_token"]
                .as_str()
                .expect("Issued access token")
                .to_owned()
        }

        let operator_token = password_token(&server, &username, &password).await;
        let ordinary_token = password_token(&server, &ordinary_name, &password).await;
        let operator_auth = format!("Bearer {operator_token}");
        let ordinary_auth = format!("Bearer {ordinary_token}");
        let operator_claims = state
            .jwt_keys
            .decode_token(&operator_token)
            .expect("Verify normal operator access token");
        assert_eq!(operator_claims.uid.as_deref(), Some(operator.id.as_str()));
        assert!(operator_claims.role.iter().any(|role| role == "admin"));
        let start_path = format!("/api/oauth/link/start/{}", provider.name);

        let unauthenticated = server.post(&start_path).await;
        assert_eq!(unauthenticated.status_code(), StatusCode::UNAUTHORIZED);
        let forbidden = server
            .post(&start_path)
            .add_header("Authorization", &ordinary_auth)
            .await;
        assert_eq!(forbidden.status_code(), StatusCode::FORBIDDEN);
        let initial_accounts = server
            .get("/api/oauth/accounts")
            .add_header("Authorization", &operator_auth)
            .await;
        assert_eq!(initial_accounts.status_code(), StatusCode::OK);
        assert_eq!(
            initial_accounts.json::<serde_json::Value>()["data"],
            json!([])
        );

        let start = server
            .post(&start_path)
            .add_header("Authorization", &operator_auth)
            .await;
        assert_eq!(start.status_code(), StatusCode::OK);
        assert_eq!(start.header("cache-control"), "no-store");
        let body: serde_json::Value = start.json();
        assert_eq!(body["success"], true);
        let location = Url::parse(
            body["data"]["authorization_url"]
                .as_str()
                .expect("Account-link authorization URL"),
        )
        .expect("Parse account-link URL");
        let state_value = location
            .query_pairs()
            .find(|(name, _)| name == "state")
            .expect("Issued link state")
            .1
            .into_owned();
        let cookie_header = start.header("set-cookie");
        let cookie = cookie_header
            .to_str()
            .expect("Account-link transaction cookie")
            .split(';')
            .next()
            .expect("Browser cookie pair")
            .to_owned();
        let link_payload = json!({
            "provider": provider.name,
            "state": state_value,
            "code": fixture.code,
        });

        // The protected completion uses the same authenticated account and
        // cookie. The synthetic upstream profile must not create another user.
        let linked = server
            .post("/api/oauth/link")
            .add_header("Authorization", &operator_auth)
            .add_header("Cookie", &cookie)
            .json(&link_payload)
            .await;
        assert_eq!(linked.status_code(), StatusCode::OK);
        assert_eq!(linked.header("cache-control"), "no-store");
        assert!(linked
            .header("set-cookie")
            .to_str()
            .unwrap()
            .contains("Max-Age=0"));
        let linked_body: serde_json::Value = linked.json();
        assert_eq!(linked_body["success"], true);
        assert_eq!(linked_body["data"]["user_id"], operator.id);
        assert_eq!(linked_body["data"]["provider_id"], provider.id);
        let subject = format!("isolated-fixture-subject-{suffix}");
        assert_eq!(linked_body["data"]["provider_user_id"], subject);
        for field in ["access_token", "refresh_token"] {
            assert!(
                linked_body["data"].get(field).is_none(),
                "Account-link metadata must omit upstream credential fields"
            );
        }

        let persisted =
            crate::db::find_oauth_account_by_provider_user_id(&pool, &provider.id, &subject)
                .await
                .expect("Read persisted link")
                .expect("OAuth link exists");
        assert_eq!(persisted.user_id, operator.id);
        assert_oauth_account_has_no_stored_credentials(&pool, &persisted.id).await;
        assert!(linked_body["data"]["token_expires_at"].is_null());
        assert!(
            crate::db::get_user_by_username(&pool, &format!("fixture-user-{suffix}"))
                .await
                .expect("Verify no new OAuth user")
                .is_none()
        );
        let listed = server
            .get("/api/oauth/accounts")
            .add_header("Authorization", &operator_auth)
            .await;
        assert_eq!(listed.status_code(), StatusCode::OK);
        let listed_body: serde_json::Value = listed.json();
        let accounts = listed_body["data"].as_array().expect("Listed accounts");
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0]["id"], persisted.id);
        assert!(accounts[0]["token_expires_at"].is_null());
        for field in ["access_token", "refresh_token"] {
            assert!(
                accounts[0].get(field).is_none(),
                "Account-list metadata must omit upstream credential fields"
            );
        }

        let replay = server
            .post("/api/oauth/link")
            .add_header("Authorization", &operator_auth)
            .add_header("Cookie", &cookie)
            .json(&link_payload)
            .await;
        assert_eq!(replay.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(
            replay.json::<serde_json::Value>()["error"],
            "Invalid or expired OAuth state"
        );
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM user_oauth_accounts WHERE provider_id = $1")
                .bind(&provider.id)
                .fetch_one(&pool)
                .await
                .expect("Count synthetic links");
        assert_eq!(count, 1);
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs WHERE event_type = 'oauth.account.linked' AND actor = $1 AND detail LIKE $2"
        ).bind(&operator_claims.sub).bind(format!("%provider_id={}", provider.id))
            .fetch_one(&pool).await.expect("Read synthetic link audit evidence");
        assert_eq!(audit_count, 1);
        fixture.finish().await;

        for user in [operator, ordinary] {
            assert!(
                crate::db::delete_user(&pool, &user.id, Some("oauth-test-fixture"))
                    .await
                    .expect("Remove exact synthetic user")
            );
        }
        assert!(crate::db::delete_oauth_provider(&pool, &provider.id)
            .await
            .expect("Remove exact synthetic provider"));
        println!("Verified authenticated OAuth account-link persistence and one-time consumption");
    }

    /// Actual cross-site Chromium navigation with a private browser CA.
    /// Kept explicit because this test additionally requires PostgreSQL,
    /// Linux NSS certutil, Node and installed Playwright Chromium.
    #[tokio::test]
    #[ignore = "requires isolated PostgreSQL and Linux Playwright/NSS browser dependencies"]
    async fn legacy_oauth_browser_https_navigation() {
        use std::sync::Arc;
        let provider_keyring = fixture_provider_keyring();

        let database_url = std::env::var("TEST_DATABASE_URL")
            .expect("OAuth browser acceptance requires TEST_DATABASE_URL");
        let pool = crate::db::init_db_pool(&database_url)
            .await
            .expect("Connect to isolated OAuth browser database");
        crate::db::run_migrations(&pool)
            .await
            .expect("Migrate isolated OAuth browser database");

        let suffix = Uuid::new_v4().simple().to_string();
        let provider_name = format!("oauth-browser-fixture-{suffix}");
        let mut fixture = HttpsFixture::start_mode(Some(&suffix), true).await;
        let provider = crate::db::create_oauth_provider(
            &pool,
            &provider_name,
            &fixture.provider.client_id,
            fixture.client_secret.expose(),
            &fixture.provider.authorization_url,
            &fixture.provider.token_url,
            &fixture.provider.user_info_url,
            &fixture.provider.scope,
            &fixture.provider.redirect_url,
            Some(provider_keyring.as_ref()),
        )
        .await
        .expect("Create synthetic browser provider");

        let state = AppState::new(
            crate::config::Config {
                environment: "test".into(),
                mail_provider: "disabled".into(),
                redis_url: None,
                provider_credential_keyring: Some(provider_keyring.clone()),
                ..Default::default()
            },
            Some(Arc::new(pool.clone())),
        )
        .expect("Create isolated browser application state");
        let trusted = fixture.client(true);
        // Only the test router supplies the temporary upstream CA. The HTTPS
        // fixture proxies actual HTTP requests to the Keylo handler, preserving
        // the browser-generated Cookie and the handler's Set-Cookie response.
        let router = Router::new()
            .route("/v1/auth/oauth/login/{provider}", get(oauth_login))
            .route(
                "/v1/auth/oauth/callback/{provider}",
                get(
                    move |State(state): State<AppState>,
                          Path(provider_name): Path<String>,
                          headers: HeaderMap,
                          RawQuery(query): RawQuery| {
                        let trusted = trusted.clone();
                        async move {
                            oauth_callback_with_client(
                                state,
                                provider_name,
                                headers,
                                query.as_deref(),
                                Some(&trusted),
                            )
                            .await
                        }
                    },
                ),
            )
            .with_state(state);
        let server = axum_test::TestServer::builder()
            .http_transport()
            .do_not_save_cookies()
            .build(router);
        let backend = server.server_url("/").expect("Actual test HTTP listener");
        fixture.configure_browser(backend.as_str()).await;

        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("web/tests/legacy-oauth-browser.mjs");
        let output = tokio::time::timeout(
            std::time::Duration::from_secs(100),
            tokio::process::Command::new("node")
                .arg(script)
                .arg(&fixture.directory.0)
                .arg(fixture.keylo_origin.as_deref().expect("Keylo HTTPS origin"))
                .arg(
                    fixture
                        .provider_origin
                        .as_deref()
                        .expect("Provider HTTPS origin"),
                )
                .arg(&provider.name)
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("Browser acceptance deadline")
        .expect("Execute Chromium browser acceptance");
        assert!(
            output.status.success(),
            "Browser acceptance failed: {}",
            String::from_utf8_lossy(&output.stderr)
                .lines()
                .take(18)
                .collect::<Vec<_>>()
                .join("\n")
        );
        let report: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("Parse browser acceptance result");
        for field in [
            "tls_verified",
            "login",
            "cancelled",
            "replay_rejected",
            "cookie_cleared",
        ] {
            assert_eq!(
                report[field], true,
                "Browser acceptance did not establish {field}"
            );
        }
        let user_id = report["user_id"].as_str().expect("Synthetic user ID");
        let user = crate::db::get_user_by_id(&pool, user_id)
            .await
            .expect("Read browser-created user")
            .expect("Browser-created user exists");
        assert_eq!(user.username, format!("fixture-user-{suffix}"));
        let account = crate::db::find_oauth_account_by_provider_user_id(
            &pool,
            &provider.id,
            &format!("isolated-fixture-subject-{suffix}"),
        )
        .await
        .expect("Read browser-created OAuth account")
        .expect("Account exists");
        assert_eq!(account.user_id, user_id);
        assert_oauth_account_has_no_stored_credentials(&pool, &account.id).await;
        fixture
            .finish_with_counts(json!({
                "exchange": 1, "userinfo": 1,
                "browser_cross_site_cookie_returns": 2, "browser_authorizations": 2
            }))
            .await;
        assert!(
            crate::db::delete_user(&pool, user_id, Some("oauth-test-fixture"))
                .await
                .expect("Remove exact synthetic browser user")
        );
        assert!(crate::db::delete_oauth_provider(&pool, &provider.id)
            .await
            .expect("Remove exact synthetic browser provider"));
        println!("Verified Chromium HTTPS cross-site login/cancellation, host-only cookies, replay and database persistence");
    }
}
