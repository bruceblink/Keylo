use anyhow::Result;
use axum::{
    extract::{Path, Query, RawQuery, State},
    http::StatusCode,
    response::{Json, Redirect},
    routing::{delete, get, post, put},
    Router,
};
use serde_json::json;
use std::collections::HashSet;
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

async fn require_valid_oauth_state(
    state: &AppState,
    state_value: Option<&str>,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let callback_state = match state_value {
        Some(value) => value,
        None => {
            return Err(oauth_err(StatusCode::BAD_REQUEST, "Missing OAuth state"));
        }
    };

    let consumed = state
        .consume_oauth_state(callback_state)
        .await
        .map_err(|_| {
            oauth_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "OAuth state storage unavailable",
            )
        })?;
    if !consumed {
        return Err(oauth_err(
            StatusCode::BAD_REQUEST,
            "Invalid or expired OAuth state",
        ));
    }

    Ok(())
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
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": format!("Failed to get OAuth providers: {}", e)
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
                        "error": format!("Failed to create OAuth provider: {}", e)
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
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": format!("Failed to get OAuth provider: {}", e)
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
                        "error": format!("Failed to update OAuth provider: {}", e)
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
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": format!("Failed to delete OAuth provider: {}", e)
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

/// 发起OAuth登录
async fn oauth_login(
    State(state): State<AppState>,
    Path(provider_name): Path<String>,
    RawQuery(params): RawQuery,
) -> Result<Redirect, (StatusCode, Json<serde_json::Value>)> {
    let db = require_db(&state)?;
    // 获取OAuth提供商配置
    let provider = match get_oauth_provider_by_name(db, &provider_name).await {
        Ok(Some(p)) => p,
        Ok(None) => {
            return Err(oauth_err(StatusCode::NOT_FOUND, "OAuth provider not found"));
        }
        Err(e) => {
            return Err(oauth_db_err(e));
        }
    };

    // 生成state参数用于CSRF保护
    let oauth_state = Uuid::new_v4().to_string();
    // Validate the complete redirect before creating the state record.
    let auth_url = build_authorization_url(&provider, &oauth_state, params.as_deref())
        .map_err(|error| oauth_err(StatusCode::BAD_REQUEST, error))?;
    let state_exp = chrono::Utc::now().timestamp() + 600;
    state
        .store_oauth_state(oauth_state.clone(), state_exp)
        .await
        .map_err(|_| {
            oauth_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "OAuth state storage unavailable",
            )
        })?;

    // 重定向到OAuth提供商
    Ok(Redirect::to(auth_url.as_str()))
}

/// OAuth回调处理
async fn oauth_callback(
    State(state): State<AppState>,
    Path(provider_name): Path<String>,
    Query(query): Query<OAuthAuthorizeQuery>,
) -> Result<Json<OAuthLoginResponse>, (StatusCode, Json<serde_json::Value>)> {
    require_valid_oauth_state(&state, query.state.as_deref()).await?;

    let db = require_db(&state)?;
    // 获取OAuth提供商配置
    let provider = match get_oauth_provider_by_name(db, &provider_name).await {
        Ok(Some(p)) => p,
        Ok(None) => {
            return Err(oauth_err(StatusCode::NOT_FOUND, "OAuth provider not found"));
        }
        Err(e) => {
            return Err(oauth_db_err(e));
        }
    };

    // 交换授权码获取访问令牌
    let token_response = match exchange_code_for_token(&provider, &query.code).await {
        Ok(token) => token,
        Err(e) => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "success": false,
                    "error": format!("Failed to exchange code for token: {}", e)
                })),
            ));
        }
    };

    // 获取用户信息
    let user_info = match get_oauth_user_info(&provider, &token_response.access_token).await {
        Ok(info) => info,
        Err(e) => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "success": false,
                    "error": format!("Failed to get user info: {}", e)
                })),
            ));
        }
    };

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
        // 更新token信息
        update_oauth_account_tokens(
            db,
            &account.id,
            Some(&token_response.access_token),
            token_response.refresh_token.as_deref(),
            token_response.expires_in.map(|expires| {
                chrono::Local::now().naive_utc() + chrono::Duration::seconds(expires)
            }),
        )
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "success": false,
                    "error": format!("Failed to update tokens: {}", e)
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
            Some(&token_response.access_token),
            token_response.refresh_token.as_deref(),
            token_response.expires_in.map(|expires| {
                chrono::Local::now().naive_utc() + chrono::Duration::seconds(expires)
            }),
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
        refresh_token: token_response.refresh_token,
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
        Ok(accounts) => Ok(Json(json!({
            "success": true,
            "data": accounts
        }))),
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
    Json(req): Json<LinkOAuthAccountRequest>,
) -> ApiResponse {
    let actor = claims.sub.clone();
    let user_id = require_uid(&claims)?;

    require_valid_oauth_state(&state, req.state.as_deref()).await?;

    // 获取OAuth提供商
    let db = require_db(&state)?;
    let provider = match get_oauth_provider_by_name(db, &req.provider).await {
        Ok(Some(p)) => p,
        Ok(None) => {
            return Err(oauth_err(StatusCode::NOT_FOUND, "OAuth provider not found"));
        }
        Err(e) => {
            return Err(oauth_db_err(e));
        }
    };

    // 交换授权码获取访问令牌
    let db = require_db(&state)?;
    let token_response = match exchange_code_for_token(&provider, &req.code).await {
        Ok(token) => token,
        Err(e) => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "success": false,
                    "error": format!("Failed to exchange code for token: {}", e)
                })),
            ));
        }
    };

    // 获取用户信息
    let user_info = match get_oauth_user_info(&provider, &token_response.access_token).await {
        Ok(info) => info,
        Err(e) => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "success": false,
                    "error": format!("Failed to get user info: {}", e)
                })),
            ));
        }
    };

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
        Some(&token_response.access_token),
        token_response.refresh_token.as_deref(),
        token_response
            .expires_in
            .map(|expires| chrono::Local::now().naive_utc() + chrono::Duration::seconds(expires)),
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
                "data": account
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
async fn exchange_code_for_token(
    provider: &OAuthProvider,
    code: &str,
) -> Result<OAuthTokenResponse, anyhow::Error> {
    let client = reqwest::Client::new();
    let params = [
        ("client_id", &provider.client_id),
        ("client_secret", &provider.client_secret),
        ("code", &code.to_string()),
        ("grant_type", &"authorization_code".to_string()),
        ("redirect_uri", &provider.redirect_url),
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
async fn get_oauth_user_info(
    provider: &OAuthProvider,
    access_token: &str,
) -> Result<OAuthUserInfo, anyhow::Error> {
    let client = reqwest::Client::new();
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

    fn provider_fixture() -> OAuthProvider {
        let now = chrono::Utc::now().naive_utc();
        OAuthProvider {
            id: "fixture-provider-id".into(),
            name: "fixture-provider".into(),
            client_id: "fixture+client".into(),
            client_secret: "synthetic-test-credential".into(),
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
}
