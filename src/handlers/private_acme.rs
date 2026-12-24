use super::private_acme_auth::{
    request_target_is_secure, validate_account_update_request, validate_new_account_request,
    VerifiedAccountUpdate, VerifiedNewAccountRequest,
};
use super::private_acme_support::{
    account_missing, account_response, bad_nonce, database_problem, problem, set_acme_headers,
    validate_contacts, AccountUpdatePayload, NewAccountPayload, PROBLEM_ACCOUNT_MISSING,
    PROBLEM_BAD_SIGNATURE, PROBLEM_INVALID_CONTACT, PROBLEM_MALFORMED, PROBLEM_SERVER_INTERNAL,
};
use crate::{
    db,
    models::{
        PrivateAcmeNonceConsumeResult, RegisterPrivateAcmeAccountParams,
        UpdatePrivateAcmeAccountParams, TRUST_DOMAIN_STATUS_ACTIVE,
    },
    private_acme::{
        PrivateAcmeServiceConfig, PRIVATE_ACME_DIRECTORY_PATH, PRIVATE_ACME_NEW_NONCE_PATH,
    },
    state::AppState,
};
use axum::{
    body::Body,
    extract::{Extension, Request, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use jsonwebtoken::jwk::ThumbprintHash;
use serde_json::json;

pub async fn directory(
    State(state): State<AppState>,
    Extension(config): Extension<PrivateAcmeServiceConfig>,
    request: Request<Body>,
) -> Response {
    let request_is_secure =
        request_target_is_secure(&request, &config, PRIVATE_ACME_DIRECTORY_PATH);
    drop(request);
    if !request_is_secure {
        return problem(
            Some(&state),
            &config,
            StatusCode::UNAUTHORIZED,
            PROBLEM_BAD_SIGNATURE,
            "The request did not use the configured HTTPS directory origin.",
            false,
        )
        .await;
    }
    if !trust_domain_is_active(&state, &config).await {
        return problem(
            Some(&state),
            &config,
            StatusCode::NOT_FOUND,
            PROBLEM_ACCOUNT_MISSING,
            "The configured trust domain is not active.",
            false,
        )
        .await;
    }
    let mut directory = json!({
        "newNonce": config.new_nonce_url(),
        "newAccount": config.new_account_url(),
        "meta": {
            "externalAccountRequired": false,
            "keyloPhase": "account-nonce-only"
        }
    });
    if config.issuance().is_some() {
        directory["newOrder"] = json!(config.new_order_url());
        directory["meta"]["keyloPhase"] = json!("dns01-issuance-enabled");
    }
    #[cfg(unix)]
    if config
        .issuance()
        .is_some_and(|issuance| issuance.crl_signer().is_some())
    {
        directory["revokeCert"] = json!(config.revoke_cert_url());
        directory["meta"]["keyloPhase"] = json!("dns01-issuance-and-revocation-enabled");
    }
    Json(directory).into_response()
}

pub async fn new_nonce_get(
    State(state): State<AppState>,
    Extension(config): Extension<PrivateAcmeServiceConfig>,
    request: Request<Body>,
) -> Response {
    let request_is_secure =
        request_target_is_secure(&request, &config, PRIVATE_ACME_NEW_NONCE_PATH);
    drop(request);
    issue_nonce_response(&state, &config, request_is_secure, StatusCode::NO_CONTENT).await
}

pub async fn new_nonce_head(
    State(state): State<AppState>,
    Extension(config): Extension<PrivateAcmeServiceConfig>,
    request: Request<Body>,
) -> Response {
    let request_is_secure =
        request_target_is_secure(&request, &config, PRIVATE_ACME_NEW_NONCE_PATH);
    drop(request);
    issue_nonce_response(&state, &config, request_is_secure, StatusCode::OK).await
}

pub async fn new_account(
    State(state): State<AppState>,
    Extension(config): Extension<PrivateAcmeServiceConfig>,
    request: Request<Body>,
) -> Response {
    let verified = match validate_new_account_request(&state, &config, request).await {
        Ok(verified) => verified,
        Err(response) => return *response,
    };
    if !trust_domain_is_active(&state, &config).await {
        return problem(
            Some(&state),
            &config,
            StatusCode::NOT_FOUND,
            PROBLEM_ACCOUNT_MISSING,
            "The configured trust domain is not active.",
            false,
        )
        .await;
    }
    if !consume_nonce(&state, &config, &verified.parsed.nonce).await {
        return bad_nonce(&state, &config).await;
    }
    process_new_account_payload(&state, &config, verified).await
}

async fn process_new_account_payload(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    request: VerifiedNewAccountRequest,
) -> Response {
    let payload: NewAccountPayload = match serde_json::from_value(request.payload) {
        Ok(payload) => payload,
        Err(_) => {
            return problem(
                Some(state),
                config,
                StatusCode::BAD_REQUEST,
                PROBLEM_MALFORMED,
                "The account payload is not a valid ACME account object.",
                true,
            )
            .await;
        }
    };
    let Some(pool) = state.db.as_deref() else {
        return problem(
            Some(state),
            config,
            StatusCode::SERVICE_UNAVAILABLE,
            PROBLEM_SERVER_INTERNAL,
            "The private ACME state store is unavailable.",
            false,
        )
        .await;
    };
    if payload.only_return_existing {
        return find_existing_account(state, config, &request.public_jwk).await;
    }
    let contacts: Vec<String> = match payload.contact {
        Some(contact) => match serde_json::from_value(contact) {
            Ok(contacts) => contacts,
            Err(_) => {
                return problem(
                    Some(state),
                    config,
                    StatusCode::BAD_REQUEST,
                    PROBLEM_INVALID_CONTACT,
                    "The account contact field must be an array of URLs.",
                    true,
                )
                .await;
            }
        },
        None => Vec::new(),
    };
    if let Err(contact_error) = validate_contacts(&contacts) {
        return problem(
            Some(state),
            config,
            StatusCode::BAD_REQUEST,
            contact_error,
            "The account contains an unsupported or invalid contact URL.",
            true,
        )
        .await;
    }
    let (account, created) = match db::register_private_acme_account_with_status(
        pool,
        RegisterPrivateAcmeAccountParams {
            trust_domain_id: config.trust_domain_id(),
            public_jwk: &request.public_jwk,
            contacts: &contacts,
            terms_of_service_agreed: payload.terms_of_service_agreed,
        },
    )
    .await
    {
        Ok(result) => result,
        Err(_) => return database_problem(state, config).await,
    };
    if account.status != "valid" {
        return problem(
            Some(state),
            config,
            StatusCode::UNAUTHORIZED,
            PROBLEM_BAD_SIGNATURE,
            "The account is not active.",
            false,
        )
        .await;
    }
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    account_response(
        state,
        config,
        &account,
        status,
        Some(&config.account_url(&account.id)),
    )
    .await
}

async fn find_existing_account(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    public_jwk: &jsonwebtoken::jwk::Jwk,
) -> Response {
    let Some(pool) = state.db.as_deref() else {
        return problem(
            Some(state),
            config,
            StatusCode::SERVICE_UNAVAILABLE,
            PROBLEM_SERVER_INTERNAL,
            "The private ACME state store is unavailable.",
            false,
        )
        .await;
    };
    let thumbprint = public_jwk.thumbprint(ThumbprintHash::SHA256);
    let account = match db::get_private_acme_account_by_thumbprint(
        pool,
        config.trust_domain_id(),
        &thumbprint,
    )
    .await
    {
        Ok(Some(account)) => account,
        Ok(None) => {
            return problem(
                Some(state),
                config,
                StatusCode::BAD_REQUEST,
                PROBLEM_ACCOUNT_MISSING,
                "No active account exists for this key.",
                true,
            )
            .await;
        }
        Err(_) => return database_problem(state, config).await,
    };
    account_response(
        state,
        config,
        &account,
        StatusCode::OK,
        Some(&config.account_url(&account.id)),
    )
    .await
}

pub async fn update_account(
    State(state): State<AppState>,
    Extension(config): Extension<PrivateAcmeServiceConfig>,
    axum::extract::Path(account_id): axum::extract::Path<String>,
    request: Request<Body>,
) -> Response {
    let verified = match validate_account_update_request(&state, &config, account_id, request).await
    {
        Ok(verified) => verified,
        Err(response) => return *response,
    };
    let VerifiedAccountUpdate {
        account_id,
        account,
        parsed,
        payload: raw_payload,
    } = verified;
    if !consume_nonce(&state, &config, &parsed.nonce).await {
        return bad_nonce(&state, &config).await;
    }
    let payload: AccountUpdatePayload = match serde_json::from_value(raw_payload) {
        Ok(payload) => payload,
        Err(_) => {
            return problem(
                Some(&state),
                &config,
                StatusCode::BAD_REQUEST,
                PROBLEM_MALFORMED,
                "The account payload is not a valid ACME account object.",
                true,
            )
            .await;
        }
    };
    if let Some(contacts) = payload.contact.as_deref() {
        if let Err(contact_error) = validate_contacts(contacts) {
            return problem(
                Some(&state),
                &config,
                StatusCode::BAD_REQUEST,
                contact_error,
                "The account contains an unsupported or invalid contact URL.",
                true,
            )
            .await;
        }
    }
    let deactivate = payload.status.as_deref() == Some("deactivated");
    if payload.contact.is_some() || deactivate {
        return update_account_state(&state, &config, &account_id, payload, deactivate).await;
    }
    account_response(&state, &config, &account, StatusCode::OK, None).await
}

async fn update_account_state(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    account_id: &str,
    payload: AccountUpdatePayload,
    deactivate: bool,
) -> Response {
    let Some(pool) = state.db.as_deref() else {
        return database_problem(state, config).await;
    };
    match db::update_private_acme_account(
        pool,
        UpdatePrivateAcmeAccountParams {
            trust_domain_id: config.trust_domain_id(),
            account_id,
            contacts: payload.contact.as_deref(),
            deactivate,
        },
    )
    .await
    {
        Ok(Some(account)) => account_response(state, config, &account, StatusCode::OK, None).await,
        Ok(None) => account_missing(state, config).await,
        Err(_) => database_problem(state, config).await,
    }
}

async fn issue_nonce_response(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    request_is_secure: bool,
    status: StatusCode,
) -> Response {
    if !request_is_secure {
        return problem(
            Some(state),
            config,
            StatusCode::UNAUTHORIZED,
            PROBLEM_BAD_SIGNATURE,
            "The request did not use the configured HTTPS nonce endpoint.",
            false,
        )
        .await;
    }
    let Some(pool) = state.db.as_deref() else {
        return problem(
            Some(state),
            config,
            StatusCode::SERVICE_UNAVAILABLE,
            PROBLEM_SERVER_INTERNAL,
            "The private ACME state store is unavailable.",
            false,
        )
        .await;
    };
    match db::issue_private_acme_nonce(pool, config.trust_domain_id(), 300).await {
        Ok(nonce) => {
            let mut response = if status == StatusCode::NO_CONTENT {
                StatusCode::NO_CONTENT.into_response()
            } else {
                StatusCode::OK.into_response()
            };
            set_acme_headers(&mut response, config, Some(&nonce));
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Err(_) => database_problem(state, config).await,
    }
}

pub(super) async fn consume_nonce(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    nonce: &str,
) -> bool {
    let Some(pool) = state.db.as_deref() else {
        return false;
    };
    matches!(
        db::consume_private_acme_nonce(pool, config.trust_domain_id(), nonce).await,
        Ok(PrivateAcmeNonceConsumeResult::Consumed)
    )
}

pub(super) async fn trust_domain_is_active(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
) -> bool {
    let Some(pool) = state.db.as_deref() else {
        return false;
    };
    db::get_trust_domain(pool, config.trust_domain_id())
        .await
        .ok()
        .flatten()
        .is_some_and(|domain| domain.status == TRUST_DOMAIN_STATUS_ACTIVE)
}
