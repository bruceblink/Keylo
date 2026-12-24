use super::private_acme_support::{
    account_missing, database_problem, jws_problem, problem, simple_problem,
};
use crate::{
    db,
    models::PrivateAcmeAccount,
    private_acme::{
        jws::{parse_acme_jws, verify_acme_jws, AcmeJwsKey, ParsedAcmeJws},
        PrivateAcmeServiceConfig, PRIVATE_ACME_ACCOUNT_PATH, PRIVATE_ACME_NEW_ACCOUNT_PATH,
    },
    state::AppState,
};
use axum::{
    body::{to_bytes, Body},
    extract::Request,
    http::{header, StatusCode},
    response::Response,
};
use serde_json::Value;

const MAX_JWS_BODY_BYTES: usize = 64 * 1024;

pub(super) struct VerifiedNewAccountRequest {
    pub(super) parsed: ParsedAcmeJws,
    pub(super) public_jwk: jsonwebtoken::jwk::Jwk,
    pub(super) payload: Value,
}

pub(super) struct VerifiedAccountUpdate {
    pub(super) account_id: String,
    pub(super) account: PrivateAcmeAccount,
    pub(super) parsed: ParsedAcmeJws,
    pub(super) payload: Value,
}

pub(super) async fn validate_new_account_request(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    request: Request<Body>,
) -> Result<VerifiedNewAccountRequest, Box<Response>> {
    if !request_target_is_secure(&request, config, PRIVATE_ACME_NEW_ACCOUNT_PATH) {
        drop(request);
        return Err(Box::new(
            problem(
                Some(state),
                config,
                StatusCode::UNAUTHORIZED,
                "urn:ietf:params:acme:error:unauthorized",
                "The protected URL did not match the configured HTTPS endpoint.",
                false,
            )
            .await,
        ));
    }
    let body = read_jws_body(request).await?;
    let parsed = match parse_acme_jws(&body) {
        Ok(parsed) => parsed,
        Err(error) => return Err(Box::new(jws_problem(state, config, error).await)),
    };
    if parsed.url != config.new_account_url() {
        return Err(Box::new(
            problem(
                Some(state),
                config,
                StatusCode::UNAUTHORIZED,
                "urn:ietf:params:acme:error:unauthorized",
                "The protected URL did not match the configured account endpoint.",
                true,
            )
            .await,
        ));
    }
    let AcmeJwsKey::Jwk(public_jwk) = &parsed.key else {
        return Err(Box::new(
            problem(
                Some(state),
                config,
                StatusCode::BAD_REQUEST,
                "urn:ietf:params:acme:error:malformed",
                "A newAccount request must use a public JWK and must not use a kid.",
                true,
            )
            .await,
        ));
    };
    let payload = match verify_acme_jws(&parsed, public_jwk) {
        Ok(payload) => payload,
        Err(error) => return Err(Box::new(jws_problem(state, config, error).await)),
    };
    let account_public_jwk = public_jwk.as_ref().clone();
    Ok(VerifiedNewAccountRequest {
        parsed,
        public_jwk: account_public_jwk,
        payload,
    })
}

pub(super) async fn validate_account_update_request(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    account_id: String,
    request: Request<Body>,
) -> Result<VerifiedAccountUpdate, Box<Response>> {
    let account_url = config.account_url(&account_id);
    let account_path = format!("{PRIVATE_ACME_ACCOUNT_PATH}{account_id}");
    if !request_target_is_secure(&request, config, &account_path) {
        drop(request);
        return Err(Box::new(
            problem(
                Some(state),
                config,
                StatusCode::UNAUTHORIZED,
                "urn:ietf:params:acme:error:unauthorized",
                "The request did not use the configured HTTPS account endpoint.",
                false,
            )
            .await,
        ));
    }
    if !trust_domain_is_active(state, config).await {
        return Err(Box::new(
            problem(
                Some(state),
                config,
                StatusCode::NOT_FOUND,
                "urn:ietf:params:acme:error:accountDoesNotExist",
                "The configured trust domain is not active.",
                false,
            )
            .await,
        ));
    }
    let body = read_jws_body(request).await?;
    let parsed = match parse_acme_jws(&body) {
        Ok(parsed) => parsed,
        Err(error) => return Err(Box::new(jws_problem(state, config, error).await)),
    };
    if parsed.url != account_url {
        return Err(Box::new(
            problem(
                Some(state),
                config,
                StatusCode::UNAUTHORIZED,
                "urn:ietf:params:acme:error:unauthorized",
                "The protected URL did not match the configured account endpoint.",
                true,
            )
            .await,
        ));
    }
    let AcmeJwsKey::Kid(kid) = &parsed.key else {
        return Err(Box::new(
            problem(
                Some(state),
                config,
                StatusCode::BAD_REQUEST,
                "urn:ietf:params:acme:error:malformed",
                "An account request must use its account URL in kid and must not use jwk.",
                true,
            )
            .await,
        ));
    };
    if kid != &account_url {
        return Err(Box::new(
            problem(
                Some(state),
                config,
                StatusCode::UNAUTHORIZED,
                "urn:ietf:params:acme:error:unauthorized",
                "The kid does not identify this account.",
                true,
            )
            .await,
        ));
    }
    let Some(pool) = state.db.as_deref() else {
        return Err(Box::new(
            problem(
                Some(state),
                config,
                StatusCode::SERVICE_UNAVAILABLE,
                "urn:ietf:params:acme:error:serverInternal",
                "The private ACME state store is unavailable.",
                false,
            )
            .await,
        ));
    };
    let account =
        match db::get_private_acme_account(pool, config.trust_domain_id(), &account_id).await {
            Ok(Some(account)) => account,
            Ok(None) => return Err(Box::new(account_missing(state, config).await)),
            Err(_) => return Err(Box::new(database_problem(state, config).await)),
        };
    let public_jwk: jsonwebtoken::jwk::Jwk =
        match serde_json::from_value(account.public_jwk.clone()) {
            Ok(public_jwk) => public_jwk,
            Err(_) => {
                return Err(Box::new(database_problem(state, config).await));
            }
        };
    let payload = match verify_acme_jws(&parsed, &public_jwk) {
        Ok(payload) => payload,
        Err(error) => return Err(Box::new(jws_problem(state, config, error).await)),
    };
    Ok(VerifiedAccountUpdate {
        account_id,
        account,
        parsed,
        payload,
    })
}

pub(super) fn request_target_is_secure(
    request: &Request<Body>,
    config: &PrivateAcmeServiceConfig,
    path: &str,
) -> bool {
    request
        .extensions()
        .get::<axum::extract::ConnectInfo<crate::tls::TlsRemoteAddr>>()
        .is_some()
        && config.request_uses_configured_host(request.headers())
        && PrivateAcmeServiceConfig::request_path_matches(request.uri(), path)
}

pub(super) async fn read_jws_body(request: Request<Body>) -> Result<Vec<u8>, Box<Response>> {
    let media_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or_default()
        .trim();
    if !media_type.eq_ignore_ascii_case("application/jose+json") {
        return Err(Box::new(simple_problem(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "urn:ietf:params:acme:error:malformed",
            "The request content type must be application/jose+json.",
        )));
    }
    to_bytes(request.into_body(), MAX_JWS_BODY_BYTES)
        .await
        .map(|body| body.to_vec())
        .map_err(|_| {
            Box::new(simple_problem(
                StatusCode::BAD_REQUEST,
                "urn:ietf:params:acme:error:malformed",
                "The signed request body is invalid or exceeds the size limit.",
            ))
        })
}

pub(super) async fn trust_domain_is_active(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
) -> bool {
    let Some(pool) = state.db.as_deref() else {
        return false;
    };
    crate::db::get_trust_domain(pool, config.trust_domain_id())
        .await
        .ok()
        .flatten()
        .is_some_and(|domain| domain.status == crate::models::TRUST_DOMAIN_STATUS_ACTIVE)
}
