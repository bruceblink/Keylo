use super::{
    private_acme_auth::{read_jws_body, request_target_is_secure},
    private_acme_support::{account_missing, database_problem, jws_problem, problem},
};
use crate::{
    db,
    private_acme::{
        jws::{parse_acme_jws, verify_acme_jws_payload, AcmeJwsKey, ParsedAcmeJws},
        PrivateAcmeServiceConfig,
    },
    state::AppState,
};
use axum::{body::Body, extract::Request, http::StatusCode, response::Response};

pub(super) struct VerifiedAccountJws {
    pub(super) account_id: String,
    pub(super) parsed: ParsedAcmeJws,
    pub(super) payload: Vec<u8>,
}

pub(super) async fn validate_account_jws_request(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    request: Request<Body>,
    path: &str,
    endpoint_url: &str,
) -> Result<VerifiedAccountJws, Box<Response>> {
    if !request_target_is_secure(&request, config, path) {
        drop(request);
        return Err(Box::new(
            problem(
                Some(state),
                config,
                StatusCode::UNAUTHORIZED,
                "urn:ietf:params:acme:error:unauthorized",
                "The request did not use the configured HTTPS endpoint.",
                false,
            )
            .await,
        ));
    }
    if !super::private_acme::trust_domain_is_active(state, config).await {
        return Err(Box::new(account_missing(state, config).await));
    }
    let body = read_jws_body(request).await?;
    let parsed = match parse_acme_jws(&body) {
        Ok(parsed) => parsed,
        Err(error) => return Err(Box::new(jws_problem(state, config, error).await)),
    };
    validate_parsed_account_jws_request(state, config, parsed, endpoint_url).await
}

pub(super) async fn validate_parsed_account_jws_request(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    parsed: ParsedAcmeJws,
    endpoint_url: &str,
) -> Result<VerifiedAccountJws, Box<Response>> {
    if parsed.url != endpoint_url {
        return Err(Box::new(
            problem(
                Some(state),
                config,
                StatusCode::UNAUTHORIZED,
                "urn:ietf:params:acme:error:unauthorized",
                "The protected URL did not match the configured ACME endpoint.",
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
                "This ACME request must use an account kid and must not use a JWK.",
                true,
            )
            .await,
        ));
    };
    let Some(account_id) = config.account_id_from_url(kid) else {
        return Err(Box::new(account_missing(state, config).await));
    };
    let Some(pool) = state.db.as_deref() else {
        return Err(Box::new(database_problem(state, config).await));
    };
    let account =
        match db::get_private_acme_account(pool, config.trust_domain_id(), account_id).await {
            Ok(Some(account)) if account.status == "valid" => account,
            Ok(_) => return Err(Box::new(account_missing(state, config).await)),
            Err(_) => return Err(Box::new(database_problem(state, config).await)),
        };
    let public_jwk: jsonwebtoken::jwk::Jwk =
        match serde_json::from_value(account.public_jwk.clone()) {
            Ok(public_jwk) => public_jwk,
            Err(_) => return Err(Box::new(database_problem(state, config).await)),
        };
    let payload = match verify_acme_jws_payload(&parsed, &public_jwk) {
        Ok(payload) => payload,
        Err(error) => return Err(Box::new(jws_problem(state, config, error).await)),
    };
    Ok(VerifiedAccountJws {
        account_id: account.id.clone(),
        parsed,
        payload,
    })
}
