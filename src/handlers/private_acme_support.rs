use crate::{
    db,
    models::PrivateAcmeAccount,
    private_acme::{jws::AcmeJwsError, PrivateAcmeServiceConfig},
    state::AppState,
};
use axum::{
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub(super) const PROBLEM_BAD_NONCE: &str = "urn:ietf:params:acme:error:badNonce";
pub(super) const PROBLEM_MALFORMED: &str = "urn:ietf:params:acme:error:malformed";
pub(super) const PROBLEM_BAD_ALGORITHM: &str = "urn:ietf:params:acme:error:badSignatureAlgorithm";
pub(super) const PROBLEM_BAD_PUBLIC_KEY: &str = "urn:ietf:params:acme:error:badPublicKey";
pub(super) const PROBLEM_BAD_SIGNATURE: &str = "urn:ietf:params:acme:error:unauthorized";
pub(super) const PROBLEM_ACCOUNT_MISSING: &str = "urn:ietf:params:acme:error:accountDoesNotExist";
pub(super) const PROBLEM_UNSUPPORTED_CONTACT: &str =
    "urn:ietf:params:acme:error:unsupportedContact";
pub(super) const PROBLEM_INVALID_CONTACT: &str = "urn:ietf:params:acme:error:invalidContact";
pub(super) const PROBLEM_SERVER_INTERNAL: &str = "urn:ietf:params:acme:error:serverInternal";

#[derive(Serialize)]
struct AcmeProblem {
    r#type: &'static str,
    detail: &'static str,
    status: u16,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct NewAccountPayload {
    pub(super) contact: Option<Value>,
    #[serde(default)]
    pub(super) terms_of_service_agreed: bool,
    #[serde(default)]
    pub(super) only_return_existing: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AccountUpdatePayload {
    #[serde(default)]
    pub(super) contact: Option<Vec<String>>,
    #[serde(default)]
    pub(super) status: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AccountResponse {
    status: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    contact: Vec<String>,
    terms_of_service_agreed: bool,
}

pub(super) async fn jws_problem(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    error: AcmeJwsError,
) -> Response {
    let (status, problem_type, detail) = match error {
        AcmeJwsError::Malformed => (
            StatusCode::BAD_REQUEST,
            PROBLEM_MALFORMED,
            "The signed request is not a supported Flattened JWS object.",
        ),
        AcmeJwsError::BadAlgorithm => (
            StatusCode::BAD_REQUEST,
            PROBLEM_BAD_ALGORITHM,
            "The private ACME service supports ES256 only.",
        ),
        AcmeJwsError::BadPublicKey => (
            StatusCode::BAD_REQUEST,
            PROBLEM_BAD_PUBLIC_KEY,
            "The JWS public key is not a valid P-256 signing key.",
        ),
        AcmeJwsError::BadSignature => (
            StatusCode::UNAUTHORIZED,
            PROBLEM_BAD_SIGNATURE,
            "The JWS signature did not verify.",
        ),
    };
    problem(Some(state), config, status, problem_type, detail, true).await
}

pub(super) async fn bad_nonce(state: &AppState, config: &PrivateAcmeServiceConfig) -> Response {
    problem(
        Some(state),
        config,
        StatusCode::BAD_REQUEST,
        PROBLEM_BAD_NONCE,
        "The replay nonce is missing, expired, or already used.",
        true,
    )
    .await
}

pub(super) async fn account_missing(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
) -> Response {
    problem(
        Some(state),
        config,
        StatusCode::UNAUTHORIZED,
        PROBLEM_ACCOUNT_MISSING,
        "The account does not exist or is not active in this trust domain.",
        true,
    )
    .await
}

pub(super) async fn database_problem(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
) -> Response {
    tracing::warn!("Private ACME state operation failed.");
    problem(
        Some(state),
        config,
        StatusCode::SERVICE_UNAVAILABLE,
        PROBLEM_SERVER_INTERNAL,
        "The private ACME state store could not complete the request.",
        false,
    )
    .await
}

pub(super) async fn account_response(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    account: &PrivateAcmeAccount,
    status: StatusCode,
    location: Option<&str>,
) -> Response {
    let contact: Vec<String> = match serde_json::from_value(account.contacts.clone()) {
        Ok(contact) => contact,
        Err(_) => return database_problem(state, config).await,
    };
    let Some(pool) = state.db.as_deref() else {
        return simple_problem(
            StatusCode::SERVICE_UNAVAILABLE,
            PROBLEM_SERVER_INTERNAL,
            "The private ACME state store is unavailable.",
        );
    };
    let nonce = match db::issue_private_acme_nonce(pool, config.trust_domain_id(), 300).await {
        Ok(nonce) => nonce,
        Err(_) => return database_problem(state, config).await,
    };
    let value = AccountResponse {
        status: account.status.clone(),
        contact,
        terms_of_service_agreed: account.terms_of_service_agreed,
    };
    let mut response = (status, Json(value)).into_response();
    set_acme_headers(&mut response, config, Some(&nonce));
    if let Some(location) = location {
        if let Ok(location) = HeaderValue::from_str(location) {
            response.headers_mut().insert(header::LOCATION, location);
        }
    }
    response
}

pub(super) async fn problem(
    state: Option<&AppState>,
    config: &PrivateAcmeServiceConfig,
    status: StatusCode,
    problem_type: &'static str,
    detail: &'static str,
    include_nonce: bool,
) -> Response {
    let mut response = simple_problem(status, problem_type, detail);
    set_acme_headers(&mut response, config, None);
    if include_nonce {
        let Some(pool) = state.and_then(|state| state.db.as_deref()) else {
            return simple_problem(
                StatusCode::SERVICE_UNAVAILABLE,
                PROBLEM_SERVER_INTERNAL,
                "The private ACME state store is unavailable.",
            );
        };
        match db::issue_private_acme_nonce(pool, config.trust_domain_id(), 300).await {
            Ok(nonce) => set_replay_nonce(&mut response, &nonce),
            Err(_) => {
                return simple_problem(
                    StatusCode::SERVICE_UNAVAILABLE,
                    PROBLEM_SERVER_INTERNAL,
                    "The private ACME state store could not issue a replay nonce.",
                );
            }
        }
    }
    response
}

pub(super) fn simple_problem(
    status: StatusCode,
    problem_type: &'static str,
    detail: &'static str,
) -> Response {
    let value = AcmeProblem {
        r#type: problem_type,
        detail,
        status: status.as_u16(),
    };
    let mut response = (status, Json(value)).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json"),
    );
    response
}

pub(super) fn set_acme_headers(
    response: &mut Response,
    config: &PrivateAcmeServiceConfig,
    nonce: Option<&str>,
) {
    if let Ok(link) = HeaderValue::from_str(&format!("<{}>; rel=\"index\"", config.directory_url()))
    {
        response.headers_mut().insert(header::LINK, link);
    }
    if let Some(nonce) = nonce {
        set_replay_nonce(response, nonce);
    }
}

fn set_replay_nonce(response: &mut Response, nonce: &str) {
    if let Ok(nonce) = HeaderValue::from_str(nonce) {
        response.headers_mut().insert("replay-nonce", nonce);
    }
}

pub(super) fn validate_contacts(contacts: &[String]) -> Result<(), &'static str> {
    if contacts.len() > 10 {
        return Err(PROBLEM_INVALID_CONTACT);
    }
    for contact in contacts {
        let Some(address) = contact.strip_prefix("mailto:") else {
            return Err(PROBLEM_UNSUPPORTED_CONTACT);
        };
        if address.is_empty()
            || address.contains(['?', '#', ',', ' '])
            || address.matches('@').count() != 1
            || address.starts_with('@')
            || address.ends_with('@')
        {
            return Err(PROBLEM_INVALID_CONTACT);
        }
    }
    Ok(())
}
