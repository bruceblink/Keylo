use super::private_acme_support::{database_problem, set_acme_headers, simple_problem};
use crate::{
    db,
    models::{
        PrivateAcmeDnsChallenge, PrivateAcmeOrderName, PrivateAcmeOrderSnapshot,
        PRIVATE_ACME_DNS_CHALLENGE_STATUS_INVALID, PRIVATE_ACME_DNS_CHALLENGE_STATUS_PROCESSING,
        PRIVATE_ACME_DNS_CHALLENGE_STATUS_VALID, PRIVATE_ACME_ORDER_STATUS_PENDING,
        PRIVATE_ACME_ORDER_STATUS_READY,
    },
    private_acme::PrivateAcmeServiceConfig,
    state::AppState,
};
use axum::{
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{json, Value};

const PROBLEM_INCORRECT_RESPONSE: &str = "urn:ietf:params:acme:error:incorrectResponse";
const PROBLEM_EXPIRED: &str = "urn:ietf:params:acme:error:expired";

pub(super) fn order_value(
    config: &PrivateAcmeServiceConfig,
    snapshot: &PrivateAcmeOrderSnapshot,
) -> Value {
    let expired = snapshot.order.expires_at <= Utc::now().naive_utc();
    let status = if expired
        && matches!(
            snapshot.order.status.as_str(),
            PRIVATE_ACME_ORDER_STATUS_PENDING | PRIVATE_ACME_ORDER_STATUS_READY
        ) {
        "invalid"
    } else {
        &snapshot.order.status
    };
    let mut value = json!({
        "status": status,
        "expires": expiry_text(snapshot.order.expires_at),
        "identifiers": snapshot.names.iter().map(|name| json!({
            "type": "dns",
            "value": name.dns_name
        })).collect::<Vec<_>>(),
        "authorizations": snapshot.names.iter().map(|name| {
            config.authorization_url(&snapshot.order.id, &name.dns_name)
        }).collect::<Vec<_>>(),
        "finalize": format!("{}/finalize", config.order_url(&snapshot.order.id))
    });
    if status == "valid" {
        value["certificate"] = json!(config.certificate_url(&snapshot.order.id));
    }
    value
}

pub(super) fn authorization_value(
    config: &PrivateAcmeServiceConfig,
    snapshot: &PrivateAcmeOrderSnapshot,
    name: &PrivateAcmeOrderName,
    challenge: &PrivateAcmeDnsChallenge,
) -> Value {
    let expired = snapshot.order.expires_at <= Utc::now().naive_utc();
    let status = if expired {
        "expired"
    } else {
        name.authorization_status.as_str()
    };
    let challenge_status = if expired {
        "invalid"
    } else {
        challenge_status(challenge)
    };
    let mut value = json!({
        "identifier": {"type": "dns", "value": name.dns_name},
        "status": status,
        "wildcard": false,
        "expires": expiry_text(snapshot.order.expires_at),
        "challenges": [{
            "type": "dns-01",
            "url": config.challenge_url(&challenge.id),
            "token": challenge.token,
            "status": challenge_status
        }]
    });
    if expired {
        value["challenges"][0]["error"] = challenge_problem(PROBLEM_EXPIRED);
    } else if let Some(error) = challenge_error_type(challenge) {
        value["challenges"][0]["error"] = challenge_problem(error);
    }
    value
}

pub(super) fn challenge_value(
    config: &PrivateAcmeServiceConfig,
    challenge: &PrivateAcmeDnsChallenge,
) -> Value {
    challenge_value_with_status(config, challenge, challenge_status(challenge))
}

pub(super) fn challenge_value_with_status(
    config: &PrivateAcmeServiceConfig,
    challenge: &PrivateAcmeDnsChallenge,
    status: &str,
) -> Value {
    let mut value = json!({
        "type": "dns-01",
        "url": config.challenge_url(&challenge.id),
        "token": challenge.token,
        "status": status
    });
    if let Some(error) = challenge_error_type(challenge) {
        value["error"] = challenge_problem(error);
    }
    value
}

pub(super) async fn success_response(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    status: StatusCode,
    value: Value,
    location: Option<&str>,
) -> Response {
    let Some(pool) = state.db.as_deref() else {
        return database_problem(state, config).await;
    };
    let nonce = match db::issue_private_acme_nonce(pool, config.trust_domain_id(), 300).await {
        Ok(nonce) => nonce,
        Err(_) => return database_problem(state, config).await,
    };
    let mut response = (status, Json(value)).into_response();
    set_acme_headers(&mut response, config, Some(&nonce));
    if let Some(location) = location {
        match HeaderValue::from_str(location) {
            Ok(location) => {
                response.headers_mut().insert(header::LOCATION, location);
            }
            Err(_) => {
                return simple_problem(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "urn:ietf:params:acme:error:serverInternal",
                    "The server could not encode the resource URL.",
                )
            }
        }
    }
    response
}

fn challenge_status(challenge: &PrivateAcmeDnsChallenge) -> &'static str {
    match challenge.status.as_str() {
        PRIVATE_ACME_DNS_CHALLENGE_STATUS_VALID => "valid",
        PRIVATE_ACME_DNS_CHALLENGE_STATUS_INVALID => "invalid",
        PRIVATE_ACME_DNS_CHALLENGE_STATUS_PROCESSING => "processing",
        _ => "pending",
    }
}

fn challenge_error_type(challenge: &PrivateAcmeDnsChallenge) -> Option<&'static str> {
    match challenge.last_error_code.as_deref() {
        Some("txt_mismatch") => Some(PROBLEM_INCORRECT_RESPONSE),
        Some("expired") => Some(PROBLEM_EXPIRED),
        Some("attempts_exhausted") => Some(PROBLEM_INCORRECT_RESPONSE),
        _ => None,
    }
}

fn challenge_problem(problem_type: &str) -> Value {
    json!({
        "type": problem_type,
        "status": StatusCode::BAD_REQUEST.as_u16(),
        "detail": "The DNS-01 proof did not complete for this challenge."
    })
}

fn expiry_text(value: chrono::NaiveDateTime) -> String {
    DateTime::<Utc>::from_naive_utc_and_offset(value, Utc)
        .to_rfc3339_opts(SecondsFormat::Secs, true)
}
