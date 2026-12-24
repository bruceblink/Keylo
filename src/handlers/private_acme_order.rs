use super::{
    private_acme::consume_nonce,
    private_acme_order_auth::validate_account_jws_request,
    private_acme_order_responses::{
        authorization_value, challenge_value, challenge_value_with_status, order_value,
        success_response,
    },
    private_acme_support::{
        account_missing, bad_nonce, database_problem, problem, set_acme_headers,
    },
};
use crate::{
    db,
    models::{
        CreatePrivateAcmeProtocolOrderParams, PrivateAcmeDnsChallenge,
        PrivateAcmeDnsChallengeClaimResult, PrivateAcmeDnsChallengeOutcome,
        PrivateAcmeOrderSnapshot,
    },
    private_acme::{
        dns01::{Dns01LookupError, Dns01Verifier},
        PrivateAcmeServiceConfig, PRIVATE_ACME_AUTHORIZATION_PATH, PRIVATE_ACME_CHALLENGE_PATH,
        PRIVATE_ACME_DIRECTORY_PATH, PRIVATE_ACME_NEW_ORDER_PATH, PRIVATE_ACME_ORDER_PATH,
    },
    state::AppState,
};
use axum::{
    extract::{Extension, Path, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

const PROBLEM_MALFORMED: &str = "urn:ietf:params:acme:error:malformed";
const PROBLEM_ORDER_NOT_FOUND: &str = "urn:ietf:params:acme:error:orderNotFound";
const PROBLEM_AUTHORIZATION_NOT_FOUND: &str = "urn:ietf:params:acme:error:authorizationNotFound";
const PROBLEM_CHALLENGE_NOT_FOUND: &str = "urn:ietf:params:acme:error:challengeNotFound";
const PROBLEM_REJECTED_IDENTIFIER: &str = "urn:ietf:params:acme:error:rejectedIdentifier";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewOrderPayload {
    identifiers: Vec<NewOrderIdentifier>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewOrderIdentifier {
    r#type: String,
    value: String,
}

/// Staged directory used only by an explicitly assembled test router.
pub async fn staged_directory(
    State(state): State<AppState>,
    Extension(config): Extension<PrivateAcmeServiceConfig>,
    request: Request,
) -> Response {
    if !super::private_acme_auth::request_target_is_secure(
        &request,
        &config,
        PRIVATE_ACME_DIRECTORY_PATH,
    ) || !super::private_acme::trust_domain_is_active(&state, &config).await
    {
        return account_missing(&state, &config).await;
    }
    let mut response = Json(json!({
        "newNonce": config.new_nonce_url(),
        "newAccount": config.new_account_url(),
        "newOrder": config.new_order_url(),
        "meta": {
            "externalAccountRequired": false,
            "keyloPhase": "staged-order-dns-validation"
        }
    }))
    .into_response();
    set_acme_headers(&mut response, &config, None);
    response
}

/// Accept an exact approved DNS-name set and create only pending protocol state.
pub async fn new_order(
    State(state): State<AppState>,
    Extension(config): Extension<PrivateAcmeServiceConfig>,
    request: Request,
) -> Response {
    let verified = match validate_account_jws_request(
        &state,
        &config,
        request,
        PRIVATE_ACME_NEW_ORDER_PATH,
        &config.new_order_url(),
    )
    .await
    {
        Ok(verified) => verified,
        Err(response) => return *response,
    };
    if !consume_nonce(&state, &config, &verified.parsed.nonce).await {
        return bad_nonce(&state, &config).await;
    }
    let payload: NewOrderPayload = match serde_json::from_slice(&verified.payload) {
        Ok(payload) => payload,
        Err(_) => {
            return problem(
                Some(&state),
                &config,
                StatusCode::BAD_REQUEST,
                PROBLEM_MALFORMED,
                "The newOrder payload must contain DNS identifiers only.",
                true,
            )
            .await;
        }
    };
    let names = match requested_dns_names(payload) {
        Ok(names) => names,
        Err(detail) => {
            return problem(
                Some(&state),
                &config,
                StatusCode::BAD_REQUEST,
                PROBLEM_MALFORMED,
                detail,
                true,
            )
            .await;
        }
    };
    let Some(pool) = state.db.as_deref() else {
        return database_problem(&state, &config).await;
    };
    let snapshot = match db::create_private_acme_protocol_order(
        pool,
        CreatePrivateAcmeProtocolOrderParams {
            trust_domain_id: config.trust_domain_id(),
            account_id: &verified.account_id,
            dns_names: &names,
        },
    )
    .await
    {
        Ok(snapshot) => snapshot,
        Err(error) => return new_order_problem(&state, &config, &error).await,
    };
    if ensure_order_challenges(pool, &config, &verified.account_id, &snapshot)
        .await
        .is_err()
    {
        return database_problem(&state, &config).await;
    }
    let order_url = config.order_url(&snapshot.order.id);
    success_response(
        &state,
        &config,
        StatusCode::CREATED,
        order_value(&config, &snapshot),
        Some(&order_url),
    )
    .await
}

/// Return one order only through the account in its signed kid.
pub async fn get_order(
    State(state): State<AppState>,
    Extension(config): Extension<PrivateAcmeServiceConfig>,
    Path(order_id): Path<String>,
    request: Request,
) -> Response {
    let path = format!("{PRIVATE_ACME_ORDER_PATH}{order_id}");
    let endpoint_url = config.order_url(&order_id);
    let verified =
        match validate_account_jws_request(&state, &config, request, &path, &endpoint_url).await {
            Ok(verified) => verified,
            Err(response) => return *response,
        };
    if !consume_nonce(&state, &config, &verified.parsed.nonce).await {
        return bad_nonce(&state, &config).await;
    }
    if !verified.payload.is_empty() {
        return malformed_payload(&state, &config).await;
    }
    let Some(pool) = state.db.as_deref() else {
        return database_problem(&state, &config).await;
    };
    match db::get_private_acme_order(
        pool,
        config.trust_domain_id(),
        &verified.account_id,
        &order_id,
    )
    .await
    {
        Ok(Some(snapshot)) => {
            success_response(
                &state,
                &config,
                StatusCode::OK,
                order_value(&config, &snapshot),
                None,
            )
            .await
        }
        Ok(None) => {
            problem(
                Some(&state),
                &config,
                StatusCode::NOT_FOUND,
                PROBLEM_ORDER_NOT_FOUND,
                "The order does not exist in this account and trust domain.",
                true,
            )
            .await
        }
        Err(_) => database_problem(&state, &config).await,
    }
}

/// Return one exact DNS authorization and its persisted DNS-01 challenge.
pub async fn get_authorization(
    State(state): State<AppState>,
    Extension(config): Extension<PrivateAcmeServiceConfig>,
    Path((order_id, dns_name)): Path<(String, String)>,
    request: Request,
) -> Response {
    let path = format!("{PRIVATE_ACME_AUTHORIZATION_PATH}{order_id}/{dns_name}");
    let endpoint_url = config.authorization_url(&order_id, &dns_name);
    let verified =
        match validate_account_jws_request(&state, &config, request, &path, &endpoint_url).await {
            Ok(verified) => verified,
            Err(response) => return *response,
        };
    if !consume_nonce(&state, &config, &verified.parsed.nonce).await {
        return bad_nonce(&state, &config).await;
    }
    if !verified.payload.is_empty() {
        return malformed_payload(&state, &config).await;
    }
    let Some(pool) = state.db.as_deref() else {
        return database_problem(&state, &config).await;
    };
    let snapshot = match db::get_private_acme_order(
        pool,
        config.trust_domain_id(),
        &verified.account_id,
        &order_id,
    )
    .await
    {
        Ok(Some(snapshot)) => snapshot,
        Ok(None) => {
            return problem(
                Some(&state),
                &config,
                StatusCode::NOT_FOUND,
                PROBLEM_AUTHORIZATION_NOT_FOUND,
                "The authorization does not exist in this account and trust domain.",
                true,
            )
            .await;
        }
        Err(_) => return database_problem(&state, &config).await,
    };
    let Some(name) = snapshot.names.iter().find(|name| name.dns_name == dns_name) else {
        return problem(
            Some(&state),
            &config,
            StatusCode::NOT_FOUND,
            PROBLEM_AUTHORIZATION_NOT_FOUND,
            "The authorization does not exist in this order.",
            true,
        )
        .await;
    };
    let challenge = match db::get_private_acme_dns_challenge_for_order_name(
        pool,
        config.trust_domain_id(),
        &verified.account_id,
        &order_id,
        &dns_name,
    )
    .await
    {
        Ok(Some(challenge)) => challenge,
        Ok(None) => return database_problem(&state, &config).await,
        Err(_) => return database_problem(&state, &config).await,
    };
    success_response(
        &state,
        &config,
        StatusCode::OK,
        authorization_value(&config, &snapshot, name, &challenge),
        None,
    )
    .await
}

/// Read a challenge with POST-as-GET or activate DNS-01 with the JSON object `{}`.
pub async fn challenge(
    State(state): State<AppState>,
    Extension(config): Extension<PrivateAcmeServiceConfig>,
    Extension(verifier): Extension<Dns01Verifier>,
    Path(challenge_id): Path<String>,
    request: Request,
) -> Response {
    let path = format!("{PRIVATE_ACME_CHALLENGE_PATH}{challenge_id}");
    let endpoint_url = config.challenge_url(&challenge_id);
    let verified =
        match validate_account_jws_request(&state, &config, request, &path, &endpoint_url).await {
            Ok(verified) => verified,
            Err(response) => return *response,
        };
    if !consume_nonce(&state, &config, &verified.parsed.nonce).await {
        return bad_nonce(&state, &config).await;
    }
    if verified.payload.is_empty() {
        return read_challenge(&state, &config, &verified.account_id, &challenge_id).await;
    }
    if serde_json::from_slice::<Value>(&verified.payload).ok() != Some(json!({})) {
        return malformed_payload(&state, &config).await;
    }
    activate_challenge(
        &state,
        &config,
        &verifier,
        &verified.account_id,
        &challenge_id,
    )
    .await
}

async fn read_challenge(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    account_id: &str,
    challenge_id: &str,
) -> Response {
    let Some(pool) = state.db.as_deref() else {
        return database_problem(state, config).await;
    };
    match db::get_private_acme_dns_challenge(
        pool,
        config.trust_domain_id(),
        account_id,
        challenge_id,
    )
    .await
    {
        Ok(Some(challenge)) => {
            success_response(
                state,
                config,
                StatusCode::OK,
                challenge_value(config, &challenge),
                None,
            )
            .await
        }
        Ok(None) => challenge_missing(state, config).await,
        Err(_) => database_problem(state, config).await,
    }
}

async fn activate_challenge(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    verifier: &Dns01Verifier,
    account_id: &str,
    challenge_id: &str,
) -> Response {
    let Some(pool) = state.db.as_deref() else {
        return database_problem(state, config).await;
    };
    let claimed = match db::claim_private_acme_dns_challenge(
        pool,
        config.trust_domain_id(),
        account_id,
        challenge_id,
    )
    .await
    {
        Ok(result) => result,
        Err(_) => return challenge_missing(state, config).await,
    };
    match claimed {
        PrivateAcmeDnsChallengeClaimResult::Complete(challenge) => {
            complete_challenge_response(state, config, &challenge).await
        }
        PrivateAcmeDnsChallengeClaimResult::InProgress(challenge) => {
            success_response(
                state,
                config,
                StatusCode::ACCEPTED,
                challenge_value_with_status(config, &challenge, "processing"),
                None,
            )
            .await
        }
        PrivateAcmeDnsChallengeClaimResult::Claimed(claim) => {
            verify_and_finish_challenge(state, config, verifier, &claim).await
        }
    }
}

async fn verify_and_finish_challenge(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    verifier: &Dns01Verifier,
    claim: &crate::models::PrivateAcmeDnsChallengeClaim,
) -> Response {
    let outcome = match verifier
        .verify(
            &claim.challenge.dns_name,
            &claim.challenge.token,
            &claim.key_thumbprint,
        )
        .await
    {
        Ok(true) => PrivateAcmeDnsChallengeOutcome::Valid,
        Ok(false) => PrivateAcmeDnsChallengeOutcome::Invalid,
        Err(Dns01LookupError::ResolverUnavailable) => {
            PrivateAcmeDnsChallengeOutcome::ResolverUnavailable
        }
        Err(_) => return database_problem(state, config).await,
    };
    let Some(pool) = state.db.as_deref() else {
        return database_problem(state, config).await;
    };
    match db::finish_private_acme_dns_challenge(pool, claim, outcome).await {
        Ok(finished) if outcome == PrivateAcmeDnsChallengeOutcome::ResolverUnavailable => {
            let _ = finished;
            problem(
                Some(state),
                config,
                StatusCode::SERVICE_UNAVAILABLE,
                "urn:ietf:params:acme:error:serverInternal",
                "The configured DNS resolver did not return a usable answer.",
                true,
            )
            .await
        }
        Ok(finished) => complete_challenge_response(state, config, &finished.challenge).await,
        Err(_) => database_problem(state, config).await,
    }
}

async fn complete_challenge_response(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    challenge: &PrivateAcmeDnsChallenge,
) -> Response {
    success_response(
        state,
        config,
        StatusCode::OK,
        challenge_value(config, challenge),
        None,
    )
    .await
}

async fn new_order_problem(
    state: &AppState,
    config: &PrivateAcmeServiceConfig,
    error: &anyhow::Error,
) -> Response {
    let message = format!("{error:#}");
    if message.contains("private_acme_dns_grant_not_found") {
        return problem(
            Some(state),
            config,
            StatusCode::BAD_REQUEST,
            PROBLEM_REJECTED_IDENTIFIER,
            "One or more DNS identifiers do not have an active approval for this account.",
            true,
        )
        .await;
    }
    if message.contains("private_acme_order_duplicate_dns_name")
        || message.contains("private_acme_order_name_count_invalid")
        || message.contains("private_acme_dns_name_invalid")
    {
        return problem(
            Some(state),
            config,
            StatusCode::BAD_REQUEST,
            PROBLEM_MALFORMED,
            "The newOrder identifier list is invalid.",
            true,
        )
        .await;
    }
    if message.contains("private_acme_account_not_active")
        || message.contains("private_acme_trust_domain_not_active")
    {
        return account_missing(state, config).await;
    }
    database_problem(state, config).await
}

fn requested_dns_names(payload: NewOrderPayload) -> Result<Vec<String>, &'static str> {
    if payload.identifiers.is_empty() || payload.identifiers.len() > 100 {
        return Err("The newOrder payload must contain between one and one hundred identifiers.");
    }
    payload
        .identifiers
        .into_iter()
        .map(|identifier| {
            if identifier.r#type != "dns" {
                return Err("Only exact DNS identifiers are supported by this staged endpoint.");
            }
            Ok(identifier.value)
        })
        .collect()
}

async fn ensure_order_challenges(
    pool: &sqlx::PgPool,
    config: &PrivateAcmeServiceConfig,
    account_id: &str,
    snapshot: &PrivateAcmeOrderSnapshot,
) -> anyhow::Result<()> {
    for name in &snapshot.names {
        db::create_private_acme_dns_challenge(
            pool,
            config.trust_domain_id(),
            account_id,
            &snapshot.order.id,
            &name.dns_name,
        )
        .await?;
    }
    Ok(())
}

async fn malformed_payload(state: &AppState, config: &PrivateAcmeServiceConfig) -> Response {
    problem(
        Some(state),
        config,
        StatusCode::BAD_REQUEST,
        PROBLEM_MALFORMED,
        "POST-as-GET requires an empty JWS payload.",
        true,
    )
    .await
}

async fn challenge_missing(state: &AppState, config: &PrivateAcmeServiceConfig) -> Response {
    problem(
        Some(state),
        config,
        StatusCode::NOT_FOUND,
        PROBLEM_CHALLENGE_NOT_FOUND,
        "The challenge does not exist in this account and trust domain.",
        true,
    )
    .await
}
