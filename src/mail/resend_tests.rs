//! Local HTTP tests for the real Resend adapter. No external service is used.

use super::*;
use axum::{
    extract::State,
    http::{header::LOCATION, HeaderMap},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use tokio::task::JoinHandle;

const ID: &str = "49a3999c-0ce1-4ea6-ab68-afcd6dc2e794";

struct ServerState {
    status: StatusCode,
    body: String,
    delay: Duration,
    requests: Mutex<Vec<(HeaderMap, Value)>>,
    redirected: AtomicUsize,
}

async fn receive(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    state.requests.lock().unwrap().push((headers, body));
    tokio::time::sleep(state.delay).await;
    if state.status.is_redirection() {
        return (state.status, [(LOCATION, "/redirected")]).into_response();
    }
    (state.status, state.body.clone()).into_response()
}

async fn redirected(State(state): State<Arc<ServerState>>) -> StatusCode {
    state.redirected.fetch_add(1, Ordering::SeqCst);
    StatusCode::OK
}

async fn server(
    status: StatusCode,
    body: String,
    delay: Duration,
) -> (ResendMailProvider, Arc<ServerState>, JoinHandle<()>) {
    let state = Arc::new(ServerState {
        status,
        body,
        delay,
        requests: Mutex::new(Vec::new()),
        redirected: AtomicUsize::new(0),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/emails", post(receive))
        .route("/redirected", get(redirected))
        .with_state(Arc::clone(&state));
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let config = Config {
        environment: "test".into(),
        allow_insecure_internal_http: true,
        mail_provider: "resend".into(),
        resend_api_url: format!("http://{address}/emails"),
        resend_api_key: Some("re_synthetic_test_key".into()),
        resend_from: Some("Keylo <no-reply@example.test>".into()),
        ..Config::default()
    };
    let provider = ResendMailProvider::from_config(&config).unwrap();
    (provider, state, task)
}

fn message() -> MailMessage {
    MailMessage::new("person@example.test", "Verify email", "one-time-token")
}

#[tokio::test]
async fn sends_expected_payload_and_sensitive_authorization() {
    let (provider, state, task) = server(
        StatusCode::OK,
        json!({ "id": ID }).to_string(),
        Duration::ZERO,
    )
    .await;
    assert!(provider.authorization.is_sensitive());
    assert_eq!(provider.send(message()).await, Ok(()));
    let requests = state.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    let (headers, body) = &requests[0];
    assert_eq!(headers[AUTHORIZATION], "Bearer re_synthetic_test_key");
    assert_eq!(
        body,
        &json!({
            "from": "Keylo <no-reply@example.test>",
            "to": ["person@example.test"],
            "subject": "Verify email",
            "text": "one-time-token"
        })
    );
    task.abort();
}

#[tokio::test]
async fn sends_html_and_text_alternatives_together() {
    let (provider, state, task) = server(
        StatusCode::OK,
        json!({ "id": ID }).to_string(),
        Duration::ZERO,
    )
    .await;
    assert_eq!(
        provider
            .send(message().with_html("<p>one-time-token</p>"))
            .await,
        Ok(())
    );
    let requests = state.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].1["text"], "one-time-token");
    assert_eq!(requests[0].1["html"], "<p>one-time-token</p>");
    task.abort();
}

#[tokio::test]
async fn rejects_unexpected_responses_without_retry_or_redirect() {
    let cases = [
        (
            StatusCode::CREATED,
            json!({ "id": ID }).to_string(),
            MailDeliveryError::TemporarilyUnavailable,
        ),
        (
            StatusCode::OK,
            "private invalid response".into(),
            MailDeliveryError::TemporarilyUnavailable,
        ),
        (
            StatusCode::OK,
            json!({ "id": "invalid" }).to_string(),
            MailDeliveryError::TemporarilyUnavailable,
        ),
        (
            StatusCode::OK,
            "x".repeat(MAX_RESPONSE_BYTES + 1),
            MailDeliveryError::TemporarilyUnavailable,
        ),
        (
            StatusCode::TOO_MANY_REQUESTS,
            "private response".into(),
            MailDeliveryError::TemporarilyUnavailable,
        ),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "private response".into(),
            MailDeliveryError::TemporarilyUnavailable,
        ),
        (
            StatusCode::UNAUTHORIZED,
            "private response".into(),
            MailDeliveryError::Rejected,
        ),
        (
            StatusCode::FOUND,
            "private response".into(),
            MailDeliveryError::Rejected,
        ),
    ];
    for (status, body, expected) in cases {
        let (provider, state, task) = server(status, body, Duration::ZERO).await;
        assert_eq!(provider.send(message()).await, Err(expected));
        assert_eq!(state.requests.lock().unwrap().len(), 1);
        assert_eq!(state.redirected.load(Ordering::SeqCst), 0);
        task.abort();
    }
}

#[tokio::test]
async fn invalid_message_never_reaches_provider_and_timeout_is_not_retried() {
    let (mut provider, state, task) = server(
        StatusCode::OK,
        json!({ "id": ID }).to_string(),
        Duration::from_millis(200),
    )
    .await;
    assert_eq!(
        provider
            .send(MailMessage::new("invalid", "subject", "body"))
            .await,
        Err(MailDeliveryError::InvalidMessage)
    );
    assert!(state.requests.lock().unwrap().is_empty());
    provider.client = client_builder()
        .timeout(Duration::from_millis(50))
        .build()
        .unwrap();
    assert_eq!(
        provider.send(message()).await,
        Err(MailDeliveryError::Timeout)
    );
    assert_eq!(state.requests.lock().unwrap().len(), 1);
    task.abort();
}

#[test]
fn startup_rejects_invalid_credentials_sender_and_endpoint() {
    let mut config = Config {
        mail_provider: "resend".into(),
        resend_api_key: Some("synthetic key".into()),
        resend_from: Some("Keylo <no-reply@example.test>".into()),
        ..Config::default()
    };
    assert!(matches!(
        ResendMailProvider::from_config(&config),
        Err(MailProviderConfigError::InvalidResendKey)
    ));
    config.resend_api_key = Some("synthetic-key".into());
    config.resend_from = Some("invalid".into());
    assert!(matches!(
        ResendMailProvider::from_config(&config),
        Err(MailProviderConfigError::InvalidResendSender)
    ));
    config.resend_from = Some("no-reply@example.test".into());
    config.resend_api_url = "http://example.test/emails".into();
    assert!(matches!(
        ResendMailProvider::from_config(&config),
        Err(MailProviderConfigError::InvalidResendTransport)
    ));
}
