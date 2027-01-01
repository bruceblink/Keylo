//! Capture actual HTTP middleware events from the production database Router.
//! All credentials in this regression are synthetic and never printed.

use axum::{
    body::{Body, Bytes},
    http::{HeaderMap, Request, StatusCode},
    Router,
};
use base64::Engine as _;
use http_body_util::BodyExt;
use keylo::{config::Config, db, startup};
use serde_json::{json, Value};
use sha2::Digest as _;
use std::{
    io::{self, Write},
    sync::{Arc, Mutex},
};
use tower::ServiceExt;
use tracing::instrument::WithSubscriber;

const CONSOLE_ORIGIN: &str = "http://localhost:5173";

#[derive(Clone, Default)]
struct LogCapture(Arc<Mutex<Vec<u8>>>);

impl Write for LogCapture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl LogCapture {
    fn take(&self) -> String {
        String::from_utf8(std::mem::take(&mut *self.0.lock().unwrap())).unwrap()
    }
}

struct LoggedResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
    log: String,
}

impl LoggedResponse {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("Expected JSON response")
    }

    fn hides(&self, secret: &str) {
        assert!(!secret.is_empty(), "Fixture secret must not be empty");
        // Do not include the captured log or the actual secret in panic output.
        assert!(
            !self.log.contains(secret),
            "Sensitive fixture reached the HTTP log"
        );
    }
}

struct LoggedRouter {
    router: Router,
    capture: LogCapture,
    dispatch: tracing::Dispatch,
}

impl LoggedRouter {
    fn new(router: Router) -> Self {
        let capture = LogCapture::default();
        let writer = capture.clone();
        let dispatch = tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .without_time()
                .with_ansi(false)
                .with_max_level(tracing::Level::INFO)
                .with_writer(move || writer.clone())
                .finish(),
        );
        Self {
            router,
            capture,
            dispatch,
        }
    }

    async fn request(&self, request: Request<Body>) -> LoggedResponse {
        let uri = request.uri().path().to_string();
        let response = self
            .router
            .clone()
            .oneshot(request)
            .with_subscriber(self.dispatch.clone())
            .await
            .unwrap();
        let (parts, body) = response.into_parts();
        let body = body.collect().await.unwrap().to_bytes();
        let log = self.capture.take();
        assert!(
            log.contains("HTTP request completed"),
            "Missing HTTP middleware event"
        );
        assert!(log.contains(&uri), "Missing request URI in captured log");
        LoggedResponse {
            status: parts.status,
            headers: parts.headers,
            body,
            log,
        }
    }

    async fn post_json(&self, uri: &str, token: Option<&str>, value: Value) -> LoggedResponse {
        let mut request = Request::post(uri).header("content-type", "application/json");
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        self.request(request.body(Body::from(value.to_string())).unwrap())
            .await
    }

    async fn browser_post(
        &self,
        uri: &str,
        cookie: &str,
        csrf: &str,
        value: Value,
    ) -> LoggedResponse {
        self.request(
            Request::post(uri)
                .header("content-type", "application/json")
                .header("origin", CONSOLE_ORIGIN)
                .header("cookie", cookie)
                .header("x-csrf-token", csrf)
                .body(Body::from(value.to_string()))
                .unwrap(),
        )
        .await
    }
}

fn browser_credentials(reply: &LoggedResponse) -> (String, String) {
    let cookie = reply.headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let csrf = reply.json()["csrf_token"].as_str().unwrap().to_owned();
    (cookie, csrf)
}

/// Sign in through the Console using an unused TOTP step after enrollment.
async fn verified_browser(
    app: &LoggedRouter,
    pool: &sqlx::PgPool,
    user_id: &str,
    username: &str,
    password: &str,
    seed: &str,
    totp: &totp_rs::TOTP,
) -> (String, String) {
    let bootstrap = app
        .request(
            Request::get("/api/v1/bootstrap")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(bootstrap.status, StatusCode::OK);
    let (cookie, csrf) = browser_credentials(&bootstrap);
    let login = app
        .browser_post(
            "/api/v1/session",
            &cookie,
            &csrf,
            json!({ "username": username, "password": password }),
        )
        .await;
    assert_eq!(login.status, StatusCode::ACCEPTED);
    login.hides(password);
    let verification = login.json()["verification_id"].as_str().unwrap().to_owned();
    let last: i64 = sqlx::query_scalar(
        "SELECT last_verified_step FROM mfa_totp_credentials WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .unwrap();
    let now = chrono::Utc::now().timestamp() as u64;
    let current = now / 30;
    let code = (current.max(last as u64 + 1)..=current + 1)
        .map(|step| (step, totp.generate(step * 30)))
        .find(|(step, code)| {
            keylo::models::verify_totp_code(seed, code, now).unwrap() == Some(*step as i64)
        })
        .expect("an unused TOTP step must be valid")
        .1;
    let verified = app
        .browser_post(
            "/api/v1/session/verification",
            &cookie,
            &csrf,
            json!({ "verification_id": verification, "code": code }),
        )
        .await;
    assert_eq!(verified.status, StatusCode::OK);
    verified.hides(&verification);
    browser_credentials(&verified)
}

/// Exercise MFA enrollment and its sensitive log fields through the real router.
async fn enroll_and_verify(
    app: &LoggedRouter,
    username: &str,
    password: &str,
) -> (String, totp_rs::TOTP) {
    let login = app
        .post_json(
            "/v1/auth/token",
            None,
            json!({
                "client_id": username, "client_secret": password,
            }),
        )
        .await;
    assert_eq!(login.status, StatusCode::OK);
    let token = login.json()["access_token"].as_str().unwrap().to_string();
    login.hides(password);
    login.hides(&token);

    let enrollment = app
        .post_json("/v1/user/mfa/totp/enroll", Some(&token), json!({}))
        .await;
    assert_eq!(enrollment.status, StatusCode::OK);
    let data = enrollment.json();
    let seed = data["data"]["manual_entry_key"].as_str().unwrap();
    let provisioning_uri = data["data"]["provisioning_uri"].as_str().unwrap();
    assert!(provisioning_uri.starts_with("otpauth://totp/"));
    enrollment.hides(seed);
    enrollment.hides(provisioning_uri);
    enrollment.hides(&token);
    assert!(enrollment.log.contains(r#""manual_entry_key":"***""#));
    assert!(enrollment.log.contains(r#""provisioning_uri":"***""#));

    let malformed = app
        .request(
            Request::post("/v1/user/mfa/totp/verify")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(r#"{"code":"malformed-private-fixture""#))
                .unwrap(),
        )
        .await;
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST);
    malformed.hides("malformed-private-fixture");
    assert!(malformed.log.contains("[invalid json body omitted]"));

    let totp = totp_rs::TOTP::new(
        totp_rs::Algorithm::SHA1,
        6,
        0,
        30,
        totp_rs::Secret::Encoded(seed.to_string())
            .to_bytes()
            .unwrap(),
        Some("Keylo".to_string()),
        "verification".to_string(),
    )
    .unwrap();
    let seconds = chrono::Utc::now().timestamp().rem_euclid(30) as u64;
    if seconds >= 25 {
        tokio::time::sleep(std::time::Duration::from_secs(31 - seconds)).await;
    }
    let now = chrono::Utc::now().timestamp() as u64;
    let code = totp.generate((now / 30 - 1) * 30);
    let confirmed = app
        .post_json(
            "/v1/user/mfa/totp/verify",
            Some(&token),
            json!({"code": code}),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::OK);
    assert!(confirmed.log.contains(r#""code":"***""#));
    assert!(!confirmed.log.contains(&format!(r#""code":"{code}""#)));
    let data = confirmed.json();
    assert_eq!(data["data"]["enabled"], true);
    let recovery_codes = data["data"]["recovery_codes"].as_array().unwrap();
    assert_eq!(recovery_codes.len(), keylo::models::RECOVERY_CODE_COUNT);
    for recovery in recovery_codes {
        confirmed.hides(recovery.as_str().unwrap());
    }
    assert!(confirmed.log.contains(r#""recovery_codes":"***""#));

    let old = app
        .post_json(
            "/v1/user/mfa/verify",
            Some(&token),
            json!({"totp_code": code}),
        )
        .await;
    assert_eq!(old.status, StatusCode::UNAUTHORIZED);
    let login = app
        .post_json(
            "/v1/auth/token",
            None,
            json!({"client_id": username, "client_secret": password,
                "totp_code": totp.generate(now)}),
        )
        .await;
    assert_eq!(login.status, StatusCode::OK);
    let token = login.json()["access_token"].as_str().unwrap().to_owned();
    login.hides(&token);
    let recovery = recovery_codes[0].as_str().unwrap();
    let recent = app
        .post_json(
            "/v1/user/mfa/verify",
            Some(&token),
            json!({"recovery_code": recovery}),
        )
        .await;
    assert_eq!(recent.status, StatusCode::BAD_REQUEST);
    recent.hides(recovery);
    assert!(recent.log.contains(r#""recovery_code":"***""#));

    (seed.to_owned(), totp)
}

/// Verify ordinary resource codes remain visible in the HTTP log.
async fn check_admin_resource(app: &LoggedRouter, suffix: &str) {
    let admin = app
        .post_json(
            "/v1/admin/token",
            None,
            json!({
                "client_id": super::INTEGRATION_ADMIN_CLIENT_ID,
                "client_secret": super::INTEGRATION_ADMIN_CLIENT_SECRET,
            }),
        )
        .await;
    assert_eq!(admin.status, StatusCode::OK);
    let admin_token = admin.json()["access_token"].as_str().unwrap().to_string();
    let resource_code = format!("resource-visible-{suffix}");
    let resource = app
        .post_json(
            "/v1/admin/resources",
            Some(&admin_token),
            json!({
                "app": format!("log-redaction-{suffix}"),
                "resource_type": "menu", "code": resource_code, "name": "Non-sensitive code",
            }),
        )
        .await;
    assert_eq!(resource.status, StatusCode::OK);
    assert!(
        resource.log.contains(&resource_code),
        "Ordinary resource code must remain visible"
    );
}

/// Verify consent and token exchange redact credentials while preserving state.
async fn check_oidc(
    app: &LoggedRouter,
    pool: &sqlx::PgPool,
    user: &keylo::models::User,
    password: &str,
    seed: &str,
    totp: &totp_rs::TOTP,
    suffix: &str,
) {
    let client_id = format!("log-redaction-rp-{suffix}");
    let redirect_uri = "https://client.example.test/callback";
    db::create_oidc_client(
        pool,
        &keylo::models::CreateOidcClientRequest {
            client_id: client_id.clone(),
            client_secret: None,
            name: "Log redaction fixture".to_string(),
            description: None,
            client_type: "public".to_string(),
            redirect_uris: vec![redirect_uri.to_string()],
            grant_types: None,
            scopes: None,
        },
    )
    .await
    .unwrap();
    let (cookie, csrf) =
        verified_browser(app, pool, &user.id, &user.username, password, seed, totp).await;
    let verifier = "log-redaction-verifier-012345678901234567890123456789";
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest(verifier.as_bytes()));
    let fields = format!(
        "response_type=code&client_id={}&redirect_uri={}&scope=openid&state=visible-state&nonce=fixture-nonce&code_challenge={}&code_challenge_method=S256&decision=approve",
        urlencoding::encode(&client_id), urlencoding::encode(redirect_uri),
        urlencoding::encode(&challenge),
    );
    let fields = format!("{fields}&console_csrf_token={}", urlencoding::encode(&csrf));
    let consent = app
        .request(
            Request::post("/v1/oidc/consent")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("cookie", &cookie)
                .header("origin", CONSOLE_ORIGIN)
                .body(Body::from(fields))
                .unwrap(),
        )
        .await;
    assert_eq!(consent.status, StatusCode::SEE_OTHER);
    let location = url::Url::parse(consent.headers["location"].to_str().unwrap()).unwrap();
    let pairs: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
    let authorization_code = &pairs["code"];
    assert_eq!(pairs["state"], "visible-state");
    consent.hides(authorization_code);
    consent.hides(cookie.split_once('=').unwrap().1);
    consent.hides(&csrf);
    assert!(consent.log.contains("console_csrf_token=***"));
    assert!(consent.log.contains("code=***"));
    assert!(consent.log.contains("state=visible-state"));

    // Form extractors accept percent-encoded parameter names. The same names
    // must be recognized by the log sanitizer without changing the request.
    let exchanged = app.request(Request::post("/v1/oidc/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=authorization_code&%63ode={}&redirect_uri={}&client_id={}&code%5Fverifier={}",
            urlencoding::encode(authorization_code), urlencoding::encode(redirect_uri),
            urlencoding::encode(&client_id), urlencoding::encode(verifier),
        ))).unwrap()).await;
    assert_eq!(exchanged.status, StatusCode::OK);
    let data = exchanged.json();
    exchanged.hides(data["access_token"].as_str().unwrap());
    exchanged.hides(data["id_token"].as_str().unwrap());
    exchanged.hides(authorization_code);
    exchanged.hides(verifier);
    assert!(exchanged.log.contains("%63ode=***"));
    assert!(exchanged.log.contains("code%5Fverifier=***"));
}

#[tokio::test]
async fn test_real_authentication_router_redacts_mfa_and_oidc_credentials() {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("Log redaction regression requires real PostgreSQL");
    let config = Config {
        jwt_private_key_pem: super::TEST_JWT_PRIVATE_KEY_PEM.to_string(),
        jwt_public_key_pem: super::TEST_JWT_PUBLIC_KEY_PEM.to_string(),
        jwt_keys_generated: false,
        environment: "test".to_string(),
        mfa_secret_key: Some(super::native_totp::key()),
        cors_allowed_origins: vec![CONSOLE_ORIGIN.to_string()],
        enable_setup_wizard: false,
        enable_super_admin_bootstrap: false,
        http_log_body_max_bytes: 8192,
        ..Default::default()
    };
    let app = LoggedRouter::new(
        startup::init_app_router_with_db_and_admin(
            config,
            &database_url,
            super::INTEGRATION_ADMIN_CLIENT_ID,
            super::INTEGRATION_ADMIN_CLIENT_SECRET,
        )
        .await
        .expect("Initialize real database-backed Router"),
    );
    let pool = db::init_db_pool(&database_url).await.unwrap();
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let username = format!("log-redaction-{suffix}");
    let password = "SyntheticLogFixture#123";
    let user = db::create_user(
        &pool,
        &username,
        &format!("{username}@example.test"),
        Some(password),
    )
    .await
    .unwrap();

    let (seed, totp) = enroll_and_verify(&app, &username, password).await;
    check_admin_resource(&app, &suffix).await;
    check_oidc(&app, &pool, &user, password, &seed, &totp, &suffix).await;

    let metrics = app
        .request(Request::get("/metrics").body(Body::empty()).unwrap())
        .await;
    assert_eq!(metrics.status, StatusCode::OK);
    let body = std::str::from_utf8(&metrics.body).unwrap();
    assert!(body
        .lines()
        .any(|line| line == "keylo_http_requests_total 15"));
    assert!(body
        .lines()
        .any(|line| line == "keylo_http_request_duration_milliseconds_count 14"));
    assert!(body
        .lines()
        .any(|line| line == "keylo_http_requests_in_flight 1"));
}
