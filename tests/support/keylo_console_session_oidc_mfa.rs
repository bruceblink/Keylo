//! Verify OIDC uses the Console's current browser assurance and CSRF binding.

use super::{browser::Browser, expect, fixture::SessionFixture, http, verification};
use anyhow::{ensure, Context, Result};
use axum::{
    body::Body,
    http::{header, Request},
    Router,
};
use keylo::{db, models::CreateOidcClientRequest, routes, state::AppState};
use serde_json::json;
use std::sync::Arc;

const CALLBACK: &str = "https://portal.example.test/callback";

fn authorization() -> Vec<(&'static str, String)> {
    vec![
        ("response_type", "code".into()),
        ("client_id", "console-mfa-policy-test".into()),
        ("redirect_uri", CALLBACK.into()),
        ("scope", "openid profile".into()),
        ("state", "test-state".into()),
        ("nonce", "test-nonce".into()),
        ("code_challenge", "a".repeat(43)),
        ("code_challenge_method", "S256".into()),
    ]
}

fn form(fields: &[(&str, String)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in fields {
        serializer.append_pair(key, value);
    }
    serializer.finish()
}

async fn authorize(router: &Router, browser: Option<&Browser>) -> Result<http::Reply> {
    let mut request = Request::builder()
        .uri(format!("/v1/oidc/authorize?{}", form(&authorization())))
        .header(header::ACCEPT, "application/json")
        .header("x-keylo-oidc-console", "1");
    if let Some(browser) = browser {
        request = request.header(header::COOKIE, &browser.cookie);
    }
    http::send(router, request.body(Body::empty())?).await
}

async fn consent(
    router: &Router,
    browser: &Browser,
    csrf: &str,
    origin: Option<&str>,
    decision: &str,
) -> Result<http::Reply> {
    let mut fields = authorization();
    fields.push(("decision", decision.into()));
    fields.push(("console_csrf_token", csrf.into()));
    let mut request = Request::builder()
        .method("POST")
        .uri("/v1/oidc/consent")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, &browser.cookie);
    if let Some(origin) = origin {
        request = request.header(header::ORIGIN, origin);
    }
    http::send(router, request.body(Body::from(form(&fields)))?).await
}

fn location(reply: &http::Reply) -> Result<&str> {
    reply
        .headers
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .context("missing redirect")
}

async fn password_only_login(router: &Router, f: &SessionFixture) -> Result<http::Reply> {
    let mut fields = authorization();
    fields.push(("username", f.mfa.username.clone()));
    fields.push(("password", f.mfa.password.clone()));
    let request = Request::builder()
        .method("POST")
        .uri("/v1/oidc/login")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form(&fields)))?;
    http::send(router, request).await
}

pub(crate) async fn check(f: &SessionFixture) -> Result<()> {
    let client = CreateOidcClientRequest {
        client_id: "console-mfa-policy-test".into(),
        client_secret: None,
        name: "Console MFA policy test".into(),
        description: None,
        client_type: "public".into(),
        redirect_uris: vec![CALLBACK.into()],
        grant_types: None,
        scopes: None,
    };
    db::create_oidc_client(&f.admin, &client).await?;
    let state = AppState::new(f.config.clone(), Some(Arc::new(f.runtime.clone())))?;
    let router = keylo::keylo_console::routes()
        .merge(routes::oidc::public_routes())
        .with_state(state);

    let anonymous = authorize(&router, None).await?;
    expect(&anonymous, 200, None)?;
    ensure!(
        anonymous.body["step"] == "login",
        "anonymous user reached consent"
    );
    ensure!(
        anonymous.body.get("console_csrf_token").is_none(),
        "anonymous CSRF exposed"
    );

    let password_login = password_only_login(&router, f).await?;
    ensure!(
        password_login.status.as_u16() == 403,
        "password-only OIDC login was accepted"
    );
    ensure!(
        password_login.headers.get(header::SET_COOKIE).is_none(),
        "password-only OIDC issued a session"
    );

    let browser = verification::sign_in_mfa(f, &f.mfa).await?;
    let step = authorize(&router, Some(&browser)).await?;
    expect(&step, 200, None)?;
    ensure!(
        step.body["step"] == "consent",
        "verified user cannot consent"
    );
    ensure!(
        step.body["console_csrf_token"] == browser.csrf,
        "CSRF binding differs"
    );
    for (csrf, origin) in [
        ("invalid", Some(http::ORIGIN)),
        (&browser.csrf, None),
        (&browser.csrf, Some("https://other.example.test")),
    ] {
        let reply = consent(&router, &browser, csrf, origin, "approve").await?;
        ensure!(
            reply.status.as_u16() == 401,
            "invalid consent was not rejected"
        );
    }
    let denied = consent(&router, &browser, &browser.csrf, Some(http::ORIGIN), "deny").await?;
    ensure!(
        denied.status.as_u16() == 303
            && location(&denied)?.starts_with(&format!("{CALLBACK}?error=access_denied")),
        "denial redirect failed"
    );
    let approved = consent(
        &router,
        &browser,
        &browser.csrf,
        Some(http::ORIGIN),
        "approve",
    )
    .await?;
    ensure!(
        approved.status.as_u16() == 303
            && location(&approved)?.starts_with(&format!("{CALLBACK}?code=")),
        "approval redirect failed"
    );

    let selection = browser
        .write(
            &router,
            axum::http::Method::PUT,
            "/api/v1/session/organization",
            Some(&json!({"organization_id": f.organization_id})),
        )
        .await?;
    expect(&selection, 200, None)?;
    let rotated = Browser::from_reply(&selection)?;
    let step = authorize(&router, Some(&rotated)).await?;
    ensure!(
        step.body["step"] == "consent",
        "organization rotation lost MFA assurance"
    );
    let token = rotated.token(&f.config)?;
    let verified: bool = sqlx::query_scalar(
        "SELECT mfa_verified FROM console_browser_sessions WHERE token_hash = $1",
    )
    .bind(keylo::keylo_console::browser::token_digest(&token))
    .fetch_one(&f.admin)
    .await?;
    ensure!(verified, "rotated session lost verified assurance");

    // Simulate a session created before the assurance migration, which defaults to false.
    sqlx::query("UPDATE console_browser_sessions SET mfa_verified = FALSE WHERE token_hash = $1")
        .bind(keylo::keylo_console::browser::token_digest(&token))
        .execute(&f.admin)
        .await?;
    let step = authorize(&router, Some(&rotated)).await?;
    ensure!(
        step.body["step"] == "login" && step.body["console_reauthentication_required"] == true,
        "old session did not require reauthentication"
    );
    let denied = consent(
        &router,
        &rotated,
        &rotated.csrf,
        Some(http::ORIGIN),
        "approve",
    )
    .await?;
    ensure!(
        denied.status.as_u16() == 401,
        "unverified session authorized consent"
    );
    Ok(())
}
