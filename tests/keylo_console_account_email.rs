//! 使用隔离数据库和内存邮件提供方验证本人邮箱及密码恢复的 HTTP 边界。

#[path = "support/keylo_console_session_http.rs"]
#[allow(dead_code)]
mod browser;
#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_database.rs"]
mod database;
#[path = "support/keylo_console_session_fixture.rs"]
#[allow(dead_code)]
mod fixture;
#[path = "support/keylo_console_http.rs"]
#[allow(dead_code)]
mod http;

use anyhow::{ensure, Context, Result};
use axum::{
    body::Body,
    http::{header, Method, Request},
    routing::post,
    Router,
};
use keylo::{
    config::Config,
    keylo_console,
    mail::{MailDeliveryFuture, MailMessage, MailProvider},
    state::AppState,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::sync::{Arc, Mutex};

fn secret() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

#[derive(Clone, Default)]
struct Mailbox(Arc<Mutex<Vec<MailMessage>>>);

impl MailProvider for Mailbox {
    fn send<'a>(&'a self, message: MailMessage) -> MailDeliveryFuture<'a> {
        Box::pin(async move {
            message.validate()?;
            self.0.lock().expect("mailbox lock").push(message);
            Ok(())
        })
    }
}

impl Mailbox {
    fn token(&self, subject: &str) -> Result<String> {
        let mail = self.0.lock().expect("mailbox lock");
        let message = mail
            .iter()
            .rev()
            .find(|message| message.subject == subject)
            .context("missing test message")?;
        message
            .text_body
            .split_once("#token=")
            .and_then(|(_, value)| value.lines().next())
            .map(str::to_owned)
            .context("missing test link")
    }
}

fn app(config: Config, pool: &PgPool) -> Result<Router> {
    let state = AppState::new(config, Some(Arc::new(pool.clone())))?;
    Ok(keylo_console::routes().with_state(state))
}

fn email_app(mut config: Config, pool: &PgPool, mailbox: Mailbox) -> Result<Router> {
    config.account_email_enabled = true;
    config.mail_provider = "smtp".into();
    config.oidc_public_issuer = Some(http::ORIGIN.into());
    let state =
        AppState::new_with_mail_provider(config, Some(Arc::new(pool.clone())), Arc::new(mailbox))?;
    Ok(keylo_console::routes()
        .route(
            "/v1/auth/email-verification/confirm",
            post(keylo::handlers::confirm_email_verification),
        )
        .route(
            "/v1/auth/password-reset/request",
            post(keylo::handlers::request_password_reset),
        )
        .route(
            "/v1/auth/password-reset/confirm",
            post(keylo::handlers::confirm_password_reset),
        )
        .with_state(state))
}

fn expect(reply: &http::Reply, status: u16, code: Option<&str>) -> Result<()> {
    expect_status(reply, status)?;
    if let Some(code) = code {
        ensure!(
            reply.body["code"] == code || reply.body["error"] == code,
            "unexpected error category"
        );
    }
    Ok(())
}

fn expect_status(reply: &http::Reply, status: u16) -> Result<()> {
    ensure!(
        reply.status.as_u16() == status,
        "expected HTTP {status}, got {}",
        reply.status
    );
    Ok(())
}

async fn login(router: &Router, f: &fixture::SessionFixture) -> Result<browser::Browser> {
    let anon = browser::Browser::from_reply(&http::bootstrap(router).await?)?;
    let reply = anon
        .request(
            router,
            Method::POST,
            "/api/v1/session",
            Some(&json!({"username":f.username,"password":f.password})),
            Some(http::ORIGIN),
            Some(&anon.csrf),
        )
        .await?;
    expect_status(&reply, 200)?;
    browser::Browser::from_reply(&reply)
}

async fn public_post(router: &Router, path: &str, value: Value) -> Result<http::Reply> {
    let request = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(value.to_string()))
        .context("build test request")?;
    http::send(router, request).await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn account_email_http_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let f = fixture::SessionFixture::create(&admin, &runtime).await?;
        let mailbox = Mailbox::default();
        let router = email_app(f.config.clone(), &runtime, mailbox.clone())?;
        let signed = login(&router, &f).await?;
        let other_session = login(&router, &f).await?;
        let request = json!({"email":"owner@example.test","password":f.password});
        let path = "/api/v1/account/email/requests";
        expect_status(
            &signed
                .request(
                    &router,
                    Method::POST,
                    path,
                    Some(&request),
                    Some(http::ORIGIN),
                    None,
                )
                .await?,
            403,
        )?;
        expect_status(
            &signed
                .request(
                    &router,
                    Method::POST,
                    path,
                    Some(&json!({"email":"a@keylo.invalid","password":f.password})),
                    Some(http::ORIGIN),
                    Some(&signed.csrf),
                )
                .await?,
            400,
        )?;
        let pending = signed
            .request(
                &router,
                Method::POST,
                path,
                Some(&request),
                Some(http::ORIGIN),
                Some(&signed.csrf),
            )
            .await?;
        expect_status(&pending, 202)?;
        ensure!(
            pending.body["recovery_eligible"] == false,
            "pending address gained recovery eligibility"
        );
        let id = pending.body["pending"]["id"]
            .as_str()
            .context("missing pending request")?;
        let first = mailbox.token("Verify your Keylo email address")?;
        let confirm = "/v1/auth/email-verification/confirm";
        expect_status(
            &public_post(&router, confirm, json!({"token":first})).await?,
            400,
        )?;
        expect_status(
            &other_session
                .request(
                    &router,
                    Method::POST,
                    confirm,
                    Some(&json!({"token":first})),
                    Some(http::ORIGIN),
                    Some(&other_session.csrf),
                )
                .await?,
            400,
        )?;
        let resend = format!("{path}/{id}/resend");
        let reply = signed
            .request(
                &router,
                Method::POST,
                &resend,
                Some(&json!({"password":f.password})),
                Some(http::ORIGIN),
                Some(&signed.csrf),
            )
            .await?;
        expect_status(&reply, 202)?;
        let token = mailbox.token("Verify your Keylo email address")?;
        expect_status(
            &signed
                .request(
                    &router,
                    Method::POST,
                    confirm,
                    Some(&json!({"token":first})),
                    Some(http::ORIGIN),
                    Some(&signed.csrf),
                )
                .await?,
            400,
        )?;
        expect_status(
            &signed
                .request(
                    &router,
                    Method::POST,
                    confirm,
                    Some(&json!({"token":token})),
                    Some(http::ORIGIN),
                    Some(&signed.csrf),
                )
                .await?,
            200,
        )?;
        expect_status(
            &signed
                .request(
                    &router,
                    Method::POST,
                    confirm,
                    Some(&json!({"token":token})),
                    Some(http::ORIGIN),
                    Some(&signed.csrf),
                )
                .await?,
            400,
        )?;
        let status = signed.get(&router, "/api/v1/account/email").await?;
        expect_status(&status, 200)?;
        ensure!(
            status.body["email"] == "owner@example.test"
                && status.body["recovery_eligible"] == true,
            "email not activated"
        );
        let reset = "/v1/auth/password-reset/request";
        let known = public_post(&router, reset, json!({"identifier":"owner@example.test"})).await?;
        let unknown =
            public_post(&router, reset, json!({"identifier":"unknown@example.test"})).await?;
        expect_status(&known, 200)?;
        ensure!(
            known.body == unknown.body,
            "reset response reveals account state"
        );
        let token = wait_reset(&mailbox).await?;
        let reply = public_post(
            &router,
            "/v1/auth/password-reset/confirm",
            json!({"token":token,"new_password":"ChangedPassword#123"}),
        )
        .await?;
        expect_status(&reply, 200)?;
        ensure!(
            reply.body["data"]["password_change_required"] == false,
            "unexpected password state"
        );
        expect_status(&signed.get(&router, "/api/v1/session").await?, 401)?;
        Ok(())
    })
    .await
}

async fn wait_reset(mailbox: &Mailbox) -> Result<String> {
    for _ in 0..100 {
        if let Ok(token) = mailbox.token("Reset your Keylo password") {
            return Ok(token);
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    anyhow::bail!("password reset message was not delivered")
}
