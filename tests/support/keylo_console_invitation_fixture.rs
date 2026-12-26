//! Real browser sessions and restricted database access for invitation acceptance.

use super::{
    config,
    http::{self, Browser, Reply},
    mail::Mailpit,
};
use anyhow::{Context, Result};
use axum::{http::Method, Router};
use keylo::{config::Config, state::AppState};
use serde_json::json;
use sqlx::PgPool;
use std::sync::Arc;
use uuid::Uuid;

pub(crate) const MFA_KEY: [u8; 32] = [42; 32];

pub(crate) struct Fixture {
    pub(crate) admin: PgPool,
    pub(crate) router: Router,
    pub(crate) disabled: Router,
    pub(crate) browser: Browser,
    pub(crate) organization: String,
    pub(crate) user: String,
    pub(crate) admin_password: String,
    pub(crate) member_password: String,
    pub(crate) mail: Mailpit,
}

pub(crate) fn key() -> String {
    Uuid::new_v4().simple().to_string()
}

pub(crate) fn recipient() -> String {
    format!("invite-{}@example.test", key())
}

fn router(config: Config, pool: &PgPool) -> Result<Router> {
    let state = AppState::new(config, Some(Arc::new(pool.clone())))?;
    Ok(keylo::keylo_console::routes().with_state(state))
}

impl Fixture {
    pub(crate) async fn create(admin: PgPool, runtime: PgPool) -> Result<Self> {
        let mail = Mailpit::from_environment()?;
        let credential = key();
        let password = format!("Aa1!{}", key());
        let mut config = config::configuration(&credential, http::ORIGIN)?;
        use base64::{engine::general_purpose::STANDARD, Engine};
        config.mfa_secret_key = Some(STANDARD.encode(MFA_KEY));
        config.auth_rate_limit_max_requests = 1000;
        config.auth_global_rate_limit_max_requests = 5000;
        let disabled = router(config.clone(), &runtime)?;
        config.mail_provider = "smtp".into();
        config.smtp_host = Some("127.0.0.1".into());
        config.smtp_port = mail.smtp_port;
        config.smtp_from = Some("keylo-test@example.test".into());
        config.smtp_tls_mode = "plain".into();
        let router = router(config, &runtime)?;
        let anonymous = http::bootstrap(&router).await?;
        let installed = anonymous.post(&router, "/api/v1/installation", &json!({
            "installation_credential":credential, "organization_name":"Invitation acceptance",
            "administrator":{"username":"invite-admin", "password":password}
        })).await?;
        http::expect(&installed, 201, None)?;
        let organization = installed.body["organization_id"]
            .as_str()
            .context("missing organization")?
            .into();
        let user = installed.body["administrator_id"]
            .as_str()
            .context("missing administrator")?
            .into();
        let anonymous = http::bootstrap(&router).await?;
        let login = anonymous
            .post(
                &router,
                "/api/v1/session",
                &json!({
                    "username":"invite-admin", "password":password
                }),
            )
            .await?;
        http::expect(&login, 200, None)?;
        let browser = Browser::from_reply(&login)?;
        Ok(Self {
            admin,
            router,
            disabled,
            browser,
            organization,
            user,
            mail,
            admin_password: password,
            member_password: format!("Aa1!{}", key()),
        })
    }

    pub(crate) fn invite_path(&self) -> String {
        format!("/api/v1/organizations/{}/invitations", self.organization)
    }

    pub(crate) async fn invite(&self, recipient: &str, operation: &str) -> Result<Reply> {
        self.browser
            .write_with_headers(
                &self.router,
                Method::POST,
                &self.invite_path(),
                &json!({"recipient":recipient}),
                &[("idempotency-key", operation)],
            )
            .await
    }

    pub(crate) async fn accept(&self, credential: &str, username: &str) -> Result<Reply> {
        let anonymous = http::bootstrap(&self.router).await?;
        anonymous.post(&self.router, "/api/v1/invitations/accept", &json!({
            "invitation_credential":credential, "username":username, "password":self.member_password
        })).await
    }

    pub(crate) async fn issued(&self, recipient: &str) -> Result<String> {
        let reply = self.invite(recipient, &key()).await?;
        http::expect(&reply, 201, None)?;
        anyhow::ensure!(reply.body["delivery_status"] == "sent", "delivery failed");
        self.mail.take_credential(recipient).await
    }
}

pub(crate) async fn count(pool: &PgPool, sql: &'static str, args: &[&str]) -> Result<i64> {
    let mut tx = pool.begin().await?;
    keylo::db::set_global_scope(&mut tx).await?;
    let mut query = sqlx::query_scalar(sql);
    for arg in args {
        query = query.bind(*arg);
    }
    let count = query.fetch_one(&mut *tx).await?;
    tx.commit().await?;
    Ok(count)
}

pub(crate) async fn execute(pool: &PgPool, sql: &'static str, args: &[&str]) -> Result<()> {
    let mut tx = pool.begin().await?;
    keylo::db::set_global_scope(&mut tx).await?;
    let mut query = sqlx::query(sql);
    for arg in args {
        query = query.bind(*arg);
    }
    query.execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}
